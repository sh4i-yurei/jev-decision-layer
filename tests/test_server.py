"""Live ASGI request and durable-record contract for slice 03b3."""

import asyncio
import base64
import json
import os
import random
import sys
import tempfile
import threading
import time
import traceback
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
import uvicorn

import scanner_archive
from conftest import role_conn
from jev_decision_layer import (
    callers,
    decisions,
    intake,
    pin,
    scan,
    schema,
    upstream,
    wire,
)
from jev_decision_layer.questions import QuestionSet
from test_intake import ROUTER, request
from test_scan import running as process_running
from test_scan import token as secret_token
from test_upstream import (
    GOOD,
    REQUEST_ID,
    UNKNOWN,
    Replay,
    Waits,
    response,
)


KEY = "sk-marker-03b3-example"


@asynccontextmanager
async def prepared(
    pg_db,
    monkeypatch,
    handler,
    caller_name="tool-one",
    host="jev.test",
    scanner=None,
    settings=None,
    **options,
):
    """The app on a migrated database with one caller, before any server runs it."""
    from jev_decision_layer import server

    for name in tuple(os.environ):
        if name.startswith("PG"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("PGHOST", pg_db["host"])
    monkeypatch.setenv("PGDATABASE", pg_db["dbname"])
    monkeypatch.setenv("PGUSER", "jev_migrate")
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await schema.migrate(conn)
        token = await callers.add(conn, caller_name)
    monkeypatch.setenv("PGUSER", "jev_runtime")
    async with upstream.make_client(httpx.MockTransport(handler)) as upstream_client:
        yield (
            server.make_app(
                server.Settings(
                    host,
                    KEY,
                    8470,
                    "127.0.0.1",
                    scanner=scanner or scanner_archive.binary(),
                    **(settings or {}),
                ),
                upstream_client,
                **options,
            ),
            token,
        )


def recording_response_headers(app, names):
    """Pass every ASGI message through, keeping each response's header names."""

    async def recorded(scope, receive, send):
        async def recording_send(message):
            if message["type"] == "http.response.start":
                names.extend(name for name, _ in message.get("headers", ()))
            await send(message)

        await app(scope, receive, recording_send)

    return recorded


@asynccontextmanager
async def served(app, grace=None):
    """uvicorn serving the app on a free port, with `grace` as its graceful timeout.

    Yields the server instance, its serve() task and its port. A case may stop the
    server itself; otherwise it is stopped on the way out.
    """
    instance = uvicorn.Server(
        uvicorn.Config(
            app,
            port=0,
            http="h11",
            lifespan="on",
            log_config=None,
            timeout_graceful_shutdown=grace,
        )
    )
    task = asyncio.create_task(instance.serve())
    try:
        async with asyncio.timeout(10):
            while not instance.started:
                await asyncio.sleep(0.01)
        yield SimpleNamespace(
            instance=instance,
            task=task,
            port=instance.servers[0].sockets[0].getsockname()[1],
        )
    finally:
        instance.should_exit = True
        await asyncio.wait_for(task, 10)


@asynccontextmanager
async def running(
    pg_db, monkeypatch, handler, caller_name="tool-one", host="jev.test", grace=None
):
    names = []
    async with prepared(pg_db, monkeypatch, handler, caller_name, host) as (
        app,
        token,
    ):
        async with served(recording_response_headers(app, names), grace) as server:
            async with httpx.AsyncClient(
                base_url=f"http://127.0.0.1:{server.port}", trust_env=False, timeout=10
            ) as client:
                yield client, token
            # ASGI 3: "Header names must be lowercased" in http.response.start.
            assert names and names == [name.lower() for name in names], names


async def stop(server):
    """Set should_exit and wait at most 10 s for serve() to return; give the time."""
    begun = time.monotonic()
    server.instance.should_exit = True
    await asyncio.wait_for(asyncio.shield(server.task), 10)
    return time.monotonic() - begun


class Hanging:
    """A mock upstream that never answers until its forward is cancelled.

    On cancellation it sets `cancelled`, sleeps `on_cancel` seconds, and re-raises.
    """

    def __init__(self, on_cancel=0):
        self.started = asyncio.Event()
        self.cancelled = asyncio.Event()
        self.calls = 0
        self.on_cancel = on_cancel

    async def __call__(self, req):
        self.calls += 1
        self.started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled.set()
            if self.on_cancel:
                await asyncio.sleep(self.on_cancel)
            raise


async def settled(event):
    await asyncio.wait_for(event.wait(), 10)


async def open_raw(port, token, length, request_body=b""):
    """A raw caller, so a case can hang up at a chosen moment."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    wire = (
        "POST /v1/systemone HTTP/1.1\r\n"
        "Host: jev.test\r\n"
        f"Authorization: Bearer {token}\r\n"
        f"Content-Length: {length}\r\n\r\n"
    )
    writer.write(wire.encode() + request_body)
    await writer.drain()
    return reader, writer


async def hang_up(writer):
    writer.close()
    await writer.wait_closed()


async def read_answer(reader):
    """Status, lowercased headers and body of one response on a raw stream."""
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        if line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    body = await asyncio.wait_for(
        reader.readexactly(int(headers["content-length"])), 10
    )
    return int(lines[0].split(" ")[1]), headers, body


async def stored_rows(pg_db, count):
    """Wait at most 10 s for `count` records, then return every record."""
    async with asyncio.timeout(10):
        while len(found := await rows(pg_db)) < count:
            await asyncio.sleep(0.05)
    return found


async def record_detail(pg_db, record_id):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        fields = await (
            await conn.execute(
                "select set_version,model_sent,input_tokens,output_tokens,cost_usd from records where id=%s",
                (record_id,),
            )
        ).fetchone()
        attempts = await (
            await conn.execute(
                "select status,error from attempts where record_id=%s order by n",
                (record_id,),
            )
        ).fetchall()
    return fields, attempts


async def health(port):
    async with httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=10
    ) as client:
        got = await client.get("/healthz")
    return got.status_code, got.json()


async def rows(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        return await (
            await conn.execute(
                "select id,caller,outcome,body,cutoffs_named,replacements,refusal,error,raw_reply from records order by id"
            )
        ).fetchall()


async def raw_header_request(client, token, length, request_body=b""):
    reader, writer = await asyncio.open_connection("127.0.0.1", client.base_url.port)
    wire = (
        "POST /v1/systemone HTTP/1.1\r\n"
        "Host: jev.test\r\n"
        f"Authorization: Bearer {token}\r\n"
        f"Content-Length: {length}\r\n\r\n"
    )
    writer.write(wire.encode() + request_body)
    await writer.drain()
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        size = int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0])
        body = await asyncio.wait_for(reader.readexactly(size), 10)
        return int(head.split(b" ")[1]), json.loads(body)
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.anyio
async def test_cases_13_14_answered_and_exact_upstream(pg_db, monkeypatch):
    seen = []

    def handler(req):
        seen.append(req)
        return response()

    async with running(pg_db, monkeypatch, handler) as (client, token):
        answer = await client.post(
            "/v1/systemone",
            content=request(),
            headers={"host": "jev.test:443", "authorization": "Bearer " + token},
        )
    assert answer.status_code == 200
    assert answer.headers["content-type"] == "application/json"
    assert int(answer.headers["content-length"]) == len(GOOD)
    assert answer.content == GOOD
    assert answer.headers["x-typesafe-request-id"] == REQUEST_ID
    assert len(seen) == 1
    accepted = intake.check_body(request(), None)
    sent = wire.body_for(accepted.state, accepted.questions)
    assert seen[0].content == sent.encode()
    assert str(seen[0].url) == pin.ENDPOINT
    assert seen[0].headers["authorization"] == "Bearer " + KEY
    assert token not in seen[0].headers["authorization"]
    stored = await rows(pg_db)
    assert len(stored) == 1
    assert stored[0][0] == int(answer.headers["x-jev-record-id"])
    assert stored[0][1:6] == ("tool-one", "answered", sent, False, 0)
    assert stored[0][8] == GOOD.decode()
    assert KEY not in repr(stored) and token not in repr(stored)
    async with await role_conn(pg_db, "jev_migrate") as conn:
        attempts = await (
            await conn.execute(
                "select status from attempts where record_id=%s", (stored[0][0],)
            )
        ).fetchall()
    assert attempts == [(200,)]


@pytest.mark.anyio
async def test_case_15_pre_token_checks_and_bad_tokens(pg_db, monkeypatch):
    seen = []

    def handler(req):
        seen.append(req)
        return response()

    async with running(pg_db, monkeypatch, handler) as (client, token):
        cases = (
            ("POST", "/v1/systemone", {"host": "other.test"}, 421, "host", None),
            (
                "POST",
                "/v1/systemone",
                {"host": "jev.test", "origin": "x", "authorization": "Bearer " + token},
                403,
                "origin",
                None,
            ),
            ("POST", "/v1/other", {"host": "jev.test"}, 404, "not_found", None),
            ("GET", "/v1/systemone", {"host": "jev.test"}, 405, "method", "POST"),
            ("POST", "/v1/systemone", {"host": "JEV.test."}, 401, "token", None),
            ("POST", "/v1/systemone", {"host": "jev.test"}, 401, "token", None),
            (
                "POST",
                "/v1/systemone",
                {"host": "jev.test", "authorization": "Bearer jev_" + "x" * 43},
                401,
                "token",
                None,
            ),
            (
                "POST",
                "/v1/systemone",
                {
                    "host": "jev.test",
                    "authorization": ("Bearer " + token).encode() + b"\xe9",
                },
                401,
                "token",
                None,
            ),
        )
        for method, path, headers, status, error, allow in cases:
            got = await client.request(method, path, headers=headers, content=request())
            assert (got.status_code, got.json()) == (status, {"error": error})
            assert got.headers.get("allow") == allow
            if status == 401:
                assert got.headers["www-authenticate"] == "Bearer"
        doubled = await client.post(
            "/v1/systemone",
            headers=[
                ("host", "jev.test"),
                ("authorization", "Bearer " + token),
                ("authorization", "Bearer " + token),
            ],
            content=request(),
        )
        assert (doubled.status_code, doubled.json()) == (401, {"error": "token"})
        async with await role_conn(pg_db, "jev_migrate") as owner:
            await callers.revoke(owner, "tool-one")
        revoked = await client.post(
            "/v1/systemone",
            headers={"host": "jev.test", "authorization": "Bearer " + token},
            content=request(),
        )
        assert (revoked.status_code, revoked.json()) == (401, {"error": "token"})
    assert await rows(pg_db) == []
    assert seen == []


@pytest.mark.anyio
async def test_missing_host_is_refused_before_database(monkeypatch):
    from jev_decision_layer.server import Settings, make_app

    async def no_database():
        raise AssertionError("database was opened")

    from jev_decision_layer import server

    monkeypatch.setattr(server, "_connect", no_database)
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        raise AssertionError("body was read")

    app = make_app(Settings("jev.test", KEY), object())
    await app(
        {"type": "http", "path": "/v1/systemone", "method": "POST", "headers": []},
        receive,
        send,
    )
    assert sent[0]["status"] == 421
    assert json.loads(sent[1]["body"]) == {"error": "host"}

    sent.clear()
    await app(
        {
            "type": "http",
            "path": "/v1/systemone",
            "method": "POST",
            "headers": [(b"host", b"jev.test"), (b"host", b"jev.test")],
        },
        receive,
        send,
    )
    assert sent[0]["status"] == 421
    assert json.loads(sent[1]["body"]) == {"error": "host"}


@pytest.mark.anyio
async def test_uppercase_configured_host_matches_lowercase_request(pg_db, monkeypatch):
    async with running(pg_db, monkeypatch, lambda _: response(), host="JEV.TEST") as (
        client,
        token,
    ):
        got = await client.post(
            "/v1/systemone",
            content=request(),
            headers={"host": "jev.test", "authorization": "Bearer " + token},
        )
    assert got.status_code == 200
    assert (await rows(pg_db))[0][2] == "answered"


@pytest.mark.anyio
async def test_case_16_refusals_and_body_limit(pg_db, monkeypatch):
    seen = []

    def handler(req):
        seen.append(req)
        return response()

    bad_questions = json.loads(request())
    bad_questions["questions"]["\ud800q"] = bad_questions["questions"].pop("sec")
    cases = (
        (request(model="jev-latest"), {}, 422, "model"),
        (b"x" * 1048576, {}, 422, "json"),
        (request(), {"content-encoding": "gzip"}, 415, "encoding"),
        (json.dumps(bad_questions).encode(), {}, 422, "json"),
    )
    async with running(pg_db, monkeypatch, handler) as (client, token):
        headers = {"host": "jev.test", "authorization": "Bearer " + token}
        for body, extra, status, reason in cases:
            got = await client.post(
                "/v1/systemone", content=body, headers=headers | extra
            )
            assert got.status_code == status
            assert got.json()["refusals"][0]["reason"] == reason
            assert got.json()["record_id"] == int(got.headers["x-jev-record-id"])
            assert list(got.json())[-1] == "record_id"
            got.content.decode("utf-8")
            assert got.headers["content-type"] == "application/json"
            assert int(got.headers["content-length"]) == len(got.content)

        for length in (1048577, 99999999999999999999):
            status, body = await raw_header_request(client, token, length)
            assert (status, body["refusals"][0]["reason"]) == (413, "too_large")

        async def chunks():
            yield b"x" * 1048576
            yield b"y"

        got = await client.post("/v1/systemone", content=chunks(), headers=headers)
        assert (got.status_code, got.json()["refusals"][0]["reason"]) == (
            413,
            "too_large",
        )
    stored = await rows(pg_db)
    assert len(stored) == len(cases) + 3
    assert all(row[2] == "refused" and row[3] is None and row[6] for row in stored)
    assert all(KEY not in repr(row) and token not in repr(row) for row in stored)
    async with await role_conn(pg_db, "jev_migrate") as conn:
        empty_fields = await (
            await conn.execute("select set_version,model_sent from records order by id")
        ).fetchall()
    assert empty_fields == [(None, None)] * len(stored)
    assert seen == []


@pytest.mark.anyio
async def test_leading_zero_declared_length_is_numeric(pg_db, monkeypatch):
    seen = []

    def handler(req):
        seen.append(req)
        return response()

    async with running(pg_db, monkeypatch, handler) as (client, token):
        body = request()
        status, reply = await raw_header_request(
            client, token, f"00000{len(body)}", body
        )
    assert status == 200
    assert reply == json.loads(GOOD)
    assert len(seen) == 1
    assert len(await rows(pg_db)) == 1


@pytest.mark.anyio
async def test_case_17_retired_and_network_error(pg_db, monkeypatch):
    handlers = [
        lambda _: response(400, UNKNOWN),
        lambda _: (_ for _ in ()).throw(httpx.ProxyError("offline")),
    ]
    for handler, status, expected in zip(
        handlers, (410, 502), ("model_retired", "upstream ProxyError")
    ):
        async with running(pg_db, monkeypatch, handler, f"tool-{status}") as (
            client,
            token,
        ):
            got = await client.post(
                "/v1/systemone",
                content=request(),
                headers={"host": "jev.test", "authorization": "Bearer " + token},
            )
        assert got.status_code == status
        assert got.json()["record_id"] == int(got.headers["x-jev-record-id"])
        assert got.json()["error"] == expected
        if status == 410:
            assert got.json()["model"] == pin.MODEL
    assert [row[2] for row in await rows(pg_db)] == ["model_retired", "error"]


@pytest.mark.anyio
async def test_case_18_write_failure_returns_only_log_error(pg_db, monkeypatch, capsys):
    from jev_decision_layer import server

    original = callers.lookup

    async def revoke_after_lookup(conn, header):
        name = await original(conn, header)
        async with await role_conn(pg_db, "jev_migrate") as owner:
            await owner.execute("revoke insert on records from jev_runtime")
        return name

    monkeypatch.setattr(server.callers, "lookup", revoke_after_lookup)
    try:
        async with running(pg_db, monkeypatch, lambda _: response()) as (client, token):
            got = await client.post(
                "/v1/systemone",
                content=request(),
                headers={"host": "jev.test", "authorization": "Bearer " + token},
            )
        assert (got.status_code, got.json()) == (500, {"error": "log"})
        assert "x-jev-record-id" not in got.headers and GOOD not in got.content
        assert await rows(pg_db) == []
        err = capsys.readouterr().err
        assert "jev: record write failed: InsufficientPrivilege\n" in err
        assert KEY not in err and token not in err
    finally:
        async with await role_conn(pg_db, "jev_migrate") as owner:
            await owner.execute("grant insert on records to jev_runtime")


@pytest.mark.anyio
async def test_case_18_non_database_write_failure_is_log_error(
    pg_db, monkeypatch, capsys
):
    from jev_decision_layer import server

    async def broken_write(conn, record):
        raise ValueError("sensitive record detail")

    monkeypatch.setattr(server.decisions, "write", broken_write)
    async with running(pg_db, monkeypatch, lambda _: response()) as (client, token):
        try:
            got = await client.post(
                "/v1/systemone",
                content=request(),
                headers={"host": "jev.test", "authorization": "Bearer " + token},
            )
        except httpx.RemoteProtocolError:
            pytest.fail("a record write exception escaped without a log response")
    assert (got.status_code, got.content) == (500, b'{"error":"log"}')
    assert "x-jev-record-id" not in got.headers
    assert await rows(pg_db) == []
    err = capsys.readouterr().err
    assert "jev: record write failed: ValueError\n" in err
    assert "sensitive record detail" not in err
    assert KEY not in err and token not in err


@pytest.mark.anyio
async def test_case_19_health_and_database_failure(pg_db, monkeypatch):
    async with running(pg_db, monkeypatch, lambda _: response()) as (client, token):
        healthy = await client.get("/healthz", headers={"host": "127.0.0.1:8470"})
        assert (healthy.status_code, healthy.json()) == (
            200,
            {"status": "ok", "abandoned": 0, "upstream": "ok", "spend": "ok"},
        )
        wrong_method = await client.post("/healthz", headers={"host": "jev.test"})
        assert (wrong_method.status_code, wrong_method.json()) == (
            405,
            {"error": "method"},
        )
        assert wrong_method.headers["allow"] == "GET"
        origin = await client.get("/healthz", headers={"origin": "x"})
        assert (origin.status_code, origin.json()) == (403, {"error": "origin"})
        monkeypatch.setenv("PGPORT", "1")
        still_origin = await client.get("/healthz", headers={"origin": "x"})
        assert still_origin.status_code == 403
        unhealthy = await client.get("/healthz")
        assert (unhealthy.status_code, unhealthy.json()) == (
            503,
            {"status": "database", "abandoned": 0},
        )
        failed = await client.post(
            "/v1/systemone",
            content=request(),
            headers={"host": "jev.test", "authorization": "Bearer " + token},
        )
        assert (failed.status_code, failed.json()) == (503, {"error": "database"})
        monkeypatch.delenv("PGPORT")
    assert await rows(pg_db) == []


def test_case_20_settings(monkeypatch):
    from jev_decision_layer.server import Settings, SettingsError

    for name in (
        "JEV_HOST",
        "TYPESAFE_API_KEY",
        "JEV_PORT",
        "JEV_BIND",
        "JEV_GRACE_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    for host in (None, ""):
        if host is not None:
            monkeypatch.setenv("JEV_HOST", host)
        with pytest.raises(SettingsError, match=r"\bJEV_HOST\b"):
            Settings.from_env()
    monkeypatch.setenv("JEV_HOST", "jev.test")
    for key in ("", "sk-marker é", "sk marker"):
        monkeypatch.setenv("TYPESAFE_API_KEY", key)
        with pytest.raises(SettingsError, match=r"\bTYPESAFE_API_KEY\b") as exc:
            Settings.from_env()
        assert key not in str(exc.value) if key else True
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    for port in ("x", "70000", "١"):
        monkeypatch.setenv("JEV_PORT", port)
        with pytest.raises(SettingsError, match=r"\bJEV_PORT\b"):
            Settings.from_env()
    monkeypatch.delenv("JEV_PORT")
    settings = Settings.from_env()
    assert (settings.host, settings.port, settings.bind) == (
        "jev.test",
        8470,
        "127.0.0.1",
    )
    assert KEY not in repr(settings) and KEY not in str(settings)
    monkeypatch.setenv("JEV_PORT", "9000")
    monkeypatch.setenv("JEV_BIND", "0.0.0.0")
    assert (Settings.from_env().port, Settings.from_env().bind) == (9000, "0.0.0.0")


@pytest.mark.parametrize("port", ("0", "65536", "100000"))
def test_case_20_invalid_port_boundaries(monkeypatch, port):
    from jev_decision_layer.server import Settings, SettingsError

    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    monkeypatch.setenv("JEV_PORT", port)
    with pytest.raises(SettingsError, match=r"\bJEV_PORT\b"):
        Settings.from_env()


@pytest.mark.parametrize("port", ("1", "65535", "008470"))
def test_case_20_valid_port_boundaries(monkeypatch, port):
    from jev_decision_layer.server import Settings

    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    monkeypatch.setenv("JEV_PORT", port)
    assert Settings.from_env().port == int(port)


def test_case_20_key_takes_both_ends_of_printable_ascii(monkeypatch):
    from jev_decision_layer.server import Settings

    monkeypatch.setenv("JEV_HOST", "jev.test")
    key = "!" + KEY + "~"
    monkeypatch.setenv("TYPESAFE_API_KEY", key)
    monkeypatch.delenv("JEV_PORT", raising=False)
    assert Settings.from_env().key == key


# Slice 03f: the key from a file.

KEY_FILE = "TYPESAFE_API_KEY_FILE"
FILE_KEY = "sk-marker-03f-example"


@pytest.fixture
def key_file(monkeypatch, tmp_path):
    """TYPESAFE_API_KEY_FILE names this path, and no other optional setting is set."""
    for name in (
        "TYPESAFE_API_KEY",
        "JEV_PORT",
        "JEV_BIND",
        "JEV_GRACE_SECONDS",
        "JEV_BETTERLEAKS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("JEV_HOST", "jev.test")
    path = tmp_path / "key"
    monkeypatch.setenv(KEY_FILE, str(path))
    return path


def settings_refusal():
    """The setting the error names, and all text it and its chain would show."""
    from jev_decision_layer.server import Settings, SettingsError

    with pytest.raises(SettingsError) as caught:
        Settings.from_env()
    shown = "".join(traceback.format_exception(caught.value))
    return str(caught.value), shown


@pytest.mark.parametrize("text", [FILE_KEY, FILE_KEY + "\n", "!" + FILE_KEY + "~\n"])
def test_key_file_1_reads_the_key(key_file, text):
    from jev_decision_layer.server import Settings

    key_file.write_bytes(text.encode())
    settings = Settings.from_env()
    assert settings.key == text.removesuffix("\n")
    assert FILE_KEY not in repr(settings)


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"\n", id="newline-only"),
        pytest.param(FILE_KEY.encode() + b"\n\n", id="two-newlines"),
        pytest.param(FILE_KEY.encode() + b"\r\n", id="crlf"),
        pytest.param(b" " + FILE_KEY.encode(), id="leading-space"),
        pytest.param(b"sk-marker 03f", id="inner-space"),
        pytest.param(b"\xff" + FILE_KEY.encode(), id="not-utf8"),
        pytest.param("sk-marker-\u00e9".encode(), id="not-ascii"),
    ],
)
def test_key_file_2_refuses_a_bad_file(key_file, data):
    key_file.write_bytes(data)
    name, shown = settings_refusal()
    assert name == KEY_FILE
    assert "marker" not in shown
    assert "UnicodeDecodeError" not in shown


@pytest.mark.parametrize("kind", ["missing", "folder", "unreadable"])
def test_key_file_3_refuses_a_file_it_cannot_read(key_file, kind):
    if kind == "folder":
        key_file.mkdir()
    elif kind == "unreadable":
        key_file.write_text(FILE_KEY)
        key_file.chmod(0)
    assert settings_refusal()[0] == KEY_FILE


def test_key_file_4_refuses_both(key_file, monkeypatch):
    key_file.write_text(FILE_KEY)
    monkeypatch.setenv("TYPESAFE_API_KEY", FILE_KEY)
    assert settings_refusal()[0] == KEY_FILE


def test_key_file_5_an_empty_key_variable_counts_as_unset(key_file, monkeypatch):
    from jev_decision_layer.server import Settings

    key_file.write_text(FILE_KEY)
    monkeypatch.setenv("TYPESAFE_API_KEY", "")
    assert Settings.from_env().key == FILE_KEY


def test_key_file_5_an_empty_file_variable_counts_as_unset(key_file, monkeypatch):
    from jev_decision_layer.server import Settings

    monkeypatch.setenv(KEY_FILE, "")
    assert settings_refusal()[0] == "TYPESAFE_API_KEY"
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    assert Settings.from_env().key == KEY


@pytest.mark.anyio
async def test_lifespan_scope_completes_startup_and_shutdown():
    from jev_decision_layer.server import Settings, make_app

    incoming = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]
    sent = []

    async def receive():
        return incoming.pop(0)

    async def send(message):
        sent.append(message)

    app = make_app(Settings("jev.test", KEY), object())
    await asyncio.wait_for(app({"type": "lifespan"}, receive, send), 5)
    assert sent == [
        {"type": "lifespan.startup.complete"},
        {"type": "lifespan.shutdown.complete"},
    ]


@pytest.mark.anyio
@pytest.mark.parametrize("method", ("get", "HEAD", "PUT", "XXGETXX"))
async def test_healthz_answers_405_to_every_method_but_get(monkeypatch, method):
    from jev_decision_layer import server

    async def no_database():
        raise AssertionError("database was opened")

    monkeypatch.setattr(server, "_connect", no_database)
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        raise AssertionError("body was read")

    app = server.make_app(server.Settings("jev.test", KEY), object())
    await app(
        {
            "type": "http",
            "path": "/healthz",
            "method": method,
            "headers": [(b"host", b"jev.test")],
        },
        receive,
        send,
    )
    assert sent[0]["status"] == 405
    assert (b"allow", b"GET") in sent[0]["headers"]
    assert json.loads(sent[1]["body"]) == {"error": "method"}


@pytest.mark.anyio
@pytest.mark.parametrize("length", ("10000000", "01048577"))
async def test_declared_length_over_limit_is_refused_before_body(
    pg_db, monkeypatch, length
):
    async with running(pg_db, monkeypatch, lambda _: response()) as (client, token):
        status, body = await raw_header_request(client, token, length)
    assert (status, body["refusals"][0]["reason"]) == (413, "too_large")
    assert [row[2] for row in await rows(pg_db)] == ["refused"]


@pytest.mark.anyio
async def test_cutoffs_header_reaches_the_record(pg_db, monkeypatch):
    async with running(pg_db, monkeypatch, lambda _: response()) as (client, token):
        got = await client.post(
            "/v1/systemone",
            content=request(),
            headers={
                "host": "jev.test",
                "authorization": "Bearer " + token,
                "x-jev-cutoffs": '{"sec":[0.8,0.2]}',
            },
        )
    assert got.status_code == 200
    stored = await rows(pg_db)
    assert [(row[2], row[4]) for row in stored] == [("answered", True)]
    async with await role_conn(pg_db, "jev_migrate") as conn:
        cutoffs = await (await conn.execute("select cutoffs from records")).fetchone()
    assert cutoffs[0]["sec"] == [0.8, 0.2]


@pytest.mark.anyio
async def test_body_messages_may_leave_out_their_optional_keys(pg_db, monkeypatch):
    # ASGI 3 http.request: body defaults to b"" and more_body to False.
    async with prepared(pg_db, monkeypatch, lambda _: response()) as (app, token):
        incoming = [
            {"type": "http.request", "more_body": True},
            {"type": "http.request", "body": request()},
        ]
        sent = []

        async def receive():
            # ASGI 3: after the body, receive() waits until a disconnect, which
            # this caller never makes.
            if not incoming:
                await asyncio.Event().wait()
            return incoming.pop(0)

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http",
            "path": "/v1/systemone",
            "method": "POST",
            "headers": [
                (b"host", b"jev.test"),
                (b"authorization", ("Bearer " + token).encode()),
            ],
        }
        await asyncio.wait_for(app(scope, receive, send), 10)
    assert sent[0]["status"] == 200
    assert sent[1]["body"] == GOOD
    assert [row[2] for row in await rows(pg_db)] == ["answered"]


@pytest.mark.anyio
async def test_refusal_keeps_non_ascii_literal(pg_db, monkeypatch):
    questions = json.loads(request())["questions"]
    questions["séc"] = 5
    async with running(pg_db, monkeypatch, lambda _: response()) as (client, token):
        got = await client.post(
            "/v1/systemone",
            content=request(questions=questions),
            headers={"host": "jev.test", "authorization": "Bearer " + token},
        )
    assert got.status_code == 422
    assert got.json()["refusals"][0]["question"] == "séc"
    assert '"question":"séc"'.encode("utf-8") in got.content
    assert b"\\u" not in got.content


@pytest.mark.anyio
async def test_received_at_is_utc_whatever_the_local_zone(pg_db, monkeypatch):
    before = datetime.now(timezone.utc)
    old_tz = os.environ.get("TZ")
    os.environ["TZ"] = "Pacific/Kiritimati"
    time.tzset()
    try:
        async with running(pg_db, monkeypatch, lambda _: response()) as (
            client,
            token,
        ):
            monkeypatch.setenv("PGTZ", "UTC")
            got = await client.post(
                "/v1/systemone",
                content=request(),
                headers={"host": "jev.test", "authorization": "Bearer " + token},
            )
    finally:
        if old_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old_tz
        time.tzset()
    after = datetime.now(timezone.utc)
    assert got.status_code == 200
    async with await role_conn(pg_db, "jev_migrate") as conn:
        stored = await (
            await conn.execute("select received_at from records")
        ).fetchone()
    assert before <= stored[0] <= after


@pytest.mark.anyio
async def test_pgconnect_timeout_bounds_a_hung_database(pg_db, monkeypatch):
    # D11: connect_timeout 10 is passed only when PGCONNECT_TIMEOUT is unset.
    async def hold(reader, writer):
        await reader.read()
        writer.close()

    with tempfile.TemporaryDirectory(prefix="jev-hung-") as hung:
        listener = await asyncio.start_unix_server(hold, f"{hung}/.s.PGSQL.5432")
        try:
            async with running(pg_db, monkeypatch, lambda _: response()) as (
                client,
                token,
            ):
                monkeypatch.setenv("PGHOST", hung)
                monkeypatch.setenv("PGPORT", "5432")
                monkeypatch.setenv("PGCONNECT_TIMEOUT", "2")
                got = await client.post(
                    "/v1/systemone",
                    content=request(),
                    headers={"host": "jev.test", "authorization": "Bearer " + token},
                    timeout=6,
                )
                assert (got.status_code, got.json()) == (503, {"error": "database"})
        finally:
            listener.close()
    assert await rows(pg_db) == []


def accepted_request():
    """Case 13's request and the body and question-set version it is accepted as."""
    body = request()
    accepted = intake.check_body(body, None)
    sent = wire.body_for(accepted.state, accepted.questions)
    return body, sent, accepted.questions.version


@contextmanager
def local_zone(name):
    """Run the block with the process's local time zone set to `name`."""
    old_tz = os.environ.get("TZ")
    os.environ["TZ"] = name
    time.tzset()
    try:
        yield
    finally:
        if old_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old_tz
        time.tzset()


async def attempt_times(pg_db, record_id):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        return await (
            await conn.execute(
                "select started_at,seconds from attempts where record_id=%s order by n",
                (record_id,),
            )
        ).fetchall()


def held_writes(monkeypatch):
    """Hold every record write until `release` is set; `began` marks the first."""
    from jev_decision_layer import server as app_module

    began, release = asyncio.Event(), asyncio.Event()
    original = app_module.decisions.write

    async def held_write(conn, record):
        began.set()
        await release.wait()
        return await original(conn, record)

    monkeypatch.setattr(app_module.decisions, "write", held_write)
    return began, release


def slow_writes(monkeypatch, seconds):
    """Delay every record write by `seconds`; the returned event marks the first."""
    from jev_decision_layer import server as app_module

    began = asyncio.Event()
    original = app_module.decisions.write

    async def slow_write(conn, record):
        began.set()
        await asyncio.sleep(seconds)
        return await original(conn, record)

    monkeypatch.setattr(app_module.decisions, "write", slow_write)
    return began


@pytest.mark.anyio
async def test_case_21_caller_leaves_mid_forward(pg_db, monkeypatch):
    hang = Hanging()
    body, accepted_body, version = accepted_request()
    async with prepared(pg_db, monkeypatch, hang) as (app, token):
        async with served(app, grace=1) as server:
            _, writer = await open_raw(server.port, token, len(body), body)
            await settled(hang.started)
            await hang_up(writer)
            stored = await stored_rows(pg_db, 1)
            await settled(hang.cancelled)
            assert await health(server.port) == (
                200,
                {"status": "ok", "abandoned": 1, "upstream": "ok", "spend": "ok"},
            )
    assert len(stored) == 1
    assert stored[0][1:4] == ("tool-one", "abandoned", accepted_body)
    assert stored[0][7] == "caller disconnected"
    fields, attempts = await record_detail(pg_db, stored[0][0])
    assert fields[:2] == (version, pin.MODEL)
    assert attempts == [(None, "caller disconnected")]


@pytest.mark.anyio
async def test_case_22_caller_leaves_mid_body(pg_db, monkeypatch):
    calls = []

    def handler(req):
        calls.append(req)
        return response()

    async with prepared(pg_db, monkeypatch, handler) as (app, token):
        async with served(app, grace=1) as server:
            _, writer = await open_raw(server.port, token, 1000, b"x" * 500)
            await hang_up(writer)
            stored = await stored_rows(pg_db, 1)
            assert await health(server.port) == (
                200,
                {"status": "ok", "abandoned": 1, "upstream": "ok", "spend": "ok"},
            )
    assert [row[1:4] + row[6:8] for row in stored] == [
        ("tool-one", "abandoned", None, None, "caller disconnected")
    ]
    fields, attempts = await record_detail(pg_db, stored[0][0])
    assert fields[:2] == (None, None)
    assert attempts == []
    assert calls == []


@pytest.mark.anyio
async def test_case_23_stop_mid_forward_answers_503(pg_db, monkeypatch):
    hang = Hanging()
    body, accepted_body, version = accepted_request()
    async with prepared(pg_db, monkeypatch, hang) as (app, token):
        async with served(app, grace=1) as server:
            reader, writer = await open_raw(server.port, token, len(body), body)
            await settled(hang.started)
            await stop(server)
            stored = await rows(pg_db)
            assert [row[1:4] + (row[7],) for row in stored] == [
                ("tool-one", "error", accepted_body, "server stopping")
            ]
            assert hang.cancelled.is_set()
            fields, attempts = await record_detail(pg_db, stored[0][0])
            assert fields[:2] == (version, pin.MODEL)
            assert attempts == [(None, "server stopping")]
            status, headers, answer = await read_answer(reader)
            await hang_up(writer)
    record_id = stored[0][0]
    assert (status, json.loads(answer)) == (
        503,
        {"error": "server stopping", "record_id": record_id},
    )
    assert headers["x-jev-record-id"] == str(record_id)


@pytest.mark.anyio
async def test_case_23_stop_while_body_is_read(pg_db, monkeypatch):
    from jev_decision_layer import server as app_module

    passed = asyncio.Event()
    original = callers.lookup

    async def lookup(conn, header):
        name = await original(conn, header)
        passed.set()
        return name

    monkeypatch.setattr(app_module.callers, "lookup", lookup)
    async with prepared(pg_db, monkeypatch, lambda _: response()) as (app, token):
        async with served(app, grace=1) as server:
            _, writer = await open_raw(server.port, token, 1000, b"x" * 500)
            await settled(passed)
            await stop(server)
            stored = await rows(pg_db)
            await hang_up(writer)
    assert [row[1:4] + (row[7],) for row in stored] == [
        ("tool-one", "error", None, "server stopping")
    ]
    fields, attempts = await record_detail(pg_db, stored[0][0])
    assert fields[:2] == (None, None)
    assert attempts == []


@pytest.mark.anyio
async def test_case_23_stop_while_waiting_for_a_cancelled_forward(pg_db, monkeypatch):
    hang = Hanging(on_cancel=3)
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, hang) as (app, token):
        async with served(app, grace=1) as server:
            _, writer = await open_raw(server.port, token, len(body), body)
            await settled(hang.started)
            await hang_up(writer)
            await settled(hang.cancelled)
            await stop(server)
            stored = await rows(pg_db)
        assert [(row[2], row[7]) for row in stored] == [("error", "server stopping")]
        async with served(app) as again:
            assert await health(again.port) == (
                200,
                {"status": "ok", "abandoned": 0, "upstream": "ok", "spend": "ok"},
            )


@pytest.mark.anyio
async def test_case_23_drain_waits_for_a_handler_still_ending(pg_db, monkeypatch):
    hang = Hanging(on_cancel=1)
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, hang) as (app, token):
        async with served(app, grace=1) as server:
            _, writer = await open_raw(server.port, token, len(body), body)
            await settled(hang.started)
            await stop(server)
            stored = await rows(pg_db)
            await hang_up(writer)
    assert [(row[2], row[7]) for row in stored] == [("error", "server stopping")]


@pytest.mark.anyio
async def test_case_24_write_survives_cancellation(pg_db, monkeypatch):
    from jev_decision_layer import server as app_module

    began = asyncio.Event()
    original = app_module.decisions.write

    async def slow_write(conn, record):
        began.set()
        await asyncio.sleep(2)
        return await original(conn, record)

    monkeypatch.setattr(app_module.decisions, "write", slow_write)
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, lambda _: response()) as (app, token):
        async with served(app, grace=1) as server:
            reader, writer = await open_raw(server.port, token, len(body), body)
            await settled(began)
            await stop(server)
            stored = await rows(pg_db)
            assert [row[2] for row in stored] == ["answered"]
            status, headers, answer = await read_answer(reader)
            await hang_up(writer)
    assert (status, answer) == (200, GOOD)
    assert headers["x-jev-record-id"] == str(stored[0][0])


@pytest.mark.anyio
async def test_case_24b_finished_answer_survives_a_stop(pg_db, monkeypatch):
    from jev_decision_layer import server as app_module

    original = app_module.upstream.forward
    state = {}

    async def forward(*args, **kwargs):
        (request_task,) = state["server"].instance.server_state.tasks
        asyncio.current_task().add_done_callback(lambda _: request_task.cancel())
        state["forwarded"] = await original(*args, **kwargs)
        return state["forwarded"]

    monkeypatch.setattr(app_module.upstream, "forward", forward)
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, lambda _: response()) as (app, token):
        async with served(app, grace=1) as server:
            state["server"] = server
            reader, writer = await open_raw(server.port, token, len(body), body)
            status, headers, answer = await read_answer(reader)
            await hang_up(writer)
            stored = await stored_rows(pg_db, 1)
    assert [row[2] for row in stored] == ["answered"]
    # Requirement 4: built exactly as the normal path builds it. A clean state
    # has no replacements to store.
    assert stored[0][5] == 0
    assert (status, answer) == (200, GOOD)
    assert headers["x-jev-record-id"] == str(stored[0][0])
    forwarded = state["forwarded"]
    fields, attempts = await record_detail(pg_db, stored[0][0])
    assert fields[2:] == (
        forwarded.input_tokens,
        forwarded.output_tokens,
        forwarded.cost_usd,
    )
    assert forwarded.input_tokens is not None and forwarded.cost_usd is not None
    assert attempts == [(200, None)]


@pytest.mark.anyio
async def test_case_27_drain_is_bounded(pg_db, monkeypatch, capsys):
    from jev_decision_layer import server as app_module

    monkeypatch.setattr(app_module, "DRAIN_SECONDS", 0.2)
    began = asyncio.Event()
    original = app_module.decisions.write

    async def slow_write(conn, record):
        began.set()
        await asyncio.sleep(5)
        return await original(conn, record)

    monkeypatch.setattr(app_module.decisions, "write", slow_write)
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, lambda _: response()) as (app, token):
        async with served(app, grace=1) as server:
            reader, writer = await open_raw(server.port, token, len(body), body)
            await settled(began)
            took = await stop(server)
            assert took < 4
            assert "jev: record writes unfinished at shutdown: 1\n" in (
                capsys.readouterr().err
            )
            assert [row[2] for row in await stored_rows(pg_db, 1)] == ["answered"]
            await asyncio.wait_for(reader.read(), 10)
            await hang_up(writer)


@pytest.mark.anyio
async def test_case_27_deadline_with_no_write_left_prints_nothing(
    pg_db, monkeypatch, capsys
):
    # The deadline passes while the handler still waits for its cancelled
    # forward, so no write is unfinished and no line names one.
    from jev_decision_layer import server as app_module

    monkeypatch.setattr(app_module, "DRAIN_SECONDS", 0.2)
    hang = Hanging(on_cancel=3)
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, hang) as (app, token):
        async with served(app, grace=1) as server:
            _, writer = await open_raw(server.port, token, len(body), body)
            await settled(hang.started)
            took = await stop(server)
            assert took < 3
            assert "record writes unfinished" not in capsys.readouterr().err
            stored = await stored_rows(pg_db, 1)
            await hang_up(writer)
    assert [(row[2], row[7]) for row in stored] == [("error", "server stopping")]


@pytest.mark.anyio
async def test_drain_waits_for_a_write_whose_handler_was_cancelled_twice(
    pg_db, monkeypatch
):
    # Requirement 5: a write orphaned by a second cancellation of its handler
    # stays in the drain. uvicorn cancels once; the test cancels the request
    # task itself, as case 24b does.
    from jev_decision_layer import server as app_module

    began = asyncio.Event()
    original = app_module.decisions.write

    async def slow_write(conn, record):
        began.set()
        await asyncio.sleep(2)
        return await original(conn, record)

    monkeypatch.setattr(app_module.decisions, "write", slow_write)
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, lambda _: response()) as (app, token):
        async with served(app, grace=1) as server:
            _, writer = await open_raw(server.port, token, len(body), body)
            await settled(began)
            (request_task,) = server.instance.server_state.tasks
            request_task.cancel()
            await asyncio.sleep(0.1)
            assert not request_task.done()
            request_task.cancel()
            await asyncio.wait_for(asyncio.wait([request_task]), 10)
            await stop(server)
            stored = await rows(pg_db)
            await hang_up(writer)
    assert [row[2] for row in stored] == ["answered"]


def test_case_28_grace_setting(monkeypatch):
    from jev_decision_layer.server import Settings, SettingsError

    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    monkeypatch.delenv("JEV_PORT", raising=False)
    monkeypatch.delenv("JEV_GRACE_SECONDS", raising=False)
    assert Settings.from_env().grace == 5
    for value in ("1", "15"):
        monkeypatch.setenv("JEV_GRACE_SECONDS", value)
        assert Settings.from_env().grace == int(value)
    for value in ("0", "16", "x", "-1", ""):
        monkeypatch.setenv("JEV_GRACE_SECONDS", value)
        with pytest.raises(SettingsError, match=r"\bJEV_GRACE_SECONDS\b") as exc:
            Settings.from_env()
        assert value not in str(exc.value) if value else True


def held_lookup(monkeypatch):
    """A reuse lookup that never ends; the returned event marks its start."""
    started = asyncio.Event()

    async def lookup(conn, key):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(decisions, "find_reusable", lookup)
    return started


def hang_up_messages(where, body):
    """The ASGI messages of a caller who leaves at one of the places it can."""
    if where == "mid-body":
        first = {"type": "http.request", "body": body[:10], "more_body": True}
    else:
        first = {"type": "http.request", "body": body, "more_body": False}
    return [first, {"type": "http.disconnect"}]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "where", ["mid-body", "mid-scan", "mid-lookup", "mid-forward"]
)
async def test_stop_during_an_abandoned_write_sends_the_gone_caller_nothing(
    pg_db, monkeypatch, tmp_path, where
):
    # Requirements 2 and 3: a caller who leaves is sent nothing, even when a
    # stop cancels the handler while the abandoned record is still being
    # written. uvicorn drops a send to a closed connection without a trace, so
    # the case drives the app as an ASGI server would and records every send.
    began, release = held_writes(monkeypatch)
    body, _, _ = accepted_request()
    incoming = iter(hang_up_messages(where, body))
    hang = Hanging()
    scanner = holding(tmp_path) if where == "mid-scan" else None
    looking = held_lookup(monkeypatch) if where == "mid-lookup" else None
    sent = []

    async def receive():
        message = next(incoming)
        if message["type"] == "http.disconnect":
            if where == "mid-scan":
                await scanners_started(tmp_path, 1)
            elif where == "mid-lookup":
                await settled(looking)
            elif where == "mid-forward":
                await settled(hang.started)
        return message

    async def send(message):
        sent.append(message)

    async with prepared(pg_db, monkeypatch, hang, scanner=scanner) as (app, token):
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/v1/systemone",
            "headers": [
                (b"host", b"jev.test"),
                (b"authorization", f"Bearer {token}".encode()),
                (b"content-length", str(len(body)).encode()),
            ],
        }
        handler = asyncio.create_task(app(scope, receive, send))
        await settled(began)
        handler.cancel()
        release.set()
        await asyncio.wait([handler], timeout=10)
        assert handler.cancelled()
        stored = await stored_rows(pg_db, 1)
    assert sent == []
    assert [(row[2], row[7]) for row in stored] == [
        ("abandoned", "caller disconnected")
    ]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "where", ["mid-body", "mid-scan", "mid-lookup", "mid-forward"]
)
async def test_each_hang_up_counts_once_and_logs_no_error(
    pg_db, monkeypatch, caplog, tmp_path, where
):
    # Requirements 2, 3 and 6: every caller who leaves adds one to the count
    # /healthz reports, and leaving is an ordinary end, not an application error.
    hang = Hanging()
    body, _, _ = accepted_request()
    scanner = holding(tmp_path) if where == "mid-scan" else None
    looking = held_lookup(monkeypatch) if where == "mid-lookup" else None
    async with prepared(pg_db, monkeypatch, hang, scanner=scanner) as (app, token):
        async with served(app, grace=1) as server:
            for count in (1, 2):
                hang.started.clear()
                if looking:
                    looking.clear()
                if where == "mid-body":
                    _, writer = await open_raw(server.port, token, len(body), body[:10])
                else:
                    _, writer = await open_raw(server.port, token, len(body), body)
                    if where == "mid-scan":
                        await scanners_started(tmp_path, count)
                    elif where == "mid-lookup":
                        await settled(looking)
                    else:
                        await settled(hang.started)
                await hang_up(writer)
                await stored_rows(pg_db, count)
            assert await health(server.port) == (
                200,
                {"status": "ok", "abandoned": 2, "upstream": "ok", "spend": "ok"},
            )
    assert [(row[2], row[7]) for row in await rows(pg_db)] == [
        ("abandoned", "caller disconnected")
    ] * 2
    assert "Exception in ASGI application" not in caplog.text


@pytest.mark.anyio
async def test_abandoned_attempt_records_its_real_start_and_duration(
    pg_db, monkeypatch
):
    hang = Hanging()
    body, _, _ = accepted_request()
    before = datetime.now(timezone.utc)
    with local_zone("Pacific/Kiritimati"):
        async with prepared(pg_db, monkeypatch, hang) as (app, token):
            monkeypatch.setenv("PGTZ", "UTC")
            async with served(app, grace=1) as server:
                _, writer = await open_raw(server.port, token, len(body), body)
                await settled(hang.started)
                await hang_up(writer)
                stored = await stored_rows(pg_db, 1)
    after = datetime.now(timezone.utc)
    assert [row[2] for row in stored] == ["abandoned"]
    ((started_at, seconds),) = await attempt_times(pg_db, stored[0][0])
    assert before <= started_at <= after
    assert 0 <= seconds <= (after - before).total_seconds()


@pytest.mark.anyio
async def test_stopped_attempt_records_its_real_start_and_duration(pg_db, monkeypatch):
    hang = Hanging()
    body, _, _ = accepted_request()
    before = datetime.now(timezone.utc)
    with local_zone("Pacific/Kiritimati"):
        async with prepared(pg_db, monkeypatch, hang) as (app, token):
            monkeypatch.setenv("PGTZ", "UTC")
            async with served(app, grace=1) as server:
                _, writer = await open_raw(server.port, token, len(body), body)
                await settled(hang.started)
                await stop(server)
                stored = await rows(pg_db)
                await hang_up(writer)
    after = datetime.now(timezone.utc)
    assert [(row[2], row[7]) for row in stored] == [("error", "server stopping")]
    ((started_at, seconds),) = await attempt_times(pg_db, stored[0][0])
    assert before <= started_at <= after
    assert 0 <= seconds <= (after - before).total_seconds()


@pytest.mark.anyio
async def test_case_24_refusal_survives_a_stop(pg_db, monkeypatch):
    # Requirement 4: a refusal whose record is still being written when the
    # stop comes is answered as the normal path answers it.
    began = slow_writes(monkeypatch, 2)
    questions = json.loads(request())["questions"]
    questions["séc"] = 5
    body = request(questions=questions)
    refused = intake.check_body(body, None)
    assert isinstance(refused, intake.Refused)
    async with prepared(pg_db, monkeypatch, lambda _: response()) as (app, token):
        async with served(app, grace=1) as server:
            reader, writer = await open_raw(server.port, token, len(body), body)
            await settled(began)
            await stop(server)
            stored = await rows(pg_db)
            status, headers, answer = await read_answer(reader)
            await hang_up(writer)
    assert [row[2] for row in stored] == ["refused"]
    record_id = stored[0][0]
    assert (status, json.loads(answer)) == (
        refused.status,
        json.loads(refused.response_body()) | {"record_id": record_id},
    )
    assert headers["x-jev-record-id"] == str(record_id)


# Slice 03c2: the secret scan in the request path.

TOKEN = secret_token()
DIRTY = {"cmd": "git push https://x:" + TOKEN + "@example.com/r"}
HOLDING = """import json, os, sys, time
from pathlib import Path
payload = sys.stdin.buffer.read()
here = Path({here!r})
(here / ("pid-%d" % os.getpid())).write_text("x")
end = time.monotonic() + 60
while not (here / "release").exists() and time.monotonic() < end:
    time.sleep(0.02)
scan = {{"state": "complete", "num_findings": 0, "bytes_scanned": len(payload)}}
print(json.dumps({{"schema_version": "1", "findings": [], "scan": scan}}))
sys.exit({code})
"""


def holding(tmp_path, code=0):
    """A fake scanner that notes its pid and reports clean once `release` exists."""
    path = tmp_path / "holding"
    source = HOLDING.format(here=str(tmp_path), code=code)
    path.write_text(f"#!{sys.executable}\n{source}")
    path.chmod(0o755)
    return path


def scanner_pids(tmp_path):
    return [int(path.name.removeprefix("pid-")) for path in tmp_path.glob("pid-*")]


async def scanners_started(tmp_path, count):
    """Wait at most 10 s for `count` fake scanners to have started."""
    async with asyncio.timeout(10):
        while len(found := scanner_pids(tmp_path)) < count:
            await asyncio.sleep(0.02)
    return found


class Seen(list):
    """A mock upstream that keeps each body it is sent and answers it."""

    def __call__(self, req):
        self.append(req.content.decode())
        return response()


def sent_body(state):
    return wire.body_for(state, QuestionSet.from_wire(ROUTER))


CLEAN_DIRTY = sent_body(DIRTY).replace(TOKEN, "[REDACTED]")


@asynccontextmanager
async def scanning(pg_db, monkeypatch, handler, scanner=None):
    """A served app with a 1 s grace; yields the server, a caller token and the app."""
    async with (
        prepared(pg_db, monkeypatch, handler, scanner=scanner) as (app, token),
        served(app, grace=1) as server,
    ):
        yield server, token, app


async def open_request(server, token, body):
    return await open_raw(server.port, token, len(body), body)


async def ask(server, token, body):
    reader, writer = await open_request(server, token, body)
    status, _, answer = await read_answer(reader)
    await hang_up(writer)
    return status, json.loads(answer)


@pytest.mark.anyio
async def test_reuse_returns_recorded_answer_without_upstream_or_spend(
    pg_db, monkeypatch
):
    calls = []

    def handler(req):
        calls.append(req)
        return response()

    async with running(pg_db, monkeypatch, handler) as (client, token):
        headers = {"host": "jev.test", "authorization": "Bearer " + token}
        first = await client.post("/v1/systemone", content=request(), headers=headers)
        second = await client.post("/v1/systemone", content=request(), headers=headers)

    assert (first.status_code, second.status_code, len(calls)) == (200, 200, 1)
    assert second.headers["x-jev-reused-from"] == first.headers["x-jev-record-id"]
    assert second.headers["x-jev-record-id"] != first.headers["x-jev-record-id"]
    assert "x-typesafe-request-id" not in second.headers
    assert second.json()["usage"] == {"input_tokens": 0, "output_tokens": 0}


@pytest.mark.anyio
async def test_fresh_request_bypasses_recorded_answer(pg_db, monkeypatch):
    calls = []

    def handler(req):
        calls.append(req)
        return response()

    async with running(pg_db, monkeypatch, handler) as (client, token):
        headers = {"host": "jev.test", "authorization": "Bearer " + token}
        first = await client.post("/v1/systemone", content=request(), headers=headers)
        fresh = await client.post(
            "/v1/systemone", content=request(), headers=headers | {"X-Jev-Fresh": "1"}
        )

    assert (first.status_code, fresh.status_code, len(calls)) == (200, 200, 2)
    assert "x-jev-reused-from" not in fresh.headers


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("failure", "deadline", "expected_status", "expected_outcome", "expected_error"),
    [
        ("raise", None, 503, "error", "reuse lookup"),
        ("hang", None, 503, "error", "reuse lookup"),
        ("hang", "2", 504, "timed_out", "deadline"),
    ],
)
async def test_lookup_failure_never_sends_upstream(
    pg_db,
    monkeypatch,
    capsys,
    failure,
    deadline,
    expected_status,
    expected_outcome,
    expected_error,
):
    calls = []

    def handler(req):
        calls.append(req)
        return response()

    async def broken_lookup(conn, key):
        if failure == "raise":
            raise RuntimeError("database read failed")
        await asyncio.Event().wait()

    monkeypatch.setattr(decisions, "find_reusable", broken_lookup)
    async with scanning(pg_db, monkeypatch, handler) as (server, token, _):
        status, answer = await call(server, token, deadline)
    (row,) = await rows(pg_db)
    _, attempts = await record_detail(pg_db, row[0])
    assert (status, row[2], row[7], calls, attempts) == (
        expected_status,
        expected_outcome,
        expected_error,
        [],
        [],
    )
    assert row[3] is not None
    assert answer["error"] == ("waited too long" if deadline else "reuse lookup")
    if failure == "raise":
        assert "RuntimeError" in capsys.readouterr().err


async def held_at_the_lookup(started, sent):
    """Wait for the request to reach the lookup; it must not have been sent."""
    async with asyncio.timeout(3):
        while not (started.is_set() or sent):
            await asyncio.sleep(0.02)
    assert sent == []


@pytest.mark.anyio
async def test_leaving_during_lookup_records_scanned_body(pg_db, monkeypatch):
    started = asyncio.Event()
    calls = []

    async def waiting_lookup(conn, key):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(decisions, "find_reusable", waiting_lookup)
    async with scanning(
        pg_db, monkeypatch, lambda req: calls.append(req) or response()
    ) as (server, token, _):
        _, writer = await open_with(server, token, request(state=DIRTY))
        await held_at_the_lookup(started, calls)
        await hang_up(writer)
        await stored_rows(pg_db, 1)
        status, health_body = await health(server.port)
    (row,) = await rows(pg_db)
    _, attempts = await record_detail(pg_db, row[0])
    assert (row[2], row[7], status, health_body["abandoned"], calls, attempts) == (
        "abandoned",
        "caller disconnected",
        200,
        1,
        [],
        [],
    )
    assert row[3] is not None and row[5] > 0


@pytest.mark.anyio
async def test_shutdown_during_lookup_records_scanned_body(pg_db, monkeypatch):
    started = asyncio.Event()
    calls = []

    async def waiting_lookup(conn, key):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(decisions, "find_reusable", waiting_lookup)
    async with scanning(
        pg_db, monkeypatch, lambda req: calls.append(req) or response()
    ) as (server, token, _):
        reader, writer = await open_with(server, token, request())
        await held_at_the_lookup(started, calls)
        server.instance.should_exit = True
        status, _, body = await read_answer(reader)
        await hang_up(writer)
    (row,) = await rows(pg_db)
    _, attempts = await record_detail(pg_db, row[0])
    assert (status, json.loads(body)["error"], row[2], row[7], calls, attempts) == (
        503,
        "server stopping",
        "error",
        "server stopping",
        [],
        [],
    )
    assert row[3] is not None


@pytest.mark.anyio
async def test_deadline_expiring_during_completed_lookup_wins(pg_db, monkeypatch):
    t = Time()

    async def late_lookup(conn, key):
        t.now += 40
        return None

    monkeypatch.setattr(decisions, "find_reusable", late_lookup)
    async with timed(pg_db, monkeypatch, lambda req: response(), t) as (server, token):
        status, answer = await call(server, token, "30")
    (row,) = await rows(pg_db)
    assert (status, answer.get("error"), row[2], row[7]) == (
        504,
        "waited too long",
        "timed_out",
        "deadline",
    )
    assert row[3] is not None


@pytest.mark.anyio
async def test_deadline_expired_after_scan_prevents_reuse(pg_db, monkeypatch):
    t = Time()
    calls = []

    def handler(req):
        calls.append(req)
        return response()

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        first_status, _ = await call(server, token)
        advancing_scan(monkeypatch, t, 60)
        second_status, answer = await call(server, token, "30")
    assert first_status == 200
    assert second_status == 504
    assert answer["error"] == "waited too long"
    assert len(calls) == 1
    assert (await rows(pg_db))[-1][2] == "timed_out"


async def assert_no_questions(pg_db, record_id):
    fields, attempts = await record_detail(pg_db, record_id)
    assert (fields[:2], attempts) == ((None, None), [])


@pytest.mark.anyio
async def test_scan_cases_1_and_4_the_scrubbed_state_is_sent_and_recorded(
    pg_db, monkeypatch
):
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        status, _ = await ask(server, token, request(state=DIRTY))
    assert status == 200
    assert seen == [CLEAN_DIRTY]
    assert "[REDACTED]" in seen[0] and TOKEN not in seen[0]
    (row,) = await rows(pg_db)
    assert (row[2], row[3], row[5]) == ("answered", CLEAN_DIRTY, 1)
    async with await role_conn(pg_db, "jev_migrate") as conn:
        key, version = await (
            await conn.execute("select reuse_key,set_version from records")
        ).fetchone()
    assert key == decisions.reuse_key(CLEAN_DIRTY, pin.MODEL, version)
    assert key != decisions.reuse_key(sent_body(DIRTY), pin.MODEL, version)


@pytest.mark.anyio
async def test_scan_case_2_a_clean_state_is_sent_as_accepted(pg_db, monkeypatch):
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        status, _ = await ask(server, token, request())
    assert status == 200
    assert seen == [sent_body({"diff": "x"})]
    (row,) = await rows(pg_db)
    assert (row[3], row[5]) == (seen[0], 0)


def split_key():
    """A private key whose two halves sit in two strings of the state."""
    text = base64.b64encode(random.Random(99).randbytes(1200)).decode()
    lines = [text[i : i + 64] for i in range(0, len(text), 64)]
    return [
        "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines[:12]),
        "\n".join(lines[12:]) + "\n-----END PRIVATE KEY-----",
    ]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "reason", ["personal_path", "secret_span", "secret_question", "scan"]
)
async def test_scan_case_3_refusals(pg_db, monkeypatch, tmp_path, reason):
    scanner, status = None, 422
    body = request(state="notes/50_Personal/x.md")
    if reason == "secret_span":
        body = request(state=split_key())
    elif reason == "secret_question":
        questions = json.loads(json.dumps(ROUTER))
        questions["sec"]["instructions"] = "Does it hold " + TOKEN + " ?"
        body = request(questions=questions)
    elif reason == "scan":
        (tmp_path / "release").touch()
        scanner, status, body = holding(tmp_path, 1), 503, request()
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen, scanner) as (server, token, _):
        got, answer = await ask(server, token, body)
    (row,) = await rows(pg_db)
    assert (got, seen) == (status, [])
    assert answer["refusals"][0]["reason"] == reason
    assert answer["record_id"] == row[0]
    assert (row[2], row[3]) == ("refused", None)
    assert json.loads(row[6]) == [{"reason": reason}]
    await assert_no_questions(pg_db, row[0])
    async with await role_conn(pg_db, "jev_migrate") as conn:
        stored = await (await conn.execute("select * from question_sets")).fetchall()
    assert TOKEN not in repr(stored) + repr(row)


@pytest.mark.anyio
async def test_scan_case_5_a_caller_who_leaves_stops_the_scan(
    pg_db, monkeypatch, tmp_path
):
    seen = Seen()
    scanner = holding(tmp_path)
    async with scanning(pg_db, monkeypatch, seen, scanner) as (server, token, _):
        _, writer = await open_request(server, token, request())
        try:
            (pid,) = await scanners_started(tmp_path, 1)
            await hang_up(writer)
            async with asyncio.timeout(3):
                (row,) = await stored_rows(pg_db, 1)
            assert not process_running(pid)
            assert await health(server.port) == (
                200,
                {"status": "ok", "abandoned": 1, "upstream": "ok", "spend": "ok"},
            )
        finally:
            (tmp_path / "release").touch()
    assert (row[2], row[3], row[7]) == ("abandoned", None, "caller disconnected")
    await assert_no_questions(pg_db, row[0])
    assert seen == []


def post_scope(token):
    return {
        "type": "http",
        "method": "POST",
        "path": "/v1/systemone",
        "headers": [
            (b"host", b"jev.test"),
            (b"authorization", f"Bearer {token}".encode()),
        ],
    }


@pytest.mark.anyio
async def test_scan_case_5_a_caller_already_gone_when_the_scan_ends_is_not_sent_on(
    pg_db, monkeypatch
):
    # The scan and the disconnect are both ready at the same step of the loop.
    async def at_once(state, questions, scanner, pool=None):
        return scan.Scrubbed(state, 0)

    monkeypatch.setattr(scan, "scrub", at_once)
    incoming = iter(hang_up_messages("mid-forward", request()))
    hang = Hanging()
    sent = []

    async def receive():
        return next(incoming)

    async def send(message):
        sent.append(message)

    async with prepared(pg_db, monkeypatch, hang) as (app, token):
        await asyncio.wait_for(app(post_scope(token), receive, send), 10)
    (row,) = await rows(pg_db)
    assert (row[2], row[3], row[7]) == ("abandoned", None, "caller disconnected")
    await assert_no_questions(pg_db, row[0])
    assert (sent, hang.calls) == ([], 0)


@pytest.mark.anyio
async def test_scan_case_6_a_stop_during_the_scan_answers_503(
    pg_db, monkeypatch, tmp_path
):
    hang = Hanging()
    scanner = holding(tmp_path)
    async with scanning(pg_db, monkeypatch, hang, scanner) as (server, token, _):
        reader, writer = await open_request(server, token, request())
        try:
            (pid,) = await scanners_started(tmp_path, 1)
            assert await stop(server) < 4
            assert not process_running(pid)
            status, _, answer = await read_answer(reader)
        finally:
            (tmp_path / "release").touch()
            await hang_up(writer)
    (row,) = await rows(pg_db)
    assert (status, json.loads(answer)) == (
        503,
        {"error": "server stopping", "record_id": row[0]},
    )
    assert (row[2], row[3], row[7]) == ("error", None, "server stopping")
    await assert_no_questions(pg_db, row[0])
    assert hang.calls == 0


@pytest.mark.anyio
async def test_scan_case_6_a_stop_does_not_wait_for_a_busy_scan_thread(
    pg_db, monkeypatch
):
    release, begun = threading.Event(), asyncio.Event()

    async def busy(state, questions, scanner, pool=None):
        begun.set()
        await asyncio.get_running_loop().run_in_executor(pool, release.wait, 10)

    monkeypatch.setattr(scan, "scrub", busy)
    try:
        async with scanning(pg_db, monkeypatch, Hanging()) as (server, token, _):
            _, writer = await open_request(server, token, request())
            await settled(begun)
            assert await stop(server) < 4
            await hang_up(writer)
    finally:
        release.set()
    (row,) = await rows(pg_db)
    assert (row[2], row[3], row[7]) == ("error", None, "server stopping")


@pytest.mark.anyio
@pytest.mark.parametrize("how", ["stop", "leave"])
async def test_scan_case_7_a_cut_off_forward_records_the_scrubbed_state(
    pg_db, monkeypatch, how
):
    hang = Hanging()
    async with scanning(pg_db, monkeypatch, hang) as (server, token, _):
        _, writer = await open_request(server, token, request(state=DIRTY))
        await settled(hang.started)
        if how == "stop":
            await stop(server)
        await hang_up(writer)
        (row,) = await stored_rows(pg_db, 1)
    assert row[2] == ("error" if how == "stop" else "abandoned")
    assert (row[3], row[5]) == (CLEAN_DIRTY, 1)


@pytest.mark.anyio
async def test_scan_case_7_a_finished_answer_keeps_the_count_through_a_stop(
    pg_db, monkeypatch
):
    from jev_decision_layer import server as app_module

    original = app_module.upstream.forward
    state = {}

    async def forward(*args, **kwargs):
        (request_task,) = state["server"].instance.server_state.tasks
        asyncio.current_task().add_done_callback(lambda _: request_task.cancel())
        return await original(*args, **kwargs)

    monkeypatch.setattr(app_module.upstream, "forward", forward)
    async with scanning(pg_db, monkeypatch, Seen()) as (server, token, _):
        state["server"] = server
        status, _ = await ask(server, token, request(state=DIRTY))
        (row,) = await stored_rows(pg_db, 1)
    assert (status, row[2], row[3], row[5]) == (200, "answered", CLEAN_DIRTY, 1)


@pytest.mark.parametrize(
    "value,scanner",
    [(None, "/usr/local/bin/betterleaks"), ("/x/bl", "/x/bl")],
)
def test_scan_case_9_the_scanner_setting(monkeypatch, value, scanner):
    from jev_decision_layer.server import Settings

    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    monkeypatch.delenv("JEV_BETTERLEAKS", raising=False)
    if value is not None:
        monkeypatch.setenv("JEV_BETTERLEAKS", value)
    assert str(Settings.from_env().scanner) == scanner


@pytest.mark.parametrize("value", ["", "bin/bl"])
def test_scan_case_9_a_relative_scanner_is_refused(monkeypatch, value):
    from jev_decision_layer.server import Settings, SettingsError

    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    monkeypatch.setenv("JEV_BETTERLEAKS", value)
    with pytest.raises(SettingsError, match=r"^JEV_BETTERLEAKS$"):
        Settings.from_env()


@pytest.mark.anyio
async def test_scan_case_13_two_scans_run_at_once(pg_db, monkeypatch, tmp_path):
    body = request()
    scanner = holding(tmp_path)
    async with scanning(pg_db, monkeypatch, Seen(), scanner) as (server, token, _):
        first = await open_request(server, token, body)
        second = await open_request(server, token, body)
        try:
            await scanners_started(tmp_path, 2)
            third = await open_request(server, token, body)
            await asyncio.sleep(1)
            assert len(scanner_pids(tmp_path)) == 2
            await hang_up(first[1])
            await scanners_started(tmp_path, 3)
        finally:
            (tmp_path / "release").touch()
        for reader, writer in (second, third):
            assert (await read_answer(reader))[0] == 200
            await hang_up(writer)


@pytest.mark.anyio
async def test_scan_case_13_a_refused_scan_gives_its_slot_back(
    pg_db, monkeypatch, tmp_path
):
    (tmp_path / "release").touch()
    scanner = holding(tmp_path, 1)
    async with scanning(pg_db, monkeypatch, Seen(), scanner) as (server, token, _):
        for _ in range(3):
            assert (await ask(server, token, request()))[0] == 503
    assert len(scanner_pids(tmp_path)) == 3


@pytest.mark.anyio
async def test_scan_case_14_the_scan_leaves_the_default_pool_alone(pg_db, monkeypatch):
    async with scanning(pg_db, monkeypatch, Seen()) as (server, token, _):
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, int)
        loop._default_executor.shutdown(wait=False)
        status, _ = await ask(server, token, request())
    assert status == 200


@pytest.mark.anyio
async def test_scan_case_15_a_caller_who_leaves_while_waiting_for_a_slot(
    pg_db, monkeypatch, tmp_path
):
    body = request()
    scanner = holding(tmp_path)
    async with scanning(pg_db, monkeypatch, Seen(), scanner) as (server, token, _):
        held = [await open_request(server, token, body) for _ in range(2)]
        try:
            await scanners_started(tmp_path, 2)
            _, third = await open_request(server, token, body)
            await asyncio.sleep(1)
            await hang_up(third)
            async with asyncio.timeout(3):
                (row,) = await stored_rows(pg_db, 1)
        finally:
            (tmp_path / "release").touch()
        for reader, writer in held:
            assert (await read_answer(reader))[0] == 200
            await hang_up(writer)
    assert (row[2], row[3], row[7]) == ("abandoned", None, "caller disconnected")
    await assert_no_questions(pg_db, row[0])
    assert len(scanner_pids(tmp_path)) == 2


@pytest.mark.anyio
async def test_scan_case_15_a_stop_ends_a_request_waiting_for_a_slot(
    pg_db, monkeypatch, tmp_path
):
    body = request()
    scanner = holding(tmp_path)
    async with scanning(pg_db, monkeypatch, Seen(), scanner) as (server, token, _):
        held = [await open_request(server, token, body) for _ in range(2)]
        try:
            await scanners_started(tmp_path, 2)
            waiting = await open_request(server, token, body)
            await asyncio.sleep(1)
            assert await stop(server) < 4
        finally:
            (tmp_path / "release").touch()
        for _, writer in [*held, waiting]:
            await hang_up(writer)
    stored = await rows(pg_db)
    assert [(row[2], row[3], row[7]) for row in stored] == [
        ("error", None, "server stopping")
    ] * 3
    assert len(scanner_pids(tmp_path)) == 2


@pytest.mark.anyio
@pytest.mark.parametrize("how", ["pool-shut", "raises"])
async def test_scan_case_16_a_scan_that_raises_refuses_the_request(
    pg_db, monkeypatch, capsys, caplog, how
):
    raised = "RuntimeError"
    if how == "raises":
        raised = "ValueError"

        async def boom(state, questions, scanner, pool=None):
            raise ValueError(TOKEN)

        monkeypatch.setattr(scan, "scrub", boom)
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, app):
        # Stopping the first server shuts the app's scan pool down.
        await stop(server)
        async with served(app, grace=1) as again:
            capsys.readouterr()
            status, answer = await ask(again, token, request())
            printed = capsys.readouterr().err
    (row,) = await rows(pg_db)
    assert (status, answer["refusals"][0]["reason"]) == (503, "scan")
    assert answer["record_id"] == row[0]
    assert (row[2], row[3], seen) == ("refused", None, [])
    assert printed == f"jev: secret scan failed: {raised}\n"
    assert "Exception in ASGI application" not in caplog.text
    assert TOKEN not in printed + caplog.text + repr(row)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "where,reason", [("question", "type_not_allowed"), ("cutoffs", "bad_cutoffs")]
)
async def test_scan_case_17_a_recorded_refusal_keeps_no_caller_names(
    pg_db, monkeypatch, where, reason
):
    questions, headers = json.loads(json.dumps(ROUTER)), {}
    if where == "question":
        questions[TOKEN] = {"type": "essay"}
    else:
        headers["x-jev-cutoffs"] = json.dumps({TOKEN: [0.8, 0.2]})
    async with (
        scanning(pg_db, monkeypatch, Seen()) as (server, token, _),
        httpx.AsyncClient(trust_env=False, timeout=10) as client,
    ):
        got = await client.post(
            f"http://127.0.0.1:{server.port}/v1/systemone",
            content=request(questions=questions),
            headers={
                "host": "jev.test",
                "authorization": "Bearer " + token,
                **headers,
            },
        )
    (row,) = await rows(pg_db)
    assert got.status_code == 422
    assert row[6] == json.dumps([{"reason": reason}], separators=(",", ":"))
    assert TOKEN not in repr(row)
    if where == "question":
        assert got.json()["refusals"][0]["question"] == TOKEN


@pytest.mark.anyio
async def test_scan_case_13_cancelled_scans_do_not_stack_up_threads(pg_db, monkeypatch):
    release, running = threading.Event(), []

    def work():
        running.append(None)
        release.wait(10)

    async def busy(state, questions, scanner, pool=None):
        await asyncio.get_running_loop().run_in_executor(pool, work)
        return scan.Scrubbed(state, 0)

    monkeypatch.setattr(scan, "scrub", busy)
    async with scanning(pg_db, monkeypatch, Seen()) as (server, token, _):
        try:
            left = [await open_request(server, token, request()) for _ in range(2)]
            async with asyncio.timeout(3):
                while len(running) < 2:
                    await asyncio.sleep(0.02)
            for _, writer in left:
                await hang_up(writer)
            await stored_rows(pg_db, 2)
            reader, writer = await open_request(server, token, request())
            await asyncio.sleep(1)
            assert len(running) == 2
        finally:
            release.set()
        assert (await read_answer(reader))[0] == 200
        await hang_up(writer)


@pytest.mark.anyio
async def test_scan_case_6_a_stop_waits_for_the_cancelled_scan_to_end(
    pg_db, monkeypatch
):
    # Requirement 7: the scan has finished leaving before the stop is recorded.
    started, cleaned = asyncio.Event(), asyncio.Event()
    cleaned_at_write = []

    async def slow_to_leave(state, questions, scanner, pool=None):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.5)
            cleaned.set()

    original = decisions.write

    async def noting(conn, record):
        cleaned_at_write.append((record.error, cleaned.is_set()))
        return await original(conn, record)

    monkeypatch.setattr(scan, "scrub", slow_to_leave)
    monkeypatch.setattr(decisions, "write", noting)
    async with scanning(pg_db, monkeypatch, Hanging()) as (server, token, _):
        reader, writer = await open_request(server, token, request())
        await settled(started)
        await stop(server)
        status, _, _ = await read_answer(reader)
        await hang_up(writer)
    assert (status, cleaned_at_write) == (503, [("server stopping", True)])


@pytest.mark.anyio
async def test_scan_case_3_a_refusal_leaves_no_receive_waiting(pg_db, monkeypatch):
    # Requirement 4. uvicorn ends a waiting receive() itself once the answer is
    # sent, so the app is driven directly.
    body = request(state="notes/50_Personal/x.md")
    incoming = iter([{"type": "http.request", "body": body, "more_body": False}])
    cancelled = asyncio.Event()
    sent = []

    async def receive():
        message = next(incoming, None)
        if message is not None:
            return message
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    async def send(message):
        sent.append(message)

    async with prepared(pg_db, monkeypatch, Hanging()) as (app, token):
        await asyncio.wait_for(app(post_scope(token), receive, send), 10)
        await asyncio.wait_for(cancelled.wait(), 1)
    assert sent[0]["status"] == 422


class HeldSleep:
    """A sleep that lasts until its request is cancelled."""

    def __init__(self):
        self.began = asyncio.Event()

    async def __call__(self, seconds):
        self.began.set()
        await asyncio.Event().wait()


class ThenHanging(Hanging):
    """A 503 first, and then a call that never answers."""

    async def __call__(self, req):
        if not self.calls:
            self.calls += 1
            return response(503, b"{}")
        return await super().__call__(req)


@pytest.mark.anyio
async def test_each_request_has_its_own_attempts(pg_db, monkeypatch):
    mock = Replay(
        lambda: response(503, b"{}"),
        response,
        lambda: response(502, b"{}"),
        response,
    )
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, mock, sleep=Waits(), rand=lambda: 0.0) as (
        app,
        token,
    ):
        async with served(app, grace=1) as server:
            statuses = []
            for number in range(2):
                body = request(state={"diff": f"attempts-{number}"})
                reader, writer = await open_raw(server.port, token, len(body), body)
                statuses.append((await read_answer(reader))[0])
                await hang_up(writer)
            found = await stored_rows(pg_db, 2)
    attempts = [(await record_detail(pg_db, row[0]))[1] for row in found]
    assert statuses == [200, 200]
    assert attempts == [
        [(503, "upstream status 503"), (200, None)],
        [(502, "upstream status 502"), (200, None)],
    ]


@pytest.mark.anyio
async def test_the_app_hands_its_sleep_jitter_and_clock_to_the_retries(
    pg_db, monkeypatch
):
    now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
    dated = {"retry-after": "Thu, 24 Dec 2026 12:00:10 GMT"}
    mock = Replay(
        lambda: response(503, b"{}", headers=dated),
        lambda: response(503, b"{}"),
        response,
    )
    waits = Waits()
    body, _, _ = accepted_request()
    async with prepared(
        pg_db, monkeypatch, mock, sleep=waits, rand=lambda: 0.0, clock=lambda: now
    ) as (app, token):
        async with served(app, grace=1) as server:
            reader, writer = await open_raw(server.port, token, len(body), body)
            status, _, _ = await read_answer(reader)
            await hang_up(writer)
    assert (status, waits) == (200, [10, 1])


@pytest.mark.anyio
@pytest.mark.parametrize("how", ["caller", "stop"])
@pytest.mark.parametrize("during", ["wait", "attempt"])
async def test_a_retrying_request_cut_off_keeps_its_attempts(
    pg_db, monkeypatch, how, during
):
    if during == "wait":
        sleep, mock = HeldSleep(), Replay(lambda: response(503, b"{}"))
        reached = sleep.began
    else:
        sleep, mock = Waits(), ThenHanging()
        reached = mock.started
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, mock, sleep=sleep, rand=lambda: 0.0) as (
        app,
        token,
    ):
        async with served(app, grace=1) as server:
            _, writer = await open_raw(server.port, token, len(body), body)
            await settled(reached)
            if how == "stop":
                await stop(server)
            await hang_up(writer)
            found = await stored_rows(pg_db, 1)
    outcome, error = {
        "caller": ("abandoned", "caller disconnected"),
        "stop": ("error", "server stopping"),
    }[how]
    cut = [(None, error)] if during == "attempt" else []
    assert len(found) == 1
    assert (found[0][2], found[0][7]) == (outcome, error)
    _, attempts = await record_detail(pg_db, found[0][0])
    assert attempts == [(503, "upstream status 503"), *cut]
    assert all(
        0 <= seconds < 5 for _, seconds in await attempt_times(pg_db, found[0][0])
    )


# Slice 04a2: the caller's deadline and the outage on the health check.

DEADLINE = "x-jev-deadline-seconds"
TOO_LONG = "waited too long"


class Time:
    """The server's injected clocks. `waits` holds the sleeps, which move both."""

    WALL = datetime(2026, 12, 30, 17, 0, 0, 750000, tzinfo=timezone.utc)

    def __init__(self, overshoot=0, still=False):
        self.now = 0.0
        self.reads = 0
        self.waits = []
        self.overshoot = overshoot
        self.still = still

    def monotonic(self):
        self.reads += 1
        return self.now

    def clock(self):
        return self.WALL + timedelta(seconds=self.now)

    async def sleep(self, seconds):
        self.waits.append(seconds)
        assert len(self.waits) < 500, "the loop never ends"
        if not self.still:
            self.now += seconds + self.overshoot
        await asyncio.sleep(0)

    def options(self):
        return {
            "sleep": self.sleep,
            "rand": lambda: 0,
            "clock": self.clock,
            "monotonic": self.monotonic,
        }


@asynccontextmanager
async def timed(pg_db, monkeypatch, handler, t, scanner=None, host="jev.test"):
    async with (
        prepared(
            pg_db,
            monkeypatch,
            handler,
            host=host,
            scanner=scanner,
            **t.options(),
        ) as (app, token),
        served(app, grace=1) as server,
    ):
        yield server, token


async def open_with(server, token, body, headers=(), send=None):
    """A raw caller with extra header lines; `send` limits how much body it sends."""
    reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
    lines = [
        "POST /v1/systemone HTTP/1.1",
        "Host: jev.test",
        f"Authorization: Bearer {token}",
        f"Content-Length: {len(body)}",
        *(f"{name}: {value}" for name, value in headers),
    ]
    head = "\r\n".join(lines) + "\r\n\r\n"
    writer.write(head.encode() + (body if send is None else body[:send]))
    await writer.drain()
    return reader, writer


async def call(server, token, deadline=None, body=None, headers=()):
    extra = [*headers] if deadline is None else [(DEADLINE, deadline), *headers]
    reader, writer = await open_with(server, token, body or request(), extra)
    try:
        status, _, answer = await read_answer(reader)
    finally:
        await hang_up(writer)
    return status, json.loads(answer)


async def newest(pg_db):
    """The newest record's row, and each of its attempts as (status, error)."""
    row = (await rows(pg_db))[-1]
    _, attempts = await record_detail(pg_db, row[0])
    return row, attempts


async def assert_waited_too_long(pg_db, got, attempts):
    status, answer = got
    row, found = await newest(pg_db)
    assert (status, answer) == (504, {"error": TOO_LONG, "record_id": row[0]})
    assert (row[2], row[7]) == ("timed_out", "deadline")
    assert len(found) == attempts, found
    return row, found


async def assert_timed_out_unsent(pg_db, got):
    """A deadline that passed before the scan ended: no body and no questions."""
    row, _ = await assert_waited_too_long(pg_db, got, 0)
    assert (row[3], row[8]) == (None, None)
    await assert_no_questions(pg_db, row[0])


def answers_with(status, body=None):
    return lambda req: response(status, body or b"{}")


@pytest.mark.anyio
async def test_deadline_1_header_values(pg_db, monkeypatch):
    seen, t = Seen(), Time()
    async with timed(pg_db, monkeypatch, seen, t) as (server, token):
        for good in ("25", "3600"):
            assert (
                await call(server, token, good, body=request(state={"diff": good}))
            )[0] == 200, good
        assert (await call(server, token, "1", body=request(state={"diff": "one"})))[
            0
        ] != 422
        sent = len(seen)
        bad = ["0", "3601", "025", "+5", "2.5", "2 5", "9" * 5000, ""]
        cases = [[(DEADLINE, value)] for value in bad]
        cases.append([(DEADLINE, "25"), (DEADLINE, "25")])
        for headers in cases:
            status, answer = await call(server, token, headers=headers)
            assert status == 422, (headers, answer)
            assert [r["reason"] for r in answer["refusals"]] == ["deadline"]
            row, _ = await newest(pg_db)
            assert (row[2], row[6]) == ("refused", '[{"reason":"deadline"}]')
        assert len(seen) == sent
        cutoffs = json.dumps({"sec": [0.8, 0.2]})
        got = await call(
            server,
            token,
            "25",
            body=request(state={"diff": "cutoffs"}),
            headers=[("x-jev-cutoffs", cutoffs)],
        )
        assert got[0] == 200
        row, _ = await newest(pg_db)
        assert (row[2], row[4]) == ("answered", True)


@pytest.mark.anyio
async def test_deadline_2_the_loop_stops_before_a_wait_that_would_pass(
    pg_db, monkeypatch
):
    t = Time()
    async with timed(pg_db, monkeypatch, answers_with(503), t) as (server, token):
        await assert_waited_too_long(pg_db, await call(server, token, "30"), 6)
        assert t.waits == [0.5, 1, 2, 4, 8]

        t.waits.clear()
        body, reads = request(), t.reads
        reader, writer = await open_with(
            server, token, body, [(DEADLINE, "30")], send=10
        )
        async with asyncio.timeout(5):
            while t.reads == reads:
                await asyncio.sleep(0.01)
        await asyncio.sleep(0.3)
        t.now += 20
        writer.write(body[10:])
        status, _, answer = await read_answer(reader)
        await hang_up(writer)
        await assert_waited_too_long(pg_db, (status, json.loads(answer)), 5)
        assert t.waits == [0.5, 1, 2, 4]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("deadline", "waits"), [("5", [1, 2]), ("3", [1])], ids=["passes", "ends-on-it"]
)
async def test_deadline_3_a_limited_failure_stops_early(
    pg_db, monkeypatch, deadline, waits
):
    t = Time()
    handler = answers_with(502, b'{"why":"last"}')
    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        got = await call(server, token, deadline)
        row, _ = await assert_waited_too_long(pg_db, got, len(waits) + 1)
    assert t.waits == waits
    assert row[8] == '{"why":"last"}'
    async with await role_conn(pg_db, "jev_migrate") as conn:
        cursor = await conn.execute("select request_id from records")
        assert await cursor.fetchall() == [(REQUEST_ID,)]


class StopsMidBody(httpx.AsyncByteStream):
    def __init__(self):
        self.cancelled = asyncio.Event()

    async def __aiter__(self):
        yield b'{"half":'
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled.set()
            raise


@pytest.mark.anyio
@pytest.mark.parametrize("where", ["no-reply", "mid-reply"])
async def test_deadline_4_a_hanging_attempt_is_cut_off(pg_db, monkeypatch, where):
    if where == "no-reply":
        handler = Hanging()
        cancelled = handler.cancelled
    else:
        stream = StopsMidBody()
        cancelled = stream.cancelled

        def handler(req):
            return response(stream=stream)

    async with timed(pg_db, monkeypatch, handler, Time()) as (server, token):
        async with asyncio.timeout(6):
            got = await call(server, token, "3")
        row, attempts = await assert_waited_too_long(pg_db, got, 1)
        assert cancelled.is_set()
    assert attempts == [(None, "deadline")]
    assert row[8] is None and row[3] is not None


@pytest.mark.anyio
async def test_deadline_4_a_later_attempt_is_cut_at_the_same_deadline(
    pg_db, monkeypatch
):
    t, began = Time(), []

    async def handler(req):
        if not began:
            began.append(time.monotonic())
            t.now += 2
            return response(503, b"{}")
        await asyncio.Event().wait()

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        async with asyncio.timeout(10):
            got = await call(server, token, "4")
        took = time.monotonic() - began[0]
        _, attempts = await assert_waited_too_long(pg_db, got, 2)
    assert attempts == [(503, "upstream status 503"), (None, "deadline")]
    assert took < 3


class Closes(httpx.AsyncByteStream):
    """A reply read in full whose connection then closes late, or fails to."""

    def __init__(self, body, t, late=0, error=None):
        self.body, self.t, self.late, self.error = body, t, late, error

    async def __aiter__(self):
        yield self.body

    async def aclose(self):
        if self.late:
            self.t.now += self.late
            await asyncio.sleep(self.late)
        if self.error:
            raise self.error


@pytest.mark.anyio
async def test_deadline_4_a_late_close_keeps_the_reply(pg_db, monkeypatch):
    t, replies = Time(), [(200, GOOD), (503, b'{"busy":1}')]

    def handler(req):
        status, body = replies.pop(0)
        return response(status, stream=Closes(body, t, late=4))

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        status, answer = await call(server, token, "3")
        assert (status, answer) == (200, json.loads(GOOD))
        got = await call(server, token, "3", body=request(state={"diff": "late-close"}))
        row, attempts = await assert_waited_too_long(pg_db, got, 1)
    assert attempts == [(503, "upstream status 503")]
    assert row[8] == '{"busy":1}'


@pytest.mark.anyio
@pytest.mark.parametrize("deadline", [None, "30"])
@pytest.mark.parametrize("error", [httpx.ReadError("x"), OSError("x")])
async def test_deadline_4_a_failed_close_keeps_the_reply(
    pg_db, monkeypatch, capsys, deadline, error
):
    t, replies = Time(), [200, 503, 200]

    def handler(req):
        status = replies.pop(0)
        body = GOOD if status == 200 else b"{}"
        return response(status, stream=Closes(body, t, error=error))

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        assert (
            await call(
                server, token, deadline, body=request(state={"diff": "first-close"})
            )
        )[0] == 200
        assert replies == [503, 200]
        assert (
            await call(
                server, token, deadline, body=request(state={"diff": "second-close"})
            )
        )[0] == 200
        _, attempts = await newest(pg_db)
    assert attempts == [(503, "upstream status 503"), (200, None)]
    assert type(error).__name__ in capsys.readouterr().err


def advancing_scan(monkeypatch, t, seconds):
    """The real scan, after which the injected clock has moved on."""
    real = scan.scrub

    async def scrub(*args):
        result = await real(*args)
        t.now += seconds
        return result

    monkeypatch.setattr(scan, "scrub", scrub)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("first", "sent"),
    [(1.01, 1), (1.0, 2), (0.99, 2)],
    ids=["leaves-0.49", "leaves-0.50", "leaves-0.51"],
)
async def test_deadline_4_a_wait_needs_half_a_second_left(
    pg_db, monkeypatch, first, sent
):
    t, calls = Time(), []

    def handler(req):
        calls.append(req)
        if len(calls) == 1:
            t.now += first
            return response(503, b"{}")
        return response()

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        status, _ = await call(server, token, "2")
    assert (status, len(calls)) == ((200, 2) if sent == 2 else (504, 1))
    # The wait that would leave too little is never slept.
    assert t.waits == ([0.5] if sent == 2 else [])


@pytest.mark.anyio
async def test_deadline_4_nothing_is_sent_with_no_time_left(pg_db, monkeypatch):
    t, calls = Time(overshoot=5), []

    def handler(req):
        calls.append(req)
        return response(503, b"{}")

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        got = await call(server, token, "3")
        await assert_waited_too_long(pg_db, got, 1)
        assert len(calls) == 1

        advancing_scan(monkeypatch, t, 2.7)
        got = await call(server, token, "3")
        await assert_waited_too_long(pg_db, got, 0)
        assert len(calls) == 1


@pytest.mark.anyio
async def test_deadline_5_no_header_no_504(pg_db, monkeypatch):
    t, calls = Time(), []

    def handler(req):
        calls.append(req)
        t.now += 3600
        return response(503, b"{}") if len(calls) <= 10 else response()

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        assert (await call(server, token))[0] == 200
    assert len(calls) == 11


@pytest.mark.anyio
async def test_deadline_5_timeout_response_names_its_record(pg_db, monkeypatch):
    t = Time()
    async with timed(pg_db, monkeypatch, answers_with(503), t) as (server, token):
        reader, writer = await open_with(server, token, request(), [(DEADLINE, "1")])
        try:
            status, headers, body = await read_answer(reader)
        finally:
            await hang_up(writer)
    row, _ = await newest(pg_db)
    assert status == 504
    assert json.loads(body) == {"error": TOO_LONG, "record_id": row[0]}
    assert headers["x-jev-record-id"] == str(row[0])


class Upstream:
    """A mock upstream that answers as `status` says until told otherwise."""

    def __init__(self):
        self.status = 502
        self.body = b"{}"

    def __call__(self, req):
        if self.status == 200:
            return response()
        return response(self.status, self.body)


@asynccontextmanager
async def outage(pg_db, monkeypatch):
    """A server whose waits take no time, and a way to make one call at a minute."""
    t, upstream_ = Time(still=True), Upstream()
    async with timed(pg_db, monkeypatch, upstream_, t) as (server, token):
        calls = 0

        async def at(minutes, status=502, body=b"{}"):
            nonlocal calls
            calls += 1
            t.now = minutes * 60
            upstream_.status, upstream_.body = status, body
            await call(server, token, body=request(state={"diff": f"outage-{calls}"}))
            return await said(server)

        async def said(server=server):
            status, answer = await health(server.port)
            assert status == 200
            return answer["upstream"]

        yield at, said, t


# The wall clock starts at .75 of a second, so these whole seconds are truncated.
def failing(minutes):
    wall = Time.WALL + timedelta(minutes=minutes)
    return "failing since " + wall.replace(microsecond=0).isoformat()


@pytest.mark.anyio
async def test_deadline_6_the_outage_shows_after_15_minutes(pg_db, monkeypatch):
    async with outage(pg_db, monkeypatch) as (at, said, t):
        assert await said() == "ok"
        for minutes in (0, 4, 8, 12, 14, 15 - 1 / 60):
            assert await at(minutes) == "ok", minutes
        assert await at(15) == "failing since 2026-12-30T17:00:00+00:00"
        t.now = 35 * 60
        assert await said() == failing(0)
        assert await at(36, 200) == "ok"


@pytest.mark.anyio
async def test_deadline_6_outage_time_is_utc_in_another_local_zone(pg_db, monkeypatch):
    with local_zone("Pacific/Kiritimati"):
        async with outage(pg_db, monkeypatch) as (at, said, _):
            for minutes in (0, 5, 10):
                assert await at(minutes) == "ok"
            assert await at(15) == "failing since 2026-12-30T17:00:00+00:00"


@pytest.mark.anyio
async def test_deadline_6_a_long_gap_starts_a_new_streak(pg_db, monkeypatch):
    async with outage(pg_db, monkeypatch) as (at, said, t):
        assert await at(0) == "ok"
        t.now = 20 * 60
        assert await said() == "ok"
        second = 9 * 60
        for minutes in (second, second + 5, second + 10):
            assert await at(minutes) == "ok"
        assert await at(second + 15) == failing(second)
        # A gap of five minutes and a second after a reported streak.
        assert await at(second + 20 + 1 / 60) == "ok"


@pytest.mark.anyio
async def test_deadline_6_gaps_of_five_minutes_are_one_streak(pg_db, monkeypatch):
    async with outage(pg_db, monkeypatch) as (at, _, _):
        for minutes in (0, 5, 10):
            assert await at(minutes) == "ok"
        assert await at(15) == failing(0)


@pytest.mark.anyio
async def test_deadline_10_an_unfinished_request_already_shows(pg_db, monkeypatch):
    t, calls, blocked = Time(still=True), [], asyncio.Event()

    async def handler(req):
        calls.append(req)
        if len(calls) == 5:
            blocked.set()
            await asyncio.Event().wait()
        t.now += 300
        return response(503, b"{}")

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        _, writer = await open_with(server, token, request())
        await settled(blocked)
        assert (await health(server.port))[1]["upstream"] == failing(5)
        await hang_up(writer)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("ran", "leaves", "shows"),
    [(5.0, False, True), (4.9, False, False), (5.0, True, False)],
    ids=["ran-5s", "ran-4.9s", "caller-left"],
)
async def test_deadline_10_a_cut_off_attempt(pg_db, monkeypatch, ran, leaves, shows):
    t, hang = Time(still=True), asyncio.Event()

    async def handler(req):
        if t.now < 896:
            return response(502, b"{}")
        t.now += ran
        hang.set()
        await asyncio.Event().wait()

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        for minutes in (0, 5, 10, 11):
            t.now = minutes * 60
            assert (await call(server, token))[0] == 502
        # A counted attempt ends past the 15th minute, whether it ran 4.9 or 5 s.
        t.now = 896
        deadline = [(DEADLINE, "30" if leaves else "6")]
        reader, writer = await open_with(server, token, request(), deadline)
        await settled(hang)
        if leaves:
            await hang_up(writer)
            await stored_rows(pg_db, 5)
        else:
            assert (await read_answer(reader))[0] == 504
            await hang_up(writer)
        said = (await health(server.port))[1]["upstream"]
    assert said == (failing(0) if shows else "ok")


@pytest.mark.anyio
async def test_deadline_10_refusals_that_no_request_can_fix(pg_db, monkeypatch):
    async with outage(pg_db, monkeypatch) as (at, _, _):
        start = 0
        for status, body in ((401, b"{}"), (402, b"{}"), (403, b"{}"), (400, UNKNOWN)):
            assert await at(start, status, body) == "ok"
            assert await at(start + 20, status, body) == failing(start), status
            assert await at(start + 21, 200) == "ok"
            start += 100


@pytest.mark.anyio
async def test_deadline_10_other_answers_neither_end_nor_bridge(pg_db, monkeypatch):
    async with outage(pg_db, monkeypatch) as (at, _, _):
        await at(0)
        await at(4, 422)
        await at(5)
        await at(9, 400)
        await at(10)
        await at(14, 201, b"not a reply")
        assert await at(15) == failing(0)
        assert await at(16, 200) == "ok"
        for other, status in ((420, 422), (430, 400), (440, 201)):
            await at(other)
            await at(other + 4, status)
            assert await at(other + 8) == "ok"
        for minutes in (453, 458):
            await at(minutes)
        assert await at(463) == failing(448)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("first", "second", "shows"),
    [(401, 402, True), (401, 502, False), (502, 401, False)],
)
async def test_deadline_10_only_two_refusals_bridge_a_gap(
    pg_db, monkeypatch, first, second, shows
):
    async with outage(pg_db, monkeypatch) as (at, _, _):
        await at(0, first)
        assert await at(9 * 60, second) == (failing(0) if shows else "ok")


def held_scans(monkeypatch):
    """Scans that never finish, and the event set as each begins."""
    began = []

    async def scrub(*args):
        began.append(args)
        await asyncio.Event().wait()

    monkeypatch.setattr(scan, "scrub", scrub)
    return began


@pytest.mark.anyio
async def test_deadline_7_half_a_body(pg_db, monkeypatch):
    seen = Seen()
    async with timed(pg_db, monkeypatch, seen, Time()) as (server, token):
        reader, writer = await open_with(
            server, token, request(), [(DEADLINE, "1")], send=20
        )
        async with asyncio.timeout(3):
            status, _, answer = await read_answer(reader)
        await hang_up(writer)
        await assert_timed_out_unsent(pg_db, (status, json.loads(answer)))
    assert seen == []


@pytest.mark.anyio
async def test_deadline_7_a_body_that_never_pauses(pg_db, monkeypatch):
    seen, body = Seen(), request()
    async with timed(pg_db, monkeypatch, seen, Time()) as (server, token):
        reader, writer = await open_with(server, token, body, [(DEADLINE, "1")], send=1)

        async def dribble():
            for byte in body[1:40]:
                await asyncio.sleep(0.1)
                writer.write(bytes([byte]))

        sending = asyncio.create_task(dribble())
        try:
            async with asyncio.timeout(3):
                status, _, answer = await read_answer(reader)
        finally:
            sending.cancel()
        await hang_up(writer)
        await assert_timed_out_unsent(pg_db, (status, json.loads(answer)))
    assert seen == []


@pytest.mark.anyio
async def test_deadline_7_and_9_held_scans_end_and_free_their_places(
    pg_db, monkeypatch, tmp_path
):
    seen = Seen()
    scanner = holding(tmp_path)
    async with timed(pg_db, monkeypatch, seen, Time(), scanner) as (server, token):
        async with asyncio.timeout(3):
            both = await asyncio.gather(
                call(server, token, "1"), call(server, token, "1")
            )
        assert [status for status, _ in both] == [504, 504]
        pids = scanner_pids(tmp_path)
        assert len(pids) == 2 and not any(map(process_running, pids))
        for row in await rows(pg_db):
            assert (row[2], row[3]) == ("timed_out", None)
        (tmp_path / "release").touch()
        async with asyncio.timeout(10):
            assert (await call(server, token, "8"))[0] == 200
    assert len(seen) == 1


@pytest.mark.anyio
async def test_deadline_7_waiting_for_a_scan_place(pg_db, monkeypatch):
    seen, began = Seen(), held_scans(monkeypatch)
    async with timed(pg_db, monkeypatch, seen, Time()) as (server, token):
        held = [await open_with(server, token, request()) for _ in range(2)]
        async with asyncio.timeout(5):
            while len(began) < 2:
                await asyncio.sleep(0.01)
        async with asyncio.timeout(3):
            got = await call(server, token, "1")
        await assert_timed_out_unsent(pg_db, got)
        assert len(began) == 2
        for _, writer in held:
            await hang_up(writer)
    assert seen == []


@pytest.mark.anyio
async def test_deadline_7_the_scan_gets_only_what_the_body_left(pg_db, monkeypatch):
    t = Time()
    held_scans(monkeypatch)
    async with timed(pg_db, monkeypatch, Seen(), t) as (server, token):
        body, reads = request(), t.reads
        reader, writer = await open_with(
            server, token, body, [(DEADLINE, "3")], send=10
        )
        async with asyncio.timeout(5):
            while t.reads == reads:
                await asyncio.sleep(0.01)
        await asyncio.sleep(0.3)
        t.now += 2
        writer.write(body[10:])
        async with asyncio.timeout(2.5):
            status, _, answer = await read_answer(reader)
        await hang_up(writer)
        await assert_timed_out_unsent(pg_db, (status, json.loads(answer)))


@pytest.mark.anyio
async def test_deadline_7_passed_when_the_scan_ends(pg_db, monkeypatch):
    seen, t = Seen(), Time()
    advancing_scan(monkeypatch, t, 60)
    cutoffs = [("x-jev-cutoffs", json.dumps({"sec": [0.8, 0.2]}))]
    async with timed(pg_db, monkeypatch, seen, t) as (server, token):
        got = await call(
            server, token, "30", body=request(state=DIRTY), headers=cutoffs
        )
        row, _ = await assert_waited_too_long(pg_db, got, 0)
        fields, _ = await record_detail(pg_db, row[0])
    assert (row[3], row[4], row[5]) == (CLEAN_DIRTY, True, 1)
    assert fields[1] == pin.MODEL
    assert seen == []


@pytest.mark.anyio
@pytest.mark.parametrize("where", ["mid-body", "mid-scan", "mid-forward"])
async def test_deadline_8_a_caller_who_leaves(pg_db, monkeypatch, tmp_path, where):
    hang = Hanging()
    scanner = holding(tmp_path) if where == "mid-scan" else None
    async with timed(pg_db, monkeypatch, hang, Time(), scanner) as (server, token):
        body = request()
        send = 10 if where == "mid-body" else None
        _, writer = await open_with(server, token, body, [(DEADLINE, "30")], send)
        if where == "mid-scan":
            await scanners_started(tmp_path, 1)
        elif where == "mid-forward":
            await settled(hang.started)
        else:
            await asyncio.sleep(0.3)
        await hang_up(writer)
        (row,) = await stored_rows(pg_db, 1)
    assert (row[2], row[7]) == ("abandoned", "caller disconnected")


@pytest.mark.anyio
async def test_deadline_8_a_stop_while_waiting(pg_db, monkeypatch):
    hang = Hanging()
    async with timed(pg_db, monkeypatch, hang, Time()) as (server, token):
        reader, writer = await open_with(server, token, request(), [(DEADLINE, "30")])
        await settled(hang.started)
        server.instance.should_exit = True
        status, _, answer = await read_answer(reader)
        await hang_up(writer)
    assert (status, json.loads(answer)["error"]) == (503, "server stopping")


@pytest.mark.anyio
async def test_deadline_8_a_known_refusal_and_an_arrived_answer_win(pg_db, monkeypatch):
    t, calls = Time(), []

    def handler(req):
        calls.append(req)
        t.now += 60
        return response()

    async with timed(pg_db, monkeypatch, handler, t) as (server, token):
        assert (
            await call(
                server, token, "30", body=request(state={"diff": "first-answer"})
            )
        )[0] == 200

        real = decisions.write

        async def slow_write(*args):
            t.now += 60
            return await real(*args)

        monkeypatch.setattr(decisions, "write", slow_write)
        assert (
            await call(
                server, token, "30", body=request(state={"diff": "second-answer"})
            )
        )[0] == 200
        monkeypatch.setattr(decisions, "write", real)

        advancing_scan(monkeypatch, t, 60)
        questions = json.loads(json.dumps(ROUTER))
        questions["sec"]["instructions"] = "Is " + TOKEN + " fine?"
        status, answer = await call(
            server, token, "30", body=request(questions=questions)
        )
    assert (status, answer["refusals"][0]["reason"]) == (422, "secret_question")
    assert len(calls) == 2


def driven(app, token, deadline, receive):
    """Call the app itself, so that a case decides what each receive does."""
    scope = post_scope(token)
    scope["headers"].append((DEADLINE.encode(), deadline))
    sent = []

    async def send(message):
        sent.append(message)

    return app(scope, receive, send), sent


@pytest.mark.anyio
@pytest.mark.parametrize("where", ["mid-body", "mid-scan"])
async def test_deadline_8_a_caller_leaving_as_the_deadline_fires(
    pg_db, monkeypatch, where
):
    held_scans(monkeypatch)
    messages = hang_up_messages(where, request())
    t = Time()

    async def receive():
        message = messages.pop(0)
        if message["type"] == "http.disconnect":
            # Blocking the loop makes the deadline and this message ready together.
            time.sleep(1.2)
            t.now += 1.2
        return message

    async with prepared(pg_db, monkeypatch, Seen(), **t.options()) as (app, token):
        running_, sent = driven(app, token, b"1", receive)
        await asyncio.wait_for(running_, 10)
    (row,) = await rows(pg_db)
    assert (row[2], sent) == ("abandoned", [])


@pytest.mark.anyio
@pytest.mark.parametrize("ends", ["refused", "scanned"])
async def test_deadline_8_a_scan_ending_as_the_deadline_fires(pg_db, monkeypatch, ends):
    t = Time()

    async def scrub(state, questions, scanner, pool=None):
        time.sleep(1.2)
        t.now += 1.2
        if ends == "refused":
            return intake.request_refusal(422, "secret_span")
        return scan.Scrubbed(state, 0)

    monkeypatch.setattr(scan, "scrub", scrub)
    seen = Seen()
    async with timed(pg_db, monkeypatch, seen, t) as (server, token):
        status, _ = await call(server, token, "1")
        row, attempts = await newest(pg_db)
    if ends == "refused":
        assert (status, row[2]) == (422, "refused")
    else:
        assert (status, row[2], attempts) == (504, "timed_out", [])
        assert row[3] is not None
    assert seen == []


@pytest.mark.anyio
async def test_deadline_11_the_real_gate_hears_the_server(pg_db, monkeypatch):
    hang = Hanging()
    async with timed(pg_db, monkeypatch, hang, Time(), host="127.0.0.1") as (
        server,
        token,
    ):
        environment = {
            **os.environ,
            "JEV_GATE_URL": f"http://127.0.0.1:{server.port}",
            "JEV_GATE_TOKEN": token,
            "JEV_GATE_DEADLINE": "4",
        }
        gate_ = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            "from jev_decision_layer.gate import main; main()",
            env=environment,
            stdin=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        payload = json.dumps({"tool_input": {"command": "true"}}).encode()
        async with asyncio.timeout(15):
            _, err = await gate_.communicate(payload)
        (row,) = await stored_rows(pg_db, 1)
    assert (gate_.returncode, err.decode()) == (
        2,
        "jev-gate: Jev unavailable, retry later\n",
    )
    assert row[2] == "timed_out"


@pytest.mark.anyio
async def test_deadline_8_a_caller_leaving_as_the_loop_gives_up(pg_db, monkeypatch):
    t, gone, sent = Time(), asyncio.Event(), []
    first = [{"type": "http.request", "body": request(), "more_body": False}]

    async def receive():
        if first:
            return first.pop()
        await gone.wait()
        return {"type": "http.disconnect"}

    def handler(req):
        # The caller leaves in the step in which too little time is left to try again.
        gone.set()
        t.now += 0.8
        return response(503, b"{}")

    async with prepared(pg_db, monkeypatch, handler, **t.options()) as (app, token):
        scope = post_scope(token)
        scope["headers"].append((DEADLINE.encode(), b"1"))

        async def send(message):
            sent.append(message)

        await asyncio.wait_for(app(scope, receive, send), 10)
    row, attempts = await newest(pg_db)
    assert (row[2], row[7], sent) == ("abandoned", "caller disconnected", [])
    assert attempts == [(503, "upstream status 503")]


# Slice 04c: which answers are reused, and what a reused or cut-off record holds.

CUTOFFS = [("X-Jev-Cutoffs", '{"sec":[0.9,0.1]}')]
FRESH = [("X-Jev-Fresh", "1")]


async def reuse_records(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        cursor = await conn.execute(
            "select r.*, (select count(*) from attempts a where a.record_id=r.id)"
            " as attempted from records r order by r.id"
        )
        names = [column.name for column in cursor.description]
        return [dict(zip(names, row)) for row in await cursor.fetchall()]


async def exchange(server, token, body=None, headers=()):
    reader, writer = await open_with(server, token, body or request(), headers)
    try:
        status, got, answer = await read_answer(reader)
    finally:
        await hang_up(writer)
    return status, got, json.loads(answer)


def good_reply(without_kind=False, **kind):
    """The good reply with its Choice's confidence replaced, or left out."""
    content = json.loads(GOOD)
    if without_kind:
        del content["answers"]["kind"]
    else:
        del content["answers"]["kind"]["confidence"]
        content["answers"]["kind"].update(kind)
    return json.dumps(content).encode()


@pytest.mark.anyio
async def test_a_body_with_a_secret_is_reused_by_its_scanned_key(pg_db, monkeypatch):
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        for _ in range(2):
            status, _, _ = await exchange(server, token, request(state=DIRTY))
            assert status == 200
    first, copy = await reuse_records(pg_db)
    assert len(seen) == 1
    assert (copy["outcome"], copy["reused_from"]) == ("reused", first["id"])
    assert copy["body"] == first["body"] == CLEAN_DIRTY


@pytest.mark.anyio
async def test_another_question_set_is_not_reused(pg_db, monkeypatch):
    other = json.loads(json.dumps(ROUTER))
    other["sec"]["instructions"] = "Is anything here about security?"
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        for questions in (ROUTER, other):
            status, _, _ = await exchange(server, token, request(questions=questions))
            assert status == 200
    assert len(seen) == 2


@pytest.mark.anyio
async def test_an_error_is_not_reused(pg_db, monkeypatch):
    replies = [response(401, b"{}"), response()]
    async with scanning(pg_db, monkeypatch, lambda req: replies.pop(0)) as (
        server,
        token,
        _,
    ):
        statuses = [(await exchange(server, token))[0] for _ in range(2)]
    assert (statuses, replies) == ([502, 200], [])


@pytest.mark.anyio
@pytest.mark.parametrize(
    "values", [["yes"], [""], ["1", "1"]], ids=["yes", "empty", "twice"]
)
async def test_a_bad_fresh_header_is_refused_unsent(pg_db, monkeypatch, values):
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        status, _, answer = await exchange(
            server, token, headers=[("X-Jev-Fresh", value) for value in values]
        )
    assert status == 422
    assert [each["reason"] for each in answer["refusals"]] == ["fresh"]
    assert seen == []


@pytest.mark.anyio
@pytest.mark.parametrize("purged", [False, True], ids=["kept", "purged"])
async def test_the_reused_reply_is_the_stored_answer(pg_db, monkeypatch, purged):
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        await exchange(server, token)
        if purged:
            async with await role_conn(pg_db, "jev_migrate") as conn:
                await conn.execute(
                    "update records set body=null, raw_reply=null, purged_at=now()"
                )
        status, _, answer = await exchange(server, token)
    expected = json.loads(GOOD)
    expected["usage"] = {"input_tokens": 0, "output_tokens": 0}
    assert (status, answer, len(seen)) == (200, expected, 1)
    wire.check_reply(json.dumps(answer).encode(), QuestionSet.from_wire(ROUTER))


@pytest.mark.anyio
async def test_a_reused_answer_passes_the_spend_cap(pg_db, monkeypatch):
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        await exchange(server, token)
        async with await role_conn(pg_db, "jev_migrate") as conn:
            await conn.execute("update spend_days set cost_usd = 5")
        again = await exchange(server, token)
        other = await exchange(server, token, request(state={"diff": "another"}))
    assert (again[0], other[0], len(seen)) == (200, 402, 1)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "confidence",
    [{}, {"confidence": "high"}, {"confidence": 1.5}, {"confidence": None}],
    ids=["none", "word", "over", "null"],
)
async def test_an_incomplete_reply_is_given_but_not_reused(
    pg_db, monkeypatch, confidence
):
    body, calls = good_reply(**confidence), []

    def handler(req):
        calls.append(req)
        return response(body=body)

    async with scanning(pg_db, monkeypatch, handler) as (server, token, _):
        got = [await exchange(server, token) for _ in range(2)]
    assert [(status, answer) for status, _, answer in got] == [
        (200, json.loads(body))
    ] * 2
    assert [row["outcome"] for row in await reuse_records(pg_db)] == ["answered"] * 2
    assert len(calls) == 2


@pytest.mark.anyio
async def test_an_older_incomplete_record_does_not_stop_reuse(pg_db, monkeypatch):
    calls = []

    def handler(req):
        calls.append(req)
        return response(body=good_reply()) if len(calls) == 1 else response()

    async with scanning(pg_db, monkeypatch, handler) as (server, token, _):
        for _ in range(3):
            assert (await exchange(server, token))[0] == 200
    found = await reuse_records(pg_db)
    assert [row["reused_from"] for row in found] == [None, None, found[1]["id"]]
    assert len(calls) == 2


@pytest.mark.anyio
async def test_a_set_of_only_nouls_is_reused(pg_db, monkeypatch):
    nouls = {name: each for name, each in ROUTER.items() if name != "kind"}
    calls = []

    def handler(req):
        calls.append(req)
        return response(body=good_reply(without_kind=True))

    async with scanning(pg_db, monkeypatch, handler) as (server, token, _):
        for _ in range(2):
            status, _, _ = await exchange(server, token, request(questions=nouls))
            assert status == 200
    assert len(calls) == 1


@pytest.mark.anyio
async def test_the_first_answer_stays_the_one_reused(pg_db, monkeypatch):
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        for headers in ((), FRESH, (), ()):
            assert (await exchange(server, token, headers=headers))[0] == 200
    found = await reuse_records(pg_db)
    first = found[0]["id"]
    assert [row["reused_from"] for row in found] == [None, None, first, first]
    assert len(seen) == 2


@pytest.mark.anyio
async def test_a_reused_record_belongs_to_its_own_caller(pg_db, monkeypatch):
    seen = Seen()
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        async with await role_conn(pg_db, "jev_migrate") as conn:
            other = await callers.add(conn, "tool-two")
        await exchange(server, token, request(state=DIRTY))
        status, got, _ = await exchange(server, other, request(state=DIRTY), CUTOFFS)
        async with await role_conn(pg_db, "jev_runtime") as conn:
            decided = await decisions.record_decision(
                conn, int(got["x-jev-record-id"]), "tool-two", "go"
            )
    first, copy = await reuse_records(pg_db)
    assert (status, decided, len(seen)) == (200, True, 1)
    assert int(got["x-jev-record-id"]) == copy["id"]
    assert (copy["caller"], copy["outcome"]) == ("tool-two", "reused")
    assert copy["replacements"] == first["replacements"] > 0
    assert (copy["cutoffs_named"], first["cutoffs_named"]) == (True, False)
    assert copy["cutoffs"]["sec"] == [0.9, 0.1]
    assert copy["model_answered"] == first["model_answered"] == pin.MODEL
    assert copy["answers"] == first["answers"]
    assert copy["set_version"] == first["set_version"]


@pytest.mark.anyio
async def test_an_outage_does_not_stop_reuse(pg_db, monkeypatch):
    calls = []

    def handler(req):
        calls.append(req)
        return response() if len(calls) == 1 else response(401, b"{}")

    async with scanning(pg_db, monkeypatch, handler) as (server, token, _):
        await exchange(server, token)
        down = await exchange(server, token, request(state={"diff": "another"}))
        before = await health(server.port)
        again = await exchange(server, token)
        after = await health(server.port)
    assert (down[0], again[0], len(calls)) == (502, 200, 2)
    assert before == after


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("cause", "outcome", "error", "status", "logged"),
    [
        ("raise", "error", "reuse lookup", 503, "RuntimeError"),
        ("hang", "error", "reuse lookup", 503, "TimeoutError"),
        ("deadline", "timed_out", "deadline", 504, None),
        ("leave", "abandoned", "caller disconnected", None, None),
        ("stop", "error", "server stopping", 503, None),
    ],
)
async def test_a_cut_lookup_keeps_the_scanned_request(
    pg_db, monkeypatch, capsys, cause, outcome, error, status, logged
):
    started, seen = asyncio.Event(), Seen()
    real = decisions.find_reusable
    working = False

    async def lookup(conn, key):
        if working:
            return await real(conn, key)
        started.set()
        if cause == "raise":
            raise RuntimeError("database read failed")
        await asyncio.Event().wait()

    monkeypatch.setattr(decisions, "find_reusable", lookup)
    headers = [*CUTOFFS]
    if cause == "deadline":
        headers.append((DEADLINE, "2"))
    async with scanning(pg_db, monkeypatch, seen) as (server, token, _):
        reader, writer = await open_with(server, token, request(state=DIRTY), headers)
        await held_at_the_lookup(started, seen)
        if cause == "leave":
            await hang_up(writer)
            # Well before the lookup's own 5 s limit.
            await asyncio.wait_for(stored_rows(pg_db, 1), 3)
        else:
            if cause == "stop":
                server.instance.should_exit = True
            # A 2 s deadline ends the lookup before its own 5 s limit does.
            got, _, _ = await asyncio.wait_for(
                read_answer(reader), 4 if cause == "deadline" else 8
            )
            await hang_up(writer)
            assert got == status
        (row,) = await reuse_records(pg_db)
        said = capsys.readouterr().err
        if cause != "stop":
            working = True
            after = await exchange(server, token)
            assert after[0] == 200
    assert (row["outcome"], row["error"], row["attempted"]) == (outcome, error, 0)
    assert (row["body"], row["replacements"] > 0) == (CLEAN_DIRTY, True)
    assert (row["model_sent"], row["cutoffs_named"]) == (pin.MODEL, True)
    assert row["set_version"] == QuestionSet.from_wire(ROUTER).version
    assert row["cutoffs"]["sec"] == [0.9, 0.1]
    assert len(seen) == (0 if cause == "stop" else 1)
    if logged:
        assert f"jev: reuse lookup failed: {logged}\n" in said
    else:
        assert "reuse lookup" not in said


@pytest.mark.anyio
@pytest.mark.parametrize("taken", [30, 40], ids=["reached", "passed"])
async def test_an_answer_found_after_the_deadline_is_not_used(
    pg_db, monkeypatch, taken
):
    t, seen = Time(), Seen()
    real = decisions.find_reusable
    late = False

    async def lookup(conn, key):
        found = await real(conn, key)
        if late:
            t.now += taken
        return found

    monkeypatch.setattr(decisions, "find_reusable", lookup)
    async with timed(pg_db, monkeypatch, seen, t) as (server, token):
        assert (await call(server, token))[0] == 200
        late = True
        status, answer = await call(server, token, "30")
    assert (status, answer.get("error"), len(seen)) == (504, "waited too long", 1)
    assert (await rows(pg_db))[-1][2] == "timed_out"


@pytest.mark.anyio
async def test_a_reused_answer_neither_ends_nor_starts_an_outage(pg_db, monkeypatch):
    t, upstream_ = Time(still=True), Upstream()
    asked = request(state={"diff": "asked before"})
    async with timed(pg_db, monkeypatch, upstream_, t) as (server, token):

        async def ask_at(minutes, body, status=502):
            t.now = minutes * 60
            upstream_.status, upstream_.body = status, b"{}"
            got, _ = await call(server, token, body=body)
            _, said = await health(server.port)
            return got, said["upstream"]

        def another(minutes):
            return request(state={"diff": f"another at {minutes}"})

        assert await ask_at(0, asked, 200) == (200, "ok")
        # Reused answers every five minutes don't begin a streak of failures.
        for minutes in (0, 5, 10):
            assert await ask_at(minutes, asked) == (200, "ok"), minutes
        assert await ask_at(15, another(15)) == (502, "ok")

        for minutes in (20, 25):
            assert await ask_at(minutes, another(minutes)) == (502, "ok")
        assert await ask_at(30, another(30)) == (502, failing(15))
        # Nor does one end the outage that real failures have reported.
        assert await ask_at(31, asked) == (200, failing(15))


@pytest.mark.anyio
async def test_a_reused_answer_does_not_wait_for_a_place(pg_db, monkeypatch):
    held, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def handler(req):
        calls.append(req)
        if len(calls) > 1:
            held.set()
            await release.wait()
        return response()

    async with (
        prepared(pg_db, monkeypatch, handler, settings={"in_flight": 1}) as (app, token),
        served(app, grace=1) as server,
    ):
        assert (await call(server, token))[0] == 200
        other = request(state={"diff": "holds the only place"})
        holding_reader, holding_writer = await open_with(server, token, other)
        await asyncio.wait_for(held.wait(), 8)
        again = asyncio.create_task(call(server, token))
        done, _ = await asyncio.wait({again}, timeout=8)
        release.set()
        status, _ = await again
        assert (await read_answer(holding_reader))[0] == 200
        await hang_up(holding_writer)
    assert (bool(done), status, len(calls)) == (True, 200, 2)
