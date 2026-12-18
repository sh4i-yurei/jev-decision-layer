"""Live ASGI request and durable-record contract for slice 03b3."""

import asyncio
import json
import os
import tempfile
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest
import uvicorn

from conftest import role_conn
from jev_decision_layer import callers, intake, pin, schema, upstream
from test_intake import request
from test_upstream import GOOD, REQUEST_ID, UNKNOWN, response


KEY = "sk-marker-03b3-example"


@asynccontextmanager
async def prepared(
    pg_db, monkeypatch, handler, caller_name="tool-one", host="jev.test"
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
                server.Settings(host, KEY, 8470, "127.0.0.1"), upstream_client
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
    assert seen[0].content == accepted.body.encode()
    assert str(seen[0].url) == pin.ENDPOINT
    assert seen[0].headers["authorization"] == "Bearer " + KEY
    assert token not in seen[0].headers["authorization"]
    stored = await rows(pg_db)
    assert len(stored) == 1
    assert stored[0][0] == int(answer.headers["x-jev-record-id"])
    assert stored[0][1:6] == ("tool-one", "answered", accepted.body, False, 0)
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
        lambda _: (_ for _ in ()).throw(httpx.ConnectError("offline")),
    ]
    for handler, status, expected in zip(
        handlers, (410, 502), ("model_retired", "upstream ConnectError")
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
            {"status": "ok", "abandoned": 0},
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
    return body, accepted.body, accepted.questions.version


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
            assert await health(server.port) == (200, {"status": "ok", "abandoned": 1})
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
            assert await health(server.port) == (200, {"status": "ok", "abandoned": 1})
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
            assert await health(again.port) == (200, {"status": "ok", "abandoned": 0})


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

    async def forward(*args):
        (request_task,) = state["server"].instance.server_state.tasks
        asyncio.current_task().add_done_callback(lambda _: request_task.cancel())
        state["forwarded"] = await original(*args)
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
    # Requirement 4: built exactly as the normal path builds it, which stores
    # no replacements.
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


def hang_up_messages(where, body):
    """The ASGI messages of a caller who leaves mid-body or mid-forward."""
    if where == "mid-body":
        first = {"type": "http.request", "body": body[:10], "more_body": True}
    else:
        first = {"type": "http.request", "body": body, "more_body": False}
    return [first, {"type": "http.disconnect"}]


@pytest.mark.anyio
@pytest.mark.parametrize("where", ["mid-body", "mid-forward"])
async def test_stop_during_an_abandoned_write_sends_the_gone_caller_nothing(
    pg_db, monkeypatch, where
):
    # Requirements 2 and 3: a caller who leaves is sent nothing, even when a
    # stop cancels the handler while the abandoned record is still being
    # written. uvicorn drops a send to a closed connection without a trace, so
    # the case drives the app as an ASGI server would and records every send.
    began, release = held_writes(monkeypatch)
    body, _, _ = accepted_request()
    incoming = iter(hang_up_messages(where, body))
    sent = []

    async def receive():
        return next(incoming)

    async def send(message):
        sent.append(message)

    async with prepared(pg_db, monkeypatch, Hanging()) as (app, token):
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
@pytest.mark.parametrize("where", ["mid-body", "mid-forward"])
async def test_each_hang_up_counts_once_and_logs_no_error(
    pg_db, monkeypatch, caplog, where
):
    # Requirements 2, 3 and 6: every caller who leaves adds one to the count
    # /healthz reports, and leaving is an ordinary end, not an application error.
    hang = Hanging()
    body, _, _ = accepted_request()
    async with prepared(pg_db, monkeypatch, hang) as (app, token):
        async with served(app, grace=1) as server:
            for count in (1, 2):
                hang.started.clear()
                if where == "mid-body":
                    _, writer = await open_raw(server.port, token, len(body), body[:10])
                else:
                    _, writer = await open_raw(server.port, token, len(body), body)
                    await settled(hang.started)
                await hang_up(writer)
                await stored_rows(pg_db, count)
            assert await health(server.port) == (200, {"status": "ok", "abandoned": 2})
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
