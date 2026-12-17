"""Live ASGI request and durable-record contract for slice 03b3."""

import asyncio
import json
import os
from contextlib import asynccontextmanager

import httpx
import pytest
import uvicorn

from conftest import role_conn
from jev_decision_layer import callers, intake, pin, schema, upstream
from test_intake import request
from test_upstream import GOOD, REQUEST_ID, UNKNOWN, response


KEY = "sk-marker-03b3-example"


@asynccontextmanager
async def running(pg_db, monkeypatch, handler, caller_name="tool-one", host="jev.test"):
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
        app = server.make_app(
            server.Settings(host, KEY, 8470, "127.0.0.1"), upstream_client
        )
        instance = uvicorn.Server(
            uvicorn.Config(app, port=0, http="h11", lifespan="on", log_config=None)
        )
        task = asyncio.create_task(instance.serve())
        try:
            async with asyncio.timeout(10):
                while not instance.started:
                    await asyncio.sleep(0.01)
            port = instance.servers[0].sockets[0].getsockname()[1]
            async with httpx.AsyncClient(
                base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=10
            ) as client:
                yield client, token
        finally:
            instance.should_exit = True
            await asyncio.wait_for(task, 10)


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

    for name in ("JEV_HOST", "TYPESAFE_API_KEY", "JEV_PORT", "JEV_BIND"):
        monkeypatch.delenv(name, raising=False)
    for host in (None, ""):
        if host is not None:
            monkeypatch.setenv("JEV_HOST", host)
        with pytest.raises(SettingsError, match="JEV_HOST"):
            Settings.from_env()
    monkeypatch.setenv("JEV_HOST", "jev.test")
    for key in ("", "sk-marker é", "sk marker"):
        monkeypatch.setenv("TYPESAFE_API_KEY", key)
        with pytest.raises(SettingsError, match="TYPESAFE_API_KEY") as exc:
            Settings.from_env()
        assert key not in str(exc.value) if key else True
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    for port in ("x", "70000", "١"):
        monkeypatch.setenv("JEV_PORT", port)
        with pytest.raises(SettingsError, match="JEV_PORT"):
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
    with pytest.raises(SettingsError, match="JEV_PORT"):
        Settings.from_env()


@pytest.mark.parametrize("port", ("1", "65535"))
def test_case_20_valid_port_boundaries(monkeypatch, port):
    from jev_decision_layer.server import Settings

    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    monkeypatch.setenv("JEV_PORT", port)
    assert Settings.from_env().port == int(port)
