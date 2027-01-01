"""Slice 02c command behavior against local PostgreSQL servers."""

import asyncio
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import threading
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from importlib.metadata import distribution
from pathlib import Path
from types import SimpleNamespace

import anyio
import httpx
import psycopg
import pytest
import uvicorn

import pg_archive
from conftest import fresh_database, role_conn
from jev_decision_layer import callers, schema
from jev_decision_layer.decisions import write
from test_decisions import answered
from test_server import (
    Hanging,
    accepted_request,
    hang_up,
    open_raw,
    read_answer,
    rows,
)


def command(argv):
    from jev_decision_layer import cli

    return cli.main(argv)


@pytest.fixture
def cli_env(monkeypatch, pg_db):
    for name in tuple(os.environ):
        if name.startswith("PG"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("PGHOST", pg_db["host"])
    monkeypatch.setenv("PGDATABASE", pg_db["dbname"])
    monkeypatch.setenv("PGUSER", "jev_migrate")
    return pg_db


async def run(argv):
    return await anyio.to_thread.run_sync(command, argv)


def test_the_package_installs_one_command():
    scripts = distribution("jev-decision-layer").entry_points.select(
        group="console_scripts"
    )
    assert {script.name: script.value for script in scripts} == {
        "jev": "jev_decision_layer.cli:main"
    }


def output(capsys, expected_out, expected_err=""):
    actual = capsys.readouterr()
    assert actual.out == expected_out
    assert actual.err == expected_err


@pytest.mark.anyio
async def test_case_1_migrate_new_and_current(cli_env, capsys):
    assert await run(["migrate"]) == 0
    output(capsys, "applied 3 migrations\n")
    async with await role_conn(cli_env, "jev_migrate") as conn:
        rows = await (
            await conn.execute("select version from schema_migrations order by version")
        ).fetchall()
    assert rows == [(1,), (2,), (3,)]
    assert await run(["migrate"]) == 0
    output(capsys, "applied 0 migrations\n")


@pytest.mark.anyio
async def test_case_2_check_current_as_readers_and_last_version(
    cli_env, pg_host, monkeypatch, capsys
):
    assert await run(["migrate"]) == 0
    capsys.readouterr()
    for role in ("jev_runtime", "jev_read"):
        monkeypatch.setenv("PGUSER", role)
        assert await run(["check-schema"]) == 0
        output(capsys, "schema current at version 3\n")
    monkeypatch.setenv("PGUSER", "jev_migrate")
    migrations = schema.load_migrations()
    renumbered = [migrations[0], replace(migrations[1], version=3)]
    monkeypatch.setattr(schema, "load_migrations", lambda: renumbered)
    with fresh_database(pg_host) as numbered_db:
        monkeypatch.setenv("PGDATABASE", numbered_db["dbname"])
        assert await run(["migrate"]) == 0
        capsys.readouterr()
        monkeypatch.setenv("PGUSER", "jev_read")
        assert await run(["check-schema"]) == 0
        output(capsys, "schema current at version 3\n")
        monkeypatch.setenv("PGDATABASE", cli_env["dbname"])


@pytest.mark.anyio
async def test_case_3_check_behind_and_missing(cli_env, monkeypatch, capsys):
    async with await role_conn(cli_env, "jev_migrate") as conn:
        assert await schema.migrate(conn, schema.load_migrations()[:1]) == 1
    monkeypatch.setenv("PGUSER", "jev_runtime")
    assert await run(["check-schema"]) == 4
    output(capsys, "", "jev: schema behind: 2, 3\n")
    monkeypatch.setenv("PGUSER", "jev_migrate")
    async with await role_conn(cli_env, "jev_migrate") as conn:
        await conn.execute("drop table schema_migrations")
    monkeypatch.setenv("PGUSER", "jev_runtime")
    assert await run(["check-schema"]) == 4
    output(capsys, "", "jev: schema missing\n")


@pytest.mark.anyio
async def test_case_4_migrate_rejects_changed_sql(cli_env, monkeypatch, capsys):
    assert await run(["migrate"]) == 0
    capsys.readouterr()
    migrations = schema.load_migrations()
    monkeypatch.setattr(
        schema,
        "load_migrations",
        lambda: [replace(migrations[0], sql="select 1"), migrations[1]],
    )
    assert await run(["migrate"]) == 4
    output(capsys, "", "jev: schema changed: 1\n")
    async with await role_conn(cli_env, "jev_migrate") as conn:
        rows = await (
            await conn.execute("select version from schema_migrations order by version")
        ).fetchall()
    assert rows == [(1,), (2,), (3,)]


async def old_and_new(cli_env):
    async with await role_conn(cli_env, "jev_migrate") as conn:
        old = await write(
            conn, answered(received_at=datetime.now(timezone.utc) - timedelta(days=91))
        )
        fresh = await write(conn, answered(received_at=datetime.now(timezone.utc)))
    return old, fresh


@pytest.mark.anyio
async def test_case_5_purge_commits_and_is_idempotent(cli_env, capsys):
    assert await run(["migrate"]) == 0
    capsys.readouterr()
    old, fresh = await old_and_new(cli_env)
    assert await run(["purge"]) == 0
    output(capsys, "cleared 1 records\n")
    async with await role_conn(cli_env, "jev_read") as conn:
        rows = await (
            await conn.execute(
                "select id, body, raw_reply, purged_at from records where id in (%s,%s) order by id",
                (old, fresh),
            )
        ).fetchall()
    assert (
        rows[0][0] == old
        and rows[0][1] is None
        and rows[0][2] is None
        and rows[0][3] is not None
    )
    assert (
        rows[1][0] == fresh
        and rows[1][1] is not None
        and rows[1][2] is not None
        and rows[1][3] is None
    )
    assert await run(["purge"]) == 0
    output(capsys, "cleared 0 records\n")


@pytest.mark.anyio
async def test_case_6_purge_needs_owner(cli_env, monkeypatch, capsys):
    assert await run(["migrate"]) == 0
    capsys.readouterr()
    old, _ = await old_and_new(cli_env)
    monkeypatch.setenv("PGUSER", "jev_runtime")
    assert await run(["purge"]) == 3
    actual = capsys.readouterr()
    assert actual.out == ""
    assert actual.err.startswith("jev: database error: InsufficientPrivilege: ")
    async with await role_conn(cli_env, "jev_migrate") as conn:
        body = await (
            await conn.execute("select body from records where id = %s", (old,))
        ).fetchone()
    assert body[0] is not None


def timed_command(argv, deadline):
    result = []
    thread = threading.Thread(target=lambda: result.append(command(argv)), daemon=True)
    thread.start()
    thread.join(deadline)
    assert not thread.is_alive(), "command outlived its deadline"
    return result[0]


def no_reply_server():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    stopped = threading.Event()

    def accept():
        while not stopped.is_set():
            listener.settimeout(0.2)
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            with connection:
                stopped.wait(30)

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    return listener.getsockname()[1], stopped, listener, thread


@pytest.mark.anyio
async def test_case_7_connection_errors(cli_env, monkeypatch, capsys, tmp_path):
    bindir = pg_archive.bindir()
    root = tmp_path / "auth"
    data, sock = root / "data", root / "sock"
    sock.mkdir(parents=True)
    password_file = root / "password"
    password_file.write_text("correct-test-password\n")
    subprocess.run(
        [
            bindir / "initdb",
            "-D",
            data,
            "-U",
            "postgres",
            "--auth=scram-sha-256",
            "--pwfile",
            password_file,
            "--no-sync",
        ],
        check=True,
        capture_output=True,
    )
    password_file.unlink()
    subprocess.run(
        [
            bindir / "pg_ctl",
            "-D",
            data,
            "-l",
            root / "server.log",
            "-w",
            "-o",
            f"-k {sock} -c listen_addresses=''",
            "start",
        ],
        check=True,
        capture_output=True,
    )
    try:
        marker = "s3cr3t-marker-02c"
        monkeypatch.setenv("PGHOST", str(sock))
        monkeypatch.setenv("PGDATABASE", "postgres")
        monkeypatch.setenv("PGUSER", "postgres")
        monkeypatch.setenv("PGPASSWORD", marker)
        assert await run(["migrate"]) == 3
        actual = capsys.readouterr()
        assert actual.out == ""
        assert actual.err.startswith("jev: database error: OperationalError: ")
        assert marker not in actual.err
    finally:
        subprocess.run(
            [bindir / "pg_ctl", "-D", data, "-m", "immediate", "-w", "stop"],
            check=False,
            capture_output=True,
        )
    monkeypatch.delenv("PGPASSWORD")
    monkeypatch.setenv("PGHOST", str(tmp_path / "no-socket"))
    assert await run(["migrate"]) == 3
    actual = capsys.readouterr()
    assert actual.out == ""
    assert actual.err.startswith("jev: database error: OperationalError: ")
    assert actual.err.count("\n") == 1
    port, stopped, listener, thread = no_reply_server()
    try:
        monkeypatch.setenv("PGHOST", "127.0.0.1")
        monkeypatch.setenv("PGPORT", str(port))
        monkeypatch.setenv("PGCONNECT_TIMEOUT", "2")
        before = __import__("time").monotonic()
        assert timed_command(["migrate"], 8) == 3
        assert __import__("time").monotonic() - before < 6
        actual = capsys.readouterr()
        assert actual.out == ""
        assert actual.err.startswith("jev: database error: ConnectionTimeout: ")
        monkeypatch.delenv("PGCONNECT_TIMEOUT")
        before = __import__("time").monotonic()
        assert timed_command(["migrate"], 25) == 3
        elapsed = __import__("time").monotonic() - before
        assert 9 <= elapsed < 10.8
        actual = capsys.readouterr()
        assert actual.out == ""
        assert actual.err.startswith("jev: database error: ConnectionTimeout: ")
    finally:
        stopped.set()
        listener.close()
        thread.join(timeout=2)
        monkeypatch.delenv("PGPORT")
        monkeypatch.setenv("PGHOST", cli_env["host"])
        monkeypatch.setenv("PGDATABASE", cli_env["dbname"])
        monkeypatch.setenv("PGUSER", "jev_migrate")


@pytest.mark.anyio
async def test_case_7b_lock_timeout(cli_env, monkeypatch, capsys):
    async with await role_conn(cli_env, "jev_migrate") as holder:
        await holder.execute("select pg_advisory_lock(7406002)")
        try:
            monkeypatch.setenv("PGOPTIONS", "-c lock_timeout=1s")
            before = __import__("time").monotonic()
            assert await run(["migrate"]) == 3
            assert __import__("time").monotonic() - before < 10
            actual = capsys.readouterr()
            assert actual.out == ""
            assert actual.err.startswith("jev: database error: LockNotAvailable: ")
        finally:
            await holder.execute("select pg_advisory_unlock(7406002)")


def test_case_8_usage(monkeypatch, capsys):
    for name in tuple(os.environ):
        if name.startswith("PG"):
            monkeypatch.delenv(name)
    for argv in ([], ["label"], ["migrate", "--host", "x"]):
        with pytest.raises(SystemExit) as exc:
            command(argv)
        assert exc.value.code == 2
        actual = capsys.readouterr()
        assert actual.out == ""
        assert actual.err.startswith("usage: jev ")
    with pytest.raises(SystemExit) as exc:
        command(["--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    for name in ("migrate", "check-schema", "purge", "measure"):
        assert name in help_text
    assert "label" not in help_text and "serve" in help_text
    assert help_text.startswith("usage: jev ")


@pytest.mark.anyio
async def test_check_schema_prints_last_of_three_migrations(
    cli_env, monkeypatch, capsys
):
    migrations = schema.load_migrations()
    third = schema.Migration(4, "noop", "select 1")
    monkeypatch.setattr(schema, "load_migrations", lambda: [*migrations, third])
    assert await run(["migrate"]) == 0
    output(capsys, "applied 4 migrations\n")
    monkeypatch.setenv("PGUSER", "jev_read")
    assert await run(["check-schema"]) == 0
    output(capsys, "schema current at version 4\n")


@pytest.mark.anyio
async def test_schema_error_lists_multiple_versions(cli_env, monkeypatch, capsys):
    async def behind(_conn):
        raise schema.SchemaError("behind", [2, 3])

    monkeypatch.setattr(schema, "check_schema", behind)
    assert await run(["check-schema"]) == 4
    output(capsys, "", "jev: schema behind: 2, 3\n")


def test_database_error_prints_first_line(monkeypatch, capsys):
    async def broken_connect(*_args, **_kwargs):
        raise psycopg.OperationalError("first line\nsecond line")

    monkeypatch.setattr(psycopg.AsyncConnection, "connect", broken_connect)
    assert command(["migrate"]) == 3
    output(capsys, "", "jev: database error: OperationalError: first line\n")


@pytest.mark.anyio
async def test_case_9_installed_script(cli_env):
    script = Path(sys.executable).parent / "jev"
    assert script.exists()
    result = subprocess.run([script, "--help"], capture_output=True, text=True)
    assert result.returncode == 0
    assert all(
        name in result.stdout
        for name in ("migrate", "check-schema", "purge", "measure")
    )
    async with await role_conn(cli_env, "jev_migrate") as conn:
        await schema.migrate(conn)
    env = os.environ.copy()
    env["PGUSER"] = "jev_read"
    result = subprocess.run(
        [script, "check-schema"], capture_output=True, text=True, env=env
    )
    assert result.returncode == 0
    assert result.stdout == "schema current at version 3\n"
    assert result.stderr == ""


def exit_status(argv):
    """The command's exit status, whether it returns it or argparse exits with it."""
    try:
        return command(argv)
    except SystemExit as exc:
        return exc.code


async def run_status(argv):
    return await anyio.to_thread.run_sync(exit_status, argv)


@pytest.fixture
def serve_env(cli_env, monkeypatch, betterleaks):
    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", "sk-marker-03b4-example")
    for name in (
        "TYPESAFE_API_KEY_FILE",
        "JEV_PORT",
        "JEV_BIND",
        "JEV_GRACE_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("JEV_BETTERLEAKS", str(betterleaks))
    return cli_env


@pytest.fixture
def constructed(monkeypatch):
    """Every uvicorn.Server built while the test runs."""
    built = []
    real = uvicorn.Server

    class Recording(real):
        def __init__(self, config):
            super().__init__(config)
            built.append(self)

    monkeypatch.setattr(uvicorn, "Server", Recording)
    return built


async def refused_serve(constructed):
    """`jev serve`'s exit status where it must refuse before it starts a server.

    A build that starts one anyway serves until it is told to stop, so the wait is
    bounded: once a server is built, or after 10 seconds, it is stopped and the test
    fails instead of hanging.
    """
    serving = asyncio.create_task(run_status(["serve"]))
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 10
    while not (serving.done() or constructed) and loop.time() < deadline:
        await asyncio.sleep(0.01)
    if not serving.done():
        for instance in constructed:
            instance.should_exit = True
        await asyncio.wait({serving}, timeout=10)
        pytest.fail("jev serve started a server instead of refusing")
    return serving.result()


@pytest.mark.anyio
async def test_key_file_6_serve_names_the_file_setting(
    serve_env, monkeypatch, tmp_path, capsys, constructed
):
    path = tmp_path / "key"
    path.write_text("sk-marker-03f two words")
    monkeypatch.delenv("TYPESAFE_API_KEY")
    monkeypatch.setenv("TYPESAFE_API_KEY_FILE", str(path))
    assert await refused_serve(constructed) == 2
    output(capsys, "", "jev: setting TYPESAFE_API_KEY_FILE is missing or invalid\n")
    assert constructed == []


@pytest.mark.anyio
async def test_case_25_serve_refuses_before_it_binds(
    serve_env, monkeypatch, capsys, constructed
):
    with monkeypatch.context() as unreachable:
        unreachable.delenv("JEV_HOST")
        unreachable.setenv("PGPORT", "1")
        assert await refused_serve(constructed) == 2
        output(capsys, "", "jev: setting JEV_HOST is missing or invalid\n")
    monkeypatch.setenv("TYPESAFE_API_KEY", "sk-marker-03b4 x")
    assert await refused_serve(constructed) == 2
    output(capsys, "", "jev: setting TYPESAFE_API_KEY is missing or invalid\n")
    monkeypatch.setenv("TYPESAFE_API_KEY", "sk-marker-03b4-example")
    for grace in ("0", "16", "x"):
        monkeypatch.setenv("JEV_GRACE_SECONDS", grace)
        assert await refused_serve(constructed) == 2
        output(capsys, "", "jev: setting JEV_GRACE_SECONDS is missing or invalid\n")
    monkeypatch.delenv("JEV_GRACE_SECONDS")
    with monkeypatch.context() as scanner:
        for path in ("", "bin/bl"):
            scanner.setenv("JEV_BETTERLEAKS", path)
            assert await refused_serve(constructed) == 2
            output(capsys, "", "jev: setting JEV_BETTERLEAKS is missing or invalid\n")
    async with await role_conn(serve_env, "jev_migrate") as conn:
        assert await schema.migrate(conn, schema.load_migrations()[:2]) == 2
    assert await refused_serve(constructed) == 4
    output(capsys, "", "jev: schema behind: 3\n")
    assert constructed == []


def scanner_refusal(path):
    return f"jev: scanner {path} is missing or not the pinned build\n"


@pytest.mark.anyio
@pytest.mark.parametrize(
    "kind", ["missing", "directory", "not-executable", "not-readable", "wrong-hash"]
)
async def test_scan_case_10_serve_refuses_an_unpinned_scanner(
    serve_env, monkeypatch, capsys, constructed, betterleaks, tmp_path, kind
):
    path = tmp_path / "bl"
    if kind == "directory":
        path.mkdir()
    elif kind == "wrong-hash":
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
    elif kind != "missing":
        shutil.copy(betterleaks, path)
        path.chmod(0o644 if kind == "not-executable" else 0o111)
    async with await role_conn(serve_env, "jev_migrate") as conn:
        await schema.migrate(conn)
    monkeypatch.setenv("PGUSER", "jev_runtime")
    monkeypatch.setenv("JEV_PORT", str(free_port()))
    monkeypatch.setenv("JEV_BETTERLEAKS", str(path))
    assert await refused_serve(constructed) == 5
    output(capsys, "", scanner_refusal(path))
    assert constructed == []


@pytest.mark.anyio
async def test_scan_case_11_the_scanner_is_checked_before_the_database(
    serve_env, monkeypatch, capsys, constructed, tmp_path
):
    path = tmp_path / "none"
    with monkeypatch.context() as unreachable:
        unreachable.setenv("PGHOST", "127.0.0.1")
        unreachable.setenv("PGPORT", "1")
        unreachable.setenv("JEV_BETTERLEAKS", str(path))
        assert await refused_serve(constructed) == 5
    output(capsys, "", scanner_refusal(path))
    assert constructed == []


def free_port():
    """A port free on every IPv4 address when probed, so a refused connect means
    nothing is listening there rather than that something else holds the port."""
    with socket.socket() as probe:
        probe.bind(("0.0.0.0", 0))
        return probe.getsockname()[1]


async def runtime_connections(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        found = await (
            await conn.execute(
                "select count(*) from pg_stat_activity where usename='jev_runtime' and datname=%s",
                (pg_db["dbname"],),
            )
        ).fetchone()
    return found[0]


@asynccontextmanager
async def jev_serve(monkeypatch, constructed):
    """`jev serve` running in a thread, yielding its task and port once it has started.

    The free port is found by binding port 0 and closing the socket, which leaves a
    small race, so a failed bind is retried once with a new port. uvicorn's default log
    config replaces the handlers of its three loggers for the rest of the process, so
    they are saved first and restored on the way out, and a server still running then
    is stopped.
    """
    names = ("uvicorn", "uvicorn.error", "uvicorn.access")
    saved = {
        name: (
            list(logging.getLogger(name).handlers),
            logging.getLogger(name).level,
            logging.getLogger(name).propagate,
        )
        for name in names
    }
    serving = None
    try:
        for attempt in (1, 2):
            port = free_port()
            monkeypatch.setenv("JEV_PORT", str(port))
            serving = asyncio.create_task(run_status(["serve"]))
            async with asyncio.timeout(10):
                while not (constructed and constructed[-1].started):
                    if serving.done():
                        break
                    await asyncio.sleep(0.01)
            if not serving.done():
                break
            status = serving.result()
            if attempt == 2 or status != uvicorn.config.STARTUP_FAILURE:
                pytest.fail(f"jev serve exited {status} before it started")
        yield SimpleNamespace(task=serving, port=port)
    finally:
        if serving is not None and not serving.done():
            for instance in constructed:
                instance.should_exit = True
            await asyncio.wait({serving}, timeout=10)
        for name, (handlers, level, propagate) in saved.items():
            logger = logging.getLogger(name)
            logger.handlers[:] = handlers
            logger.setLevel(level)
            logger.propagate = propagate


@pytest.mark.anyio
async def test_case_26_serve_runs(serve_env, monkeypatch, capfd, constructed):
    assert await run(["migrate"]) == 0
    async with await role_conn(serve_env, "jev_migrate") as conn:
        await callers.add(conn, "tool-one")
    monkeypatch.setenv("PGUSER", "jev_runtime")
    monkeypatch.setenv("JEV_BIND", "127.0.0.1")
    async with jev_serve(monkeypatch, constructed) as serving:
        async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
            got = await client.get(f"http://127.0.0.1:{serving.port}/healthz")
        assert (got.status_code, got.json()) == (
            200,
            {"status": "ok", "abandoned": 0, "upstream": "ok", "spend": "ok"},
        )
        assert "server" not in got.headers
        async with asyncio.timeout(5):
            while await runtime_connections(serve_env):
                await asyncio.sleep(0.05)
        captured = capfd.readouterr()
        assert "/healthz" not in captured.out + captured.err
        constructed[-1].should_exit = True
        assert await asyncio.wait_for(serving.task, 10) == 0


@pytest.mark.anyio
async def test_serve_listens_only_on_jev_bind(serve_env, monkeypatch, constructed):
    """Requirement 7.3: uvicorn binds `settings.bind` and nothing else."""
    assert await run(["migrate"]) == 0
    monkeypatch.setenv("PGUSER", "jev_runtime")
    monkeypatch.setenv("JEV_BIND", "127.0.0.2")
    async with jev_serve(monkeypatch, constructed) as serving:
        async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
            got = await client.get(f"http://127.0.0.2:{serving.port}/healthz")
        assert (got.status_code, got.json()) == (
            200,
            {"status": "ok", "abandoned": 0, "upstream": "ok", "spend": "ok"},
        )
        with pytest.raises(ConnectionRefusedError):
            await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", serving.port), 10
            )
        constructed[-1].should_exit = True
        assert await asyncio.wait_for(serving.task, 10) == 0


@pytest.mark.anyio
async def test_serve_grace_cuts_off_a_request_in_flight(
    serve_env, monkeypatch, constructed
):
    """Requirements 4, 6 and 7.3 through `jev serve`: with `JEV_GRACE_SECONDS=1`, a
    stop while a forward hangs answers the caller 503 `server stopping`, records it,
    and `jev serve` returns 0, all through the client `jev serve` made."""
    from jev_decision_layer import upstream

    assert await run(["migrate"]) == 0
    async with await role_conn(serve_env, "jev_migrate") as conn:
        token = await callers.add(conn, "tool-one")
    monkeypatch.setenv("PGUSER", "jev_runtime")
    monkeypatch.setenv("JEV_BIND", "127.0.0.1")
    monkeypatch.setenv("JEV_GRACE_SECONDS", "1")
    # The server's event loop runs in another thread, so the test only reads the
    # mock's flags and never waits on its events.
    hang = Hanging()
    real = upstream.make_client
    monkeypatch.setattr(
        upstream, "make_client", lambda: real(httpx.MockTransport(hang))
    )
    body, accepted_body, _ = accepted_request()
    async with jev_serve(monkeypatch, constructed) as serving:
        reader, writer = await open_raw(serving.port, token, len(body), body)
        try:
            async with asyncio.timeout(10):
                while not hang.started.is_set():
                    await asyncio.sleep(0.01)
            constructed[-1].should_exit = True
            assert await asyncio.wait_for(asyncio.shield(serving.task), 10) == 0
            status, headers, answer = await read_answer(reader)
        finally:
            await hang_up(writer)
    stored = await rows(serve_env)
    assert [row[1:4] + (row[7],) for row in stored] == [
        ("tool-one", "error", accepted_body, "server stopping")
    ]
    assert hang.cancelled.is_set()
    record_id = stored[0][0]
    assert (status, json.loads(answer)) == (
        503,
        {"error": "server stopping", "record_id": record_id},
    )
    assert headers["x-jev-record-id"] == str(record_id)
