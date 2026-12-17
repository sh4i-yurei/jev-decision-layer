"""Slice 02c command behavior against local PostgreSQL servers."""

import os
import socket
import subprocess
import sys
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import anyio
import psycopg
import pytest

import pg_archive
from conftest import fresh_database, role_conn
from jev_decision_layer import schema
from jev_decision_layer.decisions import write
from test_decisions import answered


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
    for name in ("migrate", "check-schema", "purge"):
        assert name in help_text
    assert "label" not in help_text and "serve" not in help_text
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
    assert all(name in result.stdout for name in ("migrate", "check-schema", "purge"))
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
