"""Slice 03b1 caller tokens: the callers table, jev caller add and revoke, and lookup."""

import hashlib
import os
import re
import subprocess

import anyio
import pytest
from psycopg.errors import CheckViolation, InsufficientPrivilege

import pg_archive
from conftest import role_conn
from jev_decision_layer import schema

TOKEN_LINE = re.compile(r"jev_[A-Za-z0-9_-]{43}\n")


def command(argv):
    from jev_decision_layer import cli

    return cli.main(argv)


async def run(argv):
    return await anyio.to_thread.run_sync(command, argv)


@pytest.fixture
def cli_env(monkeypatch, pg_db):
    for name in tuple(os.environ):
        if name.startswith("PG"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("PGHOST", pg_db["host"])
    monkeypatch.setenv("PGDATABASE", pg_db["dbname"])
    monkeypatch.setenv("PGUSER", "jev_migrate")
    return pg_db


async def migrated(pg_db, migrations=None):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await schema.migrate(conn, migrations)


async def callers_rows(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        return await (
            await conn.execute(
                "select name, token_sha256, revoked_at from callers order by id"
            )
        ).fetchall()


async def add(capsys, name):
    code = await run(["caller", "add", name])
    actual = capsys.readouterr()
    return code, actual.out, actual.err


def sha256(token):
    return hashlib.sha256(token.encode()).digest()


@pytest.mark.anyio
async def test_case_1_add(cli_env, capsys):
    await migrated(cli_env)
    code, out, err = await add(capsys, "review-router")
    assert code == 0
    assert TOKEN_LINE.fullmatch(out)
    assert err == ""
    token = out[:-1]
    assert await callers_rows(cli_env) == [("review-router", sha256(token), None)]


@pytest.mark.anyio
async def test_case_2_one_active_name(cli_env, capsys):
    await migrated(cli_env)
    assert (await add(capsys, "review-router"))[0] == 0
    assert await add(capsys, "review-router") == (
        2,
        "",
        "jev: caller review-router already has an active token\n",
    )
    assert len(await callers_rows(cli_env)) == 1
    async with await role_conn(cli_env, "jev_migrate") as conn:
        await conn.execute("delete from callers")
    for name in ("Review", "9a", "a_b", "a" * 64):
        assert await add(capsys, name) == (
            2,
            "",
            f"jev: caller name must match ^[a-z][a-z0-9-]{{0,62}}$: {name}\n",
        )
    assert await callers_rows(cli_env) == []


@pytest.mark.anyio
async def test_longest_and_shortest_names_are_accepted(cli_env, capsys):
    await migrated(cli_env)
    for name in ("a", "a" + "b-9" * 20 + "cd"):
        code, out, err = await add(capsys, name)
        assert (code, err) == (0, "")
        assert TOKEN_LINE.fullmatch(out)
    assert [row[0] for row in await callers_rows(cli_env)] == [
        "a",
        "a" + "b-9" * 20 + "cd",
    ]


@pytest.mark.anyio
async def test_case_3_revoke_and_rotate(cli_env, capsys):
    await migrated(cli_env)
    first = (await add(capsys, "review-router"))[1][:-1]
    assert await run(["caller", "revoke", "review-router"]) == 0
    actual = capsys.readouterr()
    assert (actual.out, actual.err) == ("revoked caller review-router\n", "")
    [(_, _, revoked_at)] = await callers_rows(cli_env)
    assert revoked_at is not None
    assert await run(["caller", "revoke", "review-router"]) == 2
    actual = capsys.readouterr()
    assert actual.out == ""
    assert actual.err == "jev: caller review-router has no active token\n"
    code, out, _ = await add(capsys, "review-router")
    assert code == 0
    second = out[:-1]
    assert second != first
    rows = await callers_rows(cli_env)
    assert [(name, digest) for name, digest, _ in rows] == [
        ("review-router", sha256(first)),
        ("review-router", sha256(second)),
    ]
    assert [revoked_at is None for _, _, revoked_at in rows] == [False, True]


class NoQuery:
    async def execute(self, *_args, **_kwargs):
        raise AssertionError("lookup queried the database")


@pytest.mark.anyio
async def test_case_4_lookup(cli_env, capsys):
    from jev_decision_layer import callers

    await migrated(cli_env)
    active = (await add(capsys, "review-router"))[1][:-1]
    revoked = (await add(capsys, "old-router"))[1][:-1]
    assert await run(["caller", "revoke", "old-router"]) == 0
    off = active[:-1] + ("A" if active[-1] != "A" else "B")
    async with await role_conn(cli_env, "jev_runtime") as conn:
        for value in (f"Bearer {active}", f"bearer {active}", f"BEARER {active}"):
            assert await callers.lookup(conn, value) == "review-router"
        for value in (f"Bearer {revoked}", f"Bearer {off}"):
            assert await callers.lookup(conn, value) is None
    for value in (
        "Bearer",
        f"Basic {active}",
        f"Bearer  {active}",
        f"Bearer\t{active}",
        f"Bearer {active}\n",
        f"Bearer {active}x",
        f"Bearer {active[:-1]}",
        f"Bearer {active[:-1]}=",
        f"Bearer JEV{active[3:]}",
        "",
    ):
        assert await callers.lookup(NoQuery(), value) is None, value


async def error_of(conn, sql, params=()):
    try:
        await conn.execute(sql, params)
    except Exception as exc:  # noqa: BLE001 - the test inspects the class
        return exc
    return None


@pytest.mark.anyio
async def test_case_5_grants(cli_env, capsys):
    await migrated(cli_env)
    assert (await add(capsys, "dump-router"))[0] == 0
    row = ("someone", sha256("x"))
    async with await role_conn(cli_env, "jev_runtime") as conn:
        assert len(await (await conn.execute("select * from callers")).fetchall()) == 1
        for sql, params in (
            ("insert into callers(name, token_sha256) values (%s, %s)", row),
            ("update callers set revoked_at = now()", ()),
        ):
            assert isinstance(await error_of(conn, sql, params), InsufficientPrivilege)
    async with await role_conn(cli_env, "jev_read") as conn:
        assert len(await (await conn.execute("select * from callers")).fetchall()) == 1
        error = await error_of(
            conn, "insert into callers(name, token_sha256) values (%s, %s)", row
        )
        assert isinstance(error, InsufficientPrivilege)
    result = subprocess.run(
        [
            pg_archive.bindir() / "pg_dump",
            "-h",
            cli_env["host"],
            "-U",
            "jev_read",
            cli_env["dbname"],
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "CREATE TABLE public.callers" in result.stdout
    assert "dump-router" in result.stdout


@pytest.mark.anyio
async def test_table_constraints(cli_env):
    await migrated(cli_env)
    async with await role_conn(cli_env, "jev_migrate") as conn:
        for name, digest in (("Bad", sha256("x")), ("good", b"\x00" * 31)):
            error = await error_of(
                conn,
                "insert into callers(name, token_sha256) values (%s, %s)",
                (name, digest),
            )
            assert isinstance(error, CheckViolation), (name, error)


@pytest.mark.anyio
async def test_same_token_twice_is_a_database_error(cli_env, capsys, monkeypatch):
    from jev_decision_layer import callers

    await migrated(cli_env)
    token = callers.new_token()
    monkeypatch.setattr(callers, "new_token", lambda: token)
    assert (await add(capsys, "first"))[0] == 0
    code, out, err = await add(capsys, "second")
    assert (code, out) == (3, "")
    assert err.startswith("jev: database error: UniqueViolation: ")
    assert [row[0] for row in await callers_rows(cli_env)] == ["first"]


def test_caller_needs_an_action_and_a_name(monkeypatch, capsys):
    for name in tuple(os.environ):
        if name.startswith("PG"):
            monkeypatch.delenv(name)
    for argv in (["caller"], ["caller", "add"], ["caller", "revoke"]):
        with pytest.raises(SystemExit) as exc:
            command(argv)
        assert exc.value.code == 2
        actual = capsys.readouterr()
        assert actual.out == ""
        assert actual.err.startswith("usage: jev caller")


@pytest.mark.anyio
async def test_case_6_schema_check_knows_0003(cli_env, capsys):
    await migrated(cli_env, schema.load_migrations()[:2])
    assert await run(["check-schema"]) == 4
    actual = capsys.readouterr()
    assert (actual.out, actual.err) == ("", "jev: schema behind: 3\n")
    assert await add(capsys, "review-router") == (4, "", "jev: schema behind: 3\n")
    async with await role_conn(cli_env, "jev_migrate") as conn:
        table = await (await conn.execute("select to_regclass('callers')")).fetchone()
    assert table == (None,)
