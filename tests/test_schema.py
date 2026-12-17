import asyncio
import json
import subprocess
from pathlib import Path

import psycopg
import pytest
from psycopg.types.json import Json, Jsonb

import pg_archive
from conftest import role_conn
from jev_decision_layer.schema import (
    Migration,
    SchemaError,
    check_schema,
    load_migrations,
    migrate,
)


def test_server_version(pg_host):
    with psycopg.connect(host=pg_host, dbname="postgres", user="postgres") as conn:
        version = conn.execute("show server_version_num").fetchone()[0]
    assert int(version) // 10000 == 18


def test_load_migrations():
    migrations = load_migrations()
    assert [m.version for m in migrations] == list(range(1, len(migrations) + 1))
    assert [(m.version, m.name) for m in migrations] == [
        (1, "decisions_log"),
        (2, "log_features"),
        (3, "callers"),
    ]
    assert (
        migrations[0].sha256
        == __import__("hashlib").sha256(migrations[0].sql.encode()).hexdigest()
    )


def test_case_10_schema_error_keeps_versions():
    error = SchemaError("ahead", [3, 4])
    assert error.reason == "ahead"
    assert error.versions == (3, 4)
    assert str(error) == "ahead: [3, 4]"


def test_migration_gap_rejected(tmp_path, monkeypatch):
    (tmp_path / "0002_gap.sql").write_text("select 1")
    monkeypatch.setattr("jev_decision_layer.schema.resources.files", lambda _: tmp_path)
    with pytest.raises(ValueError, match="migration sequence"):
        load_migrations()


def test_migration_filename_requires_four_digits(tmp_path, monkeypatch):
    (tmp_path / "01_short.sql").write_text("select 1")
    monkeypatch.setattr("jev_decision_layer.schema.resources.files", lambda _: tmp_path)
    with pytest.raises(ValueError, match="migration sequence"):
        load_migrations()


class Resource:
    def __init__(self, name, text):
        self.name = name
        self.data = text.encode("utf-8")

    def read_text(self, encoding=None):
        return self.data.decode(encoding or "ascii")


class ResourceFolder:
    def __init__(self, files):
        self.files = files

    def iterdir(self):
        return iter(self.files)


def test_migrations_are_sorted_by_filename(monkeypatch):
    later = Resource("0002_later.sql", "select 2")
    earlier = Resource("0001_earlier.sql", "select 1")

    monkeypatch.setattr(
        "jev_decision_layer.schema.resources.files",
        lambda _: ResourceFolder((later, earlier)),
    )
    assert [(m.version, m.name) for m in load_migrations()] == [
        (1, "earlier"),
        (2, "later"),
    ]


def test_migration_sql_is_utf8_with_non_utf8_resource_default(monkeypatch):
    resource = Resource("0001_words.sql", "select 'é'")
    monkeypatch.setattr(
        "jev_decision_layer.schema.resources.files",
        lambda _: ResourceFolder((resource,)),
    )
    assert load_migrations()[0].sql == "select 'é'"


@pytest.mark.anyio
async def test_migrate_and_check_as_each_role(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        assert await migrate(conn) == 3
        rows = await (
            await conn.execute(
                "select version, name, sha256, applied_at from schema_migrations order by version"
            )
        ).fetchall()
        migrations = load_migrations()
        assert [row[:3] for row in rows] == [
            (1, "decisions_log", migrations[0].sha256),
            (2, "log_features", migrations[1].sha256),
            (3, "callers", migrations[2].sha256),
        ]
        applied_at = [row[3] for row in rows]
        assert await migrate(conn) == 0
        assert (
            await (
                await conn.execute(
                    "select applied_at from schema_migrations order by version"
                )
            ).fetchall()
        ) == [(value,) for value in applied_at]
    for role in ("jev_migrate", "jev_runtime", "jev_read"):
        async with await role_conn(pg_db, role) as conn:
            assert await check_schema(conn) is None


@pytest.mark.anyio
async def test_migrate_requires_autocommit(pg_db):
    conn = await psycopg.AsyncConnection.connect(**pg_db, user="jev_migrate")
    async with conn:
        with pytest.raises(ValueError, match="autocommit"):
            await migrate(conn)
        assert (
            await (
                await conn.execute("select to_regclass('schema_migrations')")
            ).fetchone()
        )[0] is None


@pytest.mark.anyio
async def test_concurrent_migrate(pg_db):
    count = len(load_migrations())
    migrations = [
        *load_migrations(),
        Migration(
            count + 1,
            "slow",
            "select pg_sleep(0.3); create table slow_table (id int)",
        ),
    ]

    async def run():
        async with await role_conn(pg_db, "jev_migrate") as conn:
            return await migrate(conn, migrations)

    assert sorted(await asyncio.gather(run(), run())) == [0, count + 1]
    async with await role_conn(pg_db, "jev_migrate") as conn:
        assert (
            await (
                await conn.execute(
                    "select version from schema_migrations order by version"
                )
            ).fetchall()
        ) == [(version,) for version in range(1, count + 2)]
        assert (
            await (await conn.execute("select to_regclass('slow_table')")).fetchone()
        )[0] == "slow_table"


@pytest.mark.anyio
async def test_migration_rollback_and_lock_release(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
        count = len(load_migrations())
        bad = [
            *load_migrations(),
            Migration(
                count + 1,
                "broken",
                "create table rolled_back (id int); select 1 / 0",
            ),
        ]
        with pytest.raises(psycopg.errors.DivisionByZero):
            await migrate(conn, bad)
        assert (
            await (await conn.execute("select to_regclass('rolled_back')")).fetchone()
        )[0] is None
        assert (
            await (
                await conn.execute("select version from schema_migrations")
            ).fetchall()
        ) == [(version,) for version in range(1, count + 1)]
        async with await role_conn(pg_db, "jev_migrate") as second:
            fixed = [
                *load_migrations(),
                Migration(count + 1, "fixed", "create table rolled_back (id int)"),
            ]
            assert await asyncio.wait_for(migrate(second, fixed), 5) == 1


@pytest.mark.anyio
async def test_schema_errors(pg_db, monkeypatch):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        with pytest.raises(SchemaError, match="missing") as exc:
            await check_schema(conn)
        assert exc.value.reason == "missing"
        await conn.execute(
            "create table schema_migrations(version int primary key, name text not null, sha256 text not null, applied_at timestamptz not null default now())"
        )
        with pytest.raises(SchemaError, match="missing"):
            await check_schema(conn)
        await migrate(conn)
        original = load_migrations()
        count = len(original)
        altered = [
            Migration(1, "decisions_log", "select 1"),
            *original[1:],
            Migration(count + 1, "next", "select 2"),
        ]
        with pytest.raises(SchemaError) as exc:
            await migrate(conn, altered)
        assert exc.value.reason == "changed"
        assert "1" in str(exc.value)
        monkeypatch.setattr(
            "jev_decision_layer.schema.load_migrations",
            lambda: [*original, Migration(count + 1, "next", "select 2")],
        )
        with pytest.raises(SchemaError) as exc:
            await check_schema(conn)
        assert exc.value.reason == "behind"
        assert str(count + 1) in str(exc.value)
        await conn.execute(
            "update schema_migrations set sha256='wrong' where version=1"
        )
        with pytest.raises(SchemaError) as exc:
            await check_schema(conn)
        assert exc.value.reason == "changed"
        assert "1" in str(exc.value)
        await conn.execute(
            "update schema_migrations set sha256=%s where version=1",
            (original[0].sha256,),
        )
        await conn.execute(
            "insert into schema_migrations(version,name,sha256) values (%s,'ahead','x')",
            (count + 2,),
        )
        with pytest.raises(SchemaError) as exc:
            await check_schema(conn)
        assert exc.value.reason == "ahead"
        assert str(count + 2) in str(exc.value)
        with pytest.raises(SchemaError) as exc:
            await migrate(conn, original)
        assert exc.value.reason == "ahead"
        assert str(count + 2) in str(exc.value)


@pytest.mark.anyio
async def test_runtime_and_reader_privileges(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        for sql in (
            "delete from records",
            "truncate records",
            "update records set body = null",
            "insert into schema_migrations(version,name,sha256) values (2,'x','x')",
            "drop table attempts",
            "alter table records add column x int",
            "create table x (i int)",
            "set role jev_migrate",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                await conn.execute(sql)
    async with await role_conn(pg_db, "jev_read") as conn:
        for table in ("question_sets", "records", "attempts", "schema_migrations"):
            await conn.execute(f"select * from {table}")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                await conn.execute(f"insert into {table} default values")


@pytest.mark.anyio
async def test_question_set_hash_constraint(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
        with pytest.raises(psycopg.errors.CheckViolation):
            await conn.execute(
                "insert into question_sets(version,form,form_kind) values ('wrong','text','kind')"
            )


@pytest.mark.anyio
async def test_dump_as_reader(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
        await conn.execute(
            "insert into records(received_at,caller,outcome) values (now(),'dump_caller','spend_cap')"
        )
    command = [
        pg_archive.bindir() / "pg_dump",
        "-h",
        pg_db["host"],
        "-U",
        "jev_read",
        pg_db["dbname"],
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "CREATE TABLE public.records" in result.stdout
    assert "dump_caller" in result.stdout


@pytest.mark.anyio
async def test_raw_constraint_matrix(pg_db):
    from jev_decision_layer.questions import QuestionSet

    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
        q = QuestionSet.from_wire(
            json.loads((Path(__file__).parent / "fixtures/router.json").read_text())
        )
        await conn.execute(
            "insert into question_sets(version,form,form_kind) values (%s,%s,%s)",
            (q.version, q.canonical, "sorted-wire-json-v1"),
        )
        common = dict(
            received_at="2026-12-16T00:00:00Z",
            caller="x",
            outcome="answered",
            set_version=q.version,
            cutoffs=Jsonb(q.cutoffs),
            cutoffs_named=False,
            body="body",
            model_sent="m",
            model_answered="m",
            raw_reply="raw",
            answers=Json({"x": {"type": "noul", "p": 0.5}}),
            input_tokens=1,
            output_tokens=1,
            cost_usd=0.1,
            request_id="req",
            reuse_key="key",
        )

        async def insert(values):
            fields = ",".join(values)
            marks = ",".join("%s" for _ in values)
            return await (
                await conn.execute(
                    f"insert into records({fields}) values ({marks}) returning id",
                    tuple(values.values()),
                )
            ).fetchone()

        first = (await insert(common))[0]
        cases = {
            "answered": (
                common,
                (
                    "set_version",
                    "body",
                    "model_sent",
                    "model_answered",
                    "raw_reply",
                    "answers",
                    "input_tokens",
                    "output_tokens",
                    "cost_usd",
                    "request_id",
                    "reuse_key",
                ),
                ("refusal", "error", "reused_from"),
            ),
            "reused": (
                {
                    **common,
                    "outcome": "reused",
                    "raw_reply": None,
                    "input_tokens": None,
                    "output_tokens": None,
                    "cost_usd": None,
                    "request_id": None,
                    "reused_from": first,
                },
                (
                    "set_version",
                    "body",
                    "model_answered",
                    "answers",
                    "reused_from",
                    "reuse_key",
                ),
                (
                    "raw_reply",
                    "refusal",
                    "error",
                    "request_id",
                    "input_tokens",
                    "output_tokens",
                    "cost_usd",
                ),
            ),
            "refused": (
                {
                    **common,
                    "outcome": "refused",
                    "set_version": None,
                    "cutoffs": None,
                    "cutoffs_named": None,
                    "body": None,
                    "raw_reply": None,
                    "answers": None,
                    "reuse_key": None,
                    "refusal": "bad",
                },
                ("refusal",),
                ("body", "answers", "raw_reply", "reused_from", "error", "reuse_key"),
            ),
        }
        for outcome in (
            "spend_cap",
            "timed_out",
            "abandoned",
            "model_retired",
            "error",
        ):
            base = {**common, "outcome": outcome, "answers": None, "reuse_key": None}
            if outcome == "error":
                base["error"] = "failed"
            cases[outcome] = (
                base,
                ("model_sent",)
                if outcome == "model_retired"
                else (("error",) if outcome == "error" else ()),
                ("answers", "refusal", "reused_from", "reuse_key"),
            )
        for outcome, (base, required, forbidden) in cases.items():
            await insert(base)
            for field in required:
                broken = {**base, field: None}
                if field == "set_version":
                    broken["cutoffs"] = None
                    broken["cutoffs_named"] = None
                with pytest.raises(psycopg.errors.CheckViolation):
                    await insert(broken)
            for field in forbidden:
                value = (
                    first
                    if field == "reused_from"
                    else (
                        Json({})
                        if field == "answers"
                        else (
                            1
                            if field in ("input_tokens", "output_tokens", "cost_usd")
                            else "bad"
                        )
                    )
                )
                with pytest.raises(psycopg.errors.CheckViolation):
                    await insert({**base, field: value})
        for field, value in (
            ("replacements", -1),
            ("input_tokens", -1),
            ("output_tokens", -1),
            ("cost_usd", -1),
            ("outcome", "maybe"),
        ):
            with pytest.raises(psycopg.errors.CheckViolation):
                await insert({**common, field: value})
        for field in ("cutoffs", "cutoffs_named"):
            with pytest.raises(psycopg.errors.CheckViolation):
                await insert({**common, field: None})
        for field in ("cutoffs", "cutoffs_named"):
            without_set = {
                **common,
                "set_version": None,
                "cutoffs": None,
                "cutoffs_named": None,
            }
            without_set[field] = Jsonb({}) if field == "cutoffs" else False
            with pytest.raises(psycopg.errors.CheckViolation):
                await insert(without_set)
        for field in ("body", "raw_reply"):
            with pytest.raises(psycopg.errors.CheckViolation):
                await insert({**common, field: None})
        await insert(
            {
                **common,
                "body": None,
                "raw_reply": None,
                "purged_at": "2026-12-16T01:00:00Z",
            }
        )
        with pytest.raises(psycopg.errors.CheckViolation):
            await insert({**common, "purged_at": "2026-12-16T01:00:00Z"})
        reused = cases["reused"][0]
        await insert({**reused, "body": None, "purged_at": "2026-12-16T01:00:00Z"})
        with pytest.raises(psycopg.errors.CheckViolation):
            await insert({**reused, "body": None})
        for outcome, (base, _, _) in cases.items():
            if outcome in ("answered", "reused", "refused"):
                continue
            with pytest.raises(psycopg.errors.CheckViolation):
                await insert({**base, "purged_at": "2026-12-16T01:00:00Z"})
        for n, seconds, status, error in (
            (0, 1, 200, None),
            (1, -1, 200, None),
            (1, 1, 99, None),
            (1, 1, 600, None),
            (1, 1, None, None),
        ):
            with pytest.raises(psycopg.errors.CheckViolation):
                await conn.execute(
                    "insert into attempts(record_id,n,started_at,seconds,status,error) values (%s,%s,now(),%s,%s,%s)",
                    (first, n, seconds, status, error),
                )
