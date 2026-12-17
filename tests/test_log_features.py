"""Migration 0002: the caller's decision, the daily spend counter, labels and the purge.

Each test is named for the slice 02b test case it carries.
"""

import asyncio
import subprocess
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import psycopg
import pytest

import pg_archive
from conftest import fresh_database, role_conn
from jev_decision_layer.decisions import (
    DecisionError,
    LabelError,
    Record,
    find_reusable,
    latest_labels,
    purge,
    record_decision,
    reuse_key,
    spent_today,
    write,
    write_label,
    write_reused,
)
from jev_decision_layer.questions import Choice, Noul, QuestionSet
from jev_decision_layer.schema import check_schema, load_migrations, migrate
from test_decisions import answered

InsufficientPrivilege = psycopg.errors.InsufficientPrivilege
CheckViolation = psycopg.errors.CheckViolation
ForeignKeyViolation = psycopg.errors.ForeignKeyViolation
NEW_TABLES = ("spend_days", "labels")
ALL_TABLES = (
    "records",
    "attempts",
    "question_sets",
    "schema_migrations",
    *NEW_TABLES,
)


async def migrated(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        assert await migrate(conn) == len(load_migrations())


async def value(conn, sql, params=()):
    return (await (await conn.execute(sql, params)).fetchone())[0]


async def rows(conn, sql, params=()):
    return await (await conn.execute(sql, params)).fetchall()


async def error_of(conn, sql, params=()):
    """Run one statement and return the database error it raised, or None."""
    try:
        await conn.execute(sql, params)
    except psycopg.Error as exc:
        return exc
    return None


async def decision_reason(call):
    with pytest.raises(DecisionError) as exc:
        await call
    return exc.value.reason


async def label_reason(call):
    with pytest.raises(LabelError) as exc:
        await call
    return exc.value.reason


def outcome(kind, **kwargs):
    values = dict(caller="router", outcome=kind, received_at=datetime.now(timezone.utc))
    values.update(kwargs)
    return Record(**values)


async def write_reused_copy(conn, source_id, record, caller="router"):
    source = await find_reusable(
        conn, reuse_key(record.body, record.model_sent, record.questions.version)
    )
    assert source.id == source_id
    return await write_reused(
        conn,
        source,
        caller=caller,
        received_at=record.received_at,
        body=record.body,
        questions=record.questions,
        cutoffs_named=False,
        replacements=0,
    )


async def decision_row(conn, record_id):
    return (
        await rows(
            conn, "select decided, decided_at from records where id=%s", (record_id,)
        )
    )[0]


@pytest.mark.anyio
async def test_case01_migration_list_and_definer_functions(pg_db):
    assert [(m.version, m.name) for m in load_migrations()] == [
        (1, "decisions_log"),
        (2, "log_features"),
        (3, "callers"),
    ]
    await migrated(pg_db)
    for role in ("jev_migrate", "jev_runtime", "jev_read"):
        async with await role_conn(pg_db, role) as conn:
            assert await check_schema(conn) is None
    async with await role_conn(pg_db, "jev_migrate") as conn:
        assert await rows(
            conn, "select version from schema_migrations order by version"
        ) == [(1,), (2,), (3,)]
        functions = await rows(
            conn,
            """select p.proname, r.rolname, p.prosecdef, p.proconfig
            from pg_proc p join pg_roles r on r.oid = p.proowner
            where p.proname in ('record_decision', 'records_count_spend')
            order by p.proname""",
        )
    assert [row[:3] for row in functions] == [
        ("record_decision", "jev_migrate", True),
        ("records_count_spend", "jev_migrate", True),
    ]
    for name, _, _, config in functions:
        settings = [s for s in config or () if s.startswith("search_path=")]
        assert len(settings) == 1, (name, config)
        path = [part.strip() for part in settings[0].split("=", 1)[1].split(",")]
        assert {"pg_catalog", "public", "pg_temp"} <= set(path), (name, path)
        assert path[-1] == "pg_temp", (name, path)


@pytest.mark.anyio
async def test_case02_decision_recorded_once(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, answered(caller="router"))
        async with conn.transaction():
            started = await value(conn, "select now()")
            assert await record_decision(conn, record_id, "router", "escalate") is True
        assert await decision_row(conn, record_id) == ("escalate", started)
        assert await record_decision(conn, record_id, "router", "escalate") is False
        assert await decision_row(conn, record_id) == ("escalate", started)
        assert (
            await decision_reason(record_decision(conn, record_id, "router", "ignore"))
            == "already"
        )
        assert await decision_row(conn, record_id) == ("escalate", started)


@pytest.mark.anyio
async def test_case03_decision_needs_an_answer_and_the_caller(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        source = answered(caller="router")
        source_id = await write(conn, source)
        reused = await write_reused_copy(conn, source_id, source)
        assert await record_decision(conn, reused, "router", "escalate") is True
        decided, decided_at = await decision_row(conn, reused)
        assert decided == "escalate" and decided_at is not None
        for record in (
            outcome("refused", refusal="bad"),
            outcome("error", error="failed"),
            outcome("timed_out"),
        ):
            record_id = await write(conn, record)
            assert (
                await decision_reason(
                    record_decision(conn, record_id, "router", "escalate")
                )
                == "not_answered"
            ), record.outcome
            assert await decision_row(conn, record_id) == (None, None)
        missing = await value(conn, "select max(id) + 1000 from records")
        assert (
            await decision_reason(record_decision(conn, missing, "router", "escalate"))
            == "missing"
        )
        assert (
            await decision_reason(record_decision(conn, source_id, "other", "escalate"))
            == "other_caller"
        )
        assert await decision_row(conn, source_id) == (None, None)


@pytest.mark.anyio
async def test_case04_decision_text_checked_before_any_query(pg_db, monkeypatch):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, answered(caller="router"))
        calls = []
        real_execute = conn.execute

        async def counting_execute(*args, **kwargs):
            calls.append(args)
            return await real_execute(*args, **kwargs)

        monkeypatch.setattr(conn, "execute", counting_execute)
        for bad in ("", "   ", "x" * 201, None):
            assert (
                await decision_reason(record_decision(conn, record_id, "router", bad))
                == "bad_value"
            ), bad
        assert calls == []
        monkeypatch.undo()
        assert await decision_row(conn, record_id) == (None, None)
        assert await record_decision(conn, record_id, "router", "x" * 200) is True
        decided, decided_at = await decision_row(conn, record_id)
        assert decided == "x" * 200 and decided_at is not None


@pytest.mark.anyio
async def test_case05_database_checks_decision_text(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, answered(caller="router"))
    async with await role_conn(pg_db, "jev_migrate") as conn:
        for bad in ("  ", "x" * 201):
            error = await error_of(
                conn, "select record_decision(%s, 'router', %s)", (record_id, bad)
            )
            assert isinstance(error, CheckViolation), error
            assert error.diag.constraint_name == "records_decided_text", error
        assert await decision_row(conn, record_id) == (None, None)


@pytest.mark.anyio
async def test_case06_concurrent_decisions_one_wins(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as first:
        async with await role_conn(pg_db, "jev_runtime") as second:
            for _ in range(20):
                record_id = await write(first, answered(caller="router"))
                results = await asyncio.gather(
                    record_decision(first, record_id, "router", "a"),
                    record_decision(second, record_id, "router", "b"),
                    return_exceptions=True,
                )
                winners = [
                    choice for choice, result in zip("ab", results) if result is True
                ]
                losers = [
                    result
                    for result in results
                    if isinstance(result, DecisionError) and result.reason == "already"
                ]
                assert len(winners) == 1 and len(losers) == 1, results
                assert (await decision_row(first, record_id))[0] == winners[0]


@pytest.mark.anyio
async def test_case07_decision_cannot_be_rewritten(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        decided = await write(conn, answered(caller="router"))
        undecided = await write(conn, answered(caller="router"))
        assert await record_decision(conn, decided, "router", "escalate") is True
        before = await decision_row(conn, decided)
        error = await error_of(
            conn, "update records set decided = 'x' where id = %s", (decided,)
        )
        assert isinstance(error, InsufficientPrivilege), error
    async with await role_conn(pg_db, "jev_migrate") as conn:
        for sql in (
            "update records set decided = 'other' where id = %s",
            "update records set decided_at = decided_at - interval '1 day' where id = %s",
        ):
            error = await error_of(conn, sql, (decided,))
            assert isinstance(error, CheckViolation), (sql, error)
            assert await decision_row(conn, decided) == before
        error = await error_of(
            conn, "update records set decided = 'x' where id = %s", (undecided,)
        )
        assert isinstance(error, CheckViolation), error
        assert error.diag.constraint_name == "records_decided_together", error
        assert await decision_row(conn, undecided) == (None, None)


@pytest.mark.anyio
async def test_case08_new_record_starts_without_decision(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        source = await write(conn, answered(caller="router"))
        columns = (
            "received_at,caller,outcome,set_version,cutoffs,cutoffs_named,body,"
            "replacements,model_sent,model_answered,raw_reply,answers,input_tokens,"
            "output_tokens,cost_usd,request_id,reuse_key"
        )
        error = await error_of(
            conn,
            f"insert into records({columns},decided,decided_at) "
            f"select {columns},'escalate',now() from records where id = %s",
            (source,),
        )
        assert isinstance(error, CheckViolation), error
        assert error.diag.constraint_name is None, error
        assert "decided" in error.diag.message_primary, error
        assert await value(conn, "select count(*) from records") == 1


@pytest.mark.anyio
async def test_case09_only_runtime_may_call_record_decision(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_read") as conn:
        error = await error_of(conn, "select record_decision(1, 'router', 'x')")
        assert isinstance(error, InsufficientPrivilege), error
    async with await role_conn(pg_db, "jev_nobody") as conn:
        error = await error_of(conn, "select public.record_decision(1, 'router', 'x')")
        assert isinstance(error, InsufficientPrivilege), error
    async with await role_conn(pg_db, "jev_migrate") as conn:
        for role, allowed in (
            ("jev_runtime", True),
            ("jev_read", False),
            ("jev_nobody", False),
        ):
            assert (
                await value(
                    conn,
                    "select has_function_privilege(%s, 'record_decision(bigint, text, text)', 'execute')",
                    (role,),
                )
                is allowed
            ), role


@pytest.mark.anyio
async def test_case10_spend_counts_every_cost(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        empty = await spent_today(conn)
        assert isinstance(empty, Decimal), type(empty)
        assert empty == Decimal("0.000000000")
        assert empty.as_tuple().exponent == -9, empty
        first = answered(caller="router")
        first_id = await write(conn, replace_cost(first, "0.000123456"))
        await write(conn, replace_cost(first, "0.5"))
        await write(conn, replace_cost(first, "1"))
        await write_reused_copy(conn, first_id, first)
        await write(conn, outcome("refused", refusal="bad"))
        spent = await spent_today(conn)
        assert isinstance(spent, Decimal)
        assert str(spent) == "1.500123456"
        today = await value(conn, "select (now() at time zone 'UTC')::date")
        assert await rows(conn, "select day from spend_days") == [(today,)]


def replace_cost(record, cost):
    return replace(record, cost_usd=Decimal(cost))


FAR_ZONES = ("Pacific/Kiritimati", "Pacific/Pago_Pago")


async def utc_date(db):
    async with await role_conn(db, "jev_read") as conn:
        return await value(conn, "select (now() at time zone 'UTC')::date")


async def on_one_utc_day(pg_host, check):
    """Run check on a fresh migrated database, and once more on another if the
    server's UTC date changed during the run, so UTC midnight can't fail it."""
    for _ in range(2):
        with fresh_database(pg_host) as db:
            await migrated(db)
            started = await utc_date(db)
            failure = None
            try:
                await check(db)
            except AssertionError as exc:
                failure = exc
            if await utc_date(db) == started:
                if failure is not None:
                    raise failure
                return
    pytest.fail("both runs crossed UTC midnight")


async def zoned_conn(db, role, zone):
    conn = await role_conn(db, role)
    await conn.execute(f"set timezone = '{zone}'")
    return conn


@pytest.mark.anyio
async def test_case11_spend_day_is_the_utc_day(pg_host):
    async def check(db):
        for zone in FAR_ZONES:
            async with await zoned_conn(db, "jev_runtime", zone) as conn:
                await write(conn, answered(caller="router"))
        async with await role_conn(db, "jev_read") as conn:
            today = await value(conn, "select (now() at time zone 'UTC')::date")
            assert await rows(conn, "select day from spend_days") == [(today,)]

    await on_one_utc_day(pg_host, check)


@pytest.mark.anyio
async def test_case11_spent_today_reads_the_utc_day(pg_host):
    async def check(db):
        async with await role_conn(db, "jev_runtime") as conn:
            await write(conn, replace_cost(answered(caller="router"), "0.25"))
        for zone in FAR_ZONES:
            async with await zoned_conn(db, "jev_runtime", zone) as conn:
                spent = await spent_today(conn)
            assert isinstance(spent, Decimal), (zone, spent)
            assert str(spent) == "0.250000000", (zone, spent)

    await on_one_utc_day(pg_host, check)


@pytest.mark.anyio
async def test_case12_concurrent_spend_is_exact_and_closed(pg_db):
    await migrated(pg_db)

    async def writer():
        async with await role_conn(pg_db, "jev_runtime") as conn:
            for _ in range(5):
                await write(conn, replace_cost(answered(caller="router"), "0.01"))

    await asyncio.gather(*(writer() for _ in range(10)))
    async with await role_conn(pg_db, "jev_runtime") as conn:
        spent = await spent_today(conn)
        assert str(spent) == "0.500000000"
        assert spent == await value(conn, "select sum(cost_usd) from records")
        for sql in (
            "update spend_days set cost_usd = 0",
            "insert into spend_days(day, cost_usd) values (current_date, 1)",
        ):
            error = await error_of(conn, sql)
            assert isinstance(error, InsufficientPrivilege), (sql, error)


@pytest.mark.anyio
async def test_case12_migration_backfills_spend(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        assert await migrate(conn, load_migrations()[:1]) == 1
    async with await role_conn(pg_db, "jev_runtime") as conn:
        await write(conn, replace_cost(answered(caller="router"), "0.25"))
        await write(conn, replace_cost(answered(caller="router"), "0.5"))
    async with await role_conn(pg_db, "jev_migrate") as conn:
        assert await migrate(conn) == 2
        written = await rows(
            conn, "select distinct (written_at at time zone 'UTC')::date from records"
        )
        assert await rows(conn, "select day, cost_usd from spend_days") == [
            (written[0][0], Decimal("0.750000000"))
        ]


@pytest.mark.anyio
async def test_case13_login_with_no_grants_reads_nothing(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_nobody") as conn:
        for table in ALL_TABLES:
            error = await error_of(conn, f"select * from public.{table}")
            assert isinstance(error, InsufficientPrivilege), (table, error)


@pytest.mark.anyio
async def test_case13_new_relations_grant_nothing_to_public(pg_db):
    """jev_nobody is stopped at the schema before any table grant, so this reads the
    new relations' own access lists, where a grant to public (grantee 0) shows."""
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_migrate") as conn:
        grants = await rows(
            conn,
            """select c.relname, a.grantee, a.privilege_type
            from pg_class c
            cross join lateral aclexplode(coalesce(
                c.relacl,
                acldefault(
                    case c.relkind when 'S' then 's'::"char" else 'r'::"char" end,
                    c.relowner
                )
            )) a
            where c.relnamespace = 'public'::regnamespace
            and c.relname in ('spend_days', 'labels', 'labels_id_seq')""",
        )
    assert {name for name, _, _ in grants} == {"spend_days", "labels", "labels_id_seq"}
    assert [grant for grant in grants if grant[1] == 0] == []


@pytest.mark.anyio
async def test_case14_sequence_grant_gone_and_reader_dumps(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_migrate") as conn:
        assert (
            await value(
                conn,
                "select has_sequence_privilege('jev_runtime', 'records_id_seq', 'usage')",
            )
            is False
        )
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, answered(caller="dump_caller"))
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await write_label(conn, record_id, "sec", "true", "dump_labeller")
    result = subprocess.run(
        [
            pg_archive.bindir() / "pg_dump",
            "-h",
            pg_db["host"],
            "-U",
            "jev_read",
            pg_db["dbname"],
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "dump_caller" in result.stdout
    assert "dump_labeller" in result.stdout


@pytest.mark.anyio
async def test_case15_migrate_waits_on_the_literal_lock(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as holder:
        await holder.execute("select pg_advisory_lock(7406002)")

        async def run():
            async with await role_conn(pg_db, "jev_migrate") as conn:
                return await migrate(conn)

        task = asyncio.create_task(run())
        try:
            waiting = False
            for _ in range(50):
                waiting = await value(
                    holder,
                    "select exists (select 1 from pg_locks where locktype = 'advisory' and objid = 7406002 and not granted)",
                )
                if waiting:
                    break
                await asyncio.sleep(0.1)
            assert waiting
            assert not task.done()
            assert (
                await value(holder, "select to_regclass('schema_migrations')") is None
            )
        finally:
            await holder.execute("select pg_advisory_unlock(7406002)")
        assert await asyncio.wait_for(task, 5) == 3


@pytest.mark.anyio
async def test_case16_latest_label_wins_by_id(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, answered(caller="router"))
    async with await role_conn(pg_db, "jev_migrate") as conn:
        ids = [
            await write_label(conn, record_id, question, label, "mark")
            for question, label in (
                ("sec", "true"),
                ("dep", "false"),
                ("kind", "tests_only"),
            )
        ]
        assert all(isinstance(i, int) for i in ids) and len(set(ids)) == 3
        assert await rows(conn, "select id from labels order by id") == [
            (i,) for i in ids
        ]
    async with await role_conn(pg_db, "jev_read") as conn:
        assert await latest_labels(conn, record_id) == {
            "sec": "true",
            "dep": "false",
            "kind": "tests_only",
        }
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await write_label(conn, record_id, "kind", "behaviour_change", "mark")
        await conn.execute(
            "insert into labels(record_id, question, label, labeller, labelled_at) values (%s, 'dep', 'true', 'mark', '2030-01-01')",
            (record_id,),
        )
        await write_label(conn, record_id, "dep", "false", "mark")
    async with await role_conn(pg_db, "jev_read") as conn:
        assert await latest_labels(conn, record_id) == {
            "sec": "true",
            "dep": "false",
            "kind": "behaviour_change",
        }
        assert await rows(
            conn,
            "select label from labels where record_id = %s and question = 'kind' order by id",
            (record_id,),
        ) == [("tests_only",), ("behaviour_change",)]


@pytest.mark.anyio
async def test_case17_bad_labels_write_nothing(pg_db, monkeypatch):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, answered(caller="router"))
        refused_id = await write(conn, outcome("refused", refusal="bad"))
        missing_id = await value(conn, "select max(id) + 1000 from records")
    async with await role_conn(pg_db, "jev_migrate") as conn:
        cases = [
            (record_id, "sec", "yes", "bad_label"),
            (record_id, "sec", "True", "bad_label"),
            (record_id, "sec", " true", "bad_label"),
            (record_id, "kind", "Tests_Only", "bad_label"),
            (record_id, "kind", "tests_only ", "bad_label"),
            (record_id, "kind", "maybe", "bad_label"),
            (record_id, "nope", "true", "no_such_question"),
            (refused_id, "sec", "true", "no_questions"),
            (missing_id, "sec", "true", "missing"),
        ]
        for record, question, label, reason in cases:
            assert (
                await label_reason(write_label(conn, record, question, label, "mark"))
                == reason
            ), (question, label)
            assert await value(conn, "select count(*) from labels") == 0
        calls = []
        real_execute = conn.execute

        async def counting_execute(*args, **kwargs):
            calls.append(args)
            return await real_execute(*args, **kwargs)

        monkeypatch.setattr(conn, "execute", counting_execute)
        for bad in ("", " ", None):
            for arguments in (
                (bad, "true", "mark"),
                ("sec", bad, "mark"),
                ("sec", "true", bad),
            ):
                assert (
                    await label_reason(write_label(conn, missing_id, *arguments))
                    == "bad_value"
                ), arguments
        assert calls == []
        monkeypatch.undo()
        assert await value(conn, "select count(*) from labels") == 0


@pytest.mark.anyio
async def test_case17_noul_labels_need_no_criteria(pg_db):
    """A Noul takes "true" or "false" whether or not its form describes them."""
    questions = QuestionSet(
        {
            "only_true": Noul(instructions="Is it safe?", true="It is safe."),
            "bare": Noul(),
            "kind": Choice({"a": "First.", "other": "Anything else."}),
        }
    )
    assert "criteria" not in questions.wire()["bare"]
    assert "false" not in questions.wire()["only_true"]["criteria"]
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, outcome("timed_out", questions=questions))
    async with await role_conn(pg_db, "jev_migrate") as conn:

        async def label_or_reason(question, label):
            try:
                return await write_label(conn, record_id, question, label, "mark")
            except LabelError as exc:
                return exc.reason

        ids = []
        for question in ("only_true", "bare"):
            written = {
                label: await label_or_reason(question, label)
                for label in ("true", "false")
            }
            assert all(isinstance(i, int) for i in written.values()), (
                question,
                written,
            )
            ids.extend(written.values())
        assert len(set(ids)) == 4
        for question, label in (
            ("only_true", "yes"),
            ("bare", "yes"),
            ("only_true", "False"),
            ("kind", "true"),
        ):
            assert (
                await label_reason(
                    write_label(conn, record_id, question, label, "mark")
                )
                == "bad_label"
            ), (question, label)
        assert await value(conn, "select count(*) from labels") == 4
    async with await role_conn(pg_db, "jev_read") as conn:
        assert await latest_labels(conn, record_id) == {
            "only_true": "false",
            "bare": "false",
        }


@pytest.mark.anyio
async def test_case18_runtime_and_reader_cannot_write_labels(pg_db):
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, answered(caller="router"))
        insert = "insert into labels(record_id, question, label, labeller) values (%s, 'sec', 'true', 'x')"
        for sql, params in ((insert, (record_id,)), ("select * from labels", ())):
            error = await error_of(conn, sql, params)
            assert isinstance(error, InsufficientPrivilege), (sql, error)
    async with await role_conn(pg_db, "jev_read") as conn:
        error = await error_of(conn, insert, (record_id,))
        assert isinstance(error, InsufficientPrivilege), error


PURGE_SNAPSHOT = (
    "select body, raw_reply, purged_at, answers::text, model_answered, cost_usd,"
    " reuse_key, decided, decided_at, error, refusal from records where id = %s"
)


@pytest.mark.anyio
async def test_case19_purge_clears_old_text_only(pg_db):
    await migrated(pg_db)
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=90, hours=1)
    young = now - timedelta(days=89, hours=23)
    old_answer = answered(caller="router", received_at=old)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        old_id = await write(conn, old_answer)
        assert await record_decision(conn, old_id, "router", "escalate") is True
        error_id = await write(
            conn, outcome("error", received_at=old, error="failed", body="old body")
        )
        refused_id = await write(
            conn, outcome("refused", received_at=old, refusal="bad")
        )
        young_id = await write(
            conn, answered(caller="router", received_at=young, body="young body")
        )
        spent = await spent_today(conn)
    async with await role_conn(pg_db, "jev_migrate") as conn:
        before = {
            record_id: (await rows(conn, PURGE_SNAPSHOT, (record_id,)))[0]
            for record_id in (old_id, error_id, refused_id, young_id)
        }
        assert await purge(conn) == 2
        after = {
            record_id: (await rows(conn, PURGE_SNAPSHOT, (record_id,)))[0]
            for record_id in before
        }
        assert await purge(conn) == 0
    old_after = after[old_id]
    assert old_after[:2] == (None, None)
    assert old_after[2] is not None
    assert old_after[3:] == before[old_id][3:]
    assert before[old_id][7] == "escalate" and before[old_id][8] is not None
    assert after[error_id][0] is None and after[error_id][2] is not None
    assert after[error_id][3:] == before[error_id][3:]
    assert after[refused_id] == before[refused_id]
    assert after[refused_id][2] is None
    assert after[young_id] == before[young_id]
    assert after[young_id][2] is None
    async with await role_conn(pg_db, "jev_runtime") as conn:
        source = await find_reusable(
            conn,
            reuse_key(
                old_answer.body, old_answer.model_sent, old_answer.questions.version
            ),
        )
        assert source.id == old_id
        assert await spent_today(conn) == spent
    async with await role_conn(pg_db, "jev_migrate") as conn:
        async with conn.transaction():
            edge = await value(conn, "select now() - interval '90 days'")
            edge_id = await write(
                conn, answered(caller="router", received_at=edge, body="edge body")
            )
            assert await purge(conn) == 0
        body, raw_reply, purged_at = (await rows(conn, PURGE_SNAPSHOT, (edge_id,)))[0][
            :3
        ]
        assert (body, purged_at) == ("edge body", None)
        assert raw_reply is not None


@pytest.mark.anyio
async def test_case20_only_the_owner_can_purge(pg_db):
    await migrated(pg_db)
    for role in ("jev_runtime", "jev_read"):
        async with await role_conn(pg_db, role) as conn:
            with pytest.raises(InsufficientPrivilege):
                await purge(conn)


@pytest.mark.anyio
async def test_case21_database_checks_hold_without_python(pg_db):
    """mutmut doesn't mutate SQL, so these pin the checks no Python test reaches."""
    await migrated(pg_db)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, answered(caller="router"))
        refused_id = await write(conn, outcome("refused", refusal="bad"))
    insert_label = "insert into labels(record_id, question, label, labeller) values (%s, %s, %s, %s)"
    spend = "select day, cost_usd from spend_days order by day"
    async with await role_conn(pg_db, "jev_migrate") as conn:
        spend_before = await rows(conn, spend)
        for sql, params, kind, constraint in (
            (
                insert_label,
                (record_id, "sec", "  ", "mark"),
                CheckViolation,
                "labels_label_text",
            ),
            (
                insert_label,
                (record_id, "sec", "true", "  "),
                CheckViolation,
                "labels_labeller_text",
            ),
            (
                insert_label,
                (999999, "sec", "true", "mark"),
                ForeignKeyViolation,
                "labels_record_id_fkey",
            ),
            (
                "insert into spend_days(day, cost_usd) values ('2000-01-01', -1)",
                (),
                CheckViolation,
                "spend_days_cost_usd_check",
            ),
            (
                "update records set decided = 'escalate', decided_at = now() where id = %s",
                (refused_id,),
                CheckViolation,
                "records_decided_outcome",
            ),
        ):
            error = await error_of(conn, sql, params)
            assert isinstance(error, kind), (params, error)
            assert error.diag.constraint_name == constraint, (params, error)
        assert await value(conn, "select count(*) from labels") == 0
        assert await rows(conn, spend) == spend_before
        assert await decision_row(conn, refused_id) == (None, None)
