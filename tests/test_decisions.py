import asyncio
import hashlib
import json
from dataclasses import replace
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import anyio
import psycopg
import pytest

from conftest import role_conn
from jev_decision_layer.decisions import (
    Attempt,
    ChoiceAnswer,
    NoulAnswer,
    Record,
    find_reusable,
    reuse_key,
    write,
    write_reused,
)
from jev_decision_layer.questions import QuestionSet
from jev_decision_layer.schema import migrate

FIXTURES = Path(__file__).parent / "fixtures"


def router_set(**kwargs):
    return QuestionSet.from_wire(
        json.loads((FIXTURES / "router.json").read_text()), **kwargs
    )


def reply():
    return (FIXTURES / "router_reply.txt").read_text()


def answered(**kwargs):
    content = json.loads(reply())
    answers = {
        name: NoulAnswer(value["noul"])
        if value["type"] == "noul"
        else ChoiceAnswer(
            value["choice"], value["probabilities"], value.get("confidence")
        )
        for name, value in content["answers"].items()
    }
    values = dict(
        caller="test",
        outcome="answered",
        received_at=datetime.now(timezone.utc),
        questions=router_set(),
        body='{"state":"é"}',
        model_sent=content["model"],
        model_answered=content["model"],
        raw_reply=reply(),
        answers=answers,
        input_tokens=2279,
        output_tokens=103,
        cost_usd=Decimal("0.000123456"),
        request_id="req_test",
        replacements=1,
        attempts=(
            Attempt(datetime.now(timezone.utc), 0.2, 529),
            Attempt(datetime.now(timezone.utc), 0.1, 200),
        ),
    )
    values.update(kwargs)
    return Record(**values)


def test_reuse_key():
    expected = hashlib.sha256('["v","jev-1.14.0","b"]'.encode()).hexdigest()
    assert reuse_key("b", "jev-1.14.0", "v") == expected
    assert reuse_key('a","b', "c", "v") != reuse_key("a", 'b","c', "v")
    assert (
        reuse_key("é", "m", "v") == hashlib.sha256('["v","m","é"]'.encode()).hexdigest()
    )
    assert (
        len(
            {
                reuse_key("b", "m", "v"),
                reuse_key("c", "m", "v"),
                reuse_key("b", "n", "v"),
                reuse_key("b", "m", "w"),
            }
        )
        == 4
    )


@pytest.mark.anyio
async def test_write_round_trip(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    record = answered()
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, record)
        assert isinstance(record_id, int)
    async with await role_conn(pg_db, "jev_read") as conn:
        row = await (
            await conn.execute(
                "select body, raw_reply, answers::text, cutoffs, cutoffs_named, input_tokens, output_tokens, cost_usd, replacements from records where id=%s",
                (record_id,),
            )
        ).fetchone()
        assert row[0:2] == (record.body, record.raw_reply)
        assert list(json.loads(row[2])) == ["sec", "dep", "kind"]
        assert list(json.loads(row[2])["kind"]["probabilities"]) == list(
            record.answers["kind"].probabilities
        )
        assert row[3:5] == ({"sec": [0.7, 0.3], "dep": [0.7, 0.3]}, False)
        assert row[5:] == (2279, 103, Decimal("0.000123456"), 1)
        assert (
            await (
                await conn.execute(
                    "select n,status from attempts where record_id=%s order by n",
                    (record_id,),
                )
            ).fetchall()
        ) == [(1, 529), (2, 200)]


@pytest.mark.anyio
async def test_reuse_first_answer_and_copy(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    record = answered()
    async with await role_conn(pg_db, "jev_runtime") as conn:
        first = await write(conn, record)
        await write(conn, record)
        key = reuse_key(record.body, record.model_sent, record.questions.version)
        source = await find_reusable(conn, key)
        assert source.id == first
        assert source.answers == record.answers
        copy = await write_reused(
            conn,
            source,
            caller="other",
            received_at=record.received_at,
            body=record.body,
            questions=record.questions,
            cutoffs_named=True,
            replacements=2,
        )
        assert (await find_reusable(conn, key)).id == first
    async with await role_conn(pg_db, "jev_read") as conn:
        row = await (
            await conn.execute(
                "select outcome,reused_from,replacements,input_tokens,cost_usd,model_answered,cutoffs_named from records where id=%s",
                (copy,),
            )
        ).fetchone()
        assert row == ("reused", first, 2, None, None, record.model_answered, True)


@pytest.mark.anyio
async def test_answered_reuse_key_uses_model_sent(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    record = answered(model_sent="sent", model_answered="reply")
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, record)
        sent_key = reuse_key(record.body, "sent", record.questions.version)
        reply_key = reuse_key(record.body, "reply", record.questions.version)
        assert (await find_reusable(conn, sent_key)).id == record_id
        assert await find_reusable(conn, reply_key) is None


@pytest.mark.anyio
async def test_zero_tokens_and_cost_are_valid(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(
            conn, answered(input_tokens=0, output_tokens=0, cost_usd=Decimal("0"))
        )
    async with await role_conn(pg_db, "jev_read") as conn:
        assert (
            await (
                await conn.execute(
                    "select input_tokens,output_tokens,cost_usd from records where id=%s",
                    (record_id,),
                )
            ).fetchone()
        ) == (0, 0, Decimal("0"))


@pytest.mark.anyio
@pytest.mark.parametrize("bad", [Decimal("0.0000000001"), 0.0001, Decimal("-0.1")])
async def test_cost_rejected_before_database(pg_db, bad):
    record = answered(cost_usd=bad)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        with pytest.raises(ValueError, match="cost_usd"):
            await write(conn, record)


@pytest.mark.anyio
async def test_attempt_error_rolls_back(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    record = answered(attempts=(Attempt(datetime.now(timezone.utc), 0.1, 99),))
    async with await role_conn(pg_db, "jev_runtime") as conn:
        with pytest.raises(psycopg.errors.CheckViolation):
            await write(conn, record)
    async with await role_conn(pg_db, "jev_read") as conn:
        for table in ("question_sets", "records", "attempts"):
            assert (
                await (await conn.execute(f"select count(*) from {table}")).fetchone()
            )[0] == 0


@pytest.mark.anyio
async def test_purge_keeps_reusable_answer(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    record = answered()
    async with await role_conn(pg_db, "jev_runtime") as conn:
        record_id = await write(conn, record)
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await conn.execute(
            "update records set body=null, raw_reply=null, purged_at=now() where id=%s",
            (record_id,),
        )
        with pytest.raises(psycopg.errors.CheckViolation):
            await conn.execute(
                "update records set purged_at=null where id=%s", (record_id,)
            )
    async with await role_conn(pg_db, "jev_read") as conn:
        source = await find_reusable(
            conn, reuse_key(record.body, record.model_sent, record.questions.version)
        )
        assert source.id == record_id


def test_answer_forms_preserve_option_order():
    from jev_decision_layer.decisions import _answers_from_wire, _answers_to_wire

    original = answered().answers
    wire = _answers_to_wire(original)
    assert list(wire) == ["sec", "dep", "kind"]
    assert list(wire["kind"]["probabilities"]) == list(original["kind"].probabilities)
    assert wire["kind"]["type"] == "choice"
    assert _answers_from_wire(json.loads(json.dumps(wire))) == original


@pytest.mark.anyio
async def test_write_validation_matrix(pg_db):
    required = {
        "answered": (
            "questions",
            "body",
            "model_sent",
            "model_answered",
            "raw_reply",
            "answers",
            "input_tokens",
            "output_tokens",
            "cost_usd",
            "request_id",
        ),
        "reused": ("questions", "body", "model_answered", "answers", "reused_from"),
        "refused": ("refusal",),
        "spend_cap": (),
        "timed_out": (),
        "abandoned": (),
        "model_retired": ("model_sent",),
        "error": ("error",),
    }
    forbidden = {
        "answered": ("refusal", "error", "reused_from"),
        "reused": (
            "raw_reply",
            "refusal",
            "error",
            "request_id",
            "input_tokens",
            "output_tokens",
            "cost_usd",
        ),
        "refused": ("body", "answers", "raw_reply", "reused_from", "error"),
        "spend_cap": ("answers", "refusal", "reused_from"),
        "timed_out": ("answers", "refusal", "reused_from"),
        "abandoned": ("answers", "refusal", "reused_from"),
        "model_retired": ("answers", "refusal", "reused_from"),
        "error": ("answers", "refusal", "reused_from"),
    }
    valid = {
        "answered": answered(),
        "reused": answered(
            outcome="reused",
            model_sent=None,
            raw_reply=None,
            input_tokens=None,
            output_tokens=None,
            cost_usd=None,
            request_id=None,
            reused_from=1,
        ),
        "refused": Record(
            caller="x",
            outcome="refused",
            received_at=datetime.now(timezone.utc),
            refusal="bad",
        ),
        "spend_cap": Record(
            caller="x", outcome="spend_cap", received_at=datetime.now(timezone.utc)
        ),
        "timed_out": Record(
            caller="x", outcome="timed_out", received_at=datetime.now(timezone.utc)
        ),
        "abandoned": Record(
            caller="x", outcome="abandoned", received_at=datetime.now(timezone.utc)
        ),
        "model_retired": Record(
            caller="x",
            outcome="model_retired",
            received_at=datetime.now(timezone.utc),
            model_sent="m",
        ),
        "error": Record(
            caller="x",
            outcome="error",
            received_at=datetime.now(timezone.utc),
            error="failed",
        ),
    }
    async with await role_conn(pg_db, "jev_runtime") as conn:
        for outcome, record in valid.items():
            for field in required[outcome]:
                with pytest.raises(ValueError, match=field):
                    await write(conn, replace(record, **{field: None}))
            for field in forbidden[outcome]:
                value = (
                    1
                    if field in ("reused_from", "input_tokens", "output_tokens")
                    else (Decimal("1") if field == "cost_usd" else "bad")
                )
                with pytest.raises(ValueError, match=field):
                    await write(conn, replace(record, **{field: value}))
        for field, value in (
            ("outcome", "maybe"),
            ("replacements", -1),
            ("input_tokens", -1),
            ("output_tokens", -1),
            ("cutoffs_named", None),
        ):
            with pytest.raises(ValueError, match=field):
                await write(conn, replace(answered(), **{field: value}))


@pytest.mark.anyio
async def test_concurrent_writers_share_question_set(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)

    async def run():
        async with await role_conn(pg_db, "jev_runtime") as conn:
            return await write(conn, answered())

    ids = await asyncio.gather(run(), run())
    assert ids[0] != ids[1]
    async with await role_conn(pg_db, "jev_read") as conn:
        assert (
            await (await conn.execute("select count(*) from question_sets")).fetchone()
        )[0] == 1


@pytest.mark.anyio
async def test_cutoffs_and_refusal_without_set(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        first = await write(conn, answered())
        second = await write(
            conn,
            answered(
                questions=router_set(cutoffs={"sec": (0.8, 0.2)}), cutoffs_named=True
            ),
        )
        refused = await write(
            conn,
            Record(
                caller="x",
                outcome="refused",
                received_at=datetime.now(timezone.utc),
                refusal="bad",
            ),
        )
    async with await role_conn(pg_db, "jev_read") as conn:
        assert (
            await (await conn.execute("select count(*) from question_sets")).fetchone()
        )[0] == 1
        assert (
            await (
                await conn.execute(
                    "select cutoffs,cutoffs_named from records where id=%s", (first,)
                )
            ).fetchone()
        ) == ({"sec": [0.7, 0.3], "dep": [0.7, 0.3]}, False)
        assert (
            await (
                await conn.execute(
                    "select cutoffs,cutoffs_named from records where id=%s", (second,)
                )
            ).fetchone()
        ) == ({"sec": [0.8, 0.2], "dep": [0.7, 0.3]}, True)
        assert (
            await (
                await conn.execute(
                    "select cutoffs,cutoffs_named from records where id=%s", (refused,)
                )
            ).fetchone()
        ) == (None, None)


@pytest.mark.anyio
async def test_question_set_rows_follow_wording(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    original = router_set()
    changed_wire = original.wire()
    changed_wire["sec"]["instructions"] += " New wording."
    changed = QuestionSet.from_wire(changed_wire)
    assert changed.version != original.version
    async with await role_conn(pg_db, "jev_runtime") as conn:
        await write(conn, answered())
        await write(conn, answered())
        await write(conn, answered(questions=changed))
    async with await role_conn(pg_db, "jev_read") as conn:
        rows = await (
            await conn.execute(
                "select version, form, form_kind from question_sets order by version"
            )
        ).fetchall()
    assert rows == sorted(
        [
            (original.version, original.canonical, "sorted-wire-json-v1"),
            (changed.version, changed.canonical, "sorted-wire-json-v1"),
        ]
    )


@pytest.mark.anyio
async def test_non_answer_never_reused(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    questions = router_set()
    key = reuse_key("different", "m", questions.version)
    async with await role_conn(pg_db, "jev_runtime") as conn:
        assert await find_reusable(conn, key) is None
        error_id = await write(
            conn,
            Record(
                caller="x",
                outcome="error",
                received_at=datetime.now(timezone.utc),
                questions=questions,
                body="different",
                model_sent="m",
                error="failed",
            ),
        )
        refused_id = await write(
            conn,
            Record(
                caller="x",
                outcome="refused",
                received_at=datetime.now(timezone.utc),
                questions=questions,
                model_sent="m",
                refusal="bad",
            ),
        )
        assert await find_reusable(conn, key) is None
        source_record = answered(body="source", model_sent="m", model_answered="m")
        source_id = await write(conn, source_record)
        source = await find_reusable(conn, reuse_key("source", "m", questions.version))
        assert source.id == source_id
        reused_id = await write_reused(
            conn,
            source,
            caller="x",
            received_at=datetime.now(timezone.utc),
            body="different",
            questions=questions,
            cutoffs_named=False,
            replacements=0,
        )
        assert await find_reusable(conn, key) is None
    async with await role_conn(pg_db, "jev_read") as conn:
        assert (
            await (
                await conn.execute(
                    "select reuse_key from records where id in (%s,%s) order by id",
                    (error_id, refused_id),
                )
            ).fetchall()
        ) == [(None,), (None,)]
        assert (
            await (
                await conn.execute(
                    "select reuse_key from records where id=%s", (reused_id,)
                )
            ).fetchone()
        )[0] == key


@pytest.mark.anyio
async def test_cancelled_write_rolls_back_after_record(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    blocker = await role_conn(pg_db, "jev_migrate")
    await blocker.execute("begin")
    await blocker.execute("lock table attempts in access exclusive mode")
    writer = await role_conn(pg_db, "jev_runtime")
    try:
        with anyio.move_on_after(0.5) as scope:
            await write(writer, answered())
        assert scope.cancelled_caught
    finally:
        await writer.close()
        await blocker.execute("rollback")
        await blocker.close()
    async with await role_conn(pg_db, "jev_read") as conn:
        for table in ("question_sets", "records", "attempts"):
            assert (
                await (await conn.execute(f"select count(*) from {table}")).fetchone()
            )[0] == 0


@pytest.mark.anyio
async def test_cancelled_write_on_question_set_conflict(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    record = answered()
    blocker = await role_conn(pg_db, "jev_migrate")
    await blocker.execute("begin")
    await blocker.execute(
        "insert into question_sets(version,form,form_kind) values (%s,%s,%s)",
        (record.questions.version, record.questions.canonical, "sorted-wire-json-v1"),
    )
    writer = await role_conn(pg_db, "jev_runtime")
    try:
        with anyio.move_on_after(0.5) as scope:
            await write(writer, record)
        assert scope.cancelled_caught
    finally:
        await writer.close()
        await blocker.execute("commit")
        await blocker.close()
    async with await role_conn(pg_db, "jev_read") as conn:
        assert (
            await (await conn.execute("select count(*) from question_sets")).fetchone()
        )[0] == 1
        for table in ("records", "attempts"):
            assert (
                await (await conn.execute(f"select count(*) from {table}")).fetchone()
            )[0] == 0
