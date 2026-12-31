from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json

from psycopg.types.json import Json, Jsonb

from .answers import ChoiceAnswer, NoulAnswer
from .questions import FORM_KIND, QuestionSet


@dataclass(frozen=True)
class Reusable:
    id: int
    model_answered: str
    answers: dict[str, NoulAnswer | ChoiceAnswer]


@dataclass(frozen=True)
class Attempt:
    started_at: object
    seconds: float
    status: int | None = None
    error: str | None = None


@dataclass(frozen=True)
class Record:
    caller: str
    outcome: str
    received_at: object
    questions: QuestionSet | None = None
    cutoffs_named: bool = False
    body: str | None = None
    replacements: int = 0
    model_sent: str | None = None
    model_answered: str | None = None
    raw_reply: str | None = None
    answers: dict[str, NoulAnswer | ChoiceAnswer] | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: object = None
    request_id: str | None = None
    refusal: str | None = None
    error: str | None = None
    reused_from: int | None = None
    attempts: tuple[Attempt, ...] = ()


def reuse_key(body, model, version):
    payload = json.dumps(
        [version, model, body], ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _answers_to_wire(answers):
    return {
        name: (
            {"type": "noul", "p": answer.p}
            if isinstance(answer, NoulAnswer)
            else {
                "type": "choice",
                "choice": answer.choice,
                "probabilities": answer.probabilities,
                **(
                    {"confidence": answer.confidence}
                    if answer.confidence is not None
                    else {}
                ),
            }
        )
        for name, answer in answers.items()
    }


def _answers_from_wire(wire):
    return {
        name: (
            NoulAnswer(value["p"])
            if value["type"] == "noul"
            else ChoiceAnswer(
                value["choice"], value["probabilities"], value.get("confidence")
            )
        )
        for name, value in wire.items()
    }


REQUIRED = {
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
FORBIDDEN = {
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


def _validate(record):
    if record.outcome not in REQUIRED:
        raise ValueError("outcome")
    for field in REQUIRED[record.outcome]:
        if getattr(record, field) is None:
            raise ValueError(field)
    for field in FORBIDDEN[record.outcome]:
        if getattr(record, field) is not None:
            raise ValueError(field)
    if not isinstance(record.replacements, int) or record.replacements < 0:
        raise ValueError("replacements")
    for field in ("input_tokens", "output_tokens"):
        value = getattr(record, field)
        if value is not None and (not isinstance(value, int) or value < 0):
            raise ValueError(field)
    cost = record.cost_usd
    if cost is not None and (
        not isinstance(cost, Decimal)
        or not cost.is_finite()
        or cost < 0
        or cost.as_tuple().exponent < -9
    ):
        raise ValueError("cost_usd")
    if record.questions is not None and not isinstance(record.cutoffs_named, bool):
        raise ValueError("cutoffs_named")


async def write(conn, record):
    _validate(record)
    questions = record.questions
    key = None
    if record.outcome in ("answered", "reused"):
        model = (
            record.model_sent if record.outcome == "answered" else record.model_answered
        )
        key = reuse_key(record.body, model, questions.version)
    async with conn.transaction():
        if questions is not None:
            await conn.execute(
                "insert into question_sets(version,form,form_kind) values (%s,%s,%s) on conflict do nothing",
                (questions.version, questions.canonical, FORM_KIND),
            )
        cursor = await conn.execute(
            """insert into records(received_at,caller,outcome,set_version,cutoffs,cutoffs_named,body,replacements,model_sent,model_answered,raw_reply,answers,input_tokens,output_tokens,cost_usd,request_id,refusal,error,reused_from,reuse_key)
            values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning id""",
            (
                record.received_at,
                record.caller,
                record.outcome,
                questions.version if questions else None,
                Jsonb(questions.cutoffs) if questions else None,
                record.cutoffs_named if questions else None,
                record.body,
                record.replacements,
                record.model_sent,
                record.model_answered,
                record.raw_reply,
                Json(_answers_to_wire(record.answers))
                if record.answers is not None
                else None,
                record.input_tokens,
                record.output_tokens,
                record.cost_usd,
                record.request_id,
                record.refusal,
                record.error,
                record.reused_from,
                key,
            ),
        )
        record_id = (await cursor.fetchone())[0]
        for number, attempt in enumerate(record.attempts, start=1):
            await conn.execute(
                "insert into attempts(record_id,n,started_at,seconds,status,error) values (%s,%s,%s,%s,%s,%s)",
                (
                    record_id,
                    number,
                    attempt.started_at,
                    attempt.seconds,
                    attempt.status,
                    attempt.error,
                ),
            )
    return record_id


async def find_reusable(conn, key):
    cursor = await conn.execute(
        """select id,model_answered,answers from records
        where reuse_key=%s and outcome='answered'
        and not exists (
            select 1 from json_each(records.answers) as item
            where item.value->>'type'='choice'
            and (case when json_typeof(item.value->'confidence')='number'
                then (item.value->>'confidence')::numeric between 0 and 1
                else false end) is not true
        )
        order by id limit 1""",
        (key,),
    )
    row = await cursor.fetchone()
    return None if row is None else Reusable(row[0], row[1], _answers_from_wire(row[2]))


async def write_reused(
    conn, source, *, caller, received_at, body, questions, cutoffs_named, replacements
):
    return await write(
        conn,
        Record(
            caller=caller,
            outcome="reused",
            received_at=received_at,
            questions=questions,
            cutoffs_named=cutoffs_named,
            body=body,
            replacements=replacements,
            model_answered=source.model_answered,
            answers=source.answers,
            reused_from=source.id,
        ),
    )


class DecisionError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class LabelError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


DECIDED_MAX = 200


def _blank(value):
    return not isinstance(value, str) or not value.strip()


async def record_decision(conn, record_id, caller, decided):
    """Record what the caller's code decided for one of its answered records.

    Runs as jev_runtime, whose only way to change a record is the record_decision
    database function. Returns True when the decision was recorded and False when
    the same decision was already there.
    """
    if _blank(decided) or len(decided) > DECIDED_MAX:
        raise DecisionError("bad_value")
    cursor = await conn.execute(
        "select record_decision(%s, %s, %s)", (record_id, caller, decided)
    )
    result = (await cursor.fetchone())[0]
    if result == "recorded":
        return True
    if result == "same":
        return False
    raise DecisionError(result)


async def spent_today(conn):
    """Return what the records written today, by the UTC day, cost. Runs as jev_runtime.

    The result always has the column's scale of 9 places, including when nothing
    was spent yet.
    """
    cursor = await conn.execute(
        "select cost_usd from spend_days where day = (now() at time zone 'UTC')::date"
    )
    row = await cursor.fetchone()
    return Decimal("0.000000000") if row is None else row[0]


async def write_label(conn, record_id, question, label, labeller):
    """Add one label for a question of a record and return the label's id.

    Needs a login with insert on labels, which until slice 05 is only jev_migrate.
    The runtime login can't write labels and the read login can't write anything.
    """
    if _blank(question) or _blank(label) or _blank(labeller):
        raise LabelError("bad_value")
    async with conn.transaction():
        cursor = await conn.execute(
            """select r.set_version, q.form from records r
            left join question_sets q on q.version = r.set_version where r.id = %s""",
            (record_id,),
        )
        row = await cursor.fetchone()
        if row is None:
            raise LabelError("missing")
        if row[0] is None:
            raise LabelError("no_questions")
        form = json.loads(row[1])
        if question not in form:
            raise LabelError("no_such_question")
        asked = form[question]
        allowed = ("true", "false") if asked["type"] == "noul" else asked["criteria"]
        if label not in allowed:
            raise LabelError("bad_label")
        cursor = await conn.execute(
            "insert into labels(record_id, question, label, labeller) values (%s, %s, %s, %s) returning id",
            (record_id, question, label, labeller),
        )
        return (await cursor.fetchone())[0]


async def latest_labels(conn, record_id):
    """Return each question's winning label for a record: the row with the highest id."""
    cursor = await conn.execute(
        """select distinct on (question) question, label from labels
        where record_id = %s order by question, id desc""",
        (record_id,),
    )
    return dict(await cursor.fetchall())


async def purge(conn):
    """Clear the text of records received over 90 days ago and return how many changed.

    Runs as jev_migrate; the other logins have no update on records.
    """
    cursor = await conn.execute(
        """update records set body = null, raw_reply = null, purged_at = now()
        where purged_at is null and received_at < now() - interval '90 days'
        and (body is not null or raw_reply is not null)"""
    )
    return cursor.rowcount
