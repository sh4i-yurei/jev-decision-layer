from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json

from psycopg.types.json import Json, Jsonb

from .questions import FORM_KIND, QuestionSet


@dataclass(frozen=True)
class NoulAnswer:
    p: float


@dataclass(frozen=True)
class ChoiceAnswer:
    choice: str
    probabilities: dict[str, float]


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
            }
        )
        for name, answer in answers.items()
    }


def _answers_from_wire(wire):
    return {
        name: (
            NoulAnswer(value["p"])
            if value["type"] == "noul"
            else ChoiceAnswer(value["choice"], value["probabilities"])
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
        "select id,model_answered,answers from records where reuse_key=%s and outcome='answered' order by id limit 1",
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
