"""One TypeSafe attempt and its record-ready result."""

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal

import httpx

from . import pin, wire
from .answers import ChoiceAnswer, NoulAnswer
from .decisions import Attempt, Record
from .questions import QuestionSet


REPLY_LIMIT = 1048576


@dataclass(frozen=True)
class Forwarded:
    outcome: str
    model_sent: str
    model_answered: str | None
    raw_reply: str | None
    answers: dict[str, NoulAnswer | ChoiceAnswer] | None
    input_tokens: int | None
    output_tokens: int | None
    cost_usd: Decimal | None
    request_id: str | None
    error: str | None
    attempts: tuple[Attempt, ...]

    def to_record(
        self,
        caller: str,
        received_at: datetime,
        questions: QuestionSet,
        cutoffs_named: bool,
        body: str,
        replacements: int,
    ) -> Record:
        return Record(
            caller=caller,
            outcome=self.outcome,
            received_at=received_at,
            questions=questions,
            cutoffs_named=cutoffs_named,
            body=body,
            replacements=replacements,
            model_sent=self.model_sent,
            model_answered=self.model_answered,
            raw_reply=self.raw_reply,
            answers=self.answers,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cost_usd=self.cost_usd,
            request_id=self.request_id,
            error=self.error,
            attempts=self.attempts,
        )


def make_client(transport=None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(30, connect=10, pool=10),
        follow_redirects=False,
        trust_env=False,
        transport=transport,
    )


async def forward(
    client: httpx.AsyncClient, key: str, body: str, questions: QuestionSet
) -> Forwarded:
    started_at = datetime.now(timezone.utc)
    started = time.monotonic()
    status = None
    request_id = None
    raw_reply = None
    model_answered = None
    answers = None
    input_tokens = None
    output_tokens = None
    cost_usd = None
    outcome = "error"
    error = None

    try:
        async with client.stream(
            "POST",
            pin.ENDPOINT,
            content=body.encode("utf-8"),
            headers={
                "Authorization": "Bearer " + key,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
        ) as response:
            status = response.status_code
            request_id = response.headers.get(pin.REQUEST_ID_HEADER)
            raw = bytearray()
            over_limit = False
            async for chunk in response.aiter_raw():
                remaining = REPLY_LIMIT - len(raw)
                raw.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    over_limit = True
                    break
            raw_bytes = bytes(raw)
            raw_reply = raw_bytes.decode("utf-8", errors="backslashreplace").replace(
                "\x00", "\\x00"
            )
            if over_limit:
                error = f"upstream reply over {REPLY_LIMIT} bytes"
            elif status == 400 and wire.is_unknown_model(raw_bytes):
                outcome = "model_retired"
            elif status != 200:
                error = f"upstream status {status}"
            else:
                encoding = response.headers.get("content-encoding", "identity")
                if encoding.lower() != "identity":
                    error = f"upstream encoding {encoding}"
                else:
                    try:
                        checked = wire.check_reply(raw_bytes, questions)
                    except wire.ReplyError as exc:
                        error = f"reply check: {exc.reason}"
                    else:
                        if not request_id:
                            error = "reply check: request_id"
                        else:
                            outcome = "answered"
                            model_answered = checked.model
                            answers = checked.answers
                            input_tokens = checked.input_tokens
                            output_tokens = checked.output_tokens
                            cost_usd = wire.cost_for(input_tokens)
            if status == 200 and outcome != "answered":
                usage = wire.usage_of(raw_bytes)
                if usage is not None:
                    input_tokens, output_tokens = usage
                    cost_usd = wire.cost_for(input_tokens)
    except httpx.RequestError as exc:
        error = "upstream " + type(exc).__name__
        raw_reply = None

    attempt = Attempt(started_at, time.monotonic() - started, status, error)
    return Forwarded(
        outcome,
        pin.MODEL,
        model_answered,
        raw_reply,
        answers,
        input_tokens,
        output_tokens,
        cost_usd,
        request_id,
        error,
        (attempt,),
    )
