"""TypeSafe attempts, the waits between them, and their record-ready result."""

import asyncio
import contextlib
import random
import re
import sys
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from decimal import Decimal
from email.utils import parsedate_to_datetime

import httpx

from . import limits, pin, wire
from .answers import ChoiceAnswer, NoulAnswer
from .decisions import Attempt, Record
from .questions import QuestionSet


REPLY_LIMIT = 1048576
# Failures that pass on their own are tried until they do; these others only a few times.
UNLIMITED_STATUSES = frozenset({429, 503, 529})
LIMITED_STATUSES = frozenset({408, 500, 502, 504})
LOST = (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)
# No connection was made, so TypeSafe never saw the request.
NEVER_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
LIMITED_ATTEMPTS = 5
WAIT_LIMIT = 60
# An attempt with less time left than this would mostly be paid for and thrown away.
LEAST_ATTEMPT = 0.5
# A shorter attempt that the caller's deadline cut off says nothing about TypeSafe.
HANGING_AFTER = 5
# Every call fails on these, whatever the request says.
REFUSAL_STATUSES = frozenset({401, 402, 403})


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
    # One call leaves this empty; `forward` fills in every attempt of the request.
    attempts: tuple[Attempt, ...] = ()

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


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def retry_class(status: int | None, exc: Exception | None) -> str:
    """`unlimited`, `limited` or `final`: whether an attempt is worth repeating."""
    # A status other than success says what happened even when its body broke off.
    if exc is not None and (status is None or 200 <= status < 300):
        return "unlimited" if isinstance(exc, LOST) else "final"
    if status in UNLIMITED_STATUSES:
        return "unlimited"
    return "limited" if status in LIMITED_STATUSES else "final"


def _sent_wait(headers, now: datetime) -> float | None:
    """The seconds the reply asks for, or None when it names none that can be read."""
    value = headers.get("retry-after-ms", "")
    if re.fullmatch(r"[0-9]+(\.[0-9]+)?", value):
        return float(value) / 1000
    value = headers.get("retry-after", "")
    # float, not int: int refuses thousands of digits.
    if re.fullmatch(r"[0-9]+", value):
        return float(value)
    try:
        return (parsedate_to_datetime(value) - now).total_seconds()
    except Exception:
        # The date parser's errors aren't a fixed list, and one that escaped here
        # would lose the request's record.
        return None


def wait_for(headers, kind: str, failures: int, rand, now: datetime) -> float:
    """The seconds to wait after the `failures`th failure of class `kind`."""
    if kind == "unlimited":
        # The power stays a whole number: a float overflows after about 1,000.
        own = min(WAIT_LIMIT, 2 ** (failures - 1)) * (0.5 + rand() / 2)
    else:
        own = 2 ** (failures - 1)
    sent = _sent_wait(headers, now)
    # A sent wait can only lengthen ours, so a sent 0 can't make the loop spin.
    return own if sent is None else max(own, min(WAIT_LIMIT, sent))


class Progress:
    """The attempts of one request so far, readable when it is cut off."""

    def __init__(self):
        self.monotonic = time.monotonic
        self.finished: list[Attempt] = []
        # The running attempt's start as wall time and monotonic time.
        self.running: tuple[datetime, float] | None = None

    def attempts(self, error: str) -> tuple[Attempt, ...]:
        if self.running is None:
            return tuple(self.finished)
        started_at, started = self.running
        cut = Attempt(started_at, self.monotonic() - started, None, error)
        return (*self.finished, cut)


async def forward(
    client: httpx.AsyncClient,
    key: str,
    body: str,
    questions: QuestionSet,
    *,
    sleep=asyncio.sleep,
    rand=random.random,
    clock=utcnow,
    progress: Progress | None = None,
    deadline_at: float | None = None,
    monotonic=time.monotonic,
    observe=lambda signal: None,
    claim: limits.Claim | None = None,
) -> Forwarded:
    """Send the request, trying again while its failure may pass and time is left.

    `deadline_at` is on the `monotonic` clock. `observe` is told after each attempt what
    it says about TypeSafe: `answer`, `refusal`, `failure` or None. With a `claim`,
    each attempt waits for a place and is sent only while the day's cap allows it.
    """
    if progress is None:
        progress = Progress()
    progress.monotonic = monotonic
    failures = {"limited": 0, "unlimited": 0}
    result = None

    def left() -> float:
        return float("inf") if deadline_at is None else deadline_at - monotonic()

    def stopped(outcome: str, error: str) -> Forwarded:
        # The last failed attempt's reply stays on the record.
        last = result or Forwarded(
            outcome, pin.MODEL, None, None, None, None, None, None, None, None
        )
        return replace(
            last,
            outcome=outcome,
            error=error,
            attempts=tuple(progress.finished),
        )

    def timed_out() -> Forwarded:
        return stopped("timed_out", "deadline")

    def unknown() -> None:
        if claim is not None:
            claim.unknown()

    while True:
        if left() < LEAST_ATTEMPT:
            return timed_out()
        until = None
        if deadline_at is not None:
            until = asyncio.get_running_loop().time() + left()
        turn = contextlib.nullcontext() if claim is None else claim.turn(until)
        try:
            async with turn:
                # The wait for a place and the spend read may have used the time up.
                if left() < LEAST_ATTEMPT:
                    return timed_out()
                try:
                    result, kind, headers = await _attempt(
                        client,
                        key,
                        body,
                        questions,
                        progress,
                        deadline_at,
                        observe,
                        unknown,
                    )
                except asyncio.CancelledError:
                    # A caller that left, or a stop: the request may be on its way.
                    unknown()
                    raise
        except limits.OutOfTime:
            return timed_out()
        except limits.OverCap:
            return stopped("spend_cap", "spend cap")
        except limits.SpendUnread:
            return stopped("error", "spend read")
        if kind != "final":
            failures[kind] += 1
            if kind == "unlimited" or failures[kind] < LIMITED_ATTEMPTS:
                wait = wait_for(headers, kind, failures[kind], rand, clock())
                if left() - wait < LEAST_ATTEMPT:
                    return timed_out()
                await sleep(wait)
                continue
        return replace(result, attempts=tuple(progress.finished))


def _signal(outcome: str, status: int | None, kind: str) -> str | None:
    """What one finished attempt says about whether TypeSafe is working."""
    if outcome == "answered":
        return "answer"
    if outcome == "model_retired" or status in REFUSAL_STATUSES:
        return "refusal"
    return None if kind == "final" else "failure"


async def _close(response: httpx.Response) -> None:
    """Close a reply. What has been read stands, whatever closing does."""
    try:
        await response.aclose()
    except Exception as exc:
        print(f"jev: upstream close failed: {type(exc).__name__}", file=sys.stderr)


async def _attempt(
    client: httpx.AsyncClient,
    key: str,
    body: str,
    questions: QuestionSet,
    progress: Progress,
    deadline_at: float | None,
    observe,
    unknown,
):
    """One call: its result without attempts, its retry class and reply headers."""
    started_at = datetime.now(timezone.utc)
    started = progress.monotonic()
    progress.running = (started_at, started)
    status = None
    headers = {}
    failure = None
    request_id = None
    raw_reply = None
    model_answered = None
    answers = None
    input_tokens = None
    output_tokens = None
    cost_usd = None
    outcome = "error"
    error = None

    response = None
    loop = asyncio.get_running_loop()
    until = None
    if deadline_at is not None:
        until = loop.time() + (deadline_at - progress.monotonic())
    limit = asyncio.timeout_at(until)
    cut = False

    try:
        # The limit covers sending and reading. Closing comes after it, below.
        async with limit:
            request = client.build_request(
                "POST",
                pin.ENDPOINT,
                content=body.encode("utf-8"),
                headers={
                    "Authorization": "Bearer " + key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Accept-Encoding": "identity",
                },
            )
            response = await client.send(request, stream=True)
            status = response.status_code
            headers = response.headers
            request_id = response.headers.get(pin.REQUEST_ID_HEADER)
            raw = bytearray()
            over_limit = False
            async for chunk in response.stream:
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
        failure = exc
        error = "upstream " + type(exc).__name__
        raw_reply = None
    except TimeoutError:
        if not limit.expired():
            raise
        cut = True
    finally:
        if response is not None:
            await _close(response)

    cut = cut or (failure is not None and limit.expired())
    # A cut can fall while connecting, and then nobody knows whether it was sent.
    never_sent = not cut and isinstance(failure, NEVER_SENT)
    # A status other than success is taken as not billed.
    if cost_usd is None and status in (None, 200) and not never_sent:
        unknown()

    if cut:
        # A cut attempt had no reply, so nothing of one is kept.
        status = None
        headers = {}
        request_id = raw_reply = None
        outcome, error = "timed_out", "deadline"

    # No await between these two, so a cancel can't lose an attempt or count it twice.
    ran = progress.monotonic() - started
    progress.finished.append(Attempt(started_at, ran, status, error))
    progress.running = None
    result = Forwarded(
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
    )
    kind = "final" if cut else retry_class(status, failure)
    if cut:
        observe("failure" if ran >= HANGING_AFTER else None)
    else:
        observe(_signal(outcome, status, kind))
    return result, kind, headers
