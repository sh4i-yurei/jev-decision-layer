"""ASGI app for one authenticated, recorded request."""

import asyncio
import json
import os
import random
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit

import psycopg

from . import callers, decisions, intake, limits, pin, scan, upstream, wire
from .answers import ChoiceAnswer


BODY_LIMIT = 1048576
HEALTH_TIMEOUT = 5
DRAIN_SECONDS = 10
# How long failures must span to count as an outage, and how far apart two of them may be.
OUTAGE_AFTER = timedelta(minutes=15)
OUTAGE_GAP = timedelta(minutes=5)
_PATH = urlsplit(pin.ENDPOINT).path


class SettingsError(ValueError):
    """A missing or invalid environment setting."""


def _number(name, default, low, high):
    raw = os.environ.get(name, default)
    digits = raw.lstrip("0") or "0"
    if (
        not re.fullmatch(r"[0-9]+", raw)
        or len(digits) > 5
        or not low <= int(digits) <= high
    ):
        raise SettingsError(name)
    return int(digits)


@dataclass(frozen=True)
class Settings:
    host: str
    key: str = field(repr=False)
    port: int = 8470
    bind: str = "127.0.0.1"
    grace: int = 5
    scanner: Path = Path("/usr/local/bin/betterleaks")
    in_flight: int | None = 4
    cap: Decimal = Decimal(5)

    @classmethod
    def from_env(cls):
        host = os.environ.get("JEV_HOST")
        if not host:
            raise SettingsError("JEV_HOST")
        key = os.environ.get("TYPESAFE_API_KEY")
        key_file = os.environ.get("TYPESAFE_API_KEY_FILE")
        if key and key_file:
            raise SettingsError("TYPESAFE_API_KEY_FILE")
        if key_file:
            try:
                key = Path(key_file).read_bytes().decode("ascii")
            except (OSError, UnicodeError):
                raise SettingsError("TYPESAFE_API_KEY_FILE") from None
            if key.endswith("\n"):
                key = key[:-1]
        key_name = "TYPESAFE_API_KEY_FILE" if key_file else "TYPESAFE_API_KEY"
        if not key or any(not "!" <= char <= "~" for char in key):
            raise SettingsError(key_name)
        port = _number("JEV_PORT", "8470", 1, 65535)
        bind = os.environ.get("JEV_BIND", "127.0.0.1")
        grace = _number("JEV_GRACE_SECONDS", "5", 1, 15)
        scanner = Path(os.environ.get("JEV_BETTERLEAKS", str(cls.scanner)))
        # The scan runs in an empty temporary folder, so a relative path can't work.
        if not scanner.is_absolute():
            raise SettingsError("JEV_BETTERLEAKS")
        in_flight = None
        if os.environ.get("JEV_IN_FLIGHT") != "none":
            in_flight = _number("JEV_IN_FLIGHT", "4", 1, 64)
        cap = os.environ.get("JEV_DAILY_CAP_USD", "5.00")
        if (
            not re.fullmatch(r"[0-9]+(\.[0-9]{1,2})?", cap)
            or not Decimal("0.01") <= Decimal(cap) <= 5
        ):
            raise SettingsError("JEV_DAILY_CAP_USD")
        return cls(host, key, port, bind, grace, scanner, in_flight, Decimal(cap))


class Outage:
    """The current streak of failed attempts, as the health check reports it."""

    def __init__(self, clock):
        self.clock = clock
        self.since = self.latest = None
        self.refused = False

    def note(self, signal):
        if signal == "answer":
            self.since = None
        elif signal is not None:
            now = self.clock()
            refused = signal == "refusal"
            # Nothing retries a refused call, so a quiet spell between two doesn't end it.
            if self.since is None or (
                now - self.latest > OUTAGE_GAP and not (refused and self.refused)
            ):
                self.since = now
            self.latest, self.refused = now, refused

    def report(self):
        if self.since is None or self.latest - self.since < OUTAGE_AFTER:
            return "ok"
        since = self.since.astimezone(timezone.utc).isoformat(timespec="seconds")
        return "failing since " + since


def _loop_time(deadline_at, monotonic):
    """The deadline on the event loop's clock, by the time the injected clock has left."""
    if deadline_at is None:
        return None
    return asyncio.get_running_loop().time() + (deadline_at - monotonic())


async def _first(tasks, until):
    """Wait until one task finishes or the event loop's clock reaches `until`."""
    loop = asyncio.get_running_loop()
    timeout = None if until is None else max(0, until - loop.time())
    await asyncio.wait(tasks, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)


async def _receive(receive, until):
    """The caller's next message, or None when the time ran out first."""
    reading = asyncio.create_task(receive())
    try:
        await _first({reading}, until)
        # A message that is here wins over a deadline that fired at the same moment.
        return reading.result() if reading.done() else None
    finally:
        reading.cancel()


async def _connect():
    timeout = {} if "PGCONNECT_TIMEOUT" in os.environ else {"connect_timeout": 10}
    return await psycopg.AsyncConnection.connect("", autocommit=True, **timeout)


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


async def _answer(send, status, body, extra=()):
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
    ]
    headers.extend(extra)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def _host(value):
    return re.sub(r":\d+$", "", value.lower()).removesuffix(".")


async def _write(record):
    try:
        async with await _connect() as conn:
            return await decisions.write(conn, record)
    except Exception as exc:
        print(f"jev: record write failed: {type(exc).__name__}", file=sys.stderr)
        return None


async def _respond(send, record, record_id, result):
    if record_id is None:
        return await _answer(send, 500, _json({"error": "log"}))
    extra = [(b"x-jev-record-id", str(record_id).encode())]
    if record.outcome == "refused":
        response = json.loads(result.response_body())
        response["record_id"] = record_id
        return await _answer(send, result.status, _json(response), extra)
    if record.outcome == "answered":
        extra.append((b"x-typesafe-request-id", record.request_id.encode("latin-1")))
        return await _answer(send, 200, record.raw_reply.encode("utf-8"), extra)
    if record.outcome == "reused":
        extra.append((b"x-jev-reused-from", str(record.reused_from).encode()))
        answers = {}
        for name, answer in record.answers.items():
            if isinstance(answer, ChoiceAnswer):
                answers[name] = {
                    "type": "choice",
                    "choice": answer.choice,
                    "probabilities": answer.probabilities,
                    "confidence": answer.confidence,
                }
            else:
                answers[name] = {"type": "noul", "noul": answer.p}
        return await _answer(
            send,
            200,
            _json(
                {
                    "model": record.model_answered,
                    "answers": answers,
                    "usage": {"input_tokens": 0, "output_tokens": 0},
                }
            ),
            extra,
        )
    if record.outcome == "model_retired":
        return await _answer(
            send,
            410,
            _json(
                {"error": "model_retired", "model": pin.MODEL, "record_id": record_id}
            ),
            extra,
        )
    if record.outcome == "timed_out":
        return await _answer(
            send,
            504,
            _json({"error": "waited too long", "record_id": record_id}),
            extra,
        )
    if record.outcome == "spend_cap":
        return await _answer(
            send,
            402,
            _json({"error": "spend cap", "record_id": record_id}),
            extra,
        )
    if record.outcome == "error" and record.error in (
        "server stopping",
        "spend read",
        "reuse lookup",
    ):
        return await _answer(
            send,
            503,
            _json({"error": record.error, "record_id": record_id}),
            extra,
        )
    return await _answer(
        send, 502, _json({"error": record.error, "record_id": record_id}), extra
    )


def make_app(
    settings,
    client,
    *,
    sleep=asyncio.sleep,
    rand=random.random,
    clock=upstream.utcnow,
    monotonic=time.monotonic,
):
    abandoned = 0
    outage = Outage(clock)
    requests = set()
    writes = set()
    # More scans at once finish no sooner and can push large ones past their limit.
    slots = asyncio.Semaphore(2)
    # The scan's own threads, so it never fills the pool that does name lookups.
    pool = ThreadPoolExecutor(2)

    async def scan_state(accepted):
        async with slots:
            try:
                return await scan.scrub(
                    accepted.state, accepted.questions, settings.scanner, pool
                )
            except Exception as exc:
                # The type alone: a message can hold the caller's text.
                print(f"jev: secret scan failed: {type(exc).__name__}", file=sys.stderr)
                return intake.request_refusal(503, "scan")

    async def read_spend():
        async with await _connect() as conn:
            return await decisions.spent_today(conn)

    async def read_reusable(key):
        async with await _connect() as conn:
            return await decisions.find_reusable(conn, key)

    shared = limits.Limits(settings.in_flight, settings.cap, read_spend, clock)

    def unsent(caller, received_at):
        # No body and no questions: unscanned text is never stored.
        return decisions.Record(caller, "timed_out", received_at, error="deadline")

    async def write_and_settle(record, claim):
        record_id = None
        try:
            record_id = await _write(record)
        finally:
            # Here and not in the request, which can be cancelled while it waits.
            if claim is not None:
                claim.written(record.cost_usd if record_id is None else None)
        return record_id

    def spawn(record, claim=None):
        task = asyncio.create_task(write_and_settle(record, claim))
        writes.add(task)
        task.add_done_callback(writes.discard)
        return task

    async def lifespan(receive, send):
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            else:
                await drain()
                # Waiting would block the event loop on a cancelled scan's thread.
                pool.shutdown(wait=False)
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def drain():
        try:
            async with asyncio.timeout(DRAIN_SECONDS):
                if requests:
                    await asyncio.wait(requests)
                if writes:
                    await asyncio.wait(writes)
        except TimeoutError:
            if writes:
                print(
                    f"jev: record writes unfinished at shutdown: {len(writes)}",
                    file=sys.stderr,
                )

    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            return await lifespan(receive, send)
        task = asyncio.current_task()
        requests.add(task)
        try:
            return await handle(scope, receive, send)
        finally:
            requests.discard(task)

    async def handle(scope, receive, send):
        nonlocal abandoned
        received_at = datetime.now(timezone.utc)
        arrived = monotonic()
        headers = scope["headers"]
        if any(name == b"origin" for name, _ in headers):
            return await _answer(send, 403, _json({"error": "origin"}))

        path, method = scope["path"], scope["method"]
        if path == "/healthz" and method == "GET":
            try:
                async with asyncio.timeout(HEALTH_TIMEOUT):
                    async with await _connect() as conn:
                        await conn.execute("select 1")
            except (psycopg.Error, OSError, TimeoutError):
                return await _answer(
                    send, 503, _json({"status": "database", "abandoned": abandoned})
                )
            return await _answer(
                send,
                200,
                _json(
                    {
                        "status": "ok",
                        "abandoned": abandoned,
                        "upstream": outage.report(),
                        "spend": shared.report(),
                    }
                ),
            )

        hosts = [value.decode("latin-1") for name, value in headers if name == b"host"]
        if len(hosts) != 1 or _host(hosts[0]) != settings.host.lower():
            return await _answer(send, 421, _json({"error": "host"}))
        if path not in (_PATH, "/healthz"):
            return await _answer(send, 404, _json({"error": "not_found"}))
        if method != ("POST" if path == _PATH else "GET"):
            return await _answer(
                send,
                405,
                _json({"error": "method"}),
                ((b"allow", b"POST" if path == _PATH else b"GET"),),
            )

        auth = [
            value.decode("latin-1")
            for name, value in headers
            if name == b"authorization"
        ]
        if len(auth) != 1:
            return await _answer(
                send,
                401,
                _json({"error": "token"}),
                ((b"www-authenticate", b"Bearer"),),
            )
        try:
            async with await _connect() as conn:
                caller = await callers.lookup(conn, auth[0])
        except (psycopg.Error, OSError):
            return await _answer(send, 503, _json({"error": "database"}))
        if caller is None:
            return await _answer(
                send,
                401,
                _json({"error": "token"}),
                ((b"www-authenticate", b"Bearer"),),
            )

        result = scanning = lookup = forward = watch = write = claim = None
        record = deadline_at = None
        sent = None
        left = False
        replacements = 0
        try:
            checked = intake.check_headers(headers)
            if not isinstance(checked, intake.Refused) and checked.deadline:
                deadline_at = arrived + checked.deadline
            if isinstance(checked, intake.Refused):
                result = checked
            elif any(
                name == b"content-length"
                and (
                    len(value.lstrip(b"0")) > 7
                    or (
                        len(value.lstrip(b"0")) == 7 and value.lstrip(b"0") > b"1048576"
                    )
                )
                for name, value in headers
            ):
                result = intake.request_refusal(413, "too_large")
            else:
                body = bytearray()
                # Taken once, so that a new chunk doesn't start the time again.
                until = _loop_time(deadline_at, monotonic)
                while True:
                    message = await _receive(receive, until)
                    if message is None:
                        record = unsent(caller, received_at)
                        break
                    if message["type"] == "http.disconnect":
                        left = True
                        abandoned += 1
                        record = decisions.Record(
                            caller,
                            "abandoned",
                            received_at,
                            error="caller disconnected",
                        )
                        write = spawn(record)
                        await asyncio.shield(write)
                        return
                    body.extend(message.get("body", b""))
                    if len(body) > BODY_LIMIT:
                        result = intake.request_refusal(413, "too_large")
                        break
                    if not message.get("more_body", False):
                        result = intake.check_body(bytes(body), checked.cutoffs)
                        break

            if isinstance(result, intake.Accepted):
                scanning = asyncio.create_task(scan_state(result))
                watch = asyncio.create_task(receive())
                await _first({scanning, watch}, _loop_time(deadline_at, monotonic))
                if watch.done():
                    left = True
                    scanning.cancel()
                    await asyncio.wait([scanning])
                    abandoned += 1
                    record = decisions.Record(
                        caller,
                        "abandoned",
                        received_at,
                        error="caller disconnected",
                    )
                    write = spawn(record)
                    await asyncio.shield(write)
                    return
                if not scanning.done():
                    scanning.cancel()
                    await asyncio.wait([scanning])
                    watch.cancel()
                    record = unsent(caller, received_at)
                else:
                    scanned = scanning.result()
                    if isinstance(scanned, intake.Refused):
                        watch.cancel()
                        result = scanned
                    else:
                        sent = wire.body_for(scanned.state, result.questions)
                        replacements = scanned.replacements

            if record is None and sent is not None and not checked.fresh:
                if deadline_at is not None and monotonic() >= deadline_at:
                    record = decisions.Record(
                        caller,
                        "timed_out",
                        received_at,
                        result.questions,
                        result.cutoffs_named,
                        sent,
                        replacements=replacements,
                        model_sent=pin.MODEL,
                        error="deadline",
                    )
                else:
                    key = decisions.reuse_key(sent, pin.MODEL, result.questions.version)
                    lookup = asyncio.create_task(read_reusable(key))
                    until = asyncio.get_running_loop().time() + 5
                    deadline_until = _loop_time(deadline_at, monotonic)
                    if deadline_until is not None:
                        until = min(until, deadline_until)
                    await _first({lookup, watch}, until)
                    if watch.done():
                        left = True
                        lookup.cancel()
                        await asyncio.wait([lookup])
                        abandoned += 1
                        record = decisions.Record(
                            caller,
                            "abandoned",
                            received_at,
                            result.questions,
                            result.cutoffs_named,
                            sent,
                            replacements=replacements,
                            model_sent=pin.MODEL,
                            error="caller disconnected",
                        )
                        write = spawn(record)
                        await asyncio.shield(write)
                        return
                    if not lookup.done():
                        lookup.cancel()
                        await asyncio.wait([lookup])
                        if deadline_at is not None and monotonic() >= deadline_at:
                            record = decisions.Record(
                                caller,
                                "timed_out",
                                received_at,
                                result.questions,
                                result.cutoffs_named,
                                sent,
                                replacements=replacements,
                                model_sent=pin.MODEL,
                                error="deadline",
                            )
                        else:
                            print(
                                "jev: reuse lookup failed: TimeoutError",
                                file=sys.stderr,
                            )
                            record = decisions.Record(
                                caller,
                                "error",
                                received_at,
                                result.questions,
                                result.cutoffs_named,
                                sent,
                                replacements=replacements,
                                model_sent=pin.MODEL,
                                error="reuse lookup",
                            )
                    else:
                        try:
                            source = lookup.result()
                        except Exception as exc:
                            print(
                                f"jev: reuse lookup failed: {type(exc).__name__}",
                                file=sys.stderr,
                            )
                            record = decisions.Record(
                                caller,
                                "error",
                                received_at,
                                result.questions,
                                result.cutoffs_named,
                                sent,
                                replacements=replacements,
                                model_sent=pin.MODEL,
                                error="reuse lookup",
                            )
                        else:
                            if deadline_at is not None and monotonic() >= deadline_at:
                                record = decisions.Record(
                                    caller,
                                    "timed_out",
                                    received_at,
                                    result.questions,
                                    result.cutoffs_named,
                                    sent,
                                    replacements=replacements,
                                    model_sent=pin.MODEL,
                                    error="deadline",
                                )
                            elif source is not None:
                                record = decisions.Record(
                                    caller,
                                    "reused",
                                    received_at,
                                    result.questions,
                                    result.cutoffs_named,
                                    sent,
                                    replacements=replacements,
                                    model_answered=source.model_answered,
                                    answers=source.answers,
                                    reused_from=source.id,
                                )

            if record is not None:
                if watch is not None:
                    watch.cancel()
            elif isinstance(result, intake.Refused):
                record = decisions.Record(
                    caller, "refused", received_at, refusal=result.record_text()
                )
            else:
                progress = upstream.Progress()
                claim = shared.claim(sent)
                forward = asyncio.create_task(
                    upstream.forward(
                        client,
                        settings.key,
                        sent,
                        result.questions,
                        sleep=sleep,
                        rand=rand,
                        clock=clock,
                        progress=progress,
                        deadline_at=deadline_at,
                        monotonic=monotonic,
                        observe=outage.note,
                        claim=claim,
                    )
                )
                await asyncio.wait(
                    {forward, watch}, return_when=asyncio.FIRST_COMPLETED
                )
                # A caller that left wins over the loop giving up in the same moment.
                if not forward.done() or (
                    watch.done() and forward.result().outcome == "timed_out"
                ):
                    left = True
                    forward.cancel()
                    await asyncio.wait([forward])
                    abandoned += 1
                    record = decisions.Record(
                        caller,
                        "abandoned",
                        received_at,
                        result.questions,
                        result.cutoffs_named,
                        sent,
                        model_sent=pin.MODEL,
                        replacements=replacements,
                        error="caller disconnected",
                        attempts=progress.attempts("caller disconnected"),
                    )
                    write = spawn(record, claim)
                    await asyncio.shield(write)
                    return
                watch.cancel()
                record = forward.result().to_record(
                    caller,
                    received_at,
                    result.questions,
                    result.cutoffs_named,
                    sent,
                    replacements,
                )
            write = spawn(record, claim)
            record_id = await asyncio.shield(write)
        except asyncio.CancelledError:
            if write is None:
                if forward is None:
                    if scanning is not None:
                        watch.cancel()
                        scanning.cancel()
                        await asyncio.wait([scanning])
                    if lookup is not None:
                        lookup.cancel()
                        await asyncio.wait([lookup])
                    if sent is None:
                        record = decisions.Record(
                            caller, "error", received_at, error="server stopping"
                        )
                    else:
                        record = decisions.Record(
                            caller,
                            "error",
                            received_at,
                            result.questions,
                            result.cutoffs_named,
                            sent,
                            replacements=replacements,
                            model_sent=pin.MODEL,
                            error="server stopping",
                        )
                elif forward.done() and not forward.cancelled():
                    watch.cancel()
                    record = forward.result().to_record(
                        caller,
                        received_at,
                        result.questions,
                        result.cutoffs_named,
                        sent,
                        replacements,
                    )
                else:
                    watch.cancel()
                    forward.cancel()
                    await asyncio.wait([forward])
                    record = decisions.Record(
                        caller,
                        "error",
                        received_at,
                        result.questions,
                        result.cutoffs_named,
                        sent,
                        model_sent=pin.MODEL,
                        replacements=replacements,
                        error="server stopping",
                        attempts=progress.attempts("server stopping"),
                    )
                write = spawn(record, claim)
            record_id = await asyncio.shield(write)
            if not left:
                await _respond(send, record, record_id, result)
            raise
        finally:
            # A fault can end a request before anything writes its record.
            if claim is not None and write is None:
                claim.dropped()
        return await _respond(send, record, record_id, result)

    return app
