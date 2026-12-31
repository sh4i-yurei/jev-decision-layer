"""Upstream forwarding, retry and record contracts."""

import asyncio
import gzip
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from conftest import role_conn
from jev_decision_layer.upstream import (
    REPLY_LIMIT,
    Progress,
    forward,
    make_client,
    retry_class,
)
from jev_decision_layer import answers, decisions, pin, wire
from jev_decision_layer.questions import QuestionSet
from jev_decision_layer.schema import migrate
from test_decisions import router_set as log_router_set


FIXTURES = Path(__file__).parent / "fixtures"
GOOD = (FIXTURES / "router_reply.txt").read_bytes()
UNKNOWN = (FIXTURES / "upstream_unknown_model.json").read_bytes()
REFUSED = (FIXTURES / "upstream_422.json").read_bytes()
REQUEST_ID = "req_" + "a" * 32
KEY = "sk-marker-03a-7f3c"


def router_set():
    return QuestionSet.from_wire(json.loads((FIXTURES / "router.json").read_text()))


def response(status=200, body=GOOD, headers=None, stream=None):
    values = {pin.REQUEST_ID_HEADER: REQUEST_ID}
    if headers:
        if headers.get(pin.REQUEST_ID_HEADER, True) is None:
            values.pop(pin.REQUEST_ID_HEADER)
        values.update(
            {name: value for name, value in headers.items() if value is not None}
        )
    return httpx.Response(
        status, headers=values, stream=stream or httpx.ByteStream(body)
    )


class Waits(list):
    """A sleep that returns at once, and stops a loop that would never end."""

    async def __call__(self, seconds):
        self.append(seconds)
        assert len(self) < 1200, "the loop never ends"


class Replay:
    """A mock upstream that gives each item once, then the last one for ever."""

    def __init__(self, *items):
        self.items = items
        self.calls = 0

    async def __call__(self, request):
        item = self.items[min(self.calls, len(self.items) - 1)]
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item()


async def run(handler, *, key=KEY, **options):
    questions = router_set()
    body = wire.body_for({"diff": "sample"}, questions)
    async with make_client(transport=httpx.MockTransport(handler)) as client:
        options.setdefault("sleep", Waits())
        return await forward(client, key, body, questions, **options), body


@pytest.mark.anyio
async def test_answered_path_and_exact_request():
    seen = []

    def handler(request):
        seen.append(request)
        return response()

    before = time.monotonic()
    result, body = await run(handler)
    elapsed = time.monotonic() - before
    assert len(seen) == 1
    request = seen[0]
    assert (request.method, str(request.url), request.content) == (
        "POST",
        pin.ENDPOINT,
        body.encode("utf-8"),
    )
    assert request.headers["authorization"] == "Bearer " + KEY
    assert request.headers["content-type"] == "application/json"
    assert request.headers["accept"] == "application/json"
    assert request.headers["accept-encoding"] == "identity"
    assert "content-encoding" not in request.headers
    assert (result.outcome, result.model_sent, result.model_answered) == (
        "answered",
        pin.MODEL,
        pin.MODEL,
    )
    assert result.answers == {
        "sec": answers.NoulAnswer(0.34),
        "dep": answers.NoulAnswer(0.58),
        "kind": answers.ChoiceAnswer(
            "behaviour_change",
            {
                "behaviour_change": 0.78,
                "tests_only": 0.16,
                "docs_or_comments_only": 0.02,
                "formatting_or_renaming_only": 0.0,
                "other_or_unknown": 0.04,
            },
            0.73,
        ),
    }
    assert (result.input_tokens, result.output_tokens, result.cost_usd) == (
        2279,
        103,
        Decimal("0.000095718"),
    )
    assert (result.request_id, result.raw_reply, result.error) == (
        REQUEST_ID,
        GOOD.decode(),
        None,
    )
    assert len(result.attempts) == 1
    attempt = result.attempts[0]
    assert attempt.started_at.tzinfo is timezone.utc
    assert 0 <= attempt.seconds <= elapsed
    assert (attempt.status, attempt.error) == (200, None)
    assert KEY not in repr(result)
    record = result.to_record(
        "test-caller", datetime.now(timezone.utc), router_set(), True, body, 3
    )
    assert (record.cutoffs_named, record.replacements) == (True, 3)
    assert KEY not in repr(record)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "body,headers,outcome,error",
    [
        (UNKNOWN, {}, "model_retired", None),
        (b'{"detail":{"message":"Bad state"}}', {}, "error", "upstream status 400"),
        (b"[" * 200000, {}, "error", "upstream status 400"),
        (UNKNOWN, {"content-encoding": "gzip"}, "model_retired", None),
    ],
)
async def test_unknown_model_and_other_400s(body, headers, outcome, error):
    result, request_body = await run(lambda request: response(400, body, headers))
    assert (result.outcome, result.error, result.raw_reply) == (
        outcome,
        error,
        body.decode("utf-8"),
    )
    assert result.answers is None
    assert result.model_answered is None
    assert result.attempts[0].status == 400
    assert KEY not in repr(result)
    assert KEY not in repr(
        result.to_record(
            "test-caller",
            datetime.now(timezone.utc),
            router_set(),
            False,
            request_body,
            0,
        )
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "status,body,error",
    [
        (500, GOOD, "upstream status 500"),
        (500, UNKNOWN, "upstream status 500"),
        (200, UNKNOWN, "reply check: model"),
    ],
)
async def test_nonanswer_status_does_not_keep_usage_or_retire_model(
    status, body, error
):
    result, _ = await run(lambda request: response(status, body))
    assert (result.outcome, result.error, result.model_answered) == (
        "error",
        error,
        None,
    )
    assert (result.input_tokens, result.output_tokens, result.cost_usd) == (
        None,
        None,
        None,
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "status,body,headers",
    [
        (422, REFUSED, {}),
        (302, b"", {"location": "https://elsewhere.invalid"}),
        (500, b"", {}),
        (500, b"", {"content-encoding": "gzip"}),
    ],
)
async def test_other_statuses_end_in_error_and_are_not_followed(status, body, headers):
    calls = []

    def handler(request):
        calls.append(request)
        return response(status, body, headers)

    result, request_body = await run(handler)
    assert (result.outcome, result.error, result.raw_reply) == (
        "error",
        f"upstream status {status}",
        body.decode(),
    )
    assert result.attempts[0].status == status
    assert len(calls) == (5 if status == 500 else 1)
    assert KEY not in repr(result)
    assert KEY not in repr(
        result.to_record(
            "test-caller",
            datetime.now(timezone.utc),
            router_set(),
            False,
            request_body,
            0,
        )
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "body,headers,error,tokens",
    [
        (
            GOOD.replace(b'"model":"jev-1.14.0"', b'"model":"jev-latest"'),
            {},
            "reply check: model",
            (2279, 103),
        ),
        (b"{", {}, "reply check: json", None),
        (b"[" * 200000, {}, "reply check: json", None),
        (
            GOOD.replace(b'"input_tokens":2279', b'"input_tokens":2147483648'),
            {},
            "reply check: usage",
            None,
        ),
        (GOOD, {pin.REQUEST_ID_HEADER: None}, "reply check: request_id", (2279, 103)),
    ],
)
async def test_bad_200_keeps_billed_usage(body, headers, error, tokens):
    result, request_body = await run(lambda request: response(200, body, headers))
    assert (result.outcome, result.error, result.answers) == ("error", error, None)
    assert (result.input_tokens, result.output_tokens) == (tokens or (None, None))
    assert result.cost_usd == (wire.cost_for(tokens[0]) if tokens else None)
    assert KEY not in repr(result)
    assert KEY not in repr(
        result.to_record(
            "test-caller",
            datetime.now(timezone.utc),
            router_set(),
            False,
            request_body,
            0,
        )
    )


@pytest.mark.anyio
async def test_encoding_and_reply_cap():
    zipped, _ = await run(
        lambda request: response(200, gzip.compress(GOOD), {"content-encoding": "gzip"})
    )
    assert (zipped.outcome, zipped.error) == ("error", "upstream encoding gzip")
    identity, _ = await run(
        lambda request: response(200, GOOD, {"content-encoding": "Identity"})
    )
    assert identity.outcome == "answered"
    oversized = b"a" * 1048577
    over, _ = await run(lambda request: response(200, stream=Chunks(oversized)))
    assert (over.outcome, over.error, len(over.raw_reply)) == (
        "error",
        "upstream reply over 1048576 bytes",
        1048576,
    )
    exact, _ = await run(lambda request: response(200, b"a" * 1048576))
    assert (exact.outcome, exact.error) == ("error", "reply check: json")
    status_over, _ = await run(lambda request: response(500, oversized))
    assert (status_over.error, status_over.attempts[0].status) == (
        "upstream reply over 1048576 bytes",
        500,
    )
    for result in (zipped, identity, over, exact, status_over):
        assert KEY not in repr(result)


@pytest.mark.anyio
async def test_raw_reply_escapes_nul_and_bad_utf8():
    result, _ = await run(lambda request: response(500, b"a\x00b\xff"))
    assert result.raw_reply == "a\\x00b\\xff"
    assert "\x00" not in result.raw_reply


class BrokenStream(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b"partial"
        raise httpx.ReadError("interrupted")


class Chunks(httpx.AsyncByteStream):
    def __init__(self, body):
        self.body = body

    async def __aiter__(self):
        for offset in range(0, len(self.body), 65536):
            yield self.body[offset : offset + 65536]


@pytest.mark.anyio
@pytest.mark.parametrize("failure", [httpx.ConnectError, httpx.ReadTimeout])
async def test_network_error(failure):
    result, body = await run(Replay(failure("boom"), lambda: response(422, REFUSED)))
    error = "upstream " + failure.__name__
    assert (result.outcome, result.error) == ("error", "upstream status 422")
    assert (result.attempts[0].status, result.attempts[0].error) == (None, error)
    assert KEY not in repr(result)
    assert KEY not in repr(
        result.to_record(
            "test-caller", datetime.now(timezone.utc), router_set(), False, body, 0
        )
    )


@pytest.mark.anyio
async def test_mid_body_failure_keeps_status_and_request_id():
    # A request that isn't repeated shows what one broken-off reply leaves.
    result, body = await run(lambda request: response(401, stream=BrokenStream()))
    assert (result.outcome, result.error, result.raw_reply) == (
        "error",
        "upstream ReadError",
        None,
    )
    assert (result.request_id, result.attempts[0].status) == (REQUEST_ID, 401)
    assert (result.input_tokens, result.output_tokens, result.cost_usd) == (
        None,
        None,
        None,
    )
    assert KEY not in repr(result)
    assert KEY not in repr(
        result.to_record(
            "test-caller", datetime.now(timezone.utc), router_set(), False, body, 0
        )
    )


@pytest.mark.anyio
async def test_cancellation_propagates():
    waiting = asyncio.Event()
    entered = asyncio.Event()

    async def handler(request):
        entered.set()
        await waiting.wait()

    questions = router_set()
    async with make_client(transport=httpx.MockTransport(handler)) as client:
        task = asyncio.create_task(
            forward(client, KEY, wire.body_for({}, questions), questions)
        )
        await asyncio.wait_for(entered.wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 10)


@pytest.mark.anyio
async def test_client_settings_and_ignores_proxy(monkeypatch):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for name in (
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
        ):
            monkeypatch.delenv(name, raising=False)
        for name in ("HTTP_PROXY", "http_proxy"):
            monkeypatch.setenv(name, "http://127.0.0.1:9")
        async with make_client() as client:
            assert client.timeout == httpx.Timeout(30, connect=10, pool=10)
            assert client.follow_redirects is False
            answer = await asyncio.wait_for(
                client.get(f"http://127.0.0.1:{server.server_port}/"), 10
            )
            assert (answer.status_code, answer.content) == (200, b"ok")
    finally:
        server.shutdown()
        thread.join(timeout=10)
        server.server_close()


def test_answer_types_are_shared():
    checked = wire.check_reply(GOOD, router_set())
    assert type(checked.answers["sec"]) is answers.NoulAnswer
    assert type(checked.answers["kind"]) is answers.ChoiceAnswer
    assert wire.NoulAnswer is decisions.NoulAnswer is answers.NoulAnswer
    assert wire.ChoiceAnswer is decisions.ChoiceAnswer is answers.ChoiceAnswer


@pytest.mark.anyio
async def test_every_forwarded_outcome_is_storable(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await migrate(conn)
    cases = [
        lambda r: response(),
        lambda r: response(400, UNKNOWN),
        lambda r: response(
            200, GOOD.replace(b'"model":"jev-1.14.0"', b'"model":"jev-latest"')
        ),
        lambda r: response(200, b"{"),
        lambda r: response(200, b"a" * 1048577),
        Replay(httpx.ConnectError("boom"), lambda: response(422, REFUSED)),
        Replay(lambda: response(stream=BrokenStream()), response),
    ]
    async with await role_conn(pg_db, "jev_runtime") as conn:
        for handler in cases:
            result, body = await run(handler)
            record = result.to_record(
                "test-caller",
                datetime.now(timezone.utc),
                log_router_set(),
                False,
                body,
                0,
            )
            record_id = await decisions.write(conn, record)
            assert isinstance(record_id, int)
            cursor = await conn.execute(
                "select outcome,error,model_sent,request_id,raw_reply,cost_usd,input_tokens,output_tokens,answers from records where id=%s",
                (record_id,),
            )
            row = await cursor.fetchone()
            assert row[:5] == (
                result.outcome,
                result.error,
                result.model_sent,
                result.request_id,
                result.raw_reply,
            )
            assert row[5:8] == (
                result.cost_usd,
                result.input_tokens,
                result.output_tokens,
            )
            if result.error == "upstream reply over 1048576 bytes":
                assert len(row[4]) == 1048576
            if result.outcome == "answered":
                assert row[8]["sec"] == {"type": "noul", "p": 0.34}
                assert row[8]["dep"] == {"type": "noul", "p": 0.58}
                assert row[8]["kind"] == {
                    "type": "choice",
                    "choice": "behaviour_change",
                    "confidence": 0.73,
                    "probabilities": {
                        "behaviour_change": 0.78,
                        "tests_only": 0.16,
                        "docs_or_comments_only": 0.02,
                        "formatting_or_renaming_only": 0.0,
                        "other_or_unknown": 0.04,
                    },
                }
            cursor = await conn.execute(
                "select status,error from attempts where record_id=%s order by n",
                (record_id,),
            )
            assert await cursor.fetchall() == [
                (attempt.status, attempt.error) for attempt in result.attempts
            ]


NOW = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)


def reply(code, body=b"{}", headers=None):
    return lambda: response(code, body, headers=headers)


def http_date(seconds):
    return format_datetime(NOW + timedelta(seconds=seconds), usegmt=True)


async def retried(*items, rand=0.0, **options):
    """The result, each attempt's status and error, and the waits between them."""
    waits = Waits()
    options = {"rand": lambda: rand, "clock": lambda: NOW, "sleep": waits} | options
    result, _ = await run(Replay(*items), **options)
    return result, [(a.status, a.error) for a in result.attempts], waits


@pytest.mark.anyio
async def test_a_503_then_an_answer():
    result, attempts, waits = await retried(reply(503), response)
    assert (result.outcome, attempts, waits) == (
        "answered",
        [(503, "upstream status 503"), (200, None)],
        [0.5],
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("headers", "wait"),
    [
        pytest.param({"retry-after-ms": "1500", "retry-after": "9"}, 1.5, id="both"),
        pytest.param({"retry-after-ms": "2500.5"}, 2.5005, id="decimal-ms"),
        pytest.param({"retry-after": "7"}, 7, id="seconds"),
        pytest.param({"retry-after": "7.5"}, 0.5, id="decimal-seconds"),
        pytest.param({"retry-after": http_date(10)}, 10, id="date"),
        pytest.param({"retry-after": "soon"}, 0.5, id="word"),
        pytest.param({"retry-after-ms": "-5"}, 0.5, id="negative"),
        pytest.param({"retry-after-ms": "nan"}, 0.5, id="nan"),
        pytest.param({"retry-after-ms": "inf"}, 0.5, id="inf"),
        pytest.param({"retry-after-ms": "1e3"}, 0.5, id="exponent"),
        pytest.param({"retry-after": "3600"}, 60, id="hour"),
        pytest.param({"retry-after": "9" * 5000}, 60, id="nines"),
        pytest.param({"retry-after": http_date(3600)}, 60, id="far-date"),
        pytest.param({"retry-after": http_date(-10)}, 0.5, id="past"),
        pytest.param({"retry-after": "0"}, 0.5, id="zero"),
        pytest.param({"retry-after-ms": "0"}, 0.5, id="zero-ms"),
        pytest.param({"retry-after": http_date(10)[:-4]}, 0.5, id="no-zone"),
        pytest.param(
            {"retry-after": http_date(10)[:-3] + "-0000"}, 0.5, id="minus-zone"
        ),
        pytest.param({"retry-after": "Thu, 24 Dec 99999 12:00:10 GMT"}, 0.5, id="year"),
        pytest.param({"retry-after": "\u00b2".encode()}, 0.5, id="superscript"),
        pytest.param({"retry-after-ms": "\u00b2".encode()}, 0.5, id="superscript-ms"),
        pytest.param({"retry-after": ""}, 0.5, id="empty"),
        pytest.param({"retry-after-ms": "soon", "retry-after": "7"}, 7, id="fallback"),
    ],
)
async def test_a_sent_wait(headers, wait):
    result, _, waits = await retried(reply(429, headers=headers), response)
    assert (result.outcome, waits) == ("answered", [wait])


@pytest.mark.anyio
async def test_a_short_sent_wait_never_shortens_ours():
    item = reply(503, headers={"retry-after": "1"})
    _, _, waits = await retried(item, item, item, response)
    assert waits == [1, 1, 2]


@pytest.mark.anyio
async def test_limited_failures_use_a_sent_wait_too():
    _, attempts, waits = await retried(reply(500, headers={"retry-after": "7"}))
    assert (len(attempts), waits) == (5, [7, 7, 7, 8])


@pytest.mark.anyio
async def test_the_default_clock_reads_a_date():
    ahead = datetime.now(timezone.utc) + timedelta(seconds=30)
    sent = {"retry-after": format_datetime(ahead, usegmt=True)}
    waits = Waits()
    await run(Replay(reply(429, headers=sent), response), sleep=waits)
    assert [25 < wait <= 30 for wait in waits] == [True]


@pytest.mark.anyio
async def test_the_classes_count_apart():
    codes = [500, 503, 500, 503, 500, 500, 500]
    result, attempts, waits = await retried(*(reply(code) for code in codes))
    assert [code for code, _ in attempts] == codes
    assert (result.error, waits) == ("upstream status 500", [1, 0.5, 2, 1, 4, 8])


@pytest.mark.anyio
@pytest.mark.parametrize("rand", [0.0, 0.999])
async def test_the_doubling_stops_at_60(rand):
    result, _, waits = await retried(*[reply(503)] * 11, response, rand=rand)
    bases = [1, 2, 4, 8, 16, 32] + [60] * 5
    assert result.outcome == "answered"
    assert waits == pytest.approx([base * (0.5 + rand / 2) for base in bases])


@pytest.mark.anyio
async def test_the_doubling_never_overflows():
    result, attempts, waits = await retried(*[reply(503)] * 1100, response)
    assert (result.outcome, len(attempts), waits[-1:]) == ("answered", 1101, [30])


@pytest.mark.anyio
@pytest.mark.parametrize("code", [429, 503, 529])
async def test_unlimited_statuses(code):
    result, attempts, _ = await retried(*[reply(code)] * 6, response)
    assert (result.outcome, len(attempts)) == ("answered", 7)


@pytest.mark.anyio
@pytest.mark.parametrize("code", [408, 500, 502, 504])
async def test_limited_statuses_end_after_five_attempts(code):
    result, attempts, waits = await retried(reply(code))
    assert (result.outcome, result.error) == ("error", f"upstream status {code}")
    assert (len(attempts), waits) == (5, [1, 2, 4, 8])


@pytest.mark.anyio
@pytest.mark.parametrize(
    "name",
    [
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "PoolTimeout",
        "ConnectError",
        "ReadError",
        "WriteError",
        "CloseError",
        "RemoteProtocolError",
    ],
)
async def test_unlimited_exceptions(name):
    failures = [getattr(httpx, name)("x")] * 6
    result, attempts, waits = await retried(*failures, response)
    assert (result.outcome, len(attempts)) == ("answered", 7)
    assert (attempts[0], waits) == ((None, f"upstream {name}"), [0.5, 1, 2, 4, 8, 16])


@pytest.mark.anyio
@pytest.mark.parametrize("code", [400, 401, 422, 404, 302])
async def test_a_broken_off_final_status_is_final(code):
    broken = lambda: response(code, stream=BrokenStream())
    _, attempts, _ = await retried(broken, response)
    assert attempts == [(code, "upstream ReadError")]


@pytest.mark.anyio
async def test_a_broken_off_500_is_limited():
    broken = lambda: response(500, stream=BrokenStream())
    _, attempts, waits = await retried(broken)
    assert (attempts, waits) == ([(500, "upstream ReadError")] * 5, [1, 2, 4, 8])


@pytest.mark.parametrize(
    ("status", "kind"),
    [(199, "final"), (200, "unlimited"), (299, "unlimited"), (300, "final")],
)
def test_the_exception_decides_only_under_a_success_status(status, kind):
    assert retry_class(status, httpx.ReadError("x")) == kind


@pytest.mark.anyio
async def test_the_connection_is_given_back_before_the_wait():
    events = []

    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"{}"

        async def aclose(self):
            events.append("closed")

    async def sleep(seconds):
        events.append("wait")

    await run(Replay(lambda: response(503, stream=Stream()), response), sleep=sleep)
    assert events == ["closed", "wait"]


@pytest.mark.anyio
async def test_each_attempt_has_its_own_times():
    async def sleep(seconds):
        await asyncio.sleep(0.6)

    result, _ = await run(Replay(reply(503), reply(503), response), sleep=sleep)
    starts = [a.started_at for a in result.attempts]
    gaps = [(b - a).total_seconds() for a, b in zip(starts, starts[1:])]
    assert (len(starts), [gap >= 0.55 for gap in gaps]) == (3, [True, True])
    assert all(a.seconds < 0.5 for a in result.attempts)


def test_a_running_attempt_is_read_with_the_given_error():
    progress = Progress()
    assert progress.attempts("cut") == ()
    started_at = datetime.now(timezone.utc)
    progress.running = (started_at, time.monotonic() - 2)
    (cut,) = progress.attempts("cut")
    assert (cut.started_at, cut.status, cut.error) == (started_at, None, "cut")
    assert 2 <= cut.seconds < 3


@pytest.mark.anyio
@pytest.mark.parametrize(
    "item",
    [
        pytest.param(reply(400, UNKNOWN), id="retired"),
        pytest.param(reply(400), id="400"),
        pytest.param(reply(401), id="401"),
        pytest.param(reply(422, REFUSED), id="422"),
        pytest.param(reply(200), id="check"),
        pytest.param(reply(200, b"x" * (REPLY_LIMIT + 1)), id="big"),
        pytest.param(reply(200, GOOD, {"content-encoding": "gzip"}), id="gzip"),
        pytest.param(httpx.LocalProtocolError("bad"), id="protocol"),
        pytest.param(httpx.UnsupportedProtocol("bad"), id="scheme"),
        pytest.param(httpx.ProxyError("bad"), id="proxy"),
        pytest.param(httpx.DecodingError("bad"), id="decoding"),
        pytest.param(httpx.TooManyRedirects("bad"), id="redirects"),
    ],
)
async def test_final_failures_are_not_retried(item):
    result, attempts, waits = await retried(item)
    assert result.outcome != "answered"
    assert (len(attempts), waits) == (1, [])


@pytest.mark.anyio
@pytest.mark.parametrize("failure", [httpx.ProxyError, httpx.LocalProtocolError])
async def test_a_failure_with_no_reply_has_no_request_id_or_reply(failure):
    result, _, _ = await retried(failure("bad"))
    assert (result.request_id, result.raw_reply) == (None, None)


@pytest.mark.anyio
async def test_an_oversized_500_is_retried():
    _, attempts, _ = await retried(reply(500, b"x" * (REPLY_LIMIT + 1)))
    assert len(attempts) == 5


@pytest.mark.anyio
async def test_lost_connections_are_retried():
    result, attempts, _ = await retried(
        httpx.ConnectError("a"),
        httpx.ReadTimeout("b"),
        httpx.RemoteProtocolError("c"),
        response,
    )
    assert (result.outcome, attempts) == (
        "answered",
        [
            (None, "upstream ConnectError"),
            (None, "upstream ReadTimeout"),
            (None, "upstream RemoteProtocolError"),
            (200, None),
        ],
    )


@pytest.mark.anyio
async def test_a_broken_off_200_is_retried():
    broken = lambda: response(stream=BrokenStream())
    result, attempts, _ = await retried(broken, response)
    assert (result.outcome, attempts) == (
        "answered",
        [(200, "upstream ReadError"), (200, None)],
    )


@pytest.mark.anyio
async def test_deadline_a_timeout_that_is_not_the_deadlines_is_not_taken_for_it():
    def handler(request):
        raise TimeoutError("not the limit")

    with pytest.raises(TimeoutError, match="not the limit"):
        await run(handler, deadline_at=time.monotonic() + 30)


@pytest.mark.anyio
async def test_deadline_a_cancelled_read_error_ends_the_attempt():
    calls = []
    waits = Waits()
    now = time.monotonic()

    async def handler(request):
        calls.append(request)
        assert len(calls) == 1
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            raise httpx.ReadError("connection closed at deadline")

    result, _ = await asyncio.wait_for(
        run(
            handler,
            deadline_at=now + 1,
            monotonic=lambda: now,
            sleep=waits,
            rand=lambda: 0,
        ),
        4,
    )
    assert (result.outcome, result.error) == ("timed_out", "deadline")
    assert [(attempt.status, attempt.error) for attempt in result.attempts] == [
        (None, "deadline")
    ]
    assert len(calls) == 1
    assert waits == []


@pytest.mark.anyio
async def test_deadline_a_lost_connection_without_reply_has_no_close_error(capsys):
    calls = []

    def handler(request):
        calls.append(request)
        raise httpx.ConnectError("lost connection")

    result, _ = await run(handler, deadline_at=time.monotonic() + 1, rand=lambda: 0)
    assert (result.outcome, result.error) == ("timed_out", "deadline")
    assert [(attempt.status, attempt.error) for attempt in result.attempts] == [
        (None, "upstream ConnectError")
    ]
    assert len(calls) == 1
    assert capsys.readouterr().err == ""
