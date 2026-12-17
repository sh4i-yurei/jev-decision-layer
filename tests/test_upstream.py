"""One-attempt upstream forwarding and record contracts."""

import asyncio
import gzip
import json
import threading
import time
from datetime import datetime, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from conftest import role_conn
from jev_decision_layer.upstream import forward, make_client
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


async def run(handler, *, key=KEY):
    questions = router_set()
    body = wire.body_for({"diff": "sample"}, questions)
    async with make_client(transport=httpx.MockTransport(handler)) as client:
        return await forward(client, key, body, questions), body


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
async def test_other_statuses_do_not_retry_or_follow(status, body, headers):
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
    assert len(calls) == 1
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
    def handler(request):
        raise failure("boom")

    result, body = await run(handler)
    error = "upstream " + failure.__name__
    assert (result.outcome, result.error, result.raw_reply, result.request_id) == (
        "error",
        error,
        None,
        None,
    )
    assert (result.attempts[0].status, result.attempts[0].error) == (None, error)
    assert KEY not in repr(result)
    assert KEY not in repr(
        result.to_record(
            "test-caller", datetime.now(timezone.utc), router_set(), False, body, 0
        )
    )


@pytest.mark.anyio
async def test_mid_body_failure_keeps_status_and_request_id():
    result, body = await run(lambda request: response(stream=BrokenStream()))
    assert (result.outcome, result.error, result.raw_reply) == (
        "error",
        "upstream ReadError",
        None,
    )
    assert (result.request_id, result.attempts[0].status) == (REQUEST_ID, 200)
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
        lambda r: (_ for _ in ()).throw(httpx.ConnectError("boom")),
        lambda r: response(stream=BrokenStream()),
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
                    "probabilities": {
                        "behaviour_change": 0.78,
                        "tests_only": 0.16,
                        "docs_or_comments_only": 0.02,
                        "formatting_or_renaming_only": 0.0,
                        "other_or_unknown": 0.04,
                    },
                }
            cursor = await conn.execute(
                "select status,error from attempts where record_id=%s", (record_id,)
            )
            assert await cursor.fetchone() == (
                result.attempts[0].status,
                result.attempts[0].error,
            )
