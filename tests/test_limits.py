"""The cap on requests in flight and the day's spend cap, through the running server."""

import asyncio
import json
import time
from contextlib import asynccontextmanager
from decimal import Decimal

import httpx
import pytest

from conftest import role_conn
from jev_decision_layer import callers, decisions, limits, scan, server, wire
from jev_decision_layer.questions import QuestionSet
from test_intake import ROUTER, request
from test_server import (
    DEADLINE,
    KEY,
    Time,
    hang_up,
    health,
    newest,
    open_with,
    prepared,
    read_answer,
    served,
    stored_rows,
)
from test_upstream import REQUEST_ID, Replay, response


pytestmark = pytest.mark.anyio

# A body of 1500 bytes is estimated at $0.000063, and the fixture's reply costs
# $0.000095718 whatever was sent.


def sized(size, mark=""):
    """A request whose sent body is exactly `size` bytes."""

    def length(state):
        return len(wire.body_for(state, QuestionSet.from_wire(ROUTER)).encode())

    state = {"diff": mark}
    state["diff"] += "x" * (size - length(state))
    assert length(state) == size
    return request(state=state, questions=ROUTER)


async def until(check, seconds=10):
    async with asyncio.timeout(seconds):
        while not check():
            await asyncio.sleep(0.02)


async def preset_spend(pg_db, amount):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        await conn.execute(
            "insert into spend_days values ((now() at time zone 'UTC')::date, %s)",
            (amount,),
        )


async def day_spend(pg_db):
    async with await role_conn(pg_db, "jev_migrate") as conn:
        cursor = await conn.execute("select sum(cost_usd) from spend_days")
        return (await cursor.fetchone())[0]


class Held:
    """A mock upstream that holds each call until `release` lets it answer."""

    def __init__(self):
        self.calls = 0
        self.release = asyncio.Semaphore(0)

    async def __call__(self, req):
        self.calls += 1
        await self.release.acquire()
        return response()


class Hanging:
    """A mock upstream whose first `hung` calls never end, and whose later ones answer."""

    def __init__(self, hung=1, on_cut=None):
        self.hung = hung
        self.on_cut = on_cut
        self.calls = 0
        self.cancelled = 0

    async def __call__(self, req):
        self.calls += 1
        if self.calls > self.hung:
            return response()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled += 1
            if self.on_cut is not None:
                raise self.on_cut from None
            raise


class BrokenBody(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b"{"
        raise httpx.ReadError("broken off")


class App:
    def __init__(self, running, token):
        self.server, self.token = running, token

    async def open(self, mark="", size=1500, deadline=None, token=None):
        headers = [] if deadline is None else [(DEADLINE, str(deadline))]
        return await open_with(
            self.server, token or self.token, sized(size, mark), headers
        )

    async def ask(self, mark="", size=1500, deadline=None, seconds=10):
        opened = await self.open(mark, size, deadline)
        return await answer(opened, seconds)

    async def health(self):
        return (await health(self.server.port))[1]


async def answer(opened, seconds=10):
    reader, writer = opened
    try:
        async with asyncio.timeout(seconds):
            status, _, body = await read_answer(reader)
    finally:
        writer.close()
    return status, json.loads(body)


async def named(opened):
    """The status, the record id its header names, and the body."""
    reader, writer = opened
    try:
        async with asyncio.timeout(10):
            status, headers, body = await read_answer(reader)
    finally:
        writer.close()
    return status, int(headers["x-jev-record-id"]), json.loads(body)


async def status(opened, seconds=10):
    return (await answer(opened, seconds))[0]


@asynccontextmanager
async def app(pg_db, monkeypatch, handler, t=None, in_flight=4, cap=Decimal(5)):
    options = {} if t is None else t.options()
    async with (
        prepared(
            pg_db,
            monkeypatch,
            handler,
            settings={"in_flight": in_flight, "cap": cap},
            **options,
        ) as (made, token),
        served(made, grace=1) as running,
    ):
        yield App(running, token)


def finished_scans(monkeypatch):
    """A list that grows as each request's scan ends, so it is ready to be sent."""
    done, original = [], scan.scrub

    async def scrub(*args):
        try:
            return await original(*args)
        finally:
            done.append(1)

    monkeypatch.setattr(scan, "scrub", scrub)
    return done


async def test_four_attempts_are_in_flight_across_callers(pg_db, monkeypatch):
    mock, scans = Held(), finished_scans(monkeypatch)
    async with app(pg_db, monkeypatch, mock) as a:
        async with await role_conn(pg_db, "jev_migrate") as conn:
            other = await callers.add(conn, "tool-two")
        opened = [
            await a.open(str(n), token=other if n % 2 else None) for n in range(6)
        ]
        await until(lambda: len(scans) == 6 and mock.calls >= 4)
        await asyncio.sleep(0.5)
        assert mock.calls == 4
        mock.release.release()
        await until(lambda: mock.calls >= 5)
        await asyncio.sleep(0.5)
        assert mock.calls == 5
        for _ in range(5):
            mock.release.release()
        assert [await status(o) for o in opened] == [200] * 6


async def test_no_limit_lets_every_request_through(pg_db, monkeypatch):
    mock = Held()
    async with app(pg_db, monkeypatch, mock, in_flight=None) as a:
        opened = [await a.open(str(n)) for n in range(10)]
        await until(lambda: mock.calls == 10)
        for _ in range(10):
            mock.release.release()
        assert [await status(o) for o in opened] == [200] * 10


async def test_a_retry_wait_holds_no_place(pg_db, monkeypatch):
    t, gate = Time(), asyncio.Event()

    async def sleep(seconds):
        await gate.wait()

    t.sleep = sleep
    mock = Replay(*[lambda: response(503, b"{}")] * 4, response)
    async with app(pg_db, monkeypatch, mock, t) as a:
        waiting = [await a.open(str(n)) for n in range(4)]
        await until(lambda: mock.calls == 4)
        assert (await a.ask("fifth"))[0] == 200
        gate.set()
        assert [await status(o) for o in waiting] == [200] * 4


@pytest.mark.parametrize(
    "name,value,field,read",
    [
        ("JEV_IN_FLIGHT", None, "in_flight", 4),
        ("JEV_IN_FLIGHT", "1", "in_flight", 1),
        ("JEV_IN_FLIGHT", "64", "in_flight", 64),
        ("JEV_IN_FLIGHT", "none", "in_flight", None),
        ("JEV_DAILY_CAP_USD", None, "cap", Decimal("5.00")),
        ("JEV_DAILY_CAP_USD", "0.01", "cap", Decimal("0.01")),
        ("JEV_DAILY_CAP_USD", "1.5", "cap", Decimal("1.5")),
        ("JEV_DAILY_CAP_USD", "5", "cap", Decimal(5)),
    ],
)
def test_good_settings_are_read(monkeypatch, name, value, field, read):
    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    monkeypatch.delenv(name, raising=False)
    if value is not None:
        monkeypatch.setenv(name, value)
    assert getattr(server.Settings.from_env(), field) == read


@pytest.mark.parametrize(
    "name,value",
    [("JEV_IN_FLIGHT", v) for v in ("0", "-1", "65", "four", "None", "")]
    + [
        ("JEV_DAILY_CAP_USD", v)
        for v in (
            "0",
            "0.00",
            "0.009",
            "5.01",
            "1.005",
            "1e0",
            "nan",
            "five",
            "-1",
            ".5",
            "",
        )
    ],
)
def test_a_bad_setting_stops_the_start(monkeypatch, name, value):
    monkeypatch.setenv("JEV_HOST", "jev.test")
    monkeypatch.setenv("TYPESAFE_API_KEY", KEY)
    monkeypatch.setenv(name, value)
    with pytest.raises(server.SettingsError) as said:
        server.Settings.from_env()
    assert str(said.value) == name


async def test_a_deadline_passes_in_the_queue(pg_db, monkeypatch):
    mock = Held()
    async with app(pg_db, monkeypatch, mock) as a:
        four = [await a.open(str(n)) for n in range(4)]
        await until(lambda: mock.calls == 4)
        got = await a.ask("fifth", deadline=2, seconds=4)
        row, attempts = await newest(pg_db)
        assert got == (504, {"error": "waited too long", "record_id": row[0]})
        assert (row[2], attempts, mock.calls) == ("timed_out", [], 4)
        for _ in range(5):
            mock.release.release()
        assert [await status(o) for o in four] == [200] * 4
        assert (await a.ask("after"))[0] == 200


@pytest.mark.parametrize("used,got,sent", [(29.5, 200, 1), (29.6, 504, 0)])
async def test_half_a_second_must_be_left_after_the_spend_read(
    pg_db, monkeypatch, used, got, sent
):
    t, original = Time(), decisions.spent_today

    async def read(conn):
        t.now += used
        return await original(conn)

    monkeypatch.setattr(decisions, "spent_today", read)
    mock = Replay(response)
    async with app(pg_db, monkeypatch, mock, t) as a:
        assert (await a.ask(deadline=30))[0] == got
        row, attempts = await newest(pg_db)
    outcome = "answered" if sent else "timed_out"
    assert (row[2], len(attempts), mock.calls) == (outcome, sent, sent)


async def test_a_deadline_that_has_no_room_comes_before_the_cap(pg_db, monkeypatch):
    t, original = Time(), scan.scrub

    async def scrub(*args):
        t.now += 29.6
        return await original(*args)

    monkeypatch.setattr(scan, "scrub", scrub)
    async with app(pg_db, monkeypatch, Replay(response), t) as a:
        await preset_spend(pg_db, "5.00")
        assert (await a.ask(deadline=30))[0] == 504


async def test_a_caller_leaves_in_the_queue(pg_db, monkeypatch):
    mock, scans = Held(), finished_scans(monkeypatch)
    async with app(pg_db, monkeypatch, mock) as a:
        four = [await a.open(str(n)) for n in range(4)]
        await until(lambda: mock.calls == 4)
        _, writer = await a.open("fifth")
        await until(lambda: len(scans) == 5)
        await asyncio.sleep(0.2)
        await hang_up(writer)
        await stored_rows(pg_db, 1)
        row, attempts = await newest(pg_db)
        assert (row[2], attempts) == ("abandoned", [])
        assert (await a.health())["abandoned"] == 1
        for _ in range(5):
            mock.release.release()
        assert [await status(o) for o in four] == [200] * 4
        assert mock.calls == 4


async def test_a_request_over_the_cap_is_refused(pg_db, monkeypatch):
    mock = Replay(response)
    async with app(pg_db, monkeypatch, mock) as a:
        await preset_spend(pg_db, "4.99999")
        got = await named(await a.open())
        row, attempts = await newest(pg_db)
    assert got == (402, row[0], {"error": "spend cap", "record_id": row[0]})
    assert (row[2], row[7], row[8], attempts) == ("spend_cap", "spend cap", None, [])
    assert (mock.calls, await day_spend(pg_db)) == (0, Decimal("4.99999"))


async def test_a_request_under_the_cap_adds_its_real_cost(pg_db, monkeypatch):
    mock = Replay(response)
    async with app(pg_db, monkeypatch, mock) as a:
        await preset_spend(pg_db, "4.90")
        assert (await a.ask())[0] == 200
    assert (mock.calls, await day_spend(pg_db)) == (1, Decimal("4.900095718"))


async def test_the_cap_is_a_setting_and_a_sum_equal_to_it_is_sent(pg_db, monkeypatch):
    mock = Replay(response)
    async with app(pg_db, monkeypatch, mock, cap=Decimal("0.01")) as a:
        await preset_spend(pg_db, "0.009937")
        assert (await a.ask())[0] == 200
        assert (await a.ask("b"))[0] == 402
    assert mock.calls == 1


async def test_a_second_request_meets_the_first_ones_reservation(pg_db, monkeypatch):
    mock = Held()
    async with app(pg_db, monkeypatch, mock) as a:
        await preset_spend(pg_db, "4.99990")
        first = await a.open("a")
        await until(lambda: mock.calls == 1)
        second = await status(await a.open("b"))
        mock.release.release()
        assert (await status(first), second, mock.calls) == (200, 402, 1)


async def test_of_two_requests_at_once_one_is_sent(pg_db, monkeypatch):
    began, original = [], decisions.spent_today

    async def read(conn):
        began.append(1)
        try:
            await until(lambda: len(began) >= 2, 1)
        except TimeoutError:
            pass
        return await original(conn)

    monkeypatch.setattr(decisions, "spent_today", read)
    mock = Held()
    async with app(pg_db, monkeypatch, mock) as a:
        await preset_spend(pg_db, "4.99990")
        both = [await a.open("a"), await a.open("b")]
        await until(lambda: len(began) == 2)
        await asyncio.sleep(1.5)
        assert mock.calls == 1
        mock.release.release()
        mock.release.release()
        assert sorted([await status(o) for o in both]) == [200, 402]


async def test_the_cap_is_met_between_attempts(pg_db, monkeypatch):
    t = Time()
    plain = t.sleep

    async def sleep(seconds):
        await preset_spend(pg_db, "5.00")
        await plain(seconds)

    t.sleep = sleep
    mock = Replay(lambda: response(503, b"busy"), response)
    async with app(pg_db, monkeypatch, mock, t) as a:
        got = await a.ask()
        row, attempts = await newest(pg_db)
    assert got == (402, {"error": "spend cap", "record_id": row[0]})
    assert (row[2], row[8], mock.calls) == ("spend_cap", "busy", 1)
    assert attempts == [(503, "upstream status 503")]


async def test_a_failed_spend_read_sends_nothing(pg_db, monkeypatch, capsys):
    async def broken(conn):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(decisions, "spent_today", broken)
    mock = Replay(response)
    async with app(pg_db, monkeypatch, mock) as a:
        got = await named(await a.open())
        row, attempts = await newest(pg_db)
    assert got == (503, row[0], {"error": "spend read", "record_id": row[0]})
    assert (row[2], row[7], attempts, mock.calls) == ("error", "spend read", [], 0)
    said = capsys.readouterr().err
    assert "jev: spend read failed: RuntimeError\n" in said
    assert "secret detail" not in said


async def test_a_spend_read_that_hangs_ends(pg_db, monkeypatch):
    original, hang, began = decisions.spent_today, [True], []

    async def read(conn):
        began.append(1)
        if hang:
            await asyncio.Event().wait()
        return await original(conn)

    monkeypatch.setattr(decisions, "spent_today", read)
    mock = Replay(response)
    async with app(pg_db, monkeypatch, mock) as a:
        assert (await a.ask("d", deadline=3))[0] == 504
        reads = len(began)
        opened = [await a.open(str(n)) for n in range(4)]
        await until(lambda: len(began) == reads + 4)
        await hang_up(opened[0][1])
        codes = [await status(o) for o in opened[1:]]
        row = (await newest(pg_db))[0]
        hang.clear()
        after = [(await a.ask(f"z{n}"))[0] for n in range(5)]
    assert (codes, row[2], row[7]) == ([503] * 3, "error", "spend read")
    assert (after, mock.calls) == ([200] * 5, 5)


async def test_retrying_does_not_use_up_the_cap(pg_db, monkeypatch):
    mock = Replay(*[lambda: response(503, b"{}")] * 3, response)
    async with app(pg_db, monkeypatch, mock, Time()) as a:
        await preset_spend(pg_db, "4.99990")
        assert ((await a.ask())[0], mock.calls) == (200, 4)


@pytest.mark.parametrize("how", ["deadline", "left", "connecting"])
async def test_a_cut_attempt_counts_until_the_day_ends(pg_db, monkeypatch, how):
    t = Time()
    mock = Hanging(on_cut=httpx.ConnectTimeout("cut") if how == "connecting" else None)
    async with app(pg_db, monkeypatch, mock, t) as a:
        await preset_spend(pg_db, "4.99990")
        if how == "left":
            opened = await a.open()
            await until(lambda: mock.calls == 1)
            await hang_up(opened[1])
        else:
            assert (await a.ask(deadline=3))[0] == 504
        await stored_rows(pg_db, 1)
        assert mock.cancelled == 1
        assert ((await a.ask("b"))[0], mock.calls) == (402, 1)
        assert await day_spend(pg_db) == Decimal("4.99990")
        assert (await a.health())["spend"] == "cap reached"
        t.now += 86400
        assert (await a.health())["spend"] == "ok"
        assert (await a.ask("c"))[0] == 200


@pytest.mark.parametrize(
    "first",
    [
        httpx.ReadTimeout("slow"),
        httpx.WriteError("broke"),
        httpx.RemoteProtocolError("gone"),
        lambda: httpx.Response(200, stream=BrokenBody()),
    ],
    ids=["read-timeout", "write-error", "lost", "broken-body"],
)
async def test_a_lost_reply_counts(pg_db, monkeypatch, first):
    mock = Replay(first, response)
    async with app(pg_db, monkeypatch, mock, Time()) as a:
        await preset_spend(pg_db, "4.99990")
        assert ((await a.ask())[0], mock.calls) == (402, 1)
        row, attempts = await newest(pg_db)
    assert (row[2], len(attempts)) == ("spend_cap", 1)


async def test_unknown_costs_add_up(pg_db, monkeypatch):
    mock = Replay(httpx.ReadTimeout("slow"), httpx.ReadTimeout("slow"), response)
    async with app(pg_db, monkeypatch, mock, Time()) as a:
        await preset_spend(pg_db, "4.99985")
        assert ((await a.ask())[0], mock.calls) == (402, 2)


async def test_a_reply_that_names_no_cost_counts(pg_db, monkeypatch):
    mock = Replay(lambda: response(200, b"{}"), response)
    async with app(pg_db, monkeypatch, mock) as a:
        await preset_spend(pg_db, "4.99990")
        assert (await a.ask())[0] == 502
        assert ((await a.ask("b"))[0], mock.calls) == (402, 1)


@pytest.mark.parametrize("request_id", [REQUEST_ID, None])
async def test_a_reply_that_names_its_cost_counts_only_that(
    pg_db, monkeypatch, request_id
):
    """Answered, or refused by the reply check: either way the record has the cost."""
    mock = Replay(
        lambda: response(headers={"x-typesafe-request-id": request_id}), response
    )
    async with app(pg_db, monkeypatch, mock) as a:
        await preset_spend(pg_db, "4.99983")
        assert (await a.ask())[0] == (200 if request_id else 502)
        assert (await a.ask("b"))[0] == 200


@pytest.mark.parametrize(
    "first",
    [
        httpx.ConnectError("no"),
        httpx.ConnectTimeout("no"),
        httpx.PoolTimeout("no"),
        lambda: response(503, b"{}"),
        lambda: httpx.Response(503, stream=BrokenBody()),
    ],
    ids=["connect", "connect-timeout", "pool-timeout", "503", "broken-503"],
)
async def test_what_was_not_billed_adds_nothing(pg_db, monkeypatch, first):
    mock = Replay(first, response)
    async with app(pg_db, monkeypatch, mock, Time()) as a:
        await preset_spend(pg_db, "4.99990")
        assert ((await a.ask())[0], mock.calls) == (200, 2)


async def test_a_refused_request_gives_its_reservation_back(pg_db, monkeypatch):
    mock = Replay(lambda: response(401, b"{}"), response)
    async with app(pg_db, monkeypatch, mock) as a:
        await preset_spend(pg_db, "4.99990")
        assert (await a.ask("a"))[0] == 502
        assert ((await a.ask("b"))[0], mock.calls) == (200, 2)


@pytest.mark.parametrize(
    "first,then",
    [(response, 402), (lambda: response(401, b"{}"), 200)],
    ids=["answered", "401"],
)
async def test_a_lost_write_keeps_the_spend(pg_db, monkeypatch, first, then):
    original, fail = decisions.write, [True]

    async def write(conn, record):
        if fail:
            fail.pop()
            raise RuntimeError("disk full")
        return await original(conn, record)

    monkeypatch.setattr(decisions, "write", write)
    async with app(pg_db, monkeypatch, Replay(first, response)) as a:
        await preset_spend(pg_db, "4.99985")
        assert (await a.ask())[0] == 500
        assert (await a.ask("b"))[0] == then


async def test_a_fault_counts_its_estimate_and_gives_the_reservation_back(
    pg_db, monkeypatch
):
    t = Time()
    mock = Replay(RuntimeError("a fault"), response)
    async with app(pg_db, monkeypatch, mock, t) as a:
        await preset_spend(pg_db, "4.99990")
        # uvicorn answers a fault itself, with no length, so only the first line is read.
        reader, writer = await a.open()
        async with asyncio.timeout(10):
            assert b" 500 " in await reader.readline()
        writer.close()
        assert (await a.ask("b"))[0] == 402
        t.now += 86400
        assert (await a.ask("c"))[0] == 200


async def test_time_in_the_queue_is_not_a_failure(pg_db, monkeypatch):
    t, mock = Time(), Hanging(hung=100)
    scans = finished_scans(monkeypatch)
    async with app(pg_db, monkeypatch, mock, t, in_flight=1) as a:
        for minute in (0, 5, 10, 15):
            t.now = minute * 60
            calls, scanned = mock.calls, len(scans)
            _, holder = await a.open(f"holder {minute}")
            await until(lambda: mock.calls == calls + 1)
            waiting = await a.open(f"waiting {minute}", deadline=8)
            await until(lambda: len(scans) == scanned + 2)
            await asyncio.sleep(0.2)
            t.now += 6
            # A caller that leaves says nothing about TypeSafe, so no answer ends a streak.
            await hang_up(holder)
            assert await status(waiting) == 504
            assert mock.calls == calls + 2
        assert (await a.health())["upstream"] == "ok"


async def test_a_place_is_free_after_a_cut(pg_db, monkeypatch):
    mock = Hanging(hung=2)
    scans = finished_scans(monkeypatch)
    async with app(pg_db, monkeypatch, mock, in_flight=1) as a:
        _, leaver = await a.open("left")
        await until(lambda: mock.calls == 1)
        await hang_up(leaver)
        assert (await a.ask("deadline", deadline=3))[0] == 504
        assert mock.calls == 2
        assert (await a.ask("next"))[0] == 200
        mock.hung = mock.calls + 2
        two = [await a.open(str(n)) for n in range(2)]
        await until(lambda: len(scans) == 5 and mock.calls == 4)
        await asyncio.sleep(0.5)
        assert mock.calls == 4
        for _, writer in two:
            await hang_up(writer)


@pytest.mark.parametrize("how", ["deadline", "left"])
async def test_a_place_is_free_after_a_cut_spend_read(pg_db, monkeypatch, how):
    original, hang, began = decisions.spent_today, [True], []

    async def read(conn):
        began.append(1)
        if hang:
            await asyncio.Event().wait()
        return await original(conn)

    monkeypatch.setattr(decisions, "spent_today", read)
    mock = Replay(response)
    async with app(pg_db, monkeypatch, mock, in_flight=1) as a:
        if how == "left":
            _, leaver = await a.open("cut")
            await until(lambda: began)
            await hang_up(leaver)
            await stored_rows(pg_db, 1)
        else:
            assert (await a.ask("cut", deadline=3))[0] == 504
            assert began
        hang.clear()
        assert (await a.ask("next", seconds=8))[0] == 200
    assert mock.calls == 1


async def test_the_health_check_clears_when_an_attempt_is_let_through(
    pg_db, monkeypatch
):
    async with app(pg_db, monkeypatch, Replay(response)) as a:
        assert (await a.health())["spend"] == "ok"
        await preset_spend(pg_db, "4.99994")
        assert (await a.ask())[0] == 402
        assert (await a.health())["spend"] == "cap reached"
        assert (await a.ask(size=1200))[0] == 200
        assert (await a.health())["spend"] == "ok"


async def test_the_day_is_the_utc_day_whatever_the_machines_zone(pg_db, monkeypatch):
    t = Time()
    try:
        # Six hours east of UTC, where midnight falls an hour after the fixture's clock.
        monkeypatch.setenv("TZ", "UTC-6")
        time.tzset()
        async with app(pg_db, monkeypatch, Replay(response), t) as a:
            await preset_spend(pg_db, "5.00")
            assert (await a.ask())[0] == 402
            t.now += 7200
            assert (await a.health())["spend"] == "cap reached"
    finally:
        monkeypatch.undo()
        time.tzset()


def test_a_request_that_reserved_nothing_counts_nothing_when_dropped():
    shared = limits.Limits(4, Decimal(5), None, Time().clock)
    shared.claim("x" * 1500).dropped()
    assert shared.unsettled() == 0
