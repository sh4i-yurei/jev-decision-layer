"""The 05a draft's cases. n = new behaviour, g = behaviour that must stay."""

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import anyio
import pytest

from conftest import role_conn
from jev_decision_layer import cli
from jev_decision_layer.answers import ChoiceAnswer, NoulAnswer
from jev_decision_layer.decisions import purge, record_decision, write, write_label
from jev_decision_layer.questions import Choice, Noul, QuestionSet
from test_cli import cli_env  # noqa: F401  (a fixture)
from test_decisions import answered
from test_log_features import migrated, outcome, rows, write_reused_copy

pytestmark = pytest.mark.anyio

EMPTY_OUTCOMES = {
    "answered": 0,
    "reused": 0,
    "refused": 0,
    "spend_cap": 0,
    "model_retired": 0,
    "timed_out": 0,
    "abandoned": 0,
    "error": 0,
}
KIND = Choice({"bug": None, "feature": None, "other_kind": None}, "What kind?")


def nouls(*names, cutoffs=None):
    return QuestionSet({n: Noul(f"Is it {n}?") for n in names}, cutoffs)


def said(ps, cutoffs=None, **kwargs):
    """An answered record whose Nouls gave these probabilities."""
    values = dict(
        questions=nouls(*ps, cutoffs=cutoffs),
        answers={name: NoulAnswer(p) for name, p in ps.items()},
        replacements=0,
    )
    values.update(kwargs)
    return answered(**values)


def chose(choice, probabilities, **kwargs):
    return answered(
        questions=QuestionSet({"kind": KIND}),
        answers={"kind": ChoiceAnswer(choice, probabilities)},
        replacements=0,
        **kwargs,
    )


async def seed(pg_db, *entries):
    """Write (record, {question: label}) pairs and return the record ids."""
    ids = []
    async with await role_conn(pg_db, "jev_migrate") as conn:
        for record, labels in entries:
            ids.append(await write(conn, record))
            for question, label in labels.items():
                await write_label(conn, ids[-1], question, label, "tester")
    return ids


@pytest.fixture
async def log(cli_env, monkeypatch):  # noqa: F811
    await migrated(cli_env)
    monkeypatch.setenv("PGUSER", "jev_read")
    return cli_env


async def status_of(argv):
    """The command's exit status, whether it returned or argparse stopped it."""

    def call(args):
        try:
            return cli.main(args)
        except SystemExit as exc:
            return exc.code

    return await anyio.to_thread.run_sync(call, argv)


async def text(capsys, *argv):
    capsys.readouterr()
    status = await status_of(["measure", *argv])
    got = capsys.readouterr()
    assert (status, got.err) == (0, "")
    return got.out


async def report(capsys, *argv):
    return json.loads(await text(capsys, "--json", *argv))


def by_name(result):
    named = {q["question"]: q for q in result["questions"]}
    assert len(named) == len(result["questions"])
    return named


async def test_n01_accuracy_of_a_noul(log, capsys):
    pairs = [(0.9, "true"), (0.8, "false"), (0.2, "false"), (0.6, "true")]
    pairs.append((0.5, "true"))
    await seed(log, *[(said({"q": p}), {"q": label}) for p, label in pairs])
    await seed(log, (said({"q": 0.9}), {}))
    q = by_name(await report(capsys))["q"]
    assert (q["type"], q["asked"], q["answers"], q["labelled"]) == ("noul", 6, 6, 5)
    assert q["accuracy"] == 0.8


async def test_n02_a_choice_is_judged_by_its_choice(log, capsys):
    odds = {"bug": 0.4, "feature": 0.6, "other_kind": 0.0}
    await seed(log, *[(chose("bug", odds), {"kind": "bug"})] * 30)
    q = by_name(await report(capsys))["kind"]
    assert (q["type"], q["accuracy"]) == ("choice", 1.0)
    assert q["calibration_error"] == 0.6


async def test_n03_calibration_and_its_floor(log, capsys):
    entries = []
    for i in range(40):
        labels = {
            "sure": "true" if i < 36 else "false",
            "half": "true" if i < 20 else "false",
        }
        if i < 29:
            labels["few"] = "true"
        if i < 30:
            labels["enough"] = "true"
        entries.append(
            (said({"sure": 0.9, "half": 0.9, "few": 0.9, "enough": 0.9}), labels)
        )
    await seed(log, *entries)
    got = by_name(await report(capsys))
    assert {name: q["calibration_error"] for name, q in got.items()} == {
        "sure": 0.0,
        "half": 0.4,
        "few": None,
        "enough": 0.1,
    }
    assert (got["few"]["labelled"], got["few"]["accuracy"]) == (29, 1.0)


async def test_n04_calibration_bins(log, capsys):
    entries = []
    for i in range(30):
        first = i < 15
        opposite = first or i < 21
        entries.append(
            (
                said(
                    {
                        "edge": 0.8 if first else 0.85,
                        "no": 0.1,
                        "one": 1.0,
                        "two": 0.95 if first else 0.65,
                        "opposite": 0.8 if first else 0.2,
                    }
                ),
                {
                    "edge": "true" if first else "false",
                    "no": "false",
                    "one": "true",
                    "two": "true" if first else "false",
                    "opposite": "true" if opposite else "false",
                },
            )
        )
    await seed(log, *entries)
    got = by_name(await report(capsys))
    assert {name: q["calibration_error"] for name, q in got.items()} == {
        "edge": 0.325,
        "no": 0.1,
        "one": 0.0,
        "two": 0.35,
        "opposite": 0.2,
    }


async def test_n05_hand_off_uses_each_records_cutoffs(log, capsys):
    await seed(
        log,
        (said({"q": 0.75}, cutoffs={"q": (0.8, 0.2)}, cutoffs_named=True), {}),
        (said({"q": 0.75}), {}),
        (said({"q": 0.7}), {}),
        (said({"q": 0.3}), {}),
        (said({"q": 0.5}), {}),
    )
    result = await report(capsys)
    assert by_name(result)["q"]["hand_off_rate"] == 0.4


async def test_n06_an_escape_option_hands_off(log, capsys):
    odds = {"bug": 0.5, "feature": 0.1, "other_kind": 0.4}
    await seed(
        log,
        (chose("other_kind", odds), {}),
        (chose("bug", odds), {}),
        (chose("bug", odds), {}),
        (chose("feature", odds), {}),
    )
    assert by_name(await report(capsys))["kind"]["hand_off_rate"] == 0.25


async def test_n07_cost_is_split_across_questions(log, capsys):
    record = said({"a": 0.9, "b": 0.9}, cost_usd=Decimal("0.000084"))
    tiny = said({"x": 0.9, "y": 0.9, "z": 0.9}, cost_usd=Decimal("0.000000001"))
    ids = await seed(
        log,
        (record, {}),
        *[(tiny, {})] * 3,
        (outcome("error", error="reply", cost_usd=Decimal("0.00001")), {}),
    )
    async with await role_conn(log, "jev_runtime") as conn:
        await write_reused_copy(conn, ids[0], record)
    result = await report(capsys)
    got = by_name(result)
    assert {name: q["cost_share_usd"] for name, q in got.items()} == {
        "a": "0.000042000",
        "b": "0.000042000",
        "x": "0.000000001",
        "y": "0.000000001",
        "z": "0.000000001",
    }
    assert (got["a"]["asked"], got["a"]["answers"]) == (2, 1)
    assert result["cost_usd"] == "0.000094003"


async def test_n08_the_latest_label_wins(log, capsys):
    record_id, _ = await seed(
        log, (said({"q": 0.9}), {"q": "true"}), (said({"q": 0.9}), {"q": "true"})
    )
    async with await role_conn(log, "jev_migrate") as conn:
        await write_label(conn, record_id, "q", "false", "tester")
    q = by_name(await report(capsys))["q"]
    assert (q["labelled"], q["accuracy"]) == (2, 0.5)


async def test_n09_purged_records_count_and_unanswered_ones_dont(log, capsys):
    old = datetime.now(timezone.utc) - timedelta(days=91)
    record = said({"q": 0.9}, received_at=old)
    ids = await seed(
        log,
        (record, {"q": "true"}),
        (outcome("refused", refusal="r", questions=nouls("q")), {}),
        (outcome("spend_cap"), {}),
        (outcome("model_retired", model_sent="jev-1.14.0"), {}),
        (outcome("timed_out", questions=nouls("q")), {"q": "true"}),
        (outcome("abandoned"), {}),
        (outcome("error", error="status 503", questions=nouls("q")), {}),
        (outcome("error", error="reply"), {}),
    )
    async with await role_conn(log, "jev_runtime") as conn:
        await write_reused_copy(conn, ids[0], record)
    async with await role_conn(log, "jev_migrate") as conn:
        assert await purge(conn) == 2
    result = await report(capsys)
    q = by_name(result)["q"]
    assert (q["asked"], q["answers"], q["labelled"], q["accuracy"]) == (2, 1, 1, 1.0)
    assert result["outcomes"] == {name: 1 for name in EMPTY_OUTCOMES} | {"error": 2}
    assert result["records"] == 9


async def test_n10_answers_with_no_decision(log, capsys):
    record = said({"q": 0.9})
    ids = await seed(
        log, (record, {}), (said({"q": 0.1}), {}), (outcome("abandoned"), {})
    )
    async with await role_conn(log, "jev_runtime") as conn:
        await write_reused_copy(conn, ids[0], record)
        assert await record_decision(conn, ids[1], "test", "block")
    assert (await report(capsys))["undecided"] == 2


async def test_n11_days_are_utc_and_inclusive(log, capsys, monkeypatch):
    monkeypatch.setenv("PGTZ", "Asia/Tokyo")
    moments = [
        "2026-12-01T23:59:59.999999+00:00",
        "2026-12-02T00:00:00+00:00",
        "2026-12-03T23:59:59.999999+00:00",
        "2026-12-04T00:00:00+00:00",
    ]
    ps = (0.1, 0.2, 0.3, 0.4)
    await seed(
        log,
        *[
            (said({f"q{p}": p}, received_at=datetime.fromisoformat(m)), {})
            for m, p in zip(moments, ps)
        ],
    )

    async def seen(*argv):
        result = await report(capsys, *argv)
        found = len(result["questions"])
        assert (result["records"], result["undecided"]) == (found, found)
        assert result["outcomes"] == EMPTY_OUTCOMES | {"answered": found}
        assert result["cost_usd"] == str(found * Decimal("0.000123456"))
        return sorted(by_name(result))

    both = ("--since", "2026-12-02", "--until", "2026-12-03")
    assert await seen(*both) == ["q0.2", "q0.3"]
    assert await seen("--since", "2026-12-02") == ["q0.2", "q0.3", "q0.4"]
    assert await seen("--until", "2026-12-03") == ["q0.1", "q0.2", "q0.3"]
    assert await seen("--since", "2026-12-02", "--until", "2026-12-02") == ["q0.2"]
    assert len(await seen("--until", "9999-12-31")) == 4
    result = await report(capsys, *both)
    assert (result["since"], result["until"]) == ("2026-12-02", "2026-12-03")
    assert await report(capsys, "--since", "20261202", "--until", "20261203") == result


async def test_n12_question_sets_stay_apart(log, capsys):
    one, two = nouls("q"), nouls("q", "r")
    await seed(
        log,
        (said({"q": 0.9}), {}),
        (said({"q": 0.9, "r": 0.9}), {}),
        (outcome("timed_out", questions=one, cost_usd=Decimal("0.00001")), {}),
        (outcome("refused", refusal="r"), {}),
    )
    everything = await report(capsys)
    assert [(q["set_version"], q["question"]) for q in everything["questions"]] == [
        (one.version, "q"),
        (two.version, "q"),
        (two.version, "r"),
    ]
    for name in (one.version, one.version[:8]):
        only = await report(capsys, "--set-version", name)
        assert [q["set_version"] for q in only["questions"]] == [one.version]
        assert (only["records"], only["set_version"]) == (2, name)
        assert only["outcomes"] == EMPTY_OUTCOMES | {"answered": 1, "timed_out": 1}
        assert (only["undecided"], only["cost_usd"]) == (1, "0.000133456")
    unknown = "0" * 64
    assert await status_of(["measure", "--set-version", unknown]) == 2
    got = capsys.readouterr()
    assert (got.out, got.err) == ("", f"jev: no question set starts with {unknown}\n")


async def test_n12_rows_follow_the_order_sets_were_first_used(log, capsys):
    sets = [
        QuestionSet({"q": Noul(f"Wording {n}?"), "b": Noul("Same?")}) for n in range(4)
    ]
    said_by = {"q": NoulAnswer(0.9), "b": NoulAnswer(0.9)}
    order = [2, 0, 3, 1, 2]
    await seed(
        log, *[(answered(questions=sets[n], answers=said_by), {}) for n in order]
    )
    got = [
        (q["question"], q["set_version"]) for q in (await report(capsys))["questions"]
    ]
    first_used = [sets[n].version for n in order[:4]]
    assert got == [(name, v) for name in ("b", "q") for v in first_used]


async def test_n13_models_stay_apart(log, capsys):
    await seed(
        log,
        (said({"q": 0.9}, model_answered="jev-1.15.0"), {}),
        (said({"q": 0.9}), {}),
        (said({"q": 0.9}), {}),
    )
    got = (await report(capsys))["questions"]
    assert [(q["model"], q["answers"]) for q in got] == [
        ("jev-1.14.0", 2),
        ("jev-1.15.0", 1),
    ]


async def test_n14_accuracy_where_text_was_replaced(log, capsys):
    await seed(
        log,
        (said({"q": 0.9}), {"q": "true"}),
        (said({"q": 0.9}), {"q": "true"}),
        (said({"q": 0.9}, replacements=1), {"q": "true"}),
        (said({"q": 0.9}, replacements=3), {"q": "false"}),
        (said({"q": 0.9}, replacements=3), {}),
    )
    q = by_name(await report(capsys))["q"]
    assert (q["answers"], q["labelled"], q["accuracy"]) == (5, 4, 0.75)
    assert q["replaced"] == {"answers": 3, "labelled": 2, "accuracy": 0.5}


async def test_n15_an_empty_log(log, capsys):
    assert await report(capsys) == {
        "since": None,
        "until": None,
        "set_version": None,
        "records": 0,
        "outcomes": EMPTY_OUTCOMES,
        "undecided": 0,
        "cost_usd": "0.000000000",
        "questions": [],
    }
    assert await text(capsys) == (
        "covers: every record\n"
        "records: 0\n"
        "outcomes: answered 0, reused 0, refused 0, spend_cap 0, model_retired 0, "
        "timed_out 0, abandoned 0, error 0\n"
        "answers with no decision recorded: 0\n"
        "cost: 0.000000000 USD\n"
        "\n"
        "no answers\n"
    )


async def test_n16_the_table(log, capsys):
    record = said({"q": 0.9, "a\x1b[2J": 0.5}, cost_usd=Decimal("0.000084"))
    await seed(log, (record, {"q": "true"}))
    version = record.questions.version[:12]
    limits = (
        "--since",
        "2026-01-01",
        "--until",
        "9999-12-31",
        "--set-version",
        version,
    )
    lines = (await text(capsys, *limits)).splitlines()
    assert lines[:6] == [
        f"covers: since 2026-01-01, until 9999-12-31, set version {version}",
        "records: 1",
        "outcomes: answered 1, reused 0, refused 0, spend_cap 0, model_retired 0, "
        "timed_out 0, abandoned 0, error 0",
        "answers with no decision recorded: 1",
        "cost: 0.000084000 USD",
        "",
    ]
    heads = ["set", "question", "model", "asked", "answers", "labelled", "accuracy"]
    heads += ["calibration error", "true: yes/no/unsettled", "false: yes/no/unsettled"]
    heads += ["hand-off rate", "cost share USD"]
    heads += ["replaced", "replaced labelled", "replaced accuracy"]
    few, model = "too few labels", "jev-1.14.0"
    cells = [
        heads,
        [version, r"'a\x1b[2J'", model, "1", "1", "0", "-", few, "0/0/0", "0/0/0"]
        + ["1.0000", "0.000042000", "0", "0", "-"],
        [version, "q", model, "1", "1", "1", "1.0000", few, "1/0/0", "0/0/0"]
        + ["0.0000", "0.000042000", "0", "0", "-"],
    ]
    widths = [max(len(row[i]) for row in cells) for i in range(len(heads))]
    assert lines[6:] == [
        "  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in cells
    ]


async def test_n16_the_table_for_a_choice(log, capsys):
    odds = {"bug": 0.9, "feature": 0.1, "other_kind": 0.0}
    await seed(log, (chose("bug", odds), {"kind": "bug"}))
    lines = (await text(capsys, "--until", "9999-12-31")).splitlines()
    assert lines[0] == "covers: until 9999-12-31"
    assert lines[-1].split()[3:] == (
        "1 1 1 1.0000 too few labels - - 0.0000 0.000123456 0 0 -".split()
    )


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--since", "yesterday"], "argument --since: not a date: 'yesterday'"),
        (["--until", "2026-02-30"], "argument --until: not a date: '2026-02-30'"),
        (
            ["--since", "2026-12-03", "--until", "2026-12-02"],
            "--since is after --until",
        ),
        (["--set-version", "3"], "argument --set-version: not a version: '3'"),
        (
            ["--set-version", "ABCDEF12"],
            "argument --set-version: not a version: 'ABCDEF12'",
        ),
        (
            ["--set-version", "a" * 65],
            f"argument --set-version: not a version: '{'a' * 65}'",
        ),
    ],
    ids=["since", "until", "order", "short", "case", "long"],
)
async def test_n17_usage(log, capsys, argv, message):
    status = await status_of(["measure", *argv])
    got = capsys.readouterr()
    assert (status, got.out) == (2, "")
    assert got.err.endswith(f"jev measure: error: {message}\n")


async def test_n18_a_wrong_schema(cli_env, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setenv("PGUSER", "jev_read")
    status = await status_of(["measure"])
    got = capsys.readouterr()
    assert (status, got.out, got.err) == (4, "", "jev: schema missing\n")


async def test_n19_nothing_changes(log, capsys):
    await seed(log, (said({"q": 0.9}), {"q": "true"}))
    tables = (
        "question_sets",
        "records",
        "attempts",
        "labels",
        "spend_days",
        "callers",
        "schema_migrations",
    )

    async def contents():
        async with await role_conn(log, "jev_read") as conn:
            return {t: await rows(conn, f"select {t}::text from {t}") for t in tables}

    before = await contents()
    await report(capsys)
    await text(capsys)
    assert await contents() == before


async def test_n20_a_reused_answer_is_one_answer(log, capsys):
    now = datetime.now(timezone.utc)
    old = replace(
        said({"q": 0.75}, cutoffs={"q": (0.8, 0.2)}, cutoffs_named=True),
        received_at=now - timedelta(days=10),
        replacements=1,
    )
    again = replace(old, questions=nouls("q"), received_at=now)
    source, other = await seed(
        log, (old, {"q": "true"}), (said({"q": 0.1}, body="b"), {})
    )
    async with await role_conn(log, "jev_runtime") as conn:
        copies = [await write_reused_copy(conn, source, again) for _ in range(30)]
        twin = await write_reused_copy(conn, other, said({"q": 0.1}, body="b"))
    since = ("--since", (now - timedelta(days=5)).date().isoformat())

    async def q(*argv):
        return by_name(await report(capsys, *argv))["q"]

    # The label on the original reaches its copies, even when it is out of range.
    for argv, asked, handed in (((), 33, 0.0303), (since, 32, 0.0)):
        got = await q(*argv)
        assert (got["asked"], got["answers"], got["labelled"]) == (asked, 2, 1)
        assert (got["accuracy"], got["calibration_error"]) == (1.0, None)
        assert got["hand_off_rate"] == handed
        assert got["readings"]["true"] == {"yes": 1, "no": 0, "not_settled": 0}
    assert (await q())["replaced"] == {"answers": 1, "labelled": 1, "accuracy": 1.0}
    assert (await q(*since))["replaced"]["answers"] == 0
    # With the copies out of range, the original is read with its own cutoffs.
    got = await q("--until", old.received_at.date().isoformat())
    assert (got["asked"], got["answers"], got["labelled"]) == (1, 1, 1)
    assert got["readings"]["true"] == {"yes": 0, "no": 0, "not_settled": 1}

    async with await role_conn(log, "jev_migrate") as conn:
        for copy in copies:
            await write_label(conn, copy, "q", "false", "tester")
        await write_label(conn, twin, "q", "true", "tester")
    got = await q()
    assert (got["labelled"], got["accuracy"], got["calibration_error"]) == (
        2,
        0.0,
        None,
    )
    async with await role_conn(log, "jev_migrate") as conn:
        await write_label(conn, source, "q", "true", "tester")
    got = await q()
    assert (got["labelled"], got["accuracy"]) == (2, 0.5)


async def test_n20_copies_carry_no_weight_in_calibration(log, capsys):
    unsure = said({"q": 0.6})
    ids = await seed(
        log,
        *[(unsure, {"q": "true"})] * 15,
        *[(said({"q": 0.9}), {"q": "true"})] * 15,
    )
    async with await role_conn(log, "jev_runtime") as conn:
        for _ in range(30):
            await write_reused_copy(conn, ids[0], unsure)
    q = by_name(await report(capsys))["q"]
    assert (q["asked"], q["answers"], q["labelled"]) == (60, 30, 30)
    # Weighted by asks it would be 0.325.
    assert q["calibration_error"] == 0.25


async def test_n21_what_the_check_said_beside_each_label(log, capsys):
    pairs = [(0.9, "true"), (0.5, "true"), (0.1, "true"), (0.3, "true")]
    pairs += [(0.7, "false"), (0.6, "false"), (0.4, "false")] + [(0.2, "false")] * 3
    strict = said({"q": 0.75}, cutoffs={"q": (0.8, 0.2)}, cutoffs_named=True)
    odds = {"bug": 0.9, "feature": 0.1, "other_kind": 0.0}
    await seed(
        log,
        *[(said({"q": p}), {"q": label}) for p, label in pairs],
        (strict, {"q": "true"}),
        (said({"q": 0.9}), {}),
        (chose("bug", odds), {"kind": "bug"}),
    )
    got = by_name(await report(capsys))
    assert got["q"]["readings"] == {
        "true": {"yes": 1, "no": 2, "not_settled": 2},
        "false": {"yes": 1, "no": 3, "not_settled": 2},
    }
    assert got["kind"]["readings"] is None


async def test_n22_any_name_the_log_holds(log, capsys):
    questions = QuestionSet({"a\x00b": KIND})
    odds = {"bug": 0.9, "feature": 0.1, "other_kind": 0.0}
    answers = {"a\x00b": ChoiceAnswer("bug", odds)}
    await seed(log, (answered(questions=questions, answers=answers), {}))
    assert list(by_name(await report(capsys))) == ["a\x00b"]
    assert r"'a\x00b'" in await text(capsys)


async def test_n23_a_database_error(log, capsys):
    async with await role_conn(log, "jev_migrate") as conn:
        await conn.execute("revoke select on labels from jev_read")
    status = await status_of(["measure"])
    got = capsys.readouterr()
    assert (status, got.out) == (3, "")
    assert got.err.startswith("jev: database error: InsufficientPrivilege: ")


async def test_review_f3_probability_one_joins_last_calibration_bin(log, capsys):
    await seed(
        log,
        *[(said({"q": 1.0}), {"q": "false"})] * 15,
        *[(said({"q": 0.9}), {"q": "true"})] * 15,
    )
    q = by_name(await report(capsys))["q"]
    assert (q["labelled"], q["calibration_error"]) == (30, 0.45)


async def test_review_f4_set_order_precedes_model_order(log, capsys):
    first, second = nouls("q"), nouls("q", "r")
    await seed(
        log,
        (
            answered(
                questions=first,
                answers={"q": NoulAnswer(0.9)},
                model_answered="jev-1.15.0",
            ),
            {},
        ),
        (
            answered(
                questions=second,
                answers={"q": NoulAnswer(0.9), "r": NoulAnswer(0.9)},
                model_answered="jev-1.14.0",
            ),
            {},
        ),
    )
    got = [
        (q["question"], q["set_version"], q["model"])
        for q in (await report(capsys))["questions"]
    ]
    assert got == [
        ("q", first.version, "jev-1.15.0"),
        ("q", second.version, "jev-1.14.0"),
        ("r", second.version, "jev-1.14.0"),
    ]


async def test_review_f5_logged_no_cutoff(log, capsys):
    record = said({"q": 0.35}, cutoffs={"q": (0.8, 0.4)}, cutoffs_named=True)
    await seed(log, (record, {"q": "false"}))
    q = by_name(await report(capsys))["q"]
    assert q["hand_off_rate"] == 0.0
    assert q["readings"]["false"] == {"yes": 0, "no": 1, "not_settled": 0}


async def test_review_f6_unprintable_model_is_escaped(log, capsys):
    model = "jev\x1b[31m"
    await seed(log, (said({"q": 0.9}, model_answered=model), {}))
    table = await text(capsys)
    assert ascii(model) in table
    assert "\x1b" not in table


async def test_review_f7_numeric_calibration_in_plain_report(log, capsys):
    await seed(log, *[(said({"q": 0.9}, replacements=1), {"q": "true"})] * 30)
    cells = (await text(capsys)).splitlines()[-1].split()
    assert cells[7] == "0.1000"


async def test_review_f8_numeric_replaced_accuracy_in_plain_report(log, capsys):
    await seed(log, *[(said({"q": 0.9}, replacements=1), {"q": "true"})] * 30)
    cells = (await text(capsys)).splitlines()[-1].split()
    assert cells[-1] == "1.0000"


async def test_review_f9_known_set_with_no_records_in_range(log, capsys):
    record = said({"q": 0.9})
    await seed(log, (record, {}))
    limits = ("--set-version", record.questions.version[:8], "--since", "9999-01-01")
    result = await report(capsys, *limits)
    assert (result["records"], result["questions"], result["set_version"]) == (
        0,
        [],
        record.questions.version[:8],
    )
    assert (await text(capsys, *limits)).endswith("\nno answers\n")
