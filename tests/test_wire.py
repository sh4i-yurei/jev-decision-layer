"""Contract tests for the pinned Jev wire format and reply checks."""

import json
import re
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest

from jev_decision_layer import pin
from jev_decision_layer.questions import QuestionSet
from jev_decision_layer.wire import (
    ChoiceAnswer,
    NoulAnswer,
    ReplyError,
    body_for,
    check_reply,
    cost_for,
    is_unknown_model,
    usage_of,
)


FIXTURES = Path(__file__).parent / "fixtures"
SOURCE = Path(__file__).parents[1] / "src" / "jev_decision_layer"
GOOD = (FIXTURES / "router_reply.txt").read_bytes()


def router_set():
    return QuestionSet.from_wire(json.loads((FIXTURES / "router.json").read_text()))


def changed(*path, value, source=GOOD):
    obj = json.loads(source)
    part = obj
    for key in path[:-1]:
        part = part[key]
    part[path[-1]] = value
    return json.dumps(obj).encode()


def without(*path):
    obj = json.loads(GOOD)
    part = obj
    for key in path[:-1]:
        part = part[key]
    del part[path[-1]]
    return json.dumps(obj).encode()


def test_pin_is_the_only_model_name():
    assert pin.MODEL == "jev-1.14.0"
    for source in SOURCE.rglob("*.py"):
        if source.name != "pin.py":
            assert re.search(r"jev-\d+\.\d+\.\d+", source.read_text()) is None, source


def test_body_is_canonical_utf8_and_refuses_unencodable_state():
    body = body_for({"diff": "é\x00"}, router_set())
    assert json.loads(body) == {
        "state": {"diff": "é\x00"},
        "model": "jev-1.14.0",
        "questions": router_set().wire(),
    }
    assert list(json.loads(body)) == ["state", "model", "questions"]
    assert "é" in body and "\\u0000" in body and "\x00" not in body
    structure = re.sub(r'"(?:\\.|[^"\\])*"', '""', body)
    assert ": " not in structure and ", " not in structure
    with pytest.raises(ValueError):
        body_for({"diff": float("nan")}, router_set())
    with pytest.raises(UnicodeEncodeError):
        body_for({"diff": "\ud800"}, router_set())


EXPECTED_ANSWERS = {
    "sec": NoulAnswer(0.34),
    "dep": NoulAnswer(0.58),
    "kind": ChoiceAnswer(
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


@pytest.mark.parametrize(
    "raw", [GOOD, without("answers", "kind", "confidence"), changed("extra", value=1)]
)
def test_good_reply_and_ignored_fields(raw):
    checked = check_reply(raw, router_set())
    expected = dict(EXPECTED_ANSWERS)
    if raw == without("answers", "kind", "confidence"):
        expected["kind"] = replace(expected["kind"], confidence=None)
    assert (
        checked.model,
        checked.answers,
        checked.input_tokens,
        checked.output_tokens,
    ) == ("jev-1.14.0", expected, 2279, 103)


def test_choice_confidence_is_kept_when_valid():
    checked = check_reply(GOOD, router_set())
    assert getattr(checked.answers["kind"], "confidence", None) == 0.73
    missing = check_reply(without("answers", "kind", "confidence"), router_set())
    assert getattr(missing.answers["kind"], "confidence", None) is None


def invalid_replies():
    duplicate = GOOD.replace(
        b'"choice":"behaviour_change",',
        b'"choice":"behaviour_change","choice":"behaviour_change",',
    )
    huge_digits = GOOD.replace(b'"input_tokens":2279', b'"input_tokens":' + b"9" * 5000)
    cases = [
        ("invalid_utf8", b"\xff", "json"),
        ("truncated", b"{", "json"),
        ("deep_list", b"[" * 200000, "json"),
        ("deep_object", b'{"a":' * 100000 + b"1" + b"}" * 100000, "json"),
        ("huge_digits", huge_digits, "json"),
        ("duplicate", duplicate, "duplicate_key"),
        ("not_object", b"[]", "not_object"),
        ("model", changed("model", value="jev-latest"), "model"),
        ("missing_answer", without("answers", "dep"), "answer_names"),
        ("extra_answer", changed("answers", "zzz", value={}), "answer_names"),
        ("nonobject_answer", changed("answers", "sec", value=[]), "answer_type"),
        (
            "wrong_type",
            changed("answers", "sec", "type", value="choice"),
            "answer_type",
        ),
        ("array_type", changed("answers", "sec", "type", value=[]), "answer_type"),
        (
            "unknown_choice",
            changed("answers", "kind", "choice", value="maybe"),
            "choice",
        ),
        ("list_choice", changed("answers", "kind", "choice", value=["x"]), "choice"),
        ("object_choice", changed("answers", "kind", "choice", value={}), "choice"),
        (
            "missing_probability",
            without("answers", "kind", "probabilities", "tests_only"),
            "probabilities",
        ),
        ("boolean_noul", changed("answers", "sec", "noul", value=True), "number"),
        ("high_noul", changed("answers", "sec", "noul", value=1.5), "number"),
        ("negative_noul", changed("answers", "sec", "noul", value=-0.1), "number"),
        ("string_noul", changed("answers", "sec", "noul", value="0.3"), "number"),
        ("huge_noul", GOOD.replace(b'"noul":0.34', b'"noul":1' + b"0" * 400), "number"),
        (
            "infinite_probability",
            GOOD.replace(b'"tests_only":0.16', b'"tests_only":1e999'),
            "number",
        ),
        (
            "huge_probability",
            GOOD.replace(b'"tests_only":0.16', b'"tests_only":1' + b"0" * 400),
            "number",
        ),
        (
            "list_probability",
            changed("answers", "kind", "probabilities", "tests_only", value=[0.5]),
            "number",
        ),
        ("missing_usage", without("usage", "output_tokens"), "usage"),
        ("negative_usage", changed("usage", "input_tokens", value=-1), "usage"),
        ("boolean_usage", changed("usage", "input_tokens", value=True), "usage"),
        ("over_bound", changed("usage", "input_tokens", value=2147483648), "usage"),
        ("very_large_usage", changed("usage", "input_tokens", value=10**30), "usage"),
    ]
    return cases


@pytest.mark.parametrize(
    "name,raw,reason",
    invalid_replies(),
    ids=[name for name, _, _ in invalid_replies()],
)
def test_reply_reasons(name, raw, reason):
    with pytest.raises(ReplyError) as exc:
        check_reply(raw, router_set())
    assert exc.value.reason == reason, name


def test_maximum_token_count_is_accepted():
    assert (
        check_reply(
            changed("usage", "input_tokens", value=2147483647), router_set()
        ).input_tokens
        == 2147483647
    )


def test_zero_token_counts_are_accepted():
    raw = changed("usage", value={"input_tokens": 0, "output_tokens": 0})
    checked = check_reply(raw, router_set())
    assert (checked.input_tokens, checked.output_tokens) == (0, 0)
    assert usage_of(raw) == (0, 0)


def test_one_is_a_valid_noul_and_choice_probability():
    raw = changed("answers", "sec", "noul", value=1)
    raw = changed("answers", "kind", "probabilities", "tests_only", value=1, source=raw)
    checked = check_reply(raw, router_set())
    assert checked.answers["sec"] == NoulAnswer(1.0)
    assert checked.answers["kind"].probabilities["tests_only"] == 1.0


@pytest.mark.parametrize(
    "raw",
    [b"", b"null", b"1e999", b'{"model":"jev-1.14.0","answers":null}']
    + [raw for _, raw, _ in invalid_replies()],
    ids=["empty", "null", "infinite", "null_answers"]
    + [name for name, _, _ in invalid_replies()],
)
def test_every_bad_reply_raises_only_reply_error(raw):
    try:
        check_reply(raw, router_set())
    except BaseException as exc:
        assert type(exc) is ReplyError
    else:
        pytest.fail("bad reply was accepted")


def test_usage_on_its_own():
    assert usage_of(GOOD) == (2279, 103)
    assert usage_of(changed("model", value="jev-latest")) == (2279, 103)
    for raw in (
        b"{",
        b'{"a":1,"a":2}',
        b"[]",
        b"[" * 200000,
        changed("usage", "input_tokens", value=2147483648),
        changed("usage", value=[]),
    ):
        assert usage_of(raw) is None


def test_usage_refuses_duplicate_key_even_with_valid_usage():
    duplicate = GOOD.replace(
        b'"choice":"behaviour_change",',
        b'"choice":"behaviour_change","choice":"behaviour_change",',
    )
    assert usage_of(duplicate) is None


def test_cost_for_valid_token_counts():
    assert cost_for(2279) == Decimal("0.000095718")
    assert cost_for(0) == Decimal("0")
    maximum = cost_for(2147483647)
    assert maximum == Decimal("90.194313174")
    assert maximum.as_tuple().exponent == -9


def test_unknown_model_only_for_its_error_shape():
    unknown = (FIXTURES / "upstream_unknown_model.json").read_bytes()
    refused = (FIXTURES / "upstream_422.json").read_bytes()
    assert is_unknown_model(unknown) is True
    for raw in (
        b'{"detail":{"message":"Bad state"}}',
        refused,
        b'{"detail":{"message":5}}',
        unknown.replace(b'"detail":', b'"detail":{},"detail":'),
        b"[]",
        b"\xff",
        b"[" * 200000,
    ):
        assert is_unknown_model(raw) is False


def test_unknown_model_requires_message_prefix():
    assert (
        is_unknown_model(b'{"detail":{"message":"Error: Unknown model jev"}}') is False
    )
