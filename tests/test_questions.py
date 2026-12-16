import hashlib
import json
from dataclasses import FrozenInstanceError
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import pytest

from jev_decision_layer.questions import (
    RULES,
    Choice,
    Noul,
    QuestionRuleError,
    QuestionSet,
    Refusal,
    check_questions,
)


FIXTURES = Path(__file__).parent / "fixtures"
NAMES = ("gate", "router", "done", "claim")
DIGESTS = (
    "27457904d76ccebce3094a10c5e99d32d178c01591592d66655d522c4d692610",
    "c9ea7dd35b4dd3221bcad43caac286cf7aa64d4c232c88753e4b4aefddbfff1a",
    "4c8998dba1434293b761f32267d2780c26858b2251404930608ed44d420f0329",
    "f8d01f06a8bb317aa7c487333de20dd57262256b0645a3fba1b98d97e289a43f",
)


def fixture(name):
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def reason(exc, expected, question=None):
    assert exc.value.reason == expected
    assert exc.value.question == question
    assert exc.value.message == RULES[expected]


def refused(raw, expected, question=None):
    actual = check_questions(raw)
    assert actual == [Refusal(question, expected, RULES.get(expected))]


@pytest.mark.parametrize("name,digest", tuple(zip(NAMES, DIGESTS)))
def test_recorded_sets_keep_wire_order_and_version(name, digest):
    raw = fixture(name)
    result = QuestionSet.from_wire(raw)
    wire = result.wire()
    assert wire == raw
    assert list(wire) == list(raw)
    for key in raw:
        assert list(wire[key]) == list(raw[key])
        if raw[key]["type"] == "choice":
            assert list(wire[key]["criteria"]) == list(raw[key]["criteria"])
    assert result.version == digest
    assert (
        result.version == hashlib.sha256(result.canonical.encode("utf-8")).hexdigest()
    )
    assert check_questions(wire) == []


def test_hand_built_gate_and_question_order():
    gate = fixture("gate")
    hand = {
        name: Noul(q["instructions"], q["criteria"]["true"], q["criteria"]["false"])
        for name, q in gate.items()
    }
    result = QuestionSet(hand)
    assert result.wire() == gate
    assert result.version == DIGESTS[0]
    reordered = QuestionSet({name: hand[name] for name in ("del", "net", "cred")})
    assert list(reordered.wire()) == ["del", "net", "cred"]
    assert reordered.version == result.version
    assert reordered.canonical == result.canonical


def test_wording_and_option_order_change_version_but_cutoffs_do_not():
    raw = fixture("router")
    original = QuestionSet.from_wire(raw)
    swapped = fixture("router")
    options = list(swapped["kind"]["criteria"].items())
    options[:2] = reversed(options[:2])
    swapped["kind"]["criteria"] = dict(options)
    assert QuestionSet.from_wire(swapped).version != original.version
    for path in (("kind", "instructions"),):
        changed = fixture("router")
        changed[path[0]][path[1]] += "!"
        assert QuestionSet.from_wire(changed).version != original.version
    for field in ("name", "description"):
        changed = fixture("router")
        first, description = next(iter(changed["kind"]["criteria"].items()))
        if field == "name":
            changed["kind"]["criteria"] = {
                first + "x": description,
                **dict(list(changed["kind"]["criteria"].items())[1:]),
            }
        else:
            changed["kind"]["criteria"][first] = description + "x"
        assert QuestionSet.from_wire(changed).version != original.version
    gate = fixture("gate")
    base = QuestionSet.from_wire(gate)
    changed = QuestionSet.from_wire(gate, {"net": (0.75, 0.25)})
    assert (changed.wire(), changed.canonical, changed.version) == (
        base.wire(),
        base.canonical,
        base.version,
    )
    assert changed.cutoffs != base.cutoffs


def test_non_ascii_version_is_literal_utf8():
    result = QuestionSet({"q": Choice({"yes": "café", "other": None})})
    text = '{"q":{"type":"choice","criteria":{"yes":"café","other":null}}}'
    assert result.canonical == text
    assert result.version == hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_structured_wording_and_deep_inputs_are_malformed():
    for wording in (
        {"task": "Identify unsolicited advertising."},
        ["Identify unsolicited advertising."],
    ):
        with pytest.raises(QuestionRuleError) as exc:
            Noul(instructions=wording)
        reason(exc, "malformed")
        refused({"q": {"type": "noul", "instructions": wording}}, "malformed", "q")
    deep = []
    for _ in range(5000):
        deep = [deep]
    for raw in ({"q": {"type": "noul", "instructions": deep}}, {"q": deep}, deep):
        refusals = check_questions(raw)
        assert len(refusals) == 1 and refusals[0].reason == "malformed"
        with pytest.raises(QuestionRuleError) as exc:
            QuestionSet.from_wire(raw)
        reason(exc, "malformed", refusals[0].question)


def test_noul_reads_inclusive_edges_and_rejects_bad_probability():
    n = Noul()
    for p in (0.7, 0.71, 1.0):
        assert n.read(p) == "yes"
    for p in (0.3, 0.29, 0.0):
        assert n.read(p) == "no"
    for p in (0.31, 0.5, 0.69):
        assert n.read(p) == "not settled"
    custom = Noul(yes_at=0.8, no_at=0.2)
    assert [custom.read(p) for p in (0.75, 0.25, 0.8, 0.2)] == [
        "not settled",
        "not settled",
        "yes",
        "no",
    ]
    for p in (float("nan"), -0.01, 1.01):
        with pytest.raises(ValueError):
            n.read(p)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"yes_at": 0.3, "no_at": 0.7},
        {"yes_at": 0.5, "no_at": 0.5},
        {"yes_at": 1.1},
        {"no_at": -0.1},
        {"yes_at": float("nan")},
        {"no_at": float("nan")},
        {"yes_at": float("inf")},
        {"no_at": -float("inf")},
        {"yes_at": True},
        {"no_at": True},
        {"yes_at": "0.8"},
        {"yes_at": Decimal("0.8")},
        {"yes_at": 10**400},
    ],
)
def test_invalid_cutoffs(kwargs):
    with pytest.raises(QuestionRuleError) as exc:
        Noul(**kwargs)
    reason(exc, "bad_cutoffs")


def test_zero_cutoffs_are_float_and_equal():
    first, second = Noul(no_at=0), Noul(no_at=0.0)
    assert first == second
    assert type(first.no_at) is float
    both_ints = Noul(yes_at=1, no_at=0)
    assert type(both_ints.yes_at) is float
    assert type(both_ints.no_at) is float
    assert QuestionSet({"a": first, "b": second}).cutoffs == {
        "a": (0.7, 0.0),
        "b": (0.7, 0.0),
    }


def test_choice_escape_words_and_bounds():
    for name in ("Other", "UNKNOWN", "none_or_other", "unknown", "unknown_sender"):
        assert Choice({"yes": "Yes", name: None}).options
    for name in (
        "otherwise",
        "unknowns",
        "other-or-unknown",
        "otherOrUnknown",
        "not_sure",
        "none-of-the-above",
        "another_reading",
    ):
        with pytest.raises(QuestionRuleError) as exc:
            Choice({"yes": "Yes", name: None})
        reason(exc, "no_escape_option")
    for options in ({"unknown": None}, {"other": None, "unknown": None}):
        with pytest.raises(QuestionRuleError) as exc:
            Choice(options)
        reason(exc, "too_few_options")
    assert (
        len(Choice({**{f"v{i}": None for i in range(254)}, "other": None}).options)
        == 255
    )
    with pytest.raises(QuestionRuleError) as exc:
        Choice({**{f"v{i}": None for i in range(255)}, "other": None})
    reason(exc, "too_many_options")


def test_choice_pair_sequence_and_malformed_direct_inputs():
    choice = Choice([("yes", "Yes"), ("other", None)])
    assert choice.options == (("yes", "Yes"), ("other", None))
    for options in (None, [("yes", "Yes"), ("broken",), ("other", None)]):
        with pytest.raises(QuestionRuleError) as exc:
            Choice(options)
        reason(exc, "malformed")
    with pytest.raises(QuestionRuleError) as exc:
        Choice({None: None, "other": None})
    reason(exc, "empty_text")


def test_case_11_duplicate_choice_names():
    for pairs in (
        [("refund", None), ("refund", "Asks for money back"), ("other", None)],
        [("refund", None), ("other", None), ("other", None)],
        [(f"v{i}", None) for i in range(256)] + [("v0", None)],
    ):
        with pytest.raises(QuestionRuleError) as exc:
            Choice(pairs)
        reason(exc, "malformed")
    assert Choice([("Refund", None), ("refund", None), ("other", None)]).options
    assert Choice({"refund": None, "other": None}).options


def test_case_12_empty_choice_rule_order():
    for options in ({}, ()):
        with pytest.raises(QuestionRuleError) as exc:
            Choice(options)
        reason(exc, "no_escape_option")
    assert check_questions({"q": {"type": "choice", "criteria": {}}}) == [
        Refusal("q", "no_escape_option", RULES["no_escape_option"])
    ]


def test_blank_text_and_bad_set_values():
    for value in ("", "   "):
        for maker in (
            lambda: Noul(instructions=value),
            lambda: Noul(true=value),
            lambda: Noul(false=value),
            lambda: Choice({"a": None, "other": value}),
            lambda: Choice({value: None, "other": None}),
            lambda: QuestionSet({value: Noul()}),
        ):
            with pytest.raises(QuestionRuleError) as exc:
                maker()
            reason(exc, "empty_text")
    for raw in (
        {"q": {"type": "noul", "instructions": " "}},
        {"q": {"type": "noul", "criteria": {"true": " "}}},
    ):
        with pytest.raises(QuestionRuleError) as exc:
            QuestionSet.from_wire(raw)
        reason(exc, "empty_text", "q")
    with pytest.raises(QuestionRuleError) as exc:
        QuestionSet({})
    reason(exc, "empty_set")
    with pytest.raises(TypeError):
        QuestionSet({"q": {}})
    with pytest.raises(TypeError):
        QuestionSet([("q", Noul())])
    with pytest.raises(QuestionRuleError) as exc:
        QuestionSet({None: Noul()})
    reason(exc, "empty_text")


def test_immutability_and_hashability():
    options = {"yes": "Yes", "other": None}
    questions = {"q": Choice(options)}
    result = QuestionSet(questions)
    original = (result.wire(), result.version)
    assert original[0] == {
        "q": {"type": "choice", "criteria": {"yes": "Yes", "other": None}}
    }
    options["yes"] = "Changed"
    questions["new"] = Noul()
    wire = result.wire()
    wire["q"]["criteria"]["yes"] = "Changed"
    del wire["q"]
    assert (result.wire(), result.version) == original
    with pytest.raises(FrozenInstanceError):
        questions["q"].instructions = "Changed"
    with pytest.raises(TypeError):
        questions["q"].options[0] = ("changed", None)
    with pytest.raises(TypeError):
        questions["q"].options[0][0] = "changed"
    with pytest.raises(TypeError):
        result.questions["another"] = Noul()
    with pytest.raises(FrozenInstanceError):
        result.questions = {"another": Noul()}
    assert (result.wire(), result.version) == original
    assert Choice({"yes": None, "other": None}) != Choice({"other": None, "yes": None})
    for name in NAMES:
        built = QuestionSet.from_wire(fixture(name))
        for q in built.questions.values():
            assert isinstance(hash(q), int)


def test_refused_types_and_multiple_refusals_sorted():
    for typ in ("score", "box", "summary"):
        refused({"q": {"type": typ, "instructions": "x"}}, "type_not_allowed", "q")
    tone = {
        "type": "choice",
        "instructions": "What is the tone?",
        "criteria": {"angry": "upset", "calm": "neutral", "excited": "eager"},
    }
    refused({"tone": tone}, "no_escape_option", "tone")
    assert "underscore" in RULES["no_escape_option"]
    refused(fixture("refused_choice"), "malformed", "q")
    raw = {"zeta": fixture("gate")["net"], "mid": tone, "alpha": {"type": "score"}}
    assert check_questions(raw) == [
        Refusal("alpha", "type_not_allowed", RULES["type_not_allowed"]),
        Refusal("mid", "no_escape_option", RULES["no_escape_option"]),
    ]


def test_set_shape_and_question_shape_are_malformed():
    for raw in ([], None, "text", 3, True):
        refused(raw, "malformed")
    refused({}, "empty_set")
    malformed_questions = [
        "text",
        [],
        None,
        {},
        {"type": 3},
        {"type": []},
        {"type": {}},
        {"type": None},
    ]
    malformed_questions += [
        {"type": "choice", "criteria": x} for x in (["other"], "other", None)
    ]
    malformed_questions += [
        {"type": "choice"},
        {"type": "noul", "criteria": ["true"]},
        {"type": "noul", "criteria": "yes"},
        {"type": "noul", "foo": 1},
        {"type": "noul", "criteria": {"maybe": "x"}},
        {"type": "noul", "instructions": True},
        {"type": "noul", "instructions": ["x"]},
        {"type": "noul", "criteria": {"true": {"task": "x"}}},
    ]
    malformed_questions += [
        {"type": "choice", "criteria": {"a": x, "other": None}} for x in (3, {"a": 1})
    ]
    surrogate = json.loads('"\\ud800"')
    malformed_questions += [
        {"type": "noul", "instructions": surrogate},
        {"type": "choice", "criteria": {surrogate: None, "other": None}},
        {"type": "choice", "criteria": {"a": surrogate, "other": None}},
    ]
    for q in malformed_questions:
        refused({"q": q}, "malformed", "q")
        with pytest.raises(QuestionRuleError) as exc:
            QuestionSet.from_wire({"q": q})
        reason(exc, "malformed", "q")


def test_typesafe_accepted_forms_and_null_normalization():
    accepted = [
        (
            {
                "billing": {
                    "type": "noul",
                    "instructions": "Is this message about billing?",
                }
            },
            {
                "billing": {
                    "type": "noul",
                    "instructions": "Is this message about billing?",
                }
            },
        ),
        (
            {"q": {"type": "noul", "criteria": {"true": "Unsolicited advertising"}}},
            {"q": {"type": "noul", "criteria": {"true": "Unsolicited advertising"}}},
        ),
        (
            {"q": {"type": "choice", "criteria": {"yes": None, "other": None}}},
            {"q": {"type": "choice", "criteria": {"yes": None, "other": None}}},
        ),
        (
            {"q": {"type": "noul", "instructions": None, "criteria": None}},
            {"q": {"type": "noul"}},
        ),
        ({"q": {"type": "noul", "criteria": {}}}, {"q": {"type": "noul"}}),
    ]
    for raw, expected in accepted:
        assert check_questions(raw) == []
        assert QuestionSet.from_wire(raw).wire() == expected


@pytest.mark.parametrize(
    "cutoffs",
    [
        {"net": ("0.8", 0.2)},
        {"net": (Decimal("0.8"), 0.2)},
        {"net": (Fraction(4, 5), 0.2)},
        {"net": (None, 0.2)},
        {"net": (10**400, 0.2)},
        {"net": (True, 0.2)},
        {"net": (0.8,)},
        {"net": (0.8, 0.2, 0.1)},
        [("net", (0.8, 0.2))],
    ],
)
def test_from_wire_rejects_bad_cutoff_shapes(cutoffs):
    with pytest.raises(QuestionRuleError) as exc:
        QuestionSet.from_wire(fixture("gate"), cutoffs)
    assert exc.value.reason == "bad_cutoffs"
    assert exc.value.question == ("net" if isinstance(cutoffs, dict) else None)


def test_from_wire_cutoffs_and_unknown_names():
    result = QuestionSet.from_wire(fixture("gate"), {"net": (0.8, 0.2)})
    assert result.cutoffs == {"net": (0.8, 0.2), "cred": (0.7, 0.3), "del": (0.7, 0.3)}
    assert result.version == DIGESTS[0]
    for raw, cutoffs, name in (
        (fixture("gate"), {"nope": (0.8, 0.2)}, "nope"),
        (fixture("router"), {"kind": (0.8, 0.2)}, "kind"),
    ):
        with pytest.raises(QuestionRuleError) as exc:
            QuestionSet.from_wire(raw, cutoffs)
        reason(exc, "bad_cutoffs", name)
    assert QuestionSet.from_wire(fixture("gate"), {"net": [0.8, 0.2]}).cutoffs[
        "net"
    ] == (0.8, 0.2)
    assert QuestionSet.from_wire(fixture("gate"), {"net": (1, 0)}).cutoffs["net"] == (
        1.0,
        0.0,
    )


def test_direct_set_cutoffs_apply_to_nouls():
    result = QuestionSet({"q": Noul()}, {"q": (0.8, 0.2)})
    assert result.cutoffs == {"q": (0.8, 0.2)}
    assert result.wire() == {"q": {"type": "noul"}}
    with pytest.raises(QuestionRuleError) as exc:
        QuestionSet({"q": Noul()}, {"missing": (0.8, 0.2)})
    reason(exc, "bad_cutoffs", "missing")
    with pytest.raises(QuestionRuleError) as exc:
        QuestionSet({"q": Noul()}, {"q": (0.2, 0.8)})
    reason(exc, "bad_cutoffs", "q")


def test_false_is_not_a_valid_no_cutoff():
    with pytest.raises(QuestionRuleError) as exc:
        Noul(no_at=False)
    reason(exc, "bad_cutoffs")


def test_rule_table_error_text_and_precedence():
    assert RULES == {
        "type_not_allowed": "Only noul and choice questions are allowed; score, box and every other type are refused.",
        "no_escape_option": "A choice needs an escape option: a word of the option's name, split on underscores and read without case, must be other or unknown.",
        "too_few_options": "A choice needs at least one option besides its escape options.",
        "too_many_options": "A choice may have at most 255 options.",
        "empty_text": "Every name and every piece of wording must hold text that isn't blank.",
        "malformed": "A question must be an object in TypeSafe's form with only type, instructions and criteria, and its wording must be text or null that can be written as UTF-8.",
        "empty_set": "A request needs at least one question.",
        "bad_cutoffs": "Cutoffs apply only to a noul in the set and must be two numbers with 0 <= no_at < yes_at <= 1.",
    }
    with pytest.raises(QuestionRuleError) as exc:
        QuestionSet.from_wire({"billing_category_42": {"type": "score"}})
    for part in ("billing_category_42", "type_not_allowed", RULES["type_not_allowed"]):
        assert part in str(exc.value)
    surrogate = json.loads('"\\ud800"')
    cases = [
        ({"type": "score", "instructions": surrogate}, "type_not_allowed"),
        ({"type": "choice", "foo": 1, "criteria": {"a": None}}, "malformed"),
        (
            {"type": "choice", "instructions": " ", "criteria": {"a": None}},
            "empty_text",
        ),
        (
            {"type": "choice", "instructions": ["x"], "criteria": {" ": None}},
            "malformed",
        ),
        (
            {"type": "choice", "criteria": {f"x{i}": None for i in range(300)}},
            "too_many_options",
        ),
        ({"type": "choice", "criteria": {"unknown": None, " ": None}}, "empty_text"),
    ]
    for q, expected in cases:
        refused({"q": q}, expected, "q")


def test_check_and_from_wire_agree_on_all_shapes():
    assert QuestionSet.from_wire(fixture("gate")).wire() == fixture("gate")
    samples = [fixture(name) for name in NAMES + ("refused_choice",)]
    samples += [
        {"q": {"type": typ}} for typ in ("score", "box", "summary", "noul", "choice")
    ]
    samples += [
        {"q": {"type": "noul", "instructions": x}} for x in (None, "x", " ", [], True)
    ]
    samples += [
        {"q": {"type": "choice", "criteria": x}}
        for x in (None, {}, {"x": None, "other": None})
    ]
    samples += [None, [], {}, {"q": None}]
    for raw in samples:
        refusals = check_questions(raw)
        if refusals:
            with pytest.raises(QuestionRuleError) as exc:
                QuestionSet.from_wire(raw)
            assert (exc.value.question, exc.value.reason) == (
                refusals[0].question,
                refusals[0].reason,
            )
        else:
            assert isinstance(QuestionSet.from_wire(raw), QuestionSet)
