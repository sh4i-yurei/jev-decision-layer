"""Contract tests for turning a caller's headers and body into a body to send or refusals."""

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from jev_decision_layer.questions import RULES, QuestionSet, Refusal


FIXTURES = Path(__file__).parent / "fixtures"
ROUTER = json.loads((FIXTURES / "router.json").read_text())
REFUSED_CHOICE = json.loads((FIXTURES / "refused_choice.json").read_text())
MODEL_MESSAGE = "The model must be jev-1.14.0, the one model this server sends."


def request(**changes):
    """Case 1's body, keys deliberately not in body_for's order, with changes applied."""
    body = {"questions": ROUTER, "model": "jev-1.14.0", "state": {"diff": "x"}}
    for key, value in changes.items():
        if value is None:
            del body[key]
        else:
            body[key] = value
    return json.dumps(body).encode("utf-8")


def bad_cutoffs():
    return Refusal(None, "bad_cutoffs", RULES["bad_cutoffs"])


def request_refusal(reason):
    from jev_decision_layer.intake import REQUEST_RULES

    return Refusal(None, reason, REQUEST_RULES[reason])


def test_case_21_public_request_refusal():
    from jev_decision_layer import intake

    assert intake.request_refusal(413, "too_large") == intake.Refused(
        413, (request_refusal("too_large"),)
    )
    assert not hasattr(intake, "_request_refusal")


def test_case_22_lone_surrogate_never_enters_refusal_text():
    from jev_decision_layer import intake

    bad_name = dict(ROUTER)
    bad_name["\ud800q"] = bad_name.pop("sec")
    rows = (
        intake.check_body(request(questions=bad_name), None),
        intake.check_headers(
            [(b"x-jev-cutoffs", json.dumps({"\ud800q": [0.8, 0.2]}).encode())]
        ),
        intake.check_body(request(state="\ud800"), None),
        intake.check_body(request(model="jev-latest", state="\ud800"), None),
        intake.check_body(request(extra=1, state="\ud800"), None),
    )
    assert rows[0] == intake.Refused(422, (request_refusal("json"),))
    assert rows[1] == intake.Refused(422, (bad_cutoffs(),))
    assert rows[2] == intake.Refused(422, (request_refusal("json"),))
    assert rows[3] == intake.Refused(422, (request_refusal("json"),))
    assert rows[4] == intake.Refused(422, (request_refusal("json"),))
    for refused in rows:
        refused.record_text().encode("utf-8")
        refused.response_body().encode("utf-8")


def test_case_1_accepted():
    from jev_decision_layer import intake

    raw = request()
    expected_set = QuestionSet.from_wire(ROUTER)

    result = intake.check_body(raw, None)

    assert isinstance(result, intake.Accepted)
    assert result.state == {"diff": "x"}
    assert result.questions == expected_set
    assert not hasattr(result, "body")
    assert result.questions.version == expected_set.version
    assert result.cutoffs_named is False


def test_fresh_header_requires_one_literal_one():
    from jev_decision_layer import intake

    assert (
        getattr(intake.check_headers([(b"x-jev-fresh", b"1")]), "fresh", None) is True
    )
    assert getattr(intake.check_headers([]), "fresh", None) is False
    for values in ((b"yes",), (b"",), (b"1", b"1")):
        got = intake.check_headers([(b"x-jev-fresh", value) for value in values])
        assert isinstance(got, intake.Refused)
        assert (got.status, got.refusals[0].reason) == (422, "fresh")


def test_case_2_cutoffs():
    from jev_decision_layer import intake

    cutoffs = intake.check_headers([(b"x-jev-cutoffs", b'{"sec":[0.8,0.2]}')])
    assert cutoffs == intake.Headers({"sec": [0.8, 0.2]}, None)
    result = intake.check_body(request(), cutoffs.cutoffs)
    assert result.cutoffs_named is True
    assert result.questions.cutoffs["sec"] == (0.8, 0.2)

    empty = intake.check_headers([(b"x-jev-cutoffs", b"{}")])
    assert empty == intake.Headers({}, None)
    result = intake.check_body(request(), empty.cutoffs)
    assert result.cutoffs_named is True
    assert result.questions.cutoffs["sec"] == (0.7, 0.3)

    assert intake.check_headers([]) == intake.Headers(None, None)

    for name in ("kind", "nope"):
        header = json.dumps({name: [0.8, 0.2]}).encode()
        named = intake.check_headers([(b"x-jev-cutoffs", header)])
        assert named.cutoffs == {name: [0.8, 0.2]}
        assert intake.check_body(request(), named.cutoffs) == intake.Refused(
            422, (Refusal(name, "bad_cutoffs", RULES["bad_cutoffs"]),)
        )

    for headers in (
        [(b"x-jev-cutoffs", b'{"sec":[0.8]}')],
        [(b"x-jev-cutoffs", b'{"sec":[0.8,0.2,0.1]}')],
        [(b"x-jev-cutoffs", b'{"sec":"ab"}')],
        [(b"x-jev-cutoffs", b'{"sec":0.8}')],
        [(b"x-jev-cutoffs", b"[1]")],
        [(b"x-jev-cutoffs", b"{")],
        [(b"x-jev-cutoffs", b'{"sec":[0.8,0.2],"sec":[0.8,0.2]}')],
        [(b"x-jev-cutoffs", b'{"sec":[0.8,0.2]}'), (b"x-jev-cutoffs", b"{}")],
    ):
        assert intake.check_headers(headers) == intake.Refused(422, (bad_cutoffs(),))


def test_case_3_encoding():
    from jev_decision_layer import intake

    refused = intake.Refused(415, (request_refusal("encoding"),))
    for headers in (
        [(b"content-encoding", b"gzip")],
        [(b"content-encoding", b"zstd")],
        [(b"content-encoding", b"identity"), (b"content-encoding", b"identity")],
    ):
        assert intake.check_headers(headers) == refused

    assert intake.check_headers(
        [(b"content-encoding", b"Identity")]
    ) == intake.Headers(None, None)

    both = [(b"x-jev-cutoffs", b"{"), (b"content-encoding", b"gzip")]
    assert intake.check_headers(both) == refused


def test_case_4_the_body_rows():
    from jev_decision_layer import intake

    rows = (
        (b"{", "json"),
        (b'{"state":1,"state":2}', "duplicate_key"),
        (b"[]", "shape"),
        (request(stream=True), "shape"),
        (request(state=None), "shape"),
        (request(model="jev-latest"), "model"),
        (request(state=float("nan")), "json"),
        (request(state="\ud800"), "json"),
    )
    for body, reason in rows:
        assert intake.check_body(body, None) == intake.Refused(
            422, (request_refusal(reason),)
        ), body

    assert b"NaN" in request(state=float("nan"))
    assert b'"state": "\\ud800"' in request(state="\ud800")

    assert intake.check_body(request(questions=REFUSED_CHOICE), None) == intake.Refused(
        422, (Refusal("q", "malformed", RULES["malformed"]),)
    )


def test_scan_case_8_an_infinite_number_is_still_refused():
    from jev_decision_layer import intake

    body = request().replace(b'{"diff": "x"}', b"1e999")
    assert b"1e999" in body
    assert intake.check_body(body, None) == intake.Refused(
        422, (request_refusal("json"),)
    )


def test_case_5_deep_nesting():
    from jev_decision_layer import intake

    assert intake.check_body(b"[" * 200000, None) == intake.Refused(
        422, (request_refusal("json"),)
    )


def test_case_6_the_texts():
    from jev_decision_layer import intake

    model = intake.check_body(request(model="jev-latest"), None)
    assert model.record_text() == '[{"reason":"model"}]'
    assert model.response_body() == (
        '{"error":"refused","refusals":[{"question":null,"reason":"model",'
        '"message":"The model must be jev-1.14.0, the one model this server sends."}]}'
    )

    choice = intake.check_body(request(questions=REFUSED_CHOICE), None)
    assert choice.record_text() == '[{"reason":"malformed"}]'

    header = intake.check_headers([(b"x-jev-cutoffs", b"[1]")])
    assert header.refusals[0].message == RULES["bad_cutoffs"]


def test_case_7_the_rename():
    from jev_decision_layer import wire

    with pytest.raises(wire.ReplyError) as duplicate:
        wire.parse_json(b'{"a":1,"a":2}')
    assert duplicate.value.reason == "duplicate_key"
    with pytest.raises(wire.ReplyError) as undecodable:
        wire.parse_json(b"\xff")
    assert undecodable.value.reason == "json"
    # The old private name is gone. Only this one name is checked, because mutmut's copy of the
    # module adds names of its own beside parse_json.
    assert not hasattr(wire, "_parse")


def test_request_rules_are_exactly_the_table():
    from jev_decision_layer import intake

    assert intake.REQUEST_RULES == {
        "personal_path": "The request must not name a 50_Personal path.",
        "secret_span": "A secret in the state runs across two strings, so it "
        "can't be replaced in place.",
        "secret_key": "Replacing a secret would make two keys of one object equal.",
        "secret_question": "A question's text holds a secret.",
        "scan": "The secret scan could not finish, so the state was not sent.",
        "encoding": "The request body must not be compressed: Content-Encoding may be identity, sent once, or absent.",
        "json": "The request body must be UTF-8 JSON that can be written back as JSON: no NaN or infinity, no lone surrogate, and no nesting deeper than the parser allows.",
        "duplicate_key": "A JSON object in the request must not repeat a key.",
        "shape": "The request body must be a JSON object with exactly the keys state, model and questions.",
        "model": MODEL_MESSAGE,
        "too_large": "The request body may be at most 1,048,576 bytes.",
        "deadline": "X-Jev-Deadline-Seconds must be sent at most once, as a whole "
        "number from 1 to 3600.",
        "fresh": "X-Jev-Fresh must be sent at most once, with the value 1.",
    }


def test_texts_keep_every_refusal_in_order_and_non_ascii_literal():
    from jev_decision_layer import intake

    questions = {"zeta": {"type": "score"}, "café": {"type": "box"}}
    refused = intake.check_body(request(questions=questions), None)

    assert refused.record_text() == (
        '[{"reason":"type_not_allowed"},{"reason":"type_not_allowed"}]'
    )
    message = json.dumps(RULES["type_not_allowed"])
    assert refused.response_body() == (
        '{"error":"refused","refusals":['
        f'{{"question":"café","reason":"type_not_allowed","message":{message}}},'
        f'{{"question":"zeta","reason":"type_not_allowed","message":{message}}}]}}'
    )


def test_unrelated_headers_are_ignored():
    from jev_decision_layer import intake

    headers = [(b"host", b"jev"), (b"content-type", b"application/json")]
    assert intake.check_headers(headers) == intake.Headers(None, None)


def test_results_are_frozen():
    from jev_decision_layer import intake

    accepted = intake.check_body(request(), None)
    refused = intake.check_body(b"{", None)
    with pytest.raises(FrozenInstanceError):
        accepted.state = {}
    with pytest.raises(FrozenInstanceError):
        refused.status = 200


def test_deadline_header():
    from jev_decision_layer import intake

    name = b"x-jev-deadline-seconds"
    for value in (b"1", b"25", b"999", b"3600"):
        assert intake.check_headers([(name, value)]) == intake.Headers(None, int(value))
    both = [(name, b"25"), (b"x-jev-cutoffs", b"{}")]
    assert intake.check_headers(both) == intake.Headers({}, 25)
    refused = intake.Refused(422, (request_refusal("deadline"),))
    for value in (b"0", b"3601", b"10000", b"025", b"+5", b"-5", b"2.5", b"2 5", b""):
        assert intake.check_headers([(name, value)]) == refused, value
    assert intake.check_headers([(name, b"9" * 5000)]) == refused
    assert intake.check_headers([(name, b"25"), (name, b"25")]) == refused
