"""Turn a caller's headers and body into an accepted state and question set or the refusals to return.

Nothing here touches the network or the database, so every refusal rule can be tested on its own.
The body sent upstream is always the one `wire.body_for` builds, never the bytes the caller sent.
It is built after the secret scan, so no unscanned text is ready to send.
"""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TypeGuard

from . import pin, wire
from .questions import RULES, QuestionRuleError, QuestionSet, Refusal, check_questions

REQUEST_RULES = {
    "personal_path": "The request must not name a 50_Personal path.",
    "secret_span": "A secret in the state runs across two strings, so it can't be replaced in place.",
    "secret_key": "Replacing a secret would make two keys of one object equal.",
    "secret_question": "A question's text holds a secret.",
    "scan": "The secret scan could not finish, so the state was not sent.",
    "encoding": "The request body must not be compressed: Content-Encoding may be identity, sent once, or absent.",
    "json": "The request body must be UTF-8 JSON that can be written back as JSON: no NaN or infinity, no lone surrogate, and no nesting deeper than the parser allows.",
    "duplicate_key": "A JSON object in the request must not repeat a key.",
    "shape": "The request body must be a JSON object with exactly the keys state, model and questions.",
    "model": f"The model must be {pin.MODEL}, the one model this server sends.",
    "too_large": "The request body may be at most 1,048,576 bytes.",
}

_BODY_KEYS = {"state", "model", "questions"}


def _dump(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


@dataclass(frozen=True)
class Accepted:
    state: object
    questions: QuestionSet
    cutoffs_named: bool


@dataclass(frozen=True)
class Refused:
    status: int
    refusals: tuple[Refusal, ...]

    def record_text(self) -> str:
        return _dump([{"reason": r.reason} for r in self.refusals])

    def response_body(self) -> str:
        return _dump(
            {
                "error": "refused",
                "refusals": [
                    {"question": r.question, "reason": r.reason, "message": r.message}
                    for r in self.refusals
                ],
            }
        )


def request_refusal(status: int, reason: str) -> Refused:
    return Refused(status, (Refusal(None, reason, REQUEST_RULES[reason]),))


def _can_encode(value: object) -> bool:
    try:
        _dump(value).encode("utf-8")
    except (UnicodeEncodeError, ValueError):
        return False
    return True


def _bad_cutoffs() -> Refused:
    return Refused(422, (Refusal(None, "bad_cutoffs", RULES["bad_cutoffs"]),))


def _is_cutoffs(value: object) -> TypeGuard[dict]:
    return isinstance(value, dict) and all(
        isinstance(pair, list) and len(pair) == 2 for pair in value.values()
    )


def check_headers(headers: Iterable[tuple[bytes, bytes]]) -> dict | None | Refused:
    """Return the cutoffs the caller sent, None when it sent none, or a refusal."""
    encodings = []
    cutoffs = []
    for name, value in headers:
        if name == b"content-encoding":
            encodings.append(value)
        elif name == b"x-jev-cutoffs":
            cutoffs.append(value)

    if len(encodings) > 1 or (encodings and encodings[0].lower() != b"identity"):
        return request_refusal(415, "encoding")
    if not cutoffs:
        return None
    if len(cutoffs) > 1:
        return _bad_cutoffs()
    try:
        parsed = wire.parse_json(cutoffs[0])
    except wire.ReplyError:
        return _bad_cutoffs()
    if not _can_encode(parsed):
        return _bad_cutoffs()
    if not _is_cutoffs(parsed):
        return _bad_cutoffs()
    return parsed


def check_body(body: bytes, cutoffs: dict | None) -> Accepted | Refused:
    """Return the state with its question set, or the refusals for this request."""
    try:
        request = wire.parse_json(body)
    except wire.ReplyError as exc:
        return request_refusal(422, exc.reason)
    if not _can_encode(request):
        return request_refusal(422, "json")
    if not isinstance(request, dict) or request.keys() != _BODY_KEYS:
        return request_refusal(422, "shape")
    if request["model"] != pin.MODEL:
        return request_refusal(422, "model")

    refusals = check_questions(request["questions"])
    if refusals:
        return Refused(422, tuple(refusals))
    try:
        questions = QuestionSet.from_wire(request["questions"], cutoffs)
    except QuestionRuleError as exc:
        return Refused(422, (Refusal(exc.question, exc.reason, exc.message),))

    try:
        wire.body_for(request["state"], questions)
    except ValueError:
        return request_refusal(422, "json")
    return Accepted(request["state"], questions, cutoffs is not None)
