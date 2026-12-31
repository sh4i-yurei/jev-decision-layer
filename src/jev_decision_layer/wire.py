"""Pure request and reply handling for the pinned Jev model."""

import json
from dataclasses import dataclass
from decimal import Decimal

from . import pin
from .answers import ChoiceAnswer, NoulAnswer
from .questions import Choice, QuestionSet


class ReplyError(ValueError):
    """A reply failed a trust check."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class Checked:
    model: str
    answers: dict[str, NoulAnswer | ChoiceAnswer]
    input_tokens: int
    output_tokens: int


def body_for(state: object, questions: QuestionSet) -> str:
    body = json.dumps(
        {"state": state, "model": pin.MODEL, "questions": questions.wire()},
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    body.encode("utf-8")
    return body


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReplyError("duplicate_key")
        result[key] = value
    return result


def parse_json(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except ReplyError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ReplyError("json") from exc


def _valid_count(value: object) -> bool:
    return type(value) is int and 0 <= value <= 2147483647


def _usage(reply: dict) -> tuple[int, int] | None:
    usage = reply.get("usage")
    if not isinstance(usage, dict):
        return None
    input_tokens = usage.get("input_tokens")
    output_tokens = usage.get("output_tokens")
    if not _valid_count(input_tokens) or not _valid_count(output_tokens):
        return None
    return input_tokens, output_tokens


def _valid_number(value: object) -> bool:
    return type(value) in (int, float) and 0 <= value <= 1


def check_reply(raw: bytes, questions: QuestionSet) -> Checked:
    reply = parse_json(raw)
    if not isinstance(reply, dict):
        raise ReplyError("not_object")
    if reply.get("model") != pin.MODEL:
        raise ReplyError("model")
    answers = reply.get("answers")
    if not isinstance(answers, dict) or answers.keys() != questions.questions.keys():
        raise ReplyError("answer_names")

    for name, question in questions.questions.items():
        answer = answers[name]
        expected_type = "choice" if isinstance(question, Choice) else "noul"
        if (
            not isinstance(answer, dict)
            or type(answer.get("type")) is not str
            or answer["type"] != expected_type
        ):
            raise ReplyError("answer_type")

    for name, question in questions.questions.items():
        if isinstance(question, Choice):
            choice = answers[name].get("choice")
            options = {option for option, _ in question.options}
            if type(choice) is not str or choice not in options:
                raise ReplyError("choice")

    for name, question in questions.questions.items():
        if isinstance(question, Choice):
            probabilities = answers[name].get("probabilities")
            options = {option for option, _ in question.options}
            if not isinstance(probabilities, dict) or probabilities.keys() != options:
                raise ReplyError("probabilities")

    for name, question in questions.questions.items():
        answer = answers[name]
        if isinstance(question, Choice):
            if any(
                not _valid_number(value) for value in answer["probabilities"].values()
            ):
                raise ReplyError("number")
        elif not _valid_number(answer.get("noul")):
            raise ReplyError("number")

    usage = _usage(reply)
    if usage is None:
        raise ReplyError("usage")

    checked_answers = {}
    for name, question in questions.questions.items():
        answer = answers[name]
        if isinstance(question, Choice):
            checked_answers[name] = ChoiceAnswer(
                answer["choice"],
                {
                    option: float(value)
                    for option, value in answer["probabilities"].items()
                },
                float(answer["confidence"])
                if _valid_number(answer.get("confidence"))
                else None,
            )
        else:
            checked_answers[name] = NoulAnswer(p=float(answer["noul"]))
    return Checked(pin.MODEL, checked_answers, *usage)


def usage_of(raw: bytes) -> tuple[int, int] | None:
    try:
        reply = parse_json(raw)
    except ReplyError:
        return None
    return _usage(reply) if isinstance(reply, dict) else None


def cost_for(input_tokens: int) -> Decimal:
    return (Decimal(input_tokens) * pin.INPUT_USD_PER_TOKEN).quantize(
        Decimal("0.000000001")
    )


def is_unknown_model(raw: bytes) -> bool:
    try:
        reply = parse_json(raw)
    except ReplyError:
        return False
    if not isinstance(reply, dict):
        return False
    detail = reply.get("detail")
    if not isinstance(detail, dict):
        return False
    message = detail.get("message")
    return isinstance(message, str) and message.startswith("Unknown model")
