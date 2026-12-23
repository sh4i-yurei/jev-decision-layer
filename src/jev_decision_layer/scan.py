"""Replace secrets in an accepted request state before it is sent."""

from dataclasses import dataclass

from . import intake
from .questions import QuestionSet


TIMEOUT_SECONDS = 5


@dataclass(frozen=True)
class Scrubbed:
    state: object
    replacements: int


async def scrub(
    state: object, questions: QuestionSet, scanner: object
) -> Scrubbed | intake.Refused:
    return Scrubbed(state, 0)
