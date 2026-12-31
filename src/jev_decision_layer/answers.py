"""Answer values shared by reply checks and the decisions log."""

from dataclasses import dataclass


@dataclass(frozen=True)
class NoulAnswer:
    p: float


@dataclass(frozen=True)
class ChoiceAnswer:
    choice: str
    probabilities: dict[str, float]
    confidence: float | None = None
