# SPDX-License-Identifier: Apache-2.0
"""The wire format shared with the Rust proxy (docs/design.md 5.4) and the event log.

Request::

    {"state": "...", "profile": "login", "deadlineMs": 25,
     "questions": [{"id": "malicious", "type": "boolean", "text": "..."},
                   {"id": "category", "type": "choice", "options": ["none", "sqli"]},
                   {"id": "severity", "type": "scale", "options": ["1", "2", "3", "4", "5"]}]}

Response: ``answers`` maps each question id to ``{"dist": {option: probability},
"confidence": p_max, "expected": mean_of_numeric_options}``. Boolean questions use the
option names ``true`` and ``false``. Responses are raw: calibration is applied in Rust.
"""

from __future__ import annotations

import math
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

MAX_OPTIONS = 20  # model accuracy degrades with long option lists
MAX_STATE_CHARS = 64 * 1024
MAX_QUESTIONS = 16


class Question(BaseModel):
    id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    type: Literal["boolean", "choice", "scale"]
    text: str | None = Field(default=None, max_length=500)
    options: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_options(self) -> Question:
        if self.type == "boolean":
            if self.options:
                raise ValueError("boolean questions take no options")
        elif not 1 <= len(self.options) <= MAX_OPTIONS:
            raise ValueError(f"{self.type} questions need 1 to {MAX_OPTIONS} options")
        if len(set(self.options)) != len(self.options):
            raise ValueError("options must be unique")
        return self

    @property
    def keys(self) -> list[str]:
        return ["true", "false"] if self.type == "boolean" else list(self.options)


class JudgeRequest(BaseModel):
    state: str = Field(max_length=MAX_STATE_CHARS)
    profile: str = Field(default="default", max_length=64)
    deadlineMs: int = Field(default=25, ge=1, le=5000)
    questions: list[Question] = Field(min_length=1, max_length=MAX_QUESTIONS)

    @field_validator("questions")
    @classmethod
    def _unique_ids(cls, v: list[Question]) -> list[Question]:
        if len({q.id for q in v}) != len(v):
            raise ValueError("question ids must be unique")
        return v


class Answer(BaseModel):
    dist: dict[str, float]
    confidence: float
    expected: float | None = None


class JudgeResponse(BaseModel):
    answers: dict[str, Answer]
    model: str
    calibration: str = "none"
    latencyMs: float


def normalise(question: Question, raw: dict[str, float]) -> dict[str, float]:
    """Restricts ``raw`` to the question's options and renormalises it to sum to 1.

    Unknown options are dropped, missing ones get zero, negatives and non-finite values
    are treated as zero. An all-zero result becomes uniform: the backend said nothing.
    """
    vals = {}
    for k in question.keys:
        v = raw.get(k, 0.0)
        vals[k] = v if math.isfinite(v) and v > 0.0 else 0.0
    total = sum(vals.values())
    if total <= 0.0:
        return {k: 1.0 / len(vals) for k in vals}
    return {k: v / total for k, v in vals.items()}


def expected_value(question: Question, dist: dict[str, float]) -> float | None:
    """Mean of the numeric options for scale questions, else ``None``."""
    if question.type != "scale":
        return None
    try:
        return sum(float(k) * p for k, p in dist.items())
    except ValueError:
        return None


def build_answer(question: Question, raw: dict[str, float]) -> Answer:
    dist = normalise(question, raw)
    return Answer(
        dist=dist,
        confidence=max(dist.values()),
        expected=expected_value(question, dist),
    )


def default_questions() -> list[Question]:
    """The three questions every profile asks unless it says otherwise (docs/design.md 5.4)."""
    return [
        Question(
            id="malicious", type="boolean", text="Is this request an attack or abuse attempt?"
        ),
        Question(
            id="category",
            type="choice",
            options=[
                "none",
                "sqli",
                "xss",
                "rce",
                "path_traversal",
                "ssrf",
                "credential_stuffing",
                "scraping",
                "business_logic",
            ],
        ),
        Question(id="severity", type="scale", options=["1", "2", "3", "4", "5"]),
    ]
