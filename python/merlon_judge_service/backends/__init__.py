# SPDX-License-Identifier: Apache-2.0
"""Judge backends. Each maps (state, questions) to raw probability distributions."""

from __future__ import annotations

from typing import Protocol

from merlon_judge_service.wire import Question


class Backend(Protocol):
    """A judge backend. ``answer`` is blocking; the service runs it in a worker thread."""

    name: str

    def answer(self, state: str, questions: list[Question]) -> dict[str, dict[str, float]]:
        """Returns ``{question id: {option: probability}}`` (need not be normalised)."""
        ...


def load_backend(name: str, **kwargs: str) -> Backend:
    """Builds a backend by name. Heavy backends import their libraries lazily."""
    if name == "stub":
        from merlon_judge_service.backends.stub import StubBackend

        return StubBackend()
    if name == "llm":
        from merlon_judge_service.backends.llm import LLMBackend

        return LLMBackend(**kwargs)
    raise ValueError(f"unknown backend {name!r} (stub, llm)")
