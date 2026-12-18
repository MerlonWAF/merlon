# SPDX-License-Identifier: Apache-2.0
"""A deterministic fake backend for tests; mirrors the Rust ``StubJudge``."""

from __future__ import annotations

import time

from merlon_judge_service.wire import Question

_MARKERS = [
    ("stub_malicious", "sqli"),
    ("union select", "sqli"),
    ("' or '", "sqli"),
    ("drop table", "sqli"),
    ("<script", "xss"),
    ("onerror=", "xss"),
    ("../", "path_traversal"),
    ("; cat /etc", "rce"),
    ("http://169.254.169.254", "ssrf"),
]


class StubBackend:
    name = "stub-1"

    def answer(self, state: str, questions: list[Question]) -> dict[str, dict[str, float]]:
        if "STUB_SLOW" in state:
            time.sleep(1.0)
        if "STUB_ERROR" in state:
            raise RuntimeError("stub error requested")
        lower = state.lower()
        hit = next((c for m, c in _MARKERS if m in lower), None)
        out: dict[str, dict[str, float]] = {}
        for q in questions:
            if q.type == "boolean":
                p = 0.95 if hit else 0.03
                out[q.id] = {"true": p, "false": 1.0 - p}
            else:
                opts = q.options
                if q.type == "choice":
                    pick = hit if hit in opts else ("none" if "none" in opts else opts[0])
                else:
                    pick = opts[max(len(opts) - 2, 0) if hit else 0]
                rest = (0.1 / (len(opts) - 1)) if len(opts) > 1 else 0.0
                out[q.id] = {o: (0.9 if o == pick else rest) for o in opts}
        return out
