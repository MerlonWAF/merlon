# SPDX-License-Identifier: Apache-2.0
"""Chooses which decision events go to the review queue (docs/design.md 5.10).

Sampled: tier disagreements, low-confidence Tier 2 answers and a 1% random sample. Appeals
enter through the reference-ID lookup instead (``app.py``).
"""

from __future__ import annotations

import hashlib

RANDOM_PERCENT = 1


def reasons(event: dict) -> list[str]:
    out: list[str] = []
    t1 = event.get("t1") or {}
    t2 = event.get("t2") or {}
    risk = t1.get("risk", 0)
    p = t2.get("pMalicious") if t2.get("status") == "ok" else None
    if p is not None:
        if (risk > 70 and p < 0.2) or (risk < 20 and p >= 0.8):
            out.append("disagreement")
        if 0.4 <= p <= 0.6:
            out.append("low_confidence")
    # A stable pseudo-random pick, so re-ingesting the same log gives the same sample.
    digest = hashlib.sha256(event["requestId"].encode()).digest()
    if digest[0] * 256 + digest[1] < 65536 * RANDOM_PERCENT / 100:
        out.append("random")
    return out
