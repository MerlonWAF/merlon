# SPDX-License-Identifier: Apache-2.0
"""Optional LLM pre-label from the Merlon judge service (docs/design.md 5.10).

The masked state goes only to the operator's own judge service (``/v1/judge``), never to a
third party. The pre-label is a suggestion; a reviewer always decides.
"""

from __future__ import annotations

import httpx

QUESTIONS = [
    {"id": "malicious", "type": "boolean", "text": "Is this request an attack or abuse attempt?"},
    {
        "id": "category",
        "type": "choice",
        "options": [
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
    },
    {"id": "severity", "type": "scale", "options": ["1", "2", "3", "4", "5"]},
]


def prelabel(url: str, state: str, timeout: float = 10.0) -> dict | None:
    """``{"malicious": p, "category": c, "severity": s}``, or ``None`` if unavailable."""
    body = {"state": state, "profile": "review", "deadlineMs": int(timeout * 1000)}
    body["questions"] = QUESTIONS
    try:
        r = httpx.post(f"{url.rstrip('/')}/v1/judge", json=body, timeout=timeout)
        r.raise_for_status()
        ans = r.json()["answers"]
        dist = ans["category"]["dist"]
        return {
            "malicious": ans["malicious"]["dist"].get("true", 0.0),
            "category": max(dist, key=dist.get),
            "severity": round(ans["severity"].get("expected") or 1),
        }
    except (httpx.HTTPError, KeyError, ValueError):
        return None
