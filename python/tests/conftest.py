# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures."""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Iterable, Iterator

import pytest

from merlon_train import audit

_RATES = ("ip_per_min", "user_per_min", "route_per_min", "failed_auth_15m")


def render(requests: Iterable[dict]) -> Iterator[str]:
    """A stand-in for the Rust ``merlon-state`` with the same lines, for tests without the
    binary: no decoding or masking, JSON bodies parsed, other bodies kept as text."""
    for r in requests:
        path, _, query = r["target"].partition("?")
        headers = {k.lower(): v for k, v in r["headers"]}
        shown = "; ".join(
            f"{k}={headers[k]}" for k in sorted(headers) if k in audit.HEADER_ALLOWLIST
        )
        try:
            body = json.loads(r["body"]) if r["body"] else None
        except ValueError:
            body = r["body"]
        rate = r.get("rate", {})
        crs = r.get("crs") or {"score": 0, "rules": []}
        signed_in = "cookie" in headers or "authorization" in headers
        yield "\n".join(
            [
                f"method: {r['method'].upper()}",
                f"route: {r.get('route') or '-'}",
                f"path: {path}",
                f"query: {json.dumps(dict(urllib.parse.parse_qsl(query)), sort_keys=True)}",
                f"body: {json.dumps(body, sort_keys=True)}",
                f"headers: {shown or '-'}",
                f"session: authenticated={'true' if signed_in else 'false'} role=- age_sec=-",
                "rate: " + " ".join(f"{k}={rate.get(k, 0)}" for k in _RATES),
                f"crs: score={crs['score']} rules=-",
                "flags: decode_passes=0 null_bytes=false control_chars=false oversize=false",
            ]
        )


@pytest.fixture
def fake_render(monkeypatch: pytest.MonkeyPatch):
    """Replaces ``merlon_train.data.render_states`` with :func:`render`."""
    monkeypatch.setattr("merlon_train.data.render_states", lambda reqs, chunk=5000: render(reqs))
    return render
