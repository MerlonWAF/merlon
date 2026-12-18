# SPDX-License-Identifier: Apache-2.0
"""Model-state serialiser: byte-identical to the Rust one in ``merlon-normalize``.

The Rust implementation (``crates/merlon-normalize/src/serialise.rs``) is the source of
truth. ``tests/corpora/serialiser/*.json|txt`` are golden files both languages must
match. Change the format in Rust first, re-bless the files, then update this module.

The input is the JSON dump of a ``RequestContext``. The client IP, request id and user
id hash are deliberately not part of the state.
"""

from __future__ import annotations

import json
from typing import Any


def _line_safe(s: str) -> str:
    """Escape newlines so a request can't forge extra lines in the state."""
    return s.replace("\n", "\\n").replace("\r", "\\r")


def _json(v: Any) -> str:
    # Matches serde_json's compact output: sorted keys, no spaces, UTF-8 left as is.
    return _line_safe(json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def _bool(b: bool) -> str:
    return "true" if b else "false"


def _opt(v: object) -> str:
    return "-" if v is None else str(v)


def _opt_text(v: str | None) -> str:
    return "-" if v is None else _line_safe(v)


def serialise(ctx: dict[str, Any]) -> str:
    """Render a ``RequestContext`` dict as the text the model reads."""
    headers = "; ".join(f"{k}={_line_safe(v)}" for k, v in sorted(ctx["headers"].items()))
    rules = ",".join(str(r) for r in ctx["crs"]["matched_rule_ids"])
    s, rate, rep, fl = ctx["session"], ctx["rate"], ctx["reputation"], ctx["flags"]
    lines = [
        f"method: {_line_safe(ctx['method'])}",
        f"route: {_opt_text(ctx['route_template'])}",
        f"path: {_line_safe(ctx['path_norm'])}",
        f"query: {_json(ctx['query_norm'])}",
        f"body: {_json(ctx['body_norm'])}",
        f"headers: {headers or '-'}",
        f"session: authenticated={_bool(s['authenticated'])} role={_opt_text(s['role'])}"
        f" age_sec={_opt(s['age_sec'])}",
        f"net: asn_type={ctx['asn_type']} country={_opt_text(ctx['country'])}"
        f" asn={_opt(ctx['asn'])}",
        f"rate: ip_per_min={rate['ip_per_min']} user_per_min={rate['user_per_min']}"
        f" route_per_min={rate['route_per_min']} failed_auth_15m={rate['failed_auth_15m']}",
        f"crs: score={ctx['crs']['anomaly_score']} rules={rules or '-'}",
        f"rep: ip_list_hit={_bool(rep['ip_list_hit'])} tor_exit={_bool(rep['tor_exit'])}"
        f" prior_blocks_24h={rep['prior_blocks_24h']}",
        f"flags: decode_passes={fl['decode_passes']} null_bytes={_bool(fl['null_bytes'])}"
        f" control_chars={_bool(fl['control_chars'])} oversize={_bool(fl['oversize'])}",
    ]
    return "\n".join(lines)
