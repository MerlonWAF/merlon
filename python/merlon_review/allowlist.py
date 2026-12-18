# SPDX-License-Identifier: Apache-2.0
"""False-positive allowlist shared with the proxy through Redis (ADR 0013).

Redis contract:

- ``merlon:ref:<requestId>``: JSON ``{"ip": "...", "route": "..."}`` written by the proxy when
  it rejects a request (block, rate limit or challenge), with a TTL. This is how a reference
  ID shown to a blocked client maps back to who and where.
- ``merlon:allowlist``: a sorted set whose members are ``<ip>|<route>`` and whose scores are
  the Unix time the entry expires. The proxy treats a member as active while its score is in
  the future; this module trims expired members.
"""

from __future__ import annotations

import json
import time

REF_PREFIX = "merlon:ref:"
ALLOWLIST_KEY = "merlon:allowlist"
MAX_TTL_SECS = 7 * 86400
DEFAULT_TTL_SECS = 3600


def lookup(redis, request_id: str) -> dict | None:
    raw = redis.get(REF_PREFIX + request_id)
    if raw is None:
        return None
    try:
        doc = json.loads(raw)
        return {"ip": str(doc["ip"]), "route": str(doc["route"])}
    except (ValueError, KeyError, TypeError):
        return None


def member(ip: str, route: str) -> str:
    return f"{ip}|{route}"


def add(redis, request_id: str, ttl_secs: int, now: float | None = None) -> dict | None:
    """Allowlists the client and route behind a reference ID, for ``ttl_secs`` (capped)."""
    ref = lookup(redis, request_id)
    if ref is None:
        return None
    ttl = max(60, min(int(ttl_secs), MAX_TTL_SECS))
    expires = (now if now is not None else time.time()) + ttl
    redis.zadd(ALLOWLIST_KEY, {member(ref["ip"], ref["route"]): expires})
    return {**ref, "expires": expires}


def remove(redis, ip: str, route: str) -> None:
    redis.zrem(ALLOWLIST_KEY, member(ip, route))


def active(redis, now: float | None = None) -> list[dict]:
    """Current entries, soonest expiry first. Also deletes expired ones."""
    now = now if now is not None else time.time()
    redis.zremrangebyscore(ALLOWLIST_KEY, "-inf", now)
    out = []
    for m, score in redis.zrange(ALLOWLIST_KEY, 0, -1, withscores=True):
        ip, _, route = (m.decode() if isinstance(m, bytes) else m).partition("|")
        out.append({"ip": ip, "route": route, "expires": score})
    return out
