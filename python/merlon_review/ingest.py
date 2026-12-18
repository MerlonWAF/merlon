# SPDX-License-Identifier: Apache-2.0
"""Reads decision events (a JSONL log or the Redis stream) and queues the ones worth reviewing."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from merlon_review import sampling
from merlon_review.prelabel import prelabel
from merlon_review.store import Store

DEFAULT_STREAM = "merlon:events"
START = "0-0"
PURGE_EVERY_SECS = 86400


def _queue(store: Store, event: Any, judge_url: str | None) -> tuple[bool, bool]:
    """Queues one parsed event if it is worth reviewing. Returns (seen, queued)."""
    try:
        event["requestId"]
    except (KeyError, TypeError):
        return False, False
    why = sampling.reasons(event)
    if not why:
        return True, False
    context = event.pop("context", None)
    pre = prelabel(judge_url, context) if judge_url and context else None
    return True, bool(store.add_item(event, why, context=context, prelabel=pre))


def ingest(store: Store, events: Path, judge_url: str | None = None) -> dict[str, int]:
    """Queues sampled events. An event may carry ``context`` (the masked model state)."""
    seen = queued = 0
    with events.open() as f:
        for line in f:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            s, q = _queue(store, event, judge_url)
            seen += s
            queued += q
    return {"seen": seen, "queued": queued}


def ingest_stream(
    store: Store,
    redis: Any,
    stream: str = DEFAULT_STREAM,
    judge_url: str | None = None,
    batch: int = 500,
) -> dict[str, int]:
    """Queues sampled events from the proxy's Redis stream, resuming after the last one read.

    The position is kept in the store, so a restart picks up where it stopped and nothing is
    read twice. Each stream entry holds the event JSON in its ``event`` field.
    """
    cursor_key = f"stream-cursor:{stream}"
    cursor = store.get_meta(cursor_key, START) or START
    seen = queued = 0
    while True:
        low = "-" if cursor == START else f"({cursor}"
        entries = redis.xrange(stream, min=low, max="+", count=batch)
        if not entries:
            break
        for entry_id, fields in entries:
            cursor = entry_id.decode() if isinstance(entry_id, bytes) else entry_id
            raw = fields.get("event", fields.get(b"event"))
            try:
                event = json.loads(raw)
            except (TypeError, ValueError):
                continue
            s, q = _queue(store, event, judge_url)
            seen += s
            queued += q
        store.set_meta(cursor_key, cursor)
    return {"seen": seen, "queued": queued}


def purge_if_due(store: Store, now: float | None = None) -> dict[str, int] | None:
    """Applies the retention defaults (queue 30 days, labels 12 months) once a day.

    The time of the last purge is kept in the store, so a restart does not skip a day or run it
    twice. Returns what was deleted, or ``None`` when a purge is not due yet."""
    now = now if now is not None else time.time()
    last = float(store.get_meta("last-purge", "0") or 0)
    if now - last < PURGE_EVERY_SECS:
        return None
    out = store.purge(now)
    store.set_meta("last-purge", str(now))
    return out
