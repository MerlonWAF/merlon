# SPDX-License-Identifier: Apache-2.0
"""SQLite label store for the review UI (docs/design.md 5.10, retention in section 7).

Tables: ``items`` (the review queue, kept 30 days), ``labels`` (reviewer verdicts with the
masked state they refer to, kept 12 months, so they can become training data) and ``audit``
(every access). Nothing here stores raw request content: ``context`` is the masked state
the normaliser produced.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

QUEUE_RETENTION_DAYS = 30
STATS_TTL = 30.0  # seconds the overview numbers are reused
LABEL_RETENTION_DAYS = 365

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    request_id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    route TEXT NOT NULL,
    profile TEXT,
    event TEXT NOT NULL,
    context TEXT,
    reasons TEXT NOT NULL,
    prelabel TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS items_status ON items(status, created_at);
CREATE TABLE IF NOT EXISTS labels (
    request_id TEXT PRIMARY KEY,
    context TEXT,
    malicious INTEGER NOT NULL,
    category TEXT NOT NULL,
    severity INTEGER NOT NULL,
    reviewer TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    labelled_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
"""


class Store:
    def __init__(self, path: Path | str) -> None:
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._stats_cache: dict[int, tuple[float, dict]] = {}
        with self._tx() as db:
            db.executescript(SCHEMA)

    def _changed(self) -> None:
        """The queue or the labels changed: the overview numbers are stale."""
        self._stats_cache.clear()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock, self._db:
            yield self._db

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        """A small persisted value (for example the ingest cursor)."""
        with self._tx() as db:
            row = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def add_item(
        self,
        event: dict,
        reasons: list[str],
        context: str | None = None,
        prelabel: dict | None = None,
        now: float | None = None,
    ) -> bool:
        """Queues a decision for review; ``False`` if it was already queued."""
        with self._tx() as db:
            cur = db.execute(
                "INSERT OR IGNORE INTO items(request_id, ts, route, profile, event, context,"
                " reasons, prelabel, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    event["requestId"],
                    event.get("ts", ""),
                    event.get("route", ""),
                    event.get("profile"),
                    json.dumps(event, separators=(",", ":")),
                    context,
                    json.dumps(reasons),
                    json.dumps(prelabel) if prelabel else None,
                    now if now is not None else time.time(),
                ),
            )
            inserted = cur.rowcount == 1
        if inserted:
            self._changed()
        return inserted

    def add_reason(self, request_id: str, reason: str) -> None:
        with self._tx() as db:
            row = db.execute(
                "SELECT reasons FROM items WHERE request_id=?", (request_id,)
            ).fetchone()
            if row:
                reasons = json.loads(row["reasons"])
                if reason not in reasons:
                    reasons.append(reason)
                    db.execute(
                        "UPDATE items SET reasons=?, status='pending' WHERE request_id=?",
                        (json.dumps(reasons), request_id),
                    )
                    self._changed()

    def get(self, request_id: str) -> dict | None:
        with self._tx() as db:
            row = db.execute(
                "SELECT i.*, l.malicious AS l_mal, l.category AS l_cat, l.severity AS l_sev,"
                " l.reviewer AS l_by, l.note AS l_note FROM items i"
                " LEFT JOIN labels l USING(request_id) WHERE i.request_id=?",
                (request_id,),
            ).fetchone()
        return _item(row) if row else None

    def list(self, status: str = "pending", reason: str | None = None, limit: int = 100):
        return self.page(status, reason, 1, limit)[0]

    @staticmethod
    def _where(status: str, reason: str | None, t: str = "items") -> tuple[str, list]:
        where, args = f"{t}.status=?", [status]
        if reason:  # exact: match inside the JSON list in SQL, not after a capped fetch
            where += f" AND EXISTS (SELECT 1 FROM json_each({t}.reasons) WHERE value=?)"  # noqa: S608 (t is a fixed alias)
            args.append(reason)
        return where, args

    def page(
        self, status: str = "pending", reason: str | None = None, page: int = 1, per: int = 50
    ) -> tuple[list[dict], int]:
        """One page of the queue (newest first) and the total number of matching items."""
        where, args = self._where(status, reason)
        with self._tx() as db:
            total = db.execute(f"SELECT COUNT(*) FROM items WHERE {where}", args).fetchone()[0]  # noqa: S608
            rows = db.execute(
                f"SELECT * FROM items WHERE {where} ORDER BY created_at DESC, request_id"  # noqa: S608
                " LIMIT ? OFFSET ?",
                [*args, per, (max(page, 1) - 1) * per],
            ).fetchall()
        return [_item(r) for r in rows], total

    def iter_items(
        self, status: str, reason: str | None = None, chunk: int = 500
    ) -> Iterator[dict]:
        """Every matching item, newest first, fetched in chunks (for downloads)."""
        where, args = self._where(status, reason, "i")
        offset = 0
        while True:
            with self._tx() as db:
                rows = db.execute(
                    "SELECT i.*, l.malicious AS l_mal, l.category AS l_cat, l.severity AS l_sev,"  # noqa: S608
                    " l.reviewer AS l_by FROM items i LEFT JOIN labels l USING(request_id)"
                    f" WHERE {where}"
                    " ORDER BY i.created_at DESC, i.request_id LIMIT ? OFFSET ?",
                    [*args, chunk, offset],
                ).fetchall()
            if not rows:
                return
            yield from (_item(r) for r in rows)
            offset += chunk

    def counts(self) -> dict[str, int]:
        with self._tx() as db:
            rows = db.execute("SELECT status, COUNT(*) AS n FROM items GROUP BY status").fetchall()
        return {r["status"]: r["n"] for r in rows}

    def label(
        self,
        request_id: str,
        *,
        malicious: bool,
        category: str,
        severity: int,
        reviewer: str,
        note: str = "",
    ) -> bool:
        """Records a verdict and marks the item done. ``False`` if the item is unknown."""
        with self._tx() as db:
            row = db.execute(
                "SELECT context FROM items WHERE request_id=?", (request_id,)
            ).fetchone()
            if row is None:
                return False
            db.execute(
                "INSERT OR REPLACE INTO labels VALUES (?,?,?,?,?,?,?,?)",
                (
                    request_id,
                    row["context"],
                    int(malicious),
                    category if malicious else "none",
                    severity if malicious else 1,
                    reviewer,
                    note[:500],
                    time.time(),
                ),
            )
            db.execute("UPDATE items SET status='labelled' WHERE request_id=?", (request_id,))
        self._changed()
        return True

    def skip(self, request_id: str) -> None:
        with self._tx() as db:
            db.execute("UPDATE items SET status='skipped' WHERE request_id=?", (request_id,))
        self._changed()

    def audit(self, actor: str, action: str, target: str = "", detail: str = "") -> None:
        with self._tx() as db:
            db.execute(
                "INSERT INTO audit(at, actor, action, target, detail) VALUES (?,?,?,?,?)",
                (time.time(), actor, action, target, detail[:300]),
            )

    def audit_log(self, limit: int = 200) -> list[dict]:
        return self.audit_page(1, limit)[0]

    def audit_page(self, page: int = 1, per: int = 50) -> tuple[list[dict], int]:
        with self._tx() as db:
            total = db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
            rows = db.execute(
                "SELECT * FROM audit ORDER BY id DESC LIMIT ? OFFSET ?",
                (per, (max(page, 1) - 1) * per),
            ).fetchall()
        return [dict(r) for r in rows], total

    def iter_audit(self, chunk: int = 1000) -> Iterator[dict]:
        last = None
        while True:
            with self._tx() as db:
                rows = db.execute(
                    "SELECT * FROM audit WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
                    (last, last, chunk),
                ).fetchall()
            if not rows:
                return
            yield from (dict(r) for r in rows)
            last = rows[-1]["id"]

    def stats(self, now: float | None = None, days: int = 14) -> dict:
        """Numbers for the overview page. Computed from the queue and labels, nothing external.

        Reading the whole queue is the expensive part, so a call without an explicit ``now``
        reuses the last result for ``STATS_TTL`` seconds. A change made through this store
        clears it at once; the ingest container writes from another process, so its events
        show up after at most one TTL."""
        if now is None:
            hit = self._stats_cache.get(days)
            if hit and time.monotonic() < hit[0]:
                return hit[1]
            result = self._compute_stats(time.time(), days)
            self._stats_cache[days] = (time.monotonic() + STATS_TTL, result)
            return result
        return self._compute_stats(now, days)

    def _compute_stats(self, now: float, days: int) -> dict:
        with self._tx() as db:
            items = db.execute(
                "SELECT i.event, i.reasons, i.status, i.created_at, l.malicious AS l_mal,"
                " l.category AS l_cat, l.reviewer AS l_by FROM items i"
                " LEFT JOIN labels l USING(request_id)"
            ).fetchall()
        status = {"pending": 0, "labelled": 0, "skipped": 0}
        reasons: dict[str, int] = {}
        actions: dict[str, int] = {}
        categories: dict[str, int] = {}
        per_day = [0] * days
        oldest = None
        # model verdict (p >= 0.5) against the reviewer's label
        model = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
        # an action that acts on the request against a reviewer who said it was benign
        acted_benign = acted_total = 0
        for r in items:
            status[r["status"]] = status.get(r["status"], 0) + 1
            event = json.loads(r["event"])
            action = (event.get("policy") or {}).get("action")
            if action:
                actions[action] = actions.get(action, 0) + 1
            if r["status"] == "pending":
                for why in json.loads(r["reasons"]):
                    reasons[why] = reasons.get(why, 0) + 1
                oldest = r["created_at"] if oldest is None else min(oldest, r["created_at"])
            age_days = int((now - r["created_at"]) // 86400)
            if 0 <= age_days < days:
                per_day[days - 1 - age_days] += 1
            if r["l_mal"] is None:
                continue
            if r["l_mal"]:
                categories[r["l_cat"]] = categories.get(r["l_cat"], 0) + 1
            p = (event.get("t2") or {}).get("pMalicious")
            if p is not None:
                flagged, attack = p >= 0.5, bool(r["l_mal"])
                model[
                    "tp" if flagged and attack else "fp" if flagged else "fn" if attack else "tn"
                ] += 1
            if action in ("block", "challenge", "rate_limit"):
                acted_total += 1
                acted_benign += 0 if r["l_mal"] else 1
        flagged = model["tp"] + model["fp"]
        return {
            "status": status,
            "total": len(items),
            "oldest_pending_age": None if oldest is None else now - oldest,
            "reasons": reasons,
            "actions": actions,
            "categories": categories,
            "per_day": per_day,
            "model": model,
            "model_precision": model["tp"] / flagged if flagged else None,
            "acted_total": acted_total,
            "acted_benign": acted_benign,
        }

    def purge(self, now: float | None = None) -> dict[str, int]:
        """Applies the retention defaults: queue 30 days, labels 12 months."""
        now = now if now is not None else time.time()
        with self._tx() as db:
            a = db.execute(
                "DELETE FROM items WHERE created_at < ?", (now - QUEUE_RETENTION_DAYS * 86400,)
            ).rowcount
            b = db.execute(
                "DELETE FROM labels WHERE labelled_at < ?", (now - LABEL_RETENTION_DAYS * 86400,)
            ).rowcount
        self._changed()
        return {"items": a, "labels": b}

    def iter_label_records(self, hmac_key: bytes) -> Iterator[dict]:
        """Labelled rows in the training-corpus format. Ids are HMAC'd (section 7)."""
        with self._tx() as db:
            rows = db.execute(
                "SELECT * FROM labels WHERE context IS NOT NULL ORDER BY labelled_at"
            ).fetchall()
        for r in rows:
            rid = hmac.new(hmac_key, r["request_id"].encode(), hashlib.sha256).hexdigest()
            yield {
                "id": f"review-{rid[:16]}",
                "source": "review",
                "split": "train",
                "state": r["context"],
                "malicious": r["malicious"],
                "category": r["category"],
                "severity": r["severity"],
            }

    def export_labels(self, out: Path, hmac_key: bytes) -> int:
        n = 0
        with out.open("w") as f:
            for rec in self.iter_label_records(hmac_key):
                f.write(json.dumps(rec, separators=(",", ":")) + "\n")
                n += 1
        return n


def _item(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["event"] = json.loads(d["event"])
    d["reasons"] = json.loads(d["reasons"])
    d["prelabel"] = json.loads(d["prelabel"]) if d["prelabel"] else None
    return d
