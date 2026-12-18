# SPDX-License-Identifier: Apache-2.0
"""Row formatting for the review UI's downloads.

CSV cells that start with ``= + - @`` (or a tab or carriage return) are prefixed with a quote so
a spreadsheet does not run them as formulas: request routes and notes are attacker-influenced.
The masked request context is never included unless the caller asks for it explicitly.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Iterator

QUEUE_COLUMNS = [
    "request_id",
    "ts",
    "route",
    "profile",
    "status",
    "reasons",
    "t1_risk",
    "t2_p_malicious",
    "t2_category",
    "policy_rule",
    "policy_action",
    "enforced",
    "label_malicious",
    "label_category",
    "label_severity",
    "labelled_by",
]
AUDIT_COLUMNS = ["id", "at_unix", "actor", "action", "target", "detail"]


def safe(value: object) -> object:
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _csv(columns: list[str], rows: Iterable[list[object]]) -> Iterator[str]:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(columns)
    yield buf.getvalue()
    for row in rows:
        buf.seek(0)
        buf.truncate()
        writer.writerow([safe(v) for v in row])
        yield buf.getvalue()


def queue_row(item: dict) -> list[object]:
    event = item["event"]
    t2 = event.get("t2") or {}
    policy = event.get("policy") or {}
    mal = item.get("l_mal")
    return [
        item["request_id"],
        item["ts"],
        item["route"],
        item["profile"] or "",
        item["status"],
        ";".join(item["reasons"]),
        (event.get("t1") or {}).get("risk", ""),
        "" if t2.get("pMalicious") is None else t2["pMalicious"],
        t2.get("category", ""),
        policy.get("rule", ""),
        policy.get("action", ""),
        "" if "enforced" not in policy else str(policy["enforced"]).lower(),
        "" if mal is None else ("attack" if mal else "benign"),
        item.get("l_cat") or "",
        item.get("l_sev") or "",
        item.get("l_by") or "",
    ]


def queue_csv(items: Iterable[dict]) -> Iterator[str]:
    return _csv(QUEUE_COLUMNS, (queue_row(i) for i in items))


def queue_jsonl(items: Iterable[dict], include_context: bool) -> Iterator[str]:
    for item in items:
        rec = {
            "requestId": item["request_id"],
            "status": item["status"],
            "reasons": item["reasons"],
            "event": item["event"],
            "label": None
            if item.get("l_mal") is None
            else {
                "malicious": bool(item["l_mal"]),
                "category": item["l_cat"],
                "severity": item["l_sev"],
                "by": item["l_by"],
            },
        }
        if include_context:
            rec["context"] = item["context"]
        yield json.dumps(rec, separators=(",", ":")) + "\n"


def audit_csv(rows: Iterable[dict]) -> Iterator[str]:
    return _csv(
        AUDIT_COLUMNS,
        ([r["id"], r["at"], r["actor"], r["action"], r["target"], r["detail"]] for r in rows),
    )


def jsonl(records: Iterable[dict]) -> Iterator[str]:
    for rec in records:
        yield json.dumps(rec, separators=(",", ":")) + "\n"
