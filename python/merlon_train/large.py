# SPDX-License-Identifier: Apache-2.0
"""Large requests with attacks hidden at varying depth (M6).

The ordinary corpus has no request longer than 434 tokens, so it cannot tell a model that reads
512 tokens from one that reads 1,024, nor test what happens when an attack sits deep inside a
big body. This generator writes the raw requests (not rendered states, which depend on the
normaliser version and token limit) with labels, so they can be rendered again whenever the
state format changes, used for training (``--large`` in ``merlon_train.corpus``) and for the
gate (``--large`` in ``merlon_train.gate``).

Row kinds, recorded in ``meta.kind``:

- ``benign_large``: long JSON or form bodies of ordinary prose, 1 to 24 KB over 3 to 12 fields.
- ``benign_tricky``: the same, with legitimate text that looks like an attack to a keyword scan
  (HTML formatting, URLs, "select an option", code in a support ticket).
- ``attack_deep``: one payload from the split's pool inserted into one field at a depth of
  0, 25, 50, 75 or 100% of that field (``meta.depth``); ``meta.crs`` says whether the CRS
  also fired (most rows: no, so the model has to read the payload).
- ``business_logic_deep``: a tampered field (``is_admin``, a negative quantity, ...) among many.

``--benign-train`` appends extra normal rows to the training file (m16, ADR 0037: m15 flagged
long normal prose).

Train and test use disjoint payloads (index parity) and the test split also gets the held-out
obfuscations, exactly as ``synthetic.py`` does. Everything is synthetic.
"""

from __future__ import annotations

import argparse
import itertools
import json
import random
import urllib.parse
from collections.abc import Iterable, Iterator
from pathlib import Path

from merlon_train import synthetic
from merlon_train.synthetic import PAYLOADS, Row

DEPTHS = [0.0, 0.25, 0.5, 0.75, 1.0]
ATTACK_CATEGORIES = ["sqli", "xss", "rce", "path_traversal", "ssrf"]

_NOUNS = [
    "order",
    "delivery",
    "account",
    "invoice",
    "customer",
    "shipping",
    "payment",
    "address",
    "product",
    "review",
    "return",
    "refund",
    "support",
    "ticket",
    "update",
    "profile",
    "settings",
    "notification",
    "subscription",
    "warehouse",
    "parcel",
    "courier",
    "receipt",
    "balance",
    "statement",
    "quarter",
    "report",
    "meeting",
    "schedule",
    "budget",
    "contract",
]
_VERBS = [
    "arrived",
    "changed",
    "requested",
    "confirmed",
    "cancelled",
    "updated",
    "received",
    "reviewed",
    "approved",
]
_ADJ = [
    "recent",
    "pending",
    "urgent",
    "standard",
    "monthly",
    "annual",
    "extra",
    "damaged",
    "missing",
    "correct",
]
_FIELDS = [
    "comment",
    "note",
    "description",
    "message",
    "details",
    "feedback",
    "summary",
    "address",
    "body",
    "remarks",
    "title",
    "reason",
    "instructions",
    "history",
    "text",
    "content",
]

_TRICKY = [
    "Please select an option from the list below and press continue.",
    "The union representative will meet the drop-off team at the station on Monday.",
    '<p>Our <b>spring</b> sale starts <i>today</i>; see <a href="https://shop.example/sale">'
    "the sale page</a>.</p>",
    "Steps: 1) open Settings, 2) choose Script writing tips, 3) click Save.",
    "Contact us at support@example.com or visit https://help.example.com/articles/1234 for more.",
    "In the ticket the customer wrote: it's O'Brien's order, the total was 12.50 -- not 15.",
    "```\nfor item in cart:\n    total += item.price\n```",
    "Select all items, then drop them into the basket; the update/insert flow is unchanged.",
    "The file is stored at reports/2026/q3/summary.pdf and the old copy was removed.",
]


# Sentences with the punctuation attack payloads also use (ADR 0038), in normal and attack
# rows alike, so a bracket or a pipe in long text is not a sign of an attack.
_PUNCTUATED = [
    "The {n} items (order #{m}) arrived late. ",
    "The price was ${n} ({p}% off) | delivery took {d} days. ",
    "The scan is saved as C:\\fakepath\\{w}-{n}.pdf for the claim. ",
    "Use the `{w}_id` field -> not the name. ",
    "<p>The {w} looked great</p> ",
    'The export had {{"{w}": {n}}} in it. ',
    "Fields: {w} | colour | size [{n}]. ",
    "Thanks :) the {w} was fine <3 ",
]


def _sentence(rng: random.Random) -> str:
    if rng.random() < 0.03:
        return rng.choice(_PUNCTUATED).format(
            n=rng.randint(2, 99),
            m=rng.randint(1000, 99999),
            p=rng.choice([10, 15, 20, 25, 50]),
            d=rng.randint(2, 14),
            w=rng.choice(_NOUNS),
        )
    return (
        f"The {rng.choice(_ADJ)} {rng.choice(_NOUNS)} {rng.choice(_VERBS)} on "
        f"{rng.randint(1, 28)} {rng.choice(['May', 'June', 'July', 'August'])} and the "
        f"{rng.choice(_NOUNS)} {rng.choice(_VERBS)}. "
    )


def _prose(rng: random.Random, size: int, tricky: bool = False) -> str:
    parts: list[str] = []
    total = 0
    while total < size:
        s = rng.choice(_TRICKY) + " " if tricky and rng.random() < 0.08 else _sentence(rng)
        parts.append(s)
        total += len(s)
    return "".join(parts)[:size]


def _field_names(rng: random.Random, k: int) -> list[str]:
    names = rng.sample(_FIELDS, k=min(k, len(_FIELDS)))
    while len(names) < k:
        names.append(f"extra{len(names)}")
    return names


def _body(rng: random.Random, fields: dict[str, str], extra: dict | None = None) -> tuple[str, str]:
    """(content type, body) for ``fields``; urlencoded in about a third of the rows."""
    doc: dict = {"id": rng.randint(1, 99999), **fields, **(extra or {})}
    if rng.random() < 0.33:
        pairs = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in doc.items())
        return "application/x-www-form-urlencoded", pairs
    return "application/json", json.dumps(doc)


def _request(rng: random.Random, fields: dict[str, str], extra: dict | None = None) -> dict:
    route = rng.choice(["/api/import", "/api/profile", "/api/orders", "/contact"])
    ctype, body = _body(rng, fields, extra)
    headers = [*synthetic._headers(rng), ["content-type", ctype]]
    return {
        "method": "POST",
        "target": route,
        "headers": headers,
        "body": body,
        "route": route,
        "sensitive": route in ("/api/import", "/api/profile"),
        "rate": {"ip_per_min": rng.randint(0, 20), "route_per_min": rng.randint(0, 80)},
    }


def _sizes(rng: random.Random, small: bool) -> tuple[int, list[int]]:
    k = rng.randint(3, 12)
    cap = 1500 if small else 6000
    return k, [rng.choice([60, 200, 600, 1500, cap]) for _ in range(k)]


def _benign(rng: random.Random, split: str, small: bool, tricky: bool) -> Row:
    k, sizes = _sizes(rng, small)
    names = _field_names(rng, k)
    fields = {n: _prose(rng, s, tricky) for n, s in zip(names, sizes, strict=True)}
    req = _request(rng, fields)
    kind = "benign_tricky" if tricky else "benign_large"
    return Row(
        req,
        0,
        "none",
        1,
        source="large",
        meta={"split": split, "kind": kind, "bytes": len(req["body"])},
    )


def _attack(rng: random.Random, split: str, small: bool, category: str) -> Row:
    k, sizes = _sizes(rng, small)
    names = _field_names(rng, k)
    fields = {n: _prose(rng, s) for n, s in zip(names, sizes, strict=True)}
    pool = PAYLOADS[category]
    want_odd = split == "test"
    idx = rng.choice([i for i in range(len(pool)) if (i % 2 == 1) == want_odd])
    payload, severity = pool[idx]
    transforms = (
        synthetic._TRAIN_TRANSFORMS
        if split == "train"
        else synthetic._TRAIN_TRANSFORMS + synthetic._TEST_ONLY_TRANSFORMS
    )
    value = rng.choice(transforms)(payload)
    target = rng.choice(names)
    depth = rng.choice(DEPTHS)
    text = fields[target]
    at = int(depth * len(text))
    fields[target] = f"{text[:at]} {value} {text[at:]}"
    req = _request(rng, fields)
    crs = synthetic._crs_for(rng, category, evasive_rate=0.7)
    if crs:
        req["crs"] = crs
    return Row(
        req,
        1,
        category,
        severity,
        source="large",
        meta={
            "split": split,
            "kind": "attack_deep",
            "depth": depth,
            "bytes": len(req["body"]),
            "crs": "hit" if crs else "none",
            "payload_idx": idx,
        },
    )


def _business_logic(rng: random.Random, split: str, small: bool) -> Row:
    k, sizes = _sizes(rng, small)
    names = _field_names(rng, k)
    fields = {n: _prose(rng, s) for n, s in zip(names, sizes, strict=True)}
    tamper = rng.choice(
        [
            {"qty": -rng.randint(1, 20)},
            {"price": 0.01},
            {"discount": 100},
            {"role": "admin"},
            {"is_admin": True},
            {"total": -1},
        ]
    )
    req = _request(rng, fields, tamper)
    req["route"] = req["target"] = "/api/orders"
    return Row(
        req,
        1,
        "business_logic",
        3,
        source="large",
        meta={
            "split": split,
            "kind": "business_logic_deep",
            "bytes": len(req["body"]),
            "crs": "none",
        },
    )


def generate(n: int, *, split: str, seed: int, small: bool = False) -> Iterator[Row]:
    """``n`` rows for ``split`` ("train" or "test"); ``small`` caps field sizes at 1.5 KB."""
    rng = random.Random(f"large:{seed}:{split}")
    for _ in range(n):
        r = rng.random()
        if r < 0.35:
            yield _benign(rng, split, small, tricky=False)
        elif r < 0.5:
            yield _benign(rng, split, small, tricky=True)
        elif r < 0.9:
            yield _attack(rng, split, small, rng.choice(ATTACK_CATEGORIES))
        else:
            yield _business_logic(rng, split, small)


def generate_benign(n: int, *, split: str, seed: int, small: bool = False) -> Iterator[Row]:
    """``n`` extra normal rows (plain and tricky in the same 7:3 ratio as ``generate``), from
    their own random stream so the rows of ``generate`` stay the same (ADR 0037)."""
    rng = random.Random(f"large:{seed}:{split}:benign")
    for _ in range(n):
        yield _benign(rng, split, small, tricky=rng.random() < 0.3)


def write(path: Path, rows: Iterable[Row]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w") as f:
        for r in rows:
            f.write(r.to_json() + "\n")
            n += 1
    return n


def load(path: Path) -> list[dict]:
    with path.open() as f:
        return [json.loads(line) for line in f]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, default=Path("data/large"))
    p.add_argument("--train", type=int, default=6000)
    p.add_argument("--test", type=int, default=2000)
    p.add_argument("--seed", type=int, default=2027)
    p.add_argument(
        "--benign-train",
        type=int,
        default=0,
        help="extra normal training rows after the --train rows (ADR 0037)",
    )
    p.add_argument("--small", action="store_true", help="field sizes capped at 1.5 KB (fixtures)")
    a = p.parse_args()
    for split, n, extra in (("train", a.train, a.benign_train), ("test", a.test, 0)):
        if n or extra:
            rows = itertools.chain(
                generate(n, split=split, seed=a.seed, small=a.small),
                generate_benign(extra, split=split, seed=a.seed, small=a.small),
            )
            count = write(a.out / f"{split}.jsonl", rows)
            print(json.dumps({"split": split, "rows": count}))


if __name__ == "__main__":
    main()
