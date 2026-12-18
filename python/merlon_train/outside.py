# SPDX-License-Identifier: Apache-2.0
"""Scores a model on an outside labelled set of raw HTTP requests (ADR 0034). Scored only.

An outside set comes from another author's generator, so it shows how the model treats
requests our own generators did not shape. Nothing here is used for training.

    MERLON_STATE_MAX_TOKENS=1024 python -m merlon_train.outside MODEL ai-waf train.parquet \\
        --corpus data/corpus-m14 [--misses misses.jsonl]

``ai-waf``: notesbymuneeb/ai-waf-dataset, one parquet file with ``text`` (a raw request) and
``label`` (``benign`` or ``malicious``). Its benign half includes requests built to look like
attacks (SQL or markup discussed in a comment, for example), and its attacks include families
outside our nine categories (XXE, LDAP, XPath, NoSQL, CRLF and others), so neither number is
comparable with our own test sets.

``--corpus`` counts the set's model states that also occur in that corpus's train or
validation split (exact matches) and reports the scores with and without them, so overlap
with training cannot inflate them. Downloaded sets are untrusted: run this with ``python -I``
from outside the data directory.

``--half``: ai-waf is split in two by a hash of each request (``ai_waf_half``, ADR 0035). The
``reference`` half is a reference for the data checks (``merlon_train.audit``), so data choices
are made from it; report outside results on the ``scored`` half.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Iterable
from pathlib import Path

import numpy as np

from merlon_train.external import parse_http

# The default policy table: P4 challenges at 0.80 on sensitive routes, P5 logs from 0.60.
CHALLENGE = 0.80
LOG = 0.60


def rows_from_pairs(pairs: Iterable[tuple[str, str]], source: str) -> list[dict]:
    """Rows from (raw request, label) pairs; labels other than benign/malicious are skipped."""
    rows = []
    for text, label in pairs:
        if label not in ("benign", "malicious"):
            continue
        req = parse_http(str(text))
        rows.append(
            {
                "request": req,
                "malicious": int(label == "malicious"),
                "source": source,
                "meta": {"method": req["method"]},
            }
        )
    return rows


def _half(request: dict) -> str:
    text = json.dumps(request, sort_keys=True, separators=(",", ":"))
    return "reference" if hashlib.sha256(text.encode()).digest()[0] & 1 == 0 else "scored"


def ai_waf_half(rows: list[dict], half: str) -> list[dict]:
    """The ``reference`` or ``scored`` half of ai-waf (a fixed split by request hash)."""
    if half not in ("reference", "scored"):
        raise ValueError(half)
    return [r for r in rows if _half(r["request"]) == half]


def load_ai_waf(path: Path) -> list[dict]:
    import pandas as pd  # heavy; only needed here

    df = pd.read_parquet(path)
    return rows_from_pairs(zip(df["text"], df["label"], strict=True), "ai_waf")


def overlap(states: list[str], corpus: Path) -> set[int]:
    """Indexes of ``states`` that also occur in ``corpus``'s train or validation split."""
    index: dict[bytes, list[int]] = {}
    for i, s in enumerate(states):
        index.setdefault(hashlib.sha256(s.encode()).digest(), []).append(i)
    hits: set[int] = set()
    for split in ("train", "val"):
        with open(corpus / f"{split}.jsonl") as f:
            for line in f:
                h = hashlib.sha256(json.loads(line)["state"].encode()).digest()
                hits.update(index.get(h, ()))
    return hits


def summarise(probs: np.ndarray, rows: list[dict], gate_threshold: float) -> dict:
    """False-positive rate on benign rows and recall on attacks at each threshold, overall and
    by method."""
    mal = np.array([r["malicious"] for r in rows], bool)

    def rates(sel: np.ndarray) -> dict:
        out: dict = {}
        for name, select in (("benign", sel & ~mal), ("malicious", sel & mal)):
            p = probs[select]
            entry: dict = {"n": len(p)}
            if len(p):
                key = "false_positive_rate" if name == "benign" else "recall"
                entry[key] = {
                    "gate": round(float(np.mean(p > gate_threshold)), 5),
                    "challenge": round(float(np.mean(p >= CHALLENGE)), 5),
                    "log": round(float(np.mean(p >= LOG)), 5),
                }
            out[name] = entry
        return out

    every = np.ones(len(rows), bool)
    methods = np.array([r["meta"]["method"] for r in rows])
    return {
        "thresholds": {"gate": gate_threshold, "challenge": CHALLENGE, "log": LOG},
        "all": rates(every),
        "method": {m: rates(methods == m) for m in sorted(set(methods))},
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("model", type=Path)
    p.add_argument("format", choices=["ai-waf"])
    p.add_argument("data", type=Path)
    p.add_argument("--corpus", type=Path, default=None, help="report overlap with this corpus")
    p.add_argument("--threshold", type=float, default=None, help="default: the gate report's")
    p.add_argument(
        "--half",
        choices=["all", "scored", "reference"],
        default="all",
        help="ai-waf: score one half only (report outside results on the scored half)",
    )
    p.add_argument(
        "--misses",
        type=Path,
        default=None,
        help="write missed attacks and false positives (at the gate threshold) as JSON lines",
    )
    a = p.parse_args()

    from merlon_train.browser_eval import score
    from merlon_train.data import render_states

    rows = load_ai_waf(a.data)
    if a.half != "all":
        rows = ai_waf_half(rows, a.half)
    probs, thr = score(a.model, rows, a.threshold)
    out: dict = {
        "source": a.format,
        "half": a.half,
        "rows": len(rows),
        **summarise(probs, rows, thr),
    }
    if a.corpus:
        hits = overlap(list(render_states(r["request"] for r in rows)), a.corpus)
        out["overlap_with_corpus"] = {"corpus": str(a.corpus), "rows": len(hits)}
        if hits:
            keep = np.array([i not in hits for i in range(len(rows))])
            kept = [r for r, k in zip(rows, keep, strict=True) if k]
            out["without_overlap"] = summarise(probs[keep], kept, thr)
    if a.misses:
        with a.misses.open("w") as f:
            for r, prob in zip(rows, probs, strict=True):
                if (prob > thr) != bool(r["malicious"]):
                    f.write(json.dumps({"p": round(float(prob), 4), **r}) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
