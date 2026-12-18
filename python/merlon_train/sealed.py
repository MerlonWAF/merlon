# SPDX-License-Identifier: Apache-2.0
"""The sealed final exam (ADR 0022): build it once, score a model on it once.

The sealed rows are removed from every training, validation and test split by
``external.corpus_rows``. ``build`` writes them outside the repository and prints file hashes
for the ADR. ``score`` evaluates one model and appends to a ledger, so every look is recorded.

Three parts:
  * ``oa_attack``: OpenAppSec attacks never used anywhere (labels by the dataset's authors).
  * ``oa_benign``: OpenAppSec benign traffic from Hosts the model never saw.
  * ``crs_attack``: ModSecurity-dataset requests that CRS flagged (weak labels; recall only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import time
from pathlib import Path

from . import external as ext

OA_BENIGN_CAP = 20000
CRS_CAP = 8000

# Pre-registered pass criteria (ADR 0022), fixed before the sealed data was scored.
CRITERIA = {"oa_benign_fp_max": 0.005, "oa_attack_recall_min": 0.95, "crs_attack_recall_min": 0.90}


def build(archive: Path, out: Path, seed: int = 7) -> dict:
    rng = random.Random(seed)  # noqa: S311 (sampling, not security)
    parts: dict[str, list[dict]] = {"oa_attack": [], "oa_benign": [], "crs_attack": []}
    seen = {"oa_benign": 0, "crs_attack": 0}
    for rec in ext._records(archive):
        src = rec["sources"][0]
        if src == "modsecurity_2025":
            if rec["status"] == "weak_only" and rec["label"] == 1:
                name = "crs_attack"
            else:
                continue
        elif ext.is_sealed(rec) and src == "openappsec_attack":
            name = "oa_attack"
        elif ext.is_sealed(rec) and src == "openappsec_benign":
            name = "oa_benign"
        else:
            continue
        if name == "oa_attack":
            parts[name].append(rec)
            continue
        cap = OA_BENIGN_CAP if name == "oa_benign" else CRS_CAP
        seen[name] += 1
        if len(parts[name]) < cap:
            parts[name].append(rec)
        elif (j := rng.randrange(seen[name])) < cap:
            parts[name][j] = rec
    out.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for name, recs in parts.items():
        recs.sort(key=lambda r: r["id"])
        path = out / f"{name}.jsonl"
        with path.open("w") as f:
            for r in recs:
                row = {
                    "request": ext.parse_http(r["text"]),
                    "malicious": r["label"],
                    "category": "none" if r["label"] == 0 else ext.category_of(r["families"]),
                }
                f.write(json.dumps(row, sort_keys=True) + "\n")
        manifest[name] = {
            "rows": len(recs),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def score(model: Path, sealed: Path, ledger: Path, scorer) -> dict:
    """Scores one model on the sealed parts and appends the result to the ledger."""
    gate = json.loads((model / "gate-report.json").read_text())
    threshold = float(gate["metrics"]["threshold"])
    manifest = json.loads((sealed / "manifest.json").read_text())
    result: dict = {"model": model.name, "threshold": threshold, "ts": time.strftime("%F %T")}
    for name in manifest:
        rows = [json.loads(line) for line in (sealed / f"{name}.jsonl").open()]
        p = scorer([r["request"] for r in rows])
        flagged = sum(1 for x in p if x >= threshold)
        key = "fp_rate" if name == "oa_benign" else "recall"
        result[name] = {"rows": len(rows), "flagged": flagged, key: flagged / max(len(rows), 1)}
    result["passed"] = (
        result["oa_benign"]["fp_rate"] <= CRITERIA["oa_benign_fp_max"]
        and result["oa_attack"]["recall"] >= CRITERIA["oa_attack_recall_min"]
        and result["crs_attack"]["recall"] >= CRITERIA["crs_attack_recall_min"]
    )
    with ledger.open("a") as f:
        f.write(json.dumps(result, sort_keys=True) + "\n")
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("archive", type=Path)
    b.add_argument("out", type=Path)
    s = sub.add_parser("score")
    s.add_argument("model", type=Path)
    s.add_argument("sealed", type=Path)
    s.add_argument("ledger", type=Path)
    a = ap.parse_args()
    if a.cmd == "build":
        print(json.dumps(build(a.archive, a.out), indent=2))
        return
    from .data import render_states
    from .gate import Scorer  # heavy imports only when scoring

    scorer = Scorer(a.model)

    def scores(requests: list[dict]):
        return scorer.prob(list(render_states(requests)))

    print(json.dumps(score(a.model, a.sealed, a.ledger, scores), indent=2))


if __name__ == "__main__":
    main()
