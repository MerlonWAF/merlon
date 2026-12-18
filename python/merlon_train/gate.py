# SPDX-License-Identifier: Apache-2.0
"""Release gate for an exported model (docs/design.md 5.9). Exits non-zero on failure.

    python -m merlon_train.gate models/<version> --corpus DIR [--current models/<old>]

Checks, all on held-out data and with the calibration the model ships with:

1. recall at 0.1% false positives is no worse than the current model's (if one is given),
2. expected calibration error on ``malicious`` is below 0.03,
3. the adversarial suite passes (recall drop < 5 points, no category evaded).

Writes ``gate-report.json`` next to the model and records the metrics in ``card.json``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import numpy as np

from merlon_train import adversarial, export
from merlon_train import calibration as cal
from merlon_train.data import render_states
from merlon_train.train import CAT_INDEX, load_split, truncate_head_tail

ECE_LIMIT = 0.03


def _default_batch() -> int:
    """Scoring batch size: 64, or ``MERLON_SCORER_BATCH`` (lower it for 1024-token models on a
    GPU that other jobs share, where a 64 x 1024 attention buffer can exhaust memory)."""
    return int(os.environ.get("MERLON_SCORER_BATCH", "64"))


class Scorer:
    """Runs a model directory (``model.onnx``, ``tokenizer.json``, ``calibration.json``)."""

    def __init__(self, directory: Path, max_len: int | None = None) -> None:
        from tokenizers import Tokenizer

        self.dir = directory
        self.tok = Tokenizer.from_file(str(directory / "tokenizer.json"))
        self.tok.no_truncation()
        self.pad = self.tok.token_to_id("[PAD]") or 0
        card = json.loads((directory / "card.json").read_text())
        self.max_len = max_len or card.get("max_len", 512)
        # The fused-attention graph only runs one request at a time (ONNX Runtime's
        # RotaryEmbedding rejects batched inputs), which is how the proxy calls it.
        self.batch = 1 if "fused" in str(card.get("graph", "")) else _default_batch()
        self.sess = export.onnx_session(directory / "model.onnx")
        heads = json.loads((directory / "calibration.json").read_text())["heads"]
        self.temperature = float(heads["malicious"]["temperature"])

    def outputs(self, states: list[str]) -> dict[str, np.ndarray]:
        enc = self.tok.encode_batch(states)
        ids = [truncate_head_tail(e.ids, self.max_len) for e in enc]
        return export.run_onnx(self.sess, ids, self.pad, batch=self.batch)

    def logits(self, states: list[str]) -> np.ndarray:
        return self.outputs(states)["malicious"]

    def prob(self, states: list[str]) -> np.ndarray:
        return 1 / (1 + np.exp(-self.logits(states).astype(np.float64) / self.temperature))


def evaluate_large(scorer: Scorer, rows: list[dict], threshold: float) -> dict:
    """Recall and false-positive rate on large requests (``merlon_train.large``), at the gate's
    threshold, split by kind, depth, CRS hint, category and size. Informational for now."""
    states = list(render_states(r["request"] for r in rows))
    flagged = scorer.prob(states) > threshold

    def rate(select) -> dict:
        idx = [i for i, r in enumerate(rows) if select(r)]
        return {
            "n": len(idx),
            "flagged": float(np.mean([flagged[i] for i in idx])) if idx else None,
        }

    def size_bucket(r: dict) -> str:
        b = r["meta"]["bytes"]
        return "<4KB" if b < 4096 else "4-8KB" if b < 8192 else "8-16KB" if b < 16384 else ">=16KB"

    mal = [r for r in rows if r["malicious"]]
    deep = [r for r in mal if r["meta"]["kind"] == "attack_deep"]
    return {
        "n": len(rows),
        "false_positive_rate": {
            k: rate(lambda r, k=k: r["meta"]["kind"] == k)
            for k in ("benign_large", "benign_tricky")
        },
        "recall_by_kind": {
            k: rate(lambda r, k=k: r["meta"]["kind"] == k)
            for k in ("attack_deep", "business_logic_deep")
        },
        "recall_by_depth": {
            str(d): rate(lambda r, d=d: r["meta"].get("depth") == d and bool(r["malicious"]))
            for d in sorted({r["meta"]["depth"] for r in deep})
        },
        "recall_by_crs": {
            c: rate(lambda r, c=c: r["meta"].get("crs") == c and bool(r["malicious"]))
            for c in ("none", "hit")
        },
        "recall_by_category": {
            c: rate(lambda r, c=c: r["category"] == c and bool(r["malicious"]))
            for c in sorted({r["category"] for r in mal})
        },
        "recall_by_size": {
            b: rate(lambda r, b=b: size_bucket(r) == b and bool(r["malicious"]))
            for b in ("<4KB", "4-8KB", "8-16KB", ">=16KB")
        },
    }


def run_gate(
    model: Path,
    corpus: Path,
    current: Path | None,
    test_limit: int | None,
    adv_n: int,
    large: Path | None = None,
) -> dict:
    rows = load_split(corpus / "test.jsonl", test_limit)
    y = np.array([r["malicious"] for r in rows])
    states = [r["state"] for r in rows]
    scorer = Scorer(model)
    out = scorer.outputs(states)
    p = 1 / (1 + np.exp(-out["malicious"].astype(np.float64) / scorer.temperature))
    recall, thr, fp = cal.recall_at_fpr(p, y, 0.001)
    ece = cal.ece(p, y)
    checks: dict[str, dict] = {}
    # Same threshold, split by data source: a strong synthetic half must not hide a weak
    # CSIC half (or the other way round).
    src = np.array([r["source"] for r in rows])
    by_source = {}
    for name in sorted(set(src)):
        m = src == name
        flagged = p[m] > thr
        by_source[name] = {
            "n": int(m.sum()),
            "recall": float((flagged & (y[m] == 1)).sum() / max((y[m] == 1).sum(), 1)),
            "false_positives": int((flagged & (y[m] == 0)).sum()),
            "n_benign": int((y[m] == 0).sum()),
            "auroc": cal.auroc(p[m], y[m]),
        }
    # Informational (not gated): the other two heads, on attacks with a known label.
    cat_idx = [
        i
        for i, r in enumerate(rows)
        if r["malicious"] and r["category"] in CAT_INDEX and r["category"] != "none"
    ]
    cat_pred = out["category"][cat_idx].argmax(1)
    cat_gold = np.array([CAT_INDEX[rows[i]["category"]] for i in cat_idx])
    sev_idx = [i for i, r in enumerate(rows) if r["malicious"] and r["severity"]]
    sev_pred = out["severity"][sev_idx].argmax(1) + 1
    sev_gold = np.array([rows[i]["severity"] for i in sev_idx])
    heads = {
        "category_accuracy": float((cat_pred == cat_gold).mean()) if cat_idx else None,
        "category_n": len(cat_idx),
        "severity_mae": float(np.abs(sev_pred - sev_gold).mean()) if sev_idx else None,
        "severity_within_1": float((np.abs(sev_pred - sev_gold) <= 1).mean()) if sev_idx else None,
        "severity_n": len(sev_idx),
    }
    report: dict = {
        "model": model.name,
        "n_test": len(rows),
        "metrics": {
            "recall_at_0.1pct_fpr": recall,
            "threshold": thr,
            "false_positives": fp,
            "auroc": cal.auroc(p, y),
            "ece_malicious": ece,
        },
        "by_source": by_source,
        "other_heads": heads,
        "checks": checks,
    }
    if current is not None:
        base = Scorer(current)
        base_recall, _, _ = cal.recall_at_fpr(base.prob(states), y, 0.001)
        checks["recall_vs_current"] = {
            "passed": recall >= base_recall,
            "candidate": recall,
            "current": base_recall,
        }
    else:
        checks["recall_vs_current"] = {"passed": True, "note": "no current model; skipped"}
    checks["ece"] = {"passed": ece < ECE_LIMIT, "value": ece, "limit": ECE_LIMIT}
    cases = adversarial.build_cases(adv_n, seed=7)
    adv = adversarial.evaluate(cases, lambda s: scorer.prob(s).tolist(), render_states, thr)
    checks["adversarial"] = {"passed": adv["passed"], "detail": adv}
    if large is not None:
        report["large"] = evaluate_large(scorer, large_rows(large), thr)
    report["passed"] = all(c["passed"] for c in checks.values())
    return report


def large_rows(path: Path) -> list[dict]:
    from merlon_train import large

    return large.load(path)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("model", type=Path)
    p.add_argument("--corpus", type=Path, required=True)
    p.add_argument("--current", type=Path, default=None)
    p.add_argument("--test-limit", type=int, default=None)
    p.add_argument("--adversarial-n", type=int, default=900)
    p.add_argument(
        "--large", type=Path, default=None, help="raw large-request test file (merlon_train.large)"
    )
    a = p.parse_args()
    report = run_gate(a.model, a.corpus, a.current, a.test_limit, a.adversarial_n, a.large)
    (a.model / "gate-report.json").write_text(export.dumps_json(report))
    card_path = a.model / "card.json"
    card = json.loads(card_path.read_text())
    card["metrics"] = report["metrics"] | {
        "gate_passed": report["passed"],
        "by_source": report["by_source"],
        "other_heads": report["other_heads"],
    }
    card_path.write_text(export.dumps_json(card))
    for name, c in report["checks"].items():
        print(f"{'PASS' if c['passed'] else 'FAIL'}  {name}")
    for v, r in report["checks"]["adversarial"]["detail"]["variants"].items():
        print(
            f"      {v:17s} recall {r['recall']:.3f} (clean {r['clean_recall_same_rows']:.3f}) "
            f"evaded={r['evaded_categories']}"
        )
    if "large" in report:
        print("LARGE " + json.dumps(report["large"]))
    print(json.dumps(report["by_source"]))
    print(json.dumps(report["other_heads"]))
    print(json.dumps(report["metrics"]))
    sys.exit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
