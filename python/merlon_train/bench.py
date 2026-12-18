# SPDX-License-Identifier: Apache-2.0
"""Tier 2 base-model benchmark (docs/design.md milestone M3).

Runs one backend over the held-out corpus with the three standard questions and reports
detection (recall at 0.1% false positives, AUROC), calibration (ECE and Brier before and
after temperature scaling fitted on the validation split), category and severity quality,
single-request latency and memory.

    python -m merlon_train.bench --backend llm --model PATH --corpus DIR --out result.json
"""

from __future__ import annotations

import argparse
import json
import resource
import statistics
import time
from pathlib import Path

import numpy as np

from merlon_judge_service.backends import load_backend
from merlon_judge_service.wire import Question, build_answer, default_questions
from merlon_train import calibration as cal

CATEGORIES = default_questions()[1].options


def load_rows(path: Path, limit: int | None, seed: int = 0) -> list[dict]:
    rows = [json.loads(line) for line in path.open()]
    if limit and len(rows) > limit:
        idx = np.random.default_rng(seed).choice(len(rows), size=limit, replace=False)
        rows = [rows[i] for i in sorted(idx)]
    return rows


def predict(backend, rows: list[dict], questions: list[Question], batch: int = 32) -> list[dict]:
    """Normalised answers (``{question id: Answer}``) for every row."""
    out: list[dict] = []
    started = time.perf_counter()
    for i in range(0, len(rows), batch):
        if i and (i // batch) % 20 == 0:
            rate = i / (time.perf_counter() - started)
            print(f"  {i}/{len(rows)} rows, {rate:.0f} rows/s", flush=True)
        chunk = [r["state"] for r in rows[i : i + batch]]
        if hasattr(backend, "answer_batch"):
            raw = backend.answer_batch(chunk, questions)
        else:
            raw = [backend.answer(s, questions) for s in chunk]
        for r in raw:
            out.append({q.id: build_answer(q, r.get(q.id, {})) for q in questions})
    return out


def _p_true(preds: list[dict]) -> np.ndarray:
    return np.array([p["malicious"].dist["true"] for p in preds])


def detection(p: np.ndarray, y: np.ndarray, p_cal: np.ndarray) -> dict:
    recall, thr, fp = cal.recall_at_fpr(p, y, 0.001)
    return {
        "n": len(y),
        "n_malicious": int(y.sum()),
        "auroc": cal.auroc(p, y),
        "recall_at_0.1pct_fpr": recall,
        "threshold": thr,
        "false_positives": fp,
        "n_benign": int((y == 0).sum()),
        "ece_raw": cal.ece(p, y),
        "ece_calibrated": cal.ece(p_cal, y),
        "brier_raw": cal.brier(p, y),
        "brier_calibrated": cal.brier(p_cal, y),
        "accuracy_at_0.5": float(((p >= 0.5) == (y == 1)).mean()),
    }


def evaluate(test_rows: list[dict], test_preds: list[dict], temperature: float) -> dict:
    y = np.array([r["malicious"] for r in test_rows])
    p = _p_true(test_preds)
    p_cal = cal.apply_temperature_binary(p, temperature)
    src = np.array([r["source"] for r in test_rows])
    result = {
        "temperature": temperature,
        "malicious": {
            "all": detection(p, y, p_cal),
            "csic": detection(p[src == "csic"], y[src == "csic"], p_cal[src == "csic"]),
            "synthetic": detection(
                p[src == "synthetic"], y[src == "synthetic"], p_cal[src == "synthetic"]
            ),
        },
    }
    # Category: attacks only (we judge what kind of attack, given it is one). Rows whose
    # label is unknown (CSIC anomalies the heuristic could not classify) are left out.
    idx = [
        i
        for i, r in enumerate(test_rows)
        if r["malicious"] and r["category"] in CATEGORIES and r["category"] != "none"
    ]
    if idx:
        pred = [
            max(test_preds[i]["category"].dist, key=test_preds[i]["category"].dist.get) for i in idx
        ]
        gold = [test_rows[i]["category"] for i in idx]
        syn = [j for j, i in enumerate(idx) if test_rows[i]["source"] == "synthetic"]
        per_class = {}
        for c in sorted(set(gold)):
            members = [j for j, g in enumerate(gold) if g == c]
            per_class[c] = {
                "n": len(members),
                "recall": sum(pred[j] == c for j in members) / len(members),
            }
        result["category"] = {
            "n": len(idx),
            "accuracy": float(np.mean([a == b for a, b in zip(pred, gold, strict=True)])),
            "accuracy_synthetic": float(np.mean([pred[j] == gold[j] for j in syn]))
            if syn
            else None,
            "per_class_recall": per_class,
        }
    # Severity: synthetic attacks only (CSIC has no severity labels).
    sidx = [
        i
        for i, r in enumerate(test_rows)
        if r["malicious"] and r["source"] == "synthetic" and r["severity"]
    ]
    if sidx:
        exp = np.array([test_preds[i]["severity"].expected for i in sidx], float)
        gold = np.array([test_rows[i]["severity"] for i in sidx], float)
        result["severity"] = {
            "n": len(sidx),
            "mae": float(np.abs(exp - gold).mean()),
            "within_1": float((np.abs(np.round(exp) - gold) <= 1).mean()),
        }
    return result


def latency(backend, rows: list[dict], questions: list[Question], n: int, warmup: int) -> dict:
    """Single-request latency (all three questions), as the service would see it."""
    sample = rows[: warmup + n]
    times = []
    for i, r in enumerate(sample):
        t = time.perf_counter()
        backend.answer(r["state"], questions)
        if i >= warmup:
            times.append((time.perf_counter() - t) * 1000.0)
    times.sort()
    return {
        "n": len(times),
        "p50_ms": statistics.median(times),
        "p99_ms": times[min(len(times) - 1, int(len(times) * 0.99))],
        "mean_ms": statistics.fmean(times),
    }


def memory() -> dict:
    out = {"peak_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0}
    try:
        import torch

        if torch.cuda.is_available():
            out["gpu_peak_allocated_mb"] = torch.cuda.max_memory_allocated() / 2**20
            out["gpu_peak_reserved_mb"] = torch.cuda.max_memory_reserved() / 2**20
    except ImportError:
        pass
    return out


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--backend", required=True, choices=["stub", "llm"])
    p.add_argument("--model")
    p.add_argument("--corpus", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--test-limit", type=int, default=None)
    p.add_argument("--val-limit", type=int, default=4000)
    p.add_argument("--batch", type=int, default=32)
    p.add_argument("--latency-n", type=int, default=300)
    p.add_argument("--label", default=None)
    a = p.parse_args()

    kwargs = {}
    if a.model:
        kwargs["model"] = a.model
    backend = load_backend(a.backend, **kwargs)
    questions = default_questions()

    val = load_rows(a.corpus / "val.jsonl", a.val_limit)
    test = load_rows(a.corpus / "test.jsonl", a.test_limit)
    t0 = time.perf_counter()
    val_preds = predict(backend, val, questions, a.batch)
    test_preds = predict(backend, test, questions, a.batch)
    wall = time.perf_counter() - t0

    # Temperature scaling for the `malicious` head, fitted on validation only.
    temperature = cal.fit_temperature_binary(
        _p_true(val_preds), np.array([r["malicious"] for r in val])
    )
    result = evaluate(test, test_preds, temperature)
    result["backend"] = a.backend
    result["model"] = backend.name
    result["label"] = a.label or backend.name
    result["throughput_rows_per_s"] = (len(val) + len(test)) / wall
    result["latency"] = latency(backend, test, questions, a.latency_n, warmup=20)
    result["memory"] = memory()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=2) + "\n")
    m = result["malicious"]["all"]
    print(
        f"{result['label']}: recall@0.1%FPR={m['recall_at_0.1pct_fpr']:.3f} "
        f"auroc={m['auroc']:.3f} ece {m['ece_raw']:.3f}->{m['ece_calibrated']:.3f} "
        f"p50={result['latency']['p50_ms']:.1f}ms p99={result['latency']['p99_ms']:.1f}ms"
    )


if __name__ == "__main__":
    main()
