# SPDX-License-Identifier: Apache-2.0
"""Calibration and detection metrics (numpy only).

Temperature scaling matches the Rust side (``merlon-judge``): a distribution ``p`` becomes
``softmax(ln p / T)``. For a yes/no head that is ``sigmoid(logit(p) / T)``.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

_EPS = 1e-9


def logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(p, _EPS, 1.0 - _EPS)
    return np.log(p / (1.0 - p))


def apply_temperature_binary(p: np.ndarray, temperature: float) -> np.ndarray:
    """Calibrated P(true) for a yes/no head."""
    return 1.0 / (1.0 + np.exp(-logit(p) / temperature))


def apply_temperature_multiclass(probs: np.ndarray, temperature: float) -> np.ndarray:
    """Rows of ``probs`` (n, k) rescaled by ``softmax(ln p / T)``."""
    z = np.log(np.clip(probs, _EPS, 1.0)) / temperature
    z -= z.max(axis=1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(axis=1, keepdims=True)


def _golden(f, lo: float, hi: float, iters: int = 60) -> float:
    g = (math.sqrt(5) - 1) / 2
    a, b = lo, hi
    c, d = b - g * (b - a), a + g * (b - a)
    fc, fd = f(c), f(d)
    for _ in range(iters):
        if fc < fd:
            b, d, fd = d, c, fc
            c = b - g * (b - a)
            fc = f(c)
        else:
            a, c, fc = c, d, fd
            d = a + g * (b - a)
            fd = f(d)
    return (a + b) / 2


def fit_temperature_binary(p: np.ndarray, y: np.ndarray) -> float:
    """The temperature minimising log loss of a yes/no head on (p, y)."""
    p, y = np.asarray(p, float), np.asarray(y, float)

    def nll(log_t: float) -> float:
        q = np.clip(apply_temperature_binary(p, math.exp(log_t)), _EPS, 1 - _EPS)
        return float(-np.mean(y * np.log(q) + (1 - y) * np.log(1 - q)))

    return math.exp(_golden(nll, math.log(0.05), math.log(20.0)))


def fit_temperature_multiclass(probs: np.ndarray, y: np.ndarray) -> float:
    """The temperature minimising log loss of a k-way head; ``y`` are class indices."""
    probs, y = np.asarray(probs, float), np.asarray(y, int)

    def nll(log_t: float) -> float:
        q = apply_temperature_multiclass(probs, math.exp(log_t))
        return float(-np.mean(np.log(np.clip(q[np.arange(len(y)), y], _EPS, 1.0))))

    return math.exp(_golden(nll, math.log(0.05), math.log(20.0)))


def ece(p: np.ndarray, y: np.ndarray, bins: int = 15) -> float:
    """Expected calibration error of a yes/no head (equal-width bins over P(true))."""
    p, y = np.asarray(p, float), np.asarray(y, float)
    edges = np.linspace(0.0, 1.0, bins + 1)
    idx = np.clip(np.digitize(p, edges[1:-1]), 0, bins - 1)
    total = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            total += m.mean() * abs(p[m].mean() - y[m].mean())
    return float(total)


def ece_multiclass(probs: np.ndarray, y: np.ndarray, bins: int = 15) -> float:
    """Top-label ECE for a k-way head."""
    probs, y = np.asarray(probs, float), np.asarray(y, int)
    conf = probs.max(axis=1)
    correct = (probs.argmax(axis=1) == y).astype(float)
    edges = np.linspace(0.0, 1.0, bins + 1)
    idx = np.clip(np.digitize(conf, edges[1:-1]), 0, bins - 1)
    total = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            total += m.mean() * abs(conf[m].mean() - correct[m].mean())
    return float(total)


def brier(p: np.ndarray, y: np.ndarray) -> float:
    return float(np.mean((np.asarray(p, float) - np.asarray(y, float)) ** 2))


def auroc(p: np.ndarray, y: np.ndarray) -> float:
    """Area under the ROC curve (rank statistic, ties averaged)."""
    p, y = np.asarray(p, float), np.asarray(y, int)
    pos, neg = (y == 1).sum(), (y == 0).sum()
    if pos == 0 or neg == 0:
        return float("nan")
    order = np.argsort(p, kind="mergesort")
    ranks = np.empty(len(p))
    sp = p[order]
    i = 0
    while i < len(sp):
        j = i
        while j + 1 < len(sp) and sp[j + 1] == sp[i]:
            j += 1
        ranks[order[i : j + 1]] = (i + j) / 2 + 1
        i = j + 1
    return float((ranks[y == 1].sum() - pos * (pos + 1) / 2) / (pos * neg))


def recall_at_fpr(p: np.ndarray, y: np.ndarray, fpr: float = 0.001) -> tuple[float, float, int]:
    """Recall at the strictest threshold that keeps false positives within ``fpr``.

    Returns (recall, threshold, false_positives). A request is flagged when its score is
    strictly above the threshold, so ties never push the FPR over the limit.
    """
    p, y = np.asarray(p, float), np.asarray(y, int)
    neg = np.sort(p[y == 0])[::-1]
    allowed = math.floor(fpr * len(neg))
    threshold = float(neg[allowed]) if allowed < len(neg) else -1.0
    flagged = p > threshold
    fp = int((flagged & (y == 0)).sum())
    recall = float((flagged & (y == 1)).sum() / max((y == 1).sum(), 1))
    return recall, threshold, fp


def write_calibration(path: Path, version: str, heads: dict[str, dict]) -> None:
    """Writes ``calibration.json`` in the format ``merlon-judge`` reads."""
    path.write_text(json.dumps({"version": version, "heads": heads}, indent=2) + "\n")
