# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import numpy as np
import pytest

from merlon_train import calibration as c


def test_temperature_scaling_matches_rust_semantics() -> None:
    # Rust: softmax(ln p / T). For p=0.99, T=2: sigmoid(logit(0.99)/2).
    p = np.array([0.99])
    expected = 1 / (1 + np.exp(-np.log(0.99 / 0.01) / 2))
    assert c.apply_temperature_binary(p, 2.0)[0] == pytest.approx(expected)
    probs = np.array([[0.99, 0.01]])
    assert c.apply_temperature_multiclass(probs, 2.0)[0, 0] == pytest.approx(expected, rel=1e-6)


def test_fit_recovers_overconfidence() -> None:
    rng = np.random.default_rng(0)
    true_p = rng.uniform(0.02, 0.98, 20000)
    y = (rng.uniform(size=true_p.size) < true_p).astype(int)
    overconfident = c.apply_temperature_binary(true_p, 0.4)  # sharpened
    t = c.fit_temperature_binary(overconfident, y)
    assert t == pytest.approx(1 / 0.4, rel=0.1)
    assert c.ece(c.apply_temperature_binary(overconfident, t), y) < c.ece(overconfident, y)


def test_ece_perfect_and_bad() -> None:
    y = np.array([0, 0, 1, 1])
    assert c.ece(np.array([0.0, 0.0, 1.0, 1.0]), y) == pytest.approx(0.0)
    assert c.ece(np.array([1.0, 1.0, 0.0, 0.0]), y) == pytest.approx(1.0)


def test_auroc_and_ties() -> None:
    y = np.array([0, 0, 1, 1])
    assert c.auroc(np.array([0.1, 0.2, 0.8, 0.9]), y) == pytest.approx(1.0)
    assert c.auroc(np.array([0.5, 0.5, 0.5, 0.5]), y) == pytest.approx(0.5)


def test_recall_at_fpr_never_exceeds_the_fpr() -> None:
    rng = np.random.default_rng(1)
    neg = rng.uniform(0, 0.6, 5000)
    pos = rng.uniform(0.3, 1.0, 1000)
    p = np.concatenate([neg, pos])
    y = np.concatenate([np.zeros(5000), np.ones(1000)]).astype(int)
    recall, _, fp = c.recall_at_fpr(p, y, 0.001)
    assert fp <= 5
    assert 0.0 < recall < 1.0
    # All-tied scores: nothing may be flagged without exceeding the FPR.
    r, _, fp = c.recall_at_fpr(np.full(2000, 0.5), np.array([0, 1] * 1000), 0.001)
    assert fp <= 1 and r == 0.0


def test_write_calibration_roundtrip(tmp_path) -> None:
    f = tmp_path / "calibration.json"
    c.write_calibration(f, "ts-test", {"malicious": {"temperature": 1.5}})
    assert '"version": "ts-test"' in f.read_text()
