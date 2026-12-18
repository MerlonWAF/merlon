# SPDX-License-Identifier: Apache-2.0
"""Tests for the browser false-positive test set (merlon_train.browser_eval, ADR 0033)."""

import numpy as np

from merlon_train import browser_eval, synthetic


def test_rows_are_benign_browser_traffic_with_sign_ins():
    rows = browser_eval.build(800, seed=1)
    assert len(rows) == 800
    assert all(r["malicious"] == 0 and r["category"] == "none" for r in rows)
    kinds = {r["meta"]["kind"] for r in rows}
    assert {"login_post", "login_page", "search", "checkout"} <= kinds
    posts = [r for r in rows if r["meta"]["kind"] == "login_post"]
    assert len(posts) > 200
    assert all(r["request"]["sensitive"] and r["request"]["route"] == "/login" for r in posts)
    assert {r["meta"]["browser"] for r in rows} >= {"linux-firefox", "iphone-safari"}


def test_same_seed_same_rows():
    assert browser_eval.build(50, seed=4) == browser_eval.build(50, seed=4)


def test_browser_strings_never_appear_in_training_data():
    demo_uas = set(browser_eval._demo().USER_AGENTS)
    rows = synthetic.generate(3000, split="train", seed=2)
    seen = {dict(r.request["headers"]).get("user-agent") for r in rows}
    assert not demo_uas & seen


def test_evaluate_counts_each_threshold():
    rows = browser_eval.build(4, seed=1)
    probs = np.array([0.1, 0.65, 0.85, 0.99])
    out = browser_eval.evaluate(probs, rows, gate_threshold=0.95)
    assert out["all"] == {"n": 4, "gate": 0.25, "challenge": 0.5, "log": 0.75}
