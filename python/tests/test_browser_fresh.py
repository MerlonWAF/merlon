# SPDX-License-Identifier: Apache-2.0
"""Tests for the fresh browser test set (merlon_train.browser_fresh, ADR 0034)."""

import re
from collections import Counter

import numpy as np

from merlon_train import browser_eval, browser_fresh, clients, synthetic

# The judged set, fixed before m14's training started (ADR 0034). A change to the generator
# that changes the rows must not go unnoticed: it would let the test be tuned to a model.
JUDGED_DIGEST = "5f027498b30599ed67fba938630d1cfea548a9170e9f7892103d1d062bf2fc79"


def test_judged_set_is_unchanged():
    assert browser_fresh.digest(browser_fresh.build()) == JUDGED_DIGEST


def test_rows_are_benign_and_every_kind_and_browser_is_well_covered():
    rows = browser_fresh.build()
    assert len(rows) == browser_fresh.N
    assert all(r["malicious"] == 0 and r["category"] == "none" for r in rows)
    kinds = Counter(r["meta"]["kind"] for r in rows)
    browsers = Counter(r["meta"]["browser"] for r in rows)
    sites = Counter(r["meta"]["site"] for r in rows)
    assert set(kinds) == set(browser_fresh.KINDS)
    assert set(browsers) == set(browser_fresh.FAMILIES)
    assert set(sites) == set(browser_fresh.SITES)
    assert min(kinds.values()) > 550
    assert min(browsers.values()) > 550


def test_sensitive_kinds_carry_a_route():
    for r in browser_fresh.build(2000, seed=3):
        req, kind = r["request"], r["meta"]["kind"]
        sensitive = kind in {
            "sign_in_page",
            "sign_in",
            "sign_up",
            "password_reset",
            "checkout",
            "account",
        }
        assert bool(req.get("sensitive")) == sensitive
        assert ("route" in req) == sensitive


def test_vocabulary_is_separate_from_training_and_the_demo():
    rows = browser_fresh.build(3000, seed=5)
    hosts = {dict(r["request"]["headers"])["host"] for r in rows}
    assert not hosts & set(synthetic._HOSTS)
    demo = browser_eval._demo()
    assert not set(browser_fresh.SEARCH_TERMS) & set(demo.SEARCHES)
    for ua in {dict(r["request"]["headers"])["user-agent"] for r in rows}:
        for name, newest in (("Chrome", 151), ("Firefox", 147), ("Edg", 151), ("CriOS", 151)):
            m = re.search(rf"{name}/(\d+)", ua)
            if m and not ("SamsungBrowser" in ua and name == "Chrome"):
                assert int(m.group(1)) > newest, ua
    trained = {
        dict(r.request["headers"]).get("user-agent")
        for gen in (synthetic.generate, clients.generate)
        for r in gen(3000, split="train", seed=2)
    }
    assert not trained & {dict(r["request"]["headers"])["user-agent"] for r in rows}
    referers = {dict(r["request"]["headers"]).get("referer") for r in rows}
    assert not referers & set(synthetic._OTHER_SITES)


def test_evaluate_reports_by_site_too():
    rows = browser_fresh.build(4, seed=1)
    probs = np.array([0.1, 0.65, 0.85, 0.99])
    out = browser_eval.evaluate(probs, rows, gate_threshold=0.95, keys=("site",))
    assert out["all"] == {"n": 4, "gate": 0.25, "challenge": 0.5, "log": 0.75}
    assert sum(v["n"] for v in out["site"].values()) == 4
