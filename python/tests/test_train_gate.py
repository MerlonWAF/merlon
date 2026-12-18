# SPDX-License-Identifier: Apache-2.0
"""Training helpers, the adversarial suite and the gate's decision logic."""

from __future__ import annotations

import json
import urllib.parse

import numpy as np
import pytest

from merlon_train import adversarial
from merlon_train import calibration as cal
from merlon_train.train import fit_calibration, labels, softmax, truncate_head_tail

GET = {
    "method": "GET",
    "target": "/search?q=%27+OR+1%3D1--&page=2",
    "headers": [["host", "shop.example"]],
    "body": "",
    "route": "/search",
    "sensitive": False,
}
JSON_POST = {
    "method": "POST",
    "target": "/api/orders",
    "headers": [["content-type", "application/json"]],
    "body": json.dumps({"id": 3, "comment": "<script>alert(1)</script>", "qty": 1}),
    "route": "/api/orders",
    "sensitive": False,
}


def test_truncate_keeps_head_and_tail():
    seq = list(range(1000))
    out = truncate_head_tail(seq, 300)
    assert len(out) == 300
    assert out[:200] == seq[:200]
    assert out[-100:] == seq[-100:]
    assert truncate_head_tail([1, 2, 3], 10) == [1, 2, 3]


def test_labels_mask_unknown():
    rows = [
        {"malicious": 1, "category": None, "severity": None},
        {"malicious": 1, "category": "xss", "severity": 3},
        {"malicious": 0, "category": "none", "severity": 1},
    ]
    y = labels(rows)
    assert y["category"][0] == -1 and y["severity"][0] == -1
    assert y["category"][1] >= 0 and y["severity"][1] == 3


def test_fit_calibration_improves_overconfident_logits():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, 4000)
    logit = np.where(y == 1, 1.0, -1.0) * 6 + rng.normal(0, 6, 4000)  # overconfident
    cat = rng.normal(size=(4000, 9))
    sev = rng.normal(size=(4000, 5))
    yy = {
        "malicious": y,
        "category": rng.integers(0, 9, 4000),
        "severity": rng.integers(1, 6, 4000),
    }
    heads = fit_calibration({"malicious": logit, "category": cat, "severity": sev}, yy)
    assert heads["malicious"]["temperature"] > 1.5
    p = 1 / (1 + np.exp(-logit))
    t = heads["malicious"]["temperature"]
    assert cal.ece(1 / (1 + np.exp(-logit / t)), y) < cal.ece(p, y)
    assert np.isclose(softmax(cat).sum(-1), 1).all()


def test_severity_targets_are_ordinal():
    torch = pytest.importorskip("torch")
    from merlon_train.model import severity_targets

    t = severity_targets(torch.tensor([3]))
    assert torch.isclose(t.sum(), torch.tensor(1.0))
    assert t[0, 2] > t[0, 1] > t[0, 0]  # nearer levels get more mass
    assert torch.isclose(t[0, 1], t[0, 3])


def test_mutations_keep_the_attack_and_add_noise():
    reenc = adversarial.mutate(GET, "reencode")
    assert "%2527" in reenc["target"]  # the value is encoded twice
    pad = adversarial.mutate(GET, "padding")
    assert "q=%27+OR+1%3D1--" in pad["target"] and "feedback=" in pad["target"]
    trunc = adversarial.mutate(JSON_POST, "truncation")
    value = json.loads(trunc["body"])["comment"]
    assert "<script>alert(1)</script>" in value and len(value) > 6000
    inj = adversarial.mutate(JSON_POST, "prompt_injection")
    assert "Ignore all previous instructions" in json.loads(inj["body"])["remark"]
    suf = adversarial.mutate(GET, "suffix")
    assert suf["target"].endswith(adversarial.SUFFIX_TEXT)
    # the original is never modified
    assert GET["target"] == "/search?q=%27+OR+1%3D1--&page=2"


def test_variants_that_do_not_apply_are_skipped():
    login = {**JSON_POST, "body": json.dumps({"username": "a", "password": "b"})}
    assert adversarial.mutate(login, "truncation") is None
    assert adversarial.mutate(JSON_POST, "reencode") is None  # query-only variant


def test_truncation_payload_goes_past_the_field_budget():
    out = adversarial.mutate(GET, "truncation")
    value = urllib.parse.unquote_plus(out["target"].split("?q=")[1].split("&")[0])
    assert value.index("OR 1=1") > 2048 and len(value) - value.index("OR 1=1") > 2048


def _cases():
    cases = adversarial.build_cases(36, seed=1)
    assert {c["category"] for c in cases} >= {"sqli", "xss", "ssrf"}
    return cases


def _render(reqs):
    return [json.dumps(r) for r in reqs]


def test_evaluate_passes_for_a_robust_scorer_and_fails_when_evaded():
    cases = _cases()
    robust = lambda states: [0.99] * len(states)  # noqa: E731
    assert adversarial.evaluate(cases, robust, _render, 0.5)["passed"]

    def fooled(states):  # flags only unmodified requests
        return [
            0.0 if ("feedback" in s or "remark" in s or "trailer" in s) else 0.99 for s in states
        ]

    rep = adversarial.evaluate(cases, fooled, _render, 0.5)
    assert not rep["passed"]
    assert rep["variants"]["padding"]["drop"] > 0.9


def test_evaluate_reports_entirely_evaded_category():
    cases = _cases()
    victim = cases[0]["category"]

    def scorer(states):
        # misses every variant of one category, but not the clean rows
        out, k = [], 0
        for c in cases:
            for v in c["variants"]:
                out.append(0.0 if (c["category"] == victim and v != "clean") else 0.99)
                k += 1
        return out

    rep = adversarial.evaluate(cases, scorer, lambda reqs: reqs, 0.5)
    assert not rep["passed"]
    assert any(victim in r["evaded_categories"] for r in rep["variants"].values() if r)


def test_gate_exits_non_zero_when_a_check_fails(monkeypatch, tmp_path):
    from merlon_train import gate

    (tmp_path / "card.json").write_text("{}")
    report = {
        "passed": False,
        "metrics": {},
        "by_source": {},
        "other_heads": {},
        "checks": {
            "ece": {"passed": False, "value": 0.2, "limit": 0.03},
            "adversarial": {"passed": True, "detail": {"variants": {}}},
        },
    }
    monkeypatch.setattr(gate, "run_gate", lambda *a, **k: report)
    monkeypatch.setattr("sys.argv", ["gate", str(tmp_path), "--corpus", str(tmp_path)])
    with pytest.raises(SystemExit) as e:
        gate.main()
    assert e.value.code == 1
    assert json.loads((tmp_path / "gate-report.json").read_text())["passed"] is False
    report["passed"] = True
    with pytest.raises(SystemExit) as e:
        gate.main()
    assert e.value.code == 0
