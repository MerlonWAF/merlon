# SPDX-License-Identifier: Apache-2.0
"""Tests for scoring outside labelled sets (merlon_train.outside, ADR 0034)."""

import json
from pathlib import Path

import numpy as np

from merlon_train import outside

PAIRS = [
    ("GET /shop?q=red+shoes HTTP/1.1\nHost: a.example\nUser-Agent: x\n\n", "benign"),
    ("POST /login HTTP/1.1\nHost: a.example\nContent-Type: application/json\n\n{}", "benign"),
    ("GET /item?id=1%27%20OR%201=1-- HTTP/1.1\nHost: a.example\n\n", "malicious"),
    ("GET /x HTTP/1.1\nHost: a.example\n\n", "unknown"),
]


def test_rows_from_pairs_parse_requests_and_skip_unknown_labels():
    rows = outside.rows_from_pairs(PAIRS, "ai_waf")
    assert [r["malicious"] for r in rows] == [0, 0, 1]
    assert rows[1]["request"]["method"] == "POST"
    assert rows[1]["request"]["body"] == "{}"
    assert rows[0]["request"]["target"] == "/shop?q=red+shoes"
    assert dict(rows[0]["request"]["headers"])["host"] == "a.example"


def test_summarise_reports_false_positives_and_recall_by_method():
    rows = outside.rows_from_pairs(PAIRS, "ai_waf")
    out = outside.summarise(np.array([0.1, 0.85, 0.99]), rows, gate_threshold=0.9)
    assert out["all"]["benign"]["n"] == 2
    assert out["all"]["benign"]["false_positive_rate"] == {
        "gate": 0.0,
        "challenge": 0.5,
        "log": 0.5,
    }
    assert out["all"]["malicious"]["recall"] == {"gate": 1.0, "challenge": 1.0, "log": 1.0}
    assert out["method"]["POST"]["benign"]["n"] == 1
    assert out["method"]["POST"]["malicious"] == {"n": 0}


def test_overlap_finds_exact_states_in_train_and_val(tmp_path: Path):
    for split, states in (("train", ["a", "b"]), ("val", ["c"]), ("test", ["d"])):
        (tmp_path / f"{split}.jsonl").write_text(
            "".join(json.dumps({"state": s}) + "\n" for s in states)
        )
    assert outside.overlap(["b", "c", "d", "e", "b"], tmp_path) == {0, 1, 4}
