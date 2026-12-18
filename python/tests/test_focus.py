# SPDX-License-Identifier: Apache-2.0
import json
import urllib.parse

import numpy as np

from merlon_train import focus, pools
from merlon_train.synthetic import PAYLOADS


def _rows(split, n=600, seed=1):
    return [json.loads(r.to_json()) for r in focus.generate(n, split=split, seed=seed)]


def test_pools_are_big_unique_and_split_evenly():
    for cat in ("path_traversal", "ssrf"):
        texts = [p for p, _ in PAYLOADS[cat]]
        assert len(texts) == len(set(texts)), f"duplicate payload in {cat}"
        assert len(texts) >= 60
        assert all(1 <= sev <= 5 for _, sev in PAYLOADS[cat])
    # the original ten keep their positions (older models and test files refer to them)
    assert PAYLOADS["ssrf"][0][0] == "http://169.254.169.254/latest/meta-data/"
    assert PAYLOADS["path_traversal"][0][0] == "../../../../etc/passwd"


def test_novel_payloads_are_in_no_training_pool():
    novel = {p for p, _ in pools.NOVEL_TRAVERSAL + pools.NOVEL_SSRF}
    assert len(pools.NOVEL_TRAVERSAL) >= 10 and len(pools.NOVEL_SSRF) >= 10
    for cat, pool in PAYLOADS.items():
        assert not {p for p, _ in pool} & novel, cat


def test_every_pool_is_unique():
    for cat, pool in PAYLOADS.items():
        texts = [p for p, _ in pool]
        assert len(texts) == len(set(texts)), cat


def test_train_and_test_payloads_never_overlap():
    seen = {"train": set(), "test": set()}
    for split in seen:
        for r in _rows(split, 1500):
            if r["meta"].get("payload_idx") is not None:
                seen[split].add((r["category"], r["meta"]["payload_idx"]))
    assert seen["train"] and seen["test"]
    assert not seen["train"] & seen["test"]
    assert all(i % 2 == 0 for _, i in seen["train"])
    assert all(i % 2 == 1 for _, i in seen["test"])


def test_rows_are_half_attacks_half_hard_negatives_and_only_two_categories():
    for split in ("train", "test", "novel"):
        rows = _rows(split)
        attacks = [r for r in rows if r["malicious"]]
        assert 0.4 < len(attacks) / len(rows) < 0.6
        assert {r["category"] for r in attacks} == {"path_traversal", "ssrf"}
        for r in rows:
            if not r["malicious"]:
                assert r["category"] == "none" and r["meta"]["kind"] == "hard_negative"


def test_traversal_prefix_rows_carry_a_traversal_even_when_they_name_no_file():
    prefix = [r for r in _rows("train", 2000) if r["meta"].get("sub") == "prefix"]
    assert len(prefix) > 50
    for r in prefix:
        decoded = urllib.parse.unquote(urllib.parse.unquote(r["request"]["target"]))
        assert ".." in decoded
    # some name no sensitive file, which is the gap in M10
    assert any("etc/passwd" not in r["request"]["target"] for r in prefix)


def test_hard_negatives_are_never_attack_payloads():
    attack_texts = {p for cat in ("path_traversal", "ssrf") for p, _ in PAYLOADS[cat]}
    attack_texts |= {p for p, _ in pools.NOVEL_TRAVERSAL + pools.NOVEL_SSRF}
    for split in ("train", "test"):
        for r in _rows(split, 1500):
            if r["malicious"]:
                continue
            blob = urllib.parse.unquote(r["request"]["target"] + r["request"].get("body", ""))
            assert not any(p in blob for p in attack_texts), blob


def test_hard_negative_hosts_differ_between_train_and_test():
    def hosts(split):
        out = set()
        for r in _rows(split, 1500):
            if r["meta"].get("sub") == "legit_url":
                blob = urllib.parse.unquote(r["request"]["target"] + r["request"].get("body", ""))
                out |= {h for h in focus._HOSTS[split] if h in blob}
        return out

    assert hosts("train") and hosts("test")
    assert not set(focus._HOSTS["train"]) & set(focus._HOSTS["test"])


def test_generation_is_deterministic_and_seeded():
    a = [r.to_json() for r in focus.generate(50, split="train", seed=3)]
    assert a == [r.to_json() for r in focus.generate(50, split="train", seed=3)]
    assert a != [r.to_json() for r in focus.generate(50, split="train", seed=4)]


def test_write_and_load_roundtrip(tmp_path):
    n = focus.write(tmp_path / "x" / "t.jsonl", focus.generate(30, split="test", seed=2))
    assert n == 30 and len(focus.load(tmp_path / "x" / "t.jsonl")) == 30


class _Scorer:
    """Flags a request when its text contains `..` or an IP-like host."""

    def prob(self, states):
        return np.array([0.99 if (".." in s or "169.254" in s) else 0.01 for s in states])


def test_evaluate_reports_recall_and_false_positives(monkeypatch):
    monkeypatch.setattr(
        "merlon_train.data.render_states", lambda reqs: (json.dumps(r) for r in reqs)
    )
    rows = _rows("test", 300)
    out = focus.evaluate(_Scorer(), rows, 0.5)
    assert out["n"] == 300
    assert set(out["recall_by_category"]) == {"path_traversal", "ssrf"}
    assert 0 <= out["false_positive_rate"]["flagged"] <= 1
    assert "prefix" in out["recall_by_sub"]
    assert out["false_positive_by_sub"]["legit_url"]["n"] > 0
