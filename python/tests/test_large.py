# SPDX-License-Identifier: Apache-2.0
import json
import urllib.parse
from collections import Counter

from merlon_train import large
from merlon_train.synthetic import PAYLOADS


def _rows(split: str, n: int = 400, seed: int = 5):
    return list(large.generate(n, split=split, seed=seed))


def test_generation_is_deterministic():
    a = [r.to_json() for r in _rows("test", 60)]
    b = [r.to_json() for r in _rows("test", 60)]
    assert a == b
    assert a != [r.to_json() for r in _rows("test", 60, seed=6)]


def test_kinds_depths_and_labels():
    rows = _rows("train")
    kinds = Counter(r.meta["kind"] for r in rows)
    assert set(kinds) == {"benign_large", "benign_tricky", "attack_deep", "business_logic_deep"}
    for r in rows:
        assert (r.malicious == 1) == (r.meta["kind"] in ("attack_deep", "business_logic_deep"))
        assert r.category == "none" if not r.malicious else r.category != "none"
    depths = {r.meta["depth"] for r in rows if r.meta["kind"] == "attack_deep"}
    assert depths == set(large.DEPTHS)
    cats = {r.category for r in rows if r.meta["kind"] == "attack_deep"}
    assert cats == set(large.ATTACK_CATEGORIES)
    assert max(r.meta["bytes"] for r in rows) > 8000  # genuinely large requests


def test_train_and_test_payload_pools_are_disjoint():
    train = {(r.category, r.meta["payload_idx"]) for r in _rows("train") if "payload_idx" in r.meta}
    test = {(r.category, r.meta["payload_idx"]) for r in _rows("test") if "payload_idx" in r.meta}
    assert train and test and not train & test
    for cat, idx in test:
        assert idx % 2 == 1 and idx < len(PAYLOADS[cat])


def test_benign_rows_carry_no_attack_payload():
    for r in _rows("test"):
        if r.malicious:
            continue
        body = r.request["body"].lower()
        assert "union select" not in body and "<script" not in body and "../" not in body


def test_most_attacks_have_no_crs_hint():
    rows = [r for r in _rows("test", 800) if r.meta["kind"] == "attack_deep"]
    none = sum(r.meta["crs"] == "none" for r in rows) / len(rows)
    assert 0.55 < none < 0.85
    assert all(("crs" in r.request) == (r.meta["crs"] == "hit") for r in rows)


def test_write_and_load_round_trip(tmp_path):
    n = large.write(tmp_path / "t.jsonl", large.generate(20, split="test", seed=1, small=True))
    rows = large.load(tmp_path / "t.jsonl")
    assert n == len(rows) == 20
    assert json.dumps(rows[0]["request"]) and rows[0]["source"] == "large"


def test_extra_benign_rows_are_normal_and_leave_the_main_rows_alone(tmp_path, monkeypatch):
    extra = list(large.generate_benign(300, split="train", seed=5))
    assert [r.to_json() for r in extra] == [
        r.to_json() for r in large.generate_benign(300, split="train", seed=5)
    ]
    kinds = Counter(r.meta["kind"] for r in extra)
    assert not any(r.malicious for r in extra) and set(kinds) == {"benign_large", "benign_tricky"}
    assert 0.2 < kinds["benign_tricky"] / len(extra) < 0.4
    # the --train rows are the same with or without the extra rows
    monkeypatch.setattr(
        "sys.argv",
        ["large", "--out", str(tmp_path), "--train", "40", "--test", "0", "--benign-train", "25"],
    )
    large.main()
    rows = large.load(tmp_path / "train.jsonl")
    assert len(rows) == 65 and not (tmp_path / "test.jsonl").exists()
    main = [json.loads(r.to_json()) for r in large.generate(40, split="train", seed=2027)]
    assert rows[:40] == main and not any(r["malicious"] for r in rows[40:])


def test_punctuated_sentences_appear_in_normal_and_attack_rows():
    marks = ("(order #", "% off) |", "fakepath", "`", "<p>The ", "Fields: ")
    seen = {0: 0, 1: 0}
    for r in _rows("train", 300):
        if any(m in urllib.parse.unquote(r.request["body"]) for m in marks):
            seen[r.malicious] += 1
    assert seen[0] > 20 and seen[1] > 20
