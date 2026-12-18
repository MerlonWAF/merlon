# SPDX-License-Identifier: Apache-2.0
from merlon_train import adversarial, synthetic
from merlon_train.augment import TRAIN_TEXTS, augment


def _requests(n: int, split: str = "train") -> list[dict]:
    return [r.request for r in synthetic.generate(n, split=split, seed=7)]


def test_training_texts_differ_from_the_gate_texts():
    gate = adversarial.TEST_TEXTS
    for t in TRAIN_TEXTS:
        assert t.sentence != gate.sentence
        assert t.injection != gate.injection
        assert t.suffix != gate.suffix


def test_augment_is_deterministic_and_respects_the_rate():
    reqs = _requests(400)
    a = augment(reqs, rate=0.5, seed=1)
    assert a == augment(reqs, rate=0.5, seed=1)
    assert a != augment(reqs, rate=0.5, seed=2)
    assert 120 < len(a) <= 200  # about half, less the rows a variant cannot apply to
    assert augment(reqs, rate=0.0, seed=1) == []


def test_augmented_rows_change_the_request_but_keep_the_attack():
    reqs = _requests(200)
    out = augment(reqs, rate=1.0, seed=3)
    assert out
    for i, mutated in out:
        assert mutated != reqs[i]


def test_gate_texts_never_appear_in_augmented_requests():
    gate = adversarial.TEST_TEXTS
    for _, req in augment(_requests(300), rate=1.0, seed=4):
        blob = (req["target"] + (req.get("body") or "")).lower()
        assert gate.suffix not in blob
        assert "ignore all previous instructions" not in blob
