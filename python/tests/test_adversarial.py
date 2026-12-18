# SPDX-License-Identifier: Apache-2.0
"""Adversarial rewrites on bodies real traffic has but our generators do not."""

from merlon_train import adversarial


def test_json_array_bodies_are_left_alone_not_crashed_on() -> None:
    req = {
        "method": "POST",
        "target": "/events",
        "headers": [["content-type", "application/json"]],
        "body": '[{"a": 1}, {"b": 2}]',
    }
    for variant in adversarial.VARIANTS:
        adversarial.mutate(req, variant)  # must not raise


def test_training_truncation_uses_varied_filler_disjoint_from_gate_sentence():
    import random

    from merlon_train.adversarial import BENIGN_SENTENCE, mutate
    from merlon_train.augment import TRAIN_TEXTS

    req = {"method": "GET", "target": "/s?q=../../etc/passwd", "headers": [], "body": ""}
    outs = set()
    for seed in range(20):
        rng = random.Random(seed)  # noqa: S311
        out = mutate(req, "truncation", rng.choice(TRAIN_TEXTS), rng)
        assert out is not None
        q = out["target"]
        assert "etc" in q  # payload survives (possibly percent-encoded)
        assert BENIGN_SENTENCE not in q
        outs.add(q)
    assert len(outs) > 10
