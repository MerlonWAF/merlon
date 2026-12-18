# SPDX-License-Identifier: Apache-2.0
"""merlon_train.relicense: rewrites only the card's licence, so publish accepts the model."""

from __future__ import annotations

import json

import pytest

from merlon_train import licence, relicense


def card(tmp_path, **extra):
    c = {
        "version": "m1",
        "base_model": {"name": "answerdotai/ModernBERT-base", "licence": "Apache-2.0"},
        "licence": licence.PROPRIETARY,
        "training_data_terms": "old note",
        "max_len": 1024,
        **extra,
    }
    (tmp_path / "card.json").write_text(json.dumps(c, indent=2) + "\n")
    (tmp_path / "model.onnx").write_bytes(b"weights")
    return c


def test_sets_apache_and_keeps_everything_else(tmp_path):
    before = card(tmp_path)
    assert relicense.relicense(tmp_path, licence.APACHE) == (licence.PROPRIETARY, licence.APACHE)
    after = json.loads((tmp_path / "card.json").read_text())
    assert after["licence"] == licence.APACHE
    assert after["base_model"] == before["base_model"]  # upstream keeps its own licence
    assert "training_data_terms" not in after
    assert list(after) == ["version", "base_model", "licence", "max_len"]
    assert (tmp_path / "model.onnx").read_bytes() == b"weights"
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".card.")] == []


def test_refuses_unknown_licence_and_non_cards(tmp_path):
    card(tmp_path)
    with pytest.raises(ValueError):
        relicense.relicense(tmp_path, "MIT")
    (tmp_path / "card.json").write_text("{}")
    with pytest.raises(ValueError):
        relicense.relicense(tmp_path, licence.APACHE)


def test_cli(tmp_path, capsys):
    card(tmp_path)
    assert relicense.main(["--model", str(tmp_path), "--licence", "Apache-2.0"]) == 0
    assert "LicenseRef-Proprietary -> Apache-2.0" in capsys.readouterr().out
    assert relicense.main(["--model", str(tmp_path / "missing"), "--licence", "Apache-2.0"]) == 1
