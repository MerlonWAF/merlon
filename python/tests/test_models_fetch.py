# SPDX-License-Identifier: Apache-2.0
"""python/models/fetch.py: pinned checkpoint revisions (no network: the Hub calls are faked)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "models" / "fetch.py"
spec = importlib.util.spec_from_file_location("models_fetch", SCRIPT)
mf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mf)

SHA = "4d97aac55f30519d9a992818523e81cd33eedc94"


def test_revisions_are_split_from_the_model_id():
    assert mf.split_revision("org/name") == ("org/name", None)
    assert mf.split_revision(f"org/name@{SHA[:8]}") == ("org/name", SHA[:8])
    for bad in ["", "name", "@abc", "org/name@"]:
        with pytest.raises(SystemExit):
            mf.split_revision(bad)


def fake_hub(monkeypatch, sha: str) -> list[str]:
    """Answers listings with one file at `sha`; returns the URLs asked for."""
    asked: list[str] = []

    def curl(url: str, out: Path | None = None) -> bytes:
        asked.append(url)
        if out is not None:
            out.write_bytes(b"weights")
            return b""
        return json.dumps({"sha": sha, "siblings": [{"rfilename": "model.safetensors"}]}).encode()

    monkeypatch.setattr(mf, "_curl", curl)
    return asked


def test_a_pinned_revision_is_downloaded_from_that_revision(tmp_path, monkeypatch):
    asked = fake_hub(monkeypatch, SHA)
    path, sha = mf.fetch("org/name", tmp_path, SHA[:8])
    assert sha == SHA
    assert asked[0].endswith(f"/api/models/org/name/revision/{SHA[:8]}")
    assert asked[1].endswith(f"/org/name/resolve/{SHA}/model.safetensors")
    assert (path / "model.safetensors").read_bytes() == b"weights"


def test_a_different_revision_from_the_hub_is_refused(tmp_path, monkeypatch):
    fake_hub(monkeypatch, "ffff" + SHA[4:])
    with pytest.raises(SystemExit, match="asked for revision"):
        mf.fetch("org/name", tmp_path, SHA[:8])
