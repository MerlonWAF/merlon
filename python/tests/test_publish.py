# SPDX-License-Identifier: Apache-2.0
"""merlon_train.publish: checks, signing and upload, with a fake `gh` (ADR 0027)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from merlon_train import publish as pub

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")

FILES = ("model.onnx", "tokenizer.json", "calibration.json", "card.json")


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)  # noqa: S603, S607


def keypair(d: Path, name: str) -> tuple[Path, Path]:
    private, public = d / f"{name}.pem", d / f"{name}.pub"
    openssl("genpkey", "-algorithm", "ed25519", "-out", str(private))
    openssl("pkey", "-in", str(private), "-pubout", "-out", str(public))
    return private, public


def model_dir(d: Path, *, version="m1", lic="Apache-2.0", passed=True, gate_model=None) -> Path:
    m = d / version
    m.mkdir()
    (m / "model.onnx").write_bytes(b"onnx " + version.encode())
    (m / "tokenizer.json").write_text("{}")
    (m / "calibration.json").write_text('{"temperature": 1.1}')
    (m / "card.json").write_text(json.dumps({"version": version, "licence": lic}))
    gate = {"model": gate_model or version, "passed": passed}
    (m / "gate-report.json").write_text(json.dumps(gate))
    return m


class FakeGh:
    """Stands in for `gh release view/upload/download` against a local directory."""

    def __init__(self, release: Path, exists: bool = True) -> None:
        self.release = release
        self.exists = exists
        self.calls: list[list[str]] = []
        self.real = pub._run

    def __call__(self, cmd, **kw):
        if cmd[0] != "gh":
            return self.real(cmd, **kw)
        self.calls.append(cmd)
        action = cmd[2]
        if not self.exists:
            return subprocess.CompletedProcess(cmd, 1, "", "release not found")
        if action == "view":
            assets = [{"name": p.name} for p in self.release.iterdir()]
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"assets": assets}), "")
        if action == "upload":
            for path in cmd[4:]:
                if path == "--repo":
                    break
                shutil.copy(path, self.release / Path(path).name)
            return subprocess.CompletedProcess(cmd, 0)
        if action == "download":
            dest = Path(cmd[cmd.index("--dir") + 1])
            for p in self.release.iterdir():
                shutil.copy(p, dest / p.name)
            return subprocess.CompletedProcess(cmd, 0)
        raise AssertionError(cmd)


@pytest.fixture(autouse=True)
def _temp_in_tmp_path(tmp_path, monkeypatch):
    # Staged and downloaded files go under pytest's temporary directory, not /tmp.
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))


@pytest.fixture
def keys(tmp_path):
    return keypair(tmp_path, "release")


@pytest.fixture
def gh(tmp_path, monkeypatch):
    release = tmp_path / "release"
    release.mkdir()
    fake = FakeGh(release)
    monkeypatch.setattr(pub, "_run", fake)
    return fake


def test_publishes_signed_files_that_the_pull_job_accepts(tmp_path, keys, gh):
    private, public = keys
    model = model_dir(tmp_path)
    out = pub.publish(model, "v1.0.0", private, public_key=public, repo="o/r")
    assert out["uploaded"] and out["version"] == "m1"
    assert list((tmp_path / "temp").iterdir()) == []  # nothing left behind after a publish
    names = sorted(p.name for p in gh.release.iterdir())
    assert names == sorted([*FILES, "SHA256SUMS", "SHA256SUMS.sig"])
    # The gate report and anything else in the model directory are not published.
    assert "gate-report.json" not in names
    # The uploaded release passes the same checks as the pull script.
    pull = pub._pull_module()
    pull.verify_signature(
        (gh.release / "SHA256SUMS").read_bytes(),
        (gh.release / "SHA256SUMS.sig").read_bytes(),
        public,
    )
    assert all("--repo" in c and "o/r" in c for c in gh.calls)


def test_dry_run_signs_but_uploads_nothing(tmp_path, keys, gh):
    private, public = keys
    out = pub.publish(model_dir(tmp_path), "v1.0.0", private, public_key=public, dry_run=True)
    assert not out["uploaded"]
    staged = Path(out["staged"])
    assert (staged / "SHA256SUMS").is_file() and (staged / "SHA256SUMS.sig").is_file()
    assert gh.calls == []


def test_a_private_key_that_does_not_match_the_public_key_is_caught(tmp_path, keys, gh):
    _, public = keys
    other, _ = keypair(tmp_path, "other")
    with pytest.raises(pub.PublishError, match="is this the private key"):
        pub.publish(model_dir(tmp_path), "v1.0.0", other, public_key=public)
    assert gh.calls == []


def test_existing_assets_are_never_replaced(tmp_path, keys, gh):
    private, public = keys
    (gh.release / "model.onnx").write_bytes(b"already there")
    with pytest.raises(pub.PublishError, match=r"already has model\.onnx"):
        pub.publish(model_dir(tmp_path), "v1.0.0", private, public_key=public)
    assert (gh.release / "model.onnx").read_bytes() == b"already there"


def test_a_missing_release_is_reported(tmp_path, keys, monkeypatch):
    private, public = keys
    monkeypatch.setattr(pub, "_run", FakeGh(tmp_path, exists=False))
    with pytest.raises(pub.PublishError, match="push the tag first"):
        pub.publish(model_dir(tmp_path), "v9.9.9", private, public_key=public)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"lic": "LicenseRef-Proprietary"}, "only Apache-2.0"),
        ({"passed": False}, "passing release gate"),
        ({"gate_model": "m0"}, "not for this model"),
        ({"version": "current"}, "no usable version"),
    ],
)
def test_models_that_must_not_be_published_are_refused(tmp_path, keys, gh, kwargs, message):
    private, public = keys
    with pytest.raises(pub.PublishError, match=message):
        pub.publish(model_dir(tmp_path, **kwargs), "v1.0.0", private, public_key=public)
    assert gh.calls == []


def test_missing_files_and_keys_are_reported(tmp_path, keys, gh):
    private, public = keys
    model = model_dir(tmp_path)
    (model / "tokenizer.json").unlink()
    with pytest.raises(pub.PublishError, match=r"missing tokenizer\.json"):
        pub.publish(model, "v1.0.0", private, public_key=public)
    with pytest.raises(pub.PublishError, match="create the signing key first"):
        pub.publish(model, "v1.0.0", private, public_key=tmp_path / "none.pub")


def test_cli(tmp_path, keys, gh, capsys):
    private, public = keys
    model = model_dir(tmp_path)
    args = ["--model", str(model), "--tag", "v1.0.0", "--key", str(private)]
    assert pub.main([*args, "--public-key", str(public), "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["uploaded"] is False
    assert pub.main([*args, "--public-key", str(tmp_path / "none.pub")]) == 1
    assert "publish:" in capsys.readouterr().err
