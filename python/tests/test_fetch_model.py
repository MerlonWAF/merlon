# SPDX-License-Identifier: Apache-2.0
"""deploy/k8s/addons/model-pull/fetch-model.py against a local HTTP release (ADR 0027)."""

from __future__ import annotations

import functools
import hashlib
import importlib.util
import json
import shutil
import subprocess
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "deploy/k8s/addons/model-pull/fetch-model.py"
spec = importlib.util.spec_from_file_location("fetch_model", SCRIPT)
fm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fm)


class _Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def server(tmp_path: Path):
    root = tmp_path / "www"
    root.mkdir()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(_Quiet, directory=str(root)))
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield root, f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def release(root: Path, tag: str, version: str, *, extra_sums: str = "") -> str:
    """Write a fake release under root/tag and return its SHA256SUMS text."""
    d = root / tag
    d.mkdir()
    files = {
        "model.onnx": f"onnx bytes for {version}".encode(),
        "tokenizer.json": b'{"tok": 1}',
        "calibration.json": b'{"temperature": 1.2}',
        "card.json": json.dumps({"version": version, "licence": "Apache-2.0"}).encode(),
    }
    lines = []
    for name, data in files.items():
        (d / name).write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
    sums = "\n".join(lines) + "\n" + extra_sums
    (d / "SHA256SUMS").write_text(sums)
    return sums


def registry(tmp_path: Path) -> Path:
    d = tmp_path / "models"
    d.mkdir()
    return d


def leftovers(dest: Path) -> list[str]:
    return [p.name for p in dest.iterdir() if p.name.startswith(".")]


def test_installs_and_switches_current(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    dest = registry(tmp_path)
    out = fm.fetch(f"{base}/v1/", dest, allow_http=True, allow_unsigned=True)
    assert out == {"version": "m1", "status": "installed", "current": "m1"}
    assert (dest / "current").is_symlink()
    assert (dest / "current").readlink() == Path("m1")  # relative, so it works at any mount path
    assert (dest / "current" / "model.onnx").read_bytes() == b"onnx bytes for m1"
    assert oct((dest / "m1").stat().st_mode & 0o777) == "0o755"
    assert leftovers(dest) == []


def test_rerun_is_safe_and_new_version_switches(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    release(root, "v2", "m2")
    dest = registry(tmp_path)
    fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True)
    again = fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True)
    assert again["status"] == "already present"
    fm.fetch(f"{base}/v2", dest, allow_http=True, allow_unsigned=True)
    assert (dest / "current").readlink() == Path("m2")
    assert (dest / "m1").is_dir()  # older versions stay, so rolling back is a switch
    assert leftovers(dest) == []


def test_no_switch_keeps_current(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    release(root, "v2", "m2")
    dest = registry(tmp_path)
    fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True)
    out = fm.fetch(f"{base}/v2", dest, allow_http=True, allow_unsigned=True, switch=False)
    assert out["current"] is None
    assert (dest / "current").readlink() == Path("m1")
    assert (dest / "m2").is_dir()


def test_hash_mismatch_is_rejected_and_leaves_nothing(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    (root / "v1" / "model.onnx").write_bytes(b"tampered")
    dest = registry(tmp_path)
    with pytest.raises(fm.FetchError, match=r"model\.onnx: SHA-256"):
        fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True)
    assert list(dest.iterdir()) == []


def test_failed_pull_keeps_the_previous_current(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    release(root, "v2", "m2")
    (root / "v2" / "tokenizer.json").write_bytes(b"tampered")
    dest = registry(tmp_path)
    fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True)
    with pytest.raises(fm.FetchError):
        fm.fetch(f"{base}/v2", dest, allow_http=True, allow_unsigned=True)
    assert (dest / "current").readlink() == Path("m1")
    assert not (dest / "m2").exists()
    assert leftovers(dest) == []


def test_sums_must_list_every_file(server, tmp_path):
    root, base = server
    sums = release(root, "v1", "m1")
    kept = [line for line in sums.splitlines() if not line.endswith("calibration.json")]
    (root / "v1" / "SHA256SUMS").write_text("\n".join(kept) + "\n")
    with pytest.raises(fm.FetchError, match=r"does not list calibration\.json"):
        fm.fetch(f"{base}/v1", registry(tmp_path), allow_http=True, allow_unsigned=True)


def test_other_names_in_sums_are_ignored(server, tmp_path):
    root, base = server
    release(
        root, "v1", "m1", extra_sums=f"{'0' * 64}  ../../etc/passwd\n{'1' * 64}  merlon-linux\n"
    )
    dest = registry(tmp_path)
    assert (
        fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True)["status"] == "installed"
    )
    assert sorted(p.name for p in (dest / "m1").iterdir()) == sorted(fm.FILES)


def test_pinned_sums_hash(server, tmp_path):
    root, base = server
    sums = release(root, "v1", "m1")
    good = hashlib.sha256(sums.encode()).hexdigest()
    with pytest.raises(fm.FetchError, match="does not match the pinned"):
        fm.fetch(
            f"{base}/v1",
            registry(tmp_path),
            allow_http=True,
            allow_unsigned=True,
            sums_sha256="ab" * 32,
        )
    dest = tmp_path / "pinned"
    dest.mkdir()
    assert (
        fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True, sums_sha256=good)[
            "version"
        ]
        == "m1"
    )


def test_http_needs_allow_http(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    with pytest.raises(fm.FetchError, match="non-HTTPS"):
        fm.fetch(f"{base}/v1", registry(tmp_path), allow_unsigned=True)


def test_refuses_to_replace_a_real_current_directory(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    dest = registry(tmp_path)
    (dest / "current").mkdir()
    with pytest.raises(fm.FetchError, match="not a symlink"):
        fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True)
    assert (dest / "current").is_dir() and not (dest / "current").is_symlink()


def test_existing_version_with_different_files_is_an_error(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    dest = registry(tmp_path)
    (dest / "m1").mkdir()
    (dest / "m1" / "model.onnx").write_bytes(b"something else")
    with pytest.raises(fm.FetchError, match="already exists with different files"):
        fm.fetch(f"{base}/v1", dest, allow_http=True, allow_unsigned=True)


@pytest.mark.parametrize("version", ["current", "../x", "", "a/b", ".hidden"])
def test_unusable_card_version_is_rejected(server, tmp_path, version):
    root, base = server
    release(root, "v1", version if version else "placeholder")
    if not version:
        card = root / "v1" / "card.json"
        card.write_text(json.dumps({"licence": "Apache-2.0"}))
        sums = (root / "v1" / "SHA256SUMS").read_text().splitlines()
        digest = hashlib.sha256(card.read_bytes()).hexdigest()
        sums = [f"{digest}  card.json" if s.endswith("card.json") else s for s in sums]
        (root / "v1" / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    with pytest.raises(fm.FetchError, match="no usable version"):
        fm.fetch(f"{base}/v1", registry(tmp_path), allow_http=True, allow_unsigned=True)


def test_cli_reports_success_and_failure(server, tmp_path, capsys):
    root, base = server
    release(root, "v1", "m1")
    dest = registry(tmp_path)
    assert (
        fm.main(
            [
                "--url",
                f"{base}/v1/",
                "--dest",
                str(dest),
                "--allow-http",
                "--allow-unsigned",
                "--sums-sha256",
                "",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["version"] == "m1"
    assert (
        fm.main(
            ["--url", f"{base}/missing/", "--dest", str(dest), "--allow-http", "--allow-unsigned"]
        )
        == 1
    )
    assert "fetch-model:" in capsys.readouterr().err


# --- signatures (ADR 0027 follow-up) ---------------------------------------------------------

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)  # noqa: S603, S607


def keypair(d: Path, name: str, algorithm: str = "ed25519") -> tuple[Path, Path]:
    private, public = d / f"{name}.pem", d / f"{name}.pub"
    openssl("genpkey", "-algorithm", algorithm, "-out", str(private))
    openssl("pkey", "-in", str(private), "-pubout", "-out", str(public))
    return private, public


def sign(release_dir: Path, private: Path) -> None:
    openssl(
        "pkeyutl",
        "-sign",
        "-inkey",
        str(private),
        "-rawin",
        "-in",
        str(release_dir / "SHA256SUMS"),
        "-out",
        str(release_dir / "SHA256SUMS.sig"),
    )


@needs_openssl
def test_signed_release_is_accepted(server, tmp_path):
    root, base = server
    private, public = keypair(tmp_path, "release")
    release(root, "v1", "m1")
    sign(root / "v1", private)
    out = fm.fetch(f"{base}/v1/", registry(tmp_path), allow_http=True, public_key=public)
    assert out["status"] == "installed"


def test_unsigned_pull_needs_an_explicit_flag(server, tmp_path):
    root, base = server
    release(root, "v1", "m1")
    with pytest.raises(fm.FetchError, match="refusing an unsigned model"):
        fm.fetch(f"{base}/v1/", registry(tmp_path), allow_http=True)


@needs_openssl
def test_missing_signature_is_refused(server, tmp_path):
    root, base = server
    _, public = keypair(tmp_path, "release")
    release(root, "v1", "m1")
    dest = registry(tmp_path)
    with pytest.raises(OSError):  # 404 for SHA256SUMS.sig
        fm.fetch(f"{base}/v1/", dest, allow_http=True, public_key=public)
    assert not (dest / "current").exists()


@needs_openssl
def test_swapped_files_and_sums_fail_the_signature(server, tmp_path):
    # An attacker who controls the release replaces a file and SHA256SUMS together: the hashes
    # agree, but the signature over SHA256SUMS no longer does.
    root, base = server
    private, public = keypair(tmp_path, "release")
    release(root, "v1", "m1")
    sign(root / "v1", private)
    evil = b"evil onnx bytes"
    (root / "v1" / "model.onnx").write_bytes(evil)
    lines = (root / "v1" / "SHA256SUMS").read_text().splitlines()
    digest = hashlib.sha256(evil).hexdigest()
    lines = [f"{digest}  model.onnx" if x.endswith("model.onnx") else x for x in lines]
    (root / "v1" / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    dest = registry(tmp_path)
    with pytest.raises(fm.FetchError, match="not a valid signature"):
        fm.fetch(f"{base}/v1/", dest, allow_http=True, public_key=public)
    assert list(dest.iterdir()) == []


@needs_openssl
def test_a_signature_by_another_key_is_refused(server, tmp_path):
    root, base = server
    other, _ = keypair(tmp_path, "other")
    _, public = keypair(tmp_path, "release")
    release(root, "v1", "m1")
    sign(root / "v1", other)
    with pytest.raises(fm.FetchError, match="not a valid signature"):
        fm.fetch(f"{base}/v1/", registry(tmp_path), allow_http=True, public_key=public)


@needs_openssl
def test_only_ed25519_keys_are_accepted(server, tmp_path):
    root, base = server
    _, rsa_public = keypair(tmp_path, "rsa", algorithm="rsa")
    release(root, "v1", "m1")
    dest = registry(tmp_path)
    for key, message in [
        (rsa_public, "not an Ed25519 public key"),
        (tmp_path / "none.pub", "does not exist"),
    ]:
        with pytest.raises(fm.FetchError, match=message):
            fm.fetch(f"{base}/v1/", dest, allow_http=True, public_key=key)


@needs_openssl
def test_cli_checks_the_signature(server, tmp_path, capsys):
    root, base = server
    private, public = keypair(tmp_path, "release")
    release(root, "v1", "m1")
    sign(root / "v1", private)
    args = ["--url", f"{base}/v1/", "--dest", str(registry(tmp_path)), "--allow-http"]
    assert fm.main([*args, "--public-key", str(public)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "installed"
