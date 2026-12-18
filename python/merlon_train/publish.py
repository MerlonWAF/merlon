# SPDX-License-Identifier: Apache-2.0
"""Publish a Community model version to a GitHub release, signed (ADR 0026, ADR 0027).

    python -m merlon_train.publish --model models/m12 --tag v0.2.0 --key ~/keys/model-signing.pem

The release must already exist (the release workflow creates it from the signed tag). Steps:

1. Check the model directory: the four files the proxy loads, a ``card.json`` version, the
   Apache-2.0 licence (only Community models are published here; docs/design.md section 12) and a
   passing ``gate-report.json`` for that version.
2. Write ``SHA256SUMS`` and sign it with the Ed25519 private key. ``openssl`` asks for its
   passphrase, or reads it from ``MERLON_SIGNING_PASS_FILE``. Then check the signature against
   the committed public key, so a wrong key is caught before anything is uploaded.
3. Upload the four files, ``SHA256SUMS`` and ``SHA256SUMS.sig`` with ``gh``, refusing to replace
   assets that are already there.
4. Download them back and check them the same way the pull Job does.

``--dry-run`` stops after step 2 and leaves the staged files for inspection.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from merlon_train import licence

REPO_ROOT = Path(__file__).resolve().parents[2]
PULL_SCRIPT = REPO_ROOT / "deploy/k8s/addons/model-pull/fetch-model.py"
PUBLIC_KEY = REPO_ROOT / "deploy/k8s/addons/model-pull/model-signing.pub"


class PublishError(Exception):
    pass


def _pull_module():
    """The pull script, so publishing checks exactly what the pull Job will check."""
    if not PULL_SCRIPT.is_file():
        raise PublishError(f"{PULL_SCRIPT} not found; run from a Merlon checkout")
    spec = importlib.util.spec_from_file_location("fetch_model", PULL_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, check=False, **kw)  # noqa: S603 (fixed commands, our own paths)
    except FileNotFoundError as e:
        raise PublishError(f"the {cmd[0]} command is needed") from e


def check_model(model: Path, files: tuple[str, ...], version_ok) -> str:
    """Return the model version, or raise if it must not be published."""
    missing = [f for f in files if not (model / f).is_file()]
    if missing:
        raise PublishError(f"{model} is missing {', '.join(missing)}")
    try:
        card = json.loads((model / "card.json").read_text(encoding="utf-8"))
    except ValueError as e:
        raise PublishError(f"card.json is not valid JSON: {e}") from e
    version = card.get("version")
    if not isinstance(version, str) or not version_ok(version) or version == "current":
        raise PublishError(f"card.json has no usable version (got {version!r})")
    if card.get("licence") != licence.APACHE:
        raise PublishError(
            f"card.json licence is {card.get('licence')!r}; only {licence.APACHE} (Community) "
            "models are published to the public release. Re-export with --licence "
            f"{licence.APACHE} if this model is meant for Community."
        )
    gate = model / "gate-report.json"
    try:
        report = json.loads(gate.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise PublishError(f"{gate} is missing or not valid JSON ({e})") from e
    if report.get("passed") is not True:
        raise PublishError(f"{gate} does not show a passing release gate")
    if report.get("model") != version:
        raise PublishError(
            f"{gate} is for {report.get('model')!r}, not for this model ({version!r})"
        )
    return version


def write_sums(model: Path, files: tuple[str, ...], out: Path) -> bytes:
    lines = []
    for name in files:
        h = hashlib.sha256()
        with open(model / name, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {name}\n")
    data = "".join(lines).encode()
    out.write_bytes(data)
    return data


def sign(sums: Path, private_key: Path, sig: Path) -> None:
    if not private_key.is_file():
        raise PublishError(f"private key {private_key} does not exist")
    # The passphrase comes from the terminal, or from a file for automation and tests.
    pass_file = os.environ.get("MERLON_SIGNING_PASS_FILE")
    passin = ["-passin", f"file:{pass_file}"] if pass_file else []
    out = _run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-inkey",
            str(private_key),
            *passin,
            "-rawin",
            "-in",
            str(sums),
            "-out",
            str(sig),
        ]
    )
    if out.returncode != 0:
        raise PublishError("signing failed (wrong passphrase, or not an Ed25519 private key?)")


def existing_assets(tag: str, repo: str | None) -> set[str]:
    cmd = ["gh", "release", "view", tag, "--json", "assets"]
    if repo:
        cmd += ["--repo", repo]
    out = _run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise PublishError(f"release {tag} not found ({out.stderr.strip()}); push the tag first")
    return {a["name"] for a in json.loads(out.stdout).get("assets", [])}


def upload(tag: str, paths: list[Path], repo: str | None) -> None:
    cmd = ["gh", "release", "upload", tag, *map(str, paths)]
    if repo:
        cmd += ["--repo", repo]
    if _run(cmd).returncode != 0:
        raise PublishError("upload failed")


def download(tag: str, names: list[str], dest: Path, repo: str | None) -> None:
    cmd = ["gh", "release", "download", tag, "--dir", str(dest)]
    for n in names:
        cmd += ["--pattern", n]
    if repo:
        cmd += ["--repo", repo]
    if _run(cmd).returncode != 0:
        raise PublishError("downloading the release back failed")


def verify_dir(pull, d: Path, public_key: Path) -> None:
    """Check a directory of release files the way the pull Job checks a release."""
    sums = (d / pull.SUMS).read_bytes()
    pull.verify_signature(sums, (d / pull.SIG).read_bytes(), public_key)
    expected = pull.parse_sums(sums.decode())
    for name in pull.FILES:
        if pull.sha256_path(d / name) != expected[name]:
            raise PublishError(f"{name} in the release does not match {pull.SUMS}")


def publish(
    model: Path,
    tag: str,
    private_key: Path,
    *,
    public_key: Path = PUBLIC_KEY,
    repo: str | None = None,
    dry_run: bool = False,
    stage: Path | None = None,
) -> dict:
    pull = _pull_module()
    if not public_key.is_file():
        raise PublishError(
            f"public key {public_key} not found; create the signing key first (docs/RELEASING.md)"
        )
    version = check_model(model, pull.FILES, lambda v: bool(pull.VERSION_RE.match(v)))
    own_stage = stage is None
    stage = stage or Path(tempfile.mkdtemp(prefix=f"merlon-publish-{version}-"))
    sums, sig = stage / pull.SUMS, stage / pull.SIG
    write_sums(model, pull.FILES, sums)
    sign(sums, private_key, sig)
    try:
        pull.verify_signature(sums.read_bytes(), sig.read_bytes(), public_key)
    except pull.FetchError as e:
        raise PublishError(f"{e}: is this the private key for {public_key}?") from e
    names = [*pull.FILES, pull.SUMS, pull.SIG]
    if dry_run:
        return {"version": version, "tag": tag, "staged": str(stage), "uploaded": False}

    clash = sorted(existing_assets(tag, repo) & set(names))
    if clash:
        raise PublishError(f"release {tag} already has {', '.join(clash)}; not replacing them")
    upload(tag, [*(model / f for f in pull.FILES), sums, sig], repo)
    with tempfile.TemporaryDirectory(prefix="merlon-publish-check-") as d:
        download(tag, names, Path(d), repo)
        verify_dir(pull, Path(d), public_key)
    if own_stage:
        shutil.rmtree(stage, ignore_errors=True)
    return {"version": version, "tag": tag, "uploaded": True}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument("--model", type=Path, required=True, help="exported model directory")
    p.add_argument("--tag", required=True, help="release tag, e.g. v0.2.0")
    p.add_argument("--key", type=Path, required=True, help="Ed25519 private signing key (PEM)")
    p.add_argument("--public-key", type=Path, default=PUBLIC_KEY, help="committed public key")
    p.add_argument("--repo", default=None, help="OWNER/REPO (default: the current checkout's)")
    p.add_argument("--dry-run", action="store_true", help="check and sign, don't upload")
    a = p.parse_args(argv)
    try:
        result = publish(
            a.model,
            a.tag,
            a.key,
            public_key=a.public_key,
            repo=a.repo,
            dry_run=a.dry_run,
        )
    except PublishError as e:
        print(f"publish: {e}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
