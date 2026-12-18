#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fetch a Merlon model version into a model registry directory and make it current.

    python3 fetch-model.py --dest /models \
        --url https://github.com/MerlonWAF/merlon/releases/download/TAG/

The release must carry ``model.onnx``, ``tokenizer.json``, ``calibration.json``, ``card.json``,
a ``SHA256SUMS`` file (``sha256sum`` format) listing them, and ``SHA256SUMS.sig``, an Ed25519
signature of ``SHA256SUMS`` made with the Merlon model signing key. Steps:

1. Download ``SHA256SUMS`` and ``SHA256SUMS.sig`` and check the signature against
   ``--public-key`` (with the ``openssl`` command). Without a key, the pull is refused unless
   ``--allow-unsigned`` is given. With ``--sums-sha256``, the hash of ``SHA256SUMS`` must also
   match that pin.
2. Download the four files into a temporary directory inside ``--dest`` and check every hash.
3. Read the version from ``card.json`` and move the directory to ``<dest>/<version>``.
4. Point ``<dest>/current`` at it with an atomic rename. A running proxy notices within
   ``judge.onnx.watch_secs`` and hot-swaps (ADR 0014). ``--no-switch`` stops before this step.

Running it again for the same version is safe: matching files are kept, different files are an
error. Standard library plus the ``openssl`` command, so it runs in a plain Python image.
ADR 0027.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

FILES = ("model.onnx", "tokenizer.json", "calibration.json", "card.json")
SUMS = "SHA256SUMS"
SUMS_MAX = 64 * 1024
SIG = "SHA256SUMS.sig"
SIG_MAX = 1024
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SUM_LINE = re.compile(r"^([0-9a-f]{64}) [ *](\S+)$")
CHUNK = 1 << 20


class FetchError(Exception):
    pass


def _open(url: str, allow_http: bool, timeout: float):
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise FetchError(f"refusing non-HTTPS URL {url!r} (use --allow-http for a local mirror)")
    req = urllib.request.Request(url, headers={"User-Agent": "merlon-fetch-model"})  # noqa: S310 (scheme checked above)
    resp = urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 (scheme checked above)
    final = urllib.parse.urlsplit(resp.geturl()).scheme
    if final != "https" and not (allow_http and final == "http"):
        resp.close()
        raise FetchError(f"redirected to a non-HTTPS URL for {url!r}")
    return resp


def fetch_bytes(url: str, allow_http: bool, timeout: float, limit: int) -> bytes:
    with _open(url, allow_http, timeout) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise FetchError(f"{url} is larger than {limit} bytes")
    return data


def fetch_file(url: str, path: Path, allow_http: bool, timeout: float, limit: int) -> str:
    h = hashlib.sha256()
    size = 0
    with _open(url, allow_http, timeout) as resp, open(path, "wb") as out:
        while chunk := resp.read(CHUNK):
            size += len(chunk)
            if size > limit:
                raise FetchError(f"{url} is larger than {limit} bytes")
            h.update(chunk)
            out.write(chunk)
    return h.hexdigest()


def parse_sums(text: str) -> dict[str, str]:
    """The expected hash of each model file. Other names in the file are ignored."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        m = SUM_LINE.match(line.strip())
        if not m or m.group(2) not in FILES:
            continue
        name = m.group(2)
        if name in found and found[name] != m.group(1):
            raise FetchError(f"{SUMS} lists {name} twice with different hashes")
        found[name] = m.group(1)
    missing = [f for f in FILES if f not in found]
    if missing:
        raise FetchError(f"{SUMS} does not list {', '.join(missing)}")
    return found


def _openssl(*args: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(  # noqa: S603 (fixed command, arguments are paths we created)
            ["openssl", *args],  # noqa: S607 (openssl from PATH, as in the pinned image)
            capture_output=True,
            timeout=30,
            check=False,
        )
    except FileNotFoundError as e:
        raise FetchError("the openssl command is needed to check signatures") from e


def check_public_key(public_key: Path) -> None:
    """Raise unless ``public_key`` is a readable Ed25519 public key (PEM)."""
    if not public_key.is_file():
        raise FetchError(f"public key {public_key} does not exist")
    info = _openssl("pkey", "-pubin", "-in", str(public_key), "-noout", "-text")
    if info.returncode != 0 or b"ED25519" not in info.stdout.upper():
        raise FetchError(f"{public_key} is not an Ed25519 public key")


def verify_signature(sums: bytes, sig: bytes, public_key: Path) -> None:
    """Raise unless ``sig`` is an Ed25519 signature of ``sums`` by ``public_key``."""
    check_public_key(public_key)
    with tempfile.TemporaryDirectory(prefix="merlon-sig-") as d:
        sums_path, sig_path = Path(d) / SUMS, Path(d) / SIG
        sums_path.write_bytes(sums)
        sig_path.write_bytes(sig)
        out = _openssl(
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(public_key),
            "-rawin",
            "-in",
            str(sums_path),
            "-sigfile",
            str(sig_path),
        )
    if out.returncode != 0:
        raise FetchError(f"{SIG} is not a valid signature of {SUMS} by {public_key}")


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def card_version(path: Path) -> str:
    try:
        card = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise FetchError(f"card.json is not valid JSON: {e}") from e
    version = card.get("version") if isinstance(card, dict) else None
    if not isinstance(version, str) or not VERSION_RE.match(version) or version == "current":
        raise FetchError(f"card.json has no usable version (got {version!r})")
    return version


def switch_current(dest: Path, version: str) -> None:
    current = dest / "current"
    if current.exists() and not current.is_symlink():
        raise FetchError(f"{current} exists and is not a symlink; refusing to replace it")
    tmp_link = dest / f".current-{secrets.token_hex(4)}"
    os.symlink(version, tmp_link)
    try:
        os.replace(tmp_link, current)  # atomic: readers see the old or the new target
    except OSError:
        tmp_link.unlink(missing_ok=True)
        raise


def fetch(
    url: str,
    dest: Path,
    *,
    sums_sha256: str | None = None,
    public_key: Path | None = None,
    allow_unsigned: bool = False,
    allow_http: bool = False,
    switch: bool = True,
    timeout: float = 60.0,
    max_bytes: int = 2 << 30,
) -> dict:
    base = url if url.endswith("/") else url + "/"
    if not dest.is_dir():
        raise FetchError(f"{dest} is not a directory")

    if public_key is None and not allow_unsigned:
        raise FetchError("no --public-key given; refusing an unsigned model (--allow-unsigned)")
    if public_key is not None:
        check_public_key(public_key)  # before downloading anything
    sums_raw = fetch_bytes(base + SUMS, allow_http, timeout, SUMS_MAX)
    if public_key is not None:
        sig = fetch_bytes(base + SIG, allow_http, timeout, SIG_MAX)
        verify_signature(sums_raw, sig, public_key)
    if sums_sha256 is not None:
        got = hashlib.sha256(sums_raw).hexdigest()
        if got != sums_sha256.lower():
            raise FetchError(f"{SUMS} hash {got} does not match the pinned {sums_sha256}")
    expected = parse_sums(sums_raw.decode("utf-8", errors="replace"))

    tmp = Path(tempfile.mkdtemp(prefix=".pull-", dir=dest))
    try:
        for name in FILES:
            got = fetch_file(base + name, tmp / name, allow_http, timeout, max_bytes)
            if got != expected[name]:
                raise FetchError(f"{name}: SHA-256 {got} does not match {SUMS} ({expected[name]})")
        version = card_version(tmp / "card.json")
        target = dest / version
        if target.exists():
            for name in FILES:
                p = target / name
                if not p.is_file() or sha256_path(p) != expected[name]:
                    raise FetchError(f"{target} already exists with different files")
            status = "already present"
        else:
            os.chmod(tmp, 0o755)  # noqa: S103 (the proxy runs as another user and must read it)
            for name in FILES:
                os.chmod(tmp / name, 0o644)
            os.rename(tmp, target)
            status = "installed"
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)

    if switch:
        switch_current(dest, version)
    return {"version": version, "status": status, "current": version if switch else None}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument("--url", required=True, help="release download URL holding the model files")
    p.add_argument("--dest", type=Path, required=True, help="model registry directory")
    p.add_argument("--sums-sha256", default=None, help="pin: expected SHA-256 of SHA256SUMS")
    p.add_argument(
        "--public-key", type=Path, default=None, help="Ed25519 public key (PEM) that signs releases"
    )
    p.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="accept a release without checking its signature (before a signing key exists)",
    )
    p.add_argument("--allow-http", action="store_true", help="allow http:// (local mirrors, tests)")
    p.add_argument("--no-switch", action="store_true", help="install the version, keep current")
    p.add_argument("--timeout", type=float, default=60.0, help="seconds per request")
    a = p.parse_args(argv)
    try:
        result = fetch(
            a.url,
            a.dest,
            sums_sha256=a.sums_sha256 or None,  # empty means no pin (the Job passes it always)
            public_key=a.public_key,
            allow_unsigned=a.allow_unsigned,
            allow_http=a.allow_http,
            switch=not a.no_switch,
            timeout=a.timeout,
        )
    except (FetchError, OSError) as e:
        print(f"fetch-model: {e}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
