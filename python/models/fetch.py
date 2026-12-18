# SPDX-License-Identifier: Apache-2.0
"""Downloads the Tier 2 base-model checkpoints into a local directory.

Run this at *build* time: the judge service makes no outbound calls at runtime (point its
``--model`` at the downloaded directory and set ``HF_HUB_OFFLINE=1``). Retries with
backoff, because unauthenticated Hub requests are rate limited. Writes
``<dest>/<org>/<name>/`` and prints each checkpoint's exact revision, for the benchmark
report.

    python models/fetch.py [--dest DIR] [repo_id[@revision] ...]

A ``@revision`` (a commit sha) downloads exactly that revision, for reproducible images.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

# Every checkpoint here is Apache-2.0 (verified on the model cards; see
# docs/decisions/0011-tier2-base-models.md).
DEFAULT_MODELS = [
    "Qwen/Qwen3-4B-Instruct-2507",
]
SKIP_SUFFIXES = (".onnx", ".gguf", ".msgpack", ".h5", ".ot", ".bin.index.json")
HUB = "https://huggingface.co"


def _curl(url: str, out: Path | None = None) -> bytes:
    """Fetches ``url`` with curl (the Hub rate-limits some HTTP clients' TLS stacks harder
    than curl's). Writes to ``out`` if given, else returns the body."""
    cmd = ["curl", "-sS", "-L", "-f", "--max-time", "1800", "-A", "merlon-model-fetch/0.1"]
    if out is not None:
        cmd += ["-o", str(out)]
    proc = subprocess.run([*cmd, url], capture_output=True, check=True)  # noqa: S603
    return proc.stdout


def _retry(what: str, fn, attempts: int = 10):
    delay = 10.0
    for i in range(attempts):
        try:
            return fn()
        except Exception as e:
            print(f"{what}: attempt {i + 1} failed: {e}", file=sys.stderr, flush=True)
            time.sleep(delay)
            delay = min(delay * 1.6, 120)
    raise SystemExit(f"could not download {what}")


def split_revision(spec: str) -> tuple[str, str | None]:
    """``org/name@rev`` as ``("org/name", "rev")``; without ``@``, the revision is ``None``."""
    repo, _, rev = spec.partition("@")
    if not repo or "/" not in repo or (spec.endswith("@") and not rev):
        raise SystemExit(f"not a model id: {spec!r} (want org/name or org/name@revision)")
    return repo, rev or None


def fetch(repo: str, dest: Path, revision: str | None = None) -> tuple[Path, str]:
    """Downloads every file of ``repo`` (at ``revision``, or the latest) into ``dest/repo``;
    returns (directory, sha)."""
    api = f"{HUB}/api/models/{repo}" + (f"/revision/{revision}" if revision else "")
    info = json.loads(_retry(f"{repo} listing", lambda: _curl(api)))
    sha = info["sha"]
    if revision and not sha.startswith(revision):
        raise SystemExit(f"{repo}: asked for revision {revision}, the Hub returned {sha}")
    out = dest / repo
    for sib in info["siblings"]:
        name = sib["rfilename"]
        if name.startswith(".") or name.endswith(SKIP_SUFFIXES) or "/onnx/" in name:
            continue
        target = out / name
        if target.exists() and target.stat().st_size > 0:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".part")

        def get(name=name, tmp=tmp):
            _curl(f"{HUB}/{repo}/resolve/{sha}/{name}", tmp)

        _retry(f"{repo}/{name}", get)
        tmp.rename(target)
        print(f"  {repo}/{name}", flush=True)
    return out, sha


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dest", type=Path, default=Path.home() / ".cache" / "merlon-models")
    p.add_argument("repos", nargs="*", default=DEFAULT_MODELS)
    args = p.parse_args()
    revisions = {}
    for spec in args.repos:
        repo, rev = split_revision(spec)
        path, sha = fetch(repo, args.dest, rev)
        revisions[repo] = sha
        print(f"{repo} -> {path}", flush=True)
    print(json.dumps(revisions, indent=2))


if __name__ == "__main__":
    main()
