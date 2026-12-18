# SPDX-License-Identifier: Apache-2.0
"""Datasets for Tier 2: CSIC 2010 plus synthetic traffic, rendered as model states.

CSIC 2010 is *not* committed to this repository. :func:`fetch_csic` downloads it. The
dataset's authors (CSIC, Spain) publish it for research use with citation; check the terms
on https://www.isi.csic.es/dataset/ before redistributing it. The official host is often
unreachable, so :func:`fetch_csic` falls back to a community parquet mirror on Hugging Face
whose provenance and licence are not declared: fine for local experiments, but verify it
before relying on it for anything you publish.

Labels: CSIC only says normal or anomalous. ``category`` is a heuristic for anomalous rows
(``None`` where no pattern matches: unknown stays unknown) and ``severity`` is ``None``.
Category and severity metrics therefore use the synthetic rows, which are labelled by
construction.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path

from merlon_train import synthetic

MIRROR = "https://huggingface.co/datasets/bridge4/CSIC2010_dataset_classification/resolve/main/data"
MIRROR_FILES = {"train": "train-00000-of-00001.parquet", "test": "test-00000-of-00001.parquet"}

# CSIC's own request attributes are not an attack signal in a real deployment: the upstream
# is a single Spanish shop at localhost:8080, and every row has the same client headers.
# They are kept as-is so the data stays faithful.


def fetch_csic(dest: Path) -> dict[str, Path]:
    """Downloads the CSIC 2010 parquet mirror into ``dest``; returns split -> file."""
    dest.mkdir(parents=True, exist_ok=True)
    out = {}
    for split, name in MIRROR_FILES.items():
        path = dest / f"{split}.parquet"
        if not path.exists():
            req = urllib.request.Request(f"{MIRROR}/{name}", headers={"User-Agent": "merlon-train"})  # noqa: S310
            with urllib.request.urlopen(req, timeout=120) as r, path.open("wb") as f:  # noqa: S310
                shutil.copyfileobj(r, f)
        out[split] = path
    return out


_HEADER_LINE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*:")


def parse_raw_http(text: str) -> dict:
    """Parses one raw HTTP/1.x request (as stored in CSIC) into ``merlon-state`` input.

    The mirror stores most line breaks as a literal backslash-n and uses a real newline
    before a POST body, so both are normalised first. The body starts at the first line
    after the request line that is not ``Name: value``.
    """
    text = text.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\r\n", "\n")
    lines = text.split("\n")
    parts = lines[0].split(" ")
    method = parts[0]
    target = " ".join(parts[1:-1]) if len(parts) > 2 else (parts[1] if len(parts) > 1 else "/")
    headers: list[list[str]] = []
    i = 1
    while i < len(lines) and _HEADER_LINE.match(lines[i]):
        k, _, v = lines[i].partition(":")
        headers.append([k.strip().lower(), v.strip()])
        i += 1
    body = "\n".join(lines[i:]).strip("\n")
    return {"method": method, "target": target, "headers": headers, "body": body}


_CATEGORY_PATTERNS = [
    (
        "sqli",
        re.compile(
            r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|'\s*or\s*'?\d|--\s|;\s*drop\b|\bor\b\s+\d+=\d+|\band\b\s+\d+=\d+|'\s*;|\bwaitfor\b|\bsleep\()",
            re.I,
        ),
    ),
    (
        "xss",
        re.compile(
            r"(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*img\b|<\s*iframe|alert\s*\()", re.I
        ),
    ),
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini)", re.I)),
    (
        "rce",
        re.compile(
            r"(;\s*(ls|cat|id|wget|curl)\b|\|\s*(id|ls|cat)\b|`[^`]+`|\$\(|/bin/(sh|bash)|cmd\.exe)",
            re.I,
        ),
    ),
]


def csic_category(request: dict) -> str | None:
    """Heuristic category of an anomalous CSIC request, or ``None`` if unrecognised."""
    text = urllib.parse.unquote_plus(
        urllib.parse.unquote_plus(request["target"] + " " + request["body"])
    )
    for name, pat in _CATEGORY_PATTERNS:
        if pat.search(text):
            return name
    return None


def state_binary() -> list[str]:
    """The command that runs ``merlon-state`` (env ``MERLON_STATE_BIN``, PATH, or cargo)."""
    if env := os.environ.get("MERLON_STATE_BIN"):
        return [env]
    if found := shutil.which("merlon-state"):
        return [found]
    return [
        "cargo",
        "run",
        "--quiet",
        "--release",
        "-p",
        "merlon-normalize",
        "--bin",
        "merlon-state",
        "--",
    ]


def render_states(requests: Iterable[dict], chunk: int = 5000) -> Iterator[str]:
    """Renders requests to model states with the Rust normaliser, in order."""
    cmd = state_binary()
    batch: list[dict] = []

    def run(b: list[dict]) -> list[str]:
        payload = "\n".join(json.dumps(r, separators=(",", ":")) for r in b) + "\n"
        proc = subprocess.run(  # noqa: S603 (fixed command)
            cmd, input=payload, capture_output=True, text=True, check=True
        )
        out = []
        for line in proc.stdout.splitlines():
            j = json.loads(line)
            if "state" not in j:
                raise ValueError(f"merlon-state rejected a request: {j.get('error')}")
            out.append(j["state"])
        if len(out) != len(b):
            raise ValueError("merlon-state returned a different number of rows")
        return out

    for r in requests:
        batch.append(r)
        if len(batch) >= chunk:
            yield from run(batch)
            batch = []
    if batch:
        yield from run(batch)


def _bucket(text: str, buckets: int = 10) -> int:
    return int(hashlib.sha256(text.encode()).hexdigest(), 16) % buckets


def csic_rows(files: dict[str, Path]) -> Iterator[dict]:
    """Yields CSIC rows with request, labels and split (the mirror's test split is ours)."""
    import pandas as pd  # heavy; only needed here

    for src_split, path in files.items():
        df = pd.read_parquet(path)
        for raw, label in zip(df["requests"], df["label"], strict=True):
            req = parse_raw_http(raw)
            split = "test" if src_split == "test" else ("val" if _bucket(raw) == 0 else "train")
            mal = int(label)
            yield {
                "request": req,
                "malicious": mal,
                "category": (csic_category(req) or None) if mal else "none",
                "severity": None if mal else 1,
                "source": "csic",
                "split": split,
            }


SPLITS = ("train", "val", "test")
CSIC_SPLIT = (30, 7)  # with ``clean``: test and validation shares (of 100), by rendered state


def _generated(generate, source: str, counts: dict[str, int], seed: int) -> Iterator[dict]:
    """Rows of a generator (``synthetic.generate``-like) for each split. Validation rows come
    from the train pools with another seed; test rows from the test pools."""
    for split, n in counts.items():
        gen_split = "train" if split in ("train", "val") else "test"
        for r in generate(n, split=gen_split, seed=seed + (1 if split == "val" else 0)):
            yield {
                "request": r.request,
                "malicious": r.malicious,
                "category": r.category,
                "severity": r.severity,
                "source": source,
                "split": split,
            }


def _render_missing(rows: list[dict]) -> None:
    todo = [r for r in rows if "state" not in r]
    for r, state in zip(todo, render_states(r["request"] for r in todo), strict=True):
        r["state"] = state


def build_corpus(
    out_dir: Path,
    csic_dir: Path,
    *,
    synthetic_train: int = 20000,
    synthetic_val: int = 2000,
    synthetic_test: int = 4000,
    csic_test_cap: int | None = None,
    seed: int = 2026,
    augment_rate: float = 0.0,
    large_train: Path | None = None,
    external: Path | None = None,
    oa_benign_train: int | None = None,
    truncation_rate: float = 0.0,
    focus_train: Path | None = None,
    clean: bool = False,
    clients: tuple[int, int, int] = (0, 0, 0),
) -> dict[str, int]:
    """Writes ``{train,val,test}.jsonl`` into ``out_dir`` and returns row counts.

    Each line: ``{"id","source","split","state","malicious","category","severity"}``.
    ``category``/``severity`` may be ``null`` for CSIC rows whose label is unknown.

    ``clean`` (ADR 0036) gives CSIC and the outside datasets ordinary rate counters, splits CSIC
    by rendered state (``CSIC_SPLIT``), drops what ``merlon_train.clean.Cleaner`` drops (before
    augmentation, and again from the augmented rows) and writes its counts to ``clean.json``.
    ``clients`` is the number of ``merlon_train.clients`` rows for train, val and test.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    files = fetch_csic(csic_dir)
    rows: list[dict] = list(csic_rows(files))
    if clean:
        from merlon_train.clean import ordinary_rate, split_of

        for r in rows:
            r["request"]["rate"] = ordinary_rate(json.dumps(r["request"], sort_keys=True))
        _render_missing(rows)
        for r in rows:
            r["split"] = split_of(r["state"], *CSIC_SPLIT)
    if csic_test_cap is not None:
        test = [r for r in rows if r["split"] == "test"][:csic_test_cap]
        rows = [r for r in rows if r["split"] != "test"] + test
    rows += _generated(
        synthetic.generate,
        "synthetic",
        {"train": synthetic_train, "val": synthetic_val, "test": synthetic_test},
        seed,
    )
    if any(clients):
        from merlon_train import clients as client_traffic

        rows += _generated(
            client_traffic.generate, "clients", dict(zip(SPLITS, clients, strict=True)), seed
        )
    if large_train is not None:
        from merlon_train import large

        for i, r in enumerate(large.load(large_train)):
            split = "val" if _bucket(f"large-{i}") == 0 else "train"
            rows.append(
                {
                    "request": r["request"],
                    "malicious": r["malicious"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "source": "large",
                    "split": split,
                }
            )
    if focus_train is not None:
        from merlon_train import focus

        for i, r in enumerate(focus.load(focus_train)):
            split = "val" if _bucket(f"focus-{i}") == 0 else "train"
            rows.append(
                {
                    "request": r["request"],
                    "malicious": r["malicious"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "source": "focus",
                    "split": split,
                }
            )
    external_report: dict = {}
    if external is not None:
        from merlon_train import external as ext

        rows += ext.corpus_rows(
            external, oa_benign_train=oa_benign_train, clean=clean, report=external_report
        )
    cleaner = None
    if clean:
        from merlon_train.clean import Cleaner

        _render_missing(rows)
        cleaner = Cleaner()
        rows = [rows[i] for i in cleaner.keep(rows)]
    if augment_rate > 0:
        from merlon_train.augment import augment

        train_idx = [i for i, r in enumerate(rows) if r["split"] == "train"]
        extra = augment(
            [rows[i]["request"] for i in train_idx],
            rate=augment_rate,
            seed=seed,
            truncation_rate=truncation_rate,
        )
        extras = []
        for j, req in extra:
            src = {k: v for k, v in rows[train_idx[j]].items() if k != "state"}
            extras.append({**src, "request": req, "source": src["source"] + "+adv"})
        if cleaner is not None:
            _render_missing(extras)
            extras = [extras[i] for i in cleaner.keep(extras)]
        rows += extras
    _render_missing(rows)
    handles = {s: (out_dir / f"{s}.jsonl").open("w") for s in SPLITS}
    counts = dict.fromkeys(handles, 0)
    try:
        for i, r in enumerate(rows):
            rec = {
                "id": f"{r['source']}-{i}",
                "source": r["source"],
                "split": r["split"],
                "state": r["state"],
                "malicious": r["malicious"],
                "category": r["category"],
                "severity": r["severity"],
            }
            handles[r["split"]].write(json.dumps(rec, separators=(",", ":")) + "\n")
            counts[r["split"]] += 1
    finally:
        for h in handles.values():
            h.close()
    if cleaner is not None:
        report = {
            "adr": "0036",
            "rows": counts,
            # what the build dropped, by source and split; then the outside datasets' own
            # cleaning (WAMM's counted before it was sampled)
            "build": cleaner.report(),
            "external": external_report,
        }
        (out_dir / "clean.json").write_text(json.dumps(report, indent=1) + "\n")
    return counts
