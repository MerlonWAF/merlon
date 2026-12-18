# SPDX-License-Identifier: Apache-2.0
"""``python -m merlon_train.corpus --out data/corpus`` builds the train/val/test corpus."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from merlon_train.data import build_corpus


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, default=Path("data/corpus"))
    p.add_argument("--csic", type=Path, default=Path("data/csic"))
    p.add_argument("--synthetic-train", type=int, default=20000)
    p.add_argument("--synthetic-test", type=int, default=4000)
    p.add_argument("--csic-test-cap", type=int, default=None)
    p.add_argument(
        "--augment-rate",
        type=float,
        default=0.0,
        help="fraction of train rows also added as adversarial rewrites (benign and malicious)",
    )
    p.add_argument(
        "--large-train",
        type=Path,
        default=None,
        help="raw large-request train file (merlon_train.large) to add to train/val",
    )
    p.add_argument(
        "--external",
        type=Path,
        default=None,
        help="waf_merged.zip from training/build.py (ADR 0021): public datasets with held-out "
        "hosts and a held-out attack benchmark",
    )
    p.add_argument(
        "--oa-benign-train",
        type=int,
        default=None,
        help="cap on OpenAppSec normal-traffic rows in train (default: external.BENIGN_CAP, "
        "30,000; ADR 0034)",
    )
    p.add_argument(
        "--truncation-rate",
        type=float,
        default=0.0,
        help="extra fraction of train rows rewritten with varied long filler around the payload",
    )
    p.add_argument(
        "--focus-train",
        type=Path,
        default=None,
        help="raw train file from `merlon_train.focus gen`: path traversal and SSRF payloads "
        "plus hard negatives (M6c)",
    )
    p.add_argument(
        "--clean",
        action="store_true",
        help="the data fixes of ADR 0036 (merlon_train.clean): drop attacks that show nothing, "
        "repeats and attack copies of normal rows, split CSIC and WAMM by rendered state, and "
        "give the outside datasets rate counters; writes clean.json",
    )
    for split in ("train", "val", "test"):
        p.add_argument(
            f"--clients-{split}",
            type=int,
            default=0,
            help=f"{split} rows of merlon_train.clients: methods, content types and clients "
            "the other sources lack (ADR 0036)",
        )
    p.add_argument("--seed", type=int, default=2026)
    a = p.parse_args()
    counts = build_corpus(
        a.out,
        a.csic,
        synthetic_train=a.synthetic_train,
        synthetic_test=a.synthetic_test,
        csic_test_cap=a.csic_test_cap,
        seed=a.seed,
        augment_rate=a.augment_rate,
        large_train=a.large_train,
        external=a.external,
        oa_benign_train=a.oa_benign_train,
        truncation_rate=a.truncation_rate,
        focus_train=a.focus_train,
        clean=a.clean,
        clients=(a.clients_train, a.clients_val, a.clients_test),
    )
    print(json.dumps(counts))


if __name__ == "__main__":
    main()
