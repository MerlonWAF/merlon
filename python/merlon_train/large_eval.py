# SPDX-License-Identifier: Apache-2.0
"""Scores a model on the large-request test set, at the threshold from its gate report.

    MERLON_STATE_MAX_TOKENS=512 python -m merlon_train.large_eval models/<v> data/large/test.jsonl

The model's token limit (``max_len`` in its card) must match ``MERLON_STATE_MAX_TOKENS``, because
the state is built for that limit. Prints the same ``large`` section ``merlon_train.gate`` writes.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from merlon_train import gate, large


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("model", type=Path)
    p.add_argument("large", type=Path, help="raw large-request test file")
    p.add_argument("--threshold", type=float, default=None)
    a = p.parse_args()
    scorer = gate.Scorer(a.model)
    want = int(os.environ.get("MERLON_STATE_MAX_TOKENS", "512"))
    if scorer.max_len != want:
        raise SystemExit(f"model reads {scorer.max_len} tokens, MERLON_STATE_MAX_TOKENS={want}")
    thr = a.threshold
    if thr is None:
        thr = json.loads((a.model / "gate-report.json").read_text())["metrics"]["threshold"]
    print(json.dumps(gate.evaluate_large(scorer, large.load(a.large), thr), indent=1))


if __name__ == "__main__":
    main()
