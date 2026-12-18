# SPDX-License-Identifier: Apache-2.0
"""Writes the golden file the Rust ONNX parity test checks against (docs/design.md M5).

    python -m merlon_train.parity models/<version> --corpus DIR --out tests/corpora/onnx/parity.json

Takes synthetic test rows only (never CSIC, which may not be redistributed), runs the model with
Python ONNX Runtime on CPU and records the raw logits next to the state. The Rust runtime must
reproduce them to 1e-4.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from merlon_train import export
from merlon_train.train import load_split, truncate_head_tail


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("model", type=Path)
    p.add_argument("--corpus", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--n", type=int, default=24)
    p.add_argument(
        "--large",
        type=Path,
        default=None,
        help="raw large-request file (merlon_train.large); adds N long states, which exercise "
        "the full token limit",
    )
    a = p.parse_args()

    import onnxruntime as ort
    from tokenizers import Tokenizer

    card = json.loads((a.model / "card.json").read_text())
    tok = Tokenizer.from_file(str(a.model / "tokenizer.json"))
    sess = ort.InferenceSession(str(a.model / "model.onnx"), providers=["CPUExecutionProvider"])
    test = load_split(a.corpus / "test.jsonl")
    part = [r for r in test if r["source"] == "synthetic"]
    rows = part[:: max(1, len(part) // a.n)][: a.n]
    if a.large:
        from merlon_train import large
        from merlon_train.data import render_states

        raw = large.load(a.large)
        raw = raw[:: max(1, len(raw) // a.n)][: a.n]
        rows += [{"state": s} for s in render_states(r["request"] for r in raw)]
    out = []
    for r in rows:
        ids = truncate_head_tail(tok.encode(r["state"]).ids, card["max_len"])
        x = np.array([ids], np.int64)
        mal, cat, sev = sess.run(
            export.OUTPUTS, {"input_ids": x, "attention_mask": np.ones_like(x)}
        )
        out.append(
            {
                "state": r["state"],
                "tokens": len(ids),
                "malicious_logit": float(mal[0]),
                "category_logits": [float(v) for v in cat[0]],
                "severity_logits": [float(v) for v in sev[0]],
            }
        )
    a.out.write_text(json.dumps({"model": card["version"], "cases": out}, indent=1) + "\n")
    print(f"wrote {len(out)} cases to {a.out}")


if __name__ == "__main__":
    main()
