# SPDX-License-Identifier: Apache-2.0
"""Single-request ONNX latency for an exported model, on GPU and CPU (M5 budget: 11 ms p99).

    python -m merlon_train.latency models/<version> --corpus DIR [--provider cuda|cpu]

Measures session.run only (batch of one, real token lengths from the test split), plus the
tokenisation step separately, because the proxy pays both.
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path

import numpy as np

from merlon_train import export
from merlon_train.train import load_split, truncate_head_tail


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("model", type=Path)
    p.add_argument("--corpus", type=Path, required=True)
    p.add_argument("--provider", choices=["cuda", "cpu"], default="cpu")
    p.add_argument("--n", type=int, default=400)
    p.add_argument("--threads", type=int, default=0, help="CPU intra-op threads (0 = default)")
    a = p.parse_args()

    import onnxruntime as ort
    from tokenizers import Tokenizer

    opts = ort.SessionOptions()
    if a.threads:
        opts.intra_op_num_threads = a.threads
    providers = ["CUDAExecutionProvider"] if a.provider == "cuda" else []
    sess = ort.InferenceSession(
        str(a.model / "model.onnx"), opts, providers=[*providers, "CPUExecutionProvider"]
    )
    tok = Tokenizer.from_file(str(a.model / "tokenizer.json"))
    max_len = json.loads((a.model / "card.json").read_text()).get("max_len", 512)
    rows = load_split(a.corpus / "test.jsonl", a.n + 30, seed=3)
    tok_ms, run_ms, lens = [], [], []
    for i, r in enumerate(rows):
        t0 = time.perf_counter()
        ids = truncate_head_tail(tok.encode(r["state"]).ids, max_len)
        t1 = time.perf_counter()
        x = np.array([ids], np.int64)
        sess.run(export.OUTPUTS, {"input_ids": x, "attention_mask": np.ones_like(x)})
        t2 = time.perf_counter()
        if i >= 30:  # warm-up
            tok_ms.append((t1 - t0) * 1000)
            run_ms.append((t2 - t1) * 1000)
            lens.append(len(ids))

    def pct(v: list[float], q: float) -> float:
        return float(np.percentile(v, q))

    out = {
        "provider": sess.get_providers()[0],
        "n": len(run_ms),
        "tokens_mean": statistics.fmean(lens),
        "tokens_p99": pct(lens, 99),
        "run_ms": {"p50": pct(run_ms, 50), "p99": pct(run_ms, 99)},
        "tokenise_ms": {"p50": pct(tok_ms, 50), "p99": pct(tok_ms, 99)},
    }
    print(json.dumps(out))


if __name__ == "__main__":
    main()
