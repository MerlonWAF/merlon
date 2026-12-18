# SPDX-License-Identifier: Apache-2.0
"""Re-exports a trained checkpoint, for example in half precision (M5 latency work).

    python -m merlon_train.reexport --base PATH --model models/<v> --out models/<v>-fp16 --fp16

Reads ``checkpoint.pt`` written by ``merlon_train.train`` and copies the tokenizer, calibration
and card (adding ``precision`` and optionally a lower ``max_len``). Run ``merlon_train.gate`` on
the result before using it: half precision changes logits slightly.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from merlon_train import export


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", required=True, help="local ModernBERT-base directory")
    p.add_argument("--model", type=Path, required=True, help="directory with checkpoint.pt")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--fp16", action="store_true")
    p.add_argument(
        "--fused-attention",
        action="store_true",
        help="export with one ONNX Attention operator (opset 23); needs ONNX Runtime 1.30+",
    )
    p.add_argument("--max-len", type=int, default=None, help="override the token cap in card.json")
    a = p.parse_args()

    import torch

    from merlon_train import model as mm

    net = mm.build(a.base)
    net.load_state_dict(torch.load(a.model / "checkpoint.pt", map_location="cpu"))
    net.eval()
    a.out.mkdir(parents=True, exist_ok=True)
    export.to_onnx(net, a.out / "model.onnx", fp16=a.fp16, fused_attention=a.fused_attention)
    for name in ("tokenizer.json", "calibration.json"):
        shutil.copy(a.model / name, a.out / name)
    card = json.loads((a.model / "card.json").read_text())
    card["version"] = a.out.name
    card["precision"] = "fp16" if a.fp16 else "fp32"
    if a.fused_attention:
        card["graph"] = "fused attention (opset 23), batch size 1 only"
    if a.max_len:
        card["max_len"] = a.max_len
    card["onnx_sha256"] = export.sha256_file(a.out / "model.onnx")
    card["metrics"] = {}  # run the gate to fill these in
    (a.out / "card.json").write_text(json.dumps(card, indent=2) + "\n")
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
