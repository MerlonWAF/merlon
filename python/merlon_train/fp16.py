# SPDX-License-Identifier: Apache-2.0
"""Re-exports a trained model directory as an fp16 ONNX graph (the shipped form, M6).

    python -m merlon_train.fp16 models/m10-1024 models/m10-1024-fp16 --base <ModernBERT dir>

Copies the tokenizer, calibration and card, exports ``checkpoint.pt`` in half precision and
records the new hash and ``precision`` in the card. Run the release gate on the result: fp16
shifts logits slightly, so the gate threshold and metrics are re-measured, not copied.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from merlon_train import export


def convert(src: Path, dst: Path, base: str) -> None:
    import torch

    from merlon_train import model as mm

    dst.mkdir(parents=True, exist_ok=True)
    for name in ("tokenizer.json", "calibration.json"):
        shutil.copyfile(src / name, dst / name)
    net = mm.build(base)
    net.load_state_dict(torch.load(src / "checkpoint.pt", map_location="cpu"))
    net.cpu().eval()
    export.to_onnx(net, dst / "model.onnx", fp16=True)
    card = json.loads((src / "card.json").read_text())
    card["version"] = dst.name
    card["onnx_sha256"] = export.sha256_file(dst / "model.onnx")
    card["precision"] = "fp16"
    (dst / "card.json").write_text(export.dumps_json(card))


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("src", type=Path)
    p.add_argument("dst", type=Path)
    p.add_argument("--base", required=True, help="local ModernBERT-base directory")
    a = p.parse_args()
    convert(a.src, a.dst, a.base)
    print(f"wrote {a.dst}")


if __name__ == "__main__":
    main()
