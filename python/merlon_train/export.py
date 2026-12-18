# SPDX-License-Identifier: Apache-2.0
"""ONNX export, parity check and ``card.json`` (docs/design.md 5.9, M5 parity requirement)."""

from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path

import numpy as np

from merlon_train import licence
from merlon_train.synthetic import CATEGORIES

OUTPUTS = ["malicious_logit", "category_logits", "severity_logits"]


def to_onnx(
    net, path: Path, opset: int = 17, fp16: bool = False, fused_attention: bool = False
) -> None:
    """Exports the model with dynamic batch and sequence axes.

    With ``fused_attention`` the model is exported with the dynamo exporter at opset 23, which
    keeps attention as one ONNX ``Attention`` operator (about 700 graph nodes instead of 3,500)
    that ONNX Runtime runs faster on GPU. Needs ONNX Runtime 1.30 or newer to load, and the
    result only accepts batch size 1 (RotaryEmbedding rejects batches), which is how Merlon
    calls it.

    With ``fp16`` the exported graph is converted to half precision afterwards (inputs and
    outputs stay int64 and float32, so the runtime contract does not change). Converting the
    exported graph is more robust than exporting a half-precision torch model, whose
    LayerNorm mixes dtypes. Always run the gate on the result.
    """
    import torch

    net.eval()
    x = torch.randint(5, 1000, (2, 24))
    m = torch.ones_like(x)
    torch.onnx.export(
        net,
        (x, m),
        str(path),
        input_names=["input_ids", "attention_mask"],
        output_names=OUTPUTS,
        dynamic_axes={
            "input_ids": {0: "batch", 1: "seq"},
            "attention_mask": {0: "batch", 1: "seq"},
            **{o: {0: "batch"} for o in OUTPUTS},
        },
        opset_version=23 if fused_attention else opset,
        dynamo=fused_attention,
    )
    if fp16:
        convert_fp16(path)


def convert_fp16(path: Path) -> None:
    """Rewrites an exported fp32 model in half precision, keeping float32 inputs and outputs."""
    import onnx
    from onnxruntime.transformers.float16 import convert_float_to_float16

    model = onnx.load(str(path))
    onnx.save(convert_float_to_float16(model, keep_io_types=True), str(path))


def onnx_session(path: Path):
    import onnxruntime as ort

    avail = ort.get_available_providers()
    prov = [p for p in ("CUDAExecutionProvider", "CPUExecutionProvider") if p in avail]
    return ort.InferenceSession(str(path), providers=prov)


def run_onnx(sess, ids: list[list[int]], pad: int, batch: int = 64) -> dict[str, np.ndarray]:
    """Logits for token-id lists (sorted into length buckets, then restored to input order)."""
    n = len(ids)
    out = {
        "malicious": np.zeros(n, np.float32),
        "category": None,
        "severity": None,
    }
    order = sorted(range(n), key=lambda i: len(ids[i]))
    for s in range(0, n, batch):
        idx = order[s : s + batch]
        width = max(len(ids[i]) for i in idx)
        x = np.full((len(idx), width), pad, np.int64)
        m = np.zeros((len(idx), width), np.int64)
        for r, i in enumerate(idx):
            x[r, : len(ids[i])] = ids[i]
            m[r, : len(ids[i])] = 1
        mal, cat, sev = sess.run(OUTPUTS, {"input_ids": x, "attention_mask": m})
        if out["category"] is None:
            out["category"] = np.zeros((n, cat.shape[1]), np.float32)
            out["severity"] = np.zeros((n, sev.shape[1]), np.float32)
        out["malicious"][idx] = mal
        out["category"][idx] = cat
        out["severity"][idx] = sev
    return out


def dumps_json(obj) -> str:
    """JSON text with undefined numbers (NaN, inf) as ``null``: strict parsers (Rust) reject NaN."""

    def clean(x):
        if isinstance(x, float) and not np.isfinite(x):
            return None
        if isinstance(x, dict):
            return {k: clean(v) for k, v in x.items()}
        if isinstance(x, list | tuple):
            return [clean(v) for v in x]
        return x

    return json.dumps(clean(obj), indent=2, allow_nan=False) + "\n"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_card(a, out: Path, version: str, heads: dict, train_rows, val_rows) -> None:
    """``card.json``: base model + licence, data hash, library versions, calibration."""
    import onnxruntime
    import torch
    import transformers

    base_cfg = json.loads((Path(a.base) / "config.json").read_text())
    data_hash = hashlib.sha256()
    for r in train_rows:
        data_hash.update(r["id"].encode())
        data_hash.update(r["state"].encode())
    card = {
        "version": version,
        "base_model": {
            "name": "answerdotai/ModernBERT-base",
            "licence": "Apache-2.0",
            "revision": getattr(a, "base_revision", None) or base_cfg.get("_commit_hash"),
            "weights_sha256_prefix": sha256_file(Path(a.base) / "model.safetensors")[:16],
        },
        "architecture": "encoder + mean pool + heads (malicious logit, category 9, severity 5)",
        "licence": licence.checked(getattr(a, "licence", None)),  # base_model keeps its own licence
        "training_data_terms": "research-only until resolved (CSIC 2010 terms; ADR 0016)",
        "inputs": ["input_ids", "attention_mask"],
        "outputs": OUTPUTS,
        "categories": CATEGORIES,  # output order of the category head
        "severity_levels": [1, 2, 3, 4, 5],
        "max_len": a.max_len,
        "training": {
            "epochs": a.epochs,
            "batch": a.batch,
            "accum": getattr(a, "accum", 1),
            "lr": a.lr,
            "seed": a.seed,
            "train_rows": len(train_rows),
            "val_rows": len(val_rows),
            "data_hash": data_hash.hexdigest(),
            "sources": sorted({r["source"] for r in train_rows}),
            "data_audit": getattr(a, "data_audit", None),  # ADR 0035
        },
        "calibration": heads,
        "versions": {
            "python": platform.python_version(),
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "onnxruntime": onnxruntime.__version__,
        },
        "onnx_sha256": sha256_file(out / "model.onnx"),
        "metrics": {},
    }
    (out / "card.json").write_text(dumps_json(card))
