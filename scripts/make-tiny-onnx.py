# SPDX-License-Identifier: Apache-2.0
"""Builds the tiny ONNX model fixtures used by the Rust tests (tests/corpora/onnx/).

The fixtures have the same interface as a real Merlon model (inputs ``input_ids`` and
``attention_mask``; outputs ``malicious_logit``, ``category_logits``, ``severity_logits``) but
are a hand-weighted bag-of-words model a few kilobytes in size, so the loader, tokenizer,
truncation, calibration and hot-swap logic can be tested in CI without the real weights.

    python scripts/make-tiny-onnx.py tests/corpora/onnx

Needs torch, onnx, onnxruntime and tokenizers. The output is deterministic and committed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import onnxruntime as ort
import torch
from tokenizers import Tokenizer, models, pre_tokenizers

CATEGORIES = [
    "none", "sqli", "xss", "rce", "path_traversal", "ssrf",
    "credential_stuffing", "scraping", "business_logic",
]  # fmt: skip
WORDS = ["union", "select", "script", "alert", "etc", "passwd", "hello", "shop", "order", "cart"]
SPECIAL = ["[PAD]", "[UNK]", "[CLS]", "[SEP]"]
MAX_LEN = 16
PROBES = [
    "hello shop order",
    "union select passwd",
    "script alert",
    "hello " * 30 + "union select",  # the attack is cut off by truncation... or not (see test)
    "union select " + "cart " * 30 + "hello",
    "unknownword another",
]


class Tiny(torch.nn.Module):
    def __init__(self, vocab: dict[str, int], bias: float) -> None:
        super().__init__()
        emb = torch.zeros(len(vocab), 4)
        # columns: maliciousness, sqli-ness, xss-ness, severity
        for w, (m, sq, xs, sv) in {
            "union": (6, 3, 0, 4), "select": (5, 3, 0, 3), "script": (6, 0, 3, 3),
            "alert": (4, 0, 3, 2), "etc": (3, 0, 0, 1), "passwd": (4, 0, 0, 2),
        }.items():  # fmt: skip
            emb[vocab[w]] = torch.tensor([m, sq, xs, sv], dtype=torch.float32)
        self.emb = torch.nn.Embedding.from_pretrained(emb)
        self.bias = bias

    def forward(self, input_ids, attention_mask):
        h = self.emb(input_ids)  # [B, S, 4]
        m = attention_mask.unsqueeze(-1).to(h.dtype)
        pooled = (h * m).sum(1) / m.sum(1).clamp(min=1.0)
        mal = pooled[:, 0] * 1.5 + self.bias
        cat = torch.zeros(pooled.shape[0], len(CATEGORIES))
        cat[:, 0] = 2.0 - pooled[:, 0]
        cat[:, 1] = pooled[:, 1]
        cat[:, 2] = pooled[:, 2]
        levels = torch.arange(5, dtype=torch.float32)
        sev = -((levels[None, :] - pooled[:, 3:4]) ** 2)
        return mal, cat, sev


def build(out: Path, version: str, bias: float, temperature: float) -> None:
    out.mkdir(parents=True, exist_ok=True)
    vocab = {w: i for i, w in enumerate([*SPECIAL, *WORDS])}
    tok = Tokenizer(models.WordLevel(vocab, unk_token="[UNK]"))
    tok.pre_tokenizer = pre_tokenizers.Whitespace()
    from tokenizers import processors

    tok.post_processor = processors.TemplateProcessing(
        single="[CLS] $A [SEP]", special_tokens=[("[CLS]", 2), ("[SEP]", 3)]
    )
    tok.save(str(out / "tokenizer.json"))
    net = Tiny(vocab, bias).eval()
    x = torch.tensor([[2, 4, 5, 3]])
    torch.onnx.export(
        net, (x, torch.ones_like(x)), str(out / "model.onnx"),
        input_names=["input_ids", "attention_mask"],
        output_names=["malicious_logit", "category_logits", "severity_logits"],
        dynamic_axes={
            "input_ids": {0: "batch", 1: "seq"}, "attention_mask": {0: "batch", 1: "seq"},
            "malicious_logit": {0: "batch"}, "category_logits": {0: "batch"},
            "severity_logits": {0: "batch"},
        },
        opset_version=17, dynamo=False,
    )  # fmt: skip
    (out / "card.json").write_text(
        json.dumps(
            {
                "version": version,
                "max_len": MAX_LEN,
                "categories": CATEGORIES,
                "outputs": ["malicious_logit", "category_logits", "severity_logits"],
            },
            indent=2,
        )
        + "\n"
    )
    (out / "calibration.json").write_text(
        json.dumps(
            {
                "version": f"ts-{version}",
                "heads": {
                    "malicious": {"temperature": temperature},
                    "category": {"temperature": 1.0},
                    "severity": {"temperature": 1.0},
                },
            },
            indent=2,
        )
        + "\n"
    )
    # Expected raw logits from Python ONNX Runtime (CPU) for the probe states.
    sess = ort.InferenceSession(str(out / "model.onnx"), providers=["CPUExecutionProvider"])
    expected = []
    for text in PROBES:
        ids = tok.encode(text).ids
        if len(ids) > MAX_LEN:  # head + tail, as merlon_train.train.truncate_head_tail
            head = MAX_LEN * 2 // 3
            ids = ids[:head] + ids[len(ids) - (MAX_LEN - head) :]
        arr = np.array([ids], dtype=np.int64)
        mal, cat, sev = sess.run(None, {"input_ids": arr, "attention_mask": np.ones_like(arr)})
        expected.append(
            {
                "state": text,
                "tokens": len(ids),
                "malicious_logit": float(mal[0]),
                "category_logits": [float(v) for v in cat[0]],
                "severity_logits": [float(v) for v in sev[0]],
            }
        )
    (out / "expected.json").write_text(json.dumps(expected, indent=2) + "\n")


if __name__ == "__main__":
    root = Path(sys.argv[1])
    build(root / "tiny-v1", "tiny-v1", bias=-3.0, temperature=1.0)
    build(root / "tiny-v2", "tiny-v2", bias=-1.0, temperature=2.0)
    # Always-hostile and always-benign models, for end-to-end tests of what the policy does
    # with a confident answer and of hot swapping between them.
    build(root / "tiny-hot", "tiny-hot", bias=12.0, temperature=1.0)
    build(root / "tiny-cold", "tiny-cold", bias=-12.0, temperature=1.0)
