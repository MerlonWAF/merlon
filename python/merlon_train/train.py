# SPDX-License-Identifier: Apache-2.0
"""Fine-tunes the three-head model on the corpus, calibrates it and exports a release.

    python -m merlon_train.train --base PATH --corpus DIR --out models/<version>

Steps: train (bf16, length-bucketed batches) -> predict validation -> fit temperature per
head -> write ``calibration.json`` -> export ONNX + tokenizer -> ``card.json``. The release
gate (``merlon_train.gate``) is a separate command so it can also judge older models. The
corpus needs a passing data audit first (``merlon_train.audit``, ADR 0035).
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from pathlib import Path

import numpy as np

from merlon_train import calibration as cal
from merlon_train import licence
from merlon_train.synthetic import CATEGORIES

CAT_INDEX = {c: i for i, c in enumerate(CATEGORIES)}


def load_split(path: Path, limit: int | None = None, seed: int = 0) -> list[dict]:
    rows = [json.loads(line) for line in path.open()]
    if limit and len(rows) > limit:
        rows = random.Random(seed).sample(rows, limit)
    return rows


def encode_rows(tok, rows: list[dict], max_len: int) -> list[list[int]]:
    """Token ids per row. Over-long states keep head and tail (the middle is dropped)."""
    ids = tok([r["state"] for r in rows], add_special_tokens=True, truncation=False)["input_ids"]
    return [truncate_head_tail(seq, max_len) for seq in ids]


def truncate_head_tail(seq: list[int], max_len: int) -> list[int]:
    """Keeps the first two thirds and the last third of ``max_len`` tokens."""
    if len(seq) <= max_len:
        return seq
    head = max_len * 2 // 3
    return seq[:head] + seq[len(seq) - (max_len - head) :]


def labels(rows: list[dict]) -> dict[str, np.ndarray]:
    """Label arrays. ``-1`` marks an unknown category/severity (masked out of the loss)."""
    cat = np.array(
        [CAT_INDEX.get(r["category"], -1) if r["category"] is not None else -1 for r in rows]
    )
    sev = np.array([r["severity"] if r["severity"] else -1 for r in rows])
    return {"malicious": np.array([r["malicious"] for r in rows]), "category": cat, "severity": sev}


def batches(ids: list[list[int]], size: int, pad: int, *, shuffle: bool, seed: int = 0):
    """Yields (indices, input_ids, attention_mask); similar lengths are grouped together."""
    import torch

    order = sorted(range(len(ids)), key=lambda i: len(ids[i]))
    chunks = [order[i : i + size] for i in range(0, len(order), size)]
    if shuffle:
        random.Random(seed).shuffle(chunks)
    for idx in chunks:
        n = max(len(ids[i]) for i in idx)
        x = torch.full((len(idx), n), pad, dtype=torch.long)
        m = torch.zeros((len(idx), n), dtype=torch.long)
        for r, i in enumerate(idx):
            x[r, : len(ids[i])] = torch.tensor(ids[i])
            m[r, : len(ids[i])] = 1
        yield idx, x, m


def predict_logits(model, ids, pad, device, batch: int = 64) -> dict[str, np.ndarray]:
    import torch

    model.eval()
    out = {
        "malicious": np.zeros(len(ids), np.float32),
        "category": np.zeros((len(ids), len(CATEGORIES)), np.float32),
        "severity": np.zeros((len(ids), 5), np.float32),
    }
    with torch.no_grad(), torch.autocast(device, dtype=torch.bfloat16):
        for idx, x, m in batches(ids, batch, pad, shuffle=False):
            mal, cat, sev = model(x.to(device), m.to(device))
            out["malicious"][idx] = mal.float().cpu().numpy()
            out["category"][idx] = cat.float().cpu().numpy()
            out["severity"][idx] = sev.float().cpu().numpy()
    return out


def softmax(z: np.ndarray) -> np.ndarray:
    z = z - z.max(-1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(-1, keepdims=True)


def fit_calibration(logits: dict[str, np.ndarray], y: dict[str, np.ndarray]) -> dict:
    """Temperature per head, fitted on held-out logits. Returns ``calibration.json`` heads."""
    p = 1 / (1 + np.exp(-logits["malicious"].astype(np.float64)))
    heads = {"malicious": {"temperature": cal.fit_temperature_binary(p, y["malicious"])}}
    for name in ("category", "severity"):
        known = y[name] >= 0
        probs = softmax(logits[name][known].astype(np.float64))
        target = y[name][known] if name == "category" else y[name][known] - 1
        heads[name] = {"temperature": cal.fit_temperature_multiclass(probs, target)}
    return heads


def train(a: argparse.Namespace) -> Path:
    import torch
    import torch.nn.functional as F
    from transformers import AutoTokenizer

    from merlon_train import export
    from merlon_train import model as mm

    torch.manual_seed(a.seed)
    random.seed(a.seed)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    tok = AutoTokenizer.from_pretrained(a.base)
    pad = tok.pad_token_id
    train_rows = load_split(a.corpus / "train.jsonl", a.train_limit, a.seed)
    val_rows = load_split(a.corpus / "val.jsonl", a.val_limit, a.seed)
    tr_ids, va_ids = encode_rows(tok, train_rows, a.max_len), encode_rows(tok, val_rows, a.max_len)
    ytr, yva = labels(train_rows), labels(val_rows)

    net = mm.build(a.base).to(device)
    enc_params = [p for n, p in net.named_parameters() if n.startswith("encoder.")]
    head_params = [p for n, p in net.named_parameters() if not n.startswith("encoder.")]
    opt = torch.optim.AdamW(
        [{"params": enc_params, "lr": a.lr}, {"params": head_params, "lr": a.lr * 5}],
        weight_decay=0.01,
    )
    accum = max(1, a.accum)
    steps = a.epochs * math.ceil(len(tr_ids) / a.batch) // accum
    warm = max(1, int(0.06 * steps))
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: min((s + 1) / warm, max(0.0, (steps - s) / max(1, steps - warm)))
    )
    step, micro, t0 = 0, 0, time.time()
    for epoch in range(a.epochs):
        net.train()
        for idx, x, m in batches(tr_ids, a.batch, pad, shuffle=True, seed=a.seed + epoch):
            x, m = x.to(device), m.to(device)
            mal_y = torch.tensor(ytr["malicious"][idx], device=device).float()
            cat_y = torch.tensor(ytr["category"][idx], device=device)
            sev_y = torch.tensor(ytr["severity"][idx], device=device)
            with torch.autocast(device, dtype=torch.bfloat16):
                mal, cat, sev = net(x, m)
            loss = F.binary_cross_entropy_with_logits(mal.float(), mal_y)
            if (cat_y >= 0).any():
                loss = loss + 0.5 * F.cross_entropy(cat.float(), cat_y, ignore_index=-1)
            k = sev_y >= 0
            if k.any():
                tgt = mm.severity_targets(sev_y[k])
                loss = loss + 0.3 * -(tgt * F.log_softmax(sev[k].float(), -1)).sum(-1).mean()
            (loss / accum).backward()
            micro += 1
            if micro % accum:
                continue
            torch.nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            opt.step()
            sched.step()
            opt.zero_grad(set_to_none=True)
            step += 1
            if step % 100 == 0:
                print(
                    f"epoch {epoch} step {step}/{steps} loss {loss.item():.4f} "
                    f"{time.time() - t0:.0f}s",
                    flush=True,
                )

    val_logits = predict_logits(net, va_ids, pad, device)
    heads = fit_calibration(val_logits, yva)
    a.out.mkdir(parents=True, exist_ok=True)
    version = a.out.name
    cal.write_calibration(a.out / "calibration.json", version, heads)
    net.cpu().eval()
    torch.save(net.state_dict(), a.out / "checkpoint.pt")  # lets export.py re-export (fp16, ...)
    export.to_onnx(net, a.out / "model.onnx")
    tok.save_pretrained(a.out / "_tok")
    (a.out / "tokenizer.json").write_bytes((a.out / "_tok" / "tokenizer.json").read_bytes())
    import shutil

    shutil.rmtree(a.out / "_tok")
    export.write_card(a, a.out, version, heads, train_rows, val_rows)
    return a.out


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", required=True, help="local ModernBERT-base directory")
    p.add_argument("--corpus", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True, help="models/<version>")
    p.add_argument("--epochs", type=int, default=2)
    p.add_argument("--batch", type=int, default=32)
    p.add_argument("--lr", type=float, default=3e-5)
    p.add_argument("--max-len", type=int, default=512)
    p.add_argument(
        "--accum",
        type=int,
        default=1,
        help="micro-batches per optimiser step (effective batch = batch * accum)",
    )
    p.add_argument("--base-revision", default=None, help="Hub commit of --base (for card.json)")
    p.add_argument(
        "--licence",
        choices=licence.LICENCES,
        default=licence.DEFAULT,
        help="licence recorded in card.json: Apache-2.0 for Community, proprietary otherwise",
    )
    p.add_argument("--seed", type=int, default=13)
    p.add_argument("--train-limit", type=int, default=None)
    p.add_argument("--val-limit", type=int, default=None)
    p.add_argument(
        "--skip-audit",
        action="store_true",
        help="train without a passing data audit of --corpus (ADR 0035); recorded in card.json",
    )
    a = p.parse_args()
    if a.skip_audit:
        a.data_audit = "skipped"
    else:
        from merlon_train.audit import require_pass

        require_pass(a.corpus)
        a.data_audit = "pass"
    out = train(a)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
