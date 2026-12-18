# SPDX-License-Identifier: Apache-2.0
"""The Tier 2 encoder with three heads (docs/design.md 5.4, 5.9; ADR 0012, 0013).

``malicious`` is one logit (binary), ``category`` a softmax over the nine categories and
``severity`` a softmax over levels 1 to 5, trained with neighbour-smoothed labels so that
near misses cost less (an ordinal loss that still exports as a plain distribution).
All three outputs are raw logits; calibration is applied later from ``calibration.json``.
"""

from __future__ import annotations

import torch
from torch import nn

from merlon_train.synthetic import CATEGORIES

N_CATEGORIES = len(CATEGORIES)
N_SEVERITY = 5


class MerlonModel(nn.Module):
    def __init__(self, encoder: nn.Module, hidden: int, dropout: float = 0.1) -> None:
        super().__init__()
        self.encoder = encoder
        self.drop = nn.Dropout(dropout)
        self.malicious = nn.Linear(hidden, 1)
        self.category = nn.Linear(hidden, N_CATEGORIES)
        self.severity = nn.Linear(hidden, N_SEVERITY)

    def forward(
        self, input_ids: torch.Tensor, attention_mask: torch.Tensor
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        h = self.encoder(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
        mask = attention_mask.unsqueeze(-1).to(h.dtype)
        pooled = self.drop((h * mask).sum(1) / mask.sum(1).clamp(min=1.0))  # mean pooling
        return self.malicious(pooled).squeeze(-1), self.category(pooled), self.severity(pooled)


def build(base_dir: str, dropout: float = 0.1) -> MerlonModel:
    from transformers import AutoModel

    enc = AutoModel.from_pretrained(base_dir, attn_implementation="sdpa", use_kernels=False)
    return MerlonModel(enc, enc.config.hidden_size, dropout)


def severity_targets(severity: torch.Tensor, sigma: float = 0.7) -> torch.Tensor:
    """Gaussian-smoothed one-hot over levels 1..5 for integer severities ``severity``."""
    levels = torch.arange(1, N_SEVERITY + 1, device=severity.device).float()
    d = (levels[None, :] - severity[:, None].float()) ** 2
    w = torch.exp(-d / (2 * sigma**2))
    return w / w.sum(1, keepdim=True)
