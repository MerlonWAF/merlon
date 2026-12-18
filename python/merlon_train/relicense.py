# SPDX-License-Identifier: Apache-2.0
"""Set the licence recorded in an exported model's ``card.json``.

    python -m merlon_train.relicense --model models/m17-1024-fp16 --licence Apache-2.0

The exporters take ``--licence`` and default to proprietary, so a model trained before a
Community release says ``LicenseRef-Proprietary``. ``merlon_train.publish`` refuses that. This
rewrites only the card's ``licence`` field (and drops the stale ``training_data_terms`` note);
the weights, tokenizer, calibration and gate report are untouched, so the gate still applies.
The upstream base model keeps its own licence under ``base_model``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from merlon_train import licence

STALE = ("training_data_terms",)


def relicense(model: Path, value: str) -> tuple[str, str]:
    """Rewrite ``model/card.json`` with licence ``value``. Returns (old, new)."""
    new = licence.checked(value)
    card_path = model / "card.json"
    card = json.loads(card_path.read_text(encoding="utf-8"))
    if not isinstance(card, dict) or "version" not in card:
        raise ValueError(f"{card_path} is not a model card (no version)")
    old = card.get("licence", licence.DEFAULT)
    out = {}
    for key, val in card.items():  # keep the field order
        if key in STALE:
            continue
        out[key] = new if key == "licence" else val
    out.setdefault("licence", new)
    text = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
    fd, tmp = tempfile.mkstemp(dir=model, prefix=".card.", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, card_path)
    return old, new


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--model", type=Path, required=True, help="exported model directory")
    p.add_argument("--licence", required=True, choices=licence.LICENCES)
    a = p.parse_args(argv)
    try:
        old, new = relicense(a.model, a.licence)
    except (OSError, ValueError) as e:
        print(f"relicense: {e}", file=sys.stderr)
        return 1
    print(f"{a.model / 'card.json'}: licence {old} -> {new}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
