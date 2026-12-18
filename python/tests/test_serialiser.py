# SPDX-License-Identifier: Apache-2.0
"""Golden-file check: Python output must equal the Rust serialiser's, byte for byte."""

import json
from pathlib import Path

import pytest

from merlon_train.serialiser import serialise

GOLDEN = Path(__file__).resolve().parents[2] / "tests" / "corpora" / "serialiser"
CASES = sorted(GOLDEN.glob("*.json"))


def test_golden_files_exist() -> None:
    assert len(CASES) >= 4


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.stem)
def test_matches_rust(case: Path) -> None:
    ctx = json.loads(case.read_text(encoding="utf-8"))
    expected = case.with_suffix(".txt").read_bytes()
    assert serialise(ctx).encode("utf-8") == expected
