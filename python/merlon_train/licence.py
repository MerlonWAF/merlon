# SPDX-License-Identifier: Apache-2.0
"""Licence recorded in a trained model's card.json (docs/design.md section 12, ADR 0026).

Community models are Apache-2.0. Pro and Enterprise models are proprietary. The exporter
defaults to proprietary, so a model is never labelled Apache-2.0 unless the export says so.
"""

from __future__ import annotations

PROPRIETARY = "LicenseRef-Proprietary"
APACHE = "Apache-2.0"
LICENCES = (PROPRIETARY, APACHE)
DEFAULT = PROPRIETARY


def checked(value: str | None) -> str:
    """Return the licence to record, or raise on an unknown value."""
    if value is None:
        return DEFAULT
    if value not in LICENCES:
        raise ValueError(f"unknown model licence {value!r}; use one of {', '.join(LICENCES)}")
    return value
