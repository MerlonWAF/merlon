# SPDX-License-Identifier: Apache-2.0
"""The licence recorded in card.json: proprietary by default, Apache-2.0 only when asked."""

import pytest

from merlon_train import licence


def test_default_is_proprietary() -> None:
    assert licence.checked(None) == "LicenseRef-Proprietary"
    assert licence.DEFAULT == "LicenseRef-Proprietary"


def test_apache_is_accepted_when_named() -> None:
    assert licence.checked("Apache-2.0") == "Apache-2.0"


@pytest.mark.parametrize("value", ["MIT", "apache-2.0", "", "LicenseRef-Proprietary "])
def test_unknown_values_are_rejected(value: str) -> None:
    with pytest.raises(ValueError, match="unknown model licence"):
        licence.checked(value)
