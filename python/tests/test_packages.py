# SPDX-License-Identifier: Apache-2.0
import importlib

import pytest

PACKAGES = ["merlon_judge_service", "merlon_train", "merlon_review"]


@pytest.mark.parametrize("name", PACKAGES)
def test_package_imports_with_version(name: str) -> None:
    module = importlib.import_module(name)
    assert module.__version__ == "0.0.1"
