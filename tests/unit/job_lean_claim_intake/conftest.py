from collections.abc import Iterator
from pathlib import Path

import pytest

from appsec_review.runtime.artifacts import unseal_tree

from .review import Review


@pytest.fixture
def review(tmp_path: Path) -> Iterator[Review]:
    yield Review(tmp_path)
    unseal_tree(tmp_path)
