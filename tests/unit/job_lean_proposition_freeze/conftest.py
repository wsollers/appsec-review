"""A repository in which the freeze job can run."""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from appsec_review.runtime.artifacts import unseal_tree

from .run import Bench, bench


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Bench]:
    yield bench(tmp_path, monkeypatch)
    unseal_tree(tmp_path)
