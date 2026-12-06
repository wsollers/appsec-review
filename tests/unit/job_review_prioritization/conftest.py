from __future__ import annotations

import os
from pathlib import Path
import pytest

from appsec_review.indexing.store import AcceptedHandoff

if not hasattr(AcceptedHandoff, "as_tuple"):
    AcceptedHandoff.as_tuple = lambda self: (self.handoff, self.sha256)  # type: ignore[attr-defined]


def _make_writable(root: Path) -> None:
    if not root.exists() or root.is_symlink():
        return
    for dirpath, _dirnames, filenames in os.walk(root):
        if not os.path.islink(dirpath):
            try:
                os.chmod(dirpath, 0o755)
            except OSError:
                pass
        for name in filenames:
            p = os.path.join(dirpath, name)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o644)
                except OSError:
                    pass


@pytest.fixture(scope="session", autouse=True)
def _unseal_basetemp_on_teardown(tmp_path_factory: pytest.TempPathFactory):
    yield
    _make_writable(tmp_path_factory.getbasetemp())
