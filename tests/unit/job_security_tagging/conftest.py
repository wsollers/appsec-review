from __future__ import annotations

import os
from pathlib import Path
import pytest


def _unseal_tree(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        try:
            os.chmod(dirpath, 0o755)
        except OSError:
            pass
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            if not os.path.islink(fpath):
                try:
                    os.chmod(fpath, 0o644)
                except OSError:
                    pass


@pytest.fixture(scope="session", autouse=True)
def _unseal_basetemp_on_teardown(tmp_path_factory: pytest.TempPathFactory):
    yield
    _unseal_tree(tmp_path_factory.getbasetemp())
