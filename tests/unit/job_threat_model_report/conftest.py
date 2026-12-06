"""Shared fixtures for threat-model unit tests."""
from __future__ import annotations

import os
import pytest


@pytest.fixture(scope="session", autouse=True)
def _unseal_basetemp_on_teardown(tmp_path_factory):
    yield
    basetemp = tmp_path_factory.getbasetemp()
    for root, dirs, files in os.walk(basetemp):
        for d in dirs:
            p = os.path.join(root, d)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
        for f in files:
            p = os.path.join(root, f)
            if not os.path.islink(p):
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
