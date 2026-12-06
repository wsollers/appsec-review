"""Compatibility shim and basetemp unsealing for CBMC unit tests."""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
from pathlib import Path
from typing import Any

import pytest

from appsec_review.storage import shared

if not hasattr(shared, "verify_receipt"):
    def _verify_receipt(run_root: Path, reference: Mapping[str, Any]) -> dict[str, Any]:
        root = Path(run_root)
        path = shared.verify_reference(root, reference)
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or document.get("schema") != shared.RECEIPT_SCHEMA:
            raise ValueError("shared artifact receipt schema is invalid")
        obj = document.get("object")
        if not isinstance(obj, Mapping):
            raise ValueError("shared artifact receipt object is invalid")
        shared.verify_reference(root, obj)
        return document

    shared.verify_receipt = _verify_receipt  # type: ignore[attr-defined]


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


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_teardown(item: pytest.Item):
    tmp = getattr(item, "funcargs", {}).get("tmp_path")
    if isinstance(tmp, Path):
        _make_writable(tmp)
    yield


@pytest.fixture(scope="session", autouse=True)
def _unseal_basetemp_on_teardown(tmp_path_factory: pytest.TempPathFactory):
    yield
    _make_writable(tmp_path_factory.getbasetemp())
