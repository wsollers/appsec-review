"""Compatibility shim for provenance receipt verification in unit tests."""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any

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
