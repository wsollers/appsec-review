from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from appsec_review.storage import shared


if not hasattr(shared, "verify_receipt"):
    def _verify_receipt(run_root: Path, reference: Mapping[str, Any]) -> dict[str, Any]:
        path = shared.verify_reference(run_root, reference)
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, Mapping) or value.get("schema") != shared.RECEIPT_SCHEMA:
            raise ValueError("shared artifact receipt schema mismatch")
        obj = value.get("object")
        if not isinstance(obj, Mapping):
            raise ValueError("shared artifact receipt object missing")
        shared.verify_reference(run_root, obj)
        for dep in value.get("dependencies", ()):
            if isinstance(dep, Mapping):
                shared.verify_reference(run_root, dep)
        return dict(value)

    shared.verify_receipt = _verify_receipt  # type: ignore[attr-defined]


if not hasattr(shared.SharedArtifacts, "consume_receipt"):
    def _consume_receipt(self: shared.SharedArtifacts, source: Mapping[str, Any]) -> dict[str, Any]:
        shared.verify_receipt(self.run_root, source)  # type: ignore[attr-defined]
        return dict(source)

    shared.SharedArtifacts.consume_receipt = _consume_receipt  # type: ignore[attr-defined]
