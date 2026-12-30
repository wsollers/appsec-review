"""References that stand for a unit's rows in an attempt-level ``result.json``.

A job names its internal units in ``Job.internal_units``. The attempt result then carries, for each of
them, the digest of the unit's own ``result.json`` instead of a second copy of its rows. An attempt
written before this has the rows inline; the readers here accept both forms.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

from appsec_review.runtime.artifacts import unit_step_dir
from appsec_review.storage.shared import safe_path
from appsec_review.storage.whole_file import read_file_bytes

UNIT_RESULT_REFERENCE_SCHEMA = "appsec-review/unit-result-reference/1"
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _collect_file_references(node: Any, found: dict[str, str]) -> None:
    """Add the first digest given for each path below ``node``, in the order the handoff reader meets them."""
    if isinstance(node, dict):
        path, sha256 = node.get("path"), node.get("sha256")
        if isinstance(path, str) and path and isinstance(sha256, str) and len(sha256) == 64:
            found.setdefault(path, sha256)
        node = node.values()
    for child in node:
        if isinstance(child, (dict, list)):
            _collect_file_references(child, found)


def _is_file_reference(value: Any) -> bool:
    return (isinstance(value, Mapping) and isinstance(value.get("path"), str)
            and isinstance(value.get("sha256"), str) and len(value["sha256"]) == 64)


def _is_count(key: str, value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and key.endswith(("_count", "_total"))


def unit_result_reference(run_root: Path, result_path: Path, output: dict[str, Any], *,
                          sha256: str, size_bytes: int) -> dict[str, Any]:
    """What the attempt result keeps of ``output``, which the caller has read from ``result_path``.

    ``references`` lists the run's files that the rows name, so that the accepted handoff still binds
    every one of them. As for inline rows, that list holds only files that exist, with the first digest
    given for each: a row that names a missing file, or gives another digest, stays in the unit's file,
    where the acceptance audits check every row.
    """
    root = Path(run_root).resolve()
    kept: dict[str, Any] = {}
    for key, value in output.items():
        if key in {"terminal_status", "degraded_after_retry_fault"} or _is_count(str(key), value):
            kept[key] = value
        elif _is_file_reference(value):
            kept[key] = {name: value[name] for name in ("path", "sha256", "size_bytes") if name in value}
    found: dict[str, str] = {}
    _collect_file_references(output, found)
    # Most rows name files of the target, not of the run: the cheap test goes first.
    references = [{"path": path, "sha256": digest} for path, digest in found.items()
                  if os.path.isfile(root / path) and root in (root / path).resolve().parents]
    return {
        **kept,
        "unit_result": {
            "schema": UNIT_RESULT_REFERENCE_SCHEMA,
            "path": result_path.resolve().relative_to(root).as_posix(),
            "sha256": sha256,
            "size_bytes": size_bytes,
        },
        "references": references,
    }


def reference_internal_outputs(run_root: Path, attempt_root: Path, internal_units: tuple[str, ...],
                               result: Mapping[str, Any]) -> dict[str, Any]:
    """``result`` with the rows of the internal units replaced; each unit's file must hold those rows."""
    outputs = result.get("outputs")
    if not internal_units or not isinstance(outputs, Mapping):
        return dict(result)
    replaced = dict(outputs)
    for unit_id in internal_units:
        if unit_id not in replaced or unit_result_of(replaced[unit_id]) is not None:
            continue
        path = unit_step_dir(attempt_root, unit_id) / "result.json"
        if not path.is_file():
            raise ValueError(f"completed unit result missing: {unit_id}")
        raw = read_file_bytes(path)
        output = json.loads(raw.decode("utf-8"))
        replaced[unit_id] = unit_result_reference(
            run_root, path, output, sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw))
    return {**result, "outputs": replaced}


def unit_result_of(output: Any) -> Mapping[str, Any] | None:
    """The reference to the unit's own result file, or None when ``output`` holds the rows itself."""
    if not isinstance(output, Mapping):
        return None
    reference = output.get("unit_result")
    if not isinstance(reference, Mapping) or reference.get("schema") != UNIT_RESULT_REFERENCE_SCHEMA:
        return None
    path, sha256 = reference.get("path"), reference.get("sha256")
    if not isinstance(path, str) or not isinstance(sha256, str) or _SHA256_RE.fullmatch(sha256) is None:
        raise ValueError("unit result reference is invalid")
    return reference


def unit_result_path(run_root: Path, reference: Mapping[str, Any]) -> Path:
    """The file ``reference`` names; it must be a regular file of this run."""
    path = safe_path(run_root, str(reference["path"]))
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"completed unit result missing: {reference['path']}")
    return path


def unit_output(run_root: Path, output: Mapping[str, Any]) -> Mapping[str, Any]:
    """The unit's full output: ``output`` itself, or the rows from the verified file it refers to."""
    reference = unit_result_of(output)
    if reference is None:
        return output
    raw = read_file_bytes(unit_result_path(run_root, reference))
    if hashlib.sha256(raw).hexdigest() != reference["sha256"]:
        raise ValueError(f"completed unit result hash mismatch: {reference['path']}")
    decoded = json.loads(raw.decode("utf-8"))
    if not isinstance(decoded, Mapping):
        raise ValueError(f"completed unit result is not a mapping: {reference['path']}")
    return decoded
