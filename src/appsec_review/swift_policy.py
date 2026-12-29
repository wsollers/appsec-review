"""Central Swift execution and artifact-acceptance policy.

Swift inventory is always allowed. When the typed global toggle is false, every producer excludes
Swift inputs and every consumer rejects Swift-derived material. The run-owned resolved
configuration is authoritative at acceptance boundaries so stale handoffs and indexes cannot
bypass the dispatch policy.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path, PurePosixPath
import stat
import time
from typing import Any

from appsec_review.storage import file_sha256


SWIFT_KNOWN_GAP = (
    "KNOWN_GAP: Swift execution is disabled by tools.enable_swift=false; Swift remains inventoried "
    "but no Swift-derived analysis, evidence, history, build, artifact, finding, or prioritization "
    "input is accepted"
)
SWIFT_ENABLED_GAP = (
    "KNOWN_GAP: Swift execution is enabled, but support remains bounded by available producers and "
    "platforms; CodeQL Swift requires an accepted macOS executor and Tree-sitter requires a pinned "
    "Swift grammar"
)


def is_swift_language(value: object) -> bool:
    return isinstance(value, str) and value.strip().lower() == "swift"


_SWIFT_LANGUAGE_KEYS = frozenset({"language", "source_language", "producer_language"})
_SWIFT_PATH_KEYS = frozenset({"path", "file", "source", "source_path", "relative_path"})


def is_swift_path(value: object) -> bool:
    if not isinstance(value, str) or ".swift" not in value.lower():
        return False
    return PurePosixPath(value.replace("\\", "/")).suffix.lower() == ".swift"


_KEPT = ("swift-enabled", "snapshot", "stamps")


def _stamps(run_root: Path) -> tuple[tuple[int, ...], ...] | None:
    """What changes when one of the files does. None if a file is missing or no plain file at this place.

    ``run_root`` is the resolved root of the validation. It and the folders below it must be real folders: files
    moved away and linked back keep their stamps, but are refused when they are verified.
    """
    from appsec_review.storage.validation_snapshot import _full_stamp

    try:
        if not all(stat.S_ISDIR(os.lstat(f"{run_root}{folder}").st_mode) for folder in ("", "/data", "/data/configuration")):
            return None
        found = [os.lstat(f"{run_root}/data/configuration/{name}") for name in ("manifest.json", "resolved.json")]
    except OSError:
        return None
    return tuple(map(_full_stamp, found)) if all(stat.S_ISREG(item.st_mode) for item in found) else None


def _settled(stamps: Sequence[Sequence[int]]) -> bool:
    """Whether a later change must show in the stamps. Right after a write the clock may be too coarse for that."""
    from appsec_review.storage.validation_snapshot import _SETTLED_NS

    return time.time_ns() - max(max(stamp[3], stamp[4]) for stamp in stamps) > _SETTLED_NS


def swift_enabled_from_run(run_root: Path) -> bool:
    """Read the hash-verified immutable run setting; fail closed if it is malformed.

    With a validation snapshot both files are verified on first use, and again once one isn't the same file any
    more. Only their stamps are compared on each call: a retrieval step can ask close to a million times.
    """
    from appsec_review.storage.validation import _alias_key, current_validation

    validation = current_validation(Path(run_root))
    stamps = None
    if validation is not None and validation.snapshot is not None:
        stamps = _stamps(validation.run_root)
        if stamps is not None and validation.records.get(_KEPT) == (validation.snapshot.snapshot_sha256, stamps):
            return validation.snapshot.swift_enabled
    configuration = Path(run_root) / "data" / "configuration"
    manifest_path = configuration / "manifest.json"
    resolved_path = configuration / "resolved.json"
    if not manifest_path.exists() and not resolved_path.exists():
        return False
    if validation is not None and validation.snapshot is not None:
        snap = validation.snapshot
        if (
            "data/configuration/manifest.json" in snap.files
            and "data/configuration/resolved.json" in snap.files
        ):
            try:
                snap.verify_run_file("data/configuration/manifest.json")
                snap.verify_run_file("data/configuration/resolved.json")
            except (FileNotFoundError, ValueError) as exc:
                raise ValueError("run-owned Swift execution policy is unavailable") from exc
            # Taken before the check, so a file changed during it doesn't match next time.
            if stamps is not None and _settled(stamps):
                with validation.lock:
                    validation.records[_KEPT] = (snap.snapshot_sha256, stamps)
            return snap.swift_enabled
    cache_key: tuple[str, str, str] | None = None
    if validation is not None:
        try:
            cache_key = ("swift-enabled", repr(_alias_key(manifest_path)), repr(_alias_key(resolved_path)))
        except OSError:
            cache_key = None
        else:
            with validation.lock:
                if cache_key in validation.records:
                    return bool(validation.records[cache_key])
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if file_sha256(resolved_path) != manifest.get("resolved_sha256"):
            raise ValueError("run-owned resolved configuration hash mismatch")
        document = json.loads(resolved_path.read_text(encoding="utf-8"))
        value = document.get("tools", {}).get("enable_swift", False)
    except (OSError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("run-owned Swift execution policy is unavailable") from exc
    if not isinstance(value, bool):
        raise ValueError("run-owned tools.enable_swift must be a Boolean")
    if validation is not None and cache_key is not None:
        with validation.lock:
            validation.records[cache_key] = value
    return value


def _explicit_swift(value: object, key: str | None = None) -> bool:
    value_type = type(value)
    if value_type is dict:
        return any(_explicit_swift(item, name if type(name) is str else str(name))
                   for name, item in value.items())
    if value_type is list or value_type is tuple:
        return any(_explicit_swift(item, key) for item in value)
    if value_type in (int, float, bool, type(None), bytes, bytearray):
        return False
    if value_type is not str:
        if isinstance(value, Mapping):
            return any(_explicit_swift(item, str(name)) for name, item in value.items())
        if isinstance(value, Sequence):
            return any(_explicit_swift(item, key) for item in value)
        return False
    if not key:
        return False
    name = key.lower()
    if name in _SWIFT_LANGUAGE_KEYS:
        return is_swift_language(value)
    if name in _SWIFT_PATH_KEYS:
        return is_swift_path(value)
    return False


def reject_swift_derived(value: object, *, enabled: bool, context: str) -> None:
    """Reject explicitly typed/path-bound Swift material while the policy is disabled."""
    if not enabled and _explicit_swift(value):
        raise ValueError(f"{context} contains Swift-derived material while tools.enable_swift=false")


def contains_swift_derived(value: object) -> bool:
    return _explicit_swift(value)


def swift_coverage_cell_is_gap(payload: Mapping[str, Any]) -> bool:
    """Allow the durable Swift inventory/KNOWN_GAP row, never a positive analysis claim."""
    if payload.get("record_type") != "coverage_cell" or not is_swift_language(payload.get("language")):
        return False
    lanes = payload.get("lanes")
    if not isinstance(lanes, Mapping):
        return False
    return all(
        name == "source" or (isinstance(cell, Mapping) and cell.get("state") == "unavailable")
        for name, cell in lanes.items()
    )


def filter_swift_files(values: Sequence[Mapping[str, Any]], *, enabled: bool) -> tuple[Mapping[str, Any], ...]:
    if enabled:
        return tuple(values)
    return tuple(item for item in values if not (
        is_swift_language(item.get("language")) or is_swift_path(item.get("path"))))


def swift_inventory_count(values: Sequence[Mapping[str, Any]]) -> int:
    return sum(is_swift_language(item.get("language")) or is_swift_path(item.get("path")) for item in values)
