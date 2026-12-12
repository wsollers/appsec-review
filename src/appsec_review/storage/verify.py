"""Verification of run-owned artifact identities before they are reused or republished."""

from __future__ import annotations

from collections.abc import Mapping
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any

from .atomic import file_sha256

_ATTEMPT_TARGET_RE = re.compile(r"^attempt_[0-9]{4,}$")


class ArtifactIntegrityError(ValueError):
    """An accepted run-owned artifact is missing, moved, retyped, resized, or changed."""


def _is_canonical_current_symlink(candidate: Path, parts: tuple[str, ...], index: int) -> bool:
    if index != 3 or len(parts) < 4 or parts[0] != "jobs" or parts[3] != "current":
        return False
    try:
        target = os.readlink(candidate)
    except OSError:
        return False
    return bool(_ATTEMPT_TARGET_RE.fullmatch(target))


def run_artifact(run_root: Path, path: Path) -> dict[str, Any]:
    """Return the ``path``/``sha256``/``size_bytes`` identity of a regular file inside ``run_root``."""
    from .validation import current_validation

    root = Path(run_root).resolve()
    candidate = Path(path)
    if candidate.is_symlink():
        raise ArtifactIntegrityError(f"artifact is not a run-owned file: {path}")
    val = current_validation(root)
    if val is not None and val.snapshot is not None:
        try:
            rel_cand = candidate.absolute().relative_to(Path(run_root).absolute()).as_posix()
        except ValueError:
            rel_cand = val.snapshot.run_relative(candidate) or ""
        if rel_cand:
            try:
                verified = val.snapshot.verify_run_file(rel_cand)
            except (FileNotFoundError, ValueError) as exc:
                raise ArtifactIntegrityError(f"artifact is not a run-owned file: {path}") from exc
            if verified is not None:
                _, rec = verified
                return {"path": rel_cand, "sha256": rec.sha256, "size_bytes": rec.size_bytes}
    resolved = candidate.resolve(strict=True)
    if root not in resolved.parents or (candidate.is_symlink()):
        raise ArtifactIntegrityError(f"artifact is not a run-owned file: {path}")
    try:
        rel = candidate.absolute().relative_to(Path(run_root).absolute()).as_posix()
        pure = PurePosixPath(rel)
        for idx, part in enumerate(pure.parts):
            comp = Path(run_root).absolute() / Path(*pure.parts[: idx + 1])
            if comp.is_symlink() and not _is_canonical_current_symlink(comp, pure.parts, idx):
                raise ArtifactIntegrityError(f"artifact path contains a non-canonical symlink: {path}")
        relative = rel
    except ValueError:
        relative = resolved.relative_to(root).as_posix()
    return {"path": relative, "sha256": file_sha256(resolved),
            "size_bytes": resolved.stat().st_size}


def verify_run_artifact(run_root: Path, identity: Mapping[str, Any], *, path_key: str = "path") -> Path:
    """Check containment, type, size, and SHA-256 of one recorded run-owned artifact.

    The recorded path must be relative and normalized; only the canonical
    ``jobs/<job_id>/<instance>/current -> attempt_<NNNN>`` symlink may be traversed, the final
    component must be a regular file, and when the identity records ``size_bytes`` it must match.
    """
    from .validation import current_validation

    relative = identity.get(path_key)
    expected = identity.get("sha256")
    if not isinstance(relative, str) or not isinstance(expected, str) or len(expected) != 64:
        raise ArtifactIntegrityError("artifact identity is incomplete")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts) \
            or pure.as_posix() != relative:
        raise ArtifactIntegrityError(f"artifact path is not a normalized run path: {relative!r}")
    root = Path(run_root).resolve()
    size = identity.get("size_bytes")
    val = current_validation(root)
    if val is not None and val.snapshot is not None:
        try:
            verified = val.snapshot.verify_run_file(
                relative,
                expected_sha256=expected,
                expected_size=int(size) if size is not None else None,
            )
        except FileNotFoundError as exc:
            raise ArtifactIntegrityError(f"accepted artifact is missing: {relative}") from exc
        except ValueError as exc:
            raise ArtifactIntegrityError(f"accepted artifact identity changed: {relative}") from exc
        if verified is not None:
            return verified[0].resolve(strict=False)
    current = root
    for index, part in enumerate(pure.parts):
        current = current / part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError as exc:
            raise ArtifactIntegrityError(f"accepted artifact is missing: {relative}") from exc
        if stat.S_ISLNK(mode):
            if not _is_canonical_current_symlink(current, pure.parts, index):
                raise ArtifactIntegrityError(f"accepted artifact path contains a symlink: {relative}")
            try:
                mode = current.stat().st_mode
            except FileNotFoundError as exc:
                raise ArtifactIntegrityError(f"accepted artifact is missing: {relative}") from exc
    resolved = current.resolve(strict=False)
    if resolved == root or root not in resolved.parents:
        raise ArtifactIntegrityError(f"accepted artifact escapes run: {relative}")
    if not stat.S_ISREG(mode):
        raise ArtifactIntegrityError(f"accepted artifact is not a regular file: {relative}")
    size = identity.get("size_bytes")
    if size is not None and current.stat().st_size != size:
        raise ArtifactIntegrityError(f"accepted artifact size changed: {relative}")
    if file_sha256(current) != expected:
        raise ArtifactIntegrityError(f"accepted artifact identity changed: {relative}")
    return current
