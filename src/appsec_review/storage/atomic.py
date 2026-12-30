from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, Iterable

from appsec_review.fault_context import activity

from .whole_file import read_pieces


_CANONICAL_JSON_OPTIONS: dict[str, Any] = {
    "sort_keys": True, "separators": (",", ":"), "ensure_ascii": False,
}


def timed_fsync(descriptor: int) -> None:
    """fsync counted and timed into the innermost operation span (no-op accounting without one)."""
    from appsec_review.observability.spans import count_work, operation_phase
    with operation_phase("storage.fsync"):
        os.fsync(descriptor)
    count_work("fsync_calls")


def copy_file(source: str | Path, destination: str | Path) -> str | Path:
    """Preserve copy2 semantics and count completed logical file copies, not physical I/O."""
    from appsec_review.observability.spans import count_work, operation_phase
    with operation_phase("storage.copy"):
        copied = shutil.copy2(source, destination)
    count_work("copy_bytes", Path(copied).stat().st_size)
    count_work("copy_objects")
    return copied


def canonical_json(value: Any) -> bytes:
    """The bytes under which a value is stored and hashed.

    Text that UTF-8 can't express, such as an odd file name of a target, is written as a JSON escape and reads back
    unchanged.
    """
    return (json.dumps(value, **_CANONICAL_JSON_OPTIONS) + "\n").encode("utf-8", "backslashreplace")


def canonical_json_sha256(value: Any) -> str:
    """Hash the canonical wire bytes without materializing the entire encoding."""
    digest = hashlib.sha256()
    for chunk in json.JSONEncoder(**_CANONICAL_JSON_OPTIONS).iterencode(value):
        digest.update(chunk.encode("utf-8", "backslashreplace"))
    digest.update(b"\n")
    return digest.hexdigest()


def atomic_bytes(path: Path, payload: bytes) -> None:
    atomic_chunks(path, (payload,))


def atomic_chunks(path: Path, chunks: Iterable[bytes]) -> None:
    """:func:`atomic_bytes` for content too large to hold in memory at once."""
    path = Path(path)
    with activity("file.open_temporary", path=path):
        path.parent.mkdir(parents=True, exist_ok=True)
        # Keep the temporary leaf short: run-owned directories and hash-addressed final names can
        # already approach the legacy Windows path limit.
        descriptor, temporary = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with activity("file.write_temporary", path=path), os.fdopen(descriptor, "wb") as stream:
            stream.writelines(chunks)
            stream.flush()
            timed_fsync(stream.fileno())
        with activity("file.publish_replace", path=path):
            os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def atomic_json(path: Path, value: Any) -> None:
    atomic_bytes(path, canonical_json(value))


def tool_input_json(path: Path, value: Any) -> None:
    """Atomically write JSON consumed by a non-root tool container."""
    atomic_json(path, value)
    Path(path).chmod(0o644)


def protected_json(path: Path, value: Any) -> None:
    """Create an immutable attempt-owned JSON artifact without a long temporary path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with activity("file.write_exclusive", path=path), path.open("xb") as stream:
        stream.write(canonical_json(value))
        stream.flush()
        timed_fsync(stream.fileno())
    try:
        path.chmod(0o600)
    except OSError:
        pass


def platform_file_sha256(path: Path) -> str:
    """SHA-256 of a repository-owned file: a template, a tool manifest, a runtime policy.

    This is platform identity, never target evidence, so the customer-review guard that
    :func:`file_sha256` applies does not run; a symbolic link or a missing file is still an error.
    """
    candidate = Path(path)
    if candidate.is_symlink() or not candidate.is_file():
        raise ValueError(f"platform file is missing or symbolic: {candidate.name}")
    digest = hashlib.sha256()
    with candidate.open("rb") as stream:
        for chunk in read_pieces(stream):
            digest.update(chunk)
    return digest.hexdigest()


def file_sha256(path: Path) -> str:
    from appsec_review.runtime.scope import require_hashable_evidence
    require_hashable_evidence(Path(path))
    digest = hashlib.sha256()
    size = 0
    with activity("file.open_read", path=path):
        stream = Path(path).open("rb")
    with stream:
        with activity("file.read_digest", path=path):
            for chunk in read_pieces(stream):
                digest.update(chunk)
                size += len(chunk)
    from appsec_review.observability.spans import count_work
    count_work("target_hash_bytes", size)
    count_work("target_hash_objects")
    return digest.hexdigest()
