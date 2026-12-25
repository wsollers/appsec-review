"""Read the target's Git commit from the submission record that launched a Dagster run."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any
from uuid import UUID

from appsec_review.runtime.artifacts import valid_git_commit

IDENTITY_TAG = "appsec/submission_identity"
_SCHEMA = "appsec-review/dagster-submission/1"
_MAX_BYTES = 1024 * 1024


def _read(path: Path) -> dict[str, Any] | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            raw = stream.read(_MAX_BYTES + 1)
        document = json.loads(raw) if len(raw) <= _MAX_BYTES else None
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def submitted_target_commit(
    repository_root: Path, *, dagster_run_id: str, identity_sha256: str | None, target: Path
) -> str | None:
    """The commit ``review_run.py`` established for ``target``, or ``None`` when no record proves one.

    The record must belong to this Dagster run and match the identity digest the run is tagged with. The
    commit is descriptive, so a missing or unreadable record isn't an error.
    """
    try:
        if not identity_sha256 or str(UUID(dagster_run_id)) != dagster_run_id:
            return None
    except ValueError:
        return None
    directory = Path(repository_root) / "runs" / "metadata" / "dagster-submission"
    for name in ("active.json", f"{dagster_run_id}.json"):
        record = _read(directory / name)
        if record is None or record.get("schema") != _SCHEMA or record.get("dagster_run_id") != dagster_run_id:
            continue
        identity = record.get("identity")
        if not isinstance(identity, dict) or not isinstance(identity.get("target"), str):
            return None
        encoded = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
        if hashlib.sha256(encoded).hexdigest() != identity_sha256:
            return None
        if os.path.normpath(identity["target"]) != os.path.normpath(target):
            return None
        return valid_git_commit(identity.get("target_commit"))
    return None


__all__ = ["IDENTITY_TAG", "submitted_target_commit"]
