"""The one place that decides how a report names the reviewed source.

A Git commit, a Perforce changelist and the fingerprint of the target's files are different things.
Only a real commit is ever returned as ``commit``; a fingerprint is always labelled as one.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Literal

from appsec_review.jobs.artifacts import TARGET_ACQUISITION_SYSTEM_MANIFEST
from appsec_review.runtime.artifacts import completed_instances, valid_git_commit

RevisionKind = Literal["git", "perforce", "fingerprint", "unknown"]

_SHORT = 12
_ABSENT = frozenset({"", "none", "null", "unknown"})
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")


@dataclass(frozen=True, slots=True)
class RevisionDisplay:
    kind: RevisionKind
    label: str
    value: str
    commit: str | None = None
    changelist: int | None = None
    fingerprint: str | None = None

    @property
    def short(self) -> str:
        return self.value[:_SHORT] if self.kind in ("git", "fingerprint") else self.value

    @property
    def text(self) -> str:
        """The labelled short form, such as ``Commit 0123456789ab`` or ``changelist 42``."""
        return self.short if self.kind == "perforce" else f"{self.label} {self.short}"

    def report_fields(self) -> dict[str, Any]:
        """The machine-readable form; ``target_commit`` is ``None`` unless there is a real commit."""
        return {
            "target_commit": self.commit,
            "target_changelist": self.changelist,
            "target_fingerprint": self.fingerprint,
            "target_revision_kind": self.kind,
            "target_revision": self.text,
        }


def _text(value: Any) -> str | None:
    cleaned = value.strip() if isinstance(value, str) else ""
    return None if cleaned.lower() in _ABSENT else cleaned


def _changelist(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def revision_display(*, commit: Any = None, changelist: Any = None, fingerprint: Any = None) -> RevisionDisplay:
    """Choose what to show: a valid Git commit, else a changelist, else the file fingerprint."""
    digest = _text(fingerprint)
    git_commit = valid_git_commit(commit)
    if git_commit is not None and git_commit != digest:
        return RevisionDisplay("git", "Commit", git_commit, commit=git_commit, fingerprint=digest)
    number = _changelist(changelist)
    if number is not None:
        return RevisionDisplay("perforce", "Perforce", f"changelist {number}", changelist=number, fingerprint=digest)
    if digest is not None:
        return RevisionDisplay("fingerprint", "File fingerprint", digest, fingerprint=digest)
    return RevisionDisplay("unknown", "Revision", "not recorded")


def revision_from_fields(fields: Mapping[str, Any]) -> RevisionDisplay:
    """The display for a report row, including older rows that carry only ``target_sha``."""
    return revision_display(
        commit=next(
            (found for found in map(valid_git_commit, map(fields.get, ("target_commit", "target_git_sha", "commit")))
             if found),
            None,
        ),
        changelist=fields.get("target_changelist"),
        fingerprint=_text(fields.get("target_fingerprint")) or fields.get("target_sha"),
    )


def acquired_changelist(run_root: Path) -> int | None:
    """The changelist all acquired components are at, or ``None`` if one is missing, differs or isn't Perforce."""
    artifact = TARGET_ACQUISITION_SYSTEM_MANIFEST
    found: set[int | None] = set()
    try:
        for _instance, attempt_dir, _status in completed_instances(Path(run_root), artifact.job):
            for path in sorted((attempt_dir / "out" / artifact.name).glob(artifact.pattern)):
                doc = _mapping(None if path.is_symlink() else json.loads(path.read_text(encoding="utf-8")))
                if doc.get("schema") != artifact.schema:
                    continue
                for component in _mapping(doc.get("identity")).values():
                    identity = _mapping(_mapping(component).get("identity"))
                    found.add(_changelist(identity.get("changelist")) if identity.get("kind") == "perforce" else None)
    except (OSError, ValueError):
        return None
    return found.pop() if len(found) == 1 else None


def run_revision(run_root: Path, *, run_doc: Mapping[str, Any], config: Mapping[str, Any]) -> RevisionDisplay:
    """The display for a run, from ``run.json``, its resolved configuration and its acquisition record."""
    target = _mapping(config.get("target"))
    configured_sha = _text(target.get("sha"))
    # A bare 64-character ``sha`` could be either a commit or a digest, so it counts as a digest.
    sha_is_commit = configured_sha is not None and _SHA1_RE.fullmatch(configured_sha) is not None
    commit = next(
        (found for found in map(valid_git_commit, (
            run_doc.get("target_git_sha"),
            target.get("commit"),
            target.get("commit_sha"),
            configured_sha if sha_is_commit else None,
        )) if found),
        None,
    )
    fingerprint = next(
        (found for found in map(_text, (
            run_doc.get("target_sha"),
            target.get("target_sha"),
            None if sha_is_commit else configured_sha,
            config.get("target_sha"),
            run_doc.get("source_fingerprint"),
        )) if found),
        None,
    )
    return revision_display(commit=commit, changelist=acquired_changelist(run_root), fingerprint=fingerprint)


__all__ = [
    "RevisionDisplay",
    "RevisionKind",
    "acquired_changelist",
    "revision_display",
    "revision_from_fields",
    "run_revision",
]
