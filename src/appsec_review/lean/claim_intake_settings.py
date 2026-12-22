"""Settings of ``job_lean_claim_intake``: which findings to turn into claims, and what to compare with.

Every supplied file is named by its path inside the repository and its SHA-256, so a run records
exactly what it read.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,199}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_KEYS = frozenset({"enabled", "target", "run_findings", "run_states", "lists", "sarif", "inventory",
                   "inventory_sha256", "previous_round", "previous_round_sha256"})


@dataclass(frozen=True, slots=True)
class PinnedPath:
    """``sha256`` is the digest of the file or, for a saved round, of its ``bundle.json``."""

    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class SarifFile:
    """``source_id`` is part of every alert's claim ID, so it must stay the same between rounds."""

    file: PinnedPath
    source_id: str
    query_suite: str | None


def _flag(settings: Mapping[str, Any], name: str) -> bool:
    if type(settings[name]) is not bool:
        raise ValueError(f"{name} must be true or false")
    return bool(settings[name])


def _identifier(value: object, name: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"{name} must be an identifier of 1..200 characters")
    return value


def _pinned(path: object, sha256: object, name: str) -> PinnedPath:
    if (not isinstance(path, str) or not path or "\\" in path or PurePosixPath(path).is_absolute()
            or ".." in PurePosixPath(path).parts):
        raise ValueError(f"{name} must be a path inside the repository")
    if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
        raise ValueError(f"{name} requires a lowercase SHA-256 digest")
    return PinnedPath(path, sha256)


def _optional(settings: Mapping[str, Any], name: str) -> PinnedPath | None:
    path, sha256 = settings[name], settings[f"{name}_sha256"]
    return None if path == "" and sha256 == "" else _pinned(path, sha256, name)


def _rows(settings: Mapping[str, Any], name: str, keys: set[str], optional: frozenset[str] = frozenset()
          ) -> list[Mapping[str, Any]]:
    rows = settings[name]
    if not isinstance(rows, list | tuple):
        raise ValueError(f"{name} must be an array")
    for row in rows:
        if not isinstance(row, Mapping) or not keys <= set(row) <= keys | optional:
            raise ValueError(f"each entry of {name} requires {', '.join(sorted(keys))}")
    return list(rows)


@dataclass(frozen=True, slots=True)
class LeanClaimIntakeSettings:
    """``target`` is empty to use the target directory's name; ``run_states`` is empty to take every state."""

    enabled: bool
    target: str | None
    run_findings: bool
    run_states: tuple[str, ...]
    lists: tuple[PinnedPath, ...]
    sarif: tuple[SarifFile, ...]
    inventory: PinnedPath | None
    previous_round: PinnedPath | None

    @classmethod
    def from_mapping(cls, settings: Mapping[str, Any]) -> LeanClaimIntakeSettings:
        if set(settings) != _KEYS:
            raise ValueError(f"Lean claim intake requires exactly these settings: {', '.join(sorted(_KEYS))}")
        states = settings["run_states"]
        if not isinstance(states, list | tuple):
            raise ValueError("run_states must be an array")
        result = cls(
            _flag(settings, "enabled"),
            None if settings["target"] == "" else _identifier(settings["target"], "target"),
            _flag(settings, "run_findings"),
            tuple(_identifier(row, "run_states") for row in states),
            tuple(_pinned(row["path"], row["sha256"], "lists") for row in _rows(settings, "lists", {"path", "sha256"})),
            tuple(SarifFile(_pinned(row["path"], row["sha256"], "sarif"), _identifier(row["source_id"], "source_id"),
                            _identifier(row["query_suite"], "query_suite") if "query_suite" in row else None)
                  for row in _rows(settings, "sarif", {"path", "sha256", "source_id"}, frozenset({"query_suite"}))),
            _optional(settings, "inventory"), _optional(settings, "previous_round"),
        )
        if result.run_states and not result.run_findings:
            raise ValueError("run_states has no effect unless run_findings is true")
        if result.previous_round and not result.inventory:
            raise ValueError("previous_round requires inventory, because its claims are followed to the current code")
        if result.enabled and not (result.run_findings or result.lists or result.sarif or result.previous_round):
            raise ValueError("enabled Lean claim intake requires at least one source of findings")
        return result
