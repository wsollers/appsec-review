"""Which recordings of ``job_linked_binary_index`` are about the build that made a database."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from appsec_review.jobs.artifacts import LINKED_BINARY_INDEX_SUMMARY, LINKED_BINARY_RECORDINGS
from appsec_review.machine_faults import shows_machine_fault
from appsec_review.reachability.identity import BinaryEvidence, converter_identity
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import file_sha256

from .container import captured_database

NOT_LISTED = "binaries.txt of the evidence folder doesn't list it"
OF_BUILD = "of this build"      # when it isn't about a single binary


@dataclass(frozen=True, slots=True)
class Recording:
    binary: str             # path in the build
    binary_sha256: str
    path: Path
    sha256: str


@dataclass(frozen=True, slots=True)
class LinkedBinaries:
    recordings: tuple[Recording, ...] = ()
    unused: tuple[tuple[str, str], ...] = ()    # what isn't used, and why
    retry: bool = False                         # a restart may do better

    def identity(self) -> dict[str, Any] | None:
        """For the identity of a store that has the facts of these recordings. None if there are none."""
        if not self.recordings:
            return None
        return {"converter": converter_identity(), "recordings": sorted(item.sha256 for item in self.recordings)}

    def without(self, failed: Mapping[str, str], *, retry: bool = False) -> LinkedBinaries:
        """``failed``: why a recording gave no facts, by the SHA-256 of its binary."""
        return replace(self, recordings=tuple(item for item in self.recordings if item.binary_sha256 not in failed),
                       unused=(*self.unused, *((item.binary, failed[item.binary_sha256]) for item in self.recordings
                                               if item.binary_sha256 in failed)), retry=self.retry or retry)

    def gaps(self) -> list[str]:
        return [f"what the linked binary {name} says about calls isn't used: {reason}"[:460] for name, reason in self.unused]


def _summary(run_root: Path) -> dict[str, Any] | None:
    try:
        found = resolve_artifact_inputs(run_root, LINKED_BINARY_INDEX_SUMMARY)
    except FileNotFoundError:   # The run doesn't have the job.
        return None
    document = json.loads(found[0].path.read_text(encoding="utf-8")) if found else None
    if document is not None and document.get("schema") != LINKED_BINARY_INDEX_SUMMARY.schema:
        raise ValueError(f"the summary has the schema {document.get('schema')!r}, not {LINKED_BINARY_INDEX_SUMMARY.schema}")
    return document


def _placed_by_hand(evidence: BinaryEvidence) -> set[str]:
    """The binaries that the files in the evidence folder are about."""
    found = set()
    for path in evidence.files:
        with path.open(encoding="utf-8") as stream:
            try:
                found.add(str(json.loads(stream.readline())["binary_sha256"]))
            except (ValueError, KeyError, TypeError):
                pass    # Building the store says what is wrong with it.
    return found


def linked_binaries(run_root: Path, scope_id: str, evidence: BinaryEvidence, *, missing: str = "") -> LinkedBinaries:
    """The recordings of the build whose captured database the scope uses. A file placed by hand counts more than a recording.

    ``missing``: what a gap says if ``job_linked_binary_index`` has no accepted output. Without it, that is no gap.
    """
    try:
        summary = _summary(run_root)
        if summary is None and missing:
            # Nothing to retry here: once the index job has an accepted output, this job runs again anyway.
            return LinkedBinaries(unused=((OF_BUILD, missing),))
        recorded = [row for row in (summary or {}).get("binaries") or () if row["recording"]]
        database = captured_database(run_root, scope_id) if recorded else None
        rows = [row for row in recorded if row["database"] == database]
        if not rows or database is None:
            return LinkedBinaries()
        published = {item.path.name: item.path for item in resolve_artifact_inputs(run_root, LINKED_BINARY_RECORDINGS)}
        known, usable, unused = _placed_by_hand(evidence), [], []
        for row in rows:
            name, binary = str(row["path"]), str(row["sha256"])
            if binary in known:
                continue
            path = published.get(str(row["recording"]))
            if evidence.binaries and binary not in evidence.binaries:
                unused.append((name, NOT_LISTED))
            elif path is None or file_sha256(path) != row["recording_sha256"]:
                unused.append((name, "its recording isn't the one that the job published"))
            else:
                known.add(binary)
                usable.append(Recording(name, binary, path, str(row["recording_sha256"])))
        return LinkedBinaries(tuple(usable), tuple(unused))
    except Exception as exc:
        # Never a reason to stop: the store without these facts leaves more open, not less.
        return LinkedBinaries(unused=((OF_BUILD, f"{type(exc).__name__}: {exc}"),), retry=shows_machine_fault(exc))


__all__ = ["NOT_LISTED", "LinkedBinaries", "Recording", "linked_binaries"]
