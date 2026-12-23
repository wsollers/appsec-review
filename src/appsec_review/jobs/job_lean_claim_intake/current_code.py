"""Establish which source the run is about, and check that the function inventory describes it.

The review records a digest of the target tree. Inventories, scans and lists name a commit. Both
have to be known for one snapshot before the two can be compared.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from appsec_review.jobs.cataloging import _walk_files
from appsec_review.lean.determination.continuity import FollowedRound, JoinedClaim
from appsec_review.lean.determination.identity import DocumentRef, SnapshotRef, lines_sha256
from appsec_review.lean.determination.intake import SourceTree
from appsec_review.lean.determination.inventory import SnapshotInventory
from appsec_review.lean.determination.source_search import SourceSearch, find_definitions, source_name
from appsec_review.lean.determination.upkeep import ClaimCase
from appsec_review.lean.determination.vocabulary import TraceStatus

_ACQUISITION_SCHEMA = "appsec-review/target-acquisition/1"
_BINDING_SCHEMA = "appsec-review/source-history-binding/1"


class CommitBasis(StrEnum):
    """Which record of the run shows the target tree to be one commit."""

    TARGET_ACQUISITION = "target_acquisition"
    SOURCE_HISTORY = "source_history"
    NOT_ESTABLISHED = "not_established"


@dataclass(frozen=True, slots=True)
class CommitRecord:
    """``files_matched`` of ``files_in_commit`` were compared; the rest are not catalogued files."""

    commit: str | None
    basis: CommitBasis
    detail: str | None = None
    files_matched: int | None = None
    files_in_commit: int | None = None


def _acquired_commit(review_intake: Mapping[str, Any]) -> str | None:
    record = review_intake["fingerprint"].get("acquisition")
    if (not isinstance(record, Mapping) or record.get("schema") != _ACQUISITION_SCHEMA
            or record.get("tree_matches") is not True):
        return None
    identity = record.get("identity")
    return identity["commit"] if isinstance(identity, Mapping) and identity.get("kind") == "git" else None


def established_commit(review_intake: Mapping[str, Any], history: Iterable[object]) -> CommitRecord:
    """The commit the target tree is, from what the run measured. A stated commit is not evidence."""
    acquired = _acquired_commit(review_intake)
    if acquired is not None:
        return CommitRecord(acquired, CommitBasis.TARGET_ACQUISITION)
    bindings = [row for row in history if isinstance(row, Mapping) and row.get("schema") == _BINDING_SCHEMA]
    reason = None
    if not bindings:
        reason = "the run has neither a Git acquisition record nor a source-history binding"
    elif len(bindings) > 1:
        reason = f"the target has {len(bindings)} source histories, so no single commit describes it"
    elif bindings[0]["source"].get("root", ".") != ".":
        reason = "the source history covers only part of the target"
    elif bindings[0]["submodule_paths"]:
        reason = "the target has submodules, which its commit does not contain"
    elif bindings[0]["binding"] != "exact" or not bindings[0]["matched_count"]:
        differing = len(bindings[0]["divergent_paths"]) + len(bindings[0]["untracked_paths"])
        reason = f"the target is not its commit: {differing} files differ from it or are not in it"
    if reason is not None:
        return CommitRecord(None, CommitBasis.NOT_ESTABLISHED, reason)
    row = bindings[0]
    return CommitRecord(row["snapshot_commit"], CommitBasis.SOURCE_HISTORY, None, row["matched_count"],
                        row["tree_entry_count"])


def read_inventory(raw: Mapping[str, Any], snapshot: SnapshotRef, tree: SourceTree, commit: CommitRecord
                   ) -> SnapshotInventory:
    """The inventory, refused unless it is of this source and every function's text is where it says."""
    inventory = SnapshotInventory.from_mapping(raw)
    if not inventory.snapshot.same_source(snapshot):
        about = inventory.snapshot.git_sha or inventory.snapshot.content_sha256
        raise ValueError(f"the function inventory is of {inventory.snapshot.target} {about}, and this run is not "
                         f"known to be the same source: {commit.detail or commit.commit}")
    for row in inventory.functions:
        if not row.in_target or row.source_text_sha256 is None or row.source_path is None or row.start_line is None:
            continue
        text = tree.content(row.source_path)
        if text is None or lines_sha256(text, row.start_line, row.end_line or row.start_line) != row.source_text_sha256:
            raise ValueError(f"the function inventory was made from different text than {row.source_path} has now")
    return inventory


class TargetFiles:
    """Every regular file of the target tree. Links are counted and not followed."""

    def __init__(self, root: Path) -> None:
        self._root = Path(root).resolve(strict=True)
        self.links = 0

    def __iter__(self) -> Iterator[tuple[str, bytes | None]]:
        self.links = 0
        for path in _walk_files(self._root):
            if path.is_symlink():
                self.links += 1
                continue
            try:
                content = path.read_bytes() if path.is_file() else None
            except OSError:
                content = None
            yield path.relative_to(self._root).as_posix(), content


@dataclass(frozen=True, slots=True)
class RemovalSearch:
    """One search of the whole target for functions that only ``before`` still has."""

    before: DocumentRef
    search: SourceSearch
    links: int


def search_removed(rows: Iterable[JoinedClaim], rounds: Sequence[FollowedRound], files: TargetFiles
                   ) -> tuple[tuple[RemovalSearch, ...], dict[str, int | None]]:
    """Look in the source for code that is compiled nowhere now, and say how many definitions remain.

    A claim whose count is ``None`` or above zero must not be called removed.
    """
    lost = {row.claim.claim_id: row.followed.functions for row in rows
            if row.followed is not None and row.followed.status is TraceStatus.REMOVED}
    remaining: dict[str, int | None] = {}
    searches = []
    for earlier in rounds:
        compared: dict[int, list[ClaimCase]] = {}
        for claim_id, functions in lost.items():
            case = earlier.cases.get(claim_id)
            if case is not None and case.before is not None and functions and case.followed.functions == functions:
                compared.setdefault(id(case.before), []).append(case)
        for cases in compared.values():
            before, after = cases[0].before, cases[0].after
            assert before is not None and after is not None
            by_key = {row.key: row for row in before.functions}
            names = {row.followed.claim.claim_id: {source_name(by_key[key]) for key in row.followed.functions}
                     for row in cases}
            found = find_definitions((name for row in names.values() for name in row if name is not None), files,
                                     before=before, after=after)
            searches.append(RemovalSearch(before.ref, found, files.links))
            for claim_id, wanted in names.items():
                remaining[claim_id] = found.remaining(wanted)
                del lost[claim_id]
    return tuple(searches), remaining | dict.fromkeys(lost)
