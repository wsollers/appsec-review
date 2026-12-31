"""Read supplied vulnerability lists and SARIF files as claims about the run's own source.

A list may be a labelled benchmark. Only the fields of the list contract are read, so an answer in
any other field cannot reach the claims; the names of the other fields are reported, never their
values.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from enum import StrEnum
from hashlib import sha256
import json
from pathlib import Path
from typing import Any

from appsec_review.lean.claim_intake_settings import PinnedPath, SarifFile
from appsec_review.lean.determination.claims import (
    Claim,
    ClaimSource,
    ExcludedRecord,
    ListedFinding,
    VulnerabilityList,
)
from appsec_review.lean.determination.identity import SnapshotRef
from appsec_review.lean.determination.intake import (
    SourceClaims,
    SourceTree,
    clean_text,
    finish_claim,
    read_sarif,
    read_vulnerability_list,
)
from appsec_review.lean.determination.scan_check import SourceBasis, SourceCheck, check_scan
from appsec_review.lean.determination.vocabulary import ExclusionReason

_LIST_FIELDS = frozenset({"schema", *(row.name for row in fields(VulnerabilityList))})
_FINDING_FIELDS = frozenset(row.name for row in fields(ListedFinding))


class ScannedCommit(StrEnum):
    """What a SARIF file says about the commit it scanned."""

    THIS_COMMIT = "this_commit"
    ANOTHER_COMMIT = "another_commit"
    NOT_COMPARABLE = "not_comparable"
    NOT_STATED = "not_stated"


@dataclass(frozen=True, slots=True)
class SourceReading:
    """One source's claims, and what has to be said about how it was read."""

    part: SourceClaims
    file: str | None = None
    ignored_fields: tuple[str, ...] = ()
    scanned_commit: ScannedCommit | None = None
    checks: Mapping[str, SourceCheck] = field(default_factory=dict)
    """For a scan, how each claim about the run's source was matched to it, by claim ID."""

    def checked(self, *basis: SourceBasis) -> int:
        """How many claims were matched in one of these ways."""
        return sum(row.basis in basis for row in self.checks.values())


def outside_target(repository_root: Path, target_root: Path, path: str) -> Path:
    """Where a configured path is. The target is untrusted, so nothing is configured from inside it."""
    found = (Path(repository_root) / path).resolve()
    if found.is_relative_to(Path(target_root).resolve()):
        raise ValueError(f"{path} must be outside the target")
    return found


def read_pinned(repository_root: Path, target_root: Path, file: PinnedPath) -> bytes:
    path = outside_target(repository_root, target_root, file.path)
    if not path.is_relative_to(Path(repository_root).resolve()):
        raise ValueError(f"{file.path} must be inside the repository")
    content = path.read_bytes()
    if sha256(content).hexdigest() != file.sha256:
        raise ValueError(f"{file.path} does not have the configured SHA-256")
    return content


def _about_this_source(claims: tuple[Claim, ...], snapshot: SnapshotRef, tree: SourceTree) -> tuple[Claim, ...]:
    """Give claims about the run's source its full identity and check their places against it."""
    return tuple(finish_claim(replace(claim, snapshot=snapshot), tree)
                 if claim.snapshot is not None and claim.snapshot.same_source(snapshot) else claim
                 for claim in claims)


def _finding(raw: object, header: Mapping[str, Any], where: str) -> Claim:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{where} must be an object")
    known = {name: value for name, value in raw.items() if name in _FINDING_FIELDS}
    ListedFinding.from_mapping(known, where)
    return read_vulnerability_list(json.dumps({**header, "findings": [known]}).encode()).claims[0]


def read_list(content: bytes, file: str, *, target: str, snapshot: SnapshotRef, tree: SourceTree) -> SourceReading:
    """One claim per finding. A finding that cannot be read is excluded without losing the others."""
    raw = json.loads(content)
    if not isinstance(raw, Mapping) or not isinstance(raw.get("findings"), list):
        raise ValueError(f"{file} is not a vulnerability list")
    header = {name: value for name, value in raw.items() if name in _LIST_FIELDS and name != "findings"}
    listed = VulnerabilityList.from_mapping({**header, "findings": []})
    if listed.target != target:
        raise ValueError(f"{file} is about target {listed.target}, not {target}")
    claims: list[Claim] = []
    excluded: list[ExcludedRecord] = []
    ignored = set(raw) - _LIST_FIELDS
    for index, finding in enumerate(raw["findings"]):
        where = f"findings[{index}]"
        if isinstance(finding, Mapping):
            ignored |= set(finding) - _FINDING_FIELDS
        try:
            claims.append(_finding(finding, header, where))
        except ValueError as error:
            name = clean_text(finding.get("finding_id"), 1000) if isinstance(finding, Mapping) else None
            excluded.append(ExcludedRecord(listed.list_id, name or where, ExclusionReason.UNREADABLE,
                                           clean_text(str(error), 2000) or "unreadable"))
    source = ClaimSource(listed.list_id, listed.source_kind, sha256(content).hexdigest(), len(raw["findings"]))
    return SourceReading(
        SourceClaims(source, _about_this_source(tuple(claims), snapshot, tree), tuple(excluded)), file,
        tuple(sorted({clean_text(name, 200) or "unnamed" for name in ignored})))


def _revisions(document: object) -> list[set[str]]:
    """The commits each run of a SARIF file names."""
    runs = document.get("runs") if isinstance(document, Mapping) else None
    found = []
    for run in runs if isinstance(runs, list) else ():
        rows = run.get("versionControlProvenance") if isinstance(run, Mapping) else None
        found.append({row["revisionId"] for row in (rows if isinstance(rows, list) else ())
                      if isinstance(row, Mapping) and isinstance(row.get("revisionId"), str)})
    return found


def _scanned_commit(runs: list[set[str]], snapshot: SnapshotRef) -> ScannedCommit:
    stated = [row for row in runs if row]
    if not stated:
        return ScannedCommit.NOT_STATED
    if snapshot.git_sha is None:
        return ScannedCommit.NOT_COMPARABLE
    if any(snapshot.git_sha not in row for row in stated):
        return ScannedCommit.ANOTHER_COMMIT
    return ScannedCommit.THIS_COMMIT if len(stated) == len(runs) else ScannedCommit.NOT_STATED


def read_scan(content: bytes, settings: SarifFile, *, target: str, snapshot: SnapshotRef,
              tree: SourceTree) -> SourceReading:
    """One claim per alert. Alerts of a scan of another commit keep that commit as their snapshot.

    A file that names no commit is taken to be about the run's source, as its configuration says. The
    text and hashes it has are then compared with that source, and a finding that was made of other
    text does not get a place in it.
    """
    document = json.loads(content)
    commit = _scanned_commit(_revisions(document), snapshot)
    is_here = commit in (ScannedCommit.THIS_COMMIT, ScannedCommit.NOT_STATED)
    part = read_sarif(content, source_id=settings.source_id, target=target, query_suite=settings.query_suite,
                      snapshot=snapshot if is_here else None, tree=tree if is_here else None)
    claims = _about_this_source(part.claims, snapshot, tree)
    checks = check_scan(document, claims, snapshot, tree)
    claims = tuple(checks[claim.claim_id].applied(claim) if claim.claim_id in checks else claim for claim in claims)
    return SourceReading(replace(part, claims=claims), settings.file.path, scanned_commit=commit, checks=checks)
