"""Read the findings of a review run that go on to the later stages as claims to decide.

The claim ledger holds the review's own claims. The independent review club keeps its propositions
in a separate report, and only some of them reach the ledger. Both are read, one claim per claim
ID; when both have a claim, the ledger's text and state are used. A finding outside the filtered issue
stream is listed as an exclusion.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from appsec_review.jobs.artifacts import CLAIM_LEDGER, INDEPENDENT_CLUB_VERIFICATION
from appsec_review.lean import record_lean_gap
from appsec_review.lean.determination.claims import Claim, ClaimSource, ExcludedRecord
from appsec_review.lean.determination.identity import DocumentRef, SnapshotRef, SourceLocation
from appsec_review.lean.determination.intake import (
    SourceClaims,
    SourceTree,
    clean_text,
    finish_claim,
)
from appsec_review.lean.determination.rules import hint_for
from appsec_review.lean.determination.vocabulary import ClaimSourceKind, ExclusionReason
from appsec_review.review.issue_stream import filtered_issues
from appsec_review.runtime.artifacts import ResolvedInput
from appsec_review.runtime.job import JobContext
from appsec_review.storage import file_sha256
from appsec_review.storage.atomic import canonical_json_sha256

from .candidates import _resolve_missing_entity_locations, normalize_target_path, parse_locator

_LEDGER = "claim-ledger.jsonl"
_CLUB_FILES = ("report.json", "preverified-propositions.json")
_CLUB_REPORT = "appsec-review/independent-club-verification/1"
_CLUB_CLAIMS = "appsec-review/independent-club-preverified-propositions/1"
_ENTITY_BATCH = 4096

EntityPlaces = Mapping[str, tuple[str, tuple[int, int] | None, str | None]]
Place = tuple[str, tuple[int, int] | None]


@dataclass(slots=True)
class _Finding:
    claim: Mapping[str, Any]
    state: str
    relations: list[Mapping[str, Any]] = field(default_factory=list)


def run_snapshot(review_intake: Mapping[str, Any], target: str, git_sha: str | None = None) -> SnapshotRef:
    """The source a run reviewed, from its review-intake record.

    The record holds a digest of the reviewed tree but no commit, so ``git_sha`` is given only when
    the caller has established it.
    """
    measured = review_intake["fingerprint"]
    return SnapshotRef.from_mapping({
        "target": target, "snapshot_id": f"tree-{measured['sha256'][:16]}",
        "content_algorithm": measured["algorithm"], "content_sha256": measured["sha256"], "git_sha": git_sha})


def _read_ledger(paths: Iterable[Path]) -> dict[str, _Finding]:
    """The latest state of every claim. A line that cannot be read is an error, not a missing claim."""
    found: dict[str, _Finding] = {}
    for path in paths:
        with path.open(encoding="utf-8") as lines:
            for number, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    kind, body = event["kind"], event["body"]
                    if kind == "claim_proposed":
                        claim = body["claim"]
                        found.setdefault(claim["claim_id"], _Finding(claim, claim["state"]))
                    elif kind == "relation_added":
                        found[body["relation"]["claim_id"]].relations.append(body["relation"])
                    elif kind == "state_transition" and event["subject_id"] in found:
                        found[event["subject_id"]].state = body["to_state"]
                except (KeyError, TypeError, ValueError) as error:
                    raise ValueError(f"claim ledger line {number} cannot be read: {error!r}") from error
    return found


def _read_club(paths: Iterable[Path]) -> dict[str, _Finding]:
    documents = {}
    for path in paths:
        document = json.loads(path.read_bytes())
        documents[document.get("schema")] = document
    if _CLUB_REPORT not in documents:
        return {}
    claims = {item["claim"]["claim_id"]: item for item in documents.get(_CLUB_CLAIMS, {}).get("items", ())}
    found = {}
    for row in documents[_CLUB_REPORT]["propositions"]:
        item = claims.get(row["claim_id"], {})
        claim = {**row, "weakness_cwe": row.get("cwe_id"), **item.get("claim", {})}
        found[row["claim_id"]] = _Finding(
            claim, row["state"], [*(item.get("relations") or row.get("resolved_relations") or ())])
    return found


def _digest_in(locator: str) -> str | None:
    """The digest of the file a locator was read from, as in ``a.cpp:3-4#b10-20@<sha256>``."""
    digest = locator.rpartition("@")[2]
    return digest if len(digest) == 64 and "#" in locator else None


def _places(finding: _Finding, entities: EntityPlaces, tree: SourceTree | None) -> tuple[set[Place], bool]:
    """Where the review said the failure is, and whether any of it was read from different text.

    Only evidence for the affected construct counts. Where the input enters or which check is
    missing is part of the argument, not the place of the failure. Functions of a compiled binary
    are left out: their debug paths are those of the build container, not of the target.
    """
    places: set[Place] = set()
    stale = False
    for row in finding.relations:
        if row.get("kind") not in ("supports", "qualifies") or row.get("predicate") not in (
                "affected_construct", None, ""):
            continue
        locator = str(row.get("locator") or "")
        path, lines = parse_locator(locator)
        if path is None:
            continue
        places.add((path, None if row.get("entity_kind") == "source_file" else lines))
        read_from, content = _digest_in(locator), tree.digest(path) if tree is not None else None
        stale = stale or (read_from is not None and content is not None and read_from != content)
    for entity in finding.claim.get("affected_entities") or ():
        if entity.startswith("asr:binary_function:"):
            continue
        if entity in entities:
            path, lines, kind = entities[entity]
            places.add((path, None if kind == "source_file" else lines))
        elif not entity.startswith("asr:") and (path := normalize_target_path(entity)) is not None:
            places.add((path, None))
    with_lines = {path for path, lines in places if lines is not None}
    return {row for row in places if row[1] is not None or row[0] not in with_lines}, stale


def _statement(claim: Mapping[str, Any]) -> str | None:
    text = claim.get("statement")
    conditions = [str(row) for row in claim.get("preconditions") or ()]
    if text and conditions:
        text = f"{text}\nStated preconditions: {'; '.join(conditions)}"
    return clean_text(text, 20_000)


def _claim(claim_id: str, finding: _Finding, source_id: str, snapshot: SnapshotRef,
           entities: EntityPlaces, tree: SourceTree | None) -> Claim:
    raw = finding.claim
    places, stale = _places(finding, entities, tree)
    predicate, cwe = raw.get("security_predicate"), raw.get("weakness_cwe")
    title = " ".join(part for part in (str(predicate or "finding").replace("_", " "), f"({cwe})" if cwe else "")
                     if part)
    return finish_claim(Claim(
        claim_id, source_id, ClaimSourceKind.REVIEW_RUN, claim_id, finding.state,
        (DocumentRef(claim_id, canonical_json_sha256(raw)),), snapshot, title, _statement(raw), cwe, predicate,
        tuple(SourceLocation(path, *(lines or (None, None)))
              for path, lines in sorted(places, key=lambda row: (row[0], row[1] or (0, 0)))),
        None, None, hint_for(None, cwe), ()), tree, stale=stale)


def _files(job_ctx: JobContext) -> tuple[list[ResolvedInput], list[ResolvedInput]]:
    ledger = [row for row in job_ctx.require_inputs(CLAIM_LEDGER) if row.path.name == _LEDGER]
    if not ledger:
        raise FileNotFoundError(f"the run's claim ledger has no {_LEDGER}")
    return ledger, [row for row in job_ctx.inputs(INDEPENDENT_CLUB_VERIFICATION) if row.path.name in _CLUB_FILES]


def read_run_claims(job_ctx: JobContext, *, source_id: str, snapshot: SnapshotRef,
                    tree: SourceTree | None = None, states: frozenset[str] | None = None) -> SourceClaims:
    """The claims of a run that are in the filtered issue stream, in any state unless ``states`` names some.

    All others are listed as exclusions. ``source_id`` names the run.
    """
    ledger, club = _files(job_ctx)
    found = {**_read_club(row.path for row in club), **_read_ledger(row.path for row in ledger)}

    goes_on = {issue.issue_id for issue in filtered_issues(job_ctx)}
    eligible = {key: row for key, row in found.items() if states is None or row.state in states}
    taken = {key: row for key, row in eligible.items() if key in goes_on}
    wanted = sorted({entity for row in taken.values() for entity in row.claim.get("affected_entities") or ()
                     if entity.startswith("asr:")})
    entities: dict[str, tuple[str, tuple[int, int] | None, str | None]] = {}
    for start in range(0, len(wanted), _ENTITY_BATCH):
        entities.update(_resolve_missing_entity_locations(job_ctx, wanted[start:start + _ENTITY_BATCH]))

    claims: list[Claim] = []
    excluded: list[ExcludedRecord] = []
    for claim_id, finding in sorted(found.items()):
        if claim_id not in taken:
            detail = f"The review left this claim {finding.state}."
            if claim_id in eligible:
                detail += " It isn't in the filtered issue stream: its severity doesn't reach the setting, or it " \
                          "was set aside before vetting."
            excluded.append(ExcludedRecord(source_id, claim_id, ExclusionReason.STATE_NOT_ELIGIBLE, detail))
            continue
        try:
            claims.append(_claim(claim_id, finding, source_id, snapshot, entities, tree))
        except ValueError as error:
            excluded.append(ExcludedRecord(source_id, claim_id, ExclusionReason.UNREADABLE,
                                           clean_text(str(error), 2000) or "unreadable"))
    if wanted and not entities:
        record_lean_gap(job_ctx, f"none of {len(wanted)} affected entities could be located in the review "
                        "index, so some claims may name no source location", category="invalid_input")
    digest = canonical_json_sha256(sorted([row.path.name, file_sha256(row.path)] for row in [*ledger, *club]))
    return SourceClaims(ClaimSource(source_id, ClaimSourceKind.REVIEW_RUN, digest, len(found)),
                        tuple(claims), tuple(excluded))
