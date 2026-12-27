"""Turn every finding to decide into one claim set about the run's source.

Supplied lists, SARIF files, the run's own findings and the claims of the previous round are read
with the determination library. Nothing here judges whether a finding is right, and no record is
dropped: each one is a claim or a listed exclusion. Of the run's own findings, those outside the filtered
issue stream are exclusions.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
import json
from pathlib import Path
from typing import Any

from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    CLAIM_LEDGER,
    HISTORY_DOCUMENTS,
    INDEPENDENT_CLUB_VERIFICATION,
    ISSUE_GATE,
    LEAN_CLAIM_INTAKE,
    LEAN_CLAIM_SET,
    LEAN_GENERATED_SOURCES,
    LEAN_SNAPSHOT_INVENTORY,
    REVIEW_INDEX_MANIFEST,
    REVIEW_INTAKE,
    SCORES_AND_FINDINGS,
)
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_lean_finding_verification.run_claims import read_run_claims, run_snapshot
from appsec_review.jobs.job_lean_model_generation.previous import load_previous
from appsec_review.jobs.job_lean_model_generation.settings import JOB_ID as MODEL_JOB_ID
from appsec_review.jobs.job_lean_model_generation.settings import ModelGenerationSettings
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.jobs.lean_sources import generated_sources
from appsec_review.jobs.source_context import SOURCE_CONTEXT_ARTIFACTS, dedup_artifacts
from appsec_review.lean.claim_intake_settings import LeanClaimIntakeSettings
from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.determination.bundle import RoundBundle, is_located
from appsec_review.lean.determination.claims import ClaimSet
from appsec_review.lean.determination.continuity import ClaimOrigin, FollowedRound, JoinedClaim, join_claims
from appsec_review.lean.determination.identity import SnapshotRef
from appsec_review.lean.determination.intake import SourceTree, combine
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.run_record import SavedRun
from appsec_review.lean.determination.scan_check import SourceBasis, SourceCheck
from appsec_review.lean.determination.vocabulary import ClaimGap, ExclusionReason, TraceStatus
from appsec_review.runtime import Artifact, Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.storage.atomic import canonical_json_sha256

from .current_code import (
    CommitRecord,
    RemovalSearch,
    TargetFiles,
    check_inventory,
    established_commit,
    search_removed,
)
from .sources import SourceReading, outside_target, read_list, read_pinned, read_scan

JOB_ID = "job_lean_claim_intake"
CONSUMES = dedup_artifacts(*SOURCE_CONTEXT_ARTIFACTS, REVIEW_INTAKE, HISTORY_DOCUMENTS, CLAIM_LEDGER,
                           INDEPENDENT_CLUB_VERIFICATION, SCORES_AND_FINDINGS, ISSUE_GATE,
                           LEAN_SNAPSHOT_INVENTORY, LEAN_GENERATED_SOURCES)
PRODUCES = (LEAN_CLAIM_SET, LEAN_CLAIM_INTAKE)
TOPOLOGY = {"collect": ("claims",)}
UNIT_ID = "collect.claims"
RUN_SOURCE_ID = "review-run"
ROOT = Path(__file__).resolve().parents[4]


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    settings = LeanClaimIntakeSettings.from_mapping(context.config.settings)
    if not settings.enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if settings.run_findings and context.input_manifest_path is None:
        missing = f"{REVIEW_INDEX_MANIFEST.job}:{REVIEW_INDEX_MANIFEST.name}"
        raise ValueError(f"run_findings needs {missing}, and this run has no completed output of it")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


@dataclass(frozen=True, slots=True)
class _Source:
    """The source the run is about, and what is known about it."""

    snapshot: SnapshotRef
    commit: CommitRecord
    tree: SourceTree
    root: Path


def _source(context: JobContext, target: str) -> _Source:
    root = _target_root(context)
    records = [row for _, row in context.read_json_inputs(REVIEW_INTAKE)
               if isinstance(row, Mapping) and row.get("schema") == REVIEW_INTAKE.schema]
    if len(records) != 1:
        raise ValueError(f"expected one review-intake record, found {len(records)}")
    try:
        history = [row for _, row in context.read_json_inputs(HISTORY_DOCUMENTS)]
    except FileNotFoundError:
        history = []
    commit = established_commit(records[0], history)
    snapshot = run_snapshot(records[0], target, commit.commit)
    if source_fingerprint(root) != snapshot.content_sha256:
        raise ValueError("the target has changed since this run recorded it")
    return _Source(snapshot, commit, SourceTree(root), root)


def _target_root(context: JobContext) -> Path:
    if context.target_root is None:
        raise ValueError(f"{JOB_ID} requires the target checkout")
    return Path(context.target_root).resolve(strict=True)


def _read_sources(context: JobContext, settings: LeanClaimIntakeSettings, source: _Source) -> list[SourceReading]:
    about = {"target": source.snapshot.target, "snapshot": source.snapshot, "tree": source.tree}
    where = context.repository_root, source.root
    found = [read_list(read_pinned(*where, file), file.path, **about) for file in settings.lists]
    found += [read_scan(read_pinned(*where, row.file), row, **about) for row in settings.sarif]
    if settings.run_findings:
        found.append(SourceReading(read_run_claims(
            context, source_id=RUN_SOURCE_ID, snapshot=source.snapshot, tree=source.tree,
            states=frozenset(settings.run_states) or None)))
    repeated = [name for name, count in Counter(row.part.source.source_id for row in found).items() if count > 1]
    if repeated:
        raise ValueError(f"more than one source has the ID {repeated[0]}")
    return found


def _model_settings(context: JobContext) -> ModelGenerationSettings:
    """The settings every Lean job shares: the target's name and the previous rounds."""
    document = configuration_snapshot(context.run_root, context.resolved_config_sha256).document
    return ModelGenerationSettings.from_mapping(document["jobs"][MODEL_JOB_ID]["settings"])


def _inventories(context: JobContext, source: _Source) -> dict[str, SnapshotInventory]:
    """The function inventory of each build profile, in the order of their names."""
    published = [SnapshotInventory.from_mapping(raw) for _, raw in context.read_json_inputs(LEAN_SNAPSHOT_INVENTORY)]
    rows = [check_inventory(row, source.snapshot, source.tree.including(generated_sources(context, row)), source.commit)
            for row in published]
    result = {row.build_profile: row for row in sorted(rows, key=lambda row: row.build_profile)}
    if len(result) != len(rows):
        raise ValueError("two function inventories are of the same build profile")
    return result


@dataclass(frozen=True, slots=True)
class _Previous:
    """The previous run: the round of each contract, and the claims that no round has."""

    run: SavedRun | None
    rounds: tuple[RoundBundle, ...]

    def followed(self, graphs: Mapping[str, CallGraph]) -> list[FollowedRound]:
        """Every part of it in the current code. A claim whose build was not measured is kept as it was."""
        found = [FollowedRound.of(row, graphs[row.inventory.build_profile]) if row.inventory.build_profile in graphs
                 else FollowedRound.of_any_build(row, graphs.values()) for row in self.rounds]
        return [*found, FollowedRound.of_any_build(self.run.uncovered, graphs.values())] if self.run else found


def _previous(context: JobContext, shared: ModelGenerationSettings, target: str) -> _Previous:
    root = _target_root(context)
    run, rounds = load_previous(shared, lambda path: outside_target(context.repository_root, root, path))
    for row in (*rounds, *((run,) if run else ())):
        if row.claims.target != target:
            raise ValueError(f"the previous round is about target {row.claims.target}, not {target}")
    return _Previous(run, rounds)


def _check_row(check: SourceCheck | None) -> dict[str, Any] | None:
    return None if check is None else {
        "basis": check.basis.value,
        "differs": [{**asdict(row), "what": row.what.value} for row in check.differs]}


def _claim_row(row: JoinedClaim, graphs: Iterable[CallGraph], definitions: Mapping[str, int | None],
               readings: Mapping[str, SourceReading]) -> dict[str, Any]:
    reported, followed = row.reported, row.followed
    return {
        "claim_id": row.claim.claim_id, "source_id": row.claim.source_id, "origin": row.origin.value,
        "compiled_in": [graph.inventory.build_profile for graph in graphs if is_located(row.claim, graph)],
        "reported": None if reported is None else {
            "claim_id": reported.claim_id, "source_finding_id": reported.source_finding_id,
            "upstream_state": reported.upstream_state,
            "locations": [asdict(place) for place in reported.locations],
            "source_check": _check_row(readings[reported.source_id].checks.get(reported.claim_id))},
        "changed_fields": list(row.changed),
        "followed": None if followed is None else {
            "status": followed.status.value, "functions": sorted(followed.functions), "reason": followed.reason},
        "definitions_in_source": definitions.get(row.claim.claim_id),
        "may_repeat": list(row.may_repeat), "note": row.note,
    }


def _source_row(source_id: str, claims: ClaimSet, rows: Sequence[JoinedClaim],
                reading: SourceReading | None) -> dict[str, Any]:
    source = next(row for row in claims.sources if row.source_id == source_id)
    origins = Counter(row.origin for row in rows if row.claim.source_id == source_id)
    return {
        "source_id": source_id, "kind": source.kind.value, "sha256": source.sha256, "records": source.records,
        "file": reading.file if reading else None,
        **{origin.value: origins[origin] for origin in ClaimOrigin},
        "excluded": sum(row.source_id == source_id for row in claims.excluded),
        "ignored_fields": list(reading.ignored_fields) if reading else [],
        "scanned_commit": reading.scanned_commit.value if reading and reading.scanned_commit else None,
    }


def _search_row(row: RemovalSearch) -> dict[str, Any]:
    found = row.search
    return {
        "before": {"id": row.before.id, "sha256": row.before.sha256}, "names": list(found.names),
        "files": found.files, "links": row.links, "unreadable": list(found.unreadable),
        "definitions": [{"name": item.name, "path": item.path, "line": item.line,
                         "other_function": item.other_function} for item in found.definitions],
        "mentions": dict(found.mentions),
    }


def _gaps(claims: ClaimSet, rows: Sequence[JoinedClaim], readings: Iterable[SourceReading], source: _Source,
          inventories: Mapping[str, SnapshotInventory], rounds: Iterable[RoundBundle],
          definitions: Mapping[str, int | None]) -> list[dict[str, Any]]:
    """What keeps claims from being decided. The records concerned are named in the intake document."""
    found: list[tuple[GapCode, str, str | None]] = []
    if source.commit.commit is None:
        found.append((GapCode.PROVENANCE_UNAVAILABLE,
                      f"the target's commit is not established: {source.commit.detail}", None))
    if not inventories:
        found.append((GapCode.INPUT_UNAVAILABLE,
                      "no function inventory was published, so claims were not matched to compiled code", None))
    found += [(GapCode.INPUT_UNAVAILABLE,
               f"the earlier claims of contract {row.contract_id} were not followed to this source: the run has no "
               f"function inventory of build profile {row.inventory.build_profile}", row.contract_id)
              for row in rounds if row.inventory.build_profile not in inventories]
    for reading in readings:
        name = reading.part.source.source_id
        if reading.ignored_fields:
            found.append((GapCode.PRODUCER_REPORTED_GAP,
                          f"{len(reading.ignored_fields)} fields outside the list contract were not read", name))
        if other := reading.checked(SourceBasis.DIFFERS):
            found.append((GapCode.LOCATION_UNRESOLVED,
                          f"the scan names no commit and has other text than this source for {other} of its findings, "
                          "so their line numbers were not used", name))
        if unsure := reading.checked(SourceBasis.NOTHING_TO_COMPARE):
            found.append((GapCode.PROVENANCE_UNAVAILABLE,
                          f"the scan names no commit and has nothing to compare for {unsure} of its findings, so they "
                          "were taken to be about this source", name))
        if changed := reading.checked(SourceBasis.TEXT_IN_CHANGED_FILE):
            found.append((GapCode.PROVENANCE_UNAVAILABLE,
                          f"the scan names no commit and read other versions of the files of {changed} of its findings, "
                          "but the text at their places is the same", name))
    earlier = {row.claim.claim_id for row in rows if row.origin is not ClaimOrigin.NEW}
    here = [row.claim for row in rows if row.claim.snapshot is not None
            and row.claim.snapshot.same_source(source.snapshot)]
    counts = (
        (GapCode.PARSER_ERROR, "records could not be read and are listed as exclusions",
         sum(row.reason is ExclusionReason.UNREADABLE for row in claims.excluded)),
        (GapCode.PROVENANCE_UNAVAILABLE, "claims are about another source state or name none",
         len(rows) - len(here)),
        (GapCode.LOCATION_UNRESOLVED, "claims name a place this source does not have as stated",
         sum(ClaimGap.LOCATION_NOT_IN_SNAPSHOT in row.gaps for row in here)),
        (GapCode.LOCATION_UNRESOLVED, "earlier claims could not be matched to compiled code of this source",
         sum(row.followed is not None and row.followed.status is TraceStatus.UNKNOWN for row in rows)),
        (GapCode.LOCATION_UNRESOLVED, "earlier claims are about code that is not compiled now and may still be in "
         "the source", sum(count is None or count > 0 for count in definitions.values())),
        (GapCode.PRODUCER_REPORTED_GAP, "new claims may repeat an earlier claim and were kept beside it",
         sum(row.origin is ClaimOrigin.NEW and not earlier.isdisjoint(row.may_repeat) for row in rows)),
    )
    found += [(code, f"{count} {text}", None) for code, text, count in counts if count]
    return [producer_gap(code, reason, unit_id=UNIT_ID, scope_id=scope) for code, reason, scope in found]


def _collect(unit: UnitContext) -> Mapping[str, Any]:
    context = unit.job
    settings = LeanClaimIntakeSettings.from_mapping(context.config.settings)
    shared = _model_settings(context)
    target = shared.target or _target_root(context).name
    source = _source(context, target)
    inventories = _inventories(context, source)
    # New and followed claims then name the same snapshot, with both of its identities.
    graphs = {name: CallGraph(replace(row, snapshot=source.snapshot)) for name, row in inventories.items()}
    readings = _read_sources(context, settings, source)
    earlier = _previous(context, shared, target)
    previous = earlier.followed(graphs)
    if not readings and not previous:
        raise ValueError("no source of findings is configured")
    rows, parts = join_claims([row.part for row in readings], previous, tuple(graphs.values()))
    unnamed = combine("claims", target, parts)
    claims = replace(unnamed, claim_set_id=f"claims-{unnamed.identity_sha256[:16]}")
    searches, definitions = search_removed(rows, previous, TargetFiles(source.root))
    of_source = {row.part.source.source_id: row for row in readings}
    document = {
        "schema": LEAN_CLAIM_INTAKE.schema, "run_id": context.run_id, "target": target,
        "claim_set": {"id": claims.claim_set_id, "sha256": claims.identity_sha256},
        "snapshot": asdict(source.snapshot),
        "commit": {"basis": source.commit.basis.value, "detail": source.commit.detail,
                   "files_matched": source.commit.files_matched, "files_in_commit": source.commit.files_in_commit},
        "inventories": [{"build_profile": name, **asdict(row.ref)} for name, row in inventories.items()],
        "previous_rounds": [{"contract_id": row.contract_id, **asdict(row.ref)} for row in earlier.rounds],
        "previous_run": asdict(earlier.run.ref) if earlier.run else None,
        "sources": [_source_row(row.source_id, claims, rows, of_source.get(row.source_id)) for row in claims.sources],
        "claims": [_claim_row(row, graphs.values(), definitions, of_source) for row in rows],
        "source_searches": [_search_row(row) for row in searches],
    }
    gaps = _gaps(claims, rows, readings, source, inventories, earlier.rounds, definitions)
    context.write_json(LEAN_CLAIM_SET, LEAN_CLAIM_SET.pattern, claims.to_dict())
    context.write_json(LEAN_CLAIM_INTAKE, LEAN_CLAIM_INTAKE.pattern, document)
    return {
        "claim_set_sha256": claims.identity_sha256, "intake_sha256": canonical_json_sha256(document),
        "claims": len(claims.claims), "excluded": len(claims.excluded),
        **{origin.value: sum(row.origin is origin for row in rows) for origin in ClaimOrigin},
        "terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if gaps else ProducerStatus.SUCCEEDED).value,
        "gaps": gaps,
    }


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    published = (result or {}).get("outputs", {}).get(UNIT_ID)
    if published is None:
        raise ValueError(f"{JOB_ID} produced no claim set")

    def read(artifact: Artifact, digest: str) -> dict[str, Any]:
        document = json.loads(context.output_file(artifact, artifact.pattern).read_bytes())
        errors = validate_lean_document(artifact.pattern.replace(".json", ".schema.json"), document, ROOT)
        if errors:
            raise ValueError(f"invalid {artifact.name}: {errors[0]}")
        if canonical_json_sha256(document) != published[digest]:
            raise ValueError(f"{artifact.name} digest mismatch")
        return document

    claims, intake = read(LEAN_CLAIM_SET, "claim_set_sha256"), read(LEAN_CLAIM_INTAKE, "intake_sha256")
    ClaimSet.from_mapping(claims)
    if sorted(row["claim_id"] for row in intake["claims"]) != sorted(row["claim_id"] for row in claims["claims"]):
        raise ValueError("the intake document does not account for every claim")


def build_job() -> Job:
    units = (Unit(UNIT_ID, _collect),)
    return Job(
        JOB_ID, "lean_claim_intake", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.CHECKOUT,
        input_validators=(_validate_input,), output_validators=(_validate_output,),
        schema_identity=LEAN_CLAIM_INTAKE.schema, index_optional=True,
        external_input_identity=lean_code_identity(JOB_ID),
    )
