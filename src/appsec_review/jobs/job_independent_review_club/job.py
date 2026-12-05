"""``job_independent_review_club``: autonomous SAST-blind code-dissection cohort producer."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import json
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.config.independent_club import (
    IndependentClubSettings,
    parse_independent_club_settings,
)
from appsec_review.interchange import ProducerStatus
from appsec_review.retrieval.core import (
    RetrievalCore,
    RetrievalIntegrityError,
    RetrievalLimits,
    resolve_context_manifest,
)
from appsec_review.review.independent_club import (
    JOB_ID,
    JOB_NAME,
    JOB_SCHEMA,
)
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.consume import accepted_upstream, current_pins
from appsec_review.storage import atomic_json, file_sha256

from .datasets import CONSUMES, CONTRACT, DATASETS
from .dissection_scope import (
    EVALUATOR_ROOTS,
    SAST_PRODUCER_JOBS,
    DissectionBoardScope,
    assemble_dissection_board,
    is_dissection_admissible_shard,
)
from .manager import ClubManager
from .publication import (
    artifact_ref,
    build_and_validate_handoff,
    publish_club_artifacts,
    serialize_club_run_result,
)

TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "board": ("assemble_board",),
    "club": ("run_teams",),
    "publication": ("publish_ledger_and_timeline", "publish_handoff"),
}

_REQUIRED_UPSTREAM: tuple[str, ...] = (
    "job_review_data_indexing",
    "job_target_catalog",
    "job_target_analysis_plan",
)
_CLUB_RETRIEVAL_LIMITS = RetrievalLimits(timeout_ms=10_000)


def _is_club_retrieval_shard_admissible(
    raw: Mapping[str, Any],
    *,
    scope: DissectionBoardScope,
    allowed_producers: frozenset[str] | None,
) -> bool:
    if not scope.index_selection.includes(raw) or not is_dissection_admissible_shard(raw):
        return False
    producer = raw.get("producer") if isinstance(raw.get("producer"), Mapping) else {}
    producer_job = str(producer.get("job") or "")
    if allowed_producers is not None and producer_job not in allowed_producers:
        return False
    name = str(raw.get("name") or "")
    shard_id_lower = str(raw.get("shard_id") or "default").strip().lower()
    if name == "tags":
        family = str(producer.get("family") or "").strip().lower()
        if shard_id_lower in {"gap", "weakness"} or family in {"gap", "weakness"}:
            return False
    if name == "links":
        link_family = str(producer.get("link_family") or "").strip().lower()
        if shard_id_lower in {"links-finding-source", "links-package-advisory"} or link_family in {
            "finding_source",
            "package_advisory",
        }:
            return False
    if name == "precomputed":
        query_set = str(producer.get("query_set") or "").strip().lower()
        if query_set == "dependency_advisories" or shard_id_lower == "qs-dependency_advisories":
            return False
    return True


def _open_club_retrieval_core(
    unit: UnitContext,
    scope: DissectionBoardScope,
    *,
    log: Any | None = None,
) -> RetrievalCore:
    resolved_run_root = Path(unit.job.run_root).resolve()
    pins = current_pins(resolved_run_root)
    allowed_producers = (frozenset(pins) | {JOB_ID}) if pins is not None else None

    def _shard_filter(raw: Mapping[str, Any]) -> bool:
        return _is_club_retrieval_shard_admissible(
            raw,
            scope=scope,
            allowed_producers=allowed_producers,
        )

    runs_parent = resolved_run_root.parent
    try:
        return RetrievalCore(
            runs_parent,
            unit.job.run_id,
            manifest_path=scope.manifest_path,
            manifest_sha256=scope.manifest_sha256,
            selection=scope.index_selection,
            shard_filter=_shard_filter,
            limits=_CLUB_RETRIEVAL_LIMITS,
            log=log,
        )
    except RetrievalIntegrityError as exc:
        if "selected relation endpoint unavailable or unadmitted" not in str(exc):
            raise
        from appsec_review.storage.shared import publication_scope_for_owner

        with publication_scope_for_owner(None):  # type: ignore[arg-type]
            core = RetrievalCore(
                runs_parent,
                unit.job.run_id,
                manifest_path=scope.manifest_path,
                manifest_sha256=scope.manifest_sha256,
                selection=None,
                shard_filter=_shard_filter,
                limits=_CLUB_RETRIEVAL_LIMITS,
                log=log,
            )
        core.view_identity = scope.read_view_sha256
        return core


def _default_infer() -> Callable[..., Any]:
    from appsec_review.inference import infer

    return infer


def _resolve_settings(context_or_unit: Any) -> IndependentClubSettings:
    cfg = context_or_unit.config if hasattr(context_or_unit, "config") else context_or_unit.job.config
    typed = getattr(cfg, "typed_settings", None)
    if isinstance(typed, IndependentClubSettings):
        return typed
    return parse_independent_club_settings(cfg.settings)


def _write_unit_json(unit: UnitContext, name: str, document: Any) -> dict[str, Any]:
    path = unit.unit_root / name
    atomic_json(path, document)
    return artifact_ref(unit.job.run_root, path)


def _read_unit_json(run_root: Path, reference: Mapping[str, Any]) -> Any:
    path = (Path(run_root) / str(reference["path"])).resolve()
    if Path(run_root).resolve() not in path.parents or not path.is_file():
        raise IntegrityError(f"run-owned club artifact is missing or escapes run: {reference.get('path')}")
    if file_sha256(path) != reference["sha256"]:
        raise IntegrityError(f"run-owned club artifact changed after writing: {reference.get('path')}")
    return json.loads(path.read_text(encoding="utf-8"))


def _consume_declared_upstreams(unit: UnitContext) -> None:
    """Bind all required and supplied non-SAST upstream handoffs exclusively via ``accepted_upstream``."""
    run_root = unit.job.run_root
    for req_job in _REQUIRED_UPSTREAM:
        accepted_upstream(run_root, req_job, required=True)
    supplied = set(unit.job.upstream_handoffs or ())
    for opt_job in CONSUMES:
        if opt_job in SAST_PRODUCER_JOBS:
            raise IntegrityError(f"SAST producer {opt_job} cannot be consumed by {JOB_ID}")
        if opt_job in _REQUIRED_UPSTREAM:
            continue
        if not supplied or opt_job in supplied:
            accepted_upstream(run_root, opt_job, required=False)


def _check_evaluator_isolation(manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target_root = str(manifest.get("target_root", ""))
    parts = {part.lower() for part in PurePosixPath(target_root.replace("\\", "/")).parts}
    if any(root in parts for root in EVALUATOR_ROOTS):
        raise IntegrityError("accepted inputs name an evaluator root; Independent Review Club refuses access")


def _assemble_verified_scope(unit: UnitContext, settings: IndependentClubSettings) -> DissectionBoardScope:
    _consume_declared_upstreams(unit)
    manifest_path, manifest_sha = resolve_context_manifest(unit.job)
    _check_evaluator_isolation(manifest_path)
    scope = assemble_dissection_board(
        unit.job.run_root,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        max_areas=settings.max_areas_per_run,
    )
    if scope.leaked_sast_fields:
        raise IntegrityError(
            f"SAST leakage detected in dissection board: {', '.join(scope.leaked_sast_fields[:5])}"
        )
    return scope


def _terminal_status(gaps: list[dict[str, Any]] | tuple[dict[str, Any], ...]) -> str:
    return (
        ProducerStatus.COMPLETED_WITH_GAPS.value
        if gaps
        else ProducerStatus.SUCCEEDED.value
    )


def build_job(
    *,
    infer: Callable[..., Any] | None = None,
    repository_root: Path | None = None,
    clock_ns: Callable[[], int] | None = None,
) -> Job:
    """Construct ``job_independent_review_club`` with ``strict_gaps=True`` and typed contract."""

    def repo(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root).resolve()

    def assemble_board(unit: UnitContext) -> Mapping[str, Any]:
        settings = _resolve_settings(unit)
        scope = _assemble_verified_scope(unit, settings)
        board_doc = scope.to_dict()
        ref = _write_unit_json(unit, "dissection-board-scope.json", board_doc)
        untagged_count = sum(1 for item in scope.board_items if item.untagged_first_party)
        unit.job.events.write(
            "INDEPENDENT_CLUB_BOARD_READY",
            manifest_sha256=scope.manifest_sha256,
            read_view_sha256=scope.read_view_sha256,
            eligible_components=len(scope.board_items),
            untagged_first_party=untagged_count,
            withheld_components=len(scope.withheld_items),
            available_sources=list(scope.available_sources),
            gap_count=len(scope.producer_gaps),
        )
        gaps = list(scope.producer_gaps)
        return {
            "artifact": ref,
            "manifest_path": scope.manifest_path.relative_to(unit.job.run_root.resolve()).as_posix(),
            "manifest_sha256": scope.manifest_sha256,
            "read_view_sha256": scope.read_view_sha256,
            "item_count": len(scope.board_items),
            "gaps": gaps,
            "terminal_status": _terminal_status(gaps),
        }

    def run_teams(unit: UnitContext) -> Mapping[str, Any]:
        settings = _resolve_settings(unit)
        board_out = unit.output("board.assemble_board")
        scope = _assemble_verified_scope(unit, settings)
        if (
            scope.manifest_sha256 != board_out["manifest_sha256"]
            or scope.read_view_sha256 != board_out["read_view_sha256"]
        ):
            raise IntegrityError("dissection board identity changed between board.assemble_board and club.run_teams")

        core = _open_club_retrieval_core(unit, scope)
        manager_kwargs: dict[str, Any] = {
            "run_root": unit.job.run_root,
            "attempt_root": unit.job.attempt_root,
            "repository_root": repo(unit),
            "run_id": unit.job.run_id,
            "attempt_id": unit.job.attempt_id,
            "settings": settings,
            "scope": scope,
            "core": core,
            "infer": infer if infer is not None else _default_infer(),
            "unit_id": unit.unit_id,
        }
        if clock_ns is not None:
            manager_kwargs["clock_ns"] = clock_ns

        manager = ClubManager(**manager_kwargs)
        result = manager.run()
        state_doc = serialize_club_run_result(result)
        state_ref = _write_unit_json(unit, "club-run-state.json", state_doc)

        acct = result.accounting
        unit.job.events.write(
            "INDEPENDENT_CLUB_TEAMS_COMPLETED",
            teams=settings.teams,
            logical_participants=settings.logical_participants,
            max_concurrent_inflight_observed=acct.max_concurrent_inflight_observed,
            areas_claimed=acct.areas_claimed,
            areas_closed=acct.areas_closed,
            areas_uncovered=acct.areas_uncovered,
            sealed_outside_in=acct.sealed_outside_in_count,
            sealed_inside_out=acct.sealed_inside_out_count,
            propositions_emitted=acct.propositions_emitted,
            propositions_disputed_by_blue=acct.propositions_disputed_by_blue,
            zero_proposition_blue_skips=acct.zero_proposition_blue_skips,
            lead_blue_disagreements_preserved=acct.lead_blue_disagreements_preserved,
            verifier_handoffs_emitted=acct.verifier_handoffs_emitted,
            duration_ms=acct.club_elapsed_ms,
        )
        gaps = list(result.producer_gaps)
        return {
            "artifact": state_ref,
            "item_count": len(result.verifier_propositions),
            "gaps": gaps,
            "terminal_status": _terminal_status(gaps),
        }

    def publish_ledger_and_timeline(unit: UnitContext) -> Mapping[str, Any]:
        teams_out = unit.output("club.run_teams")
        state_doc = _read_unit_json(unit.job.run_root, teams_out["artifact"])
        published = publish_club_artifacts(
            run_root=unit.job.run_root,
            attempt_root=unit.job.attempt_root,
            state_doc=state_doc,
        )
        refs_artifact = _write_unit_json(unit, "published-artifacts.json", published)
        return {
            "artifact": refs_artifact,
            "item_count": int(published["counts"]["verifier_handoffs"]),
            "gaps": [],
            "terminal_status": ProducerStatus.SUCCEEDED.value,
        }

    def publish_handoff(unit: UnitContext) -> Mapping[str, Any]:
        settings = _resolve_settings(unit)
        pub_out = unit.output("publication.publish_ledger_and_timeline")
        published_refs_doc = _read_unit_json(unit.job.run_root, pub_out["artifact"])
        handoff_doc = build_and_validate_handoff(
            repository_root=repo(unit),
            settings=settings,
            published_refs_doc=published_refs_doc,
        )
        handoff_ref = _write_unit_json(unit, "independent-review-club-handoff.json", handoff_doc)
        gaps = list(published_refs_doc["producer_gaps"])
        counts = published_refs_doc["counts"]
        unit.job.events.write(
            "INDEPENDENT_CLUB_PUBLISHED",
            read_view_sha256=handoff_doc["read_view_sha256"],
            semantic_settings_sha256=handoff_doc["semantic_settings_sha256"],
            areas_closed=counts["areas_closed"],
            sealed_observations=counts["sealed_observations"],
            blue_challenges=counts["blue_challenges"],
            followups=counts["followups"],
            verifier_handoffs_emitted=counts["verifier_handoffs"],
            gap_count=len(gaps),
        )
        return {
            "schema": JOB_SCHEMA,
            "artifact": handoff_ref,
            "item_count": int(counts["verifier_handoffs"]),
            "gaps": gaps,
            "terminal_status": _terminal_status(gaps),
        }

    units = (
        Unit("board.assemble_board", assemble_board),
        Unit("club.run_teams", run_teams, ("board.assemble_board",)),
        Unit("publication.publish_ledger_and_timeline", publish_ledger_and_timeline, ("club.run_teams",)),
        Unit("publication.publish_handoff", publish_handoff, ("publication.publish_ledger_and_timeline",)),
    )

    def _validate_input(context: Any, _result: Any) -> None:
        if context.config.steps:
            if tuple(context.config.steps) != tuple(TOPOLOGY):
                raise ValueError("independent review club topology does not match configuration")
            for step, tasks in TOPOLOGY.items():
                if tuple(context.config.step(step).tasks) != tasks:
                    raise ValueError(f"independent review club task order mismatch: {step}")
        settings = _resolve_settings(context)
        if not settings.sast_blind:
            raise ValueError("job_independent_review_club requires sast_blind=True")
        leaked_upstreams = set(context.upstream_handoffs or ()) & SAST_PRODUCER_JOBS
        if leaked_upstreams:
            raise ValueError(f"job_independent_review_club refuses SAST upstream handoffs: {sorted(leaked_upstreams)}")

    return Job(
        JOB_ID,
        JOB_NAME,
        UnitExecutor(units).execute,
        input_validators=(_validate_input,),
        schema_identity=JOB_SCHEMA,
        units=units,
        datasets=DATASETS,
        contract=CONTRACT,
        strict_gaps=True,
    )


__all__ = ["TOPOLOGY", "build_job"]
