"""``job_independent_review_club``: autonomous SAST-blind code-dissection cohort producer."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
import json
import shutil
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.config.independent_club import (
    QUICK_LOOK_PROFILE,
    IndependentClubSettings,
    parse_independent_club_settings,
)
from appsec_review.config.inference_review import (
    InferenceSecurityReviewSettings,
    ModelProfileSettings,
    parse_frozen_inference_review_settings,
)
from appsec_review.config.timeouts import retrieval_limits
from appsec_review.graph.settings import run_configuration
from appsec_review.guidance.compose import pin_bundle
from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.artifacts import (
    ACCEPTED_INPUT_SUMMARY,
    ALTERNATE_CPG,
    ALTERNATE_CPG_INDEX,
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_RELATIONSHIPS,
    AUTONOMOUS_FOLLOWUP_LEDGER,
    BINARY_EVIDENCE_SUMMARY,
    BINARY_FUNCTIONS,
    BINARY_PSEUDO_C,
    BUILD_ACTIONS,
    BUILD_SECURITY,
    BUILD_SECURITY_DOCUMENTS,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    CHANGE_CONTEXT,
    CHANGE_CONTEXT_DOCUMENTS,
    CI_DOCUMENTS,
    CI_FINDINGS,
    CI_TOOL_IO,
    CLANG_AST,
    CLANGD_COVERAGE,
    CLANGD_SUMMARY,
    CLANGD_SYMBOLS,
    CLUB_ACCOUNTING_AND_METRICS,
    CLUB_BOARD_AND_COVERAGE,
    CLUB_COORDINATION_STORE,
    CLUB_OPERATOR_TIMELINE,
    CODE_GRAPH_FACTS,
    CODE_GRAPH_SUMMARY,
    COMPONENTS,
    COVERAGE_MATRICES,
    CPG_BINARY,
    CPG_GRAPH_COVERAGE,
    CPG_SCOPE_COVERAGE,
    CPG_SUMMARY,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    CROSS_DOMAIN_LINKS,
    DEBUG_SYMBOL_SUMMARY,
    DECLARATION_SYMBOLS,
    DOCUMENT_DRIFT_ISSUES,
    DOCUMENT_ISSUE_LEDGER,
    DOCUMENT_NAVIGATION,
    DOCUMENT_VALIDATION_SNAPSHOT,
    EMBEDDED_BLUE_CHALLENGES,
    GENERATED_DFD,
    GENERATED_MODEL_EVIDENCE,
    GENERATED_THREAT_MODEL,
    HISTORY_DOCUMENTS,
    HISTORY_SIGNALS,
    INPUT_ROUTE_INDEXES,
    INPUT_ROUTE_SUMMARY,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LLVM_IR,
    NORMALIZED_SYMBOLS,
    PRECOMPUTED_PRODUCTS,
    PROBE_WORKSPACES,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
    PROGRAM_REACHABILITY_SUMMARY,
    PROJECT_BUILD_DISPATCH,
    REVIEW_INDEX_MANIFEST,
    SEALED_OBSERVATIONS,
    SOURCE_FILES,
    SVF_ALIAS_SCOPE_COVERAGE,
    SVF_ALIAS_SETS,
    SVF_ALIAS_SUMMARY,
    SYMBOL_COVERAGE,
    TAG_ASSIGNMENTS,
    TAGGING_DOCUMENTS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
    TEST_COVERAGE,
    TEST_COVERAGE_HANDOFF,
    THREAT_MODEL_DOCUMENTS,
    THREAT_MODEL_OBSERVATIONS,
    TREE_SITTER_ACCEPTANCE,
    TREE_SITTER_AST,
    TREE_SITTER_CFG,
    TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS,
    VALIDATION_SNAPSHOT,
    VERIFIER_HANDOFFS,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.reachability.published import published_stores
from appsec_review.retrieval.cfg_index import SYNTAX_JOB
from appsec_review.retrieval.core import (
    RetrievalCore,
    RetrievalIntegrityError,
    RetrievalLimits,
    resolve_context_manifest,
)
from appsec_review.retrieval.index import IndexSelection
from appsec_review.retrieval.workers import open_worker_core
from appsec_review.review.budget import JobBudget
from appsec_review.review.club_gate import RatingContext, check_ratings, gate_propositions
from appsec_review.review.independent_club import (
    JOB_ID,
    JOB_NAME,
    JOB_SCHEMA,
    NeutralVerifierProposition,
)
from appsec_review.review.issue_gate import IssueGate, open_issue_gate, require_configured, stores_of_target
from appsec_review.review.issue_stream import IssueRecord
from appsec_review.review.models import IntegrityError
from appsec_review.review.pre_vetting import scored_with
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime import Artifact, Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.capacity import model_slots
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts

from .dissection_scope import (
    EVALUATOR_ROOTS,
    SAST_PRODUCER_JOBS,
    DissectionBoardScope,
    assemble_dissection_board,
    is_dissection_admissible_shard,
)
from .manager import ClubManager, proposition_places
from .quick_look import LeftOut, load_quick_look_guidance, quick_look
from .publication import (
    artifact_ref,
    build_and_validate_handoff,
    publish_club_artifacts,
    serialize_club_run_result,
)

PRODUCES: tuple[Artifact, ...] = (
    CLUB_BOARD_AND_COVERAGE,
    SEALED_OBSERVATIONS,
    EMBEDDED_BLUE_CHALLENGES,
    AUTONOMOUS_FOLLOWUP_LEDGER,
    VERIFIER_HANDOFFS,
    CLUB_ACCOUNTING_AND_METRICS,
    CLUB_OPERATOR_TIMELINE,
    CLUB_COORDINATION_STORE,
)

CONSUMES: tuple[Artifact, ...] = (
    REVIEW_INDEX_MANIFEST,
    VALIDATION_SNAPSHOT,
    ACCEPTED_INPUT_SUMMARY,
    CROSS_DOMAIN_LINKS,
    PRECOMPUTED_PRODUCTS,
    COVERAGE_MATRICES,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    TREE_SITTER_AST,
    TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS,
    TREE_SITTER_CFG,
    TREE_SITTER_ACCEPTANCE,
    CPG_GRAPH_COVERAGE,
    CPG_SCOPE_COVERAGE,
    CPG_SUMMARY,
    CPG_BINARY,
    SVF_ALIAS_SETS,
    SVF_ALIAS_SCOPE_COVERAGE,
    SVF_ALIAS_SUMMARY,
    CLANGD_SYMBOLS,
    CLANGD_COVERAGE,
    CLANGD_SUMMARY,
    NORMALIZED_SYMBOLS,
    SYMBOL_COVERAGE,
    DEBUG_SYMBOL_SUMMARY,
    CPP_BUILD_GRAPH,
    CLANG_AST,
    LLVM_IR,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_PLAN_AND_SUMMARY,
    CPP_CASE_MATERIAL,
    CODE_GRAPH_FACTS,
    CODE_GRAPH_SUMMARY,
    ALTERNATE_CPG_INDEX,
    ALTERNATE_CPG,
    PROJECT_BUILD_DISPATCH,
    PROBE_WORKSPACES,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_INDEX_SUMMARY,
    BINARY_FUNCTIONS,
    BINARY_PSEUDO_C,
    BINARY_EVIDENCE_SUMMARY,
    BUILD_SECURITY,
    BUILD_SECURITY_DOCUMENTS,
    CI_FINDINGS,
    CI_DOCUMENTS,
    CI_TOOL_IO,
    TAG_ASSIGNMENTS,
    TAGGING_DOCUMENTS,
    GENERATED_DFD,
    GENERATED_THREAT_MODEL,
    GENERATED_MODEL_EVIDENCE,
    THREAT_MODEL_DOCUMENTS,
    THREAT_MODEL_OBSERVATIONS,
    TEST_COVERAGE,
    TEST_COVERAGE_HANDOFF,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
    HISTORY_SIGNALS,
    HISTORY_DOCUMENTS,
    CHANGE_CONTEXT,
    CHANGE_CONTEXT_DOCUMENTS,
    DOCUMENT_NAVIGATION,
    DOCUMENT_VALIDATION_SNAPSHOT,
    DOCUMENT_ISSUE_LEDGER,
    DOCUMENT_DRIFT_ISSUES,
    PROGRAM_REACHABILITY_SUMMARY,
    INPUT_ROUTE_SUMMARY,
    INPUT_ROUTE_INDEXES,
)

TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "board": ("assemble_board",),
    "club": ("run_teams",),
    "publication": ("publish_ledger_and_timeline", "publish_handoff"),
}

_REVIEW_JOB = "job_inference_security_review"
_REQUIRED_UPSTREAM: tuple[str, ...] = (
    "job_review_data_indexing",
    "job_target_catalog",
    "job_target_analysis_plan",
)
_CLUB_RETRIEVAL_LIMITS = retrieval_limits(None)


def is_club_retrieval_shard_admissible(
    raw: Mapping[str, Any],
    *,
    selection: IndexSelection,
    allowed_producers: frozenset[str] | None = None,
) -> bool:
    if not selection.includes(raw) or not is_dissection_admissible_shard(raw):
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


def open_club_retrieval_core(
    run_root: Path,
    *,
    manifest_path: Path,
    manifest_sha256: str,
    selection: IndexSelection,
    read_view_sha256: str,
    run_id: str | None = None,
    allowed_producers: frozenset[str] | None = None,
    limits: RetrievalLimits | None = None,
    log: Any | None = None,
) -> RetrievalCore:
    """Open the canonical SAST-blind club retrieval view shared with ``independent_club_bridge``."""
    resolved_run_root = Path(run_root).resolve()
    effective_run_id = run_id if run_id is not None else resolved_run_root.name
    effective_limits = limits if limits is not None else _CLUB_RETRIEVAL_LIMITS

    def _shard_filter(raw: Mapping[str, Any]) -> bool:
        return is_club_retrieval_shard_admissible(
            raw,
            selection=selection,
            allowed_producers=allowed_producers,
        )

    runs_parent = resolved_run_root.parent
    try:
        core = RetrievalCore(
            runs_parent,
            effective_run_id,
            manifest_path=manifest_path,
            manifest_sha256=manifest_sha256,
            selection=selection,
            shard_filter=_shard_filter,
            limits=effective_limits,
            log=log,
        )
        try:
            core.warm_shard_digests()
            core.prepare_graph_lookup()
        except BaseException:
            core.close()
            raise
        return core
    except RetrievalIntegrityError as exc:
        if "selected relation endpoint unavailable or unadmitted" not in str(exc):
            raise
        from appsec_review.storage.shared import publication_scope_for_owner

        with publication_scope_for_owner(None):  # type: ignore[arg-type]
            core = RetrievalCore(
                runs_parent,
                effective_run_id,
                manifest_path=manifest_path,
                manifest_sha256=manifest_sha256,
                selection=None,
                shard_filter=_shard_filter,
                limits=effective_limits,
                log=log,
            )
        try:
            core.view_identity = read_view_sha256
            core.warm_shard_digests()
            core.prepare_graph_lookup()
        except BaseException:
            core.close()
            raise
        return core


def open_club_worker_core(run_root: Path, **options: Any) -> RetrievalCore:
    """``open_club_retrieval_core`` with its lookups in worker processes."""
    return open_worker_core(run_root, opener=f"{__name__}:{open_club_retrieval_core.__name__}", **options)


def _open_club_retrieval_core(
    unit: UnitContext,
    scope: DissectionBoardScope,
    *,
    log: Any | None = None,
    lookup_workers: Mapping[str, Any] | None = None,
) -> RetrievalCore:
    """``lookup_workers``: ``workers_allowed``, ``on_lookup`` and ``stopping`` for ``open_worker_core``."""
    return open_club_worker_core(
        unit.job.run_root,
        manifest_path=scope.manifest_path,
        manifest_sha256=scope.manifest_sha256,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
        run_id=unit.job.run_id,
        limits=retrieval_limits(unit.job),
        log=log,
        **(lookup_workers or {}),
    )


def _default_infer() -> Callable[..., Any]:
    from appsec_review.inference import infer

    return infer


def _resolve_settings(context_or_unit: Any) -> IndependentClubSettings:
    cfg = context_or_unit.config if hasattr(context_or_unit, "config") else context_or_unit.job.config
    typed = getattr(cfg, "typed_settings", None)
    if isinstance(typed, IndependentClubSettings):
        return typed
    return parse_independent_club_settings(cfg.settings)


def _review_document(unit: UnitContext) -> Mapping[str, Any] | None:
    document = run_configuration(unit.job.run_root, unit.job.resolved_config_sha256) or {}
    return (document.get("jobs") or {}).get(_REVIEW_JOB)


def _review_settings(unit: UnitContext) -> InferenceSecurityReviewSettings:
    """The review's settings. Its models and limits rate the propositions here, too."""
    review = _review_document(unit)
    if review is None:
        raise IntegrityError(f"[vetting] filters issues, but the run's configuration has no {_REVIEW_JOB}, whose settings "
                             "say how the club's propositions are rated")
    return parse_frozen_inference_review_settings(review["settings"])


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
    """Verify all required and supplied non-SAST upstream handoffs."""
    run_root = unit.job.run_root
    for req_job in _REQUIRED_UPSTREAM:
        if accepted_handoff(run_root, req_job) is None:
            raise IntegrityError(f"required upstream handoff is missing: {req_job}")
    consumed_jobs = sorted({artifact.job for artifact in CONSUMES})
    for opt_job in consumed_jobs:
        if opt_job in SAST_PRODUCER_JOBS:
            raise IntegrityError(f"SAST producer {opt_job} cannot be consumed by {JOB_ID}")


def _check_evaluator_isolation(manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target_root = str(manifest.get("target_root", ""))
    parts = {part.lower() for part in PurePosixPath(target_root.replace("\\", "/")).parts}
    if any(root in parts for root in EVALUATOR_ROOTS):
        raise IntegrityError("accepted inputs name an evaluator root; Independent Review Club refuses access")


def _assemble_verified_scope(unit: UnitContext, settings: IndependentClubSettings,
                             look: Callable[[LeftOut], Mapping[str, Any]] | None = None) -> DissectionBoardScope:
    _consume_declared_upstreams(unit)
    manifest_path, manifest_sha = resolve_context_manifest(unit.job)
    _check_evaluator_isolation(manifest_path)
    scope = assemble_dissection_board(
        unit.job.run_root,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        max_areas=settings.max_areas_per_run,
        quick_look=look,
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

    def open_gate(unit: UnitContext, scope: DissectionBoardScope | LeftOut, core: RetrievalCore | None = None) -> IssueGate | None:
        """The gate that every proposition passes before its challenge. ``None`` when the run's ``[vetting]`` table
        filters nothing. Without the table, or when reachability can't be decided, the job stops here."""
        vetting = unit.job.config.vetting
        require_configured(vetting)
        if not vetting.filters:
            return None

        def accepted_files() -> Iterator[str]:
            for item in accept_manifest(unit.job.run_root, manifest_path=scope.manifest_path,
                                        manifest_sha256=scope.manifest_sha256, selection=scope.index_selection).source_files:
                yield item.path

        stores = stores_of_target(published_stores(unit.job.run_root, unit.job.metadata_root), accepted_files())
        gate = open_issue_gate(
            unit.job, vetting=vetting, stores=stores, settings=_review_settings(unit),
            parsed=any(job == SYNTAX_JOB for job, _index in scope.index_selection.producer_indexes),
            infer=infer if infer is not None else _default_infer(), repository_root=repo(unit),
            schemas=SchemaSet(repo(unit) / SCHEMA_DIRECTORY), slots=model_slots, open_sources=lambda: open_sources(core))
        gate.require_reachability()
        return gate

    def open_sources(core: RetrievalCore | None) -> tuple[AcceptedFunctionSources, Callable[[], None]]:
        return AcceptedFunctionSources(core, job_id=JOB_ID), lambda: None

    def deciding(
        unit: UnitContext, gate: IssueGate, core: RetrievalCore,
    ) -> Callable[[Sequence[NeutralVerifierProposition], Callable[[], bool]], tuple[IssueRecord, ...]]:
        """What the manager calls for the propositions of an area. The ratings have a call budget of their own."""
        review = _review_settings(unit)
        context = RatingContext(
            run_root=unit.job.run_root, run_id=unit.job.run_id, attempt_id=unit.job.attempt_id,
            attempt_root=unit.job.attempt_root, repository_root=repo(unit), job_id=JOB_ID,
            budget=JobBudget(unit.job.attempt_root / "budget", review.budgets, _new_timing_mode="active_v2"),
            infer=infer if infer is not None else _default_infer(), schemas=SchemaSet(repo(unit) / SCHEMA_DIRECTORY))
        sources = open_sources(core)

        def decide(propositions, stop):
            return gate_propositions(
                gate, propositions, places=[proposition_places(core, prop) for prop in propositions],
                context=context, settings=review, open_sources=lambda: sources, slots=model_slots, stop=stop)

        return decide

    def gate_limits(unit: UnitContext, scope: DissectionBoardScope | LeftOut) -> list[Any]:
        issue_gate = open_gate(unit, scope)
        if issue_gate is None:
            return []
        issue_gate.close()
        return list(issue_gate.limits)

    def look_quickly(unit: UnitContext, settings: IndependentClubSettings, left: LeftOut) -> dict[str, Any]:
        """Asks the small model about the areas over the limit, with the retries and the kind of call budget of the ratings."""
        review = _review_settings(unit)
        root = repo(unit)
        guidance = load_quick_look_guidance(root)
        pin_bundle(unit.job.run_root, guidance.bundle, files={"prompt.md": guidance.text})
        return quick_look(
            left, promote=settings.quick_look_promoted_areas,
            profile=ModelProfileSettings(**settings.models[QUICK_LOOK_PROFILE].to_dict()),
            infer=infer if infer is not None else _default_infer(), guidance=guidance, schemas=SchemaSet(root / SCHEMA_DIRECTORY),
            shared=SharedArtifacts.for_job(unit.job),
            budget=JobBudget(unit.job.attempt_root / "budget", review.budgets, _new_timing_mode="active_v2"), slots=model_slots,
            max_attempts=review.retry.max_attempts, backoff_seconds=review.retry.backoff_seconds,
            retry_on_timeout=review.retry.retry_on_timeout, retry_on_provider_error=review.retry.retry_on_provider_error)

    def assemble_board(unit: UnitContext) -> Mapping[str, Any]:
        settings = _resolve_settings(unit)
        limits: list[Any] | None = None             # asked here, too: nothing is paid for before it
        looked: dict[str, Any] = {}

        def look(left: LeftOut) -> Mapping[str, Any]:
            nonlocal limits
            limits = gate_limits(unit, left)
            looked.update(look_quickly(unit, settings, left))
            return looked

        scope = _assemble_verified_scope(unit, settings, look if settings.quick_look_promoted_areas else None)
        if limits is None:
            limits = gate_limits(unit, scope)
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
            reachability_limits=limits,
        )
        gaps = list(scope.producer_gaps)
        return {
            "artifact": ref,
            "manifest_path": scope.manifest_path.relative_to(unit.job.run_root.resolve()).as_posix(),
            "manifest_sha256": scope.manifest_sha256,
            "read_view_sha256": scope.read_view_sha256,
            "item_count": len(scope.board_items),
            **({"quick_look": _write_unit_json(unit, "quick-look.json", looked)} if looked else {}),
            "gaps": gaps,
            "terminal_status": _terminal_status(gaps),
        }

    def run_teams(unit: UnitContext) -> Mapping[str, Any]:
        from appsec_review.storage.validation import validation_scope

        settings = _resolve_settings(unit)
        board_out = unit.output("board.assemble_board")
        with validation_scope(unit.job.run_root.resolve()):
            # The choice of ``board.assemble_board`` counts: nothing is asked again here.
            looked = board_out.get("quick_look")
            scope = _assemble_verified_scope(
                unit, settings, None if looked is None else lambda _left: _read_unit_json(unit.job.run_root, looked))
            if (
                scope.manifest_sha256 != board_out["manifest_sha256"]
                or scope.read_view_sha256 != board_out["read_view_sha256"]
            ):
                raise IntegrityError("dissection board identity changed between board.assemble_board and club.run_teams")

            core = _open_club_retrieval_core(unit, scope)
        issue_gate = None
        try:
            issue_gate = open_gate(unit, scope, core)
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
            if _review_document(unit) is not None:
                manager_kwargs["outage_ratio"] = _review_settings(unit).lanes.incomplete_gap_ratio
            if issue_gate is not None:
                manager_kwargs["issue_gate"] = deciding(unit, issue_gate, core)
                if issue_gate.vetting.rates:
                    # The deadline of the club ends its budget, and ``ClubManager`` names that itself.
                    manager_kwargs["check_ratings"] = lambda ratings: check_ratings(
                        ratings, _review_settings(unit), ends=("budget", "stopped"))

            # After a fault this step runs again in the same attempt. What the first try had claimed or closed on its
            # board has no result any more, so the board starts empty; finished cells are read from their receipts.
            for left in ("coordination", "handoff_spool"):
                if (unit.job.attempt_root / left).exists():
                    shutil.rmtree(unit.job.attempt_root / left)
            manager = ClubManager(**manager_kwargs)
            result = manager.run()
        finally:
            if issue_gate is not None:
                issue_gate.close()
            core.close()
        state_doc = serialize_club_run_result(result)
        if decisions := state_doc.get("issue_decisions"):
            # The review job takes a rating over only if it would have asked for it in the same way.
            origin = scored_with(_review_settings(unit), unit.job.config.vetting, repo(unit))
            state_doc["issue_decisions"] = {found: {**said, "scored_with": origin} for found, said in decisions.items()}
        state_ref = _write_unit_json(unit, "club-run-state.json", state_doc)

        acct = result.accounting
        unit.job.events.write(
            "INDEPENDENT_CLUB_TEAMS_COMPLETED",
            teams=acct.teams_configured,
            logical_participants=acct.logical_participants_total,
            max_concurrent_inflight_observed=acct.max_concurrent_inflight_observed,
            areas_claimed=acct.areas_claimed,
            areas_closed=acct.areas_closed,
            areas_uncovered=acct.areas_uncovered,
            areas_on_board=acct.areas_available,
            areas_over_limit=acct.areas_over_limit,
            areas_repeated_over_limit=acct.areas_repeated_over_limit,
            areas_unfinished=acct.areas_unfinished,
            sealed_outside_in=acct.sealed_outside_in_count,
            sealed_inside_out=acct.sealed_inside_out_count,
            propositions_emitted=acct.propositions_emitted,
            propositions_set_aside=dict(acct.propositions_set_aside),
            propositions_withdrawn=acct.propositions_withdrawn,
            propositions_disputed_by_blue=acct.propositions_disputed_by_blue,
            zero_proposition_blue_skips=acct.zero_proposition_blue_skips,
            lead_blue_disagreements_preserved=acct.lead_blue_disagreements_preserved,
            verifier_handoffs_emitted=acct.verifier_handoffs_emitted,
            verifier_handoff_places=acct.verifier_handoff_places,
            duration_ms=acct.club_elapsed_ms,
        )
        prior_gap_ids = {str(g.get("gap_id")) for g in scope.producer_gaps}
        unit_gaps = [g for g in result.producer_gaps if str(g.get("gap_id")) not in prior_gap_ids]
        return {
            "artifact": state_ref,
            "item_count": len(result.verifier_propositions),
            "gaps": unit_gaps,
            "terminal_status": _terminal_status(result.producer_gaps),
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
        handoff_path = unit.job.output_dir(CLUB_ACCOUNTING_AND_METRICS) / "independent-review-club-handoff.json"
        atomic_json(handoff_path, handoff_doc)
        handoff_ref = artifact_ref(unit.job.run_root, handoff_path)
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
        from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

        safe_refresh_run_issue_trackers(
            unit.job.run_root,
            repository_root=repo(unit),
            stage_hint="independent_review_club",
        )
        return {
            "schema": JOB_SCHEMA,
            "artifact": handoff_ref,
            "item_count": int(counts["verifier_handoffs"]),
            "gaps": [],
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
        produces=PRODUCES,
        consumes=CONSUMES,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        propagate_handoff=True,
        strict_gaps=True,
        stop_on_fault=True,
    )


__all__ = ["CONSUMES", "PRODUCES", "TOPOLOGY", "build_job", "open_club_retrieval_core"]
