from __future__ import annotations

from collections import Counter, deque
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import FIRST_EXCEPTION, wait
from contextlib import suppress
from contextvars import copy_context
import copy
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import threading
import time
from typing import Any

from appsec_review.config.inference_review import parse_frozen_inference_review_settings
from appsec_review.config.timeouts import retrieval_limits
from appsec_review.config.owasp import AssessmentMode, OwaspSettings, parse_resolved_settings as parse_settings
from appsec_review.applicability import resolved_configuration_identity
from appsec_review.graph.settings import run_configuration
from appsec_review.inference import Infer
from appsec_review.interchange import CoverageDisposition, GapCode, ProducerStatus, producer_gap
from appsec_review.observability import PipelineLog
from appsec_review.observability.events import MAX_RECORD_BYTES
from appsec_review.inference.recording import share_answers_with
from appsec_review.retrieval.core import RetrievalCore, resolve_context_manifest
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.provider_outage import DEFAULT_GAP_RATIO, HealthCheck, OutageGate, require_answers
from appsec_review.runtime import DispatchClass, Job, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.capacity import CapacityExecutor, model_slots, share_calls
from appsec_review.runtime.oom_guard import (
    in_isolated_worker, is_fail_closed_exception, is_memory_retry, is_reduced_concurrency_enabled,
    limit_malloc_arenas,
)
from appsec_review.start_refusal import SteadyThreadPoolExecutor
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from appsec_review.owasp_workbench import (
    assess_batch, build_applicability, build_finding_packages, classification_gaps,
    classify_components,
    control_records, deterministic_join, fingerprint_inputs, load_catalogs,
    partition_work, publish_manifest, publish_shard, select_profiles,
    standards_manifest, target_class_ledger, verify_results,
)
from appsec_review.owasp_workbench.call_context import CallContext
from appsec_review.jobs.artifacts import (
    ALTERNATE_CPG_INDEX,
    ANALYSIS_PLAN,
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_SECURITY_OBSERVATIONS,
    BINARY_PSEUDO_C,
    BUILD_ACTIONS,
    BUILD_SECURITY,
    BUILD_UNITS,
    CI_FINDINGS,
    CI_OBSERVATIONS,
    CLANG_AST,
    CLANG_STATIC_OBSERVATIONS,
    CLANG_STATIC_SCOPE_COVERAGE,
    CLANGD_COVERAGE,
    CLANGD_SYMBOLS,
    CODE_GRAPH_FACTS,
    CODEQL_DATABASE,
    CODEQL_OBSERVATIONS,
    CODEQL_PLAN_AND_SUMMARY,
    COMPONENTS,
    CPG_GRAPH_COVERAGE,
    CPG_SCOPE_COVERAGE,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    DECLARATION_SYMBOLS,
    DEPENDENCY_CONTEXT,
    GENERATED_SOURCE_BACKING,
    INFER_OBSERVATIONS,
    JVM_BUILD_ACTIONS,
    LLVM_IR,
    NATIVE_ADVISORY_OBSERVATIONS,
    OWASP_CHECK_COVERAGE,
    OWASP_CONTROL_GAPS,
    OWASP_DOCUMENTS,
    OWASP_MODEL_RECEIPTS,
    OWASP_WORKBENCH,
    PRIORITY_ITEMS,
    PROFILE_DATA,
    PROGRAM_REACHABILITY_SUMMARY,
    SOURCE_FILES,
    STATIC_TOOL_OBSERVATIONS,
    SVF_ALIAS_SCOPE_COVERAGE,
    SVF_ALIAS_SETS,
    TAG_ASSIGNMENTS,
    TARGET_DOCUMENTS,
    TEST_COVERAGE,
    TREE_SITTER_AST,
    TREE_SITTER_COVERAGE,
)
from appsec_review.jobs.job_owasp_control_assessment.build_files import BuildTexts, accepted_build_files
from appsec_review.jobs.job_owasp_control_assessment.sharing import (
    ACTIVE_LEADERS_LOCK, OpenWork, Team, atomic_spool_json, batch_claimed, cells_working, claim_batch, leader_alive,
    release_leader, try_acquire_leader,
)
import sqlite3
from appsec_review.owasp_workbench.assessment import (
    DYNAMIC_POOL_MAX_WORKERS,
    MAX_PART_WORKERS,
    gaps_before_review,
    prepare_guidance,
    run_batch,
)
from appsec_review.check_cards.coverage import render as render_check_coverage
from appsec_review.check_cards.library import load_library
from appsec_review.check_cards.mapping import load_mapping
from appsec_review.owasp_workbench.build_files import name_uncompiled_citations
from appsec_review.owasp_workbench import card_checks, card_claims, card_report
from appsec_review.owasp_workbench.containment import (
    EARLY_STOP_MINIMUM, FailureTally, containable_failure, error_text, failed_batch, require_mostly_assessed,
    unreviewed_batch,
)
from appsec_review.owasp_workbench.engine import (
    DEFAULT_MAX_WORKERS,
    MAX_OPEN_BATCHES,
    UNRESOLVED_OUTCOMES,
    admit_batches,
    batch_requires_independent_review,
    package_identity,
    review_batches,
)
from appsec_review.owasp_workbench.evidence import EvidenceResolver, accepted_inputs
from appsec_review.owasp_workbench.earlier_failures import Earlier, note_earlier, read_earlier, with_findings
from appsec_review.owasp_workbench.observations import (
    ASSESSOR_ONLY, BESIDES, DISPUTED, NO_FAILURE_FOUND, NOT_APPLICABLE, REVIEWER_ONLY, dispute_of,
)
from appsec_review.owasp_workbench.control_groups import (
    asked_beyond_sample, leave_out, leave_out_controls, refuse_unknown_controls,
)
from appsec_review.owasp_workbench.network_order import (
    NAMES, batches_by_reach, count_by_reach, keep_first, places_by_reach)
from appsec_review.owasp_workbench.not_asked import set_aside
from appsec_review.owasp_workbench.question_sets import handler_gap, uncovered_handlers
from appsec_review.owasp_workbench.compiled_branches import load as load_branches
from appsec_review.owasp_workbench.recorded_expansions import load as load_macro_facts
from appsec_review.owasp_workbench.repeats import ask_once, is_repeat, record_repeats
from appsec_review.owasp_workbench.switches import DEPENDS_ON_SWITCH
from appsec_review.owasp_workbench.versions import implemented_parser_versions
from appsec_review.owasp_workbench.whole_source import WholeSource
from appsec_review.reachability.callers import ProgramCallers
from appsec_review.reachability.published import published_stores
from appsec_review.review.issue_gate import stores_of_target
from appsec_review.review.line_owners import C_FAMILY
from appsec_review.review.scope import accept_manifest
from appsec_review.storage.whole_file import read_file_bytes
from appsec_review.threat_model.reference import load_reference


PRODUCES = (
    OWASP_MODEL_RECEIPTS,
    OWASP_WORKBENCH,
    OWASP_DOCUMENTS,
    OWASP_CONTROL_GAPS,
    OWASP_CHECK_COVERAGE,
)
CONSUMES = (
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_SECURITY_OBSERVATIONS,
    CI_OBSERVATIONS,
    CI_FINDINGS,
    CLANG_STATIC_OBSERVATIONS,
    CLANG_STATIC_SCOPE_COVERAGE,
    CODE_GRAPH_FACTS,
    ALTERNATE_CPG_INDEX,
    CODEQL_DATABASE,
    CODEQL_OBSERVATIONS,
    CODEQL_PLAN_AND_SUMMARY,
    CPG_GRAPH_COVERAGE,
    CPG_SCOPE_COVERAGE,
    CPP_BUILD_GRAPH,
    CLANG_AST,
    LLVM_IR,
    INFER_OBSERVATIONS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CLANGD_SYMBOLS,
    CLANGD_COVERAGE,
    NATIVE_ADVISORY_OBSERVATIONS,
    DEPENDENCY_CONTEXT,
    STATIC_TOOL_OBSERVATIONS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    BUILD_SECURITY,
    PROFILE_DATA,
    PRIORITY_ITEMS,
    TAG_ASSIGNMENTS,
    SVF_ALIAS_SETS,
    SVF_ALIAS_SCOPE_COVERAGE,
    ANALYSIS_PLAN,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    TEST_COVERAGE,
    TREE_SITTER_AST,
    TREE_SITTER_COVERAGE,
    GENERATED_SOURCE_BACKING,
    BINARY_PSEUDO_C,
    PROGRAM_REACHABILITY_SUMMARY,
)
SCHEDULE_AFTER = (
    "job_post_build_security_assessment",
    "job_evidence_collection",
    "job_artifact_security_analysis",
    "job_tree_sitter_ast",
    "job_codeql_analysis",
    "job_review_prioritization",
    "job_code_graph_index",
    "job_security_tagging",
)

SOURCE_SELECTION = IndexSelection(
    (
        ("job_artifact_indexing", "artifacts"),
        ("job_artifact_security_analysis", "observations"),
        ("job_ci_configuration_analysis", "evidence"),
        ("job_ci_configuration_analysis", "observations"),
        ("job_clang_static_analysis", "observations"),
        ("job_code_graph_index", "analysis"),
        ("job_code_graph_index", "graph"),
        ("job_codeql_analysis", "observations"),
        ("job_cpg_analysis", "observations"),
        ("job_cpp_compiled_analysis", "analysis"),
        ("job_cpp_compiled_analysis", "build"),
        ("job_cpp_compiled_analysis", "compiled"),
        ("job_cpp_compiled_analysis", "observations"),
        ("job_cpp_symbol_index", "analysis"),
        ("job_dependency_intelligence", "inventory"),
        ("job_dependency_intelligence", "observations"),
        ("job_evidence_collection", "observations"),
        ("job_language_build", "build"),
        ("job_post_build_security_assessment", "build_security"),
        ("job_profile_data", "analysis"),
        ("job_review_prioritization", "priority"),
        ("job_security_tagging", "tags"),
        ("job_svf_alias_analysis", "analysis"),
        ("job_target_analysis_plan", "analysis"),
        ("job_target_catalog", "analysis"),
        ("job_target_catalog", "build"),
        ("job_target_catalog", "components"),
        ("job_target_catalog", "documents"),
        ("job_target_catalog", "source"),
        ("job_test_coverage", "analysis"),
        ("job_tree_sitter_ast", "analysis"),
    ),
    (
        ("job_binary_evidence_indexing", "binary_pseudo_c"),
        ("job_tree_sitter_ast", "generated_source_backing"),
    ),
)


SCHEMA = "appsec-review/owasp-workbench-result/1"
_MAX_EVENT_EVIDENCE_IDS = 25
_MAX_EVENT_EVIDENCE_ID_CHARS = 160
_MAX_EVENT_DISPOSITIONS = 64
_MAX_EVENT_DISPOSITION_CHARS = 64
_MAX_EVENT_DISPOSITION_KINDS = 16
_MAX_EVENT_STR_CHARS = 128
# Leave room for writer redaction, correlation, process identity and the recovery marker.
_MAX_EVENT_DETAILS_BYTES = MAX_RECORD_BYTES // 4
_EVENT_COUNTERS = (
    "model_calls", "retrieval_calls", "model_requested_retrievals", "reused_model_results",
    "estimated_input_tokens", "input_tokens", "output_tokens", "cache_tokens", "input_estimate_delta",
    "input_tokens_reported", "output_tokens_reported", "known_input_tokens_subtotal",
    "known_output_tokens_subtotal", "unknown_usage_attempts", "cost_usd", "duration_ms", "retries",
)
CELLS = ("cell_01", "cell_02", "cell_03", "cell_04")
VERIFY_CELLS = CELLS
VERIFICATION_TASKS = (*VERIFY_CELLS, "independent_review")
DEFAULT_DAGSTER_CELL_MAX_WORKERS = 3
DEFAULT_VERIFY_CELL_MAX_WORKERS = 4
REDUCED_VERIFY_CELL_MAX_WORKERS = 2
REDUCED_VERIFY_MAX_WORKERS = 4
DEFAULT_DYNAMIC_POOL_WORKERS = DYNAMIC_POOL_MAX_WORKERS  # the most an explicit `max_workers` gives
# Upper bound for the threads of one part pool, whatever the shared capacity allows.
MAX_PART_THREADS = 96
# Rows that only later units of this job read. The publication and catalog units stay in the attempt result.
INTERNAL_UNITS = (
    "characterization.load_inputs", "characterization.classify_components", "applicability.build_matrix",
    "batching.partition_work", "batching.build_packages",
    *(f"{step}.{cell}" for step in ("validation", "verification") for cell in CELLS),
    "verification.independent_review", "join.deterministic_join",
)
# A Dagster cell also works through the batches of the others, so any of them may have asked.
ANSWER_UNITS = frozenset(f"{step}.{cell}" for step in ("validation", "verification") for cell in CELLS)
# Where, below the attempt's metadata, the cells keep the number of model calls they make together.
MODEL_CALLS_FOLDER = "model-calls"


def _call_slots(live: int, waiting: int) -> int:
    return min(MAX_PART_THREADS, model_slots(live, waiting))


def _part_pool(limit: int | None, prefix: str) -> CapacityExecutor:
    """Threads for model-call parts: a fixed `limit`, or as many as the shared capacity has calls for."""
    return CapacityExecutor(_call_slots if limit is None else max(1, limit), thread_name_prefix=prefix)


def _tightest(*limits: int | None) -> int | None:
    fixed = [limit for limit in limits if limit is not None]
    return max(1, min(fixed)) if fixed else None


def _same_lane(first: Mapping[str, Any], second: Mapping[str, Any]) -> bool:
    return all(first.get(key) == second.get(key) for key in ("provider", "model"))


def _retry_limit(limit: int | None) -> int | None:
    """Model-call parts at one time in a retry: one after a memory fault, half after any other.

    ``None`` stays: the shared capacity already halves what all calls together start with.
    """
    if is_memory_retry():
        return 1
    return limit if limit is None or not is_reduced_concurrency_enabled() else max(1, limit // 2)


def _submit_without_worker_scope(pool: SteadyThreadPoolExecutor, fn: Any, *args: Any, **kwargs: Any):
    from appsec_review.fault_context import activity, fault_context_fields
    from appsec_review.runtime.execution_safety import operation
    from appsec_review.storage.validation import (
        _ACTIVE as _VAL_ACTIVE,
        bind_validation_copy,
        reset_validation,
    )

    parent_validation = _VAL_ACTIVE.get()

    def guarded():
        token = bind_validation_copy(parent_validation) if parent_validation is not None else None
        try:
            with (
                operation(f"thread.{getattr(fn, '__name__', type(fn).__name__)}"),
                activity("worker.task"),
            ):
                return fn(*args, **kwargs)
        except BaseException as exc:
            fault_context_fields(exc)
            raise
        finally:
            try:
                from appsec_review.retrieval.core import close_current_thread_retrieval_pools

                close_current_thread_retrieval_pools()
            finally:
                if token is not None:
                    reset_validation(token)

    return pool.submit(copy_context().run, guarded)
FALLBACK_CONTEXT_ROWS = 32
HIGH_REASONING_EFFORTS = frozenset({"high", "xhigh", "max"})
ASSESSMENT_HIGH_REASONING_TOKENS_PER_SUBJECT = 1_250
COPILOT_HIGH_REASONING_TOKENS_PER_SUBJECT = 1_000
ASSESSMENT_STANDARD_TOKENS_PER_SUBJECT = 250
MAX_ASSESSMENT_OBLIGATIONS_PER_BATCH = 48
BATCH_SIZING_SUBJECTS_PER_CONTROL_CAP = 8


def _effective_max_batch_size(settings: Mapping[str, Any]) -> int:
    configured = int(settings["max_batch_size"])
    typed = parse_settings(settings)
    if typed.mode is not AssessmentMode.ASSESSMENT:
        return configured
    worker_model = settings["model"]
    reviewer_model = settings["models"][typed.reviewer_profile]
    output_budget = min(int(worker_model["max_output_tokens"]), int(reviewer_model["max_output_tokens"]))
    high_reasoning = (
        str(worker_model.get("reasoning", "")).lower() in HIGH_REASONING_EFFORTS
        or str(reviewer_model.get("reasoning", "")).lower() in HIGH_REASONING_EFFORTS
    )
    is_copilot_sdk = (
        str(worker_model.get("provider", "")).strip() == "copilot-sdk"
        or str(reviewer_model.get("provider", "")).strip() == "copilot-sdk"
    )
    if high_reasoning:
        tokens_per_subject = (
            COPILOT_HIGH_REASONING_TOKENS_PER_SUBJECT
            if (
                is_copilot_sdk
                and typed.high_reasoning_tokens_per_subject == ASSESSMENT_HIGH_REASONING_TOKENS_PER_SUBJECT
            )
            else typed.high_reasoning_tokens_per_subject
        )
    else:
        tokens_per_subject = typed.standard_tokens_per_subject
    sizing_subjects = min(typed.max_subjects_per_control, BATCH_SIZING_SUBJECTS_PER_CONTROL_CAP)
    tokens_per_control = max(1, sizing_subjects * tokens_per_subject)
    obligation_cap = max(1, typed.max_obligations_per_batch // max(1, sizing_subjects))
    budget_cap = max(1, output_budget // tokens_per_control)
    return min(configured, obligation_cap, budget_cap)
TOPOLOGY = {
    "standards_selection": ("ingest_catalogs", "select_profiles"),
    "characterization": ("load_inputs", "classify_components"),
    "applicability": ("build_matrix",),
    "batching": ("partition_work", "build_packages"),
    "validation": CELLS,
    "verification": VERIFICATION_TASKS,
    "join": ("deterministic_join",),
    "publication": ("publish_indexes", "publish_handoff"),
}


def _event_counters(metrics: Mapping[str, Any], counters: tuple[str, ...],
                    arrays: Mapping[str, str]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for key, count_key in arrays.items():
        value = metrics.get(key)
        if isinstance(value, (list, tuple)):
            summary[count_key] = len(value)
    for key in counters:
        value = metrics.get(key)
        if key in metrics and (value is None or isinstance(value, (int, float))):
            summary[key] = value
    return summary


def _worker_event_metrics(metrics: Mapping[str, Any]) -> dict[str, Any]:
    summary = _event_counters(metrics, _EVENT_COUNTERS, {
        "attempts": "attempt_count", "model_requested_retrieval_log": "model_requested_retrieval_log_count",
        "retrieval": "retrieval_count",
    })
    retrieval = metrics.get("retrieval")
    if isinstance(retrieval, Mapping):
        counts = _event_counters(retrieval, ("attempts", "denials", "truncations", "missing"),
                                 {"events": "events_count"})
        if omitted := len(retrieval) - len(counts):
            counts["omitted_field_count"] = omitted
        summary["retrieval"] = counts
    return summary


def _worker_completed_details(batch_id: Any, result: Mapping[str, Any]) -> dict[str, Any]:
    rows = result.get("results") or ()
    evidence_used = sorted({
        str(citation["source_identity"])
        for item in rows
        for citation in item.get("evidence_used", ())
        if isinstance(citation, Mapping) and citation.get("source_identity")
    })
    statuses = [str(item["status"])[:_MAX_EVENT_DISPOSITION_CHARS] for item in rows]
    counts = Counter(statuses)
    disposition_counts = dict(sorted(counts.items())[:_MAX_EVENT_DISPOSITION_KINDS])
    metrics = result.get("metrics")
    details: dict[str, Any] = {
        "batch_id": str(batch_id)[:_MAX_EVENT_STR_CHARS],
        "terminal_status": str(result["terminal_state"])[:_MAX_EVENT_DISPOSITION_CHARS],
        "row_count": len(rows),
        "evidence_used_count": len(evidence_used),
        "evidence_used": [],
        "evidence_used_omitted_count": len(evidence_used),
        "proposed_observation_count": sum(len(item.get("observations", ())) for item in rows),
        "gap_count": sum(len(item.get("gaps", ())) for item in rows),
        "disposition_counts": disposition_counts,
        "disposition_kinds_omitted_count": len(counts) - len(disposition_counts),
        "dispositions": [],
        "dispositions_omitted_count": len(statuses),
        "metric_fields_omitted_count": len(metrics) if isinstance(metrics, Mapping) else 0,
    }
    # canonical_json uses the writer's compact UTF-8 encoding plus LF. Charging standalone
    # fields/items covers their separating commas; decrementing omission counts only frees bytes.
    remaining = _MAX_EVENT_DETAILS_BYTES - len(canonical_json(details))
    if isinstance(metrics, Mapping):
        for key, value in _worker_event_metrics(metrics).items():
            size = len(canonical_json({key: value}))
            if size <= remaining:
                details[key] = value
                details["metric_fields_omitted_count"] -= 1
                remaining -= size
    for key, samples in (
        ("dispositions", statuses[:_MAX_EVENT_DISPOSITIONS]),
        ("evidence_used", [s[:_MAX_EVENT_EVIDENCE_ID_CHARS] for s in evidence_used[:_MAX_EVENT_EVIDENCE_IDS]]),
    ):
        for sample in samples:
            size = len(canonical_json(sample))
            if size > remaining:
                break
            details[key].append(sample)
            details[f"{key}_omitted_count"] -= 1
            remaining -= size
    return details


def _artifact(unit: UnitContext, name: str, value: Mapping[str, Any]) -> dict[str, Any]:
    path = unit.job.output_file(OWASP_DOCUMENTS, name)
    atomic_json(path, dict(value))
    return {"path": path.relative_to(unit.job.run_root).as_posix(), "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size}


def _mirror_owasp_outputs(
    unit: UnitContext,
    shards: list[dict[str, Any]],
    manifest: Mapping[str, Any],
) -> None:
    manifest_src = unit.job.run_root / str(manifest["path"])
    if manifest_src.is_file():
        atomic_bytes(
            unit.job.output_file(OWASP_DOCUMENTS, "owasp-workbench-manifest.json"),
            read_file_bytes(manifest_src),
        )
    for shard in shards:
        shard_src = unit.job.run_root / str(shard["path"])
        if shard_src.is_file():
            rel = f"{shard['family']}/{shard_src.parent.name}/{shard_src.name}"
            atomic_bytes(unit.job.output_file(OWASP_WORKBENCH, rel), read_file_bytes(shard_src))
    sqlite_summary = unit.job.output_file(OWASP_WORKBENCH, "owasp_workbench.sqlite")
    if sqlite_summary.exists():
        sqlite_summary.unlink()
    conn = sqlite3.connect(sqlite_summary)
    try:
        conn.execute(
            "CREATE TABLE owasp_shards ("
            "family TEXT NOT NULL, shard_id TEXT NOT NULL, fingerprint TEXT NOT NULL, "
            "sha256 TEXT NOT NULL, record_count INTEGER NOT NULL, "
            "PRIMARY KEY (family, shard_id))"
        )
        conn.executemany(
            "INSERT INTO owasp_shards (family, shard_id, fingerprint, sha256, record_count) "
            "VALUES (?, ?, ?, ?, ?)",
            [
                (
                    str(s["family"]),
                    str(s["shard_id"]),
                    str(s["fingerprint"]),
                    str(s["sha256"]),
                    int(s["record_count"]),
                )
                for s in shards
            ],
        )
        conn.commit()
    finally:
        conn.close()


def _share_heaps() -> None:
    """Let the many waiting part threads of this cell share two C heaps; otherwise each keeps freed memory."""
    if in_isolated_worker():
        limit_malloc_arenas(2)


def _questions(packages: Iterable[Mapping[str, Any]]) -> int:
    """How many questions of these packages are open to a model."""
    return sum(bool(item.get("supported")) for package in packages for item in package["proof_obligations"])


def _is_ready(batch: Mapping[str, Any], packages: Mapping[str, Sequence[Mapping[str, Any]]],
              settings: OwaspSettings) -> bool:
    return settings.mode is AssessmentMode.QUALIFICATION or _questions(packages[batch["batch_id"]]) > 0


def _batches_not_run(batches: Sequence[Mapping[str, Any]], packages: Mapping[str, Sequence[Mapping[str, Any]]],
                     settings: OwaspSettings, reach: Mapping[str, int] | None = None) -> set[str]:
    """The batches with questions that ``only_batches`` or ``max_batches`` keeps back."""
    ready = [batch for batch in batches if _is_ready(batch, packages, settings)]
    return {batch["batch_id"] for batch in ready} - set(
        settings.only_batches or admit_batches(ready, packages, settings.max_batches, reach))


def _limited_run(ready: Iterable[str], not_run: Collection[str], settings: OwaspSettings) -> dict[str, Any] | None:
    """What a run that kept back batches with questions says about itself; None when it kept back none."""
    if not not_run:
        return None
    return {"setting": "only_batches" if settings.only_batches else "max_batches",
            "batches_run": sorted(set(ready) - set(not_run)), "batches_not_run": len(not_run)}


def _refuse_batches(names: Collection[str], problem: str) -> None:
    if names:
        raise ValueError(f"only_batches: {problem}: {', '.join(sorted(names))}")


def _batch_metric(batches: Iterable[Mapping[str, Any]], name: str) -> int:
    return sum((batch.get("metrics") or {}).get(name, 0) for batch in batches)


def _unreviewed_cannot_verify(batches: Iterable[Mapping[str, Any]]) -> int:
    """Obligations without a verdict that ``cannot_verify_review_share`` kept from the independent reviewer."""
    return _batch_metric(batches, "unreviewed_cannot_verify")


def coverage_disposition(results, *, gaps: bool = False, failed: bool = False) -> str:
    """D5: the typed coverage disposition published beside ``terminal_status``.

    ``partial`` when any row is unresolved (``cannot_determine``, ``unsupported_missing_evidence``,
    unresolved coverage or ``cannot_verify``), when gaps are declared or a cell failed; ``complete``
    otherwise. Declared gaps always make it partial, so it never contradicts the producer status.
    """
    unresolved = any(row["applicability"] in UNRESOLVED_OUTCOMES
                     or row["coverage_completeness"] in {"unresolved", "partial"}
                     or row["control_status"] == "cannot_verify" for row in results)
    return (CoverageDisposition.PARTIAL if unresolved or gaps or failed else CoverageDisposition.COMPLETE).value


def _sources(settings: Mapping[str, Any]) -> Mapping[str, Any]:
    value = settings.get("standards")
    if not isinstance(value, Mapping):
        raise ValueError("OWASP standards source settings are required")
    return value


def _catalogs(unit: UnitContext):
    return load_catalogs(unit.job.repository_root, _sources(unit.job.config.settings))


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("OWASP workbench topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        configured_tasks = tuple(context.config.step(step).tasks)
        if configured_tasks != tasks and not (
            step == "verification" and configured_tasks == ("independent_review",)
        ):
            raise ValueError(f"OWASP workbench task order mismatch: {step}")
    settings = context.config.settings
    typed = parse_settings(settings)
    if not typed.enabled:
        raise ValueError("OWASP job is disabled by settings.enabled")
    declared = settings.get("parser_versions")
    expected = implemented_parser_versions()
    if not isinstance(declared, Mapping) or dict(declared) != expected:
        raise ValueError(f"OWASP parser_versions must declare the implemented rule versions {expected}; "
                         f"declared {dict(declared) if isinstance(declared, Mapping) else declared}")
    catalogs = load_catalogs(context.repository_root, _sources(settings))
    if typed.mode is AssessmentMode.ASSESSMENT:
        from appsec_review.inference import PROVIDERS
        if any(catalog.fixture for catalog in catalogs.values()):
            raise ValueError("assessment requires complete acquired catalogs, not qualification fixtures")
        for model in (settings["model"], *(settings["models"][name] for name in (
                typed.reviewer_profile, typed.failure_verifier_profile) if name)):
            if model["provider"] not in PROVIDERS:
                raise ValueError(f"unsupported OWASP inference transport: {model['provider']}")


def _fixture_or_accepted_inputs(unit: UnitContext) -> dict[str, Any]:
    typed = parse_settings(unit.job.config.settings)
    fixture = unit.job.run_root / "data" / "inputs" / "owasp-workbench.json"
    if typed.mode is AssessmentMode.QUALIFICATION:
        if not fixture.is_file():
            raise ValueError("explicit qualification mode requires the run-owned qualification input")
        document = json.loads(fixture.read_text(encoding="utf-8"))
        if document.get("schema") != "appsec-review/owasp-workbench-input/1":
            raise ValueError("OWASP fixture input schema is unsupported")
        return {"components": document.get("components", []), "evidence": document.get("evidence", []),
                "retrieval_manifest": document.get("retrieval_manifest", {"fixture": file_sha256(fixture)}),
                "input_mode": "run_owned_fixture", "assessment_mode": "qualification",
                "limitations": ["qualification input is synthetic and cannot establish customer target safety"]}
    if fixture.exists():
        raise ValueError("qualification input is not accepted in assessment mode")
    # Read before anything else, so that a wrong setting fails in a moment.
    recorded = (load_macro_facts(unit.job.repository_root, typed.macro_facts, typed.macro_facts_sha256)
                if typed.macro_facts else None)
    unused = [f"macro_facts: {typed.macro_facts} has another sha256 than macro_facts_sha256, so it was not used and "
              "macros have only their possible definitions"] if typed.macro_facts and recorded is None else []
    branches = (load_branches(unit.job.repository_root, typed.compiled_branches, typed.compiled_branches_sha256)
                if typed.compiled_branches else None)
    unused += [f"compiled_branches: {typed.compiled_branches} has another sha256 than compiled_branches_sha256, so it "
               "was not used and no line is known to be left out"] if typed.compiled_branches and branches is None else []
    core, path = _core(unit)
    try:
        expected = unit.job.evidence_target_snapshot
        if expected is not None and core.manifest["target_snapshot"] != expected:
            raise ValueError("OWASP accepted evidence target differs from the job's authenticated target")
        builds, unknown_builds = accepted_build_files(unit.job)
        inputs = accepted_inputs(core, typed, manifest_path=path, builds=builds, recorded=recorded,
                                 branches=branches)
        return {**inputs, "limitations": [*inputs["limitations"], *unknown_builds], "gaps": [*inputs["gaps"], *unused],
                "assessment_mode": "assessment"}
    finally:
        core.close()


def _core(unit: UnitContext) -> tuple[RetrievalCore, Path]:
    if (getattr(unit.job, "input_manifest_path", None) is None
            or getattr(unit.job, "input_manifest_sha256", None) is None):
        raise ValueError("OWASP source view requires the attempt's explicit admitted manifest pin")
    from appsec_review.storage.shared import safe_path
    safe_path(unit.job.run_root, Path(unit.job.input_manifest_path).relative_to(unit.job.run_root).as_posix())
    path, sha256 = resolve_context_manifest(unit.job)
    return RetrievalCore(unit.job.run_root.parent, unit.job.run_id, manifest_path=path,
                         manifest_sha256=sha256, selection=SOURCE_SELECTION,
                         limits=retrieval_limits(unit.job)), path


def _publish_check_coverage(unit: UnitContext, cards: Mapping[str, Any]) -> dict[str, Any]:
    """The coverage record of the check cards and its readable view."""
    path = unit.job.output_file(OWASP_CHECK_COVERAGE, "owasp-check-coverage.json")
    atomic_json(path, {**cards["coverage"], "concerns": cards["notes"], "receipts": cards["receipts"]})
    atomic_bytes(path.with_suffix(".md"), render_check_coverage(cards["coverage"]).encode())
    return {"path": path.relative_to(unit.job.run_root).as_posix(), "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size}


def _resolver(unit: UnitContext) -> EvidenceResolver:
    core, path = _core(unit)
    typed = parse_settings(unit.job.config.settings)
    resolver = EvidenceResolver(core, accept_manifest(unit.job.run_root, manifest_path=path,
                                                      manifest_sha256=core.manifest_sha256,
                                                      dispositions=typed.source_dispositions,
                                                      selection=core.selection),
                                max_source_lines=typed.max_source_lines)
    resolver.reads_late = typed.handler_questions
    resolver.definitions = (unit.outputs.get("batching.build_packages") or {}).get("definitions")
    resolver.whole_source = WholeSource(resolver.scope.source_files, open_source=resolver.source_text, root=core.target_root)
    return resolver


def _program_callers(unit: UnitContext, evidence: Iterable[Mapping[str, Any]]) -> ProgramCallers:
    """The callers that the program stores know. What is missing is a gap; the questions are asked all the same."""
    paths = {str(item["reference"]["locator"].get("path") or "") for item in evidence}
    if not any(PurePosixPath(path).suffix.casefold() in C_FAMILY for path in paths):
        return ProgramCallers(())
    stores = stores_of_target(published_stores(unit.job.run_root, unit.job.metadata_root), paths)
    return ProgramCallers(stores.paths, stores.gaps, BuildTexts(unit.job))


def _characterization_gaps(unit: UnitContext) -> list[str]:
    return sorted({
        *(gap["reason"] for gap in unit.output("characterization.load_inputs").get("gaps", ())),
        *classification_gaps(unit.output("characterization.classify_components")["classifications"]),
    })


_MAX_SCOPE_NAMES = 8


def _bounded_names(names: Iterable[str], separator: str = ", ") -> str:
    values = sorted(names)
    more = len(values) - _MAX_SCOPE_NAMES
    return separator.join([*values[:_MAX_SCOPE_NAMES], *([f"{more} more"] if more > 0 else [])])


def _scope_id(places: Iterable[tuple[str, str]]) -> str | None:
    """Name the components, and where one is known the controls, that a gap concerns."""
    by_component: dict[str, set[str]] = {}
    for component, control in places:
        by_component.setdefault(component, set()).add(control)
    return _bounded_names((
        f"component {component}" + (
            f", control{'s' if len(controls) > 1 else ''} {_bounded_names(controls)}" if "" not in controls else "")
        for component, controls in by_component.items()), "; ") or None


def _control_name(row: Mapping[str, Any]) -> str:
    return str(row["control_identity"]).rsplit(":", 1)[-1]


def _package_places(packages_by_batch: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, tuple[str, str]]:
    return {package["row_id"]: (str(package["component"]["component_id"]),
                                str(package["control"].get("id") or package["control"].get("identity") or ""
                                    ).rsplit(":", 1)[-1])
            for packages in packages_by_batch.values() for package in packages
            if package.get("component") and package.get("control")}


def _row_places(rows: Iterable[Mapping[str, Any]]) -> dict[str, tuple[str, str]]:
    return {row["row_id"]: (str(row["component_id"]), _control_name(row)) for row in rows}


def _gap_records(unit: UnitContext, rows_by_reason: Mapping[str, set[tuple[str, str]]]) -> list[dict[str, Any]]:
    return [producer_gap(GapCode.PRODUCER_REPORTED_GAP, reason, unit_id=unit.unit_id, scope_id=_scope_id(places))
            for reason, places in sorted(rows_by_reason.items())]


def _component_gaps(unit: UnitContext, reasons: Iterable[str], component_ids: Iterable[str],
                    ) -> list[dict[str, Any]]:
    """Gaps found before any control was assessed; most start with the component they concern."""
    known = set(component_ids)
    return _gap_records(unit, {
        reason: {(component, "")} if (component := reason.split(":", 1)[0]) in known else set()
        for reason in set(reasons)})


def _row_gaps(unit: UnitContext, rows: Iterable[Mapping[str, Any]], places: Mapping[str, tuple[str, str]],
              earlier: Iterable[tuple[Iterable[Mapping[str, Any]], Iterable[Mapping[str, Any]]]] = (),
              ) -> list[dict[str, Any]]:
    """One record per reason, naming the components and controls of its rows.

    ``earlier`` holds the rows and gap records of the units before this one. A gap that still holds keeps
    its record, so the gap list states it once however many units pass it on; only new gaps get a record.
    """
    def pairs(items: Iterable[Mapping[str, Any]]) -> set[tuple[str, str]]:
        return {(gap, row["row_id"]) for row in items for gap in row.get("gaps", ())}

    now = pairs(rows)
    holding = {reason for reason, _ in now}
    carried: list[Mapping[str, Any]] = []
    stated: set[tuple[str, str]] = set()
    for earlier_rows, records in earlier:
        before = pairs(earlier_rows)
        reasons = {reason for reason, _ in before}
        recorded = {record["reason"] for record in records}
        carried.extend(record for record in records
                       if record["reason"] in holding or record["reason"] not in reasons)
        stated |= {pair for pair in before if pair[0] in recorded}
    new: dict[str, set[tuple[str, str]]] = {}
    for reason, row_id in now - stated:
        new.setdefault(reason, set()).update([places[row_id]] if row_id in places else ())
    return _distinct_gaps([*carried, *_gap_records(unit, new)])


def _distinct_gaps(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [dict(record) for record in {record["gap_id"]: record for record in records}.values()]


def _status(gapped: bool) -> ProducerStatus:
    return ProducerStatus.COMPLETED_WITH_GAPS if gapped else ProducerStatus.SUCCEEDED


_VALIDATION_BATCH_SPOOL_SCHEMA = "appsec-review/owasp-validation-batch-spool/1"
_VALIDATION_STAMP_SCHEMA = "appsec-review/owasp-validation-spool-stamp/1"
_VERIFICATION_BATCH_SPOOL_SCHEMA = "appsec-review/owasp-verification-batch-spool/1"


@dataclass
class _ValidationCoordState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    done: threading.Event = field(default_factory=threading.Event)
    started: bool = False
    results: tuple[dict[str, Any], ...] | None = None
    error: BaseException | None = None


def _clone_resolver(resolver: Any) -> Any:
    if resolver is None or not hasattr(resolver, "__dict__") or not hasattr(resolver, "metrics"):
        return resolver
    cloned = copy.copy(resolver)
    cloned.metrics = {key: 0 for key in resolver.metrics}
    if hasattr(resolver, "_entity_cache"):
        cloned._entity_cache = dict(resolver._entity_cache)
    return cloned


def _close_resolver_thread_pool(resolver: Any) -> None:
    core = getattr(resolver, "core", None)
    close_thread = getattr(core, "_close_current_thread_pool", None)
    if callable(close_thread):
        close_thread()


def _warm_resolver(resolver: Any) -> None:
    core = getattr(resolver, "core", None)
    warm = getattr(core, "warm_shard_digests", None)
    if callable(warm):
        warm(counts=False)  # The assessment never asks for the dataset inventory.
    prepare = getattr(resolver, "prepare", None)
    if callable(prepare):
        with suppress(Exception):  # The first lookup that needs it meets the same error, where it is handled.
            prepare()


def _close_resolver_core(resolver: Any) -> None:
    core = getattr(resolver, "core", None)
    close = getattr(core, "close", None)
    if callable(close):
        close()


_SPOOL_LEADER_ERRORS: dict[str, BaseException] = {}


def _read_spool_record(
    path: Path,
    *,
    key_sha: str,
    pos: int,
    batch_id: str,
    schema: str = _VALIDATION_BATCH_SPOOL_SCHEMA,
) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (
        not isinstance(doc, Mapping)
        or doc.get("schema") != schema
        or doc.get("key_sha256") != key_sha
        or doc.get("position") != pos
        or doc.get("batch_id") != batch_id
        or not isinstance(doc.get("launched"), bool)
        or not isinstance(doc.get("result"), Mapping)
    ):
        return None
    return dict(doc)


def _reviewed_result(record: Mapping[str, Any] | None,
                     validated: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The result of a verification record, if it reviewed exactly this first pass."""
    if record is None:
        return None
    result = record["result"]
    if validated is not None and canonical_json(result.get("worker")) != canonical_json(validated.get("worker")):
        return None
    return dict(result)


def _outage_ratio(unit: UnitContext) -> float:
    """The share of its questions that a step may leave without an answer; the review's setting holds here too."""
    document = run_configuration(unit.job.run_root, getattr(unit.job, "resolved_config_sha256", None)) or {}
    review = (document.get("jobs") or {}).get("job_inference_security_review")
    return DEFAULT_GAP_RATIO if review is None else (
        parse_frozen_inference_review_settings(review["settings"]).lanes.incomplete_gap_ratio)


def _outage_gate(unit: UnitContext, failed: threading.Event, infer: Infer) -> OutageGate:
    return OutageGate(_outage_ratio(unit), cancelled=failed.is_set, health=HealthCheck(
        infer, unit.job.run_root, unit.job.run_id, "job_owasp_control_assessment", unit.job.attempt_id))


def _require_answers(unit: UnitContext, batches: Iterable[Mapping[str, Any]], *roles: str) -> None:
    """Stop the job if the provider left too many rows of these batches without an answer."""
    parts = [part for batch in batches for role in roles for part in (batch.get(role) or {}).get("parts", ())
             if part.get("dispatch")]
    missing = [part for part in parts if part.get("no_answer")]
    if missing:
        asked = {row_id for part in parts for row_id in part["row_ids"]}
        silent = {row_id for part in missing for row_id in part["no_answer"]}
        # One question about many rows is one question, and so are many about one row.
        require_answers(min(len(missing), len(silent)), len(silent) / len(asked), _outage_ratio(unit))


class _EarlyReviews:
    """A cell's independent reviews of batches whose first pass it has just finished.

    A review reads the original evidence and never the first pass's answer, so it needs nothing but
    its own batch. The result goes to the verification spool, where the verification cells pick it
    up; a review that fails here is left to them. A claim keeps them off a batch meanwhile.
    """

    def __init__(self, unit: UnitContext, *, settings: Mapping[str, Any], typed: Any, infer: Infer,
                 batches: Sequence[Mapping[str, Any]],
                 packages_by_batch: Mapping[str, Sequence[Mapping[str, Any]]],
                 key_sha: str, spool_dir: Path) -> None:
        self._unit, self._settings, self._typed, self._infer = unit, settings, typed, infer
        self._batches, self._packages, self._key_sha = batches, packages_by_batch, key_sha
        self._records, self._claims = spool_dir / "batches", spool_dir / "claims"
        self._lock = threading.Lock()
        self._held: set[int] = set()
        self._futures: list[Any] = []
        self._threads: SteadyThreadPoolExecutor | None = None
        self._parts: CapacityExecutor | None = None
        self._own_parts: CapacityExecutor | None = None
        self._resolver: Any = None
        self._stopped = threading.Event()
        self._stop_error: Exception | None = None
        self._gate: OutageGate | None = None

    def open(self, resolver: Any, part_pool: CapacityExecutor | None, *, limit: int | None,
             gate: OutageGate | None = None) -> None:
        if part_pool is None:
            return
        self._resolver, self._gate = resolver, gate
        reviewer = self._settings["models"][self._typed.reviewer_profile]
        if _same_lane(self._settings["model"], reviewer):
            self._parts = part_pool  # queued behind the first passes that wait there
        else:
            self._parts = self._own_parts = _part_pool(limit, "owasp-rev-part")
        self._threads = SteadyThreadPoolExecutor(
            max_workers=MAX_OPEN_BATCHES if limit is None else limit, thread_name_prefix="owasp-early-review")

    def _claim_path(self, pos: int) -> Path:
        return self._claims / f"batch_{pos:06d}.claim"

    def claim(self, pos: int, record: Mapping[str, Any]) -> bool:
        if self._threads is None or not record["launched"] or not batch_requires_independent_review(record["result"]):
            return False
        if not claim_batch(self._claim_path(pos)):
            return False
        with self._lock:
            self._held.add(pos)
        return True

    def _release(self, pos: int) -> None:
        with self._lock:
            if pos not in self._held:
                return
            self._held.discard(pos)
        self._claim_path(pos).unlink(missing_ok=True)

    def start(self, pos: int, record: Mapping[str, Any]) -> None:
        assert self._threads is not None
        self._futures.append(_submit_without_worker_scope(self._threads, self._review, pos, record["result"]))

    def _review(self, pos: int, validated: Mapping[str, Any]) -> None:
        batch = self._batches[pos]
        path = self._records / f"batch_{pos:06d}.json"
        try:
            if self._stopped.is_set() or _reviewed_result(_read_spool_record(
                    path, key_sha=self._key_sha, pos=pos, batch_id=batch["batch_id"],
                    schema=_VERIFICATION_BATCH_SPOOL_SCHEMA), validated) is not None:
                return
            resolver = _clone_resolver(self._resolver)
            try:
                reviewed = _independent_review(
                    self._unit, batch=batch, packages=self._packages[batch["batch_id"]], validated=validated,
                    settings=self._settings, typed=self._typed, resolver=resolver, infer=self._infer,
                    part_pool=self._parts, unit_id=f"verification.{CELLS[pos % len(CELLS)]}", outage_gate=self._gate)
            finally:
                _close_resolver_thread_pool(resolver)
            atomic_spool_json(path, {
                "schema": _VERIFICATION_BATCH_SPOOL_SCHEMA, "key_sha256": self._key_sha, "position": pos,
                "batch_id": batch["batch_id"], "launched": True, "result": reviewed})
        except Exception as error:
            if is_fail_closed_exception(error):
                self._stop_error = self._stop_error or error
                raise
            PipelineLog(self._unit.job.run_root).write(
                "OWASP_EARLY_REVIEW_LEFT_TO_VERIFICATION", run_id=self._unit.job.run_id,
                job_id="job_owasp_control_assessment", attempt_id=self._unit.job.attempt_id,
                step_id="validation", task_id="independent_review",
                details={"batch_id": batch["batch_id"], "error_class": type(error).__name__,
                         "error": error_text(error)})
        finally:
            self._release(pos)

    def check(self) -> None:
        """Raise a started review's failure that must stop the job, without waiting for the others."""
        if self._stop_error is not None:
            raise self._stop_error

    def finish(self) -> None:
        """Wait for the started reviews; only a failure that must stop the review is raised."""
        for future in list(self._futures):
            future.result()

    def close(self) -> None:
        self._stopped.set()
        try:
            if self._threads is not None:
                self._threads.shutdown(wait=True)
        finally:
            try:
                if self._own_parts is not None:
                    self._own_parts.shutdown(wait=True)
            finally:
                with self._lock:
                    held = sorted(self._held)
                for pos in held:
                    self._release(pos)


def _independent_review(unit: UnitContext, *, batch: Mapping[str, Any], packages: Sequence[Mapping[str, Any]],
                        validated: Mapping[str, Any], settings: Mapping[str, Any], typed: Any, resolver: Any,
                        infer: Infer, part_pool: CapacityExecutor | None, unit_id: str,
                        outage_gate: OutageGate | None = None) -> dict[str, Any]:
    reviewer = settings["models"][typed.reviewer_profile]
    return run_batch(
        repository_root=unit.job.repository_root, run_root=unit.job.run_root, batch=batch, packages=packages,
        settings=typed, worker_profile=settings["model"], reviewer_profile=reviewer, fallback_profile=reviewer,
        resolver=resolver, infer=infer, worker_result=validated["worker"],
        failure_profile=settings["models"].get(typed.failure_verifier_profile),
        validation_retrieval=validated["metrics"].get("retrieval"), part_pool=part_pool,
        attempt_id=unit.job.attempt_id, unit_id=unit_id, outage_gate=outage_gate)


def _reach_of(callers: ProgramCallers, path: str, lines: tuple[int, int], name: str) -> str:
    """How outside input gets to a function, in the words of the check cards. Nothing is called unreachable."""
    ways = callers.reached(path, *lines, name) if name else None
    found = {("outside_input" if source == "network" else "reachable") if shown else "possibly_reachable"
             for shown, source in ways or ()}
    return next((word for word in ("outside_input", "possibly_reachable", "reachable") if word in found), "unknown")


def _ask_check_cards(unit: UnitContext, infer: Infer, max_workers: int | None,
                     batches: Sequence[Mapping[str, Any]], results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Ask the check cards after the answers of the assessor and the reviewer are final.

    Nothing accepted changes here: the rows of reviewed claims are merged into the results by the join.
    """
    settings = unit.job.config.settings
    typed = parse_settings(settings)
    worker, reviewer = settings["model"], settings["models"][typed.reviewer_profile]
    packages = unit.output("batching.build_packages")["packages"]
    loaded = unit.output("characterization.load_inputs")
    policy = unit.output("standards_selection.select_profiles")["selection"]["policy"]
    library, failed = load_library(), threading.Event()
    rows = unit.output("applicability.build_matrix")["rows"]
    by_control = {**card_claims.packages_of_unasked(
        rows, control_records(_catalogs(unit), asvs_level=int(policy["asvs_level"]),
                              masvs_profile=str(policy["masvs_profile"])),
        unit.output("characterization.classify_components")["classifications"], library,
        retrieval_manifest=loaded["retrieval_manifest"]), **card_claims.packages_by_control(packages)}
    callers = _program_callers(unit, loaded["evidence"])
    gate = _outage_gate(unit, failed, infer)
    base = _resolver(unit)
    calls, parts = _part_pool(max_workers, "owasp-cards"), _part_pool(max_workers, "owasp-cards-part")

    def run(work: Any, items: Iterable[Any]) -> list[Any]:
        def one(item: Any) -> Any:
            try:
                return work(item)
            finally:
                _close_resolver_thread_pool(base)

        futures = [calls.submit(one, item) for item in items]
        try:
            return [future.result() for future in futures]
        except BaseException:
            failed.set()
            for future in futures:
                future.cancel()
            raise

    def review(**given: Any) -> Mapping[str, Any]:
        return run_batch(
            repository_root=unit.job.repository_root, run_root=unit.job.run_root, settings=typed, worker_profile=worker,
            reviewer_profile=reviewer, fallback_profile=reviewer, infer=infer, part_pool=parts,
            failure_profile=settings["models"].get(typed.failure_verifier_profile),
            attempt_id=unit.job.attempt_id, unit_id=unit.unit_id, outage_gate=gate, **given)

    try:
        _warm_resolver(base)
        todo = card_checks.plan(
            base, library, load_mapping(library), load_reference(unit.job.repository_root), settings=typed, packages=packages,
            batch_results=batches, results=results, components={str(row["component_id"]) for row in rows if row["outcome"] != "not_applicable"},
            reach=lambda path, lines, name: _reach_of(callers, path, lines, name),
            count_gaps={"*": callers.gaps} if callers.gaps else None, asvs_level=int(settings["asvs_level"]),
            assessed={(str(row["component_id"]), _control_name(row)) for row in rows if row["outcome"] != "not_applicable"})
        asked = card_checks.ask_cards(
            todo, repository_root=unit.job.repository_root, run_root=unit.job.run_root, resolver=base, infer=infer,
            profile=worker, run=run, correlation={
                "run_id": unit.job.run_id, "job_id": "job_owasp_control_assessment",
                "attempt_id": unit.job.attempt_id, "step_id": "verification", "task_id": "independent_review"})
        claims, unplaced = card_claims.claims_of(todo, asked.answers, by_control)
        checked = card_claims.verify_claims(
            todo, claims, repository_root=unit.job.repository_root, run_root=unit.job.run_root,
            resolver=lambda: _clone_resolver(base), settings=typed, model=str(worker["model"]), by_control=by_control,
            assignment=next((batch["assignment"] for batch in unit.output(
                "batching.partition_work")["work"]["batches"]), {"persona": "api_web"}), review=review, run=run)
    finally:
        calls.shutdown(wait=True)
        parts.shutdown(wait=True)
        _close_resolver_core(base)
        callers.close()
    record = card_report.coverage(todo, asked, checked)
    return {"coverage": record, "summary": card_report.summary(todo, asked, checked, record),
            "notes": asked.notes, "rows": checked.rows, "receipts": [*asked.receipts, *checked.receipts],
            "gaps": _gap_records(unit, card_report.gaps(todo, asked, checked, unplaced))}


def _log_contained(unit: UnitContext, *, step_id: str, batch_id: str, error: Exception) -> None:
    PipelineLog(unit.job.run_root).write(
        "OWASP_BATCH_FAILED", run_id=unit.job.run_id, job_id="job_owasp_control_assessment",
        attempt_id=unit.job.attempt_id, step_id=step_id, task_id="contained_failure",
        details={"batch_id": batch_id, "error_class": type(error).__name__, "error": error_text(error)})


def _contained_review(unit: UnitContext, *, batch: Mapping[str, Any], validated: Mapping[str, Any],
                      **arguments: Any) -> dict[str, Any]:
    """The independent review; one that fails on its own leaves the first pass unreviewed, by name."""
    try:
        return _independent_review(unit, batch=batch, validated=validated, **arguments)
    except Exception as error:
        if not containable_failure(error):
            raise
        _log_contained(unit, step_id="verification", batch_id=batch["batch_id"], error=error)
        return unreviewed_batch(validated, error)


def batch_lpt_priority(
    batch: Mapping[str, Any],
    packages: Sequence[Mapping[str, Any]] | None = None,
    *,
    batch_index: int = 0,
) -> tuple[int, int, int]:
    """Return (supported_obligations_count, total_rows_count, -batch_index) for LPT descending order."""
    if packages is not None:
        supported_obligations = sum(
            1
            for pkg in packages
            for ob in pkg.get("proof_obligations", ())
            if ob.get("supported")
        )
    else:
        supported_obligations = sum(
            1
            for row in batch.get("results", ())
            for ob in row.get("obligations", ())
            if (ob.get("obligation") or ob).get("supported")
        )
    if "row_ids" in batch:
        total_rows = len(batch["row_ids"])
    elif packages is not None:
        total_rows = len(packages)
    elif "results" in batch:
        total_rows = len(batch["results"])
    else:
        total_rows = 0
    return (supported_obligations, total_rows, -int(batch_index))


def _lpt_ascending_key(
    batch: Mapping[str, Any],
    packages: Sequence[Mapping[str, Any]] | None = None,
    *,
    batch_index: int = 0,
    reach: Mapping[str, int] | None = None,
) -> tuple[int, int, int, int, str]:
    supported_obligations, total_rows, neg_batch_index = batch_lpt_priority(
        batch,
        packages,
        batch_index=batch_index,
    )
    return (
        (reach or {}).get(str(batch.get("batch_id")), len(NAMES)),
        -supported_obligations,
        -total_rows,
        -neg_batch_index,
        str(batch.get("batch_id") or ""),
    )


def lpt_sort_positions(
    positions: Sequence[int] | range,
    batches: Sequence[Mapping[str, Any]],
    packages_by_batch: Mapping[str, Sequence[Mapping[str, Any]]],
    reach: Mapping[str, int] | None = None,
) -> list[int]:
    """Order batch positions Longest-Processing-Time-First (LPT) descending with deterministic tie-breaking.

    With ``reach`` the batches that ask about the nearest places come first, and this order holds among equals.
    """
    return sorted(
        positions,
        key=lambda pos: _lpt_ascending_key(
            batches[pos],
            packages_by_batch.get(str(batches[pos]["batch_id"])),
            batch_index=pos,
            reach=reach,
        ),
    )


def lpt_order_batches(
    batches: Sequence[Mapping[str, Any]],
    packages_by_batch: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[Mapping[str, Any]]:
    """Return batches ordered Longest-Processing-Time-First (LPT) descending."""
    return [
        batches[pos]
        for pos in lpt_sort_positions(range(len(batches)), batches, packages_by_batch)
    ]


_IGNORED_PROVENANCE_KEYS = frozenset(
    {"graph_upstream", "graph_producer", "index_producer", "producer_location"}
)
_PREREQ_ROUTE_PREFIXES = ("entry:", "mechanism:", "exposure:", "trust:")


def _norm_context_path(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lstrip("./")
    return cleaned or None


def _symbol_variants(name: Any) -> set[str]:
    if not isinstance(name, str):
        return set()
    raw = name.strip()
    if not raw:
        return set()
    variants = {raw}
    for sep in ("::", ".", "/"):
        if sep in raw:
            tail = raw.rsplit(sep, 1)[-1].strip()
            if (len(tail) >= 3 and not tail.startswith("~")) or (tail.startswith("~") and len(tail) >= 4):
                variants.add(tail)
    return variants


def _spans_overlap(spans: Sequence[tuple[int, int]], start: int, end: int) -> bool:
    return any(not (end < s0 or start > s1) for s0, s1 in spans)


def _collect_package_scope(package: Mapping[str, Any]) -> dict[str, Any]:
    primary_spans: dict[str, list[tuple[int, int]]] = {}
    prereq_spans: dict[str, list[tuple[int, int]]] = {}
    primary_paths: set[str] = set()
    file_shas: set[str] = set()
    identities: set[str] = set()
    symbols: set[str] = set()
    languages: set[str] = set()
    cited_ev_ids: set[str] = set()

    for ob in package.get("proof_obligations", ()):
        if not isinstance(ob, Mapping) or not ob.get("supported"):
            continue
        for eid in ob.get("evidence_ids", ()):
            if isinstance(eid, str) and eid:
                cited_ev_ids.add(eid)
        if isinstance(ob.get("subject_id"), str) and ob["subject_id"]:
            identities.add(ob["subject_id"])
        subj = ob.get("subject")
        if not isinstance(subj, Mapping):
            continue
        lang = subj.get("language")
        if isinstance(lang, str) and lang.strip():
            languages.add(lang.strip().lower())
        if isinstance(subj.get("source_identity"), str) and subj["source_identity"]:
            identities.add(subj["source_identity"])
        loc = subj.get("locator")
        if isinstance(loc, Mapping):
            p = _norm_context_path(loc.get("path"))
            if p:
                primary_paths.add(p)
                lines = loc.get("lines")
                if isinstance(lines, list) and len(lines) == 2 and all(type(n) is int for n in lines):
                    primary_spans.setdefault(p, []).append((lines[0], lines[1]))
            if isinstance(loc.get("file_sha256"), str) and loc["file_sha256"]:
                file_shas.add(loc["file_sha256"])
        ss = subj.get("source_subject")
        if isinstance(ss, Mapping):
            symbols.update(_symbol_variants(ss.get("name")))

    for er in package.get("evidence_references", ()):
        if not isinstance(er, Mapping):
            continue
        is_primary_ev = not cited_ev_ids or er.get("evidence_id") in cited_ev_ids
        ref = er.get("reference")
        if isinstance(ref, Mapping):
            loc = ref.get("locator")
            if is_primary_ev:
                if isinstance(ref.get("source_identity"), str) and ref["source_identity"]:
                    identities.add(ref["source_identity"])
                if isinstance(loc, Mapping):
                    p = _norm_context_path(loc.get("path"))
                    if p:
                        primary_paths.add(p)
                        lines = loc.get("lines")
                        if isinstance(lines, list) and len(lines) == 2 and all(type(n) is int for n in lines):
                            primary_spans.setdefault(p, []).append((lines[0], lines[1]))
                    if isinstance(loc.get("file_sha256"), str) and loc["file_sha256"]:
                        file_shas.add(loc["file_sha256"])
            elif isinstance(loc, Mapping):
                p = _norm_context_path(loc.get("path"))
                lines = loc.get("lines")
                if p and isinstance(lines, list) and len(lines) == 2 and all(type(n) is int for n in lines):
                    prereq_spans.setdefault(p, []).append((lines[0], lines[1]))
        if is_primary_ev:
            ss = er.get("source_subject")
            if isinstance(ss, Mapping):
                symbols.update(_symbol_variants(ss.get("name")))
                lang = ss.get("language")
                if isinstance(lang, str) and lang.strip():
                    languages.add(lang.strip().lower())

    normalized_langs = {
        "c-cpp" if lang in {"c", "cpp", "c++", "cxx", "c-cpp"} else lang
        for lang in languages
    }
    return {
        "has_subjects": bool(primary_paths or symbols or identities),
        "primary_paths": primary_paths,
        "primary_spans": primary_spans,
        "prereq_spans": prereq_spans,
        "file_shas": file_shas,
        "identities": identities,
        "symbols": symbols,
        "languages": normalized_langs,
    }


def _record_locations(
    record: Mapping[str, Any],
) -> tuple[dict[str, list[tuple[int, int]]], set[str], set[str], set[str]]:
    raw_locs: list[tuple[str | None, str | None, tuple[int, int] | None]] = []
    refs: set[str] = set()

    def _walk(obj: Any) -> None:
        if isinstance(obj, Mapping):
            p = _norm_context_path(obj.get("path"))
            fsha = obj.get("file_sha256") if isinstance(obj.get("file_sha256"), str) else None
            sp: tuple[int, int] | None = None
            if type(obj.get("start_line")) is int and type(obj.get("end_line")) is int:
                sp = (int(obj["start_line"]), int(obj["end_line"]))
            elif isinstance(obj.get("span"), Mapping):
                s = obj["span"]
                if type(s.get("start_line")) is int and type(s.get("end_line")) is int:
                    sp = (int(s["start_line"]), int(s["end_line"]))
            elif (
                isinstance(obj.get("lines"), list)
                and len(obj["lines"]) == 2
                and all(type(x) is int for x in obj["lines"])
            ):
                sp = (int(obj["lines"][0]), int(obj["lines"][1]))
            if p or fsha:
                raw_locs.append((p, fsha, sp))
            for ref_key in ("identity", "logical_id", "source_identity", "ref", "function_id"):
                ref_val = obj.get(ref_key)
                if isinstance(ref_val, str) and ref_val:
                    refs.add(ref_val)
            for k, v in obj.items():
                if k not in _IGNORED_PROVENANCE_KEYS:
                    _walk(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                _walk(item)

    _walk(record)
    spans_by_path: dict[str, list[tuple[int, int]]] = {}
    seen_paths: set[str] = set()
    file_shas: set[str] = set()
    for p, fsha, sp in raw_locs:
        if fsha:
            file_shas.add(fsha)
        if p:
            seen_paths.add(p)
            if sp is not None:
                spans_by_path.setdefault(p, []).append(sp)
    subj = record.get("subject") if isinstance(record.get("subject"), Mapping) else {}
    subj_path = _norm_context_path(subj.get("path"))
    if subj.get("kind") == "source_file" and subj_path:
        unspanned_paths = (seen_paths - set(spans_by_path)) | {subj_path}
    else:
        unspanned_paths = seen_paths - set(spans_by_path)
    return spans_by_path, unspanned_paths, file_shas, refs


def _lang_compatible(record: Mapping[str, Any], scope_langs: set[str]) -> bool:
    if not scope_langs:
        return True
    ctx = record.get("context") if isinstance(record.get("context"), Mapping) else {}
    gscope = ctx.get("scope") if isinstance(ctx.get("scope"), Mapping) else {}
    rec_lang = gscope.get("language") or ctx.get("language")
    if not isinstance(rec_lang, str) or not rec_lang.strip():
        return True
    norm = rec_lang.strip().lower()
    if norm in {"c", "cpp", "c++", "cxx", "c-cpp"}:
        norm = "c-cpp"
    return norm in scope_langs


def _priority_sort_key(idx: int, record: Mapping[str, Any]) -> tuple[int, float, int]:
    ctx = record.get("context") if isinstance(record.get("context"), Mapping) else {}
    rank = ctx.get("rank")
    score = ctx.get("score")
    rank_key = int(rank) if type(rank) is int else 10**9
    score_key = -float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else 0.0
    return (rank_key, score_key, idx)


def _graph_fallback(rows: Sequence[tuple[int, Mapping[str, Any]]], limit: int) -> list[Mapping[str, Any]]:
    """The first ``limit`` graph rows with the mix of kinds they were selected in, each kind best ranked first."""
    ranked: dict[str, Iterator[tuple[int, Mapping[str, Any]]]] = {}
    for kind in {str(record.get("kind")) for _, record in rows}:
        ranked[kind] = iter(sorted((item for item in rows if str(item[1].get("kind")) == kind),
                                   key=lambda item: _priority_sort_key(*item)))
    return [next(ranked[str(record.get("kind"))])[1] for _, record in rows[:limit]]


def scope_package_context(
    package: Mapping[str, Any],
    *,
    fallback_limit: int = FALLBACK_CONTEXT_ROWS,
) -> dict[str, Any]:
    """Scope a finding package's routing_context and graph_context to its subjects (<= fallback_limit when unmapped)."""
    if type(fallback_limit) is not int or fallback_limit < 1:
        raise ValueError("fallback_limit must be a positive integer")
    if package.get("assessment_mode", "assessment") != "assessment":
        return dict(package)
    scope = _collect_package_scope(package)
    raw_rc = list(package.get("routing_context") or ())
    raw_gc = list(package.get("graph_context") or ())

    classifying_rc: list[Any] = []
    non_classifying_rc: list[tuple[int, Mapping[str, Any]]] = []
    for idx, rec in enumerate(raw_rc):
        if not isinstance(rec, Mapping):
            continue
        subj = rec.get("subject") if isinstance(rec.get("subject"), Mapping) else {}
        if rec.get("classifies_component") or subj.get("kind") == "component":
            classifying_rc.append(rec)
        else:
            non_classifying_rc.append((idx, rec))

    if not scope["has_subjects"]:
        scoped_rc = (
            classifying_rc
            if classifying_rc
            else [
                rec
                for _, rec in sorted(non_classifying_rc, key=lambda p: _priority_sort_key(p[0], p[1]))[:fallback_limit]
            ]
        )
        scoped_gc: list[Any] = []
    else:
        matched_rc: list[tuple[int, int, Mapping[str, Any]]] = []
        same_file_rc: list[tuple[int, Mapping[str, Any]]] = []
        unmapped_rc: list[tuple[int, Mapping[str, Any]]] = []
        for idx, rec in non_classifying_rc:
            spans_by_p, unspanned_p, fshas, refs = _record_locations(rec)
            has_any_loc = bool(spans_by_p or unspanned_p or fshas)
            if not has_any_loc and _lang_compatible(rec, scope["languages"]):
                unmapped_rc.append((idx, rec))
            tier: int | None = None
            if refs & scope["identities"]:
                tier = 0
            for p, rec_spans in spans_by_p.items():
                if p in scope["primary_spans"] and any(
                    _spans_overlap(scope["primary_spans"][p], s0, s1) for s0, s1 in rec_spans
                ):
                    tier = 0
                    break
            tag_name = str(rec.get("tag") or rec.get("name") or "")
            if tier is None and tag_name.startswith(_PREREQ_ROUTE_PREFIXES):
                for p, rec_spans in spans_by_p.items():
                    if p in scope["prereq_spans"] and any(
                        _spans_overlap(scope["prereq_spans"][p], s0, s1) for s0, s1 in rec_spans
                    ):
                        tier = 1
                        break
            for p in unspanned_p:
                if p in scope["primary_paths"]:
                    tier = min(tier, 1) if tier is not None else 1
            if tier is None and not spans_by_p and not unspanned_p and (fshas & scope["file_shas"]):
                tier = 1
            if tier is not None:
                matched_rc.append((tier, idx, rec))
            elif (set(spans_by_p) | unspanned_p) & scope["primary_paths"]:
                same_file_rc.append((idx, rec))

        if matched_rc:
            matched_rc.sort(key=lambda item: (item[0], item[1]))
            kept_non_cls = [rec for _, _, rec in matched_rc]
        elif same_file_rc:
            kept_non_cls = [
                rec for _, rec in sorted(same_file_rc, key=lambda p: _priority_sort_key(p[0], p[1]))[:fallback_limit]
            ]
        elif unmapped_rc:
            kept_non_cls = [
                rec for _, rec in sorted(unmapped_rc, key=lambda p: _priority_sort_key(p[0], p[1]))[:fallback_limit]
            ]
        else:
            kept_non_cls = []
        scoped_rc = [*classifying_rc, *kept_non_cls]

        matched_sink_ids: set[str] = set()
        matched_symbol_ids: set[str] = set(scope["identities"])
        gc_tiers: dict[int, int] = {}
        same_file_gc: list[tuple[int, Mapping[str, Any]]] = []
        unmapped_gc: list[tuple[int, Mapping[str, Any]]] = []

        for idx, rec in enumerate(raw_gc):
            if not isinstance(rec, Mapping):
                continue
            rec_id = rec.get("identity") if isinstance(rec.get("identity"), str) else None
            ctx = rec.get("context") if isinstance(rec.get("context"), Mapping) else {}
            res = ctx.get("result") if isinstance(ctx.get("result"), Mapping) else {}
            spans_by_p, unspanned_p, fshas, refs = _record_locations(rec)
            lang_ok = _lang_compatible(rec, scope["languages"])
            if lang_ok:
                unmapped_gc.append((idx, rec))
            tier: int | None = None
            if refs & scope["identities"]:
                tier = 0
            for p, rec_spans in spans_by_p.items():
                if p in scope["primary_spans"] and any(
                    _spans_overlap(scope["primary_spans"][p], s0, s1) for s0, s1 in rec_spans
                ):
                    tier = 0
                    break
            for p in unspanned_p:
                if p in scope["primary_paths"]:
                    tier = min(tier, 1) if tier is not None else 1
            if tier is None and not spans_by_p and not unspanned_p and (fshas & scope["file_shas"]):
                tier = 1
            if lang_ok:
                for role_key in ("enclosing_function", "function", "caller", "callee", "entry_point"):
                    fn_obj = res.get(role_key) or ctx.get(role_key)
                    if isinstance(fn_obj, Mapping):
                        disp = fn_obj.get("display") or fn_obj.get("name")
                        sym = fn_obj.get("symbol")
                        if disp and (_symbol_variants(disp) & scope["symbols"]):
                            tier = min(tier, 1) if tier is not None else 1
                        if isinstance(sym, str) and sym in matched_symbol_ids:
                            tier = min(tier, 1) if tier is not None else 1
                    elif isinstance(fn_obj, str) and (_symbol_variants(fn_obj) & scope["symbols"]):
                        tier = min(tier, 1) if tier is not None else 1
                if isinstance(rec.get("name"), str) and (_symbol_variants(rec["name"]) & scope["symbols"]):
                    tier = min(tier, 1) if tier is not None else 1
            if tier is not None:
                gc_tiers[idx] = tier
                if rec.get("kind") == "sink_site" and rec_id:
                    matched_sink_ids.add(rec_id)
                for role_key in ("enclosing_function", "function", "caller", "callee"):
                    fn_obj = res.get(role_key)
                    if isinstance(fn_obj, Mapping) and isinstance(fn_obj.get("symbol"), str):
                        matched_symbol_ids.add(fn_obj["symbol"])
            elif (set(spans_by_p) | unspanned_p) & scope["primary_paths"]:
                same_file_gc.append((idx, rec))

        for idx, rec in enumerate(raw_gc):
            if idx in gc_tiers or not isinstance(rec, Mapping):
                continue
            rec_id = rec.get("identity") if isinstance(rec.get("identity"), str) else None
            ctx = rec.get("context") if isinstance(rec.get("context"), Mapping) else {}
            res = ctx.get("result") if isinstance(ctx.get("result"), Mapping) else {}
            sink_obj = res.get("sink")
            if isinstance(sink_obj, Mapping) and sink_obj.get("sink_site") in matched_sink_ids:
                gc_tiers[idx] = 2
                continue
            if rec_id and rec_id in matched_symbol_ids:
                gc_tiers[idx] = 2
                continue
            for role_key in ("enclosing_function", "function", "caller", "callee"):
                fn_obj = res.get(role_key)
                if isinstance(fn_obj, Mapping) and fn_obj.get("symbol") in matched_symbol_ids:
                    gc_tiers[idx] = 2
                    break

        if gc_tiers:
            ordered_gc = sorted(gc_tiers.items(), key=lambda kv: (kv[1], kv[0]))
            scoped_gc = [raw_gc[idx] for idx, _ in ordered_gc]
        elif same_file_gc:
            scoped_gc = _graph_fallback(same_file_gc, fallback_limit)
        elif unmapped_gc:
            scoped_gc = _graph_fallback(unmapped_gc, fallback_limit)
        else:
            scoped_gc = []

    if scoped_rc == raw_rc and scoped_gc == raw_gc:
        return dict(package)
    updated = {**package, "routing_context": scoped_rc, "graph_context": scoped_gc}
    if "package_id" in updated:
        updated["package_id"] = package_identity(updated)
    return updated


def build_job(*, fail_cell: str | None = None, infer: Infer | None = None,
              max_workers: int | None = None) -> Job:
    if max_workers is not None and (
        isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1
    ):
        raise ValueError("max_workers must be a positive integer")
    cell_max_workers = DEFAULT_DYNAMIC_POOL_WORKERS if max_workers is None else max_workers
    # None: calls in flight follow the shared model-call capacity.
    call_limit = None if max_workers is None else min(DEFAULT_DYNAMIC_POOL_WORKERS, max_workers)
    validation_state_lock = threading.Lock()
    validation_states: dict[str, _ValidationCoordState] = {}
    def transport():
        from appsec_review.inference import infer as default_infer
        return infer or default_infer

    def ingest(unit: UnitContext) -> Mapping[str, Any]:
        manifest = standards_manifest(_catalogs(unit))
        return {"manifest": manifest, "artifact": _artifact(unit, "standards-manifest.json", manifest),
                "gaps": _component_gaps(unit, manifest["gaps"], ()),
                "terminal_status": _status(bool(manifest["gaps"]))}

    def select(unit: UnitContext) -> Mapping[str, Any]:
        settings = unit.job.config.settings
        selection = select_profiles(_catalogs(unit), asvs_level=int(settings["asvs_level"]),
                                    masvs_profile=str(settings["masvs_profile"]))
        return {"selection": selection, "artifact": _artifact(unit, "selection.json", selection)}

    def load_inputs(unit: UnitContext) -> Mapping[str, Any]:
        value = _fixture_or_accepted_inputs(unit)
        gaps = list(value.get("gaps", ()))
        return {**value, "component_count": len(value["components"]),
                "evidence_count": len(value["evidence"]),
                "gaps": _component_gaps(unit, gaps, (item["component_id"] for item in value["components"])),
                "terminal_status": _status(bool(gaps))}

    def classify(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("characterization.load_inputs")
        # T-5008: classes and roles come from the accepted collation tags; the workbench has no classifier.
        values = classify_components(loaded["components"],
            max_components=int(unit.job.config.settings["max_components"]),
            assessment_mode=loaded["assessment_mode"])
        artifact = _artifact(unit, "component-classifications.json", {
            "schema": "appsec-review/component-classification-set/2", "components": values})
        return {"classifications": values, "artifact": artifact,
                "target_classes": {value["component_id"]: value["target_classes"] for value in values},
                "gaps": _component_gaps(unit, classification_gaps(values), (item["component_id"] for item in values)),
                "gap_count": sum(len(value["gaps"]) for value in values)}

    def applicability(unit: UnitContext) -> Mapping[str, Any]:
        rows = build_applicability(_catalogs(unit),
            unit.output("characterization.classify_components")["classifications"],
            unit.output("standards_selection.select_profiles")["selection"],
            dynamic_authorized=bool(unit.job.config.settings["dynamic_authorized"]),
            assessment_mode=parse_settings(unit.job.config.settings).mode.value,
            set_evidence=[item for item in unit.output("characterization.load_inputs")["evidence"]
                          if item.get("question_set")])
        artifact = _artifact(unit, "applicability.json", {
            "schema": "appsec-review/control-applicability-set/1", "rows": rows})
        counts = {outcome: sum(row["outcome"] == outcome for row in rows)
                  for outcome in sorted({row["outcome"] for row in rows})}
        ledger = target_class_ledger(unit.output("characterization.classify_components")["classifications"], rows)
        return {"rows": rows, "artifact": artifact, "outcome_counts": counts,
                "ledger": ledger, "ledger_artifact": _artifact(unit, "target-class-ledger.json", ledger),
                "dispatchable_rows": sum(row["outcome"] in {"applicable", "conditional"} for row in rows)}

    def partition(unit: UnitContext) -> Mapping[str, Any]:
        settings = unit.job.config.settings
        work = partition_work(unit.output("applicability.build_matrix")["rows"],
            unit.job.repository_root, max_batch_size=_effective_max_batch_size(settings),
            max_components=int(settings["max_components_per_batch"]))
        # Written before the check, so that a refused list still leaves the ids to choose from.
        artifact = _artifact(unit, "validation-work.json", work)
        _refuse_batches(set(parse_settings(settings).only_batches) - {batch["batch_id"] for batch in work["batches"]},
                        "this run has no such batch")
        return {"work": work, "artifact": artifact, "batch_count": len(work["batches"])}

    def packages(unit: UnitContext) -> Mapping[str, Any]:
        catalogs = _catalogs(unit)
        selection = unit.output("standards_selection.select_profiles")["selection"]
        controls = control_records(catalogs, asvs_level=int(selection["policy"]["asvs_level"]),
                                   masvs_profile=str(selection["policy"]["masvs_profile"]))
        loaded = unit.output("characterization.load_inputs")
        classifications = unit.output("characterization.classify_components")["classifications"]
        rows = unit.output("applicability.build_matrix")["rows"]
        output = {}
        nondispatch = []
        settings = parse_settings(unit.job.config.settings)
        refuse_unknown_controls(settings, {str(control["id"]) for control in controls})
        # T-5013: half the tighter of worker/reviewer input budgets (4 bytes per token) is shared by the batch's
        # packages' evidence. It bounds linked callers and callees only: a question's own cited source is always
        # kept, and requests are split per question to fit. The rest stays reachable through expansion.
        input_bytes = min(
            int(unit.job.config.settings["model"]["max_input_tokens"]),
            int(unit.job.config.settings["models"][settings.reviewer_profile]["max_input_tokens"]),
        ) * 4
        # Callers from the code graph have a bound of their own, per question.
        callers = (CallContext(lambda: _resolver(unit), loaded["evidence"],
                               not_in_builds=loaded.get("not_in_builds", ()), macros=loaded.get("macros"),
                               left_out=loaded.get("left_out_lines"), stores=_program_callers(unit, loaded["evidence"]))
                   if loaded["assessment_mode"] == "assessment" else None)
        built, reach = {}, {}
        declared = loaded.get("handlers", ())
        try:
            for batch in unit.output("batching.partition_work")["work"]["batches"]:
                built[batch["batch_id"]] = [
                    scope_package_context(pkg)
                    for pkg in build_finding_packages(
                        batch, rows, controls, classifications,
                        loaded["evidence"], retrieval_manifest=loaded["retrieval_manifest"],
                        assessment_mode=loaded["assessment_mode"],
                        max_subjects=settings.max_subjects_per_control,
                        max_evidence=settings.max_evidence_per_component,
                        max_evidence_bytes=max(1, input_bytes // 2 // max(1, len(batch["row_ids"]))),
                        call_context=callers,
                    )
                ]
            if settings.network_first and callers is not None:
                reach = places_by_reach([package for values in built.values() for package in values], callers.stores,
                                        {(item["path"], *item["lines"]) for item in declared})
        finally:
            if callers is not None:
                callers.close()
        assessing = loaded["assessment_mode"] == "assessment"
        every = [package for values in built.values() for package in values]
        total = _questions(every)
        # Before the sample and the search for repeats, so that neither counts a question that nobody is asked.
        set_aside_questions = set_aside(every, loaded.get("library_files", {}), loaded.get("not_compiled")) if assessing else {}
        not_chosen = leave_out_controls(every, settings) if assessing else {}
        if assessing and settings.only_controls and not _questions(every):
            raise ValueError(f"only_controls: nothing to ask about {', '.join(settings.only_controls)}")
        left_out = leave_out(every, settings.control_groups) if assessing else {}
        # Before the repeats are taken out: the share is drawn from every question, asked or shared.
        beyond_sample = asked_beyond_sample(every, settings.control_groups) if assessing else []
        repeated = ask_once(built, wider=settings.wider_repeats) if assessing else 0
        beyond_limit = keep_first([package for batch_id, values in built.items() for package in values
                                   if not settings.only_batches or batch_id in settings.only_batches],
                                  reach, settings.max_questions) if assessing else {}
        near = batches_by_reach(built, reach) if reach else None
        for batch in unit.output("batching.partition_work")["work"]["batches"]:
            values = built[batch["batch_id"]]
            guidance = prepare_guidance(unit.job.repository_root, unit.job.run_root, batch, settings.review_flow)
            for value in values:
                value["guidance"] = guidance["control_assessor"]
                value["guidance_by_role"] = guidance
                if loaded["assessment_mode"] == "assessment" and not any(
                        obligation.get("supported") or is_repeat(obligation)
                        for obligation in value["proof_obligations"]):
                    nondispatch.append({"row_id": value["row_id"], "batch_id": batch["batch_id"],
                        "reason": "; ".join(sorted({obligation.get("reason", "no supported subject")
                            for obligation in value["proof_obligations"]})) or "no supported subject"})
            output[batch["batch_id"]] = values
        earlier, unread = read_earlier(Path(unit.job.attempt_root).parent, unit.job.attempt_id)
        with_findings((package for values in output.values() for package in values), rows, earlier)
        value = {"schema": "appsec-review/finding-package-set/1", "batches": output}
        batches = unit.output("batching.partition_work")["work"]["batches"]
        ready = {batch["batch_id"] for batch in batches if _is_ready(batch, output, settings)}
        not_run = _batches_not_run(batches, output, settings, near)
        unasked = uncovered_handlers(declared, (package for batch_id, values in output.items()
                                                if batch_id not in not_run for package in values))
        waiting = sum(_questions(output[batch_id]) for batch_id in not_run)
        artifact = _artifact(unit, "finding-packages.json", value)
        _refuse_batches(set(settings.only_batches) - ready, "nothing to ask in")
        return {"packages": output, "artifact": artifact,
                "limited_run": _limited_run(ready, not_run, settings),
                "earlier_failures": {"found": [asdict(item) for item in earlier], "unread": unread},
                "non_dispatch_dispositions": sorted(nondispatch, key=lambda item: item["row_id"]),
                **({"definitions": loaded["macros"]} if loaded.get("macros") else {}),
                "gaps": _gap_records(unit, {
                    **(callers.gaps() if callers is not None else {}),
                    **{handler_gap(item): set() for item in unasked},
                    **({f"not checked: max_questions = {settings.max_questions} left out {sum(beyond_limit.values())} "
                        f"questions of {', '.join(beyond_limit)}; the result of each control names their places": set()}
                       if beyond_limit else {})}),
                **({"reach_by_batch": near, "questions_by_reach": count_by_reach(every, reach)} if near else {}),
                **({"questions_beyond_limit": beyond_limit} if beyond_limit else {}),
                **({"handlers_not_checked": unasked} if unasked else {}),
                "question_count": total, "questions_not_run": waiting,
                "questions_asked": sum(map(_questions, output.values())) - waiting,
                "repeated_question_count": repeated,
                "questions_of_controls_not_chosen": not_chosen,
                "questions_left_out_by_control": left_out,
                "questions_asked_beyond_sample": beyond_sample,
                "questions_not_asked_by_reason": set_aside_questions,
                "package_count": sum(len(items) for items in output.values())}

    def make_cell(cell_id: str):
        def cell(unit: UnitContext) -> Mapping[str, Any]:
            _share_heaps()
            share_answers_with(ANSWER_UNITS)
            settings = unit.job.config.settings
            typed = parse_settings(settings)
            work = unit.output("batching.partition_work")["work"]
            packages_by_batch = unit.output("batching.build_packages")["packages"]
            batches = list(work["batches"])
            index = CELLS.index(cell_id)
            assigned_positions = [pos for pos in range(len(batches)) if pos % len(CELLS) == index]
            assigned = [batches[pos] for pos in assigned_positions]
            if not batches:
                return {"cell": cell_id, "batch_results": [], "assigned_batch_count": 0,
                        "gaps": [], "failed_batch_count": 0, "terminal_status": _status(False)}
            ready_positions = {pos for pos, batch in enumerate(batches) if _is_ready(batch, packages_by_batch, typed)}
            reach = unit.output("batching.build_packages").get("reach_by_batch")
            not_run = _batches_not_run(batches, packages_by_batch, typed, reach)
            kept_back = "not in only_batches" if typed.only_batches else "max_batches cap"

            def _is_launched(pos: int) -> bool:
                return (pos in ready_positions and batches[pos]["batch_id"] not in not_run
                        and fail_cell != CELLS[pos % len(CELLS)])

            def _evaluate_position(
                pos: int,
                base_resolver: Any,
                *,
                key_sha: str = "",
                part_pool: CapacityExecutor | None = None,
                outage_gate: OutageGate | None = None,
            ) -> dict[str, Any]:
                batch = batches[pos]
                canonical_cell = CELLS[pos % len(CELLS)]
                ready = pos in ready_positions
                is_admitted = batch["batch_id"] not in not_run
                cell_failed = fail_cell == canonical_cell
                launched = ready and is_admitted and not cell_failed
                batch_resolver = (_clone_resolver(base_resolver)
                                  if (launched and typed.mode is AssessmentMode.ASSESSMENT) else None)
                try:
                    result = assess_batch(
                        batch, packages_by_batch[batch["batch_id"]],
                        fail=cell_failed or (ready and not is_admitted),
                        assessment_mode=typed.mode.value,
                        worker=(lambda request, _res=batch_resolver, _uid=f"validation.{canonical_cell}": run_batch(
                            repository_root=unit.job.repository_root, run_root=unit.job.run_root,
                            batch=request["batch"], packages=request["packages"], settings=typed,
                            worker_profile=settings["model"],
                            reviewer_profile=settings["models"][typed.reviewer_profile],
                            fallback_profile=settings["models"][typed.reviewer_profile],
                            first_pass_profile=settings["models"].get(typed.first_pass_profile),
                            group_profile=settings["models"].get(typed.control_groups.model_profile),
                            resolver=_res, infer=transport(), independent=False,
                            part_pool=part_pool, outage_gate=outage_gate,
                            attempt_id=unit.job.attempt_id, unit_id=_uid))
                        if typed.mode is AssessmentMode.ASSESSMENT else None)
                except Exception as error:
                    if typed.mode is not AssessmentMode.ASSESSMENT or not containable_failure(error):
                        raise
                    _log_contained(unit, step_id="validation", batch_id=batch["batch_id"], error=error)
                    result = failed_batch(assess_batch(
                        batch, packages_by_batch[batch["batch_id"]], fail=True,
                        assessment_mode=typed.mode.value), error)
                finally:
                    _close_resolver_thread_pool(batch_resolver)
                if ready and not is_admitted:
                    result["terminal_state"] = "not_dispatched"
                    for row in result["results"]:
                        row["gaps"] = [f"batch not launched: {kept_back}; row remains accounted and unresolved"]
                        row["execution_completion"] = "not_dispatched"
                return {"schema": _VALIDATION_BATCH_SPOOL_SCHEMA, "key_sha256": key_sha,
                        "position": pos, "batch_id": batch["batch_id"], "launched": launched, "result": result}

            def _execute_work_stealing(
                positions: Sequence[int], *, batches_dir: Path | None = None,
                claims_dir: Path | None = None, key_sha: str = "", multiprocess: bool = False,
                reviews: "_EarlyReviews | None" = None, team: Team | None = None,
            ) -> dict[int, dict[str, Any]]:
                limit = _retry_limit(call_limit)
                tally = FailureTally()
                wanted = set(positions if team is None else assigned_positions)
                outcomes: dict[int, dict[str, Any]] = {}
                remaining_positions: list[int] = []
                for pos in positions:
                    if batches_dir is not None:
                        cached_doc = _read_spool_record(
                            batches_dir / f"batch_{pos:06d}.json", key_sha=key_sha,
                            pos=pos, batch_id=batches[pos]["batch_id"])
                        if cached_doc is not None:
                            if pos in wanted:
                                outcomes[pos] = cached_doc
                            continue
                    remaining_positions.append(pos)
                if not remaining_positions:
                    return outcomes
                remaining_launched = sum(1 for pos in remaining_positions if _is_launched(pos))
                base_resolver = None
                shared_part_pool: CapacityExecutor | None = None
                gate: OutageGate | None = None
                failed = threading.Event()
                if remaining_launched > 0 and typed.mode is AssessmentMode.ASSESSMENT:
                    gate = _outage_gate(unit, failed, infer)
                    base_resolver = _resolver(unit)
                    _warm_resolver(base_resolver)
                    shared_part_pool = _part_pool(limit, "owasp-val-part")
                try:
                    worker_count = min(len(remaining_positions), MAX_OPEN_BATCHES if limit is None else limit)
                    use_pool = (typed.mode is AssessmentMode.ASSESSMENT
                                and remaining_launched > 1
                                and worker_count > 1)
                    if reviews is not None and use_pool:
                        reviews.open(base_resolver, shared_part_pool, limit=limit, gate=gate)

                    def _finished(pos: int) -> dict[str, Any] | None:
                        return None if batches_dir is None else _read_spool_record(
                            batches_dir / f"batch_{pos:06d}.json", key_sha=key_sha,
                            pos=pos, batch_id=batches[pos]["batch_id"])

                    def _process_one(pos: int) -> dict[str, Any] | None:
                        if reviews is not None:
                            reviews.check()
                        if team is not None:
                            team.check()
                        if (existing := _finished(pos)) is not None:
                            return existing
                        claim_path = (claims_dir / f"batch_{pos:06d}.claim"
                                      if (multiprocess and claims_dir is not None) else None)
                        if claim_path is not None and not claim_batch(claim_path):
                            return None
                        try:
                            # Another cell may have finished it just before the claim.
                            if claim_path is not None and (existing := _finished(pos)) is not None:
                                return existing
                            record = _evaluate_position(
                                pos, base_resolver, key_sha=key_sha, part_pool=shared_part_pool, outage_gate=gate,
                            )
                            # Claimed before the first pass is visible, so that no verification cell
                            # starts the same review.
                            review = reviews is not None and reviews.claim(pos, record)
                            if batches_dir is not None:
                                atomic_spool_json(batches_dir / f"batch_{pos:06d}.json", record)
                            if review:
                                reviews.start(pos, record)
                            if team is not None:
                                team.add(record["result"])
                                team.check()
                            else:
                                tally.add(record["result"])
                                tally.check(minimum=EARLY_STOP_MINIMUM)
                            return record
                        finally:
                            if claim_path is not None:
                                claim_path.unlink(missing_ok=True)

                    def _run(todo: Sequence[int]) -> None:
                        if not use_pool or len(todo) == 1:
                            for pos in todo:
                                rec = _process_one(pos)
                                if rec is not None and pos in wanted:
                                    outcomes[pos] = rec
                            return
                        queue = OpenWork(todo, {
                            pos: _questions(packages_by_batch[batches[pos]["batch_id"]]) if _is_launched(pos) else 0
                            for pos in todo}, team)
                        threads = min(worker_count, len(todo))

                        def _worker_loop() -> dict[int, dict[str, Any]]:
                            local: dict[int, dict[str, Any]] = {}
                            while queue:
                                if (pos := queue.take()) is None:
                                    time.sleep(0.2)  # The other cells keep batches open too.
                                    continue
                                try:
                                    rec = _process_one(pos)
                                finally:
                                    queue.done(pos)
                                if rec is not None and pos in wanted:
                                    local[pos] = rec
                            return local

                        with SteadyThreadPoolExecutor(
                            max_workers=threads, thread_name_prefix="owasp-validation"
                        ) as pool:
                            futures = [_submit_without_worker_scope(pool, _worker_loop)
                                       for _ in range(threads)]
                            pending = set(futures)
                            first_exc: BaseException | None = None
                            while pending:
                                done, pending = wait(pending, return_when=FIRST_EXCEPTION)
                                for fut in done:
                                    exc = fut.exception()
                                    if exc is not None and first_exc is None:
                                        first_exc = exc
                                if first_exc is not None:
                                    failed.set()
                                    queue.clear()
                                    for fut in pending:
                                        fut.cancel()
                                    break
                            if first_exc is not None:
                                raise first_exc
                            for fut in futures:
                                outcomes.update(fut.result())

                    _run(remaining_positions)
                    if team is not None and batches_dir is not None and claims_dir is not None:
                        # What another cell had claimed is finished by now, still running, or left by a cell that
                        # is gone; the last kind is done here, whichever cell it belongs to.
                        unfinished = [pos for pos in remaining_positions if pos not in outcomes]
                        while unfinished:
                            team.check()
                            if reviews is not None:
                                reviews.check()
                            waiting, left = [], []
                            for pos in unfinished:
                                claimed = batch_claimed(claims_dir / f"batch_{pos:06d}.claim")
                                if (batches_dir / f"batch_{pos:06d}.json").is_file():
                                    if pos not in wanted:
                                        continue
                                    if (record := _finished(pos)) is not None:
                                        outcomes[pos] = record
                                        continue
                                waiting.append(pos)
                                if not claimed:
                                    left.append(pos)
                            if left:
                                _run(left)
                                unfinished = [pos for pos in waiting if pos not in outcomes]
                                continue
                            unfinished = waiting
                            if not any(pos in wanted for pos in unfinished):
                                break
                            time.sleep(0.05)
                        if reviews is not None:
                            reviews.finish()
                    return outcomes
                except BaseException:
                    failed.set()
                    raise
                finally:
                    try:
                        if reviews is not None:
                            reviews.close()
                    finally:
                        try:
                            if shared_part_pool is not None:
                                shared_part_pool.shutdown(wait=True)
                        finally:
                            if base_resolver is not None:
                                _close_resolver_core(base_resolver)

            attempt_root = getattr(unit.job, "attempt_root", None)
            if attempt_root is None:
                lpt_assigned = lpt_sort_positions(assigned_positions, batches, packages_by_batch, reach)
                local_outcomes = _execute_work_stealing(lpt_assigned)
                cell_records = [local_outcomes[pos] for pos in assigned_positions]
            else:
                orchestration = getattr(unit.job, "orchestration", None) or {}
                is_multiprocess = orchestration.get("system") == "dagster"
                key_sha = hashlib.sha256(canonical_json({
                    "attempt_root": str(Path(attempt_root).resolve()), "fail_cell": fail_cell,
                    "settings": dict(settings),
                    "batches": [{"batch_id": item.get("batch_id"), "fingerprint": item.get("fingerprint")}
                                for item in batches],
                })).hexdigest()
                spool_dir = Path(attempt_root) / "metadata" / "validation-spool" / key_sha[:24]
                batches_dir = spool_dir / "batches"
                claims_dir = spool_dir / "claims"
                stamp_path = spool_dir / "stamp.json"
                ordered_positions = lpt_sort_positions(
                    range(len(batches)), batches, packages_by_batch, reach
                )
                if is_multiprocess:
                    reviews = None if is_memory_retry() or typed.mode is not AssessmentMode.ASSESSMENT else (
                        _EarlyReviews(
                            unit, settings=settings, typed=typed, infer=transport(), batches=batches,
                            packages_by_batch=packages_by_batch, key_sha=key_sha,
                            spool_dir=Path(attempt_root) / "metadata" / "verification-spool" / key_sha[:24]))
                    share_calls(Path(attempt_root) / "metadata" / MODEL_CALLS_FOLDER)
                    team = Team(spool_dir, len(CELLS))
                    # A fixed number of parts at one time holds for all cells together, so only one works then.
                    alone = _retry_limit(call_limit) is not None or typed.mode is not AssessmentMode.ASSESSMENT
                    spool_key = str(spool_dir.resolve())
                    assigned_outcomes: dict[int, dict[str, Any]] = {}

                    def _read_assigned() -> bool:
                        for pos in assigned_positions:
                            if pos not in assigned_outcomes and (record := _read_spool_record(
                                    batches_dir / f"batch_{pos:06d}.json", key_sha=key_sha, pos=pos,
                                    batch_id=batches[pos]["batch_id"])) is not None:
                                assigned_outcomes[pos] = record
                        return len(assigned_outcomes) == len(assigned_positions)

                    while not _read_assigned():
                        with ACTIVE_LEADERS_LOCK:
                            prior_err = _SPOOL_LEADER_ERRORS.get(spool_key)
                        if prior_err is not None:
                            raise prior_err
                        team.check()
                        with team.seat(alone=alone) as seated:
                            if seated:
                                try:
                                    assigned_outcomes.update(_execute_work_stealing(
                                        ordered_positions,
                                        batches_dir=batches_dir,
                                        claims_dir=claims_dir,
                                        key_sha=key_sha,
                                        multiprocess=True,
                                        reviews=reviews,
                                        team=team,
                                    ))
                                except BaseException as exc:
                                    team.stop(exc)
                                    with ACTIVE_LEADERS_LOCK:
                                        _SPOOL_LEADER_ERRORS[spool_key] = exc
                                    raise
                                break
                        time.sleep(0.05)
                    cell_records = [assigned_outcomes[pos] for pos in assigned_positions]
                else:
                    with validation_state_lock:
                        state = validation_states.get(key_sha)
                        if state is None:
                            state = _ValidationCoordState()
                            validation_states[key_sha] = state
                    with state.lock:
                        if state.results is not None:
                            all_records, leader = state.results, False
                        elif state.started:
                            all_records, leader = None, False
                        else:
                            state.started = True
                            all_records, leader = None, True
                    if all_records is None and not leader:
                        state.done.wait()
                        with state.lock:
                            if state.error is not None:
                                raise state.error
                            assert state.results is not None
                            all_records = state.results
                    elif leader:
                        try:
                            reused_records: list[dict[str, Any]] | None = None
                            if stamp_path.is_file():
                                try:
                                    stamp = json.loads(stamp_path.read_text(encoding="utf-8"))
                                except (OSError, ValueError):
                                    stamp = {}
                                raw_records = stamp.get("records") if isinstance(stamp, Mapping) else None
                                if (isinstance(stamp, Mapping)
                                        and stamp.get("schema") == _VALIDATION_STAMP_SCHEMA
                                        and stamp.get("key_sha256") == key_sha
                                        and stamp.get("batch_count") == len(batches)
                                        and isinstance(raw_records, list)
                                        and len(raw_records) == len(batches)):
                                    reused_records = [dict(item) for item in raw_records]
                            if reused_records is not None:
                                all_records = tuple(reused_records)
                            else:
                                sp_outcomes = _execute_work_stealing(
                                    ordered_positions, batches_dir=None, key_sha=key_sha, multiprocess=False)
                                all_records = tuple(sp_outcomes[pos] for pos in range(len(batches)))
                                atomic_spool_json(stamp_path, {
                                    "schema": _VALIDATION_STAMP_SCHEMA, "key_sha256": key_sha,
                                    "batch_count": len(batches), "records": list(all_records)})
                            with state.lock:
                                state.results = all_records
                            with validation_state_lock:
                                if len(validation_states) > 8:
                                    for old_key in list(validation_states):
                                        if old_key != key_sha and validation_states[old_key].done.is_set():
                                            validation_states.pop(old_key, None)
                                            break
                            state.done.set()
                        except BaseException as exc:
                            with state.lock:
                                state.error = exc
                            with validation_state_lock:
                                validation_states.pop(key_sha, None)
                            state.done.set()
                            raise
                    assert all_records is not None
                    cell_records = [all_records[pos] for pos in assigned_positions]

            results = []
            log = PipelineLog(unit.job.run_root)
            for batch, record in zip(assigned, cell_records, strict=True):
                launched = bool(record["launched"])
                result = copy.deepcopy(record["result"])
                log.write("OWASP_WORKER_STARTED" if launched else "OWASP_WORKER_NOT_DISPATCHED", run_id=unit.job.run_id,
                    job_id="job_owasp_control_assessment", attempt_id=unit.job.attempt_id,
                    step_id="validation", task_id=cell_id, details={"batch_id": batch["batch_id"],
                    "model": dict(unit.job.config.settings["model"]), "cell": cell_id})
                results.append(result)
                log.write(
                    "OWASP_WORKER_COMPLETED",
                    run_id=unit.job.run_id,
                    job_id="job_owasp_control_assessment",
                    attempt_id=unit.job.attempt_id,
                    step_id="validation",
                    task_id=cell_id,
                    details=_worker_completed_details(batch["batch_id"], result),
                )
            _require_answers(unit, results, "worker")
            failed = sum(result["terminal_state"] == "failed" for result in results)
            # The review runs next; what it will answer is not a gap yet.
            rows = [{**row, "gaps": gaps_before_review(row)} for result in results for row in result["results"]]
            gapped = failed or any(row["gaps"] for row in rows)
            return {"cell": cell_id, "batch_results": results, "assigned_batch_count": len(assigned),
                    "gaps": _row_gaps(unit, rows, _package_places(
                        unit.output("batching.build_packages")["packages"])),
                    "failed_batch_count": failed, "terminal_status":
                    _status(bool(gapped))}
        return cell

    def _verify_batch_slice(
        unit: UnitContext,
        batches_to_review: Sequence[Mapping[str, Any]],
        *,
        worker_cap: int | None,
    ) -> tuple[list[dict[str, Any]], tuple[dict[str, Any], ...]]:
        settings = unit.job.config.settings
        typed = parse_settings(settings)
        items = list(batches_to_review)
        if not items:
            return [], ()
        if typed.mode is AssessmentMode.ASSESSMENT:
            all_work_batches = unit.output("batching.partition_work")["work"]["batches"]
            batches_by_id = {
                item["batch_id"]: item
                for item in all_work_batches
            }
            batch_index_by_id = {
                item["batch_id"]: idx
                for idx, item in enumerate(all_work_batches)
            }
            packages_by_batch = unit.output("batching.build_packages")["packages"]
            verify_workers = _tightest(worker_cap, max_workers)
            needs_review = any(batch_requires_independent_review(batch) for batch in items)
            base_resolver = _resolver(unit) if needs_review else None
            review_part_pool: CapacityExecutor | None = None
            gate: OutageGate | None = None
            failed = threading.Event()
            if base_resolver is not None:
                gate = _outage_gate(unit, failed, infer)
                _warm_resolver(base_resolver)
                review_part_pool = _part_pool(verify_workers, "owasp-rev-part")
            try:
                def review(batch: Mapping[str, Any]) -> Mapping[str, Any]:
                    if not batch_requires_independent_review(batch):
                        return dict(batch)
                    bid = batch["batch_id"]
                    batch_resolver = _clone_resolver(base_resolver)
                    try:
                        return _contained_review(
                            unit, batch=batches_by_id[bid], packages=packages_by_batch[bid], validated=batch,
                            settings=settings, typed=typed, resolver=batch_resolver, infer=transport(),
                            part_pool=review_part_pool, unit_id=unit.unit_id, outage_gate=gate)
                    except BaseException:
                        failed.set()
                        raise
                    finally:
                        _close_resolver_thread_pool(batch_resolver)

                lpt_indices = sorted(
                    range(len(items)),
                    key=lambda idx: _lpt_ascending_key(
                        batches_by_id.get(items[idx]["batch_id"], items[idx]),
                        packages_by_batch.get(items[idx]["batch_id"]),
                        batch_index=batch_index_by_id.get(items[idx]["batch_id"], idx),
                    ),
                )
                lpt_reviewed = review_batches(
                    [items[idx] for idx in lpt_indices],
                    reviewer=review,
                    max_workers=MAX_OPEN_BATCHES if verify_workers is None else verify_workers,
                    use_worker_scope=False,
                )
                reviewed_by_idx = dict(zip(lpt_indices, lpt_reviewed, strict=True))
                reviewed_batches = [reviewed_by_idx[idx] for idx in range(len(items))]
                verified = tuple(
                    sorted(
                        (dict(result) for batch in reviewed_batches for result in batch["results"]),
                        key=lambda item: item["row_id"],
                    )
                )
                return reviewed_batches, verified
            finally:
                try:
                    if review_part_pool is not None:
                        review_part_pool.shutdown(wait=True)
                finally:
                    if base_resolver is not None:
                        _close_resolver_core(base_resolver)
        return [], verify_results(items, assessment_mode=typed.mode.value, max_workers=cell_max_workers)

    def _verify_cell_multiprocess(
        unit: UnitContext,
        *,
        cell_id: str,
        all_work_batches: Sequence[Mapping[str, Any]],
        assigned_positions: Sequence[int],
        own_val_batches: Sequence[Mapping[str, Any]],
        worker_cap: int | None,
    ) -> list[dict[str, Any]]:
        settings = unit.job.config.settings
        typed = parse_settings(settings)
        attempt_root = Path(unit.job.attempt_root)
        batches_by_id = {item["batch_id"]: item for item in all_work_batches}
        packages_by_batch = unit.output("batching.build_packages")["packages"]
        index = CELLS.index(cell_id)
        own_by_pos = dict(zip(assigned_positions, own_val_batches, strict=True))
        key_sha = hashlib.sha256(canonical_json({
            "attempt_root": str(attempt_root.resolve()),
            "fail_cell": fail_cell,
            "settings": dict(settings),
            "batches": [
                {"batch_id": item.get("batch_id"), "fingerprint": item.get("fingerprint")}
                for item in all_work_batches
            ],
        })).hexdigest()
        val_spool_dir = attempt_root / "metadata" / "validation-spool" / key_sha[:24]
        val_batches_dir = val_spool_dir / "batches"
        share_calls(attempt_root / "metadata" / MODEL_CALLS_FOLDER)
        ver_spool_dir = attempt_root / "metadata" / "verification-spool" / key_sha[:24]
        ver_batches_dir = ver_spool_dir / "batches"
        ver_claims_dir = ver_spool_dir / "claims"
        ver_leader_lock = ver_spool_dir / "leader.lock"
        ver_spool_key = str(ver_spool_dir.resolve())
        verify_workers = _tightest(worker_cap, max_workers)
        ordered_positions = lpt_sort_positions(
            range(len(all_work_batches)), all_work_batches, packages_by_batch,
            unit.output("batching.build_packages").get("reach_by_batch"),
        )

        def _load_val_batch(pos: int) -> Mapping[str, Any] | None:
            if pos in own_by_pos:
                return own_by_pos[pos]
            doc = _read_spool_record(
                val_batches_dir / f"batch_{pos:06d}.json",
                key_sha=key_sha,
                pos=pos,
                batch_id=all_work_batches[pos]["batch_id"],
                schema=_VALIDATION_BATCH_SPOOL_SCHEMA,
            )
            return doc["result"] if doc is not None else None

        def _validated(pos: int) -> bool:
            return pos in own_by_pos or (val_batches_dir / f"batch_{pos:06d}.json").is_file()

        def _read_review(pos: int, val_b: Mapping[str, Any]) -> dict[str, Any] | None:
            return _reviewed_result(_read_spool_record(
                ver_batches_dir / f"batch_{pos:06d}.json", key_sha=key_sha, pos=pos,
                batch_id=all_work_batches[pos]["batch_id"], schema=_VERIFICATION_BATCH_SPOOL_SCHEMA), val_b)

        def _review_in_progress(pos: int) -> bool:
            return batch_claimed(ver_claims_dir / f"batch_{pos:06d}.claim")

        def _read_ready_assigned(target_outcomes: dict[int, dict[str, Any]]) -> None:
            for pos in assigned_positions:
                if pos in target_outcomes:
                    continue
                val_b = own_by_pos[pos]
                cached = _read_review(pos, val_b)
                if cached is not None:
                    target_outcomes[pos] = cached
                    continue
                if not batch_requires_independent_review(val_b):
                    target_outcomes[pos] = dict(val_b)

        assigned_outcomes: dict[int, dict[str, Any]] = {}
        _read_ready_assigned(assigned_outcomes)
        if len(assigned_outcomes) == len(assigned_positions):
            return [assigned_outcomes[pos] for pos in assigned_positions]

        def _run_as_verification_leader() -> dict[int, dict[str, Any]]:
            res_lock = threading.Lock()
            base_resolver_box: list[Any] = []
            part_pool_box: list[CapacityExecutor] = []
            failed = threading.Event()
            gate = _outage_gate(unit, failed, infer)

            def _ensure_resources() -> tuple[Any, CapacityExecutor]:
                with res_lock:
                    if not base_resolver_box:
                        res = _resolver(unit)
                        _warm_resolver(res)
                        base_resolver_box.append(res)
                        part_pool_box.append(_part_pool(verify_workers, "owasp-rev-part"))
                    return base_resolver_box[0], part_pool_box[0]

            def _process_one(pos: int) -> dict[str, Any] | None:
                bid = all_work_batches[pos]["batch_id"]
                val_b = _load_val_batch(pos)
                if val_b is None:
                    return None
                existing = _read_review(pos, val_b)
                if existing is not None:
                    return existing
                if not batch_requires_independent_review(val_b):
                    passthrough = dict(val_b)
                    atomic_spool_json(
                        ver_batches_dir / f"batch_{pos:06d}.json",
                        {
                            "schema": _VERIFICATION_BATCH_SPOOL_SCHEMA,
                            "key_sha256": key_sha,
                            "position": pos,
                            "batch_id": bid,
                            "launched": False,
                            "result": passthrough,
                        },
                    )
                    return passthrough
                claim_path = ver_claims_dir / f"batch_{pos:06d}.claim"
                if not claim_batch(claim_path):
                    return None
                try:
                    recheck = _read_review(pos, val_b)
                    if recheck is not None:
                        return recheck
                    base_res, part_pool = _ensure_resources()
                    batch_res = _clone_resolver(base_res)
                    canonical_cell = CELLS[pos % len(CELLS)]
                    try:
                        reviewed = _contained_review(
                            unit, batch=batches_by_id[bid], packages=packages_by_batch[bid], validated=val_b,
                            settings=settings, typed=typed, resolver=batch_res, infer=transport(),
                            part_pool=part_pool, unit_id=f"verification.{canonical_cell}", outage_gate=gate)
                    finally:
                        _close_resolver_thread_pool(batch_res)
                    atomic_spool_json(
                        ver_batches_dir / f"batch_{pos:06d}.json",
                        {
                            "schema": _VERIFICATION_BATCH_SPOOL_SCHEMA,
                            "key_sha256": key_sha,
                            "position": pos,
                            "batch_id": bid,
                            "launched": True,
                            "result": reviewed,
                        },
                    )
                    return dict(reviewed)
                finally:
                    claim_path.unlink(missing_ok=True)

            try:
                outcomes: dict[int, dict[str, Any]] = {}
                queued_or_done: set[int] = set()
                if len(queued_or_done) < len(all_work_batches):
                    if verify_workers == 1:
                        while True:
                            val_alive = cells_working(val_spool_dir, len(CELLS)) > 0
                            progressed = False
                            for pos in ordered_positions:
                                if pos in outcomes:
                                    continue
                                if _review_in_progress(pos):
                                    continue
                                rec = _process_one(pos)
                                if rec is not None:
                                    outcomes[pos] = rec
                                    queued_or_done.add(pos)
                                    progressed = True
                            if len(queued_or_done) == len(all_work_batches):
                                break
                            if not val_alive and not progressed and all(pos in outcomes for pos in assigned_positions):
                                break
                            time.sleep(0.02)
                    else:
                        queue_lock = threading.Lock()
                        cond = threading.Condition(queue_lock)
                        ready_queue: deque[int] = deque()
                        feeder_done = False
                        worker_exc: list[BaseException] = []

                        def _enqueue_ready_locked() -> int:
                            added = 0
                            for pos in ordered_positions:
                                if pos in queued_or_done:
                                    continue
                                if not _review_in_progress(pos) and _validated(pos):
                                    queued_or_done.add(pos)
                                    ready_queue.append(pos)
                                    added += 1
                            return added

                        with cond:
                            _enqueue_ready_locked()

                        def _worker_loop() -> None:
                            while True:
                                with cond:
                                    while not ready_queue and not feeder_done and not worker_exc:
                                        cond.wait(timeout=0.05)
                                    if worker_exc or (not ready_queue and feeder_done):
                                        return
                                    pos = ready_queue.popleft()
                                try:
                                    rec = _process_one(pos)
                                    if rec is not None:
                                        with cond:
                                            outcomes[pos] = rec
                                    else:
                                        with cond:
                                            queued_or_done.discard(pos)
                                except BaseException as exc:
                                    failed.set()
                                    with cond:
                                        if not worker_exc:
                                            worker_exc.append(exc)
                                        ready_queue.clear()
                                        cond.notify_all()
                                    raise

                        pool_size = min(max(1, len(all_work_batches) - len(outcomes)),
                                        MAX_OPEN_BATCHES if verify_workers is None else verify_workers)
                        with SteadyThreadPoolExecutor(
                            max_workers=pool_size, thread_name_prefix="owasp-verify"
                        ) as pool:
                            futures = [
                                _submit_without_worker_scope(pool, _worker_loop)
                                for _ in range(pool_size)
                            ]
                            try:
                                while True:
                                    val_alive = cells_working(val_spool_dir, len(CELLS)) > 0
                                    with cond:
                                        if worker_exc:
                                            break
                                        added = _enqueue_ready_locked()
                                        if added:
                                            cond.notify_all()
                                        done_feeding = (
                                            len(queued_or_done) == len(all_work_batches)
                                            or (
                                                not val_alive
                                                and added == 0
                                                and all(pos in queued_or_done for pos in assigned_positions)
                                            )
                                        )
                                        if done_feeding:
                                            feeder_done = True
                                            cond.notify_all()
                                            break
                                    time.sleep(0.02)
                            finally:
                                with cond:
                                    feeder_done = True
                                    cond.notify_all()
                            pending = set(futures)
                            first_exc: BaseException | None = None
                            while pending:
                                done, pending = wait(pending, return_when=FIRST_EXCEPTION)
                                for fut in done:
                                    exc = fut.exception()
                                    if exc is not None and first_exc is None:
                                        first_exc = exc
                                if first_exc is not None:
                                    with cond:
                                        ready_queue.clear()
                                        cond.notify_all()
                                    for fut in pending:
                                        fut.cancel()
                                    break
                            if first_exc is not None:
                                raise first_exc
                return outcomes
            finally:
                try:
                    if part_pool_box:
                        part_pool_box[0].shutdown(wait=True)
                finally:
                    if base_resolver_box:
                        _close_resolver_core(base_resolver_box[0])

        while len(assigned_outcomes) < len(assigned_positions):
            with ACTIVE_LEADERS_LOCK:
                prior_err = _SPOOL_LEADER_ERRORS.get(ver_spool_key)
            if prior_err is not None:
                raise prior_err
            leader_token = try_acquire_leader(ver_leader_lock)
            if leader_token is not None:
                try:
                    leader_outcomes = _run_as_verification_leader()
                    for pos in assigned_positions:
                        if pos in leader_outcomes:
                            assigned_outcomes[pos] = leader_outcomes[pos]
                except BaseException as exc:
                    with ACTIVE_LEADERS_LOCK:
                        _SPOOL_LEADER_ERRORS[ver_spool_key] = exc
                    raise
                finally:
                    release_leader(ver_leader_lock, leader_token)
                _read_ready_assigned(assigned_outcomes)
                if len(assigned_outcomes) == len(assigned_positions):
                    break
            _read_ready_assigned(assigned_outcomes)
            if len(assigned_outcomes) == len(assigned_positions):
                break
            if not leader_alive(ver_leader_lock):
                continue
            time.sleep(0.02)

        return [assigned_outcomes[pos] for pos in assigned_positions]

    def make_verify_cell(cell_id: str):
        def verify_cell(unit: UnitContext) -> Mapping[str, Any]:
            _share_heaps()
            share_answers_with(ANSWER_UNITS)
            settings = unit.job.config.settings
            typed = parse_settings(settings)
            own_val_batches = list(unit.output(f"validation.{cell_id}")["batch_results"])
            orchestration = getattr(unit.job, "orchestration", None) or {}
            is_multiprocess = orchestration.get("system") == "dagster"
            if is_memory_retry():
                cell_verify_cap = REDUCED_VERIFY_CELL_MAX_WORKERS if is_multiprocess else 1
            else:
                cell_verify_cap = None
            attempt_root = getattr(unit.job, "attempt_root", None)
            all_work_batches = list(unit.output("batching.partition_work")["work"]["batches"])
            index = CELLS.index(cell_id)
            assigned_positions = [pos for pos in range(len(all_work_batches)) if pos % len(CELLS) == index]

            if (
                is_multiprocess
                and attempt_root is not None
                and typed.mode is AssessmentMode.ASSESSMENT
                and all_work_batches
                and len(own_val_batches) == len(assigned_positions)
            ):
                reviewed_batches = _verify_cell_multiprocess(
                    unit,
                    cell_id=cell_id,
                    all_work_batches=all_work_batches,
                    assigned_positions=assigned_positions,
                    own_val_batches=own_val_batches,
                    worker_cap=cell_verify_cap,
                )
                cell_verified = tuple(
                    sorted(
                        (dict(result) for batch in reviewed_batches for result in batch["results"]),
                        key=lambda item: item["row_id"],
                    )
                )
            elif not own_val_batches:
                return {
                    "cell": cell_id,
                    "verified_results": (),
                    "batch_results": [],
                    "assigned_batch_count": 0,
                    "gaps": [],
                    "terminal_status": _status(False),
                }
            else:
                reviewed_batches, cell_verified = _verify_batch_slice(
                    unit,
                    own_val_batches,
                    worker_cap=cell_verify_cap,
                )
            _require_answers(unit, reviewed_batches, "independent_review", "failure_check")
            cell_gaps = _row_gaps(
                unit, cell_verified, _package_places(unit.output("batching.build_packages")["packages"]),
                [([{**row, "gaps": gaps_before_review(row)} for batch in own_val_batches for row in batch["results"]],
                  unit.output(f"validation.{cell_id}").get("gaps", ()))])
            return {
                "cell": cell_id,
                "verified_results": cell_verified,
                "batch_results": reviewed_batches,
                "assigned_batch_count": len(own_val_batches),
                "gaps": cell_gaps,
                "terminal_status": _status(bool(cell_gaps)),
            }
        return verify_cell

    def verify(unit: UnitContext) -> Mapping[str, Any]:
        cell_outputs: list[Mapping[str, Any]] = []
        for cell in CELLS:
            try:
                cell_outputs.append(unit.output(f"verification.{cell}"))
            except KeyError:
                cell_outputs = []
                break
        if cell_outputs:
            reviewed_batches = sorted(
                (batch for cell_out in cell_outputs for batch in cell_out.get("batch_results", ())),
                key=lambda item: str(item.get("batch_id") or ""),
            )
            verified = tuple(
                sorted(
                    (
                        dict(result)
                        for cell_out in cell_outputs
                        for result in cell_out.get("verified_results", ())
                    ),
                    key=lambda item: item["row_id"],
                )
            )
            gaps = _row_gaps(unit, verified, {}, [
                (cell_out.get("verified_results", ()), cell_out.get("gaps", ())) for cell_out in cell_outputs])
        else:
            batches = [batch for cell in CELLS for batch in unit.output(f"validation.{cell}")["batch_results"]]
            verify_cap = REDUCED_VERIFY_MAX_WORKERS if is_memory_retry() else None
            reviewed_batches, verified = _verify_batch_slice(
                unit,
                batches,
                worker_cap=verify_cap,
            )
            reviewed_batches = sorted(
                reviewed_batches,
                key=lambda item: str(item.get("batch_id") or ""),
            )
            gaps = _row_gaps(unit, verified, _package_places(
                unit.output("batching.build_packages").get("packages", {})))
        # An outage may have left so few open questions in each cell that none of them stopped.
        _require_answers(unit, reviewed_batches, "worker")
        _require_answers(unit, reviewed_batches, "independent_review", "failure_check")
        row_gap_reasons = [gap for result in verified for gap in result.get("gaps", ())]
        gap_count = len(row_gap_reasons) + len({gap["reason"] for gap in gaps} - set(row_gap_reasons))
        states = [observation.get("state") for value in verified
                  for observation in value.get("observations", ())]
        PipelineLog(unit.job.run_root).write("OWASP_VERIFICATION_COMPLETED",
            run_id=unit.job.run_id, job_id="job_owasp_control_assessment",
            attempt_id=unit.job.attempt_id, step_id="verification",
            task_id="independent_review", details={"result_count": len(verified),
            "confirmed_observation_count": states.count("confirmed"),
            "refuted_observation_count": states.count("refuted"),
            "pending_independent_verification_count": states.count("awaiting_independent_verification"),
            "disputed_observation_count": states.count(DISPUTED),
            "reviewer_only_observation_count": states.count(REVIEWER_ONLY),
            "assessor_only_observation_count": states.count(ASSESSOR_ONLY),
            "besides_the_question_observation_count": states.count(BESIDES),
            "unreviewed_cannot_verify_count": _unreviewed_cannot_verify(reviewed_batches),
            "gap_count": gap_count})
        value = {"schema": "appsec-review/verified-control-results/1", "results": verified}
        typed = parse_settings(unit.job.config.settings)
        cards = (_ask_check_cards(unit, transport(), max_workers, reviewed_batches, verified)
                 if typed.check_cards.enabled and typed.mode is AssessmentMode.ASSESSMENT else None)
        if cards:
            gap_count += len(cards["gaps"])
        return {**({"check_cards": cards} if cards else {}), "verified_results": verified, "artifact": _artifact(unit, "verified-results.json", value),
                "batch_results": reviewed_batches,
                "gaps": gaps,
                "gap_count": gap_count, "terminal_status": _status(bool(gap_count))}

    def join(unit: UnitContext) -> Mapping[str, Any]:
        review = unit.output("verification.independent_review")
        results = review["verified_results"]
        if unit.output("batching.build_packages").get("repeated_question_count"):
            settings = unit.job.config.settings
            typed = parse_settings(settings)
            resolver = _resolver(unit)
            try:
                results = record_repeats(
                    unit.output("batching.build_packages")["packages"], review["batch_results"], results,
                    resolver=resolver, repository_root=unit.job.repository_root, run_root=unit.job.run_root,
                    settings=typed, worker_profile=settings["model"],
                    reviewer_profile=settings["models"][typed.reviewer_profile],
                    failure_profile=settings["models"].get(typed.failure_verifier_profile))
            finally:
                _close_resolver_core(resolver)
        rows = unit.output("applicability.build_matrix")["rows"]
        cards, by_cards = review.get("check_cards") or {"rows": (), "gaps": ()}, []
        if cards["rows"]:
            results = card_claims.merge_rows(results, cards["rows"])
            by_cards = card_claims.rows_of_unasked(rows, cards["rows"])
            results = [*results, *by_cards]
        results = name_uncompiled_citations(results,
                                            unit.output("characterization.load_inputs").get("evidence", ()))
        found = unit.output("batching.build_packages")["earlier_failures"]
        earlier, unread = [Earlier(**item) for item in found["found"]], found["unread"]
        notes, without_row = note_earlier(rows, results, earlier)
        joined = deterministic_join(rows, results, notes, {row["row_id"] for row in by_cards})
        earlier_gaps = _gap_records(unit, {reason: set() for reason in (*unread, *without_row)})
        caller_gaps = unit.output("batching.build_packages").get("gaps", ())
        gapped = bool(_characterization_gaps(unit)) or bool(caller_gaps) or bool(earlier_gaps) or bool(
            cards["gaps"]) or any(item["gaps"] for item in joined["results"])
        disposition = coverage_disposition(joined["results"], gaps=gapped)
        return {"joined": joined, "artifact": _artifact(unit, "control-results.json", joined),
                "result_count": len(joined["results"]),
                "earlier_failures": {
                    "without_agreed_answer_now": len({text for note in notes.values() for text in note["gaps"]})
                    + len(without_row),
                    "decided_otherwise": len({text for note in notes.values() for text in note["limitations"]})},
                "earlier_failure_gaps": [item["reason"] for item in earlier_gaps],
                "gaps": _distinct_gaps([
                    *earlier_gaps,
                    *unit.output("characterization.load_inputs").get("gaps", ()),
                    *unit.output("characterization.classify_components").get("gaps", ()),
                    *caller_gaps,
                    *cards["gaps"],
                    *_row_gaps(unit, joined["results"], _row_places(joined["results"]), [
                        (review["verified_results"], review.get("gaps", ()))])]),
                "coverage_disposition": disposition,
                "terminal_status": _status(disposition == "partial")}

    def publish_indexes(unit: UnitContext) -> Mapping[str, Any]:
        standards = unit.output("standards_selection.ingest_catalogs")["manifest"]
        selection = unit.output("standards_selection.select_profiles")["selection"]
        classifications = unit.output("characterization.classify_components")["classifications"]
        rows = unit.output("applicability.build_matrix")["rows"]
        work = unit.output("batching.partition_work")["work"]
        packages_by_batch = unit.output("batching.build_packages")["packages"]
        joined = unit.output("join.deterministic_join")["joined"]
        invocation_guidance = {}
        for batch in unit.output("verification.independent_review")["batch_results"]:
            roles = {}
            for key, role in (("worker", "control_assessor"), ("independent_review", "independent_reviewer"),
                              ("failure_check", "failure_verifier")):
                result = batch.get(key, {})
                if result.get("status") == "reused" or any(
                        part["status"] == "reused" for part in result.get("parts", ())) or any(
                        attempt.get("dispatched") for attempt in result.get("attempts", ())):
                    roles[role] = result["guidance"]
            if roles:
                invocation_guidance[batch["batch_id"]] = roles
        guidance_ids = sorted({pin["bundle_sha256"]
            for roles in invocation_guidance.values() for pin in roles.values()})
        guidance_hash = hashlib.sha256("\n".join(guidance_ids).encode()).hexdigest()
        fingerprints = fingerprint_inputs(standards=standards, selection=selection,
            classifications=classifications, rows=rows, batches=work["batches"],
            retrieval_manifest=unit.output("characterization.load_inputs")["retrieval_manifest"],
            configuration_sha256=resolved_configuration_identity(unit.job.run_root),
            guidance_bundle_sha256=guidance_hash, model_identity=unit.job.config.settings["model"],
            parser_versions=unit.job.config.settings["parser_versions"])
        attempt_id = getattr(unit.job, "attempt_id", None)
        shards = [publish_shard(unit.job.run_root, family="standards", shard_id="selected",
            records=standards["sources"], fingerprint_inputs=fingerprints["global_inputs"], gaps=standards["gaps"],
            attempt_id=attempt_id)]
        rows_by_component: dict[str, list[Mapping[str, Any]]] = {}
        results_by_component: dict[str, list[Mapping[str, Any]]] = {}
        if classifications:
            for row in rows:
                rows_by_component.setdefault(row["component_id"], []).append(row)
            for result in joined["results"]:
                results_by_component.setdefault(result["component_id"], []).append(result)
        for component in classifications:
            cid = component["component_id"]
            fp = fingerprints["components"][cid]
            shards.append(publish_shard(unit.job.run_root, family="component-classification", shard_id=cid,
                records=[component], fingerprint_inputs={"component": fp["classification"]}, gaps=component["gaps"],
                attempt_id=attempt_id))
            component_rows = list(rows_by_component.get(cid, ()))
            shards.append(publish_shard(unit.job.run_root, family="applicability", shard_id=cid,
                records=component_rows, fingerprint_inputs={"applicability": fp["applicability"]},
                gaps=list(dict.fromkeys(gap for row in component_rows for gap in row["gaps"])),
                attempt_id=attempt_id))
            component_results = list(results_by_component.get(cid, ()))
            shards.append(publish_shard(unit.job.run_root, family="control-result", shard_id=cid,
                records=component_results, fingerprint_inputs={"join": fp["validation_work"],
                "global": fingerprints["global"]},
                gaps=list(dict.fromkeys(gap for result in component_results for gap in result["gaps"])),
                attempt_id=attempt_id))
        for batch in work["batches"]:
            bid = batch["batch_id"]
            shards.append(publish_shard(unit.job.run_root, family="validation-work", shard_id=bid,
                records=[batch], fingerprint_inputs={"batch": batch["fingerprint"]}, attempt_id=attempt_id))
            shards.append(publish_shard(unit.job.run_root, family="finding-package", shard_id=bid,
                records=packages_by_batch[bid], fingerprint_inputs={"batch": batch["fingerprint"],
                "guidance": invocation_guidance.get(bid, {})}, attempt_id=attempt_id))
        accepted = unit.output("characterization.load_inputs")["retrieval_manifest"]
        manifest = publish_manifest(unit.job.run_root, run_id=unit.job.run_id, shards=shards,
            accepted_upstream_manifest=accepted,
            configuration_sha256=resolved_configuration_identity(unit.job.run_root),
            assessment_bounds={"max_source_lines": parse_settings(unit.job.config.settings).max_source_lines},
            assessment_mode=parse_settings(unit.job.config.settings).mode.value, attempt_id=attempt_id)
        _mirror_owasp_outputs(unit, shards, manifest)
        return {"manifest": manifest, "fingerprints": fingerprints, "shard_count": len(shards),
                "invocation_guidance": invocation_guidance}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        require_mostly_assessed(unit.output("verification.independent_review").get("batch_results", []))
        joined = unit.output("join.deterministic_join")["joined"]
        validation = {cell: unit.output(f"validation.{cell}")["failed_batch_count"] for cell in CELLS}
        value = {"schema": SCHEMA, "selection": unit.output("standards_selection.select_profiles")["selection"],
                 "assessment_mode": parse_settings(unit.job.config.settings).mode.value,
                 "control_results": unit.output("join.deterministic_join")["artifact"],
                 "index_manifest": unit.output("publication.publish_indexes")["manifest"],
                 "accounting": joined["accounting"], "failed_batches_by_cell": validation,
                 "gaps": sorted({gap for result in joined["results"] for gap in result["gaps"]})}
        results = joined["results"]
        left_out = unit.output("batching.build_packages").get("questions_left_out_by_control", {})
        set_aside_questions = unit.output("batching.build_packages").get("questions_not_asked_by_reason", {})
        not_chosen = unit.output("batching.build_packages").get("questions_of_controls_not_chosen", {})
        assessed_batches = unit.output("verification.independent_review").get("batch_results", [])
        limited_run = unit.output("batching.build_packages").get("limited_run")
        beyond_limit = unit.output("batching.build_packages").get("questions_beyond_limit", {})
        loaded = unit.output("characterization.load_inputs")
        unread, handlers = loaded.get("unread_blocks", ()), loaded.get("handlers", ())
        not_checked = unit.output("batching.build_packages").get("handlers_not_checked", ())
        value["coverage"] = {
            "limited_run": limited_run,
            # total = asked + the questions of batches that were kept back + repeated + left out + not asked + beyond the limit.
            "questions": unit.output("batching.build_packages").get("question_count", 0),
            "questions_asked": unit.output("batching.build_packages").get("questions_asked", 0),
            "questions_in_batches_not_run": unit.output("batching.build_packages").get("questions_not_run", 0),
            **{name: _batch_metric(assessed_batches, name)
               for name in ("refused_questions", "rows_with_refused_questions", "refused_reviews")},
            "catalog_controls": sum(len(catalog.records) for family, catalog in _catalogs(unit).items()
                                    if family in {"ASVS", "MASVS"}),
            "selected_controls": value["selection"]["control_count"], "selected_rows": len(results),
            "applicable_rows": sum(row["applicability"] in {"applicable", "conditional"} for row in results),
            "dispatched_rows": sum(row["worker_attempt_count"] > 0 for row in results),
            "reused_rows": sum(row["execution_completion"] == "reused" for row in results),
            "assessed_rows": sum(row["assessment_mode"] == "assessment" and row["control_status"] in {
                "satisfied", "not_satisfied"} for row in results),
            "not_applicable_rows": sum(row["control_status"] == NOT_APPLICABLE for row in results),
            "questions_that_do_not_apply": sum(
                item.get("final_outcome") == NOT_APPLICABLE for row in results for item in row.get("obligations", ())),
            "questions_without_a_failure_found": sum(
                item.get("final_outcome") == NO_FAILURE_FOUND for row in results for item in row.get("obligations", ())),
            "questions_that_depend_on_a_switch": sum(
                item.get("final_outcome") == DEPENDS_ON_SWITCH for row in results for item in row.get("obligations", ())),
            "failures_claimed_by_one_model": sum(
                (dispute_of(item) or {}).get("reason") == ASSESSOR_ONLY
                for row in results for item in row.get("obligations", ())),
            "earlier_failures": unit.output("join.deterministic_join").get("earlier_failures", {}),
            "independent_review_attempted_rows": sum(row["reviewer_attempt_count"] > 0 for row in results),
            "independently_reviewed_rows": sum(row["verification_status"] in {
                "independently_assessed", "dissent"} for row in results),
            "unresolved_rows": sum(row["coverage_completeness"] in {"unresolved", "partial"}
                                    or row["applicability"] in UNRESOLVED_OUTCOMES
                                    or row["control_status"] == "cannot_verify" for row in results),
            "lead_producing_rows": sum(row["lead_eligible"] for row in results),
            "repeated_questions": unit.output("batching.build_packages").get("repeated_question_count", 0),
            "repeated_questions_without_an_answer": sum(
                is_repeat(item.get("obligation") or {}) for row in results for item in row.get("obligations", ())),
            "questions_set_aside_by_first_pass": sum(
                (item.get("obligation") or {}).get("not_asked", {}).get("why") == "first_pass"
                for row in results for item in row.get("obligations", ())),
            "questions_left_out_by_control_choice": sum(not_chosen.values()),
            "questions_of_controls_not_chosen": not_chosen,
            "questions_left_out_by_control_group": sum(left_out.values()),
            "questions_left_out_by_control": left_out,
            "questions_asked_beyond_sample": unit.output("batching.build_packages").get(
                "questions_asked_beyond_sample", []),
            "questions_not_asked_by_reason": set_aside_questions,
            "questions_beyond_limit": beyond_limit,
            "questions_by_reach": unit.output("batching.build_packages").get("questions_by_reach", {}),
            "source_not_read": {"files": len(unread), "blocks": sum(len(item["lines"]) for item in unread),
                                "lines": sum(last - first + 1 for item in unread for first, last in item["lines"])},
            "message_handlers": {"declared": len(handlers), "with_a_question": len(handlers) - len(not_checked),
                                 "not_checked": not_checked,
                                 "messages_without_a_known_handler": loaded.get("messages_not_checked", 0)},
            "unreviewed_cannot_verify_obligations": _unreviewed_cannot_verify(
                unit.output("verification.independent_review").get("batch_results", [])),
        }
        value["limitations"] = [
            *([f"Limited run: {limited_run['setting']} kept back {limited_run['batches_not_run']} batches with "
               f"{value['coverage']['questions_in_batches_not_run']} questions, which are not assessed."]
              if limited_run else []),
            *([f"Limited run: only_controls or skip_controls left out {len(not_chosen)} controls with "
               f"{sum(not_chosen.values())} questions, which are not assessed: {', '.join(not_chosen)}."]
              if not_chosen else []),
            *([f"Limited run: max_questions left out {sum(beyond_limit.values())} questions, which are not assessed."]
              if beyond_limit else []),
            *unit.output("standards_selection.ingest_catalogs")["manifest"]["gaps"],
            *unit.output("characterization.load_inputs").get("limitations", []),
            "Source procedures establish only their named subjects, not complete control or component safety.",
            "Runtime/manual evidence ingestion and live-model efficacy are separate, unpassed gates.",
        ]
        cards = unit.output("verification.independent_review").get("check_cards") or {}
        if cards:
            value["check_cards"] = {**cards["summary"], "artifact": _publish_check_coverage(unit, cards)}
        value["telemetry"] = [batch["metrics"] for batch in unit.output(
            "verification.independent_review").get("batch_results", [])]
        value["non_dispatch_dispositions"] = unit.output("batching.build_packages")["non_dispatch_dispositions"]
        value["input_retrieval"] = unit.output("characterization.load_inputs").get("retrieval_metrics", {})
        # Limitations describe the method; gaps are missing coverage. A target whose class admits no
        # family ends with a not-applicable ledger and no gap (T-5008).
        value["target_class_ledger"] = unit.output("applicability.build_matrix")["ledger"]
        value["gaps"] = sorted(set([*value["gaps"],
                                    *_characterization_gaps(unit),
                                    *unit.output("join.deterministic_join").get("earlier_failure_gaps", ()),
                                    *(gap["reason"] for gap in cards.get("gaps", ())),
                                    *(gap["reason"] for gap in
                                      unit.output("batching.build_packages").get("gaps", ())),
                                    *unit.output("standards_selection.ingest_catalogs")["manifest"]["gaps"]]))
        # D5: the typed coverage disposition is part of the recorded result and of its receipt.
        disposition = coverage_disposition(results, gaps=bool(value["gaps"]), failed=any(validation.values()))
        value["coverage_disposition"] = disposition
        from jsonschema import Draft202012Validator
        from appsec_review.application_paths import application_asset
        from appsec_review.owasp_workbench.engine import extract_verified_control_gaps, verified_control_gap_candidate
        gap_resolver = (
            _resolver(unit)
            if value["assessment_mode"] == "assessment"
            and any(verified_control_gap_candidate(row) for row in results)
            else None
        )
        try:
            gap_summary = extract_verified_control_gaps(
                unit.job.run_id,
                parse_settings(unit.job.config.settings).mode.value,
                results,
                resolver=gap_resolver,
            )
        finally:
            if gap_resolver is not None:
                _close_resolver_core(gap_resolver)
        gap_schema = json.loads(
            application_asset("docs/schemas/owasp-workbench/owasp-control-gap.schema.json").read_text(encoding="utf-8")
        )
        Draft202012Validator(gap_schema).validate(gap_summary)
        places = _row_places(results)
        unindexed: dict[str, set[tuple[str, str]]] = {}
        for gap in gap_summary["coverage_gaps"]:
            place = places[gap["row_id"]]
            unindexed.setdefault(f"{_scope_id([place])}: {gap['code']}: {gap['summary']}", set()).add(place)
        value["gaps"] = sorted({*value["gaps"], *unindexed})
        gaps = _distinct_gaps([
            *(gap for name in ("standards_selection.ingest_catalogs", "join.deterministic_join")
              for gap in unit.output(name).get("gaps", ()) if gap["reason"] in value["gaps"]),
            *_gap_records(unit, unindexed)])
        disposition = coverage_disposition(results, gaps=bool(value["gaps"]), failed=any(validation.values()))
        value["coverage_disposition"] = disposition
        gap_path = unit.job.output_file(OWASP_CONTROL_GAPS, "owasp-control-gaps.json")
        atomic_json(gap_path, gap_summary)
        gap_artifact = {
            "path": gap_path.relative_to(unit.job.run_root).as_posix(),
            "sha256": file_sha256(gap_path),
            "size_bytes": gap_path.stat().st_size,
        }
        value["control_gap_summary"] = {
            "controls_assessed": gap_summary["controls_assessed"],
            "verified_gaps_indexed": gap_summary["verified_gaps_indexed"],
            "gaps_by_verdict": gap_summary["gaps_by_verdict"],
            "artifact": gap_artifact,
        }
        artifact = _artifact(unit, "owasp-workbench-result.json", value)
        unit.job.events.write("OWASP_ASSESSMENT_RECORDED", unit_id=unit.unit_id,
                              metrics_receipt=artifact)
        unit.job.events.write(
            "OWASP_CONTROL_GAPS_INDEXED",
            unit_id=unit.unit_id,
            controls_assessed=gap_summary["controls_assessed"],
            verified_gaps_indexed=gap_summary["verified_gaps_indexed"],
            telemetry=gap_summary["telemetry"],
        )
        return {"artifact": artifact, "gap_summary_artifact": gap_artifact,
                "telemetry": gap_summary["telemetry"],
                "index_manifest": value["index_manifest"], "accounting": value["accounting"],
                "gaps": gaps, "gap_count": len(gaps), "coverage_disposition": disposition, "terminal_status":
                _status(disposition == "partial")}

    u = Unit
    units = (
        u("standards_selection.ingest_catalogs", ingest),
        u("standards_selection.select_profiles", select, ("standards_selection.ingest_catalogs",)),
        u("characterization.load_inputs", load_inputs),
        u("characterization.classify_components", classify, ("characterization.load_inputs",)),
        u("applicability.build_matrix", applicability,
          ("standards_selection.select_profiles", "characterization.classify_components")),
        u("batching.partition_work", partition, ("applicability.build_matrix",)),
        u("batching.build_packages", packages,
          ("batching.partition_work", "standards_selection.select_profiles",
           "characterization.load_inputs", "characterization.classify_components", "applicability.build_matrix")),
        *(u(f"validation.{cell}", make_cell(cell), ("batching.partition_work", "batching.build_packages"))
          for cell in CELLS),
        *(u(f"verification.{cell}", make_verify_cell(cell),
            ("batching.partition_work", "batching.build_packages", f"validation.{cell}"))
          for cell in CELLS),
        u("verification.independent_review", verify, tuple(f"verification.{cell}" for cell in CELLS)),
        u("join.deterministic_join", join,
          ("applicability.build_matrix", "verification.independent_review")),
        u("publication.publish_indexes", publish_indexes,
          ("standards_selection.ingest_catalogs", "standards_selection.select_profiles",
           "characterization.load_inputs", "characterization.classify_components",
           "applicability.build_matrix", "batching.partition_work", "batching.build_packages",
           "join.deterministic_join", "verification.independent_review")),
        u("publication.publish_handoff", publish,
          ("standards_selection.select_profiles", "standards_selection.ingest_catalogs",
           "applicability.build_matrix", "join.deterministic_join", "publication.publish_indexes",
           "batching.build_packages", "verification.independent_review",
           *tuple(f"validation.{cell}" for cell in CELLS))),
    )
    identity = None
    return Job(
        "job_owasp_control_assessment",
        "owasp_control_assessment",
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=SCHEDULE_AFTER,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.CHECKOUT,
        always_execute=False,
        propagate_handoff=True,
        input_validators=(_validate_config,),
        schema_identity=SCHEMA,
        implementation_identity=identity,
        validation_identity=identity,
        units=units,
        strict_gaps=True,
        internal_units=INTERNAL_UNITS,
        stop_on_fault=True,
    )
