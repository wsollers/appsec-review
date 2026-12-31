"""Structural metrics, boundary heuristics, and the LLM Prioritization Score.

The job consumes the accepted Tree-sitter AST shards (required) plus, when present, the accepted
source-history, evidence-collection (Semgrep), and CodeQL handoffs.  It never executes target code
and runs in-process: every input is an accepted, hash-verified artifact or target byte string.
A high score means "review first"; nothing here is a vulnerability finding.
"""

from __future__ import annotations

from appsec_review.indexing.store import gap_reason_text
from appsec_review.interchange import bounded_gap_messages

from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re
import sqlite3
from typing import Any

from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.observability.spans import operation_span
from appsec_review.runtime.resources import Reservation, ResourceAdmission
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from appsec_review.swift_policy import SWIFT_KNOWN_GAP, is_swift_language, is_swift_path
from appsec_review.jobs.component_ownership import resolve_root_ownership
from appsec_review.jobs.delivery_scope import POLICY_IDENTITY, delivery_gap, scope_fields, source_in_scope
from appsec_review.retrieval.source_resolution import read_source_bytes, source_native
from appsec_review.retrieval.source_text import utf_16_text
from appsec_review.review.dispositions import EXCLUDED_DISPOSITIONS, FIRST_PARTY, SourceDispositions

from . import scoring
from .composite import (
    COMPOSITE_SCORE_IDENTITY,
    PRIORITIZATION_SIGNALS_SCHEMA,
    SEMGREP_ENGINE_FAMILY,
    VENDOR_DIR_SEGMENTS,
    CompositePrioritizationSettings,
    _completion_status,
    apply_composite_prioritization,
    corroborating_tool_family,
    count_corroborating_tool_families,
    independent_corroborating_families,
    is_third_party_path,
    refresh_item_corroboration,
    score_normalization,
)
from .complexity import COGNITIVE_DEVIATIONS, COGNITIVE_IDENTITY, CYCLOMATIC_IDENTITY, file_summary, function_units
from .dependencies import GRAPH_IDENTITY, GraphBuilder, extract, import_modules
from .heuristics import Extractor
from .inputs import accepted_handoff, has_handoff, read_json
from .languages import (
    MAPPING_IDENTITY,
    SCORED_LANGUAGES,
    SPECS,
    UNSCORED_GRAMMARS,
    normalize_grammar,
    resolve_grammar,
)
from .rules import RULES_IDENTITY
from .semantic import codeql_paths, file_coverage, semgrep_signals
from .streaming import FilesDocumentWriter, ShardRowIndex
from .syntax import SourceFile, build_tree, code_lines
from appsec_review.jobs.artifacts import (
    ARTIFACT_SECURITY_ACCEPTANCE,
    ARTIFACT_SECURITY_OBSERVATIONS,
    ARTIFACT_SECURITY_RESULTS,
    BINARY_EVIDENCE,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    CHANGE_CONTEXT,
    CHANGE_CONTEXT_DOCUMENTS,
    CI_DOCUMENTS,
    CI_FINDINGS,
    CI_OBSERVATIONS,
    CODEQL_DATABASE,
    CODEQL_GRAPH_EXPORT,
    CODEQL_OBSERVATIONS,
    CODEQL_PLAN_AND_SUMMARY,
    CODEQL_PREDECESSOR_IMPORT,
    COMPONENTS,
    CORROBORATED_SAST_EVIDENCE,
    DECLARATION_SYMBOLS,
    DEPENDENCY_CONTEXT,
    DEPENDENCY_HANDOFF,
    GENERATED_SOURCE_BACKING,
    HISTORY_DOCUMENTS,
    HISTORY_SIGNALS,
    HISTORY_TOOL_IO,
    MODEL_PREFLIGHT,
    PRIORITIZATION_DOCUMENTS,
    PRIORITIZATION_SIGNALS,
    PRIORITY_ITEMS,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
    RAW_GIT_HISTORY,
    REVIEW_INTAKE,
    SCA_REACHABILITY,
    SOURCE_FILES,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    STATIC_TOOL_OBSERVATIONS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
    TEST_COVERAGE,
    TEST_COVERAGE_HANDOFF,
    TREE_SITTER_ACCEPTANCE,
    TREE_SITTER_AST,
    TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS,
    TREE_SITTER_TOOL_IO,
)
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.contracts import DispatchClass, TargetAccess

PRODUCES = (
    PRIORITY_ITEMS,
    PRIORITIZATION_DOCUMENTS,
    PRIORITIZATION_SIGNALS,
)
CONSUMES = (
    ARTIFACT_SECURITY_OBSERVATIONS,
    ARTIFACT_SECURITY_RESULTS,
    ARTIFACT_SECURITY_ACCEPTANCE,
    CHANGE_CONTEXT,
    CHANGE_CONTEXT_DOCUMENTS,
    CI_OBSERVATIONS,
    CI_FINDINGS,
    CI_DOCUMENTS,
    CODEQL_DATABASE,
    CODEQL_PREDECESSOR_IMPORT,
    CODEQL_GRAPH_EXPORT,
    CODEQL_OBSERVATIONS,
    CODEQL_PLAN_AND_SUMMARY,
    DEPENDENCY_CONTEXT,
    DEPENDENCY_HANDOFF,
    SCA_REACHABILITY,
    STATIC_TOOL_OBSERVATIONS,
    STATIC_TOOL_EVIDENCE,
    CORROBORATED_SAST_EVIDENCE,
    STATIC_TOOL_IO,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
    MODEL_PREFLIGHT,
    BINARY_EVIDENCE,
    REVIEW_INTAKE,
    HISTORY_SIGNALS,
    HISTORY_DOCUMENTS,
    RAW_GIT_HISTORY,
    HISTORY_TOOL_IO,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    TEST_COVERAGE,
    TEST_COVERAGE_HANDOFF,
    TREE_SITTER_AST,
    TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS,
    TREE_SITTER_ACCEPTANCE,
    GENERATED_SOURCE_BACKING,
    TREE_SITTER_TOOL_IO,
)
SCHEDULE_AFTER = ("job_codeql_analysis",)


SCHEMA = "appsec-review/review-prioritization/1"
JOB_ID = "job_review_prioritization"
SHARD_ID = "review-prioritization"
TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "load": ("accepted_inputs",),
    "extract": ("syntax_metrics", "dependency_graph", "semantic_evidence"),
    "prioritize": ("score",),
    "publish": ("index_priority", "publish_handoff"),
}
INT_SETTINGS = {
    "max_files": (1, 1_000_000), "max_file_bytes": (1, 64 * 1024 * 1024), "max_functions": (1, 5_000_000),
    "max_signals_per_file": (1, 100_000), "max_import_records": (1, 5_000_000), "max_semantic_paths": (0, 1_000_000),
    "max_flow_steps_per_path": (2, 10_000),
    "custom_parsing_min_operations": (1, 100_000), "state_mutation_min_operations": (1, 100_000),
    "scored_threshold": (1, 10_000),
}
INDEX_SETTINGS = {"file_top_fraction": float, "file_top_count": int, "function_top_fraction": float,
                  "function_top_count": int, "max_indexed_items": int, "max_evidence_links_per_item": int,
                  "max_graph_neighbors": int}
# Admission ledger reservation for the in-process syntax_metrics step: (minimum, maximum) per key.
RESERVATION_SETTINGS = {"cpu": (1, 256), "memory_mb": (1, 1024 * 1024), "io_slots": (0, 256),
                        "admission_timeout_seconds": (1, 7 * 24 * 3600)}
# Catalog language -> grammar for languages this batch scores (case-insensitive via languages.SCORED_LANGUAGES).
CATEGORY_ORDER = ("privilege_shift", "semantic_path", "sink", "ingress", "sensitive_wrapper", "state_mutation",
                  "custom_parsing", "parser", "middleware", "validator", "suppression", "public_api")
SKIPPED = {"SKIPPED_NA", "SKIPPED_POLICY"}


def _spans_overlap_or_bucket(
    start_a: int, end_a: int, start_b: int, end_b: int, *, bucket_lines: int = 5
) -> bool:
    lo_a, hi_a = min(start_a, end_a), max(start_a, end_a)
    lo_b, hi_b = min(start_b, end_b), max(start_b, end_b)
    if lo_a <= hi_b and lo_b <= hi_a:
        return True
    return abs(lo_a - lo_b) <= bucket_lines or abs(hi_a - hi_b) <= bucket_lines


def normalize_corroborated_sast_cluster(
    cluster: Mapping[str, Any],
    *,
    extra_tools: Iterable[str] = (),
) -> dict[str, Any]:
    """Normalize a SAST corroboration cluster to count independent engine families while preserving raw tools."""
    raw_scanners = sorted(
        {
            cleaned
            for scanner in (
                *(cluster.get("corroborating_scanners") or ()),
                *(tok for tok in (cluster.get("corroborating_tools") or ())
                  if str(tok or "").strip() and str(tok).strip() != SEMGREP_ENGINE_FAMILY),
                *extra_tools,
            )
            if (cleaned := str(scanner or "").strip()) and cleaned != SEMGREP_ENGINE_FAMILY
        }
    )
    family_inputs = (
        raw_scanners
        if raw_scanners
        else [*(cluster.get("corroborating_tools") or ()), *(cluster.get("corroborating_tool_families") or ())]
    )
    families = independent_corroborating_families(family_inputs)
    normalized = dict(cluster)
    normalized["corroborating_scanners"] = raw_scanners
    normalized["corroborating_tools"] = list(families)
    normalized["corroborating_tool_families"] = list(families)
    normalized["raw_corroboration_count"] = len(raw_scanners)
    normalized["corroboration_count"] = len(families)
    normalized["corroborating_family_count"] = len(families)
    normalized["corroborating_tool_count"] = len(families)
    normalized["multi_tool_corroborated"] = len(families) >= 2
    return normalized


def corroborate_sast_loci(
    observations: Iterable[Mapping[str, Any]],
    *,
    bucket_lines: int = 5,
) -> list[dict[str, Any]]:
    """Group raw SAST observations by locus while preserving all raw observations and normalizing tool families."""
    groups: list[dict[str, Any]] = []
    for obs in observations:
        if not isinstance(obs, Mapping):
            continue
        loc = obs.get("location") if isinstance(obs.get("location"), Mapping) else obs
        raw_path = str(loc.get("path") or obs.get("path") or "").strip().replace("\\", "/").lstrip("/")
        if not raw_path:
            continue
        s_line = int(loc.get("start_line") or loc.get("line") or 1)
        e_line = max(s_line, int(loc.get("end_line") or s_line))
        tool = str(
            obs.get("tool")
            or obs.get("tool_id")
            or obs.get("scanner")
            or obs.get("producer")
            or ""
        ).strip()
        cwe = str(obs.get("cwe_family") or obs.get("cwe") or "").strip()
        matched = None
        for candidate in groups:
            if candidate["path"] != raw_path:
                continue
            if cwe and candidate["cwe_family"] and cwe != candidate["cwe_family"]:
                continue
            if _spans_overlap_or_bucket(
                candidate["start_line"], candidate["end_line"], s_line, e_line, bucket_lines=bucket_lines
            ):
                matched = candidate
                break
        if matched is None:
            matched = {
                "path": raw_path,
                "start_line": s_line,
                "end_line": e_line,
                "cwe_family": cwe or None,
                "raw_tools": [],
                "observations": [],
            }
            groups.append(matched)
        else:
            matched["start_line"] = min(matched["start_line"], s_line)
            matched["end_line"] = max(matched["end_line"], e_line)
            if not matched["cwe_family"] and cwe:
                matched["cwe_family"] = cwe
        if tool:
            matched["raw_tools"].append(tool)
        matched["observations"].append(dict(obs))

    results: list[dict[str, Any]] = []
    for grp in groups:
        raw_scanners = sorted(set(grp["raw_tools"]))
        families = independent_corroborating_families(raw_scanners)
        results.append({
            "path": grp["path"],
            "start_line": grp["start_line"],
            "end_line": grp["end_line"],
            "cwe_family": grp["cwe_family"],
            "corroborating_scanners": raw_scanners,
            "corroborating_tools": list(families),
            "corroborating_tool_families": list(families),
            "raw_corroboration_count": len(raw_scanners),
            "corroboration_count": len(families),
            "corroborating_family_count": len(families),
            "corroborating_tool_count": len(families),
            "multi_tool_corroborated": len(families) >= 2,
            "observations": grp["observations"],
        })
    results.sort(
        key=lambda item: (
            -item["corroboration_count"],
            item["path"],
            item["start_line"],
            item["end_line"],
        )
    )
    return results


def normalize_corroborated_sast_evidence(
    document: Mapping[str, Any],
    *,
    codeql_loci: Iterable[tuple[str, int, int]] = (),
    is_first_party: Callable[[str | None], bool] | None = None,
) -> dict[str, Any]:
    """Normalize ``corroborated-sast-evidence/1`` clusters so twin-engine Semgrep+OpenGrep counts as 1 family."""
    codeql_by_path: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for c_path, c_start, c_end in codeql_loci:
        norm_c = str(c_path or "").strip().replace("\\", "/").lstrip("/")
        if norm_c and c_start >= 1:
            codeql_by_path[norm_c].append((c_start, max(c_start, c_end)))

    normalized_clusters: list[dict[str, Any]] = []
    twin_only_clusters = 0
    for raw_cluster in document.get("clusters", ()) or ():
        if not isinstance(raw_cluster, Mapping):
            continue
        loc = raw_cluster.get("location") if isinstance(raw_cluster.get("location"), Mapping) else None
        c_path = str(loc.get("path") or "").strip().replace("\\", "/").lstrip("/") if loc is not None else ""
        if c_path and is_first_party is not None and not is_first_party(c_path):
            continue
        extra: list[str] = []
        if c_path and loc is not None and c_path in codeql_by_path:
            s_ln = int(loc.get("start_line") or loc.get("line") or 1)
            e_ln = max(s_ln, int(loc.get("end_line") or s_ln))
            if any(
                _spans_overlap_or_bucket(s_ln, e_ln, q_s, q_e)
                for q_s, q_e in codeql_by_path[c_path]
            ):
                extra.append("codeql")
        norm_cl = normalize_corroborated_sast_cluster(raw_cluster, extra_tools=extra)
        if norm_cl["raw_corroboration_count"] >= 2 and norm_cl["corroboration_count"] == 1:
            twin_only_clusters += 1
        normalized_clusters.append(norm_cl)

    normalized_clusters.sort(
        key=lambda item: (
            -int(item["corroboration_count"]),
            -(1 if item.get("dataflow_trace") is not None else 0),
            str(((item.get("location") or {}).get("path")) or ""),
            int(((item.get("location") or {}).get("start_line")) or 0),
            str(item.get("cluster_id") or ""),
        )
    )
    corroborated_multi_family = sum(
        1 for item in normalized_clusters if int(item["corroboration_count"]) >= 2
    )
    raw_telemetry = document.get("telemetry") if isinstance(document.get("telemetry"), Mapping) else {}
    telemetry = {
        **dict(raw_telemetry),
        "raw_corroborated_clusters": int(raw_telemetry.get("corroborated_clusters", 0)),
        "corroborated_clusters": corroborated_multi_family,
        "twin_engine_single_family_clusters": twin_only_clusters,
    }
    return {
        **dict(document),
        "cluster_count": len(normalized_clusters),
        "clusters": normalized_clusters,
        "telemetry": telemetry,
    }



def _collect_codeql_corroboration_loci(
    run_root: Path,
    semantic_paths: Sequence[Mapping[str, Any]],
    *,
    codeql_enabled: bool,
) -> list[tuple[str, int, int]]:
    loci: set[tuple[str, int, int]] = set()
    for path_item in semantic_paths:
        if not isinstance(path_item, Mapping):
            continue
        for endpoint_key in ("source", "sink"):
            node = path_item.get(endpoint_key)
            if isinstance(node, Mapping) and node.get("path") and isinstance(node.get("start_line"), int):
                s_ln = int(node["start_line"])
                e_ln = max(s_ln, int(node.get("end_line") or s_ln))
                loci.add((str(node["path"]), s_ln, e_ln))
    if codeql_enabled and has_handoff(run_root, "job_codeql_analysis"):
        try:
            from .inputs import producer_entities
            cql_handoff, _ = accepted_handoff(run_root, "job_codeql_analysis")
            cql_outputs = cql_handoff.get("outputs") or {}
            cql_pub = cql_outputs.get("acceptance.publish_handoff") or next(
                (val for key, val in sorted(cql_outputs.items())
                 if key.endswith(".acceptance.publish_handoff") and isinstance(val, Mapping)),
                {},
            )
            if isinstance(cql_pub, Mapping) and isinstance(cql_pub.get("index_manifest"), Mapping):
                for _shard, entity in producer_entities(
                    run_root, cql_pub["index_manifest"], job="job_codeql_analysis", kind="tool_observation"
                ):
                    loc = entity.get("location") if isinstance(entity.get("location"), Mapping) else None
                    if loc is None and isinstance(entity.get("payload"), Mapping):
                        loc = entity["payload"].get("location") if isinstance(entity["payload"].get("location"), Mapping) else None
                    if isinstance(loc, Mapping) and loc.get("path") and isinstance(loc.get("start_line"), int):
                        s_ln = int(loc["start_line"])
                        e_ln = max(s_ln, int(loc.get("end_line") or s_ln))
                        loci.add((str(loc["path"]), s_ln, e_ln))
        except (OSError, KeyError, ValueError):
            pass
    return sorted(loci)


def _load_normalized_corroborated_sast(
    run_root: Path,
    settings: Mapping[str, Any],
    *,
    semantic_paths: Sequence[Mapping[str, Any]],
    is_first_party: Callable[[str | None], bool],
) -> dict[str, Any]:
    sources = settings.get("sources") if isinstance(settings.get("sources"), Mapping) else {}
    if not sources.get("semgrep", True):
        return {"status": "SKIPPED_POLICY", "clusters": [], "telemetry": {"corroborated_clusters": 0}}
    if not has_handoff(run_root, "job_evidence_collection"):
        return {"status": "UNAVAILABLE", "clusters": [], "telemetry": {"corroborated_clusters": 0}}
    try:
        from appsec_review.indexing.sast import read_scanner_output, scanner_handoff_payload
        handoff, _ = accepted_handoff(run_root, "job_evidence_collection")
        document = scanner_handoff_payload(run_root, handoff)
        corr_ref = (document or {}).get("corroborated_sast_evidence")
        if not isinstance(corr_ref, Mapping):
            return {"status": "UNAVAILABLE", "clusters": [], "telemetry": {"corroborated_clusters": 0}}
        cdoc = read_scanner_output(run_root, handoff, "corroborated_sast_evidence", corr_ref)
        if cdoc.get("schema") != "appsec-review/corroborated-sast-evidence/1":
            raise ValueError("scanner corroboration schema mismatch")
        codeql_loci = _collect_codeql_corroboration_loci(
            run_root, semantic_paths, codeql_enabled=bool(sources.get("codeql", True))
        )
        normalized = normalize_corroborated_sast_evidence(
            cdoc, codeql_loci=codeql_loci, is_first_party=is_first_party
        )
        return {
            "status": "SUCCEEDED",
            "clusters": normalized["clusters"],
            "telemetry": normalized["telemetry"],
            "codeql_loci": [list(item) for item in codeql_loci],
        }
    except (OSError, KeyError, ValueError):
        return {"status": "UNAVAILABLE", "clusters": [], "telemetry": {"corroborated_clusters": 0}}


def _rel(run_root: Path, path: Path) -> str:
    return path.resolve().relative_to(run_root.resolve()).as_posix()


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": _rel(run_root, path), "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _write(unit: UnitContext, name: str, value: Any) -> dict[str, Any]:
    path = unit.job.output_file(PRIORITIZATION_DOCUMENTS, name)
    atomic_json(path, value)
    return _artifact(unit.job.run_root, path)


def _identity(prefix: str, *values: Any) -> str:
    return f"{prefix}-" + hashlib.sha256(canonical_json(list(values))).hexdigest()[:24]


def _number(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _settings(context) -> Mapping[str, Any]:
    settings = context.config.settings
    for key, (low, high) in INT_SETTINGS.items():
        if type(settings.get(key)) is not int or not low <= settings[key] <= high:
            raise ValueError(f"review prioritization setting is invalid: {key}")
    for key, low, high in (("custom_parsing_min_density", 0.0, 100.0), ("min_edge_confidence", 0.0, 1.0)):
        if not _number(settings.get(key)) or not low <= float(settings[key]) <= high:
            raise ValueError(f"review prioritization setting is invalid: {key}")
    thresholds = settings.get("cyclomatic_thresholds")
    if not isinstance(thresholds, list) or not thresholds or any(type(item) is not int or item < 1 for item in thresholds) \
            or thresholds != sorted(set(thresholds)) or settings["scored_threshold"] not in thresholds:
        raise ValueError("review prioritization cyclomatic thresholds must be ascending positive integers that "
                         "include scored_threshold")
    if type(settings.get("count_error_propagation")) is not bool:
        raise ValueError("review prioritization setting is invalid: count_error_propagation")
    if settings.get("normalization_population") not in {"run", "language"}:
        raise ValueError("review prioritization normalization_population must be run or language")
    weights = settings.get("priority_weights")
    if not isinstance(weights, Mapping) or not weights:
        raise ValueError("review prioritization priority_weights are required")
    for key, value in weights.items():
        if key not in scoring.FEATURES:
            raise ValueError(f"unknown review prioritization feature: {key}")
        if not _number(value) or value < 0:
            raise ValueError(f"review prioritization weight is invalid: {key}")
    if not any(float(value) > 0 for value in weights.values()):
        raise ValueError("review prioritization needs at least one positive weight")
    try:
        math.fsum(weights.values())
    except OverflowError as exc:
        raise ValueError("review prioritization weights must have a finite total") from exc
    index = settings.get("index")
    if not isinstance(index, Mapping) or set(index) != set(INDEX_SETTINGS):
        raise ValueError("review prioritization index settings are invalid")
    for key, kind in INDEX_SETTINGS.items():
        value = index[key]
        if kind is float and (not _number(value) or not 0 < float(value) <= 1):
            raise ValueError(f"review prioritization index setting is invalid: {key}")
        if kind is int and (type(value) is not int or value < 0 or (key.startswith("max_") and value < 1)):
            raise ValueError(f"review prioritization index setting is invalid: {key}")
    required_sources = {"history", "semgrep", "codeql"}
    optional_sources = {
        "change_context", "test_coverage", "profile_data",
        "ci_configuration", "artifact_security", "dependency_intelligence",
        "sast_silence_hunt",
    }
    sources = settings.get("sources")
    if (not isinstance(sources, Mapping)
            or not (required_sources <= set(sources) <= (required_sources | optional_sources))
            or any(type(value) is not bool for value in sources.values())):
        raise ValueError("review prioritization sources must enable or disable history, semgrep, and codeql")
    composite_weights = settings.get("composite_weights")
    if composite_weights is not None:
        allowed_cw = {
            "change_context_boost", "uncovered_risk_boost", "profile_hotpath_boost",
            "sca_reachability_boost", "sast_silence_hunt_boost",
        }
        if (not isinstance(composite_weights, Mapping)
                or not set(composite_weights) <= allowed_cw
                or any(not _number(v) or float(v) < 0 for v in composite_weights.values())):
            raise ValueError("review prioritization composite_weights are invalid")
    CompositePrioritizationSettings.from_settings(settings)
    if settings.get("source_dispositions") is not None:
        SourceDispositions.from_mapping(
            settings["source_dispositions"], "review prioritization source_dispositions"
        )
    reservation = settings.get("syntax_metrics_reservation")
    if not isinstance(reservation, Mapping) or set(reservation) != set(RESERVATION_SETTINGS) or any(
            type(reservation[key]) is not int or not low <= reservation[key] <= high
            for key, (low, high) in RESERVATION_SETTINGS.items()):
        raise ValueError("review prioritization syntax_metrics_reservation is invalid")
    return settings


_VENDOR_DIR_SEGMENTS = VENDOR_DIR_SEGMENTS


def _resolve_source_dispositions(run_root: Path, settings: Mapping[str, Any]) -> SourceDispositions | None:
    if settings.get("source_dispositions") is not None:
        return SourceDispositions.from_mapping(
            settings["source_dispositions"], "review prioritization source_dispositions"
        )
    resolved_path = run_root / "data" / "configuration" / "resolved.json"
    if resolved_path.is_file():
        try:
            resolved = json.loads(resolved_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            resolved = {}
        if isinstance(resolved, Mapping):
            for table_key in ("jobs", "pending_jobs"):
                jobs_cfg = resolved.get(table_key)
                if not isinstance(jobs_cfg, Mapping):
                    continue
                for candidate_job in (
                    JOB_ID,
                    "job_inference_security_review",
                    "job_tree_sitter_ast",
                    "job_code_graph_index",
                    "job_codeql_analysis",
                ):
                    job_cfg = jobs_cfg.get(candidate_job)
                    job_settings = job_cfg.get("settings") if isinstance(job_cfg, Mapping) else None
                    raw = job_settings.get("source_dispositions") if isinstance(job_settings, Mapping) else None
                    if raw is not None:
                        return SourceDispositions.from_mapping(
                            raw, f"{table_key}.{candidate_job}.settings.source_dispositions"
                        )
    return None


def _file_disposition(
    path: str,
    file_record: Mapping[str, Any],
    dispositions: SourceDispositions | None,
    *,
    explicit_settings_dispositions: bool = False,
) -> str:
    explicit_raw = file_record.get("disposition")
    explicit = str(explicit_raw).strip().lower() if isinstance(explicit_raw, str) else ""
    if explicit in {"vendored", "third_party", "third-party", "thirdparty"}:
        return "vendored"
    if explicit == "sdk" or file_record.get("sdk") is True:
        return "sdk"
    if (
        file_record.get("vendored") is True
        or file_record.get("is_third_party") is True
        or str(file_record.get("scope_role") or "").strip().lower() in {"third_party", "vendored"}
    ):
        return "vendored"
    comp = str(file_record.get("component_id") or "").strip().lower()
    if comp.startswith(("disposition:vendored", "disposition:third_party", "third_party:", "vendor:")) or comp in _VENDOR_DIR_SEGMENTS:
        return "vendored"
    if is_third_party_path(path):
        return "vendored"
    is_build_generated = (
        file_record.get("source_domain") == "generated"
        or bool(file_record.get("source_backing"))
        or path.startswith("@generated/")
    )
    if is_build_generated:
        if file_record.get("first_party") is False:
            if file_record.get("test") is True or explicit == "test":
                return "test"
            return "vendored"
        return FIRST_PARTY
    if file_record.get("first_party") is False:
        if file_record.get("test") is True or explicit == "test":
            return "test"
        if file_record.get("generated") is True or explicit == "generated":
            return "generated"
        return "vendored"
    if file_record.get("first_party") is not True:
        if file_record.get("test") is True or file_record.get("delivery_role") == "test":
            return "test"
    if dispositions is not None and (explicit_settings_dispositions or dispositions.configured):
        return dispositions.classify(path)
    if explicit in EXCLUDED_DISPOSITIONS:
        return explicit
    if explicit == FIRST_PARTY:
        return FIRST_PARTY
    if file_record.get("first_party") is not True:
        if file_record.get("metric_vendored") is True:
            return "vendored"
        if file_record.get("metric_test") is True:
            return "test"
    return FIRST_PARTY


def _path_is_first_party(
    path: str | None,
    files: Mapping[str, Mapping[str, Any]],
    dispositions: SourceDispositions | None,
    *,
    explicit_settings_dispositions: bool = False,
) -> bool:
    if not path:
        return True
    if is_third_party_path(path):
        return False
    if path in files:
        return _file_disposition(
            path, files[path], dispositions, explicit_settings_dispositions=explicit_settings_dispositions
        ) == FIRST_PARTY
    if path.startswith("@generated/"):
        return True
    if dispositions is not None and (explicit_settings_dispositions or dispositions.configured):
        return dispositions.classify(path) == FIRST_PARTY
    return True


def _validate_score_contract(ranking: Mapping[str, Any], settings: Mapping[str, Any]) -> None:
    if (ranking.get("identity") != COMPOSITE_SCORE_IDENTITY
            or ranking.get("base_score_identity") != scoring.SCORE_IDENTITY
            or ranking.get("score_normalization") != score_normalization(settings)):
        raise ValueError("review prioritization ranking score contract does not match the run configuration")


def _validate(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("review prioritization topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"review prioritization task order mismatch: {step}")
    _settings(context)


def _status(gaps: list[str]) -> str:
    return "PARTIAL" if gaps else "SUCCEEDED"


def _component(path: str, roots: list[tuple[str, str]]) -> str | None:
    return resolve_root_ownership(path, roots)


def _load_inputs(run_root: Path) -> dict[str, Any]:
    intake_handoff, _ = accepted_handoff(run_root, "job_review_intake")
    catalog_handoff, catalog_sha = accepted_handoff(run_root, "job_target_catalog")
    tree_handoff, tree_sha = accepted_handoff(run_root, "job_tree_sitter_ast")
    intake = read_json(run_root, intake_handoff["outputs"]["publish_intake.publish_handoff"]["artifact"])
    catalog = read_json(run_root, catalog_handoff["outputs"]["publish_catalog.publish_handoff"]["artifact"])
    tree_artifact = tree_handoff["outputs"]["acceptance.publish_handoff"]["artifact"]
    tree = read_json(run_root, tree_artifact)
    if intake.get("schema") != "appsec-review/review-intake/1" or catalog.get("schema") != "appsec-review/target-catalog/1" \
            or tree.get("schema") != "appsec-review/tree-sitter-ast/1":
        raise ValueError("review prioritization inputs use unsupported schemas")
    if catalog.get("source_fingerprint") != intake.get("fingerprint", {}).get("sha256") or \
            tree.get("target_snapshot") != catalog.get("source_fingerprint"):
        raise ValueError("target snapshot, catalog, and Tree-sitter identities disagree")
    partition = read_json(run_root, catalog["artifacts"]["repository_discovery.partition_repository"])
    components = read_json(run_root, catalog["artifacts"]["component_discovery.catalog_components"])
    roots = sorted(((str(item.get("root") or "."), str(item["component_id"])) for item in components.get("components", ())),
                   key=lambda item: (-len(item[0]) if item[0] not in {"", "."} else 1, item[1]))
    metrics_by_path: dict[str, dict[str, bool]] = {}
    for metric in partition.get("source_metrics", ()) or ():
        if isinstance(metric, Mapping) and "path" in metric:
            metric_flags = {
                f"metric_{flag}": metric[flag]
                for flag in ("vendored", "generated", "test")
                if isinstance(metric.get(flag), bool)
            }
            metrics_by_path[str(metric["path"])] = metric_flags
    files: dict[str, dict[str, Any]] = {}
    for item in partition.get("files", ()):
        fpath = str(item["path"])
        defaults = metrics_by_path.get(fpath, {})
        frecord: dict[str, Any] = {
            **defaults,
            "sha256": item["sha256"],
            "size_bytes": int(item["size_bytes"]),
            "language": item.get("language"),
            "generated": bool(item.get("generated") or defaults.get("metric_generated", False)),
            **scope_fields(item),
            "component_id": _component(fpath, roots),
        }
        for explicit_key in ("vendored", "is_third_party", "sdk", "first_party", "test", "delivery_role", "disposition", "scope_role"):
            if explicit_key in item:
                frecord[explicit_key] = item[explicit_key]
        files[fpath] = frecord
    for item in tree.get("generated_sources", ()):
        if not isinstance(item, Mapping) or not source_in_scope(item):
            raise ValueError("invalid generated source in accepted AST handoff")
        native = source_native(item)
        if not native or item["path"] in files:
            raise ValueError("generated source backing absent or logical path duplicated")
        read_source_bytes(run_root, Path("."), target_snapshot=catalog["source_fingerprint"],
                          path=item["path"], sha256=item["sha256"], native=native)
        files[item["path"]] = {**item, **scope_fields(item), **native,
                               "component_id": _component(str(item["workspace_path"]), roots)}
    return {"source_fingerprint": catalog["source_fingerprint"], "catalog_handoff_sha256": catalog_sha,
            "tree_sitter_handoff_sha256": tree_sha, "tree_sitter_artifact": tree_handoff["outputs"][
                "acceptance.publish_handoff"]["artifact"], "files": files,
            "components": [component for _root, component in roots]}


def _target_bytes(unit: UnitContext, path: str, sha256: str,
                  source: Mapping[str, Any] | None = None) -> bytes:
    return read_source_bytes(
        unit.job.run_root, unit.job.target_root or Path(),
        target_snapshot=str(getattr(unit.job, "source_fingerprint", "")),
        path=path, sha256=sha256, native=source_native(source or {}))


def _count(items: list[Mapping[str, Any]], key: str = "category") -> dict[str, int]:
    return dict(sorted(Counter(str(item[key]) for item in items).items()))


def _ordered(signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    order = {name: position for position, name in enumerate(CATEGORY_ORDER)}
    return sorted(signals, key=lambda item: (order.get(item["category"], len(order)), item.get("start_line") or 0,
                                             item["rule_id"]))


class _SourceIndex:
    __slots__ = ("total_bytes", "lf_offsets", "line_starts", "line_max_ascii_cols")

    def __init__(self, source: bytes) -> None:
        self.total_bytes = len(source)
        lf_offsets: list[int] = []
        pos = source.find(b"\n")
        while pos != -1:
            lf_offsets.append(pos)
            pos = source.find(b"\n", pos + 1)
        self.lf_offsets = lf_offsets

        line_starts: list[int] = []
        line_max_ascii_cols: list[int] = []
        offset = 0
        for raw_line in source.splitlines(keepends=True):
            line_starts.append(offset)
            offset += len(raw_line)
            body = raw_line.rstrip(b"\r\n")
            if body.isascii():
                line_max_ascii_cols.append(len(body))
            else:
                first_non_ascii = next(idx for idx, b in enumerate(body) if b >= 0x80)
                line_max_ascii_cols.append(first_non_ascii + 1)
        self.line_starts = line_starts
        self.line_max_ascii_cols = line_max_ascii_cols


class _UnitIndex:
    __slots__ = ("_root",)

    def __init__(self, units: list[Mapping[str, Any]]) -> None:
        items = sorted(
            (int(unit["start_line"]), idx, int(unit["end_line"]), unit)
            for idx, unit in enumerate(units)
        )
        self._root = self._build(items, 0, len(items))

    @classmethod
    def _build(cls, items: list[tuple[int, int, int, Mapping[str, Any]]], lo: int, hi: int) -> tuple[Any, ...] | None:
        if lo >= hi:
            return None
        mid = (lo + hi) // 2
        start_line, orig_idx, end_line, unit = items[mid]
        left = cls._build(items, lo, mid)
        right = cls._build(items, mid + 1, hi)
        max_end = end_line
        if left is not None and left[4] > max_end:
            max_end = left[4]
        if right is not None and right[4] > max_end:
            max_end = right[4]
        return (start_line, end_line, orig_idx, unit, max_end, left, right)

    def at_line(self, line: int) -> list[Mapping[str, Any]]:
        if self._root is None:
            return []
        hits: list[tuple[int, Mapping[str, Any]]] = []
        stack = [self._root]
        while stack:
            node = stack.pop()
            if node[4] < line:
                continue
            if node[5] is not None:
                stack.append(node[5])
            if node[0] <= line:
                if line <= node[1]:
                    hits.append((node[2], node[3]))
                if node[6] is not None:
                    stack.append(node[6])
        hits.sort(key=lambda pair: pair[0])
        return [unit for _, unit in hits]


def _innermost(units: list[Mapping[str, Any]], line: int, *, source: bytes | None = None,
               start_byte: int | None = None, start_column: int | None = None,
               _source_index: _SourceIndex | None = None,
               _candidates: list[Mapping[str, Any]] | None = None) -> str | None:
    candidates = (
        [unit for unit in units if unit["start_line"] <= line <= unit["end_line"]]
        if _candidates is None
        else _candidates
    )
    if start_byte is not None:
        if type(start_byte) is not int:
            return None
        if _source_index is not None:
            if not 0 <= start_byte < _source_index.total_bytes:
                return None
            if bisect_left(_source_index.lf_offsets, start_byte) + 1 != line:
                return None
        else:
            if source is None or not 0 <= start_byte < len(source) or source[:start_byte].count(b"\n") + 1 != line:
                return None
    elif start_column is not None:
        if type(start_column) is not int or start_column < 1:
            return None
        if _source_index is None:
            if source is None:
                return None
            _source_index = _SourceIndex(source)
        if not 1 <= line <= len(_source_index.line_starts):
            return None
        # Upstream normalizers do not retain a column encoding. ASCII prefixes agree in byte,
        # code-point and UTF-16 coordinates; non-ASCII positions need an explicit byte offset.
        if start_column > _source_index.line_max_ascii_cols[line - 1]:
            return None
        start_byte = _source_index.line_starts[line - 1] + start_column - 1
    if start_byte is None:
        return candidates[0]["function_id"] if len(candidates) == 1 else None
    candidates = [unit for unit in candidates if unit["start_byte"] <= start_byte < unit["end_byte"]]
    innermost = [unit for unit in candidates if not any(
        other["start_byte"] >= unit["start_byte"] and other["end_byte"] <= unit["end_byte"]
        and (other["start_byte"], other["end_byte"]) != (unit["start_byte"], unit["end_byte"])
        for other in candidates)]
    return innermost[0]["function_id"] if len(innermost) == 1 else None


def build_job() -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        inputs = _load_inputs(unit.job.run_root)
        policy_gaps: list[str] = []
        if not unit.job.tools.enable_swift:
            filtered = {path: value for path, value in inputs["files"].items()
                        if not (is_swift_path(path) or is_swift_language(value.get("language")))}
            if len(filtered) != len(inputs["files"]):
                policy_gaps.append(SWIFT_KNOWN_GAP)
            inputs["files"] = filtered
        if inputs["source_fingerprint"] != unit.job.source_fingerprint:
            raise ValueError("graph target fingerprint does not match accepted inputs")
        optional = {name: has_handoff(unit.job.run_root, job_id) for name, job_id in (
            ("history", "job_source_history_analysis"), ("semgrep", "job_evidence_collection"),
            ("codeql", "job_codeql_analysis"))}
        unit.job.events.write("REVIEW_PRIORITIZATION_STARTED", file_count=len(inputs["files"]),
                              optional_inputs=optional, sources=dict(settings["sources"]))
        return {"inputs": {key: value for key, value in inputs.items() if key != "files"},
                "files_artifact": _write(unit, "catalog-files.json", inputs["files"]), "optional": optional,
                "gaps": policy_gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if policy_gaps else "SUCCEEDED"}

    def catalog_files(unit: UnitContext) -> Mapping[str, Mapping[str, Any]]:
        return read_json(unit.job.run_root, unit.output("load.accepted_inputs")["files_artifact"])

    def syntax_metrics(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        reservation = settings["syntax_metrics_reservation"]
        action = "review_prioritization.syntax_metrics"
        admission = ResourceAdmission(unit.job.metadata_root, unit.job.review_policy.resources)
        request = Reservation(reservation["cpu"], reservation["memory_mb"], reservation["io_slots"])
        with admission.reserve(request, events=unit.job.events, action=action,
                               timeout_seconds=reservation["admission_timeout_seconds"],
                               unit_id=unit.unit_id) as lease_id, \
                operation_span(unit.job.events, action, unit_id=unit.unit_id, resource_lease_id=lease_id):
            return extract_syntax(unit, settings)

    def extract_syntax(unit: UnitContext, settings: Mapping[str, Any]) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_inputs")
        files = catalog_files(unit)
        tree_artifact = loaded["inputs"]["tree_sitter_artifact"]
        tree = read_json(unit.job.run_root, tree_artifact)
        reasons: dict[str, list[str]] = defaultdict(list)
        # Non-first-party files the AST job's node budget did not cover: named exclusions, not ``ast_unavailable``.
        excluded: dict[str, str] = {}
        shard_rows: list[Mapping[str, Any]] = []
        paths_by_language: dict[str, list[str]] | None = None
        for disposition in tree.get("dispositions", ()):
            for gap in disposition.get("gaps", ()):
                path, _, reason = str(gap).partition(": ")
                if path in files:
                    reasons[path].append(reason)
            for item in (disposition.get("counts") or {}).get("excluded_files", ()):
                path = str(item.get("path", "")) if isinstance(item, Mapping) else ""
                if path in files:
                    reason = str(item.get("reason") or "node budget")
                    excluded[path] = (f"excluded ({'node budget' if 'limit' in reason else reason}, "
                                      f"{item.get('disposition') or 'non-first-party'})")
            if "artifact" not in disposition:
                if paths_by_language is None:
                    paths_by_language = defaultdict(list)
                    for fpath, fval in files.items():
                        flang = fval["language"]
                        paths_by_language[flang].append(fpath)
                        if isinstance(flang, str):
                            paths_by_language[flang.strip().lower()].append(fpath)
                            gram = resolve_grammar(flang, fpath)
                            if gram is not None:
                                paths_by_language[f"grammar:{gram}"].append(fpath)
                        if fpath.endswith(".tsx") and flang != "TSX":
                            paths_by_language["TSX"].append(fpath)
                language = str(disposition.get("language"))
                disp_gram = resolve_grammar(language)
                matched_paths = (
                    paths_by_language.get(language)
                    or paths_by_language.get(language.strip().lower())
                    or (paths_by_language.get(f"grammar:{disp_gram}") if disp_gram else None)
                    or ()
                )
                scope_reason = (f"tree-sitter scope {disposition.get('terminal_status')}: "
                                f"{disposition.get('reason') or 'no shard'}")
                for path in dict.fromkeys(matched_paths):
                    reasons[path].append(scope_reason)
                continue
            shard_rows.append(disposition["artifact"])
        del tree
        path_gaps: list[tuple[str, str]] = []
        dispositions = _resolve_source_dispositions(unit.job.run_root, settings)
        explicit_disp_cfg = settings.get("source_dispositions") is not None
        unscored: Counter[str] = Counter()
        skipped: Counter[str] = Counter()
        candidates: list[str] = []
        # Decide from catalog metadata alone, before any AST row or target byte is loaded.
        for path in sorted(files):
            value = files[path]
            language = value["language"]
            if language is None:
                skipped["not_source"] += 1
                continue
            if not source_in_scope(value):
                skipped["out_of_delivery_scope"] += 1
                continue
            file_disp = _file_disposition(
                path, value, dispositions, explicit_settings_dispositions=explicit_disp_cfg
            )
            if file_disp != FIRST_PARTY:
                skipped[f"disposition:{file_disp}"] += 1
                if path in excluded:
                    path_gaps.append((path, excluded[path]))
                continue
            grammar = resolve_grammar(str(language), path)
            if grammar is None:
                unscored[str(language)] += 1
                continue
            if value["size_bytes"] > int(settings["max_file_bytes"]):
                skipped["file_byte_bound"] += 1
                path_gaps.append((path, "file_byte_bound_reached"))
                continue
            candidates.append(path)
        function_budget = int(settings["max_functions"])
        thresholds = list(settings["cyclomatic_thresholds"])
        limit = int(settings["max_signals_per_file"])
        aggregates: dict[str, dict[str, Any]] = {}
        file_count = function_count = processed = 0
        artifact_path = unit.job.output_file(PRIORITIZATION_DOCUMENTS, "syntax-facts.json")
        writer = FilesDocumentWriter(artifact_path)
        try:
            with ShardRowIndex(unit.job.run_root, shard_rows, candidates, unit.unit_root / "scratch") as index:
                for path in candidates:
                    value = files[path]
                    file_gaps = sorted(set(reasons.get(path, ())))
                    if not index.has_rows(path):
                        path_gaps.append((path, excluded[path]) if path in excluded else
                                         (path, f"ast_unavailable ({'; '.join(file_gaps) or 'no accepted Tree-sitter rows'})"))
                        continue
                    if any("node limit" in reason or "limit" in reason for reason in file_gaps):
                        path_gaps.append((path, f"ast_truncated ({'; '.join(file_gaps)})"))
                        continue
                    if processed >= int(settings["max_files"]):
                        path_gaps.append((path, "file_bound_reached"))
                        continue
                    rows = index.rows(path)
                    if any(row.get("file_sha256") != value["sha256"] for row in rows):
                        raise ValueError(f"Tree-sitter rows do not match the accepted catalog hash: {path}")
                    raw_row_grammar = str(rows[0]["location"]["producer_location"].get("grammar") or "")
                    row_grammar = normalize_grammar(raw_row_grammar) or raw_row_grammar
                    if row_grammar in UNSCORED_GRAMMARS or row_grammar not in SPECS:
                        unscored[f"grammar:{row_grammar}"] += 1
                        continue
                    processed += 1
                    spec = SPECS[row_grammar]
                    data = _target_bytes(unit, path, value["sha256"], value)
                    root, errors = build_tree(rows)
                    del rows
                    source = SourceFile(path, value["sha256"], row_grammar, spec.language, data, root, errors)
                    units, truncated = function_units(source, spec, count_error_propagation=bool(
                        settings["count_error_propagation"]), limit=max(0, function_budget))
                    function_budget -= len(units)
                    imports, declarations = extract(source, spec)
                    extractor = Extractor(source, spec, units, import_modules(imports), settings)
                    extractor.run()
                    for item in extractor.signals:
                        item["signal_id"] = _identity("sig", item["producer"], item["rule_id"], item["path"],
                                                      item["start_byte"], item["end_byte"], item["function_id"],
                                                      item["category"], item["surface"])
                    for item in extractor.suppressions:
                        item["signal_id"] = _identity("sup", item["rule_id"], item["path"], item["start_byte"],
                                                      item["end_byte"])
                    sloc = len(code_lines(root))
                    file_record_gaps = [gap] if (gap := delivery_gap(value)) else []
                    if errors or "parse diagnostics present" in file_gaps:
                        file_record_gaps.append(f"parse_errors:{errors}")
                    unsupported: Counter[str] = Counter()
                    for item in units:
                        item.pop("_node", None)
                        unsupported.update(item["unsupported_constructs"])
                        owned = [signal for signal in extractor.signals if signal["function_id"] == item["function_id"]]
                        suppressions = [entry for entry in extractor.suppressions
                                        if entry["function_id"] == item["function_id"]]
                        item["signal_counts"] = _count(owned)
                        item["suppression_counts"] = _count(suppressions)
                        item["suppression_count"] = len(suppressions)
                    file_record_gaps.extend(f"unsupported_construct:{name}:{count}"
                                            for name, count in sorted(unsupported.items()))
                    if truncated:
                        file_record_gaps.append("function_bound_reached")
                    signals = _ordered(extractor.signals)
                    if len(signals) > limit:
                        file_record_gaps.append(f"signals_truncated:{len(signals) - limit}")
                    if len(extractor.suppressions) > limit:
                        file_record_gaps.append(f"suppressions_truncated:{len(extractor.suppressions) - limit}")
                    summary = file_summary(units, sloc, thresholds)
                    writer.add(path, {
                        "path": path, "sha256": value["sha256"], "size_bytes": value["size_bytes"],
                        "line_count": source.line_count(), "language": spec.language, "grammar": row_grammar,
                        "component_id": value["component_id"], "parse_error_count": errors,
                        "generated": bool(value.get("generated")), **scope_fields(value),
                        **source_native(value),
                        "canonical_artifact_identity": value.get("canonical_artifact_identity"),
                        "build_unit_id": value.get("build_unit_id"), "workspace_path": value.get("workspace_path"),
                        **summary,
                        "signal_counts": _count(extractor.signals), "suppression_counts": _count(extractor.suppressions),
                        "suppression_count": len(extractor.suppressions), "units": units, "signals": signals[:limit],
                        "suppressions": extractor.suppressions[:limit], "imports": imports,
                        "declarations": declarations, "gaps": file_record_gaps,
                    })
                    path_gaps.extend((path, gap) for gap in file_record_gaps)
                    totals = aggregates.setdefault(spec.language, {
                        "file_count": 0, "function_count": 0, "sloc": 0, "cyclomatic_sum": 0,
                        "above": dict.fromkeys(thresholds, 0), "suppression_count": 0})
                    cyclomatic = [int(item["cyclomatic"]) for item in units]
                    totals["file_count"] += 1
                    totals["function_count"] += len(cyclomatic)
                    totals["sloc"] += summary["sloc"]
                    totals["cyclomatic_sum"] += sum(cyclomatic)
                    for threshold in thresholds:
                        totals["above"][threshold] += sum(1 for item in cyclomatic if item > threshold)
                    totals["suppression_count"] += len(extractor.suppressions)
                    file_count += 1
                    function_count += len(units)
            # Stable sort keeps per-file gaps in catalog path order, as before the pre-filter existed.
            gaps = [f"{path}: {gap}" for path, gap in sorted(path_gaps, key=lambda item: item[0])]
            gaps.extend(f"language_not_scored:{language} ({count} files)"
                        for language, count in sorted(unscored.items()))
            if function_budget <= 0:
                gaps.append("function_bound_reached")
            by_language = {language: {
                "file_count": totals["file_count"], "function_count": totals["function_count"], "sloc": totals["sloc"],
                "cyclomatic_average": round(totals["cyclomatic_sum"] / totals["function_count"], 6)
                if totals["function_count"] else None,
                "share_above_threshold": {str(threshold): round(totals["above"][threshold] / totals["function_count"], 6)
                                          if totals["function_count"] else None for threshold in thresholds},
                "suppression_count": totals["suppression_count"],
            } for language, totals in sorted(aggregates.items())}
            writer.finish({"schema": "appsec-review/review-prioritization-syntax/1",
                           "identities": {"cyclomatic": CYCLOMATIC_IDENTITY, "cognitive": COGNITIVE_IDENTITY,
                                          "rules": RULES_IDENTITY, "mapping": MAPPING_IDENTITY},
                           "by_language": by_language})
        except BaseException:
            writer.abort()
            raise
        skipped_counts = dict(sorted(skipped.items()))
        unit.job.events.write("REVIEW_PRIORITIZATION_SYNTAX_EXTRACTED", file_count=file_count,
                              function_count=function_count, gap_count=len(gaps), skipped=skipped_counts)
        return {"artifact": _artifact(unit.job.run_root, artifact_path), "file_count": file_count,
                "function_count": function_count, "skipped": skipped_counts, "gaps": gaps,
                "terminal_status": _status(gaps)}

    def syntax_doc(unit: UnitContext) -> Mapping[str, Any]:
        return read_json(unit.job.run_root, unit.output("extract.syntax_metrics")["artifact"])

    def dependency_graph(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        dispositions = _resolve_source_dispositions(unit.job.run_root, settings)
        explicit_disp_cfg = settings.get("source_dispositions") is not None
        files = catalog_files(unit)
        facts = syntax_doc(unit)["files"]
        external_targets = {
            path for path, value in files.items()
            if _file_disposition(path, value, dispositions, explicit_settings_dispositions=explicit_disp_cfg) != FIRST_PARTY
        }
        builder = GraphBuilder({path: {"grammar": value["grammar"], "imports": value["imports"],
                                       "declarations": value["declarations"]} for path, value in facts.items()},
                               files, lambda path: _target_bytes(unit, path, files[path]["sha256"], files[path]),
                               min_confidence=float(settings["min_edge_confidence"]),
                               max_records=int(settings["max_import_records"]),
                               external_targets=external_targets)
        graph = builder.build({path: value["component_id"] for path, value in files.items()})
        gaps: list[str] = []
        unresolved = {path: value for path, value in graph["files"].items()
                      if value["unresolved_import_count"] or value["dynamic_import_count"]}
        for path, value in sorted(unresolved.items()):
            items = [f"{item['specifier']} ({item['method']})" for item in value["imports"]
                     if item["status"] in {"unresolved", "dynamic"}]
            gaps.append(f"{path}: unresolved_or_dynamic_imports: {'; '.join(items[:10])}")
        if graph["truncated"]:
            gaps.append("import_record_bound_reached")
        gaps.extend(gap for value in graph["modules"].values() for gap in value.get("coupling_gaps", ()))
        gaps = list(dict.fromkeys(gaps))
        unit.job.events.write("REVIEW_PRIORITIZATION_GRAPH_BUILT", edge_count=len(graph["edges"]),
                              module_count=len(graph["modules"]), unresolved_file_count=len(unresolved))
        return {"artifact": _write(unit, "dependency-graph.json", graph), "edge_count": len(graph["edges"]),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def semantic_evidence(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        facts = syntax_doc(unit)["files"]
        files = catalog_files(unit)
        gaps: list[str] = []
        if settings["sources"]["semgrep"]:
            semgrep = semgrep_signals(unit.job.run_root, unit.job.repository_root)
        else:
            semgrep = {"status": "SKIPPED_POLICY", "signals": [], "gaps": ["semgrep_review_signals_disabled"]}
        if settings["sources"]["codeql"]:
            codeql = codeql_paths(unit.job.run_root, limit=int(settings["max_semantic_paths"]),
                                  step_limit=int(settings["max_flow_steps_per_path"]))
        else:
            codeql = {"status": "SKIPPED_POLICY", "paths": [], "languages": {}, "gaps": ["semantic_paths_disabled"]}
        gaps.extend([*semgrep["gaps"], *codeql["gaps"]])
        source_cache: dict[str, _SourceIndex] = {}
        unit_index_cache: dict[str, _UnitIndex] = {}

        def owner(location: Mapping[str, Any], producer: str, feature: str) -> str | None:
            path, line = location["path"], int(location["start_line"])
            units = facts.get(path, {}).get("units", [])
            if not units:
                return None
            unit_index = unit_index_cache.get(path)
            if unit_index is None:
                unit_index = _UnitIndex(units)
                unit_index_cache[path] = unit_index
            source_index: _SourceIndex | None = None
            if location.get("start_byte") is not None or location.get("start_column") is not None:
                source_index = source_cache.get(path)
                if source_index is None:
                    raw_source = _target_bytes(unit, path, files[path]["sha256"], files[path])
                    source_index = _SourceIndex(raw_source)
                    source_cache[path] = source_index
            line_candidates = unit_index.at_line(line)
            identity = _innermost(
                units, line,
                start_byte=location.get("start_byte"),
                start_column=location.get("start_column"),
                _source_index=source_index,
                _candidates=line_candidates,
            )
            possible = [item["function_id"] for item in line_candidates] if identity is None and line_candidates else []
            if identity is None and possible:
                reason = (f"{path}:{line}:{location.get('start_column')}: "
                          f"semantic_function_attribution_unavailable:{producer}:{feature}")
                gaps.append(reason)
                metadata = codeql if producer == "codeql" else semgrep
                metadata["status"] = "PARTIAL"
                if reason not in metadata["gaps"]:
                    metadata["gaps"].append(reason)
                for function_id in possible:
                    affected = metadata.setdefault("function_gaps", {}).setdefault(function_id, {})
                    reasons = affected.setdefault(feature, [])
                    if reason not in reasons:
                        reasons.append(reason)
            return identity

        dispositions = _resolve_source_dispositions(unit.job.run_root, settings)
        explicit_disp_cfg = settings.get("source_dispositions") is not None
        signals = []
        for item in semgrep["signals"]:
            path = item["path"]
            if path not in files or (item.get("file_sha256") and item["file_sha256"] != files[path]["sha256"]):
                gaps.append(f"{path}: semgrep_signal_not_bound_to_accepted_file")
                continue
            if _file_disposition(path, files[path], dispositions, explicit_settings_dispositions=explicit_disp_cfg) != FIRST_PARTY:
                continue
            item["file_sha256"] = files[path]["sha256"]
            item["function_id"] = owner(item, "semgrep", item["category"])
            item["signal_id"] = _identity("sig", "semgrep", item["rule_id"], path, item["start_line"],
                                          item["end_line"], item.get("start_byte"), item.get("start_column"),
                                          item.get("end_column"), item["category"], item.get("observation"))
            signals.append(item)
        paths = []
        for item in codeql["paths"]:
            ends = [step["location"] for step in item["flow_steps"]]
            if any(end["path"] not in files or end.get("file_sha256") not in {None, files[end["path"]]["sha256"]}
                   for end in ends):
                reason = f"semantic path {item['path_id']} is not bound to accepted files"
                gaps.append(reason)
                codeql["gaps"].append(reason)
                codeql["status"] = "PARTIAL"
                for end in ends:
                    codeql.setdefault("omitted_paths", {}).setdefault(end["path"], []).append(reason)
                continue
            item["flow_functions"] = list(dict.fromkeys(
                function_id for step in item["flow_steps"]
                if (function_id := owner(step["location"], "codeql", "semantic_path")) is not None))
            item["source_function"] = owner(item["source"], "codeql", "semantic_path")
            item["sink_function"] = owner(item["sink"], "codeql", "semantic_path")
            item["signal_id"] = item["path_id"]
            paths.append(item)
        if settings["sources"]["codeql"]:
            file_gaps = {path: reasons for path, fact in facts.items()
                         if (reasons := file_coverage(
                             codeql, path, fact["language"], fact.get("build_unit_id")))}
            codeql["file_gaps"] = file_gaps
            codeql["gaps"] = list(dict.fromkeys([
                *codeql["gaps"], *(gap for reasons in file_gaps.values() for gap in reasons)]))
            if file_gaps and codeql["status"] == "SUCCEEDED":
                codeql["status"] = "PARTIAL"
            gaps = list(dict.fromkeys([*gaps, *codeql["gaps"]]))
        for sig_item in signals:
            sig_item["tool_family"] = corroborating_tool_family(str(sig_item.get("producer") or "semgrep"))
        corroborated_sast = _load_normalized_corroborated_sast(
            unit.job.run_root,
            settings,
            semantic_paths=paths,
            is_first_party=lambda p: _path_is_first_party(
                p, files, dispositions, explicit_settings_dispositions=explicit_disp_cfg
            ),
        )
        gaps = list(dict.fromkeys(gaps))
        document = {"schema": "appsec-review/review-prioritization-semantic/1",
                    "semgrep": {key: value for key, value in semgrep.items() if key != "signals"},
                    "codeql": {key: value for key, value in codeql.items() if key != "paths"},
                    "corroborated_sast": corroborated_sast,
                    "semgrep_signals": signals, "semantic_paths": paths}
        return {"artifact": _write(unit, "semantic-evidence.json", document), "semgrep_status": semgrep["status"],
                "codeql_status": codeql["status"], "signal_count": len(signals), "path_count": len(paths),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def history_values(unit: UnitContext, settings: Mapping[str, Any]) -> tuple[dict[str, Any], list[str], str]:
        if not settings["sources"]["history"]:
            return {"files": {}, "symbols": {}}, ["history_hotspots_disabled"], "SKIPPED_POLICY"
        from appsec_review.jobs.job_source_history_analysis import load_accepted_history
        history = (load_accepted_history(unit.job.run_root)
                   if has_handoff(unit.job.run_root, "job_source_history_analysis") else None)
        if history is None:
            return {"files": {}, "symbols": {}}, ["history_hotspots_unavailable: source history analysis has no accepted handoff"], "UNAVAILABLE"
        handoff, _ = accepted_handoff(unit.job.run_root, "job_source_history_analysis")
        publication = handoff.get("outputs", {}).get("publish.publish_handoff") or {}
        upstream_status = _completion_status(handoff, publication)
        decision = str(history.get("decision"))
        repositories = history.get("sources", {}).get("repositories")
        histories = ([read_json(unit.job.run_root, source["artifact"]) for source in repositories]
                     if repositories is not None else [history])
        values: dict[str, dict[Any, float]] = {"files": {}, "symbols": {}}
        raw_gaps: list[str] = [gap_reason_text(gap) for gap in history.get("gaps", ()) or ()]
        for pub_gap in publication.get("gaps", ()) or ():
            text = gap_reason_text(pub_gap)
            if text not in raw_gaps:
                raw_gaps.append(text)
        gaps = [gap if gap.startswith("history: ") else f"history: {gap}" for gap in raw_gaps]
        available = False
        exact = (
            bool(histories)
            and upstream_status in {"SUCCEEDED", "COMPLETE", "COMPLETED"}
            and history.get("decision") in {None, "SUCCEEDED"}
        )
        for source in histories:
            for src_gap in source.get("gaps", ()) or ():
                prefixed = str(src_gap) if str(src_gap).startswith("history: ") else f"history: {src_gap}"
                if prefixed not in gaps:
                    gaps.append(prefixed)
            exact = (
                exact
                and source.get("binding") == "exact"
                and source.get("decision") in {None, "SUCCEEDED"}
            )
            signals_identity = source.get("ranking", {}).get("signals")
            if not signals_identity:
                source_id = source.get("source", {}).get("source_id", ".")
                gaps.append(f"history_hotspots_unavailable: {source_id} history decision {source.get('decision')}")
                exact = False
                continue
            available = True
            document = read_json(unit.job.run_root, signals_identity)
            if document.get("schema") != "appsec-review/source-history-signals/2":
                raise ValueError("accepted history signals use an unsupported SII schema")
            for scope, scores in {
                "files": {path: float(value["sii"]["score"]) for path, value in document.get("files", {}).items()
                          if value.get("sii")},
                "symbols": {(value["path"], int(value["start_byte"]), int(value["end_byte"])):
                            float(value["sii"]["score"])
                            for value in document.get("symbols", {}).values() if value.get("sii")},
            }.items():
                if values[scope].keys() & scores.keys():
                    raise ValueError("accepted history sources contain overlapping signal paths")
                values[scope].update(scores)
        if not available:
            return values, [*gaps, f"history_hotspots_unavailable: history decision {decision}"][:20], "UNAVAILABLE"
        if gaps:
            exact = False
        elif not exact and upstream_status not in {"SUCCEEDED", "COMPLETE", "COMPLETED"}:
            gaps.append(f"history: upstream status {upstream_status}")
        return values, bounded_gap_messages(gaps, 20), "EXACT" if exact else "PARTIAL"

    def score(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        facts = syntax_doc(unit)["files"]
        graph = read_json(unit.job.run_root, unit.output("extract.dependency_graph")["artifact"])
        semantic = read_json(unit.job.run_root, unit.output("extract.semantic_evidence")["artifact"])
        history, history_gaps, history_status = history_values(unit, settings)
        semgrep_by_file: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for item in semantic["semgrep_signals"]:
            semgrep_by_file[item["path"]].append(item)
        paths_by_file: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for item in semantic["semantic_paths"]:
            for end in {step["location"]["path"] for step in item["flow_steps"]}:
                paths_by_file[end].append(item)
        corroborated_sast = semantic.get("corroborated_sast") if isinstance(semantic.get("corroborated_sast"), Mapping) else {}
        corr_clusters_by_file: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for cl in corroborated_sast.get("clusters", ()) or ():
            if isinstance(cl, Mapping) and isinstance(cl.get("location"), Mapping) and cl["location"].get("path"):
                c_p = str(cl["location"]["path"]).strip().replace("\\", "/").lstrip("/")
                corr_clusters_by_file[c_p].append(cl)
        codeql_loci_by_file: dict[str, list[tuple[int, int]]] = defaultdict(list)
        for raw_locus in corroborated_sast.get("codeql_loci", ()) or ():
            if isinstance(raw_locus, list) and len(raw_locus) == 3:
                codeql_loci_by_file[str(raw_locus[0])].append((int(raw_locus[1]), int(raw_locus[2])))
        scored = str(settings["scored_threshold"])
        file_items: list[dict[str, Any]] = []
        function_items: list[dict[str, Any]] = []
        for path, record in sorted(facts.items()):
            coupling = graph["files"].get(path, {})
            semantic_gaps = file_coverage(semantic["codeql"], path, record["language"], record.get("build_unit_id"))
            coupling_gaps = coupling.get("coupling_gaps", [])
            if history_status in {"EXACT", "PARTIAL"}:
                hotspot = history["files"].get(path)
            else:
                hotspot = None
            inherited = {"afferent_coupling": coupling.get("afferent_coupling"),
                         "efferent_coupling": coupling.get("efferent_coupling"),
                         "instability": coupling.get("instability"), "history_hotspot": hotspot}
            deduped_file_semgrep = {
                (
                    corroborating_tool_family(str(sig.get("producer") or "semgrep")),
                    str(sig["category"]),
                    str(sig["rule_id"]),
                    int(sig["start_line"]),
                    int(sig["end_line"]),
                    sig.get("start_column"),
                    sig.get("end_column"),
                    sig.get("start_byte"),
                    sig.get("end_byte"),
                ): sig["category"]
                for sig in semgrep_by_file.get(path, ())
            }
            semgrep_counts = Counter(deduped_file_semgrep.values())
            file_paths = paths_by_file.get(path, [])
            file_raw_scanners: set[str] = set()
            for cl in corr_clusters_by_file.get(path, ()):
                file_raw_scanners.update(str(s) for s in (cl.get("corroborating_scanners") or ()) if str(s))
            for sig in semgrep_by_file.get(path, ()):
                file_raw_scanners.add(str(sig.get("producer") or "semgrep"))
            if file_paths or codeql_loci_by_file.get(path):
                file_raw_scanners.add("codeql")
            file_scanners_sorted = sorted(file_raw_scanners)
            file_families = list(independent_corroborating_families(file_scanners_sorted))
            features = {
                "cyclomatic": record["cyclomatic_max"], "cognitive": record["cognitive_max"],
                "complexity_density": record["complexity_density"],
                "share_above_threshold": record["share_above_threshold"].get(scored),
                "suppression_density": round(record["suppression_count"] / record["sloc"], 6) if record["sloc"] else None,
                **{name: int(record["signal_counts"].get(name, 0)) + semgrep_counts.get(name, 0)
                   for name in scoring.SIGNAL_FEATURES},
                "semantic_path": len(file_paths) if file_paths or not semantic_gaps else None, **inherited,
            }
            evidence = [*(item["signal_id"] for item in file_paths),
                        *(item["signal_id"] for item in record["signals"]),
                        *(item["signal_id"] for item in semgrep_by_file.get(path, ())),
                        *(item["signal_id"] for item in record["suppressions"])]
            file_items.append({"item_id": f"file:{path}", "scope": "file", "path": path, "name": path,
                               "generated": bool(record.get("generated")), **scope_fields(record),
                               **source_native(record),
                               "canonical_artifact_identity": record.get("canonical_artifact_identity"),
                               "language": record["language"], "component_id": record["component_id"],
                               "start_line": 1, "features": features, "evidence": list(dict.fromkeys(evidence)),
                               "corroborating_scanners": file_scanners_sorted,
                               "corroborating_tools": list(file_families),
                               "corroborating_tool_families": file_families,
                               "corroborating_family_count": len(file_families),
                               "corroborating_tool_count": len(file_families),
                               "multi_tool_corroborated": len(file_families) >= 2,
                               "coupling_lower_bound": coupling.get("coupling_lower_bound", False),
                               "semantic_path_lower_bound": bool(semantic_gaps),
                               "gaps": [*record["gaps"], *coupling_gaps, *semantic_gaps]})
            for item in record["units"]:
                function_id = item["function_id"]
                ownership_gaps = semantic["codeql"].get("function_gaps", {}).get(function_id, {})
                unit_semantic_gaps = [*semantic_gaps, *ownership_gaps.get("semantic_path", ())]
                signal_gaps = semantic["semgrep"].get("function_gaps", {}).get(function_id, {})
                semgrep_owned = [signal for signal in semgrep_by_file.get(path, ()) if signal["function_id"] == function_id]
                owned_paths = [value for value in file_paths
                               if function_id in value.get("flow_functions", ())]
                deduped_unit_semgrep = {
                    (
                        corroborating_tool_family(str(sig.get("producer") or "semgrep")),
                        str(sig["category"]),
                        str(sig["rule_id"]),
                        int(sig["start_line"]),
                        int(sig["end_line"]),
                        sig.get("start_column"),
                        sig.get("end_column"),
                        sig.get("start_byte"),
                        sig.get("end_byte"),
                    ): sig["category"]
                    for sig in semgrep_owned
                }
                unit_semgrep_counts = Counter(deduped_unit_semgrep.values())
                signal_counts = {
                    name: int(item["signal_counts"].get(name, 0)) + unit_semgrep_counts.get(name, 0)
                    for name in scoring.SIGNAL_FEATURES}
                fn_s = int(item["start_line"])
                fn_e = max(fn_s, int(item["end_line"]))
                fn_raw_scanners: set[str] = set()
                for cl in corr_clusters_by_file.get(path, ()):
                    cl_loc = cl.get("location") if isinstance(cl.get("location"), Mapping) else {}
                    cl_s = int(cl_loc.get("start_line") or cl_loc.get("line") or 1)
                    cl_e = max(cl_s, int(cl_loc.get("end_line") or cl_s))
                    if cl_s <= fn_e and cl_e >= fn_s:
                        fn_raw_scanners.update(str(s) for s in (cl.get("corroborating_scanners") or ()) if str(s))
                for sig in semgrep_owned:
                    fn_raw_scanners.add(str(sig.get("producer") or "semgrep"))
                if owned_paths or any(
                    q_s <= fn_e and q_e >= fn_s for q_s, q_e in codeql_loci_by_file.get(path, ())
                ):
                    fn_raw_scanners.add("codeql")
                fn_scanners_sorted = sorted(fn_raw_scanners)
                fn_families = list(independent_corroborating_families(fn_scanners_sorted))
                unit_features = {
                    "cyclomatic": item["cyclomatic"], "cognitive": item["cognitive"],
                    "complexity_density": item["complexity_density"],
                    "suppression_density": round(item["suppression_count"] / item["sloc"], 6) if item["sloc"] else None,
                    **{name: count if count or not signal_gaps.get(name) else None
                       for name, count in signal_counts.items()},
                    "semantic_path": len(owned_paths) if owned_paths or not unit_semantic_gaps else None, **inherited,
                }
                unit_features["history_hotspot"] = history["symbols"].get(
                    (path, int(item["start_byte"]), int(item["end_byte"]))) if history_status in {"EXACT", "PARTIAL"} else None
                links = [*(value["signal_id"] for value in owned_paths),
                         *(signal["signal_id"] for signal in record["signals"] if signal["function_id"] == function_id),
                         *(signal["signal_id"] for signal in semgrep_owned),
                         *(entry["signal_id"] for entry in record["suppressions"] if entry["function_id"] == function_id)]
                function_items.append({
                    "generated": bool(record.get("generated")), **scope_fields(record),
                    **source_native(record),
                    "canonical_artifact_identity": record.get("canonical_artifact_identity"),
                    "item_id": f"function:{function_id}", "scope": "function", "path": path, "function_id": function_id,
                    "name": item["qualified_name"], "language": record["language"], "component_id": record["component_id"],
                    "start_line": item["start_line"], "end_line": item["end_line"], "start_byte": item["start_byte"],
                    "end_byte": item["end_byte"], "start_column": item["start_column"], "end_column": item["end_column"],
                    "anonymous": item["anonymous"], "parent_function": item["parent_function"],
                    "features": unit_features, "evidence": list(dict.fromkeys(links)),
                    "corroborating_scanners": fn_scanners_sorted,
                    "corroborating_tools": list(fn_families),
                    "corroborating_tool_families": fn_families,
                    "corroborating_family_count": len(fn_families),
                    "corroborating_tool_count": len(fn_families),
                    "multi_tool_corroborated": len(fn_families) >= 2,
                    "metrics": {key: item[key] for key in (
                        "sloc", "cyclomatic_with_error_propagation", "cyclomatic_without_error_propagation",
                        "error_propagation", "decisions", "increments", "max_nesting", "recursive", "parse_error",
                        "unsupported_constructs", "custom_parsing", "state_mutation", "wrapper_surfaces")},
                    "coupling_lower_bound": coupling.get("coupling_lower_bound", False),
                    "semantic_path_lower_bound": bool(unit_semantic_gaps),
                    "gaps": [*(["parse_error"] if item["parse_error"] else []), *coupling_gaps,
                             *unit_semantic_gaps, *(gap for reasons in signal_gaps.values() for gap in reasons)],
                })
        weights = {key: float(value) for key, value in settings["priority_weights"].items()}
        population = str(settings["normalization_population"])
        ranked_files = scoring.rank(file_items, weights, scoring.FILE_FEATURES, population=population)
        ranked_functions = scoring.rank(function_items, weights, scoring.FUNCTION_FEATURES, population=population)
        dispositions = _resolve_source_dispositions(unit.job.run_root, settings)
        explicit_disp_cfg = settings.get("source_dispositions") is not None
        files = catalog_files(unit)
        ranked_files, ranked_functions, signals_doc = apply_composite_prioritization(
            unit.job.run_root,
            target_snapshot=unit.job.source_fingerprint,
            settings=settings,
            semantic_doc=semantic,
            ranked_files=ranked_files,
            ranked_functions=ranked_functions,
            is_first_party=lambda path: _path_is_first_party(
                path, files, dispositions, explicit_settings_dispositions=explicit_disp_cfg
            ),
        )
        signals_path = unit.job.output_file(PRIORITIZATION_DOCUMENTS, "prioritization-signals.json")
        atomic_json(signals_path, signals_doc)
        signals_jsonl_path = unit.job.output_file(PRIORITIZATION_SIGNALS, "prioritization-signals.jsonl")
        signal_lines = [
            canonical_json({"kind": item["scope"], "item_id": item["item_id"], "path": item["path"],
                            "rank": item["rank"], "score": item["score"], "raw_score": item["raw_score"],
                            "base_score": item.get("base_score"),
                            "score_identity": COMPOSITE_SCORE_IDENTITY,
                            "score_normalization": signals_doc["score_normalization"],
                            "features": item.get("features"), "composite_modifiers": item.get("composite_modifiers")})
            for item in (*ranked_files, *ranked_functions)
        ]
        atomic_bytes(signals_jsonl_path, b"".join(signal_lines))
        signals_artifact = _artifact(unit.job.run_root, signals_path)
        index = settings["index"]
        ceiling = int(index["max_indexed_items"])
        file_count = scoring.selection_size(len(ranked_files), fraction=float(index["file_top_fraction"]),
                                            count=int(index["file_top_count"]), ceiling=ceiling)
        function_count = scoring.selection_size(len(ranked_functions), fraction=float(index["function_top_fraction"]),
                                                count=int(index["function_top_count"]),
                                                ceiling=max(0, ceiling - file_count))
        gaps = list(history_gaps)
        document = {"schema": "appsec-review/review-prioritization-ranking/1", "identity": COMPOSITE_SCORE_IDENTITY,
                    "base_score_identity": scoring.SCORE_IDENTITY,
                    "score_normalization": signals_doc["score_normalization"],
                    "authority": "a high score means review first; it is never a vulnerability finding",
                    "weights": weights, "population": population, "history_status": history_status,
                    "engineering_sources": signals_doc["engineering_sources"],
                    "promoted_leads": signals_doc["promoted_leads"],
                    "hunt_queue": signals_doc["hunt_queue"],
                    "telemetry": signals_doc["telemetry"],
                    "sast_corroboration": {
                        "status": corroborated_sast.get("status", "UNAVAILABLE"),
                        "telemetry": dict(corroborated_sast.get("telemetry") or {}),
                        "multi_family_files": sum(1 for item in ranked_files if item.get("multi_tool_corroborated")),
                        "multi_family_functions": sum(1 for item in ranked_functions if item.get("multi_tool_corroborated")),
                    },
                    "selection": {"files": file_count, "functions": function_count},
                    "files": ranked_files, "functions": ranked_functions}
        return {"artifact": _write(unit, "priority.json", document),
                "signals_artifact": signals_artifact,
                "engineering_sources": signals_doc["engineering_sources"],
                "telemetry": signals_doc["telemetry"],
                "file_count": len(ranked_files),
                "function_count": len(ranked_functions), "selected_files": file_count,
                "selected_functions": function_count, "history_status": history_status, "gaps": gaps,
                "terminal_status": _status(gaps)}

    def _line_location(snapshot: str, data: bytes, path: str, sha256: str, start_line: int, end_line: int,
                       method: str, confidence: float, producer: Mapping[str, Any]) -> SourceLocation:
        offsets = [0, *(match.end() for match in re.finditer(b"\n", data))]
        start_line = max(1, min(start_line, len(offsets)))
        end_line = max(start_line, min(end_line, len(offsets)))
        end_byte = offsets[end_line] if end_line < len(offsets) else len(data)
        return SourceLocation(snapshot, path, sha256, offsets[start_line - 1], max(offsets[start_line - 1], end_byte),
                              start_line, end_line, 1, 1, producer, method, confidence)

    def index_priority(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        snapshot = unit.job.source_fingerprint
        syntax_output = unit.output("extract.syntax_metrics")
        ranking_output = unit.output("prioritize.score")
        graph_output = unit.output("extract.dependency_graph")
        semantic_output = unit.output("extract.semantic_evidence")
        facts = syntax_doc(unit)["files"]
        ranking = read_json(unit.job.run_root, ranking_output["artifact"])
        _validate_score_contract(ranking, settings)
        graph = read_json(unit.job.run_root, graph_output["artifact"])
        semantic = read_json(unit.job.run_root, semantic_output["artifact"])
        files = catalog_files(unit)
        selected_files = ranking["files"][:ranking["selection"]["files"]]
        selected_functions = ranking["functions"][:ranking["selection"]["functions"]]
        ranked_by_id = {item["item_id"]: item for item in (*ranking["files"], *ranking["functions"])}
        evidence_limit = int(settings["index"]["max_evidence_links_per_item"])
        evidence_records: dict[str, Mapping[str, Any]] = {}
        for record in facts.values():
            for item in [*record["signals"], *record["suppressions"]]:
                evidence_records[item["signal_id"]] = item
        for item in semantic["semgrep_signals"]:
            evidence_records[item["signal_id"]] = item
        for item in semantic["semantic_paths"]:
            evidence_records[item["signal_id"]] = item
        dispositions = _resolve_source_dispositions(unit.job.run_root, settings)
        explicit_disp_cfg = settings.get("source_dispositions") is not None
        fingerprint = index_fingerprint(
            name="priority", target_snapshot=snapshot,
            producer_artifacts=[
                *(value["artifact"] for value in (syntax_output, graph_output, semantic_output, ranking_output)),
                *([ranking_output["signals_artifact"]] if "signals_artifact" in ranking_output else []),
            ],
            tool_identity={"job": JOB_ID, "score": COMPOSITE_SCORE_IDENTITY, "rules": RULES_IDENTITY,
                           "routing": "priority-routing/1", "checkpoint": "priority-index-checkpoint/1",
                           "score_normalization": ranking["score_normalization"],
                           "source_dispositions": (dispositions or SourceDispositions()).record(),
                           "config": hashlib.sha256(canonical_json(dict(settings))).hexdigest()},
            parser_identity="tree-sitter-accepted-shards", normalizer_identity=MAPPING_IDENTITY + "+" + POLICY_IDENTITY,
            mapping_identity=GRAPH_IDENTITY)
        path = unit.job.output_file(PRIORITY_ITEMS, f"{fingerprint}.sqlite")
        # Upstream units declared their own gaps already; this unit declares only its own and carries the
        # merged list as ``aggregated_gaps`` so the job outcome holds one gap record per distinct reason.
        upstream_gaps = sorted(set([*syntax_output["gaps"], *graph_output["gaps"], *semantic_output["gaps"],
                                    *ranking_output["gaps"]]))
        gaps: list[str] = []
        data_cache: dict[str, bytes] = {}

        def data_of(file_path: str) -> bytes:
            if file_path not in data_cache:
                data_cache[file_path] = _target_bytes(unit, file_path, files[file_path]["sha256"], files[file_path])
            return data_cache[file_path]

        builder = IndexBuilder(path, name="priority", fingerprint=fingerprint, target_snapshot=snapshot,
                               shard_id=SHARD_ID)
        entity_ids: dict[str, str] = {}
        evidence_ids: dict[str, str] = {}

        def evidence_entity(signal_id: str) -> str | None:
            if signal_id in evidence_ids:
                return evidence_ids[signal_id]
            record = evidence_records.get(signal_id)
            if record is None:
                return None
            identity = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, snapshot, {"signal_id": signal_id})
            if record.get("category") == "semantic_path":
                sink = record["sink"]
                location = _line_location(snapshot, data_of(sink["path"]), sink["path"], files[sink["path"]]["sha256"],
                                          int(sink["start_line"]), int(sink["end_line"]), "codeql-sarif-flow-step",
                                          1.0, {"producer": "codeql", "role": "sink", **source_native(files[sink["path"]])})
                text = (f"semantic_path {record['rule_id']} {record['source']['path']}:{record['source']['start_line']}"
                        f" -> {sink['path']}:{sink['start_line']} steps {record['steps']}")
            elif record.get("producer") == "semgrep":
                location = _line_location(snapshot, data_of(record["path"]), record["path"],
                                          files[record["path"]]["sha256"], int(record["start_line"]),
                                          int(record["end_line"]), "semgrep-line-location", 0.9,
                                          {"producer": "semgrep", "rule_id": record["rule_id"],
                                           **source_native(files[record["path"]])})
                text = f"{record['category']} {record['surface']} {record['rule_id']} semgrep"
            else:
                location = SourceLocation(snapshot, record["path"], record["file_sha256"], int(record["start_byte"]),
                                          int(record["end_byte"]), int(record["start_line"]), int(record["end_line"]),
                                          int(record["start_column"]), int(record["end_column"]),
                                          {"producer": "tree-sitter", "rule_id": record["rule_id"],
                                           **source_native(files[record["path"]])},
                                          "tree-sitter-byte-and-point-exact", 1.0)
                kind = "suppression " + str(record.get("tool")) if signal_id.startswith("sup-") else record["surface"]
                text = f"{record['category']} {kind} {record['rule_id']} {record.get('basis')}"
            payload = {**record, "authority": "review lead; not a finding"}
            builder.add_entity(EntityRecord(identity, signal_id, str(record.get("rule_id")), text, payload, location))
            evidence_ids[signal_id] = identity.value
            if record.get("category") == "semantic_path":
                previous = None
                for step in record["flow_steps"]:
                    point = step["location"]
                    step_identity = LogicalIdentity.derive(EntityKind.REVIEW_FLOW_STEP, snapshot, {
                        "path_id": signal_id, "ordinal": step["ordinal"], "source": point,
                    })
                    step_location = _line_location(
                        snapshot, data_of(point["path"]), point["path"], files[point["path"]]["sha256"],
                        int(point["start_line"]), int(point["end_line"]), "codeql-sarif-flow-step", 1.0,
                        {"producer": "codeql", "path_id": signal_id, "ordinal": step["ordinal"],
                         **source_native(files[point["path"]])})
                    step_text = (f"flow step {step['ordinal']} of {signal_id} "
                                 f"{point['path']}:{point['start_line']} {step['message']}")
                    builder.add_entity(EntityRecord(step_identity, f"{signal_id}:{step['ordinal']}",
                                                    f"flow step {step['ordinal']}", step_text,
                                                    {"path_id": signal_id, "ordinal": step["ordinal"],
                                                     "message": step["message"], "producer": "codeql",
                                                     "basis": "verified_semantic_path"}, step_location))
                    builder.add_relation(RelationRecord(RelationKind.CONTAINS, identity.value,
                                                        step_identity.value, True, 1.0))
                    if previous is not None:
                        builder.add_relation(RelationRecord(RelationKind.FLOWS_TO, previous,
                                                            step_identity.value, True, 1.0,
                                                            payload={"path_id": signal_id}))
                    previous = step_identity.value
            return identity.value

        for item in [*selected_files, *selected_functions]:
            identity = LogicalIdentity.derive(EntityKind.PRIORITY_ITEM, snapshot, {"item_id": item["item_id"]})
            entity_ids[item["item_id"]] = identity.value
            record = facts[item["path"]]
            if item["scope"] == "function":
                location = SourceLocation(snapshot, item["path"], record["sha256"], int(item["start_byte"]),
                                          int(item["end_byte"]), int(item["start_line"]), int(item["end_line"]),
                                          int(item["start_column"]), int(item["end_column"]),
                                          {"producer": "tree-sitter", "function_id": item["function_id"],
                                           **source_native(files[item["path"]])},
                                          "tree-sitter-byte-and-point-exact", 1.0)
            else:
                location = SourceLocation(snapshot, item["path"], record["sha256"], 0, int(record["size_bytes"]), 1,
                                          max(1, int(record["line_count"])), 1, 1, {"producer": "tree-sitter",
                                                                                    "scope": "file",
                                                                                    **source_native(files[item["path"]])},
                                          "tree-sitter-file-span", 1.0)
            top = sorted(item["percentiles"].items(), key=lambda pair: (-pair[1], pair[0]))[:5]
            text = (f"review priority {item['scope']} rank {item['rank']} score {item['score']} {item['language']} "
                    f"{item['name']} top features " + " ".join(f"{name}={item['features'][name]}" for name, _ in top))
            linked = item["evidence"][:evidence_limit]
            payload = {**item, "evidence": linked, "evidence_truncated": max(0, len(item["evidence"]) - evidence_limit),
                       "score_identity": ranking["identity"], "base_score_identity": scoring.SCORE_IDENTITY,
                       "score_normalization": ranking["score_normalization"], "weights": ranking["weights"],
                       "population": ranking["population"],
                       "authority": "review-first ordering; never a vulnerability finding"}
            builder.add_entity(EntityRecord(identity, item["item_id"], item["name"], text, payload, location))
            for signal_id in linked:
                target = evidence_entity(signal_id)
                if target is not None:
                    builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value, target, True, 1.0))
        for item in selected_functions:
            parent = entity_ids.get(f"file:{item['path']}")
            if parent is not None:
                builder.add_relation(RelationRecord(RelationKind.CONTAINS, parent, entity_ids[item["item_id"]],
                                                    True, 1.0))
        # Routing populations are bounded by their producers/extraction, not by the selected
        # priority-item prefix. Package assembly applies its own configured context/hunt limits.
        producer_pins: dict[str, dict[str, str]] = {}
        for routing_kind, records in (("promoted_lead", ranking["promoted_leads"]),
                                      ("hunt_candidate", ranking["hunt_queue"])):
            for ordinal, item in enumerate(records):
                routing_id = item["lead_id"] if routing_kind == "promoted_lead" else item["item_id"]
                identity = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, snapshot, {
                    "routing_kind": routing_kind, "routing_id": routing_id})
                file_path = item.get("path")
                location = None
                if file_path in files:
                    location = _line_location(
                        snapshot, data_of(file_path), file_path, files[file_path]["sha256"],
                        int(item.get("start_line") or 1), int(item.get("end_line") or item.get("start_line") or 1),
                        "priority-routing-source-span", 1.0,
                        {"producer": JOB_ID, **source_native(files[file_path])})
                else:
                    gaps.append(f"{routing_kind}:{routing_id}: source_location_unavailable")
                payload = {
                    **item, "routing_kind": routing_kind, "routing_ordinal": ordinal,
                    "authority": "provisional_navigation_lead",
                    "run_id": unit.job.run_id, "target_snapshot": snapshot,
                    "source_artifact": ranking_output["artifact"],
                    "score_identity": ranking["identity"], "score_normalization": ranking["score_normalization"],
                }
                if routing_kind == "promoted_lead":
                    producer = item["producer"]
                    if producer not in producer_pins:
                        handoff, digest = accepted_handoff(unit.job.run_root, producer)
                        producer_pins[producer] = {
                            "handoff_sha256": digest,
                            "attempt_id": str(handoff.get("attempt_id") or ""),
                            "target_snapshot": handoff.get("target_snapshot") or handoff.get("source_fingerprint"),
                            "producer": producer,
                        }
                    payload["upstream"] = producer_pins[producer]
                if routing_kind == "hunt_candidate":
                    ranked = ranked_by_id[item["item_id"]]
                    payload.update({key: ranked[key] for key in (
                        "start_byte", "end_byte", "start_column", "end_column") if key in ranked})
                    payload["gaps"] = ranked["gaps"]
                    payload["semantic_path_lower_bound"] = ranked["semantic_path_lower_bound"]
                builder.add_entity(EntityRecord(
                    identity, f"{routing_kind}:{routing_id}", str(item.get("name") or item.get("rule_id")),
                    f"{routing_kind} {routing_id} {item.get('summary') or item.get('hunt_priority_reason')}",
                    payload, location))
        selected_paths = {item["path"] for item in [*selected_files, *selected_functions]}
        context_ids: dict[str, str] = {}
        graph_neighbor_limit = int(settings["index"]["max_graph_neighbors"])

        def file_node(file_path: str) -> str | None:
            selected = entity_ids.get(f"file:{file_path}")
            if selected is not None:
                return selected
            if file_path in context_ids:
                return context_ids[file_path]
            if len(context_ids) >= graph_neighbor_limit:
                return None
            info = files[file_path]
            file_bytes = data_of(file_path)
            utf_16 = utf_16_text(file_bytes)
            identity = LogicalIdentity.derive(EntityKind.REVIEW_CONTEXT_FILE, snapshot, {"path": file_path})
            location = SourceLocation(snapshot, file_path, info["sha256"], 0, len(file_bytes), 1,
                                      max(1, len((utf_16.text if utf_16 else file_bytes).splitlines())), 1, 1,
                                      {"producer": "accepted-source", "scope": "dependency-context",
                                       **source_native(info)},
                                      "accepted-file-span", 1.0)
            builder.add_entity(EntityRecord(identity, file_path, file_path,
                                            f"dependency context {file_path}",
                                            {"path": file_path, "scope": "dependency-context",
                                             **scope_fields(info), **source_native(info),
                                             "authority": "graph context; not a vulnerability finding"}, location))
            context_ids[file_path] = identity.value
            return identity.value

        indexed_edges: set[tuple[str, str]] = set()
        for edge in sorted(graph["edges"], key=lambda item: (item["from"], item["to"],
                                                           -float(item["confidence"]), item["line"])):
            if edge["from"] not in selected_paths and edge["to"] not in selected_paths:
                continue
            if (not _path_is_first_party(edge["from"], files, dispositions, explicit_settings_dispositions=explicit_disp_cfg)
                    or not _path_is_first_party(edge["to"], files, dispositions, explicit_settings_dispositions=explicit_disp_cfg)):
                continue
            edge_key = (edge["from"], edge["to"])
            if edge_key in indexed_edges:
                continue
            left, right = file_node(edge["from"]), file_node(edge["to"])
            if left is None or right is None:
                gaps.append("dependency_graph_context_bound_reached")
                continue
            exact = float(edge["confidence"]) >= 1.0
            builder.add_relation(RelationRecord(
                RelationKind.DEPENDS_ON, left, right, exact, float(edge["confidence"]),
                None if exact else f"import resolved by {edge['method']}",
                {"method": edge["method"], "line": edge["line"]}))
            indexed_edges.add(edge_key)
        for item in selected_functions:
            if f"file:{item['path']}" not in entity_ids and item["path"] in context_ids:
                builder.add_relation(RelationRecord(RelationKind.CONTAINS, context_ids[item["path"]],
                                                    entity_ids[item["item_id"]], True, 1.0))
        gaps = list(dict.fromkeys(gaps))
        syntax_gaps = [gap for gap in syntax_output["gaps"]]
        builder.add_coverage("complexity", "partial" if syntax_gaps else "complete",
                             "; ".join(bounded_gap_messages(syntax_gaps, 20)) or None)
        builder.add_coverage("dependency-graph", "partial" if graph_output["gaps"] else "complete",
                             "; ".join(graph_output["gaps"][:20]) or None)
        semgrep_status = semantic_output["semgrep_status"]
        builder.add_coverage("semgrep-review-signals", "complete" if semgrep_status == "SUCCEEDED" else
                             "partial" if semgrep_status == "PARTIAL" else "unavailable",
                             "; ".join(semantic["semgrep"].get("gaps", [])[:10]) or None)
        codeql_status = semantic_output["codeql_status"]
        builder.add_coverage("codeql-semantic-paths", "complete" if codeql_status == "SUCCEEDED" else
                             "partial" if codeql_status == "PARTIAL" else "unavailable",
                             "; ".join(semantic["codeql"].get("gaps", [])[:10]) or None)
        history_status = ranking_output["history_status"]
        history_coverage = (
            "complete" if history_status == "EXACT" and not ranking_output["gaps"] else
            "partial" if history_status in {"EXACT", "PARTIAL"} else
            "unavailable"
        )
        builder.add_coverage("history-hotspots", history_coverage,
                             "; ".join(ranking_output["gaps"][:10]) or history_status)
        builder.add_coverage("prioritization", "partial" if gaps or upstream_gaps else "complete",
                             f"indexed {len(selected_files)} of {len(ranking['files'])} files and "
                             f"{len(selected_functions)} of {len(ranking['functions'])} functions")
        builder.add_coverage("priority-index-local-gaps", "partial" if gaps else "complete",
                             canonical_json(gaps).decode("utf-8"))
        builder.build()
        aggregated = list(dict.fromkeys([*upstream_gaps, *gaps]))
        identity = IndexIdentity("priority", "appsec-review/retrieval-index/2", file_sha256(path), fingerprint,
                                 _rel(unit.job.run_root, path), {"job": JOB_ID, "unit": unit.unit_id},
                                 tuple(aggregated), SHARD_ID)
        upstream_path, upstream_sha = resolve_context_manifest(unit.job)
        upstream, _ = load_verified_manifest(unit.job.run_root, upstream_path, upstream_sha)
        base = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))}) for item in upstream["indexes"]
                if item.get("producer", {}).get("job") != JOB_ID]
        manifest_path = unit.job.output_file(
            PRIORITIZATION_DOCUMENTS, f"review-prioritization-{unit.job.attempt_id}.json"
        )
        write_manifest(manifest_path, run_id=unit.job.run_id, target_snapshot=snapshot,
                       target_root=(unit.job.target_root or Path()).resolve(), indexes=[*base, identity],
                       upstream_manifests=({"path": _rel(unit.job.run_root, upstream_path), "sha256": upstream_sha},))
        load_verified_manifest(unit.job.run_root, manifest_path, file_sha256(manifest_path))
        return {"index_identity": asdict(identity), "shard_artifact": _artifact(unit.job.run_root, path),
                "manifest": _artifact(unit.job.run_root, manifest_path),
                "gaps": gaps, "aggregated_gaps": aggregated, "terminal_status": _status(gaps)}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        loaded = unit.output("load.accepted_inputs")
        syntax_output = unit.output("extract.syntax_metrics")
        semantic_output = unit.output("extract.semantic_evidence")
        ranking_output = unit.output("prioritize.score")
        indexed = unit.output("publish.index_priority")
        syntax = syntax_doc(unit)
        ranking = read_json(unit.job.run_root, ranking_output["artifact"])
        _validate_score_contract(ranking, settings)

        def summary(item: Mapping[str, Any]) -> dict[str, Any]:
            base = {key: item.get(key) for key in ("item_id", "scope", "path", "function_id", "name", "language",
                                                   "start_line", "rank", "score", "base_score", "raw_score",
                                                   "score_identity", "score_normalization",
                                                   "feature_coverage",
                                                   "missing_features", "composite_modifiers")}
            if item.get("hunt_priority_reason"):
                base["hunt_priority_reason"] = item["hunt_priority_reason"]
            if item.get("corroborating_scanners") or item.get("corroborating_tool_families"):
                fams = list(item.get("corroborating_tool_families") or ())
                fam_count = int(
                    item.get("corroborating_family_count")
                    if item.get("corroborating_family_count") is not None
                    else len(fams)
                )
                base["corroborating_scanners"] = list(item.get("corroborating_scanners") or ())
                base["corroborating_tools"] = list(item.get("corroborating_tools") or fams)
                base["corroborating_tool_families"] = fams
                base["corroborating_family_count"] = fam_count
                base["corroborating_tool_count"] = int(
                    item.get("corroborating_tool_count")
                    if item.get("corroborating_tool_count") is not None
                    else fam_count
                )
                base["multi_tool_corroborated"] = bool(item.get("multi_tool_corroborated"))
            return base

        # The index unit declared its own gaps; this unit has none of its own and carries the aggregate.
        gaps: list[str] = []
        aggregated = list(indexed["aggregated_gaps"])
        telemetry = dict(ranking.get("telemetry") or ranking_output.get("telemetry") or {
            "leads_promoted_ci": 0,
            "leads_promoted_artifact": 0,
            "leads_promoted_sca_reachable": 0,
            "sast_silence_hunt_units": 0,
            "composite_boosted_units": 0,
        })
        signals_artifact = ranking_output.get("signals_artifact")
        artifacts_map: dict[str, Any] = {
            "syntax": syntax_output["artifact"],
            "dependency_graph": unit.output("extract.dependency_graph")["artifact"],
            "semantic": semantic_output["artifact"],
            "ranking": ranking_output["artifact"],
        }
        if signals_artifact is not None:
            artifacts_map["prioritization_signals"] = signals_artifact
        document = {
            "schema": SCHEMA, "target_snapshot": unit.job.source_fingerprint,
            "authority": "metrics and signals prioritize review; a high score means review first and is never a "
                         "vulnerability finding; missing coverage is a named gap, never a clean result",
            "identities": {"cyclomatic": CYCLOMATIC_IDENTITY, "cognitive": COGNITIVE_IDENTITY,
                           "cognitive_deviations": list(COGNITIVE_DEVIATIONS), "import_graph": GRAPH_IDENTITY,
                           "rules": RULES_IDENTITY, "language_map": MAPPING_IDENTITY, "score": COMPOSITE_SCORE_IDENTITY,
                           "base_score": scoring.SCORE_IDENTITY,
                           "prioritization_signals": PRIORITIZATION_SIGNALS_SCHEMA},
            "score_normalization": ranking["score_normalization"],
            "inputs": {"catalog_handoff_sha256": loaded["inputs"]["catalog_handoff_sha256"],
                       "tree_sitter_handoff_sha256": loaded["inputs"]["tree_sitter_handoff_sha256"],
                       "optional": loaded["optional"]},
            "sources": {"tree_sitter": syntax_output["terminal_status"], "semgrep": semantic_output["semgrep_status"],
                        "codeql": semantic_output["codeql_status"], "history": ranking_output["history_status"]},
            "engineering_sources": dict(ranking.get("engineering_sources") or {}),
            "settings": {"cyclomatic_thresholds": settings["cyclomatic_thresholds"],
                         "scored_threshold": settings["scored_threshold"],
                         "count_error_propagation": settings["count_error_propagation"],
                         "normalization_population": settings["normalization_population"],
                         "weights": ranking["weights"],
                         "composite_weights": CompositePrioritizationSettings.from_settings(settings).weights_dict(),
                         "index": dict(settings["index"])},
            "summary": {"file_count": ranking_output["file_count"], "function_count": ranking_output["function_count"],
                        "indexed_files": ranking_output["selected_files"],
                        "indexed_functions": ranking_output["selected_functions"],
                        "by_language": syntax["by_language"]},
            "top_files": [summary(item) for item in ranking["files"][:ranking["selection"]["files"]]],
            "top_functions": [summary(item) for item in ranking["functions"][:ranking["selection"]["functions"]]],
            "promoted_leads": list(ranking.get("promoted_leads") or ()),
            "hunt_queue": list(ranking.get("hunt_queue") or ()),
            "telemetry": telemetry,
            "artifacts": artifacts_map,
            "gaps": gaps, "aggregated_gaps": aggregated, "index_manifest": indexed["manifest"],
        }
        artifact = _write(unit, "review-prioritization.json", document)
        unit.job.events.write(
            "REVIEW_PRIORITIZATION_COMPLETED",
            file_count=ranking_output["file_count"],
            function_count=ranking_output["function_count"],
            gap_count=len(aggregated),
            **telemetry,
        )
        from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

        safe_refresh_run_issue_trackers(
            unit.job.run_root,
            repository_root=unit.job.repository_root,
            stage_hint="review_prioritization",
        )
        pub_out: dict[str, Any] = {
            "schema": SCHEMA, "artifact": artifact, "index_manifest": indexed["manifest"],
            "item_count": ranking_output["file_count"] + ranking_output["function_count"],
            "telemetry": telemetry,
            "gaps": gaps, "aggregated_gaps": aggregated, "terminal_status": _status(gaps),
        }
        if signals_artifact is not None:
            pub_out["prioritization_signals_artifact"] = signals_artifact
        return pub_out

    units = (
        Unit("load.accepted_inputs", load),
        Unit("extract.syntax_metrics", syntax_metrics, ("load.accepted_inputs",)),
        Unit("extract.dependency_graph", dependency_graph, ("extract.syntax_metrics",)),
        Unit("extract.semantic_evidence", semantic_evidence, ("extract.syntax_metrics",)),
        Unit("prioritize.score", score, ("extract.dependency_graph", "extract.semantic_evidence")),
        Unit("publish.index_priority", index_priority, ("prioritize.score",)),
        Unit("publish.publish_handoff", publish, ("publish.index_priority",)),
    )
    return Job(
        JOB_ID,
        "review_prioritization",
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=SCHEDULE_AFTER,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.CHECKOUT,
        always_execute=False,
        propagate_handoff=True,
        input_validators=(_validate,),
        schema_identity=SCHEMA,
        units=units,
        stop_on_fault=True,
    )


def load_accepted_prioritization(run_root: Path) -> Mapping[str, Any] | None:
    """Return the accepted prioritization document, or ``None`` when the job has not run."""
    resolved_root = Path(run_root)
    for item in resolve_artifact_inputs(resolved_root, PRIORITIZATION_DOCUMENTS):
        if item.path.name == "review-prioritization.json":
            document = item.read_json()
            if not isinstance(document, Mapping) or document.get("schema") != SCHEMA:
                raise ValueError("accepted review prioritization schema is unsupported")
            handoff_sha = (
                accepted_handoff(resolved_root, JOB_ID)[1]
                if has_handoff(resolved_root, JOB_ID)
                else file_sha256(item.path)
            )
            return {**document, "handoff_sha256": handoff_sha}
    if not has_handoff(resolved_root, JOB_ID):
        return None
    handoff, handoff_sha = accepted_handoff(resolved_root, JOB_ID)
    pub_out = handoff.get("outputs", {}).get("publish.publish_handoff")
    if not isinstance(pub_out, Mapping) or not isinstance(pub_out.get("artifact"), Mapping):
        return None
    document = read_json(resolved_root, pub_out["artifact"])
    if document.get("schema") != SCHEMA:
        raise ValueError("accepted review prioritization schema is unsupported")
    return {**document, "handoff_sha256": handoff_sha}
