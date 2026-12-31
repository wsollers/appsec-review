"""The source context a job can open: which artifacts belong to it, and the retrieval core over them.

It is apart from ``accepted_review`` because the Lean jobs need only this. Their code keys cover all
they import, and ``accepted_review`` leads to the review and reporting jobs.
"""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping

from appsec_review.jobs import artifacts as A, bound_artifacts
from appsec_review.runtime.artifacts import Artifact

if TYPE_CHECKING:
    from appsec_review.retrieval.core import RetrievalCore

SOURCE_CONTEXT_ARTIFACTS: tuple[Artifact, ...] = (
    A.ARTIFACT_CATALOG,
    A.ARCHIVE_MEMBERS,
    A.ARTIFACT_RELATIONSHIPS,
    A.ARTIFACT_INDEX_SUMMARY,
    A.ARTIFACT_SECURITY_OBSERVATIONS,
    A.BINARY_FUNCTIONS,
    A.BINARY_PSEUDO_C,
    A.BINARY_EVIDENCE_SUMMARY,
    A.CBMC_PLAN,
    A.CBMC_RESULTS,
    A.CBMC_COVERAGE,
    A.CBMC_SUMMARY,
    A.CBMC_RAW,
    A.ESBMC_PLAN,
    A.ESBMC_RESULTS,
    A.ESBMC_COVERAGE,
    A.ESBMC_SUMMARY,
    A.ESBMC_RAW,
    A.CHANGE_CONTEXT,
    A.CHANGE_CONTEXT_DOCUMENTS,
    A.CHANGE_OPERATOR_EXPORTS,
    A.CI_OBSERVATIONS,
    A.CI_FINDINGS,
    A.CI_DOCUMENTS,
    A.CLANG_STATIC_OBSERVATIONS,
    A.CLANG_STATIC_SCOPE_COVERAGE,
    A.CODE_GRAPH_FACTS,
    A.ALTERNATE_CPG_INDEX,
    A.CODEQL_PREDECESSOR_IMPORT,
    A.CODEQL_GRAPH_EXPORT,
    A.CODEQL_OBSERVATIONS,
    A.CODEQL_PLAN_AND_SUMMARY,
    A.CPG_GRAPH_COVERAGE,
    A.CPG_SCOPE_COVERAGE,
    A.CPP_BUILD_GRAPH,
    A.CLANG_AST,
    A.LLVM_IR,
    A.INFER_OBSERVATIONS,
    A.CPP_BINARY_SYMBOLS,
    A.CPP_BLOCKED_BRANCHES,
    A.CLANGD_SYMBOLS,
    A.CLANGD_COVERAGE,
    A.NORMALIZED_SYMBOLS,
    A.SYMBOL_COVERAGE,
    A.NATIVE_ADVISORY_OBSERVATIONS,
    A.LIBRARY_REACHABILITY_OBSERVATIONS,
    A.DEPENDENCY_CONTEXT,
    A.DEPENDENCY_HANDOFF,
    A.STATIC_TOOL_OBSERVATIONS,
    A.LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    A.BUILD_ACTIONS,
    A.JVM_BUILD_ACTIONS,
    A.LANGUAGE_BUILD_RECEIPTS,
    A.BUILD_WORKSPACES,
    A.BUILD_SECURITY,
    A.BUILD_SECURITY_DOCUMENTS,
    A.PROFILE_DATA,
    A.PROFILE_DATA_HANDOFF,
    A.ACCEPTED_INPUT_SUMMARY,
    A.CROSS_DOMAIN_LINKS,
    A.PRECOMPUTED_PRODUCTS,
    A.REVIEW_INDEX_MANIFEST,
    A.VALIDATION_SNAPSHOT,
    A.PRIORITY_ITEMS,
    A.PRIORITIZATION_DOCUMENTS,
    A.TAG_ASSIGNMENTS,
    A.TAGGING_DOCUMENTS,
    A.HISTORY_SIGNALS,
    A.HISTORY_DOCUMENTS,
    A.SVF_ALIAS_SETS,
    A.SVF_ALIAS_SCOPE_COVERAGE,
    A.PLANNING_FEEDBACK_CACHE,
    A.ANALYSIS_PLAN,
    A.ANALYSIS_PLAN_DOCUMENTS,
    A.TARGET_ARTIFACT_INPUTS,
    A.SOURCE_FILES,
    A.DECLARATION_SYMBOLS,
    A.COMPONENTS,
    A.TARGET_DOCUMENTS,
    A.BUILD_UNITS,
    A.CATALOG_DOCUMENTS,
    A.TEST_COVERAGE,
    A.TEST_COVERAGE_HANDOFF,
    A.GENERATED_DFD,
    A.GENERATED_THREAT_MODEL,
    A.GENERATED_MODEL_EVIDENCE,
    A.GENERATED_MODEL_VIEWS,
    A.GENERATED_TM7,
    A.GENERATED_OTM,
    A.GENERATED_THREAT_SARIF,
    A.THREAT_MODEL_DOCUMENTS,
    A.THREAT_MODEL_OBSERVATIONS,
    A.TREE_SITTER_AST,
    A.TREE_SITTER_COVERAGE,
    A.TREE_SITTER_NODE_SHARDS,
    A.GENERATED_SOURCE_BACKING,
)


def dedup_artifacts(*artifacts: Artifact) -> tuple[Artifact, ...]:
    """Return ``artifacts`` in first-seen order without duplicate ``(job, name)`` pairs."""
    seen: set[tuple[str, str]] = set()
    ordered: list[Artifact] = []
    for item in artifacts:
        key = (item.job, item.name)
        if key not in seen:
            seen.add(key)
            ordered.append(item)
    return tuple(ordered)


def open_source_context_core(
    run_root: Path,
    manifest: Mapping[str, Any] | Path | None = None,
    *,
    limits: Any | None = None,
) -> RetrievalCore:
    """Open the bounded source-context RetrievalCore against the verified manifest."""
    if limits is None:
        return bound_artifacts.source_context_core(run_root, manifest)
    return bound_artifacts.source_context_core(run_root, manifest, limits=limits)
