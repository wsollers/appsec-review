"""Admission of a normal graph's publication prefix, without rewriting producer settings."""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Mapping

if TYPE_CHECKING:
    from .loader import JobConfig


COLLECTION_GRAPH = "wave1_collection"
PUBLICATION_JOB = "job_review_data_indexing"
SUPPORTED_PRODUCERS = frozenset({
    "job_model_connectivity", "job_image_pin_verification", "job_target_acquisition",
    "job_review_intake", "job_target_catalog", "job_target_analysis_plan", PUBLICATION_JOB,
    "job_source_history_analysis", "job_change_context_analysis", "job_build_environment_analysis",
    "job_ci_configuration_analysis", "job_tree_sitter_ast", "job_evidence_collection",
    "job_binary_evidence_indexing", "job_project_build", "job_language_build", "job_artifact_indexing",
    "job_debug_symbol_indexing", "job_test_coverage", "job_profile_data", "job_artifact_security_analysis",
    "job_cpp_compiled_analysis", "job_dependency_intelligence", "job_clang_static_analysis",
    "job_cpp_symbol_index", "job_post_build_security_assessment", "job_codeql_analysis",
    "job_sanitizer_build", "job_review_prioritization", "job_code_graph_index", "job_security_tagging",
    "job_owasp_control_assessment", "job_threat_model_generation", "job_threat_model_report",
    "job_cpg_analysis", "job_svf_alias_analysis", "job_library_reachability", "job_memory_introspection",
    "job_program_reachability", "job_linked_binary_index", "job_input_route_index",
})


class CollectionUnavailable(ValueError):
    """The full graph is valid, but its exact publication prefix is not admitted for collection."""


def publication_prefix(graph: Mapping[str, tuple[str, ...]], jobs: Mapping[str, JobConfig]) -> dict[str, tuple[str, ...]]:
    from appsec_review.orchestration.topology import upstream_closure

    if PUBLICATION_JOB not in graph:
        raise CollectionUnavailable(f"collection requires an enabled {PUBLICATION_JOB}")
    # Its traces are analysis seeded by scanner findings, not gathered evidence, so collection leaves it out.
    graph = {name: tuple(parent for parent in parents if parent != "job_esbmc_analysis")
             for name, parents in graph.items() if name != "job_esbmc_analysis"}
    selected = {PUBLICATION_JOB, *upstream_closure(PUBLICATION_JOB, graph, set(graph))}
    if "job_cbmc_analysis" in selected:
        raise CollectionUnavailable("collection does not admit job_cbmc_analysis: scanner-seeded counterexample traces")
    if unsupported := selected - SUPPORTED_PRODUCERS:
        raise CollectionUnavailable(f"collection does not admit upstream dispatch: {sorted(unsupported)}")
    if overrides := sorted(name for name in selected if jobs[name].development is not None):
        raise CollectionUnavailable(f"collection refuses development input overrides: {overrides}")
    if "job_owasp_control_assessment" in selected and jobs["job_owasp_control_assessment"].settings["dynamic_authorized"]:
        raise CollectionUnavailable("collection refuses dynamically authorized OWASP assessment")
    if "job_language_build" in selected and (
        "job_build_iteration" not in jobs or not jobs["job_build_iteration"].settings.get("enabled", True)
    ):
        raise CollectionUnavailable("collection requires the registered internal build iteration for language builds")
    return {name: parents for name, parents in graph.items() if name in selected}


def check_collection_binding(root: Path, collection_only: bool, config_sha: str) -> None:
    manifest = root / "data/configuration/manifest.json"
    if manifest.exists():
        frozen = json.loads(manifest.read_bytes())
        mode = frozen.get("selection", {}).get("collection_only", False)
        if mode is not collection_only or (mode and frozen["resolved_sha256"] != config_sha):
            raise ValueError("collection mode and its configuration cannot change within a run")
