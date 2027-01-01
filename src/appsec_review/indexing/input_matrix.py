"""Machine-readable input-source matrix from ``docs/architecture/indexing-and-query-reuse.md``.

Reconciliation compares this matrix with the resolved registry/configuration and the run's actual
inventory rows. The matrix is a review check, not an allowlist: the dataset audit still enforces
every configured step. ``runtime`` names a non-job producer (the runtime itself or a future
inference/publication lane); ``planned:<job>`` names a producer that is not built or not yet
registered. Once ``<job>`` is registered, reconciliation treats it as that job, so a planned
producer needs no matrix change when it lands.

Code-graph facts are not precomputed query sets: the retired graph set names never appear in the
query-set column. The ``graph`` index is accounted by the ``code_graph`` lane of the language and
build-unit matrices instead.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping


# Jobs that depend only on pre-indexing producers and run asynchronously alongside midstream indexing,
# package assembly, and Hunt Club without blocking ``job_review_data_indexing`` (rejoining downstream,
# at vetting or reporting).
ASYNC_NON_INDEXED_JOBS: frozenset[str] = frozenset({
    "job_threat_model_report",
    "job_lean_formalization",
    "job_lean_history",
    "job_lean_model_generation",
    "job_lean_correspondence",
    "job_linked_binary_index",
    "job_program_reachability",
    "job_input_route_index",
})


def internal_producers() -> frozenset[str]:
    from appsec_review.runtime.contracts import DispatchClass
    from appsec_review.runtime.registry import builtin_registry
    registry = builtin_registry()
    return frozenset(
        name for name in registry.job_ids()
        if registry.build(name).dispatch is DispatchClass.INTERNAL_TRANSACTION
    )

# (source, producers, design state, precomputed query sets, MCP endpoints)
INPUT_SOURCES: tuple[tuple[str, tuple[str, ...], str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("resolved_configuration", ("job_model_connectivity", "job_image_pin_verification", "job_review_intake"), "extend",
     ("review_package",), ("query_datasets", "coverage")),
    # Pinned source identity of every acquired component; intake binds the composed tree fingerprint.
    ("target_acquisition", ("job_target_acquisition",), "artifact_only", (), ("coverage",)),
    ("source_snapshot", ("job_target_catalog",), "current", ("symbol_links", "hotspot_context"), ("core",)),
    ("repository_partitions", ("job_target_catalog",), "current", ("artifact_inventory", "review_package"), ("core",)),
    ("build_recipes", ("job_target_catalog", "job_target_analysis_plan"), "extend",
     ("build_provenance", "artifact_inventory"), ("core", "query_artifacts")),
    ("analysis_plan", ("job_target_analysis_plan",), "current", ("review_package",), ("coverage", "core")),
    ("build_environment_analysis", ("job_build_environment_analysis",), "artifact_only", (), ("coverage",)),
    ("git_history", ("job_source_history_analysis",), "current", ("history_context", "hotspot_context"),
     ("query_hotspots", "query_change_context", "query_precomputed")),
    ("github_review_metadata", ("job_source_history_analysis",), "current", ("history_context",),
     ("query_change_context", "coverage")),
    ("change_context", ("job_change_context_analysis",), "current", ("history_context", "ci_trust"),
     ("query_change_context", "query_precomputed")),
    ("tree_sitter_syntax", ("job_tree_sitter_ast",), "current", ("symbol_links", "hotspot_context"),
     ("core", "query_precomputed")),
    ("prioritization_metrics", ("job_review_prioritization",), "current", ("hotspot_context", "review_package"),
     ("query_hotspots", "query_precomputed")),
    ("project_build_probes", ("job_project_build",), "extend", ("build_provenance",),
     ("query_build_security", "coverage")),
    ("captured_build_actions", ("job_language_build",), "extend", ("build_provenance", "ci_trust", "review_package"),
     ("query_build_security", "query_precomputed")),
    ("package_manager_metadata", ("job_language_build", "job_artifact_indexing"), "current",
     ("artifact_inventory", "dependency_advisories"), ("query_artifacts", "query_precomputed")),
    ("produced_artifacts", ("job_artifact_indexing",), "current", ("artifact_inventory", "build_provenance"),
     ("query_artifacts", "query_precomputed")),
    ("test_coverage", ("job_test_coverage",), "current", ("hotspot_context", "review_package"),
     ("query_precomputed", "coverage")),
    ("execution_profiles", ("job_profile_data",), "current", ("hotspot_context", "review_package"),
     ("query_precomputed", "coverage")),
    ("artifact_security_scans", ("job_artifact_security_analysis",), "current",
     ("scanner_correlation", "dependency_advisories"), ("query_artifacts", "query_observations", "query_precomputed")),
    # Clang AST, LLVM IR and clangd are C/C++ cross-check inputs of the graph index, not graph producers.
    ("clang_ast", ("job_cpp_compiled_analysis",), "current", ("symbol_links",), ("core", "query_precomputed")),
    ("llvm_ir_binary_infer", ("job_cpp_compiled_analysis",), "current", ("scanner_correlation",),
     ("core", "query_build_security", "query_precomputed")),
    ("clang_static_analysis", ("job_clang_static_analysis",), "current",
     ("scanner_correlation", "review_package", "hotspot_context"),
     ("query_observations", "query_precomputed", "coverage")),
    ("cbmc_bounded_analysis", ("job_cbmc_analysis",), "current", ("review_package",),
     ("find", "search", "coverage")),
    ("esbmc_bounded_analysis", ("job_esbmc_analysis",), "current", ("review_package",),
     ("find", "search", "coverage")),
    ("clangd_symbols", ("job_cpp_symbol_index",), "current", ("symbol_links",), ("core", "query_precomputed")),
    ("debug_symbols", ("job_debug_symbol_indexing",), "current", (), ("query_debug_symbols", "coverage")),
    # Ghidra pseudo-C, call neighbourhoods, imports and strings of configured third-party binaries.
    ("binary_decompilation", ("job_binary_evidence_indexing",), "current", (), ("core", "coverage")),
    # SVF points-to sets and indirect-call targets are a C/C++ cross-check input of the graph index.
    ("svf_points_to", ("job_svf_alias_analysis",), "current", (), ("core", "query_code_graph")),
    # Memory operations, wrappers and allocators; read by path and line with memory_introspection.lookup.
    ("memory_introspection", ("job_memory_introspection",), "artifact_only", (), ("coverage",)),
    # Instrumented native builds are protected, artifact-only evidence for a later execution stage.
    ("sanitizer_builds", ("job_sanitizer_build",), "artifact_only", (), ("coverage",)),
    # Not a graph producer; see code-graph-precomputation.md.
    ("joern_cpg", ("job_cpg_analysis",), "artifact_only", (), ("coverage",)),
    # CodeQL is the primary graph producer: its export is normalized into the graph index by
    # job_code_graph_index and read through query_code_graph.
    ("codeql_sarif", ("job_codeql_analysis", "job_code_graph_index"), "current", ("scanner_correlation",),
     ("query_codeql", "query_code_graph", "query_observations", "query_precomputed")),
    ("post_build_assessment", ("job_post_build_security_assessment",), "current",
     ("build_provenance", "review_package"), ("query_build_security",)),
    ("ci_definitions", ("job_ci_configuration_analysis",), "current", ("ci_trust", "scanner_correlation"),
     ("query_ci_configuration", "query_precomputed")),
    ("secret_leads", ("job_evidence_collection",), "current", ("redacted_secret_exposure", "scanner_correlation"),
     ("query_observations", "query_precomputed")),
    ("source_sast", ("job_evidence_collection",), "current", ("scanner_correlation", "review_package", "hotspot_context"),
     ("query_observations", "query_precomputed")),
    ("syft_inventory", ("job_evidence_collection",), "current", ("artifact_inventory", "dependency_advisories"),
     ("query_artifacts", "query_observations", "query_precomputed")),
    ("dependency_vulnerability_matches", ("job_evidence_collection",), "current",
     ("dependency_advisories", "scanner_correlation"), ("query_observations", "query_artifacts", "query_precomputed")),
    ("library_reachability", ("job_library_reachability",), "current", ("dependency_advisories",),
     ("query_observations", "query_precomputed")),
    ("dependency_scorecards", ("job_dependency_intelligence",), "current",
     ("review_package", "hotspot_context"), ("query_artifacts", "query_precomputed", "coverage")),
    ("configuration_scans", ("job_evidence_collection",), "current",
     ("scanner_correlation", "ci_trust", "deployment_exposure"), ("query_observations", "query_precomputed")),
    ("binary_scan", ("job_evidence_collection",), "current", ("scanner_correlation", "artifact_inventory"),
     ("query_artifacts", "query_observations")),
    # Generated DFD and threat model: routing-context artifacts plus indexed STRIDE candidate observations.
    ("generated_threat_model", ("job_threat_model_generation",), "artifact_only", ("threat_boundaries",), ("query_precomputed", "coverage")),
    ("threat_model_observations", ("job_threat_model_generation",), "current",
     ("scanner_correlation", "review_package", "hotspot_context", "threat_boundaries"),
     ("query_dfd_controls", "query_observations", "query_precomputed", "coverage")),
    ("owasp_controls", ("job_owasp_control_assessment",), "current", ("control_evidence", "review_package"),
     ("query_owasp_workbench", "query_precomputed")),
    ("security_tags", ("job_security_tagging",), "current", ("scanner_correlation", "hotspot_context", "threat_boundaries"),
     ("core", "query_precomputed")),
    ("nvd_feed", ("job_third_party_data_sync",), "global_unpinned", ("reference_intelligence", "dependency_advisories"),
     ("query_precomputed",)),
    ("kev_feed", ("job_third_party_data_sync",), "global_unpinned", ("dependency_advisories",),
     ("query_precomputed",)),
    ("epss_feed", ("job_third_party_data_sync",), "global_unpinned", ("dependency_advisories",),
     ("query_precomputed",)),
    ("osv_feed", ("job_third_party_data_sync",), "global_unpinned", ("reference_intelligence", "dependency_advisories"),
     ("query_precomputed",)),
    ("mitre_feed", ("job_third_party_data_sync",), "global_unpinned", ("reference_intelligence", "control_evidence"),
     ("query_precomputed",)),
    ("cve_bin_tool_database", ("job_third_party_data_sync",), "global_unpinned",
     ("reference_intelligence", "dependency_advisories"), ("query_precomputed",)),
    ("interface_contracts", ("job_target_catalog",), "extend", ("contract_enforcement",),
     ("search", "find", "read_excerpt")),
    ("deployment_topology", ("planned:job_deployment_topology",), "planned", ("deployment_exposure", "ci_trust"), ()),
    ("tests_and_fixtures", ("job_target_catalog", "job_review_data_indexing"), "extend",
     ("document_context", "review_package"), ("search", "find", "read_excerpt", "query_precomputed")),
    ("docs_and_threat_models", ("job_target_catalog", "job_review_data_indexing"), "extend",
     ("document_context", "review_package"), ("search", "find", "read_excerpt", "query_precomputed")),
    ("target_agent_guidance", ("planned:job_test_and_doc_indexing",), "planned", (), ()),
    ("sanitized_fts_streams", ("job_review_data_indexing",), "current", (), ("search", "find", "read_excerpt")),
    ("dynamic_traces", ("planned:future_dynamic_producer",), "planned", ("review_package",), ()),
    ("protected_runtime_material", ("runtime",), "protected", (), ("query_datasets", "coverage")),
    ("independent_review_club_propositions", ("job_independent_review_club",), "artifact_only", (), ("coverage",)),
    ("independent_review_club_audit", ("job_independent_review_club",), "protected", (), ("coverage",)),
    # What the build's linked binaries say about calls; only the program stores are made with it.
    ("linked_binary_indexes", ("job_linked_binary_index",), "artifact_only", (), ("coverage",)),
    # The whole-program stores lie in the metadata folder; the gate opens them there, no query server does.
    ("program_reachability_stores", ("job_program_reachability",), "artifact_only", (), ("coverage",)),
    # Where outside input enters and what it gets to. The lookup reads the job's own files, not the review data index.
    ("input_routes", ("job_input_route_index",), "artifact_only", (), ("query_input_routes", "coverage")),
    ("review_decisions", ("job_inference_security_review",), "extend", ("review_package",), ("coverage",)),
    ("attack_chains", ("job_inference_security_review",), "artifact_only", (), ("coverage",)),
    ("remediation_plans", ("job_remediation_planning",), "artifact_only", (), ("coverage",)),
    ("remediation_validations", ("job_remediation_validation",), "artifact_only", (), ("coverage",)),
    ("dossiers", ("job_dossier_publication",), "protected", (), ("coverage",)),
    ("publication_gate_decisions", ("job_final_publication_gate",), "artifact_only", (), ("coverage",)),
    ("openvex_exports", ("job_openvex_export",), "protected", (), ("coverage",)),
    ("final_report_publications", ("job_final_report_publication",), "artifact_only", (), ("coverage",)),
    ("detailed_finding_reports", ("job_detailed_finding_report",), "artifact_only", (), ("coverage",)),
    # Standalone visual STRIDE report: runs asynchronously off the midstream indexing/review critical path.
    ("threat_model_reports", ("job_threat_model_report",), "artifact_only", (), ("coverage",)),
    # Proof-of-concept unit-test functions for the claims the judge agreed with: developer-facing files, hash-bound
    # by the handoff and shown by the final report; compile-checked, never linked or run.
    ("poc_generation", ("job_poc_generation",), "artifact_only", (), ("coverage",)),
    # Verdicts reached from the source alone. Reports and metrics read them; no agent may.
    ("source_only_judgment", ("job_source_only_judgment",), "protected", (), ("coverage",)),
    ("lean_formalization", ("job_lean_formalization",), "artifact_only", (), ("coverage",)),
    ("lean_history", ("job_lean_history",), "artifact_only", (), ("coverage",)),
    ("lean_model_generation", ("job_lean_model_generation",), "artifact_only", (), ("coverage",)),
    ("lean_correspondence", ("job_lean_correspondence",), "artifact_only", (), ("coverage",)),
    ("lean_finding_verification", ("job_lean_finding_verification",), "artifact_only", (), ("coverage",)),
    ("lean_claim_intake", ("job_lean_claim_intake",), "artifact_only", (), ("coverage",)),
    ("lean_proposition_freeze", ("job_lean_proposition_freeze",), "artifact_only", (), ("coverage",)),
    ("lean_statement_check", ("job_lean_statement_check",), "artifact_only", (), ("coverage",)),
    ("lean_fact_proof", ("job_lean_fact_proof",), "artifact_only", (), ("coverage",)),
    ("lean_determination", ("job_lean_determination",), "artifact_only", (), ("coverage",)),
    ("lean_round_record", ("job_lean_round_record",), "artifact_only", (), ("coverage",)),
    ("results_repository_push", ("job_results_repository_push",), "artifact_only", (), ("coverage",)),
)

def downstream_consumers(producer: str = "job_inference_security_review") -> tuple[tuple[str, tuple[str, ...]], ...]:
    from appsec_review.orchestration.topology import wave1_dependencies, upstream_closure
    from appsec_review.runtime.registry import builtin_registry
    registry = builtin_registry()
    jobs = {name: registry.build(name) for name in registry.job_ids()}
    graph = wave1_dependencies(set(jobs)) or {}
    return tuple(
        (name, jobs[name].upstream_jobs)
        for name in graph
        if producer in upstream_closure(name, graph, set(graph))
    )


def __getattr__(name: str):
    # Compatibility views, evaluated lazily to avoid importing factories during registration.
    if name == "INTERNAL_PRODUCERS":
        return internal_producers()
    if name == "PLANNED_CONSUMERS":
        return downstream_consumers()
    raise AttributeError(name)


def resolve_producer(producer: str, registered: Iterable[str]) -> str:
    """A ``planned:<job>`` producer whose job is now registered is evaluated as that job."""
    job = producer.removeprefix("planned:")
    return job if producer.startswith("planned:job_") and job in set(registered) else producer


def reconcile(registry_jobs: Iterable[str], jobs: Iterable[Mapping[str, Any]], rows: Iterable[Mapping[str, Any]],
              products: Mapping[str, Mapping[str, Any]], self_job: str, *,
              disabled_jobs: Iterable[str] = ()) -> tuple[list[dict[str, Any]], list[str]]:
    """Return one reconciled row per input source plus discrepancies between matrix and registry."""
    registered = set(registry_jobs)
    disabled = set(disabled_jobs)
    status = {item["job_id"]: item["status"] for item in jobs}
    by_job: dict[str, list[Mapping[str, Any]]] = {}
    for row in rows:
        by_job.setdefault(str(row["job_id"]), []).append(row)
    discrepancies: list[str] = []
    named = {resolve_producer(producer, registered) for _source, producers, *_ in INPUT_SOURCES
             for producer in producers if producer.removeprefix("planned:") not in disabled}
    downstream_jobs = {"job_review_package_assembly", "job_document_issue_analysis"}
    for job_id in sorted(registered - disabled - named - {self_job} - downstream_jobs - internal_producers()):
        discrepancies.append(f"registered job {job_id} is absent from the input-source matrix")
    reconciled = []
    for source, producers, state, query_sets, endpoints in INPUT_SOURCES:
        producers = tuple(producer for producer in producers
                          if producer.removeprefix("planned:") not in disabled)
        if not producers:
            continue
        producer_states = []
        for producer in (resolve_producer(item, registered) for item in producers):
            if producer.startswith("planned:") or producer == "runtime":
                producer_states.append({"producer": producer, "status": "planned" if producer != "runtime" else "runtime"})
                continue
            if producer not in registered:
                discrepancies.append(f"matrix source {source} names unregistered producer {producer}")
                producer_states.append({"producer": producer, "status": "unregistered"})
                continue
            datasets = by_job.get(producer, [])
            producer_states.append({
                "producer": producer, "status": status.get(producer, "not_executed"),
                "indexed_datasets": sum(1 for item in datasets if item["disposition"] == "indexed"),
                "unavailable_datasets": sum(1 for item in datasets if item["disposition"] == "unavailable"),
            })
        available = [item for item in producer_states if item["status"] in {"accepted", "self"}]
        runtime = ("unavailable" if not available else
                   "partial" if any(item.get("unavailable_datasets") for item in available) else "available")
        reconciled.append({
            "source": source, "producers": list(producers), "design_state": state,
            "runtime_state": runtime, "producer_states": producer_states, "query_sets": list(query_sets),
            "query_set_status": {name: products.get(name, {}).get("status", "pending_follow_up")
                                 for name in query_sets},
            "mcp_endpoints": list(endpoints),
        })
    return reconciled, discrepancies


def job_contract_matrix(config: Any, registry: Any) -> list[dict[str, Any]]:
    """Every configured job, including disabled, internal and maintenance dispatch."""
    from dataclasses import asdict
    from appsec_review.runtime.selection import job_is_enabled
    registry.require_matches(config.jobs, surface="job contracts")
    jobs = {name: registry.build(name) for name in registry.job_ids()}
    rows = []
    for name, job in jobs.items():
        if job.contract is None:
            raise ValueError(f"registered job lacks an input/dispatch contract: {name}")
        for item in job.contract.inputs:
            if item.channel.value != "handoff":
                continue
            if item.producer not in jobs:
                raise ValueError(f"unregistered input producer: {name}/{item.producer}")
            if item.output_kind != "handoff" and not any(
                    output.output_kind == item.output_kind and output.schema == item.schema
                    and output.authority == item.authority
                    for output in jobs[item.producer].datasets):
                raise ValueError(f"unknown input output/schema: {name}/{item.producer}/{item.output_kind}")
        rows.append({"job_id": name, "enabled": job_is_enabled(config, name),
                     "contract": job.contract.document(), "datasets": [asdict(item) for item in job.datasets]})
    return rows
