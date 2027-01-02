"""Explicit settings that may change without discarding accepted computations."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import math
import re
from typing import Any


@dataclass(frozen=True, slots=True)
class OperationalSetting:
    job_id: str | None
    path: tuple[str, ...]
    category: str = "execution"
    value_type: str = "positive_integer"

    @property
    def resolved_path(self) -> tuple[str, ...]:
        if self.job_id is None:
            return self.path
        if len(self.path) == 3 and self.path[:2] == ("settings", "seeded_bounds"):
            return ("jobs", self.job_id, "settings", "seeded", self.path[2])
        return ("jobs", self.job_id, *self.path)

    @property
    def source_path(self) -> tuple[str, ...]:
        return ("jobs", self.job_id, *self.path) if self.job_id is not None else self.path


OPERATIONAL_SETTINGS = (
    OperationalSetting("job_openvex_export", ("settings", "timeout_seconds")),
    OperationalSetting("job_model_connectivity", ("settings", "timeout_seconds")),
    OperationalSetting("job_review_intake", ("settings", "model_preflight", "timeout_seconds")),
    OperationalSetting("job_source_history_analysis", ("settings", "github", "timeout_seconds")),
    OperationalSetting("job_review_prioritization", ("settings", "syntax_metrics_reservation", "cpu")),
    OperationalSetting("job_review_prioritization", ("settings", "syntax_metrics_reservation", "memory_mb")),
    OperationalSetting("job_review_prioritization",
                       ("settings", "syntax_metrics_reservation", "admission_timeout_seconds")),
    OperationalSetting("job_threat_model_generation", ("settings", "reservation", "cpu")),
    OperationalSetting("job_threat_model_generation", ("settings", "reservation", "memory_mb")),
    OperationalSetting("job_threat_model_generation", ("settings", "reservation", "admission_timeout_seconds")),
    OperationalSetting("job_sanitizer_build", ("settings", "workers")),
    OperationalSetting("job_sanitizer_build", ("settings", "command_timeout_seconds")),
    OperationalSetting("job_debug_symbol_indexing", ("settings", "reader", "timeout_seconds"),
                       value_type="positive_number"),
    OperationalSetting("job_dossier_publication", ("settings", "render_timeout_seconds")),
    OperationalSetting("job_build_environment_analysis", ("settings", "deadline_seconds"), category="coverage"),
    OperationalSetting('job_clang_static_analysis', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_cpp_symbol_index', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_cpg_analysis', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_code_graph_index', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'workers'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'concurrency', 'max_concurrent_inflight_calls'), category='execution', value_type='positive_integer_or_auto'),
    OperationalSetting('job_independent_review_club', ('settings', 'coordination', 'max_areas_per_run'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_independent_review_club', ('settings', 'coordination', 'quick_look_promoted_areas'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'coordination', 'remaining_claim_rounds'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'deadlines', 'club_deadline_seconds'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'deadlines', 'stage_stall_seconds'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'deadlines', 'worker_assignment_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'default', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'astra', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'fast', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'thinking_min_output_tokens'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'models', 'quick_look', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_independent_review_club', ('settings', 'teams'), category='execution', value_type='positive_integer_or_auto'),
    OperationalSetting('job_codeql_analysis', ('settings', 'concurrency'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'threads'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'ram_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'inventory_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'database_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'query_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'minimum_codeql_query_level'), category='coverage', value_type='codeql_query_level'),
    OperationalSetting('job_codeql_analysis', ('settings', 'csharp_source_fallback'), category='coverage', value_type='boolean'),
    OperationalSetting('job_codeql_analysis', ('settings', 'csharp_threat_models'), category='coverage', value_type='codeql_threat_models'),
    OperationalSetting('job_codeql_analysis', ('settings', 'export_queries', 'compile_threads'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'export_queries', 'compile_ram_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'export_queries', 'compile_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'export_queries', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'command_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'command_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'image_build_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'windows_build_script', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_results_repository_push', ('settings', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_results_repository_push', ('settings', 'max_rate_limit_wait_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_results_repository_push', ('settings', 'max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_results_repository_push', ('settings', 'max_total_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'syntax_metrics_reservation', 'io_slots'), category='execution', value_type='nonnegative_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'reservation', 'io_slots'), category='execution', value_type='nonnegative_integer'),
    OperationalSetting(None, ('runtime', 'operation_progress_interval_seconds'), category='execution', value_type='nonnegative_number'),
    OperationalSetting(None, ('runtime', 'operation_sample_interval_seconds'), category='execution', value_type='nonnegative_number'),
    OperationalSetting(None, ('orchestration', 'dagster', 'max_concurrent'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'scanner'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'index'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'lifecycle'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'cpp_build'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'cpp_analysis'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'owasp_validator'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'owasp_verification'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'ci_linter'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'inference_teams'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('orchestration', 'dagster', 'pools', 'inference_score'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'analysis_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'cpus'), category='execution', value_type='positive_number'),
    OperationalSetting(None, ('binary_decompilation', 'decompile_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'max_binary_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'max_function_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'max_functions'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'max_heap'), category='execution', value_type='memory'),
    OperationalSetting(None, ('binary_decompilation', 'max_pcode_ops'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'max_strings'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'memory'), category='execution', value_type='memory'),
    OperationalSetting(None, ('binary_decompilation', 'output_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'pids_limit'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('binary_decompilation', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('inventory', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_artifact_security_analysis', ('settings', 'blint_memory'), category='execution', value_type='memory'),
    OperationalSetting('job_artifact_security_analysis', ('settings', 'diagnostic_tail_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_artifact_security_analysis', ('settings', 'osv_memory'), category='execution', value_type='memory'),
    OperationalSetting('job_artifact_security_analysis', ('settings', 'parser_input_limit_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_artifact_security_analysis', ('settings', 'stream_limit_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_artifact_security_analysis', ('settings', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_binary_evidence_indexing', ('settings', 'max_call_sites_per_binary'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_binary_evidence_indexing', ('settings', 'max_entity_text_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_binary_evidence_indexing', ('settings', 'max_functions_per_binary'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_binary_evidence_indexing', ('settings', 'max_imports_per_binary'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_binary_evidence_indexing', ('settings', 'max_string_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_binary_evidence_indexing', ('settings', 'max_string_xrefs'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_binary_evidence_indexing', ('settings', 'max_strings_per_binary'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_build_environment_analysis', ('settings', 'max_assignments'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_build_environment_analysis', ('settings', 'max_depth'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_build_environment_analysis', ('settings', 'max_script_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_build_environment_analysis', ('settings', 'max_scripts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'command_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_functions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_goto_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_instructions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_properties'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_property_summaries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_scopes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_seeds_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_source_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_source_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_trace_steps'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_trace_value_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_translation_units'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'total_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'command_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_functions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_instructions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_properties'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_property_summaries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_scopes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_seeds_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_source_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_source_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_trace_steps'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_trace_value_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_translation_units'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'total_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_proof_runs'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'max_dependencies'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'function_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_esbmc_analysis', ('settings', 'memory_mib'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_change_context_analysis', ('settings', 'ownership', 'line_attribution_max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_change_context_analysis', ('settings', 'ownership', 'line_attribution_max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_change_context_analysis', ('settings', 'ranking_top_components'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_change_context_analysis', ('settings', 'ranking_top_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_change_context_analysis', ('settings', 'ranking_top_functions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_change_context_analysis', ('settings', 'repeated_repairs', 'fix_on_fix_max_checks'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_change_context_analysis', ('settings', 'supporting_change_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_ci_configuration_analysis', ('settings', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_ci_configuration_analysis', ('settings', 'max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_ci_configuration_analysis', ('settings', 'max_observations_per_tool'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_clang_static_analysis', ('settings', 'max_diagnostics_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_clang_static_analysis', ('settings', 'max_output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_clang_static_analysis', ('settings', 'seeded_bounds', 'include_scan_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_clang_static_analysis', ('settings', 'seeded_bounds', 'unit_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_code_graph_index', ('settings', 'graph', 'export_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_code_graph_index', ('settings', 'graph', 'max_export_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_code_graph_index', ('settings', 'graph', 'max_facts_per_family_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'export_queries', 'max_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'export_queries', 'row_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'result_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'sarif_bytes_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpg_analysis', ('settings', 'max_cpg_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpg_analysis', ('settings', 'seeded_bounds', 'include_scan_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpg_analysis', ('settings', 'seeded_bounds', 'unit_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpp_compiled_analysis', ('settings', 'seeded_bounds', 'block_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpp_compiled_analysis', ('settings', 'seeded_bounds', 'function_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpp_compiled_analysis', ('settings', 'seeded_bounds', 'include_scan_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpp_compiled_analysis', ('settings', 'seeded_bounds', 'unit_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpp_symbol_index', ('settings', 'locations_per_relation'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpp_symbol_index', ('settings', 'max_documents_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpp_symbol_index', ('settings', 'max_relations_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cpp_symbol_index', ('settings', 'max_symbols_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_debug_symbol_indexing', ('settings', 'max_artifacts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_debug_symbol_indexing', ('settings', 'reader', 'max_depth'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_debug_symbol_indexing', ('settings', 'reader', 'max_dump_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_debug_symbol_indexing', ('settings', 'reader', 'max_input_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_debug_symbol_indexing', ('settings', 'reader', 'max_output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_debug_symbol_indexing', ('settings', 'reader', 'max_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_debug_symbol_indexing', ('settings', 'reader', 'max_records_total'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_debug_symbol_indexing', ('settings', 'reader', 'memory'), category='execution', value_type='memory'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'command_token_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'dependency_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'inference_candidate_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'inference_failure_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'max_advisories'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'max_bytes_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'max_call_sites_per_advisory'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'max_osv_candidates_per_package'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'max_source_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'metadata_bytes_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'metadata_file_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'model', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'model', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'model', 'retries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'model', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_advisory_lookup', 'component_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_advisory_lookup', 'match_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_advisory_lookup', 'rows_per_component'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_candidate_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_evidence_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_evidence_per_candidate'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_field_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'batch_candidates'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'bytes_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'component_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'field_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'files_per_root'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'group_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'max_calls'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'max_payload_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_inference', 'source_bytes_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_path_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_root_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'native_source_bytes_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'repository_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'sbom_conversion_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'sbom_element_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'sbom_input_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'sbom_output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'scorecard', 'cache_lock_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'scorecard', 'max_requests'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'scorecard', 'max_response_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'scorecard', 'retries'), category='execution', value_type='nonnegative_integer'),
    OperationalSetting('job_dependency_intelligence', ('settings', 'scorecard', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_detailed_finding_report', ('settings', 'max_cfg_nodes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_detailed_finding_report', ('settings', 'max_fanout_nodes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_detailed_finding_report', ('settings', 'max_pdf_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_detailed_finding_report', ('settings', 'render_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_document_issue_analysis', ('settings', 'max_source_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_document_issue_analysis', ('settings', 'max_source_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dossier_publication', ('settings', 'max_artifact_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dossier_publication', ('settings', 'max_code_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dossier_publication', ('settings', 'max_code_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dossier_publication', ('settings', 'max_dossiers'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dossier_publication', ('settings', 'max_evidence_rows'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dossier_publication', ('settings', 'max_packages'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dossier_publication', ('settings', 'max_source_excerpts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_dossier_publication', ('settings', 'max_text_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_evidence_collection', ('settings', 'cppcheck_max_files_per_invocation'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_evidence_collection', ('settings', 'cppcheck_memory'), category='execution', value_type='memory'),
    OperationalSetting('job_evidence_collection', ('settings', 'max_findings_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_evidence_collection', ('settings', 'osv_max_lockfiles_per_invocation'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_evidence_collection', ('settings', 'osv_memory'), category='execution', value_type='memory'),
    OperationalSetting('job_evidence_collection', ('settings', 'sast_memory'), category='execution', value_type='memory'),
    OperationalSetting('job_evidence_collection', ('settings', 'tool_retries'), category='execution', value_type='nonnegative_integer'),
    OperationalSetting('job_final_publication_gate', ('settings', 'max_packages'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_final_report_publication', ('settings', 'markdown_evidence_ids'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_final_report_publication', ('settings', 'markdown_gap_ids'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_final_report_publication', ('settings', 'max_pdf_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_final_report_publication', ('settings', 'render_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'attack_chains', 'max_candidates_per_composition'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'attack_chains', 'max_evidence_per_obligation'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'attack_chains', 'max_expansions'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'attack_chains', 'max_links'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'attack_chains', 'max_result_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'budget_team_packages'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'max_input_tokens'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'max_model_turns'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'max_output_tokens'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'max_retrieval_queries'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'stage_stall_seconds'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'timeout_seconds'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'decision_audit', 'max_input_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'decision_audit', 'max_page_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'decision_audit', 'max_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'decision_audit', 'page_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'decision_audit', 'shard_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'decision_audit', 'shard_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'admit_not_real'), category='coverage', value_type='boolean'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'admit_true_but_harmless'), category='coverage', value_type='boolean'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'admit_undecided'), category='coverage', value_type='boolean'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'batch_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'check_admitted'), category='coverage', value_type='first_check_admitted'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'max_context_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'max_context_setup_bytes'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'max_excerpt_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'max_function_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'max_questions'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'max_setup_bytes'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'max_setup_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'max_unusable_share'), category='coverage', value_type='share'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'model_profile'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'outage_fallback_model'), category='coverage', value_type='identifier_or_empty'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'second_opinion_profile'), category='coverage', value_type='identifier_or_empty'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'third_look'), category='coverage', value_type='boolean'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'third_look_batch_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'third_look_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'third_look_profile'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'third_look_reads'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'third_look_rounds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'first_check', 'third_look_undecided'), category='coverage', value_type='third_look_undecided'),
    OperationalSetting('job_inference_security_review', ('settings', 'hunting', 'agents'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'hunting', 'brief_bounds', 'max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'hunting', 'brief_bounds', 'max_functions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'hunting', 'brief_bounds', 'max_leads'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'hunting', 'max_areas'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'lanes', 'hunt_max_claims_per_package'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'lanes', 'hunt_max_units'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'lanes', 'incomplete_gap_ratio'), category='coverage', value_type='share'),
    OperationalSetting('job_inference_security_review', ('settings', 'lanes', 'lead_max_claims_per_package'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'default', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'default', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'default', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'default', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'blue', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'default', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'fallback', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'strong', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'thinking_min_output_tokens'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'first_check', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'planner', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'planner', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'planner', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'planner', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'planner', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'triage', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'triage', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'triage', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'triage', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'triage', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'thinking_min_output_tokens'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'second_opinion', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'thinking_min_output_tokens'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'third_look', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'thinking_min_output_tokens'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'models', 'verifier_second', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'verification', 'independent_verifiers'), category='coverage', value_type='verifier_list'),
    OperationalSetting('job_inference_security_review', ('settings', 'club_verification', 'known_route_only'), category='coverage', value_type='boolean'),
    OperationalSetting('job_inference_security_review', ('settings', 'club_verification', 'min_floor'), category='coverage', value_type='severity_or_empty'),
    OperationalSetting('job_inference_security_review', ('settings', 'club_verification', 'min_ceiling'), category='coverage', value_type='severity_or_empty'),
    OperationalSetting('job_inference_security_review', ('settings', 'club_verification', 'max_claims'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'caller_depth'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_behavior_artifact_bytes'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_callers'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_context_entries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_depth'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_memory_context_entries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_operation_records'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_package_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_page_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_pages'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_slice_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_slice_lines_per_function'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_view_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_view_caller_bytes'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_view_caller_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_view_callers'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_view_setup_bytes'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_view_setup_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_view_source_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'max_view_type_declarations'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'unit_max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'pre_vetting', 'batch_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'pre_vetting', 'model_profile'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'reach_judgments', 'batch_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'reach_judgments', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_inference_security_review', ('settings', 'reach_judgments', 'max_function_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'reach_judgments', 'model_profile'), category='coverage', value_type='identifier'),
    OperationalSetting('job_inference_security_review', ('settings', 'reach_judgments', 'outage_fallback_model'), category='coverage', value_type='identifier_or_empty'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_chain_seeds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_chain_steps'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_evidence_refs'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_evidence_requests'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_gaps'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_obligations'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_path_nodes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_proposals'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_result_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_taint_paths'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'red_output', 'max_text_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'result_cache', 'connect_timeout_seconds'), category='execution', value_type='positive_number'),
    OperationalSetting('job_inference_security_review', ('settings', 'retry', 'backoff_seconds'), category='coverage', value_type='backoff'),
    OperationalSetting('job_inference_security_review', ('settings', 'retry', 'max_attempts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'retry', 'retry_on_timeout'), category='coverage', value_type='boolean'),
    OperationalSetting('job_inference_security_review', ('settings', 'routing', 'persona_rule'), category='coverage', value_type='rule'),
    OperationalSetting('job_inference_security_review', ('settings', 'roles', 'adjudication_judge', 'max_cited_row_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'roles', 'adjudication_judge', 'max_cited_rows_per_side'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'roles', 'adjudication_judge', 'max_why_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'roles', 'adjudication_judge', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'roles', 'independent_verifier', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'rounds', 'max_active_claims'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'rounds', 'max_attack_chains'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_inference_security_review', ('settings', 'rounds', 'max_rounds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'teams', 'review_teams'), category='execution', value_type='positive_integer_or_auto'),
    OperationalSetting('job_inference_security_review', ('settings', 'triage', 'batch_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'triage', 'max_excerpt_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'triage', 'max_reason_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'go', 'diagnostic_tail_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'jvm', 'diagnostic_tail_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'jvm', 'provenance_count_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'jvm', 'trace_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'node', 'diagnostic_tail_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'php', 'diagnostic_tail_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'python', 'diagnostic_tail_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'rust', 'diagnostic_tail_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_openvex_export', ('settings', 'max_action_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_openvex_export', ('settings', 'max_bindings'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_openvex_export', ('settings', 'max_document_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_openvex_export', ('settings', 'max_identifier_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_openvex_export', ('settings', 'max_manifest_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_openvex_export', ('settings', 'max_packages'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_batch_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_batches'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'only_batches'), category='coverage', value_type='batch_list'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'only_controls'), category='coverage', value_type='control_list'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'skip_controls'), category='coverage', value_type='control_list'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'macro_facts'), category='coverage', value_type='data_file_or_empty'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'macro_facts_sha256'), category='coverage', value_type='sha256_or_empty'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'compiled_branches'), category='coverage', value_type='data_file_or_empty'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'compiled_branches_sha256'), category='coverage', value_type='sha256_or_empty'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'handler_questions'), category='coverage', value_type='boolean'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'network_first'), category='coverage', value_type='boolean'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_questions'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'wider_repeats'), category='coverage', value_type='boolean'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'whole_source_lookups'), category='coverage', value_type='boolean'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_components'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_components_per_batch'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_discovery_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_discovery_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_evidence_per_component'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_queries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_source_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_subjects_per_control'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_tag_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'model', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'model', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'model', 'retries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'model', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'reviewer', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'reviewer', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'reviewer', 'retries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'reviewer', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'brief', 'declaration_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'brief', 'max_brief_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'brief', 'max_source_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'brief', 'view_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'brief', 'view_source_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'brief', 'view_type_declarations'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'build', 'command_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'build', 'object_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'build', 'output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'build', 'workspace_file_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'max_candidates'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_poc_generation', ('settings', 'models', 'default', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'models', 'default', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'models', 'default', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'models', 'default', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'models', 'default', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'retry', 'max_attempts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'retry', 'retry_on_timeout'), category='coverage', value_type='boolean'),
    OperationalSetting('job_poc_generation', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'model', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'model', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'model', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'model', 'retries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'model', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_profile_data', ('settings', 'bounds', 'max_artifact_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_profile_data', ('settings', 'bounds', 'max_artifacts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_profile_data', ('settings', 'bounds', 'max_frames_per_sample'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_profile_data', ('settings', 'bounds', 'max_line_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_profile_data', ('settings', 'bounds', 'max_rows_per_artifact'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'model', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'model', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'model', 'retries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_project_build', ('settings', 'model', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'repair_attempts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_candidates'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_edits'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_list_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_packages'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_patch_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_patch_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_source_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_source_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_text_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'writer', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'writer', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'writer', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'writer', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'writer', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_candidates'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_edits'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_list_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_packages'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_patch_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_patch_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_source_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_source_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_text_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_workspace_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'command_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'reviewer', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'reviewer', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'reviewer', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'reviewer', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'reviewer', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_data_indexing', ('settings', 'fts_max_input_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_data_indexing', ('settings', 'fts_max_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_data_indexing', ('settings', 'fts_max_text_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_data_indexing', ('settings', 'max_build_exec_events'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_data_indexing', ('settings', 'max_commands_per_action'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_data_indexing', ('settings', 'max_facts_per_product'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_data_indexing', ('settings', 'max_links_per_rule'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_data_indexing', ('settings', 'max_run_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_package_assembly', ('settings', 'max_page_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'index', 'max_evidence_links_per_item'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'index', 'max_graph_neighbors'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'index', 'max_indexed_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'max_flow_steps_per_path'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'max_functions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'max_import_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'max_semantic_paths'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_prioritization', ('settings', 'max_signals_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_sanitizer_build', ('settings', 'output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'collation', 'max_files_per_component'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'collation', 'max_source_bytes_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'collation', 'model_pass', 'max_components'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'collation', 'model_pass', 'max_excerpt_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'max_assignments'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'max_entities_per_shard'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'blame_max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'blame_max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'changelog', 'max_entries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'changelog', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'changelog', 'max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'changelog', 'max_line_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'changelog', 'max_paths_per_entry'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'co_change_top_k'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'git', 'max_changed_paths'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'git', 'max_message_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'git', 'max_output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'git', 'max_record_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'github', 'max_pages'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'github', 'max_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'github', 'max_requests'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'github', 'per_page'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'hotspot_count'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'line_history', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'line_history', 'max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'max_changes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'ranking_top_n'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'symbols', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'symbols', 'max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_history_analysis', ('settings', 'symbols', 'max_nodes_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_program_reachability', ('settings', 'accepted_empty_tables'), category='coverage', value_type='control_list'),
    OperationalSetting('job_program_reachability', ('settings', 'clean_full_builds'), category='coverage', value_type='control_list'),
    OperationalSetting('job_program_reachability', ('settings', 'attempts'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'build_memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'build_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'database_growth_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'free_disk_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'max_memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'memory_wait_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'query_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'query_total_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_program_reachability', ('settings', 'wait_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_input_route_index', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_input_route_index', ('settings', 'build_memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_input_route_index', ('settings', 'build_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_linked_binary_index', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_linked_binary_index', ('settings', 'docker_context'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'docker_host'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'docker_network'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'docker_image'), category='coverage', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'docker_image_id'), category='coverage', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'isolation'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'tool_sha256'), category='coverage', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'threads'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'memory_mb'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'memory_wait_seconds'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'free_disk_mb'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'timeout_seconds'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'total_timeout_seconds'), category='execution', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'max_binaries'), category='coverage', value_type='linked_binary'),
    OperationalSetting('job_linked_binary_index', ('settings', 'binaries'), category='coverage', value_type='linked_binary'),
    OperationalSetting('job_library_reachability', ('settings', 'max_paths'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_library_reachability', ('settings', 'memory_mib'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_library_reachability', ('settings', 'processes'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_memory_introspection', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_memory_introspection', ('settings', 'compile_batch_units'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_memory_introspection', ('settings', 'compile_workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_memory_introspection', ('settings', 'read_workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_memory_introspection', ('settings', 'scan_max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_memory_introspection', ('settings', 'scan_seconds_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_memory_introspection', ('settings', 'scan_worker_memory_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_memory_introspection', ('settings', 'scan_workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'andersen_time_limit_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'compile_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'link_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_accessors_per_object'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_indirect_calls'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_module_bitcode_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_module_output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_modules_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_objects_per_module'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_output_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_pts_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_sites'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_targets_per_call'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'max_unmodeled_names'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'module_timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_svf_alias_analysis', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'deadline_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'max_calls'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'max_document_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'max_documents'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'max_evidence_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'max_evidence_rounds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'max_request_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'max_response_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'max_scopes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'units_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'model', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'model', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'model', 'retries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'model', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'model', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'summary_max_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'summary_max_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'summary_sample_per_prefix'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_catalog', ('settings', 'max_document_chunk_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_catalog', ('settings', 'max_document_chunk_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_catalog', ('settings', 'max_document_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_catalog', ('settings', 'max_document_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_catalog', ('settings', 'max_document_parse_depth'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_catalog', ('settings', 'max_document_parse_nodes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_catalog', ('settings', 'max_document_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_test_coverage', ('settings', 'bounds', 'max_artifact_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_test_coverage', ('settings', 'bounds', 'max_artifacts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_test_coverage', ('settings', 'bounds', 'max_files_per_artifact'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_test_coverage', ('settings', 'bounds', 'max_path_candidates'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_test_coverage', ('settings', 'bounds', 'max_rows_per_artifact'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'cve_bin_tool_db_build', 'settings', 'build_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'cve_bin_tool_db_build', 'settings', 'run_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'epss_sync', 'settings', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'grype_db_sync', 'settings', 'download_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'grype_db_sync', 'settings', 'memory'), category='execution', value_type='memory'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'grype_db_sync', 'settings', 'run_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'kev_sync', 'settings', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'mitre_sync', 'settings', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'nvd_sync', 'settings', 'download_timeout_seconds'), category='execution', value_type='positive_number'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'nvd_sync', 'settings', 'max_attempts'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'nvd_sync', 'settings', 'request_delay_with_key_seconds'), category='execution', value_type='nonnegative_number'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'nvd_sync', 'settings', 'request_delay_without_key_seconds'), category='execution', value_type='nonnegative_number'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'nvd_sync', 'settings', 'request_timeout_seconds'), category='execution', value_type='positive_number'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'nvd_sync', 'settings', 'retry_delay_seconds'), category='execution', value_type='nonnegative_number'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'nvd_sync', 'settings', 'retry_max_delay_seconds'), category='execution', value_type='nonnegative_number'),
    OperationalSetting('job_third_party_data_sync', ('steps', 'osv_sync', 'settings', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_assets'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_assumptions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_boundaries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_callee_queries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_core_bundle_kb'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_data_stores'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_declaration_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_entry_points'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_evidence_refs_per_element'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_evidence_refs_per_threat'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_external_entities'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_flows'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_link_depth'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_mitigation_refs_per_threat'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_owasp_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_pieces'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_processes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_query_rows'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_render_nodes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_roles'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_svg_edges'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_svg_nodes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_threats'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_threats_per_piece'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'max_tm7_threats'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'min_piece_elements'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'svg_canvas_max_height'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_generation', ('settings', 'svg_canvas_max_width'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_report', ('settings', 'max_pdf_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_report', ('settings', 'max_threats_per_section'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_threat_model_report', ('settings', 'render_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_threat_model_report', ('settings', 'table_page_rows'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_files_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_nodes_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_nodes_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_source_bytes_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('reporting', 'efficacy_report', 'auto_smoke_score'), category='execution', value_type='boolean'),
    OperationalSetting(None, ('reporting', 'efficacy_report', 'enabled'), category='execution', value_type='boolean'),
    OperationalSetting(None, ('reporting', 'efficacy_report', 'max_pdf_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('reporting', 'efficacy_report', 'max_tex_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('reporting', 'efficacy_report', 'render_pdf'), category='execution', value_type='boolean'),
    OperationalSetting(None, ('reporting', 'efficacy_report', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('reporting', 'telemetry_report', 'max_pdf_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('reporting', 'telemetry_report', 'max_tex_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('reporting', 'telemetry_report', 'timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('review_policy', 'resources', 'cpu'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('review_policy', 'resources', 'io_slots'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('review_policy', 'resources', 'memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('review_policy', 'resources', 'staging_memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'command_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'http_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'max_diff_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'max_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'max_http_response_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'max_parallel_components'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'max_review_commits'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('target_acquisition', 'max_total_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ("settings", "retry", 'retry_on_provider_error'), category="coverage", value_type="boolean"),
    OperationalSetting('job_inference_security_review', ("settings", "retry", 'retry_on_invalid_output'), category="coverage", value_type="boolean"),
    OperationalSetting('job_poc_generation', ("settings", "retry", 'retry_on_provider_error'), category="coverage", value_type="boolean"),
    OperationalSetting('job_poc_generation', ("settings", "retry", 'retry_on_invalid_output'), category="coverage", value_type="boolean"),
    OperationalSetting(None, ('turn_limits', 'min_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('turn_limits', 'max_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('turn_limits', 'max_window_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting(None, ('turn_limits', 'response_remediation_attempts'), category='execution', value_type='nonnegative_integer'),
    OperationalSetting(None, ('capacity', 'start_model_calls'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('capacity', 'host_memory_floor_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('capacity', 'memory_reserve_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('host_disk', 'folder'), category='execution', value_type='folder_or_empty'),
    OperationalSetting(None, ('host_disk', 'keep_free_mb'), category='execution', value_type='nonnegative_integer'),
    OperationalSetting(None, ('inference', 'refusal_fallback_models'), category='execution', value_type='model_list'),
    OperationalSetting(None, ('inference', 'continue_copilot_sessions'), category='execution', value_type='boolean'),
    OperationalSetting(None, ('inference', 'provider_wait_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('vetting', 'severities'), category='coverage', value_type='vetting_severities'),
    OperationalSetting(None, ('vetting', 'reachable_only'), category='coverage', value_type='boolean'),
    OperationalSetting(None, ('vetting', 'not_reachable_is_proof'), category='coverage', value_type='boolean'),
    OperationalSetting(None, ('vetting', 'allow_missing_reachability'), category='coverage', value_type='boolean'),
    OperationalSetting(None, ('vetting', 'allow_files_not_built'), category='coverage', value_type='boolean'),
    OperationalSetting(None, ('timeouts', 'quick_model_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('timeouts', 'detailed_model_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('timeouts', 'lookup_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('timeouts', 'quick_tool_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('timeouts', 'long_tool_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('timeouts', 'network_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting(None, ('timeouts', 'stage_stall_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'min_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_text_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_list_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_citations'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_hypotheses'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_obligations_per_batch'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'high_reasoning_tokens_per_subject'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'standard_tokens_per_subject'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'max_assessor_rounds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'cannot_verify_review_share'), category='coverage', value_type='share'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'first_pass_profile'), category='coverage', value_type='identifier_or_empty'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'failure_verifier_profile'), category='coverage', value_type='identifier_or_empty'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'check_cards', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'check_cards', 'max_places'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'check_cards', 'min_places_per_control'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'control_groups', 'low'), category='coverage', value_type='control_list'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'control_groups', 'medium'), category='coverage', value_type='control_list'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'control_groups', 'low_effort'), category='coverage', value_type='group_effort'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'control_groups', 'medium_effort'), category='coverage', value_type='group_effort'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'control_groups', 'high_effort'), category='coverage', value_type='group_effort'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'control_groups', 'sample_share'), category='coverage', value_type='share'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'control_groups', 'model_profile'), category='coverage', value_type='identifier_or_empty'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'quick', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'quick', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'quick', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'quick', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'quick', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'quick', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'quick', 'retries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'quick', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'failure_verifier', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'failure_verifier', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'failure_verifier', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'failure_verifier', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'failure_verifier', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'failure_verifier', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'failure_verifier', 'retries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_owasp_control_assessment', ('settings', 'models', 'failure_verifier', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'min_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'max_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'budgets', 'max_window_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'hunting', 'max_mission_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'hunting', 'max_text_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_function_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_file_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_includes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_functions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_list_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_text_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_string_literal_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_loop_iterations'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_array_elements'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_violations'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'min_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_window_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_declaration_rows'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_declaration_name_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'bounds', 'max_harness_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'min_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_window_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_id_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'min_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_window_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_id_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'feedback', 'min_documents'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'proposal_bounds', 'max_proposals'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'proposal_bounds', 'max_scope_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'proposal_bounds', 'max_dependencies'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'proposal_bounds', 'max_reason_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_target_analysis_plan', ('settings', 'proposal_bounds', 'max_artifact_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_observations'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_evidence_ids'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_controls'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_summary_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_rationale_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_limitation_items'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_limitation_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_prompt_actions'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_prompt_artifacts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_prompt_checks'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_prompt_gaps'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_post_build_security_assessment', ('settings', 'bounds', 'max_prompt_notes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'repair_bounds', 'max_system_packages'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'repair_bounds', 'max_environment_vars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'repair_bounds', 'max_dependency_restores'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'repair_bounds', 'max_reason_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'repair_bounds', 'max_change_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'collation', 'model_pass', 'max_claims_per_component'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'collation', 'model_pass', 'min_citations_per_claim'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'collation', 'model_pass', 'max_citations_per_claim'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_security_tagging', ('settings', 'collation', 'model_pass', 'max_claim_chars'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_package_assembly', ('settings', 'max_scopes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_package_assembly', ('settings', 'max_units_per_scope'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_package_assembly', ('settings', 'max_entry_points_per_package'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_package_assembly', ('settings', 'max_sinks_per_package'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_package_assembly', ('settings', 'max_guards_per_package'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_package_assembly', ('settings', 'max_findings_per_package'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_review_package_assembly', ('settings', 'max_dependencies_per_package'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_document_issue_analysis', ('settings', 'max_comments_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_document_issue_analysis', ('settings', 'max_comment_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_document_issue_analysis', ('settings', 'max_prose_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_document_issue_analysis', ('settings', 'max_prose_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_document_issue_analysis', ('settings', 'max_issue_records'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_artifact_indexing', ('settings', 'max_artifacts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_artifact_indexing', ('settings', 'max_artifact_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_artifact_indexing', ('settings', 'max_strings_per_artifact'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_artifact_indexing', ('settings', 'max_symbols_per_artifact'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_cbmc_analysis', ('settings', 'max_proof_runs'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_formalization', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_formalization', ('settings', 'memory'), category='execution', value_type='memory'),
    OperationalSetting('job_lean_formalization', ('settings', 'memory_swap'), category='execution', value_type='memory'),
    OperationalSetting('job_lean_formalization', ('settings', 'lean_num_threads'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_formalization', ('settings', 'lean_memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_formalization', ('settings', 'lean_max_heartbeats'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_formalization', ('settings', 'command_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_formalization', ('settings', 'max_source_excerpt_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_formalization', ('settings', 'max_negative_controls'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_source_only_judgment', ('settings', 'parallel_findings'), category='execution', value_type='positive_integer_or_auto'),
    OperationalSetting('job_source_only_judgment', ('settings', 'finding_timeout_seconds'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'max_requests_per_turn'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'max_window_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'max_search_matches'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'max_listed_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'models', 'default', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'models', 'default', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'models', 'default', 'max_queries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'models', 'default', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'models', 'default', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_source_only_judgment', ('settings', 'retry', 'max_attempts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'formulation_workers'), category='execution', value_type='positive_integer_or_auto'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'max_candidates'), category='coverage', value_type='positive_integer_or_all'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'max_excerpt_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'max_lean_module_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'memory'), category='execution', value_type='memory'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'memory_swap'), category='execution', value_type='memory'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'lean_num_threads'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'lean_memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'lean_max_heartbeats'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'command_timeout_seconds'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'models', 'default', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'models', 'default', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'models', 'default', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'models', 'default', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'models', 'default', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'models', 'default', 'thinking_min_output_tokens'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'retry', 'max_attempts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'retry', 'retry_on_timeout'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'retry', 'retry_on_provider_error'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_finding_verification', ('settings', 'retry', 'retry_on_invalid_output'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_claim_intake', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_claim_intake', ('settings', 'run_findings'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_claim_intake', ('settings', 'run_states'), category='coverage', value_type='control_list'),
    OperationalSetting('job_lean_model_generation', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_model_generation', ('settings', 'target'), category='coverage', value_type='identifier_or_empty'),
    OperationalSetting('job_lean_model_generation', ('settings', 'boundary_functions'), category='coverage', value_type='control_list'),
    OperationalSetting('job_lean_model_generation', ('settings', 'previous_rounds'), category='coverage', value_type='control_list'),
    OperationalSetting('job_lean_model_generation', ('settings', 'program_memory_mb'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_model_generation', ('settings', 'program_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_model_generation', ('settings', 'lean_max_heartbeats'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_model_generation', ('settings', 'lean_memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_model_generation', ('settings', 'lean_num_threads'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_model_generation', ('settings', 'memory'), category='execution', value_type='memory'),
    OperationalSetting('job_lean_model_generation', ('settings', 'memory_swap'), category='execution', value_type='memory'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'max_statement_tries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'max_excerpt_lines'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'memory'), category='execution', value_type='memory'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'memory_swap'), category='execution', value_type='memory'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'lean_num_threads'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'lean_memory_mb'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'lean_max_heartbeats'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'models', 'default', 'thinking_min_output_tokens'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'retry', 'max_attempts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'retry', 'retry_on_timeout'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'retry', 'retry_on_provider_error'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_proposition_freeze', ('settings', 'retry', 'retry_on_invalid_output'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_statement_check', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_statement_check', ('settings', 'max_source_characters'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_statement_check', ('settings', 'parallel_questions'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_statement_check', ('settings', 'models', 'default', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_statement_check', ('settings', 'models', 'default', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_statement_check', ('settings', 'models', 'default', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_statement_check', ('settings', 'models', 'default', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_statement_check', ('settings', 'models', 'default', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_statement_check', ('settings', 'models', 'default', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_statement_check', ('settings', 'models', 'default', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_statement_check', ('settings', 'models', 'default', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_statement_check', ('settings', 'retry', 'max_attempts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_statement_check', ('settings', 'retry', 'retry_on_timeout'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_statement_check', ('settings', 'retry', 'retry_on_provider_error'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_statement_check', ('settings', 'retry', 'retry_on_invalid_output'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_correspondence', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_correspondence', ('settings', 'cases'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_correspondence', ('settings', 'controls'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_correspondence', ('settings', 'group_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_correspondence', ('settings', 'seed'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_correspondence', ('settings', 'total_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_fact_proof', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_fact_proof', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_fact_proof', ('settings', 'total_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_determination', ('settings', 'workers'), category='execution', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'tries_per_function'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'proof_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'rounds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'cases'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'seed'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'edits'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'total_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'model'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'provider'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'reasoning'), category='coverage', value_type='identifier'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'max_input_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'max_output_tokens'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'max_queries'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'timeout_seconds'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'models', 'default', 'thinking_min_output_tokens'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'retry', 'max_attempts'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_lean_determination', ('settings', 'retry', 'retry_on_timeout'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_determination', ('settings', 'retry', 'retry_on_provider_error'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_determination', ('settings', 'retry', 'retry_on_invalid_output'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_round_record', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_coverage_indexing', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_lean_history', ('settings', 'enabled'), category='coverage', value_type='boolean'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_generated_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_generated_total_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_cfg_functions_per_file'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_cfg_blocks_per_function'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_tree_sitter_ast', ('settings', 'max_cfg_edges_per_function'), category='coverage', value_type='positive_integer'),
)

# Operational settings retired from shipped TOML in 8a016cff (T-5028/T-5035) and immutable-pipeline AAA migration.
# Not configurable on new runs, but admitted when comparing prior immutable run snapshots.
RETIRED_OPERATIONAL_SETTINGS: tuple[OperationalSetting, ...] = (
    OperationalSetting('job_codeql_analysis', ('settings', 'database_bytes_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_codeql_analysis', ('settings', 'database_file_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'attack_chains', 'max_challenge_cells'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'attack_chains', 'max_queries'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'attack_chains', 'max_turns'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'hunt_max_menu_partitions'), category='coverage', value_type='nonnegative_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'packages', 'hunt_menu_partition_size'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_inference_security_review', ('settings', 'triage', 'max_leads'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'artifact_count_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_language_build', ('settings', 'wasm', 'workspace_file_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_openvex_export', ('settings', 'max_artifact_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_openvex_export', ('settings', 'max_total_input_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_poc_generation', ('settings', 'build', 'workspace_bytes_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_project_build', ('settings', 'artifact_count_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_workspace_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_planning', ('settings', 'bounds', 'max_workspace_files'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_remediation_validation', ('settings', 'bounds', 'max_workspace_bytes'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_sanitizer_build', ('settings', 'artifact_count_limit'), category='coverage', value_type='positive_integer'),
    OperationalSetting('job_sanitizer_build', ('settings', 'max_units'), category='coverage', value_type='positive_integer'),
)

# Existing operational settings whose default values were newly materialized in resolved_document.
_IMPLICIT_OPERATIONAL_DEFAULTS: dict[tuple[str, ...], int | float | str | list[str]] = {
    ('jobs', 'job_codeql_analysis', 'settings', 'minimum_codeql_query_level'): "HIGH",
    ('jobs', 'job_codeql_analysis', 'settings', 'csharp_source_fallback'): True,
    ('jobs', 'job_codeql_analysis', 'settings', 'csharp_threat_models'): ["file"],
    ('jobs', 'job_artifact_security_analysis', 'settings', 'blint_memory'): "4g",
    ('jobs', 'job_debug_symbol_indexing', 'settings', 'reader', 'max_dump_bytes'): 2147483648,
    ('jobs', 'job_debug_symbol_indexing', 'settings', 'reader', 'max_records_total'): 4000000,
    ('jobs', 'job_debug_symbol_indexing', 'settings', 'reader', 'memory'): "4g",
    ('jobs', 'job_results_repository_push', 'settings', 'max_rate_limit_wait_seconds'): 14400,
    ('runtime', 'operation_progress_interval_seconds'): 60.0,
    ('runtime', 'operation_sample_interval_seconds'): 1.0,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'min_requests_per_turn'): 1,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'max_requests_per_turn'): 12,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'max_text_chars'): 4000,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'max_list_items'): 20,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'max_citations'): 12,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'max_hypotheses'): 4,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'max_obligations_per_batch'): 48,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'high_reasoning_tokens_per_subject'): 1250,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'standard_tokens_per_subject'): 250,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'max_assessor_rounds'): 16,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'cannot_verify_review_share'): 1.0,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'first_pass_profile'): '',
    ('jobs', 'job_owasp_control_assessment', 'settings', 'failure_verifier_profile'): '',
    ('jobs', 'job_owasp_control_assessment', 'settings', 'only_batches'): [],
    ('jobs', 'job_program_reachability', 'settings', 'clean_full_builds'): [],
    ('jobs', 'job_owasp_control_assessment', 'settings', 'only_controls'): [],
    ('jobs', 'job_owasp_control_assessment', 'settings', 'skip_controls'): [],
    ('jobs', 'job_owasp_control_assessment', 'settings', 'macro_facts'): '',
    ('jobs', 'job_owasp_control_assessment', 'settings', 'macro_facts_sha256'): '',
    ('jobs', 'job_owasp_control_assessment', 'settings', 'compiled_branches'): '',
    ('jobs', 'job_owasp_control_assessment', 'settings', 'compiled_branches_sha256'): '',
    ('jobs', 'job_owasp_control_assessment', 'settings', 'handler_questions'): False,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'network_first'): False,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'max_questions'): 0,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'wider_repeats'): False,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'whole_source_lookups'): False,
    ('jobs', 'job_independent_review_club', 'settings', 'coordination', 'quick_look_promoted_areas'): 0,
    ('jobs', 'job_independent_review_club', 'settings', 'coordination', 'remaining_claim_rounds'): 0,
    # 0: a run frozen before the stall limit had only the total cap.
    ('jobs', 'job_independent_review_club', 'settings', 'deadlines', 'stage_stall_seconds'): 0,
    ('jobs', 'job_inference_security_review', 'settings', 'budgets', 'stage_stall_seconds'): 0,
    ('jobs', 'job_inference_security_review', 'settings', 'budgets', 'min_requests_per_turn'): 1,
    ('jobs', 'job_inference_security_review', 'settings', 'budgets', 'max_requests_per_turn'): 16,
    ('jobs', 'job_inference_security_review', 'settings', 'budgets', 'max_window_lines'): 120,
    ('jobs', 'job_inference_security_review', 'settings', 'hunting', 'max_mission_chars'): 1000,
    ('jobs', 'job_inference_security_review', 'settings', 'hunting', 'max_text_chars'): 600,
    ('jobs', 'job_poc_generation', 'settings', 'bounds', 'max_functions'): 2,
    ('jobs', 'job_poc_generation', 'settings', 'bounds', 'min_requests_per_turn'): 1,
    ('jobs', 'job_poc_generation', 'settings', 'bounds', 'max_requests_per_turn'): 8,
    ('jobs', 'job_poc_generation', 'settings', 'bounds', 'max_window_lines'): 120,
    ('jobs', 'job_poc_generation', 'settings', 'bounds', 'max_declaration_rows'): 8,
    ('jobs', 'job_poc_generation', 'settings', 'bounds', 'max_declaration_name_chars'): 128,
    ('jobs', 'job_poc_generation', 'settings', 'bounds', 'max_harness_bytes'): 24576,
    ('jobs', 'job_remediation_planning', 'settings', 'bounds', 'min_requests_per_turn'): 1,
    ('jobs', 'job_remediation_planning', 'settings', 'bounds', 'max_requests_per_turn'): 4,
    ('jobs', 'job_remediation_planning', 'settings', 'bounds', 'max_window_lines'): 120,
    ('jobs', 'job_remediation_planning', 'settings', 'bounds', 'max_id_items'): 64,
    ('jobs', 'job_remediation_validation', 'settings', 'bounds', 'min_requests_per_turn'): 1,
    ('jobs', 'job_remediation_validation', 'settings', 'bounds', 'max_requests_per_turn'): 4,
    ('jobs', 'job_remediation_validation', 'settings', 'bounds', 'max_window_lines'): 120,
    ('jobs', 'job_remediation_validation', 'settings', 'bounds', 'max_id_items'): 64,
    ('jobs', 'job_target_analysis_plan', 'settings', 'feedback', 'min_documents'): 1,
    ('jobs', 'job_security_tagging', 'settings', 'collation', 'model_pass', 'max_claims_per_component'): 32,
    ('jobs', 'job_security_tagging', 'settings', 'collation', 'model_pass', 'min_citations_per_claim'): 1,
    ('jobs', 'job_security_tagging', 'settings', 'collation', 'model_pass', 'max_citations_per_claim'): 8,
    ('jobs', 'job_security_tagging', 'settings', 'collation', 'model_pass', 'max_claim_chars'): 512,
    ('jobs', 'job_review_package_assembly', 'settings', 'max_scopes'): 500,
    ('jobs', 'job_review_package_assembly', 'settings', 'max_units_per_scope'): 24,
    ('jobs', 'job_review_package_assembly', 'settings', 'max_entry_points_per_package'): 64,
    ('jobs', 'job_review_package_assembly', 'settings', 'max_sinks_per_package'): 96,
    ('jobs', 'job_review_package_assembly', 'settings', 'max_guards_per_package'): 64,
    ('jobs', 'job_review_package_assembly', 'settings', 'max_findings_per_package'): 96,
    ('jobs', 'job_review_package_assembly', 'settings', 'max_dependencies_per_package'): 64,
    ('jobs', 'job_document_issue_analysis', 'settings', 'max_comments_per_file'): 2000,
    ('jobs', 'job_document_issue_analysis', 'settings', 'max_comment_bytes'): 16384,
    ('jobs', 'job_document_issue_analysis', 'settings', 'max_prose_records'): 20000,
    ('jobs', 'job_document_issue_analysis', 'settings', 'max_prose_bytes'): 16384,
    ('jobs', 'job_document_issue_analysis', 'settings', 'max_issue_records'): 10000,
    ('jobs', 'job_artifact_indexing', 'settings', 'max_artifacts'): 5000,
    ('jobs', 'job_artifact_indexing', 'settings', 'max_artifact_bytes'): 268435456,
    ('jobs', 'job_artifact_indexing', 'settings', 'max_strings_per_artifact'): 4000,
    ('jobs', 'job_artifact_indexing', 'settings', 'max_symbols_per_artifact'): 10000,
    ('jobs', 'job_cbmc_analysis', 'settings', 'max_proof_runs'): 64,
    ('jobs', 'job_esbmc_analysis', 'settings', 'max_proof_runs'): 64,
    ('jobs', 'job_esbmc_analysis', 'settings', 'memory_mib'): 512,
    ('jobs', 'job_evidence_collection', 'settings', 'cppcheck_max_files_per_invocation'): 5000,
    ('jobs', 'job_tree_sitter_ast', 'settings', 'max_generated_files'): 1024,
    ('jobs', 'job_tree_sitter_ast', 'settings', 'max_generated_total_bytes'): 67108864,
    ('jobs', 'job_tree_sitter_ast', 'settings', 'max_cfg_functions_per_file'): 2000,
    ('jobs', 'job_tree_sitter_ast', 'settings', 'max_cfg_blocks_per_function'): 4096,
    ('jobs', 'job_tree_sitter_ast', 'settings', 'max_cfg_edges_per_function'): 16384,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_data_stores'): 200,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_external_entities'): 200,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_boundaries'): 200,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_assets'): 500,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_roles'): 100,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_assumptions'): 300,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_pieces'): 32,
    ('jobs', 'job_threat_model_generation', 'settings', 'min_piece_elements'): 1,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_threats_per_piece'): 500,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_evidence_refs_per_threat'): 6,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_mitigation_refs_per_threat'): 6,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_link_depth'): 16,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_callee_queries'): 256,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_owasp_records'): 4000,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_declaration_records'): 4000,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_svg_nodes'): 120,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_svg_edges'): 300,
    ('jobs', 'job_threat_model_generation', 'settings', 'svg_canvas_max_width'): 3200,
    ('jobs', 'job_threat_model_generation', 'settings', 'svg_canvas_max_height'): 2400,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_tm7_threats'): 4000,
    ('jobs', 'job_threat_model_generation', 'settings', 'max_core_bundle_kb'): 6144,
    ('turn_limits', 'response_remediation_attempts'): 3,
    ('inference', 'continue_copilot_sessions'): True,
    ('inference', 'provider_wait_seconds'): 600,
    ('vetting', 'reachable_only'): False,
    ('vetting', 'not_reachable_is_proof'): True,
    ('vetting', 'allow_missing_reachability'): True,
    ('vetting', 'allow_files_not_built'): True,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'admit_true_but_harmless'): True,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'admit_not_real'): False,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'outage_fallback_model'): "",
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'second_opinion_profile'): "",
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'check_admitted'): "none",
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'max_unusable_share'): 1.0,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'max_questions'): "all",
    # 0: a run frozen before these settings showed no functions that prepare the values.
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'max_setup_bytes'): 0,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'max_setup_lines'): 40,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'max_context_setup_bytes'): 0,
    # A run frozen before the third look left its undecided leads as they were.
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'third_look'): False,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'third_look_profile'): "third_look",
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'third_look_batch_size'): 1,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'third_look_rounds'): 4,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'third_look_reads'): 4,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'third_look_bytes'): 24_576,
    ('jobs', 'job_inference_security_review', 'settings', 'first_check', 'third_look_undecided'): "review",
    ('jobs', 'job_inference_security_review', 'settings', 'packages', 'max_view_caller_bytes'): 0,
    ('jobs', 'job_inference_security_review', 'settings', 'packages', 'max_view_caller_lines'): 60,
    ('jobs', 'job_inference_security_review', 'settings', 'packages', 'max_view_callers'): 6,
    ('jobs', 'job_inference_security_review', 'settings', 'packages', 'max_view_setup_bytes'): 0,
    ('jobs', 'job_inference_security_review', 'settings', 'packages', 'max_view_setup_lines'): 80,
    # Empty: a run frozen before the setting asked one verifier.
    ('jobs', 'job_inference_security_review', 'settings', 'verification', 'independent_verifiers'): [],
    # Every claim of the club that passed the issue gate was verified.
    ('jobs', 'job_inference_security_review', 'settings', 'club_verification', 'known_route_only'): False,
    ('jobs', 'job_inference_security_review', 'settings', 'club_verification', 'min_floor'): "",
    ('jobs', 'job_inference_security_review', 'settings', 'club_verification', 'min_ceiling'): "",
    ('jobs', 'job_inference_security_review', 'settings', 'club_verification', 'max_claims'): 0,
    ('jobs', 'job_owasp_control_assessment', 'settings', 'check_cards', 'min_places_per_control'): 3,
}


def _implicit_section_defaults() -> dict[tuple[str, ...], Mapping[str, Any]]:
    from .capacity import CapacitySettings
    from .efficacy_report import EfficacyReportSettings
    from .host_disk import HostDiskSettings
    from .inference_settings import InferenceSettings
    from .timeouts import TimeoutSettings
    from .vetting import SEVERITY_LEVELS
    # Keep historical d26ca274 section defaults frozen so persisted configuration revisions
    # predating these tables verify base_resolved_sha256 without drift, while widened shipped
    # appsec-review.toml values classify cleanly as coverage operational deltas.
    # A job added to the review graph needs its entry here too: the settings that mean it did not run
    # ("enabled": False). Without it the job's settings count as a change that is not allowed, and every
    # restart of a run frozen before the job existed is refused.
    return {
        ("reporting", "efficacy_report"): EfficacyReportSettings().view(),
        ("inference",): InferenceSettings().view(),
        ("capacity",): CapacitySettings().view(),
        ("host_disk",): HostDiskSettings().view(),
        ("timeouts",): TimeoutSettings().view(),
        # A run frozen before the table existed vetted every issue.
        ("vetting",): {"severities": list(SEVERITY_LEVELS), "reachable_only": False, "not_reachable_is_proof": True,
                       "allow_missing_reachability": True, "allow_files_not_built": True},
        ("turn_limits",): {
            "min_requests_per_turn": 1,
            "max_requests_per_turn": 12,
            "max_window_lines": 120,
            "response_remediation_attempts": 3,
        },
        ("jobs", "job_inference_security_review", "settings", "reach_judgments"): {
            "enabled": False,       # a run frozen without the section never asked these questions
            "batch_size": 10,
            "model_profile": "first_check",
            "max_function_lines": 400,
            "outage_fallback_model": "",
        },
        ("jobs", "job_target_analysis_plan", "settings", "proposal_bounds"): {
            "max_proposals": 256,
            "max_scope_files": 10_000,
            "max_dependencies": 128,
            "max_reason_bytes": 2048,
            "max_artifact_bytes": 33_554_432,
        },
        ("jobs", "job_post_build_security_assessment", "settings", "bounds"): {
            "max_observations": 64,
            "max_evidence_ids": 16,
            "max_controls": 16,
            "max_summary_chars": 2000,
            "max_rationale_chars": 2000,
            "max_limitation_items": 32,
            "max_limitation_chars": 512,
            "max_prompt_actions": 200,
            "max_prompt_artifacts": 200,
            "max_prompt_checks": 500,
            "max_prompt_gaps": 100,
            "max_prompt_notes": 100,
        },
        ("jobs", "job_project_build", "settings", "repair_bounds"): {
            "max_system_packages": 64,
            "max_environment_vars": 16,
            "max_dependency_restores": 8,
            "max_reason_bytes": 4096,
            "max_change_chars": 128,
        },
        # A run frozen before the first check had none: the same as a section that is switched off.
        ("jobs", "job_inference_security_review", "settings", "first_check"): {
            "enabled": False,
            "admit_true_but_harmless": True,
            "admit_undecided": True,
            "admit_not_real": False,
            "outage_fallback_model": "",
            "second_opinion_profile": "",
            "check_admitted": "none",
            "max_unusable_share": 1.0,
            "max_questions": "all",
            "batch_size": 10,
            "model_profile": "first_check",
            "max_function_lines": 160,
            "max_excerpt_lines": 80,
            "max_context_lines": 400,
            "max_setup_bytes": 0,
            "max_setup_lines": 40,
            "max_context_setup_bytes": 0,
            "third_look": False,
            "third_look_profile": "third_look",
            "third_look_batch_size": 1,
            "third_look_rounds": 4,
            "third_look_reads": 4,
            "third_look_bytes": 24_576,
            "third_look_undecided": "review",
        },
        ("jobs", "job_inference_security_review", "settings", "club_verification"): {
            "known_route_only": False, "min_floor": "", "min_ceiling": "", "max_claims": 0,
        },
        ("jobs", "job_inference_security_review", "settings", "pre_vetting"): {
            "model_profile": "first_check",
            "batch_size": 20,
        },
        ("jobs", "job_inference_security_review", "settings", "models", "first_check"): {
            "provider": "claude-cli",
            "model": "claude-haiku-5-5",
            "reasoning": "medium",
            "max_input_tokens": 128_000,
            "max_output_tokens": 32_000,
            "max_queries": 0,
            "max_turns": 1,
            "timeout_seconds": TimeoutSettings().quick_model_seconds,
            "thinking_min_output_tokens": 4096,
        },
        # Used only when ``first_check.second_opinion_profile`` names it.
        ("jobs", "job_inference_security_review", "settings", "models", "second_opinion"): {
            "provider": "claude-cli",
            "model": "claude-sonnet-5-5",
            "reasoning": "medium",
            "max_input_tokens": 128_000,
            "max_output_tokens": 32_000,
            "max_queries": 0,
            "max_turns": 1,
            "timeout_seconds": TimeoutSettings().detailed_model_seconds,
            "thinking_min_output_tokens": 4096,
        },
        # Used only when ``first_check.third_look`` is on.
        ("jobs", "job_inference_security_review", "settings", "models", "third_look"): {
            "provider": "claude-cli",
            "model": "claude-haiku-5-5",
            "reasoning": "medium",
            "max_input_tokens": 128_000,
            "max_output_tokens": 32_000,
            "max_queries": 0,
            "max_turns": 1,
            "timeout_seconds": TimeoutSettings().quick_model_seconds,
            "thinking_min_output_tokens": 4096,
        },
        # Used only when ``verification.independent_verifiers`` names it; a run frozen before it asked one verifier.
        ("jobs", "job_inference_security_review", "settings", "models", "verifier_second"): {
            "provider": "copilot-sdk",
            "model": "gemini-4-neon",
            "reasoning": "high",
            "max_input_tokens": 200_000,
            "max_output_tokens": 64_000,
            "max_queries": 24,
            "max_turns": 4,
            "timeout_seconds": 360,
            "thinking_min_output_tokens": 4096,
        },
        # Used only when ``quick_look_promoted_areas`` is above 0; a run without it took no quick look.
        ("jobs", "job_independent_review_club", "settings", "models", "quick_look"): {
            "provider": "copilot-sdk",
            "model": "claude-haiku-5.5",
            "reasoning": "low",
            "max_input_tokens": 32_000,
            "max_output_tokens": 8_000,
            "max_queries": 0,
            "max_turns": 1,
            "timeout_seconds": 300,
            "thinking_min_output_tokens": 4096,
        },
        # A run without control groups asked every control in full.
        ("jobs", "job_owasp_control_assessment", "settings", "control_groups"): {
            "low": [], "medium": [], "low_effort": "full", "medium_effort": "full", "high_effort": "full",
            "sample_share": 0.1, "model_profile": "",
        },
        # A run without check cards asked none of their questions.
        ("jobs", "job_owasp_control_assessment", "settings", "check_cards"): {"enabled": False, "max_places": 0},
        # The optional cheaper model of the OWASP workbench; a run without it has none.
        ("jobs", "job_owasp_control_assessment", "settings", "models", "quick"): {
            "enabled": False,
            "provider": "claude-cli",
            "model": "claude-haiku-5-5",
            "reasoning": "low",
            "max_input_tokens": 100_000,
            "max_output_tokens": 8_000,
            "timeout_seconds": 120,
            "retries": 1,
        },
        # The second verifier of failed controls; a run without it has none.
        ("jobs", "job_owasp_control_assessment", "settings", "models", "failure_verifier"): {
            "enabled": False,
            "provider": "copilot-sdk",
            "model": "claude-opus-5.6",
            "reasoning": "high",
            "max_input_tokens": 256_000,
            "max_output_tokens": 64_000,
            "timeout_seconds": 600,
            "retries": 1,
        },
        # A run frozen before this job existed.
        ("jobs", "job_program_reachability"): {
            "name": "program_reachability",
            "workers": 1,
            "settings": {
                "enabled": False,
                "accepted_empty_tables": [],
                "clean_full_builds": [],
                "attempts": 2,
                "max_memory_mb": 16_384,
                "memory_wait_seconds": 3600,
                "query_timeout_seconds": 7200,
                "query_total_timeout_seconds": 86_400,
                "wait_timeout_seconds": 86_400,
                "build_memory_mb": 8192,
                "build_timeout_seconds": 14_400,
                "free_disk_mb": 20_480,
                "database_growth_mb": 25_600,
            },
            "steps": {
                "analyse": {"workers": 1, "tasks": {"databases": {}}},
                "acceptance": {"workers": 1, "tasks": {"publish_handoff": {}}},
            },
        },
        # A run frozen before this job existed: the same as the job switched off.
        ("jobs", "job_input_route_index"): {
            "name": "input_route_index",
            "workers": 1,
            "settings": {"enabled": False, "build_memory_mb": 4096, "build_timeout_seconds": 3600},
            "steps": {
                "index": {"workers": 1, "tasks": {"stores": {}}},
                "acceptance": {"workers": 1, "tasks": {"publish_handoff": {}}},
            },
        },
        # A run frozen before this job existed: the same as the job switched off.
        ("jobs", "job_linked_binary_index"): {
            "name": "linked_binary_index",
            "workers": 1,
            "settings": {
                "enabled": False,
                "docker_context": "",
                "docker_host": "",
                "docker_network": "",
                "docker_image": "",
                "docker_image_id": "",
                "isolation": "process",
                "tool_sha256": "",
                "threads": 6,
                "memory_mb": 8192,
                "memory_wait_seconds": 3600,
                "free_disk_mb": 61_440,
                "timeout_seconds": 14_400,
                "total_timeout_seconds": 43_200,
                "max_binaries": 0,
                "binaries": [],
            },
            "steps": {
                "index": {"workers": 1, "tasks": {"binaries": {}}},
                "acceptance": {"workers": 1, "tasks": {"publish_handoff": {}}},
            },
        },
        # A run frozen before this job existed: the same as the job switched off.
        ("jobs", "job_library_reachability"): {
            "name": "library_reachability",
            "workers": 1,
            "settings": {
                "enabled": False,
                "processes": 8,
                "memory_mib": 4096,
                "max_paths": 5,
                "cache_root": "data/caches/library-reachability",
                "releases_root": "data/library-releases",
                "environment": [],
            },
            "steps": {
                "analyse": {"workers": 1, "tasks": {"libraries": {}}},
                "acceptance": {"workers": 1, "tasks": {"publish_handoff": {}}},
            },
        },
        # Runs frozen before the jobs for bounded checks with ESBMC and for decisions with Lean existed: all of them off.
        ("jobs", "job_esbmc_analysis"): {
            "name": "esbmc_analysis",
            "workers": 1,
            "settings": {
                "enabled": False,
                "tool_id": "tool-esbmc",
                "max_scopes": 512,
                "max_seeds_per_scope": 512,
                "max_translation_units": 512,
                "max_functions": 1024,
                "max_output_bytes": 16_777_216,
                "max_source_bytes": 134_217_728,
                "max_source_files": 200_000,
                "max_instructions": 2_000_000,
                "max_properties": 5000,
                "max_property_summaries": 16,
                "max_trace_steps": 24,
                "max_trace_value_chars": 200,
                "max_dependencies": 64,
                "memory_mib": 4096,
                "command_timeout_seconds": 60,
                "function_timeout_seconds": 240,
                "total_timeout_seconds": 1200,
                "input_limits": [4, 16, 80],
                "unwind_limits": [6, 20, 84],
                "max_proof_runs": 4096,
            },
            "steps": {
                "load": {"workers": 1, "tasks": {"accepted_inputs": {}}},
                "analyze": {"workers": 1, "tasks": {"bounded_checks": {}}},
                "acceptance": {"workers": 1, "tasks": {"publish_handoff": {}}},
            },
        },
        ("jobs", "job_lean_claim_intake"): {
            "name": "lean_claim_intake",
            "description": "Turn supplied, scanned, reviewed and earlier findings into one set of claims about this source.",
            "workers": 1,
            "settings": {"enabled": False, "run_findings": True, "run_states": [], "lists": [], "sarif": []},
            "steps": {"collect": {"workers": 1, "tasks": {"claims": {}}}},
        },
        ("jobs", "job_lean_model_generation"): {
            "name": "lean_model_generation",
            "description": "Generate Lean models from compiled C and C++ for contracted components and keep what did not change.",
            "workers": 1,
            "settings": {
                "enabled": False,
                "contracts_dir": "data/lean/components",
                "target": "",
                "previous_rounds": [],
                "boundary_functions": [],
                "other_projects_tool_id": "",
                "program_seconds": 1800,
                "program_memory_mb": 4096,
                "tool_id": "tool-lean",
                "memory": "4g",
                "memory_swap": "4g",
                "lean_num_threads": 2,
                "lean_memory_mb": 3072,
                "lean_max_heartbeats": 200_000,
            },
            "steps": {"generate": {"workers": 1, "tasks": {"component_models": {}}}},
        },
        ("jobs", "job_lean_proposition_freeze"): {
            "name": "lean_proposition_freeze",
            "description": "Freeze one Lean statement for each claim, or record why there is none, before any proof search.",
            "workers": 1,
            "settings": {
                "enabled": False,
                "tool_id": "tool-lean",
                "workers": 2,
                "max_statement_tries": 3,
                "max_excerpt_lines": 400,
                "memory": "4g",
                "memory_swap": "4g",
                "lean_num_threads": 2,
                "lean_memory_mb": 3072,
                "lean_max_heartbeats": 200_000,
                "models": {
                    "default": {
                        "provider": "claude-cli",
                        "model": "claude-sonnet-4-6",
                        "reasoning": "high",
                        "max_input_tokens": 128_000,
                        "max_output_tokens": 16_384,
                        "max_queries": 0,
                        "max_turns": 2,
                        "timeout_seconds": 900,
                        "thinking_min_output_tokens": 2048,
                    },
                },
                "retry": {
                    "max_attempts": 3,
                    "retry_on_timeout": True,
                    "retry_on_provider_error": True,
                    "retry_on_invalid_output": True,
                },
            },
            "steps": {"publish": {"workers": 1, "tasks": {"statements": {}}}},
        },
        ("jobs", "job_lean_statement_check"): {
            "name": "lean_statement_check",
            "description": "Ask an independent model whether each frozen Lean statement matches its finding and whether the source supports each assumption.",
            "workers": 1,
            "settings": {
                "enabled": False,
                "max_source_characters": 60_000,
                "parallel_questions": 4,
                "models": {
                    "default": {
                        "provider": "claude-cli",
                        "model": "claude-sonnet-5-5",
                        "reasoning": "high",
                        "max_input_tokens": 128_000,
                        "max_output_tokens": 16_384,
                        "max_queries": 0,
                        "max_turns": 2,
                        "timeout_seconds": 360,
                    },
                },
                "retry": {
                    "max_attempts": 3,
                    "retry_on_timeout": True,
                    "retry_on_provider_error": True,
                    "retry_on_invalid_output": True,
                },
            },
            "steps": {"check": {"workers": 1, "tasks": {"statement_questions": {}}}},
        },
        ("jobs", "job_lean_correspondence"): {
            "name": "lean_correspondence",
            "description": "Compare generated Lean models with their native code and keep the records that still hold.",
            "workers": 1,
            "settings": {
                "enabled": False,
                "total_seconds": 7200,
                "group_size": 18,
                "cases": 500,
                "seed": 1,
                "controls": 12,
            },
            "steps": {"compare": {"workers": 1, "tasks": {"function_correspondence": {}}}},
        },
        ("jobs", "job_lean_fact_proof"): {
            "name": "lean_fact_proof",
            "description": "Prove what the code keeps true about its objects, once for all the claims that rest on it.",
            "workers": 1,
            "settings": {"enabled": False, "workers": 2, "total_seconds": 14400},
            "steps": {"publish": {"workers": 1, "tasks": {"facts": {}}}},
        },
        ("jobs", "job_lean_determination"): {
            "name": "lean_determination",
            "description": "Decide each claim by an accepted proof or a reproduced failing input, or record why neither exists.",
            "workers": 1,
            "settings": {
                "enabled": False,
                "workers": 2,
                "tries_per_function": 8,
                "proof_seconds": 7200,
                "rounds": 3,
                "cases": 300,
                "seed": 1,
                "edits": 12,
                "total_seconds": 14_400,
                "models": {
                    "default": {
                        "provider": "claude-cli",
                        "model": "claude-sonnet-5-5",
                        "reasoning": "high",
                        "max_input_tokens": 128_000,
                        "max_output_tokens": 32_768,
                        "max_queries": 0,
                        "max_turns": 2,
                        "timeout_seconds": 600,
                        "thinking_min_output_tokens": 4096,
                    },
                },
                "retry": {
                    "max_attempts": 3,
                    "retry_on_timeout": True,
                    "retry_on_provider_error": True,
                    "retry_on_invalid_output": True,
                },
            },
            "steps": {"publish": {"workers": 1, "tasks": {"decisions": {}}}},
        },
        ("jobs", "job_lean_round_record"): {
            "name": "lean_round_record",
            "description": "Save the round of each component contract, and the claims no contract covers, so that a later run can continue from them.",
            "workers": 1,
            "settings": {"enabled": False},
            "steps": {"publish": {"workers": 1, "tasks": {"round_record": {}}}},
        },
        ("jobs", "job_lean_coverage_indexing"): {
            "name": "lean_coverage_indexing",
            "description": "Index which functions and findings Lean covers, and what the build really contains of them.",
            "workers": 1,
            "settings": {"enabled": False},
            "steps": {"index": {"workers": 1, "tasks": {"lean_coverage": {}}}},
        },
        ("jobs", "job_lean_history"): {
            "name": "lean_history",
            "description": "Compare authored external assumptions and Lean declaration dependencies with baseline metadata.",
            "workers": 1,
            "settings": {"enabled": False, "assumptions": [], "declarations": []},
            "steps": {"compare": {"workers": 1, "tasks": {"declaration_history": {}}}},
        },
        ("jobs", "job_memory_introspection"): {
            "name": "memory_introspection",
            "workers": 2,
            "settings": {
                "enabled": False,
                "compile_workers": 2,
                "compile_batch_units": 40,
                "scan_workers": 2,
                "scan_seconds_per_file": 90,
                "scan_max_file_bytes": 6_000_000,
                "scan_worker_memory_bytes": 419_430_400,
                "read_workers": 8,
            },
            "steps": {
                "load": {"workers": 1, "tasks": {"accepted_inputs": {}}},
                "evidence": {"workers": 2, "tasks": {"compile_missing_ir": {}, "scan_sources": {}}},
                "analyze": {"workers": 1, "tasks": {"join_routes": {}}},
                "acceptance": {"workers": 1, "tasks": {"publish_handoff": {}}},
            },
        },
    }


def _valid_operational_value(setting: OperationalSetting, value: Any) -> bool:
    if setting.value_type == "memory":
        return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*[mg]", value) is not None
    if setting.value_type == "boolean":
        return type(value) is bool
    if setting.value_type == "linked_binary":
        from .linked_binary_index import problem
        return not problem(setting.path[-1], value)
    if setting.value_type == "codeql_query_level":
        from appsec_review.codeql.query_policy import LEVELS
        return isinstance(value, str) and value.upper() in LEVELS
    if setting.value_type == "codeql_threat_models":
        from appsec_review.codeql.query_policy import parse_threat_models
        try:
            return parse_threat_models(value) is not None
        except ValueError:
            return False
    if setting.value_type == "first_check_admitted":
        from appsec_review.review.lead_triage_settings import CHECK_ADMITTED
        return isinstance(value, str) and value in CHECK_ADMITTED
    if setting.value_type == "third_look_undecided":
        from appsec_review.review.lead_triage_settings import THIRD_LOOK_UNDECIDED
        return isinstance(value, str) and value in THIRD_LOOK_UNDECIDED
    if setting.value_type == "control_list":
        return isinstance(value, (list, tuple)) and all(isinstance(item, str) and item for item in value)
    if setting.value_type == "batch_list":
        from .owasp import batch_names
        try:
            return batch_names(value) is not None
        except ValueError:
            return False
    if setting.value_type == "verifier_list":
        from .inference_review import independent_verifier_names
        try:
            return value == [] or bool(independent_verifier_names(value, ".".join(setting.path)))
        except ValueError:
            return False
    if setting.value_type == "data_file_or_empty":
        from .owasp import macro_facts_path
        return isinstance(value, str) and macro_facts_path(value)
    if setting.value_type == "sha256_or_empty":
        return isinstance(value, str) and re.fullmatch(r"(?:[0-9a-f]{64})?", value) is not None
    if setting.value_type == "group_effort":
        from .owasp import GroupEffort
        return isinstance(value, str) and value in {item.value for item in GroupEffort}
    if setting.value_type == "identifier_or_empty" and value == "":
        return True
    if setting.value_type in {"identifier", "identifier_or_empty"}:
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value) is not None
    if setting.value_type == "rule":
        return isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}/[1-9][0-9]{0,3}", value) is not None
    if setting.value_type == "model_list":
        from .inference_settings import valid_model_list
        return valid_model_list(value)
    if setting.value_type == "severity_or_empty":
        from .vetting import SEVERITY_LEVELS
        return value == "" or value in SEVERITY_LEVELS
    if setting.value_type == "vetting_severities":
        from .vetting import valid_severities
        return valid_severities(value)
    if setting.value_type == "folder_or_empty":
        from .host_disk import valid_folder
        return valid_folder(value)
    if setting.value_type == "backoff":
        return (isinstance(value, (list, tuple)) and len(value) <= 16 and
                all(type(item) is int and 0 <= item <= 3600 for item in value) and
                list(value) == sorted(value))
    if setting.value_type == "positive_integer_or_all":
        return value == "all" or (type(value) is int and value > 0)
    if setting.value_type == "positive_integer_or_auto":
        return value == "auto" or (type(value) is int and value > 0)
    if setting.value_type == "share":
        return type(value) in (int, float) and 0 <= value <= 1
    integral = setting.value_type.endswith("integer")
    numeric = type(value) is int if integral else type(value) in (int, float)
    return numeric and (type(value) is int or math.isfinite(value)) and (
        value >= 0 if setting.value_type.startswith("nonnegative") else value > 0)


class MaterialConfigurationChange(ValueError):
    """A configuration change needs more than operational-setting admission."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


_CODEQL_WINDOWS_ANALYSIS = ("jobs", "job_codeql_analysis", "settings", "windows_analysis")


def _require_windows_analysis(value: Any) -> None:
    from .codeql import parse_windows_analysis
    try:
        parse_windows_analysis(value)
    except ValueError as exc:
        raise MaterialConfigurationChange(
            f"operational setting must be valid: {'.'.join(_CODEQL_WINDOWS_ANALYSIS)}: {exc}") from exc


_RISK_EXCEPTIONS = ("risk_exceptions",)
_DECLARED_ENTRY_POINTS = ("declared_entry_points",)
# Hashes that pin a data file shipped with the code. A repaired file changes its pin and makes its job run again.
_ASSET_PINS = (
    ("jobs", "job_codeql_analysis", "settings", "asset_lock_sha256"),
    ("jobs", "job_security_tagging", "settings", "taxonomy", "capability_rules_sha256"),
)


def _require_risk_exceptions(value: Any) -> None:
    from .risk_exceptions import parse_risk_exceptions
    try:
        parse_risk_exceptions(value)
    except ValueError as exc:
        raise MaterialConfigurationChange(f"operational setting must be valid: {exc}") from exc


def _require_declared_entry_points(value: Any) -> None:
    from .declared_entry_points import parse_declared_entry_points
    try:
        parse_declared_entry_points(value)
    except ValueError as exc:
        raise MaterialConfigurationChange(f"operational setting must be valid: {exc}") from exc


_HOST_LISTS = {_RISK_EXCEPTIONS: _require_risk_exceptions,
               _DECLARED_ENTRY_POINTS: _require_declared_entry_points}


def _development(path: tuple[str, ...]) -> bool:
    """``jobs.<job>.development``: loader-validated, development-profile-only input overrides."""
    return len(path) >= 3 and path[0] == "jobs" and path[2] == "development"


def operational_changes(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return exact admitted deltas, rejecting every other changed field."""
    if not isinstance(before, Mapping) or not isinstance(after, Mapping):
        raise ValueError("resolved configuration must be an object")
    from .development import DEVELOPMENT_PROFILES, parse_job_development, reject_development
    for doc in (before, after):
        for layer_key in ("configuration_overlay", "configuration_exclusions"):
            layer_meta = doc.get(layer_key)
            if isinstance(layer_meta, Mapping) and isinstance(layer_meta.get("document"), Mapping):
                try:
                    reject_development(layer_meta["document"], layer_key)
                except ValueError as exc:
                    raise MaterialConfigurationChange(str(exc)) from exc
    declarations = {setting.resolved_path: setting for setting in OPERATIONAL_SETTINGS}
    source_declarations = {setting.source_path: setting for setting in OPERATIONAL_SETTINGS}
    retired_declarations = {setting.resolved_path: setting for setting in RETIRED_OPERATIONAL_SETTINGS}
    retired_source_declarations = {setting.source_path: setting for setting in RETIRED_OPERATIONAL_SETTINGS}
    changes: list[dict[str, Any]] = []
    material: list[str] = []

    def _validate_development_change(job_id: str, left_dev: Any, right_dev: Any) -> None:
        for side in (left_dev, right_dev):
            if side is not None:
                try:
                    parse_job_development(job_id, side)
                except ValueError as exc:
                    raise MaterialConfigurationChange(str(exc)) from exc
        if right_dev is not None:
            after_profile = (after.get("configuration_profile") or {}).get("name", "dev")
            if after_profile not in DEVELOPMENT_PROFILES:
                raise MaterialConfigurationChange(
                    f"development input overrides require an explicitly selected development profile, not {after_profile}")

    def compare(left: Any, right: Any, path: tuple[str, ...]) -> None:
        if _canonical(left) == _canonical(right):
            return
        if path in (("configuration_profile",), ("configuration_overlay",), ("configuration_exclusions",)):
            if not isinstance(left, Mapping) or not isinstance(right, Mapping):
                material.append(".".join(path))
                return
            identity_keys = set(left) | set(right)
            identity_keys -= {"sha256", "document", "keys", "name", "path", "layer"}
            if any(_canonical(left.get(key)) != _canonical(right.get(key)) for key in identity_keys):
                material.append(".".join(path))
                return
            def flattened(value: Mapping[str, Any], prefix: tuple[str, ...] = ()) -> dict[tuple[str, ...], Any]:
                result = {}
                for key, child in value.items():
                    if isinstance(child, Mapping):
                        result.update(flattened(child, (*prefix, key)))
                    else:
                        result[(*prefix, key)] = child
                return result
            first = flattened(left.get("document", {}))
            second = flattened(right.get("document", {}))
            for key in sorted(set(first) | set(second)):
                if key in first and key in second and _canonical(first[key]) == _canonical(second[key]):
                    continue
                if _development(key):
                    if path in (("configuration_overlay",), ("configuration_exclusions",)):
                        raise MaterialConfigurationChange(
                            f"development input overrides are not allowed in {path[0]}")
                    left_jobs = (left.get("document") or {}).get("jobs")
                    right_jobs = (right.get("document") or {}).get("jobs")
                    left_dev = left_jobs.get(key[1], {}).get("development") if isinstance(left_jobs, Mapping) and isinstance(left_jobs.get(key[1]), Mapping) else None
                    right_dev = right_jobs.get(key[1], {}).get("development") if isinstance(right_jobs, Mapping) and isinstance(right_jobs.get(key[1]), Mapping) else None
                    _validate_development_change(key[1], left_dev, right_dev)
                    continue
                retired_prof = retired_declarations.get(key) or retired_source_declarations.get(key)
                if retired_prof is not None:
                    for present in ([first[key]] if key in first else []) + ([second[key]] if key in second else []):
                        if not _valid_operational_value(retired_prof, present):
                            raise MaterialConfigurationChange(
                                "operational setting must retain " + retired_prof.value_type + ": "
                                + ".".join((*path, "document", *key)))
                    continue
                if key in _ASSET_PINS:
                    for present in ([first[key]] if key in first else []) + ([second[key]] if key in second else []):
                        if not isinstance(present, str) or not re.fullmatch(r"[0-9a-f]{64}", present):
                            raise MaterialConfigurationChange(
                                "operational setting must retain sha256: " + ".".join((*path, "document", *key)))
                    continue
                if key[:4] == _CODEQL_WINDOWS_ANALYSIS or (
                        path == ("configuration_exclusions",) and key[:1] in _HOST_LISTS):
                    # The effective table is validated and recorded below.
                    continue
                if (len(key) == 6
                        and key[:4] == ("jobs", "job_codeql_analysis", "settings", "languages")
                        and key[5] == "export_queries"
                        and key in first and key in second
                        and _codeql_export_query_changes(
                            key[4], first[key], second[key], (*path, "document", *key)) is not None):
                    continue
                if key not in declarations and key not in source_declarations:
                    material.append(".".join((*path, "document", *key)))
            # Source-layer digests are provenance, not authority. Effective leaf values are
            # validated below and the immutable layer bytes are verified by configuration_snapshot.
            for value in (left, right):
                digest = value.get("sha256")
                if digest is not None and (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                    material.append(".".join((*path, "sha256")))
            changes.append({"job_id": None, "path": list(path), "category": "provenance",
                            "before": left, "after": right})
            return
        if _development(path):
            left_jobs = before.get("jobs")
            right_jobs = after.get("jobs")
            left_dev = left if len(path) == 3 else (
                left_jobs.get(path[1], {}).get("development")
                if isinstance(left_jobs, Mapping) and isinstance(left_jobs.get(path[1]), Mapping) else None)
            right_dev = right if len(path) == 3 else (
                right_jobs.get(path[1], {}).get("development")
                if isinstance(right_jobs, Mapping) and isinstance(right_jobs.get(path[1]), Mapping) else None)
            _validate_development_change(path[1], left_dev, right_dev)
            changes.append({"job_id": path[1], "path": list(path[2:]), "category": "development",
                            "before": left, "after": right})
            return
        if path in _ASSET_PINS:
            if (not isinstance(left, str) or not re.fullmatch(r"[0-9a-f]{64}", left)
                    or not isinstance(right, str) or not re.fullmatch(r"[0-9a-f]{64}", right)):
                raise MaterialConfigurationChange("operational setting must retain sha256: " + ".".join(path))
            changes.append({"job_id": path[1], "path": list(path[2:]),
                            "category": "coverage", "before": left, "after": right})
            return
        if path in _HOST_LISTS:
            for present in (left, right):
                if present is not None:
                    _HOST_LISTS[path](present)
            changes.append({"job_id": None, "path": list(path), "category": "coverage",
                            "before": left, "after": right})
            return
        if path == _CODEQL_WINDOWS_ANALYSIS:
            for present in (left, right):
                _require_windows_analysis(present)
            changes.append({"job_id": "job_codeql_analysis", "path": ["settings", "windows_analysis"],
                            "category": "coverage", "before": left, "after": right})
            return
        if (len(path) == 6
                and path[:4] == ("jobs", "job_codeql_analysis", "settings", "languages")
                and path[5] == "export_queries"):
            export_changes = _codeql_export_query_changes(path[4], left, right, path)
            if export_changes is not None:
                changes.extend(export_changes)
                return
        setting = declarations.get(path)
        if setting is not None:
            if not _valid_operational_value(setting, left) or not _valid_operational_value(setting, right):
                raise MaterialConfigurationChange(
                    "operational setting must retain " + setting.value_type + ": " + ".".join(path))
            changes.append({"job_id": setting.job_id, "path": list(setting.path),
                            "category": setting.category, "before": left, "after": right})
            return
        retired_leaf = retired_declarations.get(path)
        if retired_leaf is not None:
            if not _valid_operational_value(retired_leaf, left) or not _valid_operational_value(retired_leaf, right):
                raise MaterialConfigurationChange(
                    "operational setting must retain " + retired_leaf.value_type + ": " + ".".join(path))
            changes.append({"job_id": retired_leaf.job_id, "path": list(retired_leaf.path),
                            "category": retired_leaf.category, "before": left, "after": right})
            return
        if isinstance(left, Mapping) and isinstance(right, Mapping):
            for key in sorted(set(left) | set(right)):
                child_path = (*path, key)
                if key not in left or key not in right:
                    if not path and key in ("configuration_profile", "configuration_overlay", "configuration_exclusions"):
                        compare(left.get(key, {}), right.get(key, {}), (key,))
                    elif child_path == _CODEQL_WINDOWS_ANALYSIS or child_path in _HOST_LISTS:
                        compare(left.get(key), right.get(key), child_path)
                    elif _development(child_path):
                        compare(left.get(key), right.get(key), child_path)
                    elif child_path in _IMPLICIT_OPERATIONAL_DEFAULTS and child_path in declarations:
                        default = _IMPLICIT_OPERATIONAL_DEFAULTS[child_path]
                        compare(left.get(key, default), right.get(key, default), child_path)
                    elif child_path in _implicit_section_defaults():
                        section_default = dict(_implicit_section_defaults()[child_path])
                        compare(left.get(key, section_default), right.get(key, section_default), child_path)
                    elif child_path in retired_declarations:
                        retired_setting = retired_declarations[child_path]
                        for present in ([left[key]] if key in left else []) + ([right[key]] if key in right else []):
                            if not _valid_operational_value(retired_setting, present):
                                raise MaterialConfigurationChange(
                                    "operational setting must retain " + retired_setting.value_type + ": "
                                    + ".".join(child_path))
                        changes.append({"job_id": retired_setting.job_id, "path": list(retired_setting.path),
                                        "category": retired_setting.category,
                                        "before": left.get(key), "after": right.get(key)})
                    else:
                        material.append(".".join(child_path))
                else:
                    compare(left[key], right[key], child_path)
            return
        material.append(".".join(path))

    compare(before, after, ())
    if material:
        raise MaterialConfigurationChange(
            "non-operational configuration changed: " + ", ".join(material))
    return changes


def _codeql_export_query_changes(
    language: str,
    left: Any,
    right: Any,
    label_prefix: tuple[str, ...],
) -> list[dict[str, Any]] | None:
    if not isinstance(left, list) or not isinstance(right, list) or len(left) != len(right):
        return None
    staged: list[dict[str, Any]] = []
    for index, (before_item, after_item) in enumerate(zip(left, right, strict=True)):
        if not isinstance(before_item, Mapping) or not isinstance(after_item, Mapping):
            return None
        if set(before_item) != set(after_item) or "tree_sha256" not in before_item:
            return None
        if any(_canonical(before_item[key]) != _canonical(after_item[key])
               for key in before_item if key != "tree_sha256"):
            return None
        before_sha = before_item["tree_sha256"]
        after_sha = after_item["tree_sha256"]
        if (not isinstance(before_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", before_sha)
                or not isinstance(after_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", after_sha)):
            raise MaterialConfigurationChange(
                "operational setting must retain sha256: " + ".".join((*label_prefix, str(index), "tree_sha256")))
        if before_sha != after_sha:
            staged.append({
                "job_id": "job_codeql_analysis",
                "path": ["settings", "languages", language, "export_queries", str(index), "tree_sha256"],
                "category": "coverage",
                "before": before_sha,
                "after": after_sha,
            })
    return staged


def configuration_compatible(before: Mapping[str, Any], after: Mapping[str, Any]) -> bool:
    try:
        operational_changes(before, after)
    except MaterialConfigurationChange:
        return False
    return True
