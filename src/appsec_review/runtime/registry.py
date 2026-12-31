"""Builtin job registry with Artifact producer/consumer graph validation."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from functools import lru_cache
from types import MappingProxyType
from typing import Any

from appsec_review.runtime.contracts import validate_job_artifacts, validate_registry_contracts
from appsec_review.runtime.job import Job

JobFactory = Callable[[], Job]


class JobRegistry:
    def __init__(self) -> None:
        self._factories: dict[str, JobFactory] = {}

    def register(self, job_id: str, factory: JobFactory) -> None:
        if job_id in self._factories:
            raise ValueError(f"job already registered: {job_id}")
        self._factories[job_id] = factory

    def register_job(self, job: Job) -> None:
        validate_job_artifacts(job)
        self.register(job.job_id, lambda bound=job: bound)

    def build(self, job_id: str, _config: Any = None) -> Job:
        try:
            job = self._factories[job_id]()
        except KeyError as exc:
            raise KeyError(f"job is not registered: {job_id}") from exc
        if job.job_id != job_id:
            raise ValueError(f"registered job id mismatch: {job.job_id} != {job_id}")
        validate_job_artifacts(job)
        return job

    def job_ids(self) -> tuple[str, ...]:
        """Return registered semantic job ids in deterministic sorted order."""
        return tuple(sorted(self._factories))

    def ids(self) -> tuple[str, ...]:
        """Return registered semantic job ids in registration order."""
        return tuple(self._factories)

    def require_matches(self, configured: Iterable[str], *, surface: str) -> None:
        """Refuse to run when the configured jobs and the registered jobs differ."""
        registered, configured_set = set(self._factories), set(configured)
        if registered != configured_set:
            raise ValueError(
                f"{surface} job/config mismatch: "
                f"missing_config={sorted(registered - configured_set)}, "
                f"missing_registration={sorted(configured_set - registered)}"
            )

    def build_all(self, *, validate: bool = True) -> tuple[Job, ...]:
        jobs = tuple(self.build(job_id) for job_id in self._factories)
        if validate:
            validate_registry_contracts(jobs)
        return jobs

    def validate_contracts(self) -> tuple[Job, ...]:
        return self.build_all(validate=True)


@lru_cache(maxsize=1)
def builtin_jobs() -> Mapping[str, Job]:
    """Build and cross-validate all registered builtin jobs once."""
    jobs = builtin_registry().build_all(validate=True)
    return MappingProxyType({job.job_id: job for job in jobs})


def builtin_registry(*, validate: bool = False) -> JobRegistry:
    from appsec_review.container_runtime.build_executor import _run as run_command
    from appsec_review.inference import check_models, infer as live_infer
    from appsec_review.inference.recording import recorded
    from appsec_review.jobs.job_artifact_indexing import build_job as build_artifact_indexing
    from appsec_review.jobs.job_artifact_security_analysis import build_job as build_artifact_security_analysis
    from appsec_review.jobs.job_binary_evidence_indexing import build_job as build_binary_evidence_indexing
    from appsec_review.jobs.job_build_environment_analysis.job import build_job as build_environment
    from appsec_review.jobs.job_build_iteration import build_job as build_iteration
    from appsec_review.jobs.job_cbmc_analysis import build_job as build_cbmc_analysis
    from appsec_review.jobs.job_esbmc_analysis import build_job as build_esbmc_analysis
    from appsec_review.jobs.job_lean_formalization import build_job as build_lean_formalization
    from appsec_review.jobs.job_lean_history import build_job as build_lean_history
    from appsec_review.jobs.job_lean_claim_intake import build_job as build_lean_claim_intake
    from appsec_review.jobs.job_lean_model_generation import build_job as build_lean_model_generation
    from appsec_review.jobs.job_lean_correspondence import build_job as build_lean_correspondence
    from appsec_review.jobs.job_lean_coverage_indexing import build_job as build_lean_coverage_indexing
    from appsec_review.jobs.job_lean_proposition_freeze import build_job as build_lean_proposition_freeze
    from appsec_review.jobs.job_lean_statement_check import build_job as build_lean_statement_check
    from appsec_review.jobs.job_lean_fact_proof import build_job as build_lean_fact_proof
    from appsec_review.jobs.job_lean_determination import build_job as build_lean_determination
    from appsec_review.jobs.job_lean_round_record import build_job as build_lean_round_record
    from appsec_review.jobs.job_lean_finding_verification import build_job as build_lean_finding_verification
    from appsec_review.jobs.job_change_context_analysis import build_job as build_change_context
    from appsec_review.jobs.job_ci_configuration_analysis import build_job as build_ci_configuration_analysis
    from appsec_review.jobs.job_clang_static_analysis import build_job as build_clang_static_analysis
    from appsec_review.jobs.job_code_graph_index import build_job as build_code_graph_index
    from appsec_review.jobs.job_codeql_analysis.job import build_job as build_codeql_analysis
    from appsec_review.jobs.job_cpg_analysis import build_job as build_cpg_analysis
    from appsec_review.jobs.job_cpp_compiled_analysis import build_job as build_cpp_compiled
    from appsec_review.jobs.job_cpp_symbol_index import build_job as build_cpp_symbol_index
    from appsec_review.jobs.job_debug_symbol_indexing import build_job as build_debug_symbol_indexing
    from appsec_review.jobs.job_dependency_intelligence import build_job as build_dependency_intelligence
    from appsec_review.jobs.job_detailed_finding_report import build_job as build_detailed_finding_report
    from appsec_review.jobs.job_document_issue_analysis import build_job as build_document_issue_analysis
    from appsec_review.jobs.job_dossier_publication import build_job as build_dossier_publication
    from appsec_review.jobs.job_evidence_collection import build_job as build_evidence
    from appsec_review.jobs.job_final_publication_gate import build_job as build_final_publication_gate
    from appsec_review.jobs.job_final_report_publication import build_job as build_final_report_publication
    from appsec_review.jobs.job_image_pin_verification import build_job as build_image_pin_verification
    from appsec_review.jobs.job_independent_review_club import build_job as build_independent_review_club
    from appsec_review.jobs.job_inference_security_review import build_job as build_inference_review
    from appsec_review.jobs.job_language_build import build_job as build_language_build
    from appsec_review.jobs.job_library_reachability import build_job as build_library_reachability
    from appsec_review.jobs.job_model_connectivity import build_job as build_model_connectivity
    from appsec_review.jobs.job_openvex_export.job import build_job as build_openvex_export
    from appsec_review.jobs.job_owasp_control_assessment import build_job as build_owasp_control_assessment
    from appsec_review.jobs.job_poc_generation import build_job as build_poc_generation
    from appsec_review.jobs.job_post_build_security_assessment import build_job as build_post_build_security
    from appsec_review.jobs.job_profile_data import build_job as build_profile_data
    from appsec_review.jobs.job_project_build import build_job as build_project_build
    from appsec_review.jobs.job_linked_binary_index import build_job as build_linked_binary_index
    from appsec_review.jobs.job_program_reachability import build_job as build_program_reachability
    from appsec_review.jobs.job_input_route_index import build_job as build_input_route_index
    from appsec_review.jobs.job_remediation_planning import build_job as build_remediation_planning
    from appsec_review.jobs.job_remediation_validation import build_job as build_remediation_validation
    from appsec_review.jobs.job_results_repository_push import build_job as build_results_repository_push
    from appsec_review.jobs.job_review_data_indexing import build_job as build_review_data_indexing
    from appsec_review.jobs.job_review_intake import build_job as build_intake
    from appsec_review.jobs.job_review_package_assembly import build_job as build_review_package_assembly
    from appsec_review.jobs.job_review_prioritization import build_job as build_review_prioritization
    from appsec_review.jobs.job_sanitizer_build import build_job as build_sanitizer_build
    from appsec_review.jobs.job_security_tagging import build_job as build_security_tagging
    from appsec_review.jobs.job_source_history_analysis import build_job as build_source_history
    from appsec_review.jobs.job_source_only_judgment import build_job as build_source_only_judgment
    from appsec_review.jobs.job_memory_introspection import build_job as build_memory_introspection
    from appsec_review.jobs.job_svf_alias_analysis import build_job as build_svf_alias_analysis
    from appsec_review.jobs.job_target_acquisition import build_job as build_target_acquisition
    from appsec_review.jobs.job_target_analysis_plan import build_job as build_analysis_plan
    from appsec_review.jobs.job_target_catalog import build_job as build_catalog
    from appsec_review.jobs.job_test_coverage import build_job as build_test_coverage
    from appsec_review.jobs.job_third_party_data_sync import build_job as build_sync
    from appsec_review.jobs.job_threat_model_generation import build_job as build_threat_model_generation
    from appsec_review.jobs.job_threat_model_report import build_job as build_threat_model_report
    from appsec_review.jobs.job_tree_sitter_ast import build_job as build_tree_sitter_ast

    infer = recorded(live_infer)
    registry = JobRegistry()
    registry.register("job_model_connectivity", lambda: build_model_connectivity(check_models=check_models))
    registry.register("job_image_pin_verification", lambda: build_image_pin_verification(runner=run_command))
    registry.register("job_target_acquisition", build_target_acquisition)
    registry.register("job_review_intake", lambda: build_intake(check_models=check_models))
    registry.register("job_target_catalog", build_catalog)
    registry.register("job_source_history_analysis", build_source_history)
    registry.register("job_change_context_analysis", build_change_context)
    registry.register("job_build_environment_analysis", build_environment)

    def planning_model(request, *, timeout_seconds):
        from dataclasses import replace
        from appsec_review.inference import ModelOutputError
        from appsec_review.jobs.job_target_analysis_plan.planning import model_safe

        try:
            result = live_infer(request, timeout_seconds=timeout_seconds)
        except ModelOutputError:
            raise ModelOutputError("planning model output could not be decoded") from None
        except TimeoutError:
            raise TimeoutError("planning model call timed out") from None
        if result.raw_response is not None and len(result.raw_response.encode()) > 65536:
            raise ModelOutputError("planning model response exceeded 64 KiB")
        if model_safe(result.proposal) != result.proposal:
            raise ModelOutputError("sensitive planning model output was withheld")
        return replace(result, raw_response=None)

    registry.register("job_target_analysis_plan", lambda: build_analysis_plan(infer=recorded(planning_model)))
    registry.register("job_tree_sitter_ast", build_tree_sitter_ast)
    registry.register("job_project_build", lambda: build_project_build(infer=infer))
    registry.register("job_language_build", build_language_build)
    registry.register("job_build_iteration", build_iteration)
    registry.register("job_artifact_indexing", build_artifact_indexing)
    registry.register("job_debug_symbol_indexing", build_debug_symbol_indexing)
    registry.register("job_test_coverage", build_test_coverage)
    registry.register("job_profile_data", build_profile_data)
    registry.register("job_artifact_security_analysis", build_artifact_security_analysis)
    registry.register("job_third_party_data_sync", build_sync)
    registry.register("job_evidence_collection", build_evidence)
    registry.register("job_dependency_intelligence", lambda: build_dependency_intelligence(infer=infer))
    registry.register("job_ci_configuration_analysis", build_ci_configuration_analysis)
    registry.register("job_cpp_compiled_analysis", build_cpp_compiled)
    registry.register("job_clang_static_analysis", build_clang_static_analysis)
    registry.register("job_cbmc_analysis", build_cbmc_analysis)
    registry.register("job_esbmc_analysis", build_esbmc_analysis)
    registry.register("job_lean_formalization", build_lean_formalization)
    registry.register("job_lean_history", build_lean_history)
    registry.register("job_lean_model_generation", build_lean_model_generation)
    registry.register("job_lean_correspondence", build_lean_correspondence)
    registry.register("job_memory_introspection", build_memory_introspection)
    registry.register("job_svf_alias_analysis", build_svf_alias_analysis)
    registry.register("job_sanitizer_build", build_sanitizer_build)
    registry.register("job_cpp_symbol_index", build_cpp_symbol_index)
    registry.register("job_binary_evidence_indexing", build_binary_evidence_indexing)
    registry.register("job_cpg_analysis", build_cpg_analysis)
    registry.register("job_codeql_analysis", build_codeql_analysis)
    registry.register("job_code_graph_index", build_code_graph_index)
    registry.register("job_post_build_security_assessment", lambda: build_post_build_security(infer=infer))
    registry.register("job_owasp_control_assessment", build_owasp_control_assessment)
    registry.register("job_security_tagging", lambda: build_security_tagging(infer=infer))
    registry.register("job_review_prioritization", build_review_prioritization)
    registry.register("job_threat_model_generation", build_threat_model_generation)
    registry.register("job_threat_model_report", build_threat_model_report)
    registry.register("job_linked_binary_index", build_linked_binary_index)
    registry.register("job_program_reachability", build_program_reachability)
    registry.register("job_input_route_index", build_input_route_index)
    registry.register("job_library_reachability", build_library_reachability)
    registry.register("job_review_data_indexing", build_review_data_indexing)
    registry.register("job_review_package_assembly", build_review_package_assembly)
    registry.register("job_document_issue_analysis", build_document_issue_analysis)
    registry.register("job_independent_review_club", lambda: build_independent_review_club(infer=infer))
    registry.register("job_inference_security_review", lambda: build_inference_review(infer=infer))
    registry.register("job_source_only_judgment", lambda: build_source_only_judgment(infer=infer))
    registry.register("job_lean_finding_verification", lambda: build_lean_finding_verification(infer=infer))
    registry.register("job_lean_claim_intake", build_lean_claim_intake)
    registry.register("job_lean_proposition_freeze", lambda: build_lean_proposition_freeze(infer=infer))
    registry.register("job_lean_statement_check", lambda: build_lean_statement_check(infer=infer))
    registry.register("job_lean_fact_proof", lambda: build_lean_fact_proof(infer=infer))
    registry.register("job_lean_determination", lambda: build_lean_determination(infer=infer))
    registry.register("job_lean_round_record", build_lean_round_record)
    registry.register("job_lean_coverage_indexing", build_lean_coverage_indexing)
    registry.register("job_final_publication_gate", build_final_publication_gate)
    registry.register("job_openvex_export", build_openvex_export)
    registry.register("job_poc_generation", lambda: build_poc_generation(infer=infer))
    registry.register("job_dossier_publication", build_dossier_publication)
    registry.register("job_remediation_planning", lambda: build_remediation_planning(infer=infer))
    registry.register("job_remediation_validation", lambda: build_remediation_validation(infer=infer))
    registry.register("job_final_report_publication", build_final_report_publication)
    registry.register("job_detailed_finding_report", build_detailed_finding_report)
    registry.register("job_results_repository_push", build_results_repository_push)
    if validate:
        registry.validate_contracts()
    return registry
