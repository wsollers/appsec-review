"""Dataset publication declarations and typed input contract for ``job_independent_review_club``."""
from __future__ import annotations

from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    CHALLENGE_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    JOB_ID,
    OBSERVATION_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    TIMELINE_SCHEMA,
)
from appsec_review.runtime.datasets import (
    DatasetDeclaration,
    EvidenceAuthority,
    artifact_only,
    protected,
)

_J = f"data/jobs/{JOB_ID}"
_A = _J + "/attempts/*"

# Defined before upstream job dataset imports so downstream contracts can import DATASETS acyclically.
DATASETS: tuple[DatasetDeclaration, ...] = (
    artifact_only(
        "club_board_and_coverage",
        "publication",
        "inference_review",
        BOARD_SCHEMA,
        "SAST-blind component dissection board, source availability, and claimed/closed area coverage.",
        artifacts=(
            _A + "/steps/board/**",
            _A + "/artifacts/board.json",
        ),
        reason="run-owned neutral component board consumed by downstream verification, smoke scoring, and operator CLI",
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    protected(
        "sealed_observations",
        "publication",
        "inference_review",
        OBSERVATION_SCHEMA,
        "Cryptographically sealed pre-exchange outside-in and inside-out reviewer observations and lead reconciliations.",
        artifacts=(
            _A + "/artifacts/sealed-observations.json",
            _A + "/artifacts/reconciliations.json",
        ),
        reason="model reviewer readings and team reconciliations are provisional audit artifacts, never target evidence",
        authority=EvidenceAuthority.PROVISIONAL,
    ),
    protected(
        "embedded_blue_challenges",
        "publication",
        "inference_review",
        CHALLENGE_SCHEMA,
        "Advisory Embedded Blue challenge records and preserved Team Lead response positions.",
        artifacts=(_A + "/artifacts/blue-challenges.json",),
        reason="advisory challenge output carries no veto or confirmation authority and remains protected audit state",
        authority=EvidenceAuthority.PROVISIONAL,
    ),
    artifact_only(
        "autonomous_followup_ledger",
        "publication",
        "inference_review",
        FOLLOWUP_LEDGER_SCHEMA,
        "Bounded depth-1 cross-scope follow-up resolutions and missing-evidence producer-gap/1 links.",
        artifacts=(_A + "/artifacts/followup-ledger.json",),
        reason="records autonomous depth-1 follow-up coverage and explicit missing-evidence gaps for gate certification",
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    protected(
        "verifier_handoffs",
        "publication",
        "inference_review",
        PROPOSITION_HANDOFF_SCHEMA,
        "Neutral predicate propositions with blindness markers for downstream independent_verifier adjudication.",
        artifacts=(_A + "/artifacts/verifier-handoffs.json",),
        reason="propositions are unverified hypotheses; downstream verifier sees only stripped verifier_view() fields",
        authority=EvidenceAuthority.PROVISIONAL,
    ),
    artifact_only(
        "club_accounting_and_metrics",
        "publication",
        "inference_review",
        COHORT_ACCOUNTING_SCHEMA,
        "Cohort accounting, per-role call and retrieval metrics, and published handoff summary records.",
        artifacts=(
            _A + "/artifacts/accounting.json",
            _A + "/artifacts/metrics.json",
            _A + "/steps/publication/**",
        ),
        reason="operational cohort accounting and latency/token telemetry consumed by scorecards and overview reports",
        authority=EvidenceAuthority.OPERATIONAL,
    ),
    protected(
        "club_operator_timeline",
        "publication",
        "inference_review",
        TIMELINE_SCHEMA,
        "Sanitized read-only operator timeline of assignments, capability checks, returns, and citations.",
        artifacts=(_A + "/artifacts/timeline.json",),
        reason="operator-only execution timeline; stripped of source bodies, secrets, paths, and raw search queries",
        authority=EvidenceAuthority.OPERATIONAL,
    ),
    protected(
        "club_coordination_store",
        "club",
        "inference_review",
        "application/vnd.sqlite3",
        "Attempt-local SQLite coordination board, turn-boundary mailboxes, and worker cell attempt receipts.",
        artifacts=(
            _A + "/coordination/**",
            _A + "/steps/club/**",
            _A + "/cells/**",
        ),
        reason="attempt-local operational coordination state and cell receipts; never salvaged or consumed across jobs",
        authority=EvidenceAuthority.OPERATIONAL,
    ),
)

from appsec_review.jobs.job_artifact_indexing.datasets import DATASETS as ARTIFACT_INDEXING_DATASETS
from appsec_review.jobs.job_binary_evidence_indexing.datasets import DATASETS as BINARY_EVIDENCE_DATASETS
from appsec_review.jobs.job_build_iteration.datasets import DATASETS as BUILD_ITERATION_DATASETS
from appsec_review.jobs.job_change_context_analysis.datasets import DATASETS as CHANGE_CONTEXT_DATASETS
from appsec_review.jobs.job_ci_configuration_analysis.datasets import DATASETS as CI_CONFIG_DATASETS
from appsec_review.jobs.job_code_graph_index.datasets import DATASETS as CODE_GRAPH_DATASETS
from appsec_review.jobs.job_cpg_analysis.datasets import DATASETS as CPG_DATASETS
from appsec_review.jobs.job_cpp_compiled_analysis.datasets import DATASETS as CPP_COMPILED_DATASETS
from appsec_review.jobs.job_cpp_symbol_index.datasets import DATASETS as CPP_SYMBOL_DATASETS
from appsec_review.jobs.job_debug_symbol_indexing.datasets import DATASETS as DEBUG_SYMBOL_DATASETS
from appsec_review.jobs.job_document_issue_analysis.datasets import DATASETS as DOCUMENT_ISSUE_DATASETS
from appsec_review.jobs.job_language_build.datasets import DATASETS as LANGUAGE_BUILD_DATASETS
from appsec_review.jobs.job_post_build_security_assessment.datasets import (
    DATASETS as POST_BUILD_SECURITY_DATASETS,
)
from appsec_review.jobs.job_profile_data.datasets import DATASETS as PROFILE_DATA_DATASETS
from appsec_review.jobs.job_project_build.datasets import DATASETS as PROJECT_BUILD_DATASETS
from appsec_review.jobs.job_review_data_indexing.datasets import DATASETS as REVIEW_DATA_INDEXING_DATASETS
from appsec_review.jobs.job_security_tagging.datasets import DATASETS as SECURITY_TAGGING_DATASETS
from appsec_review.jobs.job_source_history_analysis.datasets import DATASETS as SOURCE_HISTORY_DATASETS
from appsec_review.jobs.job_svf_alias_analysis.datasets import DATASETS as SVF_ALIAS_DATASETS
from appsec_review.jobs.job_target_analysis_plan.datasets import DATASETS as TARGET_ANALYSIS_PLAN_DATASETS
from appsec_review.jobs.job_target_catalog.datasets import DATASETS as TARGET_CATALOG_DATASETS
from appsec_review.jobs.job_test_coverage.datasets import DATASETS as TEST_COVERAGE_DATASETS
from appsec_review.jobs.job_threat_model_generation.datasets import DATASETS as THREAT_MODEL_DATASETS
from appsec_review.jobs.job_tree_sitter_ast.datasets import DATASETS as TREE_SITTER_DATASETS
from appsec_review.runtime.contracts import (
    Availability,
    DispatchClass,
    InputRequirement,
    JobContract,
    MissingPolicy,
    TargetAccess,
    accepted_inputs,
)

_INPUTS: tuple[InputRequirement, ...] = (
    *accepted_inputs(
        "job_review_data_indexing",
        REVIEW_DATA_INDEXING_DATASETS,
        availability=Availability.REQUIRED,
        missing=MissingPolicy.REJECT,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_target_catalog",
        TARGET_CATALOG_DATASETS,
        availability=Availability.REQUIRED,
        missing=MissingPolicy.REJECT,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_target_analysis_plan",
        TARGET_ANALYSIS_PLAN_DATASETS,
        availability=Availability.REQUIRED,
        missing=MissingPolicy.REJECT,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_tree_sitter_ast",
        TREE_SITTER_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_cpg_analysis",
        CPG_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_svf_alias_analysis",
        SVF_ALIAS_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_cpp_symbol_index",
        CPP_SYMBOL_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_debug_symbol_indexing",
        DEBUG_SYMBOL_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_cpp_compiled_analysis",
        CPP_COMPILED_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
        output_kinds=(
            "cpp_build_graph",
            "clang_ast",
            "llvm_ir",
            "binary_symbols",
            "cpp_blocked_branches",
            "cpp_plan_and_summary",
            "cpp_case_material",
        ),
    ),
    *accepted_inputs(
        "job_code_graph_index",
        CODE_GRAPH_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_project_build",
        PROJECT_BUILD_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_language_build",
        LANGUAGE_BUILD_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_build_iteration",
        BUILD_ITERATION_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.OPERATIONAL,
    ),
    *accepted_inputs(
        "job_artifact_indexing",
        ARTIFACT_INDEXING_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_binary_evidence_indexing",
        BINARY_EVIDENCE_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_post_build_security_assessment",
        POST_BUILD_SECURITY_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_ci_configuration_analysis",
        CI_CONFIG_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
        output_kinds=("ci_findings", "ci_documents", "ci_tool_io"),
    ),
    *accepted_inputs(
        "job_security_tagging",
        SECURITY_TAGGING_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.ROUTING_CONTEXT,
    ),
    *accepted_inputs(
        "job_threat_model_generation",
        THREAT_MODEL_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.ROUTING_CONTEXT,
    ),
    *accepted_inputs(
        "job_test_coverage",
        TEST_COVERAGE_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_profile_data",
        PROFILE_DATA_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PRODUCER_EVIDENCE,
    ),
    *accepted_inputs(
        "job_source_history_analysis",
        SOURCE_HISTORY_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.ROUTING_CONTEXT,
    ),
    *accepted_inputs(
        "job_change_context_analysis",
        CHANGE_CONTEXT_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.ROUTING_CONTEXT,
    ),
    *accepted_inputs(
        "job_document_issue_analysis",
        DOCUMENT_ISSUE_DATASETS,
        availability=Availability.OPTIONAL,
        missing=MissingPolicy.GAP,
        authority=EvidenceAuthority.PROVISIONAL,
    ),
)

CONTRACT = JobContract(
    inputs=_INPUTS,
    schedule_after=(),
    dispatch=DispatchClass.REVIEW_GRAPH,
    target_access=TargetAccess.ACCEPTED_EVIDENCE,
    always_execute=False,
    propagate_handoff=True,
)
CONSUMES = CONTRACT.consumes

__all__ = ["CONSUMES", "CONTRACT", "DATASETS"]
