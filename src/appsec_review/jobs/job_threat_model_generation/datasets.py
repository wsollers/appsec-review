"""Dataset declarations and the typed input contract of job_threat_model_generation (T-107).

Design: docs/architecture/dfd-and-threat-model-generation.md sections 3, 3.1 and 8. Generated model
artifacts and indexed STRIDE candidate observations carry ``ROUTING_CONTEXT`` authority: they guide
where reviewers look, populate scanner correlation and the Lane A candidate issue pool, and never
satisfy a verification obligation on their own. A declaration is a contract, not evidence that the
output was produced.
"""
from __future__ import annotations

from appsec_review.jobs.job_artifact_indexing.datasets import DATASETS as _ARTIFACT_INDEXING
from appsec_review.jobs.job_binary_evidence_indexing.datasets import DATASETS as _BINARY_EVIDENCE_INDEXING
from appsec_review.jobs.job_ci_configuration_analysis.datasets import DATASETS as _CI_CONFIGURATION_ANALYSIS
from appsec_review.jobs.job_clang_static_analysis.datasets import DATASETS as _CLANG_STATIC_ANALYSIS
from appsec_review.jobs.job_code_graph_index.datasets import DATASETS as _CODE_GRAPH_INDEX
from appsec_review.jobs.job_codeql_analysis.datasets import DATASETS as _CODEQL_ANALYSIS
from appsec_review.jobs.job_cpp_compiled_analysis.datasets import DATASETS as _CPP_COMPILED_ANALYSIS
from appsec_review.jobs.job_cpp_symbol_index.datasets import DATASETS as _CPP_SYMBOL_INDEX
from appsec_review.jobs.job_dependency_intelligence.datasets import DATASETS as _DEPENDENCY_INTELLIGENCE
from appsec_review.jobs.job_evidence_collection.datasets import DATASETS as _EVIDENCE_COLLECTION
from appsec_review.jobs.job_language_build.datasets import DATASETS as _LANGUAGE_BUILD
from appsec_review.jobs.job_owasp_control_assessment.datasets import DATASETS as _OWASP_CONTROL_ASSESSMENT
from appsec_review.jobs.job_review_prioritization.datasets import DATASETS as _REVIEW_PRIORITIZATION
from appsec_review.jobs.job_security_tagging.datasets import DATASETS as _SECURITY_TAGGING
from appsec_review.jobs.job_svf_alias_analysis.datasets import DATASETS as _SVF_ALIAS_ANALYSIS
from appsec_review.jobs.job_target_catalog.datasets import DATASETS as _TARGET_CATALOG
from appsec_review.jobs.job_tree_sitter_ast.datasets import DATASETS as _TREE_SITTER_AST
from appsec_review.runtime.contracts import (
    Availability, DispatchClass, JobContract, MissingPolicy, TargetAccess, accepted_inputs,
)
from appsec_review.runtime.datasets import EvidenceAuthority, artifact_only, indexed
from appsec_review.threat_model.contract import (
    DFD_SCHEMA, EVIDENCE_SCHEMA, JOB_ID, RESULT_SCHEMA, THREAT_MODEL_SCHEMA,
)
from appsec_review.threat_model.index_view import DECLARED_INPUTS

STEP = "publication"
ARTIFACT_DIRECTORY = "artifacts/threat-model"
_A = f"data/jobs/{JOB_ID}/attempts/*/{ARTIFACT_DIRECTORY}"
REASON = "generated model; routing context, not general retrieval evidence"


def _dataset(output_kind: str, schema: str, description: str, *patterns: str):
    return artifact_only(output_kind, STEP, "threat_model", schema, description,
                         artifacts=tuple(f"{_A}/{pattern}" for pattern in patterns), reason=REASON,
                         sensitivity="internal", authority=EvidenceAuthority.ROUTING_CONTEXT)


DATASETS = (
    _dataset("generated_dfd", DFD_SCHEMA,
             "Generated system and per-piece data-flow diagrams: elements, flows, trust boundaries and unknowns.",
             "dfd.json", "pieces/*/dfd.json"),
    _dataset("generated_threat_model", THREAT_MODEL_SCHEMA,
             "Generated system and per-piece STRIDE threat models: pieces, roles, assumptions, assets, actors, "
             "entry points, candidate threats and unknowns.",
             "threat-model.json", "pieces/*/threat-model.json"),
    _dataset("generated_model_evidence", EVIDENCE_SCHEMA,
             "Every evidence reference the generated system and per-piece DFDs and threat models cite, once.",
             "evidence.json", "pieces/*/evidence.json"),
    _dataset("generated_model_views", "text/markdown",
             "Generated Mermaid, Graphviz DOT, SVG and Markdown views for the system and functional pieces.",
             "views/*.mmd", "views/components/*.mmd", "views/pieces/*.mmd",
             "views/*.dot", "views/pieces/*.dot",
             "views/*.svg", "views/pieces/*.svg",
             "views/*.md", "views/pieces/*.md"),
    _dataset("generated_tm7", "application/xml+tm7",
             "Microsoft Threat Modeling Tool v7 (.tm7) export with system and per-piece DFD surfaces and STRIDE instances.",
             "exports/*.tm7"),
    _dataset("generated_otm", "otm/0.2.0",
             "Open Threat Model v0.2.0 JSON export with trust zones, components, dataflows, assets, threats and mitigations.",
             "exports/*.otm.json"),
    _dataset("generated_sarif", "application/sarif+json;version=2.1.0",
             "OASIS SARIF 2.1.0 export of generated STRIDE threat-model candidate issues with source locations and CWE taxa.",
             "exports/*.sarif.json"),
    _dataset("threat_model_documents", RESULT_SCHEMA,
             "Result documents (input ledger, counts, joined gaps, artifact references) and canonical working records.",
             "result.json", "work/*.json", "pieces/*/result.json"),
    indexed("threat_model_observations", STEP, "scanner_findings", "appsec-review/retrieval-index/2",
            "STRIDE candidate observations for scanner correlation and lead intake; addressable control "
            "assessments and separate flow-only boundary context are routing records, not scanner observations.",
            indexes=("observations",), prefixes=("threat-model-",),
            route="query_dfd_controls (operator table); STRIDE candidates: query_observations, "
                  "find/search index=observations, query_precomputed query_set=scanner_correlation",
            sensitivity="internal", authority=EvidenceAuthority.ROUTING_CONTEXT),
)


# The producers' own declarations supply each input's schema and authority; imported statically so
# the release closure of this job covers them.
PRODUCER_DATASETS = {
    "job_artifact_indexing": _ARTIFACT_INDEXING,
    "job_binary_evidence_indexing": _BINARY_EVIDENCE_INDEXING,
    "job_ci_configuration_analysis": _CI_CONFIGURATION_ANALYSIS,
    "job_clang_static_analysis": _CLANG_STATIC_ANALYSIS,
    "job_code_graph_index": _CODE_GRAPH_INDEX,
    "job_codeql_analysis": _CODEQL_ANALYSIS,
    "job_cpp_compiled_analysis": _CPP_COMPILED_ANALYSIS,
    "job_cpp_symbol_index": _CPP_SYMBOL_INDEX,
    "job_dependency_intelligence": _DEPENDENCY_INTELLIGENCE,
    "job_evidence_collection": _EVIDENCE_COLLECTION,
    "job_language_build": _LANGUAGE_BUILD,
    "job_owasp_control_assessment": _OWASP_CONTROL_ASSESSMENT,
    "job_review_prioritization": _REVIEW_PRIORITIZATION,
    "job_security_tagging": _SECURITY_TAGGING,
    "job_svf_alias_analysis": _SVF_ALIAS_ANALYSIS,
    "job_target_catalog": _TARGET_CATALOG,
    "job_tree_sitter_ast": _TREE_SITTER_AST,
}


def _inputs():
    requirements = []
    for producer in sorted({producer for producer, _ in DECLARED_INPUTS}):
        kinds = sorted(kind for name, kind in DECLARED_INPUTS if name == producer)
        declared = PRODUCER_DATASETS[producer]
        required = producer == "job_target_catalog"
        requirements.extend(accepted_inputs(
            producer, declared, output_kinds=kinds,
            availability=Availability.REQUIRED if required else Availability.OPTIONAL,
            missing=MissingPolicy.REJECT if required else MissingPolicy.GAP))
    return tuple(requirements)


CONTRACT = JobContract(
    inputs=_inputs(),
    schedule_after=(
        "job_owasp_control_assessment",
        "job_dependency_intelligence",
        "job_security_tagging",
        "job_ci_configuration_analysis",
        "job_evidence_collection",
        "job_code_graph_index",
        "job_cpp_symbol_index",
        "job_svf_alias_analysis",
        "job_codeql_analysis",
        "job_clang_static_analysis",
        "job_cpp_compiled_analysis",
        "job_binary_evidence_indexing",
        "job_cbmc_analysis",
    ),
    dispatch=DispatchClass.REVIEW_GRAPH,
    target_access=TargetAccess.ACCEPTED_EVIDENCE,
)
CONSUMES = CONTRACT.consumes
