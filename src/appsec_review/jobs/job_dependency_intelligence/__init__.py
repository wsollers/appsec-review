"""Dependency intelligence job and independently testable producer components."""

from appsec_review.jobs.artifacts import (
    DEPENDENCY_AUXILIARY_IO,
    DEPENDENCY_CONTEXT,
    DEPENDENCY_HANDOFF,
    NATIVE_ADVISORY_LOOKUP,
    NATIVE_ADVISORY_OBSERVATIONS,
    NATIVE_COMPONENT_CURATION,
    NATIVE_DISCOVERY,
    NATIVE_INFERENCE_METRICS,
    NATIVE_METADATA_INVESTIGATION,
    NATIVE_SBOM_METRICS,
    NATIVE_SBOM_PROVENANCE,
    NATIVE_SPDX,
    SCA_REACHABILITY,
    SCORECARD_RESPONSES,
)
from .inference import PROPOSAL_SCHEMA
from .discovery import discover_native_dependencies
from .job import (
    CONSUMES,
    DEPENDENCY_INTELLIGENCE_HANDOFF,
    JOB_ID,
    PRODUCES,
    TOPOLOGY,
    build_job,
    load_accepted_dependency_intelligence,
)
from .native import parse_native_candidates
from .resolution import (apply_model_resolution, deduplicate_repositories, infer_maximal_exposure,
                         normalize_dependencies, repository_identity)
from .scorecard import HttpResponse, ScorecardCache, ScorecardCacheError, ScorecardClient, ScorecardError
from .reachability import (
    DependencyIntelligenceSettings,
    REACHABILITY_SCHEMA,
    evaluate_sca_reachability,
)
from .sbom import build_spdx, schema_sha256, validate_spdx

__all__ = [
    "CONSUMES",
    "DEPENDENCY_AUXILIARY_IO",
    "DEPENDENCY_CONTEXT",
    "DEPENDENCY_HANDOFF",
    "DEPENDENCY_INTELLIGENCE_HANDOFF",
    "DependencyIntelligenceSettings",
    "HttpResponse",
    "JOB_ID",
    "NATIVE_ADVISORY_LOOKUP",
    "NATIVE_ADVISORY_OBSERVATIONS",
    "NATIVE_COMPONENT_CURATION",
    "NATIVE_DISCOVERY",
    "NATIVE_INFERENCE_METRICS",
    "NATIVE_METADATA_INVESTIGATION",
    "NATIVE_SBOM_METRICS",
    "NATIVE_SBOM_PROVENANCE",
    "NATIVE_SPDX",
    "PRODUCES",
    "PROPOSAL_SCHEMA",
    "REACHABILITY_SCHEMA",
    "SCA_REACHABILITY",
    "SCORECARD_RESPONSES",
    "ScorecardCache",
    "ScorecardCacheError",
    "ScorecardClient",
    "ScorecardError",
    "TOPOLOGY",
    "apply_model_resolution",
    "build_job",
    "build_spdx",
    "deduplicate_repositories",
    "discover_native_dependencies",
    "evaluate_sca_reachability",
    "infer_maximal_exposure",
    "load_accepted_dependency_intelligence",
    "normalize_dependencies",
    "parse_native_candidates",
    "repository_identity",
    "schema_sha256",
    "validate_spdx",
]
