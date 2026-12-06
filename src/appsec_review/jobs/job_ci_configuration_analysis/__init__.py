"""Static-only CI configuration analysis."""

from .job import (
    CI_DOCUMENTS,
    CI_FINDINGS,
    CI_OBSERVATIONS,
    CI_TOOL_IO,
    CONSUMES,
    PRODUCES,
    PROVIDER_TOOLS,
    TOPOLOGY,
    build_job,
    discover_ci_definitions,
)
from .static_rules import classify_ci_lead_promotion

__all__ = [
    "CI_DOCUMENTS",
    "CI_FINDINGS",
    "CI_OBSERVATIONS",
    "CI_TOOL_IO",
    "CONSUMES",
    "PRODUCES",
    "PROVIDER_TOOLS",
    "TOPOLOGY",
    "build_job",
    "classify_ci_lead_promotion",
    "discover_ci_definitions",
]
