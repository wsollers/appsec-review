"""Security analysis of accepted produced artifacts."""

from appsec_review.jobs.artifacts import (
    ARTIFACT_SCANNER_IO,
    ARTIFACT_SECURITY_ACCEPTANCE,
    ARTIFACT_SECURITY_OBSERVATIONS,
    ARTIFACT_SECURITY_RESULTS,
)
from .findings import classify_artifact_lead_promotion
from .formats import inspect_elf_hardening_indicators, inspect_packaged_text_risks
from .job import CONSUMES, PRODUCES, build_job, load_accepted_artifact_security_analysis

__all__ = [
    "ARTIFACT_SCANNER_IO",
    "ARTIFACT_SECURITY_ACCEPTANCE",
    "ARTIFACT_SECURITY_OBSERVATIONS",
    "ARTIFACT_SECURITY_RESULTS",
    "CONSUMES",
    "PRODUCES",
    "build_job",
    "classify_artifact_lead_promotion",
    "inspect_elf_hardening_indicators",
    "inspect_packaged_text_risks",
    "load_accepted_artifact_security_analysis",
]
