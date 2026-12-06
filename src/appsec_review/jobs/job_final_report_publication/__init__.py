"""Deterministic final report generation from the accepted final publication gate."""

from appsec_review.jobs.artifacts import (
    FINAL_REPORT_PUBLICATIONS,
    FINAL_REPORT_SARIF,
    FINAL_REPORT_SARIF_ACCOUNTING,
)

from .job import CONSUMES, JOB_ID, PRODUCES, SCHEMA, build_job

__all__ = [
    "CONSUMES",
    "FINAL_REPORT_PUBLICATIONS",
    "FINAL_REPORT_SARIF",
    "FINAL_REPORT_SARIF_ACCOUNTING",
    "JOB_ID",
    "PRODUCES",
    "SCHEMA",
    "build_job",
]
