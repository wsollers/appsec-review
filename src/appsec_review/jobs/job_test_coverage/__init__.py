"""Bounded ingestion of test-coverage artifacts from accepted build receipts."""

from .job import (
    CONSUMES,
    PRODUCES,
    CoverageBounds,
    CoverageIntegrityError,
    bind_coverage_paths,
    build_job,
    discover_coverage_candidates,
    ingest_coverage_artifacts,
    load_accepted_test_coverage,
    stage_readonly_artifact,
)
from .parsers import CoverageDocument, CoverageFile, CoverageTotals, parse_coverage

__all__ = [
    "CONSUMES",
    "CoverageBounds",
    "CoverageDocument",
    "CoverageFile",
    "CoverageIntegrityError",
    "CoverageTotals",
    "PRODUCES",
    "bind_coverage_paths",
    "build_job",
    "discover_coverage_candidates",
    "ingest_coverage_artifacts",
    "load_accepted_test_coverage",
    "parse_coverage",
    "stage_readonly_artifact",
]
