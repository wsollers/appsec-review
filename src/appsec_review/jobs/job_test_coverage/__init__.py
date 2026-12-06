"""Bounded ingestion of test-coverage artifacts from accepted build receipts."""

from .job import (
    CONSUMES,
    PRODUCES,
    CoverageBounds,
    bind_coverage_paths,
    build_job,
    ingest_coverage_artifacts,
    load_accepted_test_coverage,
)
from .parsers import CoverageDocument, CoverageFile, CoverageTotals, parse_coverage

__all__ = [
    "CONSUMES",
    "CoverageBounds",
    "CoverageDocument",
    "CoverageFile",
    "CoverageTotals",
    "PRODUCES",
    "bind_coverage_paths",
    "build_job",
    "ingest_coverage_artifacts",
    "load_accepted_test_coverage",
    "parse_coverage",
]
