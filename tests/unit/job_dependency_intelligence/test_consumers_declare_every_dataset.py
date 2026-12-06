"""Every job that consumes dependency intelligence declares every index shard it publishes (run 2026-11-16-0006)."""
from __future__ import annotations

import importlib

import pytest

from appsec_review.jobs.job_dependency_intelligence.job import PRODUCES

CONSUMERS = sorted([
    "job_owasp_control_assessment",
    "job_document_issue_analysis",
    "job_security_tagging",
    "job_inference_security_review",
    "job_review_package_assembly",
    "job_review_data_indexing",
])
PRODUCER = "job_dependency_intelligence"


@pytest.mark.parametrize("job", CONSUMERS)
def test_consumer_contract_names_every_dependency_intelligence_dataset(job: str) -> None:
    """A consumer that reads the producer's shards through the shared index readers must declare
    every indexed Artifact produced by ``job_dependency_intelligence`` in its ``CONSUMES`` tuple."""
    consumer_consumes = importlib.import_module(f"appsec_review.jobs.{job}.job").CONSUMES
    declared = {art.name for art in consumer_consumes if art.job == PRODUCER}
    published = {art.name for art in PRODUCES if art.indexes}
    assert published - declared == set(), f"{job} does not declare {sorted(published - declared)}"
