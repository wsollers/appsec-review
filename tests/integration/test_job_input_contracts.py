"""Integration checks for Python Artifact input contracts from producers through frozen packages."""
from pathlib import Path

import pytest

from appsec_review.jobs.job_review_package_assembly import build_job
from appsec_review.retrieval import RetrievalCore
from appsec_review.review_packages import verify_review_packages
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from tests.integration.job_review_data_indexing._support import (
    LocalSqliteFts,
    SNAPSHOT,
    _accepted_run,
    _catalog_fts_image_id,
    _configured,
    _run,
)


def test_declared_fixture_producers_reach_frozen_packages(tmp_path: Path):
    config = _configured(tmp_path)
    run_id, root, target, _ = _accepted_run(tmp_path, config)
    pkg_job = build_job()
    indexing = _run(config, run_id, target, LocalSqliteFts(root, _catalog_fts_image_id()))
    assert indexing["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    outcome = JobRunner(config).run(
        pkg_job,
        run_id=run_id,
        target_root=target,
        source_fingerprint=SNAPSHOT,
    )
    assert outcome["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    result = outcome["result"]["outputs"]["publication.publish_packages"]
    manifest = verify_review_packages(
        RetrievalCore(config.runtime.runs_dir, run_id),
        root / result["package_directory"],
    )
    assert manifest["packages"]
    consumed_producers = {art.job for art in pkg_job.consumes if resolve_artifact_inputs(root, art)}
    assert consumed_producers >= {"job_review_data_indexing"}
    for art in pkg_job.produces:
        if not art.optional:
            art_out = root / "jobs" / pkg_job.job_id / "default" / "current" / "out" / art.name
            assert list(art_out.rglob("*.json")), art
