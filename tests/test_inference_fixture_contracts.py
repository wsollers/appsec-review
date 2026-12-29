"""Admission/scope checks for the accepted-index fixture, without executing review rounds."""
import json
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_inference_security_review import build_job
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import JobRunner
from tests.fixtures.inference_review.acceptance import write_config
from tests.fixtures.inference_review.builder import FEEDS, SHARDS, build_accepted_index_set, shard_path
from tests.release_support import write_release

ROOT = Path(__file__).resolve().parents[1]


def prepared(tmp_path, *, full=False):
    config_path = write_config(tmp_path, tmp_path / "runs")
    config = load_config(config_path)
    write_release(tmp_path, config.jobs)
    options = {} if full else {"omit": tuple(name for name in SHARDS if name not in {
        "source", "components", "build", "semgrep", "scanner_correlation"}), "omit_feeds": FEEDS}
    fixture = build_accepted_index_set(tmp_path, config=config_path, **options)
    return config, fixture


@pytest.mark.parametrize("full", (False, True), ids=("bounded", "all-producers"))
def test_indexing_fixture_admits_current_review_contract(tmp_path, full):
    config, fixture = prepared(tmp_path, full=full)
    runner = JobRunner(config)

    def forbidden_model(*args, **kwargs):
        pytest.fail("admission and scope must not dispatch a model")

    # Accepting the inputs opens the issue gate, which reads the checked-in schemas.
    job = build_job(infer=forbidden_model, repository_root=ROOT)
    claim = runner.begin_attempt(job, run_id=fixture.run_id)
    assert claim["schema"] == "appsec-review/attempt-claim/2"
    assert {"job_review_data_indexing", "job_review_package_assembly"} <= set(claim["upstream_attempts"])

    accepted = runner.execute_or_reuse_unit(job, claim, "scope.accept_manifest")
    assert accepted["shard_count"] > 0
    result = runner.execute_or_reuse_unit(job, claim, "scope.assemble_scope")
    assert result["source_languages"]
    root = fixture.run_root
    inputs_file = (
        root / "jobs/job_review_data_indexing/default/current/out/accepted_input_summary/accepted-inputs.json"
    )
    if inputs_file.is_file():
        document = json.loads(inputs_file.read_bytes())
        assert document["schema"] == "appsec-review/review-data-indexing-inputs/2"
        assert document["feeds"] == fixture.feed_pins
        assert document["owasp"]["status"] != "complete"
    assert not (root / "jobs/job_inference_security_review/default/current").exists()


@pytest.mark.parametrize("mutation", ("missing-owner", "corrupt-owner"))
def test_original_fixture_producer_is_required_and_byte_verified(tmp_path, mutation):
    config, fixture = prepared(tmp_path)
    shard = shard_path(fixture, "observations", "semgrep")
    shard.parent.chmod(0o755)
    shard.chmod(0o644)
    if mutation == "missing-owner":
        shard.unlink()
    else:
        shard.write_bytes(shard.read_bytes() + b"\n")
    runner = JobRunner(config)
    job = build_job()
    claim = runner.begin_attempt(job, run_id=fixture.run_id)
    with pytest.raises((ValueError, IntegrityError), match="unavailable|integrity mismatch|changed|handoff"):
        runner.execute_or_reuse_unit(job, claim, "scope.accept_manifest")
