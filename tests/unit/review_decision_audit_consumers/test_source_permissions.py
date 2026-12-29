from importlib import import_module
import os
import subprocess
import sys

import pytest

from appsec_review.jobs.accepted_review import AUDIT_SOURCE_ARTIFACTS, SOURCE_CONTEXT_ARTIFACTS
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.jobs.decision_audit_inputs import ORIGINAL_AUDIT_SOURCES, original_audit_source_inputs
from appsec_review.review.decision_audit.reader import REVIEW_JOB
from appsec_review.review.models import IntegrityError

from .source_permission_fixture import DOSSIER, GATE, HISTORY, OPENVEX, POST_BUILD, ROOT, SCANNER, SourceRun


def consumer_job(consumer: str):
    return import_module(f"appsec_review.jobs.{consumer}.job").build_job()


@pytest.mark.parametrize("consumer", [GATE, DOSSIER, OPENVEX], ids=["gate", "dossier", "openvex"])
@pytest.mark.parametrize("specification", [SCANNER, POST_BUILD], ids=["scanner", "post-build"])
def test_original_audit_shard_reads_use_declared_admitted_lineage_and_real_receipts(tmp_path, consumer, specification):
    run = SourceRun(tmp_path)
    original = run.source(specification)
    review = run.review((original,))
    built = consumer_job(consumer)
    assert REVIEW_JOB in built.upstream_jobs
    assert any((art.job, art.name) == specification[:2] for art in built.consumes)
    payload, receipt = run.read_original(original)
    assert payload == (run.root / original.shard.relative_path).read_bytes()
    assert receipt.reference() == {"path": original.shard.relative_path, "sha256": original.shard.sha256}
    assert original.shard.relative_path not in {row["path"] for row in review.handoff["artifacts"]}


@pytest.mark.parametrize("consumer", [GATE, DOSSIER, OPENVEX], ids=["gate", "dossier", "openvex"])
def test_review_lineage_uses_its_original_source_pin_not_the_new_available_attempt(tmp_path, consumer):
    del consumer
    run = SourceRun(tmp_path)
    original = run.source(SCANNER)
    run.review((original,))
    newer = run.source(SCANNER, attempt="attempt_0002")
    assert newer.accepted.sha256 != original.accepted.sha256
    payload, receipt = run.read_original(original)
    assert payload == (run.root / original.shard.relative_path).read_bytes()
    assert "attempt_0001" in receipt.path
    with pytest.raises(IntegrityError, match="admitted"):
        run.read_original(newer)


def test_available_source_without_review_supply_does_not_authorize_a_read(tmp_path):
    run = SourceRun(tmp_path)
    original = run.source(SCANNER)
    run.review((), upstream={})
    with pytest.raises(IntegrityError, match="admitted"):
        run.read_original(original)


def test_source_outside_the_closed_audit_families_is_not_in_audit_source_artifacts():
    assert HISTORY[:2] not in {(art.job, art.name) for art in AUDIT_SOURCE_ARTIFACTS}


def test_source_selection_is_exact_canonical_and_dossier_duplicates_are_not_widened():
    expected = {(producer, kind) for producer, kinds in ORIGINAL_AUDIT_SOURCES for kind in kinds}
    requirements = original_audit_source_inputs()
    assert {(row.job, row.name) for row in requirements} == expected
    for producer, kinds in ORIGINAL_AUDIT_SOURCES:
        declarations = ARTIFACTS_BY_JOB[producer]
        for kind in kinds:
            declaration = next(row for row in declarations if row.name == kind)
            requirement = next(row for row in requirements if (row.job, row.name) == (producer, kind))
            assert requirement == declaration
            snapshot = (producer, kind) == ("job_review_data_indexing", "validation_snapshot")
            assert declaration.disposition == ("artifact_only" if snapshot else "indexed")
    original_context = SOURCE_CONTEXT_ARTIFACTS
    merged = original_audit_source_inputs(original_context)
    assert len({(row.job, row.name) for row in merged}) == len(merged) == len(original_context)
    assert all(next(row for row in merged if (row.job, row.name) == (prior.job, prior.name)) == prior
               for prior in original_context)
    without_post_build = tuple(row for row in original_context if row.job != POST_BUILD[0])
    remerged = original_audit_source_inputs(without_post_build)
    assert {(row.job, row.name) for row in remerged if row.job == POST_BUILD[0]} == {POST_BUILD[:2]}
    from appsec_review.review.lead_families import OBSERVATION_PRODUCERS
    observation_jobs = {row.job for row in OBSERVATION_PRODUCERS if row.family is not None}
    assert observation_jobs <= {producer for producer, _ in ORIGINAL_AUDIT_SOURCES}
    for job_id in sorted(observation_jobs):
        declarations = ARTIFACTS_BY_JOB[job_id]
        shard_kinds = {row.name for row in declarations
                       if row.disposition == "indexed" and "observations" in (row.indexes or ())
                       and not row.name.endswith("_coverage")}
        assert shard_kinds <= set(dict(ORIGINAL_AUDIT_SOURCES)[job_id]), (job_id, sorted(shard_kinds))
    assert ("job_dependency_intelligence", ("native_advisory_observations",)) in ORIGINAL_AUDIT_SOURCES
    assert ("job_review_data_indexing", ("precomputed_products",)) in ORIGINAL_AUDIT_SOURCES


def test_only_gate_and_dossier_gain_original_audit_permissions():
    for consumer in (GATE, DOSSIER, OPENVEX):
        built = consumer_job(consumer)
        assert set(AUDIT_SOURCE_ARTIFACTS) <= set(built.consumes)
        assert any((row.job, row.name) == (REVIEW_JOB, "review_audit_metadata") for row in built.consumes)
    for consumer in ("job_poc_generation", "job_remediation_planning", "job_remediation_validation"):
        built = consumer_job(consumer)
        assert not any((row.job, row.name) == (REVIEW_JOB, "review_audit_metadata") for row in built.consumes)
    assert POST_BUILD[0] not in consumer_job("job_remediation_validation").upstream_jobs


@pytest.mark.parametrize("module", [
    "appsec_review.jobs.decision_audit_inputs",
    "appsec_review.jobs.job_dossier_publication.job",
    "appsec_review.jobs.job_openvex_export.job",
], ids=["source-helper-first", "dossier-job-first", "openvex-job-first"])
def test_new_source_contract_entries_are_safe_in_a_fresh_interpreter(module):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    result = subprocess.run([sys.executable, "-c", """
import importlib
import sys
importlib.import_module(sys.argv[1])
from appsec_review.jobs.decision_audit_inputs import original_audit_source_inputs
from appsec_review.jobs.job_dossier_publication.job import CONSUMES
inputs = original_audit_source_inputs()
assert len(inputs) == 12
assert len({(row.job, row.name) for row in CONSUMES}) == len(CONSUMES)
assert any(row.job == "job_post_build_security_assessment" for row in CONSUMES)
""", module], capture_output=True, text=True, timeout=8, check=False, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
