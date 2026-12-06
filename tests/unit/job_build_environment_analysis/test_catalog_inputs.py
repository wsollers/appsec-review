"""Preserve accepted catalog reads and artifact integrity across the catalog-reader extraction."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.job_build_environment_analysis import job as environment
from appsec_review.jobs.job_build_environment_analysis.job import BuildEnvironmentAnalysisFailed
from appsec_review.jobs.job_target_analysis_plan import job as planner
from appsec_review.jobs.job_target_catalog import job as catalog
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.job_target_catalog.support import context as catalog_context

CATALOG = "job_target_catalog"
PUBLISH = "publish_catalog.publish_handoff"
PARTITION = "repository_discovery.partition_repository"


def _publish_catalog(tmp_path: Path, *, attempt_id: str = "attempt_0001"):
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    if not (target / "setup.sh").exists():
        (target / "setup.sh").write_bytes(b"CC=clang\n")
    outputs: dict = {}
    job = catalog.build_job()
    context = catalog_context(tmp_path, job.units[0].unit_id, outputs)
    context.job.run_id = context.job.run_root.name
    context.job.attempt_id = attempt_id
    context.job.attempt_root = context.job.run_root / "jobs" / CATALOG / "default" / attempt_id
    context.job.config.job_id = CATALOG
    context.job.orchestration = {}
    root, attempt = context.job.run_root, context.job.attempt_root
    for unit in job.units:
        context.unit_id = unit.unit_id
        outputs[unit.unit_id] = unit.handler(context)
    write_fixture_handoff(
        root,
        attempt / "handoff.json",
        {
            "job_id": CATALOG,
            "source_fingerprint": context.job.source_fingerprint,
            "schema_identity": job.schema_identity,
            "completion_status": "COMPLETED_WITH_GAPS",
            "outputs": outputs,
        },
    )
    digest = accepted_handoff(root, CATALOG).sha256
    return SimpleNamespace(
        root=root,
        attempt=attempt,
        target=target,
        source=context.job.source_fingerprint,
        digest=digest,
        outputs=outputs,
    )


@pytest.fixture
def published_catalog(tmp_path):
    return _publish_catalog(tmp_path)


def _consumer(publication, consumer=environment):
    job = consumer.build_job()
    events: list[tuple[str, dict]] = []
    launch = environment.environment_contract(SimpleNamespace(jobs={}), {}, {})
    context = SimpleNamespace(
        run_root=publication.root,
        target_root=publication.target,
        source_fingerprint=publication.source,
        evidence_target_snapshot=publication.source,
        config=SimpleNamespace(job_id=job.job_id, settings={}),
        upstream_handoffs={CATALOG: publication.digest},
        optional_prior_handoffs={},
        external_input_selection=None,
        orchestration={"build_environment_contract": json.dumps(launch)},
        events=SimpleNamespace(write=lambda event, **fields: events.append((event, fields))),
    )
    return job.units[0].handler, SimpleNamespace(
        job=context, unit_id=job.units[0].unit_id,
    ), events


@pytest.mark.parametrize("consumer", [environment, planner], ids=["environment", "planner"])
def test_catalog_consumers_read_current_accepted_catalog_and_track_attempt_promotion(
    tmp_path, published_catalog, consumer,
):
    first = published_catalog
    handler, unit, events = _consumer(first, consumer)
    output = handler(unit)
    if consumer is environment:
        value = output["environment"]
        assert [(row["path"], row["name"], row["value"]) for row in value["declarations"]] == [
            ("setup.sh", "CC", "clang")
        ]
        assert value["coverage"] == "complete"
    else:
        value = output["catalog"]
        assert [row["path"] for row in value["files"]] == ["setup.sh"]
        assert output["environment"]["availability"] == "ABSENT"
    assert value["catalog_handoff_sha256"] == first.digest
    assert value["source_fingerprint"] == first.source
    assert events

    (first.target / "README.md").write_bytes(b"newer accepted inventory\n")
    second = _publish_catalog(tmp_path, attempt_id="attempt_0002")
    assert second.digest != first.digest
    handler_2, unit_2, _ = _consumer(second, consumer)
    output_2 = handler_2(unit_2)
    value_2 = output_2["environment"] if consumer is environment else output_2["catalog"]
    assert value_2["catalog_handoff_sha256"] == second.digest
    assert value_2["source_fingerprint"] == second.source


def test_catalog_reader_requires_an_accepted_producer_before_target_access(tmp_path):
    publication = SimpleNamespace(
        root=tmp_path / "run", target=None, source="fixture-snapshot", digest="a" * 64,
    )
    handler, unit, events = _consumer(publication)
    with pytest.raises(ValueError, match="accepted job_target_catalog output is unavailable"):
        handler(unit)
    assert events == []


@pytest.mark.parametrize(
    "defect,error_type,message",
    [
        ("catalog-bytes", ValueError, "accepted upstream artifact identity changed"),
        ("partition-bytes", ValueError, "accepted upstream artifact identity changed"),
        ("catalog-symlink", ValueError, "symlink|unavailable or outside the run"),
        ("source-mismatch", BuildEnvironmentAnalysisFailed, "environment catalog source mismatch"),
    ],
    ids=["catalog-bytes", "partition-bytes", "catalog-symlink", "source-mismatch"],
)
def test_catalog_read_time_integrity_failures_reject_tampered_artifacts(
    published_catalog, defect, error_type, message,
):
    publication = published_catalog
    handler, unit, events = _consumer(publication)
    if defect == "source-mismatch":
        unit.job.source_fingerprint = "wrong-source"
    else:
        output = publication.outputs[PARTITION if defect == "partition-bytes" else PUBLISH]
        path = publication.root / output["artifact"]["path"]
        if defect == "catalog-symlink":
            copy = path.with_name("displaced-catalog.json")
            path.rename(copy)
            path.symlink_to(copy.name)
        else:
            path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(error_type, match=message):
        handler(unit)
    assert events == []
