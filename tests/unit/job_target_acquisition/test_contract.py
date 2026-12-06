"""Pin every contract field and file boundary, including the published schema."""

from __future__ import annotations

from dataclasses import asdict
from fnmatch import fnmatch
import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.jobs.artifacts import (
    TARGET_ACQUISITION,
    TARGET_ACQUISITION_PLAN,
    TARGET_ACQUISITION_RESULT,
    TARGET_ACQUISITION_SYSTEM_MANIFEST,
)
from appsec_review.jobs.job_target_acquisition import CONSUMES, PRODUCES, build_job
from appsec_review.jobs.job_target_acquisition import job as acquisition_job
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from tests.unit.job_target_acquisition.support import (
    ACQUISITION, ATTEMPT, CONFIGURATION, MANIFEST_CONFIGURATION, PUBLICATION, SCHEMA,
    SELECTION, SOURCE_CONFIGURATION, SYSTEM_SCHEMA, artifact_document, backend_result,
    fake_backend, handler, plan, unit_context,
)

QUERY_ROUTE = "query_dataset_inventory (sanitized identity, hash, status and coverage only)"


def _expected_artifact(name: str, step: str, schema: str, description: str, *, optional: bool = False) -> dict[str, object]:
    return {
        "job": "job_target_acquisition", "name": name, "pattern": "*.json", "kind": "json",
        "optional": optional, "description": description, "schema": schema, "step": step,
        "family": "configuration", "disposition": "artifact_only", "authority": "operational",
        "sensitivity": "internal", "store": "retrieval", "indexes": (), "query_route": QUERY_ROUTE,
    }


def test_contract_has_no_input_requirements_and_only_a_scheduling_predecessor():
    assert CONSUMES == ()
    assert PRODUCES == (
        TARGET_ACQUISITION,
        TARGET_ACQUISITION_PLAN,
        TARGET_ACQUISITION_RESULT,
        TARGET_ACQUISITION_SYSTEM_MANIFEST,
    )
    job = build_job(environ={})
    validate_job_artifacts(job)
    assert job.produces == PRODUCES
    assert job.consumes == ()
    assert job.schedule_after == ("job_image_pin_verification",)
    assert job.upstream_jobs == ()
    assert job.all_dependencies == ("job_image_pin_verification",)
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.NONE
    assert job.always_execute is True and job.propagate_handoff is False


def test_every_dataset_field_is_pinned_independently_of_the_handler():
    assert tuple(asdict(item) for item in PRODUCES) == (
        _expected_artifact(
            "target_acquisition", "publication", SCHEMA,
            "Acquired target snapshot metadata and checkout descriptor.",
        ),
        _expected_artifact(
            "target_acquisition_plan", "selection", SCHEMA,
            "Resolved target acquisition plan.",
        ),
        _expected_artifact(
            "target_acquisition_result", "acquisition", SCHEMA,
            "Target acquisition execution result.",
        ),
        _expected_artifact(
            "target_acquisition_system_manifest", "acquisition", SYSTEM_SCHEMA,
            "System manifest for multi-repository or composite targets.",
            optional=True,
        ),
    )
    assert (acquisition_job.PLAN_NAME, acquisition_job.RESULT_NAME,
            acquisition_job.MANIFEST_NAME, acquisition_job.HANDOFF_NAME) == (
        "target-acquisition-plan.json", "target-acquisition-result.json",
        "system-manifest.json", "target-acquisition-handoff.json",
    )


@pytest.mark.parametrize("unit_id", [ACQUISITION, PUBLICATION, SELECTION],
                         ids=["acquisition", "publication", "selection"])
def test_handlers_read_and_write_only_their_named_files_and_declared_globs(tmp_path, monkeypatch, unit_id):
    outputs = {SELECTION: plan(), ACQUISITION: {
        "schema": SCHEMA, "status": "NOT_REQUESTED", "artifact": plan()["artifact"], "gaps": [],
    }}
    unit, _ = unit_context(tmp_path, unit_id, outputs=outputs)
    config_files = {
        unit.job.run_root / MANIFEST_CONFIGURATION,
        unit.job.run_root / CONFIGURATION,
        unit.job.run_root / SOURCE_CONFIGURATION,
    }
    expected_reads = set()
    expected_writes = set()
    out_root = unit.job.attempt_root / "out"
    if unit_id == ACQUISITION:
        backend = backend_result()
        data = json.dumps({"schema": SYSTEM_SCHEMA, "system_id": "sys"}).encode()
        backend.update(manifest="acquisition-records/sys/manifest.json",
                       manifest_sha256=hashlib.sha256(data).hexdigest())
        _, records = fake_backend(monkeypatch, unit, backend)
        manifest_path = records / "manifest.json"
        manifest_path.write_bytes(data)
        expected_reads = config_files | {manifest_path}
        expected_writes = {
            out_root / "target_acquisition_result" / "target-acquisition-result.json",
            out_root / "target_acquisition_system_manifest" / "system-manifest.json",
        }
    elif unit_id == SELECTION:
        expected_reads = config_files
        expected_writes = {out_root / "target_acquisition_plan" / "target-acquisition-plan.json"}
    else:
        expected_writes = {out_root / "target_acquisition" / "target-acquisition-handoff.json"}
    reads, writes = [], []
    read_bytes, atomic_bytes, write_json = Path.read_bytes, acquisition_job.atomic_bytes, acquisition_job.write_json

    def observe_read(path):
        reads.append(path)
        return read_bytes(path)

    def observe_bytes(path, data):
        writes.append(path)
        return atomic_bytes(path, data)

    def observe_json(path, document):
        writes.append(path)
        return write_json(path, document)

    with monkeypatch.context() as spy:
        spy.setattr(Path, "read_bytes", observe_read)
        spy.setattr(acquisition_job, "atomic_bytes", observe_bytes)
        spy.setattr(acquisition_job, "write_json", observe_json)
        result = handler(unit_id, environ={})(unit)
    assert set(reads) <= expected_reads
    assert set(writes) == expected_writes
    assert list(unit.unit_root.iterdir()) == []
    for path in expected_writes:
        artifact_dir_name = path.parent.name
        matching = [art for art in PRODUCES if art.name == artifact_dir_name and fnmatch(path.name, art.pattern)]
        assert len(matching) == 1
        assert matching[0].step == unit.step_id
        document = json.loads(path.read_bytes())
        assert document["schema"] == matching[0].schema
    assert artifact_document(unit, result["artifact"])["schema"] == SCHEMA
    assert not (tmp_path / "checkouts").exists()


def test_published_handoff_schema_matches_the_declared_dataset(tmp_path):
    acquired = {"schema": SCHEMA, "status": "NOT_REQUESTED", "artifact": plan()["artifact"], "gaps": []}
    unit, _ = unit_context(tmp_path, PUBLICATION, outputs={ACQUISITION: acquired})
    result = handler(PUBLICATION, environ={})(unit)
    document = artifact_document(unit, result["artifact"])
    assert result["artifact"]["path"] == (
        f"{ATTEMPT}/out/target_acquisition/target-acquisition-handoff.json"
    )
    assert document["schema"] == TARGET_ACQUISITION.schema, (
        "target_acquisition publishes a handoff whose schema disagrees with its Artifact contract"
    )
