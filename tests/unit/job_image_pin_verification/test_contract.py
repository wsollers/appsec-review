"""Pin input authority, Artifact declarations and every handler's file/receipt boundary."""

from fnmatch import fnmatchcase
from pathlib import Path

import pytest

from appsec_review.jobs.artifacts import IMAGE_PIN_VERIFICATION
from appsec_review.jobs.job_image_pin_verification import CONSUMES, PRODUCES
from appsec_review.jobs.job_image_pin_verification import job as gate
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from tests.unit.job_image_pin_verification.support import (
    ATTEMPT, PIN_A, UNITS, artifact, context, matching_runner, pin, write_inputs,
)


def test_inputs_are_empty_and_scheduling_is_not_read_authority():
    assert PRODUCES == (IMAGE_PIN_VERIFICATION,)
    assert CONSUMES == ()
    job = gate.build_job(runner=matching_runner)
    validate_job_artifacts(job)
    assert job.produces == (IMAGE_PIN_VERIFICATION,)
    assert job.consumes == ()
    assert job.upstream_jobs == ()
    assert job.schedule_after == ("job_model_connectivity",)
    assert job.all_dependencies == ("job_model_connectivity",)
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.NONE
    assert job.always_execute is True
    assert job.propagate_handoff is False


def test_output_declaration_pins_all_metadata_and_artifact_globs():
    assert IMAGE_PIN_VERIFICATION.job == "job_image_pin_verification"
    assert IMAGE_PIN_VERIFICATION.name == "image_pin_verification"
    assert IMAGE_PIN_VERIFICATION.pattern == "*.json"
    assert IMAGE_PIN_VERIFICATION.kind == "json"
    assert IMAGE_PIN_VERIFICATION.optional is False
    assert IMAGE_PIN_VERIFICATION.step == "publication"
    assert IMAGE_PIN_VERIFICATION.family == "configuration"
    assert IMAGE_PIN_VERIFICATION.schema == "appsec-review/image-pin-verification/1"
    assert IMAGE_PIN_VERIFICATION.sensitivity == "internal"
    assert IMAGE_PIN_VERIFICATION.disposition == "artifact_only"
    assert IMAGE_PIN_VERIFICATION.description == (
        "Signed container image digest and pin verification summary."
    )
    assert IMAGE_PIN_VERIFICATION.indexes == ()
    assert IMAGE_PIN_VERIFICATION.query_route == (
        "query_dataset_inventory (sanitized identity, hash, status and coverage only)"
    )
    assert IMAGE_PIN_VERIFICATION.store == "retrieval"
    assert IMAGE_PIN_VERIFICATION.authority == "operational"
    for name in ("image-pin-plan.json", "image-pin-verification.json", "image-pin-verification-handoff.json"):
        assert fnmatchcase(name, IMAGE_PIN_VERIFICATION.pattern)


@pytest.mark.parametrize(
    ("unit_id", "name", "schema", "receipt"),
    [
        (UNITS[0], "image-pin-plan.json", "appsec-review/image-pin-plan/2", None),
        (UNITS[1], "image-pin-verification.json", "appsec-review/image-pin-verification/1", UNITS[0]),
        (UNITS[2], "image-pin-verification-handoff.json", "appsec-review/image-pin-verification/1", UNITS[1]),
    ],
    ids=["selection", "verification", "publication"],
)
def test_handlers_read_only_declared_files_and_receipts_and_write_claimed_artifacts(
        tmp_path, monkeypatch, unit_id, name, schema, receipt):
    upstream_identity = {"path": "prior.json", "sha256": "c" * 64, "size_bytes": 17}
    images = [{**pin(), "resolved_image_id": PIN_A, "status": "matched"}]
    outputs = {
        UNITS[0]: {"pins": [pin()], "artifact": upstream_identity},
        UNITS[1]: {"images": images, "artifact": upstream_identity, "pin_count": 1},
    }
    unit = context(tmp_path, unit_id, outputs)
    inputs = write_inputs(unit)
    original = Path.read_bytes
    reads = []

    def read_bytes(path):
        reads.append(path)
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    handler = {item.unit_id: item.handler for item in gate.build_job(runner=matching_runner).units}[unit_id]
    result = handler(unit)
    assert reads == (list(inputs) if unit_id == UNITS[0] else [])
    assert unit.reads == ([] if receipt is None else [receipt])
    out_dir = unit.job.attempt_root / "out" / "image_pin_verification"
    assert sorted(path.relative_to(out_dir).as_posix() for path in out_dir.rglob("*")
                  if path.is_file()) == [name]
    identity, document = artifact(unit, name)
    assert result["artifact"] == identity
    assert result["schema"] == document["schema"] == schema
    assert fnmatchcase(Path(identity["path"]).name, IMAGE_PIN_VERIFICATION.pattern)
    assert identity["path"] == f"{ATTEMPT}/out/image_pin_verification/{name}"
    if unit_id == UNITS[2]:
        assert document == {"schema": IMAGE_PIN_VERIFICATION.schema, "artifact": upstream_identity, "images": images}
        assert result["terminal_status"] == "SUCCEEDED" and result["gaps"] == []
