from __future__ import annotations

import json

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA, completed_instances
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff


def test_synthetic_fixture_publishes_actual_hash_bound_accounting(tmp_path):
    artifact = tmp_path / "manifest.json"
    atomic_json(artifact, {"target_snapshot": "snapshot"})
    handoff_path = tmp_path / "jobs" / "job_target_catalog" / "default" / "attempt_0001" / "fixture.json"
    write_fixture_handoff(tmp_path, handoff_path, {
        "job_id": "job_target_catalog",
        "outputs": {"publish": {"index_manifest": {
            "path": "manifest.json", "sha256": file_sha256(artifact),
        }}},
    })
    instances = completed_instances(tmp_path, "job_target_catalog")
    assert len(instances) == 1
    instance_name, current_dir, status = instances[0]
    assert instance_name == "default"
    assert status["schema"] == INSTANCE_STATUS_SCHEMA
    assert status["terminal_status"] == "SUCCEEDED"
    assert status["source_fingerprint"] == "snapshot"
    accepted = accepted_handoff(tmp_path, "job_target_catalog")
    assert accepted is not None
    assert accepted.handoff["target_snapshot"] == "snapshot"
    assert (current_dir / "result.json").is_file()


def test_synthetic_producers_share_one_immutable_configuration(tmp_path):
    for job in ("job_target_catalog", "job_evidence_collection"):
        staging = tmp_path / "jobs" / job / "default" / "attempt_0001" / "fixture.json"
        write_fixture_handoff(tmp_path, staging, {
            "job_id": job, "outputs": {"publish": {"terminal_status": "SUCCEEDED"}},
        })
    manifest = json.loads((tmp_path / "data" / "configuration" / "manifest.json").read_text(encoding="utf-8"))
    resolved = (tmp_path / "data" / "configuration" / "resolved.json").read_bytes()
    assert manifest["resolved_sha256"] == file_sha256(tmp_path / "data" / "configuration" / "resolved.json")
    assert resolved
    for job in ("job_target_catalog", "job_evidence_collection"):
        assert accepted_handoff(tmp_path, job) is not None


def test_synthetic_fixture_never_repairs_changed_artifact_identity(tmp_path):
    artifact = tmp_path / "evidence.json"
    atomic_json(artifact, {})
    with pytest.raises(ValueError, match="artifact changed"):
        write_fixture_handoff(tmp_path, tmp_path / "fixture.json", {
            "job_id": "job_target_catalog",
            "artifacts": [{"path": "evidence.json", "sha256": "0" * 64}],
        })
