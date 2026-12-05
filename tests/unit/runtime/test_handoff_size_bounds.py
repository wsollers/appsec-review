"""Symmetric producer-side handoff size ceiling and failure-replay resilience regressions."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.runtime import JobRunner, Unit
from appsec_review.runtime.failure_replay import failure_manifest
from appsec_review.runtime.handoff import MAX_DOCUMENT_BYTES, verify_handoff_integrity
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json
from tests.handoff_fixture import write_fixture_handoff
from tests.test_repair_admission import fixture


def test_verify_handoff_integrity_enforces_max_document_bytes_and_validation_headroom(
    tmp_path: Path,
) -> None:
    attempt_dir = tmp_path / "data" / "jobs" / "fixture" / "attempts" / "attempt_0001"
    atomic_json(
        attempt_dir / "claim.json",
        {"review_policy": {"mode": "first_party_managed"}},
    )
    handoff_path = attempt_dir / "handoff.json"
    write_fixture_handoff(
        tmp_path,
        handoff_path,
        {"job_id": "fixture", "outputs": {"publish": {"terminal_status": "SUCCEEDED"}}},
    )
    baseline = json.loads(handoff_path.read_text(encoding="utf-8"))
    assert verify_handoff_integrity(tmp_path, baseline) == baseline

    # 1. Direct in-memory handoff payload > MAX_DOCUMENT_BYTES is rejected.
    oversized = {
        **baseline,
        "outputs": {"publish": {"terminal_status": "SUCCEEDED", "gaps": ["x" * MAX_DOCUMENT_BYTES]}},
    }
    with pytest.raises(ValueError, match=r"handoff exceeds 16777216 bytes"):
        verify_handoff_integrity(tmp_path, oversized)

    # 2. A payload within the validation_record envelope margin fails closed under first_party_managed
    #    so attaching validation_record after verification can never push on-disk handoff.json > 16 MiB.
    empty_probe = {
        **baseline,
        "outputs": {"publish": {"terminal_status": "SUCCEEDED", "gaps": [""]}},
    }
    pad_len = MAX_DOCUMENT_BYTES - len(canonical_json(empty_probe)) - 64
    near_ceiling = {
        **baseline,
        "outputs": {"publish": {"terminal_status": "SUCCEEDED", "gaps": ["y" * pad_len]}},
    }
    assert MAX_DOCUMENT_BYTES - 128 < len(canonical_json(near_ceiling)) <= MAX_DOCUMENT_BYTES
    with pytest.raises(ValueError, match=r"handoff exceeds 16777216 bytes"):
        verify_handoff_integrity(tmp_path, near_ceiling)

    # 3. On-disk handoff.json > MAX_DOCUMENT_BYTES is rejected even if compact canonical JSON fits.
    raw = canonical_json(baseline)
    atomic_bytes(handoff_path, raw + b" " * (MAX_DOCUMENT_BYTES + 1 - len(raw)))
    with pytest.raises(ValueError, match=r"handoff exceeds 16777216 bytes"):
        verify_handoff_integrity(tmp_path, baseline)


def test_oversized_producer_fails_closed_before_latest_acceptance(tmp_path: Path) -> None:
    config, (job,), _ = fixture(tmp_path)

    def produce_oversized(_context):
        return {"gaps": ["z" * MAX_DOCUMENT_BYTES]}

    oversized_job = replace(
        job,
        handler=produce_oversized,
        units=(Unit("work.only", produce_oversized),),
    )
    with pytest.raises(ValueError, match=r"handoff exceeds 16777216 bytes"):
        JobRunner(config).run(oversized_job)

    run_root = next(path for path in config.runtime.runs_dir.iterdir() if path.name != "metadata")
    job_dir = run_root / "data" / "jobs" / job.job_id
    assert not (job_dir / "latest.json").exists()
    assert not (job_dir / "attempts" / "attempt_0001" / "handoff.json").exists()


def test_failure_manifest_survives_oversized_or_corrupt_attempt_handoffs(tmp_path: Path) -> None:
    config, (job,), _ = fixture(tmp_path)

    def fail_unit(_context):
        raise RuntimeError("boom")

    failing_job = replace(job, handler=fail_unit, units=(Unit("work.only", fail_unit),))
    with pytest.raises(RuntimeError, match="boom"):
        JobRunner(config).run(failing_job)

    run_root = next(path for path in config.runtime.runs_dir.iterdir() if path.name != "metadata")
    attempt_dir = run_root / "data" / "jobs" / job.job_id / "attempts" / "attempt_0001"

    # 1. Oversized (> 16 MiB MAX_DOCUMENT_BYTES, < 32 MiB MAX_HASH_BYTES) rejected-handoff.json.
    atomic_bytes(
        attempt_dir / "rejected-handoff.json",
        b'{"pad":"' + (b"p" * (MAX_DOCUMENT_BYTES + 1024)) + b'"}\n',
    )
    manifest = failure_manifest(config, run_root, job.job_id, "attempt_0001")
    assert manifest["job_id"] == job.job_id
    assert any(ref["path"].endswith("rejected-handoff.json") for ref in manifest["references"])

    # 2. Corrupt JSON in handoff.json / rejected-handoff.json.
    atomic_bytes(attempt_dir / "rejected-handoff.json", b"{corrupt-json\n")
    manifest_corrupt = failure_manifest(config, run_root, job.job_id, "attempt_0001")
    assert manifest_corrupt["attempt_id"] == "attempt_0001"

    # 3. Malformed artifacts entries inside handoff.json.
    (attempt_dir / "rejected-handoff.json").unlink()
    atomic_bytes(
        attempt_dir / "handoff.json",
        canonical_json({"artifacts": ["not-a-dict", {"path": "../escape", "sha256": "0" * 64}]}),
    )
    manifest_bad_art = failure_manifest(config, run_root, job.job_id, "attempt_0001")
    assert manifest_bad_art["attempt_id"] == "attempt_0001"
