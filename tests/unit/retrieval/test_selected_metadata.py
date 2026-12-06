"""Reference verification, canonical run-relative paths, and derived checkpoint reuse."""
from hashlib import sha256
import os
from pathlib import Path

import pytest

from appsec_review.indexing.derive import Derived, publish_derived
from appsec_review.retrieval import EntityKind, EntityRecord, LogicalIdentity
from appsec_review.storage.shared import reference, safe_path, verify_reference


def tiny_reference(tmp_path: Path, data: bytes = b"x") -> tuple[Path, dict]:
    path = tmp_path / "metadata.json"
    path.write_bytes(data)
    return path, {"path": path.name, "sha256": sha256(data).hexdigest(), "size_bytes": len(data)}


def test_default_reference_verification_still_rejects_huge_size(tmp_path: Path) -> None:
    path, ref = tiny_reference(tmp_path)
    assert verify_reference(tmp_path, ref) == path
    with pytest.raises(ValueError):
        verify_reference(tmp_path, {**ref, "size_bytes": 2**63 - 1})


def test_verify_reference_rejects_symlink_swap_and_escape(tmp_path: Path) -> None:
    path, ref = tiny_reference(tmp_path, b'{"metadata":"small"}')
    assert reference(tmp_path, path) == ref
    moved = tmp_path / "moved.json"
    path.rename(moved)
    path.symlink_to(moved)
    with pytest.raises(ValueError, match="symlink"):
        verify_reference(tmp_path, ref)
    with pytest.raises(ValueError):
        safe_path(tmp_path, "../escape.json")


def test_safe_path_allows_canonical_current_attempt_symlink_only(tmp_path: Path) -> None:
    run_root = tmp_path / "run-1"
    attempt_dir = run_root / "jobs" / "job_target_catalog" / "default" / "attempt_0001"
    payload = attempt_dir / "out" / "manifest" / "index.json"
    payload.parent.mkdir(parents=True)
    payload.write_bytes(b"{}")
    os.symlink("attempt_0001", run_root / "jobs" / "job_target_catalog" / "default" / "current")

    resolved = safe_path(run_root, "jobs/job_target_catalog/default/current/out/manifest/index.json")
    assert resolved.read_bytes() == b"{}"

    # Non-canonical symlink target under current is rejected.
    other = run_root / "jobs" / "job_other" / "default"
    (other / "elsewhere").mkdir(parents=True)
    (other / "elsewhere" / "index.json").write_bytes(b"{}")
    os.symlink("elsewhere", other / "current")
    with pytest.raises(ValueError, match="symlink"):
        safe_path(run_root, "jobs/job_other/default/current/index.json")


def test_publish_derived_reuses_matching_checkpoint_and_rejects_tampered_shard(tmp_path: Path) -> None:
    run_root = tmp_path / "run-1"
    run_root.mkdir()
    snapshot = "target-sha256:" + "1" * 64
    entity = EntityRecord(
        LogicalIdentity.derive(EntityKind.IR_ENTITY, snapshot, {"shard": "qs-main"}),
        "qs-main",
        "qs-main",
        "inert",
        {},
    )

    def build_once() -> Derived:
        return Derived(entities=[entity], coverage=[("unit", "complete", None)])

    first = publish_derived(
        run_root,
        index="precomputed",
        shard_id="qs-main",
        job_id="job_review_data_indexing",
        unit_id="test.publish",
        rule="derived-unit",
        rule_version="1",
        snapshot=snapshot,
        inputs={"shard": "qs-main"},
        build=build_once,
    )
    assert first["reused"] is False
    second = publish_derived(
        run_root,
        index="precomputed",
        shard_id="qs-main",
        job_id="job_review_data_indexing",
        unit_id="test.publish",
        rule="derived-unit",
        rule_version="1",
        snapshot=snapshot,
        inputs={"shard": "qs-main"},
        build=lambda: pytest.fail("should reuse immutable derived shard"),
    )
    assert second["reused"] is True
    assert {**second["index_identity"], "gaps": tuple(second["index_identity"]["gaps"])} == first["index_identity"]

    shard_path = run_root / first["index_identity"]["relative_path"]
    shard_path.chmod(0o600)
    shard_path.write_bytes(b"corrupted")
    with pytest.raises(ValueError, match="integrity mismatch"):
        publish_derived(
            run_root,
            index="precomputed",
            shard_id="qs-main",
            job_id="job_review_data_indexing",
            unit_id="test.publish",
            rule="derived-unit",
            rule_version="1",
            snapshot=snapshot,
            inputs={"shard": "qs-main"},
            build=build_once,
        )
