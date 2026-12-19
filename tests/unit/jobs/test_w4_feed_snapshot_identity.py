"""Wave-4 regressions for public-feed snapshot content identity and sanitizer summary indexing."""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.indexing import products
from appsec_review.indexing.store import clear_handoff_memo, digest as store_digest
from appsec_review.jobs.artifacts import SANITIZER_BUILD_SUMMARY
from appsec_review.jobs.engineering_contracts import SANITIZER_BUILD_HANDOFF_SCHEMA
from appsec_review.jobs.job_review_data_indexing.job import (
    CONSUMES,
    FEED_INDEXES,
    FEED_STEPS,
    _verify_and_record_feed_current,
    feed_pins,
    sanitizer_status,
)
from appsec_review.jobs.job_third_party_data_sync.publication import (
    compute_snapshot_id,
    matches_snapshot_content_id,
    publish_snapshot,
    verify_current,
)
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, canonical_json, feed_provenance, file_sha256, shared
from appsec_review.storage.validation import validation_scope

NON_NVD_FEEDS: tuple[str, ...] = (
    "cve-bin-tool",
    "epss",
    "grype",
    "kev",
    "mitre",
    "osv",
)


class _ReceiptOwner(shared.SharedArtifacts):
    """Attempt owner exercising _slot/_record receipt verification in feed_provenance."""

    def _slot(self, namespace: str, fingerprint: str) -> str:
        rel = self.attempt_root.relative_to(self.run_root).as_posix()
        return f"{rel}/shared/{namespace}/{fingerprint}.json"

    def _record(
        self,
        namespace: str,
        fingerprint: str,
        obj: Mapping[str, Any],
        *,
        computation: Mapping[str, Any] | None = None,
        dependencies: tuple[Mapping[str, Any], ...] = (),
        mode: str = "computed",
        layout: str | None = None,
        legacy: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        slot = self._slot(namespace, fingerprint)
        payload: dict[str, Any] = {
            "schema": shared.RECEIPT_SCHEMA,
            "namespace": namespace,
            "fingerprint": fingerprint,
            "actor": dict(self.actor),
            "mode": mode,
            "object": dict(obj),
            "dependencies": [dict(d) for d in dependencies],
            "computation": dict(computation or {}),
            "layout": layout,
            "legacy": legacy,
            "producer_receipt": None,
        }
        path = shared.safe_path(self.run_root, slot)
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8")), shared.reference(self.run_root, path)
        return payload, shared.immutable_bytes(self.run_root, slot, canonical_json(payload))


def _make_owner(repository: Path, run_id: str, job_id: str) -> tuple[_ReceiptOwner, dict[str, Any]]:
    run_root = repository / "runs" / run_id
    attempt = run_root / "jobs" / job_id / "default" / "attempt_0001"
    resolved = {
        "jobs": {
            "job_third_party_data_sync": {
                "steps": {
                    step: {"settings": {"feed_root": f"data/feeds/{feed}"}}
                    for feed, step in sorted(feed_provenance.STEPS.items())
                }
            }
        }
    }
    config_path = run_root / "data" / "configuration" / "resolved.json"
    atomic_json(config_path, resolved)
    claim_path = attempt / "claim.json"
    claim = {
        "run_id": run_id,
        "job_id": job_id,
        "attempt_id": attempt.name,
        "attempt_path": attempt.relative_to(run_root).as_posix(),
        "orchestration": {"system": "dagster", "run_id": f"{run_id}-1"},
        "repository_root": str(repository),
        "resolved_config_sha256": file_sha256(config_path),
    }
    atomic_json(claim_path, claim)
    owner = _ReceiptOwner(
        run_root=run_root,
        attempt_root=attempt,
        actor={
            "run_id": run_id,
            "job_id": job_id,
            "attempt_id": attempt.name,
            "orchestration": dict(claim["orchestration"]),
            "claim": shared.reference(run_root, claim_path),
        },
    )
    return owner, claim


@contextmanager
def _active_owner(owner: shared.SharedArtifacts):
    with validation_scope(owner.run_root), shared.publication_scope_for_owner(owner):
        yield


def test_compute_and_matches_snapshot_content_id_contract() -> None:
    unsigned = {
        "schema": "appsec-review/mitre-snapshot/2",
        "feed_id": "mitre",
        "label": "utf8-check-?",
        "files": {"index/mitre.sqlite": {"sha256": "a" * 64, "size_bytes": 128}},
    }
    canonical_id = compute_snapshot_id(unsigned)
    legacy_id = "sha256-" + store_digest(unsigned)[:24]

    assert canonical_id != legacy_id
    assert canonical_id == "sha256-" + hashlib.sha256(canonical_json(unsigned)).hexdigest()[:24]
    assert matches_snapshot_content_id(canonical_id, unsigned) is True
    assert matches_snapshot_content_id(legacy_id, unsigned) is True
    assert matches_snapshot_content_id("", unsigned) is False
    assert matches_snapshot_content_id("sha256-" + "0" * 24, unsigned) is False
    assert matches_snapshot_content_id(canonical_id, {**unsigned, "label": "tampered"}) is False


@pytest.mark.parametrize("feed", NON_NVD_FEEDS)
def test_publish_snapshot_round_trip_across_all_public_feeds(tmp_path: Path, feed: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    src_file = tmp_path / f"{feed}.bin"
    src_file.write_bytes(f"payload-{feed}".encode("utf-8"))
    logical_path = FEED_INDEXES.get(feed, "db/vulnerability.db")
    feed_root = repo / "data" / "feeds" / feed

    producer, _ = _make_owner(repo, "run-prod", "job_third_party_data_sync")
    with _active_owner(producer):
        pointer = publish_snapshot(
            feed_root,
            feed_id=feed,
            schema=f"appsec-review/{feed}-snapshot/1",
            files={logical_path: src_file},
            manifest_fields={"version": "2026.12"},
        )

    manifest_ref = shared.reference(
        feed_root,
        shared.safe_path(feed_root, f"snapshots/{pointer['snapshot_id']}/manifest.json"),
    )
    verified_doc = feed_provenance._verify_snapshot(feed_root, manifest_ref, feed)
    assert verified_doc["snapshot_id"] == pointer["snapshot_id"]

    consumer, consumer_claim = _make_owner(repo, "run-idx", "job_review_data_indexing")
    with _active_owner(consumer):
        ptr_out, manifest_out, verified_idx = _verify_and_record_feed_current(feed_root, feed)
        verified_pub = verify_current(feed_root, feed)

    assert ptr_out["snapshot_id"] == pointer["snapshot_id"]
    assert manifest_out["snapshot_id"] == pointer["snapshot_id"]
    assert verified_idx["snapshot_id"] == pointer["snapshot_id"]
    assert verified_idx["provenance"] == verified_pub["provenance"]

    receipt_doc = feed_provenance._verify_shared_receipt(consumer.run_root, verified_idx["provenance"])
    feed_provenance.verify_feed_receipt(consumer.run_root, receipt_doc, consumer_claim)

    if feed in FEED_STEPS:
        resolved = json.loads((consumer.run_root / "data/configuration/resolved.json").read_text(encoding="utf-8"))
        with _active_owner(consumer):
            pins = feed_pins(repo, resolved, max_age_days=30)
        assert pins[feed]["status"] == "pinned"
        assert pins[feed]["snapshot_id"] == pointer["snapshot_id"]


@pytest.mark.parametrize("tamper_kind", ("file_sha256", "manifest_field", "feed_id"))
def test_tampered_manifest_rejected_by_provenance_and_indexing(tmp_path: Path, tamper_kind: str) -> None:
    src = tmp_path / "mitre.sqlite"
    src.write_bytes(b"original-sqlite-bytes")
    feed_root = tmp_path / "feeds" / "mitre"
    pointer = publish_snapshot(
        feed_root,
        feed_id="mitre",
        schema="appsec-review/mitre-snapshot/2",
        files={"index/mitre.sqlite": src},
        manifest_fields={"version": "4.20"},
    )
    snap_dir = feed_root / "snapshots" / pointer["snapshot_id"]
    manifest_path = snap_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    if tamper_kind == "file_sha256":
        replacement = b"tampered-sqlite-bytes"
        published_file = snap_dir / "index" / "mitre.sqlite"
        published_file.write_bytes(replacement)
        manifest["files"]["index/mitre.sqlite"] = {
            "sha256": hashlib.sha256(replacement).hexdigest(),
            "size_bytes": len(replacement),
        }
        expected_match = "public-feed snapshot content identity mismatch"
    elif tamper_kind == "manifest_field":
        manifest["version"] = "9.99-tampered"
        expected_match = "public-feed snapshot content identity mismatch"
    else:
        manifest["feed_id"] = "kev"
        expected_match = "snapshot identity mismatch"

    atomic_json(manifest_path, manifest)
    new_sha = file_sha256(manifest_path)
    atomic_json(feed_root / "current.json", {**pointer, "manifest_sha256": new_sha})
    manifest_ref = shared.reference(feed_root, manifest_path)

    with pytest.raises(ValueError, match=expected_match):
        feed_provenance._verify_snapshot(feed_root, manifest_ref, "mitre")
    with pytest.raises(ValueError, match=expected_match):
        _verify_and_record_feed_current(feed_root, "mitre")


def test_legacy_newline_free_digest_fixture_compatibility(tmp_path: Path) -> None:
    feed_root = tmp_path / "legacy_feeds" / "osv"
    payload = b"legacy-osv-sqlite"
    unsigned = {
        "schema": "appsec-review/osv-snapshot/1",
        "feed_id": "osv",
        "ecosystems": ["PyPI"],
        "files": {
            "index/osv.sqlite": {
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size_bytes": len(payload),
            }
        },
    }
    legacy_snapshot_id = "sha256-" + store_digest(unsigned)[:24]
    assert legacy_snapshot_id != compute_snapshot_id(unsigned)

    snap_dir = feed_root / "snapshots" / legacy_snapshot_id
    db_path = snap_dir / "index" / "osv.sqlite"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db_path.write_bytes(payload)
    manifest = {**unsigned, "snapshot_id": legacy_snapshot_id}
    manifest_path = snap_dir / "manifest.json"
    atomic_json(manifest_path, manifest)
    atomic_json(
        feed_root / "current.json",
        {
            "schema": "appsec-review/feed-pointer/1",
            "feed_id": "osv",
            "snapshot_id": legacy_snapshot_id,
            "manifest_sha256": file_sha256(manifest_path),
            "published_at": "2026-12-18T12:00:00Z",
        },
    )

    manifest_ref = shared.reference(feed_root, manifest_path)
    assert feed_provenance._verify_snapshot(feed_root, manifest_ref, "osv")["snapshot_id"] == legacy_snapshot_id
    _, _, verified = _verify_and_record_feed_current(feed_root, "osv")
    assert verified["snapshot_id"] == legacy_snapshot_id

    resolved = {
        "jobs": {
            "job_third_party_data_sync": {
                "steps": {"osv_sync": {"settings": {"feed_root": str(feed_root)}}}
            }
        }
    }
    pins = feed_pins(tmp_path, resolved, max_age_days=3650)
    assert pins["osv"]["status"] == "pinned"
    assert pins["osv"]["snapshot_id"] == legacy_snapshot_id


def test_sanitizer_status_indexes_standard_summary_artifact_without_result_json(tmp_path: Path) -> None:
    assert SANITIZER_BUILD_SUMMARY in CONSUMES
    snapshot = "target-sha256:" + "4" * 64
    run_id = "2026-12-19-san-w4"
    run_root = tmp_path / run_id
    attempt_id = "attempt_0001"

    try:
        # Multi-instance layout matching live runs: a build-unit workspace instance + default summary instance,
        # with ONLY status.json + out/sanitizer_build_summary/sanitizer-build-summary.json (no result.json).
        unit_inst = run_root / "jobs" / "job_sanitizer_build" / "build-unit-deadbeef"
        unit_att = unit_inst / attempt_id
        (unit_att / "out" / "sanitizer_build_workspaces").mkdir(parents=True)
        write_instance_status(
            unit_att,
            run_id=run_id,
            job_id="job_sanitizer_build",
            instance="build-unit-deadbeef",
            attempt_id=attempt_id,
            terminal_status="SUCCEEDED",
            source_fingerprint=snapshot,
            started_at="2026-12-19T00:00:00Z",
            completed_at="2026-12-19T00:00:05Z",
            duration_ms=5000,
        )
        flip_current_symlink(unit_inst, attempt_id)

        default_inst = run_root / "jobs" / "job_sanitizer_build" / "default"
        default_att = default_inst / attempt_id
        summary_path = default_att / "out" / SANITIZER_BUILD_SUMMARY.name / "sanitizer-build-summary.json"
        summary_doc = {
            "schema": SANITIZER_BUILD_HANDOFF_SCHEMA,
            "run_id": run_id,
            "attempt_id": attempt_id,
            "source_fingerprint": snapshot,
            "flags": ["-fsanitize=address,undefined"],
            "settings": {"required_evidence": ["address"]},
            "upstream": {"language_build_handoff_sha256": "e" * 64},
            "units": [
                {
                    "build_unit_id": "build-unit-deadbeef",
                    "instrumented": True,
                    "build_completed": True,
                    "catalog_complete": True,
                    "outputs_sha256": "2" * 64,
                    "workspace_manifest": {
                        "path": "jobs/job_sanitizer_build/build-unit-deadbeef/attempt_0001/out/sanitizer_build_workspaces/manifest.json",
                        "sha256": "3" * 64,
                    },
                    "outputs": [
                        {
                            "kind": "executable",
                            "path": "jobs/job_sanitizer_build/build-unit-deadbeef/attempt_0001/out/sanitizer_build_workspaces/app",
                            "sha256": "1" * 64,
                            "instrumented": True,
                            "baseline": {"evidence_status": "resolved", "runtime_referenced": False},
                            "evidence": {
                                "evidence_status": "resolved",
                                "sanitizers": {
                                    "address": {"runtime_referenced": True, "symbol_count": 12},
                                    "undefined": {"runtime_referenced": True, "symbol_count": 4},
                                },
                            },
                        }
                    ],
                }
            ],
            "omitted_units": [],
            "not_applicable_units": [],
            "gaps": [],
        }
        atomic_json(summary_path, summary_doc)
        write_instance_status(
            default_att,
            run_id=run_id,
            job_id="job_sanitizer_build",
            instance="default",
            attempt_id=attempt_id,
            terminal_status="SUCCEEDED",
            source_fingerprint=snapshot,
            started_at="2026-12-19T00:00:05Z",
            completed_at="2026-12-19T00:00:06Z",
            duration_ms=1000,
        )
        flip_current_symlink(default_inst, attempt_id)

        status = sanitizer_status(run_root, snapshot)
        assert status["status"] == "accepted"
        assert status["summary_reference"]["path"] == (
            f"jobs/job_sanitizer_build/default/{attempt_id}/out/sanitizer_build_summary/sanitizer-build-summary.json"
        )
        readiness = products.sanitizer_readiness(snapshot, status, max_facts=10)
        assert len(readiness.entities) == 2
        assert all(ent.payload["status"] == "ready" for ent in readiness.entities)
        assert readiness.gaps == []
        assert readiness.coverage == [("sanitizer-readiness", "complete", None)]
    finally:
        clear_handoff_memo()
