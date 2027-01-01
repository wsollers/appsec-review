"""Public-feed provenance with fake publishers and no network, tools or model calls."""
from __future__ import annotations

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.job_third_party_data_sync.publication import publish_snapshot, verify_current
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage import feed_provenance as feeds, shared
from appsec_review.storage.validation import validation_scope


class _AttemptOwner(shared.SharedArtifacts):
    """Test-side attempt owner implementing the _slot/_record receipt hooks in feed_provenance."""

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
            ref = shared.reference(self.run_root, path)
            return json.loads(path.read_text(encoding="utf-8")), ref
        ref = shared.immutable_bytes(self.run_root, slot, canonical_json(payload))
        return payload, ref

    def consume_receipt(self, upstream_ref: Mapping[str, Any]) -> dict[str, Any]:
        doc = _verify_receipt(self.run_root, upstream_ref)
        proof_doc = json.loads(shared.verify_reference(self.run_root, doc["object"]).read_bytes())
        fp = hashlib.sha256(
            canonical_json(
                {
                    "feed_id": proof_doc["feed_id"],
                    "manifest": proof_doc["manifest"],
                    "mode": "reused",
                }
            )
        ).hexdigest()
        slot_path = shared.safe_path(self.run_root, self._slot(doc["namespace"], fp))
        return shared.reference(self.run_root, slot_path)


@contextmanager
def provenance_scope(actor: shared.SharedArtifacts):
    with validation_scope(actor.run_root), shared.publication_scope_for_owner(actor):
        yield


def receipts(actor: shared.SharedArtifacts, namespace: str) -> list[dict[str, Any]]:
    attempt_dir = actor.attempt_root / "shared" / namespace
    if attempt_dir.is_dir():
        return [json.loads(p.read_bytes()) for p in sorted(attempt_dir.glob("*.json"))]
    req_dir = actor.run_root / shared.REQUESTS / namespace
    if req_dir.is_dir():
        return [json.loads(p.read_bytes()) for p in sorted(req_dir.glob("*.json"))]
    return []


def _claim_for_receipt(run_root: Path, doc: Mapping[str, Any]) -> dict[str, Any]:
    actor_claim = doc.get("actor", {}).get("claim")
    if isinstance(actor_claim, Mapping):
        claim_path = shared.safe_path(run_root, str(actor_claim["path"]))
        if claim_path.is_file():
            return json.loads(shared.verify_reference(run_root, actor_claim).read_bytes())
    proof_doc = json.loads(shared.verify_reference(run_root, doc["object"]).read_bytes())
    return {
        "repository_root": str(run_root.parent.parent),
        "resolved_config_sha256": proof_doc["configuration"]["sha256"],
    }


def _verify_receipt(run_root: Path, ref: Mapping[str, Any]) -> dict[str, Any]:
    doc = feeds._verify_shared_receipt(run_root, ref)
    if doc.get("namespace") == "feed-snapshot" and doc.get("layout") != "public-feed":
        raise ValueError("feed-snapshot receipt requires public-feed layout")
    if doc.get("layout") == "public-feed":
        feeds.verify_feed_receipt(run_root, doc, _claim_for_receipt(run_root, doc))
    return doc


def _audit_attempt_receipts(actor: shared.SharedArtifacts) -> list[dict[str, Any]]:
    shared_root = actor.attempt_root / "shared"
    verified: list[dict[str, Any]] = []
    if not shared_root.is_dir():
        return verified
    for path in sorted(shared_root.rglob("*.json")):
        ref = shared.reference(actor.run_root, path)
        _verify_receipt(actor.run_root, ref)
        verified.append(ref)
    return verified


def owner(repository, run, number=1, job="job_third_party_data_sync", configured=None, operational_timeout=None):
    root = repository / "runs" / run
    attempt = root / "jobs" / job / "default" / f"attempt_{number:04d}"
    resolved = {
        "jobs": {
            "job_third_party_data_sync": {
                "steps": {
                    step: {"settings": {"feed_root": (configured or {}).get(feed, f"data/feeds/{feed}")}}
                    for feed, step in feeds.STEPS.items()
                }
            }
        }
    }
    if operational_timeout is not None:
        resolved["jobs"]["job_openvex_export"] = {"settings": {"timeout_seconds": operational_timeout}}
    config = root / "data/configuration/resolved.json"
    atomic_json(config, resolved)
    claim_path = attempt / "claim.json"
    claim = {
        "run_id": run,
        "job_id": job,
        "attempt_id": attempt.name,
        "attempt_path": attempt.relative_to(root).as_posix(),
        "orchestration": {"system": "dagster", "run_id": f"{run}-{number}"},
        "repository_root": str(repository),
        "resolved_config_sha256": file_sha256(config),
    }
    atomic_json(claim_path, claim)
    actor_doc = {
        "run_id": run,
        "job_id": job,
        "attempt_id": attempt.name,
        "orchestration": dict(claim["orchestration"]),
        "claim": shared.reference(root, claim_path),
    }
    return _AttemptOwner(run_root=root, attempt_root=attempt, actor=actor_doc)


def snapshot(repository, feed="mitre", payload=b'{"public":true}\n'):
    source = repository / ("source-" + hashlib.sha256(payload).hexdigest() + ".json")
    if not source.exists():
        source.write_bytes(payload)
    return publish_snapshot(
        repository / "data/feeds" / feed,
        feed_id=feed,
        schema="fixture",
        files={"reference.json": source},
        manifest_fields={"version": "1"},
    )


def proof(actor, ref):
    receipt = _verify_receipt(actor.run_root, ref)
    return json.loads(shared.verify_reference(actor.run_root, receipt["object"]).read_bytes())


def test_revised_consumer_keeps_original_feed_provenance_and_uses_its_own_configuration(tmp_path):
    from copy import deepcopy
    from tests.handoff_fixture import write_fixture_configuration_revision

    producer = owner(tmp_path, "same-run", operational_timeout=120)
    with provenance_scope(producer):
        snapshot(tmp_path)
    before = (producer.run_root / "data/configuration/resolved.json").read_bytes()
    revised = json.loads(before)
    revised["jobs"]["job_openvex_export"]["settings"]["timeout_seconds"] = 1800
    identity = write_fixture_configuration_revision(producer.run_root, revised)
    original_claim = json.loads(shared.verify_reference(producer.run_root, producer.actor["claim"]).read_bytes())
    original_receipt = receipts(producer, "feed-snapshot")[0]
    attempt = producer.run_root / "jobs/job_final_report_publication/default/attempt_0002"
    claim_path = attempt / "claim.json"
    claim = {
        **deepcopy(original_claim),
        "job_id": "job_final_report_publication",
        "attempt_id": attempt.name,
        "attempt_path": attempt.relative_to(producer.run_root).as_posix(),
        "resolved_config_sha256": identity,
    }
    atomic_json(claim_path, claim)
    consumer = _AttemptOwner(
        run_root=producer.run_root,
        attempt_root=attempt,
        actor={
            "run_id": "same-run",
            "job_id": claim["job_id"],
            "attempt_id": attempt.name,
            "orchestration": dict(claim["orchestration"]),
            "claim": shared.reference(producer.run_root, claim_path),
        },
    )
    with provenance_scope(consumer):
        verified = verify_current(tmp_path / "data/feeds/mitre", "mitre")
    selected = proof(consumer, verified["provenance"])
    assert selected["configuration"]["sha256"] == identity
    publication = json.loads(shared.verify_reference(tmp_path / "data/feeds/mitre", selected["producer"]).read_bytes())
    assert publication["configuration_sha256"] == original_claim["resolved_config_sha256"]
    feeds.verify_feed_receipt(producer.run_root, original_receipt, original_claim)
    assert (producer.run_root / "data/configuration/resolved.json").read_bytes() == before


@pytest.mark.parametrize("feed", sorted(feeds.STEPS.keys() - {"nvd"}))
def test_independent_publication_survives_entire_producer_run_removal(tmp_path, feed):
    producer = owner(tmp_path, "original")
    with provenance_scope(producer):
        pointer = snapshot(tmp_path, feed)
    root = tmp_path / "data/feeds" / feed
    publication = next((root / "provenance" / pointer["snapshot_id"]).iterdir())
    original = publication.read_bytes()
    shutil.rmtree(producer.run_root)
    consumer = owner(tmp_path, "later", job="job_review_data_indexing")
    with provenance_scope(consumer):
        verified = verify_current(root, feed)
    selected = proof(consumer, verified["provenance"])
    record = json.loads(shared.verify_reference(root, selected["producer"]).read_bytes())
    assert record["actor"]["orchestration"]["run_id"] == "original-1"
    assert record["computation_fingerprint"] == hashlib.sha256(canonical_json(record["computation"])).hexdigest()
    assert publication.read_bytes() == original
    (root / "current.json").unlink()
    _verify_receipt(consumer.run_root, verified["provenance"])
    assert not list(consumer.run_root.rglob("reference.json"))
    assert "repository_root" not in record and "target_root" not in record
    assert _audit_attempt_receipts(consumer)


@pytest.mark.parametrize("run", ["later", "product/later"])
def test_a_pin_from_a_receipt_without_a_claim_finds_the_repository_above_runs(tmp_path, run):
    with provenance_scope(owner(tmp_path, "original")):
        pointer = snapshot(tmp_path)
    root = tmp_path / "data/feeds/mitre"
    consumer = owner(tmp_path, run, job="job_review_data_indexing")
    consumer.actor.pop("claim")
    with provenance_scope(consumer):
        verified = verify_current(root, "mitre")
    pin = {"feed_id": "mitre", "snapshot_id": pointer["snapshot_id"], "provenance": verified["provenance"],
           "directory": str(root / "snapshots" / pointer["snapshot_id"]),
           "manifest_sha256": file_sha256(root / "snapshots" / pointer["snapshot_id"] / "manifest.json")}
    feeds.consume_pin(consumer.run_root, pin)
    with pytest.raises(ValueError, match="configured provenance root"):
        feeds.consume_pin(consumer.run_root, {**pin, "directory": str(tmp_path / "elsewhere")})


def test_same_snapshot_keeps_distinct_productions_and_true_reuse(tmp_path):
    one, two, three = (owner(tmp_path, f"run-{n}") for n in (1, 2, 3))
    with provenance_scope(one):
        first = snapshot(tmp_path)
    with provenance_scope(two):
        second = snapshot(tmp_path)
    assert first["snapshot_id"] == second["snapshot_id"]
    root = tmp_path / "data/feeds/mitre"
    assert len(list((root / "provenance" / first["snapshot_id"]).iterdir())) == 2
    with provenance_scope(three):
        reused = verify_current(root, "mitre")
    assert receipts(three, "feed-snapshot")[0]["mode"] == "reused"
    assert proof(three, reused["provenance"])["origin"] == "verified-publication"


def test_different_payloads_keep_same_computation_fingerprint_with_distinct_manifests(tmp_path):
    pointers = []
    for index, payload in enumerate((b'{"v":1}\n', b'{"v":2}\n'), start=1):
        actor = owner(tmp_path, f"producer-{index}")
        with provenance_scope(actor):
            pointers.append(snapshot(tmp_path, payload=payload))
    root = tmp_path / "data/feeds/mitre"
    records = [
        json.loads(next((root / "provenance" / p["snapshot_id"]).iterdir()).read_bytes())
        for p in pointers
    ]
    assert records[0]["computation_fingerprint"] == records[1]["computation_fingerprint"]
    assert records[0]["manifest"] != records[1]["manifest"]
    assert len(list((root / "snapshots").iterdir())) == 2


def test_concurrent_producers_and_consumers_pin_without_rebinding(tmp_path):
    actors = [owner(tmp_path, f"producer-{n}") for n in range(4)]
    source = tmp_path / "source.json"
    source.write_bytes(b"one copy")
    root = tmp_path / "data/feeds/mitre"

    def publish(actor):
        with provenance_scope(actor):
            return publish_snapshot(
                root,
                feed_id="mitre",
                schema="fixture",
                files={"reference.json": source},
                manifest_fields={},
            )

    first = publish(actors[0])

    def attest(actor):
        with provenance_scope(actor):
            return feeds.record_snapshot(root, "mitre", first["snapshot_id"], computed=True)

    with ThreadPoolExecutor(4) as pool:
        references = list(pool.map(attest, actors))
    assert len({item["sha256"] for item in references}) == 4
    consumer = owner(tmp_path, "consumer", job="job_review_data_indexing")
    with provenance_scope(consumer):
        first = verify_current(root, "mitre")
    later = owner(tmp_path, "another-producer")
    publish(later)
    with provenance_scope(consumer):
        assert verify_current(root, "mitre")["provenance"] == first["provenance"]
    assert len(list((root / "snapshots").iterdir())) == 1
    assert len(list((root / "provenance" / first["snapshot_id"]).iterdir())) == 5
    assert not list(root.rglob(".publish-*"))


@pytest.mark.parametrize("damage", ["record-bytes", "record-missing", "snapshot", "config", "manifest"])
def test_pinned_tamper_and_missing_records_fail_handoff_validation(tmp_path, damage):
    actor = owner(tmp_path, "one")
    root = tmp_path / "data/feeds/mitre"
    with provenance_scope(actor):
        snapshot(tmp_path)
        verified = verify_current(root, "mitre")
    selected = proof(actor, verified["provenance"])
    path = (
        root / selected["producer"]["path"]
        if damage.startswith("record")
        else actor.run_root / "data/configuration/resolved.json"
        if damage == "config"
        else root / selected["manifest"]["path"]
        if damage == "manifest"
        else Path(verified["directory"]) / "reference.json"
    )
    if damage == "record-missing":
        path.unlink()
    else:
        path.write_bytes(b"tampered")
    with pytest.raises((ValueError, OSError)):
        _verify_receipt(actor.run_root, verified["provenance"])


def test_new_snapshot_cannot_downgrade_to_unknown_origin_offline_or_in_job(tmp_path):
    actor = owner(tmp_path, "one")
    root = tmp_path / "data/feeds/mitre"
    with provenance_scope(actor):
        pointer = snapshot(tmp_path)
    next((root / "provenance" / pointer["snapshot_id"]).iterdir()).unlink()
    with pytest.raises(ValueError, match="no complete producer"):
        verify_current(root, "mitre")
    consumer = owner(tmp_path, "two")
    with provenance_scope(consumer), pytest.raises(ValueError, match="no complete producer"):
        verify_current(root, "mitre")


def test_removing_protocol_marker_cannot_relabel_existing_snapshot_as_legacy(tmp_path):
    actor = owner(tmp_path, "one")
    root = tmp_path / "data/feeds/mitre"
    with provenance_scope(actor):
        pointer = snapshot(tmp_path)
    manifest_path = root / "snapshots" / pointer["snapshot_id"] / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    del manifest["publication_provenance"]
    atomic_json(manifest_path, manifest)
    atomic_json(root / "current.json", {**pointer, "manifest_sha256": file_sha256(manifest_path)})
    with pytest.raises(ValueError, match="content identity"):
        verify_current(root, "mitre")


def test_unknown_protocol_is_not_silently_legacy(tmp_path):
    source = tmp_path / "source.json"
    source.write_bytes(b"fixture")
    with pytest.raises(ValueError, match="unsupported.*protocol"):
        publish_snapshot(
            tmp_path / "data/feeds/mitre",
            feed_id="mitre",
            schema="fixture",
            files={"reference.json": source},
            manifest_fields={"publication_provenance": "unsupported"},
        )
    assert not (tmp_path / "data/feeds/mitre/current.json").exists()


@pytest.mark.parametrize("mode", ["computed", "reused"])
def test_feed_namespace_cannot_bypass_validation_by_removing_layout(tmp_path, mode):
    actor = owner(tmp_path, "producer")
    with provenance_scope(actor):
        snapshot(tmp_path)
        verify_current(tmp_path / "data/feeds/mitre", "mitre")
    path = next(
        p
        for p in (actor.attempt_root / "shared/feed-snapshot").iterdir()
        if json.loads(p.read_bytes())["mode"] == mode
    )
    value = json.loads(path.read_bytes())
    del value["layout"]
    atomic_json(path, value)
    with pytest.raises(ValueError, match="requires public-feed"):
        _verify_receipt(actor.run_root, shared.reference(actor.run_root, path))


@pytest.mark.parametrize("feed", ["mitre", "grype"])
def test_legacy_and_imported_snapshots_remain_readonly_with_unknown_origin(tmp_path, feed):
    pointer = snapshot(tmp_path, feed)
    root = tmp_path / "data/feeds" / feed
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    actor = owner(tmp_path, "consumer", job="job_evidence_collection")
    with provenance_scope(actor):
        verified = verify_current(root, feed)
    value = receipts(actor, "feed-snapshot")[0]
    assert value["legacy"] == "unknown-original-producer" and value["mode"] == "reused"
    assert proof(actor, verified["provenance"])["producer"] is None
    assert all(p.read_bytes() == raw for p, raw in before.items())
    assert not (root / "provenance" / pointer["snapshot_id"]).exists()


@pytest.mark.parametrize("configured", ["../escape", "data/../escape", "/tmp/feed-escape"])
def test_configured_path_escape_fails_before_publication(tmp_path, configured):
    actor = owner(tmp_path, "one", configured={"mitre": configured})
    with provenance_scope(actor), pytest.raises(ValueError):
        snapshot(tmp_path)
    assert not (tmp_path / "data/feeds/mitre").exists()


@pytest.mark.parametrize("part", ["root", "manifest", "record", "payload"])
def test_symlink_rejection(tmp_path, part):
    actor = owner(tmp_path, "one")
    root = tmp_path / "data/feeds/mitre"
    with provenance_scope(actor):
        pointer = snapshot(tmp_path)
    directory = root / "snapshots" / pointer["snapshot_id"]
    path = (
        root
        if part == "root"
        else directory / "manifest.json"
        if part == "manifest"
        else next((root / "provenance" / pointer["snapshot_id"]).iterdir())
        if part == "record"
        else directory / "reference.json"
    )
    moved = path.with_name(path.name + "-original")
    path.rename(moved)
    path.symlink_to(moved)
    consumer = owner(tmp_path, "consumer")
    with provenance_scope(consumer), pytest.raises(ValueError, match="symlink"):
        verify_current(root, "mitre")


def test_interrupted_record_publication_preserves_snapshot_and_allows_retry(tmp_path, monkeypatch):
    actor = owner(tmp_path, "one")
    original = feeds.immutable_bytes

    def interrupted(*args, **kwargs):
        raise OSError("publication interrupted")

    monkeypatch.setattr(feeds, "immutable_bytes", interrupted)
    with provenance_scope(actor), pytest.raises(OSError, match="interrupted"):
        snapshot(tmp_path)
    root = tmp_path / "data/feeds/mitre"
    assert not (root / "current.json").exists()
    saved = {p: p.read_bytes() for p in (root / "snapshots").rglob("*") if p.is_file()}
    monkeypatch.setattr(feeds, "immutable_bytes", original)
    with provenance_scope(actor):
        snapshot(tmp_path)
        verify_current(root, "mitre")
    assert all(p.read_bytes() == raw for p, raw in saved.items())
    assert not list(root.rglob(".publish-*"))


def test_pinned_consumption_and_handoff_do_not_follow_current_or_producer_run(tmp_path):
    producer = owner(tmp_path, "producer")
    root = tmp_path / "data/feeds/mitre"
    with provenance_scope(producer):
        snapshot(tmp_path)
    indexing = owner(tmp_path, "consumer", job="job_review_data_indexing")
    with provenance_scope(indexing):
        pin = {"feed_id": "mitre", **verify_current(root, "mitre")}
    shutil.rmtree(producer.run_root)
    (root / "current.json").write_bytes(b"not evidence")
    review = owner(tmp_path, "consumer", job="job_inference_security_review")
    with provenance_scope(review):
        ref = feeds.consume_pin(review.run_root, pin)
        assert review.consume_receipt(pin["provenance"]) == ref
    selected = proof(review, ref)
    (indexing.attempt_root / "claim.json").unlink()
    assert proof(review, ref) == selected
    assert selected["producer"] is not None


def test_nvd_separate_publisher_and_actual_database_consumer(tmp_path):
    from appsec_review.jobs.job_third_party_data_sync.steps.cve_bin_tool_db_build.database import resolve_nvd_snapshot
    from appsec_review.jobs.job_third_party_data_sync.steps.nvd_sync.feed import NvdPublisher
    from appsec_review.jobs.job_third_party_data_sync.steps.nvd_sync.models import NvdSettings
    from tests.unit.job_third_party_data_sync.test_nvd_sync_job import FakeClient, vulnerability

    producer = owner(tmp_path, "nvd-producer")
    raw = json.dumps(
        {
            "format": "NVD_CVE",
            "version": "2.0",
            "vulnerabilities": [vulnerability("CVE-2026-1000")],
        }
    ).encode()
    settings = NvdSettings.from_mapping(
        tmp_path,
        {
            "feed_root": "data/feeds/nvd",
            "api_key_env": "FIXTURE_ONLY",
            "first_year": 2026,
            "page_size": 2000,
            "max_window_days": 119,
            "request_delay_with_key_seconds": 0,
            "request_delay_without_key_seconds": 0,
        },
    )
    publisher = NvdPublisher(
        settings,
        client=FakeClient(raw),
        clock=lambda: datetime(2026, 10, 8, tzinfo=timezone.utc),
        pause=lambda _: None,
    )
    with provenance_scope(producer):
        pointer = publisher.sync("fixture")
    incremental = owner(tmp_path, "nvd-incremental")
    publisher.clock = lambda: datetime(2026, 10, 8, 2, tzinfo=timezone.utc)
    with provenance_scope(incremental):
        second = publisher.sync("fixture incremental")
    values = receipts(incremental, "feed-snapshot")
    assert {value["mode"] for value in values} == {"computed", "reused"}
    assert next(value for value in values if value["mode"] == "reused")["computation"]["snapshot_id"] == pointer["snapshot_id"]
    pointer = second
    shutil.rmtree(producer.run_root)
    shutil.rmtree(incremental.run_root)
    consumer = owner(tmp_path, "nvd-consumer")
    with provenance_scope(consumer):
        publisher.verify()
        resolved = resolve_nvd_snapshot(publisher.root, pointer)
    assert resolved["snapshot_id"] == pointer["snapshot_id"]
    values = receipts(consumer, "feed-snapshot")
    assert len(values) == 1 and values[0]["mode"] == "reused"
    selected = json.loads(shared.verify_reference(consumer.run_root, values[0]["object"]).read_bytes())
    assert json.loads((publisher.root / selected["producer"]["path"]).read_bytes())["actor"]["run_id"] == "nvd-incremental"
    blob = Path(resolved["layers"][0]["path"])
    blob.write_bytes(b"damaged")
    with pytest.raises(ValueError):
        _audit_attempt_receipts(consumer)


def test_feed_pins_and_product_reader_record_actual_consumption(tmp_path):
    from appsec_review.indexing.products import _feed_database
    from appsec_review.jobs.job_review_data_indexing.job import feed_pins
    from tests.fixtures.reference_feeds import publish_mitre

    producer = owner(tmp_path, "producer")
    with provenance_scope(producer):
        publish_mitre(tmp_path / "data/feeds/mitre", {"CWE-120": ("Buffer Copy", "Base")}, tmp_path / "work")
    consumer = owner(tmp_path, "consumer", job="job_review_data_indexing")
    resolved = json.loads((consumer.run_root / "data/configuration/resolved.json").read_bytes())
    with provenance_scope(consumer):
        pins = feed_pins(tmp_path, resolved, 30)
    assert pins["mitre"]["status"] == "pinned" and "provenance" in pins["mitre"]
    downstream = owner(tmp_path, "consumer", 2, job="job_review_data_indexing")
    with provenance_scope(downstream):
        database, gap = _feed_database(
            SimpleNamespace(run_root=consumer.run_root, feeds=pins),
            "mitre",
            "index/mitre.sqlite",
        )
    assert database is not None and gap is None
    database.close()
    assert receipts(downstream, "feed-snapshot")[0]["mode"] == "reused"


def test_existing_writer_lock_rejects_competing_snapshot_without_partial_publication(tmp_path):
    from appsec_review.storage import FileLock
    from appsec_review.storage.lock import LockUnavailable

    actor = owner(tmp_path, "producer")
    root = tmp_path / "data/feeds/mitre"
    with FileLock(root / "locks/writer.lock"), provenance_scope(actor):
        with pytest.raises(LockUnavailable):
            snapshot(tmp_path)
    assert not (root / "current.json").exists() and not (root / "snapshots").exists()
    with provenance_scope(actor):
        snapshot(tmp_path)


def test_wrong_job_cannot_create_global_publication(tmp_path):
    actor = owner(tmp_path, "wrong", job="job_inference_security_review")
    with provenance_scope(actor), pytest.raises(ValueError, match="only the feed-sync"):
        snapshot(tmp_path)
    assert not (tmp_path / "data/feeds/mitre").exists()


def test_public_record_exports_only_allowlisted_invocation_identity(tmp_path):
    actor = owner(tmp_path, "producer")
    claim_path = actor.attempt_root / "claim.json"
    claim = json.loads(claim_path.read_bytes())
    claim["orchestration"]["private_correlation"] = "private-fixture-value"
    atomic_json(claim_path, claim)
    actor = _AttemptOwner(
        run_root=actor.run_root,
        attempt_root=actor.attempt_root,
        actor={
            "run_id": actor.run_root.name,
            "job_id": "job_third_party_data_sync",
            "attempt_id": actor.attempt_root.name,
            "orchestration": dict(claim["orchestration"]),
            "claim": shared.reference(actor.run_root, claim_path),
        },
    )
    with provenance_scope(actor):
        pointer = snapshot(tmp_path)
    path = next((tmp_path / "data/feeds/mitre/provenance" / pointer["snapshot_id"]).iterdir())
    assert b"private-fixture-value" not in path.read_bytes()
    assert json.loads(path.read_bytes())["actor"]["orchestration"] == {
        "system": "dagster",
        "run_id": "producer-1",
    }
    assert receipts(actor, "feed-snapshot")[0]["actor"]["orchestration"]["private_correlation"] == "private-fixture-value"


@pytest.mark.parametrize("mode", ["computed", "reused"])
def test_feed_receipt_computation_tampering_is_rejected(tmp_path, mode):
    actor = owner(tmp_path, "producer")
    root = tmp_path / "data/feeds/mitre"
    with provenance_scope(actor):
        snapshot(tmp_path)
        verify_current(root, "mitre")
    path = next(
        path
        for path in (actor.attempt_root / "shared/feed-snapshot").iterdir()
        if json.loads(path.read_bytes())["mode"] == mode
    )
    value = json.loads(path.read_bytes())
    value["computation"]["manifest_sha256"] = "0" * 64
    atomic_json(path, value)
    with pytest.raises(ValueError, match="computation differs"):
        _verify_receipt(actor.run_root, shared.reference(actor.run_root, path))


def test_offline_pinned_reader_rejects_directory_substitution(tmp_path):
    actor = owner(tmp_path, "producer")
    root = tmp_path / "data/feeds/mitre"
    with provenance_scope(actor):
        snapshot(tmp_path)
        pin = {"feed_id": "mitre", **verify_current(root, "mitre")}
    with pytest.raises(ValueError, match="configured provenance root"):
        feeds.consume_pin(actor.run_root, {**pin, "directory": str(tmp_path / "elsewhere")})


def test_nvd_private_directory_interruption_and_retry(tmp_path, monkeypatch):
    from appsec_review.jobs.job_third_party_data_sync.steps.nvd_sync import feed

    actor = owner(tmp_path, "producer")
    root = tmp_path / "data/feeds/nvd"
    source = tmp_path / "index.sqlite"
    source.write_bytes(b"fixture index")
    publisher = feed.NvdPublisher(SimpleNamespace(feed_root=root), client=object())
    manifest = {
        "schema": feed.MANIFEST_SCHEMA,
        "feed_id": "nvd",
        "cursor": "2026-10-21T00:00:00Z",
        "files": {
            "index/nvd.sqlite": {
                "sha256": file_sha256(source),
                "size_bytes": source.stat().st_size,
            }
        },
    }
    original = feed.os.rename

    def interrupted(*args):
        raise OSError("snapshot interrupted")

    monkeypatch.setattr(feed.os, "rename", interrupted)
    with provenance_scope(actor), pytest.raises(OSError, match="interrupted"):
        publisher._publish(manifest, source)
    assert source.is_file() and not list((root / "snapshots").iterdir())
    assert not list((root / "staging").iterdir()) and not (root / "current.json").exists()
    monkeypatch.setattr(feed.os, "rename", original)
    with provenance_scope(actor):
        pointer = publisher._publish(manifest, source)
    assert not source.exists()
    published = root / "snapshots" / pointer["snapshot_id"] / "index/nvd.sqlite"
    inode = published.stat().st_ino
    source.write_bytes(b"fixture index")
    with provenance_scope(actor):
        assert publisher._publish(manifest, source)["snapshot_id"] == pointer["snapshot_id"]
    assert published.stat().st_ino == inode and len(receipts(actor, "feed-snapshot")) == 1


def test_reference_reader_records_consumer_and_names_missing_global_record(tmp_path, monkeypatch):
    from appsec_review.jobs.artifacts import ACCEPTED_INPUT_SUMMARY
    from appsec_review.jobs.job_review_data_indexing.job import feed_pins
    from appsec_review.retrieval import core
    from appsec_review.review.references import load_cwe_reference
    from tests.fixtures.reference_feeds import publish_mitre

    producer = owner(tmp_path, "producer")
    with provenance_scope(producer):
        publish_mitre(tmp_path / "data/feeds/mitre", {"CWE-120": ("Buffer Copy", "Base")}, tmp_path / "work")
    indexing = owner(tmp_path, "consumer", job="job_review_data_indexing")
    resolved = json.loads((indexing.run_root / "data/configuration/resolved.json").read_bytes())
    with provenance_scope(indexing):
        pins = feed_pins(tmp_path, resolved, 30)
    artifact = indexing.attempt_root / "out" / ACCEPTED_INPUT_SUMMARY.name / "inputs.json"
    atomic_json(artifact, {"feeds": pins})
    atomic_json(
        indexing.attempt_root / "status.json",
        {
            "schema": "appsec-review/instance-status/1",
            "job_id": "job_review_data_indexing",
            "instance": "default",
            "attempt_id": indexing.attempt_root.name,
            "status": "COMPLETED",
            "terminal_status": "SUCCEEDED",
        },
    )
    current_link = indexing.attempt_root.parent / "current"
    if current_link.exists() or current_link.is_symlink():
        current_link.unlink()
    os.symlink(indexing.attempt_root.name, current_link)
    monkeypatch.setattr(core, "resolve_accepted_manifest", lambda root: None)
    consumer = owner(tmp_path, "consumer", job="job_inference_security_review")
    with provenance_scope(consumer):
        reference = load_cwe_reference(consumer.run_root)
    assert reference.source == "mitre_catalog" and "CWE-120" in reference.accepted_ids
    assert receipts(consumer, "feed-snapshot")[0]["mode"] == "reused"
    selected = proof(consumer, pins["mitre"]["provenance"])
    (tmp_path / "data/feeds/mitre" / selected["producer"]["path"]).unlink()
    consumer_retry = owner(tmp_path, "consumer", 2, job="job_inference_security_review")
    with provenance_scope(consumer_retry):
        reference = load_cwe_reference(consumer_retry.run_root)
    assert reference.source == "fallback" and "provenance" in reference.gap


def test_scanner_identity_records_feed_use_without_running_a_container(tmp_path, monkeypatch):
    from appsec_review.config.grype import GrypeSettings
    from appsec_review.jobs.job_artifact_security_analysis.scanners import ContainerScannerRunner
    from appsec_review.jobs.job_third_party_data_sync.steps.grype_db_sync import feed
    from tests.fixtures.grype import IMAGE_ID, NOW, Downloader, executor

    settings = GrypeSettings.from_mapping(tmp_path, {})
    producer = owner(tmp_path, "producer")
    work = producer.attempt_root / "work"
    with provenance_scope(producer):
        fetched = feed.fetch(settings, work / "fetch", Downloader(), now=NOW)
        imported = feed.import_database(settings, fetched, work / "import", executor(producer.run_root), now=NOW)
        feed.publish(settings, fetched, imported, now=NOW)
    monkeypatch.setattr(feed, "_now", lambda: NOW)
    consumer = owner(tmp_path, "consumer", job="job_artifact_security_analysis")
    manifest = tmp_path / "scanner-manifest"
    manifest.write_bytes(b"fixture")
    runner = ContainerScannerRunner.__new__(ContainerScannerRunner)
    runner.repository_root = tmp_path
    runner.run_root = consumer.run_root
    runner._lock = threading.RLock()
    runner._identities, runner._feeds = {}, {}
    runner.catalog = SimpleNamespace(tool=lambda tool: SimpleNamespace(version="0.119.0", manifest_path=manifest))
    runner.executor = SimpleNamespace(resolve_image=lambda tool: IMAGE_ID)
    with provenance_scope(consumer):
        identity = runner.identity("grype", {})
    assert "unavailable" not in identity
    assert receipts(consumer, "feed-snapshot")[0]["legacy"] is None
