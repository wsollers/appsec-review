"""Focused unit regressions for seq=30 parent re-execution and feed provenance verification."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import pytest

from appsec_review.jobs.job_third_party_data_sync.publication import publish_snapshot, verify_current
from appsec_review.storage import atomic_json, canonical_json, feed_provenance as feeds, file_sha256, shared
from appsec_review.storage.validation import validation_scope


def _feed_owner(repository: Path, run: str, number: int = 1, job: str = "job_third_party_data_sync"):
    root = repository / "runs" / run
    attempt = root / "data/jobs" / job / "attempts" / f"attempt_{number:04d}"
    resolved = {"jobs": {"job_third_party_data_sync": {"steps": {
        step: {"settings": {"feed_root": f"data/feeds/{feed}"}}
        for feed, step in feeds.STEPS.items()}}}}
    config = root / "data/configuration/resolved.json"
    atomic_json(config, resolved)
    claim = {
        "run_id": run, "job_id": job, "attempt_id": attempt.name,
        "attempt_path": attempt.relative_to(root).as_posix(),
        "orchestration": {"system": "dagster", "run_id": f"{run}-{number}"},
        "repository_root": str(repository), "resolved_config_sha256": file_sha256(config),
    }
    claim_path = attempt / "claim.json"
    atomic_json(claim_path, claim)
    owner = shared.SharedArtifacts.for_job(SimpleNamespace(
        run_root=root, repository_root=repository, attempt_root=attempt, run_id=run, attempt_id=attempt.name,
        orchestration=claim["orchestration"], config=SimpleNamespace(job_id=job),
    ))
    owner.actor["claim"] = shared.reference(root, claim_path)

    def _slot(namespace: str, fingerprint: str) -> str:
        return f"{attempt.relative_to(root).as_posix()}/shared/{namespace}/{fingerprint}.json"

    def _record(namespace: str, fingerprint: str, obj: dict, *, computation: dict | None = None,
                mode: str = "computed", layout: str | None = None, legacy: str | None = None):
        slot = _slot(namespace, fingerprint)
        payload = {
            "schema": shared.RECEIPT_SCHEMA,
            "namespace": namespace,
            "fingerprint": fingerprint,
            "actor": dict(owner.actor),
            "mode": mode,
            "object": dict(obj),
            "dependencies": [],
            "computation": dict(computation or {}),
            "layout": layout,
            "legacy": legacy,
            "producer_receipt": None,
        }
        path = shared.safe_path(root, slot)
        ref = shared.reference(root, path) if path.is_file() else shared.immutable_bytes(
            root, slot, canonical_json(payload)
        )
        return dict(obj), ref

    object.__setattr__(owner, "_slot", _slot)
    object.__setattr__(owner, "_record", _record)
    return owner


def test_verify_feed_receipt_memoizes_within_validation_scope_and_rechecks_new_scope(tmp_path, monkeypatch):
    producer = _feed_owner(tmp_path, "seq30-feed")
    source = tmp_path / "source.json"
    source.write_bytes(b'{"public": true, "items": [1, 2, 3]}\n')
    with shared.publication_scope_for_owner(producer):
        publish_snapshot(tmp_path / "data/feeds/mitre", feed_id="mitre", schema="fixture",
                         files={"reference.json": source}, manifest_fields={"version": "1"})
    consumer_a = _feed_owner(tmp_path, "seq30-feed", number=2, job="job_dependency_intelligence")
    consumer_b = _feed_owner(tmp_path, "seq30-feed", number=3, job="job_dossier_publication")
    with shared.publication_scope_for_owner(consumer_a):
        ref_a = verify_current(tmp_path / "data/feeds/mitre", "mitre")["provenance"]
    with shared.publication_scope_for_owner(consumer_b):
        ref_b = verify_current(tmp_path / "data/feeds/mitre", "mitre")["provenance"]

    receipt_a = json.loads(shared.verify_reference(producer.run_root, ref_a).read_bytes())
    receipt_b = json.loads(shared.verify_reference(producer.run_root, ref_b).read_bytes())
    claim_a = json.loads(shared.verify_reference(producer.run_root, consumer_a.actor["claim"]).read_bytes())
    claim_b = json.loads(shared.verify_reference(producer.run_root, consumer_b.actor["claim"]).read_bytes())

    calls = []
    original = feeds._verify_snapshot

    def counted(root, manifest, feed):
        calls.append((str(root), manifest["path"], feed))
        return original(root, manifest, feed)

    monkeypatch.setattr(feeds, "_verify_snapshot", counted)
    with validation_scope(producer.run_root):
        feeds.verify_feed_receipt(producer.run_root, receipt_a, claim_a)
        feeds.verify_feed_receipt(producer.run_root, receipt_b, claim_b)
    assert len(calls) == 1

    # A fresh validation_scope must perform a fresh full verification.
    with validation_scope(producer.run_root):
        feeds.verify_feed_receipt(producer.run_root, receipt_a, claim_a)
    assert len(calls) == 2


def test_verify_feed_receipt_fails_closed_when_feed_file_mutates_inside_validation_scope(tmp_path):
    producer = _feed_owner(tmp_path, "seq30-tamper")
    source = tmp_path / "source.json"
    source.write_bytes(b'{"public": true, "items": [1, 2, 3]}\n')
    with shared.publication_scope_for_owner(producer):
        pointer = publish_snapshot(tmp_path / "data/feeds/mitre", feed_id="mitre", schema="fixture",
                                   files={"reference.json": source}, manifest_fields={"version": "1"})
    consumer = _feed_owner(tmp_path, "seq30-tamper", number=2, job="job_dependency_intelligence")
    with shared.publication_scope_for_owner(consumer):
        ref = verify_current(tmp_path / "data/feeds/mitre", "mitre")["provenance"]
    original_receipt = json.loads(shared.verify_reference(producer.run_root, ref).read_bytes())
    claim = json.loads(shared.verify_reference(producer.run_root, consumer.actor["claim"]).read_bytes())
    blob = tmp_path / "data/feeds/mitre/snapshots" / pointer["snapshot_id"] / "reference.json"

    with validation_scope(producer.run_root):
        feeds.verify_feed_receipt(producer.run_root, original_receipt, claim)
        blob.chmod(0o600)
        blob.write_bytes(b'{"public": false, "items": [9, 9, 9]}\n')
        with pytest.raises(ValueError, match="integrity|size|mismatch"):
            feeds.verify_feed_receipt(producer.run_root, original_receipt, claim)


def test_ops_review_start_uses_600s_timeout_for_parent_reexecution():
    repo_root = Path(__file__).resolve().parents[2]
    bin_dir = repo_root / "deploy/dagster/bin"
    spec = importlib.util.spec_from_file_location("_seq30_ops", bin_dir / "ops.py")
    assert spec is not None and spec.loader is not None
    old_path = list(sys.path)
    sys.path.insert(0, str(bin_dir))
    try:
        mod = importlib.util.module_from_spec(spec)
        sys.modules["_seq30_ops"] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop("_seq30_ops", None)
        sys.path[:] = old_path
    source = (bin_dir / "ops.py").read_text(encoding="utf-8")
    assert "preview = docker(*reexecute_run.container_command(code.id, request), timeout=600)" in source
    assert "launched = docker(*command, timeout=180 if reexecution is None else 600)" in source
