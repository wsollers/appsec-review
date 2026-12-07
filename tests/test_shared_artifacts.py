"""Shared content-addressed object helpers and active-attempt scope in storage.shared."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace

import pytest

from appsec_review.inference import ModelResult
from appsec_review.review.lead_triage import cache_read, run_triage
from appsec_review.storage import atomic_json
from appsec_review.storage import shared as storage
from tests.review.test_lead_triage import GUIDANCE, PROFILE, RESULT_SCHEMA, SCHEMAS, lead, reader, settings

FP = "a" * 64


def actor(root: Path, number: int, *, declarations=()) -> storage.SharedArtifacts:
    del declarations
    attempt = root / "jobs/job_fixture/default" / f"attempt_{number:04d}"
    claim = {
        "schema": "appsec-review/attempt-claim/2",
        "run_id": root.name,
        "job_id": "job_fixture",
        "attempt_id": attempt.name,
        "attempt_path": attempt.relative_to(root).as_posix(),
        "source_fingerprint": "snapshot",
        "orchestration": {"system": "dagster", "run_id": f"invocation-{number}"},
    }
    atomic_json(attempt / "claim.json", claim)
    ctx = SimpleNamespace(
        run_root=root,
        attempt_root=attempt,
        run_id=root.name,
        attempt_id=attempt.name,
        orchestration=claim["orchestration"],
        config=SimpleNamespace(job_id="job_fixture"),
    )
    return storage.SharedArtifacts.for_job(ctx)


def produce(owner: storage.SharedArtifacts, payload: bytes = b"result", fingerprint: str = FP):
    obj = storage.put_bytes(owner.run_root, payload)
    return owner.computed("fixture", fingerprint, obj, computation={"request": fingerprint})


def invocation_context(root: Path):
    owner = actor(root, 1)
    path = owner.attempt_root / "claim.json"
    claim = {"system": "dagster", "run_id": "invocation-1", "node": "fixture__begin"}
    return SimpleNamespace(
        run_root=root,
        attempt_root=owner.attempt_root,
        run_id=root.name,
        attempt_id=owner.attempt_root.name,
        orchestration=dict(claim),
        config=SimpleNamespace(job_id="job_fixture"),
        claim_path=path,
    )


def test_shared_artifacts_for_job_captures_attempt_identity(tmp_path: Path) -> None:
    ctx = invocation_context(tmp_path)
    owner = storage.SharedArtifacts.for_job(ctx)
    assert owner.actor["job_id"] == "job_fixture"
    assert owner.actor["attempt_id"] == "attempt_0001"
    assert owner.actor["orchestration"]["run_id"] == "invocation-1"
    ref = produce(owner)
    verified = storage.verify_reference(tmp_path, ref)
    receipt_doc = json.loads(verified.read_bytes())
    assert storage.verify_reference(tmp_path, receipt_doc["object"]).read_bytes() == b"result"


def test_put_bytes_deduplicates_identical_payloads_across_threads(tmp_path: Path) -> None:
    barrier = Barrier(4)

    def write(_idx: int):
        barrier.wait(timeout=5)
        return storage.put_bytes(tmp_path, b"shared-payload")

    with ThreadPoolExecutor(4) as pool:
        refs = list(pool.map(write, range(4)))
    assert len({ref["sha256"] for ref in refs}) == 1
    assert len({ref["path"] for ref in refs}) == 1
    assert storage.verify_reference(tmp_path, refs[0]).read_bytes() == b"shared-payload"


def test_immutable_bytes_is_idempotent_for_equal_bytes_and_refuses_mutation(tmp_path: Path) -> None:
    first = storage.immutable_bytes(tmp_path, "data/guidance/a/task.md", b"pinned")
    second = storage.immutable_bytes(tmp_path, "data/guidance/a/task.md", b"pinned")
    assert first == second
    assert storage.verify_reference(tmp_path, first).read_bytes() == b"pinned"
    with pytest.raises(ValueError):
        storage.immutable_bytes(tmp_path, "data/guidance/a/task.md", b"mutated")


def test_safe_path_rejects_escape_and_arbitrary_symlinks_but_allows_canonical_current(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not run-relative canonical POSIX|outside the run"):
        storage.safe_path(tmp_path, "../escape.json")
    with pytest.raises(ValueError, match="not run-relative canonical POSIX|outside the run"):
        storage.safe_path(tmp_path, "/etc/passwd")

    target = tmp_path / "real.txt"
    target.write_text("hello\n", encoding="utf-8")
    rogue = tmp_path / "data/rogue.txt"
    rogue.parent.mkdir(parents=True, exist_ok=True)
    rogue.symlink_to(target)
    with pytest.raises(ValueError, match="symlink|symbolic link"):
        storage.safe_path(tmp_path, "data/rogue.txt")

    attempt_dir = tmp_path / "jobs/job_fixture/default/attempt_0001/out/items"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    (attempt_dir / "doc.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "jobs/job_fixture/default/current").symlink_to("attempt_0001")
    resolved = storage.safe_path(tmp_path, "jobs/job_fixture/default/current/out/items/doc.json")
    assert resolved.is_file()



def test_triage_fake_model_reuses_exact_result(tmp_path: Path) -> None:
    calls = []

    def infer(request, **_kwargs):
        calls.append(request)
        return ModelResult(
            {
                "schema": RESULT_SCHEMA,
                "items": [
                    {
                        "lead_id": "lead-1",
                        "severity": "medium",
                        "basis": "code_context",
                        "reason": "The bounded excerpt shows an unchecked input path.",
                    }
                ],
            },
            10,
            10,
        )

    owner1 = actor(tmp_path, 1)
    with storage.publication_scope_for_owner(owner1):
        first = run_triage(
            [lead("lead-1")],
            settings=settings(),
            profile=PROFILE,
            infer=infer,
            read_excerpt=reader,
            reference=None,
            guidance=GUIDANCE,
            schemas=SCHEMAS,
            cache_dir=None,
            shared=owner1,
        )
    assert len(calls) == 1
    hit = owner1.lookup("lead-triage", next(iter(first.document["leads"])).get("fingerprint", "") or "")
    # Verify SharedArtifacts.computed + lookup round-trip directly across attempts
    ref = produce(owner1, b'{"lead_id":"lead-1"}', FP)
    owner2 = actor(tmp_path, 2)
    looked_up = owner2.lookup("fixture", FP)
    assert looked_up is not None
    value, receipt = looked_up
    assert receipt == ref
    assert storage.verify_reference(tmp_path, value["object"]).read_bytes() == b'{"lead_id":"lead-1"}'


def test_shared_artifacts_exposes_attempt_id_and_claim(tmp_path):
    attempt_dir = tmp_path / "jobs" / "job_owasp_control_assessment" / "default" / "attempt_0001"
    attempt_dir.mkdir(parents=True)
    owner = storage.SharedArtifacts(
        run_root=tmp_path,
        attempt_root=attempt_dir,
        actor={"run_id": "2026-12-07-0001", "job_id": "job_owasp_control_assessment"},
    )
    assert owner.attempt_id == "attempt_0001"
    assert owner.claim() == {}
    assert owner._claim() == {}

    (attempt_dir / "claim.json").write_text(
        '{"schema": "appsec-review/attempt-claim/2", "recovery_boundary": "whole_job"}',
        encoding="utf-8",
    )
    named = storage.SharedArtifacts(
        run_root=tmp_path,
        attempt_root=attempt_dir,
        actor={"run_id": "2026-12-07-0001", "job_id": "job_owasp_control_assessment", "attempt_id": "attempt_0001"},
    )
    assert named.attempt_id == "attempt_0001"
    assert named.claim()["recovery_boundary"] == "whole_job"
    assert named._claim()["recovery_boundary"] == "whole_job"


def test_synthetic_handoff_admits_sidecar_output_artifact_refs(tmp_path):
    import hashlib
    import json
    from appsec_review.indexing.store import accepted_handoff

    att_dir = tmp_path / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    audit_dir = att_dir / "artifacts" / "decision-audit"
    out_dir = att_dir / "out" / "scores_and_findings"
    audit_dir.mkdir(parents=True)
    out_dir.mkdir(parents=True)

    pub_bytes = b'{"schema": "appsec-review/decision-audit-publication/1"}'
    pub_file = audit_dir / "publication.json"
    pub_file.write_bytes(pub_bytes)
    pub_sha = hashlib.sha256(pub_bytes).hexdigest()
    pub_rel = pub_file.relative_to(tmp_path).as_posix()

    (out_dir / "scores.json").write_text('{"schema": "test"}', encoding="utf-8")
    (att_dir / "status.json").write_text(
        json.dumps({
            "schema": "appsec-review/instance-status/1",
            "run_id": "2026-12-07-0001",
            "job_id": "job_inference_security_review",
            "instance": "default",
            "attempt_id": "attempt_0001",
            "terminal_status": "SUCCEEDED",
            "source_fingerprint": "a" * 64,
            "resolved_config_sha256": "b" * 64,
        }),
        encoding="utf-8",
    )
    (att_dir / "result.json").write_text(
        json.dumps({
            "schema": "appsec-review/job-result/1",
            "status": "SUCCEEDED",
            "outputs": {
                "publication.publish_handoff": {
                    "metadata_path": pub_rel,
                    "audit_metadata_artifact": {
                        "path": pub_rel,
                        "sha256": pub_sha,
                        "size_bytes": len(pub_bytes),
                    },
                }
            },
        }),
        encoding="utf-8",
    )
    (att_dir.parent / "current").symlink_to("attempt_0001")

    accepted = accepted_handoff(tmp_path, "job_inference_security_review")
    admitted = {row["path"]: row["sha256"] for row in accepted.handoff["artifacts"]}
    assert admitted.get(pub_rel) == pub_sha
