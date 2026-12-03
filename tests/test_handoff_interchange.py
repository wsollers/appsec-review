"""Job execution, coverage and publication admission remain independent authorities."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import gc
import hashlib
import json
from pathlib import Path
import weakref

import pytest

from appsec_review.config import load_config
from appsec_review.interchange import (
    CoverageDisposition, HANDOFF_SCHEMA, ProducerGap, artifact_reference_from_mapping, decode_handoff, gap_id,
    handoff_input_projection, input_set_sha256,
)
from appsec_review.observability import EventLog, PipelineLog, aggregate_run_metrics
from appsec_review.observability.spans import operation_span
from appsec_review.retrieval.index import INDEX_SCHEMA, IndexBuilder, IndexIdentity, write_manifest
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.datasets import artifact_only, indexed
from appsec_review.runtime.handoff import (
    build_outcomes, collect_artifacts, frozen_job_config_sha256, verify_handoff_integrity, verify_outcomes,
)
from appsec_review.runtime.resume import ResumePlanner, job_config_sha256
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import reference, verify_handoff
from appsec_review.storage.validation import validation_scope
from tests.test_job_runtime import write_config


def setup(tmp_path, handler=lambda unit: {"value": 7}, *, units=None, datasets=(), extra_jobs=()):
    from tests.release_support import write_release
    write_release(tmp_path, ("job_fixture", *extra_jobs))
    path = write_config(tmp_path)
    with path.open("a", encoding="utf-8") as stream:
        stream.write('\n[review_policy.releases]\nplatform = "fixture/1"\nvalidation = "fixture/1"\n')
        for job_id in extra_jobs:
            stream.write(f'\n[jobs.{job_id}]\nname = "{job_id}"\nworkers = 1\n')
    config = load_config(path)
    job = Job("job_fixture", "fixture", handler, units=units or (Unit("work.only", handler),),
              datasets=datasets)
    return config, job, JobRunner(config)


def publish(tmp_path, handler=lambda unit: {"value": 7}, **kwargs):
    config, job, runner = setup(tmp_path, handler, **kwargs)
    outcome = runner.run(job, source_fingerprint="snapshot")
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    return config, job, runner, outcome, root


def rehash(handoff):
    handoff["input_set_sha256"] = input_set_sha256(handoff_input_projection(handoff))


def test_common_envelope_binds_verified_outcomes_without_copying_task_payload(tmp_path):
    config, job, runner, outcome, root = publish(
        tmp_path, lambda unit: {"payload": {"status": "FAILED", "coverage": "unavailable"}, "item_count": 0})
    handoff = outcome["handoff"]
    assert handoff["schema"] == HANDOFF_SCHEMA
    assert handoff["run_id"] == root.name
    assert handoff["source_fingerprint"] == handoff["target_snapshot"] == "snapshot"
    assert handoff["input_manifest"] is None
    assert handoff["status"] == "ACCEPTED" and handoff["execution_status"] == "SUCCEEDED"
    assert handoff["coverage"] == {"disposition": "complete", "gap_count": 0, "retry_required": False}
    assert handoff["input_set_sha256"] == input_set_sha256(handoff_input_projection(handoff))
    accounting = verify_outcomes(root, handoff)
    assert accounting["units"][0]["producer_status"] is None
    assert accounting["units"][0]["result_reference"]["size_bytes"] > 0
    assert "payload" not in handoff["outputs"]["work.only"]
    assert frozen_job_config_sha256(json.loads(config.resolved_json), job.job_id) == job_config_sha256(config, job.job_id)
    verify_handoff(root, handoff)
    claim = runner.begin_or_reuse_attempt(job, run_id=root.name, source_fingerprint="snapshot")
    assert claim["reused"]
    assert claim["evidence_target_snapshot"] == "snapshot"


@pytest.mark.parametrize(("producer", "expected", "retry"), [
    ({}, "complete", False),
    ({"terminal_status": "SUCCEEDED", "item_count": 0}, "complete", False),
    ({"terminal_status": "NOT_APPLICABLE"}, "not_applicable", False),
    ({"terminal_status": "SKIPPED_POLICY"}, "skipped_policy", False),
    ({"terminal_status": "COMPLETED_WITH_GAPS", "gaps": ["bounded deterministic limitation"]}, "partial", False),
    ({"terminal_status": "INVALID_COMPILE_DATABASE"}, "unavailable", False),
    ({"terminal_status": "BLOCKED_BY_COMPILE"}, "unavailable", False),
    ({"terminal_status": "BLOCKED"}, "unavailable", True),
    ({"terminal_status": "FAILED"}, "unavailable", True),
    ({"terminal_status": "TIMED_OUT"}, "unavailable", True),
    ({"terminal_status": "OOM_KILLED"}, "unavailable", True),
])
def test_producer_coverage_does_not_override_successful_execution(tmp_path, producer, expected, retry):
    _, _, _, outcome, root = publish(tmp_path, lambda unit: producer)
    handoff = outcome["handoff"]
    assert handoff["execution_status"] == "SUCCEEDED" and handoff["status"] == "ACCEPTED"
    assert handoff["coverage"]["disposition"] == expected
    assert handoff["coverage"]["retry_required"] is retry
    document = verify_outcomes(root, handoff)
    assert document["units"][0]["producer_status"] == producer.get("terminal_status")


def test_every_producer_status_is_published_and_classified(tmp_path):
    from appsec_review.interchange import ProducerStatus, classify_producer_status
    for status in ProducerStatus:
        summary = classify_producer_status(str(status))
        assert summary.disposition in set(CoverageDisposition)
    assert len(ProducerStatus) == 19


@pytest.mark.parametrize("producer", [
    {"terminal_status": "future-status"},
    {"terminal_status": "NOT_REQUESTED"},
    {"dispositions": [{"scope_id": "a", "terminal_status": "NOT_RUN"}]},
    {"coverage_disposition": "mostly"},
])
def test_unknown_terminal_status_is_rejected_not_published_as_a_gap(tmp_path, producer):
    """The terminal_status vocabulary is closed: a new word is a contract error, never coverage."""
    config, job, runner = setup(tmp_path, lambda unit: producer)
    with pytest.raises(ValueError, match="ProducerStatus|CoverageDisposition"):
        runner.run(job, source_fingerprint="snapshot")
    rejected_path, = config.runtime.runs_dir.glob("*/data/jobs/job_fixture/attempts/*/rejected-handoff.json")
    handoff = json.loads(rejected_path.read_bytes())
    assert handoff["status"] == "REJECTED" and handoff["execution_status"] == "SUCCEEDED"
    assert not list(config.runtime.runs_dir.glob("*/data/jobs/job_fixture/latest.json"))


def test_mixed_operational_failure_requires_retry_but_deterministic_gaps_do_not(tmp_path):
    def produce(unit):
        return {"terminal_status": "COMPLETED_WITH_GAPS", "dispositions": [
            {"scope_id": "one", "terminal_status": "SUCCEEDED"},
            {"scope_id": "two", "terminal_status": "FAILED"},
        ]}
    config, job, _, outcome, root = publish(tmp_path, produce)
    assert outcome["handoff"]["coverage"]["retry_required"]
    assert outcome["handoff"]["coverage"]["disposition"] == "partial"
    assert "accepted job contains a retriable failed producer" in ResumePlanner(
        config, root, (job,), "snapshot").accepted(job, {})[0]


@pytest.mark.parametrize("field,value", [
    ("target_snapshot", "another-target"), ("source_fingerprint", "another-source"),
    ("dataset_contract_sha256", "0" * 64), ("job_config_sha256", "0" * 64),
    ("resolved_config_sha256", "0" * 64), ("input_identity", "forged-input"),
    ("upstream_handoff_sha256", {"job_other": "0" * 64}),
    ("implementation_identity", "forged-release"),
])
def test_rehashed_envelope_cannot_change_pinned_claim_identities(tmp_path, field, value):
    _, _, _, outcome, root = publish(tmp_path)
    handoff = deepcopy(outcome["handoff"])
    handoff[field] = value
    if field == "target_snapshot":
        handoff["evidence_target_snapshot"] = value
    rehash(handoff)
    with pytest.raises(ValueError):
        verify_handoff_integrity(root, handoff)


@pytest.mark.parametrize("damage", ["missing", "hash", "size", "escaping", "duplicate"])
def test_artifact_reference_admission_is_strict(tmp_path, damage):
    _, _, _, outcome, root = publish(tmp_path)
    handoff = deepcopy(outcome["handoff"])
    ref = handoff["artifacts"][0]
    if damage == "missing":
        (root / ref["path"]).unlink()
    elif damage == "hash":
        ref["sha256"] = "0" * 64
    elif damage == "size":
        ref["size_bytes"] += 1
    elif damage == "escaping":
        ref["path"] = "../outside"
    else:
        handoff["artifacts"].append(dict(ref))
    with pytest.raises((ValueError, OSError)):
        verify_handoff_integrity(root, handoff)


def test_real_symlink_reference_is_rejected(tmp_path):
    _, _, _, outcome, root = publish(tmp_path)
    handoff = deepcopy(outcome["handoff"])
    ref = handoff["artifacts"][0]
    path = root / ref["path"]
    retained = path.with_suffix(".retained")
    path.rename(retained)
    try:
        path.symlink_to(retained)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows host does not grant symbolic-link creation")
        raise
    with pytest.raises(ValueError, match="symlink"):
        verify_handoff_integrity(root, handoff)


def test_symlink_component_check_applies_even_when_bytes_and_size_match(tmp_path, monkeypatch):
    _, _, _, outcome, root = publish(tmp_path)
    original = Path.is_symlink
    ref = outcome["handoff"]["artifacts"][0]
    linked_parent = (root / ref["path"]).parent
    monkeypatch.setattr(Path, "is_symlink", lambda path: path == linked_parent or original(path))
    with pytest.raises(ValueError, match="symlink"):
        verify_handoff_integrity(root, outcome["handoff"])


def test_rehashed_outcomes_cannot_invent_execution_or_hide_producer_failure(tmp_path):
    _, _, _, outcome, root = publish(tmp_path, lambda unit: {"terminal_status": "FAILED"})
    handoff = deepcopy(outcome["handoff"])
    ref = handoff["outcomes"]
    document = json.loads((root / ref["path"]).read_bytes())
    document["coverage"] = {"disposition": "complete", "gap_count": 0, "retry_required": False}
    document["gaps"] = []
    document["units"][0]["gap_ids"] = []
    document["units"][0]["coverage_disposition"] = "complete"
    atomic_json(root / ref["path"], document)
    updated = reference(root, root / ref["path"])
    handoff["outcomes"] = updated
    handoff["artifacts"] = [updated if artifact["path"] == ref["path"] else artifact
                            for artifact in handoff["artifacts"]]
    handoff["coverage"] = document["coverage"]
    with pytest.raises(ValueError, match="outcomes differ"):
        verify_outcomes(root, handoff)


def test_canonical_outcomes_are_proved_without_decoding_a_second_tree(tmp_path, monkeypatch):
    import appsec_review.runtime.handoff as accounting

    _, _, _, outcome, root = publish(tmp_path, lambda unit: {"gaps": ["bounded coverage gap"]})
    real_read = accounting._read
    reads = []

    def counted(root, ref):
        reads.append(ref["path"])
        return real_read(root, ref)

    monkeypatch.setattr(accounting, "_read", counted)
    events = EventLog(root / "proof-events.jsonl", PipelineLog(root), {"run_id": root.name})
    with operation_span(events, "fixture.outcomes") as span:
        document = verify_outcomes(root, outcome["handoff"])
    assert document["coverage"]["gap_count"] == 1
    assert outcome["handoff"]["outcomes"]["path"] not in reads
    assert any(path.endswith("/claim.json") for path in reads)
    assert any("/tasks/" in path and path.endswith("/result.json") for path in reads)
    assert span.counters["outcomes_canonical_checks"] == 1
    assert span.counters.get("outcomes_decoded_checks", 0) == 0


@pytest.mark.parametrize("legacy_topology", [False, True])
def test_noncanonical_outcomes_keep_semantic_validation(tmp_path, legacy_topology):
    _, _, _, outcome, root = publish(tmp_path, lambda unit: {"gaps": ["bounded caf\u00e9 gap"]})
    handoff = deepcopy(outcome["handoff"])
    expected = verify_outcomes(root, handoff)
    path = root / handoff["outcomes"]["path"]
    path.write_text(json.dumps(expected, indent=2, ensure_ascii=True), encoding="utf-8")
    updated = reference(root, path)
    handoff["outcomes"] = updated
    handoff["artifacts"] = [updated if ref["path"] == updated["path"] else ref
                            for ref in handoff["artifacts"]]
    if legacy_topology:
        claim_path = root / handoff["resolving_paths"]["attempt"] / "claim.json"
        claim = json.loads(claim_path.read_bytes())
        del claim["unit_ids"]
        atomic_json(claim_path, claim)
        updated_claim = reference(root, claim_path)
        handoff["artifacts"] = [updated_claim if ref["path"] == updated_claim["path"] else ref
                                for ref in handoff["artifacts"]]
    rehash(handoff)
    events = EventLog(root / "proof-events.jsonl", PipelineLog(root), {"run_id": root.name})
    with operation_span(events, "fixture.outcomes") as span:
        assert verify_outcomes(root, handoff) == expected
    assert span.counters["outcomes_decoded_checks"] == 1
    assert span.counters.get("outcomes_canonical_checks", 0) == 0


def test_canonical_outcomes_still_reject_same_size_byte_tampering(tmp_path):
    _, _, _, outcome, root = publish(tmp_path)
    path = root / outcome["handoff"]["outcomes"]["path"]
    payload = bytearray(path.read_bytes())
    payload[0] = ord("[")
    path.write_bytes(payload)
    with pytest.raises(ValueError, match="integrity"):
        verify_outcomes(root, outcome["handoff"])


def test_canonical_outcomes_recheck_bytes_changed_during_receipt_reconstruction(tmp_path, monkeypatch):
    import appsec_review.runtime.handoff as accounting

    _, _, _, outcome, root = publish(tmp_path)
    path = root / outcome["handoff"]["outcomes"]["path"]
    real_build = accounting.build_outcomes

    def build(*args, **kwargs):
        expected = real_build(*args, **kwargs)
        payload = bytearray(path.read_bytes())
        payload[0] = ord("[")
        path.write_bytes(payload)
        return expected

    monkeypatch.setattr(accounting, "build_outcomes", build)
    with pytest.raises(ValueError, match="integrity"):
        verify_outcomes(root, outcome["handoff"])


def test_canonical_outcomes_proof_still_requires_nested_artifact_bindings(tmp_path):
    _, _, _, outcome, root = publish(tmp_path, lambda unit: {"gaps": ["bounded coverage gap"]})
    handoff = deepcopy(outcome["handoff"])
    document = verify_outcomes(root, handoff)
    missing = document["units"][0]["result_reference"]["path"]
    handoff["artifacts"] = [ref for ref in handoff["artifacts"] if ref["path"] != missing]
    rehash(handoff)
    with pytest.raises(ValueError, match="outcomes reference is not bound"):
        verify_outcomes(root, handoff)


def test_streamed_outcomes_comparison_preserves_json_number_types(tmp_path):
    _, _, _, outcome, root = publish(tmp_path, lambda unit: {"gaps": ["bounded coverage gap"]})
    handoff = deepcopy(outcome["handoff"])
    document = verify_outcomes(root, handoff)
    document["coverage"]["gap_count"] = 1.0
    path = root / handoff["outcomes"]["path"]
    atomic_json(path, document)
    updated = reference(root, path)
    handoff["outcomes"] = updated
    handoff["artifacts"] = [updated if ref["path"] == updated["path"] else ref
                            for ref in handoff["artifacts"]]
    rehash(handoff)
    with pytest.raises(ValueError, match="outcomes differ"):
        verify_outcomes(root, handoff)


class _TrackedDocument(dict):
    pass


@pytest.mark.parametrize("rejected", [False, True])
def test_publication_releases_outcomes_before_independent_verification(tmp_path, monkeypatch, rejected):
    import appsec_review.runtime.handoff as accounting
    import appsec_review.runtime.runner as lifecycle

    real_build = lifecycle.build_outcomes
    documents, checks = [], []

    def build(*args, **kwargs):
        document = _TrackedDocument(real_build(*args, **kwargs))
        documents.append(weakref.ref(document))
        return document

    real_verify = accounting.verify_handoff_integrity if rejected else lifecycle.verify_handoff

    def verify(*args, **kwargs):
        gc.collect()
        checks.append(bool(documents) and all(ref() is None for ref in documents))
        return real_verify(*args, **kwargs)

    monkeypatch.setattr(lifecycle, "build_outcomes", build)
    if rejected:
        monkeypatch.setattr(accounting, "verify_handoff_integrity", verify)

        def fail(unit):
            raise RuntimeError("operational fixture failure")

        _, job, runner = setup(tmp_path, fail)
        with pytest.raises(RuntimeError, match="operational fixture failure"):
            runner.run(job)
    else:
        monkeypatch.setattr(lifecycle, "verify_handoff", verify)
        publish(tmp_path, lambda unit: {"gaps": ["bounded coverage gap"]})
    assert checks == [True]


def test_accepted_result_tree_is_released_before_outcomes_reconstruction(tmp_path, monkeypatch):
    import appsec_review.runtime.handoff as accounting

    _, _, _, outcome, root = publish(
        tmp_path, lambda unit: {"payload": {"values": list(range(8))}, "gaps": ["bounded coverage gap"]})
    result_path = outcome["handoff"]["resolving_paths"]["result"]
    real_read, real_verify = accounting._read, accounting.verify_outcomes
    documents, checks = [], []

    def read(root, ref):
        document = real_read(root, ref)
        if ref["path"] == result_path:
            document = _TrackedDocument(document)
            document["outputs"] = {key: _TrackedDocument(value) for key, value in document["outputs"].items()}
            documents.extend(weakref.ref(value) for value in (document, *document["outputs"].values()))
        return document

    def verify(*args, **kwargs):
        gc.collect()
        checks.append(bool(documents) and all(ref() is None for ref in documents))
        return real_verify(*args, **kwargs)

    monkeypatch.setattr(accounting, "_read", read)
    monkeypatch.setattr(accounting, "verify_outcomes", verify)
    verify_handoff_integrity(root, outcome["handoff"])
    assert checks == [True]


def test_legacy_handoff_requires_fresh_execution(tmp_path):
    config, job, _, outcome, root = publish(tmp_path)
    handoff = deepcopy(outcome["handoff"])
    handoff["schema"] = "appsec-review/job-handoff/1"
    path = Path(outcome["attempt_root"]) / "handoff.json"
    atomic_json(path, handoff)
    pointer = path.parent.parent.parent / "latest.json"
    current = json.loads(pointer.read_bytes())
    atomic_json(pointer, {**current, "handoff_sha256": file_sha256(path)})
    reasons, _ = ResumePlanner(config, root, (job,), "snapshot").accepted(job, {})
    assert reasons == ("handoff_schema_changed",)


@pytest.mark.parametrize("reference_value", [
    {"path": "missing.json", "sha256": "0" * 64},
    {"path": "../escape", "sha256": "0" * 64},
])
def test_missing_referenced_result_forbids_accepted_pointer_and_publishes_rejection(tmp_path, reference_value):
    config, job, runner = setup(tmp_path, lambda unit: {"artifact": reference_value})
    with pytest.raises(ValueError):
        runner.run(job, source_fingerprint="snapshot")
    attempt, = config.runtime.runs_dir.glob("*/data/jobs/job_fixture/attempts/attempt_0001")
    assert not (attempt.parent.parent / "latest.json").exists()
    rejected = json.loads((attempt / "rejected-handoff.json").read_bytes())
    assert rejected["status"] == "REJECTED"
    with pytest.raises(ValueError, match="not accepted"):
        decode_handoff(rejected)


def test_failure_retains_previous_accepted_state_and_only_receipts_supply_execution_status(tmp_path):
    def good(unit):
        return {"value": 7}
    config, job, runner, first, root = publish(tmp_path, good)
    pointer = Path(first["attempt_root"]).parent.parent / "latest.json"
    original = pointer.read_bytes()
    def fail(unit):
        raise RuntimeError("original operational failure")
    failed_job = replace(job, units=(Unit("work.only", fail),))
    with pytest.raises(RuntimeError, match="original operational failure"):
        runner.run(failed_job, run_id=root.name, source_fingerprint="snapshot")
    rejected_path = root / "data/jobs/job_fixture/attempts/attempt_0002/rejected-handoff.json"
    rejected = json.loads(rejected_path.read_bytes())
    assert rejected["execution_status"] == "FAILED"
    assert rejected["coverage"]["retry_required"]
    assert pointer.read_bytes() == original
    verify_handoff_integrity(root, rejected, accepted_only=False)
    events = [json.loads(line) for line in rejected_path.parent.joinpath("logs/events.jsonl").read_text().splitlines()]
    event, = [event for event in events if event["event"] == "HANDOFF_REJECTED"]
    assert event["handoff_reference"] == reference(root, rejected_path)
    assert "original operational failure" not in json.dumps(event)


def test_diagnostic_failure_never_masks_original_error(tmp_path, monkeypatch):
    def fail(unit):
        raise RuntimeError("original failure")
    _, job, runner = setup(tmp_path, fail)
    def unavailable(*args, **kwargs):
        raise OSError("diagnostic failure")
    monkeypatch.setattr("appsec_review.runtime.runner.build_outcomes", unavailable)
    with pytest.raises(RuntimeError, match="original failure") as error:
        runner.run(job)
    assert any("rejected handoff unavailable" in note for note in error.value.__notes__)


DECLARATION = indexed(
    "required_source", "work", "source", INDEX_SCHEMA, "Required source dataset.",
    indexes=("source",), route="find/search", required=True)


def _index_output(unit, *, producer="job_fixture", gap=None):
    root = unit.job.run_root
    path = root / "data/indices/source" / f"{unit.job.attempt_id}.sqlite"
    builder = IndexBuilder(path, name="source", fingerprint="a" * 64,
                           target_snapshot=unit.job.evidence_target_snapshot)
    if gap:
        builder.add_coverage("source", "unavailable", gap)
    digest = builder.build()
    identity = IndexIdentity("source", INDEX_SCHEMA, digest, "a" * 64, path.relative_to(root).as_posix(),
                             {"job": producer, "unit": unit.unit_id}, gaps=(gap,) if gap else ())
    manifest_path = unit.unit_root / "manifest.json"
    write_manifest(manifest_path, run_id=root.name, target_snapshot=unit.job.evidence_target_snapshot,
                   target_root=unit.job.target_root or root, indexes=(identity,))
    return {"index_manifest": reference(root, manifest_path), "index_identity": {
        "name": identity.name, "schema": identity.schema, "sha256": identity.sha256,
        "fingerprint": identity.fingerprint, "relative_path": identity.relative_path,
        "producer": dict(identity.producer), "gaps": list(identity.gaps), "shard_id": identity.shard_id}}


@pytest.mark.parametrize("gap", [None, "producer unavailable"])
def test_empty_or_coverage_only_current_shard_satisfies_required_dataset(tmp_path, gap):
    _, _, _, outcome, root = publish(tmp_path, lambda unit: _index_output(unit, gap=gap),
                                    datasets=(DECLARATION,))
    verify_handoff(root, outcome["handoff"])
    assert outcome["handoff"]["status"] == "ACCEPTED"


@pytest.mark.parametrize("mode", ["missing", "empty_manifest", "inherited"])
def test_required_missing_or_inherited_dataset_cannot_advance_pointers(tmp_path, mode):
    def produce(unit):
        if mode == "missing":
            return {"terminal_status": "NOT_APPLICABLE"}
        if mode == "inherited":
            return _index_output(unit, producer="job_upstream")
        path = unit.unit_root / "manifest.json"
        write_manifest(path, run_id=unit.job.run_id, target_snapshot="snapshot",
                       target_root=unit.job.run_root, indexes=())
        return {"index_manifest": reference(unit.job.run_root, path)}
    config, job, runner = setup(tmp_path, produce, datasets=(DECLARATION,))
    with pytest.raises(ValueError, match="required dataset output missing"):
        runner.run(job, source_fingerprint="snapshot")
    assert not list(config.runtime.runs_dir.glob("*/data/jobs/job_fixture/latest.json"))
    assert not list(config.runtime.runs_dir.glob("*/data/indices/accepted.json"))


def test_handoff_events_are_hash_bound_closed_metadata_and_not_reemitted_on_reuse(tmp_path):
    config, job, runner, outcome, root = publish(tmp_path)
    path = Path(outcome["attempt_root"]) / "logs/events.jsonl"
    events = [json.loads(line) for line in path.read_text().splitlines()]
    publication = [event for event in events if event["event"] in {"HANDOFF_VALIDATED", "HANDOFF_ACCEPTED"}]
    assert [event["event"] for event in publication] == ["HANDOFF_VALIDATED", "HANDOFF_ACCEPTED"]
    ref = reference(root, Path(outcome["attempt_root"]) / "handoff.json")
    for event in publication:
        assert event["handoff_reference"] == ref
        assert event["unit_count"] == 1 and event["gap_count"] == 0
        assert event["duration_ms"] >= 0
        assert event["admission_status"] == "ACCEPTED" and event["coverage_disposition"] == "complete"
    claim = runner.begin_or_reuse_attempt(job, run_id=root.name, source_fingerprint="snapshot")
    runner.finalize_attempt(job, claim)
    after = [json.loads(line) for line in path.read_text().splitlines()]
    assert sum(event["event"] == "HANDOFF_VALIDATED" for event in after) == 1


@pytest.mark.parametrize("source_field", ["source_inventory", "native_files", "native_artifacts"])
def test_source_inventory_and_pinned_configuration_layers_are_metadata_not_artifact_refs(tmp_path, source_field):
    def produce(unit):
        manifest = json.loads((unit.job.run_root / "data/configuration/manifest.json").read_bytes())
        return {source_field: [{"path": "source.py", "sha256": "a" * 64, "size_bytes": 4},
                               {"path": "data/customer.json", "sha256": "a" * 64, "size_bytes": 4}],
                "artifact_candidates": [{"path": "customer.bin", "sha256": "b" * 64, "size_bytes": 4}],
                "layers": manifest["sources"]}
    _, _, _, outcome, root = publish(tmp_path, produce)
    assert outcome["handoff"]["coverage"]["disposition"] == "complete"
    assert all(not ref["path"].startswith(("source.py", "customer.bin"))
               for ref in outcome["handoff"]["artifacts"])
    with pytest.raises(ValueError):
        collect_artifacts(root, {"artifact": {"path": "source.py", "sha256": "a" * 64, "size_bytes": 4}})
    with pytest.raises(ValueError):
        collect_artifacts(root, {"artifact": {"path": str(tmp_path / "not-a-frozen-layer"), "sha256": "a" * 64}})


def test_build_descriptors_under_a_target_data_folder_are_source_metadata_not_run_artifacts(tmp_path):
    """A target may own a top-level ``data/`` folder (Freeciv does): its build markers and descriptor
    documents carry target-relative path and hash, and are not files of the run's ``data/`` tree."""
    marker = {"path": "data/Makefile.am", "sha256": "a" * 64, "size_bytes": 4}
    document = {"path": "data/Makefile.am", "sha256": "a" * 64, "content": "SUBDIRS = themes\n"}

    def produce(unit):
        return {"build_units": [{"build_unit_id": "build-unit-fixture", "markers": [marker]}],
                "targets": [{"markers": [marker], "descriptor_package": {
                    "documents": [document], "build_unit": {"markers": [marker]}}}]}

    _, _, _, outcome, root = publish(tmp_path, produce)
    assert outcome["handoff"]["coverage"]["disposition"] == "complete"
    assert all(ref["path"] != "data/Makefile.am" for ref in outcome["handoff"]["artifacts"])
    assert outcome["result"]["outputs"]["work.only"]["targets"][0]["markers"] == [marker]
    # The same record under an artifact field is still a run file that must exist.
    with pytest.raises(ValueError, match="shared artifact missing: data/Makefile.am"):
        collect_artifacts(root, {"artifact": marker})


def test_analysis_plan_scopes_facts_and_documents_under_a_target_data_folder_are_source_metadata(tmp_path):
    """The analysis plan carries target-relative path and hash records in its scanner scopes, topology
    facts, evidence-bundle documents, build-file lists and prefix samples. For a target with a
    top-level ``data/`` folder (Freeciv, job 9 of the 2026-11-12 walk) they are not run files."""
    record = {"path": "data/Makefile.am", "sha256": "b" * 64}
    document = {**record, "content": "SUBDIRS = themes\n"}
    fact = {**record, "fact_id": "f" * 60, "predicate": "condition", "line": "24", "value": "endif"}

    def produce(unit):
        return {"plan": {
            "scanner_selections": [{"scanner_id": "tool-x", "scope": [record]}],
            "components": [{"component_id": "data", "scope": [record]}],
            "build_topology": {"executable_graph": {"facts": [fact]},
                               "evidence_bundle": {"documents": [document],
                                                   "units": [{"documents": [document]}]}},
            "history_priority": {"files": [record]}},
            "catalog": {"build_files": [record]},
            "summary": {"recognized_build_files": [record],
                        "prefixes": [{"prefix": "data", "file_count": 1, "sample": [record]}]}}

    _, _, _, outcome, root = publish(tmp_path, produce)
    assert outcome["handoff"]["coverage"]["disposition"] == "complete"
    assert all(ref["path"] != "data/Makefile.am" for ref in outcome["handoff"]["artifacts"])
    assert outcome["result"]["outputs"]["work.only"]["plan"]["build_topology"]["executable_graph"]["facts"] == [fact]
    # The same record under an artifact field is still a run file that must exist.
    with pytest.raises(ValueError, match="shared artifact missing: data/Makefile.am"):
        collect_artifacts(root, {"artifact": record})


def test_analysis_plan_projected_target_artifacts_verify_nested_intake_without_reading_target_paths(tmp_path):
    """Projected catalog artifact candidates carry target-relative ``path`` values (including under a
    target ``data/`` folder) while nesting the run-owned shared-object reference under ``intake``."""
    compile_db = {"path": "data/compile_commands.json", "sha256": "c" * 64}
    declaration = {"path": "data/CMakeLists.txt", "sha256": "d" * 64}

    def produce(unit):
        data_obj = unit.job.run_root / "data" / "shared" / "objects" / ("1" * 64)
        bin_obj = unit.job.run_root / "data" / "shared" / "objects" / ("2" * 64)
        atomic_json(data_obj, {"kind": "bz2-asset"})
        atomic_json(bin_obj, {"kind": "shared-lib"})
        data_intake = {**reference(unit.job.run_root, data_obj), "schema": "appsec-review/target-artifact-intake/1"}
        bin_intake = {**reference(unit.job.run_root, bin_obj), "schema": "appsec-review/target-artifact-intake/1"}
        projected_data = {
            "path": "data/graphics/tech/3d/adn.ac.bz2",
            "sha256": data_intake["sha256"],
            "size_bytes": data_intake["size_bytes"],
            "intake": data_intake,
        }
        projected_bin = {
            "path": "vendor/prebuilt/libhelper.so",
            "sha256": bin_intake["sha256"],
            "size_bytes": bin_intake["size_bytes"],
            "intake": bin_intake,
        }
        return {
            "catalog": {"accepted_artifacts": [projected_data, projected_bin], "compile_databases": [compile_db]},
            "summary": {"accepted_artifacts": [projected_data, projected_bin]},
            "plan": {
                "compile_databases": [compile_db],
                "build_topology": {
                    "targets": [projected_data, projected_bin],
                    "link_outputs": [projected_bin],
                    "declarations": [declaration],
                },
            },
        }

    _, _, _, outcome, root = publish(tmp_path, produce)
    artifact_paths = {ref["path"] for ref in outcome["handoff"]["artifacts"]}
    assert "data/graphics/tech/3d/adn.ac.bz2" not in artifact_paths
    assert "vendor/prebuilt/libhelper.so" not in artifact_paths
    assert "data/compile_commands.json" not in artifact_paths
    assert "data/CMakeLists.txt" not in artifact_paths
    assert f"data/shared/objects/{'1' * 64}" in artifact_paths
    assert f"data/shared/objects/{'2' * 64}" in artifact_paths
    verify_handoff_integrity(root, outcome["handoff"])
    tampered = {
        "accepted_artifacts": [{
            "path": "data/graphics/tech/3d/adn.ac.bz2",
            "sha256": "e" * 64,
            "size_bytes": 12,
            "intake": {"path": f"data/shared/objects/{'e' * 64}", "sha256": "e" * 64, "size_bytes": 12},
        }]
    }
    with pytest.raises(ValueError, match=f"shared artifact missing: data/shared/objects/{'e' * 64}"):
        collect_artifacts(root, tampered)


def test_native_discovery_target_data_evidence_is_metadata_while_backing_is_bound(tmp_path):
    """Dependency-intelligence inline ``native_discovery_document`` and graph node ``evidence``
    may reference target ``data/...`` files (e.g. Freeciv ``data/themes/gui-sdl3/human/COPYING.*``)
    without misclassifying them as missing run files, while keeping ``upstream`` and ``backing``
    run artifacts bound and verified."""
    target_evidence = {
        "evidence_id": "native-evidence:copying",
        "domain": "target",
        "path": "data/themes/gui-sdl3/human/COPYING.fireflysung",
        "sha256": "c" * 64,
        "lines": [1, 12],
    }
    node_evidence = {"path": "data/Makefile.am", "sha256": "d" * 64, "line": "1"}

    def produce(unit):
        upstream_path = unit.unit_root / "protected-native-inputs.json"
        backing_path = unit.unit_root / "native-package-backing.json"
        atomic_json(upstream_path, {"schema": "fixture/1", "inputs": []})
        atomic_json(backing_path, {"schema": "fixture/1", "package": "sdl3-theme"})
        return {
            "native_discovery_document": {
                "schema": "appsec-review/native-dependency-discovery/1",
                "evidence": [target_evidence],
                "packages": [{"name": "sdl3-theme", "backing": reference(unit.job.run_root, backing_path)}],
                "upstream": [reference(unit.job.run_root, upstream_path)],
            },
            "execution_graph": {"nodes": [{"node_id": "n1", "evidence": [node_evidence]}]},
        }

    _, _, _, outcome, root = publish(tmp_path, produce)
    assert outcome["handoff"]["coverage"]["disposition"] == "complete"
    artifact_paths = {ref["path"] for ref in outcome["handoff"]["artifacts"]}
    assert "data/themes/gui-sdl3/human/COPYING.fireflysung" not in artifact_paths
    assert "data/Makefile.am" not in artifact_paths
    doc = outcome["result"]["outputs"]["work.only"]["native_discovery_document"]
    assert doc["upstream"][0]["path"] in artifact_paths
    assert doc["packages"][0]["backing"]["path"] in artifact_paths
    verify_handoff_integrity(root, outcome["handoff"])


def test_graph_export_artifact_survives_common_handoff_projection(tmp_path):
    def produce(unit):
        path = unit.unit_root / "graph-export.json"
        atomic_json(path, {"schema": "fixture/1", "nodes": []})
        return {"graph_export_artifact": reference(unit.job.run_root, path)}

    _, _, _, outcome, root = publish(tmp_path, produce)
    graph = outcome["handoff"]["outputs"]["work.only"]["graph_export_artifact"]
    assert graph in outcome["handoff"]["artifacts"]
    verify_handoff_integrity(root, outcome["handoff"])


def test_native_inventory_keeps_nested_evidence_artifacts_bound_and_verified(tmp_path):
    def produce(unit):
        path = unit.unit_root / "protected-native-inputs.json"
        atomic_json(path, {"schema": "fixture/1", "artifacts": []})
        return {"native_artifacts": [{
            "domain": "workspace", "root_id": "native-build",
            "path": "data/customer.o", "sha256": "a" * 64, "size_bytes": 4,
            "evidence_source": {"artifact": reference(unit.job.run_root, path),
                                "json_pointer": "/artifacts/0"},
        }]}

    _, _, _, outcome, root = publish(tmp_path, produce)
    record = outcome["result"]["outputs"]["work.only"]["native_artifacts"][0]
    bound = record["evidence_source"]["artifact"]
    assert bound in outcome["handoff"]["artifacts"]
    assert collect_artifacts(root, {"native_artifacts": [record]}) == [bound]
    for changed in ({"run_path": "data/missing.o"},
                    {"evidence_source": {"artifact": {**bound, "sha256": "0" * 64}}}):
        with pytest.raises(ValueError):
            collect_artifacts(root, {"native_artifacts": [{**record, **changed}]})
    (root / bound["path"]).write_bytes(b"changed")
    with pytest.raises(ValueError):
        verify_handoff_integrity(root, outcome["handoff"])


@pytest.mark.parametrize("count", [1, 256])
def test_repeated_artifact_references_are_resolved_once_per_collection(tmp_path, monkeypatch, count):
    import appsec_review.runtime.handoff as accounting

    path = tmp_path / "data/proof.json"
    atomic_json(path, {"proof": True})
    proof = reference(tmp_path, path)
    real_reference = accounting.reference
    calls = []

    def counted(*args, **kwargs):
        calls.append(args[1])
        return real_reference(*args, **kwargs)

    monkeypatch.setattr(accounting, "reference", counted)
    values = {"gaps": [{"evidence_refs": [dict(proof)]} for _ in range(count)]}
    events = EventLog(tmp_path / "events.jsonl", PipelineLog(tmp_path), {"run_id": tmp_path.name})
    with validation_scope(tmp_path), operation_span(events, "fixture.collect"):
        assert collect_artifacts(tmp_path, values) == [proof]
    assert calls == [path]
    work = aggregate_run_metrics(tmp_path)["work_counters"]
    assert work["artifact_references"] == count
    assert work["artifact_validations"] == 1


@pytest.mark.parametrize("changed", [
    {"sha256": "0" * 64}, {"size_bytes": 1}, {"size_bytes": True},
    {"run_path": "../proof.json"}, {"artifact": {"path": "data/missing", "sha256": "0" * 64}},
])
def test_duplicate_artifacts_still_validate_every_declaration_and_nested_reference(tmp_path, changed):
    path = tmp_path / "data/proof.json"
    atomic_json(path, {"proof": True})
    proof = reference(tmp_path, path)
    with pytest.raises(ValueError):
        collect_artifacts(tmp_path, [proof, {**proof, **changed}])


def test_artifact_collection_reverifies_bytes_in_each_independent_call(tmp_path):
    path = tmp_path / "data/proof"
    path.parent.mkdir()
    path.write_bytes(b"before")
    proof = reference(tmp_path, path)
    assert collect_artifacts(tmp_path, [proof, proof]) == [proof]
    path.write_bytes(b"after!")
    with pytest.raises(ValueError, match="integrity"):
        collect_artifacts(tmp_path, [proof, proof])


def _write_outcome_receipts(root, gaps):
    base = root / "data/jobs/job_fixture/attempts/attempt_0001/steps/work/tasks/only"
    atomic_json(base / "result.json", {"gaps": gaps})
    atomic_json(base / "status.json", {
        "unit_id": "work.only", "step_id": "work", "task_id": "only", "status": "SUCCEEDED",
        "result_sha256": file_sha256(base / "result.json"),
    })
    return base


@pytest.mark.parametrize("count", [1, 256])
def test_outcome_gap_evidence_is_verified_once_per_identity(tmp_path, monkeypatch, count):
    import appsec_review.runtime.handoff as accounting

    path = tmp_path / "data/proof.json"
    atomic_json(path, {"proof": True})
    proof = artifact_reference_from_mapping(reference(tmp_path, path))
    gaps = [{"path": f"vendor/{index}", "reason": "inventory_bound_reached"} for index in range(count)]
    for index in range(count):
        reason = f"bounded metadata gap {index}"
        gaps.append(ProducerGap(
            gap_id({"reason": reason}), "producer_reported_gap", "work.only", None,
            reason, False, (proof,)).as_dict())
    base = _write_outcome_receipts(tmp_path, gaps)
    real_verify = accounting.verify_reference
    calls = []

    def counted(root, ref):
        calls.append(ref["path"])
        return real_verify(root, ref)

    monkeypatch.setattr(accounting, "verify_reference", counted)
    with validation_scope(tmp_path):
        outcomes = build_outcomes(
            tmp_path, run_id=tmp_path.name, job_id="job_fixture", attempt_id="attempt_0001",
            target_snapshot="snapshot", unit_ids=["work.only"])
    assert len(outcomes["gaps"]) == count * 2
    assert outcomes["coverage"] == {"disposition": "partial", "gap_count": count * 2, "retry_required": False}
    assert outcomes["units"][0]["gap_ids"] == sorted(gap["gap_id"] for gap in outcomes["gaps"])
    assert {ref["path"] for gap in outcomes["gaps"] for ref in gap["evidence_refs"]} == {
        (base / "result.json").relative_to(tmp_path).as_posix(),
        (base / "status.json").relative_to(tmp_path).as_posix(), proof.path,
    }
    assert len(calls) == len(set(calls)) == 3


@pytest.mark.parametrize("changed", [{"sha256": "0" * 64}, {"size_bytes": 1}])
def test_outcome_gap_evidence_deduplication_does_not_hide_conflicting_identity(tmp_path, changed):
    path = tmp_path / "data/proof.json"
    atomic_json(path, {"proof": True})
    proof = artifact_reference_from_mapping(reference(tmp_path, path))
    gaps = [ProducerGap(
        gap_id({"index": index}), "producer_reported_gap", "work.only", None,
        f"bounded metadata gap {index}", False, (candidate,)).as_dict()
        for index, candidate in enumerate((proof, replace(proof, **changed)))]
    _write_outcome_receipts(tmp_path, gaps)
    with validation_scope(tmp_path), pytest.raises(ValueError, match="integrity"):
        build_outcomes(
            tmp_path, run_id=tmp_path.name, job_id="job_fixture", attempt_id="attempt_0001",
            target_snapshot="snapshot", unit_ids=["work.only"])


def test_publication_stages_have_correlated_terminal_measurements(tmp_path):
    _, _, _, outcome, _ = publish(tmp_path, lambda unit: {"gaps": ["bounded deterministic limitation"]})
    events = [json.loads(line) for line in
              (Path(outcome["attempt_root"]) / "logs/events.jsonl").read_text().splitlines()]
    parent, = [event for event in events
               if event["event"] == "OPERATION_STARTED" and event.get("operation_id") == "publication.handoff"]
    for stage in ("outcomes", "outputs", "artifacts", "verify", "admission"):
        pair = [event for event in events if event.get("operation_id") == f"publication.{stage}"]
        assert [event["event"] for event in pair] == ["OPERATION_STARTED", "OPERATION_COMPLETED"]
        assert pair[0]["span_id"] == pair[1]["span_id"]
        assert all(event["parent_span_id"] == parent["span_id"] for event in pair)
        assert pair[1]["terminal_status"] == "SUCCEEDED"
        assert pair[1]["duration_ms"] >= 0
    artifacts = next(event for event in events
                     if event["event"] == "OPERATION_COMPLETED"
                     and event.get("operation_id") == "publication.artifacts")
    assert artifacts["work"]["artifact_references"] > artifacts["work"]["artifact_validations"] > 0


def test_scoped_binary_inventory_binds_explicit_run_path_not_display_path(tmp_path):
    def produce(unit):
        binary = unit.job.run_root / "data/builds/case/build/app"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"binary fixture")
        artifact = {**reference(unit.job.run_root, binary), "kind": "executable",
                    "artifact_id": "a" * 64}
        return {"artifacts": [{**artifact, "run_path": artifact["path"], "path": "build/app"}]}
    _, _, _, outcome, root = publish(tmp_path, produce)
    binary_ref = next(ref for ref in outcome["handoff"]["artifacts"]
                      if ref["path"] == "data/builds/case/build/app")
    verify_handoff_integrity(root, outcome["handoff"])
    assert collect_artifacts(root, {"artifacts": [{**binary_ref, "path": "build/app",
                                                  "run_path": binary_ref["path"]}]}) == [binary_ref]
    for changed in ({"run_path": "data/missing/app"}, {"run_path": "../app"},
                    {"sha256": "0" * 64}, {"size_bytes": 1}):
        with pytest.raises(ValueError):
            collect_artifacts(root, {"artifacts": [{**binary_ref, "path": "build/app",
                                                    "run_path": binary_ref["path"], **changed}]})
    with pytest.raises(ValueError):
        collect_artifacts(root, {"artifacts": [{**binary_ref, "path": "build/app"}]})


def test_strict_target_independent_consumer_preserves_unique_upstream_evidence_without_source_access(tmp_path):
    job_id = "job_final_report_publication"
    config, producer, runner = setup(tmp_path, _index_output, extra_jobs=(job_id,))
    first = runner.run(producer, source_fingerprint="snapshot")
    root = config.runtime.runs_dir / first["status"]["run_id"]
    consumer = Job(job_id, job_id, lambda unit: {}, units=(Unit("work.only", lambda unit: {}),))
    result = runner.run(consumer, run_id=root.name, source_fingerprint="none",
                        upstream_handoffs={"job_fixture": first["handoff_sha256"]})
    handoff = result["handoff"]
    assert handoff["source_fingerprint"] == "none"
    assert handoff["target_snapshot"] == handoff["evidence_target_snapshot"] == "snapshot"
    assert handoff["input_manifest"] is not None
    verify_handoff_integrity(root, handoff)
    tampered = deepcopy(handoff)
    tampered["input_manifest"] = dict(handoff["artifacts"][0])
    rehash(tampered)
    with pytest.raises(ValueError, match="claimed input manifest"):
        verify_handoff_integrity(root, tampered)
    assert ResumePlanner(config, root, (consumer,), "none").accepted(
        consumer, {"job_fixture": first["handoff_sha256"]})[0] == ()


def test_strict_target_independent_missing_origin_is_named_rejection(tmp_path):
    job_id = "job_final_report_publication"
    config, _, runner = setup(tmp_path, extra_jobs=(job_id,))
    consumer = Job(job_id, job_id, lambda unit: pytest.fail("no evidence"),
                   units=(Unit("work.only", lambda unit: pytest.fail("no evidence")),))
    with pytest.raises(ValueError, match="verified target origin"):
        runner.run(consumer)
    rejected_path, = config.runtime.runs_dir.glob(f"*/data/jobs/{job_id}/attempts/*/rejected-handoff.json")
    handoff = json.loads(rejected_path.read_bytes())
    assert handoff["execution_status"] == "SKIPPED"
    assert handoff["coverage"]["disposition"] == "unavailable"
    assert handoff["status"] == "REJECTED"
    assert not list(config.runtime.runs_dir.glob(f"*/data/jobs/{job_id}/latest.json"))


def test_strict_target_independent_rejects_disagreeing_verified_upstream_targets(tmp_path):
    job_id = "job_final_report_publication"
    config, producer, runner = setup(tmp_path, extra_jobs=(job_id, "job_other"))
    first = runner.run(producer, source_fingerprint="snapshot-one")
    root = config.runtime.runs_dir / first["status"]["run_id"]
    second = runner.run(replace(producer, job_id="job_other", name="job_other"),
                        run_id=root.name, source_fingerprint="snapshot-two")
    consumer = Job(job_id, job_id, lambda unit: {}, units=(Unit("work.only", lambda unit: {}),))
    with pytest.raises(ValueError, match="disagree"):
        runner.run(consumer, run_id=root.name,
                   upstream_handoffs={"job_fixture": first["handoff_sha256"],
                                      "job_other": second["handoff_sha256"]})


def test_verified_skipped_task_retains_skipped_execution_and_blocked_coverage(tmp_path):
    config, job, runner = setup(tmp_path)
    claim = runner.begin_attempt(job)
    root = config.runtime.runs_dir / claim["run_id"]
    path = root / claim["attempt_path"] / "steps/work/tasks/only/status.json"
    atomic_json(path, {"unit_id": "work.only", "step_id": "work", "task_id": "only", "status": "SKIPPED"})
    outcomes = build_outcomes(root, run_id=root.name, job_id=job.job_id, attempt_id=claim["attempt_id"],
                              target_snapshot="none", unit_ids=claim["unit_ids"])
    assert outcomes["units"][0]["execution_status"] == "SKIPPED"
    assert outcomes["units"][0]["result_reference"] is None
    assert outcomes["coverage"]["retry_required"]
    assert outcomes["gaps"][0]["code"] == "producer_blocked"


def test_previous_same_job_shard_in_manifest_is_not_current_required_output(tmp_path):
    config, job, runner, first, root = publish(tmp_path, _index_output, datasets=(DECLARATION,))
    original = first["result"]["outputs"]["work.only"]
    def inherit(unit):
        return {"index_manifest": original["index_manifest"]}
    with pytest.raises(ValueError, match="required dataset output missing"):
        runner.run(replace(job, units=(Unit("work.only", inherit),)),
                   run_id=root.name, source_fingerprint="snapshot")


def test_required_current_artifact_satisfies_contract_but_inherited_artifact_does_not(tmp_path):
    declaration = replace(artifact_only(
        "required_fixture", "work", "inventory", "fixture/1", "Required fixture.",
        artifacts=("data/jobs/job_fixture/attempts/*/fixture.json",), reason="fixture"), required=True)
    def produce(unit):
        path = unit.job.attempt_root / "fixture.json"
        atomic_json(path, {"value": 7})
        return {"artifact": reference(unit.job.run_root, path)}
    config, job, runner, first, root = publish(tmp_path, produce, datasets=(declaration,))
    prior = first["result"]["outputs"]["work.only"]
    with pytest.raises(ValueError, match="required dataset output missing"):
        runner.run(replace(job, units=(Unit("work.only", lambda unit: prior),)),
                   run_id=root.name, source_fingerprint="snapshot")


def test_pointer_write_failure_restores_both_previous_publications(tmp_path, monkeypatch):
    config, job, runner, first, root = publish(tmp_path, _index_output)
    latest = root / "data/jobs/job_fixture/latest.json"
    accepted = root / "data/indices/accepted.json"
    previous = {path: path.read_bytes() for path in (latest, accepted)}
    real_atomic = atomic_json
    def fail_latest(path, value):
        if path == latest:
            raise OSError("pointer publication failed")
        real_atomic(path, value)
    monkeypatch.setattr("appsec_review.runtime.runner.atomic_json", fail_latest)
    with pytest.raises(OSError, match="pointer publication failed"):
        runner.run(job, run_id=root.name, source_fingerprint="snapshot")
    assert all(path.read_bytes() == payload for path, payload in previous.items())
    rejected = root / "data/jobs/job_fixture/attempts/attempt_0002/rejected-handoff.json"
    assert json.loads(rejected.read_bytes())["status"] == "REJECTED"


def test_attempt_id_and_reference_location_do_not_change_input_set_hash(tmp_path):
    config, job, runner, first, root = publish(tmp_path)
    second = runner.run(job, run_id=root.name, source_fingerprint="snapshot")
    assert first["handoff"]["attempt_id"] != second["handoff"]["attempt_id"]
    assert first["handoff"]["input_set_sha256"] == second["handoff"]["input_set_sha256"]


@pytest.mark.parametrize("producer", [
    {"dispositions": {"terminal_status": "FAILED"}},
    {"gaps": "not a declared gap array"},
    {"terminal_status": {"status": "FAILED"}},
    {"gaps": [{"schema": "appsec-review/producer-gap/1", "gap_id": "a" * 64,
               "code": "producer_reported_gap", "unit_id": "work.only", "scope_id": None,
               "reason": "missing external proof", "retryable": False,
               "evidence_refs": [{"path": "data/missing.json", "sha256": "b" * 64, "size_bytes": 4}]}]},
])
def test_invalid_producer_declarations_publish_rejected_verified_execution_not_success(tmp_path, producer):
    config, job, runner = setup(tmp_path, lambda unit: producer)
    with pytest.raises(ValueError):
        runner.run(job, source_fingerprint="snapshot")
    rejected_path, = config.runtime.runs_dir.glob("*/data/jobs/job_fixture/attempts/*/rejected-handoff.json")
    root = rejected_path.parent.parents[4]
    handoff = json.loads(rejected_path.read_bytes())
    assert handoff["status"] == "REJECTED" and handoff["execution_status"] == "SUCCEEDED"
    assert handoff["coverage"] == {"disposition": "unavailable", "gap_count": 1, "retry_required": False}
    outcomes = verify_outcomes(root, handoff)
    assert outcomes["gaps"][0]["code"] == "unknown_producer_status"
    assert not list(config.runtime.runs_dir.glob("*/data/jobs/job_fixture/latest.json"))


@pytest.mark.parametrize("field,value", [
    ("source_fingerprint", "different-target"), ("evidence_target_snapshot", "different-snapshot"),
    ("input_manifest_path", "data/missing.json"), ("input_manifest_sha256", "0" * 64),
    ("upstream_handoffs", {"job_other": "a" * 64}), ("resolved_config_sha256", "0" * 64),
    ("job_config_sha256", "0" * 64),
])
def test_changed_prepared_claim_is_rejected_before_unit_execution(tmp_path, field, value):
    executed = []
    _, job, runner = setup(tmp_path, lambda unit: executed.append(True) or {})
    claim = runner.begin_attempt(job, source_fingerprint="snapshot")
    changed = {**claim, field: value}
    with pytest.raises(ValueError, match="claim"):
        runner.execute_or_reuse_unit(job, changed, "work.only")
    assert not executed


def test_prepared_claim_allows_only_scheduling_annotations_and_json_normalization(tmp_path):
    _, job, runner = setup(tmp_path, lambda unit: {"value": 7}, datasets=(DECLARATION,))
    claim = runner.begin_attempt(job, source_fingerprint="snapshot",
                                 orchestration={"system": "dagster", "run_id": "dagster-run", "node": "prepare"})
    changed = json.loads(canonical_json(claim))
    changed["orchestration"]["node"] = "work.only"
    changed["graph_started_at"] = "scheduling annotation"
    assert runner.execute_or_reuse_unit(job, changed, "work.only") == {"value": 7}


def test_reused_strict_attempt_reverifies_terminal_bytes_at_dispatch(tmp_path):
    _, job, runner, outcome, root = publish(tmp_path)
    claim = runner.begin_or_reuse_attempt(job, run_id=root.name, source_fingerprint="snapshot")
    assert claim["reused"]
    result = Path(outcome["attempt_root"]) / "steps/work/tasks/only/result.json"
    result.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="integrity"):
        runner.execute_or_reuse_unit(job, claim, "work.only")


def test_finalization_retry_preserves_accepted_immutable_handoff(tmp_path):
    _, job, runner, first, root = publish(tmp_path)
    attempt = Path(first["attempt_root"])
    claim = json.loads((attempt / "claim.json").read_bytes())
    original = (attempt / "handoff.json").read_bytes()
    retried = runner.finalize_attempt(job, claim)
    assert retried["reused"]
    assert retried["handoff_sha256"] == first["handoff_sha256"]
    assert (attempt / "handoff.json").read_bytes() == original
    events = [json.loads(line) for line in (attempt / "logs/events.jsonl").read_text().splitlines()]
    assert sum(event["event"] == "HANDOFF_ACCEPTED" for event in events) == 1


def test_handoff_outputs_retain_producer_gaps_for_consumers(tmp_path):
    """Consumers such as the publication gate compare a producer's named gaps with its summary."""
    _, _, _, outcome, _ = publish(tmp_path, lambda unit: {"gaps": ["bounded coverage gap"]})
    assert outcome["handoff"]["outputs"]["work.only"]["gaps"] == ["bounded coverage gap"]


def _write_unit_results(root: Path, results: dict[str, dict]) -> None:
    for unit_id, payload in results.items():
        step, task = unit_id.split(".")
        base = root / f"data/jobs/job_fixture/attempts/attempt_0001/steps/{step}/tasks/{task}"
        atomic_json(base / "result.json", payload)
        atomic_json(base / "status.json", {"unit_id": unit_id, "step_id": step, "task_id": task,
                                           "status": "SUCCEEDED", "result_sha256": file_sha256(base / "result.json")})


def test_publish_units_carrying_aggregated_gaps_give_one_gap_record_per_distinct_reason(tmp_path):
    """A publish unit that repeats upstream reasons under ``gaps`` mints a second record per reason."""
    reasons = ["src/a.c: ast_unavailable (no accepted Tree-sitter rows)", "language_not_scored:Python (1 files)"]
    units = ["extract.syntax_metrics", "publish.publish_handoff"]
    honest = tmp_path / "honest"
    _write_unit_results(honest, {
        "extract.syntax_metrics": {"gaps": reasons, "terminal_status": "PARTIAL"},
        "publish.publish_handoff": {"gaps": [], "aggregated_gaps": reasons, "terminal_status": "SUCCEEDED"}})
    with validation_scope(honest):
        outcomes = build_outcomes(honest, run_id=honest.name, job_id="job_fixture", attempt_id="attempt_0001",
                                  target_snapshot="snapshot", unit_ids=units)
    assert outcomes["coverage"]["gap_count"] == len(set(reasons)) == len(outcomes["gaps"])
    assert sorted(gap["reason"] for gap in outcomes["gaps"]) == sorted(reasons)
    assert outcomes["coverage"]["disposition"] == "partial"

    repeating = tmp_path / "repeating"
    _write_unit_results(repeating, {
        "extract.syntax_metrics": {"gaps": reasons, "terminal_status": "PARTIAL"},
        "publish.publish_handoff": {"gaps": reasons, "terminal_status": "PARTIAL"}})
    with validation_scope(repeating):
        doubled = build_outcomes(repeating, run_id=repeating.name, job_id="job_fixture", attempt_id="attempt_0001",
                                 target_snapshot="snapshot", unit_ids=units)
    assert doubled["coverage"]["gap_count"] == 2 * len(set(reasons))
    with validation_scope(repeating):
        deduped = build_outcomes(
            repeating, run_id=repeating.name, job_id="job_fixture", attempt_id="attempt_0001",
            target_snapshot="snapshot", unit_ids=units,
            unit_dependencies={"extract.syntax_metrics": [], "publish.publish_handoff": ["extract.syntax_metrics"]},
        )
    assert deduped["coverage"] == {"disposition": "partial", "gap_count": len(set(reasons)), "retry_required": False}
    assert sorted((gap["unit_id"], gap["reason"]) for gap in deduped["gaps"]) == sorted(
        ("extract.syntax_metrics", reason) for reason in set(reasons)
    )


def test_dag_ancestor_gap_rollup_deduplicates_multi_hop_pipeline_and_preserves_siblings(tmp_path):
    """Downstream rollup/publication units link ancestor gap_ids once while sibling scanners stay distinct."""
    units = (
        Unit(
            "scan.semgrep",
            lambda _u: {
                "gaps": ["shared_header_parse_warning", "semgrep_rule_timeout"],
                "terminal_status": "COMPLETED_WITH_GAPS",
            },
        ),
        Unit(
            "scan.opengrep",
            lambda _u: {
                "gaps": ["shared_header_parse_warning", "opengrep_only_note"],
                "terminal_status": "COMPLETED_WITH_GAPS",
            },
        ),
        Unit(
            "normalize.semgrep",
            lambda u: {
                "gaps": list(u.output("scan.semgrep")["gaps"]),
                "terminal_status": "COMPLETED_WITH_GAPS",
            },
            dependencies=("scan.semgrep",),
        ),
        Unit(
            "index.semgrep",
            lambda u: {
                "gaps": [*u.output("normalize.semgrep")["gaps"], "index_bound_reached"],
                "terminal_status": "COMPLETED_WITH_GAPS",
            },
            dependencies=("normalize.semgrep",),
        ),
        Unit(
            "publish.publish_handoff",
            lambda u: {
                "gaps": list(
                    dict.fromkeys([
                        *u.output("index.semgrep")["gaps"],
                        *u.output("scan.opengrep")["gaps"],
                    ])
                ),
                "terminal_status": "COMPLETED_WITH_GAPS",
            },
            dependencies=("index.semgrep", "scan.opengrep"),
        ),
    )
    _, job, runner, outcome, root = publish(tmp_path, units=units)
    handoff = outcome["handoff"]
    verify_handoff_integrity(root, handoff)
    accounting = verify_outcomes(root, handoff)

    expected_pairs = sorted([
        ("scan.semgrep", "shared_header_parse_warning"),
        ("scan.semgrep", "semgrep_rule_timeout"),
        ("scan.opengrep", "shared_header_parse_warning"),
        ("scan.opengrep", "opengrep_only_note"),
        ("index.semgrep", "index_bound_reached"),
    ])
    assert sorted((gap["unit_id"], gap["reason"]) for gap in accounting["gaps"]) == expected_pairs
    assert accounting["coverage"] == {"disposition": "partial", "gap_count": 5, "retry_required": False}
    assert handoff["coverage"] == accounting["coverage"]
    assert set(handoff["outputs"]["publish.publish_handoff"]["gaps"]) == {
        "shared_header_parse_warning",
        "semgrep_rule_timeout",
        "opengrep_only_note",
        "index_bound_reached",
    }

    by_unit = {u["unit_id"]: u for u in accounting["units"]}
    all_gap_ids = {gap["gap_id"] for gap in accounting["gaps"]}
    semgrep_gap_ids = {gap["gap_id"] for gap in accounting["gaps"] if gap["unit_id"] == "scan.semgrep"}
    assert set(by_unit["normalize.semgrep"]["gap_ids"]) == semgrep_gap_ids
    assert by_unit["normalize.semgrep"]["coverage_disposition"] == "partial"
    assert set(by_unit["publish.publish_handoff"]["gap_ids"]) == all_gap_ids
    assert not any("producer status:" in gap["reason"] for gap in accounting["gaps"])

    claim = runner.begin_attempt(job, source_fingerprint="snapshot")
    assert claim["unit_dependencies"]["publish.publish_handoff"] == ["index.semgrep", "scan.opengrep"]
    with pytest.raises(ValueError, match="claim"):
        runner.execute_or_reuse_unit(job, {**claim, "unit_dependencies": {}}, "scan.semgrep")


def test_synthesized_status_gaps_are_not_deduplicated_and_invalid_dependencies_fail(tmp_path):
    """Synthesized unit-status gaps stay per-unit; cyclic or unknown dependency pins are rejected."""
    units = ["step_a.first", "step_b.second"]
    _write_unit_results(tmp_path, {
        "step_a.first": {"gaps": [], "terminal_status": "BLOCKED"},
        "step_b.second": {"gaps": [], "terminal_status": "BLOCKED"},
    })
    with validation_scope(tmp_path):
        outcomes = build_outcomes(
            tmp_path,
            run_id=tmp_path.name,
            job_id="job_fixture",
            attempt_id="attempt_0001",
            target_snapshot="snapshot",
            unit_ids=units,
            unit_dependencies={"step_a.first": [], "step_b.second": ["step_a.first"]},
        )
    assert len(outcomes["gaps"]) == 2
    assert {gap["unit_id"] for gap in outcomes["gaps"]} == {"step_a.first", "step_b.second"}
    assert outcomes["coverage"] == {"disposition": "unavailable", "gap_count": 2, "retry_required": True}

    for bad_deps in (
        {"step_a.first": ["step_b.second"], "step_b.second": ["step_a.first"]},
        {"step_a.first": ["step_a.first"]},
        {"step_a.first": ["unknown.unit"]},
        {"unknown.unit": []},
    ):
        with validation_scope(tmp_path), pytest.raises(ValueError, match="invalid pinned unit dependencies"):
            build_outcomes(
                tmp_path,
                run_id=tmp_path.name,
                job_id="job_fixture",
                attempt_id="attempt_0001",
                target_snapshot="snapshot",
                unit_ids=units,
                unit_dependencies=bad_deps,
            )
