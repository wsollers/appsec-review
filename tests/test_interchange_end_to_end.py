"""Contract integration without Docker, network services, targets, or model calls."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.observability import PipelineLog, aggregate_run_metrics
from appsec_review.provenance import (
    common_metadata,
    json_selector,
    retain_native_output,
    select_native,
    validate_observation_provenance,
    verify_native_reference,
)
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    write_manifest,
)
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.artifacts import (
    INSTANCE_STATUS_SCHEMA,
    Artifact,
    read_instance_status,
    resolve_artifact_inputs,
    resolve_current_attempt,
    unit_step_dir,
)
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.storage import atomic_json, shared
from tests.test_job_runtime import write_config

LARGE_DATASET = Artifact("job_fixture", "large_dataset", "dataset.bin")


def _config(tmp_path: Path):
    path = write_config(tmp_path)
    with path.open("a", encoding="utf-8") as stream:
        stream.write('\n[review_policy.releases]\nplatform = "fixture/1"\nvalidation = "fixture/1"\n')
    return load_config(path)


def _large_artifact(unit):
    path = unit.job.output_file(LARGE_DATASET, "dataset.bin")
    path.write_bytes(b"x" * (2 * 1024 * 1024))
    return {"terminal_status": "SUCCEEDED", "item_count": 1_000_000}


@pytest.fixture(autouse=True)
def registered_fixture_job(monkeypatch):
    from appsec_review.runtime import registry

    jobs = registry.builtin_registry()
    jobs.register(
        "job_fixture",
        lambda: Job(
            "job_fixture",
            "fixture",
            _large_artifact,
            units=(Unit("work.produce", _large_artifact),),
            produces=(LARGE_DATASET,),
            target_access=TargetAccess.CHECKOUT,
        ),
    )
    monkeypatch.setattr(registry, "builtin_registry", lambda: jobs)


def test_large_dataset_publication_resume_and_metrics_share_one_envelope(tmp_path: Path) -> None:
    config = _config(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    job = Job(
        "job_fixture",
        "fixture",
        _large_artifact,
        units=(Unit("work.produce", _large_artifact),),
        produces=(LARGE_DATASET,),
        target_access=TargetAccess.CHECKOUT,
    )
    outcome = JobRunner(config).run(job, target_root=target, source_fingerprint="fixture-snapshot")
    attempt = Path(outcome["attempt_root"])
    run_root = attempt.parents[3]

    status = read_instance_status(run_root, "job_fixture", "default")
    assert status is not None
    assert status["schema"] == INSTANCE_STATUS_SCHEMA
    assert status["source_fingerprint"] == "fixture-snapshot"
    assert status["terminal_status"] == "SUCCEEDED"
    assert status["gap_count"] == 0
    assert status["retry_required"] is False
    assert len(json.dumps(status).encode("utf-8")) < 4_000

    resolved = resolve_artifact_inputs(run_root, LARGE_DATASET)
    assert len(resolved) == 1
    assert resolved[0].path.stat().st_size == 2 * 1024 * 1024

    reasons, attempt_id = ResumePlanner(
        config, run_root, [job], "fixture-snapshot", target_root=target
    ).accepted(job)
    assert reasons == () and attempt_id == outcome["attempt_id"]

    metrics = aggregate_run_metrics(run_root)
    assert metrics["interchange"]["schema"] == "appsec-review/interchange-metrics/1"
    records, torn = PipelineLog(run_root).read()
    assert not torn
    assert any(record["event_type"] == "JOB_SUCCEEDED" for record in records)
    assert "x" * 100 not in json.dumps(records)


def test_target_snapshot_change_invalidates_reuse_without_rewriting_sealed_attempt(tmp_path: Path) -> None:
    config = _config(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    job = Job(
        "job_fixture",
        "fixture",
        _large_artifact,
        units=(Unit("work.produce", _large_artifact),),
        produces=(LARGE_DATASET,),
        target_access=TargetAccess.CHECKOUT,
    )
    outcome = JobRunner(config).run(job, target_root=target, source_fingerprint="fixture-snapshot")
    attempt = Path(outcome["attempt_root"])
    run_root = attempt.parents[3]
    status_path = attempt / "status.json"
    original = status_path.read_bytes()

    reasons, _ = ResumePlanner(
        config, run_root, [job], "changed-snapshot", target_root=target
    ).accepted(job)
    assert reasons == ("target fingerprint identity changed",)
    assert status_path.read_bytes() == original


def test_failed_job_has_only_a_failed_status_and_no_current_symlink(tmp_path: Path) -> None:
    config = _config(tmp_path)

    def fail(_unit):
        raise RuntimeError("fixture producer failed")

    job = Job("job_fixture", "fixture", fail, units=(Unit("work.produce", fail),))
    with pytest.raises(RuntimeError, match="fixture producer failed"):
        JobRunner(config).run(job, source_fingerprint="fixture-snapshot")
    status_path = next(config.runtime.runs_dir.glob("*/jobs/job_fixture/default/attempt_*/status.json"))
    status = json.loads(status_path.read_text(encoding="utf-8"))
    assert status["schema"] == INSTANCE_STATUS_SCHEMA
    assert status["terminal_status"] == "FAILED"
    assert status["retry_required"] is True
    assert not (status_path.parent.parent / "current").exists()


def test_native_scanner_provenance_survives_publication_indexing_and_bounded_retrieval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not hasattr(shared, "verify_receipt"):
        def _verify_receipt(root_dir: Path, raw_ref):
            receipt_path = shared.verify_reference(root_dir, raw_ref)
            doc = json.loads(receipt_path.read_text(encoding="utf-8"))
            if doc.get("schema") != shared.RECEIPT_SCHEMA:
                raise ValueError("malformed shared receipt")
            shared.verify_reference(root_dir, doc["object"])
            return doc

        monkeypatch.setattr(shared, "verify_receipt", _verify_receipt, raising=False)
    config = _config(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    snapshot = "fixture-snapshot"

    def scan(unit):
        root = unit.job.run_root
        native_path = unit.unit_root / "parser-input.json"
        atomic_json(native_path, {"files": {"secret.json": [{"rule": "leak", "Secret": "raw-fixture-value"}]}})
        execution = unit.unit_root / "containers" / "fixture" / "receipt.json"
        atomic_json(execution, {"status": "SUCCEEDED", "exit_code": 0})
        native = retain_native_output(
            root,
            native_path,
            parser_identity="fixture-parser/1",
            complete=True,
            native_result_count=1,
            execution_reference=shared.reference(root, execution),
            events=unit.job.events,
            unit_id=unit.unit_id,
        )
        reference = select_native(native, json_selector("files", "secret.json", 0))
        payload = {
            "tool_id": "tool-gitleaks",
            "category": "secret_detection",
            "rule_id": "leak",
            "severity": "HIGH",
            "password": "raw-fixture-value",
        }
        payload["common"] = common_metadata(
            payload, evidence_refs=[reference.as_dict()], payload_schema="fixture-observation/1"
        )
        proof = validate_observation_provenance(
            root, [payload], parser_identity="fixture-parser/1", events=unit.job.events, unit_id=unit.unit_id
        )
        shard = root / "data" / "indices" / "observations" / "fixture.sqlite"
        builder = IndexBuilder(shard, name="observations", fingerprint="c" * 64, target_snapshot=snapshot)
        identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"rule_id": "leak"})
        builder.add_entity(EntityRecord(identity, "leak", "scanner observation", "indexed-only", payload))
        digest = builder.build()
        manifest = unit.unit_root / "index-manifest.json"
        write_manifest(
            manifest,
            run_id=root.name,
            target_snapshot=snapshot,
            target_root=target,
            indexes=[
                IndexIdentity(
                    "observations",
                    "appsec-review/retrieval-index/2",
                    digest,
                    "c" * 64,
                    shard.relative_to(root).as_posix(),
                    {"job": unit.job.config.job_id},
                )
            ],
        )
        native_path.write_bytes(b"mutable scanner scratch was overwritten")
        assert verify_native_reference(root, reference, resolve=True)["rule"] == "leak"
        return {
            "terminal_status": "SUCCEEDED",
            "native_output": reference.as_dict(),
            "provenance_receipt": proof,
            "index_manifest": shared.reference(root, manifest),
        }

    job = Job(
        "job_fixture",
        "fixture",
        scan,
        units=(Unit("work.produce", scan),),
        target_access=TargetAccess.CHECKOUT,
    )
    outcome = JobRunner(config).run(job, target_root=target, source_fingerprint=snapshot)
    attempt = Path(outcome["attempt_root"])
    run_root = attempt.parents[3]
    assert resolve_current_attempt(run_root, "job_fixture", "default") == attempt

    output = outcome["result"]["outputs"]["work.produce"]
    result = json.loads((unit_step_dir(attempt, "work.produce") / "result.json").read_text(encoding="utf-8"))
    native = result["native_output"]
    metrics = aggregate_run_metrics(run_root)["interchange"]
    assert metrics["native_outputs"]["reference_count"] == 1
    assert metrics["native_outputs"]["distinct_artifact_bytes"] == native["artifact"]["size_bytes"]
    assert metrics["observations"]["count"] == 1
    assert metrics["observations"]["provenance_complete_count"] == 1
    assert metrics["native_outputs"]["accounting_complete"]
    assert metrics["observations"]["accounting_complete"]

    report_path = run_root / native["artifact"]["path"]
    original_open = Path.open

    def forbid_native(path, *args, **kwargs):
        assert path != report_path, "retrieval reopened a retained native scanner report"
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", forbid_native)
    core = RetrievalCore(
        run_root.parent, run_root.name, manifest_path=run_root / output["index_manifest"]["path"]
    )
    response = core.query_observations(observation_class="secret", scanner="tool-gitleaks")
    (row,) = response["results"]
    assert row["payload"]["common"]["evidence_refs"] == [native]
    assert "raw-fixture-value" not in json.dumps(response)
    assert "not an adjudicated finding" in row["authority"]
def test_gap_stream_deduplicates_ids_and_status_records_retryable_gap_count(tmp_path: Path) -> None:
    from appsec_review.interchange import ProducerStatus, producer_gap

    config = _config(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.txt").write_text("x\n", encoding="utf-8")
    snapshot = "target-sha256:" + "9" * 64

    g_static = producer_gap(
        "producer_blocked",
        "expected static omission",
        scope_id="board:static",
        retryable=False,
    )
    g_retry = producer_gap(
        "producer_failed",
        "transient timeout",
        scope_id="team:1",
        retryable=True,
    )

    def unit_one(unit):
        return {"terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value, "gaps": [g_static]}

    def unit_two(unit):
        # Cumulative re-emission of g_static alongside new retryable gap g_retry:
        return {"terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value, "gaps": [g_static, g_retry]}

    def unit_three(unit):
        out = unit.job.output_file(LARGE_DATASET, "dataset.bin")
        out.write_bytes(b"ok")
        return {"terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value, "gaps": [g_static, g_retry]}

    job = Job(
        "job_fixture",
        "fixture",
        unit_one,
        produces=(LARGE_DATASET,),
        units=(
            Unit("u1", unit_one),
            Unit("u2", unit_two, dependencies=("u1",)),
            Unit("u3", unit_three, dependencies=("u2",)),
        ),
        target_access=TargetAccess.CHECKOUT,
    )
    outcome = JobRunner(config).run(job, target_root=target, source_fingerprint=snapshot)
    attempt = Path(outcome["attempt_root"])
    gaps = [json.loads(line) for line in (attempt / "gaps.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [g["gap_id"] for g in gaps] == [g_static["gap_id"], g_retry["gap_id"]]
    status = read_instance_status(attempt.parents[3], "job_fixture", "default")
    assert status is not None
    assert status["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    assert status["retry_required"] is True
    assert status["gap_count"] == 2
    assert status["retryable_gap_count"] == 1
