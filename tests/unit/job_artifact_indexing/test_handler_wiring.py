"""Code-level handler boundaries; neither the unit executor nor a job graph is run."""
from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_artifact_indexing import job as indexing
from appsec_review.retrieval import INDEX_SCHEMA, IndexIdentity
from appsec_review.storage import atomic_json
from tests.unit.job_artifact_indexing.support import (
    SNAPSHOT, loaded_output, unit_context, validated_receipt,
)


def _index_and_read_debug(root, receipt):
    from appsec_review.indexing.store import accepted_handoff
    from appsec_review.jobs.job_debug_symbol_indexing import job as debug
    from appsec_review.jobs.job_language_build.job import _publish_build_index
    from appsec_review.retrieval import write_manifest
    from appsec_review.storage import file_sha256
    from appsec_review.storage.shared import reference

    def _to_current(obj):
        if isinstance(obj, dict):
            return {k: _to_current(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_to_current(v) for v in obj]
        if isinstance(obj, str):
            return obj.replace("/attempt_0001/", "/current/")
        return obj

    def finalize_instance(job_id: str, attempt_dir: Path, unit_outputs: dict, status: str = "SUCCEEDED") -> str:
        atomic_json(
            attempt_dir / "status.json",
            {
                "schema": "appsec-review/instance-status/1",
                "run_id": root.name,
                "job_id": job_id,
                "instance_id": "default",
                "attempt_id": attempt_dir.name,
                "terminal_status": status,
                "source_fingerprint": SNAPSHOT,
            },
        )
        atomic_json(
            attempt_dir / "result.json",
            {
                "schema": "appsec-review/unit-execution/2",
                "status": status,
                "outputs": unit_outputs,
            },
        )
        current = attempt_dir.parent / "current"
        if current.is_symlink() or current.exists():
            current.unlink()
        current.symlink_to(attempt_dir.name)
        accepted = accepted_handoff(root, job_id)
        assert accepted is not None
        return accepted.sha256

    lb_attempt = root / "jobs/job_language_build/default/attempt_0001"
    manifest = lb_attempt / "input-manifest.json"
    write_manifest(manifest, run_id=root.name, target_snapshot=SNAPSHOT, target_root=root, indexes=[])
    producer = unit_context(root, "acceptance.publish_handoff", target_root=root)
    producer.job.attempt_root = lb_attempt
    def _lb_out_dir(spec, *, instance="default"):
        out = lb_attempt / "out" / spec.name
        out.mkdir(parents=True, exist_ok=True)
        return out
    def _lb_out_file(spec, filename, *, instance="default"):
        return _lb_out_dir(spec, instance=instance) / filename
    producer.unit_root = lb_attempt / "out/language_build_receipts"
    producer.unit_root.mkdir(parents=True, exist_ok=True)
    producer.job.output_dir = _lb_out_dir
    producer.job.output_file = _lb_out_file
    producer.job.open_sqlite_output = _lb_out_file
    producer.job.write_json = lambda spec, filename, payload, *, instance="default": (
        atomic_json(_lb_out_file(spec, filename, instance=instance), payload)
        or _lb_out_file(spec, filename, instance=instance)
    )
    producer.job.input_manifest_path = manifest
    producer.job.input_manifest_sha256 = file_sha256(manifest)
    build_index = _publish_build_index(producer, [receipt])
    language = lb_attempt / "out/language_build_receipts/accepted-receipts.json"
    atomic_json(
        language,
        {
            "schema": "appsec-review/language-build-handoff/2",
            "source_fingerprint": SNAPSHOT,
            "receipts": [receipt],
            "gaps": receipt["gaps"],
        },
    )
    lb_output = {"artifact": reference(root, language), "index_manifest": build_index}
    pins = {
        "job_language_build": finalize_instance(
            "job_language_build",
            lb_attempt,
            {"acceptance.publish_handoff": lb_output},
            status=str(receipt.get("terminal_status", "SUCCEEDED")),
        )
    }
    outputs = {}
    for node in indexing.build_job().units:
        outputs[node.unit_id] = node.handler(unit_context(root, node.unit_id, outputs))
    published = outputs["acceptance.publish_handoff"]
    ai_attempt = root / "jobs/job_artifact_indexing/default/attempt_0001"
    pins["job_artifact_indexing"] = finalize_instance(
        "job_artifact_indexing",
        ai_attempt,
        outputs,
        status=str(published.get("terminal_status", "SUCCEEDED")),
    )
    result = debug._accepted_inputs(
        unit_context(root, "decide.target"), {"max_artifacts": 5, "reader": {"max_input_bytes": 4096}})
    assert result["language_build_handoff_sha256"] == pins["job_language_build"]
    return published, result


@pytest.mark.parametrize("rejected", [False, True], ids=["permitted", "rejected"])
def test_built_gap_receipt_reaches_debug_consumer_only_through_verified_catalog(tmp_path, rejected):
    from appsec_review.jobs.job_language_build.job import apply_target_enforcement
    from appsec_review.jobs.job_project_build.enforcement import enforcement_gaps, scoped_gaps
    from tests.unit.job_artifact_indexing.support import RUN_ID, proven_native_receipt

    root = tmp_path / RUN_ID
    root.mkdir()
    receipt = proven_native_receipt(root)
    receipt["image"]["user"] = "10001:10001"
    reason = "build/app: delivery status is unknown (delivery_fact_unavailable)"
    receipt.update(terminal_status="COMPLETED_WITH_GAPS", gaps=scoped_gaps(
        [reason], "execute.native", receipt["build_unit_id"]))
    if rejected:
        apply_target_enforcement(
            receipt, unit_id="execute.native",
            proof={"status": "unknown", "unresolved_inputs": ["capture_empty"]},
            target_gaps=enforcement_gaps(["capture_empty"], receipt["build_unit_id"]))
        receipt["workspace"] = None
    published, result = _index_and_read_debug(root, receipt)
    assert published["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert any(reason in gap for gap in published["gaps"])
    assert len(result["artifacts"]) == (0 if rejected else 2)
    assert any(reason in gap for gap in result["gaps"])
    if not rejected:
        assert {a["reference"]["sha256"] for a in result["artifacts"]} == {
            a["sha256"] for a in receipt["artifacts"]}
        assert all(a["build_image"] == {"image_id": receipt["image"]["image_id"], "user": "10001:10001"}
                   for a in result["artifacts"])


def _handler(name):
    return next(unit.handler for unit in indexing.build_job().units if unit.unit_id == name)


def test_load_wires_the_verified_receipts_intake_and_manifest_without_mutating_the_inputs(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = [{"build_unit_id": "unit"}]
    verified = [validated_receipt(0)]
    target = [{"target_relative_path": "prebuilt.wasm"}]
    upstream = {"path": "data/indices/manifests/language-build.json", "sha256": "b" * 64}
    accepted = {"source_fingerprint": SNAPSHOT, "receipts": raw, "gaps": [],
                "language_build_handoff_sha256": "a" * 64}
    calls = []
    unit = unit_context(tmp_path, "load.accepted_builds")
    monkeypatch.setattr(indexing, "load_accepted_language_build",
                        lambda root: calls.append(("accepted", root)) or accepted)
    monkeypatch.setattr(indexing, "_accepted_language_manifest",
                        lambda root: calls.append(("manifest", root)) or upstream)
    monkeypatch.setattr(indexing, "_validate_receipts",
                        lambda root, snapshot, receipts:
                        calls.append(("receipts", root, snapshot, receipts)) or (verified, []))
    monkeypatch.setattr(indexing, "_target_artifacts",
                        lambda context: calls.append(("intake", context)) or (target, [], "c" * 64))
    assert _handler(unit.unit_id)(unit) == {
        "receipts": verified, "receipt_count": 1, "target_artifacts": target,
        "target_catalog_handoff_sha256": "c" * 64, "producer_gaps": [],
        "language_build_handoff_sha256": "a" * 64, "upstream_manifest": upstream,
        "terminal_status": "SUCCEEDED",
    }
    assert calls == [("accepted", tmp_path), ("manifest", tmp_path),
                     ("receipts", tmp_path, SNAPSHOT, raw), ("intake", unit)]
    assert raw == [{"build_unit_id": "unit"}] and accepted["gaps"] == []


def _index(name, shard):
    return IndexIdentity(name, INDEX_SCHEMA, "d" * 64, "e" * 64,
                         f"data/indices/{name}/{shard}.sqlite",
                         {"job": "job_artifact_indexing", "unit": "index.catalogs"}, (), shard)


@pytest.mark.parametrize("target", [False, True], ids=["repository-root", "target-root"])
def test_publish_replaces_prior_artifact_shards_keeps_other_indexes_and_binds_the_written_files(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: bool) -> None:
    old_artifacts = _index("artifacts", "old")
    old_build = _index("build", "language-build")
    current = [_index("artifacts", name) for name in ("catalog-new", "members-new", "relations-new")]
    upstream = {"path": "data/indices/manifests/language-build.json", "sha256": "b" * 64}
    loaded = loaded_output([validated_receipt(2)], target_artifacts=[{"target_relative_path": "target.wasm"}],
                           upstream_manifest=upstream, catalog_handoff="c" * 64)
    outputs = {"load.accepted_builds": loaded}
    for name, index in zip(("catalogs", "members", "relationships"), current):
        outputs[f"index.{name}"] = {"indexes": [asdict(index)], "gaps": [], "reused_count": name != "members"}
    unit = unit_context(tmp_path, "acceptance.publish_handoff", outputs,
                        target_root=tmp_path / "source" if target else None)
    calls = []
    manifest_path = tmp_path / "jobs/job_artifact_indexing/default/attempt_0001/out/artifact_index_summary/index-manifest.json"

    def load_manifest(root, path, digest):
        calls.append(("read", root, path, digest))
        return {"indexes": [asdict(old_artifacts), asdict(old_build)]}, None

    def write_manifest(path, **kwargs):
        calls.append(("write", path, kwargs))
        atomic_json(path, {"schema": "appsec-review/index-manifest/1"})

    monkeypatch.setattr(indexing, "load_verified_manifest", load_manifest)
    monkeypatch.setattr(indexing, "write_manifest", write_manifest)
    result = _handler(unit.unit_id)(unit)
    assert calls[0] == ("read", tmp_path, tmp_path / upstream["path"], "b" * 64)
    assert calls[1] == ("write", manifest_path, {
        "run_id": tmp_path.name, "target_snapshot": SNAPSHOT,
        "target_root": tmp_path / "source" if target else tmp_path,
        "indexes": [old_build, *current], "upstream_manifests": (upstream,),
    })
    assert calls[2] == ("read", tmp_path, manifest_path, result["index_manifest"]["sha256"])
    assert len(calls) == 3
    document = json.loads((tmp_path / result["artifact"]["path"]).read_bytes())
    assert document == {
        "schema": indexing.SCHEMA, "source_fingerprint": SNAPSHOT,
        "language_build_handoff_sha256": "f" * 64, "target_catalog_handoff_sha256": "c" * 64,
        "target_artifacts": [{"target_relative_path": "target.wasm"}],
        "artifact_shard_count": 3, "reused_shard_count": 2, "artifact_count": 4,
        "gaps": [], "index_manifest": result["index_manifest"],
    }
    assert result["item_count"] == 3 and result["terminal_status"] == "SUCCEEDED" and result["gaps"] == []
    job = indexing.build_job()
    assert job.output_validators == () and job.result_transform is None
    assert job.finalize_result(unit.job, result) is result
