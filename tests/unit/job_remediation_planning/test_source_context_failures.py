"""T-5169/T-5170: real planning readers/publication with inert source and an external Infer double."""
from dataclasses import replace
import json

import pytest

from appsec_review.inference import ModelResult
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_language_build.native import _row
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds, COMPILE_DATABASE_SCHEMA, MissingBuild
from appsec_review.jobs.job_remediation_planning import build_job
from appsec_review.runtime.artifacts import unlink_job_current_symlinks
from appsec_review.storage import atomic_json
from tests import remediation_support as support
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.job_remediation_planning.test_coverage_edges import _ctx, _seed_planning, _write

BUILD = "job_language_build"
SOURCE = "native/src/parse.c"
MISSING_BUILD = f"run_owned_source_unavailable:{SOURCE}:no_native_build"
SOURCE_GAP = "source_location_unavailable:evrel-missing"


def _publish_build(env):
    manifest = _write(env.root, "workspace-manifest.json", {"files": env.manifest})
    commands = _write(env.root, "compile-commands.json", {
        "schema": COMPILE_DATABASE_SCHEMA,
        "rows": [_row("clang", "compiler", ["/usr/bin/clang", "-c", f"/workspace/{SOURCE}"],
                      env.workspace, ".", "inert-planning-fixture")],
    })
    receipt_set = _write(env.root, "language-build.json", {
        "schema": "appsec-review/language-build-handoff/2",
        "receipts": [{
            "family": "native", "build_unit_id": "build-unit-fixture", "build_system": "cmake",
            "root": ".", "fingerprint": "a" * 64, "terminal_status": "SUCCEEDED",
            "build_outcome": "built", "workspace": env.workspace.relative_to(env.root).as_posix(),
            "workspace_manifest": manifest, "protected_compile_commands": commands,
            "image": {"image_tag": "inert:fixture", "image_id": "sha256:" + "b" * 64, "user": "1:1"},
            "artifacts": [],
        }],
    })
    path = env.root / "data" / "jobs" / BUILD / "attempts" / "attempt_0001" / "handoff.json"
    reference = write_fixture_handoff(env.root, path, {
        "job_id": BUILD,
        "attempt_id": "attempt_0001",
        "outputs": {"acceptance.publish_handoff": {"artifact": receipt_set}},
    })
    return reference, receipt_set


def _context(env, job):
    attempt = env.root / "jobs" / job.job_id / "default" / "attempt_0001"
    attempt.mkdir(parents=True, exist_ok=True)
    return replace(
        _ctx(env.root, support.planning_settings()),
        attempt_id="attempt_0001",
        attempt_root=attempt,
        metadata_root=attempt,
        produces=job.produces,
        consumes=job.consumes,
    )


def _published(env, result):
    assert not result["failed_units"] and not result["skipped_units"], result
    published = result["outputs"]["acceptance.publish_handoff"]
    summary = read_bound_json(env.root, published["artifact"])
    assert summary["gaps"] == published["gaps"]
    assert published["item_count"] == len(summary["items"]) == 1
    return published, summary, summary["items"][0]


@pytest.mark.parametrize("available", [False, True], ids=["absent", "available-unsupplied"])
def test_optional_build_without_admitted_pin_publishes_gap_not_contract_violation(
        tmp_path, monkeypatch, available):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=1)
    if available:
        _publish_build(env)
        unlink_job_current_symlinks(env.root, BUILD)
        (env.root / "data" / "jobs" / BUILD / "latest.json").unlink(missing_ok=True)
    writer = support.Writer()
    job = build_job(infer=writer, core_factory=lambda *_: env.core, repository_root=support.ROOT)
    result = job.execute(_context(env, job))
    published, summary, row = _published(env, result)
    assert published["terminal_status"] == result["status"] == "COMPLETED_WITH_GAPS"
    assert row["status"] == "manual_design_required"
    assert row["gap_ids"] == [MISSING_BUILD, "remediation_planning:claim-1:manual_design_required"]
    assert summary["gaps"] == sorted(row["gap_ids"])
    plan = read_bound_json(env.root, row["plan"])
    context = read_bound_json(env.root, plan["provenance"]["source_context"])
    assert context["files"] == [] and context["gaps"] == plan["gaps"] == [MISSING_BUILD]
    assert plan["patch"] is None and plan["assurance"]["runtime_verified"] is False
    assert len(writer.requests) == 1
    assert writer.requests[0].task_input["task"]["source_files"] == []


def test_supplied_optional_build_uses_real_verified_source_and_records_read(tmp_path, monkeypatch):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=1)
    _publish_build(env)
    before = env.src_file.read_bytes()
    writer = support.Writer(retrieve=True)
    job = build_job(infer=writer, core_factory=lambda *_: env.core, repository_root=support.ROOT)
    result = job.execute(_context(env, job))
    published, summary, row = _published(env, result)
    assert published["terminal_status"] == result["status"] == "SUCCEEDED"
    assert row["status"] == "proposal_generated" and summary["gaps"] == row["gap_ids"] == []
    plan = read_bound_json(env.root, row["plan"])
    source = read_bound_json(env.root, plan["provenance"]["source_context"])["files"][0]
    assert source["path"] == SOURCE and source["sha256"] == env.src_sha
    assert source["text"].encode() == before and source["build"]["build_unit_id"] == "build-unit-fixture"
    assert source["relation_id"] == "evrel-1" and source["entity_id"] == "entity-1"
    assert read_bound_json(env.root, plan["patch"])["files"][0]["before_sha256"] == env.src_sha
    assert env.src_file.read_bytes() == before
    assert len(writer.requests) == 2 and writer.requests[1].transcript


@pytest.mark.parametrize("defect,message", [
    ("receipt-bytes", "artifact identity changed"),
    ("bad-schema", "schema is unsupported"),
    ("source-bytes", "accepted source bytes changed"),
])
def test_optional_does_not_hide_denied_foreign_or_tampered_builds(
        tmp_path, monkeypatch, defect, message):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=1)
    _reference, receipt_set = _publish_build(env)
    writer = support.Writer()
    job = build_job(infer=writer, core_factory=lambda *_: env.core, repository_root=support.ROOT)
    context = _context(env, job)
    if defect == "receipt-bytes":
        path = env.root / receipt_set["path"]
        path.write_bytes(path.read_bytes() + b"\n")
    elif defect == "bad-schema":
        path = env.root / receipt_set["path"]
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["schema"] = "wrong/1"
        atomic_json(path, doc)
        new_ref = artifact_ref(env.root, path)
        res_path = env.root / "jobs" / BUILD / "default" / "attempt_0001" / "result.json"
        res_doc = json.loads(res_path.read_text(encoding="utf-8"))
        res_doc["outputs"]["acceptance.publish_handoff"]["artifact"] = new_ref
        atomic_json(res_path, res_doc)
    else:
        env.src_file.write_bytes(b"changed source;\n")
    result = job.execute(context)
    assert result["failed_units"] == ["assess.propose"]
    assert result["skipped_units"] == ["acceptance.publish_handoff"]
    assert message in result["units"]["assess.propose"]["error"]["message"]
    assert "acceptance.publish_handoff" not in result["outputs"]
    assert writer.requests == []


def test_required_build_reader_still_records_missing_input_violation(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    with pytest.raises(ValueError, match="accepted job_language_build handoff is required"):
        load_accepted_language_build(run_dir)
    with pytest.raises(MissingBuild):
        _ = AcceptedBuilds(run_dir).accepted


@pytest.mark.parametrize("outcome", ["invalid-output", "timeout", "invalid-patch", "proposal"])
def test_source_gaps_survive_writer_and_patch_failures_into_published_summary(tmp_path, monkeypatch, outcome):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=1)
    _publish_build(env)
    before = env.src_file.read_bytes()
    relations = [{"relation_id": "evrel-missing", "entity_id": "entity-missing"},
                 {"relation_id": "evrel-1", "entity_id": "entity-1"}]
    env.review_doc["packages"][0]["direct_evidence"] = [row["relation_id"] for row in relations]
    env.review_doc["inputs"]["projection"] = _write(
        env.root, "gapped-projection.json", {"relations": {"claim-1": relations}})
    find = env.core.find
    monkeypatch.setattr(env.core, "find", lambda *, identity, limit:
                        {"results": []} if identity == "entity-missing" else find(identity=identity, limit=limit))
    requests = []
    writer = support.Writer()

    def infer(request, *, timeout_seconds):
        requests.append(request)
        if outcome == "invalid-output":
            return ModelResult({"action": "final", "result": {}})
        if outcome == "timeout":
            raise TimeoutError("sensitive provider diagnostics must not be published")
        if outcome == "invalid-patch":
            patch = support.patch(SOURCE, env.src_sha, start=0)
            return ModelResult({"action": "final", "result": support.answer(["evrel-1"], patch)})
        return writer(request, timeout_seconds=timeout_seconds)

    job = build_job(infer=infer, core_factory=lambda *_: env.core, repository_root=support.ROOT)
    context = _context(env, job)
    result = job.execute(context)
    published, summary, row = _published(env, result)
    assert published["terminal_status"] == result["status"] == "COMPLETED_WITH_GAPS"
    expected_gaps = [SOURCE_GAP]
    if outcome == "proposal":
        assert row["status"] == "proposal_generated"
        plan = read_bound_json(env.root, row["plan"])
        assert plan["gaps"] == [SOURCE_GAP] and plan["assurance"]["runtime_verified"] is False
        assert read_bound_json(env.root, plan["patch"])["files"][0]["before_sha256"] == env.src_sha
    else:
        expected_gaps.append("remediation_planning:claim-1:insufficient_evidence")
        assert row["status"] == "insufficient_evidence" and row["plan"] is None
        prefix = {"invalid-output": "invalid_output:", "timeout": "model_failure:TimeoutError",
                  "invalid-patch": "invalid_patch:"}[outcome]
        assert row["reason"].startswith(prefix) and len(row["reason"]) <= 200
        assert "sensitive provider diagnostics" not in row["reason"]
        assert not list(context.attempt_root.rglob("patch.json"))
    assert row["gap_ids"] == expected_gaps and summary["gaps"] == sorted(expected_gaps)
    assert len(requests) == 1
    task = requests[0].task_input["task"]
    assert task["source_gaps"] == [SOURCE_GAP] and task["accepted_evidence"] == relations
    assert task["source_files"][0]["sha256"] == env.src_sha
    source_path, = context.attempt_root.rglob("source-context.json")
    source_context = json.loads(source_path.read_text())
    assert source_context["gaps"] == [SOURCE_GAP] and source_context["relations"] == relations
    assert source_context["finding"] == row["finding"]
    receipt_path, = context.attempt_root.rglob("writer-receipt.json")
    receipt = json.loads(receipt_path.read_text())
    assert receipt["status"] == ("failed" if outcome in {"invalid-output", "timeout"} else "answered")
    if outcome in {"invalid-output", "timeout"}:
        assert receipt["reason"] == row["reason"]
    assert env.src_file.read_bytes() == before
