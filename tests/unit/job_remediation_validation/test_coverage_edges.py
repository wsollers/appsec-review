from __future__ import annotations

import copy
from dataclasses import replace
import errno
import hashlib
import json
from pathlib import Path
import shutil
import threading
from types import SimpleNamespace

import pytest

from appsec_review.config.loader import JobConfig, StepConfig, TaskConfig
from appsec_review.config.remediation import RemediationValidationSettings
from appsec_review.indexing.store import AcceptedHandoff
from appsec_review.inference import ModelResult
from appsec_review.jobs import accepted_review
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.completion_contracts import (
    REMEDIATION_PLANNING_HANDOFF_SCHEMA,
    REMEDIATION_PLANNING_JOB,
    REMEDIATION_VALIDATION_JOB,
    RemediationValidationStatus as Status,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import buildctx
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds, CompileCommand, Located
from appsec_review.jobs.job_remediation_planning import build_job as build_planning_job
from appsec_review.jobs.job_remediation_planning import inputs as planning_inputs, job as planning_job
from appsec_review.jobs.job_remediation_validation import (
    build_job,
    inputs as validation_inputs,
    job as validation_job,
    workspace as validation_workspace,
)
from appsec_review.jobs.job_remediation_validation.workspace import WorkspaceLimit, cleanup, manifest, materialize
from appsec_review.observability import EventLog
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import JobContext
from appsec_review.storage import atomic_json
from tests import remediation_support as support
from tests.issue_stream_support import GOES_ON, STAYS, claim_id, claim_ids, every_case, publish_vetted
from tests.poc_support import relay_unit


def _write(root: Path, rel: str, doc: object) -> dict[str, str]:
    path = root / "data" / "seed" / rel
    atomic_json(path, doc)
    return artifact_ref(root, path)


def _job_ctx(
    root: Path,
    job_id: str,
    name: str,
    topology: dict[str, tuple[str, ...]],
    settings: dict,
    attempt_name: str = "att-1",
    steps: dict | None = None,
) -> JobContext:
    step_map = steps if steps is not None else {
        step: StepConfig(step, 1, {}, {tasks[0]: TaskConfig(tasks[0], 1, {})})
        for step, tasks in topology.items()
    }
    cfg = JobConfig(job_id, name, 1, None, settings, step_map)
    attempt = root / "data" / "jobs" / job_id / "attempts" / attempt_name
    attempt.mkdir(parents=True, exist_ok=True)
    return JobContext(
        run_id=root.name,
        attempt_id=attempt_name,
        trigger="test",
        repository_root=support.ROOT,
        run_root=root,
        attempt_root=attempt,
        metadata_root=attempt,
        orchestration={},
        config=cfg,
        events=EventLog(attempt / "events.jsonl"),
    )


def _plan_ctx(root: Path, settings: dict, attempt_name: str = "att-plan") -> JobContext:
    return _job_ctx(root, planning_job.JOB_ID, "remediation_planning", planning_job.TOPOLOGY, settings, attempt_name)


def _val_ctx(root: Path, settings: dict, attempt_name: str = "att-val", steps: dict | None = None) -> JobContext:
    return _job_ctx(
        root,
        REMEDIATION_VALIDATION_JOB,
        "remediation_validation",
        validation_job.TOPOLOGY,
        settings,
        attempt_name,
        steps=steps,
    )


def _seed_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    candidate_count: int = 1,
    extra_files: dict[str, str] | None = None,
    plan_infer=None,
    plan_settings: dict | None = None,
    builds_fn=None,
    primary_path: str = "native/src/parse.c",
    extra_entity_path: str | None = None,
) -> SimpleNamespace:
    root = tmp_path / "run-val"
    ws = root / "data" / "workspace"
    src_file = ws / primary_path
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_text = "void p(char *s) {\n  char b[8];\n  strcpy(b, s);\n}\n"
    src_file.write_text(src_text, encoding="utf-8")
    ws_manifest = {primary_path: hashlib.sha256(src_file.read_bytes()).hexdigest()}
    file_hashes = dict(ws_manifest)
    for rel, content in (extra_files or {}).items():
        fpath = ws / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
        sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
        ws_manifest[rel] = sha
        file_hashes[rel] = sha

    builds = builds_fn(root, ws, ws_manifest) if builds_fn else support.builds_for(root, ws, ws_manifest)

    relations_by_claim: dict[str, list[dict]] = {}
    packages: list[dict] = []
    confirmed_ids: list[str] = []
    entity_files: dict[str, tuple[str, str]] = {}
    for idx in range(candidate_count):
        cid = f"claim-{idx + 1}"
        fid = f"finding-{idx + 1}"
        rel_id = f"evrel-{idx + 1}"
        ent_id = f"entity-{idx + 1}"
        confirmed_ids.append(fid)
        rels = [{"relation_id": rel_id, "entity_id": ent_id}]
        entity_files[ent_id] = (primary_path, file_hashes[primary_path])
        d_ev = [rel_id]
        if extra_entity_path is not None and idx == 0:
            rel2 = f"evrel-extra-{idx + 1}"
            ent2 = f"entity-extra-{idx + 1}"
            rels.append({"relation_id": rel2, "entity_id": ent2})
            entity_files[ent2] = (extra_entity_path, file_hashes[extra_entity_path])
            d_ev.append(rel2)
        relations_by_claim[cid] = rels
        packages.append(
            {
                "claim_id": cid,
                "finding_package_id": fid,
                "sha256": f"{idx + 1}" * 64,
                "adjudication_id": f"adj-{idx + 1}",
                "state": "confirmed",
                "title": f"Buffer copy {idx + 1}",
                "direct_evidence": d_ev,
            }
        )

    projection_ref = _write(root, "projection.json", {"relations": relations_by_claim})
    scope_manifest_ref = _write(root, "scope-manifest.json", {"run_id": root.name})
    scope_ref = _write(
        root,
        "scope.json",
        {"manifest_path": scope_manifest_ref["path"], "manifest_sha256": scope_manifest_ref["sha256"]},
    )
    job_handoff_ref = _write(
        root,
        "job-handoff.json",
        {"outputs": {"scope.accept_manifest": {"artifact": scope_ref}}},
    )
    review_handoff_ref = _write(root, "review-handoff.json", {"run_id": root.name})
    binding_ref = _write(root, "bound-item.json", {"ok": True})

    review_doc = {
        "run_id": root.name,
        "partition": {"confirmed": confirmed_ids, "supported": []},
        "packages": packages,
        "inputs": {
            "projection": projection_ref,
            "job_handoff": job_handoff_ref,
            "review_handoff": review_handoff_ref,
        },
        "bindings": [binding_ref],
    }
    publish_vetted(root, packages)

    monkeypatch.setattr(
        accepted_review,
        "load_accepted_review",
        lambda *_args, **_kwargs: SimpleNamespace(document=copy.deepcopy(review_doc)),
    )

    class FakeCore:
        def find(self, *, identity: str, limit: int = 1) -> dict:
            path, sha = entity_files[identity]
            return {"results": [{"entity_id": identity, "location": {"path": path, "file_sha256": sha}}]}

    core = FakeCore()
    p_job = build_planning_job(
        infer=plan_infer or support.Writer(),
        builds_factory=lambda _r: builds,
        core_factory=lambda _r, _rev: core,
        repository_root=support.ROOT,
    )
    p_res = p_job.execute(_plan_ctx(root, plan_settings or support.planning_settings()))
    assert not p_res["failed_units"], p_res
    pub_out = p_res["outputs"]["acceptance.publish_handoff"]
    handoff_doc = {
        "job_id": REMEDIATION_PLANNING_JOB,
        "outputs": {"acceptance.publish_handoff": pub_out},
    }
    handoff_ref = _write(root, "planning-handoff.json", handoff_doc)
    accepted_box = [AcceptedHandoff(REMEDIATION_PLANNING_JOB, handoff_doc, handoff_ref["sha256"], handoff_ref["path"])]
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda _r, _j: accepted_box[0])

    return SimpleNamespace(
        root=root,
        workspace=ws,
        src_file=src_file,
        manifest=ws_manifest,
        file_hashes=file_hashes,
        builds=builds,
        review_doc=review_doc,
        entity_files=entity_files,
        core=core,
        handoff_doc=handoff_doc,
        handoff_ref=handoff_ref,
        accepted_box=accepted_box,
        pub_out=pub_out,
    )


def test_workspace_materialize_manifest_and_cleanup_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_root = tmp_path / "run-ws"
    ws = run_root / "data" / "ws"
    f1 = ws / "sub" / "a.c"
    f1.parent.mkdir(parents=True)
    f1.write_bytes(b"int x = 1;\n")
    sha1 = hashlib.sha256(f1.read_bytes()).hexdigest()
    cmd = CompileCommand(("/usr/bin/clang", "-c", "sub/a.c"), "sub/a.c", "c", ".", "exact")
    unit = relay_unit(ws, {"sub/a.c": sha1}, compile_command=cmd, objects=())
    b = support.bounds()

    # Outside run_root refused
    outside_unit = replace(unit, workspace=tmp_path / "outside")
    with pytest.raises(IntegrityError, match="not run-owned"):
        materialize(outside_unit, run_root / "dest", b, run_root=run_root)

    # max_workspace_files exceeded
    with pytest.raises(WorkspaceLimit, match="workspace_file_bound_reached"):
        materialize(unit, run_root / "dest-f", replace(b, max_workspace_files=0), run_root=run_root)

    # Existing destination refused
    existing = run_root / "existing"
    existing.mkdir(parents=True)
    with pytest.raises(IntegrityError, match="already exists"):
        materialize(unit, existing, b, run_root=run_root)

    # The disk has less free space than the accepted files need
    with monkeypatch.context() as full_disk:
        full_disk.setattr(buildctx.shutil, "disk_usage", lambda _path: SimpleNamespace(free=2))
        with pytest.raises(WorkspaceLimit, match="has 11 bytes, 2 bytes are free"):
            materialize(unit, run_root / "dest-b", b, run_root=run_root)

    # Tampered workspace bytes refused
    bad_unit = replace(unit, workspace_manifest={"sub/a.c": "0" * 64})
    with pytest.raises(IntegrityError, match="accepted build workspace file changed after acceptance"):
        materialize(bad_unit, run_root / "dest-bad", b, run_root=run_root)

    # Clean materialize + manifest + empty manifest
    dest = run_root / "attempts" / "0" / "scratch"
    materialize(unit, dest / "baseline", b, run_root=run_root)
    assert manifest(dest / "baseline", b) == {"sub/a.c": sha1}
    empty_unit = replace(unit, workspace_manifest={})
    materialize(empty_unit, dest / "empty", b, run_root=run_root)
    assert manifest(dest / "empty", b) == {}

    # manifest file bound & symlink check
    with pytest.raises(WorkspaceLimit, match="scratch_workspace_bound_reached"):
        manifest(dest / "baseline", replace(b, max_workspace_files=0))

    sym = dest / "baseline" / "link.c"
    sym.symlink_to(f1)
    with pytest.raises(IntegrityError, match="unexpected symlink"):
        manifest(dest / "baseline", b)
    sym.unlink()

    # cleanup path guards, missing dir, OSError handling, and clean removal
    with pytest.raises(IntegrityError, match="not a named attempt-owned remediation scratch directory"):
        cleanup(tmp_path / "scratch", run_root)
    with pytest.raises(IntegrityError, match="not a named attempt-owned remediation scratch directory"):
        cleanup(run_root / "not-scratch", run_root)

    missing_scratch = run_root / "attempts" / "99" / "scratch"
    rec_missing = cleanup(missing_scratch, run_root)
    assert rec_missing == {"workspace": "attempts/99/scratch", "created": False, "removed": True, "error": None}

    monkeypatch.setattr(shutil, "rmtree", lambda _p: (_ for _ in ()).throw(OSError("busy")))
    rec_err = cleanup(dest, run_root)
    assert rec_err["created"] is True and rec_err["removed"] is False and "OSError:busy" in rec_err["error"]
    monkeypatch.undo()

    rec_ok = cleanup(dest, run_root)
    assert rec_ok == {"workspace": "attempts/0/scratch", "created": True, "removed": True, "error": None}
    assert not dest.exists()


def test_only_plans_for_issues_of_the_filtered_stream_are_validated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    accepted = every_case(tmp_path / "run")
    root = accepted.publish()
    upstream = {"review_handoff": _write(root, "review.json", {}), "poc_handoff": None}
    review = {**accepted.verified(), "inputs": upstream}
    monkeypatch.setattr(validation_inputs, "merge_promoted_club_review", lambda _root, document: document)
    schemas = SchemaSet(support.ROOT / validation_job.SCHEMA_ROOT)

    def validated(findings: list[dict]) -> list[str]:
        summary = {"schema": "appsec-review/remediation-planning/1", "run_id": root.name, "upstream": upstream,
                   "gaps": [], "items": [{"finding": planning_inputs.binding(item), "status": "capped", "plan": None,
                                          "reason": "not planned", "gap_ids": []} for item in findings]}
        handoff = {"job_id": REMEDIATION_PLANNING_JOB, "outputs": {"acceptance.publish_handoff": {
            "schema": REMEDIATION_PLANNING_HANDOFF_SCHEMA, "artifact": _write(root, "planning.json", summary),
            "item_count": len(findings), "gaps": []}}}
        ref = _write(root, "handoff.json", handoff)
        monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: AcceptedHandoff(
            REMEDIATION_PLANNING_JOB, handoff, ref["sha256"], ref["path"]))
        return [row["finding"]["claim_id"] for row in validation_inputs.load_planning(root, review, schemas)[1]["items"]]

    planned = planning_inputs.confirmed_findings(root, review)
    assert sorted(validated(planned)) == claim_ids(GOES_ON)
    for name in STAYS:
        left_out = next(item for item in review["packages"] if item["claim_id"] == claim_id(name))
        with pytest.raises(IntegrityError, match="inexact candidate accounting"):
            validated([*planned, left_out])


def test_inputs_load_planning_validation_and_mismatch_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _seed_env(tmp_path, monkeypatch, candidate_count=2, plan_settings=support.planning_settings(max_candidates=1))
    schemas = SchemaSet(support.ROOT / planning_job.SCHEMA_ROOT)
    review = planning_job.load_review(env.root, support.ROOT, support.bounds())

    # Clean load_planning with 1 proposal_generated + 1 capped (plan is None)
    ref, summary = validation_inputs.load_planning(env.root, review, schemas)
    assert ref == env.handoff_ref and len(summary["items"]) == 2

    # ValueError from accepted_handoff -> IntegrityError
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: (_ for _ in ()).throw(ValueError("bad pin")))
    with pytest.raises(IntegrityError, match="cannot be verified"):
        validation_inputs.load_planning(env.root, review, schemas)

    # None from accepted_handoff -> IntegrityError
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: None)
    with pytest.raises(IntegrityError, match="is required"):
        validation_inputs.load_planning(env.root, review, schemas)

    # Wrong job_id
    bad_job = AcceptedHandoff(REMEDIATION_PLANNING_JOB, {**env.handoff_doc, "job_id": "other"}, "a" * 64, "p")
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: bad_job)
    with pytest.raises(IntegrityError, match="belongs to another job"):
        validation_inputs.load_planning(env.root, review, schemas)

    # Bad output schema
    bad_out = AcceptedHandoff(
        REMEDIATION_PLANNING_JOB,
        {"job_id": REMEDIATION_PLANNING_JOB, "outputs": {"acceptance.publish_handoff": {"schema": "wrong"}}},
        "a" * 64,
        "p",
    )
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: bad_out)
    with pytest.raises(IntegrityError, match="publication schema is unsupported"):
        validation_inputs.load_planning(env.root, review, schemas)

    # Schema mismatch in summary
    bad_sum_ref = _write(env.root, "bad-sum.json", {"schema": "wrong"})
    bad_sum_acc = AcceptedHandoff(
        REMEDIATION_PLANNING_JOB,
        {
            "job_id": REMEDIATION_PLANNING_JOB,
            "outputs": {"acceptance.publish_handoff": {**env.pub_out, "artifact": bad_sum_ref}},
        },
        "a" * 64,
        "p",
    )
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: bad_sum_acc)
    with pytest.raises(IntegrityError, match="summary schema mismatch"):
        validation_inputs.load_planning(env.root, review, schemas)

    # Cross-review mixing / item_count mismatch
    mismatch_acc = AcceptedHandoff(
        REMEDIATION_PLANNING_JOB,
        {
            "job_id": REMEDIATION_PLANNING_JOB,
            "outputs": {"acceptance.publish_handoff": {**env.pub_out, "item_count": 99}},
        },
        "a" * 64,
        "p",
    )
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: mismatch_acc)
    with pytest.raises(IntegrityError, match="cross-review mixing"):
        validation_inputs.load_planning(env.root, review, schemas)

    # proposal_generated with plan=None (bypass schema check via stub SchemaSet)
    no_plan_sum = copy.deepcopy(summary)
    no_plan_sum["items"][0]["plan"] = None
    no_plan_ref = _write(env.root, "no-plan-sum.json", no_plan_sum)
    no_plan_acc = AcceptedHandoff(
        REMEDIATION_PLANNING_JOB,
        {
            "job_id": REMEDIATION_PLANNING_JOB,
            "outputs": {"acceptance.publish_handoff": {**env.pub_out, "artifact": no_plan_ref}},
        },
        "a" * 64,
        "p",
    )
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: no_plan_acc)
    stub_schemas = SimpleNamespace(errors=lambda *_: [], validate=lambda *_: None)
    with pytest.raises(IntegrityError, match="proposal has no plan"):
        validation_inputs.load_planning(env.root, review, stub_schemas)

    # Outcome status disagrees with plan status
    disagree_sum = copy.deepcopy(summary)
    disagree_sum["items"][0]["reason"] = "changed reason"
    disagree_ref = _write(env.root, "disagree-sum.json", disagree_sum)
    disagree_acc = AcceptedHandoff(
        REMEDIATION_PLANNING_JOB,
        {
            "job_id": REMEDIATION_PLANNING_JOB,
            "outputs": {"acceptance.publish_handoff": {**env.pub_out, "artifact": disagree_ref}},
        },
        "a" * 64,
        "p",
    )
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda *_a: disagree_acc)
    with pytest.raises(IntegrityError, match="outcome disagrees with its plan"):
        validation_inputs.load_planning(env.root, review, stub_schemas)


def test_semantic_answer_and_job_happy_empty_and_capped_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = RemediationValidationSettings.from_mapping(support.validation_settings())

    with pytest.raises(ValueError, match="supported, contradicted or unresolved"):
        validation_job.semantic_answer(
            {"decision": "maybe", "reason": "r", "evidence_ids": ["e1"], "residual_concerns": []},
            cfg,
            {"e1"},
        )
    with pytest.raises(ValueError, match="cites evidence outside"):
        validation_job.semantic_answer(
            {"decision": "supported", "reason": "r", "evidence_ids": ["e2"], "residual_concerns": []},
            cfg,
            {"e1"},
        )
    ok_sem = validation_job.semantic_answer(
        {"decision": "supported", "reason": "ok", "evidence_ids": ["e1"], "residual_concerns": ["none"]},
        cfg,
        {"e1"},
    )
    assert ok_sem["decision"] == "supported"

    # Topology check in _validate
    env = _seed_env(tmp_path, monkeypatch, candidate_count=1)
    with pytest.raises(ValueError, match="topology does not match"):
        validation_job._validate(_val_ctx(env.root, support.validation_settings(), steps={}), None)

    # Clean BUILD_CHECKED -> SUCCEEDED (with repository_root=None)
    exec_ok = support.Executor(codes=(0, 0))
    job_ok = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: exec_ok,
        builds_factory=lambda _r: env.builds,
        repository_root=None,
    )
    ctx_ok = _val_ctx(env.root, support.validation_settings(), "att-ok")
    for validator in job_ok.input_validators:
        validator(ctx_ok, None)
    res_ok = job_ok.execute(ctx_ok)
    assert not res_ok["failed_units"], res_ok
    pub_ok = res_ok["outputs"]["acceptance.publish_handoff"]
    assert pub_ok["terminal_status"] == "SUCCEEDED"
    assert pub_ok["gaps"] == []
    val_summary = read_bound_json(env.root, pub_ok["artifact"])
    assert val_summary["items"][0]["status"] == Status.BUILD_CHECKED.value
    validation = read_bound_json(env.root, val_summary["items"][0]["validation"])
    static = read_bound_json(env.root, validation["checks"]["static_checks"]["artifact"])["static_patch_validation"]
    assert static["validation_tier"] == "static_checked"
    assert static["syntax_valid"] is None
    assert static["runtime_verified"] is False
    assert static["limitations"]
    assert "dominating_guard_verified" not in static

    # Empty confirmed findings -> SKIPPED_NA
    env_empty = _seed_env(tmp_path / "empty", monkeypatch, candidate_count=0)
    job_empty = build_job(
        infer=support.Writer(),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_empty.builds,
    )
    res_empty = job_empty.execute(_val_ctx(env_empty.root, support.validation_settings(), "att-empty"))
    assert res_empty["outputs"]["acceptance.publish_handoff"]["terminal_status"] == "SKIPPED_NA"

    # Capped validation candidate + no_patch_proposal + manual_design_required (patch=None)
    def manual_writer(request, *, timeout_seconds):
        rel = request.task_input["task"]["accepted_evidence"][0]["relation_id"]
        return ModelResult(
            {"action": "final", "result": support.answer([rel], None, status="manual_design_required")},
            input_tokens=5,
            output_tokens=5,
        )

    env_multi = _seed_env(
        tmp_path / "multi",
        monkeypatch,
        candidate_count=3,
        plan_infer=manual_writer,
        plan_settings=support.planning_settings(max_candidates=1),
    )
    job_multi = build_job(
        infer=support.Writer(),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_multi.builds,
    )
    res_multi = job_multi.execute(_val_ctx(env_multi.root, support.validation_settings(max_candidates=2), "att-multi"))
    pub_multi = res_multi["outputs"]["acceptance.publish_handoff"]
    assert pub_multi["terminal_status"] == "COMPLETED_WITH_GAPS"
    items_multi = read_bound_json(env_multi.root, pub_multi["artifact"])["items"]
    assert items_multi[0]["reason"] == "proposal_requires_manual_design"
    assert items_multi[1]["reason"].startswith("no_patch_proposal:")
    assert items_multi[2]["reason"] == "validation_candidate_bound_reached"


def test_validate_patch_semantic_adapter_and_integrity_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Semantic decisions: None (invalid output), contradicted, unresolved, and adapters=[] (static_checked)
    env = _seed_env(tmp_path / "sem", monkeypatch, candidate_count=1)
    for idx, (writer, adapters, expected_status, expected_reason) in enumerate(
        [
            (support.Writer(invalid=True), ["native_syntax"], Status.INCONCLUSIVE.value, "independent_semantic_review_unavailable"),
            (support.Writer(semantic="contradicted"), ["native_syntax"], Status.REJECTED.value, "analyst_assessed_contradicted"),
            (support.Writer(semantic="unresolved"), ["native_syntax"], Status.INCONCLUSIVE.value, "analyst_assessed_unresolved"),
            (support.Writer(semantic="supported"), [], Status.STATIC_CHECKED.value, "selected_static_checks_only"),
        ]
    ):
        job = build_job(
            infer=writer,
            executor_factory=lambda _u, _p: support.Executor(),
            builds_factory=lambda _r: env.builds,
        )
        res = job.execute(_val_ctx(env.root, support.validation_settings(adapters=adapters), f"att-sem-{idx}"))
        summary = read_bound_json(env.root, res["outputs"]["acceptance.publish_handoff"]["artifact"])
        assert summary["items"][0]["status"] == expected_status
        assert summary["items"][0]["reason"] == expected_reason

    # 2. Compiler outcomes: baseline_failed, patched_failed, unavailable, unsafe, and mutate -> IntegrityError
    for idx, (executor, expected_status, expected_reason) in enumerate(
        [
            (support.Executor(codes=(1, 0)), Status.INCONCLUSIVE.value, "baseline_build_failed"),
            (support.Executor(codes=(0, 1)), Status.REJECTED.value, "patched_build_failed"),
            (support.Executor(unavailable=True), Status.STATIC_CHECKED.value, "build_unavailable_static_checks_only"),
        ]
    ):
        job = build_job(
            infer=support.Writer(semantic="supported"),
            executor_factory=lambda _u, _p, ex=executor: ex,
            builds_factory=lambda _r: env.builds,
        )
        res = job.execute(_val_ctx(env.root, support.validation_settings(), f"att-comp-{idx}"))
        summary = read_bound_json(env.root, res["outputs"]["acceptance.publish_handoff"]["artifact"])
        assert summary["items"][0]["status"] == expected_status
        assert summary["items"][0]["reason"] == expected_reason

    # Unsafe replay command -> accepted_build_replay_unsafe
    def _unsafe_builds_fn(r, ws, man):
        b = AcceptedBuilds(r, loader=lambda _r: {"receipts": []})
        cmd = CompileCommand(("/bin/sh", "-c", "native/src/parse.c"), "native/src/parse.c", "c", ".", "exact")
        b.locate = lambda _n: Located(relay_unit(ws, man, compile_command=cmd, objects=()), "")
        return b

    env_unsafe = _seed_env(tmp_path / "unsafe-cmd", monkeypatch, candidate_count=1, builds_fn=_unsafe_builds_fn)
    res_unsafe_cmd = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_unsafe.builds,
    ).execute(_val_ctx(env_unsafe.root, support.validation_settings(), "att-unsafe-cmd"))
    sum_unsafe = read_bound_json(env_unsafe.root, res_unsafe_cmd["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert sum_unsafe["items"][0]["reason"] == "accepted_build_replay_unsafe"

    # Uncommissioned BuildProfile (image_user="root") -> accepted_build_profile_uncommissioned
    def _root_builds_fn(r, ws, man):
        base_b = support.builds_for(r, ws, man)
        u = base_b.locate("native/src/parse.c").unit
        b = AcceptedBuilds(r, loader=lambda _r: {"receipts": []})
        b.locate = lambda _n: Located(replace(u, image_user="root"), "")
        return b

    env_root = _seed_env(tmp_path / "root-prof", monkeypatch, candidate_count=1, builds_fn=_root_builds_fn)
    res_root = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_root.builds,
    ).execute(_val_ctx(env_root.root, support.validation_settings(), "att-root-prof"))
    sum_root = read_bound_json(env_root.root, res_root["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert sum_root["items"][0]["reason"] == "accepted_build_profile_uncommissioned"

    # Non-exact command basis -> patch_scope_not_covered_by_native_adapter
    def _inexact_builds_fn(r, ws, man):
        base_b = support.builds_for(r, ws, man)
        u = base_b.locate("native/src/parse.c").unit
        b = AcceptedBuilds(r, loader=lambda _r: {"receipts": []})
        b.locate = lambda _n: Located(replace(u, command=replace(u.command, basis="inferred")), "")
        return b

    env_inexact = _seed_env(tmp_path / "inexact", monkeypatch, candidate_count=1, builds_fn=_inexact_builds_fn)
    res_inexact = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_inexact.builds,
    ).execute(_val_ctx(env_inexact.root, support.validation_settings(), "att-inexact"))
    sum_inexact = read_bound_json(env_inexact.root, res_inexact["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert sum_inexact["items"][0]["reason"] == "patch_scope_not_covered_by_native_adapter"

    # Two distinct build units -> multi_build_proposal_requires_manual_validation
    def _multi_builds_fn(r, ws, man):
        b = AcceptedBuilds(r, loader=lambda _r: {"receipts": []})

        def _loc(name):
            cmd = CompileCommand(("/usr/bin/clang", "-c", f"/workspace/{name}"), name, "c", ".", "exact")
            u = relay_unit(ws, man, compile_command=cmd, objects=())
            return Located(replace(u, build_unit_id=f"bu-{name}"), "")

        b.locate = _loc
        return b

    env_multibu = _seed_env(
        tmp_path / "multibu",
        monkeypatch,
        candidate_count=1,
        extra_files={"native/src/other.c": "int y = 0;\n"},
        extra_entity_path="native/src/other.c",
        builds_fn=_multi_builds_fn,
    )
    res_nobuild = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_multibu.builds,
    ).execute(_val_ctx(env_multibu.root, support.validation_settings(), "att-nobuild"))
    sum_nobuild = read_bound_json(env_multibu.root, res_nobuild["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert sum_nobuild["items"][0]["reason"] == "multi_build_proposal_requires_manual_validation"

    # Re-pin env before WorkspaceLimit / mutate / PatchError checks
    monkeypatch.setattr(
        accepted_review,
        "load_accepted_review",
        lambda *_a, **_k: SimpleNamespace(document=copy.deepcopy(env.review_doc)),
    )
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda _r, _j: env.accepted_box[0])

    # Room for one of the two copies only -> the build check is unavailable, the finished review stays
    accepted = env.builds.locate("native/src/parse.c").unit
    size = sum((accepted.workspace / name).stat().st_size for name in accepted.workspace_manifest)

    def filled_meanwhile(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, "No space left on device", "/scratch/patched/parse.c")

    for attempt, module, name, replacement, reason in (
        ("att-wslim", buildctx.shutil, "disk_usage", lambda _path: SimpleNamespace(free=2 * size - 1),
         f"not enough free disk space: the accepted workspace has {size} bytes, 2 copies of it are needed together, "
         f"{2 * size - 1} bytes are free"),
        ("att-filled", validation_job, "materialize", filled_meanwhile,
         "the build workspace could not be copied: OSError: No space left on device"),
    ):
        with monkeypatch.context() as full_disk:
            full_disk.setattr(module, name, replacement)
            res_wslim = build_job(
                infer=support.Writer(semantic="supported"),
                executor_factory=lambda _u, _p: support.Executor(),
                builds_factory=lambda _r: env.builds,
            ).execute(_val_ctx(env.root, support.validation_settings(), attempt))
        sum_wslim = read_bound_json(env.root, res_wslim["outputs"]["acceptance.publish_handoff"]["artifact"])
        refused = sum_wslim["items"][0]
        assert (refused["status"], refused["reason"]) == (
            Status.STATIC_CHECKED.value, "build_unavailable_static_checks_only")
        checks = read_bound_json(env.root, refused["validation"])["checks"]
        assert (checks["build"]["status"], checks["build"]["reason"]) == ("unavailable", reason)
        assert checks["semantic_review"]["status"] == "analyst_supported"

    # Mutating compiler -> IntegrityError
    res_mut = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(mutate=True),
        builds_factory=lambda _r: env.builds,
    ).execute(_val_ctx(env.root, support.validation_settings(), "att-mut"))
    assert "assess.validate" in res_mut["failed_units"]

    # PatchError during apply_exact + merge-conflict static failure + unsafe build file change
    def conflict_writer(request, *, timeout_seconds):
        task = request.task_input["task"]
        rel = task["accepted_evidence"][0]["relation_id"]
        f0 = task["source_files"][0]
        old = "strcpy(b, s);"
        off = f0["text"].encode().index(old.encode())
        p = support.patch(f0["path"], f0["sha256"], old=old, new="<<<<<<< HEAD\n", start=off)
        return ModelResult({"action": "final", "result": support.answer([rel], p)}, input_tokens=5, output_tokens=5)

    env_conf = _seed_env(tmp_path / "conf", monkeypatch, candidate_count=1, plan_infer=conflict_writer)
    res_conf = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_conf.builds,
    ).execute(_val_ctx(env_conf.root, support.validation_settings(), "att-conf"))
    sum_conf = read_bound_json(env_conf.root, res_conf["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert sum_conf["items"][0]["status"] == Status.REJECTED.value
    assert sum_conf["items"][0]["reason"] == "static_patch_policy_failed"

    # PatchError caught when apply_exact raises PatchError
    monkeypatch.setattr(
        accepted_review,
        "load_accepted_review",
        lambda *_a, **_k: SimpleNamespace(document=copy.deepcopy(env.review_doc)),
    )
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda _r, _j: env.accepted_box[0])
    orig_apply = validation_job.apply_exact
    monkeypatch.setattr(
        validation_job,
        "apply_exact",
        lambda *_a, **_k: (_ for _ in ()).throw(validation_job.PatchError("offset mismatch")),
    )
    res_pe = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env.builds,
    ).execute(_val_ctx(env.root, support.validation_settings(), "att-pe"))
    sum_pe = read_bound_json(env.root, res_pe["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert sum_pe["items"][0]["status"] == Status.REJECTED.value
    assert sum_pe["items"][0]["reason"].startswith("patch_rejected:")

    # Undeclared edits during apply_exact -> IntegrityError
    monkeypatch.setattr(
        validation_job,
        "apply_exact",
        lambda p, dest, man, b: (orig_apply(p, dest, man, b), (dest / "extra.txt").write_text("x")),
    )
    res_undecl = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env.builds,
    ).execute(_val_ctx(env.root, support.validation_settings(), "att-undecl"))
    assert "assess.validate" in res_undecl["failed_units"]
    monkeypatch.setattr(validation_job, "apply_exact", orig_apply)

    # Unsafe build configuration change (CMakeLists.txt) -> unsafe_build_configuration_mutation
    def _cmake_builds_fn(r, ws, man):
        b = AcceptedBuilds(r, loader=lambda _r: {"receipts": []})
        cmd = CompileCommand(("/usr/bin/clang", "-c", "/workspace/CMakeLists.txt"), "CMakeLists.txt", "c", ".", "exact")
        b.locate = lambda _n: Located(relay_unit(ws, man, compile_command=cmd, objects=()), "")
        return b

    env_cmake = _seed_env(
        tmp_path / "cmake",
        monkeypatch,
        candidate_count=1,
        primary_path="CMakeLists.txt",
        builds_fn=_cmake_builds_fn,
    )
    res_cmake = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_cmake.builds,
    ).execute(_val_ctx(env_cmake.root, support.validation_settings(), "att-cmake"))
    sum_cmake = read_bound_json(env_cmake.root, res_cmake["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert sum_cmake["items"][0]["reason"] == "unsafe_build_configuration_mutation"

    # Cleanup failure -> IntegrityError
    monkeypatch.setattr(
        validation_job,
        "cleanup",
        lambda _s, _r: {"workspace": "scratch", "created": True, "removed": False, "error": "OSError:busy"},
    )
    res_clean_err = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_cmake.builds,
    ).execute(_val_ctx(env_cmake.root, support.validation_settings(), "att-clean-err"))
    assert "assess.validate" in res_clean_err["failed_units"]
    monkeypatch.setattr(validation_job, "cleanup", cleanup)

    # Publish drift detection (planning_handoff changed between load and publish, and outcomes mismatch)
    v_job = build_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(),
        builds_factory=lambda _r: env_cmake.builds,
    )
    u_by_id = {u.unit_id: u for u in v_job.units}
    ctx_drift = _val_ctx(env_cmake.root, support.validation_settings(), "att-drift")
    from appsec_review.runtime import UnitContext

    u_load_dir = ctx_drift.attempt_root / "steps" / "load" / "verify_inputs"
    u_load_dir.mkdir(parents=True)
    out_load = u_by_id["load.verify_inputs"].handler(
        UnitContext(ctx_drift, "load.verify_inputs", "load", "verify_inputs", u_load_dir, {})
    )
    u_val_dir = ctx_drift.attempt_root / "steps" / "assess" / "validate"
    u_val_dir.mkdir(parents=True)
    out_val = u_by_id["assess.validate"].handler(
        UnitContext(ctx_drift, "assess.validate", "assess", "validate", u_val_dir, {"load.verify_inputs": out_load})
    )

    bad_outcomes = _write(env_cmake.root, "bad-outcomes.json", {"items": []})
    u_pub_dir = ctx_drift.attempt_root / "steps" / "acceptance" / "publish_handoff"
    u_pub_dir.mkdir(parents=True)
    with pytest.raises(IntegrityError, match="do not exactly account"):
        u_by_id["acceptance.publish_handoff"].handler(
            UnitContext(
                ctx_drift,
                "acceptance.publish_handoff",
                "acceptance",
                "publish_handoff",
                u_pub_dir,
                {"load.verify_inputs": out_load, "assess.validate": {**out_val, "artifact": bad_outcomes}},
            )
        )

    env_cmake.accepted_box[0] = AcceptedHandoff(
        REMEDIATION_PLANNING_JOB,
        env_cmake.handoff_doc,
        "f" * 64,
        env_cmake.handoff_ref["path"],
    )
    with pytest.raises(IntegrityError, match="inputs changed during validation"):
        u_by_id["acceptance.publish_handoff"].handler(
            UnitContext(
                ctx_drift,
                "acceptance.publish_handoff",
                "acceptance",
                "publish_handoff",
                u_pub_dir,
                {"load.verify_inputs": out_load, "assess.validate": out_val},
            )
        )


def test_reviewer_task_bounds_accepted_evidence_and_discloses_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "run-val-33"
    ws = root / "data" / "workspace"
    primary_path = "native/src/parse.c"
    src_file = ws / primary_path
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_text = "void p(char *s) {\n  char b[8];\n  strcpy(b, s);\n}\n"
    src_file.write_text(src_text, encoding="utf-8")
    sha = hashlib.sha256(src_file.read_bytes()).hexdigest()
    ws_manifest = {primary_path: sha}
    builds = support.builds_for(root, ws, ws_manifest)

    relations = [{"relation_id": f"evrel-{idx}", "entity_id": f"entity-{idx}"} for idx in range(1, 34)]
    projection_ref = _write(root, "projection.json", {"relations": {"claim-1": relations}})
    scope_manifest_ref = _write(root, "scope-manifest.json", {"run_id": root.name})
    scope_ref = _write(
        root,
        "scope.json",
        {"manifest_path": scope_manifest_ref["path"], "manifest_sha256": scope_manifest_ref["sha256"]},
    )
    job_handoff_ref = _write(
        root,
        "job-handoff.json",
        {"outputs": {"scope.accept_manifest": {"artifact": scope_ref}}},
    )
    review_handoff_ref = _write(root, "review-handoff.json", {"run_id": root.name})
    binding_ref = _write(root, "bound-item.json", {"ok": True})
    review_doc = {
        "run_id": root.name,
        "partition": {"confirmed": ["finding-1"], "supported": []},
        "packages": [
            {
                "claim_id": "claim-1",
                "finding_package_id": "finding-1",
                "sha256": "1" * 64,
                "adjudication_id": "adj-1",
                "state": "confirmed",
                "title": "Command injection with 33 evidence relations",
                "direct_evidence": [row["relation_id"] for row in relations],
            }
        ],
        "inputs": {
            "projection": projection_ref,
            "job_handoff": job_handoff_ref,
            "review_handoff": review_handoff_ref,
        },
        "bindings": [binding_ref],
    }
    publish_vetted(root, review_doc["packages"])
    monkeypatch.setattr(
        accepted_review,
        "load_accepted_review",
        lambda *_a, **_k: SimpleNamespace(document=copy.deepcopy(review_doc)),
    )

    class FakeCore:
        def find(self, *, identity: str, limit: int = 1) -> dict:
            return {"results": [{"entity_id": identity, "location": {"path": primary_path, "file_sha256": sha}}]}

    reviewer_tasks: list[dict] = []
    reviewer_cap_limits: list[dict] = []

    def cite_all_supplied(request, *, timeout_seconds):
        task = request.task_input["task"]
        cites = [row["relation_id"] for row in task["accepted_evidence"]]
        if request.role == "remediation_reviewer":
            reviewer_tasks.append(task)
            reviewer_cap_limits.append(dict(request.task_input["capability_limits"]))
            return ModelResult(
                {
                    "action": "final",
                    "result": {
                        "decision": "supported",
                        "reason": "bounded semantic review passed",
                        "evidence_ids": cites,
                        "residual_concerns": ["Compile-only syntax checking is not runtime verification."],
                    },
                },
                input_tokens=9,
                output_tokens=7,
            )
        source = task["source_files"][0]
        patch = support.patch(source["path"], source["sha256"], start=source["text"].index("strcpy"))
        return ModelResult({"action": "final", "result": support.answer(cites, patch)}, input_tokens=11, output_tokens=9)

    p_res = build_planning_job(
        infer=cite_all_supplied,
        builds_factory=lambda _r: builds,
        core_factory=lambda _r, _rev: FakeCore(),
        repository_root=support.ROOT,
    ).execute(_plan_ctx(root, support.planning_settings(max_list_items=32, max_text_chars=4000)))
    assert not p_res["failed_units"], p_res
    pub_out = p_res["outputs"]["acceptance.publish_handoff"]
    handoff_doc = {"job_id": REMEDIATION_PLANNING_JOB, "outputs": {"acceptance.publish_handoff": pub_out}}
    handoff_ref = _write(root, "planning-handoff.json", handoff_doc)
    accepted = AcceptedHandoff(REMEDIATION_PLANNING_JOB, handoff_doc, handoff_ref["sha256"], handoff_ref["path"])
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda _r, _j: accepted)

    v_res = build_job(
        infer=cite_all_supplied,
        executor_factory=lambda _u, _p: support.Executor(codes=(0, 0)),
        builds_factory=lambda _r: builds,
        repository_root=support.ROOT,
    ).execute(_val_ctx(root, support.validation_settings(max_list_items=32, max_text_chars=4000), "att-val-33"))
    assert not v_res["failed_units"], v_res
    assert len(reviewer_tasks) == 1
    r_task = reviewer_tasks[0]
    assert len(r_task["accepted_evidence"]) == 32
    assert r_task["accepted_finding"]["direct_evidence"] == [f"evrel-{idx}" for idx in range(1, 33)]
    assert r_task["bounds"] == {"max_list_items": 32, "max_text_chars": 4000}
    assert "evidence_relation_bound_reached" in r_task["source_gaps"]
    assert reviewer_cap_limits[0]["max_list_items"] == 32
    assert reviewer_cap_limits[0]["max_text_chars"] == 4000
    assert reviewer_cap_limits[0]["max_id_items"] == 128

    id_capped = validation_inputs.reviewer_task(
        review_doc["packages"][0],
        {"violated_invariant": "v", "corrected_invariant": "c", "regression_spec": {}},
        relations,
        {"files": [], "gaps": []},
        {},
        replace(support.bounds(), max_list_items=32, max_id_items=5),
    )
    assert [row["relation_id"] for row in id_capped["accepted_evidence"]] == [f"evrel-{idx}" for idx in range(1, 6)]
    assert "evidence_relation_bound_reached" in id_capped["source_gaps"]

    v_pub = v_res["outputs"]["acceptance.publish_handoff"]
    v_summary = read_bound_json(root, v_pub["artifact"])
    assert v_summary["items"][0]["status"] == Status.BUILD_CHECKED.value
    assert "evidence_relation_bound_reached" in v_summary["items"][0]["gap_ids"]


def test_no_workspace_copy_waits_on_disk_for_a_reviewer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A copy is as large as the target's workspace: at most one pair per local worker may exist."""
    env = _seed_env(tmp_path, monkeypatch, candidate_count=3)
    context = _val_ctx(env.root, support.validation_settings())
    copies_during_review: list[Path] = []
    pairs_during_compile: list[int] = []
    all_reviewers_waiting = threading.Barrier(3)

    def copies() -> list[Path]:
        return [path for name in ("baseline", "patched") for path in context.attempt_root.rglob(f"scratch/{name}")]

    class Reviewer(support.Writer):
        def __call__(self, request, *, timeout_seconds):
            all_reviewers_waiting.wait(timeout=8)
            copies_during_review.extend(copies())
            all_reviewers_waiting.wait(timeout=8)
            return super().__call__(request, timeout_seconds=timeout_seconds)

    class Compiler(support.Executor):
        def execute(self, argv, **kwargs):
            pairs_during_compile.append(len({path.parent for path in copies()}))
            return super().execute(argv, **kwargs)

    result = build_job(
        infer=Reviewer(), executor_factory=lambda _u, _p: Compiler(), builds_factory=lambda _r: env.builds,
        max_workers=3,
    ).execute(context)

    summary = read_bound_json(env.root, result["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert [row["status"] for row in summary["items"]] == [Status.BUILD_CHECKED.value] * 3
    assert copies_during_review == []
    assert pairs_during_compile == [1] * 6
    assert copies() == []


def _validated_with_copies(env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, attempt: str, *, reuse: bool,
                           codes: tuple[int, ...], timed_out: bool = False) -> tuple[list[object], dict[str, object]]:
    """What the compiler saw and what was published for each finding, and the step's account of its copies."""
    context = _val_ctx(env.root, support.validation_settings(), attempt)
    outcome: list[object] = []

    class Compiler(support.Executor):
        def execute(self, argv, *, workspace, **kwargs):
            outcome.append((workspace.name, sorted(
                (path.relative_to(workspace).as_posix(), path.stat().st_mode, b"" if path.is_dir() else path.read_bytes())
                for path in workspace.rglob("*"))))
            done = super().execute(argv, workspace=workspace, **kwargs)
            done.timed_out = timed_out
            return done

    with monkeypatch.context() as patched:
        if not reuse:
            patched.setattr(validation_job.Lease, "give_back", lambda _self, **_kwargs: None)
        compiler = Compiler(codes=codes)
        result = build_job(infer=support.Writer(), executor_factory=lambda _u, _p: compiler,
                           builds_factory=lambda _r: env.builds).execute(context)
    summary = read_bound_json(env.root, result["outputs"]["acceptance.publish_handoff"]["artifact"])
    for item in summary["items"]:
        published = read_bound_json(env.root, item["validation"])
        checks = {name: (row["status"], row["reason"]) for name, row in published["checks"].items()}
        build = read_bound_json(env.root, published["checks"]["build"]["artifact"])
        for name in ("baseline", "patched"):
            (build[name] or {}).pop("duration_ms", None)
        outcome.append((item["status"], item["reason"], item["gap_ids"], checks, published["assurance"], build))
    [account] = [row for row in map(json.loads, (context.attempt_root / "events.jsonl").read_text().splitlines())
                 if row["event"] == "WORKSPACE_COPIES_REMOVED"]
    left = {path.name for path in context.attempt_root.rglob("workspace-copies/**/*") if path.is_file()}
    assert left <= {"reserve.gate"} and not list(context.attempt_root.rglob("baseline"))
    return outcome, {name: account[name] for name in ("written", "reused", "discarded")}


def test_findings_with_used_copies_get_the_results_of_fresh_ones(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _seed_env(tmp_path, monkeypatch, candidate_count=9, extra_files={"native/include/b.h": "#define B 1\n"})
    codes = (0, 0, 1, 0, 1, 0)      # passed, the baseline fails, the patched build fails, then passed again
    fresh, written = _validated_with_copies(env, monkeypatch, "att-fresh", reuse=False, codes=codes)
    used, reused = _validated_with_copies(env, monkeypatch, "att-used", reuse=True, codes=codes)
    assert {row[0] for row in used if len(row) > 2} == {
        Status.BUILD_CHECKED.value, Status.REJECTED.value, Status.INCONCLUSIVE.value}
    assert used == fresh
    assert written == {"written": 9, "reused": 0, "discarded": 0}
    assert reused == {"written": 1, "reused": 8, "discarded": 0}


def test_copies_of_a_compile_that_was_stopped_are_not_used_again(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _seed_env(tmp_path, monkeypatch, candidate_count=2)
    _outcome, account = _validated_with_copies(env, monkeypatch, "att-slow", reuse=True, codes=(1, 1), timed_out=True)
    assert account == {"written": 2, "reused": 0, "discarded": 0}
