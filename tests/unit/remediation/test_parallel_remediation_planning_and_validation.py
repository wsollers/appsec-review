"""Focused unit tests for parallel remediation planning and validation determinism and thread-safety."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.loader import JobConfig, StepConfig, TaskConfig
from appsec_review.config.remediation import RemediationPlanningSettings, RemediationValidationSettings
from appsec_review.indexing.store import AcceptedHandoff
from appsec_review.inference import ModelResult
from appsec_review.jobs import accepted_review
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.completion_contracts import REMEDIATION_PLANNING_JOB, REMEDIATION_VALIDATION_JOB
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds, CompileCommand, Located
from appsec_review.jobs.job_remediation_planning import build_job as build_planning_job, job as planning_job_mod
from appsec_review.jobs.job_remediation_validation import (
    build_job as build_validation_job,
    inputs as validation_inputs,
    job as validation_job_mod,
)
from appsec_review.observability import EventLog
from appsec_review.runtime import JobContext
from appsec_review.storage import atomic_json, canonical_json
from tests import remediation_support as support
from tests.issue_stream_support import publish_vetted
from tests.poc_support import relay_unit


def _write_seed(root: Path, rel: str, doc: object) -> dict[str, str]:
    path = root / "data" / "seed" / rel
    atomic_json(path, doc)
    return artifact_ref(root, path)


def _job_ctx(
    root: Path,
    job_id: str,
    name: str,
    topology: dict[str, tuple[str, ...]],
    settings: dict[str, Any],
    attempt_name: str = "attempt_0001",
    *,
    produces: tuple[Any, ...] = (),
    consumes: tuple[Any, ...] = (),
    assess_workers: int = 1,
) -> JobContext:
    step_map = {
        step: StepConfig(step, assess_workers if step == "assess" else 1, {}, {tasks[0]: TaskConfig(tasks[0], 1, {})})
        for step, tasks in topology.items()
    }
    cfg = JobConfig(job_id, name, 1, None, settings, step_map)
    attempt = root / "jobs" / job_id / "default" / attempt_name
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
        events=EventLog(attempt / "logs" / "events.jsonl"),
        produces=produces,
        consumes=consumes,
    )


def _seed_multi_finding_run(
    base_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    candidate_count: int = 4,
    empty_relations_indices: set[int] | None = None,
) -> SimpleNamespace:
    empty_rels = empty_relations_indices or set()
    root = base_dir / "run-parallel-remediation"
    ws = root / "data" / "workspace"
    ws_manifest: dict[str, str] = {}
    entity_files: dict[str, tuple[str, str]] = {}
    relations_by_claim: dict[str, list[dict[str, str]]] = {}
    packages: list[dict[str, Any]] = []
    confirmed_ids: list[str] = []

    for idx in range(candidate_count):
        rel_path = f"native/src/parse_{idx}.c"
        src_file = ws / rel_path
        src_file.parent.mkdir(parents=True, exist_ok=True)
        src_text = (
            f"#include <string.h>\n"
            f"void parse_{idx}(const char *s) {{\n"
            f"  char b[{16 + idx}];\n"
            f"  strcpy(b, s);\n"
            f"}}\n"
        )
        src_file.write_text(src_text, encoding="utf-8")
        sha = hashlib.sha256(src_file.read_bytes()).hexdigest()
        ws_manifest[rel_path] = sha

        cid = f"claim-{idx + 1}"
        fid = f"finding-{idx + 1}"
        rel_id = f"evrel-{idx + 1}"
        ent_id = f"entity-{idx + 1}"
        confirmed_ids.append(fid)
        entity_files[ent_id] = (rel_path, sha)
        if idx in empty_rels:
            relations_by_claim[cid] = []
            d_ev: list[str] = []
        else:
            relations_by_claim[cid] = [{"relation_id": rel_id, "entity_id": ent_id}]
            d_ev = [rel_id]
        packages.append(
            {
                "claim_id": cid,
                "finding_package_id": fid,
                "sha256": f"{idx + 1:064x}",
                "adjudication_id": f"adj-{idx + 1}",
                "state": "confirmed",
                "title": f"Unbounded copy in parse_{idx}",
                "direct_evidence": d_ev,
            }
        )

    def _builds_for(run_root: Path) -> AcceptedBuilds:
        builds = AcceptedBuilds(run_root, loader=lambda _r: {"receipts": []})

        def locate(name: str) -> Located:
            if name not in ws_manifest:
                return Located(None, "not in fixture manifest", "not_c_family")
            cmd = CompileCommand(
                ("/usr/bin/clang", "-O2", "-Wall", "-c", f"/workspace/{name}"),
                name,
                "c",
                ".",
                "exact",
            )
            return Located(relay_unit(ws, ws_manifest, compile_command=cmd, objects=()), "")

        builds.locate = locate  # type: ignore[method-assign]
        return builds

    projection_ref = _write_seed(root, "projection.json", {"relations": relations_by_claim})
    scope_manifest_ref = _write_seed(root, "scope-manifest.json", {"run_id": root.name})
    scope_ref = _write_seed(
        root,
        "scope.json",
        {"manifest_path": scope_manifest_ref["path"], "manifest_sha256": scope_manifest_ref["sha256"]},
    )
    job_handoff_ref = _write_seed(
        root,
        "job-handoff.json",
        {"outputs": {"scope.accept_manifest": {"artifact": scope_ref}}},
    )
    review_handoff_ref = _write_seed(root, "review-handoff.json", {"run_id": root.name})
    binding_ref = _write_seed(root, "bound-item.json", {"ok": True})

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
        lambda *_a, **_kw: SimpleNamespace(document=copy.deepcopy(review_doc)),
    )

    class ThreadSafeCore:
        def __init__(self) -> None:
            self.calls: list[tuple[str, int]] = []
            self._lock = threading.Lock()

        def find(self, *, identity: str, limit: int = 1) -> dict[str, Any]:
            with self._lock:
                self.calls.append((identity, threading.get_ident()))
            path, sha = entity_files[identity]
            return {"results": [{"entity_id": identity, "location": {"path": path, "file_sha256": sha}}]}

    core = ThreadSafeCore()
    return SimpleNamespace(
        root=root,
        workspace=ws,
        manifest=ws_manifest,
        builds_factory=_builds_for,
        review_doc=review_doc,
        core=core,
    )


class _ConcurrencyTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = 0
        self.max_concurrent = 0
        self.first_enter: float | None = None
        self.last_exit: float | None = None
        self.completion_order: list[int] = []

    def enter(self) -> None:
        now = time.monotonic()
        with self._lock:
            if self.first_enter is None:
                self.first_enter = now
            self.active += 1
            if self.active > self.max_concurrent:
                self.max_concurrent = self.active

    def exit(self, idx: int) -> None:
        now = time.monotonic()
        with self._lock:
            self.active -= 1
            self.last_exit = now
            self.completion_order.append(idx)

    @property
    def span_seconds(self) -> float:
        if self.first_enter is None or self.last_exit is None:
            return 0.0
        return max(0.0, self.last_exit - self.first_enter)


def test_settings_sha256_provenance_hashes_stay_unchanged() -> None:
    plan_cfg = RemediationPlanningSettings.from_mapping(support.planning_settings())
    val_cfg = RemediationValidationSettings.from_mapping(support.validation_settings())
    expected_plan_sha = hashlib.sha256(
        canonical_json({"enabled": True, "bounds": copy.deepcopy(support.BOUNDS) | {
            "min_requests_per_turn": 1,
            "max_requests_per_turn": 8,
            "max_window_lines": 240,
            "max_id_items": 128,
        }, "writer": copy.deepcopy(support.MODEL)})
    ).hexdigest()
    expected_val_sha = hashlib.sha256(
        canonical_json({
            "enabled": True,
            "bounds": copy.deepcopy(support.BOUNDS) | {
                "min_requests_per_turn": 1,
                "max_requests_per_turn": 8,
                "max_window_lines": 240,
                "max_id_items": 128,
            },
            "reviewer": copy.deepcopy(support.MODEL),
            "adapters": ["native_syntax"],
            "command_timeout_seconds": 60,
            "output_bytes": 4096,
            "min_requests_per_turn": 1,
            "max_requests_per_turn": 8,
            "max_window_lines": 240,
            "max_source_files": 8,
        })
    ).hexdigest()
    assert plan_cfg.settings_sha256() == expected_plan_sha
    assert val_cfg.settings_sha256() == expected_val_sha


def test_parallel_remediation_planning_executes_concurrently_with_byte_identical_proposals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    schemas = SchemaSet(support.ROOT / planning_job_mod.SCHEMA_ROOT)
    orig_guidance = planning_job_mod.guidance

    def make_writer(*, jittered: bool, tracker: _ConcurrencyTracker) -> Any:
        def _infer(request: Any, *, timeout_seconds: int) -> ModelResult:
            assert timeout_seconds > 0
            cid = str(request.cell_id).split(":", 1)[1]
            idx = int(cid.split("-")[1]) - 1
            tracker.enter()
            try:
                if jittered:
                    time.sleep(0.15 + 0.04 * (3 - idx))
                task = request.task_input["task"]
                rel = task["accepted_evidence"][0]["relation_id"]
                src = task["source_files"][0]
                old = "strcpy(b, s);"
                offset = src["text"].encode("utf-8").index(old.encode("utf-8"))
                proposal = support.patch(src["path"], src["sha256"], old=old, start=offset)
                return ModelResult(
                    {"action": "final", "result": support.answer([rel], proposal)},
                    input_tokens=120 + idx,
                    output_tokens=80 + idx,
                )
            finally:
                tracker.exit(idx)

        return _infer

    # 1. Parallel execution (max_workers=4) with reverse completion jitter:
    #    idx=3 finishes at ~0.15s, idx=2 at ~0.19s, idx=1 at ~0.23s, idx=0 at ~0.27s (serial sum = 0.84s).
    par_env = _seed_multi_finding_run(tmp_path / "par", monkeypatch, candidate_count=4)
    core_factory_calls = 0
    guidance_calls = 0

    def counting_guidance(repo_root: Path, run_root: Path, role: str, *, job_id: str) -> tuple[str, str]:
        nonlocal guidance_calls
        guidance_calls += 1
        return orig_guidance(repo_root, run_root, role, job_id=job_id)

    def counting_core_factory(_root: Path, _review: Any) -> Any:
        nonlocal core_factory_calls
        core_factory_calls += 1
        return par_env.core

    monkeypatch.setattr(planning_job_mod, "guidance", counting_guidance)
    par_tracker = _ConcurrencyTracker()
    par_job = build_planning_job(
        infer=make_writer(jittered=True, tracker=par_tracker),
        builds_factory=par_env.builds_factory,
        core_factory=counting_core_factory,
        repository_root=support.ROOT,
        max_workers=4,
    )
    par_ctx = _job_ctx(
        par_env.root,
        planning_job_mod.JOB_ID,
        "remediation_planning",
        planning_job_mod.TOPOLOGY,
        support.planning_settings(),
        produces=par_job.produces,
        consumes=par_job.consumes,
    )
    par_res = par_job.execute(par_ctx)

    assert not par_res["failed_units"], par_res
    assert par_tracker.max_concurrent >= 2, f"expected parallel execution, got max_concurrent={par_tracker.max_concurrent}"
    assert par_tracker.span_seconds < 0.50, (
        f"expected parallel infer span (<0.50s vs ~0.84s serial), took {par_tracker.span_seconds:.3f}s"
    )
    assert par_tracker.completion_order[0] == 3
    assert core_factory_calls == 1, "core_factory must be called once on main thread"
    assert guidance_calls == 1, "guidance must be called once on main thread"

    # 2. Serial execution (max_workers=1) must NOT instantiate PublicationThreadPoolExecutor
    #    and must produce byte-identical proposals, plans, patches, source contexts, gaps, and event ordering.
    ser_env = _seed_multi_finding_run(tmp_path / "ser", monkeypatch, candidate_count=4)

    def forbid_pool(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("PublicationThreadPoolExecutor must not be instantiated when max_workers=1")

    monkeypatch.setattr(planning_job_mod, "PublicationThreadPoolExecutor", forbid_pool)
    ser_tracker = _ConcurrencyTracker()
    ser_job = build_planning_job(
        infer=make_writer(jittered=False, tracker=ser_tracker),
        builds_factory=ser_env.builds_factory,
        core_factory=lambda _r, _rev: ser_env.core,
        repository_root=support.ROOT,
        max_workers=1,
    )
    ser_ctx = _job_ctx(
        ser_env.root,
        planning_job_mod.JOB_ID,
        "remediation_planning",
        planning_job_mod.TOPOLOGY,
        support.planning_settings(),
        produces=ser_job.produces,
        consumes=ser_job.consumes,
    )
    ser_res = ser_job.execute(ser_ctx)
    assert not ser_res["failed_units"], ser_res
    assert ser_tracker.max_concurrent == 1

    par_summary = read_bound_json(par_env.root, par_res["outputs"]["acceptance.publish_handoff"]["artifact"])
    ser_summary = read_bound_json(ser_env.root, ser_res["outputs"]["acceptance.publish_handoff"]["artifact"])
    schemas.validate("planning", par_summary)
    schemas.validate("planning", ser_summary)

    assert [row["finding"] for row in par_summary["items"]] == [row["finding"] for row in ser_summary["items"]]
    assert [row["status"] for row in par_summary["items"]] == ["proposal_generated"] * 4
    assert [row["reason"] for row in par_summary["items"]] == [row["reason"] for row in ser_summary["items"]]
    assert [row["gap_ids"] for row in par_summary["items"]] == [row["gap_ids"] for row in ser_summary["items"]] == [[]] * 4
    assert par_summary["gaps"] == ser_summary["gaps"] == []

    for idx in range(4):
        p_plan = read_bound_json(par_env.root, par_summary["items"][idx]["plan"])
        s_plan = read_bound_json(ser_env.root, ser_summary["items"][idx]["plan"])
        schemas.validate("plan", p_plan)
        schemas.validate("plan", s_plan)
        # Exact byte-identical source-context.json and patch.json artifacts and references
        assert p_plan["provenance"]["source_context"] == s_plan["provenance"]["source_context"]
        assert p_plan["patch"] == s_plan["patch"]
        assert p_plan["provenance"]["settings_sha256"] == s_plan["provenance"]["settings_sha256"]
        assert p_plan["provenance"]["guidance_bundle_sha256"] == s_plan["provenance"]["guidance_bundle_sha256"]
        assert (par_env.root / p_plan["patch"]["path"]).read_bytes() == (
            ser_env.root / s_plan["patch"]["path"]
        ).read_bytes()
        assert (par_env.root / p_plan["provenance"]["source_context"]["path"]).read_bytes() == (
            ser_env.root / s_plan["provenance"]["source_context"]["path"]
        ).read_bytes()
        p_cmp = copy.deepcopy(p_plan)
        s_cmp = copy.deepcopy(s_plan)
        p_cmp["provenance"].pop("writer_receipt")
        s_cmp["provenance"].pop("writer_receipt")
        assert canonical_json(p_cmp) == canonical_json(s_cmp)

    par_events = [
        json.loads(line)
        for line in (par_ctx.attempt_root / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    ser_events = [
        json.loads(line)
        for line in (ser_ctx.attempt_root / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [e["cell_id"] for e in par_events if e["event"] == "REMEDIATION_MODEL_COMPLETED"] == [
        f"remediation-writer:claim-{i}" for i in range(1, 5)
    ]
    assert [e["claim_id"] for e in par_events if e["event"] == "REMEDIATION_PLANNING_CANDIDATE_COMPLETED"] == [
        e["claim_id"] for e in ser_events if e["event"] == "REMEDIATION_PLANNING_CANDIDATE_COMPLETED"
    ] == [f"claim-{i}" for i in range(1, 5)]


def test_parallel_remediation_validation_executes_concurrently_with_isolated_scratch_and_identical_ordering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    schemas = SchemaSet(support.ROOT / planning_job_mod.SCHEMA_ROOT)
    orig_val_guidance = validation_job_mod.guidance

    def prepare_planned_env(base: Path) -> tuple[SimpleNamespace, AcceptedHandoff]:
        env = _seed_multi_finding_run(base, monkeypatch, candidate_count=4)
        plan_job = build_planning_job(
            infer=support.Writer(),
            builds_factory=env.builds_factory,
            core_factory=lambda _r, _rev: env.core,
            repository_root=support.ROOT,
            max_workers=1,
        )
        plan_ctx = _job_ctx(
            env.root,
            planning_job_mod.JOB_ID,
            "remediation_planning",
            planning_job_mod.TOPOLOGY,
            support.planning_settings(),
            produces=plan_job.produces,
            consumes=plan_job.consumes,
        )
        plan_res = plan_job.execute(plan_ctx)
        assert not plan_res["failed_units"], plan_res
        pub_out = plan_res["outputs"]["acceptance.publish_handoff"]
        handoff_doc = {"job_id": REMEDIATION_PLANNING_JOB, "outputs": {"acceptance.publish_handoff": pub_out}}
        handoff_ref = _write_seed(env.root, "planning-handoff.json", handoff_doc)
        return env, AcceptedHandoff(
            REMEDIATION_PLANNING_JOB, handoff_doc, handoff_ref["sha256"], handoff_ref["path"]
        )

    def run_validation_mode(
        env: SimpleNamespace,
        accepted: AcceptedHandoff,
        *,
        max_workers: int,
        jittered: bool,
    ) -> tuple[dict[str, Any], JobContext, _ConcurrencyTracker, _ConcurrencyTracker, set[str]]:
        monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda _r, _j: accepted)
        tracker = _ConcurrencyTracker()
        build_tracker = _ConcurrencyTracker()
        observed_scratch_roots: set[str] = set()
        scratch_lock = threading.Lock()
        last_answered = threading.Event()

        def reviewer_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
            assert timeout_seconds > 0
            cid = str(request.cell_id).split(":", 1)[1]
            idx = int(cid.split("-")[1]) - 1
            tracker.enter()
            try:
                if jittered and idx != 3:
                    assert last_answered.wait(5)
                rel = request.task_input["task"]["accepted_evidence"][0]["relation_id"]
                return ModelResult(
                    {
                        "action": "final",
                        "result": {
                            "decision": "supported",
                            "reason": f"verified bounded guard for {cid}",
                            "evidence_ids": [rel],
                            "residual_concerns": ["runtime regression not executed by policy"],
                        },
                    },
                    input_tokens=90 + idx,
                    output_tokens=60 + idx,
                )
            finally:
                tracker.exit(idx)
                if idx == 3:
                    last_answered.set()

        class ConcurrentCompilerExecutor:
            def resolve(self) -> None:
                return None

            def execute(self, argv: Any, *, workspace: Path, working_directory: str, environment: Any) -> Any:
                del argv, working_directory, environment
                assert workspace.parent.name == "scratch"
                cand_idx = int(workspace.parent.parent.name)
                with scratch_lock:
                    observed_scratch_roots.add(workspace.parent.relative_to(env.root).as_posix())
                if workspace.name == "patched":
                    build_tracker.enter()
                    try:
                        if jittered:
                            time.sleep(0.06 + 0.02 * (3 - cand_idx))
                    finally:
                        build_tracker.exit(cand_idx)
                assert (workspace / f"native/src/parse_{cand_idx}.c").is_file()
                return SimpleNamespace(exit_code=0, timed_out=False, stdout=b"syntax ok", stderr=b"")

        shared_exec = ConcurrentCompilerExecutor()
        job = build_validation_job(
            infer=reviewer_infer,
            executor_factory=lambda _u, _p: shared_exec,
            builds_factory=env.builds_factory,
            repository_root=support.ROOT,
            max_workers=max_workers,
        )
        ctx = _job_ctx(
            env.root,
            REMEDIATION_VALIDATION_JOB,
            "remediation_validation",
            validation_job_mod.TOPOLOGY,
            support.validation_settings(),
            produces=job.produces,
            consumes=job.consumes,
            assess_workers=max_workers,
        )
        res = job.execute(ctx)
        return res, ctx, tracker, build_tracker, observed_scratch_roots

    # 1. Parallel validation (max_workers=4); the last finding's reviewer answers first
    par_env, par_accepted = prepare_planned_env(tmp_path / "par")
    guidance_calls = 0

    def counting_val_guidance(repo_root: Path, run_root: Path, role: str, *, job_id: str) -> tuple[str, str]:
        nonlocal guidance_calls
        guidance_calls += 1
        return orig_val_guidance(repo_root, run_root, role, job_id=job_id)

    monkeypatch.setattr(validation_job_mod, "guidance", counting_val_guidance)
    par_res, par_ctx, par_tracker, par_build_tracker, par_scratches = run_validation_mode(
        par_env, par_accepted, max_workers=4, jittered=True
    )
    assert not par_res["failed_units"], par_res
    assert par_tracker.max_concurrent >= 2, f"expected parallel reviewer, got {par_tracker.max_concurrent}"
    assert par_build_tracker.max_concurrent >= 2, f"expected parallel build check, got {par_build_tracker.max_concurrent}"
    assert par_tracker.span_seconds < 0.50, f"expected parallel reviewer span <0.50s, took {par_tracker.span_seconds:.3f}s"
    assert par_tracker.completion_order[0] == 3
    assert len(par_scratches) == 4
    assert not list(par_ctx.attempt_root.rglob("scratch")), "all scratch directories must be removed"
    assert guidance_calls == 1, "reviewer guidance must be resolved once on main thread"

    # 2. Serial validation (max_workers=1) must run inline and produce byte-identical deterministic records
    ser_env, ser_accepted = prepare_planned_env(tmp_path / "ser")

    def forbid_val_pool(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("PublicationThreadPoolExecutor must not be instantiated when max_workers=1")

    monkeypatch.setattr(validation_job_mod, "PublicationThreadPoolExecutor", forbid_val_pool)
    ser_res, ser_ctx, ser_tracker, ser_build_tracker, ser_scratches = run_validation_mode(
        ser_env, ser_accepted, max_workers=1, jittered=False
    )
    assert not ser_res["failed_units"], ser_res
    assert ser_tracker.max_concurrent == 1
    assert ser_build_tracker.max_concurrent == 1
    assert par_scratches == ser_scratches
    assert not list(ser_ctx.attempt_root.rglob("scratch"))

    par_summary = read_bound_json(par_env.root, par_res["outputs"]["acceptance.publish_handoff"]["artifact"])
    ser_summary = read_bound_json(ser_env.root, ser_res["outputs"]["acceptance.publish_handoff"]["artifact"])
    schemas.validate("validations", par_summary)
    schemas.validate("validations", ser_summary)

    assert [row["finding"] for row in par_summary["items"]] == [row["finding"] for row in ser_summary["items"]]
    assert [row["status"] for row in par_summary["items"]] == ["build_checked"] * 4
    assert [row["reason"] for row in par_summary["items"]] == [row["reason"] for row in ser_summary["items"]]
    assert [row["gap_ids"] for row in par_summary["items"]] == [row["gap_ids"] for row in ser_summary["items"]] == [[]] * 4
    assert par_summary["gaps"] == ser_summary["gaps"] == []

    for idx in range(4):
        p_val = read_bound_json(par_env.root, par_summary["items"][idx]["validation"])
        s_val = read_bound_json(ser_env.root, ser_summary["items"][idx]["validation"])
        schemas.validate("validation", p_val)
        schemas.validate("validation", s_val)
        # Exact byte-for-byte identity on static-checks.json, build-comparison.json, and cleanup.json
        assert p_val["checks"]["static_checks"] == s_val["checks"]["static_checks"]
        assert p_val["checks"]["build"] == s_val["checks"]["build"]
        assert p_val["cleanup"] == s_val["cleanup"]
        assert p_val["settings_sha256"] == s_val["settings_sha256"]
        assert (par_env.root / p_val["cleanup"]["path"]).read_bytes() == (
            ser_env.root / s_val["cleanup"]["path"]
        ).read_bytes()
        p_sem = read_bound_json(par_env.root, p_val["checks"]["semantic_review"]["artifact"])
        s_sem = read_bound_json(ser_env.root, s_val["checks"]["semantic_review"]["artifact"])
        assert p_sem["assessment"] == s_sem["assessment"] and p_sem["basis"] == s_sem["basis"]
        p_cmp = copy.deepcopy(p_val)
        s_cmp = copy.deepcopy(s_val)
        p_cmp["plan"] = {"path": p_cmp["plan"]["path"], "sha256": "0" * 64}
        s_cmp["plan"] = {"path": s_cmp["plan"]["path"], "sha256": "0" * 64}
        p_cmp["upstream"]["planning_handoff"]["sha256"] = "0" * 64
        s_cmp["upstream"]["planning_handoff"]["sha256"] = "0" * 64
        p_cmp["checks"]["semantic_review"]["artifact"]["sha256"] = "0" * 64
        s_cmp["checks"]["semantic_review"]["artifact"]["sha256"] = "0" * 64
        assert canonical_json(p_cmp) == canonical_json(s_cmp)

    par_events = [
        json.loads(line)
        for line in (par_ctx.attempt_root / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [e["cell_id"] for e in par_events if e["event"] == "REMEDIATION_MODEL_COMPLETED"] == [
        f"remediation-reviewer:claim-{i}" for i in range(1, 5)
    ]
    assert [e["claim_id"] for e in par_events if e["event"] == "REMEDIATION_VALIDATION_ADAPTER_COMPLETED"] == [
        f"claim-{i}" for i in range(1, 5)
    ]
    assert [e["claim_id"] for e in par_events if e["event"] == "REMEDIATION_VALIDATION_CANDIDATE_COMPLETED"] == [
        f"claim-{i}" for i in range(1, 5)
    ]


def test_zero_relations_and_single_candidate_bypass_pool_and_lazy_init(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_no_rel = _seed_multi_finding_run(
        tmp_path / "no-rel", monkeypatch, candidate_count=2, empty_relations_indices={0, 1}
    )

    def fail_if_called(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("must not be called when zero candidates have resolving relations")

    monkeypatch.setattr(planning_job_mod, "guidance", fail_if_called)
    monkeypatch.setattr(planning_job_mod, "PublicationThreadPoolExecutor", fail_if_called)
    job_no_rel = build_planning_job(
        infer=fail_if_called,
        builds_factory=env_no_rel.builds_factory,
        core_factory=fail_if_called,
        repository_root=support.ROOT,
        max_workers=4,
    )
    ctx_no_rel = _job_ctx(
        env_no_rel.root,
        planning_job_mod.JOB_ID,
        "remediation_planning",
        planning_job_mod.TOPOLOGY,
        support.planning_settings(),
        produces=job_no_rel.produces,
        consumes=job_no_rel.consumes,
    )
    res_no_rel = job_no_rel.execute(ctx_no_rel)
    assert not res_no_rel["failed_units"], res_no_rel
    summary = read_bound_json(env_no_rel.root, res_no_rel["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert [row["reason"] for row in summary["items"]] == ["confirmed_finding_has_no_resolving_evidence"] * 2
