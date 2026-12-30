"""Focused unit regressions for parallel ready-DAG execution in ``GraphRunner``."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import os
from pathlib import Path
import threading
import time
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.observability import PipelineLog
from appsec_review.runtime import (
    Artifact,
    GraphRunner,
    Job,
    TargetAccess,
    prepare_topological_restart,
)
from appsec_review.runtime.artifacts import resolve_current_attempt, unseal_tree
from appsec_review.runtime.dependencies import graph_dependencies
from tests.capture_fakes import build_capture_toml


@pytest.fixture(autouse=True)
def _fast_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


def _write_test_config(root: Path, job_ids: tuple[str, ...]) -> Path:
    sections = [
        "[runtime]",
        'runs_dir = "runs"',
        'data_dir = "data"',
        "",
    ]
    for job_id in job_ids:
        sections.extend(
            [
                f"[jobs.{job_id}]",
                f'name = "{job_id}"',
                "workers = 1",
                "",
            ]
        )
    cfg_path = root / "appsec-review.toml"
    cfg_path.write_text("\n".join(sections) + "\n" + build_capture_toml(), encoding="utf-8")
    return cfg_path


@pytest.mark.parametrize("bad_workers", [0, -1, True, False, "4", 2.5, None])
def test_graph_runner_validates_max_workers(tmp_path: Path, bad_workers: Any) -> None:
    cfg = load_config(_write_test_config(tmp_path, ("job_a",)))
    job_a = Job("job_a", "a", lambda _ctx: {"ok_count": 1})
    if bad_workers is not None:
        with pytest.raises(ValueError, match="max_workers"):
            GraphRunner(cfg, (job_a,), max_workers=bad_workers)
        runner = GraphRunner(cfg, (job_a,), max_workers=2)
        with pytest.raises(ValueError, match="max_workers"):
            runner.run(max_workers=bad_workers)
    else:
        with pytest.raises(ValueError, match="max_workers"):
            GraphRunner(cfg, (job_a,), max_workers=bad_workers)  # type: ignore[arg-type]


def test_diamond_dag_runs_branches_concurrently_and_preserves_canonical_order(
    tmp_path: Path,
) -> None:
    art_a = Artifact("job_a", "a_out", "a.json", kind="json")
    art_b = Artifact("job_b", "b_out", "b.json", kind="json")
    art_c = Artifact("job_c", "c_out", "c.json", kind="json")

    job_ids = ("job_a", "job_b", "job_c", "job_d")
    cfg = load_config(_write_test_config(tmp_path, job_ids))

    barrier = threading.Barrier(2, timeout=5.0)
    c_done = threading.Event()
    timings: dict[str, tuple[float, float]] = {}
    threads_used: dict[str, int] = {}
    state_lock = threading.Lock()

    def run_a(ctx):
        t0 = time.monotonic()
        ctx.write_json(art_a, "a.json", {"seed": 10})
        t1 = time.monotonic()
        with state_lock:
            timings["job_a"] = (t0, t1)
            threads_used["job_a"] = threading.get_ident()
        return {"seed_count": 10}

    def run_b(ctx):
        t0 = time.monotonic()
        seed = ctx.read_json_inputs(art_a)[0][1]["seed"]
        barrier.wait()
        # Ensure job_c finishes before job_b so completion order differs from canonical order.
        assert c_done.wait(timeout=5.0)
        time.sleep(0.02)
        ctx.write_json(art_b, "b.json", {"val": seed + 1})
        t1 = time.monotonic()
        with state_lock:
            timings["job_b"] = (t0, t1)
            threads_used["job_b"] = threading.get_ident()
        return {"val_count": seed + 1}

    def run_c(ctx):
        t0 = time.monotonic()
        seed = ctx.read_json_inputs(art_a)[0][1]["seed"]
        barrier.wait()
        ctx.write_json(art_c, "c.json", {"val": seed + 2})
        t1 = time.monotonic()
        with state_lock:
            timings["job_c"] = (t0, t1)
            threads_used["job_c"] = threading.get_ident()
        c_done.set()
        return {"val_count": seed + 2}

    def run_d(ctx):
        t0 = time.monotonic()
        b_val = ctx.read_json_inputs(art_b)[0][1]["val"]
        c_val = ctx.read_json_inputs(art_c)[0][1]["val"]
        t1 = time.monotonic()
        with state_lock:
            timings["job_d"] = (t0, t1)
            threads_used["job_d"] = threading.get_ident()
        return {"sum_count": b_val + c_val}

    jobs = (
        Job("job_a", "a", run_a, produces=(art_a,)),
        Job("job_b", "b", run_b, produces=(art_b,), consumes=(art_a,)),
        Job("job_c", "c", run_c, produces=(art_c,), consumes=(art_a,)),
        Job("job_d", "d", run_d, consumes=(art_b, art_c)),
    )

    try:
        outcome = GraphRunner(cfg, jobs, max_workers=4).run(
            now=datetime(2026, 12, 16, tzinfo=timezone.utc),
        )
        assert outcome["status"] == "SUCCEEDED"
        # B and C genuinely ran concurrently on distinct worker threads.
        assert threads_used["job_b"] != threads_used["job_c"]
        # A completed before either B or C started; D started only after both B and C completed.
        assert timings["job_a"][1] <= min(timings["job_b"][0], timings["job_c"][0])
        assert max(timings["job_b"][1], timings["job_c"][1]) <= timings["job_d"][0]
        # Even though C completed before B, decisions and outcomes preserve canonical jobs order.
        assert timings["job_c"][1] <= timings["job_b"][1]
        assert [d["job_id"] for d in outcome["decisions"]] == ["job_a", "job_b", "job_c", "job_d"]
        assert list(outcome["jobs"].keys()) == ["job_a", "job_b", "job_c", "job_d"]
        assert outcome["jobs"]["job_d"]["result"]["sum_count"] == 23
    finally:
        unseal_tree(tmp_path)


def test_reuse_and_run_mixed_graph_drains_reuse_without_wasting_worker_slots(
    tmp_path: Path,
) -> None:
    art_a = Artifact("job_a", "a_out", "a.json", kind="json")
    art_b = Artifact("job_b", "b_out", "b.json", kind="json")
    art_c = Artifact("job_c", "c_out", "c.json", kind="json")
    art_e = Artifact("job_e", "e_out", "e.json", kind="json")

    job_ids = ("job_a", "job_b", "job_c", "job_e", "job_d")
    cfg = load_config(_write_test_config(tmp_path, job_ids))
    counts: dict[str, int] = {jid: 0 for jid in job_ids}
    lock = threading.Lock()
    phase2_barrier: threading.Barrier | None = None

    def make_branch(jid: str, art: Artifact | None, cons: tuple[Artifact, ...], use_barrier: bool = False):
        def _handler(ctx):
            with lock:
                counts[jid] += 1
                call_num = counts[jid]
            if use_barrier and phase2_barrier is not None:
                phase2_barrier.wait()
            up_total = sum(ctx.read_json_inputs(c)[0][1]["v"] for c in cons)
            val = up_total + call_num
            if art is not None:
                ctx.write_json(art, f"{jid.removeprefix('job_')}.json", {"v": val})
            return {"v_count": val}

        return _handler

    jobs = (
        Job("job_a", "a", make_branch("job_a", art_a, ()), produces=(art_a,)),
        Job("job_b", "b", make_branch("job_b", art_b, (art_a,)), produces=(art_b,), consumes=(art_a,)),
        Job("job_c", "c", make_branch("job_c", art_c, (art_a,), use_barrier=True), produces=(art_c,), consumes=(art_a,)),
        Job("job_e", "e", make_branch("job_e", art_e, (art_b,), use_barrier=True), produces=(art_e,), consumes=(art_b,)),
        Job("job_d", "d", make_branch("job_d", None, (art_b, art_c, art_e)), consumes=(art_b, art_c, art_e)),
    )

    try:
        runner = GraphRunner(cfg, jobs, max_workers=2)
        first = runner.run(now=datetime(2026, 12, 16, tzinfo=timezone.utc))
        run_id = first["run_id"]
        run_root = tmp_path / "runs" / run_id
        assert counts == {"job_a": 1, "job_b": 1, "job_c": 1, "job_e": 1, "job_d": 1}

        # Invalidate job_c and job_e (plus downstream job_d), keeping job_a and job_b reusable.
        deps = graph_dependencies(jobs)
        prepare_topological_restart(run_root, "job_c", deps)
        prepare_topological_restart(run_root, "job_e", deps)
        assert resolve_current_attempt(run_root, "job_a", "default") is not None
        assert resolve_current_attempt(run_root, "job_b", "default") is not None

        # Under max_workers=2, both job_c and job_e must execute concurrently after job_a and job_b REUSE.
        phase2_barrier = threading.Barrier(2, timeout=5.0)
        second = runner.run(
            run_id=run_id,
            now=datetime(2026, 12, 16, tzinfo=timezone.utc),
        )
        assert second["status"] == "SUCCEEDED"
        assert counts == {"job_a": 1, "job_b": 1, "job_c": 2, "job_e": 2, "job_d": 2}
        actions = {d["job_id"]: d["action"] for d in second["decisions"]}
        assert actions == {
            "job_a": "REUSE",
            "job_b": "REUSE",
            "job_c": "RUN",
            "job_e": "RUN",
            "job_d": "RUN",
        }
        assert list(second["jobs"].keys()) == list(job_ids)
    finally:
        unseal_tree(tmp_path)


def test_branch_failure_stops_unstarted_jobs_settles_inflight_and_reraises_cleanly(
    tmp_path: Path,
) -> None:
    art_a = Artifact("job_a", "a_out", "a.json", kind="json")
    art_b = Artifact("job_b", "b_out", "b.json", kind="json")
    art_c = Artifact("job_c", "c_out", "c.json", kind="json")

    job_ids = ("job_a", "job_b", "job_c", "job_d")
    cfg = load_config(_write_test_config(tmp_path, job_ids))

    both_started = threading.Barrier(2, timeout=5.0)
    c_settled = threading.Event()
    d_executed = False

    def run_a(ctx):
        ctx.write_json(art_a, "a.json", {"ok": True})
        return {"ok_count": 1}

    def run_b(_ctx):
        both_started.wait()
        raise ValueError("branch B deterministic failure")

    def run_c(ctx):
        both_started.wait()
        time.sleep(0.06)
        ctx.write_json(art_c, "c.json", {"ok": True})
        c_settled.set()
        return {"ok_count": 1}

    def run_d(_ctx):
        nonlocal d_executed
        d_executed = True
        return {"ok_count": 1}

    jobs = (
        Job("job_a", "a", run_a, produces=(art_a,)),
        Job("job_b", "b", run_b, produces=(art_b,), consumes=(art_a,)),
        Job("job_c", "c", run_c, produces=(art_c,), consumes=(art_a,)),
        Job("job_d", "d", run_d, consumes=(art_b, art_c)),
    )

    try:
        observed_finished: list[dict[str, str]] = []
        runner = GraphRunner(cfg, jobs, max_workers=4)
        orig_finish = runner._finish

        def spy_finish(run_root_arg: Path, completed_arg: dict[str, str] | None = None) -> None:
            observed_finished.append(dict(completed_arg or {}))
            orig_finish(run_root_arg, completed_arg)

        runner._finish = spy_finish  # type: ignore[method-assign]
        with pytest.raises(ValueError, match="branch B deterministic failure"):
            runner.run(
                now=datetime(2026, 12, 16, tzinfo=timezone.utc),
            )

        # In-flight sibling C settled before GraphRunner.run exited; downstream D never started.
        assert c_settled.is_set()
        assert d_executed is False
        assert observed_finished == [{"job_a": "attempt_0001", "job_c": "attempt_0001"}]
        leaked = [
            t for t in threading.enumerate()
            if t.name.startswith("graph-runner") and t.is_alive()
        ]
        assert leaked == []

        run_root = tmp_path / "runs" / "2026-12-16-0001"
        records, _ = PipelineLog(run_root).read()
        failed_events = [r for r in records if r["event_type"] == "GRAPH_FAILED"]
        assert len(failed_events) == 1
        completed_attempts = failed_events[0]["details"]["completed_attempts"]
        assert list(completed_attempts.keys()) == ["job_a", "job_c"]
    finally:
        unseal_tree(tmp_path)


def test_max_workers_one_executes_sequentially_on_calling_thread(tmp_path: Path) -> None:
    art_a = Artifact("job_a", "a_out", "a.json", kind="json")
    art_b = Artifact("job_b", "b_out", "b.json", kind="json")
    art_c = Artifact("job_c", "c_out", "c.json", kind="json")

    job_ids = ("job_a", "job_b", "job_c", "job_d")
    cfg = load_config(_write_test_config(tmp_path, job_ids))
    caller_tid = threading.get_ident()
    execution_order: list[str] = []
    observed_tids: set[int] = set()

    def make_handler(jid: str, prod: Artifact | None):
        def _run(ctx):
            execution_order.append(jid)
            observed_tids.add(threading.get_ident())
            if prod is not None:
                ctx.write_json(prod, f"{jid}.json", {"jid": jid})
            return {"step_count": 1}

        return _run

    jobs = (
        Job("job_a", "a", make_handler("job_a", art_a), produces=(art_a,)),
        Job("job_b", "b", make_handler("job_b", art_b), produces=(art_b,), consumes=(art_a,)),
        Job("job_c", "c", make_handler("job_c", art_c), produces=(art_c,), consumes=(art_a,)),
        Job("job_d", "d", make_handler("job_d", None), consumes=(art_b, art_c)),
    )

    try:
        # Override max_workers=4 at run(..., max_workers=1)
        outcome = GraphRunner(cfg, jobs, max_workers=4).run(
            max_workers=1,
            now=datetime(2026, 12, 16, tzinfo=timezone.utc),
        )
        assert outcome["status"] == "SUCCEEDED"
        assert execution_order == ["job_a", "job_b", "job_c", "job_d"]
        assert observed_tids == {caller_tid}
    finally:
        unseal_tree(tmp_path)


@pytest.mark.parametrize(("mode", "parallel"), [
    ("", True), ("reuse", True), ("renew", True), ("record", False), ("replay", False)])
def test_only_a_replayable_conversation_runs_one_job_at_a_time(tmp_path: Path, monkeypatch, mode, parallel) -> None:
    monkeypatch.setenv("APPSEC_REVIEW_MODEL_RECORDING", mode)
    running, most, lock, together = 0, 0, threading.Lock(), threading.Event()

    def branch(_ctx):
        nonlocal running, most
        with lock:
            running += 1
            most = max(most, running)
            if running == 2:
                together.set()
        together.wait(timeout=5.0 if parallel else 0.05)
        with lock:
            running -= 1
        return {"step_count": 1}

    cfg = load_config(_write_test_config(tmp_path, ("job_a", "job_b")))
    try:
        GraphRunner(cfg, (Job("job_a", "a", branch), Job("job_b", "b", branch)), max_workers=2).run(
            now=datetime(2026, 12, 16, tzinfo=timezone.utc))
        assert most == (2 if parallel else 1)
    finally:
        unseal_tree(tmp_path)


def test_deferred_target_acquisition_split_executes_suffix_in_parallel(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "hello.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")

    job_ids = ("job_target_acquisition", "job_s1", "job_s2")
    cfg = load_config(_write_test_config(tmp_path, job_ids))
    suffix_barrier = threading.Barrier(2, timeout=5.0)
    acq_done = False

    def run_acq(_ctx):
        nonlocal acq_done
        acq_done = True
        return {"acquired_count": 1}

    def make_suffix(jid: str):
        def _run(ctx):
            assert acq_done is True
            assert ctx.target_root == target.resolve()
            assert len(ctx.source_fingerprint) == 64 and ctx.source_fingerprint != "none"
            suffix_barrier.wait()
            return {"done_count": 1}

        return _run

    jobs = (
        Job(
            "job_target_acquisition",
            "target_acquisition",
            run_acq,
            always_execute=True,
            propagate_handoff=False,
        ),
        Job(
            "job_s1",
            "s1",
            make_suffix("job_s1"),
            schedule_after=("job_target_acquisition",),
            target_access=TargetAccess.CHECKOUT,
        ),
        Job(
            "job_s2",
            "s2",
            make_suffix("job_s2"),
            schedule_after=("job_target_acquisition",),
            target_access=TargetAccess.CHECKOUT,
        ),
    )

    try:
        outcome = GraphRunner(cfg, jobs, max_workers=4).run(
            target_root=target,
            source_fingerprint=None,
            now=datetime(2026, 12, 16, tzinfo=timezone.utc),
        )
        assert outcome["status"] == "SUCCEEDED"
        assert list(outcome["jobs"].keys()) == ["job_target_acquisition", "job_s1", "job_s2"]
    finally:
        unseal_tree(tmp_path)


def test_bounded_worker_cap_and_earliest_topological_failure_selection(tmp_path: Path) -> None:
    job_ids = ("job_w1", "job_w2", "job_w3", "job_w4")
    cfg = load_config(_write_test_config(tmp_path, job_ids))
    lock = threading.Lock()
    active = 0
    peak_active = 0

    def make_worker():
        def _run(_ctx):
            nonlocal active, peak_active
            with lock:
                active += 1
                peak_active = max(peak_active, active)
            time.sleep(0.03)
            with lock:
                active -= 1
            return {"ok_count": 1}

        return _run

    jobs = tuple(Job(jid, jid, make_worker()) for jid in job_ids)
    try:
        res = GraphRunner(cfg, jobs, max_workers=2).run(
            now=datetime(2026, 12, 16, tzinfo=timezone.utc),
        )
        assert res["status"] == "SUCCEEDED"
        assert peak_active == 2

        # When two concurrent jobs both fail, the earliest canonical job's error wins even if later raised first.
        sync = threading.Barrier(2, timeout=5.0)
        f_jobs = (
            Job(
                "job_w1",
                "w1",
                lambda _c: (sync.wait(), time.sleep(0.03), (_ for _ in ()).throw(RuntimeError("first-canonical-error"))),
            ),
            Job(
                "job_w2",
                "w2",
                lambda _c: (sync.wait(), (_ for _ in ()).throw(KeyError("second-canonical-error"))),
            ),
        )
        with pytest.raises(RuntimeError, match="first-canonical-error"):
            GraphRunner(cfg, f_jobs, max_workers=2).run(
                now=datetime(2026, 12, 17, tzinfo=timezone.utc),
            )
    finally:
        unseal_tree(tmp_path)


@pytest.mark.parametrize("entry", ["graph", "launch"])
@pytest.mark.parametrize("removable", [True, False], ids=["removed", "still-there"])
def test_failed_metrics_write_drops_the_summary_of_an_earlier_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, removable: bool,
    entry: str,
) -> None:
    from appsec_review.reporting.telemetry.inputs import SUMMARY_PATH, load_inputs
    from appsec_review import observability
    from appsec_review.runtime import graph, launch

    cfg = load_config(_write_test_config(tmp_path, ("job_a",)))
    runner = GraphRunner(cfg, (Job("job_a", "a", lambda _ctx: {"ok_count": 1}, target_access=TargetAccess.NONE),))
    run_root = cfg.runtime.runs_dir / str(runner.run()["run_id"])
    assert load_inputs(run_root).summary_source == "summary.json"

    def full_disk(_run_root):
        raise OSError(28, "No space left on device")

    unlink = Path.unlink

    def held_open(path, *args, **kwargs):
        if path == run_root / SUMMARY_PATH:
            raise PermissionError(13, "The file is in use by another process")
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(graph if entry == "graph" else observability, "write_run_metrics", full_disk)
    if not removable:
        monkeypatch.setattr(Path, "unlink", held_open)
    if entry == "graph":
        runner._finish(run_root)
    else:
        launch._write_run_metrics(run_root)
    inputs = load_inputs(run_root)
    warning, = [record.getMessage() for record in caplog.records if "were not written" in record.getMessage()]
    assert ("is still there" in warning) is not removable
    assert inputs.summary_source == ("recomputed" if removable else "summary.json")
    assert ("metrics_summary_missing" in inputs.named_gaps) is removable
