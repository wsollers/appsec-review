"""Focused unit tests for ResourceGovernor io_slots>=6 lock-free staging and parallel UnitExecutor DAGs."""
from __future__ import annotations

from pathlib import Path
import threading
import time
from types import MappingProxyType

import pytest

from appsec_review.config import JobConfig, StepConfig, load_config
from appsec_review.observability import EventLog
from appsec_review.runtime import JobContext, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.runtime.execution_safety import ReviewStopped
from appsec_review.runtime.resources import Reservation, ResourceGovernor
import appsec_review.runtime.resources as resources_mod
import appsec_review.runtime.units as units_mod
from appsec_review.storage import canonical_json


REPO_ROOT = Path(__file__).resolve().parents[3]


def _make_job_context(
    tmp_path: Path,
    *,
    attempt_name: str,
    job_workers: int = 1,
    step_workers: dict[str, int] | None = None,
) -> JobContext:
    run_root = tmp_path / "runs" / "2026-12-15-0099"
    attempt_root = run_root / "jobs" / "job_unit_dag_test" / "default" / attempt_name
    attempt_root.mkdir(parents=True, exist_ok=True)
    steps = {
        step_id: StepConfig(
            step_id=step_id,
            workers=w,
            settings=MappingProxyType({}),
            tasks=MappingProxyType({}),
        )
        for step_id, w in (step_workers or {}).items()
    }
    cfg = JobConfig(
        job_id="job_unit_dag_test",
        name="unit_dag_test",
        workers=job_workers,
        schedule=None,
        settings=MappingProxyType({}),
        steps=MappingProxyType(steps),
    )
    return JobContext(
        run_id="2026-12-15-0099",
        attempt_id=attempt_name,
        trigger="unit-test",
        repository_root=REPO_ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=tmp_path / "metadata",
        orchestration=MappingProxyType({"system": "unit-test"}),
        config=cfg,
        events=EventLog(attempt_root / "logs" / "events.jsonl"),
    )


def test_parallel_four_independent_units_concurrency_and_byte_identical_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(units_mod, "_stamp", lambda: "2026-12-15T17:00:00+00:00")

    lock = threading.Lock()
    active = 0
    max_concurrent = 0

    def make_parallel_handler(idx: int):
        # 0.15s sleep + reverse jitter so u3 finishes first and u0 finishes last (0.69s serial total).
        delay = 0.15 + 0.015 * (3 - idx)

        def handler(unit: UnitContext) -> dict[str, object]:
            nonlocal active, max_concurrent
            with lock:
                active += 1
                if active > max_concurrent:
                    max_concurrent = active
            try:
                time.sleep(delay)
                return {
                    "index": idx,
                    "unit": unit.unit_id,
                    "gaps": [f"gap-from-u{idx}"],
                    "terminal_status": "COMPLETED_WITH_GAPS" if idx == 2 else "SUCCEEDED",
                }
            finally:
                with lock:
                    active -= 1

        return handler

    parallel_units = tuple(
        Unit(f"precompute.u{idx}", make_parallel_handler(idx)) for idx in range(4)
    )
    ctx_parallel = _make_job_context(
        tmp_path, attempt_name="attempt_0001", job_workers=1, step_workers={"precompute": 4}
    )
    t0 = time.monotonic()
    summary_parallel = UnitExecutor(parallel_units).execute(ctx_parallel)
    elapsed = time.monotonic() - t0

    assert max_concurrent >= 3, f"expected >=3 concurrent units, observed {max_concurrent}"
    assert elapsed < 0.35, f"expected parallel execution <0.35s (vs 0.69s serial), got {elapsed:.3f}s"

    serial_units = tuple(
        Unit(
            f"precompute.u{idx}",
            lambda unit, i=idx: {
                "index": i,
                "unit": unit.unit_id,
                "gaps": [f"gap-from-u{i}"],
                "terminal_status": "COMPLETED_WITH_GAPS" if i == 2 else "SUCCEEDED",
            },
        )
        for idx in range(4)
    )
    ctx_serial = _make_job_context(
        tmp_path, attempt_name="attempt_0002", job_workers=1, step_workers={"precompute": 1}
    )
    summary_serial = UnitExecutor(serial_units).execute(ctx_serial)

    assert canonical_json(summary_parallel) == canonical_json(summary_serial)
    assert list(summary_parallel["outputs"].keys()) == [f"precompute.u{i}" for i in range(4)]
    assert list(summary_parallel["units"].keys()) == [f"precompute.u{i}" for i in range(4)]
    assert (ctx_parallel.attempt_root / "gaps.jsonl").read_bytes() == (
        ctx_serial.attempt_root / "gaps.jsonl"
    ).read_bytes()


def test_diamond_dag_ordering_and_concurrent_gap_streaming(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(units_mod, "_stamp", lambda: "2026-12-15T17:01:00+00:00")

    starts: dict[str, float] = {}
    ends: dict[str, float] = {}
    ts_lock = threading.Lock()
    middle_barrier = threading.Barrier(2, timeout=3.0)

    def run_a(unit: UnitContext) -> dict[str, object]:
        with ts_lock:
            starts[unit.unit_id] = time.monotonic()
        time.sleep(0.03)
        with ts_lock:
            ends[unit.unit_id] = time.monotonic()
        return {"seed": 10, "terminal_status": "SUCCEEDED"}

    def make_middle(name: str, factor: int, extra_sleep: float):
        def handler(unit: UnitContext) -> dict[str, object]:
            with ts_lock:
                starts[unit.unit_id] = time.monotonic()
            seed_val = int(unit.output("diamond.a")["seed"])
            # Prove B and C execute concurrently after A completes.
            middle_barrier.wait()
            for idx in range(5):
                unit.record_gap(f"{name}-stream-gap-{idx}", scope_id=f"scope-{name}-{idx}")
            time.sleep(extra_sleep)
            with ts_lock:
                ends[unit.unit_id] = time.monotonic()
            return {
                "value": seed_val * factor,
                "gaps": [f"{name}-result-gap"],
                "terminal_status": "COMPLETED_WITH_GAPS",
            }

        return handler

    def run_d(unit: UnitContext) -> dict[str, object]:
        with ts_lock:
            starts[unit.unit_id] = time.monotonic()
        val_b = int(unit.output("diamond.b")["value"])
        val_c = int(unit.output("diamond.c")["value"])
        with ts_lock:
            ends[unit.unit_id] = time.monotonic()
        return {"combined": val_b + val_c, "terminal_status": "SUCCEEDED"}

    units_w4 = (
        Unit("diamond.a", run_a),
        Unit("diamond.b", make_middle("b", 2, 0.04), ("diamond.a",)),
        Unit("diamond.c", make_middle("c", 3, 0.01), ("diamond.a",)),
        Unit("diamond.d", run_d, ("diamond.b", "diamond.c")),
    )
    ctx_w4 = _make_job_context(
        tmp_path, attempt_name="attempt_0001", job_workers=4, step_workers={"diamond": 4}
    )
    summary_w4 = UnitExecutor(units_w4).execute(ctx_w4)

    assert starts["diamond.b"] >= ends["diamond.a"]
    assert starts["diamond.c"] >= ends["diamond.a"]
    assert starts["diamond.d"] >= max(ends["diamond.b"], ends["diamond.c"])
    assert summary_w4["outputs"]["diamond.d"]["combined"] == 50
    assert summary_w4["status"] == "COMPLETED_WITH_GAPS"

    recorded_gaps = list(iter_instance_gaps(ctx_w4.attempt_root))
    assert len(recorded_gaps) == 12
    reasons = {g.reason for g in recorded_gaps}
    assert reasons == {
        *{f"b-stream-gap-{i}" for i in range(5)},
        *{f"c-stream-gap-{i}" for i in range(5)},
        "b-result-gap",
        "c-result-gap",
    }

    # Verify byte-identical summary output against workers=1 on identical logical outputs.
    units_w1 = (
        Unit("diamond.a", lambda _u: {"seed": 10, "terminal_status": "SUCCEEDED"}),
        Unit(
            "diamond.b",
            lambda u: {
                "value": int(u.output("diamond.a")["seed"]) * 2,
                "gaps": ["b-result-gap"],
                "terminal_status": "COMPLETED_WITH_GAPS",
            },
            ("diamond.a",),
        ),
        Unit(
            "diamond.c",
            lambda u: {
                "value": int(u.output("diamond.a")["seed"]) * 3,
                "gaps": ["c-result-gap"],
                "terminal_status": "COMPLETED_WITH_GAPS",
            },
            ("diamond.a",),
        ),
        Unit(
            "diamond.d",
            lambda u: {
                "combined": int(u.output("diamond.b")["value"]) + int(u.output("diamond.c")["value"]),
                "terminal_status": "SUCCEEDED",
            },
            ("diamond.b", "diamond.c"),
        ),
    )
    ctx_w1 = _make_job_context(
        tmp_path, attempt_name="attempt_0002", job_workers=1, step_workers={"diamond": 1}
    )
    summary_w1 = UnitExecutor(units_w1).execute(ctx_w1)
    assert canonical_json(summary_w4) == canonical_json(summary_w1)


def test_parallel_failure_skips_dependents_and_review_stopped_halts_unstarted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(units_mod, "_stamp", lambda: "2026-12-15T17:02:00+00:00")

    def fail_a(_u: UnitContext) -> dict[str, object]:
        raise RuntimeError("boom in root A")

    units = (
        Unit("dag.a", fail_a),
        Unit("dag.b", lambda _u: {"ok": True}, ("dag.a",)),
        Unit("dag.c", lambda _u: {"ok": True}, ("dag.b",)),
        Unit("dag.independent", lambda _u: {"ok": True, "terminal_status": "SUCCEEDED"}),
    )
    ctx_par = _make_job_context(tmp_path, attempt_name="attempt_0001", step_workers={"dag": 4})
    ctx_ser = _make_job_context(tmp_path, attempt_name="attempt_0002", step_workers={"dag": 1})
    res_par = UnitExecutor(units).execute(ctx_par)
    res_ser = UnitExecutor(units).execute(ctx_ser)

    assert res_par["status"] == "FAILED"
    assert res_par["failed_units"] == ["dag.a"]
    assert res_par["skipped_units"] == ["dag.b", "dag.c"]
    assert res_par["outputs"] == {"dag.independent": {"ok": True, "terminal_status": "SUCCEEDED"}}
    assert canonical_json(res_par) == canonical_json(res_ser)

    launched: list[str] = []
    launch_lock = threading.Lock()

    def stop_first(unit: UnitContext) -> dict[str, object]:
        with launch_lock:
            launched.append(unit.unit_id)
        raise ReviewStopped("operator cancelled run")

    def unstarted_child(unit: UnitContext) -> dict[str, object]:
        with launch_lock:
            launched.append(unit.unit_id)
        return {"ok": True}

    stop_units = (
        Unit("halt.first", stop_first),
        Unit("halt.after_first", unstarted_child, ("halt.first",)),
    )
    ctx_stop = _make_job_context(tmp_path, attempt_name="attempt_0003", step_workers={"halt": 2})
    with pytest.raises(ReviewStopped, match="operator cancelled run"):
        UnitExecutor(stop_units).execute(ctx_stop)
    assert "halt.after_first" not in launched


def test_checked_in_toml_raises_io_slots_and_parallel_step_workers() -> None:
    cfg = load_config(REPO_ROOT / "appsec-review.toml")
    assert cfg.review_policy.resources.io_slots == 6
    assert cfg.review_policy.resources.cpu == 12
    assert cfg.review_policy.resources.memory_mb == 16384
    assert cfg.job("job_review_data_indexing").step("precompute").workers == 4
    assert cfg.job("job_threat_model_generation").step("facts").workers == 3
    assert cfg.job("job_ci_configuration_analysis").step("ci_analysis").workers >= 4


def test_resource_governor_six_concurrent_io_leases_tmp_ignored_and_atomic_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    budget = load_config(REPO_ROOT / "appsec-review.toml").review_policy.resources
    assert budget.io_slots >= 6

    metadata_root = tmp_path / "metadata"
    governor = ResourceGovernor(metadata_root, budget)
    events = EventLog(tmp_path / "events.jsonl")

    # Seed .tmp-* staging files (including partial/corrupt bytes) in leases/ to verify scan ignores them.
    governor.leases_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    stale_tmp_corrupt = governor.leases_dir / ".tmp-incomplete-staging.json"
    stale_tmp_corrupt.write_bytes(b'{"truncated": ')
    stale_tmp_huge = governor.leases_dir / ".tmp-99999999.json"
    stale_tmp_huge.write_text(
        '{"reservation":{"cpu":999,"memory_mb":999999,"io_slots":999},"limits":{"cpu":12,"memory_mb":16384,"io_slots":6}}',
        encoding="utf-8",
    )

    # Prove the calling thread NEVER holds admission.lock while staging + fsyncing lease JSON.
    from contextlib import contextmanager

    real_timed_fsync = resources_mod.timed_fsync
    real_bounded_lock = resources_mod.bounded_file_lock
    tls = threading.local()
    fsync_outside_lock_probes: list[bool] = []
    probe_lock = threading.Lock()

    @contextmanager
    def tracked_bounded_lock(lock_path: Path, timeout: float):
        with real_bounded_lock(lock_path, timeout):
            tls.holding_admission_lock = True
            try:
                yield
            finally:
                tls.holding_admission_lock = False

    def checked_timed_fsync(fd: int) -> None:
        outside = not getattr(tls, "holding_admission_lock", False)
        with probe_lock:
            fsync_outside_lock_probes.append(outside)
        real_timed_fsync(fd)

    monkeypatch.setattr(resources_mod, "bounded_file_lock", tracked_bounded_lock)
    monkeypatch.setattr(resources_mod, "timed_fsync", checked_timed_fsync)

    all_six_entered = threading.Barrier(6, timeout=5.0)
    sixth_wave_ready = threading.Event()
    release_first = threading.Event()
    release_rest = threading.Event()
    seventh_entered = threading.Event()
    errors: list[BaseException] = []
    err_lock = threading.Lock()

    def holder(idx: int) -> None:
        try:
            with governor.reserve(
                Reservation(cpu=2, memory_mb=1536, io_slots=1),
                events=events,
                action=f"scanner.slot_{idx}",
                timeout_seconds=5,
            ) as lease_id:
                assert (governor.leases_dir / f"{lease_id}.json").is_file()
                if all_six_entered.wait() == 0:
                    sixth_wave_ready.set()
                if idx == 0:
                    release_first.wait(timeout=5.0)
                elif idx == 1:
                    release_rest.wait(timeout=5.0)
                    raise RuntimeError("simulated worker error still cleans up lease")
                else:
                    release_rest.wait(timeout=5.0)
        except RuntimeError as exc:
            if "simulated worker error" not in str(exc):
                with err_lock:
                    errors.append(exc)
        except BaseException as exc:
            with err_lock:
                errors.append(exc)

    threads = [threading.Thread(target=holder, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()

    assert sixth_wave_ready.wait(timeout=5.0), f"6 io_slots=1 leases failed to enter concurrently: {errors}"
    committed_files = [
        p.name
        for p in governor.leases_dir.iterdir()
        if not p.name.startswith(".") and p.name.endswith(".json")
    ]
    assert len(committed_files) == 6

    def seventh_worker() -> None:
        try:
            with governor.reserve(
                Reservation(cpu=1, memory_mb=256, io_slots=1),
                events=events,
                action="scanner.slot_7",
                timeout_seconds=5,
            ) as lease_id:
                assert (governor.leases_dir / f"{lease_id}.json").is_file()
                seventh_entered.set()
        except BaseException as exc:
            with err_lock:
                errors.append(exc)

    t7 = threading.Thread(target=seventh_worker)
    t7.start()
    # 7th lease must remain blocked while all 6 io_slots are held.
    assert not seventh_entered.wait(timeout=0.12)

    # Releasing one slot must immediately admit the 7th lease.
    release_first.set()
    assert seventh_entered.wait(timeout=3.0), f"7th lease did not enter after slot release: {errors}"

    release_rest.set()
    for t in [*threads, t7]:
        t.join(timeout=5.0)
    assert not errors

    # Remove our synthetic test .tmp-* fixtures and verify zero committed lease files remain.
    stale_tmp_corrupt.unlink(missing_ok=True)
    stale_tmp_huge.unlink(missing_ok=True)
    assert list(governor.leases_dir.iterdir()) == []
    assert len(fsync_outside_lock_probes) == 7 and all(fsync_outside_lock_probes)
