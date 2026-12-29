"""Unit regressions for OOM/SIGKILL worker trapping, memory quiesce, retry, and gap degradation."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import closing
import ctypes
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import traceback
from types import SimpleNamespace
from typing import Any

from dagster._core.events import DagsterEvent, DagsterEventType, StepFailureData
from dagster._utils.error import SerializableErrorInfo
import pytest

import appsec_review
from appsec_review.config import AppConfig, load_config
from appsec_review.interchange import GAP_SCHEMA, ProducerStatus
from appsec_review.orchestration.dagster import fail_fast
from appsec_review.orchestration.dagster.adapter import _dagster_oom_guard_flags, _pool_for
from appsec_review.orchestration.dagster.fail_fast import SafetyExecutor, _executor_settings
from appsec_review.retrieval.index import INDEX_SCHEMA, MANIFEST_SCHEMA
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import (
    Artifact,
    Job,
    JobContext,
    JobRunner,
    TargetAccess,
    Unit,
    UnitContext,
    UnitExecutor,
)
from appsec_review.runtime.artifacts import (
    INSTANCE_STATUS_SCHEMA,
    iter_instance_gaps,
    read_instance_status,
    resolve_current_attempt,
    unseal_tree,
)
from appsec_review.runtime.execution_safety import ReviewStopped
from appsec_review.runtime.oom_guard import (
    OOM_GUARD_ENV,
    OOM_QUIESCE_MAX_SECONDS_ENV,
    OOM_QUIESCE_POLL_SECONDS_ENV,
    OOM_SCORE_ADJ_TARGET,
    OOM_WORKER_START_METHOD_ENV,
    REDUCED_CONCURRENCY_ENV,
    JobStoppedByFaultError,
    in_isolated_worker,
    quiesce_for_retry,
    run_in_isolated_worker,
    sample_memory_telemetry,
)
from appsec_review.signing.core import SignatureVerificationError
from appsec_review.signing.sitecustomize_shim import EXIT_VERIFICATION_FAILED
from appsec_review.storage import file_sha256, shard_receipts
from tests.capture_fakes import build_capture_toml


@pytest.fixture(autouse=True)
def _unseal_tmp_path_on_teardown(tmp_path: Path) -> Iterator[None]:
    yield
    unseal_tree(tmp_path)


def _load_minimal_config(
    root: Path,
    *,
    job_blocks: str,
    extra_toml: str = "",
) -> AppConfig:
    cfg_dir = root / "config_root"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = cfg_dir / "appsec-review.toml"
    sections = [
        "[runtime]",
        'runs_dir = "runs"',
        'data_dir = "data"',
        "",
        job_blocks.strip(),
        "",
    ]
    if extra_toml.strip():
        sections.extend([extra_toml.strip(), ""])
    sections.append(build_capture_toml())
    cfg_path.write_text("\n".join(sections), encoding="utf-8")
    return load_config(cfg_path, profile="dev", overlay="")


def _read_pipeline_events(run_root: Path) -> list[dict[str, Any]]:
    log_path = run_root / "data" / "logs" / "pipeline.jsonl"
    if not log_path.is_file():
        return []
    return [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _write_synthetic_cgroup_and_meminfo(
    base: Path,
    *,
    memory_current: int = 900_000_000,
    memory_max: int = 1_000_000_000,
    memory_peak: int = 980_000_000,
    oom_count: int = 3,
    oom_kill_count: int = 2,
    mem_available_kb: int = 4_096_000,
    mem_total_kb: int = 16_384_000,
) -> tuple[Path, Path, Path, Path]:
    cgroup_root = base / "cgroup"
    slice_dir = cgroup_root / "appsec.slice"
    leaf_dir = slice_dir / "worker.scope"
    leaf_dir.mkdir(parents=True, exist_ok=True)

    # Leaf sets memory.max to "max" so sample_memory_telemetry exercises ancestor fallback too.
    (leaf_dir / "memory.current").write_text(f"{memory_current}\n", encoding="utf-8")
    (leaf_dir / "memory.max").write_text("max\n", encoding="utf-8")
    (slice_dir / "memory.max").write_text(f"{memory_max}\n", encoding="utf-8")
    (leaf_dir / "memory.peak").write_text(f"{memory_peak}\n", encoding="utf-8")
    (leaf_dir / "memory.events").write_text(
        f"low 0\nhigh 1\nmax 2\noom {oom_count}\noom_kill {oom_kill_count}\noom_group_kill 0\n",
        encoding="utf-8",
    )

    proc_cgroup_path = base / "proc_self_cgroup"
    proc_cgroup_path.write_text("0::/appsec.slice/worker.scope\n", encoding="utf-8")

    meminfo_path = base / "meminfo"
    meminfo_path.write_text(
        f"MemTotal:       {mem_total_kb} kB\n"
        "MemFree:         1024000 kB\n"
        f"MemAvailable:    {mem_available_kb} kB\n",
        encoding="utf-8",
    )
    return cgroup_root, meminfo_path, proc_cgroup_path, leaf_dir


def test_memory_telemetry_and_quiesce_pressure_polling(tmp_path: Path) -> None:
    cgroup_root, meminfo_path, proc_cgroup_path, leaf_dir = _write_synthetic_cgroup_and_meminfo(
        tmp_path,
        memory_current=900_000_000,
        memory_max=1_000_000_000,
        memory_peak=980_000_000,
        oom_count=4,
        oom_kill_count=2,
        mem_available_kb=4_096_000,
        mem_total_kb=16_384_000,
    )

    snap = sample_memory_telemetry(
        cgroup_root=cgroup_root,
        meminfo_path=meminfo_path,
        proc_cgroup_path=proc_cgroup_path,
    )
    assert snap.cgroup_memory_current == 900_000_000
    assert snap.cgroup_memory_max == 1_000_000_000
    assert snap.cgroup_memory_peak == 980_000_000
    assert snap.cgroup_oom_count == 4
    assert snap.cgroup_oom_kill_count == 2
    assert snap.mem_available_bytes == 4_096_000 * 1024
    assert snap.mem_total_bytes == 16_384_000 * 1024

    cleanup_dir = tmp_path / "attempt_scratch"
    (cleanup_dir / ".sqlite_tmp").mkdir(parents=True)
    (cleanup_dir / ".sqlite_tmp" / "spill.db").write_bytes(b"spill")
    (cleanup_dir / ".building-links.sqlite").write_bytes(b"partial")
    (cleanup_dir / "partial.json.tmp").write_bytes(b"{")
    preserved_file = cleanup_dir / "claim.json"
    preserved_file.write_text('{"ok": true}\n', encoding="utf-8")

    # Step memory.current across polls: 900 MB -> 760 MB (>= 0.75 * 1000 MB) -> 740 MB (< 750 MB).
    scheduled_currents = [760_000_000, 740_000_000]
    slept_slices: list[float] = []
    fake_now = 100.0

    def fake_clock() -> float:
        return fake_now

    def fake_sleep(seconds: float) -> None:
        nonlocal fake_now
        slept_slices.append(seconds)
        fake_now += seconds
        idx = min(len(slept_slices) - 1, len(scheduled_currents) - 1)
        (leaf_dir / "memory.current").write_text(f"{scheduled_currents[idx]}\n", encoding="utf-8")

    quiesce_ms, mem_before, mem_after = quiesce_for_retry(
        cleanup_dirs=(cleanup_dir,),
        max_wait_seconds=12.0,
        poll_interval_seconds=1.0,
        telemetry_fn=lambda: sample_memory_telemetry(
            cgroup_root=cgroup_root,
            meminfo_path=meminfo_path,
            proc_cgroup_path=proc_cgroup_path,
        ),
        sleep_fn=fake_sleep,
        clock_fn=fake_clock,
    )

    assert slept_slices == [1.0, 1.0]
    assert quiesce_ms == 2000
    assert mem_before.cgroup_memory_current == 900_000_000
    assert mem_after.cgroup_memory_current == 740_000_000
    assert mem_after.cgroup_memory_max == 1_000_000_000
    assert mem_after.cgroup_memory_current < 0.75 * mem_after.cgroup_memory_max

    assert not (cleanup_dir / ".sqlite_tmp").exists()
    assert not (cleanup_dir / ".building-links.sqlite").exists()
    assert not (cleanup_dir / "partial.json.tmp").exists()
    assert preserved_file.is_file()


_COUNT_C_HEAPS = """
import ctypes, os, sys, threading
from pathlib import Path
from appsec_review.runtime.oom_guard import retry_environment_overrides, run_in_isolated_worker

folder = Path(sys.argv[1])

def heaps():
    libc = ctypes.CDLL(None)
    libc.malloc.restype = libc.fopen.restype = ctypes.c_void_p
    together = threading.Barrier(12)
    def allocate():
        together.wait()
        libc.malloc(ctypes.c_size_t(4096))
        together.wait()
    threads = [threading.Thread(target=allocate) for _ in range(12)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    stream = ctypes.c_void_p(libc.fopen(os.fsencode(folder / "heaps.xml"), b"w"))
    libc.malloc_info(0, stream)
    libc.fclose(stream)
    return (folder / "heaps.xml").read_text().count("<heap nr=")

for overrides in (retry_environment_overrides(folder / "sqlite"), {}):
    print(run_in_isolated_worker(heaps, scratch_root=folder / "scratch", env_overrides=overrides,
                                 start_method="fork")[1])
"""


def test_the_retry_worker_really_gets_the_smaller_number_of_c_heaps(tmp_path: Path) -> None:
    if not hasattr(ctypes.CDLL(None), "malloc_info"):
        pytest.skip("needs the GNU C library")
    environment = {key: value for key, value in os.environ.items() if key != "MALLOC_ARENA_MAX"}
    # A fresh process, because heaps of earlier threads are inherited by a fork.
    done = subprocess.run(
        [sys.executable, "-c", _COUNT_C_HEAPS, str(tmp_path)], capture_output=True, text=True, timeout=60,
        env={**environment, "PYTHONPATH": str(Path(appsec_review.__file__).parents[1])})
    assert done.returncode == 0, done.stderr
    retry, normal = map(int, done.stdout.split())
    assert retry == 2 < normal


def test_a_fail_closed_error_still_shows_where_the_worker_failed(tmp_path: Path) -> None:
    def lane() -> None:
        try:
            {}["lost_key"]
        except KeyError as exc:
            raise IntegrityError("review execution contract failed: KeyError") from exc

    with pytest.raises(IntegrityError) as caught:
        run_in_isolated_worker(lane, scratch_root=tmp_path, start_method="fork")

    shown = "".join(traceback.format_exception(caught.value))
    assert '{}["lost_key"]' in shown and "KeyError: 'lost_key'" in shown


def test_single_sigkill_traps_quiesces_and_retries_at_reduced_concurrency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(OOM_QUIESCE_MAX_SECONDS_ENV, "0.05")
    monkeypatch.setenv(OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")
    monkeypatch.setenv(OOM_WORKER_START_METHOD_ENV, "fork")
    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)

    cfg = _load_minimal_config(
        tmp_path,
        job_blocks="""
[jobs.job_sigkill_retry]
name = "sigkill_retry"
workers = 6

[jobs.job_sigkill_retry.steps.work]
workers = 4

[jobs.job_sigkill_retry.steps.work.tasks.execute]
workers = 4
""",
    )

    state_dir = tmp_path / "worker_observations"
    state_dir.mkdir(parents=True, exist_ok=True)
    counter_path = state_dir / "attempts.log"
    attempt1_obs_path = state_dir / "attempt_1.json"

    def flaky_sigkill_unit(unit_ctx: UnitContext) -> dict[str, Any]:
        with counter_path.open("a", encoding="utf-8") as handle:
            handle.write("x\n")
            handle.flush()
        call_number = len(counter_path.read_text(encoding="utf-8").splitlines())
        oom_score_adj = int(Path("/proc/self/oom_score_adj").read_text(encoding="ascii").strip())
        context = unit_ctx.job
        snapshot = {
            "call_number": call_number,
            "in_isolated_worker": in_isolated_worker(),
            "oom_score_adj": oom_score_adj,
            "reduced_concurrency_env": os.environ.get(REDUCED_CONCURRENCY_ENV),
            "omp_num_threads": os.environ.get("OMP_NUM_THREADS"),
            "openblas_num_threads": os.environ.get("OPENBLAS_NUM_THREADS"),
            "job_workers": context.config.workers,
            "step_workers": context.config.steps["work"].workers,
            "task_workers": context.config.steps["work"].tasks["execute"].workers,
        }
        if call_number == 1:
            attempt1_obs_path.write_text(json.dumps(snapshot), encoding="utf-8")
            os.kill(os.getpid(), signal.SIGKILL)
        return snapshot

    units = (Unit("work.execute", flaky_sigkill_unit),)
    job = Job(
        "job_sigkill_retry",
        "sigkill_retry",
        UnitExecutor(units).execute,
        units=units,
        target_access=TargetAccess.NONE,
    )

    runner = JobRunner(cfg, oom_guard=True)
    claim = runner.begin_attempt(job)
    unit_result = runner.execute_unit(job, claim, "work.execute")
    outcome = runner.finalize_attempt(job, claim)

    attempt1_obs = json.loads(attempt1_obs_path.read_text(encoding="utf-8"))
    assert attempt1_obs["call_number"] == 1
    assert attempt1_obs["in_isolated_worker"] is True
    assert attempt1_obs["oom_score_adj"] == OOM_SCORE_ADJ_TARGET == 500
    assert attempt1_obs["reduced_concurrency_env"] is None
    assert attempt1_obs["job_workers"] == 6
    assert attempt1_obs["step_workers"] == 4
    assert attempt1_obs["task_workers"] == 4

    assert unit_result["call_number"] == 2
    assert unit_result["in_isolated_worker"] is True
    assert unit_result["oom_score_adj"] == OOM_SCORE_ADJ_TARGET == 500
    assert unit_result["reduced_concurrency_env"] == "1"
    assert unit_result["omp_num_threads"] == "1"
    assert unit_result["openblas_num_threads"] == "1"
    assert unit_result["job_workers"] == 2
    assert unit_result["step_workers"] == 2
    assert unit_result["task_workers"] == 1

    run_root = runner.runs.resolve(str(claim["run_id"]))
    events = _read_pipeline_events(run_root)
    by_type = {ev["event_type"]: ev for ev in events}
    event_order = [
        ev["event_type"]
        for ev in events
        if ev["event_type"]
        in {
            "EXECUTION_FAULT_TRAPPED",
            "EXECUTION_QUIESCED_FOR_RETRY",
            "EXECUTION_RETRY_STARTED",
            "EXECUTION_RETRY_OUTCOME",
        }
    ]
    assert event_order == [
        "EXECUTION_FAULT_TRAPPED",
        "EXECUTION_QUIESCED_FOR_RETRY",
        "EXECUTION_RETRY_STARTED",
        "EXECUTION_RETRY_OUTCOME",
    ]

    trapped = by_type["EXECUTION_FAULT_TRAPPED"]
    assert trapped["details"]["fault_type"] == "oom_sigkill"
    assert trapped["details"]["exit_code"] == -9
    assert trapped["details"]["signal_name"] == "SIGKILL"
    assert trapped["details"]["attempt_number"] == 1

    quiesced = by_type["EXECUTION_QUIESCED_FOR_RETRY"]
    assert quiesced["details"]["unit_id"] == "work.execute"
    assert isinstance(quiesced["details"]["quiesce_ms"], int)

    retry_started = by_type["EXECUTION_RETRY_STARTED"]
    assert retry_started["details"]["attempt_number"] == 2
    assert retry_started["details"]["reduced_concurrency"] is True
    assert retry_started["details"]["env_overrides"][REDUCED_CONCURRENCY_ENV] == "1"
    assert retry_started["details"]["env_overrides"]["OMP_NUM_THREADS"] == "1"

    retry_outcome = by_type["EXECUTION_RETRY_OUTCOME"]
    assert retry_outcome["details"]["attempt_number"] == 2
    assert retry_outcome["details"]["outcome"] == ProducerStatus.SUCCEEDED.value
    assert retry_outcome["details"]["exit_code"] == 0

    assert outcome["status"]["terminal_status"] == ProducerStatus.SUCCEEDED.value
    status_doc = read_instance_status(run_root, job.job_id, "default")
    assert status_doc is not None
    assert status_doc["terminal_status"] == ProducerStatus.SUCCEEDED.value
    assert status_doc["gap_count"] == 0
    assert status_doc["retry_required"] is False


def test_double_sigkill_degrades_to_completed_with_gaps_and_synthesizes_placeholders(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(OOM_QUIESCE_MAX_SECONDS_ENV, "0.05")
    monkeypatch.setenv(OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")
    monkeypatch.setenv(OOM_WORKER_START_METHOD_ENV, "fork")

    cfg = _load_minimal_config(
        tmp_path,
        job_blocks="""
[jobs.job_producer]
name = "producer"
workers = 2

[jobs.job_consumer]
name = "consumer"
workers = 1
""",
    )

    art_sqlite = Artifact(
        "job_producer",
        "links_shard",
        "*.sqlite",
        kind="sqlite",
        disposition="indexed",
        indexes=("links",),
    )
    art_manifest = Artifact(
        "job_producer",
        "index_manifest",
        "index-manifest.json",
        kind="json",
        schema=MANIFEST_SCHEMA,
    )
    art_json = Artifact(
        "job_producer",
        "summary_doc",
        "summary.json",
        kind="json",
        schema="appsec-review/test-summary/1",
    )
    art_jsonl = Artifact(
        "job_producer",
        "findings_stream",
        "*.jsonl",
        kind="jsonl",
    )
    produced_artifacts = (art_sqlite, art_manifest, art_json, art_jsonl)

    state_dir = tmp_path / "double_sigkill_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    unit1_counter = state_dir / "unit1_calls.log"
    unit2_counter = state_dir / "unit2_calls.log"

    def always_sigkill_unit(unit_ctx: UnitContext) -> dict[str, Any]:
        with unit1_counter.open("a", encoding="utf-8") as handle:
            handle.write("kill\n")
            handle.flush()
        # Simulate a half-written JSON file and a torn gaps.jsonl tail left behind right before SIGKILL.
        corrupt_json = unit_ctx.job.output_file(art_json, "summary.json")
        corrupt_json.write_text('{"truncated": ', encoding="utf-8")
        with (unit_ctx.job.attempt_root / "gaps.jsonl").open("ab") as g_handle:
            g_handle.write(b'{"gap_id": "incomplete_tail_without_newline"')
            g_handle.flush()
        os.kill(os.getpid(), signal.SIGKILL)
        return {}  # pragma: no cover

    def downstream_unit_should_fast_propagate(_unit_ctx: UnitContext) -> dict[str, Any]:
        with unit2_counter.open("a", encoding="utf-8") as handle:
            handle.write("ran\n")
            handle.flush()
        raise AssertionError("downstream unit handler should be bypassed when predecessor degraded")

    producer_units = (
        Unit("build.links", always_sigkill_unit),
        Unit(
            "publish.manifest",
            downstream_unit_should_fast_propagate,
            dependencies=("build.links",),
        ),
    )
    producer_job = Job(
        "job_producer",
        "producer",
        UnitExecutor(producer_units).execute,
        produces=produced_artifacts,
        units=producer_units,
        target_access=TargetAccess.NONE,
    )

    runner = JobRunner(cfg, oom_guard=True)
    claim = runner.begin_attempt(producer_job)
    run_id = str(claim["run_id"])
    run_root = runner.runs.resolve(run_id)

    unit1_out = runner.execute_unit(producer_job, claim, "build.links")
    assert len(unit1_counter.read_text(encoding="utf-8").splitlines()) == 2
    assert unit1_out["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    assert unit1_out["degraded_after_retry_fault"] is True

    # Downstream unit inside the same job fast-propagates COMPLETED_WITH_GAPS without crashing.
    unit2_out = runner.execute_unit(producer_job, claim, "publish.manifest")
    assert not unit2_counter.exists()
    assert unit2_out["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    assert unit2_out["degraded_after_retry_fault"] is True
    assert unit2_out["degraded_upstream_units"] == ["build.links"]

    outcome = runner.finalize_attempt(producer_job, claim)
    assert outcome["status"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    assert outcome["status"]["gap_count"] >= 1
    assert outcome["status"]["retry_required"] is False

    current_dir = resolve_current_attempt(run_root, "job_producer", "default")
    current_link = run_root / "jobs" / "job_producer" / "default" / "current"
    assert current_link.is_symlink()
    assert os.readlink(current_link) == "attempt_0001"
    assert current_dir is not None and current_dir.name == "attempt_0001"

    sealed_status = read_instance_status(run_root, "job_producer", "default")
    assert sealed_status is not None
    assert sealed_status["schema"] == INSTANCE_STATUS_SCHEMA
    assert sealed_status["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    assert sealed_status["gap_count"] >= 1
    assert sealed_status["retryable_gap_count"] == 0
    assert sealed_status["retry_required"] is False

    events = _read_pipeline_events(run_root)
    retry_outcomes = [
        ev for ev in events if ev["event_type"] == "EXECUTION_RETRY_OUTCOME"
    ]
    assert len(retry_outcomes) == 1
    assert retry_outcomes[0]["details"]["outcome"] == "FAULTED_AGAIN"
    assert retry_outcomes[0]["details"]["exit_code"] == -9
    assert retry_outcomes[0]["details"]["signal_name"] == "SIGKILL"

    degraded_events = [
        ev for ev in events if ev["event_type"] == "JOB_DEGRADED_PROCEED_WITH_GAPS"
    ]
    assert len(degraded_events) == 1
    assert degraded_events[0]["job_id"] == "job_producer"
    assert degraded_events[0]["attempt_id"] == "attempt_0001"
    assert degraded_events[0]["details"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    assert set(degraded_events[0]["details"]["synthesized_artifacts"]) == {
        "links_shard",
        "index_manifest",
        "summary_doc",
        "findings_stream",
    }

    gaps = list(iter_instance_gaps(current_dir))
    assert len(gaps) >= 1
    assert all(gap.schema == GAP_SCHEMA for gap in gaps)
    assert all(gap.retryable is False for gap in gaps)
    assert any(
        "degraded to COMPLETED_WITH_GAPS after retry fault" in gap.reason
        and gap.unit_id == "build.links"
        for gap in gaps
    )

    observed_consumer: dict[str, Any] = {}

    def consumer_handler(ctx: JobContext) -> dict[str, Any]:
        for art in produced_artifacts:
            resolved_inputs = ctx.inputs(art)
            required_inputs = ctx.require_inputs(art)
            assert len(resolved_inputs) == 1
            assert resolved_inputs == required_inputs
            assert (stat.S_IMODE(resolved_inputs[0].path.stat().st_mode) & 0o222) == 0

        sqlite_items = ctx.sqlite_inputs(art_sqlite)
        assert len(sqlite_items) == 1
        with closing(sqlite_items[0].connect_sqlite()) as conn:
            meta = {
                str(row["key"]): str(row["value"])
                for row in conn.execute("SELECT key, value FROM metadata").fetchall()
            }
            cov_rows = [
                (str(row["area"]), str(row["status"]), str(row["gap"]))
                for row in conn.execute("SELECT area, status, gap FROM coverage").fetchall()
            ]

        manifest_docs = ctx.read_json_inputs(art_manifest)
        summary_docs = ctx.read_json_inputs(art_json)
        jsonl_rows = list(ctx.iter_jsonl_inputs(art_jsonl))
        up_statuses = ctx.upstream_statuses("job_producer")
        up_gaps = list(ctx.iter_upstream_gaps("job_producer"))

        observed_consumer["sqlite_meta"] = meta
        observed_consumer["sqlite_coverage"] = cov_rows
        observed_consumer["manifest_docs"] = manifest_docs
        observed_consumer["summary_docs"] = summary_docs
        observed_consumer["jsonl_rows"] = jsonl_rows
        observed_consumer["upstream_statuses"] = up_statuses
        observed_consumer["upstream_gaps"] = up_gaps
        return {"consumed": True}

    consumer_job = Job(
        "job_consumer",
        "consumer",
        consumer_handler,
        consumes=produced_artifacts,
        target_access=TargetAccess.NONE,
    )
    consumer_runner = JobRunner(cfg, oom_guard=False)
    consumer_claim = consumer_runner.begin_attempt(consumer_job, run_id=run_id)
    consumer_outcome = consumer_runner.finalize_attempt(consumer_job, consumer_claim)
    assert consumer_outcome["status"]["terminal_status"] == ProducerStatus.SUCCEEDED.value

    assert observed_consumer["sqlite_meta"]["name"] == "links"
    assert observed_consumer["sqlite_meta"]["schema"] == INDEX_SCHEMA
    assert len(observed_consumer["sqlite_coverage"]) == 1
    cov_area, cov_status, cov_gap = observed_consumer["sqlite_coverage"][0]
    assert cov_area == "job_producer:links_shard"
    assert cov_status == "unavailable"
    assert "degraded to COMPLETED_WITH_GAPS after retry fault" in cov_gap

    assert len(observed_consumer["manifest_docs"]) == 1
    manifest_inst, manifest_doc = observed_consumer["manifest_docs"][0]
    assert manifest_inst == "default"
    assert manifest_doc["schema"] == MANIFEST_SCHEMA
    assert len(manifest_doc["indexes"]) == 1
    assert manifest_doc["indexes"][0]["name"] == "links"
    assert manifest_doc["indexes"][0]["producer"]["degraded"] is True

    assert len(observed_consumer["summary_docs"]) == 1
    summary_inst, summary_doc = observed_consumer["summary_docs"][0]
    assert summary_inst == "default"
    assert summary_doc["degraded"] is True
    assert summary_doc["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    assert observed_consumer["jsonl_rows"] == []

    assert (
        observed_consumer["upstream_statuses"]["default"]["terminal_status"]
        == ProducerStatus.COMPLETED_WITH_GAPS.value
    )
    assert len(observed_consumer["upstream_gaps"]) >= 1
    assert all(
        inst == "default" and gap.schema == GAP_SCHEMA and gap.retryable is False
        for inst, gap in observed_consumer["upstream_gaps"]
    )


@pytest.mark.parametrize("stop_on_fault", [False, True])
def test_a_second_fault_stops_only_jobs_the_review_cannot_do_without(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stop_on_fault: bool,
) -> None:
    monkeypatch.setenv(OOM_QUIESCE_MAX_SECONDS_ENV, "0.05")
    monkeypatch.setenv(OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")
    monkeypatch.setenv(OOM_WORKER_START_METHOD_ENV, "fork")
    cfg = _load_minimal_config(
        tmp_path,
        job_blocks="""
[jobs.job_essential]
name = "essential"
workers = 1
""",
    )
    calls_path = tmp_path / "calls.log"

    def failing_unit(_unit_ctx: UnitContext) -> dict[str, Any]:
        with calls_path.open("a", encoding="utf-8") as handle:
            handle.write("attempt\n")
        raise ValueError("planning rejected the inventory")

    units = (Unit("plan.inventory", failing_unit),)
    job = Job(
        "job_essential",
        "essential",
        UnitExecutor(units).execute,
        units=units,
        target_access=TargetAccess.NONE,
        stop_on_fault=stop_on_fault,
    )
    runner = JobRunner(cfg, oom_guard=True)
    claim = runner.begin_attempt(job)
    run_root = runner.runs.resolve(str(claim["run_id"]))

    if stop_on_fault:
        with pytest.raises(JobStoppedByFaultError, match="job_essential.plan.inventory.*rejected the inventory"):
            runner.execute_unit(job, claim, "plan.inventory")
        assert read_instance_status(run_root, "job_essential", "default") is None
    else:
        runner.execute_unit(job, claim, "plan.inventory")
        outcome = runner.finalize_attempt(job, claim)
        assert outcome["status"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value

    assert calls_path.read_text(encoding="utf-8").splitlines() == ["attempt", "attempt"]
    outcomes = [event for event in _read_pipeline_events(run_root)
                if event["event_type"] == "EXECUTION_RETRY_OUTCOME"]
    assert [("stopping the review" in event["message"]) for event in outcomes] == [stop_on_fault]


@pytest.mark.parametrize(
    ("failure_kind", "expected_exc"),
    (
        ("exit_78", SignatureVerificationError),
        ("permission_error", PermissionError),
        ("review_stopped", ReviewStopped),
        ("signature_error", SignatureVerificationError),
    ),
    ids=("exit_78", "permission_error", "review_stopped", "signature_error"),
)
def test_fail_closed_exceptions_and_exit_78_never_retry_or_degrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure_kind: str,
    expected_exc: type[BaseException],
) -> None:
    monkeypatch.setenv(OOM_QUIESCE_MAX_SECONDS_ENV, "0.05")
    monkeypatch.setenv(OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")
    monkeypatch.setenv(OOM_WORKER_START_METHOD_ENV, "fork")

    cfg = _load_minimal_config(
        tmp_path,
        job_blocks="""
[jobs.job_fail_closed]
name = "fail_closed"
workers = 2
""",
    )
    calls_path = tmp_path / f"calls_{failure_kind}.log"

    def fail_closed_unit(_unit_ctx: UnitContext) -> dict[str, Any]:
        with calls_path.open("a", encoding="utf-8") as handle:
            handle.write("attempt\n")
            handle.flush()
        if failure_kind == "exit_78":
            os._exit(EXIT_VERIFICATION_FAILED)
        if failure_kind == "permission_error":
            raise PermissionError("custody directory is group-writable")
        if failure_kind == "review_stopped":
            raise ReviewStopped("stop-on-first-error cancellation")
        if failure_kind == "signature_error":
            raise SignatureVerificationError("ed25519 module signature mismatch")
        raise AssertionError(f"unexpected failure_kind: {failure_kind}")  # pragma: no cover

    units = (Unit("work.execute", fail_closed_unit),)
    job = Job(
        "job_fail_closed",
        "fail_closed",
        UnitExecutor(units).execute,
        units=units,
        target_access=TargetAccess.NONE,
    )

    runner = JobRunner(cfg, oom_guard=True)
    claim = runner.begin_attempt(job)
    with pytest.raises(expected_exc):
        runner.execute_unit(job, claim, "work.execute")

    assert len(calls_path.read_text(encoding="utf-8").splitlines()) == 1

    run_root = runner.runs.resolve(str(claim["run_id"]))
    events = _read_pipeline_events(run_root)
    event_types = {ev["event_type"] for ev in events}
    assert event_types.isdisjoint(
        {
            "EXECUTION_FAULT_TRAPPED",
            "EXECUTION_QUIESCED_FOR_RETRY",
            "EXECUTION_RETRY_STARTED",
            "EXECUTION_RETRY_OUTCOME",
            "JOB_DEGRADED_PROCEED_WITH_GAPS",
        }
    )
    current_link = run_root / "jobs" / "job_fail_closed" / "default" / "current"
    assert not current_link.exists() and not current_link.is_symlink()
    assert read_instance_status(run_root, "job_fail_closed", "default") is None


def test_pool_routing_and_reduced_concurrency_executor_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _pool_for("load.accepted_inputs", "job_review_data_indexing") == "index"
    assert _pool_for("links.cross_domain", "job_review_data_indexing") == "index"
    for precompute_unit in (
        "precompute.artifact_inventory",
        "precompute.build_provenance",
        "precompute.scanner_correlation",
        "precompute.threat_boundaries",
    ):
        assert _pool_for(precompute_unit, "job_review_data_indexing") == "index"
    assert _pool_for("publish.inventory_index", "job_review_data_indexing") == "lifecycle"

    monkeypatch.delenv(OOM_GUARD_ENV, raising=False)
    mp_ctx = SimpleNamespace(dagster_run=SimpleNamespace(run_config={"execution": {"multiprocess": {}}}))
    in_proc_ctx = SimpleNamespace(dagster_run=SimpleNamespace(run_config={"execution": {"in_process": {}}}))
    assert _dagster_oom_guard_flags(mp_ctx) == {"oom_guard": True}
    assert _dagster_oom_guard_flags(in_proc_ctx) == {
        "oom_guard": False,
        "_in_process_dagster": True,
    }

    cfg = _load_minimal_config(
        tmp_path,
        job_blocks="""
[jobs.job_fixture]
name = "fixture"
workers = 2
""",
        extra_toml="""
[orchestration.dagster]
executor = "multiprocess"
max_concurrent = 8

[orchestration.dagster.pools]
index = 4
lifecycle = 1
scanner = 6
""",
    )

    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)
    normal_settings = _executor_settings(cfg)
    assert normal_settings["max_concurrent"] == 8
    normal_pools = {
        entry["value"]: entry["limit"] for entry in normal_settings["tag_concurrency_limits"]
    }
    assert normal_pools == {"index": 4, "lifecycle": 1, "scanner": 6}

    monkeypatch.setenv(REDUCED_CONCURRENCY_ENV, "1")
    reduced_settings = _executor_settings(cfg)
    assert reduced_settings["max_concurrent"] == 2
    reduced_pools = {
        entry["value"]: entry["limit"] for entry in reduced_settings["tag_concurrency_limits"]
    }
    assert reduced_pools == {"index": 2, "lifecycle": 1, "scanner": 2}
    assert all(limit <= 2 for limit in reduced_pools.values())


def test_safety_executor_backstop_logs_and_seals_outer_child_process_crash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cgroup_root, meminfo_path, proc_cgroup_path, _leaf_dir = _write_synthetic_cgroup_and_meminfo(
        tmp_path,
        memory_current=950_000_000,
        memory_max=1_000_000_000,
        memory_peak=999_000_000,
        oom_count=5,
        oom_kill_count=3,
        mem_available_kb=512_000,
        mem_total_kb=8_192_000,
    )
    monkeypatch.setattr(
        fail_fast,
        "sample_memory_telemetry",
        lambda: sample_memory_telemetry(
            cgroup_root=cgroup_root,
            meminfo_path=meminfo_path,
            proc_cgroup_path=proc_cgroup_path,
        ),
    )

    cfg = _load_minimal_config(
        tmp_path,
        job_blocks="""
[jobs.job_review_data_indexing]
name = "review_data_indexing"
workers = 2

[jobs.job_sibling_running]
name = "sibling_running"
workers = 1
""",
    )
    units = (Unit("load.accepted_inputs", lambda _u: {"ok": True}),)
    job = Job(
        "job_review_data_indexing",
        "review_data_indexing",
        UnitExecutor(units).execute,
        units=units,
        target_access=TargetAccess.NONE,
    )

    dagster_run_id = "d4657e00-1111-4222-8333-444455556666"
    runner = JobRunner(cfg, oom_guard=False)
    claim = runner.begin_attempt(
        job,
        orchestration={
            "system": "dagster",
            "run_id": dagster_run_id,
            "workflow": "review",
            "node": "review_data_indexing__begin",
        },
    )
    run_id = str(claim["run_id"])
    sibling_units = (Unit("work.execute", lambda _u: {"ok": True}),)
    sibling_job = Job(
        "job_sibling_running",
        "sibling_running",
        UnitExecutor(sibling_units).execute,
        units=sibling_units,
        target_access=TargetAccess.NONE,
    )
    sibling_claim = runner.begin_attempt(
        sibling_job,
        run_id=run_id,
        orchestration={
            "system": "dagster",
            "run_id": dagster_run_id,
            "workflow": "review",
            "node": "sibling_running__begin",
        },
    )
    run_root = runner.runs.resolve(run_id)
    attempt_root = run_root / str(claim["attempt_path"])
    sibling_attempt_root = run_root / str(sibling_claim["attempt_path"])
    status_path = attempt_root / "status.json"
    current_link = attempt_root.parent / "current"

    assert attempt_root.name == "attempt_0001"
    assert (attempt_root / "claim.json").is_file()
    assert not status_path.exists()
    assert not current_link.exists()

    step_key = "review_data_indexing__load__accepted_inputs"
    crash_err = SerializableErrorInfo(
        message=(
            f"ChildProcessCrashException: Child process for step {step_key} "
            "terminated by signal 9 (SIGKILL).\n"
        ),
        stack=[],
        cls_name="ChildProcessCrashException",
    )
    step_failure_event = DagsterEvent(
        event_type_value=DagsterEventType.STEP_FAILURE.value,
        job_name="review",
        step_key=step_key,
        event_specific_data=StepFailureData(error=crash_err, user_failure_data=None),
    )

    class _CrashingDelegate:
        retries = None
        step_dependency_config = None

        @staticmethod
        def execute(_plan_context: Any, _execution_plan: Any) -> Iterator[DagsterEvent]:
            yield step_failure_event

    dagster_run = SimpleNamespace(
        run_id=dagster_run_id,
        run_config={},
        tags={
            "appsec/application_run_id": run_id,
            "appsec/trigger": "manual",
        },
    )
    plan_context = SimpleNamespace(run_id=dagster_run_id, dagster_run=dagster_run)
    execution_plan = SimpleNamespace(
        step_keys_to_execute=[step_key],
        step_dict_by_key={step_key: object()},
    )

    emitted = list(SafetyExecutor(_CrashingDelegate(), cfg).execute(plan_context, execution_plan))
    assert emitted == [step_failure_event]

    assert status_path.is_file()
    assert (stat.S_IMODE(status_path.lstat().st_mode) & 0o222) == 0
    status_doc = json.loads(status_path.read_text(encoding="utf-8"))
    assert status_doc["schema"] == INSTANCE_STATUS_SCHEMA
    assert status_doc["terminal_status"] == ProducerStatus.FAILED.value
    assert status_doc["job_id"] == "job_review_data_indexing"
    assert status_doc["attempt_id"] == "attempt_0001"
    assert status_doc["retry_required"] is True
    assert status_doc["error"]["type"] == "ChildProcessCrashException"

    assert not current_link.exists() and not current_link.is_symlink()

    events = _read_pipeline_events(run_root)
    crash_events = [
        ev for ev in events if ev["event_type"] == "DAGSTER_CHILD_PROCESS_CRASH"
    ]
    assert len(crash_events) == 1
    crash_rec = crash_events[0]
    assert crash_rec["level"] == "ERROR"
    assert crash_rec["job_id"] == "job_review_data_indexing"
    assert crash_rec["attempt_id"] == "attempt_0001"
    assert crash_rec["step_id"] == step_key
    details = crash_rec["details"]
    assert details["dagster_run_id"] == dagster_run_id
    assert details["step_key"] == step_key
    assert details["error_cls"] == "ChildProcessCrashException"
    assert details["sealed_attempts"] == ["job_review_data_indexing/default/attempt_0001"]
    assert details["cgroup_memory_current"] == 950_000_000
    assert details["cgroup_memory_max"] == 1_000_000_000
    assert details["cgroup_memory_peak"] == 999_000_000
    assert details["cgroup_oom_count"] == 5
    assert details["cgroup_oom_kill_count"] == 3
    assert details["mem_available_bytes"] == 512_000 * 1024
    assert details["mem_total_bytes"] == 8_192_000 * 1024
    assert not (sibling_attempt_root / "status.json").exists()


_SHARDS = Artifact("job_shard_finish", "shards", "*.sqlite", kind="sqlite")
_NOTES = Artifact("job_shard_finish", "notes", "notes.json", kind="json")
_SEALED_FILES = ("shards/large.sqlite", "shards/small.sqlite", "notes/large.bin")
_WRITABLE_FILES = ("shards/writable.sqlite", "notes/notes.json")


class _ShardFinish:
    """A job whose unit has left sealed and writable outputs behind, and a receipt for one of them."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, finalizer: Any = None,
                 *, last_unit_faults: bool = False) -> None:
        monkeypatch.setenv(OOM_QUIESCE_MAX_SECONDS_ENV, "0.05")
        monkeypatch.setenv(OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")
        monkeypatch.setenv(OOM_WORKER_START_METHOD_ENV, "fork")
        monkeypatch.setattr(shard_receipts, "RECEIPT_MIN_BYTES", 64 * 1024)
        monkeypatch.setattr(shard_receipts, "_SETTLED_NS", 0)
        self.tries_path = tmp_path / "finishes.jsonl"

        def write(unit: UnitContext) -> dict[str, Any]:
            for name in ("large.sqlite", "small.sqlite", "writable.sqlite"):
                path = unit.job.open_sqlite_output(_SHARDS, name)
                with closing(sqlite3.connect(path)) as database, database:
                    database.execute("CREATE TABLE facts (payload BLOB)")
                    database.execute("INSERT INTO facts VALUES (zeroblob(?))",
                                     (1024 if name == "small.sqlite" else 128 * 1024,))
            unit.job.write_json(_NOTES, "notes.json", {})
            (unit.job.output_dir(_NOTES) / "large.bin").write_bytes(bytes(128 * 1024))
            for name in _SEALED_FILES:
                (unit.job.attempt_root / "out" / name).chmod(0o444)
            return {}

        def last(_unit: UnitContext) -> dict[str, Any]:
            if last_unit_faults:
                raise RuntimeError("fault")
            return {}

        def finish(context: JobContext, result: Any) -> Any:
            out = context.attempt_root / "out"
            writable = sorted(name for name in (*_SEALED_FILES, *_WRITABLE_FILES)
                              if (out / name).stat().st_mode & 0o200)
            with self.tries_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(writable) + "\n")
            if finalizer is not None:
                finalizer(out)
            return result

        units = (Unit("work.write", write), Unit("work.last", last, dependencies=("work.write",)))
        self.job = Job("job_shard_finish", "shard_finish", UnitExecutor(units).execute, units=units,
                       produces=(_SHARDS, _NOTES), result_transform=finish, target_access=TargetAccess.NONE)
        config = _load_minimal_config(
            tmp_path, job_blocks='[jobs.job_shard_finish]\nname = "shard_finish"\nworkers = 1')
        self.runner = JobRunner(config, oom_guard=True)
        self.claim = self.runner.begin_attempt(self.job)
        for unit in units:
            self.runner.execute_unit(self.job, self.claim, unit.unit_id)
        self.run_root = self.runner.runs.resolve(str(self.claim["run_id"]))
        self.attempt_root = self.run_root / str(self.claim["attempt_path"])
        self.out = self.attempt_root / "out"
        self.large = self.out / _SEALED_FILES[0]
        self.digest = file_sha256(self.large)
        assert self.receipt(write=True) == (self.digest, None)

    def receipt(self, *, write: bool = False) -> tuple[str, Any] | None:
        check = shard_receipts.ShardCheck(
            self.run_root, self.large, shard_receipts.DIGEST, shard_receipts.DIGEST_VALIDATOR, self.digest)
        if write:
            check.record(shard_receipts._stamp(self.large.lstat()), self.digest, None)
        return check.find()

    def finish(self) -> str:
        return str(self.runner.finalize_attempt(self.job, self.claim)["status"]["terminal_status"])

    def writable_at_each_try(self) -> list[list[str]]:
        return [json.loads(line) for line in self.tries_path.read_text(encoding="utf-8").splitlines()]

    def assert_sealed(self) -> None:
        assert not [path for path in (self.out, *self.out.rglob("*")) if path.stat().st_mode & 0o222]


@pytest.mark.parametrize("degraded", [False, True])
def test_the_first_finish_keeps_the_receipts_of_large_sealed_shards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, degraded: bool,
) -> None:
    attempt = _ShardFinish(tmp_path, monkeypatch, last_unit_faults=degraded)

    assert attempt.finish() == ("COMPLETED_WITH_GAPS" if degraded else "SUCCEEDED")

    assert attempt.receipt() == (attempt.digest, None)
    # Small shards and files of other kinds are made writable for the finish, as they always were.
    assert attempt.writable_at_each_try() == [sorted({*_SEALED_FILES, *_WRITABLE_FILES} - {_SEALED_FILES[0]})]
    attempt.assert_sealed()


def _rewrite_everything(out: Path) -> None:
    for name in (*_SEALED_FILES, *_WRITABLE_FILES):
        with (out / name).open("r+b") as stream:
            stream.write(stream.read(16))


def test_a_repeat_after_a_finish_killed_while_sealing_can_rewrite_everything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def killed_while_sealing(out: Path) -> None:
        if not (tmp_path / "killed").exists():
            (tmp_path / "killed").touch()
            for name in _WRITABLE_FILES:
                (out / name).chmod(0o444)
            os.kill(os.getpid(), signal.SIGKILL)
        _rewrite_everything(out)

    attempt = _ShardFinish(tmp_path, monkeypatch, killed_while_sealing)

    assert attempt.finish() == "SUCCEEDED"

    assert attempt.writable_at_each_try()[1:] == [sorted((*_SEALED_FILES, *_WRITABLE_FILES))]
    attempt.assert_sealed()


def test_a_finish_after_a_failed_status_can_rewrite_everything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempt = _ShardFinish(tmp_path, monkeypatch, _rewrite_everything)
    attempt.runner.fail_attempt(attempt.job, attempt.claim, RuntimeError("fault"))

    assert attempt.finish() == "SUCCEEDED"

    assert attempt.writable_at_each_try() == [sorted((*_SEALED_FILES, *_WRITABLE_FILES))]
    attempt.assert_sealed()


def test_a_finalizer_that_updates_a_sealed_shard_succeeds_on_its_second_try(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def update(out: Path) -> None:
        with closing(sqlite3.connect(out / _SEALED_FILES[0])) as database, database:
            database.execute("INSERT INTO facts VALUES (x'00')")

    attempt = _ShardFinish(tmp_path, monkeypatch, update)

    assert attempt.finish() == "SUCCEEDED"

    assert len(attempt.writable_at_each_try()) == 2
    assert attempt.receipt() is None
    attempt.assert_sealed()
