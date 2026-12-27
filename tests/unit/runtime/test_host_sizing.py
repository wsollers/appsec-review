"""Worker counts and host limits follow the machine; what a step produces does not."""
from __future__ import annotations

import json
from pathlib import Path
import runpy
import time

import pytest

from appsec_review.config.capacity import CapacitySettings
from appsec_review.container_runtime import executor
from appsec_review.observability import spans
from appsec_review.retrieval import index
from appsec_review.runtime import capacity, container_memory, host_sizing
from appsec_review.runtime.capacity import MIB, Dispatcher, Room
from appsec_review.runtime.host_sizing import GIB, READER_PROCESSES, SQLITE_THREADS, host_limits, size
from appsec_review.runtime.oom_guard import REDUCED_CONCURRENCY_ENV
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner

REPOSITORY = Path(__file__).resolve().parents[3]


class Machine:
    def __init__(self, memory: int | None, processors: float | None) -> None:
        self.room = Room(memory, processors)

    def read(self) -> Room:
        return self.room


def _dispatcher(machine, folder=None):
    return Dispatcher(CapacitySettings(), machine=machine, clock=lambda: 1000.0, log=lambda event: None,
                      shared=folder)


@pytest.fixture(autouse=True)
def normal_concurrency(monkeypatch):
    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)


@pytest.mark.parametrize(("machine", "threads", "processes"), [
    pytest.param({"cpus": 8, "memory_total": 8 * GIB, "memory_free": 1 * GIB, "cpus_free": 6.0}, 3, 2, id="laptop"),
    pytest.param({"cpus": 24, "memory_total": 19 * GIB, "memory_free": 9 * GIB, "cpus_free": 20.0}, 8, 8,
                 id="workstation"),
    pytest.param({"cpus": 12, "memory_total": 26 * GIB, "memory_free": 18 * GIB, "cpus_free": 12.0}, 6, 6,
                 id="server-container"),
    pytest.param({"cpus": 12, "memory_total": 26 * GIB, "memory_free": 18 * GIB, "cpus_free": 0.0}, 2, 2,
                 id="busy-server"),
    pytest.param({"cpus": 12, "memory_total": 26 * GIB, "memory_free": -1, "cpus_free": 12.0}, 1, 1,
                 id="no-memory-left"),
    pytest.param({"cpus": 64, "memory_total": 250 * GIB, "memory_free": None, "cpus_free": 60.0}, 4, 4,
                 id="memory-not-readable"),
    pytest.param({"cpus": 1, "memory_total": 2 * GIB, "memory_free": 0, "cpus_free": 0.0}, 1, 1, id="tiny"),
])
def test_the_count_follows_the_machine(machine, threads, processes):
    assert size(SQLITE_THREADS, waiting=100, **machine).workers == threads
    assert size(READER_PROCESSES, waiting=100, **machine).workers == processes


def test_a_running_pool_gives_up_one_worker_when_memory_runs_out_and_never_exceeds_its_work():
    machine = {"cpus": 16, "memory_total": 47 * GIB, "cpus_free": 8.0}
    assert size(SQLITE_THREADS, live=5, waiting=50, memory_free=-1, **machine).workers == 4
    assert size(SQLITE_THREADS, live=1, waiting=1, memory_free=9 * GIB, **machine).workers == 2


def test_a_container_limit_below_the_machine_decides(tmp_path):
    (tmp_path / "memory.max").write_text(f"{6 * GIB}\n")
    (tmp_path / "memory.current").write_text("1\n")
    (tmp_path / "cpu.max").write_text("100000 100000\n")
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal: 50331648 kB\nMemAvailable: 40000000 kB\n")
    assert host_sizing.usable_memory(tmp_path, meminfo) == 6 * GIB
    assert host_sizing.usable_processors(tmp_path) == 1
    (tmp_path / "memory.max").write_text("max\n")
    assert host_sizing.usable_memory(tmp_path, meminfo) == 48 * GIB


def test_two_processes_do_not_both_plan_for_the_same_free_room(monkeypatch, tmp_path):
    monkeypatch.setattr(host_sizing, "usable_processors", lambda: 16)
    monkeypatch.setattr(host_sizing, "usable_memory", lambda: 47 * GIB)
    machine = Machine(4 * GIB, 16.0)
    counts = []
    for _ in range(2):
        current = _dispatcher(machine, tmp_path)
        monkeypatch.setattr(capacity, "dispatcher", lambda current=current: current)
        counts.append(host_sizing.workers("shard-readers", READER_PROCESSES, 100, fixed=4))
    assert counts == [8, 1]


def test_the_checked_shards_are_the_same_for_every_worker_count(monkeypatch, tmp_path):
    monkeypatch.setattr(host_sizing, "usable_processors", lambda: 16)
    monkeypatch.setattr(host_sizing, "usable_memory", lambda: 47 * GIB)
    events = []
    monkeypatch.setattr(capacity, "_write_event", lambda details, event=None: events.append((event, details)))

    def check(root, raw, manifest, *, swift_enabled, selected):
        time.sleep(0.002 * (raw["number"] % 3))
        return raw["number"], None

    monkeypatch.setattr(index, "_verified_shard_payload", check)
    shards = [{"number": number} for number in range(24)]
    first = []
    for memory in (0, 30 * GIB):
        events.clear()
        current = _dispatcher(Machine(memory, 16.0))
        monkeypatch.setattr(capacity, "dispatcher", lambda current=current: current)
        assert list(index._verified_shard_payloads(tmp_path, shards, {}, swift_enabled=False)) == list(range(24))
        first.append(next(details for event, details in events if event == "WORKERS_CHOSEN"))
    assert [(item["pool"], item["workers"], item["limited_by"]) for item in first] == [
        ("shard-validation", 1, "free memory"), ("shard-validation", 8, "cap")]


def test_host_limits_match_the_values_that_work_on_the_large_hosts():
    server = host_limits(cpus=16, memory_bytes=48174 * MIB, physical_bytes=64 * GIB)
    assert (server.code_location_gib, server.slice_gib, server.services_gib, server.actions_gib) == (26, 42, 32, 21)
    assert (server.windows_threads, server.windows_ram_mb, server.windows_concurrency) == (8, 12288, 2)
    assert (server.budget_cpu, server.budget_mb) == (16, 19456)
    assert not server.warnings


@pytest.mark.parametrize(("cpus", "gib"), [(4, 4), (8, 8), (24, 19.5), (64, 250)])
def test_host_limits_fit_into_each_other_on_every_size(cpus, gib):
    limits = host_limits(cpus=cpus, memory_bytes=int(gib * GIB))
    assert 1 <= limits.code_location_gib <= limits.services_gib <= limits.slice_gib < gib
    assert limits.budget_mb <= limits.actions_gib * 1024
    assert limits.budget_cpu <= cpus


def test_a_tool_container_reports_its_memory_without_the_file_cache(monkeypatch, tmp_path):
    readings = iter([(50, 900), (300, 100), (200, 700)])

    def answer(socket, path, *, timeout, max_bytes):
        assert path.startswith("/containers/tool-1/stats?")
        anonymous, cached = next(readings)
        return 200, json.dumps({"memory_stats": {"usage": anonymous + cached, "limit": 4096,
                                                 "stats": {"anon": anonymous, "file": cached}}})

    monkeypatch.setattr(executor, "_docker_socket_get", answer)
    monkeypatch.setattr(container_memory, "_FIRST_SECONDS", 0.001)
    events = []
    monkeypatch.setattr(capacity, "_write_event", lambda details, event=None: events.append((event, details)))
    owner = SharedArtifacts(run_root=tmp_path, attempt_root=tmp_path, actor={})
    with publication_scope_for_owner(owner), container_memory.measured("tool-1", "Parser"):
        deadline = time.monotonic() + 5
        while readings.__length_hint__() and time.monotonic() < deadline:
            time.sleep(0.002)
    ((event, details),) = events
    assert event == "MEMORY_PEAK_MEASURED"
    assert (details["anonymous_bytes"], details["file_cache_bytes"], details["memory_peak_bytes"]) == (300, 900, 950)
    assert details["samples"] == 3


def test_a_container_that_could_not_be_measured_has_no_event_and_does_not_fail(monkeypatch, tmp_path):
    def broken(*args, **kwargs):
        raise RuntimeError("no daemon")

    monkeypatch.setattr(executor, "_docker_socket_get", broken)
    monkeypatch.setattr(container_memory, "_FIRST_SECONDS", 0.001)
    monkeypatch.setattr(capacity, "_write_event", lambda *args, **kwargs: pytest.fail("nothing was measured"))
    owner = SharedArtifacts(run_root=tmp_path, attempt_root=tmp_path, actor={})
    with publication_scope_for_owner(owner), container_memory.measured("tool-1", "Parser"):
        time.sleep(0.02)
    with container_memory.measured("tool-1", "Parser"):
        pass


def test_a_step_records_its_own_peak_memory(monkeypatch, tmp_path):
    (tmp_path / "status").write_text("Name:\tpython\nVmHWM:\t    2048 kB\nRssAnon:\t    1024 kB\n")
    monkeypatch.setattr(spans, "_PROC_ROOT", tmp_path)
    assert spans._process_memory() == {"process_peak_memory_bytes": 2 * MIB, "process_anonymous_bytes": MIB}
    (tmp_path / "status").unlink()
    assert spans._process_memory() == {"process_peak_memory_bytes": None, "process_anonymous_bytes": None}


def test_the_collector_reads_a_run_without_changing_it(capsys, tmp_path):
    run = tmp_path / "run"
    (run / "data/logs").mkdir(parents=True)
    records = [
        ("OPERATION_COMPLETED", {"span_id": "a", "operation_id": "unit.scan.files", "duration_ms": 4000,
                                 "terminal_status": "SUCCEEDED", "work": {"input_bytes": 7},
                                 "resources": {"cpu_user_seconds": 5.0, "cpu_system_seconds": 1.0,
                                               "process_peak_memory_bytes": 99}}),
        ("WORKERS_CHOSEN", {"pool": "shard-validation", "workers": 4}),
    ]
    log = run / "data/logs/pipeline.jsonl"
    log.write_text("".join(json.dumps({"event_type": name, "job_id": "job_x", "details": details,
                                       "timestamp": "2026-01-01T00:00:00Z"}) + "\n" for name, details in records)
                   + '{"event_type": "OPERATION_COMPLETED", "cut')
    before = sorted(path.relative_to(run) for path in run.rglob("*"))
    collect = runpy.run_path(str(REPOSITORY / "scripts" / "collect-step-resources.py"))["main"]
    assert collect([str(run), "--label", "machine-a", "--out", "-"]) == 0
    step, chosen = sorted((json.loads(line) for line in capsys.readouterr().out.splitlines()), key=lambda row: row["kind"])
    assert (step["cores_used"], step["memory_peak_bytes"], step["input_bytes"], step["step"]) == (1.5, 99, 7, "scan")
    assert (chosen["kind"], chosen["pool"], chosen["workers"]) == ("workers_chosen", "shard-validation", 4)
    assert before == sorted(path.relative_to(run) for path in run.rglob("*"))
    with pytest.raises(SystemExit):
        collect([str(run), "--label", "machine-a", "--out", str(run / "rows.jsonl")])
