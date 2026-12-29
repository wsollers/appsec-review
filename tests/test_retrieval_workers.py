"""Lookups in worker processes (docs/architecture/retrieval-surfaces.md, "Lookup worker processes")."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Any, Callable
import weakref

import pytest

from appsec_review.debug_symbols import inlining
from appsec_review.retrieval import RetrievalCore, RetrievalLimits, workers
from appsec_review.retrieval.core import RetrievalGap, resolve_accepted_manifest
from appsec_review.retrieval.workers import LookupUnanswered, WorkerRetrievalCore, open_worker_core
from tests.lookup_worker_fakes import (
    broken_core, connected_core, debug_core, dying_core, restless_core, stuck_core, threaded_core,
)
from tests.test_retrieval_code_graph import RUN_ID, build_graph_run

ROOT = Path(__file__).resolve().parents[1]
FAKES = "tests.lookup_worker_fakes"


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, dict[str, str]]:
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join((str(ROOT / "src"), str(ROOT))))
    return build_graph_run(tmp_path)


@contextmanager
def opened(run: tuple[Path, dict[str, str]], opener: Callable[..., Any] | None = None, **options: Any):
    if opener is not None:
        options["opener"] = f"{FAKES}:{opener.__name__}"
    with open_worker_core(run[0] / RUN_ID, **options) as core:
        yield core


def _events(run: tuple[Path, dict[str, str]], event_type: str) -> list[dict[str, Any]]:
    log = run[0] / RUN_ID / "data/logs/pipeline.jsonl"
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    assert [record["sequence"] for record in records] == list(range(1, len(records) + 1))
    return [record for record in records if record["event_type"] == event_type]


def _gone(pids: set[int], within: float) -> bool:
    until = time.monotonic() + within
    while time.monotonic() < until:
        if not any(Path(f"/proc/{pid}").exists() for pid in pids):
            return True
        time.sleep(0.02)
    return False


def _until(condition: Callable[[], bool]) -> None:
    until = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < until
        time.sleep(0.01)


def _calls(ids: dict[str, str]) -> list[tuple[str, dict[str, Any]]]:
    graph = [("query_code_graph", {"mode": mode, "subject": ids[f"sym_{name}"], "depth": 3, "limit": limit})
             for mode in ("callers", "callees") for name in ("parse", "helper", "main") for limit in (1, 50)]
    return graph + [
        ("find", {"name": "handle"}), ("find", {"path": "src/net.c", "limit": 3}),
        ("find", {"identity": ids["sym_parse"]}), ("find", {"kind": "symbol", "limit": 2}),
        ("search", {"query": "handle", "limit": 2}), ("search", {"query": "no such thing"}),
        ("resolve_identities", {"identities": iter((ids["sym_main"], ids["file"]))}),
        ("trace", {"identity": ids["obs_bridged"], "depth": 2}), ("expand", {"identity": ids["sym_handle"]}),
        ("query_code_graph", {"mode": "paths", "subject": ids["sink_memcpy"]}),
        ("query_code_graph", {"mode": "sarif_path", "subject": ids["obs_broken"]}),
        ("query_syntax", {"mode": "calls", "subject": ids["file"]}),
        ("query_call_paths", {"source": "main", "sink": "helper"}),
        ("query_cpg_slice", {"path": "src/net.c", "line": 3}),
        ("coverage", {}), ("dataset_inventory", {}), ("read_source_lines", {"path": "src/net.c"}),
        # These raise, and the caller must get the same exception.
        ("find", {}), ("search", {"query": "x", "limit": 0}), ("find", {"name": "handle", "cursor": "forged"}),
        ("query_code_graph", {"mode": "callers", "subject": ids["file"]}),
    ]


def _comparable(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _comparable(item) for key, item in value.items() if key != "duration_ms"}
    return [_comparable(item) for item in value] if isinstance(value, (list, tuple)) else value


def _outcome(core: RetrievalCore, name: str, arguments: dict[str, Any]) -> Any:
    try:
        return _comparable(getattr(core, name)(**arguments))
    except Exception as error:  # noqa: BLE001 - compared below
        return type(error), str(error)


def test_worker_answers_equal_the_answers_of_a_core_in_this_process(run):
    with RetrievalCore(run[0], RUN_ID) as plain:
        expected = [_outcome(plain, *call) for call in _calls(run[1])]
        page = plain.query_code_graph(mode="callers", subject=run[1]["sym_helper"], depth=3, limit=1)
        following = {"mode": "callers", "subject": run[1]["sym_helper"], "depth": 3, "limit": 1,
                     "cursor": page["pagination"]["next_cursor"]}
        second_page = _outcome(plain, "query_code_graph", following)
    assert sum(isinstance(answer, tuple) for answer in expected) >= 4
    with opened(run, workers_allowed=lambda _live, _waiting: 3) as core, ThreadPoolExecutor(12) as callers:
        assert isinstance(core, RetrievalCore) and core.view_identity
        answers = list(callers.map(lambda call: _outcome(core, *call), _calls(run[1])))
        assert _outcome(core, "query_code_graph", following) == second_page
    for call, answer, wanted in zip(_calls(run[1]), answers, expected, strict=True):
        assert answer == wanted, call


def test_the_answers_of_a_batch_share_their_equal_parts_here_and_from_a_worker(run):
    ids = [run[1][name] for name in ("sym_main", "sym_parse", "file")]
    # With a byte limit every answer is built on its own.
    with RetrievalCore(run[0], RUN_ID, limits=RetrievalLimits(max_response_bytes=10**8)) as separate:
        expected = _comparable(separate.resolve_identities(ids))
    with RetrievalCore(run[0], RUN_ID) as plain, opened(run) as core:
        batches = {"read": plain.resolve_identities(ids), "cached": plain.resolve_identities(ids),
                   "worker": core.resolve_identities(ids)}
    for source, batch in batches.items():
        assert _comparable(batch) == expected, source
        assert all(answer["results"] and answer["indexes"] for answer in batch.values()), source
        for part in ("index_manifest", "indexes", "coverage_gaps"):
            assert len({id(answer[part]) for answer in batch.values()}) == 1, (source, part)

def test_the_time_limit_starts_when_a_worker_takes_the_lookup(run):
    limits = RetrievalLimits(timeout_ms=1000)
    with opened(run, limits=limits, workers_allowed=lambda _live, _waiting: 1) as core, ThreadPoolExecutor(1) as other:
        busy = other.submit(core.run_read, f"{FAKES}:nap", 1.4, limit_s=5)
        _until(lambda: core.lookups._live == 1 and bool(core.lookups._workers))
        assert core.find(name="handle")["status"] == "ok"
        busy.result()
    [event] = _events(run, "RETRIEVAL_QUERY")
    assert event["details"]["worker_wait_ms"] > 1000 > event["details"]["duration_ms"]


def test_a_killed_workers_lookup_is_answered_by_another_worker_of_the_same_helper(run, tmp_path):
    seen: list[tuple[float, str]] = []
    with opened(run, on_lookup=lambda seconds, outcome: seen.append((seconds, outcome))) as core:
        pid, parent = core.run_read(f"{FAKES}:die_once", str(tmp_path / "died"))
        assert parent == core.lookups._helper.pid
        assert core.find(name="handle")["status"] == "ok"
    [event] = _events(run, "RETRIEVAL_WORKER_LOST")
    details = event["details"]
    assert details["worker_pid"] != pid and details["worker_exit_status"] == -signal.SIGKILL
    assert (details["attempt"], details["outcome"], details["lookup_records_possibly_missing"]) == (1, "lost", 0)
    assert [outcome for _, outcome in seen] == ["lost", "answered", "answered"]


def test_a_lookup_that_loses_two_workers_is_unanswered_and_not_empty(run):
    with opened(run, dying_core) as core:
        answer = core.find(name="handle")
        assert answer["status"] == "timeout" and answer["truncated"] is True and answer["results"] == []
        assert answer["coverage_gaps"] == ["lookup unanswered: its worker process ended twice (last exit status -9)"]
        assert core.search(query="handle")["status"] == "ok"
    assert [event["details"]["attempt"] for event in _events(run, "RETRIEVAL_WORKER_LOST")] == [1, 2]
    unanswered, answered = _events(run, "RETRIEVAL_QUERY")
    assert unanswered["details"]["status"] == "timeout"
    assert unanswered["details"]["lookup_unanswered"] == "lost"
    assert answered["process"]["pid"] != os.getpid() == unanswered["process"]["pid"]


def test_every_lookup_shape_names_the_gap_when_it_is_unanswered(run):
    with opened(run, stopping=lambda: True) as core:
        gap = "lookup unanswered: the stage is stopping"
        assert core.read_source_lines(path="src/net.c") == (None, gap)
        [response] = core.resolve_identities([run[1]["file"]]).values()
        assert (response["status"], response["coverage_gaps"]) == ("timeout", [gap])
        with pytest.raises(RetrievalGap, match=gap):
            core.dataset_inventory()
        gaps: list[str] = []
        core.indexes["debug_symbols"] = core.indexes["graph"]
        assert inlining.build_compiled_debug_layouts(core, function_names=("parse",), gaps_out=gaps) == ([], ())
        assert gaps == [f"debug symbol layout {gap}"]


def test_a_lookup_with_its_own_time_limit_keeps_it_in_the_worker_and_while_waiting_for_it(run, monkeypatch):
    waited: list[float] = []
    with opened(run, debug_core) as core:
        lookup = core.lookups.run
        monkeypatch.setattr(core.lookups, "run", lambda reader, request, limit_s, lost: (
            waited.append(limit_s), lookup(reader, request, limit_s, lost))[1])
        gaps: list[str] = []
        inlining.build_compiled_debug_layouts(core, function_names=("parse",), gaps_out=gaps, seconds=0.0)
    assert waited == [0.0]
    assert gaps == ["debug symbol layout lookup stopped at its 0 s time budget; "
                    "layouts and inline frames of the remaining shards are missing"]


def test_a_worker_far_over_the_time_limit_is_ended(run, monkeypatch):
    monkeypatch.setattr(workers, "OVERRUN_GRACE_S", 0.2)
    with opened(run) as core:
        with pytest.raises(LookupUnanswered, match="over the time limit") as failure:
            core.run_read(f"{FAKES}:nap", 60, limit_s=0.1)
        assert failure.value.outcome == "overrun"
        assert core.lookups._live == 0
    [event] = _events(run, "RETRIEVAL_WORKER_LOST")
    assert event["details"]["worker_exit_status"] == -signal.SIGKILL


def test_a_lost_helper_is_replaced(run):
    with opened(run) as core:
        assert core.find(name="handle")["status"] == "ok"
        first = core.lookups._helper.pid
        os.kill(first, signal.SIGKILL)
        _until(lambda: core.lookups._helper.poll() is not None)
        assert core.find(name="handle")["results"]
        assert core.lookups._helper.pid != first


def test_a_helper_that_fails_after_opening_is_named_and_replaced_by_the_next_lookup(run, monkeypatch):
    def start_helper() -> None:
        raise MemoryError("no room")

    with opened(run, broken_core) as core:
        with monkeypatch.context() as patched:
            patched.setattr(core.lookups, "_start_helper", start_helper)
            answer = core.find(name="handle")
        assert (answer["status"], answer["results"]) == ("timeout", [])
        assert answer["coverage_gaps"] == ["lookup unanswered: the lookup helper process ended (RuntimeError: no "
                                           "split today) and a new one did not open: no room"]
        (run[0] / RUN_ID / "mended").touch()
        assert core.find(name="handle")["status"] == "ok"


def test_a_helper_that_does_not_answer_is_replaced(run, monkeypatch):
    with opened(run) as core:
        first = core.lookups._helper.pid
        os.kill(first, signal.SIGSTOP)
        monkeypatch.setattr(workers, "HELPER_ANSWER_S", 0.2)
        monkeypatch.setattr(core.lookups, "_start_helper", _answering_in_time(core.lookups, monkeypatch))
        assert core.find(name="handle")["status"] == "ok"
        assert core.lookups._helper.pid != first and _gone({first}, 1)


def _answering_in_time(pool: workers.LookupWorkers, monkeypatch: pytest.MonkeyPatch) -> Callable[[], Any]:
    start = pool._start_helper

    def start_helper() -> Any:
        monkeypatch.setattr(workers, "HELPER_ANSWER_S", 60)
        return start()

    return start_helper


def test_a_helper_that_never_finishes_opening_is_ended(run, monkeypatch):
    monkeypatch.setattr(workers, "OPEN_LIMIT_S", 0.2)
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="not ready after 0 s"):
        with opened(run, stuck_core):
            pass
    assert time.monotonic() - started < 8


def test_equal_views_share_the_helper_until_the_last_core_is_closed(run):
    root = run[0] / RUN_ID
    pinned = {"manifest_sha256": resolve_accepted_manifest(root)[1]}
    told: list[tuple[str, str]] = []
    with ThreadPoolExecutor(2) as openers:
        first, second = openers.map(lambda name: open_worker_core(
            root, **pinned, on_lookup=lambda _seconds, outcome: told.append((name, outcome))), ("first", "second"))
    pool = first.lookups
    assert second.lookups is pool and first.view_identity == second.view_identity
    with open_worker_core(root, **pinned, selection=None) as other:  # Other options are another view.
        assert other.lookups is not pool
    page = first.find(kind="symbol", limit=1)
    assert second.find(kind="symbol", limit=1, cursor=page["pagination"]["next_cursor"])["status"] == "ok"
    assert told == [("first", "answered"), ("second", "answered")]
    first.close()
    first.close()
    assert first.find(name="handle")["coverage_gaps"] == ["lookup unanswered: the stage is stopping"]
    assert second.find(name="handle")["status"] == "ok"
    second.close()
    assert pool._helper.poll() is not None and pool._live == 0 and pool not in workers._POOLS


@pytest.mark.parametrize(("opener", "message"), [
    (connected_core, "still holds a SQLite connection"), (threaded_core, "still has more than one thread")])
def test_the_helper_refuses_to_split_unless_it_is_clean(run, opener, message):
    with pytest.raises(RuntimeError, match=message):
        opened(run, opener).__enter__()


def test_a_worker_starts_without_the_helpers_connections(run):
    with opened(run) as core:
        fresh = core.run_read(f"{FAKES}:inherited")
        assert (fresh["connections"], fresh["pools"], fresh["threads"]) == (0, 0, 1)
        assert fresh["routes"] == sum(map(len, core.indexes.values()))
        core.find(name="handle")
        used = core.run_read(f"{FAKES}:inherited")
        assert used["pools"] == 1 and used["connections"] > 0 and used["generation"] == fresh["generation"]


def test_the_number_of_workers_follows_what_is_allowed(run):
    allowed, asked = [3], []

    def workers_allowed(live: int, waiting: int) -> int:
        asked.append((live, waiting))
        return allowed[0]

    with opened(run, workers_allowed=workers_allowed) as core, ThreadPoolExecutor(5) as callers:
        naps = [callers.submit(core.run_read, f"{FAKES}:nap", 0.5, limit_s=5) for _ in range(5)]
        _until(lambda: len(core.lookups._workers) == 3)
        assert len({nap.result() for nap in naps}) == 3
        assert max(live for live, _ in asked) == 3 and max(waiting for _, waiting in asked) >= 2
        allowed[0] = 1
        time.sleep(workers.RECHECK_S)
        naps = [callers.submit(core.run_read, f"{FAKES}:nap", 0.1, limit_s=5) for _ in range(3)]
        [nap.result() for nap in naps]
        assert core.lookups._live == 1
        allowed[0] = 0  # One is always kept, or nothing would ever be answered.
        time.sleep(workers.RECHECK_S)
        assert core.find(name="handle")["status"] == "ok"


def test_defaults_set_once_serve_every_core_without_its_own(run, monkeypatch):
    monkeypatch.setattr(workers, "_DEFAULTS", {})
    monkeypatch.setattr(workers, "_POOLS", weakref.WeakSet())
    asked, told, stop = [], [], []
    with opened(run) as core, opened(run, workers_allowed=lambda _live, _waiting: 5) as own:
        workers.set_lookup_defaults(workers_allowed=lambda live, waiting: asked.append((live, waiting)) or 2,
                                    on_lookup=lambda _seconds, outcome: told.append(outcome),
                                    stopping=lambda: bool(stop))
        assert core.coverage()["status"] == own.coverage()["status"] == "ok"
        assert asked == [(0, 1)] and told == ["answered"] * 2
        assert own.workers_allowed(0, 1) == 5 and workers.live_workers() == 2
        assert workers.worker_private_bytes() == max(
            each.lookups.worker_private_bytes() for each in (core, own))
        stop.append(True)
        assert core.coverage()["coverage_gaps"] == ["lookup unanswered: the stage is stopping"]
        workers.set_lookup_defaults()
        assert core.coverage()["status"] == "ok" and core.workers_allowed(0, 1) > 0
        assert len(asked) == 1 and len(told) == 2


def test_processors_and_free_memory_decide_by_default(run, monkeypatch):
    monkeypatch.setattr(workers, "processors", lambda: 24)
    with opened(run) as core:
        pool = core.lookups
        monkeypatch.setattr(pool, "worker_private_bytes", lambda: 512 << 20)
        monkeypatch.setattr(workers, "free_memory_bytes", lambda: workers.MEMORY_RESERVE_BYTES + (2 << 30))
        assert core.workers_allowed(3, 9) == 7
        monkeypatch.setattr(workers, "free_memory_bytes", lambda: 64 << 30)
        assert core.workers_allowed(3, 9) == 24
        monkeypatch.setattr(workers, "free_memory_bytes", lambda: workers.MEMORY_RESERVE_BYTES - (1 << 30))
        assert core.workers_allowed(3, 9) == 1


def test_an_idle_worker_ends_itself_and_is_not_missed(run):
    with opened(run, restless_core) as core:
        assert core.find(name="handle")["status"] == "ok"
        [worker] = core.lookups._workers
        _until(lambda: worker.calls.poll(0))
        assert core.find(name="handle")["status"] == "ok"
        assert core.lookups._live == 1
    assert len(_events(run, "RETRIEVAL_QUERY")) == 2 and not _events(run, "RETRIEVAL_WORKER_LOST")


def test_workers_append_their_lookup_records_together_and_all_before_they_end(run):
    with opened(run, workers_allowed=lambda _live, _waiting: 1) as core:
        for _ in range(5):
            core.find(name="handle")
        [worker] = core.lookups._workers
        written = len(_events(run, "RETRIEVAL_QUERY"))
        assert written + worker.held == 5
        pid = worker.pid
    records = _events(run, "RETRIEVAL_QUERY")
    assert {record["process"]["pid"] for record in records} == {pid} and len(records) == 5


def test_a_killed_workers_missing_lookup_records_are_counted(run):
    with opened(run, workers_allowed=lambda _live, _waiting: 1) as core:
        core.find(name="handle")
        [worker] = core.lookups._workers
        worker.held = 4
        os.kill(worker.pid, signal.SIGKILL)
        _until(lambda: worker.calls.poll(0))
        assert core.find(name="handle")["status"] == "ok"
    [event] = _events(run, "RETRIEVAL_WORKER_LOST")
    assert event["details"]["lookup_records_possibly_missing"] == 4


def test_no_process_is_left_after_close(run):
    with opened(run, workers_allowed=lambda _live, _waiting: 3) as core, ThreadPoolExecutor(3) as callers:
        pids = set(callers.map(lambda _: core.run_read(f"{FAKES}:nap", 0.2, limit_s=5), range(3)))
        pids.add(core.lookups._helper.pid)
    assert len(pids) == 4 and _gone(pids, 0.5)
    with pytest.raises(LookupUnanswered, match="stopping"):
        core.run_read(f"{FAKES}:nap", 0)


def test_no_process_is_left_when_the_calling_process_dies(run):
    script = ("import os, pathlib, sys\nfrom appsec_review.retrieval.workers import open_worker_core\n"
              "core = open_worker_core(pathlib.Path(sys.argv[1]))\n"
              f"print(core.lookups._helper.pid, core.run_read('{FAKES}:nap', 0), flush=True)\n"
              "os.kill(os.getpid(), 9)\n")
    ended = subprocess.run([sys.executable, "-c", script, str(run[0] / RUN_ID)], capture_output=True, text=True,
                           timeout=30, check=False)
    assert ended.returncode == -signal.SIGKILL, ended.stderr
    assert _gone(set(map(int, ended.stdout.split())), 5)


def test_the_calling_process_opens_no_index(run):
    with opened(run) as core:
        assert isinstance(core, WorkerRetrievalCore)
        with pytest.raises(RuntimeError, match="no index connections"):
            core._database(core.indexes["graph"][0], 0)
