"""Processes that name one folder keep one set of call limits: four of them do not send four times the calls."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import textwrap
import threading
import time
from types import SimpleNamespace

import pytest

from appsec_review.config.capacity import CapacitySettings
from appsec_review.inference import _copilot_worker as worker
from appsec_review.inference.errors import ProviderError
from appsec_review.runtime import capacity
from appsec_review.runtime.capacity import MIB, Dispatcher, Room
from appsec_review.runtime.oom_guard import REDUCED_CONCURRENCY_ENV

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="limits are shared through fcntl locks")
WAIT = 5.0


class Machine:
    room = Room(64 * 1024 * MIB, 16.0)

    def read(self) -> Room:
        return self.room

    def forget(self) -> None:
        pass

    def copilot_worker_bytes(self) -> int:
        return 200 * MIB


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


class Process:
    """One dispatcher and its calls, which run until the test lets them end."""

    def __init__(self, clock: Clock, start: int = 4) -> None:
        self.events: list[dict] = []
        self.dispatcher = Dispatcher(CapacitySettings(start_model_calls=start), machine=Machine(), clock=clock,
                                     log=self.events.append)
        self.out: list[threading.Event] = []
        self.threads: list[threading.Thread] = []
        self.error: Exception | None = None

    def _send(self, request, *, timeout_seconds):
        error, self.error = self.error, None
        if error is not None:
            raise error
        end = threading.Event()
        self.out.append(end)
        assert end.wait(WAIT)
        return SimpleNamespace(output_tokens=100)

    def call(self, number: int) -> None:
        request = SimpleNamespace(provider="copilot-sdk", model="m", role="r")
        for _ in range(number):
            self.threads.append(threading.Thread(target=self.dispatcher.send, args=(self._send, request, 60), daemon=True))
            self.threads[-1].start()

    def end(self, number: int) -> None:
        for _ in range(number):
            self.out.pop(0).set()

    @property
    def limit(self) -> int:
        return self.dispatcher.snapshot()["model_calls"][0]["limit"]


def _reaches(condition) -> bool:
    until = time.monotonic() + WAIT
    while time.monotonic() < until:
        if condition():
            return True
        time.sleep(0.005)
    return False


def _settled(*processes: Process) -> list[int]:
    """The calls each process has out once no more of them start."""
    time.sleep(0.15)
    return [len(process.out) for process in processes]


@pytest.fixture
def pair(tmp_path, monkeypatch):
    monkeypatch.setattr(capacity, "_SHARED_POLL_SECONDS", 0.01)
    monkeypatch.setattr(capacity, "_SHARED_ADMIT_SECONDS", 0.0)
    monkeypatch.setattr(capacity, "_SHORTAGE_PAUSE_SECONDS", 0.0)
    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)
    monkeypatch.delenv(worker.MAX_COPILOT_DAEMONS_ENV, raising=False)
    clock = Clock()
    processes = [Process(clock), Process(clock)]
    for process in processes:
        process.dispatcher.share_calls(tmp_path / "calls")
    yield clock, *processes
    until = time.monotonic() + WAIT
    while any(thread.is_alive() for process in processes for thread in process.threads):
        assert time.monotonic() < until
        for process in processes:
            process.end(len(process.out))
        time.sleep(0.005)


def test_all_processes_together_stay_within_one_limit_and_a_waiting_one_gets_its_part(pair):
    _, first, second = pair
    first.call(6)
    assert _reaches(lambda: len(first.out) == 4)
    second.call(6)
    assert _settled(first, second) == [4, 0]
    first.end(2)
    assert _reaches(lambda: len(second.out) == 2)
    assert _settled(first, second) == [2, 2]
    second.end(1)
    assert _reaches(lambda: len(second.out) == 2)
    assert _settled(first, second) == [2, 2]


def test_a_process_uses_what_the_others_leave(pair):
    _, first, second = pair
    second.call(1)
    assert _reaches(lambda: len(second.out) == 1)
    first.call(5)
    assert _reaches(lambda: len(first.out) == 3)
    assert _settled(first, second) == [3, 1]


def test_threads_and_runtimes_are_planned_for_a_process_own_part(pair):
    _, first, second = pair
    first.call(3)
    second.call(3)
    assert _reaches(lambda: len(first.out) + len(second.out) == 4)
    first.end(len(first.out)), second.end(len(second.out))
    assert _reaches(lambda: len(first.out) + len(second.out) == 2)
    assert [process.dispatcher.daemons() for process in (first, second)] == [
        4 - len(second.out), 4 - len(first.out)]
    first.call(4)
    second.call(4)
    # The process whose calls wait first may take the free places; the other gets its part as calls end.
    for process, held in zip((first, second), _settled(first, second), strict=True):
        process.end(max(0, held - 2))
    assert _reaches(lambda: (len(first.out), len(second.out)) == (2, 2))
    assert [process.dispatcher.daemons() for process in (first, second)] == [2, 2]
    assert [process.dispatcher.slots(2, 4) for process in (first, second)] == [2, 2]


def test_growth_and_refusals_in_one_process_change_the_limit_of_all(pair):
    clock, first, second = pair
    first.call(5)
    assert _reaches(lambda: len(first.out) == 4)
    clock.now += 60
    first.end(1)
    assert _reaches(lambda: len(first.out) == 4)
    first.call(1)
    clock.now += 60
    assert _reaches(lambda: len(first.out) == 5)
    assert first.limit == second.limit == 5
    first.end(2)
    assert _reaches(lambda: len(first.out) == 3)
    second.error = ProviderError("too many requests", code="rate_limit", retryable=True)
    second.call(1)
    assert _reaches(lambda: first.limit < 5)
    assert first.limit == second.limit
    first.call(1)
    assert _settled(first, second) == [3, 0], "the pause after a refusal holds the calls of every process"
    clock.now += 60
    assert _reaches(lambda: len(first.out) + len(second.out) >= first.limit)
    assert sum(_settled(first, second)) <= first.limit + 1, "one call of all processes may test the lower limit"


def test_a_reduced_retry_counts_its_own_calls_only(pair, monkeypatch):
    _, first, second = pair
    first.call(2)
    assert _reaches(lambda: len(first.out) == 2)
    monkeypatch.setattr(capacity, "_reduced_call_ceiling", lambda start: 1)
    second.call(2)
    assert _reaches(lambda: len(second.out) == 1)
    assert _settled(first, second) == [2, 1]


def test_an_unreadable_file_leaves_each_process_its_part(pair, tmp_path):
    _, first, second = pair
    first.call(1)
    second.call(1)
    assert _reaches(lambda: len(first.out) + len(second.out) == 2)
    assert first.limit == second.limit == 4
    (tmp_path / "calls" / "calls.json").write_text("{", encoding="ascii")
    first.call(5)
    second.call(5)
    assert _reaches(lambda: (len(first.out), len(second.out)) == (2, 2))
    assert _settled(first, second) == [2, 2]
    assert "limit_no_longer_shared" in [item["reason"] for item in first.events]


def test_the_calls_of_a_process_that_died_no_longer_count(pair, tmp_path, monkeypatch):
    monkeypatch.setattr(capacity, "_READING_SECONDS", 0.0)
    clock, first, _ = pair
    child = subprocess.Popen([sys.executable, "-c", textwrap.dedent("""
        import sys, time
        from pathlib import Path
        from tests.unit.runtime.test_shared_call_limits import Clock, Process, _reaches
        process = Process(Clock())
        process.dispatcher.share_calls(Path(sys.argv[1]))
        process.call(3)
        assert _reaches(lambda: len(process.out) == 3)
        print("out", flush=True)
        time.sleep(60)
        """), str(tmp_path / "calls")], stdout=subprocess.PIPE, text=True, cwd=Path(__file__).parents[3])
    try:
        assert child.stdout.readline() == "out\n"
        first.call(4)
        assert _reaches(lambda: len(first.out) == 1)
        assert _settled(first) == [1]
    finally:
        child.kill()
        child.wait()
        child.stdout.close()
    assert _reaches(lambda: len(first.out) == 4)
    state = json.loads((tmp_path / "calls" / "calls.json").read_text(encoding="ascii"))
    assert sorted(held for lane in state["lanes"] for held, _ in lane["owners"].values()) in ([0, 4], [4])
