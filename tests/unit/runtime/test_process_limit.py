"""A machine that refuses another process or thread delays model calls; it never fails them."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import errno
import fcntl
import os
import random
import heapq
from multiprocessing.context import ForkProcess
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from appsec_review.config.capacity import CapacitySettings
from appsec_review.inference import _copilot_worker as worker
from appsec_review.inference.errors import (
    WORKER_DIED, ExecutionContractError, ProviderError, is_start_refusal, is_system_fault, process_limit_error,
    worker_died_error,
)
from appsec_review.jobs.job_cpp_compiled_analysis.reader_process import read_within_limit
from appsec_review.runtime import capacity, oom_guard
from appsec_review.runtime.capacity import MIB, CapacityExecutor, Dispatcher, Room
from appsec_review.start_refusal import SteadyThreadPoolExecutor

WAIT = 5.0
PLENTY = 64 * 1024 * MIB


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(capacity, "_POLL_SECONDS", 0.01)
    monkeypatch.setattr("appsec_review.start_refusal._RETRY_SECONDS", 0.01)
    for name in (oom_guard.REDUCED_CONCURRENCY_ENV, oom_guard.RETRY_FAULT_ENV, worker.MAX_COPILOT_DAEMONS_ENV):
        monkeypatch.delenv(name, raising=False)


class Machine:
    def __init__(self, tasks: int | None = None) -> None:
        self.tasks, self.forgotten = tasks, 0

    def read(self) -> Room:
        return Room(PLENTY, 16.0, self.tasks)

    def forget(self) -> None:
        self.forgotten += 1

    def sample(self) -> None:
        pass

    def copilot_worker_bytes(self) -> int:
        return 200 * MIB

    def copilot_worker_tasks(self) -> int:
        return 32


class Clock:
    def __init__(self, step: float = 0.0) -> None:
        self.now, self.step = 1000.0, step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def _dispatcher(machine, clock, start=12):
    events: list[dict] = []
    return Dispatcher(CapacitySettings(start_model_calls=start), machine=machine, clock=clock, log=events.append), events


def _request(provider="copilot-sdk"):
    return SimpleNamespace(provider=provider, model="m", role="hunt")


def _refused_popen() -> OSError:
    """The error as Python raises it from inside ``subprocess``."""
    class Refusing(subprocess.Popen):
        def _execute_child(self, *args, **kwargs):
            raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")
    with pytest.raises(BlockingIOError) as caught:
        Refusing(["true"])
    return caught.value


def _limit(folder, maximum, current) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "pids.max").write_text(f"{maximum}\n", encoding="ascii")
    (folder / "pids.current").write_text(f"{current}\n", encoding="ascii")


@pytest.mark.parametrize(("own", "parent", "free"), [
    ((12288, 1000), None, 12288 - 1000 - 256),
    ((12288, 1000), (6400, 6000), 6400 - 6000 - 256),
    ((800, 100), (6400, 100), 800 - 100 - 100),
    (("max", 100), None, None),
    (("max", 100), (6400, 100), 6400 - 100 - 256),
    (None, None, None),
])
def test_the_tightest_visible_process_limit_counts(tmp_path, own, parent, free):
    cgroup, proc = tmp_path / "cgroup", tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self" / "cgroup").write_text("0::/services/container\n", encoding="ascii")
    cgroup.mkdir()
    if own:
        _limit(cgroup / "services" / "container", *own)
    if parent:
        _limit(cgroup / "services", *parent)
    assert capacity.Machine(CapacitySettings(), cgroup_root=cgroup, proc_root=proc).read().tasks == free


def test_the_threads_of_a_copilot_runtime_are_measured(tmp_path):
    def process(pid: int, parent: int, threads: int, command: str) -> None:
        folder = tmp_path / "proc" / str(pid)
        folder.mkdir(parents=True)
        fields = ["S", str(parent), *["0"] * 15, str(threads), "0", "0"]
        (folder / "stat").write_text(f"{pid} (a b) c) {' '.join(fields)}", encoding="ascii")
        (folder / "cmdline").write_text(command, encoding="ascii")

    process(11, os.getpid(), 30, "/opt/copilot/cli")
    process(12, 11, 10, "node")
    process(13, os.getpid(), 90, "python")
    machine = capacity.Machine(CapacitySettings(), cgroup_root=tmp_path, proc_root=tmp_path / "proc")
    assert machine.copilot_worker_tasks() == 50


def test_a_call_that_does_not_fit_the_process_limit_waits_and_the_log_says_why():
    machine, running, finish = Machine(tasks=40), threading.Semaphore(0), threading.Event()
    dispatcher, events = _dispatcher(machine, lambda: 1000.0)

    def send(request, *, timeout_seconds):
        running.release()
        assert finish.wait(WAIT)
        return SimpleNamespace(output_tokens=1)

    threads = [threading.Thread(target=dispatcher.send, args=(send, _request(), 60), daemon=True) for _ in range(2)]
    for thread in threads:
        thread.start()
    assert running.acquire(timeout=WAIT) and not running.acquire(timeout=0.1)
    machine.tasks = 1000
    assert running.acquire(timeout=WAIT)
    finish.set()
    for thread in threads:
        thread.join(WAIT)
    assert [item["reason"] for item in events] == ["process_limit_new_calls_wait", "process_limit_ok"]
    assert events[0]["free_tasks"] == 40 - 32


@pytest.mark.parametrize(("tasks", "after"), [(31, 24), (32, 25), (64, 26), (None, 26)])
def test_the_limit_grows_only_by_calls_that_fit(tasks, after):
    dispatcher, _ = _dispatcher(Machine(tasks), lambda: 2000.0)
    lane = dispatcher._lane("copilot-sdk", "m")
    lane.limit = lane.held = 24
    lane.finished_since_change, lane.changed_at = 1, 0.0
    dispatcher._waiting.append(capacity._Ticket(lane, 1))
    dispatcher._admit()
    assert lane.limit == after


@pytest.mark.parametrize("refusal", [
    _refused_popen,
    lambda: RuntimeError("can't start new thread"),
    lambda: process_limit_error(),
])
def test_a_refused_start_is_sent_again_and_cuts_the_limit(refusal):
    machine = Machine(tasks=5000)
    dispatcher, events = _dispatcher(machine, Clock(step=0.5))
    replies = iter([refusal(), SimpleNamespace(output_tokens=7)])
    dispatcher._lane("copilot-sdk", "m").most = 8  # calls that ran at once

    def send(request, *, timeout_seconds):
        reply = next(replies)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    assert dispatcher.send(send, _request(), 60).output_tokens == 7
    assert [(item["reason"], item["before"], item["after"]) for item in events] == [("process_limit_reached", 12, 5)]
    assert machine.forgotten == 1


def test_a_call_whose_process_was_killed_is_sent_again_with_fewer_beside_it():
    machine = Machine(tasks=5000)
    dispatcher, events = _dispatcher(machine, Clock(step=0.5))
    replies = iter([worker_died_error(-9), SimpleNamespace(output_tokens=7)])
    dispatcher._lane("copilot-sdk", "m").most = 8

    def send(request, *, timeout_seconds):
        reply = next(replies)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    assert dispatcher.send(send, _request(), 60).output_tokens == 7
    assert [(item["reason"], item["before"], item["after"]) for item in events] == [("model_process_ended", 12, 5)]
    assert machine.forgotten == 1


def test_a_call_that_ends_its_process_every_time_is_given_up_after_two_more_tries():
    dispatcher, _ = _dispatcher(Machine(tasks=5000), Clock(step=0.5))
    sent = []

    def send(request, *, timeout_seconds):
        sent.append(request)
        raise worker_died_error(137)

    with pytest.raises(ProviderError) as raised:
        dispatcher.send(send, _request(), 60)
    assert raised.value.code == WORKER_DIED and len(sent) == 3
    assert is_system_fault(raised.value)


def test_a_lasting_shortage_ends_as_a_retryable_error():
    dispatcher, _ = _dispatcher(Machine(tasks=5000), Clock(step=60.0))

    def send(request, *, timeout_seconds):
        raise RuntimeError("can't start new thread")

    with pytest.raises(ProviderError) as caught:
        dispatcher.send(send, _request(), 60)
    assert caught.value.code == "process_limit" and caught.value.retryable


def test_a_contract_error_is_not_sent_again():
    dispatcher, events = _dispatcher(Machine(tasks=5000), Clock(step=0.5))
    sent = []

    def send(request, *, timeout_seconds):
        sent.append(request)
        raise ExecutionContractError("wrong tool")

    with pytest.raises(ExecutionContractError, match="wrong tool"):
        dispatcher.send(send, _request(), 60)
    assert len(sent) == 1 and events == []


def test_only_refused_starts_are_recognised(tmp_path):
    with (tmp_path / "lock").open("w") as first, (tmp_path / "lock").open("w") as second:
        fcntl.flock(first, fcntl.LOCK_EX)
        with pytest.raises(BlockingIOError) as taken:
            fcntl.flock(second, fcntl.LOCK_EX | fcntl.LOCK_NB)
    contract = ExecutionContractError("teardown failed")
    contract.__cause__ = RuntimeError("can't start new thread")
    assert is_start_refusal(_refused_popen())
    assert is_start_refusal(OSError("CLI exited with code -6: failed to spawn thread"))
    assert not is_start_refusal(taken.value)
    assert not is_start_refusal(contract)
    assert not is_start_refusal(BaseExceptionGroup("both", [RuntimeError("can't start new thread"), contract]))
    assert not is_start_refusal(ValueError("can't start new thread"))


class _Client:
    def __init__(self, process) -> None:
        self._process = process

    async def stop(self) -> None:
        raise RuntimeError("can't start new thread")


@pytest.mark.parametrize("ended", [True, False])
def test_a_stop_without_a_thread_is_confirmed_by_the_ended_process_only(monkeypatch, ended):
    process = SimpleNamespace(pid=2**30, poll=lambda: 0 if ended else None)
    monkeypatch.setattr(worker, "_collect_client_processes_and_transports", lambda client: [process])
    monkeypatch.setattr(worker, "_kill_client_processes", lambda client, tracked: False)

    async def stop() -> None:
        async with worker._stopping(_Client(process)):
            pass

    if ended:
        asyncio.run(stop())
    else:
        with pytest.raises(RuntimeError, match="can't start new thread"):
            asyncio.run(stop())


@pytest.fixture
def starts(monkeypatch):
    """Threads may start only as long as there are permits left."""
    left, real = [10**6], threading.Thread.start

    def start(thread) -> None:
        if left[0] <= 0:
            raise RuntimeError("can't start new thread")
        left[0] -= 1
        real(thread)

    monkeypatch.setattr(threading.Thread, "start", start)
    return left


@pytest.mark.parametrize("make", [
    lambda: SteadyThreadPoolExecutor(8), lambda: CapacityExecutor(lambda live, waiting: 8),
    lambda: CapacityExecutor(lambda live, waiting: 1),
], ids=["steady", "capacity", "capacity-without-ticker"])
def test_a_pool_works_through_everything_with_the_one_thread_it_got(starts, make):
    starts[0] = 1
    with make() as pool:
        futures = [pool.submit(lambda number=number: number) for number in range(20)]
        assert [future.result(timeout=WAIT) for future in futures] == list(range(20))


def test_a_pool_without_any_thread_waits_for_its_first(starts):
    starts[0] = 1
    threading.Timer(0.1, lambda: starts.__setitem__(0, 1)).start()
    with SteadyThreadPoolExecutor(2) as pool:
        assert pool.submit(lambda: "done").result(timeout=WAIT) == "done"


@pytest.mark.parametrize(("fault", "summary", "kills", "memory"), [
    ("unit_exception", "RuntimeError: can't start new thread", 0, False),
    ("resource_oserror", "BlockingIOError: [Errno 11] Resource temporarily unavailable", 0, False),
    ("resource_oserror", "OSError: [Errno 12] Cannot allocate memory", 0, True),
    ("worker_crash", "worker ended with -9", 0, True),
    ("unit_exception", "RuntimeError: a helper was killed", 1, True),
])
def test_only_a_fault_that_may_be_memory_drops_a_retry_to_single_calls(
    tmp_path, monkeypatch, fault, summary, kills, memory,
):
    from appsec_review.jobs.job_owasp_control_assessment import job as owasp

    record = object.__new__(oom_guard.FaultRecord)
    for name, value in {"fault_type": fault, "error_summary": summary, "cgroup_oom_kill_delta": kills}.items():
        object.__setattr__(record, name, value)
    assert record.may_be_memory is memory
    for name, value in oom_guard.retry_environment_overrides(tmp_path, memory_fault=record.may_be_memory).items():
        monkeypatch.setenv(name, value)
    assert owasp._retry_limit(94) == (1 if memory else 47)
    if not memory:
        assert capacity._reduced_call_ceiling(12) == 6


def _limits(serves: int, later: int, hours: int, wanted: int = 1000, seconds: float = 30.0):
    """Hourly answers and the limit at the end of every hour for a provider that shares its speed among all calls."""
    clock, chance = Clock(), random.Random(1)
    dispatcher, events = _dispatcher(Machine(), clock)
    lane, start = dispatcher._lane("openai", "m"), clock.now
    waiting, running, answered, limits, order = [], [], [0] * hours, [], 0
    while (since := clock.now - start) < hours * 3600:
        if since >= 3600 * (len(limits) + 1):
            limits.append(lane.limit)
        while len(waiting) + len(running) < wanted:
            order += 1
            waiting.append(capacity._Ticket(lane, order))
            dispatcher._waiting.append(waiting[-1])
        dispatcher._admit()
        speed = serves if since < 3600 else later
        for ticket in [ticket for ticket in waiting if ticket.granted]:
            waiting.remove(ticket)
            lasts = seconds * max(1.0, (len(running) + 1) / speed) * chance.uniform(0.5, 1.5)
            heapq.heappush(running, (clock.now + lasts, ticket.order, ticket, clock.now))
        clock.now = min(clock.now + 1, running[0][0])
        while running and running[0][0] <= clock.now:
            _, _, ticket, sent = heapq.heappop(running)
            dispatcher._settle(ticket, seconds=clock.now - sent, tokens=500, role="hunt")
            answered[min(hours - 1, int((clock.now - start) // 3600))] += 1
    return answered, [*limits, lane.limit], [item["reason"] for item in events]


def test_the_limit_stops_where_more_calls_finish_nothing_more_and_follows_a_faster_provider():
    answered, limits, reasons = _limits(serves=20, later=80, hours=2)
    assert "finished_calls_no_longer_grow" in reasons and "finished_calls_grow_again" in reasons
    assert limits[0] <= 6 * 20 and limits[1] > 1.5 * limits[0]
    assert answered[0] > 0.95 * 20 * 120 and answered[1] > 0.9 * 80 * 120


def test_a_provider_that_keeps_up_is_never_held_back():
    answered, _, reasons = _limits(serves=10**9, later=10**9, hours=1, wanted=150)
    assert set(reasons) == {"healthy_and_full"}
    assert answered[0] > 0.9 * 150 * 120


def _guarded_step(folder, step):
    done, value, fault = oom_guard.run_in_isolated_worker(step, scratch_root=folder)
    assert done, fault
    return value


@pytest.mark.parametrize("start", (_guarded_step, lambda _folder, step: read_within_limit(step)), ids=("step", "reader"))
def test_two_threads_never_start_a_process_at_the_same_moment(monkeypatch, tmp_path, start):
    """filelock, which Dagster loads, refuses a fork while another thread is forking; that is no fault of the step."""
    launch, forking = ForkProcess._Popen, threading.Lock()

    def refusing(process):
        if not forking.acquire(blocking=False):
            raise RuntimeError("os.fork is unsafe while filelock is changing descriptor ownership")
        try:
            time.sleep(0.02)
            return launch(process)
        finally:
            forking.release()

    monkeypatch.setattr(ForkProcess, "_Popen", staticmethod(refusing))
    with ThreadPoolExecutor(4) as pool:
        assert list(pool.map(lambda number: start(tmp_path, lambda: number), range(4))) == [0, 1, 2, 3]


def test_a_step_in_its_own_process_can_start_a_process(tmp_path):
    assert _guarded_step(tmp_path, lambda: read_within_limit(lambda: "read", wall_seconds=5)) == "read"
