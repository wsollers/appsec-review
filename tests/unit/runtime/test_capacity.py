"""The shared dispatcher follows memory, refusals and response time instead of fixed pool sizes."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import heapq
import random
import threading
from types import SimpleNamespace

import pytest

from appsec_review.config.capacity import CapacitySettings, parse_capacity
from appsec_review.inference import _copilot_worker as worker
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.runtime import capacity
from appsec_review.runtime.capacity import MIB, CapacityExecutor, Dispatcher, Room
from appsec_review.runtime.oom_guard import REDUCED_CONCURRENCY_ENV

WAIT = 5.0


@dataclass
class Machine:
    room: Room = field(default_factory=lambda: Room(64 * 1024 * MIB, 16.0))

    def read(self) -> Room:
        return self.room

    def copilot_worker_bytes(self) -> int:
        return 200 * MIB


class Clock:
    def __init__(self, step: float = 0.0) -> None:
        self.now, self.step = 1000.0, step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


@pytest.fixture(autouse=True)
def fast_polls(monkeypatch):
    monkeypatch.setattr(capacity, "_POLL_SECONDS", 0.01)
    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)
    monkeypatch.delenv(worker.MAX_COPILOT_DAEMONS_ENV, raising=False)


def _dispatcher(clock, start=2, **options):
    events: list[dict] = []
    machine = options.pop("machine", None) or Machine()
    return Dispatcher(CapacitySettings(start_model_calls=start), machine=machine, clock=clock,
                      log=events.append, **options), machine, events


def _request(role="hunt", provider="openai", model="m"):
    return SimpleNamespace(provider=provider, model=model, role=role)


def _answer(tokens=500):
    return SimpleNamespace(output_tokens=tokens)


class Calls:
    """Model calls that run until the test lets them finish."""

    def __init__(self, dispatcher: Dispatcher) -> None:
        self.dispatcher = dispatcher
        self.running = threading.Semaphore(0)
        self.finish = threading.Semaphore(0)
        self.threads: list[threading.Thread] = []

    def _send(self, request, *, timeout_seconds):
        self.running.release()
        assert self.finish.acquire(timeout=WAIT)
        return _answer()

    def start(self, number: int) -> None:
        for _ in range(number):
            thread = threading.Thread(target=self.dispatcher.send, args=(self._send, _request(), 60), daemon=True)
            thread.start()
            self.threads.append(thread)

    def started(self, number: int) -> bool:
        return all(self.running.acquire(timeout=WAIT) for _ in range(number))

    def none_started(self) -> bool:
        return not self.running.acquire(timeout=0.1)

    def end(self) -> None:
        for _ in self.threads:
            self.finish.release()
        for thread in self.threads:
            thread.join(WAIT)
            assert not thread.is_alive()


def test_a_full_model_gets_more_calls_only_while_memory_is_known():
    clock = Clock()
    dispatcher, machine, events = _dispatcher(clock, machine=Machine(Room(None, None)))
    calls = Calls(dispatcher)
    calls.start(4)
    assert calls.started(2) and calls.none_started()
    calls.finish.release()
    assert calls.started(1)
    clock.now += 60
    assert calls.none_started()
    assert [item["reason"] for item in events] == ["cannot_be_measured_so_nothing_grows"]
    machine.room = Room(64 * 1024 * MIB, 16.0)
    assert calls.started(1)
    assert [(item["reason"], item["before"], item["after"]) for item in events[1:]] == [
        ("measured_again", 2, 2), ("healthy_and_full", 2, 3)]
    calls.end()


def test_low_memory_holds_new_calls_but_never_the_only_one():
    dispatcher, machine, events = _dispatcher(Clock(), machine=Machine(Room(-1, 16.0)))
    calls = Calls(dispatcher)
    calls.start(2)
    assert calls.started(1) and calls.none_started()
    machine.room = Room(1024 * MIB, 16.0)
    assert calls.started(1)
    assert [item["reason"] for item in events] == ["memory_low_new_calls_wait", "memory_ok"]
    calls.end()


def _refused():
    return ProviderError("too many requests", code="rate_limit", retryable=True)


def test_a_refused_call_waits_and_is_sent_again_without_failing():
    dispatcher, _, events = _dispatcher(Clock(step=0.5), start=8)
    replies = iter([_refused(), _refused(), _answer()])

    def send(request, *, timeout_seconds):
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    worker.reset_last_queue_delay_ms()
    assert dispatcher.send(send, _request(), 60).output_tokens == 500
    assert [(item["reason"], item["pause_seconds"]) for item in events] == [
        ("provider_refused", 2.0), ("provider_refused", 4.0)]
    assert dispatcher.snapshot()["requeued_calls"] == 2
    # The caller moves its own deadline by this wait.
    assert worker.last_queue_delay_ms() >= 6000


def test_a_provider_that_refuses_for_a_quarter_of_an_hour_is_an_outage():
    dispatcher, _, _ = _dispatcher(Clock(step=30.0), start=8)

    def send(request, *, timeout_seconds):
        raise _refused()

    with pytest.raises(ProviderError):
        dispatcher.send(send, _request(), 60)


@dataclass
class Provider:
    """Hours of calls on a virtual clock: ``wanted`` at once, each ``seconds`` long, some of them refused."""

    wanted: int = 60
    seconds: float = 30.0
    overload_every: float = 0.0
    """Seconds between overloads. For 4 seconds the provider then refuses 7 of 10 new calls."""
    takes: int = 10**9
    """How many calls it answers at once."""
    takes_later: int | None = None
    """The same from the second hour on."""
    refuses_after: float = 0.5

    def work(self, hours: int = 1) -> tuple[int, int]:
        """Answered and refused calls."""
        clock, chance = Clock(), random.Random(1)
        dispatcher, _, _ = _dispatcher(clock, start=12)
        lane, start = dispatcher._lane("openai", "m"), clock.now
        waiting: list[capacity._Ticket] = []
        running: list[tuple[float, int, capacity._Ticket, bool, float]] = []
        order = answering = answered = refused = 0
        while clock.now < start + 3600 * hours:
            while len(waiting) + len(running) < self.wanted:
                order += 1
                waiting.append(capacity._Ticket(lane, order))
                dispatcher._waiting.append(waiting[-1])
            dispatcher._waiting.sort(key=lambda ticket: ticket.order)
            dispatcher._admit()
            since = clock.now - start
            takes = self.takes if self.takes_later is None or since < 3600 else self.takes_later
            overloaded = self.overload_every and since > self.overload_every and since % self.overload_every < 4
            for ticket in [ticket for ticket in waiting if ticket.granted]:
                waiting.remove(ticket)
                no = answering >= takes or bool(overloaded and chance.random() < 0.7)
                answering += not no
                ends = clock.now + (self.refuses_after if no else self.seconds * chance.uniform(0.5, 1.5))
                heapq.heappush(running, (ends, ticket.order, ticket, no, clock.now))
            clock.now = min(clock.now + 1, *(item[0] for item in running[:1]))
            while running and running[0][0] <= clock.now:
                _, _, ticket, no, sent = heapq.heappop(running)
                refused, answered, answering = refused + no, answered + (not no), answering - (not no)
                dispatcher._settle(ticket, seconds=clock.now - sent, tokens=500, role="hunt",
                                   **({"error": _refused(), "refused": True} if no else {}))
        return answered, refused


@pytest.mark.parametrize(("every", "seconds", "refuses_after", "hours"),
                         [(180, 30, 0.5, 1), (90, 30, 0.5, 1), (90, 240, 0.5, 4), (180, 30, 12, 2), (180, 30, 30, 2)])
def test_short_overloads_cost_little_more_than_the_time_they_take(every, seconds, refuses_after, hours):
    undisturbed, _ = Provider(seconds=seconds).work(hours)
    answered, refused = Provider(seconds=seconds, overload_every=every, refuses_after=refuses_after).work(hours)
    assert refused and answered > 0.88 * undisturbed


@pytest.mark.parametrize(("takes", "refuses_after"),
                         [(4, 0.5), (20, 0.5), (20, 5), *((n, s) for n in (12, 60, 150) for s in (12, 30, 60))])
def test_a_provider_that_takes_only_so_many_calls_is_used_fully_and_rarely_asked_for_more(takes, refuses_after):
    answered, refused = Provider(wanted=takes + 40, takes=takes, refuses_after=refuses_after).work()
    assert answered > 0.95 * takes * 3600 / 30 and refused < 0.05 * answered


def test_a_provider_that_takes_far_fewer_calls_than_before_and_refuses_late_is_not_flooded():
    answered, refused = Provider(takes=60, takes_later=10, refuses_after=30).work(3)
    assert answered > 0.9 * (60 + 2 * 10) * 3600 / 30 and refused < 0.1 * answered


def test_a_refusal_while_one_call_runs_cuts_the_limit_and_not_that_one_call():
    dispatcher, _, events = _dispatcher(Clock(step=0.5), start=12)
    replies = iter([_refused(), _answer()])

    def send(request, *, timeout_seconds):
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    dispatcher.send(send, _request(), 60)
    assert [(item["reason"], item["before"], item["after"]) for item in events[:1]] == [("provider_refused", 12, 8)]


def test_timeouts_cut_from_the_calls_that_ran_and_not_from_an_unused_limit():
    clock = Clock()
    dispatcher, _, events = _dispatcher(clock, start=12)
    calls = Calls(dispatcher)
    calls.start(6)
    assert calls.started(6)

    def send(request, *, timeout_seconds):
        raise ModelTimeout("no answer")

    for _ in range(2):
        with pytest.raises(ModelTimeout):
            dispatcher.send(send, _request(), 60)
    assert [(item["reason"], item["before"], item["after"]) for item in events] == [("calls_timed_out", 12, 4)]
    calls.end()


def test_other_errors_are_not_retried():
    dispatcher, _, events = _dispatcher(Clock(step=0.5))
    sent = []

    def send(request, *, timeout_seconds):
        sent.append(request)
        raise ProviderError("bad request", code="invalid_request", retryable=False)

    with pytest.raises(ProviderError):
        dispatcher.send(send, _request(), 60)
    assert len(sent) == 1 and not events


def test_slower_answers_are_compared_with_the_same_kind_of_work():
    clock = Clock()
    dispatcher, _, events = _dispatcher(clock, start=12)

    def work(role, seconds, number, in_worker_queue=0.0):
        def send(request, *, timeout_seconds):
            clock.now += seconds + in_worker_queue
            worker.add_queue_delay_ms(int(in_worker_queue * 1000))
            return _answer()
        for _ in range(number):
            dispatcher.send(send, _request(role), 60)

    work("hunt", 10, 20)
    work("verify", 60, 20)
    work("hunt", 10, 5, in_worker_queue=90)
    assert not events
    work("hunt", 40, 20)
    assert [item["reason"] for item in events] == ["responses_slower"]
    assert events[0]["after"] < events[0]["before"] == 12


def test_processes_count_what_the_others_are_just_starting(tmp_path):
    clock = Clock()
    machine = Machine(Room(1024 * MIB, 64.0))
    first, second = (_dispatcher(clock, machine=machine, shared=tmp_path)[0] for _ in range(2))
    alone = _dispatcher(clock, machine=machine)[0]
    assert first.lookup_workers(0, 8) == 4
    assert second.lookup_workers(0, 8) == 1
    assert alone.lookup_workers(0, 8) == 4
    clock.now += 6
    assert second.lookup_workers(0, 8) == 4


def test_only_the_first_reading_of_the_machine_is_waited_for(monkeypatch, tmp_path):
    clock = Clock()
    machine = capacity.Machine(CapacitySettings(), cgroup_root=tmp_path, proc_root=tmp_path, clock=clock)
    reads, reading, go_on = iter((1, 2)), threading.Event(), threading.Event()

    def slowly():
        reading.set()
        assert go_on.wait(WAIT)
        return next(reads)

    monkeypatch.setattr(machine, "_free_memory", slowly)
    with ThreadPoolExecutor(3) as pool:
        first = pool.submit(machine.read)
        assert reading.wait(WAIT)
        second = pool.submit(machine.read)
        with pytest.raises(TimeoutError):
            second.result(timeout=0.1)
        go_on.set()
        assert [first.result().memory_bytes, second.result().memory_bytes] == [1, 1]
        reading.clear(), go_on.clear()
        clock.now += 1
        renewing = pool.submit(machine.read)
        assert reading.wait(WAIT)
        try:
            assert pool.submit(machine.read).result(timeout=WAIT / 2).memory_bytes == 1
            assert pool.submit(machine.copilot_worker_bytes).result(timeout=WAIT / 2)
        finally:
            go_on.set()
        assert renewing.result().memory_bytes == machine.read().memory_bytes == 2


def test_a_retry_after_a_memory_fault_starts_small_and_grows_back(monkeypatch):
    monkeypatch.setenv(REDUCED_CONCURRENCY_ENV, "1")
    monkeypatch.setattr(worker, "_can_borrow_in_reduced_mode", lambda: False)
    clock = Clock()
    dispatcher, _, events = _dispatcher(clock, start=12)
    calls = Calls(dispatcher)
    calls.start(6)
    assert calls.started(4) and calls.none_started()
    clock.now += 31
    assert calls.started(1) and calls.none_started()
    assert [(item["reason"], item["before"], item["after"]) for item in events] == [
        ("healthy_after_memory_retry", 4, 5)]
    calls.end()


def test_the_daemon_pool_follows_the_dispatcher_unless_a_number_is_set(monkeypatch):
    fixed = worker.max_copilot_daemons()
    with capacity.active(CapacitySettings(start_model_calls=17), machine=Machine()):
        assert worker.max_copilot_daemons() == 17
        assert worker.global_max_copilot_daemons() == 0
        monkeypatch.setenv(worker.MAX_COPILOT_DAEMONS_ENV, "auto")
        assert worker.max_copilot_daemons() == 17
        monkeypatch.setenv(worker.MAX_COPILOT_DAEMONS_ENV, "3")
        assert worker.max_copilot_daemons() == 3
    monkeypatch.setenv(worker.MAX_COPILOT_DAEMONS_ENV, "auto")
    assert worker.max_copilot_daemons() == fixed


def test_jobs_in_one_process_share_a_dispatcher_until_the_last_one_ends():
    with capacity.active(CapacitySettings(), machine=Machine()) as outer:
        with capacity.active(CapacitySettings(start_model_calls=3)) as inner:
            assert inner is outer is capacity.dispatcher()
        assert capacity.dispatcher() is outer
    assert capacity.dispatcher() is None


def test_the_executor_grows_when_capacity_returns_without_a_task_finishing():
    allowed = [1]
    release = threading.Event()
    running = threading.Semaphore(0)

    def task(number):
        running.release()
        assert release.wait(WAIT)
        return number

    with CapacityExecutor(lambda live, waiting: allowed[0]) as pool:
        futures = [pool.submit(task, number) for number in range(6)]
        assert running.acquire(timeout=WAIT) and not running.acquire(timeout=0.1)
        allowed[0] = 3
        assert running.acquire(timeout=WAIT) and running.acquire(timeout=WAIT)
        assert not running.acquire(timeout=0.1)
        release.set()
        assert [item.result(timeout=WAIT) for item in futures] == list(range(6))
        assert pool.peak_live == 3


@pytest.mark.parametrize("raw", [
    {"host_memory_floor_mb": 3072}, {"start_model_calls": 0}, {"start_model_calls": True}, {"calls": 3}, 5])
def test_settings_that_would_run_into_the_memory_guard_are_rejected(raw):
    with pytest.raises(ValueError):
        parse_capacity(raw)


def test_lookup_pools_of_all_views_share_one_worker_count(monkeypatch) -> None:
    from appsec_review.retrieval import workers

    asked: list[tuple[int, int]] = []

    def lookup_workers(live: int, waiting: int) -> int:
        asked.append((live, waiting))
        return 6

    monkeypatch.setattr(workers, "live_workers", lambda: 5)
    core = object.__new__(workers.WorkerRetrievalCore)
    core._own = {"workers_allowed": None}
    core._closed = threading.Event()
    with capacity.active(CapacitySettings(), machine=Machine()) as dispatcher:
        monkeypatch.setattr(dispatcher, "lookup_workers", lookup_workers)
        assert core.workers_allowed(2, 4) == 3
    assert asked == [(5, 4)]
