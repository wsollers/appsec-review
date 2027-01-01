"""The shared dispatcher follows memory, refusals and response time instead of fixed pool sizes."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import heapq
import random
import threading
import time
from types import SimpleNamespace

import pytest

from appsec_review.config.capacity import CapacitySettings, parse_capacity
from appsec_review.inference import _copilot_worker as worker
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.runtime import capacity
from appsec_review.runtime.capacity import MIB, CapacityExecutor, Dispatcher, PackageRoom, Room
from appsec_review.runtime.oom_guard import REDUCED_CONCURRENCY_ENV

WAIT = 5.0


@dataclass
class Machine:
    room: Room = field(default_factory=lambda: Room(64 * 1024 * MIB, 16.0))

    def read(self) -> Room:
        return self.room

    def forget(self) -> None:
        pass

    def sample(self) -> None:
        pass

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


class Host:
    """A machine with four processors whose kernel counters follow the clock."""

    def __init__(self, root) -> None:
        self.now, self.busy, self.used, self.slept = 1000.0, 0.0, 0.0, []
        self.cgroup, self.proc = root / "cgroup", root / "proc"
        self.cgroup.mkdir()
        self.proc.mkdir()
        self.write()

    def write(self) -> None:
        idle = round((4 * self.now - self.used) * 100)
        (self.cgroup / "cpu.stat").write_text(f"usage_usec {round(self.used * 1e6)}\n", encoding="ascii")
        (self.proc / "stat").write_text(f"cpu {round(self.used * 100)} 0 0 {idle} 0 0 0 0\n", encoding="ascii")

    def run(self, seconds: float, busy: float | None = None) -> None:
        self.busy = self.busy if busy is None else busy
        self.now += seconds
        self.used += seconds * self.busy
        self.write()

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.run(seconds)

    def dispatcher(self) -> Dispatcher:
        machine = capacity.Machine(CapacitySettings(), cgroup_root=self.cgroup, proc_root=self.proc,
                                   clock=lambda: self.now, sleep=self.sleep)
        return Dispatcher(CapacitySettings(), machine=machine, clock=lambda: self.now, log=lambda event: None)


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(capacity.os, "cpu_count", lambda: 4)
    return Host(tmp_path)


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

    def start(self, number: int, request=None) -> None:
        for _ in range(number):
            thread = threading.Thread(target=self.dispatcher.send, args=(self._send, request or _request(), 60),
                                      daemon=True)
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


@pytest.mark.parametrize("usable, at_once", [(0, 1), (3, 4)])
def test_only_daemons_that_can_take_a_call_need_no_new_memory(monkeypatch, usable, at_once):
    stats = {"idle": 6, "live": 6, "usable": usable}
    monkeypatch.setattr(worker, "copilot_worker_pool_stats", lambda: stats)
    # Enough for one more daemon, not for two.
    dispatcher, _, _ = _dispatcher(Clock(), start=6, machine=Machine(Room(300 * MIB, 16.0)))
    calls = Calls(dispatcher)
    calls.start(6, _request(provider="copilot-sdk"))
    assert calls.started(at_once) and calls.none_started()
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


@pytest.mark.parametrize("room,live,waiting,threads", [
    (Room(64 * 1024 * MIB, 16.0), 0, 100, 8),
    (Room(64 * 1024 * MIB, 16.0), 0, 3, 3),
    (Room(64 * 1024 * MIB, 8.0), 8, 100, 8),
    (Room(128 * MIB, 16.0), 0, 100, 2),
    (Room(64 * 1024 * MIB, 0.5), 0, 100, 1),
    (Room(-1, 16.0), 0, 100, 1),
    (Room(-1, 16.0), 5, 100, 4),
], ids=["half-of-the-processors", "no-more-than-asked", "running-ones-count-as-free", "memory", "busy", "low-memory",
        "low-memory-gives-back"])
def test_copy_threads_follow_free_processors_and_memory(room, live, waiting, threads):
    dispatcher = _dispatcher(Clock(), machine=Machine(room))[0]
    assert dispatcher.copy_workers(live, waiting, 64 * MIB) == threads
    assert dispatcher.copy_workers(live, waiting, 64 * MIB) == threads, "a copy must not hold back what comes after it"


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


def test_a_closed_pool_leaves_no_thread_behind(monkeypatch: pytest.MonkeyPatch) -> None:
    """Forked readers are only used while the process has a single thread."""
    monkeypatch.setattr(capacity, "_POLL_SECONDS", 0.01)
    asking = threading.Event()

    def slots(live: int, waiting: int) -> int:
        if threading.current_thread().name == "closing-size":
            asking.set()
            time.sleep(0.3)
        return 1

    before = set(threading.enumerate())
    with CapacityExecutor(slots, thread_name_prefix="closing") as pool:
        futures = [pool.submit(asking.wait, 5) for _ in range(2)]
        assert all(future.result() for future in futures)
    assert set(threading.enumerate()) <= before


@pytest.mark.parametrize("before, now", [(4.0, 0.0), (0.0, 4.0)])
def test_a_pool_sees_the_present_processor_load_not_that_of_the_step_before(host, before, now):
    dispatcher = host.dispatcher()
    dispatcher.free_room()
    host.run(600, busy=before)
    host.busy = now
    assert dispatcher.free_room(sample_processors=True).processors == pytest.approx(4.0 - now, abs=0.1)
    assert host.slept == [1.0]


def test_many_quick_pools_wait_for_one_processor_sample_at_most(host):
    dispatcher, host.busy = host.dispatcher(), 1.0
    for _ in range(58):
        assert dispatcher.free_room(sample_processors=True).processors == pytest.approx(3.0, abs=0.1)
        host.run(0.2)
    assert len(host.slept) <= 1 and sum(host.slept) <= 1.0


def test_pools_that_start_together_share_one_processor_sample(host):
    dispatcher = host.dispatcher()
    threads = [threading.Thread(target=dispatcher.free_room, kwargs={"sample_processors": True}) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT)
    assert host.slept == [1.0]


def test_model_calls_never_wait_for_a_processor_sample(host):
    dispatcher = host.dispatcher()
    for _ in range(3):
        dispatcher.slots(1, 5)
        dispatcher.lookup_workers(1, 5)
        dispatcher.daemons()
        assert dispatcher.send(lambda request, *, timeout_seconds: "done", _request(), 5) == "done"
        host.run(600, busy=4.0)
    assert host.slept == []


def test_without_processor_counters_nothing_waits_and_no_old_value_is_used(host):
    dispatcher = host.dispatcher()
    assert dispatcher.free_room(sample_processors=True).processors == 4.0
    host.slept.clear()
    (host.cgroup / "cpu.stat").unlink()
    (host.proc / "stat").unlink()
    host.now += 600
    assert dispatcher.free_room(sample_processors=True) == Room(None, None)
    assert host.slept == []


def test_a_clock_set_back_does_not_keep_an_old_processor_reading(host):
    dispatcher = host.dispatcher()
    host.busy = 4.0
    assert dispatcher.free_room(sample_processors=True).processors == pytest.approx(0.0, abs=0.1)
    host.now, host.busy = 10.0, 0.0
    host.used = 0.0
    host.write()
    assert dispatcher.free_room(sample_processors=True).processors == pytest.approx(4.0, abs=0.1)
    assert sum(host.slept) <= 2.0


HUGE = 10_000  # Entities; with the first cost of an answer such a package may need about 159 MB.


def _open(room, entities=HUGE, document_bytes=0, *, ask=True):
    package = room.place(entities, document_bytes)
    assert not ask or room.fits(package)
    room.open(package)
    return package


def _reasons(events):
    return [item["reason"] for item in events if item["kind"] == "packages"]


def test_the_next_package_waits_for_memory_and_one_is_always_open():
    clock = Clock()
    dispatcher, machine, events = _dispatcher(clock, machine=Machine(Room(0, 16.0)))
    room = PackageRoom(dispatcher, "hunt")
    first, second = _open(room), room.place(HUGE, 0)
    assert events == []
    for _ in range(3):
        assert not room.fits(second)
        clock.now += 10
    assert _reasons(events) == ["memory_low_next_package_waits"]
    assert events[0] | {"review_lane": "hunt", "before": 1, "after": 1, "free_memory_mb": 0, "expected_mb": 158.7,
                        "promised_mb": 158.7, "held_times_total": 1, "held_seconds_total": 0.0} == events[0]
    machine.room = Room(400 * MIB, 16.0)  # Another process gave it back; nothing happened in this lane.
    assert room.fits(second)
    room.open(second)
    assert events[1] | {"reason": "memory_ok", "before": 1, "after": 2, "free_memory_mb": 400, "held_seconds": 30.0,
                        "held_seconds_total": 30.0} == events[1]

    machine.room = Room(0, 16.0)
    third = room.place(HUGE, 0)
    first.release()
    first.release()
    assert not room.fits(third)
    clock.now += 5
    second.release()
    assert room.fits(third)
    room.close()
    assert _reasons(events)[2:] == ["memory_low_next_package_waits", "one_package_always_open", "lane_ended"]
    assert events[-1] | {"held_times_total": 2, "held_seconds_total": 35.0, "most_open_packages": 2} == events[-1]


def test_a_wait_that_ends_without_asking_again_is_logged_and_counted():
    clock = Clock()
    dispatcher, _machine, events = _dispatcher(clock, machine=Machine(Room(0, 16.0)))
    room = PackageRoom(dispatcher, "hunt")
    first = _open(room)
    assert not room.fits(room.place(HUGE, 0))
    clock.now += 2
    first.release()
    _open(room, ask=False)
    assert not room.fits(room.place(HUGE, 0))
    clock.now += 3
    room.close()
    assert _reasons(events) == ["memory_low_next_package_waits", "one_package_always_open",
                                "memory_low_next_package_waits", "lane_ended"]
    assert events[-1]["held_seconds_total"] == 5.0
    assert dispatcher._packages == set()


def test_finished_views_do_not_make_open_packages_look_cheap():
    clock = Clock()
    dispatcher, _machine, _events = _dispatcher(clock, machine=Machine(Room(1000 * MIB, 16.0)))
    room = PackageRoom(dispatcher, "hunt")
    opened = 0
    while opened < 20 and room.fits(package := room.place(HUGE, 4 * MIB)):
        room.open(package)
        package.built()
        opened += 1
        clock.now += 10
    assert opened == 6  # 162.7 MB each, and 170.7 MB for the next one with its view.


def test_a_package_keeps_its_promise_while_it_is_built_until_its_process_dies(tmp_path):
    clock = Clock()
    machine = Machine(Room(1000 * MIB, 16.0))
    first, second = (_dispatcher(clock, machine=machine, shared=tmp_path)[0] for _ in range(2))
    room, other = PackageRoom(first, "hunt"), PackageRoom(second, "lead")
    building = _open(room, 0, 300 * MIB)
    _open(other, 0)
    needs_200, needs_800 = other.place(0, 200 * MIB // 3), other.place(0, 800 * MIB // 3)
    for _ in range(20):
        clock.now += 1
        first.slots(1, 1)
        assert not other.fits(needs_200)
    building.built()
    for _ in range(5):
        assert not other.fits(needs_200)
        clock.now += 1
        first.slots(1, 1)
    clock.now += 1
    assert other.fits(needs_200) and not other.fits(needs_800)
    clock.now += 5  # Nobody renews the promise of a dead process.
    assert other.fits(needs_800)


def test_a_clock_set_back_neither_counts_a_finished_view_again_nor_shortens_the_wait():
    clock = Clock()
    dispatcher, machine, events = _dispatcher(clock, machine=Machine(Room(700 * MIB, 16.0)))
    room = PackageRoom(dispatcher, "hunt")
    _open(room, 0, 300 * MIB).built()
    waiting = room.place(0, 100 * MIB)
    assert not room.fits(waiting)
    clock.now = 10.0
    assert room.fits(waiting)
    assert events[-1]["reason"] == "memory_ok" and events[-1]["held_seconds"] == 0.0


def test_a_failed_build_gives_its_promise_back(tmp_path):
    clock = Clock()
    machine = Machine(Room(1000 * MIB, 16.0))
    first, second = (_dispatcher(clock, machine=machine, shared=tmp_path)[0] for _ in range(2))
    room, other = PackageRoom(first, "hunt"), PackageRoom(second, "lead")
    failed = _open(room, 0, 300 * MIB)
    _open(other, 0)
    assert not other.fits(other.place(0, 100 * MIB))
    failed.release()
    clock.now += 1
    assert other.fits(other.place(0, 100 * MIB))


def test_what_open_packages_may_need_holds_back_nothing_but_the_next_package():
    def answers(open_packages):
        clock = Clock()
        dispatcher, _machine, _events = _dispatcher(clock, machine=Machine(Room(1000 * MIB, 16.0)))
        room = PackageRoom(dispatcher, "hunt")
        for _ in range(open_packages):
            _open(room, 100 * HUGE, ask=False)
        assert room.fits(room.place(HUGE, 0)) is (not open_packages)
        calls = Calls(dispatcher)
        calls.start(3)
        started = calls.started(2) and calls.none_started()
        seen = started, dispatcher.slots(1, 5), dispatcher.lookup_workers(0, 8), dispatcher.daemons()
        calls.end()
        return seen

    assert answers(0) == answers(3)


def test_each_of_two_lanes_may_have_one_package_open_without_any_memory(tmp_path):
    clock = Clock()
    machine = Machine(Room(-500 * MIB, 16.0))
    for shared in (None, tmp_path):
        dispatchers = [_dispatcher(clock, machine=machine, shared=shared)[0] for _ in range(2)]
        if shared is None:
            dispatchers[1] = dispatchers[0]
        rooms = [PackageRoom(dispatcher, lane) for dispatcher, lane in zip(dispatchers, ("lead", "hunt"))]
        for room in rooms:
            _open(room)
        assert not any(room.fits(room.place(1, 1)) for room in rooms)


def test_unmeasured_memory_holds_back_no_package():
    dispatcher, _machine, events = _dispatcher(Clock(), machine=Machine(Room(None, None)))
    room = PackageRoom(dispatcher, "hunt")
    for _ in range(20):
        _open(room)
    assert events == []


def test_a_stopped_review_ends_the_wait_for_memory(monkeypatch):
    from appsec_review.runtime import execution_safety as safety

    def stopped():
        raise safety.ReviewStopped("cancelled")

    dispatcher, _machine, _events = _dispatcher(Clock(), machine=Machine(Room(0, 16.0)))
    room = PackageRoom(dispatcher, "hunt")
    _open(room)
    assert not room.fits(room.place(HUGE, 0))
    monkeypatch.setattr(safety, "check_running", stopped)
    with pytest.raises(safety.ReviewStopped):
        room.fits(room.place(HUGE, 0))


def _lookup_answers(number, *, shared):
    """Answers of one lookup: mostly equal parts, one row of its own each, every tenth one much larger."""
    def binding():
        return {"schema": "s" * 60,
                "shards": [{"path": f"shard-{i}" + "p" * 80, "sha256": f"{i}" * 64} for i in range(9)]}

    one = binding()
    return {f"id-{n}": {"status": "ok", "binding": one if shared else binding(), "results": [
        {"identity": f"id-{n}", "text": f"{n}" + "t" * (20_000 if n % 10 == 0 else 700), "line": n + 100_000}]}
        for n in range(number)}


@pytest.mark.parametrize("shared", [True, False], ids=["shared", "own"])
def test_a_sample_of_an_answer_tells_what_all_of_it_holds(shared):
    for number in (150, 5_003):
        answers = _lookup_answers(number, shared=shared)
        whole = capacity._sizes(list(answers.values()), set())
        assert capacity._held_bytes(answers) == pytest.approx(whole, rel=0.1)


def test_measured_answers_correct_what_open_and_later_packages_may_need():
    dispatcher, _machine, _events = _dispatcher(Clock(), machine=Machine(Room(1000 * MIB, 16.0)))
    room = PackageRoom(dispatcher, "hunt")
    opened = [_open(room) for _ in range(5)]
    package = room.place(HUGE, 0)
    assert room.fits(package)
    opened[0].measure({})
    opened[0].measure(object())
    assert room.fits(package)
    text = "x" * 200_000
    opened[0].measure({f"id-{n}": {"text": text + str(n)} for n in range(2_000)})
    assert not room.fits(package)
    for used in opened:
        used.release()
    _open(room, ask=False)
    assert not room.fits(package)  # About 540 MB each by now.
    assert room.fits(room.place(HUGE // 2, 0))
