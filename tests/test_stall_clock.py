"""A stage ends when nothing finishes any more, not when it has run for long."""
from __future__ import annotations

import itertools
import math
import os
import signal
import threading

import pytest

from appsec_review import stall
from appsec_review.config.capacity import CapacitySettings
from appsec_review.config.inference_review import BudgetSettings
from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.execution import Execution
from appsec_review.jobs.job_independent_review_club.coordination import ClubCoordinationStore
from appsec_review.review.budget import JobBudget
from appsec_review.review.models import Lane
from appsec_review.runtime import capacity
from appsec_review.stall import StallClock, provider_refusing, work_finished
from tests.unit.runtime.test_capacity import Machine

LIMIT = 100
REQUEST = ModelRequest(
    schema="appsec-review/example-answer/1", persona="", role="example", guidance="bounded", summary={},
    allowed_scanners=(), allowed_build_systems=(), allowed_components=(), allowed_paths=(),
    allowed_build_units=(), provider="copilot-sdk", model="model", reasoning="low",
    max_input_tokens=200_000, max_output_tokens=2_000)


class Now:
    def __init__(self) -> None:
        self.seconds = 1000.0

    def __call__(self) -> float:
        return self.seconds

    def ns(self) -> int:
        return round(self.seconds * 1_000_000_000)


@pytest.fixture
def now() -> Now:
    return Now()


def _budget(path, now: Now, **changed) -> JobBudget:
    limits = {"budget_team_packages": "all", "max_model_turns": 1000, "max_input_tokens": 10**9,
              "max_output_tokens": 10**9, "max_retrieval_queries": 1000, "timeout_seconds": 0,
              "stage_stall_seconds": LIMIT, **changed}
    return JobBudget(path, BudgetSettings(**limits), clock=now)


def _club(path, now: Now, **changed) -> ClubCoordinationStore:
    limits = {"club_deadline_seconds": 0, "stage_stall_seconds": LIMIT, **changed}
    return ClubCoordinationStore(path, run_id="run-1", attempt_id="attempt_0001", clock_ns=now.ns, **limits)


def test_only_a_time_without_progress_expires_the_clock_and_that_is_final(now):
    clock = StallClock(LIMIT, now)
    for _ in range(10):
        now.seconds += LIMIT - 1
        assert not clock.expired()
        clock.progress()
    now.seconds += LIMIT
    assert clock.expired()
    clock.progress()
    assert clock.expired()


def test_a_long_refusal_expires_no_live_clock(tmp_path, now):
    before = StallClock(LIMIT, now)
    now.seconds += 40
    with _club(tmp_path / "club.sqlite", now) as store:
        budget = _budget(tmp_path / "budget", now)
        with provider_refusing():
            during = StallClock(LIMIT, now)
            now.seconds += 50 * LIMIT
            assert before.remaining() == LIMIT - 40
            assert during.remaining() == LIMIT
            assert not store.is_expired()
            assert budget.snapshot().exhausted is None
        now.seconds += LIMIT - 41
        assert not before.expired()
        now.seconds += 1
        assert before.expired()
        assert not during.expired() and not store.is_expired() and budget.snapshot().exhausted is None
        now.seconds += 40
        assert during.expired() and store.is_expired() and budget.snapshot().exhausted == "stage_stall_seconds"


def test_clocks_run_again_when_the_last_refused_caller_leaves(now):
    clock = StallClock(LIMIT, now)
    inside, leave = threading.Event(), threading.Event()

    def other() -> None:
        with provider_refusing():
            inside.set()
            leave.wait(5)

    thread = threading.Thread(target=other)
    thread.start()
    assert inside.wait(5)
    with pytest.raises(RuntimeError, match="provider gone"), provider_refusing():
        raise RuntimeError("provider gone")
    now.seconds += 5 * LIMIT
    assert not clock.expired()
    leave.set()
    thread.join(5)
    now.seconds += LIMIT
    assert clock.expired()


def test_work_of_one_lane_keeps_the_other_lane_alive(tmp_path, now):
    hunt, leads = _budget(tmp_path / "budget", now), _budget(tmp_path / "budget", now)
    for _ in range(5):
        now.seconds += LIMIT - 1
        hunt.charge(retrieval_queries=1)
    assert leads.reserve(Lane.LEAD)
    assert leads.snapshot().exhausted is None and math.isinf(leads.remaining_seconds())
    now.seconds += LIMIT
    assert not leads.reserve(Lane.LEAD)
    assert hunt.snapshot().exhausted == leads.snapshot().exhausted == "stage_stall_seconds"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
@pytest.mark.filterwarnings("ignore:.*multi-threaded.*fork.*:DeprecationWarning")
def test_a_forked_child_does_not_wait_for_a_lock_of_the_parent():
    with stall._CLOCKS_LOCK:
        child = os.fork()
        if child == 0:
            signal.alarm(5)
            work_finished()
            os._exit(0)
    assert os.waitpid(child, 0)[1] == 0


def test_work_without_a_budget_of_its_own_counts(tmp_path, now):
    budget = _budget(tmp_path / "budget", now)
    now.seconds += LIMIT - 1
    work_finished()
    now.seconds += LIMIT - 1
    assert budget.snapshot().exhausted is None


@pytest.mark.parametrize("answers", [True, False], ids=["answer", "timeout"])
def test_a_model_answer_is_progress_and_a_failed_call_is_not(now, answers):
    clock = StallClock(LIMIT, now)

    def infer(_request, *, timeout_seconds):
        now.seconds += LIMIT - 1
        if not answers:
            raise TimeoutError("no answer")
        return ModelResult({"text": "ok"}, input_tokens=1, output_tokens=1)

    engine = Execution(timeout_seconds=1000, max_calls=1)
    if answers:
        engine.call(infer, REQUEST, timeout_seconds=10)
    else:
        with pytest.raises(Exception):  # noqa: B017 - only the clock matters here
            engine.call(infer, REQUEST, timeout_seconds=10)
    now.seconds += 1
    assert clock.expired() is not answers


def test_a_provider_that_refuses_for_long_ends_neither_the_call_nor_the_stage(monkeypatch):
    monkeypatch.setattr(capacity, "_POLL_SECONDS", 0.001)
    ticks = itertools.count(1000.0, 0.5)
    seen = []

    def clock() -> float:
        seen.append(next(ticks))
        return seen[-1]

    stage = StallClock(LIMIT, clock)
    dispatcher = capacity.Dispatcher(CapacitySettings(start_model_calls=8), machine=Machine(), clock=clock,
                                     log=lambda _event: None)
    replies = iter([ProviderError("too many requests", code="rate_limit", retryable=True)] * 8
                   + [ModelResult({"text": "ok"}, input_tokens=1, output_tokens=1)])

    expired = []

    def send(_request, *, timeout_seconds):
        expired.append(stage.expired())
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    engine = Execution(timeout_seconds=LIMIT, max_calls=1, clock=clock)
    answer = engine.call(lambda request, *, timeout_seconds: dispatcher.send(send, request, timeout_seconds),
                         REQUEST, timeout_seconds=10)
    assert answer.proposal == {"text": "ok"}
    assert seen[-1] - seen[0] > 2 * LIMIT
    assert engine.deadline.remaining() > 0
    assert len(expired) == 9 and not any(expired)


def test_the_club_deadline_moves_with_progress_and_survives_a_reload(tmp_path, now):
    path = tmp_path / "club.sqlite"
    with _club(path, now) as store:
        first = store.original_deadline_ns
        for _ in range(5):
            now.seconds += LIMIT - 1
            store.record_progress()
        moved = store.original_deadline_ns
        assert moved - first == 5 * (LIMIT - 1) * 1_000_000_000
        assert store.effective_worker_timeout() == 900
    with _club(path, now) as reloaded:
        assert reloaded.original_deadline_ns == moved
        now.seconds += LIMIT
        assert reloaded.is_expired()
        assert reloaded.effective_worker_timeout() == 0


def test_an_explicit_club_cap_still_ends_a_club_that_keeps_working(tmp_path, now):
    with _club(tmp_path / "club.sqlite", now, club_deadline_seconds=150) as store:
        now.seconds += 90
        store.record_progress()
        assert store.effective_worker_timeout() == 60
        now.seconds += 60
        assert store.is_expired() and store.total_limit_reached()
