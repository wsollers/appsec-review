"""What a paid step does when its provider gives no answer: ask it a tiny question, wait, ask again, name what stays open."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import threading
import time

import pytest

from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest, recording
from appsec_review.inference.errors import ProviderError, process_limit_error
from appsec_review.review import provider_outage
from appsec_review.review.cells import CellNotLaunched
from appsec_review.review.provider_outage import HEALTH_SCHEMA, HealthCheck, OutageGate, ProviderOutageError, Reply

MODELS = (("fixture", "one", "low"),)
OTHER = (("fixture", "two", "low"),)
DOWN = "model provider is down"


class _Provider:
    """The scripted provider's side of the health question. ``up(nth)`` tells whether it answers the nth one."""

    def __init__(self, folder: Path, up: Callable[[int], bool] | BaseException | ModelResult = lambda _nth: True) -> None:
        self.folder, self.up, self.asked = folder, up, []

    def __call__(self, request, *, timeout_seconds):
        self.asked.append(request.model)
        if isinstance(self.up, BaseException):
            raise self.up
        if isinstance(self.up, ModelResult):
            return self.up
        if not self.up(len(self.asked)):
            raise ProviderError("scripted outage", code="upstream_error")
        return ModelResult({"schema": HEALTH_SCHEMA, "status": "OK"})

    def gate(self, ratio: float = 0.25, **changes) -> OutageGate:
        return OutageGate(ratio, health=HealthCheck(self, self.folder, "run", "job_paid", "attempt_0001"), **changes)


@pytest.fixture
def provider(tmp_path) -> _Provider:
    return _Provider(tmp_path)


def _missing() -> Reply:
    return Reply.MISSING


def _answered() -> Reply:
    return Reply.ANSWERED


def _same(reply: Reply) -> Reply:
    return reply


def _recorded_step(monkeypatch, folder: Path):
    """A request, and the scope of one attempt at a step that may use the answers of the earlier attempts."""
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    monkeypatch.setattr(recording.os, "fsync", lambda _descriptor: None)
    request = ReviewModelRequest(
        schema="s/1", role="r", persona="none", stack_profile="none", guidance_bundle_sha256="0" * 64, guidance_text="g",
        task_input={}, transcript=(), provider="copilot-sdk", model="gpt-6.1-sol", reasoning="low", max_input_tokens=9,
        max_output_tokens=9, cell_id="cell")
    return request, lambda attempt: recording.unit_scope(
        run_root=folder, job_id="job_paid", repository_root=folder, target_root=None, attempt_id=attempt, unit_id="step")


def _run(gate: OutageGate, answers, cells: int, *, workers: int = 8, packages: int | None = None):
    """Ask ``cells`` cells through the gate; ``answers(cell, n)`` gives the reply to the n-th request for a cell."""
    asked: Counter[int] = Counter()
    lock = threading.Lock()

    def ask(cell: int) -> Reply:
        def run() -> Reply:
            with lock:
                asked[cell] += 1
                nth = asked[cell]
            return answers(cell, nth)
        return gate.ask(f"cell-{cell}", run, _same, models=MODELS,
                        group=None if packages is None else f"package-{cell % packages}")

    with ThreadPoolExecutor(workers) as pool:
        futures = [pool.submit(ask, cell) for cell in range(cells)]
    return asked, futures


def test_a_cell_without_an_answer_is_asked_once_more_when_nothing_else_is_left(provider) -> None:
    order: list[int] = []

    def answers(cell: int, nth: int) -> Reply:
        order.append(cell)
        return Reply.MISSING if cell == 0 and nth == 1 else Reply.ANSWERED

    gate = provider.gate()
    asked, futures = _run(gate, answers, 6, workers=2)
    assert asked[0] == 2 and sum(asked.values()) == 7 and order[-1] == 0
    assert futures[0].result() is Reply.ANSWERED and gate.finish() == []
    assert not provider.asked, "the others got answers after the miss"


@pytest.mark.parametrize(("lost", "cells", "stops"), [
    (4, 16, False), (4, 10, True), (3, 3, False), (1, 1, False),      # above the share, but only a few
    (30, 1000, False), (40, 200, False), (120, 200, True),
])
def test_with_a_working_provider_only_a_large_share_of_unanswered_packages_stops_the_step(
        provider, lost, cells, stops) -> None:
    gate = provider.gate()
    # The unanswered ones come first, so for a while there is nothing but misses.
    asked, futures = _run(gate, lambda cell, _nth: Reply.MISSING if cell < lost else Reply.ANSWERED, cells, workers=32)
    assert all(future.exception() is None for future in futures) and set(asked.values()) <= {1, 2}
    assert all(asked[cell] == 2 for cell in range(lost))
    if stops:
        with pytest.raises(ProviderOutageError, match=f"{lost / cells:.0%} of this step .* lanes.incomplete_gap_ratio allows 25%"):
            gate.finish()
    else:
        assert gate.finish() == sorted(f"cell-{cell}" for cell in range(lost))


@pytest.mark.parametrize("workers", [2, 64])
def test_a_provider_that_is_down_stops_the_step_early(provider, workers) -> None:
    provider.up = lambda _nth: False
    gate = provider.gate()
    asked, futures = _run(gate, lambda _cell, _nth: Reply.MISSING, 200, workers=workers)
    assert sum(asked.values()) <= provider_outage.MAX_OUTAGE + workers
    assert all(isinstance(future.exception(), ProviderOutageError) for future in futures)
    with pytest.raises(ProviderOutageError, match=DOWN):
        gate.finish()
    assert len(provider.asked) <= 1 + round(provider_outage.WAIT_SECONDS / provider_outage.CHECK_SECONDS)


def test_the_only_question_of_a_step_stops_it_if_the_provider_is_down(provider) -> None:
    provider.up = lambda _nth: False
    asked: list[int] = []
    with pytest.raises(ProviderOutageError, match=DOWN):
        provider.gate().ask("only", lambda: asked.append(1) or Reply.MISSING, _same, models=MODELS)
    assert asked == [1]


def test_the_next_step_checks_a_provider_that_was_down_before_it_asks_anything(provider) -> None:
    provider.up = lambda _nth: False
    with pytest.raises(ProviderOutageError):
        provider.gate().ask("a", _missing, _same, models=MODELS)
    gate, checks = provider.gate(), len(provider.asked)
    asked, futures = _run(gate, lambda _cell, _nth: Reply.ANSWERED, 5)
    assert not asked and all(DOWN in str(future.exception()) for future in futures) and len(provider.asked) > checks

    provider.up = lambda _nth: True
    gate = provider.gate()
    asked, _futures = _run(gate, lambda _cell, _nth: Reply.ANSWERED, 5)
    assert sum(asked.values()) == 5 and gate.finish() == []


@pytest.mark.parametrize("workers", [1, 32])
def test_the_step_goes_on_once_the_provider_is_back(monkeypatch, provider, workers) -> None:
    monkeypatch.setattr(provider_outage, "WAIT_SECONDS", 5.0)
    provider.up = lambda nth: nth > 2
    gate = provider.gate()
    asked, futures = _run(
        gate, lambda _cell, _nth: Reply.ANSWERED if len(provider.asked) > 2 else Reply.MISSING, 60, workers=workers)
    assert gate.finish() == [] and {future.result() for future in futures} == {Reply.ANSWERED}
    assert max(asked.values()) == 2 and len(provider.asked) == 3


def test_a_question_that_met_a_second_outage_is_asked_a_third_time(monkeypatch, provider) -> None:
    monkeypatch.setattr(provider_outage, "WAIT_SECONDS", 5.0)
    provider.up = lambda nth: nth != 2
    gate, asked = provider.gate(), []

    def run() -> Reply:
        asked.append(1)
        return Reply.ANSWERED if len(asked) == 3 else Reply.MISSING

    assert gate.ask("only", run, _same, models=MODELS) is Reply.ANSWERED
    assert gate.finish() == [] and len(provider.asked) == 3


@pytest.mark.parametrize("answer", [
    ProviderError("The model declined", code="content_filter"), ModelOutputError("no JSON"), ModelResult({"other": 1}),
], ids=["refused", "unusable", "another form"])
def test_any_answer_to_the_health_question_shows_that_the_provider_works(provider, answer) -> None:
    provider.up = answer
    gate = provider.gate()
    assert gate.ask("only", _missing, _same, models=MODELS) is Reply.MISSING and gate.finish() == ["only"]


def test_a_fault_of_the_machine_in_the_health_question_is_not_an_outage(provider) -> None:
    provider.up = process_limit_error()
    with pytest.raises(type(provider.up)) as found:
        provider.gate().ask("only", _missing, _same, models=MODELS)
    assert not isinstance(found.value, ProviderOutageError)


@pytest.mark.parametrize("mode", ["record", "reuse"])
def test_the_health_question_never_uses_or_leaves_a_recording(monkeypatch, provider, mode) -> None:
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, mode)
    monkeypatch.setattr(recording.os, "fsync", lambda _descriptor: None)
    models = (("copilot-sdk", "gpt-6.1-sol", "low"),)
    for attempt in ("attempt_0001", "attempt_0002"):
        with recording.unit_scope(run_root=provider.folder, job_id="job_paid", repository_root=provider.folder,
                                  target_root=None, attempt_id=attempt, unit_id="step"):
            health = HealthCheck(recording.recorded(provider), provider.folder, "run", "job_paid", attempt)
            assert health.answered(models)
    assert len(provider.asked) == 2
    names = [path.name for path in provider.folder.rglob("*.json")]
    receipts = [path for path in provider.folder.glob("data/inference-executions/*/*/0*.json")]
    assert len(receipts) == 2 == len(names), "one receipt for each call and no recording"


def test_the_turns_before_the_missing_answer_are_not_paid_for_again(monkeypatch, provider) -> None:
    request, unit = _recorded_step(monkeypatch, provider.folder)
    turns: list[int] = []

    def paid(request, *, timeout_seconds):
        turns.append(len(request.transcript))
        if turns == [0, 1]:
            raise ProviderError("scripted outage", code="upstream_error")
        return ModelResult({"turn": len(request.transcript)})

    infer = recording.recorded(paid)

    def talk() -> Reply:
        first = infer(request, timeout_seconds=9)
        assert first.proposal == {"turn": 0}
        try:
            infer(replace(request, transcript=(first.proposal,)), timeout_seconds=9)
        except ProviderError:
            return Reply.MISSING
        return Reply.ANSWERED

    gate = provider.gate()
    with unit("attempt_0001"):
        assert gate.ask("cell", talk, _same, models=MODELS) is Reply.ANSWERED
    assert turns == [0, 1, 1] and gate.finish() == []


@pytest.mark.parametrize("live", [False, True], ids=["recordings", "real answers"])
def test_a_recorded_answer_does_not_show_that_the_provider_works(monkeypatch, provider, live) -> None:
    """While a question waits for a provider that is down, another step goes on with the answers of an earlier attempt."""
    monkeypatch.setattr(provider_outage, "WAIT_SECONDS", 0.05)
    monkeypatch.setattr(provider_outage, "CHECK_SECONDS", 0.01)
    monkeypatch.setattr(provider_outage, "QUIET_SECONDS", 0.0)
    request, unit = _recorded_step(monkeypatch, provider.folder)
    paid: list[str] = []

    @recording.recorded
    def infer(request, *, timeout_seconds):
        paid.append(request.cell_id)
        return ModelResult({"answer": request.cell_id})

    cells = [replace(request, cell_id=f"cell-{number}", task_input={"number": number}) for number in range(4)]
    if not live:
        with unit("attempt_0001"):
            for cell in cells:
                infer(cell, timeout_seconds=9)
    gate, other, left = provider.gate(), provider.gate(), iter(cells)

    def down(_nth: int) -> bool:
        if provider_outage._service(MODELS).silent_since() is None:       # else the other step waits as well
            cell = next(left)
            other.ask(cell.cell_id, lambda: infer(cell, timeout_seconds=9), lambda _result: Reply.ANSWERED, models=MODELS)
        return False

    provider.up = down
    with unit("attempt_0002"):
        if live:
            assert gate.ask("open", _missing, _same, models=MODELS) is Reply.MISSING and gate.finish() == ["open"]
        else:
            with pytest.raises(ProviderOutageError, match=DOWN):
                gate.ask("open", _missing, _same, models=MODELS)
    assert len(paid) == (2 if live else 4)


def test_the_stop_names_the_models_that_do_not_answer(provider) -> None:
    provider.up = lambda _nth: False
    models = (("fixture", "retired", "low"), ("fixture", "retired", "high"), ("elsewhere", "other", "low"))
    with pytest.raises(ProviderOutageError, match=f"{DOWN}, or it no longer offers retired of fixture, other of elsewhere:"):
        provider.gate().ask("cell", _missing, _same, models=models)


def test_questions_that_fail_one_after_another_wait_only_once(monkeypatch, provider) -> None:
    monkeypatch.setattr(provider_outage, "QUIET_SECONDS", 0.6)
    gate, started = provider.gate(), time.monotonic()
    for key in "abcd":
        gate.ask(key, _missing, _same, models=MODELS, group="p")
    assert 0.6 <= time.monotonic() - started < 1.2 and gate.finish() == ["p"]


def test_a_late_answer_to_another_question_ends_the_wait(monkeypatch, provider) -> None:
    monkeypatch.setattr(provider_outage, "WAIT_SECONDS", 30.0)
    monkeypatch.setattr(provider_outage, "CHECK_SECONDS", 30.0)
    provider.up = lambda _nth: False
    gate, other, asked, started = provider.gate(), provider.gate(), [], time.monotonic()

    def run() -> Reply:
        asked.append(1)
        return Reply.MISSING if len(asked) == 1 else Reply.ANSWERED

    def late() -> Reply:
        while not provider.asked:
            time.sleep(0.005)
        time.sleep(0.05)
        return Reply.ANSWERED

    with ThreadPoolExecutor(2) as pool:
        answered = pool.submit(other.ask, "late", late, _same, models=MODELS)
        assert gate.ask("missed", run, _same, models=MODELS) is Reply.ANSWERED
    assert answered.result() is Reply.ANSWERED and len(provider.asked) == 1 and time.monotonic() - started < 5


def test_each_model_is_checked_on_its_own(provider) -> None:
    provider.up = lambda _nth: provider.asked[-1] == "two"
    gate = provider.gate()
    assert gate.ask("b", _missing, _same, models=OTHER) is Reply.MISSING
    with pytest.raises(ProviderOutageError, match=DOWN):
        gate.ask("a", _missing, _same, models=MODELS)


def test_the_share_is_the_mean_over_the_packages(provider) -> None:
    gate = provider.gate()
    # Cells 0 and 4 are both cells of package 0 of 4, so exactly a quarter is missing.
    _run(gate, lambda cell, _nth: Reply.MISSING if cell in {0, 4} else Reply.ANSWERED, 8, packages=4)
    assert gate.finish() == ["package-0"]


def test_refused_unusable_and_budget_ends_never_count(provider) -> None:
    gate = provider.gate(0.0)
    replies = (Reply.ANSWERED, Reply.SPENT, Reply.STORED, Reply.NO_CALL, Reply.NOT_ASKED)
    asked, _futures = _run(gate, lambda cell, _nth: replies[cell % 5], 40)
    assert set(asked.values()) == {1} and gate.finish() == [] and not provider.asked


def test_a_missing_answer_that_an_earlier_one_replaces_does_not_count(provider) -> None:
    gate = provider.gate(0.0)
    gate.ask("first", _missing, _same, models=MODELS, group="p", fallback_follows=True)
    gate.settle("first", group="p")
    assert gate.finish() == []


@pytest.mark.parametrize(("fallback", "missing"), [
    (Reply.ANSWERED, []), (None, ["p"]), (Reply.SPENT, ["p"]), (CellNotLaunched("budget"), ["p"])],
    ids=["answered", "never asked", "budget", "not launched"])
def test_a_missing_answer_with_a_fallback_ahead_counts_unless_the_fallback_is_asked(provider, fallback, missing) -> None:
    gate = provider.gate(1.0)

    def run() -> Reply:
        if isinstance(fallback, Exception):
            raise fallback
        return fallback

    assert gate.ask("first", _missing, _same, models=MODELS, group="p", fallback_follows=True) is Reply.MISSING
    if isinstance(fallback, Exception):
        with pytest.raises(CellNotLaunched):
            gate.ask("second", run, _same, models=OTHER, group="p", fallback_for="first")
    elif fallback is not None:
        assert gate.ask("second", run, _same, models=OTHER, group="p", fallback_for="first") is fallback
    assert gate.finish() == missing and not provider.asked


@pytest.mark.parametrize("second", [Reply.SPENT, Reply.NO_CALL, Reply.NOT_ASKED, CellNotLaunched("budget")])
def test_a_second_ask_that_never_happened_keeps_the_first_result(provider, second) -> None:
    gate, replies = provider.gate(1.0), iter([Reply.MISSING, second])

    def run() -> Reply:
        got = next(replies)
        if isinstance(got, Exception):
            raise got
        return got

    assert gate.ask("cell", run, _same, models=MODELS) is Reply.MISSING and gate.finish() == ["cell"]


@pytest.mark.parametrize(("where", "stops"), [("in the gate", True), ("before the gate", True), ("few", False)])
def test_packages_that_a_stalled_stage_never_got_to_count_as_open(provider, where, stops) -> None:
    gate, left = provider.gate(0.3), 3 if where == "in the gate" else 0

    def answers(cell: int, _nth: int) -> Reply:
        if 0 < cell <= left:
            raise CellNotLaunched("the stage is over")
        return Reply.MISSING if cell == 0 else Reply.ANSWERED

    _run(gate, answers, 8)
    never_asked = {"before the gate": ["x", "y", "z"], "few": ["x", "y"]}.get(where, [])
    if stops:
        with pytest.raises(ProviderOutageError, match="lanes.incomplete_gap_ratio"):
            gate.finish(stalled=True, never_asked=never_asked)
    else:
        assert gate.finish(stalled=True, never_asked=never_asked) == ["cell-0"]


@pytest.mark.parametrize("how", ["fault", "cancelled"])
@pytest.mark.parametrize("waits_for", ["the others", "the provider"])
def test_a_waiting_cell_does_not_hold_up_a_step_that_already_failed(monkeypatch, provider, how, waits_for) -> None:
    if waits_for == "the others":
        monkeypatch.setattr(provider_outage, "QUIET_SECONDS", 60.0)
    monkeypatch.setattr(provider_outage, "WAIT_SECONDS", 60.0)
    provider.up = lambda _nth: False
    cancelled, asked = threading.Event(), []
    gate = provider.gate(cancelled=cancelled.is_set)

    def missing() -> Reply:
        asked.append("first")
        return Reply.MISSING

    def broken() -> Reply:
        raise KeyError("bug")

    started = time.monotonic()
    with ThreadPoolExecutor(2) as pool:
        waiting = pool.submit(gate.ask, "waits", missing, _same, models=MODELS)
        while not (asked if waits_for == "the others" else provider.asked):
            time.sleep(0.005)
        if how == "fault":
            with pytest.raises(KeyError):
                gate.ask("breaks", broken, _same, models=OTHER)
        else:
            cancelled.set()
        assert waiting.result(timeout=8) is Reply.MISSING
    assert asked == ["first"] and time.monotonic() - started < 8
