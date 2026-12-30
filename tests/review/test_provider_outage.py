"""The gate that asks unanswered cells once more and stops a step after a large provider outage."""
from __future__ import annotations

import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import pytest

from appsec_review.review import provider_outage
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.execution import CallContext, Execution
from appsec_review.review.cells import CellNotLaunched
from appsec_review.review.provider_outage import JobHistory, OutageGate, ProviderOutageError, Reply
from tests.unit.inference.test_copilot_session_continuation import _request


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
        return gate.ask(f"cell-{cell}", run, lambda reply: reply,
                        group=None if packages is None else f"package-{cell % packages}")

    with ThreadPoolExecutor(workers) as pool:
        futures = [pool.submit(ask, cell) for cell in range(cells)]
    return asked, futures


def test_a_cell_without_an_answer_is_asked_once_more_when_nothing_else_is_left() -> None:
    order: list[int] = []

    def answers(cell: int, nth: int) -> Reply:
        order.append(cell)
        return Reply.MISSING if cell == 0 and nth == 1 else Reply.ANSWERED

    gate = OutageGate(0.25)
    asked, futures = _run(gate, answers, 6, workers=2)
    assert asked[0] == 2 and sum(asked.values()) == 7 and order[-1] == 0
    assert futures[0].result() is Reply.ANSWERED and gate.finish() == {}


@pytest.mark.parametrize(("lost", "cells", "stops"), [
    (4, 16, False), (4, 10, True),      # the share decides
    (3, 8, False), (1, 2, False),       # above the share, but only a few, and the provider does answer
    (3, 3, True), (1, 1, True),         # nothing was answered at all
])
def test_the_share_of_missing_answers_and_their_number_decide(lost, cells, stops) -> None:
    gate = OutageGate(0.25)
    asked, _futures = _run(gate, lambda cell, _nth: Reply.MISSING if cell < lost else Reply.ANSWERED, cells)
    assert [asked[cell] for cell in range(cells)] == [2] * lost + [1] * (cells - lost)
    if stops:
        with pytest.raises(ProviderOutageError, match=f"{lost / cells:.0%} of this step .* more than the allowed 25%"):
            gate.finish()
    else:
        assert gate.finish() == {f"cell-{cell}": 1 for cell in range(lost)}


@pytest.mark.parametrize(("other", "stops"), [(Reply.ANSWERED, False), (Reply.STORED, False), (Reply.NO_CALL, True)])
def test_only_an_answer_shows_that_the_provider_works(other, stops) -> None:
    gate = OutageGate(0.25)
    _run(gate, lambda cell, _nth: Reply.MISSING if cell == 0 else other, 3)
    if stops:
        with pytest.raises(ProviderOutageError):
            gate.finish()
    else:
        assert gate.finish() == {"cell-0": 1}


def _call(run_root, attempt: str, reply) -> None:
    """One call of the job through a real engine, which leaves its receipt in the run."""
    def infer(_request, *, timeout_seconds):
        if isinstance(reply, Exception):
            raise reply
        return reply

    execution = Execution(timeout_seconds=60, max_calls=1, refusal_models=(), context=CallContext(
        run_root, "run", "job_paid", attempt, "another_step"))
    try:
        execution.call(infer, _request(1), timeout_seconds=30)
    except ProviderError:
        pass


@pytest.mark.parametrize(("reply", "attempt", "provider", "stops"), [
    pytest.param(ModelResult({"ok": True}), "attempt_0002", None, False, id="answer"),
    pytest.param(ProviderError("declined", code="content_filter"), "attempt_0002", None, False, id="refusal"),
    pytest.param(ProviderError("down", code="upstream_error"), "attempt_0002", None, True, id="no answer either"),
    pytest.param(ModelResult({"ok": True}, usage_source="replay"), "attempt_0002", None, True, id="earlier answer"),
    pytest.param(ModelResult({"ok": True}), "attempt_0001", None, True, id="another attempt"),
    pytest.param(ModelResult({"ok": True}), "attempt_0002", "another-provider", True, id="another provider"),
    pytest.param(None, "attempt_0002", None, True, id="nothing"),
])
def test_a_provider_that_answers_another_step_is_not_down(tmp_path, reply, attempt, provider, stops) -> None:
    asked_provider = provider or _request(1).provider
    _call(tmp_path, "attempt_0002", ModelResult({"ok": True}))                  # before the outage: doesn't count
    time.sleep(0.05)
    gate = OutageGate(0.25, history=JobHistory(tmp_path, "job_paid", "attempt_0002"))
    asks: list[int] = []

    def run() -> Reply:
        asks.append(1)
        if len(asks) == 2 and reply is not None:
            _call(tmp_path, attempt, reply)
        return Reply.MISSING

    assert gate.ask("only", run, lambda got: got, providers=(asked_provider,)) is Reply.MISSING
    if stops:
        with pytest.raises(ProviderOutageError, match="100% of this step"):
            gate.finish()
    else:
        assert gate.finish() == {"only": 1}


def _step(run_root, attempt: int, asked: str, lost: str, **finish) -> dict[str, int]:
    """One attempt of a step with a question for each letter of ``asked``; those in ``lost`` never get an answer."""
    gate = OutageGate(0.25, history=JobHistory(run_root, "job_paid", f"attempt_{attempt:04d}"))
    for letter in asked:
        # The log would redact such a name, and a file name that isn't UTF-8 has lone surrogates.
        gate.ask(f"\udcff api_key=sk-0123456789abcdef0123456789{letter}",
                 lambda: Reply.MISSING if letter in lost else Reply.ANSWERED, lambda got: got, group=f"\udcff{letter}")
    return {package.removeprefix("\udcff"): attempts for package, attempts in gate.finish(**finish).items()}


def test_a_small_step_without_any_answer_stops_only_once_for_the_same_questions(tmp_path) -> None:
    with pytest.raises(ProviderOutageError):
        _step(tmp_path, 1, "ab", "ab")
    assert _step(tmp_path, 2, "ab", "ab") == {"a": 2, "b": 2}
    assert _step(tmp_path, 10, "ab", "ab") == {"a": 3, "b": 3}


@pytest.mark.parametrize(("asked", "lost", "never_asked", "found"), [
    pytest.param("ab", "", "", {}, id="answered"),
    pytest.param("ab", "a", "", {"a": 2}, id="one answered"),
    pytest.param("abcdefgh", "abcd", "", None, id="four again"),
    pytest.param("x", "x", "", None, id="another question"),
    pytest.param("ax", "ax", "", None, id="one again and a new one"),
    pytest.param("a", "a", "x", None, id="again, and the stage ended before another"),
])
def test_what_the_next_attempt_does_after_an_outage(tmp_path, asked, lost, never_asked, found) -> None:
    with pytest.raises(ProviderOutageError):
        _step(tmp_path, 1, "abcd", "abcd")
    if found is None:
        with pytest.raises(ProviderOutageError):
            _step(tmp_path, 2, asked, lost, stalled=bool(never_asked), never_asked=never_asked)
    else:
        assert _step(tmp_path, 2, asked, lost) == found


@pytest.mark.parametrize("spoil", [
    lambda log: log.write_bytes(log.read_bytes().rstrip()[:-5]),
    lambda log: log.write_text('{"event": "PROVIDER_GAVE_NO_ANSWER", "questions": null}'),
    lambda log: (log.unlink(), log.mkdir()),
    lambda log: log.unlink(),
], ids=["cut off", "odd", "a folder", "missing"])
def test_a_small_step_stops_again_if_the_earlier_attempt_cannot_be_read(tmp_path, spoil) -> None:
    with pytest.raises(ProviderOutageError):
        _step(tmp_path, 1, "a", "a")
    spoil(tmp_path / "jobs/job_paid/default/attempt_0001/logs/events.jsonl")
    with pytest.raises(ProviderOutageError):
        _step(tmp_path, 2, "a", "a")


def test_a_package_that_stopped_a_step_early_is_a_gap_the_next_time(tmp_path) -> None:
    def gate(attempt: str) -> OutageGate:
        gate = OutageGate(0.25, max_outage=5, history=JobHistory(tmp_path, "job_paid", attempt))
        _run(gate, lambda _cell, _nth: Reply.MISSING, 5, packages=1)
        return gate

    with pytest.raises(ProviderOutageError, match="provider is down"):
        gate("attempt_0001").finish()
    assert gate("attempt_0002").finish() == {"package-0": 2}


@pytest.mark.parametrize("workers", [2, 16])
def test_one_package_whose_cells_all_time_out_does_not_stop_or_block_a_step_with_answers(workers) -> None:
    gate = OutageGate(0.25, max_outage=5)
    assert gate.ask("fine", lambda: Reply.ANSWERED, lambda got: got) is Reply.ANSWERED
    asked, futures = _run(gate, lambda _cell, _nth: Reply.MISSING, 30, workers=workers, packages=1)
    assert {future.result() for future in futures} == {Reply.MISSING} and set(asked.values()) == {2}
    assert set(gate.finish()) == {"package-0"}


def test_questions_that_are_asked_again_together_wait_only_once(monkeypatch) -> None:
    monkeypatch.setattr(provider_outage, "QUIET_SECONDS", 1.0)
    gate, order = OutageGate(0.25), []

    def ask(key: str):
        def run() -> Reply:
            order.append(key)
            return Reply.MISSING if key == "c" or order.count(key) == 1 else Reply.ANSWERED
        return run

    started = time.monotonic()
    waiting = {key: (ask(key), gate.ask_once(key, ask(key), lambda got: got)) for key in "abc"}
    assert gate.ask_again(waiting, lambda got: got) == {"a": Reply.ANSWERED, "b": Reply.ANSWERED, "c": Reply.MISSING}
    assert order == list("abcabc") and 1.0 <= time.monotonic() - started < 2.0
    assert gate.finish() == {"c": 1}


def test_the_share_is_the_mean_over_the_packages() -> None:
    gate = OutageGate(0.25)
    # Cells 0 and 4 are both cells of package 0 of 4, so exactly a quarter is missing.
    _run(gate, lambda cell, _nth: Reply.MISSING if cell in {0, 4} else Reply.ANSWERED, 8, packages=4)
    assert gate.finish() == {"package-0": 1}


def test_refused_unusable_and_budget_ends_never_count() -> None:
    gate = OutageGate(0.0)
    replies = (Reply.ANSWERED, Reply.SPENT, Reply.STORED, Reply.NO_CALL, Reply.NOT_ASKED)
    asked, _futures = _run(gate, lambda cell, _nth: replies[cell % 5], 40)
    assert set(asked.values()) == {1} and gate.finish() == {}


@pytest.mark.parametrize("workers", [2, 64])
def test_a_provider_that_is_down_stops_the_step_early(workers) -> None:
    gate = OutageGate(0.25, max_outage=5)
    asked, futures = _run(gate, lambda _cell, _nth: Reply.MISSING, 200, workers=workers)
    # Five in a row, those already on their way, and five more after the pause.
    assert sum(asked.values()) <= 5 + workers + 5
    assert sum(isinstance(future.exception(), ProviderOutageError) for future in futures) >= 200 - 5
    with pytest.raises(ProviderOutageError, match="provider is down"):
        gate.finish()


def test_the_step_goes_on_after_a_provider_was_down_for_a_while() -> None:
    gate, sent = OutageGate(0.25, max_outage=5), []

    def answers(cell: int, _nth: int) -> Reply:
        sent.append(cell)
        return Reply.MISSING if len(sent) <= 8 else Reply.ANSWERED

    asked, futures = _run(gate, answers, 60, workers=8)
    assert gate.finish() == {} and {future.result() for future in futures} == {Reply.ANSWERED}
    assert max(asked.values()) == 2


def test_a_missing_answer_with_a_fallback_ahead_counts_only_through_the_fallback() -> None:
    gate = OutageGate(0.0)
    asked: list[str] = []

    def reply(name: str, got: Reply):
        def run() -> Reply:
            asked.append(name)
            return got
        return run

    assert gate.ask("first", reply("first", Reply.MISSING), lambda got: got, group="p", fallback_follows=True) is Reply.MISSING
    assert gate.ask("second", reply("second", Reply.ANSWERED), lambda got: got, group="p") is Reply.ANSWERED
    assert asked == ["first", "second"] and gate.finish() == {}


@pytest.mark.parametrize("second", [Reply.SPENT, Reply.NO_CALL, Reply.NOT_ASKED, CellNotLaunched("budget")])
def test_a_second_ask_that_never_happened_keeps_the_first_result(second) -> None:
    gate, replies = OutageGate(1.0), iter([Reply.MISSING, second])

    def run() -> Reply:
        got = next(replies)
        if isinstance(got, Exception):
            raise got
        return got

    assert gate.ask("cell", run, lambda got: got) is Reply.MISSING
    assert gate.finish() == {"cell": 1}


@pytest.mark.parametrize("where", ["in the gate", "before the gate", "few"])
def test_a_step_that_ran_into_its_stall_limit_during_an_outage_stops(where) -> None:
    gate, left = OutageGate(0.9), 3 if where == "in the gate" else 0

    def answers(cell: int, _nth: int) -> Reply:
        if 0 < cell <= left:
            raise CellNotLaunched("the stage is over")
        return Reply.MISSING if cell == 0 else Reply.ANSWERED

    _run(gate, answers, 8)
    never_asked = ["x", "y", "z"] if where == "before the gate" else ["x"] if where == "few" else []
    if where == "few":
        assert gate.finish(stalled=True, never_asked=never_asked) == {"cell-0": 1}
    else:
        with pytest.raises(ProviderOutageError, match="time limit"):
            gate.finish(stalled=True, never_asked=never_asked)


@pytest.mark.parametrize("how", ["fault", "cancelled"])
def test_a_waiting_cell_does_not_hold_up_a_step_that_already_failed(monkeypatch, how) -> None:
    monkeypatch.setattr(provider_outage, "QUIET_SECONDS", 60.0)
    cancelled, asked = threading.Event(), []
    gate = OutageGate(0.25, cancelled=cancelled.is_set)

    def missing() -> Reply:
        asked.append("first")
        return Reply.MISSING

    def broken() -> Reply:
        raise KeyError("bug")

    started = time.monotonic()
    with ThreadPoolExecutor(2) as pool:
        waiting = pool.submit(gate.ask, "waits", missing, lambda got: got)
        while not asked:
            time.sleep(0.005)
        if how == "fault":
            with pytest.raises(KeyError):
                gate.ask("breaks", broken, lambda got: got)
        else:
            cancelled.set()
        assert waiting.result(timeout=8) is Reply.MISSING
    assert asked == ["first"] and time.monotonic() - started < 8
