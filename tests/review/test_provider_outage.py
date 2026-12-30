"""The gate that asks unanswered cells once more and stops a step after a large provider outage."""
from __future__ import annotations

import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import pytest

from appsec_review.review import provider_outage
from appsec_review.review.cells import CellNotLaunched
from appsec_review.review.provider_outage import OutageGate, ProviderOutageError, Reply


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


@pytest.mark.parametrize(("lost", "stops"), [(2, False), (3, True)])
def test_the_share_of_missing_answers_decides(lost, stops) -> None:
    gate = OutageGate(0.25)
    asked, _futures = _run(gate, lambda cell, _nth: Reply.MISSING if cell < lost else Reply.ANSWERED, 8)
    assert [asked[cell] for cell in range(8)] == [2] * lost + [1] * (8 - lost)
    if stops:
        with pytest.raises(ProviderOutageError, match="38% of this step .* more than the allowed 25%"):
            gate.finish()
    else:
        assert gate.finish() == {"cell-0": ("cell-0",), "cell-1": ("cell-1",)}


def test_the_share_is_the_mean_over_the_packages() -> None:
    gate = OutageGate(0.25)
    # Cells 0 and 4 are both cells of package 0 of 4, so exactly a quarter is missing.
    _run(gate, lambda cell, _nth: Reply.MISSING if cell in {0, 4} else Reply.ANSWERED, 8, packages=4)
    assert gate.finish() == {"package-0": ("cell-0", "cell-4")}


def test_refused_unusable_and_budget_ends_never_count() -> None:
    gate = OutageGate(0.0)
    replies = (Reply.ANSWERED, Reply.SPENT, Reply.STORED, Reply.NOT_ASKED)
    asked, _futures = _run(gate, lambda cell, _nth: replies[cell % 4], 40)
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


@pytest.mark.parametrize("second", [Reply.SPENT, Reply.NOT_ASKED, CellNotLaunched("budget")])
def test_a_second_ask_that_never_happened_keeps_the_first_result(second) -> None:
    gate, replies = OutageGate(1.0), iter([Reply.MISSING, second])

    def run() -> Reply:
        got = next(replies)
        if isinstance(got, Exception):
            raise got
        return got

    assert gate.ask("cell", run, lambda got: got) is Reply.MISSING
    assert gate.finish() == {"cell": ("cell",)}


def test_a_step_that_ran_into_its_stall_limit_during_an_outage_stops() -> None:
    gate = OutageGate(0.9)
    _run(gate, lambda cell, _nth: Reply.MISSING if cell == 0 else Reply.ANSWERED, 8)
    with pytest.raises(ProviderOutageError, match="time limit"):
        gate.finish(stalled=True)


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
