from __future__ import annotations

from collections import deque
from itertools import count
import threading

import pytest

from appsec_review.runtime import work_batches
from appsec_review.runtime.long_queue import LongQueue, PlaceAccounting
from appsec_review.runtime.work_accounting import WorkAccountingError, account, unfinished_gap
from appsec_review.runtime.work_batches import drain_queue, run_batches


def test_batches_follow_the_room_reported_before_each_start_and_keep_queue_order() -> None:
    asked, running, most = [], 0, 0
    lock, pair = threading.Lock(), threading.Barrier(2, timeout=5)

    def slots(live: int, waiting: int) -> int:
        asked.append((live, waiting))
        return 2

    def run(number: int, item: str) -> str:
        nonlocal running, most
        with lock:
            running += 1
            most = max(most, running)
        pair.wait()
        with lock:
            running -= 1
        return f"{number}{item}"

    assert run_batches("abcdef", run, slots=slots) == ["1a", "2b", "3c", "4d", "5e", "6f"]
    assert most == 2 and asked[0] == (1, 5) and all(live + waiting <= 6 and waiting for live, waiting in asked)


def test_a_queue_without_room_still_moves_one_batch_at_a_time(monkeypatch) -> None:
    order: list[int] = []
    done: list[None] = []
    monkeypatch.setattr(work_batches, "work_finished", lambda: done.append(None))
    assert run_batches(range(4), lambda number, item: order.append(number) or item, slots=lambda live, waiting: 0) \
        == [0, 1, 2, 3]
    assert order == [1, 2, 3, 4] and len(done) == 4


def test_a_failing_batch_stops_the_queue() -> None:
    started: list[int] = []

    def run(number: int, _item: int) -> None:
        started.append(number)
        raise ValueError("broken")

    with pytest.raises(ValueError, match="broken"):
        run_batches(range(50), run, slots=lambda live, waiting: 1)
    assert started == [1]


@pytest.mark.parametrize("slots", [None, lambda live, waiting: 4])
def test_a_drained_queue_finishes_in_order_and_takes_follow_up_items(slots, monkeypatch) -> None:
    queue, prepared, finished, done = deque(range(40)), [], [], []
    monkeypatch.setattr(work_batches, "work_finished", lambda: done.append(len(finished)))

    def prepare(item: int) -> list[int]:
        prepared.append(item)
        assert len(prepared) - len(finished) <= 4 * 4 + 1          # items far from the head are not held yet
        return [item]

    def run(work: list[int]) -> None:
        work.append(work[0] * 2)

    def finish(item: int, work: list[int]) -> None:
        assert work == [item, item * 2]
        finished.append(item)
        if item == 3:
            queue.append(100)

    drain_queue(queue, prepare, run, finish, slots=slots)
    assert prepared == finished == [*range(40), 100] and done == list(range(1, 42))


def test_the_first_error_ends_a_drained_queue() -> None:
    queue, finished, failed = deque(range(100)), [], []

    def run(work: int) -> None:
        if work == 2:
            raise ValueError("broken")

    with pytest.raises(ValueError, match="broken"):
        drain_queue(queue, lambda item: item, run, lambda item, _work: finished.append(item),
                    slots=lambda live, waiting: 2, failed=lambda: failed.append(None))
    assert finished == list(range(len(finished))) and len(finished) <= 2 and failed == [None] and len(queue) > 50


@pytest.mark.parametrize("batches", [False, True])
def test_a_long_queue_keeps_no_more_threads_than_may_work(batches, monkeypatch) -> None:
    pools: list[work_batches.PublicationThreadPoolExecutor] = []

    class Pool(work_batches.PublicationThreadPoolExecutor):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            pools.append(self)

    monkeypatch.setattr(work_batches, "PublicationThreadPoolExecutor", Pool)
    room = lambda live, waiting: 4
    if batches:
        run_batches(range(1500), lambda _number, _item: sum(range(500)), slots=room)
    else:
        drain_queue(deque(range(1500)), lambda item: item, lambda _work: sum(range(500)), lambda _item, _work: None,
                    slots=room)
    assert [len(pool._threads) for pool in pools] == [4]


def test_every_queued_item_ends_in_exactly_one_state() -> None:
    record = account("hunts", ["a", "b", "c", "d"], done=["a"], failed={"b": "no answer"},
                     waiting={"c": "deadline", "d": "deadline"})
    assert (record["total"], record["done"], record["failed"], record["waiting"], record["complete"]) \
        == (4, 1, 1, 2, False)
    assert {row["id"]: (row["state"], row["reason"]) for row in record["unfinished"]} == {
        "b": ("failed", "no answer"), "c": ("waiting", "deadline"), "d": ("waiting", "deadline")}
    assert unfinished_gap(record) == \
        "hunts_unfinished: 1 failed and 2 waiting of 4: deadline (2); no answer (1)"
    assert unfinished_gap(account("hunts", ["a"], done=["a"])) is None


@pytest.mark.parametrize("states", [
    {"done": ["a"]},                                       # b is lost
    {"done": ["a", "a"]},                                  # the count fits, the identities do not
    {"done": ["a", "b"], "waiting": {"b": "deadline"}},    # b is in two states
    {"done": ["a", "b", "x"]},                             # x was never queued
])
def test_a_lost_doubled_or_unknown_item_is_an_error(states) -> None:
    with pytest.raises(WorkAccountingError, match="queued"):
        account("hunts", ["a", "b"], **states)


def test_a_long_queue_makes_its_items_when_their_turn_comes_and_follow_ups_last() -> None:
    made, finished, most = [], [], 0

    def items():
        for number in count():
            made.append(number)
            yield number

    queue = LongQueue(items(), 200)

    def finish(item: int, _work: int) -> None:
        nonlocal most
        most = max(most, len(made) - len(finished))
        finished.append(item)
        if item == 3:
            queue.extend([1000, 1001])

    drain_queue(queue, lambda item: item, lambda _work: None, finish, slots=lambda live, waiting: 4)
    assert finished == [*range(200), 1000, 1001] and most < 40 and not queue


def test_places_are_accounted_like_identities() -> None:
    work = PlaceAccounting("pairs", 5)
    work.settle([0, 3], "done")
    work.settle([4], "waiting", "budget")
    with pytest.raises(WorkAccountingError, match="place 1"):
        work.close("abcde", rows=10)
    with pytest.raises(WorkAccountingError, match="ended twice"):
        work.settle([3], "failed", "no answer")
    work.settle([1, 2], "failed", "no answer")
    record, gap = work.close("abcde", rows=2)
    whole = account("pairs", "abcde", done="ad", failed={"b": "no answer", "c": "no answer"}, waiting={"e": "budget"})
    assert {**record, "unfinished": whole["unfinished"]} == {**whole, "unfinished_total": 3}
    assert record["unfinished"] == whole["unfinished"][:2] and gap == unfinished_gap(whole)
