"""A queue made while it is worked through, and its accounting by place: for queues too long to hold as a list."""
from __future__ import annotations

from array import array
from collections import Counter, deque
from collections.abc import Iterable
from typing import Any, Generic, TypeVar

from appsec_review.runtime.work_accounting import RECORD_SCHEMA, WorkAccountingError, unfinished_gap

Item = TypeVar("Item")


class LongQueue(Generic[Item]):
    """``count`` items taken from ``items`` when their turn comes, then the follow-ups added in the meantime."""

    def __init__(self, items: Iterable[Item], count: int) -> None:
        self._items = iter(items)
        self.unmade = count
        self.follow_ups: deque[Item] = deque()

    def __len__(self) -> int:
        return self.unmade + len(self.follow_ups)

    def popleft(self) -> Item:
        if not self.unmade:
            return self.follow_ups.popleft()
        item = next(self._items)
        self.unmade -= 1
        return item

    def extend(self, items: Iterable[Item]) -> None:
        self.follow_ups.extend(items)

    def clear(self) -> None:
        self.unmade = 0
        self.follow_ups.clear()


class PlaceAccounting:
    """``done + failed + waiting == total`` where an item is known by its place in the queue, two bytes each.

    An item that ends twice, or never, is an error, as in :func:`~appsec_review.runtime.work_accounting.account`.
    """

    def __init__(self, stage: str, total: int) -> None:
        self.stage, self.total = stage, total
        self._ends = array("H", bytes(2 * total))  # 0 while open, otherwise the number of its (state, reason)
        self._kinds: list[tuple[str, str]] = [("open", ""), ("done", "")]

    def settle(self, places: Iterable[int], state: str, reason: str = "") -> None:
        kind = (state, reason)
        if kind not in self._kinds:
            self._kinds.append(kind)
        number = self._kinds.index(kind)
        for place in places:
            if not 0 <= place < self.total or self._ends[place]:
                raise WorkAccountingError(f"{self.stage}: item {place} of {self.total} is not queued or ended twice")
            self._ends[place] = number

    def first(self, state: str) -> int | None:
        """The place of the first item in ``state``."""
        numbers = {number for number, kind in enumerate(self._kinds) if kind[0] == state}
        return next((place for place, number in enumerate(self._ends) if number in numbers), None)

    def close(self, names: Iterable[str], *, rows: int) -> tuple[dict[str, Any], str | None]:
        """The stage's record, naming its first ``rows`` unfinished items, and its gap text if it isn't complete.

        ``names`` gives the items' identities in queue order; it is read only when something is unfinished.
        """
        if (place := self.first("open")) is not None:
            raise WorkAccountingError(f"{self.stage}: {self._ends.count(0)} of {self.total} items have no end, "
                                      f"the first at place {place}")
        counts: Counter[str] = Counter()
        for number, count in Counter(self._ends).items():
            counts[self._kinds[number][0]] += count
        record: dict[str, Any] = {
            "schema": RECORD_SCHEMA, "stage": self.stage, "total": self.total, "done": counts["done"],
            "failed": counts["failed"], "waiting": counts["waiting"], "complete": counts["done"] == self.total,
            "unfinished": [], "unfinished_total": self.total - counts["done"]}
        if record["complete"]:
            return record, None
        named: dict[str, list[dict[str, str]]] = {"failed": [], "waiting": []}
        for name, number in zip(names, self._ends, strict=True):
            state, reason = self._kinds[number]
            if state in named and len(named[state]) < rows:
                named[state].append({"id": name, "state": state, "reason": reason})
        record["unfinished"] = [*named["failed"], *named["waiting"]][:rows]
        reasons = ({"reason": self._kinds[number][1]} for number in self._ends if self._kinds[number][0] != "done")
        return record, unfinished_gap({**record, "unfinished": reasons})


__all__ = ["LongQueue", "PlaceAccounting"]
