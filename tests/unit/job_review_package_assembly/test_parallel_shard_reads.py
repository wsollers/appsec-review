from __future__ import annotations

import sqlite3
import threading
from types import SimpleNamespace

import pytest

from appsec_review.review_packages import _shard_query_rows


class _Store:
    """The first shard is only opened once a later one is, so a serial reader would never finish."""

    def __init__(self, fail: int | None = None) -> None:
        self.later = threading.Event()
        self.fail = fail

    def _open_shard(self, shard: dict[str, int]) -> sqlite3.Connection:
        number = shard["number"]
        if number == self.fail:
            raise ValueError("shard bytes changed")
        if number:
            self.later.set()
        else:
            assert self.later.wait(5)
        database = sqlite3.connect(":memory:")
        database.execute("CREATE TABLE rows (value INTEGER)")
        database.execute("INSERT INTO rows VALUES (?)", (number,))
        return database


def test_shards_are_read_together_and_returned_in_order() -> None:
    shards = [{"number": number} for number in range(6)]
    found = list(_shard_query_rows(SimpleNamespace(store=_Store()), shards, "SELECT value FROM rows WHERE value > ?", (-1,)))
    assert [(shard["number"], [tuple(row) for row in rows]) for shard, rows in found] == [
        (number, [(number,)]) for number in range(6)]


def test_a_shard_that_cannot_be_read_stops_the_read() -> None:
    shards = [{"number": number} for number in range(6)]
    with pytest.raises(ValueError, match="shard bytes changed"):
        list(_shard_query_rows(SimpleNamespace(store=_Store(fail=3)), shards, "SELECT value FROM rows WHERE value > ?", (-1,)))
