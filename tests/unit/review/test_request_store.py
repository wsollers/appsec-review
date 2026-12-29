"""Requests kept on disk for the blindness checks: exact when read again, empty when they can't be."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os

import pytest

from appsec_review.review.request_store import RequestStore


def _requests(cell: int) -> list[bytes]:
    transcript = b"".join(b"row %d of cell %d\n" % (row, cell) for row in range(400))
    return [transcript[:end] for end in (3, len(transcript) // 2, len(transcript))]


def test_requests_written_side_by_side_are_read_back_exactly_and_leave_no_file(tmp_path) -> None:
    store = RequestStore(tmp_path / "cells")
    with ThreadPoolExecutor(8) as pool:
        stored = list(pool.map(lambda cell: store.put(_requests(cell)), range(40)))
    for cell, requests in enumerate(stored):
        assert list(requests) == _requests(cell)
        assert len(requests) == 3 and requests[-1] == _requests(cell)[-1]
    assert list((tmp_path / "cells").iterdir()) == []


@pytest.mark.parametrize("damage", ["changed", "cut off"])
def test_requests_that_cannot_be_read_back_exactly_are_empty(tmp_path, damage) -> None:
    store = RequestStore(tmp_path)
    kept, lost = store.put(_requests(1)), store.put(_requests(2))
    if damage == "changed":
        byte = os.pread(store._file.fileno(), 1, lost._offset + 9)
        os.pwrite(store._file.fileno(), bytes([byte[0] ^ 1]), lost._offset + 9)
    else:
        os.ftruncate(store._file.fileno(), lost._offset + 9)
    assert list(lost) == [b"", b"", b""]
    assert list(kept) == _requests(1)
