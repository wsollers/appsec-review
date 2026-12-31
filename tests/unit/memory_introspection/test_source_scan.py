"""The reader that runs in the tool container: names, and losing one file instead of the whole run."""

from __future__ import annotations

import os
import time
from typing import Any

import pytest

from appsec_review.memory_introspection.source_scan import base, scan

NAMES = [
    ("(anonymous)::x::y", "y"),
    ("BZ_API(BZ2_bzRead)", "BZ2_bzRead"),
    ("CHeap::~CHeap", "~CHeap"),
    ("CStatic<A<B::C>, 4>::Allocate<D>", "Allocate"),
    ("Entity::operator new", "operator new"),
    ("ZLIB_INTERNAL zcalloc", "zcalloc"),
    ("my_operator_fn", "my_operator_fn"),
]


@pytest.mark.parametrize(("name", "expected"), NAMES, ids=[row[1] for row in NAMES])
def test_the_last_part_of_a_name(name: str, expected: str) -> None:
    assert base(name) == expected


def reader(connection: Any, _root: str, _max_bytes: int, _memory_bytes: int) -> None:
    """Stands in for the parser: dies on one file, never finishes another."""
    while (path := connection.recv()) is not None:
        if path == "dies.cpp":
            os._exit(9)
        if path == "hangs.cpp":
            time.sleep(60)
        connection.send({"path": path, "status": "ok"})


def test_a_reader_that_dies_or_hangs_loses_only_its_own_file() -> None:
    paths = ["a.cpp", "dies.cpp", "b.cpp", "hangs.cpp", "c.cpp", "d.cpp"]
    found = {row["path"]: row for row in scan("/nowhere", paths, workers=2, seconds=1, max_bytes=1, memory_bytes=1, target=reader)}
    assert {path: row["status"] for path, row in found.items()} == {
        "a.cpp": "ok", "b.cpp": "ok", "c.cpp": "ok", "d.cpp": "ok", "dies.cpp": "reader_stopped", "hangs.cpp": "reader_stopped"}
    assert found["dies.cpp"]["reason"] == "exit code 9"
