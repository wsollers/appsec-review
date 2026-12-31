"""Which lines are a function's own, and which are only compiled into it.

``lines.ll`` is made from ``lines.cpp`` by clang 18 with the options of ``CAPTURE_FLAGS``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from posixpath import normpath

import pytest

from appsec_review.lean.determination.identity import OutsideSource, SnapshotRef, SourceLocation
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.tracing import functions_at
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Origins, Places, Program, build_inventory, target_lines
from appsec_review.lean.extract.llir import Module

FOLDER = Path(__file__).resolve().parents[2] / "fixtures" / "lean_extract" / "lines"
HEADER, UNIT = "server.hpp", "lines.cpp"


def line(file: str, text: str) -> int:
    """The number of the only line that starts with ``text``."""
    (found,) = (n for n, row in enumerate((FOLDER / file).read_text("utf-8").splitlines(), 1) if row.strip().startswith(text))
    return found


@pytest.fixture(scope="module")
def graph() -> CallGraph:
    ir = FOLDER / "lines.ll"
    capture = Capture(FOLDER, {"clang++": "clang 18"}, {UNIT: CapturedUnit(UNIT, ("clang++", UNIT), "/target", None, ir)})
    snapshot = SnapshotRef("lines", "one", "sha256-tree", "0" * 64)
    made = build_inventory(Program(capture), snapshot, "debug", Origins(FOLDER, {"/": OutsideSource("image", "0" * 64)}), "lines")
    return CallGraph(SnapshotInventory.from_mapping(made.to_dict()))


def at(graph: CallGraph, file: str, number: int) -> set[str]:
    return {graph.rows[key].qualified_name for key in functions_at(SourceLocation(file, number), graph)}


def test_a_constructor_ends_before_the_next_member_and_still_has_the_initial_values(graph: CallGraph) -> None:
    rows = {row.qualified_name: row for row in graph.inventory.functions}
    inline, early = rows["Counter::Counter"], rows["Server::Server"]
    assert (inline.start_line, inline.end_line) == (line(HEADER, "Counter()"), line(HEADER, "~Counter()") - 2)
    assert [(row.source_path, row.start_line, row.end_line) for row in early.code_elsewhere] == [
        (HEADER, line(HEADER, "int early"), line(HEADER, "int early")),
        (HEADER, line(HEADER, "int port_"), line(HEADER, "int late"))]
    assert at(graph, HEADER, line(HEADER, "int id(")) == {"Server::id"}
    assert at(graph, HEADER, line(HEADER, "int port()")) == {"Server::port"}
    assert at(graph, HEADER, line(HEADER, "int late")) == {"Server::Server"}
    assert at(graph, HEADER, line(HEADER, "~Counter()")) == {"Counter::~Counter"}
    assert at(graph, HEADER, line(HEADER, "int after")) == {"Counter::Counter"}


def test_code_without_lines_of_its_own_is_found_where_it_is_written(graph: CallGraph) -> None:
    assert at(graph, HEADER, line(HEADER, "int last")) == {"Plain::Plain"}
    assert at(graph, HEADER, line(HEADER, "int sum")) == {"Plain::sum"}
    assert at(graph, UNIT, line(UNIT, "Server first")) == {"__cxx_global_var_init"}
    (row,) = (row for row in graph.inventory.functions if row.qualified_name == "__cxx_global_var_init")
    assert row.start_line is None and [item.start_line for item in row.code_elsewhere] == [line(UNIT, "Server first")]


def test_a_template_ends_where_its_body_ends_and_not_at_the_line_of_its_prototype(graph: CallGraph) -> None:
    (row,) = (row for row in graph.inventory.functions if row.qualified_name.startswith("Box<int>::put"))
    assert (row.source_path, row.start_line, row.end_line, row.code_elsewhere) == ("box.tcc", 3, 5, ())
    assert line(HEADER, "void put") > 5


def test_a_function_reaches_to_its_closing_brace(graph: CallGraph) -> None:
    text = (FOLDER / UNIT).read_text("utf-8").splitlines()
    for name in ("last_line_is_not_the_return", "with_a_lambda", "with_a_local_class", "with_a_default_argument"):
        (row,) = (row for row in graph.inventory.functions if row.qualified_name == name)
        assert row.end_line is not None and text[row.end_line - 1] == "}" and row.start_line == line(UNIT, f"int {name}(")
    assert at(graph, UNIT, line(UNIT, "total += x")) == {"with_a_lambda", "with_a_lambda::(unnamed)::operator()"}
    assert at(graph, UNIT, line(UNIT, "int more")) == {"with_a_local_class", "with_a_local_class::Local::Local"}


def compiled_lines(module: Module, name: str) -> Iterator[tuple[str, int]]:
    for text in module.defines[name][1:]:
        ref = re.search(r", !dbg !(\d+)", text)
        where = module.location(int(ref[1])) if ref and "@llvm.dbg." not in text else None
        if where and where[1]:
            yield normpath(where[0]), where[1]


def test_every_line_with_code_is_in_the_function_or_listed() -> None:
    module = Module((FOLDER / "lines.ll").read_text("utf-8"))
    places, checked = Places(module), 0
    for name in module.defines:
        place = places.of(name)
        for file, number in compiled_lines(module, name):
            own = file == place.file and place.start is not None and place.end is not None and place.start <= number <= place.end
            assert own != ((file, number) in place.elsewhere), (name, file, number)
            checked += 1
    assert checked > 100


def test_lines_that_follow_each_other_are_one_entry_and_outside_lines_none(tmp_path: Path) -> None:
    origins = Origins(tmp_path, {"/usr": OutsideSource("image", "0" * 64)})
    rows = [("/target/b.h", 9), ("/target/a.h", 4), ("/target/a.h", 2), ("/target/a.h", 3), ("/usr/c.h", 5), ("/target/a.h", 7)]
    assert [(row.source_path, row.start_line, row.end_line) for row in target_lines(rows, origins)] == [
        ("a.h", 2, 4), ("a.h", 7, 7), ("b.h", 9, 9)]
