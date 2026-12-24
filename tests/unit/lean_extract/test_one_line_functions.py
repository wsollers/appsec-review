"""A finding in a function of one line is about that function, or it stays open.

``first.ll`` and ``second.ll`` are made from the files in ``fixtures/lean_extract/one_line`` by clang 18
with the options of ``CAPTURE_FLAGS``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.determination.identity import OutsideSource, SnapshotRef, SourceLocation
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.tracing import functions_at, why_unclear
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Origins, Program, build_inventory

FOLDER = Path(__file__).resolve().parents[2] / "fixtures" / "lean_extract" / "one_line"
UNITS = ("first.cpp", "second.cpp")
IN_PROGRESS = "(anonymous namespace)::in_progress"
GENERATED = "it may run as part of a function that the compiler generated"


@pytest.fixture(scope="module")
def graph() -> CallGraph:
    capture = Capture(FOLDER, {"clang++": "clang 18"}, {
        name: CapturedUnit(name, ("clang++", name), "/target", None, FOLDER / name.replace(".cpp", ".ll")) for name in UNITS})
    snapshot = SnapshotRef("lines", "one", "sha256-tree", "0" * 64)
    made = build_inventory(Program(capture), snapshot, "debug", Origins(FOLDER, {"/": OutsideSource("image", "0" * 64)}), "lines")
    return CallGraph(SnapshotInventory.from_mapping(made.to_dict()))


def place(text: str, lines: int = 1, function: str | None = None) -> SourceLocation:
    """The location that starts at the only line with ``text``."""
    ((file, first),) = ((name, n) for name in ("first.cpp", "shared.hpp")
                        for n, row in enumerate((FOLDER / name).read_text("utf-8").splitlines(), 1) if text in row)
    return SourceLocation(file, first, first + lines - 1 if lines > 1 else None, function=function)


def names(graph: CallGraph, where: SourceLocation) -> list[str]:
    return sorted(graph.rows[key].qualified_name for key in functions_at(where, graph))


def test_a_function_on_one_line_is_found_with_and_without_its_name(graph: CallGraph) -> None:
    generated = {row.qualified_name for row in graph.inventory.functions if row.start_line is None}
    assert generated == {"__clang_call_terminate", "__cxx_global_var_init", "__cxx_global_var_init.1", "_GLOBAL__sub_I_first.cpp"}
    for name in (None, "in_progress", IN_PROGRESS):
        for lines in (1, 2):
            where = place("bool in_progress", lines, name)
            assert (names(graph, where), why_unclear(where, graph)) == ([IN_PROGRESS], None)


@pytest.mark.parametrize("text, name, found", [
    ("int first_of_two", None, ["first_of_two", "second_of_two"]),
    ("int first_of_two", "second_of_two", ["first_of_two", "second_of_two"]),
    ("int with_a_lambda", None, ["with_a_lambda", "with_a_lambda::(unnamed)::operator()"]),
    ("int with_a_lambda", "with_a_lambda", ["with_a_lambda", "with_a_lambda::(unnamed)::operator()"]),
    ("} int begins_here", None, ["begins_here", "ends_here"]),
    ("} int comes_after", None, ["comes_after", "never_returns"]),
    ("} int after_branches", None, ["after_branches", "in_both_branches"]),
    ("} int after_a_lambda", None, ["after_a_lambda", "passes_a_lambda", "passes_a_lambda::(unnamed)::operator()"]),
    ("T twice", None, ["twice<int>", "twice<long>"]),
    ("T twice", "twice", ["twice<int>", "twice<long>"]),
    ("int next_step", None, ["next_step", "next_step"]),
])
def test_everything_that_has_code_on_the_line_has_to_be_covered(graph: CallGraph, text: str, name: str | None,
                                                               found: list[str]) -> None:
    where = place(text, function=name)
    assert (names(graph, where), why_unclear(where, graph)) == (found, None)


def test_a_name_of_something_else_leaves_a_short_location_open(graph: CallGraph) -> None:
    assert why_unclear(place("int first_of_two", function="third_of_two"), graph) == (
        "no compiled function there is called third_of_two")
    elsewhere = place("int first_of_two", function="begins_here")
    assert names(graph, elsewhere) == ["begins_here", "first_of_two", "second_of_two"]


def test_a_constant_of_an_initializer_does_not_pass_for_the_lambda_beside_it(graph: CallGraph) -> None:
    where = place("[](int x)")
    assert names(graph, where) == ["(unnamed)::operator()"] and why_unclear(where, graph) == GENERATED
    assert names(graph, place("int from_a_list")) == names(graph, place("1000000")) == ["__cxx_global_var_init"]
    named = place("[](int x)", function="(unnamed)::operator()")
    assert why_unclear(named, graph) is None
