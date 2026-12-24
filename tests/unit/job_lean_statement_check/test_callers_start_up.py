"""Ways past the rule for start-up code: other ways in, and text that is neither shown nor named."""

from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination.inventory import CodeLines
from tests.unit.job_lean_statement_check.test_callers_further_up import KINDS, START_UP, outcome
from tests.unit.job_lean_statement_check.test_callers_that_no_list_has import EVERY
from tests.unit.job_lean_statement_check.test_direct_callers import GENERATED, LIBRARY, REFUTED, scene
from tests.unit.lean_determination.examples import PATH, function


def starting(place, *called, **more):
    return function(START_UP, 990, START_UP, called, **{**GENERATED, "unit": PATH, **more})


@KINDS
@pytest.mark.parametrize("way", ["pointer", "library", "pointer-in-library", "none"])
def test_a_function_that_start_up_code_runs_can_have_another_way_in(tmp_path, kind, way):
    """`static int first = std::invoke(parse, bytes, 1);` is shown. Who else runs that instance is not."""
    place, source = scene()
    source += "static int first = std::invoke(parse, bytes, 1);\n"
    line = CodeLines(PATH, source.count("\n"), source.count("\n"))
    rows = [replace(row, has_indirect_calls=way == "pointer") if row.linkage_name == "unrelated" else row
            for row in place.functions]
    more = {"library": (function("pump", 950, "pump", ("invoke",), **LIBRARY),),
            "pointer-in-library": (function("pump", 950, "pump", (), has_indirect_calls=True, **LIBRARY),)}.get(way, ())
    place = replace(place, functions=(
        *rows, starting(place, "invoke", code_elsewhere=(line,)), *more,
        function("invoke", 900, "invoke", ("parse",), address_taken=way.startswith("pointer"), **LIBRARY)))
    decided, _, named = outcome(tmp_path, place, source, kind)
    assert "invoke" in named
    assert (decided == REFUTED) == (way == "none")


MADE = "src/made.h"
FILLER = "// " + "x" * 70_000 + "\n"
#: The object in `made.h`, and another header with the names it needs.
OBJECTS = {
    "library-template": ("inline int total = std::accumulate(rows, rows + 9,\n    4242, parse);\n", ""),
    "macro": ("inline int total = FIRST(\n    4242);\n", "#define FIRST(size) parse(nullptr, size)\n"),
    "alias": ("inline Reader total(\n    4242);\n", "using Reader = Table;\n"),
    "brace": ("inline auto total = Reader{\n    4242};\n", "struct Table { Table(int); };\nusing Reader = Table;\n"),
    "declared-elsewhere": ("inline int total = CALL_IT(\n    4242);\n", "int parse(const char *, int);\n"),
    "not-in-the-source": ("", "int parse(const char *, int);\n"),
}


@pytest.mark.parametrize("known", [True, False], ids=["place known", "place unknown"])
@pytest.mark.parametrize("size", ["fits", "too large"])
@pytest.mark.parametrize("case", OBJECTS)
def test_an_object_in_a_header_is_shown_whole_or_named_as_missing(tmp_path, case, size, known):
    """The inventory has the line where the object starts, but not the lines of a number in its arguments."""
    text, other = OBJECTS[case]
    place, source = scene()
    rows, called = place.functions, "parse"
    if case == "library-template":
        called = "fold"
        rows = (*rows, function("fold", 950, "fold", ("parse",), qualified_name="std::accumulate", **LIBRARY))
    elif case in ("alias", "brace"):
        called = "make"
        rows = (*rows, function("make", 950, "make", ("parse",), qualified_name="Table::Table", **GENERATED))
    row = starting(place, called, code_elsewhere=(CodeLines(MADE, 1, 1),) if known else ())
    folder = tmp_path / "run-1" / "check" / "source" / "src"
    folder.mkdir(parents=True)
    (folder / "names.h").write_text(other)
    if text:
        (folder / "made.h").write_text(text + (FILLER if size == "too large" else ""))
    source += '#include "names.h"\n#include "made.h"\n'
    decided, shown, named = outcome(tmp_path, replace(place, functions=(*rows, row)), source, EVERY)
    whole = bool(text) and all(line.strip() in shown for line in text.splitlines())
    if whole and known:
        assert decided == REFUTED, named
    if not whole:
        assert decided != REFUTED and ", and not all of the text it was made from is shown" in named
