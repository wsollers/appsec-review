"""Tables whose rows come from another file: an include in the middle of an initializer, not among declarations."""

from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.jobs.job_lean_statement_check.included_text import text_includes
from appsec_review.lean.determination.inventory import CodeLines
from tests.unit.job_lean_statement_check.test_callers_further_up import outcome
from tests.unit.job_lean_statement_check.test_callers_start_up import FILLER, starting
from tests.unit.job_lean_statement_check.test_callers_that_no_list_has import DIRECT, EVERY
from tests.unit.job_lean_statement_check.test_direct_callers import GENERATED, REFUTED, scene
from tests.unit.lean_determination.examples import PATH, function


def included(text: str) -> list[str]:
    return [name for _, name in text_includes(text)]


@pytest.mark.parametrize("text", [
    "int rows[] = {\n#include \"rows.inc\"\n};", "enum Kind {\n#include \"rows.inc\"\n};", "int f() {\n#include \"rows.inc\"\n}",
    "int first =\n#include \"rows.inc\"\n;", "namespace a { int rows[] = {\n#include \"rows.inc\"\n}; }",
    "int rows[] = {1, /* } */ '}', \"}\",\n#  include \"rows.inc\" // }\n};",
    "int rows[] = {\n#ifdef MORE\n1},\n#else\n#include \"rows.inc\"\n#endif\n};"])
def test_an_include_in_the_middle_of_something_is_found(text: str) -> None:
    assert included(text) == ['"rows.inc"']


@pytest.mark.parametrize("text", [
    "#include \"rows.inc\"\nint x;", "extern \"C\" {\n#include \"rows.inc\"\n}", "namespace a::b {\n#include \"rows.inc\"\n}",
    "namespace {\nstruct S { int x; };\n#include \"rows.inc\"\n}", "// {\n#include \"rows.inc\"", "#define OPEN {\n#include \"rows.inc\"",
    "const char *text = R\"x({)x\";\n#include \"rows.inc\"", "int n = 1'000;\n#include \"rows.inc\"",
    "#ifdef A\nint f() {\n#else\nint f(int) {\n#endif\n}\n#include \"rows.inc\"", "/*\n#include \"rows.inc\"\n*/"])
def test_an_include_among_declarations_is_not(text: str) -> None:
    assert included(text) == []


def test_the_line_of_the_include_is_the_one_in_the_file() -> None:
    assert list(text_includes("/* a\n b */ int x;\nint rows[] = {\n#include <rows.inc>\n};")) == [(4, "<rows.inc>")]


ROWS = "Handler(4242),\n"
TABLE = "struct Handler { Handler(int size) { parse(nullptr, size); } };\nstatic Handler all[] = {\n#include %s\n};\n"


def with_rows(tmp_path, rows: str | None, name: str = "gen.inc") -> None:
    folder = tmp_path / "run-1" / "check" / "source" / "src"
    folder.mkdir(parents=True)
    if rows is not None:
        (folder / name).write_text(rows)


@pytest.mark.parametrize("where", ["header", "same file"])
@pytest.mark.parametrize("rows", ["shown", "too large", "missing"])
@pytest.mark.parametrize("name", ['"gen.inc"', "<gen.inc>"])
def test_an_object_that_is_made_from_an_included_file(tmp_path, name, rows, where) -> None:
    """The inventory has only the line in the project. That the size is in ``gen.inc`` is only in the text."""
    place, source = scene()
    with_rows(tmp_path, {"shown": ROWS, "too large": ROWS + FILLER, "missing": None}[rows])
    if where == "header":
        (tmp_path / "run-1/check/source/src/table.h").write_text(TABLE % name)
        source, line = source + '#include "table.h"\n', CodeLines("src/table.h", 2, 2)
    else:
        source, line = source + TABLE % name, CodeLines(PATH, source.count("\n") + 2, source.count("\n") + 2)
    make = function("make", 950, "make", ("parse",), qualified_name="Handler::Handler", **GENERATED)
    place = replace(place, functions=(*place.functions, make, starting(place, "make", code_elsewhere=(line,))))
    decided, shown, named = outcome(tmp_path, place, source, EVERY)
    if "Handler(4242)" in shown and name == '"gen.inc"':
        assert rows == "shown" and decided == REFUTED, named
    else:
        assert decided != REFUTED and "gen.inc" in named


@pytest.mark.parametrize("kind", [DIRECT, EVERY], ids=str)
@pytest.mark.parametrize("name", ['"gen.inc"', "<gen.inc>"])
@pytest.mark.parametrize("rows", ["shown", "too large", "missing"])
def test_a_table_that_the_compiler_fills(tmp_path, rows, name, kind) -> None:
    """``serve`` takes its size from a table of constants. No code fills it, so no record says where its rows are."""
    place, source = scene()
    with_rows(tmp_path, {"shown": "4242,\n", "too large": "4242,\n" + FILLER, "missing": None}[rows])
    source += f"static const int sizes[] = {{\n#include {name}\n}};\n"
    decided, _, named = outcome(tmp_path, place, source, kind)
    if rows == "shown" and name == '"gen.inc"':
        assert decided == REFUTED, named
    else:
        why = ("What src/gen.inc declares outside functions did not fit" if rows == "too large" and name == '"gen.inc"'
               else f"with #include {name} is not in the source")
        assert decided != REFUTED and why in named


def test_a_file_that_compiled_code_comes_from_is_certain(tmp_path) -> None:
    """An include in angle brackets could mean a file outside the project. Code of this one is in the program."""
    place, source = scene()
    with_rows(tmp_path, "4242,\n")
    source += "static const int sizes[] = {\n#include <gen.inc>\n};\n"
    used = function("used", 950, "used", (), source_path="src/gen.inc")
    decided, _, named = outcome(tmp_path, replace(place, functions=(*place.functions, used)), source, EVERY)
    assert decided == REFUTED, named
