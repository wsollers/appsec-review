"""Rows of a table that are not shown, although the include itself is found or the file is in the source."""

from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.jobs.job_lean_statement_check.included_text import text_includes
from appsec_review.jobs.job_lean_statement_check.sources import for_assumption
from appsec_review.lean.determination.inventory import CodeLines
from appsec_review.lean.determination.source_lists import rules_out_yes
from appsec_review.lean.determination.vocabulary import AssumptionKind
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, SOURCE, buffer_target, code_of, target
from tests.unit.job_lean_statement_check.test_callers_further_up import outcome
from tests.unit.job_lean_statement_check.test_callers_start_up import FILLER, starting
from tests.unit.job_lean_statement_check.test_callers_that_no_list_has import DIRECT, EVERY
from tests.unit.job_lean_statement_check.test_direct_callers import GENERATED, REFUTED, scene
from tests.unit.lean_determination.examples import PATH, function

ROW = "{4242, [](int n) { return n; }},\n"
KINDS = pytest.mark.parametrize("kind", [DIRECT, EVERY], ids=str)


def folder_of(tmp_path):
    folder = tmp_path / "run-1" / "check" / "source" / "src"
    folder.mkdir(parents=True)
    return folder


@KINDS
@pytest.mark.parametrize("where", ["included rows", "same file", "header"])
def test_a_row_that_also_holds_a_lambda(tmp_path, kind, where) -> None:
    """The size is on the line of a lambda, so the line belongs to a function that nobody shows."""
    place, source = scene()
    folder = folder_of(tmp_path)
    if where == "included rows":
        (folder / "gen.inc").write_text(ROW)
        source, path, line = source + "static const Row rows[] = {\n#include \"gen.inc\"\n};\n", "src/gen.inc", 1
    elif where == "header":
        (folder / "table.h").write_text("static const Row rows[] = {\n" + ROW + "};\n")
        source, path, line = source + '#include "table.h"\n', "src/table.h", 2
    else:
        source += "static const Row rows[] = {\n" + ROW + "};\n"
        path, line = PATH, source.count("\n") - 1
    row = function("lambda", line, "lambda", (), qualified_name="$_0::operator()", source_path=path, end_line=line,
                   source_text_sha256=None)
    decided, shown, _ = outcome(tmp_path, replace(place, functions=(*place.functions, row)), source, kind)
    assert "4242" in shown or decided != REFUTED


@KINDS
@pytest.mark.parametrize("how", ["two levels", "two files", "missing", "too large"])
def test_a_table_in_a_header_that_is_not_shown(tmp_path, kind, how) -> None:
    place, source = scene()
    folder = folder_of(tmp_path)
    table = "static const int sizes[] = {\n#include \"gen.inc\"\n};\n"
    if how == "two levels":
        (folder / "outer.h").write_text('#include "table.h"\n')
        (folder / "table.h").write_text(table)
        source += '#include "outer.h"\n'
    elif how == "two files":
        for name in "ab":
            (folder / name).mkdir()
            (folder / name / "table.h").write_text(table)
        source += "#include <table.h>\n"
    elif how == "missing":
        source += '#include "table.h"\n'
    else:
        (folder / "table.h").write_text(FILLER + table)
        source += '#include "table.h"\n'
    *_, named = outcome(tmp_path, place, source, kind)
    assert "table.h" in named


@KINDS
@pytest.mark.parametrize("name", ["Limit::Limit", "Limit::Get"])
def test_a_class_on_one_line(tmp_path, kind, name) -> None:
    """The initial value of the member is on the line of the constructor or of another member function."""
    place, source = scene()
    folder_of(tmp_path)
    source += "struct Limit { int size = 4242; Limit() {} int Get() const { return size; } };\n"
    line = source.count("\n")
    row = function("member", line, "member", (), qualified_name=name, end_line=line, source_text_sha256=None)
    decided, shown, _ = outcome(tmp_path, replace(place, functions=(*place.functions, row)), source, kind)
    assert "4242" in shown or decided != REFUTED


@pytest.mark.parametrize("text", [
    "int f()\n#include \"rows.inc\"\nint x;", "int rows[] = {\n#include_next \"rows.inc\"\n};"], ids=["body", "next"])
def test_more_includes_in_the_middle(text) -> None:
    assert [name for _, name, _ in text_includes(text)], text


@KINDS
def test_the_first_and_last_line_of_a_longer_lambda(tmp_path, kind) -> None:
    place, source = scene()
    folder_of(tmp_path)
    source += "static const Row rows[] = {\n{4242, [](int n) {\nreturn n;\n}, 1717},\n};\n"
    line = source.count("\n")
    row = function("lambda", line - 3, "lambda", (), qualified_name="$_0::operator()", end_line=line - 1, source_text_sha256=None)
    _, shown, _ = outcome(tmp_path, replace(place, functions=(*place.functions, row)), source, kind)
    assert "4242" in shown and "1717" in shown


@KINDS
@pytest.mark.parametrize("made", ["compiler", "source"])
def test_members_on_the_lines_that_a_constructor_is_given(tmp_path, kind, made) -> None:
    """A constructor that the compiler made has the lines of its class. A written one can end at the last member it sets."""
    place, source = scene()
    folder_of(tmp_path)
    first = source.count("\n") + 1
    source += "struct Limit {\nLimit() {\nrun();\n}\nint size = 4242;\nint last = 1;\n};\n"
    where = {**GENERATED, "source_path": PATH, "start_line": first, "end_line": first + 6} if made == "compiler" else {
        "start_line": first + 1, "end_line": first + 5}
    row = replace(function("make", first, "make", (), qualified_name="Limit::Limit", source_text_sha256=None), **where)
    _, shown, _ = outcome(tmp_path, replace(place, functions=(*place.functions, row)), source, kind)
    assert "int size = 4242;" in shown


def test_a_handler_that_is_named_beside_a_lambda(tmp_path) -> None:
    """A library can get ``parse`` from the row, although the row's line is also that of a function."""
    source = SOURCE + "static const Row rows[] = {\n{parse, [](int n) { return n; }},\n};\n"
    line = source.count("\n") - 1
    place = target(("parse",))
    row = function("lambda", line, "lambda", (), qualified_name="$_0::operator()", end_line=line, source_text_sha256=None)
    place = replace(place, functions=(*(replace(one, address_taken=one.linkage_name == "parse") for one in place.functions), row))
    assert code_of(place, tmp_path, source, 60_000).in_tables("parse") == [(PATH, line)]


@pytest.mark.parametrize("rows", ["shown", "too large", "missing"])
@pytest.mark.parametrize("keepers", [False, True], ids=["always true", "kept by functions"])
def test_what_a_table_holds_is_not_known_without_its_rows(tmp_path, keepers, rows) -> None:
    """``Every size in the table is below 100`` is a condition about data, and no caller matters for it."""
    if rows != "missing":
        (folder_of(tmp_path) / "gen.inc").write_text("4242,\n" + (FILLER if rows == "too large" else ""))
    place, text = (buffer_target(), BUFFER_SOURCE) if keepers else (target(), SOURCE)
    said = next(row for row in place.contract.assumptions if bool(row.keepers) is keepers)
    code = code_of(place, tmp_path / "run-1" / "check" / "source",
                   text + "static const int sizes[] = {\n#include \"gen.inc\"\n};\n", 60_000)
    said = said if keepers else replace(said, kind=AssumptionKind.DATA_INVARIANT)
    excerpts, omitted, lists = for_assumption(code, said)
    assert any("4242" in row.text for row in excerpts) is (rows == "shown")
    assert any("#include" in row for row in omitted) is (rows != "shown")
    assert [any("#include" in name for name in row.missing) for row in lists if row.kind == "may_change"] == (
        [rows != "shown"] if keepers or rows != "shown" else [])
    assert rows == "shown" or rules_out_yes(lists)
