"""Tables, classes and enumerations with a part that comes from another file: an include that is not among declarations."""

from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.jobs.job_lean_statement_check.included_text import Around, text_includes
from appsec_review.lean.determination.inventory import CodeLines
from tests.unit.job_lean_statement_check.test_callers_further_up import outcome
from tests.unit.job_lean_statement_check.test_callers_start_up import FILLER, starting
from tests.unit.job_lean_statement_check.test_callers_that_no_list_has import DIRECT, EVERY
from tests.unit.job_lean_statement_check.test_direct_callers import GENERATED, REFUTED, scene
from tests.unit.lean_determination.examples import PATH, function


def included(text: str, around: Around = Around.DECLARATIONS) -> list[tuple[str, Around]]:
    return [(name, inside) for _, name, inside in text_includes(text, around)]


@pytest.mark.parametrize("text", [
    "int rows[] = {\n#include \"rows.inc\"\n};", "int f() {\n#include \"rows.inc\"\n}",
    "int first =\n#include \"rows.inc\"\n;", "namespace a { int rows[] = {\n#include \"rows.inc\"\n}; }",
    "int rows[] = {1, /* } */ '}', \"}\",\n#  include \"rows.inc\" // }\n};",
    "int rows[] = {\n#ifdef MORE\n1},\n#else\n#include \"rows.inc\"\n#endif\n};",
    "class C { void f() {\n#include \"rows.inc\"\n} };", "struct S { int rows[2] = {\n#include \"rows.inc\"\n}; };",
    "struct S { int n =\n#include \"rows.inc\"\n; };", "struct S { static const\n#include \"rows.inc\"\n};",
    "enum Kind { FIRST =\n#include \"rows.inc\"\n};", "enum Kind { FIRST\n#include \"rows.inc\"\n};",
    "struct S rows[] = {\n#include \"rows.inc\"\n};", "struct S one {\n#include \"rows.inc\"\n};",
    "int f(int n)\n#include \"rows.inc\"\nint x;", "bool C<T>::f() const noexcept\n#include \"rows.inc\"\nint x;",
    "auto one = S {\n#include \"rows.inc\"\n};", "struct S f() {\n#include \"rows.inc\"\n}",
    "struct EXPORT S {\n#include \"rows.inc\"\n};"])
def test_an_include_in_the_middle_of_something_is_found(text: str) -> None:
    assert included(text) == [('"rows.inc"', Around.TEXT)]


@pytest.mark.parametrize(("text", "inside"), [
    ("class C {\npublic:\n#include \"rows.inc\"\n};", Around.MEMBERS), ("union {\n#include \"rows.inc\"\n} one;", Around.MEMBERS),
    ("template <class T> struct a::C<T *> final : public B, virtual D<int> {\n#define X(n) int n;\n#include \"rows.inc\"\n};",
     Around.MEMBERS),
    ("typedef struct [[nodiscard]] alignas(16) S {\nint n = {3};\nvoid f() {}\n#include \"rows.inc\"\n} S;", Around.MEMBERS),
    ("enum Kind {\n#include \"rows.inc\"\n};", Around.VALUES), ("enum // NOLINT\n{\nFIRST = 3,\n#include \"rows.inc\"\n};", Around.VALUES),
    ("class C { enum class Kind : unsigned char {\n#include \"rows.inc\"\n}; };", Around.VALUES)])
def test_an_include_among_members_or_values_is_told_apart(text: str, inside: Around) -> None:
    assert included(text) == [('"rows.inc"', inside)]


@pytest.mark.parametrize("inside", [Around.MEMBERS, Around.VALUES, Around.TEXT])
def test_a_file_that_is_included_there_goes_on_with_what_is_around_it(inside: Around) -> None:
    assert included("#include \"more.inc\"\n", inside) == [('"more.inc"', inside)]


@pytest.mark.parametrize("text", [
    "#include \"rows.inc\"\nint x;", "extern \"C\" {\n#include \"rows.inc\"\n}", "namespace a::b {\n#include \"rows.inc\"\n}",
    "namespace {\nstruct S { int x; };\n#include \"rows.inc\"\n}", "OPEN(a)\nCLOSE(b)\n#include \"rows.inc\"\nint x;",
    "#include_next \"rows.inc\"\nint x;", "// {\n#include \"rows.inc\"", "#define OPEN {\n#include \"rows.inc\"",
    "const char *text = R\"x({)x\";\n#include \"rows.inc\"", "int n = 1'000;\n#include \"rows.inc\"",
    "#ifdef A\nint f() {\n#else\nint f(int) {\n#endif\n}\n#include \"rows.inc\"", "/*\n#include \"rows.inc\"\n*/"])
def test_an_include_among_declarations_is_not(text: str) -> None:
    assert included(text) == []


def test_the_line_of_the_include_is_the_one_in_the_file() -> None:
    assert list(text_includes("/* a\n b */ int x;\nint rows[] = {\n#include <rows.inc>\n};")) == [(4, "<rows.inc>", Around.TEXT)]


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
        why = ("takes in there with #include, src/gen.inc, did not fit" if rows == "too large" and name == '"gen.inc"'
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


CLASS = "class Config {\npublic:\n%s\n#include \"gen.inc\"\n};\n"
MEMBER = "class Config {\npublic:\n%s\n};\n"
VALUE = "enum Kind {\nFIRST,\n#include \"gen.inc\"\nLAST\n};\n"


@pytest.mark.parametrize("kind", [DIRECT, EVERY], ids=str)
@pytest.mark.parametrize(("text", "said"), [
    (CLASS % "int first;", "takes members of a class from there, so their types, sizes, initial values and functions are not known"),
    (VALUE, "takes values of an enumeration from there, so these values and those that follow them in the enumeration are not known")],
    ids=["class", "enumeration"])
def test_more_members_or_values_can_be_left_out(tmp_path, text, said, kind) -> None:
    """The agent is told, and has to say so if the condition depends on one of them."""
    place, source = scene()
    with_rows(tmp_path, FILLER)
    decided, shown, named = outcome(tmp_path, place, source + text, kind)
    assert decided == REFUTED, named
    assert "class Config" in shown or "enum Kind" in shown
    assert f"src/gen.inc did not fit. The #include at {PATH}:" in named and said in named


@pytest.mark.parametrize("text", [
    MEMBER % "int size() { return\n#include \"gen.inc\"\n; }", MEMBER % "int sizes[9] = {\n#include \"gen.inc\"\n};",
    MEMBER % "static constexpr int size = 1 +\n#include \"gen.inc\"\n;", "enum Kind {\nFIRST = 1 +\n#include \"gen.inc\"\n};\n"],
    ids=["function", "initializer", "expression", "value"])
def test_the_middle_of_a_member_cannot(tmp_path, text) -> None:
    place, source = scene()
    with_rows(tmp_path, FILLER)
    decided, _, named = outcome(tmp_path, place, source + text, EVERY)
    assert decided != REFUTED and "takes in there with #include, src/gen.inc, did not fit" in named


@pytest.mark.parametrize("text", [CLASS % "", VALUE], ids=["class", "enumeration"])
@pytest.mark.parametrize("there", [True, False], ids=["another file could be meant", "no such file"])
def test_members_of_an_unknown_file_cannot(tmp_path, text, there) -> None:
    place, source = scene()
    with_rows(tmp_path, FILLER if there else None)
    decided, _, named = outcome(tmp_path, place, source + (text.replace('"gen.inc"', "<gen.inc>") if there else text), EVERY)
    assert decided != REFUTED and "is not in the source, or it is not certain which file that is" in named


@pytest.mark.parametrize("kind", [DIRECT, EVERY], ids=str)
def test_a_caller_in_the_members_left_out_is_not_shown(tmp_path, kind) -> None:
    place, source = scene()
    with_rows(tmp_path, "int refill() {\n" + FILLER + "return parse(bytes, 9); }\n")
    refill = function("refill", 1, "refill", ("parse",), qualified_name="Config::refill", source_path="src/gen.inc", end_line=3,
                      source_text_sha256=None)
    decided, _, named = outcome(tmp_path, replace(place, functions=(*place.functions, refill)), source + CLASS % "", kind)
    assert decided != REFUTED and "Config::refill" in named


@pytest.mark.parametrize("fits", [True, False], ids=["shown", "left out"])
@pytest.mark.parametrize("made", ["compiler", "source"])
@pytest.mark.parametrize("kind", [DIRECT, EVERY], ids=str)
def test_a_constructor_with_initial_values_from_there(tmp_path, kind, made, fits) -> None:
    """``Config() {}`` calls ``parse`` for the initial value of a member that ``gen.inc`` declares."""
    place, source = scene()
    with_rows(tmp_path, "int result = parse(bytes,\n" + ("" if fits else FILLER) + "4242);\n")
    line = source.count("\n") + 3
    source += CLASS % "Config() {}"
    where = {**GENERATED} if made == "compiler" else {"end_line": line, "source_text_sha256": None}
    make = function("make", line, "make", ("parse",), qualified_name="Config::Config",
                    code_elsewhere=(CodeLines("src/gen.inc", 1, 2 if fits else 3),), **where)
    runs = function("runs", 1, "runs", ("make",), end_line=1, source_text_sha256=None)
    decided, shown, named = outcome(tmp_path, replace(place, functions=(*place.functions, make, runs)), source, kind)
    assert ("4242" in shown) is fits
    if fits and (kind is EVERY or made == "source"):
        assert decided == REFUTED, named
    else:
        assert decided != REFUTED and "Config::Config" in named


@pytest.mark.parametrize("more", ["shown", "too large", "missing"])
@pytest.mark.parametrize("text", ["static const int sizes[] = {\n#include \"gen.inc\"\n};\n", CLASS % ""], ids=["table", "class"])
def test_an_included_file_that_includes_the_rest(tmp_path, text, more) -> None:
    place, source = scene()
    with_rows(tmp_path, "#include \"more.inc\"\n")
    if more != "missing":
        (tmp_path / "run-1/check/source/src/more.inc").write_text("4242,\n" + (FILLER if more == "too large" else ""))
    decided, _, named = outcome(tmp_path, place, source + text, EVERY)
    if more == "shown" or more == "too large" and "class" in text:
        assert decided == REFUTED, named
    else:
        assert decided != REFUTED
    assert more == "shown" or "more.inc" in named
