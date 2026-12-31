"""Blocks whose head holds something unexpected are read a second time, and the ones nobody can read are named."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import c_subjects as c

COPY = "void copy(char *out, const char *in) {\n  strcpy(out, in);\n}\n"


def late(text: str) -> list[tuple[str, int, int]]:
    return [(item.name, item.first, item.last) for item in c.scan_late(text).functions if item.kind != "type"]


@pytest.mark.parametrize("head, foot", [
    ("DEFINE_LOG_AREA(Items)\nnamespace items {\n", "}\n"),
    ("DEFINE_LOG_AREA(Items)\nREGISTER(One, \"a;b{\")\nnamespace outer::items {\n", "}\n"),
    ("class API_EXPORT(items) Box final : public Base<int> {\npublic:\n", "};\n"),
    ("template <> struct Box<int> {\n", "};\n"),
], ids=["macro-before-namespace", "two-macros", "export-macro", "specialised"])
def test_a_function_inside_a_block_with_an_unusual_head_is_found(head, foot) -> None:
    text = head + COPY + foot
    late_scan = c.scan_late(text)
    first = head.count("\n") + 1
    found = {(item.name, item.first, item.last) for item in (*c.scan(text).functions, *late_scan.functions)}
    assert {(name.rsplit("::")[-1], *lines) for name, *lines in found} >= {("copy", first, first + 2)}
    assert late_scan.unread == ()


def test_what_the_first_reading_finds_is_not_found_again() -> None:
    text = COPY + "AREA(Items)\nnamespace items {\n" + COPY.replace("copy(", "other(") + "}\n"
    plain = c.scan(COPY)
    assert [item.name for item in plain.functions] == ["copy"] and c.scan_late(COPY) == c.LateScan()
    assert c.scan(text).functions[:1] == plain.functions and late(text) == [("other", 6, 8)]
    assert c.scan_late(text).unread == ()


def test_a_late_function_has_the_same_forms_as_an_early_one() -> None:
    early, = c.scan(COPY).functions
    found, = (item for item in c.scan_late("AREA(Items)\nnamespace items {\n" + COPY + "}\n").functions
              if item.kind != "type")
    assert early.families and {name: [line + 2 for line in lines] for name, lines in early.families.items()} == {
        name: list(lines) for name, lines in found.families.items()}


def test_a_block_that_nobody_can_read_is_returned_with_its_lines() -> None:
    text = "int x;\nWHEN 3 + + {\n  strcpy(out, in);\n  run(out);\n}\n" + COPY
    assert c.scan_late(text).unread == ((2, 5),) and [item.name for item in c.scan(text).functions] == ["copy"]


def test_tables_and_enumerations_are_no_unread_code() -> None:
    text = "enum class Kind : int { One, Two };\nstatic const int kSizes[] = { 1, 2, 3 };\nint x { 4 };\n"
    assert c.scan_late(text) == c.LateScan()


@pytest.mark.parametrize("ending", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_the_body_of_a_macro_is_no_unread_block_whatever_ends_its_lines(ending) -> None:
    text = ("#define EACH(x) \\\n  WHEN x + { \\\n    run(x); \\\n    stop(x); \\\n  }\n" + COPY).replace("\n", ending)
    assert c.scan_late(text).unread == () and [item.name for item in c.scan(text).functions] == ["copy"]


@pytest.mark.parametrize("prefix, ordinary", [("FOLDER", True), ("R", False), ("u8R", False)])
def test_a_macro_that_ends_in_r_before_a_literal_does_not_hide_the_code_after_it(prefix, ordinary) -> None:
    inner = "\\(" if ordinary else "(} \" {)"
    text = f'void open_it() {{\n  use({prefix}"{inner}");\n}}\n' + COPY
    scan, late_scan = c.scan(text), c.scan_late(text)
    assert [item.name for item in (*scan.functions, *late_scan.functions)] == ["open_it", "copy"]
    assert late_scan.unread == ()
    # The first reading loses that code and says so; what was asked from it must not change.
    assert bool(scan.gaps) == bool(late_scan.functions) == ordinary
    assert len({c.normalized(text, item, late=True) for item in late_scan.functions}) == len(late_scan.functions)


_MANY = 4000


@pytest.mark.parametrize("text", [
    "auto x = [" + "a < b, " * _MANY + "] {\n  run();\n}\n",
    "WHEN " + "a < b, " * _MANY + "{\n  run();\n}\n",
    "Box::Box() : " + ", ".join(f"m{n}{{x}}" for n in range(_MANY)) + " {\n  run();\n}\n",
    "WHEN x " + "m{x} " * _MANY + "{\n  run();\n}\n",
    "#if A\nvoid f() {\n#else\n" * _MANY + "run();\n" + "}\n#endif\n" * _MANY,
    "WHEN + {\n" * _MANY + "run();\n" + "}\n" * _MANY,
    "f(" * _MANY + "{ run(); }",
], ids=["angles-in-brackets", "angles", "initialisers", "braces", "nested-if", "nested-blocks", "open-calls"])
def test_odd_source_never_stalls_the_second_reading(text) -> None:
    from time import process_time

    c.scan(text + COPY)
    before = process_time()
    found = c.scan_late(text + COPY)
    assert process_time() - before < 2  # A reading that isn't linear takes ten seconds and more.
    assert found.unread or found.functions or c.scan(text + COPY).functions or c.scan(text + COPY).gaps


def test_blocks_nested_too_deep_are_named_and_the_code_after_them_is_still_read() -> None:
    text = "AREA(Items)\nnamespace a {\n" * 100 + COPY + "}\n" * 100 + "AREA(Items)\nnamespace b {\n" + COPY + "}\n"
    found = c.scan_late(text)
    assert found.unread and late(text) == [("copy", 306, 308)]
