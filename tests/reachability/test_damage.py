"""What the code around a compile error can call, on small sources that are written out in each test."""
from __future__ import annotations

import pytest

from appsec_review.reachability.damage import RESULT_SETS, Source, Templates, assess

FILE = "a.cpp"


def damage(text, *places, templates=(), names=(), errors=(), files=None, texts=None, **rows):
    """``places``: kind, region, first line and last line of it, and optionally the lost lines and the message."""
    sources = {FILE: text, **(files or {})}
    rows = {name: rows.get(name, []) for name in RESULT_SETS}
    for kind, region, first, last, *more in places:
        lost_first, lost_last, detail, path = (*more, *(first, last, "", FILE)[len(more):])
        rows["damage"].append({"kind": kind, "path": path, "region": region, "first": str(first), "column": "1", "last": str(last),
                               "lost_first": str(lost_first), "lost_last": str(lost_last), "detail": detail, "compiled": path})
    held = Templates()
    for key, words, lines in templates:
        held.add(key, words, lines)
    found: dict[str, list[dict[str, str]]] = {}
    for kind, line, detail in errors:
        found.setdefault(FILE, []).append({"kind": kind, "path": FILE, "line": str(line), "detail": detail})
    return assess(found, Source(texts or (lambda path: [sources[path].encode()] if path in sources else []), list(sources),
                                rows.__getitem__, lambda key: key, names, held))


def table(columns, *rows):
    return [dict(zip(columns.split(","), row, strict=True)) for row in rows]


USE = """\
int before() { return near(); }
int use(Table& t) {
  return kept() + lost(t.size, "text()", 'c'); // comment()
}
int after() { return far(); }
"""


def test_only_the_function_around_lost_code_counts():
    found = damage(USE, ("expression", "function", 2, 4, 3, 3))
    assert not found.wide
    assert {"use", "Table", "kept", "lost", "t", "size"} <= found.words.keys()
    assert not {"before", "near", "after", "far", "comment"} & found.words.keys()
    assert found.words["lost"] == (FILE, 2)


@pytest.mark.parametrize(("place", "reason"), [
    (("nowhere", "", 0, 0), "no place"),
    (("error", "", 0, 0, 3, 3, "identifier \"x\" is undefined"), "around line 3"),
    (("error", "function", 2, 4, 3, 3, "expected a \";\""), "can change other code"),
    (("error", "function", 2, 4, 3, 3, "static assertion failed"), "can change other code"),
    (("expression", "function", 2, 90, 3, 3), "has no line 90"),
])
def test_a_place_that_says_too_little_makes_the_whole_file_count(place, reason):
    found = damage(USE, place)
    assert reason in found.wide[FILE] and {"near", "lost", "far"} <= found.words.keys()


@pytest.mark.parametrize(("error", "wide"), [
    (("compile_error", 3, "same"), False), (("compile_error", 3, "another"), True), (("compile_error", 0, "summary"), False),
    (("compilation_failed", 0, ""), True)])
def test_every_message_needs_a_place(error, wide):
    found = damage(USE, ("error", "function", 2, 4, 3, 3, "same"), errors=[error])
    assert bool(found.wide) == wide


def test_a_region_in_another_file_that_the_same_compilation_reads_keeps_the_rest_narrow():
    found = damage(USE, ("expression", "function", 2, 4, 3, 3), ("nowhere", "", 0, 0, 0, 0, "", "b.cpp"), files={"b.cpp": "int b();"})
    assert found.wide.keys() == {"b.cpp"} and {"lost", "b"} <= found.words.keys() and "far" not in found.words


@pytest.mark.parametrize("body", [
    "#include \"part.inc\"", "co_await lost();", "BEGIN lost();", "#if A\n  if (x) {\n#endif\n  lost(); }", "lost(); }"])
def test_brackets_or_text_that_the_source_does_not_show_make_the_whole_file_count(body):
    text = f"#define BEGIN if (x) {{\nvoid f() {{\n{body}\n}}\nvoid g() {{}}\n"
    last = 3 + body.count("\n") + 1
    assert FILE in damage(text, ("error", "function", 2, last, 3, 3, "bad")).wide


def test_both_branches_of_a_condition_count():
    text = "void f() {\n#if A\n  if (x) { one();\n#else\n  { two();\n#endif\n  }\n}\nvoid g() { three(); }\n"
    found = damage(text, ("error", "function", 1, 8, 3, 3, "bad"))
    assert not found.wide and {"one", "two"} <= found.words.keys() and "three" not in found.words


def test_the_text_of_every_macro_with_the_name_counts():
    files = {"a.h": "#define CALL(x) \\\n  first(x)\n#define OTHER unused()\n", "b.h": "#define CALL(x) second(x, NEXT)\n#define NEXT third()\n"}
    found = damage("void f() { CALL(1); FLAG; }\n", ("expression", "function", 1, 1), files=files,
                   command_macros=table("text", ("FLAG=fourth()",)))
    assert {"first", "second", "third", "fourth"} <= found.words.keys() and "unused" not in found.words


def test_a_macro_that_joins_names_can_give_every_name_made_of_the_pieces():
    found = damage("void f() { CALL(Run, Now); }\n", ("expression", "function", 1, 1), files={"a.h": "#define CALL(a, b) do_##a##b()\n"},
                   names=["do_RunNow", "RunNow", "RunLater", "Run"])
    assert {"do_RunNow", "RunNow", "Run"} <= found.words.keys() and "RunLater" not in found.words
    assert "RunNow" not in damage("void f() { CALL(Run, Now); }\n", ("expression", "function", 1, 1), names=["RunNow"]).words


def test_a_file_without_a_text_could_define_any_macro():
    found = damage(USE, ("expression", "function", 2, 4, 3, 3), files={"gone.h": ""},
                   texts=lambda path: [USE.encode()] if path == FILE else [])
    assert "gone.h" in found.wide[FILE]


def test_a_template_in_a_file_without_a_text_counts_the_places_whole():
    found = damage("void f() { gone(1); }\n", ("expression", "function", 1, 1), files={"gone.h": ""},
                   templates=[("gone", ["gone"], ("gone.h", 1, 1))], texts=lambda path: [b"void f() { gone(1); }\n"] if path == FILE else [])
    assert "gone.h" in found.wide[FILE] and "gone" in found.words


def test_code_calls_operators_and_special_members_without_a_name():
    functions = table("class_name,function_key,token", ("Box", "ctor", ""), ("Box", "plus", "+"), ("Box", "minus", "-"), ("Part", "part", ""),
                      ("Far", "far", ""), ("", "global_equal", "=="), ("", "global_new", "new"))
    found = damage("void f() { item + 1; if (item != 2) {} }\n", ("expression", "function", 1, 1),
                   named_types=table("name,class_name", ("item", "Box"), ("other", "Far")),
                   class_parts=table("class_name,part", ("Box", "Part")), class_functions=functions,
                   default_calls=table("name,function_key", ("f", "default"), ("g", "other_default")))
    assert found.unnamed.keys() == {"ctor", "plus", "part", "global_equal", "default"}


def test_a_template_that_only_lost_code_uses_can_call_what_its_source_names():
    text = "template <class T> void wrap(T v) { inner(v); }\ntemplate <class T> void inner(T v) { end(v); }\nvoid f() { kept(); wrap(1); }\n"
    templates = [("wrap", ["wrap"], (FILE, 1, 1)), ("inner", ["inner"], (FILE, 2, 2))]
    assert "end" in damage(text, ("expression", "function", 3, 3), templates=templates).words
    # If only another line is lost, the database has the instance and its calls.
    text = text.replace("wrap(1);", "wrap(1);\nlost();")
    found = damage(text, ("expression", "function", 3, 4, 4, 4), templates=templates)
    assert {"wrap", "lost"} <= found.words.keys() and "inner" not in found.words


def test_a_class_can_lose_an_override_only_with_an_error_in_its_head_or_in_a_signature():
    text = "struct A\n  : B {\n  int size[N];\n  void draw(C) override;\n};\n"
    overrides = [damage(text, place).overrides for place in (
        ("error", "class", 1, 5, 3, 3, "bad bound"), ("error", "class", 1, 5, 2, 2, "not a class"), ("signature", "class", 1, 5, 4, 4))]
    assert overrides == [set(), {(FILE, 1)}, {(FILE, 1)}]
