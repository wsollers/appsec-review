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
    for name, lines, *virtual in templates:
        held.add(name, name, lines, virtual=bool(virtual))
    found: dict[str, list[dict[str, str]]] = {}
    for kind, line, detail in errors:
        found.setdefault(FILE, []).append({"kind": kind, "path": FILE, "line": str(line), "detail": detail})
    return assess(found, Source(texts or (lambda path: [encoded(sources[path])] if path in sources else []), list(sources),
                                rows.__getitem__, lambda key: key, names, held))


def encoded(text):
    return text if isinstance(text, bytes) else text.encode()


def table(columns, *rows):
    return [dict(zip(columns.split(","), row, strict=True)) for row in rows]


def types(*rows):
    """name, class, scope, needs, line in FILE"""
    return [dict(zip(("name", "class_name", "scope", "needs", "line", "path"), (*row, *("", "", "0", "")[len(row) - 2:-1], FILE if len(row) > 4
                                                                                else ""), strict=True)) for row in rows]


def objects(*names, token=""):
    """For each class a function `name()` that runs for an object of it."""
    return table("class_name,function_key,token", *((name, name + "()", token) for name in names))


def lost_in(text, *lines, first=1, last=None, region="function", **rows):
    """Only what is in the lost statements can need a class, a template or an operator."""
    return damage(text, *(("expression", region, first, last or text.count("\n" if isinstance(text, str) else b"\n"), line, line) for line in lines), **rows)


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
    (("skipped", "function", 2, 4, 3, 3, "expected a \";\""), "can change other code"),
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


def test_only_the_words_around_a_joining_macro_are_joined():
    files = {"a.h": "#define NAMED(a) a##_case\n#define OUTER(a) NAMED(a)\n#define LATER(a) a tail\n#define TEXT(a) #a\n"}
    names = ["one_case", "two_case", "three_case", "tail_case", "one_tail"]
    text = "void one() { OUTER(two); }\nvoid f() { three(TEXT(x)); LATER(1); }\n"
    places = [("expression", "function", line, line) for line in (1, 2)]
    assert damage(text, *places, files=files, names=names).words.keys() & set(names) == {"one_case", "two_case"}


def test_a_line_number_can_be_a_part_of_a_joined_name():
    files = {"a.h": "#define JOIN(a, b) a##b\n#define UNIQUE JOIN(at_, __LINE__)()\n"}
    found = damage("void f() { UNIQUE; }\n", ("expression", "function", 1, 1), files=files, names=["at_12", "at_x"])
    assert "at_12" in found.words and "at_x" not in found.words


def test_a_parameter_or_a_pragma_in_a_macro_names_nothing():
    files = {"a.h": "#define CHECK(value, text) __pragma(warning(push)) test(value, sizeof(#text)) _Pragma(\"pop()\") ; done()\n"}
    found = damage("void f() { CHECK(size, 1); }\n", ("expression", "function", 1, 1), files=files)
    assert {"test", "size", "done"} <= found.words.keys() and not {"value", "text", "push", "warning", "pop"} & found.words.keys()


def test_a_local_variable_of_another_function_tells_no_type():
    text = "int f() { return item; }\nint g(A item) { return 0; }\n"
    found = damage(text, ("expression", "function", 1, 1), class_functions=objects("A", "B", "C"), named_types=types(
        ("item", "A", "", "", "2"), ("item", "B", "", "", "1"), ("item", "C")))
    assert found.unnamed.keys() == {"B()", "C()"}


def test_a_file_without_a_text_could_define_any_macro():
    found = damage(USE, ("expression", "function", 2, 4, 3, 3), files={"gone.h": ""},
                   texts=lambda path: [USE.encode()] if path == FILE else [])
    assert "gone.h" in found.wide[FILE]


def test_a_template_in_a_file_without_a_text_counts_the_places_whole():
    found = damage("void f() { gone(1); }\n", ("expression", "function", 1, 1), files={"gone.h": ""},
                   templates=[("gone", ("gone.h", 1, 1))], texts=lambda path: [b"void f() { gone(1); }\n"] if path == FILE else [])
    assert "gone.h" in found.wide[FILE] and "gone" in found.words


def test_code_calls_operators_and_special_members_without_a_name():
    functions = table("class_name,function_key,token", ("Box", "ctor", ""), ("Box", "plus", "+"), ("Box", "minus", "-"), ("Part", "part", ""),
                      ("Far", "far", ""), ("", "global_equal", "=="), ("", "global_new", "new"))
    found = damage("void f() { item + 1; if (item != 2) {} }\n", ("expression", "function", 1, 1),
                   named_types=types(("item", "Box"), ("other", "Far")),
                   class_parts=table("class_name,part,kind", ("Box", "Part", "member")), class_functions=functions,
                   default_calls=table("name,function_key", ("f", "default"), ("g", "other_default")))
    assert found.unnamed.keys() == {"ctor", "plus", "part", "global_equal", "default"}


def test_a_template_that_only_lost_code_uses_can_call_what_its_source_names():
    text = "template <class T> void wrap(T v) { inner(v); }\ntemplate <class T> void inner(T v) { end(v); }\nvoid f() { kept(); wrap(1); }\n"
    templates = [("wrap", (FILE, 1, 1)), ("inner", (FILE, 2, 2))]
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


@pytest.mark.parametrize(("body", "line", "used"), [
    ("one();\nBox(two(),\n three());\nfour();", 3, "two three"),
    ("if (one()) {\n two();\n} else {\n three();\n}\nfour();", 2, "one two three"),
    ("if (one()) {\n two();\n}\nthree();", 3, "two"),
    ("for (;;) {\n one();\n two();\n}", 4, "two"),
    ("x = a ? one()\n : two();\nthree();", 3, "one two"),
    ("int x[] = {one(),\n two()};\nthree();", 3, "one two"),
])
def test_only_the_statement_with_the_error_is_lost(body, line, used):
    """The database has the calls of the others, so that their names are enough."""
    names = ("one", "two", "three", "four")
    found = lost_in(f"void f() {{\n{body}\n}}\n", line, named_types=types(*((name, name.title()) for name in names)))
    assert {name.lower() for name in found.classes} == set(used.split()) and set(names) & {*body.replace("(", " ").split()} <= found.words.keys()


def test_a_member_needs_the_class_that_has_it():
    kinds = types(("size", "Far", "Other"), ("size", "Near", "Box"), ("box", "Box"))
    assert lost_in("void f() { box.size; }\n", 1, named_types=kinds).classes.keys() == {"Box", "Near"}
    assert not lost_in("void f() { size; }\n", 1, named_types=kinds).classes


def test_an_instance_of_a_template_needs_the_classes_in_its_arguments():
    kinds = types(("Vec", "Vec<A>{A}", "", "A"), ("Vec", "Vec<B>{B}", "", "A\tB"), ("a", "A"))
    assert lost_in("void f() { Vec x; a; }\n", 1, named_types=kinds).classes.keys() == {"Vec<A>{A}", "A"}


SPACES = {"namespaces": table("path,name,kind", ("", "a", "in"), ("", "b", "in"), ("", "b::v1", "in"), ("", "b::v1", "inline"),
                              ("c.h", "a", "in")),
          "named_types": types(("Box", "a::Box", "namespace a"), ("Box", "b::v1::Box", "namespace b::v1"), ("mine", "b::Mine")),
          "class_functions": objects("a::Box", "b::v1::Box")}


@pytest.mark.parametrize(("text", "kinds", "used"), [
    ("Box();", (), ""),
    ("a::Box();", (), "a::Box"),
    ("b::Box();", (), "b::v1::Box"),
    ("mine + Box();", (), "b::Mine b::v1::Box"),
    ("Box();", (("d.h", "a", "used"),), "a::Box"),
    ("Box();", (("d.cpp", "a", "here"),), ""),
    ("Box();", ((FILE, "a", "here"),), "a::Box"),
    ("Box();", (("", "Box", "name"),), "a::Box b::v1::Box"),
])
def test_code_uses_only_the_names_of_an_open_namespace(text, kinds, used):
    rows = {**SPACES, "namespaces": SPACES["namespaces"] + table("path,name,kind", *kinds)}
    found = lost_in(f"void f() {{ {text} }}\n", 1, **rows)
    assert found.classes.keys() == set(used.split())
    assert found.names("a::Box::get", False) == ("a::Box" in used)
    assert found.names("a::run", False) == ("a::" in used) and found.names("unknown::run", False)


def test_another_name_for_a_namespace_opens_it():
    found = lost_in("void f() { z::Box(); }\n", 1, files={"c.h": "namespace z = ::a;\n"}, **SPACES)
    assert found.classes.keys() == {"a::Box"}


def test_a_function_belongs_to_the_class_or_namespace_that_the_code_can_use():
    found = lost_in("void f() { box.run(); }\n", 1, named_types=types(("box", "Box"), ("other", "Other")))
    assert found.names("Box::run", False) and not found.names("Other::run", False)
    assert found.names("Other::run", True) and found.names("run", False)


def test_the_templates_and_default_arguments_that_only_lost_code_uses_are_read():
    text = "template <class T, class U = Extra> struct Box {\n void run() { inner; }\n virtual void draw() { hidden; } };\nvoid f() { %s; }\n"
    rows = {"named_types": types(("Box", "Box<T, U>"), ("Extra", "Extra"), ("inner", "Inner"), ("hidden", "Hidden")),
            "template_heads": table("class_name,path,line", ("Box<T, U>", FILE, "1")),
            "templates": [("Box<T, U>::run", (FILE, 2, 2)), ("Box<T, U>::draw", (FILE, 3, 3), "virtual")]}
    assert lost_in(text % "Box<int> b", 4, first=4, **rows).classes.keys() == {"Box<T, U>", "Extra", "Hidden"}
    assert lost_in(text % "Box<int>().run()", 4, first=4, **rows).classes.keys() == {"Box<T, U>", "Extra", "Hidden", "Inner"}
    assert not lost_in(text % "run()", 4, first=4, **rows).classes


def test_what_an_operator_gives_can_be_used_too():
    found = lost_in("void f() { ~(item + 1); }\n", 1, named_types=types(("item", "Item")),
                    class_functions=objects("Item", token="+") + objects("Sum", token="~"),
                    result_types=table("function_key,class_name", ("Item()", "Sum")))
    assert found.unnamed.keys() == {"Item()", "Sum()"}


def test_a_literal_only_uses_its_own_suffix():
    functions = table("class_name,function_key,token", *(("", suffix, f'""{suffix}') for suffix in ("_km", "_s", "if", "i", "_x")))
    text = "void f() { for (int i = 0;;) if (i) use(\"a_x\", \"b\"_s, 12_km); }\n"
    assert lost_in(text, 1, class_functions=functions).unnamed.keys() == {"_km", "_s"}


def test_only_objects_in_an_object_are_made_with_it():
    parts = table("class_name,part,kind", ("Box", "Lid", "member"), ("Lid", "Knob", "member"), ("Box", "Base", "base"), ("Box", "Room", "around"))
    found = lost_in("void f() { box; }\n", 1, named_types=types(("box", "Box")), class_parts=parts,
                    class_functions=objects("Box", "Lid", "Knob", "Base", "Room"))
    assert found.unnamed.keys() == {"Box()", "Lid()", "Knob()", "Base()"} and found.classes.keys() == {"Box", "Base"}


def test_code_in_a_class_only_needs_an_object_of_it_if_it_uses_one():
    rows = {"place_classes": table("path,first,column,class_name", (FILE, "1", "1", "Box")), "class_functions": objects("Box", "Part"),
            "named_types": types(("part", "Part", "Box"))}
    assert lost_in("void Box::f() {\n 1 + bad;\n}\n", 2, **rows).unnamed.keys() == set()
    assert lost_in("void Box::f() {\n part + bad;\n}\n", 2, **rows).unnamed.keys() == {"Part()"}
    assert lost_in("void Box::f() {\n use(this, bad);\n}\n", 2, **rows).unnamed.keys() == {"Box()"}
    # In the head of a constructor.
    assert lost_in("Box::Box() : a(bad) {\n}\n", 1, **rows).unnamed.keys() == {"Box()"}


def test_an_error_in_one_member_of_a_class_does_not_lose_the_others():
    text = "Box : public Base {\n int size[bad];\n void run() { other; }\n Lid lid;\n};\n"
    kinds = types(("Base", "Base"), ("bad", "Bad"), ("other", "Other"), ("Lid", "Lid"))
    found = lost_in(text, 2, region="class", named_types=kinds, class_functions=objects("Box", "Bad", "Other"),
                    place_classes=table("path,first,column,class_name", (FILE, "1", "1", "Box")))
    assert found.classes.keys() == {"Box", "Bad"} and found.unnamed.keys() == {"Box()", "Bad()"}


@pytest.mark.parametrize("text", [
    b'void f() {\r\n use("one\\\r\n // two");\r\n lost();\r\n use("three");\r\n}\r\n',
    "void f() {\n int n = 1'000;\n lost();\n use('a');\n}\n", "void f() {\n use(\"//\");\n los\\\nt();\n}\n",
    b"\xef\xbb\xbfvoid f() {\n // caf\xc3\xa9\n lost();\n}\n", b"void f() {\n // caf\xe9\n lost();\n}\n",
    "\ufeffvoid f() {\r\n\r\n lost();\r\n}\r\n".encode("utf-16-le")])
def test_literals_line_ends_and_encodings_hide_no_name(text):
    count = 6 if b"three" in encoded(text) else 5 if b"'a'" in encoded(text) or b"los\\" in encoded(text) else 4
    found = lost_in(text, 4 if b"three" in encoded(text) else 3, last=count)
    assert not found.wide and "lost" in found.words


def test_a_name_can_have_letters_that_are_not_ascii():
    text = "void f() {\n gr\u00f6\u00dfe\\u00e9(a$b);\n}\n"
    files = {"a.h": "#define gr\u00f6\u00dfe\u00e9(x) gr\u00f6\u00dfer()\n"}
    assert {"gr\u00f6\u00dfe\u00e9", "gr\u00f6\u00dfer", "a$b"} <= lost_in(text, 2, files=files).words.keys()


@pytest.mark.parametrize("text", [
    b"void f() {\n gr\xf6\xdfe();\n}\nvoid far();\n", b"void f() {\n lost();\0\n}\nvoid far();\n",
    b"void f() {\n lost(); // a \\ \n far(); /* \n}\n// */", b"void f() {\n lost();\n}\n#if 0\ndon't far();\n#endif\n"])
def test_a_file_with_an_unknown_encoding_or_unclear_comments_counts_whole(text):
    found = lost_in(text, 2, last=3)
    assert FILE in found.wide and "far" in found.words
