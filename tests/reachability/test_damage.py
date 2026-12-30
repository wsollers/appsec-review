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


def around(*rows):
    """class and kind, for the region in line 1"""
    return table("path,first,column,class_name,kind", *((FILE, "1", "1", *row) for row in rows))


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
    found = damage(USE, ("expression", "function", 2, 4, 3, 3), ("error", "", 0, 0, 0, 0, "", "b.cpp"), files={"b.cpp": "int b();"})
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


def test_a_joined_name_can_be_a_namespace_and_a_joined_sign_an_operator():
    spaces = {"namespaces": table("path,name,kind", ("a.h", "impl", "in"), ("a.h", "far", "in"))}
    found = damage("void f() { CAT(im, pl)::go(); }\n", ("expression", "function", 1, 1), files={"a.h": "#define CAT(a, b) a##b\n"}, **spaces)
    assert found.names("impl::go", False) and not found.names("far::go", False)
    rows = {"named_types": types(("one", "Box")), "class_functions": table("class_name,function_key,token", ("Box", "add", "+="))}
    for body, text in ((b"a +##= b", "ADD(one, 2)"), (b"a x##= b", "ADD(one, 2, +)"), (b"y##x", "ADD(one, 2, =, +)")):
        macro = b"#define ADD(a, b, x, y) " + body + b"\n"
        assert "add" in lost_in(f"void f() {{\n one; {text};\n}}\n", 2, files={"a.h": macro}, **rows).unnamed
    assert not lost_in("void f() {\n one; ADD(1);\n}\n", 2, files={"a.h": "#define ADD(a) a##1\n"}, **rows).unnamed


def test_a_macro_can_have_a_bracket_through_another_one():
    text = "void f() {\n BEGIN lost();\n}\nvoid g() {}\n"
    assert FILE in damage(text, ("error", "function", 1, 3, 2, 2, "bad"), files={"a.h": "#define BEGIN OPEN\n#define OPEN if (x) {\n"}).wide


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
    assert found.unread == {"gone.h": "its text isn't known"} and FILE in found.wide
    assert not damage(USE, files={"gone.h": ""}, texts=lambda path: []).unread      # nothing is lost


LETTER = pytest.mark.parametrize("letter", [b"", b"int \xfc;\n", b"// \xfc\n", "int \u00fc;\n".encode()], ids=["ascii", "name", "comment", "utf-8"])


@LETTER
@pytest.mark.parametrize("text", [
    b"#define KEY(c) hidden(c)\n", b"  #  define KEY(c) hidden(c) // text\n", b"%:define KEY(c) hidden(c)\n", b"/* text */ #define KEY(c) hidden(c)\n",
    b"#define KEY(c) \\\r\n  hidden(c)\r\n", b"#define KEY(c) hid\\\nden(c)\n", b"#define KEY(c) hid\\\n\\\nden(c)\n", b"#define KEY(c) /*\n*/ hidden(c)\n",
    b"#def\\\nine KEY(c) hidden(c)\n", b"#define KEY(a, ...) \"a // b\" hidden(a)\n", b"int a; // text \\\nstill text\n#define KEY(c) hidden(c)\n",
    b"#define MORE(c) hidden(c)\n#define KEY MORE\n", b"const char a[] = R\"(\n\"\n)\";\n#define KEY(c) hidden(c)\n"])
def test_a_macro_of_another_file_is_read(text, letter):
    found = damage("void f() {\n KEY(1);\n}\n", ("expression", "function", 1, 3, 2, 2), files={"k.h": letter + text})
    assert not found.unread and not found.wide and "hidden" in found.words


@LETTER
@pytest.mark.parametrize("text", [
    b"int a;\r#define KEY(c) hidden(c)\r", b"// x \\ \n#define KEY(c) hidden(c)\n", b"#define KEY(c) \\ \n hidden(c)\n", b"#define KEY(c) ??/\n hidden(c)\n",
    b"??=define KEY(c) hidden(c)\n", b"\x0c#define KEY(c) hidden(c)\n", b"#define\x0bKEY(c) hidden(c)\n", b"#define KEY(c)\x01hidden(c)\n",
    b"#define KEY(c hidden(c)\n", b"#define KEY-hidden\n", b"#other KEY(c) hidden(c)\n", b"#include <a/*b>\n#define KEY(c) hidden(c) //*/\n",
    b"import keys;\n", b"import <keys.h>;\n", b"import \"keys.h\";\n", b"export import \"keys.h\";\n", b"/* text */ import \"keys.h\";\n",
    b"import keys [[a]];\n", b"export /*\n*/ import\\\n keys;\n", b"#if __has_include(<a/*b>)\n#define KEY(c) hidden(c) //*/\n#endif\n",
    b"#include /* text */ <a/*b>\n#define KEY(c) hidden(c) //*/\n", b"#define KEY(c) \\ hidden(c)\n", b"#define KEY(c) \\u0068idden(c)\n",
    b"char a[] = R\"(\\\n)\"; int b;\n", b"char a[] = R\"(\n)\\\n\";\n#define KEY(c) hidden(c)\n//)\"\n", b"char a[] = u8R\"x(\n\\\n)x\";\n",
    b"int a;\0\n", "#define KEY(c) hidden(c)\n".encode("utf-16-le"), b"don't\n#define KEY(c) hidden(c)\n"],
    ids=lambda text: ascii(text)[2:-1].replace("\\", "/"))
def test_a_file_whose_macros_nobody_can_be_sure_of_is_unread(text, letter):
    found = damage("void f() {\n KEY(1);\n}\n", ("expression", "function", 1, 3, 2, 2), files={"k.h": letter + text})
    assert "k.h" in found.unread and FILE in found.wide


@pytest.mark.parametrize("text", [
    b"int importance;\nimported(1);\nint a = \n  other.import;\n", b"#define TEXT \"\\n\" '\\0'\n", b"char a[] = R\"(\n)\";\n#define KEY(c) \\\n far(c)\n",
    b"#include <a.h> /* text */\n#if __has_include(<b.h>) // text\n#endif\n"], ids=["words", "in a literal", "raw", "headers"])
def test_what_only_looks_like_that_is_read(text):
    assert not damage(USE, ("expression", "function", 2, 4, 3, 3), files={"other.h": text}).unread


# Each has a form feed, so nobody can be sure of it. Nothing tells which code can use what it defines.
@pytest.mark.parametrize(("unread", "text", "others"), [
    ("#define KEY(c) hidden(c)", "TWICE(KEY(1));", "#define TWICE(c) (c + c)"),
    ("#define KEY(c) hidden(c)", "lost(1);", "template <class T> int lost(T) { return KEY(1); }"),
    ("#define KEY(c) hidden(c)", "CAT(KE, Y)(1);", "#define CAT(a, b) a##b"),
    ("#define END ;", "int a = 1 END hidden(a) END", ""),
    ("namespace near = impl;", "n2::hidden();", "namespace n2 = near;"),
    ("hidden(1);", "\n#include \"k.h\"\n", ""), ("hidden(1);", "\n#include \"other.h\"\n", "#include \"k.h\""),
    ("hidden(1);", "\n#include PART\n", "#define PART \"k.h\""), ("#define if hidden(1); if", "if (a) {}", "")],
    ids=["given to a macro", "in a template", "joined", "end of a statement", "namespace", "included", "included further down", "computed", "keyword"])
def test_a_file_that_nobody_can_be_sure_of_leaves_nothing_ruled_out(unread, text, others):
    found = damage(f"void f() {{ {text} }}\n", ("expression", "function", 1, 1 + text.count("\n")),
                   files={"k.h": f"\f\n{unread}\n", "other.h": others + "\n"}, templates=[("lost", ("other.h", 1, 1))] if "lost" in text else ())
    assert found.unread.keys() == {"k.h"}


@LETTER
@pytest.mark.parametrize("text", [
    b"#define SPACE name##space\nSPACE near = impl;\n", b"#define CAT(a, b) a##b\nCAT(name, space) near = impl;\n",
    b"#define CAT(a, b) a %:%: b\n#define MORE(x) CAT(name, x)\nMORE(\n space) near = impl;\n",
    b"#define CAT(a, b, c) a##b##c\n#define LAST space\nCAT(na, me, LAST) near = impl;\n",
    b"#define CAT(a, b) b##a\n#define CALL(f, a, b) f(a, b)\nCALL(CAT, space, name) near = impl;\n"],
    ids=["pieces", "arguments", "through another", "three", "given to a macro"])
def test_a_macro_that_can_make_the_word_namespace_leaves_the_file_unread(text, letter):
    found = damage("void f() {\n near::go();\n}\n", ("expression", "function", 1, 3, 2, 2), files={"k.h": letter + text},
                   namespaces=table("path,name,kind", ("k.h", "impl", "in"), ("k.h", "far", "in")))
    assert "k.h" in found.unread and FILE in found.wide


@pytest.mark.parametrize("text", [
    b"#define CAT(a, b) a##b\nCAT(name, far);\nint space;\n", b"#define CAT(name, space) name##space\nCAT(a, b);\n",
    b"#define CAT(a, b) a##b\nint a = name + space;\n", b"#define CAT(a, b) a##b\nCAT(name, spaces);\n"],
    ids=["one piece", "names of parameters", "no joining macro", "another word"])
def test_other_joined_words_are_no_namespace(text):
    assert not damage(USE, ("expression", "function", 2, 4, 3, 3), files={"other.h": text}).unread


@pytest.mark.parametrize("lost", [
    {"errors": [("compile_error", 3, "cannot open source file \"keys.h\"")]}, {"errors": [("compile_error", 0, "Could not open source file \"keys.h\"")]},
    {"errors": [("compile_error", 3, "'keys.h' file not found")]}, {"errors": [("compile_error", 3, "keys.h: No such file or directory")]},
    {"errors": [("compilation_failed", 0, "")]}, {"place": ("nowhere", "", 0, 0)},
    {"place": ("skipped", "function", 2, 4, 3, 3, "cannot open source file \"keys.h\"")}],
    ids=["message", "without a place", "clang", "gcc", "ended", "nowhere", "skipped"])
def test_a_header_that_the_compiler_did_not_open_can_define_a_macro_that_nobody_knows(lost):
    assert damage(USE, *([lost["place"]] if "place" in lost else ()), errors=lost.get("errors", ())).unread.keys() == {FILE}


@pytest.mark.parametrize(("text", "unread"), [
    (b"#define KEY(c) c\nint keys[] = {KEY(\xfc), KEY(\xf6)};\n", False),
    (b"#define KEY(c) name(c) // \xfc\n#define TEXT \"\xfc\"\nint keys[] = {KEY(\xfc)};\n", False),
    (b"#define KEY(c) gr\xfc(c)\n", True), (b"#define KEY(c) \\\n  gr\xfc(c)\n", True), (b"#define gr\xfc(c) far(c)\n", True),
    (b"#define OTHER gr\xfc\n#define KEY(c) far(c)\n", True), (b"namespace near = gr\xfc;\n", True),
    # The backslash can be the second half of the letter, and then it doesn't join the lines.
    (b"int a\x95\\\n#define KEY(c) far(c)\n;\n", True), (b"int a\x95\\ \n#define KEY(c) far(c)\n;\n", True)],
    ids=["use", "text", "body", "next line", "name", "through another", "alias", "backslash", "backslash and blank"])
def test_letters_of_an_unknown_code_page_only_count_in_what_other_files_can_use(text, unread):
    found = damage(USE, ("expression", "function", 2, 4, 3, 3), files={"other.cpp": text})
    assert ("other.cpp" in found.unread) == unread == (FILE in found.wide)


@LETTER
@pytest.mark.parametrize("text", [
    b"namespace near = impl;\n", b"namespace near = ::impl ;\n", b"namespace near = \\\n impl;\n", b"namespace near /* text */ =\n impl;\n", b"namesp\\\nace near = impl;\n",
    b"namespace first = impl;\nnamespace near = first;\n", b"namespace near = first;\nnamespace second = near;\nnamespace first = impl;\n",
    b"#define SPACE namespace\nSPACE near = impl;\n", b"#define MORE SPACE\n#define SPACE namespace\nMORE near = impl;\n",
    b"#define ALIAS namespace near = impl\nALIAS;\n", b"#define ALIAS(n) namespace n = impl\nALIAS(near);\n",
    b"#define SPACE namespace\n#define ALIAS(n) SPACE n = impl\nALIAS(near);\n", b"#define USE(x) x near = impl\nUSE(namespace);\n",
    b"#define NS impl\nnamespace near = NS;\n", b"#define near_ near\nnamespace near_ = impl;\n", b"#define IS =\nnamespace near IS impl;\n",
    b"#define REST = impl; namespace other\nnamespace near REST {}\n", b"#define NEXT REST\n#define REST = impl; namespace other\nnamespace near NEXT {}\n",
    b"namespace near = impl::\\ \n v1;\n", b"#define OPEN(x) namespace x {\nOPEN(near = impl; struct z) };\n",
    b"#define OPEN(...) namespace __VA_ARGS__ {\n#define MORE OPEN\nMORE(near = impl; struct z) };\n",
    b"#define MORE(x) OPEN(x)\n#define OPEN(x) namespace x {\nMORE(near = impl; struct z) };\n",
    b"#define OPEN(x) namespace x {\n#define REST near = impl; struct z\nOPEN(REST) };\n",
    b"#define OPEN(x) namespace x {\n#define CALL(f, x) f(x)\nCALL(OPEN, near = impl; struct z) };\n",
    b"#define OPEN(x) namespace x {\nOPEN(near = impl; struct z\n",
    b"#define REST(x) = x; namespace other\nnamespace near REST(impl) {}\n",
    b"#define MORE REST\n#define REST(x) = x; namespace other\nnamespace near MORE (impl) {}\n"], ids=lambda text: ascii(text)[2:-1].replace("\\", "/"))
def test_every_other_name_for_a_namespace_is_read_or_the_file_is_unread(text, letter):
    found = damage("void f() {\n near::go();\n}\n", ("expression", "function", 1, 3, 2, 2), files={"k.h": letter + text},
                   namespaces=table("path,name,kind", ("k.h", "impl", "in"), ("k.h", "other", "in"), ("k.h", "far", "in")))
    assert found.unread or found.names("impl::go", False)
    plain = text.startswith((b"namesp", b"#define SPACE namespace\nSPACE", b"#define MORE SPACE")) and b"\\ " not in text
    assert not plain or not found.unread and not found.names("far::go", False)


@pytest.mark.parametrize("text", [
    b"#define namespace other\n", b"#define SPACE inline namespace\n#define BEGIN namespace impl { SPACE v1 {\nBEGIN int a; }}\n",
    b"namespace a::b { using namespace ::c; }\nnamespace {}\nnamespace [[deprecated(\"a = b\")]] c {}\n#define API(x) __attribute__((x))\nnamespace d API(e) {}\n",
    b"#define OPEN(x) namespace x {\n#define MORE(x) OPEN(x) OPEN(v1)\nMORE(impl) int a; }}\nOPEN(other) }\n",
    b"#define impl(x) x = 1; x\nnamespace impl { int a; }\nnamespace b = impl;\n",
    b"#pragma once\n#if 0\n# error don't\n#endif\n#undef A\n#ifdef __cplusplus\n#\n#endif\n#include <a//b.h>\n#line 3\n"], ids=["macro name", "in a macro", "namespaces", "with a name", "same name", "directives"])
def test_usual_directives_and_namespaces_are_read(text):
    assert not damage(USE, ("expression", "function", 2, 4, 3, 3), files={"other.h": text}).unread


def test_a_command_of_the_build_can_have_a_macro_that_nobody_can_read():
    rows = {"command_macros": table("text", ("KEY(c)=hidden(c)",))}
    text = "void f() {\n KEY(1);\n}\n"
    found = damage(text, ("expression", "function", 1, 3, 2, 2), **rows)
    assert not found.unread and "hidden" in found.words
    rows["command_macros"] += table("text", ("ALIAS=namespace near = impl",))
    assert damage(text, ("expression", "function", 1, 3, 2, 2), **rows).unread.keys() == {""}


@pytest.mark.parametrize("argument", ["@-", "@C:/work/a.rsp", "--define-macro=KEY(c)=hidden(c)"])
def test_an_argument_of_the_build_that_can_hide_a_macro_leaves_nothing_ruled_out(argument):
    found = damage(USE, ("expression", "function", 2, 4, 3, 3), command_macros=table("text", ("FLAG=1",), ("@" + argument,)))
    assert argument in found.unread[""] and FILE in found.wide


@pytest.mark.parametrize("text", [
    b"template <class T> int lost(T) { return gr\xfc(); }\n", b"int \xfc;\ntemplate <int N = hid\\\nden(0)> struct Box {};\n",
    b"template <int N = gr\xfc()> struct Box {};\n"], ids=["body", "split head", "head"])
def test_a_template_in_a_file_of_an_unknown_code_page_can_use_any_name(text):
    line = text[:text.index(b"template")].count(b"\n") + 1
    rows = {"template_heads": table("class_name,path,line", ("Box<N>", "other.h", str(line)))} if b"Box" in text else {
        "templates": [("lost", ("other.h", line, line))]}
    found = damage(USE, ("expression", "function", 2, 4, 3, 3), files={"other.h": text}, **rows)
    assert "other.h" in found.unread and FILE in found.wide


def test_a_name_in_the_head_of_a_class_can_go_on_in_the_next_line():
    found = damage("void f() {\n Box<> b;\n}\n", ("expression", "function", 1, 3, 2, 2),
                   files={"k.h": "template <int N = hid\\\nden(0)> struct Box {};\n"}, named_types=types(("Box", "Box<N>")),
                   template_heads=table("class_name,path,line", ("Box<N>", "k.h", "1")))
    assert "hidden" in found.words and not found.unread


def test_a_template_in_a_file_without_a_text_can_use_any_name():
    found = damage("void f() { gone(1); }\n", ("expression", "function", 1, 1), files={"gone.h": ""},
                   templates=[("gone", ("gone.h", 1, 1))], texts=lambda path: [b"void f() { gone(1); }\n"] if path == FILE else [])
    assert "gone.h" in found.unread and FILE in found.wide and "gone" in found.words


@pytest.mark.parametrize(("before", "column", "wide"), [
    (b"int a; ", 8, False), (b"int \xc3\xbc; ", 8, True), (b"int \xc3\xbc; ", 9, True), (b"/* a */ ", 9, True), (b"/* \xfc */ ", 9, True),
    (b'use("a"); ', 11, True), (b"\xef\xbb\xbfint a; ", 8, True), (b"\xef\xbb\xbf", 1, False), (b"\t", 2, False), (b"", 90, True)],
    ids=["code", "bytes", "characters", "comment", "comment with a letter", "literal", "mark and code", "mark", "tab", "beyond the line"])
def test_a_column_only_means_something_after_plain_text(before, column, wide):
    """What is before the function in its line can end with a bracket or a statement of something else."""
    text = before + b"void f() { lost(); }\n"
    rows = [{"kind": "expression", "path": FILE, "region": "function", "first": "1", "column": str(column), "last": "1", "lost_first": "1",
             "lost_last": "1", "detail": "", "compiled": FILE}]
    found = damage(text)
    assert not found.wide
    found = assess({}, Source(lambda path: [text], [FILE], lambda name: rows if name == "damage" else [], lambda key: key, (), Templates()))
    assert (FILE in found.wide) == wide and "lost" in found.words


def test_a_comment_can_take_a_directive_to_the_next_line():
    """Its lines have a bracket that isn't code, so the lines of the function can't be told."""
    found = lost_in("void f() {\n#define X /*\n*/ }\n lost();\n}\nvoid far();\n", 4, last=5)
    assert FILE in found.wide and "lost" in found.words


def test_code_calls_operators_and_special_members_without_a_name():
    functions = table("class_name,function_key,token", ("Box", "ctor", ""), ("Box", "plus", "+"), ("Box", "minus", "-"), ("Part", "part", ""),
                      ("Far", "far", ""), ("", "global_equal", "=="), ("", "global_new", "new"))
    found = damage("void f() { item + 1; if (item != 2) {} }\n", ("expression", "function", 1, 1),
                   named_types=types(("item", "Box"), ("other", "Far")),
                   class_parts=table("class_name,part,kind", ("Box", "Part", "member")), class_functions=functions,
                   default_calls=table("name,function_key,called_key", ("f", "f()", "default"), ("g", "g()", "other_default")))
    assert found.unnamed.keys() == {"ctor", "plus", "part", "global_equal", "default"}


def test_a_template_that_only_lost_code_uses_can_call_what_its_source_names():
    text = "template <class T> void wrap(T v) { inner(v); }\ntemplate <class T> void inner(T v) { end(v); }\nvoid f() { kept(); wrap(1); }\n"
    templates = [("wrap", (FILE, 1, 1)), ("inner", (FILE, 2, 2))]
    assert "end" in damage(text, ("expression", "function", 3, 3), templates=templates).words
    # If only another line is lost, the database has the instance and its calls.
    text = text.replace("wrap(1);", "wrap(1);\nlost();")
    found = damage(text, ("expression", "function", 3, 4, 4, 4), templates=templates)
    assert {"wrap", "lost"} <= found.words.keys() and "inner" not in found.words


def test_two_templates_on_the_same_lines_both_give_what_is_around_them():
    """The names come from sets, so the result cannot depend on which one is read first."""
    text = "template <class T> void make(T v) { fill(v); }\nvoid f() { box; make(1); }\n"
    found = damage(text, ("expression", "function", 2, 2), templates=[("make", (FILE, 1, 1)), ("Table<T>::fill", (FILE, 1, 1))],
                   named_types=types(("box", "Table<Item>")), class_parts=table("class_name,part,kind", ("Table<Item>", "Outer", "around")))
    assert "Outer" in found.classes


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
    rows = {"place_classes": around(("Box", "around")), "class_functions": objects("Box", "Part"),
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
                    place_classes=around(("Box", "around")))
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


@pytest.mark.parametrize(("text", "line", "used"), [
    ("Made f(int a)\n{\n if (a) {\n  return {bad, 1};\n }\n use();\n}\n", 4, True),
    ("auto f(int a) -> Made {\n return {bad, 1};\n}\n", 2, True),
    ("#define GIVE(x) BACK {x}\n#define BACK return\nMade f() {\n GIVE(bad);\n}\n", 4, True),
    ("void f() {\n auto g = [] (int a) -> Made { return {bad, a}; };\n}\n", 2, True),
    ("void f() {\n struct G {\n  Made g() {\n   return {bad, 1};\n  }\n };\n}\n", 4, True),
    ("Made f(int a)\n{\n use(bad);\n return {a, 1};\n}\n", 3, False),
])
def test_a_lost_return_makes_the_result_of_the_functions_around_it(text, line, used):
    """Its type is only in the head."""
    first = 1 + text.count("#define")
    rows = {"named_types": types(("Made", "Made")), "class_functions": objects("Made")}
    assert lost_in(text, line, first=first, **rows).unnamed.keys() == ({"Made()"} if used else set())


def test_a_lost_return_makes_a_result_whose_type_has_another_name_in_the_source():
    rows = {"place_classes": around(("Made", "result")), "class_functions": objects("Made")}
    text = "T f() {\n use(bad);\n return {bad, 1};\n}\n"
    assert [lost_in(text, line, **rows).unnamed.keys() for line in (2, 3)] == [set(), {"Made()"}]


@pytest.mark.parametrize("rows", [
    {"place_classes": around(("Item", "argument"))},
    {"place_classes": around(("Box<Item>{Item}", "around")),
     "class_parts": table("class_name,part,kind", ("Box<Item>{Item}", "Item", "argument"), ("Box<Item>{Item}", "Base", "base"))}])
def test_code_in_an_instance_has_other_names_for_the_arguments_of_the_template(rows):
    functions = objects("Item", "Base", "Box<Item>{Item}")
    assert lost_in("void f() {\n new (p) T(bad);\n}\n", 2, class_functions=functions, **rows).unnamed.keys() == {"Item()"}


def test_every_instance_in_a_file_that_counts_whole_can_use_its_arguments():
    rows = {"place_classes": table("path,first,column,class_name,kind", (FILE, "2", "9", "Item", "argument"), ("b.cpp", "2", "9", "Far", "argument"))}
    found = damage("int a;\ntemplate<class T> void f(T* p) { p->~T(); }\n", ("nowhere", "", 0, 0), class_functions=objects("Item", "Far"), **rows)
    assert found.wide and found.unnamed.keys() == {"Item()"}


def test_objects_in_the_class_around_lost_code_are_made_with_an_object_that_has_them_too():
    """The code is in `Box`, so that it can name what is in it. That is no reason to skip a `Box` in another object."""
    parts = table("class_name,part,kind", ("Crate", "Box", "member"), ("Box", "Lid", "member"))
    found = lost_in("void Box::f() {\n crate + bad;\n}\n", 2, place_classes=around(("Box", "around")), class_parts=parts,
                    named_types=types(("crate", "Crate")), class_functions=objects("Crate", "Box", "Lid"))
    assert found.unnamed.keys() == {"Crate()", "Box()", "Lid()"}


def test_a_parameter_that_a_call_does_not_give_counts_for_calls_without_a_name():
    functions = objects("Box") + table("class_name,function_key,token", ("Run", "run", "()"), ("Far", "far", "()"))
    rows = {"named_types": types(("take", "Box"), ("run", "Run")), "class_functions": functions,
            "default_calls": table("name,function_key,called_key", ("Box", "Box()", "helper"), ("", "run", "other"), ("", "far", "unused")),
            "result_types": table("function_key,class_name", ("helper", "Part")), "class_parts": table(
                "class_name,part,kind", ("Part", "Lid", "member"))}
    rows["class_functions"] += objects("Part", "Lid")
    assert lost_in("void f() { take(bad, 1); }\n", 1, **rows).unnamed.keys() == {"Box()", "helper", "Part()", "Lid()"}
    assert lost_in("void f() { run(bad); }\n", 1, **rows).unnamed.keys() == {"run", "other"}


@pytest.mark.parametrize(("text", "used"), [
    ("item + \"x\" + bad;", "Item+ Str() Opt()"),       # one conversion to a parameter of the operator, and what is in that object
    ("item + bad(Item{1, \"x\"});", "Item+ Str() Opt() Source()"),    # one more for each `{`
    ("if (item + bad) { }", "Item+ Str() Opt()"),
])
def test_lost_code_can_make_the_parameters_of_what_it_calls_without_a_name(text, used):
    rows = {"named_types": types(("item", "Item")), "class_parts": table("class_name,part,kind", ("Str", "Opt", "member")),
            "class_functions": objects("Item", token="+") + objects("Str", "Opt", "Source", "Far"),
            "parameter_types": table("function_key,class_name", ("Item()", "Str"), ("Str()", "Source"), ("Far()", "Item"))}
    assert lost_in(f"void f() {{ {text} }}\n", 1, **rows).unnamed.keys() == {
        name.replace("+", "()") for name in used.split()}


def test_lost_code_can_make_the_parameters_of_a_function_that_it_names():
    rows = {"named_types": types(("take", "Str")), "class_functions": objects("Str", "Source", "Far"),
            "parameter_types": table("function_key,class_name", ("Str()", "Source"), ("Source()", "Far"))}
    assert lost_in("void f() { take(\"x\", bad); }\n", 1, **rows).unnamed.keys() == {"Str()", "Source()"}


def test_a_parameter_can_be_the_only_use_of_an_instance_of_a_template():
    """The constructor is a template without an instance, so only its source tells what it calls."""
    text = "void f() { take(bad); }\ntemplate <class U> Opt(U v) { fill(v); }\n"
    rows = {"named_types": types(("take", "Item"), ("fill", "Filled", "Opt")), "class_functions": objects("Item", "Opt<Str>{Str}", "Str", "Filled"),
            "template_heads": table("class_name,path,line", ("Opt", "none.h", "1")),
            "class_parts": table("class_name,part,kind", ("Opt<Str>{Str}", "Str", "argument")),
            "templates": [("Opt<Str>{Str}()", (FILE, 2, 2))],
            "parameter_types": table("function_key,class_name", ("Item()", "Opt<Str>{Str}"))}
    found = lost_in(text, 1, **rows, last=1)
    assert {"Str()", "Opt<Str>{Str}()"} <= found.unnamed.keys() and "fill" in found.words
    assert found.names("Opt<Str>::fill", False)


@pytest.mark.parametrize("text", ["co_await start();", "WAIT(start());"])
def test_a_coroutine_calls_the_functions_of_its_promise_and_of_what_it_waits_for(text):
    rows = {"named_types": types(("promise_type", "Task::promise_type", "Task"), ("initial_suspend", "Waiter", "Task::promise_type"),
                                 ("other", "Other", "Task")),
            "class_functions": objects("Task::promise_type", "Waiter", "Other") + table("class_name,function_key,token", ("", "wait", "co_await"))}
    found = damage(f"Task f() {{\n {text}\n}}\n", ("expression", "function", 1, 3, 2, 2), files={"a.h": "#define WAIT(x) co_await x\n"}, **rows)
    assert found.wide.keys() >= {FILE} and found.unnamed.keys() == {"Task::promise_type()", "Waiter()", "wait"}
    assert {"await_ready", "return_void", "unhandled_exception", "get_return_object_on_allocation_failure"} <= found.words.keys()
    assert found.names("Waiter::await_resume", False) and not found.names("Other::await_resume", False)


@pytest.mark.parametrize("text", [
    "template <class A>\nMade\nBox<A>::\nf(Bad a) {\n}\n", "Made\n#if X\n__declspec(a)\n#endif\nf(Bad a) {\n}\n",
    "Box<Made, int{\n3}>\nf(Bad a) {\n}\n", "Box<Made, int{\ng(3)}> f(Bad a) {\n}\n", "Box<Made, int{3}\n, 4>\nf(Bad a) {\n}\n",
    "Box<Made, [] {\n g();\n}>\nf(Bad a) {\n}\n", "struct { Made made; }\nf(Bad a) {\n}\n"])
def test_the_lines_before_a_lost_name_are_lost_too(text):
    line = text[:text.index("f(Bad")].count("\n") + 1
    rows = {"named_types": types(("Made", "Made"), ("Far", "Far")), "class_functions": objects("Made", "Far")}
    found = damage("int x = Far();\n" + text, ("signature", "function", line + 1, line + 2), **rows)
    assert found.unnamed.keys() == {"Made()"}


@pytest.mark.parametrize("before", [
    "int g() { Far(); }", "int g() {\n Far();\n}", "int g() const\n{ if (x) Far(); }", "A::A() : far{Far()} {}", "namespace a { int x = Far(); }",
    "int x = Far();\nnamespace a {", "struct Far {};\npublic:"])
def test_a_declaration_does_not_start_in_the_one_before(before):
    line = before.count("\n") + 2
    found = damage(before + "\nint f(Bad a) {\n}\n", ("signature", "function", line, line + 1), named_types=types(("Far", "Far")),
                   class_functions=objects("Far"))
    assert not found.unnamed


@pytest.mark.parametrize("text", ["item<:bad:>;", "item<:bad];", "INDEX(item);"])
def test_brackets_can_be_written_in_another_way(text):
    files = {"a.h": "#define INDEX(x) x<:bad:>\n"}
    rows = {"named_types": types(("item", "Item")), "class_functions": objects("Item", token="[]") + objects("Far", token="[]")}
    assert lost_in(f"void f() <% {text} %>\nvoid g() {{ far(); }}\n", 1, last=1, files=files, **rows).unnamed.keys() == {"Item()"}
    assert not lost_in("void f() { g<::item>(); }\n", 1, **rows).unnamed


@pytest.mark.parametrize("text", [
    "auto\n  [a, b] = bad;", "const auto& [a, b] = bad;", "auto const\n&\n[a, b] = bad;", "VALUE [a, b] = bad;", "auto PAIR = bad;"])
def test_a_binding_calls_get_in_any_layout(text):
    files = {"a.h": "#define VALUE const auto&\n#define PAIR [a, b]\n"}
    count = text.count("\n") + 1
    found = damage(f"void f() {{\n{text}\n}}\n", ("expression", "function", 1, count + 2, 2, 2), files=files)
    assert "get" in found.words
    assert "get" not in lost_in("void f() {\n auto x = a[bad];\n}\n", 2).words


def test_the_arguments_of_a_macro_that_joins_names_can_start_in_another_line():
    files = {"a.h": "#define JOIN(a, b) a##b\n"}
    text = "void f() { bad(JOIN\n (one,\n two)()); }\nvoid g() { three; }\n"
    found = damage(text, ("expression", "function", 1, 3), files=files, names=["onetwo", "onethree"])
    assert "onetwo" in found.words and "onethree" not in found.words
