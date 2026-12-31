"""A name that an answer calls missing is looked for in every file, and only a complete search says that it is nowhere."""
from __future__ import annotations

import errno
from types import SimpleNamespace

import pytest

from appsec_review.owasp_workbench import named_code, side_context, subject_selection
from appsec_review.owasp_workbench.read_focus import SourceText
from appsec_review.owasp_workbench.whole_source import MAX_PARSED, WholeSource, choose

FILES = {
    "engine/queue.h": """#pragma once
namespace engine {
constexpr int kMaxItems = 64;
enum class Kind { kFirst, kSecond };
class Queue : public Base {
public:
    Queue();
    explicit Queue(int size) : m_size(size) {}
    Queue(const Queue &) = delete;
    int Size() const;
    void Add(int size);
private:
    int m_size = 0;
    unsigned short m_count;
};
}
""",
    "engine/queue.cpp": """#include "queue.h"
// Queue::Lost() { } is only spoken of
namespace engine {
Queue::Queue() {
    m_size = 1;
}
#ifdef SMALL
int Queue::Size() const {
#else
int Queue::Size() const
{
#endif
    return m_size;
}
}
""",
    "engine/base.h": "class Base {\npublic:\n    bool Ready() { return true; }\n    void Stop();\nprotected:\n    char *m_name;\n};\n",
    "game/first.cpp": "static const int kLimit = 4;\nbool First::Check(int a) {\n    return a < kLimit;\n}\n",
    "game/second.cpp": "static const int kLimit = 8;\nbool Second::Check(int a) {\n    return Check(a - 1) && a < kLimit;\n}\n",
    "game/use.cpp": "void Use() {\n    if (Check(1)) {\n        Missing();\n    }\n    MadeBy(2);\n    Spoken();\n}\n",
    "game/made.cpp": "DEFINE_HANDLER(MadeBy)\n",
    "game/value.h": "#ifdef WIDE\n#define ROWS 32\n#else\n#define ROWS 16\n#endif\n",
    "tool/build.lua": "Spoken = 1\n",
}


def whole(files=FILES, broken=None, root=None, **about):
    def read(identity):
        if identity == broken:
            raise ValueError("not readable")
        lines, language = files[identity].removesuffix("\n").split("\n"), subject_selection.subject_language(identity)
        return SourceText(identity, "s", lines, subject_selection.parse_subjects(files[identity], language=language)
                          if language else (), language, None)

    return WholeSource([SimpleNamespace(path=path, identity=path, language=None, **about.get(path, {})) for path in files],
                       open_source=read, root=root)


@pytest.mark.parametrize("name, own, match, places", [
    ("Queue::Size", "", "named", [("engine/queue.cpp", (10, 14))]),
    ("engine::Queue::Size", "", "named", [("engine/queue.cpp", (10, 14))]),
    ("Queue::Ready", "", "in_base_class", [("engine/base.h", (3, 3))]),
    ("Ready", "Queue", "in_base_class", [("engine/base.h", (3, 3))]),
    ("Size", "", "only_definition", [("engine/queue.cpp", (10, 14))]),
    ("Use", "", "only_definition", [("game/use.cpp", (1, 7))]),
    ("Queue", "", "only_definition", [("engine/queue.h", (5, 15))]),
    ("Queue::Queue", "", "one_of_several", [("engine/queue.cpp", (4, 6)), ("engine/queue.h", (8, 8))]),
    ("kMaxItems", "", "only_definition", [("engine/queue.h", (3, 3))]),
    ("kSecond", "", "only_definition", [("engine/queue.h", (4, 4))]),
    ("Check", "", "one_of_several", [("game/first.cpp", (2, 4)), ("game/second.cpp", (2, 4))]),
    ("Second::Check", "", "named", [("game/second.cpp", (2, 4))]),
    ("Check", "Second", "one_of_several", [("game/second.cpp", (2, 4))]),
    ("kLimit", "", "one_of_several", [("game/first.cpp", (1, 1)), ("game/second.cpp", (1, 1))]),
], ids=lambda value: value if isinstance(value, str) else "")
def test_a_definition_is_found_in_any_file(name, own, match, places):
    found = choose(whole(), name, own)
    assert (found.match, sorted((place.path, place.lines) for place in found.places)) == (match, places)


@pytest.mark.parametrize("name", ["Queue::Lost", "Missing", "MadeBy", "Spoken", "return", "ROWS", "Stop"])
def test_what_only_has_the_name_is_no_definition(name):
    assert choose(whole(), name) is None


@pytest.mark.parametrize("name, nowhere", [
    ("Missing", True), ("Queue::Lost", True), ("Queue::Stop", True), ("Gone::Check", True), ("Nowhere::Never", True),
    ("Queue::Size", False), ("Queue::Ready", False), ("Check", False),
    ("engine", False), ("m_size", False), ("Queue::m_count", False), ("size", False),  # declared, though not defined
    ("MadeBy", False),  # a macro can define it
    ("Spoken", False),  # in a file that isn't parsed
    ("ROWS", False),
])
def test_only_a_complete_search_says_that_a_name_is_nowhere(name, nowhere):
    assert whole().nowhere(name) is nowhere


def test_a_file_that_cannot_be_read_leaves_the_search_open():
    assert not whole(broken="game/value.h").nowhere("Missing")
    found = choose(whole(broken="game/value.h"), "Size")
    assert (found.match, found.complete) == ("one_of_several", False)


def test_a_definition_outside_the_reviewed_code_leaves_the_search_open():
    source = whole(**{"game/first.cpp": {"disposition": "third_party"}})
    assert [place.path for place in choose(source, "Check").places] == ["game/second.cpp"]
    assert choose(source, "Check").match == "one_of_several"


def on_disk(root, files):
    """The same source with files that are read as bytes."""
    for path, data in files.items():
        (root / path).write_bytes(data)
    source = whole({path: "" for path in files})
    return WholeSource([SimpleNamespace(path=path, identity=path, language=None) for path in files],
                       open_source=source.source, root=root)


@pytest.mark.parametrize("ends", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_a_macro_that_defines_a_name_is_seen_with_any_line_ends(tmp_path, ends):
    text = "REGISTER_HANDLER(OnFoo)\n{\n}\nvoid Use() {\n    OnFoo();\n    OnBar();\n}\n"
    source = on_disk(tmp_path, {"a.cpp": text.replace("\n", ends).encode()})
    assert not source.nowhere("OnFoo") and source.nowhere("OnBar")


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-8-sig"])
def test_a_file_in_utf_16_is_searched_like_any_other(tmp_path, encoding):
    source = on_disk(tmp_path, {"a.cpp": "bool OnFoo(int a) {\n    return OnBar(a);\n}\n".encode(encoding)})
    assert not source.nowhere("OnFoo") and source.nowhere("OnBar")
    assert [path for path, *_ in source.holding("OnFoo")] == ["a.cpp"]


@pytest.mark.parametrize("text", [
    "#define MAKE(x) void On##x(int a) { }\nMAKE(Foo)\n",
    "int OnFoo(a, b)\nint a;\nint b;\n{\n    return a + b;\n}\n",
    "auto OnFoo(int a) -> decltype(g(a)) {\n    return g(a);\n}\n",
    "int (OnFoo)(int a) {\n    return a;\n}\n",
    "using lib::OnFoo;\n",
], ids=["pasted", "old-style", "decltype", "in-brackets", "using"])
def test_a_name_in_a_form_that_is_not_understood_is_not_called_undefined(text):
    source = whole({"made.cpp": text, "use.cpp": "void Use() {\n    OnFoo(1);\n    OnBar(1);\n}\n"})
    assert not source.nowhere("OnFoo") and choose(source, "OnFoo") is None
    assert source.only_unclear("OnFoo") and source.nowhere("OnBar") and not source.only_unclear("OnBar")


def test_a_name_that_too_many_files_define_is_not_chosen():
    many = {f"app/f{number}.cpp": f"bool C{number}::Run() {{\n    return true;\n}}\n" for number in range(MAX_PARSED + 1)}
    assert choose(whole(many), "Run") is None and not whole(many).nowhere("Run")
    assert choose(whole(many), "C3::Run").match == "named"


def test_a_failing_disk_is_not_a_file_without_the_name():
    def broken(identity):
        raise OSError(errno.EIO, "disk")

    source = WholeSource([SimpleNamespace(path="a.cpp", identity="a.cpp", language=None)], open_source=broken)
    with pytest.raises(OSError, match="disk"):
        source.look("Check")


@pytest.mark.parametrize("name, lines", [
    ("m_size", [(13, 13)]), ("m_count", [(14, 14)]), ("m_name", [(6, 6)]), ("Stop", [(4, 4)]), ("size", []), ("Lost", []),
])
def test_the_declaration_of_a_member_is_found_in_the_class_or_its_base(name, lines):
    assert [place.lines for place in whole().declared("Queue", name)] == lines


def given(name, *, source=None, own="", listed=(), held=()):
    return named_code.entries(source or whole(), [name], own=own, path="game/use.cpp", listed=listed, held=held, hide=str)


def test_a_member_that_two_bases_define_is_not_chosen():
    files = {"left.h": "class Left {\npublic:\n    int Size() { return 1; }\n    int Only() { return 1; }\n};\n",
             "right.h": "class Right {\npublic:\n    int Size() { return 2; }\n};\n",
             "both.h": "class Both : public Left, public Right {\n    int m_own;\n};\n"}
    source = whole(files)
    assert source.inherited("Both", "Size") is None
    assert source.inherited("Both", "Only")[0] == "Left"


def test_one_definition_is_given_with_how_it_was_found():
    entry, = given("Queue::Size")
    assert (entry["found_as"], entry["path"], entry["lines"]) == ("named", "engine/queue.cpp", [10, 14])
    assert "return m_size" in entry["text"] and entry["conditions"] and not side_context.is_possible(entry)


def test_of_several_definitions_each_is_only_possible():
    assert [(entry["one_of"], side_context.is_possible(entry)) for entry in given("kLimit")] == [(2, True), (2, True)]
    one, = given("kLimit", listed=["game/first.cpp"])
    assert side_context.is_possible(one) and one["other_places"] == [{"path": "game/first.cpp", "line": 1}]
    one, = given("kLimit", held=[("game/first.cpp", 1, 4)])
    assert side_context.is_possible(one) and one["one_of"] == 2


@pytest.mark.parametrize("name, file", [("kLimit", "game/first.cpp"), ("First::Check", "game/first.cpp"), ("Use", "game/use.cpp")])
def test_a_definition_that_can_not_be_read_is_named(name, file, tmp_path):
    for path, text in FILES.items():
        (tmp_path / path).parent.mkdir(exist_ok=True)
        (tmp_path / path).write_text(text)
    found = given(name, source=whole(broken=file, root=tmp_path))
    assert found[-1]["also_not_shown"] == [f"{name} at {file}"] and all(map(side_context.is_possible, found))
    assert not any("also_not_shown" in entry for entry in given(name))


def test_a_file_without_any_text_is_named_with_code_that_was_found():
    source = whole(broken="game/first.cpp")
    assert given("kLimit", source=source)[-1]["also_not_shown"] == ["kLimit at game/first.cpp"]
    assert not given("Unknown", source=source)


@pytest.mark.parametrize("mark", ["\f", "\u2028"])
def test_only_a_line_feed_ends_a_line(mark):
    found = choose(whole({"a.cpp": f"// one{mark}page\nint Use() {{\n    return 1;{mark}\n}}\n"}), "Use")
    assert [place.lines for place in found.places] == [(2, 4)]


def test_a_namesake_of_another_class_is_only_possible():
    assert {side_context.is_possible(entry) for entry in given("Gone::Check")} == {True}


def test_a_definition_with_another_qualified_name_than_the_written_one_is_only_possible():
    entry, = given("vendor::Queue::Size")
    assert (entry["name"], entry["looked_for"], entry["match"]) == ("engine::Queue::Size", "vendor::Queue::Size", "possible")
    for name in ("engine::Queue::Size", "Queue::Size"):
        entry, = given(name)
        assert "looked_for" not in entry and "match" not in entry


def test_names_beyond_the_limit_are_listed_and_only_those_that_gave_something_count():
    names = [f"kValue{number}" for number in range(named_code.MAX_NAMES + 3)]
    source = whole({"a.cpp": "".join(f"static const int {name} = 1;\n" for name in names)})
    found = named_code.entries(source, ["kGone", *names], own="", path="b.cpp", listed=(), held=(), hide=str)
    assert [entry["name"] for entry in found[:-1]] == names[:named_code.MAX_NAMES]
    assert found[-1]["not_looked_for"] == names[-3:] and side_context.is_possible(found[-1])
    assert all(name in found[-1]["text"] for name in names[-3:])


def test_a_macro_and_a_member_without_a_body_are_given_too():
    macro, = given("ROWS")
    assert [one["definition"] for one in macro["definitions"]] == ["#define ROWS 32", "#define ROWS 16"]
    member, = given("Queue::m_count")
    assert (member["found_as"], member["text"].strip()) == ("declared", "unsigned short m_count;")


@pytest.mark.parametrize("said, known, wanted", [
    ("Queue::Size is not shown and kLimit is unknown", [], ["Queue::Size", "kLimit"]),
    ("engine::Queue::Size and Size", [], ["engine::Queue::Size"]),
    ("Queue::Size", ["engine::Queue::Size"], []),
    ("Queue::Size", ["Stack::Size"], ["Queue::Size"]),
    ("Size", ["Stack::Size"], []),
    ("the size in RowTable.cpp and std::string::find", [], []),
])
def test_what_an_answer_names_is_looked_for_once(said, known, wanted):
    assert named_code.wanted(said, {"Size", "kLimit", "size", "find", "RowTable"}, known) == wanted


def test_only_files_with_every_whole_word_are_looked_at():
    source = whole({"a.cpp": "int Rows;\nTable t;", "b.cpp": "int RowsLeft; Table t;", "c.cpp": "int Rows;", "d.cpp": ""}, "d.cpp")
    assert [(path, text) for path, *_, text in source.holding("Rows", "Table")] == [("a.cpp", "int Rows;\nTable t;"), ("d.cpp", None)]
