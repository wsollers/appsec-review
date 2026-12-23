"""A definition that is still in the source is found, however it is written or compiled."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination.inventory import SnapshotInventory
from appsec_review.lean.determination.source_search import SourceSearch, find_definitions, source_name

from .examples import PATH, Target, function

BEFORE = Target()
AFTER = BEFORE.changed("two", function("serve", 21, "serve"), removed=("parse",))


def search(*files: tuple[str, str | bytes | None], names: tuple[str, ...] = ("parse",),
           after: SnapshotInventory = AFTER.graph.inventory) -> SourceSearch:
    rows = [(path, text.encode() if isinstance(text, str) else text) for path, text in files]
    return find_definitions(names, rows, before=BEFORE.graph.inventory, after=after)


def remaining(text: str, path: str = PATH, name: str = "parse") -> int | None:
    return search((path, text), names=(name,)).remaining((name,))


@pytest.mark.parametrize("text", [
    pytest.param("int parse(int n) { return n; }", id="plain"),
    pytest.param("#if 0\nint parse(int n)\n{\n}\n#endif", id="excluded"),
    pytest.param("int parse(n)\n    int n;\n{ return n; }", id="old-style"),
    pytest.param("Packet::parse(int n) noexcept : size(n) { }", id="initializer"),
    pytest.param("auto parse(int n) -> std::vector<int>\n{\n}", id="trailing-return"),
    pytest.param("template <> int parse<int>(int n) { return n; }", id="specialized"),
    pytest.param("Packet::parse() = default;", id="defaulted"),
    pytest.param("TEST(Suite, parse) { }", id="macro-names-it"),
    pytest.param("HANDLER(parse)(int n) { }", id="macro-with-parameters"),
    pytest.param("int (parse)(int n) { return n; }", id="bracketed-name"),
    pytest.param("#define parse(n) ((n) + 1)", id="macro"),
    pytest.param("int parse(int n) /* { */ // ;\n{ }", id="comment-between"),
    pytest.param('int a = \'"\';\nint parse(int n) { return n; }', id="quote-character-before"),
    pytest.param("int parse(int n)\r\n{\r\n}\r\n", id="windows-lines"),
])
def test_a_definition_is_found(text: str) -> None:
    assert remaining(text) == 1


@pytest.mark.parametrize("text", [
    pytest.param("int parse(int n);", id="declaration"),
    pytest.param("void f() { if (parse(1)) { g(); } }", id="call-in-condition"),
    pytest.param("void f() { parse(1); { g(); } }", id="call"),
    pytest.param("void f() { packet.parse(1) { } }", id="member-call"),
    pytest.param("// int parse(int n) { return n; }", id="line-comment"),
    pytest.param("/* int parse(int n) { return n; } */", id="block-comment"),
    pytest.param('auto s = "int parse(int n) { return n; }";', id="string"),
    pytest.param('auto s = R"x(int parse(int n) { return n; })x";', id="raw-string"),
    pytest.param("int parse_all(int n) { return n; }", id="longer-name"),
    pytest.param("int parse = 1;", id="variable"),
])
def test_other_uses_of_the_name_are_not_definitions(text: str) -> None:
    assert remaining(text) == 0


def test_an_assembler_label_is_a_definition_only_in_assembler() -> None:
    assert remaining("parse:\n  ret\n", "src/packet.S") == 1
    assert remaining("void f() {\nparse:\n  return;\n}") == 0


def test_a_function_that_was_there_before_is_not_the_missing_one() -> None:
    """``Other::parse`` is compiled before and after, so finding it does not keep ``parse`` alive."""
    other = replace(function("other_parse", 1, "other"), qualified_name="Other::parse")
    before, after = BEFORE.changed("one", other), AFTER.changed("two", other)
    text = "int Other::parse(int n)\n{ return n; }\n"
    found = find_definitions(["parse"], [(PATH, text.encode())], before=before.graph.inventory,
                             after=after.graph.inventory)
    assert [row.other_function for row in found.definitions] == ["Other::parse"] and found.remaining(["parse"]) == 0
    renamed = find_definitions(["parse"], [(PATH, text.encode())], before=BEFORE.graph.inventory,
                               after=after.graph.inventory)
    assert renamed.remaining(["parse"]) == 1


def test_nothing_is_called_absent_when_the_search_was_incomplete() -> None:
    hidden = search(("src/secret.cpp", None), (PATH, "int x;"))
    assert hidden.unreadable == ("src/secret.cpp",) and hidden.remaining(["parse"]) is None
    assert search(("src/secret.cpp", None), (PATH, "int parse() { }")).remaining(["parse"]) == 1
    complete = search((PATH, "parse(1);"))
    assert complete.remaining(["parse"]) == 0 and dict(complete.mentions) == {"parse": 1} and complete.files == 1
    assert complete.remaining(["parse", None]) is None and complete.remaining([]) is None


@pytest.mark.parametrize(("qualified_name", "expected"), [
    ("net::Packet::parse", "parse"),
    ("Table<std::pair<int, A<B>>>::find", "find"),
    ("find<std::pair<int, int>>", "find"),
    ("Packet::~Packet", "~Packet"),
    ("Packet::operator==", "operator=="),
    ("Packet::operator ()", "operator()"),
    ("Packet::operator<", "operator<"),
    ("parse(int)::(lambda)::operator()", None),
    ("Packet::operator std::string", None),
], ids=["scoped", "class-template", "function-template", "destructor", "equality", "call", "less", "lambda",
        "conversion"])
def test_the_name_to_look_for(qualified_name: str, expected: str | None) -> None:
    row = replace(function("symbol", 1, "body"), qualified_name=qualified_name)
    assert source_name(row) == expected
    assert source_name(replace(row, compiler_generated=True)) is None


def test_an_operator_is_found_by_its_symbol() -> None:
    text = "bool Packet::operator ==(const Packet &other) const { return a == other.a; }"
    assert remaining(text, name="operator==") == 1 and remaining(text, name="operator=") == 0


def test_locations_are_reported_by_line() -> None:
    found, = search((PATH, "// one\n\nint parse(int n)\n{\n}\n")).definitions
    assert (found.path, found.line) == (PATH, 3)
