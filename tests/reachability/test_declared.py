"""The operator's list of functions that receive outside data, as roots of the reachability core."""
from __future__ import annotations

import pytest

from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.reachability import Edge, Function, Root
from appsec_review.reachability.declared import declared_roots, split_name

from .test_reachability_core import MAIN, ask, build, result

ORDERS = "src/shop/Orders.cpp"
CODEC = "src/shop/Codec.cpp"


def entries(*rows):
    return parse_declared_entry_points({"entries": list(rows)}).entries


def function(key, name, path=ORDERS, line=1, has_body=True):
    return Function(key, name, path, line, line + 5, has_body, False)


def matched(rows, functions, **options):
    """The key and kind of each root, and the reason and count of each problem."""
    found = declared_roots(entries(*rows), functions, **options)
    return [(root.function, root.kind) for root in found.roots], [(item.reason, item.matched) for item in found.problems]


def test_only_a_certain_entry_proves_that_outside_data_reaches_the_code_below(tmp_path):
    functions = [function("place", "shop::PlaceOrder::Execute(const shop::Customer &)"),
                 function("codec", "shop::Codec::Serialize", CODEC, 20), function("console", "shop::Console::Run", CODEC, 40)]
    found = declared_roots(entries(
        {"function": "*::Execute", "path": "src/shop/*.cpp", "parameter": -1, "parameter_type": "const Customer&",
         "sender": "logged_in_user"},
        {"function": "Codec::Serialize", "path": CODEC, "certain": False},
        {"function": "Console::Run", "path": CODEC, "sender": "local_user", "parameter": "line"}), functions)
    assert not found.problems and not found.gaps()
    store = build(tmp_path / "s", [("place", "price"), ("codec", "read"), ("console", "split"), ("dead", "dead2")],
                  [MAIN, *found.roots], functions=functions)
    price, read, split, codec, dead = ask(store, "price", "read", "split", "codec", "dead2")

    assert result(price) == ("reachable", "call_path", [])
    root = price["builds"][0]["root"]
    assert (root["source"], root["path"], root["line"]) == ("network", ORDERS, 1)
    assert root["detail"] == "declared by the operator; sender: logged_in_user; parameter: the object itself"
    for answer in (read, split, codec):
        assert result(answer) == ("unknown", None, ["input_path_not_shown"])
    assert "not certain" in read["builds"][0]["root"]["detail"]
    assert split["builds"][0]["root"]["detail"] == "declared by the operator; sender: local_user; parameter: line"
    assert dead["result"] == "not_reachable"


@pytest.mark.parametrize(("name", "parts", "parameters"), [
    ("shop::Queue<shop::Item<int> >::Push", ("shop", "Queue", "Push"), None),
    ("void shop::Queue<int>::Push<char>(const Item<int> &, int) const", ("shop", "Queue", "Push"), "const Item<int> &, int"),
    ("(anonymous namespace)::Queue::Push(int)", ("Queue", "Push"), "int"),
    ("shop::`anonymous namespace'::Queue::Push", ("shop", "Queue", "Push"), None),
    ("run(int)::Local::Push()", ("run", "Local", "Push"), ""),
    ("std::string Queue::Push[abi:cxx11](void (*)(int))", ("Queue", "Push"), "void(*)(int)"),
    ("Queue::~Queue()", ("Queue", "~Queue"), ""),
    ("Queue::operator()(int)", (), None),
], ids=["template", "signature", "unnamed", "unnamed-msvc", "local-class", "pointer", "destructor", "operator"])
def test_names_are_split_as_compilers_write_them(name, parts, parameters):
    assert split_name(name) == (parts, parameters)


def test_names_match_as_whole_parts_from_the_end():
    functions = [function("a", "shop::Orders<int>::Read"), function("b", "MyOrders::Read", line=20),
                 function("c", "Orders::Read::Next", line=40), function("d", "Orders::ReadAll", line=60)]
    assert matched([{"function": "Orders::Read", "path": ORDERS}], functions) == ([("a", "untrusted_input")], [])


def test_paths_match_whatever_the_slashes_and_on_windows_whatever_the_case():
    functions = [function("a", "Orders::Read", "Src\\Shop\\Orders.cpp"), function("b", "Orders::Read", "src/shop/sub/deep/Orders.cpp")]
    row = {"function": "Orders::Read", "path": ORDERS}
    assert matched([row], functions) == ([], [("file_not_in_build", 0)])
    assert matched([row], functions, windows_paths=True)[0] == [("a", "untrusted_input")]
    assert matched([{**row, "path": "src/*/Orders.cpp"}], functions, windows_paths=True)[0] == [("a", "untrusted_input")]
    assert len(matched([{**row, "path": "src/**/Orders.cpp"}], functions, windows_paths=True)[0]) == 2


def test_overloads_need_the_type_of_the_parameter():
    functions = [function("a", "Orders::Read(const net::Message &)"), function("b", "Orders::Read(int)", line=20)]
    row = {"function": "Orders::Read", "path": ORDERS, "parameter": "message"}
    assert matched([row], functions) == ([("a", "local_input"), ("b", "local_input")], [("overload_not_known", 2)])
    assert matched([{**row, "parameter_type": "Message&"}], functions) == ([("a", "untrusted_input")], [])
    bare = [function("a", "Orders::Read")]
    assert matched([{**row, "parameter_type": "Message&"}], bare) == ([("a", "local_input")], [("parameter_type_not_checked", 1)])


def test_an_entry_without_certain_roots_is_reported(tmp_path):
    functions = [function("a", "A::Run"), function("b", "B::Run", line=20), function("c", "C::Stop", has_body=False)]
    family = {"function": "*::Run", "path": ORDERS}
    assert matched([family], functions, limit=2)[1] == []
    assert matched([family], functions, limit=1) == ([("a", "local_input"), ("b", "local_input")], [("too_many_matches", 2)])
    rows = [{"function": "C::Stop", "path": ORDERS}, {"function": "D::Run", "path": ORDERS}, {"function": "A::Run", "path": "x.cpp"}]
    found = declared_roots(entries(*rows), functions)
    assert not found.roots
    assert {item.entry.function: item.reason for item in found.problems} == {
        "C::Stop": "only_declared", "D::Run": "no_such_function", "A::Run": "file_not_in_build"}
    # Another build may have the file, so that one isn't a gap of this build.
    assert [(gap.kind, gap.name) for gap in found.gaps()] == [
        ("input_facts_missing", "C::Stop"), ("input_facts_missing", "D::Run")]
    store = build(tmp_path / "s", [("main", "a")], [MAIN], functions=functions, gaps=found.gaps())
    assert "input_facts_missing" in ask(store, "a")[0]["reasons"]


def test_a_certain_entry_wins_over_an_uncertain_one_for_the_same_function(tmp_path):
    functions = [function("a", "Orders::Read")]
    found = declared_roots(entries({"function": "*::Read", "path": ORDERS, "certain": False},
                                   {"function": "Orders::Read", "path": ORDERS}), functions)
    store = build(tmp_path / "s", [Edge("a", "b")], [MAIN, *found.roots], functions=functions)
    [answer] = ask(store, "b")
    assert answer["result"] == "reachable" and "not certain" not in answer["builds"][0]["root"]["detail"]
    assert all(isinstance(root, Root) for root in found.roots)