"""Who calls a function as the program stores know it: every kind of call, and what is said about the rest."""
from __future__ import annotations

import pytest

from appsec_review.reachability import Edge, Function, Root, callers
from appsec_review.reachability.callers import ProgramCallers

from .test_binary_evidence import FILE, ONE, candidates, key, program, row, target_set  # noqa: F401
from .test_reachability_core import build

INPUT = Root("serve", "untrusted_input", source="network", detail="receive")


def function(name, first, last, path="src/a.cpp", **changes):
    return Function(changes.pop("key", name), name, path, first, last, True, False)


FUNCTIONS = (function("Server::serve(int)", 1, 9, key="serve"), function("Server::forward(int)", 11, 19, key="forward"),
             function("Loader::load(int)", 21, 29, key="load"), function("Tool::check()", 31, 39, key="check"))
EDGES = (Edge("serve", "forward", "direct_call", "src/a.cpp", 5), Edge("forward", "load", "virtual_call_single", "src/a.cpp", 15),
         Edge("check", "load", "pointer_call", "src/a.cpp", 35))


def known(*stores, name="Loader::load", lines=(21, 29)):
    found = ProgramCallers(stores)
    try:
        return found.look_up("src/a.cpp", *lines, name)
    finally:
        found.close()


def test_a_call_says_how_it_is_made_and_the_way_of_the_input(tmp_path):
    found = known(build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS))
    assert [(call.how, call.certain, call.line, call.caller, call.extent, call.on_route, call.from_input)
            for call in found.calls] == [("virtual", True, 15, "forward", (11, 19), True, True),
                                         ("pointer", False, 35, "check", (31, 39), False, False)]
    assert found.route.source == "network" and [step.name for step in found.route.steps] == ["serve", "forward", "load"]
    assert [step.call and (step.call.how, step.call.line) for step in found.route.steps] == [
        ("direct", 5), ("virtual", 15), None]


def test_a_call_seen_in_both_builds_counts_once_with_the_weaker_word(tmp_path):
    possible = [*EDGES[:1], EDGES[1]._replace(kind="virtual_call"),
                EDGES[1]._replace(kind="virtual_call", target="other")]
    found = known(build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS),
                  build(tmp_path / "c", possible, [INPUT], functions=FUNCTIONS, name="client"))
    assert [(call.line, call.builds, call.certain, call.targets) for call in found.calls] == [
        (15, ("client", "server"), False, 2), (35, ("server",), False, 1)]


def test_every_instance_of_a_template_counts_but_no_other_function_there(tmp_path):
    functions = [*FUNCTIONS, function("Loader::load<int>(int)", 21, 29, key="load2"), function("reload(int)", 21, 29, key="reload")]
    store = build(tmp_path / "s", [*EDGES, Edge("serve", "load2", "direct_call", "src/a.cpp", 7),
                                   Edge("serve", "reload", "direct_call", "src/a.cpp", 8)], [INPUT], functions=functions)
    assert [call.line for call in known(store).calls] == [7, 15, 35]
    assert known(store, name="Loader::store") is None


def test_input_that_a_function_hands_back_is_no_call(tmp_path):
    store = build(tmp_path / "s", [Edge("serve", "load", "input_returned", "src/a.cpp", 25)], [INPUT], functions=FUNCTIONS)
    found = known(store)
    assert found.calls == () and [(step.name, step.call) for step in found.route.steps] == [("serve", None), ("load", None)]


def test_calls_over_the_bound_are_counted_and_the_way_of_the_input_is_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(callers, "MAX_CALLS", 1)
    found = known(build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS))
    assert [call.caller for call in found.calls] == ["forward"] and found.left_out == 1


def test_calls_that_only_the_linked_program_shows(program):  # noqa: F811
    names = [f"other{number}" for number in range(40)]
    program.load((ONE, [target_set("T", ["first", *names]), candidates("parse", "T")]),
                 names=("main", "setup", "recv", "parse", "first", "second", "idle", "lonely", "helper", *names))
    found = ProgramCallers([program.store]).look_up(FILE, 1004, 1004, "first")
    assert [(call.how, call.certain, call.caller, call.line) for call in found.calls] == [
        ("reference", False, "setup", 3), ("binary only", False, "parse", 7)]


def test_a_store_that_cannot_be_used_is_a_gap(tmp_path):
    good, bad = build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS), tmp_path / "bad"
    bad.write_text("no store")
    found = ProgramCallers([bad, good], ["reachability: no program store for the C++ database 1"])
    assert found.look_up("src/a.cpp", 21, 29, "Loader::load").calls
    assert found.gaps[0] == "no program store for the C++ database 1"
    assert found.gaps[1].startswith("the program store bad can't be used") and found.builds == ("server",)
    found.close()
