"""Who calls a function as the program stores know it: every kind of call, and what is said about the rest."""
from __future__ import annotations

import pytest

from appsec_review.reachability import Edge, Function, Gap, Root, Unresolved, callers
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


@pytest.mark.parametrize("kinds, expected", [
    (("direct_call", "direct_call"), ("direct", True)), (("direct_call", "virtual_call_single"), ("virtual", True)),
    (("pointer_call", "direct_call"), ("pointer", False))])
def test_a_call_that_the_instances_of_a_template_make_differently_gets_the_weaker_word(tmp_path, kinds, expected):
    functions = [*FUNCTIONS, function("Server::forward<int>(int)", 11, 19, key="forward2")]
    edges = [Edge(source, "load", kind, "src/a.cpp", 15) for source, kind in zip(("forward", "forward2"), kinds)]
    stores = ProgramCallers((build(tmp_path / "s", edges, [INPUT], functions=functions),))
    try:
        callee, = stores.callees("src/a.cpp", 11, 19, "Server::forward").callees
    finally:
        stores.close()
    assert (callee.how, callee.certain) == expected


def test_input_that_a_function_hands_back_is_no_call(tmp_path):
    store = build(tmp_path / "s", [Edge("serve", "load", "input_returned", "src/a.cpp", 25)], [INPUT], functions=FUNCTIONS)
    found = known(store)
    assert found.calls == () and [(step.name, step.call) for step in found.route.steps] == [("serve", None), ("load", None)]


def test_calls_over_the_bound_are_counted_and_the_way_of_the_input_is_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(callers, "MAX_CALLS", 1)
    found = known(build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS))
    assert [call.caller for call in found.calls] == ["forward"] and found.left_out == 1


STORED = (function("Server::fill()::lambda_52", 52, 52, key="made", path="src/list.inl"),
          function("lib::invoke(int)", 100, 109, key="invoke", path="lib/invoke.h"),
          function("lib::function<int>::operator()(int)", 200, 209, key="run", path="lib/function.h"))
DISPATCHED = (Edge("serve", "run", "direct_call", "src/a.cpp", 5), Edge("run", "invoke", "virtual_call", "lib/function.h", 205),
              Edge("run", "check", "virtual_call", "lib/function.h", 205), Edge("invoke", "made", "direct_call", "lib/invoke.h", 105),
              Edge("made", "load", "direct_call", "src/list.inl", 52), Edge("check", "made", "address_taken", "src/a.cpp", 35))


def behind(*edges, functions=(), tmp_path):
    found = ProgramCallers([build(tmp_path / "s", edges, [INPUT], functions=[*FUNCTIONS, *STORED, *functions])])
    try:
        return found.beyond("src/a.cpp", 21, 29, "Loader::load", lambda call: call.path == "src/a.cpp")
    finally:
        found.close()


def test_the_dispatcher_behind_library_code_is_found_and_stays_possible(tmp_path):
    (call,), many = behind(*DISPATCHED, tmp_path=tmp_path)
    assert (call.caller, call.line, call.how, call.certain, call.targets, many) == ("serve", 5, "virtual", False, 2, False)
    assert call.toward == ("operator", "invoke", "lambda_52") and call.from_input


@pytest.mark.parametrize("bound", ["MAX_BEYOND", "_MAX_FAN_IN", "_MAX_BETWEEN"])
def test_too_many_callers_behind_library_code_are_not_named(tmp_path, monkeypatch, bound):
    monkeypatch.setattr(callers, bound, 1)
    others = [function(f"use{at}()", 300 + at, 300 + at) for at in range(2)]
    edges = [Edge(item.key, "run", "direct_call", "src/a.cpp", item.start_line) for item in others]
    assert behind(*DISPATCHED, *edges, functions=others, tmp_path=tmp_path) == ((), True)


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


def test_a_call_left_out_in_every_build_is_counted_once(tmp_path, monkeypatch):
    monkeypatch.setattr(callers, "MAX_CALLS", 1)
    found = ProgramCallers([build(tmp_path / name, EDGES, [INPUT], functions=FUNCTIONS, name=name)
                            for name in ("one", "two")])
    try:
        known = found.look_up("src/a.cpp", 21, 29, "Loader::load")
    finally:
        found.close()
    assert [call.caller for call in known.calls] == ["forward"] and known.left_out == 1


@pytest.mark.parametrize("bound", ["MAX_CALLS", "_MAX_HOPS"])
def test_a_search_behind_library_code_that_stops_early_says_so(tmp_path, monkeypatch, bound):
    monkeypatch.setattr(callers, bound, 1)
    others = [Edge("idle", "load", "direct_call", "src/list.inl", 60)] if bound == "MAX_CALLS" else []
    _, more = behind(*DISPATCHED, *others, functions=[function("idle()", 60, 60, key="idle", path="src/list.inl")],
                     tmp_path=tmp_path)
    assert more


def test_what_a_store_lacks_is_said_by_kind_and_build(tmp_path):
    path = build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS, name="one", gaps=[
        Gap("pointer_targets_missing", "check"), Gap("pointer_targets_missing", "load"), Gap("callers_not_recorded", "load")])
    found = ProgramCallers([path])
    found.look_up("src/a.cpp", 21, 29, "Loader::load")
    found.close()
    assert found.gaps[-1] == "the program store of build one records 1 callers not recorded, 2 pointer targets missing"


@pytest.mark.parametrize("edges, lacking, roots, here, anywhere", [
    ((), (), (), 0, 0),
    ((), [Gap("callers_not_recorded", "load")], (), 1, 0),
    ((), [Gap("caller_files_missing", path="src/lost.cpp")], (), 0, 1),
    ((Edge("idle", "load", "address_taken", "src/a.cpp", 60),), [Gap("pointer_targets_missing", "check")], (), 1, 0),
    ((Edge("idle", "load", "address_taken", "src/a.cpp", 60),), (), (), 0, 0),
    ((), [Unresolved("check", "it->load", "src/a.cpp", 34, "template")], (), 1, 0),
    ((), [Unresolved("check", "it->other", "src/a.cpp", 34, "template")], (), 0, 0),
    ((), (), [Root("load", "export")], 1, 0)],
    ids=["none", "function", "program", "pointer", "no-open-pointer", "by-name", "another-name", "started-outside"])
def test_reasons_why_calls_can_be_missing(tmp_path, edges, lacking, roots, here, anywhere):
    idle = function("idle()", 60, 60, key="idle")
    found = ProgramCallers([build(tmp_path / "s", (*EDGES, *edges), [INPUT, Root("serve", "main"), *roots],
                                  functions=[*FUNCTIONS, idle], gaps=[gap for gap in lacking if isinstance(gap, Gap)],
                                  unresolved=[call for call in lacking if isinstance(call, Unresolved)])])
    try:
        lacks = found.unrecorded("src/a.cpp", 21, 29, "Loader::load")
        assert (lacks.builds, len(lacks.here), len(lacks.anywhere)) == (("server",), here, anywhere), lacks
        assert found.unrecorded("src/a.cpp", 900, 901, "gone") is None
    finally:
        found.close()
