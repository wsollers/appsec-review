"""Who calls a function as the program stores know it: every kind of call, and what is said about the rest."""
from __future__ import annotations

import errno
import sqlite3

import pytest

from appsec_review.reachability import Edge, Function, Gap, Root, Unresolved, callers
from appsec_review.reachability.callers import ProgramCallers

from .test_binary_evidence import FILE, ONE, candidates, key, program, row, target_set  # noqa: F401
from .test_reachability_core import MAIN, build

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


def test_a_lookup_by_set_does_not_read_the_calls_of_every_set(program):  # noqa: F811
    program.load((ONE, [target_set("T", ["first", "second"]), candidates("parse", "T")]))
    build = callers._Build(program.store)
    asked = []
    build.program.store.set_trace_callback(asked.append)
    number, = build.program.store.execute("SELECT id FROM functions WHERE key=?", (key("first"),)).fetchone()
    asked.clear()
    found, *_ = build.calls(number)
    build.program.store.set_trace_callback(None)
    plans = [step[3] for text in asked if "target_set" in text
             for step in build.program.store.execute("EXPLAIN QUERY PLAN " + text)]
    build.program.store.close()
    assert found and plans and not [step for step in plans if step.startswith("SCAN")]


def test_a_store_that_cannot_be_used_is_a_gap(tmp_path):
    good, bad = build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS), tmp_path / "bad"
    bad.write_text("no store")
    found = ProgramCallers([bad, good], ["reachability: no program store for the C++ database 1"])
    assert found.look_up("src/a.cpp", 21, 29, "Loader::load").calls
    assert found.gaps[0] == "no program store for the C++ database 1"
    assert found.gaps[1].startswith("the program store bad can't be used") and found.builds == ("server",)
    assert found.missing == found.gaps[:2]


@pytest.mark.parametrize("fault", [OSError(errno.EMFILE, "too many open files"), sqlite3.OperationalError("disk I/O error"),
                                   sqlite3.OperationalError("unable to open database file")], ids=repr)
def test_a_store_that_the_machine_could_not_read_is_no_gap_and_is_read_again(tmp_path, monkeypatch, fault):
    stores = [build(tmp_path / name, EDGES, [INPUT], functions=FUNCTIONS, name=name) for name in ("server", "client")]
    found, opened, failures = ProgramCallers(stores), callers.Program, [fault]

    def opens(place, *args, **options):
        if failures and place == stores[1]:
            raise failures.pop()
        return opened(place, *args, **options)

    monkeypatch.setattr(callers, "Program", opens)
    with pytest.raises(type(fault)):
        found.look_up("src/a.cpp", 21, 29, "Loader::load")
    assert [call.builds for call in found.look_up("src/a.cpp", 21, 29, "Loader::load").calls] == [("client", "server")] * 2
    assert found.builds == ("server", "client") and found.missing == []
    found.close()


def test_what_a_usable_store_lacks_is_no_missing_store(tmp_path):
    found = ProgramCallers([build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS, gaps=[LOST])])
    assert found.builds == ("server",) and "records 1 caller files missing" in found.gaps[0] and found.missing == []


def test_the_text_of_many_files_is_read_once_for_all_functions(tmp_path, monkeypatch):
    read = []
    monkeypatch.setattr(callers.unread_files, "words", lambda data, words=callers.unread_files.words: read.append(data) or words(data))
    lost = [LOST._replace(path=f"src/lost{at}.h") for at in range(300)]
    found = ProgramCallers([build(tmp_path / "s", EDGES, [INPUT], functions=FUNCTIONS, gaps=lost)],
                           texts=lambda _, path: [f"int in_{path[8:-2]};".encode()])
    try:
        assert all(SILENT in found.unrecorded("src/a.cpp", *lines, name).anywhere[0]
                   for lines, name in (((21, 29), "Loader::load"), ((31, 39), "Tool::check"), ((11, 19), "Server::forward")))
        assert len(read) == 300
    finally:
        found.close()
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


@pytest.mark.parametrize("edges, lacking, roots, here", [
    ((), (), (), 0),
    ((), [Gap("callers_not_recorded", "load")], (), 1),
    ((), [Gap("caller_files_missing", path="src/lost.cpp")], (), 1),
    ((), [Gap("producer_gap", detail="code outside every function")], (), 1), ((), [Gap("calls_cut_by_limit")], (), 1),
    ((Edge("idle", "load", "address_taken", "src/a.cpp", 60),), [Gap("pointer_targets_missing", "check")], (), 1),
    ((Edge("idle", "load", "address_taken", "src/a.cpp", 60),), (), (), 0),
    ((), [Unresolved("check", "it->load", "src/a.cpp", 34, "template")], (), 1),
    ((), [Unresolved("check", "it->other", "src/a.cpp", 34, "template")], (), 0),
    ((), (), [Root("load", "export")], 1)],
    ids=["none", "function", "program", "any-code", "cut", "pointer", "no-open-pointer", "by-name", "another-name", "started-outside"])
def test_reasons_why_calls_can_be_missing(tmp_path, edges, lacking, roots, here):
    idle = function("idle()", 60, 60, key="idle")
    found = ProgramCallers([build(tmp_path / "s", (*EDGES, *edges), [INPUT, Root("serve", "main"), *roots],
                                  functions=[*FUNCTIONS, idle], gaps=[gap for gap in lacking if isinstance(gap, Gap)],
                                  unresolved=[call for call in lacking if isinstance(call, Unresolved)])])
    try:
        lacks = found.unrecorded("src/a.cpp", 21, 29, "Loader::load")
        assert (lacks.builds, len(lacks.here), lacks.anywhere) == (("server",), here, ()), lacks
        assert found.unrecorded("src/a.cpp", 900, 901, "gone") is None
    finally:
        found.close()


def test_a_store_that_is_not_declared_complete_can_lack_calls(tmp_path):
    whole, part = (ProgramCallers([build(tmp_path / str(complete), EDGES, [INPUT], functions=FUNCTIONS, complete=complete)])
                   for complete in (True, False))
    assert whole.unrecorded("src/a.cpp", 21, 29, "Loader::load").here == ()
    assert "didn't state that the store is complete" in part.unrecorded("src/a.cpp", 21, 29, "Loader::load").here[0]


LOST = Gap("caller_files_missing", path="src/lost.h", detail="has a backslash with blanks after it")
COMMANDS = Gap("caller_files_missing", detail="a compiler argument can define a macro that nobody knows: @more")
NAMES, SILENT, UNKNOWN = "can name this function", "their text doesn't name this function", "it isn't known if its text names"


def lacks(tmp_path, texts, *gaps, name="Loader::load", function_name=None, twin=None):
    """What is said about calls of the method when a build couldn't read these files fully; ``texts`` has what they hold."""
    functions = FUNCTIONS if function_name is None else (*FUNCTIONS[:2], function(function_name, 21, 29, key="load"), FUNCTIONS[3])
    paths = [build(tmp_path / "s", EDGES, [INPUT, MAIN], functions=functions, gaps=gaps or [LOST])]
    if twin is not None:
        paths.append(build(tmp_path / "t", EDGES, [INPUT, MAIN], functions=functions, gaps=twin, name="client"))
    found = ProgramCallers(paths, texts=None if texts is None else lambda _, path: texts.get(path, ()))
    try:
        return found.unrecorded("src/a.cpp", 21, 29, name)
    finally:
        found.close()


@pytest.mark.parametrize("text, said", [
    (b"int reload; // loaded\n", SILENT), (b"#define USE(x) (x)->load(1)\n", NAMES), (b"// load\n", NAMES), (b"lo\\\nad();", NAMES),
    (b"#define USE(x) lo##x(1)\n", NAMES), (b"#define USE(x) x##ad(1)\n", NAMES), (b"#define USE(x, y) x ## y\n", NAMES),
    (b"#define USE(x) lo ## /* */ x\n", NAMES), (b"??=define USE(x) lo??=??=x\n", NAMES), (b"#define USE(x) on_##x()\n", SILENT),
    (b"#define TEXT(x) L##x\n", SILENT), (b"\0\xff\xfe\0", UNKNOWN), (b"#include <a/* */b.h>\n", UNKNOWN), (b"import parts;\n", UNKNOWN)],
    ids=["none", "whole-word", "comment", "joined-line", "made-from-start", "made-from-end", "made-from-both", "comment-between",
         "trigraph", "another-start", "wide-text", "no-text", "comment-in-include", "module"])
def test_a_file_that_was_not_read_fully_concerns_a_function_that_its_text_can_name(tmp_path, text, said):
    found = lacks(tmp_path, {"src/lost.h": [text]})
    assert [said in reason for reason in (*found.here, *found.anywhere)] == [True]
    assert bool(found.here) is (said != SILENT) and all("src/lost.h" in reason for reason in found.here)


@pytest.mark.parametrize("texts, detail", [
    (None, ""), ({}, ""), ({"src/lost.h": [b"int a;"]}, "it includes a file that the database doesn't have: more.h")],
    ids=["no-reader", "not-kept", "missing-include"])
def test_without_the_text_a_file_can_name_every_function(tmp_path, texts, detail):
    found = lacks(tmp_path, texts, LOST._replace(detail=detail))
    assert len(found.here) == 1 and UNKNOWN in found.here[0] and not found.anywhere


def test_the_macros_of_the_command_lines_are_a_text_too(tmp_path):
    assert "1 file(s) or command lines" in lacks(tmp_path / "1", {"": [b"#define DEBUG 1\n"]}, COMMANDS).anywhere[0]
    assert "the command lines of a build" in lacks(tmp_path / "2", {"": [b"#define RUN load(1)\n"]}, COMMANDS).here[0]
    assert UNKNOWN in lacks(tmp_path / "3", {"": [b""]}, COMMANDS._replace(detail="something else")).here[0]


@pytest.mark.parametrize("name", ["Loader::Loader()", "Loader::operator[](int)", "Loader::~Loader()", "Loader::begin()", "Loader::begin",
                                  "Loader::operator()(int)", "Loader::operator int()", "Loader::Loader"])
def test_a_function_that_is_called_without_its_name_is_never_ruled_out(tmp_path, name):
    found = lacks(tmp_path, {"src/lost.h": [b"int a;"]}, name=name.partition("(")[0], function_name=name)
    assert UNKNOWN in found.here[0] and not found.anywhere


@pytest.mark.parametrize("name", ["Loader::load", "Loader<int (*)()>::load(int (*)())"])
def test_the_parameters_are_no_part_of_the_name(tmp_path, name):
    assert SILENT in lacks(tmp_path, {"src/lost.h": [b"int a;"]}, function_name=name).anywhere[0]


def test_the_files_of_every_build_that_has_the_function_count(tmp_path):
    other = LOST._replace(path="src/other.h")
    texts = {"src/lost.h": [b"int a;"], "src/other.h": [b"void load();"]}
    assert [NAMES in reason and "src/other.h" in reason for reason in lacks(tmp_path / "1", texts, twin=[other]).here] == [True]
    both = lacks(tmp_path / "2", {**texts, "src/other.h": [b"int b;"]}, twin=[other])
    assert (both.builds, both.here) == (("server", "client"), ()) and both.anywhere[0].startswith("2 file(s)")


@pytest.mark.parametrize("held", [(b"void load();", b"int a;"), (b"int a;", b"void load();")], ids=["first", "second"])
def test_a_file_can_differ_between_the_builds(tmp_path, held):
    held = iter(held)
    paths = [build(tmp_path / name, EDGES, [INPUT, MAIN], functions=FUNCTIONS, gaps=[LOST], name=name) for name in ("one", "two")]
    found = ProgramCallers(paths, texts=lambda *_: [next(held)])
    try:
        assert NAMES in found.unrecorded("src/a.cpp", 21, 29, "Loader::load").here[0]
    finally:
        found.close()


def test_only_some_of_many_such_files_are_named(tmp_path):
    many = [LOST._replace(path=f"src/{number}.h") for number in range(callers.MAX_NAMED + 2)]
    found = lacks(tmp_path, {}, *many)
    assert len(found.here) == callers.MAX_NAMED + 1 and "2 more of these places" in found.here
