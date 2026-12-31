"""The reachability core on small programs that are written out in each test."""
from __future__ import annotations

from collections import Counter
import importlib
import json
from pathlib import Path
import random
import re
import sqlite3
import subprocess
import sys

import pytest

from appsec_review.reachability import (REASONS, Builder, Edge, Function, Gap, Output, Program, Root, StoreError, Unresolved, query,
                                        query_pairs, sweep)
from appsec_review.reachability.export import load_export
from appsec_review.reachability.store import CODES, FORMAT, GAPS, KINDS, ROOTS, Meter
from appsec_review.reachability.sweep import OPEN_CALLS
from appsec_review.reachability.totals import unknown_by_reason

DOC = Path(__file__).parents[2] / "docs/architecture/reachability-core.md"
MAIN = Root("main", "main")
READER = Root("reader", "untrusted_input", source="network", detail="recv")


def build(path, edges=(), roots=(MAIN, READER), *, functions=(), unresolved=(), outputs=(), gaps=(), complete=True, name="server",
          windows_paths=False, build_files=()):
    """Every function in ``edges`` and ``roots`` gets a body in a file of its own, unless ``functions`` has it."""
    edges = [Edge(*edge) for edge in edges]
    known = {function.key for function in functions}
    names = {end for edge in edges for end in edge[:2]} | {root.function for root in roots} | {"main"}
    with Builder(path, build=name, producer="test", windows_paths=windows_paths) as builder:
        builder.add_functions(functions)
        builder.add_functions(Function(key, key, f"{key}.cpp", 1, 9, True, False) for key in names - known)
        builder.add_edges(edges)
        builder.add_unresolved(unresolved)
        builder.add_outputs(outputs)
        builder.add_roots(roots)
        builder.add_gaps(gaps)
        builder.add_build_files(build_files)
        builder.finish(complete=complete)
    return path


def ask(stores, *items, **options):
    stores = stores if isinstance(stores, list) else [stores]
    output = stores[0].with_name("answers.jsonl")
    query(stores, [item if isinstance(item, dict) else {"item": item, "function": item} for item in items], output, **options)
    return [json.loads(line) for line in output.read_text().splitlines()]


def ask_pairs(store, *pairs):
    output = store.with_name("links.jsonl")
    query_pairs([store], [{"item": f"{a}-{b}", "from": {"function": a}, "to": {"function": b}} for a, b in pairs], output)
    return [json.loads(line) for line in output.read_text().splitlines()]


def result(answer):
    return answer["result"], answer["basis"], answer["reasons"]


def steps(answer):
    return [(step["key"], step["edge"]) for step in answer["builds"][0]["path"]]


def test_each_kind_of_evidence_gives_its_own_answer(tmp_path):
    store = build(tmp_path / "s", [
        ("main", "startup"), ("reader", "parse", "direct_call", "reader.cpp", 5), ("parse", "copy", "virtual_call_single"),
        ("parse", "handler", "virtual_call", "parse.cpp", 7), ("handler", "deep"), ("dead", "dead2")],
        [MAIN, READER, Root("filled", "untrusted_input", "data_flow", "file")])
    copy, filled, deep, startup, main, dead = ask(store, "copy", "filled", "deep", "startup", "main", "dead2")

    assert result(copy) == ("reachable", "call_path", [])
    assert copy["reachable_in"] == ["server"]
    [answer] = copy["builds"]
    assert answer["root"] == {"kind": "untrusted_input", "basis": "call_path", "source": "network", "detail": "recv",
                              "path": "reader.cpp", "line": 1}
    assert answer["path"][1] == {"key": "parse", "name": "parse", "path": "parse.cpp", "line": 1, "edge": "direct_call",
                                 "certain": True, "via": None, "call_path": "reader.cpp", "call_line": 5}
    assert result(filled) == ("reachable", "data_flow", [])
    assert result(deep) == ("unknown", None, ["only_through_possible_calls"])
    assert steps(deep) == [("reader", None), ("parse", "direct_call"), ("handler", "virtual_call"), ("deep", "direct_call")]
    assert [step["certain"] for step in deep["builds"][0]["path"]] == [None, True, False, True]
    assert deep["builds"][0]["possible_edges"] == 1
    assert result(startup) == ("unknown", None, ["input_path_not_shown"])
    assert startup["builds"][0]["root"]["kind"] == "main"
    assert steps(startup) == [("main", None), ("startup", "direct_call")]
    assert main["result"] == "unknown"
    assert result(dead) == ("not_reachable", None, [])
    assert dead["builds"][0]["path"] is None


@pytest.mark.parametrize("kind", KINDS)
def test_only_certain_edges_make_a_function_reachable(tmp_path, kind):
    [answer] = ask(build(tmp_path / "s", [("reader", "target", kind)]), "target")
    assert answer["result"] == ("reachable" if CODES[kind] < CODES["input_returned_possible"] else "unknown")
    assert answer["builds"][0]["path"][1]["edge"] == kind


def test_virtual_call_is_certain_only_if_its_line_has_one_target(tmp_path):
    kind = "virtual_call_by_site"
    store = build(tmp_path / "s", [("reader", "one", kind, "r.cpp", 1), ("reader", "two", kind, "r.cpp", 2),
                                   ("reader", "other", kind, "r.cpp", 2), ("reader", "nowhere", kind)])
    assert [answer["result"] for answer in ask(store, "one", "two", "other", "nowhere")] == [
        "reachable", "unknown", "unknown", "unknown"]


# Input that is handed back. The shapes are those of the public DDNet source.
UDP = [("CNetServer::Recv", "net_udp_recv", "direct_call", "src/engine/shared/network_server.cpp", 649),
       ("CNetClient::Recv", "net_udp_recv", "direct_call", "src/engine/shared/network_client.cpp", 100),
       ("CNetServer::Recv", "CPacket::Unpack", "direct_call"), ("main", "CNetServer::Recv")]
UDP_ROOT = Root("net_udp_recv", "untrusted_input", source="network", detail="recvfrom, argument 1")


def test_out_parameter_makes_the_callers_reachable_if_proved(tmp_path):
    proved = build(tmp_path / "proved", UDP, [MAIN, UDP_ROOT], outputs=[Output("net_udp_recv", "argument 2", "network")])
    server, client, unpack = ask(proved, "CNetServer::Recv", "CNetClient::Recv", "CPacket::Unpack")
    assert result(server) == result(client) == ("reachable", "data_flow", [])
    assert server["builds"][0]["path"][1] == {
        "key": "CNetServer::Recv", "name": "CNetServer::Recv", "path": "CNetServer::Recv.cpp", "line": 1,
        "edge": "input_returned", "certain": True, "via": "argument 2",
        "call_path": "src/engine/shared/network_server.cpp", "call_line": 649}
    assert result(unpack) == ("reachable", "call_path", [])


def test_out_parameter_without_proof_is_assumed_and_never_ruled_out(tmp_path):
    server, unpack = ask(build(tmp_path / "s", UDP, [MAIN, UDP_ROOT]), "CNetServer::Recv", "CPacket::Unpack")
    assert result(server) == result(unpack) == ("unknown", None, ["input_return_not_proved"])
    assert steps(unpack) == [("net_udp_recv", None), ("CNetServer::Recv", "input_returned_assumed"),
                             ("CPacket::Unpack", "direct_call")]
    step = unpack["builds"][0]["path"][1]
    assert (step["certain"], step["call_path"], step["call_line"]) == (False, "src/engine/shared/network_server.cpp", 649)
    assert unpack["builds"][0]["assumed_returns"] == 1


def test_input_goes_up_through_several_levels(tmp_path):
    edges = [*UDP, ("CServer::PumpNetwork", "CNetServer::Recv", "direct_call", "server.cpp", 5),
             ("CServer::PumpNetwork", "CServer::ProcessClientPacket", "direct_call", "server.cpp", 6), ("main", "CServer::PumpNetwork")]
    [assumed] = ask(build(tmp_path / "assumed", edges, [MAIN, UDP_ROOT]), "CServer::ProcessClientPacket")
    assert result(assumed) == ("unknown", None, ["input_return_not_proved"])
    assert assumed["builds"][0]["assumed_returns"] == 2
    [proved] = ask(build(tmp_path / "proved", edges, [MAIN, UDP_ROOT], outputs=[
        Output("net_udp_recv", "argument 2"), Output("CNetServer::Recv", "argument 0")]), "CServer::ProcessClientPacket")
    assert result(proved) == ("reachable", "call_path", [])


@pytest.mark.parametrize(("kind", "expected"), [("input_returned", ("reachable", "data_flow", [])),
                                                ("input_returned_possible", ("unknown", None, ["input_return_not_proved"]))])
def test_field_leads_from_its_writer_to_its_readers(tmp_path, kind, expected):
    writer, reader = "CConsoleNetConnection::Update", "CConsoleNetConnection::Recv"
    store = build(tmp_path / "s", [
        (writer, "net_tcp_recv", "direct_call", "src/engine/shared/network_console_conn.cpp", 82),
        (writer, reader, kind, "src/engine/shared/network_console_conn.cpp", 82, "field m_aBuffer"),
        ("main", "CEcon::Update"), ("CEcon::Update", reader), ("CEcon::Update", "ExecuteLine")],
        [MAIN, Root(writer, "untrusted_input", source="network")])
    found, line = ask(store, reader, "ExecuteLine")
    assert result(found) == expected
    assert found["builds"][0]["path"][-1]["via"] == "field m_aBuffer"
    assert result(line) == ("unknown", None, ["input_return_not_proved"])  # its caller got the field from the reader


COPY = Root("copy", "untrusted_input", "data_flow")      # input was seen in one of its parameters


def test_input_goes_back_only_to_callers_that_may_run(tmp_path):
    # The shape of a helper that every program has: ``copy`` gets input, and unused functions call it as well.
    edges = [("reader", "copy"), ("used", "copy"), ("main", "used"), ("used", "after"), ("unused", "copy"), ("unused", "below"), ("above", "unused")]
    store = build(tmp_path / "s", edges, [MAIN, READER, COPY])
    after, *dead = ask(store, "after", "unused", "below", "above")
    assert result(after) == ("unknown", None, ["input_return_not_proved"])
    assert [result(answer) for answer in dead] == [("not_reachable", None, [])] * 3


@pytest.mark.parametrize("options", [
    {"edges": [("main", "handler", "pointer_call")]}, {"edges": [("main", "handler", "address_taken")]}, {"edges": [("main", "handler", "callback")]},
    {"roots": [Root("handler", "address_in_global_data")]}, {"roots": [Root("handler", "export")]}, {"roots": [Root("handler", "static_initialiser")]},
    {"functions": [Function("handler", "Plugin::handler", "handler.cpp", 1, 9, True, True)]}, {"gaps": [Gap("callers_not_recorded", "handler")]},
    {"gaps": [Gap("caller_files_missing", name="handler")]}, {"gaps": [Gap("callers_not_recorded", path="handler.cpp")]},
    {"gaps": [Gap("calls_cut_by_limit", "main")]}, {"gaps": [Gap("producer_gap")]}, {"complete": False},
    {"unresolved": [Unresolved("main", "it->handler", "m.cpp", 4, "template")]},
    {"unresolved": [Unresolved("main", "(*hook)()", "m.cpp", 4, "pointer")], "edges": [("main", "handler", "address_taken")]},
    {"unresolved": [Unresolved("main", "it->handler", "m.cpp", 4, "virtual")],
     "functions": [Function("handler", "Plugin::handler", "handler.cpp", 1, 9, True, True)]},
    {"functions": [Function("atexit", "atexit", "/usr/include/stdlib.h", 1, 1, False, False)],
     "edges": [("main", "atexit"), ("main", "handler", "callback")]}], ids=lambda options: "+".join(options))
def test_input_still_goes_back_to_a_caller_that_something_may_start(tmp_path, options):
    edges = [("reader", "copy"), ("handler", "copy"), ("handler", "below"), *options.pop("edges", ())]
    roots = [MAIN, READER, COPY, *options.pop("roots", ())]
    for answer in ask(build(tmp_path / "s", edges, roots, **options), "handler", "below"):
        assert answer["result"] == "unknown" and "input_return_not_proved" in answer["reasons"]


def test_without_a_known_start_input_goes_back_to_every_caller(tmp_path):
    [below] = ask(build(tmp_path / "s", [("reader", "copy"), ("unused", "copy"), ("unused", "below")], [READER, COPY]), "below")
    assert below["result"] == "unknown" and "input_return_not_proved" in below["reasons"]


def test_only_functions_that_nothing_starts_are_closed_and_what_is_reachable_stays(tmp_path):
    """Random programs, compared with a plain walk from every start over every edge that runs code."""
    dice = random.Random(11)
    names = [f"f{number}" for number in range(14)]
    closed = 0
    for case in range(200):
        edges = [(*dice.sample(names, 2), dice.choice(["direct_call", "direct_call", "virtual_call", "pointer_call", "address_taken", "callback"]))
                 for _ in range(dice.randrange(6, 20))]
        inputs, start, hidden = dice.sample(names, 2), dice.choice(names), dice.sample(names, dice.randrange(3))
        overrides = {name for name in names if dice.random() < .1}
        store = build(tmp_path / f"g{case}", edges, [*(Root(name, "untrusted_input") for name in inputs), Root(start, "main")],
                      gaps=[Gap("callers_not_recorded", name) for name in hidden],
                      functions=[Function(name, name, "x.cpp", 1, 9, True, name in overrides) for name in [*names, "main"]])
        may_run = {start, *inputs, *hidden, *overrides}
        while more := {target for source, target, _ in edges if source in may_run} - may_run:
            may_run |= more
        surely = set(inputs)
        while more := {target for source, target, kind in edges if source in surely and kind == "direct_call"} - surely:
            surely |= more
        with Program(store) as program:
            order = sweep(program).order
            found = {program.function(number)["key"]: at for number, at in enumerate(order)}
        assert {name for name in names if found[name]} == may_run, case
        assert {name for name in names if found[name] in (1, 2)} == surely, case
        closed += len(names) - len(may_run)
    assert closed


def test_hand_back_through_an_uncertain_call_is_only_possible(tmp_path):
    [answer] = ask(build(tmp_path / "s", [("caller", "reader", "virtual_call")], outputs=[Output("reader")]), "caller")
    assert result(answer) == ("unknown", None, ["input_return_not_proved"])
    assert steps(answer)[-1] == ("caller", "input_returned_possible")


def test_cycles_and_self_calls_end(tmp_path):
    store = build(tmp_path / "s", [("reader", "a"), ("a", "b"), ("b", "a"), ("b", "reader"), ("a", "a"),
                                   ("x", "y"), ("y", "x"), ("up", "reader"), ("reader", "up", "address_taken")],
                  outputs=[Output("a"), Output("b")])
    assert [answer["result"] for answer in ask(store, "a", "b", "up", "x")] == [
        "reachable", "reachable", "unknown", "not_reachable"]


def test_deep_chain_has_no_limit(tmp_path):
    size, shown = 100_000, 20_000
    chain = [(f"f{number:06}", f"f{number + 1:06}") for number in range(size)]
    store = build(tmp_path / "s", [("reader", "f000000"), *chain])
    with Program(store) as program:
        assert sweep(program).metrics["results"] == {"reachable": size + 2, "unknown": 1, "not_reachable": 0}
    [answer] = ask(store, f"f{shown:06}")
    assert result(answer) == ("reachable", "call_path", [])
    assert len(answer["builds"][0]["path"]) == shown + 2


def test_huge_fan_in_has_no_limit(tmp_path):
    callers = [f"caller{number:05}" for number in range(20_000)]
    store = build(tmp_path / "s", [*((caller, "reader") for caller in callers), *(("main", caller) for caller in callers)])
    [caller] = ask(store, "caller19999")
    assert result(caller) == ("unknown", None, ["input_return_not_proved"])


def test_address_in_a_global_table_is_a_start_but_not_untrusted_input(tmp_path):
    store = build(tmp_path / "s", [("command", "run")], [MAIN, READER, Root("command", "address_in_global_data", path="t.cpp", line=3)])
    [answer] = ask(store, "run")
    assert result(answer) == ("unknown", None, ["input_path_not_shown"])
    assert answer["builds"][0]["root"]["kind"] == "address_in_global_data"
    assert answer["builds"][0]["root"]["line"] == 3


@pytest.mark.parametrize(("gap", "reason", "other"), [
    (Gap("callers_not_recorded", "dead"), "callers_not_recorded", "not_reachable"),
    (Gap("callers_not_recorded", name="ns::dead"), "callers_not_recorded", "not_reachable"),
    (Gap("caller_files_missing", name="dead"), "caller_files_missing", "not_reachable"),
    (Gap("caller_files_missing", path="lost.cpp"), "caller_files_missing", "unknown"),
    (Gap("calls_cut_by_limit", "main"), "calls_cut_by_limit", "unknown"),
    (Gap("calls_cut_by_limit"), "calls_cut_by_limit", "unknown"),
    (Gap("producer_gap", detail="lost"), "producer_gap", "unknown"),
])
def test_gap_is_never_an_all_clear(tmp_path, gap, reason, other):
    edges = [("dead", "dead2"), ("unused", "unused2"), ("reader", "parse")]
    assert [answer["result"] for answer in ask(build(tmp_path / "whole", edges), "dead2", "unused2")] == ["not_reachable"] * 2
    dead, dead2, unused, parse = ask(build(tmp_path / "gap", edges, gaps=[gap]), "dead", "dead2", "unused2", "parse")
    assert dead["result"] == dead2["result"] == "unknown"
    assert dead["reasons"] == [reason]
    assert dead2["reasons"] in ([reason], ["caller_not_covered"])
    assert unused["result"] == other
    assert parse["result"] == "reachable"


def test_file_that_is_not_in_the_build_hides_nothing(tmp_path):
    store = build(tmp_path / "s", [("dead", "dead2")], gaps=[Gap("source_file_not_compiled", path=path) for path in ("dead.cpp", "out.cpp")])
    dead, dead2, out = ask(store, "dead", "dead2", {"item": 3, "path": "out.cpp", "line": 3})
    assert dead["result"] == dead2["result"] == "not_reachable" and not dead["in_no_build"]
    assert result(out) == ("unknown", None, ["source_file_not_compiled"]) and out["in_no_build"]
    assert "safe" in out["meaning"] and out["meaning"] != dead["meaning"]


def test_line_outside_a_function_is_told_apart_from_code_that_no_build_has(tmp_path):
    here, there = build(tmp_path / "s", [("dead", "dead2")]), build(tmp_path / "t", name="client")
    place, gone = {"item": 1, "path": "dead.cpp", "line": 90}, {"item": 2, "path": "gone.cpp", "line": 1}
    outside, gone = ask([here, there], place, gone)
    assert result(outside) == ("unknown", None, ["file_not_in_program", "line_not_in_a_function"]) and not outside["in_no_build"]
    assert "isn't in a function" in outside["meaning"] and "safe" in outside["meaning"]
    assert gone["in_no_build"] and "No analysed build" in gone["meaning"]


@pytest.mark.parametrize("name", ["a::Box::Box", "a::Box<int>::Box", "a::Box::~Box", "a::Box::operator="])
@pytest.mark.parametrize("body", [True, False])
def test_unused_member_that_the_compiler_wrote_says_nothing_about_its_type(tmp_path, name, body):
    store = build(tmp_path / "s", [("dead", "dead2")], functions=[
        Function("member", name, "box.h", 5, 5, body, False), Function("long", "a::Box::Box", "box.h", 7, 9, True, False),
        Function("plain", "a::Box::size", "box.h", 11, 11, True, False)])
    kind, long, plain, member = ask(store, *({"item": line, "path": "box.h", "line": line} for line in (5, 8, 11)), "member")
    assert result(kind) == ("unknown", None, ["line_not_in_a_function"]) and not kind["in_no_build"]
    assert long["result"] == plain["result"] == "not_reachable"
    assert member["result"] == ("not_reachable" if body else "unknown")


def test_member_on_one_line_that_was_written_by_hand_is_a_function_like_any_other(tmp_path):
    store = build(tmp_path / "s", [("dead", "dead2")], functions=[
        Function("theirs", "a::Box::Box", "box.h", 5, 5, True, False, generated=True),
        Function("ours", "a::Box::~Box", "box.h", 6, 6, True, False, generated=False)])
    theirs, ours = ask(store, *({"item": line, "path": "box.h", "line": line} for line in (5, 6)))
    assert result(theirs) == ("unknown", None, ["line_not_in_a_function"])
    assert ours["result"] == "not_reachable"


@pytest.mark.parametrize(("gap", "hidden"), [
    (Gap("callers_not_recorded", "dead", path="calls.cpp", line=4), ["dead"]),
    (Gap("callers_not_recorded", name="dead", path="calls.cpp", line=4), ["dead"]),
    (Gap("callers_not_recorded", path="calls.cpp", line=4), ["calls", "other"])])
def test_a_gap_about_one_function_says_nothing_against_the_file_it_was_found_in(tmp_path, gap, hidden):
    functions = [Function("calls", "calls", "calls.cpp", 1, 9, True, False), Function("other", "other", "calls.cpp", 11, 19, True, False)]
    dead, calls, other, outside = ask(build(tmp_path / "s", [("dead", "dead2")], functions=functions, gaps=[gap]),
                                      "dead", "calls", "other", {"item": 4, "path": "calls.cpp", "line": 40})
    assert {answer["item"] for answer in (dead, calls, other) if answer["reasons"] == ["callers_not_recorded"]} == set(hidden)
    assert {answer["result"] for answer in (dead, calls, other) if answer["item"] not in hidden} == {"not_reachable"}
    assert outside["reasons"] == (["line_not_in_a_function"] if hidden == ["dead"] else ["callers_not_recorded", "line_not_in_a_function"])


@pytest.mark.parametrize(("root", "known"), [
    *((Root("start", kind), True) for kind in ("main", "entry_point", "export")),
    *((Root("start", kind), False) for kind in ("static_initialiser", "thread_start", "address_in_global_data")),
    (Root("start", "local_input", source="command_line"), False), (Root("start", "untrusted_input", source="network"), False)])
def test_only_a_place_where_the_program_starts_shows_that_other_code_never_runs(tmp_path, root, known):
    edges = [("unused", "handler", "address_taken")]
    [unused] = ask(build(tmp_path / "s", edges, [READER, root]), "unused")
    assert result(unused) == (("not_reachable", None, []) if known else ("unknown", None, ["no_program_roots"]))
    store = build(tmp_path / "open", edges, [READER, root], unresolved=[Unresolved("reader", "(*p)")])
    [linked] = ask_pairs(store, ("reader", "handler"))
    assert linked["result"] == "unknown" and bool(linked["builds"][0]["root"]) != known     # its pointer isn't known


@pytest.mark.parametrize(("is_virtual", "answer"), [(True, "unknown"), (None, "unknown"), (False, "not_reachable")])
def test_a_function_that_may_be_virtual_is_treated_like_a_virtual_one(tmp_path, is_virtual, answer):
    functions = [Function("method", "Widget::paint", "w.cpp", 1, 9, True, is_virtual)]
    [method] = ask(build(tmp_path / "s", functions=functions), "method")
    assert method["result"] == answer


def test_a_name_that_many_functions_call_and_have_is_followed_once(tmp_path):
    callers, getters = [f"user{number}" for number in range(300)], [f"get{number}" for number in range(300)]
    functions = [virtual(key, f"{key}::get") for key in getters]
    store = build(tmp_path / "s", [("reader", "user7"), *((key, f"below_{key}") for key in getters), ("main", "user8")], functions=functions,
                  unresolved=[Unresolved(caller, "it->get", "u.cpp", 4, "virtual") for caller in callers if caller != "user8"])
    first, last, used = ask(store, "below_get0", "below_get299", "user8")
    assert steps(first) == [("reader", None), ("user7", "direct_call"), ("get0", "call_by_name"), ("below_get0", "direct_call")]
    assert steps(last)[1:3] == [("user7", "direct_call"), ("get299", "call_by_name")] and result(used)[2] == ["input_path_not_shown"]
    with Program(store) as program:
        graph = importlib.import_module("appsec_review.reachability.sweep").Graph(program, Meter())
        assert len(graph.targets) == 302 and [len(part) for part in (*graph.named_targets, *graph.named_callers)] == [300, 299]
    [linked, apart] = ask_pairs(store, ("user3", "below_get5"), ("below_get1", "below_get5"))
    assert linked["result"] == "unknown" and apart["result"] == "not_reachable"


def test_calls_cut_in_code_that_never_runs_hide_nothing(tmp_path):
    [answer] = ask(build(tmp_path / "s", [("dead", "dead2")], gaps=[Gap("calls_cut_by_limit", "dead2")]), "dead")
    assert answer["result"] == "not_reachable"


@pytest.mark.parametrize(("options", "reason"), [
    ({"complete": False}, "calls_incomplete"), ({"roots": [READER]}, "no_program_roots"),
    ({"functions": [Function("dead", "dead", "dead.h", 1, 1, False, False)]}, "function_without_body")])
def test_incomplete_store_never_gives_not_reachable(tmp_path, options, reason):
    options = {"functions": [Function("dead", "dead", "dead.cpp", 1, 1, True, False)], **options}
    [answer] = ask(build(tmp_path / "s", **options), "dead")
    assert result(answer) == ("unknown", None, [reason])


def test_missing_input_facts_are_named(tmp_path):
    [answer] = ask(build(tmp_path / "s", [("main", "f")], [MAIN], gaps=[Gap("input_facts_missing")]), "f")
    assert answer["reasons"] == ["input_facts_missing", "input_path_not_shown", "no_untrusted_input_roots"]


def virtual(key, name, *more):
    return Function(key, name, f"{key}.cpp", 1, 9, True, True, *more)


def test_unresolved_call_by_name_leads_only_to_functions_with_that_name(tmp_path):
    functions = [virtual("base", "Base::draw"), virtual("derived", "Derived::draw"), virtual("other", "Base::other"),
                 Function("free", "draw", "free.cpp", 1, 9, True, False), Function("made", "make<int>", "made.cpp", 1, 9, True, False)]
    calls = [Unresolved("reader", "shape->draw", "reader.cpp", 4, "virtual"), Unresolved("reader", "make", "reader.cpp", 6, "template")]
    base, derived, other, free, made = ask(build(
        tmp_path / "s", functions=functions, unresolved=calls), "base", "derived", "other", "free", "made")
    assert result(base) == result(derived) == result(made) == ("unknown", None, ["only_through_possible_calls"])
    step = derived["builds"][0]["path"][-1]
    assert (step["edge"], step["certain"], step["call_path"], step["call_line"]) == ("call_by_name", False, "reader.cpp", 4)
    assert result(other) == ("unknown", None, [OPEN_CALLS, "unresolved_calls"])     # a library may call it
    assert result(free) == ("unknown", None, [OPEN_CALLS])


def test_the_line_shown_for_a_call_by_name_is_not_the_one_of_a_pointer_with_that_name(tmp_path):
    [draw] = ask(build(tmp_path / "s", functions=[virtual("draw", "Shape::draw")], unresolved=[
        Unresolved("reader", "table->draw", "reader.cpp", 2, "pointer"), Unresolved("reader", "shape->draw", "reader.cpp", 8, "virtual")]), "draw")
    step = draw["builds"][0]["path"][-1]
    assert (step["edge"], step["call_line"]) == ("call_by_name", 8)


def test_unresolved_destructor_call_leads_to_the_destructors_below_it(tmp_path):
    functions = [virtual("base", "Base::~Base"), virtual("derived", "Derived::~Derived"), virtual("lowest", "Lowest::~Lowest"),
                 virtual("apart", "Apart::~Apart"), virtual("unclear", "Unclear::~Unclear"),
                 Function("plain", "Plain::~Plain", "plain.cpp", 1, 9, True, False), Function("root", "Root::~Root", "r.cpp", 1, 9, True, True)]
    edges = [("lowest", "derived", "destructor_call"), ("derived", "base", "destructor_call"), ("apart", "root", "destructor_call")]
    keys = "base", "derived", "lowest", "unclear", "apart", "plain"
    *below, apart, plain = ask(build(tmp_path / "s", edges, functions=functions, unresolved=[
        Unresolved("reader", "~Base", "reader.cpp", 4, "virtual")]), *keys)
    assert [result(answer) for answer in below] == [("unknown", None, ["only_through_possible_calls"])] * 4
    assert result(apart) == ("unknown", None, [OPEN_CALLS, "unresolved_calls"])     # it calls the destructor of another class
    assert result(plain) == ("unknown", None, [OPEN_CALLS])


def test_unresolved_pointer_call_reaches_only_functions_whose_address_is_taken_in_running_code(tmp_path):
    functions = [Function(f"takes{count}", f"takes{count}", "h.cpp", 10 * count + 1, 10 * count + 9, True, False, count) for count in (1, 2, 3)]
    functions += [Function("open", "open", "h.cpp", 41, 49, True, False, 1, True), Function("many", "many", "h.cpp", 51, 59, True, False, 3, True),
                  Function("unclear", "unclear", "h.cpp", 61, 69), Function("untaken", "untaken", "h.cpp", 71, 79, True, False, 2),
                  Function("hidden", "hidden", "h.cpp", 81, 89, True, False, 2)]
    edges = [*(("main", key, "address_taken") for key in ("takes1", "takes2", "takes3", "open", "many", "unclear")),
             ("dead", "hidden", "address_taken"), ("dead", "dead2"), ("takes2", "below"), ("reader", "parse")]
    keys = "takes2", "open", "unclear", "below", "takes1", "takes3", "many", "untaken", "hidden"

    def linked(arguments, name):
        store = build(tmp_path / name, edges, functions=functions, unresolved=[Unresolved("parse", "(*p)", "p.cpp", 4, "pointer", arguments)])
        assert [answer["reasons"] == [OPEN_CALLS] for answer in ask(store, *keys)] == [False] * 7 + [True] * 2
        answers = ask_pairs(store, *(("reader", key) for key in keys))
        assert all(answer["result"] == "unknown" and "unresolved_calls" in answer["reasons"] for answer in answers)   # an unknown pointer
        return {key for key, answer in zip(keys, answers, strict=True) if answer["builds"][0]["root"]}

    assert linked(2, "two") == {"takes2", "open", "unclear", "below"}
    assert linked(-1, "unknown") == set(keys) - {"untaken", "hidden"}


def test_address_in_a_function_that_only_an_unknown_pointer_call_runs_is_taken_as_well(tmp_path):
    functions = [Function(key, key, f"{key}.cpp", 1, 9, True, False, 0) for key in ("first", "second", "third")]
    store = build(tmp_path / "s", [("main", "first", "address_taken"), ("first", "second", "address_taken"), ("dead", "third", "address_taken")],
                  functions=functions, unresolved=[Unresolved("reader", "(*p)", "r.cpp", 4, "pointer", 0)])
    second, third = ask_pairs(store, ("reader", "second"), ("reader", "third"))
    assert second["result"] == third["result"] == "unknown"
    assert second["builds"][0]["root"] and not third["builds"][0]["root"]


@pytest.mark.parametrize("call", [
    Unresolved("parse", "(*p)", "p.cpp", 4, "pointer", 2), Unresolved("parse", kind="pointer"),
    Unresolved("parse", "shape->draw", "p.cpp", 4, "virtual"), Unresolved("parse", "make", "p.cpp", 4, "template"),
    Unresolved("parse", "", "p.cpp", 4, "thread"), Unresolved("parse", "x")],
    ids=("pointer", "pointer-without-place", "virtual", "template", "thread", "unknown-kind"))
def test_a_function_with_an_open_call_never_rules_out_a_pair(tmp_path, call):
    """Not even if nothing takes the target's address and its name doesn't fit: that can be missing for the same reason as the call."""
    functions = [Function("plain", "plain", "plain.cpp", 1, 9, True, False, 0)]
    edges = [("reader", "parse"), ("parse", "leaf")]
    store = build(tmp_path / "s", edges, functions=functions, unresolved=[call])
    deep, own, below = ask_pairs(store, ("reader", "plain"), ("parse", "plain"), ("leaf", "plain"))
    assert result(deep) == result(own) == ("unknown", None, ["unresolved_calls"])
    assert below["result"] == "not_reachable"
    assert [answer["result"] for answer in ask_pairs(build(tmp_path / "closed", edges, functions=functions), ("reader", "plain"))] == ["not_reachable"]


def test_an_open_call_in_code_that_only_a_gap_leads_to_never_rules_out_a_pair(tmp_path):
    """Nobody knows who calls ``lost``, so ``leaf`` can. ``plain`` has no address that is taken, but that can be missing too."""
    functions = [Function(key, key, f"{key}.cpp", 1, 9, True, False, 0) for key in ("plain", "taken")]
    edges, gaps = [("reader", "leaf"), ("lost", "leaf"), ("main", "taken", "address_taken")], [Gap("callers_not_recorded", "lost")]
    for name, calls, expected in (("closed", [], ["not_reachable"] * 2), ("open", [Unresolved("lost", "(*p)", "l.cpp", 4)], ["unknown"] * 2)):
        store = build(tmp_path / name, edges, functions=functions, unresolved=calls, gaps=gaps)
        assert [answer["result"] for answer in ask_pairs(store, ("leaf", "plain"), ("leaf", "taken"))] == expected


@pytest.mark.parametrize("call", [
    Unresolved("opens", "(*p)", "p.cpp", 4, "pointer", 2), Unresolved("opens", "shape->draw", "p.cpp", 4, "virtual"),
    Unresolved("opens", "make", "p.cpp", 4, "template"), Unresolved("opens", "", "p.cpp", 4, "thread"), Unresolved("opens", "x")],
    ids=("pointer", "virtual", "template", "thread", "unknown-kind"))
@pytest.mark.parametrize(("edges", "gaps", "state"), [
    ([("reader", "opens")], [], "reachable"), ([("main", "opens")], [], "unknown"), ([("main", "opens", "virtual_call")], [], "unknown"),
    ([], [Gap("callers_not_recorded", "opens")], "unknown"), ([], [], "not_reachable")],
    ids=("certain", "without-input", "possible", "gap", "never-runs"))
def test_an_open_call_in_code_that_can_run_never_rules_out_a_function(tmp_path, edges, gaps, state, call):
    """The same rule as for a pair. Only an open call in code that never runs says nothing."""
    edges = [*edges, ("opens", "leaf"), ("plain", "below")]
    before = ask(build(tmp_path / "closed", edges, gaps=gaps), "opens", "leaf", "plain", "below")
    assert [answer["result"] for answer in before] == [state, state, "not_reachable", "not_reachable"]
    store = build(tmp_path / "open", edges, gaps=gaps, unresolved=[call])
    after = ask(store, "opens", "leaf", "plain", "below")
    lost = ("not_reachable", None, []) if state == "not_reachable" else ("unknown", None, [OPEN_CALLS])
    assert [answer["result"] for answer in after[:2]] == [state, state] and result(after[2]) == result(after[3]) == lost


def test_a_function_without_a_body_needs_no_other_reason_than_that(tmp_path):
    """Its body is what somebody has to supply, whether there are open calls or not. The totals say the same as the answers."""
    store = build(tmp_path / "s", [("main", "opens")], unresolved=[Unresolved("opens", "(*p)", "p.cpp", 4)],
                  functions=[Function("dead", "dead", "dead.h", 1, 1, False, False)])
    names = ("main", "reader", "opens", "dead")
    answers = dict(zip(names, ask(store, *names), strict=True))
    assert result(answers["dead"]) == ("unknown", None, ["function_without_body"])
    with Program(store) as program:
        assert program.count == len(names)
        assert unknown_by_reason(program, sweep(program)) == Counter(
            reason for answer in answers.values() for reason in answer["reasons"])


def test_override_that_only_a_library_calls_is_never_ruled_out(tmp_path):
    store = build(tmp_path / "s", [("override", "below"), ("reader", "render")], functions=[
        virtual("override", "Widget::paintEvent", 1), Function("render", "render", "lib.h", 1, 1, False, False)])
    override, below = ask(store, "override", "below")
    assert result(override) == ("unknown", None, ["unresolved_calls"]) and result(below) == ("unknown", None, ["caller_not_covered"])
    [linked, apart] = ask_pairs(store, ("reader", "below"), ("main", "below"))
    assert linked["result"] == "unknown" and apart["result"] == "not_reachable"


def test_unresolved_call_in_code_that_a_gap_makes_possible_counts(tmp_path):
    store = build(tmp_path / "s", [("hidden", "opens")], functions=[Function("method", "method", "m.cpp", 1, 2, True, True)],
                  unresolved=[Unresolved("opens", "x")], gaps=[Gap("callers_not_recorded", "hidden")])
    [answer] = ask(store, "method")
    assert result(answer) == ("unknown", None, [OPEN_CALLS, "unresolved_calls"])


def test_missing_pointer_targets_hide_only_functions_that_can_be_called_indirectly(tmp_path):
    edges = [("main", "taken", "address_taken"), ("taken", "below"), ("dead", "dead2", "address_taken"), ("reader", "parse")]
    store = build(tmp_path / "s", edges, gaps=[Gap("pointer_targets_missing", detail="partial")])
    for _ in ("built", "from the cache"):
        taken, below, dead, parse = ask(store, "taken", "below", "dead2", "parse", cache=tmp_path / "cache")
        assert result(taken) == result(below) == ("unknown", None, ["input_path_not_shown"])
        assert dead["result"] == "not_reachable"
        assert parse["result"] == "reachable"
    linked, apart = ask_pairs(store, ("parse", "taken"), ("parse", "dead"))
    assert result(linked) == ("unknown", None, ["pointer_targets_missing"])
    assert apart["result"] == "not_reachable"


def test_a_taken_address_counts_without_a_call_through_a_pointer(tmp_path):
    # A library may call it, as after `action.sa_handler = on_signal; sigaction(SIGINT, &action, nullptr);`.
    signal, unused = ask(build(tmp_path / "s", [("main", "on_signal", "address_taken"), ("dead", "unused")]), "on_signal", "unused")
    assert result(signal) == ("unknown", None, ["input_path_not_shown"]) and result(unused) == ("not_reachable", None, [])

def test_builds_are_combined(tmp_path):
    server = build(tmp_path / "server", [("reader", "shared"), ("dead", "x"), ("main", "only")])
    client = build(tmp_path / "client", [("main", "shared"), ("dead", "x"), ("dead", "only")], name="client")
    shared, dead, only = ask([server, client], "shared", "x", "only")
    assert (shared["result"], shared["reachable_in"]) == ("reachable", ["server"])
    assert [answer["result"] for answer in shared["builds"]] == ["reachable", "unknown"]
    assert dead["result"] == "not_reachable"
    assert result(only) == ("unknown", None, ["input_path_not_shown"])
    with pytest.raises(ValueError, match="each build once"):
        ask([server, server], "x")


def test_build_without_the_file_doesnt_count_if_another_has_the_function(tmp_path):
    here = build(tmp_path / "here", functions=[Function("f", "f", "f.cpp", 1, 9, True, False)])
    there = build(tmp_path / "there", name="there", gaps=[Gap("source_file_not_compiled", path="f.cpp")])
    item = {"item": 1, "path": "f.cpp", "line": 4}
    assert ask([here, there], item)[0]["result"] == "not_reachable"
    assert result(ask([there], item)[0]) == ("unknown", None, ["source_file_not_compiled"])


def test_order_of_the_rows_has_no_influence(tmp_path):
    names = [f"f{number}" for number in range(40)]
    chooser = random.Random(7)
    edges = [(chooser.choice(names), chooser.choice(names), chooser.choice(KINDS), "a.cpp", chooser.randrange(1, 90))
             for _ in range(120)]
    roots = [MAIN, READER, Root("f3", "untrusted_input", "data_flow"), Root("f5", "thread_start")]
    functions = [Function(name, name, "a.cpp", 10 * at + 1, 10 * at + 9) for at, name in enumerate(names)]
    functions += [Function("f1", "f1", "a.h", 1, 1, False), Function("f2", "f2", "b.cpp", 1, 5)]
    kept = []
    for turn in range(3):
        store = build(tmp_path / f"s{turn}", edges, roots, functions=functions, outputs=[Output("f7"), Output("f7", "argument 1")])
        kept.append((store.read_bytes(), ask(store, *names)))
        for rows in (edges, roots, functions):
            chooser.shuffle(rows)
    assert kept[0] == kept[1] == kept[2]


def test_best_path_has_the_fewest_steps_and_then_the_smallest_key(tmp_path):
    store = build(tmp_path / "s", [("reader", "z"), ("reader", "b"), ("reader", "a"), ("z", "target"), ("b", "target"), ("a", "c"),
                                   ("c", "target")])
    assert steps(ask(store, "target")[0]) == [("reader", None), ("b", "direct_call"), ("target", "direct_call")]


def test_path_and_line_find_the_innermost_function(tmp_path):
    functions = [Function("outer", "outer", "Src\\Net\\.\\io.cpp", 10, 50, True, False),
                 Function("lambda", "outer::lambda", "Src/Net/io.cpp", 20, 25, True, False)]
    options = {"functions": functions, "edges": [("reader", "outer"), ("reader", "lambda")]}
    windows, linux = build(tmp_path / "w", windows_paths=True, **options), build(tmp_path / "l", **options)

    def where(store, path, line):
        [answer] = ask(store, {"item": 0, "path": path, "line": line})
        return answer["builds"][0]["function"] and answer["builds"][0]["function"]["key"], answer["reasons"]

    assert where(windows, "src\\net\\IO.cpp", 22) == ("lambda", [])
    assert where(windows, "Src/Net/io.cpp", 26) == ("outer", [])
    assert where(linux, "Src\\Net\\io.cpp", 22) == ("lambda", [])
    assert where(linux, "src/net/io.cpp", 22) == (None, ["file_not_in_program"])
    assert where(linux, "Src/Net/io.cpp", 51) == (None, ["line_not_in_a_function"])


def test_place_that_is_not_clear_is_never_guessed(tmp_path):
    functions = [Function("a", "a", "Dir/x.cpp", 1, 9, True, False), Function("b", "b", "dir/x.cpp", 1, 9, True, False),
                 Function("t<int>", "ns::t<int>()", "t.cpp", 1, 9, True, False),
                 Function("t<char>", "ns::t<char>()", "t.cpp", 1, 9, True, False),
                 Function("m1", "First", "macro.cpp", 3, 3, True, False), Function("m2", "Second", "macro.cpp", 3, 3, True, False)]
    store = build(tmp_path / "s", [("reader", "t<int>"), ("reader", "m1")], functions=functions, windows_paths=True)
    case, template, macro, key, empty, fallback = ask(
        store, {"item": 1, "path": "DIR/x.cpp", "line": 3}, {"item": 2, "path": "t.cpp", "line": 3},
        {"item": 3, "path": "macro.cpp", "line": 3}, "gone", {"item": 5}, {"item": 6, "function": "gone", "path": "t.cpp", "line": 2})
    assert result(case) == ("unknown", None, ["path_ambiguous"])
    assert result(template) == result(fallback) == ("reachable", "call_path", [])
    assert template["builds"][0]["matched"] == {"reachable": 1, "unknown": 0, "not_reachable": 1}
    assert result(macro) == ("unknown", None, ["several_functions_match"])
    assert result(key) == ("unknown", None, ["function_not_in_program"])
    assert result(empty) == ("unknown", None, ["item_has_no_location"])


def test_pairs(tmp_path):
    store = build(tmp_path / "s", [
        ("a", "b", "direct_call", "a.cpp", 3), ("b", "c"), ("a", "d", "pointer_call"), ("d", "e"), ("a", "f", "input_returned"),
        ("main", "g"), ("main", "v", "address_taken"), ("g", "g2")], unresolved=[Unresolved("g", "?")])
    linked, same, possible, data, back, open_call, gone = ask_pairs(
        store, ("a", "c"), ("a", "a"), ("a", "e"), ("a", "f"), ("c", "a"), ("g", "v"), ("a", "gone"))
    assert result(linked) == ("reachable", "call_path", [])
    assert steps(linked) == [("a", None), ("b", "direct_call"), ("c", "direct_call")]
    assert (linked["builds"][0]["from"]["key"], linked["builds"][0]["to"]["key"]) == ("a", "c")
    assert linked["builds"][0]["root"]["kind"] == "pair_source"
    assert same["result"] == "reachable"
    assert result(possible) == ("unknown", None, ["only_through_possible_calls"])
    assert steps(possible)[1:] == [("d", "pointer_call"), ("e", "direct_call")]
    assert data["result"] == back["result"] == "not_reachable"
    assert result(open_call) == ("unknown", None, ["unresolved_calls"])
    assert result(gone) == ("unknown", None, ["function_not_in_program"])


def test_pairs_with_one_source_share_a_sweep_and_builds_are_combined(tmp_path):
    first = build(tmp_path / "first", [("a", "b"), ("x", "c")])
    second = build(tmp_path / "second", [("a", "x"), ("x", "c"), ("b", "b")], name="second")
    output = tmp_path / "links"
    pairs = [{"item": to, "from": {"function": "a"}, "to": {"path": f"{to}.cpp", "line": 2}} for to in ("b", "c")]
    metrics = query_pairs([first, second], pairs, output)
    assert metrics["sweeps"] == {"server": 1, "second": 1}
    assert [json.loads(line)["reachable_in"] for line in output.read_text().splitlines()] == [["server"], ["second"]]


def test_cache_is_reused_and_a_bad_one_is_built_again(tmp_path):
    store, cache = build(tmp_path / "s", [("reader", "parse"), ("dead", "x")]), tmp_path / "cache"
    fresh = ask(store, "parse", "x", cache=cache)
    [file] = cache.iterdir()
    good = file.read_bytes()

    def reused():
        with Program(store) as program:
            return sweep(program, cache).metrics["reused"]

    assert reused()
    assert ask(store, "parse", "x", cache=cache) == fresh
    flipped = bytearray(good)
    flipped[-40] ^= 1
    with Program(build(tmp_path / "other", [("dead", "parse"), ("reader", "x")])) as program:
        sweep(program, tmp_path / "other-cache")
    foreign = next((tmp_path / "other-cache").iterdir()).read_bytes()
    for bad in (bytes(flipped), good[:-1], b"", foreign):
        file.write_bytes(bad)
        assert not reused()
        assert file.read_bytes() == good


def test_changed_or_foreign_store_is_refused(tmp_path):
    store = build(tmp_path / "s", [("reader", "parse")])
    database = sqlite3.connect(store)
    with database:
        database.execute("INSERT INTO roots SELECT id,'untrusted_input','call_path','','',0,0 FROM functions WHERE key='main'")
    database.close()
    with pytest.raises(StoreError, match="doesn't match"):
        ask(store, "parse")
    (tmp_path / "text").write_text("nothing")
    with pytest.raises(StoreError):
        Program(tmp_path / "text")


@pytest.mark.parametrize("version", [3, 5])
def test_store_of_another_version_is_refused(tmp_path, monkeypatch, version):
    other = FORMAT.rpartition("/")[0] + f"/{version}"
    with monkeypatch.context() as patch:
        patch.setattr("appsec_review.reachability.store.FORMAT", other)     # that version of the code made it
        store = build(tmp_path / "s", [("reader", "parse")])
        ask(store, "parse")
    with pytest.raises(StoreError, match=f"has format {other} and this version of the code reads {FORMAT}: load the export again"):
        ask(store, "parse")


def test_unfinished_store_leaves_nothing_behind(tmp_path):
    with pytest.raises(ValueError, match="edge kind"), Builder(tmp_path / "s", build="b", producer="p") as builder:
        builder.add_edges([Edge("a", "b", "guess")])
    assert not list(tmp_path.iterdir())


def test_names_in_the_page_are_the_names_in_the_code():
    text = DOC.read_text(encoding="utf-8")

    def table(heading):
        part = text.split(heading, 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
        return re.findall(r"^\| (`.+?) \| (.+?) \|", part, re.MULTILINE)

    assert {name.strip("`"): meaning for name, meaning in table("### Reasons\n")} == REASONS
    kinds = table("## Edge kinds\n")
    assert [name.strip("`") for name, _ in kinds] == list(KINDS)
    assert [meaning for _, meaning in kinds] == ["certain"] * 9 + ["possible"] * 8
    assert {name for cell, _ in table("### Roots\n") for name in re.findall(r"`(\w+)`", cell)} == set(ROOTS)
    assert {name.strip("`") for name, _ in table("### Gaps\n")} == set(GAPS) <= set(REASONS)


def test_command_line(tmp_path):
    store = build(tmp_path / "s", [("reader", "parse")])
    before = store.read_bytes()
    (tmp_path / "query.in").write_text('{"item": 1, "function": "parse"}\n')
    (tmp_path / "pairs.in").write_text('{"item": 1, "from": {"function": "reader"}, "to": {"function": "parse"}}\n')

    def run(*arguments):
        done = subprocess.run([sys.executable, "-m", "appsec_review.reachability", *arguments, "--store", store],
                              capture_output=True, text=True, check=False)
        return done.returncode, done.stdout

    code, printed = run("summary")
    assert code == 0
    assert json.loads(printed)[0]["results"] == {"reachable": 2, "unknown": 1, "not_reachable": 0}
    for command in ("query", "pairs"):
        assert run(command, "--items", tmp_path / f"{command}.in", "--output", tmp_path / command)[0] == 0
        assert json.loads((tmp_path / command).read_text())["result"] == "reachable"
    assert store.read_bytes() == before
    store.write_bytes(b"x")
    assert run("summary")[0] == 1


def write_export(folder, finished=("inputs", "input_returned", "input_parameters", "pointer_targets"), **tables):
    folder.mkdir()
    (folder / "manifest.json").write_text(json.dumps({"database_sha256": "d" * 64, "complete": True, "finished": finished}))
    rows = {"functions": [[name, name, f"{name}.cpp", 1, 9, True] for name in ("main", "recv_all", "loop", "parse", "over", "dead")],
            "calls": [["loop", "recv_all", "direct", "loop.cpp", 3, None], ["loop", "parse", "direct", "loop.cpp", 4, None],
                      {"caller": "parse", "callee": "over", "kind": "virtual", "path": "parse.cpp", "line": 5}],
            "roots": [["main", "main", "main.cpp", 1]], "gaps": [],
            "inputs": [["recv_all", "network", "recv", 1, "recv_all.cpp", 2], ["dead", "command line", "getopt", None, "dead.cpp", 2]],
            "input_returned": [["recv_all", 1, "network", "recv_all.cpp", 2]], "input_parameters": [["over", 0, "network"]], **tables}
    for name, table in rows.items():
        if table is not None:
            (folder / f"{name}.jsonl").write_text("".join(json.dumps(row) + "\n" for row in table))
    return folder


def test_export_becomes_a_store(tmp_path):
    store = tmp_path / "s"
    metrics = load_export(write_export(tmp_path / "export"), store, build="server")
    assert metrics["edges"] == {"input_returned": 1, "direct_call": 2, "virtual_call_single": 1}
    loop, parse, over, dead = ask(store, "loop", "parse", "over", "dead")
    assert result(loop) == result(over) == ("reachable", "data_flow", [])
    assert loop["builds"][0]["path"][1]["via"] == "argument 1"
    assert result(parse) == ("reachable", "call_path", [])
    assert result(dead) == ("unknown", None, ["input_path_not_shown"])


def test_data_flow_that_did_not_finish_is_used_and_named(tmp_path):
    store = tmp_path / "s"
    calls = [["loop", "recv_all", "direct", "loop.cpp", 3, None], ["loop", "parse", "direct", "loop.cpp", 4, None],
             ["main", "start", "direct", "main.cpp", 4, None], ["dead", "handler", "address_taken", "dead.cpp", 4, None]]
    folder = write_export(tmp_path / "export", finished=["inputs"], calls=calls, input_returned=None,
                          inputs=[["recv_all", "network", "recv", 1, "recv_all.cpp", 2]])
    metrics = load_export(folder, store, build="server")
    assert metrics["gaps"] == {"input_facts_missing": 2, "pointer_targets_missing": 1}
    over, parse, start, handler = ask(store, "over", "parse", "start", "handler")
    assert result(over) == ("reachable", "data_flow", [])
    assert result(parse) == ("unknown", None, ["input_return_not_proved"])
    assert result(start) == ("unknown", None, ["input_facts_missing", "input_path_not_shown"])
    assert result(handler) == ("unknown", None, ["caller_not_covered"])     # "dead" takes its address, and may be virtual


def test_missing_parts_of_the_export_are_named(tmp_path):
    store = tmp_path / "s"
    folder = write_export(tmp_path / "export", input_parameters=None, input_returned=[["recv_all", "m_buffer", "network", "", 0]],
                          calls=[["main", "", "unresolved", "main.cpp", 3, "table[i]"]], gaps=[["odd", "x.cpp", "why"]])
    load_export(folder, store, build="server")
    with Program(store) as program:
        assert program.store.execute("SELECT kind,name,detail FROM gaps ORDER BY kind,detail").fetchall() == [
            ("input_facts_missing", "", "input_parameters: missing"), ("input_facts_missing", "", "readers of members that hold input: missing"),
            ("producer_gap", "", "odd: why")]
        assert program.meta["counts"]["unresolved_calls"] == 1
        assert program.meta["origin"] == "d" * 64
    (folder / "calls.jsonl").write_text('["main", "loop", "telepathy", "", 0, null]\n')
    with pytest.raises(ValueError, match="telepathy"):
        load_export(folder, store, build="server")
