"""Answers of a model about possible steps change what the core says, but never count as proof."""
from __future__ import annotations

import random

from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.reachability import Function, Gap, Judgments, Program, Root, Unresolved, sweep
from appsec_review.reachability.declared import declared_roots
from appsec_review.reachability.sweep import OPEN_CALLS

from .test_reachability_core import MAIN, READER, ask, build, result, steps

# main -> loop -> reader (reads input); loop -> parse -> copy. Only the hand-back of ``reader`` brings input to ``loop``.
READ_LOOP = [("main", "loop"), ("loop", "reader", "direct_call", "loop.cpp", 4), ("loop", "parse", "direct_call", "loop.cpp", 5),
             ("parse", "copy", "virtual_call", "parse.cpp", 7)]


def judged(store, *items, returns=None, calls=None, gaps=None, **options):
    with Program(store) as program:
        judgments = {program.sha256: Judgments(returns or {}, calls or {}, gaps or {})}
    return ask(store, *items, judgments=judgments, **options)


def test_a_confirmed_hand_back_and_a_confirmed_call_lead_on_with_their_own_basis(tmp_path):
    store = build(tmp_path / "s", READ_LOOP)
    parse, copy = judged(store, "parse", "copy", returns={"reader": True})
    assert result(parse) == ("reachable", "model_judged", [])
    assert steps(parse) == [("reader", None), ("loop", "input_returned_assumed"), ("parse", "direct_call")]
    assert [step["judged"] for step in parse["builds"][0]["path"][1:]] == [True, None]
    assert result(copy) == ("unknown", None, ["only_through_possible_calls"])

    [copy] = judged(store, "copy", returns={"reader": True}, calls={("parse", "copy"): True})
    assert result(copy) == ("reachable", "model_judged", [])


def test_a_confirmed_hand_back_doesnt_start_a_caller_that_never_runs(tmp_path):
    store = build(tmp_path / "s", [*READ_LOOP, ("unused", "reader"), ("unused", "below")])
    parse, unused, below = judged(store, "parse", "unused", "below", returns={"reader": True}, calls={("unused", "reader"): True})
    assert result(parse) == ("reachable", "model_judged", [])
    assert result(unused) == result(below) == ("not_reachable", None, [])


def test_a_no_closes_a_step_but_the_program_still_runs_the_code(tmp_path):
    store = build(tmp_path / "s", [*READ_LOOP, ("reader", "hook", "pointer_call"), ("hook", "inner")])
    loop, inner = judged(store, "loop", "inner", returns={"reader": False}, calls={("reader", "hook"): False})
    assert result(loop) == ("unknown", None, ["input_path_not_shown"])
    assert result(inner) == ("unknown", None, ["ruled_out_by_model"])


def test_an_open_call_keeps_what_nothing_leads_to_open_but_not_a_function_that_was_ruled_out(tmp_path):
    """For a function that was found, the marks say whether such a call can lead there: ``taken`` has its address taken."""
    store = build(tmp_path / "s", [("reader", "a", "virtual_call"), ("reader", "taken", "virtual_call"), ("main", "taken", "address_taken")],
                  functions=[Function("apart", "apart", "apart.cpp", 1, 9, True, False)], unresolved=[Unresolved("reader", "(*p)")])
    a, taken, apart = judged(store, "a", "taken", "apart", calls={("reader", "a"): False, ("reader", "taken"): False})
    assert result(a) == ("unknown", None, ["ruled_out_by_model"])
    assert taken["result"] == "unknown" and taken["reasons"] != ["ruled_out_by_model"]
    assert result(apart) == ("unknown", None, [OPEN_CALLS])


def test_an_open_call_outside_the_store_counts_like_one_of_a_function_that_runs(tmp_path):
    """It keeps what nothing leads to open. A function that was found can still be ruled out, as with an open call of the store."""
    edges = [("reader", "a", "virtual_call"), ("reader", "taken", "virtual_call"), ("main", "taken", "address_taken")]
    apart = [Function("apart", "apart", "apart.cpp", 1, 9, True, False), Function("declared", "declared", "apart.cpp", 10, 10, False, False)]
    found = []
    for name, more in (("opened", {"unresolved": [Unresolved("reader", "(*p)")]}), ("hidden", {"gaps": [Gap("open_calls_without_caller", detail="app")]})):
        store = build(tmp_path / name, edges, functions=apart, **more)
        found.append(judged(store, "a", "taken", "apart", "declared", calls={("reader", "a"): False, ("reader", "taken"): False}))
    opened, hidden = [[result(answer) for answer in answers] for answers in found]
    assert hidden[0] == opened[0] == ("unknown", None, ["ruled_out_by_model"])
    assert opened[1][0] == hidden[1][0] == "unknown"
    assert opened[2] == ("unknown", None, [OPEN_CALLS]) and hidden[2] == ("unknown", None, ["open_calls_without_caller"])
    assert opened[3] == hidden[3]


def test_a_no_never_closes_a_certain_step_and_never_hides_a_gap(tmp_path):
    store = build(tmp_path / "s", [("reader", "a"), ("reader", "a", "address_taken"), ("reader", "b", "pointer_call")],
                  gaps=[Gap("callers_not_recorded", function="b")])
    a, b = judged(store, "a", "b", calls={("reader", "a"): False, ("reader", "b"): False})
    assert result(a) == ("reachable", "call_path", [])
    assert b["result"] == "unknown"
    assert {"caller_not_covered", "ruled_out_by_model"} <= {*b["reasons"]}


def test_a_gap_that_was_ruled_out_leaves_the_function_in_scope_but_no_longer_uncovered(tmp_path):
    store = build(tmp_path / "s", [("hidden", "below"), ("odd", "below"), ("reader", "parse")], gaps=[
        Gap("callers_not_recorded", "hidden", "macro.cpp", line=12), Gap("callers_not_recorded", name="ns::odd")])
    keys = "hidden", "below"
    assert [result(answer) for answer in judged(store, *keys, gaps={"hidden": True})] == [
        ("unknown", None, ["callers_not_recorded"]), ("unknown", None, ["caller_not_covered"])]
    assert [result(answer) for answer in judged(store, *keys, gaps={"hidden": False})] == [
        ("unknown", None, ["ruled_out_by_model"]), ("unknown", None, ["caller_not_covered"])]
    assert [result(answer) for answer in judged(store, *keys, gaps={"hidden": False, "odd": False})] == [
        ("unknown", None, ["ruled_out_by_model"])] * 2
    assert Judgments().sha256 == Judgments({}, {}, {}).sha256 != Judgments(gaps={"hidden": False}).sha256


def test_a_function_that_is_only_ruled_out_does_not_hide_one_that_is_open(tmp_path):
    copies = [Function("copy<1>", "copy", "t.h", 1, 9, True, False), Function("copy<2>", "copy", "t.h", 1, 9, True, False)]
    store = build(tmp_path / "s", [("reader", "copy<1>", "virtual_call"), ("reader", "copy<2>", "virtual_call")],
                  functions=copies)
    [answer] = judged(store, {"item": "x", "path": "t.h", "line": 3}, calls={("reader", "copy<1>"): False})
    assert result(answer) == ("unknown", None, ["only_through_possible_calls"])


def test_a_no_never_sets_aside_what_an_uncertain_declared_function_calls(tmp_path):
    functions = [Function("handler", "Basket::Serialize", "src/Basket.cpp", 1, 9, True, False)]
    entry = {"function": "Basket::Serialize", "path": "src/Basket.cpp", "certain": False}
    found = declared_roots(parse_declared_entry_points({"entries": [entry]}).entries, functions)
    store = build(tmp_path / "s", [("reader", "handler", "pointer_call"), ("handler", "copy")],
                  [MAIN, READER, *found.roots], functions=functions)
    for answer in judged(store, "handler", "copy", calls={("reader", "handler"): False}):
        assert result(answer) == ("unknown", None, ["input_path_not_shown"])


def test_judgments_have_their_own_cached_sweep(tmp_path):
    store = build(tmp_path / "s", READ_LOOP)
    with Program(store) as program:
        plain = sweep(program, tmp_path / "cache")
        yes, no = Judgments({"reader": True}), Judgments({"reader": False})
        first = sweep(program, tmp_path / "cache", judgments=yes)
        assert not first.metrics["reused"]
        assert not sweep(program, tmp_path / "cache", judgments=no).metrics["reused"]
        again = sweep(program, tmp_path / "cache", judgments=yes)
        assert again.metrics["reused"] and bytes(again.order) == bytes(first.order) and again.marks == first.marks
        assert sweep(program, tmp_path / "cache").metrics["reused"]
        assert bytes(sweep(program, tmp_path / "cache").order) == bytes(plain.order)


def test_no_judgment_turns_a_function_into_not_reachable(tmp_path):
    dice = random.Random(7)
    names = [f"f{number}" for number in range(12)]
    for case in range(150):
        edges = [(*dice.sample(names, 2), dice.choice(["direct_call", "virtual_call", "pointer_call", "input_returned_possible"]))
                 for _ in range(16)]
        roots = [Root(dice.choice(names), "untrusted_input"), Root(dice.choice(names), "main")]
        gaps = [Gap("callers_not_recorded", name) for name in dice.sample(names, 3)]
        store = build(tmp_path / f"g{case}", edges, roots, gaps=gaps, functions=[
            Function(name, name, "x.cpp", 1, 9, True, dice.random() < .2) for name in names])
        judgments = Judgments({name: dice.random() < .5 for name in dice.sample(names, 4)},
                              {tuple(edge[:2]): dice.random() < .5 for edge in dice.sample(edges, 6)},
                              {gap.function: dice.random() < .3 for gap in gaps})
        with Program(store) as program:
            plain, changed = sweep(program), sweep(program, judgments=judgments)
        assert not [number for number, order in enumerate(plain.order) if order and not changed.order[number]], case
