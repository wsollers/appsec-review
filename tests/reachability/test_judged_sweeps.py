"""Answers of a model about possible steps change what the core says, but never count as proof."""
from __future__ import annotations

import random

from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.reachability import Function, Gap, Judgments, Program, Root, sweep
from appsec_review.reachability.declared import declared_roots

from .test_reachability_core import MAIN, READER, ask, build, result, steps

# main -> loop -> reader (reads input); loop -> parse -> copy. Only the hand-back of ``reader`` brings input to ``loop``.
READ_LOOP = [("main", "loop"), ("loop", "reader", "direct_call", "loop.cpp", 4), ("loop", "parse", "direct_call", "loop.cpp", 5),
             ("parse", "copy", "virtual_call", "parse.cpp", 7)]


def judged(store, *items, returns=None, calls=None, **options):
    with Program(store) as program:
        judgments = {program.sha256: Judgments(returns or {}, calls or {})}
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


def test_a_no_closes_a_step_but_the_program_still_runs_the_code(tmp_path):
    store = build(tmp_path / "s", [*READ_LOOP, ("reader", "hook", "pointer_call"), ("hook", "inner")])
    loop, inner = judged(store, "loop", "inner", returns={"reader": False}, calls={("reader", "hook"): False})
    assert result(loop) == ("unknown", None, ["input_path_not_shown"])
    assert result(inner) == ("unknown", None, ["ruled_out_by_model"])


def test_a_no_never_closes_a_certain_step_and_never_hides_a_gap(tmp_path):
    store = build(tmp_path / "s", [("reader", "a"), ("reader", "a", "address_taken"), ("reader", "b", "pointer_call")],
                  gaps=[Gap("callers_not_recorded", function="b")])
    a, b = judged(store, "a", "b", calls={("reader", "a"): False, ("reader", "b"): False})
    assert result(a) == ("reachable", "call_path", [])
    assert b["result"] == "unknown"
    assert {"caller_not_covered", "ruled_out_by_model"} <= {*b["reasons"]}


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
        store = build(tmp_path / f"s{case}", edges, roots, functions=[Function(name, name, "x.cpp", 1, 9, True, False)
                                                                      for name in names])
        judgments = Judgments({name: dice.random() < .5 for name in dice.sample(names, 4)},
                              {tuple(edge[:2]): dice.random() < .5 for edge in dice.sample(edges, 6)})
        with Program(store) as program:
            plain, changed = sweep(program), sweep(program, judgments=judgments)
        assert not [number for number, order in enumerate(plain.order) if order and not changed.order[number]], case
