"""The noes that are named for a function are enough to rule it out."""
from __future__ import annotations

import random
from itertools import pairwise

import pytest

from appsec_review.reachability import Function, Gap, Judgments, Program, Root, Unresolved
from appsec_review.reachability.cuts import Cuts, Found
from appsec_review.reachability.query import view_of
from appsec_review.reachability.store import Meter
from appsec_review.reachability.sweep import CLOSED, HOLDS, NOTHING, UNCOVERED, WITH_INPUT, Facts, Graph, run

from .test_reachability_core import build

INPUT = WITH_INPUT - {UNCOVERED}


class Swept:
    def __init__(self, program):
        self.program, self.graph = program, Graph(program, Meter())
        self.keys = [program.function(number)["key"] for number in range(program.count)]
        self.plain = self.view(Judgments())

    def view(self, judgments):
        return view_of(self.program, run(self.graph, Meter(), judgments), judgments)

    def named(self, judgments, function):
        """The noes for the function, and the sweep with all answers."""
        view = self.view(judgments)
        cuts = Cuts(self.graph, judgments, Found(self.graph.unjudged[0], self.plain.marks), Found(view.order, view.marks))
        steps, gaps = cuts.of(function, closed(view, function))
        keys = self.keys
        return Judgments({keys[step[0]]: False for step in steps if len(step) == 1},
                         {(keys[step[0]], keys[step[1]]): False for step in steps if len(step) == 2},
                         {keys[number]: False for number in gaps}), view

    def open(self, view, judgments, function):
        """The steps that may still bring input to the function: a question about it is about these."""
        graph, facts = self.graph, Facts(self.graph, judgments)
        return ({caller for caller in graph.callers_of(function) if view.order[caller] in INPUT
                 and function not in facts.no_calls.get(caller, ())},
                {called for called in graph.called(function) if view.marks[called] & HOLDS
                 and called not in facts.no_returns and called not in facts.no_calls.get(function, ())},
                {source for source in graph.returned_from.get(function, ()) if view.order[source] in INPUT
                 and (source not in facts.no_returns or function in graph.returned_to(source, proved=True))},
                list(graph.pointer_calls(function, view.order)), function in graph.own - facts.no_gaps)


def closed(view, function):
    return view.order[function] == CLOSED and not view.kept_open(function)


def noes(judgments):
    return [{key for key, answer in part.items() if not answer} for part in (judgments.returns, judgments.calls, judgments.gaps)]


@pytest.mark.parametrize("seed", range(8))
def test_the_named_noes_alone_rule_the_function_out(tmp_path, seed):
    dice = random.Random(seed)
    names = [f"f{number}" for number in range(9)]
    kinds = ["direct_call"] * 3 + ["virtual_call"] * 4 + ["pointer_call", "input_returned", "input_returned_possible", "address_taken"]
    checked = 0
    for case in range(12):
        edges = [(*dice.sample(names, 2), dice.choice(kinds)) for _ in range(dice.randrange(8, 18))]
        roots = [Root(dice.choice(names), "untrusted_input", dice.choice(["call_path", "data_flow"])), Root(dice.choice(names), "main")]
        store = build(
            tmp_path / f"g{case}", edges, roots,
            gaps=[Gap("callers_not_recorded", name) for name in dice.sample(names, dice.randrange(3))],
            functions=[Function(name, f"n{number % 6}", "x.cpp", 1, 9, True, dice.random() < .1) for number, name in enumerate(names)],
            unresolved=[Unresolved(dice.choice(names), f"n{dice.randrange(6)}", "x.cpp", 1, "template") for _ in range(dice.randrange(3))]
            + [Unresolved(dice.choice(names), "", "x.cpp", 2, "pointer", dice.choice([-1, 0]))] * (dice.random() < .3))
        with Program(store) as program:
            swept = Swept(program)
            keys = swept.keys
            possible = [(a, b) for a in range(program.count) for b in swept.graph.called(a)]
            judgments = Judgments(
                {keys[number]: dice.random() < .15 for number in range(program.count)
                 if swept.plain.marks[number] & HOLDS and dice.random() < .8},
                {(keys[a], keys[b]): dice.random() < .1 for a, b in possible if dice.random() < .7},
                {keys[number]: False for number in swept.graph.own if dice.random() < .8})
            yes = [{key: True for key, answer in part.items() if answer} for part in (judgments.returns, judgments.calls)]
            for function in range(program.count):
                named, view = swept.named(judgments, function)
                if view.order[function] in INPUT or view.order[function] == NOTHING:
                    continue
                assert all(part <= given for part, given in zip(noes(named), noes(judgments), strict=True))
                enough = Judgments(yes[0] | named.returns, yes[1] | named.calls, named.gaps)
                alone = swept.view(enough)
                where = case, keys[function], view.order[function]
                if closed(view, function):
                    assert closed(alone, function) and any(noes(named)), where
                else:
                    assert alone.order[function] not in INPUT, where
                    assert swept.open(alone, enough, function) == swept.open(view, judgments, function), where
                checked += 1
    assert checked > 20


def test_asking_about_every_function_walks_the_program_once(tmp_path, monkeypatch):
    """One no far up closes a long row of functions with a ring at its end; each of them is asked about."""
    row = [f"f{number}" for number in range(300)]
    edges = [("reader", "f0", "virtual_call"), *((a, b, "direct_call") for a, b in pairwise(row)), (row[-1], row[-5], "direct_call")]
    with Program(build(tmp_path / "row", edges, [Root("reader", "untrusted_input", "call_path"), Root("reader", "main")])) as program:
        swept = Swept(program)
        judgments = Judgments(calls={("reader", "f0"): False})
        view = swept.view(judgments)
        cuts = Cuts(swept.graph, judgments, Found(swept.graph.unjudged[0], swept.plain.marks), Found(view.order, view.marks))
        looks, look = [], Graph.direct_callers
        monkeypatch.setattr(Graph, "direct_callers", lambda graph, number: looks.append(number) or look(graph, number))
        shut = {(program.by_key("reader"), program.by_key("f0"))}
        for name in reversed(row):
            assert cuts.of(program.by_key(name), True) == (shut, set())
        assert len(looks) <= 3 * program.count
