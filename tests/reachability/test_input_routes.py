"""Where outside input enters a build and the known ways from there, read from the index that is made once."""
from __future__ import annotations

import json
import random

import pytest

from appsec_review.reachability import Edge, Function, Root, Unresolved
from appsec_review.reachability.input_routes import FAR, Routes, build as build_index
from appsec_review.reachability.query import query
from appsec_review.reachability.store import StoreError

from .test_reachability_core import MAIN, build


def function(key, first=1, name=None, path=None):
    return Function(key, name or key, path or f"src/{key}.cpp", first, first + 8, True, False)


RECEIVE = Root("receive", "untrusted_input", source="network", detail="recv, argument argument 1", path="src/receive.cpp", line=4)
DECLARED = Root("handle", "untrusted_input", source="network", detail="declared by the operator; sender: unknown; parameter: 0")
CARRIED = Root("parse", "untrusted_input", "data_flow", "network", "parameter 0")
FUNCTIONS = [*map(function, ("main", "receive", "handle", "parse", "copy", "alone", "other")),
             function("grow", name="Buffer<int>::grow(int)")]
EDGES = [Edge("main", "receive", "direct_call", "src/main.cpp", 3), Edge("receive", "parse", "direct_call", "src/receive.cpp", 6),
         Edge("handle", "copy", "direct_call", "src/handle.cpp", 5), Edge("parse", "copy", "pointer_call", "src/parse.cpp", 7),
         Edge("copy", "grow", "virtual_call_single", "src/copy.cpp", 8), Edge("main", "alone", "direct_call", "src/main.cpp", 4)]


@pytest.fixture
def make(tmp_path):
    opened = []

    def routes(edges=EDGES, roots=(MAIN, RECEIVE, DECLARED, CARRIED), **options):
        store = build(tmp_path / f"{len(opened)}.sqlite", edges, roots, functions=options.pop("functions", FUNCTIONS), **options)
        index = store.with_suffix(".routes")
        build_index(store, index)
        opened.append(Routes(index, store))
        return opened[-1]
    yield routes
    for item in opened:
        item.close()


def way(route):
    return [step.name for step in route.steps]


def number(routes, name):
    return routes.named(name)[0]


def test_places_where_input_comes_in_are_listed_before_those_that_got_it_passed_on(make):
    routes = make()
    assert [(entry.arrival, entry.source, entry.path, entry.line) for entry in routes.entries()] == [
        ("read", "network", "src/receive.cpp", 4), ("declared", "network", "src/handle.cpp", 1),
        ("passed_on", "network", "src/parse.cpp", 1)]
    assert [entry.arrival for entry in routes.entries(path="src/parse.cpp")] == ["passed_on"]
    assert routes.entries(source="file") == [] and len(routes.entries(arrivals=("declared",))) == 1


def test_a_function_that_got_the_data_passed_on_also_has_the_way_from_where_it_came_in(make):
    routes = make()
    found = list(routes.routes(number(routes, "parse")))
    assert [(route.entry.arrival, way(route), route.established) for route in found] == [
        ("passed_on", ["parse"], True), ("read", ["receive", "parse"], True)]
    assert (found[1].steps[1].call_path, found[1].steps[1].call_line, found[1].steps[1].how) == ("src/receive.cpp", 6, "direct")


def test_other_callers_give_further_routes_and_a_pointer_call_stays_possible(make):
    routes = make()
    found = list(routes.routes(number(routes, "copy")))
    assert [(way(route), route.established) for route in found] == [
        (["handle", "copy"], True), (["receive", "parse", "copy"], False)]


def test_one_known_target_of_a_virtual_call_is_not_called_established(make):
    routes = make()
    route = next(routes.routes(number(routes, "Buffer::grow")))
    assert way(route)[-1] == "Buffer<int>::grow(int)" and [step.established for step in route.steps] == [True, True, False]


def test_a_function_without_a_known_route_has_none_and_is_far(make):
    routes = make()
    assert list(routes.routes(number(routes, "other"))) == [] and routes.distance[number(routes, "other")] == FAR


def test_input_that_a_caller_may_get_back_is_only_a_possible_step(make):
    routes = make()
    route, = routes.routes(number(routes, "main"))
    assert way(route)[-1] == "main" and not route.established and route.steps[-1].how == "assumed: input may be handed back to the caller"
    assert routes.near_distance[number(routes, "main")] == FAR


def test_what_a_place_reaches_comes_nearest_first_and_says_when_it_stops(make):
    routes = make(unresolved=[Unresolved("parse", "?", "src/parse.cpp", 8, "pointer")])
    start = number(routes, "receive")
    walk = routes.reaches([start])
    assert [(item.hops, item.step.name, item.established) for item in walk.found] == [
        (1, "parse", True), (2, "copy", False), (3, "Buffer<int>::grow(int)", False)]
    assert not walk.capped and walk.unnamed_calls == 1
    short = routes.reaches([start], limit=2)
    assert short.found == walk.found[:2] and short.capped
    assert not routes.reaches([start], limit=3).capped


def test_an_established_way_is_taken_before_a_possible_one_of_the_same_length(make):
    edges = [Edge("receive", "alone", "pointer_call"), Edge("receive", "other", "direct_call"), Edge("alone", "copy", "direct_call"),
             Edge("other", "copy", "direct_call")]
    routes = make(edges)
    walk = routes.reaches([number(routes, "receive")])
    found = {item.step.name: item for item in walk.found}
    assert found["copy"].before == number(routes, "other") and found["copy"].established


def test_input_that_is_handed_back_leads_to_the_caller(make):
    routes = make([Edge("main", "receive", "direct_call"), Edge("receive", "main", "input_returned"), Edge("main", "alone", "direct_call")])
    route = next(routes.routes(number(routes, "alone")))
    assert way(route) == ["receive", "main", "alone"] and "handed back" in route.steps[1].how
    assert [item.step.name for item in routes.reaches([number(routes, "receive")]).found] == ["main", "alone"]


def test_a_cycle_gives_no_route_through_the_function_itself(make):
    routes = make([Edge("receive", "copy", "direct_call"), Edge("copy", "other", "direct_call"), Edge("other", "copy", "direct_call")])
    assert [way(route) for route in routes.routes(number(routes, "copy"))] == [["receive", "copy"]]


def test_the_first_route_is_the_one_of_the_issue_gate(make, tmp_path):
    routes = make()
    names = ("receive", "handle", "parse", "copy", "grow")
    output = tmp_path / "answers.jsonl"
    query([routes.program.path], [{"item": name, "function": name} for name in names], output)
    for line, name in zip(output.read_text().splitlines(), names):
        route = next(routes.routes(routes.program.by_key(name)))
        assert [step["name"] for step in json.loads(line)["builds"][0]["path"]] == way(route)


def test_the_same_store_gives_the_same_file(make):
    routes = make()
    again = routes.program.path.with_name("again.routes")
    build_index(routes.program.path, again)
    assert again.read_bytes() == routes.program.path.with_suffix(".routes").read_bytes()


def test_an_index_of_another_store_is_refused(make):
    one, other = make(), make(EDGES[:2])
    with pytest.raises(StoreError, match="another program store"):
        Routes(one.program.path.with_suffix(".routes"), other.program.path)


def test_functions_in_a_part_of_a_file(make):
    routes = make(functions=[*FUNCTIONS, function("late", 50, path="src/copy.cpp")])
    copy, late = number(routes, "copy"), number(routes, "late")     # lines 1 to 9 and 50 to 58
    assert set(routes.inside("src/copy.cpp")) == {copy, late}
    assert routes.inside("src/copy.cpp", [(40, 60)]) == [late]
    # A long function belongs to each part that has a line of it.
    assert [routes.inside("src/copy.cpp", [part]) for part in ((9, 20), (10, 49), (55, 90), (59, 90))] == [[copy], [], [late], []]


FILE = Root("other", "untrusted_input", source="file", detail="fread, argument 0", path="src/other.cpp", line=3)


def test_the_way_with_the_fewest_steps_is_kept_next_to_the_best_proved_one(make):
    edges = [Edge("receive", "alone", "direct_call"), Edge("alone", "parse", "direct_call"), Edge("parse", "copy", "direct_call"),
             Edge("receive", "copy", "pointer_call"), Edge("other", "copy", "direct_call")]
    routes = make(edges, (MAIN, RECEIVE, FILE))
    copy = number(routes, "copy")
    # The proved way from the file is the shorter one of the two kinds, and hides the network in the first two ways.
    assert way(next(routes.routes(copy))) == ["other", "copy"]
    near, local = routes.nearest(copy, remote=True), routes.nearest(copy, remote=False)
    assert (way(near), near.entry.source, near.established) == (["receive", "copy"], "network", False)
    assert (way(local), local.entry.source, local.established) == (["other", "copy"], "file", True)
    assert (routes.remote_distance[copy], routes.local_distance[copy], routes.remote_distance[number(routes, "other")]) == (1, 1, FAR)
    assert ["receive", "copy"] in [way(route) for route in routes.routes(copy, from_arrival=True)]
    assert routes.caller_count(copy) == 3


def test_a_function_with_two_kinds_of_input_starts_ways_of_both(make):
    routes = make(EDGES, (MAIN, RECEIVE, Root("receive", "untrusted_input", source="file", detail="fread", path="src/receive.cpp", line=5),
                          Root("handle", "untrusted_input", source="", detail="read, argument 1", path="src/handle.cpp", line=2)))
    parse, copy = number(routes, "parse"), number(routes, "copy")
    assert [routes.nearest(parse, remote=remote).entry.source for remote in (True, False)] == ["network", "file"]
    # A place of unknown kind is not taken for a local one.
    assert routes.nearest(copy, remote=True).entry.source == "" and routes.nearest(copy, remote=True).steps[0].name == "handle"


@pytest.mark.parametrize("seed", range(12))
def test_the_fewest_steps_are_what_a_search_over_all_edges_finds(make, seed):
    chance = random.Random(seed)
    names = [f"f{at}" for at in range(14)]
    kinds = ("direct_call", "pointer_call", "virtual_call_single", "input_returned")
    pairs = {(chance.choice(names), chance.choice(names)) for _ in range(24)}
    edges = [Edge(a, b, chance.choice(kinds)) for a, b in sorted(pairs) if a != b]
    roots = [Root(name, "untrusted_input", source=chance.choice(("network", "file")), detail="read", path=f"src/{name}.cpp", line=2)
             for name in chance.sample(names, 3)]
    routes = make(edges, (MAIN, *roots), functions=[function("main"), *map(function, names)])
    for remote, kind, kept in ((True, "network", routes.remote_distance), (False, "file", routes.local_distance)):
        level, found = {root.function for root in roots if root.source == kind}, {}
        while level:
            found |= dict.fromkeys(level, max(found.values(), default=-1) + 1)
            level = {edge.target for edge in edges if edge.source in level} - found.keys()
        assert {name: kept[number(routes, name)] for name in names} == {name: found.get(name, FAR) for name in names}
        assert all(len(way(routes.nearest(number(routes, name), remote=remote))) == steps + 1 for name, steps in found.items())
