"""How unknown functions are split into those with a complete path and those that miss a fact."""
from __future__ import annotations

import random

import pytest

from appsec_review.reachability import Function, Gap, Program, Root, Unresolved, sweep
from appsec_review.reachability.unknowns import FACTS, unknowns

from .test_reachability_core import MAIN, READER, build


def split(path):
    with Program(path) as program:
        found = sweep(program)
        result = unknowns(program, found)
        keys = dict(program.store.execute("SELECT id,key FROM functions"))
        return {key: result.of(number) for number, key in keys.items() if result.unknown[number]}, result.summary()


def facts(summary, of="missing_facts"):
    return {row["fact"]: (row["functions"], row["each_path_needs_it"], row["sites"]) for row in summary[of]}


def function(key, parameters=0, virtual=False):
    return Function(key, key, f"{key}.cpp", 1, 9, True, virtual, parameters)


def test_a_path_is_complete_if_every_uncertain_call_has_a_list_of_targets(tmp_path):
    states, summary = split(build(tmp_path / "s", [
        ("main", "startup"), ("startup", "drawn", "virtual_call"), ("reader", "circle", "virtual_call"), ("circle", "area"),
        ("startup", "one", "address_taken"), ("startup", "two", "address_taken"), ("one", "behind"), ("dead", "three", "address_taken")],
        [MAIN, READER, Root("table", "address_in_global_data")],
        functions=[function("one", 1), function("two", 2), function("three", 1), function("table", 1)],
        unresolved=[Unresolved("drawn", "", "drawn.cpp", 5, "pointer", 1)]))
    assert states == {
        "main": ("possible", "start:certain_calls"), "startup": ("possible", "start:certain_calls"),
        "drawn": ("possible", "start:virtual_calls"), "circle": ("possible", "input:virtual_calls"), "area": ("possible", "input:virtual_calls"),
        "one": ("possible", "start:taken_addresses"), "behind": ("possible", "start:taken_addresses"),
        "table": ("possible", "start:taken_addresses"), "two": ("missing_fact", "call_that_uses_the_address"),
        "dead": ("missing_fact", "target_of_an_open_call"), "three": ("missing_fact", "target_of_an_open_call")}
    assert (summary["possible"], summary["missing_fact"]) == (8, 3)
    assert summary["possible_from_input"] == {"virtual_calls": 2}
    assert facts(summary)["call_that_uses_the_address"] == (1, 1, 1)


def test_each_function_counts_for_the_first_fact_on_the_path_that_misses_the_fewest(tmp_path):
    states, summary = split(build(tmp_path / "s", [
        ("main", "hook", "callback", "main.cpp", 3), ("hook", "inner"), ("inner", "both"), ("lone", "both"), ("lone", "last")],
        [MAIN], functions=[function("other::run"), function("over", virtual=True)],
        unresolved=[Unresolved("main", "run", "main.cpp", 7, "template"), Unresolved("inner", "run", "main.cpp", 8, "template")],
        gaps=[Gap("callers_not_recorded", function="lone", detail="the database also has a declaration of lone with callers")]))
    assert {key: fact for key, (state, fact) in states.items() if state == "missing_fact"} == {
        "hook": "library_calls_its_callback", "inner": "library_calls_its_callback", "both": "library_calls_its_callback",
        "other::run": "class_of_the_object", "lone": "declaration_not_joined", "last": "declaration_not_joined",
        "over": "library_calls_the_override"}
    # Two different facts lead to ``both``, so neither answer alone settles it.
    assert facts(summary) == {"library_calls_its_callback": (3, 2, 1), "class_of_the_object": (1, 1, 1), "declaration_not_joined": (2, 2, 1),
                              "library_calls_the_override": (1, 1, 1)}


def test_input_has_facts_of_its_own(tmp_path):
    states, summary = split(build(tmp_path / "s", [("main", "startup"), ("startup", "reader"), ("startup", "use")]))
    assert states["use"] == ("possible", "start:certain_calls")
    assert facts(summary) == {}
    assert facts(summary, "missing_facts_from_input") == {"input_is_handed_back": (3, 3, 1)}
    _, summary = split(build(tmp_path / "t", [("main", "startup")]))
    assert facts(summary, "missing_facts_from_input") == {"input_path": (2, 2, 0)}


def test_compile_errors_count_the_files_that_have_them(tmp_path):
    detail = "compile_error in line 3"
    states, summary = split(build(tmp_path / "s", [("main", "startup"), ("startup", "reader")], [MAIN], functions=[
        function("faulty"), function("ns::named"), function("other::named")], gaps=[
            Gap("callers_not_recorded", path="faulty.cpp", detail=detail), Gap("callers_not_recorded", path="more.cpp", detail=detail),
            Gap("callers_not_recorded", path="faulty.cpp", name="named", detail="named in 2 source file(s) whose calls aren't known")]))
    assert states == {**{key: ("missing_fact", "source_with_compile_errors") for key in ("faulty", "ns::named", "other::named")},
                      **{key: ("possible", "start:certain_calls") for key in ("main", "startup", "reader")}}
    assert facts(summary) == {"source_with_compile_errors": (3, 3, 2)}


def test_a_function_that_only_gets_input_back_waits_for_that_fact(tmp_path):
    states, _summary = split(build(tmp_path / "s", [("main", "reader"), ("reader", "dead", "input_returned_possible")], [MAIN, READER]))
    assert states == {"dead": ("missing_fact", "input_is_handed_back"), "main": ("possible", "start:certain_calls")}


@pytest.mark.parametrize("seed", range(20))
def test_the_split_agrees_with_the_states(tmp_path, seed):
    pick = random.Random(seed)
    names = [f"f{number}" for number in range(30)]
    kinds = ["direct_call"] * 6 + ["virtual_call", "address_taken", "callback", "input_returned", "input_returned_possible", "binary_call"]
    path = build(tmp_path / "s", [(pick.choice(names), pick.choice(names), pick.choice(kinds)) for _ in range(35)],
                 [MAIN, Root("f0", "main"), Root("f1", "untrusted_input"), Root("f2", "address_in_global_data")],
                 functions=[function(name, pick.randrange(3), pick.random() < .1) for name in names],
                 unresolved=[Unresolved(pick.choice(names), pick.choice(names), "x.cpp", 1, kind, pick.randrange(3))
                             for kind in ("pointer", "template", "virtual")],
                 gaps=[Gap("callers_not_recorded", function=pick.choice(names))])
    with Program(path) as program:
        found = sweep(program)
        result = unknowns(program, found)
        for number, unknown in enumerate(result.unknown):
            state = "unknown" if unknown else "reachable" if found.order[number] else "not_reachable"
            assert (result.inputs.complete[number] == 1) == (state == "reachable")
            assert result.starts.complete[number] or not result.inputs.complete[number]
            if state == "not_reachable":
                assert not result.starts.complete[number]
            elif state == "unknown" and not result.starts.complete[number]:
                assert result.of(number)[1] in FACTS and result.of(number)[1] != "input_path"
