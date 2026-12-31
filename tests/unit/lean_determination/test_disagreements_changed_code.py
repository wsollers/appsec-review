"""A recorded difference still counts after the code of a template, an overload or a lambda changed."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.bundle import disagreeing, load_bundle, save_bundle
from appsec_review.lean.determination.disagreements import KnownDisagreements
from tests.unit.lean_determination.examples import (
    FUNCTIONS, Target, claim, confirmed, finished, follows, freeze, function, seen, sha)
from tests.unit.lean_determination.test_disagreements import NEW_TRANSLATOR, answering, held, parts

READ, PARSE, SERVE = FUNCTIONS


def against(target: Target, known: KnownDisagreements, *names: str) -> list[str]:
    return [name for name in names if known.against(target.manifest.function(name), target.graph)]


def of(target: Target, *found: Any) -> KnownDisagreements:
    return KnownDisagreements.of(found, parts(target, *target.beside))


def gaps(target: Target, *found: Any) -> list[tuple[list[str], tuple[str, ...]]]:
    return [([row.key for row in gap.gone], gap.instead)
            for gap in of(target, *found).unfound((target.graph,), parts(target))]


def rounds(tmp_path: Any, found: Any, first: Target, *later: Target) -> Any:
    """The disagreements that are left after all these rounds, each saved and loaded again."""
    last = None
    for number, target in enumerate((first, *later)):
        row = claim(target)
        proposition = freeze(target, row)
        result = confirmed(target, row, proposition)
        last = finished(target, (row,), (proposition,), (follows(result, last) if last else result,), last)
        last = replace(last, disagreements=(found,)) if number == 0 else last
        saved = save_bundle(tmp_path / str(number), last)
        last = load_bundle(tmp_path / str(number), saved.sha256)
    return disagreeing(last)


# -- templates and overloads

INT, LONG, UINT = "Z5clampIiET_S0_", "Z5clampIlET_S0_", "Z5clampIjET_S0_"
READ_INT, READ_LONG = "Z4readi", "Z4readl"


def calling(callee: str, code: str, name: str = "one", parse: str = "parse", **more: Any) -> Target:
    return Target(name=name, scope=("parse",), functions=(
        function(callee, 1, code), function("parse", 11, parse, (callee,)), SERVE), **more)


@pytest.mark.parametrize("old, new", [(INT, LONG), (READ_INT, READ_LONG)], ids=["template", "overload"])
@pytest.mark.parametrize("ran_first", [True, False], ids=["it-was-run", "it-was-called"])
def test_other_code_of_the_same_instance(tmp_path: Any, old: str, new: str, ran_first: bool) -> None:
    one = calling(old, "clamp")
    item = seen(one, old if ran_first else "parse")
    two = calling(old, "clamp 2", "two", earlier=one)
    three = calling(old, "clamp 3", "three", parse="parse 3", earlier=two)
    left = rounds(tmp_path, item, one, two, three)
    assert left == (item,)
    for target in (two, three):
        assert old in held(target, *left)
        assert gaps(target, *left) == []


@pytest.mark.parametrize("old, new", [(INT, LONG), (READ_INT, READ_LONG)], ids=["template", "overload"])
@pytest.mark.parametrize("ran_first", [True, False], ids=["it-was-run", "it-was-called"])
def test_another_instance_with_the_same_code(old: str, new: str, ran_first: bool) -> None:
    one = calling(old, "clamp")
    item = seen(one, old if ran_first else "parse")
    two = calling(new, "clamp", "two", parse="parse 2")
    assert new in held(two, item)
    assert gaps(two, item) == [([old], (new,))]


@pytest.mark.parametrize("old, new", [(INT, LONG), (READ_INT, READ_LONG)], ids=["template", "overload"])
@pytest.mark.parametrize("ran_first", [True, False], ids=["it-was-run", "it-was-called"])
def test_another_instance_with_other_code_gives_a_gap(old: str, new: str, ran_first: bool) -> None:
    one = calling(old, "clamp")
    item = seen(one, old if ran_first else "parse")
    two = calling(new, "clamp 2", "two", parse="parse 2")
    assert new not in held(two, item)
    assert gaps(two, item) == [([old], ())]


@pytest.mark.parametrize("ran_first", [True, False], ids=["it-was-run", "it-was-called"])
def test_an_added_overload_with_other_code_is_left_alone(ran_first: bool) -> None:
    one = calling(READ_INT, "read")
    item = seen(one, READ_INT if ran_first else "parse")
    two = Target(name="two", scope=("parse",), functions=(
        function(READ_INT, 1, "read"), function(READ_LONG, 30, "read long"),
        function("parse", 11, "parse 2", (READ_INT, READ_LONG)), SERVE))
    assert held(two, item) == sorted([READ_INT, *([] if ran_first else ["parse"])])


@pytest.mark.parametrize("ran_first", [True, False], ids=["it-was-run", "it-was-called"])
def test_a_copy_that_is_in_the_same_build(ran_first: bool) -> None:
    """clamp<int> and clamp<unsigned> compile to the same code, and so do static copies in two files."""
    def both(name: str) -> Target:
        return Target(name=name, scope=("parse", "check"), functions=(
            function(INT, 1, "clamp"), function(UINT, 30, "clamp"), function("parse", 11, "parse", (INT,)),
            function("check", 40, "check", (UINT,)), SERVE))
    item = seen(both("one"), INT if ran_first else "parse")
    known = of(both("one"), item)
    assert against(both("one"), known, INT, UINT) == [INT, UINT]


@pytest.mark.parametrize("ran, callee, copy, left", [
    (("parse", INT), "", {}, []),
    (("parse",), "", {}, [INT, UINT]),
    (("parse", INT), "other", {}, [UINT]),
    (("parse", INT), "", {"types_sha256": sha("a member further on")}, [UINT]),
], ids=["ran", "did-not-run", "calls-another-one", "other-layout"])
def test_a_copy_of_a_called_function_ends_with_it(
        ran: tuple[str, ...], callee: str, copy: dict[str, str], left: list[str]) -> None:
    """The input can't be run for the copy. Its model does the same only if what it calls does the same.

    length<Small> and length<Wide> have the same code if both return a member with the same number, but it is at
    another offset.
    """
    def both(name: str, parse: str, **more: Any) -> Target:
        return Target(name=name, scope=("parse", "check"), functions=(
            function(INT, 1, "clamp"), function(UINT, 30, "clamp", (callee,) if callee else (), **copy),
            function("parse", 11, parse, (INT,)), function("check", 40, "check", (UINT,)),
            *([function(callee, 50, callee)] if callee else ()), SERVE), **more)
    item = seen(both("one", "parse"))
    now = both("two", "parse", rewritten=(INT, UINT), **NEW_TRANSLATOR, **HARNESS)
    assert against(now, of(now, item), INT, UINT, "parse") == [INT, UINT, "parse"]
    now = answering(now, item, functions=ran)
    assert against(now, of(now, item), INT, UINT, "parse") == left
    if left:
        text = of(now, item).explain(item, now.manifest.function(UINT), now.graph)
        assert f"{UINT} has the same code as {INT}" in text


# -- lambdas: numbered by position, also in the code that calls them. clang numbers those of functions that are
# not inline over the whole file, as $_0, $_1

L0, L1 = "ZZ5parseiENKUliE_clEi", "ZZ5parseiENKUliE0_clEi"
R0, R1 = "Z3runIZ5parseiEUliE_EiT_", "Z3runIZ5parseiEUliE0_EiT_"


def lambdas(name: str, **codes: str) -> Target:
    """int parse(int n) { return run([](int x) { code }) + n; }. A caller's code has the names of what it calls."""
    each = [row for number, code in codes.items() for row in (
        function({"a": L0, "b": L1}[number], 30 + 40 * (number == "b"), code),
        function({"a": R0, "b": R1}[number], 50 + 40 * (number == "b"), f"calls {number}", ({"a": L0, "b": L1}[number],)))]
    called = [{"a": R0, "b": R1}[number] for number in codes]
    return Target(name=name, scope=("parse", called[-1]), functions=(
        *each, function("parse", 11, f"parse calling {called}", tuple(sorted(called))), SERVE))


@pytest.mark.parametrize("ran, still", [(None, None), (None, "changed too"), ((R0,), None)],
                         ids=["all", "all-and-lambda-changed", "lambda-did-not-run"])
@pytest.mark.parametrize("which", ["parse", R0], ids=["found-from-parse", "found-from-run"])
@pytest.mark.parametrize("two", [{"a": "new lambda"}, {}], ids=["added-in-parse", "added-further-up"])
def test_a_template_that_is_called_with_a_lambda_that_got_another_number(
        two: dict[str, str], which: str, ran: Any, still: str | None) -> None:
    one = lambdas("one", a="lambda")
    item = seen(one, which, ran=ran)
    now = lambdas("two", **two, b=still or "lambda")
    known = of(now, item)
    rests_on = [row.function_id for row in now.manifest.closure(R1)]
    assert against(now, known, *rests_on), f"nothing stops a refutation in {R1}; gaps: {gaps(now, item)}"


@pytest.mark.parametrize("old, new", [
    ("ZZ5parseiEN4Step3getEv", "ZZ5parseiEN4Step3getE_0v"),
    ("Z3runIZ5parseiE4StepEiT_", "Z3runIZ5parseiE4Step_0EiT_"),
    ("ZZ5parseiENKUlZ5parseiEUliE_E_clES_", "ZZ5parseiENKUlZ5parseiEUliE_E0_clES_"),
], ids=["method-of-a-local-class", "template-with-a-local-class", "lambda-that-takes-a-lambda"])
def test_other_names_with_a_number_that_a_new_neighbour_moves(old: str, new: str) -> None:
    """A second class Step or a second lambda is added in front. The recorded name is still there, but it is new code.

    The names are those of clang. The code of the old one changes as well if it names something with such a number.
    """
    one = calling(old, "old")
    item = seen(one, old)
    now = Target(name="two", scope=("parse",), functions=(
        function(old, 1, "new neighbour"), function(new, 30, "old, calling _0"),
        function("parse", 11, "parse 2", tuple(sorted((old, new)))), SERVE))
    assert against(now, of(now, item), old, new) == [old, new]
    assert gaps(now, item) == []


@pytest.mark.parametrize("old, new", [
    ("Z6read_1i", "Z6read_2i"), ("ZZ5parseiEN4Step3getEv", "ZZ5parseiEN4Next3getEv"),
    ("ZZ5parseiEN4Step3getEv", "ZZ5parseiEN4Step3setE_0v")], ids=["plain", "other-class", "other-method"])
def test_names_that_differ_in_more_than_such_a_number_are_left_alone(old: str, new: str) -> None:
    item = seen(calling(old, "old"), old)
    now = Target(name="two", scope=("parse",), functions=(
        function(old, 1, "old"), function(new, 30, "new"), function("parse", 11, "parse 2", tuple(sorted((old, new)))), SERVE))
    assert against(now, of(now, item), old, new) == [old]


# -- the rules for clearing, with rows as the comparisons will write them

HARNESS = {"harness": "another test program"}


def test_the_same_code_with_another_test_program_and_a_list_of_what_ran() -> None:
    """Somebody recorded that read_u16 did not run this time, so nothing is known about it."""
    item = seen(Target())
    now = answering(Target(name="next", **HARNESS), item, functions=("parse",))
    assert held(now, item) == ["read_u16"]


def test_the_same_code_and_test_program_run_the_same_functions() -> None:
    item = seen(Target())
    now = answering(Target(name="next", rewritten=("parse",)), item, functions=("parse",))
    assert held(now, item) == []


def test_a_renamed_function_with_new_code_that_did_not_run_again_is_still_named() -> None:
    item = seen(Target())
    now = Target(name="next", scope=("parse",), functions=(
        function("read_le16", 1, "read 2"), function("parse", 11, "parse 2", ("read_le16",)), SERVE))
    assert gaps(now, item) == [(["read_u16"], ())]
    assert gaps(answering(now, item, functions=("parse", "read_le16")), item) in ([], [(["read_u16"], ())])
    assert gaps(answering(now, item, functions=("parse",)), item) == [(["read_u16"], ())]


def test_a_copy_whose_own_model_was_never_run() -> None:
    def copies(name: str, **more: Any) -> Target:
        return Target(name=name, scope=("parse", "copy"), functions=(
            *FUNCTIONS, function("copy", 40, "parse", ("read_u16",))), **more)
    item = seen(copies("one"))
    now = answering(copies("two", rewritten=("parse", "copy")), item, "parse", functions=("parse", "read_u16"))
    known = of(now, item)
    assert against(now, known, "parse", "read_u16", "copy") == ["copy"]


@pytest.mark.parametrize("answer, left", [
    ({}, ["read_u16"]), ({"functions": ("parse",)}, ["read_u16"]), ({"functions": ("parse", "read_u16")}, [])],
    ids=["nobody-recorded", "not-run", "ran"])
def test_changed_code_where_a_called_function_no_longer_runs(answer: dict[str, Any], left: list[str]) -> None:
    item = seen(Target())
    changed = Target(name="next", functions=(
        function("read_u16", 1, "read 2"), function("parse", 11, "parse 2", ("read_u16",)), SERVE))
    assert held(answering(changed, item, **answer), item) == left


@pytest.mark.parametrize("read, parse, left", [
    ("read", "parse 2", ["read_u16"]), ("read 2", "parse", ["parse"]), ("read 2", "parse 2", [])],
    ids=["the-caller-changed", "the-called-one-changed", "both-changed"])
def test_a_function_whose_own_code_is_unchanged_stays_wrong(read: str, parse: str, left: list[str]) -> None:
    """read_u16 was wrong for a value that parse passed on. parse passes another one now, so the input agrees.

    The digest of a model also covers what it calls. So parse has a new one after a change in read_u16, although it
    may be the one with the mistake.
    """
    item = seen(Target())
    rows = function("read_u16", 1, read), function("parse", 11, parse, ("read_u16",)), SERVE
    ran = {"functions": ("parse", "read_u16")}
    now = answering(Target(name="next", functions=rows), item, **ran)
    assert held(now, item) == left
    assert all("is as recorded" in KnownDisagreements.of((item,), parts(now)).explain(
        item, now.manifest.function(name), now.graph) for name in left)


def test_a_lambda_with_another_number_and_new_code_ends_when_it_ran_again() -> None:
    item = seen(calling(L0, "old"), L0)
    now = calling(L1, "new", "two", parse="parse 2")
    assert held(now, item) == [L1] and gaps(now, item) == [([L0], (L1,))]
    again = answering(now, item, L1)
    assert held(again, item) == [] and gaps(again, item) == []


def test_a_function_that_only_got_another_name_stays_wrong() -> None:
    item = seen(Target())
    rows = function("read_le16", 1, "read"), function("parse", 11, "parse 2", ("read_le16",)), SERVE
    now = answering(Target(name="next", scope=("parse",), functions=rows), item, functions=("parse", "read_le16"))
    assert held(now, item) == ["read_le16"]
    assert gaps(now, item) == [(["read_u16"], ("read_le16",))]


@pytest.mark.parametrize("kind", list(V.DisagreementKind))
def test_the_same_model_and_test_program_clear_nothing(kind: V.DisagreementKind) -> None:
    item = seen(Target(), kind=kind)
    now = answering(Target(name="next"), item, functions=("parse", "read_u16"))
    assert held(now, item) == ["parse", "read_u16"]


def test_going_back_to_the_first_model_counts_again() -> None:
    item = seen(Target())
    fixed = answering(Target(name="two", rewritten=("parse",)), item)
    assert held(fixed, item) == []
    assert held(Target(name="three"), item) == ["parse", "read_u16"]


def test_an_answer_does_not_last_for_a_later_model_or_later_code() -> None:
    item = seen(Target())
    fixed = answering(Target(name="two", rewritten=("parse",)), item)
    later = fixed.changed("three", function("read_u16", 1, "read 2"))
    assert held(later, item) == ["parse", "read_u16"]


def test_an_answer_for_one_disagreement_leaves_the_other() -> None:
    first, second = seen(Target()), replace(seen(Target()), case="case 3 9", seen="n = 9: 1 and 2",
                                            disagreement_id="disagreement:other")
    fixed = answering(Target(name="two", rewritten=("parse",)), first)
    assert held(fixed, first) == []
    assert held(fixed, first, second) == ["parse", "read_u16"]


def test_a_problem_next_to_an_answer_does_not_clear() -> None:
    item = seen(Target())
    now = answering(Target(name="two", rewritten=("parse",)), item, problem="does not fit")
    assert held(now, item) == ["parse", "read_u16"]


# -- single round, two contracts

def test_a_template_in_a_second_contract_of_the_round() -> None:
    rows = (function(INT, 1, "clamp"), function("parse", 11, "parse", (INT,)), function("check", 40, "check", (INT,)), SERVE)
    second = Target(functions=rows, component="checks", scope=("check",), called=("check",))
    ours = Target(functions=rows, scope=("parse",), beside=(second,))
    item = seen(second, "check")
    assert held(ours, item) == [INT]
