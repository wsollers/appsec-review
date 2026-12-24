"""A description that a real call contradicts supports no refutation, in any contract and until it changes."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.compare.descriptions import CallChecks
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles, undecided
from appsec_review.lean.determination.bundle import RoundBundle, contradicting, load_bundle, recorded_tests, save_bundle
from appsec_review.lean.determination.description_tests import (
    description_sha256,
    index_tests,
    input_sha256,
    still_counting,
)
from appsec_review.lean.determination.model import Contradiction, DescriptionTests, RepeatedInput, ReplacedCalls
from appsec_review.lean.determination.upkeep import UpkeepAction as A
from appsec_review.lean.determination.upkeep import plan_upkeep
from tests.unit.lean_determination import examples
from tests.unit.lean_determination.examples import (
    RECV,
    Target,
    claim,
    closed,
    confirmed,
    describing,
    finished,
    follows,
    freeze,
    function,
    refuted,
    shared,
)

CONTRADICTED, LOST = V.UndecidedReason.DESCRIPTION_CONTRADICTED, V.UndecidedReason.DESCRIPTION_TESTS_MISSING
WRONG = examples.contradicting("parse")
SCOPE = ("parse", "read_u16", "serve")
SILENT = {"native_build": None, "generator": None, "seed": None, "transcript_sha256": None, "checked": 0,
          "not_covered": 0, "not_run": "The function needs a terminal.", "unchecked": None}


def reasons(target: Target) -> list[tuple[V.UndecidedReason, str]]:
    """What stands against a refutation of a finding in ``parse``. The check of a finished one has to agree."""
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition)
    found = refutation_obstacles(row, proposition, state)
    problems = check_determination(refuted(target, row, proposition, state=state), row, proposition, state)
    assert bool(found) == bool(problems)
    return [(item.reason, item.subject) for item in found]


def decided(target: Target, make: Any = refuted, previous: RoundBundle | None = None) -> RoundBundle:
    row = claim(target)
    proposition = freeze(target, row)
    return finished(target, (row,), (proposition,), (make(target, row, proposition),), previous)


def stopped(target: Target, previous: RoundBundle | None = None) -> RoundBundle:
    """A round that compares everything but decides nothing."""
    row = claim(target)
    result = undecided(row, V.UndecidedReason.TOOL_FAILURE, "The prover stopped.")
    return finished(target, (row,), (), (follows(result, previous) if previous else result,), previous)


def plan(previous: RoundBundle, target: Target) -> Any:
    libraries = {(V.DependencyKind.LIBRARY, "recv"): RECV.describes[0].sha256}
    return plan_upkeep(previous, replace(target.state, correspondences={}, facts={}), libraries).claims[0]


def packet(name: str, **changes: Any) -> Target:
    """``parse`` and ``serve`` in one contract, where only the first is what the finding is about."""
    return Target(name=name, scope=SCOPE, **describing("parse", "serve"), **changes)


@pytest.mark.parametrize("target", [
    Target(**describing("parse"), recorded=(WRONG,)),
    Target(**describing("read_u16"), recorded=(examples.contradicting("read_u16"),)),
    packet("one", recorded=(examples.contradicting("serve"),)),
], ids=["in the claimed function", "in a function that it calls", "in an unrelated function"])
def test_nothing_is_refuted_with_a_description_that_a_real_call_contradicts(target: Target) -> None:
    assert reasons(target) == [(CONTRADICTED, RECV.assumption_id)]


def test_a_contradicted_description_that_the_claim_does_not_use_changes_nothing() -> None:
    target = Target(scope=SCOPE, **describing("serve"), recorded=(examples.contradicting("serve"),))
    assert reasons(target) == []


def test_calls_that_were_not_checked_do_not_stand_against_a_refutation_and_are_shown() -> None:
    target = Target(**describing("parse"), recorded=(("parse", SILENT),))
    assert reasons(target) == []
    row = claim(target)
    result = closed(refuted(target, row, freeze(target, row)))
    calls = {item.assumption_id: item.calls for item in result.assumptions}
    assert calls[RECV.assumption_id].not_run == ("The function needs a terminal.",)
    assert calls["caller-length"] is None


def answered(target: Target, **rows: ReplacedCalls) -> Target:
    """The same target, whose comparisons answered calls like this."""
    records = target.compared.correspondences
    return replace(target, kept=tuple(replace(records[name], tested=replace(records[name].tested, replaced=(row,)))
                                      for name, row in rows.items()))


def recv(target: Target) -> Any:
    """What a refutation in ``parse`` says about its use of the description of ``recv``."""
    row = claim(target)
    result = closed(refuted(target, row, freeze(target, row)))
    return next(item for item in result.assumptions if item.assumption_id == RECV.assumption_id)


@pytest.mark.parametrize("calls, expected", [
    ({"recorded": 9, "chosen": 0}, ()),
    ({"recorded": 0, "chosen": 9, "untried": ("creates", "throws")}, ("creates", "throws")),
    ({"recorded": 0, "chosen": 0}, ("any call",)),
], ids=["real answers", "some clauses never used", "never called"])
def test_a_decision_names_what_its_comparisons_never_showed_about_a_description(
        calls: dict[str, Any], expected: tuple[str, ...]) -> None:
    target = Target(**describing("parse"))
    one = answered(target, parse=ReplacedCalls("recv", RECV.assumption_id, **calls))
    several = answered(target, parse=ReplacedCalls("recv", None, assumption_ids=("external:other", RECV.assumption_id),
                                                   **calls))
    for each in (one, several) if not calls["recorded"] else (one,):
        assert recv(each).untried == tuple(f"{text} (compared: parse)" for text in expected)
        assert reasons(each) == []


def test_every_function_of_the_decision_counts_for_what_was_never_shown() -> None:
    row = ReplacedCalls("recv", RECV.assumption_id, 0, 9, untried=("throws",))
    both = answered(Target(**describing("parse", "read_u16")), parse=row,
                    read_u16=replace(row, chosen=0, untried=()))
    assert recv(both).untried == ("any call (compared: read_u16)", "throws (compared: parse)")


@pytest.mark.parametrize("lists, expected", [
    ([("a", "b"), ("b", "c")], ("b",)),
    ([("a",), ("b",)], ()),
    ([(), None], ()),
    ([("a",), None], None),
    ([None], None),
], ids=["one left", "each checked by one", "nothing left in one", "one says nothing", "nobody recorded it"])
def test_a_clause_stays_unchecked_only_when_no_comparison_could_check_it(
        lists: list[tuple[str, ...] | None], expected: tuple[str, ...] | None) -> None:
    names = ("parse", "read_u16")[:len(lists)]
    target = Target(**describing(*names), recorded=tuple(
        (name, {"unchecked": row}) for name, row in zip(names, lists)))
    assert recv(target).calls.unchecked == expected


def test_a_kept_decision_repeats_what_is_known_now_about_its_descriptions() -> None:
    """More checked calls don't reopen a decision, so its text has to follow them."""
    one = Target(**describing("parse"), recorded=(("parse", {"unchecked": ("throws",)}),))
    two = one.changed("two", recorded=(("parse", {"unchecked": (), "checked": 90}),))
    first = decided(one)
    kept = plan(first, two)
    assert kept.decision.action is A.KEEP
    before, after = (next(item.calls for item in row.assumptions if item.assumption_id == RECV.assumption_id)
                     for row in (first.results[0], kept.result))
    assert (before.unchecked, after.unchecked, after.checked) == (("throws",), (), 90)
    row = claim(two)
    state = two.checked(row, first.propositions[0])
    assert not check_determination(kept.result, row, first.propositions[0], state)
    stale = replace(kept.result, assumptions=first.results[0].assumptions)
    assert check_determination(stale, row, first.propositions[0], state)


@pytest.mark.parametrize("lost", [None, {"basis": None}], ids=["missing", "older format"])
def test_a_comparison_without_its_tests_may_have_lost_a_contradiction(lost: dict[str, Any] | None) -> None:
    target = Target(**describing("parse"), recorded=(("parse", lost),))
    assert reasons(target) == [(LOST, RECV.assumption_id)]


def test_tests_that_nobody_looked_for_count_as_lost() -> None:
    target = Target(**describing("parse"))
    row = claim(target)
    proposition = freeze(target, row)
    found = refutation_obstacles(row, proposition, replace(target.checked(row, proposition), description_tests=None))
    assert [(item.reason, item.subject) for item in found] == [(LOST, RECV.assumption_id)]


def test_a_fact_whose_proof_rests_on_a_contradicted_description_supports_no_refutation() -> None:
    usual = describing("buffer_add")
    theirs = {**usual, "facts": (*shared().beside[0].facts, *usual["facts"])}
    assert reasons(shared(buffers=theirs)) == []
    wrong = shared(buffers={**theirs, "recorded": (examples.contradicting("buffer_add"),)})
    assert reasons(wrong) == [(CONTRADICTED, RECV.assumption_id)]


@pytest.mark.parametrize("changes, expected", [
    ({"statement": "Whatever happens, recv comes back."}, [(CONTRADICTED, RECV.assumption_id)]),
    ({"lean_expr": "result.toNat <= 1500"}, []),
], ids=["same Lean text", "other Lean text"])
def test_a_contradiction_counts_in_every_contract_that_says_the_same(
        changes: dict[str, Any], expected: list[Any]) -> None:
    usual = describing("serve")
    other = Target(component="server", scope=("serve",), called=("serve",), recorded=(examples.contradicting("serve"),),
                   **{**usual, "facts": (replace(usual["facts"][0], **changes),)})
    assert reasons(Target(**describing("parse"), beside=(other,))) == expected


def test_a_contradiction_found_after_the_decision_reopens_a_refutation_that_rests_on_unchanged_code() -> None:
    one = packet("one")
    assert plan(decided(one), one.changed("two")).decision.action is A.KEEP
    reopened = plan(decided(one), one.changed("two", recorded=(examples.contradicting("serve"),)))
    assert reopened.decision.action is not A.KEEP
    assert [(row.kind, row.subject) for row in reopened.decision.changes] == [
        (V.DependencyKind.DESCRIPTION_TESTS, RECV.assumption_id)]


def test_a_confirmation_does_not_rest_on_descriptions_that_real_calls_can_contradict() -> None:
    one = packet("one", recorded=(WRONG,))
    row = claim(one)
    proposition = freeze(one, row)
    result = closed(confirmed(one, row, proposition))
    assert check_determination(result, row, proposition, one.checked(row, proposition)) == ()
    assert V.DependencyKind.DESCRIPTION_TESTS not in {item.kind for item in result.depends_on}
    for recorded in ((), (WRONG, examples.contradicting("serve"))):
        assert plan(decided(one, confirmed), one.changed("two", recorded=recorded)).decision.action is A.KEEP


def document(**changes: Any) -> DescriptionTests:
    (row,) = Target(**describing("parse"), **changes).documents
    return row


@pytest.mark.parametrize("before, after", [
    ([("n = 1", 0, "contradicted")], [("n = 1", 0, "kept"), ("n = 2", 0, "kept")]),
    ([("n = 1", 0, "contradicted"), ("n = 2", 0, "undecided")], [("n = 1", 0, "undecided"), ("n = 2", 0, "kept")]),
    ([("n = 1", 1, "contradicted")], [("n = 3", 0, "kept"), ("n = 4", 0, "kept")]),
], ids=["more calls passed", "could not be checked", "was not made"])
def test_a_later_comparison_that_passes_does_not_end_a_contradiction(
        before: list[tuple[str, int, str]], after: list[tuple[str, int, str]]) -> None:
    """The tests give only numbers of calls, so they can't show that the call in question was checked and fits."""
    old, now = compared("first", *before), compared("repaired", *after)
    assert old.contradictions and now.passed and now.checked >= old.checked
    assert still_counting((old,), (now,)) == (old,)


def compared(environment: str, *calls: tuple[str, int, str]) -> DescriptionTests:
    """The document of a comparison that made these calls, each given as its input, its number and the answer."""
    checks, usual = CallChecks(), document()
    for case, number, answer in calls:
        checks.add(case, number, answer, "returns", "ends the program" if answer == "contradicted" else "time limit")
    return replace(
        usual, checked=checks.checked, undecided=sum(checks.undecided.values()), not_covered=checks.not_covered,
        contradictions=tuple(Contradiction("parse", row.case, row.call, row.clause, row.seen)
                             for row in checks.contradictions),
        basis=replace(usual.basis, environment_sha256=examples.sha(environment)))


def test_what_is_known_does_not_depend_on_the_order_of_the_contracts() -> None:
    usual = describing("serve")
    other = Target(component="server", scope=("serve",), called=("serve",), recorded=(examples.contradicting("serve"),),
                   **usual)
    first = Target(**describing("parse"), recorded=(WRONG,))
    found = index_tests((first.part, other.part))
    assert found == index_tests((other.part, first.part))
    (row,) = found.values()
    assert [item.contract_id for item in row.contradictions] == ["packet", "server"] and row.checked == 80


def test_a_contradiction_stays_in_every_later_round(tmp_path: Any) -> None:
    one = packet("one", recorded=(examples.contradicting("serve"),))
    rounds = [stopped(one)]
    without = one.changed("two", function("serve", 21, "other", ("parse",)), recorded=())
    for number, target in enumerate((without, without.changed("three"))):
        rounds.append(stopped(target, rounds[-1]))
        assert [row.basis.function_id for row in contradicting(rounds[-1])] == ["serve"]
        assert not any(row.contradictions for row in rounds[-1].description_tests)
        saved = save_bundle(tmp_path / str(number), rounds[-1])
        assert load_bundle(tmp_path / str(number), saved.sha256) == rounds[-1]
        assert reasons(target) == [(CONTRADICTED, RECV.assumption_id)]
    repaired = one.changed("two", harness="repaired", recorded=())
    assert [row.basis.function_id for row in contradicting(stopped(repaired, rounds[0]))] == ["serve"]
    assert reasons(repaired) == [(CONTRADICTED, RECV.assumption_id)]


@pytest.mark.parametrize("meanwhile", [
    {"generated": ()},
    {"facts": (replace(describing("serve")["facts"][0], lean_expr="result.toNat <= 1500"),)},
], ids=["nothing calls it", "described differently"])
def test_a_contradiction_outlasts_a_round_that_does_not_use_the_description(
        tmp_path: Any, meanwhile: dict[str, Any]) -> None:
    usual = describing("serve")
    one = Target(name="one", scope=SCOPE, recorded=(examples.contradicting("serve"),), **usual)
    two = one.changed("two", function("serve", 21, "other", ("parse",)), recorded=(), **meanwhile)
    middle = stopped(two, stopped(one))
    saved = save_bundle(tmp_path, middle)
    assert load_bundle(tmp_path, saved.sha256) == middle
    three = Target(name="three", scope=SCOPE, **describing("parse"))
    (known,) = index_tests((three.part,), contradicting(middle)).values()
    assert [row.found.function_id for row in known.contradictions] == ["serve"]


CORRECTED = {"facts": (replace(describing("parse")["facts"][0], lean_expr="returns; changes arg1"),)}
NO_CALL = {"problem": "the input led to no such call", "no_call": True}
OTHER_CODE = function("parse", 11, "other", ("read_u16",))


def again(problem: str | None = None, **changes: Any) -> tuple[RepeatedInput, ...]:
    return (RepeatedInput(input_sha256("n = 1"), problem, **changes),)


def corrected(recorded: Any, *changed: Any, before: tuple[str, dict[str, Any]] = WRONG) -> Target:
    """A round whose contract says something else about ``recv`` than the one before, which a real call broke."""
    first = Target(name="one", recorded=(before,), **describing("parse"))
    return first.changed("two", *changed, recorded=(("parse", recorded),), **CORRECTED)


@pytest.mark.parametrize("recorded, changed", [
    ({"repeated": again("the call could not be judged: byte 3")}, ()),
    ({**SILENT, "repeated": again("The function needs a terminal.")}, ()),
    ({**SILENT}, ()),
    ({"repeated": again("the input led to no such call: time limit")}, (OTHER_CODE,)),
    ({}, ()),
    ({"repeated": again(**NO_CALL)}, ()),
    (None, ()),
], ids=["undecided", "not compared", "not compared yet", "stopped", "not reported", "not made by the same code",
        "tests missing"])
def test_nothing_is_refuted_with_a_corrected_description_until_the_call_that_broke_it_was_judged(
        recorded: dict[str, Any] | None, changed: tuple[Any, ...]) -> None:
    target = corrected(recorded, *changed)
    assert reasons(target) == [(LOST, RECV.assumption_id)]
    text, = recv(target).calls.unsettled
    assert "calls of parse broke an earlier text of external:recv" in text and input_sha256("n = 1")[:12] in text
    row = claim(target)
    obstacle, = refutation_obstacles(row, freeze(target, row), target.checked(row, freeze(target, row)))
    assert text in obstacle.text
    third = target.changed("three", recorded=(("parse", {"repeated": again()}),))
    assert reasons(third) == [] and recv(third).calls.unsettled == ()


@pytest.mark.parametrize("recorded, changed", [
    ({"repeated": again()}, ()),
    ({"repeated": again(**NO_CALL)}, (OTHER_CODE,)),
    ({**SILENT, "repeated": again(**NO_CALL)}, (OTHER_CODE,)),
], ids=["judged", "not made by other code", "nothing called it in other code"])
def test_a_call_that_was_judged_or_cannot_happen_any_more_does_not_stand_against_a_corrected_description(
        recorded: dict[str, Any], changed: tuple[Any, ...]) -> None:
    assert reasons(corrected(recorded, *changed)) == []


def test_a_function_that_no_longer_makes_the_call_says_nothing_about_a_corrected_description() -> None:
    before = Target(name="one", scope=SCOPE, recorded=(examples.contradicting("serve"),), **describing("parse", "serve"))
    after = before.changed("two", function("serve", 21, "other"), recorded=(), generated=describing("parse")["generated"],
                           **CORRECTED)
    assert reasons(after) == []


def test_a_call_that_was_not_judged_reopens_a_refutation_but_no_confirmation() -> None:
    settled, unsettled = corrected({"repeated": again()}), corrected({"repeated": again("time limit")})
    later = settled.changed("three", recorded=unsettled.recorded)
    assert [(row.kind, row.subject) for row in plan(decided(settled), later).decision.changes] == [
        (V.DependencyKind.DESCRIPTION_TESTS, RECV.assumption_id)]
    assert plan(decided(settled, confirmed), later).decision.action is A.KEEP


def test_a_broken_text_whose_input_was_not_kept_counts_against_every_later_text_of_the_same_code() -> None:
    lost = WRONG[0], {"contradictions": (replace(WRONG[1]["contradictions"][0], case=None),)}
    target = corrected({}, before=lost)
    assert reasons(target) == [(CONTRADICTED, RECV.assumption_id)]
    row = claim(target)
    obstacle, = refutation_obstacles(row, freeze(target, row), target.checked(row, freeze(target, row)))
    assert "too long to be kept" in obstacle.text and "Only a change of the function's code ends this" in obstacle.text
    assert "broke an earlier text, and its input was too long to be kept" in recv(target).calls.contradictions[0]
    assert reasons(corrected({}, OTHER_CODE, before=lost)) == []
    same = Target(**describing("parse"), recorded=(lost,))
    row = claim(same)
    obstacle, = refutation_obstacles(row, freeze(same, row), same.checked(row, freeze(same, row)))
    assert "Only a change of the function's code ends this" in obstacle.text


def test_what_is_open_does_not_depend_on_the_order_of_the_contracts_and_is_in_every_later_round(tmp_path: Any) -> None:
    target = corrected({"repeated": again("time limit")})
    other = Target(component="server", scope=("serve",), called=("serve",), **{**describing("serve"), **CORRECTED})
    found = index_tests((target.part, other.part), target.told_before)
    assert found == index_tests((other.part, target.part), reversed(target.told_before))
    assert [row.found.function_id for item in found.values() for row in item.open] == ["parse"]
    first = Target(name="one", recorded=(WRONG,), **describing("parse"))
    after = stopped(target, stopped(first))
    saved = save_bundle(tmp_path, after)
    digest, = (digest for digest, item in found.items() if item.open)
    assert recorded_tests((load_bundle(tmp_path, saved.sha256),))[digest].open == found[digest].open


def named(assumption_id: str, *callers: str) -> dict[str, Any]:
    """``describing``, with the ID that the type of ``recv`` gets if another type comes first in the contract."""
    usual = describing(*callers)
    return {"facts": tuple(replace(row, assumption_id=assumption_id) for row in usual["facts"]),
            "generated": tuple((who, replace(row, assumption_id=assumption_id)) for who, row in usual["generated"])}


@pytest.mark.parametrize("theirs, ours", [("external:recv", "external:recv/0123456789"),
                                          ("external:recv/0123456789", "external:recv")], ids=["first", "second"])
def test_a_contradiction_counts_in_a_contract_that_lists_the_types_in_another_order(theirs: str, ours: str) -> None:
    other = Target(component="server", scope=("serve",), called=("serve",),
                   recorded=(examples.contradicting("serve"),), **named(theirs, "serve"))
    found = reasons(Target(beside=(other,), **named(ours, "parse")))
    assert [reason for reason, _ in found] == [CONTRADICTED]


def test_a_contradiction_counts_after_new_code_changed_the_order_of_the_types() -> None:
    before = Target(name="one", scope=SCOPE, recorded=(examples.contradicting("serve"),),
                    **named("external:recv", "parse", "serve"))
    after = before.changed("two", function("serve", 21, "other", ("parse",)), recorded=(),
                           **named("external:recv/0123456789", "parse", "serve"))
    stopped(after, stopped(before))
    assert [reason for reason, _ in reasons(after)] == [CONTRADICTED]


@pytest.mark.parametrize("change, same", [
    ({"assumption_id": "external:recv/0123456789"}, True), ({"statement": "Other words."}, True),
    ({"lean_expr": "returns\n  or ends "}, True), ({"lean_expr": "returns"}, False),
    ({"assumption_id": "external:recvfrom"}, False), ({"ends_by_exception": False}, False),
], ids=["type", "words", "spacing", "text", "function", "exception"])
def test_what_makes_two_descriptions_the_same(change: dict[str, Any], same: bool) -> None:
    contract = Target().contract
    assert (description_sha256(replace(RECV, **change), contract) == description_sha256(RECV, contract)) is same
