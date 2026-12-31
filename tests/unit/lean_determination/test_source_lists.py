"""A yes needs all source that decides it, and every answer says what was missing."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.source_lists import NAMED, SourceList
from appsec_review.lean.determination.statement_check import (
    CheckTask, StatementCheck, assumption_task, index_checks, input_limits_task, statement_task,
)
from tests.unit.lean_determination.examples import (
    CHECKER, EXCERPT, Target, claim, closed, confirmed, freeze, refuted, sha,
)

K = V.SourceListKind
YES, NO, CANNOT_TELL = V.CheckAnswer.YES, V.CheckAnswer.NO, V.CheckAnswer.CANNOT_TELL
STRICT = [K.MAY_CHANGE, K.CAN_CALL, K.CALLER_WITHOUT_SOURCE]
OTHERS = [kind for kind in K if kind not in STRICT]
FURTHER_UP = SourceList.of(K.CALLS_CALLER, ["outer (src/a.c:9)"])
ALL_HAVE_SOURCE = SourceList.of(K.CALLER_WITHOUT_SOURCE, ())
DIRECT = (ALL_HAVE_SOURCE, FURTHER_UP)
WRITTEN = [{"kind": row.kind.value, "settled": row.settled, "count": row.count, "missing": list(row.missing)}
           for row in DIRECT]


def about_the_callers(*lists: SourceList) -> CheckTask:
    target = Target()
    return assumption_task(target.assumption, (EXCERPT,), (), lists, contract=target.contract)


def answer(task: CheckTask, said: V.CheckAnswer = YES, passes_on: V.CheckAnswer | None = NO) -> StatementCheck:
    return closed(task.answered(CHECKER, said, "See the source.", response_sha256=sha(said.value),
                                cost=Cost(wall_ms=20, model_calls=1), passes_on=passes_on))


@pytest.mark.parametrize("settled", [False, True])
@pytest.mark.parametrize("kind", STRICT, ids=str)
def test_a_yes_is_not_recorded_as_one_when_source_that_decides_it_was_missing(kind: K, settled: bool) -> None:
    missing = SourceList.of(kind, ["outer (src/a.c:9)"], settled)
    check = answer(about_the_callers(missing))
    assert (check.answer, check.said, check.lists) == (CANNOT_TELL, YES, (missing,))
    assert [(row.answer, row.said) for row in (
        answer(about_the_callers(missing), NO), answer(about_the_callers(missing), CANNOT_TELL),
        answer(about_the_callers(SourceList.of(kind, (), settled))))] == [(NO, None), (CANNOT_TELL, None), (YES, None)]


@pytest.mark.parametrize("kind", OTHERS, ids=str)
def test_other_missing_source_leaves_the_answer_and_is_named_in_the_decision(kind: K) -> None:
    missing = SourceList.of(kind, ["helper (src/a.c:9)"])
    check = answer(about_the_callers(missing, ALL_HAVE_SOURCE))
    assert (check.answer, check.said) == (YES, None)
    target = Target()
    row = claim(target)
    frozen = freeze(target, row)
    state = target.checked(row, frozen)
    state = replace(state, checks={**state.checks, check.subject_sha256: check})
    result = closed(refuted(target, row, frozen, state=state))
    assert check_determination(result, row, frozen, state) == ()
    assert {use.record: use.missing for use in result.checks if use.missing} == {check.ref: (missing,)}
    silent = replace(result, checks=tuple(replace(use, missing=()) for use in result.checks))
    assert "result does not list the current independent checks" in check_determination(silent, row, frozen, state)


@pytest.mark.parametrize(("said", "passes_on", "stands"), [
    (YES, NO, YES), (YES, YES, CANNOT_TELL), (YES, CANNOT_TELL, CANNOT_TELL), (YES, None, CANNOT_TELL),
    (NO, YES, NO), (NO, None, NO), (CANNOT_TELL, NO, CANNOT_TELL)])
def test_a_yes_about_direct_callers_needs_a_no_about_what_they_hand_on(
        said: V.CheckAnswer, passes_on: V.CheckAnswer | None, stands: V.CheckAnswer) -> None:
    task = about_the_callers(*DIRECT)
    assert closed(task.request).caller_question is not None
    check = answer(task, said, passes_on)
    lowered = said is not stands
    assert (check.answer, check.said, check.passes_on) == (stands, YES if lowered else None, passes_on)


def test_the_second_question_does_not_depend_on_a_known_caller_of_the_callers() -> None:
    task = about_the_callers(ALL_HAVE_SOURCE, SourceList.of(K.CALLS_CALLER, ()))
    assert task.request.caller_question is not None
    assert [answer(task, YES, said).answer for said in (NO, YES, None)] == [YES, CANNOT_TELL, CANNOT_TELL]


@pytest.mark.parametrize("lists", [(), (SourceList.of(K.CAN_CALL, ["outer"]),)])
def test_the_second_question_is_only_asked_about_a_duty_of_the_direct_callers(lists: tuple[SourceList, ...]) -> None:
    task = about_the_callers(*lists)
    assert task.request.caller_question is None
    assert answer(task, NO, YES).passes_on is None
    with pytest.raises(ValueError, match="caller_question"):
        replace(task.request, caller_question="Does one of them hand something on?")


@pytest.mark.parametrize("changes", [
    {"passes_on": None}, {"lists": (FURTHER_UP,)}, {"lists": (SourceList.of(K.CALLS_CALLER, ()),), "passes_on": None}],
    ids=["no-second-question", "callers-without-source-not-named", "neither"])
def test_a_yes_from_before_these_questions_does_not_count(changes: dict[str, Any]) -> None:
    old = replace(answer(about_the_callers(*DIRECT)), **changes)
    assert StatementCheck.from_mapping(old.to_dict()) == old
    assert index_checks((old,)) == {}
    for said in (NO, CANNOT_TELL):
        open_one = replace(old, answer=said)
        assert index_checks((old, open_one)) == {old.subject_sha256: open_one}


def asked_again(target: Target, make: Callable[[tuple[SourceList, ...]], CheckTask], lists: tuple[SourceList, ...] = (),
                passes_on: V.CheckAnswer = NO) -> Any:
    """The state in which one question was answered yes with these lists, and every other one with all source."""
    row = claim(target)
    frozen = freeze(target, row)
    state, check = target.checked(row, frozen), answer(make(lists), YES, passes_on)
    assert check.subject_sha256 in state.checks
    return row, frozen, replace(state, checks={**state.checks, check.subject_sha256: check})


@pytest.mark.parametrize(("missing", "passes_on", "reason", "words"), [
    ((SourceList.of(K.CAN_CALL, ["outer (src/a.c:9)"]),), NO, V.UndecidedReason.ASSUMPTION_NOT_SUPPORTED,
     "it was not shown code that can call the function: outer (src/a.c:9)"),
    (DIRECT, YES, V.UndecidedReason.ASSUMPTION_NOT_SUPPORTED, "it was not shown code that calls one of the callers: outer "
     "(src/a.c:9), and it said that a direct caller hands on something this depends on"),
    ((ALL_HAVE_SOURCE, SourceList.of(K.CALLS_CALLER, ())), CANNOT_TELL, V.UndecidedReason.ASSUMPTION_NOT_SUPPORTED,
     "answered cannot_tell, and it did not rule out that a direct caller hands on something this depends on"),
    ((SourceList.of(K.CALLER_WITHOUT_SOURCE, ["invoke"]), FURTHER_UP), NO, V.UndecidedReason.CALLER_WITHOUT_SOURCE,
     "answered cannot_tell, and it was not shown direct callers that have no source here: invoke"),
], ids=("caller", "handed-on", "nobody-above", "without-source"))
def test_a_refutation_is_stopped_and_the_reason_names_what_was_not_shown(
        missing: tuple[SourceList, ...], passes_on: V.CheckAnswer, reason: V.UndecidedReason, words: str) -> None:
    target = Target()
    row, frozen, state = asked_again(
        target, lambda lists: assumption_task(target.assumption, (EXCERPT,), (), lists, contract=target.contract),
        missing, passes_on=passes_on)
    (found,) = refutation_obstacles(row, frozen, state)
    assert found.reason is reason
    assert found.text.endswith(words)
    row, frozen, state = asked_again(target, lambda lists: assumption_task(
        target.assumption, (EXCERPT,), (), lists, contract=target.contract))
    assert refutation_obstacles(row, frozen, state) == ()


def test_a_confirmation_needs_all_source_as_well() -> None:
    target = Target()
    missing = SourceList.of(K.CAN_CALL, ["outer (src/a.c:9)"])

    def limits(lists: tuple[SourceList, ...]) -> CheckTask:
        return input_limits_task("parse", target.contract, target.manifest, target.graph, (EXCERPT,), (), lists)

    def problems(*lists: SourceList) -> list[str]:
        row, frozen, state = asked_again(target, limits, lists)
        return [text for text in check_determination(confirmed(target, row, frozen, state=state), row, frozen, state)
                if "input_limits" in text]

    assert problems() == []
    (found,) = problems(missing)
    assert "answered cannot_tell" in found and "outer (src/a.c:9)" in found


def test_an_answer_that_does_not_say_what_was_missing_does_not_count() -> None:
    target = Target()
    row = claim(target)
    frozen = freeze(target, row)
    rows = target.checks(row, frozen)
    old = tuple(replace(check, lists=None) for check in rows)
    assert index_checks(rows) and index_checks(old) == {}
    assert index_checks((*old, *rows)) == index_checks(rows)


@pytest.mark.parametrize(("first", "second", "stands"), [
    ((YES, "outer"), (YES,), YES),
    ((YES, "outer"), (NO,), NO),
    ((CANNOT_TELL, "outer"), (YES,), YES),
    ((NO, "outer"), (YES,), NO),
    ((CANNOT_TELL,), (YES,), CANNOT_TELL),
    ((YES,), (YES, "outer"), YES),
    ((YES,), (NO, "outer"), NO),
])
def test_an_answer_with_all_source_replaces_only_an_open_one_without(
        first: tuple[Any, ...], second: tuple[Any, ...], stands: V.CheckAnswer) -> None:
    rows = [answer(about_the_callers(SourceList.of(K.CAN_CALL, missing)), said) for said, *missing in (first, second)]
    for order in (rows, rows[::-1]):
        (found,) = index_checks(order).values()
        assert found.answer is stands


def test_a_long_list_keeps_its_number_and_the_first_names() -> None:
    found = SourceList.of(K.CAN_CALL, [f"f{number}" for number in range(NAMED + 7)])
    assert (found.count, len(found.missing)) == (NAMED + 7, NAMED)
    assert found.words == f"code that can call the function: f0, f1, f2 and {NAMED + 4} more"


@pytest.mark.parametrize(("changes", "message"), [
    ({"answer": "yes", "said": None}, "cannot be yes when source that decides it was missing"),
    ({"said": "no"}, "only for a yes that does not count"),
    ({"lists": []}, "only for a yes that does not count"),
    ({"lists": None}, "only for a yes that does not count"),
    ({"lists": [{"kind": "can_call", "settled": False, "count": 0, "missing": ["outer"]}]}, "number of all missing"),
    ({"lists": [{"kind": "can_call", "settled": False, "count": 2, "missing": []}]}, "number of all missing"),
    ({"lists": [{"kind": "other", "settled": False, "count": 0, "missing": []}] * 2}, "duplicate"),
    ({"passes_on": "no"}, "only for a condition about the direct callers"),
    ({"lists": WRITTEN, "passes_on": "yes", "answer": "yes", "said": None}, "hand on what it was given"),
    ({"lists": WRITTEN, "passes_on": "no"}, "only for a yes that does not count"),
])
def test_a_record_that_contradicts_its_lists_is_refused(changes: dict[str, Any], message: str) -> None:
    document = answer(about_the_callers(SourceList.of(K.CAN_CALL, ["outer"]))).to_dict() | changes
    with pytest.raises(ValueError, match=message):
        StatementCheck.from_mapping({key: value for key, value in document.items() if value is not None})


@pytest.mark.parametrize(("lists", "passes_on", "message"), [
    ([SourceList.of(K.CAN_CALL, ["outer"])], None, "yes"), ([SourceList.of(K.OTHER, [])], None, "missing"),
    ([FURTHER_UP], YES, "hand on what it was given"), ([], YES, "hand on what it was given")])
def test_a_decision_cannot_claim_a_yes_without_the_source_for_it(
        lists: list[SourceList], passes_on: V.CheckAnswer | None, message: str) -> None:
    target = Target()
    row = claim(target)
    frozen = freeze(target, row)
    result = refuted(target, row, frozen)
    (place,) = (number for number, use in enumerate(result.checks) if use.subject is V.CheckSubject.ASSUMPTION)
    assert result.checks[place].answer is YES
    checks = list(result.checks)
    checks[place] = replace(checks[place], missing=tuple(lists), passes_on=passes_on)
    with pytest.raises(ValueError, match=message):
        DeterminationResult.from_mapping(replace(result, checks=tuple(checks)).to_dict())


def test_the_lists_are_part_of_what_was_asked() -> None:
    target = Target()
    row = claim(target)
    frozen = freeze(target, row)
    plain, incomplete = (statement_task(row, frozen, target.contract, target.manifest, (EXCERPT,), (), lists)
                         for lists in ((), (SourceList.of(K.OTHER, ["src/b.c:1-90"]),)))
    assert plain.subject_sha256 == incomplete.subject_sha256
    assert plain.request.identity_sha256 != incomplete.request.identity_sha256
