"""The recorded answer to which failures a finding reports, and what a decision does without a usable one."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, check_uses, refutation_obstacles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.dependencies import DecisionState, decision_dependencies, reader_classes
from appsec_review.lean.determination.finding_words import FindingWords
from appsec_review.lean.determination.identity import Agent, Cost
from appsec_review.lean.determination.proposition import FrozenProposition, Property
from appsec_review.lean.determination.statement_check import (
    StatementCheck,
    checking_agents,
    failure_check,
    index_checks,
    index_failures,
)
from tests.unit.lean_determination.examples import (
    AUTHOR,
    CHECKER,
    Target,
    agent,
    claim,
    closed,
    confirmed,
    freeze,
    refuted,
    sha,
)

BOUNDS, LEAK = V.FailureClass.OUT_OF_BOUNDS, V.FailureClass.RESOURCE_NOT_RELEASED
F, R, WRONG = V.FailureClass, V.UndecidedReason, V.FailureClass.WRONG_VALUE
RESULT = Property(V.PropertyTemplate.POSTCONDITION, ensures="result.toNat < 9")
OTHER_FAULT = "the counterexample shows a different fault from the one claimed"
NOT_NOTICED = "the statement was not shown to fail where the claimed issue is real"
SUBJECT, NOT_CONFIRMED = V.CheckSubject.FAILURE_CLASS, V.UndecidedReason.FAILURE_CLASS_NOT_CONFIRMED
READER = agent("failure-reader", "model-b")
CHECKERS = checking_agents(CHECKER, READER)


def unnamed(target: Target, **changes: Any) -> Claim:
    """A finding whose rule says nothing about the kind of failure."""
    return claim(target, **{"cwe": None, "hint": None, **changes})


def reads(row: Claim, *classes: V.FailureClass, reader: Agent = READER, said: str = "reply",
          failure: str | None = None) -> StatementCheck:
    return closed(failure_check(FindingWords.of(row, failure), reader, classes, "The text says so.",
                                response_sha256=sha(said), cost=Cost(model_calls=1)))


def stated(target: Target, row: Claim, *classes: V.FailureClass, **changes: Any) -> FrozenProposition:
    """A statement whose author named ``classes``."""
    mapping = replace(freeze(target, row, **changes).mapping, failure_classes=tuple(sorted(classes)))
    return freeze(target, row, mapping=mapping, **changes)


def case(*answers: Callable[[Claim], StatementCheck], classes: tuple[V.FailureClass, ...] = (BOUNDS,),
         cwe: str | None = None, **changes: Any) -> tuple[Target, Claim, FrozenProposition, DecisionState]:
    """Every other question has a yes, so only ``answers`` can be in the way."""
    target = Target()
    row = unnamed(target, cwe=cwe)
    statement = stated(target, row, *classes, **changes)
    rows = [answer(row) for answer in answers]
    return target, row, statement, replace(target.checked(row, statement), failures=index_failures(rows))


def bounds(row: Claim) -> StatementCheck:
    return reads(row, BOUNDS)


def says(*classes: V.FailureClass) -> Callable[[Claim], StatementCheck]:
    return lambda row: reads(row, *classes)


def nothing(row: Claim) -> StatementCheck:
    return reads(row, said="nothing found")


def by_the_author(row: Claim) -> StatementCheck:
    return reads(row, BOUNDS, reader=replace(READER, name=AUTHOR.name))


def test_findings_with_the_same_words_share_a_record() -> None:
    target = Target()
    row = unnamed(target)
    check, other = reads(row, LEAK, BOUNDS), unnamed(target, claim_id="V-2", source_finding_id="V-2")
    assert check.failure_classes == (BOUNDS, LEAK) and check.answer is V.CheckAnswer.YES and check.claim is None
    assert reads(row).answer is V.CheckAnswer.NO
    assert reads(other, BOUNDS, LEAK) == check
    assert reads(unnamed(target, statement="parse never ends."), BOUNDS, LEAK).subject_sha256 != check.subject_sha256


@pytest.mark.parametrize("change, problem", [
    ({"failure_classes": ["resource_not_released", "out_of_bounds"]}, "must be sorted"),
    ({"failure_classes": []}, "answer must be"),
    ({"answer": "no"}, "answer must be"),
    ({"answer": "cannot_tell"}, "answer must be"),
    ({"subject": "assumption"}, "belongs only to"),
    ({"claim": {"id": "V-1", "sha256": "0" * 64}}, "claim"),
], ids=["unsorted", "yes-without-any", "no-with-one", "cannot-tell", "another-question", "about-one-claim"])
def test_a_record_that_contradicts_itself_is_refused(change: dict[str, Any], problem: str) -> None:
    raw = reads(unnamed(Target()), BOUNDS).to_dict()
    with pytest.raises(ValueError, match=problem):
        StatementCheck.from_mapping({**raw, **change})


def test_records_from_before_this_question_load_and_keep_their_digest() -> None:
    target = Target()
    row = claim(target)
    statement = freeze(target, row)
    for record in (statement, *target.checks(row, statement)):
        assert "failure_classes" not in str(record.to_dict()) and closed(record).ref == record.ref
    named = stated(target, row, BOUNDS)
    assert closed(named).mapping.failure_classes == (BOUNDS,) and named.ref != statement.ref
    assert named.statement_sha256 == statement.statement_sha256


def test_what_any_answer_names_counts_and_an_empty_answer_stands_alone() -> None:
    row = unnamed(Target())
    first, second, empty = bounds(row), reads(row, LEAK, said="again"), nothing(row)
    digest = first.subject_sha256
    assert index_failures([first, second, first]) == {digest: (first, second)}
    assert index_failures([first, empty, second]) == {digest: (empty,)}
    elsewhere = reads(row, BOUNDS, reader=replace(READER, model="model-c"))
    assert index_failures([elsewhere, second], CHECKERS) == {digest: (second,)}
    assert index_failures([first], checking_agents(CHECKER)) == {}


def test_each_question_has_its_own_agent() -> None:
    target = Target()
    row = claim(target)
    checks = target.checks(row, freeze(target, row))
    assert index_checks(checks, CHECKERS) == index_checks(checks) != {}
    assert index_checks(checks, checking_agents(READER, CHECKER)) == {}


@pytest.mark.parametrize("answers, classes", [
    ((), None),
    ((by_the_author,), None),
    ((nothing,), ()),
    ((bounds,), (BOUNDS,)),
    ((bounds, lambda row: reads(row, LEAK, said="again")), (BOUNDS, LEAK)),
], ids=["nobody-asked", "the-author", "names-nothing", "one", "two-answers"])
def test_no_answer_is_told_from_an_answer_that_names_nothing(
        answers: tuple[Any, ...], classes: tuple[V.FailureClass, ...] | None) -> None:
    _, row, statement, state = case(*answers)
    assert reader_classes(row, statement, state) == classes


def test_a_finding_without_a_text_is_read_with_the_failure_that_its_author_chose() -> None:
    target = Target()
    row = unnamed(target, statement=None)
    statement = stated(target, row, BOUNDS)
    chosen = statement.mapping.derived_failure
    for failure, classes in ((chosen, (BOUNDS,)), ("parse returns too much", None)):
        state = replace(target.state, failures=index_failures([reads(row, BOUNDS, failure=failure)]))
        assert reader_classes(row, statement, state) == classes


def test_the_question_is_asked_exactly_when_the_author_named_failures() -> None:
    for classes in ((), (BOUNDS,)):
        _, row, statement, state = case(classes=classes)
        asked = [use.subject_id for use in check_uses(row, statement, state) if use.subject is SUBJECT]
        assert asked == ["finding"] * len(classes)


@pytest.mark.parametrize("decided", [refuted, confirmed], ids=["refuted", "confirmed"])
@pytest.mark.parametrize("answers, said", [
    ((), "was not made"),
    ((by_the_author,), "was not made"),
    ((nothing,), "named no failure that the finding reports"),
    ((bounds, nothing), "named no failure that the finding reports"),
], ids=["nobody-asked", "the-author", "names-nothing", "one-of-two-names-nothing"])
def test_without_a_usable_answer_a_finding_is_neither_refuted_nor_confirmed(
        decided: Any, answers: tuple[Any, ...], said: str) -> None:
    target, row, statement, state = case(*answers)
    (obstacle,) = refutation_obstacles(row, statement, state)
    assert (obstacle.reason, obstacle.subject) == (NOT_CONFIRMED, "finding") and said in obstacle.text
    problems = check_determination(decided(target, row, statement, state=state), row, statement, state)
    assert any(said in problem for problem in problems), problems


@pytest.mark.parametrize("decided", [refuted, confirmed], ids=["refuted", "confirmed"])
def test_a_decision_names_every_answer_that_stands(decided: Any) -> None:
    target, row, statement, state = case(bounds, lambda row: reads(row, BOUNDS, said="again"))
    assert refutation_obstacles(row, statement, state) == ()
    result = closed(decided(target, row, statement, state=state))
    assert check_determination(result, row, statement, state) == ()
    uses = [use for use in result.checks if use.subject is SUBJECT]
    assert [use.subject_id for use in uses] == ["finding", "finding:2"] and uses[0].record != uses[1].record


def test_another_answer_reopens_a_decision() -> None:
    _, row, statement, state = case(bounds)
    rests = [item.sha256 for answers in ([bounds(row)], [bounds(row), reads(row, LEAK, said="again")], [nothing(row)], [])
             for item in decision_dependencies(row, statement, replace(state, failures=index_failures(answers)))
             if item.subject == "failure_class:finding"]
    assert len(rests) == len(set(rests)) == 4 and rests[-1] is None


@pytest.mark.parametrize("decided", [refuted, confirmed], ids=["refuted", "confirmed"])
@pytest.mark.parametrize("author, reader, reason, said", [
    ((BOUNDS,), (BOUNDS, WRONG), R.FAILURE_NOT_COVERED, "does not cover out_of_bounds and wrong_value"),
    ((BOUNDS,), (BOUNDS, LEAK), R.RELEASE_NOT_MODELED, "no statement covers that"),
    ((BOUNDS,), (BOUNDS, F.OTHER), R.FAILURE_NOT_COVERED, "no statement covers that"),
    ((BOUNDS,), (WRONG,), NOT_CONFIRMED, "the checking agent wrong_value"),
    ((BOUNDS,), (F.NULL_POINTER,), NOT_CONFIRMED, "the checking agent null_pointer"),
    ((F.NULL_POINTER,), (F.NULL_POINTER,), R.FAILURE_NOT_COVERED, "out_of_bounds_read is not what null_pointer means"),
    ((), (BOUNDS,), R.NO_CLAIMED_FAILURE, "the author finds no failure"),
], ids=["one-more", "one-more-without-a-template", "other", "another", "another-fault", "chosen-fault", "older-statement"])
def test_a_statement_that_misses_what_one_agent_reads_decides_nothing(
        decided: Any, author: tuple[F, ...], reader: tuple[F, ...], reason: R, said: str) -> None:
    target, row, statement, state = case(says(*reader), classes=author)
    (obstacle,) = refutation_obstacles(row, statement, state)
    assert (obstacle.reason, obstacle.subject) == (reason, "finding") and said in obstacle.text
    problems = check_determination(decided(target, row, statement, state=state), row, statement, state)
    assert obstacle.text in problems, problems


@pytest.mark.parametrize("decided", [refuted, confirmed], ids=["refuted", "confirmed"])
def test_a_statement_that_covers_what_both_read_decides(decided: Any) -> None:
    for author, reader in (((BOUNDS,), (BOUNDS, F.NULL_POINTER)), ((BOUNDS, F.ENDLESS_LOOP), (BOUNDS,))):
        target, row, statement, state = case(says(*reader), classes=author)
        assert check_determination(decided(target, row, statement, state=state), row, statement, state) == ()


@pytest.mark.parametrize("author, reader, counts", [
    ((BOUNDS,), (BOUNDS,), False),
    ((BOUNDS, WRONG), (BOUNDS,), False),
    ((BOUNDS,), (BOUNDS, WRONG), False),
    ((BOUNDS, WRONG), None, False),
    ((BOUNDS, WRONG), (BOUNDS, WRONG), True),
], ids=["neither", "only-the-author", "only-the-reader", "no-answer", "both"])
def test_a_wrong_result_counts_only_if_both_agents_read_one_in_the_finding(
        author: tuple[F, ...], reader: tuple[F, ...] | None, counts: bool) -> None:
    answers = () if reader is None else (says(*reader),)
    target, row, statement, state = case(*answers, classes=author, cwe="CWE-20", property=RESULT)
    failed, holds = confirmed(target, row, statement, state=state), refuted(target, row, statement, state=state)
    assert failed.counterexample is not None and holds.sensitivity is not None
    for fault, shown in ((None, counts), (V.ModelErrorKind.OUT_OF_BOUNDS_READ, True)):
        example = replace(failed, counterexample=replace(failed.counterexample, model_error=fault))
        variant = replace(holds, sensitivity=replace(holds.sensitivity, model_error=fault))
        assert (OTHER_FAULT not in check_determination(example, row, statement, state)) is shown
        assert (NOT_NOTICED not in check_determination(variant, row, statement, state)) is shown


@pytest.mark.parametrize("author, reader, shown", [
    ((F.PROGRAM_STOPS,), (F.PROGRAM_STOPS,), True),
    ((WRONG, F.PROGRAM_STOPS), (WRONG,), False),
    ((WRONG, F.PROGRAM_STOPS), None, False),
], ids=["both", "only-the-author", "no-answer"])
def test_a_stop_counts_only_if_both_agents_read_one_in_the_finding(
        author: tuple[F, ...], reader: tuple[F, ...] | None, shown: bool) -> None:
    answers, stops = () if reader is None else (says(*reader),), V.RunEnding.ABORTS
    target, row, statement, state = case(
        *answers, classes=author, property=RESULT, claimed_error_kinds=(), claimed_endings=(stops, V.RunEnding.THROWS))
    failed, holds = confirmed(target, row, statement, state=state, ending=stops), refuted(target, row, statement, state=state)
    assert holds.sensitivity is not None
    variant = replace(holds, sensitivity=replace(holds.sensitivity, model_error=None, ending=stops))
    assert (OTHER_FAULT not in check_determination(failed, row, statement, state)) is shown
    assert (NOT_NOTICED not in check_determination(variant, row, statement, state)) is shown


@pytest.mark.parametrize("late", [F.UNSET_DATA, F.RELEASED_MEMORY])
def test_a_kind_that_only_the_checking_agent_reads_had_no_checks_when_the_statement_was_written(late: F) -> None:
    for classes, reasons in (((WRONG,), [R.PROPERTY_NOT_EXPRESSIBLE]), ((WRONG, late), [])):
        _, row, statement, state = case(says(WRONG, late), classes=classes, property=RESULT, claimed_error_kinds=())
        found = [item for item in refutation_obstacles(row, statement, state) if "only the checking agent" in item.text]
        assert [item.reason for item in found] == reasons and all(late.value in item.text for item in found)


@pytest.mark.parametrize("reader, reason", [
    ((WRONG, F.PROGRAM_STOPS), R.FAILURE_NOT_COVERED),
    ((WRONG, F.NULL_POINTER), R.STOP_NOT_ACCEPTED),
    ((WRONG,), None),
], ids=["a-stop", "a-fault-that-ends-the-program", "neither"])
def test_a_statement_that_accepts_a_stop_answers_no_finding_in_which_the_checking_agent_reads_one(
        reader: tuple[F, ...], reason: R | None) -> None:
    _, row, statement, state = case(says(*reader), classes=(WRONG,), property=RESULT, claimed_error_kinds=())
    accepts = replace(statement, property=replace(RESULT, may_abort=True))
    found = {item.reason for item in refutation_obstacles(row, accepts, state)}
    assert found & {R.FAILURE_NOT_COVERED, R.STOP_NOT_ACCEPTED} == ({reason} if reason else set())
