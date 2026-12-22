"""A model other than the author checks each statement without seeing an outcome, and only yes counts."""
from __future__ import annotations

from dataclasses import replace
import json
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, check_uses
from appsec_review.lean.determination.claims import Alert, FlowStep
from appsec_review.lean.determination.identity import Agent, Cost, Dependency
from appsec_review.lean.determination.proposition import LeanStatement
from appsec_review.lean.determination.statement_check import (
    _FAULTS,
    CheckTask,
    StatementCheck,
    assumption_task,
    harness_accepted,
    harness_tasks,
    in_random_order,
    index_checks,
    statement_task,
)
from tests.unit.lean_determination.examples import (
    CHECKER,
    CLAIM_PLACE,
    EXCERPT,
    Target,
    agent,
    claim,
    closed,
    confirmed,
    freeze,
    function,
    harness,
    lead,
    refuted,
    sha,
)

YES, NO, CANNOT_TELL = V.CheckAnswer.YES, V.CheckAnswer.NO, V.CheckAnswer.CANNOT_TELL


def ask(task: CheckTask, answer: V.CheckAnswer = YES, checker: Agent = CHECKER, attempt: int = 1) -> StatementCheck:
    return closed(task.answered(checker, answer, "See the source.", response_sha256=sha(answer.value),
                                cost=Cost(wall_ms=20, model_calls=1), attempt=attempt))


@pytest.mark.parametrize("make, statement, assumption, refused", [
    (refuted, YES, YES, None),
    (refuted, NO, YES, "check of lean_statement statement answered no"),
    (refuted, CANNOT_TELL, YES, "check of lean_statement statement answered cannot_tell"),
    (refuted, YES, NO, "check of assumption caller-length answered no"),
    (refuted, YES, CANNOT_TELL, "check of assumption caller-length answered cannot_tell"),
    (confirmed, YES, NO, None),
    (confirmed, NO, YES, "check of lean_statement statement answered no"),
])
def test_a_decision_stands_only_on_the_answers_it_needs(make: Any, statement: V.CheckAnswer,
                                                        assumption: V.CheckAnswer, refused: str | None) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition, statement, assumption)
    problems = check_determination(closed(make(target, row, proposition, state=state)), row, proposition, state)
    assert [refused in item for item in problems] == ([True] if refused else [])


def test_an_unasked_question_is_not_a_yes() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    result = refuted(target, row, proposition, state=target.state)
    assert {use.answer for use in result.checks} == {None}
    problems = check_determination(result, row, proposition, target.state)
    assert len(problems) == 2 and all("was not made" in item for item in problems)
    invented = refuted(target, row, proposition)
    assert "result does not list the current independent checks" in check_determination(
        invented, row, proposition, target.state)


@pytest.mark.parametrize("reason, statement, assumption", [
    (V.UndecidedReason.STATEMENT_NOT_ACCEPTED, NO, YES), (V.UndecidedReason.ASSUMPTION_NOT_SUPPORTED, YES, NO)])
def test_a_refused_statement_is_undecided_and_the_refusal_has_to_be_real(
        reason: V.UndecidedReason, statement: V.CheckAnswer, assumption: V.CheckAnswer) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)

    def problems(*answers: V.CheckAnswer) -> tuple[str, ...]:
        state = target.checked(row, proposition, *answers)
        return check_determination(closed(replace(
            refuted(target, row, proposition, state=state), outcome=V.Outcome.UNDECIDED, undecided_reason=reason,
            satisfiability=None, proof=None, sensitivity=None)), row, proposition, state)

    assert problems(statement, assumption) == ()
    assert ["accepted every" in item for item in problems(YES, YES)] == [True]
    assert ["accepted every" in item for item in problems(assumption, statement)] == [True]


@pytest.mark.parametrize("changes, message", [
    ({"checker": Agent(V.AuthorKind.HUMAN, "Ada")}, "never a person's approval"),
    ({"checker": Agent(V.AuthorKind.MODEL, "statement-checker")}, "never a person's approval"),
    ({"checker": agent("statement-author", "model-b")}, "must not be the agent that wrote"),
    ({"author": Agent(V.AuthorKind.MODEL, "statement-author")}, "must name the model that wrote it"),
    ({"cost": Cost(wall_ms=20)}, "must record the model call"),
    ({"claim": None}, "requires a claim"),
], ids=["person", "unnamed", "author", "unknown-author", "no-call", "no-claim"])
def test_only_a_named_model_other_than_the_author_can_answer(changes: dict[str, Any], message: str) -> None:
    target = Target()
    row = claim(target)
    record = target.checks(row, freeze(target, row))[0]
    with pytest.raises(ValueError, match=message):
        StatementCheck.from_mapping(replace(record, **changes).to_dict())
    with pytest.raises(ValueError, match="approved_by"):
        StatementCheck.from_mapping({**record.to_dict(), "approved_by": "Ada"})


def test_one_model_in_both_roles_is_allowed_and_visible() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    assert not target.checks(row, proposition)[0].same_model
    assert target.checks(row, proposition, checker=agent("statement-checker"))[0].same_model


def test_asking_again_does_not_turn_a_no_into_a_yes() -> None:
    target = Target()
    row = claim(target)
    task = statement_task(row, freeze(target, row), target.contract, target.manifest, (EXCERPT,))
    no, yes = ask(task, NO), ask(task, YES)
    assert no.check_id != yes.check_id
    for rows in ((no, yes), (yes, no)):
        assert index_checks(rows) == {task.subject_sha256: no}
    other = agent("statement-checker", "model-b", "a new prompt")
    again = ask(task, YES, other)
    assert index_checks((no, again)) == {task.subject_sha256: no}
    assert index_checks((no, again), other) == {task.subject_sha256: again}
    assert index_checks((no,), other) == {}


def test_a_request_shows_the_finding_and_nothing_about_its_source_author_or_outcome() -> None:
    target = Target()
    alert = Alert("CodeQL", "2.20.0", "secret-suite", ("secret-pack",), "secret-category", "cpp/overflow", "Overflow",
                  "error", (("primary", "secret-fingerprint"),), "https://example.test/secret-alert", True,
                  ((FlowStep(CLAIM_PLACE, "the length comes from here"),),))
    rows = (
        claim(target, claim_id="secret-claim", source_id="secret-source", source_finding_id="secret-finding",
              upstream_state="secret-state", upstream_refs=("secret-ref",)),
        claim(target, claim_id="secret-alert", source_kind=V.ClaimSourceKind.SARIF, title="Length is not checked",
              alert=alert),
        lead(target, claim_id="secret-lead", title="Often changed"),
    )
    statements = [statement_task(row, freeze(target, row), target.contract, target.manifest, (EXCERPT,))
                  for row in rows]
    tasks = (*statements, assumption_task(target.assumption, (EXCERPT,), ("src/huge.cpp",)),
             *harness_tasks(rows[0], harness(rows[0], harness_id="secret-harness"), (EXCERPT,)))
    shown = json.dumps([closed(task.request).to_dict() for task in tasks])
    for hidden in ("secret", "refuted", "confirmed", "undecided", "suppressed", "a" * 40, "vulnerability_list",
                   "sarif", "-author", "model-a", "claude", "The claim is a read out of bounds", "attempt"):
        assert hidden not in shown, hidden
    for needed in ("parse reads one byte past a short packet.", "the length comes from here", "cpp/overflow",
                   "A length check here was changed three times.", "length = buffer.size", "length is at most 64",
                   "for every allowed input, parse and the one modeled function it calls finishes",
                   "reading outside an object", "names no specific failure", "def statement : Prop := True",
                   "parse(buffer, length)", EXCERPT.text, "src/huge.cpp"):
        assert needed in shown, needed


def test_answers_hold_through_a_change_and_back_only_for_unchanged_content() -> None:
    first = Target()
    row = claim(first)
    checks = index_checks(first.checks(row, freeze(first, row)))

    def unanswered(target: Target, **changes: Any) -> list[str]:
        proposition = freeze(target, claim(target), **changes)
        return [use.subject_id for use in check_uses(proposition, replace(target.state, checks=checks))
                if use.answer is None]

    unrelated = first.changed("two", function("other", 41, "other"))
    caller = unrelated.changed("three", function("serve", 21, "serve differently", ("parse",)))
    callee = unrelated.changed("four", function("read_u16", 1, "read differently"))
    restored = callee.changed("five", first.functions[0])
    assert [unanswered(target) for target in (unrelated, caller, callee, restored)] == [
        [], ["caller-length"], ["statement"], []]
    weaker = LeanStatement("Frozen.V1", "Frozen.V1.statement", ("Model.Packet",), "def statement : Prop := 1 = 1")
    assert unanswered(first, statement=weaker) == ["statement"]


def test_a_statement_is_asked_about_again_when_a_condition_is_reworded() -> None:
    target = Target()
    proposition = freeze(target, claim(target))
    reworded = tuple(replace(item, sha256=sha("other words")) if item.kind is V.DependencyKind.ASSUMPTION_TEXT
                     else item for item in proposition.depends_on)
    assert replace(proposition, depends_on=reworded).reading_sha256 != proposition.reading_sha256
    explained = replace(proposition, mapping=replace(proposition.mapping, rationale="Another explanation."))
    assert explained.reading_sha256 == proposition.reading_sha256


def test_a_shared_assumption_is_asked_about_once_in_an_order_that_follows_the_nonce() -> None:
    target = Target()
    rows = [claim(target, claim_id=f"V-{index}", title=f"Finding {index}") for index in range(8)]
    tasks = [task for row in rows for task in (
        statement_task(row, freeze(target, row), target.contract, target.manifest, (EXCERPT,)),
        assumption_task(target.assumption, (EXCERPT,)))]
    one = in_random_order(tasks, "one")
    assert len(one) == 9 and one == in_random_order(tasks[::-1], "one")
    assert one != in_random_order(tasks, "two") and one != tuple(dict.fromkeys(
        task for task in tasks if task.subject is V.CheckSubject.LEAN_STATEMENT))
    shared = [ask(task) for task in one if task.subject is V.CheckSubject.ASSUMPTION]
    checks = index_checks((*shared, *(ask(task) for task in tasks[::2])))
    for row in rows:
        proposition = freeze(target, row)
        state = replace(target.state, checks=checks)
        assert check_determination(refuted(target, row, proposition, state=state), row, proposition, state) == ()


def test_an_assumption_that_names_no_code_cannot_be_checked_or_relied_on() -> None:
    target = Target(describes=None)
    row = claim(target)
    proposition = freeze(target, row)
    with pytest.raises(ValueError, match="does not name the code"):
        assumption_task(target.assumption, (EXCERPT,))
    state = target.checked(row, proposition)
    problems = check_determination(refuted(target, row, proposition, state=state), row, proposition, state)
    assert ["check of assumption caller-length was not made" in item for item in problems] == [True]


def test_a_library_condition_must_only_not_be_contradicted_by_the_source() -> None:
    row = Target().assumption
    library = replace(row, kind=V.AssumptionKind.LIBRARY_BEHAVIOR,
                      describes=(Dependency(V.DependencyKind.LIBRARY, "libstdc++", sha("libstdc++")),))
    assert "make this condition true" in assumption_task(row, ()).request.question
    assert "contradict it" in assumption_task(library, ()).request.question


def test_a_harness_meets_the_same_standard() -> None:
    row = claim(Target())
    reading = closed(harness(row))
    tasks = harness_tasks(row, reading, (EXCERPT,))
    assert [task.request.formal_text for task in tasks] == [reading.source, None, None]
    assert harness_accepted(reading, index_checks(map(ask, tasks)))
    for index in range(len(tasks)):
        answers = [ask(task, NO if place == index else YES) for place, task in enumerate(tasks)]
        assert not harness_accepted(reading, index_checks(answers))
        assert not harness_accepted(reading, index_checks(answers[:index] + answers[index + 1:]))
    accepted = index_checks(map(ask, tasks))
    assert harness_accepted(replace(reading, author=agent("another-author")), accepted)
    for changes in ({"input_limits": ("length is at most 8",)}, {"options": ("--unwind", "2")},
                    {"source": "void harness(void) {}"}, {"code_sha256": sha("new code")},
                    {"engine": V.HarnessEngine.ESBMC}):
        assert not harness_accepted(replace(reading, **changes), accepted), changes


def test_a_question_is_refused_for_records_that_do_not_belong_together() -> None:
    target = Target()
    row, other = claim(target), claim(target, title="Another finding")
    proposition = freeze(target, row)
    with pytest.raises(ValueError, match="was not given"):
        statement_task(other, proposition, target.contract, target.manifest, ())
    with pytest.raises(ValueError, match="was not given"):
        harness_tasks(other, harness(row), ())
    moved = tuple(replace(item, sha256=sha("other")) if item.kind is V.DependencyKind.CONTRACT_FUNCTION else item
                  for item in proposition.depends_on)
    with pytest.raises(ValueError, match="different contract"):
        statement_task(row, replace(proposition, depends_on=moved), target.contract, target.manifest, ())


def test_every_fault_has_plain_words() -> None:
    assert _FAULTS.keys() == set(V.ModelErrorKind)
