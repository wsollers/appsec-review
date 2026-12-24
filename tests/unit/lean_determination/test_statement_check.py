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
from appsec_review.lean.determination.result import NativeReproduction
from appsec_review.lean.determination.statement_check import (
    CheckTask,
    StatementCheck,
    assumption_task,
    checking_agents,
    harness_can_confirm,
    harness_can_refute,
    harness_tasks,
    in_random_order,
    index_checks,
    input_limits_task,
    kind_task,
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
    native,
    refuted,
    sha,
)

S = V.CheckSubject
YES, NO, CANNOT_TELL = V.CheckAnswer.YES, V.CheckAnswer.NO, V.CheckAnswer.CANNOT_TELL


def ask(task: CheckTask, answer: V.CheckAnswer = YES, checker: Agent = CHECKER, attempt: int = 1) -> StatementCheck:
    return closed(task.answered(checker, answer, "See the source.", response_sha256=sha(answer.value),
                                cost=Cost(wall_ms=20, model_calls=1), attempt=attempt))


@pytest.mark.parametrize("make, answers, refused", [
    (refuted, (YES, YES, NO), None),
    (refuted, (NO, YES, YES), "check of lean_statement statement answered no"),
    (refuted, (CANNOT_TELL, YES, YES), "check of lean_statement statement answered cannot_tell"),
    (refuted, (YES, NO, YES), "check of assumption caller-length answered no"),
    (refuted, (YES, CANNOT_TELL, YES), "check of assumption caller-length answered cannot_tell"),
    (confirmed, (YES, NO, YES), None),
    (confirmed, (NO, YES, YES), "check of lean_statement statement answered no"),
    (confirmed, (YES, YES, NO), "check of input_limits parse answered no"),
    (confirmed, (YES, YES, CANNOT_TELL), "check of input_limits parse answered cannot_tell"),
])
def test_a_decision_stands_only_on_the_answers_it_needs(make: Any, answers: tuple[V.CheckAnswer, ...],
                                                        refused: str | None) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition, *answers)
    problems = check_determination(closed(make(target, row, proposition, state=state)), row, proposition, state)
    assert [refused in item for item in problems] == ([True] if refused else [])


def test_an_unasked_question_is_not_a_yes() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    result = refuted(target, row, proposition, state=target.state)
    assert {use.answer for use in result.checks} == {None}
    problems = check_determination(result, row, proposition, target.state)
    assert len(problems) == 3 and all("was not made" in item for item in problems)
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
            satisfiability=None, proof=None, sensitivity=None, ruled_out_inputs=None)), row, proposition, state)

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
    assert index_checks((no, again), checking_agents(other)) == {task.subject_sha256: again}
    assert index_checks((no,), checking_agents(other)) == {}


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
             input_limits_task("parse", target.contract, target.manifest, target.graph, (EXCERPT,)),
             *harness_tasks(rows[0], harness(rows[0], harness_id="secret-harness"), (EXCERPT,)))
    shown = json.dumps([closed(task.request).to_dict() for task in tasks])
    for hidden in ("secret", "refuted", "confirmed", "undecided", "suppressed", "a" * 40, "vulnerability_list",
                   "sarif", "-author", "model-a", "claude", "The claim is a read out of bounds", "attempt"):
        assert hidden not in shown, hidden
    for needed in ("parse reads one byte past a short packet.", "the length comes from here", "cpp/overflow",
                   "A length check here was changed three times.", "length is at most 64",
                   "For every allowed input, parse (src/packet.cpp:11-20) returns normally",
                   "the n (unsigned) bytes at p all hold ordinary data", "a read outside an object",
                   "The finding names no failure.", "def statement : Prop :=", "parse(buffer, length)",
                   "Called from outside the source: A packet from any host", EXCERPT.text, "src/huge.cpp"):
        assert needed in shown, needed


def test_answers_hold_through_a_change_and_back_only_for_unchanged_content() -> None:
    first = Target()
    row = claim(first)
    checks = index_checks(first.checks(row, freeze(first, row)))

    def unanswered(target: Target, **changes: Any) -> list[str]:
        proposition = freeze(target, claim(target), **changes)
        return [f"{use.subject.value}:{use.subject_id}" for use in check_uses(
            claim(target), proposition, replace(target.state, checks=checks)) if use.answer is None]

    unrelated = first.changed("two", function("other", 41, "other"))
    caller = unrelated.changed("three", function("serve", 21, "serve differently", ("parse",)))
    callee = unrelated.changed("four", function("read_u16", 1, "read differently"))
    restored = callee.changed("five", first.functions[0])
    assert [unanswered(target) for target in (unrelated, caller, callee, restored)] == [
        [], ["assumption:caller-length", "assumption_kind:caller-length"], ["lean_statement:statement"], []]
    weaker = LeanStatement("Frozen.V1", "Frozen.V1.statement", ("Model.t.parse",), "def statement : Prop := 1 = 1")
    assert unanswered(first, statement=weaker) == ["lean_statement:statement"]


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
        assumption_task(target.assumption, (EXCERPT,), contract=target.contract),
        kind_task(target.assumption, target.contract, (EXCERPT,)))]
    one = in_random_order(tasks, "one")
    assert len(one) == 10 and one == in_random_order(tasks[::-1], "one")
    assert one != in_random_order(tasks, "two") and one != tuple(dict.fromkeys(
        task for task in tasks if task.subject is V.CheckSubject.LEAN_STATEMENT))
    shared = [ask(task) for task in one if task.subject is not V.CheckSubject.LEAN_STATEMENT]
    checks = index_checks((*shared, *(ask(task) for task in tasks[::3])))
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
    assert [item.split(" of ")[1] for item in problems] == [
        "assumption caller-length was not made", "assumption_kind caller-length was not made"]


def test_the_question_about_a_condition_fits_what_has_to_make_it_true() -> None:
    row = Target().assumption
    library = replace(row, kind=V.AssumptionKind.LIBRARY_BEHAVIOR,
                      describes=(Dependency(V.DependencyKind.LIBRARY, "recvfrom", sha("libc")),))
    wrapper = replace(library, describes=(*library.describes, Dependency(
        V.DependencyKind.FUNCTION_CLOSURE, "net_udp_recv", sha("wrapper"))))
    source, outside, through = (assumption_task(item, ()).request.question for item in (row, library, wrapper))
    assert "source shown make this condition true" in source
    assert "contradict it" in outside
    assert "together with the documented behaviour of what it calls" in through


@pytest.mark.parametrize("engine, refutes", [(V.HarnessEngine.ESBMC, True), (V.HarnessEngine.NATIVE, False)])
def test_a_harness_needs_the_same_answers_as_a_proof_or_a_counterexample(engine: V.HarnessEngine,
                                                                         refutes: bool) -> None:
    target = Target()
    row = claim(target)
    reading = closed(harness(row, engine=engine, setup=("the connection is open",)))
    tasks = harness_tasks(row, reading, (EXCERPT,), contract=target.contract)
    assert [task.request.formal_text for task in tasks] == [reading.source, *[None] * (len(tasks) - 1)]

    def decides(answers: list[StatementCheck], run: NativeReproduction = native()) -> tuple[bool, bool]:
        checks = index_checks(answers)
        return harness_can_refute(reading, checks), harness_can_confirm(
            reading, checks, run, target.contract, target.manifest, target.graph)

    everything = [ask(task) for task in tasks]
    assert decides(everything) == (refutes, True)
    needed = {S.HARNESS: (False, False), S.HARNESS_CONDITION: (False, True), S.HARNESS_LIMITS: (refutes, False),
              S.HARNESS_SETUP: (refutes, False)}
    for index, task in enumerate(tasks):
        refused = [ask(item, NO) if item is task else row for item, row in zip(tasks, everything, strict=True)]
        assert decides(refused) == decides(everything[:index] + everything[index + 1:]) == needed[task.subject]
    # A run of the program itself meets every limit there is, and a direct call to a function none.
    limits = [row for row in everything if row.subject is not S.HARNESS_LIMITS]
    assert decides(limits, native("network", V.ReproductionLevel.PROGRAM)) == (refutes, True)
    for run in (native(level=V.ReproductionLevel.FUNCTION_HARNESS), native("read_u16"), native(reproduced=False)):
        assert decides(everything, run) == (refutes, False)


def test_an_answer_about_a_harness_holds_only_for_that_harness() -> None:
    row = claim(Target())
    reading = harness(row)
    accepted = index_checks(map(ask, harness_tasks(row, reading, (EXCERPT,))))
    assert harness_can_refute(replace(reading, author=agent("another-author")), accepted)
    for changes in ({"input_limits": ("length is at most 8",)}, {"options": ("--unwind", "2")},
                    {"source": "void harness(void) {}"}, {"code_sha256": sha("new code")},
                    {"engine": V.HarnessEngine.ESBMC}):
        assert not harness_can_refute(replace(reading, **changes), accepted), changes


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


def test_input_limits_are_not_asked_of_a_function_that_nothing_is_known_to_call() -> None:
    """Otherwise dead code would pass, because nothing in the source limits it."""
    dead = Target(called=())
    with pytest.raises(ValueError, match="nothing is known to call parse"):
        input_limits_task("parse", dead.contract, dead.manifest, dead.graph, ())
    started = dead.changed("two", function("main", 31, "main", ("serve",)))
    assert "Called from outside" not in " ".join(input_limits_task(
        "parse", started.contract, started.manifest, started.graph, ()).request.reading)
    with pytest.raises(ValueError, match="not an entry function"):
        input_limits_task("read_u16", started.contract, started.manifest, started.graph, ())


def test_a_reading_its_parts_do_not_produce_is_never_shown() -> None:
    target = Target()
    row = claim(target)
    softened = replace(freeze(target, row), reading=("Every length is allowed.",))
    with pytest.raises(ValueError, match="reading that its parts do not produce"):
        statement_task(row, softened, target.contract, target.manifest, ())
