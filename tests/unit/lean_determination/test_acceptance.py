"""What a decision needs before it is accepted, one missing or wrong piece at a time."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from functools import cached_property
import json
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import (
    check_complete,
    check_determination,
    check_removal,
    code_removed,
    refutation_obstacles,
    undecided,
)
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import (
    BuildDifference,
    ComponentContract,
    FactKeepers,
    Precondition,
    Program,
)
from appsec_review.lean.determination.dependencies import DecisionState, callers_unseen
from appsec_review.lean.determination.identity import Cost, Dependency, SourceLocation
from appsec_review.lean.determination.inventory import IncompleteUnit
from appsec_review.lean.determination.proposition import FrozenProposition, Property
from appsec_review.lean.determination.result import (
    DeterminationResult,
    NativeReproduction,
    ScriptedAnswer,
)
from appsec_review.lean.determination.searching import DefinitionSearch, NameUse, ProgramSearch
from appsec_review.lean.determination.statement_check import index_checks, outside_answer_task
from appsec_review.lean.determination.tracing import follow_claim, removal_evidence
from appsec_review.lean.extract.manifest import one_thread
from appsec_review.storage.atomic import canonical_json_sha256
from tests.unit.lean_determination.examples import (
    AUTHOR,
    CHECKER,
    FACT,
    NO_HOOK,
    PATH,
    ROOT,
    Target,
    buffered,
    claim,
    closed,
    confirmed,
    ending,
    finished,
    freeze,
    function,
    native,
    refuted,
    removed,
    searching,
    sha,
    shared,
    throwing,
    tool,
)

R = V.UndecidedReason
Change = Callable[[DeterminationResult], DeterminationResult]


def case(target: Target | None = None, **changes: Any) -> tuple[Target, Claim, FrozenProposition, DecisionState]:
    target = target or Target()
    row = claim(target, **changes)
    proposition = freeze(target, row)
    return target, row, proposition, target.checked(row, proposition)


def with_part(part: str, **changes: Any) -> Change:
    return lambda result: replace(result, **{part: replace(getattr(result, part), **changes)})


@pytest.mark.parametrize("change, problem", [
    (lambda row: replace(row, proof=None), "refutation lacks proof, satisfiability or sensitivity evidence"),
    (lambda row: replace(row, satisfiability=None), "refutation lacks proof, satisfiability or sensitivity evidence"),
    (lambda row: replace(row, sensitivity=None), "refutation lacks proof, satisfiability or sensitivity evidence"),
    (with_part("proof", proposition_sha256=sha("other")), "the proof is not of the frozen statement"),
    (with_part("proof", type_is_frozen_statement=False), "the proof is not of the frozen statement"),
    (with_part("proof", kernel_replayed=False), "the proof was not replayed by the kernel"),
    (with_part("proof", checker=tool("checker", "2")), "the proof was checked by a different checker"),
    (with_part("proof", axioms=("propext", "sorryAx")), "the proof uses axioms that are not allowed: ['sorryAx']"),
    (with_part("satisfiability", satisfiable=False, exercised=False), "no input was shown to meet the assumptions"),
    (with_part("satisfiability", exercised=False),
     "no allowed input was shown to reach the situation the statement is about"),
    (with_part("satisfiability", proposition_sha256=sha("other")), "no input was shown to meet the assumptions"),
    (with_part("sensitivity", statement_sha256=sha("other")), "sensitivity was checked with a different statement"),
    (with_part("sensitivity", statement_fails=False),
     "the statement was not shown to fail where the claimed issue is real"),
    (with_part("sensitivity", model_error=V.ModelErrorKind.DIVISION_BY_ZERO),
     "the statement was not shown to fail where the claimed issue is real"),
    (with_part("sensitivity", native=native(reproduced=False)),
     "the statement was not shown to fail where the claimed issue is real"),
], ids=["no-proof", "no-satisfiability", "no-sensitivity", "proof-of-another", "another-type", "not-replayed",
        "another-checker", "sorry", "assumptions-contradict", "never-reached", "satisfiability-of-another",
        "sensitivity-of-another", "variant-passes", "variant-fails-otherwise", "variant-is-fine-natively"])
def test_refutation_needs_every_piece_of_evidence(change: Change, problem: str) -> None:
    target, row, proposition, state = case()
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state) == ()
    assert problem in check_determination(change(result), row, proposition, state)


def test_a_variant_with_the_same_model_shows_nothing() -> None:
    target, row, proposition, state = case()
    model = target.manifest.function("parse")
    assert model
    result = with_part("sensitivity", variant_model_sha256=model.model_sha256)(refuted(target, row, proposition))
    assert check_determination(result, row, proposition, state) == ("the sensitivity variant is the same model",)


def test_a_model_written_by_hand_refutes_nothing() -> None:
    class Written(Target):
        @property
        def manifest(self):  # type: ignore[no-untyped-def]
            return replace(super().manifest, generation=V.ModelGeneration.AUTHORED)

    target, row, proposition, state = case(Written())
    assert check_determination(refuted(target, row, proposition), row, proposition, state) == (
        "refutation needs a mechanically generated model",)


def test_a_claim_without_a_place_is_not_refuted() -> None:
    target, row, proposition, state = case(locations=())
    assert "the claim names no location, so nothing shows the proof covers it" in check_determination(
        refuted(target, row, proposition), row, proposition, state)


def test_the_failure_must_start_where_outsiders_can_start_it() -> None:
    target, row, proposition, state = case()

    def problems(run: NativeReproduction) -> tuple[str, ...]:
        return check_determination(confirmed(target, row, proposition, run=run), row, proposition, state)

    level = V.ReproductionLevel
    assert problems(native()) == ()
    assert problems(native("network", level.PROGRAM)) == ()
    assert problems(native(level=level.FUNCTION_HARNESS)) == (
        "the failure was seen only by calling a function of the target directly",)
    assert "the run started at read_u16, which is not an entry function of the contract" in problems(
        native("read_u16"))
    assert problems(native("parse", level.PROGRAM)) == (
        "the run of the program names parse, which is not an outside interface of the contract",)
    assert "the run set up empty-cache, which the contract does not list" in problems(
        native(setup=("empty-cache",)))


def test_an_entry_function_that_nothing_calls_confirms_nothing_until_something_does() -> None:
    dead, row, proposition, state = case(Target(called=()))
    result = confirmed(dead, row, proposition)
    assert [(item.subject, item.answer) for item in result.checks if item.subject is V.CheckSubject.INPUT_LIMITS] == [
        (V.CheckSubject.INPUT_LIMITS, V.CheckAnswer.CANNOT_TELL)]
    assert check_determination(result, row, proposition, state) == (
        "the independent check of input_limits parse answered cannot_tell",)
    assert check_determination(refuted(dead, row, proposition), row, proposition, state) == ()
    main = function("main", 31, "main", ("serve",))
    called, row, proposition, state = case(dead.changed("two", main))
    assert check_determination(confirmed(called, row, proposition), row, proposition, state) == ()


@pytest.mark.parametrize("answer, problems", [
    (V.CheckAnswer.YES, ()),
    (V.CheckAnswer.NO, ("the run set up caller-length, which the independent check did not support",)),
])
def test_a_state_the_run_sets_up_must_be_one_the_check_supports(answer: V.CheckAnswer,
                                                               problems: tuple[str, ...]) -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition, assumption=answer)
    without, listed = (confirmed(target, row, proposition, state=state, run=native(setup=setup))
                       for setup in ((), ("caller-length",)))
    assert check_determination(without, row, proposition, state) == ()
    assert check_determination(listed, row, proposition, state) == problems


@pytest.mark.parametrize("change, problem", [
    (lambda row: replace(row, counterexample=None), "confirmation lacks a counterexample"),
    (with_part("counterexample", proposition_sha256=sha("other")), "the counterexample is for a different statement"),
    (with_part("counterexample", satisfies_preconditions=False), "the counterexample breaks a precondition"),
    (with_part("counterexample", native=native(reproduced=False)),
     "the counterexample was not reproduced in the native code"),
    (with_part("counterexample", native=None), "the counterexample was not reproduced in the native code"),
    (with_part("counterexample", model_error=V.ModelErrorKind.DIVISION_BY_ZERO),
     "the counterexample shows a different fault from the one claimed"),
], ids=["none", "other-statement", "breaks-precondition", "native-is-fine", "never-run", "other-fault"])
def test_confirmation_needs_a_failure_of_the_native_code_that_was_claimed(change: Change, problem: str) -> None:
    target, row, proposition, state = case()
    assert problem in check_determination(change(confirmed(target, row, proposition)), row, proposition, state)


def reopened(result: DeterminationResult, reason: R, subject: str | None = None,
             **changes: Any) -> DeterminationResult:
    """The result as an undecided one. Unlike a confirmation it also rests on the models that it uses being right."""
    models = {Dependency(V.DependencyKind.MODEL_DISAGREEMENT, row.function_id, canonical_json_sha256(["contradicted"]))
              for row in result.correspondence}
    return replace(result, outcome=V.Outcome.UNDECIDED, undecided_reason=reason, undecided_subject=subject,
                   ruled_out_inputs=None, depends_on=tuple(sorted({*result.depends_on, *models}, key=lambda row: row.key)),
                   **changes)


def test_a_failure_seen_only_below_an_entry_function_is_kept_with_its_reason() -> None:
    target, row, proposition, state = case()
    below = confirmed(target, row, proposition, run=native("read_u16", V.ReproductionLevel.FUNCTION_HARNESS))
    result = reopened(below, R.COUNTEREXAMPLE_NOT_FROM_ENTRY, "read_u16")
    assert closed(result).counterexample == below.counterexample
    assert check_determination(result, row, proposition, state) == ()
    message = "the result keeps no failure that was seen only below an entry function"
    entry = reopened(confirmed(target, row, proposition), R.COUNTEREXAMPLE_NOT_FROM_ENTRY, "read_u16")
    assert message in check_determination(entry, row, proposition, state)
    assert message in check_determination(replace(result, counterexample=None), row, proposition, state)


def test_a_reason_that_blames_a_check_must_agree_with_it() -> None:
    target, row, proposition, state = case()
    result = confirmed(target, row, proposition)
    for reason, subject in ((R.STATEMENT_NOT_ACCEPTED, None), (R.ASSUMPTION_NOT_SUPPORTED, "caller-length"),
                            (R.INPUT_LIMITS_NOT_ACCEPTED, "parse")):
        problems = check_determination(reopened(result, reason, subject), row, proposition, state)
        assert any(item.startswith("the independent check accepted every") for item in problems), reason
    refusing = target.checked(row, proposition, limits=V.CheckAnswer.NO)
    blamed = reopened(confirmed(target, row, proposition, state=refusing), R.INPUT_LIMITS_NOT_ACCEPTED, "parse")
    assert check_determination(blamed, row, proposition, refusing) == ()
    assert check_determination(replace(blamed, undecided_subject="read_u16"), row, proposition, refusing) == (
        "the result does not name the entry function whose input limits were not accepted",)


def test_a_result_must_answer_the_claim_with_the_current_records() -> None:
    target, row, proposition, state = case()
    result = refuted(target, row, proposition)
    assert "result is for a different claim" in check_determination(
        result, claim(target, statement="parse writes past the end."), proposition, state)
    assert "result names a proposition that was not supplied" in check_determination(result, row, None, state)
    later = target.changed("two", function("read_u16", 1, "read again")).checked(row, proposition)
    assert "result does not record its current dependencies" in check_determination(result, row, proposition, later)


def test_every_claim_has_exactly_one_result() -> None:
    target = Target()
    rows = tuple(claim(target, claim_id=name) for name in ("V-1", "V-2"))
    one, two = (undecided(row, R.TOOL_FAILURE, "The prover stopped.") for row in rows)
    other = undecided(claim(target, claim_id="V-3"), R.TOOL_FAILURE, "The prover stopped.")
    claims = finished(target, rows, (), (one, two)).claims
    assert check_complete(claims, (one, two)) == ()
    assert check_complete(claims, (one,)) == ("claim V-2 has 0 results",)
    assert check_complete(claims, (one, one, two)) == ("claim V-1 has 2 results",)
    assert check_complete(claims, (one, two, other)) == ("result names unknown claim V-3",)


def test_removed_code_is_checked_against_both_snapshots_and_decides_nothing() -> None:
    old = Target(scope=("read_u16",), called=())
    row = claim(old)
    new = old.changed("two", function("serve", 21, "serve alone"), removed=("parse",))
    result = removed(new, row, old)
    now = follow_claim(row, old.graph, new.graph).claim
    assert result.outcome is V.Outcome.CODE_REMOVED
    assert check_removal(result, now, old.graph, new.graph) == ()
    assert check_determination(result, now, None, new.state) == (
        "a removal has to be checked against both inventories",)
    back = new.changed("three", function("parse", 11, "parse", ("read_u16",)))
    assert "the removal was judged on different inventories" in check_removal(result, now, old.graph, back.graph)


def test_a_removal_is_refused_while_the_code_is_still_there() -> None:
    old = Target()
    new = old.changed("two", function("parse", 11, "parse again", ("read_u16",)))
    followed = follow_claim(claim(old), old.graph, new.graph)
    gone = old.changed("two", function("serve", 21, "serve alone"), removed=("parse",))
    evidence = replace(removal_evidence(follow_claim(claim(old), old.graph, gone.graph), old.graph, gone.graph,
                                        definitions_in_source=0, search_log_sha256=sha("search")),
                       inventory=new.graph.inventory.ref)
    problems = check_removal(code_removed(followed.claim, evidence), followed.claim, old.graph, new.graph)
    assert any(item.startswith("the claimed code was not shown to be gone") for item in problems)


def test_a_proof_covers_only_the_code_it_runs() -> None:
    target, row, proposition, state = case(locations=(SourceLocation(PATH, 24),))
    assert check_determination(refuted(target, row, proposition), row, proposition, state) == (
        f"the proof does not cover all code at {PATH}:24",)


def test_a_function_without_agreement_with_the_native_code_refutes_nothing() -> None:
    target, row, proposition, state = case()
    record = state.correspondences["read_u16"]
    state = replace(state, correspondences={**state.correspondences, "read_u16": replace(
        record, level=V.CorrespondenceLevel.NONE, reason="No native build.", native_build=None, tested=None)})
    assert check_determination(refuted(target, row, proposition, state=state), row, proposition, state) == (
        "function read_u16 has no correspondence evidence",)


@pytest.mark.parametrize("settings, reason, said", [
    (ending(), None, ""),
    *((ending(kind), R.DESCRIPTION_CONTRADICTED if kind in (V.ReturnKind.RETURNS, V.ReturnKind.RUNS_OFF_END) 
       else R.ASSUMPTION_UNCONFIRMED, f"Its code says {kind.value}. ({PATH}:305)") for kind in V.ReturnKind),
    (ending(V.ReturnKind.UNKNOWN, V.ReturnKind.RETURNS), R.DESCRIPTION_CONTRADICTED,
     "never returns, but its compiled code can return"),
    (ending(V.ReturnKind.RETURNS, caller="serve", scope=("parse", "read_u16", "serve")), None, ""),
], ids=["confirmed", *(kind.value for kind in V.ReturnKind), "unknown-and-returns", "not-called-here"])
def test_nothing_is_refuted_on_never_returns_unless_the_compiled_code_confirms_it(
        settings: dict[str, Any], reason: V.UndecidedReason | None, said: str) -> None:
    target, row, proposition, state = case(Target(**settings))
    found = [(item.reason, item.subject) for item in refutation_obstacles(row, proposition, state)]
    assert found == ([] if reason is None else [(reason, "external:recv")])
    assert all(said in item.text for item in refutation_obstacles(row, proposition, state))
    assert bool(check_determination(refuted(target, row, proposition), row, proposition, state)) == bool(reason)
    assert check_determination(confirmed(target, row, proposition), row, proposition, state) == ()


class Alone(Target):
    """A contract that asks nothing of whoever calls its functions."""

    @cached_property
    def contract(self) -> ComponentContract:
        base = Target.contract.func(self)
        return closed(replace(base, assumptions=(), functions=tuple(
            replace(row, preconditions=()) for row in base.functions)))


@pytest.mark.parametrize("missing", [(), (IncompleteUnit("src/other.cpp", "clang stopped with an error"),),
                                     (IncompleteUnit("build/codec.cpp", "The build recorded no text of it."),)],
                         ids=["all-compiled", "one-file-missing", "one-generated-file-missing"])
def test_nothing_is_refuted_while_a_file_of_the_build_was_not_compiled(missing: tuple[IncompleteUnit, ...]) -> None:
    """Even if the function asks nothing of its callers, a thread in the missing file could change its memory."""
    bare = Alone(incomplete=missing)
    target = replace(bare, generated=tuple(
        (name, one_thread(name, name, bare.graph)) for name in ("parse", "read_u16")))
    _, row, proposition, state = case(target)
    assert [(item.reason, item.subject) for item in refutation_obstacles(row, proposition, state)] == [
        *[(R.ASSUMPTION_NOT_SUPPORTED, "model:one-thread:parse"), (R.CALLERS_NOT_COVERED, "server")] * len(missing)]
    assert [callers_unseen(row, target.graph) for row in target.programs] == [
        f"a call in {row.path} would not be seen, because that file was not compiled" for row in missing] or not missing
    assert bool(check_determination(refuted(target, row, proposition), row, proposition, state)) == bool(missing)


def test_a_refutation_says_what_was_proved_and_whose_duty_was_only_judged() -> None:
    target, row, proposition, state = case(buffered())
    result = closed(refuted(target, row, proposition))
    assert check_determination(result, row, proposition, state) == ()
    assert [(item.assumption_id, item.support, item.callers) for item in result.assumptions] == [
        ("buffer-count", V.AssumptionSupport.PROVED, ()), ("caller-length", V.AssumptionSupport.JUDGED, ("serve",))]
    assert {(item.fact, item.function_id) for item in result.facts} == {
        ("buffer-count", name) for name in ("buffer_new", "buffer_add", "parse")}
    assert {item.function_id for item in result.correspondence} == {"parse", "read_u16", "buffer_new", "buffer_add"}
    hidden = tuple(replace(item, support=V.AssumptionSupport.PROVED, callers=()) for item in result.assumptions)
    assert check_determination(replace(result, assumptions=hidden), row, proposition, state) == (
        "result does not list exactly the assumptions it uses",)


def test_a_refutation_that_relies_on_a_fact_says_that_it_assumes_no_earlier_memory_error() -> None:
    only_ends = replace(FACT, keepers=FactKeepers(("net::Buffer",), (), (), ("parse",), contracts=("buffers",)))
    for target, relies in ((buffered(), True), (shared(), True), (shared(packet={"facts": (only_ends,)}), True),
                           (Target(), False)):
        target, row, proposition, state = case(target)
        result = refuted(target, row, proposition)
        assert result.standing_assumptions == ((V.StandingAssumption.NO_EARLIER_MEMORY_ERROR,) if relies else ())
        assert check_determination(result, row, proposition, state) == ()
        other = replace(result, standing_assumptions=() if relies else tuple(V.StandingAssumption))
        assert check_determination(other, row, proposition, state) == (
            "result does not say what relying on a fact about an object takes for granted",)
        with pytest.raises(ValueError, match="says what that takes for granted"):
            DeterminationResult.from_mapping(other.to_dict())
    target, row, proposition, _ = case(buffered())
    assert confirmed(target, row, proposition).standing_assumptions == ()


def test_an_unproved_fact_stops_a_refutation_and_not_a_confirmation() -> None:
    target, row, proposition, state = case(buffered(proved=False))
    open_facts = {(item.reason, item.subject) for item in refutation_obstacles(row, proposition, state)}
    assert open_facts == {(R.INTERNAL_FACT_NOT_PROVED, "buffer-count")}
    problems = check_determination(refuted(target, row, proposition), row, proposition, state)
    assert problems == tuple(f"buffer-count is not proved for {name}: no attempt to prove it is recorded"
                             for name in ("buffer_add", "buffer_new", "parse"))
    assert check_determination(confirmed(target, row, proposition), row, proposition, state) == ()
    blamed = replace(confirmed(target, row, proposition), counterexample=None)
    blamed = reopened(replace(blamed, checks=refuted(target, row, proposition).checks,
                              depends_on=refuted(target, row, proposition).depends_on),
                      R.INTERNAL_FACT_NOT_PROVED, "buffer-count")
    assert check_determination(blamed, row, proposition, state) == ()
    assert check_determination(replace(blamed, undecided_subject="caller-length"), row, proposition, state) == (
        "nothing shows that caller-length is internal_fact_not_proved",)


def test_a_function_that_only_a_proof_of_a_fact_runs_needs_correspondence_too() -> None:
    target, row, proposition, state = case(buffered())
    state = replace(state, correspondences={key: item for key, item in state.correspondences.items()
                                            if key != "buffer_add"})
    assert check_determination(refuted(target, row, proposition, state=state), row, proposition, state) == (
        "function buffer_add has no correspondence evidence",)


@pytest.mark.parametrize("answer", [V.CheckAnswer.NO, V.CheckAnswer.CANNOT_TELL])
def test_a_duty_that_may_be_the_objects_own_state_refutes_nothing(answer: V.CheckAnswer) -> None:
    target, row, proposition, _ = case()
    state = target.checked(row, proposition, kind=answer)
    problem = f"the independent check of assumption_kind caller-length answered {answer.value}"
    result = refuted(target, row, proposition, state=state)
    assert check_determination(result, row, proposition, state) == (problem,)
    assert check_determination(confirmed(target, row, proposition, state=state), row, proposition, state) == ()
    blamed = reopened(result, R.OBJECT_STATE_ASSUMED, "caller-length", remaining_effects=())
    assert check_determination(blamed, row, proposition, state) == ()


ANSWER = ScriptedAnswer("atoi", ("text at p: 12",), "2147483647", ())


def test_a_failure_that_needs_an_impossible_answer_from_outside_confirms_nothing() -> None:
    target, row, proposition, state = case()
    task = outside_answer_task(ANSWER, AUTHOR)
    run = replace(native(), scripted=(ANSWER,))
    said = {answer: replace(state, checks={**state.checks, **index_checks((closed(
        task.answered(CHECKER, answer, "See the manual.", response_sha256=sha("answer"), cost=Cost(model_calls=1))),))})
        for answer in V.CheckAnswer}
    for answer, problems in ((V.CheckAnswer.YES, ()), (V.CheckAnswer.NO, (
            f"the independent check of outside_answer {ANSWER.answer_id} answered no",))):
        result = confirmed(target, row, proposition, state=said[answer], run=run)
        assert check_determination(closed(result), row, proposition, said[answer]) == problems
    unasked = confirmed(target, row, proposition, state=state, run=run)
    assert check_determination(unasked, row, proposition, state) == (
        f"the independent check of outside_answer {ANSWER.answer_id} was not made",)
    whole = replace(unasked.counterexample, native=replace(native("network", V.ReproductionLevel.PROGRAM),
                                                           scripted=(ANSWER,)))
    with pytest.raises(ValueError, match="nothing in it can be a stand-in"):
        DeterminationResult.from_mapping(replace(unasked, counterexample=whole).to_dict())


def test_a_confirmation_keeps_to_the_limits_of_the_function_it_started_at() -> None:
    only = Precondition("ready", "serve fills the buffer first.", "u32(p) ≤ 4", ("call-order",), True)
    order = replace(FACT, assumption_id="call-order", kind=V.AssumptionKind.CALLER_OBLIGATION,
                    guarantor=V.Guarantor.CALLER, keepers=None)
    target, row, proposition, state = case(Target(facts=(order,), on_entry=(only,)))
    problem = "the run was not shown to keep to the limits that the contract sets for parse"
    result = confirmed(target, row, proposition)
    assert check_determination(result, row, proposition, state) == (problem,)
    assert check_determination(with_part("counterexample", satisfies_limits=False)(result), row, proposition, state) == (
        problem,)
    assert check_determination(with_part("counterexample", satisfies_limits=True)(result), row, proposition, state) == ()
    assert check_determination(refuted(target, row, proposition), row, proposition, state) == ()


OUT_OF_ORDER = "the run started with a std::map whose keys are not in order, and no program can build one"


def with_keys(result: DeterminationResult, ascending: bool) -> DeterminationResult:
    assert result.counterexample is not None and result.counterexample.native is not None
    return with_part("counterexample", native=replace(result.counterexample.native, map_keys_ascending=ascending))(result)


@pytest.mark.parametrize("said, only", [
    ("map(p, 64)", False), ("map(p, 64)", True), ("p = null \u2228 u64(p + 40) = 1 \u2227 u8(entry(p, 64, 0)) = 7", False),
], ids=["map", "limit", "entry"])
def test_a_run_that_started_with_a_map_confirms_nothing_until_its_keys_are_checked(said: str, only: bool) -> None:
    order = replace(FACT, assumption_id="call-order", kind=V.AssumptionKind.CALLER_OBLIGATION,
                    guarantor=V.Guarantor.CALLER, keepers=None)
    target, row, proposition, state = case(Target(
        facts=(order,), on_entry=(Precondition("table", "p is the table of sessions.", said, ("call-order",), only),)))
    result = with_part("counterexample", satisfies_limits=True)(confirmed(target, row, proposition))
    assert check_determination(result, row, proposition, state) == (
        "the run started with a std::map (table of parse), and nothing checked that its keys are in order",)
    assert check_determination(reopened(result, R.MAP_ORDER_NOT_CHECKED, "parse"), row, proposition, state) == ()
    assert check_determination(refuted(target, row, proposition), row, proposition, state) == ()
    whole = confirmed(target, row, proposition, run=native("network", V.ReproductionLevel.PROGRAM))
    assert check_determination(whole, row, proposition, state) == (), "a program builds its maps itself"
    assert check_determination(with_keys(result, True), row, proposition, state) == ()
    assert check_determination(with_keys(result, False), row, proposition, state) == (OUT_OF_ORDER,)
    assert check_determination(reopened(with_keys(result, True), R.MAP_ORDER_NOT_CHECKED, "parse"), row, proposition,
                               state) == ("the result keeps no failure of a run that started with an unchecked std::map",)


def test_a_map_out_of_order_blocks_also_when_no_condition_names_it() -> None:
    target, row, proposition, state = case()
    result = with_keys(confirmed(target, row, proposition), False)
    assert check_determination(result, row, proposition, state) == (OUT_OF_ORDER,)
    assert check_determination(reopened(result, R.MAP_ORDER_NOT_CHECKED, "parse"), row, proposition, state) == ()


def test_a_run_says_whether_its_keys_were_in_order_only_if_that_was_checked() -> None:
    target, row, proposition, _ = case()
    silent = confirmed(target, row, proposition)
    assert "map_keys_ascending" not in json.dumps(closed(silent).to_dict())
    assert closed(with_keys(silent, False)) == with_keys(silent, False)
    whole = with_keys(confirmed(target, row, proposition, run=native("network", V.ReproductionLevel.PROGRAM)), True)
    with pytest.raises(ValueError, match="is a run of the whole program, which builds its maps itself"):
        closed(whole)


def with_state(result: DeterminationResult, *wrong: str, checked: bool = True) -> DeterminationResult:
    assert result.counterexample is not None and result.counterexample.native is not None
    return with_part("counterexample", native=replace(
        result.counterexample.native, unproven_state=wrong if checked else None))(result)


UNKNOWN_STATE = ("no program is known to have the library objects that the run started with in its variables "
                 "(rows: std::list<int>)")
NOT_CHECKED = "nothing checked the library objects in the variables that the run started with"


@pytest.mark.parametrize("wrong, checked, problem", [
    (("rows: std::list<int>",), True, UNKNOWN_STATE), ((), False, NOT_CHECKED)], ids=["unknown state", "not checked"])
def test_a_library_object_that_no_program_may_have_confirms_nothing(wrong: tuple[str, ...], checked: bool, problem: str) -> None:
    target, row, proposition, state = case()
    good = confirmed(target, row, proposition)
    result = with_state(good, *wrong, checked=checked)
    assert check_determination(good, row, proposition, state) == ()
    assert check_determination(result, row, proposition, state) == (problem,)
    assert check_determination(reopened(result, R.LIBRARY_STATE_NOT_CHECKED, "parse"), row, proposition, state) == ()
    assert check_determination(reopened(good, R.LIBRARY_STATE_NOT_CHECKED, "parse"), row, proposition, state) == (
        "the result keeps no failure of a run that started with an unchecked library object in a variable",)
    whole = confirmed(target, row, proposition, run=native("network", V.ReproductionLevel.PROGRAM))
    assert check_determination(whole, row, proposition, state) == (), "a program sets its variables up itself"


def test_a_run_says_what_the_check_of_its_variables_found() -> None:
    target, row, proposition, _ = case()
    good = confirmed(target, row, proposition)
    for result in (good, with_state(good, "rows: std::list<int>"), with_state(good, checked=False)):
        assert closed(result) == result
    assert '"unproven_state": []' in json.dumps(closed(good).to_dict())
    assert "unproven_state" not in json.dumps(closed(with_state(good, checked=False)).to_dict())
    whole = with_state(confirmed(target, row, proposition, run=native("network", V.ReproductionLevel.PROGRAM)))
    with pytest.raises(ValueError, match="is a run of the whole program, which sets its variables up itself"):
        closed(whole)


@pytest.mark.parametrize("reason", sorted(R))
def test_a_result_can_be_written_with_every_reason(reason: V.UndecidedReason) -> None:
    schema = json.loads((ROOT / "docs/schemas/lean/lean-determination-result.schema.json").read_text(encoding="utf-8"))
    assert reason in schema["properties"]["undecided_reason"]["enum"]


def test_a_missing_check_of_a_map_needs_a_map() -> None:
    target, row, proposition, state = case()
    result = reopened(confirmed(target, row, proposition), R.MAP_ORDER_NOT_CHECKED, "parse")
    assert check_determination(result, row, proposition, state) == (
        "the result keeps no failure of a run that started with an unchecked std::map",)


def test_a_decision_names_the_differences_from_the_deployed_program_that_it_rests_on() -> None:
    rows = (BuildDifference("callers", "One caller.", "A plugin also calls it.", ("caller-length",), ()),
            BuildDifference("other-file", "A stub.", "The real library.", (), ("src/stub.cpp",)))
    target, row, proposition, state = case(Target(differences=rows))
    result = closed(refuted(target, row, proposition))
    assert result.build is not None
    assert (result.build.differences, result.build.rests_on, result.carries_over) == (rows, ("callers",), False)
    assert check_determination(result, row, proposition, state) == ()
    silent = replace(result, build=replace(result.build, rests_on=()))
    assert check_determination(silent, row, proposition, state) == (
        "result does not say which build and programs it is about and how the deployed program differs",)


SERVER = Program("server", PATH, True, None)
READER = SourceLocation(PATH, 4, None, None, "read_u16", sha("line"))


@pytest.mark.parametrize("programs, subject, problem", [
    ((), None, "the contract does not say which programs contain this code and whether their callers were checked"),
    ((SERVER, Program("client", PATH, False, None)), "client",
     "program client contains this code, but its callers were not checked"),
    ((SERVER, Program("client", "src/client.cpp", True, ("parse",))), "client",
     "program client contains this code, but the analysed build has no main function in src/client.cpp"),
    ((SERVER, Program("reader", PATH, False, ("read_u16",))), None, None),
], ids=["nothing-listed", "not-checked", "main-not-built", "other-code"])
def test_a_refutation_that_relies_on_callers_needs_them_checked_in_every_program_with_the_code(
        programs: tuple[Program, ...], subject: str | None, problem: str | None) -> None:
    target, row, proposition, state = case(Target(programs=programs))
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state) == ((problem,) if problem else ())
    assert result.build and set(result.build.programs) == {item.program_id for item in programs} - {"reader"}
    # A failure that was seen in the native code does not rest on what other callers do.
    assert check_determination(confirmed(target, row, proposition), row, proposition, state) == ()
    open_ = reopened(result, R.CALLERS_NOT_COVERED, subject, remaining_effects=())
    assert check_determination(closed(open_), row, proposition, state) == (
        () if problem else ("nothing shows that the finding is callers_not_covered",))


def test_a_refutation_that_relies_on_no_caller_holds_in_every_program() -> None:
    target = Target(programs=())
    row = claim(target, locations=(READER,))
    proposition = freeze(target, row, function_id="read_u16")
    state = target.checked(row, proposition)
    assert check_determination(refuted(target, row, proposition), row, proposition, state) == ()


CAUGHT = "that is not shown for program {}: main has a handler for exceptions from its call of serve. (src/packet.cpp:205)"


@pytest.mark.parametrize("settings, problem", [
    (throwing(("server", True), ("client", True)), None),
    (throwing(("server", True), ("client", False)), CAUGHT.format("client")),
    (throwing(("server", True), ("client", None)), "nothing says what one does in program client"),
    (throwing(("server", True), ("client", True), uncaught=throwing(("server", True))["uncaught"]),
     "nothing says what one does in program client"),
], ids=["ends-every-program", "caught-further-up", "no-answer", "program-not-looked-at"])
def test_leaving_out_exceptions_needs_proof_that_they_end_every_program(settings: dict[str, Any], problem: str | None) -> None:
    target, row, proposition, state = case(Target(**settings))
    result = refuted(target, row, proposition)
    texts = (f"external:recv leaves out exceptions because they end the program, but {problem}",) if problem else ()
    assert check_determination(result, row, proposition, state) == texts
    open_ = closed(reopened(result, R.ASSUMPTION_UNCONFIRMED, "external:recv", remaining_effects=()))
    assert check_determination(open_, row, proposition, state) == (
        () if problem else ("nothing shows that external:recv is assumption_unconfirmed",))


def test_a_contract_without_programs_cannot_leave_out_exceptions() -> None:
    _, row, proposition, state = case(Target(**throwing()))
    assert (R.ASSUMPTION_UNCONFIRMED, "external:recv") in {
        (item.reason, item.subject) for item in refutation_obstacles(row, proposition, state)}


def used_in(library: str, digest: str) -> NameUse:
    return NameUse("set_recv_hook", library, None, None, sha(digest))


OWN_CODE = NameUse("set_recv_hook", "serve", PATH, 205, None)


def defining(*found: NameUse, missing: tuple[str, ...] = (), names: tuple[str, ...] = ("recv_pool",)) -> dict[str, Any]:
    """Settings for a description that holds while the program has no ``recv_pool`` of its own, and what was found."""
    limit = replace(NO_HOOK, statement="The program has no recv_pool of its own.", not_used=(), not_defined=("recv_pool",))
    settings = searching(("server", ()))
    return {**settings, "facts": (settings["facts"][0], limit),
            "searches": (ProgramSearch("server", PATH, (), (), (), DefinitionSearch(names, found, missing)),)}


@pytest.mark.parametrize("settings, problem", [
    (searching(("server", ()), ("client", ())), None),
    (searching(("server", ()), ("client", (OWN_CODE,))),
     "in program client, set_recv_hook is used by serve in src/packet.cpp:205"),
    (searching(("server", (used_in("libtls.so.1", "libtls"),))), None),
    (searching(("server", (used_in("libtls.so.1", "another build"),))),
     "in program server, set_recv_hook is used by the library libtls.so.1, and no package of the build image owns that file"),
    (searching(("server", ()), missing=("dlopen is called by serve",)),
     "program server could not be searched completely: dlopen is called by serve"),
    (searching(("server", ()), ("client", None)),
     "program client could not be searched completely: the model job did not search it"),
    (searching(("server", ()), names=("other",)),
     "program server could not be searched completely: the model job did not search it for set_recv_hook"),
    (searching(), "the contract lists no program, so none could be searched"),
    (defining(), None),
    (defining(NameUse("recv_pool", "recv_pool", PATH, 210, None)),
     "in program server, recv_pool is defined by recv_pool in src/packet.cpp:210"),
    (defining(NameUse("recv_pool", "build/server", None, None, sha("server"))),
     "in program server, recv_pool is defined by the file build/server"),
    (defining(missing=("the build left no program",)),
     "program server could not be searched completely: the build left no program"),
    (defining(names=("other",)),
     "program server could not be searched completely: the model job did not search it for definitions of recv_pool"),
    ({**defining(), "searches": searching(("server", ()))["searches"]},
     "program server could not be searched completely: the model job did not search it for definitions of recv_pool"),
], ids=["used-nowhere", "own-code", "inspected-library", "other-build-of-it", "incomplete", "not-searched",
        "searched-for-something-else", "no-programs", "defined-nowhere", "own-definition", "linked-definition",
        "definitions-incomplete", "definitions-of-something-else", "only-uses-searched"])
def test_what_a_description_takes_for_granted_has_to_hold_in_every_program(
        settings: dict[str, Any], problem: str | None) -> None:
    target, row, proposition, state = case(Target(**settings))
    result = refuted(target, row, proposition)
    text = f"limit:libc/no-hook is not shown to hold for external:recv: {problem}"
    found = check_determination(result, row, proposition, state)
    assert (text in found) if problem else found == ()
    support = {item.assumption_id: item.support for item in result.assumptions}
    assert support["limit:libc/no-hook"] is (V.AssumptionSupport.ASSUMED if problem else V.AssumptionSupport.SEARCHED)
    open_ = closed(reopened(result, R.ASSUMPTION_UNCONFIRMED, "limit:libc/no-hook", remaining_effects=()))
    assert check_determination(open_, row, proposition, state) == (
        () if problem else ("nothing shows that limit:libc/no-hook is assumption_unconfirmed",))


@pytest.mark.parametrize("settings, problem", [
    (searching(("server", ())), None),
    (searching(("server", (OWN_CODE,))), "in program server, set_recv_hook is used by serve in src/packet.cpp:205"),
    (searching(("server", ()), names=("other",)),
     "program server could not be searched completely: the model job did not search it for set_recv_hook"),
], ids=["used-nowhere", "own-code", "searched-for-something-else"])
def test_what_a_rule_of_the_generator_takes_for_granted_has_to_hold_too(settings: dict[str, Any], problem: str | None) -> None:
    (described, limit), ((caller, unknown),) = settings["facts"], settings["generated"]
    rule = replace(unknown, assumption_id="library:recv", statement="recv returns.", limits=described.limits)
    limit = replace(limit, origin=V.AuthorKind.DETERMINISTIC)
    target, row, proposition, state = case(Target(**{**settings, "facts": (), "generated": ((caller, rule), ("", limit))}))
    found = check_determination(refuted(target, row, proposition), row, proposition, state)
    assert found == ((f"limit:libc/no-hook is not shown to hold for library:recv: {problem}",) if problem else ())


def test_a_decision_that_does_not_use_the_description_does_not_need_what_it_takes_for_granted() -> None:
    target = Target(**searching(("server", (OWN_CODE,))))
    row = claim(target, locations=(READER,))
    proposition = freeze(target, row, function_id="read_u16")
    state = target.checked(row, proposition)
    result = refuted(target, row, proposition)
    assert "limit:libc/no-hook" not in {item.assumption_id for item in result.assumptions}
    assert check_determination(result, row, proposition, state) == ()


@pytest.mark.parametrize("changes", [
    {"statement": "A short packet can crash the server."}, {"cwe": "CWE-400"}, {"cwe": "CWE-248"},
], ids=["crash", "denial-of-service", "uncaught-exception"])
def test_an_exception_that_ends_the_program_is_no_answer_to_a_claim_about_a_crash(changes: dict[str, Any]) -> None:
    target, row, proposition, state = case(Target(**throwing(("server", True))), **changes)
    result = refuted(target, row, proposition)
    problem, = check_determination(result, row, proposition, state)
    assert problem.startswith("external:recv leaves out exceptions because they end the program, but ")
    open_ = closed(reopened(result, R.STOP_NOT_ACCEPTED, "external:recv", remaining_effects=()))
    assert check_determination(open_, row, proposition, state) == ()


def test_a_refutation_that_accepts_an_exception_says_that_one_may_still_happen() -> None:
    target = Target()
    row = claim(target)
    proposition = freeze(target, row, property=Property(V.PropertyTemplate.POSTCONDITION, ensures="result.toNat ≤ 9",
                                                        may_throw=True))
    state = target.checked(row, proposition)
    result = refuted(target, row, proposition)
    assert result.remaining_effects == (V.RemainingEffect.MAY_THROW,)
    assert check_determination(result, row, proposition, state) == ()
    assert "result does not say what may still happen" in check_determination(
        replace(result, remaining_effects=()), row, proposition, state)


def test_only_versions_of_one_source_function_share_a_statement() -> None:
    target, row, proposition, state = case()
    both = replace(proposition, other_versions=("read_u16",))
    problems = check_determination(refuted(target, row, both, state=state), row, both, state)
    assert "proposition covers functions that are not versions of one source function" in problems
    assert "the evidence is not about the compiled versions that the statement covers" in problems
