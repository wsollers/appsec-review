"""From what was found out about a claim to the one result published for it.

Nothing here decides what is good enough. ``check_determination`` does, and a decision it does not
accept becomes an undecided result that says what was missing.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace

from appsec_review.jobs.job_lean_proposition_freeze.inputs import EarlierRound
from appsec_review.lean.asking import printable
from appsec_review.lean.determination.acceptance import (
    FIRST_DECISION,
    Obstacle,
    check_determination,
    check_uses,
    counterexample_matches,
    derived,
    model_obstacles,
    result_id,
    shared_classes,
    undecided,
    why_no_program_ends,
)
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.counterexample import SearchResult
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import (
    CheckUse,
    Counterexample,
    DeterminationResult,
    EarlierDecision,
    ProofEvidence,
    RunUse,
    SensitivityCheck,
    VersionEvidence,
)
from appsec_review.lean.determination.reuse import check_basis, check_reversal, follow_on
from appsec_review.lean.determination.rounds import total_cost
from appsec_review.lean.determination.statement_check import map_problem, start_problem, state_problem
from appsec_review.lean.determination.upkeep import ClaimUpkeep
from appsec_review.lean.determination.vocabulary import (
    CheckAnswer,
    CheckSubject,
    DecisionBasis,
    Outcome,
    UndecidedReason,
)

from .inputs import Ground
from .records import Route, Step

_LONGEST = 20_000


@dataclass(slots=True)
class Case:
    """One claim on its way to a result, with everything found out about it so far."""

    claim: Claim
    contract_id: str | None = None
    ground: Ground | None = None
    statement: FrozenProposition | None = None
    earlier: EarlierRound | None = None
    rounds: tuple[EarlierRound, ...] = ()
    route: Route = Route.SEARCHED
    obstacles: tuple[Obstacle, ...] = ()
    steps: list[Step] = field(default_factory=list)
    found: SearchResult | None = None
    sensitivity: SensitivityCheck | None = None
    versions: tuple[VersionEvidence, ...] = ()
    proof: ProofEvidence | None = None
    result: DeterminationResult | None = None

    @property
    def cost(self) -> Cost:
        return total_cost(self.steps)

    @property
    def previous(self) -> EarlierDecision | None:
        return self.earlier.decision(self.claim) if self.earlier else None

    @property
    def upkeep(self) -> ClaimUpkeep | None:
        """The plan for the claim, when its earlier decision was made under the same contract."""
        if self.earlier is None or self.earlier.contract_id != self.contract_id:
            return None
        return self.upkeep_anywhere

    @property
    def upkeep_anywhere(self) -> ClaimUpkeep | None:
        """The plan for the claim under whichever contract decided it last."""
        return self.earlier.upkeep(self.claim) if self.earlier else None

    @property
    def failing_input(self) -> Counterexample | None:
        """An allowed input on which the statement is false, whatever the native code did with it."""
        example = self.found.counterexample if self.found else None
        return example if example is not None and example.satisfies_preconditions else None

    def earlier_result(self, link: EarlierDecision | None) -> DeterminationResult | None:
        return next((row for row in self._earlier_results() if link is not None and row.ref == link.result), None)

    def _earlier_results(self) -> Iterator[DeterminationResult]:
        """What every earlier round that had this claim published or kept about it."""
        for row in self.rounds:
            name = row.claims.get(self.claim.claim_id)
            for result in (*getattr(row.bundle, "results", ()), *getattr(row.bundle, "kept_results", ())):
                if name is not None and result.claim.id == name:
                    yield result

    def confirmed_before(self) -> tuple[DeterminationResult, ...]:
        return tuple(row for row in self._earlier_results() if row.outcome is Outcome.CONFIRMED)


def _record(case: Case, outcome: Outcome, explanation: str, reason: UndecidedReason | None = None,
            subject: str | None = None) -> DeterminationResult:
    """A result that says which evidence there is. The parts that follow from the state are derived."""
    if case.ground is None or case.statement is None:
        raise ValueError(f"claim {case.claim.claim_id} has no statement to decide")
    claim, state = case.claim, case.ground.state
    example = None if outcome is Outcome.REFUTED else case.failing_input
    used = RunUse.of(example)
    if example is None and reason is UndecidedReason.INPUT_LIMITS_NOT_ACCEPTED:
        used = RunUse(entry=subject)
    return DeterminationResult(
        result_id=result_id(claim), claim=claim.ref, source_kind=claim.source_kind, snapshot=claim.snapshot,
        outcome=outcome, undecided_reason=reason, undecided_subject=subject,
        explanation=printable(explanation, _LONGEST), contract=state.contract.ref, model=state.manifest.ref,
        proposition=case.statement.ref, satisfiability=case.found.satisfiability if case.found else None,
        proof=None if outcome is Outcome.CONFIRMED else case.proof, sensitivity=case.sensitivity,
        other_versions=case.versions, counterexample=example, removal=None, basis=DecisionBasis.FRESH,
        basis_reason=FIRST_DECISION, previous=None, evidence_from=None, cost=case.cost,
        **derived(claim, case.statement, state, outcome, used))


def _problems(case: Case, result: DeterminationResult) -> tuple[str, ...]:
    """What keeps a result from being published, including a record that could not be read back."""
    try:
        DeterminationResult.from_mapping(result.to_dict())
    except ValueError as error:
        return (f"the record is not valid: {error}",)
    return check_determination(result, case.claim, case.statement, case.ground.state if case.ground else None)


def _following(case: Case, result: DeterminationResult) -> DeterminationResult:
    """Say which earlier decision this one continues, and whether the earlier evidence still holds."""
    previous, upkeep = case.previous, case.upkeep
    if previous is None:
        return result
    base = case.earlier_result(upkeep.evidence) if upkeep else None
    if base is not None and result.outcome is base.outcome:
        again = follow_on(result, previous, "The earlier evidence was run again and still holds.", upkeep.evidence)
        if not check_basis(again, case.earlier_result(previous), base):
            return again
    why = upkeep.decision.reason if upkeep else "the earlier decision was not made under this contract"
    return follow_on(result, previous, printable(f"Decided again: {why}", 2000))


def leave_undecided(case: Case, reason: UndecidedReason, explanation: str, subject: str | None = None) -> None:
    """End a claim without a decision. What was found out stays in the result as far as it is acceptable."""
    try:
        result = _following(case, _record(case, Outcome.UNDECIDED, explanation, reason, subject))
        problems = _problems(case, result)
    except (ValueError, LookupError, TypeError) as error:
        problems = (str(error),)
    if problems:
        text = f"{explanation}\nThe evidence could not be recorded: {'; '.join(problems)}"
        result = _following(case, undecided(case.claim, reason, printable(text, _LONGEST), cost=case.cost))
        if _problems(case, result):
            result = _following(case, undecided(
                case.claim, UndecidedReason.TOOL_FAILURE, printable(text, _LONGEST), cost=case.cost))
    case.result = result


def confirm(case: Case) -> None:
    """Publish the failing input as a confirmation, or say why it does not count as one."""
    example = case.failing_input
    if example is None or case.ground is None or case.statement is None:
        raise ValueError("only an allowed input on which the statement is false can confirm a claim")
    result = _following(case, _record(
        case, Outcome.CONFIRMED, "The compiled code fails as claimed on an allowed input, which is recorded."))
    problems = _problems(case, result)
    if not problems:
        case.result = result
        return
    reason, subject = _why_not_confirmed(case, example, result.checks)
    leave_undecided(case, reason, "A failing input was found, but it does not confirm the claim: "
                    + "; ".join(problems), subject)


def _why_not_confirmed(case: Case, example: Counterexample, checks: Iterable[CheckUse]
                       ) -> tuple[UndecidedReason, str | None]:
    """The first thing in the way, from the failure itself outwards to how the program gets there."""
    native, state = example.native, case.ground.state
    refused = {row.subject: row for row in checks if row.answer is not CheckAnswer.YES}
    if native is None or not native.reproduced:
        return UndecidedReason.COUNTEREXAMPLE_NOT_REPRODUCED, None
    if CheckSubject.FAILURE_CLASS in refused:
        return UndecidedReason.FAILURE_CLASS_NOT_CONFIRMED, refused[CheckSubject.FAILURE_CLASS].subject_id
    if not counterexample_matches(case.claim, case.statement, example, shared_classes(case.claim, case.statement, state)):
        return UndecidedReason.COUNTEREXAMPLE_OUTSIDE_CLAIM, None
    if start_problem(native, state.contract):
        return UndecidedReason.COUNTEREXAMPLE_NOT_FROM_ENTRY, native.started_at
    if map_problem(native, state.contract):
        return UndecidedReason.MAP_ORDER_NOT_CHECKED, native.started_at
    if state_problem(native):
        return UndecidedReason.LIBRARY_STATE_NOT_CHECKED, native.started_at
    if why_no_program_ends(example, case.statement, state):
        return UndecidedReason.EXCEPTION_MAY_BE_CAUGHT, native.started_at
    for kind, reason in ((CheckSubject.LEAN_STATEMENT, UndecidedReason.STATEMENT_NOT_ACCEPTED),
                         (CheckSubject.INPUT_LIMITS, UndecidedReason.INPUT_LIMITS_NOT_ACCEPTED),
                         (CheckSubject.OUTSIDE_ANSWER, UndecidedReason.OUTSIDE_ANSWER_NOT_SUPPORTED)):
        if kind in refused:
            return reason, native.started_at if kind is CheckSubject.INPUT_LIMITS else refused[kind].subject_id
    for row in checks:
        if (row.subject is CheckSubject.ASSUMPTION and row.answer is not CheckAnswer.YES
                and row.subject_id in native.setup):
            return (UndecidedReason.CALLER_WITHOUT_SOURCE if row.caller_without_source
                    else UndecidedReason.ASSUMPTION_NOT_SUPPORTED), row.subject_id
    # What is left are inputs that the contract's limits exclude. No reason says exactly that.
    return UndecidedReason.COUNTEREXAMPLE_OUTSIDE_CLAIM, native.started_at


def refute(case: Case) -> None:
    """Publish an accepted proof as a refutation, unless anything else it needs is missing."""
    result = _following(case, _record(
        case, Outcome.REFUTED, "Two kernels accepted a proof that the claimed failure cannot happen for any "
                               "input that the listed assumptions allow."))
    problems = _problems(case, result)
    if problems:
        leave_undecided(case, UndecidedReason.NO_PROOF_OR_COUNTEREXAMPLE,
                        "A proof was accepted, but it does not refute the claim: " + "; ".join(problems))
        return
    graph = case.ground.state.graph
    against = [text for row in case.confirmed_before() for text in check_reversal(row, result, graph)]
    if against:
        leave_undecided(case, UndecidedReason.CONFLICTING_EVIDENCE, "A proof was accepted, but " + against[0])
        return
    case.result = result


def reconsider(case: Case) -> None:
    """Look at a result again, because this run has learned more since then about what results rest on.

    That is a wrong model, a wrong description, or an answer of the checking agent about an outside function.

    A refutation that rests on it ends undecided and keeps its proof. Any other result stays and
    records what is known now, or else the next round would take it for unchanged.
    """
    result = case.result
    if result is None or case.statement is None or case.ground is None or result.proposition is None or (
            not _problems(case, result)):
        return
    state, changes = case.ground.state, {}
    outcome, against = result.outcome, model_obstacles(case.statement, state)
    if outcome is Outcome.REFUTED and against:
        outcome, first = Outcome.UNDECIDED, against[0]
        text = "; ".join(row.text for row in against)
        changes = {"undecided_reason": first.reason, "undecided_subject": first.subject,
                   "explanation": printable(f"A proof was accepted, but it does not refute the claim: {text}", _LONGEST)}
    try:
        again = replace(result, outcome=outcome, **changes,
                        **derived(case.claim, case.statement, state, outcome, result.run_use))
        if case.previous is not None and (result.evidence_from is not None or changes):
            again = follow_on(again, case.previous, "This round learned something new about a model, a description or an "
                              "outside answer that it rests on.")
        problems = _problems(case, again)
    except (ValueError, LookupError, TypeError) as error:
        problems = (str(error),)
    if not problems:
        case.result = again
    elif outcome is Outcome.UNDECIDED:
        leave_undecided(case, again.undecided_reason, again.explanation, again.undecided_subject)
    else:
        leave_undecided(case, UndecidedReason.TOOL_FAILURE, "The decision could not be brought up to date with what "
                        f"this run learned after it: {'; '.join(problems)}")


def stop_at_obstacles(case: Case, note: str = "") -> None:
    """No proof could be accepted, so none is looked for."""
    first = case.obstacles[0]
    text = obstacle_text(case)
    waiting = _waiting_for(case)
    reason, subject = (UndecidedReason.WAITING_FOR_RECHECK, waiting) if waiting else (first.reason, first.subject)
    leave_undecided(case, reason, f"{text}{note}", subject)


def obstacle_text(case: Case) -> str:
    """What rules out a refutation, whatever a proof would show. Empty when nothing does."""
    return "No proof could refute this claim: " + "; ".join(row.text for row in case.obstacles) if case.obstacles else ""


def _waiting_for(case: Case) -> str | None:
    """A reopened assumption that nobody has answered yet, when nothing else is in the way."""
    upkeep = case.upkeep
    if upkeep is None or not upkeep.reopened or case.ground is None or case.statement is None:
        return None
    uses = check_uses(case.claim, case.statement, case.ground.state)
    open_ones = {row.subject_id for row in uses if row.answer is None} & set(upkeep.reopened)
    names = [row.subject for row in case.obstacles]
    return names[0] if open_ones.issuperset(names) else None
