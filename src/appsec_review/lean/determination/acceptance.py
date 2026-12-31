"""Whether a determination result is allowed to say what it says.

The rules are deliberately one-sided: anything not shown leaves a claim undecided, because
dismissing a real issue is the failure this pipeline must not make.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
import re
from typing import Any

from appsec_review.storage.atomic import canonical_json_sha256

from .blind_spots import STACK_ASSUMPTION, about_a_stop, hint_of, out_of_stack, why_unset
from .claims import Claim, ClaimSet
from .component import ExternalAssumption
from .container_ends import why_absent
from .description_tests import ENDS_WITHOUT_INPUT, DescriptionRecord, FoundContradiction, told
from .dependencies import (
    DecisionState,
    Grounds,
    Part,
    Question,
    callers_unseen,
    compare_dependencies,
    containing_programs,
    contradicted_models,
    correspondence_dependencies,
    decision_dependencies,
    differences_touching,
    exception_answers,
    ground_questions,
    leaves_out_exceptions,
    other_builds_touching,
    proposition_dependencies,
    questions,
    reader_classes,
    recorded_calls,
    relies_on_callers,
    rests_on_callers,
    searched_for,
    uncalled_mains,
)
from .facts import entry_problems, misfiled_state, relying_on_facts
from .failures import confirmed_by_result, endings_of, faults_of, needs_classes, why_not_covered
from .identity import Cost, Dependency, DocumentRef, SourceLocation
from .inventory import CallGraph, CodeLines, FunctionFingerprint
from .libraries import ThirdPartyCode
from .library_module import libraries_behind
from .member_bounds import MEMBER_ASSUMPTION, only_past_the_end, unseen, why_out_of_bounds
from .model import FunctionCorrespondence, assumption_index
from .proposition import FrozenProposition, check_coverage, check_proposition
from .reached import ClaimedCode, claimed_code, compared_lines, placed, ranges
from .render import SAY_SET, describe, not_as_frozen, stated_questions, unset_can_leave
from .stated_limits import beyond_use, open_elements
from .result import (
    AssumptionUse,
    BuildUse,
    CheckUse,
    ClaimedLines,
    CorrespondenceUse,
    Counterexample,
    DeterminationResult,
    EndedDisagreement,
    RecordedCalls,
    RemovalEvidence,
    RuledOutInput,
    RunUse,
    SensitivityCheck,
    SharedPart,
    UnchangingMember,
)
from .searching import third_party_code, why_not_met
from .source_lists import left_out
from .statement_check import (
    FINDING,
    has_known_caller,
    input_limits_sha256,
    map_problem,
    reported_inputs,
    start_problem,
    state_problem,
)
from .tracing import follow_claim, functions_at, removal_neighbours, why_unclear
from .unmodeled import may_wait, never_ends, not_modeled, why_may_wait
from .vocabulary import (
    AssumptionKind,
    AssumptionSupport,
    BuildComparisonResult,
    CheckAnswer,
    CheckSubject,
    CorrespondenceLevel,
    DecisionBasis,
    DependencyKind,
    DisagreementKind,
    FailureClass,
    FunctionRole,
    ModelErrorKind,
    ModelGeneration,
    Outcome,
    PropertyTemplate,
    RemainingEffect,
    RunEnding,
    SourceListKind,
    TraceStatus,
    UndecidedReason,
)


FIRST_DECISION = "This claim had no earlier decision."

_REFUSED = {
    UndecidedReason.STATEMENT_NOT_ACCEPTED: CheckSubject.LEAN_STATEMENT,
    UndecidedReason.ASSUMPTION_NOT_SUPPORTED: CheckSubject.ASSUMPTION,
    UndecidedReason.INPUT_NOT_RULED_OUT: CheckSubject.REPORTED_INPUT,
    UndecidedReason.INPUT_LIMITS_NOT_ACCEPTED: CheckSubject.INPUT_LIMITS,
    UndecidedReason.OUTSIDE_ANSWER_NOT_SUPPORTED: CheckSubject.OUTSIDE_ANSWER,
}
_REFUSED_BY = {
    CheckSubject.LEAN_STATEMENT: UndecidedReason.STATEMENT_NOT_ACCEPTED,
    CheckSubject.ASSUMPTION: UndecidedReason.ASSUMPTION_NOT_SUPPORTED,
    CheckSubject.ASSUMPTION_KIND: UndecidedReason.OBJECT_STATE_ASSUMED,
    CheckSubject.REPORTED_INPUT: UndecidedReason.INPUT_NOT_RULED_OUT,
    CheckSubject.FAILURE_CLASS: UndecidedReason.FAILURE_CLASS_NOT_CONFIRMED,
}
_HANDED_ON: Mapping[CheckAnswer | None, str] = {
    CheckAnswer.YES: ", and it said that a direct caller hands on something this depends on",
    CheckAnswer.CANNOT_TELL: ", and it did not rule out that a direct caller hands on something this depends on",
}
_CALLERS = (DependencyKind.DIRECT_CALLERS, DependencyKind.TRANSITIVE_CALLERS)
# When a statement is written, a claim about one of these gets a check that no later step repeats.
_CHECKED_WHEN_WRITTEN = frozenset({FailureClass.RELEASED_MEMORY, FailureClass.UNSET_DATA})


def _within(site: SourceLocation, places: Iterable[SourceLocation]) -> bool:
    for row in places:
        if row.path != site.path:
            continue
        if row.start_line is None:
            if row.function is not None and row.function == site.function:
                return True
        elif site.start_line is not None and row.start_line <= site.start_line <= (row.end_line or row.start_line):
            return True
    return False


def _about_function(whole: SourceLocation, places: Iterable[SourceLocation]) -> bool:
    """Whether one of these places is the function that ``whole`` covers, or a line of it."""
    return any(row.path == whole.path and (
        row.function is not None and row.function == whole.function if row.start_line is None
        else whole.start_line is not None and whole.start_line <= row.start_line <= (whole.end_line or whole.start_line))
        for row in places)


def _kind_matches(proposition: FrozenProposition, error: ModelErrorKind | None) -> bool:
    """Whether a failure of a call that returned or broke off at a fault is the one the claim is about.

    A claim without a kind of fault is about how a call ends, or about a result.
    """
    if proposition.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        return error in proposition.claimed_error_kinds
    return error is None or error in proposition.claimed_error_kinds


def shared_classes(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> frozenset[FailureClass]:
    """The kinds of failure that both agents read in the finding. Empty as long as the checking agent gave no answer."""
    return frozenset(proposition.mapping.failure_classes).intersection(reader_classes(claim, proposition, state) or ())


def not_covered(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> Obstacle | None:
    """Why the statement does not answer what the two agents read in the finding, if no rule says what it reports.

    That the checking agent gave no answer, or found no failure, is an obstacle of its own.
    """
    why = why_not_covered(claim, proposition.property, proposition.claimed_error_kinds, proposition.mapping.failure_classes,
                          reader_classes(claim, proposition, state) or None)
    return None if why is None else Obstacle(why.reason, FINDING, why.text)


def _ending_matches(claim: Claim, proposition: FrozenProposition, ending: RunEnding,
                    shared: Collection[FailureClass]) -> bool:
    """Whether a call that ended like this fails as claimed. If no rule says so, both agents have to."""
    return ending in proposition.claimed_endings and (
        not needs_classes(claim) or ending in endings_of(claim, shared))


def _variant_matches(claim: Claim, proposition: FrozenProposition, check: SensitivityCheck,
                     shared: Collection[FailureClass]) -> bool:
    """Whether the broken variant fails as claimed. If it did not return, only how it ended counts."""
    if check.ending is not None:
        return _ending_matches(claim, proposition, check.ending, shared)
    return _kind_matches(proposition, check.model_error) and (
        check.model_error is not None or confirmed_by_result(claim, shared))


def counterexample_matches(claim: Claim, proposition: FrozenProposition, example: Counterexample,
                           shared: Collection[FailureClass]) -> bool:
    """A failure must be of the claimed kind and inside a claimed location; the rest is recorded only.

    A run that did not return is judged by how it ended alone, although it can make a property about the
    result false as well. That a call never ends is not shown by a run that was stopped at a limit.
    ``shared`` are the ``shared_classes``, which say what counts if no rule does.
    """
    ending, site = example.ending, example.site
    if ending is not None:
        if not _ending_matches(claim, proposition, ending, shared) or ending is RunEnding.NEVER_ENDS or site is None:
            return False
        return _within(site, claim.locations) if ending is RunEnding.ABORTS else _about_function(site, claim.locations)
    if not _kind_matches(proposition, example.model_error):
        return False
    if example.model_error is None:
        return confirmed_by_result(claim, shared)
    return site is not None and _within(site, claim.locations)


def uncovered_locations(claim: Claim, proposition: FrozenProposition,
                        state: DecisionState) -> tuple[SourceLocation, ...]:
    """Claimed places the proposition may say nothing about. Proving other code safe is not an answer."""
    covered = {row.key for item in proposition.model_functions if (row := state.manifest.function(item))}
    return tuple(place for place in claim.locations
                 if not (found := functions_at(place, state.graph)) or not found <= covered
                 or why_unclear(place, state.graph) is not None)


def correspondence_use(function_id: str, state: DecisionState) -> CorrespondenceUse:
    """The level that currently holds; a record whose dependencies moved counts as none."""
    record, known = state.correspondences.get(function_id), state.disagreements
    ended = tuple(EndedDisagreement(*row) for row in known.ended(
        state.manifest.function(function_id), state.graph)) if known is not None else ()
    if record is None:
        return CorrespondenceUse(function_id, CorrespondenceLevel.NONE, None, ended)
    if compare_dependencies(record.depends_on, correspondence_dependencies(function_id, state)):
        return CorrespondenceUse(function_id, CorrespondenceLevel.NONE, record.ref, ended)
    row = _compiled(function_id, state)
    lines = compared_lines(record, row, state.manifest.snapshot) if row and record.level.rank else None
    return CorrespondenceUse(function_id, record.level, record.ref, ended, lines)


def _compiled(function_id: str, state: DecisionState) -> FunctionFingerprint | None:
    modeled = state.manifest.function(function_id)
    return state.graph.rows.get(modeled.key) if modeled is not None else None


def _claimed(claim: Claim, proposition: FrozenProposition,
             state: DecisionState) -> Iterable[tuple[SourceLocation, tuple[tuple[str, ClaimedCode], ...]]]:
    """For each claimed place, what the comparison of every modeled function there ran of it.

    A function without a comparison is left out, and so is one whose model is proved to match.
    """
    for place in claim.locations:
        found, rows = functions_at(place, state.graph), []
        for name in sorted(proposition.model_functions):
            row, record = _compiled(name, state), state.correspondences.get(name)
            if (row is None or record is None or row.key not in found
                    or correspondence_use(name, state).level in (CorrespondenceLevel.NONE, CorrespondenceLevel.PROVEN)):
                continue
            rows.append((name, claimed_code(place, name, row, placed(record, row, state.manifest.snapshot))))
        yield place, tuple(rows)


def claimed_lines(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> ClaimedLines | None:
    """What the comparisons leave open at the claimed places without standing in the way of a refutation."""
    silent = set[CodeLines]()
    for place, rows in _claimed(claim, proposition, state):
        if rows and place.start_line is not None:
            lines = {*range(place.start_line, (place.end_line or place.start_line) + 1)}
            silent.update(ranges(place.path, lines.difference(*(code.coded for _, code in rows))))
    return ClaimedLines(tuple(sorted(silent, key=lambda row: (row.source_path, row.start_line, row.end_line)))
                        ) if silent else None


def _callers(assumption: ExternalAssumption, ground: Grounds, state: DecisionState) -> tuple[str, ...]:
    """The target's own functions that have to keep to this assumption when they make a call."""
    graph = state.graph
    called = {row.subject for row in assumption.describes if row.kind in _CALLERS}
    for item in ground.stated:
        scoped, modeled = state.contract.function(item), state.manifest.function(item)
        if scoped and modeled and any(assumption.assumption_id in row.assumption_ids for row in scoped.required):
            called.add(modeled.key)
    return tuple(sorted({key for item in called if item in graph.rows for key in graph.callers(item)
                         if graph.rows[key].in_target}))


def _support(assumption: ExternalAssumption, ground: Grounds,
             state: DecisionState) -> tuple[AssumptionSupport, tuple[str, ...]]:
    """Whether this was proved or searched for, is judged from the target's own code, or is about something outside it."""
    judged, name = AssumptionSupport.JUDGED, assumption.assumption_id
    kinds, graph = {row.kind for row in assumption.describes}, state.graph
    if assumption.searched:
        unmet = why_not_met(assumption, state.contract, state.manifest.searches)
        return AssumptionSupport.ASSUMED if unmet else AssumptionSupport.SEARCHED, ()
    if assumption.internal:
        return AssumptionSupport.PROVED if name in ground.proved else judged, ()
    if assumption.kind is AssumptionKind.CALLER_OBLIGATION or not kinds.isdisjoint(_CALLERS):
        callers = _callers(assumption, ground, state)
        if callers or DependencyKind.PROGRAM in kinds or graph.inventory.incomplete_units:
            return judged, callers
    elif assumption.kind is AssumptionKind.CONCURRENCY or any(
            row.kind is DependencyKind.FUNCTION_CLOSURE and row.subject in graph.rows
            and graph.rows[row.subject].in_target for row in assumption.describes):
        return judged, ()
    return AssumptionSupport.ASSUMED, ()


def _assumption_uses(ground: Grounds, state: DecisionState) -> tuple[AssumptionUse, ...]:
    known, calls = assumption_index(state.contract, state.manifest), dict(recorded_calls(ground, state))
    left = _untried(ground, state)
    return tuple(AssumptionUse(item, known[item].content_sha256, *_support(known[item], ground, state),
                               _recorded(calls.get(item)), left.get(item, ()), _third_party(known[item], state))
                 for item in ground.assumption_ids if item in known)


def _third_party(assumption: ExternalAssumption, state: DecisionState) -> tuple[ThirdPartyCode, ...]:
    if not assumption.searched:
        return ()
    return third_party_code(assumption, state.contract, state.manifest.searches)


_ANY_CALL = "any call"


def _untried(ground: Grounds, state: DecisionState) -> dict[str, tuple[str, ...]]:
    """By assumption, what the comparisons that the decision uses don't show about the calls it describes."""
    rows: dict[str, dict[str, list[str]]] = {}
    for name in ground.functions:
        record = state.correspondences.get(name)
        if record is None or record.tested is None or correspondence_use(name, state).level is CorrespondenceLevel.NONE:
            continue
        for calls in record.tested.replaced:
            for item in (calls.assumption_id,) if calls.assumption_id else calls.assumption_ids:
                for clause in calls.untried if calls.recorded or calls.chosen else (_ANY_CALL,):
                    rows.setdefault(item, {}).setdefault(clause, []).append(name)
    return {item: tuple(dict.fromkeys(_unseen(clause, names) for clause, names in sorted(clauses.items())))
            for item, clauses in rows.items()}


def _unseen(clause: str, names: list[str]) -> str:
    more = f" and {len(names) - 3} more" * (len(names) > 3)
    text = f"{clause} (compared: {', '.join(names[:3])}{more})"
    return text if len(text) <= 2000 else text[:1997] + "..."


def _recorded(row: DescriptionRecord | None) -> RecordedCalls | None:
    if row is None:
        return None
    return RecordedCalls(row.checked, row.undecided, tuple(dict.fromkeys(map(_contradiction, row.contradictions)))[:20],
                         tuple(row.not_run), len(row.missing), row.unchecked,
                         tuple(text for _, text in told(row.open)[:20]))


def _contradiction(row: FoundContradiction) -> str:
    found = row.found
    text = f"call {found.call} of {found.function_id} in contract {row.contract_id}: {found.seen} ({found.clause})"
    if row.outdated:
        # The end of a long text is cut off, and this has to stay.
        text = (f"{text[:1700]}. It broke an earlier text, and its input was too long to be kept, so it counts "
                "against this one as well")
    return text if len(text) <= 2000 else text[:1997] + "..."


def assumption_uses(proposition: FrozenProposition, state: DecisionState) -> tuple[AssumptionUse, ...]:
    """Every assumption the decision relies on, also those that only the proof of a fact needs."""
    return _assumption_uses(Grounds.of(proposition, state), state)


def _check_uses(asked: Iterable[Question], state: DecisionState) -> tuple[CheckUse, ...]:
    """One row for each question, and one more for each further answer that stands for it."""
    uses = []
    for subject, name, digest in asked:
        found = state.answers(subject, digest)
        uses.extend(CheckUse(subject, name if number == 1 else f"{name}:{number}", row.answer, row.ref,
                             left_out(row.lists), row.passes_on) for number, row in enumerate(found, 1))
        if not found:
            uses.append(CheckUse(subject, name, None, None))
    return tuple(uses)


def shared_part(part: Part) -> SharedPart:
    """What a decision rests on in another contract, with everything the proofs there rely on."""
    ground, state = part.ground, part.state
    return SharedPart(
        state.contract.ref, state.manifest.ref, ground.facts, _assumption_uses(ground, state),
        tuple(correspondence_use(item, state) for item in ground.functions),
        _check_uses(ground_questions(ground, state), state),
        tuple(row.difference_id for row in differences_touching(ground, state)), _unchanging(ground))


def _unchanging(ground: Grounds) -> tuple[UnchangingMember, ...]:
    return tuple(member for row in ground.left_out for member in row.members)


def build_use(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> BuildUse:
    """The build and programs the decision is about, and which stated differences touch what it rests on."""
    return BuildUse(
        state.manifest.build.profile, state.contract.differences,
        tuple(row.difference_id for row in differences_touching(Grounds.of(proposition, state), state)),
        tuple(row.program_id for row in containing_programs(claim, proposition, state)), state.manifest.build.project)


def remaining_effects(proposition: FrozenProposition) -> tuple[RemainingEffect, ...]:
    """What a refutation of this statement leaves possible in place of the claimed failure."""
    allowed = ((RemainingEffect.MAY_THROW, proposition.property.may_throw),
               (RemainingEffect.MAY_ABORT, proposition.property.may_abort))
    return tuple(effect for effect, possible in allowed if possible)


def ruled_out_inputs(claim: Claim, proposition: FrozenProposition,
                     state: DecisionState) -> tuple[RuledOutInput, ...]:
    """The conditions that may leave out the reported input, each with the answers that allow it."""
    accepted = {(row.subject, row.subject_id): row.record for row in check_uses(claim, proposition, state)
                if row.answer is CheckAnswer.YES}
    found = []
    for item in reported_inputs(proposition, state.contract):
        condition, true = state.contract.assumption(item), accepted.get((CheckSubject.ASSUMPTION, item))
        never = accepted.get((CheckSubject.REPORTED_INPUT, item))
        if condition is not None and true is not None and never is not None:
            found.append(RuledOutInput(item, condition.kind, true, never))
    return tuple(found)


def check_uses(claim: Claim, proposition: FrozenProposition, state: DecisionState,
               used: RunUse = RunUse()) -> tuple[CheckUse, ...]:
    """What the independent check said about everything in ``questions``, and about input limits.

    Input limits count for the function a native run started at. A function that nothing is known to
    call has no limits to compare with, so its answer is ``cannot_tell`` without asking.
    """
    asked = list(questions(claim, proposition, state, used))
    unreached = used.entry is not None and not has_known_caller(
        used.entry, state.contract, state.manifest, state.graph)
    if used.entry is not None and not unreached:
        asked.append((CheckSubject.INPUT_LIMITS, used.entry, input_limits_sha256(
            used.entry, state.contract, state.manifest, state.graph)))
    uses = _check_uses(asked, state)
    if used.entry is not None and unreached:
        return (*uses, CheckUse(CheckSubject.INPUT_LIMITS, used.entry, CheckAnswer.CANNOT_TELL, None))
    return uses


def derived(claim: Claim, proposition: FrozenProposition, state: DecisionState, outcome: Outcome,
            used: RunUse = RunUse()) -> dict[str, Any]:
    """The parts of a result that follow from the state, so that no job has to work them out itself."""
    ground = Grounds.of(proposition, state)
    return {
        "depends_on": decision_dependencies(claim, proposition, state, used, outcome),
        "assumptions": _assumption_uses(ground, state),
        "correspondence": tuple(correspondence_use(item, state) for item in ground.functions),
        "checks": check_uses(claim, proposition, state, used),
        "facts": ground.facts,
        "shared": tuple(map(shared_part, ground.parts)),
        "build": build_use(claim, proposition, state),
        "remaining_effects": remaining_effects(proposition) if outcome is Outcome.REFUTED else (),
        "ruled_out_inputs": ruled_out_inputs(claim, proposition, state) if outcome is Outcome.REFUTED else None,
        "standing_assumptions": relying_on_facts(
            outcome is Outcome.REFUTED and bool(ground.facts or ground.parts)),
        "unchanging": _unchanging(ground),
        "claimed_lines": claimed_lines(claim, proposition, state) if outcome is Outcome.REFUTED else None,
    }


_DERIVED = {
    "depends_on": "result does not record its current dependencies",
    "assumptions": "result does not list exactly the assumptions it uses",
    "correspondence": "result does not list the current correspondence of every model function",
    "checks": "result does not list the current independent checks",
    "facts": "result does not list what is proved about the objects it relies on",
    "shared": "result does not list what it rests on in the other contracts that keep the same facts",
    "build": "result does not say which build and programs it is about and how the deployed program differs",
    "remaining_effects": "result does not say what may still happen",
    "ruled_out_inputs": "result does not say which conditions leave out the reported input and what allowed that",
    "standing_assumptions": "result does not say what relying on a fact about an object takes for granted",
    "unchanging": "result does not list the members that a fact about an object needs no proof for",
    "claimed_lines": "result does not say what the comparisons leave open at the claimed place",
}


def _refused(row: CheckUse) -> str | None:
    if row.answer is CheckAnswer.YES:
        return None
    said = ("was not made" if row.answer is None else "named no failure that the finding reports"
            if row.subject is CheckSubject.FAILURE_CLASS else f"answered {row.answer.value}")
    why = ""
    if row.answer is CheckAnswer.CANNOT_TELL:
        handed_on = row.subject is CheckSubject.ASSUMPTION and row.passes_on is not CheckAnswer.NO
        missing = [item.words for item in row.missing if item.decides
                   or handed_on and item.kind is SourceListKind.CALLS_CALLER]
        why = (f", and it was not shown {'; '.join(missing)}" if missing else "") + _HANDED_ON.get(row.passes_on, "")
    return f"the independent check of {row.subject.value} {row.subject_id} {said}{why}"


def _refused_by(row: CheckUse) -> UndecidedReason:
    return UndecidedReason.CALLER_WITHOUT_SOURCE if row.caller_without_source else _REFUSED_BY[row.subject]


def _not_accepted(result: DeterminationResult, *subjects: CheckSubject) -> tuple[str, ...]:
    return tuple(text for row in result.checks if row.subject in subjects and (text := _refused(row)))


@dataclass(frozen=True, slots=True)
class Obstacle:
    """Why no proof of a statement could be accepted, with the reason an undecided result gives."""

    reason: UndecidedReason
    subject: str | None
    text: str


def refutation_obstacles(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> tuple[Obstacle, ...]:
    """What already rules out a refutation, whatever a proof search finds.

    With any of these a search for a proof is wasted. A confirmation stays possible, because a
    failure that the native code shows does not rest on them.
    """
    R, ground = UndecidedReason, Grounds.of(proposition, state)
    found = []
    if state.manifest.generation is not ModelGeneration.MECHANICAL:
        found.append(Obstacle(R.FUNCTION_NOT_MODELED, proposition.function_id,
                              "refutation needs a mechanically generated model"))
    found.extend(Obstacle(_refused_by(row), row.subject_id, text)
                 for row in check_uses(claim, proposition, state) if (text := _refused(row)))
    if misfit := not_covered(claim, proposition, state):
        found.append(misfit)
    asked = reported_inputs(proposition, state.contract)
    found.extend(Obstacle(R.DISPUTED_ASSUMPTION, item, "the claim disputes an assumption the proof uses")
                 for item in proposition.disputed_assumption_ids if item not in asked)
    found.extend(Obstacle(R.INTERNAL_FACT_NOT_PROVED, item,
                          f"{item} leaves out the reported input, but it is not proved")
                 for item in asked if item not in ground.proved
                 and (row := state.contract.assumption(item)) is not None and row.internal)
    found.extend(Obstacle(R.OBJECT_STATE_ASSUMED, name, f"{name} is filed as somebody's duty: {text}")
                 for name, text in misfiled_state(ground.stated, state.contract, state.manifest))
    found.extend(_against_descriptions(ground, state))
    found.extend(_against_models(ground, state, DisagreementKind.DIFFERS))
    found.extend(Obstacle(R.INTERNAL_FACT_NOT_PROVED, name, text) for name, text in _unproved(ground))
    found.extend(Obstacle(R.INTERNAL_FACT_NOT_PROVED, name, text) for name, text in entry_problems(
        proposition.stated_functions, proposition.property.template, proposition.assumption_ids,
        state.contract, state.manifest, state.graph, state.others))
    found.extend(Obstacle(R.ASSUMPTION_UNCONFIRMED, name, text)
                 for name, text in (*_limits_not_met(ground, state), *_may_be_caught(ground, state)))
    for part in ground.parts:
        found.extend(_shared_obstacles(part))
    found.extend(_left_out_stops(claim, proposition, ground, state))
    found.extend(_unseen_callers(claim, proposition, ground, state))
    found.extend(Obstacle(R.OTHER_BUILD_NOT_COVERED, name, text) for name, text in _other_code(claim, ground, state))
    found.extend(_blind_spots(claim, proposition, state))
    found.extend(Obstacle(R.ASSUMPTION_UNCONFIRMED, name, text)
                 for name, text in _not_shown_possible(proposition, ground, state))
    if not claim.locations:
        found.append(Obstacle(R.CODE_NOT_TRACEABLE, None,
                              "the claim names no location, so nothing shows the proof covers it"))
    for place in uncovered_locations(claim, proposition, state):
        reason, subject = _why_uncovered(place, proposition, state)
        found.append(Obstacle(
            reason, subject, f"the proof does not cover all code at {place.path}:{place.start_line or place.function}"))
    for item in ground.functions:
        if correspondence_use(item, state).level is CorrespondenceLevel.NONE:
            record = state.correspondences.get(item)
            found.append(Obstacle(
                R.CORRESPONDENCE_DISAGREES if record is not None and record.disagrees
                else R.CORRESPONDENCE_MISSING, item, f"function {item} has no correspondence evidence"))
    seen = {(name, code.problem) for _, rows in _claimed(claim, proposition, state) for name, code in rows if code.problem}
    found.extend(Obstacle(R.CLAIMED_PLACE_NOT_COMPARED, name, text) for name, text in sorted(seen))
    # These come last, so that a result has this reason only when nothing else stands in the way.
    found.extend(_against_models(ground, state, DisagreementKind.NO_MATCHING_RUN))
    return tuple(found)


def model_obstacles(proposition: FrozenProposition, state: DecisionState) -> tuple[Obstacle, ...]:
    """Those of ``refutation_obstacles`` that a search for some claim can add while others are decided."""
    ground = Grounds.of(proposition, state)
    return (*_against_descriptions(ground, state),
            *(row for kind in DisagreementKind for row in _against_models(ground, state, kind)))


def _reported_kinds(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> tuple[ModelErrorKind, ...]:
    """The claimed faults, and every other one that either agent may have read in the finding."""
    return tuple(sorted({*proposition.claimed_error_kinds, *faults_of(
        (*proposition.mapping.failure_classes, *(reader_classes(claim, proposition, state) or ())))}))


def _blind_spots(claim: Claim, proposition: FrozenProposition, state: DecisionState) -> Iterable[Obstacle]:
    """Failures that the model does not show, or not in this function."""
    failure = proposition.mapping.derived_failure
    if why := out_of_stack(claim, failure):
        yield Obstacle(UndecidedReason.STACK_USE_NOT_MODELED, STACK_ASSUMPTION, why)
    if about := not_modeled(claim, failure):
        yield Obstacle(about.reason, None, about.text)
    author, reader = proposition.mapping.failure_classes, reader_classes(claim, proposition, state) or ()
    kinds = _reported_kinds(claim, proposition, state)
    endless = never_ends(claim, failure) or FailureClass.ENDLESS_LOOP in (*author, *reader)
    if proposition.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR and not (
            proposition.claimed_error_kinds or proposition.claimed_endings or endless):
        yield Obstacle(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, None, (
            "neither the rule nor the words of the claim say how a call ends that fails, and the statement names no fault"))
    if late := sorted(_CHECKED_WHEN_WRITTEN.intersection(reader).difference(author)):
        yield Obstacle(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, None, (
            f"only the checking agent reads {' and '.join(late)} in the finding, so the statement was written without the "
            "checks that a claim about it needs"))
    why = why_out_of_bounds(claim, kinds, failure)
    counted = _counts_memory(claim, proposition)
    unset = why_unset(claim, failure, kinds) if (
        proposition.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR) else None
    if proposition.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        rows = (state.manifest.function(item) for item in proposition.stated_functions)
        for text in dict.fromkeys(why_absent(claim, kinds, row, state.manifest, failure) for row in rows if row is not None):
            if text is not None:
                yield Obstacle(UndecidedReason.ABSENT_ELEMENT_NOT_CHECKED, None, f"{text} A proof would not rule it out.")
    if why is None and unset is None and not endless and not counted:
        return
    try:
        questions = stated_questions(proposition, state.contract, state.manifest)
    except ValueError as error:
        yield Obstacle(UndecidedReason.TOOL_FAILURE, None, f"the statement does not follow from its parts: {error}")
        return
    if why is not None:
        texts = [text for row in questions for text in unseen(row, only_past_end=only_past_the_end(claim, failure))]
        for text in dict.fromkeys(texts):
            yield Obstacle(UndecidedReason.MEMBER_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION, f"{why}. {text}")
        for text in dict.fromkeys(open_elements(row.function) for row in questions):
            if text is not None:
                yield Obstacle(UndecidedReason.ELEMENT_BOUNDS_NOT_CHECKED, MEMBER_ASSUMPTION, (
                    f"{why}. {text} The claim could be about such an access."))
        if proposition.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
            for text in dict.fromkeys(item for row in questions for item in beyond_use(row, claim, state.manifest, failure, kinds)):
                yield Obstacle(UndecidedReason.USED_PART_NOT_CHECKED, None, (
                    f"{why}. {text} The claim could be about such an access. Only a property that states this limit can answer it."))
    if unset is not None:
        for name, text in dict.fromkeys(item for row in questions for item in unset_can_leave(row)):
            yield Obstacle(UndecidedReason.UNSET_DATA_NOT_COVERED, name, (
                f"{unset}. {text} The model reports such data only where it is used, not where it is copied, so a proof would "
                f"not show that none leaves the call{'' if name is None else f'. {SAY_SET}'}"))
    if endless:
        waiting = {part.assumption_id: part.symbol for row in questions for part in row.outside if may_wait(part.symbol)}
        for name, symbol in waiting.items():
            yield Obstacle(UndecidedReason.CONCURRENCY_NOT_MODELED, name, why_may_wait(symbol))
    if counted:
        for name, symbol in {part.assumption_id: part.symbol for row in questions for part in row.outside}.items():
            yield Obstacle(UndecidedReason.COST_NOT_MODELED, name, (
                f"the claim is about how much memory is used, and the call can reach {symbol}, which is outside the model. "
                "The contract does not say how much memory it uses until it returns, so a proof would not count that"))


def _counts_memory(claim: Claim, proposition: FrozenProposition) -> bool:
    """Whether an answer needs the amount of memory that is used, by the rule or by what the property measures."""
    hint = hint_of(claim)
    return hint is not None and PropertyTemplate.BOUNDED_OUTPUT in hint.templates or re.search(
        r"\ballocated\b", proposition.property.measure or "") is not None


def _not_shown_possible(proposition: FrozenProposition, ground: Grounds,
                        state: DecisionState) -> Iterable[tuple[str, str]]:
    """Libraries whose descriptions the statement or a proof it rests on assumes together.

    Descriptions that contradict each other would make everything true, so each such library needs a
    stand-in that is proved to behave as described. No record of such a proof exists yet, so nothing
    counts as shown.
    """
    for used, where in ((ground, state), *((part.ground, part.state) for part in ground.parts)):
        statements = [row.statement.statement for row in used.needs if row.statement is not None]
        if used is ground:
            statements.append(proposition.statement)
        for name in dict.fromkeys(item for row in statements for item in libraries_behind(row, where.contract.libraries)):
            yield name, f"nothing shows that a library can behave as everything said about {name} requires"


def _against_descriptions(ground: Grounds, state: DecisionState) -> Iterable[Obstacle]:
    """Descriptions that the code or a real call contradicts, or that nothing confirms. Unknown counts against them."""
    yield from _against_described(ground, state, "")
    for part in ground.parts:
        yield from _against_described(part.ground, part.state, f"contract {part.state.contract.contract_id}: ")


def _against_described(ground: Grounds, state: DecisionState, prefix: str) -> Iterable[Obstacle]:
    for body in state.manifest.boundary_functions:
        reason = UndecidedReason.DESCRIPTION_CONTRADICTED if body.contradicted else UndecidedReason.ASSUMPTION_UNCONFIRMED
        for name in sorted(set(body.said_to_end).intersection(ground.assumption_ids)):
            if body.doubt is not None:
                yield Obstacle(reason, name, f"{prefix}{body.doubt}")
    for name, row in recorded_calls(ground, state):
        if row is None:
            yield Obstacle(UndecidedReason.DESCRIPTION_TESTS_MISSING, name,
                           f"{prefix}nobody looked whether a recorded call contradicts {name}")
        elif row.contradictions:
            more = f", and {len(row.contradictions) - 1} more" if len(row.contradictions) > 1 else ""
            yield Obstacle(UndecidedReason.DESCRIPTION_CONTRADICTED, name,
                           f"{prefix}a real call contradicts {name}: {_contradiction(row.contradictions[0])}{more}. " + _ends(row))
        elif row.open:
            texts = told(row.open)
            more = f". There are {len(texts) - 1} more such reasons" if len(texts) > 1 else ""
            yield Obstacle(UndecidedReason.DESCRIPTION_TESTS_MISSING, name, f"{prefix}{texts[0][1]}{more}")
        elif row.missing:
            contract_id, function_id = row.missing[0]
            more = f" and {len(row.missing) - 1} more" if len(row.missing) > 1 else ""
            yield Obstacle(UndecidedReason.DESCRIPTION_TESTS_MISSING, name,
                           f"{prefix}the recorded calls that {name} was checked against are missing for "
                           f"{function_id} in contract {contract_id}{more}, so a contradiction may be lost")


def _ends(row: DescriptionRecord) -> str:
    """What has to change before the contradictions of a description stop counting."""
    lost = sum(item.found.case is None for item in row.contradictions)
    if not lost:
        return "This ends when the contract describes the function differently"
    if lost == len(row.contradictions):
        return ENDS_WITHOUT_INPUT
    return f"For {lost} of them the input was too long to be kept. {ENDS_WITHOUT_INPUT}"


def _against_models(ground: Grounds, state: DecisionState, kind: DisagreementKind) -> Iterable[Obstacle]:
    """Functions that ran where the compiled code did what the model does not do. Unknown counts against them."""
    differs = kind is DisagreementKind.DIFFERS
    for used, where in ((ground, state), *((part.ground, part.state) for part in ground.parts)):
        prefix = "" if used is ground else f"contract {where.contract.contract_id}: "
        for name, rows in contradicted_models(used, where):
            if rows is None and differs:
                yield Obstacle(UndecidedReason.MODEL_CONTRADICTED, name,
                               f"{prefix}nobody looked whether a search saw the compiled code of {name} do something "
                               "else than its model")
            if found := [row for row in rows or () if row.kind is kind]:
                known, row = where.disagreements, where.manifest.function(name)
                assert known is not None and row is not None
                more = f". There are {len(found) - 1} more such records" if len(found) > 1 else ""
                yield Obstacle(
                    UndecidedReason.MODEL_CONTRADICTED if differs else UndecidedReason.NATIVE_RESULT_NOT_MODELED, name,
                    f"{prefix}{known.explain(found[0], row, where.graph)}{more}")


def _limits_not_met(ground: Grounds, state: DecisionState) -> Iterable[tuple[str, str]]:
    """Conditions about the programs that the search of them does not confirm. Unknown counts as no."""
    known = assumption_index(state.contract, state.manifest)
    for row in searched_for(ground, state):
        name = row.assumption_id
        users = ", ".join(item for item in ground.assumption_ids if item in known and name in known[item].limits)
        for text in why_not_met(row, state.contract, state.manifest.searches):
            yield name, f"{name} is not shown to hold{f' for {users}' if users else ''}: {text}"


def _may_be_caught(ground: Grounds, state: DecisionState) -> Iterable[tuple[str, str]]:
    """Descriptions that leave out exceptions although one may not end every program. Unknown counts as no."""
    for name in leaves_out_exceptions(ground, state):
        for text in _not_shown_to_end(name, state):
            yield name, f"{name} leaves out exceptions because they end the program, but {text}"


def _not_shown_to_end(name: str, state: DecisionState) -> Iterable[str]:
    """Each program of the contract that an exception from this function is not shown to end."""
    answers = exception_answers(name, state)
    if not answers:
        yield "the contract lists no program"
    for program, found in answers:
        if found is None:
            yield f"nothing says what one does in program {program.program_id}"
        elif not found.ends_at_once:
            reason = found.reasons[0]
            place = f" ({reason.source_path}:{reason.line})" if reason.source_path else ""
            yield f"that is not shown for program {program.program_id}: {reason.detail}{place}"


def why_no_program_ends(example: Counterexample, proposition: FrozenProposition,
                        state: DecisionState) -> tuple[str, ...]:
    """Why the exception of this failing input is not shown to end any program. Empty for every other failure."""
    if example.ending is not RunEnding.THROWS or example.native is None:
        return ()
    left, started = example.version or proposition.function_id, example.native.started_at
    if started != left:
        return (f"the exception leaves {left}, but the run started in {started}, which can catch it",)
    if any(found is not None and found.ends_at_once for _, found in exception_answers(left, state)):
        return ()
    return tuple(f"the exception leaves {left}, which confirms the finding only if it ends a program, but {text}"
                 for text in _not_shown_to_end(left, state))


def _left_out_stops(claim: Claim, proposition: FrozenProposition, ground: Grounds,
                    state: DecisionState) -> Iterable[Obstacle]:
    """The end of the program is no answer to a claim about a crash, also where only a description leaves it out."""
    why = about_a_stop(claim, _reported_kinds(claim, proposition, state), proposition.mapping.derived_failure)
    if why is None:
        return
    if proposition.property.may_abort:
        yield Obstacle(UndecidedReason.STOP_NOT_ACCEPTED, proposition.function_id,
                       f"the statement accepts that the program stops, but {why}")
    for used, where in ((ground, state), *((part.ground, part.state) for part in ground.parts)):
        for name in leaves_out_exceptions(used, where):
            yield Obstacle(UndecidedReason.STOP_NOT_ACCEPTED, name,
                           f"{name} leaves out exceptions because they end the program, but {why}")


def _unproved(ground: Grounds) -> list[tuple[str, str]]:
    return [(row.fact, f"{row.fact} is not proved" + (f" for {row.function_id}" if row.function_id else "")
             + f": {row.problem}") for row in ground.facts if row.problem is not None]


def _shared_obstacles(part: Part) -> Iterable[Obstacle]:
    """Why another contract does not establish the facts it shares.

    The reason is always that a fact is not proved, because the statement itself rests on nothing else there.
    """
    ground, state, reason = part.ground, part.state, UndecidedReason.INTERNAL_FACT_NOT_PROVED
    where = f"contract {state.contract.contract_id}"
    for name, text in _unproved(ground):
        yield Obstacle(reason, name, f"{where}: {text}")
    texts = [] if state.manifest.generation is ModelGeneration.MECHANICAL else ["its model was not generated mechanically"]
    texts += [text for row in _check_uses(ground_questions(ground, state), state) if (text := _refused(row))]
    texts += [f"{name} is filed as somebody's duty: {text}"
              for name, text in misfiled_state(ground.stated, state.contract, state.manifest)]
    texts += [f"function {item} has no correspondence evidence" for item in ground.functions
              if correspondence_use(item, state).level is CorrespondenceLevel.NONE]
    texts += [text for _, text in (*_limits_not_met(ground, state), *_may_be_caught(ground, state),
                                   *_other_code(None, ground, state))]
    if relies_on_callers(ground, state):
        texts += [text for _, text in _uncalled(None, ground, state)]
    for text in texts:
        yield Obstacle(reason, part.facts[0], f"{where}, whose functions keep {', '.join(part.facts)}: {text}")


def _unseen_callers(claim: Claim, proposition: FrozenProposition, ground: Grounds,
                    state: DecisionState) -> Iterable[Obstacle]:
    """What a caller has to do was looked at only in the programs whose callers were checked."""
    if not rests_on_callers(proposition, ground, state):
        return
    programs, reason = containing_programs(claim, proposition, state), UndecidedReason.CALLERS_NOT_COVERED
    if not programs:
        yield Obstacle(reason, None, "the contract does not say which programs contain this code and whether "
                       "their callers were checked")
    for row in programs:
        if problem := callers_unseen(row, state.graph):
            yield Obstacle(reason, row.program_id, f"program {row.program_id} contains this code, but {problem}")
    yield from (Obstacle(reason, name, text) for name, text in _uncalled(claim, ground, state))


def _other_code(claim: Claim | None, ground: Grounds, state: DecisionState) -> Iterable[tuple[str | None, str]]:
    """Projects that make other code from the same files, or may do so. The proof is not about their code."""
    rows = other_builds_touching(claim, ground, state)
    if rows is None:
        yield None, "nothing shows whether another project of the target compiles this code in another way"
    for row in rows or ():
        if row.result is BuildComparisonResult.DIFFERENT:
            yield row.project, f"project {row.project} compiles other code for {row.place}: {row.reason}"
        elif row.result is BuildComparisonResult.NOT_COMPARED:
            yield row.project, f"the code of project {row.project} for {row.place} was not compared: {row.reason}"


def _uncalled(claim: Claim | None, ground: Grounds, state: DecisionState) -> Iterable[tuple[str, str]]:
    """Projects with the same code, whose programs may call it in ways that nobody looked at."""
    for project, path in uncalled_mains(other_builds_touching(claim, ground, state) or (), state):
        yield project, f"project {project} has the same code, and " + (
            f"its main function in {path} belongs to no program of the contract" if path else
            "no program of it is known, so nothing shows what calls that code")


def _why_uncovered(place: SourceLocation, proposition: FrozenProposition,
                   state: DecisionState) -> tuple[UndecidedReason, str | None]:
    """The compiled function at a claimed place that the statement leaves out, and why it probably does."""
    covered = {row.key for item in proposition.model_functions if (row := state.manifest.function(item))}
    left = sorted(functions_at(place, state.graph) - covered)
    if not left:
        return UndecidedReason.CODE_NOT_TRACEABLE, None
    modeled = next((row for row in state.manifest.functions if row.key == left[0]), None)
    if modeled is None or state.contract.function(modeled.function_id) is None:
        return UndecidedReason.FUNCTION_NOT_IN_SCOPE, left[0]
    return (UndecidedReason.PROPERTY_NOT_EXPRESSIBLE if modeled.modeled else UndecidedReason.FUNCTION_NOT_MODELED,
            modeled.function_id)


def _refutation_problems(result: DeterminationResult, claim: Claim, proposition: FrozenProposition,
                         state: DecisionState) -> Iterable[str]:
    proof = result.proof
    if proof is None or result.satisfiability is None or result.sensitivity is None:
        yield "refutation lacks proof, satisfiability or sensitivity evidence"
        return
    frozen, shared = proposition.ref.sha256, shared_classes(claim, proposition, state)
    yield from proof.problems(frozen, state.checker, state.proof_library_sha256)
    if {row.function_id for row in result.other_versions} != set(proposition.other_versions):
        yield "the evidence is not about the compiled versions that the statement covers"
    for name, satisfiable, sensitive in (
            (proposition.function_id, result.satisfiability, result.sensitivity),
            *((row.function_id, row.satisfiability, row.sensitivity) for row in result.other_versions)):
        where = "" if name == proposition.function_id else f" for {name}"
        if satisfiable.proposition_sha256 != frozen or not satisfiable.satisfiable:
            yield f"no input was shown to meet the assumptions{where}"
        elif not satisfiable.exercised:
            yield f"no allowed input was shown to reach the situation the statement is about{where}"
        if sensitive.statement_sha256 != proposition.statement_sha256:
            yield f"sensitivity was checked with a different statement{where}"
        if not (sensitive.statement_fails and sensitive.native.reproduced
                and _variant_matches(claim, proposition, sensitive, shared)):
            yield f"the statement was not shown to fail where the claimed issue is real{where}"
        modeled = state.manifest.function(name)
        if modeled is not None and sensitive.variant_model_sha256 == modeled.model_sha256:
            yield f"the sensitivity variant is the same model{where}"
    yield from (row.text for row in refutation_obstacles(claim, proposition, state))


def _confirmation_problems(result: DeterminationResult, claim: Claim, proposition: FrozenProposition,
                           state: DecisionState) -> Iterable[str]:
    example = result.counterexample
    if example is None:
        yield "confirmation lacks a counterexample"
        return
    # A failure that the native code shows stays real when an assumption about its inputs turns out to
    # be wrong. It is an issue only if the target can get there, so where the run started, what it set
    # up and what stood in for outside functions count.
    yield from _not_accepted(result, CheckSubject.LEAN_STATEMENT, CheckSubject.FAILURE_CLASS,
                             CheckSubject.INPUT_LIMITS, CheckSubject.OUTSIDE_ANSWER)
    if misfit := not_covered(claim, proposition, state):
        yield misfit.text
    if example.proposition_sha256 != proposition.ref.sha256:
        yield "the counterexample is for a different statement"
    yield from (text for _, text in _not_shown_possible(proposition, Grounds.of(proposition, state), state))
    if not example.satisfies_preconditions:
        yield "the counterexample breaks a precondition"
    if example.version is not None and example.version not in proposition.other_versions:
        yield "the counterexample is for a compiled version that the statement does not cover"
    if example.native is None or not example.native.reproduced:
        yield "the counterexample was not reproduced in the native code"
    else:
        for problem in (start_problem(example.native, state.contract), map_problem(example.native, state.contract),
                        state_problem(example.native)):
            if problem is not None:
                yield problem
        yield from why_no_program_ends(example, proposition, state)
        start = state.contract.function(example.native.started_at)
        if start is not None and start.limits and example.satisfies_limits is not True:
            yield f"the run was not shown to keep to the limits that the contract sets for {start.function_id}"
        supported = {row.subject_id for row in result.checks
                     if row.subject is CheckSubject.ASSUMPTION and row.answer is CheckAnswer.YES}
        for item in example.native.setup:
            if state.contract.assumption(item) is None:
                yield f"the run set up {item}, which the contract does not list"
            elif item not in supported:
                yield f"the run set up {item}, which the independent check did not support"
    if not counterexample_matches(claim, proposition, example, shared_classes(claim, proposition, state)):
        yield "the counterexample shows a different fault from the one claimed"


def _undecided_problems(result: DeterminationResult, claim: Claim, proposition: FrozenProposition,
                        state: DecisionState) -> Iterable[str]:
    """A reason that names evidence has to be true of that evidence."""
    reason, example = result.undecided_reason, result.counterexample
    if reason in (UndecidedReason.OBJECT_STATE_ASSUMED, UndecidedReason.INTERNAL_FACT_NOT_PROVED,
                  UndecidedReason.CALLERS_NOT_COVERED, UndecidedReason.OTHER_BUILD_NOT_COVERED,
                  UndecidedReason.DESCRIPTION_CONTRADICTED, UndecidedReason.DESCRIPTION_TESTS_MISSING,
                  UndecidedReason.MODEL_CONTRADICTED, UndecidedReason.NATIVE_RESULT_NOT_MODELED,
                  UndecidedReason.STACK_USE_NOT_MODELED,
                  UndecidedReason.DISPUTED_ASSUMPTION, UndecidedReason.MEMBER_BOUNDS_NOT_CHECKED,
                  UndecidedReason.ELEMENT_BOUNDS_NOT_CHECKED, UndecidedReason.USED_PART_NOT_CHECKED,
                  UndecidedReason.ABSENT_ELEMENT_NOT_CHECKED, UndecidedReason.UNSET_DATA_NOT_COVERED,
                  UndecidedReason.RELEASE_NOT_MODELED, UndecidedReason.CONCURRENCY_NOT_MODELED,
                  UndecidedReason.COST_NOT_MODELED, UndecidedReason.ASSUMPTION_UNCONFIRMED,
                  UndecidedReason.STOP_NOT_ACCEPTED, UndecidedReason.FAILURE_CLASS_NOT_CONFIRMED,
                  UndecidedReason.FAILURE_NOT_COVERED, UndecidedReason.NO_CLAIMED_FAILURE,
                  UndecidedReason.CLAIMED_PLACE_NOT_COMPARED) and not any(
            (row.reason, row.subject) == (reason, result.undecided_subject)
            for row in refutation_obstacles(claim, proposition, state)):
        yield f"nothing shows that {result.undecided_subject or 'the finding'} is {reason.value}"
    if (refused := _REFUSED.get(reason) if reason else None) and not _not_accepted(result, refused):
        yield f"the independent check accepted every {refused.value}"
    if reason is UndecidedReason.CALLER_WITHOUT_SOURCE and not any(
            row.caller_without_source and row.subject_id == result.undecided_subject for row in result.checks):
        yield f"no check of {result.undecided_subject or 'the finding'} stayed open because a direct caller has no source"
    if reason is UndecidedReason.INPUT_LIMITS_NOT_ACCEPTED:
        entry = result.run_use.entry
        scoped = state.contract.function(entry) if entry else None
        if scoped is None or scoped.role is not FunctionRole.ENTRY or entry != result.undecided_subject:
            yield "the result does not name the entry function whose input limits were not accepted"
    if reason is UndecidedReason.COUNTEREXAMPLE_NOT_FROM_ENTRY and (
            example is None or example.native is None or not example.native.reproduced
            or start_problem(example.native, state.contract) is None):
        yield "the result keeps no failure that was seen only below an entry function"
    if reason is UndecidedReason.MAP_ORDER_NOT_CHECKED and (
            example is None or example.native is None or not example.native.reproduced
            or map_problem(example.native, state.contract) is None):
        yield "the result keeps no failure of a run that started with an unchecked std::map"
    if reason is UndecidedReason.LIBRARY_STATE_NOT_CHECKED and (
            example is None or example.native is None or not example.native.reproduced
            or state_problem(example.native) is None):
        yield "the result keeps no failure of a run that started with an unchecked library object in a variable"
    if reason is UndecidedReason.EXCEPTION_MAY_BE_CAUGHT and (
            example is None or not why_no_program_ends(example, proposition, state)):
        yield "the result keeps no exception that is not shown to end a program"


def _reading_problems(proposition: FrozenProposition, claim: Claim, state: DecisionState) -> Iterable[str]:
    """The Lean text and its reading must be what the proposition's other parts produce."""
    try:
        lines = describe(proposition, claim, state.contract, state.manifest).lines
    except ValueError as error:
        yield f"the statement does not follow from its parts: {error}"
        return
    if lines != proposition.reading:
        yield "the checking agent was shown a different reading of the statement"


def _claim_problems(result: DeterminationResult, claim: Claim) -> list[str]:
    problems = []
    if result.claim != claim.ref or result.source_kind is not claim.source_kind:
        problems.append("result is for a different claim")
    if (result.snapshot is None) != (claim.snapshot is None) or (
            result.snapshot is not None and claim.snapshot is not None
            and not result.snapshot.same_source(claim.snapshot)):
        problems.append("result and claim name different snapshots")
    return problems


def check_determination(result: DeterminationResult, claim: Claim, proposition: FrozenProposition | None,
                        state: DecisionState | None) -> tuple[str, ...]:
    """Problems that make a result unacceptable. An empty tuple means it may be published.

    A removal is a statement about two snapshots, so ``check_removal`` decides it instead.
    """
    problems = _claim_problems(result, claim)
    if result.outcome is Outcome.CODE_REMOVED:
        return (*problems, "a removal has to be checked against both inventories")
    if result.proposition is None:
        return tuple(problems)
    if proposition is None or state is None:
        return (*problems, "result names a proposition that was not supplied")
    if result.proposition != proposition.ref:
        problems.append("result is for a different proposition")
    if result.contract != state.contract.ref or result.model != state.manifest.ref:
        problems.append("result is for a different contract or model")
    if result.snapshot is None or not result.snapshot.same_source(state.manifest.snapshot):
        problems.append("result and model name different snapshots")
    if any(state.manifest.function(item) is None for item in proposition.stated_functions):
        return (*problems, "proposition function is not in the current model")
    if compare_dependencies(proposition.depends_on, proposition_dependencies(
            claim, proposition.function_id, state.contract, state.manifest, state.graph, proposition.other_versions)):
        problems.append("something the proposition was frozen from is different or not recorded")
    if result.snapshot is not None and proposition.snapshot.same_source(result.snapshot):
        found = check_proposition(proposition, claim, state.contract, state.manifest)
        problems.extend(found or _reading_problems(proposition, claim, state))
    else:
        # The reading may name lines that have moved since, but the Lean text has to be the same.
        found = check_coverage(proposition, state.contract, state.manifest)
        problems.extend(found or filter(None, [not_as_frozen(proposition, state.contract, state.manifest)]))
    expected = derived(claim, proposition, state, result.outcome, result.run_use)
    problems.extend(_DERIVED[name] for name, value in expected.items() if getattr(result, name) != value)
    problems.extend(_undecided_problems(result, claim, proposition, state))
    if result.outcome is Outcome.REFUTED:
        problems.extend(_refutation_problems(result, claim, proposition, state))
    elif result.outcome is Outcome.CONFIRMED:
        problems.extend(_confirmation_problems(result, claim, proposition, state))
    return tuple(problems)


def check_removal(result: DeterminationResult, claim: Claim, old: CallGraph, new: CallGraph) -> tuple[str, ...]:
    """Problems with a ``code_removed`` result. ``old`` is the last snapshot that had the code."""
    problems = _claim_problems(result, claim)
    evidence = result.removal
    if evidence is None:
        return (*problems, "the result does not say that code was removed")
    if evidence.previous_inventory != old.inventory.ref or evidence.inventory != new.inventory.ref:
        problems.append("the removal was judged on different inventories")
    if result.snapshot is None or not result.snapshot.same_source(new.inventory.snapshot):
        problems.append("the removal is not about the current snapshot")
    followed = follow_claim(claim, old, new)
    if followed.status is not TraceStatus.REMOVED:
        return (*problems, f"the claimed code was not shown to be gone: {followed.reason}")
    if (evidence.functions != followed.functions
            or (evidence.former_callers, evidence.successors) != removal_neighbours(followed.functions, old, new)):
        problems.append("the removal does not list exactly the removed functions and what replaced their callers")
    if result.depends_on != removal_dependencies(claim, evidence):
        problems.append("result does not record its current dependencies")
    return tuple(problems)


def check_complete(claims: ClaimSet, results: Iterable[DeterminationResult]) -> tuple[str, ...]:
    """Every claim has exactly one result and no result is left over."""
    counts: dict[DocumentRef, int] = {}
    for row in results:
        counts[row.claim] = counts.get(row.claim, 0) + 1
    problems = [f"claim {row.claim_id} has {counts.get(row.ref, 0)} results"
                for row in claims.claims if counts.get(row.ref, 0) != 1]
    known = {row.ref for row in claims.claims}
    problems.extend(f"result names unknown claim {ref.id}" for ref in counts if ref not in known)
    return tuple(problems)


def result_id(claim: Claim) -> str:
    return f"result:{canonical_json_sha256([claim.claim_id, claim.content_sha256])[:32]}"


def removal_dependencies(claim: Claim, evidence: RemovalEvidence) -> tuple[Dependency, ...]:
    return (Dependency(DependencyKind.CLAIM, "claim", claim.content_sha256),
            Dependency(DependencyKind.PROGRAM, "program", evidence.inventory.sha256))


def undecided(claim: Claim, reason: UndecidedReason, explanation: str, *, subject: str | None = None,
              contract: DocumentRef | None = None, model: DocumentRef | None = None,
              cost: Cost = Cost()) -> DeterminationResult:
    """A recorded non-answer for a claim that never reached a proposition."""
    return DeterminationResult(
        result_id(claim), claim.ref, claim.source_kind, claim.snapshot, Outcome.UNDECIDED, reason, subject,
        explanation, contract, model, None, (), (), (), None, None, None, None, None,
        (Dependency(DependencyKind.CLAIM, "claim", claim.content_sha256),), DecisionBasis.FRESH,
        FIRST_DECISION, None, None, cost)


def code_removed(claim: Claim, evidence: RemovalEvidence, cost: Cost = Cost()) -> DeterminationResult:
    """The code is gone. This neither confirms nor refutes what was claimed about it."""
    return DeterminationResult(
        result_id(claim), claim.ref, claim.source_kind, claim.snapshot, Outcome.CODE_REMOVED, None, None,
        "The claimed code is no longer in the target. Whether the issue was real is not decided.",
        None, None, None, (), (), (), None, None, None, None, evidence,
        removal_dependencies(claim, evidence), DecisionBasis.FRESH, FIRST_DECISION, None, None, cost)
