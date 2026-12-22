"""Whether a determination result is allowed to say what it says.

The rules are deliberately one-sided: anything not shown leaves a claim undecided, because
dismissing a real issue is the failure this pipeline must not make.
"""
from __future__ import annotations

from collections.abc import Iterable

from appsec_review.storage.atomic import canonical_json_sha256

from ..contracts import ALLOWED_STANDARD_AXIOMS
from .claims import Claim, ClaimSet
from .dependencies import (
    DecisionState,
    compare_dependencies,
    correspondence_dependencies,
    decision_dependencies,
    proposition_dependencies,
)
from .identity import Cost, Dependency, DocumentRef, SourceLocation
from .inventory import CallGraph
from .model import FunctionCorrespondence, assumption_index
from .proposition import FrozenProposition, check_coverage, check_proposition
from .result import (
    AssumptionUse,
    CorrespondenceUse,
    Counterexample,
    DeterminationResult,
    RemovalEvidence,
)
from .tracing import follow_claim, functions_at, removal_neighbours
from .vocabulary import (
    CorrespondenceLevel,
    DecisionBasis,
    DependencyKind,
    ModelErrorKind,
    ModelGeneration,
    Outcome,
    PropertyTemplate,
    ReviewStatus,
    TraceStatus,
    UndecidedReason,
)


FIRST_DECISION = "This claim had no earlier decision."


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


def _kind_matches(proposition: FrozenProposition, error: ModelErrorKind | None) -> bool:
    """Whether a failure is the one the claim is about, not another fault in the same function."""
    if proposition.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        return error is not None and (not proposition.claimed_error_kinds
                                      or error in proposition.claimed_error_kinds)
    return error is None or error in proposition.claimed_error_kinds


def counterexample_matches(claim: Claim, proposition: FrozenProposition, example: Counterexample) -> bool:
    """A fault must be of the claimed kind and inside a claimed location; the rest is recorded only."""
    if not _kind_matches(proposition, example.model_error):
        return False
    return example.model_error is None or example.site is not None and _within(example.site, claim.locations)


def uncovered_locations(claim: Claim, proposition: FrozenProposition,
                        state: DecisionState) -> tuple[SourceLocation, ...]:
    """Claimed places the proposition says nothing about. Proving other code safe is not an answer."""
    covered = {row.key for item in proposition.model_functions if (row := state.manifest.function(item))}
    return tuple(place for place in claim.locations
                 if not (found := functions_at(place, state.graph)) or not found <= covered)


def correspondence_use(function_id: str, state: DecisionState) -> CorrespondenceUse:
    """The level that currently holds; a record whose dependencies moved counts as none."""
    record = state.correspondences.get(function_id)
    if record is None:
        return CorrespondenceUse(function_id, CorrespondenceLevel.NONE, None)
    current = not compare_dependencies(record.depends_on, correspondence_dependencies(function_id, state))
    return CorrespondenceUse(function_id, record.level if current else CorrespondenceLevel.NONE, record.ref)


def assumption_uses(proposition: FrozenProposition, state: DecisionState) -> tuple[AssumptionUse, ...]:
    known = assumption_index(state.contract, state.manifest)
    return tuple(AssumptionUse(item, known[item].content_sha256, known[item].review.status)
                 for item in sorted(proposition.assumption_ids) if item in known)


def is_dismissal_ready(outcome: Outcome, proposition: FrozenProposition, state: DecisionState) -> bool:
    """A person approved every assumption and the reading of the claim, so it may be dismissed."""
    return (outcome is Outcome.REFUTED and proposition.mapping.review.status is ReviewStatus.REVIEWED
            and all(row.status is ReviewStatus.REVIEWED for row in assumption_uses(proposition, state)))


def _refutation_problems(result: DeterminationResult, claim: Claim, proposition: FrozenProposition,
                         state: DecisionState) -> Iterable[str]:
    proof, satisfiable, sensitive = result.proof, result.satisfiability, result.sensitivity
    if proof is None or satisfiable is None or sensitive is None:
        yield "refutation lacks proof, satisfiability or sensitivity evidence"
        return
    frozen = proposition.ref.sha256
    if state.manifest.generation is not ModelGeneration.MECHANICAL:
        yield "refutation needs a mechanically generated model"
    if proof.proposition_sha256 != frozen or not proof.type_is_frozen_statement:
        yield "the proof is not of the frozen statement"
    if not proof.kernel_replayed:
        yield "the proof was not replayed by the kernel"
    if proof.checker != state.checker:
        yield "the proof was checked by a different checker"
    extra = sorted(set(proof.axioms) - ALLOWED_STANDARD_AXIOMS)
    if extra:
        yield f"the proof uses axioms that are not allowed: {extra}"
    if satisfiable.proposition_sha256 != frozen or not satisfiable.satisfiable:
        yield "no input was shown to meet the assumptions"
    if sensitive.statement_sha256 != proposition.statement_sha256:
        yield "sensitivity was checked with a different statement"
    if not (sensitive.statement_fails and sensitive.native.reproduced
            and _kind_matches(proposition, sensitive.model_error)):
        yield "the statement was not shown to fail where the claimed issue is real"
    modeled = state.manifest.function(proposition.function_id)
    if modeled is not None and sensitive.variant_model_sha256 == modeled.model_sha256:
        yield "the sensitivity variant is the same model"
    if proposition.disputed_assumption_ids:
        yield "the claim disputes an assumption the proof uses"
    if not claim.locations:
        yield "the claim names no location, so nothing shows the proof covers it"
    for place in uncovered_locations(claim, proposition, state):
        yield f"the proof does not cover all code at {place.path}:{place.start_line or place.function}"
    for row in result.correspondence:
        if row.level is CorrespondenceLevel.NONE:
            yield f"function {row.function_id} has no correspondence evidence"


def _confirmation_problems(result: DeterminationResult, claim: Claim,
                           proposition: FrozenProposition) -> Iterable[str]:
    example = result.counterexample
    if example is None:
        yield "confirmation lacks a counterexample"
        return
    if example.proposition_sha256 != proposition.ref.sha256:
        yield "the counterexample is for a different statement"
    if not example.satisfies_preconditions:
        yield "the counterexample breaks a precondition"
    if example.native is None or not example.native.reproduced:
        yield "the counterexample was not reproduced in the native code"
    if not counterexample_matches(claim, proposition, example):
        yield "the counterexample shows a different fault from the one claimed"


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
    if state.manifest.function(proposition.function_id) is None:
        return (*problems, "proposition function is not in the current model")
    if result.snapshot is not None and proposition.snapshot.same_source(result.snapshot):
        problems.extend(check_proposition(proposition, claim, state.contract, state.manifest))
    elif compare_dependencies(proposition.depends_on, proposition_dependencies(
            claim, proposition.function_id, state.contract, state.manifest)):
        problems.append("proposition was frozen for another snapshot and something it uses changed")
    else:
        problems.extend(check_coverage(proposition, state.contract, state.manifest))
    if result.depends_on != decision_dependencies(claim, proposition, state):
        problems.append("result does not record its current dependencies")
    if result.assumptions != assumption_uses(proposition, state):
        problems.append("result does not list exactly the assumptions it uses")
    expected = tuple(correspondence_use(item, state) for item in sorted(proposition.model_functions))
    if tuple(sorted(result.correspondence, key=lambda row: row.function_id)) != expected:
        problems.append("result does not list the current correspondence of every model function")
    if result.outcome is Outcome.REFUTED:
        problems.extend(_refutation_problems(result, claim, proposition, state))
    elif result.outcome is Outcome.CONFIRMED:
        problems.extend(_confirmation_problems(result, claim, proposition))
    if result.dismissal_ready != is_dismissal_ready(result.outcome, proposition, state):
        problems.append("dismissal_ready does not follow from the recorded reviews")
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
        explanation, contract, model, None, (), (), None, None, None, None, None, False,
        (Dependency(DependencyKind.CLAIM, "claim", claim.content_sha256),), DecisionBasis.FRESH,
        FIRST_DECISION, None, None, cost)


def code_removed(claim: Claim, evidence: RemovalEvidence, cost: Cost = Cost()) -> DeterminationResult:
    """The code is gone. This neither confirms nor refutes what was claimed about it."""
    return DeterminationResult(
        result_id(claim), claim.ref, claim.source_kind, claim.snapshot, Outcome.CODE_REMOVED, None, None,
        "The claimed code is no longer in the target. Whether the issue was real is not decided.",
        None, None, None, (), (), None, None, None, None, evidence, False,
        removal_dependencies(claim, evidence), DecisionBasis.FRESH, FIRST_DECISION, None, None, cost)
