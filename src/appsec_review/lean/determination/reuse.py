"""Relating a decision to the earlier one, and deciding when earlier work may be kept.

Nothing is reused because it looks similar. A decision is repeated only when every dependency it
recorded is measured again and equal; a dependency that cannot be measured counts as changed.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace

from .acceptance import check_determination, derived, result_id
from .claims import Claim, ClaimSet
from .dependencies import (
    DecisionState,
    DependencyChange,
    compare_dependencies,
    decision_dependencies,
)
from .facts import NOT_ATTEMPTED
from .identity import Cost
from .inventory import CallGraph
from .proposition import FrozenProposition
from .result import DeterminationResult, EarlierDecision, decision_basis
from .vocabulary import DecisionBasis, DependencyKind, Outcome, UndecidedReason

# Reasons that say the work on a claim was not finished, and nothing about the code. Such a claim is always
# decided again, and a run that has one is not complete.
UNFINISHED: Mapping[UndecidedReason, str] = {
    UndecidedReason.TOOL_FAILURE: "the earlier attempt failed",
    UndecidedReason.RESOURCE_LIMIT: "the earlier attempt was stopped by a limit before it was finished",
    UndecidedReason.WAITING_FOR_RECHECK: "the claim is still waiting to be checked again",
    UndecidedReason.NOT_REACHED: "the time of the earlier run ended before anyone looked for a proof",
}


def repeated_claims(*sets: ClaimSet) -> frozenset[str]:
    """Content digests shared by several claims of one set. Those claims cannot be told apart."""
    repeated: set[str] = set()
    for row in sets:
        counts = Counter(claim.content_sha256 for claim in row.claims)
        repeated |= {digest for digest, count in counts.items() if count > 1}
    return frozenset(repeated)


def earlier_claims(previous: ClaimSet, current: ClaimSet) -> dict[str, str]:
    """The earlier claim each current claim repeats, by ID, or else by content when that is unique."""
    known = {row.claim_id for row in previous.claims}
    repeated = repeated_claims(previous, current)
    pairs = {row.claim_id: row.claim_id for row in current.claims if row.claim_id in known}
    left = {row.content_sha256: row.claim_id for row in previous.claims if row.claim_id not in pairs}
    pairs.update({row.claim_id: left[row.content_sha256] for row in current.claims
                  if row.claim_id not in known and row.content_sha256 in left
                  and row.content_sha256 not in repeated})
    return pairs


def follow_on(result: DeterminationResult, previous: EarlierDecision | None, reason: str,
              evidence_from: EarlierDecision | None = None) -> DeterminationResult:
    """Record which decision this one follows. ``evidence_from`` names evidence that was run again."""
    basis = decision_basis(result.outcome, previous, reused=evidence_from is not None, ran_again=result.cost.ran)
    return replace(result, basis=basis, basis_reason=reason, previous=previous, evidence_from=evidence_from)


def _names(link: EarlierDecision, result: DeterminationResult) -> bool:
    return (link.result, link.outcome, link.snapshot) == (result.ref, result.outcome, result.snapshot)


def check_basis(result: DeterminationResult, previous: DeterminationResult | None,
                evidence_from: DeterminationResult | None = None) -> tuple[str, ...]:
    """Problems with what a result says about its history, given the earlier results themselves.

    When the evidence is older than the previous decision, the code was away in between. It may
    then be used only if every dependency is equal and it was run again.
    """
    problems = []
    for name, link, earlier in (("previous", result.previous, previous),
                                ("evidence_from", result.evidence_from, evidence_from)):
        if (link is None) != (earlier is None) or link is not None and earlier is not None and not _names(
                link, earlier):
            problems.append(f"{name} does not name the earlier result it was compared with")
    if evidence_from is None or problems:
        return tuple(problems)
    changes = compare_dependencies(evidence_from.depends_on, result.depends_on)
    carried = result.basis is DecisionBasis.CARRIED_OVER
    if changes and (carried or result.evidence_from != result.previous):
        problems.append(f"the evidence cannot be kept because {changes[0].kind.value} "
                        f"{changes[0].subject} is {changes[0].change.value}")
    if any(row.kind is DependencyKind.STATEMENT for row in changes):
        problems.append("the earlier evidence was for a different statement")
    before, after = evidence_from, result
    if carried and (before.proof, before.satisfiability, before.sensitivity, before.counterexample,
                    before.other_versions) != (
            after.proof, after.satisfiability, after.sensitivity, after.counterexample, after.other_versions):
        problems.append("a carried result must keep the earlier evidence exactly")
    if (before.proof and before.proof.modules) != (after.proof and after.proof.modules):
        problems.append("a different proof was used, so the decision was redone")
    if (before.counterexample and before.counterexample.inputs) != (
            after.counterexample and after.counterexample.inputs):
        problems.append("a different counterexample was used, so the decision was redone")
    return tuple(problems)


_CODE_AND_CALLERS = (DependencyKind.FUNCTION_CLOSURE, DependencyKind.DIRECT_CALLERS,
                     DependencyKind.TRANSITIVE_CALLERS)


def check_reversal(confirmed: DeterminationResult, result: DeterminationResult,
                   graph: CallGraph) -> tuple[str, ...]:
    """A confirmed issue may be refuted later only when its code, or what calls it, was seen to change."""
    if (confirmed.outcome, result.outcome) != (Outcome.CONFIRMED, Outcome.REFUTED):
        return ()
    for row in confirmed.depends_on:
        if row.kind in _CODE_AND_CALLERS and row.sha256 is not None and (
                row.subject not in graph.rows
                or graph.digest(row.kind, row.subject) not in (None, row.sha256)):
            return ()
    return ("an earlier round confirmed this in the same code, so it stays undecided with conflicting_evidence",)


@dataclass(frozen=True, slots=True)
class CarryDecision:
    """A repeated decision, or why the claim has to be decided again."""

    result: DeterminationResult | None
    reason: str
    changes: tuple[DependencyChange, ...] = ()


def count_undecided(results: Iterable[DeterminationResult]) -> dict[str, int]:
    """How many claims stayed undecided for each reason. A claim has one: the first that stood in the way."""
    counts = Counter(row.undecided_reason.value for row in results if row.undecided_reason is not None)
    return dict(sorted(counts.items()))


def carry_forward(previous: DeterminationResult, claim: Claim, proposition: FrozenProposition | None,
                  state: DecisionState, repeated: frozenset[str], round_id: str) -> CarryDecision:
    """Repeat an earlier decision only when everything it depended on is unchanged.

    The repeated decision passes the same acceptance check as a new one, against the current
    contract, model and correspondence. ``round_id`` is the round that produced ``previous``.
    """
    if previous.outcome is Outcome.CODE_REMOVED:
        return CarryDecision(None, "the code was away, so its evidence has to be run again")
    if previous.proposition is None or proposition is None:
        return CarryDecision(None, "the earlier result never reached a proposition")
    if previous.undecided_reason in UNFINISHED:
        return CarryDecision(None, UNFINISHED[previous.undecided_reason])
    if previous.undecided_reason is UndecidedReason.INTERNAL_FACT_NOT_PROVED and any(
            row.problem == NOT_ATTEMPTED for part in (previous, *previous.shared) for row in part.facts):
        return CarryDecision(None, "nobody tried to prove a fact that it needs")
    if claim.content_sha256 in repeated:
        return CarryDecision(None, "several claims are identical, so the earlier one cannot be identified")
    current = decision_dependencies(claim, proposition, state, previous.run_use, previous.outcome)
    changes = compare_dependencies(previous.depends_on, current)
    if changes:
        return CarryDecision(None, "something the decision depended on changed or is unknown", changes)
    if claim.snapshot is None or previous.snapshot is None:
        return CarryDecision(None, "the snapshot is unknown")
    earlier = EarlierDecision.of(previous, round_id)
    reason = f"all {len(current)} recorded dependencies are unchanged"
    carried = replace(
        previous, result_id=result_id(claim), claim=claim.ref, snapshot=claim.snapshot,
        contract=state.contract.ref, model=state.manifest.ref,
        **derived(claim, proposition, state, previous.outcome, previous.run_use),
        basis=DecisionBasis.CARRIED_OVER, basis_reason=reason, previous=earlier, evidence_from=earlier,
        cost=Cost())
    problems = check_determination(carried, claim, proposition, state)
    if problems:
        return CarryDecision(None, "the earlier decision no longer passes acceptance: " + "; ".join(problems))
    return CarryDecision(carried, reason)
