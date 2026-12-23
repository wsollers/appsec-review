"""Builds small runs in which several contracts and the uncovered claims share one claim set."""
from __future__ import annotations

from dataclasses import dataclass, replace

from appsec_review.interchange import ProducerStatus
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import RoundBundle, SavedPart
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult, EarlierDecision
from appsec_review.lean.determination.reuse import follow_on
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.run_record import (
    ContractWithoutRound,
    EarlierPart,
    JobState,
    SavedRun,
    UncoveredClaims,
    check_followed_run,
    check_run,
    complete_uncovered,
    needed_moves,
    record_run,
)

from .examples import Target, claim_set, closed, finished

DONE = JobState("job_lean_determination", ProducerStatus.SUCCEEDED, (), (), Cost(wall_ms=7))


@dataclass(frozen=True)
class Run:
    saved: SavedRun
    bundles: tuple[RoundBundle, ...]

    @property
    def parts(self) -> tuple[SavedPart, ...]:
        return (*self.bundles, self.saved.uncovered)

    def part(self, contract_id: str | None) -> SavedPart:
        return next(row for row in self.parts if row.contract_id == contract_id)

    def bundle(self, contract_id: str) -> RoundBundle:
        return next(row for row in self.bundles if row.contract_id == contract_id)

    def problems(self, previous: Run | None = None) -> tuple[str, ...]:
        return (*check_run(self.saved, self.bundles),
                *check_followed_run(self.saved, self.bundles, previous.parts if previous else ()))

    def decision(self, claim_id: str) -> EarlierDecision:
        part, row = next((part, row) for part in self.parts for row in part.results if row.claim.id == claim_id)
        return EarlierDecision.of(row, part.round_id)


@dataclass(frozen=True)
class Decided:
    """What one contract's round decided. ``target`` is that contract's view of the snapshot."""

    target: Target
    results: tuple[DeterminationResult, ...] = ()
    propositions: tuple[FrozenProposition, ...] = ()
    ended: tuple[RoundItem, ...] = ()


def no_contract(row: Claim) -> DeterminationResult:
    return undecided(row, V.UndecidedReason.NO_COMPONENT_CONTRACT, "No contract covers its code.")


def after(result: DeterminationResult, previous: Run) -> DeterminationResult:
    """The result as the successor of the claim's decision in ``previous``, whichever part had it."""
    return follow_on(result, previous.decision(result.claim.id), "See the plan.", None)


def make_run(target: Target, claims: tuple[Claim, ...], decided: tuple[Decided, ...],
             loose: tuple[DeterminationResult, ...] = (), previous: Run | None = None, *,
             ended: tuple[RoundItem, ...] = (), without: tuple[ContractWithoutRound, ...] = (),
             jobs: tuple[JobState, ...] = (DONE,), list_moves: bool = True) -> Run:
    """A finished run. ``loose`` are the results of its uncovered claims."""
    whole = claim_set(target, *claims)
    known = {row.claim_id: row for row in claims}
    before = {row.contract_id: row for row in previous.parts} if previous else {}
    inventories = {row.graph.inventory.ref: row.graph.inventory for row in (target, *(item.target for item in decided))}
    uncovered = UncoveredClaims(
        f"round-{target.name}-uncovered", tuple(inventories.values()),
        closed(whole.part("claims-uncovered", [row.claim.id for row in loose])), loose,
        (*(RoundItem.for_decision(row) for row in loose), *ended))
    moves = needed_moves(
        {None: loose, **{row.target.component: row.results for row in decided}},
        [EarlierPart(row.contract_id, row.round_id) for row in before.values()],
        [*(row.target.component for row in decided), *(row.contract.id for row in without)])
    listed = {key: tuple(move for (holder, _), move in moves.items() if holder == key and list_moves)
              for key in (None, *(row.target.component for row in decided))}

    def elsewhere(key: str | None) -> tuple[SavedPart, ...]:
        return tuple(part for origin, part in before.items() if origin != key)

    bundles = []
    for row in decided:
        key = row.target.component
        last = before.get(key)
        assert last is None or isinstance(last, RoundBundle)
        bundles.append(finished(row.target, tuple(known[item.claim.id] for item in row.results), row.propositions,
                                row.results, last, row.ended, whole=whole, moves=listed[key], elsewhere=elsewhere(key)))
    last = before.get(None)
    assert last is None or isinstance(last, UncoveredClaims)
    uncovered = complete_uncovered(replace(uncovered, moves=listed[None]), last, elsewhere(None))
    saved = record_run(f"run-{target.name}", target.snapshot, whole, bundles, uncovered, jobs, without,
                       tuple(before.values()), previous.saved.ref if previous else None)
    closed(saved.record)
    return Run(saved, tuple(bundles))
