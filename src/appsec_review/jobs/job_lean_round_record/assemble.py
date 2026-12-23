"""Divide a finished run into one round for each contract and the claims that no contract covers.

Nothing is decided here. A claim that no job answered gets an undecided result with that reason, so
that it stays visible and the next run takes it up again.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace

from appsec_review.jobs.job_lean_proposition_freeze.inputs import EarlierRound
from appsec_review.jobs.job_lean_proposition_freeze.records import Route
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import RoundBundle, SavedPart, by_ref, complete_bundle
from appsec_review.lean.determination.changes import FunctionChange, diff_inventories
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.facts import FactProof, FactStatement
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.reuse import follow_on
from appsec_review.lean.determination.rounds import (
    ClaimMove,
    MaintenanceRound,
    RefutationCount,
    RoundItem,
    count_items,
    total_cost,
)
from appsec_review.lean.determination.run_record import (
    EarlierPart,
    SavedRun,
    UncoveredClaims,
    complete_uncovered,
    needed_moves,
    record_run,
)
from appsec_review.lean.determination.vocabulary import (
    Disposition,
    FunctionChangeKind,
    ItemKind,
    Outcome,
    UndecidedReason,
)
from appsec_review.storage.atomic import canonical_json_sha256

from .inputs import FREE, Component, Published

# The determination job may word a reason so that it tells how a search ended. No later agent may
# learn that, so a saved fact item only says what became of the record.
_FACT_REASONS = {
    Disposition.REUSED: "Nothing that the earlier record rests on changed.",
    Disposition.GENERATED: "There was no earlier record for this statement.",
    Disposition.REGENERATED: "Something that the earlier record rests on changed.",
    Disposition.INVALIDATED: "The earlier record no longer holds and has no successor.",
    Disposition.UNTRACEABLE: "The earlier record could not be matched to the current code.",
    Disposition.RETIRED: "Nothing needs this statement any more.",
}


@dataclass(frozen=True, slots=True)
class SavedDocuments:
    """What the job writes. ``previous`` are all parts of the run it continues."""

    run: SavedRun
    rounds: tuple[RoundBundle, ...]
    previous: tuple[SavedPart, ...]


def _short(prefix: str, *parts: str | None) -> str:
    """An identifier that is the same whenever the same run is saved again."""
    return f"{prefix}:{canonical_json_sha256(list(parts))[:32]}"


class _Assembly:
    def __init__(self, run_id: str, published: Published) -> None:
        self.run_id, self.made = run_id, published
        self.previous: tuple[SavedPart, ...] = tuple(row.bundle for row in published.earlier)
        self.claims = {row.claim_id: row for row in published.claims.claims}
        self.determined = {row.claim.id: row for row in published.determination.claims} if published.determination else {}
        self.frozen = {row.claim.id: row for row in published.freeze.claims} if published.freeze else {}
        self.contracts = {row.contract.ref: name for name, row in published.components.items()}
        self.graphs: dict[DocumentRef, CallGraph] = {}
        self.changes: dict[tuple[DocumentRef, DocumentRef], tuple[FunctionChange, ...]] = {}
        self.home: dict[str, str | None] = {}
        self.results: dict[str, DeterminationResult] = {}
        for claim in published.claims.claims:
            result = published.results.get(claim.claim_id) or published.unfrozen.get(claim.claim_id)
            home = self._home(claim, result)
            self.home[claim.claim_id] = home
            self.results[claim.claim_id] = result or self._unanswered(claim, home)
        self.stated = {row.claim.id: self._proposition_home(row) for row in published.propositions}

    def _before(self, claim: Claim, contract_id: str | None) -> EarlierRound | None:
        """The part of the previous run whose decision this claim continues, by the rule of the freeze job."""
        known = [row for row in self.made.earlier if row.decision(claim) is not None]
        return min(known, key=lambda row: (row.contract_id != contract_id, row.statement(claim) is None), default=None)

    def _home(self, claim: Claim, result: DeterminationResult | None) -> str | None:
        """The contract whose round has the claim, or null.

        A claim whose code is gone has no contract, but its history is in the round that had it. It
        stays there, unless its code was in another build than that contract's.
        """
        rows = (self.determined.get(claim.claim_id), self.frozen.get(claim.claim_id))
        named = [row.contract_id for row in rows if row is not None and row.contract_id is not None]
        if result is not None and result.contract is not None:
            named.append(result.contract.id)
        if named:
            return named[0] if named[0] in self.made.components else None
        if result is not None and result.outcome is not Outcome.CODE_REMOVED \
                and result.undecided_reason is not UndecidedReason.CODE_NOT_TRACEABLE:
            return None
        if result is not None and result.previous is not None:
            before = next((row.contract_id for row in self.made.earlier if row.round_id == result.previous.round_id), None)
        else:
            earlier = self._before(claim, None)
            before = earlier.contract_id if earlier else None
        component = self.made.components.get(before) if before is not None else None
        if component is None or result is not None and result.removal is not None \
                and result.removal.inventory != component.inventory.ref:
            return None
        return before

    def _unanswered(self, claim: Claim, home: str | None) -> DeterminationResult:
        before = self._before(claim, home)
        component = self.made.components.get(home) if home is not None else None
        if component is not None:
            contract, model = component.contract.ref, component.manifest.ref
            why = "A job of this run ended before it answered this claim."
        else:
            missing = next((row for row in self.made.without_round
                            if before is not None and row.contract.id == before.contract_id), None)
            contract, model = missing.contract if missing else None, None
            why = (f"Contract {missing.contract.id} got no model in this run: {missing.explanation}" if missing
                   else "The jobs of this run ended without an answer for this claim.")
        return follow_on(undecided(claim, UndecidedReason.TOOL_FAILURE, why, contract=contract, model=model, cost=FREE),
                         before.decision(claim) if before else None, why)

    # What each part gets.

    def _proposition_home(self, row: FrozenProposition) -> str:
        """The contract that uses the statement. A kept one still names the version it was written for."""
        name, frozen = self.contracts.get(row.contract), self.frozen.get(row.claim.id)
        if name is None and frozen is not None and frozen.route is Route.KEPT and frozen.record == row.ref:
            name = frozen.contract_id
        if name is None or self.home.get(row.claim.id) != name or self.claims[row.claim.id].ref != row.claim:
            raise ValueError(f"the statement for claim {row.claim.id} was made for contract {row.contract.id}, but the "
                             f"claim belongs to {self.home.get(row.claim.id) or 'no contract'}")
        return name

    def _freeze_items(self) -> dict[str | None, list[RoundItem]]:
        found: dict[str | None, list[RoundItem]] = {}
        if self.made.freeze is None:
            return found
        now = {row.ref: self.stated[row.claim.id] for row in self.made.propositions}
        old = {row.ref: part.contract_id for part in self.previous for row in part.propositions}
        for item in self.made.freeze.items:
            claim_id = item.subject.removeprefix("proposition:")
            if item.current in now:
                home = now[item.current]
            elif claim_id in self.home:
                home = self.home[claim_id]
            else:
                home = old.get(item.previous) if item.previous is not None else None
                home = home if home in self.made.components else None
            found.setdefault(home, []).append(item)
        return found

    def _decision(self, claim_id: str) -> RoundItem:
        row = self.determined.get(claim_id)
        return RoundItem.for_decision(self.results[claim_id], row.item.changes if row is not None else ())

    def _facts(self, name: str, results: Iterable[DeterminationResult],
               ) -> tuple[tuple[FactStatement, ...], tuple[FactProof, ...], tuple[RoundItem, ...]]:
        """The proofs about this contract's functions, including those only another contract needs."""
        wanted: dict[DocumentRef, None] = {}
        items = []
        for row in self.made.facts.facts if self.made.facts else ():
            if row.contract_id == name:
                wanted[row.proof] = None
                items.append(replace(row.item, reason=_FACT_REASONS[row.item.disposition]))
        named = dict.fromkeys(use.proof for row in results for use in row.facts if use.proof is not None)
        named |= dict.fromkeys(use.proof for row in self.results.values() for part in row.shared
                               if part.contract.id == name for use in part.facts if use.proof is not None)
        proofs, statements = dict(self.made.fact_proofs), dict(self.made.fact_statements)
        for old in self.previous:
            if old.contract_id == name:
                proofs = by_ref(old.fact_proofs) | proofs
                statements = by_ref(old.fact_statements) | statements
        if missing := [row.id for row in (*wanted, *named) if row not in proofs]:
            raise ValueError(f"the proof {missing[0]} of a fact is named for contract {name} but was not published")
        kept = tuple(proofs[row] for row in wanted | named)
        stated = dict.fromkeys(row.statement for row in kept)
        return tuple(statements[row] for row in stated if row in statements), kept, tuple(items)

    def _sources(self, results: Iterable[DeterminationResult], proofs: Iterable[FactProof]) -> dict[str, bytes]:
        named = {key for row in (*results, *proofs) if row.proof is not None for key in row.proof.source_sha256s}
        return {key: self.made.sources[key] for key in sorted(named) if key in self.made.sources}

    def _part(self, name: str | None) -> ClaimSet:
        whole = self.made.claims
        return whole.part(_short("part", whole.ref.sha256, name),
                          [row.claim_id for row in whole.claims if self.home[row.claim_id] == name])

    def _changes(self, old: SnapshotInventory, new: SnapshotInventory) -> tuple[FunctionChange, ...]:
        key = old.ref, new.ref
        if key not in self.changes:
            for ref, inventory in zip(key, (old, new), strict=True):
                if ref not in self.graphs:
                    self.graphs[ref] = CallGraph(inventory)
            self.changes[key] = tuple(row for row in diff_inventories(self.graphs[key[0]], self.graphs[key[1]])
                                      if row.in_target)
        return self.changes[key]

    def _bundle(self, name: str, component: Component, moves: tuple[ClaimMove, ...],
                items: Iterable[RoundItem]) -> RoundBundle:
        last = next((row for row in self.previous if row.contract_id == name), None)
        if last is not None and not isinstance(last, RoundBundle):
            raise TypeError(f"the previous part of contract {name} is not a round")
        claims = self._part(name)
        results = tuple(self.results[row.claim_id] for row in claims.claims)
        statements, proofs, fact_items = self._facts(name, results)
        every = (*component.items, *items, *fact_items, *(self._decision(row.claim_id) for row in claims.claims))
        changes = self._changes(last.inventory, component.inventory) if last else ()
        inventory = component.inventory
        record = MaintenanceRound(
            _short("round", self.run_id, name), inventory.snapshot.target, last.inventory.snapshot if last else None,
            inventory.snapshot, component.contract.ref, last.inventory.ref if last else None, inventory.ref,
            last.claims.ref if last else None, claims.ref, sum(row.change is FunctionChangeKind.UNCHANGED for row in changes),
            tuple(row for row in changes if row.change is not FunctionChangeKind.UNCHANGED), every, count_items(every),
            total_cost(every), RefutationCount.of(results), moves=moves)
        return complete_bundle(RoundBundle(
            record, component.contract, inventory, component.manifest, claims, component.correspondences,
            tuple(row for row in self.made.propositions if self.stated[row.claim.id] == name), results,
            statement_checks=component.checks, fact_statements=statements, fact_proofs=proofs,
            sources=self._sources(results, proofs), description_tests=component.description_tests,
            disagreements=tuple(row for row in self.made.disagreements if row.contract_id == name)),
            last, self._elsewhere(name),
            (row for other in self.made.components.values() for row in other.description_tests),
            (row for other in self.made.components.values() for row in other.correspondences))

    def _elsewhere(self, name: str | None) -> tuple[SavedPart, ...]:
        return tuple(row for row in self.previous if row.contract_id != name)

    def _uncovered(self, moves: tuple[ClaimMove, ...], items: Iterable[RoundItem]) -> UncoveredClaims:
        last = next((row for row in self.previous if row.contract_id is None), None)
        if last is not None and not isinstance(last, UncoveredClaims):
            raise TypeError("the previous uncovered claims are not that")
        claims = self._part(None)
        return complete_uncovered(UncoveredClaims(
            _short("round", self.run_id, None), self.made.inventories, claims,
            tuple(self.results[row.claim_id] for row in claims.claims),
            (*items, *(self._decision(row.claim_id) for row in claims.claims)), moves), last, self._elsewhere(None))

    def assemble(self) -> SavedDocuments:
        made = self.made
        divided: dict[str | None, list[DeterminationResult]] = {name: [] for name in (None, *made.components)}
        for claim_id, home in self.home.items():
            divided[home].append(self.results[claim_id])
        moves = needed_moves(divided, [EarlierPart(row.contract_id, row.round_id) for row in self.previous],
                             (*made.components, *(row.contract.id for row in made.without_round)))
        listed = {name: tuple(move for (holder, _), move in moves.items() if holder == name) for name in divided}
        items = self._freeze_items()
        rounds = tuple(self._bundle(name, made.components[name], listed[name], items.get(name, ()))
                       for name in sorted(made.components))
        uncovered = self._uncovered(listed[None], items.get(None, ()))
        run = record_run(self.run_id, made.inventories[0].snapshot, made.claims, rounds, uncovered, made.jobs,
                         made.without_round, self.previous, made.previous_run)
        return SavedDocuments(run, rounds, self.previous)


def assemble(run_id: str, published: Published) -> SavedDocuments:
    """The parts of this run, each completed with what later rounds need from the previous run."""
    if known := {row.kind for row in published.freeze.items} - {ItemKind.PROPOSITION} if published.freeze else set():
        raise ValueError(f"the freeze job recorded items of another kind: {', '.join(sorted(known))}")
    return _Assembly(run_id, published).assemble()
