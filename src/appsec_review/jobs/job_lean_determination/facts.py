"""Proves what the component's own code has to keep, before any claim that rests on it is decided.

Every statement is proved once in a run, also when several claims or components need it. A statement
that only already hopeless claims need is recorded and not attempted.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
import hashlib
import time
from typing import Protocol

from appsec_review.lean.asking import printable
from appsec_review.lean.determination.acceptance import refutation_obstacles
from appsec_review.lean.determination.checker import ProofCheck
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.counterexample import FactInputs
from appsec_review.lean.determination.dependencies import DecisionState, Grounds
from appsec_review.lean.determination.facts import FactProof, FactStatement, index_facts
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import SatisfiabilityCheck
from appsec_review.lean.determination.rounds import RoundItem, total_cost
from appsec_review.lean.determination.upkeep import UpkeepItem
from appsec_review.lean.determination.vocabulary import Disposition, ItemKind, UndecidedReason
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .decide import Store, common_folder, not_modeled
from .inputs import EarlierRound, Ground, Inputs, connected
from .measure import Meter, Preparation
from .proving import Attempt, KnownProof
from .records import FactRow, LeanUse, Step, StepKind, StepResult

_NOTHING = Cost(cost_microusd=0)


class FactTools(Protocol):
    def open_search(self) -> None: ...
    def open_checker(self) -> None: ...
    def allowed_input(self, statement: FactStatement) -> FactInputs: ...
    def fact_proof(self, statement: FactStatement, done: ProofCheck, satisfiability: SatisfiabilityCheck | None,
                   settings_sha256: str, cost: Cost) -> FactProof: ...


class FactSearch(Protocol):
    def __call__(self, ground: Ground, statement: FactStatement, known: Sequence[KnownProof], folder: str,
                 deadline: float) -> Attempt: ...


@dataclass
class Fact:
    """One statement about an object, for one component. ``record`` is what stands for it in the end.

    ``pointless`` says why no claim would gain anything from a proof. ``claims`` counts those that need it.
    """

    ground: Ground
    statement: FactStatement
    planned: UpkeepItem | None = None
    known: tuple[KnownProof, ...] = ()
    pointless: str | None = None
    claims: int = 0
    kept: bool = False
    first: Fact | None = None
    allowed: SatisfiabilityCheck | None = None
    steps: list[Step] = field(default_factory=list)
    record: FactProof | None = None

    @property
    def cost(self) -> Cost:
        return total_cost(self.steps) if self.steps else _NOTHING

    def end(self, detail: str, *, unfinished: bool) -> None:
        """Record that there is no proof."""
        self.record = FactProof(self.statement.ref, self.statement.fact, self.statement.function_id, self.allowed,
                                None, printable(detail), unfinished, self.ground.state.settings_sha256, self.cost)

    @property
    def row(self) -> FactRow:
        """What happened to it, for the round items. Work shared with another component is counted there."""
        previous = self.planned.previous if self.planned else None
        disposition = (Disposition.REUSED if self.kept else
                       Disposition.GENERATED if previous is None else Disposition.REGENERATED)
        reason = self.planned.reason if self.planned else "no earlier round has a proof of it"
        if self.first is not None and not self.kept:
            reason = f"the work was done once, for {self.first.ground.contract_id}: {reason}"
        item = RoundItem(ItemKind.FACT, self.statement.statement_id, disposition, printable(reason, 20_000),
                         () if self.kept or self.planned is None else self.planned.changes, None, None, previous,
                         self.record.ref, self.cost)
        return FactRow(self.ground.contract_id, self.statement.ref, self.record.ref,
                       self.record.problem(self.ground.state.checker, self.ground.state.proof_library_sha256), item,
                       sum((row.lean for row in self.steps), LeanUse()), tuple(self.steps))


@dataclass
class FactProver:
    """``tools`` has one entry for each component and ``deadline`` is a time of ``time.monotonic``."""

    inputs: Inputs
    tools: Mapping[str, FactTools]
    search: FactSearch
    store: Store
    meter: Meter
    prepare: Preparation
    workers: int
    deadline: float

    def prove(self) -> tuple[Inputs, tuple[Fact, ...]]:
        """The inputs with a record for every fact that a claim of this run needs."""
        facts = self._needed()
        same: dict[str, Fact] = {}
        for fact in sorted(facts, key=lambda row: (not row.kept, row.pointless is not None)):
            first = same.setdefault(fact.statement.ref.sha256, fact)
            fact.first = first if first is not fact else None
        with PublicationThreadPoolExecutor(max_workers=self.workers, thread_name_prefix="lean-fact") as pool:
            # Those that most claims wait for come first, in case the time runs out.
            for fact in sorted(facts, key=lambda row: -row.claims):
                if fact.record is None and fact.first is None and self._guarded(fact):
                    self.prepare(self.tools[fact.ground.contract_id].open_checker)
                    pool.submit(self._prove, fact)
        for fact in facts:
            if fact.record is None:
                fact.record = fact.first.record
        return replace(self.inputs, grounds=connected({
            name: _with_facts(ground, [row.record for row in facts if row.ground is ground])
            for name, ground in self.inputs.grounds.items()})), tuple(facts)

    def _needed(self) -> list[Fact]:
        """Every statement that a claim rests on, with what earlier rounds know of it.

        A claim about one component can need proofs about another, whose functions keep the same fact.
        """
        rows: dict[tuple[str, str], FactStatement] = {}
        useful: set[tuple[str, str]] = set()
        wanted: Counter[str] = Counter()
        why: dict[tuple[str, str], str] = {}
        for claim in self.inputs.claims.claims:
            statement = self.inputs.statements.get(claim.claim_id)
            if statement is None:
                continue
            state = self.inputs.grounds[statement.contract.id].state
            needs = {(name, row.statement.ref.sha256): row.statement
                     for name, part in state.facts_needed(statement.assumption_ids).items()
                     for row in part.needs if row.statement is not None}
            rows.update(needs)
            obstacle = other_obstacle(claim, statement, state) if needs else None
            if obstacle is None:
                useful.update(needs)
                wanted.update({row.ref.sha256 for row in needs.values()})
            else:
                why.update(dict.fromkeys(needs, obstacle))
        earlier = {row.contract_id: row for row in self.inputs.rounds if row.plan is not None}
        facts = []
        for key in sorted(rows, key=lambda name: (name[0], rows[name].statement_id)):
            fact = Fact(self.inputs.grounds[key[0]], rows[key], pointless=None if key in useful else why[key],
                        claims=wanted[key[1]])
            if key[0] in earlier:
                _look_back(fact, earlier[key[0]])
            facts.append(fact)
        return facts

    def _guarded(self, fact: Fact) -> bool:
        try:
            return self._examine(fact)
        except Exception as error:  # noqa: BLE001 - the other facts and claims are still wanted
            fact.end(f"The attempt could not be recorded: {type(error).__name__}: {error}", unfinished=True)
            return False

    def _examine(self, fact: Fact) -> bool:
        """Whether a proof is worth looking for. Otherwise the fact has its record already."""
        if fact.pointless is not None:
            fact.steps.append(_not_run(f"No claim would gain anything from a proof: {fact.pointless}"))
            fact.end(fact.steps[-1].detail, unfinished=True)
            return False
        if time.monotonic() > self.deadline:
            fact.steps.append(_not_run("The time for this job ended before this fact."))
            fact.end(fact.steps[-1].detail, unfinished=True)
            return False
        tools, folder = self.tools[fact.ground.contract_id], f"{fact_folder(fact)}/search"
        self.prepare(tools.open_search)
        found, step = self.meter.step(StepKind.COUNTEREXAMPLE, folder, lambda: tools.allowed_input(fact.statement),
                                      _read_inputs)
        fact.steps.append(step)
        if found is None or found.reason is not None:
            fact.end(step.detail, unfinished=found is None or not not_modeled(found.reason))
            return False
        if found.files:
            self.store.files(folder, common_folder(found.files), found.files)
        fact.allowed = found.satisfiability
        if found.failing is not None or found.satisfiability is None or not found.satisfiability.satisfiable:
            fact.end(step.detail, unfinished=False)
            return False
        return True

    def _prove(self, fact: Fact) -> None:
        try:
            attempt = self.search(fact.ground, fact.statement, fact.known, f"{fact_folder(fact)}/proof", self.deadline)
            fact.steps.extend(attempt.steps)
            last = attempt.steps[-1]
            if attempt.evidence is not None:
                fact.record = self.tools[fact.ground.contract_id].fact_proof(
                    fact.statement, attempt.checked, fact.allowed, fact.ground.state.settings_sha256, fact.cost)
            else:
                fact.end(last.detail, unfinished=last.result in (StepResult.FAILED, StepResult.NOT_RUN))
        except Exception as error:  # noqa: BLE001 - the other facts and claims are still wanted
            fact.end(f"The attempt could not be recorded: {type(error).__name__}: {error}", unfinished=True)


def other_obstacle(claim: Claim, statement: FrozenProposition, state: DecisionState) -> str | None:
    """What rules out a refutation of this claim even when every fact that can be stated is proved."""
    ground, obstacles = Grounds.of(statement, state), refutation_obstacles(claim, statement, state)
    parts = (ground, *(row.ground for row in ground.parts))
    unproved = [row.problem for part in parts for row in part.facts if row.problem is not None]
    facts = [row for row in obstacles if row.reason is UndecidedReason.INTERNAL_FACT_NOT_PROVED]
    found = next((row.text for row in obstacles if row.reason is not UndecidedReason.INTERNAL_FACT_NOT_PROVED), None)
    if found is None:
        found = next((row.problem for part in parts for row in part.needs if row.statement is None), None)
    if found is None and len(facts) > len(unproved):
        found = next((row.text for row in facts if not row.text.endswith(tuple(unproved))), facts[-1].text)
    return found


def fact_folder(fact: Fact) -> str:
    return f"{fact.ground.folder}/facts/{hashlib.sha256(fact.statement.statement_id.encode()).hexdigest()[:16]}"


def _with_facts(ground: Ground, records: Iterable[FactProof]) -> Ground:
    state = ground.state
    return replace(ground, state=replace(
        state, facts=index_facts(records, state.checker, state.proof_library_sha256)))


def _look_back(fact: Fact, earlier: EarlierRound) -> None:
    """Take over the record that still holds, or the proof that is worth trying again."""
    fact.planned = earlier.plan.item(ItemKind.FACT, fact.statement.statement_id)
    fact.record = next((row for row in earlier.plan.facts if row.statement == fact.statement.ref), None)
    fact.kept = fact.record is not None
    if fact.planned is None or fact.kept:
        return
    before = next((row for row in earlier.bundle.fact_proofs if row.ref == fact.planned.previous), None)
    if before is not None and before.proof is not None:
        proved = next((row for row in earlier.bundle.fact_statements if row.ref == before.statement), None)
        known = KnownProof.of(before.proof, earlier.bundle.sources, proved and proved.statement_sha256)
        fact.known = (known,) if known is not None else ()


def _not_run(text: str) -> Step:
    return Step(StepKind.PROOF, StepResult.NOT_RUN, printable(text), _NOTHING, LeanUse())


def _read_inputs(found: FactInputs) -> tuple[StepResult, str]:
    if found.reason is not None:
        return StepResult.FAILED, f"The statement could not be tried on inputs: {found.reason}"
    if found.failing is not None:
        return StepResult.FOUND, f"The code does not keep the fact. {found.failing}"
    if found.satisfiability is None or not found.satisfiability.satisfiable:
        return StepResult.NOT_FOUND, "No input was found that the statement allows, so a proof would say nothing."
    return StepResult.NOT_FOUND, "Some inputs are allowed, and the statement is true for all of them that were tried."


