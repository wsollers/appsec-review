"""One finished round, saved so that a later round can reuse its work or look at it again.

A bundle is a run output. It holds the details of findings, so it is never committed.

Every file is named by its SHA-256 and listed in ``bundle.json``, so a changed, missing or extra
file is refused. The digest of ``bundle.json`` identifies the bundle and has to be kept somewhere
else, because whoever can edit a bundle can also rewrite its list.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
import hashlib
import json
from pathlib import Path
from typing import Any, ClassVar, Generic, Protocol, Self, TypeVar

from appsec_review.storage.atomic import atomic_bytes, canonical_json

from ._fields import Document, Fields, LargeDocument, optional_field, unique_by
from .acceptance import check_complete, check_removal
from .claims import Claim, ClaimSet
from .component import ComponentContract
from .description_tests import (
    ComparedPart,
    DescriptionRecord,
    index_tests,
    still_counting,
)
from .disagreements import Clearance, ModeledPart, clearances
from .facts import FactProof, FactStatement
from .identity import DocumentRef, read_ref
from .inventory import CallGraph, SnapshotInventory
from .model import DescriptionTests, FunctionCorrespondence, ModelDisagreement, ModelManifest, check_manifest
from .proposition import FrozenProposition
from .result import DeterminationResult, EarlierDecision
from .reuse import check_basis, check_reversal
from .rounds import ClaimMove, MaintenanceRound, check_round
from .statement_check import StatementCheck
from .tracing import functions_at
from .vocabulary import CheckSubject, ClaimGap, Outcome

ROUND_BUNDLE_SCHEMA = "appsec-review/lean-round-bundle/1"
INDEX_NAME = "bundle.json"

DECIDED = frozenset({Outcome.CONFIRMED, Outcome.REFUTED})
_LIMIT = 1_000_000


class _Record(Protocol):
    SCHEMA: ClassVar[str]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> Self: ...

    @property
    def ref(self) -> DocumentRef: ...

    def to_dict(self) -> dict[str, Any]: ...


R = TypeVar("R", bound=_Record)


class SavedPart(Protocol):
    """The part of a saved run that has a claim: the round of one contract, or the uncovered claims.

    ``contract_id`` is null for claims that no saved round covers, and then ``inventories`` has the
    inventory of every build profile. A round has only the one it was made from.
    """

    @property
    def round_id(self) -> str: ...
    @property
    def contract_id(self) -> str | None: ...
    @property
    def inventories(self) -> tuple[SnapshotInventory, ...]: ...
    @property
    def moves(self) -> tuple[ClaimMove, ...]: ...
    @property
    def claims(self) -> ClaimSet: ...
    @property
    def correspondences(self) -> tuple[FunctionCorrespondence, ...]: ...
    @property
    def propositions(self) -> tuple[FrozenProposition, ...]: ...
    @property
    def results(self) -> tuple[DeterminationResult, ...]: ...
    @property
    def statement_checks(self) -> tuple[StatementCheck, ...]: ...
    @property
    def fact_statements(self) -> tuple[FactStatement, ...]: ...
    @property
    def fact_proofs(self) -> tuple[FactProof, ...]: ...
    @property
    def history(self) -> tuple[ClaimHistory, ...]: ...
    @property
    def kept_inventories(self) -> tuple[SnapshotInventory, ...]: ...
    @property
    def kept_correspondences(self) -> tuple[FunctionCorrespondence, ...]: ...
    @property
    def kept_results(self) -> tuple[DeterminationResult, ...]: ...
    @property
    def sources(self) -> Mapping[str, bytes]: ...


P = TypeVar("P", bound=SavedPart)


@dataclass(frozen=True, slots=True)
class ClaimHistory:
    """What later rounds still need about a claim whose code or decision is gone for now.

    ``inventory`` is the last one that had the claimed code, kept while the current one does not.
    ``decision`` is the last one that confirmed or refuted the claim, kept while it is undecided.
    """

    claim_id: str
    inventory: DocumentRef | None
    decision: EarlierDecision | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ClaimHistory:
        read = Fields(raw, where)
        result = cls(read.identifier("claim_id"), read.optional("inventory", lambda name: read_ref(read, name)),
                     read.optional("decision", lambda name: EarlierDecision.from_mapping(
                         read.take(name), f"{where}.{name}")))
        read.done()
        if result.inventory is None and result.decision is None:
            raise ValueError(f"{where} keeps nothing")
        return result


@dataclass(frozen=True, slots=True)
class BundleIndex(Document):
    """The list of files in a saved bundle, by the ID and digest of each record."""

    SCHEMA: ClassVar[str] = ROUND_BUNDLE_SCHEMA

    round_id: str
    record: DocumentRef
    contract: DocumentRef
    inventory: DocumentRef
    manifest: DocumentRef
    claims: DocumentRef
    correspondences: tuple[DocumentRef, ...]
    propositions: tuple[DocumentRef, ...]
    results: tuple[DocumentRef, ...]
    statement_checks: tuple[DocumentRef, ...]
    fact_statements: tuple[DocumentRef, ...]
    fact_proofs: tuple[DocumentRef, ...]
    history: tuple[ClaimHistory, ...]
    kept_inventories: tuple[DocumentRef, ...]
    kept_correspondences: tuple[DocumentRef, ...]
    kept_results: tuple[DocumentRef, ...]
    sources: tuple[str, ...]
    description_tests: tuple[DocumentRef, ...] = optional_field(())
    kept_description_tests: tuple[DocumentRef, ...] = optional_field(())
    disagreements: tuple[DocumentRef, ...] = optional_field(())
    kept_disagreements: tuple[DocumentRef, ...] = optional_field(())
    clearances: tuple[Clearance, ...] = optional_field(())
    kept_clearances: tuple[Clearance, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> BundleIndex:
        read = Fields(raw, "bundle")
        read.schema(cls.SCHEMA)

        def refs(name: str) -> tuple[DocumentRef, ...]:
            return read.items(name, DocumentRef.from_mapping, limit=_LIMIT)

        def cleared(name: str) -> tuple[Clearance, ...]:
            return read.items(name, Clearance.from_mapping, limit=_LIMIT)

        result = cls(
            read.identifier("round_id"), *(read_ref(read, name) for name in (
                "record", "contract", "inventory", "manifest", "claims")),
            refs("correspondences"), refs("propositions"), refs("results"), refs("statement_checks"),
            refs("fact_statements"), refs("fact_proofs"),
            read.items("history", ClaimHistory.from_mapping, limit=_LIMIT), refs("kept_inventories"),
            refs("kept_correspondences"), refs("kept_results"), read.scalars("sources", "sha256", limit=_LIMIT),
            read.optional("description_tests", refs) or (),
            read.optional("kept_description_tests", refs) or (),
            read.optional("disagreements", refs) or (), read.optional("kept_disagreements", refs) or (),
            read.optional("clearances", cleared) or (), read.optional("kept_clearances", cleared) or (),
        )
        read.done()
        unique_by(result.history, lambda row: row.claim_id, "bundle.history")
        return result

    @property
    def documents(self) -> tuple[DocumentRef, ...]:
        return (self.record, self.contract, self.inventory, self.manifest, self.claims, *self.correspondences,
                *self.propositions, *self.results, *self.statement_checks, *self.fact_statements, *self.fact_proofs,
                *self.kept_inventories, *self.kept_correspondences, *self.kept_results, *self.description_tests,
                *self.kept_description_tests, *self.disagreements, *self.kept_disagreements)


@dataclass(frozen=True, slots=True)
class RoundBundle:
    """Everything a later round needs from this one.

    ``propositions`` includes older ones that a carried decision still names. ``statement_checks``
    has every answer ever given, oldest first, so a refused statement is not simply asked again.
    ``fact_proofs`` includes older ones that the decisions in ``kept_results`` name. The
    ``kept_`` records belong to earlier rounds and are named by ``history``. ``sources`` holds proof
    source by digest; without it an earlier proof cannot be run again. ``description_tests`` has those
    that count for this round, also when they were run in an earlier one. ``kept_description_tests`` has
    older ones, of any contract, whose contradiction still counts, also if no function here uses the description.
    ``disagreements`` are what this round saw of wrong models of this contract, and ``kept_disagreements``
    all older ones of any contract. Whether one still counts depends on the comparisons of the round that
    asks, because an input that agrees with one model says nothing about the next.
    ``clearances`` are the agreements of this round's comparisons that later rounds may still need, because
    the code was as recorded, and ``kept_clearances`` those of earlier rounds and of any contract.
    """

    record: MaintenanceRound
    contract: ComponentContract
    inventory: SnapshotInventory
    manifest: ModelManifest
    claims: ClaimSet
    correspondences: tuple[FunctionCorrespondence, ...]
    propositions: tuple[FrozenProposition, ...]
    results: tuple[DeterminationResult, ...]
    statement_checks: tuple[StatementCheck, ...] = ()
    fact_statements: tuple[FactStatement, ...] = ()
    fact_proofs: tuple[FactProof, ...] = ()
    history: tuple[ClaimHistory, ...] = ()
    kept_inventories: tuple[SnapshotInventory, ...] = ()
    kept_correspondences: tuple[FunctionCorrespondence, ...] = ()
    kept_results: tuple[DeterminationResult, ...] = ()
    sources: Mapping[str, bytes] = field(default_factory=dict)
    description_tests: tuple[DescriptionTests, ...] = ()
    kept_description_tests: tuple[DescriptionTests, ...] = ()
    disagreements: tuple[ModelDisagreement, ...] = ()
    kept_disagreements: tuple[ModelDisagreement, ...] = ()
    clearances: tuple[Clearance, ...] = ()
    kept_clearances: tuple[Clearance, ...] = ()

    @property
    def round_id(self) -> str:
        return self.record.round_id

    @property
    def contract_id(self) -> str:
        return self.contract.contract_id

    @property
    def inventories(self) -> tuple[SnapshotInventory, ...]:
        return (self.inventory,)

    @property
    def moves(self) -> tuple[ClaimMove, ...]:
        return self.record.moves

    @property
    def index(self) -> BundleIndex:
        return BundleIndex(
            self.record.round_id, self.record.ref, self.contract.ref, self.inventory.ref, self.manifest.ref,
            self.claims.ref, refs_of(self.correspondences), refs_of(self.propositions), refs_of(self.results),
            refs_of(self.statement_checks), refs_of(self.fact_statements), refs_of(self.fact_proofs), self.history,
            refs_of(self.kept_inventories),
            refs_of(self.kept_correspondences), refs_of(self.kept_results), tuple(sorted(self.sources)),
            refs_of(self.description_tests), refs_of(self.kept_description_tests), refs_of(self.disagreements),
            refs_of(self.kept_disagreements), self.clearances, self.kept_clearances)

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.record.round_id, self.index)


def refs_of(rows: Iterable[_Record]) -> tuple[DocumentRef, ...]:
    return tuple(row.ref for row in rows)


def by_ref(*groups: Iterable[R]) -> dict[DocumentRef, R]:
    """The records by their references. A record that several groups share appears once."""
    return {row.ref: row for rows in groups for row in rows}


def has_code(claim: Claim, graph: CallGraph) -> bool:
    """Whether every place the claim names is compiled target code in this inventory."""
    return bool(claim.locations) and all(functions_at(place, graph) for place in claim.locations)


def is_located(claim: Claim, graph: CallGraph) -> bool:
    """Whether the claim is about this snapshot and its code is there."""
    return (claim.snapshot is not None and claim.snapshot.same_source(graph.inventory.snapshot)
            and ClaimGap.LOCATION_NOT_IN_SNAPSHOT not in claim.gaps and has_code(claim, graph))


def _link_problems(bundle: RoundBundle) -> Iterable[str]:
    record, inventory = bundle.record, bundle.inventory
    here = inventory.ref
    if record.inventory != here or bundle.manifest.inventory != here:
        yield "the round or the model was made from a different inventory"
    if record.claims != bundle.claims.ref:
        yield "the round is about a different claim set"
    if record.contract != bundle.contract.ref:
        yield "the round is about a different contract"
    if {record.target, bundle.claims.target} != {inventory.snapshot.target} or not all(
            row.same_source(inventory.snapshot) for row in (
                record.snapshot, bundle.contract.snapshot, bundle.manifest.snapshot)):
        yield "the records of the round are about different snapshots"
    yield from check_manifest(bundle.manifest, bundle.contract)
    # The ID stands for one description and one function, and either answer could hide a contradiction in the other.
    if len({row.tests_id for row in bundle.description_tests}) != len(bundle.description_tests):
        yield "a description was tested twice for the same function"
    if any(not row.contradictions or row.basis is None for row in bundle.kept_description_tests):
        yield "an earlier description test was kept that says nothing against a description"
    if {row.ref for row in bundle.description_tests} & {row.ref for row in bundle.kept_description_tests}:
        yield "a description test of this round was also kept as an earlier one"
    if any(row.contract_id != bundle.contract_id or row.model_sha256 not in {
            item.model_sha256 for item in bundle.manifest.functions if item.function_id == row.function_id}
            for row in bundle.disagreements):
        yield "this round disagreed with a model that it does not have"
    known = refs_of((*bundle.disagreements, *bundle.kept_disagreements))
    if len(set(known)) != len(known):
        yield "a disagreement about a model is there twice"
    if bundle.clearances and not set(bundle.clearances) <= set(_clearances(bundle)):
        yield "the comparisons of this round do not show that an earlier disagreement ended"
    if any(row.round_id == bundle.round_id or row.disagreement not in {ref.sha256 for ref in known}
           for row in bundle.kept_clearances):
        yield "an earlier end of a disagreement was kept without it"
    contract, model = bundle.contract.ref, bundle.manifest.ref
    for row in bundle.results:
        if row.contract not in (None, contract) or row.model not in (None, model):
            yield f"the decision for claim {row.claim.id} rests on a contract or model of another round"


def _result_problems(part: SavedPart) -> Iterable[str]:
    known, checks = by_ref(part.correspondences), by_ref(part.statement_checks)
    if len({row.function_id for row in part.correspondences}) != len(part.correspondences):
        yield "a function has several correspondence records"
    propositions, facts = by_ref(part.propositions), by_ref(part.fact_proofs)
    stated = by_ref(part.fact_statements)
    for proof in part.fact_proofs:
        if proof.statement not in stated:
            yield f"the statement of {proof.statement.id} is missing"
    for row in part.results:
        if row.proposition is not None and row.proposition not in propositions:
            yield f"the statement for claim {row.claim.id} is missing"
        if any(use.record is not None and use.record not in known for use in row.correspondence):
            yield f"a correspondence record for claim {row.claim.id} is missing"
        if any(use.record is not None and use.record not in checks for use in row.checks):
            yield f"a statement check for claim {row.claim.id} is missing"
        if any(use.proof is not None and use.proof not in facts for use in row.facts):
            yield f"the proof of a fact for claim {row.claim.id} is missing"


def _history_problems(part: SavedPart) -> Iterable[str]:
    claims = {row.claim_id: row for row in part.claims.claims}
    results = {row.claim.id: row for row in part.results}
    kept, propositions = by_ref(part.kept_results), by_ref(part.propositions)
    correspondences, checks = by_ref(part.kept_correspondences), by_ref(part.statement_checks)
    facts = by_ref(part.fact_proofs)
    graphs = {row.ref: CallGraph(row) for row in part.kept_inventories}
    located = {}
    for item in part.history:
        claim, result = claims.get(item.claim_id), results.get(item.claim_id)
        if claim is None or result is None:
            yield f"history is kept for unknown claim {item.claim_id}"
            continue
        if item.inventory is not None:
            graph = graphs.get(item.inventory)
            if graph is None or not has_code(claim, graph):
                yield f"the inventory that last had the code of claim {item.claim_id} is missing or lacks it"
            else:
                located[item.claim_id] = graph
        if item.decision is not None:
            earlier = kept.get(item.decision.result)
            if (earlier is None or earlier.outcome not in DECIDED or earlier.proposition not in propositions
                    or EarlierDecision.of(earlier, item.decision.round_id) != item.decision
                    or any(use.record not in correspondences for use in earlier.correspondence if use.record)
                    or any(use.record not in checks for use in earlier.checks if use.record)
                    or any(use.proof not in facts for use in earlier.facts if use.proof)):
                yield f"the last decision for claim {item.claim_id} is incomplete"
            if result.outcome in DECIDED:
                yield f"claim {item.claim_id} is decided and must not keep an older decision"
    removed = [row for row in part.results if row.outcome is Outcome.CODE_REMOVED and row.claim.id in claims]
    now = {row.ref: CallGraph(row) for row in part.inventories} if removed else {}
    for row in removed:
        graph = located.get(row.claim.id)
        current = now.get(row.removal.inventory) if row.removal else None
        if graph is None:
            yield f"the removal for claim {row.claim.id} lacks the inventory that last had its code"
        elif current is None:
            yield f"the removal for claim {row.claim.id} was judged on an inventory of another round"
        else:
            yield from check_removal(row, claims[row.claim.id], graph, current)


def part_problems(part: SavedPart) -> Iterable[str]:
    """Problems that would leave a later round without something this part says it has."""
    yield from check_complete(part.claims, part.results)
    yield from _result_problems(part)
    yield from _history_problems(part)
    for key, payload in sorted(part.sources.items()):
        if hashlib.sha256(payload).hexdigest() != key:
            yield f"source {key} does not have that digest"


def check_bundle(bundle: RoundBundle) -> tuple[str, ...]:
    """Problems that would leave a later round without something this bundle says it has.

    Whether each decision was allowed is checked when it is made, by ``check_determination``.
    Whether the claims it lacks are elsewhere is checked by ``run_record.check_run``.
    """
    return (*_link_problems(bundle), *part_problems(bundle))


def require(problems: Iterable[str], what: str) -> None:
    found = tuple(problems)
    if found:
        raise ValueError(f"{what}: " + "; ".join(found[:16]))


def follow_problems(current: SavedPart, previous: SavedPart | None,
                    elsewhere: Iterable[SavedPart] = ()) -> Iterable[str]:
    """What is wrong with how the decisions of one part refer to the earlier ones.

    ``previous`` is the same part in the previous run. ``elsewhere`` are the other parts of that run
    which claims moved here from. A claim that moved keeps its history but not its evidence.
    """
    parts = (*((previous,) if previous is not None else ()), *elsewhere)
    if len({row.contract_id for row in (current, *parts)}) != len(parts) + (previous is None):
        yield "each part of the previous run may be given once, and the same component only as the previous one"
    if any(row.round_id == current.round_id for row in parts):
        yield "the round has the ID of the previous one"
    owners = {row.ref: part for part in parts for row in part.results}
    results = by_ref(*(part.kept_results for part in parts), *(part.results for part in parts))
    history = {(part.round_id, row.claim_id): row for part in parts for row in part.history}
    for move in current.moves:
        part = owners.get(move.previous.result)
        if part is not None and (part.contract_id, part.round_id) != (move.from_contract, move.previous.round_id):
            yield f"the move of claim {move.claim_id} names another contract or round than its earlier decision"
    graph = None
    for row in current.results:
        part = owners.get(row.previous.result) if row.previous else None
        earlier = results.get(row.previous.result) if row.previous else None
        evidence = results.get(row.evidence_from.result) if row.evidence_from else None
        yield from (f"claim {row.claim.id}: {problem}" for problem in check_basis(row, earlier, evidence))
        if earlier is None or row.previous is None or part is None:
            continue
        if row.previous.round_id != part.round_id:
            yield f"claim {row.claim.id} names the wrong round for its previous decision"
        kept = history.get((part.round_id, earlier.claim.id))
        if row.evidence_from not in (None, row.previous, kept.decision if kept else None):
            yield f"claim {row.claim.id} uses evidence that is not its own last decision"
        last = results.get(kept.decision.result) if kept and kept.decision else None
        if row.outcome is Outcome.REFUTED:
            graph = graph or CallGraph(current.inventories[0])
            for old in {item.ref: item for item in (earlier, last) if item}.values():
                yield from (f"claim {row.claim.id}: {problem}" for problem in check_reversal(old, row, graph))


def _round_problems(current: RoundBundle, previous: RoundBundle | None,
                    elsewhere: tuple[SavedPart, ...]) -> Iterable[str]:
    record = current.record
    expected = (None, None) if previous is None else (previous.inventory.ref, previous.claims.ref)
    if (record.previous_inventory, record.previous_claims) != expected:
        yield "the round does not follow the previous bundle"
    if previous is not None:
        if record.previous_snapshot is None or not record.previous_snapshot.same_source(previous.inventory.snapshot):
            yield "the round names a different previous snapshot"
        if record.contract.id != previous.contract.contract_id:
            yield "the round is about a different component"
    yield from check_round(record, previous.results if previous else (), current.results,
                           [row for part in elsewhere for row in part.results])
    yield from follow_problems(current, previous, elsewhere)


def _kept_checks(part: SavedPart, moved: set[str], named: set[DocumentRef]) -> list[StatementCheck]:
    """The checks that a part takes over from another contract: those of the claims that moved here, those that
    a kept decision names, and every answer about an outside function, because it holds in every contract."""
    return [row for row in part.statement_checks if row.ref in named or row.subject is CheckSubject.OUTSIDE_ANSWER
            or row.claim is not None and row.claim.id in moved]


def _contradicted(current: RoundBundle, parts: Iterable[SavedPart],
                  compared: Iterable[DescriptionTests]) -> tuple[DescriptionTests, ...]:
    """The earlier tests that still speak against a description, also if nothing uses it in this round.

    A later round can use the same description again, in any contract, and only knows what this one kept.
    """
    return still_counting((row for part in parts for row in contradicting(part)),
                          (*current.description_tests, *compared))


def contradicting(part: SavedPart) -> tuple[DescriptionTests, ...]:
    """The tests with a contradiction that a saved part has. Claims that no contract covers have none."""
    return tuple(row for name in ("kept_description_tests", "description_tests")
                 for row in getattr(part, name, ()) if row.contradictions)


def recorded_tests(bundles: Iterable[RoundBundle]) -> dict[str, DescriptionRecord]:
    """What the recorded calls of a run say about each description. ``bundles`` has all contracts of the run."""
    rows = tuple(bundles)
    return index_tests(
        (ComparedPart(row.contract, row.manifest, {item.function_id: item for item in row.correspondences},
                      row.description_tests) for row in rows),
        (item for row in rows for item in row.kept_description_tests))


def disagreeing(part: SavedPart) -> tuple[ModelDisagreement, ...]:
    """What the rounds up to a saved part saw of wrong models. Claims that no contract covers have none."""
    return tuple(row for name in ("kept_disagreements", "disagreements") for row in getattr(part, name, ()))


def recorded_disagreements(bundles: Iterable[SavedPart]) -> tuple[ModelDisagreement, ...]:
    """Every one that the decisions of a run have to consider. ``bundles`` has all contracts of the run."""
    return tuple({row.ref: row for part in bundles for row in disagreeing(part)}.values())


def recorded_clearances(bundles: Iterable[SavedPart]) -> tuple[Clearance, ...]:
    """What the rounds up to these know of ended disagreements. ``bundles`` has all contracts of the run."""
    return tuple(dict.fromkeys(row for part in bundles for name in ("kept_clearances", "clearances")
                               for row in getattr(part, name, ())))


def _clearances(bundle: RoundBundle) -> tuple[Clearance, ...]:
    rows = [row for row in bundle.correspondences if row.tested is not None and row.tested.rechecked]
    if not rows or not bundle.kept_disagreements:
        return ()
    return clearances(bundle.kept_disagreements,
                      ModeledPart(bundle.manifest, CallGraph(bundle.inventory), rows), bundle.round_id)


def _with_clearances(bundle: RoundBundle, parts: Iterable[SavedPart]) -> RoundBundle:
    """With those of this round, unless an earlier one says the same."""
    kept = recorded_clearances(parts)
    said = {row.says for row in kept}
    return replace(bundle, kept_clearances=kept,
                   clearances=tuple(row for row in _clearances(bundle) if row.says not in said))


def keep_earlier(current: P, previous: SavedPart | None, elsewhere: Iterable[SavedPart] = ()) -> P:
    """``current`` with the older records that later rounds need, taken from the parts it follows.

    Those are the statements and proofs its decisions still name, and for each claim without code or
    without a decision, the last inventory and the last decision that had one.
    """
    others = tuple(elsewhere)
    parts = (*((previous,) if previous is not None else ()), *others)
    owners = {row.ref: part for part in parts for row in part.results}
    results = by_ref(*(part.kept_results for part in parts), *(part.results for part in parts))
    inventories = by_ref(*(part.kept_inventories for part in parts), *(part.inventories for part in parts),
                         current.inventories)
    earlier_history = {(part.round_id, row.claim_id): row for part in parts for row in part.history}
    earlier_claims = {(part.round_id, row.claim_id): row for part in parts for row in part.claims.claims}
    claims = {row.claim_id: row for row in current.claims.claims}
    graphs: dict[DocumentRef, CallGraph] = {}

    def places(claim: Claim, rows: Iterable[SnapshotInventory]) -> list[DocumentRef]:
        """The inventories that have the claimed code, in their order."""
        found = []
        for ref in refs_of(rows):
            if ref not in graphs:
                graphs[ref] = CallGraph(inventories[ref])
            if is_located(claim, graphs[ref]):
                found.append(ref)
        return found

    history = []
    for row in current.results:
        if row.previous is None:
            continue
        part, last, claim = owners[row.previous.result], results[row.previous.result], claims[row.claim.id]
        key = (part.round_id, last.claim.id)
        kept, followed = earlier_history.get(key), earlier_claims[key]
        inventory = None
        # A claim without code keeps its last locations. Different ones were not found by following it.
        if claim.locations == followed.locations and not places(claim, current.inventories):
            had = places(followed, part.inventories)
            named = row.removal.previous_inventory if row.removal else None
            inventory = named if named in had else had[0] if had else kept.inventory if kept else None
        decision = None
        if row.outcome not in DECIDED:
            decision = (EarlierDecision.of(last, part.round_id) if last.outcome in DECIDED
                        else kept.decision if kept else None)
        if inventory is not None or decision is not None:
            history.append(ClaimHistory(row.claim.id, inventory, decision))
    kept_results = {row.decision.result: results[row.decision.result] for row in history if row.decision}
    named = {row.proposition for row in (*current.results, *kept_results.values()) if row.proposition}
    records = {use.record for row in kept_results.values() for use in row.correspondence if use.record}
    checked = {use.record for row in kept_results.values() for use in row.checks if use.record}
    proved = {use.proof for row in kept_results.values() for use in row.facts if use.proof}
    facts = {key: row for key, row in by_ref(*(part.fact_proofs for part in parts)).items() if key in proved} | by_ref(
        current.fact_proofs)
    stated = by_ref(*(part.fact_statements for part in parts), current.fact_statements)
    proofs = {key for row in (*current.results, *kept_results.values(), *facts.values()) if row.proof
              for key in row.proof.source_sha256s}
    propositions = {key: row for key, row in by_ref(*(part.propositions for part in parts)).items() if key in named}
    moved = {part.round_id: {results[row.previous.result].claim.id for row in current.results
                             if row.previous and owners[row.previous.result] is part} for part in others}
    return replace(  # type: ignore[type-var]
        current, propositions=tuple((propositions | by_ref(current.propositions)).values()),
        statement_checks=tuple(by_ref(
            previous.statement_checks if previous is not None else (),
            *(_kept_checks(part, moved[part.round_id], checked) for part in others), current.statement_checks).values()),
        fact_statements=tuple(stated[key] for key in dict.fromkeys(row.statement for row in facts.values())
                              if key in stated),
        fact_proofs=tuple(facts.values()), history=tuple(history),
        kept_inventories=tuple(inventories[key] for key in dict.fromkeys(
            row.inventory for row in history if row.inventory)),
        kept_correspondences=tuple(row for key, row in by_ref(*(
            rows for part in parts for rows in (part.kept_correspondences, part.correspondences))).items()
            if key in records),
        kept_results=tuple(kept_results.values()),
        sources={**{key: payload for part in parts for key, payload in part.sources.items() if key in proofs},
                 **current.sources})


def complete_bundle(current: RoundBundle, previous: RoundBundle | None,
                    elsewhere: Iterable[SavedPart] = (),
                    compared: Iterable[DescriptionTests] = ()) -> RoundBundle:
    """Add what later rounds need from earlier ones, and refuse a round that lost or misused it.

    ``current`` holds what this round made. ``previous`` is the last round of the same contract and
    ``elsewhere`` the other parts of the previous run that claims came from, as its moves say.
    ``compared`` has the description tests that this round made for other contracts.
    """
    others = tuple(elsewhere)
    require(_round_problems(current, previous, others), "the round cannot follow the previous one")
    if previous is None and not others:
        done = replace(current, history=(), kept_inventories=(), kept_correspondences=(), kept_results=(),
                       kept_description_tests=(), kept_disagreements=(), clearances=(), kept_clearances=())
    else:
        parts = (*((previous,) if previous is not None else ()), *others)
        new = refs_of(current.disagreements)
        done = _with_clearances(replace(
            keep_earlier(current, previous, others),
            kept_description_tests=_contradicted(current, parts, compared),
            kept_disagreements=tuple(row for row in recorded_disagreements(parts) if row.ref not in new)), parts)
    require(check_bundle(done), "the round is not complete")
    return done


def _document_path(sha256: str) -> str:
    return f"documents/{sha256}.json"


def _source_path(sha256: str) -> str:
    return f"sources/{sha256}"


class FileList(Protocol):
    """The list of a saved directory, which is itself the file that names all others."""

    @property
    def documents(self) -> tuple[DocumentRef, ...]: ...
    @property
    def sources(self) -> tuple[str, ...]: ...
    def to_dict(self) -> dict[str, Any]: ...


L = TypeVar("L", bound=FileList)
# Large records that were read and checked, by the digest of their file. Each round of a run has a copy of the same
# inventory. Whoever reads several folders passes one of these, so that a copy is hashed but not parsed again.
Opened = dict[str, LargeDocument]


def write_files(directory: Path, name: str, index: FileList, documents: Iterable[_Record],
                sources: Mapping[str, bytes]) -> None:
    """Write records and their list ``name`` to a new or empty directory."""
    root = Path(directory)
    if root.is_symlink() or root.exists() and (not root.is_dir() or any(root.iterdir())):
        raise ValueError(f"{root} is not an empty directory")
    for sha256, row in {row.ref.sha256: row for row in documents}.items():
        atomic_bytes(root / _document_path(sha256), canonical_json(row.to_dict()))
    for key, payload in sources.items():
        atomic_bytes(root / _source_path(key), payload)
    # The list is written last, so an interrupted save leaves nothing that can be loaded.
    atomic_bytes(root / name, canonical_json(index.to_dict()))


def save_bundle(directory: Path, bundle: RoundBundle, opened: Opened | None = None) -> DocumentRef:
    """Write a bundle to a new or empty directory, read it back, and return its reference."""
    require(check_bundle(bundle), "the bundle cannot be saved")
    write_files(directory, INDEX_NAME, bundle.index, (
        bundle.record, bundle.contract, bundle.inventory, bundle.manifest, bundle.claims, *bundle.correspondences,
        *bundle.propositions, *bundle.results, *bundle.statement_checks, *bundle.fact_statements,
        *bundle.fact_proofs, *bundle.kept_inventories, *bundle.kept_correspondences, *bundle.kept_results,
        *bundle.description_tests, *bundle.kept_description_tests, *bundle.disagreements, *bundle.kept_disagreements),
        bundle.sources)
    ref = bundle.ref
    load_bundle(directory, ref.sha256, opened)
    return ref


def _files(root: Path) -> dict[str, Path]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"{root} is not a bundle directory")
    found = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError(f"bundle entry {path.relative_to(root).as_posix()} is not a regular file")
        if path.is_file():
            found[path.relative_to(root).as_posix()] = path
    return found


def _read(files: Mapping[str, Path], name: str, sha256: str) -> bytes:
    if name not in files:
        raise ValueError(f"bundle file {name} is missing")
    payload = files[name].read_bytes()
    if hashlib.sha256(payload).hexdigest() != sha256:
        raise ValueError(f"bundle file {name} was changed")
    return payload


@dataclass(frozen=True, slots=True)
class SavedFiles(Generic[L]):
    """A saved directory and its checked list. A record is opened and checked when it is asked for."""

    files: Mapping[str, Path]
    index: L
    opened: Opened
    loaded: dict[DocumentRef, _Record] = field(default_factory=dict)

    def one(self, kind: type[R], ref: DocumentRef) -> R:
        if ref not in self.loaded:
            # Every copy is read and compared with its digest, also if the record is known from another folder.
            payload = _read(self.files, _document_path(ref.sha256), ref.sha256)
            self.loaded[ref] = self.opened.get(ref.sha256) or kind.from_mapping(json.loads(payload))
        row = self.loaded[ref]
        if not isinstance(row, kind) or row.ref != ref:
            raise ValueError(f"bundle record {ref.id} is not what its list says")
        if isinstance(row, LargeDocument):
            self.opened[ref.sha256] = row
        return row

    def many(self, kind: type[R], refs: tuple[DocumentRef, ...]) -> tuple[R, ...]:
        return tuple(self.one(kind, ref) for ref in refs)

    @property
    def sources(self) -> dict[str, bytes]:
        return {key: _read(self.files, _source_path(key), key) for key in self.index.sources}


def open_files(directory: Path, name: str, read: Callable[[Mapping[str, Any]], L],
               expected_sha256: str, opened: Opened | None = None) -> SavedFiles[L]:
    """Check the list ``name`` of a saved directory, and that nothing else is in there.

    ``directory`` may also be the path of the list itself, because a setting gives the digest of that file.
    """
    directory = Path(directory)
    files = _files(directory.parent if directory.name == name else directory)
    index = read(json.loads(_read(files, name, expected_sha256)))
    listed = {name, *(_document_path(row.sha256) for row in index.documents),
              *(_source_path(key) for key in index.sources)}
    extra = sorted(files.keys() - listed)
    if extra:
        raise ValueError(f"bundle has {len(extra)} files that are not listed, such as {extra[0]}")
    return SavedFiles(files, index, {} if opened is None else opened)


def load_bundle(directory: Path, expected_sha256: str, opened: Opened | None = None) -> RoundBundle:
    """Read a bundle whose reference is already known, refusing it if anything is not as it was saved."""
    saved = open_files(directory, INDEX_NAME, BundleIndex.from_mapping, expected_sha256, opened)
    index, one, many = saved.index, saved.one, saved.many
    bundle = RoundBundle(
        one(MaintenanceRound, index.record), one(ComponentContract, index.contract),
        one(SnapshotInventory, index.inventory), one(ModelManifest, index.manifest), one(ClaimSet, index.claims),
        many(FunctionCorrespondence, index.correspondences), many(FrozenProposition, index.propositions),
        many(DeterminationResult, index.results), many(StatementCheck, index.statement_checks),
        many(FactStatement, index.fact_statements), many(FactProof, index.fact_proofs), index.history,
        many(SnapshotInventory, index.kept_inventories),
        many(FunctionCorrespondence, index.kept_correspondences), many(DeterminationResult, index.kept_results),
        saved.sources, many(DescriptionTests, index.description_tests),
        many(DescriptionTests, index.kept_description_tests), many(ModelDisagreement, index.disagreements),
        many(ModelDisagreement, index.kept_disagreements), index.clearances, index.kept_clearances)
    if bundle.ref != DocumentRef(index.round_id, expected_sha256):
        raise ValueError("bundle list is not in the form it was saved in")
    require(check_bundle(bundle), "the bundle is not consistent")
    return bundle


@dataclass(frozen=True, slots=True)
class CorrespondencePart:
    """What a bundle says about how well each model matches its code, and nothing about any claim.

    ``description_tests`` belong to ``correspondences`` only. Those of a record in ``kept_correspondences``
    are not saved, so their absence does not mean that no call contradicted a description.
    ``disagreements`` are inputs, of any contract, on which a model was seen to be wrong. ``to_run_again``
    says which of them a new comparison has to run, and ``TestedEvidence.rechecked`` what came of it.
    """

    round_id: str
    contract: ComponentContract
    inventory: SnapshotInventory
    correspondences: tuple[FunctionCorrespondence, ...]
    kept_correspondences: tuple[FunctionCorrespondence, ...]
    description_tests: tuple[DescriptionTests, ...] = ()
    disagreements: tuple[ModelDisagreement, ...] = ()


def load_correspondence_part(directory: Path, expected_sha256: str, opened: Opened | None = None) -> CorrespondencePart:
    """Read only the list of a bundle and the records returned here, checking the digest of each.

    Other files may be damaged or absent without this noticing. ``load_bundle`` checks the whole round.
    """
    saved = open_files(directory, INDEX_NAME, BundleIndex.from_mapping, expected_sha256, opened)
    index, many = saved.index, saved.many
    return CorrespondencePart(
        index.round_id, saved.one(ComponentContract, index.contract), saved.one(SnapshotInventory, index.inventory),
        many(FunctionCorrespondence, index.correspondences), many(FunctionCorrespondence, index.kept_correspondences),
        many(DescriptionTests, index.description_tests),
        many(ModelDisagreement, (*index.kept_disagreements, *index.disagreements)))
