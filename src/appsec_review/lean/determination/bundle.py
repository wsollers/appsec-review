"""One finished round, saved so that a later round can reuse its work or look at it again.

A bundle is a run output. It holds the details of findings, so it is never committed.

Every file is named by its SHA-256 and listed in ``bundle.json``, so a changed, missing or extra
file is refused. The digest of ``bundle.json`` identifies the bundle and has to be kept somewhere
else, because whoever can edit a bundle can also rewrite its list.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
import hashlib
import json
from pathlib import Path
from typing import Any, ClassVar, Protocol, Self, TypeVar

from appsec_review.storage.atomic import atomic_bytes, canonical_json

from ._fields import Document, Fields, unique_by
from .acceptance import check_complete, check_removal
from .claims import Claim, ClaimSet
from .component import ComponentContract
from .facts import FactProof, FactStatement
from .identity import DocumentRef, read_ref
from .inventory import CallGraph, SnapshotInventory
from .model import FunctionCorrespondence, ModelManifest, check_manifest
from .proposition import FrozenProposition
from .result import DeterminationResult, EarlierDecision
from .reuse import check_basis, check_reversal
from .rounds import MaintenanceRound, check_round
from .statement_check import StatementCheck
from .tracing import functions_at
from .vocabulary import ClaimGap, Outcome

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

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> BundleIndex:
        read = Fields(raw, "bundle")
        read.schema(cls.SCHEMA)

        def refs(name: str) -> tuple[DocumentRef, ...]:
            return read.items(name, DocumentRef.from_mapping, limit=_LIMIT)

        result = cls(
            read.identifier("round_id"), *(read_ref(read, name) for name in (
                "record", "contract", "inventory", "manifest", "claims")),
            refs("correspondences"), refs("propositions"), refs("results"), refs("statement_checks"),
            refs("fact_statements"), refs("fact_proofs"),
            read.items("history", ClaimHistory.from_mapping, limit=_LIMIT), refs("kept_inventories"),
            refs("kept_correspondences"), refs("kept_results"), read.scalars("sources", "sha256", limit=_LIMIT),
        )
        read.done()
        unique_by(result.history, lambda row: row.claim_id, "bundle.history")
        return result

    @property
    def documents(self) -> tuple[DocumentRef, ...]:
        return (self.record, self.contract, self.inventory, self.manifest, self.claims, *self.correspondences,
                *self.propositions, *self.results, *self.statement_checks, *self.fact_statements, *self.fact_proofs,
                *self.kept_inventories, *self.kept_correspondences, *self.kept_results)


@dataclass(frozen=True, slots=True)
class RoundBundle:
    """Everything a later round needs from this one.

    ``propositions`` includes older ones that a carried decision still names. ``statement_checks``
    has every answer ever given, oldest first, so a refused statement is not simply asked again.
    ``fact_proofs`` includes older ones that the decisions in ``kept_results`` name. The
    ``kept_`` records belong to earlier rounds and are named by ``history``. ``sources`` holds proof
    source by digest; without it an earlier proof cannot be run again.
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

    @property
    def index(self) -> BundleIndex:
        return BundleIndex(
            self.record.round_id, self.record.ref, self.contract.ref, self.inventory.ref, self.manifest.ref,
            self.claims.ref, _refs(self.correspondences), _refs(self.propositions), _refs(self.results),
            _refs(self.statement_checks), _refs(self.fact_statements), _refs(self.fact_proofs), self.history,
            _refs(self.kept_inventories),
            _refs(self.kept_correspondences), _refs(self.kept_results), tuple(sorted(self.sources)))

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.record.round_id, self.index)


def _refs(rows: Iterable[_Record]) -> tuple[DocumentRef, ...]:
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
    yield from check_complete(bundle.claims, bundle.results)


def _result_problems(bundle: RoundBundle) -> Iterable[str]:
    contract, model = bundle.contract.ref, bundle.manifest.ref
    known, checks = by_ref(bundle.correspondences), by_ref(bundle.statement_checks)
    if len({row.function_id for row in bundle.correspondences}) != len(bundle.correspondences):
        yield "a function has several correspondence records"
    propositions, facts = by_ref(bundle.propositions), by_ref(bundle.fact_proofs)
    stated = by_ref(bundle.fact_statements)
    for proof in bundle.fact_proofs:
        if proof.statement not in stated:
            yield f"the statement of {proof.statement.id} is missing"
    for row in bundle.results:
        if row.contract not in (None, contract) or row.model not in (None, model):
            yield f"the decision for claim {row.claim.id} rests on a contract or model of another round"
        if row.proposition is not None and row.proposition not in propositions:
            yield f"the statement for claim {row.claim.id} is missing"
        if any(use.record is not None and use.record not in known for use in row.correspondence):
            yield f"a correspondence record for claim {row.claim.id} is missing"
        if any(use.record is not None and use.record not in checks for use in row.checks):
            yield f"a statement check for claim {row.claim.id} is missing"
        if any(use.proof is not None and use.proof not in facts for use in row.facts):
            yield f"the proof of a fact for claim {row.claim.id} is missing"


def _history_problems(bundle: RoundBundle) -> Iterable[str]:
    claims = {row.claim_id: row for row in bundle.claims.claims}
    results = {row.claim.id: row for row in bundle.results}
    kept, propositions = by_ref(bundle.kept_results), by_ref(bundle.propositions)
    correspondences, checks = by_ref(bundle.kept_correspondences), by_ref(bundle.statement_checks)
    facts = by_ref(bundle.fact_proofs)
    graphs = {row.ref: CallGraph(row) for row in bundle.kept_inventories}
    located = {}
    for item in bundle.history:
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
    removed = [row for row in bundle.results if row.outcome is Outcome.CODE_REMOVED and row.claim.id in claims]
    current = CallGraph(bundle.inventory) if removed else None
    for row in removed:
        graph = located.get(row.claim.id)
        if graph is None or current is None:
            yield f"the removal for claim {row.claim.id} lacks the inventory that last had its code"
        else:
            yield from check_removal(row, claims[row.claim.id], graph, current)


def check_bundle(bundle: RoundBundle) -> tuple[str, ...]:
    """Problems that would leave a later round without something this bundle says it has.

    Whether each decision was allowed is checked when it is made, by ``check_determination``.
    """
    problems = [*_link_problems(bundle), *_result_problems(bundle), *_history_problems(bundle)]
    problems.extend(f"source {key} does not have that digest" for key, payload in sorted(bundle.sources.items())
                    if hashlib.sha256(payload).hexdigest() != key)
    return tuple(problems)


def _require(problems: Iterable[str], what: str) -> None:
    found = tuple(problems)
    if found:
        raise ValueError(f"{what}: " + "; ".join(found[:16]))


def _follow_problems(current: RoundBundle, previous: RoundBundle | None) -> Iterable[str]:
    record = current.record
    expected = (None, None) if previous is None else (previous.inventory.ref, previous.claims.ref)
    if (record.previous_inventory, record.previous_claims) != expected:
        yield "the round does not follow the previous bundle"
    if previous is not None:
        if record.round_id == previous.record.round_id:
            yield "the round has the ID of the previous one"
        if record.previous_snapshot is None or not record.previous_snapshot.same_source(previous.inventory.snapshot):
            yield "the round names a different previous snapshot"
        if record.contract.id != previous.contract.contract_id:
            yield "the round is about a different component"
    yield from check_round(record, previous.results if previous else (), current.results)
    before = by_ref(previous.results, previous.kept_results) if previous else {}
    history = {row.claim_id: row for row in previous.history} if previous else {}
    graph = CallGraph(current.inventory)
    for row in current.results:
        earlier = before.get(row.previous.result) if row.previous else None
        evidence = before.get(row.evidence_from.result) if row.evidence_from else None
        yield from (f"claim {row.claim.id}: {problem}" for problem in check_basis(row, earlier, evidence))
        if earlier is None or row.previous is None or previous is None:
            continue
        if row.previous.round_id != previous.record.round_id:
            yield f"claim {row.claim.id} names the wrong round for its previous decision"
        kept = history.get(earlier.claim.id)
        if row.evidence_from not in (None, row.previous, kept.decision if kept else None):
            yield f"claim {row.claim.id} uses evidence that is not its own last decision"
        last = before.get(kept.decision.result) if kept and kept.decision else None
        for old in {item.ref: item for item in (earlier, last) if item}.values():
            yield from (f"claim {row.claim.id}: {problem}" for problem in check_reversal(old, row, graph))


def complete_bundle(current: RoundBundle, previous: RoundBundle | None) -> RoundBundle:
    """Add what later rounds need from earlier ones, and refuse a round that lost or misused it.

    ``current`` holds what this round made. The result also has the older statements and proofs its
    decisions still name, and for each claim without code or without a decision, the last ones.
    """
    _require(_follow_problems(current, previous), "the round cannot follow the previous one")
    if previous is None:
        done = replace(current, history=(), kept_inventories=(), kept_correspondences=(), kept_results=())
        _require(check_bundle(done), "the round is not complete")
        return done
    earlier_history = {row.claim_id: row for row in previous.history}
    earlier_claims = {row.claim_id: row for row in previous.claims.claims}
    claims = {row.claim_id: row for row in current.claims.claims}
    results = by_ref(previous.kept_results, previous.results)
    inventories = by_ref(previous.kept_inventories, (previous.inventory,))
    before, now, here = CallGraph(previous.inventory), CallGraph(current.inventory), previous.inventory.ref
    history = []
    for row in current.results:
        if row.previous is None:
            continue
        claim, last = claims[row.claim.id], results[row.previous.result]
        kept, followed = earlier_history.get(last.claim.id), earlier_claims[last.claim.id]
        inventory = None
        # A claim without code keeps its last locations. Different ones were not found by following it.
        if not is_located(claim, now) and claim.locations == followed.locations:
            inventory = here if is_located(followed, before) else kept.inventory if kept else None
        decision = None
        if row.outcome not in DECIDED:
            decision = (EarlierDecision.of(last, previous.record.round_id) if last.outcome in DECIDED
                        else kept.decision if kept else None)
        if inventory is not None or decision is not None:
            history.append(ClaimHistory(row.claim.id, inventory, decision))
    kept_results = {row.decision.result: results[row.decision.result] for row in history if row.decision}
    named = {row.proposition for row in (*current.results, *kept_results.values()) if row.proposition}
    records = {use.record for row in kept_results.values() for use in row.correspondence if use.record}
    proved = {use.proof for row in kept_results.values() for use in row.facts if use.proof}
    facts = {key: row for key, row in by_ref(previous.fact_proofs).items() if key in proved} | by_ref(
        current.fact_proofs)
    stated = by_ref(previous.fact_statements, current.fact_statements)
    proofs = {row.proof.proof_source_sha256
              for row in (*current.results, *kept_results.values(), *facts.values()) if row.proof}
    propositions = {key: row for key, row in by_ref(previous.propositions).items() if key in named}
    done = replace(
        current, propositions=tuple((propositions | by_ref(current.propositions)).values()),
        statement_checks=tuple(by_ref(previous.statement_checks, current.statement_checks).values()),
        fact_statements=tuple(stated[key] for key in dict.fromkeys(row.statement for row in facts.values())
                              if key in stated),
        fact_proofs=tuple(facts.values()), history=tuple(history),
        kept_inventories=tuple(inventories[key] for key in dict.fromkeys(
            row.inventory for row in history if row.inventory)),
        kept_correspondences=tuple(row for key, row in by_ref(
            previous.kept_correspondences, previous.correspondences).items() if key in records),
        kept_results=tuple(kept_results.values()),
        sources={**{key: payload for key, payload in previous.sources.items() if key in proofs},
                 **current.sources})
    _require(check_bundle(done), "the round is not complete")
    return done


def _document_path(sha256: str) -> str:
    return f"documents/{sha256}.json"


def _source_path(sha256: str) -> str:
    return f"sources/{sha256}"


def save_bundle(directory: Path, bundle: RoundBundle) -> DocumentRef:
    """Write a bundle to a new or empty directory, read it back, and return its reference."""
    root = Path(directory)
    if root.is_symlink() or root.exists() and (not root.is_dir() or any(root.iterdir())):
        raise ValueError(f"{root} is not an empty directory")
    _require(check_bundle(bundle), "the bundle cannot be saved")
    documents: tuple[_Record, ...] = (
        bundle.record, bundle.contract, bundle.inventory, bundle.manifest, bundle.claims, *bundle.correspondences,
        *bundle.propositions, *bundle.results, *bundle.statement_checks, *bundle.fact_statements,
        *bundle.fact_proofs, *bundle.kept_inventories, *bundle.kept_correspondences, *bundle.kept_results)
    for sha256, row in {row.ref.sha256: row for row in documents}.items():
        atomic_bytes(root / _document_path(sha256), canonical_json(row.to_dict()))
    for key, payload in bundle.sources.items():
        atomic_bytes(root / _source_path(key), payload)
    ref = bundle.ref
    # The list is written last, so an interrupted save leaves nothing that can be loaded.
    atomic_bytes(root / INDEX_NAME, canonical_json(bundle.index.to_dict()))
    load_bundle(root, ref.sha256)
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
class _Saved:
    """A bundle directory and its checked list. A record is opened and checked when it is asked for."""

    files: Mapping[str, Path]
    index: BundleIndex
    loaded: dict[DocumentRef, _Record] = field(default_factory=dict)

    def one(self, kind: type[R], ref: DocumentRef) -> R:
        if ref not in self.loaded:
            self.loaded[ref] = kind.from_mapping(
                json.loads(_read(self.files, _document_path(ref.sha256), ref.sha256)))
        row = self.loaded[ref]
        if not isinstance(row, kind) or row.ref != ref:
            raise ValueError(f"bundle record {ref.id} is not what its list says")
        return row

    def many(self, kind: type[R], refs: tuple[DocumentRef, ...]) -> tuple[R, ...]:
        return tuple(self.one(kind, ref) for ref in refs)


def _open(directory: Path, expected_sha256: str) -> _Saved:
    files = _files(Path(directory))
    index = BundleIndex.from_mapping(json.loads(_read(files, INDEX_NAME, expected_sha256)))
    listed = {INDEX_NAME, *(_document_path(row.sha256) for row in index.documents),
              *(_source_path(key) for key in index.sources)}
    extra = sorted(files.keys() - listed)
    if extra:
        raise ValueError(f"bundle has {len(extra)} files that are not listed, such as {extra[0]}")
    return _Saved(files, index)


def load_bundle(directory: Path, expected_sha256: str) -> RoundBundle:
    """Read a bundle whose reference is already known, refusing it if anything is not as it was saved."""
    saved = _open(directory, expected_sha256)
    index, one, many = saved.index, saved.one, saved.many
    bundle = RoundBundle(
        one(MaintenanceRound, index.record), one(ComponentContract, index.contract),
        one(SnapshotInventory, index.inventory), one(ModelManifest, index.manifest), one(ClaimSet, index.claims),
        many(FunctionCorrespondence, index.correspondences), many(FrozenProposition, index.propositions),
        many(DeterminationResult, index.results), many(StatementCheck, index.statement_checks),
        many(FactStatement, index.fact_statements), many(FactProof, index.fact_proofs), index.history,
        many(SnapshotInventory, index.kept_inventories),
        many(FunctionCorrespondence, index.kept_correspondences), many(DeterminationResult, index.kept_results),
        {key: _read(saved.files, _source_path(key), key) for key in index.sources})
    if bundle.ref != DocumentRef(index.round_id, expected_sha256):
        raise ValueError("bundle list is not in the form it was saved in")
    _require(check_bundle(bundle), "the bundle is not consistent")
    return bundle


@dataclass(frozen=True, slots=True)
class CorrespondencePart:
    """What a bundle says about how well each model matches its code, and nothing about any claim."""

    round_id: str
    contract: ComponentContract
    inventory: SnapshotInventory
    correspondences: tuple[FunctionCorrespondence, ...]
    kept_correspondences: tuple[FunctionCorrespondence, ...]


def load_correspondence_part(directory: Path, expected_sha256: str) -> CorrespondencePart:
    """Read only the list of a bundle and the records returned here, checking the digest of each.

    Other files may be damaged or absent without this noticing. ``load_bundle`` checks the whole round.
    """
    saved = _open(directory, expected_sha256)
    index, many = saved.index, saved.many
    return CorrespondencePart(
        index.round_id, saved.one(ComponentContract, index.contract), saved.one(SnapshotInventory, index.inventory),
        many(FunctionCorrespondence, index.correspondences), many(FunctionCorrespondence, index.kept_correspondences))
