"""One finished run: the saved round of each contract, and the claims that no saved round has.

A round covers one contract, so its bundle has only some of the claims. The run record says which
bundles belong together and holds the rest of the claims, so that no claim can go missing between
two rounds. It is saved and checked the way a bundle is, and is never committed either.

A later run names the record and every bundle listed in it. Nothing looks for the latest one.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, ClassVar

from appsec_review.interchange import GapCode, ProducerStatus

from ._fields import Document, Fields, optional_field, unique_by
from .bundle import (
    ClaimHistory,
    Opened,
    RoundBundle,
    SavedPart,
    follow_problems,
    keep_earlier,
    open_files,
    part_problems,
    refs_of,
    require,
    write_files,
)
from .claims import ClaimSet
from .facts import FactProof, FactStatement
from .identity import Cost, DocumentRef, SnapshotRef, read_cost, read_ref, read_snapshot
from .inventory import SnapshotInventory
from .model import FunctionCorrespondence
from .proposition import FrozenProposition
from .result import DeterminationResult
from .reuse import UNFINISHED
from .rounds import ClaimMove, RoundItem, add_cost, check_followed, read_moves, total_cost
from .shared import shared_problems
from .statement_check import StatementCheck
from .vocabulary import ItemKind, MoveReason, Outcome

RUN_RECORD_SCHEMA = "appsec-review/lean-run-record/1"
RUN_NAME = "run.json"

_LIMIT = 1_000_000
_FINISHED = frozenset({ProducerStatus.COMPLETED, ProducerStatus.COMPLETE, ProducerStatus.SUCCEEDED,
                       ProducerStatus.NOT_APPLICABLE})
_LISTS = ("inventories", "results", "propositions", "statement_checks", "fact_statements", "fact_proofs",
          "kept_inventories", "kept_correspondences", "kept_results")


@dataclass(frozen=True, slots=True)
class UncoveredIndex:
    """The list of files of the uncovered claims, with what a round record says for a contract."""

    round_id: str
    claims: DocumentRef
    inventories: tuple[DocumentRef, ...]
    results: tuple[DocumentRef, ...]
    propositions: tuple[DocumentRef, ...]
    statement_checks: tuple[DocumentRef, ...]
    fact_statements: tuple[DocumentRef, ...]
    fact_proofs: tuple[DocumentRef, ...]
    kept_inventories: tuple[DocumentRef, ...]
    kept_correspondences: tuple[DocumentRef, ...]
    kept_results: tuple[DocumentRef, ...]
    history: tuple[ClaimHistory, ...]
    items: tuple[RoundItem, ...]
    moves: tuple[ClaimMove, ...]
    sources: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> UncoveredIndex:
        read = Fields(raw, where)
        result = cls(
            read.identifier("round_id"), read_ref(read, "claims"),
            *(read.items(name, DocumentRef.from_mapping, limit=_LIMIT) for name in _LISTS),
            read.items("history", ClaimHistory.from_mapping, limit=_LIMIT),
            read.items("items", RoundItem.from_mapping, limit=_LIMIT), read_moves(read),
            read.scalars("sources", "sha256", limit=_LIMIT))
        read.done()
        for name in _LISTS:
            unique_by(getattr(result, name), lambda row: row.sha256, f"{where}.{name}")
        unique_by(result.history, lambda row: row.claim_id, f"{where}.history")
        unique_by(result.items, lambda row: f"{row.kind.value}:{row.subject}", f"{where}.items")
        return result

    @property
    def documents(self) -> tuple[DocumentRef, ...]:
        return (self.claims, *(row for name in _LISTS for row in getattr(self, name)))


@dataclass(frozen=True, slots=True)
class UncoveredClaims:
    """The claims that no saved round of the run has, with everything a later round needs about them.

    None of them is confirmed or refuted. Most have no component contract. The others belong to a
    contract that got no model this time, and their results name it. ``inventories`` has one
    inventory for each build profile of the run, also for those the bundles were made from.
    """

    round_id: str
    inventories: tuple[SnapshotInventory, ...]
    claims: ClaimSet
    results: tuple[DeterminationResult, ...]
    items: tuple[RoundItem, ...]
    moves: tuple[ClaimMove, ...] = ()
    propositions: tuple[FrozenProposition, ...] = ()
    statement_checks: tuple[StatementCheck, ...] = ()
    fact_statements: tuple[FactStatement, ...] = ()
    fact_proofs: tuple[FactProof, ...] = ()
    history: tuple[ClaimHistory, ...] = ()
    kept_inventories: tuple[SnapshotInventory, ...] = ()
    kept_correspondences: tuple[FunctionCorrespondence, ...] = ()
    kept_results: tuple[DeterminationResult, ...] = ()
    sources: Mapping[str, bytes] = field(default_factory=dict)

    @property
    def contract_id(self) -> None:
        return None

    @property
    def correspondences(self) -> tuple[FunctionCorrespondence, ...]:
        return ()

    @property
    def index(self) -> UncoveredIndex:
        return UncoveredIndex(self.round_id, self.claims.ref, *(refs_of(getattr(self, name)) for name in _LISTS),
                              self.history, self.items, self.moves, tuple(sorted(self.sources)))


@dataclass(frozen=True, slots=True)
class SavedRound:
    """One bundle of the run. ``sha256`` is the digest of its ``bundle.json``."""

    contract: DocumentRef
    round_id: str
    sha256: str
    build_profile: str
    inventory: DocumentRef
    claims: DocumentRef
    claim_count: int
    cost: Cost

    @classmethod
    def of(cls, bundle: RoundBundle) -> SavedRound:
        return cls(bundle.contract.ref, bundle.round_id, bundle.ref.sha256, bundle.inventory.build_profile,
                   bundle.inventory.ref, bundle.claims.ref, len(bundle.claims.claims), bundle.record.cost)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> SavedRound:
        read = Fields(raw, where)
        result = cls(read_ref(read, "contract"), read.identifier("round_id"), read.sha256("sha256"),
                     read.identifier("build_profile"), read_ref(read, "inventory"), read_ref(read, "claims"),
                     read.integer("claim_count"), read_cost(read))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ContractWithoutRound:
    """A contract of the run that has no bundle, because it got no model. Its claims are uncovered."""

    contract: DocumentRef
    explanation: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ContractWithoutRound:
        read = Fields(raw, where)
        result = cls(read_ref(read, "contract"), read.text("explanation"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class EarlierPart:
    """A part of the previous run that this one follows. ``contract_id`` is null for its uncovered claims."""

    contract_id: str | None
    round_id: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> EarlierPart:
        read = Fields(raw, where)
        result = cls(read.optional("contract_id", read.identifier), read.identifier("round_id"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class GapCount:
    code: GapCode
    count: int

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> GapCount:
        read = Fields(raw, where)
        result = cls(read.enum("code", GapCode), read.integer("count", 1))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class JobState:
    """How one job of the run ended. ``status`` is null when it left none, so it did not finish.

    Gaps are only counted here. Their text can say how a search ended, which no agent of a later
    round may see, so it stays with the job. ``round_items`` are the digests of the documents in
    which the job says what it did. ``shared_cost`` is work that no single round item has.
    """

    job_id: str
    status: ProducerStatus | None
    gaps: tuple[GapCount, ...]
    round_items: tuple[str, ...]
    shared_cost: Cost

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> JobState:
        read = Fields(raw, where)
        result = cls(read.identifier("job_id"), read.optional("status", lambda name: read.enum(name, ProducerStatus)),
                     read.items("gaps", GapCount.from_mapping), read.scalars("round_items", "sha256", limit=_LIMIT),
                     read_cost(read, "shared_cost"))
        read.done()
        unique_by(result.gaps, lambda row: row.code, f"{where}.gaps")
        return result

    @property
    def finished(self) -> bool:
        return self.status in _FINISHED and not self.gaps


@dataclass(frozen=True, slots=True)
class BuildState:
    """How much of one build could be read. Nothing that rests on code can be decided while a file is missing."""

    build_profile: str
    files: int
    unread_files: int

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> BuildState:
        read = Fields(raw, where)
        result = cls(read.identifier("build_profile"), read.integer("files"), read.integer("unread_files"))
        read.done()
        if result.unread_files > result.files:
            raise ValueError(f"{where} has more unread files than files")
        return result

    @property
    def mostly_unread(self) -> bool:
        """The build itself went wrong, so the decisions of the run say little about the claims."""
        return 2 * self.unread_files > self.files


def build_states(inventories: Iterable[SnapshotInventory]) -> tuple[BuildState, ...]:
    """Those of all builds whose number of files is known."""
    return tuple(BuildState(row.build_profile, row.unit_count, len(row.incomplete_units))
                 for row in sorted(inventories, key=lambda row: row.build_profile) if row.unit_count is not None)


@dataclass(frozen=True, slots=True)
class RunRecord(Document):
    """The list of files of a saved run, and of the bundles that belong to it.

    ``claims`` is the full claim set. Each of its claims is in one bundle or in ``uncovered``.
    ``complete`` is false when a job failed, left a gap or did not run, when a contract has no saved
    round, when most files of a build could not be read, or when a claim is undecided because of a tool.
    It says nothing about how much is decided. ``builds`` is empty in records from before it was added.
    """

    SCHEMA: ClassVar[str] = RUN_RECORD_SCHEMA

    run_id: str
    target: str
    snapshot: SnapshotRef
    claims: DocumentRef
    claim_count: int
    rounds: tuple[SavedRound, ...]
    without_round: tuple[ContractWithoutRound, ...]
    uncovered: UncoveredIndex
    uncovered_count: int
    previous_run: DocumentRef | None
    follows: tuple[EarlierPart, ...]
    jobs: tuple[JobState, ...]
    cost: Cost
    complete: bool
    builds: tuple[BuildState, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> RunRecord:
        read = Fields(raw, "run")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("run_id"), read.identifier("target"), read_snapshot(read), read_ref(read, "claims"),
            read.integer("claim_count"), read.items("rounds", SavedRound.from_mapping),
            read.items("without_round", ContractWithoutRound.from_mapping),
            UncoveredIndex.from_mapping(read.take("uncovered"), "run.uncovered"), read.integer("uncovered_count"),
            read.optional("previous_run", lambda name: read_ref(read, name)),
            read.items("follows", EarlierPart.from_mapping), read.items("jobs", JobState.from_mapping, minimum=1),
            read_cost(read), read.boolean("complete"),
            read.optional("builds", lambda name: read.items(name, BuildState.from_mapping)) or ())
        read.done()
        unique_by(result.builds, lambda row: row.build_profile, "run.builds")
        unique_by(result.contracts, lambda row: row.id, "run contracts")
        unique_by((*(row.round_id for row in result.rounds), result.uncovered.round_id,
                   *(row.round_id for row in result.follows)), lambda row: row, "run round IDs")
        unique_by(result.follows, lambda row: row.contract_id or "", "run.follows")
        unique_by(result.jobs, lambda row: row.job_id, "run.jobs")
        profiles: dict[str, DocumentRef] = {}
        for row in result.rounds:
            if profiles.setdefault(row.build_profile, row.inventory) != row.inventory:
                raise ValueError(f"run.rounds have different inventories of build profile {row.build_profile}")
            if row.inventory not in result.uncovered.inventories:
                raise ValueError(f"the run does not have the inventory of round {row.round_id}")
        if sum(row.claim_count for row in result.rounds) + result.uncovered_count != result.claim_count:
            raise ValueError("the rounds and the uncovered claims do not add up to the claims of the run")
        if result.cost != run_cost(result.rounds, result.uncovered.items, result.jobs):
            raise ValueError("run.cost must equal the cost of its rounds, uncovered claims and jobs")
        if any(row.contract_id is None for row in result.follows) != (result.previous_run is not None):
            raise ValueError("the uncovered claims of an earlier run come from its record, which has to be named")
        if result.complete and (result.without_round or not all(row.finished for row in result.jobs)):
            raise ValueError("run.complete is true although a job or a contract is not finished")
        return result

    @property
    def contracts(self) -> tuple[DocumentRef, ...]:
        return tuple(row.contract for row in (*self.rounds, *self.without_round))

    @property
    def documents(self) -> tuple[DocumentRef, ...]:
        return (self.claims, *self.uncovered.documents)

    @property
    def sources(self) -> tuple[str, ...]:
        return self.uncovered.sources

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.run_id, self)


@dataclass(frozen=True, slots=True)
class SavedRun:
    """A run record with the records it lists. The bundles are saved on their own."""

    record: RunRecord
    claims: ClaimSet
    uncovered: UncoveredClaims

    @property
    def ref(self) -> DocumentRef:
        return self.record.ref


def run_cost(rounds: Iterable[SavedRound], items: Iterable[RoundItem], jobs: Iterable[JobState]) -> Cost:
    total = total_cost(items)
    for cost in (*(row.cost for row in rounds), *(row.shared_cost for row in jobs)):
        total = add_cost(total, cost)
    return total


def is_complete(without_round: Iterable[ContractWithoutRound], jobs: Iterable[JobState],
                results: Iterable[DeterminationResult], builds: Iterable[BuildState] = ()) -> bool:
    return (not tuple(without_round) and all(row.finished for row in jobs)
            and not any(row.mostly_unread for row in builds)
            and not any(row.undecided_reason in UNFINISHED for row in results))


def move_reason(origin: str | None, destination: str | None, *, saved: Iterable[str], contracts: Iterable[str],
                saved_before: Iterable[str]) -> MoveReason:
    """Why a claim moved. ``contracts`` are those of this run, and ``saved`` those that have a round."""
    if origin is not None and origin not in set(contracts):
        return MoveReason.CONTRACT_REMOVED
    if origin is not None and origin not in set(saved):
        return MoveReason.NO_MODEL
    if destination is not None and destination not in set(saved_before):
        return MoveReason.CONTRACT_ADDED
    return MoveReason.COVERAGE_CHANGED


def record_run(run_id: str, snapshot: SnapshotRef, claims: ClaimSet, bundles: Iterable[RoundBundle],
               uncovered: UncoveredClaims, jobs: Iterable[JobState],
               without_round: Iterable[ContractWithoutRound] = (), previous: Iterable[SavedPart] = (),
               previous_run: DocumentRef | None = None) -> SavedRun:
    """The record of these finished parts. Nothing is checked before ``check_run`` or ``save_run``."""
    parts, states, missing = tuple(bundles), tuple(jobs), tuple(without_round)
    rounds, builds = tuple(SavedRound.of(row) for row in parts), build_states(uncovered.inventories)
    results = (row for part in (*parts, uncovered) for row in part.results)
    return SavedRun(RunRecord(
        run_id, claims.target, snapshot, claims.ref, len(claims.claims), rounds, missing, uncovered.index,
        len(uncovered.claims.claims), previous_run,
        tuple(EarlierPart(row.contract_id, row.round_id) for row in previous), states,
        run_cost(rounds, uncovered.items, states), is_complete(missing, states, results, builds), builds),
        claims, uncovered)


def _uncovered_problems(run: SavedRun) -> Iterable[str]:
    record, part = run.record, run.uncovered
    if part.index != record.uncovered:
        yield "the uncovered claims are not those the record lists"
    yield from (f"uncovered claims: {problem}" for problem in part_problems(part))
    profiles = Counter(row.build_profile for row in part.inventories)
    yield from (f"the run has {count} inventories of build profile {name}" for name, count in sorted(profiles.items())
                if count != 1)
    if any(not row.snapshot.same_source(record.snapshot) for row in part.inventories):
        yield "an inventory of the run is about another snapshot"
    if record.builds != build_states(part.inventories):
        yield "the record miscounts the files of a build"
    without = {row.contract for row in record.without_round}
    for row in part.results:
        if row.outcome not in (Outcome.UNDECIDED, Outcome.CODE_REMOVED):
            yield f"claim {row.claim.id} is {row.outcome.value} but no saved round has it"
        if row.model is not None or row.proposition is not None or row.contract is not None and row.contract not in without:
            yield f"the decision for claim {row.claim.id} rests on a contract, model or statement that was not saved"


def _removal_problems(run: SavedRun, results: Iterable[DeterminationResult]) -> Iterable[str]:
    """One build without the code does not make it removed, since every build of the target counts."""
    compiled = {row.key for inventory in run.uncovered.inventories for row in inventory.functions}
    yield from (f"the code of claim {row.claim.id} was called removed but a build of the run has it"
                for row in results if row.removal is not None and not compiled.isdisjoint(row.removal.functions))


def _claim_problems(run: SavedRun, parts: Sequence[SavedPart]) -> Iterable[str]:
    """Each claim is in exactly one part, exactly as in the full set."""
    full, expected = run.claims, {row.claim_id: row for row in run.claims.claims}
    if full.part_of is not None or full.ref != run.record.claims:
        yield "the claims of the run are not the full set its record names"
    if full.target != run.record.target or len(expected) != run.record.claim_count:
        yield "the record is about another target or miscounts its claims"
    counts: Counter[str] = Counter()
    for part in parts:
        name = part.contract_id or "the uncovered claims"
        if part.claims.whole != full.ref or part.claims.sources != full.sources:
            yield f"{name}: the claims are not part of the claims of the run"
        for row in part.claims.claims:
            counts[row.claim_id] += 1
            if row != expected.get(row.claim_id):
                yield f"{name}: claim {row.claim_id} differs from the claim of the run"
    yield from (f"claim {key} is in {counts[key]} parts of the run" for key in expected if counts[key] != 1)


def needed_moves(results: Mapping[str | None, Iterable[DeterminationResult]], follows: Iterable[EarlierPart],
                 contracts: Iterable[str]) -> dict[tuple[str | None, str], ClaimMove]:
    """The moves that each part has to list, by the part's contract and the claim.

    ``results`` are those of each part of this run, by its contract. ``contracts`` are all of the run,
    with or without a saved round. A claim moved when its decision follows one of another part. Both
    parts list the move, unless the one it left has no round now.
    """
    before = {row.round_id: row.contract_id for row in follows}
    saved, known = [key for key in results if key is not None], tuple(contracts)
    needed = {}
    for here, rows in results.items():
        for row in rows:
            if row.previous is None or row.previous.round_id not in before:
                continue
            origin = before[row.previous.round_id]
            if origin == here:
                continue
            reason = move_reason(origin, here, saved=saved, contracts=known,
                                 saved_before=[key for key in before.values() if key is not None])
            move = ClaimMove(row.claim.id, row.previous, origin, here, reason, _why(reason, origin, here))
            for holder in {here, origin} & results.keys():
                needed[holder, row.claim.id] = move
    return needed


def _why(reason: MoveReason, origin: str | None, here: str | None) -> str:
    return {
        MoveReason.CONTRACT_REMOVED: f"This run has no contract {origin}.",
        MoveReason.NO_MODEL: f"Contract {origin} has no saved round in this run.",
        MoveReason.CONTRACT_ADDED: f"Contract {here} had no saved round before.",
        MoveReason.COVERAGE_CHANGED: f"The claim now belongs to {f'contract {here}' if here else 'no contract'}.",
    }[reason]


def _move_problems(run: SavedRun, parts: Sequence[SavedPart]) -> Iterable[str]:
    """Every claim that changed its part says so where it left and where it arrived, and nothing else does."""
    record = run.record
    before = {row.round_id for row in record.follows}
    yield from (f"claim {row.claim.id} follows a round that the run does not follow"
                for part in parts for row in part.results if row.previous and row.previous.round_id not in before)
    yield from (f"the earlier decision {ref.id} is followed or ended {count} times"
                for ref, count in _followed(parts).items() if count > 1)
    listed = {(part.contract_id, move.claim_id): move for part in parts for move in part.moves}
    needed = needed_moves({part.contract_id: part.results for part in parts}, record.follows, [row.id for row in record.contracts])
    for key, expected in needed.items():
        if key not in listed:
            yield f"claim {key[1]} moved, but {key[0] or 'the uncovered claims'} does not list it"
        elif replace(listed[key], explanation=expected.explanation) != expected:
            yield f"the move of claim {key[1]} is not what its decision says"
    yield from (f"a move of claim {key[1]} is listed, but it did not move" for key in listed.keys() - needed.keys())


def _followed(parts: Iterable[SavedPart]) -> Counter[DocumentRef]:
    """How often each earlier decision is followed by a new one or ended."""
    used: Counter[DocumentRef] = Counter()
    for part in parts:
        used.update(row.previous.result for row in part.results if row.previous)
        used.update(row.previous for row in items_of(part)
                    if row.kind is ItemKind.DECISION and row.ended is not None and row.previous is not None)
    return used


def items_of(part: SavedPart) -> tuple[RoundItem, ...]:
    return part.record.items if isinstance(part, RoundBundle) else getattr(part, "items", ())


def _round_problems(run: SavedRun, bundles: Sequence[RoundBundle]) -> Iterable[str]:
    listed = {row.contract.id: row for row in run.record.rounds}
    given = {row.contract_id: SavedRound.of(row) for row in bundles}
    if len(given) != len(bundles):
        yield "a contract has several rounds"
    yield from (f"the run has no round of contract {key}" for key in sorted(given.keys() - listed.keys()))
    yield from (f"the round of contract {key} is missing" for key in sorted(listed.keys() - given.keys()))
    yield from (f"the round of contract {key} is not the one the run lists"
                for key in sorted(given.keys() & listed.keys()) if given[key] != listed[key])
    if any(not row.inventory.snapshot.same_source(run.record.snapshot) for row in bundles):
        yield "a round is about another snapshot"


def check_run(run: SavedRun, bundles: Iterable[RoundBundle]) -> tuple[str, ...]:
    """Problems that would hide a claim or a decision from a run that starts from this one."""
    rounds = tuple(bundles)
    parts: tuple[SavedPart, ...] = (*rounds, run.uncovered)
    results = [row for part in parts for row in part.results]
    problems = [*_round_problems(run, rounds), *_uncovered_problems(run), *_claim_problems(run, parts),
                *_move_problems(run, parts), *_removal_problems(run, results), *shared_problems(rounds)]
    if run.record.complete != is_complete(run.record.without_round, run.record.jobs, results, run.record.builds):
        problems.append("the record does not say correctly whether the run is complete")
    return tuple(problems)


def check_followed_run(run: SavedRun, bundles: Iterable[RoundBundle], previous: Iterable[SavedPart]) -> tuple[str, ...]:
    """Every decision of the previous run is followed once or ended for a stated reason.

    ``complete_bundle`` and ``complete_uncovered`` check this for claims that stayed in their part.
    Only here is it seen when a part of the previous run has no successor.
    """
    earlier, parts = tuple(previous), (*bundles, run.uncovered)
    problems = []
    if {(row.contract_id, row.round_id) for row in run.record.follows} != {
            (row.contract_id, row.round_id) for row in earlier}:
        problems.append("the record names other earlier rounds than were followed")
    used = _followed(parts)
    known = {row.ref for part in earlier for row in part.results}
    problems += [f"the earlier decision for claim {row.claim.id} of {part.contract_id or 'the uncovered claims'} "
                 f"is followed {used[row.ref]} times" for part in earlier for row in part.results if used[row.ref] != 1]
    problems += [f"the decision {ref.id} is followed but was not made in the previous run"
                 for ref in used if ref not in known]
    return tuple(problems)


def complete_uncovered(current: UncoveredClaims, previous: UncoveredClaims | None,
                       elsewhere: Iterable[SavedPart] = ()) -> UncoveredClaims:
    """``complete_bundle`` for the uncovered claims. ``previous`` are those of the previous run."""
    others = tuple(elsewhere)
    require((*check_followed(current.items, current.moves, None, previous.results if previous else (), current.results,
                             [row for part in others for row in part.results]),
             *follow_problems(current, previous, others)), "the uncovered claims cannot follow the previous ones")
    done = keep_earlier(current, previous, others) if previous is not None or others else replace(
        current, history=(), kept_inventories=(), kept_correspondences=(), kept_results=())
    require(part_problems(done), "the uncovered claims are not complete")
    return done


def save_run(directory: Path, run: SavedRun, bundles: Iterable[RoundBundle],
             previous: Iterable[SavedPart] = (), opened: Opened | None = None) -> DocumentRef:
    """Write a run record to a new or empty directory, read it back, and return its reference."""
    rounds, part = tuple(bundles), run.uncovered
    require((*check_run(run, rounds), *check_followed_run(run, rounds, previous)), "the run cannot be saved")
    write_files(directory, RUN_NAME, run.record,
                (run.claims, part.claims, *(row for name in _LISTS for row in getattr(part, name))), part.sources)
    load_run(directory, run.ref.sha256, opened)
    return run.ref


def load_run(directory: Path, expected_sha256: str, opened: Opened | None = None) -> SavedRun:
    """Read a run record. Its bundles are not looked at, so use ``previous_parts`` before relying on it."""
    saved = open_files(directory, RUN_NAME, RunRecord.from_mapping, expected_sha256, opened)
    record, one, many = saved.index, saved.one, saved.many
    row = record.uncovered
    uncovered = UncoveredClaims(
        row.round_id, many(SnapshotInventory, row.inventories), one(ClaimSet, row.claims),
        many(DeterminationResult, row.results), row.items, row.moves, many(FrozenProposition, row.propositions),
        many(StatementCheck, row.statement_checks), many(FactStatement, row.fact_statements),
        many(FactProof, row.fact_proofs), row.history, many(SnapshotInventory, row.kept_inventories),
        many(FunctionCorrespondence, row.kept_correspondences), many(DeterminationResult, row.kept_results),
        saved.sources)
    run = SavedRun(record, one(ClaimSet, record.claims), uncovered)
    require(_uncovered_problems(run), "the run is not consistent")
    return run


def previous_parts(run: SavedRun | None, bundles: Iterable[RoundBundle]) -> tuple[SavedPart, ...]:
    """The parts of the previous run, or a refusal when some of its claims would be left out.

    Without a run record only whole rounds can be followed: each has every claim of its run, and two
    of them must not both decide the same claim.
    """
    rounds = tuple(bundles)
    if run is not None:
        require(check_run(run, rounds), "the previous rounds are not those of the previous run")
        return (*rounds, run.uncovered)
    problems = [f"the round of contract {row.contract_id} has only some claims of its run, so previous_run has to "
                "name the record of that run" for row in rounds if row.claims.part_of is not None]
    decided = Counter(row for part in rounds for row in {claim.ref for claim in part.claims.claims})
    problems += [f"claim {ref.id} was decided in {count} of the rounds" for ref, count in decided.items() if count > 1]
    require(problems, "the previous run is not complete")
    return rounds
