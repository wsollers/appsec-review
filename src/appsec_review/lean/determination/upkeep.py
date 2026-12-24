"""What may be kept from the previous round after the target changed.

The plan has one entry for every record of the previous bundle and one for every claim in it. It is
a pure function of recorded data and runs nothing.

A decision is kept only when every dependency it recorded is measured again and equal. Otherwise
the claim is undecided until it has been decided again, and ``UpkeepPlan.queue`` lists it for that.
Nothing waits for a person, and an earlier decision is never kept without saying so.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from .acceptance import undecided
from .bundle import DECIDED, ClaimHistory, RoundBundle, SavedPart, by_ref, is_located
from .changes import rebind_contract
from .claims import Claim
from .component import ExternalAssumption
from .dependencies import (
    DecisionState,
    DependencyChange,
    Grounds,
    compare_dependencies,
    correspondence_dependencies,
    decision_dependencies,
    model_dependencies,
    proposition_dependencies,
)
from .facts import FactProof, FactStatement, index_facts
from .identity import Agent, DocumentRef, SnapshotRef
from .inventory import CODE_DEPENDENCIES, CallGraph, SnapshotInventory
from .model import FunctionCorrespondence, ModelFunction, assumption_index, check_manifest
from .proposition import FrozenProposition
from .render import not_as_frozen
from .result import DeterminationResult, EarlierDecision
from .reuse import carry_forward, follow_on, repeated_claims
from .searching import why_not_met
from .statement_check import index_checks, index_failures
from .tracing import FollowedClaim, Trace, follow_claim, trace_function
from .triage import ModeledComponent, triage
from .vocabulary import (
    CheckSubject,
    ClaimGap,
    DependencyChangeKind,
    DependencyKind,
    ItemKind,
    Outcome,
    TraceStatus,
    UndecidedReason,
)

K = DependencyKind


class UpkeepAction(StrEnum):
    """What happens to a record.

    ``recheck`` runs the earlier evidence again, or asks again whether an assumption holds.
    ``redo`` makes the record again from the start. ``removed`` means that what it was about is
    gone, which for a claim still needs a search of the source. ``untraceable`` means that nothing
    can be said about it in this snapshot.
    """

    KEEP = "keep"
    RECHECK = "recheck"
    REDO = "redo"
    REMOVED = "removed"
    UNTRACEABLE = "untraceable"


_LOST = {TraceStatus.UNKNOWN: UpkeepAction.UNTRACEABLE, TraceStatus.REMOVED: UpkeepAction.REMOVED,
         TraceStatus.MOVED: UpkeepAction.REDO}


@dataclass(frozen=True, slots=True)
class UpkeepItem:
    """What happens to one earlier record, why, and which dependencies changed or are unknown."""

    kind: ItemKind
    subject: str
    action: UpkeepAction
    reason: str
    changes: tuple[DependencyChange, ...] = ()
    previous: DocumentRef | None = None

    @property
    def kept(self) -> bool:
        return self.action is UpkeepAction.KEEP


@dataclass(frozen=True, slots=True)
class ClaimUpkeep:
    """What happens to one earlier claim.

    ``followed`` is the claim restated for the new snapshot, and ``inventory`` the last one that had
    its code. ``reopened`` names the assumptions of the earlier decision that have to be asked about
    again. ``evidence`` is the decision whose proof or counterexample is run again for a recheck,
    once every reopened assumption has the answer yes. Until then the claim is waiting.
    ``result`` is set when the plan already settles the claim for this round.
    """

    decision: UpkeepItem
    statement: UpkeepItem | None
    followed: FollowedClaim
    inventory: DocumentRef | None
    previous: EarlierDecision
    reopened: tuple[str, ...] = ()
    evidence: EarlierDecision | None = None
    result: DeterminationResult | None = None

    @property
    def outcome(self) -> Outcome:
        """What may be reported now. Only a kept decision says more than undecided."""
        return self.result.outcome if self.result else Outcome.UNDECIDED


@dataclass(frozen=True, slots=True)
class UpkeepPlan:
    """``items`` covers models, correspondence records, proofs of facts and assumptions; ``claims`` the rest.

    ``correspondences`` and ``facts`` hold the kept records themselves. They must be used as they are,
    because a decision names them by digest. Facts are proved again before any claim that rests on them.
    """

    items: tuple[UpkeepItem, ...]
    claims: tuple[ClaimUpkeep, ...]
    correspondences: tuple[FunctionCorrespondence, ...]
    facts: tuple[FactProof, ...] = ()

    def item(self, kind: ItemKind, subject: str) -> UpkeepItem | None:
        return next((row for row in self.items if (row.kind, row.subject) == (kind, subject)), None)

    def claim(self, claim_id: str) -> ClaimUpkeep | None:
        return next((row for row in self.claims if row.followed.claim.claim_id == claim_id), None)

    @property
    def queue(self) -> tuple[ClaimUpkeep, ...]:
        """Claims to decide again now, without asking anyone. Until then they are undecided."""
        return tuple(row for row in self.claims if row.result is None)


@dataclass(slots=True)
class _Code:
    """An earlier inventory beside the current one.

    ``crossed`` names the functions that were target code and are not now, or the reverse. Their
    digests can be equal, so it has to be looked for.
    """

    old: CallGraph
    new: CallGraph
    crossed: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        self.crossed = frozenset(key for key, row in self.old.rows.items()
                                 if key in self.new.rows and self.new.rows[key].in_target != row.in_target)

    def trace(self, key: str) -> Trace:
        if key not in self.old.rows:
            return Trace(TraceStatus.UNKNOWN, None, "the earlier inventory does not list it")
        if key in self.new.rows and not self.old.rows[key].in_target and not self.new.rows[key].in_target:
            return Trace(TraceStatus.PRESENT, key, "it is still compiled from outside the target")
        return trace_function(key, self.old, self.new)

    def changes(self, found: Iterable[DependencyChange], keys: Iterable[str]) -> tuple[DependencyChange, ...]:
        """The differences found, and what equal digests of these functions cannot rule out."""
        unknown = []
        if self.old.inventory.incomplete_units or self.new.inventory.incomplete_units:
            unknown.append((K.PROGRAM, "program"))
        if self.crossed:
            unknown.extend((K.FUNCTION_CLOSURE, key) for key in keys
                           if key in self.old.rows and self.crossed & self.old.closure(key))
        rows = {(kind, subject): DependencyChange(
            kind, subject, DependencyChangeKind.UNKNOWN, self.old.digest(kind, subject),
            self.new.digest(kind, subject)) for kind, subject in unknown}
        rows.update({(row.kind, row.subject): row for row in found})
        return tuple(rows[key] for key in sorted(rows))


def _describe(changes: tuple[DependencyChange, ...]) -> str:
    shown = ", ".join(f"{row.kind.value} {row.subject} is {row.change.value}" for row in changes[:3])
    return shown + (f", and {len(changes) - 3} more" if len(changes) > 3 else "")


def _lost(kind: ItemKind, subject: str, trace: Trace) -> UpkeepItem | None:
    action = _LOST.get(trace.status)
    return UpkeepItem(kind, subject, action, trace.reason) if action else None


def _plan_model(row: ModelFunction, code: _Code, current: DecisionState) -> UpkeepItem:
    trace = code.trace(row.key)
    if lost := _lost(ItemKind.MODEL, row.function_id, trace):
        return lost
    manifest = current.manifest
    now = next((item for item in manifest.functions if item.key == row.key), None)
    if now is None:
        return UpkeepItem(ItemKind.MODEL, row.function_id, UpkeepAction.REMOVED,
                          "the function is no longer part of the model")
    changes = code.changes(compare_dependencies(row.depends_on, model_dependencies(
        row.key, now.assumption_ids, current.contract, code.new, manifest.translator, manifest.support_library)),
        (row.key,))
    if row.modeled and not now.modeled:
        return UpkeepItem(ItemKind.MODEL, row.function_id, UpkeepAction.REDO,
                          f"the function cannot be modeled now: {now.not_modeled_detail}", changes)
    if changes or row.model_sha256 != now.model_sha256:
        return UpkeepItem(ItemKind.MODEL, row.function_id, UpkeepAction.REDO,
                          _describe(changes) or "the generated model is different", changes)
    return UpkeepItem(ItemKind.MODEL, row.function_id, UpkeepAction.KEEP,
                      "everything it was generated from is unchanged")


def _code_key(record: FunctionCorrespondence) -> str:
    return next((row.subject for row in record.depends_on if row.kind is K.FUNCTION_CLOSURE), record.function_id)


def _plan_correspondence(record: FunctionCorrespondence, code: _Code, current: DecisionState) -> UpkeepItem:
    kind, subject, key = ItemKind.CORRESPONDENCE, record.function_id, _code_key(record)
    now = current.manifest.function(subject)
    # A record kept while its code was away is compared by its digests alone.
    if key in code.old.rows or key not in code.new.rows:
        trace = (code.trace(key) if key in code.old.rows
                 else Trace(TraceStatus.REMOVED, None, "its function is still not in the target"))
        if lost := _lost(kind, subject, trace):
            return replace(lost, previous=record.ref)
    if now is None or not now.modeled:
        return UpkeepItem(kind, subject, UpkeepAction.REDO, "the function has no model now", (), record.ref)
    changes = code.changes(compare_dependencies(record.depends_on, correspondence_dependencies(subject, current)),
                           (key,))
    if record.unfinished:
        return UpkeepItem(kind, subject, UpkeepAction.REDO, "its comparison did not run to the end", changes,
                          record.ref)
    if not changes:
        return UpkeepItem(kind, subject, UpkeepAction.KEEP, "the code, the model, the callbacks and the tools are unchanged", (),
                          record.ref)
    same_model = {row.kind for row in changes} <= {K.LEAN_TOOLCHAIN, K.ENVIRONMENT, K.PROGRAM, K.CALLBACKS}
    return UpkeepItem(kind, subject, UpkeepAction.RECHECK if same_model else UpkeepAction.REDO, _describe(changes),
                      changes, record.ref)


def _plan_correspondences(records: Iterable[FunctionCorrespondence], code: _Code, current: DecisionState) -> tuple[
        tuple[UpkeepItem, ...], dict[str, FunctionCorrespondence]]:
    """One entry for each function. An older record is used when the newest one does not apply."""
    items: dict[str, UpkeepItem] = {}
    kept: dict[str, FunctionCorrespondence] = {}
    for record in records:
        if record.function_id in kept:
            continue
        item = _plan_correspondence(record, code, current)
        if item.kept:
            kept[record.function_id] = record
        if item.kept or record.function_id not in items:
            items[record.function_id] = item
    return tuple(items[key] for key in sorted(items)), kept


def plan_correspondences(records: Iterable[FunctionCorrespondence], inventory: SnapshotInventory,
                         current: DecisionState) -> tuple[tuple[UpkeepItem, ...], dict[str, FunctionCorrespondence]]:
    """What ``plan_upkeep`` says about the correspondence records, without any claim or decision.

    ``records`` are those of the previous round followed by the ones it kept from earlier rounds, and
    ``inventory`` is that round's own. The second value has the kept records by function, unmodified.
    """
    _require(_state_problems(inventory, current))
    return _plan_correspondences(records, _Code(CallGraph(inventory), current.graph), current)


def _plan_fact(proof: FactProof, stated: FactStatement, sources: Mapping[str, bytes],
               current: DecisionState) -> UpkeepItem:
    """An earlier proof is tried on a new statement before another is searched for, because that is cheap."""
    fact = current.contract.assumption(proof.fact)

    def item(action: UpkeepAction, reason: str, changes: tuple[DependencyChange, ...] = ()) -> UpkeepItem:
        return UpkeepItem(ItemKind.FACT, proof.statement.id, action, reason, changes, proof.ref)

    needs = current.fact_needs((proof.fact,)) if fact is not None else ()
    need = next((row for row in needs if (row.fact, row.function_id) == (proof.fact, proof.function_id)), None)
    if need is None:
        return item(UpkeepAction.REMOVED, "the contract does not ask for it any more")
    if need.statement is None:
        return item(UpkeepAction.REDO, f"it cannot be stated now: {need.problem}")
    problem = proof.problem(current.checker, current.proof_library_sha256)
    changes = compare_dependencies(stated.depends_on, need.statement.depends_on)
    if need.statement.ref == proof.statement:
        if problem is None:
            return item(UpkeepAction.KEEP, "it is proved for exactly this statement")
        if proof.proof is None and not proof.unfinished and proof.settings_sha256 == current.settings_sha256:
            return item(UpkeepAction.KEEP, "the same search failed on exactly this statement")
    reason = _describe(changes) or (
        problem if need.statement.ref == proof.statement and problem else "the statement is different")
    again = proof.proof is not None and sources.keys() >= {*proof.proof.source_sha256s}
    return item(UpkeepAction.RECHECK if again else UpkeepAction.REDO, reason, changes)


def _plan_facts(previous: RoundBundle, current: DecisionState) -> tuple[tuple[UpkeepItem, ...], tuple[FactProof, ...]]:
    """One entry for each fact and function. An older proof is used when the newest one does not apply."""
    stated = by_ref(previous.fact_statements)
    items: dict[str, UpkeepItem] = {}
    kept: dict[str, FactProof] = {}
    for proof in reversed(previous.fact_proofs):
        name = proof.statement.id
        if name in kept:
            continue
        found = _plan_fact(proof, stated[proof.statement], previous.sources, current)
        if found.kept:
            kept[name] = proof
        if found.kept or name not in items:
            items[name] = found
    return tuple(items[key] for key in sorted(items)), tuple(kept[key] for key in sorted(kept))


def _plan_assumption(row: ExternalAssumption, now: ExternalAssumption | None, code: _Code,
                     rebound: tuple[DependencyChange, ...]) -> UpkeepItem:
    kind, subject = ItemKind.ASSUMPTION, row.assumption_id
    if now is None:
        return UpkeepItem(kind, subject, UpkeepAction.REMOVED, "nothing in the component uses it any more")
    if row.text_sha256 != now.text_sha256:
        change = DependencyChange(K.ASSUMPTION_TEXT, subject, DependencyChangeKind.CHANGED, row.text_sha256,
                                  now.text_sha256)
        return UpkeepItem(kind, subject, UpkeepAction.REDO, "it says something else now", (change,))
    if now.searched:
        return UpkeepItem(kind, subject, UpkeepAction.KEEP, "the programs are searched for it again")
    # Who calls a function can change without its own code changing, so any crossing counts there.
    about = [item for item in row.describes if item.kind in CODE_DEPENDENCIES]
    keys = {item.subject for item in about} & code.old.rows.keys()
    if any(item.kind is not K.FUNCTION_CLOSURE for item in about):
        keys |= code.crossed
    changes = code.changes(rebound or compare_dependencies(row.describes, now.describes), sorted(keys))
    if changes or not now.pinned:
        return UpkeepItem(kind, subject, UpkeepAction.RECHECK, "its earlier check no longer applies: " + (
            _describe(changes) or "it does not name the code it is about"), changes)
    return UpkeepItem(kind, subject, UpkeepAction.KEEP, "the code it describes is unchanged")


def _replaced(followed: FollowedClaim, code: _Code) -> FollowedClaim:
    """Give up on a claim whose code may now be in a new function, next to a changed one it named."""
    if followed.status is not TraceStatus.PRESENT:
        return followed
    old, new = code.old, code.new
    left = {old.rows[key].representation_sha256 for key in followed.functions
            if key in old.rows and old.rows[key].representation_sha256 != new.rows[key].representation_sha256}
    copies = sorted(key for key, row in new.rows.items()
                    if key not in old.rows and row.representation_sha256 in left)
    if not copies:
        return followed
    return FollowedClaim(followed.claim, TraceStatus.UNKNOWN, (),
                         f"the claimed function changed and the new function {copies[0]} has its earlier code")


@dataclass(frozen=True, slots=True)
class ClaimCase:
    """One earlier claim in the new snapshot, and the inventories it was compared in."""

    row: DeterminationResult
    history: ClaimHistory | None
    followed: FollowedClaim
    code: _Code | None

    @property
    def before(self) -> SnapshotInventory | None:
        """The last inventory that had the code, or None when the claim could not be compared."""
        return self.code.old.inventory if self.code else None

    @property
    def after(self) -> SnapshotInventory | None:
        return self.code.new.inventory if self.code else None


def _never_matched(claim: Claim, last: ClaimHistory | None) -> str:
    if last is None and ClaimGap.LOCATION_NOT_IN_SNAPSHOT in claim.gaps:
        return "the source never had the claimed place with the text the finding was reported for"
    return "the claim was never matched to compiled code of the target"


def _untraceable(claim: Claim, snapshot: SnapshotRef, reason: str) -> FollowedClaim:
    """The old places are kept, so the next round can look for the code again."""
    return FollowedClaim(replace(claim, snapshot=snapshot).with_gaps(ClaimGap.LOCATION_NOT_IN_SNAPSHOT),
                         TraceStatus.UNKNOWN, (), reason)


def _follow(claim: Claim, code: _Code) -> FollowedClaim:
    followed = _replaced(follow_claim(claim, code.old, code.new), code)
    return (_untraceable(claim, code.new.inventory.snapshot, followed.reason)
            if followed.status is TraceStatus.UNKNOWN else followed)


def _cases(previous: RoundBundle, code: _Code) -> list[ClaimCase]:
    """Each claim from the last inventory that had its code, which may be older than the previous one."""
    history = {row.claim_id: row for row in previous.history}
    decided = {row.claim.id: row for row in previous.results}
    kept = {row.ref: row for row in previous.kept_inventories}
    older: dict[DocumentRef, _Code] = {}

    def case(claim: Claim) -> ClaimCase:
        row, last, used = decided[claim.claim_id], history.get(claim.claim_id), code
        if not is_located(claim, code.old):
            if last is None or last.inventory not in kept:
                return ClaimCase(row, last, FollowedClaim(claim, TraceStatus.UNKNOWN, (), _never_matched(claim, last)), None)
            if last.inventory not in older:
                older[last.inventory] = _Code(CallGraph(kept[last.inventory]), code.new)
            used = older[last.inventory]
        return ClaimCase(row, last, _follow(claim, used), used)

    return [case(row) for row in previous.claims.claims]


def claim_cases(previous: RoundBundle, graph: CallGraph) -> dict[str, ClaimCase]:
    """Each claim of the previous round, by ID, in the code ``graph`` describes."""
    return {row.followed.claim.claim_id: row for row in _cases(previous, _Code(CallGraph(previous.inventory), graph))}


def follow_claims(previous: RoundBundle, graph: CallGraph) -> dict[str, FollowedClaim]:
    """``plan_upkeep`` works out the same claims, so a claim set made from these must hold them unchanged."""
    return {key: row.followed for key, row in claim_cases(previous, graph).items()}


def uncovered_cases(previous: SavedPart, graphs: Iterable[CallGraph]) -> dict[str, ClaimCase]:
    """Each claim of a part, by ID, in the builds that ``graphs`` describes. It is for claims that no
    saved round had, and for a round whose own build was not measured again.

    Several builds can have the code of a claim. They are compared by build profile in the order of
    their names, and the first that still has the code is used. The code counts as removed only
    when every build that had it is measured again and no build has it now.
    """
    now = {row.inventory.build_profile: row for row in sorted(graphs, key=lambda row: row.inventory.build_profile)}
    old = [CallGraph(row) for row in sorted(previous.inventories, key=lambda row: row.build_profile)]
    kept = {row.ref: CallGraph(row) for row in previous.kept_inventories}
    history = {row.claim_id: row for row in previous.history}
    decided = {row.claim.id: row for row in previous.results}
    # Compared once per inventory. Hashing a large one for every claim would take too long.
    pairs = {id(graph): _Code(graph, now[graph.inventory.build_profile]) for graph in (*old, *kept.values())
             if graph.inventory.build_profile in now}

    def case(claim: Claim) -> ClaimCase:
        row, last = decided[claim.claim_id], history.get(claim.claim_id)
        had = [graph for graph in old if is_located(claim, graph)]
        if not had and last is not None and last.inventory in kept:
            had = [kept[last.inventory]]
        if not had or not now:
            return ClaimCase(row, last, FollowedClaim(
                claim, TraceStatus.UNKNOWN, (),
                "the run has no function inventory" if had else _never_matched(claim, last)), None)
        found = [ClaimCase(row, last, _follow(claim, pairs[id(graph)]), pairs[id(graph)]) for graph in had
                 if id(graph) in pairs]
        for wanted in ((TraceStatus.PRESENT, TraceStatus.MOVED), (TraceStatus.UNKNOWN,)):
            for item in found:
                if item.followed.status in wanted:
                    return item
        snapshot = next(iter(now.values())).inventory.snapshot
        for graph in had:
            if (profile := graph.inventory.build_profile) not in now:
                return ClaimCase(row, last, _untraceable(
                    claim, snapshot, f"the run has no function inventory of build profile {profile}, "
                    "which had the claimed code"), None)
        first = found[0]
        for profile, graph in now.items():
            if any(key in graph.rows for key in first.followed.functions):
                return replace(first, followed=_untraceable(
                    claim, snapshot, f"the claimed code is no longer in the build that had it, but {profile} has it"))
        return first

    return {row.claim_id: case(row) for row in previous.claims.claims}


def _can_run_again(result: DeterminationResult, sources: Mapping[str, bytes]) -> bool:
    if result.outcome is Outcome.REFUTED:
        return result.proof is not None and sources.keys() >= {*result.proof.source_sha256s}
    return result.outcome is Outcome.CONFIRMED and result.counterexample is not None


def _plan_statement(proposition: FrozenProposition, followed: FollowedClaim, keys: set[str], code: _Code,
                    state: DecisionState, found: tuple[DependencyChange, ...]) -> UpkeepItem:
    """``found`` is what changed for the decision. Other functions at the claimed place need another statement."""
    kind, subject = ItemKind.PROPOSITION, proposition.proposition_id
    if any(state.manifest.function(item) is None for item in proposition.stated_functions):
        return UpkeepItem(kind, subject, UpkeepAction.REDO, "its function is not in the model now", (), proposition.ref)
    changes = code.changes(compare_dependencies(proposition.depends_on, proposition_dependencies(
        followed.claim, proposition.function_id, state.contract, state.manifest, state.graph,
        proposition.other_versions)), keys) + tuple(row for row in found if row.kind is K.CLAIMED_CODE)
    if changes or followed.status is not TraceStatus.PRESENT:
        return UpkeepItem(kind, subject, UpkeepAction.REDO, _describe(changes) or "the claimed code moved", changes,
                          proposition.ref)
    if why := not_as_frozen(proposition, state.contract, state.manifest):
        return UpkeepItem(kind, subject, UpkeepAction.REDO, why, (), proposition.ref)
    return UpkeepItem(kind, subject, UpkeepAction.KEEP, "everything it was written from is unchanged", (),
                      proposition.ref)


@dataclass(frozen=True, slots=True)
class _Comparison:
    """An earlier decision measured again. ``reason`` is empty when nothing it used differs.

    ``reopened`` names every assumption that does not stand as it is. For those in ``lost`` asking
    again cannot save the old evidence, because they say something else or cannot be asked about.
    """

    changes: tuple[DependencyChange, ...]
    reopened: tuple[str, ...]
    lost: tuple[str, ...]
    statement: UpkeepItem
    reason: str


def _compare(base: DeterminationResult, proposition: FrozenProposition, followed: FollowedClaim, code: _Code,
             state: DecisionState, assumptions: Mapping[str, UpkeepItem] | None) -> _Comparison:
    """``assumptions`` says what became of them since the previous round.

    It is None for an older decision. Its assumptions may have changed and come back since, so for
    that one only their digests count.
    """
    used, ground = base.run_use, Grounds.of(proposition, state)
    starts = [state.manifest.function(item) for item in (*ground.stated, used.entry) if item]
    starts += [part.state.manifest.function(item) for part in ground.parts for item in part.ground.stated]
    keys = {*followed.functions, *(row.key for row in starts if row)}
    changes = code.changes(compare_dependencies(base.depends_on, decision_dependencies(
        followed.claim, proposition, state, used, base.outcome)), keys)
    # Those that only the proof of a fact relies on are not what the old evidence is about.
    own = {*proposition.assumption_ids, *used.setup}
    relied = tuple(dict.fromkeys((*proposition.assumption_ids, *used.setup, *ground.assumption_ids)))
    changed = {item.subject for item in changes if item.kind in (K.ASSUMPTION, K.ASSUMPTION_TEXT)}
    if assumptions is not None:
        changed |= {item for item in relied if item not in assumptions or not assumptions[item].kept}
    reopened = tuple(item for item in relied if item in changed)
    known = assumption_index(state.contract, state.manifest)
    lost = tuple(item for item in reopened
                 if item not in known or not (known[item].pinned or known[item].searched and not why_not_met(
                     known[item], state.contract, state.manifest.searches))
                 or item in own and (assumptions is None or item not in assumptions
                                     or assumptions[item].action not in (UpkeepAction.KEEP, UpkeepAction.RECHECK)))
    statement = _plan_statement(proposition, followed, keys, code, state, changes)
    reason = "; ".join(filter(None, (
        "" if followed.status is TraceStatus.PRESENT else "the claimed code moved", _describe(changes),
        f"assumption {reopened[0]} has to be checked again" if reopened and not changes else "")))
    return _Comparison(changes, reopened, lost, statement, reason or ("" if statement.kept else statement.reason))


def _old_statement(proposition: FrozenProposition, code: _Code, reason: str) -> UpkeepItem:
    """A statement from before no saved round had the claim. The changes say whether its code is still the same."""
    recorded = tuple(row for row in proposition.depends_on if row.kind in CODE_DEPENDENCIES)
    found = compare_dependencies(recorded, tuple(code.new.dependency(row.kind, row.subject) for row in recorded))
    return UpkeepItem(ItemKind.PROPOSITION, proposition.proposition_id, UpkeepAction.REDO, reason,
                      code.changes(found, [row.subject for row in recorded]), proposition.ref)


def _plan_claim(case: ClaimCase, previous: SavedPart, state: DecisionState | None,
                assumptions: Mapping[str, UpkeepItem], repeated: frozenset[str],
                propositions: Mapping[DocumentRef, FrozenProposition],
                results: Mapping[DocumentRef, DeterminationResult]) -> ClaimUpkeep:
    """``state`` is None for a claim that no saved round had. Nothing was decided about it then."""
    row, followed, code, claim = case.row, case.followed, case.code, case.followed.claim
    round_id = previous.round_id
    earlier = EarlierDecision.of(row, round_id)
    # Decisions with a statement: the previous one, and the last one before the claim lost it.
    bases = [(row, earlier)] if row.proposition else []
    if row.outcome not in DECIDED and case.history is not None and case.history.decision is not None:
        bases.append((results[case.history.decision.result], case.history.decision))
    stated = [(base, link, propositions[base.proposition]) for base, link in bases if base.proposition]

    def plan(action: UpkeepAction, reason: str, changes: tuple[DependencyChange, ...] = (),
             **rest: Any) -> ClaimUpkeep:
        if "statement" not in rest:
            rest["statement"] = UpkeepItem(ItemKind.PROPOSITION, stated[0][2].proposition_id, action, reason, (),
                                           stated[0][2].ref) if stated else None
        return ClaimUpkeep(UpkeepItem(ItemKind.DECISION, claim.claim_id, action, reason, changes, row.ref),
                           followed=followed, inventory=code.old.inventory.ref if code else None, previous=earlier,
                           **rest)

    if code is None or followed.status is TraceStatus.UNKNOWN:
        why = (UndecidedReason.INCOMPLETE_CLAIM if claim.snapshot is None or not claim.locations
               else UndecidedReason.CODE_NOT_TRACEABLE)
        return plan(UpkeepAction.UNTRACEABLE, followed.reason,
                    result=follow_on(undecided(claim, why, followed.reason), earlier, followed.reason))
    if followed.status is TraceStatus.REMOVED:
        return plan(UpkeepAction.REMOVED, f"{followed.reason}; the source must be searched to confirm it")
    if state is None:
        reason = "no saved round had the claim, so it is decided anew"
        return plan(UpkeepAction.REDO, reason, statement=_old_statement(stated[0][2], code, reason) if stated else None)
    for settled in triage((claim,), (ModeledComponent(state.contract, state.manifest, state.graph),)).results:
        return plan(UpkeepAction.REDO, settled.explanation, result=follow_on(settled, earlier, settled.explanation))
    if not stated:
        return plan(UpkeepAction.REDO, "the claim was never put as a statement")

    compared = []
    for base, link, proposition in stated:
        found = _compare(base, proposition, followed, code, state, assumptions if base is row else None)
        if base is row and not found.reason:
            carried = carry_forward(row, claim, proposition, state, repeated, round_id)
            if carried.result is not None:
                return plan(UpkeepAction.KEEP, carried.reason, statement=found.statement, result=carried.result)
            found = replace(found, reason=carried.reason)
        compared.append(found)
        # Another contract, assumption or function at the place means another statement, which the old
        # evidence is not about. An assumption that only has to be asked about again does not.
        # Evidence older than the previous decision counts only if nothing at all differs from it.
        if (followed.status is TraceStatus.PRESENT and not found.lost
                and _can_run_again(base, previous.sources) and (base is row or not found.changes)
                and not any(item.kind in (K.CONTRACT_FUNCTION, K.ASSUMPTION_TEXT, K.CLAIMED_CODE)
                            for item in found.changes)):
            reason = found.reason or f"nothing it used differs from {link.round_id}, but it has to be run again"
            return plan(UpkeepAction.RECHECK, reason, found.changes, statement=found.statement, evidence=link,
                        reopened=found.reopened)
    first = compared[0]
    return plan(UpkeepAction.REDO, first.reason, first.changes, statement=first.statement, reopened=first.reopened)


def _require(problems: Iterable[str]) -> None:
    found = tuple(problems)
    if found:
        raise ValueError("cannot plan the round: " + "; ".join(found[:16]))


def _state_problems(inventory: SnapshotInventory, current: DecisionState) -> Iterable[str]:
    """Inputs that were not made for each other. They are refused rather than reported as changes."""
    yield from check_manifest(current.manifest, current.contract)
    if current.manifest.inventory != current.graph.inventory.ref:
        yield "the model was made from a different inventory"
    if inventory.snapshot.target != current.graph.inventory.snapshot.target:
        yield "the previous round is about a different target"
    if current.correspondences:
        yield "correspondence records are chosen by the plan and must not be supplied"
    if current.facts:
        yield "proofs of facts are chosen by the plan and must not be supplied"


def _require_current(previous: RoundBundle, current: DecisionState) -> None:
    contract, manifest, graph = current.contract, current.manifest, current.graph
    problems = list(_state_problems(previous.inventory, current))
    if previous.contract.contract_id != contract.contract_id:
        problems.append("the previous round is about a different component")
    pinned = replace(contract, assumptions=tuple(assumption_index(contract, manifest).values()))
    problems.extend(f"assumption {row.assumption_id} was not moved to the current code"
                    for row in rebind_contract(pinned, graph, {}).changed_assumptions
                    if any(item.kind in CODE_DEPENDENCIES and item.previous_sha256 for item in row.changes))
    _require(problems)


@dataclass(frozen=True, slots=True)
class _Records:
    """What becomes of the records that decisions use. ``state`` has those that are kept."""

    correspondences: tuple[UpkeepItem, ...]
    facts: tuple[UpkeepItem, ...]
    proved: tuple[FactProof, ...]
    state: DecisionState


def _plan_records(previous: RoundBundle, code: _Code, current: DecisionState,
                  statement_checkers: Mapping[CheckSubject, Agent] | None) -> _Records:
    records, kept = _plan_correspondences(
        (*previous.correspondences, *previous.kept_correspondences), code, current)
    facts, proved = _plan_facts(previous, current)
    return _Records(records, facts, proved, replace(
        current, correspondences=kept, facts=index_facts(proved, current.checker, current.proof_library_sha256),
        checks=index_checks(previous.statement_checks, statement_checkers),
        failures=index_failures(previous.statement_checks, statement_checkers)))


def kept_state(previous: RoundBundle, current: DecisionState,
               statement_checkers: Mapping[CheckSubject, Agent] | None = None) -> DecisionState:
    """``current`` with the records and checks of the previous round that still hold.

    This is what another contract's plan needs in ``others`` when its functions keep the same facts. It
    takes no ``measured``, because moving the contract to the new code has already used that.
    """
    _require_current(previous, current)
    return _plan_records(previous, _Code(CallGraph(previous.inventory), current.graph), current,
                         statement_checkers).state


def plan_upkeep(previous: RoundBundle, current: DecisionState,
                measured: Mapping[tuple[str, str], str] = MappingProxyType({}),
                statement_checkers: Mapping[CheckSubject, Agent] | None = None) -> UpkeepPlan:
    """Say what happens to every record and claim of the previous round.

    ``current`` holds the new contract, already moved to the new code, the new model and inventory,
    and no correspondence records or proofs of facts. ``measured`` is what ``rebind_contract`` takes. The digests in
    generated assumptions need no entry there, because they were measured with the new model. If part
    of either snapshot did not compile, nothing that rests on code is kept. Earlier statement checks
    stand, unless ``statement_checkers`` is given and names another agent for their question.
    ``current.others`` holds the run's other contracts as ``kept_state`` returns them.
    """
    _require_current(previous, current)
    code = _Code(CallGraph(previous.inventory), current.graph)
    before = assumption_index(previous.contract, previous.manifest)
    now = assumption_index(current.contract, current.manifest)
    rebound = {row.assumption_id: row.changes for row in rebind_contract(
        previous.contract, current.graph, measured).changed_assumptions}
    assumptions = {key: _plan_assumption(row, now.get(key), code, rebound.get(key, ()))
                   for key, row in sorted(before.items())}
    records = _plan_records(previous, code, current, statement_checkers)
    models = [_plan_model(row, code, current) for row in previous.manifest.functions]

    cases = _cases(previous, code)
    repeated = repeated_claims(previous.claims, replace(
        previous.claims, claims=tuple(row.followed.claim for row in cases)))
    propositions, results = by_ref(previous.propositions), by_ref(previous.kept_results, previous.results)
    kept = records.state.correspondences
    return UpkeepPlan(
        (*models, *records.correspondences, *records.facts, *assumptions.values()),
        tuple(_plan_claim(row, previous, records.state, assumptions, repeated, propositions, results) for row in cases),
        tuple(kept[key] for key in sorted(kept)), records.proved)


def plan_uncovered(previous: SavedPart, graphs: Iterable[CallGraph]) -> UpkeepPlan:
    """``plan_upkeep`` for the claims that no saved round had. Each is decided anew where it is now.

    ``graphs`` has the current inventory of every build profile. The plan keeps no decision and no
    statement: an earlier one that is still on file was made in a round that the claim has left.
    """
    evidence = by_ref(previous.propositions), by_ref(previous.kept_results, previous.results)
    return UpkeepPlan((), tuple(
        _plan_claim(row, previous, None, {}, frozenset(), *evidence)
        for row in uncovered_cases(previous, graphs).values()), ())
