"""What this round did to every model and assumption, compared with the previous round."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator, Mapping

from appsec_review.lean.determination.changes import called_libraries
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption
from appsec_review.lean.determination.identity import Cost, DocumentRef
from appsec_review.lean.determination.inventory import CODE_DEPENDENCIES, CallGraph
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.upkeep import UpkeepAction, UpkeepItem
from appsec_review.lean.determination.vocabulary import DependencyKind, Disposition, ItemKind
from appsec_review.lean.extract.installed import Installed

KINDS = (ItemKind.MODEL, ItemKind.ASSUMPTION)
DISPOSITIONS = {
    UpkeepAction.KEEP: Disposition.REUSED,
    UpkeepAction.RECHECK: Disposition.INVALIDATED,
    UpkeepAction.REDO: Disposition.REGENERATED,
    UpkeepAction.REMOVED: Disposition.RETIRED,
    UpkeepAction.UNTRACEABLE: Disposition.UNTRACEABLE,
}


def measured_digests(contract: ComponentContract, manifest: ModelManifest, graph: CallGraph,
                     installed: Installed) -> Mapping[tuple[str, str], str]:
    """What ``rebind_contract`` takes as measured for a contract that is not pinned yet: the digest of each
    library, image and tool that the models rest on now, and of the library file for the functions that only
    the contract names. Those are behind a function that it describes, so no model calls them."""
    # A file that did not compile may define the function, so then nobody knows whose code runs.
    named = {} if graph.inventory.incomplete_units else {
        (DependencyKind.LIBRARY.value, name): sha256
        for row in contract.assumptions for name, called in called_libraries(row, graph).items()
        if called and (sha256 := installed.digest(name)) is not None}
    return {**named, **_outside(manifest.generated_assumptions)}


def outside_digests(contract: ComponentContract, manifest: ModelManifest) -> Mapping[tuple[str, str], str]:
    """The same for ``plan_upkeep``, from the contract and manifest that the model generation job published."""
    return _outside((*contract.assumptions, *manifest.generated_assumptions))


def _outside(assumptions: Iterable[ExternalAssumption]) -> dict[tuple[str, str], str]:
    return {item.key: item.sha256 for row in assumptions for item in row.describes
            if item.kind not in CODE_DEPENDENCIES and item.sha256 is not None}


def never_called(contract: ComponentContract, graph: CallGraph) -> Iterator[str]:
    """One text for each description that names library functions its code does not call."""
    for row in contract.assumptions:
        if names := [name for name, called in called_libraries(row, graph).items() if not called]:
            yield (f"{row.assumption_id} names {', '.join(names)}, but no call by that name is in the code that it "
                   "describes. So nobody can check the description, and nothing that rests on it is decided.")


def _holders(contract: ComponentContract, manifest: ModelManifest) -> dict[tuple[ItemKind, str], DocumentRef]:
    """The document that holds each model and assumption. A contract's assumption replaces a generated one."""
    generated, written = manifest.ref, contract.ref  # Each one hashes the whole document.
    return {
        **{(ItemKind.MODEL, row.function_id): generated for row in manifest.functions},
        **{(ItemKind.ASSUMPTION, row.assumption_id): generated for row in manifest.generated_assumptions},
        **{(ItemKind.ASSUMPTION, row.assumption_id): written for row in contract.assumptions},
    }


def round_items(contract: ComponentContract, manifest: ModelManifest, previous: RoundBundle | None = None,
                plan: Collection[UpkeepItem] = ()) -> tuple[RoundItem, ...]:
    """One item for each model and assumption of this round and of the previous one."""
    now = _holders(contract, manifest)
    before = _holders(previous.contract, previous.manifest) if previous else {}
    items = dict(_planned(now, before, plan))
    missing = sorted(set(before) - set(items))
    if missing:
        raise ValueError(f"the upkeep plan leaves out {missing[0][0].value} {missing[0][1]}")
    unmodeled = {row.function_id for row in manifest.functions if not row.modeled}
    for key in set(now) - set(items):
        kind, subject = key
        reason = ("There is no record of it in the previous round." if previous
                  else "This is the first round for this component.")
        if kind is ItemKind.MODEL and subject in unmodeled:
            reason += " The function has no model; the manifest gives the reason."
        items[key] = _item(key, Disposition.GENERATED, reason, (), None, now[key])
    return tuple(items[key] for key in sorted(items))


def _planned(now: dict[tuple[ItemKind, str], DocumentRef], before: dict[tuple[ItemKind, str], DocumentRef],
             plan: Collection[UpkeepItem]) -> Iterator[tuple[tuple[ItemKind, str], RoundItem]]:
    for row in plan:
        key = row.kind, row.subject
        if row.kind not in KINDS or key not in before:
            continue
        disposition = DISPOSITIONS[row.action]
        if key not in now and disposition in (Disposition.REUSED, Disposition.INVALIDATED, Disposition.REGENERATED):
            disposition = Disposition.RETIRED
        current = None if disposition in (Disposition.RETIRED, Disposition.UNTRACEABLE) else now[key]
        yield key, _item(key, disposition, row.reason, row.changes, before[key], current)


def _item(key: tuple[ItemKind, str], disposition: Disposition, reason: str, changes: tuple, previous: DocumentRef | None,
          current: DocumentRef | None) -> RoundItem:
    kind, subject = key
    if disposition is Disposition.REUSED:
        changes = ()
    return RoundItem(kind, subject, disposition, reason, changes, None, None, previous, current, Cost(cost_microusd=0))
