"""What this round did to every model and assumption, compared with the previous round."""
from __future__ import annotations

from collections.abc import Collection, Iterator

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.identity import Cost, DocumentRef
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.upkeep import UpkeepAction, UpkeepItem
from appsec_review.lean.determination.vocabulary import Disposition, ItemKind

KINDS = (ItemKind.MODEL, ItemKind.ASSUMPTION)
DISPOSITIONS = {
    UpkeepAction.KEEP: Disposition.REUSED,
    UpkeepAction.RECHECK: Disposition.INVALIDATED,
    UpkeepAction.REDO: Disposition.REGENERATED,
    UpkeepAction.REMOVED: Disposition.RETIRED,
    UpkeepAction.UNTRACEABLE: Disposition.UNTRACEABLE,
}


def _holders(contract: ComponentContract, manifest: ModelManifest) -> dict[tuple[ItemKind, str], DocumentRef]:
    """The document that holds each model and assumption. A contract's assumption replaces a generated one."""
    return {
        **{(ItemKind.MODEL, row.function_id): manifest.ref for row in manifest.functions},
        **{(ItemKind.ASSUMPTION, row.assumption_id): manifest.ref for row in manifest.generated_assumptions},
        **{(ItemKind.ASSUMPTION, row.assumption_id): contract.ref for row in contract.assumptions},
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
