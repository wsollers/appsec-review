"""Sort claims into those a proposition can be written for and those already undecidable.

Every claim leaves with work to do or a recorded reason, so nothing is lost between intake and
the report.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from .acceptance import undecided
from .claims import Claim
from .component import ComponentContract
from .identity import SourceLocation
from .inventory import CallGraph
from .model import ModelManifest
from .result import DeterminationResult
from .tracing import functions_at
from .vocabulary import ClaimGap, UndecidedReason

R = UndecidedReason


@dataclass(frozen=True, slots=True)
class ModeledComponent:
    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph


@dataclass(frozen=True, slots=True)
class ReadyClaim:
    """A claim about modeled code. ``function_ids`` are the in-scope functions at its locations.

    A claim without a ``statement`` still needs a specific failure derived before it is decided.
    """

    claim: Claim
    contract_id: str
    function_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Triage:
    ready: tuple[ReadyClaim, ...]
    results: tuple[DeterminationResult, ...]


def _place(row: SourceLocation) -> str:
    return f"{row.path}:{row.start_line}" if row.start_line is not None else f"{row.path} {row.function or ''}".strip()


def _route(claim: Claim, components: tuple[ModeledComponent, ...]) -> ReadyClaim | DeterminationResult:
    if ClaimGap.RULE_NOT_MAPPED in claim.gaps and claim.alert is not None:
        rule = claim.alert.rule_id
        return undecided(claim, R.RULE_NOT_MAPPED, f"No property template answers rule {rule}.", subject=rule)
    if claim.snapshot is None:
        return undecided(claim, R.INCOMPLETE_CLAIM, "The claim does not say which source snapshot it is about.")
    if not claim.locations:
        return undecided(claim, R.INCOMPLETE_CLAIM, "The claim names no source location.")
    if ClaimGap.LOCATION_NOT_IN_SNAPSHOT in claim.gaps:
        return undecided(claim, R.SNAPSHOT_MISMATCH, "A claimed location does not exist in the named snapshot.",
                         subject=_place(claim.locations[0]))
    same_target = [row for row in components if row.contract.snapshot.target == claim.snapshot.target]
    if not same_target:
        return undecided(claim, R.NO_COMPONENT_CONTRACT, "No component contract covers this target.",
                         subject=claim.snapshot.target)
    current = [row for row in same_target if row.manifest.snapshot.same_source(claim.snapshot)]
    if not current:
        return undecided(claim, R.SNAPSHOT_MISMATCH, "No model was generated from the claim's snapshot.",
                         subject=claim.snapshot.snapshot_id)
    not_modeled = None
    for row in current:
        keys = {key for place in claim.locations for key in functions_at(place, row.graph)}
        found = [item for item in row.manifest.functions
                 if item.key in keys and row.contract.function(item.function_id) is not None]
        modeled = tuple(sorted(item.function_id for item in found if item.modeled))
        if modeled:
            return ReadyClaim(claim, row.contract.contract_id, modeled)
        if found and not_modeled is None:
            not_modeled = row, found[0]
    if not_modeled is not None:
        row, function = not_modeled
        reason = function.not_modeled_reason.value if function.not_modeled_reason else "unknown"
        return undecided(claim, R.FUNCTION_NOT_MODELED, f"{reason}: {function.not_modeled_detail}",
                         subject=function.function_id, contract=row.contract.ref, model=row.manifest.ref)
    return undecided(claim, R.FUNCTION_NOT_IN_SCOPE,
                     "No component contract covers a compiled function at the claimed locations.",
                     subject=_place(claim.locations[0]))


def triage(claims: Iterable[Claim], components: Iterable[ModeledComponent]) -> Triage:
    """Route every claim exactly once. Claims about removed code are settled before this step."""
    rows = tuple(components)
    routed = [_route(claim, rows) for claim in claims]
    return Triage(tuple(row for row in routed if isinstance(row, ReadyClaim)),
                  tuple(row for row in routed if isinstance(row, DeterminationResult)))
