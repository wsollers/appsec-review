"""Sort claims into those a proposition can be written for and those already undecidable.

Every claim leaves with work to do or a recorded reason, so nothing is lost between intake and
the report.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .acceptance import undecided
from .answering import ContractChoice, SharedFunction
from .claims import Claim
from .component import ComponentContract
from .identity import SourceLocation
from .inventory import CallGraph
from .model import ModelFunction, ModelManifest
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
class _Listed:
    """A function at the claimed places, as one contract lists it. ``model`` is None if there is no model at all."""

    contract: ComponentContract
    function_id: str
    name: str
    component: ModeledComponent | None = None
    model: ModelFunction | None = None


@dataclass(frozen=True, slots=True)
class Triage:
    ready: tuple[ReadyClaim, ...]
    results: tuple[DeterminationResult, ...]


def _place(row: SourceLocation) -> str:
    return f"{row.path}:{row.start_line}" if row.start_line is not None else f"{row.path} {row.function or ''}".strip()


def _listed(claim: Claim, components: Iterable[ModeledComponent],
            unmodeled: Iterable[ComponentContract]) -> Iterator[_Listed]:
    """Every contract's functions at the claimed places. A contract without a model is matched by name."""
    names: set[tuple[str | None, str | None]] = set()
    for row in components:
        keys = {key for place in claim.locations for key in functions_at(place, row.graph)}
        for item in map(row.graph.rows.__getitem__, keys):
            names |= {(item.source_path, item.linkage_name), (item.source_path, item.qualified_name)}
        for function in row.manifest.functions:
            if function.key in keys and row.contract.function(function.function_id) is not None:
                yield _Listed(row.contract, function.function_id, function.qualified_name, row, function)
    for contract in unmodeled:
        for listed in contract.functions:
            if (listed.source_path, listed.linkage_name or listed.qualified_name) in names:
                yield _Listed(contract, listed.function_id, listed.qualified_name)


def _unanswered(claim: Claim, row: SharedFunction, choice: ContractChoice) -> DeterminationResult:
    names = [item.contract_id for item in row.listed_by]
    # Published contracts carry the commit of the run, so without a choice their commits would mislead.
    why = (choice.no_answer(names) if choice.commit is not None else
           f"nothing says which of them was written for the commit of this run. Contracts: {', '.join(names)}")
    return undecided(claim, R.NO_ANSWERING_CONTRACT, f"No contract answers for {row.qualified_name}, which several "
                     f"contracts list, because {why}.", subject=row.qualified_name)


def _answering(claim: Claim, listed: Iterable[_Listed],
               choice: ContractChoice | None) -> tuple[str, str] | DeterminationResult | None:
    """The one contract that answers for all of the functions, with one of them. None if no contract lists any."""
    found: dict[str, str] = {}
    for row in listed:
        shared = choice.shared(row.contract.contract_id, row.function_id) if choice is not None else None
        if shared is None:
            found.setdefault(row.contract.contract_id, row.name)
        elif shared.answered_by is None:
            assert choice is not None
            return _unanswered(claim, shared, choice)
        else:
            found.setdefault(shared.answered_by, row.name)
    if len(found) > 1:
        return undecided(claim, R.NO_ANSWERING_CONTRACT,
                         "Different contracts answer for the claimed code, and no statement of one contract may speak "
                         f"for another: {', '.join(f'{name} for {function}' for name, function in found.items())}.",
                         subject=", ".join(found))
    return next(iter(found.items()), None)


def _route(claim: Claim, components: tuple[ModeledComponent, ...], unmodeled: tuple[ComponentContract, ...],
           choice: ContractChoice | None) -> ReadyClaim | DeterminationResult:
    if ClaimGap.RULE_NOT_MAPPED in claim.gaps and claim.alert is not None:
        rule = claim.alert.rule_id
        return undecided(claim, R.RULE_NOT_MAPPED, f"No property template answers rule {rule}.", subject=rule)
    if claim.snapshot is None:
        return undecided(claim, R.INCOMPLETE_CLAIM, "The claim does not say which source snapshot it is about.")
    if not claim.locations:
        return undecided(claim, R.INCOMPLETE_CLAIM, "The claim names no source location.")
    if ClaimGap.LOCATION_NOT_IN_SNAPSHOT in claim.gaps:
        return undecided(claim, R.SNAPSHOT_MISMATCH, "The named snapshot does not have a claimed place, or has other text "
                         "there than the finding was reported for.",
                         subject=_place(claim.locations[0]))
    same_target = [row for row in components if row.contract.snapshot.target == claim.snapshot.target]
    if not same_target:
        return undecided(claim, R.NO_COMPONENT_CONTRACT, "No component contract covers this target.",
                         subject=claim.snapshot.target)
    current = [row for row in same_target if row.manifest.snapshot.same_source(claim.snapshot)]
    if not current:
        return undecided(claim, R.SNAPSHOT_MISMATCH, "No model was generated from the claim's snapshot.",
                         subject=claim.snapshot.snapshot_id)
    listed = tuple(_listed(claim, current, (row for row in unmodeled if row.snapshot.same_source(claim.snapshot))))
    answering = _answering(claim, listed, choice)
    if answering is None:
        return undecided(claim, R.FUNCTION_NOT_IN_SCOPE,
                         "No component contract covers a compiled function at the claimed locations.",
                         subject=_place(claim.locations[0]))
    if isinstance(answering, DeterminationResult):
        return answering
    contract_id, name = answering
    models = [row.model for row in listed if row.model is not None and row.contract.contract_id == contract_id]
    if modeled := tuple(sorted(row.function_id for row in models if row.modeled)):
        return ReadyClaim(claim, contract_id, modeled)
    component = next((row for row in current if row.contract.contract_id == contract_id), None)
    if component is None:
        contract = next((row.ref for row in unmodeled if row.contract_id == contract_id), None)
        return undecided(claim, R.TOOL_FAILURE, f"Contract {contract_id} answers for {name}, but this run has no model "
                         "of that contract.", subject=contract_id, contract=contract)
    subject, why = name, f"Contract {contract_id} answers for {name}, but its build has no such code at this place."
    if models:
        reason = models[0].not_modeled_reason.value if models[0].not_modeled_reason else "unknown"
        subject, why = models[0].function_id, f"{reason}: {models[0].not_modeled_detail}"
    return undecided(claim, R.FUNCTION_NOT_MODELED, why, subject=subject, contract=component.contract.ref,
                     model=component.manifest.ref)


def triage(claims: Iterable[Claim], components: Iterable[ModeledComponent],
           unmodeled: Iterable[ComponentContract] = (), choice: ContractChoice | None = None) -> Triage:
    """Route every claim exactly once. Claims about removed code are settled before this step.

    A claim goes to the contract that ``choice`` names for the claimed functions, and never to another
    one, even if only another one has a model. Without a choice each contract answers for what it lists,
    so a claim is undecided if several contracts list its code. ``unmodeled`` are contracts without a model.
    """
    rows, others = tuple(components), tuple(unmodeled)
    routed = [_route(claim, rows, others, choice) for claim in claims]
    return Triage(tuple(row for row in routed if isinstance(row, ReadyClaim)),
                  tuple(row for row in routed if isinstance(row, DeterminationResult)))
