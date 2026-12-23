"""What the published records of this run and of earlier rounds say about each claim."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any

from appsec_review.jobs.artifacts import (
    Artifact,
    LEAN_CLAIM_SET,
    LEAN_COMPONENT_CONTRACT,
    LEAN_CORRESPONDENCE_ROUND_ITEMS,
    LEAN_DESCRIPTION_TESTS,
    LEAN_FACT_PROOF,
    LEAN_FACT_ROUND_ITEMS,
    LEAN_FROZEN_PROPOSITION,
    LEAN_FUNCTION_CORRESPONDENCE,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_PACKAGE,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_STATEMENT_CHECK,
    LEAN_UNFROZEN_RESULT,
)
from appsec_review.jobs.job_lean_model_generation.rounds import outside_digests
from appsec_review.jobs.job_lean_proposition_freeze.inputs import (
    Component,
    EarlierRound,
    load_components,
    load_contracts,
    load_inventories,
    load_rounds,
)
from appsec_review.lean.determination.bundle import contradicting, disagreeing
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import ComparedPart, index_tests
from appsec_review.lean.determination.disagreements import standing
from appsec_review.lean.determination.facts import FactProof, index_facts
from appsec_review.lean.determination.identity import Agent, Tool
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import DescriptionTests, FunctionCorrespondence
from appsec_review.lean.determination.proposition import FrozenProposition, check_coverage, check_proposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.statement_check import StatementCheck, index_checks, index_failures
from appsec_review.lean.determination.upkeep import kept_state, plan_upkeep
from appsec_review.lean.determination.vocabulary import CheckSubject
from appsec_review.lean.proof_library import proof_library_digest
from appsec_review.runtime import JobContext

from .records import FactRoundItems

#: What both the job for facts and the job for claims read.
CONSUMES = (
    LEAN_CLAIM_SET, LEAN_COMPONENT_CONTRACT, LEAN_SNAPSHOT_INVENTORY, LEAN_MODEL_MANIFEST, LEAN_MODEL_PACKAGE,
    LEAN_MODEL_GENERATION_TOOL_IO, LEAN_FUNCTION_CORRESPONDENCE, LEAN_CORRESPONDENCE_ROUND_ITEMS,
    LEAN_DESCRIPTION_TESTS, LEAN_FROZEN_PROPOSITION, LEAN_UNFROZEN_RESULT, LEAN_STATEMENT_CHECK,
)
#: Stands for the native environment of a component whose models were not compared. No real one has it.
_NOT_COMPARED = "0" * 64


@dataclass(frozen=True, slots=True)
class Ground:
    """One component with everything current that a decision about it can rest on.

    ``folder`` is the name of the component in every published artifact.
    """

    component: Component
    folder: str
    state: DecisionState

    @property
    def contract_id(self) -> str:
        return self.component.contract.contract_id

    @property
    def compared(self) -> bool:
        return self.state.native_environment_sha256 != _NOT_COMPARED


@dataclass(frozen=True, slots=True)
class Inputs:
    """``statements`` and ``settled`` divide the claims: each has a frozen statement or a finished result.

    ``builds`` has the current functions of every build profile, also of those no component uses.
    """

    claims: ClaimSet
    grounds: Mapping[str, Ground]
    unmodeled: tuple[ComponentContract, ...]
    rounds: tuple[EarlierRound, ...]
    builds: Mapping[str, CallGraph] = field(default_factory=dict)
    statements: Mapping[str, FrozenProposition] = field(default_factory=dict)
    settled: Mapping[str, DeterminationResult] = field(default_factory=dict)

    def earlier(self, claim: Claim, contract_id: str | None) -> EarlierRound | None:
        """The round whose decision about the claim this run continues, when several had the claim."""
        known = [row for row in self.rounds if row.decision(claim) is not None]
        return min(known, key=lambda row: (row.contract_id != contract_id, row.statement(claim) is None),
                   default=None)


def _compared(context: JobContext) -> dict[str, tuple[dict[str, Any], dict[str, FunctionCorrespondence]]]:
    """What the comparison published for each component folder."""
    records: dict[str, dict[str, FunctionCorrespondence]] = {}
    for row in context.inputs(LEAN_FUNCTION_CORRESPONDENCE):
        record = FunctionCorrespondence.from_mapping(row.read_json())
        records.setdefault(PurePosixPath(row.relative_path).parent.as_posix(), {})[record.function_id] = record
    found = {}
    for row in context.inputs(LEAN_CORRESPONDENCE_ROUND_ITEMS):
        folder = PurePosixPath(row.relative_path).parent.as_posix()
        found[folder] = row.read_json(), records.get(folder, {})
    return found


def published_tests(context: JobContext) -> dict[str, tuple[DescriptionTests, ...]]:
    """What the comparison published about descriptions, by component folder.

    A document that can't be read is left out. Its function was compared, so the tests then count as missing.
    """
    found: dict[str, tuple[DescriptionTests, ...]] = {}
    for row in context.inputs(LEAN_DESCRIPTION_TESTS):
        try:
            tests = DescriptionTests.from_mapping(row.read_json())
        except (OSError, ValueError, KeyError, TypeError):
            continue
        folder = PurePosixPath(row.relative_path).parent.as_posix()
        found[folder] = (*found.get(folder, ()), tests)
    return found


def recorded_checks(context: JobContext, rounds: Iterable[EarlierRound]) -> list[StatementCheck]:
    """Every independent answer of this run and of the earlier rounds, once each and oldest first."""
    rows = [row for earlier in rounds for row in getattr(earlier.bundle, "statement_checks", ())]
    known = {row.ref for row in rows}
    current = [StatementCheck.from_mapping(row.read_json()) for row in context.inputs(LEAN_STATEMENT_CHECK)]
    return [*rows, *(row for row in current if row.ref not in known)]


def _by_claim(rows: Iterable[Any], what: str) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for row in rows:
        if row.claim.id in found:
            raise ValueError(f"claim {row.claim.id} has two {what}")
        found[row.claim.id] = row
    return found


def connected(grounds: Mapping[str, Ground]) -> Mapping[str, Ground]:
    """The same components, each with the states of all others, whose functions may keep the same facts."""
    states = _with_others({name: row.state for name, row in grounds.items()})
    return MappingProxyType({name: replace(row, state=states[name]) for name, row in grounds.items()})


def _with_others(states: Mapping[str, DecisionState]) -> dict[str, DecisionState]:
    alone = {name: replace(row, others={}) for name, row in states.items()}
    return {name: replace(row, others={other: item for other, item in alone.items() if other != name})
            for name, row in alone.items()}


def _planned(rounds: Iterable[EarlierRound], grounds: Mapping[str, Ground],
             checkers: Mapping[CheckSubject, Agent]) -> tuple[EarlierRound, ...]:
    """The upkeep of every round, planned again with what this job really checks and searches with."""
    rows = tuple(rounds)
    states = {name: replace(row.state, correspondences={}, facts={}, others={}) for name, row in grounds.items()}
    usable = {row.contract_id: row for row in rows if row.plan is not None and row.contract_id in states}
    kept = _with_others({name: kept_state(usable[name].bundle, state, checkers) if name in usable else state
                         for name, state in states.items()})
    return tuple(row if row.contract_id not in usable else replace(row, plan=plan_upkeep(
        row.bundle, replace(states[row.contract_id], others=kept[row.contract_id].others),
        outside_digests(states[row.contract_id].contract, states[row.contract_id].manifest), checkers)) for row in rows)


def load_inputs(context: JobContext, claims: ClaimSet, *, proof_checker: Callable[[], Tool],
                statement_checkers: Mapping[CheckSubject, Agent], settings_sha256: str) -> Inputs:
    """Everything this job reads. ``proof_checker`` starts a container, so it is asked only when needed.

    Of the independent answers, only those of ``statement_checkers`` count, and the worst that one of them
    ever gave to a question stands.
    """
    folders = {ComponentContract.from_mapping(row.read_json()).contract_id:
               PurePosixPath(row.relative_path).parent.as_posix() for row in context.inputs(LEAN_COMPONENT_CONTRACT)}
    components, unmodeled = load_components(context, load_contracts(context))
    rounds = load_rounds(context, Path(context.repository_root), claims, components)
    compared = _compared(context)
    answers = recorded_checks(context, rounds)
    checks, failures = (index(answers, statement_checkers) for index in (index_checks, index_failures))
    grounds, library = {}, proof_library_digest()
    tests, parts = published_tests(context), []
    for component in components:
        contract_id = component.contract.contract_id
        items, records = compared.get(folders[contract_id], ({}, {}))
        if items.get("manifest") != {"id": component.manifest.manifest_id, "sha256": component.manifest.ref.sha256}:
            items, records = {}, {}
        parts.append(ComparedPart(component.contract, component.manifest, records, tests.get(folders[contract_id], ())))
        grounds[contract_id] = Ground(component, folders[contract_id], DecisionState(
            component.contract, component.manifest, component.graph, records, proof_checker(), settings_sha256,
            items.get("native_environment_sha256", _NOT_COMPARED), checks, proof_library_sha256=library,
            failures=failures))
    recorded = index_tests(parts, (row for earlier in rounds for row in contradicting(earlier.bundle)))
    differing = standing((row for earlier in rounds for row in disagreeing(earlier.bundle)),
                         (record for row in grounds.values() for record in row.state.correspondences.values()))
    grounds = {name: replace(row, state=replace(row.state, description_tests=recorded, disagreements=differing))
               for name, row in grounds.items()}
    inputs = Inputs(
        claims, connected(grounds), unmodeled, _planned(rounds, grounds, statement_checkers),
        MappingProxyType({row.build_profile: CallGraph(row) for row in load_inventories(context)}),
        _by_claim((FrozenProposition.from_mapping(row.read_json())
                   for row in context.inputs(LEAN_FROZEN_PROPOSITION)), "statements"),
        _by_claim((DeterminationResult.from_mapping(row.read_json())
                   for row in context.inputs(LEAN_UNFROZEN_RESULT)), "results without a statement"))
    _require_complete(inputs)
    return inputs


def published_documents(context: JobContext, artifact: Artifact) -> tuple[Any, ...]:
    """What a job published, without the placeholders that the runtime writes for a job that failed twice."""
    found = (row.read_json() for row in context.inputs(artifact))
    return tuple(row for row in found if row.get("degraded_after_retry_fault") is not True)


def with_facts(context: JobContext, inputs: Inputs) -> tuple[Inputs, FactRoundItems | None]:
    """The inputs with the published records about facts, and what the job for facts says about its run."""
    found = [FactRoundItems.from_mapping(row) for row in published_documents(context, LEAN_FACT_ROUND_ITEMS)]
    if not found:
        return inputs, None
    items = found[0]
    if items.claim_set != inputs.claims.ref or items.models != tuple(
            row.component.manifest.ref for row in inputs.grounds.values()):
        raise ValueError("the published facts were proved for other claims or models")
    proofs = {row.ref: row for row in map(FactProof.from_mapping, published_documents(context, LEAN_FACT_PROOF))}
    records = {name: [proofs[row.proof] for row in items.facts if row.contract_id == name] for name in inputs.grounds}
    return replace(inputs, grounds=connected({name: replace(ground, state=replace(ground.state, facts=index_facts(
        records[name], ground.state.checker, ground.state.proof_library_sha256)))
        for name, ground in inputs.grounds.items()})), items


def _require_complete(inputs: Inputs) -> None:
    """Every claim has exactly one of the two, and a statement answers its claim with the model of this run.

    The freeze job keeps a statement of an earlier run when nothing it was written from changed. Such
    a statement names the contract and model of that run.
    """
    claims = {row.claim_id: row for row in inputs.claims.claims}
    both = set(inputs.statements) & set(inputs.settled)
    neither = set(claims) - set(inputs.statements) - set(inputs.settled)
    if both or neither:
        raise ValueError(f"{len(both)} claims have a statement and a result, {len(neither)} have neither")
    for row in (*inputs.statements.values(), *inputs.settled.values()):
        if row.claim.id not in claims or claims[row.claim.id].ref != row.claim:
            raise ValueError(f"a published record is about claim {row.claim.id}, which differs in the claim set")
    for claim_id, row in inputs.statements.items():
        ground = inputs.grounds.get(row.contract.id)
        if ground is None:
            raise ValueError(f"the statement of claim {claim_id} is about a contract without a model")
        contract, manifest = ground.component.contract, ground.component.manifest
        problems = (check_proposition(row, claims[claim_id], contract, manifest)
                    if row.snapshot.same_source(manifest.snapshot) else check_coverage(row, contract, manifest))
        if problems:
            raise ValueError(f"the statement of claim {claim_id} does not fit this run: {problems[0]}")
