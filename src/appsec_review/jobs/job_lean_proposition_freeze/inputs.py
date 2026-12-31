"""Load the claims, the models and the earlier rounds, and refuse any that do not belong together."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from appsec_review.jobs.artifacts import (
    LEAN_CLAIM_SET,
    LEAN_COMPONENT_CONTRACT,
    LEAN_CONTRACT_CHOICE,
    LEAN_GENERATED_SOURCES,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_PACKAGE,
    LEAN_SNAPSHOT_INVENTORY,
)
from appsec_review.jobs.job_lean_model_generation.previous import load_previous
from appsec_review.jobs.job_lean_model_generation.rounds import outside_digests
from appsec_review.jobs.job_lean_model_generation.settings import ModelGenerationSettings
from appsec_review.lean.determination.answering import ContractChoice, choose_contracts
from appsec_review.lean.determination.bundle import RoundBundle, SavedPart
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.model import ModelManifest, check_manifest
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import EarlierDecision
from appsec_review.lean.determination.reuse import earlier_claims
from appsec_review.lean.determination.run_record import SavedRun
from appsec_review.lean.determination.triage import ModeledComponent
from appsec_review.lean.determination.upkeep import (
    ClaimUpkeep,
    UpkeepPlan,
    plan_uncovered,
    plan_upkeep,
    uncovered_cases,
)
from appsec_review.lean.determination.vocabulary import TraceStatus
from appsec_review.lean.extract.library import support_digest
from appsec_review.runtime import JobContext
from appsec_review.runtime.artifacts import ResolvedInput

CONSUMES = (LEAN_CLAIM_SET, LEAN_COMPONENT_CONTRACT, LEAN_CONTRACT_CHOICE, LEAN_SNAPSHOT_INVENTORY, LEAN_MODEL_MANIFEST,
            LEAN_MODEL_PACKAGE, LEAN_GENERATED_SOURCES)
_MODEL_JOB = LEAN_MODEL_MANIFEST.job
# Statements do not depend on the proof checker or its settings. The job that decides plans again with them.
_NO_CHECKER = Tool("not-used-for-statements", "0", "0" * 64)


@dataclass(frozen=True, slots=True)
class Component:
    """One contract with its model. ``modules`` holds the generated Lean text by module name."""

    contract: ComponentContract
    manifest: ModelManifest
    graph: CallGraph
    modules: Mapping[str, str]

    @property
    def modeled(self) -> ModeledComponent:
        return ModeledComponent(self.contract, self.manifest, self.graph)


@dataclass(frozen=True, slots=True)
class EarlierRound:
    """A finished round, or the claims of the previous run that no round had.

    ``contract_id`` is null for those claims. ``plan`` is null when this run has no model of the
    round's component. ``claims`` gives the earlier ID of each current claim that the round already had.
    ``not_followed`` says by earlier ID why a claim has no current code, if the round's build was not
    measured this time.
    """

    bundle: SavedPart
    plan: UpkeepPlan | None
    claims: Mapping[str, str]
    not_followed: Mapping[str, str] = field(default_factory=dict)

    @property
    def contract_id(self) -> str | None:
        return self.bundle.contract_id

    @property
    def round_id(self) -> str:
        return self.bundle.round_id

    def upkeep(self, claim: Claim) -> ClaimUpkeep | None:
        return self.plan.claim(self.claims[claim.claim_id]) if self.plan and claim.claim_id in self.claims else None

    def decision(self, claim: Claim) -> EarlierDecision | None:
        """What the round decided about a claim."""
        earlier = self.claims.get(claim.claim_id)
        if earlier is None:
            return None
        planned = self.upkeep(claim)
        if planned is not None:
            return planned.previous
        rows = [row for row in self.bundle.results if row.claim.id == earlier]
        return EarlierDecision.of(rows[0], self.round_id) if rows else None

    def statement(self, claim: Claim) -> FrozenProposition | None:
        """The statement the round had for a claim."""
        earlier = self.claims.get(claim.claim_id)
        return next((row for row in self.bundle.propositions if row.claim.id == earlier), None)


@dataclass(frozen=True, slots=True)
class Inputs:
    """``unmodeled`` holds contracts whose model was not published. ``choice`` is None if it was not published."""

    claims: ClaimSet
    components: tuple[Component, ...]
    unmodeled: tuple[ComponentContract, ...]
    rounds: tuple[EarlierRound, ...]
    choice: ContractChoice | None

    @property
    def contracts(self) -> tuple[ComponentContract, ...]:
        return tuple(sorted((*(row.contract for row in self.components), *self.unmodeled),
                            key=lambda row: row.contract_id))

    @property
    def answering(self) -> ContractChoice:
        """The published choice, or one in which no contract answers for a function that several list."""
        return self.choice or choose_contracts(self.contracts, None)


def resolved_configuration(run_root: Path) -> dict[str, Any]:
    for name in ("resolved.json", "resolved-configuration.json"):
        path = run_root / "data" / "configuration" / name
        if path.is_file():
            document = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(document, dict):
                return document
    return {}


def load_contracts(context: JobContext) -> tuple[ComponentContract, ...]:
    contracts = tuple(ComponentContract.from_mapping(row.read_json()) for row in context.inputs(LEAN_COMPONENT_CONTRACT))
    if len({row.contract_id for row in contracts}) != len(contracts):
        raise ValueError("two published component contracts have the same ID")
    return tuple(sorted(contracts, key=lambda row: row.contract_id))


def load_choice(context: JobContext, contracts: Iterable[ComponentContract]) -> ContractChoice | None:
    """Which contract answers for a function that several of them list. Null when nothing readable says so."""
    rows = context.inputs(LEAN_CONTRACT_CHOICE)
    if len(rows) > 1:
        raise ValueError(f"expected one contract choice, found {len(rows)}")
    try:
        choice = ContractChoice.from_mapping(rows[0].read_json()) if rows else None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if choice is not None and (
            strays := {row.contract_id for row in contracts} - {row.contract_id for row in choice.contracts}):
        raise ValueError(f"the contract choice does not know the published contract {min(strays)}")
    return choice


def load_claims(context: JobContext) -> ClaimSet | None:
    rows = context.inputs(LEAN_CLAIM_SET)
    if len(rows) > 1:
        raise ValueError(f"expected one claim set, found {len(rows)}")
    return ClaimSet.from_mapping(rows[0].read_json()) if rows else None


def _modules(manifest: ModelManifest, package: Iterable[ResolvedInput]) -> dict[str, str]:
    """The manifest's modules by name. Each is looked up by its path and digest in the packages."""
    found: dict[tuple[str, str], str] = {}
    for row in package:
        content = row.read_bytes()
        inside = "/".join(Path(row.relative_path).parts[1:])
        found[inside, hashlib.sha256(content).hexdigest()] = content.decode()
    missing = [row.path for row in manifest.modules if (row.path, row.sha256) not in found]
    if missing:
        raise ValueError(f"the published package of {manifest.manifest_id} lacks {len(missing)} modules with the "
                         f"digest its manifest gives, such as {missing[0]}")
    if support_digest() != manifest.support_library.sha256:
        raise ValueError(f"{manifest.manifest_id} was generated for another version of the support library")
    return {row.module: found[row.path, row.sha256] for row in manifest.modules}


def load_inventories(context: JobContext) -> tuple[SnapshotInventory, ...]:
    """The function inventory of each build profile."""
    return tuple(SnapshotInventory.from_mapping(row.read_json()) for row in context.inputs(LEAN_SNAPSHOT_INVENTORY))


def load_components(context: JobContext, contracts: tuple[ComponentContract, ...],
                    ) -> tuple[tuple[Component, ...], tuple[ComponentContract, ...]]:
    manifests = [ModelManifest.from_mapping(row.read_json()) for row in context.inputs(LEAN_MODEL_MANIFEST)]
    inventories = {row.ref: row for row in load_inventories(context)}
    package = context.inputs(LEAN_MODEL_PACKAGE)
    strays = [row.manifest_id for row in manifests if row.contract not in {item.ref for item in contracts}]
    if strays:
        raise ValueError(f"model {strays[0]} belongs to no published component contract")
    components, unmodeled = [], []
    for contract in contracts:
        models = [row for row in manifests if row.contract == contract.ref]
        if not models:
            unmodeled.append(contract)
            continue
        if len(models) > 1:
            raise ValueError(f"{contract.contract_id} has {len(models)} models")
        manifest = models[0]
        if manifest.inventory not in inventories:
            raise ValueError(f"the inventory of model {manifest.manifest_id} was not published")
        if problems := check_manifest(manifest, contract):
            raise ValueError(f"model {manifest.manifest_id} does not fit its contract: {'; '.join(problems)}")
        components.append(Component(contract, manifest, CallGraph(inventories[manifest.inventory]),
                                    _modules(manifest, package)))
    return tuple(components), tuple(unmodeled)


def load_rounds(context: JobContext, repository_root: Path, claims: ClaimSet,
                components: Iterable[Component]) -> tuple[EarlierRound, ...]:
    """The rounds the model job continued from, then the claims that none of them had.

    One that cannot be used fails the job, since its decisions would be lost.
    """
    shared = resolved_configuration(context.run_root).get("jobs", {}).get(_MODEL_JOB)
    if shared is None:
        return ()
    run, bundles = load_previous(ModelGenerationSettings.from_mapping(shared["settings"]),
                                 lambda path: repository_root / path)
    return earlier_rounds(run, bundles, claims, components, load_inventories(context) if run or bundles else ())


def earlier_rounds(run: SavedRun | None, bundles: Iterable[RoundBundle], claims: ClaimSet,
                   components: Iterable[Component], inventories: Iterable[SnapshotInventory] = (),
                   ) -> tuple[EarlierRound, ...]:
    """What this run may keep of each saved round. ``inventories`` are the current ones of every build."""
    modeled = {row.contract.contract_id: row for row in components}
    builds = {row.build_profile: row for row in inventories}
    rounds = []
    for bundle in bundles:
        component = modeled.get(bundle.contract_id)
        plan = component and plan_upkeep(bundle, DecisionState(
            component.contract, component.manifest, component.graph, {}, _NO_CHECKER, "0" * 64, "0" * 64),
            outside_digests(component.contract, component.manifest))
        lost = component is None and bundle.inventory.build_profile not in builds
        rounds.append(EarlierRound(bundle, plan, earlier_claims(bundle.claims, claims), {
            name: row.followed.reason for name, row in uncovered_cases(bundle, map(CallGraph, builds.values())).items()
            if row.followed.status is TraceStatus.UNKNOWN} if lost else {}))
    if run is not None:
        plan = plan_uncovered(run.uncovered, [CallGraph(row) for row in builds.values()])
        rounds.append(EarlierRound(run.uncovered, plan, earlier_claims(run.uncovered.claims, claims)))
    return tuple(rounds)
