"""What the published records of this run and of earlier rounds say about each claim."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, cast

from appsec_review.jobs.artifacts import (
    LEAN_CLAIM_SET,
    LEAN_COMPARISON_DISAGREEMENT,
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
from appsec_review.jobs.job_lean_model_generation.settings import JOB_ID as MODEL_JOB_ID
from appsec_review.jobs.job_lean_proposition_freeze.inputs import (
    Component,
    EarlierRound,
    load_components,
    load_contracts,
    load_inventories,
    load_rounds,
    resolved_configuration,
)
from appsec_review.lean.determination.bundle import contradicting, disagreeing, recorded_clearances
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import ComparedPart, index_tests
from appsec_review.lean.determination.disagreements import KnownDisagreements, ModeledPart
from appsec_review.lean.determination.facts import FactProof, index_facts
from appsec_review.lean.determination.identity import Agent, DocumentRef, Tool
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import DescriptionTests, FunctionCorrespondence, ModelDisagreement
from appsec_review.lean.determination.proposition import FrozenProposition, check_coverage, check_proposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.statement_check import StatementCheck, index_checks, index_failures
from appsec_review.lean.determination.upkeep import kept_state, plan_upkeep
from appsec_review.lean.determination.vocabulary import CheckSubject
from appsec_review.lean.proof_library import proof_library_digest
from appsec_review.runtime import JobContext

from .reading import Lost, Reader, UNREADABLE, folder_of
from .records import FactRoundItems

#: What both the job for facts and the job for claims read.
CONSUMES = (
    LEAN_CLAIM_SET, LEAN_COMPONENT_CONTRACT, LEAN_SNAPSHOT_INVENTORY, LEAN_MODEL_MANIFEST, LEAN_MODEL_PACKAGE,
    LEAN_MODEL_GENERATION_TOOL_IO, LEAN_FUNCTION_CORRESPONDENCE, LEAN_CORRESPONDENCE_ROUND_ITEMS,
    LEAN_COMPARISON_DISAGREEMENT, LEAN_DESCRIPTION_TESTS, LEAN_FROZEN_PROPOSITION, LEAN_UNFROZEN_RESULT,
    LEAN_STATEMENT_CHECK,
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
    """``statements``, ``settled`` and ``unusable`` divide the claims.

    Each claim has a frozen statement, a finished result, or the reason why neither can be used. ``builds`` has
    the current functions of every build profile, also of those no component uses. ``lost`` is what could not be
    read.
    """

    claims: ClaimSet
    grounds: Mapping[str, Ground]
    unmodeled: tuple[ComponentContract, ...]
    rounds: tuple[EarlierRound, ...]
    builds: Mapping[str, CallGraph] = field(default_factory=dict)
    statements: Mapping[str, FrozenProposition] = field(default_factory=dict)
    settled: Mapping[str, DeterminationResult] = field(default_factory=dict)
    unusable: Mapping[str, str] = field(default_factory=dict)
    lost: tuple[Lost, ...] = ()

    def earlier(self, claim: Claim, contract_id: str | None) -> EarlierRound | None:
        """The round whose decision about the claim this run continues, when several had the claim."""
        known = [row for row in self.rounds if row.decision(claim) is not None]
        return min(known, key=lambda row: (row.contract_id != contract_id, row.statement(claim) is None),
                   default=None)


def _compared(reader: Reader) -> tuple[dict[str, tuple[Mapping[str, Any], dict[str, FunctionCorrespondence]]],
                                       tuple[ModelDisagreement, ...]]:
    """What the comparison published for each component folder, and every input on which a model was wrong.

    Such an input counts for each function that ran, in all contracts. If a record of one is lost, nobody knows
    which functions those were, so no function of this run counts as compared. If a list of them can't be read,
    nobody knows whether one is lost.
    """
    records: dict[str, dict[str, FunctionCorrespondence]] = {}
    for row, record in reader.records(
            LEAN_FUNCTION_CORRESPONDENCE, FunctionCorrespondence.from_mapping,
            "Their functions count as not compared, so no claim that rests on one of them can be refuted.")[0]:
        records.setdefault(folder_of(row), {})[record.function_id] = record
    items, unlisted = reader.records(
        LEAN_CORRESPONDENCE_ROUND_ITEMS, _round_items,
        "The component counts as not compared, so no claim about it can be refuted or confirmed. It also lists the "
        "inputs on which a model was wrong, so no claim of any contract can be refuted in this run.")
    effect = "Nobody can tell which models it says are wrong, so no claim of any contract can be refuted in this run."
    found, broken = reader.records(LEAN_COMPARISON_DISAGREEMENT, ModelDisagreement.from_mapping, effect)
    differing = tuple(row for _, row in found)
    missing = {row for _, document in items for row in _listed(document)} - {row.ref for row in differing}
    if missing and not broken:
        reader.lost.append(Lost(LEAN_COMPARISON_DISAGREEMENT.name, (
            f"{len(missing)} record(s) of {LEAN_COMPARISON_DISAGREEMENT.name} are listed but were not published. {effect}")))
    if missing or broken or unlisted:
        records = {}
    return {folder_of(row): (document, records.get(folder_of(row), {})) for row, document in items}, differing


def _round_items(document: Any) -> Mapping[str, Any]:
    if not isinstance(document, Mapping):
        raise ValueError("it is not an object")
    if not _is_digest(document["native_environment_sha256"]):
        raise ValueError("native_environment_sha256 is not a SHA-256 digest")
    _listed(document)
    return document


def _listed(document: Mapping[str, Any]) -> list[DocumentRef]:
    return [DocumentRef.from_mapping(row, "disagreements") for row in document.get("disagreements", ())]


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def published_tests(context: JobContext) -> dict[str, tuple[DescriptionTests, ...]]:
    """What the comparison published about descriptions, by component folder.

    A document that can't be read is left out. Its function was compared, so the tests then count as missing.
    """
    found: dict[str, tuple[DescriptionTests, ...]] = {}
    for row in context.inputs(LEAN_DESCRIPTION_TESTS):
        try:
            tests = DescriptionTests.from_mapping(row.read_json())
        except UNREADABLE:
            continue
        folder = folder_of(row)
        found[folder] = (*found.get(folder, ()), tests)
    return found


def recorded_checks(reader: Reader, rounds: Iterable[EarlierRound]) -> list[StatementCheck]:
    """Every independent answer of this run and of the earlier rounds, once each and oldest first.

    The worst answer to a question stands. A record that can't be read may have been that answer, so no other one
    counts for its question either. If it doesn't even say which question it answers, none counts at all.
    """
    rows = [row for earlier in rounds for row in getattr(earlier.bundle, "statement_checks", ())]
    known = {row.ref for row in rows}
    current, broken = reader.records(
        LEAN_STATEMENT_CHECK, StatementCheck.from_mapping,
        "They may have said no, so other answers to the same questions don't count, and a claim that needs one stays "
        "undecided.")
    questions = {_question(row) for row in broken}
    if None in questions:
        reader.lost.append(Lost(LEAN_STATEMENT_CHECK.name, "One of these records doesn't even say what was asked, so no "
                                "independent answer counts in this run, not even those of earlier rounds."))
        return []
    return [row for row in (*rows, *(row for _, row in current if row.ref not in known))
            if row.subject_sha256 not in questions]


def _question(row: Any) -> str | None:
    """What a damaged answer was about, if that much can still be read."""
    try:
        digest = row.read_json()["subject_sha256"]
    except UNREADABLE:
        return None
    return digest if _is_digest(digest) else None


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
    reader = Reader(context)
    folders = {ComponentContract.from_mapping(row.read_json()).contract_id: folder_of(row)
               for row in context.inputs(LEAN_COMPONENT_CONTRACT)}
    components, unmodeled = load_components(context, load_contracts(context))
    rounds = load_rounds(context, Path(context.repository_root), claims, components)
    if MODEL_JOB_ID not in resolved_configuration(context.run_root).get("jobs", {}):
        reader.lost.append(Lost("previous_rounds", f"the configuration of this run has no settings of {MODEL_JOB_ID}, "
                                "so nobody can tell which earlier rounds it continues, and none was used"))
    compared, differing = _compared(reader)
    answers = recorded_checks(reader, rounds)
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
    known = KnownDisagreements.of((*(row for earlier in rounds for row in disagreeing(earlier.bundle)), *differing),
                                  modeled_parts(grounds), recorded_clearances(earlier.bundle for earlier in rounds))
    grounds = {name: replace(row, state=replace(row.state, description_tests=recorded, disagreements=known))
               for name, row in grounds.items()}
    inputs = Inputs(
        claims, connected(grounds), unmodeled, _planned(rounds, grounds, statement_checkers),
        MappingProxyType({row.build_profile: CallGraph(row) for row in load_inventories(context)}))
    return _divided(inputs, reader)


def modeled_parts(grounds: Mapping[str, Ground]) -> tuple[ModeledPart, ...]:
    return tuple(ModeledPart(row.state.manifest, row.state.graph, row.state.correspondences.values())
                 for row in grounds.values())


def with_facts(reader: Reader, inputs: Inputs) -> tuple[Inputs, FactRoundItems | None]:
    """The inputs with the published records about facts, and what the job for facts says about its run."""
    effect = "Those facts count as not proved, so no claim that rests on one can be refuted."
    found = reader.records(LEAN_FACT_ROUND_ITEMS, FactRoundItems.from_mapping, effect)[0]
    if not found:
        return inputs, None
    items = found[0][1]
    if items.claim_set != inputs.claims.ref or items.models != tuple(
            row.component.manifest.ref for row in inputs.grounds.values()):
        reader.lost.append(Lost(LEAN_FACT_ROUND_ITEMS.name,
                                f"the published facts were proved for other claims or models. {effect}"))
        return inputs, None
    proofs = {row.ref: row for _, row in reader.records(LEAN_FACT_PROOF, FactProof.from_mapping, effect)[0]}
    records = {name: [proofs[row.proof] for row in items.facts if row.contract_id == name and row.proof in proofs]
               for name in inputs.grounds}
    return replace(inputs, grounds=connected({name: replace(ground, state=replace(ground.state, facts=index_facts(
        records[name], ground.state.checker, ground.state.proof_library_sha256)))
        for name, ground in inputs.grounds.items()})), items


def _divided(inputs: Inputs, reader: Reader) -> Inputs:
    """Give every claim its statement, its finished result, or the reason why it has neither."""
    effect = "The claims of these records stay undecided."
    found: dict[str, list[FrozenProposition | DeterminationResult]] = defaultdict(list)
    for artifact, kind in ((LEAN_FROZEN_PROPOSITION, FrozenProposition), (LEAN_UNFROZEN_RESULT, DeterminationResult)):
        for _, row in reader.records(artifact, kind.from_mapping, effect)[0]:
            found[row.claim.id].append(row)
    statements, settled, unusable = {}, {}, {}
    for claim in inputs.claims.claims:
        rows = found.pop(claim.claim_id, [])
        if why := _misfit(rows, claim, inputs.grounds):
            unusable[claim.claim_id] = why
        elif isinstance(rows[0], FrozenProposition):
            statements[claim.claim_id] = rows[0]
        else:
            settled[claim.claim_id] = rows[0]
    if found:
        reader.lost.append(Lost("claims", f"{LEAN_FROZEN_PROPOSITION.job} published records about {len(found)} claim(s) that "
                                f"this run doesn't have, such as {min(found)}. They were not used"))
    return replace(inputs, statements=statements, settled=cast(dict[str, DeterminationResult], settled), unusable=unusable,
                   lost=(*inputs.lost, *reader.lost))


def _misfit(rows: list[FrozenProposition | DeterminationResult], claim: Claim, grounds: Mapping[str, Ground]) -> str | None:
    """Why a claim can't be worked on with the records published for it.

    The freeze job keeps a statement of an earlier run when nothing it was written from changed. Such a statement
    names the contract and model of that run.
    """
    source = LEAN_FROZEN_PROPOSITION.job
    if not rows:
        return f"{source} published no readable statement or result for this claim."
    if len(rows) > 1:
        return f"{source} published {len(rows)} records for this claim, so it is not clear which one counts."
    row = rows[0]
    if row.claim != claim.ref:
        return f"What {source} published is about another version of this claim."
    if not isinstance(row, FrozenProposition):
        return None
    ground = grounds.get(row.contract.id)
    if ground is None:
        return f"The statement of this claim is about {row.contract.id}, which has no model in this run."
    contract, manifest = ground.component.contract, ground.component.manifest
    problems = (check_proposition(row, claim, contract, manifest)
                if row.snapshot.same_source(manifest.snapshot) else check_coverage(row, contract, manifest))
    return f"The statement of this claim does not fit this run: {problems[0]}" if problems else None
