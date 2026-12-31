"""Read what the other Lean jobs of a run published, and refuse records that do not belong together.

A job that failed or left something out is no reason to refuse. Its ``JobState`` says so, and the
claims it did not answer are missing from ``Published.results``.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath
from typing import Any, TypeVar

from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.artifacts import (
    LEAN_BROKEN_DESCRIPTION,
    LEAN_CLAIM_INTAKE,
    LEAN_CLAIM_SET,
    LEAN_COMPARISON_DISAGREEMENT,
    LEAN_COMPONENT_CONTRACT,
    LEAN_CORRESPONDENCE_ROUND_ITEMS,
    LEAN_DESCRIPTION_TESTS,
    LEAN_DETERMINATION_RESULT,
    LEAN_DETERMINATION_ROUND_ITEMS,
    LEAN_FACT_PROOF,
    LEAN_FACT_PROOF_SOURCE,
    LEAN_FACT_ROUND_ITEMS,
    LEAN_FACT_STATEMENT,
    LEAN_FREEZE_ROUND_ITEMS,
    LEAN_FROZEN_PROPOSITION,
    LEAN_FUNCTION_CORRESPONDENCE,
    LEAN_MODEL_DISAGREEMENT,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_ROUND_ITEMS,
    LEAN_OUTSIDE_ANSWER_CHECK,
    LEAN_PROOF_SOURCE,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_STATEMENT_CHECK,
    LEAN_STATEMENT_CHECK_ROUND_ITEMS,
    LEAN_UNFROZEN_RESULT,
)
from appsec_review.jobs.job_lean_determination.inputs import published_tests
from appsec_review.jobs.job_lean_determination.reading import published_documents
from appsec_review.jobs.job_lean_determination.records import DeterminationRoundItems, FactRoundItems
from appsec_review.jobs.job_lean_model_generation.previous import load_previous
from appsec_review.jobs.job_lean_model_generation.settings import JOB_ID as MODEL_JOB, ModelGenerationSettings
from appsec_review.jobs.job_lean_proposition_freeze.inputs import EarlierRound, load_claims, load_inventories
from appsec_review.jobs.job_lean_proposition_freeze.records import FreezeRoundItems
from appsec_review.jobs.job_lean_statement_check.records import (
    QuestionResult,
    StatementCheckRoundItems,
    item_name,
)
from appsec_review.lean.determination.bundle import SavedPart
from appsec_review.lean.determination.claims import ClaimSet
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.facts import FactProof, FactStatement
from appsec_review.lean.determination.identity import Cost, DocumentRef
from appsec_review.lean.determination.inventory import SnapshotInventory
from appsec_review.lean.determination.model import (
    DescriptionTests,
    FunctionCorrespondence,
    ModelDisagreement,
    ModelManifest,
)
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.reuse import earlier_claims
from appsec_review.lean.determination.rounds import RoundItem, add_cost
from appsec_review.lean.determination.run_record import ContractWithoutRound, GapCount, JobState
from appsec_review.lean.determination.statement_check import StatementCheck
from appsec_review.lean.determination.vocabulary import CheckSubject
from appsec_review.lean.extract.compiled_modules import INDEX_NAME
from appsec_review.runtime import JobContext
from appsec_review.runtime.artifacts import Artifact, ResolvedInput
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.storage.atomic import canonical_json_sha256

CONSUMES = (
    LEAN_CLAIM_INTAKE, LEAN_CLAIM_SET,
    LEAN_COMPONENT_CONTRACT, LEAN_SNAPSHOT_INVENTORY, LEAN_MODEL_MANIFEST, LEAN_MODEL_ROUND_ITEMS,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_FUNCTION_CORRESPONDENCE, LEAN_COMPARISON_DISAGREEMENT, LEAN_DESCRIPTION_TESTS, LEAN_CORRESPONDENCE_ROUND_ITEMS,
    LEAN_FROZEN_PROPOSITION, LEAN_UNFROZEN_RESULT, LEAN_FREEZE_ROUND_ITEMS,
    LEAN_STATEMENT_CHECK, LEAN_STATEMENT_CHECK_ROUND_ITEMS,
    LEAN_FACT_STATEMENT, LEAN_FACT_PROOF, LEAN_FACT_PROOF_SOURCE, LEAN_FACT_ROUND_ITEMS,
    LEAN_DETERMINATION_RESULT, LEAN_MODEL_DISAGREEMENT, LEAN_BROKEN_DESCRIPTION,
    LEAN_OUTSIDE_ANSWER_CHECK, LEAN_PROOF_SOURCE, LEAN_DETERMINATION_ROUND_ITEMS)
FREE = Cost(cost_microusd=0)
SUMMARY_NAME = "summary.json"
# The documents in which each job says what it did.
_ROUND_ITEMS = (LEAN_CLAIM_INTAKE, LEAN_MODEL_ROUND_ITEMS, LEAN_CORRESPONDENCE_ROUND_ITEMS, LEAN_FREEZE_ROUND_ITEMS,
                LEAN_STATEMENT_CHECK_ROUND_ITEMS, LEAN_FACT_ROUND_ITEMS, LEAN_DETERMINATION_ROUND_ITEMS)
_Row = TypeVar("_Row")


@dataclass(frozen=True, slots=True)
class Component:
    """One contract with its model, and what the earlier jobs recorded for it alone."""

    contract: ComponentContract
    manifest: ModelManifest
    inventory: SnapshotInventory
    correspondences: tuple[FunctionCorrespondence, ...]
    description_tests: tuple[DescriptionTests, ...]
    checks: tuple[StatementCheck, ...]
    items: tuple[RoundItem, ...]


@dataclass(frozen=True, slots=True)
class Published:
    """Everything of the run. ``results`` and ``unfrozen`` are by claim ID and may lack claims."""

    claims: ClaimSet
    inventories: tuple[SnapshotInventory, ...]
    components: Mapping[str, Component]
    without_round: tuple[ContractWithoutRound, ...]
    propositions: tuple[FrozenProposition, ...]
    unfrozen: Mapping[str, DeterminationResult]
    freeze: FreezeRoundItems | None
    results: Mapping[str, DeterminationResult]
    determination: DeterminationRoundItems | None
    facts: FactRoundItems | None
    fact_statements: Mapping[DocumentRef, FactStatement]
    fact_proofs: Mapping[DocumentRef, FactProof]
    sources: Mapping[str, bytes]
    earlier: tuple[EarlierRound, ...]
    previous_run: DocumentRef | None
    jobs: tuple[JobState, ...]
    disagreements: tuple[ModelDisagreement, ...]


def _read(context: JobContext, artifact: Artifact, read: Callable[[Mapping[str, Any]], _Row]) -> tuple[_Row, ...]:
    return tuple(map(read, published_documents(context, artifact)))


def _one(context: JobContext, artifact: Artifact, read: Callable[[Mapping[str, Any]], _Row]) -> _Row | None:
    rows = _read(context, artifact, read)
    if len(rows) > 1:
        raise ValueError(f"expected one {artifact.name}, found {len(rows)}")
    return rows[0] if rows else None


def _by_ref(rows: Iterable[Any]) -> dict[DocumentRef, Any]:
    return {row.ref: row for row in rows}


def _by_claim(rows: Iterable[DeterminationResult], claims: ClaimSet, what: str) -> dict[str, DeterminationResult]:
    known = {row.ref for row in claims.claims}
    found: dict[str, DeterminationResult] = {}
    for row in rows:
        if row.claim not in known:
            raise ValueError(f"{what} {row.result_id} is about claim {row.claim.id}, which this run does not have")
        if row.claim.id in found:
            raise ValueError(f"claim {row.claim.id} has two {what}s")
        found[row.claim.id] = row
    return found


def model_summary(context: JobContext) -> Mapping[str, Any]:
    """What the model job says became of each contract. Without it a failed contract would go unnoticed."""
    for row in context.inputs(LEAN_MODEL_GENERATION_TOOL_IO):
        if row.relative_path == SUMMARY_NAME:
            document = row.read_json()
            if not isinstance(document, dict) or not isinstance(document.get("components"), list):
                raise ValueError(f"the {SUMMARY_NAME} of {MODEL_JOB} is not one")
            return document
    raise ValueError(f"{MODEL_JOB} did not finish: it left no {SUMMARY_NAME}, so the contracts of this run are "
                     "unknown. A later run can still start from the earlier run")


def compiled_models(context: JobContext) -> tuple[Path, str] | None:
    """Where the model job listed what it compiled, with the digest of that list. None if it compiled nothing."""
    for row in context.inputs(LEAN_MODEL_GENERATION_TOOL_IO):
        if row.relative_path == INDEX_NAME:
            path = Path(row.path)
            return path.parent, hashlib.sha256(path.read_bytes()).hexdigest()
    return None


def _shared_settings(context: JobContext) -> ModelGenerationSettings:
    resolved = configuration_snapshot(context.run_root, context.resolved_config_sha256).document
    return ModelGenerationSettings.from_mapping(resolved["jobs"][MODEL_JOB]["settings"])


def continues_earlier(context: JobContext) -> bool:
    settings = _shared_settings(context)
    return settings.previous_run is not None or bool(settings.previous_rounds)


def _component_items(row: ResolvedInput | None, contract: ComponentContract) -> tuple[RoundItem, ...]:
    """The round items the model job or the correspondence job wrote for one contract."""
    if row is None:
        return ()
    document = row.read_json()
    if DocumentRef.from_mapping(document["contract"], "round items contract") != contract.ref:
        raise ValueError(f"{row.relative_path} is about another version of contract {contract.contract_id}")
    return tuple(RoundItem.from_mapping(item, f"items[{number}]") for number, item in enumerate(document["items"]))


def _checks_of(document: StatementCheckRoundItems | None,
               published: Mapping[DocumentRef, StatementCheck]) -> tuple[StatementCheck, ...]:
    if document is None:
        return ()
    named = dict.fromkeys(row.check for row in document.questions if row.check is not None)
    if missing := [row.id for row in named if row not in published]:
        raise ValueError(f"statement check {missing[0]} is listed for {document.contract.id} but was not published")
    return tuple(published[row] for row in named)


def _components(context: JobContext, builds: Iterable[SnapshotInventory], asked: tuple[StatementCheckRoundItems, ...],
                broken: Iterable[DescriptionTests], answers: Iterable[StatementCheck]) -> dict[str, Component]:
    """Every contract that got a model, by its ID. ``broken`` has the wrong descriptions that searches found.

    ``answers`` about outside functions belong to no contract, so each one gets all of them. A later round
    then still knows a "no" that no result names.
    """
    def folders(artifact: Artifact) -> dict[str, list[ResolvedInput]]:
        found: dict[str, list[ResolvedInput]] = {}
        for row in context.inputs(artifact):
            found.setdefault(PurePosixPath(row.relative_path).parent.as_posix(), []).append(row)
        return found

    manifests = {PurePosixPath(row.relative_path).parent.as_posix(): ModelManifest.from_mapping(row.read_json())
                 for row in context.inputs(LEAN_MODEL_MANIFEST)}
    inventories = _by_ref(builds)
    model_items, compare_items, records = (folders(row) for row in (
        LEAN_MODEL_ROUND_ITEMS, LEAN_CORRESPONDENCE_ROUND_ITEMS, LEAN_FUNCTION_CORRESPONDENCE))
    tests, seen = published_tests(context), {}
    for item in broken:
        seen.setdefault(item.basis.contract_id if item.basis else None, []).append(item)
    checks, documents = _by_ref(_read(context, LEAN_STATEMENT_CHECK, StatementCheck.from_mapping)), {
        row.contract: row for row in asked}
    found: dict[str, Component] = {}
    for row in context.inputs(LEAN_COMPONENT_CONTRACT):
        folder = PurePosixPath(row.relative_path).parent.as_posix()
        contract = ComponentContract.from_mapping(row.read_json())
        manifest = manifests.pop(folder, None)
        if manifest is None:
            continue
        name = contract.contract_id
        if name in found:
            raise ValueError(f"contract {name} was published twice")
        if manifest.contract != contract.ref:
            raise ValueError(f"model {manifest.manifest_id} was made for another version of contract {name}")
        if manifest.inventory not in inventories:
            raise ValueError(f"the inventory of model {manifest.manifest_id} was not published")
        document = documents.pop(contract.ref, None)
        found[name] = Component(
            contract, manifest, inventories[manifest.inventory],
            tuple(FunctionCorrespondence.from_mapping(item.read_json()) for item in records.get(folder, ())),
            (*tests.get(folder, ()), *seen.pop(name, ())),
            (*_checks_of(document, checks), *answers),
            (*(item for rows in (model_items, compare_items)
               for item in _component_items(next(iter(rows.get(folder, ())), None), contract)),
             *(document.items if document else ())))
    if manifests:
        raise ValueError(f"the contract of model {next(iter(manifests.values())).manifest_id} was not published")
    if documents:
        raise ValueError(f"statement checks were made for contract {next(iter(documents)).id}, which has no model")
    if seen:
        raise ValueError(f"a description was found to be wrong for contract {next(iter(seen))}, which has no model")
    return found


def _without_round(context: JobContext, summary: Mapping[str, Any],
                   components: Mapping[str, Component]) -> tuple[ContractWithoutRound, ...]:
    published = {row.contract_id: row.ref for row in _read(context, LEAN_COMPONENT_CONTRACT,
                                                           ComponentContract.from_mapping)}
    missing, known = [], set()
    for row in summary["components"]:
        name = row["contract_id"]
        known.add(name)
        if name in components:
            continue
        if row["status"] == "generated":
            raise ValueError(f"{MODEL_JOB} says it made a model of {name}, but published none")
        ref = published.get(name) or DocumentRef.from_mapping(row["configured_contract"], "configured_contract")
        missing.append(ContractWithoutRound(ref, (row.get("reason") or "The job ended before it came to this one.")[:2000]))
    if strays := sorted(components.keys() - known):
        raise ValueError(f"the {SUMMARY_NAME} of {MODEL_JOB} does not list contract {strays[0]}")
    return tuple(missing)


def nothing_modeled(context: JobContext, summary: Mapping[str, Any]) -> tuple[ContractWithoutRound, ...]:
    """Every contract with the reason why it has no model, if none has one. Otherwise nothing."""
    return () if context.inputs(LEAN_MODEL_MANIFEST) else _without_round(context, summary, {})


def _status(context: JobContext, job_id: str) -> ProducerStatus | None:
    """How the job ended. Of several instances the one that did not do everything counts."""
    found = [ProducerStatus(row["terminal_status"]) for row in context.upstream_statuses(job_id).values()]
    unfinished = [row for row in found if not JobState(job_id, row, (), (), FREE).finished]
    return next(iter((*unfinished, *found)), None)


def _failed_questions(documents: Iterable[StatementCheckRoundItems]) -> Cost:
    """The cost of questions without an answer that no round item has, because there was no earlier answer."""
    total = FREE
    for document in documents:
        counted = {row.subject for row in document.items}
        for row in document.questions:
            name = item_name(row.subject, row.subject_id, row.subject_sha256)
            if row.result is QuestionResult.FAILED and name not in counted:
                total = add_cost(total, row.cost)
    return total


def _job_states(context: JobContext, shared: Mapping[str, Cost]) -> tuple[JobState, ...]:
    states = []
    for artifact in _ROUND_ITEMS:
        gaps = Counter(row.code for _, row in context.iter_upstream_gaps(artifact.job))
        states.append(JobState(
            artifact.job, _status(context, artifact.job),
            tuple(GapCount(code, gaps[code]) for code in sorted(gaps)),
            tuple(sorted(set(map(canonical_json_sha256, published_documents(context, artifact))))),
            shared.get(artifact.job, FREE)))
    return tuple(states)


def _earlier(context: JobContext, claims: ClaimSet) -> tuple[tuple[EarlierRound, ...], DocumentRef | None]:
    run, bundles = load_previous(_shared_settings(context), lambda path: Path(context.repository_root) / path)
    parts: tuple[SavedPart, ...] = (*bundles, *((run.uncovered,) if run else ()))
    return (tuple(EarlierRound(row, None, earlier_claims(row.claims, claims)) for row in parts),
            run.ref if run else None)


def _same_claims(claims: ClaimSet, documents: Iterable[Any]) -> None:
    for row in documents:
        if row.claim_set != claims.ref:
            raise ValueError(f"{type(row).__name__} is about another claim set than the one of this run")


def load_published(context: JobContext, summary: Mapping[str, Any]) -> Published:
    """Refuses only what makes the rest unusable: no claims, no inventory, or records that contradict each other."""
    claims, inventories = load_claims(context), load_inventories(context)
    if claims is None:
        raise ValueError(f"{LEAN_CLAIM_SET.job} published no claims, so there is nothing to save")
    if not inventories:
        raise ValueError("no build of the target was measured, so a later run could not tell what changed since. "
                         "It can still start from the earlier run")
    freeze = _one(context, LEAN_FREEZE_ROUND_ITEMS, FreezeRoundItems.from_mapping)
    facts = _one(context, LEAN_FACT_ROUND_ITEMS, FactRoundItems.from_mapping)
    determination = _one(context, LEAN_DETERMINATION_ROUND_ITEMS, DeterminationRoundItems.from_mapping)
    asked = _read(context, LEAN_STATEMENT_CHECK_ROUND_ITEMS, StatementCheckRoundItems.from_mapping)
    _same_claims(claims, (*asked, *(row for row in (freeze, facts, determination) if row is not None)))
    results = _by_claim(_read(context, LEAN_DETERMINATION_RESULT, DeterminationResult.from_mapping), claims, "result")
    if results and determination is None:
        raise ValueError("results were published without saying what was done for them")
    compared = [DocumentRef.from_mapping(item, "disagreements") for row in published_documents(
        context, LEAN_CORRESPONDENCE_ROUND_ITEMS) for item in row.get("disagreements", ())]
    disagreements = tuple(row for artifact in (LEAN_COMPARISON_DISAGREEMENT, LEAN_MODEL_DISAGREEMENT)
                          for row in _read(context, artifact, ModelDisagreement.from_mapping))
    if {row.ref for row in disagreements} != {*compared, *(determination.disagreements if determination else ())}:
        raise ValueError("a record of a wrong model is missing, so a later run could trust that model again")
    broken = _read(context, LEAN_BROKEN_DESCRIPTION, DescriptionTests.from_mapping)
    if {row.ref for row in broken} != {*(determination.contradictions if determination else ())}:
        raise ValueError("a record of a wrong description is missing, so a later run could trust it again")
    answers = _read(context, LEAN_OUTSIDE_ANSWER_CHECK, StatementCheck.from_mapping)
    if {row.ref for row in answers} != {*(determination.outside_answers if determination else ())}:
        raise ValueError("an answer about an outside function is missing, so a later run could ask again and get another")
    components = _components(context, inventories, asked, broken, answers)
    earlier, previous_run = _earlier(context, claims)
    sources = {hashlib.sha256(row.read_bytes()).hexdigest(): row.read_bytes()
               for artifact in (LEAN_FACT_PROOF_SOURCE, LEAN_PROOF_SOURCE) for row in context.inputs(artifact)}
    return Published(
        claims, inventories, components, _without_round(context, summary, components),
        _read(context, LEAN_FROZEN_PROPOSITION, FrozenProposition.from_mapping),
        _by_claim(_read(context, LEAN_UNFROZEN_RESULT, DeterminationResult.from_mapping), claims, "unfrozen result"),
        freeze, results, determination, facts,
        _by_ref(_read(context, LEAN_FACT_STATEMENT, FactStatement.from_mapping)),
        _by_ref(_read(context, LEAN_FACT_PROOF, FactProof.from_mapping)), sources, earlier, previous_run,
        _job_states(context, {
            LEAN_FREEZE_ROUND_ITEMS.job: freeze.preparation if freeze else FREE,
            LEAN_STATEMENT_CHECK_ROUND_ITEMS.job: _failed_questions(asked),
            LEAN_FACT_ROUND_ITEMS.job: facts.preparation if facts else FREE,
            LEAN_DETERMINATION_ROUND_ITEMS.job: determination.preparation if determination else FREE}),
        disagreements)
