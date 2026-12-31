"""Freeze a Lean statement for every claim before anything searches for a proof or a counterexample."""
from __future__ import annotations

import json
import shutil
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from appsec_review.inference import Infer
from appsec_review.inference import infer as default_infer
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    LEAN_FREEZE_ROUND_ITEMS,
    LEAN_FROZEN_PROPOSITION,
    LEAN_PROPOSITION_FREEZE_TOOL_IO,
    LEAN_UNFROZEN_RESULT,
)
from appsec_review.jobs.job_lean_finding_verification.verifier import build_lean_runner
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.jobs.lean_sources import generated_sources
from appsec_review.lean.asking import recorded
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.vocabulary import Outcome, UndecidedReason
from appsec_review.lean.fleet import FleetExecutor
from appsec_review.runtime import (
    DispatchClass,
    Job,
    JobContext,
    TargetAccess,
    Unit,
    UnitContext,
    UnitExecutor,
)
from appsec_review.storage.atomic import canonical_json_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .author import Author
from .compiler import Compiler
from .freeze import Done, Freezer
from .inputs import (
    CONSUMES,
    Component,
    Inputs,
    load_choice,
    load_claims,
    load_components,
    load_contracts,
    load_rounds,
)
from .records import FreezeRoundItems
from .settings import JOB_ID, PropositionFreezeSettings
from .source import read_source

ROOT = Path(__file__).resolve().parents[4]
PRODUCES = (LEAN_FROZEN_PROPOSITION, LEAN_UNFROZEN_RESULT, LEAN_FREEZE_ROUND_ITEMS, LEAN_PROPOSITION_FREEZE_TOOL_IO)
TOPOLOGY = {"publish": ("statements",)}
UNIT_ID = "publish.statements"
_FAILED = (UndecidedReason.TOOL_FAILURE, UndecidedReason.RESOURCE_LIMIT)


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not PropositionFreezeSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


class _Store:
    """Writes what was asked, answered and compiled for one claim, for later measurement."""

    def __init__(self, job: JobContext) -> None:
        self.job = job

    def __call__(self, folder: str, documents: Mapping[str, Any]) -> None:
        for name in ("request", "answer"):
            if documents.get(name) is not None:
                self.job.write_text(LEAN_PROPOSITION_FREEZE_TOOL_IO, f"{folder}/{name}.json", json.dumps(
                    documents[name], ensure_ascii=False, indent=2, sort_keys=True, default=str) + "\n")
        if documents.get("statement"):
            self.job.write_text(LEAN_PROPOSITION_FREEZE_TOOL_IO, f"{folder}/statement.lean", documents["statement"])
        for number, outcome in enumerate(documents.get("outcomes", ()), 1):
            where = f"{folder}/compile-{number:02d}"
            if outcome.receipt_path is not None and outcome.receipt_path.is_file():
                self.job.write_bytes(LEAN_PROPOSITION_FREEZE_TOOL_IO, f"{where}/receipt.json",
                                     outcome.receipt_path.read_bytes())
            else:
                self.job.write_json(LEAN_PROPOSITION_FREEZE_TOOL_IO, f"{where}/receipt.json", {
                    "schema": LEAN_PROPOSITION_FREEZE_TOOL_IO.schema, "ok": outcome.ok, "status": outcome.status,
                    "exit_code": outcome.exit_code, "error_detail": outcome.error_detail})
            for name in ("stdout", "stderr"):
                if getattr(outcome, name):
                    self.job.write_text(LEAN_PROPOSITION_FREEZE_TOOL_IO, f"{where}/{name}.txt", getattr(outcome, name))


class _Compilers:
    """One compiler for each component, so that equal module names of two models cannot meet."""

    def __init__(self, runner: Callable[[], Any], folder: Path) -> None:
        self._make, self._folder, self._runner = runner, folder, None
        self._rows: dict[str, Compiler] = {}
        self._lock = threading.Lock()

    def __call__(self, component: Component) -> Compiler:
        key = component.manifest.ref.sha256
        with self._lock:
            if self._runner is None:
                self._runner = self._make()
            if key not in self._rows:
                self._rows[key] = Compiler(self._runner, self._folder / key[:16], component.modules)
            return self._rows[key]


def _freeze_all(unit: UnitContext, settings: PropositionFreezeSettings, inputs: Inputs, repository_root: Path,
                infer: Infer, runner_factory: Callable[..., Any] | None) -> tuple[tuple[Done, ...], Cost, Freezer]:
    job, store, scratch = unit.job, _Store(unit.job), unit.unit_root / "scratch"
    compilers = _Compilers(lambda: build_lean_runner(job, settings, repository_root=repository_root,  # type: ignore[arg-type]
                                                     runner_factory=runner_factory,
                                                     executor_factory=FleetExecutor), scratch)
    authors: list[Author] = []
    lock = threading.Lock()

    def author() -> Author:
        with lock:
            if not authors:
                authors.append(Author(repository_root, job.run_root, settings, recorded(infer, unit)))
            return authors[0]

    generated = {row.graph.inventory.ref: generated_sources(job, row.graph.inventory) for row in inputs.components}
    freezer = Freezer(inputs, settings, author, compilers, lambda claim, functions, component: read_source(
        job.target_root, claim, functions, component, settings.max_excerpt_lines,
        generated[component.graph.inventory.ref]), store)
    claims = inputs.claims.claims
    work = [freezer.route(row) for row in claims]
    spent = 0
    for component in inputs.components:
        names = sorted({name for row in work if getattr(row, "component", None) is component
                        for name in freezer.needed_modules(row)})
        if names:
            compiled = compilers(component).prepare(names)
            store(f"preparation/{component.manifest.ref.sha256}", {"outcomes": compiled.outcomes})
            spent += compiled.milliseconds

    def finish(pair: tuple[Claim, Any]) -> Done:
        return freezer.finish(*pair)

    with PublicationThreadPoolExecutor(max_workers=settings.workers, thread_name_prefix="lean-freeze") as pool:
        done = tuple(pool.map(finish, zip(claims, work)))
    # Compiled modules are large. Their sources are inputs of this job or stored with each try.
    shutil.rmtree(scratch, ignore_errors=True)
    return done, Cost(wall_ms=spent, container_ms=spent, cost_microusd=0), freezer


def _gaps(unit: UnitContext, inputs: Inputs, done: tuple[Done, ...]) -> list[Any]:
    """What this run could not examine because something was missing or broke."""
    rows = [(GapCode.INPUT_UNAVAILABLE, row.contract_id, f"no model of {row.contract_id} was published")
            for row in inputs.unmodeled]
    rows += [(GapCode.INPUT_UNAVAILABLE, row.round_id,
              f"this run has no model of {row.contract_id}, so its earlier statements were not reused")
             for row in inputs.rounds if row.plan is None]
    if inputs.choice is None and inputs.contracts:
        rows.append((GapCode.INPUT_UNAVAILABLE, "contract-choice", "contract-choice.json was not published or can't "
                     "be read, so claims about code that several contracts list stay undecided"))
    rows += [(GapCode.PRODUCER_REPORTED_GAP, row.row.claim.sha256, row.row.explanation[:480])
             for row in done if row.row.undecided_reason in _FAILED]
    return [producer_gap(code, text, unit_id=unit.unit_id, scope_id=scope) for code, scope, text in rows]


def _publish(unit: UnitContext, inputs: Inputs, done: tuple[Done, ...], spent: Cost, freezer: Freezer) -> dict[str, Any]:
    job = unit.job
    for row in done:
        artifact = LEAN_FROZEN_PROPOSITION if isinstance(row.record, FrozenProposition) else LEAN_UNFROZEN_RESULT
        job.write_json(artifact, f"{row.record.ref.sha256}.json", row.record.to_dict())
    document = FreezeRoundItems(
        job.run_id, inputs.claims.ref,
        tuple(row.ref for row in inputs.contracts),
        tuple(row.manifest.ref for row in inputs.components),
        tuple(row.round_id for row in inputs.rounds), spent,
        (*(row.item for row in done if row.item is not None), *freezer.ended(inputs.claims.claims)),
        tuple(row.row for row in done)).to_dict()
    job.write_json(LEAN_FREEZE_ROUND_ITEMS, LEAN_FREEZE_ROUND_ITEMS.pattern, document)
    return document


def _unit(repository_root: Path, infer: Infer,
          runner_factory: Callable[..., Any] | None) -> Callable[[UnitContext], Mapping[str, Any]]:
    def freeze(unit: UnitContext) -> Mapping[str, Any]:
        job = unit.job
        settings = PropositionFreezeSettings.from_mapping(job.config.settings)
        contracts = load_contracts(job)
        if not contracts:
            return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "sha256": None, "gaps": []}
        claims = load_claims(job)
        if claims is None:
            raise ValueError("no lean_claim_set was published")
        components, unmodeled = load_components(job, contracts)
        rounds = load_rounds(job, repository_root, claims, components)
        inputs = Inputs(claims, components, unmodeled, rounds, load_choice(job, contracts))
        done, spent, freezer = _freeze_all(unit, settings, inputs, repository_root, infer, runner_factory)
        document = _publish(unit, inputs, done, spent, freezer)
        gaps = _gaps(unit, inputs, done)
        frozen = sum(isinstance(row.record, FrozenProposition) for row in done)
        return {"terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if gaps else ProducerStatus.SUCCEEDED).value,
                "sha256": canonical_json_sha256(document), "claims": len(done), "frozen": frozen,
                "undecided": len(done) - frozen, "gaps": gaps}
    return freeze


def _job_status(_: JobContext, result: Mapping[str, Any]) -> Mapping[str, Any]:
    """The unit executor reports a target without a component contract as a success."""
    status = result.get("outputs", {}).get(UNIT_ID, {}).get("terminal_status")
    return {**result, "terminal_status": status} if status == ProducerStatus.NOT_APPLICABLE.value else result


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    """Every claim has exactly one readable record, and the round items name it."""
    if result is None:
        raise ValueError("the job reported no result")
    expected = result["outputs"][UNIT_ID]["sha256"]
    frozen, unfrozen = (sorted(context.output_dir(row).glob("*.json"))
                        for row in (LEAN_FROZEN_PROPOSITION, LEAN_UNFROZEN_RESULT))
    if expected is None:
        if frozen or unfrozen:
            raise ValueError("records were published without round items")
        return
    document = json.loads(context.output_file(LEAN_FREEZE_ROUND_ITEMS, LEAN_FREEZE_ROUND_ITEMS.pattern)
                          .read_bytes())
    if canonical_json_sha256(document) != expected:
        raise ValueError("the round items changed after they were written")
    items = FreezeRoundItems.from_mapping(document)
    if items.run_id != context.run_id:
        raise ValueError("the round items belong to another run")
    records: dict[Any, Any] = {}
    for path, kind in [*((row, FrozenProposition) for row in frozen),
                       *((row, DeterminationResult) for row in unfrozen)]:
        record = kind.from_mapping(json.loads(path.read_bytes()))
        if path.stem != record.ref.sha256:
            raise ValueError(f"{path.name} is not named after its record")
        if isinstance(record, DeterminationResult) and (
                record.outcome is not Outcome.UNDECIDED or record.proposition is not None):
            raise ValueError(f"{path.name} decides a claim, which this job must not do")
        records[record.ref] = record
    claims = load_claims(context)
    if claims is None or sorted(row.claim.id for row in items.claims) != sorted(
            row.claim_id for row in claims.claims):
        raise ValueError("the round items do not list every claim exactly once")
    named = {row.record: row for row in items.claims}
    if set(named) != set(records) or len(named) != len(items.claims):
        raise ValueError("a claim does not have exactly one record")
    for ref, row in named.items():
        if records[ref].claim != row.claim or isinstance(records[ref], FrozenProposition) != (
                row.undecided_reason is None):
            raise ValueError(f"the record of {row.claim.id} does not match its row")


def build_job(*, infer: Infer = default_infer,
              runner_factory: Callable[..., Any] | None = None, repository_root: Path = ROOT) -> Job:
    units = (Unit(UNIT_ID, _unit(repository_root, infer, runner_factory)),)
    return Job(
        JOB_ID, "lean_proposition_freeze", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.CHECKOUT,
        dispatch=DispatchClass.REVIEW_GRAPH, input_validators=(_validate_input,),
        output_validators=(_validate_output,), result_transform=_job_status,
        schema_identity=LEAN_FREEZE_ROUND_ITEMS.schema,
        external_input_identity=lean_code_identity(JOB_ID),
    )
