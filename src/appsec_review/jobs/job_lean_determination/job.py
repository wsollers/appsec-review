"""Decide every claim: carry over what still holds, look for a failing input, and then for a proof."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Protocol

from appsec_review.inference import Infer, ModelRequest, ModelResult, ReviewModelRequest
from appsec_review.inference import infer as default_infer
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    LEAN_DETERMINATION_RESULT,
    LEAN_DETERMINATION_ROUND_ITEMS,
    LEAN_DETERMINATION_TOOL_IO,
    LEAN_FACT_PROOF,
    LEAN_FACT_STATEMENT,
    LEAN_PROOF_SOURCE,
)
from appsec_review.jobs.job_lean_proposition_freeze.inputs import load_claims, load_contracts, resolved_configuration
from appsec_review.jobs.job_lean_statement_check.asking import Checker
from appsec_review.jobs.job_lean_statement_check.settings import JOB_ID as CHECK_JOB_ID, StatementCheckSettings
from appsec_review.lean.determination.acceptance import check_complete
from appsec_review.lean.determination.counterexample import Budget
from appsec_review.lean.determination.facts import FactProof, FactStatement
from appsec_review.lean.determination.identity import Cost, Tool
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.vocabulary import UndecidedReason
from appsec_review.observability.model_calls import call_model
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

from .decide import Decider
from .facts import Fact, FactProver
from .inputs import CONSUMES, Ground, Inputs, load_inputs
from .measure import Meter, Preparation, added_up
from .outcome import Case
from .proving import ProofSearch, ProofWriter
from .records import ClaimRow, DeterminationRoundItems, LeanUse, ObstacleRow, Route
from .settings import JOB_ID, DeterminationSettings
from .tools import Workshop

PRODUCES = (LEAN_DETERMINATION_RESULT, LEAN_FACT_STATEMENT, LEAN_FACT_PROOF, LEAN_PROOF_SOURCE,
            LEAN_DETERMINATION_ROUND_ITEMS, LEAN_DETERMINATION_TOOL_IO)
TOPOLOGY = {"publish": ("decisions",)}
UNIT_ID = "publish.decisions"
_FAILED = (UndecidedReason.TOOL_FAILURE, UndecidedReason.RESOURCE_LIMIT)


class Toolbox(Protocol):
    """What ``Workshop`` offers to this job."""

    def proof_checker(self) -> Tool: ...
    def tools(self, ground: Ground) -> Any: ...
    def close(self) -> None: ...


OpenToolbox = Callable[[UnitContext, Mapping[str, Any], Budget, Meter], Toolbox]


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not DeterminationSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


class _Store:
    """Keeps what was asked, answered and run for each claim, for later measurement."""

    def __init__(self, job: JobContext) -> None:
        self.job = job

    def text(self, name: str, text: str) -> None:
        self.job.write_text(LEAN_DETERMINATION_TOOL_IO, name, text)

    def files(self, folder: str, root: Path, paths: Iterable[Path]) -> None:
        for path in dict.fromkeys(paths):
            self.job.write_bytes(LEAN_DETERMINATION_TOOL_IO, f"{folder}/{path.relative_to(root).as_posix()}",
                                 path.read_bytes())

    def document(self, name: str, document: Mapping[str, Any]) -> str:
        path = self.job.write_json(LEAN_DETERMINATION_TOOL_IO, name, document)
        return hashlib.sha256(path.read_bytes()).hexdigest()


def _sources(rows: Iterable[DeterminationResult | FactProof], inputs: Inputs, search: ProofSearch) -> dict[str, bytes]:
    """The text of every proof that a published record names."""
    known: dict[str, bytes] = {}
    for earlier in inputs.rounds:
        known.update(getattr(earlier.bundle, "sources", {}))
    known.update(search.sources)
    return {row.proof.proof_source_sha256: known[row.proof.proof_source_sha256]
            for row in rows if row.proof is not None}


def _claim_row(case: Case) -> ClaimRow:
    result, settled = case.result, case.route is Route.SETTLED
    changes = case.upkeep.decision.changes if case.upkeep is not None else ()
    item = RoundItem.for_decision(result, () if settled or case.route is Route.KEPT else changes)
    return ClaimRow(
        case.contract_id, case.claim.ref, case.route, result.outcome, result.undecided_reason, item,
        Cost(cost_microusd=0) if settled else result.cost, sum((row.lean for row in case.steps), LeanUse()),
        tuple(ObstacleRow(row.reason, row.subject, row.text) for row in case.obstacles), tuple(case.steps))


def _publish(job: JobContext, inputs: Inputs, facts: Sequence[Fact], cases: Sequence[Case], search: ProofSearch,
             preparation: Preparation, settings_sha256: str) -> dict[str, Any]:
    results = [row.result for row in cases]
    problems = check_complete(inputs.claims, results)
    if problems:
        raise ValueError("; ".join(problems[:20]))
    statements = {row.statement.ref.sha256: row.statement for row in facts}
    proofs = {row.record.ref.sha256: row.record for row in facts}
    for artifact, rows in ((LEAN_DETERMINATION_RESULT, {row.ref.sha256: row for row in results}),
                           (LEAN_FACT_STATEMENT, statements), (LEAN_FACT_PROOF, proofs)):
        for name, row in rows.items():
            job.write_json(artifact, f"{name}.json", row.to_dict())
    for name, source in _sources([*results, *proofs.values()], inputs, search).items():
        job.write_bytes(LEAN_PROOF_SOURCE, f"{name}.lean", source)
    spent, lean = added_up(preparation.done)
    contracts = [*(row.component.contract for row in inputs.grounds.values()), *inputs.unmodeled]
    document = DeterminationRoundItems(
        job.run_id, inputs.claims.ref, tuple(row.ref for row in sorted(contracts, key=lambda row: row.contract_id)),
        tuple(row.component.manifest.ref for row in inputs.grounds.values()),
        tuple(row.round_id for row in inputs.rounds), settings_sha256, spent, lean,
        tuple(row.row for row in facts), tuple(_claim_row(row) for row in cases)).to_dict()
    job.write_json(LEAN_DETERMINATION_ROUND_ITEMS, LEAN_DETERMINATION_ROUND_ITEMS.pattern, document)
    return document


def _gaps(unit: UnitContext, inputs: Inputs, facts: Sequence[Fact], cases: Sequence[Case]) -> list[Any]:
    """What this run could not examine because something was missing or broke."""
    rows = [(GapCode.INPUT_UNAVAILABLE, row.contract_id, f"no model of {row.contract_id} was published")
            for row in inputs.unmodeled]
    rows += [(GapCode.INPUT_UNAVAILABLE, row.round_id,
              f"this run has no model of {row.contract_id}, so its earlier decisions were not reused")
             for row in inputs.rounds if row.plan is None and row.contract_id is not None]
    rows += [(GapCode.PRODUCER_REPORTED_GAP, row.statement.ref.sha256, row.record.detail[:480])
             for row in facts if row.record.unfinished and row.pointless is None and row.first is None]
    rows += [(GapCode.PRODUCER_REPORTED_GAP, row.claim.ref.sha256, row.result.explanation[:480])
             for row in cases if row.result.undecided_reason in _FAILED]
    return [producer_gap(code, text, unit_id=unit.unit_id, scope_id=scope) for code, scope, text in rows]


def _recorded(infer: Infer, unit: UnitContext) -> Infer:
    """Every call with its cost in the telemetry of the run, which is there even if this attempt never ends."""
    def call(request: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        job = unit.job
        return call_model(infer, request, timeout_seconds=timeout_seconds, run_root=Path(job.run_root),
                          run_id=job.run_id, job_id=JOB_ID, attempt_id=job.attempt_id, step_id=unit.step_id,
                          task_id=unit.task_id, retry_count=getattr(request, "remediation_attempt", 0))
    return call


def _decide_all(unit: UnitContext, settings: DeterminationSettings, infer: Infer, toolbox: Toolbox,
                resolved: Mapping[str, Any], meter: Meter, started: float,
                ) -> tuple[dict[str, Any], list[Any], list[Case]]:
    job, repository_root = unit.job, Path(unit.job.repository_root)
    writer = ProofWriter(repository_root, Path(job.run_root), settings, _recorded(infer, unit))
    settings_sha256 = settings.search_sha256(writer.guidance_sha256)
    claims = load_claims(job)
    preparation = Preparation(meter)
    statement_checker = Checker.configured(StatementCheckSettings.from_mapping(
        resolved["jobs"][CHECK_JOB_ID]["settings"]), repository_root).agent
    inputs = load_inputs(job, claims, proof_checker=lambda: preparation(toolbox.proof_checker),
                         statement_checker=statement_checker, settings_sha256=settings_sha256)
    tools = {name: toolbox.tools(ground) for name, ground in inputs.grounds.items()}
    store, deadline = _Store(job), started + settings.total_seconds
    search = ProofSearch(tools, writer, store, meter, settings.max_proof_tries)
    inputs, facts = FactProver(inputs, tools, search, store, meter, preparation, settings.workers, deadline).prove()
    cases = Decider(inputs, tools, search, store, meter, preparation, job.target_root, settings.workers,
                    deadline).decide()
    document = _publish(job, inputs, facts, cases, search, preparation, settings_sha256)
    return document, _gaps(unit, inputs, facts, cases), list(cases)


def _unit(infer: Infer, open_toolbox: OpenToolbox) -> Callable[[UnitContext], Mapping[str, Any]]:
    def decide(unit: UnitContext) -> Mapping[str, Any]:
        started, job = time.monotonic(), unit.job
        settings = DeterminationSettings.from_mapping(job.config.settings)
        if not load_contracts(job):
            return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "sha256": None, "gaps": []}
        if load_claims(job) is None:
            return {"terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value, "sha256": None, "gaps": [
                producer_gap(GapCode.INPUT_UNAVAILABLE, "no claim set was published, so there is nothing to decide",
                             unit_id=unit.unit_id)]}
        resolved, meter = resolved_configuration(job.run_root), Meter()
        toolbox = open_toolbox(unit, resolved, settings.budget, meter)
        try:
            document, gaps, cases = _decide_all(unit, settings, infer, toolbox, resolved, meter, started)
        finally:
            toolbox.close()
        counts = Counter(row.result.outcome.value for row in cases)
        return {"terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if gaps else ProducerStatus.SUCCEEDED).value,
                "sha256": canonical_json_sha256(document), "claims": len(cases),
                "outcomes": dict(sorted(counts.items())), "gaps": gaps}
    return decide


def _job_status(_: JobContext, result: Mapping[str, Any]) -> Mapping[str, Any]:
    """The unit executor reports a target without a component contract as a success."""
    status = result.get("outputs", {}).get(UNIT_ID, {}).get("terminal_status")
    return {**result, "terminal_status": status} if status == ProducerStatus.NOT_APPLICABLE.value else result


def _read(context: JobContext, artifact: Any, kind: Any) -> dict[Any, Any]:
    """Every published record of one kind by its reference."""
    records = {}
    for path in sorted(context.output_dir(artifact).glob("*.json")):
        record = kind.from_mapping(json.loads(path.read_bytes()))
        if path.stem != record.ref.sha256:
            raise ValueError(f"{path.name} is not named after its record")
        records[record.ref] = record
    return records


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    """Every claim has exactly one readable result, and everything that a result names was published."""
    if result is None:
        raise ValueError("the job reported no result")
    expected = result["outputs"][UNIT_ID]["sha256"]
    results, statements, proofs = (_read(context, artifact, kind) for artifact, kind in (
        (LEAN_DETERMINATION_RESULT, DeterminationResult), (LEAN_FACT_STATEMENT, FactStatement),
        (LEAN_FACT_PROOF, FactProof)))
    if expected is None:
        if results or statements or proofs:
            raise ValueError("records were published without round items")
        return
    document = json.loads(context.output_file(LEAN_DETERMINATION_ROUND_ITEMS, LEAN_DETERMINATION_ROUND_ITEMS.pattern)
                          .read_bytes())
    if canonical_json_sha256(document) != expected:
        raise ValueError("the round items changed after they were written")
    items = DeterminationRoundItems.from_mapping(document)
    claims = load_claims(context)
    if items.run_id != context.run_id or claims is None or items.claim_set != claims.ref:
        raise ValueError("the round items belong to another run or claim set")
    problems = check_complete(claims, results.values())
    if problems:
        raise ValueError("; ".join(problems[:20]))
    if {(row.claim, row.item.current) for row in items.claims} != {(row.claim, ref) for ref, row in results.items()}:
        raise ValueError("the round items and the results do not match")
    if {row.proof for row in items.facts} != set(proofs) or {row.statement for row in items.facts} != set(statements):
        raise ValueError("the round items and the records about facts do not match")
    named = {row.proof.proof_source_sha256 for row in (*results.values(), *proofs.values()) if row.proof is not None}
    if named != {path.stem for path in context.output_dir(LEAN_PROOF_SOURCE).glob("*.lean")}:
        raise ValueError("the published proofs are not those that the records name")


def build_job(*, infer: Infer = default_infer, open_toolbox: OpenToolbox = Workshop) -> Job:
    units = (Unit(UNIT_ID, _unit(infer, open_toolbox)),)
    return Job(
        JOB_ID, "lean_determination", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.CHECKOUT,
        dispatch=DispatchClass.REVIEW_GRAPH, input_validators=(_validate_input,),
        output_validators=(_validate_output,), result_transform=_job_status,
        schema_identity=LEAN_DETERMINATION_ROUND_ITEMS.schema,
    )
