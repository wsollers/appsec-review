"""Index what Lean covers in the target, from the files other jobs stored.

This job runs no Lean, calls no model and decides nothing. ``private_index.ALLOWED`` names who may read
its output. A failure in here is a named gap and never stops the jobs that come after it.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    BUILD_SECURITY,
    CPP_BINARY_SYMBOLS,
    DEBUG_RAW_ARTIFACT_REFS,
    DEBUG_SYMBOL_SUMMARY,
    DECLARATION_SYMBOLS,
    LEAN_CLAIM_INTAKE,
    LEAN_CLAIM_SET,
    LEAN_COMPONENT_CONTRACT,
    LEAN_COVERAGE_INDEX,
    LEAN_COVERAGE_MANIFEST,
    LEAN_DETERMINATION_RESULT,
    LEAN_DETERMINATION_ROUND_ITEMS,
    LEAN_FACT_PROOF,
    LEAN_FACT_ROUND_ITEMS,
    LEAN_FACT_STATEMENT,
    LEAN_FINDING_RESULTS,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_FORMALIZATION_SUMMARY,
    LEAN_FROZEN_PROPOSITION,
    LEAN_FUNCTION_CORRESPONDENCE,
    LEAN_HISTORY,
    LEAN_MAINTENANCE_ROUND,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_RUN_RECORD,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_STATEMENT_CHECK,
    LEAN_UNFROZEN_RESULT,
    NORMALIZED_SYMBOLS,
    SOURCE_FILES,
    SYMBOL_COVERAGE,
)
from appsec_review.jobs.lean_code import lean_code_identity
from appsec_review.lean.coverage.builder import FINDINGS, FUNCTIONS
from appsec_review.lean.coverage.findings import build_findings
from appsec_review.lean.coverage.functions import FunctionPart, build_functions
from appsec_review.lean.coverage.publish import manifest, write_shard
from appsec_review.lean.coverage.records import Inputs, Row
from appsec_review.lean.extract.inventory import printable
from appsec_review.lean.fault_barrier import wrap_non_halting_unit
from appsec_review.observability.findings.target_identity import resolve_target_identity
from appsec_review.private_index import JOB_ID
from appsec_review.runtime import Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor

from .settings import CoverageIndexSettings

CONSUMES = (
    LEAN_COMPONENT_CONTRACT, LEAN_MODEL_MANIFEST, LEAN_SNAPSHOT_INVENTORY, LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_FUNCTION_CORRESPONDENCE, LEAN_FORMALIZATION_SUMMARY, LEAN_FORMALIZATION_COVERAGE, LEAN_HISTORY,
    LEAN_CLAIM_SET, LEAN_CLAIM_INTAKE, LEAN_FROZEN_PROPOSITION, LEAN_UNFROZEN_RESULT, LEAN_STATEMENT_CHECK,
    LEAN_DETERMINATION_RESULT, LEAN_DETERMINATION_ROUND_ITEMS, LEAN_FINDING_RESULTS,
    LEAN_FACT_ROUND_ITEMS, LEAN_FACT_STATEMENT, LEAN_FACT_PROOF, LEAN_RUN_RECORD, LEAN_MAINTENANCE_ROUND,
    NORMALIZED_SYMBOLS, DEBUG_SYMBOL_SUMMARY, DEBUG_RAW_ARTIFACT_REFS, SYMBOL_COVERAGE, BUILD_SECURITY,
    CPP_BINARY_SYMBOLS, SOURCE_FILES, DECLARATION_SYMBOLS,
)
PRODUCES = (LEAN_COVERAGE_INDEX, LEAN_COVERAGE_MANIFEST)
TOPOLOGY = {"index": ("lean_coverage",)}
UNIT_ID = "index.lean_coverage"


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not CoverageIndexSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


class _Index:
    """The parts written so far. A part that fails does not take the other one with it."""

    def __init__(self, unit: UnitContext) -> None:
        self.unit, self.context = unit, unit.job
        self.snapshot = self.context.evidence_target_snapshot or self.context.source_fingerprint
        self.parts: dict[str, Mapping[str, list[Row]]] = {}
        self.shards: list[Row] = []
        self.failures: dict[str, str] = {}
        self.gaps: list[dict[str, Any]] = []

    def write(self, name: str, build: Callable[[Inputs], Any]) -> Any:
        inputs = Inputs(self.context.inputs, self.context.run_root, self._failed)
        try:
            built = build(inputs)
            rows = built.rows if isinstance(built, FunctionPart) else built
            if rows is not None:
                self.shards.append(write_shard(self.context.output_dir(LEAN_COVERAGE_INDEX), name, rows,
                                               target_snapshot=self.snapshot))
                self.parts[name] = rows
            elif inputs.failed_jobs:
                failed = ", ".join(sorted(inputs.failed_jobs))
                self.failures[name] = f"no Lean record could be read, and these jobs failed: {failed}"
            elif any(row["code"] == "unreadable_input" for row in inputs.gaps):
                self.failures[name] = "every Lean record of this part is unreadable"
        except Exception as error:  # noqa: BLE001 - see the class
            built = None
            self.failures[name] = printable(f"{type(error).__name__}: {error}")
        if name in self.failures:
            self._gap(GapCode.PRODUCER_FAILED, name, f"no {name} part: {self.failures[name]}")
        if name in self.parts or name in self.failures:
            self._input_gaps(name, inputs)
        return built

    def _failed(self, job_id: str) -> bool:
        """What the runtime leaves for a failed job need not match the artifact's pattern. The job's gaps say it too."""
        try:
            return any("degraded to COMPLETED_WITH_GAPS after retry fault" in gap.reason
                       for _instance, gap in self.context.iter_upstream_gaps(job_id))
        except (OSError, ValueError):
            return False

    def _input_gaps(self, name: str, inputs: Inputs) -> None:
        """One gap for each kind. The index has every single one."""
        first: dict[str, tuple[int, str]] = {}
        for row in inputs.gaps:
            count, detail = first.get(row["code"], (0, row["detail"]))
            first[row["code"]] = count + 1, detail
        for code, (count, detail) in sorted(first.items()):
            self._gap(GapCode.PRODUCER_REPORTED_GAP, name, f"{code} ({count}): {detail}")

    def _gap(self, code: GapCode, scope: str, reason: str) -> None:
        self.gaps.append(producer_gap(code, printable(reason), unit_id=self.unit.unit_id, scope_id=scope))


def _analysed_source(context: JobContext) -> str | None:
    """The run's own source digest, as the model generation job reads it. The runner gives this job none."""
    try:
        return resolve_target_identity(context.run_root, repository_root=context.repository_root).source_fingerprint
    except (OSError, ValueError):
        return None


def _index(unit: UnitContext) -> Mapping[str, Any]:
    work, context = _Index(unit), unit.job
    part = work.write(FUNCTIONS, lambda inputs: build_functions(inputs, _analysed_source(context)))
    work.write(FINDINGS, lambda inputs: build_findings(inputs, part, required=part is not None))
    if FINDINGS in work.parts and part is None and FUNCTIONS not in work.failures:
        # With one part there is always the other one too: it lists what is missing.
        work.write(FUNCTIONS, lambda inputs: build_functions(inputs, _analysed_source(context), required=True))
    if not work.parts and not work.failures:
        return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "shards": [], "gaps": []}
    context.write_json(LEAN_COVERAGE_MANIFEST, LEAN_COVERAGE_MANIFEST.pattern, manifest(
        context.run_id, work.snapshot, work.shards, work.parts, work.failures))
    return {
        "terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if work.gaps else ProducerStatus.SUCCEEDED).value,
        "shards": work.shards,
        "gaps": work.gaps,
    }


def _nothing(_unit: UnitContext, _reason: str) -> Mapping[str, Any]:
    return {"shards": []}


def _status(_context: JobContext, result: Mapping[str, Any]) -> Mapping[str, Any]:
    """Without any Lean the job is not applicable. The unit alone would make it succeed."""
    output = (result.get("outputs") or {}).get(UNIT_ID) or {}
    if output.get("terminal_status") != ProducerStatus.NOT_APPLICABLE.value:
        return result
    return {**result, "terminal_status": ProducerStatus.NOT_APPLICABLE.value}


def build_job() -> Job:
    units = (Unit(UNIT_ID, wrap_non_halting_unit(UNIT_ID, _index, fallback_factory=_nothing)),)
    return Job(
        JOB_ID, "lean_coverage_indexing", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate_input,), schema_identity=LEAN_COVERAGE_MANIFEST.schema,
        result_transform=_status,
        external_input_identity=lean_code_identity(JOB_ID),
    )
