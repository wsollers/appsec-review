"""Publish incremental metadata without reading a checkout or running Lean."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
import json
from pathlib import Path
from typing import Any

from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import LEAN_FORMALIZATION_COVERAGE, LEAN_FORMALIZATION_SUMMARY, LEAN_HISTORY
from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.history import HistorySettings, history
from appsec_review.runtime import Artifact, Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.storage.atomic import canonical_json_sha256

JOB_ID = "job_lean_history"
CONSUMES = (LEAN_FORMALIZATION_SUMMARY, LEAN_FORMALIZATION_COVERAGE)
PRODUCES = (LEAN_HISTORY,)
TOPOLOGY = {"compare": ("declaration_history",)}
UNIT_ID = "compare.declaration_history"
ROOT = Path(__file__).resolve().parents[4]


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not HistorySettings.from_mapping(context.config.settings).enabled:
        raise ValueError("job_lean_history is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError("job_lean_history task configuration mismatch")


def _baseline(context: JobContext, artifact: Artifact) -> dict[str, Any] | None:
    matches = context.read_json_inputs(artifact)
    if not matches:
        return None
    if len(matches) != 1 or matches[0][0] != "default":
        raise ValueError(f"expected one default {artifact.name} document")
    document = matches[0][1]
    if not isinstance(document, dict) or document.get("run_id") != context.run_id:
        raise ValueError(f"invalid or foreign {artifact.name} document")
    errors = validate_lean_document(f"{artifact.name.replace('_', '-')}.schema.json", document, ROOT)
    if errors:
        raise ValueError(f"invalid {artifact.name}: {errors[0]}")
    return document


def _compare(unit: UnitContext) -> Mapping[str, Any]:
    context = unit.job
    settings = HistorySettings.from_mapping(context.config.settings)
    summary = _baseline(context, LEAN_FORMALIZATION_SUMMARY)
    coverage = _baseline(context, LEAN_FORMALIZATION_COVERAGE)
    declarations = history(settings, summary, coverage)
    document = {
        "schema": LEAN_HISTORY.schema,
        "run_id": context.run_id,
        "authority": "metadata_only",
        "baseline": {
            "summary_sha256": canonical_json_sha256(summary) if summary else None,
            "coverage_sha256": canonical_json_sha256(coverage) if coverage else None,
            "summary_status": summary["status"] if summary else None,
            "coverage_status": coverage["status"] if coverage else None,
            "axiom_audit": summary["axiom_audit"] if summary else None,
        },
        "assumptions": [asdict(a) for a in settings.assumptions],
        "declarations": declarations,
    }
    context.write_json(LEAN_HISTORY, LEAN_HISTORY.pattern, document)
    gaps = [
        producer_gap(GapCode.PROVENANCE_UNAVAILABLE, f"declaration metadata: {row['state']}",
                     unit_id=unit.unit_id, scope_id=row["id"])
        for row in declarations if row["state"] != "current"
    ]
    return {
        "sha256": canonical_json_sha256(document),
        "declaration_count": len(declarations),
        "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value if gaps else ProducerStatus.SUCCEEDED.value,
        "gaps": gaps,
    }


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    path = context.output_file(LEAN_HISTORY, LEAN_HISTORY.pattern)
    document = json.loads(path.read_bytes())
    if not isinstance(document, dict) or document.get("run_id") != context.run_id:
        raise ValueError("invalid or foreign Lean history")
    errors = validate_lean_document("lean-history.schema.json", document, ROOT)
    if errors:
        raise ValueError(f"invalid Lean history: {errors[0]}")
    if result is None or canonical_json_sha256(document) != result["outputs"][UNIT_ID]["sha256"]:
        raise ValueError("Lean history digest mismatch")


def build_job() -> Job:
    units = (Unit(UNIT_ID, _compare),)
    return Job(
        JOB_ID, "lean_history", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate_input,), output_validators=(_validate_output,),
        schema_identity=LEAN_HISTORY.schema,
    )
