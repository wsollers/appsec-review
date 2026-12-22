"""Generate Lean models of the components a contract names, and keep what did not change."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.artifacts import (
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    LEAN_COMPONENT_CONTRACT,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_PACKAGE,
    LEAN_MODEL_ROUND_ITEMS,
    LEAN_MODEL_SOURCE_MAP,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_SOURCE_REGIONS,
    REVIEW_INTAKE,
)
from appsec_review.runtime import Job, JobContext, TargetAccess, Unit, UnitContext, UnitExecutor

from .settings import JOB_ID, ModelGenerationSettings

CONSUMES = (REVIEW_INTAKE, CPP_PLAN_AND_SUMMARY, CPP_CASE_MATERIAL)
PRODUCES = (
    LEAN_COMPONENT_CONTRACT,
    LEAN_SNAPSHOT_INVENTORY,
    LEAN_SOURCE_REGIONS,
    LEAN_MODEL_MANIFEST,
    LEAN_MODEL_PACKAGE,
    LEAN_MODEL_SOURCE_MAP,
    LEAN_MODEL_ROUND_ITEMS,
    LEAN_MODEL_GENERATION_TOOL_IO,
)
TOPOLOGY = {"generate": ("component_models",)}
UNIT_ID = "generate.component_models"


def _validate_input(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    if not ModelGenerationSettings.from_mapping(context.config.settings).enabled:
        raise ValueError(f"{JOB_ID} is disabled")
    if {name: tuple(step.tasks) for name, step in context.config.steps.items()} != TOPOLOGY:
        raise ValueError(f"{JOB_ID} task configuration mismatch")


def _generate(unit: UnitContext) -> Mapping[str, Any]:
    settings = ModelGenerationSettings.from_mapping(unit.job.config.settings)
    folder = Path(unit.job.repository_root) / settings.contracts_dir
    if not folder.is_dir() or not any(folder.glob("*.json")):
        return {"terminal_status": ProducerStatus.NOT_APPLICABLE.value, "components": [], "gaps": []}
    raise NotImplementedError("model generation from a component contract is not built yet")


def build_job() -> Job:
    units = (Unit(UNIT_ID, _generate),)
    return Job(
        JOB_ID, "lean_model_generation", UnitExecutor(units).execute, units=units,
        produces=PRODUCES, consumes=CONSUMES, target_access=TargetAccess.ACCEPTED_EVIDENCE,
        input_validators=(_validate_input,), schema_identity=LEAN_MODEL_ROUND_ITEMS.schema,
    )
