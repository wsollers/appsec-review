"""Unified job launch lifecycle for both local execution and Dagster ops."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import logging
import os
from pathlib import Path
from typing import Any

from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.job import Job

LOGGER = logging.getLogger(__name__)
TARGET_ENVIRONMENT = "APPSEC_REVIEW_TARGET"
SYSTEM_ENVIRONMENT = "APPSEC_REVIEW_SYSTEM"


@dataclass(frozen=True, slots=True)
class LaunchInputs:
    target_root: Path | None
    source_fingerprint: str


def configured_target(repository_root: Path, targets_dir: str = "targets") -> Path:
    from appsec_review.config.native_dagster import native_execution_requested

    if native_execution_requested():
        from appsec_review.orchestration.dagster.native import validate_native_launch

        return Path(validate_native_launch().target_root)
    system = os.environ.get(SYSTEM_ENVIRONMENT, "")
    target = os.environ.get(TARGET_ENVIRONMENT, "")
    if system:
        root = (Path(repository_root) / targets_dir / system).absolute()
        if target and os.path.normpath(Path(target).absolute()) != os.path.normpath(root):
            raise ValueError(
                f"{TARGET_ENVIRONMENT}={target} disagrees with {SYSTEM_ENVIRONMENT}={system}; "
                f"set {TARGET_ENVIRONMENT}={root} or unset it"
            )
        return root
    return Path(target or Path(repository_root) / "targets" / "appsec-multi-vuln").absolute()


def launch_inputs(
    job: Job,
    *,
    target: Path | None = None,
    upstream_handoffs: Mapping[str, str] | None = None,
) -> LaunchInputs:
    del upstream_handoffs
    if job.target_access is not TargetAccess.CHECKOUT:
        return LaunchInputs(None, "none")
    resolved_target = (
        Path(target).resolve()
        if target is not None
        else Path(os.environ[TARGET_ENVIRONMENT]).resolve()
        if TARGET_ENVIRONMENT in os.environ
        else None
    )
    if resolved_target is None:
        raise ValueError(f"target checkout is required for {job.job_id}")
    from appsec_review.jobs.cataloging import source_fingerprint

    return LaunchInputs(resolved_target, source_fingerprint(resolved_target))


def begin(
    runner: Any,
    job: Job,
    inputs: LaunchInputs,
    *,
    run_id: str | None,
    trigger: str = "manual",
    orchestration: Mapping[str, str] | None = None,
    force: bool = False,
) -> Mapping[str, Any]:
    from appsec_review.config.native_dagster import (
        native_execution_requested,
        reject_uncommissioned_native_execution,
    )

    reject_uncommissioned_native_execution()
    if native_execution_requested():
        from appsec_review.orchestration.dagster.native import validate_native_launch

        contract = validate_native_launch()
        if (
            run_id != contract.binding["run_id"]
            or (inputs.target_root is not None and inputs.target_root.resolve() != Path(contract.target_root))
            or inputs.source_fingerprint not in {"none", contract.binding["target_snapshot"]}
        ):
            raise ValueError("native launch differs from its exact authorized run/target")
    begin_method = runner.begin_attempt if force else getattr(runner, "begin_or_reuse_attempt", runner.begin_attempt)
    return begin_method(
        job,
        run_id=run_id,
        trigger=trigger,
        orchestration=dict(orchestration or {"system": "local"}),
        target_root=inputs.target_root,
        source_fingerprint=inputs.source_fingerprint,
    )


def unit_order(job: Job) -> tuple[str, ...]:
    units = {unit.unit_id: unit for unit in job.units}
    ordered: list[str] = []
    state: dict[str, str] = {}

    def visit(unit_id: str) -> None:
        if state.get(unit_id) == "done":
            return
        if state.get(unit_id) == "active":
            raise ValueError(f"unit dependency cycle in {job.job_id} at {unit_id}")
        if unit_id not in units:
            raise ValueError(f"unit declares an unknown dependency: {unit_id}")
        state[unit_id] = "active"
        for dependency in units[unit_id].dependencies:
            visit(dependency)
        state[unit_id] = "done"
        ordered.append(unit_id)

    for unit in job.units:
        visit(unit.unit_id)
    return tuple(ordered)


def complete(runner: Any, job: Job, claim: Mapping[str, Any]) -> Mapping[str, Any]:
    if claim.get("reused"):
        return runner.finalize_attempt(job, claim)
    if not job.units:
        return runner.execute_handler_attempt(job, claim)
    units = {unit.unit_id: unit for unit in job.units}
    blocked: set[str] = set()
    failed: list[str] = []
    first: Exception | None = None
    for unit_id in unit_order(job):
        if blocked & set(units[unit_id].dependencies):
            blocked.add(unit_id)
            continue
        try:
            runner.execute_or_reuse_unit(job, claim, unit_id)
        except Exception as exc:  # noqa: BLE001
            blocked.add(unit_id)
            failed.append(unit_id)
            first = first or exc
    if first is not None:
        error = RuntimeError(f"job reported partial failure: {', '.join(failed)}: {first}")
        error.__cause__ = first
        for note in getattr(first, "__notes__", ()):
            error.add_note(note)
        try:
            runner.fail_attempt(job, claim, error)
        except Exception as finalization_error:  # noqa: BLE001
            error.add_note(
                f"failure finalization unavailable: {type(finalization_error).__name__}: {finalization_error}"
            )
        raise error
    return runner.finalize_attempt(job, claim)


def launch(
    runner: Any,
    job: Job,
    inputs: LaunchInputs,
    *,
    run_id: str | None,
    trigger: str = "manual",
    orchestration: Mapping[str, str] | None = None,
    force: bool = False,
) -> Mapping[str, Any]:
    claim = begin(
        runner,
        job,
        inputs,
        run_id=run_id,
        trigger=trigger,
        orchestration=orchestration or {"system": "local"},
        force=force,
    )
    try:
        return complete(runner, job, claim)
    finally:
        _write_run_metrics(runner.runs.resolve(str(claim["run_id"])))


def _write_run_metrics(run_root: Path) -> None:
    from appsec_review.observability import discard_run_metrics, write_run_metrics

    try:
        write_run_metrics(run_root)
    except Exception as exc:  # noqa: BLE001
        LOGGER.warning("run metrics for %s were not written: %s%s",
                       run_root.name, type(exc).__name__, discard_run_metrics(run_root))
