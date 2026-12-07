"""One bounded production node transaction, not an unconditional review-graph job."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    BINARY_EVIDENCE,
    BUILD_ACTIONS,
    BUILD_ENVIRONMENT,
    BUILD_ITERATION_RECORDS,
    BUILD_ITERATION_WORKSPACES,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    IMAGE_BUILD_STREAMS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    MODEL_PREFLIGHT,
    PLANNING_FEEDBACK_CACHE,
    PROBE_WORKSPACES,
    PROJECT_BUILD_DISPATCH,
    PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
    REVIEW_INTAKE,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.runtime import DispatchClass, Job, TargetAccess, Unit, UnitExecutor
from appsec_review.runtime.artifacts import sanitize_instance_slug

PRODUCES = (
    BUILD_ITERATION_RECORDS,
    BUILD_ITERATION_WORKSPACES,
)

CONSUMES = (
    BUILD_ENVIRONMENT,
    PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
    PROJECT_BUILD_DISPATCH,
    PROBE_WORKSPACES,
    IMAGE_BUILD_STREAMS,
    MODEL_PREFLIGHT,
    BINARY_EVIDENCE,
    REVIEW_INTAKE,
    PLANNING_FEEDBACK_CACHE,
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
)

_LANGUAGE_PRODUCES = (
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
)


def iteration_definition(worker: Callable[[Mapping[str, Any], str], Mapping[str, Any]]):
    from dagster import Out, graph, op

    @op(name="execute_build_node", ins={}, out=Out(dict),
        config_schema={"request": dict}, tags={"appsec/pool": "cpp_build"})
    def execute(context):
        return dict(worker(context.op_config["request"], context.run_id))

    @graph(name="build_iteration")
    def iteration():
        return execute()

    return iteration.to_job(description="Configure, build, capture and commit one selected build node.")


def invoke_iteration(request: Mapping[str, Any], label: str,
                     worker: Callable[[Mapping[str, Any], str], Mapping[str, Any]]) -> Mapping[str, Any]:
    return _invoke(iteration_definition(worker), request, label)


def _invoke(definition, request: Mapping[str, Any], label: str) -> Mapping[str, Any]:
    result = definition.execute_in_process(
        run_config={"ops": {"execute_build_node": {"config": {"request": dict(request)}}}},
        tags={"appsec/build_iteration_label": label, "appsec/internal_build_iteration": "true"},
        raise_on_error=False,
    )
    if not result.success:
        raise RuntimeError(f"build iteration invocation failed: {result.run_id}")
    return result.output_for_node("execute_build_node")


def load_iteration_configuration(run_root: Path, expected_sha256: str | None = None):
    from appsec_review.config import load_config
    from appsec_review.runtime.configuration import configuration_snapshot
    snapshot = configuration_snapshot(run_root, expected_sha256)
    return load_config(_snapshot=snapshot)


def invoke_registered_iteration(run_root: Path, request: Mapping[str, Any], label: str,
                                expected_sha256: str | None = None):
    from appsec_review.runtime import JobRunner
    config = load_iteration_configuration(run_root, expected_sha256)
    return _invoke(registered_definition(config, JobRunner), request, label)


def iteration_inputs(run_root: Path, reference: Mapping[str, Any]):
    from appsec_review.jobs.build_iterations import read_reference
    from appsec_review.jobs.cataloging import source_fingerprint
    from appsec_review.runtime.launch import LaunchInputs
    request = read_reference(run_root, reference)
    target = Path(request["target"]).resolve(strict=True)
    source = request["binding"]["source_identity"]
    if source_fingerprint(target) != source:
        raise ValueError("iteration target differs from its immutable source identity")
    return LaunchInputs(target, source)


def registered_definition(config, runner_factory):
    from appsec_review.runtime.launch import launch
    from appsec_review.storage import RunStore

    def execute(reference, dagster_run_id):
        run_root = RunStore(config.runtime.runs_dir).resolve(reference["run_id"])
        inputs = iteration_inputs(run_root, reference)
        outcome = launch(
            runner_factory(config), build_job(), inputs, run_id=run_root.name,
            orchestration={"system": "dagster", "run_id": dagster_run_id,
                           "iteration_request": json.dumps(reference, sort_keys=True)})
        return outcome["result"]["outputs"]["execute.node"]

    return iteration_definition(execute)


def build_job() -> Job:
    def execute(unit):
        raw = unit.job.orchestration.get("iteration_request")
        if not raw:
            raise ValueError("job_build_iteration requires an immutable iteration_request reference")
        from appsec_review.jobs.build_iterations import read_reference
        from appsec_review.jobs.job_language_build.job import (
            iteration_controller, _production_iteration,
        )
        reference = json.loads(raw)
        request = read_reference(unit.job.run_root, reference)
        pending_path = unit.job.run_root / "data/build/iterations/pending.json"
        if not pending_path.is_file():
            raise ValueError("standalone iteration has no active controller claim")
        pending = json.loads(pending_path.read_bytes())
        if pending["request"] != reference:
            raise ValueError("standalone iteration is not the controller's claimed request")
        config = load_iteration_configuration(unit.job.run_root, unit.job.resolved_config_sha256)
        lang_attempt_id = str(request.get("language_build_attempt_id") or unit.job.attempt_id)
        lang_attempt_root = (
            unit.job.run_root / "jobs" / "job_language_build" / "default" / lang_attempt_id
        )
        language = replace(
            unit,
            job=replace(
                unit.job,
                attempt_id=lang_attempt_id,
                attempt_root=lang_attempt_root,
                config=config.job("job_language_build"),
                produces=_LANGUAGE_PRODUCES,
            ),
        )
        controller, accepted, _skipped = iteration_controller(language)
        outcome = controller._execute(
            reference,
            unit.job.orchestration["run_id"],
            lambda value, run_id: _production_iteration(language, value, run_id, accepted),
        )
        record_name = (
            f"{sanitize_instance_slug(str(request['node_id']))}"
            f"-{sanitize_instance_slug(str(request['attempt_id']))}.json"
        )
        unit.job.write_json(BUILD_ITERATION_RECORDS, record_name, outcome)
        return outcome

    units = (Unit("execute.node", execute),)
    return Job("job_build_iteration", "build_iteration", UnitExecutor(units).execute,
               units=units, produces=PRODUCES, consumes=CONSUMES,
               dispatch=DispatchClass.INTERNAL_TRANSACTION, target_access=TargetAccess.CHECKOUT,
               always_execute=True, propagate_handoff=False, strict_gaps=True,
               run_input_identity=iteration_input_identity)


def iteration_input_identity(target: Path | None, run_root: Path) -> str:
    from appsec_review.storage.atomic import canonical_json_sha256
    from appsec_review.jobs.build_iterations import read_reference
    from appsec_review.storage.shared import safe_path
    path = safe_path(run_root, "data/build/iterations/pending.json")
    if not path.is_file():
        return canonical_json_sha256({"iteration_request": None})
    request = json.loads(path.read_bytes())["request"]
    read_reference(run_root, request)
    return canonical_json_sha256({"iteration_request": request})
