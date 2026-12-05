from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any

from dagster import (
    DefaultScheduleStatus,
    Definitions,
    In,
    MetadataValue,
    Nothing,
    Out,
    ScheduleDefinition,
    graph,
    op,
)

from appsec_review.config import AppConfig, load_config
from appsec_review.config.native_dagster import reject_uncommissioned_native_execution
from appsec_review.config.run_selection import RunConfigurations, configurations
from appsec_review.runtime.registry import JobRegistry, builtin_registry
from appsec_review.runtime.runner import JobRunner
from appsec_review.runtime import Job, job_is_enabled, plan_jobs
from appsec_review.runtime.launch import begin as launch_begin, configured_target, launch_inputs
from appsec_review.observability import PipelineLog, write_run_metrics
from appsec_review.reporting.efficacy_finalize import finalize_efficacy_report
from appsec_review.reporting.telemetry_finalize import finalize_telemetry_report
from appsec_review.storage import atomic_json
from appsec_review.orchestration.topology import (
    gate_dependencies, gate_ids, launch_upstream_handoffs, wave1_dependencies)
from .error_state import build_error_state_definitions
from .fail_fast import execution_definition, guarded_op

RunnerFactory = Callable[[AppConfig], JobRunner]


def _trigger_for_run(tags: dict[str, str]) -> str:
    return "schedule" if "dagster/schedule_name" in tags else "manual"


def _collect_counts(value: object, prefix: str = "") -> dict[str, Any]:
    counts: dict[str, Any] = {}
    if isinstance(value, Mapping):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if str(key).endswith(("_count", "_counts")):
                counts[path] = child
            counts.update(_collect_counts(child, path))
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            counts.update(_collect_counts(child, f"{prefix}[{index}]"))
    return counts


def _metadata_for_outcome(outcome: Mapping[str, Any], dagster_run_id: str) -> dict[str, Any]:
    """Map run-owned application receipts into structured Dagster metadata."""

    status = dict(outcome["status"])
    result = dict(outcome["result"])
    attempt_root = Path(str(outcome["attempt_root"]))
    units = dict(result.get("units", {}))
    outputs = dict(result.get("outputs", {}))
    unit_statuses = {unit_id: receipt.get("status") for unit_id, receipt in units.items()}
    receipt_paths = {
        unit_id: str(
            attempt_root / "steps" / receipt["step_id"] / "tasks" / receipt["task_id"] / "status.json"
        )
        for unit_id, receipt in units.items()
    }
    publications = {
        unit_id: {
            key: output[key]
            for key in ("identity", "pointer", "metadata_path")
            if key in output
        }
        for unit_id, output in outputs.items()
        if unit_id.endswith(".publish")
    }
    metadata: dict[str, Any] = {
        "dagster_run_id": dagster_run_id,
        "application_run_id": status["run_id"],
        "application_attempt_id": status["attempt_id"],
        "application_status": status["status"],
        "trigger": status["trigger"],
        "application_status_receipt": MetadataValue.path(str(attempt_root / "status.json")),
        "application_result_receipt": MetadataValue.path(str(attempt_root / "result.json")),
        "step_statuses": MetadataValue.json(dict(result.get("steps", {}))),
        "unit_statuses": MetadataValue.json(unit_statuses),
        "unit_receipt_paths": MetadataValue.json(receipt_paths),
        "published_snapshot_identities": MetadataValue.json(publications),
        "counts": MetadataValue.json(_collect_counts(outputs)),
        "gaps": MetadataValue.json({
            "failed_units": list(result.get("failed_units", [])),
            "skipped_units": list(result.get("skipped_units", [])),
        }),
    }
    for unit_id, receipt_path in receipt_paths.items():
        metadata[f"receipt__{unit_id.replace('.', '__')}"] = MetadataValue.path(receipt_path)
    return metadata


def _node_name(job: Job, suffix: str, namespace: str = "") -> str:
    base = f"{job.job_id.removeprefix('job_')}__{suffix.replace('.', '__')}"
    return f"{namespace}__{base}" if namespace else base


def _monitor_job_selection(job_def, step_keys, jobs: tuple[Job, ...],
                           dependencies: Mapping[str, tuple[str, ...]], namespace: str):
    """Observe the submitted Dagster subset, without changing dispatch or dependency grants."""
    nodes = {node.name for node in job_def.graph.node_defs}
    if step_keys is not None:
        nodes &= set(step_keys)
    selected, partial = set(), []
    for job in jobs:
        expected = {_node_name(job, suffix, namespace)
                    for suffix in ("begin", "finalize", *(unit.unit_id for unit in job.units))}
        if expected & nodes:
            selected.add(job.job_id)
            if not expected <= nodes:
                partial.append(job.job_id)
    return ({job: tuple(parent for parent in dependencies[job] if parent in selected)
             for job in sorted(selected)}, tuple(sorted(partial)))


# Job-specific step pools, consulted before the shared step-name heuristics below.
_JOB_STEP_POOLS: Mapping[str, Mapping[str, str]] = {
    "job_inference_security_review": {
        "lead_review": "inference_teams",
        "hunt_review": "inference_teams",
        "scoring": "inference_score",
        "attack_chains": "inference_teams",
        "publication": "lifecycle",
    },
    "job_remediation_planning": {"assess": "inference_teams", "acceptance": "lifecycle"},
    "job_remediation_validation": {"assess": "inference_teams", "acceptance": "lifecycle"},
    "job_dossier_publication": {"acceptance": "lifecycle"},
    # Deterministic and light; named here so its ``validation`` step is not routed to the OWASP pool.
    "job_threat_model_generation": {"publication": "lifecycle"},
    "job_threat_model_report": {"acceptance": "lifecycle"},
    "job_independent_review_club": {"club": "inference_teams", "publication": "lifecycle"},
}
_JOB_DEFAULT_POOLS: Mapping[str, str] = {"job_inference_security_review": "application",
                                         "job_independent_review_club": "application",
                                         "job_code_graph_index": "index",
                                         "job_remediation_planning": "application",
                                         "job_remediation_validation": "application",
                                         "job_dossier_publication": "application",
                                         "job_threat_model_generation": "application",
                                         "job_threat_model_report": "application"}


def _pool_for(unit_id: str, job_id: str | None = None) -> str:
    if job_id == "job_inference_security_review" and unit_id == "publication.compare_approved_questions":
        return "inference_teams"
    step = unit_id.split(".", 1)[0]
    if job_id in _JOB_DEFAULT_POOLS and not unit_id.startswith("__"):
        return _JOB_STEP_POOLS.get(job_id, {}).get(step, _JOB_DEFAULT_POOLS[job_id])
    if step == "validation":
        return "owasp_validator"
    if step in {"verification", "join"}:
        return "owasp_verification"
    if step in {"prepare", "configure", "compile", "catalog", "image", "probe", "execute"}:
        return "cpp_build"
    if step in {"compiled", "ast", "ir", "codeql", "joern", "binary", "provenance",
                "inspection", "deterministic", "inference"}:
        return "cpp_analysis"
    task = unit_id.rsplit(".", 1)[-1]
    if task.endswith("_scan"):
        return "ci_linter" if unit_id.startswith("ci_analysis.") else "scanner"
    if task.endswith("_index"):
        return "index"
    return "lifecycle" if unit_id.startswith("__") else "application"


def _build_dagster_graph(name: str, jobs: tuple[Job, ...], config: AppConfig | RunConfigurations,
                         runner_factory: RunnerFactory, *, node_namespace: str = "",
                         job_dependencies: Mapping[str, tuple[str, ...]] | None = None):
    configs = configurations(config)
    plan_jobs(jobs, configs.base)
    from appsec_review.runtime.dependencies import graph_dependencies
    dependencies_by_job = graph_dependencies(jobs, job_dependencies)
    begin_ops = {}
    unit_ops: dict[tuple[str, str], Any] = {}
    finalize_ops = {}
    terminal_jobs = {job.job_id for job in jobs} - {
        dependency for values in dependencies_by_job.values() for dependency in values}
    for position, job in enumerate(jobs):
        begin_ins = {f"upstream_{index}": In(dict)
                     for index, _dependency in enumerate(dependencies_by_job.get(job.job_id, ())) }

        def make_begin(selected: Job, ins: Mapping[str, In]):
            @op(name=_node_name(selected, "begin", node_namespace), ins=dict(ins), out=Out(dict),
                tags={"appsec/pool": "lifecycle"}, pool="lifecycle",
                description=f"Claim and validate an application attempt for {selected.job_id}.")
            @guarded_op(configs)
            def begin(context, **inputs):
                config = configs.for_run(context.dagster_run)
                upstream_values = [dict(value) for value in inputs.values()]
                run_ids = {str(value.get("run_id")) for value in upstream_values if value.get("run_id")}
                if len(run_ids) > 1:
                    raise ValueError("parallel upstream branches belong to different application runs")
                upstream = {
                    "run_id": next(iter(run_ids), None),
                    "handoffs": {key: digest for value in upstream_values
                                 for key, digest in dict(value.get("handoffs", {})).items()},
                    "completed_handoffs": {key: digest for value in upstream_values
                                           for key, digest in dict(value.get(
                                               "completed_handoffs", value.get("handoffs", {}))).items()},
                    "completion_status": ("COMPLETED_WITH_GAPS" if any(
                        value.get("completion_status") == "COMPLETED_WITH_GAPS" for value in upstream_values)
                        else "SUCCEEDED"),
                    "graph_started_at": next((value.get("graph_started_at") for value in upstream_values
                                               if value.get("graph_started_at")), None),
                    "resume_decisions": [decision for value in upstream_values
                                         for decision in value.get("resume_decisions", [])],
                }
                tags = dict(context.dagster_run.tags)
                force_from = tags.get("appsec/force_from")
                from appsec_review.runtime.dependencies import force_selected
                forced = force_selected(selected.job_id, force_from, dependencies_by_job)
                iteration_request = tags.get("appsec/iteration_request")
                if selected.job_id == "job_build_iteration" and not iteration_request:
                    raise ValueError("internal build iteration requires an immutable request tag")
                run_id = upstream.get("run_id") or tags.get("appsec/application_run_id")
                monitor_jobs, partial_jobs = _monitor_job_selection(
                    context.job_def, context.dagster_run.step_keys_to_execute,
                    jobs, dependencies_by_job, node_namespace)
                if run_id:
                    from appsec_review.observability.monitor_inputs import record_graph_selection
                    from appsec_review.storage.runs import RunStore
                    record_graph_selection(config, RunStore(config.runtime.runs_dir).resolve(str(run_id)),
                                           monitor_jobs, dagster_run_id=context.run_id, partial_jobs=partial_jobs)
                upstream_handoffs = None
                tagged = launch_upstream_handoffs(config.runtime.runs_dir, tags,
                                                  in_graph=len(jobs) > 1 or bool(upstream_values))
                if tagged is not None:
                    upstream_handoffs = tagged
                elif len(jobs) > 1 or upstream_values:
                    from appsec_review.runtime.dependencies import input_projection
                    upstream_handoffs = input_projection(
                        selected, dict(upstream["completed_handoffs"]), dependencies_by_job,
                        set(upstream["handoffs"]))
                inputs = launch_inputs(selected, target=configured_target(config.runtime.repository_root, config.target_acquisition.targets_dir),
                                       upstream_handoffs=upstream_handoffs)
                parent_selection = {}
                if "appsec/parent_reexecution_plan" in tags:
                    from appsec_review.runtime.release import digest
                    if not context.dagster_run.parent_run_id or context.dagster_run.step_keys_to_execute is None:
                        raise ValueError("parent input selection requires native Dagster re-execution")
                    parent_selection = {
                        "parent_run_id": context.dagster_run.parent_run_id,
                        "parent_reexecution_plan": tags["appsec/parent_reexecution_plan"],
                        "reexecution_steps_sha256": digest(sorted(context.dagster_run.step_keys_to_execute)),
                    }
                claim = launch_begin(
                    runner_factory(config), selected, inputs, run_id=run_id, trigger=_trigger_for_run(tags),
                    orchestration={"system": "dagster", "run_id": context.run_id,
                                    "workflow": context.dagster_run.job_name,
                                   "node": context.op.name,
                                   **parent_selection,
                                   **({"iteration_request": iteration_request} if iteration_request else {})},
                    **({"force": True} if forced else {}))
                if not run_id:
                    from appsec_review.observability.monitor_inputs import record_graph_selection
                    record_graph_selection(config, config.runtime.runs_dir / str(claim["run_id"]),
                                           monitor_jobs, dagster_run_id=context.run_id, partial_jobs=partial_jobs)
                created_at = getattr(context.dagster_run, "create_timestamp", None)
                if isinstance(created_at, (int, float)):
                    queue_delay_ms = max(0, int((datetime.now(timezone.utc).timestamp() - created_at) * 1000))
                    PipelineLog(config.runtime.runs_dir / str(claim["run_id"])).write(
                        "DAGSTER_QUEUE_DELAY", run_id=str(claim["run_id"]), job_id=selected.job_id,
                        attempt_id=str(claim["attempt_id"]), trigger=str(claim["trigger"]),
                        orchestrator="dagster", details={"dagster_run_id": context.run_id,
                        "queue_delay_ms": queue_delay_ms})
                claim = {**dict(claim),
                         "graph_started_at": upstream.get("graph_started_at") or claim["started_at"],
                         "prior_graph_completion_status": upstream.get("completion_status", "SUCCEEDED"),
                         "completed_handoffs": dict(upstream.get("completed_handoffs", {})),
                         "resume_decisions": [*upstream.get("resume_decisions", []), {
                             "job_id": selected.job_id,
                             "action": "reuse" if claim.get("reused") else "execute",
                         }]}
                context.instance.add_run_tags(context.run_id, {
                    "appsec/application_run_id": str(claim["run_id"]),
                    "appsec/trigger": str(claim["trigger"]),
                })
                context.add_output_metadata({"application_run_id": claim["run_id"],
                                             "application_attempt_id": claim["attempt_id"],
                                             "job_id": selected.job_id})
                return dict(claim)
            return begin
        begin_ops[job.job_id] = make_begin(job, begin_ins)

        for unit in job.units:
            dependency_ins = {dependency.replace(".", "__"): In(Nothing)
                              for dependency in unit.dependencies}
            ins = {"claim": In(dict), **dependency_ins}

            def make_unit(selected_job: Job, selected_unit, selected_ins: Mapping[str, In]):
                @op(name=_node_name(selected_job, selected_unit.unit_id, node_namespace), ins=dict(selected_ins),
                    out=Out(Nothing), tags={"appsec/pool": _pool_for(selected_unit.unit_id, selected_job.job_id)},
                    pool=_pool_for(selected_unit.unit_id, selected_job.job_id),
                    description=f"Execute or reuse {selected_job.job_id}.{selected_unit.unit_id}.")
                @guarded_op(configs)
                def execute(context, claim, **_dependencies):
                    config = configs.for_run(context.dagster_run)
                    correlated = {**dict(claim), "orchestration": {
                        **dict(claim.get("orchestration", {})), "node": context.op.name}}
                    output = runner_factory(config).execute_or_reuse_unit(
                        selected_job, correlated, selected_unit.unit_id)
                    context.add_output_metadata({
                        "application_run_id": claim["run_id"], "application_attempt_id": claim["attempt_id"],
                        "job_id": selected_job.job_id, "unit_id": selected_unit.unit_id,
                        "producer": output.get("tool_id", "-"),
                        "disposition": str(output.get("terminal_status", "SUCCEEDED")),
                        "checkpoint_reused": bool(output.get("checkpoint_reused", False)),
                        "index_reused": bool(output.get("index_reused", False)),
                        "shard": MetadataValue.json(output.get("index_identity", {})),
                        "gaps": MetadataValue.json(list(output.get("gaps", ()))[:50]),
                    })
                return execute
            unit_ops[(job.job_id, unit.unit_id)] = make_unit(job, unit, ins)

        finalize_ins = {"claim": In(dict), **{
            unit.unit_id.replace(".", "__"): In(Nothing) for unit in job.units}}

        def make_finalize(selected: Job, selected_ins: Mapping[str, In]):
            @op(name=_node_name(selected, "finalize", node_namespace), ins=dict(selected_ins), out=Out(dict),
                tags={"appsec/pool": "lifecycle"}, pool="lifecycle",
                description=f"Validate and publish the accepted handoff for {selected.job_id}.")
            @guarded_op(configs)
            def finalize(context, claim, **_units):
                config = configs.for_run(context.dagster_run)
                outcome = runner_factory(config).finalize_attempt(selected, claim)
                context.instance.add_run_tags(context.run_id, {
                    f"appsec/{selected.job_id}/attempt": outcome["status"]["attempt_id"],
                    f"appsec/{selected.job_id}/status": outcome["status"]["status"],
                })
                context.add_output_metadata(_metadata_for_outcome(outcome, context.run_id))
                propagated = dict(claim.get("upstream_handoffs", {}))
                if selected.propagate_handoff:
                    propagated[selected.job_id] = outcome["handoff_sha256"]
                return {"run_id": outcome["status"]["run_id"],
                        "trigger": claim["trigger"],
                        "handoffs": propagated,
                        "completed_handoffs": {**dict(claim.get("completed_handoffs", {})),
                                               selected.job_id: outcome["handoff_sha256"]},
                        "completion_status": ("COMPLETED_WITH_GAPS" if "COMPLETED_WITH_GAPS" in {
                            str(claim.get("prior_graph_completion_status", "SUCCEEDED")),
                            str(outcome["status"]["status"]),
                        } else outcome["status"]["status"]),
                        "graph_started_at": claim["graph_started_at"],
                        "resume_decisions": list(claim.get("resume_decisions", []))}
            return finalize
        finalize_ops[job.job_id] = make_finalize(job, finalize_ins)

    @op(name=f"{node_namespace + '__' if node_namespace else ''}{name}__complete",
        ins={job_id: In(dict) for job_id in sorted(terminal_jobs)}, out=Out(dict),
        tags={"appsec/pool": "lifecycle"}, pool="lifecycle",
        description="Finalize application graph receipts and metrics after every terminal job.")
    @guarded_op(configs)
    def complete(context, **terminals):
        config = configs.for_run(context.dagster_run)
        values = list(terminals.values())
        run_ids = {value["run_id"] for value in values}
        triggers = {value["trigger"] for value in values}
        if len(run_ids) != 1 or len(triggers) != 1:
            raise ValueError("terminal branches belong to different application runs or triggers")
        run_id, trigger = run_ids.pop(), triggers.pop()
        if all(job.job_id == "job_build_iteration" for job in jobs):
            return dict(values[0])
        if any(value["completion_status"] not in {"SUCCEEDED", "COMPLETED_WITH_GAPS"} for value in values):
            raise ValueError("terminal branch has not completed successfully")
        completion = ("COMPLETED_WITH_GAPS" if any(
            value["completion_status"] == "COMPLETED_WITH_GAPS" for value in values) else "SUCCEEDED")
        merged = {}
        for field in ("handoffs", "completed_handoffs"):
            merged[field] = {}
            for value in values:
                for job_id, digest in value[field].items():
                    if job_id in merged[field] and merged[field][job_id] != digest:
                        raise ValueError("terminal branches disagree on accepted handoff identities")
                    merged[field][job_id] = digest
        decisions = {}
        for value in values:
            for decision in value["resume_decisions"]:
                job_id = decision["job_id"]
                if job_id in decisions and decisions[job_id] != decision:
                    raise ValueError("terminal branches disagree on resume decisions")
                decisions[job_id] = decision
        ordered_decisions = [decisions[job.job_id] for job in jobs if job.job_id in decisions]
        started = min(datetime.fromisoformat(value["graph_started_at"]) for value in values)
        run_root = config.runtime.runs_dir / run_id
        log = PipelineLog(run_root)
        if len(jobs) > 1:
            from appsec_review.container_runtime.derived_images import cleanup_run_derived_images
            from appsec_review.jobs.build_iterations import finish_build_workspaces
            finish_build_workspaces(run_root, config.build_workspaces)
            cleanup_run_derived_images(
                run_root, log=log, run_id=run_id, trigger=trigger, dagster_run_id=context.run_id
            )
        event = "GRAPH_COMPLETED_WITH_GAPS" if completion == "COMPLETED_WITH_GAPS" else "GRAPH_SUCCEEDED"
        log.write(event, run_id=run_id, trigger=trigger, orchestrator="dagster",
                  details={"dagster_run_id": context.run_id, "completion_status": completion,
                           "duration_ms": max(0, int((datetime.now(timezone.utc) - started).total_seconds() * 1000))})
        log.write("RUN_COMPLETED", run_id=run_id, trigger=trigger, orchestrator="dagster",
                  details={"dagster_run_id": context.run_id, "completion_status": completion})
        atomic_json(run_root / "data" / "orchestration" / "dagster" / f"{context.run_id}.json", {
            "schema": "appsec-review/orchestration-receipt/1",
            "status": "SUCCEEDED", "completion_status": completion,
            "application_run_id": run_id, "orchestrator": {"system": "dagster", "run_id": context.run_id},
            "decisions": ordered_decisions, "handoff_sha256": merged["completed_handoffs"],
        })
        write_run_metrics(run_root)
        finalize_telemetry_report(run_root, config.telemetry_report, repository_root=config.runtime.repository_root)
        finalize_efficacy_report(run_root, config.efficacy_report, runs_dir=config.runtime.runs_dir,
                                 repository_root=config.runtime.repository_root, completed_handoffs=merged["completed_handoffs"])
        return {"run_id": run_id, "trigger": trigger, **merged, "completion_status": completion,
                "graph_started_at": started.isoformat(), "resume_decisions": ordered_decisions}

    @graph(name=name)
    def generated_graph():
        finalized = {}
        for job in jobs:
            upstream_inputs = {f"upstream_{index}": finalized[dependency]
                               for index, dependency in enumerate(dependencies_by_job.get(job.job_id, ())) }
            claim = begin_ops[job.job_id](**upstream_inputs)
            values = {}
            for unit in job.units:
                dependencies = {dependency.replace(".", "__"): values[dependency]
                                for dependency in unit.dependencies}
                values[unit.unit_id] = unit_ops[(job.job_id, unit.unit_id)](
                    claim=claim, **dependencies)
            finalized[job.job_id] = finalize_ops[job.job_id](
                claim=claim, **{unit_id.replace(".", "__"): value for unit_id, value in values.items()})
        return complete(**{job_id: finalized[job_id] for job_id in sorted(terminal_jobs)})

    return generated_graph.to_job(
        description=f"Application-owned integrity lifecycle exposed as the real {name} Dagster DAG.",
        executor_def=execution_definition(configs),
    )


def build_definitions(
    config_path: str | Path | None = None,
    *,
    registry: JobRegistry | None = None,
    runner_factory: RunnerFactory = JobRunner,
) -> Definitions:
    """Build Dagster definitions from the typed config and semantic job registry."""

    reject_uncommissioned_native_execution(definitions=True)
    source = config_path or os.environ.get("APPSEC_REVIEW_CONFIG", "appsec-review.toml")
    config = load_config(source)
    registry = registry or builtin_registry()
    registry.require_matches(config.jobs, surface="Dagster")
    registered = set(registry.job_ids())

    # A job-level enabled flag controls dispatch. Keep disabled jobs registered so configuration
    # validation and a future enablement still work, but make them transparent to every graph.
    registered = {job_id for job_id in registered if job_is_enabled(config, job_id)}

    jobs = []
    schedules = []
    sensors = []
    for job_id in sorted(registered):
        job_config = config.job(job_id)
        if job_id == "job_build_iteration":
            from appsec_review.jobs.job_build_iteration.job import registered_definition
            dagster_job = registered_definition(config, runner_factory)
        elif job_id == "job_tree_sitter_ast":
            from appsec_review.jobs.job_tree_sitter_ast.dagster import build_dagster_job
            dagster_job = build_dagster_job(config, runner_factory)
        else:
            dagster_job = _build_dagster_graph(
                job_config.name, (registry.build(job_id),), config, runner_factory,
                node_namespace="standalone",
            )
        jobs.append(dagster_job)
        if job_config.schedule is not None:
            schedule = job_config.schedule
            schedules.append(
                ScheduleDefinition(
                    name=f"{job_config.name}_schedule",
                    job=dagster_job,
                    cron_schedule=schedule.cron,
                    execution_timezone=schedule.timezone,
                    default_status=(
                        DefaultScheduleStatus.RUNNING
                        if schedule.enabled
                        else DefaultScheduleStatus.STOPPED
                    ),
                )
            )
    # Pre-intake gates run in this order in every composite review graph: the live model check, the
    # image-pin verification, then the target acquisition of the system named by APPSEC_REVIEW_SYSTEM.
    # A disabled gate is transparent, so intake follows the last enabled one.
    gates = gate_ids(registered)
    gate_deps = gate_dependencies(registered)

    def gate_jobs() -> list[Job]:
        return [registry.build(job_id) for job_id in gates]

    from appsec_review.orchestration.topology import enabled_wave1_dependencies
    wave_dependencies = enabled_wave1_dependencies(registered, set(registry.job_ids()))
    if wave_dependencies is not None:
        wave_jobs = [registry.build(job_id) for job_id in wave_dependencies]
        wave_job = _build_dagster_graph("wave1_review", tuple(wave_jobs), config, runner_factory,
                                        job_dependencies=wave_dependencies)
        jobs.append(wave_job)
        error_job, error_sensors = build_error_state_definitions(
            wave_job, config.runtime.runs_dir, telemetry_report=config.telemetry_report,
            repository_root=config.runtime.repository_root)
        jobs.append(error_job)
        sensors.extend(error_sensors)
    if {"job_model_connectivity", "job_review_intake", "job_target_catalog",
        "job_ci_configuration_analysis"} <= registered:
        jobs.append(_build_dagster_graph(
            "ci_configuration_review",
            (*gate_jobs(), registry.build("job_review_intake"),
             registry.build("job_target_catalog"),
             registry.build("job_ci_configuration_analysis")),
            config, runner_factory, node_namespace="ci_review",
        ))
    if {"job_model_connectivity", "job_review_intake", "job_target_catalog", "job_target_analysis_plan",
        "job_project_build", "job_language_build"} <= registered:
        project_dependencies = {
            **gate_deps,
            "job_review_intake": (gates[-1],),
            "job_target_catalog": ("job_review_intake",),
            "job_target_analysis_plan": ("job_target_catalog",),
            "job_project_build": ("job_target_analysis_plan",),
            "job_language_build": ("job_project_build",),
        }
        project_jobs = [*gate_jobs(), registry.build("job_review_intake"),
                        registry.build("job_target_catalog"),
                        registry.build("job_target_analysis_plan"), registry.build("job_project_build"),
                        registry.build("job_language_build")]
        if "job_build_environment_analysis" in registered:
            project_dependencies["job_build_environment_analysis"] = ("job_target_catalog",)
            project_dependencies["job_target_analysis_plan"] = ("job_build_environment_analysis",)
            position = next(index for index, job in enumerate(project_jobs)
                            if job.job_id == "job_target_analysis_plan")
            project_jobs.insert(position, registry.build("job_build_environment_analysis"))
        if "job_artifact_indexing" in registered:
            project_jobs.append(registry.build("job_artifact_indexing"))
            project_dependencies["job_artifact_indexing"] = ("job_language_build",)
        if "job_debug_symbol_indexing" in registered and "job_artifact_indexing" in registered:
            project_jobs.append(registry.build("job_debug_symbol_indexing"))
            project_dependencies["job_debug_symbol_indexing"] = ("job_artifact_indexing",)
        if "job_artifact_security_analysis" in registered:
            project_jobs.append(registry.build("job_artifact_security_analysis"))
            artifact_upstream = ("job_artifact_indexing" if "job_artifact_indexing" in registered
                                 else "job_language_build")
            project_dependencies["job_artifact_security_analysis"] = (artifact_upstream,) + (
                ("job_debug_symbol_indexing",) if "job_debug_symbol_indexing" in project_dependencies else ())
        jobs.append(_build_dagster_graph(
            "project_build_review",
             tuple(project_jobs),
            config, runner_factory, node_namespace="project_build_review",
            job_dependencies=project_dependencies,
        ))
    return Definitions(jobs=jobs, schedules=schedules, sensors=sensors)
