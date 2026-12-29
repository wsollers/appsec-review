from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace as dc_replace
from datetime import datetime, timezone
import os
from pathlib import Path
import stat
import traceback
from types import MappingProxyType
from typing import Any

from dagster import (
    DagsterInvariantViolationError,
    DagsterRunStatus,
    DefaultScheduleStatus,
    Definitions,
    In,
    MetadataValue,
    Nothing,
    Out,
    RunRequest,
    RunsFilter,
    ScheduleDefinition,
    ScheduleEvaluationContext,
    SkipReason,
    graph,
    op,
)

from appsec_review.config import AppConfig, load_config
from appsec_review.config.collection import (
    COLLECTION_GRAPH, PUBLICATION_JOB, CollectionUnavailable, check_collection_binding, publication_prefix,
)
from appsec_review.config.native_dagster import reject_uncommissioned_native_execution
from appsec_review.config.run_selection import RunConfigurations, configurations
from appsec_review.interchange import ProducerStatus
from appsec_review.observability import EventLog, PipelineLog, discard_run_metrics, write_run_metrics
from appsec_review.observability.diagnostics import inventory_error_fields
from appsec_review.orchestration.topology import (
    enabled_wave1_dependencies,
    gate_dependencies,
    gate_ids,
)
from appsec_review.reporting.efficacy_finalize import finalize_efficacy_report
from appsec_review.reporting.telemetry_finalize import finalize_telemetry_report
from appsec_review.runtime import Job, job_is_enabled, plan_jobs, prepare_topological_restart
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    fsync_dir,
    iter_instance_gaps,
    unit_step_dir,
    write_instance_status,
)
from appsec_review.runtime.launch import begin as launch_begin, configured_target, launch_inputs
from appsec_review.runtime import oom_guard as oom_guard_mod
from appsec_review.runtime.registry import JobRegistry, builtin_registry
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import FileLock, RunStore, atomic_json
from .error_state import build_error_state_definitions
from .fail_fast import execution_definition, guarded_op
from .submission_commit import IDENTITY_TAG, submitted_target_commit

RunnerFactory = Callable[[AppConfig], JobRunner]


def _trigger_for_run(tags: dict[str, str]) -> str:
    return "schedule" if "dagster/schedule_name" in tags else "manual"


def _dagster_oom_guard_flags(context: Any) -> dict[str, bool]:
    raw_env = os.environ.get(oom_guard_mod.OOM_GUARD_ENV, "").strip().lower()
    if raw_env in {"1", "true", "yes", "on"}:
        return {"oom_guard": True}
    if raw_env in {"0", "false", "no", "off"}:
        return {"oom_guard": False}
    dagster_run = getattr(context, "dagster_run", None)
    run_config = getattr(dagster_run, "run_config", None)
    exec_cfg = run_config.get("execution") if isinstance(run_config, Mapping) else None
    if isinstance(exec_cfg, Mapping) and "in_process" in exec_cfg:
        return {"oom_guard": False, "_in_process_dagster": True}
    return {"oom_guard": True}


def _seal_failed_step_attempt(
    run_cfg: AppConfig,
    job: Job,
    claim: Mapping[str, Any],
    exc: BaseException,
) -> None:
    """Atomically seal ``attempt_<NNNN>/status.json`` as FAILED and emit ``JOB_FAILED`` at most once.

    When a Dagster step op raises an unhandled exception, Dagster skips downstream ``<job>__finalize``.
    Sealing ``status.json`` (without creating/flipping ``current``) under ``.failed.lock`` ensures
    concurrent sibling step failures write ``status.json`` and ``JOB_FAILED`` at most once.
    """
    run_id = str(claim.get("run_id") or "")
    attempt_id = str(claim.get("attempt_id") or "")
    if not run_id or not attempt_id:
        return
    run_root = RunStore(run_cfg.runtime.runs_dir).resolve(run_id)
    resolved_run_root = run_root.resolve()
    if claim.get("attempt_path"):
        attempt_root = (run_root / str(claim["attempt_path"])).resolve()
    elif claim.get("attempt_root"):
        attempt_root = Path(str(claim["attempt_root"])).resolve()
    else:
        attempt_root = (run_root / "jobs" / job.job_id / "default" / attempt_id).resolve()
    if resolved_run_root not in attempt_root.parents:
        raise ValueError("attempt path escapes run root")
    attempt_root.mkdir(parents=True, exist_ok=True)
    instance = (
        attempt_root.parent.name
        if attempt_root.parent.parent.name == job.job_id
        else "default"
    )
    status_path = attempt_root / "status.json"
    with FileLock(attempt_root / ".failed.lock"):
        if status_path.exists():
            return
        completed_at = datetime.now(timezone.utc).isoformat()
        started_at = str(claim.get("started_at") or completed_at)
        duration_ms = max(
            0,
            int(
                (
                    datetime.fromisoformat(completed_at)
                    - datetime.fromisoformat(started_at)
                ).total_seconds()
                * 1000
            ),
        )
        trace = attempt_root / "logs" / "traceback.txt"
        trace.parent.mkdir(parents=True, exist_ok=True)
        if not trace.exists():
            trace.write_text("".join(traceback.format_exception(exc)), encoding="utf-8")
        GapStreamWriter(attempt_root / "gaps.jsonl", job_id=job.job_id).close()
        gap_count = 0
        retryable_gap_count = 0
        for gap in iter_instance_gaps(attempt_root):
            gap_count += 1
            if gap.retryable is True:
                retryable_gap_count += 1
        ref = inventory_error_fields(exc)
        write_instance_status(
            attempt_root,
            run_id=run_id,
            job_id=job.job_id,
            instance=instance,
            attempt_id=attempt_id,
            terminal_status=ProducerStatus.FAILED.value,
            source_fingerprint=str(claim.get("source_fingerprint") or "none"),
            job_config_sha256=str(claim.get("job_config_sha256") or ""),
            resolved_config_sha256=str(
                claim.get("resolved_config_sha256") or run_cfg.resolved_sha256
            ),
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            gap_count=gap_count,
            retryable_gap_count=retryable_gap_count,
            retry_required=True,
            error={"type": type(exc).__name__, "message": str(exc)[:512], **ref},
        )
        try:
            st = status_path.lstat()
            if stat.S_ISREG(st.st_mode):
                fd = os.open(status_path, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.chmod(status_path, (stat.S_IMODE(st.st_mode) & ~0o222) | 0o444)
        except OSError:
            pass
        fsync_dir(attempt_root)

        pipeline = PipelineLog(run_root)
        already_emitted = pipeline.contains(
            lambda record: record.get("event_type") == "JOB_FAILED"
            and record.get("job_id") == job.job_id
            and record.get("attempt_id") == attempt_id
        )
        if not already_emitted:
            orchestration = dict(claim.get("orchestration", {}))
            dagster_run_id = orchestration.get("run_id")
            events = EventLog(
                attempt_root / "logs" / "events.jsonl",
                pipeline,
                {
                    "run_id": run_id,
                    "job_id": job.job_id,
                    "attempt_id": attempt_id,
                    "trigger": str(claim.get("trigger", "manual")),
                    "orchestrator": str(orchestration.get("system", "dagster")),
                    "dagster_run_id": str(dagster_run_id or "-"),
                },
            )
            events.write(
                "JOB_FAILED",
                job_id=job.job_id,
                run_id=run_id,
                attempt_id=attempt_id,
                trigger=str(claim.get("trigger", "manual")),
                orchestration=orchestration,
                **(
                    {"dagster_run_id": str(dagster_run_id)}
                    if dagster_run_id
                    else {}
                ),
                error_type=type(exc).__name__,
                **ref,
            )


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
    """Map immutable attempt receipts into structured Dagster metadata."""
    status = dict(outcome["status"])
    result = dict(outcome["result"])
    attempt_root = Path(str(outcome["attempt_root"]))
    units = dict(result.get("units", {}))
    outputs = dict(result.get("outputs", {}))
    unit_statuses = {unit_id: receipt.get("status") for unit_id, receipt in units.items()}
    receipt_paths = {
        unit_id: str(unit_step_dir(attempt_root, unit_id) / "status.json")
        for unit_id in units
    }
    app_status = str(status.get("status") or status.get("terminal_status") or "SUCCEEDED")
    metadata: dict[str, Any] = {
        "dagster_run_id": dagster_run_id,
        "application_run_id": status["run_id"],
        "application_attempt_id": status["attempt_id"],
        "application_status": app_status,
        "trigger": status.get("trigger", "manual"),
        "application_status_receipt": MetadataValue.path(str(attempt_root / "status.json")),
        "application_result_receipt": MetadataValue.path(str(attempt_root / "result.json")),
        "step_statuses": MetadataValue.json(dict(result.get("steps", {}))),
        "unit_statuses": MetadataValue.json(unit_statuses),
        "unit_receipt_paths": MetadataValue.json(receipt_paths),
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


def _monitor_job_selection(
    job_def: Any,
    step_keys: Any,
    jobs: tuple[Job, ...],
    dependencies: Mapping[str, tuple[str, ...]],
    namespace: str,
) -> tuple[dict[str, tuple[str, ...]], tuple[str, ...]]:
    """Observe the submitted Dagster subset without changing dispatch or dependency grants."""
    nodes = {node.name for node in job_def.graph.node_defs}
    if step_keys is not None:
        nodes &= set(step_keys)
    selected: set[str] = set()
    partial: list[str] = []
    for job in jobs:
        expected = {
            _node_name(job, suffix, namespace)
            for suffix in ("begin", "finalize", *(unit.unit_id for unit in job.units))
        }
        if expected & nodes:
            selected.add(job.job_id)
            if not expected <= nodes:
                partial.append(job.job_id)
    return (
        {job_id: tuple(parent for parent in dependencies[job_id] if parent in selected) for job_id in sorted(selected)},
        tuple(sorted(partial)),
    )


_JOB_STEP_POOLS: Mapping[str, Mapping[str, str]] = {
    "job_inference_security_review": {
        "lead_review": "inference_teams",
        "hunt_review": "inference_teams",
        "club_verification": "inference_teams",
        "scoring": "inference_score",
        "attack_chains": "inference_teams",
        "publication": "lifecycle",
    },
    "job_remediation_planning": {"assess": "inference_teams", "acceptance": "lifecycle"},
    "job_remediation_validation": {"assess": "inference_teams", "acceptance": "lifecycle"},
    "job_dossier_publication": {"acceptance": "lifecycle"},
    "job_threat_model_generation": {"publication": "lifecycle"},
    "job_threat_model_report": {"acceptance": "lifecycle"},
    "job_independent_review_club": {"club": "inference_teams", "publication": "lifecycle"},
    "job_review_data_indexing": {"publish": "lifecycle"},
}
_JOB_DEFAULT_POOLS: Mapping[str, str] = {
    "job_inference_security_review": "application",
    "job_independent_review_club": "application",
    "job_code_graph_index": "index",
    "job_review_data_indexing": "index",
    "job_remediation_planning": "application",
    "job_remediation_validation": "application",
    "job_dossier_publication": "application",
    "job_threat_model_generation": "application",
    "job_threat_model_report": "application",
}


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
    if step in {
        "compiled",
        "ast",
        "ir",
        "codeql",
        "joern",
        "binary",
        "provenance",
        "inspection",
        "deterministic",
        "inference",
    }:
        return "cpp_analysis"
    task = unit_id.rsplit(".", 1)[-1]
    if task.endswith("_scan"):
        return "ci_linter" if unit_id.startswith("ci_analysis.") else "scanner"
    if task.endswith("_index"):
        return "index"
    return "lifecycle" if unit_id.startswith("__") else "application"


MIN_PARALLEL_INFERENCE_TEAMS_POOL = 3


def _promote_inference_teams_pool(cfg: AppConfig) -> AppConfig:
    """Ensure Dagster's ``inference_teams`` op-concurrency pool has >=3 slots when parallel lanes are enabled.

    ``club_verification.verify_propositions``, ``hunt_review.teams``, and ``lead_review.teams`` all map to
    ``inference_teams``; keeping at least 3 op slots prevents ``club_verification`` from starving ``lead_review``
    while ``CrossLaneTeamSemaphore`` still strictly bounds actual LLM team concurrency. Explicit single-slot
    overrides (``inference_teams = 1``) remain untouched.
    """
    cur = cfg.dagster.pool_limits.get("inference_teams")
    if cur is None or int(cur) < 2 or int(cur) >= MIN_PARALLEL_INFERENCE_TEAMS_POOL:
        return cfg
    updated_limits = MappingProxyType({
        **dict(cfg.dagster.pool_limits),
        "inference_teams": MIN_PARALLEL_INFERENCE_TEAMS_POOL,
    })
    return dc_replace(cfg, dagster=dc_replace(cfg.dagster, pool_limits=updated_limits))


class _ExecutorRunConfigurations(RunConfigurations):
    """Adapter around ``RunConfigurations`` applying the 3-slot ``inference_teams`` floor for Dagster's executor."""

    def __init__(self, inner: RunConfigurations) -> None:
        super().__init__(_promote_inference_teams_pool(inner.base))
        self._inner = inner

    def for_run(self, dagster_run: Any) -> AppConfig:
        return _promote_inference_teams_pool(self._inner.for_run(dagster_run))

    def for_tags(self, tags: Mapping[str, str] | None, *, collection_only: bool = False) -> AppConfig:
        return _promote_inference_teams_pool(self._inner.for_tags(dict(tags or {}), collection_only=collection_only))


def _sync_instance_inference_teams_pool(instance: Any, cfg: AppConfig) -> None:
    """Raise any persisted Dagster instance op-concurrency limit on ``inference_teams`` from 2 to >=3."""
    raw = cfg.dagster.pool_limits.get("inference_teams")
    if raw is None or int(raw) < 2:
        return
    target = max(MIN_PARALLEL_INFERENCE_TEAMS_POOL, int(raw))
    els = getattr(instance, "event_log_storage", None)
    if els is None or not callable(getattr(els, "get_pool_limits", None)):
        return
    try:
        limits = {p.name: p.limit for p in els.get_pool_limits()}
        if "inference_teams" in limits and int(limits["inference_teams"]) < target:
            els.set_concurrency_slots("inference_teams", target)
    except Exception:  # noqa: BLE001
        pass


def _build_dagster_graph(
    name: str,
    jobs: tuple[Job, ...],
    config: AppConfig | RunConfigurations,
    runner_factory: RunnerFactory,
    *,
    node_namespace: str = "",
    job_dependencies: Mapping[str, tuple[str, ...]] | None = None,
):
    configs = configurations(config)
    by_id = {job.job_id: job for job in jobs}
    if job_dependencies is None:
        in_graph = set(by_id)
        job_dependencies = {
            job.job_id: tuple(dep for dep in job.all_dependencies if dep in in_graph)
            for job in jobs
        }
    ordered_jobs: list[Job] = []
    seen_jobs: set[str] = set()

    def _order_job(job_id: str) -> None:
        if job_id in seen_jobs or job_id not in by_id:
            return
        seen_jobs.add(job_id)
        for dep in job_dependencies.get(job_id, ()):
            _order_job(dep)
        ordered_jobs.append(by_id[job_id])

    for job in jobs:
        _order_job(job.job_id)
    jobs = tuple(ordered_jobs)
    plan_jobs(jobs, configs.base)
    from appsec_review.runtime.dependencies import force_selected, graph_dependencies

    dependencies_by_job = graph_dependencies(jobs, job_dependencies)
    begin_ops: dict[str, Any] = {}
    unit_ops: dict[tuple[str, str], Any] = {}
    finalize_ops: dict[str, Any] = {}
    terminal_jobs = {job.job_id for job in jobs} - {
        dependency for values in dependencies_by_job.values() for dependency in values
    }

    for job in jobs:
        begin_ins = {
            f"upstream_{index}": In(dict)
            for index, _dependency in enumerate(dependencies_by_job.get(job.job_id, ()))
        }

        def make_begin(selected: Job, ins: Mapping[str, In]):
            @op(
                name=_node_name(selected, "begin", node_namespace),
                ins=dict(ins),
                out=Out(dict),
                tags={"appsec/pool": "lifecycle"},
                pool="lifecycle",
                description=f"Allocate or reuse an immutable attempt for {selected.job_id}.",
            )
            @guarded_op(configs)
            def begin(context, **inputs):
                run_cfg = configs.for_run(context.dagster_run)
                if selected.job_id == "job_inference_security_review":
                    _sync_instance_inference_teams_pool(context.instance, run_cfg)
                upstream_values = [dict(value) for value in inputs.values()]
                run_ids = {str(value.get("run_id")) for value in upstream_values if value.get("run_id")}
                if len(run_ids) > 1:
                    raise ValueError("parallel upstream branches belong to different application runs")
                upstream = {
                    "run_id": next(iter(run_ids), None),
                    "completed_attempts": {
                        key: attempt
                        for value in upstream_values
                        for key, attempt in dict(value.get("completed_attempts", {})).items()
                    },
                    "completion_status": (
                        "COMPLETED_WITH_GAPS"
                        if any(value.get("completion_status") == "COMPLETED_WITH_GAPS" for value in upstream_values)
                        else "SUCCEEDED"
                    ),
                    "graph_started_at": next(
                        (value.get("graph_started_at") for value in upstream_values if value.get("graph_started_at")),
                        None,
                    ),
                    "resume_decisions": [
                        decision
                        for value in upstream_values
                        for decision in value.get("resume_decisions", [])
                    ],
                }
                tags = dict(context.dagster_run.tags)
                force_from = tags.get("appsec/restart_from_job") or tags.get("appsec/force_from")
                forced = force_selected(selected.job_id, force_from, dependencies_by_job)
                iteration_request = tags.get("appsec/iteration_request")
                if selected.job_id == "job_build_iteration" and not iteration_request:
                    raise ValueError("internal build iteration requires an immutable request tag")
                run_id = upstream.get("run_id") or tags.get("appsec/application_run_id")
                if run_cfg.collection_only and (force_from or (run_id and not upstream.get("run_id"))):
                    raise ValueError("collection requires a fresh run; re-execution is refused")
                monitor_jobs, partial_jobs = _monitor_job_selection(
                    context.job_def,
                    context.dagster_run.step_keys_to_execute,
                    jobs,
                    dependencies_by_job,
                    node_namespace,
                )
                if run_id:
                    run_root = RunStore(run_cfg.runtime.runs_dir).resolve(str(run_id))
                    if force_from == selected.job_id:
                        with FileLock(run_root / "data" / "resume.lock"):
                            check_collection_binding(run_root, run_cfg.collection_only, run_cfg.resolved_sha256)
                            prepare_topological_restart(run_root, force_from, dependencies_by_job)
                    try:
                        from appsec_review.observability.monitor_inputs import record_graph_selection

                        record_graph_selection(
                            run_cfg,
                            run_root,
                            monitor_jobs,
                            dagster_run_id=context.run_id,
                            partial_jobs=partial_jobs,
                        )
                    except Exception:  # noqa: BLE001
                        pass

                target = configured_target(
                    run_cfg.runtime.repository_root,
                    run_cfg.target_acquisition.targets_dir,
                )
                launch_in = launch_inputs(selected, target=target)
                runner = runner_factory(run_cfg)
                if not run_id or not (run_root / "run.json").exists():
                    target_commit = submitted_target_commit(
                        run_cfg.runtime.repository_root,
                        dagster_run_id=context.run_id,
                        identity_sha256=tags.get(IDENTITY_TAG),
                        target=target,
                    )
                    if target_commit is not None:
                        runner.target_git_sha = target_commit
                claim = launch_begin(
                    runner,
                    selected,
                    launch_in,
                    run_id=run_id,
                    trigger=_trigger_for_run(tags),
                    orchestration={
                        "system": "dagster",
                        "run_id": context.run_id,
                        "workflow": context.dagster_run.job_name,
                        "node": context.op.name,
                        **({"iteration_request": iteration_request} if iteration_request else {}),
                    },
                    **({"force": True} if forced else {}),
                )
                if not run_id:
                    try:
                        from appsec_review.observability.monitor_inputs import record_graph_selection

                        record_graph_selection(
                            run_cfg,
                            run_cfg.runtime.runs_dir / str(claim["run_id"]),
                            monitor_jobs,
                            dagster_run_id=context.run_id,
                            partial_jobs=partial_jobs,
                        )
                    except Exception:  # noqa: BLE001
                        pass
                created_at = getattr(context.dagster_run, "create_timestamp", None)
                if isinstance(created_at, (int, float)):
                    queue_delay_ms = max(0, int((datetime.now(timezone.utc).timestamp() - created_at) * 1000))
                    PipelineLog(run_cfg.runtime.runs_dir / str(claim["run_id"])).write(
                        "DAGSTER_QUEUE_DELAY",
                        run_id=str(claim["run_id"]),
                        job_id=selected.job_id,
                        attempt_id=str(claim["attempt_id"]),
                        trigger=str(claim["trigger"]),
                        orchestrator="dagster",
                        details={"dagster_run_id": context.run_id, "queue_delay_ms": queue_delay_ms},
                    )
                claim = {
                    **dict(claim),
                    "graph_started_at": upstream.get("graph_started_at") or claim["started_at"],
                    "prior_graph_completion_status": upstream.get("completion_status", "SUCCEEDED"),
                    "completed_attempts": dict(upstream.get("completed_attempts", {})),
                    "resume_decisions": [
                        *upstream.get("resume_decisions", []),
                        {
                            "job_id": selected.job_id,
                            "action": "reuse" if claim.get("reused") else "execute",
                        },
                    ],
                }
                context.instance.add_run_tags(
                    context.run_id,
                    {
                        "appsec/application_run_id": str(claim["run_id"]),
                        "appsec/trigger": str(claim["trigger"]),
                    },
                )
                context.add_output_metadata({
                    "application_run_id": claim["run_id"],
                    "application_attempt_id": claim["attempt_id"],
                    "job_id": selected.job_id,
                })
                return dict(claim)

            return begin

        begin_ops[job.job_id] = make_begin(job, begin_ins)

        for unit in job.units:
            dependency_ins = {dependency.replace(".", "__"): In(Nothing) for dependency in unit.dependencies}
            ins = {"claim": In(dict), **dependency_ins}

            def make_unit(selected_job: Job, selected_unit, selected_ins: Mapping[str, In]):
                @op(
                    name=_node_name(selected_job, selected_unit.unit_id, node_namespace),
                    ins=dict(selected_ins),
                    out=Out(Nothing),
                    tags={"appsec/pool": _pool_for(selected_unit.unit_id, selected_job.job_id)},
                    pool=_pool_for(selected_unit.unit_id, selected_job.job_id),
                    description=f"Execute or reuse {selected_job.job_id}.{selected_unit.unit_id}.",
                )
                @guarded_op(configs)
                def execute(context, claim, **_dependencies):
                    run_cfg = configs.for_run(context.dagster_run)
                    dagster_run_id = getattr(context, "run_id", context.dagster_run.run_id)
                    guard_flags = _dagster_oom_guard_flags(context)
                    correlated = {
                        **dict(claim),
                        **guard_flags,
                        "orchestration": {
                            **dict(claim.get("orchestration", {})),
                            "run_id": dagster_run_id,
                            "node": context.op.name,
                        },
                    }
                    try:
                        runner = runner_factory(run_cfg)
                        if isinstance(runner, JobRunner) or not correlated.get("oom_guard"):
                            output = runner.execute_or_reuse_unit(
                                selected_job,
                                correlated,
                                selected_unit.unit_id,
                            )
                        else:
                            run_root = RunStore(run_cfg.runtime.runs_dir).resolve(str(correlated["run_id"]))
                            attempt_root = (run_root / str(correlated["attempt_path"])).resolve()
                            unit_root = unit_step_dir(attempt_root, selected_unit.unit_id)
                            guarded = oom_guard_mod.execute_with_oom_guard(
                                lambda: runner.execute_or_reuse_unit(
                                    selected_job,
                                    correlated,
                                    selected_unit.unit_id,
                                ),
                                run_root=run_root,
                                attempt_root=attempt_root,
                                run_id=str(correlated["run_id"]),
                                job_id=selected_job.job_id,
                                attempt_id=str(correlated["attempt_id"]),
                                unit_id=selected_unit.unit_id,
                                trigger=str(correlated.get("trigger", "manual")),
                                orchestrator="dagster",
                                stop_on_fault=selected_job.stop_on_fault,
                                cleanup_dirs=(unit_root,),
                                scratch_root=unit_root / ".oom_guard",
                            )
                            if not guarded.degraded:
                                output = dict(guarded.value)
                            else:
                                assert guarded.first_fault is not None and guarded.second_fault is not None
                                fallback_runner = JobRunner(run_cfg, oom_guard=False)
                                fallback_ctx = fallback_runner._context(selected_job, correlated)
                                pred_entries, _ = fallback_runner._collect_unit_predecessors(
                                    selected_job, fallback_ctx, selected_unit.unit_id
                                )
                                gap_rec = oom_guard_mod.build_retry_fault_gap(
                                    job_id=selected_job.job_id,
                                    unit_id=selected_unit.unit_id,
                                    first_fault=guarded.first_fault,
                                    second_fault=guarded.second_fault,
                                )
                                output = fallback_runner._salvage_or_write_degraded_unit(
                                    selected_job,
                                    fallback_ctx,
                                    selected_unit,
                                    pred_entries,
                                    gap_record=gap_rec,
                                    started_at=str(correlated.get("started_at") or datetime.now(timezone.utc).isoformat()),
                                )
                    except BaseException as exc:
                        try:
                            _seal_failed_step_attempt(run_cfg, selected_job, correlated, exc)
                        except Exception as seal_exc:  # noqa: BLE001
                            exc.add_note(
                                f"failed-attempt sealing unavailable: {type(seal_exc).__name__}: {seal_exc}"
                            )
                        raise
                    context.add_output_metadata({
                        "application_run_id": claim["run_id"],
                        "application_attempt_id": claim["attempt_id"],
                        "job_id": selected_job.job_id,
                        "unit_id": selected_unit.unit_id,
                        "producer": output.get("tool_id", "-"),
                        "disposition": str(output.get("terminal_status", "SUCCEEDED")),
                        "gaps": MetadataValue.json(list(output.get("gaps", ()))[:50]),
                    })

                return execute

            unit_ops[(job.job_id, unit.unit_id)] = make_unit(job, unit, ins)

        finalize_ins = {
            "claim": In(dict),
            **{unit.unit_id.replace(".", "__"): In(Nothing) for unit in job.units},
        }

        def make_finalize(selected: Job, selected_ins: Mapping[str, In]):
            @op(
                name=_node_name(selected, "finalize", node_namespace),
                ins=dict(selected_ins),
                out=Out(dict),
                tags={"appsec/pool": "lifecycle"},
                pool="lifecycle",
                description=f"Seal immutable outputs and flip current symlink for {selected.job_id}.",
            )
            @guarded_op(configs)
            def finalize(context, claim, **_units):
                run_cfg = configs.for_run(context.dagster_run)
                dagster_run_id = getattr(context, "run_id", context.dagster_run.run_id)
                guard_flags = _dagster_oom_guard_flags(context)
                correlated = {
                    **dict(claim),
                    **guard_flags,
                    "orchestration": {
                        **dict(claim.get("orchestration", {})),
                        "run_id": dagster_run_id,
                        "node": context.op.name,
                    },
                }
                try:
                    runner = runner_factory(run_cfg)
                    if isinstance(runner, JobRunner) or not correlated.get("oom_guard"):
                        outcome = runner.finalize_attempt(selected, correlated)
                    else:
                        run_root = RunStore(run_cfg.runtime.runs_dir).resolve(str(correlated["run_id"]))
                        attempt_root = (run_root / str(correlated["attempt_path"])).resolve()
                        guarded = oom_guard_mod.execute_with_oom_guard(
                            lambda: runner.finalize_attempt(selected, correlated),
                            run_root=run_root,
                            attempt_root=attempt_root,
                            run_id=str(correlated["run_id"]),
                            job_id=selected.job_id,
                            attempt_id=str(correlated["attempt_id"]),
                            unit_id="finalize",
                            trigger=str(correlated.get("trigger", "manual")),
                            orchestrator="dagster",
                            stop_on_fault=selected.stop_on_fault,
                            cleanup_dirs=(attempt_root,),
                        )
                        if not guarded.degraded:
                            outcome = dict(guarded.value)
                        else:
                            assert guarded.first_fault is not None and guarded.second_fault is not None
                            fallback_runner = JobRunner(run_cfg, oom_guard=False)
                            fallback_ctx = fallback_runner._context(selected, correlated)
                            gap_rec = oom_guard_mod.build_retry_fault_gap(
                                job_id=selected.job_id,
                                unit_id="finalize",
                                first_fault=guarded.first_fault,
                                second_fault=guarded.second_fault,
                            )
                            outcome = fallback_runner._seal_degraded_attempt(
                                selected,
                                fallback_ctx,
                                correlated,
                                {"schema": selected.schema_identity},
                                degraded_units=("finalize",),
                                extra_gaps=(gap_rec,),
                            )
                except BaseException as exc:
                    try:
                        _seal_failed_step_attempt(run_cfg, selected, correlated, exc)
                    except Exception as seal_exc:  # noqa: BLE001
                        exc.add_note(
                            f"failed-attempt sealing unavailable: {type(seal_exc).__name__}: {seal_exc}"
                        )
                    raise
                attempt_id = str(outcome["status"]["attempt_id"])
                job_status = str(outcome["status"]["status"])
                context.instance.add_run_tags(
                    context.run_id,
                    {
                        f"appsec/{selected.job_id}/attempt": attempt_id,
                        f"appsec/{selected.job_id}/status": job_status,
                    },
                )
                context.add_output_metadata(_metadata_for_outcome(outcome, context.run_id))
                return {
                    "run_id": outcome["status"]["run_id"],
                    "trigger": claim["trigger"],
                    "completed_attempts": {
                        **dict(claim.get("completed_attempts", {})),
                        selected.job_id: attempt_id,
                    },
                    "completion_status": (
                        "COMPLETED_WITH_GAPS"
                        if "COMPLETED_WITH_GAPS"
                        in {str(claim.get("prior_graph_completion_status", "SUCCEEDED")), job_status}
                        else job_status
                    ),
                    "graph_started_at": claim["graph_started_at"],
                    "resume_decisions": list(claim.get("resume_decisions", [])),
                }

            return finalize

        finalize_ops[job.job_id] = make_finalize(job, finalize_ins)

    @op(
        name=f"{node_namespace + '__' if node_namespace else ''}{name}__complete",
        ins={job_id: In(dict) for job_id in sorted(terminal_jobs)},
        out=Out(dict),
        tags={"appsec/pool": "lifecycle"},
        pool="lifecycle",
        description="Finalize application graph receipts and metrics after every terminal job.",
    )
    @guarded_op(configs)
    def complete(context, **terminals):
        run_cfg = configs.for_run(context.dagster_run)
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
        completion = (
            "COMPLETED_WITH_GAPS"
            if any(value["completion_status"] == "COMPLETED_WITH_GAPS" for value in values)
            else "SUCCEEDED"
        )
        completed_attempts: dict[str, str] = {}
        for value in values:
            for job_id, attempt_id in value.get("completed_attempts", {}).items():
                if job_id in completed_attempts and completed_attempts[job_id] != attempt_id:
                    raise ValueError("terminal branches disagree on completed attempts")
                completed_attempts[job_id] = attempt_id
        decisions: dict[str, Any] = {}
        for value in values:
            for decision in value["resume_decisions"]:
                job_id = decision["job_id"]
                if job_id in decisions and decisions[job_id] != decision:
                    raise ValueError("terminal branches disagree on resume decisions")
                decisions[job_id] = decision
        ordered_decisions = [decisions[job.job_id] for job in jobs if job.job_id in decisions]
        started = min(datetime.fromisoformat(value["graph_started_at"]) for value in values)
        run_root = run_cfg.runtime.runs_dir / run_id
        log = PipelineLog(run_root)
        extra = {}
        if run_cfg.collection_only:
            from appsec_review.reporting.collection import collection_result
            extra["collection"] = collection_result(
                run_root, completed_attempts[PUBLICATION_JOB], run_cfg.resolved_sha256)
            context.add_output_metadata(extra["collection"])
        if len(jobs) > 1:
            from appsec_review.container_runtime.derived_images import cleanup_run_derived_images
            from appsec_review.jobs.build_iterations import finish_build_workspaces

            finish_build_workspaces(run_root, run_cfg.build_workspaces)
            cleanup_run_derived_images(
                run_root,
                log=log,
                run_id=run_id,
                trigger=trigger,
                dagster_run_id=context.run_id,
            )
        event = "GRAPH_COMPLETED_WITH_GAPS" if completion == "COMPLETED_WITH_GAPS" else "GRAPH_SUCCEEDED"
        log.write(
            event,
            run_id=run_id,
            trigger=trigger,
            orchestrator="dagster",
            details={
                "dagster_run_id": context.run_id,
                "completion_status": completion,
                "duration_ms": max(0, int((datetime.now(timezone.utc) - started).total_seconds() * 1000)),
            },
        )
        log.write(
            "RUN_COMPLETED",
            run_id=run_id,
            trigger=trigger,
            orchestrator="dagster",
            details={"dagster_run_id": context.run_id, "completion_status": completion, **extra},
        )
        atomic_json(
            run_root / "data" / "orchestration" / "dagster" / f"{context.run_id}.json",
            {
                "schema": "appsec-review/orchestration-receipt/2",
                "status": "SUCCEEDED",
                "completion_status": completion,
                "application_run_id": run_id,
                "orchestrator": {"system": "dagster", "run_id": context.run_id},
                "decisions": ordered_decisions,
                "attempts": completed_attempts,
                **extra,
            },
        )
        # The run is already recorded as finished: a failed statistics file must not fail it now.
        try:
            write_run_metrics(run_root)
        except Exception as exc:  # noqa: BLE001
            context.log.warning(
                f"run metrics for {run_id} were not written: {type(exc).__name__}{discard_run_metrics(run_root)}")
        finalize_telemetry_report(
            run_root,
            run_cfg.telemetry_report,
            repository_root=run_cfg.runtime.repository_root,
        )
        finalize_efficacy_report(
            run_root,
            run_cfg.efficacy_report,
            runs_dir=run_cfg.runtime.runs_dir,
            repository_root=run_cfg.runtime.repository_root,
            completed_handoffs=completed_attempts,
        )
        return {
            "run_id": run_id,
            "trigger": trigger,
            "completed_attempts": completed_attempts,
            "completion_status": completion,
            "graph_started_at": started.isoformat(),
            "resume_decisions": ordered_decisions,
            **extra,
        }

    @graph(name=name)
    def generated_graph():
        finalized = {}
        for job in jobs:
            upstream_inputs = {
                f"upstream_{index}": finalized[dependency]
                for index, dependency in enumerate(dependencies_by_job.get(job.job_id, ()))
            }
            claim = begin_ops[job.job_id](**upstream_inputs)
            values = {}
            for unit in job.units:
                dependencies = {
                    dependency.replace(".", "__"): values[dependency]
                    for dependency in unit.dependencies
                }
                values[unit.unit_id] = unit_ops[(job.job_id, unit.unit_id)](claim=claim, **dependencies)
            finalized[job.job_id] = finalize_ops[job.job_id](
                claim=claim,
                **{unit_id.replace(".", "__"): value for unit_id, value in values.items()},
            )
        return complete(**{job_id: finalized[job_id] for job_id in sorted(terminal_jobs)})

    return generated_graph.to_job(
        description=f"Application-owned immutable directory pipeline exposed as the {name} Dagster DAG.",
        executor_def=execution_definition(_ExecutorRunConfigurations(configs)),
    )


_SCHEDULE_BLOCKING_STATUSES: tuple[DagsterRunStatus, ...] = (
    DagsterRunStatus.QUEUED,
    DagsterRunStatus.NOT_STARTED,
    DagsterRunStatus.STARTING,
    DagsterRunStatus.STARTED,
)
_NON_BLOCKING_SCHEDULE_JOBS: frozenset[str] = frozenset({"wave1_error_state"})


def _make_schedule_execution_fn(
    scheduled_job_name: str,
) -> Callable[[ScheduleEvaluationContext], RunRequest | SkipReason]:
    """Defer scheduled maintenance runs while any review, collection, or peer run is active."""

    def _evaluate_schedule(context: ScheduleEvaluationContext) -> RunRequest | SkipReason:
        try:
            instance = getattr(context, "instance", None)
        except DagsterInvariantViolationError:
            instance = None
        if instance is not None:
            active_runs = instance.get_runs(
                filters=RunsFilter(statuses=list(_SCHEDULE_BLOCKING_STATUSES)),
            )
            for active in active_runs:
                if active.job_name in _NON_BLOCKING_SCHEDULE_JOBS:
                    continue
                return SkipReason(
                    f"Deferring {scheduled_job_name} schedule while active run "
                    f"{active.run_id} ({active.job_name}) is in progress"
                )
        return RunRequest()

    return _evaluate_schedule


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
    registered = {job_id for job_id in registry.job_ids() if job_is_enabled(config, job_id)}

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
                job_config.name,
                (registry.build(job_id),),
                config,
                runner_factory,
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
                    execution_fn=_make_schedule_execution_fn(job_config.name),
                    default_status=(
                        DefaultScheduleStatus.RUNNING if schedule.enabled else DefaultScheduleStatus.STOPPED
                    ),
                )
            )

    gates = gate_ids(registered)
    gate_deps = gate_dependencies(registered)

    def gate_jobs() -> list[Job]:
        return [registry.build(job_id) for job_id in gates]

    wave_dependencies = enabled_wave1_dependencies(registered, set(registry.job_ids()))
    if wave_dependencies is not None:
        wave_jobs = [registry.build(job_id) for job_id in wave_dependencies]
        wave_job = _build_dagster_graph(
            "wave1_review",
            tuple(wave_jobs),
            config,
            runner_factory,
            job_dependencies=wave_dependencies,
        )
        jobs.append(wave_job)
        collection_job = None
        try:
            selected = publication_prefix(wave_dependencies, config.jobs)
        except CollectionUnavailable:
            # The operator and direct CLI surface the exact refusal; keep unrelated definitions available.
            selected = None
        if selected is not None:
            collection_job = _build_dagster_graph(
                COLLECTION_GRAPH, tuple(registry.build(job_id) for job_id in selected), config,
                runner_factory, node_namespace="collection", job_dependencies=selected)
            jobs.append(collection_job)
        error_job, error_sensors = build_error_state_definitions(
            wave_job,
            config.runtime.runs_dir,
            collection_job=collection_job,
            telemetry_report=config.telemetry_report,
            repository_root=config.runtime.repository_root,
        )
        jobs.append(error_job)
        sensors.extend(error_sensors)

    if {"job_model_connectivity", "job_review_intake", "job_target_catalog", "job_ci_configuration_analysis"} <= registered:
        jobs.append(
            _build_dagster_graph(
                "ci_configuration_review",
                (
                    *gate_jobs(),
                    registry.build("job_review_intake"),
                    registry.build("job_target_catalog"),
                    registry.build("job_ci_configuration_analysis"),
                ),
                config,
                runner_factory,
                node_namespace="ci_review",
            )
        )
    if {
        "job_model_connectivity",
        "job_review_intake",
        "job_target_catalog",
        "job_target_analysis_plan",
        "job_project_build",
        "job_language_build",
    } <= registered:
        project_dependencies: dict[str, tuple[str, ...]] = {
            **gate_deps,
            "job_review_intake": (gates[-1],),
            "job_target_catalog": ("job_review_intake",),
            "job_target_analysis_plan": ("job_target_catalog",),
            "job_project_build": ("job_target_analysis_plan",),
            "job_language_build": ("job_project_build",),
        }
        project_jobs = [
            *gate_jobs(),
            registry.build("job_review_intake"),
            registry.build("job_target_catalog"),
            registry.build("job_target_analysis_plan"),
            registry.build("job_project_build"),
            registry.build("job_language_build"),
        ]
        if "job_build_environment_analysis" in registered:
            project_dependencies["job_build_environment_analysis"] = ("job_target_catalog",)
            project_dependencies["job_target_analysis_plan"] = ("job_build_environment_analysis",)
            position = next(
                index for index, item in enumerate(project_jobs) if item.job_id == "job_target_analysis_plan"
            )
            project_jobs.insert(position, registry.build("job_build_environment_analysis"))
        if "job_artifact_indexing" in registered:
            project_jobs.append(registry.build("job_artifact_indexing"))
            project_dependencies["job_artifact_indexing"] = ("job_language_build",)
        if "job_debug_symbol_indexing" in registered and "job_artifact_indexing" in registered:
            project_jobs.append(registry.build("job_debug_symbol_indexing"))
            project_dependencies["job_debug_symbol_indexing"] = ("job_artifact_indexing",)
        if "job_artifact_security_analysis" in registered:
            project_jobs.append(registry.build("job_artifact_security_analysis"))
            artifact_upstream = (
                "job_artifact_indexing" if "job_artifact_indexing" in registered else "job_language_build"
            )
            project_dependencies["job_artifact_security_analysis"] = (artifact_upstream,) + (
                ("job_debug_symbol_indexing",) if "job_debug_symbol_indexing" in project_dependencies else ()
            )
        jobs.append(
            _build_dagster_graph(
                "project_build_review",
                tuple(project_jobs),
                config,
                runner_factory,
                node_namespace="project_build_review",
                job_dependencies=project_dependencies,
            )
        )
    return Definitions(jobs=jobs, schedules=schedules, sensors=sensors)
