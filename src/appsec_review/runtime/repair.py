"""Topological directory state recovery for the immutable artifact pipeline."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import contextmanager
import json
from pathlib import Path
from typing import Any

from appsec_review.config import AppConfig
from appsec_review.observability import PipelineLog
from appsec_review.runtime.artifacts import (
    TERMINAL_REUSABLE_STATUSES,
    completed_instances,
    read_instance_status,
    unlink_current_symlink,
    unlink_job_current_symlinks,
    validate_job_id,
)

PUBLICATION_PROTOCOL = "appsec-review/immutable-directory/1"
WORKER_PROTOCOL = "appsec-review/immutable-worker/1"


def transitive_descendants(
    from_job_id: str,
    dependencies: Mapping[str, Sequence[str]],
) -> tuple[str, ...]:
    """Return ``from_job_id`` and every transitive consumer in graph order."""
    validate_job_id(from_job_id)
    if from_job_id not in dependencies:
        raise ValueError(f"restart job is not in graph: {from_job_id}")
    invalidated: set[str] = {from_job_id}
    changed = True
    while changed:
        changed = False
        for job_id, parents in dependencies.items():
            if job_id not in invalidated and any(parent in invalidated for parent in parents):
                invalidated.add(job_id)
                changed = True
    ordered = [job_id for job_id in dependencies if job_id in invalidated]
    for extra in sorted(invalidated - set(ordered)):
        ordered.append(extra)
    return tuple(ordered)


def prepare_topological_restart(
    run_root: Path,
    from_job_id: str,
    dependencies: Mapping[str, Sequence[str]],
) -> dict[str, Any]:
    """Invalidate ``from_job_id`` and transitive descendants by unlinking ``current`` symlinks.

    Historical ``attempt_*`` directories remain untouched for forensics while downstream stages
    cannot accidentally read stale outputs. Valid upstream ``*/current`` directories stay intact.
    """
    root = Path(run_root)
    invalidated = transitive_descendants(from_job_id, dependencies)
    invalidated_set = set(invalidated)
    unlinked_by_job: dict[str, list[str]] = {}
    for job_id in invalidated:
        removed = unlink_job_current_symlinks(root, job_id)
        if removed:
            unlinked_by_job[job_id] = list(removed)

    preserved_upstreams: dict[str, list[str]] = {}
    jobs_root = root / "jobs"
    if jobs_root.is_dir():
        for job_id in dependencies:
            if job_id in invalidated_set:
                continue
            job_dir = jobs_root / job_id
            if not job_dir.is_dir():
                continue
            valid_instances: list[str] = []
            for inst_dir in sorted(p for p in job_dir.iterdir() if p.is_dir()):
                curr = inst_dir / "current"
                if not curr.is_symlink():
                    continue
                try:
                    status = read_instance_status(root, job_id, inst_dir.name)
                except Exception:  # noqa: BLE001
                    unlink_current_symlink(inst_dir)
                    continue
                if status is None or status.get("terminal_status") not in TERMINAL_REUSABLE_STATUSES:
                    unlink_current_symlink(inst_dir)
                else:
                    valid_instances.append(inst_dir.name)
            if valid_instances:
                preserved_upstreams[job_id] = valid_instances
    else:
        for job_id in dependencies:
            if job_id not in invalidated_set:
                instances = [inst for inst, _attempt, _status in completed_instances(root, job_id)]
                if instances:
                    preserved_upstreams[job_id] = instances

    PipelineLog(root).write(
        "TOPOLOGICAL_RESTART_PREPARED",
        run_id=root.name,
        job_id=from_job_id,
        details={
            "restart_from_job": from_job_id,
            "invalidated_jobs": list(invalidated),
            "unlinked_instances": unlinked_by_job,
            "preserved_upstreams": preserved_upstreams,
        },
    )
    return {
        "restart_from_job": from_job_id,
        "invalidated_jobs": list(invalidated),
        "unlinked_instances": unlinked_by_job,
        "preserved_upstreams": preserved_upstreams,
    }


PLAN_SCHEMA = "appsec-review/topological-repair-plan/1"


def plan_repair(
    config: AppConfig,
    run_root: Path,
    jobs: Sequence[Any],
    fingerprint: str | None = None,
    *,
    target_root: Path | None = None,
    restart_from_job: str | None = None,
    dependencies: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    """Build a non-mutating topological recovery plan from current instance status.

    ``dependencies`` is the graph of the enabled jobs. Without it, each job's own contract is used.
    """
    del config, target_root
    root = Path(run_root)
    deps = (
        dependencies
        if dependencies is not None
        else {job.job_id: job.all_dependencies for job in jobs}
    )
    invalidated = (
        transitive_descendants(restart_from_job, deps)
        if restart_from_job is not None
        else ()
    )
    invalidated_set = set(invalidated)
    preserved: dict[str, list[str]] = {}
    reexecute: list[str] = []
    for job in jobs:
        job_id = str(getattr(job, "job_id", job))
        if job_id in invalidated_set:
            reexecute.append(job_id)
            continue
        instances = [inst for inst, _dir, _status in completed_instances(root, job_id)]
        if instances:
            preserved[job_id] = instances
        else:
            reexecute.append(job_id)
    return {
        "schema": PLAN_SCHEMA,
        "run_id": root.name,
        "source_fingerprint": fingerprint,
        "restart_from_job": restart_from_job,
        "invalidated_jobs": list(invalidated),
        "preserved_upstreams": preserved,
        "reexecute_jobs": reexecute,
    }


def stopped_reasons(config: AppConfig, run_root: Path) -> list[str]:
    del config, run_root
    return []


@contextmanager
def worker_scope(
    config: AppConfig,
    run_root: Path,
    *,
    preparing_job: str | None = None,
    orchestration: Mapping[str, str] | None = None,
):
    del config, run_root, preparing_job, orchestration
    yield


CODE_SERVER_INFO_TAG = ".dagster/grpc_info"


def code_server_worker_status(run: Any, *, client_factory: Any = None) -> str:
    """Return the worker status of a terminal run launched by ``DefaultRunLauncher``."""
    info = run.tags.get(CODE_SERVER_INFO_TAG)
    if not isinstance(info, str) or not info:
        raise ValueError("Dagster dispatch carries no code-server address; worker stop cannot be verified")
    try:
        address = json.loads(info)
    except ValueError as exc:
        raise ValueError("Dagster dispatch code-server address is unreadable") from exc
    if client_factory is None:
        from dagster._grpc.client import DagsterGrpcClient

        client_factory = lambda: DagsterGrpcClient(  # noqa: E731
            port=address.get("port"),
            socket=address.get("socket"),
            host=address.get("host"),
            use_ssl=bool(address.get("use_ssl", False)),
        )
    from dagster._grpc.types import CanCancelExecutionRequest, CanCancelExecutionResult, GetCurrentRunsResult
    from dagster._serdes import deserialize_value

    client = client_factory()
    try:
        result = deserialize_value(client.get_current_runs(), GetCurrentRunsResult)
    except Exception as exc:
        if "UNIMPLEMENTED" not in str(exc):
            raise ValueError(
                f"Dagster code server did not answer; worker stop cannot be verified ({type(exc).__name__})"
            ) from exc
        try:
            answer = deserialize_value(
                client.can_cancel_execution(CanCancelExecutionRequest(run_id=run.run_id)),
                CanCancelExecutionResult,
            )
        except Exception as inner:
            raise ValueError(
                f"Dagster code server did not answer; worker stop cannot be verified ({type(inner).__name__})"
            ) from inner
        return "RUNNING" if answer.can_cancel else "NOT_FOUND"
    if result.serializable_error_info is not None:
        raise ValueError("Dagster code server reported an error listing its runs; worker stop cannot be verified")
    return "RUNNING" if run.run_id in set(result.current_runs) else "NOT_FOUND"
