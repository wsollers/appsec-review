"""Topological directory state recovery for the immutable artifact pipeline."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import contextmanager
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
) -> dict[str, Any]:
    """Build a non-mutating topological recovery plan from current instance status."""
    del config, target_root
    root = Path(run_root)
    deps = {
        str(getattr(job, "job_id", job)): tuple(getattr(job, "upstream_job_ids", ()))
        for job in jobs
    }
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
