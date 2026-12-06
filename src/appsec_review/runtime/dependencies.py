"""DAG derivation directly from Job Artifact consumption and schedule_after."""
from __future__ import annotations

from collections.abc import Mapping, Sequence

from appsec_review.runtime.job import Job


def semantic_dependencies(
    jobs: Sequence[Job],
    dependencies: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, tuple[str, ...]]:
    """Direct data-flow dependencies derived from ``Job.consumes``."""
    by_id = {job.job_id: job for job in jobs}
    result: dict[str, tuple[str, ...]] = {}
    for job in jobs:
        if job.consumes:
            unknown = [u for u in job.upstream_jobs if u not in by_id]
            if unknown:
                raise ValueError(
                    f"job {job.job_id} consumes Artifact from job outside graph: {unknown[0]}"
                )
            result[job.job_id] = job.upstream_jobs
        elif dependencies is not None and job.job_id in dependencies:
            result[job.job_id] = tuple(dict.fromkeys(dependencies[job.job_id]))
        else:
            result[job.job_id] = ()
    return result


def graph_dependencies(
    jobs: Sequence[Job],
    dependencies: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, tuple[str, ...]]:
    """Execution DAG combining ``Job.schedule_after`` and ``Job.consumes``."""
    by_id = {job.job_id: job for job in jobs}
    result: dict[str, tuple[str, ...]] = {}
    for job in jobs:
        if dependencies is not None:
            combined = tuple(dict.fromkeys(dependencies.get(job.job_id, ())))
        elif len(jobs) == 1:
            combined = ()
        else:
            combined = job.all_dependencies
        for parent in combined:
            if parent not in by_id:
                raise ValueError(
                    f"job dependency {parent} for {job.job_id} is not in graph"
                )
        result[job.job_id] = combined

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(job_id: str, trail: tuple[str, ...]) -> None:
        if job_id in visited:
            return
        if job_id in visiting:
            raise ValueError(f"job dependency cycle at {job_id}: {' -> '.join((*trail, job_id))}")
        visiting.add(job_id)
        for dep in result[job_id]:
            visit(dep, (*trail, job_id))
        visiting.remove(job_id)
        visited.add(job_id)

    for job in jobs:
        visit(job.job_id, ())
    return result


def force_selected(
    job_id: str,
    force_from: str | None,
    dependencies: Mapping[str, Sequence[str]],
) -> bool:
    if force_from is None:
        return False
    if force_from not in dependencies:
        raise ValueError(f"restart/force-from job is not in graph: {force_from}")
    from appsec_review.orchestration.topology import upstream_closure

    return job_id == force_from or force_from in upstream_closure(
        job_id, dependencies, set(dependencies)
    )
