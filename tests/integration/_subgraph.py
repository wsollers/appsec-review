"""Subgraph helpers for integration tests that execute a slice of jobs via GraphRunner."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from appsec_review.config import AppConfig
from appsec_review.runtime import Artifact, GraphRunner, Job, JobRunner, TargetAccess
from appsec_review.runtime.artifacts import read_instance_status, resolve_current_attempt
from appsec_review.runtime.resume import job_config_sha256
from appsec_review.storage import atomic_json


def _seeded_upstream_job(config: AppConfig, run_root: Path, job_id: str) -> Job:
    attempt = resolve_current_attempt(run_root, job_id)
    assert attempt is not None, f"expected seeded current attempt for {job_id}"
    status = dict(read_instance_status(run_root, job_id) or {})
    expected_cfg_digest = job_config_sha256(config, job_id)
    if not status.get("job_config_sha256"):
        status["job_config_sha256"] = expected_cfg_digest
        atomic_json(attempt / "status.json", status)
    from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
    known = {art.name: art for art in ARTIFACTS_BY_JOB.get(job_id, ())}
    out_root = attempt / "out"
    produces = (
        tuple(
            known.get(entry.name, Artifact(job=job_id, name=entry.name))
            for entry in sorted(out_root.iterdir())
            if entry.is_dir()
        )
        if out_root.is_dir()
        else tuple(known.values())
    )
    uses_fp = str(status.get("source_fingerprint") or "none") != "none"
    return Job(
        job_id,
        job_id,
        lambda _ctx: {"gaps": [], "terminal_status": "SUCCEEDED"},
        produces=produces,
        consumes=(),
        schedule_after=(),
        target_access=TargetAccess.CHECKOUT if uses_fp else TargetAccess.NONE,
        schema_identity=str(status.get("schema_identity") or ""),
    )


def prepare_subgraph_jobs(
    config: AppConfig,
    jobs: Sequence[Job],
    *,
    run_root: Path | None = None,
) -> tuple[Job, ...]:
    """Adapt a slice of jobs so GraphRunner's closed-world dependency check succeeds.

    - External ``schedule_after`` edges outside ``jobs`` are trimmed.
    - Optional ``Artifact`` consumes whose producer is neither in ``jobs`` nor materialized
      on ``run_root`` are trimmed.
    - Consumed upstream producers already materialized under ``run_root/jobs/<id>/default/current``
      are represented by lightweight REUSE-ready upstream jobs so ``job.consumes`` stays intact.
    """
    present = {job.job_id for job in jobs}
    seeded: dict[str, Job] = {}
    adapted: list[Job] = []

    for job in jobs:
        kept_consumes: list[Artifact] = []
        for art in job.consumes:
            if art.job in present:
                kept_consumes.append(art)
                continue
            if run_root is not None and resolve_current_attempt(run_root, art.job) is not None:
                if art.job not in seeded:
                    seeded[art.job] = _seeded_upstream_job(config, run_root, art.job)
                kept_consumes.append(art)
                continue
            continue
        all_present = present | set(seeded)
        trimmed_after = tuple(parent for parent in job.schedule_after if parent in all_present)
        adapted.append(
            replace(
                job,
                consumes=tuple(kept_consumes),
                schedule_after=trimmed_after,
            )
        )
    return (*seeded.values(), *adapted)


class SubgraphRunner:
    """Drop-in GraphRunner adapter for slice integration tests."""

    def __init__(
        self,
        config: AppConfig,
        jobs: Sequence[Job],
        *,
        dependencies: Mapping[str, Sequence[str]] | None = None,
    ):
        self.config = config
        self._raw_jobs = tuple(jobs)
        self._dependencies = dependencies

    def _build(self, run_id: str | None) -> GraphRunner:
        run_root = (
            JobRunner(self.config).runs.resolve(run_id)
            if run_id is not None
            else None
        )
        if run_root is not None and not run_root.is_dir():
            run_root = None
        jobs = prepare_subgraph_jobs(self.config, self._raw_jobs, run_root=run_root)
        return GraphRunner(self.config, jobs, dependencies=self._dependencies)

    def plan(self, run_id: str, source_fingerprint: str | None, **kwargs: Any):
        return self._build(run_id).plan(run_id, source_fingerprint, **kwargs)

    def run(self, *, run_id: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return self._build(run_id).run(run_id=run_id, **kwargs)
