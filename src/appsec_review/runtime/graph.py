"""Graph execution and topological restart over the immutable directory pipeline."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextvars import copy_context
from datetime import datetime, timezone
import heapq
import logging
import os
from pathlib import Path
import re
import sys
from typing import Any

from appsec_review.config import AppConfig
from appsec_review.inference.recording import MODE_ENVIRONMENT
from appsec_review.observability import PipelineLog, discard_run_metrics, write_run_metrics
from appsec_review.runtime.artifacts import read_instance_status, resolve_current_attempt
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.dependencies import graph_dependencies
from appsec_review.runtime.job import Job
from appsec_review.runtime.repair import prepare_topological_restart
from appsec_review.runtime.resume import ResumeDecision, ResumePlanner
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import FileLock, atomic_json

ACQUISITION_JOB = "job_target_acquisition"
LOGGER = logging.getLogger(__name__)


def _validate_max_workers(value: Any) -> int:
    if type(value) is not int or value < 1:
        raise ValueError("max_workers must be a positive integer")
    return value


def _topological_jobs(
    jobs: Sequence[Job],
    dependencies: Mapping[str, Sequence[str]],
) -> tuple[Job, ...]:
    """Return ``jobs`` in canonical topological order, preserving input order for ties."""
    if len(jobs) <= 1:
        return tuple(jobs)
    by_id = {job.job_id: job for job in jobs}
    order_index = {job.job_id: idx for idx, job in enumerate(jobs)}
    in_degree: dict[str, int] = {}
    children: dict[str, list[str]] = {job.job_id: [] for job in jobs}
    for job in jobs:
        deps = [dep for dep in dependencies.get(job.job_id, ()) if dep in by_id]
        in_degree[job.job_id] = len(deps)
        for dep in deps:
            children[dep].append(job.job_id)

    ready_heap = [order_index[job.job_id] for job in jobs if in_degree[job.job_id] == 0]
    heapq.heapify(ready_heap)
    ordered: list[Job] = []
    while ready_heap:
        idx = heapq.heappop(ready_heap)
        job = jobs[idx]
        ordered.append(job)
        for child_id in children[job.job_id]:
            in_degree[child_id] -= 1
            if in_degree[child_id] == 0:
                heapq.heappush(ready_heap, order_index[child_id])
    if len(ordered) != len(jobs):
        raise ValueError("job dependency cycle prevented topological ordering")
    return tuple(ordered)


class GraphRunner:
    """Run or resume an ordered semantic-job graph under a single run lock."""

    def __init__(
        self,
        config: AppConfig,
        jobs: Sequence[Job],
        *,
        dependencies: Mapping[str, Sequence[str]] | None = None,
        max_workers: int = 4,
    ):
        self.max_workers = _validate_max_workers(max_workers)
        self.config = config
        raw_jobs = tuple(jobs)
        if len({job.job_id for job in raw_jobs}) != len(raw_jobs):
            raise ValueError("graph job ids must be unique")
        if config.collection_only:
            selected = config.collection_graph
            if selected is None or {job.job_id for job in raw_jobs} != selected.keys() or (
                dependencies is not None and dependencies != selected
            ):
                raise ValueError("collection requires the complete selected collection graph")
            dependencies = selected
        resolved_dependencies = graph_dependencies(raw_jobs, dependencies)
        self.jobs = _topological_jobs(raw_jobs, resolved_dependencies)
        self.dependencies = {job.job_id: resolved_dependencies[job.job_id] for job in self.jobs}
        self.propagating = {job.job_id for job in self.jobs if job.propagate_handoff}

    def _planner(self, run_root: Path, jobs: Sequence[Job], fingerprint: str, **kwargs: Any) -> ResumePlanner:
        return ResumePlanner(
            self.config,
            run_root,
            jobs,
            fingerprint,
            dependencies=self.dependencies,
            propagating=self.propagating,
            **kwargs,
        )

    def _split(self) -> int:
        ids = [job.job_id for job in self.jobs]
        if ACQUISITION_JOB not in ids:
            raise ValueError(f"a deferred target fingerprint requires {ACQUISITION_JOB} in the graph")
        position = ids.index(ACQUISITION_JOB) + 1
        head_ids = set(ids[:position])
        if any(job.propagate_handoff or not job.always_execute for job in self.jobs[:position]):
            raise ValueError("jobs before a deferred target fingerprint must be non-propagating live gates")
        if any(
            dep not in head_ids
            for job in self.jobs[:position]
            for dep in self.dependencies.get(job.job_id, ())
        ):
            raise ValueError("jobs before a deferred target fingerprint cannot depend on post-acquisition jobs")
        return position

    def plan(
        self,
        run_id: str,
        source_fingerprint: str | None,
        *,
        force_from: str | None = None,
        restart_from_job: str | None = None,
        target_root: Path | None = None,
        orchestration: Mapping[str, str] | None = None,
    ) -> tuple[ResumeDecision, ...]:
        restart_target = restart_from_job or force_from
        run_root = JobRunner(self.config).runs.resolve(run_id)
        if restart_target is not None and restart_target not in self.dependencies:
            raise ValueError(f"restart job is not in graph: {restart_target}")
        if source_fingerprint is not None:
            return self._planner(
                run_root,
                self.jobs,
                source_fingerprint,
                target_root=target_root,
                orchestration=orchestration,
            ).plan(force_from=restart_target, emit_event=False)
        position = self._split()
        head_ids = {job.job_id for job in self.jobs[:position]}
        head = self._planner(
            run_root,
            self.jobs[:position],
            "none",
            orchestration=orchestration,
        ).plan(force_from=restart_target if restart_target in head_ids else None, emit_event=False)
        from appsec_review.jobs.cataloging import source_fingerprint as fingerprint_of

        if target_root is None or not Path(target_root).is_dir():
            tail = tuple(
                ResumeDecision(job.job_id, "RUN", ("target is not acquired yet",))
                for job in self.jobs[position:]
            )
            return head + tail
        suffix_force = restart_target if restart_target not in head_ids else None
        return head + self._planner(
            run_root,
            self.jobs[position:],
            fingerprint_of(target_root),
            target_root=target_root,
            orchestration=orchestration,
        ).plan(
            force_from=suffix_force,
            invalidated=restart_target is not None and suffix_force is None,
            emit_event=False,
        )

    def run(
        self,
        *,
        target_root: Path | None = None,
        source_fingerprint: str | None = "none",
        run_id: str | None = None,
        force_from: str | None = None,
        restart_from_job: str | None = None,
        trigger: str = "manual",
        orchestration: Mapping[str, str] | None = None,
        now: datetime | None = None,
        max_workers: int | None = None,
    ) -> Mapping[str, Any]:
        effective_workers = (
            self.max_workers if max_workers is None else _validate_max_workers(max_workers)
        )
        terminal: dict[str, Path] = {}
        completed: dict[str, str] = {}
        restart_target = restart_from_job or force_from
        if self.config.collection_only and (run_id is not None or restart_target is not None):
            raise ValueError("collection requires a fresh run; re-execution is refused")
        try:
            result = self._run(
                target_root=target_root,
                source_fingerprint=source_fingerprint,
                run_id=run_id,
                force_from=restart_target,
                trigger=trigger,
                orchestration=orchestration,
                terminal=terminal,
                completed=completed,
                now=now,
                max_workers=effective_workers,
            )
            completed.clear()
            completed.update({
                job_id: str(outcome.get("attempt_id") or outcome.get("handoff_sha256") or "")
                for job_id, outcome in result["jobs"].items()
            })
            return result
        finally:
            if "run_root" in terminal:
                primary = sys.exception()
                try:
                    self._finish(terminal["run_root"], completed)
                except BaseException as finalization:
                    if primary is not None:
                        raise BaseExceptionGroup(
                            "graph and terminal finalization failed",
                            [primary, finalization],
                        ) from None
                    raise

    def _finish(self, run_root: Path, completed: dict[str, str] | None = None) -> None:
        try:
            from appsec_review.jobs.build_iterations import finish_build_workspaces

            finish_build_workspaces(run_root, self.config.build_workspaces)
        except Exception as exc:  # noqa: BLE001
            LOGGER.debug("build workspace cleanup skipped: %s", exc)
        try:
            write_run_metrics(run_root)
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("run metrics for %s were not written: %s%s",
                           run_root.name, type(exc).__name__, discard_run_metrics(run_root))
            completed = {}
        try:
            from appsec_review.reporting.telemetry_finalize import finalize_telemetry_report

            finalize_telemetry_report(
                run_root,
                self.config.telemetry_report,
                repository_root=self.config.runtime.repository_root,
            )
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("telemetry report skipped for %s: %s", run_root.name, type(exc).__name__)
        try:
            from appsec_review.reporting.efficacy_finalize import finalize_efficacy_report

            finalize_efficacy_report(
                run_root,
                self.config.efficacy_report,
                runs_dir=self.config.runtime.runs_dir,
                repository_root=self.config.runtime.repository_root,
                completed_handoffs=completed or {},
            )
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("efficacy report skipped for %s: %s", run_root.name, type(exc).__name__)

    def _execute_stage(
        self,
        *,
        run_id: str,
        run_root: Path,
        stage_jobs: Sequence[Job],
        stage_decisions: Sequence[ResumeDecision],
        stage_target: Path | None,
        stage_fp: str,
        trigger: str,
        orchestration: Mapping[str, str] | None,
        orchestrator_name: str,
        effective_workers: int,
        raw_completed: dict[str, str],
        raw_outcomes: dict[str, Any],
    ) -> None:
        if not stage_jobs:
            return
        decision_by_id = {decision.job_id: decision for decision in stage_decisions}
        order_index = {job.job_id: idx for idx, job in enumerate(self.jobs)}
        stage_ids = {job.job_id for job in stage_jobs}
        for job in stage_jobs:
            for dep in self.dependencies[job.job_id]:
                if dep not in raw_completed and dep not in stage_ids:
                    raise ValueError(f"job {job.job_id} depends on unscheduled upstream {dep}")

        # A recording for replay elsewhere and that replay are one conversation, step by step.
        one_by_one = os.environ.get(MODE_ENVIRONMENT, "").strip() in ("record", "replay")
        worker_limit = 1 if one_by_one else effective_workers

        def _record_reuse(job: Job, decision: ResumeDecision) -> None:
            current_dir = resolve_current_attempt(run_root, job.job_id, "default")
            status_doc = read_instance_status(run_root, job.job_id, "default") or {}
            attempt_id = current_dir.name if current_dir is not None else str(decision.attempt_id)
            term = str(status_doc.get("terminal_status", "SUCCEEDED"))
            raw_completed[job.job_id] = attempt_id
            raw_outcomes[job.job_id] = {
                "decision": decision.as_dict(),
                "status": {"status": term, "attempt_id": attempt_id},
                "attempt_id": attempt_id,
                "handoff_sha256": attempt_id,
                "attempt_root": str(current_dir) if current_dir is not None else "",
                "reused": True,
            }
            PipelineLog(run_root).write(
                "JOB_REUSED",
                run_id=run_id,
                job_id=job.job_id,
                attempt_id=attempt_id,
                trigger=trigger,
                orchestrator=orchestrator_name,
                details={"completion_status": term},
            )

        def _run_job_isolated(job: Job) -> Mapping[str, Any]:
            if job.target_access is not TargetAccess.CHECKOUT:
                job_target, job_fp = None, "none"
            else:
                job_target, job_fp = stage_target, stage_fp
            return JobRunner(self.config).run(
                job,
                run_id=run_id,
                trigger=trigger,
                orchestration=orchestration,
                target_root=job_target,
                source_fingerprint=job_fp,
            )

        remaining: list[Job] = list(stage_jobs)
        in_flight: dict[Future[Mapping[str, Any]], Job] = {}
        pool: ThreadPoolExecutor | None = None
        try:
            while remaining or in_flight:
                progressed_reuse = True
                while progressed_reuse and remaining:
                    progressed_reuse = False
                    next_remaining: list[Job] = []
                    for job in remaining:
                        if all(dep in raw_completed for dep in self.dependencies[job.job_id]):
                            decision = decision_by_id[job.job_id]
                            if decision.action == "REUSE":
                                _record_reuse(job, decision)
                                progressed_reuse = True
                                continue
                        next_remaining.append(job)
                    remaining = next_remaining

                if not remaining and not in_flight:
                    break

                ready_run = [
                    job
                    for job in remaining
                    if all(dep in raw_completed for dep in self.dependencies[job.job_id])
                ]

                if not in_flight and ready_run and (worker_limit == 1 or len(ready_run) == 1):
                    job = ready_run[0]
                    remaining.remove(job)
                    decision = decision_by_id[job.job_id]
                    outcome = _run_job_isolated(job)
                    attempt_id = str(outcome["attempt_id"])
                    raw_completed[job.job_id] = attempt_id
                    raw_outcomes[job.job_id] = {"decision": decision.as_dict(), **outcome}
                    continue

                available_slots = worker_limit - len(in_flight)
                if ready_run and available_slots > 0:
                    if pool is None:
                        pool = ThreadPoolExecutor(
                            max_workers=worker_limit,
                            thread_name_prefix="graph-runner",
                        )
                    to_launch = ready_run[:available_slots]
                    launched_ids = {job.job_id for job in to_launch}
                    remaining = [job for job in remaining if job.job_id not in launched_ids]
                    for job in to_launch:
                        fut = pool.submit(copy_context().run, _run_job_isolated, job)
                        in_flight[fut] = job

                if not in_flight:
                    raise RuntimeError("graph scheduling stalled on unmet dependencies")

                done, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                failures: list[tuple[int, BaseException]] = []
                for fut in sorted(done, key=lambda item: order_index[in_flight[item].job_id]):
                    job = in_flight.pop(fut)
                    exc = fut.exception()
                    if exc is not None:
                        failures.append((order_index[job.job_id], exc))
                    else:
                        outcome = fut.result()
                        decision = decision_by_id[job.job_id]
                        attempt_id = str(outcome["attempt_id"])
                        raw_completed[job.job_id] = attempt_id
                        raw_outcomes[job.job_id] = {"decision": decision.as_dict(), **outcome}

                if failures:
                    if in_flight:
                        settled, _ = wait(in_flight.keys())
                        for fut in sorted(settled, key=lambda item: order_index[in_flight[item].job_id]):
                            job = in_flight.pop(fut)
                            exc = fut.exception()
                            if exc is not None:
                                failures.append((order_index[job.job_id], exc))
                            else:
                                outcome = fut.result()
                                decision = decision_by_id[job.job_id]
                                attempt_id = str(outcome["attempt_id"])
                                raw_completed[job.job_id] = attempt_id
                                raw_outcomes[job.job_id] = {"decision": decision.as_dict(), **outcome}
                    failures.sort(key=lambda pair: pair[0])
                    raise failures[0][1]
        finally:
            if pool is not None:
                pool.shutdown(wait=True, cancel_futures=True)

    def _run(
        self,
        *,
        target_root: Path | None,
        source_fingerprint: str | None,
        run_id: str | None,
        force_from: str | None,
        trigger: str,
        orchestration: Mapping[str, str] | None,
        terminal: dict[str, Path],
        completed: dict[str, str] | None = None,
        now: datetime | None = None,
        max_workers: int | None = None,
    ) -> Mapping[str, Any]:
        effective_workers = (
            self.max_workers if max_workers is None else _validate_max_workers(max_workers)
        )
        runner = JobRunner(self.config)
        if force_from is not None and force_from not in self.dependencies:
            raise ValueError(f"restart job is not in graph: {force_from}")
        correlation = dict(orchestration or {})
        if correlation.get("system") and correlation.get("run_id") and any(
            not re.fullmatch(r"[A-Za-z0-9_.-]+", correlation[key]) for key in ("system", "run_id")
        ):
            raise ValueError("orchestration identity is not safe for a receipt path")
        if run_id is None:
            run_id, run_root = runner.runs.create(now or datetime.now(timezone.utc))
        else:
            run_root = runner.runs.resolve(run_id)

        deferred = source_fingerprint is None
        position = self._split() if deferred else 0
        orchestrator_name = correlation.get("system", "application")

        with FileLock(run_root / "data" / "resume.lock"):
            runner._bind_configuration(
                run_root,
                target_root=target_root,
                source_fingerprint=source_fingerprint or "deferred",
            )
            if force_from is not None:
                prepare_topological_restart(run_root, force_from, self.dependencies)

            graph_started = datetime.now(timezone.utc)
            try:
                from appsec_review.observability.monitor_inputs import record_graph_selection

                graph_reference = record_graph_selection(
                    self.config,
                    run_root,
                    self.dependencies,
                    dagster_run_id=correlation.get("run_id")
                    if correlation.get("system") == "dagster"
                    else None,
                )
            except Exception:  # noqa: BLE001
                graph_reference = None

            PipelineLog(run_root).write(
                "RUN_STARTED",
                run_id=run_id,
                trigger=trigger,
                orchestrator=orchestrator_name,
                details={
                    "source_fingerprint": source_fingerprint or "deferred",
                    "dagster_run_id": correlation.get("run_id")
                    if correlation.get("system") == "dagster"
                    else None,
                },
            )
            PipelineLog(run_root).write(
                "GRAPH_STARTED",
                run_id=run_id,
                trigger=trigger,
                orchestrator=orchestrator_name,
                details={
                    "source_fingerprint": source_fingerprint or "deferred",
                    "graph_reference": graph_reference,
                    "dagster_run_id": correlation.get("run_id")
                    if correlation.get("system") == "dagster"
                    else None,
                },
            )

            head_ids = {job.job_id for job in self.jobs[:position]}
            decisions: list[ResumeDecision] = (
                list(
                    self._planner(
                        run_root,
                        self.jobs[:position],
                        "none",
                        orchestration=orchestration,
                    ).plan(force_from=force_from if force_from in head_ids else None)
                )
                if deferred
                else list(
                    self._planner(
                        run_root,
                        self.jobs,
                        source_fingerprint or "none",
                        target_root=target_root,
                        orchestration=orchestration,
                    ).plan(force_from=force_from)
                )
            )

            raw_completed: dict[str, str] = {}
            raw_outcomes: dict[str, Any] = {}
            try:
                if deferred:
                    self._execute_stage(
                        run_id=run_id,
                        run_root=run_root,
                        stage_jobs=self.jobs[:position],
                        stage_decisions=decisions[:position],
                        stage_target=None,
                        stage_fp="none",
                        trigger=trigger,
                        orchestration=orchestration,
                        orchestrator_name=orchestrator_name,
                        effective_workers=effective_workers,
                        raw_completed=raw_completed,
                        raw_outcomes=raw_outcomes,
                    )
                    if position < len(self.jobs):
                        if target_root is None:
                            raise ValueError("deferred target fingerprint requires target_root")
                        from appsec_review.jobs.cataloging import source_fingerprint as fingerprint_of

                        source_fingerprint = fingerprint_of(target_root)
                        PipelineLog(run_root).write(
                            "TARGET_FINGERPRINTED",
                            run_id=run_id,
                            trigger=trigger,
                            orchestrator=orchestrator_name,
                            details={"source_fingerprint": source_fingerprint},
                        )
                        suffix_force = force_from if force_from not in head_ids else None
                        suffix_decisions = list(
                            self._planner(
                                run_root,
                                self.jobs[position:],
                                source_fingerprint,
                                target_root=target_root,
                                orchestration=orchestration,
                            ).plan(
                                force_from=suffix_force,
                                invalidated=force_from is not None and suffix_force is None,
                            )
                        )
                        decisions.extend(suffix_decisions)
                        self._execute_stage(
                            run_id=run_id,
                            run_root=run_root,
                            stage_jobs=self.jobs[position:],
                            stage_decisions=suffix_decisions,
                            stage_target=target_root,
                            stage_fp=source_fingerprint or "none",
                            trigger=trigger,
                            orchestration=orchestration,
                            orchestrator_name=orchestrator_name,
                            effective_workers=effective_workers,
                            raw_completed=raw_completed,
                            raw_outcomes=raw_outcomes,
                        )
                else:
                    self._execute_stage(
                        run_id=run_id,
                        run_root=run_root,
                        stage_jobs=self.jobs,
                        stage_decisions=decisions,
                        stage_target=target_root,
                        stage_fp=source_fingerprint or "none",
                        trigger=trigger,
                        orchestration=orchestration,
                        orchestrator_name=orchestrator_name,
                        effective_workers=effective_workers,
                        raw_completed=raw_completed,
                        raw_outcomes=raw_outcomes,
                    )

                completed_attempts = {
                    job.job_id: raw_completed[job.job_id]
                    for job in self.jobs
                    if job.job_id in raw_completed
                }
                outcomes = {
                    job.job_id: raw_outcomes[job.job_id]
                    for job in self.jobs
                    if job.job_id in raw_outcomes
                }
                if completed is not None:
                    completed.update({
                        job_id: str(outcome.get("attempt_id") or outcome.get("handoff_sha256") or "")
                        for job_id, outcome in outcomes.items()
                    })
                extra = {}
                if self.config.collection_only:
                    from appsec_review.config.collection import PUBLICATION_JOB
                    from appsec_review.reporting.collection import collection_result
                    extra["collection"] = collection_result(
                        run_root, completed_attempts[PUBLICATION_JOB], self.config.resolved_sha256)
            except BaseException as exc:
                completed_attempts = {
                    job.job_id: raw_completed[job.job_id]
                    for job in self.jobs
                    if job.job_id in raw_completed
                }
                if completed is not None:
                    completed.update({
                        job.job_id: str(
                            raw_outcomes[job.job_id].get("attempt_id")
                            or raw_outcomes[job.job_id].get("handoff_sha256")
                            or raw_completed[job.job_id]
                        )
                        for job in self.jobs
                        if job.job_id in raw_completed
                    })
                PipelineLog(run_root).write(
                    "GRAPH_FAILED",
                    run_id=run_id,
                    level="ERROR",
                    trigger=trigger,
                    orchestrator=orchestrator_name,
                    message="application graph stopped at failed job",
                    details={
                        "error_type": type(exc).__name__,
                        "completed_attempts": completed_attempts,
                    },
                )
                terminal["run_root"] = run_root
                raise

            graph_status = (
                "COMPLETED_WITH_GAPS"
                if any(
                    value.get("status", {}).get("status") == "COMPLETED_WITH_GAPS"
                    for value in outcomes.values()
                )
                else "SUCCEEDED"
            )
            PipelineLog(run_root).write(
                "GRAPH_COMPLETED_WITH_GAPS"
                if graph_status == "COMPLETED_WITH_GAPS"
                else "GRAPH_SUCCEEDED",
                run_id=run_id,
                trigger=trigger,
                orchestrator=correlation.get("system", "application"),
                details={
                    "attempts": completed_attempts,
                    "completion_status": graph_status,
                    "duration_ms": max(
                        0, int((datetime.now(timezone.utc) - graph_started).total_seconds() * 1000)
                    ),
                },
            )
            PipelineLog(run_root).write(
                "RUN_COMPLETED",
                run_id=run_id,
                trigger=trigger,
                orchestrator=correlation.get("system", "application"),
                details={"completion_status": graph_status, "attempts": completed_attempts, **extra},
            )
            terminal["run_root"] = run_root
            orchestration_receipt = None
            if correlation.get("system") and correlation.get("run_id"):
                receipt_path = (
                    run_root
                    / "data"
                    / "orchestration"
                    / correlation["system"]
                    / f"{correlation['run_id']}.json"
                )
                atomic_json(
                    receipt_path,
                    {
                        "schema": "appsec-review/orchestration-receipt/2",
                        "status": "SUCCEEDED",
                        "completion_status": graph_status,
                        "application_run_id": run_id,
                        "orchestrator": correlation,
                        "decisions": [decision.as_dict() for decision in decisions],
                        "attempts": completed_attempts,
                        **extra,
                    },
                )
                orchestration_receipt = str(receipt_path)
            return {
                "run_id": run_id,
                "status": graph_status,
                "decisions": [decision.as_dict() for decision in decisions],
                "jobs": outcomes,
                "orchestration_receipt": orchestration_receipt,
                **extra,
            }
