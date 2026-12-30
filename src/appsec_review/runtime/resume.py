"""Topological resume planner over immutable ``jobs/<job_id>/<instance>/current`` directories."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from enum import Enum
import hashlib
import json
from pathlib import Path
from typing import Any

from appsec_review.config import AppConfig
from appsec_review.observability import PipelineLog
from appsec_review.runtime.artifacts import (
    TERMINAL_REUSABLE_STATUSES,
    completed_instances,
    read_instance_status,
    resolve_current_attempt,
)
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.dependencies import force_selected, graph_dependencies
from appsec_review.runtime.job import Job
from appsec_review.storage import canonical_json


@dataclass(frozen=True, slots=True)
class ResumeDecision:
    job_id: str
    action: str
    reasons: tuple[str, ...]
    attempt_id: str | None = None
    handoff_sha256: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "action": self.action,
            "reasons": list(self.reasons),
            "attempt_id": self.attempt_id,
            "handoff_sha256": self.handoff_sha256 or self.attempt_id,
        }


def job_config_sha256(config: AppConfig, job_id: str) -> str:
    job = config.job(job_id)

    def jsonable(value: Any) -> Any:
        if isinstance(value, Enum):
            return value.value
        if isinstance(value, Mapping):
            return {str(key): jsonable(item) for key, item in sorted(value.items())}
        if isinstance(value, (list, tuple)):
            return [jsonable(item) for item in value]
        return value

    payload: dict[str, Any] = {
        "job_id": job.job_id,
        "name": job.name,
        "workers": job.workers,
        "settings": jsonable(job.settings),
        "build_capture": jsonable(asdict(job.build_capture)) if job.build_capture else None,
        "steps": {
            key: {
                "workers": step.workers,
                "settings": jsonable(dict(step.settings)),
                "tasks": {
                    task_id: {"workers": task.workers, "settings": jsonable(dict(task.settings))}
                    for task_id, task in sorted(step.tasks.items())
                },
            }
            for key, step in sorted(job.steps.items())
        },
    }
    if job.development is not None:
        payload["development"] = job.development.view()
    if job.risk_exceptions is not None:
        payload["risk_exceptions"] = job.risk_exceptions.view()
    if job.declared_entry_points is not None:
        payload["declared_entry_points"] = job.declared_entry_points.view()
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def current_instance_attempts(run_root: Path, job_id: str) -> dict[str, str]:
    """Return ``{instance: attempt_id}`` for all currently completed instances of ``job_id``."""
    return {
        inst_name: attempt_dir.name
        for inst_name, attempt_dir, _status in completed_instances(run_root, job_id)
    }


class ResumePlanner:
    def __init__(
        self,
        config: AppConfig,
        run_root: Path,
        jobs: Sequence[Job],
        source_fingerprint: str,
        target_root: Path | None = None,
        *,
        orchestration: Mapping[str, str] | None = None,
        dependencies: Mapping[str, Sequence[str]] | None = None,
        propagating: set[str] | None = None,
    ):
        self.config = config
        self.run_root = Path(run_root)
        self.jobs = tuple(jobs)
        self.source_fingerprint = source_fingerprint
        self.target_root = target_root
        self.orchestration = dict(orchestration or {})
        self.dependencies = (
            {k: tuple(v) for k, v in dependencies.items()}
            if dependencies is not None
            else graph_dependencies(self.jobs)
        )
        self.propagating = (
            set(propagating)
            if propagating is not None
            else {job.job_id for job in self.jobs if job.propagate_handoff}
        )

    def job_fingerprint(self, job: Job) -> str:
        if job.target_access is not TargetAccess.CHECKOUT:
            return "none"
        return self.source_fingerprint

    def accepted(
        self,
        job: Job,
        upstream_attempts: Mapping[str, Mapping[str, str]] | None = None,
        *,
        ignore_upstream: bool = False,
    ) -> tuple[tuple[str, ...], str | None]:
        if job.always_execute:
            return ("job requires a fresh execution for every graph dispatch",), None

        current_dir = resolve_current_attempt(self.run_root, job.job_id, "default")
        if current_dir is None:
            return ("no completed current attempt",), None
        attempt_id = current_dir.name
        try:
            status = read_instance_status(self.run_root, job.job_id, "default")
        except Exception as exc:  # noqa: BLE001
            return (f"current status is unreadable: {type(exc).__name__}",), None
        if status is None:
            return ("current status.json is missing",), None
        if status.get("terminal_status") not in TERMINAL_REUSABLE_STATUSES:
            return (f"terminal status is not reusable: {status.get('terminal_status')}",), attempt_id
        if status.get("retry_required") is True:
            return ("prior attempt has retryable gaps requiring retry",), attempt_id

        reasons: list[str] = []
        expected_fp = self.job_fingerprint(job)
        if status.get("source_fingerprint", expected_fp) != expected_fp:
            reasons.append("target fingerprint identity changed")

        claim_path = current_dir / "claim.json"
        claim: dict[str, Any] = {}
        if claim_path.is_file():
            try:
                claim = json.loads(claim_path.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                return (f"attempt claim.json is unreadable: {type(exc).__name__}",), attempt_id
            if not isinstance(claim, Mapping):
                return ("attempt claim.json is unreadable: not a mapping",), attempt_id

        expected_job_cfg = job_config_sha256(self.config, job.job_id)
        recorded_job_cfg = claim.get("job_config_sha256")
        if recorded_job_cfg is not None and recorded_job_cfg != expected_job_cfg:
            reasons.append("job configuration identity changed")

        if any(
            probe is not None
            for probe in (job.input_identity, job.run_input_identity, job.external_input_identity)
        ):
            target = None if expected_fp == "none" else self.target_root
            expected_input_id = job.probe_input_identity(
                target, self.run_root, repository_root=self.config.runtime.repository_root
            )
            if claim.get("input_identity") != expected_input_id:
                reasons.append("input identity changed")

        if not ignore_upstream:
            recorded_upstreams = claim.get("upstream_attempts")
            if isinstance(recorded_upstreams, Mapping):
                for upstream_job in job.upstream_jobs:
                    live = (
                        dict(upstream_attempts[upstream_job])
                        if upstream_attempts is not None and upstream_job in upstream_attempts
                        else current_instance_attempts(self.run_root, upstream_job)
                    )
                    if dict(recorded_upstreams.get(upstream_job, {})) != live:
                        reasons.append(f"upstream {upstream_job} current attempt changed")

        return tuple(reasons), attempt_id

    def plan(
        self,
        *,
        force_from: str | None = None,
        initial_upstream: Mapping[str, str] | None = None,
        invalidated: bool = False,
        emit_event: bool = True,
    ) -> tuple[ResumeDecision, ...]:
        del initial_upstream
        if force_from is not None and force_from not in self.dependencies:
            raise ValueError(f"force-from job is not in graph: {force_from}")

        decisions: dict[str, ResumeDecision] = {}
        ordered: list[ResumeDecision] = []
        for job in self.jobs:
            if invalidated:
                decision = ResumeDecision(job.job_id, "RUN", ("invalidated by upstream restart",))
            elif force_selected(job.job_id, force_from, self.dependencies):
                decision = ResumeDecision(job.job_id, "RUN", (f"restart requested from {force_from}",))
            else:
                running_parents = [
                    parent
                    for parent in self.dependencies.get(job.job_id, ())
                    if parent in decisions and decisions[parent].action != "REUSE"
                ]
                if running_parents:
                    decision = ResumeDecision(
                        job.job_id,
                        "RUN",
                        tuple(f"upstream {parent} will run" for parent in running_parents),
                    )
                else:
                    reasons, attempt_id = self.accepted(job)
                    if reasons:
                        decision = ResumeDecision(job.job_id, "RUN", reasons, attempt_id=attempt_id)
                    else:
                        decision = ResumeDecision(
                            job.job_id,
                            "REUSE",
                            (),
                            attempt_id=attempt_id,
                            handoff_sha256=attempt_id,
                        )
            decisions[job.job_id] = decision
            ordered.append(decision)

        if emit_event:
            PipelineLog(self.run_root).write(
                "RESUME_PLANNED",
                run_id=self.run_root.name,
                details={
                    "force_from": force_from,
                    "decisions": [item.as_dict() for item in ordered],
                },
            )
        return tuple(ordered)
