"""One bounded, read-only run poll and concise report. Scheduling belongs to the owning agent."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence
from uuid import UUID

from appsec_review import private_index
from appsec_review.observability.funnel import (
    COST_BASIS as FUNNEL_COST_BASIS,
    FUNNEL_STAGE_ORDER,
    RATE_CARD_VERSION as FUNNEL_RATE_CARD_VERSION,
    SCHEMA as FUNNEL_SCHEMA,
    compute_run_funnel,
)
from appsec_review.observability.model_metrics import aggregate_model_calls, label, USAGE_FIELDS
from appsec_review.observability.monitor_inputs import frozen_inputs, read_json
from appsec_review.observability.monitor_scope import event_dispatch, observation_epoch, owns_event
from appsec_review.observability.operator import OperatorFollower
from appsec_review.reporting.telemetry.inputs import event_timestamp, JOB_TERMINALS, RUN_TERMINALS, STATUS_ALIASES
from appsec_review.storage import atomic_json, run_folder

SCHEMA = "appsec-review/run-monitor/1"
_FINISHED = {"SUCCEEDED", "COMPLETED_WITH_GAPS", "NOT_APPLICABLE", "FAILED",
             "CANCELLED", "TIMED_OUT", "BLOCKED", "PARTIAL"}
_STATE_DIR = "data/telemetry/monitor"


class MonitorFollower(OperatorFollower):
    """Reuse the validated incremental cursor; retain lifecycle, coalesce incidental log samples."""

    def __init__(self, run_root: Path, *, capacity: int = 10000) -> None:
        super().__init__(Path(os.path.abspath(run_root)), capacity=capacity)

    @staticmethod
    def _key(record: Mapping[str, Any]) -> str:
        kind = record["event_type"]
        if (kind == "RESUME_PLANNED" or kind.startswith(("MODEL_CALL_", "JOB_", "TASK_", "RUN_", "GRAPH_", "RESOURCE_"))
                or "BLOCKED" in kind or kind.endswith(("FAILED", "TIMED_OUT", "CANCELLED"))):
            return OperatorFollower._key(record)
        if kind == "OPERATION_PROGRESS":
            return OperatorFollower._key(record)
        return "latest/" + "/".join(str(record.get(key) or "-") for key in
                                   ("job_id", "attempt_id", "step_id", "task_id"))

    def _project(self) -> None:
        identity_fields = {
            "dagster_run_id", "unit_id", "model_invocation_id", "invocation_id", "span_id",
            "provider", "model", "served_provider", "served_model", "role", "execution_mode",
            "terminal_status", "completion_status", "usage_unavailable_reason", "failure_category",
            "request_sha256", "billing_mode",
        }
        measurements = {*USAGE_FIELDS, "retry_count", "duration_ms", "call_latency_ms", "queue_delay_ms"}
        for key, event in self.records.items():
            details = event["details"]
            projected = {name: label(details[name]) if details[name] is not None else None
                         for name in identity_fields & details.keys()}
            # Invalid measurements must remain unavailable, not copied provider payloads.
            from appsec_review.observability.model_metrics import number
            projected.update({name: number(details[name]) for name in measurements & details.keys()})
            orchestration = details.get("orchestration")
            if isinstance(orchestration, Mapping):
                projected["orchestration"] = {
                    name: label(orchestration[name]) if orchestration[name] is not None else None
                    for name in ("system", "run_id") if name in orchestration}
            ref = details.get("graph_reference")
            if isinstance(ref, Mapping):
                path, sha = ref.get("path"), ref.get("sha256")
                if (isinstance(path, str) and re.fullmatch(r"data/configuration/graphs/[a-f0-9]{64}\.json", path)
                        and isinstance(sha, str) and re.fullmatch(r"[a-f0-9]{64}", sha)):
                    projected["graph_reference"] = {"path": path, "sha256": sha}
            charge = details.get("provider_charge")
            if isinstance(charge, Mapping):
                amount = charge.get("amount")
                if (type(amount) in (int, float, str) and len(str(amount)) <= 64
                        and re.fullmatch(r"[0-9.eE+-]+", str(amount))):
                    projected["provider_charge"] = {
                        "amount": amount, "currency": label(charge.get("currency")),
                        "source": label(charge.get("source"))}
            if event["event_type"] == "RESUME_PLANNED":
                decisions = details.get("decisions")
                projected["resume_decisions_incomplete"] = (
                    details.get("resume_decisions_incomplete") is True
                    or not isinstance(decisions, list) or len(decisions) > 200)
                projected["decisions"] = []
                for decision in decisions[:200] if isinstance(decisions, list) else ():
                    if (not isinstance(decision, Mapping) or decision.get("action") not in {
                            "RUN", "REUSE", "REVALIDATE"} or not isinstance(decision.get("job_id"), str)):
                        projected["resume_decisions_incomplete"] = True
                        continue
                    projected["decisions"].append({
                        "job_id": label(decision["job_id"]), "action": decision["action"],
                        "handoff_sha256": label(decision.get("handoff_sha256"))})
            self.records[key] = {
                **{name: event[name] for name in ("schema", "sequence", "event_id", "timestamp")},
                **{name: label(event.get(name)) if event.get(name) is not None else None for name in
                   ("run_id", "job_id", "attempt_id", "step_id", "task_id", "trigger", "orchestrator")},
                "event_type": label(event["event_type"]), "details": projected}

    def poll(self, **bounds: Any) -> str:
        status = super().poll(**bounds)
        self._project()
        return status

    def restore_checkpoint(self, path: Path) -> None:
        super().restore_checkpoint(path)
        self._project()


def _age(now: datetime, stamp: str | None) -> float | None:
    parsed = event_timestamp(stamp)
    return max(0, (now - parsed).total_seconds()) if parsed else None


def _scan_job_instances(run_root: Path, *, max_rows: int = 8) -> dict[str, Any]:
    from appsec_review.runtime.artifacts import (
        ATTEMPT_DIR_RE,
        INSTANCE_STATUS_SCHEMA,
        iter_instance_gaps,
        resolve_current_attempt,
    )

    run_root = Path(run_root)
    jobs_root = run_root / "jobs"
    if not jobs_root.is_dir() or jobs_root.is_symlink():
        return {
            "completed_instances": 0,
            "active_attempts": [],
            "active_steps": [],
            "gap_count": 0,
            "retryable_gap_count": 0,
            "by_status": {},
        }
    resolved_run_root = run_root.resolve()

    by_status: Counter[str] = Counter()
    active_attempts: list[dict[str, Any]] = []
    active_steps: list[dict[str, Any]] = []
    completed_count = 0
    total_gaps = 0
    total_retryable_gaps = 0

    for job_dir in sorted(jobs_root.iterdir(), key=lambda item: item.name)[:200]:
        if not job_dir.is_dir() or job_dir.is_symlink() or job_dir.name.startswith("."):
            continue
        job_id = job_dir.name
        for inst_dir in sorted(job_dir.iterdir(), key=lambda item: item.name)[:64]:
            if not inst_dir.is_dir() or inst_dir.is_symlink() or inst_dir.name.startswith("."):
                continue
            instance = inst_dir.name
            try:
                current_attempt = resolve_current_attempt(resolved_run_root, job_id, instance)
            except ValueError:
                current_attempt = None
            if current_attempt is not None:
                completed_count += 1
                rel_status = current_attempt.relative_to(resolved_run_root).as_posix() + "/status.json"
                try:
                    status_doc, _ = read_json(resolved_run_root, rel_status, limit=65536)
                except (OSError, ValueError):
                    status_doc = {}
                if status_doc.get("schema") == INSTANCE_STATUS_SCHEMA:
                    term = str(status_doc.get("terminal_status") or "SUCCEEDED")
                    by_status[STATUS_ALIASES.get(term, term)] += 1
                    try:
                        gaps_list = list(iter_instance_gaps(current_attempt))
                        total_gaps += len(gaps_list) if gaps_list else int(status_doc.get("gap_count") or 0)
                        total_retryable_gaps += (
                            sum(bool(g.retryable) for g in gaps_list)
                            if gaps_list
                            else int(status_doc.get("retryable_gap_count") or 0)
                        )
                    except (OSError, ValueError):
                        total_gaps += int(status_doc.get("gap_count") or 0)
                        total_retryable_gaps += int(status_doc.get("retryable_gap_count") or 0)
                continue

            attempt_dirs = sorted(
                (c for c in inst_dir.iterdir() if c.is_dir() and not c.is_symlink() and ATTEMPT_DIR_RE.fullmatch(c.name)),
                key=lambda item: item.name,
            )
            if not attempt_dirs:
                continue
            latest_attempt = attempt_dirs[-1].resolve()
            if resolved_run_root not in latest_attempt.parents:
                continue
            rel_base = latest_attempt.relative_to(resolved_run_root).as_posix()
            status_doc = None
            if (latest_attempt / "status.json").is_file():
                try:
                    status_doc, _ = read_json(resolved_run_root, f"{rel_base}/status.json", limit=65536)
                except (OSError, ValueError):
                    status_doc = None
            if status_doc and status_doc.get("schema") == INSTANCE_STATUS_SCHEMA:
                term = str(status_doc.get("terminal_status") or "UNKNOWN")
                by_status[STATUS_ALIASES.get(term, term)] += 1
                try:
                    gaps_list = list(iter_instance_gaps(latest_attempt))
                    total_gaps += len(gaps_list) if gaps_list else int(status_doc.get("gap_count") or 0)
                    total_retryable_gaps += (
                        sum(bool(g.retryable) for g in gaps_list)
                        if gaps_list
                        else int(status_doc.get("retryable_gap_count") or 0)
                    )
                except (OSError, ValueError):
                    total_gaps += int(status_doc.get("gap_count") or 0)
                    total_retryable_gaps += int(status_doc.get("retryable_gap_count") or 0)
                continue

            started_at = None
            if (latest_attempt / "claim.json").is_file():
                try:
                    claim_doc, _ = read_json(resolved_run_root, f"{rel_base}/claim.json", limit=65536)
                    started_at = claim_doc.get("started_at") if isinstance(claim_doc.get("started_at"), str) else None
                except (OSError, ValueError):
                    started_at = None
            by_status["RUNNING"] += 1
            active_attempts.append({
                "job": label(job_id),
                "instance": label(instance),
                "attempt": label(latest_attempt.name),
                "status": "RUNNING",
                "started_at": started_at,
                "elapsed_seconds": None,
            })
            for task_dir in sorted(latest_attempt.iterdir(), key=lambda item: item.name):
                if (
                    not task_dir.is_dir()
                    or task_dir.is_symlink()
                    or task_dir.name in {"out", "logs"}
                    or task_dir.name.startswith(".")
                ):
                    continue
                for step_dir in sorted(task_dir.iterdir(), key=lambda item: item.name):
                    if not step_dir.is_dir() or step_dir.is_symlink() or step_dir.name.startswith("."):
                        continue
                    step_status_path = step_dir / "status.json"
                    if step_status_path.is_file():
                        try:
                            sdoc, _ = read_json(
                                resolved_run_root,
                                step_status_path.relative_to(resolved_run_root).as_posix(),
                                limit=65536,
                            )
                        except (OSError, ValueError):
                            sdoc = {}
                        st = str(sdoc.get("status") or sdoc.get("terminal_status") or "")
                        if st and st not in {"RUNNING", "IN_PROGRESS"}:
                            continue
                        step_started = sdoc.get("started_at") if isinstance(sdoc.get("started_at"), str) else started_at
                    else:
                        step_started = started_at
                    active_steps.append({
                        "job": label(job_id),
                        "instance": label(instance),
                        "attempt": label(latest_attempt.name),
                        "task": label(task_dir.name),
                        "step": label(step_dir.name),
                        "status": "RUNNING",
                        "started_at": step_started,
                        "elapsed_seconds": None,
                    })

    return {
        "completed_instances": completed_count,
        "active_attempts": active_attempts[:max_rows],
        "active_steps": active_steps[:max_rows],
        "gap_count": total_gaps,
        "retryable_gap_count": total_retryable_gaps,
        "by_status": dict(sorted(by_status.items())),
    }


def _stamp_instance_ages(instances: dict[str, Any], *, now: datetime) -> dict[str, Any]:
    for rows_key in ("active_attempts", "active_steps"):
        for row in instances[rows_key]:
            row["elapsed_seconds"] = _age(now, row["started_at"])
    return instances


def inspect_job_instances(run_root: Path, *, now: datetime, max_rows: int = 8) -> dict[str, Any]:
    """Inspect ``runs/<run_id>/jobs/<job_id>/<instance>/`` (`current`, `status.json`, step `status.json`, `gaps.jsonl`)."""
    return _stamp_instance_ages(_scan_job_instances(run_root, max_rows=max_rows), now=now)


def _lifecycle(events: Sequence[Mapping[str, Any]], graph: Mapping[str, Any] | None,
           *, now: datetime, complete: bool, max_rows: int) -> dict[str, Any]:
    attempts: dict[tuple[str, str], dict[str, Any]] = {}
    units: dict[tuple[str, ...], dict[str, Any]] = {}
    gaps: Counter[str] = Counter()
    run_status = "UNKNOWN"
    run_epoch = 0
    graph_dispatch = None
    terminals: set[str] = set()
    blocked = []
    reused_units: set[tuple[str, ...]] = set()
    planned_reuse: set[str] = set()
    reused_jobs: set[str] = set()
    incomplete_reuse_plan = False
    for event in events:
        kind, details, stamp = event["event_type"], event["details"], event["timestamp"]
        if kind == "RESUME_PLANNED":
            incomplete_reuse_plan |= details.get("resume_decisions_incomplete") is True
            planned_reuse.update(decision["job_id"] for decision in details.get("decisions", [])
                                 if decision["action"] == "REUSE")
        progress_event = kind in {
            "OPERATION_PROGRESS", "JOB_STARTED", "TASK_STARTED", "TASK_COMPLETED", "TASK_SUCCEEDED",
            "TASK_COMPLETED_WITH_GAPS", "TASK_FAILED", "MODEL_CALL_COMPLETED", "TOOL_INVOCATION_COMPLETED",
        } or kind in JOB_TERMINALS
        if (kind == "RUN_GRAPH_SNAPSHOT" and details.get("dagster_run_id")
                and details["dagster_run_id"] != graph_dispatch):
            graph_dispatch = details["dagster_run_id"]
            run_status, run_epoch, terminals = "ACTIVE_UNCONFIRMED", event["sequence"], set()
        if kind == "RUN_STARTED":
            run_status, run_epoch, terminals = "ACTIVE_UNCONFIRMED", event["sequence"], set()
        if kind in RUN_TERMINALS:
            status = details.get("completion_status") or RUN_TERMINALS[kind]
            status = STATUS_ALIASES.get(status, status)
            if status in _FINISHED:
                terminals.add(status)
                run_status = status if len(terminals) == 1 else "CONFLICT"
            else:
                gaps["unsupported_run_status"] += 1
        job, attempt = event["job_id"], event["attempt_id"]
        if job == "-" or attempt == "-":
            continue
        key = (job, attempt)
        row = attempts.setdefault(key, {
            "job": label(job), "attempt": label(attempt), "status": "UNKNOWN",
            "started_at": None, "last_progress": None, "last_event_at": stamp, "last_sequence": event["sequence"],
            "reused": False, "terminals": set(), "task_failed": False})
        row["last_event_at"], row["last_sequence"] = stamp, event["sequence"]
        if progress_event:
            row["last_progress"] = stamp
        if kind == "JOB_STARTED":
            row["started_at"] = row["started_at"] or stamp
            row["status"] = "RUNNING"
        elif kind in JOB_TERMINALS or kind in {"JOB_NOT_APPLICABLE", "JOB_BLOCKED", "JOB_PARTIAL"}:
            status = details.get("completion_status") or JOB_TERMINALS.get(kind, kind.removeprefix("JOB_"))
            status = STATUS_ALIASES.get(status, status)
            if status in _FINISHED:
                row["terminals"].add(status)
                row["status"] = status if len(row["terminals"]) == 1 else "CONFLICT"
            else:
                row["status"] = "UNKNOWN"
                gaps["unsupported_job_status"] += 1
        elif kind == "JOB_QUEUED":
            row["status"] = "QUEUED"
        elif kind == "JOB_REUSED":
            reused_jobs.add(job)
            row["reused"] = True
            status = details.get("completion_status")
            if status in _FINISHED and not row["terminals"]:
                row["status"] = status
            elif not row["terminals"]:
                row["status"] = "REUSED_UNKNOWN"
                gaps["reused_completion_unavailable"] += 1
        if kind == "TASK_REUSED":
            reused_units.add((*key, str(details.get("unit_id") or event.get("step_id")),
                              str(event.get("task_id"))))
        step, task = event.get("step_id"), event.get("task_id")
        if step or task or details.get("unit_id"):
            unit_key = (*key, str(step or "-"), str(task or details.get("unit_id") or "-"))
            unit = units.setdefault(unit_key, {
                "job": label(job), "attempt": label(attempt), "step": label(step), "task": label(
                    task or details.get("unit_id")), "status": "UNKNOWN", "started_at": None})
            unit.setdefault("last_progress", None)
            if progress_event:
                unit["last_progress"] = stamp
            if kind == "TASK_STARTED":
                unit["status"], unit["started_at"] = "RUNNING", stamp
            elif kind.startswith("TASK_") and kind != "TASK_PROGRESS":
                unit["status"] = kind.removeprefix("TASK_")
        if kind == "TASK_FAILED":
            row["task_failed"] = True
        if "BLOCKED" in kind or kind in {"RESOURCE_TIMED_OUT", "RESOURCE_QUARANTINED"}:
            blocked.append({"job": label(job), "event": label(kind), "timestamp": stamp})
    latest: dict[str, dict[str, Any]] = {}
    for row in attempts.values():
        if row["status"] == "CONFLICT":
            gaps["conflicting_job_terminals"] += 1
        if row["status"] == "RUNNING" and run_status in _FINISHED:
            if row["task_failed"] and run_status == "FAILED":
                row["terminals"].add("FAILED")
                row["status"] = "FAILED"
            else:
                gaps["missing_job_terminal"] += 1
                row["status"] = "UNCONFIRMED"
        if row["job"] not in latest or row["last_sequence"] > latest[row["job"]]["last_sequence"]:
            latest[row["job"]] = row
    selected = graph["jobs"] if graph else None
    if selected is not None:
        outside = set(latest) - set(selected)
        if outside:
            gaps["observed_jobs_outside_frozen_graph"] = len(outside)
    partition = Counter(latest[job]["status"] if job in latest else "REMAINING"
                        for job in selected) if selected else Counter()
    completed = sum(partition[state] for state in _FINISHED)
    active = [row for row in latest.values() if row["status"] in {"RUNNING", "QUEUED", "UNCONFIRMED"}]
    active.sort(key=lambda row: (row["started_at"] or row["last_event_at"], row["job"]))
    current_units = []
    for unit in units.values():
        if unit["status"] == "RUNNING":
            if latest.get(unit["job"], {}).get("attempt") != unit["attempt"]:
                continue
            if latest.get(unit["job"], {}).get("status") in _FINISHED and run_status in _FINISHED:
                continue
            current_units.append({**unit, "elapsed_seconds": _age(now, unit["started_at"]),
                                  "progress_age_seconds": _age(now, unit["last_progress"])})
    reliable = (complete and selected is not None and not gaps and run_status != "CONFLICT"
                and not planned_reuse - reused_jobs and not incomplete_reuse_plan)
    reuse_gaps = (["planned_reuse_without_observed_consumption"] if planned_reuse - reused_jobs else [])
    if incomplete_reuse_plan:
        reuse_gaps.append("resume_decisions_incomplete")
    if reused_jobs:
        reuse_gaps.append("whole_job_task_reuse_unmeasured")
    return {
        "status": run_status if complete else "UNKNOWN", "run_epoch_sequence": run_epoch,
        "terminal_confirmed": complete and run_status in _FINISHED and not gaps["unsupported_run_status"],
        "jobs": {"total": len(selected) if selected is not None else None,
                 "completed": completed if selected is not None else None,
                 "running": partition["RUNNING"] if selected is not None else None,
                 "remaining": len(selected) - completed - partition["RUNNING"] if selected is not None else None,
                 "by_status": dict(sorted(partition.items())), "accounting_complete": reliable},
        "attempts": {"total_observed": len(attempts),
                     "by_status": dict(sorted(Counter(row["status"] for row in attempts.values()).items())),
                     "reused": (None if planned_reuse - reused_jobs or incomplete_reuse_plan
                                else sum(row["reused"] for row in attempts.values())),
                     "reused_observed": sum(row["reused"] for row in attempts.values()),
                     "retry_attempts": len(attempts) - len(latest),
                     "reused_tasks": (None if reused_jobs or incomplete_reuse_plan or planned_reuse - reused_jobs
                                      else len(reused_units)),
                     "reused_tasks_observed": len(reused_units), "reuse_gaps": reuse_gaps,
                     "reuse_accounting_complete": complete and not reuse_gaps},
        "current": [{key: value for key, value in row.items() if key not in {"terminals", "task_failed"}} | {
            "elapsed_seconds": _age(now, row["started_at"]),
            "progress_age_seconds": _age(now, row["last_progress"])} for row in active[:max_rows]],
        "current_steps": current_units[:max_rows],
        "omitted_current_rows": max(0, len(active) - max_rows),
        "omitted_step_rows": max(0, len(current_units) - max_rows),
        "blocked": blocked[-3:], "omitted_blockage_rows": max(0, len(blocked) - 3),
        "gaps": dict(sorted(gaps.items())),
    }


def _state(events: Sequence[Mapping[str, Any]], graph: Mapping[str, Any] | None,
           *, now: datetime, complete: bool, max_rows: int, dispatch: str | None = None) -> dict[str, Any]:
    epoch = observation_epoch(events).sequence
    historical = _lifecycle(events, None, now=now, complete=complete, max_rows=max_rows)
    prior: dict[tuple[str, str], set[str]] = {}
    prior_attempts = set()
    admitted = set()
    current = []
    ignored = Counter()
    ambiguous_reuse = False
    for event in events:
        key = (event["job_id"], event["attempt_id"])
        kind, details = event["event_type"], event["details"]
        if event["sequence"] < epoch:
            prior_attempts.add(key)
            if kind in JOB_TERMINALS:
                status = details.get("completion_status") or JOB_TERMINALS[kind]
                prior.setdefault(key, set()).add(STATUS_ALIASES.get(status, status))
            continue
        if kind in RUN_TERMINALS and not owns_event(event, dispatch):
            ignored["terminal_dispatch_identity_unconfirmed"] += 1
            continue
        if kind in {"RUN_STARTED", "GRAPH_STARTED", "RUN_GRAPH_SNAPSHOT"} and not owns_event(event, dispatch):
            ignored["boundary_dispatch_identity_unconfirmed"] += 1
            continue
        if kind in {"JOB_STARTED", "JOB_QUEUED", "JOB_REUSED"}:
            if not owns_event(event, dispatch):
                ignored["admission_dispatch_identity_unconfirmed"] += 1
                ambiguous_reuse |= kind == "JOB_REUSED" and event_dispatch(event).kind != "dagster"
                continue
            admitted.add(key)
        elif key[0] != "-" and not owns_event(event, dispatch, admitted_attempt=key in admitted):
            ignored["progress_dispatch_identity_unconfirmed"] += 1
            continue
        if key[0] != "-" and key in prior_attempts and key not in admitted:
            ignored["prior_epoch_job_event_without_current_admission"] += 1
            continue
        if kind == "JOB_REUSED" and details.get("completion_status") is None and len(prior.get(key, ())) == 1:
            event = {**event, "details": {**details, "completion_status": next(iter(prior[key]))}}
        current.append(event)
    state = _lifecycle(current, graph, now=now, complete=complete, max_rows=max_rows)
    if epoch and state["status"] == "UNKNOWN" and complete:
        state["status"] = "ACTIVE_UNCONFIRMED"
    state["run_epoch_sequence"] = epoch
    state["progress_scope"] = "current_epoch"
    state["ownership_semantics"] = "positive_dispatch_and_admitted_attempt/1"
    state["epoch_attempts"] = state["attempts"]
    if ambiguous_reuse:
        state["epoch_attempts"].update(reused=None, reused_tasks=None, reuse_accounting_complete=False)
        state["epoch_attempts"]["reuse_gaps"].append("reuse_dispatch_identity_unconfirmed")
    state["attempts"] = {**historical["attempts"], "scope": "application_run_all_epochs"}
    state["gaps"].update(ignored)
    if ignored:
        state["jobs"]["accounting_complete"] = False
    if graph is None:
        state["terminal_confirmed"] = False
        if state["status"] in _FINISHED:
            state["status"] = "UNKNOWN"
    return state


def snapshot_delta(current: Mapping[str, Any], previous: Mapping[str, Any] | None) -> dict[str, Any]:
    reason = None
    if not isinstance(previous, Mapping) or previous.get("schema") != SCHEMA:
        reason = "previous_snapshot_unavailable_or_invalid"
    elif (any(not isinstance(previous.get(key), Mapping) for key in ("coverage", "state", "models"))
          or not isinstance(previous["models"].get("totals"), Mapping)
          or not isinstance(previous["state"].get("jobs"), Mapping)
          or type(previous["coverage"].get("sequence")) is not int):
        reason = "previous_snapshot_unavailable_or_invalid"
    elif any(current.get(key) != previous.get(key) for key in
             ("run_id", "dagster_run_id", "configuration_sha256", "source_sha256", "graph_sha256")):
        reason = "snapshot_scope_changed"
    elif any(current.get(key) is None for key in ("configuration_sha256", "source_sha256", "graph_sha256")):
        reason = "snapshot_identity_unavailable"
    elif current["state"]["progress_scope"] != previous["state"].get("progress_scope"):
        reason = "progress_semantics_changed"
    elif current["state"]["ownership_semantics"] != previous["state"].get("ownership_semantics"):
        reason = "progress_semantics_changed"
    elif (current["coverage"]["reset_reason"]
          or current["coverage"]["generation"] != previous.get("coverage", {}).get("generation")
          or current["state"]["run_epoch_sequence"] != previous.get("state", {}).get("run_epoch_sequence")
          or current["coverage"]["sequence"] < previous.get("coverage", {}).get("sequence", 0)):
        reason = "counter_reset_or_restart"
    elif not current["coverage"]["complete"] or not previous.get("coverage", {}).get("complete"):
        reason = "incomplete_event_coverage"
    elif (event_timestamp(previous.get("observed_at")) is None
          or event_timestamp(current["observed_at"]) <= event_timestamp(previous["observed_at"])):
        reason = "observation_clock_not_increasing"
    if reason:
        return {"available": False, "reason": reason}
    if not current["models"]["accounting_complete"] or not previous.get("models", {}).get("accounting_complete"):
        return {"available": False, "reason": "incomplete_model_accounting"}
    totals, prior = current["models"]["totals"], previous.get("models", {}).get("totals", {})
    if not isinstance(prior.get("usage"), Mapping):
        return {"available": False, "reason": "previous_snapshot_unavailable_or_invalid"}
    differences = {}
    for field in ("fresh_calls", "retry_calls", "reused_calls"):
        if type(prior.get(field)) is not int or totals[field] < prior[field]:
            return {"available": False, "reason": "counter_reset_or_invalid_snapshot"}
        differences[field] = totals[field] - prior[field]
    usage = {}
    for field in USAGE_FIELDS:
        new, old = totals["usage"][field], prior.get("usage", {}).get(field, {})
        if not isinstance(old, Mapping):
            return {"available": False, "reason": "previous_snapshot_unavailable_or_invalid"}
        usage[field] = (new["known_sum"] - old["known_sum"] if not new["lower_bound"]
                        and old.get("lower_bound") is False and type(old.get("known_sum")) is int
                        and new["known_sum"] is not None and new["known_sum"] >= old["known_sum"] else None)
    before_jobs, after_jobs = previous.get("state", {}).get("jobs", {}), current["state"]["jobs"]
    completed = (after_jobs["completed"] - before_jobs["completed"]
                 if after_jobs["accounting_complete"] and before_jobs.get("accounting_complete")
                 and type(before_jobs.get("completed")) is int else None)
    return {"available": True, "since": previous["observed_at"], **differences,
            "completed_jobs": completed, "usage": usage, "usage_null_reason": "incomplete_or_unreported_usage"}


def _safe_effectiveness_funnel(
    run_root: Path,
    *,
    dependencies: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    try:
        return compute_run_funnel(run_root, dependencies=dependencies)
    except Exception:
        return {
            "schema": FUNNEL_SCHEMA,
            "run_id": label(run_root.name) if run_root.name else None,
            "timing": {
                "total_wall_clock_seconds": None,
                "critical_path_seconds": None,
                "critical_path_jobs": [],
                "jobs": [],
            },
            "costs": {
                "cost_basis": FUNNEL_COST_BASIS,
                "rate_card_version": FUNNEL_RATE_CARD_VERSION,
                "dispatched_calls": 0,
                "reused_calls": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_tokens": 0,
                "cache_write_tokens": 0,
                "estimated_usd_cost": 0.0,
                "confirmed_findings": None,
                "cost_per_confirmed_finding": None,
                "unpriced_models": [],
                "pricing_complete": False,
                "missing_usage_calls": 0,
                "by_model": [],
                "by_job": [],
                "inference_lanes": [],
                "inference_findings": None,
            },
            "scanner_matrix": [],
            "stages": dict.fromkeys(FUNNEL_STAGE_ORDER, None),
            "stage_rows": [],
            "sub_metrics": {
                "poc_sandbox_reproduced": None,
                "remediation_patch_stops_repro": None,
            },
            "conversions": [],
            "truncation_and_exclusions": {
                "profile": None,
                "club_enabled": None,
                "judge_mode": None,
                "skipped_medium_leads": None,
                "skipped_low_leads": None,
                "skipped_severity_policy_total": None,
                "excluded_observations_total": None,
                "truncated_packages_count": None,
                "capped_remediation_candidates": None,
                "has_truncations_or_skips": False,
            },
        }


def poll_run(run_root: Path, *, dagster_run_id: str | None = None, save: bool = False,
             pages: int = 16, max_rows: int = 8, now: datetime | None = None) -> dict[str, Any]:
    if not 1 <= pages <= 100 or not 1 <= max_rows <= 30:
        raise ValueError("monitor bounds: pages 1..100, rows 1..30")
    run_root = Path(os.path.abspath(run_root))
    if not run_root.is_dir():
        raise ValueError("explicit application run directory does not exist")
    if now is not None and (now.tzinfo is None or now.tzinfo.utcoffset(now) is None):
        raise ValueError("monitor observation clock must be timezone aware")
    if dagster_run_id is not None:
        dagster_run_id = str(UUID(dagster_run_id))
    follower = MonitorFollower(run_root, capacity=20000)
    checkpoint = run_root / _STATE_DIR / "checkpoint.json"
    previous = None
    gaps: list[str] = []
    try:
        previous, _ = read_json(run_root, f"{_STATE_DIR}/snapshot.json")
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        gaps.append("previous_snapshot_invalid")
    if checkpoint.exists():
        try:
            # read_json also checks run-root custody; the follower verifies its digest and cursor.
            read_json(run_root, f"{_STATE_DIR}/checkpoint.json", limit=32 * 1024 * 1024)
            follower.restore_checkpoint(checkpoint)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            follower = MonitorFollower(run_root, capacity=20000)
            gaps.append("checkpoint_invalid_replaying_bounded_prefix")
    reset_reason = None
    try:
        for _ in range(pages):
            status = follower.poll()
            reset_reason = follower.reset_reason or reset_reason
            if status != "backlog":
                break
    except (OSError, ValueError, KeyError, TypeError):
        follower.read_status = "invalid_or_unreadable"
        gaps.append("pipeline_invalid_or_unreadable")
    events = sorted(follower.records.values(), key=lambda item: item["sequence"])
    identities = frozen_inputs(run_root, events, max_rows=max_rows)
    instances = (
        _scan_job_instances(run_root, max_rows=max_rows)
        if (run_root / "jobs").is_dir() and not (run_root / "jobs").is_symlink()
        else None
    )
    raw_graph = identities.get("graph")
    funnel_deps = raw_graph["jobs"] if isinstance(raw_graph, Mapping) and isinstance(raw_graph.get("jobs"), Mapping) else None
    effectiveness_funnel = _safe_effectiveness_funnel(run_root, dependencies=funnel_deps)
    # Sample wall clock after all run-file reads so concurrent writers during poll() remain <= now.
    if now is None:
        now = datetime.now(timezone.utc)
    if any((stamp := event_timestamp(event["timestamp"])) is not None and stamp > now for event in events):
        gaps.append("future_event_timestamp")
    complete = follower.read_status == "caught_up" and not gaps
    graph = identities.pop("graph")
    graph_dagster = graph.get("dagster_run_id") if graph else None
    dagster_run_id = dagster_run_id or graph_dagster or identities["observed_dispatch_id"]
    if dagster_run_id and dagster_run_id != graph_dagster:
        gaps.append("dagster_graph_identity_mismatch" if graph_dagster else "dagster_graph_identity_unconfirmed")
        graph, complete = None, False
    last_event = events[-1]["timestamp"] if events else None
    state = _state(events, graph, now=now, complete=complete, max_rows=max_rows,
                   dispatch=dagster_run_id)
    if instances is not None:
        state["instances"] = _stamp_instance_ages(instances, now=now)
    if follower.counts["RESUME_PLANNED"] != sum(event["event_type"] == "RESUME_PLANNED" for event in events):
        state["attempts"].update(reused=None, reused_tasks=None, reuse_accounting_complete=False)
        state["attempts"]["reuse_gaps"].append("resume_observation_coverage_incomplete")
    report = {
        "schema": SCHEMA, "run_id": run_root.name, "dagster_run_id": dagster_run_id,
        "observed_at": now.isoformat(), **identities, "state": state,
        "models": aggregate_model_calls(events, complete=complete, max_rows=max_rows),
        "effectiveness_funnel": effectiveness_funnel,
        "coverage": {
            "status": follower.read_status, "complete": complete, "reset_reason": reset_reason,
            "sequence": follower.cursor.sequence, "offset": follower.cursor.offset,
            "generation": [follower.cursor.device, follower.cursor.inode],
            "last_event_at": last_event, "last_event_age_seconds": _age(now, last_event),
            "retained_records": len(events), "observed_event_count": sum(follower.counts.values()),
            "coalesced_incidental_records": True,
            "receipts": "not_revalidated_by_monitor; lifecycle reports are not accepted evidence",
            "bounds": {"pages": pages, "page_bytes": 1024 * 1024, "page_events": 256,
                       "retained_events": follower.capacity, "report_rows": max_rows},
        },
        "signals": ["no_recent_events_is_not_proof_of_dead_worker"] if (
            _age(now, last_event) is None or _age(now, last_event) >= 300) else [],
    }
    refused, refused_gaps = private_index.read_issues(run_root)
    if refused or refused_gaps:
        report["refused_index_requests"] = _refused_requests(refused, refused_gaps, max_rows=max_rows)
    report["models"]["scope"] = "application_run_all_epochs"
    report["gaps"] = sorted(set(report["gaps"] + gaps + (
        ["pipeline_" + follower.read_status] if not complete else [])))
    if state["terminal_confirmed"] and report["models"]["totals"]["statuses"].get("RUNNING"):
        report["models"]["gaps"]["missing_call_terminal_after_run_end"] = (
            report["models"]["totals"]["statuses"]["RUNNING"])
        report["models"]["accounting_complete"] = False
    report["delta"] = snapshot_delta(report, previous)
    if save:
        destination = (run_root / _STATE_DIR).resolve()
        if run_root.resolve() not in destination.parents:
            raise ValueError("monitor output escapes run")
        try:
            follower.save_checkpoint(checkpoint)
        except ValueError:
            report["gaps"].append("checkpoint_size_bound_exceeded")
            report["coverage"]["complete"] = False
            report["delta"] = {"available": False, "reason": "checkpoint_size_bound_exceeded"}
        atomic_json(destination / "snapshot.json", report)
    return report


def _refused_requests(rows: Sequence[Mapping[str, Any]], gaps: Sequence[str], *, max_rows: int) -> dict[str, Any]:
    by_job: dict[str, int] = {}
    for row in rows:
        by_job[str(row["job_id"])] = by_job.get(str(row["job_id"]), 0) + row["count"]
    return {"index": private_index.INDEX, "count": sum(by_job.values()), "jobs": len(by_job),
            "by_job": dict(sorted(by_job.items(), key=lambda item: (-item[1], item[0]))[:max_rows]),
            "gaps": list(gaps)}


def render_report(report: Mapping[str, Any]) -> str:
    def shown(value: Any) -> str:
        return "unknown" if value is None else str(value)

    def usage(value: Mapping[str, Any]) -> str:
        return shown(value["known_sum"]) + ("+" if value["lower_bound"] and value["known_sum"] is not None else "")

    state, model = report["state"], report["models"]["totals"]
    jobs = state["jobs"]
    lines = [
        f"Run {label(report['run_id'])} | Dagster {shown(report['dagster_run_id'])} | {report['observed_at']}",
        f"Profile {shown(report['profile'])} | source {shown(report['source_sha256'])}",
        "Frozen models: " + (", ".join(f"{row['provider']}/{row['model']}"
                                      for row in report["configured_models"]) or "unknown"),
        f"{state['status']} | current epoch {state['run_epoch_sequence']} jobs total/completed/running/remaining "
        f"{shown(jobs['total'])}/{shown(jobs['completed'])}/{shown(jobs['running'])}/{shown(jobs['remaining'])}"
        f" | states {json.dumps(jobs['by_status'], sort_keys=True)}"
        + (" (provisional/incomplete)" if not jobs["accounting_complete"] else ""),
        f"Historical attempts {state['attempts']['total_observed']} (retries {state['attempts']['retry_attempts']}, "
        f"reused {shown(state['attempts']['reused'])}, reused tasks {shown(state['attempts']['reused_tasks'])}); "
        f"{json.dumps(state['attempts']['by_status'], sort_keys=True)}",
        f"Current epoch observed attempts {state['epoch_attempts']['total_observed']}; "
        f"reused jobs {shown(state['epoch_attempts']['reused'])}, "
        f"reused tasks {shown(state['epoch_attempts']['reused_tasks'])}.",
    ]
    for row in state["current"]:
        lines.append(f"  {row['job']}/{row['attempt']} {row['status']} elapsed "
                     f"{shown(row['elapsed_seconds'])}s; last progress {shown(row['progress_age_seconds'])}s ago")
    for row in state["current_steps"]:
        lines.append(f"  step {row['job']}/{row['step']}/{row['task']} elapsed "
                     f"{shown(row['elapsed_seconds'])}s; progress age {shown(row['progress_age_seconds'])}s")
    lines.append(f"Model totals (all epochs): fresh/reused/retry {model['fresh_calls']}/{model['reused_calls']}/"
                 f"{model['retry_calls']}; statuses {json.dumps(model['statuses'], sort_keys=True)}; "
                 f"invalid-output {model['invalid_output_calls']}; "
                 + "/".join(usage(model["usage"][name]) for name in USAGE_FIELDS)
                 + " input/output/cache/reasoning tokens.")
    if not report["models"]["accounting_complete"]:
        lines.append("Model counts/timing are observed lower bounds; model accounting is incomplete.")
    lines.append("Models: requested -> served provider/model | fresh/reused/retry | statuses | in/out/cache/reasoning | "
                 "call p50/p95/max ms (n/missing), queue p95 ms (n/missing)")
    for row in report["models"]["by_model"]:
        latency, queue = row["call_latency"], row["queue_delay"]
        lines.append(f"  {row['provider']}/{row['model']} -> {row['served_provider']}/{row['served_model']} | "
                     f"{row['fresh_calls']}/{row['reused_calls']}/{row['retry_calls']} | "
                     f"{json.dumps(row['statuses'], sort_keys=True)} | "
                     + "/".join(usage(row["usage"][name]) for name in USAGE_FIELDS)
                     + " | " + "/".join(shown(latency[name]) for name in ("p50_ms", "p95_ms", "max_ms"))
                     + f" ({latency['sample_count']}/{latency['missing_count']}), {shown(queue['p95_ms'])}"
                     + f" ({queue['sample_count']}/{queue['missing_count']})")
    known_costs = report["models"]["cost"]["known_amounts"]
    lines.append(f"Summed call latency {shown(model['call_latency']['sum_ms'])}ms; inclusive execution "
                 f"{shown(model['execution_elapsed']['sum_ms'])}ms; concurrent dispatch wall "
                 f"{shown(model['concurrent_dispatch_wall_ms'])}ms (n={model['wall_sample_count']}). "
                 f"Known costs {json.dumps(known_costs, sort_keys=True) if known_costs else 'unknown'}; "
                 f"billing {report['models']['cost']['status']}, credits unknown. + = known lower bound.")
    for metric, rows in report["models"]["hotspots"].items():
        lines.append(f"Top {metric}: " + (", ".join(
            f"{row['job']}/{row['role']}={row['known_value']}" for row in rows) or "unknown"))
    funnel = report.get("effectiveness_funnel")
    if isinstance(funnel, Mapping):
        f_stages = funnel.get("stages") if isinstance(funnel.get("stages"), Mapping) else {}
        f_costs = funnel.get("costs") if isinstance(funnel.get("costs"), Mapping) else {}
        f_timing = funnel.get("timing") if isinstance(funnel.get("timing"), Mapping) else {}
        f_trunc = funnel.get("truncation_and_exclusions") if isinstance(funnel.get("truncation_and_exclusions"), Mapping) else {}
        stage_summary = " -> ".join(
            f"{name}={shown(f_stages.get(name))}"
            for name in (
                "raw_sast_observations",
                "in_scope_leads",
                "triaged_admitted",
                "review_packages",
                "analyzed_claims",
                "verified_claims",
                "confirmed_findings",
                "poc_compiled",
                "remediation_generated",
                "remediation_validated",
            )
        )
        est_usd = f_costs.get("estimated_usd_cost")
        est_usd_txt = (f"${float(est_usd):.4f}" if isinstance(est_usd, (int, float)) and not isinstance(est_usd, bool)
                       else "no price" if f_costs.get("unpriced_models") else "unknown")
        cpf = f_costs.get("cost_per_confirmed_finding")
        cpf_txt = f"${float(cpf):.4f}" if isinstance(cpf, (int, float)) and not isinstance(cpf, bool) else "unknown"
        crit_s = f_timing.get("critical_path_seconds")
        crit_txt = f"{float(crit_s):.1f}s" if isinstance(crit_s, (int, float)) and not isinstance(crit_s, bool) else "unknown"
        lines.append(
            f"Funnel: {stage_summary} | rate-card est {est_usd_txt} ({f_costs.get('cost_basis', FUNNEL_COST_BASIS)}, "
            f"per-confirmed {cpf_txt}) | critical path {crit_txt}"
            + (" | truncations/skips active" if f_trunc.get("has_truncations_or_skips") else "")
        )
        if lanes := f_costs.get("inference_lanes"):
            def dollars(rows: Sequence[Mapping[str, Any]]) -> str:
                partial = any(row["missing_usage_calls"] or row["unpriced_models"] for row in rows)
                called = [row for row in rows if row["dispatched_calls"]]
                priced = [row["estimated_usd_cost"] for row in called if row["estimated_usd_cost"] is not None]
                return "no price" if called and not priced else f"${sum(priced):.2f}" + ("+" if partial else "")

            lines.append(
                f"Inference review cost so far, rate-card est, all attempts: {dollars(lanes)} = "
                + ", ".join(f"{row['lane']} {dollars([row])} ({row['dispatched_calls']} calls)" for row in lanes)
            )
        if found := f_costs.get("inference_findings"):
            chains = found["attack_chains"]
            lines.append(
                f"Supported or confirmed findings so far: {found['findings']} ({found['confirmed']} confirmed); "
                + ", ".join(f"{row['lane']} {row['findings']} ({row['packages_done']} of {row['packages_total']} "
                            "packages done)" for row in found["lanes"])
                + (f"; attack chains: {chains['pairs']} linked pairs of {chains['findings']} findings" if chains
                   else "; attack chains: links not looked up yet")
            )
    lines.append("Delta: " + json.dumps(report["delta"], sort_keys=True))
    gaps = sorted(set(list(report["gaps"]) + list(state["gaps"]) + list(report["models"]["gaps"])
                      + state["attempts"]["reuse_gaps"] + state["epoch_attempts"]["reuse_gaps"]))
    lines.append(f"Coverage {report['coverage']['status']} @ sequence {report['coverage']['sequence']}; "
                 f"last event {shown(report['coverage']['last_event_at'])}; "
                 f"gaps {', '.join(gaps) or 'none detected in bounded telemetry'}.")
    omitted = (report["omitted_configured_models"] + state["omitted_current_rows"]
               + state["omitted_step_rows"] + state["omitted_blockage_rows"]
               + report["models"]["omitted_model_rows"] + report["models"]["omitted_job_role_rows"])
    if omitted:
        lines.append(f"{omitted} detail rows omitted; retained totals/coverage are not silently discarded.")
    if refused := report.get("refused_index_requests"):
        lines.append(f"Issue: {refused['count']} requests for {refused['index']} from {refused['jobs']} jobs that may "
                     f"not use it, all refused; the jobs went on. {json.dumps(refused['by_job'])}"
                     + (f"; {', '.join(refused['gaps'])}" if refused["gaps"] else "")
                     + f". Details: {private_index.TOOL} with mode issues.")
    if state["blocked"]:
        lines.append("Blockage signals: " + json.dumps(state["blocked"], sort_keys=True))
    lines.append("Retry/invalid/no-progress work warrants investigation, not proved waste. "
                 "Quiet logs do not prove a dead worker. Receipts not revalidated; not findings or quality assurance.")
    return "\n".join(lines)


def resolve_runs_root(
    runs_root: Path | None,
    run_id: str,
    environ: Mapping[str, str] | None = None,
) -> Path:
    from appsec_review.config.loader import (
        PRODUCT_ENVIRONMENT,
        PRODUCT_SLUG_RE,
        RESERVED_PRODUCT_SLUGS,
        resolve_product_slug,
    )

    explicit = runs_root is not None
    base = Path("runs") if runs_root is None else Path(runs_root)
    if explicit and base != Path("runs") and (base / run_id).is_dir():
        return base
    env_map = os.environ if environ is None else environ
    product = resolve_product_slug(env_map.get(PRODUCT_ENVIRONMENT))
    if not explicit or base == Path("runs") or base.name == "runs":
        primary = (base / product) if (product is not None and base.name != product) else base
        if (primary / run_id).is_dir():
            return primary
        if product is not None and (base / run_id).is_dir():
            return base
        if base.is_dir():
            matches = [
                child
                for child in sorted(base.iterdir())
                if child.is_dir()
                and not child.name.startswith(".")
                and child.name not in RESERVED_PRODUCT_SLUGS
                and PRODUCT_SLUG_RE.fullmatch(child.name) is not None
                and child.name != run_id
                and (child / run_id).is_dir()
            ]
            if len(matches) > 1:
                raise ValueError(f"application run {run_id} is ambiguous across product directories")
            if len(matches) == 1:
                return matches[0]
        return primary
    return base


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True, help="Exact application run ID; never latest")
    parser.add_argument("--runs-root", type=Path, default=None)
    parser.add_argument("--dagster-run-id", help="Optional exact Dagster UUID (not application run ID)")
    parser.add_argument("--save", action="store_true", help="Write only run-owned monitor checkpoint/snapshot")
    parser.add_argument("--json", action="store_true", help="Print the structured snapshot instead of text")
    parser.add_argument("--pages", type=int, default=16, help="Bounded incremental pages, 1..100")
    parser.add_argument("--rows", type=int, default=8, help="Maximum rows per detail table, 1..30")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", args.run_id):
        parser.error("application run ID must be one safe path component")
    try:
        run_root = run_folder(str(resolve_runs_root(args.runs_root, args.run_id) / args.run_id))
        report = poll_run(run_root, dagster_run_id=args.dagster_run_id,
                          save=args.save, pages=args.pages, max_rows=args.rows)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    except (OSError, ValueError) as exc:
        parser.error(f"monitor input unavailable or invalid ({type(exc).__name__})")
    print(json.dumps(report, sort_keys=True) if args.json else render_report(report))
    return 0 if report["coverage"]["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
