"""Dagster's public executor extension, with an opt-in immutable safety envelope."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import wraps
import json
import os
from pathlib import Path
import stat
import threading
from typing import Any

from dagster import (
    Executor, Field, InitExecutorContext, Permissive, executor,
    multiprocess_executor, multiple_process_executor_requirements,
)

from appsec_review.config.run_selection import configurations
from appsec_review.interchange import ProducerStatus
from appsec_review.observability import EventLog, PipelineLog
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.artifacts import (
    ATTEMPT_DIR_RE,
    GapStreamWriter,
    fsync_dir,
    iter_instance_gaps,
    write_instance_status,
)
from appsec_review.runtime.oom_guard import (
    is_reduced_concurrency_enabled,
    repair_truncated_gaps_stream,
    sample_memory_telemetry,
)
from appsec_review.storage import FileLock, RunStore


def _config_for(config, run):
    """The run's configuration: launch tags may select another profile or overlay (``run_selection``)."""
    return config.for_run(run) if hasattr(config, "for_run") else config


def _executor_settings(config) -> dict:
    reduced = is_reduced_concurrency_enabled()
    max_conc = min(config.dagster.max_concurrent, 2) if reduced else config.dagster.max_concurrent
    return {
        "max_concurrent": max_conc,
        "retries": {"enabled": {}},
        "tag_concurrency_limits": [
            {
                "key": "appsec/pool",
                "value": pool,
                "limit": (min(limit, 2) if reduced else limit),
            }
            for pool, limit in sorted(config.dagster.pool_limits.items())
        ],
    }


def _extract_crash_error_info(event: Any) -> tuple[str, str] | None:
    """Return ``(cls_name, message)`` when ``event`` is a Dagster step crash (e.g. ChildProcessCrashException)."""
    if not getattr(event, "is_step_failure", False):
        return None
    failure_data = getattr(event, "step_failure_data", None) or getattr(
        event, "event_specific_data", None
    )
    err = getattr(failure_data, "error", None)
    visited = 0
    while err is not None and visited < 8:
        visited += 1
        cls_name = str(getattr(err, "cls_name", "") or "")
        message = str(getattr(err, "message", "") or "")
        if (
            "ChildProcessCrashException" in cls_name
            or "ChildProcessCrashException" in message
            or "terminated by signal" in message
        ):
            return (cls_name or "ChildProcessCrashException", message)
        err = getattr(err, "cause", None)
    return None


def _candidate_job_ids_for_step_key(step_key: str | None) -> tuple[str, ...]:
    if not step_key or "__" not in step_key:
        return ()
    parts = [segment for segment in step_key.split("__") if segment]
    candidates: list[str] = []
    if parts:
        candidates.append(f"job_{parts[0]}")
    if len(parts) >= 2:
        # Prefixed namespaces such as standalone__<job>__<step>, collection__<job>__<step>, etc.
        candidates.append(f"job_{parts[1]}")
    return tuple(dict.fromkeys(candidates))


def _resolve_crashed_run_roots(plan_context: Any, config: Any) -> list[Path]:
    runs_dir = getattr(getattr(config, "runtime", None), "runs_dir", None)
    if runs_dir is None:
        return []
    runs_dir_path = Path(runs_dir)
    if not runs_dir_path.is_dir():
        return []
    dagster_run = getattr(plan_context, "dagster_run", None)
    tags = dict(getattr(dagster_run, "tags", None) or {})
    app_run_id = tags.get("appsec/application_run_id")
    if app_run_id:
        try:
            return [RunStore(runs_dir_path).resolve(str(app_run_id))]
        except Exception:  # noqa: BLE001
            pass
    dagster_run_id = str(getattr(plan_context, "run_id", "") or "")
    if not dagster_run_id:
        return []
    matched: list[Path] = []
    for child in sorted(runs_dir_path.iterdir(), key=lambda p: p.name, reverse=True):
        if not child.is_dir() or child.is_symlink() or child.name == "metadata":
            continue
        jobs_root = child / "jobs"
        if not jobs_root.is_dir():
            continue
        for claim_file in jobs_root.glob("*/*/attempt_*/claim.json"):
            try:
                claim_doc = json.loads(claim_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if (
                isinstance(claim_doc, dict)
                and dict(claim_doc.get("orchestration") or {}).get("run_id") == dagster_run_id
            ):
                matched.append(child)
                break
    return matched


def _seal_unsealed_attempt_on_crash(
    run_root: Path,
    job_id: str,
    instance: str,
    attempt_root: Path,
    claim: dict[str, Any],
    *,
    dagster_run_id: str,
    step_key: str | None,
    crash_cls: str,
    crash_msg: str,
    resolved_config_sha256: str,
) -> bool:
    status_path = attempt_root / "status.json"
    with FileLock(attempt_root / ".failed.lock"):
        if status_path.exists():
            return False
        completed_at = datetime.now(timezone.utc).isoformat()
        started_at = str(claim.get("started_at") or completed_at)
        try:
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
        except ValueError:
            duration_ms = 0
        attempt_id = attempt_root.name
        trace_path = attempt_root / "logs" / "traceback.txt"
        trace_path.parent.mkdir(parents=True, exist_ok=True)
        if not trace_path.exists():
            trace_path.write_text(
                f"{crash_cls} in step {step_key or '-'}: {crash_msg}\n",
                encoding="utf-8",
            )
        repair_truncated_gaps_stream(attempt_root)
        GapStreamWriter(attempt_root / "gaps.jsonl", job_id=job_id).close()
        gap_count = 0
        retryable_gap_count = 0
        for gap in iter_instance_gaps(attempt_root):
            gap_count += 1
            if gap.retryable is True:
                retryable_gap_count += 1
        summary_msg = (
            crash_msg.strip()
            or f"Dagster step process crashed ({crash_cls}) during {step_key or job_id}"
        )
        write_instance_status(
            attempt_root,
            run_id=run_root.name,
            job_id=job_id,
            instance=instance,
            attempt_id=attempt_id,
            terminal_status=ProducerStatus.FAILED.value,
            source_fingerprint=str(claim.get("source_fingerprint") or "none"),
            job_config_sha256=str(claim.get("job_config_sha256") or ""),
            resolved_config_sha256=str(
                claim.get("resolved_config_sha256") or resolved_config_sha256
            ),
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            gap_count=gap_count,
            retryable_gap_count=retryable_gap_count,
            retry_required=True,
            error={"type": crash_cls, "message": summary_msg[:512]},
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
            and record.get("job_id") == job_id
            and record.get("attempt_id") == attempt_id
        )
        if not already_emitted:
            orchestration = dict(claim.get("orchestration") or {})
            trigger = str(claim.get("trigger") or "manual")
            events = EventLog(
                attempt_root / "logs" / "events.jsonl",
                pipeline,
                {
                    "run_id": run_root.name,
                    "job_id": job_id,
                    "attempt_id": attempt_id,
                    "trigger": trigger,
                    "orchestrator": str(orchestration.get("system") or "dagster"),
                    "dagster_run_id": dagster_run_id or "-",
                },
            )
            events.write(
                "JOB_FAILED",
                job_id=job_id,
                run_id=run_root.name,
                attempt_id=attempt_id,
                trigger=trigger,
                orchestration=orchestration,
                **({"dagster_run_id": dagster_run_id} if dagster_run_id else {}),
                error_type=crash_cls,
            )
        return True


def _handle_step_crash_backstop(event: Any, plan_context: Any, config: Any) -> None:
    """Layer-2 SafetyExecutor backstop: log DAGSTER_CHILD_PROCESS_CRASH and seal unsealed status.json."""
    crash_info = _extract_crash_error_info(event)
    if crash_info is None:
        return
    crash_cls, crash_msg = crash_info
    step_key = getattr(event, "step_key", None)
    dagster_run_id = str(getattr(plan_context, "run_id", "") or "")
    telemetry = sample_memory_telemetry()
    candidate_jobs = set(_candidate_job_ids_for_step_key(step_key))
    resolved_sha = str(getattr(config, "resolved_sha256", "") or "")
    tags = dict(getattr(getattr(plan_context, "dagster_run", None), "tags", None) or {})
    trigger = str(tags.get("appsec/trigger") or ("schedule" if "dagster/schedule_name" in tags else "manual"))

    for run_root in _resolve_crashed_run_roots(plan_context, config):
        sealed_attempts: list[str] = []
        matched_job_id = "-"
        matched_attempt_id = "-"
        jobs_root = run_root / "jobs"
        if jobs_root.is_dir():
            for job_dir in sorted(jobs_root.iterdir(), key=lambda p: p.name):
                if not job_dir.is_dir() or job_dir.name.startswith("."):
                    continue
                job_matches_step = job_dir.name in candidate_jobs
                if candidate_jobs and not job_matches_step:
                    continue
                for inst_dir in sorted(job_dir.iterdir(), key=lambda p: p.name):
                    if not inst_dir.is_dir() or inst_dir.name.startswith(".") or inst_dir.is_symlink():
                        continue
                    for att_dir in sorted(inst_dir.iterdir(), key=lambda p: p.name):
                        if not att_dir.is_dir() or att_dir.is_symlink() or not ATTEMPT_DIR_RE.fullmatch(att_dir.name):
                            continue
                        if (att_dir / "status.json").exists():
                            continue
                        claim_path = att_dir / "claim.json"
                        claim_doc: dict[str, Any] = {}
                        if claim_path.is_file():
                            try:
                                loaded = json.loads(claim_path.read_text(encoding="utf-8"))
                                if isinstance(loaded, dict):
                                    claim_doc = loaded
                            except (OSError, ValueError):
                                claim_doc = {}
                        claim_dagster_id = str(
                            dict(claim_doc.get("orchestration") or {}).get("run_id") or ""
                        )
                        if not job_matches_step and (
                            not dagster_run_id or claim_dagster_id != dagster_run_id
                        ):
                            continue
                        if claim_dagster_id and dagster_run_id and claim_dagster_id != dagster_run_id:
                            continue
                        if matched_job_id == "-":
                            matched_job_id = job_dir.name
                            matched_attempt_id = att_dir.name
                        if _seal_unsealed_attempt_on_crash(
                            run_root,
                            job_dir.name,
                            inst_dir.name,
                            att_dir,
                            claim_doc,
                            dagster_run_id=dagster_run_id,
                            step_key=step_key,
                            crash_cls=crash_cls,
                            crash_msg=crash_msg,
                            resolved_config_sha256=resolved_sha,
                        ):
                            sealed_attempts.append(f"{job_dir.name}/{inst_dir.name}/{att_dir.name}")

        if matched_job_id == "-" and candidate_jobs:
            matched_job_id = next(iter(candidate_jobs))

        PipelineLog(run_root).write(
            "DAGSTER_CHILD_PROCESS_CRASH",
            run_id=run_root.name,
            job_id=matched_job_id,
            attempt_id=matched_attempt_id,
            step_id=step_key,
            level="ERROR",
            trigger=trigger,
            orchestrator="dagster",
            message=(
                f"Dagster child process crashed in step {step_key or '-'}: "
                f"{crash_cls}: {crash_msg[:240]}"
            ),
            details={
                "dagster_run_id": dagster_run_id,
                "step_key": step_key,
                "error_cls": crash_cls,
                "error_summary": crash_msg[:512],
                "sealed_attempts": sealed_attempts,
                **telemetry.to_dict(),
            },
        )


def _envelope(run, config):
    config = _config_for(config, run)
    value = run.run_config.get("execution", {}).get("config", {}).get("safety")
    if value is None:
        return None
    from appsec_review.config.native_dagster import native_execution_requested
    if native_execution_requested():
        raise ValueError("first-error execution requires commissioned native broker cancellation")
    envelope = safety.validate(value)
    if envelope["dagster_run_id"] != run.run_id:
        raise ValueError("execution safety UUID differs from this Dagster run")
    if run.tags.get("dagster/max_retries") != "0":
        raise ValueError("execution safety requires Dagster run retries disabled")
    if run.tags.get("appsec/safety_identity") != safety.identity(envelope):
        raise ValueError("execution safety correlation identity mismatch")
    expected = envelope["submission"]["configuration"]
    resolved = json.loads(config.resolved_json)
    profile = resolved["configuration_profile"]
    overlay = resolved.get("configuration_overlay", {})
    if (expected.get("base_sha256") != config.source_sha256
            or expected.get("collection_only", False) != resolved.get("collection_only", False)
            or expected.get("profile") != profile["name"]
            or expected.get("profile_sha256") != profile.get("sha256")
            or expected.get("overlay_sha256") != overlay.get("sha256")
            or expected.get("compiler_target", "clang") != resolved.get("compiler_target", "clang")):
        raise ValueError("deployed configuration differs from the frozen safety envelope")
    return envelope


def guarded_op(config):
    def decorate(function):
        @wraps(function)
        def guarded(context, *args, **kwargs):
            envelope = _envelope(context.dagster_run, config)
            try:
                with safety.safety_scope(envelope), safety.operation(f"dagster.{context.op.name}"):
                    return function(context, *args, **kwargs)
            except safety.ReviewStopped as exc:
                # Cancellation must escape producer catches, then become a normal Dagster failure.
                raise RuntimeError(f"review stopped: {exc}") from exc
        return guarded
    return decorate


class SafetyExecutor(Executor):
    def __init__(self, delegate, config, rebuild=None):
        self.delegate = delegate
        self.config = config
        self.rebuild = rebuild

    @property
    def retries(self):
        return self.delegate.retries

    @property
    def step_dependency_config(self):
        return self.delegate.step_dependency_config

    def _delegate_for(self, config):
        """Pool limits are per-run executor limits, so a run's own overlay pools apply to it alone."""
        base = getattr(self.config, "base", self.config)
        if self.rebuild is None or _executor_settings(config) == _executor_settings(base):
            return self.delegate
        return self.rebuild(config)

    def execute(self, plan_context, execution_plan):
        config = _config_for(self.config, plan_context.dagster_run)
        if getattr(config, "collection_only", False) and (
            set(execution_plan.step_keys_to_execute) != set(execution_plan.step_dict_by_key)
        ):
            raise ValueError("partial execution of a collection graph is refused")
        delegate = self._delegate_for(config)
        envelope = _envelope(plan_context.dagster_run, config)
        if envelope is None:
            for event in delegate.execute(plan_context, execution_plan):
                try:
                    _handle_step_crash_backstop(event, plan_context, config)
                except Exception:  # noqa: BLE001
                    pass
                yield event
            return
        with safety.AdmissionGuardian(
                envelope, config.runtime.metadata_dir,
                resolved_config_sha256=config.resolved_sha256) as guardian:
            cancellation_requested = False
            cancellation_lock = threading.Lock()

            def cancel_once():
                nonlocal cancellation_requested
                with cancellation_lock:
                    if cancellation_requested:
                        return
                    cancellation_requested = True
                try:
                    guardian.cancellation("REQUESTED")
                    confirmed = plan_context.instance.run_launcher.terminate(plan_context.run_id)
                    guardian.cancellation("REQUEST_ACCEPTED" if confirmed else "UNCERTAIN")
                except Exception as exc:
                    guardian.state["cancellation"] = "UNCERTAIN"
                    guardian.fail(f"cancellation unconfirmed: {type(exc).__name__}")

            guardian.on_stop = cancel_once
            try:
                for event in delegate.execute(plan_context, execution_plan):
                    try:
                        _handle_step_crash_backstop(event, plan_context, config)
                    except Exception:  # noqa: BLE001
                        pass
                    if (event.is_step_failure or event.is_resource_init_failure
                            or (event.is_engine_event and event.engine_event_data.error is not None)):
                        guardian.fail(f"Dagster {event.event_type_value}",
                                      action=event.step_key or "dagster")
                    if guardian.stopped.is_set() and not cancellation_requested:
                        cancel_once()
                    yield event
                if guardian.stopped.is_set():
                    raise RuntimeError("review stopped; retained leases require cleanup verification")
            except BaseException as exc:
                guardian.fail(f"{type(exc).__name__}: {exc}")
                cancel_once()
                raise


def execution_definition(config):
    configs = configurations(config)

    @executor(name="multiprocess", config_schema={"safety": Field(Permissive(), is_required=False)},
              requirements=multiple_process_executor_requirements())
    def create(context):
        guarded = context.executor_config.get("safety") is not None
        if guarded:
            safety.validate(context.executor_config["safety"])

        def build(selected):
            settings = _executor_settings(selected)
            if guarded:
                settings["retries"] = {"disabled": {}}
            return multiprocess_executor.executor_creation_fn(InitExecutorContext(
                context.job, multiprocess_executor, settings, context.instance))

        return SafetyExecutor(build(configs.base), configs, rebuild=build)

    return create
