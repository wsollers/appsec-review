"""Step/task execution units inside an immutable job attempt directory."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import heapq
import json
from pathlib import Path
import threading
import traceback
from types import MappingProxyType
from typing import Any, Protocol

from appsec_review.interchange import TASK_RECEIPT_SCHEMA, UNIT_EXECUTION_SCHEMA
from appsec_review.observability import EventLog
from appsec_review.observability.diagnostics import inventory_error_fields
from appsec_review.runtime.artifacts import coerce_producer_gap, split_unit_task_step, unit_step_dir
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import PublicationThreadPoolExecutor


@dataclass(frozen=True, slots=True)
class UnitContext:
    job: JobContext
    unit_id: str
    step_id: str
    task_id: str
    unit_root: Path
    outputs: Mapping[str, Mapping[str, Any]]
    _gap_lock: threading.Lock | None = field(default=None, repr=False, compare=False)

    def output(self, unit_id: str) -> Mapping[str, Any]:
        try:
            return self.outputs[unit_id]
        except KeyError as exc:
            raise KeyError(f"unit output is unavailable: {unit_id}") from exc

    def record_gap(
        self,
        gap: Any,
        *,
        instance: str = "default",
        scope_id: str | None = None,
        code: str = "producer_reported_gap",
        category: str = "tool_unavailable",
        retryable: bool = False,
        classification: str | None = None,
    ) -> Any:
        if self._gap_lock is not None:
            with self._gap_lock:
                return self.job.record_gap(
                    gap,
                    instance=instance,
                    unit_id=self.unit_id,
                    scope_id=scope_id,
                    code=code,
                    category=category,
                    retryable=retryable,
                    classification=classification,
                )
        return self.job.record_gap(
            gap,
            instance=instance,
            unit_id=self.unit_id,
            scope_id=scope_id,
            code=code,
            category=category,
            retryable=retryable,
            classification=classification,
        )


class UnitHandler(Protocol):
    def __call__(self, context: UnitContext) -> Mapping[str, Any]: ...


class UnitValidator(Protocol):
    def __call__(self, context: UnitContext, result: Mapping[str, Any] | None) -> None: ...


@dataclass(frozen=True, slots=True)
class Unit:
    unit_id: str
    handler: UnitHandler
    dependencies: tuple[str, ...] = ()
    input_validators: tuple[UnitValidator, ...] = ()
    output_validators: tuple[UnitValidator, ...] = ()

    def __post_init__(self) -> None:
        split_unit_task_step(self.unit_id)
        if self.unit_id in self.dependencies:
            raise ValueError(f"unit cannot depend on itself: {self.unit_id}")

    @property
    def step_id(self) -> str:
        _, step = split_unit_task_step(self.unit_id)
        return step

    @property
    def task_id(self) -> str:
        task, _ = split_unit_task_step(self.unit_id)
        return task


DEGRADED_KEY = "degraded_after_retry_fault"
_SCAN_CHUNK_BYTES = 1024 * 1024


def result_is_degraded(result: Any) -> bool:
    """What a unit's receipt records, so that later steps need not parse the result to know it."""
    return isinstance(result, Mapping) and result.get(DEGRADED_KEY) is True


def stored_result_is_degraded(path: Path, sha256: str | None) -> bool:
    """The flag of a stored result whose receipt lacks it, parsing the result only if it can hold the key.

    Results are written by ``canonical_json``, which never escapes the key's ASCII letters, so without these
    bytes there is no key. That holds only for the bytes the receipt recorded: anything else, a truncated
    result for example, is parsed, and raises if it is unreadable.
    """
    key = DEGRADED_KEY.encode()
    digest = hashlib.sha256()
    tail = b""
    with path.open("rb") as stream, memoryview(bytearray(_SCAN_CHUNK_BYTES)) as buffer:
        while size := stream.readinto(buffer):
            chunk = buffer[:size]
            digest.update(chunk)
            window = tail + chunk
            if key in window:
                break
            tail = window[1 - len(key):]
        else:
            if digest.hexdigest() == sha256:
                return False
    return result_is_degraded(json.loads(path.read_text(encoding="utf-8")))


def _stamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _job_id_of(context: Any) -> str:
    cfg = getattr(context, "config", None)
    jid = getattr(cfg, "job_id", None) or getattr(context, "job_id", None)
    return str(jid) if jid else "job_unknown"


class UnitExecutor:
    """Execute a unit DAG inside ``attempt_<NNNN>/<task>/<step>/``."""

    def __init__(self, units: tuple[Unit, ...], *, workers: int | None = None):
        if not units:
            raise ValueError("a job must contain at least one unit")
        if workers is not None and (type(workers) is not int or workers < 1):
            raise ValueError("workers must be a positive integer")
        self.units = units
        self.workers = workers
        ids = [unit.unit_id for unit in units]
        if len(ids) != len(set(ids)):
            raise ValueError("unit ids must be unique")
        unknown = sorted({dep for unit in units for dep in unit.dependencies} - set(ids))
        if unknown:
            raise ValueError(f"unknown unit dependencies: {unknown}")

        index_of = {unit.unit_id: idx for idx, unit in enumerate(units)}
        by_id = {unit.unit_id: unit for unit in units}
        dependents: dict[str, list[str]] = {unit.unit_id: [] for unit in units}
        in_degree: dict[str, int] = {unit.unit_id: len(unit.dependencies) for unit in units}
        for unit in units:
            for dep in unit.dependencies:
                dependents[dep].append(unit.unit_id)

        ready_heap: list[tuple[int, str]] = [
            (index_of[uid], uid) for uid, deg in in_degree.items() if deg == 0
        ]
        heapq.heapify(ready_heap)
        ordered: list[Unit] = []
        while ready_heap:
            _idx, uid = heapq.heappop(ready_heap)
            ordered.append(by_id[uid])
            for child in dependents[uid]:
                in_degree[child] -= 1
                if in_degree[child] == 0:
                    heapq.heappush(ready_heap, (index_of[child], child))

        if len(ordered) != len(units):
            unresolved = sorted(set(ids) - {u.unit_id for u in ordered})
            raise ValueError(f"unit dependency cycle: {unresolved}")

        ancestors: dict[str, tuple[str, ...]] = {}
        for unit in ordered:
            anc_set: set[str] = set()
            for dep in unit.dependencies:
                anc_set.add(dep)
                anc_set.update(ancestors[dep])
            ancestors[unit.unit_id] = tuple(sorted(anc_set, key=lambda uid: index_of[uid]))

        self._ordered_units: tuple[Unit, ...] = tuple(ordered)
        self._by_id: Mapping[str, Unit] = MappingProxyType(by_id)
        self._index_of: Mapping[str, int] = MappingProxyType(index_of)
        self._dependents: Mapping[str, tuple[str, ...]] = MappingProxyType(
            {uid: tuple(children) for uid, children in dependents.items()}
        )
        self._ancestors: Mapping[str, tuple[str, ...]] = MappingProxyType(ancestors)

    def __call__(self, context: JobContext) -> dict[str, Any]:
        return self.execute(context)

    def _unit_workers(self, context: JobContext, unit: Unit) -> int:
        if self.workers is not None:
            return self.workers
        cfg = getattr(context, "config", None)
        if cfg is None:
            return 1
        steps_map = getattr(cfg, "steps", None)
        if isinstance(steps_map, Mapping) and unit.step_id in steps_map:
            step_cfg = steps_map[unit.step_id]
            step_w = int(getattr(step_cfg, "workers", 1) or 1)
            tasks_map = getattr(step_cfg, "tasks", None)
            task_w = 1
            if isinstance(tasks_map, Mapping) and unit.task_id in tasks_map:
                task_w = int(getattr(tasks_map[unit.task_id], "workers", 1) or 1)
            return max(1, step_w, task_w)
        return max(1, int(getattr(cfg, "workers", 1) or 1))

    def configured_workers(self, context: JobContext) -> int:
        if self.workers is not None:
            return self.workers
        return max((self._unit_workers(context, unit) for unit in self.units), default=1)

    def _finish_step(
        self,
        context: JobContext,
        step_id: str,
        step_started: Mapping[str, datetime],
        receipts: Mapping[str, Mapping[str, Any]],
        outputs: Mapping[str, Mapping[str, Any]],
    ) -> None:
        states = [
            receipts[item.unit_id]["status"]
            for item in self.units
            if item.step_id == step_id
        ]
        dispositions = [
            str(outputs[item.unit_id].get("terminal_status"))
            for item in self.units
            if item.step_id == step_id
            and item.unit_id in outputs
            and outputs[item.unit_id].get("terminal_status") is not None
        ]
        if "FAILED" in states or "SKIPPED" in states:
            terminal = "FAILED"
        elif any(
            value not in {"SUCCEEDED", "NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"}
            for value in dispositions
        ):
            terminal = "COMPLETED_WITH_GAPS"
        else:
            terminal = "SUCCEEDED"
        duration = max(
            0,
            int((datetime.now(timezone.utc) - step_started[step_id]).total_seconds() * 1000),
        )
        context.events.write(
            f"STEP_{terminal}",
            unit_id=f"{step_id}.-",
            completion_status=terminal,
            duration_ms=duration,
            dispositions=dispositions,
        )

    @staticmethod
    def _write_skipped_receipt(
        context: JobContext, unit: Unit, blocked_by: list[str]
    ) -> dict[str, Any]:
        step_id = unit.step_id
        task_id = unit.task_id
        unit_root = unit_step_dir(context.attempt_root, unit.unit_id)
        unit_events = EventLog(unit_root / "logs" / "events.jsonl")
        started = _stamp()
        receipt = {
            "schema": TASK_RECEIPT_SCHEMA,
            "unit_id": unit.unit_id,
            "step_id": step_id,
            "task_id": task_id,
            "status": "SKIPPED",
            DEGRADED_KEY: False,
            "started_at": started,
            "completed_at": _stamp(),
            "dependencies": list(unit.dependencies),
            "blocked_by": blocked_by,
        }
        atomic_json(unit_root / "status.json", receipt)
        context.events.write("TASK_SKIPPED", unit_id=unit.unit_id, blocked_by=blocked_by)
        unit_events.write("TASK_SKIPPED", unit_id=unit.unit_id, blocked_by=blocked_by)
        return receipt

    @staticmethod
    def _run_unit_worker(
        context: JobContext,
        unit: Unit,
        visible_outputs: Mapping[str, Mapping[str, Any]],
        gap_lock: threading.Lock,
        *,
        record_gaps_inline: bool,
    ) -> tuple[str, dict[str, Any], dict[str, Any] | None, list[Any]]:
        step_id = unit.step_id
        task_id = unit.task_id
        unit_root = unit_step_dir(context.attempt_root, unit.unit_id)
        unit_events = EventLog(unit_root / "logs" / "events.jsonl")
        started = _stamp()
        unit_context = UnitContext(
            job=context,
            unit_id=unit.unit_id,
            step_id=step_id,
            task_id=task_id,
            unit_root=unit_root,
            outputs=visible_outputs,
            _gap_lock=gap_lock,
        )
        running = {
            "schema": TASK_RECEIPT_SCHEMA,
            "unit_id": unit.unit_id,
            "step_id": step_id,
            "task_id": task_id,
            "status": "RUNNING",
            DEGRADED_KEY: False,
            "started_at": started,
            "dependencies": list(unit.dependencies),
        }
        atomic_json(unit_root / "status.json", running)
        context.events.write("TASK_STARTED", unit_id=unit.unit_id)
        unit_events.write("TASK_STARTED", unit_id=unit.unit_id)
        try:
            for validator in unit.input_validators:
                validator(unit_context, None)
            result = dict(unit.handler(unit_context))
            for validator in unit.output_validators:
                validator(unit_context, result)
            raw_gaps = result.get("gaps")
            pending_gaps: list[Any] = []
            if isinstance(raw_gaps, Sequence) and not isinstance(raw_gaps, (str, bytes)):
                job_id = _job_id_of(context)
                for item in raw_gaps:
                    if record_gaps_inline:
                        with gap_lock:
                            context.record_gap(item, unit_id=unit.unit_id)
                    else:
                        coerce_producer_gap(item, job_id=job_id, unit_id=unit.unit_id)
                        pending_gaps.append(item)
            atomic_json(unit_root / "result.json", result)
            receipt = {
                **running,
                "status": "SUCCEEDED",
                DEGRADED_KEY: result_is_degraded(result),
                "completed_at": _stamp(),
            }
            atomic_json(unit_root / "status.json", receipt)
            disposition = result.get("terminal_status")
            terminal_event = (
                "TASK_COMPLETED_WITH_GAPS"
                if disposition
                not in {None, "SUCCEEDED", "NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"}
                else "TASK_SUCCEEDED"
            )
            context.events.write(terminal_event, unit_id=unit.unit_id, disposition=disposition)
            unit_events.write(terminal_event, unit_id=unit.unit_id, disposition=disposition)
            return "SUCCEEDED", receipt, result, pending_gaps
        except Exception as exc:
            (unit_root / "traceback.txt").write_text(traceback.format_exc(), encoding="utf-8")
            ref = inventory_error_fields(exc)
            receipt = {
                **running,
                "status": "FAILED",
                "completed_at": _stamp(),
                "error": {"type": type(exc).__name__, "message": str(exc), **ref},
            }
            atomic_json(unit_root / "status.json", receipt)
            context.events.write("TASK_FAILED", unit_id=unit.unit_id, error_type=type(exc).__name__, **ref)
            unit_events.write("TASK_FAILED", unit_id=unit.unit_id, error_type=type(exc).__name__, **ref)
            return "FAILED", receipt, None, []

    def execute(self, context: JobContext) -> dict[str, Any]:
        max_workers = self.configured_workers(context)
        try:
            if max_workers <= 1 or len(self.units) <= 1:
                return self._execute_sequential(context)
            return self._execute_parallel(context, max_workers)
        finally:
            close_gaps = getattr(context, "close_gap_streams", None)
            if callable(close_gaps):
                close_gaps()

    def _execute_sequential(self, context: JobContext) -> dict[str, Any]:
        outputs: dict[str, Mapping[str, Any]] = {}
        receipts: dict[str, dict[str, Any]] = {}
        step_started: dict[str, datetime] = {}
        gap_lock = threading.Lock()
        remaining = {
            step: sum(1 for unit in self.units if unit.step_id == step)
            for step in {unit.step_id for unit in self.units}
        }
        for unit in self._ordered_units:
            step_id = unit.step_id
            if step_id not in step_started:
                step_started[step_id] = datetime.now(timezone.utc)
                context.events.write("STEP_STARTED", unit_id=f"{step_id}.-")
            blocked_by = [dep for dep in unit.dependencies if receipts[dep]["status"] != "SUCCEEDED"]
            if blocked_by:
                receipts[unit.unit_id] = self._write_skipped_receipt(context, unit, blocked_by)
                remaining[step_id] -= 1
                if remaining[step_id] == 0:
                    duration = max(
                        0,
                        int((datetime.now(timezone.utc) - step_started[step_id]).total_seconds() * 1000),
                    )
                    context.events.write(
                        "STEP_FAILED",
                        unit_id=f"{step_id}.-",
                        completion_status="FAILED",
                        duration_ms=duration,
                    )
                continue
            status, receipt, result, _ = self._run_unit_worker(
                context,
                unit,
                MappingProxyType(dict(outputs)),
                gap_lock,
                record_gaps_inline=True,
            )
            receipts[unit.unit_id] = receipt
            if status == "SUCCEEDED" and result is not None:
                outputs[unit.unit_id] = result
            remaining[step_id] -= 1
            if remaining[step_id] == 0:
                self._finish_step(context, step_id, step_started, receipts, outputs)
        return self.summarize(self.units, receipts, outputs)

    def _execute_parallel(self, context: JobContext, max_workers: int) -> dict[str, Any]:
        outputs: dict[str, Mapping[str, Any]] = {}
        receipts: dict[str, dict[str, Any]] = {}
        deferred_gaps: dict[str, list[Any]] = {}
        step_started: dict[str, datetime] = {}
        gap_lock = threading.Lock()
        all_steps = {unit.step_id for unit in self.units}
        remaining = {
            step: sum(1 for unit in self.units if unit.step_id == step)
            for step in all_steps
        }
        step_limits = {
            step: max(self._unit_workers(context, unit) for unit in self.units if unit.step_id == step)
            for step in all_steps
        }
        active_in_step = {step: 0 for step in all_steps}
        pool_limit = min(max_workers, len(self.units))

        unmet_deps = {unit.unit_id: len(unit.dependencies) for unit in self._ordered_units}
        ready_list: list[str] = [
            unit.unit_id for unit in self._ordered_units if unmet_deps[unit.unit_id] == 0
        ]
        in_flight: dict[Future[tuple[str, dict[str, Any], dict[str, Any] | None, list[Any]]], Unit] = {}

        def _unlock_children(parent_uid: str) -> None:
            added = False
            for child_uid in self._dependents[parent_uid]:
                unmet_deps[child_uid] -= 1
                if unmet_deps[child_uid] == 0:
                    ready_list.append(child_uid)
                    added = True
            if added:
                ready_list.sort(key=lambda uid: self._index_of[uid])

        def _ensure_step_started(step_id: str) -> None:
            if step_id not in step_started:
                step_started[step_id] = datetime.now(timezone.utc)
                context.events.write("STEP_STARTED", unit_id=f"{step_id}.-")

        pool = PublicationThreadPoolExecutor(max_workers=pool_limit, thread_name_prefix="unit-dag")
        try:
            while ready_list or in_flight:
                made_progress = True
                while made_progress and ready_list:
                    made_progress = False
                    next_ready: list[str] = []
                    for idx, uid in enumerate(ready_list):
                        unit = self._by_id[uid]
                        step_id = unit.step_id
                        blocked_by = [
                            dep for dep in unit.dependencies if receipts[dep]["status"] != "SUCCEEDED"
                        ]
                        if blocked_by:
                            _ensure_step_started(step_id)
                            receipts[uid] = self._write_skipped_receipt(context, unit, blocked_by)
                            remaining[step_id] -= 1
                            if remaining[step_id] == 0:
                                duration = max(
                                    0,
                                    int(
                                        (datetime.now(timezone.utc) - step_started[step_id]).total_seconds()
                                        * 1000
                                    ),
                                )
                                context.events.write(
                                    "STEP_FAILED",
                                    unit_id=f"{step_id}.-",
                                    completion_status="FAILED",
                                    duration_ms=duration,
                                )
                            ready_list = next_ready + ready_list[idx + 1:]
                            _unlock_children(uid)
                            made_progress = True
                            break
                        if len(in_flight) < pool_limit and active_in_step[step_id] < step_limits[step_id]:
                            _ensure_step_started(step_id)
                            visible = MappingProxyType(
                                {dep: outputs[dep] for dep in self._ancestors[uid] if dep in outputs}
                            )
                            active_in_step[step_id] += 1
                            fut = pool.submit(
                                self._run_unit_worker,
                                context,
                                unit,
                                visible,
                                gap_lock,
                                record_gaps_inline=False,
                            )
                            in_flight[fut] = unit
                        else:
                            next_ready.append(uid)
                    else:
                        ready_list = next_ready

                if not in_flight:
                    break

                done, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                ordered_done = sorted(done, key=lambda f: self._index_of[in_flight[f].unit_id])
                first_fatal: BaseException | None = None
                for fut in ordered_done:
                    unit = in_flight.pop(fut)
                    step_id = unit.step_id
                    active_in_step[step_id] -= 1
                    try:
                        status, receipt, result, pending_gaps = fut.result()
                    except BaseException as fatal:
                        if first_fatal is None:
                            first_fatal = fatal
                        continue
                    receipts[unit.unit_id] = receipt
                    if status == "SUCCEEDED" and result is not None:
                        outputs[unit.unit_id] = result
                        if pending_gaps:
                            deferred_gaps[unit.unit_id] = pending_gaps
                    remaining[step_id] -= 1
                    if remaining[step_id] == 0:
                        self._finish_step(context, step_id, step_started, receipts, outputs)
                    _unlock_children(unit.unit_id)

                if first_fatal is not None:
                    pool.shutdown(wait=True, cancel_futures=True)
                    raise first_fatal
        except BaseException:
            pool.shutdown(wait=True, cancel_futures=True)
            raise
        else:
            pool.shutdown(wait=True)

        for unit in self._ordered_units:
            for item in deferred_gaps.get(unit.unit_id, ()):
                with gap_lock:
                    context.record_gap(item, unit_id=unit.unit_id)

        return self.summarize(self.units, receipts, outputs)

    @staticmethod
    def summarize(
        units: tuple[Unit, ...],
        receipts: Mapping[str, Mapping[str, Any]],
        outputs: Mapping[str, Mapping[str, Any]],
    ) -> dict[str, Any]:
        declared_ids = [unit.unit_id for unit in units]
        declared_set = set(declared_ids)
        ordered_receipt_ids = [
            *[uid for uid in declared_ids if uid in receipts],
            *[uid for uid in receipts if uid not in declared_set],
        ]
        ordered_receipts = {uid: receipts[uid] for uid in ordered_receipt_ids}
        ordered_output_ids = [
            *[uid for uid in declared_ids if uid in outputs],
            *[uid for uid in outputs if uid not in declared_set],
        ]
        ordered_outputs = {uid: outputs[uid] for uid in ordered_output_ids}

        failed = [
            unit_id
            for unit_id, receipt in ordered_receipts.items()
            if receipt["status"] == "FAILED"
        ]
        skipped = [
            unit_id
            for unit_id, receipt in ordered_receipts.items()
            if receipt["status"] == "SKIPPED"
        ]
        steps: dict[str, str] = {}
        for unit in units:
            step_id = unit.step_id
            if step_id in steps:
                continue
            states = [
                ordered_receipts[item.unit_id]["status"]
                for item in units
                if item.step_id == step_id and item.unit_id in ordered_receipts
            ]
            steps[step_id] = "FAILED" if "FAILED" in states or "SKIPPED" in states else "SUCCEEDED"
        completion = "FAILED" if failed or skipped else "SUCCEEDED"
        dispositions = [
            str(output.get("terminal_status"))
            for output in ordered_outputs.values()
            if output.get("terminal_status") is not None
        ]
        if completion == "SUCCEEDED" and any(
            value not in {"SUCCEEDED", "NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"}
            for value in dispositions
        ):
            completion = "COMPLETED_WITH_GAPS"
        return {
            "schema": UNIT_EXECUTION_SCHEMA,
            "status": completion,
            "steps": steps,
            "units": ordered_receipts,
            "outputs": ordered_outputs,
            "failed_units": failed,
            "skipped_units": skipped,
        }
