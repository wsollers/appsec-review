"""Runs ``peelf-index`` on the linked binaries of a Windows build and publishes what it says about calls through pointers.

``job_program_reachability`` adds that to the program store as binary evidence. Without it the store has only the calls that
CodeQL knows, and the gaps say so. So nothing that goes wrong here stops the review: it is a named gap. Only a fault of the
machine is raised, so that the step runs again.
"""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from collections.abc import Callable, Mapping
from functools import wraps
from pathlib import Path
from typing import Any

from appsec_review.config.linked_binary_index import LinkedBinarySettings, linked_binary_settings
from appsec_review.interchange import GapCode, ProducerStatus
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB, LINKED_BINARY_INDEX_SUMMARY, LINKED_BINARY_RECORDINGS
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_lean_finding_verification.candidates import run_relative_ref
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.resources import Reservation, ResourceAdmission
from appsec_review.storage import canonical_json, file_sha256

from . import container, index_runner
from .selection import OUT_OF_TIME, Binary, Selection, left_out_gaps, select

JOB_ID = "job_linked_binary_index"
JOB_SCHEMA = "appsec-review/linked-binary-index-job/1"
SCHEMA = "appsec-review/linked-binary-index/1"
SUMMARY_FILENAME = "linked-binaries.json"
INDEX, PUBLISH = "index.binaries", "acceptance.publish_handoff"
PRODUCES = (LINKED_BINARY_INDEX_SUMMARY, LINKED_BINARY_RECORDINGS)
CONSUMES = ARTIFACTS_BY_JOB["job_language_build"]
# How a binary can end besides the outcomes of the program in the container.
CONTAINER_FAILED = "container_failed"
# What this side of the container needs from the review's own memory.
_HOST_MB = 1024


def external_input_identity(_target: Path | None, _run_root: Path, _repository_root: Path) -> str:
    """The programs that run in the container."""
    return hashlib.sha256(canonical_json({path.name: file_sha256(path) for path in container.PROGRAMS})).hexdigest()


def _selection(job: JobContext, settings: LinkedBinarySettings) -> Selection:
    try:
        return select(job.run_root, load_accepted_language_build(job.run_root)["receipts"], settings)
    except Exception as exc:
        raise_machine_fault(exc)
        return Selection(windows_build=True, gaps=[
            f"no linked binary was read, because the build's receipts can't be used: {type(exc).__name__}: {exc}"[:400]])


def _index(unit: UnitContext, binary: Binary, settings: LinkedBinarySettings, number: int, memory_mb: int,
           wait_seconds: int) -> dict[str, Any]:
    """The summary's row about one binary."""
    job = unit.job
    row: dict[str, Any] = {
        "path": binary.image.name, "sha256": binary.image.sha256, "size_bytes": binary.image.size,
        "symbols_path": binary.symbols.name, "symbols_sha256": binary.symbols.sha256, "symbols_size_bytes": binary.symbols.size,
        "database": binary.database, "tool_sha256": settings.tool_sha256, "recording": None}
    # A step that runs again finds the folders of its first try.
    folder = unit.unit_root / "binaries" / f"{number:04d}-{uuid.uuid4().hex[:8]}"
    started = time.monotonic()

    def running(name: str) -> None:
        job.events.write("LINKED_BINARY_STARTED", unit_id=unit.unit_id, binary=binary.image.name, container=name)

    resources = job.review_policy.resources
    try:
        with ResourceAdmission(job.metadata_root, resources).reserve(
                Reservation(1, _HOST_MB + resources.staging_memory_mb), events=job.events, action="linked_binary_index.container",
                timeout_seconds=settings.total_timeout_seconds, unit_id=unit.unit_id, scope_id=binary.database):
            result, recording = container.run(
                binary, settings, folder, marks=container.marks_folder(job.metadata_root, settings), unit_id=unit.unit_id,
                memory_mb=memory_mb, wait_seconds=wait_seconds, progress=folder / "progress.log", started=running)
    except Exception as exc:
        raise_machine_fault(exc)
        result, recording = {"outcome": CONTAINER_FAILED, "reason": f"{type(exc).__name__}: {exc}"[:1000]}, None
    row = {**result, **row, "seconds": round(time.monotonic() - started, 1)}
    if recording is not None:
        published = job.output_file(LINKED_BINARY_RECORDINGS, f"{number:04d}-{binary.image.sha256[:16]}.jsonl.gz")
        os.replace(recording, published)
        row["recording"] = published.name
    job.events.write("LINKED_BINARY_FINISHED", unit_id=unit.unit_id, binary=binary.image.name, outcome=row["outcome"],
                     seconds=row["seconds"], index_bytes=row.get("index_bytes"), reason=row["reason"][:300])
    return row


def _gap(row: Mapping[str, Any]) -> str:
    if row["recording"] is None:
        return f"the linked binary {row['path']} was not read ({row['outcome']}): {row['reason']}"[:460]
    if row.get("index_gaps"):
        return f"the index of the linked binary {row['path']} names {row['index_gaps']} places that the tool could not fully read"
    return ""


def _remove_leftovers(unit: UnitContext, settings: LinkedBinarySettings) -> list[str]:
    """The containers of killed workers can hold many GB."""
    events = unit.job.events
    removed, problem = container.remove_leftovers(container.marks_folder(unit.job.metadata_root, settings), settings)
    for name in removed:
        events.write("LINKED_BINARY_LEFTOVER_REMOVED", unit_id=unit.unit_id, container=name)
    if problem:
        events.write("LINKED_BINARY_LEFTOVER_KEPT", unit_id=unit.unit_id, reason=problem[:300])
    return removed


def _run(unit: UnitContext) -> dict[str, Any]:
    job, settings = unit.job, linked_binary_settings(unit.job.config.settings)
    if not settings.enabled:
        return {"enabled": False, "windows_build": False, "binaries": [], "left_out": [], "removed_containers": [], "gaps": []}
    removed = _remove_leftovers(unit, settings)
    found = _selection(job, settings)
    rows: list[dict[str, Any]] = []
    if found.binaries:
        memory_mb = 0
        try:
            memory_mb = container.host_memory_mb(settings)
        except Exception as exc:    # Each container says for itself why it doesn't start.
            raise_machine_fault(exc)
        started, waiting = time.monotonic(), float(settings.memory_wait_seconds)
        for number, binary in enumerate(found.binaries, 1):
            if time.monotonic() - started >= settings.total_timeout_seconds:
                found.left_out.extend((item.image.name, OUT_OF_TIME) for item in found.binaries[number - 1:])
                break
            rows.append(_index(unit, binary, settings, number, memory_mb, int(waiting)))
            waiting = max(0.0, waiting - rows[-1].get("host_memory", {}).get("waited_seconds", 0.0))
    gaps = [*found.gaps, *left_out_gaps(found.left_out), *filter(None, map(_gap, rows))]
    return {"enabled": True, "windows_build": found.windows_build, "binaries": rows,
            "left_out": [{"path": name, "reason": reason} for name, reason in sorted(found.left_out)],
            "removed_containers": removed, "gaps": gaps}


def _status(found: Mapping[str, Any]) -> ProducerStatus:
    if found["gaps"]:
        return ProducerStatus.COMPLETED_WITH_GAPS
    return ProducerStatus.SUCCEEDED if found["binaries"] else ProducerStatus.NOT_APPLICABLE


def _write(job: JobContext, found: Mapping[str, Any]) -> dict[str, Any]:
    status = _status(found)
    path = job.write_json(LINKED_BINARY_INDEX_SUMMARY, SUMMARY_FILENAME, {
        "schema": SCHEMA, "run_id": job.run_id, "status": status.value, **found})
    return {"artifact": run_relative_ref(job.run_root, path), "terminal_status": status.value}


def _publish(unit: UnitContext) -> dict[str, Any]:
    found = unit.output(INDEX)
    facts = {key: found[key] for key in ("enabled", "windows_build", "binaries", "left_out", "removed_containers", "gaps")}
    for text in facts["gaps"]:
        unit.record_gap(text, code=GapCode.PRODUCER_REPORTED_GAP, retryable=False)
    return _write(unit.job, facts)


def _lost(reason: str) -> dict[str, Any]:
    return {"enabled": True, "windows_build": True, "binaries": [], "left_out": [], "removed_containers": [],
            "gaps": [f"no linked binary was read, because the job failed: {reason}"[:460]]}


def _optional(handler: Callable[[UnitContext], dict[str, Any]],
              fallback: Callable[[UnitContext, str], dict[str, Any]]) -> Callable[[UnitContext], dict[str, Any]]:
    """The handler, whose errors become the fallback's result. The runner takes that too when a retried step fails again."""
    def salvage(unit: UnitContext, *, reason: str, gap_record: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return fallback(unit, reason)

    @wraps(handler)
    def guarded(unit: UnitContext) -> dict[str, Any]:
        try:
            return handler(unit)
        except Exception as exc:
            raise_machine_fault(exc)
            return fallback(unit, f"{type(exc).__name__}: {exc}")

    guarded.salvage_degraded = salvage  # type: ignore[attr-defined]
    return guarded


def _lost_publication(unit: UnitContext, reason: str) -> dict[str, Any]:
    found = _lost(reason)
    unit.record_gap(found["gaps"][0], code=GapCode.PRODUCER_REPORTED_GAP, retryable=False)
    return _write(unit.job, found)


def _finalize(job: JobContext, raw: Mapping[str, Any]) -> dict[str, Any]:
    outputs = raw.get("outputs")
    published = outputs.get(PUBLISH) if isinstance(outputs, Mapping) else None
    if not isinstance(published, Mapping) or "artifact" not in published:
        published = _write(job, _lost("it ended without a summary"))
    terminal = published["terminal_status"]
    if raw.get("status") == ProducerStatus.COMPLETED_WITH_GAPS.value:
        terminal = ProducerStatus.COMPLETED_WITH_GAPS.value
    return {**raw, "schema": JOB_SCHEMA, "artifact": published["artifact"], "status": terminal, "terminal_status": terminal}


def build_job() -> Job:
    units = (Unit(INDEX, _optional(_run, lambda _unit, reason: _lost(reason))),
             Unit(PUBLISH, _optional(_publish, _lost_publication), dependencies=(INDEX,)))
    return Job(
        job_id=JOB_ID, name="linked_binary_index", handler=UnitExecutor(units, workers=1).execute, produces=PRODUCES,
        consumes=CONSUMES, dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.ACCEPTED_EVIDENCE, strict_gaps=True,
        schema_identity=JOB_SCHEMA, units=units, result_transform=_finalize, external_input_identity=external_input_identity)
