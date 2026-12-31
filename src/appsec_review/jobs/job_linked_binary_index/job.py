"""Runs ``peelf-index`` on the linked binaries of a Windows build and publishes what it says about calls through pointers.

``job_program_reachability`` adds that to the program store as binary evidence. Without it the store has only the calls that
CodeQL knows, and the gaps say so. So nothing that goes wrong here stops the review: it is a named gap. Only a fault of the
machine is raised, when the other binaries are read, so that the step runs again. It then reads only what is missing.
"""

from __future__ import annotations

import hashlib
import json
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
from appsec_review.machine_faults import raise_machine_fault, shows_machine_fault
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.resources import Reservation, ResourceAdmission
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.atomic import atomic_json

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
MACHINE_FAULT = "machine_fault"
# What the step has so far, in its own folder. A second try of the step goes on from there.
_PROGRESS = "progress.json"
_NOT_REACHED = "the job failed before it was read"
_ENDED_BY_TOTAL = "total_timeout_seconds was over before it was finished"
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


def _facts(binary: Binary, settings: LinkedBinarySettings) -> dict[str, Any]:
    return {
        "path": binary.image.name, "sha256": binary.image.sha256, "size_bytes": binary.image.size,
        "symbols_path": binary.symbols.name, "symbols_sha256": binary.symbols.sha256, "symbols_size_bytes": binary.symbols.size,
        "database": binary.database, "tool_sha256": settings.tool_sha256}


def _progress(unit: UnitContext) -> dict[str, Any]:
    """What an earlier try of this step had: finished rows by their number, and the rest of its result. Empty at the first try."""
    try:
        found = json.loads((unit.unit_root / _PROGRESS).read_bytes())
    except FileNotFoundError:
        return {}
    rows = {}
    for number, row in found["rows"].items():
        name = row["recording"]
        if name is None or _same_file(unit.job.output_file(LINKED_BINARY_RECORDINGS, name), row["recording_sha256"]):
            rows[int(number)] = row
    return {**found, "rows": rows}


def _same_file(path: Path, sha256: str) -> bool:
    return path.is_file() and file_sha256(path) == sha256


def _failed(exc: Exception, outcome: str) -> dict[str, Any]:
    return {"outcome": outcome, "reason": f"{type(exc).__name__}: {exc}"[:1000]}


def _index(unit: UnitContext, binary: Binary, settings: LinkedBinarySettings, number: int, memory_mb: int,
           wait_seconds: int, seconds_left: float) -> tuple[dict[str, Any], Exception | None]:
    """The summary's row about one binary, and the fault of the machine that stopped it."""
    job = unit.job
    # A step that runs again finds the folders of its first try.
    folder = unit.unit_root / "binaries" / f"{number:04d}-{uuid.uuid4().hex[:8]}"
    started = time.monotonic()

    def running(name: str) -> None:
        job.events.write("LINKED_BINARY_STARTED", unit_id=unit.unit_id, binary=binary.image.name, container=name)

    resources = job.review_policy.resources
    name, fault = f"{number:04d}-{binary.image.sha256[:16]}.jsonl.gz", None
    try:
        with ResourceAdmission(job.metadata_root, resources).reserve(
                Reservation(1, _HOST_MB + resources.staging_memory_mb), events=job.events, action="linked_binary_index.container",
                timeout_seconds=max(1, int(seconds_left)), unit_id=unit.unit_id, scope_id=binary.database):
            result, recording = container.run(
                binary, settings, folder, marks=container.marks_folder(job.metadata_root, settings), unit_id=unit.unit_id,
                memory_mb=memory_mb, wait_seconds=wait_seconds,
                seconds_left=seconds_left - (time.monotonic() - started), progress=folder / "progress.log", started=running)
        if recording is not None:
            os.replace(recording, job.output_file(LINKED_BINARY_RECORDINGS, name))
    except Exception as exc:
        recording, fault = None, exc if shows_machine_fault(exc) else None
        result = _failed(exc, MACHINE_FAULT if fault else CONTAINER_FAILED)
        if fault is None and time.monotonic() - started >= seconds_left:
            result = {"outcome": index_runner.TOO_LITTLE_TIME, "reason": f"{_ENDED_BY_TOTAL}: {result['reason']}"[:1000]}
    row = {**result, **_facts(binary, settings), "seconds": round(time.monotonic() - started, 1),
           "recording": name if recording else None}
    job.events.write("LINKED_BINARY_FINISHED", unit_id=unit.unit_id, binary=binary.image.name, outcome=row["outcome"],
                     seconds=row["seconds"], index_bytes=row.get("index_bytes"), reason=row["reason"][:300])
    return row, fault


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
    earlier = _progress(unit)
    removed = [*earlier.get("removed_containers", []), *_remove_leftovers(unit, settings)]
    found = _selection(job, settings)
    rows = {number: row for number, binary in enumerate(found.binaries, 1) if (row := earlier.get("rows", {}).get(number))
            and row["outcome"] != MACHINE_FAULT and _facts(binary, settings).items() <= row.items()}
    started, fault = time.monotonic() - earlier.get("seconds", 0.0), None

    def save() -> None:
        atomic_json(unit.unit_root / _PROGRESS, {
            "rows": rows, "names": [binary.image.name for binary in found.binaries], "left_out": found.left_out, "gaps": found.gaps,
            "windows_build": found.windows_build, "removed_containers": removed, "seconds": time.monotonic() - started})

    save()
    if len(rows) < len(found.binaries):
        memory_mb = 0
        try:
            memory_mb = container.host_memory_mb(settings)
        except Exception as exc:    # Each container says for itself why it doesn't start.
            raise_machine_fault(exc)
        for number, binary in enumerate(found.binaries, 1):
            if number in rows:
                continue
            if (left := settings.total_timeout_seconds - (time.monotonic() - started)) <= 0:
                found.left_out.append((binary.image.name, OUT_OF_TIME))
                continue
            waited = sum(row.get("host_memory", {}).get("waited_seconds", 0.0) for row in rows.values())
            rows[number], failed = _index(unit, binary, settings, number, memory_mb,
                                          max(0, int(settings.memory_wait_seconds - waited)), left)
            fault = fault or failed
            save()
    if fault is not None:
        raise_machine_fault(fault)
    return _result(found, rows, removed)


def _result(found: Selection, rows: Mapping[int, dict[str, Any]], removed: list[str], *more: str) -> dict[str, Any]:
    ordered = [row for _, row in sorted(rows.items())]
    return {"enabled": True, "windows_build": found.windows_build, "binaries": ordered,
            "left_out": [{"path": name, "reason": reason} for name, reason in sorted(found.left_out)], "removed_containers": removed,
            "gaps": [*more, *found.gaps, *left_out_gaps(found.left_out), *filter(None, map(_gap, ordered))]}


def _salvaged(unit: UnitContext, reason: str) -> dict[str, Any]:
    """What the job has when it fails: the binaries that it finished, and the name of each other one."""
    try:
        earlier = _progress(unit)
    except Exception as exc:
        earlier, reason = {}, f"{reason}; what it had can't be read: {type(exc).__name__}: {exc}"
    if not earlier:
        return _lost(reason)
    rows = earlier["rows"]
    left_out = [(name, why) for name, why in earlier["left_out"]]
    left_out += [(name, _NOT_REACHED) for number, name in enumerate(earlier["names"], 1) if number not in rows]
    return _result(Selection(windows_build=earlier["windows_build"], left_out=left_out, gaps=earlier["gaps"]), rows,
                   earlier["removed_containers"], f"the job ended before it had read every linked binary: {reason}"[:460])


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
    units = (Unit(INDEX, _optional(_run, _salvaged)),
             Unit(PUBLISH, _optional(_publish, _lost_publication), dependencies=(INDEX,)))
    return Job(
        job_id=JOB_ID, name="linked_binary_index", handler=UnitExecutor(units, workers=1).execute, produces=PRODUCES,
        consumes=CONSUMES, dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.ACCEPTED_EVIDENCE, strict_gaps=True,
        schema_identity=JOB_SCHEMA, units=units, result_transform=_finalize, external_input_identity=external_input_identity)
