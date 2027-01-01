"""Makes the index of input routes for each program store of the run, which the reviewers query.

``appsec_review.reachability.input_routes`` is the analysis. A reviewer finds the index and its store by this job's summary. A
database without an index is a named gap that the lookups pass on; the review goes on without it. Only a fault of the machine is
raised, so that the step runs again.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
from typing import Any

from appsec_review.interchange import GapCode, ProducerStatus
from appsec_review.jobs.artifacts import (
    CODEQL_PLAN_AND_SUMMARY, INPUT_ROUTE_INDEXES, INPUT_ROUTE_SUMMARY, PROGRAM_REACHABILITY_SUMMARY,
)
from appsec_review.jobs.job_lean_finding_verification.candidates import run_relative_ref
from appsec_review.jobs.job_program_reachability.build import FAULT
from appsec_review.machine_faults import MachineFault, shows_machine_fault
from appsec_review.reachability.input_routes import FORMAT
from appsec_review.reachability.published import cpp_databases, published_stores
from appsec_review.reachability.store import CORE_VERSION
from appsec_review.reachability.sweep import RULES
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.resources import Reservation, ResourceAdmission
from appsec_review.storage import canonical_json, file_sha256

from . import build

JOB_ID = "job_input_route_index"
JOB_SCHEMA = "appsec-review/input-route-index-job/1"
SCHEMA = "appsec-review/input-route-index/1"
SUMMARY_FILENAME = "input-routes.json"
INDEX, PUBLISH = "index.stores", "acceptance.publish_handoff"
PRODUCES = (INPUT_ROUTE_SUMMARY, INPUT_ROUTE_INDEXES)
CONSUMES = (CODEQL_PLAN_AND_SUMMARY, PROGRAM_REACHABILITY_SUMMARY)
_FAILURES = (ValueError, OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError)


@dataclass(frozen=True, slots=True)
class Settings:
    enabled: bool
    build_memory_mb: int
    build_timeout_seconds: int


def validated(settings: Mapping[str, Any]) -> Settings:
    where, names = f"jobs.{JOB_ID}.settings", set(Settings.__dataclass_fields__)
    if set(settings) != names:
        raise ValueError(f"{where} needs exactly these keys: {', '.join(sorted(names))}")
    if type(settings["enabled"]) is not bool:
        raise ValueError(f"{where}.enabled must be a boolean")
    for key in sorted(names - {"enabled"}):
        if type(settings[key]) is not int or settings[key] < 1:
            raise ValueError(f"{where}.{key} must be a positive integer")
    return Settings(**settings)


def external_input_identity(_target: Path | None, _run_root: Path, _repository_root: Path) -> str:
    """The code that makes the index, so that a run doesn't keep one that a newer version can't read."""
    return hashlib.sha256(canonical_json([FORMAT, CORE_VERSION, RULES])).hexdigest()


def _make(unit: UnitContext, settings: Settings, store: Path, row: Mapping[str, str], scope_id: str) -> dict[str, Any]:
    """The summary's row about one store. One of ``_FAILURES``: there is none, and why."""
    job, work = unit.job, unit.unit_root / "work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    memory = min(settings.build_memory_mb, job.review_policy.resources.memory_mb)
    output, request = work / "index", work / "request.json"
    request.write_text(json.dumps({"store": str(store), "output": str(output), "memory_mb": memory}), encoding="utf-8")
    try:
        with ResourceAdmission(job.metadata_root, job.review_policy.resources).reserve(
                Reservation(1, memory), events=job.events, action="input_route_index.build",
                timeout_seconds=settings.build_timeout_seconds, unit_id=unit.unit_id, scope_id=scope_id):
            try:
                done = subprocess.run([sys.executable, "-m", build.__name__, str(request)], capture_output=True, text=True,
                                      errors="replace", check=False, timeout=settings.build_timeout_seconds)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f"it took longer than {settings.build_timeout_seconds} s (build_timeout_seconds)") from exc
        if done.returncode != 0:
            kind = MachineFault if done.returncode in (FAULT, -signal.SIGKILL) else RuntimeError
            raise kind(done.stderr.strip()[-600:] or f"exit code {done.returncode}")
        found = json.loads((work / "result.json").read_text(encoding="utf-8"))
        name = f"{row['database_identity'][:16]}-{row['program_sha256'][:16]}.routes"
        published = job.output_file(INPUT_ROUTE_INDEXES, name)
        os.replace(output, published)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    seconds = found.pop("seconds")
    job.events.write("INPUT_ROUTES_INDEXED", unit_id=unit.unit_id, scope_id=scope_id, build=row["build"], seconds=seconds,
                     functions=found["functions"], entries=found["entries"], functions_with_route=found["functions_with_route"])
    return {"build": row["build"], "scope_id": scope_id, "database_identity": row["database_identity"],
            "index": {"file": name, "sha256": file_sha256(published), "size_bytes": published.stat().st_size},
            # The runs and the metadata folder can be mounted elsewhere, but always together.
            "store": {"path": Path(os.path.relpath(store.resolve(), job.run_root.resolve())).as_posix(), "sha256": row["sha256"],
                      "program_sha256": row["program_sha256"]},
            **{key: found[key] for key in ("functions", "entries", "entries_by_arrival", "functions_with_route",
                                           "functions_with_route_from_arrival", "complete", "input_facts_missing")}}


def _index(unit: UnitContext) -> dict[str, Any]:
    job, settings = unit.job, validated(unit.job.config.settings)
    if not settings.enabled:
        return {"enabled": False, "builds": [], "gaps": [], "warnings": []}
    stores = published_stores(job.run_root, job.metadata_root)
    scopes = cpp_databases(job.run_root)[0]
    builds, gaps = [], list(stores.gaps)
    for store, row in zip(stores.paths, stores.rows, strict=True):
        scope_id = scopes[row["database_identity"]]
        try:
            builds.append(_make(unit, settings, store, row, scope_id))
        except _FAILURES as exc:        # also when no room came free for it in time
            job.events.write("INPUT_ROUTES_FAILED", unit_id=unit.unit_id, scope_id=scope_id, build=row["build"],
                             error=f"{type(exc).__name__}: {exc}"[:2000])
            if shows_machine_fault(exc):
                raise
            gaps.append(f"input routes: there is no index for the build {row['build']} of {scope_id}: {exc}")
    return {"enabled": True, "builds": builds, "gaps": gaps, "warnings": list(stores.warnings)}


def _publish(unit: UnitContext) -> dict[str, Any]:
    job, found = unit.job, unit.output(INDEX)
    for gap in found["gaps"]:
        unit.record_gap(gap, code=GapCode.OUTPUT_MISSING)
    for warning in found["warnings"]:
        unit.record_gap(warning, code=GapCode.PRODUCER_REPORTED_GAP)
    status = (ProducerStatus.COMPLETED_WITH_GAPS if found["gaps"] or found["warnings"] else
              ProducerStatus.SUCCEEDED if found["builds"] else ProducerStatus.NOT_APPLICABLE)
    path = job.write_json(INPUT_ROUTE_SUMMARY, SUMMARY_FILENAME, {
        "schema": SCHEMA, "run_id": job.run_id, "status": status.value, **found})
    return {"schema": JOB_SCHEMA, "artifact": run_relative_ref(job.run_root, path), "terminal_status": status.value}


def _finalize(_job: JobContext, raw: Mapping[str, Any]) -> dict[str, Any]:
    published = raw["outputs"][PUBLISH]
    terminal = published["terminal_status"]
    return {**raw, "schema": JOB_SCHEMA, "artifact": published["artifact"], "status": terminal, "terminal_status": terminal}


def build_job() -> Job:
    units = (Unit(INDEX, _index), Unit(PUBLISH, _publish, dependencies=(INDEX,)))
    return Job(
        job_id=JOB_ID, name="input_route_index", handler=UnitExecutor(units, workers=1).execute, produces=PRODUCES,
        consumes=CONSUMES, dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.NONE, strict_gaps=True,
        stop_on_fault=True,
        schema_identity=JOB_SCHEMA, units=units, result_transform=_finalize,
        external_input_identity=external_input_identity)
