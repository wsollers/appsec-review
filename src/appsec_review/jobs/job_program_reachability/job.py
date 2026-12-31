"""Builds the program store of each finished C++ CodeQL database, which the vetting of issues reads.

The analysis is ``appsec_review.reachability``; this job runs its CodeQL pack on a copy of the database and publishes the
store for the database's identity. If it can't, the job fails, and ``job_inference_security_review`` and what follows it don't
start. ``job_independent_review_club`` doesn't wait for this job.

If ``job_linked_binary_index`` read linked binaries of the build, a second store with what they say about calls takes the place of
the first. If that fails, the first is published and a gap says so.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
import errno
import hashlib
from itertools import zip_longest
import json
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
from typing import Any

from appsec_review.config.accepted_empty_tables import accepted_empty_tables, clean_full_builds
from appsec_review.config.declared_entry_points import DeclaredEntryPoint
from appsec_review.interchange import GapCode, ProducerStatus
from appsec_review.jobs.artifacts import (
    ARTIFACTS_BY_JOB, CODEQL_DATABASE, CODEQL_GRAPH_EXPORT, CODEQL_PLAN_AND_SUMMARY, LINKED_BINARY_INDEX_SUMMARY,
    LINKED_BINARY_RECORDINGS, PROGRAM_REACHABILITY_SUMMARY,
)
from appsec_review.jobs.job_evidence_collection.job import load_target_catalog
from appsec_review.jobs.job_lean_finding_verification.candidates import run_relative_ref
from appsec_review.machine_faults import MachineFault, shows_machine_fault
from appsec_review.reachability.declared import described
from appsec_review.reachability.identity import BinaryEvidence, binary_evidence, builder_identity, converter_identity, producer
from appsec_review.reachability.pack import FOLDER as PACK_FOLDER, Pack, read_pack
from appsec_review.reachability.published import (
    FOLDER as STORES, SUMMARY_FILENAME, cpp_databases, database_lock, matching_stores, publish_stores,
)
from appsec_review.reachability.store import FORMAT
from appsec_review.reachability.tables import FOUND_IN_LARGE, KEY_VERSION
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs, sanitize_instance_slug
from appsec_review.runtime import execution_safety
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.resources import Reservation, ResourceAdmission
from appsec_review.runtime.selection import missing_producer_reason, producer_is_enabled
from appsec_review.storage import canonical_json

from . import add_evidence, build
from .container import Database, codeql_settings, open_database
from .linked_binaries import LinkedBinaries, linked_binaries
from .pack_runner import LEAST_MB
from .queries import Limits, Outcome, Page, ResultCache, run_pack

JOB_ID = "job_program_reachability"
JOB_SCHEMA = "appsec-review/program-reachability-job/1"
SCHEMA = "appsec-review/program-reachability/1"
DATABASE_FILENAME = "database.json"
ANALYSE, PUBLISH = "analyse.databases", "acceptance.publish_handoff"
PRODUCES = (PROGRAM_REACHABILITY_SUMMARY,)
CONSUMES = (*ARTIFACTS_BY_JOB["job_target_catalog"], *ARTIFACTS_BY_JOB["job_language_build"],
            CODEQL_DATABASE, CODEQL_PLAN_AND_SUMMARY, CODEQL_GRAPH_EXPORT,
            LINKED_BINARY_INDEX_SUMMARY, LINKED_BINARY_RECORDINGS)
_MIB = 1024 * 1024
_KEPT = ", which can be right; the gap of the review's gate and docs/operations/job_program_reachability.md say what to do"
_FAILURES = (ValueError, OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError)


@dataclass(frozen=True, slots=True)
class Settings:
    enabled: bool
    attempts: int
    max_memory_mb: int
    query_timeout_seconds: int
    query_total_timeout_seconds: int
    memory_wait_seconds: int
    build_memory_mb: int
    build_timeout_seconds: int
    free_disk_mb: int
    database_growth_mb: int
    wait_timeout_seconds: int
    accepted_empty_tables: tuple[str, ...]
    clean_full_builds: tuple[str, ...]

    def accepted_empty(self, identity: str) -> tuple[str, ...]:
        """The tables of this database that may be empty."""
        return tuple(entry.partition(":")[2] for entry in self.accepted_empty_tables if entry.partition(":")[0] == identity)


def validated(settings: Mapping[str, Any]) -> Settings:
    where = f"jobs.{JOB_ID}.settings"
    names = set(Settings.__dataclass_fields__)
    settings = {"clean_full_builds": [], **settings}    # which older runs don't have
    if set(settings) != names:
        raise ValueError(f"{where} needs exactly these keys: {', '.join(sorted(names))}")
    if type(settings["enabled"]) is not bool:
        raise ValueError(f"{where}.enabled must be a boolean")
    for key in sorted(names - {"enabled", "accepted_empty_tables", "clean_full_builds"}):
        if type(settings[key]) is not int or settings[key] < 1:
            raise ValueError(f"{where}.{key} must be a positive integer")
    return Settings(**{**settings, "accepted_empty_tables": accepted_empty_tables(settings["accepted_empty_tables"]),
                       "clean_full_builds": clean_full_builds(settings["clean_full_builds"])})


def external_input_identity(_target: Path | None, run_root: Path, repository_root: Path) -> str:
    """The pack, the code that builds stores, and the binary evidence of the run's own C++ databases."""
    try:
        resolved = json.loads((Path(run_root) / "data/configuration/resolved.json").read_text(encoding="utf-8"))
        folder = Path((resolved.get("runtime") or {}).get("metadata_dir") or "runs/metadata")
    except (OSError, ValueError):
        folder = Path("runs/metadata")
    metadata_root = folder if folder.is_absolute() else Path(repository_root) / folder
    evidence: dict[str, Any] = {}
    for identity in cpp_databases(Path(run_root))[0]:
        try:
            evidence[identity] = binary_evidence(metadata_root, identity).identity()
        except (OSError, ValueError) as exc:
            evidence[identity] = str(exc)       # The job itself reports it.
    found = {"pack": read_pack(Path(repository_root) / PACK_FOLDER).sha256, "builder": builder_identity(),
             "format": FORMAT, "keys": KEY_VERSION, "evidence": evidence}
    try:
        if resolve_artifact_inputs(Path(run_root), LINKED_BINARY_RECORDINGS):
            found["converter"] = converter_identity()
    except FileNotFoundError:
        pass
    return hashlib.sha256(canonical_json(found)).hexdigest()


def _size(folder: Path) -> int:
    return sum(path.lstat().st_size for path in folder.rglob("*"))


def _require_disk(places: tuple[Path, ...], database_bytes: int, settings: Settings) -> None:
    """The working copy, the results and the store take about twice the database's size."""
    needed = settings.free_disk_mb + 2 * database_bytes // _MIB
    for place in places:
        if (free := shutil.disk_usage(place).free // _MIB) < needed:
            raise ValueError(f"{place} has {free} MB of free disk space, but {needed} MB are needed: free_disk_mb = "
                             f"{settings.free_disk_mb}, and twice the {database_bytes // _MIB} MB of the database")


def _limits(job: JobContext, settings: Settings, database: Database) -> Limits:
    host = database.most_memory_mb(job.review_policy.resources)
    if host < settings.max_memory_mb:
        job.events.write("PROGRAM_MEMORY_LIMITED", max_memory_mb=settings.max_memory_mb, used_mb=host, reason=(
            "memory_mb in [review_policy.resources] leaves" if not database.windows else
            "the memory of the Windows container host leaves" if database.host_memory_mb else
            "the memory of the Windows container host isn't known, which leaves")
            + " no more for a query; one that needs more is run in parts, or fails")
    ceiling = min(settings.max_memory_mb, host)
    return Limits(min(database.settings.ram_mb, ceiling), ceiling, settings.attempts, settings.query_timeout_seconds,
                  settings.query_total_timeout_seconds)


def _build_store(unit: UnitContext, settings: Settings, database: Database, identity: str, outcomes: Mapping[str, Outcome],
                 declared: tuple[DeclaredEntryPoint, ...], evidence: BinaryEvidence, work: Path) -> tuple[Path, dict[str, Any]]:
    job = unit.job
    folder = work / "store"
    results = folder / "results"
    results.mkdir(parents=True)
    for outcome in outcomes.values():
        found = outcome.folder or outcome.partial
        if found is None:       # The store says why it lacks the result.
            (results / f"{outcome.query.name}.json").write_text(
                json.dumps({"exit_code": 1, "reason": outcome.reason}), encoding="utf-8")
        for path in sorted(found.iterdir()) if found else ():
            (results / path.name).symlink_to(path.resolve())
    if job.target_root is None:
        raise ValueError("the run has no source to compare the database with")
    files = [row["path"] for row in load_target_catalog(job.run_root, intake_target_root=False).files]
    # As JSON: a path may have any character that ends a line.
    (folder / "source-files.json").write_text(json.dumps(files), encoding="utf-8")
    if (compiled := database.compiled_files()) is not None:
        (folder / "compiled-files.json").write_text(json.dumps(compiled), encoding="utf-8")
    archive = database.folder / "src.zip"
    memory = min(settings.build_memory_mb, job.review_policy.resources.memory_mb)
    request = folder / "request.json"
    request.write_text(json.dumps({
        "folder": str(folder), "results": str(results), "source_files": str(folder / "source-files.json"),
        "source_archive": str(archive) if archive.is_file() else None,
        "compile_list": str(folder / "compiled-files.json") if compiled is not None else None,
        "database_identity": identity, "source_root": str(job.target_root), "windows_paths": database.windows_paths,
        "build": database.scope.scope_id, "declared": [asdict(entry) for entry in declared],
        "evidence": [str(path) for path in evidence.files], "binaries": list(evidence.binaries), "memory_mb": memory,
        "accepted_empty": settings.accepted_empty(identity),
        # The list of a build that the run made itself needs no check.
        "build_check": {"debug_symbols": database.debug_symbols(), "source_prefix": database.source_prefix,
                        "declared": identity in settings.clean_full_builds} if database.scope.mode == "imported" else None,
    }), encoding="utf-8")
    seconds = _process(unit, settings, database.scope.scope_id, build.__name__, request, memory)
    job.events.write("PROGRAM_STORE_BUILT", unit_id=unit.unit_id, scope_id=database.scope.scope_id, seconds=seconds)
    return folder / "program.sqlite", json.loads((folder / "result.json").read_text(encoding="utf-8"))


def _process(unit: UnitContext, settings: Settings, scope_id: str, module: str, request: Path, memory_mb: int) -> float:
    """Runs ``module`` with the request in a process of its own, and returns the seconds that it took."""
    job = unit.job
    with ResourceAdmission(job.metadata_root, job.review_policy.resources).reserve(
            Reservation(1, memory_mb), events=job.events, action="program_reachability.build",
            timeout_seconds=settings.build_timeout_seconds, unit_id=unit.unit_id, scope_id=scope_id):
        started = time.monotonic()
        try:
            done = subprocess.run([sys.executable, "-m", module, str(request)], capture_output=True, text=True, errors="replace",
                                  check=False, timeout=settings.build_timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"building the store took longer than {settings.build_timeout_seconds} s "
                               "(build_timeout_seconds)") from exc
    if done.returncode != 0:
        kind = MachineFault if done.returncode in (build.FAULT, -signal.SIGKILL) else RuntimeError
        raise kind(f"the store could not be built: {done.stderr.strip()[-600:] or f'exit code {done.returncode}'}")
    return round(time.monotonic() - started, 1)


def _with_linked_binaries(unit: UnitContext, settings: Settings, scope_id: str, linked: LinkedBinaries, store: Path,
                          built: dict[str, Any]) -> tuple[Path, dict[str, Any], LinkedBinaries]:
    """The store with what the recordings say, or the one that is there already if that can't be done. A fault of this machine
    gets a second try and then is a gap as well: the store without these facts leaves more open, not less."""
    job, folder = unit.job, store.parent
    if not linked.recordings:
        return store, built, linked
    request = folder / "evidence-request.json"
    for last in (False, True):
        try:
            needed = settings.free_disk_mb + 2 * store.stat().st_size // _MIB
            if (free := shutil.disk_usage(folder).free // _MIB) < needed:
                raise OSError(errno.ENOSPC, f"{free} MB of disk space are free, but a second store needs {needed} MB")
            asked = json.loads((folder / "request.json").read_text(encoding="utf-8"))
            request.write_text(json.dumps({**asked, "recordings": [
                {"path": str(item.path), "binary_sha256": item.binary_sha256} for item in linked.recordings]}), encoding="utf-8")
            seconds = _process(unit, settings, scope_id, add_evidence.__name__, request, asked["memory_mb"])
            found = json.loads((folder / add_evidence.RESULT).read_text(encoding="utf-8"))
            break
        except _FAILURES as exc:
            shutil.rmtree(folder / add_evidence.FOLDER, ignore_errors=True)
            fault = shows_machine_fault(exc)
            job.events.write("PROGRAM_EVIDENCE_FAILED", unit_id=unit.unit_id, scope_id=scope_id, again=fault and not last,
                             error=f"{type(exc).__name__}: {exc}"[:2000])
            if last or not fault:
                return store, built, linked.without({item.binary_sha256: str(exc) for item in linked.recordings},
                                                    retry=fault or isinstance(exc, TimeoutError))
    linked = linked.without(found["failed"])
    job.events.write("PROGRAM_EVIDENCE_ADDED", unit_id=unit.unit_id, scope_id=scope_id, seconds=seconds,
                     binaries=[item.binary for item in linked.recordings], failed=len(found["failed"]))
    if not linked.recordings:
        return store, built, linked
    warnings = [text for text in built["warnings"] if text not in built["store_warnings"]]
    return folder / add_evidence.FOLDER / add_evidence.STORE, {
        **built, "warnings": [*warnings, *found["warnings"]], "declared_problems": found["declared_problems"],
        "linked": found["summaries"]}, linked


def _document(identity: str, scope_id: str, manifest: Mapping[str, Any], *, reused: bool, evidence: BinaryEvidence,
              linked: LinkedBinaries, outcomes: Mapping[str, Outcome], memory_unknown: str = "") -> dict[str, Any]:
    made_from = manifest["producer"]
    missing = made_from["missing"]
    empty = {name for name in missing if outcomes[name].folder}
    gaps = [f"the query {name} has an empty result{_KEPT if name in FOUND_IN_LARGE else ''}" if name in empty else
            f"the query {name} {'is incomplete' if outcomes[name].partial else 'has no result'}: {outcomes[name].reason}"
            for name in missing]
    gaps += made_from["warnings"]
    if memory_unknown:
        gaps.append(f"the free memory of the Windows container host isn't known, so each query got only {LEAST_MB} MB or less: "
                    f"{memory_unknown}")
    if not evidence.files and not linked.recordings:
        gaps.append("no binary evidence: what the linked binaries say about calls isn't used")
    # A result that is kept isn't asked for again, so a restart has nothing to do for it.
    retry = [name not in empty or name not in FOUND_IN_LARGE for name in missing]
    if unused := linked.gaps():
        retry += [False] * (len(gaps) - len(retry)) + [linked.retry] * len(unused)
        gaps += unused
    # What the converter counted for each binary, by its SHA-256.
    of_binaries = {"linked_binaries": [{"path": item.binary, "sha256": item.binary_sha256, "recording_sha256": item.sha256,
                                        "summary": (made_from.get("linked") or {}).get(item.binary_sha256)}
                                       for item in linked.recordings]} if linked.recordings else {}
    return {"schema": SCHEMA, "database_identity": identity, "scope_id": scope_id, "reused": reused,
            "stores": manifest["stores"], "retry": retry,
            "producer": {key: value for key, value in made_from.items() if key not in ("warnings", "rows", "linked")},
            "evidence_files": len(evidence.files), **of_binaries, "rows": made_from.get("rows"),
            "queries": [{"query": name, "finished": name not in missing, "reused": outcome.reused,
                         "seconds": outcome.seconds, "attempts": outcome.attempts, "parts": outcome.parts, "reason": outcome.reason}
                        for name, outcome in outcomes.items()],
            "gaps": [f"reachability of {scope_id}: {gap}" for gap in gaps]}


def _database(unit: UnitContext, settings: Settings, pack: Pack, identity: str, scope_id: str) -> dict[str, Any]:
    job = unit.job
    declared = tuple(job.config.declared_entry_points.entries) if job.config.declared_entry_points else ()
    evidence = binary_evidence(job.metadata_root, identity)
    codeql, _raw = codeql_settings(job.run_root)
    index = LINKED_BINARY_INDEX_SUMMARY.job
    linked = linked_binaries(job.run_root, scope_id, evidence,
                             missing=missing_producer_reason(job, index) if producer_is_enabled(job, index) else "")

    def made_with(linked: LinkedBinaries) -> dict[str, Any]:
        return producer(pack_sha256=pack.sha256, release=f"{codeql.version} {codeql.commit}",
                        source_fingerprint=job.source_fingerprint, declared=declared, evidence=evidence,
                        accepted_empty=settings.accepted_empty(identity), linked=linked.identity(),
                        clean_full_build=identity in settings.clean_full_builds)
    try:
        manifest, _paths = matching_stores(job.metadata_root / STORES / identity, identity, made_with(linked))
        job.events.write("PROGRAM_STORE_REUSED", unit_id=unit.unit_id, scope_id=scope_id, database_identity=identity)
        return _document(identity, scope_id, manifest, reused=True, evidence=evidence, linked=linked, outcomes={})
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        job.events.write("PROGRAM_STORE_NEEDED", unit_id=unit.unit_id, scope_id=scope_id, database_identity=identity,
                         reason="none is published" if isinstance(exc, FileNotFoundError) else str(exc)[:300])
    work = unit.unit_root / "work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    try:
        database = open_database(unit, scope_id)
        _require_disk((work, job.metadata_root), _size(database.folder), settings)
        cache = ResultCache(job.metadata_root, identity, database.release)

        def execute(queries: Any, page: Page, ram_mb: int, seconds: int, output: Path) -> str:
            return database.execute(pack, queries, page, scratch=work, threads=min(codeql.threads, job.review_policy.resources.cpu),
                                    ram_mb=ram_mb, query_seconds=seconds,
                                    growth_mb=settings.database_growth_mb, free_disk_mb=settings.free_disk_mb // 2,
                                    memory_wait_seconds=settings.memory_wait_seconds, output=output)

        def event(name: str, **fields: Any) -> None:
            job.events.write(name, unit_id=unit.unit_id, scope_id=scope_id, **fields)

        outcomes = run_pack(pack, cache, execute, _limits(job, settings, database), work, event)
        if required := [outcome for outcome in outcomes.values() if outcome.folder is None and outcome.query.required]:
            raise RuntimeError("; ".join(f"the query {outcome.query.name} failed {outcome.attempts} times: {outcome.reason}"
                                         for outcome in required))
        store, built = _build_store(unit, settings, database, identity, outcomes, declared, evidence, work)
        store, built, linked = _with_linked_binaries(unit, settings, scope_id, linked, store, built)
        manifest = publish_stores([store], database_identity=identity, metadata_root=job.metadata_root, producer={
            **made_with(linked), "missing": built["missing"], "accepted_empty": built["accepted_empty"], "rows": built["rows"],
            "whole_build": built["whole_build"], **({"linked": built["linked"]} if "linked" in built else {}),
            "warnings": [*built["warnings"], *map(described, built["declared_problems"])]})
        cache.remove_superseded(pack)
        for name in built["missing"]:
            # Every program has rows in these tables, so the result can't be right and a restart runs the query again. The result
            # of the others can be right. It is kept, so that a declaration or an accepted table needs only a new store.
            if outcomes[name].folder and name not in FOUND_IN_LARGE:
                cache.remove(outcomes[name].query)
        return _document(identity, scope_id, manifest, reused=False, evidence=evidence, linked=linked, outcomes=outcomes,
                         memory_unknown=database.memory_unknown)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _waiting(unit: UnitContext, scope_id: str, limit: int) -> Callable[[float], None]:
    """Stops waiting when the run is stopped, and says every ten minutes what it waits for."""
    said = -600.0

    def waiting(seconds: float) -> None:
        nonlocal said
        execution_safety.check_running()
        if seconds - said >= 600:
            said = seconds
            unit.job.events.write("PROGRAM_STORE_WAITING", unit_id=unit.unit_id, scope_id=scope_id, waited_seconds=round(seconds),
                                  wait_timeout_seconds=limit, reason="another process is making the store of the same database")
    return waiting


def _analyse(unit: UnitContext) -> dict[str, Any]:
    job, settings = unit.job, validated(unit.job.config.settings)
    databases, gaps = cpp_databases(job.run_root)
    if not settings.enabled:
        return {"enabled": False, "databases": [], "gaps": []}
    pack = read_pack(job.repository_root / PACK_FOLDER)
    documents, failures = [], []
    if others := [entry for entry in settings.accepted_empty_tables if entry.partition(":")[0] not in databases]:
        # Not a gap: the host's file is for all its runs.
        job.events.write("PROGRAM_ACCEPTED_TABLES_UNUSED", unit_id=unit.unit_id, entries=others,
                         reason="the run has no such database")
    if others := [identity for identity in settings.clean_full_builds if identity not in databases]:
        job.events.write("PROGRAM_CLEAN_BUILDS_UNUSED", unit_id=unit.unit_id, entries=others,
                         reason="the run has no such database")
    for identity, scope_id in databases.items():
        try:
            # The queries that another run with the same database finishes are finished here as well.
            limit = settings.wait_timeout_seconds
            with database_lock(job.metadata_root, identity, timeout_seconds=limit, waiting=_waiting(unit, scope_id, limit)):
                documents.append(_database(unit, settings, pack, identity, scope_id))
        except _FAILURES as exc:
            job.events.write("PROGRAM_STORE_FAILED", unit_id=unit.unit_id, scope_id=scope_id, error=f"{type(exc).__name__}: {exc}"[:2000])
            failures.append(f"{scope_id}: {exc}")
    if failures:
        raise RuntimeError(f"no program store for {len(failures)} of {len(databases)} C++ databases: {'; '.join(failures)}"[:4000])
    return {"enabled": True, "databases": documents, "gaps": list(gaps)}


def _status(analysed: Mapping[str, Any]) -> ProducerStatus:
    if any(document["gaps"] for document in analysed["databases"]) or analysed["gaps"]:
        return ProducerStatus.COMPLETED_WITH_GAPS
    return ProducerStatus.SUCCEEDED if analysed["databases"] else ProducerStatus.NOT_APPLICABLE


def _publish(unit: UnitContext) -> dict[str, Any]:
    job, analysed = unit.job, unit.output(ANALYSE)
    for document in analysed["databases"]:
        instance = sanitize_instance_slug(document["scope_id"])
        job.write_json(PROGRAM_REACHABILITY_SUMMARY, DATABASE_FILENAME, document, instance=instance)
        # The gaps start with those of the missing queries. If one is to be tried again, a restart runs this job again.
        for gap, retry in zip_longest(document["gaps"], document["retry"], fillvalue=False):
            unit.record_gap(gap, scope_id=document["scope_id"], code=GapCode.PRODUCER_REPORTED_GAP, retryable=retry)
    for gap in analysed["gaps"]:
        unit.record_gap(gap, code=GapCode.OUTPUT_MISSING)
    status = _status(analysed)
    path = job.write_json(PROGRAM_REACHABILITY_SUMMARY, SUMMARY_FILENAME, {
        "schema": SCHEMA, "run_id": job.run_id, "status": status.value, "enabled": analysed["enabled"],
        "databases": analysed["databases"], "gaps": analysed["gaps"]})
    return {"schema": JOB_SCHEMA, "artifact": run_relative_ref(job.run_root, path), "terminal_status": status.value}


def _finalize(_job: JobContext, raw: Mapping[str, Any]) -> dict[str, Any]:
    published = raw["outputs"][PUBLISH]
    terminal = published["terminal_status"]
    return {**raw, "schema": JOB_SCHEMA, "artifact": published["artifact"], "status": terminal, "terminal_status": terminal}


def build_job() -> Job:
    units = (Unit(ANALYSE, _analyse), Unit(PUBLISH, _publish, dependencies=(ANALYSE,)))
    return Job(
        job_id=JOB_ID, name="program_reachability", handler=UnitExecutor(units, workers=1).execute, produces=PRODUCES,
        consumes=CONSUMES, dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.CHECKOUT, strict_gaps=True,
        stop_on_fault=True, schema_identity=JOB_SCHEMA, units=units, result_transform=_finalize,
        external_input_identity=external_input_identity)