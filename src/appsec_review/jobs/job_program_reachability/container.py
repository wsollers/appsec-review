"""The CodeQL container of one finished database, chosen as ``job_codeql_analysis`` chose it, for the program pack.

The published database is never written to. On Linux it is mounted read-only below a scratch folder, on Windows it is
copied into a container that is removed afterwards.
"""

from __future__ import annotations

import json
import re
import shutil
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from appsec_review.codeql.runtime import CodeQLImage
from appsec_review.codeql.windows_preflight import HOST_RESERVE_MB
from appsec_review.config.codeql import CodeQLAnalysisSettings, parse_codeql_settings
from appsec_review.container_runtime.identity import grant_runtime_user
from appsec_review.container_runtime.project_images import derived_base_image_id
from appsec_review.container_runtime.windows_codeql_build import _WindowsDockerClient
from appsec_review.indexing.compile_facts import extracted_sources
from appsec_review.jobs.artifacts import CODEQL_DATABASE, CODEQL_GRAPH_EXPORT, CODEQL_PLAN_AND_SUMMARY
from appsec_review.jobs.job_codeql_analysis import batch_export
from appsec_review.jobs.job_codeql_analysis import job as codeql_job
from appsec_review.jobs.job_codeql_analysis.planning import CodeQLScope
from appsec_review.jobs.job_codeql_analysis.source_coverage import _compile_commands, database_source_location_prefix
from appsec_review.reachability.pack import PAGE, Pack, Query, page_library
from appsec_review.runtime import UnitContext
from appsec_review.runtime.artifacts import resolve_artifact_inputs, sanitize_instance_slug
from appsec_review.runtime.configuration import attempt_configuration_revision
from appsec_review.runtime.resources import Reservation, ResourceAdmission
from appsec_review.storage.shared import safe_path

from . import pack_runner
from .queries import CONTAINER_TIME, WHOLE, Page

CODEQL_JOB = "job_codeql_analysis"
_EXTERNAL = "jobs.job_codeql_analysis.settings has unknown settings: external_databases"
_DRIVE = re.compile(r"^/?[A-Za-z]:")
# Copying a large database into a Windows container and its results back takes minutes.
_TRANSFER_SECONDS = 1800
# What the container gets besides CodeQL's own memory.
_CONTAINER_MB = 1024


class _Settings:
    """The CodeQL job's settings with this job's limits for one container."""

    __slots__ = ("_base", "compile_ram_mb", "compile_threads", "export_timeout_seconds", "ram_mb", "threads")

    def __init__(self, base: CodeQLAnalysisSettings, *, threads: int, ram_mb: int, seconds: int) -> None:
        self._base = base
        self.threads = self.compile_threads = threads
        self.ram_mb = self.compile_ram_mb = ram_mb
        self.export_timeout_seconds = seconds

    def __getattr__(self, name: str) -> Any:
        return getattr(self._base, name)


def codeql_settings(run_root: Path) -> tuple[CodeQLAnalysisSettings, Mapping[str, Any]]:
    """The settings of the CodeQL job that the active attempt was admitted with, or the run's original ones without one."""
    resolved = attempt_configuration_revision(run_root)
    if resolved is None:
        resolved = json.loads((run_root / "data/configuration/resolved.json").read_text(encoding="utf-8"))
    raw = resolved["jobs"][CODEQL_JOB]["settings"]
    try:
        return parse_codeql_settings(raw), raw
    except ValueError as exc:
        if str(exc) != _EXTERNAL:
            raise
        # Imported databases are chosen when a run is planned; here their scopes already exist.
        return parse_codeql_settings({key: value for key, value in raw.items() if key != "external_databases"}), raw


def _documents(run_root: Path, artifact: Any, name: str) -> list[dict[str, Any]]:
    try:
        found = resolve_artifact_inputs(run_root, artifact)
    except FileNotFoundError:
        return []
    return [json.loads(item.path.read_text(encoding="utf-8")) for item in found if item.path.name == name]


@dataclass(slots=True)
class Database:
    unit: UnitContext                   # with the configuration of the CodeQL job
    settings: CodeQLAnalysisSettings
    scope: CodeQLScope
    receipts: Mapping[str, Mapping[str, Any]]
    folder: Path
    image: CodeQLImage | None = None
    host_memory_mb: int = 0      # of the Windows container host, once it is known
    waited_seconds: float = 0    # for free memory on it
    memory_unknown: str = ""     # why its free memory isn't known, if it isn't

    @property
    def release(self) -> str:
        return f"{self.settings.version} {self.settings.commit}"

    @property
    def source_prefix(self) -> str:
        return self.scope.external_source_prefix or database_source_location_prefix(self.folder) or ""

    @property
    def windows_paths(self) -> bool:
        return _DRIVE.match(self.source_prefix) is not None

    @property
    def windows(self) -> bool:
        return codeql_job._uses_windows(self.settings, self.scope)

    def most_memory_mb(self, resources: Any) -> int:
        """The most memory that a container on this host can give to CodeQL."""
        if not self.windows:
            return resources.memory_mb - _CONTAINER_MB - resources.staging_memory_mb
        # A Windows container takes nothing from the review's own budget, but its host has to have the memory.
        windows = self.settings.windows_analysis
        total = _WindowsDockerClient(windows, time.monotonic() + 120).checked("info", "--format", "{{.MemTotal}}").strip()
        self.host_memory_mb = int(total) // 1024 ** 2 if total.isdigit() else 0
        if not self.host_memory_mb:
            return pack_runner.LEAST_MB
        return self.host_memory_mb - windows.memory_overhead_mb - HOST_RESERVE_MB

    def compiled_files(self) -> list[str] | None:
        """The files that the build compiled: from its own compile database if the scope replayed the build, and from the
        extractor's logs if the database was imported."""
        if self.scope.mode == "imported":
            return extracted_sources(self.folder, self.windows_paths)
        receipt = self.receipts.get(self.scope.build_unit_id or "") if self.scope.mode == "manual" else None
        if receipt is None:
            return None
        return sorted(set(_compile_commands(self.scope, receipt, lambda identity: codeql_job._safe_json(
            self.unit.job.run_root, identity)))) or None

    def debug_symbols(self) -> list[dict[str, str]]:
        """Path and hash of each PDB of the build that made the imported database, if a build of this run did."""
        run_root, found = self.unit.job.run_root, []
        for receipt in self.receipts.values():
            captured = receipt.get("captured_codeql_database")
            if isinstance(captured, Mapping) and self.scope.external_database_id == str(
                    captured.get("id") or receipt.get("build_unit_id") or ""):
                found += [{"path": str(safe_path(run_root, str(row["path"]))), "sha256": str(row["sha256"])}
                          for row in receipt.get("artifacts") or () if str(row.get("path")).lower().endswith(".pdb")]
        return found

    def resolved_image(self) -> CodeQLImage:
        if self.image is None:
            value = codeql_job._scope_image_value(self.scope, self.receipts, self.settings)
            tag, image_id, user = codeql_job._scope_runtime_environment(self.scope, self.receipts, self.settings)
            self.image, _stdout, _stderr = codeql_job._resolve_image(
                self.unit, build_image_tag=tag, build_image_id=image_id, runtime_user=user, scope_id=self.scope.scope_id,
                build_image_derived_from=derived_base_image_id(value), build_image_metadata=value, windows=self.windows)
        return self.image

    def execute(self, pack: Pack, queries: Sequence[Query], page: Page, *, scratch: Path, threads: int, ram_mb: int,
                query_seconds: int, growth_mb: int, free_disk_mb: int, memory_wait_seconds: int, output: Path, runner: Any = None) -> str:
        """Runs the queries for one part of the program in one container and moves their results to ``output``. Returns why the
        container failed, or ""."""
        image, job = self.resolved_image(), self.unit.job
        root = scratch / "container"
        shutil.rmtree(root, ignore_errors=True)
        staging = root / "export"
        staging.mkdir(parents=True)
        user = codeql_job._runtime_user(self.unit)
        codeql_job._copy_directory_files(pack.folder, staging / pack_runner.PACK_NAME)
        if page != WHOLE:
            (staging / pack_runner.PACK_NAME / PAGE).write_text(page_library(pack.folder, *page), encoding="utf-8")
        shutil.copyfile(pack_runner.__file__, staging / codeql_job._BATCH_EXPORT_SCRIPT_NAME)
        shutil.copyfile(batch_export.__file__, staging / "batch_export.py")
        # The rest is for what CodeQL needs besides its heap.
        heap = min(ram_mb, (ram_mb + _CONTAINER_MB) * 85 // 100)
        # With Hyper-V isolation the container has memory of its own, and what it asks for is reserved when it starts.
        shared = self.windows and self.settings.windows_analysis.isolation != "hyperv"
        waiting = max(0, int(memory_wait_seconds - self.waited_seconds)) if shared and self.host_memory_mb else 0
        (staging / pack_runner.REQUEST_NAME).write_text(json.dumps({
            "queries": [{"name": query.name, "sha256": query.sha256, "result_sets": query.result_sets} for query in queries],
            "page": page, "ram_mb": heap, "threads": threads, "query_seconds": query_seconds,
            "growth_mb": growth_mb, "free_disk_mb": free_disk_mb,
            "windows_host": shared, "host_memory_mb": self.host_memory_mb,
            "enough_ram_mb": min(heap, self.settings.ram_mb), "memory_wait_seconds": waiting,
            "memory_overhead_mb": self.settings.windows_analysis.memory_overhead_mb if self.host_memory_mb else 0}), encoding="utf-8")
        grant_runtime_user(staging, user, recursive=True)
        # The runner gets nine tenths of the container's time, so every query can use its whole limit.
        seconds = (query_seconds * len(queries) + _TRANSFER_SECONDS + waiting) * 10 // 9 + 1
        settings = _Settings(self.settings, threads=threads, ram_mb=ram_mb, seconds=seconds)
        budget = job.review_policy.resources
        cpu, memory = (1, 0) if image.platform == "windows" else (threads, ram_mb)
        request = Reservation(cpu, memory + _CONTAINER_MB + budget.staging_memory_mb)
        try:
            with ResourceAdmission(job.metadata_root, budget).reserve(
                    request, events=job.events, action="codeql.export", timeout_seconds=seconds,
                    unit_id=self.unit.unit_id, scope_id=self.scope.scope_id, query_profile="program-calls-cpp"):
                result = codeql_job._default_export_executor(image, job.run_root, settings, runner=runner).execute(
                    "export", ("--database", "export/database", "--output-dir", "exports"),
                    scratch_root=root, database_source=self.folder, failure_is_gap=True)
            produced = root / "exports"
            for path in sorted(produced.iterdir()) if produced.is_dir() else ():
                if path.is_file() and not path.is_symlink() and path.suffix in {".csv", ".json"}:
                    shutil.move(path, output / path.name)
            records = [json.loads(path.read_text(encoding="utf-8")) for query in queries
                       if (path := output / f"{query.name}.json").is_file()]
            memory = [record.get("host_memory", {}) for record in records]
            # Nobody knows how long a container waited that was killed before it could say so.
            self.waited_seconds += (sum(row.get("waited_seconds", 0) for row in memory) if len(records) == len(queries) else waiting)
            if (unknown := next((row["unknown"] for row in memory if row.get("unknown")), "")) and not self.memory_unknown:
                self.memory_unknown = unknown
                job.events.write("PROGRAM_HOST_MEMORY_UNKNOWN", unit_id=self.unit.unit_id, scope_id=self.scope.scope_id,
                                 reason=unknown, ram_mb=next(row["ram_mb"] for row in memory if row.get("unknown")))
            if result.timed_out:
                return CONTAINER_TIME
            if result.exit_code != 0:
                message = (job.run_root / result.stderr_path).read_text(encoding="utf-8", errors="replace").strip()
                return f"the container ended with exit code {result.exit_code}: {message[-300:]}"
            return ""
        finally:
            shutil.rmtree(root, ignore_errors=True)


def _scope_row(run_root: Path, scope_id: str) -> dict[str, Any]:
    scopes = [row for plan in _documents(run_root, CODEQL_PLAN_AND_SUMMARY, "plan.json") for row in plan.get("scopes") or ()]
    # A build that couldn't be replayed was analysed without it, in a scope that only the graph export lists.
    scopes += [row for document in _documents(run_root, CODEQL_GRAPH_EXPORT, "graph-exports.json")
               for row in document.get("fallback_scopes") or ()]
    found = next((row for row in scopes if row.get("scope_id") == scope_id), None)
    if found is None:
        raise ValueError(f"the CodeQL job's plan has no scope {scope_id}")
    return found


def captured_database(run_root: Path, scope_id: str) -> str | None:
    """The name of the captured or imported database that the scope uses, or None if the run made the database."""
    row = _scope_row(run_root, scope_id)
    return str(row["external_database_id"]) if row.get("mode") == "imported" and row.get("external_database_id") else None


def open_database(unit: UnitContext, scope_id: str) -> Database:
    run_root = unit.job.run_root
    settings, raw = codeql_settings(run_root)
    found = _scope_row(run_root, scope_id)
    folder = next((item.path / "database" for item in resolve_artifact_inputs(run_root, CODEQL_DATABASE)
                   if item.instance == sanitize_instance_slug(scope_id)), None)
    if folder is None or not folder.is_dir():
        raise ValueError(f"the run has no CodeQL database of {scope_id}")
    adapted = replace(unit, job=replace(unit.job, config=replace(unit.job.config, settings=raw, typed_settings=settings)))
    fallbacks = [row for document in _documents(run_root, CODEQL_PLAN_AND_SUMMARY, "summary.json")
                 for row in document.get("source_fallbacks") or ()]
    receipts = {**codeql_job._receipt_map(adapted), **{row["scope_id"]: {"image": row["image"]} for row in fallbacks}}
    return Database(adapted, settings, codeql_job._scope_from(found), receipts, folder)
