"""Known vulnerabilities of the libraries a product contains, and whether its code reaches them.

The analysis is ``appsec_review.library_reachability``; this job gives it the inputs of a run and publishes its result.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
from typing import Any

from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.artifacts import (
    LIBRARY_REACHABILITY_OBSERVATIONS, LIBRARY_REACHABILITY_SUMMARY, LIBRARY_TRACES, LIBRARY_VULNERABILITIES,
)
from appsec_review.jobs.job_lean_finding_verification.candidates import run_relative_ref
from appsec_review.lean.fault_barrier import record_lean_gap as record_gap, wrap_non_halting_job, wrap_non_halting_unit
from appsec_review.library_reachability.harvest import FEEDS, snapshots
from appsec_review.library_reachability.inputs import READS, Gap, RunFacts, read_run
from appsec_review.library_reachability.pipeline import ANALYSIS_VERSION, MIB, SCHEMA, Options, run
from appsec_review.library_reachability.report import gap_texts
from appsec_review.library_reachability.score import checked_environment
from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, index_fingerprint
from appsec_review.retrieval.index import INDEX_SCHEMA
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor, host_sizing
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.storage.feed_provenance import STEPS, consume_pin

from .observations import RECORD_SCHEMA, SHARD_ID, TOOL_ID, records

JOB_ID = "job_library_reachability"
JOB_SCHEMA = "appsec-review/library-reachability-job/1"
SUMMARY_FILENAME = "library-reachability.json"
ANALYSE, PUBLISH = "analyse.libraries", "acceptance.publish_handoff"
PRODUCES = (LIBRARY_REACHABILITY_SUMMARY, LIBRARY_VULNERABILITIES, LIBRARY_TRACES, LIBRARY_REACHABILITY_OBSERVATIONS)
CONSUMES = READS
SCHEDULE_AFTER = ("job_threat_model_generation",)
_WORKER_BYTES = 768 * MIB


@dataclass(frozen=True, slots=True)
class Settings:
    enabled: bool
    processes: int
    memory_mib: int
    max_paths: int
    cache_root: str
    releases_root: str
    environment: Mapping[str, str]


def validated(settings: Mapping[str, Any]) -> Settings:
    where = f"jobs.{JOB_ID}.settings"
    names = set(Settings.__dataclass_fields__)
    if set(settings) != names:
        raise ValueError(f"{where} needs exactly these keys: {', '.join(sorted(names))}")
    if type(settings["enabled"]) is not bool:
        raise ValueError(f"{where}.enabled must be a boolean")
    for key in ("processes", "memory_mib", "max_paths"):
        if type(settings[key]) is not int or settings[key] < 1:
            raise ValueError(f"{where}.{key} must be a positive integer")
    for key in ("cache_root", "releases_root"):
        value = settings[key]
        if not isinstance(value, str) or not value or Path(value).is_absolute() or ".." in Path(value).parts:
            raise ValueError(f"{where}.{key} must be a path inside the repository")
    environment = settings["environment"]
    if not isinstance(environment, Sequence) or isinstance(environment, str):
        raise ValueError(f"{where}.environment must be a list such as [\"CR:H\"]")
    return Settings(**{**{name: settings[name] for name in names}, "environment": checked_environment(list(environment))})


def _feeds(job: JobContext, facts: RunFacts) -> dict[str, dict[str, Any]]:
    """The current snapshot of every feed, verified and recorded for this run."""
    configuration = json.loads((job.run_root / "data/configuration/resolved.json").read_bytes())
    steps = configuration["jobs"]["job_third_party_data_sync"]["steps"]
    chosen = {}
    for feed in FEEDS:
        folder = Path(((steps.get(STEPS[feed]) or {}).get("settings") or {}).get("feed_root") or f"data/feeds/{feed}")
        found = snapshots((folder if folder.is_absolute() else job.repository_root / folder).parent).get(feed)
        if found is None:
            continue  # The analysis names a feed that isn't there.
        try:
            consume_pin(job.run_root, {"feed_id": feed, "snapshot_id": found["snapshot_id"], "manifest_sha256": found["manifest_sha256"],
                                       "directory": str(found["directory"])})
        except (OSError, ValueError, KeyError, TypeError) as exc:
            facts.gaps.append(Gap("feed_not_verified", feed, f"the feed isn't used: {type(exc).__name__}: {str(exc)[:160]}"))
            continue
        chosen[feed] = found
    return chosen


def _cache(job: JobContext, settings: Settings, fallback: Path) -> Path:
    shared = job.repository_root / settings.cache_root
    try:
        shared.mkdir(parents=True, exist_ok=True)
        if os.access(shared, os.W_OK):
            return shared
    except OSError:
        pass
    job.events.write("LIBRARY_CACHE_NOT_WRITABLE", cache_root=settings.cache_root)
    return fallback


def _analyse(unit: UnitContext, *, processes: int | None) -> dict[str, Any]:
    job, settings = unit.job, validated(unit.job.config.settings)
    if not settings.enabled:
        return {"enabled": False, "terminal_status": ProducerStatus.NOT_APPLICABLE.value}

    def resolve(artifact: Any) -> Sequence[Any]:
        try:
            return job.inputs(artifact)
        except FileNotFoundError:
            return ()

    facts = read_run(job.run_root, resolve)
    facts.run_id = job.run_id
    waiting = max(1, len(facts.binaries) + len(facts.captures))
    count = processes if processes is not None else host_sizing.workers(
        "library-readers", host_sizing.READER_PROCESSES, waiting, fixed=settings.processes, worker_bytes=_WORKER_BYTES, ceiling=settings.processes)
    releases = job.repository_root / settings.releases_root
    out = unit.unit_root / "analysis"
    options = Options(_feeds(job, facts), _cache(job, settings, unit.unit_root / "cache"), memory_bytes=settings.memory_mib * MIB, processes=count,
                      max_paths=settings.max_paths, environment=settings.environment, releases=releases if releases.is_dir() else None,
                      declared=job.config.declared_entry_points.entries if job.config.declared_entry_points else ())
    summary = run(facts, options, out, lambda event, **fields: job.events.write(event, unit_id=unit.unit_id, **fields))
    return {"enabled": True, "analysis": out.relative_to(job.run_root).as_posix(), "gaps": len(summary["gaps"]),
            "terminal_status": (ProducerStatus.COMPLETED_WITH_GAPS if summary["gaps"] else ProducerStatus.SUCCEEDED).value}


def _lines(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


def _shard(job: JobContext, unit_id: str, summary: Mapping[str, Any], rows: Sequence[Mapping[str, Any]], texts: Sequence[str]) -> dict[str, Any]:
    items = records(rows, summary.get("feeds"))
    fingerprint = index_fingerprint(
        name="observations", target_snapshot=job.source_fingerprint, producer_artifacts=[{"records": items, "gaps": list(texts)}],
        tool_identity={"tool": TOOL_ID, "version": ANALYSIS_VERSION}, parser_identity=ANALYSIS_VERSION, normalizer_identity=RECORD_SCHEMA,
        mapping_identity="library-version/1")
    path = job.open_sqlite_output(LIBRARY_REACHABILITY_OBSERVATIONS, f"{SHARD_ID}-{fingerprint}.sqlite")
    builder = IndexBuilder(path, name="observations", fingerprint=fingerprint, target_snapshot=job.source_fingerprint, shard_id=SHARD_ID)
    for item in items:
        builder.add_entity(EntityRecord(LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, job.source_fingerprint, item["identity_key"]),
                                        item["native_id"], item["name"], item["text"], item["payload"]))
    complete = summary["status"] == "completed" and not texts
    builder.add_coverage(SHARD_ID, "complete" if complete else "partial", None if complete else (texts[0] if texts else summary["status"]))
    digest, _reused = builder.build_or_reuse()
    return asdict(IndexIdentity("observations", INDEX_SCHEMA, digest, fingerprint, path.relative_to(job.run_root).as_posix(),
                                {"job": JOB_ID, "unit": unit_id}, tuple(texts[:1000]), SHARD_ID))


def _empty(job: JobContext, status: str, gaps: Sequence[Mapping[str, str]] = ()) -> dict[str, Any]:
    return {"schema": SCHEMA, "run_id": job.run_id, "analysis_version": ANALYSIS_VERSION, "status": status, "gaps": list(gaps), "metrics": None}


def _write(job: JobContext, unit_id: str, summary: Mapping[str, Any], analysis: Path | None) -> dict[str, Any]:
    rows = list(_lines(analysis / "vulnerabilities.jsonl")) if analysis else []
    job.write_jsonl(LIBRARY_VULNERABILITIES, "vulnerabilities.jsonl", rows)
    job.write_jsonl(LIBRARY_TRACES, "traces.jsonl", _lines(analysis / "traces.jsonl") if analysis else ())
    texts = gap_texts(summary["gaps"])
    identity = _shard(job, unit_id, summary, rows, texts)
    reference = run_relative_ref(job.run_root, job.write_json(LIBRARY_REACHABILITY_SUMMARY, SUMMARY_FILENAME, summary))
    return {"artifact": reference, "index_identity": identity, "status": summary["status"], "gap_texts": texts,
            "statuses": dict(Counter(row["status"] for row in rows))}


def _publish(unit: UnitContext) -> dict[str, Any]:
    job, analysed = unit.job, unit.outputs.get(ANALYSE) or {}
    if analysed.get("enabled") is False:
        written = _write(job, unit.unit_id, _empty(job, "disabled"), None)
        return {"schema": JOB_SCHEMA, **written, "terminal_status": ProducerStatus.NOT_APPLICABLE.value}
    if not analysed.get("analysis"):
        return {"schema": JOB_SCHEMA, **_degraded(job, "the analysis of the bundled libraries failed"),
                "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value}
    analysis = job.run_root / analysed["analysis"]
    summary = json.loads((analysis / SUMMARY_FILENAME).read_bytes())
    written = _write(job, unit.unit_id, summary, analysis)
    for text in written["gap_texts"]:
        record_gap(job, text, unit_id=unit.unit_id)
    metrics = summary["metrics"]
    job.events.write("LIBRARY_REACHABILITY_PUBLISHED", status=summary["status"], statuses=metrics["statuses"], linkage=metrics["linkage"],
                     cves=metrics["cves"], answered_share=metrics["answered_share"], gaps=len(summary["gaps"]))
    terminal = ProducerStatus.COMPLETED_WITH_GAPS if summary["gaps"] else ProducerStatus.SUCCEEDED
    return {"schema": JOB_SCHEMA, **written, "terminal_status": terminal.value}


def _degraded(job: JobContext, reason: str) -> dict[str, Any]:
    """A valid result without rows, for a run in which the job itself failed. It says so, and is never read as clean."""
    gap = Gap("analysis_failed", "job", f"nothing is known about bundled libraries: {reason}"[:400])
    return _write(job, PUBLISH, _empty(job, "degraded", [gap.as_dict()]), None)


def _finalize(job: JobContext, raw: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(raw)
    published = (result.get("outputs") or {}).get(PUBLISH) if isinstance(result.get("outputs"), Mapping) else None
    if not (job.output_dir(LIBRARY_REACHABILITY_SUMMARY) / SUMMARY_FILENAME).is_file():
        published = {**_degraded(job, "the job ended without a summary"), "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value}
    published = published if isinstance(published, Mapping) else {}
    if "artifact" in published:
        result["artifact"], result["index_identity"] = published["artifact"], published["index_identity"]
    terminal = published.get("terminal_status") or ProducerStatus.COMPLETED_WITH_GAPS.value
    if result.get("status") == ProducerStatus.COMPLETED_WITH_GAPS.value:
        terminal = ProducerStatus.COMPLETED_WITH_GAPS.value
    return {**result, "schema": JOB_SCHEMA, "status": terminal, "terminal_status": terminal}


def build_job(*, processes: int | None = None) -> Job:
    """``processes`` overrides the measured worker count; 0 keeps all work in this process, as in tests."""
    def analyse(unit: UnitContext) -> dict[str, Any]:
        return _analyse(unit, processes=processes)

    def unit(name: str, handler: Callable[[UnitContext], Mapping[str, Any]], fallback: Callable[[UnitContext, str], Mapping[str, Any]],
             *needs: str) -> Unit:
        return Unit(name, wrap_non_halting_unit(name, handler, fallback_factory=fallback), dependencies=needs)

    units = (unit(ANALYSE, analyse, lambda _unit, reason: {"enabled": True, "failed": reason}),
             unit(PUBLISH, _publish, lambda unit, reason: _degraded(unit.job, reason), ANALYSE))
    return Job(
        job_id=JOB_ID, name="library_reachability",
        handler=wrap_non_halting_job(JOB_SCHEMA, UnitExecutor(units, workers=1).execute, fallback_publish=_degraded),
        produces=PRODUCES, consumes=CONSUMES, schedule_after=SCHEDULE_AFTER, dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE, strict_gaps=True, schema_identity=JOB_SCHEMA, units=units, result_transform=_finalize)
