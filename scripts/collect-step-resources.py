#!/usr/bin/env python3
"""Collect how much time, processor, disk and memory each step and tool of past reviews used.

Reads run folders and, optionally, Dagster step times. Writes one JSON object per line outside the
repository and outside every run folder; nothing that is read is ever changed. The rows are what the
numbers in ``src/appsec_review/runtime/host_sizing.py`` are fitted to.

Rows (``kind``):
  step          one task of a job, or an operation inside it
  tool          one admitted tool or build container (time between admission and release)
  container     one tool container with its own counters (processor time and memory peak)
  fault         one trapped failure with the memory of its container
  dagster_step  one Dagster step, with its start and end

``cores_used`` is processor time divided by wall time. The step counters cover the whole process, so
rows of operations that overlap in one process must not be added up. Processor time of containers is
not part of the step that started them.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from collections.abc import Iterator, Mapping
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any
import urllib.request

REPOSITORY = Path(__file__).resolve().parents[1]
WANTED = ("OPERATION_COMPLETED", "OPERATION_PROGRESS", "RESOURCE_ADMITTED", "RESOURCE_RELEASED",
          "EXECUTION_FAULT_TRAPPED", "TOOL_INVOCATION_COMPLETED", "WORKERS_CHOSEN", "MEMORY_PEAK_MEASURED")
# Work counters that say how much input a step had; the largest one present is reported.
INPUT_COUNTERS = ("shard_bytes", "indexed_input_bytes", "input_bytes", "target_hash_bytes")
LONG_SECONDS = 60.0


def host_facts() -> dict[str, Any]:
    memory = None
    for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
        if line.startswith("MemTotal:"):
            memory = int(line.split()[1]) * 1024
    return {"host_cpus": os.cpu_count(), "host_memory_bytes": memory}


def _time(record: Mapping[str, Any]) -> float:
    return datetime.fromisoformat(str(record["timestamp"]).replace("Z", "+00:00")).timestamp()


def configured_workers(run: Path) -> dict[tuple[str, str], int | str]:
    """Worker counts of the frozen configuration by (job, step), and by (job, "step.task") for tasks."""
    try:
        jobs = json.loads((run / "data/configuration/resolved.json").read_text(encoding="utf-8"))["jobs"]
    except (OSError, ValueError, KeyError):
        return {}
    found: dict[tuple[str, str], int | str] = {}
    for job, table in jobs.items():
        for step, settings in (table.get("steps") or {}).items():
            if "workers" in settings:
                found[job, step] = settings["workers"]
            for task, inner in (settings.get("tasks") or {}).items():
                if isinstance(inner, Mapping) and "workers" in inner:
                    found[job, f"{step}.{task}"] = inner["workers"]
    return found


def events(run: Path) -> Iterator[dict[str, Any]]:
    marks = tuple(f'"{name}"' for name in WANTED)
    try:
        # Bytes that are not valid text would otherwise end the whole collection.
        stream = (run / "data/logs/pipeline.jsonl").open(encoding="utf-8", errors="replace")
    except OSError:
        return
    with stream:
        for line in stream:
            if not any(mark in line for mark in marks):
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue  # The last line of a run that is still being written.
            if record.get("event_type") in WANTED:
                yield record


def _processor_seconds(resources: Mapping[str, Any]) -> float | None:
    parts = [resources.get("cpu_user_seconds"), resources.get("cpu_system_seconds")]
    return None if None in parts else float(sum(parts))


def _step_row(job: str, operation: str, record: Mapping[str, Any], peaks: Mapping[str, float],
              workers: Mapping[tuple[str, str], int | str], finished: bool) -> dict[str, Any]:
    details = record["details"]
    resources, work = details.get("resources") or {}, details.get("work") or {}
    wall = float(details.get("duration_ms" if finished else "elapsed_ms") or 0) / 1000
    used = _processor_seconds(resources)
    unit = operation.removeprefix("unit.") if operation.startswith("unit.") else None
    step, _, task = (unit or "").partition(".")
    return {
        "kind": "step", "job": job, "operation": operation, "step": step or None, "task": task or None,
        "status": details.get("terminal_status") if finished else "NOT_FINISHED", "ended_at": _time(record),
        "wall_s": round(wall, 3), "cpu_s": used,
        "cores_used": round(used / wall, 3) if used is not None and wall > 0 else None,
        "cores_peak": peaks.get(details["span_id"]),
        "logical_read_bytes": resources.get("logical_read_bytes"),
        "physical_read_bytes": resources.get("physical_read_bytes"),
        "memory_peak_bytes": resources.get("process_peak_memory_bytes"),
        "memory_anonymous_bytes": resources.get("process_anonymous_bytes"),
        "input_bytes": max((work[name] for name in INPUT_COUNTERS if name in work), default=None),
        "configured_workers": workers.get((job, unit or ""), workers.get((job, step))),
        "work": work,
    }


def _container_row(run: Path, record: Mapping[str, Any]) -> dict[str, Any] | None:
    receipt = (record["details"].get("metrics_receipt") or {}).get("path")
    if not receipt or ".." in Path(receipt).parts:
        return None
    try:
        value = json.loads((run / receipt).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    resources = value.get("resources") or {}
    wall = float(value.get("duration_ms") or 0) / 1000
    used = resources.get("cpu_usage_usec")
    return {
        "kind": "container", "job": record["job_id"], "tool": record["details"].get("tool_id"),
        "status": value.get("status"), "wall_s": wall, "cpu_s": used / 1e6 if used is not None else None,
        "cores_used": round(used / 1e6 / wall, 3) if used is not None and wall > 0 else None,
        "physical_read_bytes": resources.get("io_read_bytes"),
        # memory.peak of the container: it includes file cache, so it is an upper bound of what was needed.
        "memory_peak_bytes": resources.get("memory_peak_bytes"), "memory_peak_scope": "container_with_file_cache",
        "memory_limit": (value.get("configured_limits") or {}).get("memory"),
        "input_files": len(value.get("files") or ()),
    }


def _overlaps(rows: list[dict[str, Any]]) -> None:
    """How many long tasks of the same run were running while this one ran, itself included."""
    long = [row for row in rows if row["kind"] == "step" and row["step"] and row["wall_s"] >= LONG_SECONDS]
    for row in long:
        start, end = row["ended_at"] - row["wall_s"], row["ended_at"]
        edges = []
        for other in long:
            begin, finish = max(start, other["ended_at"] - other["wall_s"]), min(end, other["ended_at"])
            if begin < finish:
                edges += [(begin, 1), (finish, -1)]
        now = most = 0
        for _, change in sorted(edges):
            now += change
            most = max(most, now)
        row["tasks_at_once"] = most


def run_rows(run: Path) -> list[dict[str, Any]]:
    workers = configured_workers(run)
    rows: list[dict[str, Any]] = []
    last: dict[str, Mapping[str, Any]] = {}
    before: dict[str, tuple[float, float]] = {}
    peaks: defaultdict[str, float] = defaultdict(float)
    admitted: dict[str, Mapping[str, Any]] = {}
    for record in events(run):
        details, kind, job = record.get("details") or {}, record["event_type"], record.get("job_id")
        span = details.get("span_id")
        if kind == "OPERATION_PROGRESS":
            used, wall = _processor_seconds(details.get("resources") or {}), float(details.get("elapsed_ms") or 0) / 1000
            if used is not None:
                earlier_used, earlier_wall = before.get(span, (0.0, 0.0))
                if wall - earlier_wall >= 5:
                    peaks[span] = max(peaks[span], round((used - earlier_used) / (wall - earlier_wall), 3))
                before[span] = used, wall
            last[span] = record
        elif kind == "OPERATION_COMPLETED":
            last.pop(span, None)
            rows.append(_step_row(job, details["operation_id"], record, peaks, workers, True))
        elif kind == "RESOURCE_ADMITTED":
            admitted[span] = record
        elif kind == "RESOURCE_RELEASED" and span in admitted:
            start = admitted.pop(span)
            reservation = start["details"].get("reservation") or {}
            rows.append({"kind": "tool", "job": job, "tool": details.get("operation_id"),
                         "wall_s": round(_time(record) - _time(start), 3),
                         "waited_s": float(start["details"].get("queue_delay_ms") or 0) / 1000,
                         "reserved_cpus": reservation.get("cpu"), "reserved_memory_mb": reservation.get("memory_mb")})
        elif kind == "EXECUTION_FAULT_TRAPPED":
            rows.append({"kind": "fault", "job": job, "unit": details.get("unit_id"),
                         "fault": details.get("fault_type"), "exit_code": details.get("exit_code"),
                         "memory_peak_bytes": details.get("cgroup_memory_peak"),
                         "memory_peak_scope": "container_with_file_cache",
                         "memory_limit": details.get("cgroup_memory_max"),
                         "host_available_bytes": details.get("mem_available_bytes")})
        elif kind == "TOOL_INVOCATION_COMPLETED" and (row := _container_row(run, record)) is not None:
            rows.append(row)
        elif kind in ("WORKERS_CHOSEN", "MEMORY_PEAK_MEASURED"):
            rows.append({**details, "kind": kind.lower(), "job": job})
    rows += [_step_row(record["job_id"], record["details"]["operation_id"], record, peaks, workers, False)
             for record in last.values()]
    _overlaps(rows)
    return rows


def dagster_rows(url: str, limit: int) -> Iterator[dict[str, Any]]:
    query = ("{runsOrError(limit:%d){... on Runs{results{runId status "
             "stepStats{stepKey status startTime endTime}}}}}" % limit)
    request = urllib.request.Request(url, json.dumps({"query": query}).encode(),
                                     {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        results = json.load(answer)["data"]["runsOrError"].get("results", ())
    for run in results:
        for step in run["stepStats"]:
            if step["startTime"] and step["endTime"]:
                yield {"kind": "dagster_step", "dagster_run": run["runId"][:8], "step_key": step["stepKey"],
                       "status": step["status"], "started_at": step["startTime"], "ended_at": step["endTime"],
                       "wall_s": round(step["endTime"] - step["startTime"], 3)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runs", nargs="*", type=Path, help="run folders (runs/<run> or runs/<product>/<run>)")
    parser.add_argument("--label", required=True, help="neutral name of this machine, for example server-a")
    parser.add_argument("--out", required=True, type=Path, help="file for the rows, or - for standard output")
    parser.add_argument("--dagster-url", help="also read step times from this GraphQL address")
    parser.add_argument("--dagster-runs", type=int, default=20, help="how many Dagster runs to read")
    options = parser.parse_args(argv)
    for run in options.runs:
        if (run / "ARCHIVED.json").is_file():
            parser.error(f"{run} was archived and its data deleted here; restore it first")
    to_stdout = str(options.out) == "-"
    if not to_stdout:
        target = options.out.resolve()
        blocked = [REPOSITORY, *(run.resolve() for run in options.runs)]
        if any(folder == target or folder in target.parents for folder in blocked):
            parser.error("--out must be outside the repository and outside every run folder")
    facts = {"host": options.label, **host_facts()}
    count = 0
    stream = sys.stdout if to_stdout else options.out.open("w", encoding="utf-8")
    try:
        for run in options.runs:
            identity = hashlib.sha256(str(run.resolve()).encode()).hexdigest()[:8]
            for row in run_rows(run):
                stream.write(json.dumps({**facts, "run": identity, **row}, sort_keys=True) + "\n")
                count += 1
        if options.dagster_url:
            for row in dagster_rows(options.dagster_url, options.dagster_runs):
                stream.write(json.dumps({**facts, **row}, sort_keys=True) + "\n")
                count += 1
    finally:
        if not to_stdout:
            stream.close()
    print(f"{count} rows from {len(options.runs)} runs", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
