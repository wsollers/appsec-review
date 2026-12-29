#!/usr/bin/env python3
"""Runs the queries of the program pack one after another in the CodeQL container and writes their result tables.

Only the standard library is used. The host puts this file into the ``export`` folder of the container's scratch folder,
under the name that the graph export's runner has there, so the container starts it on Linux and on Windows. Beside it are
``batch_export.py`` (process control), ``pack`` and ``request.json``.

A query is finished once ``QUERY.json`` exists. The exit code is 0 even if a query failed: on Windows the host copies the
results only then. ``QUERY.json`` says what happened to each query that was started.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Sequence
from pathlib import Path
from typing import Any

if __package__:
    from appsec_review.jobs.job_codeql_analysis import batch_export
else:
    import batch_export  # type: ignore[no-redef]

REQUEST_NAME = "request.json"
PACK_NAME = "pack"
MIB = 1024 * 1024
_POLL_SECONDS = 0.5
_DISK_SECONDS = 15.0
# What a query ran out of. Then more memory, or a smaller part of the program, can help.
TIME, DISK, MEMORY = "time", "disk", "memory"
# CodeQL ran out of memory; an internal error, which too little memory causes as well; killed (from a shell or directly); and
# Windows: not enough memory.
_MEMORY_CODES = frozenset((99, 100, 137, -9, 0xC0000017))
_MEMORY_TEXT = re.compile(r"out ?of ?memory|insufficient memory|heap space", re.IGNORECASE)


def _size(folder: Path) -> int:
    total = 0
    for root, _folders, files in os.walk(folder):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass  # CodeQL removed the file in the meantime.
    return total


class _Guard:
    """Ends a query before its working files fill the disk."""

    def __init__(self, database: Path, growth_mb: int, free_mb: int) -> None:
        self.database, self.growth, self.free = database, growth_mb * MIB, free_mb * MIB
        self.start = _size(database)
        self.next = time.monotonic() + _DISK_SECONDS

    def problem(self) -> str:
        if time.monotonic() < self.next:
            return ""
        self.next = time.monotonic() + _DISK_SECONDS
        if (free := shutil.disk_usage(self.database).free) < self.free:
            return f"only {free // MIB} MB of disk space were left"
        if (grown := _size(self.database) - self.start) > self.growth:
            return f"the working files of the database grew by {grown // MIB} MB"
        return ""


def _run(argv: list[str], *, cwd: Path, environment: dict[str, str], deadline: float,
         guard: _Guard) -> tuple[int, str, str]:
    """Exit code, the reason if it isn't 0, and what the process ran out of, if that is known."""
    process = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=os.name != "nt")
    assert process.stderr is not None
    last: deque[str] = deque(maxlen=20)

    def drain() -> None:
        assert process.stderr is not None
        for line in process.stderr:
            sys.stderr.write(line)
            # The reason is cut off, and warnings must not take the place of the error.
            if line.strip() and not line.startswith("WARNING"):
                last.append(line.strip()[:300])

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    reason = limit = ""
    while process.poll() is None and not reason:
        time.sleep(_POLL_SECONDS)
        reason, limit = ("the time limit passed", TIME) if time.monotonic() >= deadline else (guard.problem(), DISK)
    if reason and process.poll() is None:
        batch_export._terminate_process_group(process, grace_seconds=5.0)
    code = process.wait()
    reader.join(timeout=5.0)
    if reason:
        return code or 124, reason, limit
    if code == 0:
        return 0, "", ""
    limit = MEMORY if code in _MEMORY_CODES or any(map(_MEMORY_TEXT.search, last)) else ""
    return code, " | ".join(list(last)[-3:]) or f"exit code {code}", limit


def _write(path: Path, document: dict[str, Any]) -> None:
    partial = path.with_name(path.name + ".partial")
    partial.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    partial.replace(path)


def run_query(query: dict[str, Any], request: dict[str, Any], *, scratch: Path, staging: Path, database: Path, output: Path,
              environment: dict[str, str], seconds: float) -> dict[str, Any]:
    name, started = query["name"], time.monotonic()
    deadline = started + seconds
    guard = _Guard(database, request["growth_mb"], request["free_disk_mb"])
    answers = staging / f"{name}.bqrs"
    code, reason, limit = _run(
        [batch_export.CODEQL, "query", "run", f"--ram={request['ram_mb']}", f"--threads={request['threads']}",
         f"--database={database}", f"--output={answers}", str(staging / PACK_NAME / f"{name}.ql")],
        cwd=scratch, environment=environment, deadline=deadline, guard=guard)
    sets: dict[str, dict[str, Any]] = {}
    for result_set in query["result_sets"]:
        if code != 0:
            break
        path = output / f"{name}.{result_set}.csv"
        partial = path.with_name(path.name + ".partial")
        code, reason, limit = _run(
            [batch_export.CODEQL, "bqrs", "decode", "--format=csv", f"--result-set={result_set}", f"--output={partial}",
             str(answers)], cwd=scratch, environment=environment, deadline=deadline, guard=guard)
        if code == 0:
            partial.replace(path)
            sets[result_set] = {"sha256": batch_export._sha256(path), "bytes": path.stat().st_size}
    answers.unlink(missing_ok=True)
    if code != 0:
        for path in output.glob(f"{name}.*.csv*"):
            path.unlink()
        sets = {}
    return {"query": name, "query_sha256": query["sha256"], "page": request["page"], "exit_code": code, "reason": reason,
            "limit": limit, "result_sets": sets,
            "seconds": round(time.monotonic() - started, 1), "ram_mb": request["ram_mb"], "threads": request["threads"]}


def run(scratch: Path, database: Path, output: Path, *, seconds: float) -> int:
    staging = scratch / "export"
    request = json.loads((staging / REQUEST_NAME).read_text(encoding="utf-8"))
    output.mkdir(parents=True, exist_ok=True)
    environment = batch_export._environment(scratch)
    end = time.monotonic() + seconds
    for query in request["queries"]:
        limit = min(request["query_seconds"], end - time.monotonic())
        print(f"{query['name']}: started", flush=True)
        record = run_query(query, request, scratch=scratch, staging=staging, database=database, output=output,
                           environment=environment, seconds=limit)
        _write(output / f"{query['name']}.json", record)
        print(f"{query['name']}: exit code {record['exit_code']} after {record['seconds']} s {record['reason']}", flush=True)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("export",))
    parser.add_argument("--precompiled", action="store_true")
    parser.add_argument("--batch-timeout-seconds", type=float, required=True)
    parser.add_argument("--export-timeout-seconds", type=float)
    parser.add_argument("--database", required=True)
    parser.add_argument("--output-dir", required=True)
    options = parser.parse_args(argv)
    scratch = batch_export.SCRATCH_ROOT.resolve()
    return run(scratch, batch_export._scratch_path(scratch, options.database, strict=True),
               batch_export._scratch_path(scratch, options.output_dir, strict=False), seconds=options.batch_timeout_seconds)


if __name__ == "__main__":
    raise SystemExit(main())