#!/usr/bin/env python3
"""Run only the rules the query policy keeps, and keep finished results when a query never ends.

The rules are chosen before ``codeql database analyze`` starts, so a rule that is left out is neither
evaluated nor interpreted. See ``query_policy``.

``codeql database analyze`` writes SARIF only after every query of the set has finished, so one
endless query would lose all the others when the action reaches its time limit. This module runs
standalone inside the CodeQL container (``/scratch/runner`` or ``C:\\scratch\\runner``). It loads the
image's own ``codeql_runner.py``, replaces only its analyze step, and uses the standard library alone.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from types import ModuleType
from typing import Any


WINDOWS = os.name == "nt"
IMAGE_RUNNER = r"C:\appsec\codeql_runner.py" if WINDOWS else "/opt/appsec/codeql_runner.py"
STAGED_DIRECTORY = "runner"
STAGED_NAME = "query_runner.py"
POLICY_MODULE_NAME = "query_policy.py"
UNFINISHED_SCHEMA = "appsec-review/codeql-unfinished-queries/1"
UNFINISHED_NAME = "unfinished-queries.json"
UNFINISHED_BYTES_LIMIT = 1024 * 1024
SELECTED_SUITE_NAME = "selected-queries.qls"
# The longest pause seen between two finished queries of a healthy set is 29 minutes.
STALL_SECONDS = 3600
# A query is reported as finished just before its result file is written.
SETTLE_SECONDS = 15
_REASONS = {"stalled": "no other query finished for {stall_seconds} seconds",
            "time_limit": "the set was about to reach its time limit"}
_GAP_NAMES = 10


def stop_after_seconds(timeout_seconds: int) -> int:
    """When to stop evaluating, leaving time to write the finished results before the time limit."""
    return max(1, timeout_seconds - min(3600, timeout_seconds // 4))


def limit_arguments(timeout_seconds: int) -> tuple[str, ...]:
    return ("--stall-seconds", str(STALL_SECONDS), "--stop-after-seconds", str(stop_after_seconds(timeout_seconds)))


def limit_record(timeout_seconds: int) -> dict[str, int]:
    return {"stall_seconds": STALL_SECONDS, "stop_after_seconds": stop_after_seconds(timeout_seconds)}


def is_staged(scratch: Path) -> bool:
    return (scratch / STAGED_DIRECTORY / STAGED_NAME).is_file()


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"CodeQL runner module is unavailable: {name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _stem(path: str) -> str:
    return re.sub(r"\.qlx?$", "", path.replace("\\", "/"))


def split_queries(resolved: Sequence[str], finished: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split a set's query files into finished ones and the names of the others.

    Progress names a query ``<pack>/<path inside the pack>``; the set names it by its file.
    """
    stems = {path: _stem(path) for path in resolved}
    done: set[str] = set()
    for key in finished:
        parts = key.split("/")
        for skip in (2, 1):
            tail = "/" + "/".join(parts[skip:])
            matches = sorted((path for path in resolved if len(parts) > skip and stems[path].endswith(tail)),
                             key=len)
            if matches and (len(matches) == 1 or len(matches[0]) < len(matches[1])):
                done.add(matches[0])
                break
    return ([path for path in resolved if path in done],
            ["/".join(stems[path].split("/")[-3:]) for path in resolved if path not in done])


class _Progress:
    """What ``database analyze`` has reported so far."""

    def __init__(self, runner: ModuleType) -> None:
        self.runner, self.lock = runner, threading.Lock()
        self.queries: list[dict[str, object]] = []
        self.finished: dict[str, None] = {}
        self.count, self.expected = 0, None
        self.truncated = False
        self.last = time.monotonic()

    def read(self, stream: Any) -> None:
        runner = self.runner
        for line in stream:
            sys.stderr.write(line)
            text = line.strip()
            evaluated, cached = runner._EVALUATED.match(text), runner._CACHED.match(text)
            matched = evaluated or cached
            if matched is None:
                continue
            key = runner._query_key(matched.group(4 if evaluated else 3))
            row = {"ordinal": int(matched.group(1)), "query": key, "cached": evaluated is None,
                   "eval_ms": runner._duration_ms(evaluated.group(3)) if evaluated else 0}
            with self.lock:
                self.expected = max(self.expected or 0, int(matched.group(2)))
                self.finished[key] = None
                self.count += 1
                self.last = time.monotonic()
                if len(self.queries) < runner.QUERY_TIMINGS_LIMIT:
                    self.queries.append(row)
                else:
                    self.truncated = True

    def stop_reason(self, *, now: float, stall_at: float, stop_at: float) -> str | None:
        """Why to stop, or ``None``. A set with nothing finished has nothing to keep; a set with
        everything finished is only writing its results."""
        with self.lock:
            idle = now - self.last
            if not self.count or self.count >= (self.expected or 0) or idle < min(SETTLE_SECONDS, stall_at):
                return None
        return "stalled" if idle >= stall_at else "time_limit" if now >= stop_at else None

    def timings(self) -> dict[str, object]:
        with self.lock:
            return {"schema": self.runner.QUERY_TIMINGS_SCHEMA, "expected_query_count": self.expected,
                    "queries": list(self.queries), "truncated": self.truncated}


def _resolve_queries(codeql: str, suite: str, *, cwd: Path, environment: dict[str, str] | None) -> list[str]:
    resolved = subprocess.run([codeql, "resolve", "queries", "--format=json", suite], cwd=cwd,
                              env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=False)
    if resolved.returncode != 0:
        raise RuntimeError(f"CodeQL query set could not be listed: exit {resolved.returncode}")
    paths = json.loads(resolved.stdout.decode("utf-8"))
    if not isinstance(paths, list) or not all(isinstance(path, str) for path in paths):
        raise RuntimeError("CodeQL query set listing is invalid")
    return paths


def select_queries(argv: Sequence[str], *, cwd: Path, environment: dict[str, str] | None, policy: ModuleType,
                   document: Mapping[str, Any]) -> tuple[list[str], int]:
    """Narrow a ``database analyze`` command to the rules the policy keeps, record the others, and add
    the policy's threat models."""
    argv = list(argv)
    paths = _resolve_queries(argv[0], argv[4], cwd=cwd, environment=environment)
    if not paths:
        raise RuntimeError("the CodeQL query set is empty")
    keep, record = policy.select(paths, document)
    if len(keep) < len(paths):
        suite = cwd / SELECTED_SUITE_NAME
        suite.write_text(json.dumps([{"query": path} for path in keep], ensure_ascii=False, indent=0) + "\n",
                         encoding="utf-8", newline="\n")
        listed = _resolve_queries(argv[0], str(suite), cwd=cwd, environment=environment)
        if {os.path.realpath(path) for path in listed} != {os.path.realpath(path) for path in keep}:
            raise RuntimeError("the narrowed CodeQL query set does not list the selected queries")
        argv[4] = str(suite)
    print(f"codeql-runner: minimum query level {record['minimum_level']}: running {len(keep)} of "
          f"{len(paths)} queries", file=sys.stderr, flush=True)
    output = Path(argv[argv.index("--output") + 1])
    (output.parent / policy.SELECTION_NAME).write_text(
        json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
    argv.extend(f"--threat-model={name}" for name in document.get("threat_models", ()))
    return argv, len(keep)


def _interpret(argv: Sequence[str], *, finished: Sequence[str], cwd: Path,
               environment: dict[str, str]) -> tuple[list[str], int]:
    """Write SARIF for the finished queries only. ``interpret-results`` never evaluates a query."""
    codeql, database, suite = argv[0], argv[3], argv[4]
    # The threat model matters only while a query is evaluated.
    options = [option for option in argv[5:] if not option.startswith("--threat-model=")]
    paths = _resolve_queries(codeql, suite, cwd=cwd, environment=environment)
    results = Path(database) / "results"
    written = [key for key in finished if (results / f"{key}.bqrs").is_file()
               and (results / f"{key}.bqrs").stat().st_size > 0]
    keep, unfinished = split_queries(paths, written)
    if not keep:
        raise RuntimeError("no finished CodeQL query left a result")
    memory = options[options.index("--ram") + 1]
    del options[options.index("--ram"):options.index("--ram") + 2]
    options.remove("--no-download")
    completed = subprocess.run(
        [codeql, "database", "interpret-results", f"-J=-Xmx{int(memory)}m", *options, "--", database, *keep],
        cwd=cwd, env=environment, stdin=subprocess.DEVNULL, check=False)
    if completed.returncode != 0:
        raise RuntimeError(f"CodeQL finished results could not be written: exit {completed.returncode}")
    return unfinished, len(paths)


def run_analyze(argv: list[str], *, cwd: Path, environment: dict[str, str], timings: Path,
                runner: ModuleType, batch: ModuleType, started: float, stall_seconds: float,
                stop_after: float, policy: ModuleType, document: Mapping[str, Any],
                poll_seconds: float = 5.0) -> None:
    """The image runner's analyze step, for the selected rules, which also ends a set that is stuck
    or out of time."""
    argv, selected = select_queries(argv, cwd=cwd, environment=environment, policy=policy, document=document)
    process = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, text=True, errors="replace",
                               start_new_session=not WINDOWS)
    progress = _Progress(runner)
    if not selected:
        progress.expected = 0
    reader = threading.Thread(target=progress.read, args=(process.stderr,), daemon=True)
    reader.start()
    reason = None
    try:
        while True:
            try:
                code = process.wait(timeout=poll_seconds)
                break
            except subprocess.TimeoutExpired:
                reason = progress.stop_reason(now=time.monotonic(), stall_at=stall_seconds,
                                              stop_at=started + stop_after)
            if reason is not None:
                batch._terminate_process_group(process, grace_seconds=30.0)
                code = 0
                break
        reader.join(timeout=30.0)
    finally:
        timings.write_text(json.dumps(progress.timings(), sort_keys=True, separators=(",", ":")) + "\n",
                           encoding="utf-8", newline="\n")
    if code != 0:
        raise RuntimeError(f"CodeQL child process exited {code}")
    if reason is None:
        return
    print(f"codeql-runner: stopping the query set ({reason}); keeping "
          f"{len(progress.finished)} of {progress.expected} queries", file=sys.stderr, flush=True)
    unfinished, total = _interpret(argv, finished=list(progress.finished), cwd=cwd, environment=environment)
    record = {"schema": UNFINISHED_SCHEMA, "reason": reason, "stall_seconds": int(stall_seconds),
              "expected_query_count": total, "unfinished": unfinished}
    output = Path(argv[argv.index("--output") + 1])
    (output.parent / UNFINISHED_NAME).write_text(
        json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")


def load_unfinished(path: Path) -> dict[str, Any] | None:
    """The record of queries that did not finish, or ``None`` when the whole set finished."""
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > UNFINISHED_BYTES_LIMIT:
        raise ValueError("CodeQL unfinished-query record is invalid")
    value = json.loads(path.read_text(encoding="utf-8"))
    names = value.get("unfinished") if isinstance(value, dict) else None
    if (not isinstance(value, dict) or value.get("schema") != UNFINISHED_SCHEMA
            or value.get("reason") not in _REASONS or not isinstance(names, list)
            or not all(isinstance(name, str) and name for name in names)
            or any(type(value.get(key)) is not int or value[key] < 1
                   for key in ("stall_seconds", "expected_query_count"))
            or len(names) >= value["expected_query_count"]):
        raise ValueError("CodeQL unfinished-query record is invalid")
    return value


def unfinished_gap(record: Mapping[str, Any]) -> str | None:
    names = record["unfinished"]
    if not names:
        return None
    more = f" and {len(names) - _GAP_NAMES} more" if len(names) > _GAP_NAMES else ""
    return (f"queries_unfinished: {len(names)} of {record['expected_query_count']} CodeQL queries did not "
            f"finish, so what they look for was not checked "
            f"({_REASONS[record['reason']].format(**record)}): {', '.join(names[:_GAP_NAMES])}{more}")


def main(argv: Sequence[str] | None = None) -> int:
    started = time.monotonic()
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stall-seconds", type=int, required=True)
    parser.add_argument("--stop-after-seconds", type=int, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    options = parser.parse_args(argv)
    if WINDOWS:
        for stream in (sys.stdout, sys.stderr):
            stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")
    runner = _load("codeql_image_runner", Path(IMAGE_RUNNER))
    try:
        parsed = runner.parser().parse_args(options.command)
        if parsed.action != "query":
            raise ValueError("the staged CodeQL runner supports only the query action")
        policy = _load("codeql_query_policy", Path(__file__).with_name(POLICY_MODULE_NAME))
        document = policy.read_policy(Path(__file__).with_name(policy.POLICY_NAME))
        if hasattr(runner, "_run_analyze"):
            batch = _load("codeql_batch_export", Path(__file__).with_name("batch_export.py"))

            def analyze(command: list[str], **keywords: Any) -> None:
                run_analyze(command, runner=runner, batch=batch, started=started,
                            stall_seconds=options.stall_seconds, stop_after=options.stop_after_seconds,
                            policy=policy, document=document, **keywords)

            runner._run_analyze = analyze
        else:
            # Images older than the analyze step start the same command through ``_run``.
            run = runner._run

            def run_selected(command: Sequence[str], **keywords: Any) -> Any:
                if list(command[1:3]) == ["database", "analyze"]:
                    command, _selected = select_queries(command, cwd=keywords["cwd"], policy=policy,
                                                        environment=keywords["environment"], document=document)
                return run(command, **keywords)

            runner._run = run_selected
        runner.query(parsed)
    except Exception as exc:
        print(f"codeql-runner: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    finally:
        runner._make_host_accessible()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
