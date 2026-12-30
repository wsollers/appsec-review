#!/usr/bin/env python3
"""Batched CodeQL graph-export runner with per-query isolation fallback.

This module uses only the Python standard library so it can both be imported
directly by ``appsec_review.jobs.job_codeql_analysis`` (and offline unit tests)
and be executed standalone inside the CodeQL runtime container at
``/scratch/export/_batch_export_runner.py`` (``C:\\scratch\\export`` in the Windows container).
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import csv
import hashlib
import inspect
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import signal
import subprocess
import sys
import threading
import time
from typing import Any


WINDOWS = os.name == "nt"
CODEQL = r"C:\codeql\codeql.exe" if WINDOWS else "/opt/codeql/codeql"
SCRATCH_ROOT = Path(r"C:\scratch" if WINDOWS else "/scratch")
COMPILE_CACHE = Path(r"C:\codeql-cache" if WINDOWS else "/codeql-cache")
EXPORT_SCHEMA = "appsec-review/codeql-graph-export/1"
EXPORT_MANIFEST_SCHEMA = "appsec-review/codeql-graph-export-manifest/1"
EXPORT_COLUMNS_SCHEMA = "appsec-review/codeql-graph-export-columns/1"
EXPORT_SCOPE_MODES = ("whole_program", "seeded")
DEFAULT_BATCH_TIMEOUT_FRACTION = 0.9
MEASURE_TIMEOUT_FRACTION = 0.5
MINIMUM_REDUCED_DEPTH = 1
BROAD_SEED_FUNCTIONS = 100
SEEDED_REQUIRED_REPORTS = frozenset({"seed_functions", "neighborhood"})
_COLUMN_TYPES: dict[str, type] = {"string": str, "int": int}

_COMPILED = re.compile(r"^Done \[\d+/\d+ comp (?:(\d+)m)?([\d.]+)s\] (\S+?)\.?$")
_EVALUATED = re.compile(
    r"^\[(\d+)/(\d+) eval ([\dhms.]+)\] Evaluation done; writing results to (\S+?)\.?$"
)
_CACHED = re.compile(r"^\[(\d+)/(\d+)\] Found in cache: (\S+?)\.?$")
_DURATION = re.compile(r"(?:(\d+)h)?(?:(\d+)m(?!s))?(?:([\d.]+)s)?")


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _safe_relative(value: str) -> Path:
    logical = PurePosixPath(value)
    if not logical.parts or logical.is_absolute() or ".." in logical.parts:
        raise ValueError("CodeQL path is invalid")
    return Path(*logical.parts)


def _scratch_path(scratch: Path, value: str, *, strict: bool) -> Path:
    path = (scratch / _safe_relative(value)).resolve(strict=strict)
    if scratch not in path.parents:
        raise ValueError("CodeQL export path escaped scratch")
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    # Like appsec_review.storage.whole_file, which the container doesn't have: reading into memory that
    # is already in use is much faster on some hosts. Repeating a byte writes to the whole buffer.
    buffer = memoryview(bytearray(b"\0") * (256 * 1024))
    with path.open("rb", buffering=0) as stream:
        while size := stream.readinto(buffer):
            digest.update(buffer[:size])
    return digest.hexdigest()


def _duration_ms(token: str) -> int | None:
    if token.endswith("ms") and token[:-2].isdigit():
        return int(token[:-2])
    matched = _DURATION.fullmatch(token)
    if not token or matched is None:
        return None
    hours, minutes, seconds = matched.groups()
    return int(
        round((int(hours or 0) * 3600 + int(minutes or 0) * 60 + float(seconds or 0)) * 1000)
    )


def _environment(scratch_root: Path | None = None) -> dict[str, str]:
    value = dict(os.environ)
    home = (scratch_root or SCRATCH_ROOT) / ".codeql-home"
    value.update(
        {"HOME": str(home), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
    )
    if WINDOWS:
        value["USERPROFILE"] = str(home)
    home.mkdir(parents=True, exist_ok=True)
    cache = COMPILE_CACHE
    if cache.is_dir():
        link = home / ".codeql" / "compile-cache"
        link.parent.mkdir(parents=True, exist_ok=True)
        if not os.path.lexists(link):
            if WINDOWS:
                import _winapi

                _winapi.CreateJunction(str(cache), str(link))
            else:
                link.symlink_to(cache)
    return value


def _run(argv: list[str], *, cwd: Path, environment: dict[str, str]) -> None:
    completed = subprocess.run(
        argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL, check=False
    )
    if completed.returncode != 0:
        raise RuntimeError(f"CodeQL child process exited {completed.returncode}")


def _capture(argv: list[str], *, cwd: Path, environment: dict[str, str]) -> bytes:
    completed = subprocess.run(
        argv,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"CodeQL child process exited {completed.returncode}")
    return completed.stdout


def _run_compile(argv: list[str], *, cwd: Path, environment: dict[str, str]) -> dict[str, float]:
    process = subprocess.Popen(
        argv,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    seconds: dict[str, float] = {}
    assert process.stderr is not None
    for line in process.stderr:
        sys.stderr.write(line)
        matched = _COMPILED.match(line.strip())
        if matched:
            seconds[Path(matched.group(3)).name] = int(matched.group(1) or 0) * 60 + float(
                matched.group(2)
            )
    if process.wait() != 0:
        raise RuntimeError(f"CodeQL child process exited {process.returncode}")
    return seconds


def _terminate_process_group(
    process: subprocess.Popen[Any], *, grace_seconds: float = 5.0
) -> None:
    """Terminate and reap the CodeQL CLI and child JVM process group (SIGTERM -> SIGKILL)."""
    pgid: int | None = None
    if WINDOWS:
        # terminate() ends only the launcher and would leave its JVM holding the database.
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], check=False,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif hasattr(os, "killpg"):
        try:
            pgid = os.getpgid(process.pid)
            os.killpg(pgid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.terminate()
            except OSError:
                pass
    else:
        try:
            process.terminate()
        except OSError:
            pass
    try:
        process.wait(timeout=max(0.02, float(grace_seconds)))
    except subprocess.TimeoutExpired:
        pass
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    if process.poll() is None:
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _run_process(
    argv: list[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    timeout_seconds: float | None = None,
) -> tuple[int, dict[str, int], bool]:
    """Run ``codeql database run-queries`` in an isolated process group with optional inner deadline."""
    process = subprocess.Popen(
        argv,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=(os.name != "nt"),
    )
    timings_by_name: dict[str, int] = {}
    assert process.stderr is not None

    def _drain_stderr() -> None:
        assert process.stderr is not None
        for line in process.stderr:
            sys.stderr.write(line)
            text = line.strip()
            evaluated = _EVALUATED.match(text)
            if evaluated is not None:
                raw_target = evaluated.group(4).rstrip(".").replace("\\", "/")
                dur = _duration_ms(evaluated.group(3))
                if dur is not None:
                    stem = PurePosixPath(raw_target).stem
                    timings_by_name[f"{stem}.ql"] = dur
                    timings_by_name[raw_target] = dur
                continue
            cached = _CACHED.match(text)
            if cached is not None:
                raw_target = cached.group(3).rstrip(".").replace("\\", "/")
                if raw_target.endswith(".bqrs"):
                    stem = PurePosixPath(raw_target).stem
                    timings_by_name[f"{stem}.ql"] = 0
                    timings_by_name[raw_target] = 0

    reader = threading.Thread(target=_drain_stderr, name="codeql-export-stderr", daemon=True)
    reader.start()
    timed_out = False
    if timeout_seconds is None:
        code = process.wait()
        reader.join(timeout=5.0)
        return code, timings_by_name, False
    try:
        code = process.wait(timeout=max(0.001, float(timeout_seconds)))
    except subprocess.TimeoutExpired:
        timed_out = True
        grace = min(5.0, max(0.05, float(timeout_seconds) * 0.25))
        _terminate_process_group(process, grace_seconds=grace)
        code = process.returncode if process.returncode is not None else 124
    reader.join(timeout=2.0)
    if timed_out and code == 0:
        code = 124
    return code, timings_by_name, timed_out


def _run_queries_process(
    argv: list[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    timeout_seconds: float | None = None,
) -> tuple[int, dict[str, int]]:
    """Run ``codeql database run-queries`` streaming stderr and extracting per-query eval_ms."""
    code, timings, _ = _run_process(
        argv, cwd=cwd, environment=environment, timeout_seconds=timeout_seconds
    )
    return code, timings


_DEFAULT_RUN = _run


def export_queries(columns: dict[str, Any], language: str) -> list[dict[str, Any]]:
    """Return the validated ordered export queries for ``language``."""
    if (
        columns.get("schema") != EXPORT_COLUMNS_SCHEMA
        or columns.get("export_schema") != EXPORT_SCHEMA
    ):
        raise ValueError("CodeQL export columns contract is unsupported")
    queries = columns["languages"][language]["queries"]
    if not isinstance(queries, list) or not queries:
        raise ValueError("CodeQL export columns contract has no queries")
    seen: set[str] = set()
    for item in queries:
        names = [column["name"] for column in item["columns"]]
        if (
            item["query_id"] in seen
            or item["result_set"] != item["query_id"]
            or not names
            or len(set(names)) != len(names)
            or any(column["type"] not in _COLUMN_TYPES for column in item["columns"])
        ):
            raise ValueError("CodeQL export columns contract is invalid")
        seen.add(item["query_id"])
    return queries


def decoded_tuples(decoded: dict[str, Any], result_set: str) -> list[Any]:
    """Extract tuple rows of ``result_set`` from ``codeql bqrs decode --format=json`` output."""
    value = decoded.get(result_set, decoded)
    tuples = value.get("tuples") if isinstance(value, dict) else None
    if not isinstance(tuples, list):
        raise ValueError(f"CodeQL decoded result set {result_set} is invalid")
    return tuples


def export_document(
    query: dict[str, Any],
    tuples: list[Any],
    *,
    total_rows: int,
    row_limit: int,
    bqrs_sha256: str,
) -> dict[str, Any]:
    """Build one ``appsec-review/codeql-graph-export/1`` object from decoded BQRS tuples."""
    columns = query["columns"]
    if len(tuples) > row_limit or total_rows < len(tuples):
        raise ValueError(f"CodeQL export {query['query_id']} decoded more rows than its bound")
    rows: list[list[Any]] = []
    for row in tuples:
        if not isinstance(row, list) or len(row) != len(columns):
            raise ValueError(f"CodeQL export {query['query_id']} row does not match its columns")
        for cell, column in zip(row, columns):
            expected = _COLUMN_TYPES[column["type"]]
            if isinstance(cell, bool) or not isinstance(cell, expected):
                raise ValueError(
                    f"CodeQL export {query['query_id']} column {column['name']} is not "
                    f"a primitive {column['type']}"
                )
        rows.append(list(row))
    rows.sort(key=lambda row: tuple(str(value) for value in row))
    return {
        "schema": EXPORT_SCHEMA,
        "query_id": query["query_id"],
        "columns": [column["name"] for column in columns],
        "rows": rows,
        "row_count": total_rows,
        "truncated": total_rows > len(rows),
        "bqrs_sha256": bqrs_sha256,
    }


def _read_export_scope(scope_path: Path, seeds_path: Path) -> dict[str, Any]:
    with scope_path.open(newline="", encoding="utf-8") as stream:
        scope_rows = [row for row in csv.reader(stream) if row]
    if len(scope_rows) != 1 or len(scope_rows[0]) != 2:
        raise ValueError("CodeQL export scope file must hold exactly one <mode>,<depth> row")
    mode, depth_text = scope_rows[0]
    if mode not in EXPORT_SCOPE_MODES or not depth_text.isascii() or not depth_text.isdigit():
        raise ValueError("CodeQL export scope file has an unsupported mode or depth")
    with seeds_path.open(newline="", encoding="utf-8") as stream:
        seed_rows = [row for row in csv.reader(stream) if row]
    seeds: set[tuple[str, int, int]] = set()
    for row in seed_rows:
        if (
            len(row) != 3
            or not row[0]
            or any(not value.isascii() or not value.isdigit() for value in row[1:])
            or not 1 <= int(row[1]) <= int(row[2])
        ):
            raise ValueError("CodeQL export seeds file rows must be <path>,<start_line>,<end_line>")
        seeds.add((row[0], int(row[1]), int(row[2])))
    if mode == "whole_program" and seeds:
        raise ValueError("CodeQL export seeds file must be empty in whole_program mode")
    return {"mode": mode, "depth": int(depth_text), "seed_count": len(seeds)}


def _verify_export_pack(entry: dict[str, Any], pack: Path, columns_path: Path) -> None:
    suite = pack / _safe_relative(entry["query_suite"])
    if not pack.is_dir() or pack.is_symlink() or any(
        not path.is_file() or path.is_symlink()
        for path in (pack / "qlpack.yml", suite, columns_path)
    ):
        raise ValueError("supplied CodeQL export pack is unavailable")


def _compile_pack(
    codeql_bin: str,
    pack: Path,
    query_files: Sequence[str],
    *,
    threads: int,
    ram: int,
    scratch: Path,
    environment: dict[str, str],
    compile_fn: Callable[..., dict[str, float]],
) -> tuple[dict[str, float], int]:
    started = time.monotonic()
    seconds = compile_fn(
        [
            codeql_bin,
            "query",
            "compile",
            "--threads",
            str(threads),
            "--ram",
            str(ram),
            "--",
            *(str(pack / _safe_relative(file)) for file in query_files),
        ],
        cwd=scratch,
        environment=environment,
    )
    return seconds, max(0, int((time.monotonic() - started) * 1000))


def _accepts_timeout_kwarg(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == "timeout_seconds":
            return True
    return False


def _invoke_run_queries(
    argv: list[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    run_fn: Callable[..., None] | None,
    timeout_seconds: float | None = None,
) -> tuple[int, dict[str, int], str | None, bool]:
    """Execute one ``database run-queries`` command, returning ``(exit_code, timings, error_msg, timed_out)``."""
    effective_run = run_fn if run_fn is not None else (_run if _run is not _DEFAULT_RUN else None)
    if effective_run is not None:
        try:
            if timeout_seconds is not None and _accepts_timeout_kwarg(effective_run):
                effective_run(argv, cwd=cwd, environment=environment, timeout_seconds=timeout_seconds)
            else:
                effective_run(argv, cwd=cwd, environment=environment)
            return 0, {}, None, False
        except (subprocess.TimeoutExpired, TimeoutError) as exc:
            detail = str(exc) or f"CodeQL child process timed out after {timeout_seconds}s"
            return 124, {}, detail, True
        except subprocess.CalledProcessError as exc:
            return exc.returncode or 1, {}, str(exc), False
        except RuntimeError as exc:
            text = str(exc)
            is_timeout = "timed out" in text.lower()
            matched = re.search(r"exited\s+(-?\d+)", text)
            code = int(matched.group(1)) if matched else (124 if is_timeout else 1)
            return (code if code != 0 else 1), {}, text, is_timeout
    code, timings, timed_out = _run_process(
        argv, cwd=cwd, environment=environment, timeout_seconds=timeout_seconds
    )
    error_msg = (
        f"CodeQL child process timed out after {timeout_seconds:.1f}s"
        if timed_out and timeout_seconds is not None
        else ("CodeQL child process timed out" if timed_out else (None if code == 0 else f"CodeQL child process exited {code}"))
    )
    return code, timings, error_msg, timed_out


def _bqrs_valid_for_queries(
    bqrs: Path,
    file_queries: Sequence[dict[str, Any]],
    *,
    codeql_bin: str,
    scratch: Path,
    environment: dict[str, str],
    capture_fn: Callable[..., bytes],
) -> dict[str, Any] | None:
    if not bqrs.is_file() or bqrs.is_symlink():
        return None
    try:
        if bqrs.stat().st_size <= 0:
            return None
        info = json.loads(
            capture_fn(
                [codeql_bin, "bqrs", "info", "--format=json", "--", str(bqrs)],
                cwd=scratch,
                environment=environment,
            )
        )
    except (OSError, ValueError, RuntimeError):
        return None
    if not isinstance(info, dict):
        return None
    result_sets = info.get("result-sets", ())
    if not isinstance(result_sets, list):
        return None
    for query in file_queries:
        sets = [item for item in result_sets if isinstance(item, dict) and item.get("name") == query["result_set"]]
        if len(sets) != 1 or len(sets[0].get("columns", ())) != len(query["columns"]):
            return None
        total = sets[0].get("rows")
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            return None
    return info


def _run_queries_argv(
    codeql_bin: str,
    args: argparse.Namespace,
    external: Sequence[str],
    database: Path,
    pack: Path,
    files: Sequence[str],
) -> list[str]:
    return [
        codeql_bin,
        "database",
        "run-queries",
        "--threads",
        str(args.threads),
        "--ram",
        str(args.ram),
        *external,
        "--",
        str(database),
        *(str(pack / _safe_relative(file)) for file in files),
    ]


def functions_by_depth(query: dict[str, Any], tuples: Sequence[Any]) -> dict[int, int]:
    """Count the distinct functions of a decoded ``neighborhood`` result at their smallest depth."""
    names = [column["name"] for column in query["columns"]]
    depth_index = names.index("depth")
    nearest: dict[tuple[Any, ...], int] = {}
    for row in tuples:
        if not isinstance(row, list) or len(row) != len(names):
            raise ValueError("CodeQL neighborhood row does not match its columns")
        depth = row[depth_index]
        if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
            raise ValueError("CodeQL neighborhood depth is invalid")
        key = tuple(value for index, value in enumerate(row) if index != depth_index)
        nearest[key] = min(depth, nearest.get(key, depth))
    counts: dict[int, int] = {}
    for depth in nearest.values():
        counts[depth] = counts.get(depth, 0) + 1
    return dict(sorted(counts.items()))


def depth_within_limit(counts: dict[int, int], *, requested: int, max_functions: int) -> int:
    """Largest depth whose neighborhood holds at most ``max_functions``, never below one call step."""
    for depth in range(requested, MINIMUM_REDUCED_DEPTH, -1):
        if sum(count for level, count in counts.items() if level <= depth) <= max_functions:
            return depth
    return min(requested, MINIMUM_REDUCED_DEPTH)


def _reduced_depth(
    counts: dict[int, int] | None, *, requested: int, used: int, max_functions: int, detail: str = ""
) -> dict[str, Any]:
    """Manifest record of a neighborhood exported at a smaller depth than configured."""
    value: dict[str, Any] = {
        "requested": requested,
        "used": used,
        "function_limit": max_functions,
    }
    if counts is None:
        reason = f"the neighborhood could not be measured ({detail})"
    else:
        total = sum(counts.values())
        left_out = sum(count for level, count in counts.items() if level > used)
        value["functions_by_depth"] = {str(level): count for level, count in counts.items()}
        value["functions_left_out"] = left_out
        reason = (
            f"{total} functions lie within {requested} call steps of the seeds, over the limit of "
            f"{max_functions}; {left_out} functions left out"
        )
    value["gap"] = (
        f"seed_depth_reduced: CodeQL graph export used depth {used} instead of {requested}: {reason}"
    )
    return value


def broad_seeds(query: dict[str, Any], tuples: Sequence[Any]) -> dict[tuple[str, int, int], int]:
    """Seed lines that match more than ``BROAD_SEED_FUNCTIONS`` functions, with their counts."""
    names = [column["name"] for column in query["columns"]]
    key_columns = [names.index(name) for name in ("seed_path", "seed_start_line", "seed_end_line")]
    counts: dict[tuple[str, int, int], int] = {}
    for row in tuples:
        if not isinstance(row, list) or len(row) != len(names):
            raise ValueError("CodeQL seed function row does not match its columns")
        path, start, end = (row[index] for index in key_columns)
        counts[(path, start, end)] = counts.get((path, start, end), 0) + 1
    return {seed: count for seed, count in sorted(counts.items()) if count > BROAD_SEED_FUNCTIONS}


def _without_seeds(seeds_path: Path, dropped: Sequence[tuple[str, int, int]]) -> list[list[str]]:
    with seeds_path.open(newline="", encoding="utf-8") as stream:
        return [
            row
            for row in csv.reader(stream)
            if row and (row[0], int(row[1]), int(row[2])) not in dropped
        ]


def export(
    args: argparse.Namespace,
    scratch: Path | None = None,
    *,
    codeql_bin: str | None = None,
    run_fn: Callable[..., None] | None = None,
    compile_fn: Callable[..., dict[str, float]] | None = None,
    capture_fn: Callable[..., bytes] | None = None,
    env_fn: Callable[[], dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Run all graph-export queries in a single batched ``database run-queries`` pass per DB.

    With ``--max-functions``, a seeded export first runs only its two report queries. When the
    configured depth reaches more functions than that, every query runs at the largest depth that
    fits and the reduction is a named gap; otherwise the two results are kept. When even one call
    step reaches too many, seed lines that match over ``BROAD_SEED_FUNCTIONS`` functions are left
    out too. Such a line sits in a template with thousands of instances; the instances that other
    seeds use stay within one call step of those seeds.

    A batch that times out keeps every finished ``.bqrs``, then gives all unfinished queries the
    whole remaining time in one second pass, because separate processes would each recompute the
    program-wide stages the queries share. A batch that fails for another reason falls back to
    per-query ``database run-queries``, so a single broken query is isolated as a named gap
    without blinding the remaining graph-export families.
    """
    resolved_codeql = codeql_bin or CODEQL
    effective_compile = compile_fn or _run_compile
    effective_capture = capture_fn or _capture
    effective_decode_run = run_fn or _run
    scratch_root = (scratch or SCRATCH_ROOT).resolve(strict=True)
    effective_env = env_fn or (lambda: _environment(scratch_root))
    database_path = _scratch_path(scratch_root, args.database, strict=True)
    pack = _scratch_path(scratch_root, args.pack, strict=True)
    columns_path = _scratch_path(scratch_root, args.columns, strict=True)
    lock_path = _scratch_path(scratch_root, args.asset_lock, strict=True)
    output = _scratch_path(scratch_root, args.output_dir, strict=False)
    scope_path = _scratch_path(scratch_root, args.scope_file, strict=True)
    seeds_path = _scratch_path(scratch_root, args.seeds_file, strict=True)
    if args.row_limit < 1 or args.max_bytes < 1:
        raise ValueError("CodeQL export bounds must be positive")
    raw_batch_timeout = getattr(args, "batch_timeout_seconds", None)
    raw_export_timeout = getattr(args, "export_timeout_seconds", None)
    for raw_t in (raw_batch_timeout, raw_export_timeout):
        if raw_t is not None and (
            isinstance(raw_t, bool)
            or not isinstance(raw_t, (int, float))
            or not math.isfinite(float(raw_t))
            or float(raw_t) <= 0
        ):
            raise ValueError("CodeQL export timeout bounds must be positive numbers")
    max_functions = getattr(args, "max_functions", None)
    if max_functions is not None and (
        isinstance(max_functions, bool) or not isinstance(max_functions, int) or max_functions < 1
    ):
        raise ValueError("CodeQL export function limit must be a positive integer")
    export_started = time.monotonic()
    outer_timeout: float | None = (
        float(raw_export_timeout)
        if raw_export_timeout is not None
        else (
            float(raw_batch_timeout) / DEFAULT_BATCH_TIMEOUT_FRACTION
            if raw_batch_timeout is not None
            else None
        )
    )
    batch_timeout: float | None = (
        float(raw_batch_timeout)
        if raw_batch_timeout is not None
        else (
            max(1.0, float(outer_timeout) * DEFAULT_BATCH_TIMEOUT_FRACTION)
            if outer_timeout is not None
            else None
        )
    )
    if batch_timeout is not None and outer_timeout is not None and batch_timeout > outer_timeout:
        raise ValueError("CodeQL inner batch timeout cannot exceed outer export timeout")
    outer_deadline: float | None = (
        export_started + outer_timeout if outer_timeout is not None else None
    )
    decode_reserve: float = (
        min(60.0, max(0.05, outer_timeout * 0.08)) if outer_timeout is not None else 0.0
    )
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    if lock.get("schema") != "appsec-review/codeql-assets-lock/2":
        raise ValueError("CodeQL asset lock schema is unsupported")
    entry = lock.get("export_query_packs", {}).get(args.language)
    if not isinstance(entry, dict):
        raise ValueError(f"CodeQL asset lock has no {args.language} export pack")
    _verify_export_pack(entry, pack, columns_path)
    scope = _read_export_scope(scope_path, seeds_path)
    queries = export_queries(json.loads(columns_path.read_text(encoding="utf-8")), args.language)
    if output.exists() and any(output.iterdir()):
        raise ValueError("CodeQL export output directory is not empty")
    output.mkdir(parents=True, exist_ok=True)
    environment = effective_env()

    query_files = list(dict.fromkeys(query["query_file"] for query in queries))
    queries_by_file: dict[str, list[dict[str, Any]]] = {}
    for query in queries:
        queries_by_file.setdefault(query["query_file"], []).append(query)

    if getattr(args, "precompiled", False):
        compile_seconds, compile_ms = {}, 0
    else:
        compile_seconds, compile_ms = _compile_pack(
            resolved_codeql,
            pack,
            query_files,
            threads=args.threads,
            ram=args.ram,
            scratch=scratch_root,
            environment=environment,
            compile_fn=effective_compile,
        )

    external = [
        f"--external=exportScope={scope_path}",
        f"--external=exportSeed={seeds_path}",
    ]
    results = database_path / "results" / Path(*PurePosixPath(entry["query_pack"]).parts)
    evaluate_ms: dict[str, int] = {}
    info_cache: dict[Path, dict[str, Any]] = {}
    sha_cache: dict[Path, str] = {}
    failed_files: dict[str, dict[str, Any]] = {}
    salvaged_files: list[str] = []
    fallback_gaps: list[str] = []
    batch_fallback = False
    reduced_depth: dict[str, Any] | None = None
    reduced_scope_path = output / ".scope.csv"
    reduced_seeds_path = output / ".seeds.csv"
    pending_files = list(query_files)

    if max_functions is not None and scope["mode"] == "seeded" and scope["depth"] > MINIMUM_REDUCED_DEPTH:
        report_files = [
            file
            for file in query_files
            if any(query["query_id"] in SEEDED_REQUIRED_REPORTS for query in queries_by_file[file])
        ]
        measure_started = time.monotonic()
        _, measure_timings, measure_error, measure_timed_out = _invoke_run_queries(
            _run_queries_argv(resolved_codeql, args, external, database_path, pack, report_files),
            cwd=scratch_root,
            environment=environment,
            run_fn=run_fn,
            timeout_seconds=None if batch_timeout is None else batch_timeout * MEASURE_TIMEOUT_FRACTION,
        )
        measure_elapsed = max(0, int((time.monotonic() - measure_started) * 1000))
        measured: dict[str, dict[str, Any]] = {}
        for file in report_files:
            valid_info = _bqrs_valid_for_queries(
                results / _safe_relative(file).with_suffix(".bqrs"),
                queries_by_file[file],
                codeql_bin=resolved_codeql,
                scratch=scratch_root,
                environment=environment,
                capture_fn=effective_capture,
            )
            if valid_info is not None:
                measured[file] = valid_info

        def measured_rows(query_id: str) -> tuple[dict[str, Any], list[Any]] | None:
            query = next((item for item in queries if item["query_id"] == query_id), None)
            if query is None or query["query_file"] not in measured:
                return None
            total = next(
                item["rows"]
                for item in measured[query["query_file"]]["result-sets"]
                if item.get("name") == query["result_set"]
            )
            if not total:
                return query, []
            measured_path = output / f".{query_id}.measured.json"
            effective_decode_run(
                [
                    resolved_codeql,
                    "bqrs",
                    "decode",
                    "--format=json",
                    "--result-set",
                    query["result_set"],
                    "--rows",
                    str(total),
                    "--output",
                    str(measured_path),
                    "--",
                    str(results / _safe_relative(query["query_file"]).with_suffix(".bqrs")),
                ],
                cwd=scratch_root,
                environment=environment,
            )
            rows = decoded_tuples(
                json.loads(measured_path.read_text(encoding="utf-8")), query["result_set"]
            )
            measured_path.unlink()
            return query, rows

        neighborhood = measured_rows("neighborhood")
        counts = None if neighborhood is None else functions_by_depth(*neighborhood)
        used_depth = scope["depth"]
        if counts is not None:
            used_depth = depth_within_limit(
                counts, requested=scope["depth"], max_functions=max_functions
            )
        elif measure_timed_out:
            used_depth = MINIMUM_REDUCED_DEPTH
        if used_depth < scope["depth"]:
            reduced_depth = _reduced_depth(
                counts,
                requested=scope["depth"],
                used=used_depth,
                max_functions=max_functions,
                detail=measure_error or "timed out",
            )
            fallback_gaps.append(reduced_depth["gap"])
            reduced_scope_path.write_bytes(f"{scope['mode']},{used_depth}\n".encode("ascii"))
            external[0] = f"--external=exportScope={reduced_scope_path}"
        if counts is not None and sum(
            count for level, count in counts.items() if level <= used_depth
        ) > max_functions:
            seed_functions = measured_rows("seed_functions")
            broad = {} if seed_functions is None else broad_seeds(*seed_functions)
            kept_seeds = _without_seeds(seeds_path, tuple(broad))
            if broad and kept_seeds:
                fallback_gaps.append(
                    f"broad_seeds_left_out: {len(broad)} seed lines each match more than "
                    f"{BROAD_SEED_FUNCTIONS} functions ({sum(broad.values())} in total); only the "
                    "functions within the export depth of another seed are exported"
                )
                with reduced_seeds_path.open("w", newline="", encoding="utf-8") as stream:
                    csv.writer(stream, lineterminator="\n").writerows(kept_seeds)
                external[1] = f"--external=exportSeed={reduced_seeds_path}"
        keep = measured if used_depth == scope["depth"] else {}
        for file in report_files:
            bqrs = results / _safe_relative(file).with_suffix(".bqrs")
            if file in keep:
                info_cache[bqrs] = keep[file]
                evaluate_ms[file] = measure_timings.get(Path(file).name, measure_elapsed)
            elif not bqrs.is_symlink() and bqrs.is_file():
                bqrs.unlink()
        pending_files = [file for file in query_files if file not in keep]
        if batch_timeout is not None:
            batch_timeout = max(0.05, batch_timeout - (time.monotonic() - measure_started))

    batch_started = time.monotonic()
    batch_argv = _run_queries_argv(resolved_codeql, args, external, database_path, pack, pending_files)
    batch_code, batch_timings, batch_error, batch_timed_out = _invoke_run_queries(
        batch_argv,
        cwd=scratch_root,
        environment=environment,
        run_fn=run_fn,
        timeout_seconds=batch_timeout,
    )
    batch_elapsed = max(0, int((time.monotonic() - batch_started) * 1000))

    if batch_code == 0 and not batch_timed_out:
        missing_after_batch = [
            file
            for file in pending_files
            if not (results / _safe_relative(file).with_suffix(".bqrs")).is_file()
            or (results / _safe_relative(file).with_suffix(".bqrs")).is_symlink()
            or (results / _safe_relative(file).with_suffix(".bqrs")).stat().st_size <= 0
        ]
    else:
        missing_after_batch = list(pending_files)

    if batch_code == 0 and not batch_timed_out and not missing_after_batch:
        for file in pending_files:
            fname = Path(file).name
            evaluate_ms[file] = batch_timings.get(
                fname, batch_timings.get(file, batch_elapsed)
            )
    else:
        # Pass 1: inspect results directory first to validate & salvage every non-empty completed .bqrs file.
        remaining_files: list[str] = []
        for file in pending_files:
            bqrs = results / _safe_relative(file).with_suffix(".bqrs")
            if batch_code == 0 and not batch_timed_out and file not in missing_after_batch:
                fname = Path(file).name
                evaluate_ms[file] = batch_timings.get(
                    fname, batch_timings.get(file, batch_elapsed)
                )
                continue
            if bqrs.exists() or bqrs.is_symlink():
                valid_info = _bqrs_valid_for_queries(
                    bqrs,
                    queries_by_file[file],
                    codeql_bin=resolved_codeql,
                    scratch=scratch_root,
                    environment=environment,
                    capture_fn=effective_capture,
                )
                if valid_info is not None:
                    info_cache[bqrs] = valid_info
                    salvaged_files.append(file)
                    fname = Path(file).name
                    evaluate_ms[file] = batch_timings.get(
                        fname, batch_timings.get(file, batch_elapsed)
                    )
                    continue
                if not bqrs.is_symlink() and bqrs.is_file():
                    bqrs.unlink()
            remaining_files.append(file)

        if len(query_files) == 1 and remaining_files:
            raise RuntimeError(batch_error or f"CodeQL child process exited {batch_code}")

        if remaining_files and len(query_files) > 1:
            batch_fallback = True
            second_timeout = (
                outer_deadline - decode_reserve - time.monotonic() if outer_deadline is not None else None
            )
            if batch_timed_out and len(remaining_files) > 1 and (second_timeout is None or second_timeout > 0):
                # Pass 2 after a timeout: one shared process for everything still unfinished.
                second_started = time.monotonic()
                second_code, second_timings, second_err, second_timed_out = _invoke_run_queries(
                    _run_queries_argv(resolved_codeql, args, external, database_path, pack, remaining_files),
                    cwd=scratch_root,
                    environment=environment,
                    run_fn=run_fn,
                    timeout_seconds=second_timeout,
                )
                second_elapsed = max(0, int((time.monotonic() - second_started) * 1000))
                unfinished: list[str] = []
                for file in remaining_files:
                    bqrs = results / _safe_relative(file).with_suffix(".bqrs")
                    valid_info = _bqrs_valid_for_queries(
                        bqrs,
                        queries_by_file[file],
                        codeql_bin=resolved_codeql,
                        scratch=scratch_root,
                        environment=environment,
                        capture_fn=effective_capture,
                    )
                    if valid_info is not None:
                        info_cache[bqrs] = valid_info
                        evaluate_ms[file] = second_timings.get(Path(file).name, second_elapsed)
                        continue
                    if not bqrs.is_symlink() and bqrs.is_file():
                        bqrs.unlink()
                    unfinished.append(file)
                remaining_files = unfinished
                if second_timed_out:
                    for file in unfinished:
                        q_ids = [q["query_id"] for q in queries_by_file[file]]
                        detail = second_err or "timed out"
                        failed_files[file] = {
                            "query_file": file,
                            "query_ids": q_ids,
                            "exit_code": 124,
                            "timed_out": True,
                            "reason": detail,
                        }
                        fallback_gaps.append(
                            f"CodeQL graph export query {file} ({', '.join(q_ids)}) timed out during the "
                            f"second pass ({detail})"
                        )
                    remaining_files = []
            # Bounded per-query fallback ONLY for the remaining incomplete queries.
            for idx, file in enumerate(remaining_files):
                bqrs = results / _safe_relative(file).with_suffix(".bqrs")
                per_query_timeout: float | None = None
                if outer_deadline is not None:
                    avail = outer_deadline - decode_reserve - time.monotonic()
                    if avail <= 0:
                        q_ids = [q["query_id"] for q in queries_by_file[file]]
                        detail = "remaining export time budget exhausted after batch timeout"
                        failed_files[file] = {
                            "query_file": file,
                            "query_ids": q_ids,
                            "exit_code": 124,
                            "timed_out": True,
                            "reason": detail,
                        }
                        fallback_gaps.append(
                            f"CodeQL graph export query {file} ({', '.join(q_ids)}) timed out during per-query fallback ({detail})"
                        )
                        continue
                    per_query_timeout = avail / max(1, len(remaining_files) - idx)
                single_started = time.monotonic()
                single_argv = _run_queries_argv(
                    resolved_codeql, args, external, database_path, pack, [file]
                )
                single_code, single_timings, single_err, single_timed_out = _invoke_run_queries(
                    single_argv,
                    cwd=scratch_root,
                    environment=environment,
                    run_fn=run_fn,
                    timeout_seconds=per_query_timeout,
                )
                single_elapsed = max(0, int((time.monotonic() - single_started) * 1000))
                if single_timed_out or single_code != 0:
                    if not bqrs.is_symlink() and bqrs.is_file():
                        bqrs.unlink()
                    q_ids = [q["query_id"] for q in queries_by_file[file]]
                    detail = single_err or (
                        f"timed out after {per_query_timeout:.1f}s"
                        if single_timed_out and per_query_timeout is not None
                        else f"exit {single_code}"
                    )
                    failed_files[file] = {
                        "query_file": file,
                        "query_ids": q_ids,
                        "exit_code": single_code,
                        **({"timed_out": True} if single_timed_out else {}),
                        "reason": detail,
                    }
                    verb = "timed out" if single_timed_out else "failed"
                    fallback_gaps.append(
                        f"CodeQL graph export query {file} ({', '.join(q_ids)}) {verb} during per-query fallback ({detail})"
                    )
                else:
                    valid_info = _bqrs_valid_for_queries(
                        bqrs,
                        queries_by_file[file],
                        codeql_bin=resolved_codeql,
                        scratch=scratch_root,
                        environment=environment,
                        capture_fn=effective_capture,
                    )
                    if valid_info is None:
                        if not bqrs.is_symlink() and bqrs.is_file():
                            bqrs.unlink()
                        q_ids = [q["query_id"] for q in queries_by_file[file]]
                        detail = "per-query fallback exited 0 without a valid non-empty .bqrs output"
                        failed_files[file] = {
                            "query_file": file,
                            "query_ids": q_ids,
                            "exit_code": 1,
                            "reason": detail,
                        }
                        fallback_gaps.append(
                            f"CodeQL graph export query {file} ({', '.join(q_ids)}) failed during per-query fallback ({detail})"
                        )
                    else:
                        info_cache[bqrs] = valid_info
                        fname = Path(file).name
                        evaluate_ms[file] = single_timings.get(
                            fname, single_timings.get(file, single_elapsed)
                        )

    if len(failed_files) == len(query_files):
        first_err = next(iter(failed_files.values()))["reason"]
        raise RuntimeError(f"CodeQL graph export failed for all queries: {first_err}")

    written = 0
    rows_manifest: list[dict[str, Any]] = []
    for query in queries:
        qfile = query["query_file"]
        if qfile in failed_files:
            continue
        bqrs = results / _safe_relative(qfile).with_suffix(".bqrs")
        if not bqrs.is_file() or bqrs.is_symlink():
            raise ValueError(f"CodeQL export result for {qfile} is missing")
        info = info_cache.get(bqrs)
        if info is None:
            info = json.loads(
                effective_capture(
                    [resolved_codeql, "bqrs", "info", "--format=json", "--", str(bqrs)],
                    cwd=scratch_root,
                    environment=environment,
                )
            )
            info_cache[bqrs] = info
        sets = [
            item
            for item in info.get("result-sets", ())
            if item.get("name") == query["result_set"]
        ]
        if len(sets) != 1 or len(sets[0].get("columns", ())) != len(query["columns"]):
            raise ValueError(
                f"CodeQL export result set {query['result_set']} differs from its contract"
            )
        total = sets[0].get("rows")
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            raise ValueError(
                f"CodeQL export result set {query['result_set']} row count is invalid"
            )
        decoded_path = output / f".{query['query_id']}.decoded.json"
        started = time.monotonic()
        effective_decode_run(
            [
                resolved_codeql,
                "bqrs",
                "decode",
                "--format=json",
                "--result-set",
                query["result_set"],
                "--rows",
                str(args.row_limit),
                "--output",
                str(decoded_path),
                "--",
                str(bqrs),
            ],
            cwd=scratch_root,
            environment=environment,
        )
        if decoded_path.stat().st_size > args.max_bytes - written:
            raise ValueError("CodeQL export exceeded its configured byte bound")
        decoded = json.loads(decoded_path.read_text(encoding="utf-8"))
        decoded_path.unlink()
        bqrs_digest = sha_cache.get(bqrs)
        if bqrs_digest is None:
            bqrs_digest = _sha256(bqrs)
            sha_cache[bqrs] = bqrs_digest
        document = export_document(
            query,
            decoded_tuples(decoded, query["result_set"]),
            total_rows=total,
            row_limit=args.row_limit,
            bqrs_sha256=bqrs_digest,
        )
        decode_ms = max(0, int((time.monotonic() - started) * 1000))
        data = _canonical(document)
        written += len(data)
        if written > args.max_bytes:
            raise ValueError("CodeQL export exceeded its configured byte bound")
        target = output / f"{query['query_id']}.json"
        target.write_bytes(data)
        rows_manifest.append(
            {
                "query_id": query["query_id"],
                "query_file": qfile,
                "path": target.name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "row_count": total,
                "exported_rows": len(document["rows"]),
                "truncated": document["truncated"],
                "bqrs_sha256": document["bqrs_sha256"],
                "decode_ms": decode_ms,
                "evaluate_ms": evaluate_ms.get(qfile, batch_elapsed),
                "compile_s": compile_seconds.get(Path(qfile).name),
            }
        )

    reduced_scope_path.unlink(missing_ok=True)
    reduced_seeds_path.unlink(missing_ok=True)
    published_ids = {item["query_id"] for item in rows_manifest}
    if not rows_manifest:
        raise RuntimeError("CodeQL graph export produced no valid query outputs")
    if scope["mode"] == "seeded" and not SEEDED_REQUIRED_REPORTS <= published_ids:
        missing_reports = sorted(SEEDED_REQUIRED_REPORTS - published_ids)
        for item in output.glob("*.json"):
            item.unlink()
        raise RuntimeError(
            f"CodeQL seeded graph export failed required report queries: {', '.join(missing_reports)}"
        )

    manifest_doc: dict[str, Any] = {
        "schema": EXPORT_MANIFEST_SCHEMA,
        "export_schema": EXPORT_SCHEMA,
        "language": args.language,
        "pack": {
            key: entry[key]
            for key in (
                "query_id",
                "query_pack",
                "query_pack_version",
                "tree_sha256",
                "file_count",
                "columns_sha256",
            )
        },
        "row_limit": args.row_limit,
        "max_bytes": args.max_bytes,
        "compile_ms": compile_ms,
        "scope": scope,
        "exports": sorted(rows_manifest, key=lambda item: item["query_id"]),
    }
    if reduced_depth is not None:
        manifest_doc["reduced_depth"] = reduced_depth
    if batch_fallback or batch_timed_out or salvaged_files:
        manifest_doc["batch_fallback"] = True
    if batch_timed_out:
        manifest_doc["batch_timed_out"] = True
    if salvaged_files:
        manifest_doc["salvaged_queries"] = sorted(salvaged_files)
    if failed_files:
        manifest_doc["failed_queries"] = [
            failed_files[k] for k in sorted(failed_files)
        ]
    if fallback_gaps:
        manifest_doc["gaps"] = fallback_gaps
    (output / "export-manifest.json").write_bytes(_canonical(manifest_doc))
    return manifest_doc


def run_batch_export(
    argv: Sequence[str],
    *,
    scratch: Path | None = None,
    precompiled: bool = False,
    codeql_bin: str | None = None,
    run_fn: Callable[..., None] | None = None,
    compile_fn: Callable[..., dict[str, float]] | None = None,
    capture_fn: Callable[..., bytes] | None = None,
    env_fn: Callable[[], dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Convenience entry point parsing ``graph_export_arguments`` and running ``export``."""
    tokens = ["export", *(("--precompiled",) if precompiled else ()), *argv]
    parsed = parser().parse_args(tokens)
    return export(
        parsed,
        scratch=scratch,
        codeql_bin=codeql_bin,
        run_fn=run_fn,
        compile_fn=compile_fn,
        capture_fn=capture_fn,
        env_fn=env_fn,
    )


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser()
    sub = value.add_subparsers(dest="action", required=True)
    export_parser = sub.add_parser("export")
    export_parser.add_argument("--precompiled", action="store_true")
    export_parser.add_argument("--database", required=True)
    export_parser.add_argument("--pack", required=True)
    export_parser.add_argument("--columns", required=True)
    export_parser.add_argument("--asset-lock", required=True)
    export_parser.add_argument("--language", required=True)
    export_parser.add_argument("--output-dir", required=True)
    export_parser.add_argument("--scope-file", required=True)
    export_parser.add_argument("--seeds-file", required=True)
    export_parser.add_argument("--row-limit", type=int, required=True)
    export_parser.add_argument("--max-bytes", type=int, required=True)
    export_parser.add_argument("--threads", type=int, required=True)
    export_parser.add_argument("--ram", type=int, required=True)
    export_parser.add_argument("--batch-timeout-seconds", type=_positive_seconds, default=None)
    export_parser.add_argument("--export-timeout-seconds", type=_positive_seconds, default=None)
    export_parser.add_argument("--max-functions", type=int, default=None)
    return value


def _positive_seconds(raw: str) -> int | float:
    text = raw.strip()
    if text.isdigit():
        val_i = int(text)
        if val_i < 1:
            raise argparse.ArgumentTypeError("timeout seconds must be positive")
        return val_i
    try:
        val_f = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout seconds must be numeric") from exc
    if not math.isfinite(val_f) or val_f <= 0:
        raise argparse.ArgumentTypeError("timeout seconds must be positive")
    return val_f


def main(argv: Sequence[str] | None = None) -> int:
    if WINDOWS:
        for stream in (sys.stdout, sys.stderr):
            stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")
    parsed = parser().parse_args(argv)
    if parsed.action == "export":
        export(parsed)
        return 0
    raise ValueError(f"unsupported action: {parsed.action}")


if __name__ == "__main__":
    raise SystemExit(main())
