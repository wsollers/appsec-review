#!/usr/bin/env python3
"""Runs ``peelf-index`` on one binary in a Windows container and writes down in one small file what its index says.

Only the standard library is used. The host puts this file into ``C:\\scratch\\linked`` together with ``peelf_index.py`` and
``recorded_index.py`` (the readers of the index), ``pack_runner.py`` and ``batch_export.py`` (process control, memory of the
host) and ``request.json``. The binary and its PDB lie in ``C:\\scratch\\target`` under fixed names, so that Python never takes a
file of the build for a module. The index itself is far too large to copy, so it stays in ``C:\\work`` and goes away with the
container.

The exit code is 0 even if something failed, because the host copies the results only then. ``result.json`` says how it ended.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

if __package__:
    from appsec_review.jobs.job_program_reachability import pack_runner
    from appsec_review.reachability import peelf_index, recorded_index
else:
    # Python is started with -I, so it looks for modules only in its own library and in this folder.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import pack_runner  # type: ignore[no-redef]
    import peelf_index  # type: ignore[no-redef]
    import recorded_index  # type: ignore[no-redef]

STAGED = "linked"
TARGET, IMAGE_FILE, SYMBOLS_FILE = "target", "image.bin", "image.pdb"
OUTPUT = "output"
REQUEST, RESULT, RECORDING = "request.json", "result.json", "recorded-index.jsonl.gz"
SCHEMA = 3
# How it can end. Only the first one has a recording.
INDEXED, WRONG_TOOL, WRONG_INPUT, TOO_LITTLE_DISK, TOO_LITTLE_MEMORY, TOO_LITTLE_TIME, EXPORT_FAILED, UNREADABLE = (
    "indexed", "wrong_tool", "wrong_input", "too_little_disk", "too_little_memory", "too_little_time", "export_failed",
    "unreadable_index")
OUTCOMES = (INDEXED, WRONG_TOOL, WRONG_INPUT, TOO_LITTLE_DISK, TOO_LITTLE_MEMORY, TOO_LITTLE_TIME, EXPORT_FAILED, UNREADABLE)
# 3: the tool finished, and names what it couldn't read.
FINISHED = (0, 3)
# The export ends before the disk of the host is full.
_LEFT_MB = 4096
# What the tool says if the container's memory limit is reached. Windows then refuses the memory; it doesn't end the process.
_NO_MEMORY = re.compile(r"\bbad[ _]alloc")


class _HostMemory(pack_runner._HostMemory):
    """While a large index is open, the cache of files can hold nearly all free memory, so that number says little."""

    def _measure(self) -> tuple[int, int] | None:
        return pack_runner._windows_memory(promised=True)


class Failed(Exception):
    def __init__(self, outcome: str, reason: str, **facts: Any) -> None:
        super().__init__(reason)
        self.outcome, self.reason, self.facts = outcome, reason, facts


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _tool(request: Mapping[str, Any]) -> dict[str, Any]:
    """The version that the tool gives, after a check that it is the expected file."""
    tool = Path(request["tool"])
    try:
        found = _sha256(tool)
        if found != request["tool_sha256"]:
            raise Failed(WRONG_TOOL, f"the image has a tool with the SHA-256 {found}, not the configured one")
        answer = subprocess.run([str(tool), "--version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=True)
        version = json.loads(answer.stdout)
        schema = version["schema_version"]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise Failed(WRONG_TOOL, f"the tool doesn't start or doesn't give its version: {type(exc).__name__}: {exc}") from exc
    facts = {"tool_version": str(version.get("version", "")), "tool_commit": str(version.get("commit", ""))}
    if schema != SCHEMA:
        raise Failed(WRONG_TOOL, f"the tool writes schema {schema}, but {SCHEMA} is needed", **facts)
    return facts


def _environment(work: Path) -> dict[str, str]:
    temporary = work / "tmp"
    temporary.mkdir()
    kept = {key: os.environ[key] for key in ("SystemRoot", "SystemDrive", "PATH", "windir") if key in os.environ}
    return {**kept, "TEMP": str(temporary), "TMP": str(temporary)}


def index(request: Mapping[str, Any], target: Path, work: Path, output: Path) -> dict[str, Any]:
    """Facts about a finished export. Raises ``Failed`` with what is known if there is none."""
    facts = _tool(request)
    binary, symbols = target / IMAGE_FILE, target / SYMBOLS_FILE
    for path, name, expected in ((binary, request["binary"], request["binary_sha256"]),
                                 (symbols, request["symbols"], request["symbols_sha256"])):
        if (found := _sha256(path)) != expected:
            raise Failed(WRONG_INPUT, f"{name} arrived with the SHA-256 {found}, not {expected}", **facts)
    free = shutil.disk_usage(work).free // pack_runner.MIB
    facts["free_disk_mb"] = free
    if free < request["disk_mb"]:
        raise Failed(TOO_LITTLE_DISK, f"{free} MB of disk space are free, and the export needs {request['disk_mb']} MB", **facts)
    facts["host_memory"] = granted = _HostMemory(dict(request)).grant()
    if not granted["ram_mb"]:
        raise Failed(TOO_LITTLE_MEMORY, f"the Windows host can give programs {granted['free_mb']} MB more memory, but the export "
                                        f"needs {granted['least_free_mb']} MB, and the time to wait for it is over", **facts)
    folder, started = work / "index", time.monotonic()
    code, reason, limit = pack_runner._run(
        [request["tool"], "export", "--mode", "audit", "--image", str(binary), "--debug", str(symbols), "--output", str(folder),
         "--threads", str(request["threads"]), "--timings", "phases"],
        cwd=work, environment=_environment(work), deadline=started + request["seconds"],
        guard=pack_runner._Guard(work, request["disk_mb"], _LEFT_MB))
    facts.update(exit_code=code, export_seconds=round(time.monotonic() - started, 1), index_bytes=pack_runner._size(folder))
    if limit == pack_runner.TIME:
        raise Failed(TOO_LITTLE_TIME, f"the export was ended after {request['seconds']} seconds: {reason}", **facts)
    if limit == pack_runner.DISK:
        raise Failed(TOO_LITTLE_DISK, f"the export was ended, it may write {request['disk_mb']} MB: {reason}", **facts)
    if code not in FINISHED:
        if limit == pack_runner.MEMORY or _NO_MEMORY.search(reason):
            raise Failed(TOO_LITTLE_MEMORY, f"the export got no more memory, the container may use {granted['ram_mb']} MB "
                                            f"(exit code {code}: {reason})", **facts)
        raise Failed(EXPORT_FAILED, f"the export ended with exit code {code}: {reason}", **facts)
    started = time.monotonic()
    try:
        with peelf_index.PeelfIndex(folder) as found:
            for name, given, expected in (("binary", found.binary_sha256, request["binary_sha256"]),
                                          ("PDB", found.symbols_sha256, request["symbols_sha256"])):
                if given != expected:
                    raise ValueError(f"the index is about a {name} with the SHA-256 {given}, not {expected}")
            facts["counts"] = recorded_index.record(found, output / RECORDING)
        manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    except Exception as exc:
        (output / RECORDING).unlink(missing_ok=True)
        # Too little memory is not a fault of the index.
        outcome = TOO_LITTLE_MEMORY if isinstance(exc, MemoryError) else UNREADABLE
        raise Failed(outcome, f"the index can't be used: {type(exc).__name__}: {exc}", **facts) from exc
    recording = output / RECORDING
    return {**facts, "read_seconds": round(time.monotonic() - started, 1), "index_gaps": manifest["gaps"],
            "recording_sha256": _sha256(recording), "recording_bytes": recording.stat().st_size}


def run(scratch: Path, work: Path) -> int:
    staged, output = scratch / STAGED, scratch / OUTPUT
    output.mkdir()
    try:
        request = json.loads((staged / REQUEST).read_text(encoding="utf-8"))
        result = {"outcome": INDEXED, "reason": "", **index(request, scratch / TARGET, work, output)}
    except Failed as exc:
        result = {"outcome": exc.outcome, "reason": exc.reason[:1000], **exc.facts}
    except Exception as exc:
        outcome = TOO_LITTLE_MEMORY if isinstance(exc, MemoryError) else EXPORT_FAILED
        result = {"outcome": outcome, "reason": f"{type(exc).__name__}: {exc}"[:1000]}
    pack_runner._write(output / RESULT, result)
    print(f"{result['outcome']} {result['reason']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(run(Path(sys.argv[1]), Path(sys.argv[2])))
