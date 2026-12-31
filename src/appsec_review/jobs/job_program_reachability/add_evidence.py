"""Turns recordings of linked binaries into evidence and builds a second store with it, beside the one without.

Runs as a process of its own, as ``build.py`` does. A recording that can't be used costs only its own evidence."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from appsec_review.config.declared_entry_points import DeclaredEntryPoint
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.reachability.binary_index import write_evidence
from appsec_review.reachability.export import load_export
from appsec_review.reachability.recorded_index import RecordedIndex

from .build import main

RESULT = "evidence-result.json"
FOLDER, STORE = "linked", "with-evidence.sqlite"     # in the request's folder


def _convert(row: dict[str, str], output: Path, request: dict[str, Any]) -> dict[str, Any]:
    folder = Path(request["folder"])
    index = RecordedIndex(Path(row["path"]))
    if index.binary_sha256 != row["binary_sha256"]:
        raise ValueError("the recording is about another binary")
    return write_evidence(index, folder / "program.sqlite", output, export=folder / "export", windows_paths=request["windows_paths"])


def add_evidence(request: dict[str, Any]) -> dict[str, Any]:
    folder = Path(request["folder"])
    (folder / FOLDER).mkdir()
    files, summaries, failed = [], {}, {}
    for number, row in enumerate(request["recordings"], 1):
        output = folder / FOLDER / f"{number:04d}.jsonl"
        try:
            summaries[row["binary_sha256"]] = _convert(row, output, request)
            files.append(output)
        except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, sqlite3.Error) as exc:
            raise_machine_fault(exc)
            failed[row["binary_sha256"]] = f"{type(exc).__name__}: {exc}"[:300]
    if not files:
        return {"failed": failed, "summaries": {}, "warnings": [], "declared_problems": []}
    loaded = load_export(folder / "export", folder / FOLDER / STORE, build=request["build"], windows_paths=request["windows_paths"],
                         declared=[DeclaredEntryPoint(**row) for row in request["declared"]],
                         evidence=[*map(Path, request["evidence"]), *files], binaries=request["binaries"])
    return {"failed": failed, "summaries": summaries, "warnings": loaded["warnings"], "declared_problems": loaded["declared_problems"]}


if __name__ == "__main__":
    raise SystemExit(main(add_evidence, RESULT))
