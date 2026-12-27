"""Turns the planned whole-program CodeQL export into a store. Only this file knows the row format of the export."""
from __future__ import annotations

from collections.abc import Collection, Iterator
import json
from pathlib import Path
from typing import Any

from .store import GAPS, Builder, Edge, Function, Gap, Output, Progress, Root, Unresolved

COLUMNS = {
    "functions": ("key", "name", "path", "start_line", "end_line", "has_body", "is_virtual"),
    "calls": ("caller", "callee", "kind", "path", "line", "target_text"),
    "roots": ("function", "kind", "path", "line"),
    "inputs": ("function", "source", "api", "argument", "path", "line"),
    "input_returned": ("function", "output", "source", "path", "line"),
    "input_parameters": ("function", "parameter", "source"),
    "gaps": ("kind", "path", "reason"),
}
# Facts that may be missing or partial, with the gap that this is. "pointer_targets" are the function_pointer rows of calls.
OPTIONAL = {"inputs": "input_facts_missing", "input_returned": "input_facts_missing", "input_parameters": "input_facts_missing",
            "pointer_targets": "pointer_targets_missing"}
CALLS = {"direct": "direct_call", "virtual": "virtual_call_by_site", "function_pointer": "pointer_call",
         "lambda": "address_taken", "address_taken": "address_taken", "thread_start": "thread_start"}
ROOTS = {"main": "main", "winmain": "main", "dllmain": "entry_point", "export": "export", "thread_start": "thread_start",
         "static_initializer": "static_initialiser", "address_in_global_data": "address_in_global_data"}
SOURCES = {"network": "network", "pipe": "ipc", "ipc": "ipc", "pipe/ipc": "ipc", "file": "file",
           "command line": "command_line", "command_line": "command_line", "environment": "environment"}


def load_export(directory: Path | str, store: Path | str, *, build: str, windows_paths: bool = False,
                untrusted_sources: Collection[str] = ("network", "ipc", "file"),
                progress: Progress | None = None) -> dict[str, Any]:
    folder = Path(directory)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))

    def rows(table: str) -> Iterator[dict[str, Any]]:
        columns = COLUMNS[table]
        with (folder / f"{table}.jsonl").open(encoding="utf-8") as stream:
            for text in stream:
                row = json.loads(text)
                row = dict.fromkeys(columns) | (row if isinstance(row, dict) else dict(zip(columns, row, strict=False)))
                yield row | {"path": row.get("path") or "", "line": row.get("line") or 0}

    def root(row: dict[str, Any], basis: str, detail: str) -> Root:
        source = _name(SOURCES, (row["source"] or "").lower(), "source") if row["source"] else ""
        kind = "untrusted_input" if source in untrusted_sources else "local_input"
        return Root(row["function"], kind, basis, source, detail, row["path"], row["line"])

    with Builder(store, build=build, producer="codeql-export/1", origin=manifest["database_sha256"],
                 windows_paths=windows_paths, progress=progress) as builder:
        builder.add_functions(Function(row["key"], row["name"], row["path"], row["start_line"] or 0, row["end_line"] or 0,
                                       row["has_body"], row["is_virtual"]) for row in rows("functions"))
        builder.add_edges(Edge(row["caller"], row["callee"], _name(CALLS, row["kind"], "call kind"), row["path"], row["line"])
                          for row in rows("calls") if row["callee"] and row["kind"] != "unresolved")
        builder.add_unresolved(Unresolved(row["caller"], row["target_text"] or "", row["path"], row["line"])
                               for row in rows("calls") if not row["callee"] or row["kind"] == "unresolved")
        builder.add_roots(Root(row["function"], _name(ROOTS, row["kind"], "root kind"), path=row["path"], line=row["line"])
                          for row in rows("roots"))
        builder.add_gaps(Gap(row["kind"], path=row["path"], detail=row["reason"] or "") if row["kind"] in GAPS else
                         Gap("producer_gap", path=row["path"], detail=f"{row['kind']}: {row['reason']}") for row in rows("gaps"))
        present = [table for table in OPTIONAL if (folder / f"{table}.jsonl").exists()]
        finished = [part for part in manifest.get("finished", ()) if part in present or part == "pointer_targets"]
        builder.add_gaps(Gap(kind, detail=f"{part}: {'partial' if part in present else 'missing'}")
                         for part, kind in OPTIONAL.items() if part not in finished)
        if "inputs" in present:
            builder.add_roots(root(row, "call_path", ", argument ".join(
                str(part) for part in (row["api"], row["argument"]) if part is not None)) for row in rows("inputs"))
        if "input_parameters" in present:
            builder.add_roots(root(row, "data_flow", f"parameter {row['parameter']}") for row in rows("input_parameters"))
        if "input_returned" in present:
            members = False
            for row in rows("input_returned"):
                output = str(row["output"])
                via = "return" if output == "return" else f"argument {output}" if output.isdigit() else f"field {output}"
                found = root(row, "data_flow", f"hands back input: {via}")
                if found.kind == "untrusted_input":
                    builder.add_outputs([Output(found.function, via, found.source, found.path, found.line)])
                    members |= via.startswith("field")
                else:
                    builder.add_roots([found])
            if members:
                builder.add_gaps([Gap("input_facts_missing", detail="readers of members that hold input: missing")])
        return builder.finish(complete=manifest.get("complete") is True)


def _name(names: dict[str, str], value: str, what: str) -> str:
    if value not in names:
        raise ValueError(f"unknown {what} in the export: {value!r}")
    return names[value]
