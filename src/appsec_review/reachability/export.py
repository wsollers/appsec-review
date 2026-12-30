"""Turns the whole-program export that ``tables.py`` writes into a store."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .declared import UNMATCHED, declared_roots
from .evidence import Evidence
from .store import GAPS, UNRESOLVED, Builder, Edge, Function, Gap, Output, Progress, Root, Unresolved
from .tables import KEY_VERSION

if TYPE_CHECKING:
    from appsec_review.config.declared_entry_points import DeclaredEntryPoint

COLUMNS = {
    "functions": ("key", "name", "path", "start_line", "end_line", "has_body", "is_virtual", "parameters",
                  "variadic", "signature", "generated", "column", "full_name"),
    "calls": ("caller", "callee", "kind", "path", "line", "target_text", "arguments"),
    "roots": ("function", "kind", "path", "line"),
    "inputs": ("function", "source", "api", "argument", "path", "line"),
    "input_returned": ("function", "output", "source", "path", "line", "certain", "reader"),
    "input_parameters": ("function", "parameter", "source"),
    "gaps": ("kind", "path", "reason", "name", "function", "line"),
    "build_files": ("path",),               # missing in older exports
}
# Facts that may be missing or partial, with the gap that this is. "pointer_targets" are the function_pointer rows of calls.
OPTIONAL = {"inputs": "input_facts_missing", "input_returned": "input_facts_missing", "input_parameters": "input_facts_missing",
            "pointer_targets": "pointer_targets_missing"}
CALLS = {"direct": "direct_call", "constructor": "constructor_call", "destructor": "destructor_call", "callback": "callback",
         "virtual": "virtual_call_by_site", "virtual_single": "virtual_call_single", "possible_call": "virtual_call",
         "function_pointer": "pointer_call",
         "lambda": "address_taken", "address_taken": "address_taken", "thread_start": "thread_start",
         "thread_start_possible": "thread_start_possible"}
_NAMED = 5       # as many entries that match nothing are named in one message
ROOTS = {"main": "main", "winmain": "main", "dllmain": "entry_point", "export": "export", "thread_start": "thread_start",
         "static_initializer": "static_initialiser", "address_in_global_data": "address_in_global_data"}
# Any other source is input that nobody claims to be untrusted: what it reaches is unknown.
SOURCES = {"network": "network", "remote": "network", "pipe": "ipc", "ipc": "ipc", "pipe/ipc": "ipc", "file": "file",
           "command line": "command_line", "command_line": "command_line", "environment": "environment"}


def load_export(directory: Path | str, store: Path | str, *, build: str, windows_paths: bool = False,
                untrusted_sources: Collection[str] = ("network", "ipc", "file"),
                declared: Iterable[DeclaredEntryPoint] = (), evidence: Collection[Path | str] = (),
                binaries: Collection[str] = (), progress: Progress | None = None) -> dict[str, Any]:
    """``declared``: the functions that the operator listed as receivers of outside data. ``evidence``: files with facts from
    the linked binaries. ``binaries``: the SHA-256 of every binary of the build, if they are all known."""
    folder = Path(directory)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if "schema" in manifest and manifest.get("key_version") != KEY_VERSION:
        raise ValueError(f"the export has function keys of version {manifest.get('key_version')} and this version reads "
                         f"{KEY_VERSION}: run the queries and the export again")
    if evidence and "schema" not in manifest:
        raise ValueError("the export doesn't say which version its function keys have, so no evidence can be used with it: "
                         "run the export again")
    facts = Evidence(evidence, binaries, build=build, database_sha256=manifest["database_sha256"])

    def rows(table: str) -> Iterator[dict[str, Any]]:
        columns = COLUMNS[table]
        with (folder / f"{table}.jsonl").open(encoding="utf-8") as stream:
            for text in stream:
                row = json.loads(text)
                row = dict.fromkeys(columns) | (row if isinstance(row, dict) else dict(zip(columns, row, strict=False)))
                yield row | {"path": row.get("path") or "", "line": row.get("line") or 0}

    def root(row: dict[str, Any], basis: str, detail: str) -> Root:
        source = SOURCES.get((row["source"] or "").lower(), "")
        if row["source"] and not source:
            detail += f" ({row['source']})"
        kind = "untrusted_input" if source in untrusted_sources else "local_input"
        return Root(row["function"], kind, basis, source, detail, row["path"], row["line"])

    with Builder(store, build=build, producer="codeql-export/1", origin=manifest["database_sha256"],
                 windows_paths=windows_paths, progress=progress) as builder:
        builder.add_functions(Function(row["key"], row["name"], row["path"], row["start_line"] or 0, row["end_line"] or 0,
                                       row["has_body"], row["is_virtual"], -1 if row["parameters"] is None else row["parameters"],
                                       bool(row["variadic"]), row["generated"]) for row in rows("functions"))
        present = [table for table in OPTIONAL if (folder / f"{table}.jsonl").exists()]
        returned = _Returned(root, rows("input_returned") if "input_returned" in present else ())
        builder.add_edges(edge for row in rows("calls") if not _is_unresolved(row)
                          for edge in (*_edges(row), *returned.to_caller(row)))
        builder.add_unresolved(_unresolved(row) for row in rows("calls") if _is_unresolved(row))
        builder.add_roots(Root(row["function"], _name(ROOTS, row["kind"], "root kind"), path=row["path"], line=row["line"])
                          for row in rows("roots"))
        builder.add_gaps(Gap(row["kind"], row["function"] or "", row["path"], row["name"] or "", row["reason"] or "", row["line"])
                         if row["kind"] in GAPS else
                         Gap("producer_gap", path=row["path"], detail=f"{row['kind']}: {row['reason']}") for row in rows("gaps"))
        if (folder / "build_files.jsonl").exists():
            builder.add_build_files(row["path"] for row in rows("build_files"))
        finished = [part for part in manifest.get("finished", ()) if part in present or part == "pointer_targets"]
        builder.add_gaps(Gap(kind, detail=f"{part}: {'partial' if part in present else 'missing'}")
                         for part, kind in OPTIONAL.items() if part not in finished)
        if "inputs" in present:
            builder.add_roots(root(row, "call_path", ", argument ".join(
                str(part) for part in (row["api"], row["argument"]) if part is not None)) for row in rows("inputs"))
        if "input_parameters" in present:
            builder.add_roots(root(row, "data_flow", _via(row["parameter"], "parameter")) for row in rows("input_parameters"))
        builder.add_roots(returned.roots)
        builder.add_outputs(returned.outputs)
        builder.add_edges(returned.readers)
        if returned.unread:
            builder.add_gaps([Gap("input_facts_missing", detail="readers of members that hold input: missing")])
        problems = []
        if declared := list(declared):
            found = declared_roots(declared, (Function(row["key"], row["signature"] or row["name"], row["path"], row["start_line"] or 0,
                                                       row["end_line"] or 0, row["has_body"]) for row in rows("functions")),
                                   windows_paths=windows_paths)
            builder.add_roots(found.roots)
            builder.add_gaps(found.gaps())
            problems = [{"path": entry.path, "function": entry.function, "reason": reason, "matched": matched}
                        for entry, reason, matched in found.problems]
        if facts.sources:
            facts.add(builder)
        # Without a place where the program starts, no route to anything exists, and that proves nothing.
        starts = builder.has_roots()
        if (unusable := manifest.get("unusable")) is None:
            unusable = {"pointer_calls" if part == "pointer_targets" else part: "it did not finish"
                        for part in OPTIONAL if part not in finished}
        warnings = []
        if not starts:
            text = "no function is known where the program starts or gets input"
            warnings.append(f"{text}, so nothing can be ruled out. {_what_to_declare(problems)}")
            unusable = {**unusable, "roots": f"{text}. {_what_to_declare(problems)}"}
        elif not builder.has_input() and "inputs" not in unusable:
            text = "no function is known that gets input"
            warnings.append(f"{text}, so no finding can be held back. {_what_to_declare(problems)}")
            unusable = {**unusable, "inputs": f"{text}. {_what_to_declare(problems)}"}
        elif "inputs" not in unusable and (manifest.get("rows") or {}).get("inputs") == 0:
            warnings.append("the query inputs finished and found no function that reads outside data, so only the declared entry "
                            "points count as input. Declare the others too, if CodeQL misses some")
        return {**builder.finish(complete=manifest.get("complete") is True and starts, unusable=unusable,
                                 accepted_empty=manifest.get("accepted_empty") or ()),
                "declared_problems": problems, "warnings": warnings}


def _what_to_declare(problems: Iterable[dict[str, Any]]) -> str:
    text = ("Declare the functions that receive its input, with function and path under [[declared_entry_points.entries]] in the "
            "host's private file (data/local-exclusions.toml), and restart the run. A restart alone doesn't change this")
    if missing := [f"{row['function']} in {row['path']}" for row in problems if row["reason"] in UNMATCHED]:
        text += f". Declared, but not found in this build: {', '.join(missing[:_NAMED])}"
        text += f" and {len(missing) - _NAMED} more" if len(missing) > _NAMED else ""
    return text


def _edges(row: dict[str, Any]) -> tuple[Edge, ...]:
    caller, callee, kind, place = row["caller"], row["callee"], row["kind"], (row["path"], row["line"])
    if kind == "shared_code":
        # Only one of the functions that share the code has it. What the code gets from a call, that function has too.
        return Edge(caller, callee, "virtual_call", *place), Edge(callee, caller, "input_returned_possible", *place)
    return (Edge(caller, callee, _name(CALLS, kind, "call kind"), *place),)


def _is_unresolved(row: dict[str, Any]) -> bool:
    return not row["callee"] or row["kind"].startswith("unresolved")


def _unresolved(row: dict[str, Any]) -> Unresolved:
    kind = row["kind"].removeprefix("unresolved_") if row["kind"] != "unresolved" else ""
    if kind and kind not in UNRESOLVED:
        raise ValueError(f"unknown kind of a call without a target in the export: {row['kind']!r}")
    return Unresolved(row["caller"], row["target_text"] or "", row["path"], row["line"], kind,
                      -1 if row["arguments"] is None else row["arguments"])


class _Returned:
    """The functions that hand input back, and the possible edges for those that only may do it."""

    def __init__(self, root: Callable[[dict[str, Any], str, str], Root], rows: Iterable[dict[str, Any]]) -> None:
        self.outputs: list[Output] = []
        self.roots: list[Root] = []
        self.readers: list[Edge] = []
        self.unread = False                   # a member holds input and no row says who reads it
        self._possible: dict[str, str] = {}
        certain = set()
        for row in rows:
            via = "return" if row["output"] == "return" else _via(row["output"], "argument")
            found = root(row, "data_flow", f"hands back input: {via}")
            if found.kind != "untrusted_input":
                self.roots.append(found)
            elif row["certain"] in ("no", False):
                self.roots.append(found._replace(kind="local_input", detail=f"may hand back input: {via}"))
                self._possible[found.function] = via
            else:
                self.outputs.append(Output(found.function, via, found.source, found.path, found.line))
                certain.add(found.function)
            if found.kind == "untrusted_input" and via.startswith("field"):
                self.unread |= not row["reader"]
                if row["reader"]:
                    self.readers.append(Edge(found.function, row["reader"], "input_returned_possible", found.path, found.line, via))
        for function in certain:
            self._possible.pop(function, None)

    def to_caller(self, call: dict[str, Any]) -> tuple[Edge, ...]:
        if (via := self._possible.get(call["callee"])) is None:
            return ()
        return (Edge(call["callee"], call["caller"], "input_returned_possible", call["path"], call["line"], via),)


def _via(value: Any, what: str) -> str:
    text = str(value)
    return f"{what} {text}" if text.isdigit() else text if text.startswith("field ") else f"field {text}"


def _name(names: dict[str, str], value: str, what: str) -> str:
    if value not in names:
        raise ValueError(f"unknown {what} in the export: {value!r}")
    return names[value]
