"""Turns the result tables of the query pack ``program-calls-cpp`` into the export that ``export.py`` loads.

``results`` holds one ``QUERY.RESULTSET.csv`` per result set (``codeql bqrs decode --format=csv``) and one ``QUERY.json`` per
query with at least ``exit_code``. Rows are read and written one at a time. See docs/architecture/reachability-core.md.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator
import csv
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
from typing import Any, TextIO

from .declared import split_name
from .outside import (
    CODE,
    HEADERS,
    LINKED,
    MANAGED,
    PROBE,
    CompileList,
    Export,
    definition_file,
    export,
    match_compile_lists,
    mentions,
    pragma_exports,
    read_compile_list,
)
from .store import Progress, short_name

SCHEMA = "appsec-review/program-export/1"
QUERIES = {"functions": ("functions",), "calls": ("calls",), "roots": ("roots",), "gaps": ("gaps", "files"),
           "pointer_calls": ("pointer_calls",), "inputs": ("inputs",), "input_returned": ("input_returned",),
           "input_parameters": ("input_parameters",), "shapes": ("shapes", "unresolved", "callbacks", "exports")}
REQUIRED = ("functions", "calls", "roots", "gaps")
# Unfinished, one of these can hide a caller, so nothing can be ruled out.
COMPLETE = (*REQUIRED, "shapes")
# What a missing or partial optional query means for the answers.
WARNINGS = {
    "pointer_calls": "a call through a pointer may reach every function whose address is taken",
    "inputs": "functions that read outside data may be missing, so nothing can be ruled out",
    "input_returned": "functions that hand outside data to their callers may be missing, so what only those callers reach "
                      "stays unknown",
    "input_parameters": "functions that get outside data in a parameter may be missing, so nothing can be ruled out",
    "shapes": "functions that a library or other linked code calls may be missing, so nothing can be ruled out",
}
_FINISHED = {"pointer_calls": "pointer_targets"}
_CALLS = {"lambda": "direct", "library_callback": "callback"}
_PROGRAM_ROOTS = ("main", "winmain", "dllmain", "export")
_ABSENT = {"template_without_instance": "unresolved_calls_in_templates_without_instance",
           "library_pointer": "unresolved_calls_to_library_pointers"}
_PLACE = re.compile(r"(.*?):(\d+):(\d+):(.*)", re.DOTALL)


class _Tables:
    """The rows of one conversion, and what is known about the functions. Counts what was written and what was left out."""

    def __init__(self, results: Path, output: Path, progress: Progress | None) -> None:
        self.results, self.output, self.progress = results, output, progress
        self.written: Counter[str] = Counter()
        self.left_out: Counter[str] = Counter()
        self.shapes: dict[bytes, tuple[int, bool, str]] = {}    # parameters, variadic, linkage
        self.names: dict[str, set[str]] = {}        # by the word that a call to them would contain
        self.linked: dict[str, set[str]] = {}       # keys of the functions with C linkage, by short name
        self.program_roots: set[str] = set()
        # Keys and scopes of the functions that share their short name with a program root or an export.
        self.watched: dict[str, dict[str, tuple[str, ...]]] = {}
        self.unconstructed: dict[str, str] = {}     # overrides for a library, of a class without a known constructor

    def rows(self, query: str, result_set: str) -> Iterator[dict[str, str]]:
        with (self.results / f"{query}.{result_set}.csv").open(encoding="utf-8", newline="") as stream:
            yield from csv.DictReader(stream)

    def write(self, stream: TextIO, table: str, *row: Any) -> None:
        stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.written[table] += 1
        if self.progress and self.written[table] % 100_000 == 0:
            self.progress(table, self.written[table])

    def open(self, table: str) -> TextIO:
        return (self.output / f"{table}.jsonl").open("w", encoding="utf-8", newline="\n")

    def key(self, key: str) -> str | None:
        """A short key: the place and a hash of the signature. None for a function of a build probe."""
        place = _PLACE.fullmatch(key)
        if place and self.probe(place[1]):
            return None
        return f"{place[1]}:{place[2]}:{place[3]}#{_digest(key).hex()}" if place else f"#{_digest(key).hex()}"

    def probe(self, path: str) -> bool:
        if PROBE.search(path) is None:
            return False
        self.left_out["build_probe_rows"] += 1
        return True

    def called_by_name(self, word: str) -> Iterator[tuple[str, str]]:
        """The functions that ``word`` may call, as a name or a key. Nobody has to call the start of a program."""
        for name in self.names.get(word, ()):
            if name in self.watched:
                yield from (("", key) for key in self.watched[name] if key not in self.program_roots)
            else:
                yield name, ""


def build_export(results: Path | str, output: Path | str, *, database_sha256: str, source_root: Path | str,
                 source_files: Iterable[str] | None = None, compile_lists: Iterable[Path | str] = (),
                 windows_paths: bool = False, progress: Progress | None = None) -> dict[str, Any]:
    """Write the export to the new folder ``output`` and return its manifest.

    ``source_files`` are the reviewed files, relative to ``source_root``; without it, every file below ``source_root``.
    ``compile_lists`` are the build's own lists of what it compiles. With them, a file that neither they nor the database
    have isn't part of the build and calls nothing in it. Without them, or if the database compiled a file that no list has,
    the lists aren't the whole build: every function whose name such a file mentions gets a gap. The same goes for a listed
    file that the database misses.
    """
    csv.field_size_limit(2**31 - 1)
    destination, root = Path(output), Path(source_root).resolve(strict=True)
    if destination.exists():
        raise ValueError(f"the export folder already exists: {destination}")
    lists = {str(path): read_compile_list(Path(path)) for path in compile_lists}
    reviewed = list(_walk(root) if source_files is None else source_files)
    partial = destination.with_name(f".{destination.name}.{os.getpid()}.partial")
    partial.mkdir(parents=True)
    try:
        records = {query: _record(Path(results), query, sets) for query, sets in QUERIES.items()}
        if missing := [query for query in REQUIRED if not records[query]["present"]]:
            raise ValueError(f"the export has no result of: {', '.join(missing)}")
        tables = _Tables(Path(results), partial, progress)
        has_shapes = records["shapes"]["present"]
        roots = _program_roots(tables)
        exports = _exports(tables, root, reviewed, has_shapes, windows_paths)
        _functions(tables, has_shapes)
        _roots(tables, roots, exports)
        _calls(tables, records["pointer_calls"]["present"], has_shapes)
        _facts(tables, records)
        files, compile_list = _gaps(tables, root, reviewed, lists, has_shapes, windows_paths)
        manifest = {
            "schema": SCHEMA, "database_sha256": database_sha256,
            "complete": all(records[query]["finished"] for query in COMPLETE),
            "finished": [_FINISHED.get(query, query) for query, record in records.items()
                         if query not in REQUIRED and record["finished"]],
            "warnings": [f"{query} is {'partial' if records[query]['present'] else 'missing'}: {text}"
                         for query, text in WARNINGS.items() if not records[query]["finished"]] + _list_warnings(compile_list),
            "queries": records, "rows": dict(sorted(tables.written.items())), "left_out": dict(sorted(tables.left_out.items())),
            "source_files": files, "compile_list": compile_list and compile_list._asdict()}
        (partial / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        partial.rename(destination)
    finally:
        shutil.rmtree(partial, ignore_errors=True)
    return manifest


def _record(results: Path, query: str, result_sets: tuple[str, ...]) -> dict[str, Any]:
    """What is known about one run of a query. Only a recorded exit code 0 counts as finished."""
    present = all((results / f"{query}.{name}.csv").is_file() for name in result_sets)
    path = results / f"{query}.json"
    record = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    return {**record, "present": present, "finished": present and record.get("exit_code") == 0}


def _list_warnings(compile_list: CompileList | None) -> list[str]:
    if compile_list is None:
        return ["no compile list: a source file that the database doesn't have may still be part of the build"]
    return [f"{len(files)} {text}" for files, text in (
        (compile_list.missing, "files of the compile list aren't in the database"),
        (compile_list.unlisted, "compiled files aren't in the compile list, so it isn't the whole build, and a source file "
                                "that the database doesn't have may still be part of it")) if files]


def _digest(key: str) -> bytes:
    return hashlib.sha256(key.encode()).digest()[:8]


def _signature(key: str) -> str:
    place = _PLACE.fullmatch(key)
    return place[4] if place else key


def _program_roots(tables: _Tables) -> list[tuple[str, str, str, int]]:
    rows = []
    for row in tables.rows("roots", "roots"):
        if (key := tables.key(row["function_key"])) is None:
            continue
        rows.append((key, row["kind"], row["path"], int(row["line"] or 0)))
        if row["kind"] in _PROGRAM_ROOTS:
            tables.program_roots.add(key)
            tables.watched[short_name(_signature(row["function_key"]))] = {}
    return rows


def _exports(tables: _Tables, root: Path, reviewed: Iterable[str], has_shapes: bool,
             windows_paths: bool) -> list[tuple[str, Export]]:
    """The exports that only the linker knows, from ``.def`` files and pragmas: each a key, or a name to look up."""
    found: list[tuple[str, Export]] = []

    def add(entry: str, path: str, line: int) -> None:
        if (named := export(entry, path, line)) is None:
            tables.left_out["exports_of_data_or_operators"] += 1
            return
        found.append(("", named))
        for name in named.names:
            tables.watched[name] = {}

    for path in reviewed:
        if not path.lower().endswith(".def"):
            continue
        if not windows_paths:
            tables.left_out["definition_files_of_other_platforms"] += 1
            continue
        for entry, line in definition_file(root / path):
            add(entry, path, line)
    for row in tables.rows("shapes", "exports") if has_shapes else ():
        line = int(row["line"] or 0)
        if not row["function_key"]:
            for entry in pragma_exports(row["text"]):
                add(entry, row["path"], line)
        elif (key := tables.key(row["function_key"])) is not None:
            found.append((key, Export((), None, row["path"], line)))
    return found


def _functions(tables: _Tables, has_shapes: bool) -> None:
    shared: dict[tuple[int, bool, str], tuple[int, bool, str]] = {}
    for row in tables.rows("shapes", "shapes") if has_shapes else ():
        shape = (int(row["parameters"]), row["variadic"] == "true", row["linkage"])
        tables.shapes[_digest(row["function_key"])] = shared.setdefault(shape, shape)
    with tables.open("functions") as stream:
        for row in tables.rows("functions", "functions"):
            if (key := tables.key(row["function_key"])) is None:
                continue
            has_body = row["has_body"] == "true"
            signature = _signature(row["function_key"])
            parameters, variadic, linkage = tables.shapes.get(_digest(row["function_key"]), (-1, False, ""))
            if has_body:
                short = short_name(row["name"] or signature)
                tables.names.setdefault(short.removeprefix("~"), set()).add(short)
                if short in tables.watched:
                    tables.watched[short][key] = split_name(signature)[0][:-1]
                if linkage:
                    tables.linked.setdefault(short, set()).add(key)
            tables.write(stream, "functions", key, row["name"], row["path"], int(row["start_line"] or 0),
                         int(row["end_line"] or 0), has_body, row["is_virtual"] == "true", parameters, variadic, signature,
                         row["kind"] == "compiler_generated")


def _roots(tables: _Tables, roots: list[tuple[str, str, str, int]], exports: list[tuple[str, Export]]) -> None:
    with tables.open("roots") as stream:
        for row in roots:
            tables.write(stream, "roots", *row)
        for known, named in exports:
            keys = {known} if known else _exported(tables, named)
            if not keys:
                tables.left_out["exports_without_a_function"] += 1
            for key in sorted(keys):
                tables.program_roots.add(key)
                tables.write(stream, "roots", key, "export", named.path, named.line)


def _exported(tables: _Tables, named: Export) -> set[str]:
    """All functions that the name can mean. One too many only keeps a function."""
    candidates = {key: scope for name in named.names for key, scope in tables.watched[name].items()}
    if named.scope is None:
        exact = {key for name in named.names for key in tables.linked.get(name, ())}
    else:
        exact = {key for key, scope in candidates.items() if scope == named.scope}
    return exact or set(candidates)


def _calls(tables: _Tables, pointers: bool, has_shapes: bool) -> None:
    places: dict[tuple[bytes, str, str, str], tuple[int, str]] = {}
    for row in tables.rows("shapes", "unresolved") if has_shapes else ():
        place = (_digest(row["caller_key"]), row["path"], row["line"], row["column"])
        arguments, absent = int(row["arguments"]), row["absent"]
        if place in places:     # several calls of one macro
            other = places[place]
            arguments, absent = arguments if arguments == other[0] else -1, absent if absent == other[1] else ""
        places[place] = arguments, absent
    with tables.open("calls") as stream:
        for query in ("calls", "pointer_calls") if pointers else ("calls",):
            for row in tables.rows(query, query):
                caller = tables.key(row["caller_key"])
                callee = tables.key(row["callee_key"]) if row["callee_key"] else ""
                if caller is None or callee is None:
                    continue
                kind, line = _CALLS.get(row["kind"], row["kind"]), int(row["line"] or 0)
                if callee:
                    tables.write(stream, "calls", caller, callee, kind, row["path"], line, row["text"])
                    continue
                arguments, absent = -1, ""
                if kind == "unresolved_pointer":
                    place = (_digest(row["caller_key"]), row["path"], row["line"], row["column"])
                    arguments, absent = places.get(place, (-1, ""))
                if absent:
                    tables.left_out[_ABSENT[absent]] += 1
                else:
                    tables.write(stream, "calls", caller, "", kind, row["path"], line, row["text"], arguments)
        for row in tables.rows("shapes", "callbacks") if has_shapes else ():
            callee = tables.key(row["callee_key"])
            caller = tables.key(row["caller_key"]) if row["caller_key"] else ""
            if callee is None or caller is None:
                continue
            if caller:
                tables.write(stream, "calls", caller, callee, "callback", row["path"], int(row["line"] or 0), "")
            else:
                tables.unconstructed[callee] = f"{row['path']}:{row['line']}"


def _facts(tables: _Tables, records: dict[str, dict[str, Any]]) -> None:
    columns = {"inputs": ("kind", "api", "output", "path", "line"),
               "input_returned": ("output", "kind", "path", "line", "certain"), "input_parameters": ("parameter", "kind")}
    for table, names in columns.items():
        if not records[table]["present"]:
            continue
        with tables.open(table) as stream:
            for row in tables.rows(table, table):
                if (key := tables.key(row["function_key"])) is not None:
                    tables.write(stream, table, key, *(int(row[name] or 0) if name == "line" else row[name] for name in names))


def _gaps(tables: _Tables, root: Path, reviewed: Iterable[str], lists: dict[str, list[str]], has_shapes: bool,
          windows_paths: bool) -> tuple[dict[str, int], CompileList | None]:
    def same(path: str) -> str:
        return path.lower() if windows_paths else path

    in_source: dict[str, bool] = {}
    compiled = []
    for row in tables.rows("gaps", "files"):
        if row["path"]:
            in_source[same(row["path"])] = row["in_source"] == "true"
            if row["in_source"] == "true" and row["compiled"] == "true":
                compiled.append(row["path"])
    faulty: dict[str, str] = {}
    for row in tables.rows("gaps", "gaps"):
        if row["kind"] == "compile_time_call":
            tables.left_out["compile_time_calls"] += 1
        elif in_source.get(same(row["path"])):
            if not tables.probe(row["path"]):
                faulty.setdefault(row["path"], f"{row['kind']} in line {row['line']}: {row['detail']}")
        else:
            tables.left_out[f"{row['kind']}_outside_the_source"] += 1
    compile_list = match_compile_lists(lists, in_source, compiled, same) if lists else None
    missing = {same(path): path for path in compile_list.missing} if compile_list else {}
    whole_build = compile_list is not None and not compile_list.unlisted
    counts = Counter({"files_with_code": 0, "files_not_in_this_build": 0, "files_of_other_compilers": 0,
                      "files_missing": 0, "files_with_errors": len(faulty)})
    mentioned: dict[tuple[str, str], list[Any]] = {}

    def mention(path: str, *, by_linker: bool = False) -> None:
        words, linker_names = mentions(root / path)
        callees = {callee: line for word, line in (linker_names if by_linker else {**linker_names, **words}).items()
                   for callee in tables.called_by_name(word)}
        if by_linker:
            callees.update({("", key): line for word, line in words.items() for key in tables.linked.get(word, ())
                            if key not in tables.program_roots})
        for callee, line in callees.items():
            mentioned.setdefault(callee, [0, path, line])[0] += 1

    with tables.open("gaps") as stream:
        def gap(kind: str, path: str, reason: str, name: str = "", function: str = "", line: int = 0) -> None:
            tables.write(stream, "gaps", kind, path, reason, name, function, line)

        for path in reviewed:
            suffix = PurePosixPath(path).suffix.lower()
            if suffix not in CODE or PROBE.search(path):
                continue
            counts["files_with_code"] += 1
            if same(path) in in_source:
                continue
            listed = missing.pop(same(path), None) is not None
            if suffix in MANAGED:
                counts["files_not_in_this_build"] += 1
                gap("source_file_not_compiled", path, "a C or C++ program doesn't contain this file")
            elif suffix in LINKED:
                counts["files_of_other_compilers"] += 1
                gap("callers_not_recorded", path, "another compiler builds this file, so the database can't have it")
                mention(path, by_linker=has_shapes)
            elif listed or not whole_build or suffix in HEADERS and compile_list.missing:
                counts["files_missing"] += 1
                gap("callers_not_recorded", path,
                    "the build compiles this file, but the database doesn't have it" if listed else
                    "the database doesn't have this file, and nothing shows that the build doesn't use it")
                mention(path)
            else:
                counts["files_not_in_this_build"] += 1
                gap("source_file_not_compiled", path, "neither the build's compile list nor the database has this file")
        for path in missing.values():
            counts["files_missing"] += 1
            gap("caller_files_missing", path, "the build compiles this file, but neither the database nor the source has it")
        for path, reason in sorted(faulty.items()):
            gap("callers_not_recorded", path, reason)
            mention(path)
        for (name, key), (number, first, line) in sorted(mentioned.items()):
            gap("callers_not_recorded", first, f"named in {number} source file(s) whose calls aren't known", name, key, line)
        c_functions = sorted(set().union(*tables.linked.values()) - tables.program_roots)
        for key in c_functions:
            gap("callers_not_recorded", "", "it has C linkage, so other linked code can call it by its name", function=key)
        for key, place in tables.unconstructed.items():
            gap("callers_not_recorded", "", "a library may call it through its base class, and no constructor of the class "
                f"is known; declared at {place}", function=key)
    counts.update(functions_named_in_them=len(mentioned), functions_with_c_linkage=len(c_functions))
    return dict(counts), compile_list


def _walk(root: Path) -> Iterator[str]:
    for folder, folders, files in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in (".git", ".hg", ".svn"))
        for name in sorted(files):
            yield (Path(folder) / name).relative_to(root).as_posix()
