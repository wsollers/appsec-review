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
from pathlib import Path
import re
import shutil
from typing import Any, TextIO

from .store import Progress, short_name

SCHEMA = "appsec-review/program-export/1"
QUERIES = {"functions": ("functions",), "calls": ("calls",), "roots": ("roots",), "gaps": ("gaps", "files"),
           "pointer_calls": ("pointer_calls",), "inputs": ("inputs",), "input_returned": ("input_returned",),
           "input_parameters": ("input_parameters",)}
REQUIRED = ("functions", "calls", "roots", "gaps")
_FINISHED = {"pointer_calls": "pointer_targets"}
_CALLS = {"lambda": "direct", "library_callback": "callback"}
# Files with code that can call the program's functions: C and what links with it.
_CODE = frozenset(".c .cc .cpp .cxx .c++ .cp .inl .ipp .tpp .txx .h .hh .hpp .hxx .h++ .cu .m .mm .ino .s .asm .rs .go .swift .d "
                  ".def .java .kt .cs".split())
# Programs that a build system compiles to find out what the compiler can do. They aren't part of the product.
_PROBE = re.compile(r"(^|/)CMakeFiles/(CMakeScratch|CMakeTmp|[^/]+/CompilerId[A-Z]+)/|/Modules/CMake\w*CompilerABI\.|"
                    r"(^|/)(meson-private|\.?conftest[^/]*)/|(^|/)conftest\.\w+$", re.IGNORECASE)
_PLACE = re.compile(r"(.*?):(\d+):(\d+):(.*)", re.DOTALL)
_WORD = re.compile(rb"[A-Za-z_]\w*")


class _Tables:
    """The rows of one conversion. Counts what was written and what was left out."""

    def __init__(self, results: Path, output: Path, progress: Progress | None) -> None:
        self.results, self.output, self.progress = results, output, progress
        self.written: Counter[str] = Counter()
        self.left_out: Counter[str] = Counter()
        self.names: dict[str, set[str]] = {}    # by the word that a call to them would contain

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
        digest = hashlib.sha256(key.encode()).hexdigest()[:16]
        return f"{place[1]}:{place[2]}:{place[3]}#{digest}" if place else f"#{digest}"

    def probe(self, path: str) -> bool:
        if _PROBE.search(path) is None:
            return False
        self.left_out["build_probe_rows"] += 1
        return True


def build_export(results: Path | str, output: Path | str, *, database_sha256: str, source_root: Path | str,
                 source_files: Iterable[str] | None = None, windows_paths: bool = False,
                 progress: Progress | None = None) -> dict[str, Any]:
    """Write the export to the new folder ``output`` and return its manifest.

    ``source_files`` are the reviewed files, relative to ``source_root``; without it, every file below ``source_root``. A
    code file that the database doesn't have gets a gap, and so does every function whose name it mentions: the database
    can't show whether that file calls it.
    """
    csv.field_size_limit(2**31 - 1)
    destination, root = Path(output), Path(source_root).resolve(strict=True)
    if destination.exists():
        raise ValueError(f"the export folder already exists: {destination}")
    partial = destination.with_name(f".{destination.name}.{os.getpid()}.partial")
    partial.mkdir(parents=True)
    try:
        records = {query: _record(Path(results), query, sets) for query, sets in QUERIES.items()}
        if missing := [query for query in REQUIRED if not records[query]["present"]]:
            raise ValueError(f"the export has no result of: {', '.join(missing)}")
        tables = _Tables(Path(results), partial, progress)
        _functions(tables)
        _calls(tables, records["pointer_calls"]["present"])
        _facts(tables, records)
        files = _gaps(tables, root, _walk(root) if source_files is None else source_files, windows_paths)
        manifest = {
            "schema": SCHEMA, "database_sha256": database_sha256,
            "complete": all(records[query]["finished"] for query in REQUIRED),
            "finished": [_FINISHED.get(query, query) for query, record in records.items()
                         if query not in REQUIRED and record["finished"]],
            "queries": records, "rows": dict(sorted(tables.written.items())), "left_out": dict(sorted(tables.left_out.items())),
            "source_files": files}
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


def _functions(tables: _Tables) -> None:
    with tables.open("functions") as stream:
        for row in tables.rows("functions", "functions"):
            if (key := tables.key(row["function_key"])) is None:
                continue
            has_body = row["has_body"] == "true"
            if has_body:
                short = short_name(row["name"] or row["function_key"])
                tables.names.setdefault(short.removeprefix("~"), set()).add(short)
            tables.write(stream, "functions", key, row["name"], row["path"], int(row["start_line"] or 0),
                         int(row["end_line"] or 0), has_body, row["is_virtual"] == "true")


def _calls(tables: _Tables, pointers: bool) -> None:
    with tables.open("calls") as stream:
        for query in ("calls", "pointer_calls") if pointers else ("calls",):
            for row in tables.rows(query, query):
                caller = tables.key(row["caller_key"])
                callee = tables.key(row["callee_key"]) if row["callee_key"] else ""
                if caller is None or callee is None:
                    continue
                kind = "unresolved" if not callee else _CALLS.get(row["kind"], row["kind"])
                tables.write(stream, "calls", caller, callee, kind, row["path"], int(row["line"] or 0), row["text"])


def _facts(tables: _Tables, records: dict[str, dict[str, Any]]) -> None:
    columns = {"roots": ("kind", "path", "line"), "inputs": ("kind", "api", "output", "path", "line"),
               "input_returned": ("output", "kind", "path", "line", "certain"), "input_parameters": ("parameter", "kind")}
    for table, names in columns.items():
        if not records[table]["present"]:
            continue
        with tables.open(table) as stream:
            for row in tables.rows(table, table):
                if (key := tables.key(row["function_key"])) is not None:
                    tables.write(stream, table, key, *(int(row[name] or 0) if name == "line" else row[name] for name in names))


def _gaps(tables: _Tables, root: Path, reviewed: Iterable[str], windows_paths: bool) -> dict[str, int]:
    def same(path: str) -> str:
        return path.lower() if windows_paths else path

    covered = {same(row["path"]): row["in_source"] == "true" for row in tables.rows("gaps", "files") if row["path"]}
    faulty: dict[str, str] = {}
    for row in tables.rows("gaps", "gaps"):
        if row["kind"] == "compile_time_call":
            tables.left_out["compile_time_calls"] += 1
        elif covered.get(same(row["path"])):
            if not tables.probe(row["path"]):
                faulty.setdefault(row["path"], f"{row['kind']} in line {row['line']}: {row['detail']}")
        else:
            tables.left_out[f"{row['kind']}_outside_the_source"] += 1
    counts = Counter({"files_with_code": 0, "files_not_compiled": 0, "files_with_errors": len(faulty)})
    mentioned: dict[str, list[Any]] = {}
    with tables.open("gaps") as stream:
        def incomplete(kind: str, path: str, reason: str) -> None:
            tables.write(stream, "gaps", kind, path, reason, "")
            for word in _words(root / path):
                for name in tables.names.get(word, ()):
                    mentioned.setdefault(name, [0, path])[0] += 1

        for path in reviewed:
            if Path(path).suffix.lower() in _CODE and not _PROBE.search(path):
                counts["files_with_code"] += 1
                if same(path) not in covered:
                    counts["files_not_compiled"] += 1
                    incomplete("source_file_not_compiled", path, "the build doesn't compile this file")
        for path, reason in sorted(faulty.items()):
            incomplete("callers_not_recorded", path, reason)
        for name, (number, first) in sorted(mentioned.items()):
            tables.write(stream, "gaps", "callers_not_recorded", "",
                         f"named in {number} source file(s) whose calls aren't known, first {first}", name)
    return {**counts, "function_names_in_them": len(mentioned)}


def _walk(root: Path) -> Iterator[str]:
    for folder, folders, files in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in (".git", ".hg", ".svn"))
        for name in sorted(files):
            yield (Path(folder) / name).relative_to(root).as_posix()


def _words(path: Path) -> set[str]:
    try:
        with path.open("rb") as stream:
            return {word.decode() for line in stream for word in _WORD.findall(line)}
    except OSError as exc:
        raise ValueError(f"a reviewed source file can't be read: {path}: {exc.strerror}") from exc
