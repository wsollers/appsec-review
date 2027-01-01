"""Turns the result tables of the query pack ``program-calls-cpp`` into the export that ``export.py`` loads.

``results`` holds one ``QUERY.RESULTSET.csv`` per result set (``codeql bqrs decode --format=csv``) and one ``QUERY.json`` per
query with at least ``exit_code``. Rows are read and written one at a time. See docs/architecture/reachability-core.md.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import nullcontext
import csv
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
from typing import Any, TextIO

from .damage import RESULT_SETS, Damage, Source, Templates, assess, summary
from .declared import plain_name, special_member, split_name
from .outside import (
    CODE,
    HEADERS,
    LINKED,
    MANAGED,
    PROBE,
    CompileList,
    Export,
    SourceArchive,
    assembly_names,
    definition_file,
    export,
    match_compile_lists,
    mentions,
    pragma_exports,
    read_compile_list,
)
from .prebuilt import CALLED_BY_LIBRARY, SETS, USES, WRITTEN_FOR_LIBRARY, Known, Prebuilt, find
from .store import Progress, short_name

SCHEMA = "appsec-review/program-export/1"
# Every function key starts with this and a "|". It changes together with ``identity`` in the query pack's Program.qll: two
# ways to write the key of one function would make two functions of it, and one of them would have lost its callers.
KEY_VERSION = "k2"
QUERIES = {"functions": ("functions",), "calls": ("calls",), "roots": ("roots",), "gaps": ("gaps", "files"),
           "pointer_calls": ("pointer_calls",), "inputs": ("inputs",), "input_returned": ("input_returned",),
           "input_parameters": ("input_parameters",), "shapes": ("shapes", "unresolved", "callbacks", "exports")}
REQUIRED = ("functions", "calls", "roots", "gaps")
# Unfinished, one of these can hide a caller, so nothing can be ruled out.
COMPLETE = (*REQUIRED, "shapes")
# These find something in every program that is this large, counted in its own functions with a body.
LARGE = 1000
FOUND_IN_LARGE = ("pointer_calls", "input_parameters", "input_returned")
# The kinds of input in Inputs.qll of the query pack. It follows only the first ones (``untrusted``).
FOLLOWED_INPUT = frozenset(("network", "remote", "ipc", "file"))
OTHER_INPUT = frozenset(("user_interface", "environment", "command_line", "registry", "database", "local"))
# What a missing or partial optional query means for the answers.
WARNINGS = {
    "pointer_calls": "a call through a pointer may reach every function whose address is taken",
    "inputs": "functions that read outside data may be missing, so nothing can be ruled out",
    "input_returned": "functions that hand outside data to their callers may be missing, so what only those callers reach "
                      "stays unknown",
    "input_parameters": "functions that get outside data in a parameter may be missing, so nothing can be ruled out",
    "shapes": "functions that a library or other linked code calls may be missing, so nothing can be ruled out",
}
_EMPTY = "{} is empty although the query finished, so nothing can be ruled out"
_NOT_JOINED = "functions.same_function is missing: a function that the database has twice may have lost its callers, so nothing " \
    "can be ruled out. Run functions.ql of the current query pack again"
_CLASSES_NOT_CHECKED = "gaps.faulty_classes is missing: a class with compile errors may have lost its base, and then nothing " \
    "shows what overrides a function of it, so nothing can be ruled out. Run gaps.ql of the current query pack again"
_LOST_CODE_NOT_CHECKED = "the database has compile errors, and these results don't say what they cost: {} missing. Nothing shows " \
    "what the lost code calls, so nothing can be ruled out. Run gaps.ql of the current query pack again"
_LIBRARIES_NOT_CHECKED = "these results don't say which headers belong to the program: {} missing. A library may call a function of " \
    "any other header, so nothing can be ruled out. Run gaps.ql of the current query pack again"
_FINISHED = {"pointer_calls": "pointer_targets"}
_CALLS = {"lambda": "direct", "library_callback": "callback"}
# Code that several functions may own has a node of its own. Only one of them has it, so what it calls is no certain call.
_SHARED_CALLS = {**dict.fromkeys(("direct", "constructor", "destructor", "virtual", "virtual_single"), "possible_call"),
                 "thread_start": "thread_start_possible"}
_FUNCTION_KINDS = frozenset(("function", "template", "template_instance", "template_without_instance", "compiler_generated",
                             "shared_code"))
_TEMPLATES = frozenset(("template", "template_instance", "template_without_instance"))
_CALL_KINDS = frozenset(("direct", "constructor", "destructor", "virtual", "lambda", "function_pointer", "library_callback",
                         "address_taken", "thread_start", "shared_code"))
_UNRESOLVED_KINDS = frozenset(("unresolved", "unresolved_pointer", "unresolved_virtual", "unresolved_thread",
                               "unresolved_template"))
_ROOT_KINDS = frozenset(("main", "winmain", "dllmain", "export", "static_initializer", "address_in_global_data", "thread_start"))
_GAP_KINDS = frozenset(("compilation_failed", "compile_error", "size_not_recorded", "compile_time_call", "code_without_function"))
_PROGRAM_ROOTS = ("main", "winmain", "dllmain", "export")
_ABSENT = {"template_without_instance": "unresolved_calls_in_templates_without_instance",
           "library_pointer": "unresolved_calls_to_library_pointers"}
_PLACE = re.compile(r"(.*?):(\d+):(\d+):(.*)", re.DOTALL)
_OPERATOR = re.compile(r"(^|::)operator\b")
_NO_SHAPE = (-1, False, "")
_KEY_COLUMNS = ("function_key", "caller_key", "callee_key", "called_key", "detail")


class _Tables:
    """The rows of one conversion, and what is known about the functions. Counts what was written and what was left out."""

    def __init__(self, results: Path, output: Path, progress: Progress | None) -> None:
        self.results, self.output, self.progress = results, output, progress
        self.written: Counter[str] = Counter(dict.fromkeys(QUERIES, 0))
        self.input_kinds: set[str] = set()         # of every row that the query ``inputs`` found
        self.with_body = 0                          # functions of the program itself, not of a library
        self.left_out: Counter[str] = Counter()
        self.reading = ""                           # the result table that is being read
        self.same: dict[str, str] = {}              # key of a declaration, and of the same function with its body
        # Parameters, variadic and linkage of every function that has a row.
        self.shapes: dict[bytes, tuple[int, bool, str]] = {}
        self.without_row: dict[bytes, tuple[str, int, str]] = {}    # place and signature of the functions that have none
        self.shared: dict[str, list[str]] = {}      # the functions that may own each piece of shared code
        self.lost: list[tuple[str, int, str]] = []  # code without a function that may call anything or reads outside data
        self.names: dict[str, set[str]] = {}        # by the word that a call to them would contain
        self.linked: dict[str, set[str]] = {}       # keys of the functions with C linkage, by short name
        self.program_roots: set[str] = set()
        # Keys and scopes of the functions that share their short name with a program root or an export.
        self.watched: dict[str, dict[str, tuple[str, ...]]] = {}
        self.unconstructed: dict[str, str] = {}     # overrides for a library, of a class without a known constructor
        # Constructors, destructors and assignments, and what each calls, unless it calls something else than such functions.
        self.trivial: dict[str, set[str]] = {}
        self.deallocators: set[str] = set()         # of a class
        self.replaced: set[str] = set()             # `operator new` and `operator delete` of the whole program
        # Plain name, number of parameters, linkage and a hash of the whole signature of those that the database only has a declaration of.
        self.declarations: dict[str, tuple[str, int, str, bytes]] = {}
        self.declared: dict[str, list[str]] = {}    # their keys, by the words that code which uses them can contain
        # Number of parameters, key, linkage and the same hash of those with a body, by plain name.
        self.bodies: dict[str, list[tuple[int, str, str, bytes]]] = {}
        self.used: dict[str, int] = {}              # those that something calls or names, and how, see prebuilt.USES
        self.templates: Templates | None = None     # only needed if there are compile errors
        self.unchecked: list[str] = []              # result sets about lost code that are missing although code was lost

    def rows(self, query: str, result_set: str) -> Iterator[dict[str, str]]:
        """The rows of a table. What one says about a declaration, it says about the function with the body."""
        for row in self._read_rows(query, result_set):
            for column in _KEY_COLUMNS:
                if (same := self.same.get(row.get(column) or "")) is not None:
                    row[column] = same
            yield row

    def has(self, query: str, result_set: str) -> bool:
        return (self.results / f"{query}.{result_set}.csv").is_file()

    def _read_rows(self, query: str, result_set: str) -> Iterator[dict[str, str]]:
        name = f"{query}.{result_set}.csv"
        with (self.results / name).open(encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream):
                self.reading = name
                yield row

    def functions(self, result_set: str) -> Iterator[dict[str, str]]:
        """The rows of ``functions`` or ``shapes``, without those of a declaration whose body has its own."""
        for row in self._read_rows(result_set, result_set):
            if row["function_key"] not in self.same:
                yield row

    def use(self, key: str, kind: str = "") -> None:
        if key in self.declarations:
            self.used[key] = self.used.get(key, 0) | USES.get(kind, 0)

    def write(self, stream: TextIO, table: str, *row: Any) -> None:
        stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.written[table] += 1
        if self.progress and self.written[table] % 100_000 == 0:
            self.progress(table, self.written[table])

    def open(self, table: str) -> TextIO:
        return (self.output / f"{table}.jsonl").open("w", encoding="utf-8", newline="\n")

    def place(self, key: str) -> re.Match[str] | None:
        """Path, line, column and identity in a key. None: the program only has a declaration of the function."""
        version, _, text = key.partition("|")
        if version != KEY_VERSION:
            raise ValueError(f"{self.reading} has a function key of another version than {KEY_VERSION}: {key[:200]!r}. Results of "
                             "different versions don't fit together: run all queries of one version of the query pack again")
        place = _PLACE.fullmatch(text)
        return None if place and _names_a_type(place[1]) else place

    def digest(self, key: str) -> bytes:
        return self._read(key)[1]

    def _read(self, key: str) -> tuple[re.Match[str] | None, bytes]:
        """Place and hash of a key. Notes a function with a body that has no row, unless it is a build probe's."""
        place, digest = self.place(key), _digest(key)
        if place and digest not in self.shapes and not PROBE.search(place[1]):
            self.without_row.setdefault(digest, (place[1], int(place[2]), place[4]))
        return place, digest

    def key(self, key: str) -> str | None:
        """A short key: the place and a hash of the whole key. None for a function of a build probe."""
        place, digest = self._read(key)
        if place and self.probe(place[1]):
            return None
        return f"{place[1]}:{place[2]}:{place[3]}#{digest.hex()}" if place else f"#{digest.hex()}"

    def probe(self, path: str) -> bool:
        if PROBE.search(path) is None:
            return False
        self.left_out["build_probe_rows"] += 1
        return True

    def use_by_name(self, word: str, *, by_linker: bool) -> None:
        """Code that the database doesn't have can call each function with this name, also one without a body."""
        for key in self.declared.get(word.removeprefix("~"), ()):
            if not by_linker or self.declarations[key][2]:
                self.use(key, "direct")

    def called_by_name(self, word: str) -> Iterator[tuple[str, str]]:
        """The functions that ``word`` may call, as a name or a key. Nobody has to call the start of a program."""
        for name in self.names.get(word.removeprefix("~"), ()):
            if name in self.watched:
                yield from (("", key) for key in self.watched[name] if key not in self.program_roots)
            else:
                yield name, ""


def build_export(results: Path | str, output: Path | str, *, database_sha256: str, source_root: Path | str,
                 source_files: Iterable[str] | None = None, compile_lists: Iterable[Path | str] = (),
                 source_archive: Path | str | None = None, windows_paths: bool = False,
                 accepted_empty: Iterable[str] = (), progress: Progress | None = None,
                 headers_known: bool = True) -> dict[str, Any]:
    """Write the export to the new folder ``output`` and return its manifest.

    ``source_files`` are the reviewed files, relative to ``source_root``; without it, every file below ``source_root``.
    ``compile_lists`` are the build's own lists of what it compiles. With them, a file that neither they nor the database
    have isn't part of the build and calls nothing in it. Without them, or if the database compiled a file that no list has,
    the lists aren't the whole build: every function whose name such a file mentions gets a gap. The same goes for a listed
    file that the database misses. ``headers_known`` is false if the build is known to use headers that the database misses:
    the lists then decide about source files only.

    ``accepted_empty`` names tables that the operator accepts as empty in this database, although it is large.

    ``source_archive`` is the ``src.zip`` of the database. It has the text of files with compile errors that aren't below
    ``source_root``. Without that text nobody knows what such a file calls, and nothing can be ruled out.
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
        empty = _empty_results(tables)
        joined = _same_functions(tables)
        _known_functions(tables)
        roots = _program_roots(tables)
        exports = _exports(tables, root, reviewed, has_shapes, windows_paths)
        _functions(tables, has_shapes)
        _roots(tables, roots, exports)
        _calls(tables, records["pointer_calls"]["present"], has_shapes)
        _facts(tables, records)
        if records["gaps"]["finished"]:
            _build_files(tables)
        with SourceArchive(Path(source_archive)) if source_archive else nullcontext() as archive:
            files, compile_list = _gaps(tables, root, reviewed, lists, has_shapes, windows_paths, archive, headers_known)
        (unexpected, expected), asked = _empty_in_large(tables, records), frozenset(accepted_empty)
        manifest = {
            "schema": SCHEMA, "key_version": KEY_VERSION, "database_sha256": database_sha256,
            "complete": all(records[query]["finished"] for query in COMPLETE) and joined and not empty
            and _names_faulty_classes(tables) and not tables.without_row and not tables.unchecked and not _without_library_sets(tables),
            "finished": [_FINISHED.get(query, query) for query, record in records.items()
                         if query not in REQUIRED and record["finished"]],
            "warnings": [f"{query} is {'partial' if records[query]['present'] else 'missing'}: {text}"
                         for query, text in WARNINGS.items() if not records[query]["finished"]]
            + [_EMPTY.format(name) for name in empty]
            + [f"{name}.{name} is empty although {_large(tables)}: {WARNINGS[name]}"
               + (". The operator accepted that for this database (accepted_empty_tables)" if name in asked else "")
               for name in unexpected]
            + ([f"{' and '.join(f'{name}.{name}' for name in expected)} may be empty although {_large(tables)}: the query inputs "
                f"found only input of the kinds {', '.join(sorted(tables.input_kinds))}, which these queries don't follow"]
               if expected else [])
            + [f"accepted_empty_tables names {name} of this database without need: "
               + ("the table has rows" if tables.written[name] else "nothing asks for rows in it, or the query didn't finish")
               for name in sorted(asked.difference(unexpected))]
            + ([] if joined else [_NOT_JOINED])
            + ([] if _names_faulty_classes(tables) else [_CLASSES_NOT_CHECKED])
            + ([_LOST_CODE_NOT_CHECKED.format(", ".join(tables.unchecked))] if tables.unchecked else [])
            + ([_LIBRARIES_NOT_CHECKED.format(", ".join(sets))] if (sets := _without_library_sets(tables)) else [])
            + _function_warnings(tables) + _list_warnings(compile_list),
            "unusable": _unusable(tables, records, empty, [name for name in unexpected if name not in asked], database_sha256),
            "accepted_empty": [name for name in unexpected if name in asked],
            "queries": records, "rows": dict(sorted(tables.written.items())), "left_out": dict(sorted(tables.left_out.items())),
            "compile_time": _compile_time(tables), "source_files": files, "compile_list": compile_list and
            {name: value for name, value in compile_list._asdict().items() if name != "assembly"}}
        (partial / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        partial.rename(destination)
    finally:
        shutil.rmtree(partial, ignore_errors=True)
    return manifest


def _empty_results(tables: _Tables) -> list[str]:
    """Tables without a row that every program has rows in. A query can end without an error and still have lost its results."""
    if not any(row["has_body"] == "true" for row in tables.functions("functions")):
        return ["functions.functions"]
    return [f"{query}.{name}" for query, name in (("calls", "calls"), ("gaps", "files"))
            if next(tables.rows(query, name), None) is None]


def _empty_in_large(tables: _Tables, records: Mapping[str, dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Tables without a row in a large program: those that should have some, and those that are rightly empty."""
    empty = [query for query in FOUND_IN_LARGE
             if tables.with_body >= LARGE and records[query]["finished"] and not tables.written[query]]
    # If all input is of a kind that isn't followed, such as the command line, two of the queries have nothing to follow.
    # A kind that isn't known here could be followed.
    if not records["inputs"]["finished"] or not tables.input_kinds or tables.input_kinds - OTHER_INPUT:
        return empty, []
    return [name for name in empty if name == "pointer_calls"], [name for name in empty if name != "pointer_calls"]


def _large(tables: _Tables) -> str:
    return f"the query finished and the program has {tables.with_body} functions with a body"


def _unusable(tables: _Tables, records: Mapping[str, dict[str, Any]], empty: Iterable[str], empty_in_large: Iterable[str],
              database: str) -> dict[str, str]:
    """The queries whose result is missing, partial or impossibly empty, and why. A missing row looks like a fact that isn't
    there, so nobody may hold a finding back because of this export."""
    found = {query: str(record.get("reason") or ("it did not finish" if record["present"] else "it has no result"))
             for query, record in records.items() if not record["finished"]}
    # shapes.shapes has a row for each function of the program.
    if "shapes" not in found and next(tables.rows("shapes", "shapes"), None) is None:
        empty = [*empty, "shapes.shapes"]
    for name in empty:
        found.setdefault(name.partition(".")[0], f"its table {name} is empty although the query finished")
    for query in empty_in_large:
        found[query] = (f"its table {query}.{query} is empty although {_large(tables)}. That can be right, for example if nothing "
                        "but declared functions gets input, and then a restart alone doesn't change it. If it is right, add "
                        f'"{database}:{query}" to accepted_empty_tables under [jobs.job_program_reachability.settings] in the '
                        "host's private file (data/local-exclusions.toml), and restart the run")
    return found


def _record(results: Path, query: str, result_sets: tuple[str, ...]) -> dict[str, Any]:
    """What is known about one run of a query. Only a recorded exit code 0 counts as finished."""
    present = all((results / f"{query}.{name}.csv").is_file() for name in result_sets)
    path = results / f"{query}.json"
    record = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    return {**record, "present": present, "finished": present and record.get("exit_code") == 0}


def _compile_time(tables: _Tables) -> dict[str, dict[str, Any] | None]:
    """The calls in code that the compiler evaluates, by what they are a part of. None: the results are from an older pack."""
    outside = {row["context"]: int(row["calls"]) for row in tables.rows("gaps", "compile_time")} \
        if (tables.results / "gaps.compile_time.csv").is_file() else None
    if not (tables.results / "calls.compile_time.csv").is_file():
        return {"left_out": None, "kept": None, "outside_functions": outside}
    found: dict[str, dict[str, Any] | None] = {"left_out": {}, "kept": {}, "outside_functions": outside}
    for row in tables.rows("calls", "compile_time"):
        found["left_out" if row["left_out"] == "true" else "kept"].setdefault(row["context"], {})[row["kind"]] = int(row["rows"])
    return found


def _function_warnings(tables: _Tables) -> list[str]:
    return [f"{count} {text}, so nothing can be ruled out" for count, text in (
        (len(tables.without_row), "functions with a body have no row in functions.functions.csv"),
        (len(tables.lost), "places have code whose function isn't known and that may call anything or reads outside data"))
        if count]


def _list_warnings(compile_list: CompileList | None) -> list[str]:
    if compile_list is None:
        return ["no compile list: a source file that the database doesn't have may still be part of the build"]
    return [f"{len(files)} {text}" for files, text in (
        (compile_list.missing, "files of the compile list aren't in the database"),
        (compile_list.unlisted, "compiled files aren't in the compile list, so it isn't the whole build, and a source file "
                                "that the database doesn't have may still be part of it")) if files]


def _names_a_type(text: str) -> bool:
    """``get<Item@src/a.cpp`` from ``get<Item@src/a.cpp:3:5:>()``: the place of a type, not the path of a file."""
    name, at, _ = text.partition("@")
    return bool(at) and ("<" in name or name.count("(") > name.count(")"))


def _digest(key: str) -> bytes:
    return hashlib.sha256(key.encode()).digest()[:8]


def _kind(tables: _Tables, row: dict[str, str], known: frozenset[str]) -> str:
    if row["kind"] not in known:
        raise ValueError(f"{tables.reading} has a row of a kind that this version doesn't know: {row['kind']!r}")
    return row["kind"]


def _same_functions(tables: _Tables) -> bool:
    """Read which declarations and bodies are one function. False: the results are from an older pack, which doesn't say."""
    if not tables.has("functions", "same_function"):
        return False
    tables.same = {row["declaration_key"]: row["function_key"] for row in tables.rows("functions", "same_function")}
    if tables.same:
        tables.left_out["declarations_of_functions_with_a_body"] = len(tables.same)
    return True


def _faulty_classes(tables: _Tables, damage: Damage | None) -> dict[str, str]:
    """The member functions of classes that may have lost a base or an override in a file with errors, also in a base."""
    found: dict[str, str] = {}
    for row in tables.rows("gaps", "faulty_classes") if _names_faulty_classes(tables) else ():
        path = row["path"]
        if (damage is None or path in damage.wide or (path, int(row["line"])) in damage.overrides) \
                and (key := tables.key(row["function_key"])) is not None:
            found[key] = min(path, found.get(key, path))
    return found


def _names_faulty_classes(tables: _Tables) -> bool:
    return tables.has("gaps", "faulty_classes")


def _damage(tables: _Tables, errors: dict[str, list[dict[str, str]]], texts: Callable[[str], list[bytes]]) -> Damage | None:
    """What the errors can have cost. None: the results are from an older pack, which doesn't say where code is missing."""
    if tables.templates is None:
        if errors or tables.has("gaps", "damage") and next(tables.rows("gaps", "damage"), None):
            tables.unchecked = [f"gaps.{name}" for name in RESULT_SETS if not tables.has("gaps", name)]
        return None
    return assess(errors, Source(
        texts, [row["path"] for row in tables.rows("gaps", "files") if row["path"]],
        lambda result_set: [row for row in tables.rows("gaps", result_set) if not PROBE.search(row.get("path") or "")],
        tables.key, tables.names, tables.templates))


def _named_functions(tables: _Tables, damage: Damage) -> dict[str, tuple[str, int]]:
    """The functions that lost code can call by a name, and a place that has this name."""
    found: dict[str, tuple[str, int]] = {}
    for row in tables.functions("functions") if damage.words else ():
        # Every operator has the same first word, and the ones that code can use are in ``unnamed``.
        word = _short(row).removeprefix("~")
        if word in damage.words and word != "operator" and damage.names(row["name"], row["is_virtual"] == "true") \
                and (key := tables.key(row["function_key"])) is not None and key not in tables.program_roots:
            found.setdefault(key, damage.words[word])
    return found


def _known_functions(tables: _Tables) -> None:
    """What the other tables need to know about all functions before they are read."""
    roots = {row["function_key"] for row in tables.rows("roots", "roots") if row["kind"] in _PROGRAM_ROOTS}
    for row in tables.functions("functions"):
        key = row["function_key"]
        tables.place(key)
        tables.shapes[_digest(key)] = _NO_SHAPE
        if _kind(tables, row, _FUNCTION_KINDS) == "shared_code" and (shared := tables.key(key)) is not None:
            tables.shared[shared] = []
        if key in roots:
            tables.watched[_short(row)] = {}


def _short(row: dict[str, str]) -> str:
    return short_name(row["name"] or row["signature"])


def _words(row: dict[str, str]) -> set[str]:
    """Code that uses this function has one of these words: its name, or for an operator, which needs none, that of its class."""
    names = plain_name(row["name"] or row["signature"]).split("::")
    return {_short(row).removeprefix("~"), *(names[-2:-1] if _OPERATOR.search(row["name"]) else ())}


def _allocation(name: str) -> str:
    """``operator new`` or ``operator delete``, also those for arrays: ``replaced`` for one of the whole program, ``deallocators`` for
    ``operator delete`` of a class, otherwise empty."""
    if (found := re.search(r"(^|::)operator (new|delete)\s*(\[\])?(<.*>)?$", name)) is None:
        return ""
    return "replaced" if not found[1] else "deallocators" if found[2] == "delete" else ""


def _program_roots(tables: _Tables) -> list[tuple[str, str, str, int]]:
    rows = []
    for row in tables.rows("roots", "roots"):
        if (key := tables.key(row["function_key"])) is None:
            continue
        rows.append((key, _kind(tables, row, _ROOT_KINDS), row["path"], int(row["line"] or 0)))
        if row["kind"] in _PROGRAM_ROOTS:
            tables.program_roots.add(key)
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
    for row in tables.functions("shapes") if has_shapes else ():
        tables.written["shapes"] += 1               # They are written to the table of the functions.
        shape = (int(row["parameters"]), row["variadic"] == "true", row["linkage"])
        if (digest := tables.digest(row["function_key"])) in tables.shapes:
            tables.shapes[digest] = shared.setdefault(shape, shape)
    if all(tables.has("gaps", name) for name in RESULT_SETS):
        tables.templates = Templates()
    with tables.open("functions") as stream:
        for row in tables.functions("functions"):
            if (key := tables.key(row["function_key"])) is None:
                continue
            has_body = row["has_body"] == "true"
            signature = row["signature"]
            parameters, variadic, linkage = tables.shapes[_digest(row["function_key"])]
            if has_body:
                tables.with_body += row["in_source"] == "true"
                short = _short(row)
                tables.names.setdefault(short.removeprefix("~"), set()).add(short)
                if short in tables.watched:
                    tables.watched[short][key] = split_name(signature)[0][:-1]
                if tables.templates is not None and row["kind"] in _TEMPLATES:
                    tables.templates.add(key, row["name"] or short, (row["path"], int(row["start_line"] or 0),
                                         int(row["end_line"] or 0)), virtual=row["is_virtual"] == "true")
                if linkage:
                    tables.linked.setdefault(short, set()).add(key)
                if special_member(row["name"]):
                    tables.trivial[key] = set()
                if kind := _allocation(row["name"]):
                    getattr(tables, kind).add(key)
                tables.bodies.setdefault(plain_name(row["name"]), []).append((parameters, key, linkage, _whole(tables, row)))
            elif row["kind"] != "shared_code":
                tables.declarations[key] = plain_name(row["name"]), parameters, linkage, _whole(tables, row)
                for word in _words(row):
                    tables.declared.setdefault(word, []).append(key)
            tables.write(stream, "functions", key, row["name"], row["path"], int(row["start_line"] or 0),
                         int(row["end_line"] or 0), has_body, row["is_virtual"] == "true", parameters, variadic, signature,
                         row["kind"] == "compiler_generated", *(_column_and_full_name(tables, row) if has_body else ()))


def _whole(tables: _Tables, row: dict[str, str]) -> bytes:
    """The signature in the key, as a hash. That one also has the template arguments of the classes around the function."""
    key = row["function_key"]
    return _digest(place[4] if (place := tables.place(key)) else key.partition("|")[2])


def _column_and_full_name(tables: _Tables, row: dict[str, str]) -> tuple[int | None, str | None]:
    """Both are only in the key. It has the first of several definitions, and the row can be about another one."""
    if (place := tables.place(row["function_key"])) is None:
        return None, None
    return int(place[3]) if place.group(1, 2) == (row["path"], row["start_line"]) else None, place[4]


def _roots(tables: _Tables, roots: list[tuple[str, str, str, int]], exports: list[tuple[str, Export]]) -> None:
    with tables.open("roots") as stream:
        for row in roots:
            tables.use(row[0], row[1])
            tables.write(stream, "roots", *row)
        for known, named in exports:
            keys = {known} if known else _exported(tables, named)
            if not keys:
                tables.left_out["exports_without_a_function"] += 1
            for key in sorted(keys):
                tables.program_roots.add(key)
                tables.use(key)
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
        place = (tables.digest(row["caller_key"]), row["path"], row["line"], row["column"])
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
                if query == "pointer_calls":
                    tables.written[query] += 1      # They are written to the table of the calls.
                if (special := tables.trivial.get(caller)) is not None:
                    if callee in tables.trivial:
                        special.add(callee)
                    else:
                        del tables.trivial[caller]
                kind = _kind(tables, row, _CALL_KINDS if callee else _UNRESOLVED_KINDS)
                kind, line = _CALLS.get(kind, kind), int(row["line"] or 0)
                if kind == "virtual" and row.get("candidates") == "1":
                    kind = "virtual_single"
                if callee:
                    tables.use(callee, kind)
                if caller in tables.shared:
                    kind = _SHARED_CALLS.get(kind, kind)
                elif kind == "shared_code":
                    tables.shared.setdefault(callee, []).append(caller)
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
            tables.use(callee)
            if caller:
                tables.trivial.pop(caller, None)
                tables.write(stream, "calls", caller, callee, "callback", row["path"], int(row["line"] or 0), "")
            else:
                tables.unconstructed[callee] = f"{row['path']}:{row['line']}"


def _calling_nothing(calls: dict[str, set[str]]) -> tuple[set[str], int]:
    """The special members that call nothing but others of these, and how many of them call one."""
    callers: dict[str, list[str]] = {}
    for caller, callees in calls.items():
        for callee in callees:
            callers.setdefault(callee, []).append(caller)
    other = [callee for callee in callers if callee not in calls]
    found = set(calls)
    while other:
        for caller in callers.get(other.pop(), ()):
            if caller in found:
                found.remove(caller)
                other.append(caller)
    return found, sum(bool(calls[key]) for key in found)


def _namesakes(tables: _Tables, name: str, parameters: int) -> list[str]:
    return [key for number, key, *_ in tables.bodies.get(name, ()) if number == parameters or -1 in (number, parameters)]


def _not_joined(tables: _Tables) -> dict[str, str]:
    """The bodies that may be the one of a declaration with callers, and the name of that declaration.

    ``functions.same_function`` only joins the two if nothing speaks against it. All that a body has in common with such a
    declaration here is its name and the number of its parameters.
    """
    found = {}
    for declaration in sorted(tables.used):
        name, parameters, *_ = tables.declarations[declaration]
        for key in _namesakes(tables, name, parameters):
            found[key] = name
    return found


def _prebuilt(tables: _Tables, files: list[tuple[str, bool]], assembled: Collection[str], same: Callable[[str], str]) -> Prebuilt:
    """The functions with a body that a library can call, see prebuilt.py. ``assembled``: the names that assembly code defines."""
    def rows(result_set: str) -> Iterable[dict[str, str]]:
        return tables.rows("gaps", result_set) if tables.has("gaps", result_set) else ()

    def pairs(result_set: str, first: str, second: str, by: Callable[[str], str | None] = str) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        for row in rows(result_set):
            if (each := by(row[first])) is not None:
                found.setdefault(each, set()).add(row[second])
        return found

    linkages = {(tables.key(row["function_key"]), row["kind"]) for row in rows("linkages")}

    def has_a_body(declaration: str) -> bool:
        """In C++, another function can have the same name, so the types of the parameters have to be the same too."""
        name, parameters, _, whole = tables.declarations[declaration]
        in_c = (declaration, "c") in linkages
        return in_c and name in assembled or any(
            (linkage != "" and (number == parameters or -1 in (number, parameters)) if in_c else linkage == "" and other == whole)
            and (key, "internal") not in linkages for number, key, linkage, other in tables.bodies.get(name, ()))

    def bodies(declaration: str, missing: bool) -> list[str]:
        if (joined := tables.same.get(declaration)) is not None:
            return [key] if (key := tables.key(joined)) is not None else []
        if not missing or (found := tables.declarations.get(tables.key(declaration) or "")) is None:
            return []
        return [key for key in _namesakes(tables, *found[:2]) if (key, "internal") not in linkages]

    def identity(key: str) -> str:
        return place[4] if (place := tables.place(tables.same.get(key, key))) else ""

    known = Known(files, pairs("includes", "path", "included"), pairs("declared_in", "function_key", "path", tables.key),
                  pairs("class_declarations", "class_name", "path"), pairs("member_definitions", "path", "source"),
                  pairs("undefined", "path", "signature"))
    return find(lambda: tables._read_rows("functions", "functions"), identity, tables.key, tables.used, has_a_body, bodies, known, same)


def _without_library_sets(tables: _Tables) -> list[str]:
    return [f"gaps.{name}" for name in SETS if not tables.has("gaps", name)]


def _assembled(root: Path, on_disk: Mapping[str, str], compile_list: CompileList | None, same: Callable[[str], str]) -> set[str]:
    """The names that the assembly code of the program defines, from the files that the build's own lists have."""
    paths = {on_disk[same(path)] for path in compile_list.assembly if same(path) in on_disk} if compile_list else ()
    return set().union(*(assembly_names((root / path).read_bytes()) for path in paths))


def _use_from_lost_code(tables: _Tables, keys: Iterable[str]) -> None:
    for key in keys:
        tables.use(key, "direct")


def _more_instances(tables: _Tables, templates: Iterable[tuple[str, int, int, str]]) -> Iterator[str]:
    """Write a function without a body for each template that a library can make an instance of, and give their keys.

    The database has other instances at most. What is known about their callers says nothing about the one of the library.
    """
    with (tables.output / "functions.jsonl").open("a", encoding="utf-8", newline="\n") as stream:
        for path, start, end, name in sorted(templates):
            key = f"{path}:{start}:0#{_digest(f'instance in a library|{path}:{start}:{end}:{name}').hex()}"
            tables.write(stream, "functions", key, name, path, start, end, False, False, -1, False, name, False)
            yield key


def _facts(tables: _Tables, records: dict[str, dict[str, Any]]) -> None:
    columns = {"inputs": ("kind", "api", "output", "path", "line"),
               "input_returned": ("output", "kind", "path", "line", "certain"), "input_parameters": ("parameter", "kind")}
    for table, names in columns.items():
        if not records[table]["present"]:
            continue
        with tables.open(table) as stream:
            handed_on = set()
            for row in tables.rows(table, table):
                if table == "inputs":
                    tables.input_kinds.add(row["kind"])
                if not row["function_key"]:
                    if not tables.probe(row["path"]):
                        tables.lost.append((row["path"], int(row["line"] or 0), "it reads outside data"))
                    continue
                if (key := tables.key(row["function_key"])) is None:
                    continue
                values = [int(row[name] or 0) if name == "line" else row[name] for name in names]
                tables.write(stream, table, key, *values)
                # What shared code reads, each of its functions reads. For them, one place of each fact is enough.
                fact = (key, *(row[name] for name in names if name not in ("path", "line")))
                if key in tables.shared and fact not in handed_on:
                    handed_on.add(fact)
                    for owner in tables.shared[key]:
                        tables.write(stream, table, owner, *values)


def _build_files(tables: _Tables) -> None:
    """Every file of the build, also a header without a function. A partial list would call a known file unknown."""
    with tables.open("build_files") as stream:
        for row in tables.rows("gaps", "files"):
            if row["path"] and not PROBE.search(row["path"]):
                tables.write(stream, "build_files", row["path"])


def _gaps(tables: _Tables, root: Path, reviewed: Iterable[str], lists: dict[str, list[str]], has_shapes: bool,
          windows_paths: bool, archive: SourceArchive | None, headers_known: bool) -> tuple[dict[str, int], CompileList | None]:
    def same(path: str) -> str:
        return path.lower() if windows_paths else path

    in_source: dict[str, bool] = {}
    compiled = []
    files = []
    for row in tables.rows("gaps", "files"):
        if row["path"]:
            in_source[same(row["path"])] = row["in_source"] == "true"
            files.append((row["path"], row["compiled"] == "true"))
            if row["in_source"] == "true" and row["compiled"] == "true":
                compiled.append(row["path"])
    faulty: dict[str, str] = {}
    errors: dict[str, list[dict[str, str]]] = {}
    called: list[tuple[str, str, int]] = []         # what code without a function calls
    for row in tables.rows("gaps", "gaps"):
        kind = _kind(tables, row, _GAP_KINDS)
        if kind == "compile_time_call":
            tables.left_out["compile_time_calls"] += 1
        elif kind == "code_without_function":
            if tables.probe(row["path"]):
                continue
            if not row["detail"]:
                tables.lost.append((row["path"], int(row["line"] or 0), "it calls a function that isn't known"))
            elif (key := tables.key(row["detail"])) is not None:
                tables.use(key, "direct")
                called.append((key, row["path"], int(row["line"] or 0)))
        elif not tables.probe(row["path"]):         # also in a library: its code can call the reviewed source
            faulty.setdefault(row["path"], f"{kind} in line {row['line']}: {row['detail']}")
            errors.setdefault(row["path"], []).append(row)
    reviewed = list(reviewed)
    on_disk = {same(path): path for path in reviewed}
    compile_list = match_compile_lists(lists, in_source, compiled, same) if lists else None
    missing = {same(path): path for path in compile_list.missing} if compile_list else {}
    whole_build = compile_list is not None and not compile_list.unlisted
    counts = Counter({"files_with_code": 0, "files_not_in_this_build": 0, "files_of_other_compilers": 0,
                      "files_missing": 0, "files_with_errors": len(faulty)})
    mentioned: dict[tuple[str, str], list[Any]] = {}
    unknown: set[str] = set()                       # these files can call anything

    def texts(path: str) -> list[bytes]:
        found = archive.texts(path) if archive else []
        if len(set(found)) != 1 and (root / path).resolve().is_relative_to(root) and (root / path).is_file():
            return [(root / path).read_bytes()]
        return found

    if (damage := _damage(tables, errors, texts)) is not None:
        faulty = {path: faulty.get(path) or f"compile_error: {reason}" for path, reason in damage.wide.items()}
        counts.update(summary(damage))

    def mention(path: str, *, by_linker: bool = False, text: bytes | None = None) -> None:
        if (found := mentions(root / path, text)) is None:
            counts["files_that_nobody_can_read"] += 1
            unknown.add(path)
            gap("caller_files_missing", path, "it isn't text in a known encoding, so nobody knows what it calls")
            return
        words, linker_names = found
        callees = {callee: line for word, line in (linker_names if by_linker else {**linker_names, **words}).items()
                   for callee in tables.called_by_name(word)}
        if by_linker:
            callees.update({("", key): line for word, line in words.items() for key in tables.linked.get(word, ())
                            if key not in tables.program_roots})
        for word in linker_names if by_linker else words.keys() | linker_names.keys():
            tables.use_by_name(word, by_linker=False)
        for word in words if by_linker else ():
            tables.use_by_name(word, by_linker=True)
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
            elif listed or not whole_build or suffix in HEADERS and (compile_list.missing or not headers_known):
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
            if (known := on_disk.get(same(path))) is not None:
                mention(known)
            elif (root / path).resolve().is_relative_to(root) and (root / path).is_file():
                mention(path)
            elif found := set(archive.texts(path)) if archive else ():
                for text in sorted(found):
                    mention(path, text=text)
            else:
                counts["files_with_errors_without_text"] += 1
                unknown.add(path)
                gap("caller_files_missing", path, "it has compile errors and isn't in the reviewed source"
                    f"{' or the source archive' if archive else ''}, so nobody knows what it calls")
        for path, reason in sorted(damage.unread.items()) if damage else ():
            if path not in unknown:
                gap("caller_files_missing", path, f"{reason}, so it can define a macro that nobody knows, and code that a compile "
                    "error can have cost can use it")
        for (name, key), (number, first, line) in sorted(mentioned.items()):
            gap("callers_not_recorded", first, f"named in {number} source file(s) whose calls aren't known", name, key, line)
        c_functions = sorted(set().union(*tables.linked.values()) - tables.program_roots)
        for key in c_functions:
            gap("callers_not_recorded", "", "it has C linkage, so other linked code can call it by its name", function=key)
        calling_nothing, calling_others = _calling_nothing(tables.trivial)
        trivial = sorted(calling_nothing - tables.program_roots)
        for key in trivial:
            gap("callers_not_recorded", "", "it is a constructor, destructor or assignment that calls nothing but other such "
                "functions, and the database doesn't record every use of such a function", function=key)
        deallocators = sorted(tables.deallocators - tables.program_roots)
        for key in deallocators:
            gap("callers_not_recorded", "", "it is a deallocation function, and the database doesn't record that a deleting "
                "destructor or a failed new expression calls it", function=key)
        named = _named_functions(tables, damage) if damage else {}
        unnamed = sorted(damage.unnamed.items()) if damage else []
        _use_from_lost_code(tables, (*named, *(key for key, _ in unnamed)))
        not_joined = _not_joined(tables)
        for key, name in sorted(not_joined.items()):
            gap("callers_not_recorded", "", f"the database also has a declaration of {name} with callers and as many parameters, "
                "and doesn't say that it is another function", function=key)
        prebuilt = _prebuilt(tables, files, _assembled(root, on_disk, compile_list, same), same)
        inline = sorted(set(prebuilt.functions) - tables.program_roots)
        for key in (*inline, *_more_instances(tables, prebuilt.templates)):
            gap("callers_not_recorded", "", CALLED_BY_LIBRARY, function=key)
        written = sorted((prebuilt.written | tables.replaced) - tables.program_roots)
        for key in written:
            gap("callers_not_recorded", "", WRITTEN_FOR_LIBRARY, function=key)
        for key, (path, line) in sorted(named.items()):
            gap("callers_not_recorded", path, "named where a compile error can have cost code", function=key, line=line)
        for key, (path, line) in unnamed:
            if key not in tables.program_roots:
                gap("callers_not_recorded", path, "code that a compile error can have cost may call it without its name",
                    function=key, line=line)
        faulty_classes = _faulty_classes(tables, damage)
        for key, path in sorted(faulty_classes.items()):
            gap("callers_not_recorded", path, "its class or a base of it is declared in this file, which has compile errors, so "
                "the function may override one that nothing shows", function=key)
        for key, path, line in called:
            gap("callers_not_recorded", path, "code calls it, and nobody knows which function has that code",
                function=key, line=line)
        for path, line, reason in tables.lost:
            gap("producer_gap", path, f"nobody knows which function has this code, and {reason}", line=line)
        missing_rows: dict[str, list[Any]] = {}
        for path, line, signature in tables.without_row.values():
            missing_rows.setdefault(path, [0, line, signature])[0] += 1
        for path, (number, line, signature) in sorted(missing_rows.items()):
            gap("producer_gap", path, f"{number} function(s) with a body have no row, such as {signature}", line=line)
        for key, place in tables.unconstructed.items():
            gap("callers_not_recorded", "", "a library may call it through its base class, and no constructor of the class "
                f"is known; declared at {place}", function=key)
    counts.update(functions_named_in_them=len(mentioned), functions_named_at_places_of_errors=len(named), functions_with_c_linkage=len(c_functions),
                  special_members_that_call_nothing=len(trivial), special_members_that_call_only_such=calling_others,
                  deallocation_functions=len(deallocators),
                  functions_of_libraries_without_code=prebuilt.declared, headers_of_these_libraries=len(prebuilt.headers),
                  functions_that_these_libraries_may_call=len(inline),
                  functions_written_for_these_libraries=len(written), templates_that_these_libraries_may_use=len(prebuilt.templates),
                  functions_with_a_declaration_not_joined=len(not_joined), functions_of_classes_with_errors=len(faulty_classes),
                  functions_called_by_code_without_function=len({key for key, _, _ in called}),
                  functions_without_a_row=len(tables.without_row), places_of_lost_code=len(tables.lost))
    return dict(counts), compile_list


def _walk(root: Path) -> Iterator[str]:
    for folder, folders, files in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in (".git", ".hg", ".svn"))
        for name in sorted(files):
            yield (Path(folder) / name).relative_to(root).as_posix()
