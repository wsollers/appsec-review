"""The program store: one SQLite file with the functions, calls, roots and gaps of one build."""
from __future__ import annotations

from array import array
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from functools import cached_property, lru_cache
import hashlib
from itertools import groupby, islice
import json
from operator import itemgetter
import os
from pathlib import Path
import posixpath
import re
import shutil
import sqlite3
import struct
import sys
import time
from typing import Any, NamedTuple, Protocol

try:
    import resource
except ModuleNotFoundError:         # Windows
    resource = None                 # type: ignore[assignment]

CORE_VERSION = "reachability-core/1"
# Raise this when a store needs another version of the code to be read correctly, also if its tables stay the same.
FORMAT = "appsec-review/reachability-program/4"

# The position is the stored code. Certain kinds come first. In each class handed-back input is first, and what only a binary
# says is last: the sweep relies on all of this.
KINDS = ("input_returned", "direct_call", "constructor_call", "destructor_call", "virtual_call_single", "inlined_call",
         "import_call", "thread_start", "binary_direct_call",
         "input_returned_possible", "virtual_call", "pointer_call", "callback", "address_taken", "thread_start_possible",
         "data_table", "binary_call")
CODES = {kind: code for code, kind in enumerate(KINDS)}
RETURNED, RETURNED_POSSIBLE = CODES["input_returned"], CODES["input_returned_possible"]
FIRST_POSSIBLE = RETURNED_POSSIBLE
BINARY, BINARY_DIRECT = CODES["binary_call"], CODES["binary_direct_call"]
FROM_BINARY = frozenset((BINARY, BINARY_DIRECT))
BY_SITE = len(KINDS)
_STAGED = {**CODES, "virtual_call_by_site": BY_SITE}
_HANDS_BACK = frozenset(range(1, CODES["thread_start"]))  # certain calls whose caller gets what the function returns
_CALLED = frozenset((CODES["virtual_call"], CODES["pointer_call"]))
# What a binary refers to wherever it has the code of the caller.
_REFERRED = frozenset(CODES[kind] for kind in ("direct_call", "constructor_call", "destructor_call", "import_call", "thread_start",
                                               "callback", "address_taken"))

ROOTS = ("untrusted_input", "main", "entry_point", "export", "thread_start", "static_initialiser",
         "address_in_global_data", "local_input")
SOURCES = ("network", "ipc", "file", "command_line", "environment", "")
# What a gap hides: calls to the named functions, calls that could go anywhere, calls through pointers, or facts about input.
# OPEN: running code outside the store has a call that could go anywhere. It counts like an open call of a function that runs.
OWN, ANY, POINTER, INPUT, OPEN = "own", "any", "pointer", "input", "open"
GAPS = {"source_file_not_compiled": OWN, "callers_not_recorded": OWN, "caller_not_named_in_binary": OWN,
        "caller_files_missing": ANY, "calls_cut_by_limit": ANY, "producer_gap": ANY, "open_calls_not_listed": ANY,
        "open_calls_without_caller": OPEN, "pointer_targets_missing": POINTER, "input_facts_missing": INPUT}
# How a call without a known target picks its target. Without a kind nothing is known about that.
UNRESOLVED = ("pointer", "virtual", "thread", "template")

REASONS = {
    "only_through_possible_calls": "the best path uses a call that may go elsewhere",
    "input_return_not_proved": "the best path needs a function to hand its input to another one, which nobody proved",
    "input_path_not_shown": "the code runs, but no path from untrusted input is known; it could get input through "
                            "stored data, a queue or another thread",
    "no_untrusted_input_roots": "no function of this build is marked as handling untrusted input",
    "input_facts_missing": "a query about untrusted input is missing or didn't finish",
    "caller_not_covered": "a function that leads here may have callers that aren't recorded",
    "unresolved_calls": "a call without a known target may call this function",
    "open_calls_in_running_code": "nothing leads here, but code that may run has calls whose targets aren't all known",
    "pointer_targets_missing": "the targets of calls through pointers are missing or partial, and such a call may call this function",
    "caller_files_missing": "functions of this build that may call this function couldn't be exported",
    "callers_not_recorded": "the producer says that calls to this function may be missing",
    "caller_not_named_in_binary": "the binary shows a caller of this function that it can't name, or can't rule one out",
    "calls_cut_by_limit": "the producer cut calls that may lead here",
    "calls_incomplete": "the producer didn't state that the store is complete",
    "no_program_roots": "no `main`, entry point or export of this build is known, so unused code can't be told apart",
    "producer_gap": "another gap that the producer reported",
    "open_calls_not_listed": "the evidence of a binary doesn't say that it lists every call whose targets aren't known",
    "open_calls_without_caller": "nothing leads here, but a binary has a call whose targets aren't all known in code that may "
                                 "belong to no function of the store, such as a library",
    "source_file_not_compiled": "the file isn't part of this build",
    "ruled_out_by_model": "a model ruled out every step that leads here from untrusted input, and nothing else leads here",
    "function_without_body": "only the declaration is in the program",
    "function_not_in_program": "the key isn't in the store",
    "file_not_in_program": "no function of that file is in the store, and no gap says why. This doesn't show that the file isn't compiled",
    "path_unknown_to_every_build": "no build has a file with this path: it isn't compiled, or the path is written differently there",
    "compiled_file_without_function": "the build has this file, such as a header with only macros, but no function of it",
    "line_not_in_a_function": "the file is known, but the line is outside every function",
    "path_ambiguous": "several files differ only in case",
    "several_functions_match": "different functions hold this line, and their answers differ",
    "item_has_no_location": "the item has neither a key nor a path and line",
}

Progress = Callable[[str, int], None]
_RAW = struct.Struct("=IIBIII")      # source, target, kind, file, line, via; ids in order of arrival
_SORTED = struct.Struct(">IBIIII")   # source, kind, target, file, line, via; final ids, sorts as bytes
_ROWS = 50_000
_CHUNK = 1 << 18
_BUCKET = 1_000_000

_SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE files(id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, folded TEXT NOT NULL);
CREATE TABLE vias(id INTEGER PRIMARY KEY, text TEXT NOT NULL);
CREATE TABLE functions(id INTEGER PRIMARY KEY, key TEXT NOT NULL UNIQUE, name TEXT NOT NULL, short TEXT NOT NULL,
  file INTEGER NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, has_body INTEGER NOT NULL,
  is_virtual INTEGER NOT NULL, parameters INTEGER NOT NULL, variadic INTEGER NOT NULL, generated INTEGER NOT NULL);
CREATE TABLE calls(source INTEGER PRIMARY KEY, certain INTEGER NOT NULL, targets BLOB NOT NULL, kinds BLOB NOT NULL,
  sites BLOB NOT NULL);
CREATE TABLE unresolved(function INTEGER NOT NULL, short TEXT NOT NULL, target TEXT NOT NULL, file INTEGER NOT NULL,
  line INTEGER NOT NULL, kind TEXT, arguments INTEGER NOT NULL);
CREATE TABLE roots(function INTEGER NOT NULL, kind TEXT NOT NULL, basis TEXT NOT NULL, source TEXT NOT NULL,
  detail TEXT NOT NULL, file INTEGER NOT NULL, line INTEGER NOT NULL);
CREATE TABLE gaps(kind TEXT NOT NULL, function INTEGER NOT NULL, file INTEGER NOT NULL, name TEXT NOT NULL,
  detail TEXT NOT NULL, line INTEGER NOT NULL);
CREATE TABLE evidence(id INTEGER PRIMARY KEY, binary TEXT NOT NULL, binary_sha256 TEXT NOT NULL, symbols_sha256 TEXT,
  tool TEXT NOT NULL, tool_version TEXT NOT NULL, file_sha256 TEXT NOT NULL);
CREATE TABLE target_sets(id INTEGER PRIMARY KEY, targets BLOB NOT NULL);
CREATE TABLE set_calls(function INTEGER NOT NULL, target_set INTEGER NOT NULL, file INTEGER NOT NULL, line INTEGER NOT NULL,
  via INTEGER NOT NULL);
CREATE TABLE closed_calls(function INTEGER NOT NULL, target TEXT NOT NULL, file INTEGER NOT NULL, line INTEGER NOT NULL,
  kind TEXT NOT NULL, arguments INTEGER NOT NULL, via INTEGER NOT NULL);
CREATE TABLE lifted_gaps(function INTEGER NOT NULL, via INTEGER NOT NULL);
CREATE TABLE not_in_binary(function INTEGER NOT NULL, inlined_at BLOB, via INTEGER NOT NULL);
"""
# Only in a store whose export has the list. What it says is in `meta`, so older code can read such a store, too.
_BUILD_FILES = """
CREATE TABLE build_files(path TEXT NOT NULL, folded TEXT NOT NULL);
CREATE INDEX build_files_folded ON build_files(folded);
"""
_INDEXES = """
CREATE INDEX files_folded ON files(folded);
CREATE INDEX functions_line ON functions(file, start_line);
CREATE INDEX functions_short ON functions(short);
CREATE INDEX unresolved_function ON unresolved(function);
CREATE INDEX roots_function ON roots(function);
CREATE INDEX set_calls_function ON set_calls(function);
CREATE INDEX closed_calls_function ON closed_calls(function);
CREATE INDEX lifted_gaps_function ON lifted_gaps(function);
"""
_STAGE = """
CREATE TABLE functions(key TEXT PRIMARY KEY, id INTEGER, rank INTEGER, path TEXT, start_line INTEGER, end_line INTEGER,
  name TEXT, is_virtual INTEGER, parameters INTEGER, variadic INTEGER, generated INTEGER) WITHOUT ROWID;
CREATE TABLE unresolved(key TEXT, target TEXT, path TEXT, line INTEGER, kind TEXT, arguments INTEGER, calls INTEGER,
  PRIMARY KEY(key, target, path, line, kind, arguments)) WITHOUT ROWID;
CREATE TABLE roots(key TEXT, kind TEXT, basis TEXT, source TEXT, detail TEXT, path TEXT, line INTEGER,
  PRIMARY KEY(key, kind, basis, source, detail, path, line)) WITHOUT ROWID;
CREATE TABLE gaps(kind TEXT, key TEXT, path TEXT, name TEXT, detail TEXT, line INTEGER,
  PRIMARY KEY(kind, key, path, name, detail, line)) WITHOUT ROWID;
CREATE TABLE outputs(key TEXT, via TEXT, PRIMARY KEY(key, via)) WITHOUT ROWID;
"""


class StoreError(ValueError):
    """The store can't be read or doesn't match its content hash."""


class Function(NamedTuple):
    """``parameters`` counts the declared ones, without the object itself. -1: not known, or not the count of every caller.

    ``generated``: the compiler wrote it. None: not known.
    """

    key: str
    name: str
    path: str = ""
    start_line: int = 0
    end_line: int = 0
    has_body: bool = True
    is_virtual: bool | None = None
    parameters: int = -1
    variadic: bool = False
    generated: bool | None = None


class Edge(NamedTuple):
    source: str
    target: str
    kind: str = "direct_call"
    path: str = ""
    line: int = 0
    via: str = ""


class Unresolved(NamedTuple):
    """A call without a known target. ``arguments`` leaves out the object itself; -1: not known."""

    function: str
    target: str = ""
    path: str = ""
    line: int = 0
    kind: str = ""
    arguments: int = -1


class Output(NamedTuple):
    function: str
    via: str = "return"
    source: str = ""
    path: str = ""
    line: int = 0


class Root(NamedTuple):
    function: str
    kind: str
    basis: str = "call_path"
    source: str = ""
    detail: str = ""
    path: str = ""
    line: int = 0


class Gap(NamedTuple):
    """Missing facts about one function, about all functions called ``name``, or about what the file ``path`` holds.

    With a function, ``path`` and ``line`` are where the missing fact would be: the file that may call it.
    """

    kind: str
    function: str = ""
    path: str = ""
    name: str = ""
    detail: str = ""
    line: int = 0


class Meter:
    """Seconds and the highest memory use so far, per phase."""

    def __init__(self, progress: Progress | None = None):
        self.phases: dict[str, dict[str, float]] = {}
        self._progress = progress

    def report(self, phase: str, done: int) -> None:
        if self._progress is not None:
            self._progress(phase, done)

    @contextmanager
    def phase(self, name: str) -> Iterator[None]:
        self.report(name, 0)
        started = time.monotonic()
        yield
        peak = 0 if resource is None else (
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024))
        self.phases[name] = {"seconds": round(time.monotonic() - started, 3), "peak_memory_bytes": peak}


class FromBinaries:
    """What the edges say about the evidence: how many calls each source added, and the functions that code of the export
    refers to although no list of references has it. ``references`` and ``copies``: the vias of what such a list has."""

    def __init__(self, functions: int) -> None:     # 0 without evidence
        self.cited: Counter[int] = Counter()
        self.doubted = bytearray(functions)
        self.references: frozenset[int] = frozenset()
        self.copies: frozenset[int] = frozenset()


class Settles(Protocol):
    references: set[int]
    copies: set[int]

    def settle(self, store: sqlite3.Connection, ids: array[int], files: array[int], vias: array[int],
               compared: FromBinaries) -> dict[str, Any]: ...


def clean_path(path: str) -> str:
    path = path.replace("\\", "/")
    return posixpath.normpath(path) if path else ""


def short_name(text: str) -> str:
    """The last name in a qualified name, signature or call expression: ``a::B<int>::run(char*)`` gives ``run``."""
    before = None
    while before != text:
        before, text = text, re.sub(r"\([^()]*\)|<[^<>]*>|\[[^\[\]]*\]", " ", text)
    names = re.findall(r"~?[\w$\x80-\U0010ffff]+", text)
    return names[-1] if names else ""


def numbers(values: Iterable[int] | bytes) -> array[int]:
    """32-bit numbers from a list, or from the little-endian bytes of the store."""
    result = array("I")
    if isinstance(values, bytes):
        result.frombytes(values)
        if sys.byteorder == "big":
            result.byteswap()
    else:
        result.extend(values)
    return result


def packed(values: Iterable[int]) -> bytes:
    result = numbers(values)
    if sys.byteorder == "big":
        result.byteswap()
    return result.tobytes()


def publish(partial: Path, destination: Path) -> None:
    with partial.open("r+b") as stream:
        os.fsync(stream.fileno())
    os.replace(partial, destination)
    if os.name == "nt":             # a folder can't be opened there
        return
    folder = os.open(destination.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def _batches(rows: Iterable[Any]) -> Iterator[list[Any]]:
    iterator = iter(rows)
    while batch := list(islice(iterator, _ROWS)):
        yield batch


def _known(value: str, known: Iterable[str], what: str) -> str:
    if value not in known:
        raise ValueError(f"unknown {what}: {value!r}")
    return value


class Builder:
    """Collects rows in any order and publishes a sorted store. Use it in a ``with`` block and call ``finish``."""

    def __init__(self, destination: Path | str, *, build: str, producer: str, origin: str = "", windows_paths: bool = False,
                 progress: Progress | None = None):
        self.destination = Path(destination)
        self._identity = {"format": FORMAT, "build": build, "producer": producer, "origin": origin,
                          "windows_paths": windows_paths}
        self._meter = Meter(progress)
        self._ids: dict[bytes, int] = {}  # digest of the key: smaller than the keys
        self._degree = array("I")
        self._new: list[tuple[Any, ...]] = []
        self._files = {"": 0}
        self._spellings = {"": 0}
        self._vias = {"": 0}
        self._folder = self.destination.with_name(f".{self.destination.name}.{os.getpid()}.partial")
        shutil.rmtree(self._folder, ignore_errors=True)
        self._folder.mkdir(parents=True)
        self._stage = sqlite3.connect(self._folder / "stage.sqlite", isolation_level=None)
        self._stage.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-262144;"
                                  "PRAGMA temp_store=MEMORY;" + _STAGE + "BEGIN;")
        self._edges = (self._folder / "edges").open("w+b")
        self._edge_count = 0
        self._build_files: set[str] = set()
        self.evidence: Settles | None = None      # what binaries say, see evidence.py

    def __enter__(self) -> Builder:
        return self

    def __exit__(self, *_: object) -> None:
        self._edges.close()
        self._stage.close()
        shutil.rmtree(self._folder, ignore_errors=True)

    def _id(self, key: str, declared: bool = False) -> int:
        digest = hashlib.blake2b(key.encode(), digest_size=16).digest()
        number = self._ids.get(digest)
        if number is None:
            if not key:
                raise ValueError("empty function key")
            number = self._ids[digest] = len(self._ids)
            self._degree.append(0)
            if not declared:
                self._new.append((key, number, 2, "", 0, 0, "", -1, -1, 0, -1))
        return number

    def _file(self, path: str) -> int:
        number = self._spellings.get(path)
        if number is None:
            clean = clean_path(path)
            number = self._spellings[path] = self._files.setdefault(clean, len(self._files))
        return number

    def _path(self, path: str) -> str:
        self._file(path)
        return clean_path(path)

    def _flush(self) -> None:
        # The best row of a key wins, whatever the order: a body, then a declaration, then a mere mention.
        self._new.sort()
        self._stage.executemany(
            "INSERT INTO functions VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET rank=excluded.rank,"
            "path=excluded.path,start_line=excluded.start_line,end_line=excluded.end_line,name=excluded.name,"
            "is_virtual=excluded.is_virtual,parameters=excluded.parameters,variadic=excluded.variadic,generated=excluded.generated "
            "WHERE (excluded.rank,excluded.path,excluded.start_line,excluded.end_line,excluded.name,-excluded.is_virtual,"
            "excluded.parameters,-excluded.variadic,excluded.generated)"
            "<(rank,path,start_line,end_line,name,-is_virtual,parameters,-variadic,generated)",
            self._new)
        self._new.clear()

    def add_functions(self, rows: Iterable[tuple[Any, ...]]) -> None:
        for batch in _batches(rows):
            for key, name, path, start, end, has_body, is_virtual, parameters, variadic, generated in (
                    Function(*row) for row in batch):
                self._new.append((key, self._id(key, True), 0 if has_body else 1, self._path(path), int(start), int(end), name,
                                  -1 if is_virtual is None else int(is_virtual), int(parameters), int(variadic),
                                  -1 if generated is None else int(generated)))
            self._flush()
            self._meter.report("add_functions", len(self._ids))

    def add_edges(self, rows: Iterable[tuple[Any, ...]]) -> None:
        for batch in _batches(rows):
            data = bytearray()
            for source, target, kind, path, line, via in batch:
                code = _STAGED.get(kind)
                if code is None:
                    raise ValueError(f"unknown edge kind: {kind!r}")
                caller = self._id(source)
                self._degree[caller] += 1
                data += _RAW.pack(caller, self._id(target), code, self._file(path), line,
                                  self._vias.setdefault(via, len(self._vias)))
            self._edges.write(data)
            self._edge_count += len(batch)
            self._flush()
            self._meter.report("add_edges", self._edge_count)

    def add_unresolved(self, calls: Iterable[tuple[Any, ...]]) -> None:
        for batch in _batches(calls):
            rows = [(self._key(key), target, self._path(path), int(line),
                     _known(kind, (*UNRESOLVED, ""), "kind of an unresolved call"), int(arguments))
                    for key, target, path, line, kind, arguments in (Unresolved(*row) for row in batch)]
            self._flush()
            self._stage.executemany("INSERT INTO unresolved VALUES(?,?,?,?,?,?,1) ON CONFLICT DO UPDATE SET calls=calls+1", rows)

    def add_outputs(self, rows: Iterable[tuple[Any, ...]]) -> None:
        for batch in _batches(rows):
            self._insert("outputs", [(self._key(key), via) for key, via, *_ in batch])
            self.add_roots(Root(key, "untrusted_input", "data_flow", source, f"hands back input: {via}", path, line)
                           for key, via, source, path, line in batch)

    def add_roots(self, rows: Iterable[tuple[Any, ...]]) -> None:
        for batch in _batches(rows):
            self._insert("roots", [(self._key(key), _known(kind, ROOTS, "root kind"),
                                    _known(basis, ("data_flow", "call_path"), "basis"), _known(source, SOURCES, "source"),
                                    detail, self._path(path), int(line))
                                   for key, kind, basis, source, detail, path, line in batch])

    def has_roots(self) -> bool:
        self._flush()
        return self._stage.execute("SELECT 1 FROM roots LIMIT 1").fetchone() is not None

    def has_input(self) -> bool:
        self._flush()
        return self._stage.execute("SELECT 1 FROM roots WHERE kind IN ('untrusted_input','local_input') LIMIT 1").fetchone() is not None

    def add_gaps(self, rows: Iterable[tuple[Any, ...]]) -> None:
        for batch in _batches(rows):
            self._insert("gaps", [(_known(kind, GAPS, "gap kind"), self._key(key) if key else "", self._path(path), name, detail,
                                   int(line)) for kind, key, path, name, detail, line in (Gap(*row) for row in batch)])

    def add_build_files(self, paths: Iterable[str]) -> None:
        """The path of every file of the build. Without them the store can't tell a file without a function from an unknown one."""
        self._build_files.update(filter(None, map(clean_path, paths)))

    def _key(self, key: str) -> str:
        self._id(key)
        return key

    def _insert(self, table: str, rows: list[tuple[Any, ...]]) -> None:
        self._flush()
        self._stage.executemany(f"INSERT OR IGNORE INTO {table} VALUES({','.join('?' * len(rows[0]))})", rows)  # noqa: S608

    def finish(self, *, complete: bool = False, unusable: Mapping[str, str] | None = None,
               accepted_empty: Iterable[str] = ()) -> dict[str, Any]:
        """Publish the store. ``complete`` states that only the listed gaps are missing. ``unusable``: the queries without a
        usable result, and why. With one of them, no finding may be held back because of this store. ``accepted_empty``: the
        tables that are empty with the operator's consent."""
        self._identity["complete"] = complete
        if unusable is not None:
            self._identity["unusable"] = dict(sorted(unusable.items()))
        if accepted_empty := sorted(accepted_empty):
            self._identity["accepted_empty"] = accepted_empty
        partial = self._folder / "program.sqlite"
        store = sqlite3.connect(partial, isolation_level=None)
        try:
            store.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-131072;"
                                "PRAGMA temp_store=MEMORY;" + _SCHEMA + "BEGIN;")
            with self._meter.phase("write_functions"):
                self._ids.clear()
                self._spellings.clear()
                files = _ranks(self._files)
                vias = _ranks(self._vias)
                store.executemany("INSERT INTO files VALUES(?,?,?)",
                                  ((number, path, path.lower()) for number, path in enumerate(sorted(self._files))))
                ids, counts = self._write_functions(store, files)
            compared = FromBinaries(len(ids) if self.evidence else 0)
            with self._meter.phase("write_edges"):
                edges = self._write_edges(store, ids, files, vias, compared)
            with self._meter.phase("write_facts"):
                store.executemany("INSERT INTO vias VALUES(?,?)", enumerate(sorted(self._vias)))
                counts |= {"edges": {KINDS[code]: edges[code] for code in sorted(edges)}, **self._write_facts(store, ids, files)}
                for statement in _INDEXES.strip().splitlines():
                    store.execute(statement)
            meta = {**self._identity, "counts": counts}
            if self._build_files:
                store.execute("COMMIT")
                store.executescript(_BUILD_FILES + "BEGIN;")
                store.executemany("INSERT INTO build_files VALUES(?,?)", ((path, path.lower()) for path in sorted(self._build_files)))
                meta["build_files"] = {"files": len(self._build_files), "sha256": _build_files_hash(store)}
            if self.evidence is not None:
                with self._meter.phase("write_evidence"):
                    meta["evidence"] = self.evidence.settle(store, ids, files, vias, compared)
            with self._meter.phase("hash"):
                store.executemany("INSERT INTO meta VALUES(?,?)", ((key, json.dumps(value)) for key, value in meta.items()))
                digest = content_hash(store, meta)
                store.execute("INSERT INTO meta VALUES('content_sha256',?)", (json.dumps(digest),))
            store.execute("COMMIT")
        finally:
            store.close()
        publish(partial, self.destination)
        return {"program_sha256": digest, **counts, "rows_added": self._edge_count,
                "store_bytes": self.destination.stat().st_size, "phases": self._meter.phases,
                **({"evidence": meta["evidence"]} if "evidence" in meta else {})}

    def _write_functions(self, store: sqlite3.Connection, files: array[int]) -> tuple[array[int], dict[str, Any]]:
        ids = array("I", bytes(4 * len(self._degree)))
        bodies = 0

        def rows() -> Iterator[tuple[Any, ...]]:
            nonlocal bodies
            for number, (key, staged, rank, path, start, end, name, *facts) in enumerate(self._stage.execute(
                    "SELECT * FROM functions ORDER BY key")):
                ids[staged] = number
                bodies += rank == 0
                name = name or key
                yield number, key, name, short_name(name), files[self._files[path]], start, end, rank == 0, *facts

        store.executemany("INSERT INTO functions VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", rows())
        return ids, {"files": len(self._files) - 1, "functions": len(ids), "functions_with_body": bodies}

    def _write_edges(self, store: sqlite3.Connection, ids: array[int], files: array[int], vias: array[int],
                     compared: FromBinaries) -> Counter[int]:
        """Split the edges by source into parts that fit in memory, then sort and write each part."""
        texts: dict[str, list[str]] = {}
        for key, via in self._stage.execute("SELECT key,via FROM outputs ORDER BY key,via"):
            if not via.startswith("field"):
                texts.setdefault(key, []).append(via)
        outputs = {}
        for key, found in texts.items():
            text = ", ".join(found)
            staged = self._stage.execute("SELECT id FROM functions WHERE key=?", (key,)).fetchone()[0]
            outputs[ids[staged]] = self._vias.setdefault(text, len(self._vias))
        if outputs:
            vias[:] = _ranks(self._vias)
        if self.evidence is not None:
            compared.references = frozenset(vias[via] for via in self.evidence.references)
            compared.copies = frozenset(vias[via] for via in self.evidence.copies)
        degree = array("I", bytes(4 * len(ids)))
        for staged, number in enumerate(ids):
            degree[number] = self._degree[staged]
        bucket = array("I", degree)
        part = size = 0
        for number, count in enumerate(degree):
            if size and size + count > _BUCKET:
                part, size = part + 1, 0
            size += count
            bucket[number] = part
        parts = [self._folder / f"part{number}" for number in range(part + 1)]
        self._edges.seek(0)
        done = 0
        while data := self._edges.read(_RAW.size * _CHUNK):
            held: list[bytearray] = [bytearray() for _ in parts]
            for source, target, kind, file, line, via in _RAW.iter_unpack(data):
                source, target, file = ids[source], ids[target], files[file]
                held[bucket[source]] += _SORTED.pack(source, kind, target, file, line, vias[via])
                # A caller that only a binary shows gets no such edge: the sweep assumes that input is handed back to it.
                if target in outputs and kind not in (RETURNED, RETURNED_POSSIBLE, *FROM_BINARY):
                    held[bucket[target]] += _SORTED.pack(target, RETURNED if kind in _HANDS_BACK else RETURNED_POSSIBLE,
                                                         source, file, line, vias[outputs[target]])
            for path, block in zip(parts, held, strict=True):
                if block:
                    with path.open("ab") as stream:
                        stream.write(block)
            done += len(data) // _RAW.size
            self._meter.report("split_edges", done)
        self._edges.truncate(0)
        counts: Counter[int] = Counter()
        for path in parts:
            if path.exists():
                data = path.read_bytes()
                path.unlink()
                records = sorted(data[at:at + _SORTED.size] for at in range(0, len(data), _SORTED.size))
                store.executemany("INSERT INTO calls VALUES(?,?,?,?,?)", _call_rows(records, counts, compared))
                self._meter.report("write_edges", counts.total())
        return counts

    def _write_facts(self, store: sqlite3.Connection, ids: array[int], files: array[int]) -> dict[str, Any]:
        counts: dict[str, Any] = {"roots": Counter(), "gaps": Counter(), "unresolved_calls": 0}

        def file(path: str) -> int:
            return files[self._files[path]]

        def unresolved() -> Iterator[tuple[Any, ...]]:
            for staged, target, path, line, kind, arguments in self._stage.execute(
                    "SELECT f.id,u.target,u.path,u.line,u.kind,u.arguments FROM unresolved u LEFT JOIN functions f USING(key) "
                    "ORDER BY u.key,u.target,u.path,u.line,u.kind,u.arguments"):
                counts["unresolved_calls"] += 1
                # The text of a call through a pointer names a variable, not the function that is called.
                short = "" if kind in ("pointer", "thread") else short_name(target)
                yield ids[staged], short, target, file(path), line, kind or None, arguments

        def roots() -> Iterator[tuple[Any, ...]]:
            for staged, kind, basis, source, detail, path, line in self._stage.execute(
                    "SELECT f.id,r.kind,r.basis,r.source,r.detail,r.path,r.line FROM roots r LEFT JOIN functions f USING(key) "
                    "ORDER BY r.key,r.kind,r.basis,r.source,r.detail,r.path,r.line"):
                counts["roots"][kind] += 1
                yield ids[staged], kind, basis, source, detail, file(path), line

        def gaps() -> Iterator[tuple[Any, ...]]:
            for kind, staged, path, name, detail, line in self._stage.execute(
                    "SELECT g.kind,f.id,g.path,g.name,g.detail,g.line FROM gaps g LEFT JOIN functions f USING(key) "
                    "ORDER BY g.kind,g.key,g.path,g.name,g.detail,g.line"):
                counts["gaps"][kind] += 1
                yield kind, -1 if staged is None else ids[staged], file(path), name, detail, line

        store.executemany("INSERT INTO unresolved VALUES(?,?,?,?,?,?,?)", unresolved())
        store.executemany("INSERT INTO roots VALUES(?,?,?,?,?,?,?)", roots())
        store.executemany("INSERT INTO gaps VALUES(?,?,?,?,?,?)", gaps())
        return counts


def _ranks(numbers_by_text: dict[str, int]) -> array[int]:
    """The final id of each number: the rank of its text."""
    ranks = array("I", bytes(4 * len(numbers_by_text)))
    for rank, text in enumerate(sorted(numbers_by_text)):
        ranks[numbers_by_text[text]] = rank
    return ranks


def _call_rows(records: list[bytes], counts: Counter[int], compared: FromBinaries) -> Iterator[tuple[Any, ...]]:
    for source, group in groupby(map(_SORTED.unpack, records), key=itemgetter(0)):
        edges = [item[1:] for item in group]
        if edges[-1][0] == BY_SITE:
            edges = _by_site(edges)
        if compared.doubted:
            edges = _beside_source(edges, compared)
        targets, kinds, sites = [], bytearray(), []
        last = None
        for kind, target, *site in edges:
            if (kind, target) != last:
                last = kind, target
                kinds.append(kind)
                targets.append(target)
                sites += site
                if kind in FROM_BINARY:
                    compared.cited[site[2]] += 1
        counts.update(kinds)
        yield source, sum(kind < FIRST_POSSIBLE for kind in kinds), packed(targets), bytes(kinds), packed(sites)


def _by_site(edges: list[tuple[int, ...]]) -> list[tuple[int, ...]]:
    """A virtual call is certain if its line has one possible target. Without a line there is no telling."""
    targets: dict[tuple[int, int], set[int]] = {}
    for kind, target, file, line, _ in edges:
        if kind == BY_SITE:
            targets.setdefault((file, line), set()).add(target)
    single, several = CODES["virtual_call_single"], CODES["virtual_call"]
    return sorted((single if line and len(targets[file, line]) == 1 else several, target, file, line, via)
                  if kind == BY_SITE else (kind, target, file, line, via) for kind, target, file, line, via in edges)


def _beside_source(edges: list[tuple[int, ...]], compared: FromBinaries) -> list[tuple[int, ...]]:
    """Without the calls of a binary that the first call of the source to the same function covers: that is the one which
    answers and questions show."""
    referring = compared.references | compared.copies
    listed = {edge[1] for edge in edges if edge[0] == BINARY and edge[4] in referring}
    source: dict[int, tuple[int, ...]] = {}
    for edge in edges:
        if edge[0] not in (RETURNED, RETURNED_POSSIBLE, BINARY):    # a call that the binary proves stands in for the source's
            source.setdefault(edge[1], edge)
        if edge[0] in _REFERRED and edge[1] not in listed:
            compared.doubted[edge[1]] = 1

    def covered(kind: int, target: int, file: int, line: int, via: int) -> bool:
        found, _, *place, _ = source.get(target, (BINARY, 0, 0, 0, 0))
        if kind == BINARY_DIRECT:
            return found < BINARY_DIRECT
        if found < FIRST_POSSIBLE:
            return True
        return bool(line) and place == [file, line] if found in _CALLED else found != BINARY and via in compared.references

    return [edge for edge in edges if edge[0] not in FROM_BINARY or not covered(*edge)]


def content_hash(store: sqlite3.Connection, meta: dict[str, Any]) -> str:
    digest = hashlib.sha256(json.dumps(meta, sort_keys=True).encode())
    for table in ("files", "vias", "functions", "unresolved", "roots", "gaps", "evidence", "target_sets", "set_calls", "closed_calls",
                  "lifted_gaps", "not_in_binary"):
        digest.update(table.encode())
        cursor = store.execute(f"SELECT * FROM {table} ORDER BY rowid")  # noqa: S608
        while rows := cursor.fetchmany(1000):
            digest.update(json.dumps(rows, default=bytes.hex).encode())
    for source, certain, targets, kinds, sites in store.execute("SELECT * FROM calls ORDER BY source"):
        digest.update(struct.pack("<III", source, certain, len(kinds)) + targets + kinds + sites)
    return digest.hexdigest()


def _build_files_hash(store: sqlite3.Connection) -> str:
    digest = hashlib.sha256()
    for row in store.execute("SELECT path,folded FROM build_files ORDER BY rowid"):
        digest.update(json.dumps(row).encode())
    return digest.hexdigest()


def file_state(path: Path) -> tuple[int, ...] | None:
    """Differs once another file is at the path or the file was written to. None: it can't be told."""
    try:
        found = path.stat()
    except OSError:
        return None
    return found.st_dev, found.st_ino, found.st_size, found.st_mtime_ns, found.st_ctime_ns


def settled_state(path: Path) -> tuple[int, ...] | None:
    """The ``file_state`` to remember a check by that starts now, or None if the file was written to only just now.

    A file system dates a write only to its last clock tick. Another write of the same size soon after the first can so leave
    the state as it is.
    """
    state = file_state(path)
    return None if state is None or max(state[3:]) > time.time_ns() - _TICK_NS else state


#: Longer than the clock tick of any file system: FAT has the longest one, two seconds.
_TICK_NS = 3_000_000_000
#: The stores that this process has verified, with the state that the file had.
_VERIFIED: dict[Path, tuple[int, ...]] = {}


class Program:
    """A published store, opened read-only. Several threads may use it, one at a time."""

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.text = lru_cache(10_000)(self._text)
        self.target_set = lru_cache(16)(self._set)
        if not self.path.is_file():
            raise StoreError(f"no program store at {self.path}")
        self.file = file_state(self.path)       # the state of the file that this connection reads
        self.settled = settled_state(self.path)
        self.store = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True,
                                     check_same_thread=False)
        try:
            self.meta = {key: json.loads(value) for key, value in self.store.execute("SELECT key,value FROM meta")}
            if self.meta["format"] != FORMAT:
                raise StoreError(f"the store has format {self.meta['format']} and this version of the code reads {FORMAT}: "
                                 "load the export again with this version, or use the version that made the store")
            if "functions_with_unnamed_callers" not in self.meta.get("evidence", {"functions_with_unnamed_callers": {}}):
                raise StoreError("an older version of the code loaded this store and its binary evidence. It has no gap for a function "
                                 "whose caller a binary shows without a name: load the export and the evidence again")
            self.build: str = self.meta["build"]
            self.sha256: str = self.meta["content_sha256"]
            self.count: int = self.meta["counts"]["functions"]
        except (sqlite3.DatabaseError, KeyError, ValueError) as exc:
            self.store.close()
            raise exc if isinstance(exc, StoreError) else StoreError(f"not a program store: {self.path}") from exc
        if file_state(self.path) != self.file:
            self.file = None                    # replaced or changed while it was opened
        if self.settled != self.file:
            self.settled = None

    def __enter__(self) -> Program:
        return self

    def __exit__(self, *_: object) -> None:
        self.store.close()

    def verified(self) -> None:
        """The content is known to match its hash. That holds for this process and until the file changes."""
        if self.settled is not None:
            _VERIFIED[self.path] = self.settled

    def verify(self) -> None:
        """Raises ``StoreError`` if the content doesn't match its hash. Only the first call for an unchanged file reads it all,
        and those in the first seconds after it was written."""
        if self.settled is not None and _VERIFIED.get(self.path) == self.settled == file_state(self.path):
            return
        meta = {key: value for key, value in self.meta.items() if key != "content_sha256"}
        try:
            matches = content_hash(self.store, meta) == self.sha256 and (
                not self.has_build_files or _build_files_hash(self.store) == meta["build_files"]["sha256"])
        except sqlite3.DatabaseError as exc:
            raise StoreError(f"damaged program store: {self.path}") from exc
        if not matches:
            raise StoreError(f"the content of {self.path} doesn't match its hash")
        self.verified()

    def function(self, number: int) -> dict[str, Any]:
        row = self.store.execute("SELECT f.key,f.name,p.path,f.start_line,f.end_line FROM functions f JOIN files p ON p.id=f.file "
                                 "WHERE f.id=?", (number,)).fetchone()
        return dict(zip(("key", "name", "path", "start_line", "end_line"), row, strict=True))

    @cached_property
    def caller_gaps(self) -> dict[int | str, set[str]]:
        """Why callers may be missing, by function id, "file <path>" or "name <short name>"."""
        found: dict[int | str, set[str]] = {}
        for kind, function, path, name in self.store.execute(
                "SELECT DISTINCT g.kind,g.function,p.path,g.name FROM gaps g JOIN files p ON p.id=g.file"):
            if name and GAPS[kind] in (OWN, ANY):
                found.setdefault(f"name {short_name(name)}", set()).add(kind)
            elif not name and GAPS[kind] == OWN:
                found.setdefault(function if function >= 0 else f"file {path}", set()).add(kind)
        return found

    @cached_property
    def file_gaps(self) -> dict[int, list[str]]:
        """What is unknown about a whole file. One scan: the table has no index, and can have millions of rows."""
        found: dict[int, list[str]] = {}
        for file, kind in self.store.execute("SELECT DISTINCT file,kind FROM gaps WHERE function<0 AND name='' ORDER BY file,kind"):
            found.setdefault(file, []).append(kind)
        return found

    @cached_property
    def lifted(self) -> frozenset[int]:
        """Functions whose callers are all known, because every binary of the build proves it."""
        return frozenset(number for number, in self.store.execute("SELECT DISTINCT function FROM lifted_gaps"))

    def lifted_by(self, function: int) -> list[str]:
        """The binaries that prove this."""
        return [text for text, in self.store.execute(
            "SELECT v.text FROM lifted_gaps l JOIN vias v ON v.id=l.via WHERE l.function=? ORDER BY v.text", (function,))]

    def _set(self, number: int) -> frozenset[int]:
        return frozenset(numbers(self.store.execute("SELECT targets FROM target_sets WHERE id=?", (number,)).fetchone()[0]))

    def set_edges(self, source: int, target: int) -> Iterator[dict[str, Any]]:
        """The calls whose set of targets, listed from a binary, has the target."""
        for number, file, line, via in self.store.execute(
                "SELECT target_set,file,line,via FROM set_calls WHERE function=? ORDER BY rowid", (source,)):
            if target in self.target_set(number):
                yield {"edge": KINDS[BINARY], "certain": False, "via": self.text("vias", "text", via),
                       "call_path": self.text("files", "path", file) or None, "call_line": line or None}

    def by_key(self, key: str) -> int | None:
        row = self.store.execute("SELECT id FROM functions WHERE key=?", (key,)).fetchone()
        return None if row is None else row[0]

    def files(self, path: str) -> list[int]:
        """The file with this path; in a Windows build also the files that differ only in case."""
        path = clean_path(path)
        found = [row[0] for row in self.store.execute("SELECT id FROM files WHERE path=?", (path,))]
        if not found and self.meta["windows_paths"]:
            found = [row[0] for row in self.store.execute("SELECT id FROM files WHERE folded=? ORDER BY id", (path.lower(),))]
        return found

    @property
    def has_build_files(self) -> bool:
        """Whether the store knows every file of the build, also those without a function."""
        return "build_files" in self.meta

    def in_build(self, path: str) -> bool | None:
        """Whether the build has this file. None: the store doesn't know its files."""
        if not self.has_build_files:
            return None
        column, path = ("folded", clean_path(path).lower()) if self.meta["windows_paths"] else ("path", clean_path(path))
        return self.store.execute(f"SELECT 1 FROM build_files WHERE {column}=?", (path,)).fetchone() is not None  # noqa: S608

    def at_line(self, file: int, line: int) -> list[tuple[int, str]]:
        """Id and short name of the innermost functions that hold the line; functions with a body first.

        On the first and the last line of a lambda or another local function, the place may also be in the function around
        it. So both count there, under the short name of the outermost one: they are no two guesses about the place.
        """
        rows = self.store.execute("SELECT has_body,end_line-start_line,id,short,name,start_line,end_line FROM functions "
                                  "WHERE file=? AND start_line BETWEEN 1 AND ? AND end_line>=?", (file, line, line)).fetchall()
        if not rows:
            return []
        best = min((-body, span) for body, span, *_ in rows)
        if not best[0]:
            return sorted((number, short) for _, span, number, short, *_ in rows if span == best[1])
        functions: dict[tuple[str, int, int], list[tuple[int, str]]] = {}
        by_name: dict[str, list[tuple[str, int, int]]] = {}
        for body, _, number, short, *place in rows:
            if body:
                functions.setdefault(tuple(place), []).append((number, short))
        for place in sorted(functions):
            by_name.setdefault(place[0], []).append(place)
        outermost, passed = {}, set()
        for name, start, end in functions:
            around = [other for at in re.finditer("::", name) for other in by_name.get(name[:at.start()], ())
                      if other[1] <= start and end <= other[2]]
            outermost[name, start, end] = around[0] if around else (name, start, end)
            if start < line < end:
                passed.update(around)
        innermost = {outermost[place] for place in functions if place[2] - place[1] == best[1]}
        chosen = {place: functions[outermost[place]][0][1] for place in functions
                  if place not in passed and outermost[place] in innermost}
        # An instance of a template that only a library has: its body is these lines too.
        shorts = {(short, start, end): chosen[name, start, end] for body, _, _, short, name, start, end in rows
                  if body and (name, start, end) in chosen}
        return sorted([(number, short) for place, short in chosen.items() for number, _ in functions[place]] + [
            (number, shorts[short, start, end]) for body, _, number, short, _, start, end in rows
            if not body and (short, start, end) in shorts and number in self.caller_gaps])

    def binary_edges(self, source: int, target: int) -> list[dict[str, Any]]:
        """The calls and references that a binary has, also beside one of the source."""
        found = self.edge(source, target, binary=True)
        return [*([found] if found else ()), *self.set_edges(source, target)]

    def edge(self, source: int, target: int, calls_only: bool = False, binary: bool = False) -> dict[str, Any] | None:
        """The strongest edge between two functions. ``binary``: only one that a binary added."""
        row = self.store.execute("SELECT certain,targets,kinds,sites FROM calls WHERE source=?", (source,)).fetchone()
        if row is None:
            return None
        certain, targets, kinds = row[0], numbers(row[1]), row[2]
        at = -1
        try:
            while True:
                at = targets.index(target, at + 1)
                if kinds[at] in FROM_BINARY or not binary and (not calls_only or kinds[at] not in (RETURNED, RETURNED_POSSIBLE)):
                    break
        except ValueError:
            return None
        file, line, via = struct.unpack_from("<III", row[3], 12 * at)
        return {"edge": KINDS[kinds[at]], "certain": at < certain, "via": self.text("vias", "text", via) or None,
                "call_path": self.text("files", "path", file) or None, "call_line": line or None}

    def vias(self, source: int, targets: Iterable[int]) -> set[str]:
        """What the strongest edges from a function to these go through, where that is known."""
        row = self.store.execute("SELECT targets,sites FROM calls WHERE source=?", (source,)).fetchone()
        if row is None:
            return set()
        first: dict[int, int] = {}
        for at, target in enumerate(numbers(row[0])):
            first.setdefault(target, at)
        found = {struct.unpack_from("<I", row[1], 12 * first[target] + 8)[0] for target in targets if target in first}
        return {self.text("vias", "text", via) for via in found} - {""}

    def call_lines(self, function: int) -> set[int]:
        """Lines of the function's own file where it calls something, one for each function that it calls."""
        file = self.store.execute("SELECT file FROM functions WHERE id=?", (function,)).fetchone()[0]
        lines = {line for line, in self.store.execute(
            "SELECT line FROM unresolved WHERE function=?1 AND file=?2 UNION SELECT line FROM closed_calls WHERE function=?1 AND file=?2 "
            "UNION SELECT line FROM set_calls WHERE function=?1 AND file=?2 AND line>0", (function, file))}
        row = self.store.execute("SELECT sites FROM calls WHERE source=?", (function,)).fetchone()
        return lines.union(line for at, line, _via in struct.iter_unpack("<III", row[0]) if at == file) if row else lines

    def _text(self, table: str, column: str, number: int) -> str:
        found: str = self.store.execute(f"SELECT {column} FROM {table} WHERE id=?", (number,)).fetchone()[0]  # noqa: S608
        return found
