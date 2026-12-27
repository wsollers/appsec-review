"""The source that the build really compiled, and a call graph over it.

CodeQL keeps every file the compiler opened. That includes library folders that the target copy lacks.
The reader below finds definitions, calls and tables of function names in C and C++. It works on names, not types,
so an edge says how sure it is: one definition of that name, several, a table, or a mere mention.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import zipfile

from .workers import start as start_worker

READER_VERSION = "library-source-graph/3"
NAME, AMBIGUOUS, TABLE, INFERRED, GRAPH = "name", "ambiguous", "table", "inferred", "code_graph"
_SYSTEM = re.compile(r"(?i)^(?:usr/(?:include|lib|lib64|local/include|share)/|opt/|proc/|sys/|"
                     r"(?:[a-z]_/)?(?:program files(?: \(x86\))?|buildtools|msvc|vctools)/|.*/(?:windows kits|vc/tools/msvc)/)")
SOURCE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".inc", ".ipp")
COMPILED_SUFFIXES = (".c", ".cc", ".cpp", ".cxx")
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_CANDIDATES = 16


@dataclass(frozen=True, slots=True)
class Captured:
    archive: int
    entry: str
    size: int
    crc: int
    outside: bool


@dataclass(slots=True)
class Capture:
    """Files of one or more CodeQL source archives by path relative to the source root."""
    archives: list[Path] = field(default_factory=list)
    files: dict[str, Captured] = field(default_factory=dict)
    system_files: int = 0
    bytes_read: int = 0

    def add(self, archive: Path, prefix: str) -> None:
        number = len(self.archives)
        self.archives.append(archive)
        root = prefix.replace("\\", "/").replace(":", "_").strip("/")
        with zipfile.ZipFile(archive) as source:
            for info in source.infolist():
                name = info.filename.replace("\\", "/")
                if info.is_dir():
                    continue
                if root and name.startswith(root + "/"):
                    path, outside = name[len(root) + 1:], False
                elif _SYSTEM.search(name):
                    self.system_files += 1
                    continue
                else:
                    path, outside = "outside/" + name, bool(root)
                self.files.setdefault(path, Captured(number, info.filename, info.file_size, info.CRC, outside))

    def read(self, path: str) -> bytes:
        item = self.files[path]
        with zipfile.ZipFile(self.archives[item.archive]) as source:
            data = source.read(item.entry)
        self.bytes_read += len(data)
        return data

    def read_many(self, paths: Iterable[str]) -> Iterator[tuple[str, bytes]]:
        grouped: dict[int, list[str]] = {}
        for path in paths:
            grouped.setdefault(self.files[path].archive, []).append(path)
        for number, items in sorted(grouped.items()):
            with zipfile.ZipFile(self.archives[number]) as source:
                for path in items:
                    data = source.read(self.files[path].entry)
                    self.bytes_read += len(data)
                    yield path, data

    def key(self, paths: Iterable[str]) -> str:
        rows = [(path, self.files[path].crc, self.files[path].size) for path in sorted(paths)]
        return hashlib.sha256(json.dumps([READER_VERSION, rows]).encode()).hexdigest()


def source_prefix(database: Path) -> str:
    """``sourceLocationPrefix`` of a CodeQL database, without a YAML parser."""
    description = database / "codeql-database.yml"
    if description.is_file():
        for line in description.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("sourceLocationPrefix:"):
                return line.split(":", 1)[1].strip().strip("'\"")
    return ""


# --- C and C++ reader -----------------------------------------------------------------------------------------

_TOKEN = re.compile(r"""
    (?P<skip>//[^\n]*|/\*.*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
  | (?P<directive>^[ \t]*\#(?:[^\n\\]|\\\r?\n|\\)*)
  | (?P<word>[A-Za-z_]\w*)
  | (?P<mark>::|->|[{}();:=,&~<>\[\].])
""", re.VERBOSE | re.DOTALL | re.MULTILINE)
_KEYWORDS = frozenset("""if for while switch return sizeof catch do else case default new delete throw goto static_assert alignof
alignas decltype typeid defined noexcept requires __attribute__ __declspec __pragma _Pragma static_cast const_cast dynamic_cast
reinterpret_cast void int char short long float double unsigned signed bool const volatile struct class union enum operator
_Static_assert __asm asm __asm__""".split())
_AFTER = frozenset(("&", ",", "(", "=", "{", ":", "return"))
_NAMING_MACRO = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_LOWER_NAME = re.compile(r"[A-Za-z_]\w*[a-z]\w*")
_GUARD = re.compile(r"_(?:H|HH|HPP|INCLUDED|H_INCLUDED)_*$")


@dataclass(slots=True)
class Definition:
    kind: str
    name: str
    qualified: str
    line: int
    end_line: int
    start: int
    end: int
    static: bool
    conditions: tuple[str, ...]
    calls: set[tuple[str, str]] = field(default_factory=set)
    mentions: set[str] = field(default_factory=set)


class _Reader:
    def __init__(self, text: str):
        self.text = text
        self.lines = [match.start() for match in re.finditer("\n", text)]
        self.found: list[Definition] = []
        self.stack: list[tuple[str, str]] = []
        self.current: Definition | None = None
        self.depth = 0
        self.paren = 0
        self.pending: list[tuple[str, int, int]] = []
        self.old_style: tuple[str, str, bool, int] | None = None
        self.conditions: list[str] = []
        self.saved: list[list] = []

    def line(self, offset: int) -> int:
        return bisect_right(self.lines, offset - 1) + 1

    def run(self) -> list[Definition]:
        before = ""
        word = ""
        for match in _TOKEN.finditer(self.text):
            kind = match.lastgroup
            if kind == "skip":
                continue
            token = match.group()
            if kind == "directive":
                self._directive(token)
                continue
            if self.current is None:
                self._outside(token, match.start())
                before = word = ""
                continue
            if kind == "word":
                if word and before in _AFTER:
                    self.current.mentions.add(word)
                before, word = self.previous if word == "" else word, token
                self.previous = token
                if token in _KEYWORDS:
                    word = ""
                continue
            if token == "(" and word:
                owner = self.owner if before == "::" else ""
                self.current.calls.add((word, owner))
            elif word:
                if before in _AFTER:
                    self.current.mentions.add(word)
                if token == "::":
                    self.owner = word
            word = ""
            before = token
            self.previous = token
            if token == "{":
                self.depth += 1
            elif token == "}":
                self.depth -= 1
                if not self.depth:
                    self._close(match.end())
        return self.found

    previous = ""
    owner = ""

    def _close(self, offset: int) -> None:
        done = self.current
        done.end, done.end_line = offset, self.line(offset)
        self.found.append(done)
        self.current = None
        self.pending = []
        self.old_style = None

    def _directive(self, text: str) -> None:
        parts = text.strip().lstrip("#").strip().replace("\\\n", " ").split(None, 1)
        if not parts:
            return
        rest = parts[1].split("/*")[0].split("//")[0].strip() if len(parts) > 1 else ""
        if parts[0] in ("if", "ifdef", "ifndef"):
            self.conditions.append({"if": rest, "ifdef": f"defined({rest})", "ifndef": f"!defined({rest})"}[parts[0]])
            self.saved.append([self._state(), None])
        elif parts[0] in ("else", "elif") and self.conditions:
            held = self.saved[-1]
            if held[1] is None:
                held[1] = self._state()
            self._restore(held[0])
            self.conditions[-1] = f"!({self.conditions[-1]})" + (f" && {rest}" if parts[0] == "elif" else "")
        elif parts[0] == "endif" and self.conditions:
            self.conditions.pop()
            held = self.saved.pop()
            if held[1] is not None:
                self._restore(held[1])

    def _state(self) -> tuple:
        return list(self.stack), self.current, self.depth, self.paren, list(self.pending), self.old_style

    def _restore(self, state: tuple) -> None:
        stack, self.current, self.depth, self.paren, pending, self.old_style = state
        self.stack, self.pending = list(stack), list(pending)

    def _outside(self, token: str, offset: int) -> None:
        if token == "(":
            self.paren += 1
        elif token == ")":
            self.paren = max(0, self.paren - 1)
        elif not self.paren:
            if token == ";":
                self._statement()
                return
            if token == "}":
                if self.stack:
                    self.stack.pop()
                self.pending, self.old_style = [], None
                return
            if token == "{":
                self._open(offset)
                return
        self.pending.append((token, self.paren, offset))

    def _statement(self) -> None:
        """``f(a, b) int a; char b; {`` is how old C spells parameters; remember ``f`` until the brace."""
        tokens = self.pending
        self.pending = []
        if not tokens:
            return
        if tokens[-1][0] == ")":
            self.old_style = None
            return
        closing = max((index for index, item in enumerate(tokens) if item[0] == ")" and item[1] == 0), default=-1)
        if closing >= 0 and self.old_style is None:
            self.old_style = self._function(tokens[:closing + 1])

    def _open(self, offset: int) -> None:
        tokens, self.pending = self.pending, []
        words = [item[0] for item in tokens if item[1] == 0]
        old, self.old_style = self.old_style, None
        if not tokens and old is not None:
            self._start("function", *old, offset)
        elif "namespace" in words:
            name = words[-1] if words[-1] != "namespace" else ""
            self.stack.append(("namespace", name))
        elif "=" in words:
            before = [word for word in words[:words.index("=")] if word[0].isalpha() or word[0] == "_"]
            self._start("table", before[-1] if before else "", "", "static" in words, tokens[0][2], offset)
        elif (found := self._function(tokens)) is not None:
            self._start("function", *found, offset)
        elif any(word in ("class", "struct", "union") for word in words):
            until = words.index(":") if ":" in words else len(words)
            names = [word for word in words[:until] if word not in ("final", "class", "struct", "union") and word[0] not in "<>,&~[]."]
            self.stack.append(("class", names[-1] if names else ""))
        elif words in ([], ["extern"]) or words[:1] == ["extern"]:
            self.stack.append(("namespace", ""))
        else:
            self.stack.append(("other", ""))

    def _start(self, kind: str, name: str, owner: str, static: bool, start: int, _brace: int) -> None:
        scope = [item for _kind, item in self.stack if item]
        parts = [*scope, *([owner] if owner else []), name]
        conditions = tuple(item for item in self.conditions if not _GUARD.search(item.rstrip(")")))
        self.current = Definition(kind, name, "::".join(parts), self.line(start), 0, start, 0, static, conditions)
        self.depth, self.paren = 1, 0
        self.previous = "{"

    @staticmethod
    def _function(tokens: list[tuple[str, int, int]]) -> tuple[str, str, bool, int] | None:
        chosen = None
        static = False
        for index, (token, depth, _offset) in enumerate(tokens):
            if depth == 0 and token == ":":
                break
            if depth == 0 and token == "static":
                static = True
            if token == "(" and depth == 1 and index:
                name = tokens[index - 1][0]
                if (name[0].isalpha() or name[0] == "_") and name not in _KEYWORDS and tokens[index - 1][1] == 0:
                    chosen = index - 1
                elif name == ")" and index > 3 and tokens[index - 3][0] == "(" and tokens[index - 4][1] == 0 \
                        and tokens[index - 2][0].isidentifier() and tokens[index - 2][0] not in _KEYWORDS and tokens[index - 4][0].isidentifier():
                    chosen = index - 2  # int API(name) (parameters)
        if chosen is None:
            return None
        inner = [item[0] for item in tokens[chosen + 1:]]
        if len(inner) == 3 and _NAMING_MACRO.fullmatch(tokens[chosen][0]) and inner[1] not in _KEYWORDS and _LOWER_NAME.fullmatch(inner[1]):
            return inner[1], "", static, tokens[0][2]  # static CALLBACK_MACRO(name) {
        name = tokens[chosen][0]
        at = chosen - 1
        if at >= 0 and tokens[at][0] == "~":
            name, at = "~" + name, at - 1
        owners: list[str] = []
        while at > 0 and tokens[at][0] == "::":
            at -= 1
            if tokens[at][0] == ">":
                nesting = 0
                while at >= 0:
                    nesting += {">": 1, "<": -1}.get(tokens[at][0], 0)
                    at -= 1
                    if not nesting:
                        break
            if at < 0 or not (tokens[at][0][0].isalpha() or tokens[at][0][0] == "_"):
                break
            owners.append(tokens[at][0])
            at -= 1
        return name, "::".join(owners[::-1]), static, tokens[0][2]


def read_definitions(text: str) -> list[Definition]:
    """Functions and initialised tables of one file."""
    return _Reader(text).run()


# --- graph ----------------------------------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE file(id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, sha256 TEXT NOT NULL);
CREATE TABLE definition(id INTEGER PRIMARY KEY, file INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, qualified TEXT NOT NULL,
  line INTEGER NOT NULL, end_line INTEGER NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL, static INTEGER NOT NULL, conditions TEXT NOT NULL);
CREATE INDEX definition_name ON definition(name);
CREATE INDEX definition_file ON definition(file, line);
CREATE TABLE edge(dst INTEGER NOT NULL, src INTEGER NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(dst, src, kind)) WITHOUT ROWID;
CREATE TEMP TABLE call(src INTEGER NOT NULL, name TEXT NOT NULL, owner TEXT NOT NULL, mention INTEGER NOT NULL);
"""


def _read_part(archive: str, items: list[tuple[str, str]]) -> list[tuple[str, str, int, list[Definition]]]:
    found = []
    with zipfile.ZipFile(archive) as source:
        for path, entry in items:
            data = source.read(entry)
            text = data.decode("utf-8", "replace") if b"\0" not in data[:4096] else data.decode("utf-16", "replace")
            found.append((path, hashlib.sha256(data).hexdigest(), len(data), read_definitions(text)))
    return found


def build(capture: Capture, paths: Iterable[str], destination: Path, *, workers: int = 1,
          code_graph: Iterable[tuple[str, str, bool]] = (), progress: Callable[[int], None] | None = None) -> dict:
    """Write the call graph of ``paths``. ``code_graph`` adds (caller, callee, exact) facts of the review's own graph."""
    chosen = [item for item in sorted(paths) if item.lower().endswith(SOURCE_SUFFIXES)]
    metrics: Counter[str] = Counter()
    metrics["files_too_large"] = sum(capture.files[item].size > MAX_FILE_BYTES for item in chosen)
    chosen = [item for item in chosen if capture.files[item].size <= MAX_FILE_BYTES]
    partial = destination.with_name(f".{destination.name}.{os.getpid()}.partial")
    partial.unlink(missing_ok=True)
    store = sqlite3.connect(partial)
    try:
        store.execute("PRAGMA journal_mode=OFF")
        store.execute("PRAGMA synchronous=OFF")
        store.executescript(_SCHEMA)
        numbers: dict[str, list[tuple[int, int, bool, str]]] = {}
        serial = 0
        for file_id, (path, digest, size, found) in enumerate(_parts(capture, chosen, workers), 1):
            store.execute("INSERT INTO file VALUES(?,?,?)", (file_id, path, digest))
            metrics["files"] += 1
            metrics["bytes_read"] += size
            for item in found:
                serial += 1
                metrics[f"{item.kind}s"] += 1
                store.execute("INSERT INTO definition VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                              (serial, file_id, item.kind, item.name, item.qualified, item.line, item.end_line, item.start,
                               item.end, item.static, json.dumps(item.conditions)))
                numbers.setdefault(item.name, []).append((serial, file_id, item.static, item.qualified))
                store.executemany("INSERT INTO call VALUES(?,?,?,0)", ((serial, name, owner) for name, owner in item.calls))
                store.executemany("INSERT INTO call VALUES(?,?,'',1)", ((serial, name) for name in item.mentions))
            if progress is not None and not file_id % 500:
                progress(file_id)
        _resolve(store, numbers, metrics)
        for caller, callee, exact in code_graph:
            source, target = numbers.get(caller, ()), numbers.get(callee, ())
            if len(source) == 1 and len(target) == 1:
                store.execute("INSERT OR IGNORE INTO edge VALUES(?,?,?)", (target[0][0], source[0][0], GRAPH if exact else INFERRED))
                metrics["code_graph_edges"] += 1
        store.execute("INSERT INTO meta VALUES('metrics',?)", (json.dumps(metrics),))
        store.commit()
    finally:
        store.close()
    os.replace(partial, destination)
    return dict(metrics)


def _parts(capture: Capture, chosen: list[str], workers: int) -> Iterator[tuple[str, str, int, list[Definition]]]:
    parts: list[tuple[str, list[tuple[str, str]]]] = []
    for number, archive in enumerate(capture.archives):
        items = [(path, capture.files[path].entry) for path in chosen if capture.files[path].archive == number]
        parts.extend((str(archive), items[at:at + 64]) for at in range(0, len(items), 64))
    if workers <= 1 or len(parts) < 2:
        for part in parts:
            yield from _read_part(*part)
        return
    with ProcessPoolExecutor(max_workers=workers, initializer=start_worker) as pool:
        for found in pool.map(_read_part, *zip(*parts, strict=True)):
            yield from found


def _resolve(store: sqlite3.Connection, numbers: dict[str, list[tuple[int, int, bool, str]]], metrics: Counter[str]) -> None:
    files = dict(store.execute("SELECT id,file FROM definition"))
    tables = {row[0] for row in store.execute("SELECT id FROM definition WHERE kind='table'")}
    rows = []
    for source, name, owner, mention in store.execute("SELECT src,name,owner,mention FROM call"):
        candidates = numbers.get(name)
        if not candidates:
            metrics["calls_to_undefined_names"] += not mention
            continue
        if mention:
            candidates = [item for item in candidates if item[0] != source]
        near = [item for item in candidates if item[1] == files[source]]
        if owner:
            fitting = [item for item in candidates if f"{owner}::{name}" in item[3]]
            candidates = fitting or candidates
        elif near:
            candidates = near
        else:
            candidates = [item for item in candidates if not item[2]] or candidates
        if len(candidates) > MAX_CANDIDATES:
            metrics["calls_with_too_many_candidates"] += 1
            continue
        for target, _file, _static, _qualified in candidates:
            if target == source:
                continue
            if source in tables or target in tables:
                kind = TABLE
            elif mention:
                kind = INFERRED
            else:
                kind = NAME if len(candidates) == 1 else AMBIGUOUS
            rows.append((target, source, kind))
            metrics[f"edges_{kind}"] += 1
    store.executemany("INSERT OR IGNORE INTO edge VALUES(?,?,?)", rows)


class SourceProgram:
    """The source graph with the interface of ``reverse.Program``; nodes are (0, definition id)."""

    def __init__(self, path: Path):
        self.store = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
        self.metrics = json.loads(self.store.execute("SELECT value FROM meta WHERE key='metrics'").fetchone()[0])

    def close(self) -> None:
        self.store.close()

    def callers(self, nodes: Iterable[tuple[int, int]]) -> Iterator[tuple[tuple[int, int], tuple[int, int], str]]:
        items = [node[1] for node in nodes]
        for at in range(0, len(items), 500):
            part = items[at:at + 500]
            for target, source, kind in self.store.execute(
                    f"SELECT dst,src,kind FROM edge WHERE dst IN ({','.join('?' * len(part))})", part):
                yield (0, target), (0, source), kind

    def named(self, name: str) -> list[int]:
        return [row[0] for row in self.store.execute("SELECT id FROM definition WHERE name=? AND kind='function' ORDER BY id", (name,))]

    def describe(self, number: int) -> dict:
        row = self.store.execute("SELECT d.kind,d.name,d.qualified,d.line,d.end_line,d.start,d.end,d.static,d.conditions,f.path,f.sha256 "
                                 "FROM definition d JOIN file f ON f.id=d.file WHERE d.id=?", (number,)).fetchone()
        return dict(zip(("kind", "name", "qualified", "line", "end_line", "start", "end", "static", "conditions", "path", "sha256"),
                        (*row[:8], json.loads(row[8]), *row[9:]), strict=True))

    def name(self, node: tuple[int, int]) -> str:
        return self.store.execute("SELECT qualified FROM definition WHERE id=?", (node[1],)).fetchone()[0]

    def in_folder(self, folder: str) -> Iterator[tuple[int, str, bool, str]]:
        """(id, name, static, path) of every function below ``folder``."""
        yield from self.store.execute(
            "SELECT d.id,d.name,d.static,f.path FROM definition d JOIN file f ON f.id=d.file "
            "WHERE d.kind='function' AND f.path>=? AND f.path<? ORDER BY d.id", (folder + "/", folder + "0"))

    def at(self, path: str, line: int) -> int | None:
        row = self.store.execute("SELECT d.id FROM definition d JOIN file f ON f.id=d.file WHERE f.path=? AND d.kind='function' "
                                 "AND d.line<=? AND d.end_line>=? ORDER BY d.line DESC LIMIT 1", (path, line, line)).fetchone()
        return row[0] if row else None
