"""The call graph of one binary, stored as a SQLite file named after its contents.

Nodes are functions and data objects. A data object that holds function addresses (a vtable, a table of
callbacks) sits between the code that uses it and the functions it can call. Nothing is dropped silently:
what couldn't be decoded or resolved is counted in ``meta``.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time

try:
    import resource
except ImportError:  # Windows
    resource = None

from . import x64
from .images import Function, Image, ImageError, Starts, debug_text, open_image
from .names import short
from .pdb import Pdb, PdbError

READER_VERSION = "library-callgraph/2"
DIRECT, IMPORT, TABLE, INFERRED, INLINE = "direct", "import", "table", "inferred", "inline"
LOADERS = frozenset(("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "dlopen", "SDL_LoadObject"))
SOURCE_FOLDER, LIBRARY_FILE = "source_folder", "library_file"
_SOURCE = (".c", ".cc", ".cpp", ".cxx", ".asm", ".m", ".mm")
_BATCH = 20000
_SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE module(id INTEGER PRIMARY KEY, name TEXT NOT NULL, object TEXT NOT NULL);
CREATE TABLE module_source(module INTEGER NOT NULL, path TEXT NOT NULL);
CREATE TABLE function(rva INTEGER PRIMARY KEY, end INTEGER NOT NULL, name TEXT NOT NULL, module INTEGER, folded INTEGER NOT NULL);
CREATE TABLE name(short TEXT NOT NULL, name TEXT NOT NULL, rva INTEGER NOT NULL, PRIMARY KEY(short, name, rva)) WITHOUT ROWID;
CREATE TABLE inline_name(short TEXT NOT NULL, name TEXT NOT NULL, host INTEGER NOT NULL, PRIMARY KEY(short, name, host)) WITHOUT ROWID;
CREATE TABLE edge(dst INTEGER NOT NULL, src INTEGER NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(dst, src, kind)) WITHOUT ROWID;
CREATE TABLE import(library TEXT NOT NULL, symbol TEXT NOT NULL, delayed INTEGER NOT NULL, src INTEGER, kind TEXT);
CREATE TABLE export(symbol TEXT PRIMARY KEY, rva INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE forward(symbol TEXT PRIMARY KEY, target TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE data(rva INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE marker(library TEXT NOT NULL, strength TEXT NOT NULL, version TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE mention(kind TEXT NOT NULL, text TEXT NOT NULL, PRIMARY KEY(kind, text)) WITHOUT ROWID;
"""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def graph_key(binary_sha256: str, pdb_sha256: str, markers_sha256: str) -> str:
    return hashlib.sha256("\0".join((READER_VERSION, binary_sha256, pdb_sha256, markers_sha256)).encode()).hexdigest()


def compile_markers(markers: Iterable[tuple[str, str, str]]) -> list[tuple[str, str, re.Pattern[bytes]]]:
    """(library, strength, expression) rows as byte patterns; an optional group 1 is the version."""
    return [(library, strength, re.compile(expression.encode())) for library, strength, expression in markers]


def build(binary: Path, pdb_path: Path | None, destination: Path, markers: list[tuple[str, str, str]]) -> dict:
    """Write the graph of ``binary`` to ``destination`` and return its metrics."""
    started = time.monotonic()
    metrics: Counter[str] = Counter()
    gaps: list[str] = []
    partial = destination.with_name(f".{destination.name}.{os.getpid()}.partial")
    partial.unlink(missing_ok=True)
    with closing(open_image(binary)) as image, closing(sqlite3.connect(partial)) as store:
        store.execute("PRAGMA journal_mode=OFF")
        store.execute("PRAGMA synchronous=OFF")
        store.executescript(_SCHEMA)
        gaps += image.gaps
        symbols = "symtab" if image.has_symbols else "exports_only"
        modules: dict[int, int] = {}
        if pdb_path is not None:
            symbols = _read_pdb(image, pdb_path, store, modules, metrics, gaps) or symbols
        elif image.kind == "pe":
            gaps.append("no_pdb")
        for symbol, rva in image.exports.items():
            section = image.section_at(rva)
            if section is not None and section.executable:
                _named(image, rva, symbol)
        _analyse(image, store, modules, metrics, gaps)
        _scan(image, store, markers)
        _mentions(image, store)
        meta = {"reader": READER_VERSION, "format": image.kind, "machine": image.machine, "symbols": symbols,
                "linked": image.linked, "managed": image.managed, "soname": image.soname, "needed": image.needed,
                "entry": image.entry, "debug_id": image.debug_id, "size": len(image.data), "gaps": sorted(set(gaps)),
                "debug_names": sum(1 for _ in debug_text(image, ".debug_str")) > 0, "metrics": dict(sorted(metrics.items()))}
        store.executemany("INSERT INTO meta VALUES(?,?)", ((key, json.dumps(value)) for key, value in meta.items()))
        store.commit()
    os.replace(partial, destination)
    metrics["milliseconds"] = int((time.monotonic() - started) * 1000)
    metrics["peak_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 if resource else 0
    metrics["bytes_read"] = binary.stat().st_size + (pdb_path.stat().st_size if pdb_path else 0)
    return dict(metrics)


def _named(image: Image, rva: int, name: str, size: int = 0) -> Function:
    function = image.functions.get(rva)
    if function is None:
        function = image.functions[rva] = Function(rva, rva + size)
    if size and rva not in image.fragments:
        function.end = max(function.end, rva + size)
    if name and name not in function.names:
        function.names.append(name)
    return function


def _read_pdb(image: Image, path: Path, store: sqlite3.Connection, modules: dict[int, int], metrics: Counter[str],
              gaps: list[str]) -> str:
    try:
        pdb = Pdb(path)
    except PdbError as exc:
        gaps.append(f"pdb_{exc}")
        return ""
    with closing(pdb):
        if image.debug_id and image.debug_id.split("-")[0] != pdb.guid:
            gaps.append("pdb_does_not_match_binary")
            return ""
        if pdb.fastlink:
            gaps.append("pdb_fastlink_partial_symbols")
        bases = [section.rva for section in image.sections]
        inlined: set[tuple[int, int]] = set()
        for number, module in enumerate(pdb.modules):
            metrics["pdb_modules"] += 1
            store.execute("INSERT INTO module VALUES(?,?,?)", (number, module.name, module.object_name))
            sources = sorted({item for item in module.sources if item.lower().endswith(_SOURCE)})
            store.executemany("INSERT INTO module_source VALUES(?,?)", ((number, item) for item in sources))
            symbols = pdb.symbols(module)
            for item in symbols.procedures:
                if 0 < item.segment <= len(bases):
                    rva = bases[item.segment - 1] + item.offset
                    _named(image, rva, item.name, item.size)
                    modules.setdefault(rva, number)
                    metrics["pdb_functions"] += 1
            for segment, offset, name in symbols.data:
                if 0 < segment <= len(bases):
                    image.data_symbols.setdefault(bases[segment - 1] + offset, (0, name))
            inlined.update((bases[segment - 1] + offset, item) for segment, offset, item in symbols.inlined
                           if 0 < segment <= len(bases))
        for segment, offset, name, code in pdb.publics():
            if 0 < segment <= len(bases):
                rva = bases[segment - 1] + offset
                if code:
                    _named(image, rva, name)
                    metrics["pdb_publics"] += 1
                else:
                    image.data_symbols.setdefault(rva, (0, name))
        names = pdb.function_ids({item for _host, item in inlined})
        store.executemany("INSERT OR IGNORE INTO inline_name VALUES(?,?,?)",
                          ((short(names[item]), names[item], image.fragments.get(host, host))
                           for host, item in inlined if item in names))
        metrics["inlined_calls"] += len(inlined)
        return "pdb" if metrics["pdb_functions"] and not pdb.fastlink else "pdb_public_only"


class _Resolver:
    """Turns a code address into the function that owns it, through thunks."""

    def __init__(self, image: Image):
        self.image = image
        self.imports = {item.slot: item for item in image.imports}
        self.found: list[int] = []
        self.starts = Starts(image.functions)
        self.known: dict[int, tuple[str, object]] = {}

    def slot(self, rva: int) -> tuple[str, object] | None:
        item = self.imports.get(rva)
        if item is None:
            return None
        if not item.library and item.symbol in self.image.exports:
            return "function", self.owner(self.image.exports[item.symbol])
        return "import", item

    def owner(self, rva: int) -> int:
        return self.image.fragments.get(rva, rva)

    def code(self, rva: int) -> tuple[str, object] | None:
        found = self.known.get(rva)
        if found is None:
            found = self._code(rva)
            if found is not None:
                self.known[rva] = found
        return found

    def _code(self, rva: int) -> tuple[str, object] | None:
        at = rva
        for _ in range(4):
            if at in self.image.functions:
                return "function", self.owner(at)
            raw = self.image.read(at, 16)
            length, kind, target = x64.decode(raw, 0, at) if raw else (0, "", 0)
            if raw[:4] == b"\xf3\x0f\x1e\xfa":
                length, kind, target = x64.decode(raw, 4, at)
            if kind == x64.SLOT_JUMP:
                return self.slot(target)
            if kind != x64.JUMP or not length:
                break
            at = target
        covering = self.starts.containing(rva)
        if covering is not None:
            return "function", self.owner(covering)
        section = self.image.section_at(rva)
        if section is None or not section.executable:
            return None
        following = self.starts.following(rva)
        end = min(following or rva + 65536, section.rva + section.file_size, rva + 65536)
        self.image.functions[rva] = Function(rva, end)
        self.found.append(rva)
        return "function", rva


class _Objects:
    """Data objects by address, from symbols if there are any, else from what code and data point at."""

    def __init__(self, image: Image, references: set[int]):
        bounds: set[int] = set()
        for start, (size, _name) in image.data_symbols.items():
            bounds.add(start)
            if size:
                bounds.add(start + size)
        if not image.data_symbols:
            bounds |= references
            bounds.update(target for _slot, target in image.pointers if target not in image.functions)
        self.bounds = sorted(bounds)
        self.image = image

    def at(self, rva: int) -> int | None:
        section = self.image.section_at(rva)
        if section is None or section.executable:
            return None
        index = bisect_right(self.bounds, rva) - 1
        start = self.bounds[index] if index >= 0 else section.rva
        return max(start, section.rva)


def _analyse(image: Image, store: sqlite3.Connection, modules: dict[int, int], metrics: Counter[str], gaps: list[str]) -> None:
    resolver = _Resolver(image)
    functions = image.functions
    edges: list[tuple[int, int, str]] = []
    data_refs: set[tuple[int, int]] = set()
    imported: set[tuple[str, str, bool, int, str]] = set()

    def flush() -> None:
        store.executemany("INSERT OR IGNORE INTO edge VALUES(?,?,?)", edges)
        edges.clear()

    def record(source: int, kind: str, target: int) -> None:
        if kind in (x64.SLOT_CALL, x64.SLOT_JUMP):
            found = resolver.slot(target)
            if found is None:
                metrics["indirect_calls_through_memory"] += 1
                data_refs.add((source, target))
                return
            metrics["calls_resolved"] += 1
            edge = DIRECT
        elif kind == x64.REFERENCE:
            section = image.section_at(target)
            if section is None:
                return
            if section.executable:
                if target not in functions:
                    return
                found, edge = resolver.code(target), INFERRED
            else:
                found, edge = resolver.slot(target), INFERRED
                if found is None:
                    data_refs.add((source, target))
                    return
        else:
            found, edge = resolver.code(target), INFERRED if kind == x64.ABSOLUTE else DIRECT
            if found is None:
                metrics["calls_to_unknown_address"] += 1
                return
            metrics["calls_resolved"] += 1
        what, value = found
        if what == "import":
            imported.add((value.library.lower(), value.symbol, value.delayed, source, IMPORT if edge == DIRECT else INFERRED))
        elif value != source:
            edges.append((value, source, edge))
            if len(edges) >= _BATCH:
                flush()

    if image.machine == "x64" and image.linked and not image.managed:
        todo = sorted(functions)
        while todo:
            for start in todo:
                function = functions[start]
                section = image.section_at(start)
                if section is None or not section.executable:
                    continue
                if function.end <= start:
                    following = resolver.starts.following(start)
                    function.end = min(following or start + 65536, start + 65536, section.rva + section.size)
                    metrics["functions_with_estimated_end"] += 1
                code = image.read(start, function.end - start)
                if not code:
                    metrics["functions_without_code"] += 1
                    continue
                facts = x64.analyse(code, start, functions.__contains__, absolute=image.fixed_base)
                metrics["functions_disassembled"] += 1
                metrics["code_bytes"] += len(code)
                for name in ("instructions", "indirect_calls", "indirect_jumps", "undecoded_bytes", "swept_bytes"):
                    metrics[name] += getattr(facts, name)
                source = resolver.owner(start)
                for kind, target in facts.refs:
                    record(source, kind, target)
            todo, resolver.found = sorted(resolver.found), []
            metrics["functions_discovered"] += len(todo)
    elif image.linked and not image.managed:
        gaps.append(f"machine_not_disassembled:{image.machine}")
    metrics["indirect_calls_unresolved"] = metrics["indirect_calls"] + metrics["indirect_calls_through_memory"]
    edges.extend(_data_edges(image, resolver, data_refs, store, metrics))
    flush()
    _write_functions(image, store, modules, metrics)
    used = {(library, symbol) for library, symbol, *_ in imported}
    store.executemany("INSERT INTO import VALUES(?,?,?,?,?)", sorted(imported))
    store.executemany("INSERT INTO import VALUES(?,?,?,NULL,NULL)",
                      sorted({(item.library.lower(), item.symbol, item.delayed) for item in image.imports
                              if (item.library.lower(), item.symbol) not in used and item.symbol}))
    store.executemany("INSERT OR IGNORE INTO export VALUES(?,?)",
                      ((name, resolver.owner(rva)) for name, rva in image.exports.items()))
    store.executemany("INSERT OR IGNORE INTO forward VALUES(?,?)", image.forwards.items())


def _data_edges(image: Image, resolver: _Resolver, data_refs: set[tuple[int, int]], store: sqlite3.Connection,
                metrics: Counter[str]) -> Iterator[tuple[int, int, str]]:
    objects = _Objects(image, {target for _source, target in data_refs})
    pointing: dict[int, set[int]] = {}
    for slot, target in image.pointers:
        holder = objects.at(slot)
        if holder is None:
            continue
        section = image.section_at(target)
        if section is None:
            continue
        if section.executable:
            found = resolver.code(target) if target in image.functions or image.machine == "x64" else None
            if found is not None and found[0] == "function":
                pointing.setdefault(holder, set()).add(found[1])
                metrics["function_pointers_in_data"] += 1
        else:
            held = objects.at(target)
            if held is not None and held != holder:
                pointing.setdefault(holder, set()).add(-held)
    useful = {holder for holder, targets in pointing.items() if any(item > 0 for item in targets)}
    holders: dict[int, list[int]] = {}
    for holder, targets in pointing.items():
        for target in targets:
            if target < 0:
                holders.setdefault(-target, []).append(holder)
    todo = list(useful)
    while todo:
        for holder in holders.get(todo.pop(), ()):
            if holder not in useful:
                useful.add(holder)
                todo.append(holder)
    metrics["tables_with_functions"] = len(useful)
    store.executemany("INSERT OR IGNORE INTO data VALUES(?,?)",
                      ((item, image.data_symbols.get(item, (0, ""))[1]) for item in sorted(useful)))
    for holder in useful:
        for target in pointing.get(holder, ()):
            if target > 0 or -target in useful:
                yield target, -holder, TABLE
    for source, target in data_refs:
        held = objects.at(target)
        if held in useful:
            yield -held, source, TABLE


def _write_functions(image: Image, store: sqlite3.Connection, modules: dict[int, int], metrics: Counter[str]) -> None:
    rows, names = [], []
    for start, function in image.functions.items():
        owner = image.fragments.get(start)
        if owner is not None and not function.names:
            continue
        distinct = {short(item) for item in function.names}
        metrics["functions_folded"] += len(distinct) > 1
        metrics["functions"] += 1
        metrics["functions_named"] += bool(function.names)
        rows.append((start, function.end, function.names[0] if function.names else "", modules.get(start), int(len(distinct) > 1)))
        names.extend((short(item), item, owner if owner is not None else start) for item in function.names)
        if len(rows) >= _BATCH:
            store.executemany("INSERT INTO function VALUES(?,?,?,?,?)", rows)
            store.executemany("INSERT OR IGNORE INTO name VALUES(?,?,?)", names)
            rows, names = [], []
    store.executemany("INSERT INTO function VALUES(?,?,?,?,?)", rows)
    store.executemany("INSERT OR IGNORE INTO name VALUES(?,?,?)", names)


def _scan(image: Image, store: sqlite3.Connection, markers: list[tuple[str, str, str]]) -> None:
    found: set[tuple[str, str, str, str]] = set()
    for library, strength, pattern in compile_markers(markers):
        for number, match in enumerate(pattern.finditer(image.data)):
            if number >= 64:
                break
            version = (match.group(1) or b"").decode("latin-1") if pattern.groups else ""
            found.add((library, strength, version, match.group()[:160].decode("latin-1")))
    store.executemany("INSERT INTO marker VALUES(?,?,?,?)", sorted(found))


_PATH = re.compile(rb"[\w.+@~:/ -]+\Z")
_FILE_NAME = re.compile(rb"(?<![\w./-])[\w.+-]{3,60}\.(?:dll|so(?:\.\d+)*)(?=\0)", re.IGNORECASE)
_WIDE_NAME = re.compile(rb"(?:[\w.+-]\0){3,60}\.\0[dD]\0[lL]\0[lL]\0(?=\0\0)")


def _paths(text: bytes) -> Iterator[str]:
    """Zero-terminated strings with a slash in them."""
    at = text.find(b"/")
    while at >= 0:
        end = text.find(b"\0", at)
        end = len(text) if end < 0 else end
        match = _PATH.search(text[max(text.rfind(b"\0", 0, at) + 1, end - 4096):end])
        if match is not None:
            yield match.group().decode("ascii", "replace")
        at = text.find(b"/", end)


def _mentions(image: Image, store: sqlite3.Connection) -> None:
    """Source folders of the debug information, and library files that the code may load by name."""
    folders: set[str] = set()
    if image.kind == "elf":
        for text in debug_text(image, ".debug_line_str", ".debug_str", ".debug_line"):
            for path in _paths(text):
                folders.add(path.rsplit("/", 1)[0] if path.lower().endswith((*_SOURCE, ".h", ".hpp", ".inl")) else path.rstrip("/"))
    store.executemany("INSERT OR IGNORE INTO mention VALUES(?,?)", ((SOURCE_FOLDER, item) for item in folders if item))
    if any(item.symbol in LOADERS for item in image.imports):
        names = {match.decode("ascii") for match in _FILE_NAME.findall(image.data)}
        names |= {match.decode("utf-16-le", "ignore") for match in _WIDE_NAME.findall(image.data)}
        store.executemany("INSERT OR IGNORE INTO mention VALUES(?,?)", ((LIBRARY_FILE, item) for item in names))


class Graph:
    """Read access to a stored graph."""

    def __init__(self, path: Path):
        self.path = path
        self.store = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
        self.meta = {key: json.loads(value) for key, value in self.store.execute("SELECT key,value FROM meta")}

    def close(self) -> None:
        self.store.close()

    def functions_named(self, name: str) -> list[int]:
        return [row[0] for row in self.store.execute("SELECT DISTINCT rva FROM name WHERE short=? ORDER BY rva", (name,))]

    def inline_hosts(self, name: str) -> list[int]:
        return [row[0] for row in self.store.execute("SELECT DISTINCT host FROM inline_name WHERE short=? ORDER BY host", (name,))]

    def name_of(self, node: int) -> str:
        table, key = ("data", -node) if node < 0 else ("function", node)
        row = self.store.execute(f"SELECT name FROM {table} WHERE rva=?", (key,)).fetchone()
        return row[0] if row and row[0] else f"{'data' if node < 0 else 'sub'}_{abs(node):x}"

    def callers(self, nodes: list[int]) -> Iterator[tuple[int, int, str]]:
        for at in range(0, len(nodes), 500):
            part = nodes[at:at + 500]
            yield from self.store.execute(f"SELECT dst,src,kind FROM edge WHERE dst IN ({','.join('?' * len(part))})", part)

    def exports_of(self, nodes: list[int]) -> Iterator[tuple[int, str]]:
        for at in range(0, len(nodes), 500):
            part = nodes[at:at + 500]
            yield from self.store.execute(f"SELECT rva,symbol FROM export WHERE rva IN ({','.join('?' * len(part))})", part)

    def mentions(self, kind: str) -> list[str]:
        return [row[0] for row in self.store.execute("SELECT text FROM mention WHERE kind=? ORDER BY text", (kind,))]

    def names_among(self, wanted: Iterable[str]) -> set[str]:
        items = sorted(set(wanted))
        found: set[str] = set()
        for at in range(0, len(items), 500):
            part = items[at:at + 500]
            found.update(row[0] for row in self.store.execute(
                f"SELECT DISTINCT short FROM name WHERE short IN ({','.join('?' * len(part))})", part))
        return found


__all__ = ["DIRECT", "Graph", "IMPORT", "INFERRED", "INLINE", "ImageError", "LIBRARY_FILE", "READER_VERSION", "SOURCE_FOLDER", "TABLE", "build",
           "graph_key", "sha256_file"]
