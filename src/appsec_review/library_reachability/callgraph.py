"""The call graph of one binary, stored as a SQLite file named after its contents.

Nodes are functions and data objects. A data object that holds function addresses (a vtable, a table of
callbacks) sits between the code that uses it and the functions it can call. Nothing is dropped silently:
what couldn't be decoded or resolved is counted in ``meta``.

A name belongs to an address only if the address is exactly where that symbol starts. Entries of the jump table that
incremental linking makes, and other lone jumps, are followed to the function they stand for. A call to an address
without a symbol leads to a function of its own, ``sub_<address>``, never to the symbol before it.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence, Set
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

from appsec_review.storage.whole_file import read_pieces

from . import x64
from .images import Function, Image, ImageError, Starts, debug_text, open_image
from .names import qualified, same_function, short
from .pdb import Pdb, PdbError

READER_VERSION = "library-callgraph/6"
DIRECT, IMPORT, TABLE, INFERRED, INLINE, FOLDED = "direct", "import", "table", "inferred", "inline", "folded"
LOADERS = frozenset(("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "dlopen", "SDL_LoadObject"))
SOURCE_FOLDER, LIBRARY_FILE = "source_folder", "library_file"
_SOURCE = (".c", ".cc", ".cpp", ".cxx", ".asm", ".m", ".mm")
_BATCH = 20000
_SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE module(id INTEGER PRIMARY KEY, name TEXT NOT NULL, object TEXT NOT NULL);
CREATE TABLE module_source(module INTEGER NOT NULL, path TEXT NOT NULL);
CREATE TABLE header(path TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE function(rva INTEGER PRIMARY KEY, end INTEGER NOT NULL, name TEXT NOT NULL, module INTEGER, folded INTEGER NOT NULL);
CREATE TABLE name(short TEXT NOT NULL, name TEXT NOT NULL, rva INTEGER NOT NULL, PRIMARY KEY(short, name, rva)) WITHOUT ROWID;
CREATE TABLE shared(rva INTEGER NOT NULL, name TEXT NOT NULL, PRIMARY KEY(rva, name)) WITHOUT ROWID;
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
        for block in read_pieces(stream):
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
                "linked": image.linked, "managed": image.managed, "soname": image.soname, "version": image.version, "needed": image.needed,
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
    """Add a symbol. The unwind table knows the end of a function better than the symbol does."""
    function = image.functions.get(rva)
    if function is None:
        function = image.functions[rva] = Function(rva, rva + size, certain=bool(size))
    elif size:
        function.certain = True
        if function.end <= rva:
            function.end = rva + size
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
        data: dict[int, tuple[int, str]] = {}
        for number, module in enumerate(pdb.modules):
            metrics["pdb_modules"] += 1
            store.execute("INSERT INTO module VALUES(?,?,?)", (number, module.name, module.object_name))
            sources = sorted({item for item in module.sources if item.lower().endswith(_SOURCE)})
            store.executemany("INSERT INTO module_source VALUES(?,?)", ((number, item) for item in sources))
            store.executemany("INSERT OR IGNORE INTO header VALUES(?)", ((item,) for item in set(module.sources) if not item.lower().endswith(_SOURCE)))
            symbols = pdb.symbols(module)
            for item in symbols.procedures:
                if 0 < item.segment <= len(bases):
                    rva = bases[item.segment - 1] + item.offset
                    _named(image, rva, item.name, item.size)
                    modules.setdefault(rva, number)
                    metrics["pdb_functions"] += 1
            for segment, offset, item, name in symbols.data:
                if 0 < segment <= len(bases):
                    data.setdefault(bases[segment - 1] + offset, (item, name))
            inlined.update((bases[segment - 1] + offset, item) for segment, offset, item in symbols.inlined
                           if 0 < segment <= len(bases))
        sizes = pdb.type_sizes({item for item, _name in data.values()})
        metrics["data_symbols_without_size"] = sum(item not in sizes for item, _name in data.values())
        image.data_symbols.update((rva, (sizes.get(item, 0), name)) for rva, (item, name) in data.items())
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
    """Turns a code address into the function that starts there, through thunks."""

    def __init__(self, image: Image):
        self.image = image
        self.imports = {item.slot: item for item in image.imports}
        self.found: list[int] = []
        self.known: dict[int, tuple[str, object] | None] = {}
        self.thunks = 0
        self._move_names()
        self.starts = Starts(image.functions)

    def _move_names(self) -> None:
        """Names of lone jumps belong to the functions behind them."""
        functions = self.image.functions
        behind = {rva: self.behind(rva) for rva in sorted(functions) if not functions[rva].certain}
        for rva, found in behind.items():
            if found is None:
                continue
            self.thunks += 1
            names = functions.pop(rva).names
            if found[0] == "function":
                target = functions.setdefault(found[1], Function(found[1], found[1], certain=False))
                target.names += [name for name in names if name not in target.names]

    def slot(self, rva: int) -> tuple[str, object] | None:
        item = self.imports.get(rva)
        if item is None:
            return None
        if not item.library and item.symbol in self.image.exports:
            return "function", self.owner(self.image.exports[item.symbol])
        return "import", item

    def owner(self, rva: int) -> int:
        return self.image.fragments.get(rva, rva)

    def behind(self, rva: int) -> tuple[str, object] | None:
        """What a lone jump at ``rva`` leads to; nothing if there is other code."""
        at = rva
        for _ in range(8):
            raw = self.image.read(at, 16)
            skipped = 4 if raw[:4] == b"\xf3\x0f\x1e\xfa" else 0
            length, kind, target = x64.decode(raw, skipped, at) if raw else (0, "", 0)
            if kind == x64.SLOT_JUMP:
                return self.slot(target)
            if kind != x64.JUMP or length < 5:
                break
            section = self.image.section_at(target)
            if section is None or not section.executable:
                break
            at = target
            function = self.image.functions.get(at)
            if function is not None and function.certain:
                break
        return ("function", at) if at != rva else None

    def starts_at(self, rva: int) -> bool:
        """Whether a function that is known without a doubt starts here, or a jump to one."""
        if rva in self.image.functions:
            return True
        section = self.image.section_at(rva)
        if section is None or not section.executable:
            return False
        found = self.behind(rva)
        return found is not None and (found[0] == "import" or found[1] in self.image.functions)

    def code(self, rva: int) -> tuple[str, object] | None:
        if rva not in self.known:
            self.known[rva] = self._code(rva)
        return self.known[rva]

    def _code(self, rva: int) -> tuple[str, object] | None:
        functions = self.image.functions
        if rva in functions:
            return "function", self.owner(rva)
        section = self.image.section_at(rva)
        if section is None or not section.executable:
            return None
        found = self.behind(rva) or ("function", rva)
        if found[0] == "function":
            start = found[1]
            if start not in functions:
                functions[start] = Function(start, start, certain=False)
                self.found.append(start)
            return "function", self.owner(start)
        return found


class _Objects:
    """Data objects by address, from symbols if there are any, else from what code and data point at.

    The size of an object isn't always known, so up to the next symbol there can be things that aren't part of it.
    """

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

    def sized(self, start: int) -> bool:
        return self.image.data_symbols.get(start, (0, ""))[0] > 0


def _analyse(image: Image, store: sqlite3.Connection, modules: dict[int, int], metrics: Counter[str], gaps: list[str]) -> None:
    resolver = _Resolver(image)
    functions = image.functions
    edges: list[tuple[int, int, str]] = []
    data_refs: set[tuple[int, int]] = set()
    imported: set[tuple[str, str, bool, int, str]] = set()

    def flush() -> None:
        store.executemany("INSERT OR IGNORE INTO edge VALUES(?,?,?)", edges)
        edges.clear()

    entries: dict[int, set[int]] = {}  # by part of a function: addresses that other parts of it jump to
    fresh: set[int] = set()  # parts with new entries
    doubtful: dict[int, set[tuple[str, int]]] = {}  # parts with branches that may be data, and what was read there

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
                if not resolver.starts_at(target):
                    return
                found, edge = resolver.code(target), INFERRED
            else:
                found, edge = resolver.slot(target), INFERRED
                if found is None:
                    data_refs.add((source, target))
                    return
        else:
            if target not in functions:
                inside = resolver.starts.containing(target)
                if inside is not None and _one_function(image, source, resolver.owner(inside)):
                    if target not in entries.setdefault(inside, set()):
                        entries[inside].add(target)
                        fresh.add(inside)
                    return
                metrics["targets_without_symbol"] += resolver.behind(target) is None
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
        metrics["names_moved_from_jumps"] = resolver.thunks
        for _slot, target in image.pointers:
            section = image.section_at(target)
            if section is not None and section.executable and (resolver.starts_at(target) or resolver.starts.containing(target) is None):
                resolver.code(target)
        resolver.found = []
        todo = sorted(functions)
        while todo:
            for start in todo:
                function = functions[start]
                section = image.section_at(start)
                if section is None or not section.executable:
                    continue
                whole = function.end > start
                if not whole:
                    following = resolver.starts.following(start)
                    function.end = min(following or start + 65536, start + 65536, section.rva + section.size)
                    metrics["functions_with_estimated_end"] += 1
                code = image.read(start, function.end - start)
                if not code:
                    metrics["functions_without_code"] += 1
                    continue
                facts = x64.analyse(code, start, resolver.starts_at, absolute=image.fixed_base, whole=whole, tables=image.kind == "pe")
                if not whole:
                    function.end = start + max(facts.reached, 1)
                metrics["functions_disassembled"] += 1
                metrics["code_bytes"] += facts.reached
                for name in ("instructions", "indirect_calls", "indirect_jumps", "undecoded_bytes", "swept_bytes"):
                    metrics[name] += getattr(facts, name)
                source = resolver.owner(start)
                if facts.doubtful:
                    doubtful[start] = facts.refs
                for kind, target in facts.refs:
                    record(source, kind, target)
            while again := sorted(start for start in fresh if start in doubtful):
                fresh.clear()
                for start in again:
                    # What looked like data is code if another part of the function jumps to it.
                    facts = x64.analyse(image.read(start, functions[start].end - start), start, resolver.starts_at, absolute=image.fixed_base,
                                        tables=image.kind == "pe", entries=sorted(entries[start]))
                    metrics["parts_read_again"] += 1
                    new = sorted(facts.refs - doubtful[start])
                    doubtful[start] |= facts.refs
                    for kind, target in new:
                        record(resolver.owner(start), kind, target)
            todo, resolver.found = sorted(resolver.found), []
            metrics["functions_discovered"] += len(todo)
    elif image.linked and not image.managed:
        gaps.append(f"machine_not_disassembled:{image.machine}")
    metrics["indirect_calls_unresolved"] = metrics["indirect_calls"] + metrics["indirect_calls_through_memory"]
    edges.extend(_data_edges(image, resolver, data_refs, imported, store, metrics))
    flush()
    _write_functions(image, store, modules, metrics)
    store.execute("UPDATE OR REPLACE edge SET kind=? WHERE dst IN (SELECT rva FROM function WHERE folded)", (FOLDED,))
    used = {(library, symbol) for library, symbol, *_ in imported}
    store.executemany("INSERT INTO import VALUES(?,?,?,?,?)", sorted(imported))
    store.executemany("INSERT INTO import VALUES(?,?,?,NULL,NULL)",
                      sorted({(item.library.lower(), item.symbol, item.delayed) for item in image.imports
                              if (item.library.lower(), item.symbol) not in used and item.symbol}))
    for name, rva in image.exports.items():
        what, value = resolver.code(rva) or ("function", rva)
        if what == "function":
            store.execute("INSERT OR IGNORE INTO export VALUES(?,?)", (name, value))
        else:
            image.forwards.setdefault(name, f"{value.library.rsplit('.', 1)[0]}.{value.symbol}")
    store.executemany("INSERT OR IGNORE INTO forward VALUES(?,?)", image.forwards.items())


def _one_function(image: Image, one: int, other: int) -> bool:
    """Whether two pieces of code are parts of the same function, such as ``f`` and ``f.cold``."""
    if one == other:
        return True
    names = [{qualified(name) for name in image.functions[start].names} if start in image.functions else set() for start in (one, other)]
    return bool(names[0] & names[1])


def _data_edges(image: Image, resolver: _Resolver, data_refs: set[tuple[int, int]], imported: set[tuple[str, str, bool, int, str]],
                store: sqlite3.Connection, metrics: Counter[str]) -> Iterator[tuple[int, int, str]]:
    objects = _Objects(image, {target for _source, target in data_refs})
    pointing: dict[int, set[int]] = {}
    last: dict[int, int] = {}  # address of the last pointer in each object
    importing: dict[int, set[tuple[str, str, bool]]] = {}
    for slot, target in image.pointers:
        holder = objects.at(slot)
        if holder is None:
            continue
        section = image.section_at(target)
        if section is None:
            continue
        if section.executable:
            found = resolver.known.get(target) or (resolver.code(target) if target in image.functions else None)
            if found is None:
                metrics["pointers_into_functions"] += 1
                continue
            metrics["function_pointers_in_data"] += 1
            if found[0] == "function":
                pointing.setdefault(holder, set()).add(found[1])
            else:
                importing.setdefault(holder, set()).add((found[1].library.lower(), found[1].symbol, found[1].delayed))
            last[holder] = max(slot, last.get(holder, 0))
        else:
            held = objects.at(target)
            if held is not None and held != holder:
                pointing.setdefault(holder, set()).add(-held)
                last[holder] = max(slot, last.get(holder, 0))
    if image.kind == "elf":
        for item in image.imports:
            section = image.section_at(item.slot)
            if section is not None and not section.name.startswith(".got") and (holder := objects.at(item.slot)) is not None:
                importing.setdefault(holder, set()).add((item.library.lower(), item.symbol, item.delayed))
                last[holder] = max(item.slot, last.get(holder, 0))
    useful = {holder for holder, targets in pointing.items() if any(item > 0 for item in targets)} | set(importing)
    imported.update((*item, -holder, TABLE) for holder, items in importing.items() for item in items)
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
        if held in useful and (objects.sized(held) or target <= last.get(held, 0)):
            yield -held, source, TABLE


def _shared(names: Sequence[str], aliases: bool) -> bool:
    """Whether an address carries different functions (identical code folding), not one function in several spellings.

    A decorated name is only compared with decorated ones and a plain name with plain ones. With ``aliases`` a
    name that contains another one is the same function, as ``read`` and ``__libc_read`` are.
    """
    names = [name for name in names if not name.startswith("#")]
    decorated = {qualified(name).strip("_") for name in names if name.startswith(("?", "_Z"))}
    plain = {qualified(name).strip("_") for name in names if not name.startswith(("?", "_Z"))}
    for found in (decorated, plain):
        if len(found) > 1 and not (aliases and (core := min(found, key=len)) and all(core in name for name in found)):
            return True
    last = {name.rsplit("::", 1)[-1] for name in decorated}
    return bool(decorated) and any(re.fullmatch(r"\w+", name) and name not in last for name in plain)


def _write_functions(image: Image, store: sqlite3.Connection, modules: dict[int, int], metrics: Counter[str]) -> None:
    rows, names, shared = [], [], []

    def flush() -> None:
        store.executemany("INSERT INTO function VALUES(?,?,?,?,?)", rows)
        store.executemany("INSERT OR IGNORE INTO name VALUES(?,?,?)", names)
        store.executemany("INSERT OR IGNORE INTO shared VALUES(?,?)", shared)
        for part in (rows, names, shared):
            part.clear()

    for start, function in image.functions.items():
        owner = image.fragments.get(start)
        if owner is not None and not function.names:
            continue
        folded = len(function.names) > 1 and _shared(function.names, image.kind == "elf")
        metrics["functions_folded"] += folded
        metrics["functions"] += 1
        metrics["functions_named"] += bool(function.names)
        rows.append((start, function.end, function.names[0] if function.names else "", modules.get(start), int(folded)))
        names.extend((short(item), item, owner if owner is not None else start) for item in function.names)
        if folded:
            shared.extend((start, name) for name in sorted({qualified(item) for item in function.names if not item.startswith("#")}))
        if len(rows) >= _BATCH:
            flush()
    flush()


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

    def plain_functions(self, wanted: Iterable[str]) -> dict[str, set[int | None]]:
        """Modules of the functions with exactly these names. ``Reader::open`` isn't the C function ``open``."""
        items = sorted(set(wanted))
        found: dict[str, set[int | None]] = {}
        for at in range(0, len(items), 500):
            part = items[at:at + 500]
            for name, module in self.store.execute(
                    "SELECT n.short,f.module FROM name n LEFT JOIN function f ON f.rva=n.rva "
                    f"WHERE n.name=n.short AND n.short IN ({','.join('?' * len(part))})", part):
                found.setdefault(name, set()).add(module)
        return found

    def renamed(self, wanted: Iterable[str]) -> dict[str, dict[str, str]]:
        """Functions with these names behind a common prefix or before a common suffix, such as ``z_inflate`` or ``opus_decode_X``.

        The key is the way to write the name, such as ``z_{}``.
        """
        found: dict[str, dict[str, str]] = {}
        for name in sorted(set(wanted)):
            for (full,) in self.store.execute("SELECT DISTINCT name FROM name WHERE name=short AND (name GLOB ? OR name GLOB ?)", (f"*_{name}", f"{name}_*")):
                before, _, after = full.partition(name)
                if re.fullmatch(r"(?:[A-Za-z]\w{0,15}_)?", before) and re.fullmatch(r"(?:_[A-Za-z0-9]{1,15})?", after):
                    found.setdefault(f"{before}{{}}{after}", {})[name] = full
        return found

    def lists_static(self, modules: Iterable[int]) -> bool:
        """Whether the PDB describes the functions of these modules. Of code built without debug information it only has the public names."""
        wanted = set(modules)
        return bool(wanted) and any(module in wanted for (module,) in self.store.execute("SELECT DISTINCT module FROM function"))

    def holds(self, name: str, modules: Set[int]) -> bool:
        """Whether one of these modules has a function of that name."""
        return bool(modules) and any(module in modules and same_function(full, name) for module, full in self.store.execute(
            "SELECT f.module,n.name FROM name n JOIN function f ON f.rva=n.rva WHERE n.short=?", (short(name),)))

    def names_like(self, name: str) -> list[tuple[int, str]]:
        """Address and full name of every function whose last name component is ``name``."""
        return self.store.execute("SELECT rva,name FROM name WHERE short=? ORDER BY rva,name", (name,)).fetchall()

    def inlined(self, name: str) -> set[str]:
        """Full names of the inlined functions whose last name component is ``name``."""
        return {row[0] for row in self.store.execute("SELECT DISTINCT name FROM inline_name WHERE short=?", (name,))}

    def inline_hosts(self, name: str) -> list[tuple[int, str, int | None]]:
        """Address, full inlined name and module of every function that holds an inlined copy of ``name``."""
        return self.store.execute("SELECT i.host,i.name,f.module FROM inline_name i LEFT JOIN function f ON f.rva=i.host "
                                  "WHERE i.short=? ORDER BY i.host,i.name", (name,)).fetchall()

    def name_of(self, node: int) -> str:
        table, key = ("data", -node) if node < 0 else ("function", node)
        row = self.store.execute(f"SELECT name FROM {table} WHERE rva=?", (key,)).fetchone()
        return row[0] if row and row[0] else f"{'data' if node < 0 else 'sub'}_{abs(node):x}"

    def module_of(self, address: int) -> int | None:
        row = self.store.execute("SELECT module FROM function WHERE rva=?", (address,)).fetchone()
        return row[0] if row else None

    def shared_names(self, address: int) -> list[str]:
        """All functions at an address that several of them share."""
        return [row[0] for row in self.store.execute("SELECT name FROM shared WHERE rva=? ORDER BY name", (address,))]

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


__all__ = ["DIRECT", "FOLDED", "Graph", "IMPORT", "INFERRED", "INLINE", "ImageError", "LIBRARY_FILE", "READER_VERSION", "SOURCE_FOLDER", "TABLE", "build",
           "graph_key", "sha256_file"]
