"""Where outside input enters a build and how it gets to each function, worked out once for all lookups.

``build`` makes a small file from a program store. It has every place where outside input is known to enter, and for each
function the function before it on the best known way from such a place. So a route is read step by step, and none is stored in
full. There are four ways for a function:

- the one of the issue gate (``sweep.run``): from any function that is known to hold outside data,
- ``near``: from a function that reads or receives the data itself. It is there because the first way often starts where a data
  flow was shown to end, and that doesn't say where the data came in,
- ``remote`` and ``local``: the one with the fewest steps, however well they are established, from a function that receives the
  data from a network or another process, or gets it from this machine (``LOCAL``). The first two ways prefer proved steps, so
  they can be much longer, and one from a file can hide one from a network.

``Routes`` reads such a file together with its store. Whatever is missing here is unknown and never ruled out: the stores don't
have all calls.
"""
from __future__ import annotations

from array import array
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
import re
import sqlite3
import struct
import sys
from typing import Any
import zlib

from .callers import BINARY_ONLY, DIRECT, HOW, THREAD
from .damage import without_arguments
from .query import View
from .store import CORE_VERSION, KINDS, Meter, Program, Progress, StoreError, numbers, packed, short_name
from .sweep import CERTAIN, DATA, HANDED_BACK, POSSIBLE, RULES, Graph, Pass, run

FORMAT = "appsec-review/input-routes/2"
READ, DECLARED, PASSED_ON = "read", "declared", "passed_on"
#: How the input gets into the function of an entry place. Only the first two are places where it comes in from outside.
ARRIVALS = (READ, DECLARED, PASSED_ON)
SOURCES = ("network", "ipc", "file", "command_line", "environment")
#: Input that is already on the machine. Everything else counts as remote, also input from a place that isn't known.
LOCAL = frozenset(("file", "command_line", "environment"))
FAR = 0xFFFFFFFF                    # the distance of a function without a known route
WALK = 5_000                        # functions that ``reaches`` finds at most
OTHER_WAYS = 500                    # callers of a function that are looked at for another route
#: A known target of a virtual call or of a call through a pointer needn't be the only one.
ESTABLISHED = frozenset((DIRECT, THREAD, BINARY_ONLY))
_WITH_ROUTE = frozenset((DATA, CERTAIN, POSSIBLE, HANDED_BACK))
_PARAMETERS = re.compile(r"(?<!operator)\((?!unnamed|anonymous).*", re.DOTALL)
_PART = 1 << 14                     # numbers in one stored piece
_SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE parts(name TEXT NOT NULL, part INTEGER NOT NULL, data BLOB NOT NULL);
CREATE TABLE entries(id INTEGER PRIMARY KEY, function INTEGER NOT NULL, arrival TEXT NOT NULL, basis TEXT NOT NULL,
  source TEXT NOT NULL, detail TEXT NOT NULL, path TEXT NOT NULL, folded TEXT NOT NULL, line INTEGER NOT NULL);
"""
_INDEXES = """
CREATE UNIQUE INDEX parts_name ON parts(name, part);
CREATE INDEX entries_function ON entries(function);
CREATE INDEX entries_folded ON entries(folded);
"""
_COLUMNS = "function,arrival,basis,source,detail,path,line"
#: The best place of a function first; the same order as the gate's.
_BEST = "ORDER BY basis<>'data_flow',CASE source WHEN 'network' THEN 0 WHEN 'ipc' THEN 1 WHEN 'file' THEN 2 ELSE 3 END,id LIMIT 1"


def compiles(program: Program, path: str) -> bool:
    """Whether the program has what this file calls. A gap about a file also puts it in the store's list of files, for example
    the gap that says that it's no part of the build."""
    return bool(program.in_build(path) or (files := program.files(path)) and not any(program.file_gaps.get(file) for file in files))


@dataclass(frozen=True, slots=True)
class Entry:
    """A place where outside input is known to get into a function."""

    function: int
    arrival: str
    basis: str
    source: str     # one of ``SOURCES``, or "" if it isn't known
    detail: str
    path: str
    line: int


@dataclass(frozen=True, slots=True)
class Step:
    """A function on a route, and the call that leads to it from the one before."""

    function: int
    name: str
    path: str
    line: int
    how: str = ""           # "" for the first one
    established: bool = True
    call_path: str = ""
    call_line: int = 0


@dataclass(frozen=True, slots=True)
class Route:
    entry: Entry
    steps: tuple[Step, ...]

    @property
    def established(self) -> bool:
        return all(step.established for step in self.steps)


@dataclass(frozen=True, slots=True)
class Reached:
    """A function that an entry place leads to: the nearest known way, by the function before it."""

    hops: int
    step: Step
    before: int
    established: bool       # the whole way


@dataclass(frozen=True, slots=True)
class Walk:
    found: tuple[Reached, ...]
    capped: bool            # there are more functions than ``WALK``
    unnamed_calls: int      # of the functions that were found; nobody knows what these call, so they aren't followed


def arrival(basis: str, detail: str) -> str:
    if basis == "data_flow":
        return PASSED_ON
    return DECLARED if detail.startswith("declared by the operator") else READ


# -- build ---------------------------------------------------------------------------------------------


def build(store: Path, output: Path, progress: Progress | None = None) -> dict[str, Any]:
    """Writes the file for a store and returns its ``meta``. The same store always gives the same content."""
    meter = Meter(progress)
    with Program(store) as program:
        with meter.phase("verify"):
            program.verify()
        with meter.phase("load"):
            graph = Graph(program, meter)
        found = run(graph, meter)
        entries = _entries(program)
        with meter.phase("near"):
            near = _near(graph, {entry.function for entry in entries if entry.arrival != PASSED_ON})
        with meter.phase("shortest"):
            shortest = {name: _shortest(graph, {entry.function for entry in entries
                                                if entry.arrival != PASSED_ON and (entry.source in LOCAL) == (name == "local")})
                        for name in ("remote", "local")}
        with meter.phase("turn_round"):
            start, sources = graph.callers()
        gate_distance = distances(found.order, found.parent)
        near_distance = distances(near.order, near.parent)
        by_arrival = {name: 0 for name in ARRIVALS}
        for entry in entries:
            by_arrival[entry.arrival] += 1
        meta: dict[str, Any] = {
            "format": FORMAT, "rules": [CORE_VERSION, RULES], "build": program.build, "program_sha256": program.sha256,
            "database_identity": program.meta["origin"], "anywhere": found.anywhere, "open_calls": found.open_calls,
            "complete": bool(program.meta["complete"]), "input_facts_missing": bool(found.input_facts_missing),
            "functions": program.count, "entries": len(entries), "entries_by_arrival": by_arrival,
            "functions_with_route": sum(distance != FAR for distance in gate_distance),
            "functions_with_route_from_arrival": sum(distance != FAR for distance in near_distance),
            "functions_with_remote_route": sum(map(bool, shortest["remote"].order)),
        }
        with meter.phase("write"):
            _write(output, meta, entries, {
                "order": found.order, "near_order": near.order, "parent": found.parent, "near_parent": near.parent,
                "distance": gate_distance, "near_distance": near_distance,
                **{f"{name}_order": way.order for name, way in shortest.items()},
                **{f"{name}_parent": way.parent for name, way in shortest.items()},
                **{f"{name}_distance": distances(way.order, way.parent) for name, way in shortest.items()}, "callers_start": array("I", start), "callers": sources})
    return {**meta, "seconds": meter.phases}


def _entries(program: Program) -> list[Entry]:
    rows = program.store.execute(
        "SELECT r.function,r.basis,r.source,r.detail,CASE WHEN p.path<>'' THEN p.path ELSE own.path END,"
        "CASE WHEN p.path<>'' AND r.line>0 THEN r.line ELSE f.start_line END "
        "FROM roots r JOIN files p ON p.id=r.file JOIN functions f ON f.id=r.function JOIN files own ON own.id=f.file "
        "WHERE r.kind='untrusted_input' ORDER BY r.rowid")
    found = [Entry(function, arrival(basis, detail), basis, source, detail, path, line)
             for function, basis, source, detail, path, line in rows]
    return found


def _near(graph: Graph, arrivals: Iterable[int]) -> Pass:
    """The same steps as the gate's pass, but only from the functions that read or receive the input themselves."""
    found = Pass(graph)
    reached = found.certain(found.start(arrivals, CERTAIN), CERTAIN)
    found.spread(found.step(reached, True, POSSIBLE), POSSIBLE, reached)
    return found


def _shortest(graph: Graph, arrivals: Iterable[int]) -> Pass:
    """The way with the fewest recorded steps. Among those of one length, one with proved steps only comes first."""
    found = Pass(graph)
    proved, other = found.start(arrivals, CERTAIN), []
    binaries = (False, True) if graph.from_binaries else (False,)
    while proved or other:
        following = [number for binary in binaries for number in found.step(proved, False, CERTAIN, binary)]
        other = [number for sources, possible in ((proved, True), (other, False), (other, True))
                 for binary in binaries for number in found.step(sources, possible, POSSIBLE, binary)]
        proved = following
    return found


def distances(order: Sequence[int], parent: Sequence[int]) -> array[int]:
    """The number of steps from the entry place to each function, or ``FAR``."""
    found = array("I", [FAR]) * len(order)
    for number, how in enumerate(order):
        if how not in _WITH_ROUTE or found[number] != FAR:
            continue
        way, at = [], number
        while found[at] == FAR and parent[at] != at:
            way.append(at)
            at = parent[at]
        if found[at] == FAR:
            found[at] = 0
        for steps, function in enumerate(reversed(way), found[at] + 1):
            found[function] = steps
    return found


def _write(output: Path, meta: Mapping[str, Any], entries: Iterable[Entry], arrays: Mapping[str, Any]) -> None:
    output.unlink(missing_ok=True)
    store = sqlite3.connect(output)
    try:
        store.executescript(f"PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; {_SCHEMA}")
        store.executemany("INSERT INTO meta VALUES(?,?)", ((key, json.dumps(meta[key], sort_keys=True)) for key in sorted(meta)))
        store.executemany(f"INSERT INTO entries({_COLUMNS},folded) VALUES(?,?,?,?,?,?,?,?)", (
            (entry.function, entry.arrival, entry.basis, entry.source, entry.detail, entry.path, entry.line, entry.path.lower())
            for entry in entries))
        for name in sorted(arrays):
            values = arrays[name]
            store.executemany("INSERT INTO parts VALUES(?,?,?)", (
                (name, at // _PART, zlib.compress(_bytes(values[at:at + _PART]), 1)) for at in range(0, len(values), _PART)))
        store.executescript(_INDEXES)
        store.commit()
    finally:
        store.close()


def _bytes(values: Any) -> bytes:
    return bytes(values) if isinstance(values, (bytes, bytearray)) else packed(values)


# -- read ----------------------------------------------------------------------------------------------


class _Numbers(Sequence[int]):
    """An array of the file. Only the pieces that are asked for are read."""

    def __init__(self, store: sqlite3.Connection, name: str, count: int):
        self.count = count
        single = name.endswith("order")

        def read(part: int) -> Any:
            row = store.execute("SELECT data FROM parts WHERE name=? AND part=?", (name, part)).fetchone()
            if row is None:
                raise StoreError(f"the index of input routes lacks a part of {name}")
            data = zlib.decompress(row[0])
            return data if single else numbers(data)
        self._part = lru_cache(256)(read)

    def __len__(self) -> int:
        return self.count

    def __getitem__(self, at: Any) -> Any:
        if isinstance(at, slice):
            return [self[number] for number in range(*at.indices(self.count))]
        if not 0 <= at < self.count:
            raise IndexError(at)
        return self._part(at // _PART)[at % _PART]


class Routes:
    """The routes of one build. Both files are only read."""

    def __init__(self, index: Path | str, store: Path | str):
        self.program = Program(store)
        try:
            self.index = sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True, check_same_thread=False)
        except sqlite3.Error:
            self.program.store.close()
            raise
        try:
            try:
                self.meta = {key: json.loads(value) for key, value in self.index.execute("SELECT key,value FROM meta")}
            except (sqlite3.DatabaseError, ValueError) as exc:
                raise StoreError(f"not an index of input routes: {index}") from exc
            if self.meta.get("format") != FORMAT:
                raise StoreError(f"the index of input routes has format {self.meta.get('format')}, and this version of the code "
                                 f"reads {FORMAT}")
            if self.meta["program_sha256"] != self.program.sha256:
                raise StoreError("the index of input routes was made from another program store")
        except BaseException:
            self.close()
            raise
        count = self.program.count
        self.distance, self.near_distance, self.remote_distance, self.local_distance = (
            _Numbers(self.index, name, count) for name in ("distance", "near_distance", "remote_distance", "local_distance"))
        self._start = _Numbers(self.index, "callers_start", count + 1)
        self._sources = _Numbers(self.index, "callers", self._start[count] if count else 0)
        self.gate = View(self.program, _Numbers(self.index, "order", count), _Numbers(self.index, "parent", count),  # type: ignore[arg-type]
                         self.meta["anywhere"], self.meta["open_calls"])
        self.near = View(self.program, _Numbers(self.index, "near_order", count), _Numbers(self.index, "near_parent", count),  # type: ignore[arg-type]
                         (), ())
        self.remote, self.local = (View(self.program, _Numbers(self.index, f"{name}_order", count),  # type: ignore[arg-type]
                                        _Numbers(self.index, f"{name}_parent", count), (), ()) for name in ("remote", "local"))  # type: ignore[arg-type]
        self._distances = {self.gate: self.distance, self.near: self.near_distance, self.remote: self.remote_distance,
                           self.local: self.local_distance}

    def __enter__(self) -> Routes:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self.index.close()
        self.program.store.close()

    @property
    def build(self) -> str:
        return self.program.build

    # Places -------------------------------------------------------------------------------------------

    def entries(self, *, arrivals: Iterable[str] = ARRIVALS, source: str | None = None, path: str | None = None) -> list[Entry]:
        """The entry places, those where input comes in from outside first, then by where it comes from and by place."""
        wanted = [name for name in ARRIVALS if name in set(arrivals)]
        where, values = [f"arrival IN ({','.join('?' * len(wanted))})"], list(wanted)
        if source is not None:
            where.append("source=?")
            values.append(source)
        if path is not None:
            folded = bool(self.program.meta["windows_paths"])
            where.append("folded=?" + ("" if folded else " AND path=?"))
            values += [path.lower()] if folded else [path.lower(), path]
        found = [Entry(*row) for row in self.index.execute(
            f"SELECT {_COLUMNS} FROM entries WHERE {' AND '.join(where)} ORDER BY id", values)]  # noqa: S608
        return sorted(found, key=rank)

    def entries_of(self, function: int) -> list[Entry]:
        return sorted((Entry(*row) for row in self.index.execute(
            f"SELECT {_COLUMNS} FROM entries WHERE function=? ORDER BY id", (function,))), key=rank)  # noqa: S608

    def named(self, name: str, limit: int = 200) -> list[int]:
        """The functions with this name. It may leave out outer scopes: ``Reader::take`` also names ``net::Reader::take``."""
        wanted = _plain(name)
        found = []
        for number, full in self.program.store.execute("SELECT id,name FROM functions WHERE short=? ORDER BY has_body DESC,id",
                                                       (short_name(name),)):
            if (plain := _plain(full)) == wanted or plain.endswith("::" + wanted):
                found.append(number)
                if len(found) == limit:
                    break
        return found

    def inside(self, path: str, ranges: Iterable[tuple[int, int]] = ()) -> list[int]:
        """The functions with a body that are in a file, or have at least one line in one of these parts of it."""
        ranges = list(ranges)
        return [number for file in self.program.files(path) for number, start, end in self.program.store.execute(
            "SELECT id,start_line,end_line FROM functions WHERE file=? AND has_body=1 ORDER BY id", (file,))
            if not ranges or any(start <= last and max(start, end) >= first for first, last in ranges)]

    # Routes -------------------------------------------------------------------------------------------

    def routes(self, function: int, *, from_arrival: bool = False) -> Iterator[Route]:
        """Known ways of outside input to a function, the best first and each only once: the gate's, those from where the input
        comes in (``from_arrival``: these first), and then one through each other caller that has one."""
        seen: set[tuple[int, ...]] = set()
        arriving = (self.near, self.remote, self.local)
        ways = [(view, chain) for view in ((*arriving, self.gate) if from_arrival else (self.gate, *arriving))
                if (chain := self._chain(view, function))]
        first = {chain[-2] for _view, chain in ways if len(chain) > 1}
        for view, chain in ways:
            if (key := tuple(chain)) not in seen:
                seen.add(key)
                yield self._route(view, chain)
        others = []
        for caller in dict.fromkeys(self.callers(function, OTHER_WAYS)):
            if caller == function or caller in first:
                continue
            for near, view, distance in ((0, self.near, self.near_distance), (1, self.gate, self.distance)):
                if distance[caller] != FAR:
                    others.append((view.order[caller] not in (DATA, CERTAIN), near, distance[caller], caller, view))
                    break
        for _possible, _near_first, _distance, caller, view in sorted(others, key=lambda item: item[:4]):
            chain = self._chain(view, caller)
            if function not in chain and (key := (*chain, function)) not in seen:
                seen.add(key)
                yield self._route(view, [*chain, function])

    def nearest(self, function: int, *, remote: bool) -> Route | None:
        """The way with the fewest known steps from where input comes in, however well the steps are established."""
        view = self.remote if remote else self.local
        chain = self._chain(view, function)
        return self._route(view, chain) if chain else None

    def caller_count(self, function: int) -> int:
        return self._start[function + 1] - self._start[function]

    def callers(self, function: int, limit: int) -> list[int]:
        """Functions that are recorded to call or to use this one."""
        low, high = self._start[function], self._start[function + 1]
        return self._sources[low:min(high, low + limit)]

    def _chain(self, view: View, function: int) -> list[int]:
        return view.chain(function) if self._distances[view][function] != FAR else []

    def _route(self, view: View, chain: list[int]) -> Route:
        entries = self.entries_of(chain[0])
        if view is self.gate:
            best = self.index.execute(f"SELECT {_COLUMNS} FROM entries WHERE function=? {_BEST}", (chain[0],)).fetchone()  # noqa: S608
            entry = Entry(*best)
        elif view is self.near:
            entry = entries[0]
        else:
            entry = next(entry for entry in entries
                         if entry.arrival != PASSED_ON and (entry.source in LOCAL) == (view is self.local))
        steps = [self.step(chain[0])]
        steps += [self.step(target, view.step(before, target)) for before, target in zip(chain, chain[1:])]
        return Route(entry, tuple(steps))

    def step(self, function: int, call: Mapping[str, Any] | None = None) -> Step:
        found = self.gate.function(function)
        place = (function, found["name"], found["path"], found["start_line"])
        if call is None:
            return Step(*place)
        how = HOW.get(call["edge"])
        return Step(*place, how or _WORDS.get(call["edge"], str(call["edge"]).replace("_", " ")),
                    bool(call["certain"]) and (how is None or how in ESTABLISHED), call["call_path"] or "", call["call_line"] or 0)

    def reaches(self, functions: Iterable[int], limit: int = WALK) -> Walk:
        """What the input in these functions leads to, the nearest first: what they call, who gets the input back from them,
        and so on. At the same distance a fully established way comes first."""
        level = [(number, True) for number in sorted(set(functions))]
        seen = {number for number, _sure in level}
        found: list[Reached] = []
        hops = unnamed = 0
        while level:
            hops += 1
            following: dict[int, tuple[int, bool, dict[str, Any]]] = {}
            for source, sure in level:
                unnamed += self.program.store.execute("SELECT count(*) FROM unresolved WHERE function=?", (source,)).fetchone()[0]
                for target, call in self._leads_to(source):
                    if target in seen:
                        continue
                    way = sure and self.step(target, call).established
                    if target not in following or way and not following[target][1]:
                        following[target] = source, way, call
            ordered = sorted(following.items(), key=lambda item: (not item[1][1], item[0]))
            for target, (source, way, call) in ordered:
                if len(found) == limit:
                    return Walk(tuple(found), True, unnamed)
                found.append(Reached(hops, self.step(target, call), source, way))
            seen.update(following)
            level = [(target, way) for target, (_source, way, _call) in ordered]
        return Walk(tuple(found), False, unnamed)

    def _leads_to(self, source: int) -> Iterator[tuple[int, dict[str, Any]]]:
        """Each function that a recorded edge leads to, with its strongest edge."""
        program = self.program
        row = program.store.execute("SELECT certain,targets,kinds,sites FROM calls WHERE source=?", (source,)).fetchone()
        done = set()
        if row is not None:
            certain, targets, kinds, sites = row
            for at, target in enumerate(numbers(targets)):
                if target not in done:
                    done.add(target)
                    file, line, _via = struct.unpack_from("<III", sites, 12 * at)
                    yield target, {"edge": KINDS[kinds[at]], "certain": at < certain,
                                   "call_path": program.text("files", "path", file), "call_line": line}
        for number, file, line in program.store.execute(
                "SELECT target_set,file,line FROM set_calls WHERE function=? ORDER BY rowid", (source,)).fetchall():
            for target in sorted(program.target_set(number)):
                if target not in done:
                    done.add(target)
                    yield target, {"edge": "binary_call", "certain": False,
                                   "call_path": program.text("files", "path", file), "call_line": line}


#: Edges that aren't calls.
_WORDS = {"input_returned": "input handed back to the caller", "input_returned_possible": "input may be handed back to the caller",
          "input_returned_assumed": "assumed: input may be handed back to the caller", "call_by_name": "call by name only"}


def rank(entry: Entry) -> tuple[Any, ...]:
    return (ARRIVALS.index(entry.arrival), (*SOURCES, "").index(entry.source), entry.path, entry.line, entry.function, entry.detail)


def _plain(name: str) -> str:
    """A qualified name without template arguments and parameters."""
    return _PARAMETERS.sub("", without_arguments(name)).strip()


def main(arguments: Sequence[str]) -> int:
    """``python -m appsec_review.reachability.input_routes STORE OUTPUT``: prints the ``meta`` as JSON."""
    store, output = map(Path, arguments)
    print(json.dumps(build(store, output), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
