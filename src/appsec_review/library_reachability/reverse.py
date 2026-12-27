"""Walk back from a function to everything that can call it, across binaries.

There is no depth limit. Every function is visited once, on the way with the fewest uncertain steps, so the walk
ends when the whole reverse closure is known. Only the number of paths written out is limited, and what isn't
written is counted.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
import json
from pathlib import Path
import sqlite3

from .callgraph import DIRECT, IMPORT, INLINE, Graph

STRONG = frozenset((DIRECT, IMPORT, INLINE))
Node = tuple[int, int]  # index of the binary, function address (negative: data object)


@dataclass(slots=True)
class Walk:
    """Reverse closure. ``step`` maps a node to the callee it was reached from and the kind of that edge."""
    step: dict[Node, tuple[Node | None, str]] = field(default_factory=dict)
    weak: dict[Node, int] = field(default_factory=dict)
    ends: list[Node] = field(default_factory=list)
    edges: Counter = field(default_factory=Counter)

    def path(self, node: Node) -> list[tuple[Node, str]]:
        """From ``node`` down to the vulnerable function; each item carries the kind of the edge to the next one."""
        found = []
        at: Node | None = node
        while at is not None:
            following, kind = self.step[at]
            found.append((at, kind))
            at = following
        return found


class Program:
    """The graphs of all analysed binaries and the imports that join them."""

    def __init__(self, graphs: Mapping[str, Path], names: Mapping[str, Iterable[str]]):
        self.ids = sorted(graphs)
        self.graphs = [Graph(graphs[item]) for item in self.ids]
        self.index = {item: number for number, item in enumerate(self.ids)}
        self.file_names = [sorted({name.lower() for name in names[item]} | {str(graph.meta["soname"]).lower()} - {""})
                           for item, graph in zip(self.ids, self.graphs, strict=True)]
        self.unresolved_imports = 0
        self._importers: dict[tuple[int, str], list[tuple[int, int, str]]] = {}
        self._join()

    def close(self) -> None:
        for graph in self.graphs:
            graph.close()

    def _join(self) -> None:
        by_name: dict[str, int] = {}
        for number, names in enumerate(self.file_names):
            for name in names:
                by_name.setdefault(name, number)
        exports = [graph.store for graph in self.graphs]

        def exported(number: int, symbol: str) -> bool:
            return exports[number].execute("SELECT 1 FROM export WHERE symbol=?", (symbol,)).fetchone() is not None

        for number, graph in enumerate(self.graphs):
            needed = [by_name[name.lower()] for name in graph.meta["needed"] if name.lower() in by_name]
            chosen: dict[tuple[str, str], int | None] = {}
            for library, symbol, source, kind in graph.store.execute(
                    "SELECT library,symbol,src,kind FROM import WHERE src IS NOT NULL"):
                key = library, symbol
                if key not in chosen:
                    if library:
                        candidates = [by_name[library]] if library in by_name else []
                    else:
                        candidates = needed
                    chosen[key] = next((item for item in candidates if exported(item, symbol)), None)
                    self.unresolved_imports += bool(candidates) and chosen[key] is None
                target = chosen[key]
                if target is not None:
                    self._importers.setdefault((target, symbol), []).append((number, source, kind))

    def importers(self, number: int, symbol: str) -> list[tuple[int, int, str]]:
        return self._importers.get((number, symbol), [])

    def callers(self, nodes: Iterable[Node]) -> Iterable[tuple[Node, Node, str]]:
        """(callee, caller, kind) for every caller of ``nodes``."""
        grouped: dict[int, list[int]] = {}
        for number, address in nodes:
            grouped.setdefault(number, []).append(address)
        for number, addresses in sorted(grouped.items()):
            graph = self.graphs[number]
            for target, source, kind in graph.callers(addresses):
                yield (number, target), (number, source), kind
            for address, symbol in graph.exports_of([item for item in addresses if item > 0]):
                for other, source, kind in self.importers(number, symbol):
                    yield (number, address), (other, source), kind

    def name(self, node: Node) -> str:
        return self.graphs[node[0]].name_of(node[1])


def walk(program: Program, seeds: Iterable[tuple[Node, str]], *, progress: Callable[[int], None] | None = None) -> Walk:
    """Everything that can reach ``seeds``. A seed's kind is ``inline`` if the function was inlined into it."""
    result = Walk()
    level = 0
    frontier: list[Node] = []
    for node, kind in seeds:
        if node not in result.step:
            result.step[node] = None, kind
            result.weak[node] = 0
            frontier.append(node)
    later: deque[tuple[Node, Node, str]] = deque()
    called: set[Node] = set()
    while frontier:
        while frontier:
            following: list[Node] = []
            for callee, caller, kind in program.callers(frontier):
                called.add(callee)
                result.edges[kind] += 1
                if caller in result.step:
                    continue
                if kind in STRONG:
                    result.step[caller] = callee, kind
                    result.weak[caller] = level
                    following.append(caller)
                else:
                    later.append((callee, caller, kind))
            frontier = following
            if progress is not None:
                progress(len(result.step))
        level += 1
        for callee, caller, kind in later:
            if caller not in result.step:
                result.step[caller] = callee, kind
                result.weak[caller] = level
                frontier.append(caller)
        later.clear()
    result.ends = sorted((node for node in result.step if node not in called), key=lambda item: (result.weak[item], item))
    return result


def grade(kinds: Iterable[str]) -> str:
    """A path is as good as its weakest edge."""
    found = set(kinds)
    for kind in ("inferred", "table", "import"):
        if kind in found:
            return kind
    return "direct"


def save(result: Walk, path: Path) -> None:
    """Keep a finished walk, so a restarted analysis doesn't repeat it."""
    partial = path.with_suffix(".partial")
    partial.unlink(missing_ok=True)
    store = sqlite3.connect(partial)
    store.execute("CREATE TABLE step(binary INTEGER, node INTEGER, next_binary INTEGER, next_node INTEGER, kind TEXT, weak INTEGER)")
    store.execute("CREATE TABLE meta(key TEXT, value TEXT)")
    store.executemany("INSERT INTO step VALUES(?,?,?,?,?,?)",
                      ((*node, *(following or (None, None)), kind, result.weak[node])
                       for node, (following, kind) in result.step.items()))
    store.executemany("INSERT INTO meta VALUES(?,?)", (("ends", json.dumps(result.ends)), ("edges", json.dumps(result.edges))))
    store.commit()
    store.close()
    partial.replace(path)


def load(path: Path) -> Walk | None:
    if not path.is_file():
        return None
    store = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        result = Walk()
        for binary, node, next_binary, next_node, kind, weak in store.execute("SELECT * FROM step ORDER BY rowid"):
            result.step[(binary, node)] = (None if next_node is None else (next_binary, next_node)), kind
            result.weak[(binary, node)] = weak
        meta = dict(store.execute("SELECT key,value FROM meta"))
        result.ends = [tuple(item) for item in json.loads(meta["ends"])]
        result.edges = Counter(json.loads(meta["edges"]))
        return result
    except (sqlite3.DatabaseError, KeyError):
        return None
    finally:
        store.close()
