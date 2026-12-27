"""Walk back from a function to everything that can call it, across binaries.

There is no depth limit. Every function is visited once, on the way with the fewest uncertain steps, so the walk
ends when the whole reverse closure is known. Only the number of paths written out is limited, and what isn't
written is counted.
"""
from __future__ import annotations

from array import array
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import accumulate, pairwise
from pathlib import Path

from .callgraph import FOLDED, IMPORT, Graph
from .packed import CODES, KINDS, LAST_STRONG, Callers

_WEAKEST_FIRST = (FOLDED, "inferred", "ambiguous", "table", "name", "code_graph", IMPORT)
BEST_FIRST = ("direct", IMPORT, "code_graph", "name", "table", "ambiguous", "inferred", FOLDED)
UNSURE = frozenset(("ambiguous", "inferred", FOLDED))  # a way like this is possible, not shown
_CHUNK = 500  # callees are taken in address order within groups of this size; decides which of equally good paths is shown
Node = tuple[int, int]  # index of the binary, function address (negative: data object)
Imported = tuple[str, int, array, bytes]  # symbol, function that exports it, its importers and their kinds
Edges = tuple[memoryview, memoryview, memoryview]  # where the callers of each node start, the callers, their kinds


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

    def imported(self) -> Iterator[tuple[Node, str, list[tuple[int, int, str]]]]:
        """(exported function, symbol, its importers) for every import that another analysed binary provides."""
        for (number, symbol), importers in self._importers.items():
            row = self.graphs[number].store.execute("SELECT rva FROM export WHERE symbol=?", (symbol,)).fetchone()
            yield (number, row[0]), symbol, importers

    def callers(self, nodes: Iterable[Node]) -> Iterable[tuple[Node, Node, str]]:
        """(callee, caller, kind) for every caller of ``nodes``. For a few nodes; ``walk`` uses the packed lists."""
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


class Reverse:
    """The packed caller lists of several graphs under one numbering, which has the order of the nodes."""

    def __init__(self, graphs: Sequence[Path], imported: Iterable[tuple[Node, str, list[tuple[int, int, str]]]] = ()):
        self.graphs = [Callers(path) for path in graphs]
        self.bases = list(accumulate((graph.size for graph in self.graphs), initial=0))
        self.size = self.bases[-1]
        self.data = b"".join(graph.data for graph in self.graphs)
        self.starts = [base + item for base, graph in zip(self.bases, self.graphs, strict=False) for item in graph.starts]
        self.imported: list[dict[int, list[Imported]]] = [{} for _ in self.graphs]
        for (graph, address), symbol, importers in imported:
            callee = self.graphs[graph].number(address)
            if callee is not None and address > 0:
                self.imported[graph].setdefault(callee, []).append((
                    symbol, callee, array("i", (self.number((other, source)) for other, source, _kind in importers)),
                    bytes(CODES[kind] for _other, _source, kind in importers)))

    def close(self) -> None:
        for graph in self.graphs:
            graph.close()

    def number(self, node: Node) -> int | None:
        found = self.graphs[node[0]].number(node[1])
        return None if found is None else self.bases[node[0]] + found

    def node(self, number: int) -> Node:
        graph = bisect_right(self.bases, number) - 1
        return graph, self.graphs[graph].nodes[number - self.bases[graph]]


@dataclass(slots=True)
class Walk:
    """Reverse closure by node number. ``kind`` is 0 for what wasn't reached, else the edge to ``via``, the callee."""
    lists: Reverse
    kind: bytearray
    via: array
    weak: array
    order: array = field(default_factory=lambda: array("i"))  # a callee comes before the callers reached from it
    ends: list[int] = field(default_factory=list)
    edges: Counter = field(default_factory=Counter)
    skipped: bool = False  # edges to an address that several functions share were met and not followed

    def __contains__(self, node: Node) -> bool:
        number = self.lists.number(node)
        return number is not None and self.kind[number] != 0

    def path(self, number: int) -> list[tuple[Node, str]]:
        """From a node down to the vulnerable function; each item carries the kind of the edge to the next one."""
        found = []
        while number >= 0:
            found.append((self.lists.node(number), KINDS[self.kind[number]]))
            number = self.via[number]
        return found


def walk(lists: Reverse, seeds: Iterable[tuple[Node, str]], *, folded: bool = False) -> Walk:
    """Everything that can reach ``seeds``. A seed's kind is ``inline`` if the function was inlined into it.

    The linker can put functions with equal code at one address. Whoever calls that address may mean any of them,
    so such calls are only followed with ``folded``.
    """
    result = Walk(lists, bytearray(lists.size), array("i", bytes(4 * lists.size)), array("i", bytes(4 * lists.size)))
    reached, via, weak, order, bases = result.kind, result.via, result.weak, result.order, lists.bases
    seen = [memoryview(reached)[start:end] for start, end in pairwise(bases)]
    counts = [0] * len(KINDS)
    frontier: list[list[int]] = [[] for _ in lists.graphs]
    level = 0
    refused = 0 if folded else CODES[FOLDED]

    def reach(number: int, code: int, callee: int) -> None:
        reached[number], via[number], weak[number] = code, callee, level
        order.append(number)

    for node, kind in seeds:
        number = lists.number(node)
        if number is None:
            raise ValueError(f"start {node} is not in the call graph")
        if not reached[number]:
            reach(number, CODES[kind], -1)
            frontier[node[0]].append(number - bases[node[0]])
    while any(frontier):
        # All certain steps first. What is only reached by an uncertain one waits until none is left.
        waiting: list[tuple[int, list[int], list[Imported]]] = []
        while any(frontier):
            following: list[list[int]] = [[] for _ in lists.graphs]
            for graph, callees in enumerate(frontier):
                base = bases[graph]
                for at in range(0, len(callees), _CHUNK):
                    chunk = sorted(callees[at:at + _CHUNK])
                    waiting.append((graph, chunk, []))
                    for callee, caller, code in _new_callers(lists.graphs[graph].strong, chunk, seen[graph], counts):
                        reach(base + caller, code, base + callee)
                        following[graph].append(caller)
                for imports in _imports(lists, graph, callees):
                    waiting.append((graph, [], imports))
                    for _symbol, callee, importers, codes in imports:
                        _count(counts, codes)
                        for number, code in zip(importers, codes, strict=True):
                            if code <= LAST_STRONG and not reached[number]:
                                reach(number, code, base + callee)
                                other = bisect_right(bases, number) - 1
                                following[other].append(number - bases[other])
            frontier = following
        level += 1
        frontier = [[] for _ in lists.graphs]
        for graph, chunk, imports in waiting:
            base, packed = bases[graph], lists.graphs[graph]
            for callee, caller, code in _new_callers(packed.weak, chunk, seen[graph], counts):
                if code == refused:
                    continue
                reach(base + caller, code, base + callee)
                frontier[graph].append(caller)
            for _symbol, callee, importers, codes in imports:
                for number, code in zip(importers, codes, strict=True):
                    if not reached[number]:
                        reach(number, code, base + callee)
                        other = bisect_right(bases, number) - 1
                        frontier[other].append(number - bases[other])
            certain, uncertain = packed.strong[0], packed.weak[0]
            result.ends += [base + callee for callee in chunk if certain[callee] == certain[callee + 1]
                            and uncertain[callee] == uncertain[callee + 1] and callee not in lists.imported[graph]]
    result.ends.sort(key=lambda number: (weak[number], number))
    result.skipped = bool(refused and counts[refused])
    result.edges.update({KINDS[code]: count for code, count in enumerate(counts) if count})
    return result


def _new_callers(edges: Edges, chunk: list[int], seen: memoryview, counts: list[int]) -> Iterator[tuple[int, int, int]]:
    """(callee, caller, kind) for the callers of ``chunk`` that aren't ``seen``. The user of this marks them."""
    offsets, callers, kinds = edges
    codes = []
    for callee in chunk:
        start, end = offsets[callee], offsets[callee + 1]
        if start == end:
            continue
        codes.append(kinds[start:end])
        for edge, caller in enumerate(callers[start:end], start):
            if not seen[caller]:
                yield callee, caller, kinds[edge]
    _count(counts, b"".join(codes))


def _imports(lists: Reverse, graph: int, callees: list[int]) -> Iterator[list[Imported]]:
    """The imports of ``callees`` by other binaries, by symbol within each group."""
    imported = lists.imported[graph]
    if not imported:
        return
    first = lists.graphs[graph].first_address
    addresses = [callee for callee in callees if callee >= first]
    for at in range(0, len(addresses), _CHUNK):
        rows = [row for callee in addresses[at:at + _CHUNK] if callee in imported for row in imported[callee]]
        if rows:
            yield sorted(rows, key=lambda row: row[0])


def _count(counts: list[int], codes: bytes) -> None:
    for code in range(1, len(counts)):
        counts[code] += codes.count(code)


def grade(kinds: Iterable[str]) -> str:
    """A path is as good as its weakest edge."""
    found = set(kinds)
    for kind in _WEAKEST_FIRST:
        if kind in found:
            return kind
    return "direct"
