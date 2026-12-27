"""The caller lists of one graph as plain arrays in a file that every worker maps.

Reading a whole reverse closure row by row from SQLite is slow, and most vulnerable functions of a binary lead to the
same large closure. The arrays hold the same rows in the same order. All workers share one copy in the page cache.
"""
from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from contextlib import closing
import hashlib
from itertools import accumulate
import mmap
import os
from pathlib import Path
import re
import sqlite3
import sys

from .names import short

ROOTS = frozenset("""main wmain WinMain wWinMain DllMain _start mainCRTStartup wmainCRTStartup WinMainCRTStartup wWinMainCRTStartup
_DllMainCRTStartup GuardedMain""".split())
_MAY_BE_ROOT = re.compile("|".join(sorted(ROOTS)))
KINDS = ("", "direct", "import", "inline", "name", "code_graph", "table", "inferred", "ambiguous", "folded")  # 0 is "not reached"
CODES = {kind: code for code, kind in enumerate(KINDS) if kind}
LAST_STRONG = CODES["code_graph"]
_VERSION = hashlib.sha256("\0".join(("callers/1", sys.byteorder, *KINDS, *sorted(ROOTS))).encode()).hexdigest()[:12]
_HEADER = 4  # nodes, strong edges, weak edges, program starts
_NODES = {
    True: ("SELECT id FROM definition",),
    False: ("SELECT rva FROM function", "SELECT -rva FROM data", "SELECT rva FROM name", "SELECT host FROM inline_name",
            "SELECT src FROM import WHERE src IS NOT NULL", "SELECT rva FROM export"),
}


def packed_path(graph: Path) -> Path:
    return graph.with_name(f"{graph.stem}.callers-{_VERSION}")


def _length(nodes: int, strong: int, weak: int, starts: int) -> int:
    return 8 * _HEADER + 17 * nodes + 8 + 5 * (strong + weak) + 4 * starts


def _is_whole(path: Path) -> bool:
    header = array("Q")
    try:
        with path.open("rb") as stream:
            header.fromfile(stream, _HEADER)
        return path.stat().st_size == _length(*header)
    except (OSError, EOFError, ValueError):
        return False


def pack(graph: Path) -> int:
    """Write the arrays of ``graph`` next to it unless they are there. Returns the size of the file."""
    destination = packed_path(graph)
    if _is_whole(destination):
        return destination.stat().st_size
    with closing(sqlite3.connect(f"file:{graph}?mode=ro&immutable=1", uri=True)) as store:
        source = store.execute("SELECT 1 FROM sqlite_master WHERE name='definition'").fetchone() is not None
        found: set[int] = set()
        for query in ("SELECT DISTINCT dst FROM edge", "SELECT src FROM edge", *_NODES[source]):
            found.update(row[0] for row in store.execute(query))
        nodes = array("q", sorted(found))
        del found
        local = {node: number for number, node in enumerate(nodes)}
        if source:
            data = bytearray(b"\1") * len(nodes)
            for (node,) in store.execute("SELECT id FROM definition WHERE kind='function'"):
                data[local[node]] = 0
            named = store.execute("SELECT id,name FROM definition WHERE kind='function'")
            starts = array("I", sorted(local[node] for node, name in named if name in ROOTS))
        else:
            data = bytearray(node < 0 for node in nodes)
            named = store.execute("SELECT rva,name FROM function")
            starts = array("I", sorted(local[node] for node, name in named if _MAY_BE_ROOT.search(name) and short(name) in ROOTS))
        counts = array("I", bytes(4 * len(nodes))), array("I", bytes(4 * len(nodes)))
        callers = array("I"), array("I")
        kinds = bytearray(), bytearray()
        for target, caller, kind in store.execute("SELECT dst,src,kind FROM edge ORDER BY dst,src,kind"):
            code = CODES[kind]
            weak = code > LAST_STRONG
            counts[weak][local[target]] += 1
            callers[weak].append(local[caller])
            kinds[weak].append(code)
    partial = destination.with_name(f".{destination.name}.{os.getpid()}.partial")
    with partial.open("wb") as stream:
        array("Q", (len(nodes), len(callers[0]), len(callers[1]), len(starts))).tofile(stream)
        nodes.tofile(stream)
        for count in counts:
            array("I", accumulate(count, initial=0)).tofile(stream)
        for part in (*callers, starts):
            part.tofile(stream)
        for part in (data, *kinds):
            stream.write(part)
    os.replace(partial, destination)
    return destination.stat().st_size


class Callers:
    """The mapped arrays of one graph. Nodes are numbered in the order of their address or definition id."""

    def __init__(self, graph: Path):
        pack(graph)
        path = packed_path(graph)
        with path.open("rb") as stream:
            self._map = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
        self._views = [memoryview(self._map)]
        self._at = 0
        nodes, strong, weak, starts = self._part("Q", _HEADER)
        self.size = nodes
        self.nodes = self._part("q", nodes)
        offsets = self._part("I", nodes + 1), self._part("I", nodes + 1)
        callers = self._part("I", strong), self._part("I", weak)
        self.starts = self._part("I", starts)
        self.data = self._part("B", nodes)
        kinds = self._part("B", strong), self._part("B", weak)
        self.strong, self.weak = zip(offsets, callers, kinds, strict=True)
        self.first_address = bisect_right(self.nodes, 0)

    def _part(self, kind: str, count: int) -> memoryview:
        end = self._at + count * array(kind).itemsize
        raw = self._views[0][self._at:end]
        view = raw.cast(kind)
        self._views += (raw, view)
        self._at = end
        return view

    def number(self, node: int) -> int | None:
        at = bisect_left(self.nodes, node)
        return at if at < self.size and self.nodes[at] == node else None

    def close(self) -> None:
        for view in reversed(self._views):
            view.release()
        self._views = []
        self._map.close()
