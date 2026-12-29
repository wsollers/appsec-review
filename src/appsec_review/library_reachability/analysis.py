"""Reverse call paths of one vulnerable function: in the binaries, in the source, and both compared."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
from pathlib import Path
import time

from .callgraph import INFERRED, INLINE
from .ends import DECLARED, Entry, attacker_input, is_remote
from .images import ImageError, debug_text, open_image
from .linkage import COMPLETE_SYMBOLS
from .names import qualified, same_function, short
from .packed import CODES, ROOTS
from .reverse import BEST_FIRST, UNSURE, Node, Program, Reverse, Walk, grade, walk
from .source_graph import SourceProgram

_OTHER_NAMES = 5
_LOOKED_AT = 200  # first callers whose way is graded, best first; only a caller with a possible way comes after them
FOUND, INLINED, MAYBE_INLINED, ABSENT, UNKNOWN = "found", "inlined", "maybe_inlined", "absent", "unknown"


@dataclass(slots=True)
class Context:
    """Everything a worker process needs; small enough to send to it."""
    graphs: dict[str, str]
    file_names: dict[str, list[str]]
    binary_paths: dict[str, str]
    source: str | None
    library_names: dict[str, str]
    roots: dict[str, str]
    entries: list[Entry] = field(default_factory=list)
    max_paths: int = 5
    modules: dict[str, frozenset[int]] = field(default_factory=dict)
    library_files: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class Task:
    """One set of functions of one library copy in one binary. CVEs about the same functions share it.

    ``exact``: the name comes from the code of a fix, so only this function of this library counts, never one of the same name.
    """
    binary: str
    library: str
    root: str
    functions: tuple[str, ...]
    linkage: str = ""
    provider: str = ""
    modules: tuple[int, ...] = ()
    other_copies: tuple[int, ...] = ()
    spelling: str = ""
    exact: bool = False


def _spellings(name: str, task: Task) -> list[str]:
    """The name as the library writes it, and as this binary does."""
    return sorted({name, "::" not in name and task.spelling.format(name) or name})


class _BinaryView:
    """The parts of the walk that differ between binaries and source."""

    def __init__(self, program: Program, context: Context):
        self.program, self.context = program, context
        self.short = lru_cache(maxsize=65536)(self._short)
        self._modules = [context.modules.get(name, frozenset()) for name in program.ids]
        self._whole = [name in context.library_files for name in program.ids]

    def data(self, node: Node) -> bool:
        return node[1] < 0

    def _short(self, node: Node) -> str:
        return short(self.program.name(node))

    def library(self, node: Node) -> bool:
        number, address = node
        if self._whole[number]:  # one public function of a library's file that calls another isn't product code
            return True
        if self._modules[number]:
            row = self.program.graphs[number].store.execute("SELECT module FROM function WHERE rva=?", (address,)).fetchone()
            if row is not None and row[0] in self._modules[number]:
                return True
        name = self.short(node)
        # Product classes also have members called "read" or "decode", so only a plain C name counts here.
        return name in self.context.library_names and qualified(self.program.name(node)) == name

    def describe(self, node: Node) -> dict:
        graph = self.program.graphs[node[0]]
        name = qualified(graph.name_of(node[1]))
        others = [item for item in graph.shared_names(node[1]) if item != name]
        return {"binary": self.program.ids[node[0]], "function": name, "rva": abs(node[1]),
                **({"other_functions_at_address": others[:_OTHER_NAMES], "other_function_count": len(others)} if others else {})}

    def _of_library(self, task: Task, name: str, full: str, module: int | None, whole: bool) -> int:
        """0 if the function is in the library's own modules, 1 if it has exactly this name, 2 for any other class member."""
        if module is not None and module in task.modules and (not task.exact or same_function(full, name)):
            return 0
        if module is not None and module in task.other_copies:
            return 2
        if task.exact:
            if module is None and task.modules or not same_function(full, name):
                return 2
            return 1 if whole or self.context.library_names.get(short(name)) == task.library else 2
        return 1 if qualified(full) == name else 2

    def closest(self, number: int, name: str, task: Task) -> list[int]:
        """Addresses of ``name`` with the best match. A binary that says which modules are the library needs no guess."""
        store = self.program.graphs[number].store
        ranks: dict[int, int] = {}
        for written in _spellings(name, task):
            for rva, full in self.program.graphs[number].names_like(short(written)):
                row = store.execute("SELECT module FROM function WHERE rva=?", (rva,)).fetchone()
                ranks[rva] = min(self._of_library(task, written, full, row[0] if row else None, self._whole[number]), ranks.get(rva, 2))
        best = min(ranks.values(), default=0)
        return [rva for rva, rank in ranks.items() if rank == best] if best < 2 or not task.modules and not task.exact else []

    def inline_hosts(self, number: int, name: str, task: Task) -> list[int]:
        return sorted({host for written in _spellings(name, task) for host, full, module in self.program.graphs[number].inline_hosts(short(written))
                       if not (task.modules or task.exact) or self._in_host(task, written, full, module, self._whole[number])})

    def _in_host(self, task: Task, name: str, full: str, module: int | None, whole: bool) -> bool:
        """An exact function of a header is inlined into product modules too, so there the name has to do."""
        if task.exact:
            return same_function(full, name) and (whole or module in task.modules or "::" in name
                                                  or self.context.library_names.get(short(name)) == task.library)
        return self._of_library(task, name, full, module, whole) < 2

    def nodes(self, name: str) -> Iterable[Node]:
        wanted = qualified(name)
        for number, graph in enumerate(self.program.graphs):
            for address in graph.functions_named(short(name)):
                full = qualified(graph.name_of(address))
                if "::" not in wanted or "::" not in full or full == wanted or full.endswith("::" + wanted) or wanted.endswith("::" + full):
                    yield number, address


class _SourceView:
    def __init__(self, program: SourceProgram, context: Context):
        self.program = program
        self._row = lru_cache(maxsize=65536)(self._read)
        self.roots = tuple(context.roots)

    def _read(self, node: Node) -> dict:
        return self.program.describe(node[1])

    def data(self, node: Node) -> bool:
        return self._row(node)["kind"] != "function"

    def short(self, node: Node) -> str:
        return self._row(node)["name"]

    def library(self, node: Node) -> bool:
        path = self._row(node)["path"]
        return any(path == root or path.startswith(root + "/") for root in self.roots)

    def describe(self, node: Node) -> dict:
        row = self._row(node)
        return {"function": row["qualified"], "path": row["path"], "line": row["line"]}


class Analyzer:
    """Open graphs of one process."""

    def __init__(self, context: Context):
        self.context = context
        self._in_source = lru_cache(maxsize=65536)(self._edge_in_source)
        self._in_binary = lru_cache(maxsize=65536)(self._edge_in_binary)
        self.binary = Program({key: Path(path) for key, path in context.graphs.items()}, context.file_names)
        self.binary_view = _BinaryView(self.binary, context)
        self.source = SourceProgram(Path(context.source)) if context.source else None
        self.source_view = _SourceView(self.source, context) if self.source else None
        self.binary_lists = Reverse([graph.path for graph in self.binary.graphs], self.binary.imported())
        self.source_lists = Reverse([Path(context.source)]) if context.source else None
        self._debug_names: dict[str, bytes] = {}
        self._entries()

    def close(self) -> None:
        self.binary.close()
        if self.source is not None:
            self.source.close()
        for lists in (self.binary_lists, self.source_lists):
            if lists is not None:
                lists.close()

    def _entries(self) -> None:
        self.source_entries: dict[Node, set[str]] = {}
        self.binary_entries: dict[Node, set[str]] = {}
        for entry in self.context.entries:
            if entry.binary:
                if (graph := self.binary.index.get(entry.binary)) is not None:
                    self.binary_entries.setdefault((graph, entry.rva), set()).add(entry.tag)
                continue
            name = entry.name
            if self.source is not None:
                number = self.source.at(entry.path, entry.line)
                if number is not None:
                    self.source_entries.setdefault((0, number), set()).add(entry.tag)
                    name = self.source.describe(number)["qualified"]
            if name and not entry.tag.startswith(DECLARED):  # a listed function has its own entries for the binaries
                for node in self.binary_view.nodes(name):
                    self.binary_entries.setdefault(node, set()).add(entry.tag)
        self.source_entry_callers = self._callers(self.source, self.source_entries)
        self.binary_entry_callers = self._callers(self.binary, self.binary_entries)

    @staticmethod
    def _callers(program: Program | SourceProgram | None, entries: Mapping[Node, set[str]]) -> dict[Node, set[str]]:
        found: dict[Node, set[str]] = {}
        remote = [node for node, tags in entries.items() if is_remote(tags)]
        if program is not None:
            for callee, caller, _kind in program.callers(remote):
                found.setdefault(caller, set()).add(program.name(callee))
        return found

    # --- where the function is ------------------------------------------------------------------------

    def _definitions(self, task: Task, name: str) -> list[int]:
        if self.source is None:
            return []
        rows = [(number, self.source.describe(number)) for number in self.source.named(short(name))]
        return [number for number, row in rows if self._below(task.root, row["path"]) and (not task.exact or same_function(row["qualified"], name))]

    @staticmethod
    def _below(root: str, path: str) -> bool:
        return not root or path == root or path.startswith(root + "/")

    def _in_debug_names(self, binary: str, name: str) -> bool:
        if binary not in self._debug_names:
            self._debug_names[binary] = b""
            try:
                with closing(open_image(Path(self.context.binary_paths[binary]))) as image:
                    self._debug_names[binary] = b"\0".join(debug_text(image, ".debug_str"))
            except (ImageError, OSError):
                pass
        return b"\0" + name.encode() + b"\0" in self._debug_names[binary]

    def locate(self, task: Task) -> tuple[list[tuple[Node, str]], dict[str, str]]:
        """Start nodes in the binary, and per function where it is."""
        number = self.binary.index.get(task.binary)
        if number is None:
            return [], {name: UNKNOWN for name in task.functions}
        graph = self.binary.graphs[number]
        seeds: list[tuple[Node, str]] = []
        where: dict[str, str] = {}
        for name in task.functions:
            addresses = self.binary_view.closest(number, name, task)
            seeds += (((number, item), "direct") for item in addresses)
            hosts = self.binary_view.inline_hosts(number, name, task)
            seeds += (((number, item), INLINE) for item in hosts)
            if addresses:
                where[name] = FOUND
                continue
            if hosts:
                where[name] = INLINED
                continue
            if task.provider:
                sources = graph.store.execute("SELECT DISTINCT src FROM import WHERE symbol=? AND src IS NOT NULL", (name,)).fetchall()
                seeds += (((number, row[0]), "import") for row in sources)
                where[name] = FOUND if sources else UNKNOWN
                continue
            where[name], more = self._inlined(task, name, number)
            seeds += more
        return seeds, where

    def _inlined(self, task: Task, name: str, number: int) -> tuple[str, list[tuple[Node, str]]]:
        """The symbol isn't there. It may live on inside its callers: find those that are in the binary."""
        graph = self.binary.graphs[number]
        symbols = graph.meta["symbols"]
        definitions = self._definitions(task, name)
        if not definitions or symbols not in COMPLETE_SYMBOLS:
            return UNKNOWN, []
        if symbols == "pdb":
            return ABSENT if graph.lists_static(task.modules) else UNKNOWN, []
        certain = bool(graph.meta["debug_names"]) and self._in_debug_names(task.binary, short(name))
        hosts: list[int] = []
        seen = set(definitions)
        frontier = list(definitions)
        while frontier:
            following = []
            for _callee, caller, _kind in self.source.callers([(0, item) for item in frontier]):
                if caller[1] in seen:
                    continue
                seen.add(caller[1])
                row = self.source.describe(caller[1])
                if row["kind"] != "function":
                    continue
                addresses = (self.binary_view.closest(number, row["qualified"], task) if task.exact and self._below(task.root, row["path"])
                             else graph.functions_named(row["name"]))
                if addresses:
                    hosts += addresses
                else:
                    following.append(caller[1])
            frontier = following
        if not hosts:
            return (UNKNOWN if certain else ABSENT), []
        return (INLINED if certain else MAYBE_INLINED), [((number, item), INLINE if certain else INFERRED) for item in sorted(set(hosts))]

    # --- walk and paths ---------------------------------------------------------------------------------

    def run(self, task: Task) -> dict:
        started = time.monotonic()
        seeds, where = self.locate(task)
        result: dict = {"where": where, "binary": None, "source": None}
        if seeds:
            result["binary"] = self._trace(self.binary_lists, self.binary_view, seeds, self.binary_entries, self.binary_entry_callers)
        if self.source is not None:
            starts = [((0, number), "name") for name in task.functions for number in self._definitions(task, name)]
            if starts:
                result["source"] = self._trace(self.source_lists, self.source_view, starts, self.source_entries, self.source_entry_callers)
        if result["binary"] and result["source"]:
            self._join(result["binary"], result["source"])
        for side in (result["binary"], result["source"]):
            if side is not None:
                side.pop("callers")
        result["milliseconds"] = int((time.monotonic() - started) * 1000)
        return result

    def _trace(self, lists: Reverse, view: _BinaryView | _SourceView, seeds: Sequence[tuple[Node, str]],
               entries: Mapping[Node, set[str]], entry_callers: Mapping[Node, set[str]]) -> dict:
        found = certain = walk(lists, seeds)
        answer = attacker_input(entries, entry_callers, found, lambda node: view.describe(node)["function"],
                                lambda node: self._grade(certain, lists.number(node)) not in UNSURE)
        inside, first = self._borders(found, view)
        shared = found.skipped and not first
        if shared:
            found = walk(lists, seeds, folded=True)
            inside, first = self._borders(found, view)
        weak, data = found.weak, lists.data

        def nearest(number: int) -> tuple[int, int]:
            return weak[number], number

        first.sort(key=nearest)
        best = len(BEST_FIRST)
        for number in first[:_LOOKED_AT]:
            best = min(best, BEST_FIRST.index(self._grade(found, number)))
            if not best:
                break
        inputs = [lists.number(node) for node in answer.nodes]
        ends = [number for number in found.ends if not inside[number] and not data[number]]
        roots = sorted((number for number in lists.starts if found.kind[number] and not inside[number]), key=nearest)
        targets: dict[int, str] = {}
        for numbers, kind in ((sorted(inputs, key=lambda number: weak[number]), "input"), (roots, "program_start"),
                              (ends, "no_known_caller"), (first, "first_caller")):
            for number in numbers:
                targets.setdefault(number, kind)
            if len(targets) > 2000:
                break
        total = len({*inputs, *roots, *ends}) or len(first)
        limit = self.context.max_paths
        nodes = [lists.node(number) for number in first]
        return {"functions_walked": len(found.order) - sum(map(data.__getitem__, found.order)), "edges": dict(sorted(found.edges.items())),
                "first_callers": [{**view.describe(node), "uncertain_steps": weak[number]}
                                  for node, number in zip(nodes[:10], first, strict=False)],
                "first_caller_count": len(first), "shared_address_only": bool(shared and first), "callers": sorted({view.short(node) for node in nodes}),
                "best_edge": BEST_FIRST[best] if first else None, "possible_callers": self._possible_callers(found) if not first else None,
                "program_starts": len(roots), "ends_without_caller": len(ends),
                "reached_in": self._reached_in(found, inside) if lists is self.binary_lists else {},
                "input": {"verdict": answer.verdict, "reason": answer.reason, "entries": answer.entries[:10], "entry_count": len(answer.entries),
                          "returned_to": answer.returned_to[:10], "local_entries": answer.local[:10], "possible_entries": answer.possible[:10]},
                "paths": [self._path(view, found, number, kind) for number, kind in islice(targets.items(), limit)],
                "paths_found": total, "paths_not_written": max(0, total - limit)}

    def _possible_callers(self, found: Walk) -> dict:
        """Where a call could still come from if nobody was found: by name from outside, or through a table that no followed code loads."""
        lists = found.lists
        result: dict[str, list] = {"exported": [], "tables": []}
        if lists is not self.binary_lists:
            return result
        by_graph: dict[int, list[int]] = {}
        for number in found.order:
            if not lists.data[number]:
                graph, address = lists.node(number)
                by_graph.setdefault(graph, []).append(address)
        for graph, addresses in sorted(by_graph.items()):
            result["exported"] += sorted(symbol for _rva, symbol in self.binary.graphs[graph].exports_of(addresses))
        result["tables"] = [self.binary_view.describe(lists.node(number)) for number in found.ends if lists.data[number]]
        return {**{name: rows[:10] for name, rows in result.items()}, "exported_count": len(result["exported"]), "table_count": len(result["tables"])}

    @staticmethod
    def _grade(found: Walk, start: int) -> str:
        return grade(_kinds(found.path(start)))

    @staticmethod
    def _borders(found: Walk, view: _BinaryView | _SourceView) -> tuple[bytearray, list[int]]:
        """Which nodes belong to the library, and the first functions outside of it."""
        lists = found.lists
        apart = {CODES[kind] for kind in (INLINE, INFERRED, "import")}
        inside = bytearray(lists.size)
        first: list[int] = []
        for number in found.order:
            following = found.via[number]
            if following >= 0 and not inside[following]:
                continue
            if lists.data[number] or view.library(lists.node(number)) or following < 0 and found.kind[number] not in apart:
                inside[number] = 1
            else:
                first.append(number)
        return inside, first

    def _reached_in(self, found: Walk, inside: bytearray) -> dict[str, int]:
        """Functions outside the library per binary."""
        reached = {}
        for name, graph, base in zip(self.binary.ids, found.lists.graphs, found.lists.bases, strict=False):
            start, end = base + graph.first_address, base + graph.size
            count = end - start - found.kind.count(0, start, end) - inside.count(1, start, end)
            if count:
                reached[name] = count
        return reached

    @staticmethod
    def _path(view: _BinaryView | _SourceView, found: Walk, start: int, kind: str) -> dict:
        items = found.path(start)
        steps = []
        for node, edge in items:
            steps.append({**view.describe(node), "to_next": edge, "library": view.library(node) if not view.data(node) else None,
                          **({"table": True} if view.data(node) else {})})
        steps[-1]["to_next"] = {INLINE: "contains the vulnerable function", INFERRED: "may contain the vulnerable function",
                                "import": "imports the vulnerable function"}.get(items[-1][1])
        return {"starts_at": kind, "weakest_edge": grade(_kinds(items)), "steps": steps}

    # --- comparison ---------------------------------------------------------------------------------------

    def _join(self, binary: dict, source: dict) -> None:
        for side, other in ((binary, self._in_source), (source, self._in_binary)):
            only = "binary_only" if side is binary else "source_only"
            for path in side["paths"]:
                functions = [step for step in path["steps"] if not step.get("table")]
                marks = []
                for caller, callee in zip(functions, functions[1:], strict=False):
                    caller["seen_in"] = "both" if other(short(caller["function"]), short(callee["function"])) else only
                    marks.append(caller["seen_in"])
                path["agreement"] = "both" if all(mark == "both" for mark in marks) else only if "both" not in marks else "partly"
        left, right = set(binary["callers"]), set(source["callers"])
        binary["callers_compared"] = {"both": len(left & right), "binary_only": len(left - right), "source_only": len(right - left)}

    def _edge_in_source(self, caller: str, callee: str) -> bool:
        base = "SELECT 1 FROM definition b JOIN edge e ON e.dst=b.id "
        store = self.source.store
        return store.execute(base + "JOIN definition a ON a.id=e.src WHERE b.name=? AND a.name=? LIMIT 1", (callee, caller)).fetchone() is not None \
            or store.execute(base + "JOIN definition t ON t.id=e.src AND t.kind='table' JOIN edge f ON f.dst=t.id "
                             "JOIN definition a ON a.id=f.src WHERE b.name=? AND a.name=? LIMIT 1", (callee, caller)).fetchone() is not None

    def _edge_in_binary(self, caller: str, callee: str) -> bool:
        for graph in self.binary.graphs:
            sources = set(graph.functions_named(caller))
            if not sources:
                continue
            targets = [*graph.functions_named(callee)]
            seen = {source for _target, source, _kind in graph.callers(targets)}
            seen |= {source for _target, source, _kind in graph.callers([item for item in seen if item < 0])}
            seen |= {row[0] for row in graph.store.execute("SELECT DISTINCT src FROM import WHERE symbol=?", (callee,))}
            if sources & seen or sources & {row[0] for row in graph.inline_hosts(callee)}:
                return True
        return False


def _kinds(items: Sequence[tuple[Node, str]]) -> list[str]:
    """The kinds that a path rests on. How the vulnerable function was found at its end counts if that isn't its own symbol."""
    last = items[-1][1]
    return [*(edge for _node, edge in items[:-1]), *([last] if last in (INLINE, INFERRED, "import") else [])]


_ANALYZER: Analyzer | None = None


def start_worker(context: Context) -> None:
    global _ANALYZER
    _ANALYZER = Analyzer(context)


def run_task(task: Task) -> dict:
    assert _ANALYZER is not None
    return _ANALYZER.run(task)
