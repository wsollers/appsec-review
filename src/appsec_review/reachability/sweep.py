"""One pass over the program that finds, for every function, the best way from a root.

Each function is visited once, on its strongest evidence, and keeps the function it was reached from. The order of
the evidence and the meaning of each order are in docs/architecture/reachability-core.md.
"""
from __future__ import annotations

from array import array
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .store import (ANY, CORE_VERSION, GAPS, INPUT, OWN, POINTER, RETURNED, RETURNED_POSSIBLE, Meter, Program, Progress, numbers,
                    packed, publish, short_name)

NOTHING, DATA, CERTAIN, POSSIBLE, HANDED_BACK, PROGRAM, UNCOVERED, JUDGED, CLOSED = range(9)
ORDERS = ("not_reached", "data", "certain", "possible", "handed_back", "program", "uncovered", "judged", "ruled_out")
HOLDS, GAP = 1, 2   # marks of a judged sweep: may hold input, may have callers that aren't recorded


@dataclass(frozen=True, slots=True)
class Judgments:
    """What a model said about possible steps of one build. Such an answer is never treated as proved."""

    returns: Mapping[str, bool] = field(default_factory=dict)              # function key: does it hand its input on?
    calls: Mapping[tuple[str, str], bool] = field(default_factory=dict)    # caller key, target key: can this call happen?

    @property
    def sha256(self) -> str:
        content = [sorted(self.returns.items()), sorted([*pair, answer] for pair, answer in self.calls.items())]
        return hashlib.sha256(json.dumps(content).encode()).hexdigest()


class Graph:
    """The calls of a program in memory."""

    def __init__(self, program: Program, meter: Meter):
        self.program = program
        self.count = count = program.count
        self.targets = array("I")
        self.begin = array("Q", bytes(8 * (count + 1)))   # first target of each function
        self.middle = array("Q", bytes(8 * count))        # its first possible target
        self.returned: dict[int, int] = {}                # number of input_returned edges, which come first
        self.returned_possible: dict[int, int] = {}       # the same after ``middle``
        self.indirect = bytearray(count)                  # may be the target of a call that isn't resolved
        self.unresolved = bytearray(count)
        self._load_calls(meter)
        store = program.store
        for number, in store.execute("SELECT id FROM functions WHERE is_virtual<>0"):
            self.indirect[number] = 1
        for number, in store.execute("SELECT DISTINCT function FROM unresolved"):
            self.unresolved[number] = 1
        self._load_gaps()

    def _load_calls(self, meter: Meter) -> None:
        begin, middle, targets, indirect = self.begin, self.middle, self.targets, self.indirect
        following = 0
        for row, (source, certain, blob, kinds) in enumerate(self.program.store.execute(
                "SELECT source,certain,targets,kinds FROM calls ORDER BY source"), 1):
            at = len(targets)
            for number in range(following, source + 1):
                begin[number] = middle[number] = at
            following = source + 1
            found = numbers(blob)
            targets.extend(found)
            middle[source] = at + certain
            if kinds[0] == RETURNED:
                self.returned[source] = kinds.count(RETURNED)
            if certain < len(kinds):
                skip = kinds.count(RETURNED_POSSIBLE)
                if skip:
                    self.returned_possible[source] = skip
                for target in found[certain + skip:]:
                    indirect[target] = 1
            if row % 100_000 == 0:
                meter.report("load", row)
        for number in range(following, self.count):
            begin[number] = middle[number] = len(targets)
        begin[self.count] = len(targets)

    def _load_gaps(self) -> None:
        """``own``: functions whose callers may be missing. ``cut``: functions with missing calls. ``anywhere``: the rest."""
        self.own: set[int] = set()
        self.cut: dict[int, set[str]] = {}
        self.anywhere: set[str] = set() if self.program.meta["complete"] else {"calls_incomplete"}
        self.open_calls: set[str] = set()   # why a call may go to any function that can be called indirectly
        self.input_facts_missing = False
        store = self.program.store
        for kind, function, file, name in store.execute("SELECT DISTINCT kind,function,file,name FROM gaps"):
            effect = GAPS[kind]
            if effect == INPUT:
                self.input_facts_missing = True
            elif effect == POINTER:
                self.open_calls.add(kind)
            elif name:
                self.own.update(self.named(short_name(name)))
            elif function >= 0:
                if effect == OWN:
                    self.own.add(function)
                else:
                    self.cut.setdefault(function, set()).add(kind)
            elif effect == ANY or not file:
                self.anywhere.add(kind)
            else:
                self.own.update(row[0] for row in store.execute("SELECT id FROM functions WHERE file=?", (file,)))

    def named(self, short: str) -> list[int]:
        return [row[0] for row in self.program.store.execute("SELECT id FROM functions WHERE short=?", (short,))]

    def returned_to(self, source: int, proved: bool = False) -> Iterable[int]:
        """Functions that get input from ``source``, proved or possible."""
        at, middle = self.begin[source], self.middle[source]
        yield from self.targets[at:at + self.returned.get(source, 0)]
        if not proved:
            yield from self.targets[middle:middle + self.returned_possible.get(source, 0)]

    def calls_surely(self, source: int, target: int) -> bool:
        return target in self.targets[self.begin[source] + self.returned.get(source, 0):self.middle[source]]

    @cached_property
    def reverse(self) -> tuple[array[int], array[int]]:
        """``callers()``, kept for repeated sweeps."""
        return self.callers()

    @cached_property
    def unjudged(self) -> tuple[bytes | bytearray, array[int], bytearray]:
        """The pass without judgments, for repeated sweeps: its order and parents, and the functions that a gap may lead to."""
        plain = run(self, Meter())
        gaps = Pass(self)
        gaps.cover(number for number, order in enumerate(plain.order) if order not in (NOTHING, UNCOVERED))
        return plain.order, plain.parent, gaps.order

    def callers(self) -> tuple[array[int], array[int]]:
        """The calls turned round: the callers of f are ``sources[start[f]:start[f + 1]]``."""
        begin, middle, targets = self.begin, self.middle, self.targets
        place = array("Q", bytes(8 * (self.count + 1)))
        for target in targets:
            place[target] += 1
        for source in self.returned.keys() | self.returned_possible.keys():
            for target in self.returned_to(source):
                place[target] -= 1
        start = array("Q", place)
        at = 0
        for number, size in enumerate(place):
            start[number] = place[number] = at
            at += size
        sources = array("I", bytes(4 * at))
        for source in range(self.count):
            low, split, high = begin[source], middle[source], begin[source + 1]
            if low == high:
                continue
            for part in (targets[low + self.returned.get(source, 0):split],
                         targets[split + self.returned_possible.get(source, 0):high]):
                for target in part:
                    sources[place[target]] = source
                    place[target] += 1
        return start, sources


class Facts:
    """Judgments with the numbers of the functions. Keys that this build doesn't have are left out."""

    def __init__(self, graph: Graph, judgments: Judgments):
        number = graph.program.by_key
        self.returns = {at: answer for key, answer in judgments.returns.items() if (at := number(key)) is not None}
        self.calls = {(source, target): answer for (a, b), answer in judgments.calls.items()
                      if (source := number(a)) is not None and (target := number(b)) is not None
                      and not graph.calls_surely(source, target)}
        self.no_returns = {at for at, answer in self.returns.items() if not answer}
        self.yes_calls: dict[int, list[int]] = {}
        self.no_calls: dict[int, set[int]] = {}
        for (source, target), answer in sorted(self.calls.items()):
            if answer:
                self.yes_calls.setdefault(source, []).append(target)
            else:
                self.no_calls.setdefault(source, set()).add(target)

    def leads_to(self, graph: Graph, source: int) -> list[int]:
        """The functions that input or control reaches from ``source`` because a model said so."""
        found = list(self.yes_calls.get(source, ()))
        if self.returns.get(source):
            start, sources = graph.reverse
            found += graph.returned_to(source)
            found += (caller for caller in sources[start[source]:start[source + 1]]
                      if self.calls.get((caller, source)) or graph.calls_surely(caller, source))
        return found


class Pass:
    """``order`` says on which evidence a function was reached, ``parent`` from where. A root is its own parent."""

    def __init__(self, graph: Graph, *, calls_only: bool = False, wanted: Iterable[int] | None = None):
        self.graph = graph
        self.calls_only = calls_only
        self.wanted = None if wanted is None else set(wanted)  # stop when these are found
        self.order = bytearray(graph.count)
        self.parent = array("I", bytes(4 * graph.count))
        self.anywhere = set(graph.anywhere)
        self.open_calls = set(graph.open_calls)
        self.no_returns: set[int] = set()          # possible steps that aren't followed
        self.no_calls: dict[int, set[int]] = {}

    def start(self, functions: Iterable[int], order: int) -> list[int]:
        """Make roots of the functions that weren't reached yet."""
        fresh = sorted({number for number in functions if not self.order[number]})
        for number in fresh:
            self.order[number] = order
            self.parent[number] = number
        return fresh

    def step(self, sources: Iterable[int], possible: bool, order: int) -> list[int]:
        """Visit the certain or the possible targets of ``sources``. The first source of a target becomes its parent."""
        graph, seen, parent, targets = self.graph, self.order, self.parent, self.graph.targets
        if possible:
            begin, end, shift, returned = graph.middle, graph.begin, 1, graph.returned_possible
        else:
            begin, end, shift, returned = graph.begin, graph.middle, 0, graph.returned
        if not self.calls_only:
            returned = {}
        found = []
        for source in sources:
            low, high = begin[source], end[source + shift]
            if returned:
                low += returned.get(source, 0)
            elif possible and source in self.no_returns:
                low += graph.returned_possible.get(source, 0)
            if low < high:
                closed = self.no_calls.get(source) if possible else None
                if closed:
                    handed = low if source in self.no_returns else low + graph.returned_possible.get(source, 0)
                    closed = closed.difference(targets[low:handed])
                for target in targets[low:high]:
                    if not seen[target] and not (closed and target in closed):
                        seen[target] = order
                        parent[target] = source
                        found.append(target)
        found.sort()
        return found

    def done(self) -> bool:
        if self.wanted is None:
            return False
        self.wanted = {number for number in self.wanted if not self.order[number]}
        return not self.wanted

    def certain(self, frontier: list[int], order: int) -> list[int]:
        """Everything behind certain edges, nearest first."""
        visited: list[int] = []
        while frontier and not self.done():
            visited += frontier
            frontier = self.step(frontier, False, order)
        return visited

    def spread(self, frontier: list[int], order: int) -> list[int]:
        """Everything behind certain and possible edges; the fewest possible edges first."""
        visited: list[int] = []
        while frontier and not self.done():
            level = self.certain(frontier, order)
            visited += level
            frontier = self.step(level, True, order)
        return visited

    def judged(self, frontier: list[int], facts: Facts) -> list[int]:
        """Everything behind certain edges and steps that a model confirmed; the fewest confirmed steps first."""
        visited: list[int] = []
        while frontier:
            fresh = []
            for source in frontier:
                for target in facts.leads_to(self.graph, source):
                    if not self.order[target]:
                        self.order[target] = JUDGED
                        self.parent[target] = source
                        fresh.append(target)
            frontier = self.certain(sorted(fresh), JUDGED)
            visited += frontier
        return visited

    def hand_back(self, holders: Iterable[int], reverse: tuple[array[int], array[int]]) -> bytearray:
        """Assume that each function that holds input gives it to all its callers, level by level. Returns who may hold input."""
        start, sources = reverse
        order, parent = self.order, self.parent
        climbed = bytearray(self.graph.count)
        ring = sorted(set(holders))
        for number in ring:
            climbed[number] = 1
        while ring:
            fresh, above = [], []
            for holder in ring:
                if holder in self.no_returns:
                    continue
                for caller in sources[start[holder]:start[holder + 1]]:
                    if not climbed[caller] and holder not in self.no_calls.get(caller, ()):
                        climbed[caller] = 1
                        above.append(caller)
                        if not order[caller]:
                            order[caller] = HANDED_BACK
                            parent[caller] = holder
                            fresh.append(caller)
            fresh.sort()
            for number in self.receivers(self.spread(fresh, HANDED_BACK)):
                if not climbed[number]:
                    climbed[number] = 1
                    above.append(number)
            ring = sorted(above)
            fresh = above = []
        return climbed

    def receivers(self, functions: Iterable[int]) -> list[int]:
        graph = self.graph
        return [target for source in functions if source in graph.returned or source in graph.returned_possible
                for target in graph.returned_to(source, source in self.no_returns)]

    def close(self, order: bytes | bytearray, parent: array[int], but: int = NOTHING) -> None:
        """Mark what only the unjudged pass reached: every way to it uses a step that was ruled out."""
        for number, before in enumerate(order):
            if before and before != but and not self.order[number]:
                self.order[number] = CLOSED
                self.parent[number] = parent[number]

    def cover(self, runs: Iterable[int]) -> None:
        """Mark what a gap may hide, given the functions that may run."""
        graph = self.graph
        store = graph.program.store
        seeds = set(graph.own)
        names = {""}
        indirect = False
        while True:
            called = set()
            for number in runs:
                if graph.unresolved[number]:
                    called.update(short for short, in store.execute("SELECT short FROM unresolved WHERE function=?", (number,)))
                if number in graph.cut:
                    self.anywhere |= graph.cut[number]
            if called:
                self.open_calls.add("unresolved_calls")
            if self.open_calls and not indirect:
                indirect = True
                seeds.update(number for number, flag in enumerate(graph.indirect) if flag)
            for short in called - names:
                seeds.update(graph.named(short))
            names |= called
            fresh = self.start(seeds, UNCOVERED)
            if not fresh or self.done():
                return
            runs = self.spread(fresh, UNCOVERED)
            seeds = set()


@dataclass(slots=True)
class Sweep:
    order: bytes | bytearray
    parent: array[int]
    anywhere: list[str]        # gaps that apply to every function that nothing leads to
    open_calls: list[str]      # why functions that can be called indirectly may have more callers
    no_input_roots: bool
    input_facts_missing: bool
    metrics: dict[str, Any]
    marks: bytes | None = None  # only with judgments: HOLDS and GAP of each function


def sweep(program: Program, cache: Path | str | None = None, progress: Progress | None = None, *,
          judgments: Judgments | None = None) -> Sweep:
    """The pass for a store, from the cache if a sound one is there."""
    meter = Meter(progress)
    judged = "" if judgments is None else judgments.sha256
    path = None if cache is None else Path(cache) / (
        f"{program.sha256}.{CORE_VERSION.replace('/', '-')}{judged and '.' + judged}.sweep")
    if path is not None:
        with meter.phase("read_cache"):
            kept = _read(path, program, judged)
        if kept is not None:
            kept.metrics |= {"reused": True, "phases": meter.phases}
            return kept
    with meter.phase("verify"):
        program.verify()
    with meter.phase("load"):
        graph = Graph(program, meter)
    result = run(graph, meter, judgments)
    if path is not None:
        with meter.phase("write_cache"):
            _write(path, program, result, judged)
    result.metrics |= {"reused": False, "phases": meter.phases}
    return result


def run(graph: Graph, meter: Meter, judgments: Judgments | None = None) -> Sweep:
    facts = None if judgments is None else Facts(graph, judgments)
    data, held, other = set(), set(), set()
    for number, kind, basis in graph.program.store.execute("SELECT DISTINCT function,kind,basis FROM roots"):
        (other if kind != "untrusted_input" else data if basis == "data_flow" else held).add(number)
    found = Pass(graph)
    if facts is not None:
        found.no_returns, found.no_calls = facts.no_returns, facts.no_calls
    climbed = bytearray(graph.count)
    with meter.phase("sweep_input"):
        holders = found.start(data, DATA) + found.start(held, CERTAIN)
        frontier = sorted(holders)
        while frontier:
            following = []
            for source in frontier:
                at = graph.begin[source]
                for target in graph.targets[at:at + graph.returned.get(source, 0)]:
                    if not found.order[target]:
                        found.order[target] = DATA
                        found.parent[target] = source
                        following.append(target)
            holders += following
            frontier = sorted(following)
        reached = found.certain(sorted(holders), CERTAIN)
        if facts is not None:
            reached += found.judged(reached, facts)
        reached += found.spread(found.step(reached, True, POSSIBLE), POSSIBLE)
    with meter.phase("sweep_handed_back"):
        if holders:
            climbed = found.hand_back(holders + found.receivers(reached), graph.callers() if facts is None else graph.reverse)
    del reached
    with meter.phase("sweep_program"):
        found.no_returns, found.no_calls = set(), {}   # the code still runs, whatever a model said about its input
        found.spread(found.start(other, PROGRAM), PROGRAM)
    if facts is not None:
        with meter.phase("sweep_ruled_out"):
            order, parent, gap_marks = graph.unjudged
            found.close(order, parent, but=UNCOVERED)
    with meter.phase("sweep_uncovered"):
        if not other:
            found.anywhere.add("no_program_roots")
        found.cover(number for number, order in enumerate(bytes(found.order)) if order)
        if facts is not None:
            found.close(order, parent)
    orders = Counter(found.order)
    uncovered = orders[UNCOVERED]
    if found.anywhere:
        uncovered += orders[NOTHING]
    else:
        uncovered += sum(not found.order[number] for number, in graph.program.store.execute(
            "SELECT id FROM functions WHERE has_body=0"))
    reachable = orders[DATA] + orders[CERTAIN] + orders[JUDGED]
    unknown = orders[POSSIBLE] + orders[HANDED_BACK] + orders[PROGRAM] + orders[CLOSED] + uncovered
    metrics = {"build": graph.program.build, "program_sha256": graph.program.sha256, "core_version": CORE_VERSION,
               **graph.program.meta["counts"],
               "results": {"reachable": reachable, "unknown": unknown, "not_reachable": graph.count - reachable - unknown},
               "functions_by_order": {name: orders[order] for order, name in enumerate(ORDERS)
                                      if facts is not None or order < JUDGED},
               "functions_without_coverage": uncovered, "gaps_for_all_functions": sorted(found.anywhere)}
    marks = None
    if judgments is not None:
        metrics["judgments_sha256"] = judgments.sha256
        marks = bytes(HOLDS * held_here + GAP * (gap > 0) for held_here, gap in zip(climbed, gap_marks, strict=True))
    return Sweep(found.order, found.parent, sorted(found.anywhere), sorted(found.open_calls), not data | held,
                 graph.input_facts_missing, metrics, marks)


def _write(path: Path, program: Program, result: Sweep, judged: str) -> None:
    header = {"core": CORE_VERSION, "program_sha256": program.sha256, "store_bytes": program.path.stat().st_size,
              "functions": program.count, "anywhere": result.anywhere, "open_calls": result.open_calls, "no_input_roots": result.no_input_roots,
              "input_facts_missing": result.input_facts_missing, "metrics": result.metrics}
    if judged:
        header["judgments_sha256"] = judged
    body = json.dumps(header, sort_keys=True).encode() + b"\n" + result.order + packed(result.parent) + (result.marks or b"")
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(f".{path.name}.{os.getpid()}.partial")
    try:
        partial.write_bytes(body + hashlib.sha256(body).digest())
        publish(partial, path)
    finally:
        partial.unlink(missing_ok=True)


def _read(path: Path, program: Program, judged: str) -> Sweep | None:
    """The kept pass, or None if it is missing, damaged or made for something else."""
    try:
        content = path.read_bytes()
    except FileNotFoundError:
        return None
    body, checksum = content[:-32], content[-32:]
    if hashlib.sha256(body).digest() != checksum:
        return None
    line, _, arrays = body.partition(b"\n")
    header = json.loads(line)
    count = program.count
    if (header["core"], header["program_sha256"], header["store_bytes"], header["functions"],
            header.get("judgments_sha256", ""), len(arrays)) != (
            CORE_VERSION, program.sha256, program.path.stat().st_size, count, judged, (6 if judged else 5) * count):
        return None
    return Sweep(arrays[:count], numbers(arrays[count:5 * count]), header["anywhere"], header["open_calls"], header["no_input_roots"],
                 header["input_facts_missing"], header["metrics"], arrays[5 * count:] if judged else None)
