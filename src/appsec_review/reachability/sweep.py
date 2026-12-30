"""One pass over the program that finds, for every function, the best way from a root.

Each function is visited once, on its strongest evidence, and keeps the function it was reached from. The order of
the evidence and the meaning of each order are in docs/architecture/reachability-core.md.
"""
from __future__ import annotations

from array import array
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from copy import copy
from dataclasses import dataclass, field
from functools import cached_property
import hashlib
from itertools import chain, islice
import json
from operator import and_
import os
from pathlib import Path
import threading
from typing import Any

from .store import (ANY, BINARY, BINARY_DIRECT, CODES, CORE_VERSION, GAPS, INPUT, KINDS, OPEN, OWN, POINTER, RETURNED,
                    RETURNED_POSSIBLE, Meter, Program, Progress, numbers, packed, publish, short_name)

NOTHING, DATA, CERTAIN, POSSIBLE, HANDED_BACK, PROGRAM, UNCOVERED, JUDGED, CLOSED = range(9)
ORDERS = ("not_reached", "data", "certain", "possible", "handed_back", "program", "uncovered", "judged", "ruled_out")
# Marks of a judged sweep: may hold input; and what else may lead here: a recorded gap, code outside the program, or a
# call through an unknown pointer in code that has input.
HOLDS, GAP, OUTSIDE, POINTED = 1, 2, 4, 8
OPEN_CALLS = "open_calls_in_running_code"   # why a function that nothing leads to may still run
# The same for calls in code that the store doesn't have. Neither keeps judgments from setting a function aside.
OPEN_ANYWHERE = frozenset((OPEN_CALLS, *(kind for kind, effect in GAPS.items() if effect == OPEN)))
RULES = 6           # raise it when the same store gets another pass, so that kept passes aren't used
STARTS = ("main", "entry_point", "export")   # without one of these nobody knows where the program starts
BY_NAME = ("virtual", "template")   # unresolved calls that say what they call, but not of which class
_ADDRESS_TAKEN = frozenset(CODES[kind] for kind in (
    "thread_start", "thread_start_possible", "pointer_call", "callback", "address_taken", "data_table", "binary_call"))
_CALLBACK = CODES["callback"]
WITH_INPUT = frozenset((DATA, CERTAIN, POSSIBLE, HANDED_BACK, UNCOVERED, JUDGED))


@dataclass(frozen=True, slots=True)
class Judgments:
    """What a model said about possible steps of one build. Such an answer is never treated as proved."""

    returns: Mapping[str, bool] = field(default_factory=dict)              # function key: does it hand its input on?
    calls: Mapping[tuple[str, str], bool] = field(default_factory=dict)    # caller key, target key: can this call happen?
    gaps: Mapping[str, bool] = field(default_factory=dict)  # function key: may a caller that isn't recorded give it input?

    @property
    def sha256(self) -> str:
        content = [sorted(self.returns.items()), sorted([*pair, answer] for pair, answer in self.calls.items())]
        if self.gaps:
            content.append(sorted(self.gaps.items()))
        return hashlib.sha256(json.dumps(content).encode()).hexdigest()


class Graph:
    """The calls of a program in memory."""

    def __init__(self, program: Program, meter: Meter):
        self.program = program
        self.count = count = program.count
        self.targets = array("I")
        self.begin = array("Q", bytes(8 * (count + 1)))   # first target of each function
        self.proven = array("Q", bytes(8 * count))        # its first certain target that only a binary shows
        self.middle = array("Q", bytes(8 * count))        # its first possible target
        self.extra = array("Q", bytes(8 * count))         # its first target that only a binary shows; these come last
        self.returned: dict[int, int] = {}                # number of input_returned edges, which come first
        self.returned_possible: dict[int, int] = {}       # the same after ``middle``
        self.indirect = bytearray(count)                  # its address is taken, so a call through a pointer may run it
        self.callbacks: set[int] = set()                  # handed to code that isn't in the program
        self.pointers: dict[int, set[int]] = {}           # argument counts of the calls through unknown pointers; -1: not known
        self.open = bytearray(count)                      # has a call of any kind whose targets aren't all known
        self._load_calls(meter)
        store = program.store
        for number, in store.execute("SELECT function FROM roots WHERE kind='address_in_global_data'"):
            self.indirect[number] = 1
        # -1, not known, counts as virtual, but a function that is only mentioned has no code to run in this build.
        self.virtual = {number for number, in store.execute(
            "SELECT id FROM functions WHERE is_virtual=1 OR (is_virtual<>0 AND has_body)")}
        self.starts_known = store.execute(
            f"SELECT 1 FROM roots WHERE kind IN ({','.join('?' * len(STARTS))})", STARTS).fetchone() is not None   # noqa: S608
        self._load_gaps()
        self.by_name: dict[int, tuple[int, ...]] = {}       # calls whose target is only known by name: the caller's names
        self.names_of: dict[int, tuple[int, ...]] = {}      # the names that may mean this function
        self.named_targets: list[array[int]] = []           # per name: what it may mean, and who calls it
        self.named_callers: list[array[int]] = []
        self._load_unresolved()
        self.by_set: dict[int, tuple[int, ...]] = {}        # the same as ``by_name`` for sets of targets from a binary
        self.from_binaries = "evidence" in program.meta or not program.meta["counts"]["edges"].keys().isdisjoint(
            (KINDS[BINARY], KINDS[BINARY_DIRECT]))
        self._load_sets()

    def complete(self) -> Graph:
        """Work out now what is otherwise worked out on first use. After this, nothing changes the graph."""
        for name, value in vars(Graph).items():
            if isinstance(value, cached_property):
                getattr(self, name)
        return self

    def over(self, program: Program) -> Graph:
        """The same graph for another connection to its store. Everything that was read is shared and not copied."""
        graph = copy(self)
        graph.program = program
        return graph

    def _load_unresolved(self) -> None:
        store = self.program.store
        callers: dict[tuple[str, str], array[int]] = {}
        for number, kind, short, arguments in store.execute(
                "SELECT DISTINCT function,kind,short,arguments FROM unresolved ORDER BY function"):
            self.open[number] = 1
            if kind not in BY_NAME:
                self.pointers.setdefault(number, set()).add(arguments if kind == "pointer" else -1)
            if short and (kind is None or kind in BY_NAME):
                found = callers.setdefault((kind or "template", short), array("I"))
                if not found or found[-1] != number:
                    found.append(number)
            elif kind in BY_NAME:
                self.cut.setdefault(number, set()).add("unresolved_calls")
        groups: dict[tuple[str, str], tuple[array[int], list[array[int]]]] = {}
        for call, sources in callers.items():
            for name, targets in self._named_targets(*call):
                if targets:
                    groups.setdefault(name, (targets, []))[1].append(sources)
        self._add_groups(self.by_name, ((targets, parts[0] if len(parts) == 1 else array("I", sorted(set().union(*parts))))
                                        for targets, parts in groups.values()))

    def _load_sets(self) -> None:
        store = self.program.store
        callers: dict[int, array[int]] = {}
        for number, function in store.execute("SELECT DISTINCT target_set,function FROM set_calls ORDER BY target_set,function"):
            callers.setdefault(number, array("I")).append(function)
        self._add_groups(self.by_set, ((numbers(targets), callers[number]) for number, targets in store.execute(
            "SELECT id,targets FROM target_sets ORDER BY id")))
        for name in {name for names in self.by_set.values() for name in names}:
            for target in self.named_targets[name]:
                self.indirect[target] = 1

    def _add_groups(self, callers_of: dict[int, tuple[int, ...]], groups: Iterable[tuple[array[int], array[int]]]) -> None:
        """Calls that may run any of some functions: these targets, and their callers."""
        alike: dict[tuple[int, ...], tuple[int, ...]] = {}
        for at, (targets, sources) in enumerate(groups, len(self.named_targets)):
            self.named_targets.append(targets)
            self.named_callers.append(sources)
            for of, functions in ((callers_of, sources), (self.names_of, targets)):
                for number in functions:
                    names = (*of.get(number, ()), at)
                    of[number] = alike.setdefault(names, names)

    def _load_calls(self, meter: Meter) -> None:
        begin, proven, middle, extra, targets = self.begin, self.proven, self.middle, self.extra, self.targets
        indirect = self.indirect
        following = 0
        for row, (source, certain, blob, kinds) in enumerate(self.program.store.execute(
                "SELECT source,certain,targets,kinds FROM calls ORDER BY source"), 1):
            at = len(targets)
            for number in range(following, source + 1):
                begin[number] = proven[number] = middle[number] = extra[number] = at
            following = source + 1
            found = numbers(blob)
            targets.extend(found)
            proven[source] = at + certain - kinds.count(BINARY_DIRECT)
            middle[source] = at + certain
            extra[source] = len(targets) - kinds.count(BINARY)
            if kinds[0] == RETURNED:
                self.returned[source] = kinds.count(RETURNED)
            if certain < len(kinds):
                skip = kinds.count(RETURNED_POSSIBLE)
                if skip:
                    self.returned_possible[source] = skip
            if not _ADDRESS_TAKEN.isdisjoint(kinds):
                for target, kind in zip(found, kinds, strict=True):
                    if kind in _ADDRESS_TAKEN:
                        indirect[target] = 1
                        if kind == _CALLBACK:
                            self.callbacks.add(target)
            if row % 100_000 == 0:
                meter.report("load", row)
        for number in range(following, self.count):
            begin[number] = proven[number] = middle[number] = extra[number] = len(targets)
        begin[self.count] = len(targets)

    def _load_gaps(self) -> None:
        """``own``: functions whose callers may be missing. ``cut``: functions with missing calls. ``anywhere``: the rest."""
        self.own: set[int] = set()
        self.cut: dict[int, set[str]] = {}
        self.anywhere: set[str] = set() if self.program.meta["complete"] else {"calls_incomplete"}
        self.open_calls: set[str] = set()   # why a call may go to any function whose address is taken
        self.hidden_calls: set[str] = set()     # why code outside the store may call any function
        self.input_facts_missing = False
        store = self.program.store
        # Something in a binary may take the address of these.
        for number in (lifted := self.program.lifted):
            self.indirect[number] = 1
        for kind, function, file, name in store.execute("SELECT DISTINCT kind,function,file,name FROM gaps"):
            effect = GAPS[kind]
            if kind == "source_file_not_compiled":
                continue                    # that code isn't in this build, so it calls nothing here
            if effect == INPUT:
                self.input_facts_missing = True
            elif effect == POINTER:
                self.open_calls.add(kind)
            elif effect == OPEN:
                self.hidden_calls.add(kind)
            elif name:
                self.own.update(set(self.named(short_name(name))).difference(lifted if kind == "callers_not_recorded" else ()))
            elif function >= 0:
                if effect == OWN:
                    self.own.update({function} - lifted)
                else:
                    self.cut.setdefault(function, set()).add(kind)
            elif effect == ANY or not file:
                self.anywhere.add(kind)
            else:
                self.own.update({row[0] for row in store.execute("SELECT id FROM functions WHERE file=?", (file,))} - lifted)

    def _named_targets(self, kind: str, short: str) -> Iterator[tuple[tuple[str, str], array[int]]]:
        """What a call of this name may run: any class counts, because the store doesn't know the classes.

        Overrides of a destructor have names of their own, but each calls the destructor of its base class. Without such
        a call nothing says what class a destructor belongs to, so every call may run it: these have a name together.
        """
        virtual = "" if kind == "template" else " AND is_virtual<>0"
        found = array("I", (row[0] for row in self.program.store.execute(
            f"SELECT id FROM functions WHERE short=?{virtual} ORDER BY id", (short,))))    # noqa: S608
        if not short.startswith("~"):
            yield (kind, short), found
        elif not found:
            yield ("", "every destructor"), self._destructors[2]
        else:
            below, apart, _every = self._destructors
            seen, ring = set(found), list(found)
            while ring:
                ring = [number for base in ring for number in below.get(base, ()) if number not in seen]
                seen.update(ring)
            yield (kind, short), array("I", sorted(seen))
            yield ("", "destructor without a base"), apart

    @cached_property
    def _destructors(self) -> tuple[dict[int, list[int]], array[int], array[int]]:
        """Virtual destructors: those below each destructor, those that call no other destructor, and all of them."""
        rows = self.program.store.execute("SELECT id,is_virtual FROM functions WHERE short GLOB '~*' ORDER BY id").fetchall()
        every = {number for number, _ in rows}
        below: dict[int, list[int]] = {}
        apart = array("I")
        for number, virtual in rows:
            if virtual:
                above = every.intersection(self.targets[self.begin[number]:self.middle[number]]) - {number}
                for base in above:
                    below.setdefault(base, []).append(number)
                if not above:
                    apart.append(number)
        return below, apart, array("I", (number for number, virtual in rows if virtual))

    def named(self, short: str) -> list[int]:
        return [row[0] for row in self.program.store.execute("SELECT id FROM functions WHERE short=?", (short,))]

    def returned_to(self, source: int, proved: bool = False) -> Iterable[int]:
        """Functions that get input from ``source``, proved or possible."""
        at, middle = self.begin[source], self.middle[source]
        yield from self.targets[at:at + self.returned.get(source, 0)]
        if not proved:
            yield from self.targets[middle:middle + self.returned_possible.get(source, 0)]

    @cached_property
    def returned_from(self) -> dict[int, array[int]]:
        """``returned_to`` turned round: the functions that a function gets input from, proved or possible."""
        found: dict[int, array[int]] = {}
        for source in sorted(self.returned.keys() | self.returned_possible.keys()):
            for target in self.returned_to(source):
                found.setdefault(target, array("I")).append(source)
        return found

    def direct_targets(self, number: int) -> array[int]:
        """What the function may call, apart from calls whose target is only known by name."""
        middle = self.middle[number]
        return self.sure_targets(number) + self.targets[middle + self.returned_possible.get(number, 0):self.begin[number + 1]]

    def called(self, number: int) -> list[int]:
        """What the function may call."""
        return list(dict.fromkeys([*self.direct_targets(number), *self.called_by_name(number)]))

    def sure_targets(self, number: int) -> array[int]:
        return self.targets[self.begin[number] + self.returned.get(number, 0):self.middle[number]]

    def calls_surely(self, source: int, target: int) -> bool:
        return target in self.sure_targets(source)

    @cached_property
    def reverse(self) -> tuple[array[int], array[int]]:
        """``callers()``, kept for repeated sweeps."""
        return self.callers()

    @cached_property
    def unjudged(self) -> tuple[bytes | bytearray, array[int]]:
        """Order and parents of the pass without judgments, for repeated sweeps."""
        plain = run(self, Meter())
        return plain.order, plain.parent

    @cached_property
    def runs(self) -> bytearray:
        """The functions that something may start: a root, a gap or code outside the program.

        Input that is handed back starts nothing: a caller that isn't here never runs, so it never gets the input.
        """
        found = Pass(self)
        roots = (number for number, in self.program.store.execute("SELECT DISTINCT function FROM roots"))
        found.spread(found.start(roots, PROGRAM), PROGRAM)
        found.cover(number for number, order in enumerate(bytes(found.order)) if order)
        return found.order if self.starts_known and not found.anywhere else bytearray(b"\1") * self.count

    @cached_property
    def _outside(self) -> bytearray:
        return self._behind(self.virtual | self.callbacks, OUTSIDE)

    @cached_property
    def _gaps(self) -> bytearray:
        return self._behind(self.own, GAP)

    def _behind(self, seeds: Iterable[int], mark: int) -> bytearray:
        found = Pass(self, calls_only=True)
        found.spread(found.start(seeds, mark), mark)
        return found.order

    def marks(self, held: bytearray, closed: set[int], arguments: set[int]) -> bytes:
        """What else may lead to each function. ``closed``: gaps that were ruled out. ``arguments``: see ``pointed_at``."""
        gaps = self._behind(self.own - closed, GAP) if closed else self._gaps
        pointed = self._behind(self.pointed_at(arguments), POINTED)
        return bytes(a | b | c | d for a, b, c, d in zip(held, gaps, self._outside, pointed, strict=True))    # held is 0 or HOLDS

    @cached_property
    def bodyless(self) -> set[int]:
        return {number for number, in self.program.store.execute("SELECT id FROM functions WHERE has_body=0")}

    def direct_callers(self, number: int) -> array[int]:
        start, sources = self.reverse
        return sources[start[number]:start[number + 1]]

    def callers_of(self, number: int, done: set[int] | None = None) -> Iterator[int]:
        """The callers that may run, those that call it by name last. ``done``: names that were followed, to skip."""
        yield from self.direct_callers(number)
        for name in self.names_of.get(number, ()):
            if done is None or name not in done:
                if done is not None:
                    done.add(name)
                yield from (caller for caller in self.named_callers[name] if self.unjudged[0][caller])

    def above(self, functions: Iterable[int], marks: bytes, mark: int) -> set[int]:
        """The functions and what may call them, as far as the callers have the mark."""
        seen = set(functions)
        waiting = list(seen)
        names: set[int] = set()
        while waiting:
            for caller in self.callers_of(waiting.pop(), names):
                if caller not in seen and marks[caller] & mark:
                    seen.add(caller)
                    waiting.append(caller)
        return seen

    def called_by_name(self, number: int) -> list[int]:
        """What calls of the function may run whose target is only known by name or as one of a set."""
        return sorted(set().union(*(self.named_targets[name] for name in (*self.by_name.get(number, ()),
                                                                          *self.by_set.get(number, ())))))

    @cached_property
    def _pointed_at(self) -> dict[int, tuple[int, int]]:
        """The functions whose address is taken where it may run, with their number of parameters."""
        order, _parent = self.unjudged
        return {number: (parameters, variadic) for number, parameters, variadic in self.program.store.execute(
                    "SELECT id,parameters,variadic FROM functions ORDER BY id")
                if self.indirect[number] and (self.anywhere or not self.starts_known or order[number])}

    def pointed_at(self, arguments: set[int]) -> list[int]:
        """The functions that a call through an unknown pointer may run, given the numbers of arguments that are passed."""
        return [number for number, takes in self._pointed_at.items() if _takes(*takes, arguments)]

    def takes(self, number: int) -> tuple[int, int] | None:
        """The parameters of a function that a call through an unknown pointer may run, None for any other function."""
        return self._pointed_at.get(number)

    def pointer_callers(self, takes: tuple[int, int], order: bytes | bytearray) -> list[int]:
        """The functions with input that have a call through an unknown pointer that fits these parameters."""
        return [caller for caller, passed in self.pointers.items() if order[caller] in WITH_INPUT and _takes(*takes, passed)]

    def pointer_calls(self, number: int, order: bytes | bytearray) -> Iterator[tuple[int, str, int]]:
        """The calls through an unknown pointer that may run this function, in functions with input: caller, path and line."""
        takes = self.takes(number)
        if takes is None:
            return
        for caller in self.pointer_callers(takes, order):
            for kind, arguments, path, line in self.program.store.execute(
                    "SELECT DISTINCT u.kind,u.arguments,p.path,u.line FROM unresolved u JOIN files p ON p.id=u.file "
                    "WHERE u.function=? ORDER BY p.path,u.line", (caller,)).fetchall():
                if kind not in BY_NAME and _takes(*takes, {arguments if kind == "pointer" else -1}):
                    yield caller, path, line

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


def _takes(parameters: int, variadic: int, arguments: set[int]) -> bool:
    """Whether a call with one of these numbers of arguments fits the function. -1: a number isn't known."""
    return bool(arguments) and (parameters < 0 or -1 in arguments or parameters in arguments
                                or (bool(variadic) and any(count >= parameters for count in arguments)))


class Facts:
    """Judgments with the numbers of the functions. Keys that this build doesn't have are left out."""

    def __init__(self, graph: Graph, judgments: Judgments):
        number = graph.program.by_key
        self.returns = {at: answer for key, answer in judgments.returns.items() if (at := number(key)) is not None}
        self.calls = {(source, target): answer for (a, b), answer in judgments.calls.items()
                      if (source := number(a)) is not None and (target := number(b)) is not None
                      and not graph.calls_surely(source, target)}
        self.no_returns = {at for at, answer in self.returns.items() if not answer}
        self.no_gaps = {at for key, answer in judgments.gaps.items() if not answer and (at := number(key)) is not None}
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
            found += graph.returned_to(source)
            found += (caller for caller in graph.callers_of(source) if graph.runs[caller]
                      and (self.calls.get((caller, source)) or graph.calls_surely(caller, source)))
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
        self.no_gaps: set[int] = set()
        self.followed: set[int] = set()            # names whose functions were all visited

    def start(self, functions: Iterable[int], order: int) -> list[int]:
        """Make roots of the functions that weren't reached yet."""
        fresh = sorted({number for number in functions if not self.order[number]})
        for number in fresh:
            self.order[number] = order
            self.parent[number] = number
        return fresh

    def step(self, sources: Iterable[int], possible: bool, order: int, binary: bool = False) -> list[int]:
        """Visit the certain or the possible targets of ``sources``. The first source of a target becomes its parent.

        ``binary``: the targets that only a binary shows, instead of the others.
        """
        graph, seen, parent, targets = self.graph, self.order, self.parent, self.graph.targets
        possible_returns = {} if binary else graph.returned_possible
        if binary and not possible:
            begin, end, shift, by_name = graph.proven, graph.middle, 0, {}
        elif binary:
            begin, end, shift, by_name = graph.extra, graph.begin, 1, graph.by_set
        elif possible:
            begin, end, shift, by_name = graph.middle, graph.extra, 0, graph.by_name
        else:
            begin, end, shift, by_name = graph.begin, graph.proven, 0, {}
        returned = {} if binary or not self.calls_only else possible_returns if possible else graph.returned
        found = []
        for source in sources:
            low, high = begin[source], end[source + shift]
            if returned:
                low += returned.get(source, 0)
            elif possible and source in self.no_returns:
                low += possible_returns.get(source, 0)
            closed = self.no_calls.get(source) if possible else None
            if low < high:
                if closed:
                    handed = low if source in self.no_returns else low + possible_returns.get(source, 0)
                    closed = closed.difference(targets[low:handed])
                for target in targets[low:high]:
                    if not seen[target] and not (closed and target in closed):
                        seen[target] = order
                        parent[target] = source
                        found.append(target)
            for name in by_name.get(source, ()):
                if name in self.followed:
                    continue
                for target in graph.named_targets[name]:
                    if not seen[target] and not (closed and target in closed):
                        seen[target] = order
                        parent[target] = source
                        found.append(target)
                if not closed:
                    self.followed.add(name)
        found.sort()
        return found

    def done(self) -> bool:
        if self.wanted is None:
            return False
        self.wanted = {number for number in self.wanted if not self.order[number]}
        return not self.wanted

    def certain(self, frontier: list[int], order: int) -> list[int]:
        """Everything behind certain edges, nearest first. A path has a call that only a binary shows if there is no other."""
        visited: list[int] = []
        at = 0
        while frontier:
            while frontier and not self.done():
                visited += frontier
                frontier = self.step(frontier, False, order)
            if self.graph.from_binaries and not self.done():
                frontier = self.step(islice(visited, at, None), False, order, binary=True)
                at = len(visited)
            else:
                break
        return visited

    def spread(self, frontier: list[int], order: int, before: Iterable[int] = ()) -> list[int]:
        """Everything behind certain and possible edges; the fewest possible edges first.

        Possible calls that only a binary shows are followed when nothing else is left, also from the functions in
        ``before``. So a path has such a call only if there is no path of this order without one.
        """
        visited: list[int] = []
        at = 0
        while True:
            while frontier and not self.done():
                level = self.certain(frontier, order)
                visited += level
                frontier = self.step(level, True, order)
            if not self.graph.from_binaries or self.done():
                return visited
            frontier = self.step(chain(before, islice(visited, at, None)), True, order, binary=True)
            if not frontier:
                return visited
            before, at = (), len(visited)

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
        """Assume that each function that holds input gives it to all its callers that may run, level by level.

        Returns who may hold input.
        """
        start, sources = reverse
        runs = self.graph.runs
        order, parent = self.order, self.parent
        names_of, named_callers = self.graph.names_of, self.graph.named_callers
        refused = set().union(*self.no_calls.values())
        done: set[int] = set()                      # names whose callers were all visited
        climbed = bytearray(self.graph.count)
        ring = sorted(set(holders))
        for number in ring:
            climbed[number] = 1
        while ring:
            fresh, above = [], []
            for holder in ring:
                if holder in self.no_returns:
                    continue
                names = [name for name in names_of.get(holder, ()) if name not in done]
                if holder not in refused:
                    done.update(names)
                for caller in chain(sources[start[holder]:start[holder + 1]], *(named_callers[name] for name in names)):
                    if runs[caller] and not climbed[caller] and holder not in self.no_calls.get(caller, ()):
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

    def count_open_calls(self, reason: str) -> None:
        """If a function that may run has a call whose targets aren't all known, that call may be to any function.

        Nobody knows from where the code outside the store runs, so its open calls count for every start.
        """
        if any(map(and_, self.graph.open, map(bool, self.order))):
            self.anywhere.add(reason)
        self.anywhere |= self.graph.hidden_calls

    def cover(self, runs: Iterable[int]) -> None:
        """Mark what a gap may hide, given the functions that may run.

        The pass over the program follows a function whose address is taken from the place that takes it, so a call through
        an unknown pointer adds nothing. A sweep from one function (``calls_only``) doesn't see all those places, nor
        those where a library got the functions that it may call.
        """
        graph = self.graph
        seeds = graph.own - self.no_gaps
        if not self.calls_only:
            seeds |= graph.virtual          # a library that isn't in the program may call an override
        from_one, self.calls_only = self.calls_only, True
        arguments: set[int] = set()
        outside = False
        while True:
            passed = {-1} if graph.open_calls else set()
            for number in runs:
                if number in graph.cut:
                    self.anywhere |= graph.cut[number]
                if from_one and number in graph.pointers:
                    passed |= graph.pointers[number]
                    self.open_calls.add("unresolved_calls")
                if from_one and not outside and number in graph.bodyless:
                    outside = True
                    seeds |= graph.virtual | graph.callbacks
            if from_one and passed - arguments:
                seeds.update(graph.pointed_at(passed - arguments))
                arguments |= passed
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
    open_calls: list[str]      # why functions whose address is taken may have more callers
    no_input_roots: bool
    input_facts_missing: bool
    metrics: dict[str, Any]
    marks: bytes | None = None  # only with judgments: what else may lead to each function


class VerifiedGraphs:
    """The graphs of stores that were verified, for everything in this process that uses the same stores.

    A store is verified and its graph built on first use, and again when its file is no longer the one that was verified.
    What fails isn't kept. Only the first use of a store holds the lock: after it, each user reads the shared graph and has
    its own connection to the store.
    """

    def __init__(self) -> None:
        self._kept: dict[Path, tuple[tuple[int, ...], Graph]] = {}
        self._first_use = threading.Lock()

    def graph(self, program: Program, meter: Meter) -> Graph:
        """The graph of the store that ``program`` reads. Raises ``StoreError`` if that store is damaged."""
        graph = self._of(program)
        if graph is None:
            with self._first_use:
                graph = self._of(program)
                if graph is None:
                    program.verify()
                    graph = Graph(program, meter).complete()
                    if program.file is not None:
                        self._kept[program.path] = program.file, graph
        return graph.over(program)

    def _of(self, program: Program) -> Graph | None:
        file, graph = self._kept.get(program.path, (None, None))
        return graph if file == program.file else None


def sweep(program: Program, cache: Path | str | None = None, progress: Progress | None = None, *,
          judgments: Judgments | None = None, graph: Graph | None = None) -> Sweep:
    """The pass for a store, from the cache if a sound one is there. ``graph``: that of the store, which was verified."""
    meter = Meter(progress)
    judged = "" if judgments is None else judgments.sha256
    path = None if cache is None else Path(cache) / (
        f"{program.sha256}.{CORE_VERSION.replace('/', '-')}.{RULES}{judged and '.' + judged}.sweep")
    if path is not None:
        with meter.phase("read_cache"):
            kept = _read(path, program, judged)
        if kept is not None:
            kept.metrics |= {"reused": True, "phases": meter.phases}
            return kept
    if graph is None:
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
        found.no_returns, found.no_calls, found.no_gaps = facts.no_returns, facts.no_calls, facts.no_gaps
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
        reached += found.spread(found.step(reached, True, POSSIBLE), POSSIBLE, reached)
    with meter.phase("sweep_handed_back"):
        if holders:
            climbed = found.hand_back(holders + found.receivers(reached), graph.callers() if facts is None else graph.reverse)
    del reached
    with meter.phase("sweep_program"):
        found.no_returns, found.no_calls = set(), {}   # the code still runs, whatever a model said about its input
        found.spread(found.start(other, PROGRAM), PROGRAM)
    if facts is not None:
        with meter.phase("sweep_ruled_out"):
            order, parent = graph.unjudged
            found.close(order, parent, but=UNCOVERED)
    with meter.phase("sweep_uncovered"):
        if not graph.starts_known:
            found.anywhere.add("no_program_roots")
        found.cover(number for number, order in enumerate(bytes(found.order)) if order)
        found.count_open_calls(OPEN_CALLS)
        if facts is not None:
            found.close(order, parent)
    orders = Counter(found.order)
    uncovered = orders[UNCOVERED]
    if found.anywhere:
        uncovered += orders[NOTHING]
    else:
        uncovered += sum(not found.order[number] for number in graph.bodyless)
    reachable = orders[DATA] + orders[CERTAIN] + orders[JUDGED]
    unknown = orders[POSSIBLE] + orders[HANDED_BACK] + orders[PROGRAM] + orders[CLOSED] + uncovered
    metrics = {"build": graph.program.build, "program_sha256": graph.program.sha256, "core_version": CORE_VERSION,
               **graph.program.meta["counts"],
               "results": {"reachable": reachable, "unknown": unknown, "not_reachable": graph.count - reachable - unknown},
               "functions_by_order": {name: orders[order] for order, name in enumerate(ORDERS)
                                      if facts is not None or order < JUDGED},
               "functions_without_coverage": uncovered, "gaps_for_all_functions": sorted(found.anywhere)}
    marks = None
    if judgments is not None and facts is not None:
        metrics["judgments_sha256"] = judgments.sha256
        passed = {-1} if graph.open_calls else set()
        passed.update(*(arguments for number, arguments in graph.pointers.items() if found.order[number] in WITH_INPUT))
        marks = graph.marks(climbed, facts.no_gaps, passed)
    return Sweep(found.order, found.parent, sorted(found.anywhere), sorted(found.open_calls), not data | held,
                 graph.input_facts_missing, metrics, marks)


def _write(path: Path, program: Program, result: Sweep, judged: str) -> None:
    header = {"core": CORE_VERSION, "rules": RULES, "program_sha256": program.sha256, "store_bytes": program.path.stat().st_size,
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
    if (header["core"], header.get("rules"), header["program_sha256"], header["store_bytes"], header["functions"],
            header.get("judgments_sha256", ""), len(arrays)) != (
            CORE_VERSION, RULES, program.sha256, program.path.stat().st_size, count, judged, (6 if judged else 5) * count):
        return None
    return Sweep(arrays[:count], numbers(arrays[count:5 * count]), header["anywhere"], header["open_calls"], header["no_input_roots"],
                 header["input_facts_missing"], header["metrics"], arrays[5 * count:] if judged else None)
