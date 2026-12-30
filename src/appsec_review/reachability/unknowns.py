"""What the unknown functions of a build are waiting for.

``possible``: a path exists on which every uncertain call has a complete list of targets, so no fact is missing.
``missing_fact``: every path has a step where a fact is absent. docs/architecture/reachability-core.md has the details.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .store import CODES, FIRST_POSSIBLE, GAPS, KINDS, OWN, RETURNED, RETURNED_POSSIBLE, Meter, Program, numbers, short_name
from .sweep import BY_NAME, CERTAIN, DATA, JUDGED, NOTHING, OPEN_ANYWHERE, Graph, Sweep, _takes

# The facts that can be absent, and what can supply each of them.
FACTS = {
    "class_of_the_object": "CodeQL query: the class of the object, or the instance of the template, at a call that only has a name",
    "target_of_a_call_in_a_binary": "peelf-index: the value of the pointer at the call",
    "library_calls_its_callback": "peelf-index on the library, or a model of the library",
    "call_that_uses_the_address": "peelf-index or CodeQL data flow: which call uses the stored address",
    "input_is_handed_back": "CodeQL data flow: whether the function gives input to its caller",
    "declaration_not_joined": "linker or debug symbols: which body the declaration belongs to",
    "class_with_compile_errors": "a CodeQL database without compile errors",
    "source_with_compile_errors": "a CodeQL database without compile errors",
    "source_not_in_the_database": "a CodeQL database that has the file",
    "function_of_the_calling_code": "CodeQL query: which function has the calling code",
    "use_of_a_constructor": "peelf-index: direct calls and inlined copies",
    "use_of_a_deallocation_function": "peelf-index: direct calls and inlined copies",
    "caller_in_the_binary": "peelf-index: the name of the function with the reference",
    "caller_with_c_linkage": "linker symbols of the other linked code",
    "class_is_created": "CodeQL query: whether any code creates the class",
    "library_calls_its_inline_function": "peelf-index on every binary with the library: direct calls and inlined copies",
    "library_calls_a_function_of_the_program": "peelf-index on every binary with the library: direct calls",
    "library_calls_the_override": "peelf-index on the library, or CodeQL: which classes are created and given to a library",
    "target_of_an_open_call": "peelf-index or CodeQL query: what the calls without a complete list of targets run",
    "other_recorded_gap": "see functions_by_reason",
    "input_path": "CodeQL data flow: whether input gets here through stored data",
}
_NUMBER = {fact: number for number, fact in enumerate(FACTS, 1)}
_NAMES = ("", *FACTS)
# The beginning of the text of a gap ``callers_not_recorded``, see tables.py. Without a match: another recorded gap.
_CAUSES = (
    ("the database also has a declaration of", "declaration_not_joined"),
    ("its class or a base of it is declared in this file", "class_with_compile_errors"),
    ("compile_error", "source_with_compile_errors"), ("compilation_failed", "source_with_compile_errors"),
    ("named in ", "source_with_compile_errors"), ("named where a compile error", "source_with_compile_errors"),
    ("code that a compile error can have cost", "source_with_compile_errors"),
    ("the build compiles this file", "source_not_in_the_database"), ("the database doesn't have this file", "source_not_in_the_database"),
    ("another compiler builds this file", "source_not_in_the_database"),
    ("code calls it, and nobody knows which function", "function_of_the_calling_code"),
    ("it is a constructor, destructor or assignment", "use_of_a_constructor"),
    ("it is a deallocation function", "use_of_a_deallocation_function"),
    ("it has C linkage", "caller_with_c_linkage"),
    ("a library may call it through its base class", "class_is_created"),
    ("its body is in a header, and a library", "library_calls_its_inline_function"),
    ("the program has the body, and a library", "library_calls_a_function_of_the_program"),
)
_SKIP = 255
_ADDRESS = 254              # an edge from the code that takes an address
_OPEN = {"callback": "library_calls_its_callback", "binary_call": "target_of_a_call_in_a_binary"}
BY_CALLS, BY_CLASS, BY_ADDRESS = 1, 2, 3        # what a complete path needs: certain calls, lists of overrides, taken addresses
_LEVELS = {BY_CALLS: "certain_calls", BY_CLASS: "virtual_calls", BY_ADDRESS: "taken_addresses"}


@dataclass(slots=True)
class Paths:
    """The paths from one kind of start."""

    complete: bytearray                 # BY_CALLS, BY_CLASS or BY_ADDRESS; 0: every path misses a fact
    fact: bytearray                     # otherwise the first absent fact on a path with the fewest of them
    only: list[int]                     # bits of the facts that each of its paths needs
    sites: dict[int, set[tuple[int, int, int]]] = field(default_factory=dict)       # per fact: function, file and line


@dataclass(slots=True)
class Unknowns:
    unknown: bytearray                  # 1: the state is unknown
    bodyless: set[int]
    starts: Paths                       # from every place where the program starts
    inputs: Paths                       # only from untrusted input

    def of(self, number: int) -> tuple[str, str]:
        """The sub-state of an unknown function and its detail: how the path goes, or the absent fact."""
        if level := self.inputs.complete[number]:
            return "possible", f"input:{_LEVELS[level]}"
        if level := self.starts.complete[number]:
            return "possible", f"start:{_LEVELS[level]}"
        return "missing_fact", _NAMES[self.starts.fact[number]]

    def summary(self) -> dict[str, Any]:
        numbers_ = [number for number, unknown in enumerate(self.unknown) if unknown and number not in self.bodyless]
        counts = Counter(self.of(number) for number in numbers_)
        possible: dict[str, dict[str, int]] = {"input": {}, "start": {}}
        for (state, detail), count in sorted(counts.items()):
            if state == "possible":
                start, level = detail.split(":")
                possible[start][level] = count
        return {"possible": sum(count for (state, _), count in counts.items() if state == "possible"),
                "missing_fact": sum(count for (state, _), count in counts.items() if state != "possible"),
                "without_body": sum(self.unknown) - len(numbers_),
                "possible_from_input": possible["input"], "possible_from_another_start": possible["start"],
                "missing_facts": _ranked(self.starts, numbers_), "missing_facts_from_input": _ranked(self.inputs, numbers_)}


def _ranked(paths: Paths, functions: Iterable[int]) -> list[dict[str, Any]]:
    first: Counter[int] = Counter()
    alone: Counter[int] = Counter()
    for number in functions:
        if not paths.complete[number]:
            fact = paths.fact[number]
            first[fact] += 1
            for each in range(1, len(_NAMES)) if paths.only[number] else ():
                alone[each] += paths.only[number] >> each & 1
    return [{"fact": _NAMES[fact], "functions": count, "each_path_needs_it": alone[fact], "sites": len(paths.sites.get(fact, ())),
             "tool": FACTS[_NAMES[fact]]} for fact, count in sorted(first.items(), key=lambda item: (-item[1], item[0]))]


def unknowns(program: Program, found: Sweep) -> Unknowns:
    """Split the unknown functions of a pass without judgments."""
    return _Split(program, found).result()


class _Split:
    def __init__(self, program: Program, found: Sweep):
        self.program, self.found = program, found
        self.graph = Graph(program, Meter())
        store = program.store
        self.kinds = b"".join(kinds for kinds, in store.execute("SELECT kinds FROM calls ORDER BY source"))
        self.takes = {number: (parameters, variadic) for number, parameters, variadic in store.execute(
            "SELECT id,parameters,variadic FROM functions") if self.graph.indirect[number]}
        self.roots: dict[str, set[int]] = {}
        for number, kind in store.execute("SELECT DISTINCT function,kind FROM roots"):
            self.roots.setdefault(kind, set()).add(number)
        self.gaps = self._gaps()

    def result(self) -> Unknowns:
        order = self.found.order
        lost = bool(self.found.anywhere)
        bodyless = self.graph.bodyless
        unknown = bytearray(at not in (DATA, CERTAIN, JUDGED) and (at != NOTHING or lost or number in bodyless)
                            for number, at in enumerate(order))
        inputs = self.roots.get("untrusted_input", set())
        starts = set().union(*(functions for kind, functions in self.roots.items() if kind != "address_in_global_data"))
        in_data = self.roots.get("address_in_global_data", set())
        starts.update(number for number, at in enumerate(order) if at in (DATA, CERTAIN))      # what gets input also runs
        run, called = self._complete(starts, set(in_data), False)
        every = self._paths(run, called, False)
        taken = {number for number, level in self._taken(run)} | in_data
        held, called = self._complete(inputs, taken, True, run)
        return Unknowns(unknown, bodyless, every, self._paths(held, called, True))

    def _taken(self, run: bytearray) -> Iterable[tuple[int, int]]:
        begin, targets, kinds = self.graph.begin, self.graph.targets, self.kinds
        taken = {code for kind, code in CODES.items() if kind in ("address_taken", "data_table", "pointer_call")}
        for source, level in enumerate(run):
            if level:
                for at in range(begin[source], begin[source + 1]):
                    if kinds[at] in taken:
                        yield targets[at], level

    def _costs(self, inputs: bool) -> bytearray:
        """Per edge: 0 if nothing is missing, or the number of the absent fact, or ``_SKIP`` or ``_ADDRESS``."""
        table = bytearray(256)
        for kind, code in CODES.items():
            if kind in _OPEN:
                table[code] = _NUMBER[_OPEN[kind]]
            elif kind in ("address_taken", "data_table", "pointer_call"):
                table[code] = _ADDRESS
        table[RETURNED] = 0 if inputs else _SKIP
        table[RETURNED_POSSIBLE] = _NUMBER["input_is_handed_back"] if inputs else _SKIP
        return bytearray(self.kinds.translate(bytes(table)))

    def _complete(self, seeds: set[int], taken: set[int], inputs: bool, run: bytearray | None = None) -> tuple[bytearray, set[int]]:
        """What complete paths reach, and the numbers of arguments of the calls through pointers there.

        First only certain calls, then also virtual calls, then also calls through pointers: such a call can run each
        function whose address is taken (``taken``, and what the reached code takes) and that takes as many arguments.
        Input goes back only to callers that ``run`` says are reached themselves.
        """
        graph, targets, begin, kinds = self.graph, self.graph.targets, self.graph.begin, self.kinds
        cost = self._costs(inputs)
        level = bytearray(graph.count)
        passed: set[int] = {-1} if graph.open_calls else set()
        for now in (BY_CALLS, BY_CLASS, BY_ADDRESS):
            queue = deque(number for number in (sorted(seeds) if now == BY_CALLS else range(graph.count)) if now == BY_CALLS or level[number])
            for number in queue:
                level[number] = level[number] or now
            waiting = set(taken) if now == BY_ADDRESS else set()
            fresh = now == BY_ADDRESS and bool(passed)
            while queue or fresh:
                if not queue:
                    fresh = False
                    fit = sorted(number for number in waiting if _takes(*self.takes.get(number, (-1, 0)), passed))
                    waiting.difference_update(fit)
                    for target in fit:
                        if not level[target]:
                            level[target] = now
                            queue.append(target)
                    continue
                source = queue.popleft()
                for at in range(begin[source], begin[source + 1]):
                    target, price = targets[at], cost[at]
                    if level[target] or price == _SKIP or run and kinds[at] == RETURNED and not run[target]:
                        continue
                    if price == _ADDRESS:
                        if now == BY_ADDRESS and kinds[at] == CODES["pointer_call"]:
                            price = 0
                        elif now == BY_ADDRESS and target not in waiting and not inputs:
                            waiting.add(target)
                            fresh = True
                    if price == 0 and (now != BY_CALLS or kinds[at] < FIRST_POSSIBLE):
                        level[target] = now
                        queue.append(target)
                if now == BY_ADDRESS and source in graph.pointers and not graph.pointers[source] <= passed:
                    passed |= graph.pointers[source]
                    fresh = True
        return level, passed

    def _paths(self, complete: bytearray, passed: set[int], inputs: bool) -> Paths:
        """The absent facts on the way to everything else."""
        graph = self.graph
        cost = self._costs(inputs)
        unused = _NUMBER["call_that_uses_the_address"]
        for at, price in enumerate(cost):
            if price == _ADDRESS:
                cost[at] = 0 if _takes(*self.takes.get(graph.targets[at], (-1, 0)), passed) else unused
        gaps = dict(self.gaps)
        if not inputs:
            for number in self.roots.get("address_in_global_data", ()):
                gaps.setdefault(number, 1 << unused)
        paths = Paths(complete, bytearray(graph.count), [])
        self._first(paths, cost, gaps, inputs)
        paths.only = self._only(complete, cost, gaps, inputs)
        # Without any path from a start, a function may hand input back to it, or the sweep didn't get there at all.
        rest = _NUMBER["input_path"] if inputs else _NUMBER["other_recorded_gap" if graph.anywhere else "input_is_handed_back"]
        lost = rest if inputs or graph.anywhere or OPEN_ANYWHERE.isdisjoint(self.found.anywhere) else _NUMBER["target_of_an_open_call"]
        for number, level in enumerate(complete):
            if not level and not paths.fact[number]:
                fact = _NUMBER["source_not_in_the_database"] if number in graph.bodyless else (
                    rest if self.found.order[number] else lost)
                paths.fact[number] = fact
                paths.only[number] = 1 << fact
        return paths

    def _open(self, source: int, inputs: bool) -> Iterable[tuple[int, int]]:
        """Groups of functions that a function leads to if a fact holds: the number of the fact and of the group."""
        for name in self.graph.by_name.get(source, ()):
            yield _NUMBER["class_of_the_object"], name
        for name in self.graph.by_set.get(source, ()):
            yield _NUMBER["target_of_a_call_in_a_binary"], name

    def _callers(self, holder: int) -> Iterable[int]:
        """The callers that would get the input of a function that hands it back."""
        start, sources = self.graph.reverse
        runs = self.graph.runs
        return (caller for caller in sources[start[holder]:start[holder + 1]] if runs[caller])

    def _first(self, paths: Paths, cost: bytearray, gaps: dict[int, int], inputs: bool) -> None:
        """Visit the functions with the fewest absent facts first; each keeps the first fact on its path."""
        graph, targets, begin, fact = self.graph, self.graph.targets, self.graph.begin, paths.fact
        handed = _NUMBER["input_is_handed_back"]
        seen = bytearray(map(bool, paths.complete))
        edges: dict[int, list[tuple[int, int]]] = {}        # per fact: source and place of the edge
        places: dict[int, set[tuple[int, int, int]]] = {}
        followed: dict[int, bool] = {}      # per name: whether it leads to a function without a complete path
        climbed: set[int] = set()

        def spread(fresh: list[int]) -> list[int]:
            queue = deque(fresh)
            visited = []
            while queue:
                source = queue.popleft()
                visited.append(source)
                for at in range(begin[source], begin[source + 1]):
                    if not cost[at] and not seen[targets[at]]:
                        seen[targets[at]] = 1
                        fact[targets[at]] = fact[source]
                        queue.append(targets[at])
            return visited

        ring = [number for number, level in enumerate(seen) if level]
        first = True
        while ring:
            before = bytes(seen)
            fresh = []

            def reach(target: int, number: int, source: int) -> None:
                if not seen[target]:
                    seen[target] = 1
                    fact[target] = fact[source] or number
                    fresh.append(target)        # noqa: B023

            for source in ring:
                for at in range(begin[source], begin[source + 1]):
                    if 0 < cost[at] < _ADDRESS and not before[targets[at]]:
                        reach(targets[at], cost[at], source)
                        if first:
                            edges.setdefault(cost[at], []).append((source, at - begin[source]))
                for number, name in self._open(source, inputs):
                    if name not in followed:
                        followed[name] = any(not before[target] for target in graph.named_targets[name])
                        for target in graph.named_targets[name] if followed[name] else ():
                            reach(target, number, source)
                    if first and followed[name]:
                        places.setdefault(number, set()).add((source, -1, name))
                if inputs:
                    callers = list(self._callers(source))
                    for name in graph.names_of.get(source, ()):
                        if name not in climbed:
                            climbed.add(name)
                            callers += (caller for caller in graph.named_callers[name] if graph.runs[caller])
                    for caller in callers:
                        if not before[caller]:
                            reach(caller, handed, source)
                            if first:
                                places.setdefault(handed, set()).add((source, 0, 0))
            ring = spread(fresh)
            if first:
                first, fresh = False, []
                for number, facts in sorted(gaps.items()):
                    if not before[number]:
                        lowest = (facts & -facts).bit_length() - 1
                        places.setdefault(lowest, set()).add((number, 0, 0))
                        if not seen[number]:
                            seen[number] = 1
                            fact[number] = lowest
                            fresh.append(number)
                ring += spread(fresh)
        faulty = _NUMBER["source_with_compile_errors"]
        if self.faulty and faulty in places:
            places[faulty] = {(-1, file, line) for file, line in self.faulty}
        paths.sites = self._sites(edges, places)

    def _sites(self, edges: dict[int, list[tuple[int, int]]], places: dict[int, set[tuple[int, int, int]]]
               ) -> dict[int, set[tuple[int, int, int]]]:
        """The places in the source of these edges and of the calls that only have a name."""
        store = self.program.store
        result: dict[int, set[tuple[int, int, int]]] = {}
        for number, found in edges.items():
            of: dict[int, list[int]] = {}
            for source, at in found:
                of.setdefault(source, []).append(at)
            into = result.setdefault(number, set())
            for source, each in of.items():
                sites = numbers(store.execute("SELECT sites FROM calls WHERE source=?", (source,)).fetchone()[0])
                into.update((source, sites[3 * at], sites[3 * at + 1]) for at in each)
        for number, found in places.items():
            into = result.setdefault(number, set())
            for source in {source for source, file, _ in found if file < 0}:
                if number == _NUMBER["class_of_the_object"]:
                    into.update((source, file, line) for file, line in store.execute(
                        f"SELECT DISTINCT file,line FROM unresolved WHERE function=? AND (kind IS NULL OR kind IN "    # noqa: S608
                        f"({','.join('?' * len(BY_NAME))}))", (source, *BY_NAME)))
                else:
                    into.update((source, file, line) for file, line in store.execute(
                        "SELECT DISTINCT file,line FROM set_calls WHERE function=?", (source,)))
            into.update(place for place in found if place[1] >= 0)
        return result

    def _only(self, complete: bytearray, cost: bytearray, gaps: dict[int, int], inputs: bool) -> list[int]:
        """Per function the facts that every path to it needs, as bits. 0: complete, or different paths need different facts."""
        graph, targets, begin = self.graph, self.graph.targets, self.graph.begin
        every = (1 << len(_NAMES)) - 1
        handed = 1 << _NUMBER["input_is_handed_back"]
        only = [0 if level else every for level in complete]
        groups: dict[int, int] = {}
        climbed: dict[int, int] = {}
        queue = deque(number for number, level in enumerate(complete) if level)
        waiting = bytearray(map(bool, complete))

        def lower(number: int, bits: int) -> None:
            if (less := only[number] & bits) != only[number]:
                only[number] = less
                if not waiting[number]:
                    waiting[number] = 1
                    queue.append(number)

        for number, facts in gaps.items():
            if not complete[number]:
                # Several gaps of one function are several ways to it.
                lower(number, facts if facts & (facts - 1) == 0 else 0)
        while queue:
            source = queue.popleft()
            waiting[source] = 0
            mine = only[source]
            for at in range(begin[source], begin[source + 1]):
                if cost[at] != _SKIP and only[targets[at]]:
                    lower(targets[at], mine | 1 << cost[at] if cost[at] else mine)
            for number, name in self._open(source, inputs):
                before = groups.get(name, every)
                if (less := before & (mine | 1 << number)) != before:
                    groups[name] = less
                    for target in graph.named_targets[name]:
                        lower(target, less)
            if inputs:
                for caller in self._callers(source):
                    lower(caller, mine | handed)
                for name in graph.names_of.get(source, ()):
                    before = climbed.get(name, every)
                    if (less := before & (mine | handed)) != before:
                        climbed[name] = less
                        for caller in graph.named_callers[name]:
                            if graph.runs[caller]:
                                lower(caller, less)
        return [0 if bits == every else bits for bits in only]

    def _gaps(self) -> dict[int, int]:
        """The facts that a recorded gap, or nothing at all, says are absent about the callers of a function."""
        graph, store = self.graph, self.program.store
        found: dict[int, int] = {}
        own, not_lifted = graph.own, graph.own - self.program.lifted
        by_name: dict[str, list[int]] = {}
        for number, short in store.execute("SELECT id,short FROM functions"):
            if number in own:
                by_name.setdefault(short, []).append(number)
        # The files or places with compile errors, whose calls the other gaps of this fact are about.
        self.faulty: set[tuple[int, int]] = set()
        for kind, function, file, name, detail, line in store.execute(
                "SELECT DISTINCT kind,function,file,name,detail,line FROM gaps WHERE kind<>'source_file_not_compiled'"):
            if GAPS[kind] != OWN:
                continue
            fact = "caller_in_the_binary" if kind == "caller_not_named_in_binary" else next(
                (fact for start, fact in _CAUSES if (detail or "").startswith(start)), "other_recorded_gap")
            functions: Iterable[int]
            if fact == "source_with_compile_errors" and " compile error can have cost" in detail:
                self.faulty.add((file, line))
            if name:
                functions = by_name.get(short_name(name), ())
            elif function >= 0:
                functions = (function,)
            elif file:
                if fact == "source_with_compile_errors":
                    self.faulty.add((file, 0))
                functions = {number for number, in store.execute("SELECT id FROM functions WHERE file=?", (file,))}
            else:
                continue
            for number in (not_lifted if kind == "callers_not_recorded" else own).intersection(functions):
                found[number] = found.get(number, 0) | 1 << _NUMBER[fact]
        for number in graph.own - found.keys():
            found[number] = 1 << _NUMBER["other_recorded_gap"]
        for number in graph.virtual:
            found[number] = found.get(number, 0) | 1 << _NUMBER["library_calls_the_override"]
        return found


__all__ = ["FACTS", "Paths", "Unknowns", "unknowns"]
