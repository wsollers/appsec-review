"""Chooses the stored paths of a program that has more of them than may be stored.

Every start function of the program gets one path before any gets a second one, and where that is too much, each
sender, language and folder gets its part. Tools, scripts and tests come last, with at most a quarter of the room
as long as the program itself has something to store.

The work is done over arrays, because a large program has millions of functions and calls: one search backwards
from all sinks gives the number of calls from each function to the nearest sink, and the searches from the starts
never leave the ways that still reach one.

A path may return data to a caller only before its first call (``flow_direction``). A search therefore moves over
states, not functions: each function counts once before and once after the first call. The state of function ``f``
is ``f`` before it and ``f + graph.nodes`` after it, and what follows from the first always includes what follows
from the second.
"""
from __future__ import annotations

from array import array
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
import itertools
from typing import NamedTuple

from appsec_review.jobs.job_code_graph_index.flow_direction import STEP_CALL, STEP_KEEP, STEP_RETURN, STEP_UNKNOWN

NO_SINK = 255
MAX_CALLS = 15   # A path has at most 16 edges, and the last one may lead to a sink of the function itself.
MAX_FOLDERS = 12
FIRST_SUPPORT_RANK = 6
SUPPORT_FOLDERS = frozenset({
    "benchmark", "benchmarks", "demo", "demos", "example", "examples", "sample", "samples", "script", "scripts",
    "test", "testing", "tests", "tool", "tools", "unittest", "unittests"})
# An edge mark, from the low bits: the edge leads into a sink of the function itself and is no call, its step class,
# its tier, and if nothing proves the call. An edge with a lower ``mark >> _PREFERENCE`` is the better one.
_FREE = 1
_STEP, _STEPS = 1, 3
_PREFERENCE = 3
_WEAK = 128


class StartFunction(NamedTuple):
    """One function definition. ``rank`` 0 comes first; ``positions`` are all its nodes in the graph.

    Ranks from ``FIRST_SUPPORT_RANK`` on are those of tools, scripts and tests. ``groups`` are what limited room
    is shared over, the most important first: sender, language, then the folders.
    """

    positions: tuple[int, ...]
    rank: int
    groups: tuple[str, ...]


class ChosenPath(NamedTuple):
    positions: tuple[int, ...]
    edges: tuple[int, ...]


def is_support_code(path: str) -> bool:
    """If a folder of this path says that the file is a tool, a script, a test or an example."""
    return not SUPPORT_FOLDERS.isdisjoint(path.lower().split("/")[:-1])


def edge_mark(tier: int, *, free: bool, step: int) -> int:
    """What the selection has to know of an edge: how good its source is, its step class and if it is a call."""
    weak = step in (STEP_RETURN, STEP_UNKNOWN)
    return weak * _WEAK + (tier << _PREFERENCE) + (step << _STEP) + free


class GroupedEdges:
    """The numbers of the edges at each node, in the order of the numbers."""

    __slots__ = ("order", "starts")

    def __init__(self, ends: array[int], nodes: int) -> None:
        self.starts = array("Q", bytes(8 * (nodes + 1)))
        for end in ends:
            self.starts[end + 1] += 1
        for position in range(nodes):
            self.starts[position + 1] += self.starts[position]
        self.order = array("I", bytes(4 * len(ends)))
        cursor = array("Q", self.starts)
        for number, end in enumerate(ends):
            self.order[cursor[end]] = number
            cursor[end] += 1

    def at(self, position: int) -> array[int]:
        return self.order[self.starts[position]:self.starts[position + 1]]


@dataclass(frozen=True, slots=True)
class PathGraph:
    """The edges a path may take, by number: the node positions at both ends and the ``edge_mark``."""

    nodes: int
    sources: array[int]
    targets: array[int]
    marks: array[int]
    forward: GroupedEdges
    backward: GroupedEdges


@dataclass(slots=True)
class Selection:
    paths: list[ChosenPath] = field(default_factory=list)
    # Start functions: without a path for lack of room, with a further sink that has no path for lack of room,
    # whose search for further sinks was stopped, and with a sink only behind too many calls.
    unstored: int = 0
    partly_stored: int = 0
    stopped: int = 0
    too_far: int = 0
    visited: int = 0
    inspected: int = 0


def sink_distances(graph: PathGraph, sinks: Sequence[int]) -> bytearray:
    """The calls from each state to the nearest sink, ``NO_SINK`` if none is reached. No way leads through a sink."""
    nodes = graph.nodes
    distance = bytearray([NO_SINK]) * (2 * nodes)
    sources, marks, backward = graph.sources, graph.marks, graph.backward
    # Only over these edges does a state before the first call lead anywhere that the one after it does not.
    before_call = bytearray(nodes)
    for number, mark in enumerate(marks):
        if mark >> _STEP & _STEPS in (STEP_RETURN, STEP_KEEP):
            before_call[graph.targets[number]] = 1

    def reach(position: int, calls: int) -> None:
        if distance[position] == NO_SINK:
            distance[position] = calls
            if before_call[position]:
                following.append(position)

    def reach_both(position: int, calls: int) -> None:
        reach(position, calls)
        if distance[position + nodes] == NO_SINK:
            distance[position + nodes] = calls
            following.append(position + nodes)

    following: list[int] = []
    for sink in sinks:
        reach_both(sink, 0)
    for sink in sinks:
        for number in backward.at(sink):
            if marks[number] & _FREE:
                reach_both(sources[number], 0)
    for calls in range(1, NO_SINK):
        layer, following = following, []
        if not layer:
            break
        for state in layer:
            called = state >= nodes
            for number in backward.at(state - nodes if called else state):
                step = marks[number] >> _STEP & _STEPS
                if step == STEP_CALL or step == STEP_UNKNOWN:
                    if called:
                        reach_both(sources[number], calls)
                elif not called:
                    reach(sources[number], calls)
                elif step == STEP_KEEP:
                    reach_both(sources[number], calls)
    return distance


def _state_after(state: int, number: int, graph: PathGraph) -> int | None:
    """Where an edge leads from a state, or None if a path may not take it there."""
    nodes, step = graph.nodes, graph.marks[number] >> _STEP & _STEPS
    if step == STEP_CALL or step == STEP_UNKNOWN:
        return graph.targets[number] + nodes
    if state < nodes:
        return graph.targets[number]
    return None if step == STEP_RETURN else graph.targets[number] + nodes


class _FurtherSinks:
    """The shortest path to each other sink that one start function reaches, nearest first."""

    def __init__(self, graph: PathGraph, distance: bytearray, is_sink: bytearray, start: StartFunction, known: int,
                 limit: int, states: int, edges: int) -> None:
        self.stopped = False
        self.visited = self.inspected = 0
        self._paths = self._search(graph, distance, is_sink, start, known, limit, states, edges)
        self.next = next(self._paths, None)

    def take(self) -> ChosenPath:
        path = self.next
        assert path is not None
        self.next = next(self._paths, None)
        return path

    def _search(self, graph: PathGraph, distance: bytearray, is_sink: bytearray, start: StartFunction, known: int,
                limit: int, states: int, edges: int) -> Iterator[ChosenPath]:
        nodes, marks, forward = graph.nodes, graph.marks, graph.forward
        # Each state with the edge and the state that led to it.
        came: dict[int, tuple[int, int] | None] = dict.fromkeys(start.positions)
        found = {known}
        layer = [position for position in start.positions if distance[position] <= limit]
        calls = 0
        while layer:
            following = []
            for state in layer:
                if self.visited >= states:
                    self.stopped = True
                    return
                self.visited += 1
                for number in sorted(forward.at(state % nodes), key=lambda number: marks[number] >> _PREFERENCE):
                    if self.inspected >= edges:
                        self.stopped = True
                        return
                    self.inspected += 1
                    after = _state_after(state, number, graph)
                    if after is None or calls + (not marks[number] & _FREE) + distance[after] > limit:
                        continue
                    target = after % nodes
                    if is_sink[target]:
                        if target not in found:
                            found.add(target)
                            came[after] = number, state
                            yield _path_to(after, came, graph)
                    elif after not in came and target not in came:
                        came[after] = number, state
                        following.append(after)
            layer = following
            calls += 1


def _path_to(state: int, came: dict[int, tuple[int, int] | None], graph: PathGraph) -> ChosenPath:
    positions, edges = [state % graph.nodes], []
    while (step := came[state]) is not None:
        number, state = step
        positions.append(state % graph.nodes)
        edges.append(number)
    return ChosenPath(tuple(reversed(positions)), tuple(reversed(edges)))


def _nearest(graph: PathGraph, distance: bytearray, is_sink: bytearray, start: StartFunction) -> ChosenPath:
    """The path to the nearest sink. Of several, edges with the better source win."""
    state = min(start.positions, key=lambda place: distance[place])
    positions, edges = [state], []
    while not is_sink[state % graph.nodes]:
        left = distance[state]
        _preference, number, state = min(
            (graph.marks[number] >> _PREFERENCE, number, after)
            for number in graph.forward.at(state % graph.nodes)
            if (after := _state_after(state, number, graph)) is not None
            and (distance[after] == left - 1 if left else graph.marks[number] & _FREE))
        positions.append(state % graph.nodes)
        edges.append(number)
    return ChosenPath(tuple(positions), tuple(edges))


def spread(numbers: Sequence[int], starts: Sequence[StartFunction], room: int, level: int = 0) -> list[int]:
    """``numbers``, or as many as there is room for: equal parts for each group, and in these for theirs."""
    if len(numbers) <= room:
        return list(numbers)
    groups: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for number in numbers:
        groups[starts[number].groups[level:level + 1]].append(number)
    if groups.keys() == {()}:
        return [numbers[index * len(numbers) // room] for index in range(room)]
    chosen: list[int] = []
    # The small groups first: what they leave goes to the larger ones.
    for left, own in zip(range(len(groups), 0, -1), sorted(groups.values(), key=len), strict=True):
        chosen += spread(own, starts, -(-(room - len(chosen)) // left), level + 1)
    return sorted(chosen)


def select_paths(graph: PathGraph, starts: Sequence[StartFunction], sinks: Sequence[int], distance: bytearray, *,
                 max_hops: int, max_paths: int, states: int, states_each: int, edges: int) -> Selection:
    """At most ``max_paths`` paths, in rounds: in each, every start in the order of rank gets one more.

    ``distance`` is that of ``sink_distances``. ``states`` and ``edges`` bound the search for further sinks in
    total, in equal parts for each start, and ``states_each`` that of one start.
    """
    result = Selection()
    paths = result.paths
    limit = min(max_hops, MAX_CALLS)
    is_sink = bytearray(graph.nodes)
    for sink in sinks:
        is_sink[sink] = 1
    without: dict[int, list[int]] = defaultdict(list)
    for number, start in enumerate(starts):
        near = min(distance[position] for position in start.positions)
        if near <= limit:
            without[start.rank].append(number)
        elif near != NO_SINK:
            result.too_far += 1
    searches: dict[int, dict[int, _FurtherSinks]] = {rank: {} for rank in sorted(without)}
    share = max(1, min(max_paths, sum(map(len, without.values()))))
    states_each, edges_each = min(states_each, max(1, states // share)), max(1, edges // share)

    def more(rank: int) -> list[int]:
        return [number for number, search in searches[rank].items() if search.next is not None]

    before, support = -1, 0
    while before < len(paths) < max_paths:
        before = len(paths)
        for rank in searches:
            begin, end = len(paths), max_paths
            if rank >= FIRST_SUPPORT_RANK and any(more(other) for other in searches if other < FIRST_SUPPORT_RANK):
                end = min(max_paths, begin + max(0, -(-max_paths // 4) - support))
            further = more(rank)
            first = spread(without[rank], starts, end - len(paths))
            for number in first:
                path = _nearest(graph, distance, is_sink, starts[number])
                paths.append(path)
                searches[rank][number] = _FurtherSinks(graph, distance, is_sink, starts[number], path.positions[-1],
                                                       limit, states_each, edges_each)
            without[rank] = sorted({*without[rank]}.difference(first))
            for number in spread(further, starts, end - len(paths)):
                paths.append(searches[rank][number].take())
            if rank >= FIRST_SUPPORT_RANK:
                support += len(paths) - begin
    result.unstored = sum(map(len, without.values()))
    for search in itertools.chain.from_iterable(own.values() for own in searches.values()):
        result.partly_stored += search.next is not None
        result.stopped += search.stopped
        result.visited += search.visited
        result.inspected += search.inspected
    return result


__all__ = ["FIRST_SUPPORT_RANK", "MAX_CALLS", "MAX_FOLDERS", "NO_SINK", "ChosenPath", "GroupedEdges", "PathGraph",
           "Selection", "StartFunction", "edge_mark", "is_support_code", "select_paths", "sink_distances", "spread"]
