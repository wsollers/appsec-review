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

The first path of a start has no weak edge if there is such a path, also if it is longer: a weak edge is a call known
only by its name, a step back to a caller or one that nothing says a run takes.

Many starts reach the same few sinks in widely used helpers, and those are often the nearest. Each start therefore
looks at several sinks and takes the one whose function has the fewest paths so far.

What a start finds first can all be of one common kind. Each sink therefore has a class, a language with a kind of
sink, and every class that a start reaches within the call limit gets a path before the room goes to more paths of
the others. One search from all starts at once gives the nearest start of every sink, whatever its class, so this
needs no budget that could hide a sink. It is repeated from the starts that were not used, for other starts of the
same sinks. If room is short, the rules hold in this order:

1. No more than ``max_paths`` paths, and tools, scripts and tests get at most a quarter of them. A class takes a path
   from these only if no other start reaches it.
2. Each class gets one path. If there are more classes than places, each language gets one in turn, and the classes
   with the better starts come first. The path is the first one of its start where possible. If not, because it has a
   weak edge that the start can do without or the start already shows another class, it takes the place of another
   start; that is allowed for half of the room.
3. Each start gets one path.
4. Each class gets up to its share, if it has that many: a quarter of the room divided by the number of classes.
   Different starts count more than different functions with a sink, and these more than further sinks. Until a class
   has its share, starts also prefer it among the sinks they look at.
5. The rounds go on for all starts.
"""
from __future__ import annotations

from array import array
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
import itertools
import sys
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
LOOK_AHEAD = 64   # The sinks a start chooses from.
WEAK_COST = 8   # A path with a weak edge is chosen as if the function of its sink already had so many paths more.
SWEEPS = 3   # How often starts that were not used yet are searched for the classes.
# Why a class of sinks has no stored path, or none without a weak edge.
NO_START, TOO_FAR, NO_ROOM, WEAK_ONLY = "no_start", "too_far", "no_room", "weak_only"

SinkClass = tuple[str, str]   # The language and the kind of sink.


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


def edge_mark(tier: int, *, free: bool, step: int, name_only: bool = False) -> int:
    """What the selection has to know of an edge: how good its source is, its step class and if it is a call."""
    weak = name_only or step in (STEP_RETURN, STEP_UNKNOWN)
    return weak * _WEAK + (tier << _PREFERENCE) + (step << _STEP) + free


def is_weak_mark(mark: int) -> bool:
    return bool(mark & _WEAK)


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


def sink_distances(graph: PathGraph, sinks: Sequence[int], avoid: int = 0) -> bytearray:
    """The calls from each state to the nearest sink, ``NO_SINK`` if none is reached. No way leads through a sink.

    ``avoid`` is a bit of the edge marks; edges with it are left out.
    """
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
            if marks[number] & _FREE and not marks[number] & avoid:
                reach_both(sources[number], 0)
    for calls in range(1, NO_SINK):
        layer, following = following, []
        if not layer:
            break
        for state in layer:
            called = state >= nodes
            for number in backward.at(state - nodes if called else state):
                if marks[number] & avoid:
                    continue
                step = marks[number] >> _STEP & _STEPS
                if step == STEP_CALL or step == STEP_UNKNOWN:
                    if called:
                        reach_both(sources[number], calls)
                elif not called:
                    reach(sources[number], calls)
                elif step == STEP_KEEP:
                    reach_both(sources[number], calls)
    return distance


def _is_weak(path: ChosenPath, marks: Sequence[int]) -> bool:
    return any(marks[number] & _WEAK for number in path.edges)


def _holder(path: ChosenPath, marks: Sequence[int]) -> int:
    """The function that the sink is in, or the sink where a call leads to it."""
    return path.positions[-2 if path.edges and marks[path.edges[-1]] & _FREE else -1]


def _state_after(state: int, number: int, graph: PathGraph) -> int | None:
    """Where an edge leads from a state, or None if a path may not take it there."""
    nodes, step = graph.nodes, graph.marks[number] >> _STEP & _STEPS
    if step == STEP_CALL or step == STEP_UNKNOWN:
        return graph.targets[number] + nodes
    if state < nodes:
        return graph.targets[number]
    return None if step == STEP_RETURN else graph.targets[number] + nodes


@dataclass(slots=True)
class _Use:
    """How often the stored paths end in each function, file and class. A class below ``share`` is preferred."""

    marks: Sequence[int]
    file_of: Callable[[int], str]
    class_of: Mapping[int, SinkClass]
    share: int
    counts: Counter[int | str | SinkClass] = field(default_factory=Counter)

    def add(self, path: ChosenPath) -> None:
        holder = _holder(path, self.marks)
        self.counts.update((holder, self.file_of(holder), self.class_of[path.positions[-1]]))

    def cost(self, path: ChosenPath) -> tuple[bool, int, int]:
        holder = _holder(path, self.marks)
        return (self.counts[self.class_of[path.positions[-1]]] >= self.share,
                self.counts[holder] + _is_weak(path, self.marks) * WEAK_COST, self.counts[self.file_of(holder)])


class _Sinks:
    """One path from a start function to each sink it reaches: the nearest first, those without a weak edge before.

    ``planned`` are paths chosen for their class. They stand for their sinks.
    """

    def __init__(self, graph: PathGraph, distances: Sequence[tuple[int, bytearray]], is_sink: bytearray,
                 start: StartFunction, nearest: ChosenPath, planned: Sequence[ChosenPath], limit: int, states: int,
                 edges: int) -> None:
        self.stopped = False
        self.visited = self.inspected = 0
        self._marks = graph.marks
        found = {path.positions[-1] for path in planned}
        first = [] if nearest.positions[-1] in found else [nearest]
        found.add(nearest.positions[-1])
        self._paths = itertools.chain(first, itertools.chain.from_iterable(
            self._search(graph, avoid, distance, is_sink, start, found, limit, states, edges)
            for avoid, distance in distances))
        self.waiting = [*planned, *itertools.islice(self._paths, LOOK_AHEAD)]

    def best(self, use: _Use, *, sure: bool) -> ChosenPath:
        """The best path by what is stored so far; if ``sure``, one without a weak edge."""
        return min(self.waiting, key=lambda path: (sure and _is_weak(path, self._marks), *use.cost(path)))

    def take(self, path: ChosenPath, use: _Use) -> ChosenPath:
        self.waiting.remove(path)
        self.waiting += itertools.islice(self._paths, 1)
        use.add(path)
        return path

    def _search(self, graph: PathGraph, avoid: int, distance: bytearray, is_sink: bytearray, start: StartFunction,
                found: set[int], limit: int, states: int, edges: int) -> Iterator[ChosenPath]:
        nodes, marks, forward = graph.nodes, graph.marks, graph.forward
        # Each state with the edge and the state that led to it.
        came: dict[int, tuple[int, int] | None] = dict.fromkeys(start.positions)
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
                    if marks[number] & avoid:
                        continue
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


def _nearest(graph: PathGraph, avoid: int, distance: bytearray, is_sink: bytearray,
             start: StartFunction) -> ChosenPath:
    """The path to the nearest sink without an edge to ``avoid``. Of several, edges with the better source win."""
    state = min(start.positions, key=lambda place: distance[place])
    positions, edges = [state], []
    while not is_sink[state % graph.nodes]:
        left = distance[state]
        _preference, number, state = min(
            (graph.marks[number] >> _PREFERENCE, number, after)
            for number in graph.forward.at(state % graph.nodes)
            if not graph.marks[number] & avoid and (after := _state_after(state, number, graph)) is not None
            and (distance[after] == left - 1 if left else graph.marks[number] & _FREE))
        positions.append(state % graph.nodes)
        edges.append(number)
    return ChosenPath(tuple(positions), tuple(edges))


def spread(numbers: Sequence[int], starts: Sequence[StartFunction], room: int, level: int = 0,
           held: AbstractSet[int] = frozenset()) -> list[int]:
    """``numbers``, or as many as there is room for: equal parts for each group, and in these for theirs.

    Those in ``held``, which must not be more than there is room for, are always chosen and count for their group.
    """
    if len(numbers) <= room:
        return list(numbers)
    groups: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for number in numbers:
        groups[starts[number].groups[level:level + 1]].append(number)
    if groups.keys() == {()}:
        kept, free = [number for number in numbers if number in held], [n for n in numbers if n not in held]
        room -= len(kept)
        return sorted(kept + [free[index * len(free) // room] for index in range(room)])
    chosen: list[int] = []
    later = sum(number in held for number in numbers)
    # The small groups first: what they leave goes to the larger ones.
    for left, own in zip(range(len(groups), 0, -1), sorted(groups.values(), key=len), strict=True):
        kept_here, free_room = sum(number in held for number in own), room - len(chosen)
        later -= kept_here
        chosen += spread(own, starts, min(max(kept_here, -(-free_room // left)), free_room - later), level + 1, held)
    return sorted(chosen)


def _first_ways(graph: PathGraph, roots: Iterable[int], is_sink: bytearray, avoid: int, distance: bytes | bytearray,
                limit: int) -> tuple[array[int], dict[int, tuple[int, int, int]]]:
    """One search from all ``roots`` at once: how it came to each state, and for each sink the fewest calls to it.

    For a state that is the edge and if a call came before it, as one number, 1 for a root and 0 if nothing leads
    there. For a sink it is the calls, the last edge and the state before it. Of several roots, the first one wins.
    """
    nodes, marks, forward = graph.nodes, graph.marks, graph.forward
    came = array("I", bytes(8 * nodes))
    found: dict[int, tuple[int, int, int]] = {}
    layer = list(dict.fromkeys(roots))
    for root in layer:
        came[root] = 1
    calls = 0
    while layer:
        following = []
        for state in layer:
            called = state >= nodes
            for number in sorted(forward.at(state % nodes), key=lambda number: marks[number] >> _PREFERENCE):
                if marks[number] & avoid or (after := _state_after(state, number, graph)) is None:
                    continue
                target = after % nodes
                if is_sink[target]:
                    needed = calls + (not marks[number] & _FREE)
                    if needed <= limit and (target not in found or needed < found[target][0]):
                        found[target] = needed, number, state
                elif not came[after] and not came[target] and calls + 1 + distance[after] <= limit:
                    came[after] = 2 * number + called + 2
                    following.append(after)
        layer = following
        calls += 1
    return came, found


def _way(graph: PathGraph, came: array[int], sink: int, number: int, state: int) -> ChosenPath:
    """The path of ``_first_ways`` to a sink, from the last edge and the state before it."""
    positions, edges = [sink, state % graph.nodes], [number]
    while (step := came[state]) != 1:
        number, called = divmod(step - 2, 2)
        state = graph.sources[number] + called * graph.nodes
        positions.append(state % graph.nodes)
        edges.append(number)
    return ChosenPath(tuple(reversed(positions)), tuple(reversed(edges)))


class _Plan:
    """Paths for each class of sinks, up to ``share`` of them, the most important first.

    ``firsts`` are those that are the first path of their start.
    """

    def __init__(self, graph: PathGraph, starts: Sequence[StartFunction], class_of: Mapping[int, SinkClass],
                 is_sink: bytearray, distances: Sequence[tuple[int, bytearray]], limit: int, share: int) -> None:
        self.paths: dict[SinkClass, list[tuple[int, ChosenPath]]] = {key: [] for key in sorted(set(class_of.values()))}
        self.firsts: dict[int, ChosenPath] = {}
        self._graph, self._starts, self._class_of = graph, starts, class_of
        self._sure = distances[0][1]
        self._limit = limit
        self._holders: set[tuple[SinkClass, int]] = set()
        self._pairs: set[tuple[int, int]] = set()
        reaching = [number for number, start in enumerate(starts)
                    if min(distances[-1][1][position] for position in start.positions) <= limit]
        reaching.sort(key=lambda number: starts[number].rank)
        support = [number for number in reaching if starts[number].rank >= FIRST_SUPPORT_RANK]
        for numbers, most, sweeps in ((reaching[:len(reaching) - len(support)], share, SWEEPS), (support, 1, 1)):
            known: set[int] = set()
            for avoid, distance in distances:
                ways: dict[SinkClass, list[tuple[int, ChosenPath]]] = defaultdict(list)
                for sweep in range(sweeps if avoid else 1):
                    wanted = {key for key, paths in self.paths.items() if len(paths) < most}
                    own = [number for number in numbers if not sweep or number not in self.firsts]
                    if not wanted or not own:
                        break
                    number_at = {position: number for number in own for position in starts[number].positions}
                    came, found = _first_ways(graph, number_at, is_sink, avoid, distance, limit)
                    more: dict[SinkClass, list[tuple[int, ChosenPath]]] = defaultdict(list)
                    for sink, (_calls, edge, state) in sorted(found.items(), key=lambda item: (item[1][0], item[0])):
                        if class_of[sink] in wanted and (avoid or sink not in known):
                            path = _way(graph, came, sink, edge, state)
                            more[class_of[sink]].append((number_at[path.positions[0]], path))
                    if avoid:
                        known.update(found)
                    before = len(self.firsts)
                    for new_holder in (True, False):
                        self._pick(more, most, new_start=True, new_holder=new_holder)
                    for key, own_ways in more.items():
                        ways[key] += own_ways
                    if len(self.firsts) == before:
                        break
                for new_holder in (True, False):
                    self._pick(ways, most, new_start=False, new_holder=new_holder)

    def _may_be_first(self, number: int, path: ChosenPath) -> bool:
        return number not in self.firsts and (
            not _is_weak(path, self._graph.marks)
            or min(self._sure[position] for position in self._starts[number].positions) > self._limit)

    def _pick(self, ways: Mapping[SinkClass, Sequence[tuple[int, ChosenPath]]], most: int, *, new_start: bool,
              new_holder: bool) -> None:
        """Plans one path for each class in turn, those with the fewest ways first, until none has another."""
        waiting = {key: iter(ways[key]) for key in sorted(ways, key=lambda key: (len(ways[key]), key))}
        while waiting:
            for key in list(waiting):
                for number, path in waiting[key] if len(self.paths[key]) < most else ():
                    holder = key, _holder(path, self._graph.marks)
                    pair, first = (number, path.positions[-1]), self._may_be_first(number, path)
                    if pair in self._pairs or new_start and not first or new_holder and holder in self._holders:
                        continue
                    self.paths[key].append((number, path))
                    self._pairs.add(pair)
                    self._holders.add(holder)
                    if first:
                        self.firsts[number] = path
                    break
                else:
                    del waiting[key]

    def held(self, max_paths: int) -> tuple[set[int], dict[int, list[ChosenPath]]]:
        """The starts that must have a path so that each class has one, and the paths they need beyond their first."""
        ranks = [start.rank for start in self._starts]
        nearest = sorted((ranks[paths[0][0]], _is_weak(paths[0][1], self._graph.marks), len(paths[0][1].edges), key)
                         for key, paths in self.paths.items() if paths)
        turn: Counter[str] = Counter()
        order = []
        for rank, _weak, _length, key in nearest:
            order.append((rank >= FIRST_SUPPORT_RANK, turn[key[0]], len(order), key))
            turn[key[0]] += 1
        tools_room = -(-max_paths // 4) if any(rank < FIRST_SUPPORT_RANK for rank in ranks) else max_paths
        held: set[int] = set()
        further: dict[int, list[ChosenPath]] = defaultdict(list)
        stored = beyond = tools = 0
        for support, _turn, _place, key in sorted(order):
            number, path = self.paths[key][0]
            extra = self.firsts.get(number) is not path
            needed = (number not in held) + extra
            if (stored + needed > max_paths or support and tools + needed > tools_room
                    or extra and beyond >= max(1, max_paths // 2)):
                continue
            held.add(number)
            if extra:
                further[number].append(path)
            stored += needed
            beyond += extra
            tools += support * needed
        return held, further


@dataclass(frozen=True, slots=True)
class ClassGap:
    """Why a class has no good stored path, and the fewest calls to it from any start, whatever the call limit.

    ``sure_calls`` counts only ways without a weak edge. None if there is no way.
    """

    reason: str
    calls: int | None = None
    sure_calls: int | None = None


def class_gaps(graph: PathGraph, roots: Collection[int], class_of: Mapping[int, SinkClass],
               stored: Mapping[int, bool], limit: int) -> dict[SinkClass, ClassGap]:
    """The classes without a stored path, or with weak ones only. ``stored`` says of a sink if it has another one."""
    have = {class_of[sink] for sink in stored}
    missing = set(class_of.values()) - {class_of[sink] for sink, sure in stored.items() if sure}
    if not missing:
        return {}
    is_sink = bytearray(graph.nodes)
    for sink in class_of:
        is_sink[sink] = 1
    fewest: list[dict[SinkClass, int]] = []
    for avoid in (0, _WEAK):
        _came, found = _first_ways(graph, roots, is_sink, avoid, bytes(2 * graph.nodes), sys.maxsize)
        calls_to: dict[SinkClass, int] = {}
        for sink, (calls, _edge, _state) in found.items():
            calls_to[class_of[sink]] = min(calls, calls_to.get(class_of[sink], calls))
        fewest.append(calls_to)
    gaps = {}
    for key in sorted(missing):
        near = fewest[0].get(key)
        reason = (WEAK_ONLY if key in have else NO_START if near is None else TOO_FAR if near > limit else NO_ROOM)
        gaps[key] = ClassGap(reason, near, fewest[1].get(key))
    return gaps


def select_paths(graph: PathGraph, starts: Sequence[StartFunction], sinks: Sequence[int], distance: bytearray, *,
                 max_hops: int, max_paths: int, states: int, states_each: int, edges: int,
                 file_of: Callable[[int], str] = lambda _position: "",
                 class_of: Mapping[int, SinkClass] | None = None) -> Selection:
    """At most ``max_paths`` paths, in rounds: in each, every start in the order of rank gets one more.

    ``file_of`` gives the file of a node, over which paths are spread as well as over the functions with a sink.
    ``class_of`` gives the class of each sink; without it they are all of one.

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
    proven = sink_distances(graph, sinks, _WEAK)
    distances = (_WEAK, proven), (0, distance)
    class_of = dict.fromkeys(sinks, ("", "")) if class_of is None else class_of
    classes = len(set(class_of.values()))
    use = _Use(graph.marks, file_of, class_of, max(1, max_paths // 4 // max(1, classes)))
    # With one class the rounds alone do what the plan is for.
    plan = _Plan(graph, starts, class_of if classes > 1 else {}, is_sink, distances, limit, use.share)
    held, beyond_first = plan.held(max_paths)
    planned: dict[int, list[ChosenPath]] = defaultdict(list)
    for number, path in itertools.chain.from_iterable(plan.paths.values()):
        planned[number].append(path)
    reserved = Counter(starts[number].rank for number in itertools.chain(
        held, (number for number, further in beyond_first.items() for _path in further)))
    searches: dict[int, dict[int, _Sinks]] = {rank: {} for rank in sorted(without)}
    share = max(1, min(max_paths, sum(map(len, without.values()))))
    states_each, edges_each = min(states_each, max(1, states // share)), max(1, edges // share)

    def more(rank: int) -> list[int]:
        return [number for number, search in searches[rank].items() if search.waiting]

    before, support = -1, 0
    while before < len(paths) < max_paths:
        first_round, before = before < 0, len(paths)
        for rank in searches:
            del reserved[rank]
            begin, end = len(paths), max_paths - reserved.total()
            if rank >= FIRST_SUPPORT_RANK and any(more(other) for other in searches if other < FIRST_SUPPORT_RANK):
                end = min(end, begin + max(0, -(-max_paths // 4) - support - reserved.total()))
            further = more(rank)
            must = {number for number in without[rank] if number in held}
            room = end - len(paths) - sum(len(beyond_first.get(number, ())) for number in must)
            own = [number for number in plan.firsts if starts[number].rank == rank and number not in must]
            must.update(own[:max(0, room // 4 - len(must))] if first_round else ())
            first = spread(without[rank], starts, room, held=must)
            for number in first:
                sure = min(proven[position] for position in starts[number].positions) <= limit
                nearest = _nearest(graph, *distances[not sure], is_sink, starts[number])
                search = searches[rank][number] = _Sinks(graph, distances, is_sink, starts[number], nearest,
                                                         planned[number], limit, states_each, edges_each)
                paths.append(search.take(plan.firsts.get(number) or search.best(use, sure=sure), use))
                paths += [search.take(path, use) for path in beyond_first.get(number, ())]
            without[rank] = sorted({*without[rank]}.difference(first))
            for number in spread(further, starts, end - len(paths)):
                paths.append(searches[rank][number].take(searches[rank][number].best(use, sure=False), use))
            if rank >= FIRST_SUPPORT_RANK:
                support += len(paths) - begin
        if first_round:
            in_turn = itertools.chain.from_iterable(itertools.zip_longest(*plan.paths.values()))
            for number, path in filter(None, in_turn):
                search = searches[starts[number].rank].get(number)
                if (search is not None and path in search.waiting and starts[number].rank < FIRST_SUPPORT_RANK
                        and use.counts[class_of[path.positions[-1]]] < use.share and len(paths) < max_paths):
                    paths.append(search.take(path, use))
    result.unstored = sum(map(len, without.values()))
    for search in itertools.chain.from_iterable(own.values() for own in searches.values()):
        result.partly_stored += bool(search.waiting)
        result.stopped += search.stopped
        result.visited += search.visited
        result.inspected += search.inspected
    return result


__all__ = ["FIRST_SUPPORT_RANK", "MAX_CALLS", "MAX_FOLDERS", "NO_ROOM", "NO_SINK", "NO_START", "TOO_FAR", "WEAK_ONLY",
           "ChosenPath", "ClassGap", "GroupedEdges", "PathGraph", "Selection", "SinkClass", "StartFunction", "class_gaps",
           "edge_mark", "is_support_code", "is_weak_mark", "select_paths", "sink_distances", "spread"]
