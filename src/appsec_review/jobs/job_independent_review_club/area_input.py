"""Where outside input is known to enter or reach the areas of the club's board, and the work order that follows from it.

This only orders the areas and tells the reviewers what is known. A missing route proves nothing, so no area is left out for it.
Each kind of area (``GROUPS``) has a share of the places at every length of the list, because the list can be cut anywhere.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, replace
from fractions import Fraction
from pathlib import Path
import sqlite3
from typing import Any

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.jobs.job_independent_review_club.message_handlers import MessageHandlers
from appsec_review.jobs.job_independent_review_club.same_source import FirstCopies
from appsec_review.reachability.input_routes import DECLARED, FAR, LOCAL, PASSED_ON, READ, Entry, Route, Routes, compiles, rank
from appsec_review.reachability.query import View
from appsec_review.reachability.sweep import CERTAIN, DATA
from appsec_review.retrieval.input_routes import NO_ROUTE, reading
from appsec_review.review.independent_club import ComponentBoardItem
from appsec_review.review.source_windows import never_shown

FROM_REMOTE, FROM_LOCAL, FROM_PASSED_ON, NO_KNOWN_ROUTE, NOT_COVERED = (
    "network, other process or unknown source", "file, command line or environment", "data passed on", "no known route",
    "not covered by the index")
#: The kinds of areas and their parts of the places. A kind that has no area left leaves its part to the others. An area that
#: both a network and a file get to waits in both kinds; data passed on counts only for areas that nothing else is known to reach.
#: Nothing was measured for areas that are in no build of the index, so they get the part that they have of all areas.
GROUPS = {FROM_REMOTE: 6, FROM_LOCAL: 2, FROM_PASSED_ON: 1, NO_KNOWN_ROUTE: 1, NOT_COVERED: 0}
_PLACES = 3                     # entry places that a hint names
_NAME = 120
_NATIVE = (".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".tpp", ".ixx", ".cppm")
_NOT_COVERED = ("No index of outside-input routes covers this area: it only has the files that a C or C++ build "
                "compiles, and can be missing for a build. Nothing is known about how input gets here.")


@dataclass(frozen=True, slots=True)
class Way:
    """The way of outside input to an area that counts for the order: an established one before any that is only possible."""

    group: str
    distance: int                               # calls from where the input comes in, or is passed on, to a function of the area
    exact: bool = True                          # every step to that function is established
    callers: int = 0                            # calls of that function in the whole program
    start: str = ""                             # the file where the input enters the area itself, else the function where it came in

    @property
    def order(self) -> tuple[bool, int, int]:
        """A function that is called from everywhere is a helper, which says little about the area: 10 callers count as one more
        call, 100 as two. Where the input comes in, the number of callers doesn't matter."""
        return not self.exact, self.distance and self.distance + len(str(self.callers)) - 1, self.distance


@dataclass(frozen=True, slots=True)
class AreaInput:
    hint: tuple[str, ...] = ()
    ways: tuple[Way, ...] = ()                  # in the order of GROUPS
    covered: bool = False                       # a build of the index compiles a file of the area
    turn: str = ""                              # the kind whose turn gave the area its place in the work order
    handles_messages: bool = False              # the program declares a function in the area as the handler of a remote message

    @property
    def group(self) -> str:
        return self.ways[0].group if self.ways else NO_KNOWN_ROUTE if self.covered else NOT_COVERED

    @property
    def distance(self) -> int | None:
        return self.ways[0].distance if self.ways else None


def by_outside_input(
    run_root: Path, items: Sequence[ComponentBoardItem], exposure: Sequence[Any] | None = None, *,
    builds: Sequence[Routes] | None = None, copies: FirstCopies | None = None, messages: MessageHandlers | None = None,
) -> tuple[list[ComponentBoardItem], Mapping[str, AreaInput], list[str]]:
    """``items`` with hints and in the new order, what is known of each area by its id, and what is missing.

    ``exposure`` has a sort key for each item, the most exposed one first; without it their order counts. Without the index the
    items keep their order. In both cases the areas that repeat the source of an earlier one come last, and ``copies`` has them
    afterwards. ``builds`` replaces what the run's index job published. ``messages`` has read the source of the items.
    """
    if not items:
        return [], {}, []
    copies = copies or FirstCopies(items)
    try:
        with reading(run_root) if builds is None else nullcontext((builds, ())) as (builds, gaps):
            if not builds:
                native = any(path.lower().endswith(_NATIVE) for item in items for path in item.source_paths)
                return _as_given(items, copies), {}, list(gaps) if native else []
            known = known_input(builds, items)
            if messages is not None:
                handled = messages.areas(builds, items)
                known = [replace(found, handles_messages=at in handled) for at, found in enumerate(known)]
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise_machine_fault(exc)
        return _as_given(items, copies), {}, [f"the index of outside-input routes can't be read ({type(exc).__name__})"]
    order = turns(known, exposure, copies.take)
    ordered = [replace(items[at], outside_input=known[at].hint) for at, _group in order]
    return ordered, {items[at].area_id: replace(known[at], turn=group) for at, group in order}, list(gaps)


def _as_given(items: Sequence[ComponentBoardItem], copies: FirstCopies) -> list[ComponentBoardItem]:
    own = [copies.take(at) for at in range(len(items))]
    return [item for wanted in (True, False) for item, has_own in zip(items, own, strict=True) if has_own is wanted]


def turns(
    known: Sequence[AreaInput], exposure: Sequence[Any] | None = None, take: Callable[[int], bool] = lambda _at: True,
) -> list[tuple[int, str]]:
    """The positions of the areas in their work order, each with the kind whose turn it was.

    The kinds of areas take turns by their parts in ``GROUPS``. Within a kind, established ways come before those that are only
    possible, and short ones before long ones (``Way.order``). Areas that are equal in that and get their input from the same place
    take turns with the others, so that one place that leads everywhere doesn't fill the list; then the exposure decides. Every
    second turn of the remote kind goes to an area with a declared message handler, whatever is known of the way to it. Areas
    without a known route never get more places than a kind with one that still has areas. Areas that the index doesn't cover get
    the part of the places that they have of all areas: nothing was measured there.

    ``take`` is asked for each area whose turn it is. If it says no, the area uses up no turn and goes after all others; the areas
    there take turns in the same way.
    """
    queues: dict[str, list[tuple[Any, ...]]] = {group: [] for group in GROUPS}
    for at, found in enumerate(known):
        exposed = exposure[at] if exposure is not None else 0
        for way in found.ways or (Way(found.group, 0),):
            queues[way.group].append((way.order, exposed, at, way.start))
        if found.handles_messages and FROM_REMOTE not in {way.group for way in found.ways}:
            queues[FROM_REMOTE].append(((True, FAR, FAR), exposed, at, ""))
    waiting = {group: deque(_mixed(queue)) for group, queue in queues.items()}
    waiting[FROM_REMOTE] = deque(_alternating(waiting[FROM_REMOTE], lambda at: known[at].handles_messages))
    outside = sum(found.group == NOT_COVERED for found in known)
    used = dict.fromkeys(GROUPS, 0)
    order: list[tuple[int, str]] = []
    taken: set[int] = set()
    later: list[int] = []
    while len(taken) < len(known):
        for queue in waiting.values():
            while queue and queue[0] in taken:
                queue.popleft()
        weights = {group: Fraction(part) for group, part in GROUPS.items() if waiting[group] and part}
        if any(used[group] <= used[NO_KNOWN_ROUTE] for group in weights if group != NO_KNOWN_ROUTE):
            weights.pop(NO_KNOWN_ROUTE, None)
        if waiting[NOT_COVERED] and (not weights or (used[NOT_COVERED] + 1) * len(known) <= (len(order) + 1) * outside):
            group = NOT_COVERED
        else:
            group = min(weights, key=lambda name: (used[name] + Fraction(1, 2)) / weights[name])
        at = waiting[group].popleft()
        taken.add(at)
        if not take(at):
            later.append(at)
            continue
        order.append((at, group))
        used[group] += 1
    if later:
        later.sort()
        rest = turns([known[at] for at in later], None if exposure is None else [exposure[at] for at in later])
        order += [(later[at], group) for at, group in rest]
    return order


def _mixed(queue: Iterable[tuple[tuple[bool, int, int], Any, int, str]]) -> list[int]:
    """The areas of one kind in their order; among equally good ways the first of each start comes before the second of any."""
    seen: Counter[tuple[object, str]] = Counter()
    found = []
    for order, exposed, at, start in sorted(queue):
        found.append((order, seen[order, start], exposed, at))
        seen[order, start] += 1
    return [at for *_, at in sorted(found)]


def _alternating(areas: Iterable[int], first: Callable[[int], bool]) -> Iterator[int]:
    """One area for which ``first`` says yes, then another one, as long as there are both."""
    wanted: deque[int] = deque()
    others: deque[int] = deque()
    for at in areas:
        (wanted if first(at) else others).append(at)
    while wanted and others:
        yield wanted.popleft()
        yield others.popleft()
    yield from (*wanted, *others)


@dataclass(frozen=True, slots=True)
class _Nearest:
    distance: int
    exact: bool
    build: Routes
    function: int


def known_input(builds: Sequence[Routes], items: Sequence[ComponentBoardItem]) -> list[AreaInput]:
    """What the index knows of each area."""
    places: list[dict[int, list[Entry]]] = []
    for build in builds:
        of_function: dict[int, list[Entry]] = defaultdict(list)
        for entry in build.entries(arrivals=(DECLARED, READ)):
            of_function[entry.function].append(entry)
        places.append(of_function)
    return [_area(builds, places, item) for item in items]


def _area(builds: Sequence[Routes], places: Sequence[Mapping[int, Sequence[Entry]]], item: ComponentBoardItem) -> AreaInput:
    covered = False
    # A part of a long function can be in the area without the place in it where the input comes in.
    here: dict[tuple[object, ...], tuple[Entry, str]] = {}
    elsewhere: dict[tuple[object, ...], tuple[Entry, str]] = {}
    nearest: dict[str, _Nearest] = {}
    best: dict[str, Way] = {}
    for build, entries in zip(builds, places, strict=True):
        views = ((FROM_REMOTE, build.remote_distance, build.remote), (FROM_LOCAL, build.local_distance, build.local),
                 (FROM_PASSED_ON, build.distance, build.gate))
        for path in item.source_paths:
            ranges = [(part.start_line, part.end_line) for part in item.ranges_for(path)]
            numbers = build.inside(path, ranges)
            covered = covered or bool(numbers) or compiles(build.program, path)
            for number in numbers:
                for entry in entries.get(number, ()):
                    function = build.step(number)
                    line = entry.line if entry.path == function.path and entry.line else function.line
                    found = here if not ranges or any(first <= line <= last for first, last in ranges) else elsewhere
                    found.setdefault((entry.path, entry.line, entry.arrival, entry.source, entry.detail), (entry, function.name))
                for group, distance, view in views:
                    if distance[number] == FAR:
                        continue
                    way = _Nearest(distance[number], view.order[number] in (DATA, CERTAIN), build, number)
                    known = nearest.get(group)
                    if known is None or (way.distance, not way.exact) < (known.distance, not known.exact):
                        nearest[group] = way
                    _keep(best, (group,), build, number, view, way.distance)
                if (steps := build.near_distance[number]) != FAR and build.near.order[number] in (DATA, CERTAIN):
                    begins = entries.get(build.near.chain(number)[0], ())
                    groups = {FROM_LOCAL if entry.source in LOCAL else FROM_REMOTE for entry in begins}
                    _keep(best, groups, build, number, build.near, steps)
    group = next((name for name in GROUPS if name in nearest), NO_KNOWN_ROUTE)
    if group == NO_KNOWN_ROUTE:
        return AreaInput(("No route of outside input to this area is known. " + NO_ROUTE if covered else _NOT_COVERED,), covered=covered)
    hint = []
    if here:
        hint.append(_entry_hint(_ordered(here)))
    if elsewhere and not here:
        entry, name = _ordered(elsewhere)[0]
        hint.append(f"A part of a function that takes in outside input is in this area, and the place is in another part of it: "
                    f"{_kind(entry)} in {_place(name, entry.path, entry.line)}. Others can exist.")
    remote_place = any(entry.source not in LOCAL for entry, _name in (*here.values(), *elsewhere.values()))
    if not hint or group == FROM_REMOTE and not remote_place:
        hint.append(_route_hint(group, nearest[group]))
    ways = tuple(best[name] for name in GROUPS if name in best)
    return AreaInput(tuple(hint), ways[:-1] if len(ways) > 1 and ways[-1].group == FROM_PASSED_ON else ways, covered)


def _keep(best: dict[str, Way], groups: Iterable[str], build: Routes, number: int, view: View, distance: int) -> None:
    """Note the way of a view to a function for the kinds that had none as good."""
    way = Way("", distance, view.order[number] in (DATA, CERTAIN), build.caller_count(number))
    better = [group for group in groups if group not in best or way.order < best[group].order]
    if better:
        start = build.step(view.chain(number)[0])
        way = replace(way, start=f"{start.name} ({start.path})" if distance else start.path)
        best.update({group: replace(way, group=group) for group in better})


def _ordered(entries: Mapping[tuple[object, ...], tuple[Entry, str]]) -> list[tuple[Entry, str]]:
    return sorted(entries.values(), key=lambda found: (found[0].source in LOCAL, rank(found[0])[:4], found[0].detail, found[1]))


def _entry_hint(entries: Sequence[tuple[Entry, str]]) -> str:
    shown = [f"{_kind(entry)} in {_place(name, entry.path, entry.line)}" for entry, name in entries[:_PLACES]]
    more = f"; {len(entries) - _PLACES} more" if len(entries) > _PLACES else ""
    return f"Outside input enters this area at {len(entries)} known place(s): {'; '.join(shown)}{more}. Others can exist."


def _route_hint(group: str, nearest: _Nearest) -> str:
    build, function = nearest.build, nearest.function
    best = next(build.routes(function, from_arrival=True))
    route = (build.nearest(function, remote=group == FROM_REMOTE) if group != FROM_PASSED_ON else None) or best
    last, exact = route.steps[-1], _exact(route)
    text = (f"Nearest known route of outside input, {len(route.steps) - 1} step(s): from {_start(route)} to "
            f"{_place(last.name, last.path, last.line)}; {'every step is exact' if exact else 'not every step is established'}.")
    if not exact and _exact(best):
        text += f" Another one, {len(best.steps) - 1} step(s) from {_start(best)}, is exact in every step."
    return text + " Others can exist."


def _start(route: Route) -> str:
    entry = route.entry
    return ("data passed on to " if entry.arrival == PASSED_ON else f"{_kind(entry)} in ") + _place(route.steps[0].name, entry.path, entry.line)


def _exact(route: Route) -> bool:
    return route.established and not any(never_shown(step.path) for step in route.steps)


def _kind(entry: Entry) -> str:
    return f"{entry.source.replace('_', ' ')} input" if entry.source else "input"


def _place(name: str, path: str, line: int) -> str:
    if never_shown(path):
        return "a file that is not shown to reviewers"
    return f"{_cut(name)} ({_cut(path)}:{line})"


def _cut(text: str) -> str:
    return text if len(text) <= _NAME else f"{text[:40]}...{text[43 - _NAME:]}"


def order_gaps(texts: Iterable[str]) -> list[str]:
    return [f"the order of the areas lacks routes of outside input: {text}" for text in texts]
