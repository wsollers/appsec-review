"""Where outside input is known to enter or reach the areas of the club's board, and the work order that follows from it.

This only orders the areas and tells the reviewers what is known. A missing route proves nothing, so no area is left out for it,
and areas without one keep a fixed share of the places at every length of the list.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from fractions import Fraction
import math
from pathlib import Path
import sqlite3

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.reachability.input_routes import DECLARED, FAR, PASSED_ON, READ, Entry, Routes, rank
from appsec_review.retrieval.input_routes import NO_ROUTE, reading
from appsec_review.review.independent_club import ComponentBoardItem
from appsec_review.review.source_windows import never_shown

_SHARE = Fraction(1, 4)         # of the places, at least, for areas without a known route
_PLACES = 3                     # entry places that a hint names
_NAME = 120
_NATIVE = (".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".tpp", ".ixx", ".cppm")
_NOT_COVERED = ("The routes of outside input cover C and C++ builds only, and no file of this area is in one. "
                "Nothing is known about how input gets here.")


@dataclass(frozen=True, slots=True)
class AreaInput:
    hint: tuple[str, ...] = ()
    distance: tuple[int, int] | None = None     # calls from where input comes in, and from where it is only passed on
    covered: bool = False                       # a build of the index has a file of the area


def by_outside_input(
    run_root: Path, items: Sequence[ComponentBoardItem],
) -> tuple[list[ComponentBoardItem], frozenset[str], list[str]]:
    """``items`` (in their work order) with hints and in the new order, the areas with a known route, and what is missing.

    Without the index the items stay as they are.
    """
    if not items:
        return [], frozenset(), []
    try:
        with reading(run_root) as (builds, gaps):
            if not builds:
                native = any(path.lower().endswith(_NATIVE) for item in items for path in item.source_paths)
                return list(items), frozenset(), list(gaps) if native else []
            known = _known(builds, items)
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise_machine_fault(exc)
        return list(items), frozenset(), [f"the index of outside-input routes can't be read ({type(exc).__name__})"]
    routed = frozenset(item.area_id for item, found in zip(items, known) if found.distance is not None)
    return [replace(items[at], outside_input=known[at].hint) for at in input_order(known)], routed, list(gaps)


def input_order(known: Sequence[AreaInput]) -> list[int]:
    """The areas closest to outside input first; at the same distance they keep their order.

    At least every fourth place goes to an area without a known route. Where the index covers only a part of the areas, the
    others keep the share they have in the whole list: nothing was measured there.
    """
    near = sorted((found.distance, at) for at, found in enumerate(known) if found.distance is not None)
    rest = [at for at, found in enumerate(known) if found.distance is None]
    share = max(_SHARE, Fraction(sum(not found.covered for found in known), max(1, len(known))))
    order: list[int] = []
    used = 0
    for place in range(1, len(known) + 1):
        if used < len(rest) and (used < math.floor(place * share) or place - 1 - used == len(near)):
            order.append(rest[used])
            used += 1
        else:
            order.append(near[place - 1 - used][1])
    return order


def _known(builds: Sequence[Routes], items: Sequence[ComponentBoardItem]) -> list[AreaInput]:
    places: list[dict[int, list[Entry]]] = []
    for build in builds:
        of_function: dict[int, list[Entry]] = defaultdict(list)
        for entry in build.entries(arrivals=(DECLARED, READ)):
            of_function[entry.function].append(entry)
        places.append(of_function)
    result = []
    for item in items:
        covered = False
        entries: dict[tuple[object, ...], tuple[Entry, str]] = {}
        nearest: tuple[int, int, int, int] | None = None
        for at, build in enumerate(builds):
            near, far = build.near_distance, build.distance
            for path in item.source_paths:
                covered = covered or bool(build.program.files(path))
                for number in build.inside(path, [(part.start_line, part.end_line) for part in item.ranges_for(path)]):
                    for entry in places[at].get(number, ()):
                        key = entry.path, entry.line, entry.arrival, entry.source, entry.detail
                        entries.setdefault(key, (entry, build.gate.function(number)["name"]))
                    if far[number] != FAR and (nearest is None or (near[number], far[number]) < nearest[:2]):
                        nearest = near[number], far[number], at, number
        if entries:
            hint = _entry_hint(sorted(entries.values(), key=lambda found: (rank(found[0])[:4], found[0].detail, found[1])))
        elif nearest is not None:
            hint = _route_hint(builds[nearest[2]], nearest[3])
        else:
            hint = "No route of outside input to this area is known. " + NO_ROUTE if covered else _NOT_COVERED
        result.append(AreaInput((hint,), nearest[:2] if nearest else None, covered))
    return result


def _entry_hint(entries: Sequence[tuple[Entry, str]]) -> str:
    shown = [f"{_kind(entry)} in {_place(name, entry.path, entry.line)}" for entry, name in entries[:_PLACES]]
    more = f"; {len(entries) - _PLACES} more" if len(entries) > _PLACES else ""
    return f"Outside input enters this area at {len(entries)} known place(s): {'; '.join(shown)}{more}. Others can exist."


def _route_hint(build: Routes, function: int) -> str:
    route = next(build.routes(function, from_arrival=True))
    first, last = route.steps[0], route.steps[-1]
    start = f"{'data passed on to' if route.entry.arrival == PASSED_ON else _kind(route.entry) + ' in'} "
    sure = route.established and not any(never_shown(step.path) for step in route.steps)
    return (f"Nearest known route of outside input, {len(route.steps) - 1} step(s): from "
            f"{start}{_place(first.name, route.entry.path, route.entry.line)} to {_place(last.name, last.path, last.line)}; "
            f"{'every step is exact' if sure else 'not every step is established'}. Others can exist.")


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
