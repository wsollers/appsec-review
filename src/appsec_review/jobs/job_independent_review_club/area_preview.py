"""Shows, without a model call, which areas of a run the club would take first and how they were chosen.

``python -m appsec_review.jobs.job_independent_review_club.area_preview RUN_ROOT [--first 40 100]``

It assembles the same board as the job and only reads the run. The target's source must be where the run expects it, as in the
application container: without it the areas aren't cut as in the job. ``--routes INDEX STORE`` takes files that
``python -m appsec_review.reachability.input_routes STORE INDEX`` made, for a run without ``job_input_route_index``.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Sequence
import json
from pathlib import Path
import sys

from appsec_review.jobs.job_independent_review_club.area_input import FROM_PASSED_ON, GROUPS
from appsec_review.jobs.job_independent_review_club.dissection_scope import DissectionBoardScope, assemble_dissection_board
from appsec_review.reachability.input_routes import Routes
from appsec_review.retrieval.core import resolve_accepted_manifest
from appsec_review.review.independent_club import ComponentBoardItem
from appsec_review.storage import file_sha256

_FAR = 10       # calls from which the table has one column
_NOTES = 20     # gaps shown in full


def preview(scope: DissectionBoardScope, *firsts: int) -> str:
    """The first areas of an uncut board, and for each length how many areas of each kind and distance are among them."""
    areas, known = scope.board_items, scope.known_input
    lines = [f"{len(areas)} areas, {_distinct(scope, areas)} of them distinct: the others repeat the source lines of one of these"]
    gaps = [str(gap["reason"]) for gap in scope.producer_gaps]
    lines += [f"note: {reason}" for reason in gaps[:_NOTES]]
    if len(gaps) > _NOTES:
        lines.append(f"note: {len(gaps) - _NOTES} more gap(s)")
    if not known:
        lines.append("The order has nothing about outside input.")
    for first in firsts:
        lines += ["", f"First {len(areas[:first])} areas: {_distinct(scope, areas[:first])} distinct places", *(_counts(scope, first) if known else ())]
    lines += ["", "place  kind whose turn it was, calls from outside input, area" if known else "place  area"]
    for place, area in enumerate(areas[:max(firsts)], 1):
        text, start = f"{place:5}  ", ""
        if known:
            found = known[area.area_id]
            way = next((way for way in found.ways if way.group == found.turn), None)
            steps = "-" if way is None else f"{way.distance}{'' if way.exact else '?'}"
            text += f"{found.turn:42}{steps:>4}  "
            start = (f", from {way.start}" if way is not None and way.distance else "") + (", handles messages" if found.handles_messages else "")
        text += f"{area.area_id}  {area.name}  {', '.join(area.source_paths[:3])}"
        if len(area.source_paths) > 3:
            text += f" and {len(area.source_paths) - 3} more"
        lines.append(text + start + (f", repeats {same}" if (same := scope.same_source_as.get(area.area_id)) else ""))
    if known:
        lines.append("? = a step on the way isn't established.")
    return "\n".join(lines)


def _distinct(scope: DissectionBoardScope, areas: Sequence[ComponentBoardItem]) -> int:
    return sum(area.area_id not in scope.same_source_as for area in areas)


def _counts(scope: DissectionBoardScope, first: int) -> list[str]:
    areas, known = scope.board_items, scope.known_input
    chosen = areas[:first]

    def cell(area: ComponentBoardItem) -> tuple[str, int | None]:
        distance = known[area.area_id].distance
        return known[area.area_id].group, None if distance is None else min(distance, _FAR)

    every, taken = Counter(map(cell, areas)), Counter(map(cell, chosen))
    turn = Counter(known[area.area_id].turn for area in chosen)
    found = [known[area.area_id] for area in chosen]
    lines = ["Chosen/all areas by the first kind that applies and the calls from outside input:",
              f"{'':42}{'turns':>6}{'all':>9}" + "".join(f"{head:>8}" for head in (*range(_FAR), f"{_FAR}+"))]
    for group in GROUPS:
        cells = [f"{taken[group, at]}/{every[group, at]}" if every[group, at] else "." for at in range(_FAR + 1)]
        total = "/".join(str(sum(count for (name, _at), count in counts.items() if name == group)) for counts in (taken, every))
        lines.append(f"{group:42}{turn[group]:6}{total:>9}" + "".join(f"{cell:>8}" for cell in cells))
    ways = [[way for way in area.ways if way.group != FROM_PASSED_ON] for area in found]
    lines.append(f"{sum(any(way.exact for way in area) for area in ways)} with an established way from outside input, "
                 f"{sum(any(not way.distance for way in area) for area in ways)} with input in the area itself, "
                 f"{sum(area.handles_messages for area in found)} with a declared handler of remote messages")
    return lines


def main(arguments: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="area_preview", description="Show which areas the club would take first. No model is called.")
    parser.add_argument("run_root", type=Path)
    parser.add_argument("--first", type=int, nargs="+", default=[40], help="numbers of areas, like max_areas_per_run (default 40)")
    parser.add_argument("--routes", nargs=2, type=Path, action="append", metavar=("INDEX", "STORE"), help="use these files, once for each build")
    parser.add_argument("--manifest", type=Path, help="retrieval manifest in the run, if the run has no accepted one")
    given = parser.parse_args(arguments)
    if min(given.first) < 1:
        parser.error("--first must be at least 1")
    root = given.run_root.resolve()
    manifest, sha256 = resolve_accepted_manifest(root) if given.manifest is None else (given.manifest, file_sha256(given.manifest))
    target = Path(str(json.loads(manifest.read_text(encoding="utf-8")).get("target_root") or ""))
    if not target.is_absolute() or not target.is_dir():
        parser.error(f"the target's source isn't at {target}, where the run expects it, so the areas can't be cut as in the job")
    builds = [Routes(index, store) for index, store in given.routes or ()]
    try:
        scope = assemble_dissection_board(root, manifest_path=manifest, manifest_sha256=sha256, input_routes=builds or None)
        print(preview(scope, *given.first))
    finally:
        for build in builds:
            build.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
