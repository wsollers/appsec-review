"""Ask first about the places that input from the network reaches.

The program stores of ``job_program_reachability`` say how outside input gets to a function. A handler that the
program declares for messages from the other side counts as reached by the network on a possible way at least: the
declaration says so, also where no store shows the way. The order never decides what a question holds, and no place is
called unreachable: what no store knows stays in the list, only later.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from .engine import question_ranks

if TYPE_CHECKING:
    from appsec_review.reachability.callers import ProgramCallers

NETWORK, MAY_BE_NETWORK, OTHER_INPUT, UNKNOWN, NO_BUILD = range(5)
NAMES = ("network", "possibly_network", "other_input", "unknown", "in_no_reviewed_build")
NOT_IN_LIMIT = "max_questions"
_REASON = "not assessed: max_questions asks {limit} questions and others come first, so this place is not checked"

Place = tuple[str, int, int]


def place_of(item: Mapping[str, Any]) -> Place | None:
    """The function that a question is about."""
    locator = (item.get("subject") or {}).get("locator") or {}
    path, lines = locator.get("path"), locator.get("lines")
    return (str(path), int(lines[0]), int(lines[1])) if path and lines else None


def places_by_reach(packages: Iterable[Mapping[str, Any]], callers: ProgramCallers | None,
                    declared: Collection[Place] = ()) -> dict[Place, int]:
    """How early each asked function comes, 0 first."""
    names = {place: str((item.get("subject") or {}).get("name") or "") for package in packages
             for item in package["proof_obligations"] if item.get("supported") and (place := place_of(item))}
    whole = callers is not None and bool(callers.builds) and not callers.missing
    ranks = {}
    for place, name in sorted(names.items()):
        ways = callers.reached(*place, name) if callers is not None and name else ()
        rank = min((OTHER_INPUT if source != "network" else NETWORK if shown else MAY_BE_NETWORK
                    for shown, source in ways or ()), default=NO_BUILD if ways is None and whole else UNKNOWN)
        ranks[place] = min(rank, MAY_BE_NETWORK) if place in declared else rank
    return ranks


def _reach(item: Mapping[str, Any], ranks: Mapping[Place, int]) -> int:
    place = place_of(item)
    return UNKNOWN if place is None else ranks.get(place, UNKNOWN)


def batches_by_reach(packages_by_batch: Mapping[str, Sequence[Mapping[str, Any]]], ranks: Mapping[Place, int],
                     ) -> dict[str, int]:
    """The earliest place that each batch asks about."""
    return {batch_id: min(found) for batch_id, packages in packages_by_batch.items()
            if (found := [_reach(item, ranks) for package in packages for item in package["proof_obligations"]
                          if item.get("supported")])}


def keep_first(packages: Sequence[dict[str, Any]], ranks: Mapping[Place, int], limit: int) -> dict[str, int]:
    """Mark every question behind the first ``limit``; return how many per control. 0 keeps all of them.

    The first are those of the nearest places, and among these the most valuable (``question_ranks``). A question that
    another component asks for this one goes with it.
    """
    waiting = []
    for number, package in enumerate(packages):
        asked = [at for at, item in enumerate(package["proof_obligations"]) if item.get("supported")]
        waiting.extend((_reach(package["proof_obligations"][at], ranks), value, number, at)
                       for at, value in zip(asked, question_ranks(package), strict=True))
    if not limit or len(waiting) <= limit:
        return {}
    marked = {"supported": False, "reason": _REASON.format(limit=limit), "not_asked": {"why": NOT_IN_LIMIT, "limit": limit}}
    beyond = {(number, at) for _, _, number, at in sorted(waiting)[limit:]}
    gone = {(packages[number]["row_id"], packages[number]["proof_obligations"][at]["obligation_id"]) for number, at in beyond}
    counts: Counter[str] = Counter()
    for number, package in enumerate(packages):
        items = []
        for at, item in enumerate(package["proof_obligations"]):
            asker = item.get("not_asked") or {}
            left = (number, at) in beyond or (asker.get("row_id"), asker.get("obligation_id")) in gone
            items.append({**item, **marked} if left else item)
            counts[str(package["control"]["id"])] += (number, at) in beyond
        package["proof_obligations"] = items
    return {control: count for control, count in sorted(counts.items()) if count}


def count_by_reach(packages: Iterable[Mapping[str, Any]], ranks: Mapping[Place, int]) -> dict[str, dict[str, int]]:
    """The questions about each group of places: ``asked``, and ``not_checked`` because of ``max_questions``."""
    asked, left = Counter(), Counter()
    for package in packages:
        for item in package["proof_obligations"]:
            if item.get("supported"):
                asked[_reach(item, ranks)] += 1
            elif (item.get("not_asked") or {}).get("why") == NOT_IN_LIMIT:
                left[_reach(item, ranks)] += 1
    return {name: {"asked": asked[rank], "not_checked": left[rank]} for rank, name in enumerate(NAMES)
            if asked[rank] or left[rank]}
