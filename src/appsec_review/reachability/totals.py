"""Why the functions of a build are unknown, counted over all of them."""
from __future__ import annotations

from collections import Counter
from itertools import groupby

from .query import View, view_of
from .store import RETURNED_POSSIBLE, Program, numbers
from .sweep import HANDED_BACK, NOTHING, OPEN_ANYWHERE, POSSIBLE, Sweep

_CALL, _RETURN, _DONE = 1, 2, 4     # what is uncertain on the path to a function; and: this is known
_PATH_REASONS = {_CALL: "only_through_possible_calls", _RETURN: "input_return_not_proved"}


def unknown_by_reason(program: Program, found: Sweep) -> dict[str, int]:
    """How many functions have each reason in their answer; one function can have several.

    The same as asking for every function, but without writing a path for each of them.
    """
    view = view_of(program, found)
    uncertain = _uncertain(view)
    bodyless = {number for number, in program.store.execute("SELECT id FROM functions WHERE has_body=0")}
    counts: Counter[str] = Counter()
    for number, order in enumerate(found.order):
        if order in (POSSIBLE, HANDED_BACK):
            counts.update(reason for flag, reason in _PATH_REASONS.items() if uncertain[number] & flag)
        elif order == NOTHING and number in bodyless:
            counts.update({*view.anywhere, "function_without_body"} - OPEN_ANYWHERE)
        elif order == NOTHING:
            counts.update(view.anywhere)
        else:
            counts.update(view.reasons(number, order, view.root(number, order) if found.parent[number] == number else {}))
    return {reason: count for reason, count in sorted(counts.items()) if count}


def _uncertain(view: View) -> bytearray:
    """For every function that was reached in an uncertain way: which kinds of uncertain steps its path has."""
    order, parent = view.order, view.parent
    result = bytearray(len(order))
    reached = sorted((number for number in range(len(order)) if order[number] in (POSSIBLE, HANDED_BACK)), key=parent.__getitem__)
    calls = iter(view.program.store.execute("SELECT source,certain,targets,kinds FROM calls ORDER BY source"))
    row = next(calls, None)
    for source, targets in groupby(reached, key=parent.__getitem__):
        while row is not None and row[0] < source:
            row = next(calls, None)
        strongest: dict[int, int] = {}
        if row is not None and row[0] == source:
            for at, target in enumerate(numbers(row[2])):
                strongest.setdefault(target, at)
        for target in targets:
            if target == source:
                continue
            at = strongest.get(target)
            if at is None:      # no recorded call: one by name, or input that was assumed to be handed back
                result[target] = _RETURN if view.step(source, target)["edge"].startswith("input_returned") else _CALL
            elif row is not None and at >= row[1]:
                result[target] = _RETURN if row[3][at] == RETURNED_POSSIBLE else _CALL
    for number in reached:
        chain = [number]
        while not result[chain[-1]] & _DONE and parent[chain[-1]] != chain[-1] and order[parent[chain[-1]]] in (POSSIBLE, HANDED_BACK):
            chain.append(parent[chain[-1]])
        flags = 0
        for at in reversed(chain):
            flags |= result[at]
            result[at] = flags | _DONE
    return result


__all__ = ["unknown_by_reason"]
