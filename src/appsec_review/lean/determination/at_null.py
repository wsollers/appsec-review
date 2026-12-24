"""Null pointers that a condition rules out without saying so.

``plain(p, n)`` is false if ``p`` is null, also for 0 bytes. ``distance(p, q)`` has no value if one of the two is null,
and a condition that needs the value is false then. A statement says nothing about a call that breaks a condition, for
example one with an empty buffer at null. So its reading names these pointers.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator

from .expressions import Term, is_sized_piece, pointer_start, required_each, show

_MAY_BE_EMPTY = frozenset({"readable", "writable", "initialized", "plain", "lacks"})
_NEVER_NULL = frozenset({"terminated", "string", "map", "taken", "owned"})


def ruled_out(conditions: Iterable[Term]) -> tuple[str, ...]:
    """The pointers, as the conditions write them, unless one of the conditions says that something is there."""
    rows = [row for condition in conditions for row in required_each(condition)]
    said = {show(pointer_start(place)) for row in rows for place in _there(row)}
    found = (pointer_start(place) for row in rows for place in _needed(row))
    return tuple(dict.fromkeys(show(start) for start in found if start.op not in ("null", "variable") and show(start) not in said))


def _there(row: Term) -> Iterator[Term]:
    if row.op == "≠" and any(side.op == "null" for side in row.args):
        yield from (side for side in row.args if side.op != "null")
    elif row.op == "fact" and (row.name in _NEVER_NULL or (row.name in _MAY_BE_EMPTY and (row.args[1].low or 0) > 0)):
        yield row.args[0]


def _needed(row: Term) -> Iterator[Term]:
    if row.op == "fact" and row.name in _MAY_BE_EMPTY | {"aligned"}:
        yield row.args[0]
    yield from _measured(row)


def _measured(term: Term) -> Iterator[Term]:
    """The two ends of each ``distance`` whose value the term needs, whatever else holds. See ``expressions.defined``."""
    if term.op in ("∧", "∨", "→", "chained", "linked") or is_sized_piece(term):
        yield from _measured(term.args[0])
    elif term.op in ("each", "family"):
        count, body, *when = term.args
        yield from _measured(count)
        yield from _measured(when[0] if when else body)
    elif term.op in ("every", "total"):
        yield from _measured(term.args[-1])
    elif term.op != "range":
        if term.op == "fact" and term.name == "distance":
            yield from term.args
        for row in term.args:
            yield from _measured(row)
