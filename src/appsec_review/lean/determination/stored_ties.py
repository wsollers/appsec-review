"""Ties between a parameter and pointers kept in memory that do no harm when nothing is reached through those.

A condition such as ``ptr(this_ + 64) = this_ + 48`` puts a pointer that was read from memory inside the
object that a parameter leads to. Two things could go wrong with it:

- An access through that pointer leaves its part of the object and is still inside the object. That cannot
  happen if the function and all it calls reach no memory through a pointer that came from memory. The
  generator says so in ``ModelFunction``; nothing here does.
- What the contract promises at that pointer makes the object larger than what it promises at the parameter.
  Then an access through the parameter can go too far without an error. That cannot happen if everything the
  contract says about the bytes at those pointers lies inside the bytes that it promises at the parameter.

If neither can happen, there is for every memory in which an access through the parameter leaves the promised
bytes another one in which the object ends right after them and that is the same otherwise. The contract
allows it too, the function does the same in it, and there the model reports the access.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from itertools import combinations_with_replacement
from math import gcd, inf

from .expressions import Sort, Term, alternatives, required

_PROMISES = ("readable", "writable", "initialized", "plain")
_TEXTS = ("terminated", "strlen", "lacks")
_FROM_HEAP = ("from_heap", "from_new", "from_new_array", "from_malloc")
_ONLY_PLACES = (*_FROM_HEAP, "separate", "different_objects", "not_in_variable")  # what they say stays true in a smaller object
_FLIPPED = {"≤": "≥", "<": ">", "≥": "≤", ">": "<", "=": "="}
_OPPOSITE = {"≤": ">", "<": "≥", "≥": "<", ">": "≤", "≠": "="}
_POINTER_SIZE = 8
_MOST_ROUTES = 2000

Span = tuple[float, float]
Cases = frozenset[tuple[tuple[int, ...], int]]
_ALWAYS: Cases = frozenset()
_OPEN: Span = (-inf, inf)


@dataclass(frozen=True, slots=True)
class _Row:
    """A comparison, fact or number in the contract, whether it or its opposite is said, and in which cases.

    A case is one of several things of which one has to hold: where they are in the contract, and its number.
    What the row reads has to be there in the cases ``read``. These can be fewer: ``A ∨ B`` is false when
    something that A reads is not there, even if B is true.
    """

    leaf: Term
    holds: bool
    when: Cases
    read: Cases


@dataclass(frozen=True, slots=True)
class _Range:
    """Bytes that have to be there. ``size`` is None if the contract does not say how many."""

    start: Term
    size: Term | None
    when: Cases


@dataclass(frozen=True, slots=True)
class _Tie:
    """``right`` is ``by`` bytes behind ``left``. Without a ``leaf`` the two may be the same pointer."""

    leaf: Term | None
    left: Term
    right: Term
    by: Span
    when: Cases = _ALWAYS


def harmless_ties(terms: Collection[Term]) -> frozenset[Term]:
    """The comparisons that tie pointers together and do no harm if nothing is reached through a stored pointer.

    They are given as ``plain`` makes them.
    """
    said = _contract(terms)
    return frozenset(tie.leaf for group in said.groups() if said.is_harmless(group)
                     for tie in group if tie.leaf is not None)


def leaves_object(terms: Collection[Term], parameter: str, size: int) -> bool:
    """Whether the contract promises or reads bytes at the parameter that are not surely among the first ``size``.

    That includes what it says at pointers which it ties to the parameter, and a variable of the program there:
    that has all bytes of its own type. The entries of a list can be anywhere.
    """
    if any(item.op == "linked" for term in terms for item in term.walk()):
        return True
    said, root = _contract(terms), Term("parameter", Sort.POINTER, name=parameter, before=True)
    routes = said.routes(root, [tie for group in said.groups() for tie in group])
    if routes is None or any(name.op != "parameter" and not _is_stored(name) for name in routes):
        return True
    routes[root] = {((0, 0), _ALWAYS)}
    return not all(said.is_inside(root, item, route, size) for item in said.ranges
                   for route in routes.get(_name(item.start), ()))


def _contract(terms: Collection[Term]) -> _Contract:
    return _Contract([row for number, term in enumerate(terms) for row in _rows(term, True, (number,), _ALWAYS, _ALWAYS)])


def _rows(term: Term, holds: bool, at: tuple[int, ...], when: Cases, read: Cases | None) -> Iterator[_Row]:
    """The rows of a condition. ``read`` is None where all is read whatever holds: for every index of a loop that fails."""
    def part(number: int, item: Term, holds: bool, case: bool, last: bool = True) -> Iterator[_Row]:
        chosen = frozenset({(at, number)}) if case else _ALWAYS
        return _rows(item, holds, (*at, number), when | chosen, None if read is None else read | (chosen if last else _ALWAYS))

    if term.op == "¬":
        yield from _rows(term.args[0], not holds, at, when, read)
    elif term.op in ("∧", "∨"):
        parts = required(term) if term.op == "∧" else alternatives(term)
        for number, item in enumerate(parts):
            yield from part(number, item, holds, (term.op == "∨") is holds, number == len(parts) - 1)
    elif term.op == "→":
        yield from part(0, term.args[0], not holds, holds, False)
        yield from part(1, term.args[1], holds, holds)
    elif term.op in ("every", "each", "chained"):
        # An ``every`` has at least one index, the others may have none.
        surely = term.op == "every" and holds
        for number, item in enumerate(term.args):
            inside = when if surely or number == 0 and term.op != "every" else when | {(at, 0)}
            needed = None if read is None or not holds else read | (inside - when)
            if item.sort is Sort.CONDITION:
                yield from _rows(item, holds, (*at, number), inside, needed)
            else:
                yield _Row(item, holds, inside, needed or _ALWAYS)
    else:
        yield _Row(term, holds, when, read or _ALWAYS)
        for number, item in enumerate(counted(term)):
            for so in (True, False):
                place = (*at, number, int(so))
                yield from _rows(item, so, place, when | {(place, 0)}, None)


def counted(term: Term) -> Iterator[Term]:
    """The conditions in the sums of a comparison. What it says about a sum can need them, or their opposite, for an index."""
    return (item.args[1] for item in term.walk() if item.op == "total" and len(item.args) > 1)


class _Contract:
    def __init__(self, rows: Iterable[_Row]) -> None:
        self.rows = [replace(row, leaf=plain(row.leaf)) for row in rows]
        self.ranges = [item for row in self.rows for item in _ranges(row)]
        self.known: dict[Cases, dict[Term, Span]] = {}
        self.promised: dict[tuple[Term, Cases], float] = {}

    # What the contract says about numbers

    def bounds(self, when: Cases) -> Mapping[Term, Span]:
        """The numbers with a limit that is written in the contract and holds in these cases."""
        if when not in self.known:
            found: dict[Term, Span] = {}
            for row in self.rows:
                sign = row.leaf.op if row.holds else _OPPOSITE.get(row.leaf.op, "")
                if sign in _FLIPPED and row.leaf.args[0].sort is Sort.NUMBER and row.when <= when:
                    left, right = row.leaf.args
                    for number, op, limit in ((left, sign, right), (right, _FLIPPED[sign], left)):
                        low, high = _span(limit, {})
                        found[number] = _meet(found.get(number, _OPEN), (
                            low + (op == ">") if op in ("≥", ">", "=") else -inf,
                            high - (op == "<") if op in ("≤", "<", "=") else inf))
            self.known[when] = found
        return self.known[when]

    def promise(self, root: Term, when: Cases) -> float:
        """How many bytes from the pointer on the contract surely promises in these cases, without a gap."""
        if (root, when) not in self.promised:
            parts = []
            for row in self.rows:
                if row.holds and row.leaf.op == "fact" and row.leaf.name in _PROMISES and row.when <= when and (
                        _name(row.leaf.args[0]) == root):
                    (first, last), (size, _) = self.offset(row.leaf.args[0], when), _span(row.leaf.args[1], self.bounds(when))
                    parts.append((last, first + size))
            end: float = 0
            for start, stop in sorted(parts):
                end = max(end, stop) if start <= end else end
            self.promised[root, when] = end
        return self.promised[root, when]

    def offset(self, pointer: Term, when: Cases) -> Span:
        total: Span = (0, 0)
        while pointer.op.startswith("move"):
            by = _span(pointer.args[1], self.bounds(when))
            total = _add(total, by if pointer.op == "move+" else (-by[1], -by[0]))
            pointer = pointer.args[0]
        return total

    # Which pointers lead into the same object

    def ties(self) -> list[_Tie]:
        found: list[_Tie] = []
        for row in self.rows:
            found.extend(self.tie(row.leaf, _span(item, self.bounds(row.read)), row.read, *item.args)
                         for item in row.leaf.walk() if item.op == "fact" and item.name == "distance")
            if row.leaf.op in ("=", "≠") and (row.leaf.op == "=") is row.holds and row.leaf.args[0].sort is Sort.POINTER and (
                    not any(part.op == "null" for part in row.leaf.args)):
                found.append(self.tie(row.leaf, (0, 0), row.when, *row.leaf.args))
        return found

    def tie(self, leaf: Term, by: Span, when: Cases, left: Term, right: Term) -> _Tie:
        (low, high), (back, front) = self.offset(left, when), self.offset(right, when)
        return _Tie(leaf, _name(left), _name(right), _add(by, (low - front, high - back)), when)

    def groups(self) -> list[list[_Tie]]:
        """The ties, with those together that share a pointer, and with those between pointers read from one place."""
        ties = self.ties()
        stored = sorted({item for row in self.rows for item in row.leaf.walk() if _is_stored(item)}, key=repr)
        apart = list(combinations_with_replacement(stored, 2))
        while True:
            groups = _joined(ties)
            group_of = {name: number for number, group in enumerate(groups) for tie in group for name in (tie.left, tie.right)}
            same = [pair for pair in apart if self.may_be_one(*pair, group_of)]
            if not same:
                return groups
            ties += [_Tie(None, one, other, (0, 0)) for one, other in same]
            apart = [pair for pair in apart if pair not in set(same)]

    def may_be_one(self, one: Term, other: Term, group_of: Mapping[Term, int]) -> bool:
        """Whether the two may have been read from the same place, so that they are the same pointer.

        For a pointer with an index in it, ``one`` and ``other`` can be the same term with different numbers.
        """
        left, right = one.args[0], other.args[0]
        first, second = _name(left), _name(right)
        if first != second or _indexes(first):
            return first in group_of and group_of[first] == group_of.get(second)
        steps, fixed = _steps(left), _steps(right)
        if one == other:
            steps.pop(None)
            return bool(_indexes(one)) and not (
                len(steps) == 1 and all(term is not None and term.op == "index" and times for term, times in steps.items()))
        (low, high), (back, front) = self.offset(left, _ALWAYS), self.offset(right, _ALWAYS)
        apart = steps.pop(None, 0) - fixed.pop(None, 0)
        by = gcd(*steps.values(), *fixed.values())
        return low - front <= 0 <= high - back and (apart % by == 0 if by else apart == 0)

    # Whether the ties of a group do no harm

    def is_harmless(self, group: list[_Tie]) -> bool:
        names = {name for tie in group for name in (tie.left, tie.right)}
        roots = [name for name in names if not _is_stored(name)]
        if not roots:
            return True
        if len(roots) > 1 or roots[0].op not in ("parameter", "variable"):
            return False
        root, routes = roots[0], self.routes(roots[0], group)
        if routes is None:
            return False
        return all(self.is_inside(root, item, route) for item in self.ranges
                   for route in (routes.get(_name(item.start), ()) if _name(item.start) != root else ()))

    def routes(self, root: Term, group: list[_Tie]) -> dict[Term, set[tuple[Span, Cases]]] | None:
        """Every way in which the ties put a pointer some way behind the root, and the cases that this means.

        A pointer with an index in it stands for many. So a way can lead through it more than once, and there may be
        no end to it, as in ``ptr(p + 8 * i + 8) = ptr(p + 8 * i) + 16``. The answer is None then.
        """
        names = [root, *{name for tie in group for name in (tie.left, tie.right)} - {root}]
        number, indexes = {name: place for place, name in enumerate(names)}, [_indexes(name) for name in names]
        next_to: list[list[tuple[int, frozenset[Term], bool, Span, Cases]]] = [[] for _ in names]
        for tie in group:
            left, right, sure = number[tie.left], number[tie.right], self.implied(tie)
            used = indexes[left] | indexes[right] | (_indexes(tie.leaf) if tie.leaf is not None else frozenset())
            next_to[left].append((right, used, tie.leaf is not None, tie.by, sure))
            next_to[right].append((left, used, tie.leaf is not None, (-tie.by[1], -tie.by[0]), sure))
        found: dict[Term, set[tuple[Span, Cases]]] = {}
        seen = set()
        # For each way: all pointers without an index on it, then those for which the indexes stand for the same
        # numbers as at its end.
        open_: list[tuple[int, frozenset[int], frozenset[int], Span, Cases]] = [(0, frozenset({0}), frozenset({0}), (0, 0), _ALWAYS)]
        while open_:
            last, single, same, at, when = open_.pop()
            for name, used, is_said, by, sure in next_to[last]:
                if name in single or is_said and name in same or not _agree(when | sure):
                    continue
                # What a case says about an index is only about the one number that it stood for there.
                kept = not used or is_said and used <= indexes[name]
                state = (name, single if indexes[name] else single | {name}, (same if kept else frozenset()) | {name},
                         _add(at, by), when | sure if kept else _ALWAYS)
                if state not in seen:
                    seen.add(state)
                    if len(seen) > _MOST_ROUTES:
                        return None
                    open_.append(state)
                    found.setdefault(names[name], set()).add(state[3:])
        return found

    def implied(self, tie: _Tie) -> Cases:
        """The cases that hold wherever the pointers are tied like this, because all others rule it out."""
        sure: Cases = _ALWAYS
        for at, number in tie.when:
            others: dict[int, bool] = {}
            for row in self.rows:
                for case in row.when:
                    if case[0] == at and case[1] != number:
                        certain = all(len(above) < len(at) or (above, choice) == case for above, choice in row.when)
                        others[case[1]] = others.get(case[1], False) or certain and self.rules_out(row, tie)
            if others and all(others.values()):
                sure |= {(at, number)}
        return sure

    def rules_out(self, row: _Row, tie: _Tie) -> bool:
        """Whether the pointers cannot be tied like this where the row holds."""
        for stored, other, (low, _) in ((tie.right, tie.left, tie.by), (tie.left, tie.right, (-tie.by[1], -tie.by[0]))):
            if _is_stored(other) or not _is_stored(stored) or not self.promise(other, _ALWAYS):
                continue
            leaf = row.leaf
            if row.holds and leaf.op == "fact" and leaf.name in _FROM_HEAP and leaf.args == (stored,) and low >= 1:
                return True
            if (leaf.op == "=") is row.holds and leaf.op in ("=", "≠") and stored in leaf.args and any(
                    part.op == "null" for part in leaf.args):
                return True
        return False

    def is_inside(self, root: Term, item: _Range, route: tuple[Span, Cases], limit: float | None = None) -> bool:
        """Whether the bytes are among the first ``limit`` at the root, or cannot be there at all.

        Without a limit they have to be among those that the contract promises there.
        """
        when = item.when | route[1]
        if not _agree(when):
            return True
        if item.size is None:
            return False
        low, high = _add(route[0], self.offset(item.start, when))
        size = _span(item.size, self.bounds(when))[1]
        return low >= 0 and high + max(size, 0) <= (self.promise(root, when) if limit is None else limit)


def _ranges(row: _Row) -> Iterator[_Range]:
    """The bytes that have to be there for the row to say something, and with no size the places it compares."""
    for item in row.leaf.walk():
        if _is_stored(item):
            yield _Range(item, _number(0), row.read)
        if item.op != "fact":
            continue
        if item.name in _PROMISES:
            if row.holds:
                yield _Range(item.args[0], item.args[1], row.when)
        elif item.name == "same":
            yield _Range(item.args[0], item.args[2], row.read)
            yield _Range(item.args[1], item.args[2], row.read)
        elif item.name == "ptr" or re.fullmatch(r"[iu]\d+", item.name):
            yield _Range(item.args[0], _number(_POINTER_SIZE if item.name == "ptr" else int(item.name[1:]) // 8), row.read)
        elif item.name in ("distance", "aligned"):
            yield from (_Range(part, _number(0), row.read) for part in item.args if part.sort is Sort.POINTER)
        elif item.name not in _ONLY_PLACES:
            yield from (_Range(part, None, _ALWAYS) for part in item.args if part.sort is Sort.POINTER)


def _joined(ties: Iterable[_Tie]) -> list[list[_Tie]]:
    groups: list[tuple[set[Term], list[_Tie]]] = []
    for tie in ties:
        names, rows = {tie.left, tie.right}, [tie]
        for group in [group for group in groups if group[0] & names]:
            groups.remove(group)
            names |= group[0]
            rows = [*group[1], *rows]
        groups.append((names, rows))
    return [rows for _, rows in groups]


def _agree(cases: Cases) -> bool:
    """Whether no two of the cases are different ones of the same choice."""
    return len({at for at, _ in cases}) == len(cases)


def plain(term: Term) -> Term:
    """The term without whether it was read before or after the call."""
    return replace(term, before=True, args=tuple(map(plain, term.args)))


def _name(pointer: Term) -> Term:
    """The pointer that offsets are added to."""
    while pointer.op.startswith("move"):
        pointer = pointer.args[0]
    return pointer


def _is_stored(term: Term) -> bool:
    return term.op == "fact" and term.name == "ptr"


def _indexes(term: Term) -> frozenset[Term]:
    """The indexes in the term. It stands for one thing for each of their numbers."""
    return frozenset(item for item in term.walk() if item.op == "index")


def _number(value: int) -> Term:
    return Term("number", Sort.NUMBER, value=value, low=value, high=value)


def _add(one: Span, other: Span) -> Span:
    return one[0] + other[0], one[1] + other[1]


def _meet(one: Span, other: Span) -> Span:
    return max(one[0], other[0]), min(one[1], other[1])


def _span(term: Term, known: Mapping[Term, Span]) -> Span:
    """The smallest and the largest value the number can have."""
    span: Span = (-inf if term.low is None else term.low, inf if term.high is None else term.high)
    if term.op in ("+", "-", "*"):
        (low, high), (least, most) = (_span(part, known) for part in term.args)
        if term.op == "*":
            corners = [x * y if x and y else 0 for x in (low, high) for y in (least, most)]
            span = _meet(span, (min(corners), max(corners)))
        else:
            span = _meet(span, (low + least, high + most) if term.op == "+" else (low - most, high - least))
    return _meet(span, known.get(term, _OPEN))


def _steps(pointer: Term) -> dict[Term | None, int]:
    """The offset of the pointer as a sum: a fixed number, and how often each other number is in it."""
    found: dict[Term | None, int] = {None: 0}

    def add(term: Term, times: int) -> None:
        if term.op in ("+", "-"):
            add(term.args[0], times)
            add(term.args[1], times if term.op == "+" else -times)
        elif term.low is not None and term.low == term.high:
            found[None] += times * term.low
        elif term.op == "*" and (fixed := next((part for part in term.args if part.low is not None and part.low == part.high), None)):
            add(term.args[1] if term.args[0] is fixed else term.args[0], times * (fixed.low or 0))
        else:
            found[term] = found.get(term, 0) + times

    while pointer.op.startswith("move"):
        add(pointer.args[1], 1 if pointer.op == "move+" else -1)
        pointer = pointer.args[0]
    return found
