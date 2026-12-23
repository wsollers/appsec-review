"""What source a question had to show, and what of it was missing.

The source for a question can be larger than its limit. Two lists of functions decide the answer: the
ones that may change what a condition speaks of, and the ones that can call the function. If one that
belongs there was not shown, nobody can know that the condition always holds, whatever a model says. For
the other lists it depends on the condition, so there the answer stays and what was missing is named.

A duty that names only the direct callers has one more list: who calls those. It matters only when a direct
caller hands on what it was given. So the agent is asked about that as well, and a yes needs a no there.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from ._fields import Fields, unique_by
from .vocabulary import CheckAnswer, CheckSubject, SourceListKind

#: How many missing names a record keeps. ``count`` has the full number.
NAMED = 50
_LONGEST_NAME = 400

_DECIDING = frozenset({SourceListKind.MAY_CHANGE, SourceListKind.CAN_CALL})
_NOT_SHOWN = {
    SourceListKind.MAY_CHANGE: "code that may change it",
    SourceListKind.CAN_CALL: "code that can call the function",
    SourceListKind.IS_CALLED: "functions that shown code calls",
    SourceListKind.CALLS_CALLER: "code that calls one of the callers",
    SourceListKind.OTHER_WRITES: "writes by other threads",
    SourceListKind.OTHER_THREADS: "what is not known about other threads",
    SourceListKind.OTHER: "other source",
}


@dataclass(frozen=True, slots=True)
class SourceList:
    """One list of source that a question had, and the parts of it that were not shown, nearest first.

    ``settled`` says that code worked the whole list out by following every pointer. Otherwise it comes from
    the types of the functions and can be longer than needed. ``count`` is the number of missing parts.
    """

    kind: SourceListKind
    settled: bool
    count: int
    missing: tuple[str, ...]

    @classmethod
    def of(cls, kind: SourceListKind, missing: Iterable[str], settled: bool = False) -> SourceList:
        rows = [row if len(row) <= _LONGEST_NAME else row[:_LONGEST_NAME - 3] + "..." for row in missing]
        return cls(kind, settled, len(rows), tuple(dict.fromkeys(rows))[:NAMED])

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> SourceList:
        read = Fields(raw, where)
        result = cls(read.enum("kind", SourceListKind), read.boolean("settled"), read.integer("count"),
                     read.scalars("missing", "text", limit=NAMED))
        read.done()
        if len(result.missing) > result.count or bool(result.count) != bool(result.missing):
            raise ValueError(f"{where}.count must be the number of all missing parts, and some must be named")
        return result

    @property
    def decides(self) -> bool:
        """Whether a yes needs all of this list."""
        return self.kind in _DECIDING

    @property
    def words(self) -> str:
        """What was missing, in a few words. Only for a list with something missing."""
        named = self.missing[:3]
        more = self.count - len(named)
        return f"{_NOT_SHOWN[self.kind]}: {', '.join(named)}{f' and {more} more' if more else ''}"


def read_source_lists(read: Fields, name: str) -> tuple[SourceList, ...]:
    rows = read.items(name, SourceList.from_mapping, limit=len(SourceListKind))
    unique_by(rows, lambda row: row.kind.value, f"{read.where}.{name}")
    return rows


def left_out(lists: Iterable[SourceList] | None) -> tuple[SourceList, ...]:
    """The lists that had something missing."""
    return tuple(row for row in lists or () if row.count)


def rules_out_yes(lists: Iterable[SourceList] | None) -> bool:
    """Whether too much was missing for a yes. That is also so when nobody recorded what was missing."""
    return lists is None or any(row.decides for row in left_out(lists))


def asks_about_callers(subject: CheckSubject, lists: Iterable[SourceList] | None) -> bool:
    """Whether the agent also has to say if a direct caller hands on what it was given."""
    return subject is CheckSubject.ASSUMPTION and any(
        row.kind is SourceListKind.CALLS_CALLER for row in left_out(lists))


def yes_counts(subject: CheckSubject, lists: Iterable[SourceList] | None, passes_on: CheckAnswer | None) -> bool:
    """Whether a yes counts with what was shown. ``passes_on`` is the answer about the direct callers."""
    return not rules_out_yes(lists) and (passes_on is CheckAnswer.NO or not asks_about_callers(subject, lists))


def shortfall(subject: CheckSubject, lists: Iterable[SourceList] | None) -> int:
    """0 if nothing was missing that a yes may need, 1 if only code above the direct callers was, otherwise 2."""
    return 2 if rules_out_yes(lists) else int(asks_about_callers(subject, lists))
