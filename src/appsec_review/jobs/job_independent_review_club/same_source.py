"""Areas of the club's board whose source lines are all in an earlier area too.

Several projects can compile the same file. Each then has an area for it, because they can compile it differently. Such a repeat
stays on the board, after all areas with source of their own. Whether the copies behave alike isn't decided here.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from appsec_review.indexing.compile_facts import sources_of
from appsec_review.review.independent_club import ComponentBoardItem, SourceRange

Defines = Mapping[str, set[frozenset[str]]]     # per file, each set of defines that a recorded compiler command has for it


def recorded_defines(results: Iterable[Mapping[str, Any]]) -> Defines:
    """The defines in ``compile_flags`` facts. Values that were withheld look the same, so a difference can stay unseen."""
    found: dict[str, set[frozenset[str]]] = defaultdict(set)
    for result in results:
        for command in result.get("command_facts") or ():
            # "/DNAME" and "-DNAME" say the same; "/UNAME" doesn't.
            defines = frozenset(str(token.get("safe_value") or "?withheld")[1:] for token in command.get("ordered_tokens") or ()
                                if token.get("kind") in {"define", "undefine"})
            for path in sources_of(result):
                found[path].add(defines)
    return found


class FirstCopies:
    """Takes the areas in their work order and tells which of them repeat an area that was taken before."""

    def __init__(self, items: Sequence[ComponentBoardItem], defines: Defines | None = None) -> None:
        self._items = items
        self._defines = defines or {}
        self._taken: dict[str, list[int]] = defaultdict(list)      # the first copies with a file, in the order they were taken
        self._first: dict[int, int] = {}                           # the position of a repeat, and that of its first copy

    def take(self, at: int) -> bool:
        """Whether the area at this position has lines that no single area before it has."""
        item = self._items[at]
        paths = item.source_paths
        first = next((other for other in self._taken[paths[0]] if _holds(self._items[other], item)), None) if paths else None
        if first is not None:
            self._first[at] = first
            return False
        for path in paths:
            self._taken[path].append(at)
        return True

    @property
    def same_as(self) -> dict[str, str]:
        """The area ids of the repeats, each with that of its first copy."""
        return {self._items[at].area_id: self._items[first].area_id for at, first in self._first.items()}

    def noted(self, items: Iterable[ComponentBoardItem]) -> list[ComponentBoardItem]:
        """The areas with what their reviewers should know about the copies."""
        by_id = {item.area_id: item for item in self._items}
        same_as = self.same_as
        copies = Counter(same_as.values())
        noted = []
        for item in items:
            if first := same_as.get(item.area_id):
                text = (f"All source lines of this area are also in {first} ({by_id[first].name}), which comes earlier in the work order. "
                        "This is an area of its own because another project can compile them differently.")
            elif count := copies[item.area_id]:
                text = (f"{count} later area(s) have the same source lines as this one, or a part of them: another project can compile "
                        "them differently.")
            else:
                noted.append(item)
                continue
            noted.append(replace(item, same_source=(text, self._difference(item))))
        return noted

    def _difference(self, item: ComponentBoardItem) -> str:
        differ = [path for path in item.source_paths if len(self._defines.get(path, ())) > 1]
        if not differ:
            return "No difference in compiler defines is recorded for its files, which doesn't prove that there is none."
        return (f"Recorded compiler commands have different defines for {len(differ)} of its {len(item.source_paths)} file(s), such as "
                f"{differ[0]}: consider what each of them compiles.")


def _holds(area: ComponentBoardItem, other: ComponentBoardItem) -> bool:
    """Whether every line of ``other`` is in ``area``."""
    for path in other.source_paths:
        if path not in area.source_paths:
            return False
        own, wanted = area.ranges_for(path), other.ranges_for(path)
        if own and not (wanted and all(any(_within(part, whole) for whole in own) for part in wanted)):
            return False
    return True


def _within(part: SourceRange, whole: SourceRange) -> bool:
    lines = whole.start_line <= part.start_line and part.end_line <= whole.end_line
    return lines and (not whole.end_char or bool(part.end_char) and whole.start_char <= part.start_char and part.end_char <= whole.end_char)
