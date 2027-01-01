"""Which areas of the club's board hold a function that the program declares as the handler of a remote message.

Such a function takes what another machine sent, also when nobody declared it as an entry point and no known route leads to it.
The declarations are recognised by their form (``owasp_workbench.message_lists``), from the source alone. A program without
them gets no such areas.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from functools import lru_cache

from appsec_review.owasp_workbench.c_subjects import blank_excerpt
from appsec_review.owasp_workbench.message_lists import Definition, MessageLists
from appsec_review.owasp_workbench.subject_selection import C_CPP, subject_language
from appsec_review.reachability.input_routes import Routes
from appsec_review.review.independent_club import ComponentBoardItem


class MessageHandlers:
    """Takes the lines of the board's files one by one. ``read`` gives the lines of one of them again."""

    def __init__(self, read: Callable[[str], Sequence[str] | None]) -> None:
        self._again = lru_cache(maxsize=8)(read)
        self._lists = MessageLists()
        self._numbers: dict[str, int] = {}

    def see(self, path: str, lines: Sequence[str]) -> None:
        if path not in self._numbers and subject_language(path) == C_CPP:
            self._numbers[path] = len(self._numbers)
            self._lists.read(self._numbers[path], path, "\n".join(lines))

    def areas(self, builds: Sequence[Routes], items: Sequence[ComponentBoardItem]) -> set[int]:
        """The positions of the areas with at least one line of a declared handler."""
        lists, paths = self._lists, list(self._numbers)
        known: set[Definition] = set()
        for number, path in enumerate(paths):
            for build in builds:
                known.update(Definition(number, name, first, max(first, last)) for name, first, last in _functions(build, path))
        for definition in sorted(known, key=lambda item: (item.file, item.first, item.last, item.name)):
            lists.define(definition.file, definition.name, definition.first, definition.last)

        def head(definition: Definition) -> str:
            lines = self._again(paths[definition.file]) or ()
            return blank_excerpt("\n".join(lines[definition.first - 1:definition.last])).split("{", 1)[0]

        places: dict[str, list[tuple[int, int]]] = {}
        for handler in lists.handlers(head):
            places.setdefault(paths[handler.definition.file], []).append((handler.definition.first, handler.definition.last))
        return {at for at, item in enumerate(items) for path in item.source_paths if path in places
                if not (parts := item.ranges_for(path))
                or any(part.start_line <= last and part.end_line >= first for part in parts for first, last in places[path])}


def _functions(build: Routes, path: str) -> list[tuple[str, int, int]]:
    return [row for file in build.program.files(path) for row in build.program.store.execute(
        "SELECT name,start_line,end_line FROM functions WHERE file=? AND has_body=1", (file,))]
