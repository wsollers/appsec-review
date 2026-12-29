"""Which seeds win when a scope has more candidates than its limit.

Priority (path tier, then severity) always decides first. Candidates of equal priority share the
remaining places across folders instead of being taken in path order: path order would spend the
whole limit on whichever folders sort first and leave the rest of the program without seeds.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from pathlib import PurePosixPath
from typing import Any, TypeVar

T = TypeVar("T")
Span = tuple[str, int, int]

MAX_FOLDER_ROWS = 64
OTHER_FOLDERS = "(other folders)"

# Cppcheck reports these at error severity when it could not see the source as compiled, so they rank
# after every other finding. All but missingReturn are outright parse failures. missingReturn fires on
# functions that return through an unexpanded macro or end in a call that never returns, and a build's
# own compiler already diagnoses the real cases.
_CPPCHECK_BLIND_SPOTS = frozenset({
    "cppcheckerror", "internalasterror", "internalerror", "missingreturn", "preprocessorerrordirective",
    "syntaxerror", "unknownmacro",
})


def is_scanner_blind_spot(scanner: str, rule: str) -> bool:
    """Whether an observation reflects what the scanner could not see, rather than a suspected defect."""
    return ("cppcheck" in scanner.lower()
            and rule.lower().removeprefix("cppcheck-") in _CPPCHECK_BLIND_SPOTS)


def selection_order(items: Iterable[T], *, span: Callable[[T], Span],
                    priority: Callable[[T], Any]) -> list[T]:
    """Every item, best first: by ``priority``, then taking turns between folders, files and lines.

    The result depends only on the items, not on the order they are supplied in.
    """
    levels: dict[Any, list[tuple[Span, T]]] = {}
    for item in items:
        levels.setdefault(priority(item), []).append((span(item), item))
    return [item for level in sorted(levels)
            for _span, item in _take_turns(sorted(levels[level], key=lambda pair: pair[0]), 0)]


def _take_turns(entries: list[tuple[Span, T]], depth: int) -> list[tuple[Span, T]]:
    """Interleave path-sorted entries that share their first ``depth`` folders."""
    if len(entries) < 2:
        return entries
    direct: dict[str, list[tuple[Span, T]]] = {}
    folders: dict[str, list[tuple[Span, T]]] = {}
    for entry in entries:
        parts = entry[0][0].split("/")
        if len(parts) - 1 > depth:
            folders.setdefault(parts[depth], []).append(entry)
        else:
            direct.setdefault(entry[0][0], []).append(entry)
    groups = [_take_turns(folders[name], depth + 1) for name in sorted(folders)]
    if direct:
        groups.insert(0, _interleave([direct[path] for path in sorted(direct)]))
    return _interleave(groups)


def _interleave(groups: Sequence[list[T]]) -> list[T]:
    if len(groups) == 1:
        return groups[0]
    result: list[T] = []
    active = list(groups)
    position = 0
    while active:
        result.extend(group[position] for group in active)
        position += 1
        active = [group for group in active if len(group) > position]
    return result


def folder_counts(candidates: Iterable[str], chosen: Iterable[str]) -> tuple[tuple[str, int, int], ...]:
    """``(folder, candidates, chosen)`` at the first level where the candidate paths diverge."""
    paths = list(candidates)
    parents = [PurePosixPath(path).parts[:-1] for path in paths]
    shared = 0
    if parents:
        for level in zip(*parents):
            if len(set(level)) != 1:
                break
            shared += 1

    def folder(path: str) -> str:
        parts = PurePosixPath(path).parts[:-1]
        return "/".join(parts[:shared + 1]) or "."

    totals = Counter(folder(path) for path in paths)
    kept = Counter(folder(path) for path in chosen)
    rows = [(name, totals[name], kept[name]) for name in sorted(totals, key=lambda name: (-totals[name], name))]
    if len(rows) > MAX_FOLDER_ROWS:
        rest = rows[MAX_FOLDER_ROWS - 1:]
        rows = [*rows[:MAX_FOLDER_ROWS - 1],
                (OTHER_FOLDERS, sum(row[1] for row in rest), sum(row[2] for row in rest))]
    return tuple(rows)
