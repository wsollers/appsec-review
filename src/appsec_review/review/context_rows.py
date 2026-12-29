"""How the context of a review unit is listed: first what concerns the package's own code, then the rest in groups.

A unit's context can have ten thousand entries, nearly all of them tags on other files of the component. A reviewer
reads them as one line each where they concern its own files, and as one line per kind or tag and file elsewhere.
No entry is left out: a line that stands for several of them has a label, and expanding it lists every one.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# The lines a package shows, by file. A file without lines belongs to the package, but no line of it is known.
OwnLines = Mapping[str, Sequence[tuple[int, int]]]
# This tag records that our own catalog has no mapping for something. It says nothing about the code it is on.
UNMAPPED_TAG = "gap:crosswalk-unmapped"
LINE_NUMBERS_CHARS = 80      # longer lists of line numbers are shown as a range that says so
_ON_LINES, _IN_FILES, _UNPLACED, _ELSEWHERE, _BOOKKEEPING = range(5)
_WHERE = {_ON_LINES: "on_the_lines_of_this_package", _IN_FILES: "elsewhere_in_its_files",
          _UNPLACED: "no_place_recorded", _ELSEWHERE: "other_files_of_the_component"}


@dataclass(frozen=True, slots=True)
class ContextListing:
    rows: tuple[Mapping[str, Any], ...]      # every entry; those of one line stand next to each other
    lines: tuple[Mapping[str, Any], ...]     # an entry, or a group: ``label``, ``count`` and ``start`` in ``rows``
    totals: Mapping[str, Any]


def distance(ranges: Sequence[tuple[int, int]], line: int, end: int) -> int:
    return min(max(first - end, line - last, 0) for first, last in ranges)


def _where(entry: Mapping[str, Any], own_lines: OwnLines) -> tuple[int, int]:
    """Which part of the list an entry belongs to, and how far it is from the package's own lines."""
    path, line = entry.get("path"), entry.get("line")
    if not path:
        return _UNPLACED, 0
    if path not in own_lines:
        return _ELSEWHERE, 0
    if not line or not own_lines[path]:
        return _IN_FILES, 1 << 31
    away = distance(own_lines[path], line, entry.get("end_line") or line)
    return (_IN_FILES if away else _ON_LINES), away


def _folders_apart(path: str, folders: Iterable[tuple[str, ...]]) -> int:
    """How many folders have to be left and entered between a file and the nearest file of the package."""
    own = tuple(path.split("/")[:-1])
    best = len(own)
    for folder in folders:
        shared = 0
        for left, right in zip(own, folder):
            if left != right:
                break
            shared += 1
        best = min(best, len(own) + len(folder) - 2 * shared)
    return best


def _line_numbers(entries: Sequence[Mapping[str, Any]]) -> str | None:
    numbers = sorted({entry["line"] for entry in entries if entry.get("line")})
    if not numbers:
        return None
    text = ", ".join(map(str, numbers))
    return text if len(text) <= LINE_NUMBERS_CHARS else \
        f"{numbers[0]}-{numbers[-1]} ({len(numbers)} line numbers, shortened)"


def _group(entries: Sequence[Mapping[str, Any]], number: int, start: int) -> dict[str, Any]:
    first = entries[0]
    names = {entry.get("name") for entry in entries}
    paths = {entry["path"] for entry in entries if entry.get("path")}
    row: dict[str, Any] = {"label": f"U{number}", "role": first["role"], "count": len(entries), "start": start}
    if first.get("tag"):
        row["tag"] = first["tag"]
    elif len(names) == 1 and first.get("name"):
        row["name"] = first["name"]
    if len(paths) > 1:
        row["files"] = len(paths)
    elif paths:
        row["path"] = first["path"]
        if lines := _line_numbers(entries):
            row["lines"] = lines
    return row


def list_context(entries: Iterable[Mapping[str, Any]], own_lines: OwnLines) -> ContextListing:
    """The complete context in reading order, and the lines that stand for it."""
    folders = {tuple(path.split("/")[:-1]) for path in own_lines}
    apart: dict[str, int] = {}
    groups: dict[tuple, list[Mapping[str, Any]]] = {}
    where: Counter[int] = Counter()
    by_kind: Counter[str] = Counter()
    by_tag: Counter[str] = Counter()
    for entry in entries:
        part, away = _where(entry, own_lines)
        where[part] += 1
        role, tag, path = str(entry["role"]), str(entry.get("tag") or ""), str(entry.get("path") or "")
        by_kind[role] += 1
        if tag:
            by_tag[tag] += 1
        if tag == UNMAPPED_TAG:
            key: tuple = (_BOOKKEEPING,)
        elif part in (_ON_LINES, _IN_FILES):
            # Only the same entry again shares a line here.
            key = (part, away, path, entry.get("line") or 0, role, tag, str(entry.get("name") or ""),
                   str(entry["kind"]), entry.get("end_line") or 0)
        elif part == _UNPLACED:
            key = (part, role, tag)
        else:
            if path not in apart:
                apart[path] = _folders_apart(path, folders)
            key = (part, apart[path], path, role, tag)
        groups.setdefault(key, []).append(entry)
    rows: list[Mapping[str, Any]] = []
    lines: list[Mapping[str, Any]] = []
    count = 0
    for key in sorted(groups):
        members = sorted(groups[key], key=lambda entry: (
            str(entry.get("path") or ""), entry.get("line") or 0, str(entry.get("name") or ""), str(entry["ref"])))
        if len(members) == 1:
            lines.append(members[0])
        else:
            count += 1
            lines.append(_group(members, count, len(rows)))
        rows.extend(members)
    totals = {"entries": len(rows), "lines": len(lines), "where": {_WHERE[part]: where[part] for part in sorted(where)},
              "by_kind": dict(by_kind.most_common()), **({"by_tag": dict(by_tag.most_common())} if by_tag else {})}
    return ContextListing(tuple(rows), tuple(lines), totals)


__all__ = ["ContextListing", "LINE_NUMBERS_CHARS", "OwnLines", "UNMAPPED_TAG", "distance", "list_context"]
