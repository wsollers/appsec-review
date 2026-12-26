"""Splits the source of a board area into slices that every team turn can show in full.

The character limits of a turn stay as they are. What does not fit becomes another board item, so the number of
items follows from the amount of source and no line depends on a count to be reviewed.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import accumulate
import re

from appsec_review.review.independent_club import SourceRange

# A larger file is cut. This is the character limit every turn has for one excerpt.
SLICE_FILE_CHARS = 24_000
# One part of a cut file, header context included. Two of them fill an item.
SLICE_PART_CHARS = 20_000
# Lines of one file in one turn, for files of many short lines.
SLICE_LINES = 3_000
# All files of one item. The smallest turn, reconcile, shows 48,000 characters; the rest is left for the source
# that a follow-up brings in.
SLICE_ITEM_CHARS = 40_000
# Entities one item names. It only decides where to cut; a single function with more keeps all of them.
SLICE_ENTITIES = 256

HEADER_LINES = 40
HEADER_CHARS = 1_600
OVERLAP_LINES = 20
OVERLAP_CHARS = 1_000

_TABLE_MIN_LINES = 1_000
_TABLE_LITERAL_SHARE = 0.98
_LITERAL_RE = re.compile(
    r"""/\*.*?\*/|//.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b0[xX][0-9a-fA-F]+[uUlL]*\b"""
    r"""|\b\d[\d.]*(?:[eE][-+]?\d+)?[fFuUlL]*\b|\b(?:true|false|null|nullptr|NULL)\b"""
)
_PUNCTUATION_RE = re.compile(r"[\s,;:{}\[\]()+-]*")
_FUNCTION_RE = re.compile(
    r"\)\s*(?:(?:const|noexcept|override|final|mutable)\b\s*|->[^;{}]*)*\{|\b(?:def|fn|func|function|lambda|sub)\b"
)


@dataclass(frozen=True, slots=True)
class Construct:
    """An accepted entity of an area and the lines it covers. Line 0 means that it has no location."""

    entity_id: str
    path: str = ""
    start_line: int = 0
    end_line: int = 0
    # Functions and graph facts belong to every slice they reach into, other entities to the one they start in.
    spans: bool = True
    direct_fact: bool = False


@dataclass(slots=True)
class AreaSlice:
    """One board item: its files, the ranges of files it holds in part, and its entities."""

    chars: int = 0
    paths: list[str] = field(default_factory=list)
    ranges: list[SourceRange] = field(default_factory=list)
    entity_ids: set[str] = field(default_factory=set)
    direct_facts: int = 0


def file_header(lines: Sequence[str], start_line: int) -> list[str]:
    """The file's first lines, repeated as context for a slice that starts further down."""
    header: list[str] = []
    room = HEADER_CHARS
    for line in lines[:min(HEADER_LINES, start_line - 1)]:
        room -= len(line) + 1
        if room < 0:
            break
        header.append(line)
    return header


def is_data_table(lines: Sequence[str], *, has_function: bool) -> bool:
    """True for a long file of literals only. Anything that could be a function body rules it out."""
    if has_function or len(lines) < _TABLE_MIN_LINES:
        return False
    if _FUNCTION_RE.search("\n".join(_LITERAL_RE.sub("", line) for line in lines)):
        return False
    filled = [line for line in lines if line.strip()]
    literal = sum(1 for line in filled if _PUNCTUATION_RE.fullmatch(_LITERAL_RE.sub("", line)))
    return len(filled) >= _TABLE_MIN_LINES and literal >= _TABLE_LITERAL_SHARE * len(filled)


def split_file(
    path: str,
    lines: Sequence[str],
    functions: Iterable[tuple[int, int]] = (),
    entity_spans: Iterable[tuple[int, int]] = (),
) -> tuple[SourceRange, ...]:
    """Cut one file into ranges that fit a turn, between functions where possible.

    Together the ranges cover every line. They overlap only where a function is larger than a slice.
    """
    total = len(lines)
    if not total:
        return ()
    # A cut at line c separates c-1 from c. depth[c] is the number of functions it would divide.
    depth_steps = [0] * (total + 3)
    ends: set[int] = set()
    function_spans: list[tuple[int, int]] = []
    for start, end in functions:
        end = min(end, total)
        if not 1 <= start <= end:
            continue
        depth_steps[start + 1] += 1
        depth_steps[end + 1] -= 1
        ends.add(end)
        function_spans.append((start, end))
    depth = list(accumulate(depth_steps))
    function_spans.sort()
    chars_to = [0, *accumulate(len(line) + 1 for line in lines)]
    entity_starts: Counter[int] = Counter()
    entity_steps = [0] * (total + 3)
    for start, end in entity_spans:
        if 1 <= start <= total:
            entity_starts[start] += 1
            entity_steps[start + 1] += 1
            entity_steps[min(max(end, start), total) + 1] -= 1
    entities_to = [0, *accumulate(entity_starts[line] for line in range(1, total + 1))]
    entities_across = list(accumulate(entity_steps))

    def quality(cut: int) -> int:
        line = lines[cut - 1]
        top_level = bool(line) and not line[0].isspace() and line[0] not in "{})"
        if top_level and not lines[cut - 2].strip():
            return 3
        return 2 if cut - 1 in ends else int(top_level)

    if chars_to[total] <= SLICE_FILE_CHARS and total <= SLICE_LINES and entities_to[total] <= SLICE_ENTITIES:
        return (SourceRange(path, 1, total),)

    ranges: list[SourceRange] = []
    start = 1
    # Lines up to here are covered; an overlap restarts before it.
    covered = 0
    while covered < total:
        budget = SLICE_PART_CHARS - sum(len(line) + 1 for line in file_header(lines, start))
        if chars_to[start] - chars_to[start - 1] > budget:
            length = len(lines[start - 1])
            for offset in range(0, length, budget - 1):
                ranges.append(SourceRange(path, start, start, offset, min(offset + budget - 1, length)))
            covered = start
            start += 1
            continue
        last = min(bisect_right(chars_to, chars_to[start - 1] + budget) - 1, start + SLICE_LINES - 1)
        if last <= covered:
            # The next line fits only without the overlap.
            start = covered + 1
            continue
        by_entities = bisect_right(
            entities_to, entities_to[start - 1] + max(1, SLICE_ENTITIES - entities_across[start])
        ) - 1
        last = max(min(last, by_entities), covered + 1)
        if last >= total:
            ranges.append(SourceRange(path, start, total))
            break

        window = chars_to[last] - chars_to[start - 1]
        first_cut = covered + 2
        between = [cut for cut in range(first_cut, last + 2) if depth[cut] == 0]
        cut = 0
        if between:
            late = [c for c in between if chars_to[c - 1] - chars_to[start - 1] >= 0.75 * window]
            cut = max(late, key=lambda c: (quality(c), c)) if late else between[-1]
            if chars_to[cut - 1] - chars_to[start - 1] < 0.35 * window:
                # Rather than leave the slice nearly empty, start a function that needs several slices anyway.
                crossing = next(((s, e) for s, e in function_spans if s >= cut and s <= last < e), None)
                if crossing and chars_to[crossing[1]] - chars_to[crossing[0] - 1] > SLICE_PART_CHARS - HEADER_CHARS:
                    cut = 0
        if cut and (function_spans or quality(cut)):
            ranges.append(SourceRange(path, start, cut - 1))
            covered, start = cut - 1, cut
            continue

        inside = [c for c in range(first_cut, last + 2) if chars_to[c - 1] - chars_to[start - 1] >= 0.75 * window]
        inside = inside or [last + 1]
        cut = min(inside, key=lambda c: (depth[c], bool(lines[c - 2].strip()), -c))
        ranges.append(SourceRange(path, start, cut - 1))
        covered = cut - 1
        restart = cut
        while (
            restart - 1 > start
            and cut - restart < OVERLAP_LINES
            and chars_to[cut - 1] - chars_to[restart - 2] <= OVERLAP_CHARS
        ):
            restart -= 1
        start = restart
    return tuple(ranges)


def slice_area(
    paths: Iterable[str],
    lines_by_path: Mapping[str, Sequence[str]],
    constructs: Iterable[Construct],
    functions_by_path: Mapping[str, Collection[tuple[int, int]]],
    file_ids: Mapping[str, str],
) -> list[AreaSlice]:
    """Distribute an area's files and entities over as few items as fit a turn, in path order.

    A path that is missing in ``lines_by_path`` has no readable text and takes no room.
    """
    paths = sorted(paths)
    by_path: dict[str, list[Construct]] = {}
    for construct in constructs:
        by_path.setdefault(construct.path, []).append(construct)

    slices = [AreaSlice()]
    first_with: dict[str, AreaSlice] = {}

    def add(path: str, chars: int, part: SourceRange | None, members: list[Construct]) -> None:
        ids = {member.entity_id for member in members}
        if path in file_ids:
            ids.add(file_ids[path])
        current = slices[-1]
        if current.paths and (
            current.chars + chars > SLICE_ITEM_CHARS
            or (chars and len(current.entity_ids | ids) > SLICE_ENTITIES)
        ):
            current = AreaSlice()
            slices.append(current)
        if path not in current.paths:
            current.paths.append(path)
        current.chars += chars
        current.entity_ids |= ids
        current.direct_facts += sum(member.direct_fact for member in members)
        if part is not None:
            current.ranges.append(part)
        first_with.setdefault(path, current)

    for path in paths:
        members = by_path.pop(path, [])
        lines = lines_by_path.get(path)
        if not lines:
            add(path, 0, None, members)
            continue
        located = [m for m in members if 1 <= m.start_line <= len(lines)]
        parts = split_file(
            path, lines, functions_by_path.get(path, ()),
            [(m.start_line, m.end_line if m.spans else m.start_line) for m in located],
        )
        chars = sum(len(line) + 1 for line in lines)
        if len(parts) == 1:
            add(path, chars, None, members)
            continue
        placed: set[str] = set()
        for part in parts:
            if part.end_char:
                size = part.end_char - part.start_char + 1
            else:
                size = sum(len(line) + 1 for line in lines[part.start_line - 1:part.end_line])
            size += sum(len(line) + 1 for line in file_header(lines, part.start_line))
            inside = [
                m for m in located
                if (part.touches(m.start_line, max(m.start_line, m.end_line)) if m.spans
                    else m.entity_id not in placed and part.touches(m.start_line))
            ]
            placed.update(m.entity_id for m in inside)
            add(path, size, part, inside)
        first = first_with[path]
        for member in members:
            if member.entity_id not in placed:
                first.entity_ids.add(member.entity_id)
                first.direct_facts += member.direct_fact

    # Entities of a file outside the area, or of no file, describe the area as a whole.
    for members in by_path.values():
        for member in members:
            slices[0].entity_ids.add(member.entity_id)
            slices[0].direct_facts += member.direct_fact
    return slices
