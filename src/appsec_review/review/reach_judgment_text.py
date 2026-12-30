"""The text of a question about reachability: what it says, the source it shows, and how one that is too long becomes parts.

A question shows everything that a no depends on, however many lines that is. If one request can't hold it, it is asked in
parts. Together the parts show every line of the main source and every place, so noes to all of them are one to the question.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
import json
from typing import Any, NamedTuple

from appsec_review.review.identity import sha256_hex
from appsec_review.review.lead_first_check_sources import SourceBlock

SIGNATURE_LINES = 8
OVERLAP_LINES = 20                  # lines that two parts of a long function share
MOST_REQUESTS = 8                   # what would take more than these isn't asked: nearly everything calls or names it
WHOLE = 1_000_000_000               # a limit on lines that no function reaches
LISTS = ("places", "address_taken_at", "callers_may_be_missing_at", "pointer_calls", "callers", "named_outside_the_build")

_REST = ("The source is too long for one request, so it is asked about in parts. The rest is asked about separately: that it "
         "isn't shown here is no reason for cannot_tell.")
_LINES = "This part is only about what the shown lines do. A value from lines that aren't shown may be untrusted."
_PLACES = "This part is only about the callers and places that are listed or shown here, and not about all of them."

_ALL_PLACES = "all_places_shown_that_name"
NOT_SHOWN_OF = "source_not_shown_of"            # functions that have a part in the question

Read = Callable[[], SourceBlock | None]


class Way(NamedTuple):
    """A caller or another place that a no is about as well."""

    group: str                      # the list of the content that names it, empty if none does
    told: Any
    read: Read


@dataclass(slots=True)
class Evidence:
    """What a question shows, before the source is read. A no counts only if all but ``extra`` is there and whole."""

    content: dict[str, Any]
    main: Read | None
    ways: list[Way] = field(default_factory=list)
    signatures: list[Read] = field(default_factory=list)    # the first lines are enough
    last_signatures: list[Read] = field(default_factory=list)   # the same, shown after the ways
    extra: list[tuple[str, Read | None]] = field(default_factory=list)   # by function, None: over the limit
    whole: bool = True
    window: Callable[[int], SourceBlock | None] | None = None   # so many lines of a main source that is too long
    splits: bool = True             # whether noes to its parts would be one to the question
    # What decides it, to be looked up before it is asked:
    helpers: list[tuple[str, Read]] = field(default_factory=list)   # functions, by name
    places: list[tuple[str, int]] = field(default_factory=list)     # what these lines name
    variables_of: tuple[str, int, int] | None = None                # what these lines of a file use: the main source
    left_out: int = 0               # ways that not even all parts could show


class Piece(NamedTuple):
    """What one part shows."""

    first: int                      # lines of the main source, 0 for only the beginning
    last: int
    start: int                      # of the ways
    stop: int


class More(NamedTuple):
    """Source that was looked up for a question, and what the question says about it."""

    reads: tuple[Read, ...]
    content: Mapping[str, Any]


class Text(NamedTuple):
    content: dict[str, Any]
    blocks: tuple[SourceBlock, ...]
    missing: bool                   # something isn't in the source or was cut
    too_large: bool                 # a request can't hold it all
    left_out: int = 0               # ways that it doesn't show for that

    @property
    def whole(self) -> bool:
        return not self.missing and not self.too_large

    @property
    def tokens(self) -> int:
        return tokens(self.content, self.blocks)


def hash_of(content: Mapping[str, Any], blocks: Sequence[SourceBlock]) -> str:
    return sha256_hex({**content, "sources": [block.content() for block in blocks]})


def tokens(content: Mapping[str, Any], blocks: Sequence[SourceBlock]) -> int:
    shown = {**content, "sources": [block.content() for block in blocks]}
    return len(json.dumps(shown, ensure_ascii=False)) // 4 + 40


def told_tokens(told: Any) -> int:
    return len(json.dumps(told, ensure_ascii=False)) // 4 + 1


def text_of(shown: Evidence, room: int, *, piece: Piece | None = None, more: More | None = None, only_whole: bool = False
            ) -> Text:
    """Read the source. ``only_whole``: a text with something left out isn't used, so it needn't be complete."""
    content, ways = dict(shown.content), shown.ways
    if piece is not None:
        ways = ways[piece.start:piece.stop]
        content = _part_of(content, piece)
    if more is not None:
        content.update(more.content)
    left = room - tokens(content, ())
    listed: dict[str, list[Any]] = {}
    too_large, left_out = False, 0
    for at, way in enumerate(ways):
        if way.group:
            left -= told_tokens(way.told)
            if left < 0:
                listed.setdefault(way.group, []).append("there are more")
                left_out = len(ways) - at
                ways, too_large = ways[:at], True
                break
            listed.setdefault(way.group, []).append(way.told)
    content.update(listed)
    missing = not shown.whole
    found: dict[SourceBlock, None] = {}
    if shown.main is not None:
        main = shown.main()
        if main is None:
            return Text(content, (), True, too_large)
        missing = missing or is_shortened(main)
        if piece is not None:
            found.update(dict.fromkeys(_cut(main, piece)))
        else:
            if (size := tokens({}, [main])) > left:
                too_large = True
                lines = len(main.lines) * max(0, left) * 2 // (3 * size)
                if tokens({}, [cut := _within(main, left)]) <= left:
                    main = cut
                else:
                    main = shown.window(lines) if shown.window is not None and lines else None
                    if main is None:
                        return Text(content, (), missing, True)
                    main = _within(main, left)
            found[main] = None
    for read in shown.signatures:
        block = read()
        if block is None:
            missing = True
        else:
            missing = missing or bool(block.cut)
            found[block] = None
    left = room - tokens(content, tuple(found))
    for way in ways:
        if only_whole and (missing or too_large) and found:
            return Text(content, tuple(found), missing, too_large)
        block = way.read()
        missing = missing or block is None or is_shortened(block)
        if block is not None and block not in found:
            if (size := tokens({}, [block])) > left:
                too_large = True
                left_out += 1
            else:
                found[block] = None
                left -= size
    if not found:
        return Text(content, (), True, too_large, left_out)
    for read in shown.last_signatures:
        block = read()
        if block is None or block.cut:
            missing = True
        elif block not in found:
            if (size := tokens({}, [block])) > left:
                too_large = True
            else:
                found[block] = None
                left -= size
    added = []
    for read in more.reads if more is not None else ():
        block = read()
        if block is None or block.cut or (size := tokens({}, [block])) > left:
            missing = True                      # it was there and fitted when it was looked up
        elif not any(other.covers(block) for other in found):
            found[block] = None
            added.append(block)
            left -= size
    extra = [(name, read() if read is not None else None) for name, read in shown.extra]
    extra = [(name, block) for name, block in extra
             if block is None or block not in found and not any(other.covers(block) for other in added)]
    fitting, without = _fitting(extra, left)
    if without:
        left -= told_tokens({NOT_SHOWN_OF: [name for name, _ in extra]})
        fitting, without = _fitting(extra, left)
        if left < 0:
            too_large = True
        else:
            content[NOT_SHOWN_OF] = without
    found.update(dict.fromkeys(fitting))
    return Text(content, tuple(found), missing, too_large, left_out)


def _fitting(extra: Sequence[tuple[str, SourceBlock | None]], left: int) -> tuple[list[SourceBlock], list[str]]:
    """The blocks that so many tokens can hold, and the names of the other functions."""
    fitting: list[SourceBlock] = []
    without: dict[str, None] = {}
    for name, block in extra:
        if block is None or (size := tokens({}, [block])) >= left:
            without[name] = None
        else:
            fitting.append(block)
            left -= size
    return fitting, list(without)


def is_shortened(block: SourceBlock) -> bool:
    return block.partial is not None or bool(block.cut)


def _within(block: SourceBlock, room: int) -> SourceBlock:
    """The block with as many of its long lines cut as it takes to fit, the longest first."""
    for number in sorted(long := block.long_lines(), key=lambda number: -long[number]):
        if tokens({}, [block]) <= room:
            break
        block = block.with_cut([number])
    return block


def split(shown: Evidence, room: int) -> list[Piece]:
    """The parts of a question that no request can hold. Empty if they couldn't show everything either."""
    if not shown.splits or not shown.whole:
        return []
    main = shown.main() if shown.main is not None else None
    if shown.main is not None and (main is None or is_shortened(main)):
        return []
    signatures = [read() for read in (*shown.signatures, *shown.last_signatures)]
    if any(block is None or block.cut for block in signatures):
        return []
    head = [*filter(None, signatures), *(_cut(main, Piece(0, 0, 0, 0)) if main is not None else ())]
    space = room - tokens(_part_of(shown.content, Piece(1, 1, 0, 1)), head) - 20
    fill = space * 3 // 4                       # leaves room for what is looked up later
    size = tokens({}, [main]) if main is not None else 0
    sizes = []
    left = MOST_REQUESTS * fill - size
    for at, way in enumerate(shown.ways):
        block = way.read()
        if block is None or is_shortened(block):
            return []
        sizes.append(tokens({}, [block]) + (told_tokens(way.told) if way.group else 0))
        left -= sizes[-1]
        if left < 0:
            shown.left_out = max(shown.left_out, len(shown.ways) - at)
            return []
    if main is None or size <= fill // 2:
        groups = _groups(sizes, fill - size, space - size)
        return [Piece(main.first_line if main else 0, main.last_line if main else 0, *group) for group in groups]
    runs = list(_runs(main, fill))
    groups = _groups(sizes, fill, space)
    if not runs or (sizes and not groups):
        return []
    return [*(Piece(first, last, 0, 0) for first, last in runs), *(Piece(0, 0, *group) for group in groups)]


def _groups(sizes: Sequence[int], fill: int, most: int) -> list[tuple[int, int]]:
    """Neighbours that fit together. Empty if one alone doesn't fit."""
    if any(size > most for size in sizes):
        return []
    found, start, used = [], 0, 0
    for at, size in enumerate(sizes):
        if at > start and used + size > fill:
            found.append((start, at))
            start, used = at, 0
        used += size
    return [*found, (start, len(sizes))] if sizes else []


def _runs(main: SourceBlock, fill: int) -> Iterator[tuple[int, int]]:
    """First and last line of each part of a long source."""
    sizes = [told_tokens(line) + 1 for line in main.lines]
    if max(sizes) > fill // 2:
        return
    start = 0
    while True:
        stop, used = start, 0
        while stop < len(sizes) and used + sizes[stop] <= fill:
            used += sizes[stop]
            stop += 1
        yield main.first_line + start, main.first_line + stop - 1
        if stop == len(sizes):
            return
        start = max(start + 1, stop - OVERLAP_LINES)


def _cut(main: SourceBlock, piece: Piece) -> Iterator[SourceBlock]:
    """The beginning of the main source and the lines of the part."""
    if piece.first <= main.first_line and main.last_line <= piece.last:
        yield main
        return
    beginning = main.first_line, min(main.last_line, main.first_line + SIGNATURE_LINES - 1)
    for first, last in dict.fromkeys((beginning, (piece.first, piece.last) if piece.first else beginning)):
        yield replace(main, first_line=first, lines=main.lines[first - main.first_line:last - main.first_line + 1],
                      partial=f"lines {first}-{last} of lines {main.first_line}-{main.last_line}")


def _part_of(content: Mapping[str, Any], piece: Piece) -> dict[str, Any]:
    """What a part says: nothing about the places and callers that other parts show."""
    kept = {name: value for name, value in content.items() if name not in LISTS}
    if _ALL_PLACES in kept:
        kept["some_places_shown_that_name"] = kept.pop(_ALL_PLACES)
    return {**kept, "only_about": _about(piece)}


def _about(piece: Piece) -> dict[str, Any]:
    if piece.start == piece.stop:
        return {"lines": f"{piece.first}-{piece.last}", "note": f"{_REST} {_LINES}"}
    return {"note": f"{_REST} {_PLACES}"}


__all__ = ["Evidence", "MOST_REQUESTS", "More", "Piece", "Read", "SIGNATURE_LINES", "Text", "WHOLE", "Way", "hash_of", "is_shortened", "split", "text_of",
           "told_tokens", "tokens"]
