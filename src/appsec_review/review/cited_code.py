"""Which functions of a file the cited lines belong to: a line, or every function that a range of lines touches.

In C and C++ a lambda or a member of a local class is a function of its own, as in the program store, so tree-sitter's parse
of the file goes first. Where it has no function, and in other languages, the text rules of ``slicing.spans`` find it.
"""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable, Sequence
from functools import cached_property
from pathlib import PurePosixPath
import re
from typing import NamedTuple

from .line_owners import C_FAMILY, ERROR, FUNCTIONS, LAMBDA, MACROS, Node, ParsedFile
from .slicing import spans
from .slicing.macro_functions import macro_definitions

#: A range that touches more functions than this isn't followed into them.
MAX_FUNCTIONS = 10
_HEADER_LINES = 20

# What may stand between the parameters of a C or C++ function and its body. Anything else: the word before wasn't its name.
_AFTER_PARAMETERS = re.compile(
    r"(?:\s|&|(?:const|volatile|override|final|mutable)\b|noexcept\b(?:\s*\([^()]*\))?|throw\s*\([^()]*\))*"
    r"(?:$|\{|:(?!:)|->|\[\[|(?:try|requires)\b)")
_NOT_CODE = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|^[ \t]*#[^\n]*", re.DOTALL | re.MULTILINE)


class CitedCode(NamedTuple):
    """Cited lines in the same function."""

    line: int
    function: tuple[int, ...]       # equal for lines of the same function, empty outside of any
    name: str = ""                  # empty if the text doesn't show it


class Cited(NamedTuple):
    parts: tuple[CitedCode, ...]    # the first one is that of the first line
    whole: bool = True              # False: the range touches too many functions, and only its first line was looked up


class FileFunctions:
    """The functions of one version of a file. What it finds is kept, so that many citations in one file cost little."""

    def __init__(self, path: str, lines: Sequence[str], parsed: ParsedFile | None) -> None:
        self._path, self._lines = path, tuple(lines)
        self._c = PurePosixPath(path).suffix.casefold() in C_FAMILY
        nodes = {node for node in parsed.nodes if node.kind in (*FUNCTIONS, *MACROS, ERROR)} if parsed and self._c else set()
        self._parsed = ParsedFile(nodes, cut=parsed.cut if parsed else False)
        self._headers: dict[tuple[int, int], tuple[str, int]] = {}

    def cited(self, first: int, last: int | None = None) -> Cited:
        """The code of a range: each function that it touches once, and once what is in none.

        A line whose parse is in doubt is never taken for one of the function around it, which may be the wrong one.
        """
        if last is None or last <= first:
            return Cited((self._at(first),))
        around = [node for node in self._parsed.nodes if node.kind in FUNCTIONS and node.first <= last and node.last >= first]
        nodes = around + [node for node in self._parsed.nodes if node.kind not in FUNCTIONS and node.first <= last
                          and node.last >= first and any(map(node.inside, around))]
        if len(nodes) <= MAX_FUNCTIONS:
            by_text = [] if self._covered(around, first, last) else [
                found for found in (*self._macros, *self._extents) if found[0] <= last and found[1] >= first
                and not any(node.first <= found[0] and found[1] <= node.last for node in around)]
            if len(nodes) + len(by_text) <= MAX_FUNCTIONS:
                return Cited(self._parts(first, last, [*((node.first, node.last) for node in nodes),
                                                       *((found[0], found[1]) for found in by_text)]))
        return Cited((self._at(first),), whole=False)

    def _covered(self, around: Iterable[Node], first: int, last: int) -> bool:
        reached = first
        for node in sorted(around, key=lambda node: node.first):
            if node.first > reached and any(self._written(line) for line in range(reached, node.first)):
                return False
            reached = max(reached, node.last + 1)
        return not any(self._written(line) for line in range(reached, last + 1))

    def _written(self, line: int) -> bool:
        """Whether the line has text. One that the file doesn't have is no empty line: the range is from another version."""
        return line > len(self._lines) or bool(self._lines[line - 1].strip())

    def _parts(self, first: int, last: int, spans_there: Iterable[tuple[int, int]]) -> tuple[CitedCode, ...]:
        # The function can only change where one begins or ends, and on a lambda's first and last line it is shared.
        starts = sorted({first, *(line for start, end in spans_there for line in (start, start + 1, end, end + 1)
                                  if first <= line <= last)})
        parts: dict[tuple[int, ...], CitedCode] = {}
        for start, following in zip(starts, (*starts[1:], last + 1), strict=True):
            found = self._at(start)
            if start != first and not found.function:
                line = next((line for line in range(start, following) if self._written(line)), None)
                if line is None:
                    continue
                found = found._replace(line=line)
            elif start != first and found.function in self._headers:
                line = self._headers[found.function][1]     # the line with the name: the program store has it from there
                if start <= line <= last and self._at(line).function == found.function:
                    found = found._replace(line=line)
            parts.setdefault(found.function, found)
        # The first and last line of a lambda say nothing new next to the lambda and the function around it.
        return tuple(part for number, part in enumerate(parts.values()) if not number or len(part.function) % 2
                     or len(part.function) < 4 or any(owner not in parts for owner in zip(part.function[::2], part.function[1::2])))

    def _at(self, line: int) -> CitedCode:
        owners = sorted(self._parsed.owners(line), key=lambda node: (node.start, -node.end))
        if not owners:
            found = self._by_text(line)
            return CitedCode(line, found[:2], found[2]) if found is not None else CitedCode(line, ())
        outer = owners[0]
        function = tuple(number for node in owners for number in (node.first, node.last))
        doubtful = [node.first for node in self._parsed.nodes if node.kind not in FUNCTIONS and node.holds(line)
                    and any(map(node.inside, owners))]
        if self._parsed.cut or doubtful:
            function += (line if self._parsed.cut else min(doubtful),)
        named = outer.kind != LAMBDA and all(node.inside(outer) for node in owners[1:])
        return CitedCode(line, function, self._header(outer.first, outer.last)[0] if named else "")

    # -- by text ----------------------------------------------------------------------------------------
    @cached_property
    def _extents(self) -> list[tuple[int, int, str]]:
        return [(first, last, self._header(first, last)[0] if self._c else name or "")
                for first, last, name in spans.function_extents(self._lines, self._path)]

    @cached_property
    def _macros(self) -> list[tuple[int, int, str]]:
        return [(found.first, found.last, found.name) for found in macro_definitions(self._lines)] if self._c else []

    def _by_text(self, line: int) -> tuple[int, int, str] | None:
        """The innermost function around the line, as ``spans.resolve`` finds it."""
        if line > len(self._lines):
            return None
        for found in (self._macros, self._extents):
            for item in reversed(found[:bisect_right(found, line, key=lambda item: item[0])]):
                if item[1] >= line:
                    return item
        return None

    def _header(self, first: int, last: int) -> tuple[str, int]:
        """The name of a C or C++ function and the line that has it. No name if the text leaves a doubt."""
        if (first, last) not in self._headers:
            text = "\n".join(self._lines[first - 1:min(last, first + _HEADER_LINES)])
            self._headers[first, last] = _name(text, first)
        return self._headers[first, last]


def _name(text: str, first: int) -> tuple[str, int]:
    text = _NOT_CODE.sub(lambda found: "\n" * found[0].count("\n"), text)
    skipped = _template(text)
    found = spans.c_header_name(text[skipped:])
    if found is None:
        return "", first
    named, start, end = found
    before = text[skipped:skipped + start]
    if named == "operator" or re.search(r"\boperator\b|(?<!:):(?!:)|,\s*$", before):
        return "", first                # an operator, or the part of a constructor behind its parameters
    depth = 0
    for at in range(skipped + end, len(text)):
        depth += (text[at] == "(") - (text[at] == ")")
        if depth == 0:
            return (named, first + text.count("\n", 0, skipped + start)) if _AFTER_PARAMETERS.match(text, at + 1) else ("", first)
    return "", first


def _template(text: str) -> int:
    """Where the header begins after ``template<...>``."""
    at = 0
    while (found := re.compile(r"\s*template\s*<").match(text, at)) is not None:
        at, depth = found.end(), 1
        while at < len(text) and depth:
            depth += (text[at] == "<") - (text[at] == ">")
            at += 1
    return at


__all__ = ["Cited", "CitedCode", "FileFunctions", "MAX_FUNCTIONS"]
