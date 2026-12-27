"""Divides the source a hunt unit is assigned into the windows its packages show.

A prompt has a size, so a unit larger than one package becomes several. Every assigned line is in some package:

* a package is filled up to its line and byte budget before the next one starts;
* a window ends at a function boundary, or outside every function. A function that fits a package of its own is
  never parted;
* only a function longer than a whole package is cut, and the next package continues it at the following line.

A unit about one operation is assigned the functions around the operation's sites. What is left of its package is
filled with further code of the same files, so the units that cover whole files need fewer packages of their own.
"""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import PurePosixPath
import re
from typing import Any

from appsec_review.review.slicing.spans import language_of

# A longer line keeps this many characters and says how many are left out.
MAX_LINE_CHARS = 1000
# Lines shown around a site no function encloses.
SITE_CONTEXT_LINES = 12
# Windows of one package: their records are part of the package body, which has a byte limit of its own.
MAX_WINDOWS = 64
# Target-owned instructions for coding agents and evaluation material: no package ever holds their text.
TARGET_GUIDANCE_RE = re.compile(
    r"(?i)(^|/)(agents\.md|claude\.md|gemini\.md|\.cursorrules|\.windsurfrules|\.clinerules|"
    r"copilot-instructions\.md)$|(^|/)\.cursor/rules/|(^|/)\.github/instructions/|(^|/)[.](?:cl[a]ude|ag[e]nts|codex|gemini)/"
)
EVALUATOR_ROOTS = frozenset({"appsec-multi-vuln-guide", "appsec-review-smoke-guide"})
# Files that hold program logic in a language without function rules; they are shown like any other source.
_PROGRAM_SUFFIXES = frozenset({
    ".frag", ".vert", ".geom", ".comp", ".tesc", ".tese", ".glsl", ".hlsl", ".fx", ".metal", ".wgsl", ".cl",
    ".cmake", ".mk", ".gradle", ".bat", ".cmd", ".sql", ".proto", ".thrift", ".graphql", ".html", ".htm", ".vue",
    ".svelte", ".jsp", ".jspx", ".asp", ".aspx", ".cshtml", ".erb", ".ejs", ".hbs", ".tpl", ".twig", ".s", ".asm",
    ".lua", ".pl", ".pm", ".r", ".jl", ".ex", ".exs", ".erl", ".hs", ".ml", ".clj", ".groovy", ".vb", ".pas",
    ".sol", ".v", ".sv", ".vhd", ".vhdl", ".tf", ".bicep", ".tcl", ".awk"})
_PROGRAM_NAMES = frozenset({"cmakelists.txt", "makefile", "gnumakefile", "dockerfile", "containerfile",
                            "jenkinsfile", "vagrantfile", "meson.build", "build.bazel", "gradlew", "configure"})
# A graph symbol on such a line (an implicit constructor) spans the whole type; its methods are the functions.
_TYPE_HEADER = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|final|abstract|sealed|open|data|export|default|partial|"
    r"typedef|inline|template\s*<.*>)\s+)*(?:(?:class|struct|union|enum|namespace|interface|trait|impl|object)\b[^(]*$"
    r"|(?:class|record|object)\s+\w+\s*(?:<[^>]*>)?\s*\()")

Function = tuple[int, int, str | None]


def never_shown(path: str) -> bool:
    return bool(TARGET_GUIDANCE_RE.search(path)) or any(
        part.lower() in EVALUATOR_ROOTS for part in PurePosixPath(path).parts)


def holds_program(path: str) -> bool:
    """Whether the file is source a hunt must be shown, as opposed to data, documentation or configuration."""
    name = PurePosixPath(path)
    return (language_of(path) is not None or name.suffix.lower() in _PROGRAM_SUFFIXES
            or name.name.lower() in _PROGRAM_NAMES)


def clip_line(text: str) -> str:
    """The line as a package shows it."""
    if len(text) <= MAX_LINE_CHARS:
        return text
    return f"{text[:MAX_LINE_CHARS]} [{len(text) - MAX_LINE_CHARS} more characters of this line not shown]"


def shown_line(number: int, text: str) -> str:
    return f"{number}| {clip_line(text)}"


def shown_bytes(number: int, text: str) -> int:
    """Bytes of the line in the rendered package view."""
    return len(json.dumps(shown_line(number, text), ensure_ascii=False).encode("utf-8", "replace")) + 1


@dataclass(frozen=True, slots=True)
class SourceWindow:
    path: str
    source_id: str
    start_line: int
    end_line: int
    function: str | None = None

    def record(self) -> dict[str, Any]:
        return {"source_id": self.source_id, "path": self.path, "start_line": self.start_line,
                "end_line": self.end_line, "function": self.function}


@dataclass(frozen=True, slots=True)
class SourceBudget:
    """Source lines and rendered bytes one package may show."""

    lines: int
    bytes: int

    def __post_init__(self) -> None:
        if self.lines < 1 or self.bytes < 1:
            raise ValueError("a source budget must be positive")


class SourceText:
    """One file with its functions, and the lines after which a window may end under ``budget``."""

    def __init__(self, path: str, source_id: str, lines: Sequence[str], functions: Iterable[Function],
                 budget: SourceBudget) -> None:
        self.path, self.source_id, self.budget = path, source_id, budget
        self.count = len(lines)
        self.blank = [not line.strip() for line in lines]
        self._bytes = [0]
        for number, line in enumerate(lines, 1):
            self._bytes.append(self._bytes[-1] + shown_bytes(number, line))
        self.functions = tuple(sorted({(max(1, first), min(self.count, last), name)
                                       for first, last, name in functions
                                       if first <= self.count and not _TYPE_HEADER.match(lines[max(1, first) - 1])},
                                      key=lambda item: (item[0], -item[1], item[2] or "")))
        # Functions a window ending after a line would part: all of them, and those that fit one package.
        parted, fitting = [0] * (self.count + 2), [0] * (self.count + 2)
        self._edges: set[int] = set()
        for first, last, _name in self.functions:
            self._edges.update((first - 1, last))
            if last > first:
                for counts in (parted, fitting) if self.fits(first, last) else (parted,):
                    counts[first] += 1
                    counts[last] -= 1
        for counts in (parted, fitting):
            for number in range(1, self.count + 1):
                counts[number] += counts[number - 1]
        self._parted, self._fitting = parted, fitting

    def size(self, first: int, last: int) -> int:
        return self._bytes[last] - self._bytes[first - 1]

    def fits(self, first: int, last: int) -> bool:
        return last - first + 1 <= self.budget.lines and self.size(first, last) <= self.budget.bytes

    def reach(self, first: int, last: int, lines: int, room: int) -> int:
        """The furthest line up to ``last`` a window from ``first`` can hold; ``first - 1`` when none fits."""
        by_bytes = bisect_right(self._bytes, self._bytes[first - 1] + room) - 1
        return max(first - 1, min(last, first + lines - 1, by_bytes))

    def cut(self, first: int, reach: int, *, whole: bool) -> int | None:
        """The last line of a window from ``first`` that can hold no more than ``reach``.

        ``whole`` says that the window has a package for itself: a function longer than that is then cut, instead of
        leaving most of the package empty.
        """
        inside = None
        for end in range(reach, first - 1, -1):
            if self._fitting[end]:
                continue
            if not self._parted[end] or end in self._edges:
                if whole and inside is not None and end - first < (reach - first) // 2:
                    return inside
                return end
            inside = inside if inside is not None else end
        return (inside if inside is not None else reach) if whole else None

    def function_at(self, line: int) -> Function | None:
        """The innermost function around the line."""
        around = [item for item in self.functions if item[0] <= line <= item[1]]
        return min(around, key=lambda item: (item[1] - item[0], -item[0])) if around else None

    def window(self, first: int, last: int) -> SourceWindow:
        around = [item for item in self.functions if item[0] <= first and last <= item[1]]
        name = min(around, key=lambda item: (item[1] - item[0], -item[0]))[2] if around else None
        return SourceWindow(self.path, self.source_id, first, last, name)

    def around(self, sites: Iterable[int]) -> list[tuple[int, int]]:
        """The functions around the sites, merged where they overlap; a site outside every function keeps a few lines."""
        found = []
        for line in sorted({max(1, min(line, self.count)) for line in sites}) if self.count else ():
            function = self.function_at(line)
            found.append((function[0], function[1]) if function else
                         (max(1, line - SITE_CONTEXT_LINES), min(self.count, line + SITE_CONTEXT_LINES)))
        return merge_ranges(found)

    def without(self, shown: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
        """The file's ranges outside ``shown``; a range of blank lines only is left out."""
        ranges, position = [], 1
        for first, last in (*merge_ranges(shown), (self.count + 1, self.count + 1)):
            if position < first and not all(self.blank[position - 1:first - 1]):
                ranges.append((position, first - 1))
            position = max(position, last + 1)
        return ranges


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for first, last in sorted(ranges):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(last, merged[-1][1]))
        else:
            merged.append((first, last))
    return merged


Range = tuple[SourceText, int, int]


@dataclass(slots=True)
class _Package:
    """The windows of one package while it is filled."""

    budget: SourceBudget
    windows: list[SourceWindow] = field(default_factory=list)
    lines: int = 0
    bytes: int = 0

    def end_of(self, text: SourceText, first: int, last: int, *, whole: bool) -> int | None:
        """The last line of the next window from ``first``; ``None`` when nothing of it has room here."""
        if len(self.windows) >= MAX_WINDOWS:
            return None
        end = text.reach(first, last, self.budget.lines - self.lines, self.budget.bytes - self.bytes)
        if whole:
            end = max(end, first)
        return end if end >= last else text.cut(first, end, whole=whole)

    def add(self, text: SourceText, first: int, last: int) -> None:
        self.windows.append(text.window(first, last))
        self.lines += last - first + 1
        self.bytes += text.size(first, last)


def _pack(ranges: Iterable[Range], budget: SourceBudget) -> list[_Package]:
    packages: list[_Package] = []
    current = _Package(budget)
    for text, first, last in ranges:
        position = first
        while position <= last:
            end = current.end_of(text, position, last, whole=not current.windows)
            if end is None:
                packages.append(current)
                current = _Package(budget)
                continue
            current.add(text, position, end)
            position = end + 1
    return [*packages, current] if current.windows else packages


def _joined(windows: Iterable[SourceWindow]) -> tuple[SourceWindow, ...]:
    """Windows that follow each other in a file are one window."""
    joined: list[SourceWindow] = []
    for item in windows:
        near = next((index for index, other in enumerate(joined) if other.path == item.path
                     and (other.end_line + 1 == item.start_line or item.end_line + 1 == other.start_line)), None)
        while near is not None:
            other = joined.pop(near)
            item = SourceWindow(item.path, item.source_id, min(item.start_line, other.start_line),
                                max(item.end_line, other.end_line),
                                item.function if item.function == other.function else None)
            near = next((index for index, other in enumerate(joined) if other.path == item.path
                         and (other.end_line + 1 == item.start_line or item.end_line + 1 == other.start_line)), None)
        joined.append(item)
    order = {path: index for index, path in reversed(list(enumerate(item.path for item in joined)))}
    return tuple(sorted(joined, key=lambda item: (order[item.path], item.start_line)))


def pack(ranges: Iterable[Range], budget: SourceBudget) -> list[tuple[SourceWindow, ...]]:
    """The windows of each package, in the order of ``ranges``; together they hold every line of them."""
    return [_joined(package.windows) for package in _pack(ranges, budget)]


@dataclass(frozen=True, slots=True)
class UnitSource:
    """What a hunt unit covers: its files, or, for a unit about operations, the sites of those per file."""

    key: str
    files: tuple[str, ...]
    sites: Mapping[str, tuple[int, ...]] | None = None


@dataclass(frozen=True, slots=True)
class UnitWindows:
    """The windows of each of a unit's packages, and what of its files they do not hold."""

    packages: tuple[tuple[SourceWindow, ...], ...]
    lines_elsewhere: int = 0            # shown in packages of other hunted units
    without_source: tuple[str, ...] = ()  # files whose source could not be read


def assign(units: Sequence[UnitSource], text_of: Callable[[str], SourceText | None], budget: SourceBudget
           ) -> dict[str, UnitWindows]:
    """Every program source line of the units' files in some package, for units in the order they are hunted."""
    packed: dict[str, list[_Package]] = {}
    shown: dict[str, list[tuple[int, int]]] = {}
    texts = {path: text_of(path) for path in dict.fromkeys(path for unit in units for path in unit.files)}

    def note(packages: Iterable[_Package]) -> None:
        for package in packages:
            for window in package.windows:
                shown.setdefault(window.path, []).append((window.start_line, window.end_line))

    operations = [unit for unit in units if unit.sites is not None]
    for unit in operations:
        packed[unit.key] = _pack(((text, first, last) for path in unit.files if (text := texts[path]) is not None
                                  for first, last in text.around((unit.sites or {}).get(path, ()))), budget)
        note(packed[unit.key])
    for unit in operations:
        if not packed[unit.key]:
            continue
        package = packed[unit.key][-1]
        for path in dict.fromkeys(window.path for window in tuple(package.windows)):
            text, near = texts[path], [item for item in package.windows if item.path == path]
            assert text is not None
            rest = sorted(text.without(shown[path]), key=lambda item: min(
                max(item[0] - window.end_line, window.start_line - item[1]) for window in near))
            for first, last in rest:
                end = package.end_of(text, first, last, whole=False)
                if end is not None:
                    package.add(text, first, end)
                    shown[path].append((first, end))
    for unit in units:
        if unit.sites is None:
            packed[unit.key] = _pack(((text, first, last) for path in unit.files if (text := texts[path]) is not None
                                      for first, last in text.without(shown.get(path, ()))), budget)
            note(packed[unit.key])
    found = {}
    for unit in units:
        packages = tuple(_joined(package.windows) for package in packed[unit.key])
        own = sum(window.end_line - window.start_line + 1 for windows in packages for window in windows)
        elsewhere = 0 if unit.sites is not None else sum(
            last - first + 1 for path in unit.files for first, last in merge_ranges(shown.get(path, ()))) - own
        found[unit.key] = UnitWindows(packages, elsewhere, tuple(path for path in unit.files if texts[path] is None))
    return found


def windows_of(scope: Mapping[str, Any]) -> tuple[SourceWindow, ...] | None:
    """The recorded windows of a package scope; ``None`` for a package assembled before windows were recorded."""
    recorded = scope.get("source_windows")
    if recorded is None:
        return None
    return tuple(SourceWindow(str(item["path"]), str(item["source_id"]), int(item["start_line"]),
                              int(item["end_line"]), item.get("function")) for item in recorded)


__all__ = ["EVALUATOR_ROOTS", "MAX_LINE_CHARS", "MAX_WINDOWS", "SITE_CONTEXT_LINES", "SourceBudget", "SourceText", "SourceWindow",
           "TARGET_GUIDANCE_RE", "UnitSource", "UnitWindows", "assign", "clip_line", "holds_program", "merge_ranges",
           "never_shown", "pack", "shown_bytes", "shown_line", "windows_of"]
