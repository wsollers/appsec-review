"""Code that another project of the target compiles from the files of a component.

A target can have several projects that compile the same file, each with its own macros, options and
headers. The analysed build is that of one project, so a proof about it says nothing about what the others
make of the file. The model job compares them once, and what it found is part of the manifest.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from ._fields import Fields, optional_field
from .identity import SourceLocation
from .inventory import CodeLines
from .vocabulary import BuildComparisonResult


@dataclass(frozen=True, slots=True)
class OtherBuild:
    """What another project compiles at one place, compared with the functions of ours.

    ``project`` is the folder of the project, and ``.`` stands for the top folder. ``function_ids`` names our
    functions there. It is empty where only the other project has code, or a version of a function that ours
    has not while it also has each of ours. ``main_paths`` lists the files in which
    the other project has a ``main``. A row without lines and name is about the whole file: the other project
    compiles it, or may do so, and nothing could be compared. ``code_elsewhere`` has the target's lines that are
    compiled into the function and stand outside the row's own, as in the inventory.
    """

    project: str
    build_unit_id: str
    source_path: str
    start_line: int | None
    end_line: int | None
    qualified_name: str | None
    function_ids: tuple[str, ...]
    result: BuildComparisonResult
    reason: str | None
    main_paths: tuple[str, ...]
    code_elsewhere: tuple[CodeLines, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> OtherBuild:
        read = Fields(raw, where)
        result = cls(read.text("project", 512), read.identifier("build_unit_id"), read.path("source_path"),
                     read.optional("start_line", lambda name: read.integer(name, 1)),
                     read.optional("end_line", lambda name: read.integer(name, 1)),
                     read.optional("qualified_name", lambda name: read.text(name, 5000)),
                     read.scalars("function_ids", "identifier", limit=100_000),
                     read.enum("result", BuildComparisonResult), read.optional("reason", lambda name: read.text(name, 5000)),
                     read.scalars("main_paths", "path"),
                     read.optional("code_elsewhere", lambda name: read.items(name, CodeLines.from_mapping, limit=100_000)) or ())
        read.done()
        named = [item is not None for item in (result.start_line, result.end_line, result.qualified_name)]
        if any(named) and not all(named) or not result.whole_file and result.end_line < result.start_line:  # type: ignore[operator]
            raise read.fail("start_line", "needs end_line, which is not before it, and qualified_name")
        if result.whole_file and result.result is not BuildComparisonResult.NOT_COMPARED:
            raise read.fail("result", "is not_compared for a whole file")
        if result.whole_file and result.code_elsewhere:
            raise read.fail("code_elsewhere", "is empty for a whole file")
        if (result.reason is None) != (result.result is BuildComparisonResult.SAME):
            raise read.fail("reason", "is null exactly if the code is the same")
        if result.result is BuildComparisonResult.SAME and not result.function_ids:
            raise read.fail("function_ids", "names the functions that have the same code")
        return result

    @property
    def whole_file(self) -> bool:
        return self.qualified_name is None

    @property
    def written_at(self) -> tuple[CodeLines, ...]:
        """All lines of the function, its own first."""
        if self.start_line is None or self.end_line is None:
            return ()
        return CodeLines(self.source_path, self.start_line, self.end_line), *self.code_elsewhere

    @property
    def place(self) -> str:
        return self.source_path if self.whole_file else f"{self.qualified_name} in {self.source_path}:{self.start_line}"


def other_builds_at(place: SourceLocation, rows: Iterable[OtherBuild]) -> tuple[OtherBuild, ...]:
    """The rows about a location, by the rule of ``functions_at``: by lines, and by name if that finds another function."""
    projects: dict[str, list[OtherBuild]] = defaultdict(list)
    for row in rows:
        projects[row.project].append(row)
    first, last = place.start_line, place.end_line or place.start_line
    found = []
    for items in projects.values():
        on_lines = [row for row in items if first is not None and last is not None and any(
            code.source_path == place.path and code.start_line <= last and first <= code.end_line for code in row.written_at)]
        elsewhere = place.function is not None and all(row.qualified_name != place.function for row in on_lines)
        found += [row for row in items if row in on_lines or row.source_path == place.path and (
            row.whole_file or elsewhere and row.qualified_name == place.function)]
    return tuple(found)
