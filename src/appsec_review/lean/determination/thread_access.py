"""What other threads and signal handlers can do to the memory a function uses, worked out from the compiled programs.

A model runs one thread. So each statement rests on the assumption that no other thread changes what its function uses.
That is a question about whole programs, and a large one has more code on its threads than anybody can read. The model
job follows every pointer once and records here, for each program, what runs besides the first thread and which writes
could be to the same memory.

A write listed here may never happen at the same time, because locks and the order in which threads start and end are not
followed. A row without ``contested``, ``unknown`` and ``obstacles`` says that there is no such write.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, ClassVar

from ._fields import Document, Fields, unique_by
from .identity import DocumentRef
from .object_access import FoundObject

THREAD_ACCESS_SCHEMA = "appsec-review/lean-thread-access/1"


class StartKind(StrEnum):
    #: The thread that runs ``main``, with what runs before and after it.
    MAIN = "main"
    THREAD = "thread"
    SIGNAL = "signal"


@dataclass(frozen=True, slots=True)
class ThreadStart:
    """Something that runs code by itself. ``functions`` are the first of the target's functions that it runs.

    ``started_in`` start the thread or install the handler. ``passed_on_by`` are functions of the target that only
    call what they were given, so the thread is named by what that is. All are inventory keys."""

    kind: StartKind
    functions: tuple[str, ...]
    started_in: tuple[str, ...]
    passed_on_by: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ThreadStart:
        read = Fields(raw, where)
        result = cls(read.enum("kind", StartKind), read.keys("functions"), read.keys("started_in"), read.keys("passed_on_by"))
        read.done()
        first = result.kind is StartKind.MAIN
        if first == bool(result.functions) or first == bool(result.started_in) or first and result.passed_on_by:
            raise ValueError(f"{where} must say what is started and where, unless it is the first thread")
        return result


@dataclass(frozen=True, slots=True)
class Route:
    """A start, by its position in ``starts``, and the target's functions on every call path from there, in order."""

    start: int
    through: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Route:
        read = Fields(raw, where)
        result = cls(read.integer("start", 0), read.items(
            "through", lambda item, at: Fields({"key": item}, at).text("key", 5000), limit=100_000))
        read.done()
        if len(set(result.through)) != len(result.through):
            raise ValueError(f"{where}.through must name each function once")
        return result


@dataclass(frozen=True, slots=True)
class CodeLines:
    """Lines of one function, or none when only library code that it uses does it."""

    key: str
    lines: tuple[int, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> CodeLines:
        read = Fields(raw, where)
        lines = read.take("lines")
        if not isinstance(lines, (list, tuple)) or any(type(line) is not int or line < 1 for line in lines):
            raise ValueError(f"{where}.lines must list line numbers")
        result = cls(read.text("key", 5000), tuple(lines))
        read.done()
        if list(result.lines) != sorted(set(result.lines)):
            raise ValueError(f"{where}.lines must be sorted and name each line once")
        return result


@dataclass(frozen=True, slots=True)
class Contested:
    """An object that the function uses and that another thread or handler could write at the same place.

    ``routes`` lead to the writes, from each start that can run one of them."""

    object: FoundObject
    used_in: tuple[CodeLines, ...]
    written_in: tuple[CodeLines, ...]
    routes: tuple[Route, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Contested:
        read = Fields(raw, where)
        result = cls(FoundObject.from_mapping(read.take("object"), f"{where}.object"),
                     read.items("used_in", CodeLines.from_mapping, limit=100_000),
                     read.items("written_in", CodeLines.from_mapping, limit=100_000),
                     read.items("routes", Route.from_mapping, limit=10_000))
        read.done()
        if not (result.used_in and result.written_in and result.routes):
            raise ValueError(f"{where} must say who uses the object, who writes it, and on which start")
        return result


@dataclass(frozen=True, slots=True)
class FunctionThreads:
    """One function, with everything it calls.

    ``runs_on`` is empty when nothing in the program calls it. ``own`` and ``thread_local`` count the objects
    that only the thread that made them can reach, and those that each thread has for itself. Constants are left out.
    ``quiet`` are objects that other threads know and of which they write no part that the function uses. ``unknown`` says
    what could not be followed, so that a write could be missing here.
    """

    key: str
    runs_on: tuple[Route, ...]
    own: int
    thread_local: int
    quiet: tuple[FoundObject, ...]
    contested: tuple[Contested, ...]
    unknown: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FunctionThreads:
        read = Fields(raw, where)
        result = cls(
            read.text("key", 5000), read.items("runs_on", Route.from_mapping, limit=10_000), read.integer("own", 0),
            read.integer("thread_local", 0),
            read.items("quiet", FoundObject.from_mapping, limit=100_000),
            read.items("contested", Contested.from_mapping, limit=100_000), read.scalars("unknown", "text"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ProgramThreads:
    """One program, by the file with its ``main``. With ``obstacles`` it was not followed, and the rest is empty."""

    main_path: str
    starts: tuple[ThreadStart, ...]
    functions: tuple[FunctionThreads, ...]
    unknown: tuple[str, ...]
    obstacles: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ProgramThreads:
        read = Fields(raw, where)
        result = cls(read.path("main_path"), read.items("starts", ThreadStart.from_mapping, limit=10_000),
                     read.items("functions", FunctionThreads.from_mapping, limit=100_000), read.scalars("unknown", "text"),
                     read.scalars("obstacles", "text"))
        read.done()
        unique_by(result.functions, lambda row: row.key, f"{where}.functions")
        if bool(result.obstacles) == bool(result.starts):
            raise ValueError(f"{where} must have either the starts of the program or what kept it from being followed")
        if result.starts and [row.kind for row in result.starts].count(StartKind.MAIN) != 1:
            raise ValueError(f"{where}.starts must have the first thread once")
        for row in result.functions:
            for route in (*row.runs_on, *(route for item in row.contested for route in item.routes)):
                if route.start >= len(result.starts):
                    raise ValueError(f"{where} has a route from a start that it does not list")
        return result

    def function(self, key: str) -> FunctionThreads | None:
        return next((row for row in self.functions if row.key == key), None)


@dataclass(frozen=True, slots=True)
class ThreadAccess(Document):
    """The programs of the contracts that share one build."""

    SCHEMA: ClassVar[str] = THREAD_ACCESS_SCHEMA

    access_id: str
    inventory: DocumentRef
    programs: tuple[ProgramThreads, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ThreadAccess:
        read = Fields(raw, "thread_access")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("access_id"),
                     DocumentRef.from_mapping(read.take("inventory"), "thread_access.inventory"),
                     read.items("programs", ProgramThreads.from_mapping, limit=10_000))
        read.done()
        unique_by(result.programs, lambda row: row.main_path, "thread_access.programs")
        return result

    def program(self, main_path: str) -> ProgramThreads | None:
        return next((row for row in self.programs if row.main_path == main_path), None)


__all__ = ["THREAD_ACCESS_SCHEMA", "CodeLines", "Contested", "FunctionThreads", "ProgramThreads", "Route", "StartKind",
           "ThreadAccess", "ThreadStart"]
