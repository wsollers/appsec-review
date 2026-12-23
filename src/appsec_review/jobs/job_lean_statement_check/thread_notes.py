"""What the check is told about other threads: which can run a function, and which of their writes could meet it.

The lists come from the model job, which followed every pointer of each program. In a large program a second thread
can run thousands of functions, far more than a request can show. The sentences here say what was found and name every
function that matters. The code of those functions is shown.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field

from appsec_review.lean.determination.inventory import FunctionFingerprint
from appsec_review.lean.determination.object_access import FoundObject, ObjectKind
from appsec_review.lean.determination.thread_access import (CodeLines, Contested, FunctionThreads, ProgramThreads, Route,
                                                            StartKind, ThreadAccess, ThreadStart)

#: How the notes start. The instructions of the checking agent name these words.
HEADING = "THREADS AND SIGNAL HANDLERS"
NO_WRITE = "NO WRITE BY OTHERS"
WRITE = "WRITE BY OTHERS"
NOT_KNOWN = "NOT KNOWN ABOUT OTHER THREADS"
_BEFORE = (
    f"{HEADING}. Every pointer in the compiled code of {{}} was followed to find what runs besides the first thread, and "
    "which of its writes could be to memory that the function uses, with everything it calls. Locks, conditions and the order "
    "in which threads start and end were not followed, so a write that is listed may never happen at the same time. The "
    "lists take for granted that an index stays inside its array or object and that a library uses only memory it made or was "
    "given.")
#: Two of the reasons for showing a function.
STARTS = "which starts a thread or installs a signal handler"
RUNS_FIRST = "which another thread or a signal handler runs first"
_NAMED, _OBJECTS, _LONGEST = 6, 12, 1900
_STARTED = {StartKind.THREAD: ("a thread that runs", "started in"), StartKind.SIGNAL: ("a signal handler,", "installed in")}


@dataclass
class ThreadNotes:
    """``say`` are the notes in order, and ``show`` the functions whose code the reader needs, with the reason.

    ``writers`` are the functions that can write what the function uses, ``unlisted`` the objects for which there
    was no room, and ``unknown`` what could not be found out.
    """

    say: list[str] = field(default_factory=list)
    show: dict[str, str] = field(default_factory=dict)
    writers: dict[str, None] = field(default_factory=dict)
    unlisted: dict[str, None] = field(default_factory=dict)
    unknown: dict[str, None] = field(default_factory=dict)
    #: Whether everything was followed and nothing else can write what the function uses.
    settled: bool = True


def thread_notes(record: ThreadAccess, rows: Mapping[str, FunctionFingerprint], key: str,
                 programs: Collection[str]) -> ThreadNotes | None:
    """The notes about one function in these programs, or None if one of them could not be followed."""
    out, tell = ThreadNotes(), _Tell(rows)
    followed: list[tuple[ProgramThreads, FunctionThreads]] = []
    for path in dict.fromkeys(programs):
        program = record.program(path)
        row = program.function(key) if program is not None else None
        if program is None or row is None:
            return None
        followed.append((program, row))
        out.settled &= not (row.contested or row.unknown or program.unknown)
        out.writers.update(dict.fromkeys(lines.key for item in row.contested for lines in item.written_in))
        out.unlisted.update((f"writes to {tell.object(item.object)}", None) for item in row.contested[_OBJECTS:])
        out.unknown.update(dict.fromkeys((*row.unknown, *program.unknown)))
    if not followed:
        return None
    # Many programs of one target have the same threads, or none. Each sentence is said once, with all their names.
    said: dict[str, list[str]] = {}
    for program, row in followed:
        for text in _about(tell, program, row, out.show):
            said.setdefault(text, []).append(program.main_path)
    names = [program.main_path for program, _ in followed]
    out.say.insert(0, _BEFORE.format(_some(names, 30)))
    for text, where in said.items():
        head, _, rest = text.partition("|")
        out.say.append(f"{head} in {'each of these programs' if where == names and len(names) > 1 else _some(where, 30)}{rest}")
    return out


def _about(tell: _Tell, program: ProgramThreads, row: FunctionThreads, show: dict[str, str]) -> Iterator[str]:
    """Each text has a mark where the names of the programs belong."""
    others = [start for start in program.starts if start.kind is not StartKind.MAIN]
    if not row.runs_on:
        yield "The function never runs|: nothing calls it there."
        yield from (f"{NOT_KNOWN}|: {text}." for text in program.unknown)
        return
    yield from tell.listing("Besides the first thread, these run", [tell.start(start) for start in others] or ["nothing"])
    yield from tell.listing("The function can run", [tell.route(program, route) for route in row.runs_on])
    quiet = [tell.object(item) for item in row.quiet]
    if not row.contested:
        yield (f"{NO_WRITE} to memory that the function uses was found|. Of the objects it uses, {row.own} can be reached only by "
               f"the thread that made them, and {row.thread_local} exist once for each thread. Constants are not counted."
               + (f" Others can reach these, but write no part that it uses: {_some(quiet)}." if quiet else ""))
    for item in row.contested[:_OBJECTS]:
        yield from tell.contested(program, item)
    if len(row.contested) > _OBJECTS:
        yield f"{WRITE}|: {len(row.contested) - _OBJECTS} more objects are not listed."
    for text in (*row.unknown, *program.unknown):
        yield f"{NOT_KNOWN}|: {text}."
    _choose(program, row, show)


def _choose(program: ProgramThreads, row: FunctionThreads, show: dict[str, str]) -> None:
    """The code that decides whether a listed write can happen at the same time comes first."""
    for item in row.contested:
        for lines in item.written_in:
            show.setdefault(lines.key, "which can write memory that the function uses")
    for item in row.contested:
        for route in item.routes:
            for key in route.through:
                show.setdefault(key, "which every call path to such a write goes through")
    for item in (*(item.object for item in row.contested), *row.quiet):
        if item.kind in (ObjectKind.LOCAL, ObjectKind.HEAP):
            show.setdefault(item.name, "which makes memory that the function uses")
    for start in program.starts:
        for key in (*start.started_in, *start.passed_on_by):
            show.setdefault(key, STARTS)
        for key in start.functions:
            show.setdefault(key, RUNS_FIRST)
    for route in row.runs_on:
        for key in route.through:
            show.setdefault(key, "which every call path to the function goes through")


class _Tell:
    def __init__(self, rows: Mapping[str, FunctionFingerprint]) -> None:
        self.rows = rows

    def name(self, key: str) -> str:
        row = self.rows.get(key)
        if row is None:
            return f"the library function {key.partition('@')[0][:200]}"
        return row.qualified_name[:200] + (f" ({row.source_path}:{row.start_line})" if row.in_target and row.source_path else "")

    def names(self, keys: Iterable[str]) -> str:
        return _some([self.name(key) for key in keys])

    def start(self, start: ThreadStart) -> str:
        what, how = _STARTED[start.kind]
        by = f" by way of {self.names(start.passed_on_by)}" if start.passed_on_by else ""
        return f"{what} {' or '.join(map(self.name, start.functions[:_NAMED]))}, {how} {self.names(start.started_in)}{by}"

    def route(self, program: ProgramThreads, route: Route) -> str:
        start = program.starts[route.start]
        where = ("on the first thread" if start.kind is StartKind.MAIN else
                 f"on {_STARTED[start.kind][0]} {' or '.join(map(self.name, start.functions[:_NAMED]))}")
        return where + (f", always by way of {' -> '.join(map(self.name, route.through[-_NAMED:]))}" if route.through else "")

    def object(self, item: FoundObject) -> str:
        if item.kind is ObjectKind.VARIABLE:
            return f"the variable {item.name[:200]}"
        if item.kind is ObjectKind.OUTSIDE:
            return "memory of a library"
        where = self.name(item.name) + (f", line {item.line}" if item.line else "")
        return ("a local variable of " if item.kind is ObjectKind.LOCAL else "memory allocated in ") + where

    def code(self, lines: CodeLines) -> str:
        numbers = ", ".join(map(str, lines.lines[:_NAMED])) + (" and more" if len(lines.lines) > _NAMED else "")
        return self.name(lines.key) + (f" line {numbers}" if numbers else "")

    def contested(self, program: ProgramThreads, item: Contested) -> Iterator[str]:
        yield (f"{WRITE}|, to {self.object(item.object)}. The function uses it in {_some([self.code(row) for row in item.used_in])}. "
               f"It can be written in {_some([self.code(row) for row in item.written_in], 12)}. These writes can happen "
               + "; ".join(self.route(program, route) for route in item.routes[:_NAMED])
               + (f"; and {len(item.routes) - _NAMED} more" if len(item.routes) > _NAMED else "") + ".")[:_LONGEST]

    def listing(self, head: str, items: list[str]) -> Iterator[str]:
        """As many notes as it takes, because every start has to be named."""
        text = f"{head}|: "
        for number, item in enumerate(items):
            if len(text) + len(item) > _LONGEST and not text.endswith(": "):
                yield text + "and those in the next note."
                text = f"{head}, continued|: "
            text += item[:_LONGEST - 200] + ("; " if number + 1 < len(items) else ".")
        yield text


def _some(items: list[str], limit: int = _NAMED) -> str:
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


__all__ = ["HEADING", "NOT_KNOWN", "NO_WRITE", "RUNS_FIRST", "STARTS", "WRITE", "ThreadNotes", "thread_notes"]
