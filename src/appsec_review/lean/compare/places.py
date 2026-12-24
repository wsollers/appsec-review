"""Which source lines of a compared function the agreed inputs ran, and which they did not.

The native driver says which lines each basic block runs (``extract/harness/blocks.py``) and in which order a
case entered the blocks first. That does not say where in a block a run stopped. Where this is open, a line
counts as not reached: a decision about a finding may rest on the lines that were reached, never on the others.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, field
from posixpath import normpath
from typing import Any

from .judge import Run, report_location

Place = tuple[str, int]
#: For each source file the lines reached and the lines not reached.
Lines = list[tuple[str, tuple[int, ...], tuple[int, ...]]]


@dataclass(frozen=True)
class Path:
    """The blocks of one function that a case entered, in the order of the first time."""

    blocks: tuple[int, ...]
    #: Those that it entered more than once.
    again: frozenset[int] = frozenset()


@dataclass
class Places:
    """Collects the lines of one function over the agreed inputs."""

    #: One row for each block, or None if they are not known.
    table: Sequence[Mapping[str, Any]] | None
    #: Whether an exception can end a call of this function and be caught further out in the same run.
    catches: bool = True
    #: Inputs on which the function returned normally.
    returned: int = 0
    seen: set[tuple[int, int]] = field(default_factory=set)
    _known: set[tuple] = field(default_factory=set)

    def add(self, path: Path | None, status: str, stop: Place | None = None) -> None:
        """Add an agreed input. ``status`` is how the model ended; ``stop`` is the line of an error in the function."""
        self.returned += status == "ok"
        if self.table is None or path is None or (path, status, stop) in self._known:
            return
        self._known.add((path, status, stop))
        self.seen |= {(b, n) for b, end in self._ran(path, status, stop) for n in range(end)}

    def _ran(self, path: Path, status: str, stop: Place | None) -> list[tuple[int, int]]:
        """The blocks that the case ran, each with the number of its lines that were certainly reached."""
        assert self.table is not None
        # Only a function that calls itself enters its first block twice. Any of its blocks can then have been
        # left at a call, by an exception or because the run ended inside the call.
        nested = 0 in path.again and (self.catches or status != "ok")

        def end(b: int) -> int:
            whole, call = len(self.table[b]["lines"]), self.table[b]["call"]
            return min(whole, call) if nested and call is not None else whole

        if status == "ok":
            return [(b, end(b)) for b in path.blocks]
        if status == "ub":
            # The native program can go on where the model stopped, so later blocks say nothing.
            for n, b in enumerate(path.blocks):
                lines = [(normpath(file), line) for file, line in self.table[b]["lines"]]
                if self.table[b]["kind"] != "report" and stop in lines:
                    return [*((x, end(x)) for x in path.blocks[:n]), (b, min(end(b), lines.index(stop) + 1))]
            return []
        # The program ended itself or an exception left the function. Every block was left before that for the
        # next one, except the block where this happened: the last new one, or one that was complete before.
        if not path.blocks:
            return []
        *before, last = path.blocks
        call = self.table[last]["call"]
        short = end(last) if last in path.again or call is None else min(end(last), call)
        return [*((b, end(b)) for b in before), (last, short)]

    def lines(self) -> Lines | None:
        """For each file the lines reached and the lines not reached, or None if nobody can tell.

        A line can be in both lists, because it can belong to several blocks. A block that runs only while an
        exception leaves the function does not make a line unreached."""
        if self.table is None:
            return None
        files: dict[str, tuple[set[int], set[int]]] = {}
        for b, block in enumerate(self.table):
            if block["kind"] not in ("code", "unwind"):
                continue
            for n, (file, line) in enumerate(block["lines"]):
                reached, missed = files.setdefault(normpath(file), (set(), set()))
                if (b, n) in self.seen:
                    reached.add(line)
                elif block["kind"] == "code":
                    missed.add(line)
        return [(f, tuple(sorted(r)), tuple(sorted(m))) for f, (r, m) in sorted(files.items()) if r or m]


def stop_line(model: Run, native: Run, own: str, symbol: str, locate, contracts: Set[str]) -> Place | None:
    """The line of the compared function where the agreed error happened, or None if it is not certain.

    ``own`` is the name that the model of the function uses for its sites. An error in a function that it calls
    happened at the line of the call, which only the native report knows."""
    if model.status != "ub" or model.site is None or (here := locate(model.site)) is None:
        return None
    if model.site[0] == own:
        return normpath(here[0]), here[1]
    for run in (native, native.memory):
        if run is not None and run.status == "report" and report_location(run.report, contracts) == here:
            for name, file, line in run.report.get("frames", []):
                if name == symbol and file and line:
                    return normpath(file), int(line)
    return None
