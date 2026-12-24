"""The answers of ``threads`` for the functions of the contracts that share a build.

It uses the same run of the solver as ``object_access``, because that is what takes time in a large program.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Sequence
from functools import partial

from ..determination.component import ComponentContract
from ..determination.inventory import CallGraph, SnapshotInventory
from ..determination.object_access import FoundObject, ObjectAccess
from ..determination.thread_access import (CodeLines, Contested, FunctionThreads, ProgramThreads, Route, StartKind, ThreadAccess,
                                           ThreadStart)
from .inventory import Program
from .manifest import scoped_functions
from .object_access import Alone, Names, Unfollowed, follow_programs, one_line
from .objects import Objects
from .threads import Found, Start, Threads, User

_NAMED = 6


def program_access(program: Program, graph: CallGraph, contracts: Sequence[ComponentContract], name: str,
                   target: str = "/target", *, alone: Alone = lambda step: step(),
                   report: Callable[[str], None] = lambda reason: None) -> tuple[ObjectAccess | None, ThreadAccess | None]:
    """Both records for one build, whose inventory is called ``inventory:<name>``. None stands for one without content.

    ``alone`` and ``report`` are those of ``follow_programs``."""
    asked: dict[str, set[str]] = defaultdict(set)
    unseen: dict[str, dict[str, None]] = defaultdict(dict)
    for contract in contracts:
        keys, _ = scoped_functions(contract, graph)
        for row in contract.programs:
            asked[row.main_path] |= {key for function_id, key in keys.items()
                                     if row.function_ids is None or function_id in row.function_ids}
            if not row.callers_checked:
                unseen[row.main_path][f"the build does not have every file of program {row.program_id}"] = None
    facts, found = follow_programs(
        program, graph, contracts, f"object-access:{name}", target, alone=alone, report=report,
        also={path: partial(_threads, inventory=graph.inventory, main_path=path, asked=keys, unseen=unseen[path], target=target)
              for path, keys in asked.items()})
    if not found:
        return facts, None
    return facts, ThreadAccess(f"thread-access:{name}", graph.inventory.ref, tuple(
        ProgramThreads(path, (), (), (), (one_line(str(row)),)) if isinstance(row, Unfollowed) else row
        for path, row in sorted(found.items())))


def _threads(objects: Objects, inventory: SnapshotInventory, main_path: str, asked: Collection[str],
             unseen: Iterable[str], target: str) -> ProgramThreads:
    threads, tell = Threads(objects), _Tell(objects, inventory, target)
    number = {id(start): n for n, start in enumerate(threads.starts)}

    def routes(starts: Iterable[Start], nodes: Collection[tuple[str, str]]) -> tuple[Route, ...]:
        return tuple(Route(number[id(start)], tuple(dict.fromkeys(threads.through(start, nodes)))) for start in starts)

    def answer(key: str) -> FunctionThreads:
        found = threads.about(key)
        counts = {why: sum(row.why == why for row in found.used) for why in ("own", "thread")}
        contested: dict[Contested, None] = {}
        # Many objects are used and written by the same code.
        same: dict[int, tuple[tuple[CodeLines, ...], tuple[CodeLines, ...], tuple[Route, ...]]] = {}
        for row in found.used:
            if row.writes:
                if id(row.writes) not in same:
                    users = {user for some in row.writes.values() for user in some}
                    same[id(row.writes)] = (
                        tell.lines(user for some in row.uses.values() for user in some), tell.lines(users),
                        routes(threads.runs(users, found.others), {node for node, _ in users}))
                contested.setdefault(Contested(tell.names.object(row.thing), *same[id(row.writes)]))
        return FunctionThreads(
            key, routes(found.on, found.nodes), counts["own"], counts["thread"],
            _objects(tell.names.object(row.thing) for row in found.used if row.why == "quiet"),
            tuple(sorted(contested, key=lambda row: (_place(row.object), repr(row)))), tuple(map(one_line, tell.unknown(found, key))))

    starts = tuple(ThreadStart(StartKind(start.kind), start.first, tuple(sorted(start.starters)), tuple(sorted(start.through)))
                   for start in threads.starts)
    unknown = [*unseen]
    if threads.unfound:
        unknown.append("not everything was found that a thread or signal handler can run which is started in "
                       + tell.some({key for key, _ in threads.unfound}))
    return ProgramThreads(main_path, starts, tuple(answer(key) for key in sorted(asked)), tuple(map(one_line, unknown)), ())


def _place(row: FoundObject) -> tuple[str, str, int]:
    return row.kind, row.name, row.line or 0


def _objects(rows: Iterable[FoundObject]) -> tuple[FoundObject, ...]:
    return tuple(sorted(set(rows), key=_place))


class _Tell:
    """Words for functions, lines and what is not known."""

    def __init__(self, objects: Objects, inventory: SnapshotInventory, target: str) -> None:
        self.objects, self.names = objects, Names(objects, target)
        self.rows = {row.key: row for row in inventory.functions}

    def name(self, key: str) -> str:
        row = self.rows.get(key)
        return key if row is None else f"{row.qualified_name} ({row.source_path}:{row.start_line})"

    def some(self, keys: Collection[str]) -> str:
        shown = [self.name(key) for key in sorted(keys)[:_NAMED]]
        return ", ".join(shown) + (f" and {len(keys) - _NAMED} more" if len(keys) > _NAMED else "")

    def lines(self, users: Iterable[User]) -> tuple[CodeLines, ...]:
        out: dict[str, set[int]] = defaultdict(set)
        for (owner, key), reference in users:
            line = self.names.number(key, reference) if owner == key and key in self.objects.homes else None
            out[owner] |= set() if line is None else {line}
        return tuple(CodeLines(key, tuple(sorted(lines))) for key, lines in sorted(out.items()))

    def unknown(self, found: Found, key: str) -> Iterable[str]:
        if found.unfollowed:
            which = [name for name in found.unfollowed if name != key]
            yield ("not everything that the function does could be followed" if not which else
                   f"not everything that it calls could be followed: {self.some(which)}")
        if found.anywhere:
            yield f"other threads or handlers can run code that writes or calls something unknown: {self.some(found.anywhere)}"
        if found.outside:
            yield ("other threads or handlers can run code that hands control to code outside the build, which knows the "
                   f"address of some of this memory: {self.some(found.outside)}")


__all__ = ["program_access"]
