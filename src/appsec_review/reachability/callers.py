"""Who calls a function and what it calls, as the program stores of a run's builds know it, and one way that outside input
takes to it.

The stores hold calls that no text search finds: through a base class, through a pointer, and those that only the linked
program shows. They never hold all calls. What is returned here is what is known, and a function without a known caller
can still have one. ``Call.certain`` is the store's own word for an edge; whoever shows a virtual call has to say that
one known target is not the only possible one.

For each build the call graph is read once, turned round and dropped, so only a few numbers per function stay in memory.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
import sqlite3
import struct
from typing import Any

from appsec_review.machine_faults import raise_machine_fault

from . import unread_files
from .damage import split_scope, without_arguments
from .query import View, view_of
from .store import KINDS, REASONS, Meter, Program, StoreError, numbers, short_name
from .sweep import CERTAIN, DATA, HANDED_BACK, JUDGED, POSSIBLE, STARTS, Graph, sweep

DIRECT, VIRTUAL, POINTER, BINARY_ONLY, THREAD, REFERENCE = (
    "direct", "virtual", "pointer", "binary only", "thread start", "reference")
#: How each kind of edge is called here. Handed-back input is no call.
HOW = {
    "direct_call": DIRECT, "constructor_call": DIRECT, "destructor_call": DIRECT, "inlined_call": DIRECT,
    "import_call": DIRECT, "virtual_call_single": VIRTUAL, "virtual_call": VIRTUAL, "pointer_call": POINTER,
    "thread_start": THREAD, "thread_start_possible": THREAD, "binary_direct_call": BINARY_ONLY,
    "binary_call": BINARY_ONLY, "callback": REFERENCE, "address_taken": REFERENCE, "data_table": REFERENCE,
}
MAX_CALLS = 200  # of one function in one build; the rest is counted
FEW_TARGETS, MAX_NAMED = 4, 8  # a call that can run more functions than the first is ``Open``, with this many names
MAX_BEYOND, _MAX_HOPS = 4, 8  # callers behind functions without source, and the calls from them to the asked function
_MAX_FAN_IN, _MAX_BETWEEN = 32, 200  # callers of a function in between, and such functions, that are followed
_REACHED = (DATA, CERTAIN, JUDGED, POSSIBLE, HANDED_BACK)  # with outside input, the best first
_FROM_INPUT = frozenset((DATA, CERTAIN, JUDGED))
_UNREAD_FILES = "caller_files_missing"


@dataclass(frozen=True, slots=True)
class Call:
    """One known call of the asked function: where it is, and the function that makes it."""

    how: str
    certain: bool
    path: str
    line: int | None
    caller: str  # short name
    extent: tuple[int, int]  # of the caller, in its own file
    builds: tuple[str, ...]
    targets: int = 1  # functions known to run at this line by a call of this kind; there can be more
    on_route: bool = False
    from_input: bool = False  # outside input is known to reach the caller
    within: str = ""  # the function that a calling lambda is in
    toward: tuple[str, ...] = ()  # functions between: the caller calls the first, the last calls the asked function


@dataclass(frozen=True, slots=True)
class Callee:
    """A function that the asked one is known to call."""

    how: str
    certain: bool  # also False if only some instances of the asked template call it
    name: str
    path: str
    extent: tuple[int, int]
    line: int | None  # of the call, if it is written in the asked function
    builds: tuple[str, ...]
    targets: int = 1  # as in ``Call``
    body: bool = True  # written in the source, not only declared or made by the compiler


@dataclass(frozen=True, slots=True)
class Open:
    """A call that can run too many functions to say which one is meant."""

    how: str
    line: int | None
    targets: int
    names: tuple[str, ...]  # the first ones by name


@dataclass(frozen=True, slots=True)
class Called:
    callees: tuple[Callee, ...]
    open: tuple[Open, ...]
    unresolved: frozenset[str]  # short names of calls in the function whose target no build knows


@dataclass(frozen=True, slots=True)
class Step:
    """A function on a route, with its call of the next one. Without: it hands the input back to it, or is the last."""

    name: str
    call: Call | None = None
    certain: bool = True


@dataclass(frozen=True, slots=True)
class Route:
    build: str
    source: str  # where the input comes from, as the store names it
    steps: tuple[Step, ...]


@dataclass(frozen=True, slots=True)
class Known:
    calls: tuple[Call, ...]
    left_out: int  # known calls beyond ``MAX_CALLS`` of a build, or without a place, each once
    route: Route | None


@dataclass(frozen=True, slots=True)
class Unrecorded:
    """Why a function can have calls that no store holds."""

    builds: tuple[str, ...]  # that have the function
    here: tuple[str, ...]  # what a store says about this function, its name or its file, calls that it lacks of its whole
                           # program, and files that can name the function
    anywhere: tuple[str, ...]  # what else it says about its whole program


class _Build:
    """One store with its calls turned round and its best way from the input to each function."""

    def __init__(self, path: Path, texts: unread_files.Texts | None = None) -> None:
        self.program = Program(path)
        self._texts, self._unread = texts, None
        try:
            self.program.verify()
            graph = Graph(self.program, Meter())
            self.view: View = view_of(self.program, sweep(self.program, graph=graph))
            self.start, self.sources = graph.callers()
            self.named = frozenset(graph.names_of)  # a call without a known target has their name
            self.pointed = bytes(graph.indirect) if graph.pointers or graph.open_calls else b""
            self.sets = [(number, numbers(targets)) for number, targets in self.program.store.execute(
                "SELECT id,targets FROM target_sets ORDER BY id")]
            if self.sets:
                # The store finds these calls by function only, and without this every lookup by set reads all of them.
                self.program.store.execute("PRAGMA temp_store=MEMORY")
                self.program.store.execute("CREATE TEMP TABLE calls_by_set AS SELECT function,target_set,file,line FROM set_calls")
                self.program.store.execute("CREATE INDEX temp.calls_by_set_set ON calls_by_set(target_set)")
        except BaseException:
            self.program.store.close()
            raise

    def find(self, path: str, first: int, last: int, short: str) -> list[int]:
        """The functions of this name that start first in these lines: all instances, if it is a template."""
        found = [(start, number) for file in self.program.files(path)
                 for number, start, end, name in self.program.store.execute(
                     "SELECT id,start_line,end_line,short FROM functions WHERE file=? AND start_line BETWEEN ? AND ?",
                     (file, max(1, first - 1), last)) if name == short and end <= last + 1]
        return sorted(number for start, number in found if start == min(found)[0])

    def _who(self, source: int) -> tuple[Any, ...]:
        """A caller by name and place, the same in every build and for every instance of a template."""
        caller = self.view.function(source)
        return caller["path"].casefold(), caller["start_line"], short_name(caller["name"])

    def calls(self, number: int) -> tuple[list[Call], set[Any], set[Any]]:
        """The calls of a function, and by caller which ones are among them and which are left out."""
        order, parent = self.view.order, self.view.parent
        callers = sorted(self.sources[self.start[number]:self.start[number + 1]],
                         key=lambda item: (item != parent[number], order[item] not in _FROM_INPUT, item))
        reached = order[number] in _REACHED
        found: list[Call] = []
        by_set = [row for item, targets in self.sets if number in targets for row in self.program.store.execute(
            "SELECT s.function,p.path,s.line,s.target_set FROM calls_by_set s JOIN files p ON p.id=s.file "
            "WHERE s.target_set=? ORDER BY s.function,p.path,s.line", (item,))]
        in_set = {row[0] for row in by_set}
        shown = set()
        left_out = {self._who(source) for source in callers[MAX_CALLS:] if source not in in_set}
        for source in callers[:MAX_CALLS]:
            call = self._call(source, number, reached and source == parent[number] != number)
            if call is not None:
                found.append(call)
                shown.add(self._who(source))
            elif source not in in_set:
                left_out.add(self._who(source))
        sizes = {number: len(targets) for number, targets in self.sets}
        for source, path, line, item in by_set:
            if len(found) >= 2 * MAX_CALLS or not path:
                left_out.add((*self._who(source), path, line))
            else:
                found.append(self._made(source, BINARY_ONLY, False, path, line or None, sizes[item], False))
                shown.add((*self._who(source), path, line))
        return found, shown, left_out

    def unrecorded(self, number: int) -> Iterator[str]:
        """Why this function can have calls that the store doesn't hold."""
        yield from (REASONS.get(kind, kind) for kind in self.view.recorded_gaps(number, self.view.function(number)))
        if number in self.named:
            yield REASONS["unresolved_calls"]
        if self.pointed and self.pointed[number]:
            yield REASONS["pointer_targets_missing"]
        if self.program.store.execute(f"SELECT 1 FROM roots WHERE function=? AND kind IN ({','.join('?' * len(STARTS))})",  # noqa: S608
                                      (number, *STARTS)).fetchone():
            yield "code outside the program starts it"

    def unread(self, number: int) -> dict[str, tuple[str, bool | None]]:
        """The files that the analysis couldn't read fully, how to call each, and if it can name this function (None: unknown)."""
        if self._unread is None:
            rows = self.program.store.execute(
                "SELECT coalesce(p.path,''),coalesce(g.detail,'') FROM gaps g LEFT JOIN files p ON p.id=g.file "
                "WHERE g.kind=? AND coalesce(g.name,'')='' AND coalesce(g.function,-1)<0", (_UNREAD_FILES,))
            # The words of each file are kept, so that no text is read again for the next function.
            self._unread = {path: (called, tuple(map(unread_files.words, self._texts(
                                str(self.program.meta.get("origin") or ""), path))) if self._texts is not None and tells else ())
                            for path, (called, tells) in unread_files.places(rows).items()}
        scope, name = split_scope(without_arguments(self.view.function(number)["name"]))
        name = unread_files.written_name(short_name(scope), name)
        return {path: (called, _any(unread_files.can_name(words, name) for words in texts) if texts and name else None)
                for path, (called, texts) in self._unread.items()}

    def gaps(self) -> str:
        """What the store itself says it lacks, by kind."""
        kinds = self.program.store.execute("SELECT kind,count(*) FROM gaps GROUP BY kind ORDER BY kind").fetchall()
        return ", ".join(f"{count} {kind.replace('_', ' ')}" for kind, count in kinds)

    def beyond(self, number: int, readable: Callable[[Call], bool]) -> tuple[list[Call], bool]:
        """The nearest readable functions behind callers without readable source: library code that runs a stored function,
        or a function that a macro makes, and if there can be more of them. None is named if there are too many to say
        which of them is meant.

        Only calls are followed, not places that merely take an address."""
        found: dict[int, Call] = {}
        seen, level = {number}, [(number, ())]
        more = self.start[number + 1] - self.start[number] > MAX_CALLS
        for _ in range(_MAX_HOPS):
            further = []
            for target, after in level:
                callers = self.sources[self.start[target]:self.start[target + 1]]
                if after and len(callers) > _MAX_FAN_IN:
                    return [], True
                for source in sorted(callers[:MAX_CALLS]):
                    call = None if source in seen else self._call(source, target, False)
                    if call is None or call.how == REFERENCE:
                        continue
                    seen.add(source)
                    if readable(call):
                        if after:
                            weakest = max((call, *after), key=lambda item: (not item.certain, item.targets))
                            found[source] = replace(call, how=weakest.how, certain=False, targets=weakest.targets,
                                                    toward=tuple(item.caller for item in after))
                    else:
                        further.append((source, (call, *after)))
                if len(found) > MAX_BEYOND or len(seen) > _MAX_BETWEEN:
                    return [], True
            level = further
        return [found[source] for source in sorted(found)], more or bool(level)

    def _call(self, source: int, target: int, on_route: bool) -> Call | None:
        """The best established call of ``target`` in ``source``."""
        row = self.program.store.execute(
            "SELECT certain,targets,kinds,sites FROM calls WHERE source=?", (source,)).fetchone()
        if row is None:
            return None
        certain, targets, kinds, sites = row
        targets = numbers(targets)
        at = next((at for at, item in enumerate(targets) if item == target and KINDS[kinds[at]] in HOW), None)
        if at is None:
            return None
        file, line, _via = struct.unpack_from("<III", sites, 12 * at)
        path = self.program.text("files", "path", file)
        if not path and not self.view.function(source)["path"]:
            return None
        beside = 1 if at < certain or not line else sum(
            kinds[other] == kinds[at] and struct.unpack_from("<II", sites, 12 * other) == (file, line)
            for other in range(certain, len(targets)))
        return self._made(source, HOW[KINDS[kinds[at]]], at < certain, path, line or None, beside, on_route)

    def callees(self, numbers_: list[int]) -> tuple[dict[Any, Callee], dict[Any, Open], set[str]]:
        """What the instances of one function call, by name and place."""
        found: dict[Any, Callee] = {}
        instances: Counter[Any] = Counter()
        wide: dict[Any, Open] = {}
        unresolved: set[str] = set()
        for number in numbers_:
            here, more = self._called(number)
            for key, callee in here.items():
                instances[key] += 1
                found[key] = min(found.get(key, callee), callee, key=_established)
            for key, call in more.items():
                wide[key] = max(wide.get(key, call), call, key=lambda item: item.targets)
            unresolved.update(short for short, in self.program.store.execute(
                "SELECT DISTINCT short FROM unresolved WHERE function=?", (number,)))
        return ({key: callee if instances[key] == len(numbers_) else replace(callee, certain=False)
                 for key, callee in found.items()}, wide, unresolved)

    def _called(self, source: int) -> tuple[dict[Any, Callee], dict[Any, Open]]:
        store, text = self.program.store, self.program.text
        row = store.execute("SELECT certain,targets,kinds,sites FROM calls WHERE source=?", (source,)).fetchone()
        if row is None:
            return {}, {}
        certain, targets, kinds, sites = row
        targets = numbers(targets)
        own, first, last = store.execute("SELECT file,start_line,end_line FROM functions WHERE id=?", (source,)).fetchone()
        places = [struct.unpack_from("<II", sites, 12 * at) for at in range(len(targets))]
        beside = Counter((kinds[at], places[at]) for at in range(certain, len(targets)) if places[at][1])
        found: dict[Any, Callee] = {}
        wide: dict[Any, set[int]] = {}
        for at, target in enumerate(targets):
            how = HOW.get(KINDS[kinds[at]])
            if how is None or target == source:
                continue
            file, line = places[at]
            written = line if file == own and first <= line <= last else None
            count = 1 if at < certain or how in {REFERENCE, THREAD} else beside[kinds[at], places[at]] or 1
            if count > FEW_TARGETS:
                wide.setdefault((how, places[at]), set()).add(target)
                continue
            name, file, start, end, body, generated = store.execute(
                "SELECT name,file,start_line,end_line,has_body,generated FROM functions WHERE id=?", (target,)).fetchone()
            callee = Callee(how, at < certain, name, text("files", "path", file), (start, end), written,
                            (self.program.build,), count, bool(body and generated != 1))
            key = callee.path.casefold(), start, short_name(name)
            found[key] = max(callee, found.get(key, callee), key=_established)
        return found, {(how, file, line): Open(how, line if file == own and first <= line <= last else None, len(several), tuple(
            sorted({text("functions", "name", item) for item in several})[:MAX_NAMED]))
            for (how, (file, line)), several in wide.items()}

    def _made(self, source: int, how: str, certain: bool, path: str, line: int | None, targets: int,
              on_route: bool) -> Call:
        caller = self.view.function(source)
        return Call(how, certain, path or caller["path"], line, short_name(caller["name"]),
                    (caller["start_line"], caller["end_line"]), (self.program.build,), targets, on_route,
                    self.view.order[source] in _FROM_INPUT, _within(caller["name"]))

    def route(self, number: int) -> tuple[tuple[int, int], Route] | None:
        """The way that the store's pass took from a place where input comes in, with its rank; None without one."""
        order = self.view.order[number]
        if order not in _REACHED:
            return None
        judged = self.view.judge(number)
        path = judged["path"]
        ids = [self.program.by_key(step["key"]) for step in path]
        steps = []
        for at, after in enumerate(path[1:]):
            name, how, call = short_name(path[at]["name"]), HOW.get(after["edge"]), None
            if how is not None:
                call = self._call(ids[at], ids[at + 1], True)
                if call is None or (call.how, call.line) != (how, after["call_line"]):
                    call = self._made(ids[at], how, bool(after["certain"]), after["call_path"] or "",
                                      after["call_line"] or None, 0, True)
            steps.append(Step(name, call, bool(after["certain"])))
        steps.append(Step(short_name(path[-1]["name"])))
        root = judged["root"]
        return (_REACHED.index(order), len(steps)), Route(
            self.program.build, root["source"] or root["kind"].replace("_", " "), tuple(steps))


class ProgramCallers:
    """The known callers over all builds. The stores are opened by the first question; ``gaps`` says what is missing, and
    ``missing`` only which stores there are none of or can't be used: nobody knows the calls in those builds."""

    def __init__(self, stores: Sequence[Path], gaps: Iterable[str] = (), texts: unread_files.Texts | None = None) -> None:
        self._paths, self._builds, self._texts = tuple(stores), None, texts
        self.gaps = [gap.removeprefix("reachability: ") for gap in gaps]
        self.missing = list(self.gaps)

    @property
    def builds(self) -> tuple[str, ...]:
        return tuple(build.program.build for build in self._opened())

    def _opened(self) -> list[_Build]:
        if self._builds is None:
            builds: list[_Build] = []
            missing: list[str] = []
            gaps: list[str] = []
            try:
                for path in self._paths:
                    try:
                        build = _Build(path, self._texts)
                    except (OSError, StoreError, sqlite3.DatabaseError) as exc:
                        raise_machine_fault(exc)
                        missing.append(f"the program store {path.name[:12]} can't be used ({type(exc).__name__})")
                        gaps.append(missing[-1])
                        continue
                    builds.append(build)
                    if lacking := build.gaps():
                        gaps.append(f"the program store of build {build.program.build} records {lacking}")
            except BaseException:       # nothing is kept, so the next question opens them all again
                for build in builds:
                    build.program.store.close()
                raise
            self.missing += missing
            self.gaps += gaps
            self._builds = builds
        return self._builds

    def look_up(self, path: str, first: int, last: int, name: str) -> Known | None:
        """What the stores know about a function, or None if no store has it."""
        calls: dict[tuple[str, int | None, str], Call] = {}
        shown, left_out, routes, present = set(), set(), [], False
        for build in self._opened():
            ids = build.find(path, first, last, short_name(name))
            present |= bool(ids)
            for number in ids:
                found, listed, more = build.calls(number)
                shown |= listed
                left_out |= more
                for call in found:
                    key = call.path.casefold(), call.line, call.caller
                    calls[key] = _both(calls[key], call) if key in calls else call
                if (route := build.route(number)) is not None:
                    routes.append(route)
        if not present:
            return None
        best = min(routes, key=lambda item: (item[0], item[1].build), default=(None, None))[1]
        return Known(tuple(calls[key] for key in sorted(calls, key=lambda key: (key[0], key[1] or 0, key[2]))),
                     len(left_out - shown), best if best is not None and len(best.steps) > 1 else None)

    def reached(self, path: str, first: int, last: int, name: str) -> tuple[tuple[bool, str], ...] | None:
        """From where outside input gets to a function by the best way of each store, and if that way is shown or only
        possible. Empty if no store knows a way, which rules none out; None if no store has the function."""
        found, present = set(), False
        for build in self._opened():
            for number in build.find(path, first, last, short_name(name)):
                present = True
                if (order := build.view.order[number]) in _REACHED:
                    root = build.view.root(build.view.chain(number)[0], order)
                    found.add((order in _FROM_INPUT, str(root["source"] or root["kind"])))
        return tuple(sorted(found)) if present else None

    def unrecorded(self, path: str, first: int, last: int, name: str) -> Unrecorded | None:
        """What the stores say about calls of this function that they can lack, or None if no store has it.

        Files that a store couldn't read fully concern a function only if their text can name it, or if nobody can tell.
        """
        builds, here, anywhere, unread = [], set(), set(), {}
        for build in self._opened():
            if ids := build.find(path, first, last, short_name(name)):
                builds.append(build.program.build)
                anywhere.update(REASONS.get(kind, kind) for kind in build.view.anywhere if kind != _UNREAD_FILES)
                for number in ids:
                    here.update(build.unrecorded(number))
                    # Code that belongs to no known function can call this one too.
                    here.update(REASONS.get(kind, kind) for kind in build.view.incomplete(number) if kind != _UNREAD_FILES)
                    if _UNREAD_FILES not in build.view.anywhere:
                        continue
                    if not (found := build.unread(number)):
                        here.add(REASONS[_UNREAD_FILES])
                    for place, (called, names) in found.items():
                        unread[place] = called, _any((names, unread.get(place, (called, False))[1]))
        for names, why in ((True, "can't be read fully and can name this function, so code in it may call it"),
                           (None, "can't be read fully, and it isn't known if its text names this function")):
            if places := sorted(called for called, said in unread.values() if said is names):
                more = len(places) - MAX_NAMED
                here.update(f"{place} {why}" for place in places[:MAX_NAMED])
                here.update([f"{more} more of these places"] if more > 0 else [])
        if (silent := sum(said is False for _, said in unread.values())) and silent == len(unread):
            anywhere.add(f"{silent} file(s) or command lines of these builds can't be read fully; their text doesn't name this "
                         "function")
        return Unrecorded(tuple(builds), tuple(sorted(here)), tuple(sorted(anywhere - here))) if builds else None

    def callees(self, path: str, first: int, last: int, name: str) -> Called | None:
        """What a function calls, or None if no store has it. The weaker word of two builds about a call counts."""
        found: dict[Any, Callee] = {}
        wide: dict[Any, Open] = {}
        unresolved: set[str] = set()
        present = False
        for build in self._opened():
            if not (ids := build.find(path, first, last, short_name(name))):
                continue
            present = True
            here, more, unknown = build.callees(ids)
            unresolved |= unknown
            for key, callee in here.items():
                known = found.get(key, callee)
                found[key] = replace(min(known, callee, key=_established), body=known.body or callee.body,
                                     builds=tuple(sorted({*known.builds, *callee.builds})))
            for (how, _, _), call in more.items():
                key = how, call.line, call.names if call.line is None else ()
                wide[key] = max(wide.get(key, call), call, key=lambda item: (item.targets, item.names))
        return Called(tuple(found[key] for key in sorted(found)),
                      tuple(sorted(wide.values(), key=lambda item: (item.line or 0, item.how, item.names))),
                      frozenset(unresolved)) if present else None

    def beyond(self, path: str, first: int, last: int, name: str, readable: Callable[[Call], bool]
               ) -> tuple[tuple[Call, ...], bool]:
        """The callers behind functions without readable source, and if there are more than can be named."""
        calls: dict[tuple[str, int | None, str], Call] = {}
        many = False
        for build in self._opened():
            for number in build.find(path, first, last, short_name(name)):
                found, more = build.beyond(number, readable)
                many |= more
                for call in found:
                    key = call.path.casefold(), call.line, call.caller
                    calls[key] = _both(calls[key], call) if key in calls else call
        return tuple(calls[key] for key in sorted(calls, key=lambda key: (key[0], key[1] or 0, key[2]))), many

    def close(self) -> None:
        for build in self._builds or ():
            build.program.store.close()
        self._builds = []


def _any(said: Iterable[bool | None]) -> bool | None:
    """True if one is, None if one of the others isn't known."""
    said = set(said)
    return True if True in said else None if None in said else False


def _established(callee: Callee) -> tuple[bool, bool, int]:
    return callee.certain and callee.how == DIRECT, callee.certain, -callee.targets


def _within(name: str) -> str:
    """The short name of the function that a lambda is in."""
    outer, _, last = name.rpartition("::")
    return short_name(outer) if outer and last.startswith("lambda_") else ""


def _both(one: Call, other: Call) -> Call:
    """The same place seen twice, in two builds or for two instances of a template. The weaker word about it counts."""
    weaker = min(one, other, key=lambda call: (call.certain, -call.targets))
    return replace(weaker, builds=tuple(sorted({*one.builds, *other.builds})), on_route=one.on_route or other.on_route,
                   from_input=one.from_input or other.from_input)


__all__ = ["BINARY_ONLY", "DIRECT", "FEW_TARGETS", "POINTER", "REFERENCE", "THREAD", "VIRTUAL", "Call", "Called", "Callee",
           "Known", "Open", "ProgramCallers", "Route", "Step", "Unrecorded"]
