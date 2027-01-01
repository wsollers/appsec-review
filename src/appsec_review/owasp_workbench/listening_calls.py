"""Which components wait for network connections through classes of the reviewed code, read from its parsed source.

A code base often has its own socket class: the call of the system's ``listen`` is in that class, and a server only
calls a method of it. The code graph knows from the declared type of the object which class such a method belongs to,
also for programs that no reviewed build contains. From each line that listens, accepts or receives datagrams this
module follows those calls upwards: to the socket class, to a server class built on it, and to the code that uses one of
the two. A method of the same name on another class is never reached, because calls matched by name alone don't count.

It stops after two files outside the one that listens. Behind them are engines and frameworks that use the network for
one of many things: what starts such an engine is not thereby a server. A program that links a library that listens
is followed further, by its build links (:mod:`.service_classes`).

A component can also serve without any such call: it derives a class from a server class, or from the class with which
that server handles each connection, or hands the server a function of its own.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
import posixpath
import re
import sqlite3
from typing import NamedTuple, Protocol

from appsec_review.retrieval.cpg_callers import ESTABLISHED, GraphCaller, calling_functions, functions_around, twins

from .read_focus import simple_name
from .subject_selection import C_CPP
from .whole_source import Code as Source, WholeSource

MAX_FILES_BETWEEN = 2
_MAX_LEVELS = 4          # of classes derived from each other
_MAX_CALLERS = 2_000     # per step
_MAX_FUNCTIONS = 4_000   # in one search
_MAX_DERIVING_FILES = 400
# How a call was matched, if that says more than a name. A free function can have the same name in every program.
_TYPED = frozenset({ESTABLISHED, "compiler", "qualified", "own_class", "receiver_type", "constructor", "same_file"})
_SAME_COMPONENT = "free_function"
_CLASS_KINDS = frozenset({"class", "struct"})
_FUNCTION_GIVEN = re.compile(r"&\s*[A-Za-z_]\w*\s*::\s*[A-Za-z_~]|\[[^\[\]]*\]\s*(?:\([^()]*\)\s*)?(?:mutable\b\s*)?\{")


class Place(NamedTuple):
    """A line that uses a socket."""

    path: str
    sha256: str
    line: int


class Sockets(NamedTuple):
    """Where the reviewed code itself uses the sockets of the system, without test code and local sockets."""

    listens: Sequence[Place] = ()
    reads: Sequence[Place] = ()
    connects: Sequence[Place] = ()


class Code(Protocol):
    """What the search needs to know about the accepted code."""

    def sockets(self) -> Sockets: ...

    def graphs(self) -> Sequence[sqlite3.Connection]: ...

    def begin(self) -> None:
        """Starts the work bound of the graphs again."""

    def counts(self, path: str, line: int) -> bool: ...

    def whole(self) -> WholeSource: ...


@dataclass(frozen=True, slots=True)
class Reached:
    """A function and the call through which it gets to the socket; without ``following`` it uses the socket itself."""

    name: str
    path: str
    line: int
    files: int
    following: str | None = None


@dataclass(slots=True)
class Climb:
    functions: dict[str, Reached] = field(default_factory=dict)
    complete: bool = True

    def facts(self, start: str, last: str) -> list[str]:
        """The calls from this function to the socket, each with its place."""
        found: list[str] = []
        current: str | None = start
        while current is not None:
            one = self.functions[current]
            does = last if one.following is None else f"calls {simple_name(self.functions[one.following].name)}"
            found.append(f"{one.path}:{one.line} {simple_name(one.name)} {does}")
            current = one.following
        return found


LISTENS = "listens, accepts or receives datagrams"
_CONNECTS, _READS = "opens a connection", "reads from a connection"


def climb(database: sqlite3.Connection, places: Iterable[Place], follows: Callable[[GraphCaller, str], bool]) -> Climb:
    """The functions around these places and those that call them, at most ``MAX_FILES_BETWEEN`` files away.

    A search that the work bound of the database ends gives nothing, so that every machine finds the same.
    """
    try:
        return _climb(database, places, follows)
    except sqlite3.OperationalError as error:
        if "interrupted" not in str(error):
            raise
        return Climb(complete=False)


def _climb(database: sqlite3.Connection, places: Iterable[Place], follows: Callable[[GraphCaller, str], bool]) -> Climb:
    found = Climb()
    reached = found.functions

    def joined(identities: Iterable[str]) -> list[str]:
        """A function read from the text and the same one as a compiler saw it: each has some of the calls."""
        here = list(identities)
        more = []
        for identity, others in sorted(twins(database, here).items()):
            for other in others:
                if other not in reached:
                    reached[other] = reached[identity]
                    more.append(other)
        return here + more

    for place in places:
        for function in functions_around(database, place.path, place.sha256, place.line)[:1]:
            reached.setdefault(function.identity, Reached(function.name, place.path, place.line, 0))
    frontier = joined(reached)
    for files in range(MAX_FILES_BETWEEN + 1):
        farther: dict[str, Reached] = {}
        while frontier:
            if len(reached) > _MAX_FUNCTIONS:
                found.complete = False
                return found
            calls, all_read = calling_functions(database, frontier, _MAX_CALLERS)
            found.complete &= all_read
            nearer = []
            for call in calls:
                called = reached[call.target]
                if call.identity in reached or not follows(call, called.path):
                    continue
                if call.by == "own_class" or call.path == called.path:
                    reached[call.identity] = Reached(call.name, call.path, call.line, files, call.target)
                    nearer.append(call.identity)
                elif files < MAX_FILES_BETWEEN:
                    farther.setdefault(call.identity, Reached(call.name, call.path, call.line, files + 1, call.target))
            frontier = joined(nearer)
        new = [identity for identity in farther if identity not in reached]
        reached.update((identity, farther[identity]) for identity in new)
        frontier = joined(new)
    return found


class _ServerClass(NamedTuple):
    """A class to derive from or to hand functions to, and why: the fact that links it, and the calls that listen."""

    name: str
    facts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Listening:
    """The facts for each component that waits for connections, and the limitations that name what stays open."""

    evidence: Mapping[str, tuple[str, ...]]
    limitations: list[str]


def listening_components(code: Code, candidates: Collection[str], owners: Callable[[str], Iterable[str]]) -> Listening:
    """The components among ``candidates`` whose own code listens through classes of the reviewed code."""
    sockets = code.sockets() if candidates else Sockets()
    if not sockets.listens:
        return Listening({}, [])

    def follows(call: GraphCaller, called_path: str) -> bool:
        typed = call.by in _TYPED or call.by == _SAME_COMPONENT and bool({*owners(call.path)} & {*owners(called_path)})
        return typed and code.counts(call.path, call.line)

    evidence: dict[str, tuple[str, ...]] = {}
    alone: dict[str, int] = {place.path: place.line for place in reversed(sockets.listens) if not [*owners(place.path)]}
    complete = True
    for database in code.graphs():
        code.begin()
        listening = climb(database, sockets.listens, follows)
        complete &= listening.complete
        for identity, one in sorted(listening.functions.items(), key=lambda item: (item[1].files, item[1].path, item[1].line)):
            if one.following is None:
                continue
            owned = [*owners(one.path)]
            if not owned:
                alone.setdefault(one.path, one.line)
            for cid in owned:
                if cid in candidates and cid not in evidence:
                    evidence[cid] = tuple(listening.facts(identity, LISTENS))
        if missing := {*candidates} - {*evidence}:
            code.begin()
            try:
                evidence.update(_by_class(database, listening, code, sockets, follows, missing, owners))
            except sqlite3.OperationalError as error:
                if "interrupted" not in str(error):
                    raise
                complete = False
    limitations = []
    if alone:
        named = [f"{path}:{line}" for path, line in sorted(alone.items())]
        limitations.append(
            f"network services: {len(named)} files open a listening socket or call code that does, but belong to no component, "
            f"so nobody is asked about them: {', '.join(named[:20])}"
            + (f"; {len(named) - 20} more" if len(named) > 20 else ""))
    if not complete and {*candidates} - {*evidence}:
        limitations.append("network services: the search for code that listens through a class of the reviewed code stopped at "
                           "its bound; components without a class can still be network services")
    return Listening(evidence, limitations)


def _by_class(database: sqlite3.Connection, listening: Climb, code: Code, sockets: Sockets,
              follows: Callable[[GraphCaller, str], bool], wanted: Collection[str],
              owners: Callable[[str], Iterable[str]]) -> dict[str, tuple[str, ...]]:
    """Components that derive from a class that serves, or hand one a function.

    A class that also opens connections, such as a plain socket class, says nothing about what its users do with it.
    """
    near = {identity: one for identity, one in listening.functions.items() if one.files < MAX_FILES_BETWEEN}
    whole = code.whole()
    holders = {identity: _class_of(whole, one) for identity, one in near.items()}
    if not any(holders.values()):
        return {}
    connecting = _climb(database, sockets.connects, follows).functions
    both = {_class_of(whole, one) for one in connecting.values()}
    servers: dict[str, _ServerClass] = {}
    for identity, name in holders.items():
        if name and name not in both and name not in servers and whole.is_one_class(name):
            servers[name] = _ServerClass(name, tuple(listening.facts(identity, LISTENS)))
    if not servers:
        return {}
    clients = {one.path for one in connecting.values()}
    reading = _climb(database, sockets.reads, follows).functions
    readers = {name for one in reading.values() if one.files < MAX_FILES_BETWEEN and (name := _class_of(whole, one))}
    workers = {}
    for name in sorted(readers - both - servers.keys()):
        if fact := _serves(whole, name, servers, clients, owners):
            workers[name] = fact
    found: dict[str, tuple[str, ...]] = {}
    for base in [*servers.values(), *workers.values()]:
        for path, line, name, lineage in _derived(whole, base.name):
            for cid in owners(path):
                if cid in wanted and cid not in found and name not in both and code.counts(path, line):
                    found[cid] = (*lineage, *base.facts)
    for cid, facts in _given(database, whole, servers, follows, owners):
        if cid in wanted:
            found.setdefault(cid, facts)
    return found


def _class_of(whole: WholeSource, one: Reached) -> str:
    """The class of the function that holds this line, or nothing for a free function."""
    if (identity := whole.identity(one.path)) is None:
        return ""
    code = whole.code(identity)
    start, name = code.offset(one.line), re.escape(simple_name(one.name))
    written = re.compile(rf"([A-Za-z_]\w*)\s*(?:<[^<>]*>)?\s*::\s*~?{name}\s*\(")
    on_line = [found.start() for found in re.finditer(r"\{", code.text[start:code.offset(one.line + 1)])]
    for brace in [*(start + at for at in on_line), *code.around(start)]:
        if brace in code.scopes:
            kind, holder, _ = code.scopes[brace]
            return simple_name(holder) if kind in _CLASS_KINDS else ""
        if named := written.search(code.text, max(code.text.rfind(mark, 0, brace) for mark in ";}{") + 1, brace):
            return named[1]
    return ""


def _serves(whole: WholeSource, name: str, servers: Mapping[str, _ServerClass], clients: Collection[str],
            owners: Callable[[str], Iterable[str]]) -> _ServerClass | None:
    """Whether a server of the same component names this class that reads connections: it handles them with it."""
    own = whole.class_body(name)
    if own is None or any(path in clients for path, *_ in whole.holding(name)):
        return None
    home = own[0].source.path
    for server in servers.values():
        where = whole.class_body(server.name)
        if where is None:
            continue
        code, first, last = where
        path = code.source.path
        if not ({*owners(path)} & {*owners(home)} or posixpath.dirname(path) == posixpath.dirname(home)):
            continue
        if used := re.compile(rf"\b{re.escape(name)}\b").search(code.text, first, last):
            return _ServerClass(name, (f"{path}:{code.line(used.start())} {server.name} handles its connections with {name}",
                                       *server.facts))
    return None


def _derived(whole: WholeSource, base: str) -> Iterator[tuple[str, int, str, tuple[str, ...]]]:
    """The classes derived from this one, with their place and every step between, nearest first."""
    level: list[tuple[str, tuple[str, ...]]] = [(base, ())]
    seen = {base}
    for _ in range(_MAX_LEVELS):
        following = []
        for name, lineage in level:
            heads = re.compile(rf"\b(?:class|struct)\b[^;{{}}]*:[^;{{}}]*\b{re.escape(name)}\b[^;{{}}]*\{{")
            looked = 0
            for path, identity, own, language, text in whole.holding(name):
                if not own or language != C_CPP or text is None or not heads.search(text):
                    continue
                looked += 1
                if looked > _MAX_DERIVING_FILES:
                    break
                code = whole.code(identity)
                for brace, (kind, derived, bases) in sorted(code.scopes.items()):
                    if kind not in _CLASS_KINDS or not derived or name not in map(simple_name, bases):
                        continue
                    line = code.first_line(brace)
                    steps = (f"{path}:{line} {simple_name(derived)} derives from {name}", *lineage)
                    yield path, line, derived, steps
                    if derived not in seen and whole.is_one_class(derived):
                        seen.add(derived)
                        following.append((derived, steps))
        level = following


def _methods(database: sqlite3.Connection, whole: WholeSource, name: str) -> dict[str, str]:
    """The functions of the graph that are methods of this class, by identity."""
    written = re.compile(rf"\b{re.escape(name)}\s*(?:<[^<>;{{}}]*>\s*)?::\s*(\w+)\s*\(")
    found: dict[str, str] = {}
    places: list[tuple[Source, int]] = []
    if body := whole.class_body(name):
        code, first, last = body
        places += [(code, line) for line in range(code.line(first), code.line(last) + 1)]
    for number, (_, identity, own, language, text) in enumerate(whole.holding(name)):
        if number >= _MAX_DERIVING_FILES:
            break
        if own and language == C_CPP and text is not None and written.search(text):
            code = whole.code(identity)
            places += [(code, code.line(at.start())) for at in written.finditer(code.text)
                       if code.holder(at.start()) is not None]
    for code, line in places:
        for item in functions_around(database, code.source.path, code.source.sha256, line)[:1]:
            found[item.identity] = simple_name(item.name)
    return found


def _given(database: sqlite3.Connection, whole: WholeSource, servers: Mapping[str, _ServerClass],
           follows: Callable[[GraphCaller, str], bool], owners: Callable[[str], Iterable[str]]
           ) -> Iterator[tuple[str, tuple[str, ...]]]:
    """The components that call a method of a server class and give it a method or function of their own to call."""
    for server in servers.values():
        if not (methods := _methods(database, whole, server.name)):
            continue
        home = whole.class_body(server.name)
        assert home is not None
        for call in calling_functions(database, methods, _MAX_CALLERS)[0]:
            identity = whole.identity(call.path)
            if call.identity in methods or identity is None or not follows(call, home[0].source.path):
                continue
            code, name = whole.code(identity), methods[call.target]
            start = code.offset(call.line)
            called = re.compile(rf"\b{re.escape(name)}\s*\(").search(code.text, start, code.offset(call.line + 1))
            given = _arguments(code.text, called.end()) if called else ""
            if _FUNCTION_GIVEN.search(given) or any(map(code.defines_function, re.findall(r"(?<![\w.>:])[A-Za-z_]\w*(?=\s*(?:,|\Z))", given))):
                fact = f"{call.path}:{call.line} {simple_name(call.name)} gives {server.name}::{name} a function to call"
                for cid in owners(call.path):
                    yield cid, (fact, *server.facts)


def _arguments(text: str, start: int) -> str:
    """What is between the bracket that opened just before ``start`` and its end."""
    depth = 1
    for found in re.compile(r"[()]").finditer(text, start, start + 4_000):
        depth += 1 if found[0] == "(" else -1
        if not depth:
            return text[start:found.start()]
    return ""


__all__ = ["LISTENS", "MAX_FILES_BETWEEN", "Climb", "Listening", "Place", "Reached", "Sockets", "climb",
           "listening_components"]
