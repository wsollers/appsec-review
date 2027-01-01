"""The class ``target:network-service`` from facts that collation cannot see: linked libraries and message handlers.

Collation reads the files of one component. A program whose socket is opened by a library linked into it shows no
listener of its own, so it has no class or only ``target:cli``. Here such a program gets the class when two accepted
facts hold together: the build links the library into it, and a recorded chain of calls leads from the program's own
code to the function of the library that listens. A link alone is not enough, because tools link the same libraries.

A component that declares handlers for messages other machines send gets the class from those handlers. One whose own
code listens through a class of the reviewed code gets it from those calls (:mod:`.listening_calls`).

Nothing here adds a role or asks a question twice: the library keeps its own questions.
"""
from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
import sqlite3
from typing import TYPE_CHECKING, Any, NamedTuple, Protocol

from appsec_review.jobs.job_security_tagging.code_text import code_lines
from appsec_review.jobs.job_security_tagging.socket_use import (
    SocketUse, includes_test_framework, may_use_sockets, socket_use,
)
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval.cpg_callers import calling_functions, functions_around
from appsec_review.retrieval.cpg_index import alternate_cpg_shards
from appsec_review.retrieval.source_text import SourceEncodingError

from .listening_calls import Place, Sockets, listening_components
from .preprocessor import Range, without_lines
from .read_focus import SourceText
from .subject_selection import C_CPP
from .whole_source import WholeSource

if TYPE_CHECKING:
    from .build_files import BuildFiles
    from .linked_classes import BuildGraph

NETWORK_SERVICE = "target:network-service"
LINKED_LISTENER = "linked-listener"
LISTENING_CALL = "listening-call"
MESSAGE_HANDLER = "message-handler"
_CPP = re.compile(r"\.(?:c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|h\+\+|inl|ipp|m|mm|cu|ixx|cppm)$", re.I)
_NEVER = frozenset({"target:test-only", "target:build-tooling"})
_STRONG = 2            # calls matched by name only are weaker and prove no way
_MAX_STEPS = 12
_MAX_CALLERS = 500     # per step
_MAX_FUNCTIONS = 2_000
_MAX_PLACES = 40       # listening places of one library that are followed
_MAX_FACTS = 3
_WORK_STEP, _MAX_WORK = 10_000, 6_000  # SQLite steps per count, and counts per search: the same end on every machine


class Way(NamedTuple):
    """The calls from a program to a listening place, or why none is known."""

    facts: tuple[str, ...] = ()
    missing: str = ""


class Code(Protocol):
    """What the search needs to know about the accepted code."""

    def listeners(self, paths: Iterable[str]) -> list[Place]: ...

    def is_test(self, path: str) -> bool: ...

    def way(self, places: Sequence[Place], goal: Collection[str], inside: Callable[[str], bool]) -> Way: ...


class AcceptedCode:
    """Reads the accepted source files and the merged code graph. Close it after use."""

    def __init__(self, resolver: Any, components: Iterable[Mapping[str, Any]], builds: BuildFiles | None = None) -> None:
        self._resolver, self._builds = resolver, builds
        self._sources = {item.path: item for item in resolver.scope.source_files}
        self._tests = {str(path) for item in components for record in item.get("routing_context", ())
                       if "role:test" in {record.get("name"), record.get("tag")}
                       and isinstance(record.get("subject"), Mapping) and (path := record["subject"].get("path"))}
        self._owned: dict[str, list[list[str]]] = {}  # the files of each component that has this file
        for item in components:
            for path in item.get("paths", ()):
                self._owned.setdefault(str(path), []).append(item["paths"])
        self._uses: dict[str, tuple[str, SocketUse]] = {}
        self._off: dict[str, tuple[Range, ...]] = {}
        self._whole: WholeSource | None = None
        self._graphs: list[sqlite3.Connection] | None = None
        self._work = 0

    def close(self) -> None:
        for database in self._graphs or ():
            database.close()
        self._graphs = None

    def use(self, path: str) -> SocketUse:
        return self._read(path)[1]

    def is_test(self, path: str) -> bool:
        return path in self._tests

    def is_first_party(self, path: str) -> bool:
        return bool(self._resolver._is_first_party(path))

    def _read(self, path: str) -> tuple[str, SocketUse]:
        """The digest and the socket use of a C or C++ file; nothing for lines no reviewed build contains."""
        if self._builds is not None and self._builds.leaves_out(path):
            return "", SocketUse()
        return self._look(path)

    def _look(self, path: str) -> tuple[str, SocketUse]:
        """The same, also for a file that no reviewed build contains."""
        if path not in self._uses:
            self._uses[path] = "", SocketUse()
            if (found := self._text(path)) is None:
                return self._uses[path]
            sha256, text = found
            if includes_test_framework(text.splitlines()):
                self._tests.add(path)
            if may_use_sockets(text):
                self._uses[path] = sha256, socket_use(code_lines(without_lines(text, self._switched_off(path, text)).splitlines()))
        return self._uses[path]

    def _text(self, path: str) -> tuple[str, str] | None:
        """The digest and the text of an accepted C or C++ file, checked against its digest."""
        from .evidence import workbench_text
        source = self._sources.get(path)
        if source is None or not _CPP.search(path):
            return None
        entity = self._resolver._entity(source.identity)
        try:
            return entity["location"]["file_sha256"], workbench_text(self._resolver._source(entity))
        except SourceEncodingError:
            return None

    def _switched_off(self, path: str, text: str) -> tuple[Range, ...]:
        if path not in self._off:
            self._off[path] = self._builds.off_lines(path, text) if self._builds is not None else ()
        return self._off[path]

    def _can_listen(self, path: str) -> bool:
        """A look at the bytes on disk, which spares most files the checked read. It can only be wrong by saying yes."""
        root = self._resolver.core.target_root
        try:
            text = (root / path).read_bytes().replace(b"\0", b"").decode("latin-1")
        except OSError as exc:
            raise_machine_fault(exc)
            return True  # Code that a build made isn't in the tree of the target.
        return may_use_sockets(text) and socket_use(code_lines(text.splitlines())) != SocketUse()

    def sockets(self) -> Sockets:
        """The socket use of all first-party code, whether a component or a reviewed build has it or not."""
        found: dict[str, list[Place]] = {"listens": [], "reads": [], "connects": []}
        for path in sorted(self._sources):
            if not (_CPP.search(path) and self._resolver._is_first_party(path) and self._can_listen(path)):
                continue
            sha256, use = self._look(path)
            if use.local or self.is_test(path):
                continue
            listens = use.listens or (() if use.connects else use.binds)
            for name, lines in (("listens", listens), ("reads", use.reads), ("connects", use.connects)):
                found[name] += [Place(path, sha256, line) for line in lines]
        return Sockets(**found)

    def counts(self, path: str, line: int) -> bool:
        """Whether this line is reviewed code: first-party, no test, and not left out by the builds of its component.

        A tool that no reviewed build contains at all counts: its component is still reviewed from its source.
        """
        if not self._resolver._is_first_party(path):
            return False
        self._look(path)
        if self.is_test(path):
            return False
        if self._builds is None:
            return True
        if self._builds.leaves_out(path) and any(map(self._builds.scopes_reading, self._owned.get(path, ()))):
            return False
        if path not in self._off and (found := self._text(path)) is not None:
            self._switched_off(path, found[1])
        return not any(first <= line <= last for first, last in self._off.get(path, ()))

    def whole(self) -> WholeSource:
        """All accepted source, to find classes by their name."""
        if self._whole is None:
            paths = {item.identity: item.path for item in self._sources.values()}

            def opened(identity: str) -> SourceText:
                sha256, text = self._text(paths[identity]) or ("", "")
                return SourceText(paths[identity], sha256, text.splitlines(), (), C_CPP)

            self._whole = WholeSource(self._resolver.scope.source_files, open_source=opened,
                                      root=self._resolver.core.target_root)
        return self._whole

    def graphs(self) -> list[sqlite3.Connection]:
        return self._open()

    def begin(self) -> None:
        self._work = 0

    def listeners(self, paths: Iterable[str]) -> list[Place]:
        listens, binds = [], []
        for path in sorted(set(paths)):
            sha256, use = self._read(path)
            if not use.local and not self.is_test(path):
                listens += [Place(path, sha256, line) for line in use.listens]
                binds += [Place(path, sha256, line) for line in use.binds]
        return listens or binds

    def _open(self) -> list[sqlite3.Connection]:
        if self._graphs is None:
            self._graphs = []
            core = self._resolver.core
            for shard in alternate_cpg_shards(core):
                database = core._database(shard, core.clock() + core.limits.timeout_ms / 1000)
                database.set_progress_handler(self._too_much, _WORK_STEP)
                self._graphs.append(database)
        return self._graphs

    def _too_much(self) -> int:
        self._work += 1
        return int(self._work > _MAX_WORK)

    def way(self, places: Sequence[Place], goal: Collection[str], inside: Callable[[str], bool]) -> Way:
        graphs = self._open()
        self.begin()
        if not graphs:
            return Way(missing="the run has no accepted code graph")
        bounded = len(places) > _MAX_PLACES
        try:
            for database in graphs:
                found, complete = _search(database, places[:_MAX_PLACES], goal, inside)
                if found:
                    return Way(tuple(found))
                bounded |= not complete
        except sqlite3.OperationalError as error:
            if "interrupted" not in str(error):
                raise
            bounded = True
        return Way(missing="the search for a call from the program's own code stopped at its bound" if bounded else
                   "no recorded call leads there from the program's own code")


def _search(database: sqlite3.Connection, places: Sequence[Place], goal: Collection[str],
            inside: Callable[[str], bool]) -> tuple[list[str], bool]:
    """The calls from a function in ``goal`` to the nearest place, outermost first, and whether all were looked at."""
    reached: dict[str, tuple[str | None, str]] = {}
    for place in places:
        for function in functions_around(database, place.path, place.sha256, place.line)[:1]:
            reached.setdefault(function.identity, (
                None, f"{place.path}:{place.line} {function.name} opens a listening or bound socket"))
    frontier, complete = sorted(reached), True
    for _ in range(_MAX_STEPS):
        if not frontier or len(reached) > _MAX_FUNCTIONS:
            break
        calls, all_read = calling_functions(database, frontier, _MAX_CALLERS)
        complete &= all_read
        frontier = []
        for call in calls:
            if call.rank > _STRONG or call.identity in reached or not (call.path in goal or inside(call.path)):
                continue
            reached[call.identity] = call.target, f"{call.path}:{call.line} {call.name} calls {{}}"
            if call.path in goal:
                return _unwind(database, reached, call.identity), True
            frontier.append(call.identity)
    return [], complete and not frontier


def _unwind(database: sqlite3.Connection, reached: Mapping[str, tuple[str | None, str]], start: str) -> list[str]:
    facts: list[str] = []
    current: str | None = start
    while current is not None:
        following, text = reached[current]
        if following is not None:
            row = database.execute("SELECT name FROM entities WHERE identity=?", (following,)).fetchone()
            text = text.replace("{}", str(row[0]) if row else "a function of the library")
        facts.append(text)
        current = following
    return facts


def call_evidence(code: AcceptedCode, candidates: Collection[str], owners: Callable[[str], Iterable[str]]) -> Gained:
    """The components among ``candidates``, programs and libraries, that listen through a class of the reviewed code."""
    found = listening_components(code, candidates, owners)
    return Gained({cid: [{"tag": NETWORK_SERVICE, "basis": LISTENING_CALL,
                          "label": "listens through a class of the reviewed code", "facts": list(facts)}]
                   for cid, facts in found.evidence.items()}, found.limitations)


@dataclass(frozen=True, slots=True)
class Gained:
    """The evidence for each component that gets the class here, and the limitations that name what stays open."""

    evidence: Mapping[str, list[dict[str, Any]]]
    limitations: list[str]


def handler_evidence(handlers: Iterable[Mapping[str, Any]], owners: Callable[[str], Iterable[str]],
                     is_test: Callable[[str], bool]) -> dict[str, list[dict[str, Any]]]:
    """Components with a handler for a message that another machine sends. Handlers that can't be asked about don't count."""
    found: dict[str, list[str]] = {}
    for item in sorted(handlers, key=lambda item: (item["path"], item["lines"])):
        if item.get("reason") or is_test(item["path"]):
            continue
        messages = item["messages"]
        names = ", ".join(str(name) for name in (messages if isinstance(messages, (list, tuple)) else [messages])[:3])
        for owner in owners(item["path"]):
            found.setdefault(owner, []).append(
                f"{item['path']}:{item['lines'][0]} {item['function']} is declared to handle {names}")
    return {owner: [{"tag": NETWORK_SERVICE, "basis": MESSAGE_HANDLER,
                     "label": f"declares {len(facts)} handler{'s' if len(facts) > 1 else ''} of network messages",
                     "facts": facts[:_MAX_FACTS]}] for owner, facts in found.items()}


def _closure(graph: BuildGraph, start: str) -> dict[str, tuple[str, ...]]:
    """The targets whose code is in this program, each with the facts that link it, nearest first."""
    reached: dict[str, tuple[str, ...]] = {start: ()}
    waiting = deque([start])
    while waiting:
        current = waiting.popleft()
        for following, fact in sorted(graph.links.get(current, {}).items()):
            if following not in reached and following in graph.targets and not graph.targets[following].program:
                reached[following] = (*reached[current], fact)
                waiting.append(following)
    return reached


def linked_evidence(components: Sequence[Mapping[str, Any]], graph: BuildGraph, own: Mapping[str, Mapping[str, Any]],
                    candidates: Collection[str], code: Code, owners: Callable[[str], Iterable[str]]) -> Gained:
    """The programs among ``candidates`` that open their socket through a library linked into them."""
    paths = {str(item["component_id"]): list(item.get("paths", ())) for item in components}
    places: dict[str, list[Place]] = {}
    evidence: dict[str, list[dict[str, Any]]] = {}
    missing: dict[str, str] = {}
    for key in sorted(graph.targets):
        program = graph.targets[key]
        wanted = [item for item in program.components if item in candidates]
        if not wanted or not program.program or program.test:
            continue
        closure = _closure(graph, key)
        inner = {item for target in closure for item in graph.targets[target].components}
        found: dict[str, tuple[str, ...]] = {}
        for target, facts in closure.items():
            for item in graph.targets[target].components:
                if item not in candidates and NETWORK_SERVICE in own.get(item, {}):
                    found.setdefault(item, facts)
        for cid in wanted:
            goal = {path for path in paths.get(cid, ()) if not code.is_test(path)}

            def inside(path: str) -> bool:
                return not code.is_test(path) and bool(inner.intersection(owners(path)))

            for library, facts in sorted(found.items(), key=lambda item: (len(item[1]), item[0])):
                if cid in evidence:
                    break
                if library not in places:
                    places[library] = code.listeners(paths.get(library, ()))
                if not places[library]:
                    missing.setdefault(f"{program.label} ({cid}) links {library}",
                                       "no line that opens the socket is known in that library")
                    continue
                way = code.way(places[library], goal, inside)
                if way.facts:
                    evidence[cid] = [{
                        "tag": NETWORK_SERVICE, "basis": LINKED_LISTENER, "program": program.label, "library": library,
                        "library_class_basis": str(own[library][NETWORK_SERVICE]),
                        "label": f"program {program.label} opens its socket through the linked library {library}",
                        "facts": [*(facts or (f"{program.label} is built from {cid} and {library}",)), *way.facts]}]
                else:
                    first = places[library][0]
                    missing.setdefault(f"{program.label} ({cid}) links {library}",
                                       f"{way.missing} (listens at {first.path}:{first.line})")
    open_ends = [f"{name}: {why}" for name, why in sorted(missing.items())
                 if not any(f" ({cid}) links " in name for cid in evidence)]
    return Gained(evidence, [
        f"network services: {len(open_ends)} programs link a library that listens, but are not classed as a network "
        f"service, because nothing shows that they use it that way: {'; '.join(open_ends[:20])}"
        + (f"; {len(open_ends) - 20} more" if len(open_ends) > 20 else "")] if open_ends else [])


def may_become_service(component: Mapping[str, Any], classes: Collection[str], admitting: Collection[str],
                       first_party: Callable[[str], bool]) -> bool:
    """Whether the class is missing and can be judged: no class that opens a control family, no test or build code."""
    return not (set(classes) & (set(admitting) | _NEVER) or component.get("tag_records_omitted")
                or component.get("tag_scan_complete") is False) and any(map(first_party, component.get("paths", ())))


def class_gap(component: Mapping[str, Any], code: AcceptedCode) -> dict[str, str]:
    """Why an unclassified component has no class: a reason worded the same for all, and what it rests on."""
    paths = [str(path) for path in component.get("paths", ())]
    if not paths:
        return {"reason": "it is empty: no first-party source file belongs to it, which is no fault"}
    tags = {record.get("name") or record.get("tag") for record in component.get("routing_context", ())}
    mechanisms = sorted(str(tag) for tag in tags if str(tag).startswith("mechanism:"))
    if "role:build-glue" in tags and not mechanisms:
        return {"reason": "only build code was recognised in it", "detail": _kinds(paths)}
    if (component.get("source_support") or {}).get("supported_files") == 0:
        return {"reason": "none of its files is in a language the code readers support"}
    for path in sorted(paths):
        use = code.use(path)
        if use.connects and not use.local and not code.is_test(path):
            return {"reason": "its network code only opens connections to others, so it is a network client",
                    "detail": f"{path}:{use.connects[0]}"}
    if mechanisms:
        return {"reason": "what was recognised in it does not take requests, commands or messages from outside",
                "detail": ", ".join(mechanisms)}
    own = [path for path in paths if code.is_first_party(path)]
    if not own:
        return {"reason": "it has only code of other origin"}
    if not any(map(_CPP.search, own)):
        return {"reason": "no evidence shows how it is started or what it receives; listening sockets are recognised only "
                          "in C and C++, and it has no such code", "detail": _kinds(own)}
    return {"reason": "no evidence shows how it is started or what it receives"}


def _kinds(paths: Iterable[str]) -> str:
    """The most frequent file endings, so that a reader sees code that no recogniser looked at."""
    kinds = Counter(PurePosixPath(path).suffix or PurePosixPath(path).name for path in paths)
    return "its files are " + ", ".join(kind for kind, _ in sorted(kinds.items(), key=lambda item: (-item[1], item[0]))[:5])


__all__ = ["LINKED_LISTENER", "LISTENING_CALL", "MESSAGE_HANDLER", "NETWORK_SERVICE", "AcceptedCode", "Gained", "Place", "Way",
           "call_evidence", "class_gap", "handler_evidence", "linked_evidence", "may_become_service"]
