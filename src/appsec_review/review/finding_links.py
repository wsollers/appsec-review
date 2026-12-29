"""Which findings existing evidence joins, so that only those are composed into attack chains.

Two findings are joined, when at least one of them is confirmed, by one of four kinds of link:

``call_path``       both are in one function, or calls lead from the function of one to that of the other
``data_flow``       one accepted source-to-sink flow runs through the functions of both
``same_object``     the code line of one names a field, global or memory object that the function of the other uses
``produces_needs``  a leak of addresses and a memory-safety defect it helps to exploit, in one executable; a chain
                    that a review lane proposed also counts (``attack_chains.LinkedPairs``)

The facts are read once for each finding's file, and findings are joined by what they share, never by comparing
each with every other: the work grows with the findings and their links. What cannot be looked up is a ``LinkGap``
of that finding and that kind. It joins nothing, and the other kinds are still looked up.
"""
from __future__ import annotations

from array import array
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
import json
from pathlib import Path
import re
import sqlite3
import subprocess
from typing import Any, Protocol

from appsec_review.graph.contract import GRAPH_INDEX
from appsec_review.review.attack_chains import Link, Pair, plausible_predicate_pair
from appsec_review.review.memory_context import _is_svf_shard
from appsec_review.review.scope import AcceptedScope
from appsec_review.review.slicing.spans import LANGUAGES, function_extents, language_of

CALL_PATH, DATA_FLOW, SAME_OBJECT, PRODUCES_NEEDS = KINDS = (
    "call_path", "data_flow", "same_object", "produces_needs")
SYNTAX_JOB, SYMBOL_JOB = "job_tree_sitter_ast", "job_cpp_symbol_index"
#: A field or global of more functions than this says nothing about two of them (``CEntity::m_Pos``): 99 % of the
#: fields of a large game have fewer, the others would join nearly every two findings of a class hierarchy.
MAX_OBJECT_USERS = 30
#: A location of more lines than this names a function, not the line of the defect.
MAX_LINE_EXTENT = 8
#: A call path does not join two findings when it leads through a function with more callers or callees than this.
#: Main loops and message handlers reach everything: with them the pairs grow with the square of the findings.
MAX_PASS_THROUGH = 10
#: Questions of one request to the reachability core, which holds a request in memory: a batch, not a limit.
QUESTION_BATCH = 20_000
#: Predicates whose outcome defeats the address randomisation that protects the others, wherever both run in one
#: process. The other chaining predicates "feed anything", which joins everything: they need a link in the code.
LEAKS, LEAK_NEEDERS = frozenset({"info_disclosure", "out_of_bounds_read"}), frozenset(
    {"memory_corruption", "use_after_free"})
#: What a lookup raises when its facts are missing, unreadable or late. ``IntegrityError`` is none of them.
LOOKUP_ERRORS = (OSError, ValueError, LookupError, sqlite3.Error, subprocess.SubprocessError)
NOT_IN_GRAPH = "the file of its function is not in the kept code graph"
ONE_CALL_ONLY = "there is no whole-program call store, and the kept code graph shows direct calls only"
THROUGH_HUB = (f"the call path found leads through a function with more than {MAX_PASS_THROUGH} callers or callees; "
               "no other path was looked for")
NO_PATH_IN_REST = "the whole-program call stores show no path, but not every C++ database of the run has one"
_LOCATOR = re.compile(r"(.+):(\d+)(?:-(\d+))?(?:#|$)")

Place = tuple[str, int, int]


def _tail(text: str, size: int = 70) -> str:
    return text if len(text) <= size else "..." + text[3 - size:]


@dataclass(frozen=True, slots=True, order=True)
class Function:
    path: str
    start: int
    end: int
    name: str = ""

    def __str__(self) -> str:
        return f"{_tail(self.name) or 'a function'} ({_tail(self.path)}:{self.start})"


@dataclass(frozen=True, slots=True)
class Finding:
    """What the links are looked up for. ``risk`` is lower for a higher risk; no ``executables`` means unknown."""

    claim_id: str
    predicate: str
    confirmed: bool
    risk: tuple[int, int]
    places: tuple[Place, ...] = ()
    executables: frozenset[tuple[str, str]] = frozenset()


@dataclass(frozen=True, slots=True)
class CallAnswers:
    """``linked`` holds the names of the functions from caller to callee, both included. ``unknown`` counts, for
    each caller, the callees without an answer by reason, and ``not_needed`` the questions left out because calls in
    the other direction link the two. Every other callee asked for is not linked. ``programs`` names the stores that
    were read."""

    linked: Mapping[tuple[Function, Function], tuple[str, ...]] = field(default_factory=dict)
    unknown: Mapping[Function, Mapping[str, int]] = field(default_factory=dict)
    not_needed: int = 0
    programs: tuple[str, ...] = ()


class CallPaths(Protocol):
    def linked(self, asked: Mapping[Function, Collection[Function]]) -> CallAnswers:
        """Whether calls lead from each function to the functions listed for it; one listed for itself is no
        question. Many callers share one collection."""


@dataclass(frozen=True, slots=True)
class LinkGap:
    kind: str
    reason: str
    claim_ids: tuple[str, ...]

    def __str__(self) -> str:
        named = ", ".join(self.claim_ids[:3]) + (", ..." if len(self.claim_ids) > 3 else "")
        return f"attack_chain_link_unknown:{self.kind}: {self.reason} ({len(self.claim_ids)} findings: {named})"


@dataclass(frozen=True, slots=True)
class FindingLinks:
    pairs: Mapping[Pair, tuple[Link, ...]] = field(default_factory=dict)
    gaps: tuple[LinkGap, ...] = ()
    counts: Mapping[str, Any] = field(default_factory=dict)

    def document(self) -> dict[str, Any]:
        return {**self.counts, "unknown": [
            {"kind": gap.kind, "reason": gap.reason, "claim_ids": list(gap.claim_ids)} for gap in self.gaps]}


def own_places(claim: Any, relations: Iterable[Any],
               locate: Callable[[str], Mapping[str, Any] | None]) -> tuple[Place, ...]:
    """Where the defect itself is: the claim's affected entities and the construct its evidence shows."""
    places: set[Place] = set()
    located: set[str] = set()
    for relation in relations:
        match = _LOCATOR.match(relation.locator or "")
        affected = relation.entity_id in claim.affected_entities
        if match and (affected or relation.kind.value == "supports"
                      and relation.predicate.value == "affected_construct"):
            places.add((match[1], int(match[2]), int(match[3] or match[2])))
            located.add(relation.entity_id)
    for identity in claim.affected_entities:
        location = {} if identity in located else locate(identity) or {}
        if location.get("path") and location.get("start_line"):
            start = int(location["start_line"])
            places.add((str(location["path"]), start, int(location.get("end_line") or start)))
    return tuple(sorted(places))


def innermost(functions: Iterable[Function], line: int) -> Function | None:
    return max((item for item in functions if item.start <= line <= item.end),
               key=lambda item: (item.start, -item.end, item.name), default=None)


def _of_place(functions: Collection[Function], place: Place) -> Function | None:
    """The function a location names. One that reaches beyond the function, a whole file, names none."""
    _path, start, end = place
    function = innermost(functions, start) or innermost(functions, end)
    return function if function and function.start - MAX_LINE_EXTENT < start and (
        end < function.end + MAX_LINE_EXTENT) else None


def _producer(shard: Mapping[str, Any], key: str) -> str:
    return str((shard.get("producer") or {}).get(key) or "")


def _graph_shards(scope: AcceptedScope, family: str) -> tuple[Mapping[str, Any], ...]:
    return scope.select(lambda shard: shard["name"] == GRAPH_INDEX and _producer(shard, "family") == family)


def _read(scope: AcceptedScope, shards: Iterable[Mapping[str, Any]], query: str, values: Iterable[Any],
          parse: Callable[[Any, sqlite3.Row], Iterable[Any]], failed: Callable[[str], None]) -> Iterator[Any]:
    """What ``parse(value, row)`` makes of the rows of ``query`` for each value in each shard, one row at a time."""
    store = scope.store
    for shard in shards:
        try:
            with closing(store._open_shard(shard)) as database:
                for value in values:
                    for row in database.execute(query, (value,)):
                        yield from parse(value, row)
        except LOOKUP_ERRORS as error:
            failed(f"the lookup failed: {type(error).__name__}")


def _known_paths(scope: AcceptedScope, shards: Iterable[Mapping[str, Any]], paths: Collection[str],
                 failed: Callable[[str], None]) -> set[str]:
    return set(_read(scope, shards, "SELECT 1 FROM locations WHERE path = ? LIMIT 1", paths,
                     lambda path, _row: (path,), failed))


class DirectCalls:
    """Direct calls between two findings' functions from the accepted code graph.

    The graph holds the calls near selected findings only, so everything else is unknown, never "not linked".
    """

    _QUERY = """SELECT s.start_line, t.path, t.start_line FROM locations s
                CROSS JOIN entities e ON e.identity = s.entity_id
                CROSS JOIN relations r ON r.source_id = e.identity
                CROSS JOIN locations t ON t.entity_id = r.target_id
                WHERE s.path = ? AND e.kind = 'call_site' AND r.kind = 'CALLS' AND r.exact = 1"""

    def __init__(self, scope: AcceptedScope) -> None:
        self.scope = scope

    def linked(self, asked: Mapping[Function, Collection[Function]]) -> CallAnswers:
        by_path: dict[str, list[Function]] = defaultdict(list)
        for item in set(asked).union(*{id(targets): targets for targets in asked.values()}.values()):
            by_path[item.path].append(item)
        shards, paths = _graph_shards(self.scope, "call_site"), sorted({item.path for item in asked})
        failures: list[str] = []

        def calls(path: str, row: sqlite3.Row) -> Iterator[tuple[Function, Function]]:
            caller, callee = innermost(by_path[path], row[0]), innermost(by_path.get(row[1], ()), row[2])
            if caller and callee and caller != callee and callee in asked.get(caller, ()):
                yield caller, callee

        linked = {pair: (pair[0].name, pair[1].name)
                  for pair in _read(self.scope, shards, self._QUERY, paths, calls, failures.append)}
        known = _known_paths(self.scope, shards, paths, failures.append)
        found = Counter(caller for caller, _callee in linked)
        unknown = {}
        for caller, targets in asked.items():
            left = len(targets) - (caller in targets) - found[caller]
            if left:
                unknown[caller] = {failures[0] if failures else ONE_CALL_ONLY if caller.path in known
                                   else NOT_IN_GRAPH: left}
        return CallAnswers(linked, unknown)


@dataclass(frozen=True, slots=True)
class ProgramHubs:
    """The functions of one call store that no call path may lead through."""

    build: str
    sha256: str
    keys: Collection[str]


def _program_hubs(store: Path) -> ProgramHubs:
    from appsec_review.reachability.store import KINDS as EDGES, Program, numbers

    with Program(store) as program:
        callers, hubs = array("I", bytes(4 * program.count)), set()
        for source, certain, targets, kinds in program.store.execute("SELECT source,certain,targets,kinds FROM calls"):
            # Edges that hand input back to a caller are no calls; they come first.
            callees = set(numbers(targets)[kinds.count(EDGES.index("input_returned"), 0, certain):certain])
            if len(callees) > MAX_PASS_THROUGH:
                hubs.add(source)
            for callee in callees:
                callers[callee] += 1
        return ProgramHubs(program.build, program.sha256, frozenset(
            key for number, key in program.store.execute("SELECT id,key FROM functions")
            if number in hubs or callers[number] > MAX_PASS_THROUGH))


def _query_pairs(stores: Sequence[Path], pairs: list[dict[str, Any]], output: Path) -> object:
    from appsec_review.reachability import query_pairs

    return query_pairs(stores, pairs, output)


class ProgramCalls:
    """Call paths of any length from the whole-program stores of the reachability core.

    ``near`` answers first: it also knows code that is in no program, such as scripts. The core sweeps the program
    once for each first function and names one path for a pair, so a path around a hub can stay unseen (``THROUGH_HUB``).
    ``folder`` takes the answers of one batch at a time. Only with ``every_program`` does no path mean "not linked".
    """

    def __init__(self, stores: Sequence[Path], folder: Path, near: CallPaths, *, every_program: bool = True,
                 query: Callable[[Sequence[Path], list[dict[str, Any]], Path], object] = _query_pairs,
                 hubs: Callable[[Path], ProgramHubs] = _program_hubs) -> None:
        self.stores, self.folder, self.near, self.query, self.hubs = tuple(stores), folder, near, query, hubs
        self.every_program = every_program

    def linked(self, asked: Mapping[Function, Collection[Function]]) -> CallAnswers:
        near = self.near.linked(asked).linked
        linked = dict(near)
        unknown: dict[Function, Counter[str]] = defaultdict(Counter)
        not_needed, failure = 0, ""
        programs: dict[str, ProgramHubs] = {}
        try:
            programs = {program.build: program for program in map(self.hubs, self.stores)}
        except (ImportError, *LOOKUP_ERRORS) as error:
            failure = f"the whole-program call store could not be read: {type(error).__name__}"

        def answer(batch: list[tuple[Function, Function]]) -> None:
            nonlocal not_needed, failure
            answered = 0
            if not failure:
                try:
                    for (caller, callee), (names, reason) in zip(batch, self._ask(batch, programs), strict=True):
                        answered += 1
                        # The first direction that links two functions decides, however the questions are batched.
                        if (callee, caller) in linked:
                            not_needed += 1
                        elif names:
                            linked[caller, callee] = names
                        elif reason:
                            unknown[caller][reason] += 1
                except (ImportError, *LOOKUP_ERRORS) as error:
                    failure = f"the whole-program call lookup failed: {type(error).__name__}"
            for caller, _callee in batch[answered:]:
                unknown[caller][failure] += 1

        batch: list[tuple[Function, Function]] = []
        for caller in sorted(asked):
            for callee in sorted(asked[caller]):
                if callee == caller or (caller, callee) in near:
                    continue
                if (callee, caller) in linked:
                    not_needed += 1
                else:
                    batch.append((caller, callee))
            if len(batch) >= QUESTION_BATCH:
                answer(batch)
                batch = []
        if batch:
            answer(batch)
        return CallAnswers(linked, unknown, not_needed, tuple(
            f"{build} {program.sha256}" for build, program in sorted(programs.items())))

    def _ask(self, batch: Sequence[tuple[Function, Function]],
             programs: Mapping[str, ProgramHubs]) -> Iterator[tuple[tuple[str, ...], str]]:
        """The names along the call path of each question, or why it has no answer; neither when no path exists."""
        output = self.folder / "call-paths.jsonl"
        try:
            # The last line of a function: its first one can hold a return type, which the build does not count.
            self.query(self.stores, [
                {"item": str(number), "from": {"path": caller.path, "line": caller.end},
                 "to": {"path": callee.path, "line": callee.end}}
                for number, (caller, callee) in enumerate(batch)], output)
            with output.open(encoding="utf-8") as lines:
                for number, line in enumerate(lines):
                    found = json.loads(line)
                    if found["item"] != str(number):
                        raise ValueError("the answers of the call store are not those of the questions")
                    if found["result"] == "reachable":
                        paths = sorted(
                            (len(build["path"]), tuple(str(step["name"]) for step in build["path"]))
                            for build in found["builds"] if build["result"] == "reachable"
                            and not any(step["key"] in programs[build["build"]].keys for step in build["path"][1:-1]))
                        yield (paths[0][1], "") if paths else ((), THROUGH_HUB)
                    elif found["result"] == "not_reachable":
                        yield (), "" if self.every_program else NO_PATH_IN_REST
                    else:
                        yield (), "the call store cannot decide it: " + ", ".join(sorted(found["reasons"]))
        finally:
            output.unlink(missing_ok=True)


class _Found:
    """The joined pairs, gaps and counts while they are collected."""

    def __init__(self, findings: Sequence[Finding]) -> None:
        self.findings = findings
        self.evidence: dict[Pair, dict[str, set[tuple[int, str]]]] = {}
        self.gaps: dict[tuple[str, str], set[str]] = defaultdict(set)
        self.counts: dict[str, Any] = {}

    def join(self, kind: str, left: Iterable[Finding], right: Sequence[Finding], evidence: str,
             length: int = 0) -> None:
        """Join each finding of ``left`` with each of ``right`` when one of the two is confirmed."""
        confirmed = [item for item in right if item.confirmed]
        for one in left:
            for other in right if one.confirmed else confirmed:
                if one.claim_id != other.claim_id:
                    pair = min(one.claim_id, other.claim_id), max(one.claim_id, other.claim_id)
                    self.evidence.setdefault(pair, {}).setdefault(kind, set()).add((length, evidence))

    def gap(self, kind: str, reason: str, findings: Iterable[Finding]) -> None:
        claims = {item.claim_id for item in findings}
        if claims:
            self.gaps[kind, reason] |= claims

    def result(self) -> FindingLinks:
        predicates = {item.claim_id: item.predicate for item in self.findings}
        pairs: dict[Pair, tuple[Link, ...]] = {}
        by_kind: Counter[str] = Counter()
        for (one, other), kinds in sorted(self.evidence.items()):
            links = tuple(Link(kind, _evidence(kind, kinds[kind])) for kind in KINDS if kind in kinds)
            by_kind.update(kinds.keys())
            # The predicates give the direction where they allow a single one; they never undo a link.
            forward = plausible_predicate_pair(predicates[one], predicates[other])
            backward = plausible_predicate_pair(predicates[other], predicates[one])
            if forward or not backward:
                pairs[one, other] = links
            if backward or not forward:
                pairs[other, one] = links
        return FindingLinks(
            pairs, tuple(LinkGap(kind, reason, tuple(sorted(claims)))
                         for (kind, reason), claims in sorted(self.gaps.items())),
            {"findings": len(self.findings), "confirmed": sum(item.confirmed for item in self.findings),
             "joined": len(self.evidence), "ordered_pairs": len(pairs),
             "joined_by_kind": {kind: by_kind[kind] for kind in KINDS}, **self.counts})


def _evidence(kind: str, found: Collection[tuple[int, str]]) -> str:
    """One short text from the pair's own evidence only, so that it is the same in every attempt."""
    texts = [text for _length, text in sorted(found)]
    if kind == CALL_PATH:
        return texts[0]
    more = f" and {len(texts) - 3} more" if len(texts) > 3 else ""
    text = ", ".join(texts[:3]) + more
    return f"both use {text}" if kind == SAME_OBJECT else text


def _call_text(caller: Function, callee: Function, names: Sequence[str]) -> str:
    between = [_tail(name, 40) for name in names[1:-1]]
    if not between:
        return f"{caller} calls {callee}"
    if len(between) > 4:
        between = [*between[:2], f"{len(between) - 4} more", *between[-2:]]
    return " -> ".join((str(caller), *between, str(callee)))


class AcceptedLinks:
    """The links that the accepted indexes of a run hold for a set of findings.

    ``core`` reads the source text of functions the syntax tree does not show. ``stores`` are the whole-program call
    stores of the reachability core, and ``folder`` takes their answers for a moment; without them only the direct calls
    of the kept code graph are known. ``missing`` says for each C++ database without a store why it has none; that is a
    gap of the findings whose calls stay unknown. ``calls`` replaces graph and stores.
    """

    def __init__(self, scope: AcceptedScope, *, core: Any = None, stores: Sequence[Path] = (),
                 missing: Sequence[str] = (), folder: Path | None = None, calls: CallPaths | None = None) -> None:
        self.scope, self.core, self.missing = scope, core, tuple(missing)
        self.calls: CallPaths = calls or DirectCalls(scope)
        if stores and calls is None:
            if folder is None:
                raise ValueError("call stores need a folder for their answers")
            self.calls = ProgramCalls(stores, folder, self.calls, every_program=not self.missing)

    def __call__(self, findings: Iterable[Finding]) -> FindingLinks:
        ordered = sorted(findings, key=lambda item: item.claim_id)
        found = _Found(ordered)
        functions = self._functions(found)
        members: dict[Function, list[Finding]] = defaultdict(list)
        for item in ordered:
            for function in functions[item.claim_id]:
                members[function].append(item)
        self._call_paths(members, found)
        self._data_flows(members, found)
        self._same_objects(members, functions, found)
        _leaks(found)
        return found.result()

    # -- the function of each finding ------------------------------------------------------------------
    def _functions(self, found: _Found) -> dict[str, frozenset[Function]]:
        lines: dict[str, list[int]] = {}
        for item in found.findings:
            for path, start, end in item.places:
                lines.setdefault(path, []).extend((start, end))
        lines = {path: sorted(set(numbers)) for path, numbers in sorted(lines.items())}
        failures: list[str] = []

        def around(path: str, row: Sequence[Any]) -> Iterator[Function]:
            place = bisect_left(lines[path], row[0])
            if place < len(lines[path]) and lines[path][place] <= row[1]:
                yield Function(path, row[0], row[1], row[2] or "")

        sources = {source.identity: path for path in lines if (source := self.scope.source_for(path)) is not None}
        shards = self.scope.select(lambda shard: shard["name"] == "analysis" and _producer(shard, "job") == SYNTAX_JOB)
        # The first two conditions are those of the shard's syntax_lookup index: the nodes of a file are far more.
        nodes = {node.name: node for node in _read(self.scope, shards, """
                SELECT l.start_line, l.end_line, e.identity
                FROM entities e CROSS JOIN locations l ON l.entity_id = e.identity
                WHERE e.kind = 'ast_node' AND json_extract(e.payload_json, '$.syntax.source_identity') = ?
                  AND json_extract(e.payload_json, '$.syntax.category') = 'definition'
                  AND e.name IN ('function_definition', 'function_item', 'function_declaration', 'method_definition')
                """, sources, lambda identity, row: around(sources[identity], row), failures.append)}
        names = dict(_read(self.scope, shards, """
                SELECT json_extract(payload_json, '$.cfg.function_name') FROM entities WHERE identity = ?""",
                           sorted(nodes), lambda identity, row: ((identity, row[0]),), failures.append))
        by_path: dict[str, set[Function]] = defaultdict(set)
        for identity, node in nodes.items():
            by_path[node.path].add(replace(node, name=names.get(identity) or ""))

        result: dict[str, frozenset[Function]] = {}
        read: set[str] = set()
        no_code = 0
        for item in found.findings:
            own: set[Function] = set()
            code = [place for place in item.places if language_of(place[0]) is not None]
            for path, start, end in item.places:
                function = _of_place(by_path[path], (path, start, end))
                if function is None and path not in read and language_of(path) is not None:
                    read.add(path)
                    # Only what the syntax tree does not show: a function must not exist twice.
                    by_path[path].update([
                        function for row in self._extents(path, failures) for function in around(path, row)
                        if not any(known.start <= function.end and function.start <= known.end
                                   for known in by_path[path])])
                    function = _of_place(by_path[path], (path, start, end))
                if function is not None:
                    own.add(function)
            result[item.claim_id] = frozenset(own)
            if own:
                continue
            if item.places and not code:
                no_code += 1        # a workflow, a manifest: no function to look up
                continue
            reason = ("it names no code location" if not item.places else
                      f"its function is unknown; {failures[0]}" if failures else "its line is in no function")
            for kind in (CALL_PATH, DATA_FLOW):
                found.gap(kind, reason, (item,))
        found.counts["without_program_code"] = no_code
        return result

    def _extents(self, path: str, failures: list[str]) -> list[tuple[int, int, str | None]]:
        source = self.scope.source_for(path) if self.core is not None else None
        if source is None:
            return []
        try:
            text, _reason = self.core.read_source_lines(identity=source.identity)
            return function_extents([str(line) for line in text["lines"]], path) if text else []
        except LOOKUP_ERRORS as error:
            failures.append(f"the source read failed: {type(error).__name__}")
            return []

    # -- the four kinds --------------------------------------------------------------------------------
    def _call_paths(self, members: Mapping[Function, list[Finding]], found: _Found) -> None:
        for function, items in members.items():
            found.join(CALL_PATH, items, items, f"both are in {function}")
        everything = frozenset(members)
        confirmed = frozenset(function for function, items in members.items() if any(item.confirmed for item in items))
        asked = {}
        for function in sorted(members):
            targets = everything if function in confirmed else confirmed
            if len(targets) > (function in targets):
                asked[function] = targets
        questions = sum(len(targets) - (function in targets) for function, targets in asked.items())
        try:
            answers = self.calls.linked(asked) if asked else CallAnswers()
        except LOOKUP_ERRORS as error:
            reason = f"the lookup failed: {type(error).__name__}"
            answers = CallAnswers(unknown={function: {reason: len(targets) - (function in targets)}
                                           for function, targets in asked.items()})
        linked = 0
        for (caller, callee), names in sorted(answers.linked.items()):
            if caller != callee and callee in asked.get(caller, ()):
                linked += 1
                found.join(CALL_PATH, members[caller], members[callee], _call_text(caller, callee, names),
                           max(1, len(names) - 1))
        unknown: Counter[str] = Counter()
        for caller, reasons in answers.unknown.items():
            for reason, count in reasons.items():
                unknown[reason] += count
                found.gap(CALL_PATH, reason, members[caller])
            if reasons and language_of(caller.path) is LANGUAGES[".c"]:
                for reason in self.missing:
                    found.gap(CALL_PATH, reason, members[caller])
        found.counts["call_answers"] = {
            "asked": questions, "linked": linked, "not_needed": answers.not_needed,
            "not_linked": questions - linked - answers.not_needed - sum(unknown.values()),
            "unknown": dict(sorted(unknown.items())), "programs": list(answers.programs)}

    def _data_flows(self, members: Mapping[Function, list[Finding]], found: _Found) -> None:
        by_path: dict[str, list[Function]] = defaultdict(list)
        for function in members:
            by_path[function.path].append(function)

        def steps(_kind: str, row: sqlite3.Row) -> Iterator[tuple[str, tuple[Function, ...]]]:
            places = [(str(place["path"]), int(place["start_line"]))
                      for step in json.loads(row[1]).get("result", {}).get("steps", ())
                      if (place := step.get("location")) and place.get("path") and place.get("start_line")]
            touched = {function for path, line in places if (function := innermost(by_path.get(path, ()), line))}
            if len(touched) > 1:
                path, line = places[-1]
                yield f"{_tail(row[0], 110)} at {_tail(path)}:{line}", tuple(sorted(touched))

        def failed(reason: str) -> None:
            found.gap(DATA_FLOW, reason, (item for items in members.values() for item in items))

        flows = set(_read(self.scope, _graph_shards(self.scope, "dataflow_path"),
                          "SELECT name, payload_json FROM entities WHERE kind = ?", ("dataflow_path",), steps, failed))
        for name, touched in sorted(flows):
            for place, function in enumerate(touched):
                for other in touched[place + 1:]:
                    found.join(DATA_FLOW, members[function], members[other], name)
        known = _known_paths(self.scope, _graph_shards(self.scope, "call_site"), sorted(by_path), failed)
        found.gap(DATA_FLOW, NOT_IN_GRAPH, (item for path, functions in by_path.items() if path not in known
                                            for function in functions for item in members[function]))

    def _same_objects(self, members: Mapping[Function, list[Finding]], functions: Mapping[str, frozenset[Function]],
                      found: _Found) -> None:
        by_path: dict[str, list[Function]] = defaultdict(list)
        for function in members:
            by_path[function.path].append(function)
        on_line: dict[tuple[str, int], list[Finding]] = defaultdict(list)
        coded: list[Finding] = []
        for item in found.findings:
            places = [place for place in item.places if language_of(place[0]) is not None]
            if places:
                coded.append(item)
            for path, start, end in places:
                if end - start < MAX_LINE_EXTENT:
                    for line in range(start, end + 1):
                        on_line[path, line].append(item)
        paths = sorted({path for path, _line in on_line} | by_path.keys())
        named: dict[str, dict[str, Finding]] = defaultdict(dict)       # object -> the findings on whose line it is
        used: dict[str, set[Function]] = defaultdict(set)

        def failed(reason: str) -> None:
            found.gap(SAME_OBJECT, reason, coded)

        known: set[str] = set()
        objects: dict[str, tuple[str, set[str]]] = {}                  # object -> what it is, who uses it
        for reader in (_Symbols, _MemoryObjects):
            shards = self.scope.select(reader.holds)
            for identity, path, line in _read(self.scope, shards, reader.uses, paths, reader.places, failed):
                function = innermost(by_path.get(path, ()), line)
                if function is not None:
                    used[identity].add(function)
                for item in on_line.get((path, line), ()):
                    named[identity][item.claim_id] = item
            known |= _known_paths(self.scope, shards, paths, failed)
            own_objects = {}
            for identity, text in _read(self.scope, shards, reader.about, sorted(named), reader.describe, failed):
                own_objects[identity] = (text, set())
            for identity, user in _read(self.scope, shards, reader.users, sorted(own_objects),
                                        lambda identity, row: ((identity, str(row[0])),), failed):
                own_objects[identity][1].add(user)
            objects.update(own_objects)

        common: set[str] = set()
        for identity, (text, users) in sorted(objects.items()):
            own = named[identity]
            if len(users) > MAX_OBJECT_USERS:
                common.add(identity)
                found.gap(SAME_OBJECT, f"a field or object on its line is used by more than {MAX_OBJECT_USERS} "
                                       "functions and joins nothing", own.values())
                continue
            near = {**{item.claim_id: item for function in used[identity] for item in members[function]}, **own}
            for one in own.values():
                for other in near.values():
                    # Two findings of one function are joined already; its whole body uses the object.
                    if functions[one.claim_id] & functions[other.claim_id] and other.claim_id not in own:
                        continue
                    if one.executables and other.executables and one.executables.isdisjoint(other.executables):
                        continue
                    found.join(SAME_OBJECT, (one,), (other,), text)
        found.counts["common_objects"] = len(common)
        found.gap(SAME_OBJECT, "there are no field or memory facts for its file", (
            item for item in coded if not any(path in known for path, _start, _end in item.places)))
        found.gap(SAME_OBJECT, "it names no code location", (item for item in found.findings if not item.places))


class _Symbols:
    """Fields and globals of the C and C++ symbol index."""

    uses = """SELECT r.target_id, r.payload_json FROM locations l CROSS JOIN relations r ON r.source_id = l.entity_id
              WHERE l.path = ? AND r.kind = 'REFERENCES'"""
    about = "SELECT identity, name, payload_json FROM entities WHERE identity = ? AND kind = 'symbol'"
    users = f"""SELECT DISTINCT source_id FROM relations WHERE target_id = ? AND kind = 'REFERENCES'
                LIMIT {MAX_OBJECT_USERS + 1}"""
    KINDS = {"Field": "field", "Variable": "variable", "StaticProperty": "static field"}

    @staticmethod
    def holds(shard: Mapping[str, Any]) -> bool:
        return shard["name"] == "analysis" and _producer(shard, "job") == SYMBOL_JOB

    @staticmethod
    def places(_path: str, row: sqlite3.Row) -> Iterator[tuple[str, str, int]]:
        for place in json.loads(row[1]).get("locations", ()):
            yield str(row[0]), str(place["path"]), int(place["line"])

    @classmethod
    def describe(cls, _identity: str, row: sqlite3.Row) -> Iterator[tuple[str, str]]:
        payload = json.loads(row[2])
        kind = cls.KINDS.get(str(payload.get("kind")))
        # A constant carries nothing from one finding to another.
        if kind and not str(payload.get("return_type") or "").startswith("const "):
            yield str(row[0]), f"{kind} {_tail(str(row[1]))}"


class _MemoryObjects:
    """Heap, stack and global objects of the points-to analysis."""

    uses = """SELECT r.target_id, l.start_line FROM locations l
              CROSS JOIN entities e ON e.identity = l.entity_id
              CROSS JOIN relations r ON r.source_id = e.identity
              WHERE l.path = ? AND l.ambiguous = 0 AND r.kind = 'REFERENCES'
                AND e.kind IN ('points_to_set', 'indirect_call_targets')"""
    about = """SELECT e.identity, e.payload_json, l.path, l.start_line FROM entities e
               LEFT JOIN locations l ON l.entity_id = e.identity WHERE e.identity = ? AND e.kind = 'memory_object'"""
    users = f"""SELECT DISTINCT json_extract(e.payload_json, '$.function') FROM relations r
                CROSS JOIN entities e ON e.identity = r.source_id
                WHERE r.target_id = ? AND r.kind = 'REFERENCES' LIMIT {MAX_OBJECT_USERS + 1}"""

    holds = staticmethod(_is_svf_shard)

    @staticmethod
    def places(path: str, row: sqlite3.Row) -> Iterator[tuple[str, str, int]]:
        yield str(row[0]), path, int(row[1])

    @staticmethod
    def describe(_identity: str, row: sqlite3.Row) -> Iterator[tuple[str, str]]:
        key = str(json.loads(row[1]).get("object_key") or "")
        kind = key.split(":")[1] if key.count(":") > 1 else "memory"
        yield str(row[0]), f"{kind} object " + (f"of {_tail(str(row[2]))}:{row[3]}" if row[2] else _tail(key))


def _leaks(found: _Found) -> None:
    """Join each memory-safety finding with the leak of its executables that has the highest risk.

    Any leak of the process serves, so the others add nothing but pairs: a leak in each of a thousand functions
    would make a million of them. They still join where the code links them.
    """
    unknown = [item for item in found.findings
               if not item.executables and item.predicate in LEAKS | LEAK_NEEDERS]
    found.gap(PRODUCES_NEEDS, "the executables its code is linked into are unknown", unknown)
    by_executable: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for item in found.findings:
        if item.predicate in LEAKS:
            for executable in item.executables:
                by_executable[executable].append(item)
    best: dict[tuple[frozenset[tuple[str, str]], bool], tuple[Finding | None, int]] = {}
    further = 0
    for item in found.findings:
        if item.predicate not in LEAK_NEEDERS or not item.executables:
            continue
        key = item.executables, item.confirmed
        if key not in best:
            leaks = {leak.claim_id: leak for executable in item.executables
                     for leak in by_executable.get(executable, ()) if item.confirmed or leak.confirmed}
            best[key] = min(leaks.values(), key=lambda leak: (leak.risk, leak.claim_id), default=None), len(leaks)
        leak, count = best[key]
        if leak is not None:
            further += count - 1
            shared = min(binary for _unit, binary in leak.executables & item.executables)
            found.join(PRODUCES_NEEDS, (leak,), (item,),
                       f"the {leak.predicate} can reveal the addresses that the {item.predicate} needs; both are in "
                       f"{_tail(shared)}")
    found.counts["further_leaks_not_joined"] = further


__all__ = ["AcceptedLinks", "CallAnswers", "CallPaths", "DirectCalls", "Finding", "FindingLinks", "Function", "KINDS",
           "LinkGap", "MAX_OBJECT_USERS", "MAX_PASS_THROUGH", "ProgramCalls", "ProgramHubs", "own_places"]
