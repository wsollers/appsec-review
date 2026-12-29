"""``AcceptedLinks``: which findings the accepted indexes of a run join, and what stays a named gap.

The indexes are small real shards written with ``IndexBuilder`` and read through a real ``AcceptedScope``.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.graph.contract import GRAPH_INDEX
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    SourceLocation, index_fingerprint,
)
from appsec_review.review import finding_links
from appsec_review.review.attack_chains import LinkedPairs
from appsec_review.review.finding_links import (
    AcceptedLinks, CallAnswers, Finding, FindingLinks, Function, ProgramCalls, ProgramHubs,
)
from appsec_review.review.scope import AcceptedScope, SourceFile

SNAPSHOT, SHA = "e" * 64, "a" * 64
GAME, SERVER = frozenset({("unit", "game")}), frozenset({("unit", "server")})
FILE = "src/a.cpp"


def _location(path: str, start: int, end: int | None = None) -> SourceLocation:
    return SourceLocation(SNAPSHOT, path, SHA, 0, 1, start, end or start, 1, 2, {}, "fixture", 1.0)


def _entity(kind: EntityKind, key: str, payload: Mapping[str, Any] | None = None,
            location: SourceLocation | None = None, name: str = "") -> EntityRecord:
    return EntityRecord(LogicalIdentity.derive(kind, SNAPSHOT, {"fixture": key}), key, name or key, key,
                        payload or {}, location)


@dataclass
class _Code:
    """A program as the accepted indexes show it. A function is ``name: (path, first line, last line)``."""

    root: Path
    functions: dict[str, tuple[str, int, int]]
    calls: Sequence[tuple[str, int, str]] = ()                                  # caller, line, callee
    flows: Mapping[str, Sequence[tuple[str, int]]] = field(default_factory=dict)
    fields: Mapping[str, Sequence[tuple[str, int]]] = field(default_factory=dict)  # name -> function, line
    broken: Collection[str] = ()

    def scope(self) -> AcceptedScope:
        where = {name: _location(path, start, end) for name, (path, start, end) in self.functions.items()}
        paths = sorted({path for path, _start, _end in self.functions.values()})
        sources = {path: _entity(EntityKind.SOURCE_FILE, path) for path in paths}
        nodes = [_entity(EntityKind.AST_NODE, name, {
            "syntax": {"source_identity": sources[location.path].identity.value, "category": "definition"},
            "cfg": {"function_name": name}}, location, "function_definition") for name, location in where.items()]
        symbols = {name: _entity(EntityKind.SYMBOL, name, {}, location) for name, location in where.items()}
        sites = [(_entity(EntityKind.CALL_SITE, f"{caller}:{line}", {}, _location(where[caller].path, line)), callee)
                 for caller, line, callee in self.calls]
        flows = [_entity(EntityKind.DATAFLOW_PATH, name, {"result": {"steps": [
            {"location": {"path": where[function].path, "start_line": line}} for function, line in steps]}})
            for name, steps in self.flows.items()]
        used = {name: _entity(EntityKind.SYMBOL, name, {"kind": "Field"}) for name in self.fields}
        uses = [RelationRecord(RelationKind.REFERENCES, symbols[function].identity.value, used[name].identity.value,
                               True, 1.0, payload={"locations": [{"path": where[function].path, "line": line}]})
                for name, places in self.fields.items() for function, line in places]
        shards = (
            self._shard("analysis", "syntax", {"job": "job_tree_sitter_ast"}, nodes),
            self._shard(GRAPH_INDEX, "calls", {"family": "call_site"}, [*symbols.values(), *(site for site, _ in sites)], [
                RelationRecord(RelationKind.CALLS, site.identity.value, symbols[callee].identity.value, True, 1.0)
                for site, callee in sites]),
            self._shard(GRAPH_INDEX, "flows", {"family": "dataflow_path"}, flows),
            self._shard("analysis", "symbols", {"job": "job_cpp_symbol_index"}, [*symbols.values(), *used.values()], uses))
        for shard in shards:
            if shard["shard_id"] in self.broken:
                (self.root / shard["relative_path"]).unlink()
        return AcceptedScope("fixture", self.root, self.root / "manifest.json", "0" * 64, SNAPSHOT, shards, (), (),
                             tuple(SourceFile(path, sources[path].identity.value, None) for path in paths), (), {}, ())

    def _shard(self, name: str, shard_id: str, producer: dict[str, Any], entities: Sequence[EntityRecord],
               relations: Sequence[RelationRecord] = ()) -> dict[str, Any]:
        fingerprint = index_fingerprint(
            name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id}], tool_identity=producer,
            parser_identity="fixture/1", normalizer_identity="fixture/1", mapping_identity="fixture/1")
        path = self.root / "data" / "indices" / name / shard_id / f"{fingerprint}.sqlite"
        builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for entity in entities:
            builder.add_entity(entity)
        for relation in relations:
            builder.add_relation(relation)
        return asdict(IndexIdentity(name, "appsec-review/retrieval-index/2", builder.build(), fingerprint,
                                    path.relative_to(self.root).as_posix(), producer, (), shard_id))


def _at(name: str, line: int, *, confirmed: bool = False, predicate: str = "path_traversal", path: str = FILE,
        executables: frozenset[tuple[str, str]] = GAME, risk: int = 1, last: int | None = None) -> Finding:
    return Finding(name, predicate, confirmed, (risk, 0), ((path, line, last or line),), executables)


def _kinds(links: FindingLinks) -> dict[tuple[str, str], list[str]]:
    """The kinds of link of each joined pair, once for both orders."""
    return {pair: [link.kind for link in found] for pair, found in links.pairs.items()
            if pair[0] < pair[1] or pair[::-1] not in links.pairs}


def _gaps(links: FindingLinks, kind: str) -> dict[str, tuple[str, ...]]:
    return {gap.reason: gap.claim_ids for gap in links.gaps if gap.kind == kind}


THREE = {"load": (FILE, 1, 10), "parse": (FILE, 20, 30), "draw": (FILE, 40, 50)}


@pytest.mark.parametrize(("facts", "kind", "evidence"), [
    ({"calls": [("load", 5, "parse")]}, "call_path", "load (src/a.cpp:1) calls parse (src/a.cpp:20)"),
    ({"flows": {"tainted read": [("load", 6), ("parse", 25)]}}, "data_flow", "tainted read at src/a.cpp:25"),
    ({"fields": {"Map::size": [("load", 3), ("parse", 28)]}}, "same_object", "both use field Map::size"),
])
def test_each_kind_of_link_joins_the_two_findings_it_connects_and_no_third(
        tmp_path: Path, facts: dict[str, Any], kind: str, evidence: str) -> None:
    links = AcceptedLinks(_Code(tmp_path, THREE, **facts).scope())(
        [_at("a", 3, confirmed=True), _at("b", 25), _at("c", 45)])
    assert _kinds(links) == {("a", "b"): [kind]}
    assert links.pairs["a", "b"][0].evidence == evidence
    assert links.counts["joined"] == 1 and links.counts["joined_by_kind"][kind] == 1


def test_a_leak_joins_the_defect_it_helps_only_in_one_executable_and_only_the_best_leak(tmp_path: Path) -> None:
    links = AcceptedLinks(_Code(tmp_path, THREE).scope())([
        _at("best_leak", 3, predicate="info_disclosure", risk=0), _at("other_leak", 5, predicate="info_disclosure"),
        _at("overflow", 25, confirmed=True, predicate="memory_corruption"),
        _at("elsewhere", 45, confirmed=True, predicate="memory_corruption", executables=SERVER),
        _at("unknown", 47, confirmed=True, predicate="use_after_free", executables=frozenset())])
    assert links.counts["further_leaks_not_joined"] == 1
    assert {pair: kinds for pair, kinds in _kinds(links).items() if "produces_needs" in kinds} == {
        ("best_leak", "overflow"): ["produces_needs"]}
    assert _gaps(links, "produces_needs") == {
        "the executables its code is linked into are unknown": ("unknown",)}


def test_two_findings_that_are_only_supported_are_not_joined(tmp_path: Path) -> None:
    scope = _Code(tmp_path, THREE, calls=[("load", 5, "parse")]).scope()
    assert not AcceptedLinks(scope)([_at("a", 3), _at("b", 25)]).pairs
    assert AcceptedLinks(scope)([_at("a", 3), _at("b", 25, confirmed=True)]).pairs


def test_a_field_that_many_functions_use_joins_nothing_and_is_named(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(finding_links._Symbols, "users", finding_links._Symbols.users.replace("LIMIT 31", "LIMIT 3"))
    monkeypatch.setattr(finding_links, "MAX_OBJECT_USERS", 2)
    links = AcceptedLinks(_Code(tmp_path, THREE, fields={
        "Entity::pos": [("load", 3), ("parse", 25), ("draw", 45)], "Map::size": [("load", 3), ("parse", 25)],
    }).scope())([_at("a", 3, confirmed=True), _at("b", 25), _at("c", 45)])
    assert _kinds(links) == {("a", "b"): ["same_object"]}
    assert links.counts["common_objects"] == 1
    assert _gaps(links, "same_object") == {
        "a field or object on its line is used by more than 2 functions and joins nothing": ("a", "b", "c")}


@pytest.mark.parametrize(("broken", "kinds"), [
    ("calls", ("call_path", "data_flow")), ("flows", ("data_flow",)), ("symbols", ("same_object",))])
def test_a_failed_lookup_is_a_gap_of_its_kind_and_the_others_still_join(
        tmp_path: Path, broken: str, kinds: tuple[str, ...]) -> None:
    facts = {"calls": [("load", 5, "parse")], "flows": {"tainted read": [("load", 6), ("parse", 25)]},
             "fields": {"Map::size": [("load", 3), ("parse", 28)]}}
    links = AcceptedLinks(_Code(tmp_path, THREE, **facts, broken=[broken]).scope())(
        [_at("a", 3, confirmed=True), _at("b", 25), _at("c", 45)])
    own = {"calls": "call_path", "flows": "data_flow", "symbols": "same_object"}[broken]
    assert _kinds(links) == {("a", "b"): [
        kind for kind in ("call_path", "data_flow", "same_object") if kind != own]}
    for kind in kinds:
        assert [claims for reason, claims in _gaps(links, kind).items() if reason.startswith("the lookup failed")] == [
            ("a", "b", "c")]


def test_a_location_that_names_no_function_is_a_gap_and_joins_nothing(tmp_path: Path) -> None:
    scope = _Code(tmp_path, THREE, calls=[("load", 5, "parse")]).scope()
    links = AcceptedLinks(scope)([
        _at("whole_file", 1, last=50, confirmed=True), _at("between", 15, confirmed=True), _at("b", 25),
        Finding("nowhere", "path_traversal", True, (0, 0), (), GAME),
        _at("workflow", 3, confirmed=True, path=".github/workflows/build.yml")])
    assert not links.pairs
    assert _gaps(links, "call_path") == {
        "its line is in no function": ("between", "whole_file"), "it names no code location": ("nowhere",)}
    assert links.counts["without_program_code"] == 1


def test_the_links_do_not_depend_on_the_order_of_the_findings(tmp_path: Path) -> None:
    scope = _Code(tmp_path, THREE, calls=[("load", 5, "parse"), ("load", 7, "draw"), ("parse", 22, "draw")],
                  fields={"Map::size": [("load", 3), ("draw", 41)]}).scope()
    findings = [_at("a", 3, confirmed=True), _at("b", 25), _at("c", 45, confirmed=True), _at("d", 6)]
    first, second = AcceptedLinks(scope)(findings), AcceptedLinks(scope)(findings[::-1])
    assert first == second and len(first.pairs) == 10     # "b" and "d" are only supported
    risk = {item.claim_id: item.risk for item in findings}
    assert list(LinkedPairs(first.pairs, (), risk)) == list(LinkedPairs(second.pairs, (), risk))


# --- call paths ----------------------------------------------------------------------------------------------


class _Answers:
    """Call paths by the names of the functions: linked, not linked or unknown."""

    def __init__(self, linked: Mapping[tuple[str, str], tuple[str, ...]], unknown: Mapping[tuple[str, str], str]) -> None:
        self.paths, self.reasons = linked, unknown

    def linked(self, asked: Mapping[Function, Collection[Function]]) -> CallAnswers:
        questions = [(caller, callee) for caller, targets in asked.items() for callee in targets if caller != callee]
        unknown: dict[Function, dict[str, int]] = {}
        for caller, callee in questions:
            if reason := self.reasons.get((caller.name, callee.name)):
                unknown.setdefault(caller, {}).setdefault(reason, 0)
                unknown[caller][reason] += 1
        return CallAnswers({(caller, callee): self.paths[caller.name, callee.name] for caller, callee in questions
                            if (caller.name, callee.name) in self.paths}, unknown)


def test_only_a_linked_call_path_joins_and_an_unknown_one_is_a_gap_of_the_caller(tmp_path: Path) -> None:
    calls = _Answers({("load", "parse"): ("load", "read", "parse")}, {("draw", "load"): "calls_incomplete"})
    links = AcceptedLinks(_Code(tmp_path, THREE).scope(), calls=calls)(
        [_at("a", 3, confirmed=True), _at("b", 25), _at("c", 45)])
    assert _kinds(links) == {("a", "b"): ["call_path"]}
    assert links.pairs["a", "b"][0].evidence == "load (src/a.cpp:1) -> read -> parse (src/a.cpp:20)"
    assert links.counts["call_answers"] == {
        "asked": 4, "linked": 1, "not_needed": 0, "not_linked": 2, "unknown": {"calls_incomplete": 1}, "programs": []}
    assert _gaps(links, "call_path") == {"calls_incomplete": ("c",)}


FUNCTIONS = {name: Function(f"{name}.cpp", 1, 9, name) for name in ("a", "b", "c", "d")}


class _Core:
    """A stand-in for ``query_pairs`` of the reachability core that answers from call paths of function names."""

    def __init__(self, paths: Mapping[tuple[str, str], Sequence[str] | str], fails_at: int = 0) -> None:
        self.paths, self.fails_at = paths, fails_at
        self.batches: list[list[tuple[str, str]]] = []

    def __call__(self, stores: Sequence[Path], pairs: list[dict[str, Any]], output: Path) -> None:
        self.batches.append([(pair["from"]["path"][0], pair["to"]["path"][0]) for pair in pairs])
        assert all(pair[end]["line"] == 9 for pair in pairs for end in ("from", "to"))
        if len(self.batches) == self.fails_at:
            raise ValueError("damaged store")
        with output.open("w", encoding="utf-8") as lines:
            for pair, names in zip(pairs, self.batches[-1], strict=True):
                found = self.paths.get(names, ())
                result = "unknown" if isinstance(found, str) else "reachable" if found else "not_reachable"
                steps = [] if isinstance(found, str) else [{"key": f"key {name}", "name": name} for name in found]
                lines.write(json.dumps({
                    "item": pair["item"], "result": result, "reasons": [found] if isinstance(found, str) else [],
                    "builds": [{"build": "game", "result": result, "path": steps or None}]}) + "\n")


class _Near:
    def __init__(self, *linked: tuple[str, str]) -> None:
        self.found = {(FUNCTIONS[one], FUNCTIONS[other]): (one, other) for one, other in linked}

    def linked(self, asked: Mapping[Function, Collection[Function]]) -> CallAnswers:
        return CallAnswers(self.found, {function: {"direct calls only": 1} for function in asked})


def _program_calls(folder: Path, core: Callable[..., object], *near: tuple[str, str]) -> CallAnswers:
    """Asks for every two of the four functions; ``hub`` is one that no path may lead through."""
    everything = frozenset(FUNCTIONS.values())
    return ProgramCalls([folder / "game.sqlite"], folder, _Near(*near), query=core,
                        hubs=lambda _store: ProgramHubs("game", "f" * 64, {"key hub", "key a", "key b"}))\
        .linked(dict.fromkeys(FUNCTIONS.values(), everything))


def _names(answers: CallAnswers) -> dict[tuple[str, str], tuple[str, ...]]:
    return {(caller.name, callee.name): names for (caller, callee), names in answers.linked.items()}


def test_the_call_store_answers_what_the_direct_calls_leave_open(tmp_path: Path) -> None:
    core = _Core({("a", "b"): ("a", "x", "b"), ("b", "a"): ("b", "y", "a"), ("a", "c"): ("a", "hub", "c"),
                  ("b", "d"): "unresolved_calls"})
    answers = _program_calls(tmp_path, core, ("d", "c"))
    # A hub may start or end a path. The other direction of a pair that calls already link is not needed.
    assert _names(answers) == {("d", "c"): ("d", "c"), ("a", "b"): ("a", "x", "b")}
    assert answers.not_needed == 2 and answers.programs == ("game " + "f" * 64,)
    assert answers.unknown == {
        FUNCTIONS["a"]: {finding_links.THROUGH_HUB: 1},
        FUNCTIONS["b"]: {"the call store cannot decide it: unresolved_calls": 1}}
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("size", [1, 4, 100])
def test_the_answers_are_the_same_however_the_questions_are_batched(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int) -> None:
    monkeypatch.setattr(finding_links, "QUESTION_BATCH", size)
    core = _Core({("b", "c"): ("b", "x", "c"), ("c", "b"): ("c", "b"), ("d", "a"): ("d", "a"), ("c", "d"): "producer_gap"})
    answers = _program_calls(tmp_path, core)
    assert _names(answers) == {("b", "c"): ("b", "x", "c"), ("d", "a"): ("d", "a")}
    assert answers.not_needed == 1 and answers.unknown == {
        FUNCTIONS["c"]: {"the call store cannot decide it: producer_gap": 1}}
    assert len(core.batches) == {1: 4, 4: 2, 100: 1}[size]
    for batch in core.batches:      # a function is swept in one batch only
        assert sum(batch[0][0] in {caller for caller, _callee in other} for other in core.batches) == 1


def test_a_store_that_fails_leaves_its_questions_unknown_and_keeps_the_other_answers(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(finding_links, "QUESTION_BATCH", 1)
    answers = _program_calls(tmp_path, _Core({("a", "b"): ("a", "b")}, fails_at=2), ("c", "d"))
    assert set(_names(answers)) == {("a", "b"), ("c", "d")}
    reason = "the whole-program call lookup failed: ValueError"
    assert answers.unknown == {FUNCTIONS["b"]: {reason: 2}, FUNCTIONS["c"]: {reason: 2}, FUNCTIONS["d"]: {reason: 2}}

    def _missing(_store: Path) -> ProgramHubs:
        raise ImportError("no reachability core")

    everything = frozenset(FUNCTIONS.values())
    answers = ProgramCalls([tmp_path / "game.sqlite"], tmp_path, _Near(("c", "d")), query=_Core({}), hubs=_missing)\
        .linked({FUNCTIONS["a"]: everything})
    assert answers.unknown == {
        FUNCTIONS["a"]: {"the whole-program call store could not be read: ImportError": 3}}


def test_a_store_path_selects_the_call_store(tmp_path: Path) -> None:
    scope = _Code(tmp_path, THREE, calls=[("load", 5, "parse")]).scope()
    findings = [_at("a", 3, confirmed=True), _at("b", 25)]
    without = AcceptedLinks(scope)(findings)
    assert _gaps(without, "call_path") == {finding_links.ONE_CALL_ONLY: ("b",)}
    given = AcceptedLinks(scope, stores=[tmp_path / "missing.sqlite"], folder=tmp_path)(findings)
    assert given.pairs == without.pairs
    # Calls link the two already, so nothing was asked of the store that cannot be read.
    assert given.counts["call_answers"]["not_needed"] == 1 and not _gaps(given, "call_path")


def test_without_every_program_no_path_is_an_open_question_and_a_found_one_still_joins(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    core = _Core({("a", "b"): ("a", "x", "b")})
    findings = [_at(name, 3, path=f"{name}.cpp", confirmed=name == "a") for name in ("a", "b", "c")]
    scope = _Code(tmp_path, {name: (f"{name}.cpp", 1, 9) for name in ("a", "b", "c")}).scope()
    lost = "reachability: no program store for the C++ database 0123456789ab of client"

    def links(missing: Sequence[str]) -> FindingLinks:
        monkeypatch.setattr(finding_links, "ProgramCalls", lambda stores, folder, near, *, every_program: ProgramCalls(
            stores, folder, near, every_program=every_program, query=core,
            hubs=lambda _store: ProgramHubs("game", "f" * 64, frozenset())))
        return AcceptedLinks(scope, stores=[tmp_path / "game.sqlite"], missing=missing, folder=tmp_path)(findings)

    complete, partial = links(()), links((lost,))
    assert _kinds(complete) == _kinds(partial) == {("a", "b"): ["call_path"]}
    assert not _gaps(complete, "call_path")
    assert _gaps(partial, "call_path") == {
        finding_links.NO_PATH_IN_REST: ("a", "c"), lost: ("a", "c")}


def test_the_reachability_core_answers_the_questions_as_expected(tmp_path: Path) -> None:
    store = pytest.importorskip("appsec_review.reachability.store", reason="the reachability core is not installed")
    functions = [(name, name, function.path, function.start, function.end, True, False)
                 for name, function in FUNCTIONS.items()]
    many = [f"target{number}" for number in range(finding_links.MAX_PASS_THROUGH + 1)]
    with store.Builder(tmp_path / "game.sqlite", build="game", producer="fixture") as builder:
        builder.add_functions([*functions, *((name, name, "other.cpp", 1, 1, True, False) for name in ("x", "hub", *many))])
        builder.add_edges([(*edge, "direct_call", "", 0, "") for edge in (
            ("a", "x"), ("x", "b"), ("c", "hub"), ("hub", "d"), *(("hub", name) for name in many))])
        builder.finish(complete=True)
    asked = dict.fromkeys(FUNCTIONS.values(), frozenset(FUNCTIONS.values()))
    answers = ProgramCalls([tmp_path / "game.sqlite"], tmp_path, _Near()).linked(asked)
    assert _names(answers) == {("a", "b"): ("a", "x", "b")}
    assert answers.unknown == {FUNCTIONS["c"]: {finding_links.THROUGH_HUB: 1}}
