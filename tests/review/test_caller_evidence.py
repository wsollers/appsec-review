"""A refuter's cited caller refutes a claim about the callee only when every caller, in any file, is bounded."""
from __future__ import annotations

from pathlib import Path
from typing import Any, NamedTuple

import pytest

from appsec_review.graph.contract import Coverage, Family, GraphFact, fact_identity
from appsec_review.graph.normalize import CoverageRow
from appsec_review.jobs.job_code_graph_index.scopes import database_card
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind as IndexRelation,
    RelationRecord, RetrievalCore, SourceLocation, write_manifest,
)
from appsec_review.retrieval.core import RetrievalGap
from appsec_review.review import evidence
from appsec_review.review.claims import normalize_claim
from appsec_review.review.evidence import resolve_handoff_target_entities, resolve_relation, satisfies
from appsec_review.review.models import EvidenceRelation, Lane, Predicate, RelationKind
from appsec_review.storage import atomic_json, file_sha256
from tests.fixtures.inference_review.builder import SNAPSHOT
from tests.handoff_fixture import write_fixture_handoff
from tests.review.test_graph_admissibility import CELL, RECEIPT, RUN_ID, SCOPE_ID, graph_payload

CALLEE_FILE = "src/store.cpp"
CALLEE = "store_bytes"
MASKED = "len & 0x3fu"


class Call(NamedTuple):
    caller: str
    path: str
    argument: str = MASKED
    callee: str = CALLEE
    count: int = 1
    linked: bool = True
    own_callee: bool = False


CITED = Call("cited", "src/a.cpp")


class Graph:
    """A target with one callee that copies into ``data[64]`` and the given calls, with its accepted index."""

    def __init__(self, tmp_path: Path, calls: tuple[Call, ...], *, status: str = "complete", gap: str | None = None,
                 covered: bool = True, card: bool = True, counts: dict[str, int] | None = None,
                 capacity: str = "struct Slot { char data[64]; };\n"):
        self.calls: list[str] = []
        self.symbols: dict[str, str] = {}
        declared: dict[tuple[str, str], str] = {}
        runs, target = tmp_path / "runs", tmp_path / "target"
        self.root = runs / RUN_ID
        text = {CALLEE_FILE: f"{capacity}void {CALLEE}(Slot *s, const char *p, unsigned long n) {{\n"
                             "  memcpy(s->data, p, n);\n}\n"}
        spans: list[tuple[str, str, int, int]] = [(CALLEE, CALLEE_FILE, text[CALLEE_FILE].index("void"), 4)]
        sites: list[tuple[Call, int, int]] = []
        for call in calls:
            body = text.get(call.path, "")
            if call.callee != CALLEE or call.own_callee:
                spans.append((call.callee, call.path, len(body), 4))
                body += f"static void {call.callee}(Slot *s, const char *p, unsigned long n);\n"
            spans.append((call.caller, call.path, len(body), 3))
            body += f"int {call.caller}(Slot *s, const char *p, unsigned long len) {{\n"
            for _ in range(call.count):
                body += f"  unsigned long m = {call.argument};\n  "
                expression = f"{call.callee}(s, p, m)"
                sites.append((call, len(body), len(body) + len(expression)))
                body += expression + ";\n"
            text[call.path] = body + "  return 0;\n}\n"
        for path, body in text.items():
            (target / path).parent.mkdir(parents=True, exist_ok=True)
            (target / path).write_text(body, encoding="utf-8")

        def location(path: str, start: int, end: int) -> SourceLocation:
            line = text[path].count("\n", 0, start) + 1
            column = start - (text[path].rfind("\n", 0, start) + 1) + 1
            return SourceLocation(SNAPSHOT, path, file_sha256(target / path), start, end, line, line, column,
                                  column + end - start, {}, "codeql-location-exact", 1.0)

        source = self._builder("source", "default", "a")
        for path, body in text.items():
            source.add_entity(EntityRecord(
                LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": path}), path, path, "",
                {"path": path}, SourceLocation(SNAPSHOT, path, file_sha256(target / path), 0, len(body), 1,
                                               body.count("\n"), 1, 1, {}, "exact", 1.0)))
        source.add_coverage("source", "complete", None)

        graph = self._builder("graph", "calls", "b")
        for name, path, start, size in spans:
            identity = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": name, "path": path})
            graph.add_entity(EntityRecord(identity, name, name, "", {"kind": "function"},
                                          location(path, start, start + size)))
            self.symbols.setdefault(name, identity.value)
            declared[name, path] = identity.value
        for call, start, end in sites:
            callee = declared.get((call.callee, call.path), self.symbols[call.callee]) if call.linked else None
            identity = fact_identity(Family.CALL_SITE, SNAPSHOT, {
                "scope_id": SCOPE_ID, "caller_symbol": self.symbols[call.caller], "path": call.path,
                "start_byte": start, "end_byte": end, "callee_name": call.callee})
            graph.add_entity(GraphFact(identity, f"{call.caller} -> {call.callee}", graph_payload(Family.CALL_SITE, {
                "caller": {"symbol": self.symbols[call.caller], "display": call.caller},
                "callee": {"symbol": callee, "display": call.callee, "candidate_count": 1,
                           "dispatch": "direct" if callee else "external_undefined"}}),
                location(call.path, start, end)).to_entity())
            graph.add_relation(RelationRecord(IndexRelation.CONTAINS, self.symbols[call.caller], identity.value,
                                              True, 1.0))
            if callee:
                graph.add_relation(RelationRecord(IndexRelation.CALLS, identity.value, callee, True, 1.0))
            self.calls.append(identity.value)
        if covered:
            graph.add_coverage(f"graph:{SCOPE_ID}:call_site", status, gap)

        cards = self._builder("graph", "database", "c")
        if card:
            scope = {"scope_id": SCOPE_ID, "language": "c/c++", "build_unit_id": "unit", "root": ".",
                     "export_status": "SUCCEEDED"}
            cards.add_entity(database_card(scope, snapshot=SNAPSHOT, coverage=[
                CoverageRow(SCOPE_ID, Family.CALL_SITE, Coverage(status), (gap,) if gap else (), len(sites),
                            counts or {})]))
        cards.add_coverage(f"graph:{SCOPE_ID}:database", "complete", None)

        manifest = self.root / "data/indices/manifests/callers.json"
        write_manifest(manifest, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=[
            self._identity(source, "source", "default", "a", {"job": "job_source_indexing"}),
            self._identity(graph, "graph", "calls", "b", {"job": "job_code_graph_index", "family": "call_site",
                                                          "scope_id": SCOPE_ID}),
            self._identity(cards, "graph", "database", "c", {"job": "job_code_graph_index", "scope_id": SCOPE_ID}),
        ])
        artifact = {"path": manifest.relative_to(self.root).as_posix(), "sha256": file_sha256(manifest),
                    "size_bytes": manifest.stat().st_size}
        handoff = self.root / "data/jobs/fixture/attempts/attempt_0001/handoff.json"
        handoff.parent.mkdir(parents=True)
        write_fixture_handoff(self.root, handoff, {
            "source_fingerprint": SNAPSHOT, "status": "ACCEPTED", "job_id": "fixture", "attempt_id": "attempt_0001",
            "artifacts": [artifact], "outputs": {}})
        atomic_json(self.root / "data/indices/accepted.json", {
            "schema": "appsec-review/accepted-index-set/1", "run_id": RUN_ID,
            "handoff_path": handoff.relative_to(self.root).as_posix(), "handoff_sha256": file_sha256(handoff),
            "manifest_path": artifact["path"], "manifest_sha256": artifact["sha256"]})
        self.core = RetrievalCore(runs, RUN_ID)

    def _path(self, name: str, shard: str) -> Path:
        return self.root / f"data/indices/{name}/{shard}.sqlite"

    def _builder(self, name: str, shard: str, fill: str) -> IndexBuilder:
        return IndexBuilder(self._path(name, shard), name=name, fingerprint=fill * 64, target_snapshot=SNAPSHOT,
                            shard_id=shard)

    def _identity(self, builder: IndexBuilder, name: str, shard: str, fill: str,
                  producer: dict[str, Any]) -> IndexIdentity:
        return IndexIdentity(name, "appsec-review/retrieval-index/2", builder.build(), fill * 64,
                             self._path(name, shard).relative_to(self.root).as_posix(), producer, (), shard)

    def past_the_first_page(self, call: str) -> bool:
        page = self.core.find(kind="call_site", path="src/a.cpp", indexes=("graph",), limit=100)
        return bool(page["pagination"]["next_cursor"]) and call not in {row["identity"] for row in page["results"]}

    def refuted_by(self, cited: str) -> bool:
        claim = normalize_claim(
            lane=Lane.LEAD, package_id="pkg", affected_entities=[self.symbols[CALLEE]], weakness_cwe="CWE-787",
            security_predicate="memory_corruption", preconditions=[], statement="the copy has no bound",
            accepted_cwe_ids={"CWE-787"}).claim
        relation = resolve_relation(
            self.core, claim_id=claim.claim_id, predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            kind=RelationKind.CONTRADICTS, entity_id=cited, producing_cell_id=CELL, retrieval_receipt_sha256=RECEIPT,
            role="independent_verifier", claim=claim, cell_disposition="contradicted")
        assert isinstance(relation, EvidenceRelation)
        return satisfies(relation)


def test_bounded_callers_in_every_file_refute_the_claim(tmp_path: Path) -> None:
    graph = Graph(tmp_path, (CITED, Call("other", "src/b.cpp"), Call("many", "src/c.cpp", count=120)))
    assert graph.refuted_by(graph.calls[0])
    assert graph.refuted_by(graph.symbols["cited"])


@pytest.mark.parametrize("unbounded", [
    pytest.param((Call("other", "src/b.cpp", "len"),), id="another-file"),
    pytest.param((Call("other", "src/b.cpp", linked=False),), id="caller-of-unlinked-declaration"),
    pytest.param((Call("other", "src/b.cpp", "len", own_callee=True),), id="caller-of-a-namesake"),
    pytest.param((Call("other", "src/b.cpp", "len & 0xffu"),), id="mask-over-callee-capacity"),
])
def test_one_caller_not_shown_bounded_keeps_the_claim(tmp_path: Path, unbounded: tuple[Call, ...]) -> None:
    graph = Graph(tmp_path, (CITED, *unbounded))
    assert not graph.refuted_by(graph.calls[0])
    assert not graph.refuted_by(graph.symbols["cited"])


def test_an_unbounded_caller_past_row_64_keeps_the_claim(tmp_path: Path) -> None:
    graph = Graph(tmp_path, (CITED, Call("many", "src/a.cpp", count=200), Call("last", "src/a.cpp", "len")))
    assert graph.past_the_first_page(graph.calls[-1])
    assert not graph.refuted_by(graph.calls[0])


@pytest.mark.parametrize("incomplete", [
    {"status": "partial", "gap": "truncated_neighbors: function f: 9 call sites beyond "
                                 "max_neighbors_per_function=64; 9 calls are left out entirely"},
    {"status": "partial", "gap": "unresolved_indirect: 1 call sites have no resolved target"},
    {"covered": False},
    {"card": False},
    {"counts": {"excluded_third_party": 3}},
], ids=["calls-left-out", "unresolved-pointer-call", "no-coverage-row", "no-database-card", "excluded-calls"])
def test_an_incomplete_call_graph_keeps_the_claim(tmp_path: Path, incomplete: dict[str, Any]) -> None:
    graph = Graph(tmp_path, (CITED, Call("other", "src/b.cpp")), **incomplete)
    assert not graph.refuted_by(graph.calls[0])


def test_an_unknown_destination_size_keeps_the_claim(tmp_path: Path) -> None:
    graph = Graph(tmp_path, (CITED,), capacity="struct Slot;\n")
    assert not graph.refuted_by(graph.calls[0])


@pytest.mark.parametrize("operation", ["find", "coverage", "query_code_graph", "search"])
@pytest.mark.parametrize("failure", ["raises", "cut-off"])
def test_a_failed_lookup_keeps_the_claim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str,
                                         failure: str) -> None:
    graph = Graph(tmp_path, (CITED, Call("other", "src/b.cpp")))
    original = getattr(graph.core, operation)

    def broken(**parameters: Any) -> dict[str, Any]:
        if operation == "find" and ("identity" in parameters or parameters.get("indexes") != ("graph",)):
            return original(**parameters)
        if failure == "raises":
            raise RetrievalGap("retrieval execution-time budget exceeded")
        return {"status": "ok", "results": [], "truncated": True, "pagination": {"next_cursor": None}} \
            if operation != "query_code_graph" else {**original(**parameters), "status": "incomplete"}

    monkeypatch.setattr(graph.core, operation, broken)
    assert not graph.refuted_by(graph.calls[0])


def test_more_callers_than_the_page_bound_keep_the_claim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    graph = Graph(tmp_path, (CITED, Call("many", "src/b.cpp", count=120)))
    assert graph.refuted_by(graph.calls[0])
    monkeypatch.setattr(evidence, "_MAX_LOOKUP_PAGES", 1)
    assert not graph.refuted_by(graph.calls[0])


def test_the_cited_functions_own_call_is_found_past_row_64(tmp_path: Path) -> None:
    graph = Graph(tmp_path, (Call("busy", "src/a.cpp", callee="log_line", count=170), CITED))
    assert graph.past_the_first_page(graph.calls[-1])
    assert graph.refuted_by(graph.symbols["cited"])


def test_a_handoff_target_is_found_past_row_64(tmp_path: Path) -> None:
    graph = Graph(tmp_path, (Call("busy", "src/a.cpp", callee="log_line", count=170), CITED))
    assert graph.past_the_first_page(graph.calls[-1])
    identities, _ = resolve_handoff_target_entities(graph.core, evidence_set=(graph.symbols["cited"],))
    assert graph.symbols[CALLEE] in identities
