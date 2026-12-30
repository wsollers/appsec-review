"""The real evidence view (T-107): bounded reads over real accepted shards and handoffs.

Every test builds its own run under ``tmp_path`` with real SQLite shards (``IndexBuilder``), real
manifests, the producers' real dataset declarations and hash-bound fixture handoffs. Reads run
inside the real ``runtime.inputs.input_read_scope`` over a hand-built context carrying the pins and
a typed contract, so pin resolution, shard ownership, handoff binding and byte checks are the
production code. Claim-time admission (``JobRunner.begin_attempt`` / ``admit_inputs``) is not
exercised here; that belongs to the job's own tests.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
import zipfile
from typing import Any, Iterator, Mapping, Sequence

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_threat_model_generation.observations import verify_upstream_relations
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    SourceLocation, write_manifest,
)
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.threat_model.contract import (
    JOB_ID, Basis, EvidenceRef, FactKind, InputState, Limits, Publication, SourceSpan, cite, cite_artifact, element_id,
)
from appsec_review.threat_model.index_view import (
    BASE_DECLARED_INPUTS,
    DECLARATION_INPUTS,
    DECLARED_INPUTS,
    OWASP_SHARD_SCHEMA,
    OWASP_STANDALONE_INPUTS,
    IndexEvidenceView,
    UpstreamIntegrityError,
    _infer_legacy_shard_owner,
)
from appsec_review.threat_model.lanes.interactions import interactions
from appsec_review.threat_model.lanes.structure import structure
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.view import CallArgument, Page
from tests.handoff_fixture import write_fixture_handoff

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = "target-sha256:" + "7" * 64
FILE_SHA = "f" * 64
CATALOG, INDEXING, BUILD = "job_target_catalog", "job_artifact_indexing", "job_language_build"
GRAPH = ("job_code_graph_index", "code_graph_facts")
SYNTAX = ("job_tree_sitter_ast", "tree_sitter_ast")
UNIT = "native-cmake-0001"


@pytest.fixture(autouse=True)
def _no_disk_flush(monkeypatch: pytest.MonkeyPatch) -> None:
    """The disk flush is the one faked boundary: building the fixture shards flushes many times,
    which dominates these tests on a busy host and is no part of what they assert."""
    monkeypatch.setattr(os, "fsync", lambda descriptor: None)


def _shard_owner_kind(producer: str, index: str, shard_id: str) -> str:
    if producer == "job_artifact_indexing" and index == "artifacts" and "relation" in shard_id:
        return "artifact_relationships"
    return _infer_legacy_shard_owner(producer, index, shard_id)


def entity(kind: EntityKind, key: str, payload: Mapping[str, Any] | None = None, *, name: str | None = None,
           text: str = "", line: int | None = None, path: str = "src/net.c") -> EntityRecord:
    location = None if line is None else SourceLocation(
        SNAPSHOT, path, FILE_SHA, 10 * line, 10 * line + 5, line, line, 1, 6, {}, "fixture", 1.0)
    return EntityRecord(LogicalIdentity.derive(kind, SNAPSHOT, {"fixture": key}), key, name or key, text,
                        payload or {}, location)


def call(key: str, written: str, line: int, *, category: str = "call_expression") -> EntityRecord:
    """A tree-sitter node as ``job_tree_sitter_ast`` publishes it (normalize.py:120-133)."""
    return entity(EntityKind.AST_NODE, key, {
        "schema": "appsec-review/tree-sitter-normalizer/1", "grammar_native_type": "call_expression",
        "language": "c", "syntax_only": True, "build_unit_id": UNIT,
        "syntax": {"category": category, "written_name": written, "enclosing_definition": "asr:ast_node:" + "1" * 64,
                   "syntactic_qualifiers": ["serve"], "resolution": "unresolved"}},
        name="call_expression", text=f"call_expression {written}", line=line)


def written_call(key: str, written: str, line: int, *arguments: str) -> tuple[list[EntityRecord], list[RelationRecord]]:
    """A call with its argument list as normalize.py publishes it; ``&A::b`` and ``f()`` keep their own shape."""
    node = call(key, written, line)
    records, relations = [node], []

    def child(parent: EntityRecord, name: str, kind: str, position: int, field: str | None = None, *,
              named: bool = True, callee: str | None = None) -> EntityRecord:
        payload: dict[str, Any] = {"grammar_native_type": kind, "field": field, "named": named, "language": "c"}
        if callee is not None:
            payload["syntax"] = {"category": "call_expression", "written_name": callee}
        made = entity(EntityKind.AST_NODE, f"{key}/{name}", payload, name=kind, line=line)
        records.append(made)
        relations.append(RelationRecord(RelationKind.CONTAINS, parent.identity.value, made.identity.value, True, 1.0,
                                        payload={"field": field, "child_index": position, "syntax_relation": True}))
        return made

    child(node, "function", "identifier", 0, "function")
    listed = child(node, "arguments", "argument_list", 1, "arguments")
    child(listed, "open", "(", 0, named=False)
    for index, text in enumerate(arguments):
        if text.startswith("&") and "::" in text:
            pointer = child(listed, f"a{index}", "pointer_expression", 2 * index + 1)
            child(pointer, f"a{index}/scope", "qualified_identifier", 1, "argument")
        elif text.endswith(")"):
            child(listed, f"a{index}", "call_expression", 2 * index + 1, callee=text.partition("(")[0])
        elif text.startswith("//"):
            child(listed, f"a{index}", "comment", 2 * index + 1)
        else:
            child(listed, f"a{index}", "identifier", 2 * index + 1)
        child(listed, f"c{index}", ",", 2 * index + 2, named=False)
    return records, relations


class Run:
    """One tiny accepted run: real shards, one manifest and one fixture handoff per producer."""

    def __init__(self, tmp_path: Path, name: str = "run") -> None:
        self.root = tmp_path / name
        self.root.mkdir()
        self.units = 0
        self.pins: dict[str, str] = {}
        self.handoffs: dict[str, dict[str, Any]] = {}

    def shard(self, producer: str, index: str, shard_id: str, entities: Sequence[EntityRecord] = (),
              relations: Sequence[RelationRecord] = ()) -> IndexIdentity:
        fingerprint = hashlib.sha256(f"{producer}/{index}/{shard_id}".encode()).hexdigest()
        path = self.root / "data" / "indices" / index / f"{producer}-{shard_id}.sqlite"
        builder = IndexBuilder(path, name=index, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for item in entities:
            builder.add_entity(item)
        for relation in relations:
            builder.add_relation(relation)
        builder.add_coverage("fixture", "complete")
        sha = builder.build()
        path.chmod(0o644)
        self.units += 1
        owner_kind = _shard_owner_kind(producer, index, shard_id)
        unit = f"{owner_kind}.shard{self.units}"
        return IndexIdentity(index, "appsec-review/retrieval-index/2", sha, fingerprint,
                             path.relative_to(self.root).as_posix(), {"job": producer, "unit": unit}, (), shard_id)

    def _write_claim_if_needed(self, attempt: Path, producer: str, shards: Sequence[IndexIdentity]) -> None:
        if producer == "job_artifact_indexing" and shards:
            decls = [
                {"output_kind": "artifact_relationships", "index_name": "artifacts", "shard_glob": "relations-*"},
                {"output_kind": "archive_members", "index_name": "artifacts", "shard_glob": "archive-*"},
                {"output_kind": "artifact_catalog", "index_name": "artifacts", "shard_glob": "catalog-*"},
            ]
            atomic_json(attempt / "claim.json", {"dataset_contract": decls})

    def accept(self, producer: str, shards: Sequence[IndexIdentity], *, gaps: Sequence[str] = ()) -> str:
        manifest = self.root / "data" / "indices" / "manifests" / f"{producer}.json"
        write_manifest(manifest, run_id=self.root.name, target_snapshot=SNAPSHOT,
                       target_root=self.root.parent / "target", indexes=shards)
        attempt = self.root / "data" / "jobs" / producer / "attempts" / "attempt_0001"
        self._write_claim_if_needed(attempt, producer, shards)
        outputs: dict[str, dict[str, Any]] = {
            item.producer["unit"]: {"index_identity": asdict(item), "index_manifest": artifact_ref(self.root, manifest)}
            for item in shards}
        if gaps:
            outputs[shards[0].producer["unit"]].update(gaps=list(gaps), terminal_status="COMPLETED_WITH_GAPS")
        handoff_doc: dict[str, Any] = {
            "run_id": self.root.name,
            "job_id": producer,
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "completed_with_gaps" if gaps else "succeeded",
            "coverage": {
                "disposition": "partial" if gaps else "complete",
                "gap_count": len(gaps),
            },
            "source_fingerprint": SNAPSHOT,
            "outputs": outputs,
            "artifacts": [artifact_ref(self.root, self.root / item.relative_path) for item in shards],
        }
        handoff = attempt / "handoff.json"
        atomic_json(handoff, handoff_doc)
        digest = file_sha256(handoff)
        atomic_json(self.root / "data" / "jobs" / producer / "latest.json", {
            "handoff_path": handoff.relative_to(self.root).as_posix(), "handoff_sha256": digest})
        self.pins[producer] = digest
        self.handoffs[producer] = handoff_doc
        return digest

    def accept_catalog(self, **entities: Sequence[EntityRecord]) -> str:
        """The catalog's five required datasets."""
        return self.accept(CATALOG, [self.shard(CATALOG, index, "default", entities.get(index, ()))
                                     for index in ("analysis", "build", "components", "documents", "source")])

    def accept_artifacts(self, producer: str, paths: Sequence[Path], *, unit: str = "publication.publish",
                         shards: Sequence[IndexIdentity] = (), gaps: Sequence[str] = ()) -> str:
        """Accept a producer handoff carrying bound JSON artifacts (with optional retrieval shards)."""
        attempt = self.root / "data" / "jobs" / producer / "attempts" / "attempt_0001"
        self._write_claim_if_needed(attempt, producer, shards)
        outputs: dict[str, dict[str, Any]] = {}
        if shards:
            manifest = self.root / "data" / "indices" / "manifests" / f"{producer}.json"
            write_manifest(manifest, run_id=self.root.name, target_snapshot=SNAPSHOT,
                           target_root=self.root.parent / "target", indexes=shards)
            for item in shards:
                outputs[item.producer["unit"]] = {
                    "index_identity": asdict(item), "index_manifest": artifact_ref(self.root, manifest)}
        if not outputs:
            outputs[unit] = {"terminal_status": "SUCCEEDED"}
        if gaps:
            first_unit = next(iter(outputs))
            outputs[first_unit].update(gaps=list(gaps), terminal_status="COMPLETED_WITH_GAPS")
        bound_refs = [artifact_ref(self.root, self.root / item.relative_path) for item in shards]
        bound_refs.extend(artifact_ref(self.root, item) for item in paths)
        handoff_doc: dict[str, Any] = {
            "run_id": self.root.name,
            "job_id": producer,
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "completed_with_gaps" if gaps else "succeeded",
            "coverage": {
                "disposition": "partial" if gaps else "complete",
                "gap_count": len(gaps),
            },
            "source_fingerprint": SNAPSHOT,
            "outputs": outputs,
            "artifacts": bound_refs,
        }
        handoff = attempt / "handoff.json"
        atomic_json(handoff, handoff_doc)
        digest = file_sha256(handoff)
        atomic_json(self.root / "data" / "jobs" / producer / "latest.json", {
            "handoff_path": handoff.relative_to(self.root).as_posix(), "handoff_sha256": digest})
        self.pins[producer] = digest
        self.handoffs[producer] = handoff_doc
        return digest

    def view(self) -> IndexEvidenceView:
        return IndexEvidenceView(self.root, self.pins)


class _ReadLedger:
    def __init__(self, run: Run) -> None:
        self._run = run
        self._opened_paths: list[str] = []

    def record_open(self, rel_path: str) -> None:
        self._opened_paths.append(rel_path)

    def document(self) -> dict[str, Any]:
        rows: list[dict[str, Any]] = []
        opened = set(self._opened_paths)
        for producer, handoff in self._run.handoffs.items():
            for art in handoff.get("artifacts", ()):
                rel = str(art.get("path", ""))
                sha = str(art.get("sha256", ""))
                if opened and rel not in opened:
                    continue
                kind = ""
                parts = rel.split("/")
                if len(parts) >= 6 and parts[0] == "jobs" and parts[4] == "out":
                    kind = parts[5]
                elif rel.startswith("data/indices/") and len(parts) >= 4:
                    idx_name = parts[2]
                    stem = Path(rel).stem
                    sid = stem.removeprefix(f"{producer}-")
                    kind = _shard_owner_kind(producer, idx_name, sid)
                elif "/owasp/" in rel:
                    kind = "owasp_workbench"
                elif "/owasp-control-gaps/" in rel:
                    kind = "owasp_control_gaps"
                elif rel.endswith(".spdx.json"):
                    kind = "native_spdx"
                rows.append({"producer": producer, "output_kind": kind, "path": rel, "sha256": sha})
        return {"reads": rows}


@contextmanager
def admitted(run: Run, monkeypatch: pytest.MonkeyPatch | None = None) -> Iterator[Any]:
    """Yields an observation ledger over files opened by ``IndexEvidenceView`` during the block."""
    from appsec_review.indexing import store as idx_store
    from appsec_review.threat_model import index_view as tm_iv

    ledger = _ReadLedger(run)
    orig_open_shard = tm_iv.open_shard
    orig_read_json = tm_iv.IndexEvidenceView._read_artifact_json

    def traced_open_shard(run_root: Path, shard: Mapping[str, Any]):
        ledger.record_open(str(shard.get("relative_path", "")))
        return orig_open_shard(run_root, shard)

    def traced_read_json(self, found, producer: str, output_kind: str, ref: Mapping[str, Any]):
        ledger.record_open(str(ref.get("path", "")))
        return orig_read_json(self, found, producer, output_kind, ref)

    tm_iv.open_shard = traced_open_shard
    tm_iv.IndexEvidenceView._read_artifact_json = traced_read_json
    try:
        yield ledger
    finally:
        tm_iv.open_shard = orig_open_shard
        tm_iv.IndexEvidenceView._read_artifact_json = orig_read_json


def _graph_run(tmp_path: Path, count: int = 2, name: str = "run") -> tuple[Run, list[IndexIdentity]]:
    run = Run(tmp_path, name)
    facts = [entity(EntityKind.ENTRY_POINT, f"entry-{index}", {"family": "entry_point", "exact": True,
                                                              "result": {"source_class": "remote", "score": 0.5}},
                    name=f"entry {index}", line=10 + index) for index in range(count)]
    shards = [run.shard(GRAPH[0], "graph", "graph-s1", facts[::2]), run.shard(GRAPH[0], "graph", "graph-s2", facts[1::2])]
    run.accept(GRAPH[0], shards)
    return run, shards


def _reference(entity_id: str, kind: str, publication: Publication, locator: str | None = None, *,
               ref_kind: str = "index_entity") -> EvidenceRef:
    return EvidenceRef(element_id("ev", [entity_id, publication.sha256, locator]), ref_kind, entity_id, kind,
                       publication, locator, None, Basis.DECLARED, "test.rule")


def test_entities_of_a_declared_output_come_back_in_id_order_with_publication_and_span(tmp_path: Path) -> None:
    run, shards = _graph_run(tmp_path, 4)
    with admitted(run) as reads:
        view = run.view()
        status = view.input_status(*GRAPH)
        page = view.entities(*GRAPH, "entry_point", limit=10)
    assert (status.state, status.handoff_sha256, status.coverage_disposition, status.upstream_gap_count) == (
        InputState.READ, run.pins[GRAPH[0]], "complete", 0)
    assert not page.truncated and len(page.records) == 4
    assert [item.entity_id for item in page.records] == sorted(item.entity_id for item in page.records)
    by_shard = {item.sha256: item for item in shards}
    for record in page.records:
        shard = by_shard[record.publication.sha256]
        assert record.publication == Publication(GRAPH[0], GRAPH[1], "graph", shard.shard_id, shard.sha256)
        assert record.entity_id.startswith("asr:entry_point:") and record.entity_kind == "entry_point"
        assert record.payload["result"] == {"source_class": "remote", "score": 0.5}
        assert record.content_sha256 is None
        line = 10 + int(record.name.split()[-1])
        assert record.span == SourceSpan("src/net.c", FILE_SHA, line, line, 10 * line, 10 * line + 5)
        assert record.span.locator == f"src/net.c:{line}-{line}#b{10 * line}-{10 * line + 5}@{FILE_SHA}"
    observed = {(item["output_kind"], item.get("sha256")) for item in reads.document()["reads"]}
    assert {(GRAPH[1], item.sha256) for item in shards} <= observed


def test_relations_are_returned_as_records_with_source_and_target_ids(tmp_path: Path) -> None:
    run = Run(tmp_path)
    library = entity(EntityKind.LIBRARY, "libnet", {"workspace_path": "build/libnet.a", "build_unit_id": UNIT})
    program = entity(EntityKind.EXECUTABLE, "server", {"workspace_path": "build/server", "build_unit_id": UNIT})
    link = RelationRecord(RelationKind.LINKS_INTO, library.identity.value, program.identity.value, True, 1.0, None,
                          {"build_unit_id": UNIT, "observation_count": 1, "source_id": "payload must not win"})
    catalog = run.shard(INDEXING, "artifacts", f"catalog-{UNIT}-native", [library, program])
    relations = run.shard(INDEXING, "artifacts", f"relations-{UNIT}", relations=[link])
    run.accept(INDEXING, [catalog, relations])
    with admitted(run):
        view = run.view()
        page = view.entities(INDEXING, "artifact_relationships", "LINKS_INTO", limit=10)
        elsewhere = view.entities(INDEXING, "artifact_catalog", "LINKS_INTO", limit=10)
        libraries = view.entities(INDEXING, "artifact_catalog", "library", limit=10)
    assert elsewhere == Page() and [item.entity_id for item in libraries.records] == [library.identity.value]
    (record,) = page.records
    assert record.entity_kind == "LINKS_INTO" and record.entity_id == link.relation_id
    assert record.name == f"{library.identity.value} -> {program.identity.value}"
    assert dict(record.payload) == {"source_id": library.identity.value, "target_id": program.identity.value,
                                    "build_unit_id": UNIT, "observation_count": 1}
    assert record.span is None
    assert record.publication == Publication(INDEXING, "artifact_relationships", "artifacts", f"relations-{UNIT}",
                                             relations.sha256)


def test_limit_truncates_and_reports_it(tmp_path: Path) -> None:
    run, _shards = _graph_run(tmp_path, 5)
    with admitted(run):
        view = run.view()
        everything = view.entities(*GRAPH, "entry_point", limit=5)
        bounded = view.entities(*GRAPH, "entry_point", limit=3)
        with pytest.raises(ValueError, match="positive integer"):
            view.entities(*GRAPH, "entry_point", limit=0)
    assert not everything.truncated and len(everything.records) == 5
    assert bounded.truncated and bounded.records == everything.records[:3]


def test_search_calls_matches_the_written_name_exactly(tmp_path: Path) -> None:
    run = Run(tmp_path)
    longer, exact = call("a", "recv_all", 3), call("b", "recv", 7)
    nodes = [longer, exact, call("c", "recv", 9, category="reference"), call("d", "os.system", 11)]
    run.accept(SYNTAX[0], [run.shard(SYNTAX[0], "analysis", "ts-c", nodes)])
    hostile = ("recv' OR '1'='1", '"; DROP TABLE entities; --', 're"cv', "recv*", "%", "*", "\x00recv", "NEAR(recv",
               "recv AND all", "")
    with admitted(run):
        view = run.view()
        found = view.search_calls("recv", limit=10)
        prefix = view.search_calls("recv_all", limit=10)
        dotted = view.search_calls("os.system", limit=10)
        unmatched = [view.search_calls(name, limit=10) for name in hostile]
        assert view.entities(*SYNTAX, "ast_node", limit=10).records[0].entity_kind == "ast_node"
    assert [item.entity_id for item in found.records] == [exact.identity.value] and not found.truncated
    assert found.records[0].payload["syntax"]["written_name"] == "recv" and found.records[0].span.start_line == 7
    assert [item.entity_id for item in prefix.records] == [longer.identity.value]
    assert [item.payload["syntax"]["written_name"] for item in dotted.records] == ["os.system"]
    assert unmatched == [Page()] * len(hostile)


def test_search_calls_is_bounded_in_id_order(tmp_path: Path) -> None:
    run = Run(tmp_path)
    nodes = [call(f"n{index}", "recv", index + 1) for index in range(4)]
    run.accept(SYNTAX[0], [run.shard(SYNTAX[0], "analysis", "ts-c", nodes[:2]),
                           run.shard(SYNTAX[0], "analysis", "ts-cpp", nodes[2:])])
    with admitted(run):
        page = run.view().search_calls("recv", limit=3)
    assert page.truncated
    assert [item.entity_id for item in page.records] == sorted(item.identity.value for item in nodes)[:3]


def test_absent_producer_is_absent_and_empty_output_is_empty(tmp_path: Path) -> None:
    run = Run(tmp_path)
    binary = entity(EntityKind.EXECUTABLE, "server", {"workspace_path": "build/server", "build_unit_id": UNIT})
    run.accept(INDEXING, [run.shard(INDEXING, "artifacts", f"catalog-{UNIT}-native", [binary])])
    with admitted(run):
        pinned, scoped = run.view(), IndexEvidenceView(run.root)
        for view in (pinned, scoped):
            assert view.input_status(INDEXING, "artifact_catalog").state is InputState.READ
            empty = view.input_status(INDEXING, "artifact_relationships")
            assert (empty.state, empty.handoff_sha256) == (InputState.EMPTY, run.pins[INDEXING])
            absent = view.input_status(BUILD, "build_actions")
            assert (absent.state, absent.handoff_sha256, absent.coverage_disposition) == (InputState.ABSENT, None, None)
            assert view.entities(INDEXING, "artifact_relationships", "LINKS_INTO", limit=5) == Page()
            assert view.entities(BUILD, "build_actions", "executable", limit=5) == Page()
            assert view.search_calls("recv", limit=5) == Page()
            with pytest.raises(ValueError, match="undeclared threat-model input"):
                view.input_status(INDEXING, "archive_members")
    # Outside a runtime scope the verified pointer answers, and an unpinned producer stays absent.
    assert IndexEvidenceView(run.root).input_status(INDEXING, "artifact_catalog").state is InputState.READ
    assert IndexEvidenceView(run.root, {}).input_status(INDEXING, "artifact_catalog").state is InputState.ABSENT
    with pytest.raises(UpstreamIntegrityError, match="not the one this attempt admitted"):
        IndexEvidenceView(run.root, {INDEXING: "0" * 64}).input_status(INDEXING, "artifact_catalog")


def test_producer_disabled_in_the_frozen_configuration_is_disabled(tmp_path: Path) -> None:
    run = Run(tmp_path)
    atomic_json(run.root / "data" / "configuration" / "resolved.json", {"jobs": {
        BUILD: {"settings": {"enabled": False}}, SYNTAX[0]: {"settings": {"enabled": True}}, GRAPH[0]: {}}})
    view = IndexEvidenceView(run.root)
    assert view.input_status(BUILD, "build_actions").state is InputState.DISABLED
    assert view.input_status(*SYNTAX).state is InputState.ABSENT
    assert view.input_status(*GRAPH).state is InputState.ABSENT
    assert IndexEvidenceView(Run(tmp_path, "unconfigured").root).input_status(BUILD, "build_actions").state \
        is InputState.ABSENT


def test_partial_upstream_reports_its_gap_count_and_coverage(tmp_path: Path) -> None:
    run = Run(tmp_path)
    run.accept(SYNTAX[0], [run.shard(SYNTAX[0], "analysis", "ts-c", [call("a", "recv", 3)])],
               gaps=["tree_sitter_ast: one scope was not parsed"])
    coverage = run.handoffs[SYNTAX[0]]["coverage"]
    assert coverage["disposition"] == "partial" and coverage["gap_count"] >= 1
    with admitted(run):
        view = run.view()
        status = view.input_status(*SYNTAX)
        page = view.search_calls("recv", limit=5)
    assert (status.state, status.handoff_sha256, status.coverage_disposition, status.upstream_gap_count) == (
        InputState.PARTIAL, run.pins[SYNTAX[0]], "partial", coverage["gap_count"])
    assert len(page.records) == 1


def test_shard_of_another_output_kind_of_the_same_producer_is_not_returned(tmp_path: Path) -> None:
    run = Run(tmp_path)
    wanted, other = call("a", "recv", 3), call("b", "recv", 5)
    ast = run.shard(SYNTAX[0], "analysis", "ts-c", [wanted])
    coverage = run.shard(SYNTAX[0], "analysis", "tree-sitter-coverage-attempt_0001", [other])
    run.accept(SYNTAX[0], [ast, coverage])
    run.accept_catalog(analysis=[call("c", "recv", 7)])  # another producer's shard of the same index
    with admitted(run) as reads:
        view = run.view()
        listed = view.entities(*SYNTAX, "ast_node", limit=10)
        searched = view.search_calls("recv", limit=10)
        assert view.entities(CATALOG, "source_files", "ast_node", limit=10) == Page()
    for page in (listed, searched):
        assert [(item.entity_id, item.publication.shard_id) for item in page.records] == [(wanted.identity.value, "ts-c")]
    opened = {item["sha256"] for item in reads.document()["reads"] if "path" in item}
    assert ast.sha256 in opened and coverage.sha256 not in opened


def test_call_arguments_are_read_from_the_syntax_tree_of_the_calls_own_shard(tmp_path: Path) -> None:
    run = Run(tmp_path)
    calls = [written_call("socket", "connect", 1, "fd", "// peer", "address", "sizeof(address)"),
             written_call("hookup", "connect", 2, "button", "&Button::clicked", "SLOT(close())"),
             written_call("empty", "accept", 3)]
    bare = call("bare", "accept", 4)
    run.accept(SYNTAX[0], [
        run.shard(SYNTAX[0], "analysis", "ts-c", [item for records, _ in calls for item in records] + [bare],
                  [item for _, relations in calls for item in relations]),
        run.shard(SYNTAX[0], "analysis", "ts-other", [call("other", "connect", 9)])])
    with admitted(run):
        view = run.view()
        found = view.call_arguments(view.search_calls("connect", limit=9).records
                                    + view.search_calls("accept", limit=9).records)
        result = interactions(view, load_reference(ROOT), Limits())
    identity = {key: calls[index][0][0].identity.value for index, key in enumerate(("socket", "hookup", "empty"))}
    assert found == {
        identity["socket"]: (CallArgument("identifier"), CallArgument("identifier"),
                             CallArgument("call_expression", "sizeof")),
        identity["hookup"]: (CallArgument("identifier"), CallArgument("pointer_expression", None, True),
                             CallArgument("call_expression", "SLOT")),
        identity["empty"]: (),
    }, "a call without a recorded argument list is left out, not reported as having none"
    (fact,) = result.facts
    assert fact.evidence[0].entity_id == identity["socket"]
    assert any(gap["scope_id"] == "syntax.socket_call" and gap["reason"].startswith("4 calls") for gap in result.gaps)


def test_changed_shard_bytes_are_refused(tmp_path: Path) -> None:
    run, shards = _graph_run(tmp_path, 2)
    with pytest.raises(UpstreamIntegrityError, match="bytes changed after acceptance"):
        with admitted(run):
            view = run.view()
            assert len(view.entities(*GRAPH, "entry_point", limit=5).records) == 2
            (run.root / shards[0].relative_path).write_bytes(b"changed")
            view.entities(*GRAPH, "entry_point", limit=5)
    with pytest.raises(ValueError):  # a fresh view fails while verifying the handoff or its manifest
        run.view().entities(*GRAPH, "entry_point", limit=5)


def test_resolves_accepts_a_cited_record_and_rejects_a_changed_or_foreign_one(tmp_path: Path) -> None:
    run, shards = _graph_run(tmp_path, 2)
    foreign, _ = _graph_run(tmp_path, 4, "other")  # same ids, other shard bytes
    library = entity(EntityKind.LIBRARY, "libnet", {"workspace_path": "build/libnet.a", "build_unit_id": UNIT})
    program = entity(EntityKind.EXECUTABLE, "server", {"workspace_path": "build/server", "build_unit_id": UNIT})
    link = RelationRecord(RelationKind.LINKS_INTO, library.identity.value, program.identity.value, True, 1.0)
    run.accept(INDEXING, [run.shard(INDEXING, "artifacts", f"catalog-{UNIT}-native", [library, program]),
                          run.shard(INDEXING, "artifacts", f"relations-{UNIT}", relations=[link])])
    with admitted(foreign):
        elsewhere = foreign.view().entities(*GRAPH, "entry_point", limit=5).records[0]
    with admitted(run):
        view = run.view()
        record = view.entities(*GRAPH, "entry_point", limit=5).records[0]
        (relation,) = view.entities(INDEXING, "artifact_relationships", "LINKS_INTO", limit=5).records
        (artifact,) = view.entities(INDEXING, "artifact_catalog", "library", limit=5).records
        good = cite(record, Basis.VERIFIED_SEMANTIC, "graph.entry_point.remote")
        publication, locator = record.publication, record.span.locator
        moved = replace(record.span, start_line=record.span.start_line + 1, end_line=record.span.end_line + 1)
        bound = Publication(GRAPH[0], "handoff", None, None, shards[0].sha256)
        assert view.resolves(good)
        assert view.resolves(cite(relation, Basis.DECLARED, "structure.link_relation"))
        assert view.resolves(cite(artifact, Basis.DECLARED, "structure.built_artifact"))
        assert view.resolves(_reference(record.entity_id, "entry_point", publication))  # no locator to compare
        assert view.resolves(_reference(shards[0].relative_path, "index_shard", bound, ref_kind="run_artifact"))
        rejected = [
            cite(replace(record, span=moved), Basis.DECLARED, "test.rule"),
            cite(replace(record, entity_kind="sink_site"), Basis.DECLARED, "test.rule"),
            cite(replace(record, entity_id="asr:entry_point:" + "0" * 64), Basis.DECLARED, "test.rule"),
            cite(replace(record, publication=replace(publication, sha256="0" * 64)), Basis.DECLARED, "test.rule"),
            cite(replace(record, publication=replace(publication, shard_id="graph-zz")), Basis.DECLARED, "test.rule"),
            cite(replace(record, publication=replace(publication, output_kind="graph_coverage")), Basis.DECLARED,
                 "test.rule"),
            cite(replace(record, publication=replace(publication, job="job_other")), Basis.DECLARED, "test.rule"),
            cite(replace(record, content_sha256="a" * 64), Basis.DECLARED, "test.rule"),
            cite(replace(relation, span=record.span), Basis.DECLARED, "test.rule"),
            cite(elsewhere, Basis.DECLARED, "test.rule"),
            _reference(record.entity_id, "entry_point", publication, locator + "0"),
            _reference(shards[0].relative_path, "index_shard", replace(bound, sha256="0" * 64), ref_kind="run_artifact"),
            _reference("data/jobs/unbound.json", "index_shard", bound, ref_kind="run_artifact"),
            _reference(shards[0].relative_path, "index_shard", replace(bound, job="job_other"), ref_kind="run_artifact"),
        ]
        assert [view.resolves(item) for item in rejected] == [False] * len(rejected)
        assert view.resolves("not a reference") is False  # type: ignore[arg-type]


def test_the_real_lanes_run_over_the_view(tmp_path: Path) -> None:
    run = Run(tmp_path)
    point = {"name": "server", "kind": "executable", "evidence": "CMakeLists.txt:3", "sources": ["src/net.c"],
             "include_dirs": []}
    unit = entity(EntityKind.BUILD_ACTION, UNIT, {
        "build_unit_id": UNIT, "root": ".", "family": "native", "build_system": "cmake", "build_points": [point]},
        name="cmake")
    binary = entity(EntityKind.EXECUTABLE, "server", {
        "workspace_path": "build/server", "sha256": "e" * 64, "size_bytes": 4096, "kind": "executable",
        "build_unit_id": UNIT, "artifact_origin": "build-output"})
    run.accept_catalog(build=[unit])
    run.accept(INDEXING, [run.shard(INDEXING, "artifacts", f"catalog-{UNIT}-native", [binary])])
    run.accept(SYNTAX[0], [run.shard(SYNTAX[0], "analysis", "ts-c",
                                     *written_call("a", "recv", 42, "fd", "buffer", "size", "flags"))])
    rules = load_reference(ROOT)
    assert "recv" in rules.callee_names()
    with admitted(run):
        view = run.view()
        built = structure(view, Limits())
        observed = interactions(view, rules, Limits())
        (process,) = [fact for fact in built.facts if fact.kind is FactKind.PROCESS]
        (interaction,) = [fact for fact in observed.facts if fact.kind is FactKind.INTERACTION]
        assert len(process.evidence) == 2 and all(view.resolves(item) for item in process.evidence)
        assert len(interaction.evidence) == 1 and all(view.resolves(item) for item in interaction.evidence)
    assert process.name == "server" and process.attributes["built"] is True
    assert process.attributes["build_unit_id"] == UNIT and process.attributes["artifact_path"] == "build/server"
    assert process.attributes["source_paths"] == ("src/net.c",)
    assert interaction.attributes["interaction"] == rules.interaction_for_callee("recv").value
    assert (interaction.attributes["callee"], interaction.attributes["path"], interaction.attributes["build_unit_id"],
            interaction.attributes["enclosing_symbol"]) == ("recv", "src/net.c", UNIT, "serve")
    states = {(row.producer, row.output_kind): (row.state, row.records_read) for row in (*built.ledger, *observed.ledger)}
    assert states[(CATALOG, "build_units")] == (InputState.READ, 1)
    assert states[(CATALOG, "components")] == (InputState.READ, 0)
    assert states[(INDEXING, "artifact_catalog")] == (InputState.READ, 1)
    assert states[(BUILD, "build_actions")] == (InputState.ABSENT, 0)
    assert states[SYNTAX] == (InputState.READ, 1)
    assert states[GRAPH] == (InputState.ABSENT, 0)


@pytest.mark.parametrize("as_text", [False, True], ids=["whole", "text"])
def test_handlers_named_by_the_operator_are_found_in_the_published_code_graph(tmp_path: Path, as_text: bool) -> None:
    def node(key: str, line: int, **extra: Any) -> EntityRecord:
        found = {"node_kind": "function", "node_id": key, **extra}
        return entity(EntityKind.SYMBOL, key, {"cpg_node_json": json.dumps(found)} if as_text else {"cpg_node": found},
                      line=line)

    entries = [{"position": 0, "path": "src/net.c", "line": 7, "sender": "unauthenticated_remote", "certain": True,
                "source": "declared_entry_point"}]
    run = Run(tmp_path)
    run.accept(GRAPH[0], [run.shard(GRAPH[0], "analysis", "graph-c", [
        node("plain", 3), node("handler", 7, declared_entry_points=entries)])])
    with admitted(run):
        view = run.view()
        found = [item for batch in view.entity_batches(GRAPH[0], "alternate_cpg_index", "symbol", batch=1,
                                                       containing="declared_entry_points") for item in batch]
        (fact,) = interactions(view, load_reference(ROOT), Limits()).facts
        assert all(view.resolves(item) for item in fact.evidence)
    assert [item.name for item in found] == ["handler"]
    assert (fact.attributes["interaction"], fact.attributes["source_class"], fact.attributes["path"]) == (
        "network_receive", "unauthenticated_remote", "src/net.c")


def _symbol(binary: str, key: str, kind: str, path: str | None = None) -> EntityRecord:
    """A debug record as ``job_debug_symbol_indexing`` publishes it; PDB and DWARF have the same shape."""
    return entity(EntityKind.SYMBOL, f"{binary}/{key}", {
        "record_kind": kind, "artifact_identity": binary, "artifact_sha256": "a" * 64, "debug_sha256": "b" * 64,
        "compiler_target": "msvc", "native_key": key, "address_ranges": [{"start": 16, "end": 32}]},
        line=None if path is None else 3, path=path or "")


def test_symbol_binaries_come_from_every_debug_symbol_shard(tmp_path: Path) -> None:
    app, tool = ("asr:executable:" + digit * 64 for digit in "12")
    run = Run(tmp_path)
    producer = "job_debug_symbol_indexing"
    run.accept(producer, [
        run.shard(producer, "debug_symbols", "app-1", [
            _symbol(app, "s1", "symbol", "src/a.cpp"), _symbol(app, "u1", "compilation_unit", "src/b.cpp"),
            _symbol(app, "s2", "symbol")]),
        run.shard(producer, "debug_symbols", "tool-1", [
            _symbol(tool, "r1", "source_range", "src/b.cpp"), _symbol(tool, "s1", "symbol", "src/other.cpp")])])
    with admitted(run):
        view = run.view()
        assert view.input_status(producer, "normalized_symbols").state is InputState.READ
        # More files than one query takes, so that the batches are joined.
        asked = ("src/a.cpp", "src/b.cpp", *(f"src/{number}.cpp" for number in range(900)))
        assert view.symbol_binaries(asked) == {"src/a.cpp": {app}, "src/b.cpp": {app, tool}}
        assert view.symbol_binaries(()) == {}


def test_declared_inputs_preserve_base_order_and_append_declaration_inputs() -> None:
    assert len(BASE_DECLARED_INPUTS) == 21
    assert ("job_post_build_security_assessment", "build_security") in BASE_DECLARED_INPUTS
    assert len(DECLARATION_INPUTS) == 13
    assert DECLARED_INPUTS == BASE_DECLARED_INPUTS + DECLARATION_INPUTS
    assert DECLARATION_INPUTS == (
        ("job_target_catalog", "declaration_symbols"),
        ("job_target_catalog", "target_documents"),
        ("job_dependency_intelligence", "dependency_context"),
        ("job_dependency_intelligence", "native_spdx"),
        ("job_security_tagging", "tag_assignments"),
        ("job_ci_configuration_analysis", "ci_observations"),
        ("job_ci_configuration_analysis", "ci_findings"),
        ("job_evidence_collection", "static_tool_observations"),
        ("job_codeql_analysis", "codeql_observations"),
        ("job_clang_static_analysis", "clang_static_observations"),
        ("job_cpp_compiled_analysis", "infer_observations"),
        ("job_owasp_control_assessment", "owasp_workbench"),
        ("job_owasp_control_assessment", "owasp_control_gaps"),
    )
    assert OWASP_STANDALONE_INPUTS == (
        ("job_owasp_control_assessment", "owasp_workbench"),
        ("job_owasp_control_assessment", "owasp_control_gaps"),
    )


@pytest.mark.parametrize("rule", ["owasp.reviewed_permission", "owasp.reviewed_function"])
def test_scoped_control_citations_must_select_a_reviewed_obligation_in_the_accepted_shard(
        tmp_path: Path, rule: str) -> None:
    run = Run(tmp_path)
    producer = "job_owasp_control_assessment"
    shard = run.root / "data/indexes/owasp/control-result/shard-0000.json"
    atomic_json(shard, {"schema": OWASP_SHARD_SCHEMA, "family": "control-result", "records": [
        {"row_id": "route", "obligations": [
            {"final_outcome": "cannot_verify", "disposition": "pending"},
            {"final_outcome": "satisfied", "disposition": "independently_assessed",
             "obligation": {"subject": {"subject_id": "route"}}},
            {"final_outcome": "depends_on_switch", "disposition": "depends_on_switch"}]}]})
    run.accept_artifacts(producer, [shard])
    with admitted(run):
        view = run.view()
        rec, = view.owasp_records("control-result", limit=1).records
        base = rec.artifact_pointer + "/obligations/"
        def credit(at):
            return cite_artifact(rec, Basis.VERIFIED_SEMANTIC, rule, locator=at)
        assert view.resolves(credit(base + "1/final_outcome"))
        assert not view.resolves(credit(base + "0/final_outcome"))
        assert not view.resolves(credit(base + "2/final_outcome"))
        assert not view.resolves(credit(base + "1/obligation/subject"))


def test_owasp_records_reads_bound_shards_records_receipts_truncates_and_resolves_citations(tmp_path: Path) -> None:
    run = Run(tmp_path)
    producer = "job_owasp_control_assessment"
    shard_path = run.root / "data" / "indexes" / "owasp" / "control-result" / "shard-0000.json"
    atomic_json(shard_path, {
        "schema": OWASP_SHARD_SCHEMA,
        "family": "control-result",
        "target_snapshot": SNAPSHOT,
        "records": [
            {"control_id": "ASVS-V2.1.1", "outcome": "pass", "component_id": "comp-auth", "summary": "Password length enforced"},
            {"id": "cr-002", "control_id": "ASVS-V3.2.1", "outcome": "fail", "component_id": "comp-session", "summary": "Session fixation"},
            {"work_item_id": "wi-003", "outcome": "partial", "component_id": "comp-api", "summary": "Partial rate limit"},
        ],
    })
    manifest_meta = run.root / "data" / "indexes" / "owasp" / "manifests" / "manifest.json"
    atomic_json(manifest_meta, {"schema": "appsec-review/owasp-manifest/1", "target_snapshot": SNAPSHOT})
    run.accept_artifacts(producer, [shard_path, manifest_meta])

    with admitted(run) as reads:
        view = run.view()
        status = view.input_status(producer, "owasp_workbench")
        gap_status = view.input_status(producer, "owasp_control_gaps")
        full = view.owasp_records("control-result", limit=10)
        bounded = view.owasp_records("control-result", limit=2)
        other_family = view.owasp_records("finding-package", limit=10)
        blank_family = view.owasp_records("", limit=10)
        citations = [cite_artifact(rec, Basis.DECLARED, "owasp.control", locator=rec.name) for rec in full.records]
        assert all(view.resolves(ref) for ref in citations)

    assert status.state is InputState.READ
    assert gap_status.state is InputState.EMPTY
    assert not full.truncated and len(full.records) == 3
    assert [rec.name for rec in full.records] == ["ASVS-V2.1.1", "cr-002", "wi-003"]
    assert all(rec.entity_id == "data/indexes/owasp/control-result/shard-0000.json" for rec in full.records)
    assert all(rec.entity_kind == "owasp_control-result" for rec in full.records)
    assert all(rec.publication.index == "owasp" and rec.publication.shard_id == "control-result" for rec in full.records)
    assert len({ref.ref for ref in citations}) == 3  # distinct ev:<16hex> per record in the shard
    assert bounded.truncated and bounded.records == full.records[:2]
    assert other_family == Page() and blank_family == Page()

    shard_sha = file_sha256(shard_path)
    observed = {(item["producer"], item["output_kind"], item.get("path"), item.get("sha256"))
                for item in reads.document()["reads"]}
    assert (producer, "owasp_workbench", "data/indexes/owasp/control-result/shard-0000.json", shard_sha) in observed


def test_owasp_records_rejects_tampered_bytes_and_wrong_schema_or_family(tmp_path: Path) -> None:
    producer = "job_owasp_control_assessment"

    # 1. Byte tampering after handoff acceptance raises UpstreamIntegrityError
    run_tamper = Run(tmp_path, "run_tamper")
    shard_tamper = run_tamper.root / "data" / "indexes" / "owasp" / "control-result" / "shard-0000.json"
    atomic_json(shard_tamper, {
        "schema": OWASP_SHARD_SCHEMA, "family": "control-result", "target_snapshot": SNAPSHOT,
        "records": [{"id": "r1", "outcome": "pass"}],
    })
    run_tamper.accept_artifacts(producer, [shard_tamper])
    with pytest.raises(UpstreamIntegrityError, match="bytes changed after acceptance"):
        with admitted(run_tamper):
            view = run_tamper.view()
            assert len(view.owasp_records("control-result", limit=5).records) == 1
            shard_tamper.write_text('{"schema":"tampered"}\n', encoding="utf-8")
            view.owasp_records("control-result", limit=5)

    # 2. Wrong schema in accepted shard raises UpstreamIntegrityError
    run_schema = Run(tmp_path, "run_schema")
    shard_schema = run_schema.root / "data" / "indexes" / "owasp" / "control-result" / "shard-0000.json"
    atomic_json(shard_schema, {
        "schema": "appsec-review/wrong-schema/1", "family": "control-result", "target_snapshot": SNAPSHOT,
        "records": [{"id": "r1"}],
    })
    run_schema.accept_artifacts(producer, [shard_schema])
    with pytest.raises(UpstreamIntegrityError, match="malformed OWASP index shard"):
        with admitted(run_schema):
            run_schema.view().owasp_records("control-result", limit=5)

    # 3. Family mismatch in accepted shard raises UpstreamIntegrityError
    run_family = Run(tmp_path, "run_family")
    shard_family = run_family.root / "data" / "indexes" / "owasp" / "control-result" / "shard-0000.json"
    atomic_json(shard_family, {
        "schema": OWASP_SHARD_SCHEMA, "family": "finding-package", "target_snapshot": SNAPSHOT,
        "records": [{"id": "r1"}],
    })
    run_family.accept_artifacts(producer, [shard_family])
    with pytest.raises(UpstreamIntegrityError, match="malformed OWASP index shard"):
        with admitted(run_family):
            run_family.view().owasp_records("control-result", limit=5)


def test_artifacts_reads_owned_json_artifacts_reports_read_status_and_detects_tamper(tmp_path: Path) -> None:
    run = Run(tmp_path)
    dep_producer = "job_dependency_intelligence"
    owasp_producer = "job_owasp_control_assessment"

    spdx_path = (run.root / "data" / "jobs" / dep_producer / "attempts" / "attempt_0001"
                 / "steps" / "publication" / "tasks" / "publish_sbom" / "bom.spdx.json")
    atomic_json(spdx_path, {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "target_snapshot": SNAPSHOT,
        "packages": [{"SPDXID": "SPDXRef-redis", "name": "redis", "versionInfo": "7.2.0"}],
    })
    run.accept_artifacts(dep_producer, [spdx_path], unit="publication.publish_sbom")

    gap_a = (run.root / "data" / "jobs" / owasp_producer / "attempts" / "attempt_0001"
             / "artifacts" / "owasp-control-gaps" / "a-gaps.json")
    gap_b = (run.root / "data" / "jobs" / owasp_producer / "attempts" / "attempt_0001"
             / "artifacts" / "owasp-control-gaps" / "b-gaps.json")
    atomic_json(gap_a, {"target_snapshot": SNAPSHOT, "gaps": [{"id": "gap-1", "control_id": "ASVS-V4.1.1"}]})
    atomic_json(gap_b, [{"id": "gap-2", "control_id": "ASVS-V5.1.1"}])
    run.accept_artifacts(owasp_producer, [gap_b, gap_a])

    with admitted(run) as reads:
        view = run.view()
        # Artifact-only outputs without SQLite shards report InputState.READ, not EMPTY!
        assert view.input_status(dep_producer, "native_spdx").state is InputState.READ
        assert view.input_status(dep_producer, "dependency_context").state is InputState.EMPTY
        assert view.input_status(owasp_producer, "owasp_control_gaps").state is InputState.READ
        assert view.input_status(owasp_producer, "owasp_workbench").state is InputState.EMPTY

        spdx_page = view.artifacts(dep_producer, "native_spdx", limit=5)
        gaps_full = view.artifacts(owasp_producer, "owasp_control_gaps", limit=5)
        gaps_bounded = view.artifacts(owasp_producer, "owasp_control_gaps", limit=1)

        assert not spdx_page.truncated and len(spdx_page.records) == 1
        (spdx_rec,) = spdx_page.records
        assert spdx_rec.name == "bom.spdx.json" and spdx_rec.entity_kind == "native_spdx"
        assert spdx_rec.payload["packages"][0]["name"] == "redis"
        assert view.resolves(cite_artifact(spdx_rec, Basis.DECLARED, "spdx.pkg", locator="SPDXRef-redis"))

        assert not gaps_full.truncated and [r.name for r in gaps_full.records] == ["a-gaps.json", "b-gaps.json"]
        assert len(gaps_full.records[1].payload["items"]) == 1
        assert dict(gaps_full.records[1].payload["items"][0]) == {"id": "gap-2", "control_id": "ASVS-V5.1.1"}
        assert gaps_bounded.truncated and len(gaps_bounded.records) == 1

    observed_paths = {item.get("path") for item in reads.document()["reads"]}
    assert spdx_path.relative_to(run.root).as_posix() in observed_paths
    assert gap_a.relative_to(run.root).as_posix() in observed_paths

    # Tamper detection on artifact bytes (cached producer raises UpstreamIntegrityError; fresh view fails handoff verification)
    with pytest.raises(UpstreamIntegrityError, match="bytes changed after acceptance"):
        with admitted(run):
            view = run.view()
            assert len(view.artifacts(dep_producer, "native_spdx", limit=5).records) == 1
            spdx_path.write_text("not-the-accepted-bytes\n", encoding="utf-8")
            view.artifacts(dep_producer, "native_spdx", limit=5)
    with pytest.raises(ValueError):
        run.view().artifacts(dep_producer, "native_spdx", limit=5)


CODEQL_JOB, BUILD_JOB = "job_codeql_analysis", "job_language_build"


def _publish_instance(root: Path, job: str, instance: str) -> Path:
    """An empty completed instance in the published layout; returns its ``out`` folder."""
    base = root / "jobs" / job / instance
    out = base / "attempt_0001" / "out"
    out.mkdir(parents=True)
    atomic_json(base / "attempt_0001" / "status.json", {
        "schema": "appsec-review/instance-status/1", "job_id": job, "instance": instance, "attempt": 1,
        "terminal_status": "SUCCEEDED"})
    (base / "current").symlink_to("attempt_0001")
    return out


def _captured_run(tmp_path: Path, *, held: int = 2, receipt: bool = True) -> Path:
    """One script build whose capture CodeQL imported: two scope files and one other were archived."""
    root = tmp_path / "run"
    build = _publish_instance(root, BUILD_JOB, "default") / "language_build_receipts"
    build.mkdir()
    atomic_json(build / "accepted-language-builds.json", {"receipts": [
        {"build_unit_id": "script_app", "captured_codeql_database": {"id": "script_app", "language": "cpp"}},
        {"build_unit_id": "gradle_tool"}] if receipt else []})
    plan = _publish_instance(root, CODEQL_JOB, "default") / "codeql_plan_and_summary"
    plan.mkdir()
    atomic_json(plan / "plan.json", {"scopes": [
        {"scope_id": "scope-cpp", "language": "cpp", "mode": "imported", "build_unit_id": None,
         "external_database_id": "script_app", "external_source_prefix": "D:\\work\\tree",
         "files": [{"path": "src/Net.cpp"}, {"path": "src/net.h"}, {"path": "src/unused.cpp"}]},
        {"scope_id": "scope-python", "language": "python", "mode": "none", "build_unit_id": None, "files": []}]})
    atomic_json(plan / "summary.json", {"scopes": [
        {"scope_id": "scope-cpp", "source_coverage": {
            "scope_files_in_database": held, "outside_target_files_in_database": 1}}] * 2})
    database = _publish_instance(root, CODEQL_JOB, "scope-cpp") / "codeql_database" / "database"
    database.mkdir(parents=True)
    with zipfile.ZipFile(database / "src.zip", "w") as archive:
        for name in ("D_/work/tree/src/net.cpp", "D_/work/tree/src/net.h", "D_/work/tree/generated/api.h",
                     "C_/sdk/include/winsock.h"):
            archive.writestr(name, "")
    return root


def test_a_captured_build_lists_the_scope_files_its_database_archived(tmp_path: Path) -> None:
    view = IndexEvidenceView(_captured_run(tmp_path))
    (build,) = view.captured_builds()
    assert (build.build_unit_id, build.scope_id, build.problem) == ("script_app", "scope-cpp", None)
    assert build.paths == ("src/Net.cpp", "src/net.h"), "the scope's spelling; nothing it does not list"
    assert [item.name for item in build.evidence] == ["plan.json", "summary.json", "accepted-language-builds.json"]
    for item in build.evidence:
        assert view.resolves(cite_artifact(item, Basis.DECLARED, "structure.captured_sources"))


def test_archived_source_text_counts_only_with_the_digest_of_the_plan(tmp_path: Path) -> None:
    root = _captured_run(tmp_path)
    out = root / "jobs" / CODEQL_JOB / "{}" / "current" / "out"
    plan = Path(str(out).format("default")) / "codeql_plan_and_summary" / "plan.json"
    document = json.loads(plan.read_text())
    texts = {"src/Net.cpp": "int net;\n", "src/net.h": "changed\n"}
    for item in document["scopes"][0]["files"]:
        item["sha256"] = hashlib.sha256(b"int net;\n").hexdigest()
    atomic_json(plan, document)
    with zipfile.ZipFile(Path(str(out).format("scope-cpp")) / "codeql_database" / "database" / "src.zip", "w") as archive:
        for name, text in texts.items():
            archive.writestr(f"D_/work/tree/{name.lower()}", text)
    read = IndexEvidenceView(root).captured_sources("scope-cpp", (*texts, "src/unused.cpp"))
    assert dict(read.texts) == {"src/Net.cpp": "int net;\n"} and read.unread == 2
    assert IndexEvidenceView(root).captured_sources("scope-other", ("src/net.h",)).unread == 1


def _capture_two_builds(root: Path, held: Mapping[str, str], options: Mapping[str, str], *,
                        not_planned: Mapping[str, tuple[str, ...]] = {}) -> tuple[Path, list[dict[str, Any]]]:
    """Two builds that both read every file of ``held``; returns the summary's path and rows.

    ``options`` gives each scope its command line. ``not_planned`` are files a scope's build read
    although they lie outside the folder the scope is configured for.
    """
    base = root / "jobs" / BUILD_JOB
    codeql = root / "jobs" / CODEQL_JOB
    plan_path = codeql / "default" / "current" / "out" / "codeql_plan_and_summary" / "plan.json"
    summary_path, receipts = plan_path.with_name("summary.json"), next(base.rglob("accepted-language-builds.json"))
    plan, summary, rows = json.loads(plan_path.read_text()), [], []
    first = plan["scopes"][0]
    for item in first["files"]:
        item["sha256"] = hashlib.sha256(held.get(item["path"].lower(), "").encode()).hexdigest()
    plan["scopes"] = []
    for scope, unit in (("scope-cpp", "script_app"), ("scope-two", "script_two")):
        outside = not_planned.get(scope, ())
        plan["scopes"].append({**first, "scope_id": scope, "external_database_id": unit,
                               "files": [item for item in first["files"] if item["path"] not in outside]})
        rows.append({"build_unit_id": unit, "captured_codeql_database": {"id": unit, "language": "cpp"}})
        summary.append({"scope_id": scope, "source_coverage": {
            "scope_files_in_database": len(held) - len(outside), "outside_target_files_in_database": len(outside),
            "extraction": {"status": "complete", "logs_read": 1}}})
        out = codeql / scope / "attempt_0001" / "out" if scope == "scope-cpp" else _publish_instance(root, CODEQL_JOB, scope)
        database = out / "codeql_database" / "database"
        logs = database / "log" / "extractor"
        logs.mkdir(parents=True)
        (database / "codeql-database.yml").write_text('sourceLocationPrefix: "D:\\\\work\\\\tree"\n')
        (logs / "0.log").write_text("\r\n".join((
            "[E 0] Current directory: D:\\work\\tree", "[E 0] Command: extractor --mimic cl",
            "[E 0] Processed command line: extractor --microsoft --microsoft_version 1938 -D_WIN32 "
            f"{options.get(scope, '')} -- D:\\work\\tree\\src\\Net.cpp", "")), newline="")
        with zipfile.ZipFile(database / "src.zip", "w") as archive:
            for name, body in held.items():
                archive.writestr(f"D_/work/tree/{name}", body)
    atomic_json(plan_path, plan)
    atomic_json(summary_path, {"scopes": summary})
    atomic_json(receipts, {"receipts": rows})
    return summary_path, summary


def test_each_captured_build_says_whether_its_settings_keep_the_lines(tmp_path: Path) -> None:
    root = _captured_run(tmp_path)
    text = ("int always();\n#ifdef SERVER_BUILD\nint served();\n#else\nint shown();\n#endif\n"
            "#if VENDOR_SWITCH(2)\nint maybe();\n#endif\n#define SET_ELSEWHERE\n")
    header = ("#ifndef NET_H\n#define NET_H\nint n;\n#endif\n#ifndef SET_ELSEWHERE\nint m;\n#endif\n"
              "#define SET_HERE\n#ifndef SET_HERE\nint k;\n#endif\n")
    summary_path, summary = _capture_two_builds(
        root, {"src/net.cpp": text, "src/net.h": header}, {"scope-cpp": "-DSERVER_BUILD=1"})

    lines = {name: ("src/Net.cpp", line, line) for name, line in (("both", 1), ("server", 3), ("client", 5), ("open", 8))}
    found = IndexEvidenceView(root).build_presence((*lines.values(), ("src/unused.cpp", 1, 1), ("docs/a.md", 1, 1)))
    assert set(found) == set(lines.values()), "no build read the other files"
    assert found[lines["both"]].contained == ("scope-cpp", "scope-two")
    assert (found[lines["server"]].contained, found[lines["server"]].excluded) == (("scope-cpp",), ("scope-two",))
    assert (found[lines["client"]].contained, found[lines["client"]].excluded) == (("scope-two",), ("scope-cpp",))
    assert set(found[lines["open"]].unknown) == {"scope-cpp", "scope-two"} and not found[lines["open"]].contained

    # A guard only this file defines lets the first read in; a macro set before or elsewhere stays open.
    guarded, elsewhere, earlier = (("src/net.h", line, line) for line in (3, 6, 10))
    found = IndexEvidenceView(root).build_presence((guarded, elsewhere, earlier))
    assert found[guarded].contained == ("scope-cpp", "scope-two")
    assert not found[elsewhere].contained and not found[earlier].contained

    # Compiler logs that are not all there prove nothing about either build.
    summary[0]["source_coverage"]["extraction"]["logs_read"] = 2
    atomic_json(summary_path, {"scopes": summary})
    partial = IndexEvidenceView(root).build_presence(tuple(lines.values()))
    assert set(partial[lines["server"]].unknown) == {"scope-cpp"} and partial[lines["server"]].excluded == ("scope-two",)


def test_a_command_line_value_that_names_a_header_macro_is_followed(tmp_path: Path) -> None:
    text = "#include \"net.h\"\n#if TARGET_KIND != KIND_FIRST\nint second();\n#endif\n"
    header = "#define KIND_FIRST 0\n#define KIND_SECOND 1\n"
    root = _captured_run(tmp_path)
    _capture_two_builds(root, {"src/net.cpp": text, "src/net.h": header}, {
        "scope-cpp": "-DTARGET_KIND=KIND_SECOND", "scope-two": "-DTARGET_KIND=KIND_FIRST"})
    (found,) = IndexEvidenceView(root).build_presence((("src/Net.cpp", 3, 3),)).values()
    # The header may be read after the test, where the name still counts as 0: open, never left out.
    assert found.excluded == ("scope-two",) and set(found.unknown) == {"scope-cpp"}


def test_a_file_a_build_read_outside_its_scope_is_no_proof_of_absence(tmp_path: Path) -> None:
    text = "#ifdef SERVER_BUILD\nint served();\n#endif\n"
    held = {"src/net.cpp": "int n;\n", "src/net.h": text}
    root = _captured_run(tmp_path)
    _capture_two_builds(root, held, {"scope-two": "-DSERVER_BUILD"}, not_planned={"scope-two": ("src/net.h",)})
    at = ("src/net.h", 2, 2)
    found = IndexEvidenceView(root).build_presence((at,))[at]
    assert found.contained == ("scope-two",) and found.excluded == ("scope-cpp",)


@pytest.mark.parametrize("damage", ["archive", "command"])
def test_build_records_that_cannot_be_read_settle_nothing_and_do_not_stop_the_job(tmp_path: Path, monkeypatch, damage: str,
                                                                                  ) -> None:
    from appsec_review.jobs.job_codeql_analysis import source_coverage

    root = _captured_run(tmp_path)
    _capture_two_builds(root, {"src/net.cpp": "int n;\n", "src/net.h": "int h;\n"}, {})
    if damage == "archive":
        monkeypatch.setattr(source_coverage, "_CONTENT_FILE_BYTES", 3)
    else:
        def refuse(line: str) -> list[str]:
            raise ValueError("No closing quotation")
        monkeypatch.setattr("appsec_review.jobs.job_owasp_control_assessment.recorded_builds.split_windows", refuse)
    at = ("src/Net.cpp", 1, 1)
    found = IndexEvidenceView(root).build_presence((at,))[at]
    assert dict(found.unknown) == dict.fromkeys(("scope-cpp", "scope-two"), "the build's compiler records cannot be used")


def test_a_capture_no_scope_read_leaves_its_build_open_and_one_of_another_language_does_not(tmp_path: Path) -> None:
    root = _captured_run(tmp_path)
    _capture_two_builds(root, {"src/net.cpp": "#if 0\nint n;\n#endif\n", "src/net.h": "int h;\n"}, {})
    receipts = next((root / "jobs" / BUILD_JOB).rglob("accepted-language-builds.json"))
    rows = json.loads(receipts.read_text())["receipts"]
    atomic_json(receipts, {"receipts": [*rows, *(
        {"build_unit_id": f"script_{language}", "captured_codeql_database": {"id": language, "language": language}}
        for language in ("cpp", "java"))]})
    at = ("src/Net.cpp", 2, 2)
    found = IndexEvidenceView(root).build_presence((at,))[at]
    assert found.excluded == ("scope-cpp", "scope-two") and set(found.unknown) == {"script_cpp"}


def test_build_projects_are_read_from_the_accepted_catalog_document(tmp_path: Path) -> None:
    root = tmp_path / "run"
    documents = _publish_instance(root, "job_target_catalog", "default") / "catalog_documents"
    documents.mkdir()
    atomic_json(documents / "build-targets.json", {"targets": [
        {"build_unit_id": "msbuild-1", "build_system": "msbuild", "build_points": [
            {"kind": "project", "name": "Client", "evidence": "client/Client.vcxproj:1", "sources": ["client/a.cpp"]}]},
        {"build_unit_id": "cmake-1", "build_system": "cmake", "build_points": [
            {"kind": "project", "name": "Other", "sources": ["other/b.cpp"]}]}]})
    view = IndexEvidenceView(root)
    (project,) = view.build_projects()
    assert (project.name, project.path, project.sources) == ("Client", "client/Client.vcxproj", ("client/a.cpp",))
    assert view.resolves(cite_artifact(project.evidence, Basis.DECLARED, "structure.project_sources"))
    assert IndexEvidenceView(_captured_run(tmp_path / "other")).build_projects() == ()


def test_build_projects_follow_the_settings_files_of_the_source_index(tmp_path: Path) -> None:
    run = Run(tmp_path)
    out = _publish_instance(run.root, CATALOG, "default")
    listed = '<Project><ItemGroup><ClCompile Include="..\\net\\net.cpp" /></ItemGroup></Project>'
    shard = run.shard(CATALOG, "source", "default", [
        entity(EntityKind.SOURCE_FILE, path, text=text, line=1, path=path)
        for path, text in (("build/Net.PROPS", listed), ("net/net.cpp", "int net;"))])
    (out / "source_files").mkdir()
    shutil.move(run.root / shard.relative_path, out / "source_files" / "default.sqlite")
    (out / "catalog_documents").mkdir()
    atomic_json(out / "catalog_documents" / "build-targets.json", {"targets": [{
        "build_unit_id": "msbuild-1", "build_system": "msbuild",
        "build_points": [{"kind": "project", "name": name, "evidence": f"{name}/{name}.vcxproj:1", "sources": sources}
                         for name, sources in (("client", ["client/a.cpp"]), ("server", ["net/net.cpp"]))],
        "descriptor_package": {"documents": [
            {"path": "client/client.vcxproj", "content": '<Project><Import Project="..\\build\\net.props" /></Project>'},
            {"path": "server/server.vcxproj", "content": "<Project />"}]}}]})
    client, server = IndexEvidenceView(run.root).build_projects()
    assert client.sources == ("client/a.cpp", "net/net.cpp") and server.sources == ("net/net.cpp",)
    assert client.open_names == server.open_names == ()


def test_a_capture_that_differs_from_its_accepted_summary_lists_nothing_and_says_so(tmp_path: Path) -> None:
    (build,) = IndexEvidenceView(_captured_run(tmp_path, held=3)).captured_builds()
    assert (build.build_unit_id, build.scope_id, build.paths) == ("script_app", "scope-cpp", ())
    assert build.problem == ("its CodeQL database lists 2 target files and 1 others, not the 3 and 1 the accepted "
                             "summary recorded")


def test_a_database_without_an_accepted_build_belongs_to_no_build(tmp_path: Path) -> None:
    assert IndexEvidenceView(_captured_run(tmp_path, receipt=False)).captured_builds() == ()


def test_entity_batches_page_through_every_shard_without_repeating_or_losing_a_record(tmp_path: Path) -> None:
    run, _ = _graph_run(tmp_path, 7)
    with admitted(run):
        view = run.view()
        batches = list(view.entity_batches(*GRAPH, "entry_point", batch=2))
        whole = view.entities(*GRAPH, "entry_point", limit=100).records
    assert max(map(len, batches)) == 2
    read = [item for batch in batches for item in batch]
    assert len(read) == 7 and sorted(read, key=lambda item: item.entity_id) == list(whole)


@pytest.mark.parametrize("stored,wanted,found", [
    ("C", ("c",), True), ("C++", ("cpp",), True), ("C/C++", ("c", "cpp"), True), ("Python", ("python",), True),
    ("Python", ("c", "cpp"), False), ("C/C++", ("python",), False)])
def test_call_search_matches_the_language_names_the_index_stores(
        tmp_path: Path, stored: str, wanted: tuple[str, ...], found: bool) -> None:
    run = Run(tmp_path)
    node = call("one", "recv", 3)
    node = replace(node, payload={**node.payload, "language": stored})
    run.accept(SYNTAX[0], [run.shard(SYNTAX[0], "analysis", "default", [node])])
    with admitted(run):
        assert bool(run.view().search_calls("recv", limit=5, languages=wanted).records) is found


def test_an_input_relation_to_an_entity_no_input_holds_fails_at_load_and_names_the_cause(tmp_path: Path) -> None:
    run = Run(tmp_path)
    finding = entity(EntityKind.TOOL_OBSERVATION, "finding")
    tag = entity(EntityKind.TAG_ASSIGNMENT, "tag")
    tagged = RelationRecord(RelationKind.SUPPORTS, finding.identity.value, tag.identity.value, True, 1.0, None, {})
    tags = run.shard("job_security_tagging", "tags", "default", [tag], [tagged])
    findings = run.shard("job_artifact_security_analysis", "observations", "artifact-security", [finding])

    def load(name: str, *shards: IndexIdentity) -> None:
        manifest = run.root / f"{name}.json"
        write_manifest(manifest, run_id=run.root.name, target_snapshot=SNAPSHOT, target_root=tmp_path / "target",
                       indexes=shards)
        verify_upstream_relations(SimpleNamespace(job=SimpleNamespace(
            run_root=run.root, input_manifest_path=manifest, input_manifest_sha256=file_sha256(manifest))))

    with pytest.raises(ValueError, match="none of this job's inputs .*relation closure mismatch.*missing from CONSUMES"):
        load("without", tags)
    load("with", tags, findings)
