"""Canonical handler output, admitted artifacts, immutable index and retrieval."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Mapping, Sequence

import jsonschema
import pytest

from appsec_review.config import JobConfig, load_config
from appsec_review.config.loader import parse_threat_model_settings
from appsec_review.indexing.derive import publish_derived
from appsec_review.indexing.products import ProductContext, product_rule
from appsec_review.indexing.store import ShardSet, accepted_handoff, clear_handoff_memo
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    GENERATED_DFD,
    GENERATED_MODEL_EVIDENCE,
    GENERATED_THREAT_MODEL,
    THREAT_MODEL_DOCUMENTS,
)
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_review_data_indexing.job import threat_model_status
from appsec_review.jobs.job_threat_model_generation import JOB_ID, build_job
from appsec_review.jobs.job_threat_model_generation.job import CONSUMES, PRODUCES, PUBLISH
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.runtime import JobContext
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.threat_model.index_view import UpstreamIntegrityError, _infer_legacy_shard_owner
from appsec_review.threat_model.validate import validate_documents
from tests.handoff_fixture import write_fixture_handoff
from tests.threat_model_support import with_socket_arguments

ROOT = Path(__file__).resolve().parents[1]
RUN_ID = "2026-11-15-0036"
ATTEMPT_ID = "attempt_0001"
SNAPSHOT = "target-sha256:" + "7" * 64
CATALOG = "job_target_catalog"
SYNTAX = "job_tree_sitter_ast"
BUILD_UNIT = "native-cmake-0001"

SERVER_C = b'int main(void) { int s = listen(0, 1); int c = accept(s, 0, 0); recv(c, 0, 0, 0); fopen("cfg", "r"); }\n'
CLIENT_C = b"int main(void) { connect(0, 0, 0); recv(0, 0, 0, 0); }\n"
POINTS = [
    {"name": "echo-server", "kind": "executable", "evidence": "CMakeLists.txt:4", "sources": ["server.c"],
     "include_dirs": []},
    {"name": "echo-client", "kind": "executable", "evidence": "CMakeLists.txt:5", "sources": ["client.c"],
     "include_dirs": []},
]


def _job_config() -> JobConfig:
    base = load_config(ROOT / "appsec-review.toml").jobs[JOB_ID]
    settings = dict(base.settings)
    settings["enabled"] = True
    return replace(base, settings=settings, typed_settings=parse_threat_model_settings(settings))


def _entity(
    kind: EntityKind,
    key: str,
    payload: Mapping[str, Any] | None = None,
    *,
    name: str | None = None,
    text: str = "",
    location: SourceLocation | None = None,
) -> EntityRecord:
    return EntityRecord(
        LogicalIdentity.derive(kind, SNAPSHOT, {"unit": key}),
        key,
        name or key,
        text,
        payload or {},
        location,
    )


def _build_unit(points: Sequence[Mapping[str, Any]] = POINTS) -> EntityRecord:
    return _entity(
        EntityKind.BUILD_ACTION,
        BUILD_UNIT,
        {
            "build_unit_id": BUILD_UNIT,
            "root": ".",
            "family": "native",
            "build_system": "cmake",
            "build_points": list(points),
        },
        name="cmake",
    )


def _syntax_calls() -> list[EntityRecord]:
    sources = (
        ("server.c", SERVER_C, ("listen", "accept", "recv", "fopen")),
        ("client.c", CLIENT_C, ("connect", "recv")),
    )
    nodes: list[EntityRecord] = []
    for filename, data, callees in sources:
        digest = hashlib.sha256(data).hexdigest()
        for index, callee in enumerate(callees, start=1):
            start = data.index(callee.encode("ascii"))
            location = SourceLocation(
                SNAPSHOT, filename, digest, start, start + len(callee), 1, 1, start + 1,
                start + len(callee) + 1, {}, "unit", 1.0,
            )
            nodes.append(
                _entity(
                    EntityKind.AST_NODE,
                    f"{filename}:{index}:{callee}",
                    {
                        "schema": "appsec-review/tree-sitter-normalizer/1",
                        "grammar_native_type": "call_expression",
                        "language": "c",
                        "syntax_only": True,
                        "build_unit_id": BUILD_UNIT,
                        "syntax": {
                            "category": "call_expression",
                            "written_name": callee,
                            "enclosing_definition": None,
                            "syntactic_qualifiers": [],
                            "resolution": "unresolved",
                        },
                    },
                    name="call_expression",
                    text=f"call_expression {callee}",
                    location=location,
                )
            )
    return nodes


class SyntheticAttempt:
    def __init__(self, tmp_path: Path) -> None:
        self.repo_root = ROOT
        self.run_root = tmp_path / "runs" / RUN_ID
        self.attempt_root = self.run_root / "jobs" / JOB_ID / "default" / ATTEMPT_ID
        self.attempt_root.mkdir(parents=True, exist_ok=True)
        self.pins: dict[str, str] = {}
        self._shard_seq = 0
        self._job_config = _job_config()

    def shard(
        self,
        producer: str,
        index: str,
        shard_id: str,
        entities: Sequence[EntityRecord] = (),
        *,
        attempt_id: str = "attempt_0001",
    ) -> IndexIdentity:
        self._shard_seq += 1
        fingerprint = hashlib.sha256(f"{producer}/{index}/{shard_id}/{self._shard_seq}".encode()).hexdigest()
        path = self.run_root / "data" / "indices" / index / f"{producer}-{shard_id}-{fingerprint[:8]}.sqlite"
        builder = IndexBuilder(path, name=index, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        records, relations = with_socket_arguments(entities)
        for item in records:
            builder.add_entity(item)
        for relation in relations:
            builder.add_relation(relation)
        builder.add_coverage("unit", "complete")
        sha = builder.build()
        unit = f"index.shard{self._shard_seq}"
        return IndexIdentity(
            index,
            "appsec-review/retrieval-index/2",
            sha,
            fingerprint,
            path.relative_to(self.run_root).as_posix(),
            {"job": producer, "unit": unit},
            (),
            shard_id,
        )

    def accept(self, producer: str, shards: Sequence[IndexIdentity], attempt_id: str = "attempt_0001") -> str:
        manifest = self.run_root / "data" / "indices" / "manifests" / f"{producer}-{attempt_id}.json"
        write_manifest(
            manifest,
            run_id=RUN_ID,
            target_snapshot=SNAPSHOT,
            target_root=self.run_root.parent / "target",
            indexes=shards,
        )
        attempt = self.run_root / "data" / "jobs" / producer / "attempts" / attempt_id
        outputs = {
            item.producer["unit"]: {
                "index_identity": asdict(item),
                "index_manifest": artifact_ref(self.run_root, manifest),
            }
            for item in shards
        }
        handoff = attempt / "handoff.json"
        atomic_json(
            handoff,
            {
                "run_id": RUN_ID,
                "job_id": producer,
                "attempt_id": attempt_id,
                "status": "ACCEPTED",
                "completion_status": "succeeded",
                "coverage": {"disposition": "complete", "gap_count": 0},
                "source_fingerprint": SNAPSHOT,
                "outputs": outputs,
                "artifacts": [artifact_ref(self.run_root, self.run_root / item.relative_path) for item in shards],
            },
        )
        digest = file_sha256(handoff)
        atomic_json(
            self.run_root / "data" / "jobs" / producer / "latest.json",
            {
                "handoff_path": handoff.relative_to(self.run_root).as_posix(),
                "handoff_sha256": digest,
            },
        )
        self.pins[producer] = digest
        return digest

    def accept_syntax(self, nodes: Sequence[EntityRecord] | None = None) -> IndexIdentity:
        shard = self.shard(SYNTAX, "analysis", "ts-c", _syntax_calls() if nodes is None else nodes)
        self.accept(SYNTAX, [shard])
        return shard

    def job_context(self) -> JobContext:
        return JobContext(
            run_id=RUN_ID,
            attempt_id=ATTEMPT_ID,
            trigger="unit",
            repository_root=self.repo_root,
            run_root=self.run_root,
            attempt_root=self.attempt_root,
            metadata_root=self.attempt_root,
            orchestration={"driver": "unit"},
            config=self._job_config,
            events=EventLog(self.attempt_root / "events.jsonl"),
            source_fingerprint=SNAPSHOT,
            evidence_target_snapshot=SNAPSHOT,
            produces=PRODUCES,
            consumes=CONSUMES,
        )


def _published(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(os, "fsync", lambda _: None)
    attempt = SyntheticAttempt(tmp_path)
    component = _entity(EntityKind.COMPONENT, "component-root", {"component_id": "component-root", "root": "."})
    calls = _syntax_calls()
    sources = [
        _entity(EntityKind.SOURCE_FILE, path, location=next(c.location for c in calls if c.location.path == path))
        for path in ("client.c", "server.c")
    ]
    catalog = [
        attempt.shard(
            CATALOG,
            index,
            "default",
            [_build_unit()] if index == "build" else [component] if index == "components"
            else sources if index == "source" else (),
        )
        for index in ("analysis", "build", "components", "documents", "source")
    ]
    attempt.accept(CATALOG, catalog)
    syntax = attempt.accept_syntax(calls)
    ctx = attempt.job_context()
    execution = build_job().handler(ctx)
    doc_paths = (
        ctx.output_file(GENERATED_DFD, "dfd.json"),
        ctx.output_file(GENERATED_THREAT_MODEL, "threat-model.json"),
        ctx.output_file(GENERATED_MODEL_EVIDENCE, "evidence.json"),
        ctx.output_file(THREAT_MODEL_DOCUMENTS, "result.json"),
    )
    docs = [json.loads(p.read_bytes()) for p in doc_paths]
    validate_documents(*docs)
    atomic_json(attempt.attempt_root / "result.json", execution)
    atomic_json(
        attempt.attempt_root / "status.json",
        {
            "schema": "appsec-review/instance-status/1",
            "run_id": RUN_ID,
            "job_id": JOB_ID,
            "instance": "default",
            "attempt_id": ATTEMPT_ID,
            "terminal_status": "SUCCEEDED",
            "source_fingerprint": SNAPSHOT,
        },
    )
    cur = attempt.attempt_root.parent / "current"
    if cur.is_symlink() or cur.exists():
        cur.unlink()
    cur.symlink_to(ATTEMPT_ID)
    state = threat_model_status(attempt.run_root)
    assert state["status"] == "accepted"
    return attempt, docs, state, [*catalog, syntax], component, sources, ctx


def test_canonical_handler_documents_survive_index_publication_and_retrieval(tmp_path: Path, monkeypatch) -> None:
    attempt, (dfd, model, _, _), state, catalog, component, sources, _ = _published(tmp_path, monkeypatch)
    shards = ShardSet(attempt.run_root, [asdict(s) for s in catalog])
    rule = product_rule("threat_boundaries")
    selected = rule.select(shards)
    product = ProductContext(attempt.run_root, SNAPSHOT, shards, {}, {}, {}, 100, rule.version, threat_model=state)
    derived = rule.build(product, selected)
    by_id = {
        row.payload["result"]["boundary_id"]: row
        for row in derived.entities
        if row.payload["fact_type"] == "threat_boundary"
    }
    assert set(by_id) == {boundary["id"] for boundary in dfd["boundaries"]}
    assert model["threats"] and model["entry_points"]
    schema = json.loads((ROOT / "docs/schemas/indexing/threat-boundary-index.schema.json").read_text())
    for boundary in dfd["boundaries"]:
        row = by_id[boundary["id"]]
        result = row.payload["result"]
        jsonschema.validate(result, schema)
        assert result["element_ids"] == boundary["inside"]
        assert result["component_ids"] == ["component-root"]
        expected = {t["id"] for t in model["threats"] if boundary["id"] in t["boundary_ids"]}
        assert result["threat_count"] == len(expected)
        assert [t["threat_id"] for t in result["threats"]] == sorted(expected)[:16]
        assert {e["entry_point_id"] for e in result["entry_points"]} == {
            e["id"] for e in model["entry_points"] if e["process"] in boundary["inside"]
        }
        assert result["authority"] == "routing_context"
        assert {t["severity"] for t in result["threats"]} <= {"unspecified"}
        assert result["source_paths"]
        targets = {r.target_id for r in derived.relations if r.source_id == row.identity.value}
        assert component.identity.value in targets
        assert any(source.identity.value in targets for source in sources)
    assert not any("unassigned_threat" in gap for gap in derived.gaps)
    published = publish_derived(
        attempt.run_root,
        index="precomputed",
        shard_id="precomputed-threat_boundaries",
        job_id="job_review_data_indexing",
        unit_id="precompute.threat_boundaries",
        rule=rule.query_set,
        rule_version=rule.version,
        snapshot=SNAPSHOT,
        producer={"query_set": rule.query_set},
        inputs={"generated": state["handoff_sha256"], "shards": ShardSet.identities(selected)},
        build=lambda: derived,
    )
    index = IndexIdentity(**published["index_identity"])
    manifest = attempt.run_root / "data" / "indices" / "manifests" / "threat-projection.json"
    write_manifest(
        manifest,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=attempt.run_root.parent / "target",
        indexes=[*catalog, index],
    )
    handoff = attempt.run_root / "data" / "jobs" / "fixture" / "attempts" / ATTEMPT_ID / "handoff.json"
    write_fixture_handoff(
        attempt.run_root,
        handoff,
        {
            "job_id": "fixture",
            "source_fingerprint": SNAPSHOT,
            "artifacts": [artifact_ref(attempt.run_root, manifest)],
            "outputs": {},
        },
    )
    atomic_json(
        attempt.run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": RUN_ID,
            "handoff_path": handoff.relative_to(attempt.run_root).as_posix(),
            "handoff_sha256": file_sha256(handoff),
            "manifest_path": manifest.relative_to(attempt.run_root).as_posix(),
            "manifest_sha256": file_sha256(manifest),
        },
    )
    core = RetrievalCore(attempt.run_root.parent, RUN_ID)
    for bid, row in by_id.items():
        returned, = core.query_threat_boundaries(boundary_id=bid)["results"]
        assert returned["payload"]["result"] == row.payload["result"]
        assert core.query_threat_boundaries(
            boundary_id=bid, path=row.payload["result"]["source_paths"][0]
        )["results"]
        assert core.query_threat_boundaries(boundary_id=bid, subject=component.identity.value)["results"]


def _add_gap_record(attempt_root: Path) -> None:
    (attempt_root / "gaps.jsonl").write_text(json.dumps(producer_gap(
        GapCode.PRODUCER_REPORTED_GAP, "publication lost two documents")) + "\n")


def _mark_unit_degraded(attempt_root: Path) -> None:
    result = json.loads((attempt_root / "result.json").read_bytes())
    atomic_json(attempt_root / "result.json", {
        **result, "degraded_units": ["publish.documents"], "gaps": ["publication lost two documents"]})


@pytest.mark.parametrize("degrade, unit", [(_add_gap_record, ""), (_mark_unit_degraded, "publish.documents")])
def test_a_degraded_publication_is_reported_and_the_model_is_still_used(
    tmp_path: Path, monkeypatch, degrade, unit: str
) -> None:
    attempt, (dfd, _, _, _), complete, catalog, _, _, _ = _published(tmp_path, monkeypatch)
    degrade(attempt.attempt_root)
    clear_handoff_memo()
    state = threat_model_status(attempt.run_root)
    assert state["status"] == "degraded"
    assert "incomplete" in state["gaps"][0] and unit in state["gaps"][0]
    assert state["gaps"][1:] == ["publication lost two documents", *complete["gaps"]]

    shards = ShardSet(attempt.run_root, [asdict(s) for s in catalog])
    rule = product_rule("threat_boundaries")
    product = ProductContext(attempt.run_root, SNAPSHOT, shards, {}, {}, {}, 100, rule.version, threat_model=state)
    derived = rule.build(product, rule.select(shards))
    rows = [row for row in derived.entities if row.payload["fact_type"] == "threat_boundary"]
    assert {row.payload["result"]["boundary_id"] for row in rows} == {boundary["id"] for boundary in dfd["boundaries"]}
    assert any("the generated threat model is incomplete" in gap for gap in derived.gaps)
    assert all("the generated threat model is incomplete" in json.dumps(row.payload) for row in rows)


def test_source_ownership_requires_digest_and_citations_require_admitted_shards(tmp_path: Path, monkeypatch) -> None:
    attempt, _, state, catalog, _, sources, _ = _published(tmp_path, monkeypatch)
    wrong_sources = [replace(s, location=replace(s.location, file_sha256="d" * 64)) for s in sources]
    replacement = attempt.shard(CATALOG, "source", "default", wrong_sources, attempt_id="attempt_0002")
    retained = [s for s in catalog if s.producer["job"] == CATALOG and s.name != "source"]
    attempt.accept(CATALOG, [*retained, replacement], attempt_id="attempt_0002")
    shards = ShardSet(attempt.run_root, [asdict(s) for s in (*retained, replacement)])
    rule = product_rule("threat_boundaries")
    product = ProductContext(attempt.run_root, SNAPSHOT, shards, {}, {}, {}, 100, rule.version, threat_model=state)
    derived = rule.build(product, rule.select(shards))
    assert all(
        row.payload["result"]["source_paths"]
        for row in derived.entities
        if row.payload["fact_type"] == "threat_boundary"
    )
    assert not {s.identity.value for s in wrong_sources} & {r.target_id for r in derived.relations}
    assert not any(r.target_id.startswith("asr:ast_node:") for r in derived.relations)
    assert any("citation_unavailable:" in gap for gap in derived.gaps)


def test_schema_valid_threat_membership_is_retained_in_every_declared_boundary(tmp_path: Path) -> None:
    from tests.test_threat_model_documents import documents, plains

    dfd, model, evidence, result = plains(documents())
    threat = model["threats"][0]
    boundary_ids = sorted(b["id"] for b in dfd["boundaries"])[:2]
    assert len(boundary_ids) == 2
    threat["boundary_ids"] = boundary_ids
    validate_documents(dfd, model, evidence, result)
    rule = product_rule("threat_boundaries")
    shards = ShardSet(tmp_path, ())
    context = ProductContext(
        tmp_path,
        SNAPSHOT,
        shards,
        {},
        {},
        {},
        100,
        rule.version,
        threat_model={"status": "accepted", "dfd": dfd, "threat_model": model},
    )
    derived = rule.build(context, ())
    for boundary_id in boundary_ids:
        row, = [r.payload["result"] for r in derived.entities if r.payload["result"].get("boundary_id") == boundary_id]
        assert threat["id"] in {t["threat_id"] for t in row["threats"]}


def test_admitted_generated_artifact_tampering_is_not_projection_absence(tmp_path: Path, monkeypatch) -> None:
    attempt, _, _, _, _, _, ctx = _published(tmp_path, monkeypatch)
    path = ctx.output_file(GENERATED_THREAT_MODEL, "threat-model.json")
    path.chmod(0o644)
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises((UpstreamIntegrityError, ValueError)):
        threat_model_status(attempt.run_root)
