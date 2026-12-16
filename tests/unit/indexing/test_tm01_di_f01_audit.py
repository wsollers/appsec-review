"""Focused unit regressions for Stream B Item 9: TM-01 (v1/v2 threat model indexing) and DI-F01."""

from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

import jsonschema

from appsec_review.document_issues import DRIFT_SCHEMA, analyze_api_spec_drift
from appsec_review.indexing import products
from appsec_review.indexing.store import ShardSet
from appsec_review.indexing.target_documents import collect_target_documents
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.threat_model.assemble import assemble
from appsec_review.threat_model.contract import (
    Asset,
    AssetKind,
    AssetSensitivity,
    Assumption,
    AssumptionCategory,
    AssumptionState,
    Basis,
    ControlAssessment,
    ControlAssessmentState,
    ElementKind,
    ExpectedControl,
    Fact,
    FactKind,
    Interaction,
    LaneResult,
    Limits,
    Mitigation,
    MitigationState,
    Origin,
    PieceKind,
    Publication,
    Role,
    RoleKind,
    SecurityProperty,
    SourceSpan,
    SystemPiece,
    TrustLevel,
    cite,
    element_id,
     EvidenceRecord,
)
from appsec_review.threat_model.documents import build_documents, plain
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.threats import bind_boundary_controls, enumerate_threats
from appsec_review.threat_model.validate import validate_documents
from tests.handoff_fixture import write_fixture_handoff


ROOT = Path(__file__).resolve().parents[3]
RUN_ID = "2026-12-16-0901"
SNAPSHOT = "target-sha256:" + "a" * 64


def _build_shard(
    run_root: Path,
    name: str,
    shard_id: str,
    producer_job: str,
    entities: Sequence[EntityRecord],
) -> IndexIdentity:
    fp = index_fingerprint(
        name=name,
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"sha256": hashlib.sha256(f"{name}:{shard_id}".encode()).hexdigest()}],
        tool_identity={"job": producer_job, "shard": shard_id},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    db_path = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
    builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
    for ent in entities:
        builder.add_entity(ent)
    builder.add_coverage(shard_id, "complete", None)
    sha = builder.build()
    return IndexIdentity(
        name,
        "appsec-review/retrieval-index/2",
        sha,
        fp,
        db_path.relative_to(run_root).as_posix(),
        {"job": producer_job, "unit": f"index.{shard_id}"},
        (),
        shard_id,
    )


def test_tm01_v2_contract_threat_model_preserves_all_threats_flows_assets_mitigations_and_ownership(
    tmp_path: Path,
) -> None:
    tb_schema = json.loads((ROOT / "docs/schemas/indexing/threat-boundary-index.schema.json").read_text("utf-8"))
    run_root = tmp_path / "runs" / RUN_ID
    ref = load_reference(ROOT)
    limits = Limits()

    srv_bytes = b'int handle_req(int fd) { char buf[64]; recv(fd, buf, 64, 0); sqlite3_exec(0, buf, 0, 0, 0); return 0; }\n'
    auth_bytes = b'int check_guard(int fd) { return verify_token(fd); }\n'
    srv_sha = hashlib.sha256(srv_bytes).hexdigest()
    auth_sha = hashlib.sha256(auth_bytes).hexdigest()

    src_srv = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/server.c", "sha256": srv_sha}),
        "src/server.c",
        "src/server.c",
        srv_bytes.decode("utf-8"),
        {"path": "src/server.c", "language": "C"},
        SourceLocation(SNAPSHOT, "src/server.c", srv_sha, 0, len(srv_bytes), 1, 1, 1, len(srv_bytes), {}, "exact", 1.0),
    )
    src_auth = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/auth.c", "sha256": auth_sha}),
        "src/auth.c",
        "src/auth.c",
        auth_bytes.decode("utf-8"),
        {"path": "src/auth.c", "language": "C"},
        SourceLocation(SNAPSHOT, "src/auth.c", auth_sha, 0, len(auth_bytes), 1, 1, 1, len(auth_bytes), {}, "exact", 1.0),
    )
    comp_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "comp-core"}),
        "comp-core",
        "comp-core",
        "comp-core",
        {"component_id": "comp-core", "root": "src"},
    )
    ast_recv = EntityRecord(
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"site": "recv"}),
        "recv-site",
        "call_expression",
        "recv",
        {"language": "c"},
        SourceLocation(SNAPSHOT, "src/server.c", srv_sha, 39, 43, 1, 1, 40, 44, {}, "exact", 1.0),
    )
    ast_db = EntityRecord(
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"site": "sqlite3_exec"}),
        "db-site",
        "call_expression",
        "sqlite3_exec",
        {"language": "c"},
        SourceLocation(SNAPSHOT, "src/server.c", srv_sha, 61, 73, 1, 1, 62, 74, {}, "exact", 1.0),
    )
    guard_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.GUARD_FACT, SNAPSHOT, {"site": "guard"}),
        "guard-site",
        "guard_fact",
        "verify_token",
        {"kind": "bounds"},
        SourceLocation(SNAPSHOT, "src/auth.c", auth_sha, 26, 42, 1, 1, 27, 43, {}, "exact", 1.0),
    )

    src_shard = _build_shard(run_root, "source", "default", "job_target_catalog", [src_srv, src_auth])
    comp_shard = _build_shard(run_root, "components", "default", "job_target_catalog", [comp_ent])
    ts_shard = _build_shard(run_root, "analysis", "ts-c", "job_tree_sitter_ast", [ast_recv, ast_db])
    cg_shard = _build_shard(run_root, "graph", "cg-c", "job_code_graph_index", [guard_ent])

    ts_pub = Publication("job_tree_sitter_ast", "tree_sitter_ast", "analysis", "ts-c", ts_shard.sha256)
    cg_pub = Publication("job_code_graph_index", "code_graph_facts", "graph", "cg-c", cg_shard.sha256)

    ev_recv = cite(
        EvidenceRecord(
            ast_recv.identity.value, "ast_node", "recv", {}, ts_pub,
            span=SourceSpan("src/server.c", srv_sha, 1, 1, 39, 43),
        ),
        Basis.OBSERVED_SYNTAX,
        "syntax.call.recv",
    )
    ev_db = cite(
        EvidenceRecord(
            ast_db.identity.value, "ast_node", "sqlite3_exec", {}, ts_pub,
            span=SourceSpan("src/server.c", srv_sha, 1, 1, 61, 73),
        ),
        Basis.OBSERVED_SYNTAX,
        "syntax.call.sqlite3_exec",
    )
    ev_guard = cite(
        EvidenceRecord(
            guard_ent.identity.value, "guard_fact", "verify_token", {}, cg_pub,
            span=SourceSpan("src/auth.c", auth_sha, 1, 1, 26, 42),
        ),
        Basis.VERIFIED_SEMANTIC,
        "graph.guard_fact",
    )

    proc_fact = Fact(
        FactKind.PROCESS,
        ["unit-1", "api-server"],
        "api-server",
        Basis.DECLARED,
        (ev_recv,),
        {
            "build_unit_id": "unit-1",
            "artifact_path": "bin/api-server",
            "component_ids": ("comp-core",),
            "source_paths": ("src/server.c",),
            "source_roots": ("src/",),
            "built": True,
        },
    )
    ix_recv = Fact(
        FactKind.INTERACTION,
        ["ix", "recv"],
        "recv",
        Basis.OBSERVED_SYNTAX,
        (ev_recv,),
        {
            "interaction": Interaction.NETWORK_RECEIVE.value,
            "path": "src/server.c",
            "source_class": "network",
            "sink_class": None,
            "callee": "recv",
            "enclosing_symbol": "handle_req",
            "build_unit_id": "unit-1",
            "component_id": "comp-core",
        },
    )
    ix_db = Fact(
        FactKind.INTERACTION,
        ["ix", "db"],
        "sqlite3_exec",
        Basis.OBSERVED_SYNTAX,
        (ev_db,),
        {
            "interaction": Interaction.DATASTORE_QUERY.value,
            "path": "src/server.c",
            "source_class": None,
            "sink_class": "sql",
            "callee": "sqlite3_exec",
            "enclosing_symbol": "handle_req",
            "build_unit_id": "unit-1",
            "component_id": "comp-core",
        },
    )
    mit_hint = Fact(
        FactKind.MITIGATION_HINT,
        ["mit", "auth"],
        "auth-token-check",
        Basis.VERIFIED_SEMANTIC,
        (ev_guard,),
        {
            "control_id": "V2.1.1",
            "mitigation_kind": "token_guard",
            "path": "src/server.c",
            "summary": "Token check observed in auth module",
        },
    )

    assembly = assemble([LaneResult((proc_fact, ix_recv, ix_db))], ref, limits)
    assembly = bind_boundary_controls(assembly, (mit_hint,), limits)
    store_el = next(e for e in assembly.elements if e.kind is ElementKind.DATA_STORE)
    proc_el = next(e for e in assembly.elements if e.kind is ElementKind.PROCESS)
    boundary = assembly.boundaries[0]
    ep = assembly.entry_points[0]
    actor = assembly.actors[0]

    asset = Asset(
        element_id("asset", ["orders-db", store_el.id]),
        "Customer orders SQLite store",
        (store_el.id,),
        Basis.OBSERVED_SYNTAX,
        (ev_db,),
        asset_kind=AssetKind.APPLICATION_DATA,
        sensitivity=AssetSensitivity.CONFIDENTIAL,
        cia_concerns=(SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY),
    )
    role = Role(
        element_id("actor", ["role", "remote-client"]),
        "Remote network caller",
        RoleKind.UNAUTHENTICATED_EXTERNAL,
        TrustLevel.UNTRUSTED,
        "Unauthenticated peer sending TCP packets",
        (actor.id,),
        (ep.id,),
        (boundary.id,),
        (),
        Basis.DERIVED,
        (ev_recv,),
    )
    assumption = Assumption(
        element_id("unk", ["asmp", boundary.id]),
        AssumptionCategory.TRUST_BOUNDARY,
        AssumptionState.UNVERIFIED_STATIC_SCOPE,
        "TLS termination is handled upstream",
        "No TLS handshake observed in binary",
        "Plaintext network sniffing",
        "Inspect ingress proxy config",
        (boundary.id,),
        (),
        Basis.DERIVED,
        (ev_recv,),
    )
    assembly = replace(assembly, assets=(asset,), roles=(role,), assumptions=(assumption,))
    threats, gaps = enumerate_threats(assembly, ref, limits)
    assert threats

    # Upgrade one flow threat with an explicit ControlAssessment + Mitigation citation to verify v2 mitigation/control refs
    flow_threat = next(t for t in threats if t.flow_ids)
    mit_evs = tuple(sorted({ev.ref: ev for ev in (flow_threat.evidence[0], ev_guard)}.values(), key=lambda x: x.ref))
    assessed_ctrl = ControlAssessment(
        ExpectedControl(
            "owasp-asvs-5.0",
            hashlib.sha256(b"asvs").hexdigest(),
            "V1.2.1",
            "FM-INPUT-VALIDATION",
        ),
        ControlAssessmentState.PARTIALLY_SUPPORTED,
        "Token validation helper present in auth.c",
        tuple(ev.ref for ev in mit_evs),
        "Verify check_guard is called on every handle_req path.",
        "Security reviewer",
    )
    upgraded_flow_threat = replace(
        flow_threat,
        mitigation=Mitigation(MitigationState.PARTIALLY_MITIGATED, mit_evs),
        control_assessments=(assessed_ctrl,),
    )
    threats = tuple(
        sorted(
            (upgraded_flow_threat if t.id == flow_threat.id else t for t in threats),
            key=lambda item: item.id,
        )
    )

    piece = SystemPiece(
        element_id("proc", ["piece", "api-ingress"]),
        "api-ingress",
        PieceKind.API_INGRESS,
        "API Ingress",
        "Network socket ingress and query execution",
        (proc_el.id, store_el.id),
        tuple(f.id for f in assembly.flows),
        (boundary.id,),
        (ep.id,),
        (asset.id,),
        (role.id,),
        (assumption.id,),
        tuple(t.id for t in threats),
        Basis.DERIVED,
        (ev_recv,),
    )
    assembly = replace(assembly, pieces=(piece,))

    docs = build_documents(Origin(RUN_ID, "attempt_0001", SNAPSHOT, ref.sha256s), assembly, threats, (), gaps)
    dfd_plain, tm_plain, ev_plain, res_plain = (
        plain(docs.dfd),
        plain(docs.threat_model),
        plain(docs.evidence),
        plain(docs.result),
    )
    validate_documents(dfd_plain, tm_plain, ev_plain, res_plain)

    all_shards = [asdict(s) for s in (src_shard, comp_shard, ts_shard, cg_shard)]
    shard_set = ShardSet(run_root, all_shards)
    rule = products.product_rule("threat_boundaries")
    ctx = products.ProductContext(
        run_root=run_root,
        snapshot=SNAPSHOT,
        shards=shard_set,
        links={},
        feeds={},
        owasp={},
        max_facts=100,
        rule_version=rule.version,
        threat_model={
            "status": "accepted",
            "handoff_sha256": "f" * 64,
            "dfd": dfd_plain,
            "threat_model": tm_plain,
            "evidence": ev_plain,
            "gaps": [],
        },
    )
    derived = rule.build(ctx, rule.select(shard_set))
    assert not any("unassigned_threat" in g for g in derived.gaps)
    assert not any("unassigned_entry_point" in g for g in derived.gaps)

    tb_entities = [e for e in derived.entities if e.payload["fact_type"] == "threat_boundary"]
    assert len(tb_entities) == 1
    res = tb_entities[0].payload["result"]
    jsonschema.validate(instance=res, schema=tb_schema)

    assert res["boundary_id"] == boundary.id
    assert res["element_ids"] == [proc_el.id]
    assert res["component_ids"] == ["comp-core"]
    assert set(res["source_paths"]) == {"src/auth.c", "src/server.c"}
    assert res["threat_count"] == len(tm_plain["threats"])
    assert res["entry_point_count"] == len(tm_plain["entry_points"])
    assert res["flow_count"] == 1
    assert res["cross_boundary_flows"][0]["protocol"] == Interaction.NETWORK_RECEIVE.value
    assert ev_guard.ref in res["evidence_refs"]
    assert any(t["title"].startswith("partially_mitigated:") for t in res["threats"])

    rel_targets = {
        r.target_id
        for r in derived.relations
        if r.source_id == tb_entities[0].identity.value and r.kind == RelationKind.DERIVED_FROM
    }
    assert comp_ent.identity.value in rel_targets
    assert src_srv.identity.value in rel_targets
    assert src_auth.identity.value in rel_targets


def test_tm01_v1_and_alternate_keys_index_without_dropping_threats_or_flows(tmp_path: Path) -> None:
    tb_schema = json.loads((ROOT / "docs/schemas/indexing/threat-boundary-index.schema.json").read_text("utf-8"))
    v1_dfd = {
        "components": [
            {"id": "comp:web", "kind": "process", "component_id": "web-ui", "source_paths": ["web/app.py"]},
            {"id": "comp:db", "kind": "data_store", "component_id": "db-layer", "source_paths": ["db/store.py"]},
        ],
        "trust_boundaries": [
            {"boundary_id": "tb:edge", "name": "Public Edge", "trust_level": "network", "members": ["comp:web"]},
        ],
        "data_flows": [
            {"flow_id": "flow:http", "from": "ext:user", "to": "comp:web", "interaction": "http_request_handle", "boundaries": ["tb:edge"]},
            {"flow_id": "flow:sql", "from": "comp:web", "to": "comp:db", "interaction": "datastore_query"},
        ],
    }
    v1_tm = {
        "entrypoints": [
            {"entry_point_id": "ep:login", "element_id": "comp:web", "name": "login", "kind": "http_request_handle"},
        ],
        "assets": [
            {"asset_id": "asset:creds", "holders": ["comp:db"]},
        ],
        "mitigations": [
            {"threat_id": "threat:sqli", "state": "partially_mitigated", "evidence": [{"ref": "ev:0000000000000001"}]},
        ],
        "stride_threats": [
            {"threat_id": "threat:spoof", "stride_category": "spoofing", "title": "Spoofed login", "flow_id": "flow:http"},
            {"threat_id": "threat:sqli", "stride_category": "tampering", "title": "SQL injection on store", "asset_id": "asset:creds"},
        ],
    }
    rule = products.product_rule("threat_boundaries")
    ctx = products.ProductContext(
        run_root=tmp_path,
        snapshot=SNAPSHOT,
        shards=ShardSet(tmp_path, ()),
        links={},
        feeds={},
        owasp={},
        max_facts=50,
        rule_version=rule.version,
        threat_model={"status": "accepted", "dfd": v1_dfd, "threat_model": v1_tm, "gaps": []},
    )
    derived = rule.build(ctx, ())
    assert not any("unassigned_threat" in g for g in derived.gaps)
    tb_rows = [e.payload["result"] for e in derived.entities if e.payload["fact_type"] == "threat_boundary"]
    assert len(tb_rows) == 1
    row = tb_rows[0]
    jsonschema.validate(instance=row, schema=tb_schema)
    assert row["boundary_id"] == "tb:edge"
    assert {t["threat_id"] for t in row["threats"]} == {"threat:spoof", "threat:sqli"}
    assert row["entry_point_count"] == 1
    assert row["flow_count"] == 1
    assert row["cross_boundary_flows"][0]["protocol"] == "http_request_handle"
    assert set(row["component_ids"]) == {"db-layer", "web-ui"}
    assert set(row["source_paths"]) == {"db/store.py", "web/app.py"}
    assert "ev:0000000000000001" in row["evidence_refs"]


def test_di_f01_ingests_canonical_target_catalog_and_variant_document_shapes(tmp_path: Path) -> None:
    drift_schema = json.loads((ROOT / "docs/schemas/document-issues/document-drift-issue.schema.json").read_text("utf-8"))
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    (run_root / "data" / "jobs" / "fixture" / "attempts" / "attempt_0001").mkdir(parents=True)
    target = tmp_path / "target"
    target.mkdir(parents=True)

    py_src = '@app.get("/v1/items")\ndef get_items():\n    return []\n@app.post("/v1/undocumented")\ndef create_hidden():\n    return {}\n'
    openapi_a = (
        "openapi: 3.0.3\n"
        "paths:\n"
        "  /v1/items:\n"
        "    get:\n"
        "      security:\n"
        "        - bearerAuth: []\n"
    )
    openapi_b = (
        "openapi: 3.0.3\n"
        "paths:\n"
        "  /v1/ghost:\n"
        "    delete:\n"
        "      summary: declared via kind/chunks shape\n"
    )

    src_path = target / "src" / "api.py"
    src_path.parent.mkdir(parents=True, exist_ok=True)
    src_path.write_text(py_src, encoding="utf-8")
    src_sha = file_sha256(src_path)
    src_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/api.py", "sha256": src_sha}),
        "src/api.py",
        "src/api.py",
        py_src,
        {"path": "src/api.py", "language": "Python"},
        SourceLocation(SNAPSHOT, "src/api.py", src_sha, 0, src_path.stat().st_size, 1, 6, 1, 1, {}, "exact", 1.0),
    )

    spec_a = target / "specs" / "openapi.yaml"
    spec_a.parent.mkdir(parents=True, exist_ok=True)
    spec_a.write_text(openapi_a, encoding="utf-8")
    spec_a_sha = file_sha256(spec_a)

    # Canonical job_target_catalog collector output -> EntityRecord
    collected = collect_target_documents(
        target, SNAPSHOT, [{"path": "specs/openapi.yaml", "sha256": spec_a_sha, "kind": "openapi"}]
    )
    doc_entities: list[EntityRecord] = []
    for rec in collected.records:
        did = LogicalIdentity.derive(EntityKind.DOCUMENT_RECORD, SNAPSHOT, {"record_id": rec["id"]})
        loc = SourceLocation(SNAPSHOT, rec["path"], rec["file_sha256"], 0, spec_a.stat().st_size, rec["line"], rec["end_line"], 1, 1, {}, "exact", 1.0)
        doc_entities.append(
            EntityRecord(
                did,
                rec["id"],
                rec["text"],
                rec["text"],
                {
                    "record_type": "target_document",
                    "document_kind": rec["kind"],
                    "subtype": rec["subtype"],
                    "authority": rec["authority"],
                    "fields": rec["fields"],
                },
                loc,
            )
        )

    # Variant catalog document record using path + media_type + chunks + text (no legacy format/document_class)
    spec_b = target / "contracts" / "service-spec.yaml"
    spec_b.parent.mkdir(parents=True, exist_ok=True)
    spec_b.write_text(openapi_b, encoding="utf-8")
    spec_b_sha = file_sha256(spec_b)
    doc_entities.append(
        EntityRecord(
            LogicalIdentity.derive(EntityKind.DOCUMENT_RECORD, SNAPSHOT, {"record_id": "variant-chunks-doc"}),
            "variant-chunks-doc",
            "contracts/service-spec.yaml",
            openapi_b,
            {
                "path": "contracts/service-spec.yaml",
                "sha256": spec_b_sha,
                "category": "specification",
                "doc_type": "api_contract",
                "media_type": "application/vnd.oai.openapi+yaml",
                "chunks": [{"start_line": 1, "end_line": 6, "text": openapi_b}],
                "text": openapi_b,
            },
            None,
        )
    )

    index_values: list[IndexIdentity] = [
        _build_shard(run_root, "source", "src-cat", "job_target_catalog", [src_ent]),
        _build_shard(run_root, "documents", "doc-cat", "job_target_catalog", doc_entities),
    ]
    manifest_path = run_root / "data" / "indices" / "manifests" / "fixture.json"
    write_manifest(manifest_path, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=index_values)
    mart = {
        "path": manifest_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest_path),
        "size_bytes": manifest_path.stat().st_size,
    }
    handoff_path = run_root / "data" / "jobs" / "fixture" / "attempts" / "attempt_0001" / "handoff.json"
    write_fixture_handoff(
        run_root,
        handoff_path,
        {"status": "ACCEPTED", "job_id": "fixture", "attempt_id": "attempt_0001", "artifacts": [mart], "outputs": {}},
    )
    atomic_json(
        run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": RUN_ID,
            "handoff_path": handoff_path.relative_to(run_root).as_posix(),
            "handoff_sha256": file_sha256(handoff_path),
            "manifest_path": mart["path"],
            "manifest_sha256": mart["sha256"],
        },
    )

    core = RetrievalCore(runs, RUN_ID)
    drift = analyze_api_spec_drift(core)
    assert drift["schema"] == DRIFT_SCHEMA
    jsonschema.validate(instance=drift, schema=drift_schema)
    assert drift["specs_parsed"] == 2
    by_kind_route = {(m["drift_kind"], m["method"], m["route"]) for m in drift["mismatches"]}
    assert ("missing_auth_middleware", "GET", "/v1/items") in by_kind_route
    assert ("unmapped_declared_operation", "DELETE", "/v1/ghost") in by_kind_route
    assert ("undocumented_route", "POST", "/v1/undocumented") in by_kind_route
