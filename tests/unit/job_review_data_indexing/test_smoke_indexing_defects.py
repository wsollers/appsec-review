"""Focused regression tests for the 6 causal defects in job_review_data_indexing (Fix-015)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from appsec_review.indexing import fts_worker, inventory, links, products
from appsec_review.indexing.products import ProductContext, ShardSet
from appsec_review.indexing.sast import AcceptedShards, build_scanner_correlation
from appsec_review.jobs.job_artifact_indexing.job import _finish_shard
from appsec_review.jobs.job_review_data_indexing.job import _fts_catalog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    LogicalIdentity,
    SourceLocation,
    index_fingerprint,
)
from appsec_review.retrieval.model import sanitize_producer_data
from appsec_review.retrieval.observations import classify, normalize_reported_severity
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.review.lead_families import _compare_correlation_audit
from appsec_review.storage import atomic_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "target-sha256:" + "a" * 64


def _loc(path: str, file_char: str, line: int) -> SourceLocation:
    return SourceLocation(SNAPSHOT, path, file_char * 64, 0, 10, line, line, 1, 1, {}, "exact", 1.0)


def _ent(
    kind: EntityKind,
    native_id: str,
    name: str,
    payload: dict[str, Any],
    location: SourceLocation | None = None,
) -> EntityRecord:
    return EntityRecord(
        LogicalIdentity.derive(kind, SNAPSHOT, {"id": native_id}),
        native_id,
        name,
        name,
        payload,
        location,
    )


def _build_test_shard(
    run_root: Path,
    *,
    name: str,
    shard_id: str,
    producer_job: str,
    entities: list[EntityRecord],
    coverage: list[tuple[str, str, str | None]] | None = None,
) -> dict[str, Any]:
    fp = index_fingerprint(
        name=name,
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"shard": shard_id, "job": producer_job}],
        tool_identity={"job": producer_job},
        parser_identity="u/1",
        normalizer_identity="u/1",
        mapping_identity="u/1",
    )
    rel = f"data/indices/{name}/{shard_id}/{fp}.sqlite"
    path = run_root / rel
    builder = IndexBuilder(path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
    for ent in entities:
        builder.add_entity(ent)
    for area, status, gap in coverage or [(shard_id, "complete", None)]:
        builder.add_coverage(area, status, gap)
    sha = builder.build()
    return {
        "name": name,
        "shard_id": shard_id,
        "relative_path": rel,
        "schema": "appsec-review/retrieval-index/2",
        "sha256": sha,
        "fingerprint": fp,
        "target_snapshot": SNAPSHOT,
        "producer": {"job": producer_job, "attempt_id": "attempt_0001"},
    }


# --- Defect 1: sanitize_producer_data false-positive <redacted> corruption ---


def test_sanitize_producer_data_preserves_identifiers_rules_tags_counts_and_list_neighbors() -> None:
    payload = {
        "symbol_name": "AuthorizationPolicy::refreshAccessToken",
        "helper_name": "loadPasswordPolicy",
        "rule_id": "TM.I.environment-secret-exposure",
        "rules": ["TM.I.environment-secret-exposure", "TM.T.request-tampering", "TM.S.credential-replay"],
        "query_sets": ["redacted_secret_exposure", "scanner_correlation", "threat_boundaries"],
        "entry_point": {"kind": "secret_read", "name": "secret_read"},
        "threat_title": "Potential secret read across trust boundary",
        "tags": ["role:authorization", "asset:credentials"],
        "secret_pattern_documents": 0,
        "has_secret_findings": False,
        "query_set_status": {"redacted_secret_exposure": "complete", "scanner_correlation": "complete"},
        "dataset_path": "data/jobs/job_secret_scanning/attempts/attempt_0001/summary.json",
    }
    sanitized = sanitize_producer_data(payload)
    serialized = json.dumps(sanitized)
    assert "<redacted>" not in serialized
    assert sanitized["symbol_name"] == "AuthorizationPolicy::refreshAccessToken"
    assert sanitized["rules"] == [
        "TM.I.environment-secret-exposure",
        "TM.T.request-tampering",
        "TM.S.credential-replay",
    ]
    assert sanitized["query_sets"] == ["redacted_secret_exposure", "scanner_correlation", "threat_boundaries"]
    assert sanitized["secret_pattern_documents"] == 0
    assert sanitized["has_secret_findings"] is False
    assert sanitized["query_set_status"]["redacted_secret_exposure"] == "complete"


def test_sanitize_producer_data_redacts_actual_secrets_cli_flags_and_pem_material() -> None:
    payload = {
        "argv": ["curl", "--token", "super-secret-value-123", "--output", "report.json", "--api-key=live-key-999"],
        "password": "my-super-secret-password",
        "api_key": "sk-1234567890abcdef1234567890abcdef",
        "auth_header": "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig",
        "inline_assign": "client_secret=topsecretvalue987654",
        "gh_pat": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...",
    }
    sanitized = sanitize_producer_data(payload)
    assert sanitized["argv"] == [
        "curl",
        "--token",
        "<redacted>",
        "--output",
        "report.json",
        "--api-key=<redacted>",
    ]
    assert "live-key-999" not in json.dumps(sanitized)
    assert sanitized["password"] == "<redacted>"
    assert sanitized["api_key"] == "<redacted>"
    assert "<redacted>" in sanitized["auth_header"]
    assert "eyJhbGci" not in sanitized["auth_header"]
    assert "<redacted>" in sanitized["inline_assign"]
    assert "topsecretvalue987654" not in sanitized["inline_assign"]
    assert sanitized["gh_pat"] == "<redacted>"
    assert sanitized["pem"] == "<redacted>"


# --- Defect 2: Synthetic STRIDE threats & vendored C code in scanner_correlation ---


def test_scanner_correlation_excludes_stride_and_separates_vendored_dispositions(tmp_path: Path) -> None:
    stride_payload = {
        "schema": "appsec-review/threat-model-observation/1",
        "producer": "threat-model",
        "scanner": "threat-model-stride",
        "rule_id": "TM.I.environment-secret-exposure",
        "category": "information_disclosure",
        "severity": "high",
    }
    assert classify(stride_payload) == "other"

    stride_obs = _ent(
        EntityKind.TOOL_OBSERVATION,
        "obs:stride:1",
        "TM.I.environment-secret-exposure",
        stride_payload,
    )
    first_party_obs = _ent(
        EntityKind.TOOL_OBSERVATION,
        "obs:fp:1",
        "cpp.unsafe-strcpy",
        {
            "scanner": "tool-semgrep",
            "rule_id": "cpp.unsafe-strcpy",
            "category": "source_sast",
            "severity": "high",
            "language": "c++",
        },
        _loc("src/server.cpp", "1", 10),
    )
    vendored_obs = _ent(
        EntityKind.TOOL_OBSERVATION,
        "obs:vend:1",
        "nullPointer",
        {
            "scanner": "tool-cppcheck",
            "rule_id": "nullPointer",
            "category": "source_sast",
            "severity": "high",
            "language": "c",
        },
        _loc("third_party/zlib/inflate.c", "2", 40),
    )
    stride_shard = _build_test_shard(
        tmp_path,
        name="observations",
        shard_id="threat-model-stride",
        producer_job="job_threat_model_generation",
        entities=[stride_obs],
    )
    sast_shard = _build_test_shard(
        tmp_path,
        name="observations",
        shard_id="semgrep-cppcheck",
        producer_job="job_evidence_collection",
        entities=[first_party_obs, vendored_obs],
    )
    dispositions = SourceDispositions.from_mapping({"vendored": ["third_party/**"], "test": ["tests/**"]})
    syntax = {
        "files": {
            "src/server.cpp": {"component_id": "component:0001", "language": "c++", "suppressions": ()},
            "third_party/zlib/inflate.c": {"component_id": "component:0001", "language": "c", "suppressions": ()},
        }
    }
    accepted = AcceptedShards(tmp_path, [stride_shard, sast_shard], SNAPSHOT)
    corr = build_scanner_correlation(
        accepted, syntax, [], {"menu_partition_size": 50}, "1", source_dispositions=dispositions
    )

    leads = {f.result["observation_id"]: f.result for f in corr.facts if f.fact_type == "lead"}
    assert stride_obs.identity.value not in leads
    assert len(leads) == 2

    fp_lead = leads[first_party_obs.identity.value]
    assert fp_lead["source_disposition"] == "first_party"
    assert fp_lead["in_review_scope"] is True
    assert fp_lead["component_id"] == "component:0001"

    vend_lead = leads[vendored_obs.identity.value]
    assert vend_lead["source_disposition"] == "vendored"
    assert vend_lead["in_review_scope"] is False
    assert vend_lead["component_id"] == "disposition:vendored"

    comp_menus = [f for f in corr.facts if f.fact_type == "menu" and f.result["component_id"] == "component:0001"]
    assert len(comp_menus) == 1
    assert [m["observation_id"] for m in comp_menus[0].result["members"]] == [first_party_obs.identity.value]

    audit_fact = next(f for f in corr.facts if f.fact_type == "audit")
    sast_classified = {
        row.identity: normalize_reported_severity(row.payload)["value"]
        for row in accepted.entities([stride_shard, sast_shard], ("tool_observation",))
        if classify(row.payload) == "source_sast"
    }
    _compare_correlation_audit(audit_fact.result, sast_classified)

    # Fallback scanner_correlation product builder also filters STRIDE + vendored when configured.
    shards = ShardSet(tmp_path, (stride_shard, sast_shard))
    pctx = ProductContext(
        tmp_path, SNAPSHOT, shards, {}, {}, {}, 1000, "1", "disabled", source_dispositions=dispositions
    )
    rule = products.product_rule("scanner_correlation")
    fb = rule.build(pctx, rule.select(shards))
    assert len(fb.entities) == 1
    assert fb.counts.get("excluded_vendored_observations") == 1


# --- Defect 3: precomputed/document_context route join ---


def test_document_context_joins_openapi_prefix_placeholders_and_concrete_slots(tmp_path: Path) -> None:
    def _doc_rec(idx: int, doc_kind: str, subtype: str, method: str, route: str, **extra: Any) -> EntityRecord:
        return _ent(
            EntityKind.DOCUMENT_RECORD,
            f"doc:{idx}:{doc_kind}:{method}:{route}",
            f"{doc_kind} {method} {route}",
            {"record_type": "target_document", "document_kind": doc_kind, "subtype": subtype, "fields": {"method": method, "route": route, **extra}},
            _loc("docs/openapi.yaml", "3", idx),
        )

    records = [
        _doc_rec(1, "openapi", "operation", "GET", "/api/achievements"),
        _doc_rec(2, "openapi", "operation", "GET", "/api/saves/{slot}"),
        _doc_rec(3, "openapi", "operation", "GET", "/api/camera/rig/{session_id}"),
        _doc_rec(4, "openapi", "operation", "GET", "/api/title-storage/{revision}"),
        _doc_rec(5, "openapi", "operation", "GET", "/api/title-storage/{revision}/{key}"),
        _doc_rec(6, "postman", "request", "GET", "/api/saves/{id}"),
        _doc_rec(7, "postman", "request", "GET", "/api/camera/rig/{id}"),
        _doc_rec(8, "unit_test", "request", "GET", "/achievements"),
        _doc_rec(9, "unit_test", "request", "GET", "/saves/autosave_0"),
        _doc_rec(10, "unit_test", "request", "GET", "/oidc/.well-known/openid-configuration"),
        _doc_rec(11, "unit_test", "request", "GET", "/oidc/keys"),
    ]
    doc_shard = _build_test_shard(
        tmp_path, name="documents", shard_id="docs-main", producer_job="job_target_catalog", entities=records
    )
    shards = ShardSet(tmp_path, (doc_shard,))
    pctx = ProductContext(tmp_path, SNAPSHOT, shards, {}, {}, {}, 1000, "1", "disabled")
    rule = products.product_rule("document_context")
    derived = rule.build(pctx, rule.select(shards))

    by_name = {ent.name: ent.payload for ent in derived.entities}
    assert by_name["route GET /api/achievements"]["gaps"] == []
    assert by_name["route GET /api/achievements"]["result"]["member_counts"] == {"openapi": 1, "unit_test": 1}

    assert by_name["route GET /api/saves/{slot}"]["gaps"] == []
    assert by_name["route GET /api/saves/{slot}"]["result"]["member_counts"] == {
        "openapi": 1,
        "postman": 1,
        "unit_test": 1,
    }

    assert by_name["route GET /api/camera/rig/{session_id}"]["gaps"] == []
    assert by_name["route GET /api/camera/rig/{session_id}"]["result"]["member_counts"] == {
        "openapi": 1,
        "postman": 1,
    }

    # Genuinely undeclared OIDC routes must NOT falsely collide with /api/title-storage/{revision}/{key}.
    assert by_name["route GET /oidc/.well-known/openid-configuration"]["gaps"] == [
        "no accepted OpenAPI declaration for this request"
    ]
    assert by_name["route GET /oidc/keys"]["gaps"] == ["no accepted OpenAPI declaration for this request"]


# --- Defect 4: fts.image_validation expected_image_ids forwarding ---


def test_fts_catalog_passes_expected_image_ids_from_resolved_config(tmp_path: Path) -> None:
    expected_digest = "sha256:a8faf10a2abfabc29e8a24194c9c3b508ed0f505c3d1cc0fa71c65f2d3aaa217"
    resolved_doc = {
        "images": {"expected_image_ids": {"appsec-review/tool-sqlite-fts:1.0.0": expected_digest}},
    }
    cfg_dir = tmp_path / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    resolved_path = cfg_dir / "resolved.json"
    atomic_json(resolved_path, resolved_doc)
    cfg_sha = file_sha256(resolved_path)
    atomic_json(cfg_dir / "manifest.json", {"resolved_sha256": cfg_sha})

    unit_disk = SimpleNamespace(
        job=SimpleNamespace(
            run_root=tmp_path,
            repository_root=REPO_ROOT,
            resolved_config_sha256=cfg_sha,
            config=SimpleNamespace(),
        )
    )
    assert _fts_catalog(unit_disk).tool(fts_worker.TOOL_ID).expected_image_id == expected_digest

    unit_attr = SimpleNamespace(
        job=SimpleNamespace(
            run_root=None,
            repository_root=REPO_ROOT,
            config=SimpleNamespace(expected_image_ids={"appsec-review/tool-sqlite-fts:1.0.0": expected_digest}),
        )
    )
    assert _fts_catalog(unit_attr).tool(fts_worker.TOOL_ID).expected_image_id == expected_digest


# --- Defect 5: .sqlite.lock cleanup in _finish_shard & runtime_claims in inventory.py ---


def test_finish_shard_unlinks_lock_and_inventory_ignores_leftover_sqlite_locks(tmp_path: Path) -> None:
    shard_path = tmp_path / "data/indices/artifacts/attempts/job_artifact_indexing/attempt_0001/sample.sqlite"
    fp = index_fingerprint(
        name="artifacts",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"shard": "catalog-0000"}],
        tool_identity={"job": "job_artifact_indexing"},
        parser_identity="u/1",
        normalizer_identity="u/1",
        mapping_identity="u/1",
    )
    builder1 = IndexBuilder(
        shard_path, name="artifacts", fingerprint=fp, target_snapshot=SNAPSHOT, shard_id="catalog-0000"
    )
    digest1, reused1 = _finish_shard(builder1, shard_path)
    lock_path = shard_path.with_suffix(".sqlite.lock")
    assert reused1 is False
    assert shard_path.exists()
    assert not lock_path.exists()

    builder2 = IndexBuilder(
        shard_path, name="artifacts", fingerprint=fp, target_snapshot=SNAPSHOT, shard_id="catalog-0000"
    )
    digest2, reused2 = _finish_shard(builder2, shard_path)
    assert reused2 is True
    assert digest2 == digest1
    assert not lock_path.exists()

    # Even if an interrupted process leaves a 0-byte .sqlite.lock behind, inventory claims it cleanly.
    lock_path.write_bytes(b"")
    inputs = inventory.InventoryInputs(
        run_root=tmp_path,
        run_id=tmp_path.name,
        target_snapshot=SNAPSHOT,
        job_steps={},
        declarations={},
        consumes={},
        handoffs={},
        unit_statuses={},
        shards=[
            {
                "name": "artifacts",
                "shard_id": "catalog-0000",
                "relative_path": "data/indices/artifacts/attempts/job_artifact_indexing/attempt_0001/sample.sqlite",
                "schema": "appsec-review/retrieval-index/2",
                "sha256": digest1,
                "fingerprint": fp,
                "target_snapshot": SNAPSHOT,
                "producer": {"job": "job_artifact_indexing", "attempt_id": "attempt_0001"},
            }
        ],
    )
    built = inventory.build_inventory(inputs)
    assert built["run_tree"]["unreferenced_index_files"] == 0
    warning_codes = [w["code"] for w in built["audit"]["warnings"]]
    violation_codes = [v["code"] for v in built["audit"]["violations"]]
    assert "unreferenced_index_files" not in warning_codes
    assert "unaccounted_file" not in violation_codes


# --- Defect 6: precomputed/ci_trust & links/representation status misclassifications ---


def test_ci_trust_reports_not_applicable_when_target_has_zero_workflows(tmp_path: Path) -> None:
    ci_obs_shard = _build_test_shard(
        tmp_path,
        name="observations",
        shard_id="ci_actionlint",
        producer_job="job_ci_configuration_analysis",
        entities=[],
        coverage=[("ci_actionlint", "unavailable", None)],
    )
    ci_findings_shard = _build_test_shard(
        tmp_path,
        name="observations",
        shard_id="ci_findings",
        producer_job="job_ci_configuration_analysis",
        entities=[],
        coverage=[("ci_findings", "complete", None)],
    )
    shards = ShardSet(tmp_path, (ci_obs_shard, ci_findings_shard))
    pctx = ProductContext(
        tmp_path,
        SNAPSHOT,
        shards,
        {},
        {},
        {},
        1000,
        "1",
        "disabled",
        unit_statuses={"job_ci_configuration_analysis": {"analyze.workflows": "not_applicable"}},
    )
    rule = products.product_rule("ci_trust")
    derived = rule.build(pctx, rule.select(shards))
    assert derived.entities == []
    assert derived.gaps == []
    assert derived.coverage == [("ci_trust", "complete", "not_applicable: target contains no CI workflow definitions")]


def test_representation_links_handles_non_build_unit_catalog_without_false_unavailable_gap(tmp_path: Path) -> None:
    archive_entity = _ent(
        EntityKind.BUILD_ARTIFACT,
        "artifact:samples/roll.zip",
        "samples/roll.zip",
        {"path": "samples/roll.zip", "content_sha256": "4" * 64, "format": "zip"},
    )
    cat_shard = _build_test_shard(
        tmp_path,
        name="artifacts",
        shard_id="catalog-0000",
        producer_job="job_artifact_indexing",
        entities=[archive_entity],
    )
    shards = ShardSet(tmp_path, (cat_shard,))
    lctx = links.LinkContext(SNAPSHOT, shards, 1000)
    rule = links.link_rule("representation")
    derived = rule.build(lctx, rule.select(shards))
    assert derived.relations == []
    assert derived.gaps == []
    assert derived.coverage == [("representation-links", "complete", None)]
    assert derived.counts["catalog_artifacts"] == 1
    assert derived.counts["non_build_unit_catalog_artifacts"] == 1

    # Contrast: when catalog-* shards are genuinely absent, the unavailable gap is still reported.
    empty_shards = ShardSet(tmp_path, ())
    missing = rule.build(links.LinkContext(SNAPSHOT, empty_shards, 1000), ())
    assert any("artifact catalog shards are unavailable" in g for g in missing.gaps)
