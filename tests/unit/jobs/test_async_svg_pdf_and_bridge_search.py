"""Focused regressions for Wave-20 async SVG/PDF decoupling, hybrid timeout bounds, bridge search, and Turn-1 verifier guard."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tomllib
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.config.collection import publication_prefix
from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.config.loader import parse_threat_model_settings
from appsec_review.graph import contract as graph_contract
from appsec_review.indexing import input_matrix
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_review_data_indexing import job as indexing_job
from appsec_review.jobs.job_review_intake.job import configured_models
from appsec_review.jobs.job_threat_model_generation.job import _render_views_and_exports
from appsec_review.jobs.job_threat_model_report.job import _reconstruct_built_report
from appsec_review.jobs.job_threat_model_report.settings import ThreatModelReportSettings
from appsec_review.orchestration.topology import describe_wave1, upstream_closure, wave1_dependencies
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.capability import (
    EXPAND_TOOL,
    AuthorityDenied,
    CellCapability,
    tool_has_granted_index,
)
from appsec_review.review.cell_retrieval import bind_cell_core
from appsec_review.review.cells import TURN_SCHEMA, _load_receipt, run_cell
from appsec_review.review.claims import claim_identity
from appsec_review.review.identity import sha256_hex
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA as CLUB_HANDOFF_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    NeutralVerifierProposition,
)
from appsec_review.review.ledger import Projection
from appsec_review.review.models import CellStatus, Predicate, Role, SecurityPredicate
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from appsec_review.threat_model.assemble import assemble
from appsec_review.threat_model.contract import (
    Basis,
    EvidenceRecord,
    Fact,
    FactKind,
    Interaction,
    LaneResult,
    Limits,
    Origin,
    Publication,
    SourceSpan,
    cite,
)
from appsec_review.threat_model.documents import build_documents, plain
from appsec_review.threat_model.pieces import assign_pieces, link_piece_threats, project_piece_bundle
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.threats import bind_boundary_controls, enumerate_threats
from tests.review.test_cells import FakeCore, LEAD, capability as make_cell_cap, spec as make_cell_spec

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64
LEDGER_HEAD = "d" * 64
BRIDGE_SCOPE = "web-routes"


def _loc(path: str, file_sha: str, start_line: int = 1, end_line: int = 6) -> SourceLocation:
    return SourceLocation(
        SNAPSHOT, path, file_sha, 0, 64, start_line, end_line, 1, 2, {"tool": "fixture"}, "exact", 1.0
    )


def _write_bound_ref(run_root: Path, rel_path: str, doc: Mapping[str, Any]) -> dict[str, Any]:
    path = run_root / rel_path
    atomic_json(path, doc)
    return {"path": rel_path, "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _publish_completed_instance(run_root: Path, job_id: str, *, outputs: Mapping[str, Any]) -> None:
    inst_dir = run_root / "jobs" / job_id / "default"
    attempt_dir = inst_dir / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(attempt_dir / "result.json", {"outputs": dict(outputs)})
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=SNAPSHOT,
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:05Z",
        duration_ms=5000,
    )
    flip_current_symlink(inst_dir, "attempt_0001")


def test_threat_model_report_runs_async_off_indexing_critical_path_and_renders_svgs_when_upstream_omits_them(
    tmp_path: Path,
) -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml")
    registry = builtin_registry()
    described = describe_wave1(config, registry)
    jobs = {entry["job_id"]: entry for entry in described["jobs"]}
    dep_map = wave1_dependencies(set(jobs))
    assert dep_map is not None

    assert "job_threat_model_report" not in indexing_job._UPSTREAM_REVIEW_JOBS
    assert "job_threat_model_report" not in indexing_job.SCHEDULE_AFTER
    assert "job_threat_model_generation" in indexing_job._UPSTREAM_REVIEW_JOBS
    assert "job_threat_model_generation" in indexing_job.SCHEDULE_AFTER
    assert "job_threat_model_report" in input_matrix.ASYNC_NON_INDEXED_JOBS

    indexing_consumed_jobs = {art.job for art in registry.build("job_review_data_indexing").consumes}
    assert "job_threat_model_generation" in indexing_consumed_jobs
    assert "job_threat_model_report" not in indexing_consumed_jobs
    assert "job_threat_model_report" not in jobs["job_review_data_indexing"]["dependencies"]
    assert "job_threat_model_report" not in upstream_closure("job_review_data_indexing", dep_map, set(dep_map))
    assert "job_threat_model_report" not in upstream_closure("job_inference_security_review", dep_map, set(dep_map))
    assert jobs["job_threat_model_report"]["dependencies"] == ["job_threat_model_generation"]

    no_cbmc_graph = {
        job_id: tuple(u for u in ups if u != "job_cbmc_analysis")
        for job_id, ups in dep_map.items()
        if job_id != "job_cbmc_analysis"
    }
    coll_prefix = publication_prefix(no_cbmc_graph, config.jobs)
    assert "job_threat_model_generation" in coll_prefix
    assert "job_threat_model_report" not in coll_prefix

    tm_settings_raw = dict(config.job("job_threat_model_generation").settings)
    assert tm_settings_raw["emit_svg"] is False

    pub = Publication("job_tree_sitter_ast", "tree_sitter_ast", "ast", "shard-0000", "a" * 64)
    rec = EvidenceRecord("ent:auth:1", "call_site", "auth_server", {}, pub, span=SourceSpan("auth.c", "b" * 64, 10, 14))
    ev_cite = (cite(rec, Basis.OBSERVED_SYNTAX, "test.auth"),)
    facts = (
        Fact(
            FactKind.PROCESS,
            {"build_unit": "bu:svc"},
            "svc",
            Basis.VERIFIED_SEMANTIC,
            ev_cite,
            {
                "build_unit_id": "bu:svc",
                "artifact_path": "svc",
                "component_ids": ("comp:svc",),
                "source_paths": ("auth.c",),
                "source_roots": ("",),
                "built": True,
            },
        ),
        Fact(
            FactKind.INTERACTION,
            {"site": "auth.c:10"},
            "auth_server",
            Basis.OBSERVED_SYNTAX,
            ev_cite,
            {
                "interaction": Interaction.AUTH_VERIFY.value,
                "path": "auth.c",
                "source_class": "network_socket",
                "sink_class": "auth_check",
                "callee": "verify_token",
                "enclosing_symbol": "auth_server",
                "build_unit_id": "bu:svc",
                "component_id": "comp:svc",
                "guarded": True,
            },
        ),
    )
    ref_data = load_reference(REPO_ROOT)
    limits = Limits()
    pieced = assign_pieces(
        assemble((LaneResult(facts, (), ()),), ref_data, limits, unit_id="u.a"),
        ref_data,
        limits,
        emit_piece_models=True,
        unit_id="u.p",
    )
    bound = bind_boundary_controls(pieced, (), limits)
    raw_threats, _ = enumerate_threats(bound, ref_data, limits, unit_id="u.t", emit_element_stride_threats=True)
    assembly, threats, _ = link_piece_threats(bound, raw_threats, limits, unit_id="u.l")
    docs = build_documents(Origin("2026-12-15-0001", "attempt_0001", SNAPSHOT, ref_data.sha256s), assembly, threats, (), ())

    default_typed = parse_threat_model_settings(tm_settings_raw)
    views_no_svg, _, _ = _render_views_and_exports(docs, default_typed)
    assert "dfd.mmd" in views_no_svg
    assert not any(name.endswith(".svg") for name in views_no_svg)

    explicit_svg_typed = parse_threat_model_settings({**tm_settings_raw, "emit_svg": True})
    views_with_svg, _, _ = _render_views_and_exports(docs, explicit_svg_typed)
    assert "dfd.svg" in views_with_svg and "threat-model.svg" in views_with_svg

    run_root = tmp_path / "2026-12-15-0001"
    dfd_plain = plain(docs.dfd)
    tm_plain = plain(docs.threat_model)
    ev_plain = plain(docs.evidence)
    res_plain = plain(docs.result)

    def _emit_doc(rel: str, doc: Mapping[str, Any]) -> dict[str, Any]:
        dest = run_root / "jobs" / "job_threat_model_generation" / "default" / "attempt_0001" / "out" / rel
        atomic_bytes(dest, canonical_json(doc))
        return artifact_ref(run_root, dest)

    piece_entries = []
    for p_rec in tm_plain["pieces"]:
        slug = str(p_rec["slug"])
        p_dfd, p_tm, p_ev, p_res = project_piece_bundle(str(p_rec["id"]), dfd_plain, tm_plain, result=res_plain)
        piece_entries.append(
            {
                "piece_id": str(p_rec["id"]),
                "slug": slug,
                "name": str(p_rec["name"]),
                "kind": str(p_rec["kind"]),
                "summary": str(p_rec["summary"]),
                "dfd": _emit_doc(f"pieces/{slug}/dfd.json", p_dfd),
                "threat_model": _emit_doc(f"pieces/{slug}/threat-model.json", p_tm),
                "evidence": _emit_doc(f"pieces/{slug}/evidence.json", p_ev),
                "result": _emit_doc(f"pieces/{slug}/result.json", p_res),
                "svg": None,
            }
        )

    loaded = {
        "threat_model_handoff": {"path": "jobs/job_threat_model_generation/default/attempt_0001/status.json", "sha256": "c" * 64},
        "upstream_handoffs": {"job_threat_model_generation": "c" * 64},
        "upstream_attempt_id": "attempt_0001",
        "upstream_terminal_status": "SUCCEEDED",
        "target_snapshot_id": SNAPSHOT,
        "upstream_gap_count": 0,
        "system": {
            "dfd": _emit_doc("dfd.json", dfd_plain),
            "threat_model": _emit_doc("threat-model.json", tm_plain),
            "evidence": _emit_doc("evidence.json", ev_plain),
            "result": _emit_doc("result.json", res_plain),
            "svg": None,
        },
        "pieces": piece_entries,
    }
    built = _reconstruct_built_report(run_root, loaded, ThreatModelReportSettings.defaults())
    assert "diagrams/system-dfd.svg" in built.diagrams
    assert b"<svg" in built.diagrams["diagrams/system-dfd.svg"]
    for p_entry in piece_entries:
        assert f"diagrams/pieces/{p_entry['slug']}.svg" in built.diagrams


def test_copilot_prod_hybrid_bounds_astra_to_300s_one_retry_and_carbon_to_420s() -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    resolved = json.loads(config.resolved_json)
    raw_profile = tomllib.loads((REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8"))

    astra_count = 0
    neon_count = 0
    for entry in configured_models(resolved):
        node = resolved["jobs"][entry["job_id"]]
        for part in entry["setting"].split("."):
            node = node[part]
        if node["model"] == "gpt-6.3-astra":
            astra_count += 1
            assert node["timeout_seconds"] <= 300, entry
            assert node["timeout_seconds"] == 300, entry
            if "retries" in node:
                assert node["retries"] <= 1, entry
        elif node["model"] == "gemini-4-neon":
            neon_count += 1
            assert node["timeout_seconds"] <= 360, entry
            assert node["timeout_seconds"] in {300, 360}, entry
            if "retries" in node:
                assert node["retries"] <= 2, entry
        elif node["model"] == "claude-sonnet-5.5":
            assert node["timeout_seconds"] == 300, entry

    assert astra_count == 9
    assert neon_count == 7

    for job_id in (
        "job_target_analysis_plan",
        "job_post_build_security_assessment",
        "job_dependency_intelligence",
        "job_project_build",
    ):
        model_cfg = raw_profile["jobs"][job_id]["settings"]["model"]
        assert model_cfg["timeout_seconds"] == 300
        assert model_cfg["retries"] == 1

    owasp_cfg = raw_profile["jobs"]["job_owasp_control_assessment"]["settings"]
    assert owasp_cfg["model"]["timeout_seconds"] == 360
    assert owasp_cfg["model"]["retries"] == 2
    assert owasp_cfg["models"]["reviewer"]["timeout_seconds"] == 300
    assert owasp_cfg["models"]["reviewer"]["retries"] == 1
    assert resolved["jobs"]["job_inference_security_review"]["settings"]["retry"]["max_attempts"] == 2
    assert resolved["jobs"]["job_poc_generation"]["settings"]["retry"]["max_attempts"] == 2


def test_independent_club_bridge_grants_scanner_blind_search_and_pins_read_view_sha256(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_root = tmp_path / "2026-12-15-0001"
    target_root = tmp_path / "target"
    api_rel = "services/api/routes.py"
    proxy_rel = "deploy/nginx/reverse_proxy.conf"
    api_text = "def get_photos(request):\n    return load_photo_blob(request.args['id'])\n"
    proxy_text = "location /api/photos {\n    proxy_pass http://api_upstream/api/photos;\n}\n"

    for rel, content in ((api_rel, api_text), (proxy_rel, proxy_text)):
        disk_file = target_root / rel
        disk_file.parent.mkdir(parents=True, exist_ok=True)
        disk_file.write_bytes(content.encode("utf-8"))

    api_sha = hashlib.sha256(api_text.encode("utf-8")).hexdigest()
    proxy_sha = hashlib.sha256(proxy_text.encode("utf-8")).hexdigest()
    api_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": api_rel})
    proxy_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": proxy_rel})
    obs_ident = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"rule": "semgrep.ssrf"})

    src_shard_path = run_root / "data" / "indices" / "source" / "source-default.sqlite"
    src_shard_path.parent.mkdir(parents=True, exist_ok=True)
    src_builder = IndexBuilder(
        src_shard_path, name="source", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id="source-default"
    )
    src_builder.add_entity(
        EntityRecord(api_ident, api_rel, api_rel, api_text, {"path": api_rel, "sha256": api_sha}, _loc(api_rel, api_sha, 1, 2))
    )
    src_builder.add_entity(
        EntityRecord(
            proxy_ident,
            proxy_rel,
            proxy_rel,
            proxy_text,
            {"path": proxy_rel, "sha256": proxy_sha},
            _loc(proxy_rel, proxy_sha, 1, 3),
        )
    )
    src_builder.add_entity(
        EntityRecord(
            obs_ident,
            "semgrep:/api/photos",
            "semgrep_finding",
            "proxy_pass /api/photos scanner alert",
            {"scanner": "semgrep"},
            _loc(api_rel, api_sha, 1, 2),
        )
    )
    src_index = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        src_builder.build(),
        FINGERPRINT,
        src_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_target_catalog"},
        (),
        "source-default",
    )

    sym_get = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"scope_id": BRIDGE_SCOPE, "fn": "get_photos"}).value
    sym_load = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"scope_id": BRIDGE_SCOPE, "fn": "load_photo_blob"}).value
    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"slug": "photos", "k": "entry"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"slug": "photos", "k": "sink"}).value
    call_payload = {
        "schema": graph_contract.GRAPH_FACT_SCHEMA,
        "family": graph_contract.Family.CALL_SITE.value,
        "producer": {
            "name": "codeql-export",
            "tool_version": "2.27.0",
            "export_pack_sha256": "e" * 64,
            "catalog_version": graph_contract.CATALOG_SCHEMA,
            "rule_version": graph_contract.NORMALIZE_RULE,
        },
        "scope": {
            "scope_id": BRIDGE_SCOPE,
            "language": "python",
            "build_unit_id": "py-api",
            "component_id": "component:api",
        },
        "exact": True,
        "coverage_status": "complete",
        "gaps": [],
        "cross_check": {"rule": graph_contract.CROSS_CHECK_RULE, "state": "not_covered", "producers": []},
        "result": {
            "caller": {"symbol": sym_get, "display": "get_photos"},
            "callee": {"symbol": sym_load, "display": "load_photo_blob", "dispatch": "direct", "candidate_count": 1},
            "argument_count": 1,
            "in_loop": False,
        },
        "upstream": [{"index": "observations", "shard_id": "codeql-py", "sha256": "f" * 64}],
        "authority": graph_contract.AUTHORITY,
    }
    call_payload["admissibility"] = graph_contract.admissibility(call_payload)
    call_ident = graph_contract.fact_identity(
        graph_contract.Family.CALL_SITE,
        SNAPSHOT,
        {
            "scope_id": BRIDGE_SCOPE,
            "caller_symbol": sym_get,
            "path": api_rel,
            "start_byte": 10,
            "end_byte": 25,
            "callee_name": "load_photo_blob",
        },
    )
    call_ent = graph_contract.GraphFact(
        call_ident, "get_photos->load_photo_blob", call_payload, _loc(api_rel, api_sha, 2, 2)
    ).to_entity()

    graph_shard_path = run_root / "data" / "indices" / "graph" / f"{BRIDGE_SCOPE}-call_site.sqlite"
    graph_shard_path.parent.mkdir(parents=True, exist_ok=True)
    graph_builder = IndexBuilder(
        graph_shard_path, name="graph", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id=f"{BRIDGE_SCOPE}-call_site"
    )
    for ent in sorted(
        [
            call_ent,
            EntityRecord(
                LogicalIdentity.parse(sym_get),
                "symbol:get_photos",
                "get_photos",
                "get_photos",
                {"producer": "codeql-export", "scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "get_photos"}},
                _loc(api_rel, api_sha, 1, 2),
            ),
            EntityRecord(
                LogicalIdentity.parse(sym_load),
                "symbol:load_photo_blob",
                "load_photo_blob",
                "load_photo_blob",
                {"producer": "codeql-export", "scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "load_photo_blob"}},
                _loc(api_rel, api_sha, 2, 2),
            ),
            EntityRecord(
                LogicalIdentity.parse(ent_entry),
                "entry:get_photos",
                "get_photos",
                "entry",
                {"scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "get_photos"}},
                _loc(api_rel, api_sha, 1, 2),
            ),
            EntityRecord(
                LogicalIdentity.parse(ent_sink),
                "sink:load_photo_blob",
                "load_photo_blob",
                "sink",
                {"scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "load_photo_blob"}},
                _loc(api_rel, api_sha, 2, 2),
            ),
        ],
        key=lambda item: item.identity.value,
    ):
        graph_builder.add_entity(ent)
    graph_builder.add_relation(RelationRecord(RelationKind.CONTAINS, sym_get, call_ent.identity.value, True, 1.0))
    graph_builder.add_relation(RelationRecord(RelationKind.CALLS, call_ent.identity.value, sym_load, True, 1.0))
    graph_builder.add_coverage(f"graph:{BRIDGE_SCOPE}:call_site", "complete")
    graph_index = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_builder.build(),
        FINGERPRINT,
        graph_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_code_graph_index", "family": "call_site", "scope_id": BRIDGE_SCOPE},
        (),
        f"{BRIDGE_SCOPE}-call_site",
    )

    prod_pairs = (("job_target_catalog", "source"), ("job_code_graph_index", "graph"))
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_index, graph_index),
    )
    manifest_sha = file_sha256(manifest_path)
    selection = IndexSelection(producer_indexes=prod_pairs, custody_outputs=())
    read_view_sha = selection.view_identity(manifest_sha)

    affected = (sym_load, ent_sink)
    cid = claim_identity(affected, "CWE-22", SecurityPredicate.PATH_TRAVERSAL)
    prop = NeutralVerifierProposition(
        proposition_id="prop-photos-0",
        claim_id=cid,
        area_id="area:api",
        component_id="component:api",
        neutral_predicate="Reverse-proxied /api/photos passes unvalidated id to load_photo_blob.",
        security_predicate=SecurityPredicate.PATH_TRAVERSAL,
        cwe_id="CWE-22",
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=affected,
        admitted_evidence_ids=(ent_entry, call_ent.identity.value, sym_load, ent_sink),
        graph_scopes=(BRIDGE_SCOPE,),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("secret-club-marker",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": "prop-photos-0"}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": "club-conv-prop-photos-0",
            },
        ),
    )

    club_base = "jobs/job_independent_review_club/default/attempt_0001/out"
    area_entities = sorted({api_ident.value, sym_get, sym_load, ent_entry, ent_sink, call_ent.identity.value})
    board_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_board_and_coverage/board.json",
        {
            "schema": BOARD_SCHEMA,
            "run_id": run_root.name,
            "read_view_sha256": read_view_sha,
            "binary_evidence_present": False,
            "index_selection": {"producer_indexes": [list(p) for p in prod_pairs], "custody_outputs": []},
            "board_items": [
                {"area_id": "area:api", "component_id": "component:api", "source_paths": [api_rel], "entity_ids": area_entities},
                {"area_id": "area:proxy", "component_id": "component:proxy", "source_paths": [proxy_rel], "entity_ids": [proxy_ident.value]},
            ],
        },
    )
    obs_ref = _write_bound_ref(run_root, f"{club_base}/sealed_observations/observations.json", {"schema": "appsec-review/independent-club-observation/1", "items": []})
    blue_ref = _write_bound_ref(run_root, f"{club_base}/embedded_blue_challenges/challenges.json", {"schema": "appsec-review/independent-club-challenge/1", "items": []})
    followup_ref = _write_bound_ref(run_root, f"{club_base}/autonomous_followup_ledger/followup-ledger.json", {"schema": FOLLOWUP_LEDGER_SCHEMA, "items": []})
    vh_ref = _write_bound_ref(
        run_root,
        f"{club_base}/verifier_handoffs/verifier-handoffs.json",
        {"schema": PROPOSITION_HANDOFF_SCHEMA, "propositions": [prop.to_dict()], "verifier_views": [prop.verifier_view()]},
    )
    acct_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/accounting.json",
        {"schema": COHORT_ACCOUNTING_SCHEMA, "sast_blind": True, "leaked_sast_fields": [], "verifier_handoffs_emitted": 1},
    )
    metrics_ref = _write_bound_ref(run_root, f"{club_base}/club_accounting_and_metrics/metrics.json", {"schema": "appsec-review/independent-club-metrics/1"})
    timeline_ref = _write_bound_ref(run_root, f"{club_base}/club_operator_timeline/timeline.json", {"schema": "appsec-review/independent-club-timeline/1", "events": []})
    summary_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/handoff.json",
        {
            "schema": CLUB_HANDOFF_SCHEMA,
            "run_id": run_root.name,
            "attempt_id": "attempt_0001",
            "target_snapshot": SNAPSHOT,
            "accepted_manifest_sha256": manifest_sha,
            "read_view_sha256": read_view_sha,
            "semantic_settings_sha256": "e" * 64,
            "sast_blind": True,
            "board": board_ref,
            "sealed_observations": obs_ref,
            "blue_challenges": blue_ref,
            "followup_ledger": followup_ref,
            "verifier_handoffs": vh_ref,
            "accounting": acct_ref,
            "metrics": metrics_ref,
            "timeline": timeline_ref,
            "gap_ids": [],
        },
    )
    _publish_completed_instance(
        run_root, CLUB_JOB_ID, outputs={"publication.publish_handoff": {"schema": CLUB_JOB_SCHEMA, "artifact": summary_ref}}
    )

    isr_attempt = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    unit = SimpleNamespace(
        job=SimpleNamespace(
            run_root=run_root,
            run_id=run_root.name,
            attempt_id="attempt_0001",
            attempt_root=isr_attempt,
            output_dir=lambda art: isr_attempt / "out" / art.name,
        )
    )
    scope = AcceptedScope(
        run_id=run_root.name,
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        target_snapshot=SNAPSHOT,
        shards=(),
        components=(),
        build_units=(),
        source_files=(SourceFile(api_rel, api_ident.value, "python"), SourceFile(proxy_rel, proxy_ident.value, "conf")),
        producers=(),
        freshness={},
        gaps=(),
    )
    raw_toml = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    base_settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    verifier_role = replace(base_settings.roles[Role.INDEPENDENT_VERIFIER], workers=1)
    settings = replace(base_settings, roles={**base_settings.roles, Role.INDEPENDENT_VERIFIER: verifier_role})
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
    projection = Projection(head=LEDGER_HEAD, claims={}, relations={}, gaps=(), cells={})

    captured_caps: list[CellCapability] = []
    orig_issue = CellCapability.issue

    def _spy_issue(*args: Any, **kwargs: Any) -> CellCapability:
        cap = orig_issue(*args, **kwargs)
        captured_caps.append(cap)
        return cap

    monkeypatch.setattr(CellCapability, "issue", _spy_issue)

    turn_requests: list[ReviewModelRequest] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        turn_requests.append(req)
        if not req.transcript:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {"tool": "search", "parameters": {"query": "proxy_pass /api/photos", "limit": 10}},
                        {"tool": "search", "parameters": {"query": "proxy_pass", "indexes": ["observations"], "limit": 5}},
                    ],
                },
                input_tokens=300,
                output_tokens=60,
            )
        by_kind: dict[str, str] = {}
        for row in req.task_input["input"]["area_entities"]:
            by_kind.setdefault(str(row["kind"]), str(row["label"]))
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "schema": "appsec-review/verifier-compact/1",
                    "disposition": "confirmed",
                    "why": "Cross-component nginx proxy_pass exposes /api/photos directly to unguarded load_photo_blob.",
                    "per_predicate": {
                        "affected_construct": {"stance": "supports", "cites": [by_kind["sink_site"], by_kind["symbol"]], "why": "Confirmed."},
                        "attacker_input_control": {"stance": "supports", "cites": [by_kind["entry_point"]], "why": "Confirmed."},
                        "source_to_sink_reachability": {"stance": "supports", "cites": [by_kind["call_site"]], "why": "Confirmed."},
                        "missing_or_ineffective_guard": {"stance": "supports", "cites": [by_kind["symbol"]], "why": "Confirmed."},
                    },
                },
            },
            input_tokens=450,
            output_tokens=90,
        )

    res = verify_independent_club_propositions(
        unit=unit,
        scope=scope,
        settings=settings,
        repository_root=REPO_ROOT,
        schemas=schemas,
        projection=projection,
        infer=_infer,
    )
    assert res is not None
    assert len(captured_caps) == 1
    cap = captured_caps[0]
    assert cap.scanner_blind is True
    assert "search" in cap.tools
    assert "observations" not in cap.indexes
    assert tool_has_granted_index("search", cap.indexes, scanner_blind=True)

    denied_obs = cap.authorize({"tool": "search", "parameters": {"query": "proxy_pass", "indexes": ["observations"]}})
    assert isinstance(denied_obs, AuthorityDenied) and denied_obs.code == "index_not_granted"

    guidance_bundles = list((run_root / "data" / "guidance").glob("*/bundle.json"))
    assert len(guidance_bundles) == 1
    pinned_bundle = json.loads(guidance_bundles[0].read_text(encoding="utf-8"))
    receipt_sec = next(sec["capability"] for sec in pinned_bundle["sections"] if "capability" in sec)
    assert receipt_sec["read_view_sha256"] == read_view_sha
    assert "search" in receipt_sec["granted_tools"]
    assert receipt_sec["granted_tools"] == sorted(name for name in cap.tools if name != EXPAND_TOOL)

    first_input = turn_requests[0].task_input["input"]
    assert first_input["run_wide_blind_read_view"] is True
    assert "search" in first_input["verification_scope_note"]
    assert "insufficient_evidence" in first_input["verification_scope_note"]
    assert turn_requests[0].capability_artifact_card["scope"]["read_view_sha256"] == read_view_sha

    app_responses = turn_requests[1].transcript[-1]["responses"]
    search_ok = app_responses[0]
    search_denied = app_responses[1]
    assert any(proxy_rel in json.dumps(item) for item in search_ok["results"])
    assert obs_ident.value not in json.dumps(search_ok)
    assert "tool_observation" not in json.dumps(search_ok)
    assert search_denied["status"] == "denied"
    assert search_denied["code"] == "index_not_granted"

    dummy_raw = SimpleNamespace(
        manifest_sha256=cap.manifest_sha256,
        indexes=cap.indexes,
        search=lambda **kwargs: {
            "results": [
                {"identity": proxy_ident.value, "kind": "source_file", "index": "source"},
                {"identity": obs_ident.value, "kind": "tool_observation", "index": "source"},
            ]
        },
    )
    blind_bound = bind_cell_core(dummy_raw, capability=cap, scanner_blind=True)
    filtered = blind_bound.search(query="proxy_pass")
    assert [r["identity"] for r in filtered["results"]] == [proxy_ident.value]


def test_verifier_turn1_zero_query_insufficient_evidence_with_requests_redirects_to_retrieve(
    tmp_path: Path,
) -> None:
    lazy_punt = {
        "action": "final",
        "result": {
            "schema": "appsec-review/verifier-result/1",
            "claim_id": "claim-1",
            "proposed_disposition": "insufficient_evidence",
            "evidence_relations": [],
            "evidence_requests": [
                {
                    "predicate": "source_to_sink_reachability",
                    "requested_kind": "dataflow",
                    "anchors": [LEAD],
                    "question": "Which callers invoke parse_route_envelope?",
                    "specialist": "generalist",
                }
            ],
            "summary": "Need caller path before deciding.",
        },
    }
    retrieve_turn = {
        "action": "retrieve",
        "requests": [{"tool": "search", "parameters": {"query": "parse_route_envelope", "limit": 5}}],
    }
    confirmed_final = {
        "action": "final",
        "result": {
            "schema": "appsec-review/verifier-result/1",
            "claim_id": "claim-1",
            "proposed_disposition": "confirmed",
            "evidence_relations": [
                {"predicate": "affected_construct", "stance": "supports", "evidence_ids": [LEAD], "rationale": "Verified."}
            ],
            "evidence_requests": [],
            "summary": "Confirmed caller path via search.",
        },
    }
    script = [lazy_punt, retrieve_turn, confirmed_final]
    seen_requests: list[ReviewModelRequest] = []

    def _infer_redirect(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_requests.append(request)
        step = script.pop(0)
        return ModelResult({"schema": request.schema, **step}, input_tokens=100, output_tokens=30)

    ver_cap = make_cell_cap(role=Role.INDEPENDENT_VERIFIER, max_turns=4, max_queries=8)
    ver_spec = make_cell_spec(role=Role.INDEPENDENT_VERIFIER, task="blind_verifier", output_schema="verifier-result")
    validate_ver = lambda res: [] if isinstance(res.get("proposed_disposition"), str) else ["proposed_disposition required"]
    outcome = run_cell(ver_spec, infer=_infer_redirect, core=FakeCore(), capability=ver_cap, receipts_root=tmp_path / "redirect", validate_final=validate_ver)
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.result["proposed_disposition"] == "confirmed"
    assert outcome.counts["turns"] == 3
    assert outcome.counts["queries"] == 1
    assert len(seen_requests) == 3
    assert "queries=0" in seen_requests[1].transcript[-1]["feedback"]

    receipt_path = outcome.receipt_paths[-1]
    loaded_receipt = _load_receipt(receipt_path, outcome.record.cell_id, 1)
    assert any("queries=0" in msg for msg in loaded_receipt["feedback"])

    cited_no_req_final = {
        "action": "final",
        "result": {
            "schema": "appsec-review/verifier-result/1",
            "claim_id": "claim-1",
            "proposed_disposition": "insufficient_evidence",
            "evidence_relations": [
                {"predicate": "affected_construct", "stance": "supports", "evidence_ids": [LEAD], "rationale": "Located construct."}
            ],
            "evidence_requests": [],
            "summary": "Cited construct but caller context still partial.",
        },
    }
    single_calls = 0

    def _infer_cited_no_requests(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal single_calls
        del timeout_seconds
        single_calls += 1
        return ModelResult({"schema": request.schema, **cited_no_req_final}, input_tokens=80, output_tokens=20)

    out_single = run_cell(ver_spec, infer=_infer_cited_no_requests, core=FakeCore(), capability=ver_cap, receipts_root=tmp_path / "cited_no_req", validate_final=validate_ver)
    assert out_single.record.status is CellStatus.SUCCEEDED
    assert single_calls == 1
    assert out_single.counts["turns"] == 1

    empty_req_final = {
        "action": "final",
        "result": {
            "schema": "appsec-review/verifier-result/1",
            "claim_id": "claim-1",
            "proposed_disposition": "insufficient_evidence",
            "evidence_relations": [],
            "evidence_requests": [],
            "summary": "No evidence requests and zero citations.",
        },
    }
    citationless_calls = 0

    def _infer_citationless(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal citationless_calls
        del timeout_seconds
        citationless_calls += 1
        return ModelResult({"schema": request.schema, **empty_req_final}, input_tokens=80, output_tokens=20)

    out_citationless = run_cell(ver_spec, infer=_infer_citationless, core=FakeCore(), capability=ver_cap, receipts_root=tmp_path / "no_req", validate_final=validate_ver)
    assert out_citationless.record.status is CellStatus.SUCCEEDED
    assert citationless_calls == 2
    assert out_citationless.counts["turns"] == 2

    twice_calls = 0

    def _infer_twice(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal twice_calls
        del timeout_seconds
        twice_calls += 1
        return ModelResult({"schema": request.schema, **lazy_punt}, input_tokens=80, output_tokens=20)

    out_twice = run_cell(ver_spec, infer=_infer_twice, core=FakeCore(), capability=ver_cap, receipts_root=tmp_path / "twice", validate_final=validate_ver)
    assert out_twice.record.status is CellStatus.SUCCEEDED
    assert twice_calls == 2
    assert out_twice.counts["turns"] == 2
