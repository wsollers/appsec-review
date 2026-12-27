"""Focused unit tests for Wave-20 Chunk 61:
1. Pre-fanout semantic candidate claim deduplication in teams.py (umbrella vs specific CWE).
2. Crypto-signal gating for auxiliary cryptography_data_protection sweeps in teams.py.
3. Closed EntityKind and RelationKind enums + tight resolve_evidence identity pattern in mcp/schema.py.
4. Index-backed gating of resolve_evidence in capability.tool_has_granted_index.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
import shutil
import threading
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.config.inference_review import (
    InferenceSecurityReviewSettings,
    parse_inference_review_settings,
)
from appsec_review.guidance import load_persona_covers, load_registry
from appsec_review.guidance.cards import review_tool_catalog
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_inference_security_review.job import _taxonomy
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    PackageWork,
    ReviewContext,
    _claim_preference_key,
    _red_cells,
    _semantic_defect_key,
    _unlaunched_red_cells,
    route,
    run_team,
)
from appsec_review.mcp.schema import ENTITY_KIND, RELATION_KIND, RESOLVE_EVIDENCE_IDENTITY, TOOLS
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
from appsec_review.review.budget import JobBudget
from appsec_review.review.capability import (
    AuthorityDenied,
    Authorized,
    CellCapability,
    tool_has_granted_index,
)
from appsec_review.review.claims import normalize_claim
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import Lane, Role
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.storage import file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "target-sha256:" + "7" * 64
TURN_SCHEMA = "appsec-review/worker-turn/1"
ALL_ACCEPTED_CWES = frozenset({
    "CWE-22", "CWE-23",
    "CWE-74", "CWE-77", "CWE-78", "CWE-88",
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787",
    "CWE-190", "CWE-191", "CWE-195", "CWE-681",
    "CWE-284", "CWE-285", "CWE-862", "CWE-863",
    "CWE-287", "CWE-306",
    "CWE-327", "CWE-416",
})


@pytest.fixture(autouse=True)
def _fast_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


@pytest.fixture(scope="module")
def review_assets() -> dict[str, Any]:
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    base_settings = parse_inference_review_settings(
        raw_toml["jobs"]["job_inference_security_review"]["settings"]
    )
    registry = load_registry(REPO_ROOT)
    vocabulary, crosswalk = _taxonomy(REPO_ROOT)
    covers = load_persona_covers(REPO_ROOT, registry)
    role_tools = {name: tuple(val.get("tools", ())) for name, val in registry["roles"].items()}
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
    return {
        "base_settings": base_settings,
        "vocabulary": vocabulary,
        "crosswalk": crosswalk,
        "covers": covers,
        "role_tools": role_tools,
        "schemas": schemas,
        "bundles": {},
        "populations": {},
        "population_lock": threading.Lock(),
    }


@pytest.fixture(scope="module")
def core_fixture(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    base = tmp_path_factory.mktemp("chunk61-core")
    run_id = "2026-12-15-0061"
    runs_dir = base / "runs"
    run_root = runs_dir / run_id
    target_root = base / "target"

    file_contents = {
        "src/packet_copy.cpp": [
            "void copy_packet(char* dst, const char* src, int len) {",
            "    memcpy(dst, src, len);",
            "}",
        ],
        "src/crud_item.cpp": [
            "int update_quantity(int current_qty, int delta) {",
            "    return current_qty + delta;",
            "}",
        ],
        "src/legacy_digest.cpp": [
            "void compute_legacy_mac(const unsigned char* msg, unsigned int n) {",
            "    const EVP_MD* md = EVP_MD_5();",
            "    HMAC_Init_ex(nullptr, nullptr, 0, md, nullptr);",
            "}",
        ],
        "src/peer_channel.cpp": [
            "int open_peer_channel(int fd) {",
            "    return TLS_client_connect(fd);",
            "}",
        ],
    }

    files_meta: dict[str, tuple[Path, str]] = {}
    for rel_path, lines in file_contents.items():
        fpath = target_root / rel_path
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
        files_meta[rel_path] = (fpath, file_sha256(fpath))

    def _loc(rel_path: str, start_line: int, end_line: int, tag: str) -> SourceLocation:
        fpath, fsha = files_meta[rel_path]
        size = fpath.stat().st_size
        return SourceLocation(
            SNAPSHOT, rel_path, fsha, 0, max(0, size - 1),
            start_line, end_line, 1, 1, {"native": tag}, "fixture-exact", 1.0, False,
        )

    graph_fp = index_fingerprint(
        name="graph", target_snapshot=SNAPSHOT, producer_artifacts=[{"sha256": "1" * 64}],
        tool_identity={"tool": "codeql-fixture"}, parser_identity="p/1",
        normalizer_identity="n/1", mapping_identity="m/1",
    )
    graph_db = run_root / "data" / "indices" / "graph" / "cpp-main.sqlite"
    gb = IndexBuilder(graph_db, name="graph", fingerprint=graph_fp, target_snapshot=SNAPSHOT, shard_id="cpp-main")

    sym_copy = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/packet_copy.cpp", "name": "copy_packet"})
    sym_crud = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/crud_item.cpp", "name": "update_quantity"})
    sym_digest = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/legacy_digest.cpp", "name": "compute_legacy_mac"})
    sym_tls = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/peer_channel.cpp", "name": "open_peer_channel"})
    entry_copy = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"path": "src/packet_copy.cpp", "entry": "copy_packet"})
    sink_copy = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"path": "src/packet_copy.cpp", "line": 2})

    for ident, name, rel_path, end_ln in (
        (sym_copy, "copy_packet", "src/packet_copy.cpp", 3),
        (sym_crud, "update_quantity", "src/crud_item.cpp", 3),
        (sym_digest, "compute_legacy_mac", "src/legacy_digest.cpp", 4),
        (sym_tls, "open_peer_channel", "src/peer_channel.cpp", 3),
    ):
        gb.add_entity(EntityRecord(
            ident, name, f"svc::{name}", name,
            {"qualified_name": f"svc::{name}", "resolution_tier": "hybrid_fused"},
            _loc(rel_path, 1, end_ln, f"sym_{name}"),
        ))
    gb.add_entity(EntityRecord(
        entry_copy, "copy_packet", "copy_packet", "entry copy_packet",
        {"admissibility": {"direct_eligible": True}},
        _loc("src/packet_copy.cpp", 1, 3, "entry_copy"),
    ))
    gb.add_entity(EntityRecord(
        sink_copy, "memcpy", "memcpy", "sink memcpy",
        {
            "admissibility": {"direct_eligible": True},
            "result": {"enclosing_function": {"symbol": sym_copy.value}, "sink_class": "memory_write"},
        },
        _loc("src/packet_copy.cpp", 2, 2, "sink_copy"),
    ))
    gb.add_coverage("graph:cpp-main", "complete")
    graph_shard = IndexIdentity(
        "graph", "appsec-review/retrieval-index/2", gb.build(), graph_fp,
        graph_db.relative_to(run_root).as_posix(), {"producer": "codeql"}, (), "cpp-main",
    )

    source_fp = index_fingerprint(
        name="source", target_snapshot=SNAPSHOT, producer_artifacts=[{"sha256": "2" * 64}],
        tool_identity={"tool": "catalog-fixture"}, parser_identity="p/1",
        normalizer_identity="n/1", mapping_identity="m/1",
    )
    source_db = run_root / "data" / "indices" / "source" / "source-main.sqlite"
    sb = IndexBuilder(source_db, name="source", fingerprint=source_fp, target_snapshot=SNAPSHOT, shard_id="source-main")
    src_ids: dict[str, str] = {}
    tag_ids: dict[str, str] = {}
    for rel_path, (fpath, _fsha) in files_meta.items():
        s_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path})
        src_ids[rel_path] = s_ident.value
        lines = fpath.read_text(encoding="utf-8").splitlines()
        sb.add_entity(EntityRecord(
            s_ident, rel_path, rel_path, Path(rel_path).stem, {"language": "cpp", "lines": lines},
            _loc(rel_path, 1, len(lines), f"src_{Path(rel_path).stem}"),
        ))
    for idx_t, tag_name in enumerate(("role:logging", "cwe:120", "func:crypto:hash")):
        t_ident = LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, SNAPSHOT, {"id": f"tag-{idx_t}"})
        tag_ids[tag_name] = t_ident.value
        sb.add_entity(EntityRecord(
            t_ident, tag_name, tag_name, tag_name, {"tag": tag_name}, _loc("src/crud_item.cpp", 1, 1, f"tag_{idx_t}"),
        ))
    sb.add_coverage("source:source-main", "complete")
    source_shard = IndexIdentity(
        "source", "appsec-review/retrieval-index/2", sb.build(), source_fp,
        source_db.relative_to(run_root).as_posix(), {"producer": "catalog"}, (), "source-main",
    )

    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(
        manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target_root,
        indexes=[graph_shard, source_shard],
    )
    return {
        "run_root": run_root,
        "run_id": run_id,
        "files_meta": files_meta,
        "src_ids": src_ids,
        "tag_ids": tag_ids,
        "ids": {
            "sym_copy": sym_copy.value,
            "sym_crud": sym_crud.value,
            "sym_digest": sym_digest.value,
            "sym_tls": sym_tls.value,
            "entry_copy": entry_copy.value,
            "sink_copy": sink_copy.value,
        },
    }


def _make_settings(
    base: InferenceSecurityReviewSettings,
    *,
    red_per_team: int = 2,
    blue_per_team: int = 1,
    max_rounds: int = 1,
) -> InferenceSecurityReviewSettings:
    judge_cfg = base.roles[Role.ADJUDICATION_JUDGE]
    roles_map = MappingProxyType({
        **base.roles,
        Role.ADJUDICATION_JUDGE: replace(judge_cfg, enabled=True, when="all", judges_per_claim=1, workers=1),
    })
    return replace(
        base,
        teams=replace(base.teams, review_teams=2, red_per_team=red_per_team, blue_per_team=blue_per_team, verifier_per_team=1),
        lanes=replace(base.lanes, hunt_max_claims_per_package=4),
        rounds=replace(base.rounds, max_rounds=max_rounds, stable_rounds_required=1, selective_followup_enabled=False, max_reanalysis_bounces=0),
        roles=roles_map,
        retry=replace(base.retry, max_attempts=1),
    )


def _make_ctx(
    tmp_dir: Path,
    fx: Mapping[str, Any],
    assets: Mapping[str, Any],
    settings: InferenceSecurityReviewSettings,
    infer_fn: Any,
) -> ReviewContext:
    run_copy = tmp_dir / fx["run_id"]
    if not run_copy.exists():
        shutil.copytree(fx["run_root"], run_copy)
    manifest_path = run_copy / "data" / "manifest.json"
    core = RetrievalCore(tmp_dir, fx["run_id"], manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path))
    return ReviewContext(
        run_root=run_copy,
        run_id=fx["run_id"],
        repository_root=REPO_ROOT,
        settings=settings,
        core=core,
        infer=infer_fn,
        receipts_root=run_copy / "data" / "cells",
        budget=JobBudget(tmp_dir / "budget", settings.budgets),
        semaphore=ReviewTeamSemaphore.for_run(tmp_dir, settings.teams.review_teams),
        vocabulary=assets["vocabulary"],
        crosswalk=assets["crosswalk"],
        covers=assets["covers"],
        role_tools=assets["role_tools"],
        schemas=assets["schemas"],
        accepted_cwe_ids=ALL_ACCEPTED_CWES,
        rule_predicates={},
        source_languages={sid: "cpp" for sid in fx["src_ids"].values()},
        build_unit_languages={"svc": ("cpp",)},
        index_names=("source", "graph"),
        available_sources=(),
        _bundles=assets["bundles"],
        _populations=assets["populations"],
        _population_lock=assets["population_lock"],
    )


def _make_package(
    fx: Mapping[str, Any],
    pkg_id: str,
    *,
    rel_path: str,
    fn_id: str,
    fn_name: str,
    extra_entities: tuple[str, ...] = (),
    tag_names: tuple[str, ...] = (),
    graph_families: tuple[str, ...] = ("entry_point", "sink_site"),
) -> PackageWork:
    fpath, fsha = fx["files_meta"][rel_path]
    line_count = len(fpath.read_text(encoding="utf-8").splitlines())
    src_id = fx["src_ids"][rel_path]
    context_rows = [
        {"id": fx["tag_ids"][tname], "kind": "tag_assignment", "role": "tag", "name": tname}
        for tname in tag_names
    ]
    ent_ids = tuple(dict.fromkeys([src_id, fn_id, *extra_entities, *(r["id"] for r in context_rows)]))
    doc = {
        "schema": "appsec-review/review-package/7",
        "kind": "hunt",
        "lane": "hunt",
        "lead_family": None,
        "package_id": pkg_id,
        "scope": {
            "component_id": "component:svc",
            "build_unit_id": "svc",
            "partition_key": f"svc#{pkg_id}",
            "source_ids": [src_id],
            "operation": {
                "source_id": src_id,
                "path": rel_path,
                "file_sha256": fsha,
                "start_line": 1,
                "end_line": line_count,
                "questions": [f"audit {fn_name}"],
                "limitations": [],
                "model_context": [],
            },
        },
        "lead_menu": [],
        "context": context_rows,
        "coverage_gaps": [],
        "proof_obligations": [],
        "retrieval": {
            "entity_ids": list(ent_ids),
            "graph_families": list(graph_families),
        },
        "neighborhood": {
            "rule": "appsec-review/package-neighborhood/3",
            "function": {
                "symbol": fn_id,
                "name": fn_name,
                "path": rel_path,
                "start_line": 1,
                "file_sha256": fsha,
                "basis": "exact",
            },
            "entries": [],
            "sinks": [],
            "ranges": [],
            "guards": [],
            "callers": [],
            "callees": [],
            "flows": [],
            "corroboration": [],
        },
    }
    return PackageWork(
        package_id=pkg_id,
        lane=Lane.HUNT,
        sha256=sha256_hex(doc),
        document=doc,
        rank=(0, pkg_id),
        basis=sha256_hex({"pkg": pkg_id, "fn": fn_id}),
        entities=ent_ids,
        unit_key=f"unit:{pkg_id}",
    )


@pytest.mark.parametrize("umbrella_finishes_first", [True, False])
def test_pre_fanout_dedup_coalesces_umbrella_cwe119_into_specific_cwe787_and_runs_single_cascade(
    tmp_path: Path,
    core_fixture: Mapping[str, Any],
    review_assets: Mapping[str, Any],
    umbrella_finishes_first: bool,
) -> None:
    ids = core_fixture["ids"]
    pkg = _make_package(
        core_fixture,
        f"hunt_pkg-dedup-{int(umbrella_finishes_first)}",
        rel_path="src/packet_copy.cpp",
        fn_id=ids["sym_copy"],
        fn_name="copy_packet",
        extra_entities=(ids["entry_copy"], ids["sink_copy"]),
    )

    first_red_done = threading.Event()
    role_call_counts: dict[str, int] = {}
    count_lock = threading.Lock()
    red_counter = [0]

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        with count_lock:
            role_call_counts[req.role] = role_call_counts.get(req.role, 0) + 1
        inp = req.task_input["input"]
        if req.role == Role.HYPOTHESIS_HUNTER.value:
            with count_lock:
                my_red = red_counter[0]
                red_counter[0] += 1
            emit_umbrella = (my_red == 0) if umbrella_finishes_first else (my_red == 1)
            if my_red == 1:
                first_red_done.wait(timeout=2.0)
            try:
                if emit_umbrella:
                    return ModelResult(
                        proposal={
                            "schema": TURN_SCHEMA,
                            "action": "final",
                            "result": {
                                "claims": [{
                                    "id": "c_umbrella",
                                    "leads": [],
                                    "cwe": "CWE-119",
                                    "security_predicate": "memory_corruption",
                                    "preconditions": ["attacker_has_network_access"],
                                    "statement": "Umbrella memory buffer bounds violation in copy_packet.",
                                    "affected": [ids["sym_copy"]],
                                    "support": {
                                        "affected_construct": [ids["sym_copy"]],
                                        "source_to_sink_reachability": [ids["sink_copy"]],
                                    },
                                    "evidence_requests": [{
                                        "predicate": "missing_or_ineffective_guard",
                                        "requested_kind": "guard_fact",
                                        "anchors": [ids["sym_copy"]],
                                        "question": "Does caller clamp len before copy_packet?",
                                    }],
                                }],
                            },
                        },
                        input_tokens=40,
                        output_tokens=20,
                    )
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "final",
                        "result": {
                            "claims": [{
                                "id": "c_specific",
                                "leads": [],
                                "cwe": "CWE-787",
                                "security_predicate": "memory_corruption",
                                "preconditions": ["attacker_controls_request_field"],
                                "statement": "Unbounded memcpy in copy_packet writes past dst buffer.",
                                "affected": [ids["sink_copy"]],
                                "support": {
                                    "attacker_input_control": [ids["entry_copy"]],
                                    "missing_or_ineffective_guard": [ids["sym_copy"]],
                                },
                            }],
                        },
                    },
                    input_tokens=40,
                    output_tokens=20,
                )
            finally:
                if my_red == 0:
                    first_red_done.set()

        if req.role == Role.BLUE_TEAM_REFUTER.value:
            return ModelResult(
                proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"stance": "unresolved", "why": "No bound check."}},
                input_tokens=30,
                output_tokens=15,
            )
        if req.role == Role.INDEPENDENT_VERIFIER.value:
            aff_lbl = inp["claim"]["hypothesis"]["affected_labels"][0]
            assert inp["claim"]["hypothesis"]["weakness_cwe"] == "CWE-787"
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "disposition": "supported",
                        "why": "Verified memcpy without length bound.",
                        "per_predicate": {
                            "affected_construct": {"stance": "supports", "cites": [aff_lbl], "why": "Present."},
                        },
                    },
                },
                input_tokens=30,
                output_tokens=15,
            )
        assert req.role == Role.ADJUDICATION_JUDGE.value
        sides = inp["sides"]
        side_letter = next(k for k, v in sides.items() if v["stance"] == "supports")
        return ModelResult(
            proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"verdict": side_letter, "per_predicate": {}, "reason": "Confirmed."}},
            input_tokens=30,
            output_tokens=15,
        )

    settings = _make_settings(review_assets["base_settings"], red_per_team=2, blue_per_team=1, max_rounds=1)
    ctx = _make_ctx(tmp_path / "stream", core_fixture, review_assets, settings, _infer)
    res = run_team(ctx, pkg, launch=True)

    assert len(res.claims) == 1
    winning = res.claims[0]
    assert winning.weakness_cwe == "CWE-787"
    assert winning.affected_entities == (ids["sym_copy"],)
    assert len(winning.origin_cell_ids) == 2
    assert set(winning.preconditions) == {
        "attacker_controls_request_field",
        "attacker_has_network_access",
    }
    red_supported_preds = {
        rel.predicate.value
        for rel in res.relations
        if rel.claim_id == winning.claim_id and rel.producing_cell_id in winning.origin_cell_ids
    }
    assert red_supported_preds == {
        "affected_construct",
        "source_to_sink_reachability",
        "attacker_input_control",
        "missing_or_ineffective_guard",
    }
    assert len(res.requests) == 1
    assert res.requests[0]["claim_id"] == winning.claim_id
    assert role_call_counts[Role.HYPOTHESIS_HUNTER.value] == 2
    assert role_call_counts[Role.BLUE_TEAM_REFUTER.value] == 2
    assert role_call_counts[Role.INDEPENDENT_VERIFIER.value] == 1
    assert role_call_counts[Role.ADJUDICATION_JUDGE.value] == 1


def test_cwe_equivalence_families_prefer_specific_variant_without_false_merges(
    tmp_path: Path,
    core_fixture: Mapping[str, Any],
    review_assets: Mapping[str, Any],
) -> None:
    ids = core_fixture["ids"]
    ctx = _make_ctx(
        tmp_path / "families",
        core_fixture,
        review_assets,
        _make_settings(review_assets["base_settings"], red_per_team=2, max_rounds=2),
        lambda *_a, **_kw: None,
    )

    family_pairs = (
        ("CWE-119", "memory_corruption", "CWE-787", "memory_corruption"),
        ("CWE-120", "memory_corruption", "CWE-787", "memory_corruption"),
        ("CWE-787", "memory_corruption", "CWE-122", "memory_corruption"),
        ("CWE-681", "integer_error", "CWE-195", "integer_error"),
        ("CWE-190", "integer_error", "CWE-195", "integer_error"),
        ("CWE-22", "path_traversal", "CWE-23", "path_traversal"),
        ("CWE-74", "injection", "CWE-78", "command_injection"),
        ("CWE-287", "authn_bypass", "CWE-306", "authn_bypass"),
        ("CWE-284", "authz_bypass", "CWE-862", "authz_bypass"),
    )
    for broad_cwe, broad_pred, spec_cwe, spec_pred in family_pairs:
        c_broad = normalize_claim(
            lane=Lane.HUNT, package_id="p", affected_entities=[ids["sym_copy"]],
            weakness_cwe=broad_cwe, security_predicate=broad_pred, preconditions=(),
            statement="broad", accepted_cwe_ids=ALL_ACCEPTED_CWES, enclosing_symbol=ctx.enclosing_symbol,
        ).claim
        c_spec = normalize_claim(
            lane=Lane.HUNT, package_id="p", affected_entities=[ids["sink_copy"]],
            weakness_cwe=spec_cwe, security_predicate=spec_pred, preconditions=(),
            statement="specific", accepted_cwe_ids=ALL_ACCEPTED_CWES, enclosing_symbol=ctx.enclosing_symbol,
        ).claim
        assert _semantic_defect_key(ctx, c_broad) == _semantic_defect_key(ctx, c_spec)
        assert _claim_preference_key(c_spec) > _claim_preference_key(c_broad)

    c_copy_787 = normalize_claim(
        lane=Lane.HUNT, package_id="p", affected_entities=[ids["sym_copy"]], weakness_cwe="CWE-787",
        security_predicate="memory_corruption", preconditions=(), statement="s", accepted_cwe_ids=ALL_ACCEPTED_CWES,
    ).claim
    c_crud_787 = normalize_claim(
        lane=Lane.HUNT, package_id="p", affected_entities=[ids["sym_crud"]], weakness_cwe="CWE-787",
        security_predicate="memory_corruption", preconditions=(), statement="s", accepted_cwe_ids=ALL_ACCEPTED_CWES,
    ).claim
    c_copy_416 = normalize_claim(
        lane=Lane.HUNT, package_id="p", affected_entities=[ids["sym_copy"]], weakness_cwe="CWE-416",
        security_predicate="use_after_free", preconditions=(), statement="s", accepted_cwe_ids=ALL_ACCEPTED_CWES,
    ).claim
    assert _semantic_defect_key(ctx, c_copy_787) != _semantic_defect_key(ctx, c_crud_787)
    assert _semantic_defect_key(ctx, c_copy_787) != _semantic_defect_key(ctx, c_copy_416)


def test_crypto_persona_gate_skips_non_crypto_auxiliary_sweep_and_retains_crypto_packages(
    tmp_path: Path,
    core_fixture: Mapping[str, Any],
    review_assets: Mapping[str, Any],
) -> None:
    ids = core_fixture["ids"]
    settings = _make_settings(review_assets["base_settings"], red_per_team=2)
    ctx = _make_ctx(tmp_path / "crypto-gate", core_fixture, review_assets, settings, lambda *_a, **_kw: None)

    crud_pkg = _make_package(
        core_fixture, "hunt_pkg-crud", rel_path="src/crud_item.cpp",
        fn_id=ids["sym_crud"], fn_name="update_quantity",
        tag_names=("role:logging", "cwe:120"), graph_families=(),
    )
    crud_routing = route(ctx, crud_pkg)
    assert any(item["persona"] == "cryptography_data_protection" for item in crud_routing["panel"][:2])
    crud_reds = _red_cells(ctx, crud_pkg, crud_routing)
    crud_unlaunched = _unlaunched_red_cells(ctx, crud_pkg, crud_routing)
    assert len(crud_reds) == 1
    assert [c.spec.persona for c in crud_reds] == ["memory_safety_native"]
    assert [c.spec.persona for c in crud_unlaunched] == ["memory_safety_native"]

    ctx_single = replace(ctx, settings=_make_settings(review_assets["base_settings"], red_per_team=1))
    only_crypto_routing = {
        **crud_routing,
        "panel": [{"slot": 0, "strategy": "persona_sweep", "persona": "cryptography_data_protection", "persona_basis": "persona_order", "matched_tags": []}],
    }
    single_reds = _red_cells(ctx_single, crud_pkg, only_crypto_routing)
    assert len(single_reds) == 1

    digest_pkg = _make_package(
        core_fixture, "hunt_pkg-evp-hmac", rel_path="src/legacy_digest.cpp",
        fn_id=ids["sym_digest"], fn_name="compute_legacy_mac",
        tag_names=("role:logging", "cwe:120"), graph_families=(),
    )
    digest_reds = _red_cells(ctx, digest_pkg, route(ctx, digest_pkg))
    assert "cryptography_data_protection" in [c.spec.persona for c in digest_reds]

    tls_pkg = _make_package(
        core_fixture, "hunt_pkg-tls", rel_path="src/peer_channel.cpp",
        fn_id=ids["sym_tls"], fn_name="open_peer_channel",
        tag_names=("role:logging", "cwe:120"), graph_families=(),
    )
    tls_reds = _red_cells(ctx, tls_pkg, route(ctx, tls_pkg))
    assert "cryptography_data_protection" in [c.spec.persona for c in tls_reds]


def test_mcp_schema_exposes_closed_entity_and_relation_enums_and_gates_resolve_evidence() -> None:
    assert ENTITY_KIND == {"type": "string", "enum": [k.value for k in EntityKind]}
    assert RELATION_KIND == {"type": "string", "enum": [r.value for r in RelationKind]}
    assert "artifact" not in ENTITY_KIND["enum"]
    assert {"build_artifact", "executable", "library", "evidence_artifact"} <= set(ENTITY_KIND["enum"])
    assert RESOLVE_EVIDENCE_IDENTITY == {
        "type": "string",
        "pattern": "^asr:(evidence_artifact|finding_package|tool_observation):[0-9a-f]{64}$",
    }

    by_name = {tool["name"]: tool["inputSchema"]["properties"] for tool in TOOLS}
    assert by_name["find"]["kind"] == ENTITY_KIND
    assert by_name["search"]["kinds"]["items"] == ENTITY_KIND
    assert by_name["query_artifacts"]["kind"] == ENTITY_KIND
    assert by_name["trace"]["relations"]["items"] == RELATION_KIND
    assert by_name["resolve_evidence"]["identity"] == RESOLVE_EVIDENCE_IDENTITY

    blind_cat = {
        entry["name"]: entry["parameters"]["properties"]
        for entry in review_tool_catalog(
            ["find", "search", "query_artifacts", "resolve_evidence"],
            scanner_blind=True,
        )
    }
    assert "tool_observation" not in blind_cat["find"]["kind"]["enum"]
    assert "tool_observation" not in blind_cat["search"]["kinds"]["items"]["enum"]
    assert "tool_observation" not in blind_cat["query_artifacts"]["kind"]["enum"]
    assert "tool_observation" not in blind_cat["resolve_evidence"]["identity"]["pattern"]

    cap = CellCapability.issue(
        run_id="2026-12-15-0001",
        manifest_sha256="a" * 64,
        package_id="pkg-enum",
        package_sha256="b" * 64,
        role=Role.INDEPENDENT_VERIFIER,
        round=0,
        tools=("find", "trace"),
        indexes=("source", "artifacts"),
        entities=("asr:symbol:" + "1" * 64,),
        max_queries=6,
        max_turns=3,
        page_size=20,
        max_depth=3,
        scanner_blind=True,
    )
    bad = cap.authorize({"tool": "find", "parameters": {"kind": "artifact"}})
    assert isinstance(bad, AuthorityDenied) and bad.code == "schema_violation"
    for valid_kind in ("build_artifact", "executable"):
        ok = cap.authorize({"tool": "find", "parameters": {"kind": valid_kind}})
        assert isinstance(ok, Authorized)

    assert tool_has_granted_index("resolve_evidence", ("source", "graph"), scanner_blind=True) is False
    assert tool_has_granted_index("resolve_evidence", ("source", "observations"), scanner_blind=True) is False
    assert tool_has_granted_index("resolve_evidence", ("source", "evidence"), scanner_blind=True) is True
    assert tool_has_granted_index("resolve_evidence", ("source", "observations"), scanner_blind=False) is True
    assert tool_has_granted_index("resolve_evidence", ("source", "graph"), scanner_blind=False) is False
