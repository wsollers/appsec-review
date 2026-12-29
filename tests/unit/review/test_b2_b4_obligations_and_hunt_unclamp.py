"""Focused unit regressions for Wave-18 Chunk 55 (B2 obligations, B4 hunt unclamp, cells expand guard, OWASP shard loop)."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.graph.contract import (
    AUTHORITY as GRAPH_AUTHORITY,
    CATALOG_SCHEMA,
    CROSS_CHECK_RULE,
    GRAPH_FACT_SCHEMA,
    NORMALIZE_RULE,
    Family,
    GraphFact,
    admissibility as graph_admissibility,
    fact_identity,
)
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.owasp_workbench.indexes import WorkbenchIndex, publish_manifest, publish_shard
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review import obligations
from appsec_review.review.adjudication import DecidingRow, PredicateOutcome, adjudicate
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, run_cell
from appsec_review.review.claims import normalize_claim
from appsec_review.review.evidence import resolve_relation
from appsec_review.review.hunt_plan import (
    ARTIFACT_SCHEMA,
    AREA_NOT_REACHED,
    AREA_REACHED,
    RESULT_SCHEMA,
    BriefInputs,
    EntryFact,
    FileFact,
    FunctionFact,
    HuntSelection,
    PlannerGuidance,
    UnitFact,
    build_brief,
    run_planner,
    validate_plan,
)
from appsec_review.review.hunt_plan_settings import BriefBounds, HuntingSettings
from appsec_review.review.independence import ActorRecord, verify_independence
from appsec_review.review.models import (
    CellRecord,
    CellStatus,
    ClaimState,
    EvidenceRelation,
    GapClass,
    Lane,
    Predicate,
    RelationKind,
    Role,
    SecurityPredicate,
)
from appsec_review.review.obligations import (
    ALWAYS_REQUIRED,
    ObligationFamily,
    obligation_family,
    required_predicates_for,
)
from appsec_review.review.package_view import PackageView
from appsec_review.review.units import RankedUnit, ReviewUnit
from appsec_review.runtime import execution_safety as safety
from appsec_review.storage import atomic_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(REPO_ROOT / "docs" / "schemas" / "inference-security-review")
PLANNER_PROFILE = ModelProfileSettings("copilot-sdk", "gpt-6.3-astra", "high", 256_000, 128_000, 0, 2, 120)
PLANNER_GUIDANCE = PlannerGuidance({"sha256": "a" * 64}, "bounded planner guidance")
SNAPSHOT = "b" * 64
MANIFEST_SHA = "1" * 64


def _eid(kind: EntityKind, key: str) -> str:
    return LogicalIdentity.derive(kind, SNAPSHOT, {"key": key}).value


def _make_review_unit(key: str, path: str) -> ReviewUnit:
    return ReviewUnit(
        key=key,
        component_id=f"comp:{path.split('/')[1]}",
        trust_boundary_id=None,
        build_unit_id="bu-main",
        range_label="r0000",
        paths=(path,),
        source_ids=(),
        leads=(),
        context=(),
        signals=(),
        operation=None,
    )


def _eight_area_fixture(
    *,
    units_per_area: tuple[int, ...] = (2, 2, 2, 2, 2, 2, 2, 2),
    agents: int = 4,
    max_areas: int = 128,
    hunt_max_units: int = 64,
    requested_agents: tuple[int, ...] = (2, 2, 1, 1, 1, 1, 1, 1),
) -> tuple[Any, dict[str, Any], tuple[RankedUnit, ...], HuntingSettings]:
    assert len(units_per_area) == 8 and len(requested_agents) == 8
    paths = tuple(f"services/svc_{idx}/handler.cpp" for idx in range(1, 9))
    files = tuple(
        FileFact(
            path=path,
            identity=_eid(EntityKind.SOURCE_FILE, path),
            language="C++",
            component_id=f"comp:svc_{idx}",
            lps=1000 - idx * 50,
            hotspot=200,
            admitted_leads=0,
            excluded_leads=0,
            other_leads=0,
        )
        for idx, path in enumerate(paths, 1)
    )
    functions = tuple(
        FunctionFact(
            identity=_eid(EntityKind.SYMBOL, f"fn_{idx}_{sub}"),
            name=f"handle_svc_{idx}_{sub}",
            path=paths[idx - 1],
            line=10 * sub,
            sinks=1 if sub == 1 else 0,
            entries=1 if sub == 1 else 0,
        )
        for idx in range(1, 9)
        for sub in (1, 2)
    )
    entries = tuple(
        EntryFact(
            identity=_eid(EntityKind.ENTRY_POINT, f"ep_{idx}"),
            path=paths[idx - 1],
            line=10,
            klass="remote",
            display=f"udp_entry_{idx}",
            function=_eid(EntityKind.SYMBOL, f"fn_{idx}_1"),
        )
        for idx in range(1, 9)
    )
    raw_units: list[ReviewUnit] = []
    for idx, count in enumerate(units_per_area, 1):
        for u_idx in range(1, count + 1):
            raw_units.append(_make_review_unit(f"unit:svc-{idx}:{u_idx:02d}", paths[idx - 1]))
    ranked = tuple(RankedUnit(unit, pos, len(raw_units)) for pos, unit in enumerate(raw_units, 1))
    unit_facts = tuple(
        UnitFact(
            key=item.unit.key,
            position=item.position,
            score=1000 - item.position,
            paths=item.unit.paths,
            operation=None,
            lead_count=0,
            hunted_by_rank=item.position <= hunt_max_units,
        )
        for item in ranked
    )
    inputs = BriefInputs(
        run_id="2026-12-15-0099",
        manifest_sha256=MANIFEST_SHA,
        components=tuple((f"comp:svc_{idx}", f"services/svc_{idx}") for idx in range(1, 9)),
        languages={"C++": 8},
        build_units=(("bu-main", ("C++",)),),
        files=files,
        functions=functions,
        entry_points=entries,
        units=unit_facts,
    )
    settings = HuntingSettings(enabled=True, agents=agents, max_areas=max_areas, planner_profile="planner")
    brief = build_brief(
        inputs,
        BriefBounds(),
        agents=settings.agents,
        max_areas=settings.max_areas,
        hunt_max_units=hunt_max_units,
    )
    areas_payload = [
        {
            "area_id": f"area-svc-{idx}",
            "title": f"Service {idx} ingress",
            "mission": f"Audit F{idx} entry E{idx} and handlers N{2 * idx - 1}..N{2 * idx}.",
            "weakness_classes": ["authn_bypass", "memory_corruption"],
            "priority": idx,
            "agents": requested_agents[idx - 1],
            "files": [f"F{idx}"],
            "functions": [f"N{2 * idx - 1}", f"N{2 * idx}"],
            "entry_points": [f"E{idx}"],
            "rationale": f"Service {idx} exposes network entry E{idx}.",
        }
        for idx in range(1, 9)
    ]
    proposal = {"schema": RESULT_SCHEMA, "areas": areas_payload, "unassigned": [], "gaps": []}
    return brief, proposal, ranked, settings


def test_b4_hunt_plan_unclamps_eight_areas_when_unit_budget_suffices_and_allocates_all_areas() -> None:
    brief, proposal, ranked, settings = _eight_area_fixture(
        units_per_area=(2, 2, 2, 2, 2, 2, 2, 2),
        agents=4,
        max_areas=128,
        hunt_max_units=64,
        requested_agents=(4, 2, 2, 1, 1, 1, 1, 1),
    )
    outcome = run_planner(
        brief,
        settings=settings,
        profile=PLANNER_PROFILE,
        infer=lambda _req, **_kw: ModelResult(proposal, input_tokens=200, output_tokens=150),
        guidance=PLANNER_GUIDANCE,
        schemas=SCHEMAS,
    )
    assert outcome.planned is True
    doc = outcome.document
    assert doc["schema"] == ARTIFACT_SCHEMA
    assert doc["summary"]["areas"] == 8
    assert doc["summary"]["reached"] == 8
    assert doc["summary"]["not_reached"] == 0
    assert all(area["status"] == AREA_REACHED and 1 <= area["agents"] <= 4 for area in doc["plan"]["areas"])

    selection = HuntSelection(doc)
    hunted, gaps, assignments, reasons = selection.select(ranked, hunt_max_units=64)
    assert len(hunted) == 16
    assert gaps == () and reasons == {}
    assert set(assignments.values()) == {f"area-svc-{idx}" for idx in range(1, 9)}

    # Skewed unit distribution (Area 1 has 60 units, Areas 2..8 have 2 units = 74 > 64):
    # all 8 reached areas still receive at least 1 hunt unit!
    skew_brief, skew_proposal, skew_ranked, skew_settings = _eight_area_fixture(
        units_per_area=(60, 2, 2, 2, 2, 2, 2, 2),
        agents=4,
        max_areas=128,
        hunt_max_units=64,
    )
    skew_outcome = run_planner(
        skew_brief,
        settings=skew_settings,
        profile=PLANNER_PROFILE,
        infer=lambda _req, **_kw: ModelResult(skew_proposal, input_tokens=200, output_tokens=150),
        guidance=PLANNER_GUIDANCE,
        schemas=SCHEMAS,
    )
    skew_sel = HuntSelection(skew_outcome.document)
    skew_hunted, _skew_gaps, skew_assignments, skew_reasons = skew_sel.select(skew_ranked, hunt_max_units=64)
    assert len(skew_hunted) == 64
    assert set(skew_assignments.values()) == {f"area-svc-{idx}" for idx in range(1, 9)}
    assert len(skew_reasons) == 74 - 64
    assert all(val.startswith("beyond_hunt_max_units:") for val in skew_reasons.values())

    # Explicit max_areas=5 honestly records areas 6..8 as not_reached.
    cap_brief, cap_proposal, _cap_ranked, cap_settings = _eight_area_fixture(
        agents=4,
        max_areas=5,
        hunt_max_units=64,
    )
    validated_cap, cap_errors = validate_plan(cap_proposal, cap_brief, cap_settings, schemas=SCHEMAS, salvage=False)
    assert cap_errors == [] and validated_cap is not None
    assert sum(1 for a in validated_cap.areas if a["status"] == AREA_REACHED) == 5
    assert sum(1 for a in validated_cap.areas if a["status"] == AREA_NOT_REACHED) == 3


@pytest.mark.parametrize(
    ("sec_pred", "cwe", "expected_family", "expected_required"),
    [
        (
            SecurityPredicate.AUTHN_BYPASS,
            "CWE-306",
            ObligationFamily.ACCESS_CONTROL,
            frozenset({
                Predicate.AFFECTED_CONSTRUCT,
                Predicate.ATTACKER_INPUT_CONTROL,
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            }),
        ),
        (
            SecurityPredicate.AUTHN_BYPASS,
            "CWE-287",
            ObligationFamily.ACCESS_CONTROL,
            frozenset({
                Predicate.AFFECTED_CONSTRUCT,
                Predicate.ATTACKER_INPUT_CONTROL,
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            }),
        ),
        (
            SecurityPredicate.AUTHN_BYPASS,
            "CWE-798",
            ObligationFamily.SECRETS,
            frozenset({Predicate.AFFECTED_CONSTRUCT, Predicate.MISSING_OR_INEFFECTIVE_GUARD}),
        ),
        (
            SecurityPredicate.AUTHZ_BYPASS,
            "CWE-862",
            ObligationFamily.ACCESS_CONTROL,
            frozenset({
                Predicate.AFFECTED_CONSTRUCT,
                Predicate.ATTACKER_INPUT_CONTROL,
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            }),
        ),
        (
            SecurityPredicate.AUTHZ_BYPASS,
            "CWE-639",
            ObligationFamily.ACCESS_CONTROL,
            frozenset({
                Predicate.AFFECTED_CONSTRUCT,
                Predicate.ATTACKER_INPUT_CONTROL,
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            }),
        ),
        (
            SecurityPredicate.RACE_CONDITION,
            "CWE-362",
            ObligationFamily.CONCURRENCY,
            frozenset({
                Predicate.AFFECTED_CONSTRUCT,
                Predicate.ATTACKER_INPUT_CONTROL,
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            }),
        ),
        (
            SecurityPredicate.RESOURCE_EXHAUSTION,
            "CWE-400",
            ObligationFamily.RESOURCE_CONSUMPTION,
            frozenset({
                Predicate.AFFECTED_CONSTRUCT,
                Predicate.ATTACKER_INPUT_CONTROL,
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            }),
        ),
        (
            SecurityPredicate.INFO_DISCLOSURE,
            "CWE-209",
            ObligationFamily.DISCLOSURE,
            frozenset({
                Predicate.AFFECTED_CONSTRUCT,
                Predicate.ATTACKER_INPUT_CONTROL,
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            }),
        ),
        (
            SecurityPredicate.OTHER,
            "CWE-306",
            ObligationFamily.ACCESS_CONTROL,
            frozenset({
                Predicate.AFFECTED_CONSTRUCT,
                Predicate.ATTACKER_INPUT_CONTROL,
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            }),
        ),
        (
            SecurityPredicate.MEMORY_CORRUPTION,
            "CWE-787",
            ObligationFamily.MEMORY_AND_INPUT,
            frozenset(ALWAYS_REQUIRED),
        ),
        (
            SecurityPredicate.SSRF,
            "CWE-918",
            ObligationFamily.MEMORY_AND_INPUT,
            frozenset(ALWAYS_REQUIRED),
        ),
    ],
    ids=[
        "authn-cwe306",
        "authn-cwe287",
        "secret-cwe798-precedence",
        "authz-cwe862",
        "authz-cwe639",
        "race-cwe362",
        "exhaustion-cwe400",
        "disclosure-cwe209",
        "other-rollup-cwe306",
        "memory-cwe787-s2s",
        "ssrf-cwe918-s2s",
    ],
)
def test_b2_obligation_families_map_non_taint_weaknesses_truthfully(
    sec_pred: SecurityPredicate,
    cwe: str,
    expected_family: ObligationFamily,
    expected_required: frozenset[Predicate],
) -> None:
    entity = _eid(EntityKind.SYMBOL, "target_fn")
    claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="pkg-hunt-01",
        affected_entities=[entity],
        weakness_cwe=cwe,
        security_predicate=sec_pred.value,
        preconditions=["attacker_is_unauthenticated"],
        statement="test claim",
        accepted_cwe_ids={cwe},
    ).claim
    assert obligation_family(sec_pred, cwe) is expected_family
    assert required_predicates_for(claim) == expected_required
    assert obligations.POLICY_SHA256 == obligations.sha256_hex(obligations._policy_document())


def _build_zero_dataflow_core(tmp_path: Path) -> tuple[RetrievalCore, dict[str, str]]:
    run_id = "2026-12-15-0042"
    runs_dir = tmp_path / "runs"
    run_root = runs_dir / run_id
    target_root = tmp_path / "target"
    src_rel = "src/diag/udp_console.cpp"
    src_file = target_root / src_rel
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_text = (
        "void on_diag_console(int sock_fd, const Packet& pkt) {\n"
        "    execute_admin_diag(pkt.cmd);\n"
        "}\n"
        "bool verify_bearer_token(const Header& hdr) {\n"
        "    return !hdr.raw.empty();\n"
        "}\n"
        "void delete_tenant_project(const Request& req) {\n"
        "    db_remove_project(req.project_id);\n"
        "}\n"
    )
    src_file.write_text(src_text, encoding="utf-8")
    fsha = file_sha256(src_file)
    fsize = src_file.stat().st_size

    def _loc(start_line: int, end_line: int, tag: str) -> SourceLocation:
        return SourceLocation(
            SNAPSHOT,
            src_rel,
            fsha,
            0,
            max(0, fsize - 1),
            start_line,
            end_line,
            1,
            1,
            {"native": tag},
            "fixture-exact",
            1.0,
            False,
        )

    scope_id = "codeql:c/c++:diag:" + "3" * 16
    graph_fp = index_fingerprint(
        name="graph",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"sha256": "1" * 64}],
        tool_identity={"tool": "codeql-fixture"},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    graph_db = run_root / "data" / "indices" / "graph" / "cpp-diag.sqlite"
    builder = IndexBuilder(
        graph_db,
        name="graph",
        fingerprint=graph_fp,
        target_snapshot=SNAPSHOT,
        shard_id="cpp-diag",
    )

    diag_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": "on_diag_console"})
    token_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": "verify_bearer_token"})
    token_ast = LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"name": "verify_bearer_return"})
    authz_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": "delete_tenant_project"})
    authz_ast = LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"name": "delete_project_call"})

    for ident, name, start_ln, end_ln in (
        (diag_sym, "on_diag_console", 1, 3),
        (token_sym, "verify_bearer_token", 4, 6),
        (token_ast, "return !hdr.raw.empty()", 5, 5),
        (authz_sym, "delete_tenant_project", 7, 9),
        (authz_ast, "db_remove_project(req.project_id)", 8, 8),
    ):
        builder.add_entity(EntityRecord(ident, name, name, name, {}, _loc(start_ln, end_ln, name)))

    def _base_fact(family: Family, result: dict[str, Any]) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": GRAPH_FACT_SCHEMA,
            "family": family.value,
            "producer": {
                "name": "codeql-export",
                "tool_version": "2.27.0",
                "export_pack_sha256": "c" * 64,
                "catalog_version": CATALOG_SCHEMA,
                "rule_version": NORMALIZE_RULE,
            },
            "scope": {
                "scope_id": scope_id,
                "language": "c/c++",
                "build_unit_id": "diag",
                "component_id": "comp:diag",
            },
            "exact": True,
            "coverage_status": "complete",
            "gaps": [],
            "cross_check": {"rule": CROSS_CHECK_RULE, "state": "agree", "producers": [
                {"name": "codeql", "state": "agree", "method": "ql"},
                {"name": "tree-sitter", "state": "agree", "method": "ast"},
            ]},
            "result": result,
            "upstream": [],
            "authority": GRAPH_AUTHORITY,
        }
        payload["admissibility"] = graph_admissibility(payload)
        assert payload["admissibility"]["direct_eligible"] is True
        return payload

    udp_entry_id = fact_identity(
        Family.ENTRY_POINT,
        SNAPSHOT,
        {"scope_id": scope_id, "path": src_rel, "start_byte": 0, "end_byte": 48, "source_class": "remote"},
    )
    udp_entry_payload = _base_fact(
        Family.ENTRY_POINT,
        {"source_class": "remote", "enclosing_function": {"symbol": diag_sym.value}, "summary": "UDP recvfrom packet"},
    )
    builder.add_entity(GraphFact(udp_entry_id, "entry:udp_diag", udp_entry_payload, _loc(1, 1, "udp_entry")).to_entity())

    guard_none_id = fact_identity(
        Family.GUARD_FACT,
        SNAPSHOT,
        {
            "scope_id": scope_id,
            "sink_identity": diag_sym.value,
            "condition_path": src_rel,
            "condition_start_byte": 50,
            "condition_end_byte": 80,
        },
    )
    guard_none_payload = _base_fact(
        Family.GUARD_FACT,
        {"guard_state": "none", "polarity": "absent", "condition": None, "comparison": None, "destination": {"object_bytes": None}},
    )
    builder.add_entity(GraphFact(guard_none_id, "guard:none_diag", guard_none_payload, _loc(2, 2, "guard_none")).to_entity())

    builder.add_coverage("graph:cpp-diag", "complete")
    graph_sha = builder.build()
    graph_shard = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_sha,
        graph_fp,
        graph_db.relative_to(run_root).as_posix(),
        {"producer": "codeql"},
        (),
        "cpp-diag",
    )
    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=[graph_shard],
    )
    core = RetrievalCore(runs_dir, run_id, manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path))
    ids = {
        "diag_sym": diag_sym.value,
        "udp_entry": udp_entry_id.value,
        "guard_none": guard_none_id.value,
        "token_sym": token_sym.value,
        "token_ast": token_ast.value,
        "authz_sym": authz_sym.value,
        "authz_ast": authz_ast.value,
    }
    return core, ids


def _blind_cell(core: RetrievalCore, role: Role, cell_id: str, receipt_sha: str) -> Any:
    cap = CellCapability.issue(
        run_id=core.run_id,
        manifest_sha256=core.manifest_sha256,
        package_id="pkg-hunt-diag",
        package_sha256="5" * 64,
        role=role,
        round=0,
        tools=("find", "read_excerpt", "query_code_graph"),
        indexes=("graph",),
        entities=(),
        max_queries=8,
        max_turns=4,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
        scanner_blind=True,
    )
    spec = SimpleNamespace(role=role, round=0)
    record = CellRecord(
        cell_id=cell_id,
        lane=Lane.HUNT,
        package_id="pkg-hunt-diag",
        role=role,
        persona="authentication_session",
        stack_profile="c_cpp",
        task="blind_verifier" if role is Role.INDEPENDENT_VERIFIER else "entry_down",
        claim_id=None,
        status=CellStatus.SUCCEEDED,
        attempts=1,
        gap_ids=(),
        receipt_sha256=receipt_sha,
    )
    return SimpleNamespace(cell_id=cell_id, spec=spec, capability=cap, record=record)


def test_b2_authn_and_authz_bypass_confirm_with_zero_dataflow_paths_and_block_without_guard(
    tmp_path: Path,
) -> None:
    core, ids = _build_zero_dataflow_core(tmp_path)
    seen_all = set(ids.values())
    receipt_red = "a" * 64
    receipt_ver = "c" * 64
    red_actor = ActorRecord("actor-" + "1" * 64, "copilot-sdk", "gemini-4-carbon", "conv-red")
    ver_actor = ActorRecord("actor-" + "2" * 64, "copilot-sdk", "gpt-6.3-astra", "conv-verifier")

    # 1) Unauthenticated UDP on_diag_console (CWE-306, authn_bypass) with 0 dataflow_path entities:
    #    pure tool/graph facts (symbol + entry_point + guard_fact) reach r5_confirmed!
    cwe306_claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="pkg-hunt-diag",
        affected_entities=[ids["diag_sym"]],
        weakness_cwe="CWE-306",
        security_predicate="authn_bypass",
        preconditions=["attacker_is_unauthenticated", "attacker_has_network_access"],
        statement="on_diag_console executes administrative diagnostics from UDP packets without authentication.",
        accepted_cwe_ids={"CWE-306"},
        origin_cell_ids=("cell-" + "1" * 64,),
    ).claim
    assert Predicate.SOURCE_TO_SINK_REACHABILITY not in required_predicates_for(cwe306_claim)

    def _resolve_direct(cell_id: str, receipt: str, pred: Predicate, entity_id: str) -> EvidenceRelation:
        rel = resolve_relation(
            core,
            claim_id=cwe306_claim.claim_id,
            predicate=pred,
            kind=RelationKind.SUPPORTS,
            entity_id=entity_id,
            producing_cell_id=cell_id,
            retrieval_receipt_sha256=receipt,
        )
        assert isinstance(rel, EvidenceRelation)
        return rel

    red_306 = [
        _resolve_direct("cell-" + "1" * 64, receipt_red, Predicate.AFFECTED_CONSTRUCT, ids["diag_sym"]),
        _resolve_direct("cell-" + "1" * 64, receipt_red, Predicate.ATTACKER_INPUT_CONTROL, ids["udp_entry"]),
        _resolve_direct("cell-" + "1" * 64, receipt_red, Predicate.MISSING_OR_INEFFECTIVE_GUARD, ids["guard_none"]),
    ]
    ver_306 = [
        _resolve_direct("cell-" + "2" * 64, receipt_ver, Predicate.AFFECTED_CONSTRUCT, ids["diag_sym"]),
        _resolve_direct("cell-" + "2" * 64, receipt_ver, Predicate.ATTACKER_INPUT_CONTROL, ids["udp_entry"]),
        _resolve_direct("cell-" + "2" * 64, receipt_ver, Predicate.MISSING_OR_INEFFECTIVE_GUARD, ids["guard_none"]),
    ]
    ind_306, ind_gaps_306 = verify_independence(
        ver_actor,
        [red_actor],
        b'{"clean":true}',
        ["on_diag_console executes administrative"],
        ver_306,
        required_predicates_for(cwe306_claim),
        {receipt_ver},
        claim_id=cwe306_claim.claim_id,
    )
    assert ind_306 is True and ind_gaps_306 == []
    dec_306 = adjudicate(cwe306_claim, [*red_306, *ver_306], ind_306, seen_all, ())
    assert dec_306.state is ClaimState.CONFIRMED
    assert dec_306.deciding_row is DecidingRow.CONFIRMED
    assert dec_306.gaps == ()

    # Missing missing_or_ineffective_guard MUST stay unconfirmed (r6_supported)!
    dec_306_missing_guard = adjudicate(cwe306_claim, [*red_306[:2], *ver_306[:2]], False, seen_all, ())
    assert dec_306_missing_guard.state is ClaimState.SUPPORTED
    assert dec_306_missing_guard.deciding_row is DecidingRow.SUPPORTED
    assert [(g.gap_class, g.predicate, g.reason) for g in dec_306_missing_guard.gaps] == [
        (GapClass.EVIDENCE_GAP, Predicate.MISSING_OR_INEFFECTIVE_GUARD, "missing_direct_evidence")
    ]

    # 2) Missing token verification (CWE-287 authn_bypass) and missing authz (CWE-862 authz_bypass)
    #    via blind hunter + blind verifier construct citations with 0 dataflow_path facts!
    ctx = SimpleNamespace(core=core, rule_predicates={}, settings=SimpleNamespace(warrants=None))
    hunter_cell = _blind_cell(core, Role.HYPOTHESIS_HUNTER, "cell-" + "3" * 64, receipt_red)
    verifier_cell = _blind_cell(core, Role.INDEPENDENT_VERIFIER, "cell-" + "4" * 64, receipt_ver)

    for cwe, sec_pred, sym_key, ast_key, stmt in (
        (
            "CWE-287",
            "authn_bypass",
            "token_sym",
            "token_ast",
            "verify_bearer_token accepts any non-empty header without cryptographic verification.",
        ),
        (
            "CWE-862",
            "authz_bypass",
            "authz_sym",
            "authz_ast",
            "delete_tenant_project removes any tenant project without checking caller authorization.",
        ),
    ):
        claim = normalize_claim(
            lane=Lane.HUNT,
            package_id="pkg-hunt-diag",
            affected_entities=[ids[sym_key]],
            weakness_cwe=cwe,
            security_predicate=sec_pred,
            preconditions=["attacker_controls_request_field"],
            statement=stmt,
            accepted_cwe_ids={cwe},
            origin_cell_ids=(hunter_cell.cell_id,),
        ).claim
        items = [
            {"predicate": Predicate.AFFECTED_CONSTRUCT.value, "kind": "supports", "entity_id": ids[sym_key]},
            {"predicate": Predicate.ATTACKER_INPUT_CONTROL.value, "kind": "supports", "entity_id": ids["udp_entry"]},
            {"predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "kind": "supports", "entity_id": ids[ast_key]},
        ]
        red_rels, red_gaps = teams._relations(ctx, hunter_cell, claim.claim_id, items, seen_all, claim=claim)
        ver_rels, ver_gaps = teams._relations(ctx, verifier_cell, claim.claim_id, items, seen_all, claim=claim)
        assert red_gaps == [] and ver_gaps == []

        ind_ok, ind_gaps = verify_independence(
            ver_actor,
            [red_actor],
            b'{"clean":true}',
            [stmt[:28]],
            ver_rels,
            required_predicates_for(claim),
            {receipt_ver},
            claim_id=claim.claim_id,
        )
        assert ind_ok is True and ind_gaps == []
        dec = adjudicate(claim, [*red_rels, *ver_rels], ind_ok, seen_all, ())
        assert dec.state is ClaimState.CONFIRMED
        assert dec.deciding_row is DecidingRow.CONFIRMED

        dec_unconfirmed = adjudicate(claim, [*red_rels[:2], *ver_rels[:2]], False, seen_all, ())
        assert dec_unconfirmed.state is ClaimState.SUPPORTED
        assert dec_unconfirmed.deciding_row is DecidingRow.SUPPORTED
        assert {g.predicate for g in dec_unconfirmed.gaps} == {Predicate.MISSING_OR_INEFFECTIVE_GUARD}


class _CellStubCore:
    manifest_sha256 = MANIFEST_SHA

    def __init__(self, span_id: str) -> None:
        self.span_id = span_id
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def find(self, **parameters: Any) -> dict[str, Any]:
        self.calls.append(("find", parameters))
        rows = [
            {
                "identity": self.span_id,
                "kind": "source_span",
                "name": "on_diag_console",
                "payload": {},
                "index": "source",
                "shard_id": "default",
                "location": {"path": "src/diag.cpp", "start_line": 1, "end_line": 4},
            }
        ]
        if "identity" in parameters:
            rows = [r for r in rows if r["identity"] == parameters["identity"]]
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": "find",
            "run_id": "2026-12-15-0001",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "2" * 64},
            "indexes": ["source"],
            "results": rows,
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }


def test_cells_expand_missing_files_without_package_view_returns_unknown_label_and_zero_faults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fault_events: list[tuple[str, str]] = []
    monkeypatch.setattr(safety, "fail", lambda reason, *, action="operation", expected=False: fault_events.append((action, reason)))
    monkeypatch.setattr(safety, "retain_failure", lambda action, exc, **_kw: fault_events.append((action, type(exc).__name__)))

    span_id = _eid(EntityKind.SOURCE_SPAN, "diag_span")
    core = _CellStubCore(span_id)
    cap = CellCapability.issue(
        run_id="2026-12-15-0001",
        manifest_sha256=MANIFEST_SHA,
        package_id="pkg-club-bridge",
        package_sha256="3" * 64,
        role=Role.INDEPENDENT_VERIFIER,
        round=0,
        tools=("find", "expand"),
        indexes=("source",),
        entities=(span_id,),
        max_queries=6,
        max_turns=5,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
        scanner_blind=True,
    )

    turns_none_view = [
        {"action": "retrieve", "requests": [{"tool": "expand", "parameters": {"files": ["unknown_or_missing"]}}]},
        {"action": "retrieve", "requests": [{"tool": "expand", "parameters": {"files": "unknown_or_missing_str"}}]},
        {"action": "final", "result": {"ok": True}},
    ]
    seen_requests: list[ReviewModelRequest] = []

    def infer_none_view(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds == 60
        seen_requests.append(request)
        step = turns_none_view[len(seen_requests) - 1]
        return ModelResult({"schema": TURN_SCHEMA, **step}, input_tokens=80, output_tokens=20)

    cell_spec_none = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.HUNT,
        package_id="pkg-club-bridge",
        package_sha256="3" * 64,
        claim_id=None,
        role=Role.INDEPENDENT_VERIFIER,
        persona="generalist",
        stack_profile="c_cpp",
        strategy=None,
        task="blind_verifier",
        task_input={"locator_paths": ["src/diag.cpp"]},
        round=0,
        round_delta_sha256=None,
        evidence_set=(span_id,),
        guidance_bundle_sha256="4" * 64,
        guidance_text="bounded verifier guidance",
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="high",
        max_input_tokens=32000,
        max_output_tokens=8000,
        timeout_seconds=60,
        output_schema="appsec-review/verifier-compact/1",
        validator_version="test/1",
        view=None,
    )
    outcome_none = run_cell(
        cell_spec_none,
        capability=cap,
        core=core,
        infer=infer_none_view,
        validate_final=lambda _res: [],
        receipts_root=tmp_path / "receipts-none",
    )
    assert outcome_none.record.status is CellStatus.SUCCEEDED
    assert outcome_none.gaps == ()
    assert fault_events == []

    resp_list = seen_requests[1].transcript[-1]["responses"][0]
    resp_str = seen_requests[2].transcript[-1]["responses"][0]
    assert resp_list["status"] == "denied" and resp_list["code"] == "unknown_label"
    assert resp_str["status"] == "denied" and resp_str["code"] == "unknown_label"

    receipt_doc = json.loads(outcome_none.receipt_paths[0].read_text(encoding="utf-8"))
    assert [ev["denial_code"] for ev in receipt_doc["security_events"]] == ["unknown_label", "unknown_label"]

    empty_files_view = PackageView(
        document={},
        labels={"K1": span_id},
        files={},
        locator_paths=frozenset({"src/diag.cpp"}),
        lead_refs=(),
        packaged_refs=frozenset({span_id}),
    )
    turns_label_fallback = [
        {"action": "retrieve", "requests": [{"tool": "expand", "parameters": {"files": ["K1"]}}]},
        {"action": "retrieve", "requests": [{"tool": "expand", "parameters": {"files": "missing_table.jsonl"}}]},
        {"action": "final", "result": {"ok": True}},
    ]
    seen_view_reqs: list[ReviewModelRequest] = []

    def infer_empty_files(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_view_reqs.append(request)
        step = turns_label_fallback[len(seen_view_reqs) - 1]
        return ModelResult({"schema": TURN_SCHEMA, **step}, input_tokens=80, output_tokens=20)

    outcome_view = run_cell(
        replace(cell_spec_none, view=empty_files_view),
        capability=cap,
        core=core,
        infer=infer_empty_files,
        validate_final=lambda _res: [],
        receipts_root=tmp_path / "receipts-view",
    )
    assert outcome_view.record.status is CellStatus.SUCCEEDED
    assert outcome_view.gaps == ()
    assert fault_events == []
    first_view_resp = seen_view_reqs[1].transcript[-1]["responses"][0]
    second_view_resp = seen_view_reqs[2].transcript[-1]["responses"][0]
    assert first_view_resp["status"] == "ok" and first_view_resp["results"][0]["identity"] == span_id
    assert second_view_resp["status"] == "denied" and second_view_resp["code"] == "unknown_label"


def test_owasp_workbench_index_iterates_all_shards_and_continues_past_corrupt_shard(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    run_id = "2026-12-15-0077"
    run_root = runs_dir / run_id
    run_root.mkdir(parents=True)

    shard_a = publish_shard(
        run_root,
        family="control-result",
        shard_id="comp-a",
        records=[{"component": "comp-a", "control": "ASVS:5.0.0:V1.1.1", "control_status": "satisfied"}],
        fingerprint_inputs={"shard": "a"},
    )
    shard_b = publish_shard(
        run_root,
        family="control-result",
        shard_id="comp-b",
        records=[{"component": "comp-b", "control": "ASVS:5.0.0:V2.1.1", "control_status": "not_satisfied"}],
        fingerprint_inputs={"shard": "b"},
    )
    manifest = publish_manifest(
        run_root,
        run_id=run_id,
        shards=[shard_a, shard_b],
        accepted_upstream_manifest={"sha256": "1" * 64},
        configuration_sha256="2" * 64,
    )
    atomic_json(
        run_root / "data" / "indexes" / "owasp" / "accepted.json",
        {"run_id": run_id, "manifest_path": manifest["path"], "manifest_sha256": manifest["sha256"]},
    )

    index = WorkbenchIndex(runs_dir, run_id)
    all_res = index.query(family="control-result")
    assert [row["shard_id"] for row in all_res["results"]] == ["comp-a", "comp-b"]
    assert all_res["coverage_gaps"] == []

    empty_res = index.query(family="applicability")
    assert empty_res["results"] == []

    shard_a_path = run_root / shard_a["path"]
    shard_a_path.chmod(0o644)
    shard_a_path.write_text('{"tampered": true}\n', encoding="utf-8")
    partial_res = WorkbenchIndex(runs_dir, run_id).query(family="control-result")
    assert [row["shard_id"] for row in partial_res["results"]] == ["comp-b"]
    assert partial_res["coverage_gaps"] == ["control-result/comp-a: shard resolution failed"]
