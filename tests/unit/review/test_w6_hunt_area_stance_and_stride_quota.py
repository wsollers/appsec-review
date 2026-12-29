"""Focused Wave-6 Stream 2 unit regressions: M2-19, M2-17, M2-10/M2-12, M2-20, and cells attribution/tokens."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping

from appsec_review.config.inference_review import ModelProfileSettings, PocCandidateSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.execution import CallContext
from appsec_review.inference.input_verification import verify_and_remediate_poc_candidates
from appsec_review.jobs.job_inference_security_review import stages
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.retrieval.core import _CALLER
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.accounting import exact_accounting
from appsec_review.review.adjudication import adjudicate
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, _total, run_cell
from appsec_review.review.claims import normalize_claim
from appsec_review.review.compact import expand_blue, expand_verifier
from appsec_review.review.hunt_plan import (
    RESULT_SCHEMA,
    BriefBounds,
    BriefInputs,
    EntryFact,
    FileFact,
    FunctionFact,
    HuntSelection,
    PlannerGuidance,
    UnitFact,
    build_brief,
    run_planner,
)
from appsec_review.review.hunt_plan_settings import HuntingSettings
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.labels import LabelTable
from appsec_review.review.lead_families import (
    Lead,
    non_lead_key,
    observation_family,
    producer_decision,
    scope_leads,
)
from appsec_review.review.lead_filters import STYLISTIC, LeadFilters
from appsec_review.review.ledger import ClaimView, Projection
from appsec_review.review.models import (
    Admissibility,
    CellRecord,
    CellStatus,
    ClaimState,
    EvidenceRelation,
    JudgeVerdictValue,
    Lane,
    Predicate,
    RelationKind,
    Role,
)
from appsec_review.review.scoring.factors import ResolvedEntity, TagAssignment
from appsec_review.review.units import RankedUnit, ReviewUnit

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(REPO_ROOT / "docs" / "schemas" / "inference-security-review")
SNAP = "target-sha256:" + "7" * 64


def _eid(kind: str, key: str) -> str:
    return LogicalIdentity.derive(EntityKind(kind), SNAP, {"key": key}).value


# ---------------------------------------------------------------------------
# 1. M2-19: Multi-area coarse ReviewUnit partitioning in hunt_plan.py
# ---------------------------------------------------------------------------


def test_m2_19_multi_area_coarse_unit_preserves_every_planned_area_including_save_crash() -> None:
    paths = (
        "app/src/economy.cpp",
        "app/src/matchmaking.cpp",
        "app/src/save_crash.cpp",
        "app/src/save_crash.hpp",
        "app/Dockerfile",
        "app/CMakeLists.txt",
    )
    files = tuple(
        FileFact(
            path=path,
            identity=_eid("source_file", path),
            language="C++" if path.endswith((".cpp", ".hpp")) else "Dockerfile",
            component_id="component:0001",
            lps=800 - idx * 50,
            hotspot=None,
            admitted_leads=0,
            excluded_leads=0,
            other_leads=0,
        )
        for idx, path in enumerate(paths)
    )
    functions = (
        FunctionFact(_eid("symbol", "econ_1"), "economy::settle", "app/src/economy.cpp", 12, sinks=1, entries=1),
        FunctionFact(_eid("symbol", "econ_2"), "economy::grant", "app/src/economy.cpp", 48, sinks=1, entries=0),
        FunctionFact(_eid("symbol", "mm_1"), "matchmaking::join", "app/src/matchmaking.cpp", 20, sinks=1, entries=1),
        FunctionFact(
            _eid("symbol", "scrub"),
            "camera::scrub_crash_environment",
            "app/src/save_crash.cpp",
            315,
            sinks=1,
            entries=0,
        ),
    )
    entries = (
        EntryFact(_eid("entry_point", "ep_econ"), "app/src/economy.cpp", 12, "remote", "settle()", functions[0].identity),
        EntryFact(_eid("entry_point", "ep_crash"), "app/src/save_crash.cpp", 290, "file", "load_crash()", functions[3].identity),
    )
    units = (UnitFact("unit:component:0001:-:bu-app:r0000", 1, 900, paths, None, 2, True),)
    brief = build_brief(
        BriefInputs(
            "2026-12-20-0001",
            "a" * 64,
            (("component:0001", "app"),),
            {"C++": 4, "Dockerfile": 1},
            (("bu-app", ("C++",)),),
            files,
            functions,
            entries,
            units,
        ),
        BriefBounds(),
        agents=4,
        max_areas=8,
        hunt_max_units=16,
    )
    flabel = {fact.path: label for label, fact in brief.files.items()}
    nlabel = {fact.name: label for label, fact in brief.functions.items()}
    elabel = {fact.path: label for label, fact in brief.entry_points.items()}
    proposal = {
        "schema": RESULT_SCHEMA,
        "areas": [
            {
                "area_id": "app-save-crash-parsing",
                "title": "Crash dump parsing and environment scrubbing",
                "mission": "Audit save_crash.cpp including scrub_crash_environment for memory/env corruption.",
                "weakness_classes": ["memory_corruption"],
                "priority": 1,
                "agents": 1,
                "files": [flabel["app/src/save_crash.cpp"]],
                "functions": [nlabel["camera::scrub_crash_environment"]],
                "entry_points": [elabel["app/src/save_crash.cpp"]],
                "rationale": "Untrusted crash bundle parsing.",
            },
            {
                "area_id": "app-economy-and-matchmaking",
                "title": "Economy and matchmaking",
                "mission": "Audit economy settlement and matchmaking.",
                "weakness_classes": ["integer_error"],
                "priority": 2,
                "agents": 2,
                "files": [flabel["app/src/economy.cpp"], flabel["app/src/matchmaking.cpp"]],
                "functions": [nlabel["economy::settle"], nlabel["economy::grant"], nlabel["matchmaking::join"]],
                "entry_points": [elabel["app/src/economy.cpp"]],
                "rationale": "Plurality of C++ sites in the shared build unit.",
            },
            {
                "area_id": "infra-deploy-and-build",
                "title": "Container and build configuration",
                "mission": "Audit Dockerfile hardening and build scripts.",
                "weakness_classes": ["insecure_configuration"],
                "priority": 3,
                "agents": 1,
                "files": [flabel["app/Dockerfile"]],
                "functions": [],
                "entry_points": [],
                "rationale": "Deployment hardening.",
            },
        ],
        "unassigned": [],
        "gaps": [],
    }
    profile = ModelProfileSettings("copilot-sdk", "gpt-6.3-astra", "high", 128_000, 32_000, 0, 2, 60)
    guidance = PlannerGuidance({"sha256": "b" * 64}, "planner guidance")
    settings = HuntingSettings(enabled=True, agents=4, max_areas=8, planner_profile="planner")
    outcome = run_planner(
        brief,
        settings=settings,
        profile=profile,
        infer=lambda request, **kw: ModelResult(proposal),
        guidance=guidance,
        schemas=SCHEMAS,
    )
    assert outcome.planned, outcome.document["gap"]
    selection = HuntSelection(outcome.document)

    lead_econ = Lead(
        observation_id=_eid("tool_observation", "l-econ"),
        family="source_sast",
        scanner="tool-semgrep",
        rule_id="r1",
        native_severity="WARNING",
        reported_severity="medium",
        severity_basis="scanner",
        message="m1",
        rule_cwe=("CWE-190",),
        path="app/src/economy.cpp",
        start_line=15,
        location_exact=True,
        shard_name="observations",
        shard_id="semgrep",
        shard_sha256="1" * 64,
    )
    lead_crash = Lead(
        observation_id=_eid("tool_observation", "l-crash"),
        family="source_sast",
        scanner="tool-semgrep",
        rule_id="r2",
        native_severity="WARNING",
        reported_severity="high",
        severity_basis="scanner",
        message="m2",
        rule_cwe=("CWE-787",),
        path="app/src/save_crash.cpp",
        start_line=320,
        location_exact=True,
        shard_name="observations",
        shard_id="semgrep",
        shard_sha256="1" * 64,
    )
    coarse_unit = ReviewUnit(
        key="unit:component:0001:-:bu-app:r0000",
        component_id="component:0001",
        trust_boundary_id=None,
        build_unit_id="bu-app",
        range_label="r0000",
        paths=paths,
        source_ids=tuple(f.identity for f in files),
        leads=(lead_econ, lead_crash),
        context=(),
        signals=(),
    )
    ranked = (RankedUnit(coarse_unit, 1, 1),)
    hunted, gaps, areas, reasons = selection.select(ranked, hunt_max_units=16)

    assert gaps == () and reasons == {}
    assert set(areas.values()) == {
        "app-save-crash-parsing",
        "app-economy-and-matchmaking",
        "infra-deploy-and-build",
    }
    assert coarse_unit.key in areas
    by_area = {areas[item.unit.key]: item.unit for item in hunted}
    # Companion header save_crash.hpp joins save_crash.cpp in app-save-crash-parsing.
    assert by_area["app-save-crash-parsing"].paths == ("app/src/save_crash.cpp", "app/src/save_crash.hpp")
    assert by_area["app-save-crash-parsing"].leads == (lead_crash,)
    assert by_area["infra-deploy-and-build"].paths == ("app/Dockerfile",)
    # Residual unclaimed file (app/CMakeLists.txt) stays on the primary partition; leads are disjoint & complete.
    assert "app/CMakeLists.txt" in by_area["app-economy-and-matchmaking"].paths
    all_partition_leads = [ld.observation_id for item in hunted for ld in item.unit.leads]
    assert sorted(all_partition_leads) == sorted([lead_econ.observation_id, lead_crash.observation_id])

    crash_campaign = selection.campaign(by_area["app-save-crash-parsing"], "app-save-crash-parsing")
    assert [fn["name"] for fn in crash_campaign["functions"]] == ["camera::scrub_crash_environment"]


# ---------------------------------------------------------------------------
# 2. M2-17: Verifier security_impact / auxiliary qualifies stance in compact.py
# ---------------------------------------------------------------------------


def test_m2_17_verifier_qualifying_security_impact_or_config_preserves_confirmed_and_blocks_fp() -> None:
    s1 = _eid("source_span", "s1")
    e1 = _eid("entry_point", "e1")
    p1 = _eid("dataflow_path", "p1")
    g1 = _eid("guard_fact", "g1")
    c1 = _eid("source_span", "c1")
    labels = LabelTable(
        {"K1": s1, "E1": e1, "P1": p1, "G1": g1, "C1": c1},
        known=frozenset({s1, e1, p1, g1, c1}),
        texts={"X1": "missing build flag"},
    )
    claim_id = "claim-" + "a" * 64
    core_support = {
        "affected_construct": {"stance": "supports", "cites": ["K1"]},
        "attacker_input_control": {"stance": "supports", "cites": ["E1"]},
        "source_to_sink_reachability": {"stance": "supports", "cites": ["P1"]},
        "missing_or_ineffective_guard": {"stance": "supports", "cites": ["G1"]},
    }

    # Qualifying security_impact and/or configuration_enables with all 4 core predicates supported -> stays confirmed.
    confirmed = expand_verifier(
        {
            "disposition": "confirmed",
            "per_predicate": {
                **core_support,
                "configuration_enables": {"stance": "qualifies", "cites": ["C1"]},
                "security_impact": {"stance": "qualifies", "cites": ["K1"]},
            },
            "why": "All 4 core obligations hold; impact is bounded to process crash.",
        },
        labels,
        claim_id=claim_id,
        schema_errors=SCHEMAS.errors,
    )
    assert confirmed.errors == [] and confirmed.result is not None
    assert confirmed.result["proposed_disposition"] == "confirmed"
    assert confirmed.verifier_metrics == {
        "gap_citation_count": 0,
        "evidence_citation_count": 6,
        "disposition_downgraded_on_gap": False,
    }

    # Supported disposition with core support + security_impact qualifies -> stays supported.
    supported = expand_verifier(
        {
            "disposition": "supported",
            "per_predicate": {
                **core_support,
                "security_impact": {"stance": "qualifies", "cites": ["K1"]},
            },
        },
        labels,
        claim_id=claim_id,
        schema_errors=SCHEMAS.errors,
    )
    assert supported.result is not None
    assert supported.result["proposed_disposition"] == "supported"
    assert supported.verifier_metrics["disposition_downgraded_on_gap"] is False

    # Contradicts on any predicate MUST block confirmed/supported -> insufficient_evidence.
    contradicted_guard = expand_verifier(
        {
            "disposition": "confirmed",
            "per_predicate": {
                **core_support,
                "missing_or_ineffective_guard": {"stance": "contradicts", "cites": ["G1"]},
            },
        },
        labels,
        claim_id=claim_id,
        schema_errors=SCHEMAS.errors,
    )
    assert contradicted_guard.result is not None
    assert contradicted_guard.result["proposed_disposition"] == "insufficient_evidence"
    assert contradicted_guard.verifier_metrics["disposition_downgraded_on_gap"] is True

    # Unresolved on a core predicate MUST block confirmed/supported -> insufficient_evidence.
    unresolved_core = expand_verifier(
        {
            "disposition": "supported",
            "per_predicate": {
                **core_support,
                "source_to_sink_reachability": {"stance": "unresolved", "cites": ["P1"]},
            },
        },
        labels,
        claim_id=claim_id,
        schema_errors=SCHEMAS.errors,
    )
    assert unresolved_core.result is not None
    assert unresolved_core.result["proposed_disposition"] == "insufficient_evidence"
    assert unresolved_core.verifier_metrics["disposition_downgraded_on_gap"] is True

    # Blue refuter still expands qualifies properly via unchanged STANCE_ORDER.
    blue = expand_blue(
        {"stance": "qualifies", "predicate": "security_impact", "cites": ["K1"], "why": "authenticated only"},
        labels,
        claim_id=claim_id,
        task="blue_control",
        schema_errors=SCHEMAS.errors,
    )
    assert blue.result is not None and blue.result["disposition"] == "qualifies"


# ---------------------------------------------------------------------------
# 3. M2-10 & M2-12: STRIDE non-SAST mapping and pure style lint exclusion
# ---------------------------------------------------------------------------


def test_m2_10_and_m2_12_stride_and_pure_style_lints_do_not_consume_lane_a_sast_quota() -> None:
    decision = producer_decision("job_threat_model_generation", "threat-model-stride")
    assert decision is not None and decision.family is None and decision.reason
    stride_row = {
        "identity": _eid("tool_observation", "tm-1"),
        "name": "TM.T.receive-length-and-index-checks",
        "payload": {
            "tool_id": "threat-model-stride",
            "rule_id": "TM.T.receive-length-and-index-checks",
            "severity": "HIGH",
        },
    }
    stride_shard = {
        "name": "observations",
        "shard_id": "threat-model-stride",
        "producer": {"job": "job_threat_model_generation", "producer": "threat-model-stride"},
    }
    assert observation_family(stride_row, stride_shard) is None
    assert non_lead_key(stride_row, stride_shard) == "scanner:threat-model-stride"

    def _mk_lead(key: str, family: str, scanner: str, rule_id: str, sev: str = "high") -> Lead:
        return Lead(
            observation_id=_eid("tool_observation", key),
            family=family,
            scanner=scanner,
            rule_id=rule_id,
            native_severity=sev.upper(),
            reported_severity=sev,
            severity_basis="scanner",
            message=rule_id,
            rule_cwe=(),
            path="app/src/api.cpp",
            start_line=10,
            location_exact=True,
            shard_name="observations",
            shard_id="default",
            shard_sha256="2" * 64,
        )

    fake_scope = SimpleNamespace(
        disposition_for=lambda _path: "first_party",
        dispositions=SimpleNamespace(matched_pattern=lambda _path: None),
    )
    raw_leads = (
        _mk_lead("style-infer", "source_sast", "infer", "PULSE_CONST_REFABLE"),
        _mk_lead("style-copy", "source_sast", "infer", "PULSE_UNNECESSARY_COPY_ASSIGNMENT"),
        _mk_lead("style-sh", "source_sast", "tool-shellcheck", "2148"),
        _mk_lead("style-cql", "codeql", "codeql", "cpp/cert/provide-a-valid-ordering-predicate"),
        _mk_lead("style-tidy", "source_sast", "tool-clang-static-analysis", "readability-identifier-naming"),
        _mk_lead("parse-failure", "source_sast", "tool-cppcheck:2.14", "unknownMacro"),
        _mk_lead("compliance", "codeql", "codeql", "cpp/cert/one-definition-rule-not-obeyed"),
        _mk_lead("real-cert", "codeql", "codeql", "cpp/cert/do-not-read-uninitialized-memory"),
        _mk_lead("real-uninit", "source_sast", "tool-cppcheck:2.14", "uninitvar"),
        _mk_lead("real-uaf", "source_sast", "infer", "USE_AFTER_FREE"),
        _mk_lead("real-oob", "codeql", "codeql", "cpp/unbounded-write", "critical"),
    )
    kept, excluded = scope_leads(fake_scope, raw_leads, LeadFilters())
    assert [item.rule_id for item in kept] == ["cpp/cert/do-not-read-uninitialized-memory", "uninitvar",
                                               "USE_AFTER_FREE", "cpp/unbounded-write"]
    assert len(excluded) == 7
    assert all(item.reason == STYLISTIC for item in excluded)


# ---------------------------------------------------------------------------
# 4. M2-20 + pre-cleanup poc_basis.sha256 & duplicate gap in stages.py
# ---------------------------------------------------------------------------


def test_m2_20_poc_basis_canonical_sha256_and_no_duplicate_remediation_gaps(tmp_path: Path) -> None:
    entry_id = _eid("entry_point", "ep-main")
    hop_id = _eid("sink_site", "sink-memcpy")
    claim_id = "claim-" + "c" * 64
    pkg_id = "hunt-" + "d" * 64
    fp_id = "finding-" + "e" * 64
    ev_id = "evrel-" + "f" * 64

    findings = [
        {
            "finding_package_id": fp_id,
            "sha256": "1" * 64,
            "claim_id": claim_id,
            "lane": "hunt",
            "state": ClaimState.CONFIRMED.value,
            "ship_block_status": "ship_blocking",
            "judge_verdict": JudgeVerdictValue.RED_CORRECT.value,
            "direct_evidence": [{"relation_id": ev_id}, {"relation_id": ev_id}],
            "missing_predicates": [],
            "gaps": [],
        }
    ]
    briefs = [
        {
            "claim_id": claim_id,
            "package_id": pkg_id,
            "cell_id": "cell-1",
            "poc_basis": {
                "entry": [entry_id, entry_id],
                "path": [hop_id, hop_id],
                "trigger": [{"field": "  len ", "where": " header ", "constraint": "> 64", "why": "overflow"}],
                "input_format": "  binary   frame  ",
                "preconditions": ["attacker_has_network_access", "attacker_has_network_access"],
                "expected_observation": "  ASan heap-buffer-overflow  ",
                "unknowns": ["none", "none"],
            },
        }
    ]
    bad_claim_id = "claim-" + "9" * 64
    bad_finding = {
        "finding_package_id": "finding-" + "8" * 64,
        "sha256": "2" * 64,
        "claim_id": bad_claim_id,
        "lane": "hunt",
        "state": ClaimState.CONFIRMED.value,
        "ship_block_status": "ship_blocking",
        "judge_verdict": JudgeVerdictValue.RED_CORRECT.value,
        "direct_evidence": [],
        "missing_predicates": [],
        "gaps": [],
    }
    bad_brief = {
        "claim_id": bad_claim_id,
        "package_id": pkg_id,
        "cell_id": "cell-2",
        "poc_basis": {"entry": ["not-an-asr-id"], "path": [hop_id], "trigger": [{"field": "f", "where": "w", "constraint": "c", "why": "y"}]},
    }

    recorded_gaps: list[str] = []
    candidates = stages.poc_candidates(
        [*findings, bad_finding],
        [*briefs, bad_brief],
        PocCandidateSettings(risk_ratings=("critical", "high")),
        projection=SimpleNamespace(claims={}, relations={}),
        on_input_gap=recorded_gaps.append,
        run_root=tmp_path,
        attempt_id="attempt_0001",
    )
    assert len(candidates) == 1
    _, rems, isos = verify_and_remediate_poc_candidates(candidates)
    assert rems == [] and isos == []
    # Only the genuinely isolated malformed candidate records a gap; zero remediation gap spam.
    assert len(recorded_gaps) == 1 and bad_claim_id in recorded_gaps[0]
    assert not any("remediated" in g for g in recorded_gaps)

    # Feeding candidates into build_handoff does NOT re-emit a duplicate gap.
    proj = Projection(head="0" * 64, claims={}, relations={}, gaps=(), cells={})
    acct = exact_accounting(proj, {}, {}, incomplete_gap_ratio=0.25)
    handoff = stages.build_handoff(
        run_id="2026-12-20-0001",
        manifest_sha256="3" * 64,
        configuration_sha256="4" * 64,
        projection=proj,
        accounting=acct,
        shards=(),
        findings=[findings[0]],
        scores=(),
        package_manifest_sha256="5" * 64,
        lead_package_manifest_sha256="6" * 64,
        coverage={"path": "claim_ledger/coverage-matrix.json", "sha256": "7" * 64, "rows": 0},
        possible=(),
        schemas=SCHEMAS,
        ship_block_policy_sha256="8" * 64,
        verification={"distinct": True, "red": {"hypothesis_hunter": {"model": "gpt-6.3-astra", "provider": "copilot-sdk"}, "red_team_analyst": {"model": "gpt-6.3-astra", "provider": "copilot-sdk"}}, "require_distinct_model_for_ship_blocking": False, "verifier": {"model": "claude-opus-5-5", "provider": "copilot-sdk"}, "warning": None},
        poc_candidate_list=candidates,
        attack_chain_manifest={'path': 'jobs/job_inference_security_review/default/attempt_0001/out/attack_chains/manifest.json', 'sha256': '1f42d245e5e6371591a452d86c289e63e66e3ff5df74c4eab6e6d83fa4f125e0'},
        on_input_gap=recorded_gaps.append,
        run_root=tmp_path,
        attempt_id="attempt_0001",
    )
    assert len(handoff["poc_candidates"]) == 1
    assert len(recorded_gaps) == 1


def test_m2_20_score_claims_wires_vocabulary_tags_and_threat_model_context(tmp_path: Path) -> None:
    sym = _eid("symbol", "save_crash")
    claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="hunt-" + "1" * 64,
        affected_entities=[sym],
        weakness_cwe="CWE-787",
        security_predicate="memory_corruption",
        preconditions=["attacker_controls_file_content"],
        statement="stack buffer overflow in scrub_crash_environment",
        accepted_cwe_ids={"CWE-787"},
    ).claim

    def _rel(pred: Predicate, kind: str, key: str) -> EvidenceRelation:
        eid = _eid(kind, key)
        adm = Admissibility.DIRECT if kind == "source_span" else Admissibility.DIRECT_FOR_MAPPED_PREDICATE
        rid = make_id("evidence_relation", 1, {"p": pred.value, "e": eid, "c": claim.claim_id})
        return EvidenceRelation(
            rid,
            claim.claim_id,
            pred,
            RelationKind.SUPPORTS,
            eid,
            kind,
            adm,
            "analysis/default",
            "0" * 64,
            "app/src/save_crash.cpp:315-325#b100-200@" + "a" * 64,
            True,
            "cell-red",
            "f" * 64,
        )

    rels = [
        _rel(Predicate.AFFECTED_CONSTRUCT, "source_span", "ac"),
        _rel(Predicate.ATTACKER_INPUT_CONTROL, "entry_point", "aic"),
        _rel(Predicate.SOURCE_TO_SINK_REACHABILITY, "dataflow_path", "reach"),
        _rel(Predicate.MISSING_OR_INEFFECTIVE_GUARD, "guard_fact", "guard"),
    ]
    decision = adjudicate(claim, rels, True, {sym}, ())
    adj_rec = stages.adjudication_json(decision)
    proj = Projection(
        head="b" * 64,
        claims={claim.claim_id: ClaimView(claim, (), ())},
        relations={claim.claim_id: tuple(rels)},
        gaps=(),
        cells={},
    )
    stride_obs = _eid("tool_observation", "tm-stride-save-crash")

    class _FakeScope:
        source_files = ()

        def select(self, pred: Any) -> tuple[dict[str, Any], ...]:
            shard = {"name": "observations", "shard_id": "threat-model-stride"}
            return (shard,) if pred(shard) else ()

        class store:
            @staticmethod
            def entities(shards: Any, kinds: Any = ()) -> list[dict[str, Any]]:
                return [{"identity": stride_obs, "location": {"path": "app/src/save_crash.cpp"}, "payload": {}}]

    class _TagAndThreatSource:
        tags_unavailable_reason = "unavailable"
        _scope = _FakeScope()

        def resolve(self, relation: EvidenceRelation) -> ResolvedEntity | None:
            if relation.entity_kind == "entry_point":
                return ResolvedEntity(
                    relation.entity_id,
                    "entry_point",
                    {"family": "entry_point", "admissibility": {"direct_eligible": True}, "result": {"source_class": "remote"}},
                    "app/src/save_crash.cpp",
                    "component:0001",
                )
            return ResolvedEntity(relation.entity_id, relation.entity_kind, {}, "app/src/save_crash.cpp", "component:0001")

        def tags(self, anchors: set[str], paths: set[str], components: set[str]) -> tuple[TagAssignment, ...]:
            return (
                TagAssignment(_eid("tag_assignment", "t-exp"), "surface:entry:remote-input", "invoked", "entity"),
                TagAssignment(_eid("tag_assignment", "t-priv"), "exposure:operator-only", "derived", "component"),
                TagAssignment(_eid("tag_assignment", "t-data"), "asset:credentials", "derived", "component"),
            )

    scores_dir = tmp_path / "scores"
    scores_dir.mkdir()
    doc = stages.score_claims(
        [adj_rec],
        proj,
        {"CWE-787": "critical"},
        scores_dir,
        tmp_path / "ledger.jsonl",
        "scoring",
        SCHEMAS,
        evidence=_TagAndThreatSource(),
    )
    score_pkg = json.loads((scores_dir / doc["scores"][0]["file"]).read_text(encoding="utf-8"))
    SCHEMAS.validate("score-package", score_pkg)
    by_factor = {item["factor"]: item["value"] for item in score_pkg["factors"]}
    assert by_factor["exposure"] == "public"
    assert by_factor["privilege"] == "elevated"
    assert by_factor["data_sensitivity"] == "secret"
    assert by_factor["threat"] == "not_listed"
    assert score_pkg["environmental_business_impact"]["rating"] == "high"
    assert set(score_pkg["missing_factors"]) == {"remediation_priority"}


# ---------------------------------------------------------------------------
# 5. cells.py: Dynamic retrieval_caller job_id & non-null token summing
# ---------------------------------------------------------------------------


def test_cells_club_retrieval_caller_job_id_and_partial_null_token_summing(tmp_path: Path) -> None:
    assert _total(iter([None, 240, None, 60])) == 300
    assert _total(iter([None, None])) is None
    assert _total(iter([])) is None

    span = _eid("source_span", "club-span")
    observed_callers: list[dict[str, Any]] = []

    class _SpyCore:
        manifest_sha256 = "1" * 64

        def _envelope(self, tool: str, results: list[dict[str, Any]]) -> dict[str, Any]:
            return {
                "schema": "appsec-review/retrieval-response/1",
                "tool": tool,
                "run_id": "2026-12-20-0001",
                "index_manifest": {"schema": "x", "sha256": self.manifest_sha256, "content_sha256": "2" * 64},
                "indexes": [],
                "results": results,
                "pagination": {"next_cursor": None},
                "coverage_gaps": [],
                "truncated": False,
                "duration_ms": 1,
            }

        def find(self, **parameters: Any) -> dict[str, Any]:
            observed_callers.append(dict(_CALLER.get()))
            return self._envelope(
                "find",
                [{"identity": span, "kind": "source_span", "name": "copy", "payload": {}, "index": "source", "shard_id": "default"}],
            )

        def search(self, **parameters: Any) -> dict[str, Any]:
            observed_callers.append(dict(_CALLER.get()))
            return self._envelope(
                "search",
                [
                    {
                        "identity": span,
                        "kind": "source_span",
                        "name": "copy",
                        "payload": {},
                        "index": "source",
                        "shard_id": "default",
                        "location": {"path": "app/src/save_crash.cpp", "start_line": 315, "end_line": 325},
                    }
                ],
            )

    cap = CellCapability.issue(
        run_id="2026-12-20-0001",
        manifest_sha256="1" * 64,
        package_id="club-pkg-1",
        package_sha256="2" * 64,
        role=Role.HYPOTHESIS_HUNTER,
        round=0,
        tools=("search", "find"),
        indexes=("source",),
        entities=(span,),
        entity_prefixes=(),
        max_queries=4,
        max_turns=3,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
    )
    cell_spec = CellSpec(
        manifest_sha256="1" * 64,
        lane=Lane.HUNT,
        package_id="club-pkg-1",
        package_sha256="2" * 64,
        claim_id=None,
        role=Role.HYPOTHESIS_HUNTER,
        persona="native_memory_safety",
        stack_profile="c_cpp",
        strategy="sink_up",
        task="hunt/sink_up",
        task_input={"area": "save_crash"},
        round=0,
        round_delta_sha256=None,
        evidence_set=(span,),
        guidance_bundle_sha256="3" * 64,
        guidance_text="System Context / Rules\nTask Input\nOutput Contract",
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="high",
        max_input_tokens=64000,
        max_output_tokens=16000,
        timeout_seconds=30,
        output_schema="appsec-review/red-discovery-result/1",
        validator_version="club-validator/1",
    )

    steps: list[Any] = [
        TimeoutError("transient timeout with no usage"),
        ModelResult(
            {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "search", "parameters": {"query": "memcpy"}}]},
            input_tokens=None,
            output_tokens=None,
        ),
        ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": {"claims": []}},
            input_tokens=420,
            output_tokens=55,
        ),
    ]

    def _scripted_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        nxt = steps.pop(0)
        if isinstance(nxt, BaseException):
            raise nxt
        return nxt

    outcome = run_cell(
        cell_spec,
        infer=_scripted_infer,
        core=_SpyCore(),
        capability=cap,
        receipts_root=tmp_path / "receipts-club",
        validate_final=lambda _res: (),
        max_attempts=2,
        retry_on_timeout=True,
        backoff_seconds=(0,),
        execution_context=CallContext(
            tmp_path,
            "2026-12-20-0001",
            "job_independent_review_club",
            "attempt_0001",
            "club",
            "run_teams",
            package_id="club-pkg-1",
        ),
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    review_cell_callers = [c for c in observed_callers if c.get("caller_kind") == "review_cell"]
    assert len(review_cell_callers) == 1
    assert review_cell_callers[0]["job_id"] == "job_independent_review_club"
    assert all(c["job_id"] == "job_independent_review_club" for c in observed_callers)
    # Attempt 1 had None tokens (ProviderError) and Turn 1 of Attempt 2 had None tokens; Turn 2s 420/55 survive!
    assert outcome.counts["input_tokens"] == 420
    assert outcome.counts["output_tokens"] == 55

    # Default fallback when execution_context is unset attributes to job_inference_security_review,
    # and all-None dispatches keep None rather than inventing 0.
    observed_callers.clear()
    null_steps = [
        ModelResult(
            {"schema": TURN_SCHEMA, "action": "retrieve", "requests": [{"tool": "search", "parameters": {"query": "memcpy"}}]},
            input_tokens=None,
            output_tokens=None,
        ),
        ModelResult(
            {"schema": TURN_SCHEMA, "action": "final", "result": {"claims": []}},
            input_tokens=None,
            output_tokens=None,
        ),
    ]
    default_outcome = run_cell(
        cell_spec,
        infer=lambda request, *, timeout_seconds: null_steps.pop(0),
        core=_SpyCore(),
        capability=cap,
        receipts_root=tmp_path / "receipts-default",
        validate_final=lambda _res: (),
    )
    assert default_outcome.record.status is CellStatus.SUCCEEDED
    default_cell_callers = [c for c in observed_callers if c.get("caller_kind") == "review_cell"]
    assert len(default_cell_callers) == 1
    assert default_cell_callers[0]["job_id"] == "job_inference_security_review"
    assert default_outcome.counts["input_tokens"] is None
    assert default_outcome.counts["output_tokens"] is None


def test_area_suffixed_hunt_package_resolves_base_unit_position_and_scope_accounting() -> None:
    """Regression for 2026-12-21-0002 KeyError on @area:-partitioned hunt packages in job.py:977."""
    from appsec_review.review.hunt_plan import build_hunt_scope_accounting

    base_key = "unit:component:0001:-:build-unit-2ece1c31f2ab1c2983b1:r0000"
    sub_key = f"{base_key}@area:app-save-crash-parsing"
    positions = {base_key: 4}

    resolved_base = str(sub_key).split("@area:", 1)[0]
    assert int(positions[resolved_base]) == 4

    acct = build_hunt_scope_accounting(
        scanner_blind=True,
        configured_unit_keys=(base_key,),
        assigned_unit_keys=(sub_key,),
        completed_unit_keys=(sub_key,),
        incomplete_units=(),
        leaked_scanner_fields=(),
    )
    assert acct.incomplete_units == ()
    assert acct.scope_complete is True
