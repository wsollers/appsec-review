"""Wave-4 Stream 1 unit regressions: M2-12, M2-14, M2-15, and M2-10."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config.inference_review import PocCandidateSettings
from appsec_review.jobs import accepted_review
from appsec_review.jobs.job_inference_security_review import stages
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    CHALLENGE_SCHEMA,
    PREVERIFIED_CLUB_PROPOSITIONS_SCHEMA,
    PromotedClubFindings,
    _load_embedded_blue_challenges,
    _select_club_origin_red_actors,
    finalize_independent_club_verification,
    synthesize_promoted_club_finding,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_poc_generation.candidates import parse_candidates
from appsec_review.jobs.job_poc_generation.source import default_writer_settings
from appsec_review.jobs.job_remediation_planning import inputs as rp_inputs
from appsec_review.reporting import smoke_score
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review import ship_block
from appsec_review.review.adjudication import DecidingRow, adjudicate
from appsec_review.review.claims import normalize_claim
from appsec_review.review.identity import make_id
from appsec_review.review.independent_club import NeutralVerifierProposition
from appsec_review.review.ledger import ClaimView, LedgerWriter, Projection, merge_shards, project
from appsec_review.review.models import (
    Admissibility,
    CellRecord,
    CellStatus,
    Claim,
    ClaimState,
    EvidenceRelation,
    IntegrityError,
    JudgeVerdict,
    JudgeVerdictValue,
    Lane,
    Predicate,
    JudgePredicateVerdict,
    RelationKind,
    Role,
    SecurityPredicate,
)
from appsec_review.review.references import CweConsequence
from appsec_review.review.scoring.cwe_impact import UNAVAILABLE_CATALOG, ImpactCatalog
from appsec_review.review.scoring.factors import (
    FactorId,
    FactorInput,
    FactorValue,
    default_factor_registry,
)
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from tests.issue_stream_support import publish_vetted

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(ROOT / SCHEMA_DIRECTORY)
SNAP = "target-sha256:" + "7" * 64


def _ent(kind: EntityKind, name: str) -> str:
    return LogicalIdentity.derive(kind, SNAP, {"n": name}).value


def _rel(
    claim_id: str,
    predicate: Predicate,
    kind: RelationKind = RelationKind.SUPPORTS,
    *,
    entity_kind: str = "source_span",
    name: str = "x",
    admissibility: Admissibility = Admissibility.DIRECT,
    locator: str = "src/app.cpp:42-42#b10-20@" + "a" * 64,
    cell_id: str = "cell-" + "1" * 64,
) -> EvidenceRelation:
    eid = f"asr:{entity_kind}:{hashlib.sha256(name.encode()).hexdigest()}"
    body = {"c": claim_id, "p": predicate.value, "k": kind.value, "e": eid, "loc": locator}
    return EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, body),
        claim_id=claim_id,
        predicate=predicate,
        kind=kind,
        entity_id=eid,
        entity_kind=entity_kind,
        admissibility=admissibility,
        shard_id="analysis/default",
        content_sha256="b" * 64,
        locator=locator,
        complete=True,
        producing_cell_id=cell_id,
        retrieval_receipt_sha256="c" * 64,
    )


def _brief(claim_id: str, pkg_id: str) -> dict:
    e_in = _ent(EntityKind.SYMBOL, "entry")
    e_sink = _ent(EntityKind.SYMBOL, "sink")
    return {
        "claim_id": claim_id,
        "cell_id": "cell-" + "2" * 64,
        "package_id": pkg_id,
        "poc_basis": {
            "entry": [e_in],
            "path": [e_in, e_sink],
            "trigger": [{"field": "arg", "where": "src/app.cpp:42", "constraint": "len > 64", "why": "overflow"}],
            "input_format": "bytes",
            "preconditions": [],
            "expected_observation": "ASAN fault",
            "unknowns": [],
        },
    }


def test_m2_12_poc_candidate_schema_and_source_defaults_accept_unresolved(tmp_path: Path) -> None:
    writer_defaults = default_writer_settings()
    assert writer_defaults.accepted_judge_verdicts == (
        "red_correct",
        "not_convened",
        "partly",
        "unresolved",
    )

    sym = _ent(EntityKind.SYMBOL, "parse_frame")
    claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="finding_lead-" + "1" * 64,
        affected_entities=[sym],
        weakness_cwe="CWE-787",
        security_predicate="memory_corruption",
        preconditions=["attacker_controls_request_field"],
        statement="Out-of-bounds write in parse_frame",
        accepted_cwe_ids={"CWE-787"},
    ).claim
    pkg_id = claim.package_id
    jcell_id = "cell-" + "9" * 64

    s1 = tmp_path / "s1.jsonl"
    w = LedgerWriter(s1, "lead_review.teams")
    w.propose_claim(claim)
    rels = (
        _rel(claim.claim_id, Predicate.AFFECTED_CONSTRUCT, name="s1"),
        _rel(claim.claim_id, Predicate.ATTACKER_INPUT_CONTROL, name="s2"),
        _rel(claim.claim_id, Predicate.SOURCE_TO_SINK_REACHABILITY, name="s3"),
        _rel(claim.claim_id, Predicate.MISSING_OR_INEFFECTIVE_GUARD, name="s4"),
    )
    for rel in rels:
        w.add_relation(rel)
    w.judge_verdict(
        JudgeVerdict(
            verdict_id="judge-" + "8" * 64,
            claim_id=claim.claim_id,
            verdict=JudgeVerdictValue.UNRESOLVED,
            per_predicate=(JudgePredicateVerdict(Predicate.MISSING_OR_INEFFECTIVE_GUARD, JudgeVerdictValue.UNRESOLVED, (rels[0].entity_id,)),),
            reason="Independent verifier satisfied predicates; blue qualification remained open.",
            cell_id=jcell_id,
            judge_model_distinct=True,
        )
    )
    w.cell_terminal(
        CellRecord(
            cell_id=jcell_id,
            lane=Lane.LEAD,
            package_id=pkg_id,
            role=Role.ADJUDICATION_JUDGE,
            persona="neutral",
            stack_profile="cpp",
            task="adjudication_judge",
            claim_id=claim.claim_id,
            status=CellStatus.SUCCEEDED,
            attempts=1,
            receipt_sha256="f" * 64,
        )
    )
    w.seal()

    proj = project(merge_shards([s1]).events)
    adj_rec = stages.adjudication_json(adjudicate(claim, rels, verifier_independent=True, scope_entities={sym}))
    findings_dir = tmp_path / "findings"
    findings_dir.mkdir()
    verification = {"independence": {claim.claim_id: [{"independent": True, "provider_distinct": True, "verifier_model_distinct": True, "review_id": "review-" + "4" * 64}]}}
    findings = stages.finding_packages(
        proj,
        [adj_rec],
        verification,
        [],
        manifest_sha256="a" * 64,
        out_dir=findings_dir,
        schemas=SCHEMAS,
    )
    assert len(findings) == 1 and findings[0]["judge_verdict"] == "unresolved"

    status = SimpleNamespace(status=SimpleNamespace(value="confirmed"))
    chains_of_claim = {f"chain-{number:064x}": SimpleNamespace(
        decision=status, proposal=SimpleNamespace(components=(SimpleNamespace(claim_id=claim.claim_id),)))
        for number in range(40)}
    crossing = {"edge_index": 0, "crossing_kind": "cross_unit", "from_scope": "a", "to_scope": "b",
                "from_claim_id": claim.claim_id, "to_claim_id": "claim-" + "7" * 64}
    records = [{"chain_id": chain_id, "component_claim_ids": [claim.claim_id, crossing["to_claim_id"]],
                "status": "confirmed", "composed_severity": "high", "chain_boundary_crossings": [crossing]}
               for chain_id in chains_of_claim]
    records[1]["composed_severity"], records[2]["composed_severity"] = "medium", "critical"
    chained_dir = tmp_path / "chained"
    chained_dir.mkdir()
    (chained,) = stages.finding_packages(
        replace(proj, attack_chains=chains_of_claim), [adj_rec], verification, [],
        manifest_sha256="a" * 64, out_dir=chained_dir, schemas=SCHEMAS, chain_records=records)
    package = json.loads((chained_dir / chained["file"]).read_text(encoding="utf-8"))
    assert package["attack_chains"] == sorted(chains_of_claim)
    assert package["composed_severity"] == chained["composed_severity"] == "critical"
    assert "cross_unit" not in json.dumps([package, chained])  # each chain's own file says what it crosses

    cands = stages.poc_candidates(
        findings,
        [_brief(claim.claim_id, pkg_id)],
        PocCandidateSettings(accept_partly=True, risk_ratings=("low", "medium", "high", "critical")),
        projection=proj,
    )
    assert len(cands) == 1 and cands[0]["judge_verdict"] == "unresolved"
    assert parse_candidates(cands)[0].judge_verdict == "unresolved"

    fp_doc = json.loads((findings_dir / findings[0]["file"]).read_text(encoding="utf-8"))
    judge_cells = stages.judge_cells_by_claim(proj)
    assert accepted_review.poc_candidate_agrees(
        cands[0], fp_doc, findings[0]["sha256"], judge_cells=judge_cells[claim.claim_id]
    )
    cand_schema = json.loads((ROOT / SCHEMA_DIRECTORY / "common.schema.json").read_text(encoding="utf-8"))
    assert cand_schema["$defs"]["poc_candidate"]["properties"]["judge_verdict"]["enum"] == [
        "red_correct", "partly", "unresolved", "not_convened"
    ]


def test_m2_12_poc_candidates_severity_fallback_respects_composed_and_lead_severities() -> None:
    cid = "claim-" + "a" * 64
    brief = _brief(cid, "finding_lead-" + "b" * 64)
    base_finding = {
        "claim_id": cid,
        "state": "confirmed",
        "judge_verdict": None,
        "judge_convened": False,
        "judge_complete": True,
        "technical_severity": None,
        "finding_package_id": "finding-" + "c" * 64,
        "sha256": "d" * 64,
        "direct_evidence": ["evrel-" + "e" * 64],
        "anchor": [_ent(EntityKind.SYMBOL, "sink")],
    }
    low_lead = {
        **base_finding,
        "lead_severities": [{"observation_id": "asr:tool_observation:" + "1" * 64, "severity_record": {"effective": {"from": "reported", "value": "low"}, "original": {"reported_severity": "low"}}}],
    }
    assert stages.poc_candidates([low_lead], [brief], PocCandidateSettings(risk_ratings=("high", "critical"))) == []
    assert len(stages.poc_candidates([low_lead], [brief], PocCandidateSettings(risk_ratings=("low", "high")))) == 1

    high_lead = {
        **base_finding,
        "lead_severities": [{"observation_id": "asr:tool_observation:" + "2" * 64, "severity_record": {"effective": {"from": "reported", "value": "high"}, "original": {"reported_severity": "high"}}}],
    }
    assert len(stages.poc_candidates([high_lead], [brief], PocCandidateSettings(risk_ratings=("high", "critical")))) == 1

    info_only = {
        **base_finding,
        "lead_severities": [{"observation_id": "asr:tool_observation:" + "3" * 64, "severity_record": {"effective": {"from": "reported", "value": "info"}, "original": {"reported_severity": "info"}}}],
    }
    assert len(stages.poc_candidates([info_only], [brief], PocCandidateSettings(risk_ratings=("medium", "high", "critical")))) == 1
    assert stages.poc_candidates([info_only], [brief], PocCandidateSettings(risk_ratings=("low",))) == []


def test_m2_14_predicate_fallback_impact_and_stage_scoring_for_unmapped_cwes(tmp_path: Path) -> None:
    reg = default_factor_registry({}, UNAVAILABLE_CATALOG)
    expected_bands = {
        "memory_corruption": "critical",
        "use_after_free": "critical",
        "command_injection": "critical",
        "sql_injection": "critical",
        "deserialization": "critical",
        "authn_bypass": "high",
        "authz_bypass": "high",
        "path_traversal": "high",
        "ssrf": "high",
        "supply_chain_compromise": "high",
        "out_of_bounds_read": "medium",
        "info_disclosure": "medium",
        "crypto_weakness": "medium",
        "integer_error": "medium",
        "race_condition": "medium",
        "resource_exhaustion": "medium",
        "insecure_configuration": "medium",
    }
    for pred, expected_impact in sorted(expected_bands.items()):
        fi = FactorInput(
            claim_id="claim-" + "1" * 64,
            adjudication_id="adjudication-" + "2" * 64,
            claim_state=ClaimState.CONFIRMED,
            weakness_cwe=None,
            supporting=(),
            security_predicate=pred,
        )
        extracted = reg.extract(fi, [FactorId.IMPACT_CLASS]).get(FactorId.IMPACT_CLASS)
        assert isinstance(extracted, FactorValue) and extracted.value == expected_impact

    other_fi = FactorInput(
        claim_id="claim-" + "1" * 64,
        adjudication_id="adjudication-" + "2" * 64,
        claim_state=ClaimState.CONFIRMED,
        weakness_cwe=None,
        supporting=(),
        security_predicate="other",
    )
    assert len(reg.extract(other_fi, [FactorId.IMPACT_CLASS]).missing) == 1

    sym_a = _ent(EntityKind.SYMBOL, "verify_token")
    claim_none = Claim(
        claim_id="claim-" + "3" * 64,
        lane=Lane.HUNT,
        package_id="hunt-" + "4" * 64,
        affected_entities=(sym_a,),
        weakness_cwe=None,
        security_predicate=SecurityPredicate.AUTHN_BYPASS,
        preconditions=("attacker_controls_request_field",),
        statement="Header bypasses authentication check",
    )
    sym_b = _ent(EntityKind.SYMBOL, "dep_pkg")
    claim_unmapped_cat = Claim(
        claim_id="claim-" + "5" * 64,
        lane=Lane.LEAD,
        package_id="finding_lead-" + "6" * 64,
        affected_entities=(sym_b,),
        weakness_cwe="CWE-1395",
        security_predicate=SecurityPredicate.SUPPLY_CHAIN_COMPROMISE,
        preconditions=(),
        statement="Linked unpatched dependency",
    )
    rels_none = (
        _rel(claim_none.claim_id, Predicate.AFFECTED_CONSTRUCT, name="a1"),
        _rel(claim_none.claim_id, Predicate.ATTACKER_INPUT_CONTROL, name="a2"),
        _rel(claim_none.claim_id, Predicate.SOURCE_TO_SINK_REACHABILITY, entity_kind="dataflow_path", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, name="a3"),
        _rel(claim_none.claim_id, Predicate.MISSING_OR_INEFFECTIVE_GUARD, entity_kind="guard_fact", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, name="a4"),
    )
    rels_cat = (
        _rel(claim_unmapped_cat.claim_id, Predicate.AFFECTED_CONSTRUCT, entity_kind="dependency_package", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, name="b1"),
        _rel(claim_unmapped_cat.claim_id, Predicate.CONFIGURATION_ENABLES, name="b2"),
    )
    adj_none = stages.adjudication_json(adjudicate(claim_none, rels_none, verifier_independent=True, scope_entities={sym_a}))
    adj_cat = stages.adjudication_json(adjudicate(claim_unmapped_cat, rels_cat, verifier_independent=False, scope_entities={sym_b}))
    proj = Projection(
        head="f" * 64,
        claims={
            claim_none.claim_id: ClaimView(claim=claim_none, history=(), proposal_sha256s=()),
            claim_unmapped_cat.claim_id: ClaimView(claim=claim_unmapped_cat, history=(), proposal_sha256s=()),
        },
        relations={claim_none.claim_id: rels_none, claim_unmapped_cat.claim_id: rels_cat},
        cells={},
        gaps=(),
        evidence_requests=(),
        judge_verdicts={},
        attack_chains={},
    )
    pinned_cat = ImpactCatalog(
        "current",
        {"CWE-120": (CweConsequence(0, ("Integrity",), ("Modify Memory",)),)},
        snapshot_id="sha256-" + "9" * 24,
        manifest_sha256="8" * 64,
        version="4.20",
    )
    scores_out = tmp_path / "scores"
    scores_out.mkdir()
    score_doc = stages.score_claims(
        [adj_none, adj_cat], proj, {}, scores_out, tmp_path / "score-ledger.jsonl", "scoring.score_claims", SCHEMAS, cwe_catalog=pinned_cat
    )
    by_claim = {row["claim_id"]: row for row in score_doc["scores"]}
    assert by_claim[claim_none.claim_id]["technical_severity"] == "high"
    assert "impact_class" not in by_claim[claim_none.claim_id]["missing_factors"]
    assert "impact_class" not in by_claim[claim_unmapped_cat.claim_id]["missing_factors"]
    assert by_claim[claim_unmapped_cat.claim_id]["severity_assessment"]["severity_floor"] is not None


def test_m2_14_smoke_score_cwe_equivalences_and_caller_bleed_over_guard(tmp_path: Path) -> None:
    assert smoke_score.cwes_compatible("CWE-409", "CWE-770") is True
    assert smoke_score.cwes_compatible("CWE-409", "CWE-789") is True
    assert smoke_score.cwes_compatible("CWE-88", "CWE-150") is True
    assert smoke_score.cwes_compatible("CWE-113", "CWE-150") is True
    assert smoke_score.cwes_compatible("CWE-362", "CWE-416") is True
    assert smoke_score.cwes_compatible("CWE-22", "CWE-287") is False
    assert smoke_score.cwes_compatible("CWE-345", "CWE-287") is False
    assert smoke_score.cwes_compatible("CWE-20", "CWE-327") is False
    assert smoke_score.cwes_compatible("CWE-78", "CWE-113") is False

    assert smoke_score.infer_smoke_claim_cwe({"weakness_cwe": None, "security_predicate": "authn_bypass"}) == "CWE-287"
    assert smoke_score.infer_smoke_claim_cwe({"weakness_cwe": None, "security_predicate": "other"}, ("x (CWE-347)",)) == "CWE-347"
    assert smoke_score.infer_smoke_claim_cwe({"weakness_cwe": None, "security_predicate": "other"}) is None

    cid_bleed = "claim-" + "1" * 64
    cid_pred_mismatch = "claim-" + "2" * 64
    cid_tp20 = "claim-" + "3" * 64
    cid_tp16 = "claim-" + "4" * 64
    cid_tp28 = "claim-" + "5" * 64
    claims = [
        {"claim_id": cid_bleed, "lane": "hunt", "package_id": "p1", "state": "confirmed", "weakness_cwe": None, "security_predicate": "authn_bypass", "affected_entities": []},
        {"claim_id": cid_pred_mismatch, "lane": "hunt", "package_id": "p2", "state": "confirmed", "weakness_cwe": None, "security_predicate": "authn_bypass", "affected_entities": []},
        {"claim_id": cid_tp20, "lane": "lead", "package_id": "p3", "state": "confirmed", "weakness_cwe": "CWE-789", "security_predicate": "resource_exhaustion", "affected_entities": []},
        {"claim_id": cid_tp16, "lane": "hunt", "package_id": "p4", "state": "confirmed", "weakness_cwe": "CWE-416", "security_predicate": "use_after_free", "affected_entities": []},
        {"claim_id": cid_tp28, "lane": "hunt", "package_id": "p5", "state": "confirmed", "weakness_cwe": "CWE-150", "security_predicate": "injection", "affected_entities": []},
    ]
    relations = {
        cid_bleed: [
            {"relation_id": "evrel-1", "claim_id": cid_bleed, "predicate": "affected_construct", "kind": "supports", "entity_id": "e1", "entity_kind": "symbol", "locator": "src/auth.cpp:70-75#b0-1@x"},
            {"relation_id": "evrel-2", "claim_id": cid_bleed, "predicate": "affected_construct", "kind": "supports", "entity_id": "e2", "entity_kind": "symbol", "locator": "src/auth.cpp:120-130#b0-1@x"},
        ],
        cid_pred_mismatch: [{"relation_id": "evrel-3", "claim_id": cid_pred_mismatch, "predicate": "affected_construct", "kind": "supports", "entity_id": "e3", "entity_kind": "symbol", "locator": "storage/service.py:210-215#b0-1@x"}],
        cid_tp20: [{"relation_id": "evrel-4", "claim_id": cid_tp20, "predicate": "affected_construct", "kind": "supports", "entity_id": "e4", "entity_kind": "symbol", "locator": "src/codec.cpp:100-110#b0-1@x"}],
        cid_tp16: [{"relation_id": "evrel-5", "claim_id": cid_tp16, "predicate": "affected_construct", "kind": "supports", "entity_id": "e5", "entity_kind": "symbol", "locator": "src/store.cpp:43-50#b0-1@x"}],
        cid_tp28: [{"relation_id": "evrel-6", "claim_id": cid_tp28, "predicate": "affected_construct", "kind": "supports", "entity_id": "e6", "entity_kind": "symbol", "locator": "app/matchmaking.cpp:230-240#b0-1@x"}],
    }

    class FakeRunData(smoke_score.RunData):
        def source_files(self):
            return {p: {"identity": f"id:{p}", "language": "C++", "disposition": "first_party"} for p in ("src/auth.cpp", "storage/service.py", "src/codec.cpp", "src/store.cpp", "app/matchmaking.cpp")}

        def facets(self):
            return {}

        def observations(self):
            return []

        def assembly(self):
            return None

        def projection(self):
            return {"claims": claims, "relations": relations, "judge_verdicts": {}}

        def merge_document(self):
            return None

        def independent_club_verification_downstream(self):
            return None

        def finding_packages(self):
            return [{"finding_package_id": f"fp-{i}", "claim_id": c["claim_id"], "state": "confirmed", "title": c["security_predicate"]} for i, c in enumerate(claims)]

        def gate_document(self):
            return None

        def final_report(self):
            return {"findings": [{"claim_id": c["claim_id"], "title": c["security_predicate"]} for c in claims]}

        def dossiers_by_claim(self):
            return {}

        def sast_alert_accounting(self):
            return None

        def hunt_scope_accounting(self):
            return None

        def blue_adjudication_summary(self):
            return None

        def priority_document(self):
            return None

    key = {
        "schema": smoke_score.KEY_SCHEMA,
        "planted": [
            {"id": "TP-C18", "class": "true_positive_code", "cwe": "CWE-287", "file": "src/auth.cpp", "span": {"start_line": 67, "end_line": 83}, "expected_disposition": "reported"},
            {"id": "FX-C6", "class": "fixed_code", "cwe": "CWE-287", "file": "src/auth.cpp", "span": {"start_line": 115, "end_line": 142}, "expected_disposition": "reported-as-fixed"},
            {"id": "FX-C10", "class": "fixed_code", "cwe": "CWE-22", "file": "storage/service.py", "span": {"start_line": 209, "end_line": 217}, "expected_disposition": "reported-as-fixed"},
            {"id": "TP-C20", "class": "true_positive_code", "cwe": "CWE-409", "file": "src/codec.cpp", "span": {"start_line": 98, "end_line": 116}, "expected_disposition": "reported"},
            {"id": "TP-C16", "class": "true_positive_code", "cwe": "CWE-362", "file": "src/store.cpp", "span": {"start_line": 43, "end_line": 50}, "expected_disposition": "reported"},
            {"id": "TP-C28", "class": "true_positive_code", "cwe": "CWE-88", "file": "app/matchmaking.cpp", "span": {"start_line": 225, "end_line": 257}, "expected_disposition": "reported"},
        ],
    }
    scored = smoke_score.keyed_scoring(FakeRunData(tmp_path), key)
    by_id = {row["id"]: row for row in scored["items"]}
    assert by_id["TP-C18"]["outcome"] == "hit"
    assert by_id["TP-C20"]["outcome"] == "hit"
    assert by_id["TP-C16"]["outcome"] == "hit"
    assert by_id["TP-C28"]["outcome"] == "hit"
    assert by_id["FX-C6"]["outcome"] == "hit" and by_id["FX-C6"]["reported"] is False
    assert by_id["FX-C10"]["outcome"] == "hit" and by_id["FX-C10"]["reported"] is False


def test_m2_14_tier2_sca_single_callsite_contradiction_preserves_r6_supported(tmp_path: Path) -> None:
    dep_ent = _ent(EntityKind.DEPENDENCY_PACKAGE, "bzip2@1.0.6")
    claim_tpd2 = Claim("claim-" + "7" * 64, Lane.LEAD, "finding_lead-tpd2", (dep_ent,), "CWE-787", SecurityPredicate.MEMORY_CORRUPTION, (), "Vendored bzip2@1.0.6 (CVE-2019-12900) linked into build")
    claim_fxd1 = Claim("claim-" + "8" * 64, Lane.LEAD, "finding_lead-fxd1", (dep_ent,), "CWE-476", SecurityPredicate.MEMORY_CORRUPTION, (), "cjson 1.7.17 patched for CVE-2023-50472")
    claim_eco = Claim("claim-" + "9" * 64, Lane.LEAD, "finding_lead-eco", (dep_ent,), "CWE-787", SecurityPredicate.SUPPLY_CHAIN_COMPROMISE, (), "ruby-lang/zlib advisory on native C zlib")
    claim_pkg_contra = Claim("claim-" + "a" * 64, Lane.LEAD, "finding_lead-pkgcontra", (dep_ent,), "CWE-787", SecurityPredicate.MEMORY_CORRUPTION, (), "Package-level contradiction must still refute")

    s_path = tmp_path / "sca.jsonl"
    w = LedgerWriter(s_path, "lead_review.teams")
    for clm in (claim_tpd2, claim_fxd1, claim_eco, claim_pkg_contra):
        w.propose_claim(clm)
    for rel in (
        _rel(claim_tpd2.claim_id, Predicate.AFFECTED_CONSTRUCT, entity_kind="dependency_package", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator=f"inventory/dep:{dep_ent}", name="d1"),
        _rel(claim_tpd2.claim_id, Predicate.CONFIGURATION_ENABLES, entity_kind="source_file", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator="CMakeLists.txt:1-1#b0-10@" + "1" * 64, name="d2"),
        _rel(claim_tpd2.claim_id, Predicate.SOURCE_TO_SINK_REACHABILITY, RelationKind.SUPPORTS, entity_kind="call_site", admissibility=Admissibility.INDIRECT, locator="third_party/bzip2/bzlib.c:1327-1327#b0-10@" + "2" * 64, name="d3"),
        _rel(claim_tpd2.claim_id, Predicate.SOURCE_TO_SINK_REACHABILITY, RelationKind.CONTRADICTS, entity_kind="ast_node", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator="src/request.cpp:166-166#b0-10@" + "3" * 64, name="d4"),
        _rel(claim_tpd2.claim_id, Predicate.ATTACKER_INPUT_CONTROL, RelationKind.CONTRADICTS, entity_kind="symbol", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator="third_party/bzip2/bzlib.c:1161-1161#b0-10@" + "2" * 64, name="d5"),
        _rel(claim_tpd2.claim_id, Predicate.SOURCE_TO_SINK_REACHABILITY, RelationKind.CONTRADICTS, entity_kind="review_signal", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator="inventory/dependency-intelligence:asr:review_signal:" + "4" * 64, name="d6"),
    ):
        w.add_relation(rel)
    for clm in (claim_fxd1, claim_eco):
        w.add_relation(_rel(clm.claim_id, Predicate.AFFECTED_CONSTRUCT, entity_kind="dependency_package", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator=f"inventory/dep:{dep_ent}", name=clm.claim_id[:10] + "a"))
        w.add_relation(_rel(clm.claim_id, Predicate.CONFIGURATION_ENABLES, entity_kind="source_file", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator="CMakeLists.txt:1-1#b0-10@" + "1" * 64, name=clm.claim_id[:10] + "b"))
    w.add_relation(_rel(claim_pkg_contra.claim_id, Predicate.AFFECTED_CONSTRUCT, entity_kind="dependency_package", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator=f"inventory/dep:{dep_ent}", name="pc1"))
    w.add_relation(_rel(claim_pkg_contra.claim_id, Predicate.SOURCE_TO_SINK_REACHABILITY, RelationKind.CONTRADICTS, entity_kind="dependency_package", admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE, locator=f"inventory/dep:{dep_ent}", name="pc2"))
    w.seal()

    proj = project(merge_shards([s_path]).events)
    merged = {
        "proposal_packages": {claim_tpd2.claim_id: ["finding_lead-tpd2"], claim_fxd1.claim_id: ["finding_lead-fxd1"], claim_eco.claim_id: ["finding_lead-eco"], claim_pkg_contra.claim_id: ["finding_lead-pkgcontra"]},
        "independence": {c.claim_id: [{"independent": True, "verifier_cell_id": "cell-" + "1" * 64}] for c in (claim_tpd2, claim_fxd1, claim_eco, claim_pkg_contra)},
        "verifier_gaps": {},
        "scope_entities": {c.claim_id: [dep_ent] for c in (claim_tpd2, claim_fxd1, claim_eco, claim_pkg_contra)},
    }
    pkg_docs = {
        "finding_lead-tpd2": {"kind": "finding_lead", "neighborhood": {"corroboration": [{"sca_tier": "library_linked_unpatched_version"}]}},
        "finding_lead-fxd1": {"kind": "finding_lead", "neighborhood": {"corroboration": [{"sca_tier": "version_fixed"}]}},
        "finding_lead-eco": {"kind": "finding_lead", "neighborhood": {"corroboration": [{"sca_tier": "ecosystem_mismatch"}]}},
        "finding_lead-pkgcontra": {"kind": "finding_lead", "neighborhood": {"corroboration": [{"sca_tier": "library_linked_unpatched_version"}]}},
    }
    adj_out = stages.apply_policy(merged, proj, tmp_path / "adj.jsonl", "adjudicate.apply_policy", package_documents=pkg_docs)
    by_cid = {r["claim_id"]: r for r in adj_out["adjudications"]}
    assert by_cid[claim_tpd2.claim_id]["state"] == ClaimState.SUPPORTED.value
    assert by_cid[claim_tpd2.claim_id]["deciding_row"] == DecidingRow.SUPPORTED.value
    assert by_cid[claim_fxd1.claim_id]["state"] == ClaimState.CONTRADICTED.value
    assert by_cid[claim_eco.claim_id]["state"] == ClaimState.CONTRADICTED.value
    assert by_cid[claim_pkg_contra.claim_id]["state"] == ClaimState.NOT_REACHABLE.value


def test_m2_15_remediation_admits_r6_supported_lead_severities_and_promoted_club_supported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _mk_isr_supported(fid_ch: str, eff_val: str | None, rep_val: str | None = None) -> dict:
        fid = f"finding-{fid_ch * 64}"
        cid = f"claim-{fid_ch * 64}"
        sb_in = ship_block.ShipBlockInputs(
            claim_state=ClaimState.SUPPORTED,
            technical_severity=None,
            severity_score_id="score-" + fid_ch * 64,
            lead_families=("dependency_advisory",),
            kev_listed=None,
            verifier_model_distinct=False,
            severity_missing_factors=("impact_class",),
        )
        sb = ship_block.decide(sb_in).record(
            sb_in, adjudication_id="adjudication-" + fid_ch * 64, verification_review_id=None, displayed_context={"reference_cvss": [], "non_deciding_scores": []}
        )
        lead_sevs = (
            [{"observation_id": "asr:tool_observation:" + fid_ch * 64, "severity_record": {"assessed": None, "effective": {"from": "reported", "value": eff_val} if eff_val else None, "gap": None, "original": {"reported_severity": rep_val or eff_val}, "references": []}}]
            if (eff_val is not None or rep_val is not None)
            else []
        )
        raw_doc = {
            "finding_package_id": fid, "claim_id": cid, "adjudication_id": "adjudication-" + fid_ch * 64, "lane": "lead",
            "state": "supported", "label": "not_independently_confirmed", "title": f"dep ({fid_ch})", "ship_block": sb,
            "independence": {"independent": False, "provider_distinct": False, "verifier_model_distinct": False, "judge_model_distinct": None},
            "judge_verdict": None, "verification_review_id": None, "direct_evidence": ["evrel-" + fid_ch * 64],
            "analyst_assessed_evidence": [], "missing_predicates": ["source_to_sink_reachability"], "gaps": [], "scores": [],
            "poc": None, "attack_chains": [], "lead_severities": lead_sevs,
        }
        disk_path = tmp_path / "findings" / f"{fid}.json"
        disk_path.parent.mkdir(parents=True, exist_ok=True)
        disk_path.write_bytes(canonical_json(raw_doc))
        return accepted_review.project_finding({"path": f"findings/{fid}.json", "sha256": file_sha256(disk_path)}, raw_doc, ())

    isr_crit = _mk_isr_supported("1", "critical")
    isr_high_orig = _mk_isr_supported("2", None, "high")
    isr_med = _mk_isr_supported("3", "medium")

    e_sym = _ent(EntityKind.SYMBOL, "admin_ep")
    e_src = _ent(EntityKind.SOURCE_FILE, "src/admin.py")

    def _synth_club(slug: str, cwe: str | None, pred: SecurityPredicate) -> dict:
        cid = "claim-" + hashlib.sha256(slug.encode()).hexdigest()
        prop = NeutralVerifierProposition(
            proposition_id=f"prp_{slug}", claim_id=cid, area_id="area:admin", component_id="component:0001",
            neutral_predicate=f"Unverified check in {slug}", security_predicate=pred, cwe_id=cwe,
            required_predicates=(Predicate.AFFECTED_CONSTRUCT, Predicate.CONFIGURATION_ENABLES),
            affected_entities=(e_sym,), admitted_evidence_ids=(e_sym, e_src), graph_scopes=(),
            disputed_by_embedded_blue=False, blue_disposition=None, forbidden_markers=(), origin_actor_records=(),
        )
        clm = Claim(cid, Lane.HUNT, "club_package-" + "a" * 64, (e_sym,), cwe, pred, (), prop.neutral_predicate)
        rel = _rel(cid, Predicate.AFFECTED_CONSTRUCT, entity_kind="symbol", locator="src/admin.py:10-12#b0-5@" + "b" * 64, name=slug)
        syn = synthesize_promoted_club_finding(
            run_root=tmp_path, out_dir=tmp_path / "club_out", run_id=tmp_path.name, manifest_sha256="c" * 64, ledger_head_sha256="d" * 64,
            proposition=prop, claim=clm, adjudication_id="adjudication-" + hashlib.sha256((slug + "adj").encode()).hexdigest(),
            state=ClaimState.SUPPORTED, deciding_row=DecidingRow.SUPPORTED.value, counted_relation_ids=(rel.relation_id,), relations=(rel,),
            predicates=[
                {"predicate": "affected_construct", "required": True, "outcome": "satisfied", "supporting": [rel.relation_id], "contradicting": []},
                {"predicate": "configuration_enables", "required": True, "outcome": "unresolved", "supporting": [], "contradicting": []},
            ],
            verifier_cell_id="cell-" + "e" * 64, verifier_independent=False, granted_entities=(e_sym, e_src), locator_paths=("src/admin.py",), admitted_indexes=("source",), schemas=SCHEMAS,
        )
        assert syn is not None
        return syn.finding_projection

    club_high = _synth_club("authn_sup", "CWE-290", SecurityPredicate.AUTHN_BYPASS)
    club_med = _synth_club("cfg_sup", "CWE-732", SecurityPredicate.INSECURE_CONFIGURATION)
    assert club_high["severity"] == "high" and club_high["severity_floor"] == "high"
    assert club_med["severity"] == "medium" and club_med["severity_floor"] == "medium"

    from appsec_review.jobs.job_inference_security_review import independent_club_bridge
    monkeypatch.setattr(
        independent_club_bridge,
        "load_promoted_club_findings",
        lambda _r: PromotedClubFindings(findings={club_high["finding_package_id"]: club_high, club_med["finding_package_id"]: club_med}),
    )
    verified_doc = {
        "run_id": tmp_path.name,
        "packages": [isr_crit, isr_high_orig, isr_med],
        "partition": {"confirmed": [], "supported": [isr_crit["finding_package_id"], isr_high_orig["finding_package_id"], isr_med["finding_package_id"]]},
        "bindings": [],
    }
    merged_review = rp_inputs.merge_promoted_club_review(tmp_path, verified_doc)
    publish_vetted(tmp_path, merged_review["packages"])
    admitted = rp_inputs.confirmed_findings(tmp_path, merged_review)
    admitted_ids = [item["finding_package_id"] for item in admitted]
    assert admitted_ids[0] == isr_crit["finding_package_id"]
    assert set(admitted_ids) == {isr_crit["finding_package_id"], isr_high_orig["finding_package_id"], club_high["finding_package_id"]}


def test_m2_10_embedded_blue_challenges_loaded_from_artifact_and_surfaced_cleanly(tmp_path: Path) -> None:
    run_root = tmp_path / "run-m2-10"
    club_attempt = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0002"
    bc_dir = club_attempt / "out" / "embedded_blue_challenges"
    bc_dir.mkdir(parents=True, exist_ok=True)
    challenge_row = {
        "schema": CHALLENGE_SCHEMA, "challenge_id": "chl_01", "proposition_id": "prp_01", "team_id": "tm_01",
        "participant_id": "ptc_blue", "assignment_id": "asg_01", "attempt_id": "att_blue_challenger_01",
        "area_id": "area:01", "disposition": "narrows", "scope_critique": "Loopback only.",
        "alternative_explanation": "Container-local.", "citations": [],
    }
    bc_path = bc_dir / "blue-challenges.json"
    atomic_json(bc_path, {"schema": CHALLENGE_SCHEMA, "run_id": run_root.name, "attempt_id": "attempt_0002", "count": 1, "challenges": [challenge_row]})
    bc_sha = file_sha256(bc_path)

    atomic_json(
        club_attempt / "status.json",
        {
            "schema": "appsec-review/instance-status/1", "run_id": run_root.name, "job_id": "job_independent_review_club",
            "instance": "default", "attempt_id": "attempt_0002", "terminal_status": "SUCCEEDED",
            "started_at": "2026-12-19T00:00:00+00:00", "completed_at": "2026-12-19T00:01:00+00:00",
            "duration_ms": 60000, "counts": {}, "gap_count": 0, "gaps_file": "gaps.jsonl",
        },
    )
    (club_attempt / "gaps.jsonl").write_text("", encoding="utf-8")
    (club_attempt.parent / "current").symlink_to("attempt_0002")

    stale_summary = {"blue_challenges": {"path": "jobs/job_independent_review_club/default/attempt_0001/out/embedded_blue_challenges/blue-challenges.json", "sha256": bc_sha}}
    ref, rows, attempt_ids, disp = _load_embedded_blue_challenges(run_root, stale_summary)
    assert ref == {"path": "jobs/job_independent_review_club/default/attempt_0002/out/embedded_blue_challenges/blue-challenges.json", "sha256": bc_sha}
    assert len(rows) == 1 and rows[0]["challenge_id"] == "chl_01"
    assert attempt_ids == frozenset({"att_blue_challenger_01"})
    assert disp == {"narrows": 1}

    actors = _select_club_origin_red_actors(
        [
            {"actor_id": "actor-red", "provider": "openai", "model": "gpt-6.3-astra", "conversation_id": "conv:att_red_01"},
            {"actor_id": "actor-blue", "provider": "anthropic", "model": "claude-sonnet-5.5", "conversation_id": "conv:att_blue_challenger_01"},
        ],
        blue_attempt_ids=attempt_ids,
    )
    assert [a.actor_id for a in actors] == ["actor-red"]

    isr_attempt = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    isr_out = isr_attempt / "out" / "independent_club_verification"
    isr_out.mkdir(parents=True, exist_ok=True)
    dummy_ref_file = club_attempt / "out" / "dummy.json"
    atomic_json(dummy_ref_file, {"ok": True})
    d_ref = {"path": dummy_ref_file.relative_to(run_root).as_posix(), "sha256": file_sha256(dummy_ref_file)}

    preverified_doc = {
        "schema": PREVERIFIED_CLUB_PROPOSITIONS_SCHEMA, "run_id": run_root.name, "attempt_id": "attempt_0001",
        "accepted_manifest_sha256": "1" * 64, "sast_blind": True, "read_view_sha256": "2" * 64,
        "admitted_indexes": ["source"], "all_board_entities": [], "warrants_enabled": False,
        "club_handoff": d_ref, "club_summary": d_ref, "club_artifacts": {"blue_challenges": ref},
        "items": [], "gaps": [],
    }
    res = finalize_independent_club_verification(
        unit=SimpleNamespace(job=SimpleNamespace(run_root=run_root, run_id=run_root.name, attempt_root=isr_attempt, output_dir=lambda _art: isr_out), outputs={}),
        scope=SimpleNamespace(manifest_sha256="1" * 64),
        settings=SimpleNamespace(warrant_policy=SimpleNamespace(enabled=False), ship_block=ship_block.ShipBlockSettings(), verification=SimpleNamespace(require_distinct_model_for_ship_blocking=True)),
        repository_root=ROOT,
        schemas=SCHEMAS,
        projection=Projection("3" * 64, {}, {}, {}, (), (), {}, {}),
        preverified_doc=preverified_doc,
    )
    assert res is not None
    report_doc = json.loads((run_root / res.report_ref["path"]).read_text(encoding="utf-8"))
    assert report_doc["embedded_blue_challenges"]["available"] is True
    assert report_doc["embedded_blue_challenges"]["count"] == 1
    assert report_doc["embedded_blue_challenges"]["by_disposition"] == {"narrows": 1}
    assert report_doc["embedded_blue_challenges"]["challenges"][0]["challenge_id"] == "chl_01"

    with pytest.raises(IntegrityError, match="embedded_blue_challenges"):
        _load_embedded_blue_challenges(run_root, {"blue_challenges": {"path": ref["path"], "sha256": "0" * 64}})
