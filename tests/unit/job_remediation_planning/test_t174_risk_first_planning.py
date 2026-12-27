"""Focused T-174 unit tests for risk-first remediation ordering, priority-ranking schema, and 9-language source paths."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace

from jsonschema import Draft202012Validator
import pytest
from referencing import Registry, Resource

from appsec_review.jobs.accepted_review import project_finding, project_score
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_poc_generation import detect_poc_language
from appsec_review.jobs.job_remediation_planning import (
    PRIORITY_RANKING_SCHEMA,
    build_job,
    build_priority_ranking_record,
    rank_findings_risk_first,
)
from appsec_review.jobs.job_remediation_planning.inputs import confirmed_findings
from appsec_review.jobs.job_remediation_planning.patches import unsafe_build_changes
from appsec_review.review.models import ClaimState
from appsec_review.review.ship_block import ShipBlockInputs, decide
from tests import remediation_support as support
from tests.issue_stream_support import publish_vetted
from tests.unit.job_remediation_planning.test_coverage_edges import _ctx, _seed_planning

ROOT = Path(__file__).resolve().parents[3]


def _priority_schema_validator() -> Draft202012Validator:
    schema_dir = ROOT / "docs" / "schemas" / "remediation-planning"
    docs = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted(schema_dir.glob("*.schema.json"))}
    registry = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in docs.values())
    return Draft202012Validator(docs["priority-ranking.schema.json"], registry=registry)


def _accepted_finding(finding_id: str, severity: str | None, *, seed: dict | None = None,
                      chains: tuple[str, ...] = (), scores: tuple[dict, ...] = ()) -> dict:
    seed = seed or {"finding_package_id": finding_id, "claim_id": f"claim-{finding_id}",
                    "adjudication_id": f"adj-{finding_id}", "state": "confirmed",
                    "title": finding_id, "direct_evidence": []}
    inputs = ShipBlockInputs(
        claim_state=ClaimState.CONFIRMED, technical_severity=severity, severity_score_id="score-matrix",
        lead_families=(), kev_listed=None, verifier_model_distinct=True,
        severity_missing_factors=("impact_class",) if severity is None else (),
        severity_floor="low" if severity is None else severity,
        severity_ceiling="critical" if severity is None else severity,
    )
    block = decide(inputs).record(inputs, adjudication_id=seed["adjudication_id"],
                                  verification_review_id="verification-1", displayed_context={})
    package = {**seed, "lane": "lead", "label": "confirmed", "ship_block": block,
               "independence": {}, "judge_verdict": None, "verification_review_id": "verification-1",
               "analyst_assessed_evidence": [], "missing_predicates": [], "gaps": [], "poc": None,
               "attack_chains": list(chains)}
    return project_finding({"path": f"data/{finding_id}.json", "sha256": seed.get("sha256", "a" * 64)},
                           package, scores)


def _confirmed(run_root: Path, findings: list[dict]) -> list:
    publish_vetted(run_root, findings)
    return confirmed_findings(run_root, {
        "partition": {"confirmed": [item["finding_package_id"] for item in findings]}, "packages": findings})


@pytest.mark.parametrize("reverse", [False, True], ids=["low-first", "critical-first"])
def test_accepted_critical_gets_only_proposal_slot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 reverse: bool) -> None:
    """RMP-01: exercise the real accepted projection through all three planning units."""
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=2)
    findings = [_accepted_finding(seed["finding_package_id"], severity, seed=seed)
                for seed, severity in zip(env.review_doc["packages"], ("low", "critical"), strict=True)]
    env.review_doc["packages"] = list(reversed(findings)) if reverse else findings
    writer = support.Writer()
    job = build_job(infer=writer, builds_factory=lambda _: env.builds,
                    core_factory=lambda *_: env.core, repository_root=support.ROOT)
    result = job.execute(_ctx(env.root, support.planning_settings(max_candidates=1)))
    assert not result["failed_units"], result
    summary = read_bound_json(env.root, result["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert [(row["finding"]["finding_package_id"], row["status"]) for row in summary["items"]] == [
        ("finding-2", "proposal_generated"), ("finding-1", "capped")]
    assert len(writer.requests) == 1
    loaded = read_bound_json(env.root, result["outputs"]["load.verify_inputs"]["artifact"])
    assert loaded["candidates"] == [findings[1], findings[0]]
    ranking = read_bound_json(env.root, loaded["priority_ranking"])
    assert [(item["severity"], item["selected"]) for item in ranking["items"]] == [
        ("critical", True), ("low", False)]
    assert all(item["reachable"] is None for item in ranking["items"])
    _priority_schema_validator().validate(ranking)


def test_accepted_chain_membership_is_priority_context_not_composed_severity_or_reachability(tmp_path: Path) -> None:
    findings = [
        _accepted_finding("finding-a", "low"),
        _accepted_finding("finding-b", "medium"),
        _accepted_finding("finding-c", "low", chains=("chain-1",)),
        _accepted_finding("finding-d", "medium", chains=("chain-1",)),
        _accepted_finding("finding-y", "high"),
        _accepted_finding("finding-z", "critical"),
    ]
    ranked = _confirmed(tmp_path, findings)
    assert [item["finding_package_id"] for item in ranked] == [
        "finding-z", "finding-y", "finding-c", "finding-d", "finding-b", "finding-a"]
    ranking = build_priority_ranking_record(ranked, max_candidates=4)
    assert [item["severity"] for item in ranking["items"]] == ["critical", "high", "low", "medium",
                                                              "medium", "low"]
    assert [item["chain_elevated"] for item in ranking["items"]] == [False, False, True, True, False, False]
    assert all(item["composed_severity"] is None and item["reachable"] is None for item in ranking["items"])
    _priority_schema_validator().validate(ranking)


def test_accepted_ties_do_not_combine_independent_score_dimensions(tmp_path: Path) -> None:
    score = project_score({"sha256": "b" * 64}, {
        "score_id": "score-matrix",
        "provider": {"id": "application_risk_matrix", "interface": "appsec-review/scoring-provider/1",
                     "implementation": "application_risk_matrix/3"},
        "technical_severity": {"scale": "application_risk_matrix/3", "rating": "medium", "value": None},
        "exploitability_confidence": {"scale": "exploitability_evidence/1", "rating": "high", "value": 150},
        "environmental_business_impact": {"scale": "environmental_exposure/1", "rating": "high", "value": 85},
        "remediation_priority": None,
        "severity_assessment": {"assessment": "complete", "severity_floor": "medium",
                                "severity_ceiling": "medium", "unresolved_factors": []},
    })
    findings = [_accepted_finding("finding-z", "medium", scores=(score,)),
                _accepted_finding("finding-a", "medium"), _accepted_finding("finding-m", "medium")]
    before = deepcopy(findings)
    for ordered in (findings, list(reversed(findings)), findings[1:] + findings[:1]):
        ranked = _confirmed(tmp_path, ordered)
        assert [item["finding_package_id"] for item in ranked] == ["finding-a", "finding-m", "finding-z"]
        record = build_priority_ranking_record(ranked, max_candidates=1)
        assert [item["selected"] for item in record["items"]] == [True, False, False]
        assert all(item["score"] == 0.0 and item["reachable"] is None for item in record["items"])
        _priority_schema_validator().validate(record)
    assert findings == before


@pytest.mark.parametrize("rating", [None, "", "unrated", "unrecognized"])
def test_accepted_unrated_severity_keeps_bounds_without_inventing_a_rating(tmp_path: Path, rating: str | None) -> None:
    finding = _accepted_finding("finding-a", None)
    finding["ship_block"]["technical_severity"] = rating
    known = _accepted_finding("finding-z", "low")
    ranked = _confirmed(tmp_path, [finding, known])
    assert ranked == [known, finding]
    record = build_priority_ranking_record(ranked, max_candidates=1)
    item = record["items"][1]
    assert item["severity"] == "unknown"
    assert item["reachable"] is None
    assert item["gaps"] == ["severity_missing_or_unrated", "reachability_not_established"]
    assert finding["ship_block"]["technical_severity_floor"] == "low"
    assert finding["ship_block"]["technical_severity_ceiling"] == "critical"
    assert finding["ship_block"]["missing_factors"] == ["impact_class"]
    _priority_schema_validator().validate(record)


def test_risk_first_ordering_beats_alphabetical_finding_id_truncation() -> None:
    f_low = "finding-" + "1" * 64
    f_med_unreach = "finding-" + "2" * 64
    f_crit = "finding-" + "9" * 64
    f_chain = "finding-" + "8" * 64
    f_high = "finding-" + "7" * 64
    f_med_reach = "finding-" + "6" * 64

    findings = [
        {
            "finding_package_id": f_low,
            "claim_id": "claim-" + "1" * 64,
            "severity": "low",
            "composed_severity": None,
            "reachable": True,
            "score": 2.5,
        },
        {
            "finding_package_id": f_med_unreach,
            "claim_id": "claim-" + "2" * 64,
            "severity": "medium",
            "composed_severity": None,
            "reachable": False,
            "score": 5.5,
        },
        {
            "finding_package_id": f_crit,
            "claim_id": "claim-" + "9" * 64,
            "severity": "critical",
            "composed_severity": None,
            "reachable": True,
            "score": 9.8,
        },
        {
            "finding_package_id": f_chain,
            "claim_id": "claim-" + "8" * 64,
            "severity": "medium",
            "composed_severity": "high",
            "attack_chain_ids": ["chain-" + "a" * 64],
            "reachable": True,
            "score": 6.4,
        },
        {
            "finding_package_id": f_high,
            "claim_id": "claim-" + "7" * 64,
            "severity": "high",
            "composed_severity": None,
            "reachable": True,
            "score": 8.1,
        },
        {
            "finding_package_id": f_med_reach,
            "claim_id": "claim-" + "6" * 64,
            "severity": "medium",
            "composed_severity": None,
            "reachable": True,
            "score": 6.0,
        },
    ]

    ranked = rank_findings_risk_first(findings)
    ordered_ids = [item["finding_package_id"] for item in ranked]
    assert ordered_ids == [f_crit, f_high, f_chain, f_med_reach, f_med_unreach, f_low]

    record = build_priority_ranking_record(ranked, max_candidates=3)
    assert record["schema"] == PRIORITY_RANKING_SCHEMA
    assert record["total_confirmed"] == 6
    assert record["selected_count"] == 3
    assert record["capped_count"] == 3
    selected_ids = [entry["finding_package_id"] for entry in record["items"] if entry["selected"]]
    assert selected_ids == [f_crit, f_high, f_chain]
    _priority_schema_validator().validate(record)


def test_nine_language_source_paths_accepted_and_build_scripts_blocked() -> None:
    expected_langs = {
        "src/parser.cpp": "cpp",
        "include/parser.hpp": "cpp",
        "src/main/java/App.java": "java",
        "src/handler.ts": "javascript",
        "app/auth.py": "python",
        "app/controllers/users_controller.rb": "ruby",
        "internal/http/router.go": "go",
        "Controllers/AuthController.cs": "csharp",
        "src/lib.rs": "rust",
        "src/Controller/LoginController.php": "php",
    }
    for valid_src, lang in expected_langs.items():
        assert detect_poc_language(valid_src) == lang
    assert unsafe_build_changes(SimpleNamespace(paths=list(expected_langs))) == []

    for blocked in (
        "CMakeLists.txt",
        "Makefile",
        "pom.xml",
        "build.gradle.kts",
        "Cargo.toml",
        "package.json",
        "Gemfile",
        "composer.json",
        "App.csproj",
        "Directory.Build.props",
    ):
        assert unsafe_build_changes(SimpleNamespace(paths=[blocked])) == [blocked]


@pytest.mark.parametrize("extra", [
    {"entry_points": ["route-1"]},
    {"poc": {"status": "compile_verified"}},
    {"direct_evidence": ["source-line-1"]},
    {"reachability": "unknown"},
    {"exploitability": "none"},
])
def test_context_and_poc_presence_do_not_confirm_reachability(extra: dict) -> None:
    unknown = {"finding_package_id": "finding-a", "claim_id": "claim-a", "severity": "medium", **extra}
    reachable = {"finding_package_id": "finding-z", "claim_id": "claim-z",
                 "severity": "medium", "reachable": True}
    ranked = rank_findings_risk_first([unknown, reachable])
    assert ranked == [reachable, unknown]
    record = build_priority_ranking_record(ranked, max_candidates=1)
    assert record["items"][0]["reachable"] is True
    assert record["items"][1]["reachable"] is None
    assert record["items"][1]["gaps"] == ["reachability_not_established"]
    _priority_schema_validator().validate(record)


@pytest.mark.parametrize("severity", [None, "", "not-rated", 7])
def test_missing_or_unrated_severity_is_not_informational(severity) -> None:
    finding = {"finding_package_id": "finding-a", "claim_id": "claim-a", "severity": severity}
    informational = {"finding_package_id": "finding-z", "claim_id": "claim-z", "severity": "informational"}
    ranked = rank_findings_risk_first([finding, informational])
    assert ranked == [informational, finding]
    record = build_priority_ranking_record(ranked, max_candidates=2)
    assert record["items"][1]["severity"] == "unknown"
    assert "severity_missing_or_unrated" in record["items"][1]["gaps"]
    _priority_schema_validator().validate(record)


def test_explicit_negative_reachability_and_absent_identity_are_preserved() -> None:
    record = build_priority_ranking_record([{"reachable": False, "poc": {"status": "compile_verified"}}],
                                         max_candidates=1)
    item = record["items"][0]
    assert item["reachable"] is False
    assert item["finding_package_id"] is None
    assert item["claim_id"] is None
    assert item["gaps"] == ["severity_missing_or_unrated", "finding_identity_missing", "claim_identity_missing"]
    _priority_schema_validator().validate(record)


def _club_finding_projection(
    finding_id: str,
    claim_id: str,
    *,
    state: str = "confirmed",
    severity: str | None = None,
    chains: tuple[str, ...] = (),
    scores: tuple[dict, ...] = (),
    direct_evidence: list[str] | None = None,
) -> dict:
    """Build a promoted Independent Review Club finding projection matching ee892d06f / FINDING_PROJECTION_KEYS."""
    from appsec_review.jobs.accepted_review import FINDING_PROJECTION_KEYS

    adj_id = f"adj-{finding_id}"
    sb_inputs = ShipBlockInputs(
        claim_state=ClaimState(state),
        technical_severity=severity,
        severity_score_id="score-club" if severity is not None else None,
        lead_families=(),
        kev_listed=None,
        verifier_model_distinct=True,
        severity_missing_factors=() if severity is not None else ("unscored_independent_club_finding",),
        severity_floor=severity,
        severity_ceiling=severity,
    )
    sb_record = decide(sb_inputs).record(
        sb_inputs,
        adjudication_id=adj_id,
        verification_review_id="review-" + "1" * 64,
        displayed_context={"reference_cvss": [], "non_deciding_scores": []},
    )
    package = {
        "finding_package_id": finding_id,
        "claim_id": claim_id,
        "adjudication_id": adj_id,
        "lane": "hunt",
        "state": state,
        "label": "confirmed" if state == "confirmed" else "not_independently_confirmed",
        "title": f"Club {finding_id}",
        "ship_block": sb_record,
        "independence": {"independent": True, "provider_distinct": True, "verifier_model_distinct": True},
        "judge_verdict": None,
        "verification_review_id": "review-" + "1" * 64,
        "direct_evidence": list(direct_evidence if direct_evidence is not None else []),
        "analyst_assessed_evidence": [],
        "missing_predicates": [] if state == "confirmed" else ["security_impact"],
        "gaps": [],
        "poc": None,
        "attack_chains": list(chains),
    }
    raw_proj = {
        **project_finding({"path": f"promoted/findings/{finding_id}.json", "sha256": "c" * 64}, package, scores),
        "cohort": "independent_review_club",
        "origin_lanes": ["hunt"],
    }
    return {k: raw_proj[k] for k in FINDING_PROJECTION_KEYS}


@pytest.mark.parametrize("max_candidates,planned", [(1, 1), (2, 2), ("all", 6)], ids=["cap-1", "cap-2", "all"])
def test_end_to_end_standard_and_promoted_club_projections_order_critical_to_unrated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    max_candidates: int | str,
    planned: int,
) -> None:
    """RMP-01 end-to-end: real project_finding + promoted Club findings prove critical > high > chain > medium > low > unrated."""
    from appsec_review.jobs.job_inference_security_review import independent_club_bridge
    from appsec_review.jobs.job_inference_security_review.independent_club_bridge import PromotedClubFindings
    from appsec_review.jobs.job_remediation_planning import inputs as rp_inputs
    from appsec_review.review.models import IntegrityError
    from tests.unit.job_remediation_planning.test_coverage_edges import _write

    env = _seed_planning(tmp_path, monkeypatch, candidate_count=4)
    # Assign adversarial IDs so alphabetical order is the exact REVERSE of risk order:
    # 01: unrated Club, 02: low Lane-A, 03: medium Lane-A, 04: chain-elevated low Lane-A,
    # 05: high Club (scored via plural scores), 06: critical Lane-A.
    standard_specs = [
        ("finding-02-low", "claim-02-low", "evrel-02", "low", ()),
        ("finding-03-medium", "claim-03-medium", "evrel-03", "medium", ()),
        ("finding-04-chain-low", "claim-04-chain", "evrel-04", "low", ("chain-priv-esc",)),
        ("finding-06-critical", "claim-06-critical", "evrel-06", "critical", ()),
    ]
    standard_packages = []
    relations_by_claim: dict[str, list[dict]] = {}
    for fid, cid, rel_id, sev, chains in standard_specs:
        relations_by_claim[cid] = [{"relation_id": rel_id, "entity_id": f"entity-{fid}"}]
        seed = {
            "finding_package_id": fid,
            "claim_id": cid,
            "adjudication_id": f"adj-{fid}",
            "state": "confirmed",
            "title": f"Standard {fid}",
            "direct_evidence": [rel_id],
            "sha256": f"{len(standard_packages) + 1}" * 64,
        }
        score_pkg = project_score({"sha256": "9" * 64}, {
            "score_id": f"score-{fid}",
            "provider": {
                "id": "application_risk_matrix",
                "interface": "appsec-review/scoring-provider/1",
                "implementation": "application_risk_matrix/3",
            },
            "technical_severity": {"scale": "application_risk_matrix/3", "rating": sev, "value": None},
            "exploitability_confidence": {"scale": "exploitability_evidence/1", "rating": "high", "value": 95},
            "environmental_business_impact": None,
            "remediation_priority": None,
            "severity_assessment": {
                "assessment": "complete",
                "severity_floor": sev,
                "severity_ceiling": sev,
                "unresolved_factors": [],
            },
        })
        standard_packages.append(_accepted_finding(fid, sev, seed=seed, chains=chains, scores=(score_pkg,)))

    # Promoted Independent Review Club findings:
    # 1) Unscored confirmed Club finding (ship_block.technical_severity=None, missing_factors=["unscored_independent_club_finding"]) -> unrated ("unknown")
    # 2) Scored high confirmed Club finding (plural scores carries application_risk_matrix/3 rating="high") -> "high"
    # 3) Supported Club finding -> partition["supported"], excluded from confirmed candidates!
    high_club_score = project_score({"sha256": "8" * 64}, {
        "score_id": "score-club-high",
        "provider": {
            "id": "application_risk_matrix",
            "interface": "appsec-review/scoring-provider/1",
            "implementation": "application_risk_matrix/3",
        },
        "technical_severity": {"scale": "application_risk_matrix/3", "rating": "high", "value": None},
        "exploitability_confidence": {"scale": "exploitability_evidence/1", "rating": "high", "value": 80},
        "environmental_business_impact": None,
        "remediation_priority": None,
        "severity_assessment": {
            "assessment": "complete",
            "severity_floor": "high",
            "severity_ceiling": "high",
            "unresolved_factors": [],
        },
    })
    club_unrated = _club_finding_projection(
        "finding-01-unrated-club",
        "claim-01-unrated-club",
        state="confirmed",
        severity=None,
        direct_evidence=["evrel-club-01"],
    )
    club_high = _club_finding_projection(
        "finding-05-high-club",
        "claim-05-high-club",
        state="confirmed",
        severity=None,
        scores=(high_club_score,),
        direct_evidence=["evrel-club-05"],
    )
    club_supported = _club_finding_projection(
        "finding-00-supported-club",
        "claim-00-supported-club",
        state="supported",
        severity=None,
        direct_evidence=[],
    )

    club_unrated_ref = _write(env.root, "club-01.json", club_unrated)
    club_high_ref = _write(env.root, "club-05.json", club_high)
    club_sup_ref = _write(env.root, "club-00.json", club_supported)
    club_manifest_ref = _write(env.root, "club-manifest.json", {"items": 3})

    club_unrated = {**club_unrated, **club_unrated_ref}
    club_high = {**club_high, **club_high_ref}
    club_supported = {**club_supported, **club_sup_ref}

    promoted_bundle = PromotedClubFindings(
        poc_candidates=(),
        findings={
            club_supported["finding_package_id"]: club_supported,
            club_unrated["finding_package_id"]: club_unrated,
            club_high["finding_package_id"]: club_high,
        },
        package_records={},
        relations_by_claim={
            "claim-01-unrated-club": [{"relation_id": "evrel-club-01", "entity_id": "entity-club-01"}],
            "claim-05-high-club": [{"relation_id": "evrel-club-05", "entity_id": "entity-club-05"}],
        },
        manifest_ref=club_manifest_ref,
    )
    monkeypatch.setattr(independent_club_bridge, "load_promoted_club_findings", lambda _root: promoted_bundle)

    publish_vetted(env.root, [*standard_packages, club_unrated, club_high, club_supported])
    env.review_doc["packages"] = list(standard_packages)
    env.review_doc["partition"] = {
        "confirmed": [p["finding_package_id"] for p in standard_packages],
        "supported": [],
    }
    env.review_doc["inputs"]["projection"] = _write(
        env.root, "projection-rmp01.json", {"relations": relations_by_claim},
    )

    # Verify max_packages bound across accepted + promoted Club findings
    with pytest.raises(IntegrityError, match="exceed max_packages"):
        rp_inputs.load_review(
            env.root,
            support.ROOT,
            support.RemediationPlanningSettings.from_mapping(
                support.planning_settings(max_candidates=1, max_packages=6)
            ).bounds,
        )

    writer = support.Writer()
    job = build_job(
        infer=writer,
        builds_factory=lambda _: env.builds,
        core_factory=lambda *_: env.core,
        repository_root=support.ROOT,
        max_workers=4,
    )
    ctx = _ctx(env.root, support.planning_settings(max_candidates=max_candidates), f"att-cap-{max_candidates}")
    result = job.execute(ctx)
    assert not result["failed_units"], result

    loaded = read_bound_json(env.root, result["outputs"]["load.verify_inputs"]["artifact"])
    assert loaded["review"]["partition"]["supported"] == ["finding-00-supported-club"]

    expected_order = [
        "finding-06-critical",
        "finding-05-high-club",
        "finding-04-chain-low",
        "finding-03-medium",
        "finding-02-low",
        "finding-01-unrated-club",
    ]
    assert [c["finding_package_id"] for c in loaded["candidates"]] == expected_order

    ranking = read_bound_json(env.root, loaded["priority_ranking"])
    _priority_schema_validator().validate(ranking)
    assert [item["severity"] for item in ranking["items"]] == [
        "critical", "high", "low", "medium", "low", "unknown",
    ]
    assert [item["chain_elevated"] for item in ranking["items"]] == [
        False, False, True, False, False, False,
    ]
    assert [item["selected"] for item in ranking["items"]] == [
        idx < planned for idx in range(len(expected_order))
    ]

    summary = read_bound_json(env.root, result["outputs"]["acceptance.publish_handoff"]["artifact"])
    assert [row["finding"]["finding_package_id"] for row in summary["items"]] == expected_order
    assert [row["status"] for row in summary["items"]] == [
        "proposal_generated" if idx < planned else "capped"
        for idx in range(len(expected_order))
    ]
    assert len(writer.requests) == planned


def test_plural_scores_remediation_priority_and_state_ordering() -> None:
    """Plural scores: remediation_priority breaks ties only on a single unambiguous [0, 100] scale."""
    def _mk_score(score_id: str, sev: str, rp_scale: str | None, rp_val: float | None, impl: str = "application_risk_matrix/3") -> dict:
        return project_score({"sha256": "7" * 64}, {
            "score_id": score_id,
            "provider": {"id": impl.split("/")[0], "interface": "appsec-review/scoring-provider/1", "implementation": impl},
            "technical_severity": {"scale": impl, "rating": sev, "value": None},
            "exploitability_confidence": {"scale": "exploitability_evidence/1", "rating": "high", "value": 90},
            "environmental_business_impact": None,
            "remediation_priority": None if rp_scale is None else {"scale": rp_scale, "rating": "high", "value": rp_val},
            "severity_assessment": {"assessment": "complete", "severity_floor": sev, "severity_ceiling": sev, "unresolved_factors": []},
        })

    # Same-tier high findings with unambiguous single-scale remediation_priority break ties by descending value
    f_lower_rp = _accepted_finding(
        "finding-a", "high", scores=(_mk_score("s1", "high", "remediation_priority/1", 40.0),),
    )
    f_higher_rp = _accepted_finding(
        "finding-z", "high", scores=(_mk_score("s2", "high", "remediation_priority/1", 85.0),),
    )
    ranked_rp = rank_findings_risk_first([f_lower_rp, f_higher_rp])
    assert [f["finding_package_id"] for f in ranked_rp] == ["finding-z", "finding-a"]
    rec_rp = build_priority_ranking_record(ranked_rp, max_candidates=1)
    assert [it["score"] for it in rec_rp["items"]] == [85.0, 40.0]
    _priority_schema_validator().validate(rec_rp)

    # Conflicting remediation_priority scales are refused (remain neutral 0.0, never combined)
    f_conflict = _accepted_finding(
        "finding-z-conf",
        "high",
        scores=(
            _mk_score("s3", "high", "scale-a/1", 90.0),
            _mk_score("s4", "high", "scale-b/1", 50.0, impl="secondary/1"),
        ),
    )
    rec_conf = build_priority_ranking_record([f_conflict], max_candidates=1)
    assert rec_conf["items"][0]["score"] == 0.0
    _priority_schema_validator().validate(rec_conf)

    # Policy-withheld ship_block rating (missing impact_class) is never overridden by a secondary provider score
    withheld = _accepted_finding("finding-a-withheld", None, scores=(_mk_score("s5", "critical", None, None, impl="cvss/3"),))
    assert build_priority_ranking_record([withheld], max_candidates=1)["items"][0]["severity"] == "unknown"

    # Non-confirmed state always ranks after confirmed findings even if passed directly
    sup = {**_accepted_finding("finding-a-sup", "critical"), "state": "supported"}
    conf_low = _accepted_finding("finding-z-conf-low", "low")
    assert [f["finding_package_id"] for f in rank_findings_risk_first([sup, conf_low])] == [
        "finding-z-conf-low", "finding-a-sup",
    ]
