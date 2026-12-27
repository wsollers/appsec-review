from __future__ import annotations

import copy
from pathlib import Path

import pytest

from appsec_review.config.inference_review import (
    parse_inference_review_settings,
    semantic_settings_sha256,
    semantic_settings_view,
)
from appsec_review.observability.findings.contracts import MAX_LEADS
from appsec_review.review.team_contracts import (
    BlueClaimClassification,
    BlueClaimSummary,
    ExcludedObservationRecord,
    HuntCohort,
    HuntScopeAccounting,
    OriginSubmission,
    SastAlertRecord,
    SastIncompleteReason,
    SastTerminalDisposition,
    is_valid_sast_disposition,
    sast_incomplete_disposition,
)
from tests.config_support import toml_document

EXPECTED_DEFAULT_SEMANTIC_SHA256 = "d965ae1b2dcf54522e4b0151b53d3bd8e977d2833963522560d25f50ac87dea5"


def _raw_inference_settings() -> dict:
    repo_root = Path(__file__).resolve().parents[3]
    doc = toml_document(repo_root / "appsec-review.toml")
    return copy.deepcopy(doc["jobs"]["job_inference_security_review"]["settings"])


def test_offline_findings_max_leads_lifted() -> None:
    assert MAX_LEADS >= 1_000_000


def test_lane_settings_preserve_default_semantic_sha_and_validate_hunt_options() -> None:
    raw = _raw_inference_settings()
    default_settings = parse_inference_review_settings(raw)
    assert default_settings.lanes.hunt_scanner_blind is False
    assert default_settings.lanes.hunt_unit_keys == ()
    view = semantic_settings_view(default_settings)
    assert "hunt_scanner_blind" not in view["settings"]["lanes"]
    assert "hunt_unit_keys" not in view["settings"]["lanes"]
    assert semantic_settings_sha256(default_settings) == EXPECTED_DEFAULT_SEMANTIC_SHA256

    blind_raw = copy.deepcopy(raw)
    blind_raw["lanes"]["hunt_scanner_blind"] = True
    blind_raw["lanes"]["hunt_unit_keys"] = ["unit:zeta", "unit:alpha"]
    blind_settings = parse_inference_review_settings(blind_raw)
    assert blind_settings.lanes.hunt_scanner_blind is True
    assert blind_settings.lanes.hunt_unit_keys == ("unit:zeta", "unit:alpha")
    blind_view = semantic_settings_view(blind_settings)
    assert blind_view["settings"]["lanes"]["hunt_scanner_blind"] is True
    assert blind_view["settings"]["lanes"]["hunt_unit_keys"] == ["unit:zeta", "unit:alpha"]
    assert semantic_settings_sha256(blind_settings) != EXPECTED_DEFAULT_SEMANTIC_SHA256

    dup_raw = copy.deepcopy(raw)
    dup_raw["lanes"]["hunt_unit_keys"] = ["unit:a", "unit:a"]
    with pytest.raises(ValueError, match="duplicates"):
        parse_inference_review_settings(dup_raw)

    ws_raw = copy.deepcopy(raw)
    ws_raw["lanes"]["hunt_unit_keys"] = ["unit a"]
    with pytest.raises(ValueError, match="whitespace-free"):
        parse_inference_review_settings(ws_raw)


def test_sast_alert_and_excluded_observation_contracts_roundtrip_and_validate() -> None:
    excluded = ExcludedObservationRecord(
        observation_id="obs-vendored-1",
        scanner="semgrep",
        rule_id="c.lang.strcpy",
        exclusion_reason="vendored",
        exclusion_detail="third_party/",
        path="third_party/foo.c",
        start_line=14,
    )
    assert ExcludedObservationRecord.from_json(excluded.to_json()) == excluded

    claim_alert = SastAlertRecord(
        observation_id="obs-1",
        lead_family="code_pattern",
        scanner="codeql",
        rule_id="cpp/overflow",
        path="src/net.c",
        start_line=42,
        reported_severity="high",
        effective_severity="high",
        assessed_severity=None,
        admitted=True,
        disposition=SastTerminalDisposition.CLAIM.value,
        package_id="pkg-lead-1",
        claim_ids=("claim-1",),
        final_claim_states=("confirmed",),
    )
    assert claim_alert.is_complete is True
    assert SastAlertRecord.from_json(claim_alert.to_json()) == claim_alert

    deferred = SastAlertRecord(
        observation_id="obs-2",
        lead_family="code_pattern",
        scanner="clang-tidy",
        rule_id="bugprone-narrowing",
        path="src/parse.c",
        start_line=88,
        reported_severity="medium",
        effective_severity="medium",
        assessed_severity=None,
        admitted=False,
        disposition=sast_incomplete_disposition(SastIncompleteReason.SEVERITY_POLICY),
        suppression_or_rationale="below lead_admission policy",
    )
    assert deferred.is_complete is False
    assert is_valid_sast_disposition(deferred.disposition)
    assert SastAlertRecord.from_json(deferred.to_json()) == deferred

    with pytest.raises(ValueError, match="claim disposition requires"):
        SastAlertRecord(
            observation_id="obs-3",
            lead_family="code_pattern",
            scanner="codeql",
            rule_id="cpp/overflow",
            path="src/net.c",
            start_line=10,
            reported_severity="high",
            effective_severity="high",
            assessed_severity=None,
            admitted=True,
            disposition="claim",
        )


def test_hunt_origin_and_blue_contracts_roundtrip_and_invariants() -> None:
    scope = HuntScopeAccounting(
        cohort=HuntCohort.INDEPENDENT_SCANNER_BLIND,
        scanner_blind=True,
        configured_unit_keys=("u1", "u2"),
        assigned_unit_keys=("u1", "u2"),
        completed_unit_keys=("u1",),
        incomplete_units=(("u2", "cell_timeout"),),
    )
    assert scope.scope_complete is False
    assert HuntScopeAccounting.from_json(scope.to_json()) == scope

    with pytest.raises(ValueError, match="leaked scanner fields"):
        HuntScopeAccounting(
            cohort=HuntCohort.INDEPENDENT_SCANNER_BLIND,
            scanner_blind=True,
            configured_unit_keys=("u1",),
            assigned_unit_keys=("u1",),
            completed_unit_keys=("u1",),
            leaked_scanner_fields=("lead_menu",),
        )

    sub = OriginSubmission(
        lane="hunt",
        package_id="pkg-hunt-1",
        origin_cell_ids=("cell-h1",),
        statement="Unchecked packet length reaches memcpy.",
        preconditions=("unauthenticated packet",),
        proposal_event_sha256="a" * 64,
    )
    assert OriginSubmission.from_json(sub.to_json()) == sub

    blue = BlueClaimSummary(
        claim_id="claim-1",
        origin_lanes=("lead", "hunt"),
        proposal_packages=("pkg-hunt-1", "pkg-lead-1"),
        exposed_to_blue=True,
        blue_cell_ids=("cell-b1",),
        blue_completed_cell_ids=("cell-b1",),
        blue_contradicting_relation_ids=("rel-c1",),
        direct_challenge=True,
        decisive_refutation=True,
        unresolved_challenge=False,
        retained=False,
        not_referred=False,
        final_state="contradicted",
        deciding_row="contradicted_affected_construct",
        classification=BlueClaimClassification.DECISIVE_REFUTATION,
    )
    assert BlueClaimSummary.from_json(blue.to_json()) == blue
