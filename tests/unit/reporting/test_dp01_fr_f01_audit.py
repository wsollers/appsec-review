"""Focused unit regressions for audit findings DP-01 (dossiers.py) and FR-F01 (dimensions.py)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
import pytest
from referencing import Registry, Resource

from appsec_review.jobs.accepted_review import project_finding
from appsec_review.reporting.dimensions import (
    DIMENSIONS,
    DOMAIN_IDS,
    SECURITY_RADAR_TRACKER_SCHEMA,
    build_radar_tracker,
    dimension_counts,
)
from appsec_review.reporting.dossier_render import render_dossier_html, render_dossier_markdown
from appsec_review.reporting.dossiers import build_dossier, dossier_document
from appsec_review.reporting.latex import render_latex
from appsec_review.reporting.model import Box, FlowDiagram
from appsec_review.reporting.tokens import BoxKind
from tests.dossier_fixture import seed
from tests.unit.review_decision_audit_consumers.helpers import Fixture

ROOT = Path(__file__).resolve().parents[3]
DOSSIER_SCHEMA_PATH = ROOT / "docs" / "schemas" / "dossier" / "finding-dossier.schema.json"
RADAR_SCHEMA_PATH = ROOT / "docs" / "schemas" / "final-report" / "security-radar-tracker-v2.schema.json"
TEMPLATE_DIR = ROOT / "containers" / "report" / "latex" / "template"


def _validate_dossier_schema(model: dict[str, Any]) -> None:
    schema = json.loads(DOSSIER_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(model)


def _validate_radar_schema(tracker: dict[str, Any]) -> None:
    schema = json.loads(RADAR_SCHEMA_PATH.read_text(encoding="utf-8"))
    docs = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted(RADAR_SCHEMA_PATH.parent.glob("*.schema.json"))
    ]
    registry = Registry().with_resources((row["$id"], Resource.from_contents(row)) for row in docs)
    Draft202012Validator(schema, registry=registry).validate(tracker)


def test_dp01_minimal_finding_without_taint_or_guard_invents_zero_flow_or_guard_claims(tmp_path: Path) -> None:
    """DP-01: A minimal accepted finding with C/C++ excerpt containing recv/if/popen but no verified
    ordered path or guard_analysis must never synthesize a FlowDiagram or unrecorded taint/guard claims."""
    source = seed(tmp_path / "run")
    finding = source["finding"]
    rel = source["relations"][0]
    rel["locator"] = "src/request.cpp:144-151#b10-90@" + "6" * 64
    source["excerpts"] = [
        {
            "identity": rel["entity_id"],
            "location": {
                "path": "src/request.cpp",
                "source_id": "src-1",
                "file_sha256": "6" * 64,
                "mapping_method": "codeql-location-exact",
                "confidence": 1.0,
                "ambiguous": False,
                "target_snapshot": "a" * 64,
            },
            "excerpt_start_line": 144,
            "excerpt_end_line": 151,
            "excerpt": (
                "int handle_exec(int sock, const char *arg) {\n"
                "  char buf[256];\n"
                "  ssize_t n = recv(sock, buf, sizeof(buf) - 1, 0);\n"
                "  if (n <= 0 || arg == nullptr) return -1;\n"
                '  FILE *fp = popen(arg, "r");\n'
                "  return fp ? 0 : -1;\n"
                "}"
            ),
            "excerpt_truncated": False,
        }
    ]
    package = {
        **finding,
        "label": "confirmed",
        "gaps": [],
        "poc": None,
        "judge_verdict": None,
        "verification_review_id": None,
        "independence": {},
        "ship_block": {
            "policy": "ship-block-policy/1",
            "policy_sha256": "1" * 64,
            "status": "ship_blocking",
            "reasons": [],
            "missing_factors": [],
            "conditions": {"distinct_verification_required": False, "verifier_model_distinct": False},
            "inputs": {
                "technical_severity": {
                    "rating": "high",
                    "score_id": None,
                    "severity_floor": None,
                    "severity_ceiling": None,
                    "missing_factors": [],
                }
            },
        },
    }
    source["finding"] = project_finding(
        {"path": finding["path"], "sha256": finding["sha256"]},
        package,
        [],
    )
    source["claim"]["preconditions"] = []

    model = build_dossier(kind="confirmed_finding", **source)
    _validate_dossier_schema(model)

    assert model["taint_path_timeline"] == []
    assert model["finding_path_rows"] == []
    assert model["classification_badge"]["corroborating_scanners"] == []
    assert model["adjudication_summary"]["verifier_posture"] == "not_recorded"
    assert "Preconditions: not supplied" in model["adjudication_summary"]["exploitability_basis"]
    assert "Guard analysis is not recorded" in model["adjudication_summary"]["guard_bypass_summary"]

    doc = dossier_document(model)
    assert not any(isinstance(b, FlowDiagram) for b in doc.blocks)

    md = render_dossier_markdown(model)
    html = render_dossier_html(model)
    tex = render_latex(doc, TEMPLATE_DIR)

    forbidden_inventions = (
        "```mermaid",
        "flowchart LR",
        "tainted input",
        "tainted to sink",
        "non-constraining check",
        "reaches sink",
        "confirmed_independent",
        "verified_unblocked_citation",
        "analyst_assessed_nonblocking",
    )
    for rendered in (json.dumps(model), md, html, tex):
        for phrase in forbidden_inventions:
            assert phrase not in rendered, f"invented phrase {phrase!r} leaked into dossier output"

    assert "Ordered taint/dataflow path not supplied" in md
    assert "Ordered taint/dataflow path not supplied" in html
    assert "Independent verification: not supplied" in md
    assert "Independent verification: not supplied" in html
    assert "No accepted score package" in md


def test_dp01_absent_claim_fields_and_audited_dissent_excerpts_stay_explicitly_qualified(tmp_path: Path) -> None:
    """DP-01: Counterevidence excerpts from decision_audit never become supporting path nodes or
    supporting resolution_tier claims, and absent claim fields state 'not supplied'."""
    fixture = Fixture(tmp_path)
    source = fixture.dossier()
    source["finding"]["title"] = ""
    source["claim"]["statement"] = ""
    source["claim"]["weakness_cwe"] = ""
    source["claim"]["security_predicate"] = ""
    source["claim"]["preconditions"] = []
    source["excerpts"] = [
        {
            "identity": "entity-dissent",
            "location": {
                "path": "src/dissent_guard.c",
                "source_id": "src-dissent",
                "file_sha256": "9" * 64,
                "mapping_method": "dissent-only-mapping",
                "confidence": 1.0,
                "ambiguous": False,
                "target_snapshot": "b" * 64,
            },
            "excerpt_start_line": 10,
            "excerpt_end_line": 15,
            "excerpt": (
                "int guarded_call(const char *x) {\n"
                "  if (!allowlisted(x)) return -1;\n"
                '  return system(x);\n'
                "}"
            ),
            "excerpt_truncated": False,
        }
    ]
    model = build_dossier(**source, decision_audit=fixture.load())
    _validate_dossier_schema(model)

    # Dissent excerpt must not upgrade resolution_tier to dissent-only-mapping
    assert model["classification_badge"]["resolution_tier"] == "evidence_citation_only"
    assert model["taint_path_timeline"] == []
    assert model["finding_path_rows"] == []

    doc = dossier_document(model)
    assert not any(isinstance(b, FlowDiagram) for b in doc.blocks)

    dissent_boxes = [
        b for b in doc.blocks if isinstance(b, Box) and b.title.startswith("src/dissent_guard.c:")
    ]
    assert len(dissent_boxes) == 1
    assert dissent_boxes[0].kind is BoxKind.PROVENANCE

    md = render_dossier_markdown(model)
    assert "Title not supplied" in md
    assert "Claim statement not supplied in accepted projection." in md
    assert "not supplied / not supplied" in md
    assert "Audited decision-basis context (not cited as supporting finding evidence)" in md


@pytest.mark.parametrize(
    "case_id,report_overrides,axis_telemetry,expected_status",
    [
        (
            "withheld-package",
            {"withheld": [{"claim_id": "c-w", "finding_package_id": "f-w", "security_predicate": "memory_corruption"}]},
            {"surface_exposure": 4, "inspected_units": 4},
            "partial_coverage_gap",
        ),
        (
            "verification-backlog",
            {
                "verification_backlog": [
                    {"claim_id": "c-b", "finding_package_id": "f-b", "security_predicate": "memory_corruption"}
                ]
            },
            {"surface_exposure": 4, "inspected_units": 4},
            "partial_coverage_gap",
        ),
        (
            "axis-recorded-gap",
            {},
            {"surface_exposure": 4, "inspected_units": 4, "coverage_gaps": ["syntactic_fallback_only"]},
            "partial_coverage_gap",
        ),
        (
            "syntactic-fallback-flag",
            {},
            {"surface_exposure": 4, "inspected_units": 4, "syntactic_fallback_only": True},
            "partial_coverage_gap",
        ),
        (
            "partial-producer-coverage",
            {},
            {"surface_exposure": 4, "inspected_units": 4, "producer_coverage": "partial"},
            "partial_coverage_gap",
        ),
        (
            "incomplete-axis-flag",
            {},
            {"surface_exposure": 4, "inspected_units": 4, "complete": False},
            "partial_coverage_gap",
        ),
        (
            "missing-exposure-telemetry",
            {},
            {"inspected_units": 4},
            "unverified_gap",
        ),
        (
            "missing-inspection-telemetry",
            {},
            {"surface_exposure": 4},
            "unverified_gap",
        ),
        (
            "zero-exposure-bound",
            {},
            {"surface_exposure": 0, "inspected_units": 0},
            "unverified_gap",
        ),
        (
            "rounding-near-100",
            {},
            {"surface_exposure": 2000, "inspected_units": 1999},
            "partial_coverage_gap",
        ),
        (
            "global-limitation-gap",
            {
                "limitations": [
                    {"kind": "gap", "limitation_id": "clang_unavailable", "statement": "Clang AST unavailable"}
                ]
            },
            {"surface_exposure": 4, "inspected_units": 4},
            "partial_coverage_gap",
        ),
        (
            "report-gap-ids-nonempty",
            {"gap_ids": ["gap-producer-1"]},
            {"surface_exposure": 4, "inspected_units": 4},
            "partial_coverage_gap",
        ),
        (
            "capability-gap-count",
            {"capabilities": {"poc_generation": {"available": True, "gap_count": 2}}},
            {"surface_exposure": 4, "inspected_units": 4},
            "partial_coverage_gap",
        ),
        (
            "unclassified-withheld-package",
            {"withheld": [{"claim_id": "c-u", "finding_package_id": "f-u", "security_predicate": "other"}]},
            {"surface_exposure": 4, "inspected_units": 4},
            "partial_coverage_gap",
        ),
    ],
    ids=[
        "withheld-package",
        "verification-backlog",
        "axis-recorded-gap",
        "syntactic-fallback-flag",
        "partial-producer-coverage",
        "incomplete-axis-flag",
        "missing-exposure-telemetry",
        "missing-inspection-telemetry",
        "zero-exposure-bound",
        "rounding-near-100",
        "global-limitation-gap",
        "report-gap-ids-nonempty",
        "capability-gap-count",
        "unclassified-withheld-package",
    ],
)
def test_fr_f01_disqualified_axes_never_report_100_percent_or_verified_no_findings(
    case_id: str,
    report_overrides: dict[str, Any],
    axis_telemetry: dict[str, Any],
    expected_status: str,
) -> None:
    """FR-F01: Any axis with withheld packages, backlog claims, recorded gaps, missing telemetry,
    or incomplete/partial producer coverage must never report 100% coverage or verified_no_findings."""
    base_report: dict[str, Any] = {
        "status": {"review": "COMPLETE", "review_complete": True, "review_incomplete": False},
        "findings": [],
        "verification_backlog": [],
        "withheld": [],
        "limitations": [],
        "gap_ids": [],
        **report_overrides,
    }
    full_telemetry = {dom: {"surface_exposure": 4, "inspected_units": 4} for dom in DOMAIN_IDS}
    full_telemetry["memory_safety_native"] = axis_telemetry

    tracker = build_radar_tracker(base_report, domain_telemetry=full_telemetry)
    assert tracker["schema"] == SECURITY_RADAR_TRACKER_SCHEMA
    _validate_radar_schema(tracker)

    mem_axis = next(ax for ax in tracker["axes"] if ax["key"] == "Mem")
    assert mem_axis["coverage_status"] == expected_status
    assert mem_axis["coverage_status"] != "verified_no_findings"
    assert mem_axis["series"]["verified_coverage"]["is_gap"] is True
    assert mem_axis["gap_reasons"], f"expected non-empty gap_reasons for {case_id}"

    score = mem_axis["series"]["verified_coverage"]["score"]
    unit = mem_axis["series"]["verified_coverage"]["unit"]
    assert score not in (100, 100.0), f"case {case_id} falsely computed 100% verified coverage"
    if score is not None:
        assert 0.0 <= score < 100.0
        assert unit is not None and 0.0 <= unit < 1.0
    else:
        assert unit is None

    assert tracker["coverage_confidence"]["confidence_score"] != 100
    assert tracker["coverage_confidence"]["gap_axes"] >= 1

    base_report["radar_tracker"] = tracker
    rows, _ = dimension_counts(base_report)
    mem_row = next(r for r in rows if r.key == "Mem")
    assert mem_row.coverage_status != "verified_no_findings"
    assert mem_row.verified_coverage_pct not in (100, 100.0)


def test_fr_f01_verified_no_findings_requires_complete_clean_inspected_axis() -> None:
    """Positive control: verified_no_findings is reached iff 0 confirmed, 0 backlog, 0 withheld,
    inspected_units == surface_exposure > 0, 0 gap reasons, and complete report status."""
    clean_report = {
        "status": {"review": "COMPLETE", "review_complete": True, "review_incomplete": False},
        "findings": [],
        "verification_backlog": [],
        "withheld": [],
        "limitations": [],
        "gap_ids": [],
    }
    telemetry = {dom: {"surface_exposure": 5, "inspected_units": 5} for dom in DOMAIN_IDS}
    tracker = build_radar_tracker(clean_report, domain_telemetry=telemetry)
    _validate_radar_schema(tracker)

    assert tracker["coverage_confidence"]["verified_axes"] == len(DIMENSIONS) == 12
    assert tracker["coverage_confidence"]["gap_axes"] == 0
    assert tracker["coverage_confidence"]["confidence_score"] == 100
    for axis in tracker["axes"]:
        assert axis["coverage_status"] == "verified_no_findings"
        assert axis["series"]["verified_coverage"]["score"] == 100.0
        assert axis["series"]["verified_coverage"]["unit"] == 1.0
        assert axis["series"]["verified_coverage"]["is_gap"] is False
        assert axis["gap_reasons"] == []
