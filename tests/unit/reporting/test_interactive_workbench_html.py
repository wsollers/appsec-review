"""Focused unit regressions for the Interactive Developer Workbench HTML, Funnel Header, and v4 Schema."""
from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from jsonschema import Draft202012Validator
import pytest
from referencing import Registry, Resource

from appsec_review.jobs.completion_contracts import DOSSIER_SCHEMA
from appsec_review.jobs.engineering_contracts import FINAL_PUBLICATION_GATE_SCHEMA
from appsec_review.jobs.job_final_publication_gate import classify as gate_classify
from appsec_review.jobs.job_final_report_publication import build_job
from appsec_review.jobs.job_final_report_publication.contracts import FINAL_REPORT_SCHEMA_SHA256
from appsec_review.jobs.job_final_report_publication.render import render_markdown
from appsec_review.jobs.job_final_report_publication.report import build_report, report_schema_name
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.observability.funnel import FUNNEL_STAGE_ORDER
from appsec_review.reporting.executive_report import BoundDossier, render_executive_html
from appsec_review.reporting.workbench_html import WORKBENCH_CSP, WORKBENCH_SCRIPT, WORKBENCH_SCRIPT_SHA256_B64
from appsec_review.review.identity import sha256_hex
from tests.unit.job_final_report_publication.test_job_units import _setup_run, fake_executor, run_units
from tests.unit.review_decision_audit_wiring.helpers import verified_document

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = ROOT / "docs" / "schemas" / "final-report"


def _validator(name: str = "final-report-v4") -> Draft202012Validator:
    documents = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(SCHEMAS.glob("*.schema.json"))]
    registry = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in documents)
    return Draft202012Validator(
        json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8")),
        registry=registry,
    )


def _rich_workbench_fixture() -> tuple[dict[str, Any], tuple[BoundDossier, ...], dict[str, Any], dict[str, Any]]:
    verified = verified_document()
    confirmed_pkg, supported_pkg = verified["packages"]

    confirmed_pkg["title"] = "Command injection in EXEC handler (CWE-78)"
    confirmed_pkg["ship_block"]["technical_severity"] = "critical"
    confirmed_pkg["ship_block"]["status"] = "ship_blocking"

    supported_pkg["title"] = "Integer truncation in length parser (CWE-190)"
    supported_pkg["ship_block"]["technical_severity"] = "medium"
    supported_pkg["ship_block"]["status"] = "needs_verification"
    supported_pkg["missing_predicates"] = ["source_to_sink_reachability"]

    gate = gate_classify.gate_document(
        FINAL_PUBLICATION_GATE_SCHEMA, verified, gate_classify.classify(verified)
    )
    gate["capabilities"]["remediation_planning"]["omitted_count"] = 2

    run_funnel = {
        "schema": "appsec-review/effectiveness-funnel/1",
        "run_id": gate["run_id"],
        "timing": {
            "total_wall_clock_seconds": 412.5,
            "critical_path_seconds": 318.2,
            "critical_path_jobs": [
                "job_review_intake",
                "job_codeql_analysis",
                "job_inference_security_review",
                "job_final_report_publication",
            ],
            "jobs": [
                {
                    "job_id": "job_inference_security_review",
                    "status": "SUCCEEDED",
                    "started_at": "2026-12-16T02:00:00+00:00",
                    "completed_at": "2026-12-16T02:04:30+00:00",
                    "duration_seconds": 270.0,
                    "on_critical_path": True,
                    "critical_path_share": 0.8485,
                    "wall_clock_share": 0.6545,
                }
            ],
        },
        "costs": {
            "cost_basis": "rate_card_estimate_not_billing",
            "rate_card_version": "appsec-review-rate-card/2026-12",
            "dispatched_calls": 42,
            "reused_calls": 6,
            "input_tokens": 2_400_000,
            "output_tokens": 180_000,
            "cache_tokens": 600_000,
            "estimated_usd_cost": 4.2875,
            "confirmed_findings": 1,
            "cost_per_confirmed_finding": 4.2875,
            "unpriced_models": [],
            "pricing_complete": True,
            "missing_usage_calls": 0,
            "by_model": [
                {
                    "provider": "copilot-sdk",
                    "model": "gemini-4-carbon",
                    "dispatched_calls": 28,
                    "input_tokens": 1_600_000,
                    "output_tokens": 120_000,
                    "cache_tokens": 400_000,
                    "estimated_usd_cost": 2.475,
                    "priced": True,
                },
                {
                    "provider": "copilot-sdk",
                    "model": "gpt-6.3-astra",
                    "dispatched_calls": 14,
                    "input_tokens": 800_000,
                    "output_tokens": 60_000,
                    "cache_tokens": 200_000,
                    "estimated_usd_cost": 1.8125,
                    "priced": True,
                },
            ],
            "by_job": [],
        },
        "scanner_matrix": [
            {
                "scanner": "codeql",
                "job_id": "job_codeql_analysis",
                "status": "ran",
                "raw_findings": 64,
                "gap_count": 0,
                "detail": None,
            },
            {
                "scanner": "semgrep",
                "job_id": "job_evidence_collection",
                "status": "ran",
                "raw_findings": 36,
                "gap_count": 0,
                "detail": "rules=default",
            },
        ],
        "stages": {
            "raw_sast_observations": 100,
            "in_scope_leads": 82,
            "triaged_admitted": 24,
            "review_packages": 12,
            "analyzed_claims": 6,
            "verified_claims": 2,
            "confirmed_findings": 1,
            "poc_compiled": 1,
            "remediation_generated": 1,
            "remediation_validated": 1,
        },
        "sub_metrics": {
            "poc_sandbox_reproduced": 1,
            "remediation_patch_stops_repro": 1,
        },
        "truncation_and_exclusions": {
            "profile": "copilot-fast-triage",
            "club_enabled": False,
            "judge_mode": "conflict",
            "skipped_medium_leads": 31,
            "skipped_low_leads": 27,
            "skipped_severity_policy_total": 58,
            "excluded_observations_total": 18,
            "truncated_packages_count": 4,
            "capped_remediation_candidates": 2,
            "has_truncations_or_skips": True,
        },
    }

    report = build_report(
        gate,
        gate_handoff={"path": "data/gate-handoff.json", "sha256": sha256_hex("gh")},
        gate_document={"path": "data/gate.json", "sha256": sha256_hex("gd")},
        configuration_profile={"name": "copilot-fast-triage", "sha256": sha256_hex("cft")},
        run_funnel=run_funnel,
    )
    report["poc_outcomes"] = {
        "status": "available",
        "reason": "Compile-only PoC generation outcomes for accepted review candidates.",
        "items": [
            {
                "finding_package_id": confirmed_pkg["finding_package_id"],
                "claim_id": confirmed_pkg["claim_id"],
                "status": "compile_verified",
                "description": "Compile-only PoC outcome: compile_verified. Nothing was executed.",
                "functions": {"test_function": "poc_exec_inject", "negative_control": "poc_exec_safe"},
                "files": None,
                "execution": "not_performed_by_policy",
                "runtime_verified": False,
                "result_id": None,
            }
        ],
    }
    report["remediation_planning"] = {
        "status": "available",
        "reason": "Accepted remediation proposals.",
        "items": [
            {
                "finding": {
                    "claim_id": confirmed_pkg["claim_id"],
                    "finding_package_id": confirmed_pkg["finding_package_id"],
                    "sha256": confirmed_pkg["sha256"],
                },
                "status": "proposal_generated",
                "plan": None,
                "gap_ids": [],
                "execution": "not_performed_by_policy",
                "runtime_verified": False,
                "result_id": None,
            }
        ],
    }
    report["remediation_validation"] = {
        "status": "available",
        "reason": "Accepted remediation validations.",
        "items": [
            {
                "finding": {
                    "claim_id": confirmed_pkg["claim_id"],
                    "finding_package_id": confirmed_pkg["finding_package_id"],
                    "sha256": confirmed_pkg["sha256"],
                },
                "status": "build_checked",
                "validation": None,
                "gap_ids": [],
                "execution": "not_performed_by_policy",
                "runtime_verified": False,
                "result_id": None,
            }
        ],
    }

    dossier_doc = {
        "schema": DOSSIER_SCHEMA,
        "dossier_id": "dossier-" + sha256_hex(confirmed_pkg["claim_id"]),
        "run_id": report["run_id"],
        "kind": "confirmed_finding",
        "finding": {
            "claim_id": confirmed_pkg["claim_id"],
            "finding_package_id": confirmed_pkg["finding_package_id"],
            "sha256": confirmed_pkg["sha256"],
        },
        "visibility": "protected_developer",
        "title": confirmed_pkg["title"],
        "state": "confirmed",
        "lane": confirmed_pkg["lane"],
        "statement": "Untrusted HTTP header token is interpolated into popen command buffer without shell escaping.",
        "weakness_cwe": "CWE-78",
        "security_predicate": "command_injection",
        "preconditions": ["attacker can send crafted EXEC request to gateway"],
        "ship_block": {"policy": "ship-block-policy/1", "status": "ship_blocking", "technical_severity": "critical"},
        "missing_predicates": [],
        "classification_badge": {
            "severity": "critical",
            "weakness_cwe": "CWE-78",
            "owasp_2025": "A05:2025",
            "radar_domain_id": "injection_interpreters",
            "radar_domain_label": "Injection & Command/SQL/Template",
            "reachability_badge": "externally_reachable",
            "resolution_tier": "codeql-location-exact",
            "corroborating_scanners": [],
            "ship_block_status": "ship_blocking",
        },
        "finding_path_rows": [
            {
                "stage": "1. entry",
                "assessment": "serve_once at src/gateway/request.cpp:88-94",
                "references": "evrel-entry / step 0",
            },
            {
                "stage": "2. sink",
                "assessment": "popen at src/gateway/request.cpp:146-150",
                "references": "evrel-sink / step 1",
            },
        ],
        "remediation_guide": {
            "validation_tier": "build_checked",
            "violated_invariant": "Untrusted operand reaches popen shell buffer.",
            "corrected_invariant": "Allowlist operand characters before invoking fixed binary.",
            "proposed_diff": (
                "--- a/src/gateway/request.cpp\n"
                "+++ b/src/gateway/request.cpp\n"
                "@@ -146,3 +146,6 @@\n"
                '-    FILE *pipe = popen(cmd, "r");\n'
                "+    if (!is_safe_token(arg)) { return 400; }\n"
                '+    FILE *pipe = popen(cmd, "r");'
            ),
            "concrete_fix_steps": ["Validate operand against strict ASCII allowlist."],
            "verification_checklist": ["Confirm rejected metacharacters never invoke popen."],
        },
        "evidence": [
            {
                "relation_id": "evrel-" + "1" * 64,
                "predicate": "source_to_sink_reachability",
                "kind": "supports",
                "admissibility": "direct",
                "entity_id": "asr:span:" + "2" * 64,
                "content_sha256": "3" * 64,
                "retrieval_receipt_sha256": "4" * 64,
                "complete": True,
                "strength": "counted_direct",
            }
        ],
        "sources": [
            {
                "entity_id": "asr:span:" + "2" * 64,
                "path": "src/gateway/request.cpp",
                "source_id": "src-main",
                "file_sha256": "5" * 64,
                "mapping_method": "codeql-location-exact",
                "mapping_confidence": 1.0,
                "mapping_ambiguous": False,
                "target_snapshot": "snap-1",
                "start_line": 145,
                "end_line": 149,
                "excerpt": (
                    "    char cmd[512];\n"
                    '    snprintf(cmd, sizeof(cmd), "/usr/libexec/report %s", arg);\n'
                    '    FILE *pipe = popen(cmd, "r");'
                ),
                "upstream_truncated": False,
            }
        ],
        "scores": [],
        "chains": [],
        "poc": {
            "status": "compile_verified",
            "reason": "Compiled cleanly with clang++ ASan.",
            "description": "Triggers command boundary breakout.",
            "notice": "COMPILE VERIFIED ONLY - NOT RUNTIME PROOF",
            "negative_control": "Safe alphanumeric token passes.",
            "source": "void poc_exec_inject() { trigger(\"id;exit\"); }",
            "execution": "not_performed_by_policy",
            "runtime_verified": False,
            "result_id": None,
        },
        "remediation": [
            {
                "stage": "Validation",
                "status": "build_checked",
                "reason": "Syntax and build validation passed.",
                "violated_invariant": "Untrusted operand reaches popen shell buffer.",
                "corrected_invariant": "Allowlist operand characters before invoking fixed binary.",
                "checks": [
                    {"dimension": "patch_applicability", "status": "passed", "reason": "Exact SHA-256 match."},
                    {"dimension": "build", "status": "passed", "reason": "Compiled cleanly."},
                ],
            }
        ],
        "notices": [],
        "gaps": [],
        "truncations": [],
        "provenance": {},
    }
    bound_dossier = BoundDossier(
        dossier_id=dossier_doc["dossier_id"],
        kind="confirmed_finding",
        finding=dossier_doc["finding"],
        document=dossier_doc,
    )

    poc_meta = {
        confirmed_pkg["claim_id"]: {
            "status": "compile_verified",
            "slim_reproducer": {
                "file_name": "repro_standalone.cpp",
                "one_line_command": "clang++ -fsanitize=address,undefined -g -O1 -I. repro_standalone.cpp -o repro_standalone && ./repro_standalone",
                "preview_excerpt": '#include "poc_exec_inject.cpp"\nint main() { poc_exec_inject(); return 0; }',
            },
            "sandbox_execution": {
                "status": "reproduced",
                "crash_reproduced": True,
                "negative_control_passed": True,
            },
        }
    }
    rem_meta = {
        confirmed_pkg["claim_id"]: {
            "validation_status": "build_checked",
            "patch_stops_repro": True,
            "repro_validation_status": "verified",
        }
    }
    return report, (bound_dossier,), poc_meta, rem_meta


@pytest.mark.parametrize("profile_name", ["fast-triage", "copilot-fast-triage"])
def test_fast_triage_profiles_and_optional_funnel_validate_against_v4_schema(profile_name: str) -> None:
    schema_path = SCHEMAS / "final-report-v4.schema.json"
    assert hashlib.sha256(schema_path.read_bytes()).hexdigest() == FINAL_REPORT_SCHEMA_SHA256["final-report-v4.schema.json"]

    verified = verified_document()
    gate = gate_classify.gate_document(
        FINAL_PUBLICATION_GATE_SCHEMA, verified, gate_classify.classify(verified)
    )
    report = build_report(
        gate,
        gate_handoff={"path": "data/gate-handoff.json", "sha256": sha256_hex("gh")},
        gate_document={"path": "data/gate.json", "sha256": sha256_hex("gd")},
        configuration_profile={"name": profile_name, "sha256": sha256_hex(profile_name)},
    )
    assert report["provenance"]["configuration_profile"]["name"] == profile_name
    assert "effectiveness_funnel" in report
    assert report["effectiveness_funnel"]["truncation_and_exclusions"]["profile"] == profile_name
    assert report["effectiveness_funnel"]["truncation_and_exclusions"]["club_enabled"] is False
    assert report["effectiveness_funnel"]["truncation_and_exclusions"]["judge_mode"] == "conflict"
    assert report["effectiveness_funnel"]["truncation_and_exclusions"]["has_truncations_or_skips"] is True

    validator = _validator("final-report-v4")
    closed = SchemaSet(SCHEMAS)
    validator.validate(report)
    assert closed.errors(report_schema_name(report), report) == []

    # Backward compatibility: v4 documents omitting effectiveness_funnel still validate cleanly.
    without_funnel = deepcopy(report)
    del without_funnel["effectiveness_funnel"]
    validator.validate(without_funnel)
    assert closed.errors("final-report-v4", without_funnel) == []


def test_deterministic_rendering_and_strict_csp_sha256_pin() -> None:
    report, dossiers, poc_meta, rem_meta = _rich_workbench_fixture()
    _validator("final-report-v4").validate(report)
    assert SchemaSet(SCHEMAS).errors("final-report-v4", report) == []

    snap = deepcopy(report)
    html_one = render_executive_html(report, dossiers, poc_metadata=poc_meta, remediation_metadata=rem_meta)
    html_two = render_executive_html(deepcopy(report), deepcopy(dossiers), poc_metadata=deepcopy(poc_meta), remediation_metadata=deepcopy(rem_meta))
    assert html_one == html_two
    assert report == snap

    md_one = render_markdown(report, evidence_ids=8, gap_ids=16)
    md_two = render_markdown(deepcopy(report), evidence_ids=8, gap_ids=16)
    assert md_one == md_two

    # Single inline script whose exact UTF-8 SHA-256 base64 matches the CSP script-src directive.
    assert html_one.count("<script>") == 1
    assert html_one.count("</script>") == 1
    script_match = re.search(r"<script>(.*)</script>", html_one, flags=re.DOTALL)
    assert script_match is not None
    extracted_script = script_match.group(1)
    assert extracted_script == WORKBENCH_SCRIPT
    computed_b64 = base64.b64encode(hashlib.sha256(extracted_script.encode("utf-8")).digest()).decode("ascii")
    assert computed_b64 == WORKBENCH_SCRIPT_SHA256_B64

    csp_match = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', html_one)
    assert csp_match is not None
    csp_content = csp_match.group(1)
    assert csp_content == WORKBENCH_CSP
    assert f"script-src 'sha256-{computed_b64}'" in csp_content
    assert "default-src 'none'" in csp_content

    # Zero external network loads, zero <link>, zero @import/url(), zero <svg>.
    assert not re.search(r"(?i)(src|href)\s*=\s*[\"']?(https?:|//|file:)", html_one)
    assert not re.search(r"(?i)@import|url\(", html_one)
    assert "<link" not in html_one
    assert "<svg" not in html_one


def test_interactive_controls_data_attributes_and_unified_developer_card_flow() -> None:
    report, dossiers, poc_meta, rem_meta = _rich_workbench_fixture()
    html = render_executive_html(report, dossiers, poc_metadata=poc_meta, remediation_metadata=rem_meta)

    # Search input, live counter, and 1-click Reset button
    assert 'id="wb-search"' in html
    assert '<span id="wb-counter" class="wb-counter" aria-live="polite">Showing 2 of 2 findings</span>' in html
    assert 'id="wb-reset"' in html

    # Filter chips for Severity, State, and Fix/PoC Status + CWE and File/Component selects
    for sev_val in ("all", "critical", "high", "medium", "low", "unrated"):
        assert f'data-filter-group="severity" data-filter-value="{sev_val}"' in html
    for st_val in ("all", "confirmed", "supported"):
        assert f'data-filter-group="state" data-filter-value="{st_val}"' in html
    for fp_val in ("all", "patch_stops_repro", "build_checked", "proposal_ready", "poc_reproduced", "poc_compiled", "needs_attention"):
        assert f'data-filter-group="fixPoc" data-filter-value="{fp_val}"' in html

    assert 'id="wb-cwe"' in html
    assert '<option value="CWE-78">CWE-78</option>' in html
    assert '<option value="CWE-190">CWE-190</option>' in html
    assert 'id="wb-file"' in html
    assert '<option value="src/gateway/request.cpp">File: src/gateway/request.cpp</option>' in html

    # Both confirmed (F01) and supported (B01) finding cards carry accurate data-* attributes
    assert html.count('<article class="finding-card"') == 2
    card_f01 = html.split('<article class="finding-card" id="card-F01"', 1)[1].split("</article>", 1)[0]
    assert 'data-severity="critical"' in card_f01
    assert 'data-state="confirmed"' in card_f01
    assert 'data-cwe="CWE-78"' in card_f01
    assert 'data-file="src/gateway/request.cpp"' in card_f01
    assert 'data-fix-poc="patch_stops_repro build_checked proposal_ready poc_reproduced poc_compiled"' in card_f01

    card_b01 = html.split('<article class="finding-card" id="card-B01"', 1)[1].split("</article>", 1)[0]
    assert 'data-severity="medium"' in card_b01
    assert 'data-state="supported"' in card_b01
    assert 'data-cwe="CWE-190"' in card_b01
    assert 'data-fix-poc="needs_attention"' in card_b01

    # Verify exact developer-first card section order inside F01:
    # Header -> Root Cause -> Grounded Code Excerpt & Flow -> Slim Reproducer & Command -> Patch Diff & Validation -> Threat-Model Boundary -> Collapsed Provenance
    ordered_markers = [
        'class="fc-header"',
        'data-section="root-cause"',
        'data-section="code-flow"',
        'data-section="reproducer"',
        'data-section="remediation"',
        'data-section="threat-boundary"',
        '<details class="provenance-details" data-section="provenance"><summary>Cryptographic provenance &amp; audit hashes</summary>',
    ]
    positions = [card_f01.index(marker) for marker in ordered_markers]
    assert positions == sorted(positions)

    # Verify grounded developer content inside F01 sections
    assert "Untrusted HTTP header token is interpolated into popen command buffer" in card_f01
    assert "/usr/libexec/report %s" in card_f01
    assert "serve_once at src/gateway/request.cpp:88-94" in card_f01
    assert "clang++ -fsanitize=address,undefined -g -O1 -I. repro_standalone.cpp -o repro_standalone &amp;&amp; ./repro_standalone" in card_f01
    assert "poc_exec_inject();" in card_f01
    assert "crash_reproduced=<code>true</code>" in card_f01
    assert "patch_stops_repro=true" in card_f01
    assert "+    if (!is_safe_token(arg)) { return 400; }" in card_f01
    assert "Injection &amp; Command/SQL/Template" in card_f01
    assert "A05:2025" in card_f01
    assert "Tampering / Elevation of Privilege" in card_f01

    # Cryptographic hashes live inside collapsed <details class="provenance-details"> (not open by default)
    prov_split = card_f01.split('<details class="provenance-details"', 1)
    before_prov, inside_prov = prov_split[0], prov_split[1]
    assert "3" * 64 not in before_prov
    assert "3" * 64 in inside_prov
    assert "4" * 64 in inside_prov


def test_truncation_banner_and_ten_stage_loss_funnel_in_both_markdown_and_html() -> None:
    report, dossiers, poc_meta, rem_meta = _rich_workbench_fixture()
    md = render_markdown(report, evidence_ids=8, gap_ids=16)
    html = render_executive_html(report, dossiers, poc_metadata=poc_meta, remediation_metadata=rem_meta)

    # Prominent Truncation & Exclusion Banner in both formats
    assert "TRUNCATION & EXCLUSION CALLOUT" in md
    assert "`copilot-fast-triage`" in md
    assert "skipped medium leads `31`" in md
    assert "skipped low leads `27`" in md
    assert "excluded out-of-scope observations `18`" in md
    assert "budget-truncated packages `4`" in md
    assert "capped remediation candidates `2`" in md
    assert "6-team SAST-blind Independent Review Club `disabled`" in md
    assert "adjudication judge mode `conflict`" in md

    assert 'data-banner="truncation-exclusion"' in html
    assert "NOT an exhaustive full-corpus security audit" in html
    for expected_val in ("copilot-fast-triage", "31", "27", "58", "18", "4", "2", "disabled", "conflict (non-conflict off)"):
        assert expected_val in html

    # All 10 canonical funnel stages + sub-metrics + rate-card cost + scanner matrix in both formats
    for stage_key in FUNNEL_STAGE_ORDER:
        assert f"`{stage_key}`" in md
        assert f'data-funnel-stage="{stage_key}"' in html
    assert "`poc_sandbox_reproduced`: 1" in md
    assert "`remediation_patch_stops_repro`: 1" in md
    assert "poc_sandbox_reproduced" in html and "remediation_patch_stops_repro" in html
    assert "rate_card_estimate_not_billing" in md and "rate_card_estimate_not_billing" in html
    assert "$4.2875" in md and "$4.2875" in html
    assert "codeql" in md and "semgrep" in md
    assert "codeql" in html and "semgrep" in html

    # Banner & funnel appear near top of Markdown (before ## Summary)
    assert md.index("TRUNCATION & EXCLUSION CALLOUT") < md.index("## Effectiveness, cost, and loss funnel") < md.index("## Summary")

    # Clean report with no truncations/skips omits the truncation warning banner
    clean_verified = verified_document()
    clean_gate = gate_classify.gate_document(
        FINAL_PUBLICATION_GATE_SCHEMA, clean_verified, gate_classify.classify(clean_verified)
    )
    clean_rep = build_report(
        clean_gate,
        gate_handoff={"path": "data/gh.json", "sha256": sha256_hex("gh")},
        gate_document={"path": "data/gd.json", "sha256": sha256_hex("gd")},
    )
    assert "TRUNCATION & EXCLUSION CALLOUT" not in render_markdown(clean_rep, evidence_ids=8, gap_ids=16)
    assert 'data-banner="truncation-exclusion"' not in render_executive_html(clean_rep)


def test_adversarial_xss_escaping_across_titles_paths_excerpts_diffs_and_reproducers() -> None:
    report, dossiers, poc_meta, rem_meta = _rich_workbench_fixture()
    xss = '<script>alert(1)</script><img src=x onerror=alert(2)> " onclick="alert(3)" \u202e\x00'

    report["findings"][0]["title"] = f"Title {xss}"
    report["verification_backlog"][0]["title"] = f"Backlog {xss}"
    report["effectiveness_funnel"]["scanner_matrix"][0]["detail"] = f"Scanner {xss}"

    mutated_doc = dict(dossiers[0].document)
    mutated_doc["title"] = f"Title {xss}"
    mutated_doc["statement"] = f"RootCause {xss}"
    mutated_doc["sources"] = [
        {
            **mutated_doc["sources"][0],
            "path": f"src/{xss}/vuln.cpp",
            "excerpt": f'const char *p = "{xss}";\n// </script><script>alert(9)</script>',
        }
    ]
    mutated_doc["remediation_guide"] = {
        **mutated_doc["remediation_guide"],
        "proposed_diff": f"--- a/vuln.cpp\n+++ b/vuln.cpp\n@@ -1 +1 @@\n-{xss}\n+safe();",
    }
    mutated_dossier = BoundDossier(
        dossier_id=dossiers[0].dossier_id,
        kind="confirmed_finding",
        finding=dossiers[0].finding,
        document=mutated_doc,
    )
    claim_id = report["findings"][0]["claim_id"]
    poc_meta[claim_id]["slim_reproducer"]["one_line_command"] = f"clang++ {xss}"
    poc_meta[claim_id]["slim_reproducer"]["preview_excerpt"] = f"// repro {xss}"

    html = render_executive_html(report, (mutated_dossier,), poc_metadata=poc_meta, remediation_metadata=rem_meta)
    md = render_markdown(report, evidence_ids=8, gap_ids=16)

    # Zero injected <script>, <img>, event handlers, NULs, or bidi overrides survive in HTML
    assert html.count("<script>") == 1
    assert html.count("</script>") == 1
    assert "<script>alert" not in html
    assert "<img src=x" not in html
    assert 'onclick="alert' not in html
    assert "\x00" not in html and "\u202e" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;/script&gt;&lt;script&gt;alert(9)&lt;/script&gt;" in html

    # Markdown neutralises hostile tags, pipes, backticks, and headings:
    # prose/table cells escape '<script>' as '\<script\>', and code-spanned titles trap markup inside single-line `...`.
    assert "\x00" not in md and "\n```" not in md
    md_lines = md.splitlines()
    scanner_line = next(ln for ln in md_lines if "| `codeql` |" in ln)
    assert "<script>" not in scanner_line and "\\<script\\>" in scanner_line
    title_line = next(ln for ln in md_lines if ln.startswith("### 1. "))
    assert title_line.startswith("### 1. `") and title_line.endswith("`") and title_line.count("`") == 2
    assert not any(ln.startswith("# alert") or ln.startswith("# injected") for ln in md_lines)


def test_job_final_report_publication_populates_gate_bound_funnel_and_workbench(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _setup_run(
        tmp_path,
        monkeypatch,
        dossier=True,
        render_pdf=False,
        profile={"name": "copilot-fast-triage", "sha256": sha256_hex("copilot-fast-triage")},
    )
    outputs = run_units(fx, build_job(executor_factory=fake_executor([])))
    published = outputs["acceptance.publish_handoff"]

    report_bytes = (fx.root / published["artifact"]["path"]).read_bytes()
    report_json = json.loads(report_bytes.decode("utf-8"))
    _validator("final-report-v4").validate(report_json)
    assert SchemaSet(SCHEMAS).errors("final-report-v4", report_json) == []

    assert "effectiveness_funnel" in report_json
    trunc = report_json["effectiveness_funnel"]["truncation_and_exclusions"]
    assert trunc["profile"] == "copilot-fast-triage"
    assert trunc["club_enabled"] is False
    assert trunc["judge_mode"] == "conflict"
    assert trunc["has_truncations_or_skips"] is True

    md_text = (fx.root / published["markdown"]["path"]).read_text(encoding="utf-8")
    html_text = (fx.root / published["html"]["path"]).read_text(encoding="utf-8")
    assert "TRUNCATION & EXCLUSION CALLOUT" in md_text
    assert 'data-banner="truncation-exclusion"' in html_text
    assert f"script-src 'sha256-{WORKBENCH_SCRIPT_SHA256_B64}'" in html_text
    assert '<article class="finding-card" id="card-F01"' in html_text
    assert '<article class="finding-card" id="card-B01"' in html_text


def test_job_reads_gate_bound_poc_and_remediation_sidecars_and_ignores_unbound_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.jobs.bound_artifacts import artifact_ref
    from appsec_review.storage import atomic_json

    fx = _setup_run(
        tmp_path,
        monkeypatch,
        dossier=True,
        render_pdf=False,
        profile={"name": "fast-triage", "sha256": sha256_hex("fast-triage")},
    )
    confirmed_pkg = fx.gate["packages"][0]
    binding = {
        "claim_id": confirmed_pkg["claim_id"],
        "finding_package_id": confirmed_pkg["finding_package_id"],
        "sha256": confirmed_pkg["sha256"],
    }

    # Bound PoC compile.json with slim_reproducer + sandbox_execution
    compile_path = fx.root / "data/poc/compile.json"
    compile_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(
        compile_path,
        {
            "status": "compile_verified",
            "slim_reproducer": {
                "file_name": "repro_standalone.c",
                "one_line_command": "clang -fsanitize=address repro_standalone.c -o repro_standalone && ./repro_standalone",
                "preview_excerpt": "int main(void) { poc_bound_trigger(); return 0; }",
            },
            "sandbox_execution": {
                "status": "reproduced",
                "crash_reproduced": True,
                "negative_control_passed": True,
            },
        },
    )
    compile_ref = artifact_ref(fx.root, compile_path)
    dummy_ref = compile_ref

    # Unbound remediation sidecar must NEVER be read if omitted from gate["bindings"]
    unbound_repro_path = fx.root / "data/rem/unbound-repro.json"
    unbound_repro_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(unbound_repro_path, {"status": "verified", "patch_stops_repro": True, "marker": "UNBOUND_MUST_NOT_READ"})
    unbound_repro_ref = artifact_ref(fx.root, unbound_repro_path)

    # Bound remediation validation + bound sandbox-repro-validation.json
    bound_repro_path = fx.root / "data/rem/sandbox-repro-validation.json"
    atomic_json(bound_repro_path, {"status": "verified", "patch_stops_repro": True})
    bound_repro_ref = artifact_ref(fx.root, bound_repro_path)

    val_path = fx.root / "data/rem/validation.json"
    atomic_json(
        val_path,
        {
            "status": "build_checked",
            "checks": {
                "regression_compile": {"status": "passed", "artifact": bound_repro_ref},
                "runtime_regression": {"status": "not_performed_by_policy", "artifact": unbound_repro_ref},
            },
        },
    )
    val_ref = artifact_ref(fx.root, val_path)

    fx.gate["capabilities"]["poc_generation"].update(enabled=True, disposition="SUCCEEDED", item_count=1)
    fx.gate["attachments"]["poc_generation"] = [
        {
            "finding_package_id": confirmed_pkg["finding_package_id"],
            "claim_id": confirmed_pkg["claim_id"],
            "status": "compile_verified",
            "description": "Compile-only PoC outcome: compile_verified. Nothing was executed.",
            "functions": {"test_function": "poc_bound_trigger", "negative_control": "poc_bound_ctrl"},
            "files": {"source": dummy_ref, "compile": compile_ref, "readme": dummy_ref, "provenance": dummy_ref},
            "execution": "not_performed_by_policy",
            "runtime_verified": False,
            "result_id": None,
        }
    ]
    fx.gate["capabilities"]["remediation_validation"].update(enabled=True, disposition="SUCCEEDED", item_count=1)
    fx.gate["attachments"]["remediation_validation"] = [
        {
            "finding": binding,
            "status": "build_checked",
            "validation": val_ref,
            "gap_ids": [],
            "execution": "not_performed_by_policy",
            "runtime_verified": False,
            "result_id": None,
        }
    ]
    fx.gate["bindings"].extend([compile_ref, val_ref, bound_repro_ref])
    atomic_json(fx.gate_path, fx.gate)
    new_gate_ref = artifact_ref(fx.root, fx.gate_path)
    fx.accepted.handoff["outputs"]["acceptance.publish_handoff"]["artifact"] = new_gate_ref
    handoff_path = fx.root / fx.accepted.path
    atomic_json(handoff_path, fx.accepted.handoff)
    new_handoff_ref = artifact_ref(fx.root, handoff_path)
    object.__setattr__(fx.accepted, "sha256", new_handoff_ref["sha256"])
    atomic_json(fx.job_ctx.attempt_root / "claim.json",
                {"upstream_handoffs": {"job_final_publication_gate": new_handoff_ref["sha256"]}})

    # Delete unbound file to prove job_final_report_publication never attempts to open unbound refs!
    unbound_repro_path.unlink()

    outputs = run_units(fx, build_job(executor_factory=fake_executor([])))
    published = outputs["acceptance.publish_handoff"]
    report_json = json.loads((fx.root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    assert report_json["effectiveness_funnel"]["sub_metrics"]["poc_sandbox_reproduced"] == 1
    assert report_json["effectiveness_funnel"]["sub_metrics"]["remediation_patch_stops_repro"] == 1

    html_text = (fx.root / published["html"]["path"]).read_text(encoding="utf-8")
    assert "clang -fsanitize=address repro_standalone.c -o repro_standalone &amp;&amp; ./repro_standalone" in html_text
    assert "poc_bound_trigger();" in html_text
    assert "patch_stops_repro=true" in html_text
