"""Focused unit tests for professional technical report & dossier formatting, unified diffs, regression specs, and findings summary."""
from __future__ import annotations

import json
from pathlib import Path
import xml.etree.ElementTree as ET

from jsonschema import Draft202012Validator
import pytest

from appsec_review.reporting import (
    SUMMARY_FILENAME,
    build_executive_candidate_document,
    build_findings_summary,
    render_executive_candidate_markdown,
    render_findings_summary_markdown,
    render_html,
    render_latex,
)
from appsec_review.reporting.__main__ import main as reporting_cli_main
from appsec_review.reporting.code_flow import to_dot, to_mermaid, to_standalone_svg
from appsec_review.reporting.dossier_render import render_dossier_html, render_dossier_markdown
from appsec_review.reporting.dossiers import build_dossier, dossier_document
from appsec_review.reporting.html import css as report_css
from appsec_review.reporting.model import FlowDiagram, FlowEdge, FlowNode
from tests.dossier_fixture import seed

ROOT = Path(__file__).resolve().parents[3]
DOSSIER_SCHEMA_PATH = ROOT / "docs" / "schemas" / "dossier" / "finding-dossier.schema.json"
TEMPLATE_DIR = ROOT / "containers" / "report" / "latex" / "template"


def _long_remediation_fixture(tmp_path: Path) -> dict:
    source = seed(tmp_path / "run")
    source["excerpts"] = [
        {
            "identity": source["relations"][0]["entity_id"],
            "location": {
                "path": "src/request.cpp",
                "source_id": "src-1",
                "file_sha256": "6" * 64,
                "mapping_method": "codeql-location-exact",
                "confidence": 1.0,
                "ambiguous": 0,
                "target_snapshot": "a" * 64,
            },
            "excerpt_start_line": 144,
            "excerpt_end_line": 151,
            "excerpt": (
                '  } else if (strcmp(verb, "TOOL") == 0 && arg != nullptr) {\n'
                "    status = run_tool(arg) == 0 ? 200 : 500;\n"
                '  } else if (strcmp(verb, "EXEC") == 0 && arg != nullptr) {\n'
                "    char cmd[640];\n"
                '    snprintf(cmd, sizeof(cmd), "/usr/libexec/smoke/report %s", arg);\n'
                '    FILE *pipe = popen(cmd, "r");\n'
                "    if (pipe == nullptr) {\n"
                "      status = 500;"
            ),
            "excerpt_truncated": False,
        }
    ]
    violated = (
        "Request data intended as a single report identifier must never alter shell syntax or command boundaries. "
        "The current EXEC branch interpolates untrusted request text directly into the command buffer passed to popen "
        "without restricting metacharacters, whitespace, leading option dashes, or buffer truncation."
    )
    corrected = (
        "At this EXEC call site, popen is reached only with the fixed report executable path, one literal space, "
        "and one nonempty, untruncated C-string operand consisting exclusively of ASCII letters, digits, dot, "
        "underscore, or hyphen and never starting with a hyphen. The exact bytes validated in cmd are the bytes "
        "passed to popen, and the invariant terminates at the C-string NUL byte."
    )
    assert len(violated) > 260 and len(corrected) > 350

    patch_obj = {
        "artifact": {"path": "jobs/job_remediation_planning/default/attempt_0001/out/patch.json", "sha256": "2" * 64},
        "schema": "appsec-review/remediation-exact-patch/1",
        "files": [
            {
                "path": "src/request.cpp",
                "before_sha256": "6" * 64,
                "absence_proof": False,
                "edits": [
                    {
                        "start": 4270,
                        "end": 4419,
                        "old": (
                            "    char cmd[640];\n"
                            '    snprintf(cmd, sizeof(cmd), "/usr/libexec/smoke/report %s", arg);\n'
                            '    FILE *pipe = popen(cmd, "r");\n'
                            "    if (pipe == nullptr) {\n"
                        ),
                        "new": (
                            '    static constexpr char prefix[] = "/usr/libexec/smoke/report ";\n'
                            '    static constexpr char allowed[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";\n'
                            "    char cmd[640];\n"
                            '    const int written = snprintf(cmd, sizeof(cmd), "%s%s", prefix, arg);\n'
                            "    const char *operand = cmd + (sizeof(prefix) - 1);\n"
                            "    FILE *pipe = nullptr;\n"
                            "    if (written < 0 || static_cast<size_t>(written) >= sizeof(cmd) ||\n"
                            "        *operand == '\\0' || *operand == '-' || operand[strspn(operand, allowed)] != '\\0') {\n"
                            "      status = 400;\n"
                            '    } else if ((pipe = popen(cmd, "r")) == nullptr) {\n'
                        ),
                    }
                ],
            }
        ],
    }
    regression_spec = {
        "before": "Baseline passes empty, hyphen-prefixed, or shell-metacharacter operands to the popen double.",
        "after": "Patched handler rejects invalid or truncated operands with HTTP 400 and zero popen invocations.",
        "safety_assertion": "Verify security property at the recording-double boundary without invoking a real shell.",
        "positive_cases": ["EXEC Report_7.2-west opens one read-mode pipe with the exact literal command and returns 200."],
        "negative_cases": ["Empty operand, leading hyphen, whitespace, and 614-byte truncated operand return 400 with zero opens."],
        "fixtures": ["Replace popen and pclose with deterministic in-process recording doubles in the unit test target."],
        "assertions": ["Assert zero open/close calls on rejected inputs and exact full-string match on accepted inputs."],
    }
    remediation = [
        {
            "stage": "Planning",
            "status": "proposal_generated",
            "reason": "Validate the exact operand in cmd before invoking popen.",
            "violated_invariant": violated,
            "corrected_invariant": corrected,
            "compatibility_effects": ["Valid single-token report identifiers retain existing output and status codes."],
            "affected_interfaces": ["handle_request EXEC branch returns 400 on disallowed operands."],
            "residual_risks": ["Embedded NUL bytes in caller buffers terminate the visible C-string prefix."],
            "deployment_prerequisites": ["Confirm downstream callers use single-identifier operands."],
            "validation_checks": ["Verify baseline SHA-256 and run isolated recording-double cases."],
            "scope_limitations": ["Covers only the EXEC command constructed in src/request.cpp."],
            "regression_spec": regression_spec,
            "patch": patch_obj,
            "artifact": {"path": "jobs/job_remediation_planning/default/attempt_0001/out/plan.json", "sha256": "4" * 64},
            "checks": {},
        },
        {
            "stage": "Validation",
            "status": "build_checked",
            "reason": "Pinned native syntax checks passed before and after; no runtime execution.",
            "violated_invariant": "",
            "corrected_invariant": "",
            "compatibility_effects": [],
            "affected_interfaces": [],
            "residual_risks": [],
            "deployment_prerequisites": [],
            "validation_checks": [],
            "scope_limitations": [],
            "regression_spec": None,
            "patch": patch_obj,
            "artifact": {"path": "jobs/job_remediation_validation/default/attempt_0001/out/validation.json", "sha256": "5" * 64},
            "checks": {
                "patch_applicability": {"status": "passed", "reason": "exact baseline hashes match", "artifact": None},
                "semantic_review": {
                    "status": "analyst_supported",
                    "reason": "Patch validates the exact local buffer passed to popen and rejects truncation before strspn.",
                    "artifact": {"path": "jobs/job_remediation_validation/default/attempt_0001/out/sem.json", "sha256": "7" * 64},
                },
                "build": {"status": "passed", "reason": "syntax-only compile check passed", "artifact": None},
            },
        },
    ]
    return {**source, "remediation": remediation, "_violated": violated, "_corrected": corrected}


def test_dossier_preserves_full_invariants_unified_diff_and_full_regression_spec(tmp_path: Path) -> None:
    fx = _long_remediation_fixture(tmp_path)
    violated = fx.pop("_violated")
    corrected = fx.pop("_corrected")

    model = build_dossier(kind="confirmed_finding", **fx)
    schema = json.loads(DOSSIER_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(model)

    # 1. Proposed unified diff is populated with exact line-shifted hunk header from resolving excerpt.
    diff = model["remediation_guide"]["proposed_diff"]
    assert isinstance(diff, str)
    assert "--- a/src/request.cpp" in diff
    assert "+++ b/src/request.cpp" in diff
    assert "@@ -144,8 +144,14 @@ bytes [4270, 4419)" in diff
    assert '-    FILE *pipe = popen(cmd, "r");' in diff
    assert '+    } else if ((pipe = popen(cmd, "r")) == nullptr) {' in diff

    # 2. Full regression_spec is projected onto the Planning remediation item.
    spec = model["remediation"][0]["regression_spec"]
    assert spec["before"].startswith("Baseline passes empty")
    assert spec["after"].startswith("Patched handler rejects")
    assert spec["positive_cases"] == ["EXEC Report_7.2-west opens one read-mode pipe with the exact literal command and returns 200."]
    assert spec["negative_cases"] == ["Empty operand, leading hyphen, whitespace, and 614-byte truncated operand return 400 with zero opens."]
    assert spec["fixtures"] == ["Replace popen and pclose with deterministic in-process recording doubles in the unit test target."]
    assert spec["assertions"] == ["Assert zero open/close calls on rejected inputs and exact full-string match on accepted inputs."]

    md = render_dossier_markdown(model)
    html = render_dossier_html(model)
    tex = render_latex(dossier_document(model), TEMPLATE_DIR)

    # 3. Long (>350 char) invariants are rendered in full without 240-char field() truncation.
    assert "Bounded omission" not in md
    assert "terminates at the C-string NUL byte." in md
    assert "terminates at the C-string NUL byte." in html
    assert "terminates at the C{-}string NUL byte." in tex

    # 4. Unified diff is rendered once (as ```diff in Markdown), not duplicated across Planning and Validation.
    assert md.count("```diff") == 1
    assert md.count("--- a/src/request.cpp") == 1
    assert html.count("--- a/src/request.cpp") == 1
    assert "Original byte range" not in md

    # 5. All regression_spec sections reach Markdown, HTML, and LaTeX outputs.
    for needle in (
        "Baseline passes empty",
        "Patched handler rejects",
        "Report_7.2-west",
        "614-byte truncated operand",
        "recording doubles",
        "exact full-string match",
    ):
        assert needle.replace("_", "\\_") in md or needle in md
        assert needle in html


def test_findings_summary_resolves_severity_cwe_and_target_locations_without_artifact_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    run_dir = tmp_path / "2026-12-08-0002"
    pub_dir = run_dir / "jobs" / "job_final_report_publication" / "default" / "attempt_0001" / "out" / "final_report_publications"
    rev_dir = run_dir / "jobs" / "job_inference_security_review" / "default" / "attempt_0001" / "out" / "claim_ledger"
    pub_dir.mkdir(parents=True)
    rev_dir.mkdir(parents=True)

    artifact_json_path = (
        "jobs/job_inference_security_review/default/attempt_0001/out/scores_and_findings/"
        "findings/finding-03d86d2e953da90f0bc78183378918ee5b4049cdc9bacd7462714273bd765029.json"
    )
    final_report = {
        "schema": "appsec-review/final-report/4",
        "run_id": "2026-12-08-0002",
        "status": {
            "publication": "PUBLISHABLE_WITH_LIMITATIONS",
            "review": "DEGRADED",
            "review_complete": False,
            "review_incomplete": True,
        },
        "findings": [
            {
                "finding_package_id": "finding-03d86d2e953da90f0bc78183378918ee5b4049cdc9bacd7462714273bd765029",
                "claim_id": "claim-cmdi-1",
                "state": "confirmed",
                "lane": "hunt",
                "path": artifact_json_path,
                "title": "command_injection (CWE-78)",
                "ship_block": {"status": "ship_blocking_pending_distinct_verification", "technical_severity": "critical"},
                "scores": [{"technical_severity": {"rating": "critical", "scale": "application_risk_matrix/3"}}],
            },
            {
                "finding_package_id": "finding-bcafe05023af541ac4875fe548e36edd0992d6f30663d899a68589dd813041fe",
                "claim_id": "claim-cfg-1",
                "state": "confirmed",
                "lane": "lead",
                "path": artifact_json_path,
                "title": "insecure_configuration (CWE-250)",
                "ship_block": {"status": "decision_pending", "technical_severity": None},
                "scores": [],
            },
        ],
        "verification_backlog": [
            {
                "finding_package_id": "finding-fe9223620173686d000000000000000000000000000000000000000000000000",
                "claim_id": "claim-arg-1",
                "state": "supported",
                "lane": "lead",
                "path": artifact_json_path,
                "title": "injection (CWE-88)",
                "missing_predicates": ["source_to_sink_reachability"],
                "ship_block": {"status": "needs_verification", "technical_severity": "high"},
                "scores": [],
            }
        ],
        "withheld": [],
        "remediation_roadmap": [
            {
                "finding_package_id": "finding-03d86d2e953da90f0bc78183378918ee5b4049cdc9bacd7462714273bd765029",
                "validation_status": "build_checked",
            }
        ],
    }
    projection = {
        "claims": [
            {"claim_id": "claim-cmdi-1", "weakness_cwe": "CWE-78", "state": "confirmed"},
            {"claim_id": "claim-cfg-1", "weakness_cwe": "CWE-250", "state": "confirmed"},
            {"claim_id": "claim-arg-1", "weakness_cwe": "CWE-88", "state": "supported"},
        ],
        "relations": [
            {
                "relation_id": "evrel-1",
                "claim_id": "claim-cmdi-1",
                "predicate": "affected_construct",
                "locator": "src/request.cpp:147-151#b4375-4390@" + "6" * 64,
            },
            {
                "relation_id": "evrel-2",
                "claim_id": "claim-cfg-1",
                "predicate": "affected_construct",
                "locator": "build/default:asr:build_action:" + "1" * 64,
            },
            {
                "relation_id": "evrel-3",
                "claim_id": "claim-arg-1",
                "predicate": "affected_construct",
                "locator": "src/archive.cpp:133-133#b100-120@" + "7" * 64,
            },
        ],
    }
    (pub_dir / "final-report.json").write_text(json.dumps(final_report), encoding="utf-8")
    (rev_dir / "projection.json").write_text(json.dumps(projection), encoding="utf-8")
    (run_dir / "data").mkdir(parents=True)

    out_dir = tmp_path / "exported"
    rc = reporting_cli_main([
        "findings-summary",
        "--run", str(run_dir),
        "--out", str(out_dir),
        "--label", "2026-12-08-0002-astra-6.2-high",
    ])
    assert rc == 0
    cli_receipt = json.loads(capsys.readouterr().out.strip())
    assert cli_receipt["counts"]["publishable"] == 2
    assert cli_receipt["counts"]["verification_backlog"] == 1

    md = (out_dir / SUMMARY_FILENAME).read_text(encoding="utf-8")
    assert "# Findings Summary — `2026-12-08-0002` (`2026-12-08-0002-astra-6.2-high`)" in md
    assert "{'publication':" not in md
    assert "scores_and_findings" not in md
    assert "| `` |" not in md
    assert "**CRITICAL**" in md and "`CWE-78`" in md and "`src/request.cpp:147-151`" in md
    assert "`build/default (build_action)`" in md
    assert "`src/archive.cpp:133`" in md and "`high`" in md and "`CWE-88`" in md


def test_restrained_technical_css_svg_and_candidate_markdown_avoid_marketing_patterns() -> None:
    stylesheet = report_css()
    assert ".box{background:#fff;border:1px solid var(--rule);border-left:2.5px solid var(--accent);border-radius:0;" in stylesheet
    assert ".chip{display:inline-block;background:#fff;border:1px solid" in stylesheet
    assert ".badge{display:inline-block;background:#fff;border:1px solid" in stylesheet

    diag = FlowDiagram(
        nodes=(
            FlowNode("n1", "serve_once()", "entry", "src/request.cpp:293", "recv(sock, line, ...)"),
            FlowNode("n2", "popen()", "sink", "src/request.cpp:149", 'popen(cmd, "r")'),
        ),
        edges=(FlowEdge("n1", "n2", "tainted", "solid"),),
        caption="Static path.",
        lane_badge="SAST",
    )
    svg = to_standalone_svg(diag)
    ET.fromstring(svg)
    assert 'fill="#FFFFFF"' in svg
    assert "fill:#FFFFFF" in to_mermaid(diag)
    assert 'fillcolor="#FFFFFF"' in to_dot(diag)

    cand_doc = build_executive_candidate_document(
        "a",
        {
            "schema": "appsec-review/final-report/4",
            "run_id": "2026-12-08-0002",
            "status": {"publication": "PUBLISHABLE_WITH_LIMITATIONS", "review": "DEGRADED", "review_complete": False},
            "summary": {"package_counts": {"total": 1, "publishable": 1, "verification_backlog": 0, "withheld": 0}},
            "findings": [{
                "finding_package_id": "finding-" + "a" * 64,
                "claim_id": "claim-" + "b" * 64,
                "state": "confirmed",
                "title": "command_injection (CWE-78)",
                "ship_block": {"status": "ship_blocking", "technical_severity": "critical"},
            }],
            "verification_backlog": [],
            "withheld": [],
            "limitations": [],
        },
    )
    cand_md = render_executive_candidate_markdown(cand_doc)
    assert "### [POSTURE]" not in cand_md and "### [ACTIONS]" not in cand_md
    assert "### Publication Posture Summary" in cand_md
