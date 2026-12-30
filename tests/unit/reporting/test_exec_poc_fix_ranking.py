"""Focused unit regressions for Wave-2 Chunk 5: verified PoC/Fix tiers, actionability tie-breaking, and SAST-blind Club summaries."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re
from typing import Any

import pytest

from appsec_review.reporting import (
    CANDIDATE_IDS,
    build_executive_candidate_document,
    build_findings_summary,
    render_executive_candidate_html,
    render_executive_candidate_latex,
    render_executive_candidate_markdown,
    render_executive_candidates,
    render_findings_summary_markdown,
    render_latex,
)
from appsec_review.reporting.executive_candidates import (
    _POC_DRAFT_STATES,
    _POC_LABELS,
    _POC_VERIFIED_STATES,
    assert_candidate_output_clean,
)
from appsec_review.reporting.executive_report import (
    executive_document,
    render_executive_html,
)
from appsec_review.reporting.model import BarChart, Box, Heading, Stats, Table
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import IntegrityError

ROOT = Path(__file__).resolve().parents[3]
TEMPLATE_DIR = ROOT / "containers" / "report" / "latex" / "template"


def _pkg_id(tag: str, prefix_hex: str) -> str:
    digest = (prefix_hex + sha256_hex(tag))[:64]
    return f"finding-{digest}"


def _claim_id(tag: str, prefix_hex: str) -> str:
    digest = (prefix_hex + sha256_hex(f"claim-{tag}"))[:64]
    return f"claim-{digest}"


def _base_report(
    findings: list[dict[str, Any]],
    *,
    poc_items: list[dict[str, Any]] | None = None,
    val_items: list[dict[str, Any]] | None = None,
    plan_items: list[dict[str, Any]] | None = None,
    chains: list[dict[str, Any]] | None = None,
    club_verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    poc_list = poc_items or []
    val_list = val_items or []
    plan_list = plan_items or []
    chain_list = chains or []
    report: dict[str, Any] = {
        "schema": "appsec-review/final-report/4",
        "run_id": "run-exec-poc-fix-ranking-001",
        "status": {
            "review": "COMPLETE",
            "publication": "PUBLISHABLE",
            "review_complete": True,
            "review_incomplete": False,
        },
        "provenance": {
            "ledger_head_sha256": sha256_hex("ledger-head"),
            "accepted_manifest_sha256": sha256_hex("manifest"),
            "configuration_sha256": sha256_hex("config"),
            "ship_block_policy_sha256": sha256_hex("policy"),
        },
        "summary": {
            "accounting": {
                "claims_total": len(findings),
                "claims_by_state": {"confirmed": len(findings)},
            },
            "package_counts": {
                "total": len(findings),
                "publishable": len(findings),
                "verification_backlog": 0,
                "withheld": 0,
            },
            "coverage": {"statement": "Reviewed all in-scope units."},
        },
        "findings": findings,
        "verification_backlog": [],
        "withheld": [],
        "attack_chains": {
            "status": "available" if chain_list else "none_available",
            "reason": "Evaluated candidate chains.",
            "items": chain_list,
        },
        "poc_outcomes": {
            "status": "available" if poc_list else "none_available",
            "reason": "Compile-only and static AST PoC checks; never executed.",
            "items": poc_list,
        },
        "remediation_planning": {
            "status": "available" if plan_list else "none_available",
            "reason": "Remediation proposals recorded.",
            "items": plan_list,
        },
        "remediation_validation": {
            "status": "available" if val_list else "none_available",
            "reason": "Static and build remediation validation; never executed.",
            "items": val_list,
        },
        "dossiers": {"status": "none_available", "reason": "Not loaded.", "items": []},
        "limitations": [],
        "gap_ids": [],
        "named_coverage_gaps": [],
    }
    if club_verification is not None:
        report["independent_club_verification"] = club_verification
    return report


def _finding(
    pkg_id: str,
    claim_id: str,
    *,
    title: str,
    severity: str = "high",
    ship_block_status: str = "ship_blocking",
    cwe: str = "CWE-78",
    location: str = "src/service/handler.py:42",
    lane: str = "hunt",
) -> dict[str, Any]:
    path_part, _, line_part = location.partition(":")
    line_no = int(line_part) if line_part.isdigit() else 1
    return {
        "finding_package_id": pkg_id,
        "claim_id": claim_id,
        "sha256": sha256_hex(pkg_id),
        "state": "confirmed",
        "label": "confirmed",
        "lane": lane,
        "title": title,
        "weakness_cwe": cwe,
        "primary_location": {"path": path_part, "start_line": line_no, "end_line": line_no},
        "ship_block": {
            "policy": "ship-block-policy/1",
            "status": ship_block_status,
            "technical_severity": severity,
            "reasons": [],
            "missing_factors": [],
            "technical_severity_floor": None,
            "technical_severity_ceiling": None,
        },
        "independence": {
            "independent": True,
            "provider_distinct": True,
            "verifier_model_distinct": True,
        },
        "judge_verdict": None,
        "direct_evidence": [f"ev-{sha256_hex(pkg_id + '-e1')}"],
        "analyst_assessed_evidence": [],
        "missing_predicates": [],
        "attack_chains": [],
        "poc": None,
        "scores": [],
    }


def test_poc_verified_tiers_distinguish_compile_vs_ast_and_exclude_unverified_drafts() -> None:
    assert "compile_verified" in _POC_VERIFIED_STATES
    assert "compile_only_verified" in _POC_VERIFIED_STATES
    assert "static_ast_verified" in _POC_VERIFIED_STATES
    assert "artifact_generated" not in _POC_VERIFIED_STATES
    assert "generated" not in _POC_VERIFIED_STATES
    assert _POC_DRAFT_STATES == frozenset({"artifact_generated", "generated"})
    assert _POC_LABELS["compile_verified"] == "Compile-Verified"
    assert _POC_LABELS["static_ast_verified"] == "AST-Verified"
    assert _POC_LABELS["artifact_generated"] == "Draft (Unverified)"
    assert _POC_LABELS["generated"] == "Draft (Unverified)"

    f_cpp = _finding(_pkg_id("cpp", "1000"), _claim_id("cpp", "1000"), title="Native heap overflow (CWE-787)", cwe="CWE-787", location="src/parser.cpp:88")
    f_py = _finding(_pkg_id("py", "2000"), _claim_id("py", "2000"), title="Python command injection (CWE-78)", cwe="CWE-78", location="app/runner.py:31")
    f_draft1 = _finding(_pkg_id("d1", "3000"), _claim_id("d1", "3000"), title="Unverified draft harness A (CWE-22)", cwe="CWE-22", location="app/files.py:19")
    f_draft2 = _finding(_pkg_id("d2", "4000"), _claim_id("d2", "4000"), title="Unverified draft harness B (CWE-89)", cwe="CWE-89", location="app/db.py:55")

    report = _base_report(
        [f_cpp, f_py, f_draft1, f_draft2],
        poc_items=[
            {"finding_package_id": f_cpp["finding_package_id"], "claim_id": f_cpp["claim_id"], "status": "compile_verified"},
            {"finding_package_id": f_py["finding_package_id"], "claim_id": f_py["claim_id"], "status": "static_ast_verified"},
            {"finding_package_id": f_draft1["finding_package_id"], "claim_id": f_draft1["claim_id"], "status": "artifact_generated"},
            {"finding_package_id": f_draft2["finding_package_id"], "claim_id": f_draft2["claim_id"], "status": "generated"},
        ],
        val_items=[
            {"finding": {"finding_package_id": f_cpp["finding_package_id"], "claim_id": f_cpp["claim_id"]}, "status": "build_checked"},
            {"finding": {"finding_package_id": f_py["finding_package_id"], "claim_id": f_py["claim_id"]}, "status": "static_checked"},
        ],
    )

    rendered = render_executive_candidates(report)
    for cid in ("a", "b"):
        stats_block = next(b for b in rendered[cid].document.blocks if isinstance(b, Stats))
        poc_stat = next(s for s in stats_block.items if "PoC" in s.label)
        assert poc_stat.value == "2", f"Candidate {cid} must count only verified PoCs, got {poc_stat.value}"

    funnel_c = next(b for b in rendered["c"].document.blocks if isinstance(b, BarChart) and b.title == "Review Qualification Funnel")
    poc_bar = next(bar for bar in funnel_c.bars if "PoC" in bar.label)
    assert poc_bar.value == 2.0

    for cid in CANDIDATE_IDS:
        md = rendered[cid].markdown
        assert "Compile-Verified" in md
        assert "AST-Verified" in md
        assert "Draft (Unverified)" in md
        assert "Build-Checked" in md
        assert "Static-Checked" in md

    exec_html = render_executive_html(report)
    assert "Compile-Verified" in exec_html
    assert "AST-Verified" in exec_html
    assert "Draft (Unverified)" in exec_html
    assert "Build-Checked" in exec_html
    assert "Static-Checked" in exec_html

    fs = build_findings_summary(run_id=report["run_id"], final_report=report)
    assert fs["counts"]["poc_verified"] == 2
    assert fs["counts"]["poc_by_tier"] == {
        "compile_verified": 1,
        "static_ast_verified": 1,
        "draft_unverified": 2,
    }
    assert fs["counts"]["fix_by_tier"]["build_checked"] == 1
    assert fs["counts"]["fix_by_tier"]["static_checked"] == 1
    fs_md = render_findings_summary_markdown(fs)
    assert "Compile-Verified (`compile_verified`)" in fs_md
    assert "AST-Verified (`static_ast_verified`)" in fs_md
    assert "Draft (Unverified) (`artifact_generated`)" in fs_md
    assert "Draft (Unverified) (`generated`)" in fs_md
    assert "Build-Checked (`build_checked`)" in fs_md
    assert "Static-Checked (`static_checked`)" in fs_md
    assert "| `` |" not in fs_md


def test_priority_tie_breaking_ranks_verified_poc_and_validated_fix_ahead_across_all_reports() -> None:
    """Within identical (severity, ship_block_status), actionability & verification strength outrank lexical IDs."""
    # Deliberately assign earliest lexical package IDs ("0001...", "0002...", ...) to the weakest findings
    # so naive ID sorting would place unverified/unfixed findings at the top of the High tier.
    f_crit_unverified = _finding(
        _pkg_id("crit-unver", "eeee"), _claim_id("crit-unver", "eeee"),
        title="Critical Unverified Deserialization (CWE-502)", severity="critical", ship_block_status="ship_blocking",
    )
    f_high_unfixed = _finding(
        _pkg_id("high-unfixed", "0001"), _claim_id("high-unfixed", "0001"),
        title="High Unverified Unfixed Issue (CWE-78)", severity="high", ship_block_status="ship_blocking",
    )
    f_high_draft_proposed = _finding(
        _pkg_id("high-draft-prop", "0002"), _claim_id("high-draft-prop", "0002"),
        title="High Draft PoC Proposed Patch (CWE-78)", severity="high", ship_block_status="ship_blocking",
    )
    f_high_syntax_only = _finding(
        _pkg_id("high-syntax", "0003"), _claim_id("high-syntax", "0003"),
        title="High No-PoC Syntax-Checked Patch (CWE-78)", severity="high", ship_block_status="ship_blocking",
    )
    f_high_ast_static = _finding(
        _pkg_id("high-ast-static", "9998"), _claim_id("high-ast-static", "9998"),
        title="High AST-Verified PoC + Static-Checked Fix (CWE-78)", severity="high", ship_block_status="ship_blocking",
    )
    f_high_compile_build = _finding(
        _pkg_id("high-comp-build", "9999"), _claim_id("high-comp-build", "9999"),
        title="High Compile-Verified PoC + Build-Checked Fix (CWE-787)", severity="high", ship_block_status="ship_blocking",
        cwe="CWE-787",
    )
    f_high_chain_elevated = _finding(
        _pkg_id("high-chain", "ffff"), _claim_id("high-chain", "ffff"),
        title="High Chain-Elevated Defect (CWE-287)", severity="high", ship_block_status="ship_blocking",
        cwe="CWE-287",
    )
    f_high_pending_verif = _finding(
        _pkg_id("high-pend-ver", "0000"), _claim_id("high-pend-ver", "0000"),
        title="High Pending Distinct Verification With Verified PoC (CWE-78)",
        severity="high",
        ship_block_status="ship_blocking_pending_distinct_verification",
    )

    # Shuffle input order to ensure no accidental reliance on input list order.
    findings_input = [
        f_high_unfixed,
        f_high_pending_verif,
        f_high_draft_proposed,
        f_high_syntax_only,
        f_high_ast_static,
        f_high_compile_build,
        f_crit_unverified,
        f_high_chain_elevated,
    ]

    report = _base_report(
        findings_input,
        poc_items=[
            {"finding_package_id": f_high_draft_proposed["finding_package_id"], "claim_id": f_high_draft_proposed["claim_id"], "status": "artifact_generated"},
            {"finding_package_id": f_high_ast_static["finding_package_id"], "claim_id": f_high_ast_static["claim_id"], "status": "static_ast_verified"},
            {"finding_package_id": f_high_compile_build["finding_package_id"], "claim_id": f_high_compile_build["claim_id"], "status": "compile_verified"},
            {"finding_package_id": f_high_pending_verif["finding_package_id"], "claim_id": f_high_pending_verif["claim_id"], "status": "compile_verified"},
        ],
        val_items=[
            {"finding": {"finding_package_id": f_high_unfixed["finding_package_id"], "claim_id": f_high_unfixed["claim_id"]}, "status": "rejected"},
            {"finding": {"finding_package_id": f_high_syntax_only["finding_package_id"], "claim_id": f_high_syntax_only["claim_id"]}, "status": "in_memory_patch_and_syntax_verified"},
            {"finding": {"finding_package_id": f_high_ast_static["finding_package_id"], "claim_id": f_high_ast_static["claim_id"]}, "status": "static_checked"},
            {"finding": {"finding_package_id": f_high_compile_build["finding_package_id"], "claim_id": f_high_compile_build["claim_id"]}, "status": "build_checked"},
            {"finding": {"finding_package_id": f_high_pending_verif["finding_package_id"], "claim_id": f_high_pending_verif["claim_id"]}, "status": "build_checked"},
        ],
        plan_items=[
            {"finding": {"finding_package_id": f_high_draft_proposed["finding_package_id"], "claim_id": f_high_draft_proposed["claim_id"]}, "status": "proposal_generated"},
        ],
        chains=[
            {
                "chain_id": f"chain-{sha256_hex('chain-1')}",
                "status": "confirmed",
                "component_claim_ids": [f_high_chain_elevated["claim_id"]],
            }
        ],
    )
    snapshot_before = deepcopy(report)

    expected_titles = [
        # 1. Primary: Critical ship_blocking always precedes High
        f_crit_unverified["title"],
        # 2. High + ship_blocking + chain_elevated
        f_high_chain_elevated["title"],
        # 3. High + ship_blocking + Verified PoC + build_checked Fix
        f_high_compile_build["title"],
        # 4. High + ship_blocking + Verified PoC + static_checked Fix
        f_high_ast_static["title"],
        # 5. High + ship_blocking + Unverified/No PoC + in_memory_patch_and_syntax_verified Fix
        f_high_syntax_only["title"],
        # 6. High + ship_blocking + Unverified Draft PoC + proposal_generated Fix
        f_high_draft_proposed["title"],
        # 7. High + ship_blocking + Unverified/No PoC + unfixed/rejected
        f_high_unfixed["title"],
        # 8. Primary ship_block_status: ship_blocking_pending_distinct_verification comes after ship_blocking
        f_high_pending_verif["title"],
    ]

    # 1. Executive Candidates A, B, C
    rendered = render_executive_candidates(report)
    for cid in CANDIDATE_IDS:
        md = rendered[cid].markdown
        positions = [md.index(title[:38]) for title in expected_titles if title[:38] in md]
        if cid in ("a", "c"):
            assert len(positions) == len(expected_titles)
            assert positions == sorted(positions), f"Candidate {cid} violated expected priority ordering"
    # Candidate B matrix rows carry short_id in order:
    expected_short_ids = [f"finding-{f['finding_package_id'].split('-', 1)[1][:8]}" for f in (
        f_crit_unverified,
        f_high_chain_elevated,
        f_high_compile_build,
        f_high_ast_static,
        f_high_syntax_only,
        f_high_draft_proposed,
        f_high_unfixed,
        f_high_pending_verif,
    )]
    pos_b = [rendered["b"].markdown.index(sid) for sid in expected_short_ids]
    assert pos_b == sorted(pos_b), "Candidate B matrix violated expected priority ordering"

    # 2. Executive Report (executive_report.py): both Summary table and Technical findings headings
    exec_doc = executive_document(report)
    finding_headings = [
        b.text for b in exec_doc.blocks if isinstance(b, Heading) and b.level == 2 and b.text.startswith("F")
    ]
    assert finding_headings == [
        f"F{idx:02} \u2014 {title}" for idx, title in enumerate(expected_titles, start=1)
    ]
    summary_box = next(b for b in exec_doc.blocks if isinstance(b, Box) and b.title == "Review scope")
    summary_table = next(it for it in summary_box.items if isinstance(it, Table))
    assert [row[1].text for row in summary_table.rows] == expected_titles
    assert report == snapshot_before, "executive_document must never mutate the input report"

    # 3. Findings Summary (findings_summary.py): both dict projection and rendered Markdown
    fs = build_findings_summary(run_id=report["run_id"], final_report=report)
    assert [r["title"] for r in fs["confirmed"]] == expected_titles
    fs_md = render_findings_summary_markdown(fs)
    pos_fs = [fs_md.index(title) for title in expected_titles]
    assert pos_fs == sorted(pos_fs)
    assert report == snapshot_before


def test_independent_club_verification_renders_cleanly_when_present_and_omits_when_absent() -> None:
    f1 = _finding(
        _pkg_id("club-1", "aaaa"), _claim_id("club-1", "aaaa"),
        title="SSRF in webhook dispatcher (CWE-918)", severity="high", cwe="CWE-918", location="src/webhook.py:77",
    )
    club_payload = {
        "schema": "appsec-review/independent-club-verification/1",
        "run_id": "run-exec-poc-fix-ranking-001",
        "accepted_manifest_sha256": sha256_hex("raw-manifest-secret-digest"),
        "ledger_head_sha256": sha256_hex("raw-ledger-secret-digest"),
        "read_view_sha256": sha256_hex("raw-read-view-digest"),
        "sast_blind": True,
        "propositions": [
            {
                "proposition_id": f"prop-{sha256_hex('p1')}",
                "claim_id": f"claim-{sha256_hex('c1')}",
                "state": "confirmed",
                "overlapping_lanes": [],
                "policy_sha256": sha256_hex("policy-1"),
            },
            {
                "proposition_id": f"prop-{sha256_hex('p2')}",
                "claim_id": f"claim-{sha256_hex('c2')}",
                "state": "confirmed",
                "overlapping_lanes": ["hunt"],
                "policy_sha256": sha256_hex("policy-2"),
            },
            {
                "proposition_id": f"prop-{sha256_hex('p3')}",
                "claim_id": f"claim-{sha256_hex('c3')}",
                "state": "supported",
                "overlapping_lanes": [],
                "policy_sha256": sha256_hex("policy-3"),
            },
            {
                "proposition_id": f"prop-{sha256_hex('p4')}",
                "claim_id": f"claim-{sha256_hex('c4')}",
                "state": "contradicted",
                "overlapping_lanes": [],
                "policy_sha256": sha256_hex("policy-4"),
            },
            {
                "proposition_id": f"prop-{sha256_hex('p5')}",
                "claim_id": f"claim-{sha256_hex('c5')}",
                "state": "insufficient_evidence",
                "overlapping_lanes": ["lead"],
                "policy_sha256": sha256_hex("policy-5"),
            },
        ],
        "gaps": ["club_bridge_note: <redacted:18 chars> bounded timeout"],
    }

    report_with_club = _base_report(
        [f1],
        poc_items=[{"finding_package_id": f1["finding_package_id"], "claim_id": f1["claim_id"], "status": "static_ast_verified"}],
        val_items=[{"finding": {"finding_package_id": f1["finding_package_id"], "claim_id": f1["claim_id"]}, "status": "static_checked"}],
        club_verification=club_payload,
    )

    # Candidate C surfaces SAST-blind Independent Club counts including novel (overlapping_lanes == []) vs overlapping:
    doc_c = build_executive_candidate_document("c", report_with_club)
    md_c = render_executive_candidate_markdown(doc_c)
    html_c = render_executive_candidate_html(doc_c)
    tex_c = render_executive_candidate_latex(doc_c, template_dir=TEMPLATE_DIR)
    for fmt_name, out_txt in (("md", md_c), ("html", html_c), ("tex", tex_c)):
        assert_candidate_output_clean(out_txt, label=f"candidate-c-{fmt_name}")
        assert not re.search(r"[0-9a-fA-F]{64}", out_txt.replace(r"\allowbreak{}", ""))
        assert "<redacted:" not in out_txt.lower()
        assert "SAST" in out_txt and "Independent" in out_txt
        assert "2 novel" in out_txt

    assert "5 proposition(s)" in md_c
    assert "2 confirmed / 1 supported / 1 contradicted" in md_c
    assert "2 novel (no lane overlap) / 1 overlapping" in md_c

    # Executive Report (executive_report.py) surfaces SAST-blind Independent Club in HTML & LaTeX:
    exec_html = render_executive_html(report_with_club)
    exec_tex = render_latex(executive_document(report_with_club), TEMPLATE_DIR)
    assert "Independent Review Club verification (SAST-blind)" in exec_html
    assert "5 proposition(s) evaluated" in exec_html
    assert "2 novel with no primary-lane overlap; 1 overlapping with primary lanes" in exec_html
    assert "Independent Review Club verification (SAST{-}blind)" in exec_tex

    # Findings Summary surfaces SAST-blind Independent Club row:
    fs_with = build_findings_summary(run_id=report_with_club["run_id"], final_report=report_with_club)
    assert fs_with["independent_club_verification"] == {
        "sast_blind": True,
        "evaluated": 5,
        "confirmed": 2,
        "supported": 1,
        "contradicted": 1,
        "insufficient_evidence": 1,
        "novel": 2,
        "overlapping": 1,
        "not_vetted": 0,
    }
    fs_md_with = render_findings_summary_markdown(fs_with)
    assert "**SAST-Blind Independent Club**" in fs_md_with
    assert "Novel `2` vs Overlapping `1`" in fs_md_with

    # Propositions that no verifier saw are counted apart, never as verified or rejected ones:
    for payload, evaluated in (
        ({**club_payload, "counts": {"propositions_total": 7, "not_vetted": 2}}, 5),
        ({**club_payload, "propositions": [], "counts": {"propositions_total": 2, "not_vetted": 2}}, 0),
    ):
        report = _base_report([f1], club_verification=payload)
        markdown = render_executive_candidate_markdown(build_executive_candidate_document("c", report))
        html = render_executive_html(report)
        assert f"{evaluated} proposition(s)" in markdown and "2 more not vetted" in markdown
        assert f"{evaluated} proposition(s) evaluated" in html and "2 more not vetted" in html
        summary = build_findings_summary(run_id=report["run_id"], final_report=report)
        club = summary["independent_club_verification"]
        assert (club["evaluated"], club["not_vetted"]) == (evaluated, 2)
        assert "Not vetted `2`" in render_findings_summary_markdown(summary)

    # Several statements about one place are never shown as that many places:
    for evaluated, confirmed, shown in ((3, 1, True), (5, 2, False)):
        report = _base_report([f1], club_verification={
            **club_payload, "counts": {"places_evaluated": evaluated, "places_confirmed": confirmed}})
        sentence = f"The 5 propositions are statements about {evaluated} places, the 2 confirmed ones about {confirmed}."
        markdown = render_executive_candidate_markdown(build_executive_candidate_document("c", report))
        assert (sentence in markdown, sentence in render_executive_html(report)) == (shown, shown)
        summary = build_findings_summary(run_id=report["run_id"], final_report=report)
        club = summary["independent_club_verification"]
        assert (club["evaluated"], club["evaluated_places"], club["confirmed_places"]) == (5, evaluated, confirmed)
        assert ("Places `3`, of them confirmed `1`" in render_findings_summary_markdown(summary)) is shown

    # A place that the lanes have a claim about too isn't a further one:
    report = _base_report([f1], club_verification={
        **club_payload, "counts": {"places_evaluated": 3, "places_confirmed": 1, "places_shared_with_lanes": 2}})
    sentence = "The review lanes have claims about 2 of these places too. Those are the same places, not further ones."
    assert sentence in render_executive_candidate_markdown(build_executive_candidate_document("c", report))
    assert sentence in render_executive_html(report)

    # Clean omission when independent_club_verification is absent or none_available:
    report_without_club = _base_report([f1])
    report_empty_club = _base_report([f1], club_verification={"status": "none_available", "propositions": [], "counts": {}})
    for absent_rep in (report_without_club, report_empty_club):
        doc_c_abs = build_executive_candidate_document("c", absent_rep)
        md_c_abs = render_executive_candidate_markdown(doc_c_abs)
        html_c_abs = render_executive_candidate_html(doc_c_abs)
        tex_c_abs = render_executive_candidate_latex(doc_c_abs, template_dir=TEMPLATE_DIR)
        for out_txt in (md_c_abs, html_c_abs, tex_c_abs):
            assert_candidate_output_clean(out_txt)
            assert "SAST-Blind Independent Review Club" not in out_txt
            assert "SAST-Blind Independent Club" not in out_txt
        assert "Independent Review Club verification" not in render_executive_html(absent_rep)
        fs_abs = build_findings_summary(run_id=absent_rep["run_id"], final_report=absent_rep)
        assert fs_abs["independent_club_verification"] is None
        assert "SAST-Blind Independent Club" not in render_findings_summary_markdown(fs_abs)

    with pytest.raises(IntegrityError, match="64-hex digest"):
        assert_candidate_output_clean("leaked finding-" + ("a" * 64), label="hex-check")
