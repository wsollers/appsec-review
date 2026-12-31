"""Deterministic Ground-Truth Audit Gate for Extracted Bundles and Rendered HTML Reports.

Cross-checks extracted report bundles and rendered HTML artifacts strictly read-only against
raw producer outputs on disk (``jobs/*/*/current/``, ``data/telemetry/summary.json``) and scans
rendered HTML for JS/DOM leak patterns, redaction placeholders, and report-specific invariants.
"""
from __future__ import annotations

import argparse
import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any

from appsec_review.storage import run_folder

from ._common import iter_jsonl_ro, read_json_ro
from ._run_extractor import (
    _CODE_EXTS,
    _FAILED_JOB_STATUSES,
    _NON_TERMINAL_STATUSES,
    extract_findings_bundle,
    extract_multi_run_bundle,
)

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")
_EXEC_SCRIPT_RE = re.compile(
    r"<script\b(?![^>]*\btype\s*=\s*[\"']application/json[\"'])[^>]*>[\s\S]*?</script>",
    re.IGNORECASE,
)
_ALL_SCRIPT_RE = re.compile(r"<script\b[^>]*>[\s\S]*?</script>", re.IGNORECASE)
_WORKBENCH_JSON_RE = re.compile(
    r"<script\s+id=[\"']workbench-data[\"']\s+type=[\"']application/json[\"']\s*>([\s\S]*?)</script>",
    re.IGNORECASE,
)
_LEAN_JSON_RE = re.compile(
    r"<script\s+id=[\"']lean-verification-data[\"']\s+type=[\"']application/json[\"']\s*>([\s\S]*?)</script>",
    re.IGNORECASE,
)
_LEAN_PRE_BLOCK_RE = re.compile(
    r"<pre\b([^>]*\blean-code-pre\b[^>]*)>([\s\S]*?)</pre>",
    re.IGNORECASE,
)
_DATA_CLAIM_ID_ATTR_RE = re.compile(r"\bdata-claim-id\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_OBJECT_OBJECT_RE = re.compile(r"\[object\s+object\]", re.IGNORECASE)
_REDACTED_LEAK_RE = re.compile(
    r"(?:<redacted:|&lt;redacted:|\\u003credacted:)",
    re.IGNORECASE,
)
_DOM_NAN_LEAK_RE = re.compile(
    r"(?:"
    r">\s*NaN\s*<"
    r"|\bviewBox\s*=\s*[\"'][^\"']*\bNaN\b[^\"']*[\"']"
    r"|\bNaN(?:%|px|em|rem|vh|vw|pt|ms|s)\b"
    r"|(?:=|(?<!:):)\s*\"NaN\""
    r"|(?<!:):\s*NaN\b"
    r")"
)
_DOM_UNDEFINED_LEAK_RE = re.compile(
    r"(?:"
    r">\s*undefined\s*<"
    r"|(?:=|(?<!:):)\s*\"undefined\""
    r"|(?<!:):\s*undefined\b(?!\s+behavio)"
    r")"
)
_UNKNOWN_BADGE_RE = re.compile(r"data-state\s*=\s*[\"']unknown[\"']", re.IGNORECASE)
_EPOCH_1970_BANNER_RE = re.compile(r"Observed\s+at\s+1970-01-01", re.IGNORECASE)
_OWASP_GAP_REDACTED_RE = re.compile(r"owasp-gap:\[REDACTED\]", re.IGNORECASE)
_UNSTRIPPED_SARIF_LINK_RE = re.compile(r"(?<![A-Za-z0-9_$])\[\w[^\]]*\]\(\d+\)")
_DUP_CWE_PARENS_RE = re.compile(r"\(CWE-(\d+)\)\s*\(CWE-\1\)")


@dataclass(frozen=True, slots=True)
class TruthAuditCheck:
    """Single deterministic truth-gate check outcome."""

    name: str
    passed: bool
    expected: Any = None
    observed: Any = None
    detail: str = ""
    scope: str = "bundle"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "scope": self.scope,
            "passed": self.passed,
            "expected": self.expected,
            "observed": self.observed,
            "detail": self.detail,
        }


@dataclass(slots=True)
class TruthAuditReport:
    """Aggregated truth-audit report across bundle extraction and rendered HTML artifacts."""

    run_id: str
    passed: bool
    checks: list[TruthAuditCheck]
    raw_truth: dict[str, Any]
    observed: dict[str, Any]

    @property
    def failed_checks(self) -> list[TruthAuditCheck]:
        return [c for c in self.checks if not c.passed]

    @property
    def passed_count(self) -> int:
        return sum(1 for c in self.checks if c.passed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "passed": self.passed,
            "total_checks": len(self.checks),
            "passed_checks": self.passed_count,
            "failed_checks_count": len(self.failed_checks),
            "failed_checks": [c.to_dict() for c in self.failed_checks],
            "checks": [c.to_dict() for c in self.checks],
            "raw_truth": self.raw_truth,
            "observed": self.observed,
        }

    def format_summary(self) -> str:
        verdict = "PASS" if self.passed else "FAIL"
        lines = [
            f"Truth Audit [{verdict}] run={self.run_id}: "
            f"{self.passed_count}/{len(self.checks)} checks passed "
            f"({len(self.failed_checks)} failed)"
        ]
        for fc in self.failed_checks:
            lines.append(
                f"  [FAIL] ({fc.scope}) {fc.name}: expected={fc.expected!r}, "
                f"observed={fc.observed!r}" + (f" -- {fc.detail}" if fc.detail else "")
            )
        return "\n".join(lines)


def _extract_item_claim_id(item: Mapping[str, Any]) -> str:
    direct = item.get("claim_id")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    finding = item.get("finding")
    if isinstance(finding, Mapping):
        fc = finding.get("claim_id")
        if isinstance(fc, str) and fc.strip():
            return fc.strip()
    return ""


def collect_raw_run_truth(run_root: Path) -> dict[str, Any]:
    """Read raw producer artifacts directly from ``run_root`` strictly read-only."""
    root = Path(run_root).resolve()
    run_doc = read_json_ro(root / "run.json")
    cfg_doc = read_json_ro(root / "data" / "configuration" / "resolved.json")
    run_id = str(
        (run_doc.get("run_id") if isinstance(run_doc, Mapping) else None)
        or (cfg_doc.get("run_id") if isinstance(cfg_doc, Mapping) else None)
        or root.name
    )

    jobs_dir = root / "jobs"
    semantic_jobs_total = 0
    semantic_jobs_completed = 0
    semantic_jobs_failed = 0
    semantic_jobs_running = 0
    instances_total = 0
    retried_jobs_count = 0
    producer_gaps_total = 0

    if jobs_dir.is_dir():
        try:
            job_dirs = sorted((p for p in jobs_dir.iterdir() if p.is_dir()), key=lambda p: p.name)
        except OSError:
            job_dirs = []
        for jdir in job_dirs:
            inst_statuses: dict[str, str] = {}
            job_retried = False
            try:
                inst_dirs = sorted((p for p in jdir.iterdir() if p.is_dir()), key=lambda p: p.name)
            except OSError:
                inst_dirs = []
            for idir in inst_dirs:
                cur = idir / "current"
                if not cur.exists() or not cur.is_dir():
                    continue
                instances_total += 1
                try:
                    att_cnt = sum(1 for p in idir.iterdir() if p.is_dir() and p.name.startswith("attempt_"))
                except OSError:
                    att_cnt = 1
                if att_cnt > 1:
                    job_retried = True
                st_doc = read_json_ro(cur / "status.json")
                st_map = st_doc if isinstance(st_doc, Mapping) else {}
                term = str(st_map.get("terminal_status") or st_map.get("status") or "SUCCEEDED").strip().upper()
                inst_statuses[idir.name] = term

                g_cnt = sum(1 for _ in iter_jsonl_ro(cur / "gaps.jsonl"))
                if g_cnt == 0 and isinstance(st_map.get("gap_count"), int) and st_map["gap_count"] > 0:
                    g_cnt = int(st_map["gap_count"])
                producer_gaps_total += g_cnt

            if inst_statuses:
                semantic_jobs_total += 1
                if job_retried:
                    retried_jobs_count += 1
                sem_st = inst_statuses.get("default")
                if sem_st is None:
                    vals = list(inst_statuses.values())
                    if any(v in _NON_TERMINAL_STATUSES for v in vals):
                        sem_st = next(v for v in vals if v in _NON_TERMINAL_STATUSES)
                    elif any(v in _FAILED_JOB_STATUSES for v in vals):
                        sem_st = next(v for v in vals if v in _FAILED_JOB_STATUSES)
                    else:
                        sem_st = vals[0]
                if sem_st in _NON_TERMINAL_STATUSES:
                    semantic_jobs_running += 1
                elif sem_st in _FAILED_JOB_STATUSES:
                    semantic_jobs_failed += 1
                    semantic_jobs_completed += 1
                else:
                    semantic_jobs_completed += 1

    tsum_raw = read_json_ro(root / "data" / "telemetry" / "summary.json")
    has_telemetry_summary = isinstance(tsum_raw, Mapping)
    tsum: Mapping[str, Any] = tsum_raw if isinstance(tsum_raw, Mapping) else {}

    invs = tsum.get("model_invocations")
    mtoks = tsum.get("model_tokens") if isinstance(tsum.get("model_tokens"), Mapping) else {}
    if isinstance(invs, list):
        llm_calls_total = len(invs)
        inv_in = sum(
            int(r["input_tokens"])
            for r in invs
            if isinstance(r, Mapping) and isinstance(r.get("input_tokens"), int) and r["input_tokens"] >= 0
        )
        inv_out = sum(
            int(r["output_tokens"])
            for r in invs
            if isinstance(r, Mapping) and isinstance(r.get("output_tokens"), int) and r["output_tokens"] >= 0
        )
        input_tokens = int(mtoks["input_tokens"]) if isinstance(mtoks.get("input_tokens"), int) else inv_in
        output_tokens = int(mtoks["output_tokens"]) if isinstance(mtoks.get("output_tokens"), int) else inv_out
    else:
        llm_calls_total = 0
        input_tokens = int(mtoks.get("input_tokens") or 0)
        output_tokens = int(mtoks.get("output_tokens") or 0)
    total_tokens = input_tokens + output_tokens

    ev_counts = tsum.get("event_counts") if isinstance(tsum.get("event_counts"), Mapping) else {}
    llm_response_remediation_started = int(ev_counts.get("LLM_RESPONSE_REMEDIATION_STARTED") or 0)

    rq_map = tsum.get("retrieval_queries") if isinstance(tsum.get("retrieval_queries"), Mapping) else {}
    retrieval_queries_total = int(
        rq_map["total_queries"]
        if isinstance(rq_map.get("total_queries"), int)
        else (rq_map.get("count") or 0)
    )

    cql_map = tsum.get("codeql") if isinstance(tsum.get("codeql"), Mapping) else {}
    cql_totals = cql_map.get("totals") if isinstance(cql_map.get("totals"), Mapping) else {}
    codeql_invocations_total = int(
        cql_map["execution_total"]
        if isinstance(cql_map.get("execution_total"), int)
        else (cql_totals.get("count") or 0)
    )

    tr_red = tsum.get("triage_reduction") if isinstance(tsum.get("triage_reduction"), Mapping) else {}
    tr_leads = tr_red.get("leads") if isinstance(tr_red.get("leads"), Mapping) else {}
    sast_raw_observations = (
        int(tr_leads.get("collected") or 0) + int(tr_leads.get("non_lead_observations") or 0)
        if tr_leads
        else 0
    )

    isr_out = root / "jobs" / "job_inference_security_review" / "default" / "current" / "out"
    isr_findings_dir = isr_out / "scores_and_findings" / "findings"
    club_findings_dir = isr_out / "independent_club_verification" / "promoted" / "findings"
    isr_files = sorted(isr_findings_dir.glob("finding-*.json")) if isr_findings_dir.is_dir() else []
    club_files = sorted(club_findings_dir.glob("finding-*.json")) if club_findings_dir.is_dir() else []

    isr_findings_count = len(isr_files)
    club_promoted_count = len(club_files)
    finding_packages_total = isr_findings_count + club_promoted_count
    findings_with_direct_evidence = 0
    direct_evidence_ids_total = 0
    claims_with_direct_evidence: dict[str, int] = {}
    ship_blocking_count = 0

    for fp in (*isr_files, *club_files):
        fdoc = read_json_ro(fp)
        if not isinstance(fdoc, Mapping):
            continue
        cid = str(fdoc.get("claim_id") or "").strip()
        de = fdoc.get("direct_evidence")
        de_len = len(de) if isinstance(de, list) else (int(de) if isinstance(de, int) and de > 0 else 0)
        if de_len > 0:
            findings_with_direct_evidence += 1
            direct_evidence_ids_total += de_len
            if cid:
                claims_with_direct_evidence[cid] = max(claims_with_direct_evidence.get(cid, 0), de_len)
        sb = fdoc.get("ship_block")
        sb_status = str(sb.get("status") if isinstance(sb, Mapping) else (sb or "")).strip()
        if sb_status == "ship_blocking" or sb is True:
            ship_blocking_count += 1

    chains_dir = isr_out / "attack_chains"
    attack_chains_count = len(list(chains_dir.glob("chain-*.json"))) if chains_dir.is_dir() else 0

    saa_doc = read_json_ro(isr_out / "scores_and_findings" / "sast-alert-accounting.json")
    has_sast_alert_accounting = isinstance(saa_doc, Mapping)
    sast_eligible_alerts = int(saa_doc.get("eligible_total") or 0) if isinstance(saa_doc, Mapping) else 0

    poc_out = root / "jobs" / "job_poc_generation" / "default" / "current" / "out"
    poc_doc = read_json_ro(poc_out / "poc_generation_summary" / "poc-generation.json")
    has_poc_generation = isinstance(poc_doc, Mapping)
    poc_candidates_total = 0
    poc_omitted_total = 0
    poc_omitted_claims: list[str] = []
    poc_compile_verified = 0
    poc_artifact_generated = 0
    poc_claims_with_source_code: set[str] = set()
    poc_claims_with_slim_command: set[str] = set()

    if isinstance(poc_doc, Mapping):
        cands = poc_doc.get("candidates") or poc_doc.get("outcomes") or poc_doc.get("items") or []
        if isinstance(cands, list):
            poc_candidates_total = len(cands)
            for c in cands:
                if not isinstance(c, Mapping):
                    continue
                st = str(c.get("status") or "")
                if st == "compile_verified":
                    poc_compile_verified += 1
                elif st == "artifact_generated":
                    poc_artifact_generated += 1
                cid = str(c.get("claim_id") or "").strip()
                cfiles = c.get("files") if isinstance(c.get("files"), Mapping) else {}
                src_spec = cfiles.get("source")
                src_rel = str(src_spec.get("path") if isinstance(src_spec, Mapping) else (src_spec or "")).strip()
                if cid and src_rel and (root / src_rel).is_file():
                    poc_claims_with_source_code.add(cid)
        omitted_raw = poc_doc.get("omitted_claims") or poc_doc.get("omitted") or []
        if isinstance(omitted_raw, list):
            for om in omitted_raw:
                if isinstance(om, str) and om.strip():
                    poc_omitted_claims.append(om.strip())
                elif isinstance(om, Mapping) and om.get("claim_id"):
                    poc_omitted_claims.append(str(om["claim_id"]).strip())
            poc_omitted_total = len(poc_omitted_claims)

    poc_repro_dir = poc_out / "poc_reproducers"
    poc_dirs_with_source_code = 0
    poc_dirs_with_slim_command = 0
    if poc_repro_dir.is_dir():
        cand_root = poc_repro_dir / "candidates"
        scan_dirs = (
            sorted((p for p in cand_root.iterdir() if p.is_dir()), key=lambda p: p.name)
            if cand_root.is_dir()
            else sorted((p for p in poc_repro_dir.iterdir() if p.is_dir()), key=lambda p: p.name)
        )
        for cdir in scan_dirs:
            slim_doc = read_json_ro(cdir / "slim_reproducer.json") or read_json_ro(cdir / "candidate.json")
            comp_doc = read_json_ro(cdir / "compile.json")
            prov_doc = read_json_ro(cdir / "provenance.json")
            cid = ""
            for meta in (slim_doc, comp_doc, prov_doc):
                if isinstance(meta, Mapping) and isinstance(meta.get("claim_id"), str) and meta["claim_id"].strip():
                    cid = meta["claim_id"].strip()
                    break
            if not cid and cdir.name.startswith("claim-"):
                cid = cdir.name
            has_src = any(
                f.is_file() and f.suffix.lower() in _CODE_EXTS and f.stat().st_size > 0
                for f in cdir.iterdir()
            )
            if not has_src and isinstance(slim_doc, Mapping) and isinstance(slim_doc.get("source"), str) and slim_doc["source"].strip():
                has_src = True
            if has_src:
                poc_dirs_with_source_code += 1
                if cid:
                    poc_claims_with_source_code.add(cid)
            if isinstance(slim_doc, Mapping) and isinstance(slim_doc.get("one_line_command"), str) and slim_doc["one_line_command"].strip():
                poc_dirs_with_slim_command += 1
                if cid:
                    poc_claims_with_slim_command.add(cid)

    rp_out = root / "jobs" / "job_remediation_planning" / "default" / "current" / "out"
    rp_doc = read_json_ro(rp_out / "remediation_planning_summary" / "remediation-planning.json")
    has_remediation_planning = isinstance(rp_doc, Mapping)
    remediation_planned_total = 0
    remediation_proposals_with_patch = 0
    if isinstance(rp_doc, Mapping) and isinstance(rp_doc.get("items"), list):
        rp_items = rp_doc["items"]
        remediation_planned_total = len(rp_items)
        for idx, it in enumerate(rp_items):
            if not isinstance(it, Mapping):
                continue
            p_ref = it.get("plan")
            p_path = (
                (root / str(p_ref["path"]))
                if isinstance(p_ref, Mapping) and p_ref.get("path")
                else (rp_out / "remediation_proposals" / str(idx) / "plan.json")
            )
            pdoc = read_json_ro(p_path)
            if isinstance(pdoc, Mapping):
                patch_ref = pdoc.get("patch")
                has_patch = False
                if isinstance(patch_ref, Mapping) and patch_ref.get("path") and (root / str(patch_ref["path"])).is_file():
                    has_patch = True
                elif pdoc.get("patch_files") or pdoc.get("unified_diff") or pdoc.get("edits"):
                    has_patch = True
                if has_patch:
                    remediation_proposals_with_patch += 1

    rv_out = root / "jobs" / "job_remediation_validation" / "default" / "current" / "out"
    rv_doc = read_json_ro(rv_out / "remediation_validation_summary" / "remediation-validations.json")
    has_remediation_validation = isinstance(rv_doc, Mapping)
    remediation_validated_total = 0
    build_checked_count = 0
    static_checked_count = 0
    build_comparison_with_reason_claims: set[str] = set()
    static_checks_claims: set[str] = set()
    if isinstance(rv_doc, Mapping) and isinstance(rv_doc.get("items"), list):
        rv_items = rv_doc["items"]
        remediation_validated_total = len(rv_items)
        for idx, it in enumerate(rv_items):
            if not isinstance(it, Mapping):
                continue
            st = str(it.get("status") or "")
            if st == "build_checked":
                build_checked_count += 1
            elif st == "static_checked":
                static_checked_count += 1
            cid = _extract_item_claim_id(it)
            v_ref = it.get("validation")
            rdir = (
                (root / str(v_ref["path"])).parent
                if isinstance(v_ref, Mapping) and v_ref.get("path")
                else (rv_out / "remediation_validation_receipts" / str(idx))
            )
            if cid and rdir.is_dir():
                bc_doc = read_json_ro(rdir / "build-comparison.json")
                if isinstance(bc_doc, Mapping) and isinstance(bc_doc.get("reason"), str) and bc_doc["reason"].strip():
                    build_comparison_with_reason_claims.add(cid)
                sc_doc = read_json_ro(rdir / "static-checks.json")
                if isinstance(sc_doc, Mapping) and sc_doc:
                    static_checks_claims.add(cid)

    auto_validated_count = build_checked_count + static_checked_count
    receipts_root = rv_out / "remediation_validation_receipts"
    build_comparison_files = len(list(receipts_root.glob("*/build-comparison.json"))) if receipts_root.is_dir() else 0
    static_checks_files = len(list(receipts_root.glob("*/static-checks.json"))) if receipts_root.is_dir() else 0
    semantic_review_files = len(list(receipts_root.glob("*/semantic-review.json"))) if receipts_root.is_dir() else 0

    gate_doc = read_json_ro(
        root / "jobs" / "job_final_publication_gate" / "default" / "current" / "out"
        / "publication_gate_decisions" / "final-publication-gate.json"
    )
    has_publication_gate = isinstance(gate_doc, Mapping)
    pkg_counts = gate_doc.get("package_counts") if isinstance(gate_doc, Mapping) and isinstance(gate_doc.get("package_counts"), Mapping) else {}
    publishable_count = int(pkg_counts.get("publishable") or 0)
    backlog_count = int(pkg_counts.get("verification_backlog") or 0)

    doss_doc = read_json_ro(
        root / "jobs" / "job_dossier_publication" / "default" / "current" / "out"
        / "dossier_publications" / "dossiers.json"
    )
    dossiers_total = len(doss_doc.get("items") or ()) if isinstance(doss_doc, Mapping) else 0

    tm_out = root / "jobs" / "job_threat_model_generation" / "default" / "current" / "out"
    dfd_doc = read_json_ro(tm_out / "generated_dfd" / "dfd.json")
    tm_doc = read_json_ro(tm_out / "generated_threat_model" / "threat-model.json")
    dfd_elements = len(dfd_doc.get("elements") or ()) if isinstance(dfd_doc, Mapping) else 0
    dfd_flows = len(dfd_doc.get("flows") or ()) if isinstance(dfd_doc, Mapping) else 0
    stride_threats = len(tm_doc.get("threats") or ()) if isinstance(tm_doc, Mapping) else 0
    piece_count = len(tm_doc.get("pieces") or ()) if isinstance(tm_doc, Mapping) else 0

    lf_out = root / "jobs" / "job_lean_formalization" / "default" / "current" / "out"
    lf_sum = read_json_ro(lf_out / "lean_formalization_summary" / "lean-formalization-summary.json")
    lf_cov = read_json_ro(lf_out / "lean_formalization_coverage" / "lean-formalization-coverage.json")
    has_lean_formalization = isinstance(lf_sum, Mapping)
    lf_ex = (
        lf_sum.get("excerpt_checks")
        if isinstance(lf_sum, Mapping) and isinstance(lf_sum.get("excerpt_checks"), Mapping)
        else {}
    )
    lf_ax = (
        lf_sum.get("axiom_audit")
        if isinstance(lf_sum, Mapping) and isinstance(lf_sum.get("axiom_audit"), Mapping)
        else {}
    )
    lf_cnts = (
        lf_sum.get("counts")
        if isinstance(lf_sum, Mapping) and isinstance(lf_sum.get("counts"), Mapping)
        else {}
    )
    lf_cov_files = (
        [f for f in (lf_cov.get("files") or ()) if isinstance(f, Mapping)]
        if isinstance(lf_cov, Mapping)
        else []
    )
    lean_whole_value_files_count = sum(
        1
        for f in lf_cov_files
        if f.get("coverage_status") == "Partial" and f.get("model_fidelity") == "whole_value_model"
    )
    lean_projection_files_count = sum(
        1
        for f in lf_cov_files
        if f.get("coverage_status") == "Partial" and f.get("model_fidelity") == "projection"
    )
    lean_excerpts_total = int(lf_ex.get("total") or 0)
    lean_excerpts_matched = int(lf_ex.get("matched") or 0)
    lean_excerpts_mismatched = int(lf_ex.get("mismatched") or 0)
    lean_declarations_audited = int(lf_ax.get("declarations_audited") or 0)
    lean_forbidden_axioms_count = len(lf_ax.get("forbidden_axioms_found") or ())
    lean_modeled_files_count = (
        int(lf_cnts["modeled_files_count"])
        if isinstance(lf_cnts.get("modeled_files_count"), int)
        else (lean_whole_value_files_count + lean_projection_files_count)
    )
    lean_excluded_files_count = (
        int(lf_cnts["excluded_files_count"])
        if isinstance(lf_cnts.get("excluded_files_count"), int)
        else sum(1 for f in lf_cov_files if f.get("coverage_status") == "Excluded")
    )
    lean_unsupported_files_count = (
        int(lf_cnts["unsupported_files_count"])
        if isinstance(lf_cnts.get("unsupported_files_count"), int)
        else sum(1 for f in lf_cov_files if f.get("coverage_status") == "Unsupported")
    )

    lfv_out = root / "jobs" / "job_lean_finding_verification" / "default" / "current" / "out"
    lfv_sum = read_json_ro(
        lfv_out / "lean_finding_verification_summary" / "lean-finding-verification-summary.json"
    )
    has_lean_finding_verification = isinstance(lfv_sum, Mapping)
    lfv_cnts = (
        lfv_sum.get("counts")
        if isinstance(lfv_sum, Mapping) and isinstance(lfv_sum.get("counts"), Mapping)
        else {}
    )
    lean_candidates_total = int(lfv_cnts.get("total_candidates") or 0)
    lean_modeled_candidates = int(lfv_cnts.get("modeled_candidates") or 0)
    lean_corroborated_count = int(lfv_cnts.get("corroborated_count") or 0)
    lean_refuted_source_proven_count = int(lfv_cnts.get("refuted_source_proven_count") or 0)
    lean_model_proven_assumed_count = int(lfv_cnts.get("model_proven_assumed_count") or 0)
    lean_unmodeled_count = int(lfv_cnts.get("unmodeled_count") or 0)
    lean_inconclusive_count = int(lfv_cnts.get("inconclusive_count") or 0)
    lean_witnesses_count = int(lfv_cnts.get("witnesses_count") or 0)

    lean_claims_with_module: set[str] = set()
    slug_to_claim: dict[str, str] = {}
    lfv_res_dir = lfv_out / "lean_finding_results"
    if lfv_res_dir.is_dir():
        for rf in sorted(lfv_res_dir.glob("*.json")):
            rdoc = read_json_ro(rf)
            if not isinstance(rdoc, Mapping):
                continue
            rcid = str(rdoc.get("claim_id") or "").strip()
            if rcid:
                slug_to_claim[rf.stem] = rcid
                if rdoc.get("obligation_kind") in ("counterexample_witness", "safety_theorem") and rdoc.get("kernel_checked"):
                    lean_claims_with_module.add(rcid)
    lfv_wit_dir = lfv_out / "lean_finding_witnesses"
    if lfv_wit_dir.is_dir():
        for wf in sorted(lfv_wit_dir.glob("*.json")):
            wdoc = read_json_ro(wf)
            if isinstance(wdoc, Mapping):
                wcid = str(wdoc.get("claim_id") or "").strip()
                if wcid and str(wdoc.get("lean_source") or "").strip():
                    lean_claims_with_module.add(wcid)
    lfv_cells_dir = lfv_out / "lean_verification_cells" / "cells"
    if lfv_cells_dir.is_dir():
        for cdir in sorted((p for p in lfv_cells_dir.iterdir() if p.is_dir()), key=lambda p: p.name):
            mod_file = cdir / "_AppsecFindingCheck.lean"
            has_mod = mod_file.is_file() and mod_file.stat().st_size > 0
            kdoc = read_json_ro(cdir / "kernel-receipt.json")
            fdoc = read_json_ro(cdir / "formulation-receipt.json")
            ccid = ""
            for mdoc in (kdoc, fdoc):
                if isinstance(mdoc, Mapping) and isinstance(mdoc.get("claim_id"), str) and mdoc["claim_id"].strip():
                    ccid = mdoc["claim_id"].strip()
                    break
            if not ccid:
                ccid = slug_to_claim.get(cdir.name, "")
            if not has_mod and isinstance(fdoc, Mapping) and isinstance(fdoc.get("proposal"), Mapping):
                if str(fdoc["proposal"].get("lean_source") or "").strip():
                    has_mod = True
            if ccid and has_mod:
                lean_claims_with_module.add(ccid)

    return {
        "run_id": run_id,
        "semantic_jobs_total": semantic_jobs_total,
        "semantic_jobs_completed": semantic_jobs_completed,
        "semantic_jobs_failed": semantic_jobs_failed,
        "semantic_jobs_running": semantic_jobs_running,
        "instances_total": instances_total,
        "retried_jobs_count": retried_jobs_count,
        "producer_gaps_total": producer_gaps_total,
        "has_telemetry_summary": has_telemetry_summary,
        "llm_calls_total": llm_calls_total,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens,
        "llm_response_remediation_started": llm_response_remediation_started,
        "retrieval_queries_total": retrieval_queries_total,
        "codeql_invocations_total": codeql_invocations_total,
        "sast_raw_observations": sast_raw_observations,
        "finding_packages_total": finding_packages_total,
        "isr_findings_count": isr_findings_count,
        "club_promoted_count": club_promoted_count,
        "findings_with_direct_evidence": findings_with_direct_evidence,
        "direct_evidence_ids_total": direct_evidence_ids_total,
        "claims_with_direct_evidence": claims_with_direct_evidence,
        "ship_blocking_count": ship_blocking_count,
        "attack_chains_count": attack_chains_count,
        "has_sast_alert_accounting": has_sast_alert_accounting,
        "sast_eligible_alerts": sast_eligible_alerts,
        "has_poc_generation": has_poc_generation,
        "poc_candidates_total": poc_candidates_total,
        "poc_omitted_total": poc_omitted_total,
        "poc_omitted_claims": poc_omitted_claims,
        "poc_compile_verified": poc_compile_verified,
        "poc_artifact_generated": poc_artifact_generated,
        "poc_dirs_with_source_code": poc_dirs_with_source_code,
        "poc_claims_with_source_code": sorted(poc_claims_with_source_code),
        "poc_dirs_with_slim_command": poc_dirs_with_slim_command,
        "poc_claims_with_slim_command": sorted(poc_claims_with_slim_command),
        "has_remediation_planning": has_remediation_planning,
        "remediation_planned_total": remediation_planned_total,
        "remediation_proposals_with_patch": remediation_proposals_with_patch,
        "has_remediation_validation": has_remediation_validation,
        "remediation_validated_total": remediation_validated_total,
        "build_checked_count": build_checked_count,
        "static_checked_count": static_checked_count,
        "auto_validated_count": auto_validated_count,
        "build_comparison_files": build_comparison_files,
        "build_comparison_with_reason_claims": sorted(build_comparison_with_reason_claims),
        "static_checks_files": static_checks_files,
        "static_checks_claims": sorted(static_checks_claims),
        "semantic_review_files": semantic_review_files,
        "has_publication_gate": has_publication_gate,
        "publishable_count": publishable_count,
        "backlog_count": backlog_count,
        "dossiers_total": dossiers_total,
        "dfd_elements": dfd_elements,
        "dfd_flows": dfd_flows,
        "stride_threats": stride_threats,
        "piece_count": piece_count,
        "has_lean_formalization": has_lean_formalization,
        "lean_excerpts_total": lean_excerpts_total,
        "lean_excerpts_matched": lean_excerpts_matched,
        "lean_excerpts_mismatched": lean_excerpts_mismatched,
        "lean_declarations_audited": lean_declarations_audited,
        "lean_forbidden_axioms_count": lean_forbidden_axioms_count,
        "lean_modeled_files_count": lean_modeled_files_count,
        "lean_whole_value_files_count": lean_whole_value_files_count,
        "lean_projection_files_count": lean_projection_files_count,
        "lean_excluded_files_count": lean_excluded_files_count,
        "lean_unsupported_files_count": lean_unsupported_files_count,
        "has_lean_finding_verification": has_lean_finding_verification,
        "lean_candidates_total": lean_candidates_total,
        "lean_modeled_candidates": lean_modeled_candidates,
        "lean_corroborated_count": lean_corroborated_count,
        "lean_refuted_source_proven_count": lean_refuted_source_proven_count,
        "lean_model_proven_assumed_count": lean_model_proven_assumed_count,
        "lean_unmodeled_count": lean_unmodeled_count,
        "lean_inconclusive_count": lean_inconclusive_count,
        "lean_witnesses_count": lean_witnesses_count,
        "lean_claims_with_module": sorted(lean_claims_with_module),
    }


def audit_html_text_integrity(name: str, html_text: str) -> list[TruthAuditCheck]:
    """Run universal HTML text-integrity checks on any rendered HTML document."""
    checks: list[TruthAuditCheck] = []
    scope = f"html:{name}"
    stripped = (html_text or "").lstrip()
    head_low = stripped[:512].lower()
    tail_low = (html_text or "").rstrip()[-512:].lower()
    well_formed = bool(stripped) and (
        head_low.startswith("<!doctype html>") or "<html" in head_low
    ) and "</html>" in tail_low
    checks.append(
        TruthAuditCheck(
            name=f"{name}:well_formed_html",
            passed=well_formed,
            expected="non-empty <!doctype html>/<html>...</html>",
            observed=f"len={len(html_text or '')}, well_formed={well_formed}",
            scope=scope,
        )
    )

    non_exec_html = _EXEC_SCRIPT_RE.sub("", html_text or "")
    markup_only = _ALL_SCRIPT_RE.sub("", html_text or "")

    obj_hits = _OBJECT_OBJECT_RE.findall(non_exec_html)
    checks.append(
        TruthAuditCheck(
            name=f"{name}:zero_object_object",
            passed=len(obj_hits) == 0,
            expected=0,
            observed=len(obj_hits),
            detail=f"sample={obj_hits[:3]!r}" if obj_hits else "",
            scope=scope,
        )
    )

    red_hits = _REDACTED_LEAK_RE.findall(html_text or "")
    checks.append(
        TruthAuditCheck(
            name=f"{name}:zero_redacted_placeholders",
            passed=len(red_hits) == 0,
            expected=0,
            observed=len(red_hits),
            detail=f"sample={red_hits[:3]!r}" if red_hits else "",
            scope=scope,
        )
    )

    nan_hits = _DOM_NAN_LEAK_RE.findall(non_exec_html)
    checks.append(
        TruthAuditCheck(
            name=f"{name}:zero_dom_nan_leaks",
            passed=len(nan_hits) == 0,
            expected=0,
            observed=len(nan_hits),
            detail=f"sample={nan_hits[:3]!r}" if nan_hits else "",
            scope=scope,
        )
    )

    undef_hits = _DOM_UNDEFINED_LEAK_RE.findall(non_exec_html)
    checks.append(
        TruthAuditCheck(
            name=f"{name}:zero_dom_undefined_leaks",
            passed=len(undef_hits) == 0,
            expected=0,
            observed=len(undef_hits),
            detail=f"sample={undef_hits[:3]!r}" if undef_hits else "",
            scope=scope,
        )
    )

    unk_badges = _UNKNOWN_BADGE_RE.findall(markup_only)
    checks.append(
        TruthAuditCheck(
            name=f"{name}:zero_unknown_state_badges",
            passed=len(unk_badges) == 0,
            expected=0,
            observed=len(unk_badges),
            scope=scope,
        )
    )

    epoch_hits = _EPOCH_1970_BANNER_RE.findall(non_exec_html)
    checks.append(
        TruthAuditCheck(
            name=f"{name}:zero_epoch_1970_banners",
            passed=len(epoch_hits) == 0,
            expected=0,
            observed=len(epoch_hits),
            scope=scope,
        )
    )

    owasp_hits = _OWASP_GAP_REDACTED_RE.findall(html_text or "")
    checks.append(
        TruthAuditCheck(
            name=f"{name}:zero_owasp_gap_redacted",
            passed=len(owasp_hits) == 0,
            expected=0,
            observed=len(owasp_hits),
            scope=scope,
        )
    )

    if "critical-sast" in name.lower():
        sarif_hits = _UNSTRIPPED_SARIF_LINK_RE.findall(markup_only)
        checks.append(
            TruthAuditCheck(
                name=f"{name}:zero_unstripped_sarif_links",
                passed=len(sarif_hits) == 0,
                expected=0,
                observed=len(sarif_hits),
                detail=f"sample={sarif_hits[:3]!r}" if sarif_hits else "",
                scope=scope,
            )
        )

    dup_cwe_hits = [m.group(0) for m in _DUP_CWE_PARENS_RE.finditer(markup_only)]
    checks.append(
        TruthAuditCheck(
            name=f"{name}:zero_duplicate_cwe_parens",
            passed=len(dup_cwe_hits) == 0,
            expected=0,
            observed=len(dup_cwe_hits),
            detail=f"sample={dup_cwe_hits[:3]!r}" if dup_cwe_hits else "",
            scope=scope,
        )
    )

    return checks


def _audit_specific_html_invariants(
    name: str,
    html_text: str,
    raw_truth: Mapping[str, Any],
) -> list[TruthAuditCheck]:
    """Run report-specific semantic invariants against ``raw_truth``."""
    checks: list[TruthAuditCheck] = []
    scope = f"html:{name}"
    lower_name = Path(name).name.lower()

    if lower_name == "developer-remediation-workbench.html":
        m = _WORKBENCH_JSON_RE.search(html_text)
        emb_doc: Mapping[str, Any] | None = None
        if m:
            try:
                parsed = json.loads(m.group(1))
                if isinstance(parsed, Mapping):
                    emb_doc = parsed
            except ValueError:
                emb_doc = None
        checks.append(
            TruthAuditCheck(
                name=f"{name}:embedded_json_valid",
                passed=emb_doc is not None,
                expected="valid <script id='workbench-data' type='application/json'>",
                observed="parsed" if emb_doc is not None else "missing_or_invalid",
                scope=scope,
            )
        )
        if emb_doc is not None:
            emb_sum = emb_doc.get("summary") if isinstance(emb_doc.get("summary"), Mapping) else {}
            emb_findings = emb_doc.get("findings") if isinstance(emb_doc.get("findings"), list) else []
            emb_by_claim = {
                str(r["claim_id"]): r
                for r in emb_findings
                if isinstance(r, Mapping) and r.get("claim_id")
            }
            if int(raw_truth.get("poc_dirs_with_source_code") or 0) > 0:
                poc_with_code = int(emb_sum.get("poc_with_code") or 0)
                missing_poc_claims = [
                    cid
                    for cid in (raw_truth.get("poc_claims_with_source_code") or ())
                    if cid in emb_by_claim
                    and not (
                        emb_by_claim[cid].get("has_poc_code")
                        and (emb_by_claim[cid].get("poc_code") or emb_by_claim[cid].get("poc_standalone_code"))
                    )
                ]
                checks.append(
                    TruthAuditCheck(
                        name=f"{name}:embedded_poc_code_present",
                        passed=poc_with_code > 0 and len(missing_poc_claims) == 0,
                        expected="poc_with_code > 0 and 0 joined PoC source claims missing code",
                        observed={"poc_with_code": poc_with_code, "missing_claims": len(missing_poc_claims)},
                        detail=f"sample_missing={missing_poc_claims[:3]!r}" if missing_poc_claims else "",
                        scope=scope,
                    )
                )
            if int(raw_truth.get("findings_with_direct_evidence") or 0) > 0:
                raw_de_claims: Mapping[str, Any] = raw_truth.get("claims_with_direct_evidence") or {}
                missing_de = [
                    cid
                    for cid in raw_de_claims
                    if cid in emb_by_claim and int(emb_by_claim[cid].get("direct_evidence_count") or 0) <= 0
                ]
                checks.append(
                    TruthAuditCheck(
                        name=f"{name}:embedded_direct_evidence_present",
                        passed=len(missing_de) == 0,
                        expected=0,
                        observed=len(missing_de),
                        detail=f"sample_missing={missing_de[:3]!r}" if missing_de else "",
                        scope=scope,
                    )
                )

    elif lower_name in (
        "critical-sast-tracker.html",
        "hunt-and-blind-vulns-tracker.html",
        "verifier-leads-tracker.html",
    ):
        tracker_has_poc_items = ("PoC: compile_verified" in html_text or "PoC: artifact_generated" in html_text or "PoC: policy_denied" in html_text or "PoC: compile_failed" in html_text)
        if tracker_has_poc_items and int(raw_truth.get("poc_dirs_with_source_code") or 0) > 0:
            has_poc_det = "<details><summary>PoC reproducer" in html_text
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:has_poc_reproducer_details",
                    passed=has_poc_det,
                    expected="<details><summary>PoC reproducer present",
                    observed=has_poc_det,
                    scope=scope,
                )
            )
        tracker_has_rem_items = ("Rem: build_checked" in html_text or "Rem: static_checked" in html_text or "Rem: proposal_generated" in html_text)
        if tracker_has_rem_items and int(raw_truth.get("remediation_proposals_with_patch") or 0) > 0:
            has_rem_det = "<details><summary>Remediation patch" in html_text
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:has_remediation_patch_details",
                    passed=has_rem_det,
                    expected="<details><summary>Remediation patch present",
                    observed=has_rem_det,
                    scope=scope,
                )
            )

    elif lower_name == "final-report.html":
        if raw_truth.get("has_sast_alert_accounting") and int(raw_truth.get("sast_eligible_alerts") or 0) > 0:
            elig_val = int(raw_truth["sast_eligible_alerts"])
            raw_obs = int(raw_truth.get("sast_raw_observations") or 0)
            m_s1 = re.search(
                r"""data-funnel-stage=["']raw_sast_observations["'][^>]*>[\s\S]{0,400}?<div class=["']wb-stage-cnt["']>([^<]+)</div>""",
                html_text,
            )
            m_s2 = re.search(
                r"""data-funnel-stage=["']in_scope_leads["'][^>]*>[\s\S]{0,400}?<div class=["']wb-stage-cnt["']>([^<]+)</div>""",
                html_text,
            )
            s1_txt = m_s1.group(1).strip().replace(",", "") if m_s1 else ""
            s2_txt = m_s2.group(1).strip().replace(",", "") if m_s2 else ""
            has_elig = (s2_txt == str(elig_val)) if m_s2 else (f"{elig_val:,}" in html_text or str(elig_val) in html_text)
            has_raw = (
                (s1_txt == str(raw_obs) if raw_obs > 0 else s1_txt not in ("", "N/A"))
                if m_s1
                else (raw_obs == 0 or f"{raw_obs:,}" in html_text or str(raw_obs) in html_text)
            )
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:funnel_stage1_accounting",
                    passed=has_elig and has_raw,
                    expected={"raw_sast_observations": raw_obs, "in_scope_leads": elig_val},
                    observed={"stage1_rendered": s1_txt, "stage2_rendered": s2_txt},
                    scope=scope,
                )
            )
        if int(raw_truth.get("poc_dirs_with_source_code") or 0) > 0 and int(raw_truth.get("publishable_count") or 0) > 0:
            repro_cnt = html_text.count("wb-repro")
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:has_wb_repro_blocks",
                    passed=repro_cnt > 0,
                    expected="> 0 wb-repro occurrences",
                    observed=repro_cnt,
                    scope=scope,
                )
            )
        if int(raw_truth.get("remediation_proposals_with_patch") or 0) > 0 and int(raw_truth.get("publishable_count") or 0) > 0:
            diff_cnt = html_text.count("wb-diff")
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:has_wb_diff_blocks",
                    passed=diff_cnt > 0,
                    expected="> 0 wb-diff occurrences",
                    observed=diff_cnt,
                    scope=scope,
                )
            )

    elif lower_name == "detailed-finding-report.html":
        pub_cnt = int(raw_truth.get("publishable_count") or 0)
        svg_cnt = len(re.findall(r"<svg\b", html_text, re.IGNORECASE))
        pre_cnt = len(re.findall(r"<pre\b", html_text, re.IGNORECASE))
        if pub_cnt > 0:
            expected_svgs = 3 * pub_cnt
            backlog_svgs = 3 * (pub_cnt + int(raw_truth.get("backlog_count") or 0))
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:svg_count_matches_publishable_defects",
                    passed=svg_cnt in (expected_svgs, backlog_svgs),
                    expected=expected_svgs,
                    observed=svg_cnt,
                    scope=scope,
                )
            )
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:has_pre_code_blocks",
                    passed=pre_cnt > 0,
                    expected="> 0 <pre> blocks",
                    observed=pre_cnt,
                    scope=scope,
                )
            )

    elif lower_name == "threat-model-report.html":
        svg_tags = list(re.findall(r"<svg\b[^>]*>", html_text, re.IGNORECASE))
        decoded_redacted = 0
        for b64_match in re.finditer(r"data:image/svg\+xml;base64,([A-Za-z0-9+/=]+)", html_text):
            try:
                svg_decoded = base64.b64decode(b64_match.group(1)).decode("utf-8", errors="replace")
            except Exception:
                svg_tags.append("<svg invalid-base64>")
                continue
            if _REDACTED_LEAK_RE.search(svg_decoded):
                decoded_redacted += 1
            inner_tags = re.findall(r"<svg\b[^>]*>", svg_decoded, re.IGNORECASE)
            svg_tags.extend(inner_tags if inner_tags else ["<svg missing-root>"])
        valid_svgs = [t for t in svg_tags if "viewbox=" in t.lower() and "nan" not in t.lower()]
        expected_min_svgs = max(1, 1 + int(raw_truth.get("piece_count") or 0)) if int(raw_truth.get("dfd_elements") or 0) > 0 else 1
        checks.append(
            TruthAuditCheck(
                name=f"{name}:valid_dfd_svgs",
                passed=(
                    len(svg_tags) >= expected_min_svgs
                    and len(valid_svgs) == len(svg_tags)
                    and decoded_redacted == 0
                ),
                expected=f">= {expected_min_svgs} DFD SVGs all with valid viewBox and 0 redacted leaks",
                observed={
                    "svg_count": len(svg_tags),
                    "valid_viewbox_count": len(valid_svgs),
                    "decoded_redacted": decoded_redacted,
                },
                scope=scope,
            )
        )
        dfd_el = int(raw_truth.get("dfd_elements") or 0)
        dfd_fl = int(raw_truth.get("dfd_flows") or 0)
        if dfd_el > 0 and dfd_el != 35 and dfd_fl != 4:
            stale_mismatch = bool(re.search(r"\b35\s+(?:nodes|elements)\b[^<]{0,40}\b4\s+flows\b", html_text, re.IGNORECASE))
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:no_stale_node_flow_mismatch",
                    passed=not stale_mismatch,
                    expected=f"{dfd_el} elements / {dfd_fl} flows (not stale 35/4)",
                    observed="clean" if not stale_mismatch else "stale_35_4_found",
                    scope=scope,
                )
            )

    elif lower_name == "lean-verification-report.html":
        m_lean = _LEAN_JSON_RE.search(html_text)
        emb_lean: Mapping[str, Any] | None = None
        if m_lean:
            try:
                parsed_lean = json.loads(m_lean.group(1))
                if isinstance(parsed_lean, Mapping):
                    emb_lean = parsed_lean
            except ValueError:
                emb_lean = None
        checks.append(
            TruthAuditCheck(
                name=f"{name}:embedded_json_valid",
                passed=emb_lean is not None,
                expected="valid <script id='lean-verification-data' type='application/json'>",
                observed="parsed" if emb_lean is not None else "missing_or_invalid",
                scope=scope,
            )
        )

        svg_tags = list(re.findall(r"<svg\b[^>]*>", html_text, re.IGNORECASE))
        valid_svgs = [t for t in svg_tags if "viewbox=" in t.lower() and "nan" not in t.lower()]
        checks.append(
            TruthAuditCheck(
                name=f"{name}:valid_crossover_svg",
                passed=len(svg_tags) >= 1 and len(valid_svgs) == len(svg_tags),
                expected=">= 1 SVG with valid viewBox and zero NaN",
                observed={"svg_count": len(svg_tags), "valid_viewbox_count": len(valid_svgs)},
                scope=scope,
            )
        )

        def _kpi_dom_val(kpi_key: str) -> str:
            km = re.search(
                rf'data-kpi=["\']{re.escape(kpi_key)}["\'][^>]*>[\s\S]{{0,320}}?<div class=["\']kpi-val["\']>([^<]+)</div>',
                html_text,
                re.IGNORECASE,
            )
            return km.group(1).strip().replace(",", "") if km else ""

        if emb_lean is not None:
            emb_sum = emb_lean.get("summary") if isinstance(emb_lean.get("summary"), Mapping) else {}
            exp_form = {
                "excerpts_matched": int(raw_truth.get("lean_excerpts_matched") or 0),
                "excerpts_total": int(raw_truth.get("lean_excerpts_total") or 0),
                "declarations_audited": int(raw_truth.get("lean_declarations_audited") or 0),
                "forbidden_axioms_count": int(raw_truth.get("lean_forbidden_axioms_count") or 0),
                "modeled_files_count": int(raw_truth.get("lean_modeled_files_count") or 0),
                "whole_value_files_count": int(raw_truth.get("lean_whole_value_files_count") or 0),
                "projection_files_count": int(raw_truth.get("lean_projection_files_count") or 0),
                "excluded_files_count": int(raw_truth.get("lean_excluded_files_count") or 0),
                "unsupported_files_count": int(raw_truth.get("lean_unsupported_files_count") or 0),
            }
            obs_form = {k: int(emb_sum.get(k) or 0) for k in exp_form}
            dom_ex_ok = _kpi_dom_val("excerpts_verified") == f"{exp_form['excerpts_matched']}/{exp_form['excerpts_total']}"
            dom_th_ok = _kpi_dom_val("audited_theorems") == str(exp_form["declarations_audited"])
            dom_mf_ok = _kpi_dom_val("modeled_files") == str(exp_form["modeled_files_count"])
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:formalization_counts_match_raw",
                    passed=(obs_form == exp_form and dom_ex_ok and dom_th_ok and dom_mf_ok),
                    expected={**exp_form, "dom_kpis_match": True},
                    observed={**obs_form, "dom_kpis_match": bool(dom_ex_ok and dom_th_ok and dom_mf_ok)},
                    scope=scope,
                )
            )

            exp_ver = {
                "total_candidates": int(raw_truth.get("lean_candidates_total") or 0),
                "corroborated_count": int(raw_truth.get("lean_corroborated_count") or 0),
                "refuted_source_proven_count": int(raw_truth.get("lean_refuted_source_proven_count") or 0),
                "model_proven_assumed_count": int(raw_truth.get("lean_model_proven_assumed_count") or 0),
                "unmodeled_count": int(raw_truth.get("lean_unmodeled_count") or 0),
                "inconclusive_count": int(raw_truth.get("lean_inconclusive_count") or 0),
                "witnesses_count": int(raw_truth.get("lean_witnesses_count") or 0),
            }
            obs_ver = {k: int(emb_sum.get(k) or 0) for k in exp_ver}
            dom_ver_ok = (
                _kpi_dom_val("findings_vetted") == str(exp_ver["total_candidates"])
                and _kpi_dom_val("corroborated_counterexample") == str(exp_ver["corroborated_count"])
                and _kpi_dom_val("refuted_kernel_proof") == str(exp_ver["refuted_source_proven_count"])
                and _kpi_dom_val("model_proven_assumed") == str(exp_ver["model_proven_assumed_count"])
                and _kpi_dom_val("unmodeled_scope") == str(exp_ver["unmodeled_count"])
            )
            checks.append(
                TruthAuditCheck(
                    name=f"{name}:finding_verification_outcomes_match_raw",
                    passed=(obs_ver == exp_ver and dom_ver_ok),
                    expected={**exp_ver, "dom_kpis_match": True},
                    observed={**obs_ver, "dom_kpis_match": dom_ver_ok},
                    scope=scope,
                )
            )

            expected_mod_claims = list(raw_truth.get("lean_claims_with_module") or ())
            if expected_mod_claims:
                emb_vetted = emb_lean.get("vetted_findings") if isinstance(emb_lean.get("vetted_findings"), list) else []
                emb_lean_src_by_claim = {
                    str(v["claim_id"]): str(v.get("lean_source") or "").strip()
                    for v in emb_vetted
                    if isinstance(v, Mapping) and v.get("claim_id")
                }
                dom_lean_pre_by_claim: dict[str, str] = {}
                for pre_match in _LEAN_PRE_BLOCK_RE.finditer(html_text):
                    attrs_s, inner_html = pre_match.group(1), pre_match.group(2)
                    cm = _DATA_CLAIM_ID_ATTR_RE.search(attrs_s)
                    if cm:
                        stripped_code = _HTML_TAG_STRIP_RE.sub("", inner_html).strip()
                        dom_lean_pre_by_claim[cm.group(1)] = stripped_code

                missing_json_mod = [c for c in expected_mod_claims if not emb_lean_src_by_claim.get(c)]
                missing_dom_mod = [c for c in expected_mod_claims if not dom_lean_pre_by_claim.get(c)]
                checks.append(
                    TruthAuditCheck(
                        name=f"{name}:lean_module_code_blocks_non_empty",
                        passed=(len(missing_json_mod) == 0 and len(missing_dom_mod) == 0),
                        expected={"claims_with_module": len(expected_mod_claims), "missing_json": 0, "missing_dom": 0},
                        observed={
                            "claims_with_module": len(expected_mod_claims),
                            "missing_json": len(missing_json_mod),
                            "missing_dom": len(missing_dom_mod),
                        },
                        detail=(
                            f"missing_json={missing_json_mod[:3]!r}, missing_dom={missing_dom_mod[:3]!r}"
                            if (missing_json_mod or missing_dom_mod)
                            else ""
                        ),
                        scope=scope,
                    )
                )

    return checks


def audit_run_html_truth(
    run_root: Path,
    *,
    rendered_html_by_name: Mapping[str, str] | None = None,
    findings_bundle: Mapping[str, Any] | None = None,
    multi_bundle: Mapping[str, Any] | None = None,
    compare_runs: Sequence[Path] = (),
    repository_root: Path | None = None,
) -> TruthAuditReport:
    """Cross-check extracted bundles and rendered HTML artifacts against raw run truth."""
    primary_root = Path(run_root).resolve()
    raw_truth = collect_raw_run_truth(primary_root)

    eff_multi = (
        multi_bundle
        if multi_bundle is not None
        else extract_multi_run_bundle(
            primary_root,
            compare_runs=compare_runs,
            include_inflight=False,
            repository_root=repository_root,
        )
    )
    reuse_trackers = eff_multi.get("trackers") if isinstance(eff_multi, Mapping) else None
    eff_findings = (
        findings_bundle
        if findings_bundle is not None
        else extract_findings_bundle(
            primary_root,
            trackers=reuse_trackers,
            include_inflight=False,
            repository_root=repository_root,
        )
    )

    checks: list[TruthAuditCheck] = []

    fb_summary = eff_findings.get("summary") if isinstance(eff_findings.get("summary"), Mapping) else {}
    fb_rows = [r for r in (eff_findings.get("findings") or ()) if isinstance(r, Mapping)]
    fb_by_claim: dict[str, Mapping[str, Any]] = {
        str(r["claim_id"]): r for r in fb_rows if r.get("claim_id")
    }

    bogus_candidates = [
        r.get("claim_id") or r.get("short_id")
        for r in fb_rows
        if str(r.get("claim_id") or "").strip() == "candidates"
        or str(r.get("short_id") or "").strip() == "candidates"
    ]
    checks.append(
        TruthAuditCheck(
            name="findings_bundle:no_bogus_candidates_claim_id",
            passed=len(bogus_candidates) == 0,
            expected=0,
            observed=len(bogus_candidates),
            scope="findings_bundle",
        )
    )

    dict_repr_jvs = [
        str(r.get("claim_id") or r.get("ticket_id"))
        for r in fb_rows
        if "{'" in str(r.get("judge_verdict") or "")
        or '{"' in str(r.get("judge_verdict") or "")
        or "[object Object]" in str(r.get("judge_verdict") or "")
    ]
    checks.append(
        TruthAuditCheck(
            name="findings_bundle:no_dict_repr_judge_verdict",
            passed=len(dict_repr_jvs) == 0,
            expected=0,
            observed=len(dict_repr_jvs),
            detail=f"sample={dict_repr_jvs[:3]!r}" if dict_repr_jvs else "",
            scope="findings_bundle",
        )
    )

    obs_poc_candidates = int(fb_summary.get("poc_candidates") or 0)
    obs_poc_compile_verified = int(fb_summary.get("poc_compile_verified") or 0)
    obs_poc_artifact_generated = int(fb_summary.get("poc_artifact_generated") or 0)
    obs_poc_with_code = int(fb_summary.get("poc_with_code") or 0)
    obs_slim_cmd_count = sum(1 for r in fb_rows if str(r.get("poc_one_line_command") or "").strip())

    if raw_truth["has_poc_generation"]:
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:poc_candidates_match_raw",
                passed=obs_poc_candidates == raw_truth["poc_candidates_total"],
                expected=raw_truth["poc_candidates_total"],
                observed=obs_poc_candidates,
                scope="findings_bundle",
            )
        )
        all_rows_compile_ver = sum(1 for r in fb_rows if r.get("poc_status") == "compile_verified")
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:poc_compile_verified_match_raw",
                passed=(
                    obs_poc_compile_verified == raw_truth["poc_compile_verified"]
                    or all_rows_compile_ver == raw_truth["poc_compile_verified"]
                ),
                expected=raw_truth["poc_compile_verified"],
                observed=obs_poc_compile_verified,
                scope="findings_bundle",
            )
        )
        all_rows_art_gen = sum(1 for r in fb_rows if r.get("poc_status") == "artifact_generated")
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:poc_artifact_generated_match_raw",
                passed=(
                    obs_poc_artifact_generated == raw_truth["poc_artifact_generated"]
                    or all_rows_art_gen == raw_truth["poc_artifact_generated"]
                ),
                expected=raw_truth["poc_artifact_generated"],
                observed=obs_poc_artifact_generated,
                scope="findings_bundle",
            )
        )

    if raw_truth["poc_dirs_with_source_code"] > 0:
        joined_src_claims = [c for c in raw_truth["poc_claims_with_source_code"] if c in fb_by_claim]
        missing_code_claims = [
            c
            for c in joined_src_claims
            if not (
                fb_by_claim[c].get("has_poc_code")
                and (fb_by_claim[c].get("poc_code") or fb_by_claim[c].get("poc_standalone_code"))
            )
        ]
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:poc_source_code_hydrated",
                passed=obs_poc_with_code > 0 and len(missing_code_claims) == 0,
                expected={"poc_with_code_gt_0": True, "missing_joined_source_claims": 0},
                observed={"poc_with_code": obs_poc_with_code, "missing_joined_source_claims": len(missing_code_claims)},
                detail=f"missing_sample={missing_code_claims[:3]!r}" if missing_code_claims else "",
                scope="findings_bundle",
            )
        )

    if raw_truth["poc_dirs_with_slim_command"] > 0:
        joined_slim_claims = [c for c in raw_truth["poc_claims_with_slim_command"] if c in fb_by_claim]
        missing_slim = [
            c for c in joined_slim_claims if not str(fb_by_claim[c].get("poc_one_line_command") or "").strip()
        ]
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:poc_one_line_command_hydrated",
                passed=obs_slim_cmd_count > 0 and len(missing_slim) == 0,
                expected={"one_line_command_gt_0": True, "missing_joined_slim_claims": 0},
                observed={"one_line_command_count": obs_slim_cmd_count, "missing_joined_slim_claims": len(missing_slim)},
                scope="findings_bundle",
            )
        )

    omitted_set = set(raw_truth["poc_omitted_claims"])
    falsely_verified_omitted = [
        str(r.get("claim_id"))
        for r in fb_rows
        if str(r.get("claim_id") or "") in omitted_set
        and r.get("poc_status") in ("compile_verified", "artifact_generated")
    ]
    checks.append(
        TruthAuditCheck(
            name="findings_bundle:omitted_claims_not_falsely_verified",
            passed=len(falsely_verified_omitted) == 0,
            expected=0,
            observed=len(falsely_verified_omitted),
            detail=f"sample={falsely_verified_omitted[:3]!r}" if falsely_verified_omitted else "",
            scope="findings_bundle",
        )
    )

    if raw_truth["findings_with_direct_evidence"] > 0:
        raw_de_map: Mapping[str, int] = raw_truth["claims_with_direct_evidence"]
        joined_de_claims = [c for c in raw_de_map if c in fb_by_claim]
        missing_de_claims = [
            c for c in joined_de_claims if int(fb_by_claim[c].get("direct_evidence_count") or 0) <= 0
        ]
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:direct_evidence_hydrated",
                passed=len(joined_de_claims) > 0 and len(missing_de_claims) == 0,
                expected={"joined_claims": len(raw_de_map), "missing_direct_evidence": 0},
                observed={"joined_claims": len(joined_de_claims), "missing_direct_evidence": len(missing_de_claims)},
                detail=f"missing_sample={missing_de_claims[:3]!r}" if missing_de_claims else "",
                scope="findings_bundle",
            )
        )

    obs_validated_patches = int(fb_summary.get("validated_patches") or 0)
    obs_patches_with_diff = int(fb_summary.get("patches_with_diff") or 0)

    if raw_truth["has_remediation_planning"] and raw_truth["finding_packages_total"] > 0:
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:patches_with_diff_match_raw",
                passed=obs_patches_with_diff == raw_truth["remediation_proposals_with_patch"],
                expected=raw_truth["remediation_proposals_with_patch"],
                observed=obs_patches_with_diff,
                scope="findings_bundle",
            )
        )

    if raw_truth["has_remediation_validation"] and raw_truth["finding_packages_total"] > 0:
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:validated_patches_match_raw",
                passed=obs_validated_patches == raw_truth["auto_validated_count"],
                expected=raw_truth["auto_validated_count"],
                observed=obs_validated_patches,
                scope="findings_bundle",
            )
        )

    if raw_truth["build_comparison_with_reason_claims"]:
        joined_bc = [c for c in raw_truth["build_comparison_with_reason_claims"] if c in fb_by_claim]
        missing_bc_reason = [
            c
            for c in joined_bc
            if not (
                isinstance(fb_by_claim[c].get("build_comparison"), Mapping)
                and str(fb_by_claim[c]["build_comparison"].get("reason") or "").strip()
            )
        ]
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:build_comparison_preserves_reason",
                passed=len(missing_bc_reason) == 0,
                expected=0,
                observed=len(missing_bc_reason),
                detail=f"missing_sample={missing_bc_reason[:3]!r}" if missing_bc_reason else "",
                scope="findings_bundle",
            )
        )

    if raw_truth["static_checks_claims"]:
        joined_sc = [c for c in raw_truth["static_checks_claims"] if c in fb_by_claim]
        missing_sc = [
            c
            for c in joined_sc
            if not (isinstance(fb_by_claim[c].get("static_checks"), Mapping) and bool(fb_by_claim[c]["static_checks"]))
        ]
        checks.append(
            TruthAuditCheck(
                name="findings_bundle:static_checks_populated",
                passed=len(missing_sc) == 0,
                expected=0,
                observed=len(missing_sc),
                detail=f"missing_sample={missing_sc[:3]!r}" if missing_sc else "",
                scope="findings_bundle",
            )
        )

    invalid_hunk_headers: list[str] = []
    total_hunks_checked = 0
    for r in fb_rows:
        diff_obj = r.get("diff")
        if not isinstance(diff_obj, Mapping):
            continue
        for df in diff_obj.get("files") or ():
            if not isinstance(df, Mapping):
                continue
            for hk in df.get("hunks") or ():
                if not isinstance(hk, Mapping):
                    continue
                dlines = hk.get("diff_lines") or ()
                if dlines:
                    total_hunks_checked += 1
                    hdr = str(dlines[0])
                    if not _HUNK_HEADER_RE.match(hdr):
                        invalid_hunk_headers.append(f"{r.get('claim_id')}:{hdr[:60]}")
    checks.append(
        TruthAuditCheck(
            name="findings_bundle:diff_hunk_headers_valid",
            passed=len(invalid_hunk_headers) == 0,
            expected="0 invalid @@ hunk headers",
            observed={"total_hunks": total_hunks_checked, "invalid": len(invalid_hunk_headers)},
            detail=f"sample={invalid_hunk_headers[:3]!r}" if invalid_hunk_headers else "",
            scope="findings_bundle",
        )
    )

    obs_chains = int(fb_summary.get("attack_chains_count") or 0)
    checks.append(
        TruthAuditCheck(
            name="findings_bundle:attack_chains_match_raw",
            passed=obs_chains == raw_truth["attack_chains_count"],
            expected=raw_truth["attack_chains_count"],
            observed=obs_chains,
            scope="findings_bundle",
        )
    )

    ext_data = eff_multi.get("extracted_data") if isinstance(eff_multi.get("extracted_data"), Mapping) else {}
    sec1_rows = ext_data.get("section_1_run_over_run_summary") if isinstance(ext_data.get("section_1_run_over_run_summary"), list) else []
    primary_id = str(eff_multi.get("primary_run_id") or raw_truth["run_id"])
    primary_sec1: Mapping[str, Any] = next(
        (r for r in sec1_rows if isinstance(r, Mapping) and str(r.get("run_id")) == primary_id),
        sec1_rows[-1] if sec1_rows and isinstance(sec1_rows[-1], Mapping) else {},
    )
    jobs_snap = primary_sec1.get("jobs_snapshot") if isinstance(primary_sec1.get("jobs_snapshot"), Mapping) else {}
    llm_snap = primary_sec1.get("llm") if isinstance(primary_sec1.get("llm"), Mapping) else {}
    rq_snap = primary_sec1.get("retrieval_queries") if isinstance(primary_sec1.get("retrieval_queries"), Mapping) else {}

    if raw_truth["semantic_jobs_total"] > 0:
        obs_j_comp = int(jobs_snap.get("completed") or 0)
        obs_j_tot = int(jobs_snap.get("total") or 0)
        obs_j_rem = int(jobs_snap.get("remaining") or 0)
        checks.append(
            TruthAuditCheck(
                name="multi_bundle:jobs_snapshot_completed_matches_raw",
                passed=obs_j_comp == raw_truth["semantic_jobs_completed"],
                expected=raw_truth["semantic_jobs_completed"],
                observed=obs_j_comp,
                scope="multi_bundle",
            )
        )
        if obs_j_rem == 0:
            checks.append(
                TruthAuditCheck(
                    name="multi_bundle:jobs_snapshot_total_matches_raw",
                    passed=obs_j_tot == raw_truth["semantic_jobs_total"],
                    expected=raw_truth["semantic_jobs_total"],
                    observed=obs_j_tot,
                    scope="multi_bundle",
                )
            )

    obs_llm_calls = int(
        llm_snap["total_calls"]
        if llm_snap.get("total_calls") is not None
        else (llm_snap.get("calls_total") or 0)
    )
    obs_total_tokens = int(
        llm_snap["total_tokens"]
        if llm_snap.get("total_tokens") is not None
        else (int(llm_snap.get("input_tokens") or 0) + int(llm_snap.get("output_tokens") or 0))
    )
    obs_rq_total = int(rq_snap.get("total_queries") or 0)

    if raw_truth["has_telemetry_summary"]:
        checks.append(
            TruthAuditCheck(
                name="multi_bundle:llm_total_calls_matches_raw",
                passed=obs_llm_calls == raw_truth["llm_calls_total"],
                expected=raw_truth["llm_calls_total"],
                observed=obs_llm_calls,
                scope="multi_bundle",
            )
        )
        checks.append(
            TruthAuditCheck(
                name="multi_bundle:llm_total_tokens_matches_raw",
                passed=obs_total_tokens == raw_truth["total_tokens"],
                expected=raw_truth["total_tokens"],
                observed=obs_total_tokens,
                scope="multi_bundle",
            )
        )
        checks.append(
            TruthAuditCheck(
                name="multi_bundle:retrieval_queries_matches_raw",
                passed=obs_rq_total == raw_truth["retrieval_queries_total"],
                expected=raw_truth["retrieval_queries_total"],
                observed=obs_rq_total,
                scope="multi_bundle",
            )
        )

    html_map = dict(rendered_html_by_name or {})
    for html_name in sorted(html_map):
        html_body = html_map[html_name]
        checks.extend(audit_html_text_integrity(html_name, html_body))
        checks.extend(_audit_specific_html_invariants(html_name, html_body, raw_truth))

    observed_summary: dict[str, Any] = {
        "actionable_findings": int(fb_summary.get("actionable_count") or 0),
        "total_unified_records": int(fb_summary.get("total_unified_records") or 0),
        "poc_candidates": obs_poc_candidates,
        "poc_compile_verified": obs_poc_compile_verified,
        "poc_artifact_generated": obs_poc_artifact_generated,
        "poc_with_code": obs_poc_with_code,
        "poc_one_line_commands": obs_slim_cmd_count,
        "patches_with_diff": obs_patches_with_diff,
        "validated_patches": obs_validated_patches,
        "diff_hunks_checked": total_hunks_checked,
        "attack_chains_count": obs_chains,
        "jobs_completed": int(jobs_snap.get("completed") or 0),
        "jobs_total": int(jobs_snap.get("total") or 0),
        "llm_total_calls": obs_llm_calls,
        "llm_total_tokens": obs_total_tokens,
        "retrieval_total_queries": obs_rq_total,
        "lean_excerpts_matched": int(raw_truth.get("lean_excerpts_matched") or 0),
        "lean_excerpts_total": int(raw_truth.get("lean_excerpts_total") or 0),
        "lean_declarations_audited": int(raw_truth.get("lean_declarations_audited") or 0),
        "lean_candidates_total": int(raw_truth.get("lean_candidates_total") or 0),
        "lean_corroborated_count": int(raw_truth.get("lean_corroborated_count") or 0),
        "lean_refuted_source_proven_count": int(raw_truth.get("lean_refuted_source_proven_count") or 0),
        "html_files_audited": len(html_map),
    }

    all_passed = all(c.passed for c in checks)
    return TruthAuditReport(
        run_id=raw_truth["run_id"],
        passed=all_passed,
        checks=checks,
        raw_truth=raw_truth,
        observed=observed_summary,
    )


def _load_html_files_from_dir(render_dir: Path) -> dict[str, str]:
    root = Path(render_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"render directory not found: {root}")
    loaded: dict[str, str] = {}
    for p in sorted(root.rglob("*.html")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            loaded[rel] = p.read_text(encoding="utf-8", errors="replace")
    return loaded


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m appsec_review.reporting.suite.truth_audit",
        description="Cross-check extracted bundles and rendered HTML files against raw run artifacts.",
    )
    parser.add_argument(
        "--run",
        required=True,
        type=run_folder,
        help="Path to the target run directory (read-only).",
    )
    parser.add_argument(
        "--render-dir",
        type=Path,
        default=None,
        help="Optional directory of rendered *.html files to audit recursively.",
    )
    parser.add_argument(
        "--compare-run",
        dest="compare_runs",
        action="append",
        type=Path,
        default=[],
        help="Optional peer run directory for multi-run comparison (repeatable).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full machine-readable JSON report to stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    run_path = Path(args.run)
    if not run_path.is_dir():
        print(f"error: run directory not found: {run_path}", file=sys.stderr)
        return 2

    html_by_name: dict[str, str] | None = None
    if args.render_dir is not None:
        rdir = Path(args.render_dir)
        rdir.mkdir(parents=True, exist_ok=True)
        existing_html = _load_html_files_from_dir(rdir)
        if not existing_html:
            from . import write_report_suite
            from appsec_review.reporting.live_issue_trackers import render_issue_tracker_artifacts

            write_report_suite(
                run_path,
                out_dir=rdir / "suite",
                compare_runs=tuple(args.compare_runs or ()),
            )
            t_res = render_issue_tracker_artifacts(run_path, include_inflight=False)
            t_dir = rdir / "trackers"
            t_dir.mkdir(parents=True, exist_ok=True)
            for fname, fbytes in t_res["files"].items():
                if fname.endswith(".html"):
                    (t_dir / fname).write_bytes(fbytes)
            existing_html = _load_html_files_from_dir(rdir)
        html_by_name = existing_html

    report = audit_run_html_truth(
        run_path,
        rendered_html_by_name=html_by_name,
        compare_runs=tuple(args.compare_runs or ()),
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(report.format_summary())
    return 0 if report.passed else 1


__all__ = [
    "TruthAuditCheck",
    "TruthAuditReport",
    "audit_html_text_integrity",
    "audit_run_html_truth",
    "build_parser",
    "collect_raw_run_truth",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())
