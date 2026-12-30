"""Production renderer for Artifact #5: Developer Action & Remediation Workbench.

Generates a completely self-contained, zero-external-URL interactive HTML report
uniting 4-Tier Proof Strength Stratification, Keyboard-Driven IDE Split-Pane
Triage, and Two-Column Attack Proof vs. Verified Patch inspection.

Public entrypoint:
    render_developer_workbench_html(findings_bundle: Mapping[str, Any]) -> str
"""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
import re
from typing import Any

from appsec_review.python_source import python_literal
from appsec_review.reporting.revision_display import revision_from_fields
from appsec_review.review.secret_redaction import holds_hidden_part

from ._common import PALETTE, esc, esc_json_script, fmt_int
from ._run_extractor import (
    POC_COLORS,
    POC_LABELS,
    SEV_COLORS,
    SEV_RANK,
    VAL_COLORS,
    VAL_LABELS,
)

TIER_ORDER: tuple[str, ...] = ("T1", "T2", "T3", "T4")

TIER_META: dict[str, dict[str, Any]] = {
    "T1": {
        "key": "T1",
        "rank": 1,
        "short": "Tier 1 · Gold Proof",
        "title": "Compile-Verified PoC + Validated Patch",
        "desc": "Compiled reproducer linked against the target build unit paired side-by-side with a build/static-checked unified diff.",
        "color": PALETTE["green"],
        "tint": "#DCFCE7",
        "border": "#86EFAC",
        "badge": "T1 GOLD PROOF",
    },
    "T2": {
        "key": "T2",
        "rank": 2,
        "short": "Tier 2 · Verified Patch",
        "title": "Build / Static-Checked Patch",
        "desc": "Drop-in code diff passing pinned native syntax and build validation checks.",
        "color": PALETTE["teal"],
        "tint": "#CCFBF1",
        "border": "#5EEAD4",
        "badge": "T2 VERIFIED PATCH",
    },
    "T3": {
        "key": "T3",
        "rank": 3,
        "short": "Tier 3 · PoC / Confirmed",
        "title": "PoC Code or Adversarial Confirmed",
        "desc": "Confirmed via PoC reproducer code or independent Verifier/Judge; patch requires manual validation or developer authoring.",
        "color": PALETTE["blue"],
        "tint": "#E0F2FE",
        "border": "#7DD3FC",
        "badge": "T3 POC / CONFIRMED",
    },
    "T4": {
        "key": "T4",
        "rank": 4,
        "short": "Tier 4 · Rework / Design",
        "title": "Patch Rejected / Inconclusive / Manual Design",
        "desc": "Automated patch rejected or inconclusive, architectural manual design required, or unverified lead awaiting developer triage.",
        "color": PALETTE["red"],
        "tint": "#FEE2E2",
        "border": "#FCA5A5",
        "badge": "T4 REWORK / DESIGN",
    },
}

_URL_SCHEME_RE = re.compile(r"(?i)(https?)://")
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{3,8}$")
_REDACTED_RE = re.compile(r"<redacted:[^>]*>", re.IGNORECASE)
_DICT_VERDICT_RE = re.compile(r"""['"]verdict['"]\s*:\s*['"]([^'"]+)['"]""")
_DICT_REASON_RE = re.compile(r"""['"]reason['"]\s*:\s*['"](.+?)(?:['"]\s*[,}\]]|$)""", re.DOTALL)
_DICT_DISAGREE_RE = re.compile(r"""['"]disagrees_with_state['"]\s*:\s*(True|true)""")


def _scrub_redacted(text: str) -> str:
    if not text:
        return ""
    return _REDACTED_RE.sub("[REDACTED]", text)


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        if val is None or isinstance(val, bool):
            return default
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_opt_int(val: Any) -> int | None:
    try:
        if val is None or isinstance(val, bool):
            return None
        return int(val)
    except (TypeError, ValueError):
        return None


def _safe_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    if isinstance(val, (Mapping, list, tuple)):
        return default
    return _scrub_redacted(str(val))


def _safe_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return list(val)
    if isinstance(val, tuple):
        return list(val)
    return []


def _safe_str_list(val: Any) -> list[str]:
    return [_scrub_redacted(str(x)) for x in _safe_list(val) if x is not None and str(x) != ""]


def _safe_color(val: Any, fallback: str) -> str:
    s = _safe_str(val).strip()
    return s if _HEX_COLOR_RE.match(s) else fallback


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON via ``esc_json_script`` with HTML-tag, redaction, and URL-scheme escaping."""
    raw = esc_json_script(obj)
    raw = _REDACTED_RE.sub("[REDACTED]", raw)
    raw = raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return _URL_SCHEME_RE.sub(r"\1:\\/\\/", raw)


def _scrub_inline_urls(text: str) -> str:
    """Ensure rendered visible text never embeds raw clickable external URL schemes."""
    return _URL_SCHEME_RE.sub(r"\1 [scheme] ", _scrub_redacted(text))


def _extract_judge_mapping(
    d: Mapping[str, Any], rat: str
) -> tuple[str, str, bool]:
    disagrees = bool(d.get("disagrees_with_state") or d.get("judge_disagrees"))
    v = _safe_str(d.get("verdict") or d.get("decision") or d.get("stance")).strip()
    judges = _safe_list(d.get("judges"))
    reasons: list[str] = []
    for j in judges:
        if not isinstance(j, Mapping):
            continue
        if not v:
            jv_cand = _safe_str(j.get("verdict") or j.get("decision") or j.get("stance")).strip()
            if jv_cand:
                v = jv_cand
        jr = _safe_str(j.get("reason") or j.get("rationale")).strip()
        if jr and jr not in reasons:
            reasons.append(jr)
    if not rat and reasons:
        rat = " | ".join(reasons)
    if not rat:
        rat = _safe_str(d.get("reason") or d.get("rationale")).strip()
    if not v and (judges or reasons or "disagrees_with_state" in d):
        v = "disagrees_with_state" if disagrees else "upheld"
    return v, rat, disagrees


def _parse_judge_field(
    raw_verdict: Any, raw_rationale: Any, raw_disagrees: Any = False
) -> tuple[str, str, bool]:
    """Normalize judge_verdict cleanly whether Mapping, dict-repr str, or plain verdict str."""
    rat = _scrub_redacted(str(raw_rationale or "")).strip() if not isinstance(raw_rationale, Mapping) else ""
    disagrees = bool(raw_disagrees)

    if isinstance(raw_verdict, Mapping):
        v, rat2, dis2 = _extract_judge_mapping(raw_verdict, rat)
        return v, rat2, (disagrees or dis2)

    s = _scrub_redacted(str(raw_verdict or "")).strip()
    if not s or s == "[object Object]":
        return "", rat, disagrees

    if s.startswith("{"):
        parsed_dict: Mapping[str, Any] | None = None
        try:
            cand = json.loads(s)
            if isinstance(cand, Mapping):
                parsed_dict = cand
        except ValueError:
            pass
        if parsed_dict is None:
            try:
                cand = python_literal(s)
                if isinstance(cand, Mapping):
                    parsed_dict = cand
            except (ValueError, SyntaxError):
                pass
        if parsed_dict is not None:
            v, rat2, dis2 = _extract_judge_mapping(parsed_dict, rat)
            return v, rat2, (disagrees or dis2)

        vm = _DICT_VERDICT_RE.search(s)
        rm = _DICT_REASON_RE.search(s)
        dm = _DICT_DISAGREE_RE.search(s)
        if dm:
            disagrees = True
        v_fb = vm.group(1).strip() if vm else ("disagrees_with_state" if disagrees else "upheld")
        if not rat and rm:
            rat = rm.group(1).strip()
        return v_fb, rat, disagrees

    return s, rat, disagrees


def _sev_display(sev: str) -> str:
    s = (sev or "unrated").strip().lower()
    if not s or s == "unrated":
        return "Unrated (Blind)"
    return s.capitalize()


def _classify_proof_tier(f: Mapping[str, Any], clean_judge: str) -> str:
    """Deterministic 4-tier proof stratification across actionable findings."""
    val = _safe_str(f.get("validation_status"), "none")
    poc = _safe_str(f.get("poc_status"), "none")
    rem = _safe_str(f.get("remediation_status"), "none")
    if poc == "compile_verified" and val in ("build_checked", "static_checked"):
        return "T1"
    if val in ("build_checked", "static_checked"):
        return "T2"
    if val in ("rejected", "inconclusive") or rem == "manual_design_required":
        return "T4"
    if (
        poc in ("compile_verified", "artifact_generated")
        or bool(f.get("verifier_stance"))
        or bool(clean_judge)
        or bool(f.get("has_patch"))
    ):
        return "T3"
    return "T4"


def _normalize_diff(raw_diff: Any) -> dict[str, Any]:
    if not isinstance(raw_diff, Mapping):
        return {"files": [], "file_count": 0, "lines_added": 0, "lines_removed": 0}
    norm_files: list[dict[str, Any]] = []
    total_add = 0
    total_del = 0
    for fobj in _safe_list(raw_diff.get("files")):
        if not isinstance(fobj, Mapping):
            continue
        norm_hunks: list[dict[str, Any]] = []
        for h in _safe_list(fobj.get("hunks")):
            if not isinstance(h, Mapping):
                continue
            header = _safe_str(h.get("header"), "").strip()
            dlines = [_scrub_redacted(str(ln)) for ln in _safe_list(h.get("diff_lines"))]
            if header.startswith("@@") and (not dlines or not dlines[0].startswith("@@")):
                dlines = [header, *dlines]
            elif not header and dlines and dlines[0].startswith("@@"):
                header = dlines[0]
            for ln in dlines:
                if ln.startswith("+") and not ln.startswith("+++"):
                    total_add += 1
                elif ln.startswith("-") and not ln.startswith("---"):
                    total_del += 1
            norm_hunks.append(
                {
                    "header": header,
                    "start_line": _safe_int(h.get("start_line"), 1),
                    "end_line": _safe_int(h.get("end_line"), 0),
                    "diff_lines": dlines,
                    "truncated": bool(h.get("truncated")),
                }
            )
        norm_files.append(
            {
                "path": _safe_str(fobj.get("path"), "unknown"),
                "hunks": norm_hunks,
            }
        )
    file_count = _safe_int(raw_diff.get("file_count"), len(norm_files))
    lines_added = _safe_int(raw_diff.get("lines_added"), total_add)
    lines_removed = _safe_int(raw_diff.get("lines_removed"), total_del)
    return {
        "files": norm_files,
        "file_count": file_count,
        "lines_added": lines_added,
        "lines_removed": lines_removed,
    }


def _normalize_build_comparison(raw_bc: Any) -> dict[str, Any]:
    if not isinstance(raw_bc, Mapping) or not raw_bc:
        return {}
    base = raw_bc.get("baseline") if isinstance(raw_bc.get("baseline"), Mapping) else {}
    pat = raw_bc.get("patched") if isinstance(raw_bc.get("patched"), Mapping) else {}
    tool = raw_bc.get("tool") if isinstance(raw_bc.get("tool"), Mapping) else {}

    compiler = _safe_str(raw_bc.get("compiler") or tool.get("compiler") or tool.get("name"))
    if not compiler and isinstance(tool.get("command"), list) and tool["command"]:
        compiler = _safe_str(tool["command"][0])

    base_ec = _safe_opt_int(
        raw_bc.get("baseline_exit_code")
        if raw_bc.get("baseline_exit_code") is not None
        else base.get("exit_code")
    )
    pat_ec = _safe_opt_int(
        raw_bc.get("patched_exit_code")
        if raw_bc.get("patched_exit_code") is not None
        else pat.get("exit_code")
    )
    base_st = _safe_str(
        raw_bc.get("baseline_status")
        or (base.get("status") if isinstance(base, Mapping) else "")
        or ("timed_out" if base.get("timed_out") else ("passed" if base_ec == 0 else ("failed" if base_ec is not None else "")))
    )
    pat_st = _safe_str(
        raw_bc.get("patched_status")
        or (pat.get("status") if isinstance(pat, Mapping) else "")
        or ("timed_out" if pat.get("timed_out") else ("passed" if pat_ec == 0 else ("failed" if pat_ec is not None else "")))
    )
    pat_stderr = _safe_str(
        raw_bc.get("patched_stderr")
        or (pat.get("stderr") if isinstance(pat, Mapping) else "")
    )[:2000]
    return {
        "status": _safe_str(raw_bc.get("status")),
        "reason": _safe_str(raw_bc.get("reason")),
        "compiler": compiler,
        "baseline_status": base_st,
        "patched_status": pat_st,
        "baseline_exit_code": base_ec,
        "patched_exit_code": pat_ec,
        "patched_stderr": pat_stderr,
    }


def _normalize_static_checks(raw_sc: Any) -> dict[str, Any]:
    if not isinstance(raw_sc, Mapping) or not raw_sc:
        return {}
    spv = (
        raw_sc.get("static_patch_validation")
        if isinstance(raw_sc.get("static_patch_validation"), Mapping)
        else {}
    )
    files = [f for f in _safe_list(spv.get("files")) if isinstance(f, Mapping)]
    languages = _safe_str_list(raw_sc.get("languages") or spv.get("languages"))
    if not languages and files:
        languages = sorted({_safe_str(f.get("language")) for f in files if _safe_str(f.get("language"))})
    parser = _safe_str(raw_sc.get("parser"))
    if not parser and files:
        parsers = [_safe_str(f.get("parser")) for f in files if _safe_str(f.get("parser"))]
        if parsers:
            parser = parsers[0]
    syntax_val = raw_sc.get("syntax_valid")
    if syntax_val is None and spv:
        syntax_val = spv.get("syntax_valid")
    if syntax_val is None and files:
        sv_vals = [f.get("syntax_valid") for f in files if isinstance(f.get("syntax_valid"), bool)]
        if sv_vals:
            syntax_val = all(sv_vals)
    fn_pres = raw_sc.get("function_names_preserved")
    if fn_pres is None and spv:
        fn_pres = spv.get("function_names_preserved")
    guard_det = raw_sc.get("guard_pattern_detected")
    if guard_det is None and spv:
        guard_det = spv.get("guard_pattern_detected")
    diags_raw = _safe_list(raw_sc.get("diagnostics"))
    if not diags_raw and files:
        for f in files:
            diags_raw.extend(_safe_list(f.get("issues")))
    diags = [_scrub_redacted(str(d)) for d in diags_raw if d is not None and str(d).strip()]
    patched_st = _safe_str(raw_sc.get("patched") or raw_sc.get("status"))
    return {
        "status": _safe_str(raw_sc.get("status") or patched_st),
        "baseline": _safe_str(raw_sc.get("baseline")),
        "patched": patched_st,
        "checks": _safe_str_list(raw_sc.get("checks")),
        "languages": languages,
        "parser": parser,
        "syntax_valid": syntax_val if isinstance(syntax_val, bool) else None,
        "function_names_preserved": fn_pres if isinstance(fn_pres, bool) else None,
        "guard_pattern_detected": guard_det if isinstance(guard_det, bool) else None,
        "diagnostics": diags[:20],
    }


def _normalize_semantic_assessment(raw_sem: Any) -> dict[str, Any] | None:
    if not isinstance(raw_sem, Mapping) or not raw_sem:
        return None
    inner = raw_sem.get("assessment") if isinstance(raw_sem.get("assessment"), Mapping) else raw_sem
    ev_ids = _safe_str_list(inner.get("evidence_ids"))
    ev_cnt = _safe_int(inner.get("evidence_count"), len(ev_ids))
    decision = _safe_str(inner.get("decision"))
    reason = _safe_str(inner.get("reason"))
    concerns = _safe_str_list(inner.get("residual_concerns"))
    if not decision and not reason and not concerns:
        return None
    return {
        "decision": decision,
        "reason": reason,
        "residual_concerns": concerns,
        "evidence_count": ev_cnt,
        "evidence_ids": ev_ids,
    }


def _normalize_validation_gate_checks(raw_gates: Any) -> dict[str, dict[str, str]]:
    if not isinstance(raw_gates, Mapping):
        return {}
    out: dict[str, dict[str, str]] = {}
    for gname, gval in raw_gates.items():
        gk = _safe_str(gname).strip()
        if not gk:
            continue
        if isinstance(gval, Mapping):
            out[gk] = {
                "status": _safe_str(gval.get("status"), "unknown"),
                "reason": _safe_str(gval.get("reason"), ""),
            }
        elif isinstance(gval, str):
            out[gk] = {"status": _scrub_redacted(gval), "reason": ""}
    return out


def _normalize_evidence_preview(raw_ev: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in _safe_list(raw_ev):
        if isinstance(item, Mapping):
            out.append(
                {
                    "relation_id": _safe_str(item.get("relation_id") or item.get("id")),
                    "locator": _safe_str(item.get("locator") or item.get("location")),
                    "predicate": _safe_str(item.get("predicate") or item.get("summary")),
                    "kind": _safe_str(item.get("kind") or item.get("source")),
                    "admissibility": _safe_str(item.get("admissibility")),
                }
            )
    return out


def _normalize_attack_chains(raw_chains: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in _safe_list(raw_chains):
        if isinstance(item, Mapping):
            out.append(
                {
                    "chain_id": _safe_str(item.get("chain_id") or item.get("id")),
                    "status": _safe_str(item.get("status")),
                    "disposition": _safe_str(item.get("disposition")),
                    "composed_severity": _safe_str(item.get("composed_severity") or item.get("severity")),
                    "objective": _safe_str(item.get("objective") or item.get("title") or item.get("summary")),
                    "component_claim_ids": _safe_str_list(item.get("component_claim_ids") or item.get("claim_ids")),
                }
            )
        elif isinstance(item, str) and item.strip():
            out.append(
                {
                    "chain_id": _scrub_redacted(item.strip()),
                    "status": "",
                    "disposition": "",
                    "composed_severity": "",
                    "objective": "",
                    "component_claim_ids": [],
                }
            )
    return out


def _prepare_enriched_findings(
    findings_bundle: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Normalize and enrich all unified finding records with proof tier & clean judge metadata."""
    enriched: list[dict[str, Any]] = []
    tier_counts: Counter[str] = Counter()

    raw_findings = _safe_list(findings_bundle.get("findings"))
    for idx, raw in enumerate(raw_findings, 1):
        if not isinstance(raw, Mapping):
            continue
        jv, jrat, jdis = _parse_judge_field(
            raw.get("judge_verdict"),
            raw.get("judge_rationale"),
            raw.get("judge_disagrees"),
        )
        triage_status = _safe_str(raw.get("triage_status"), "unclear").strip().lower()
        diff_obj = _normalize_diff(raw.get("diff"))
        has_patch = bool(raw.get("has_patch")) or bool(diff_obj["files"])

        is_actionable = triage_status == "real_issue" or has_patch
        if is_actionable:
            tier = _classify_proof_tier({**raw, "has_patch": has_patch}, jv)
            tier_rank = TIER_META[tier]["rank"]
            tier_counts[tier] += 1
            triage_bucket = "real_issue"
        elif triage_status == "not_an_issue":
            tier = "DISMISSED"
            tier_rank = 8
            triage_bucket = "not_an_issue"
        else:
            tier = "UNCLEAR"
            tier_rank = 9
            triage_bucket = "unclear"

        sev = _safe_str(raw.get("severity"), "unrated").strip().lower() or "unrated"
        val_status = _safe_str(raw.get("validation_status"), "none").strip() or "none"
        poc_status = _safe_str(raw.get("poc_status"), "none").strip() or "none"
        title = _safe_str(raw.get("title"), "Untitled finding")
        short_title = _safe_str(raw.get("short_title")) or (
            title if len(title) <= 92 else title[:89] + "..."
        )
        file_path = _safe_str(raw.get("file_path"), "")
        line_num = _safe_int(raw.get("line"), 0)
        primary_location = _safe_str(raw.get("primary_location")) or (
            f"{file_path}:{line_num}" if file_path and line_num else (file_path or "unknown")
        )
        ticket_id = _safe_str(raw.get("ticket_id")) or f"DEV-{idx:03d}"
        claim_id = _safe_str(raw.get("claim_id")) or ticket_id
        short_id = _safe_str(raw.get("short_id")) or claim_id[:12]

        poc_snippet = _safe_str(raw.get("poc_code_snippet"), "")
        poc_standalone = _safe_str(raw.get("poc_standalone_code"), "")
        poc_standalone_fn = _safe_str(raw.get("poc_standalone_filename"), "")
        poc_code = _safe_str(raw.get("poc_code"), "") or poc_snippet or poc_standalone
        poc_code_fn = _safe_str(raw.get("poc_code_filename"), "") or (
            poc_standalone_fn if not raw.get("poc_code") and not poc_snippet else ""
        )
        if not poc_snippet and poc_code:
            poc_snippet = poc_code[:8000]
        has_poc_code = (
            bool(raw.get("has_poc_code"))
            or bool(poc_code.strip())
            or bool(poc_standalone.strip())
        )
        poc_compile_reason = _safe_str(raw.get("poc_compile_reason")) or _safe_str(
            raw.get("poc_reason")
        )

        rec = dict(raw)
        rec.update(
            {
                "ticket_id": ticket_id,
                "short_id": short_id,
                "claim_id": claim_id,
                "title": title,
                "short_title": short_title,
                "file_path": file_path,
                "line": line_num,
                "primary_location": primary_location,
                "component": _safe_str(raw.get("component"), "unclassified"),
                "language": _safe_str(raw.get("language"), "unknown"),
                "severity": sev,
                "severity_label": _sev_display(sev),
                "severity_color": _safe_color(
                    raw.get("severity_color"), SEV_COLORS.get(sev, PALETTE["slate_muted"])
                ),
                "ship_block_status": _safe_str(raw.get("ship_block_status"), ""),
                "ship_block_reasons": _safe_str_list(raw.get("ship_block_reasons")),
                "technical_severity_floor": _safe_str(raw.get("technical_severity_floor"), ""),
                "cwe_id": _safe_str(raw.get("cwe_id"), "Unmapped") or "Unmapped",
                "asvs_sections": _safe_str_list(raw.get("asvs_sections")),
                "asvs_titles": _safe_str_list(raw.get("asvs_titles")),
                "affected_symbols": _safe_str_list(raw.get("affected_symbols")),
                "affected_locations": _safe_str_list(raw.get("affected_locations")),
                "affected_interfaces": raw.get("affected_interfaces"),
                "deployment_prerequisites": raw.get("deployment_prerequisites"),
                "overlap_tag": _safe_str(raw.get("overlap_tag"), "Blind-Only"),
                "lane": _safe_str(raw.get("lane"), "unknown"),
                "triage_status": triage_status,
                "triage_label": _safe_str(raw.get("triage_label"), triage_status),
                "triage_bucket": triage_bucket,
                "tier": tier,
                "tier_rank": tier_rank,
                "adjudicated_state": _safe_str(raw.get("adjudicated_state"), ""),
                "proposing_team": _safe_str(raw.get("proposing_team"), ""),
                "review_area": _safe_str(raw.get("review_area"), ""),
                "finding_package_id": _safe_str(raw.get("finding_package_id"), ""),
                "summary": _safe_str(raw.get("summary"), ""),
                "rationale": _safe_str(raw.get("rationale"), ""),
                "direct_evidence_count": _safe_int(raw.get("direct_evidence_count"), 0),
                "analyst_evidence_count": _safe_int(raw.get("analyst_evidence_count"), 0),
                "evidence_preview": _normalize_evidence_preview(raw.get("evidence_preview")),
                "attack_chains": _normalize_attack_chains(raw.get("attack_chains")),
                "cited_labels": _safe_str_list(raw.get("cited_labels")),
                "cited_summary": _safe_str(raw.get("cited_summary"), ""),
                "sast_tools": _safe_str_list(raw.get("sast_tools")),
                "sast_rules": _safe_str_list(raw.get("sast_rules")),
                "red_statement": _safe_str(raw.get("red_statement"), ""),
                "blue_stance": _safe_str(raw.get("blue_stance"), ""),
                "blue_challenge": _safe_str(raw.get("blue_challenge"), ""),
                "blue_rationale": _safe_str(raw.get("blue_rationale"), ""),
                "verifier_stance": _safe_str(raw.get("verifier_stance"), ""),
                "verifier_rationale": _safe_str(raw.get("verifier_rationale"), ""),
                "verifier_independent": bool(raw.get("verifier_independent")),
                "judge_verdict": jv,
                "judge_rationale": jrat,
                "judge_disagrees": jdis,
                "has_patch": has_patch,
                "patch_altered": has_patch and holds_hidden_part("\n".join(
                    str(line) for file in diff_obj["files"] for hunk in file.get("hunks") or ()
                    for line in hunk.get("diff_lines") or ())),
                "diff": diff_obj,
                "remediation_status": _safe_str(raw.get("remediation_status"), "none"),
                "remediation_reason": _safe_str(raw.get("remediation_reason"), ""),
                "violated_invariant": _safe_str(raw.get("violated_invariant"), ""),
                "corrected_invariant": _safe_str(raw.get("corrected_invariant"), ""),
                "validation_status": val_status,
                "validation_label": _safe_str(
                    raw.get("validation_label"), VAL_LABELS.get(val_status, val_status)
                ),
                "validation_color": _safe_color(
                    raw.get("validation_color"),
                    VAL_COLORS.get(val_status, PALETTE["slate_muted"]),
                ),
                "validation_reason": _safe_str(raw.get("validation_reason"), ""),
                "build_comparison": _normalize_build_comparison(raw.get("build_comparison")),
                "static_checks": _normalize_static_checks(raw.get("static_checks")),
                "semantic_assessment": _normalize_semantic_assessment(raw.get("semantic_assessment")),
                "validation_gate_checks": _normalize_validation_gate_checks(
                    raw.get("validation_gate_checks")
                ),
                "poc_status": poc_status,
                "poc_label": _safe_str(
                    raw.get("poc_label"), POC_LABELS.get(poc_status, poc_status)
                ),
                "poc_color": _safe_color(
                    raw.get("poc_color"),
                    POC_COLORS.get(poc_status, PALETTE["slate_muted"]),
                ),
                "poc_execution": _safe_str(raw.get("poc_execution"))
                or ("not_performed_by_policy" if poc_status != "none" else ""),
                "poc_reason": _safe_str(raw.get("poc_reason"), ""),
                "poc_compile_reason": poc_compile_reason,
                "poc_policy_verdict": _safe_str(raw.get("poc_policy_verdict"), ""),
                "poc_policy_violations": _safe_str_list(raw.get("poc_policy_violations")),
                "poc_omitted_by_budget": bool(raw.get("poc_omitted_by_budget")),
                "poc_description": _safe_str(raw.get("poc_description"), ""),
                "poc_readme": _safe_str(raw.get("poc_readme"), ""),
                "has_poc_code": has_poc_code,
                "poc_altered": holds_hidden_part(poc_code),
                "poc_standalone_altered": holds_hidden_part(poc_standalone),
                "poc_command_altered": holds_hidden_part(_safe_str(raw.get("poc_one_line_command"), "")),
                "poc_code": poc_code,
                "poc_code_filename": poc_code_fn,
                "poc_code_snippet": poc_snippet,
                "poc_standalone_code": poc_standalone,
                "poc_standalone_filename": poc_standalone_fn,
                "poc_one_line_command": _safe_str(raw.get("poc_one_line_command"), ""),
                "poc_entrypoint": _safe_str(raw.get("poc_entrypoint"), ""),
                "poc_control_entrypoint": _safe_str(raw.get("poc_control_entrypoint"), ""),
                "story_points": _safe_int(raw.get("story_points"), 0),
                "effort_label": _safe_str(raw.get("effort_label"), "Standard"),
            }
        )
        enriched.append(rec)

    enriched.sort(
        key=lambda r: (
            r["tier_rank"],
            0
            if r["poc_status"] == "compile_verified"
            else (1 if r["poc_status"] == "artifact_generated" else (2 if r["has_poc_code"] else 3)),
            0 if r["has_patch"] else 1,
            SEV_RANK.get(r["severity"], 9),
            r["ticket_id"],
        )
    )
    return enriched, {t: tier_counts.get(t, 0) for t in TIER_ORDER}

def _normalize_summary(
    raw_summary: Any,
    enriched: list[dict[str, Any]],
    components: list[dict[str, Any]],
    hotspots: list[dict[str, Any]],
    attack_chains: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    s = raw_summary if isinstance(raw_summary, Mapping) else {}
    actionable = [r for r in enriched if r["triage_bucket"] == "real_issue"]
    dismissed = [r for r in enriched if r["triage_bucket"] == "not_an_issue"]
    unclear = [r for r in enriched if r["triage_bucket"] == "unclear"]

    build_checked = _safe_int(
        s.get("build_checked"),
        sum(1 for r in actionable if r["validation_status"] == "build_checked"),
    )
    static_checked = _safe_int(
        s.get("static_checked"),
        sum(1 for r in actionable if r["validation_status"] == "static_checked"),
    )
    manual_validation = _safe_int(
        s.get("manual_validation"),
        sum(
            1
            for r in actionable
            if r["validation_status"] == "manual_validation_required"
        ),
    )
    rejected_or_inconclusive = _safe_int(
        s.get("rejected_or_inconclusive"),
        sum(
            1
            for r in actionable
            if r["validation_status"] in ("rejected", "inconclusive")
        ),
    )
    validated_patches = _safe_int(
        s.get("validated_patches"), build_checked + static_checked
    )
    patches_with_diff = _safe_int(
        s.get("patches_with_diff"), sum(1 for r in actionable if r["has_patch"])
    )
    remediation_plans = _safe_int(
        s.get("remediation_plans"),
        build_checked + static_checked + manual_validation + rejected_or_inconclusive,
    )
    actionable_count = _safe_int(s.get("actionable_count"), len(actionable))
    if actionable:
        manual_validation_patched = sum(
            1
            for r in actionable
            if r["validation_status"] == "manual_validation_required" and r["has_patch"]
        )
        no_patch_count = sum(1 for r in actionable if not r["has_patch"])
        ship_blocking_count = sum(
            1 for r in actionable if r.get("ship_block_status") == "ship_blocking"
        )
    else:
        manual_validation_patched = max(
            0, patches_with_diff - validated_patches - rejected_or_inconclusive
        )
        no_patch_count = max(0, actionable_count - patches_with_diff)
        ship_blocking_count = _safe_int(s.get("ship_blocking_count"), 0)

    poc_candidates = _safe_int(
        s.get("poc_candidates"),
        sum(1 for r in actionable if r["poc_status"] != "none"),
    )
    poc_compile_verified = _safe_int(
        s.get("poc_compile_verified"),
        sum(1 for r in actionable if r["poc_status"] == "compile_verified"),
    )
    poc_artifact_generated = _safe_int(
        s.get("poc_artifact_generated"),
        sum(1 for r in actionable if r["poc_status"] == "artifact_generated"),
    )
    poc_with_code = max(
        _safe_int(s.get("poc_with_code"), 0),
        sum(1 for r in actionable if r["has_poc_code"]),
    )

    unique_files = _safe_int(
        s.get("unique_files"),
        len(hotspots)
        if hotspots
        else len({r["file_path"] for r in actionable if r["file_path"]}),
    )
    unique_components = _safe_int(
        s.get("unique_components"),
        len(components)
        if components
        else len({r["component"] for r in actionable if r["component"]}),
    )
    unique_cwes = _safe_int(
        s.get("unique_cwes"),
        len({r["cwe_id"] for r in actionable if r["cwe_id"] and r["cwe_id"] != "Unmapped"}),
    )
    unique_asvs = _safe_int(
        s.get("unique_asvs"),
        len({sec for r in actionable for sec in r["asvs_sections"]}),
    )
    chains_cnt = _safe_int(
        s.get("attack_chains_count"),
        len(attack_chains) if attack_chains else 0,
    )
    if chains_cnt == 0 and attack_chains:
        chains_cnt = len(attack_chains)

    return {
        "run_id": _scrub_inline_urls(_safe_str(s.get("run_id"), "unknown")) or "unknown",
        "target_repo": _scrub_inline_urls(_safe_str(s.get("target_repo"), "unknown"))
        or "unknown",
        **revision_from_fields(s).report_fields(),
        "profile": _scrub_inline_urls(_safe_str(s.get("profile"), "default"))
        or "default",
        "total_unified_records": _safe_int(
            s.get("total_unified_records"), len(enriched)
        ),
        "actionable_count": actionable_count,
        "dismissed_count": _safe_int(s.get("dismissed_count"), len(dismissed)),
        "unclear_count": _safe_int(s.get("unclear_count"), len(unclear)),
        "critical_count": _safe_int(
            s.get("critical_count"),
            sum(1 for r in actionable if r["severity"] == "critical"),
        ),
        "high_count": _safe_int(
            s.get("high_count"),
            sum(1 for r in actionable if r["severity"] == "high"),
        ),
        "medium_count": _safe_int(
            s.get("medium_count"),
            sum(1 for r in actionable if r["severity"] == "medium"),
        ),
        "low_count": _safe_int(
            s.get("low_count"),
            sum(1 for r in actionable if r["severity"] == "low"),
        ),
        "unrated_count": _safe_int(
            s.get("unrated_count"),
            sum(1 for r in actionable if r["severity"] == "unrated"),
        ),
        "ship_blocking_count": ship_blocking_count,
        "remediation_plans": remediation_plans,
        "patches_with_diff": patches_with_diff,
        "validated_patches": validated_patches,
        "build_checked": build_checked,
        "static_checked": static_checked,
        "manual_validation": manual_validation,
        "manual_validation_patched": manual_validation_patched,
        "no_patch_count": no_patch_count,
        "rejected_or_inconclusive": rejected_or_inconclusive,
        "poc_candidates": poc_candidates,
        "poc_compile_verified": poc_compile_verified,
        "poc_artifact_generated": poc_artifact_generated,
        "poc_with_code": poc_with_code,
        "blind_only_count": _safe_int(
            s.get("blind_only_count"),
            sum(1 for r in actionable if r["overlap_tag"] == "Blind-Only"),
        ),
        "sast_corroborated_count": _safe_int(
            s.get("sast_corroborated_count"),
            sum(1 for r in actionable if r["overlap_tag"] == "SAST-Corroborated"),
        ),
        "sast_lead_count": _safe_int(
            s.get("sast_lead_count"),
            sum(1 for r in actionable if r["overlap_tag"] == "SAST Lead"),
        ),
        "unique_files": unique_files,
        "unique_components": unique_components,
        "unique_cwes": unique_cwes,
        "unique_asvs": unique_asvs,
        "total_story_points": _safe_int(
            s.get("total_story_points"),
            sum(r["story_points"] for r in actionable),
        ),
        "attack_chains_count": chains_cnt,
    }


def _normalize_components(raw_components: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for c in _safe_list(raw_components):
        if not isinstance(c, Mapping):
            continue
        out.append(
            {
                "component": _safe_str(c.get("component"), "unclassified"),
                "total": _safe_int(c.get("total"), 0),
                "critical": _safe_int(c.get("critical"), 0),
                "high": _safe_int(c.get("high"), 0),
                "validated_patches": _safe_int(c.get("validated_patches"), 0),
                "blind_only": _safe_int(c.get("blind_only"), 0),
                "files": _safe_str_list(c.get("files")),
                "poc_compile_verified": _safe_int(c.get("poc_compile_verified"), 0),
                "story_points": _safe_int(c.get("story_points"), 0),
            }
        )
    return out


def _normalize_hotspots(raw_hotspots: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for h in _safe_list(raw_hotspots):
        if not isinstance(h, Mapping):
            continue
        out.append(
            {
                "file_path": _safe_str(h.get("file_path"), "unknown"),
                "count": _safe_int(h.get("count"), 0),
                "component": _safe_str(h.get("component"), "unclassified"),
                "language": _safe_str(h.get("language"), "unknown"),
                "validated": _safe_int(h.get("validated"), 0),
                "critical": _safe_int(h.get("critical"), 0),
                "high": _safe_int(h.get("high"), 0),
                "poc_verified": _safe_int(h.get("poc_verified"), 0),
                "cwes": _safe_str_list(h.get("cwes")),
            }
        )
    return out


def _derive_poc_execution_policy(
    enriched: list[dict[str, Any]], summary: Mapping[str, Any]
) -> str:
    policies = [
        r["poc_execution"]
        for r in enriched
        if r.get("triage_bucket") == "real_issue" and r.get("poc_execution")
    ]
    if policies:
        top_policy = Counter(policies).most_common(1)[0][0]
        return _scrub_inline_urls(top_policy)
    if _safe_int(summary.get("poc_candidates"), 0) > 0:
        return "not_performed_by_policy"
    return "none"


def _build_tier_stratification_svg(
    summary: Mapping[str, Any],
    tier_counts: Mapping[str, int],
    poc_policy: str,
) -> str:
    actual_total = sum(tier_counts.get(tk, 0) for tk in TIER_ORDER)
    denom = max(1, actual_total)
    W, H = 1120, 246
    x0 = 20.0
    bar_w = float(W - 40)

    t12 = tier_counts.get("T1", 0) + tier_counts.get("T2", 0)
    t12_pct = (100.0 * t12 / actual_total) if actual_total > 0 else 0.0

    parts: list[str] = [
        f'<svg id="tier-strat-svg" viewBox="0 0 {W} {H}" width="100%" '
        'role="img" aria-label="4-Tier Proof Strength Stratification and Patch Validation Receipt Custody">',
        f"<title>4-Tier Proof Strength Stratification and Patch Validation Receipt Custody across {actual_total} Actionable Findings</title>",
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="8" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1"/>',
    ]

    parts.append(
        f'<text x="{x0:.0f}" y="24" font-family="ui-monospace, monospace" font-size="11" font-weight="700" fill="#0F172A">'
        f"A. 4-TIER PROOF STRENGTH STRATIFICATION (N = {actual_total} ACTIONABLE FINDINGS · ORDERED BY EMPIRICAL PROOF)</text>"
    )
    parts.append(
        f'<text x="{W - 20}" y="24" text-anchor="end" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" fill="#115E59">'
        f"T1 + T2 DROP-IN VALIDATED: {t12} ({t12_pct:.1f}%)</text>"
    )

    by = 34.0
    bh = 34.0
    if actual_total == 0:
        parts.append(
            f'<rect x="{x0:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="4" fill="#F1F5F9" stroke="#CBD5E1" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x0 + bar_w / 2:.1f}" y="{by + 21:.1f}" text-anchor="middle" '
            'font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" fill="#64748B">'
            "No actionable findings recorded for this run yet</text>"
        )
    else:
        cx = x0
        for tk in TIER_ORDER:
            cnt = tier_counts.get(tk, 0)
            if cnt <= 0:
                continue
            pct = 100.0 * cnt / denom
            sw = (cnt / denom) * bar_w
            col = TIER_META[tk]["color"]
            parts.append(
                f'<g class="svg-tier-seg" data-select-tier="{tk}" style="cursor:pointer;">'
            )
            parts.append(
                f'<rect x="{cx:.1f}" y="{by:.1f}" width="{max(2.0, sw - 2.0):.1f}" height="{bh:.1f}" rx="4" fill="{col}">'
                f'<title>{esc(TIER_META[tk]["short"])}: {cnt} findings ({pct:.1f}%) — click to filter Workbench</title></rect>'
            )
            if sw >= 140:
                parts.append(
                    f'<text x="{cx + sw / 2:.1f}" y="{by + 21:.1f}" text-anchor="middle" '
                    'font-family="ui-monospace, monospace" font-size="11" font-weight="700" fill="#FFFFFF">'
                    f"{tk}: {cnt} ({pct:.1f}%)</text>"
                )
            elif sw >= 54:
                parts.append(
                    f'<text x="{cx + sw / 2:.1f}" y="{by + 21:.1f}" text-anchor="middle" '
                    'font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" fill="#FFFFFF">'
                    f"{tk}: {cnt}</text>"
                )
            parts.append("</g>")
            cx += sw

    t2_build = max(0, _safe_int(summary.get("build_checked"), 0) - tier_counts.get("T1", 0))
    static_chk = _safe_int(summary.get("static_checked"), 0)
    legend_a = [
        (
            "T1",
            f"T1 Gold Proof: {tier_counts.get('T1', 0)} ({(100.0 * tier_counts.get('T1', 0) / actual_total) if actual_total else 0.0:.1f}%)",
            "Compile-Verified PoC + Build Patch",
        ),
        (
            "T2",
            f"T2 Verified Patch: {tier_counts.get('T2', 0)} ({(100.0 * tier_counts.get('T2', 0) / actual_total) if actual_total else 0.0:.1f}%)",
            f"Build/Static Checked ({t2_build}B + {static_chk}S)",
        ),
        (
            "T3",
            f"T3 PoC / Confirmed: {tier_counts.get('T3', 0)} ({(100.0 * tier_counts.get('T3', 0) / actual_total) if actual_total else 0.0:.1f}%)",
            "Compiled/Generated PoC or Judge/Patch",
        ),
        (
            "T4",
            f"T4 Rework / Design: {tier_counts.get('T4', 0)} ({(100.0 * tier_counts.get('T4', 0) / actual_total) if actual_total else 0.0:.1f}%)",
            "Rejected / Inconclusive / Manual",
        ),
    ]
    for i, (tk, lbl, sub) in enumerate(legend_a):
        lx = 20 + i * 272
        col = TIER_META[tk]["color"]
        parts.append(
            f'<g class="svg-tier-seg" data-select-tier="{tk}" style="cursor:pointer;">'
        )
        parts.append(
            f'<rect x="{lx}" y="80" width="10" height="10" rx="2" fill="{col}"/>'
        )
        parts.append(
            f'<text x="{lx + 15}" y="89" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" fill="#0F172A">{esc(lbl)}</text>'
        )
        parts.append(
            f'<text x="{lx + 15}" y="104" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="10" fill="#475569">{esc(sub)}</text>'
        )
        parts.append("</g>")

    parts.append(
        f'<line x1="20" y1="120" x2="{W - 20}" y2="120" stroke="#E2E8F0" stroke-width="1"/>'
    )

    build_cnt = _safe_int(summary.get("build_checked"), 0)
    manual_patch_cnt = _safe_int(
        summary.get("manual_validation_patched"),
        _safe_int(summary.get("manual_validation"), 0),
    )
    rej_cnt = _safe_int(summary.get("rejected_or_inconclusive"), 0)
    patches_diff_cnt = _safe_int(summary.get("patches_with_diff"), 0)
    no_patch_cnt = _safe_int(
        summary.get("no_patch_count"),
        max(0, actual_total - (build_cnt + static_chk + manual_patch_cnt + rej_cnt)),
    )
    val_buckets = [
        ("build_checked", "Build Checked", build_cnt, PALETTE["green"]),
        ("static_checked", "Static Checked", static_chk, PALETTE["teal"]),
        ("manual_with_patch", "Manual Val (Patch)", manual_patch_cnt, PALETTE["amber"]),
        ("rejected_or_inconclusive", "Rejected / Inconc.", rej_cnt, PALETTE["red"]),
        ("no_patch", "No Patch / Design", no_patch_cnt, PALETTE["slate_muted"]),
    ]
    rem_plans = _safe_int(summary.get("remediation_plans"), 0)
    poc_code_cnt = _safe_int(summary.get("poc_with_code"), 0)
    policy_short = poc_policy.upper()[:32]
    parts.append(
        f'<text x="{x0:.0f}" y="142" font-family="ui-monospace, monospace" font-size="11" font-weight="700" fill="#0F172A">'
        f"B. PATCH VALIDATION CUSTODY ({patches_diff_cnt} PATCH DIFFS + {no_patch_cnt} NO PATCH · {rem_plans} RECEIPTS)</text>"
    )
    parts.append(
        f'<text x="{W - 20}" y="142" text-anchor="end" font-family="ui-monospace, monospace" font-size="10.2" font-weight="700" fill="#0369A1">'
        f"POC EXECUTION POLICY: {esc(policy_short)} ({poc_code_cnt} CODE FILES)</text>"
    )

    by2 = 152.0
    bh2 = 28.0
    val_total = sum(cnt for _k, _l, cnt, _c in val_buckets)
    if val_total == 0:
        parts.append(
            f'<rect x="{x0:.1f}" y="{by2:.1f}" width="{bar_w:.1f}" height="{bh2:.1f}" rx="3.5" fill="#F1F5F9" stroke="#CBD5E1" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x0 + bar_w / 2:.1f}" y="{by2 + 17.5:.1f}" text-anchor="middle" '
            'font-family="ui-monospace, monospace" font-size="10" font-weight="700" fill="#64748B">'
            "No validation receipts recorded for this run yet</text>"
        )
    else:
        cx2 = x0
        for key, lbl, cnt, col in val_buckets:
            if cnt <= 0:
                continue
            pct = 100.0 * cnt / val_total
            sw = (cnt / val_total) * bar_w
            parts.append(
                f'<g class="svg-val-seg" data-select-val="{key}" style="cursor:pointer;">'
            )
            parts.append(
                f'<rect x="{cx2:.1f}" y="{by2:.1f}" width="{max(2.0, sw - 2.0):.1f}" height="{bh2:.1f}" rx="3.5" fill="{col}">'
                f'<title>{esc(lbl)}: {cnt} ({pct:.1f}%) — click to filter Workbench</title></rect>'
            )
            if sw >= 170:
                parts.append(
                    f'<text x="{cx2 + sw / 2:.1f}" y="{by2 + 17.5:.1f}" text-anchor="middle" '
                    'font-family="ui-monospace, monospace" font-size="9.5" font-weight="700" fill="#FFFFFF">'
                    f"{esc(lbl)}: {cnt} ({pct:.1f}%)</text>"
                )
            elif sw >= 56:
                parts.append(
                    f'<text x="{cx2 + sw / 2:.1f}" y="{by2 + 17.5:.1f}" text-anchor="middle" '
                    'font-family="ui-monospace, monospace" font-size="10" font-weight="700" fill="#FFFFFF">'
                    f"{cnt}</text>"
                )
            parts.append("</g>")
            cx2 += sw

    for i, (key, lbl, cnt, col) in enumerate(val_buckets):
        lx = 20 + i * 216
        pct = (100.0 * cnt / val_total) if val_total else 0.0
        parts.append(
            f'<g class="svg-val-seg" data-select-val="{key}" style="cursor:pointer;">'
        )
        parts.append(
            f'<rect x="{lx}" y="194" width="9" height="9" rx="2" fill="{col}"/>'
        )
        parts.append(
            f'<text x="{lx + 14}" y="202" font-family="ui-monospace, monospace" font-size="9.8" font-weight="700" fill="#0F172A">'
            f"{esc(lbl)}</text>"
        )
        parts.append(
            f'<text x="{lx + 14}" y="216" font-family="ui-monospace, monospace" font-size="9.5" fill="#475569">'
            f"{cnt} findings ({pct:.1f}%)</text>"
        )
        parts.append("</g>")

    parts.append(
        '<text x="20" y="236" font-family="ui-monospace, monospace" font-size="9.3" fill="#64748B">'
        "Click any Proof Tier segment, Validation Receipt segment, or Tier Card below to filter the §02 IDE Split-Pane Workbench immediately.</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)

_WORKBENCH_CSS = r"""
:root {
  --bg: #F8FAFC;
  --surface: #FFFFFF;
  --surface-alt: #F1F5F9;
  --ink: #0F172A;
  --ink-2: #334155;
  --muted: #64748B;
  --rule: #E2E8F0;
  --border: #CBD5E1;
  --teal: #0F766E;
  --teal-dark: #115E59;
  --teal-eyebrow: #5EEAD4;
  --teal-tint: #F0FDFA;
  --green: #15803D;
  --green-tint: #F0FDF4;
  --amber: #B45309;
  --amber-tint: #FFFBEB;
  --red: #B91C1C;
  --red-accent: #DC2626;
  --red-tint: #FEF2F2;
  --purple: #6D28D9;
  --purple-tint: #F5F3FF;
  --sky: #0369A1;
  --sky-tint: #F0F9FF;
  --cobalt: #1D4ED8;
  --cobalt-tint: #EFF6FF;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-serif: Georgia, "Times New Roman", serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}

*, *::before, *::after { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 13.5px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.mono { font-family: var(--font-mono); }
.muted { color: var(--muted); }
.hidden { display: none !important; }
code {
  font-family: var(--font-mono);
  font-size: 0.88em;
  background: #F1F5F9;
  color: #0F172A;
  padding: 1px 5px;
  border-radius: 4px;
}

/* Dark PoC and Diff blocks explicitly override global `code` background & color */
.poc-code pre,
.poc-code code,
.poc-box pre,
.poc-box code,
.diff-code pre,
.diff-code code,
.diff-dark pre,
.diff-dark code,
.code-pre,
.code-pre code,
.raw-json-pre,
.raw-json-pre code {
  background: transparent !important;
  color: #E2E8F0;
  padding: 0;
  border-radius: 0;
  font-size: 11px;
}

/* Page Shell: Canonical 225px Sticky Left Document Outline Rail + Main Column */
.app-shell {
  max-width: 1720px;
  margin: 0 auto;
  padding: 18px 20px 56px;
  display: grid;
  grid-template-columns: 225px minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}

/* Sticky Left Document Outline Rail */
.doc-rail {
  position: sticky;
  top: 16px;
  background: var(--surface);
  border: 1px solid var(--rule);
  border-radius: 12px;
  padding: 14px 12px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
}
.rail-eyebrow {
  font-family: var(--font-mono);
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: var(--teal);
  background: var(--teal-tint);
  border: 1px solid #99F6E4;
  border-radius: 5px;
  padding: 3px 7px;
  display: inline-block;
  margin-bottom: 8px;
}
.rail-title {
  font-size: 13px;
  font-weight: 800;
  color: var(--ink);
  margin-bottom: 8px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--rule);
}
.rail-nav { display: flex; flex-direction: column; gap: 2px; }
.rail-link {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border-left: 3px solid transparent;
  border-radius: 0 6px 6px 0;
  text-decoration: none;
  color: var(--ink-2);
  font-size: 12px;
  font-weight: 500;
  transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
}
.rail-link:hover { background: #F8FAFC; color: var(--ink); }
.rail-link.active {
  border-left-color: var(--teal);
  background: var(--teal-tint);
  color: var(--teal-dark);
  font-weight: 700;
}
.rail-num { font-family: var(--font-mono); font-size: 10.5px; color: var(--muted); min-width: 18px; }
.rail-link.active .rail-num { color: var(--teal); font-weight: 700; }

.rail-facts {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.rail-facts-hdr {
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--muted);
  margin-bottom: 2px;
}
.rf-row { display: flex; justify-content: space-between; align-items: center; font-size: 11.2px; gap: 6px; }
.rf-k { color: var(--muted); }
.rf-v { font-weight: 700; color: var(--ink); }
.rf-green { color: var(--green); }
.rf-teal { color: var(--teal-dark); }
.rf-sky { color: var(--sky); }
.rf-pill-teal {
  background: var(--teal-tint);
  color: var(--teal-dark);
  border: 1px solid #5EEAD4;
  border-radius: 999px;
  padding: 1px 7px;
  font-size: 10.2px;
  font-weight: 700;
}
.rail-actions {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.btn-print {
  width: 100%;
  padding: 8px 10px;
  border-radius: 7px;
  border: 1px solid var(--teal);
  background: var(--teal);
  color: #FFFFFF;
  font-weight: 700;
  font-size: 12px;
  cursor: pointer;
}
.btn-print:hover { background: var(--teal-dark); }
.btn-bundle {
  width: 100%;
  padding: 6px 10px;
  border-radius: 7px;
  border: 1px solid #0F172A;
  background: #0F172A;
  color: #5EEAD4;
  font-family: var(--font-mono);
  font-weight: 700;
  font-size: 11px;
  cursor: pointer;
}
.btn-bundle:hover { background: #1E293B; color: #FFFFFF; }
.rail-export-row { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
.btn-mini {
  padding: 5px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: #F8FAFC;
  color: var(--ink-2);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
}
.btn-mini:hover { background: #E2E8F0; color: var(--ink); }

/* Main Column & Section Blocks */
.doc-main { display: flex; flex-direction: column; gap: 18px; min-width: 0; }
.sec-block {
  background: var(--surface);
  border: 1px solid var(--rule);
  border-radius: 12px;
  padding: 18px 20px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
  scroll-margin-top: 16px;
}
.sec-hdr {
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  gap: 12px;
  margin-bottom: 14px;
  padding-bottom: 9px;
  border-bottom: 1px solid var(--rule);
  flex-wrap: wrap;
}
.sec-eyebrow {
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.08em;
  color: var(--teal);
  margin-bottom: 2px;
}
.sec-title { margin: 0; font-size: 17px; font-weight: 800; color: var(--ink); letter-spacing: -0.01em; }
.sec-note { font-size: 11.5px; color: var(--muted); }

/* Badges */
.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.02em;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-xs { padding: 1px 6px; font-size: 9.5px; }
.badge-green { background: var(--green-tint); color: var(--green); border-color: #86EFAC; }
.badge-teal { background: var(--teal-tint); color: var(--teal-dark); border-color: #5EEAD4; }
.badge-purple { background: var(--purple-tint); color: var(--purple); border-color: #C4B5FD; }
.badge-red { background: var(--red-tint); color: var(--red); border-color: #FCA5A5; }
.badge-amber { background: var(--amber-tint); color: var(--amber); border-color: #FCD34D; }
.badge-blue { background: var(--cobalt-tint); color: var(--cobalt); border-color: #93C5FD; }
.badge-sky { background: var(--sky-tint); color: var(--sky); border-color: #7DD3FC; }
.badge-slate { background: #F1F5F9; color: #475569; border-color: #CBD5E1; }

.tier-pill {
  display: inline-flex;
  align-items: center;
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 800;
  padding: 2px 8px;
  border-radius: 4px;
  color: #FFFFFF;
  letter-spacing: 0.03em;
  white-space: nowrap;
}
.tier-pill-xs { font-size: 9px; padding: 1px 5px; }
.tier-pill-T1 { background: #15803D; }
.tier-pill-T2 { background: #0F766E; }
.tier-pill-T3 { background: #0369A1; }
.tier-pill-T4 { background: #B91C1C; }
.tier-pill-DISMISSED { background: #64748B; }
.tier-pill-UNCLEAR { background: #B45309; }

/* §00 Slate-to-Teal Hero */
.hero-card {
  background: linear-gradient(115deg, #0F172A 0%, #1E293B 55%, #115E59 100%);
  color: #F8FAFC;
  border-radius: 14px;
  padding: 22px 24px 18px;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.16);
  scroll-margin-top: 16px;
}
.hero-eyebrow {
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.1em;
  color: #5EEAD4;
  margin-bottom: 5px;
}
.hero-title { margin: 0; font-size: 24px; font-weight: 800; letter-spacing: -0.02em; color: #FFFFFF; }
.hero-sub { margin: 7px 0 0; max-width: 1060px; font-size: 13px; color: #CBD5E1; }
.hero-sub strong { color: #FFFFFF; }
.hero-sub code { background: rgba(255, 255, 255, 0.12); color: #F8FAFC; padding: 1px 6px; }

.hero-pills {
  display: flex;
  justify-content: flex-start;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-top: 12px;
}
.hpill {
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  border: 1px solid rgba(255, 255, 255, 0.2);
  background: rgba(15, 23, 42, 0.45);
  color: #E2E8F0;
}
.hpill-primary { background: rgba(15, 118, 110, 0.55); border-color: #5EEAD4; color: #CCFBF1; }
.hpill-amber { background: rgba(180, 83, 9, 0.36); border-color: #FCD34D; color: #FEF3C7; }

.verdict-bar {
  margin-top: 13px;
  padding: 9px 14px;
  border-radius: 8px;
  background: rgba(15, 23, 42, 0.55);
  border: 1px solid rgba(94, 234, 212, 0.32);
  border-left: 4px solid #5EEAD4;
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 11.5px;
  font-weight: 700;
}
.vb-left { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.vb-tag {
  font-family: var(--font-mono);
  font-size: 9.8px;
  font-weight: 800;
  letter-spacing: 0.08em;
  background: #5EEAD4;
  color: #0F172A;
  padding: 2px 7px;
  border-radius: 4px;
}
.vb-teal { color: #5EEAD4; }
.vb-green { color: #86EFAC; }
.vb-amber { color: #FDE68A; }
.vb-sky { color: #7DD3FC; }
.vb-sep { color: rgba(255, 255, 255, 0.28); }
.vb-right { color: #94A3B8; font-weight: 600; font-size: 10.5px; }

.hero-kpis {
  margin-top: 13px;
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
}
.hkpi {
  background: rgba(255, 255, 255, 0.08);
  border: 1px solid rgba(255, 255, 255, 0.14);
  border-radius: 9px;
  padding: 9px 11px;
}
.hkpi-lbl { font-size: 9.5px; font-weight: 700; letter-spacing: 0.06em; color: #94A3B8; margin-bottom: 3px; }
.hkpi-val { font-size: 19px; font-weight: 800; color: #FFFFFF; line-height: 1.2; }
.hkpi-unit { font-size: 11.5px; font-weight: 600; color: #94A3B8; }
.hkpi-sub { font-size: 10px; color: #CBD5E1; margin-top: 3px; }
.hk-good { color: #86EFAC; font-weight: 700; }
.hk-warn { color: #FDE68A; font-weight: 700; }

/* §01 4-Tier Proof Strength Stratification */
.svg-panel {
  border: 1px solid var(--rule);
  border-radius: 10px;
  padding: 10px;
  background: #F8FAFC;
  overflow-x: auto;
}
.svg-panel svg { display: block; width: 100%; height: auto; }
.svg-tier-seg:hover rect,
.svg-val-seg:hover rect { opacity: 0.88; }

.tier-grid {
  margin-top: 13px;
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
.tier-card {
  appearance: none;
  text-align: left;
  background: var(--surface);
  border: 1.5px solid var(--border);
  border-top: 4px solid var(--tier-col);
  border-radius: 10px;
  padding: 13px 14px 12px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 6px;
  transition: transform 0.12s ease, box-shadow 0.14s ease, border-color 0.14s ease, background 0.14s ease;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
  font-family: var(--font-sans);
}
.tier-card:hover {
  transform: translateY(-2px);
  border-color: var(--tier-col);
  box-shadow: 0 6px 14px rgba(15, 23, 42, 0.09);
}
.tier-card.active-tier {
  background: var(--teal-tint);
  border-color: #0F766E;
  box-shadow: 0 0 0 2.5px #0F766E, 0 6px 16px rgba(15, 118, 110, 0.16);
}
.tier-card-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
.tier-tag {
  font-size: 9.8px;
  font-weight: 800;
  color: var(--tier-col);
  background: var(--tier-tint);
  border: 1px solid var(--tier-bdr);
  padding: 2px 7px;
  border-radius: 4px;
}
.tier-pct { font-size: 11px; font-weight: 700; color: var(--muted); }
.tier-card-num { font-size: 24px; font-weight: 800; color: var(--ink); line-height: 1.1; }
.tier-card-unit { font-size: 11.5px; font-weight: 500; color: var(--muted); }
.tier-card-title { font-size: 12.8px; font-weight: 800; color: var(--ink); line-height: 1.28; }
.tier-card-desc { margin: 0; font-size: 11.3px; color: var(--ink-2); line-height: 1.42; flex: 1; }
.tier-card-stats {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 10.2px;
  color: var(--muted);
  padding-top: 6px;
  border-top: 1px solid var(--rule);
}
.tier-card-stats strong { color: var(--ink); }
.tier-card-cta { font-size: 10.8px; font-weight: 800; color: var(--tier-col); margin-top: 2px; }
.tier-card.active-tier .tier-card-cta { color: #0F766E; }

/* Developer Session Progress Strip */
.session-progress-card {
  margin-top: 12px;
  padding: 10px 14px;
  border-radius: 10px;
  border: 1px solid var(--rule);
  background: #F8FAFC;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.sp-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}
.sp-title-wrap { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.sp-label { font-size: 12px; font-weight: 800; color: var(--ink); }
.sp-counter {
  font-family: var(--font-mono);
  font-size: 11.5px;
  font-weight: 800;
  color: var(--teal-dark);
  background: var(--teal-tint);
  border: 1px solid #99F6E4;
  border-radius: 999px;
  padding: 2px 10px;
}
.sp-substats { display: flex; align-items: center; gap: 10px; font-size: 11px; color: var(--muted); flex-wrap: wrap; }
.sp-track { width: 100%; height: 8px; border-radius: 999px; background: #E2E8F0; overflow: hidden; }
.sp-fill {
  height: 100%;
  width: 0%;
  background: linear-gradient(90deg, #0F766E 0%, #15803D 100%);
  border-radius: 999px;
  transition: width 0.25s ease;
}
.btn-reset-session {
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink-2);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
}
.btn-reset-session:hover { border-color: var(--red); color: var(--red); background: var(--red-tint); }

/* §02 IDE Split-Pane Workbench Toolbar */
.wb-toolbar {
  display: flex;
  flex-direction: column;
  gap: 9px;
  margin-bottom: 12px;
  padding: 11px 12px;
  border-radius: 10px;
  border: 1px solid var(--rule);
  background: #F8FAFC;
}
.wbt-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.triage-seg {
  display: inline-flex;
  background: #E2E8F0;
  padding: 3px;
  border-radius: 8px;
  gap: 2px;
  flex-wrap: wrap;
}
.triage-btn {
  border: none;
  background: transparent;
  padding: 5px 10px;
  border-radius: 6px;
  font-size: 11.3px;
  font-weight: 700;
  color: var(--ink-2);
  cursor: pointer;
  white-space: nowrap;
}
.triage-btn.active {
  background: #FFFFFF;
  color: var(--ink);
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.12);
}
.triage-btn[data-triage="real_issue"].active { color: var(--teal-dark); }
.triage-btn[data-triage="not_an_issue"].active { color: var(--red); }
.triage-btn[data-triage="unclear"].active { color: var(--amber); }
.triage-btn[data-triage="all"].active { color: var(--cobalt); }

.wbt-controls {
  display: flex;
  align-items: center;
  gap: 7px;
  flex: 1 1 380px;
  flex-wrap: wrap;
}
.wb-select {
  padding: 5.5px 8px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink);
  font-size: 11.5px;
  font-weight: 600;
}
.wb-search-wrap {
  position: relative;
  flex: 1 1 190px;
  min-width: 170px;
}
.wb-search {
  width: 100%;
  padding: 5.5px 26px 5.5px 9px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink);
  font-size: 11.8px;
}
.wb-search:focus, .wb-select:focus { outline: 2px solid #5EEAD4; border-color: var(--teal); }
.wb-search-clear {
  position: absolute;
  right: 5px;
  top: 50%;
  transform: translateY(-50%);
  border: none;
  background: transparent;
  color: var(--muted);
  font-weight: 800;
  cursor: pointer;
  padding: 2px 5px;
  font-size: 12px;
}
.wb-nav-cluster { display: inline-flex; align-items: center; gap: 5px; }
.btn-nav {
  padding: 5px 9px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink);
  font-size: 11.2px;
  font-weight: 700;
  cursor: pointer;
  white-space: nowrap;
}
.btn-nav:hover:not(:disabled) { border-color: var(--teal); color: var(--teal-dark); background: var(--teal-tint); }
.btn-nav:disabled { opacity: 0.45; cursor: not-allowed; }
.nav-pos {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  color: var(--ink-2);
  min-width: 62px;
  text-align: center;
}
.kbd-hint { font-family: var(--font-mono); font-size: 10px; color: var(--muted); }
.kbd-hint kbd {
  background: #FFFFFF;
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0 4px;
  font-family: var(--font-mono);
  font-size: 10px;
  color: var(--ink);
}

/* Proof-Tier Pill Bar & Quick Filter Chips */
.chip-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  padding-top: 7px;
  border-top: 1px solid var(--rule);
}
.tier-pill-bar {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
}
.tchip {
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink-2);
  font-family: var(--font-mono);
  font-size: 10.8px;
  font-weight: 700;
  cursor: pointer;
  transition: all 0.12s ease;
}
.tchip:hover { border-color: var(--teal); color: var(--teal-dark); background: var(--teal-tint); }
.tchip.active { background: #0F172A; border-color: #0F172A; color: #FFFFFF; }
.tchip-T1.active { background: #15803D; border-color: #15803D; color: #FFFFFF; }
.tchip-T2.active { background: #0F766E; border-color: #0F766E; color: #FFFFFF; }
.tchip-T3.active { background: #0369A1; border-color: #0369A1; color: #FFFFFF; }
.tchip-T4.active { background: #B91C1C; border-color: #B91C1C; color: #FFFFFF; }

.chip-divider {
  width: 1px;
  height: 18px;
  background: var(--border);
  margin: 0 2px;
}
.qchip {
  padding: 4px 9px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink-2);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
  transition: all 0.12s ease;
}
.qchip:hover { border-color: var(--teal); color: var(--teal-dark); }
.qchip.active { background: var(--teal); border-color: var(--teal-dark); color: #FFFFFF; }
.qchip-clear {
  margin-left: auto;
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px dashed var(--border);
  background: transparent;
  color: var(--muted);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
}
.qchip-clear:hover { color: var(--ink); border-color: var(--ink-2); }

/* IDE Split-Pane Master-Detail Container */
.ide-split {
  display: grid;
  grid-template-columns: 325px minmax(0, 1fr);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
  background: #FFFFFF;
  height: 860px;
}

/* Left Master Queue */
.master-pane {
  border-right: 1px solid var(--rule);
  display: flex;
  flex-direction: column;
  min-height: 0;
  background: #F8FAFC;
}
.master-hdr {
  padding: 8px 10px;
  border-bottom: 1px solid var(--rule);
  background: #FFFFFF;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}
.master-count { font-family: var(--font-mono); font-size: 10.8px; font-weight: 700; color: var(--ink-2); }
.master-sort {
  padding: 3px 6px;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: #F8FAFC;
  font-size: 10.8px;
  color: var(--ink-2);
  font-weight: 600;
}
.master-list {
  overflow-y: auto;
  flex: 1 1 auto;
  padding: 6px;
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.q-card {
  width: 100%;
  text-align: left;
  border: 1px solid var(--rule);
  border-left: 4px solid transparent;
  border-radius: 8px;
  background: #FFFFFF;
  padding: 8px 9px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 4px;
  transition: background 0.12s ease, border-color 0.12s ease;
}
.q-card:hover { background: #F1F5F9; border-color: #CBD5E1; }
.q-card.active {
  background: var(--teal-tint);
  border-color: #99F6E4;
  border-left-color: var(--teal);
  box-shadow: 0 1px 4px rgba(15, 118, 110, 0.14);
}
.q-card.is-fixed { opacity: 0.78; }
.q-card.is-fixed .q-title { text-decoration: line-through; color: var(--muted); }
.qc-top { display: flex; justify-content: space-between; align-items: center; gap: 5px; }
.qc-left { display: inline-flex; align-items: center; gap: 5px; min-width: 0; }
.qc-id { font-family: var(--font-mono); font-size: 10.8px; font-weight: 800; color: var(--ink); }
.qc-right { display: inline-flex; align-items: center; gap: 4px; flex-shrink: 0; }
.q-fixed-pill {
  font-family: var(--font-mono);
  font-size: 9px;
  font-weight: 800;
  color: var(--green);
  background: var(--green-tint);
  border: 1px solid #86EFAC;
  border-radius: 999px;
  padding: 0 5px;
}
.q-title {
  font-size: 11.8px;
  font-weight: 700;
  color: var(--ink);
  line-height: 1.3;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.qc-bot {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  margin-top: 1px;
}
.q-loc {
  font-family: var(--font-mono);
  font-size: 9.8px;
  color: var(--muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 215px;
}
.q-dots { display: inline-flex; align-items: center; gap: 4px; flex-shrink: 0; }
.mdot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
  border: 1px solid rgba(15, 23, 42, 0.15);
}
.q-empty { padding: 28px 16px; text-align: center; color: var(--muted); font-size: 12.5px; }

/* Right Detail Inspector Pane */
.detail-pane {
  overflow-y: auto;
  min-height: 0;
  min-width: 0;
  background: #FFFFFF;
  display: flex;
  flex-direction: column;
}
.detail-sticky-hdr {
  position: sticky;
  top: 0;
  z-index: 12;
  background: rgba(248, 250, 252, 0.98);
  backdrop-filter: blur(6px);
  border-bottom: 1px solid var(--border);
  padding: 12px 16px 0;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.dsh-meta-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.dsh-meta-left {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.ticket-id-tag {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 800;
  color: var(--ink);
  background: #FFFFFF;
  border: 1px solid var(--border);
  padding: 2px 7px;
  border-radius: 5px;
}
.dsh-meta-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  margin-left: auto;
}
.dsh-effort {
  font-family: var(--font-mono);
  font-size: 10.5px;
  color: var(--muted);
  font-weight: 600;
}
.hdr-btn {
  padding: 4px 9px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink);
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 700;
  cursor: pointer;
  white-space: nowrap;
}
.hdr-btn:hover:not(:disabled) { border-color: var(--teal); color: var(--teal-dark); background: var(--teal-tint); }
.hdr-btn:disabled { opacity: 0.42; cursor: not-allowed; }
.hdr-btn-primary { background: var(--teal); border-color: var(--teal); color: #FFFFFF; }
.hdr-btn-primary:hover:not(:disabled) { background: var(--teal-dark); color: #FFFFFF; }
.btn-mark-fixed {
  padding: 4px 10px;
  border-radius: 6px;
  border: 1.5px solid var(--teal);
  background: #FFFFFF;
  color: var(--teal-dark);
  font-size: 11px;
  font-weight: 800;
  cursor: pointer;
  white-space: nowrap;
}
.btn-mark-fixed:hover { background: var(--teal-tint); }
.btn-mark-fixed.fixed { background: var(--green); border-color: var(--green); color: #FFFFFF; }

.dsh-title-row {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px;
  flex-wrap: wrap;
}
.dsh-title {
  margin: 0;
  font-family: var(--font-serif);
  font-size: 16.5px;
  font-weight: 700;
  color: var(--ink);
  line-height: 1.28;
}

/* Primary Inspector View Tabs */
.insp-tab-bar {
  display: flex;
  align-items: center;
  gap: 2px;
  margin-top: 2px;
}
.insp-tab {
  border: none;
  border-bottom: 2.5px solid transparent;
  background: transparent;
  padding: 7px 13px;
  font-size: 12px;
  font-weight: 700;
  color: var(--muted);
  cursor: pointer;
  transition: color 0.12s ease, border-color 0.12s ease;
}
.insp-tab:hover { color: var(--ink); }
.insp-tab.active {
  color: var(--teal-dark);
  border-bottom-color: var(--teal);
  background: #FFFFFF;
  border-radius: 6px 6px 0 0;
}

/* Tab 1: Two-Column Attack Proof vs Verified Patch Anatomy */
.atlas-split {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  flex: 1 1 auto;
}
.atlas-col {
  padding: 14px 16px 20px;
  display: flex;
  flex-direction: column;
  gap: 11px;
  min-width: 0;
}
.atlas-col-left {
  border-right: 1px solid var(--rule);
  border-top: 3px solid var(--red-accent);
  background: #FFFCFC;
}
.atlas-col-right {
  border-top: 3px solid var(--teal);
  background: #FAFFFE;
}
.col-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: 10.2px;
  font-weight: 800;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}
.col-banner-attack { color: var(--red); }
.col-banner-fix { color: var(--teal-dark); }

.loc-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
}
.loc-chip {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  color: #0F172A;
  background: #F1F5F9;
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 2px 7px;
  word-break: break-all;
}
.sym-chip {
  font-family: var(--font-mono);
  font-size: 10px;
  background: #EEF2FF;
  color: #3730A3;
  border: 1px solid #C7D2FE;
  padding: 1px 6px;
  border-radius: 4px;
}
.btn-copy-inline {
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: #FFFFFF;
  color: var(--ink-2);
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  cursor: pointer;
}
.btn-copy-inline:hover { border-color: var(--teal); color: var(--teal-dark); background: var(--teal-tint); }

.ev-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px;
  font-size: 10.5px;
  color: var(--ink-2);
  background: #FFFFFF;
  border: 1px solid var(--rule);
  border-radius: 6px;
  padding: 6px 9px;
}
.ev-chip {
  font-family: var(--font-mono);
  font-size: 9.5px;
  background: var(--surface-alt);
  color: var(--ink-2);
  border: 1px solid var(--rule);
  padding: 1px 6px;
  border-radius: 4px;
}
.summary-prose {
  margin: 0;
  font-size: 12.2px;
  color: var(--ink-2);
  line-height: 1.5;
}

/* Adversarial FP-Guard Trail 3-Column Mini-Grid */
.guard-box {
  background: #FFFFFF;
  border: 1px solid var(--border);
  border-left: 3px solid #1E293B;
  border-radius: 7px;
  padding: 9px 10px;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.guard-hd {
  font-family: var(--font-mono);
  font-size: 9.8px;
  font-weight: 800;
  letter-spacing: 0.06em;
  color: #1E293B;
  text-transform: uppercase;
}
.guard-steps {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 7px;
}
.guard-step {
  background: #F8FAFC;
  border: 1px solid var(--rule);
  border-radius: 5px;
  padding: 6px 7px;
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}
.guard-role {
  font-family: var(--font-mono);
  font-size: 9.2px;
  font-weight: 700;
  color: var(--muted);
  text-transform: uppercase;
}
.guard-val {
  font-family: var(--font-mono);
  font-size: 10.6px;
  font-weight: 800;
  color: var(--ink);
  word-break: break-word;
}
.guard-note {
  font-size: 10.8px;
  color: var(--ink-2);
  line-height: 1.38;
  border-top: 1px dashed var(--rule);
  padding-top: 5px;
}

/* Dark PoC Reproducer Card */
.poc-box {
  border: 1px solid #334155;
  border-radius: 8px;
  overflow: hidden;
  background: #0F172A;
  color: #E2E8F0;
}
.poc-hd {
  background: #1E293B;
  border-bottom: 1px solid #334155;
  padding: 7px 10px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.poc-hd-left { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.poc-policy-tag {
  font-family: var(--font-mono);
  font-size: 9.5px;
  font-weight: 700;
  color: #FDE68A;
  background: rgba(180, 83, 9, 0.34);
  border: 1px solid rgba(253, 230, 138, 0.4);
  padding: 1px 6px;
  border-radius: 4px;
}
.poc-fn {
  font-family: var(--font-mono);
  font-size: 10.5px;
  color: #5EEAD4;
  word-break: break-all;
}
.copy-btn {
  appearance: none;
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  padding: 3px 9px;
  border-radius: 4px;
  border: 1px solid rgba(94, 234, 212, 0.48);
  background: rgba(15, 118, 110, 0.42);
  color: #CCFBF1;
  cursor: pointer;
  flex-shrink: 0;
}
.copy-btn:hover { background: #0F766E; color: #FFFFFF; }
.code-pre-wrap {
  background: #0F172A;
  padding: 10px 12px;
  max-height: 300px;
  overflow: auto;
}
.code-pre {
  margin: 0;
  font-family: var(--font-mono);
  font-size: 11px;
  line-height: 1.46;
  white-space: pre;
  color: #E2E8F0;
}
.poc-foot {
  background: #162033;
  border-top: 1px solid #334155;
  padding: 6px 10px;
  font-size: 10.8px;
  color: #CBD5E1;
  line-height: 1.38;
}
.no-poc-box {
  background: var(--surface-alt);
  border: 1px dashed var(--border);
  border-radius: 7px;
  padding: 9px 11px;
  font-size: 11.2px;
  color: var(--ink-2);
  line-height: 1.45;
}

/* Right Column: Violated/Corrected Invariants, Unified Diff & Validation Receipt */
.inv-stack { display: flex; flex-direction: column; gap: 7px; }
.inv-card {
  border-radius: 6px;
  padding: 8px 11px;
  font-size: 11.7px;
  line-height: 1.44;
  border: 1px solid var(--rule);
  color: var(--ink-2);
}
.inv-violated {
  background: #FEF2F2;
  border-color: #FECACA;
  border-left: 3.5px solid #DC2626;
}
.inv-corrected {
  background: #F0FDF4;
  border-color: #BBF7D0;
  border-left: 3.5px solid #15803D;
}
.inv-lbl {
  font-family: var(--font-mono);
  font-size: 9.6px;
  font-weight: 800;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  margin-bottom: 3px;
}
.inv-violated .inv-lbl { color: #DC2626; }
.inv-corrected .inv-lbl { color: #15803D; }

.diff-dark {
  border: 1px solid #115E59;
  border-radius: 8px;
  overflow: hidden;
  background: #0F172A;
}
.diff-dark-hd {
  background: #132A2E;
  border-bottom: 1px solid #1F4D4F;
  padding: 7px 10px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.diff-hd-left { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.diff-hd-btns { display: flex; align-items: center; gap: 5px; }
.diff-file {
  font-family: var(--font-mono);
  font-size: 10.6px;
  font-weight: 700;
  color: #F8FAFC;
  word-break: break-all;
}
.diff-stat-add { font-family: var(--font-mono); font-size: 10px; font-weight: 700; color: #86EFAC; }
.diff-stat-del { font-family: var(--font-mono); font-size: 10px; font-weight: 700; color: #FCA5A5; }
.diff-pre {
  margin: 0;
  padding: 8px 0;
  font-family: var(--font-mono);
  font-size: 11px;
  line-height: 1.45;
  max-height: 320px;
  overflow: auto;
  background: #0F172A;
  color: #CBD5E1;
}
.dl {
  display: block;
  padding: 0 12px;
  white-space: pre;
  min-width: max-content;
  background: transparent;
}
.dl-add { background: rgba(21, 128, 61, 0.28); color: #DCFCE7; }
.dl-del { background: rgba(185, 28, 28, 0.30); color: #FEE2E2; }
.dl-hunk { background: rgba(3, 105, 161, 0.28); color: #7DD3FC; font-weight: 700; }
.dl-file { background: #1E293B; color: #5EEAD4; font-weight: 700; padding-top: 3px; padding-bottom: 3px; }
.dl-ctx { color: #CBD5E1; }

.receipt-strip {
  margin-top: auto;
  background: #FFFFFF;
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 9px 11px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.receipt-top { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }
.receipt-reason { font-size: 11.3px; color: var(--ink-2); line-height: 1.4; }
.ctrl-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  padding-top: 6px;
  border-top: 1px solid var(--rule);
}

/* Tab 2 (Side-by-Side Diff) & Tab 3 (Full Evidence & Context) */
.detail-tab-pad {
  padding: 15px 18px 24px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.ide-diff-box {
  border: 1px solid #334155;
  border-radius: 10px;
  overflow: hidden;
  background: #0F172A;
  color: #E2E8F0;
}
.ide-diff-box.light-theme {
  border-color: var(--border);
  background: #FFFFFF;
  color: #0F172A;
}
.diff-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 12px;
  background: #1E293B;
  border-bottom: 1px solid #334155;
}
.ide-diff-box.light-theme .diff-toolbar { background: #F1F5F9; border-bottom-color: var(--rule); }
.dt-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.dt-title { font-family: var(--font-mono); font-size: 11.5px; font-weight: 800; color: #5EEAD4; }
.ide-diff-box.light-theme .dt-title { color: var(--teal-dark); }
.dt-stats { font-family: var(--font-mono); font-size: 11px; font-weight: 700; }
.dt-add { color: #86EFAC; }
.dt-del { color: #FCA5A5; }
.ide-diff-box.light-theme .dt-add { color: var(--green); }
.ide-diff-box.light-theme .dt-del { color: var(--red); }
.dt-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.diff-mode-seg {
  display: inline-flex;
  background: rgba(15, 23, 42, 0.55);
  border: 1px solid #475569;
  border-radius: 6px;
  padding: 2px;
  gap: 2px;
}
.ide-diff-box.light-theme .diff-mode-seg { background: #E2E8F0; border-color: var(--border); }
.dm-btn {
  border: none;
  background: transparent;
  color: #CBD5E1;
  font-size: 11px;
  font-weight: 700;
  padding: 3px 9px;
  border-radius: 4px;
  cursor: pointer;
}
.ide-diff-box.light-theme .dm-btn { color: var(--ink-2); }
.dm-btn.active { background: #0F766E; color: #FFFFFF; }
.dt-btn {
  padding: 4px 9px;
  border-radius: 6px;
  border: 1px solid #475569;
  background: #0F172A;
  color: #E2E8F0;
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 700;
  cursor: pointer;
}
.dt-btn:hover { border-color: #5EEAD4; color: #5EEAD4; }
.dt-btn-primary { background: #0F766E; border-color: #5EEAD4; color: #FFFFFF; }
.dt-btn-primary:hover { background: #115E59; color: #FFFFFF; }
.ide-diff-box.light-theme .dt-btn { background: #FFFFFF; border-color: var(--border); color: var(--ink); }
.ide-diff-box.light-theme .dt-btn-primary { background: var(--teal); border-color: var(--teal); color: #FFFFFF; }

.diff-file-hdr {
  padding: 6px 12px;
  background: #172033;
  border-bottom: 1px solid #263449;
  border-top: 1px solid #263449;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  color: #93C5FD;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}
.ide-diff-box.light-theme .diff-file-hdr { background: #F8FAFC; border-color: var(--rule); color: var(--cobalt); }
.diff-scroll { overflow-x: auto; max-height: 430px; overflow-y: auto; }
.diff-table {
  width: 100%;
  border-collapse: collapse;
  font-family: var(--font-mono);
  font-size: 11.5px;
  line-height: 1.48;
}
.diff-table td { padding: 1px 8px; vertical-align: top; white-space: pre; }
.diff-ln {
  width: 42px;
  min-width: 42px;
  text-align: right;
  color: #64748B;
  user-select: none;
  border-right: 1px solid rgba(148, 163, 184, 0.16);
}
.diff-mk { width: 18px; min-width: 18px; text-align: center; font-weight: 800; user-select: none; }
.diff-cell { width: 100%; }

.dr-hunk td { background: rgba(15, 118, 110, 0.24); color: #5EEAD4; font-weight: 700; padding-top: 3px; padding-bottom: 3px; }
.dr-add td { background: rgba(21, 128, 61, 0.24); color: #DCFCE7; }
.dr-add .diff-mk { color: #4ADE80; }
.dr-del td { background: rgba(185, 28, 28, 0.25); color: #FEE2E2; }
.dr-del .diff-mk { color: #F87171; }
.dr-ctx td { color: #CBD5E1; }

.ide-diff-box.light-theme .dr-hunk td { background: #F0FDFA; color: #0F766E; }
.ide-diff-box.light-theme .dr-add td { background: #DCFCE7; color: #14532D; }
.ide-diff-box.light-theme .dr-add .diff-mk { color: #15803D; }
.ide-diff-box.light-theme .dr-del td { background: #FEE2E2; color: #7F1D1D; }
.ide-diff-box.light-theme .dr-del .diff-mk { color: #B91C1C; }
.ide-diff-box.light-theme .dr-ctx td { color: #334155; }

.split-table {
  width: 100%;
  border-collapse: collapse;
  font-family: var(--font-mono);
  font-size: 11px;
  line-height: 1.45;
  table-layout: fixed;
}
.split-table th {
  text-align: left;
  padding: 5px 10px;
  font-size: 10px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  background: #172033;
  color: #94A3B8;
  border-bottom: 1px solid #334155;
}
.ide-diff-box.light-theme .split-table th { background: #F1F5F9; color: #475569; border-bottom-color: var(--rule); }
.split-table td { padding: 1px 6px; vertical-align: top; white-space: pre-wrap; word-break: break-word; }
.sp-ln {
  width: 40px;
  text-align: right;
  color: #64748B;
  user-select: none;
  border-right: 1px solid rgba(148, 163, 184, 0.14);
}
.sp-sep { border-right: 2px solid #334155; }
.ide-diff-box.light-theme .sp-sep { border-right-color: var(--border); }
.sp-del { background: rgba(185, 28, 28, 0.25); color: #FEE2E2; }
.sp-add { background: rgba(21, 128, 61, 0.24); color: #DCFCE7; }
.sp-empty { background: rgba(148, 163, 184, 0.07); }
.sp-ctx { color: #CBD5E1; }
.ide-diff-box.light-theme .sp-del { background: #FEE2E2; color: #7F1D1D; }
.ide-diff-box.light-theme .sp-add { background: #DCFCE7; color: #14532D; }
.ide-diff-box.light-theme .sp-empty { background: #F8FAFC; }
.ide-diff-box.light-theme .sp-ctx { color: #334155; }

.vr-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.vr-item {
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 9px 11px;
  background: #F8FAFC;
}
.vr-k {
  font-family: var(--font-mono);
  font-size: 9.8px;
  font-weight: 800;
  letter-spacing: 0.05em;
  color: var(--muted);
  text-transform: uppercase;
  margin-bottom: 4px;
}
.vr-v { font-size: 12px; color: var(--ink-2); }
.spec-subcard {
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 10px 12px;
  background: #F8FAFC;
}
.spec-subcard h4 {
  margin: 0 0 6px;
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 800;
  color: var(--teal-dark);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.spec-list { margin: 4px 0 0; padding-left: 18px; font-size: 12px; color: var(--ink-2); }
.spec-list li { margin-bottom: 4px; }
.raw-json-details {
  border: 1px solid #334155;
  border-radius: 8px;
  overflow: hidden;
  background: #0F172A;
}
.raw-json-details summary {
  cursor: pointer;
  padding: 8px 12px;
  background: #1E293B;
  color: #5EEAD4;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.raw-json-pre {
  margin: 0;
  padding: 10px 12px;
  max-height: 300px;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: 10.8px;
  line-height: 1.44;
  white-space: pre;
}

/* §03 Component & File Quick-Jump Strip */
.qj-subhdr {
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 800;
  letter-spacing: 0.07em;
  color: var(--muted);
  text-transform: uppercase;
  margin: 0 0 9px;
}
.qj-comp-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 18px;
}
.qj-comp-card {
  text-align: left;
  border: 1px solid var(--rule);
  border-radius: 9px;
  padding: 10px 12px;
  background: #F8FAFC;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 6px;
  transition: all 0.14s ease;
}
.qj-comp-card:hover { border-color: var(--teal); background: var(--teal-tint); transform: translateY(-1px); }
.qjc-top { display: flex; justify-content: space-between; align-items: center; }
.qjc-name { font-size: 13px; font-weight: 800; color: var(--ink); }
.qjc-cnt {
  font-size: 13px;
  font-weight: 800;
  color: var(--teal-dark);
  background: #FFFFFF;
  border: 1px solid #99F6E4;
  border-radius: 999px;
  padding: 1px 8px;
}
.qjc-meta { display: flex; flex-wrap: wrap; gap: 4px; }
.qjc-sub { font-size: 10.5px; color: var(--muted); }

.qj-file-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 9px; }
.qj-file-btn {
  text-align: left;
  border: 1px solid var(--rule);
  border-radius: 9px;
  padding: 9px 12px;
  background: #FFFFFF;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 5px;
  transition: all 0.14s ease;
}
.qj-file-btn:hover { border-color: var(--teal); background: var(--teal-tint); }
.qjf-hdr { display: flex; align-items: center; gap: 8px; }
.qjf-rank { font-size: 10.5px; font-weight: 800; color: var(--teal); }
.qjf-path {
  font-size: 12px;
  font-weight: 700;
  color: var(--ink);
  flex: 1 1 auto;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.qjf-cnt {
  font-size: 11.5px;
  font-weight: 800;
  color: #FFFFFF;
  background: #0F172A;
  border-radius: 999px;
  padding: 1px 8px;
}
.qjf-badges { display: flex; flex-wrap: wrap; gap: 4px; }
.qjf-cwes { font-size: 10.5px; color: var(--muted); }

.export-bar {
  margin-top: 16px;
  padding: 11px 14px;
  border-radius: 9px;
  border: 1px solid var(--rule);
  background: #F8FAFC;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.export-bar-btns { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

/* §04 Provenance Footer */
.prov-grid { display: grid; grid-template-columns: 1.4fr 1fr; gap: 14px; }
.prov-list { margin: 0; padding-left: 18px; font-size: 12px; color: var(--ink-2); }
.prov-list li { margin-bottom: 6px; }
.custody-card {
  border: 1px solid var(--rule);
  border-radius: 9px;
  padding: 12px 14px;
  background: #F8FAFC;
  font-size: 11.5px;
  color: var(--ink-2);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.custody-row { display: flex; justify-content: space-between; gap: 8px; border-bottom: 1px dashed var(--rule); padding-bottom: 4px; }
.custody-row:last-child { border-bottom: none; padding-bottom: 0; }

/* Toast */
.wb-toast {
  position: fixed;
  right: 22px;
  bottom: 22px;
  z-index: 90;
  background: #0F172A;
  color: #F8FAFC;
  border: 1px solid #5EEAD4;
  border-radius: 8px;
  padding: 9px 14px;
  font-size: 12px;
  font-weight: 700;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.25);
  opacity: 0;
  transform: translateY(8px);
  pointer-events: none;
  transition: opacity 0.18s ease, transform 0.18s ease;
}
.wb-toast.show { opacity: 1; transform: translateY(0); }

.poc-warn-banner {
  background: rgba(185, 28, 28, 0.28);
  border-bottom: 1px solid rgba(248, 113, 113, 0.45);
  padding: 7px 10px;
  font-size: 11px;
  line-height: 1.42;
  color: #FEE2E2;
}
.poc-cmd-bar {
  background: #162033;
  border-bottom: 1px solid #334155;
  padding: 6px 10px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.poc-cmd-code {
  font-family: var(--font-mono);
  font-size: 10.6px;
  color: #93C5FD;
  overflow-x: auto;
  white-space: nowrap;
}
.poc-ln-row { display: block; white-space: pre; min-width: max-content; }
.poc-ln-num {
  display: inline-block;
  width: 38px;
  padding-right: 10px;
  margin-right: 8px;
  text-align: right;
  color: #64748B;
  user-select: none;
  border-right: 1px solid rgba(148, 163, 184, 0.2);
}
.poc-standalone-details {
  border-top: 1px solid #334155;
  background: #0B1220;
}
.poc-standalone-details summary {
  cursor: pointer;
  padding: 6px 10px;
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 700;
  color: #5EEAD4;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.diff-fold-details summary { list-style: none; }
.gate-tbl {
  width: 100%;
  border-collapse: collapse;
  font-size: 11.5px;
}
.gate-tbl th, .gate-tbl td {
  text-align: left;
  padding: 5px 8px;
  border-bottom: 1px solid var(--rule);
  vertical-align: top;
}
.gate-tbl th {
  font-family: var(--font-mono);
  font-size: 10px;
  text-transform: uppercase;
  color: var(--muted);
}
.file-filter-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--teal-tint);
  border: 1px solid var(--teal);
  color: var(--teal-dark);
  font-family: var(--font-mono);
  font-size: 10.8px;
  font-weight: 700;
}

@media (max-width: 1320px) {
  .app-shell { grid-template-columns: 1fr; }
  .doc-rail { position: static; }
  .hero-kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .tier-grid, .qj-comp-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 1020px) {
  .ide-split { grid-template-columns: 1fr; height: auto; }
  .master-pane { max-height: 320px; border-right: none; border-bottom: 1px solid var(--rule); }
  .atlas-split, .vr-grid, .qj-file-grid, .prov-grid { grid-template-columns: 1fr; }
  .atlas-col-left { border-right: none; border-bottom: 1px solid var(--rule); }
}
@media (max-width: 680px) {
  .hero-kpis, .tier-grid, .qj-comp-grid, .guard-steps { grid-template-columns: 1fr; }
}

@media print {
  body { background: #FFFFFF; }
  .app-shell { display: block; padding: 0; max-width: none; }
  .doc-rail, .wb-toolbar, .hdr-btn, .btn-mark-fixed, .btn-copy-inline, .copy-btn, .dt-actions, .btn-reset-session, .wb-toast, .export-bar { display: none !important; }
  .ide-split { display: block; height: auto; border: none; }
  .master-pane { display: none !important; }
  .detail-pane { overflow: visible; }
  .detail-sticky-hdr { position: static; }
  .code-pre-wrap, .diff-pre, .diff-scroll { max-height: none; overflow: visible; }
  .sec-block { break-inside: avoid; box-shadow: none; }
}
"""

_WORKBENCH_JS = r"""
(function () {
  "use strict";

  const rawEl = document.getElementById("workbench-data");
  if (!rawEl) return;
  const DATA = JSON.parse(rawEl.textContent || "{}");
  const FINDINGS = Array.isArray(DATA.findings) ? DATA.findings : [];
  const SUMMARY = DATA.summary || {};
  const TIER_COUNTS = DATA.tier_counts || { T1: 0, T2: 0, T3: 0, T4: 0 };
  const META = DATA.meta || {};
  const POC_POLICY = META.poc_execution_policy || "not_performed_by_policy";

  const RUN_SLUG = String(SUMMARY.run_id || "run").replace(/[^a-zA-Z0-9._-]+/g, "_");
  const STORAGE_KEY = "appsec_dev_wb_fixed_" + RUN_SLUG;

  const TIER_BADGES = {
    T1: "T1 GOLD PROOF",
    T2: "T2 VERIFIED PATCH",
    T3: "T3 POC / CONFIRMED",
    T4: "T4 REWORK / DESIGN",
    DISMISSED: "DISMISSED",
    UNCLEAR: "UNCLEAR",
  };

  const hasActionable = FINDINGS.some(function (f) { return f.triage_bucket === "real_issue"; });

  const state = {
    triage: hasActionable || !FINDINGS.length ? "real_issue" : "all",
    tier: "ALL",            // "ALL" | "T1" | "T2" | "T3" | "T4"
    component: "ALL",
    file: "ALL",
    discovery: "ALL",       // "ALL" | "Blind-Only" | "SAST-Corroborated" | "SAST Lead"
    validation: "ALL",      // "ALL" | "build_checked" | "static_checked" | "manual_validation_required" | "rejected_or_inconclusive" | "none"
    search: "",
    sort: "tier",           // "tier" | "priority" | "file" | "validation" | "points"
    chips: {
      blind_only: false,
      poc_code: false,
      crit_high: false,
      hide_fixed: false,
    },
    selectedId: null,
    inspectorTab: "proof_patch", // "proof_patch" | "side_by_side" | "full_evidence"
    diffMode: "split",           // "split" | "unified"
    diffTheme: "dark",           // "dark" | "light"
    fixedSet: loadFixedSet(),
  };

  function loadFixedSet() {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return new Set();
      const arr = JSON.parse(raw);
      return new Set(Array.isArray(arr) ? arr : []);
    } catch (_e) {
      return new Set();
    }
  }

  function saveFixedSet() {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(Array.from(state.fixedSet)));
    } catch (_e) {
      // Ignore storage errors
    }
  }

  function escHtml(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sevLabel(sev) {
    if (!sev || sev === "unrated") return "Unrated (Blind)";
    return sev.charAt(0).toUpperCase() + sev.slice(1);
  }

  function sevBadgeClass(sev) {
    if (sev === "critical" || sev === "high") return "badge-red";
    if (sev === "medium") return "badge-amber";
    if (sev === "low") return "badge-sky";
    return "badge-slate";
  }

  function valBadgeClass(vs) {
    if (vs === "build_checked") return "badge-green";
    if (vs === "static_checked") return "badge-teal";
    if (vs === "manual_validation_required") return "badge-amber";
    if (vs === "inconclusive") return "badge-purple";
    if (vs === "rejected") return "badge-red";
    return "badge-slate";
  }

  function pocBadgeClass(ps) {
    if (ps === "compile_verified") return "badge-green";
    if (ps === "artifact_generated") return "badge-sky";
    if (ps === "compile_failed") return "badge-red";
    if (ps === "insufficient_evidence") return "badge-amber";
    if (ps === "policy_denied") return "badge-purple";
    return "badge-slate";
  }

  function overlapBadgeHtml(tag) {
    if (tag === "Blind-Only") {
      return '<span class="badge badge-purple">\uD83C\uDFAF Blind-Only</span>';
    }
    if (tag === "SAST-Corroborated") {
      return '<span class="badge badge-teal">\uD83D\uDD17 SAST-Corroborated</span>';
    }
    return '<span class="badge badge-blue">\uD83D\uDD0D SAST Lead</span>';
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById("wb-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    if (toastTimer) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(function () {
      el.classList.remove("show");
    }, 2200);
  }

  function copyText(txt, label) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(
        function () { showToast("Copied " + label); },
        function () { fallbackCopy(txt, label); }
      );
    } else {
      fallbackCopy(txt, label);
    }
  }

  function fallbackCopy(txt, label) {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast("Copied " + label);
    } catch (_e) {
      showToast("Copy failed");
    }
    document.body.removeChild(ta);
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  const PATCH_ALTERED = "Not usable as a patch: this report hides a secret in it or cuts a long line. Take the patch from the run's own files.";
  const POC_ALTERED = "This report hides a secret or cuts a long line in this code. Put your own value in its place before you use it.";

  function alteredNote(text) {
    return '<div class="poc-warn-banner altered-note">' + escHtml(text) + '</div>';
  }

  /* PoC code as it is shown and copied: altered code says so itself, because it is read outside this page. */
  function pocText(code, filename, altered) {
    if (!altered || !code) return code || "";
    const mark = /\.(py|sh|rb|ps1|pl|ya?ml)$/i.test(filename || "") || /^#!/.test(code) ? "# " : "// ";
    return mark + "NOTE: " + POC_ALTERED + "\n" + code;
  }

  function pocCommandText(f) {
    return (f.poc_command_altered ? "# NOTE: " + POC_ALTERED + "\n" : "") + (f.poc_one_line_command || "");
  }

  function primaryPocText(f) {
    return pocText(f.poc_code || f.poc_code_snippet || "", f.poc_code_filename, f.poc_altered);
  }

  function buildFullPatchText(f) {
    if (!f || f.patch_altered || !f.diff || !f.diff.files || !f.diff.files.length) return "";
    const out = [];
    out.push("# Ticket: " + f.ticket_id + " (" + f.claim_id + ") | Tier: " + f.tier);
    out.push("# Finding: " + f.title);
    out.push("# Validation: " + f.validation_status + " | Run: " + (SUMMARY.run_id || "unknown"));
    out.push("");
    f.diff.files.forEach(function (fileObj) {
      const p = String(fileObj.path || f.file_path || "unknown").replace(/^\/+/, "");
      out.push("diff --git a/" + p + " b/" + p);
      out.push("--- a/" + p);
      out.push("+++ b/" + p);
      (fileObj.hunks || []).forEach(function (h) {
        const lines = Array.isArray(h.diff_lines) ? h.diff_lines.slice() : [];
        if (h.header && String(h.header).indexOf("@@") === 0 && (!lines.length || String(lines[0]).indexOf("@@") !== 0)) {
          lines.unshift(String(h.header));
        }
        lines.forEach(function (ln) {
          const s = String(ln == null ? "" : ln);
          if (s.indexOf("@@") === 0 || s.indexOf("+") === 0 || s.indexOf("-") === 0 || s.indexOf(" ") === 0 || s.indexOf("\\") === 0) {
            out.push(s);
          } else {
            out.push(" " + s);
          }
        });
      });
    });
    return out.join("\n") + "\n";
  }

  function exportPatchBundle() {
    const withPatch = currentList.filter(function (f) { return f.has_patch && f.diff && f.diff.files && f.diff.files.length; });
    const patched = withPatch.filter(function (f) { return !f.patch_altered; });
    const left = withPatch.length - patched.length;
    const leftOut = left ? left + " left out: the report hides a secret in them or cuts a long line" : "";
    if (!patched.length) {
      showToast(left ? "No patch exported, " + leftOut : "No findings with patches in current filter");
      return;
    }
    const header = [
      "# AppSec Review Patch Bundle \u2014 Developer Action & Remediation Workbench",
      "# Run: " + (SUMMARY.run_id || "unknown") + " | Target: " + (SUMMARY.target_repo || "unknown") + " | " + (SUMMARY.target_revision || "Revision not recorded"),
      "# Included patches: " + patched.length + " (from " + currentList.length + " filtered findings)",
      leftOut ? "# Not included: " + leftOut + "\n" : "",
    ].join("\n");
    const body = patched.map(buildFullPatchText).join("\n");
    downloadFile("developer-workbench-bundle-" + RUN_SLUG + ".patch", header + body, "text/x-diff;charset=utf-8");
    showToast("Downloaded .patch bundle (" + patched.length + " patches" + (leftOut ? ", " + leftOut : "") + ")");
  }

  function getFilteredFindings() {
    const q = state.search.trim().toLowerCase();
    const list = FINDINGS.filter(function (f) {
      if (state.triage === "real_issue") {
        if (f.triage_bucket !== "real_issue") return false;
      } else if (state.triage === "not_an_issue") {
        if (f.triage_bucket !== "not_an_issue") return false;
      } else if (state.triage === "unclear") {
        if (f.triage_bucket !== "unclear") return false;
      }

      if (state.tier !== "ALL" && f.tier !== state.tier) return false;
      if (state.component !== "ALL" && f.component !== state.component) return false;
      if (state.file !== "ALL" && f.file_path !== state.file) return false;
      if (state.discovery !== "ALL" && f.overlap_tag !== state.discovery) return false;

      if (state.validation !== "ALL") {
        if (state.validation === "rejected_or_inconclusive") {
          if (f.validation_status !== "rejected" && f.validation_status !== "inconclusive") return false;
        } else if (state.validation === "manual_with_patch") {
          if (f.validation_status !== "manual_validation_required" || !f.has_patch) return false;
        } else if (state.validation === "no_patch") {
          if (f.has_patch) return false;
        } else if (f.validation_status !== state.validation) {
          return false;
        }
      }

      if (state.chips.blind_only && f.overlap_tag !== "Blind-Only") return false;
      if (state.chips.poc_code && !f.has_poc_code) return false;
      if (state.chips.crit_high && !(f.severity === "critical" || f.severity === "high")) return false;
      if (state.chips.hide_fixed && state.fixedSet.has(f.ticket_id)) return false;

      if (q) {
        const hay = (
          f.ticket_id + " " + f.short_id + " " + f.tier + " " + f.title + " " + f.file_path + " " +
          f.primary_location + " " + f.cwe_id + " " + f.component + " " +
          (f.asvs_sections || []).join(" ") + " " + (f.affected_symbols || []).join(" ") + " " +
          f.overlap_tag + " " + f.validation_status + " " + f.poc_status + " " +
          (f.poc_code_filename || "") + " " + (f.violated_invariant || "") + " " + (f.corrected_invariant || "")
        ).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    if (state.sort === "priority") {
      const sr = { critical: 0, high: 1, medium: 2, low: 3, unrated: 5 };
      list.sort(function (a, b) {
        const d = (sr[a.severity] != null ? sr[a.severity] : 9) - (sr[b.severity] != null ? sr[b.severity] : 9);
        if (d !== 0) return d;
        const t = (a.tier_rank || 9) - (b.tier_rank || 9);
        if (t !== 0) return t;
        return String(a.ticket_id).localeCompare(String(b.ticket_id));
      });
    } else if (state.sort === "file") {
      list.sort(function (a, b) {
        const fa = String(a.file_path || "zzz").localeCompare(String(b.file_path || "zzz"));
        if (fa !== 0) return fa;
        return (Number(a.line) || 0) - (Number(b.line) || 0);
      });
    } else if (state.sort === "validation") {
      const vr = { build_checked: 0, static_checked: 1, manual_validation_required: 2, inconclusive: 3, rejected: 4, none: 5 };
      list.sort(function (a, b) {
        const va = Object.prototype.hasOwnProperty.call(vr, a.validation_status) ? vr[a.validation_status] : 9;
        const vb = Object.prototype.hasOwnProperty.call(vr, b.validation_status) ? vr[b.validation_status] : 9;
        if (va !== vb) return va - vb;
        return String(a.ticket_id).localeCompare(String(b.ticket_id));
      });
    } else if (state.sort === "points") {
      list.sort(function (a, b) {
        const d = (Number(a.story_points) || 0) - (Number(b.story_points) || 0);
        if (d !== 0) return d;
        return String(a.ticket_id).localeCompare(String(b.ticket_id));
      });
    }
    return list;
  }

  function updateSessionProgress() {
    let total = 0;
    let actFixed = 0;
    let valFixed = 0;
    let t1Fixed = 0;
    FINDINGS.forEach(function (f) {
      if (f.triage_bucket === "real_issue") {
        total += 1;
        if (state.fixedSet.has(f.ticket_id)) {
          actFixed += 1;
          if (f.validation_status === "build_checked" || f.validation_status === "static_checked") valFixed += 1;
          if (f.tier === "T1") t1Fixed += 1;
        }
      }
    });
    const pct = total ? (100 * actFixed / total) : 0;
    const t1Total = Number(TIER_COUNTS.T1) || 0;
    const valTotal = Number(SUMMARY.validated_patches) || 0;
    const ctr = document.getElementById("sp-counter");
    const fill = document.getElementById("sp-fill");
    const sub = document.getElementById("sp-substats");
    const railCtr = document.getElementById("rail-fixed-val");
    if (ctr) ctr.textContent = actFixed + " / " + total + " Marked Fixed (" + pct.toFixed(1) + "%)";
    if (fill) fill.style.width = pct.toFixed(1) + "%";
    if (sub) {
      sub.innerHTML =
        '<span>T1 Gold Fixed: <strong>' + t1Fixed + ' / ' + t1Total + '</strong></span>' +
        '<span>&middot;</span>' +
        '<span>Validated Fixed: <strong>' + valFixed + ' / ' + valTotal + '</strong></span>' +
        '<span>&middot;</span>' +
        '<span>Persisted in <code>localStorage</code></span>';
    }
    if (railCtr) railCtr.textContent = actFixed + " / " + total;
  }

  function renderCodeWithLineNumbers(codeText) {
    const raw = String(codeText || "").replace(/\r\n/g, "\n");
    const lines = raw.split("\n");
    if (lines.length > 1 && lines[lines.length - 1] === "") {
      lines.pop();
    }
    return lines.map(function (ln, idx) {
      return '<span class="poc-ln-row"><span class="poc-ln-num">' + (idx + 1) + '</span>' + escHtml(ln) + '</span>';
    }).join("");
  }

  /* Compact syntax-highlighted diff HTML for Proof vs Patch right column (folds visually >65 lines, keeps diff_lines 100% intact) */
  function renderCompactDiffLines(diffObj) {
    if (!diffObj || !diffObj.files || !diffObj.files.length) return "";
    const rendered = [];
    diffObj.files.forEach(function (fileObj) {
      if (diffObj.files.length > 1) {
        rendered.push('<span class="dl dl-file">--- a/' + escHtml(fileObj.path) + '  +++ b/' + escHtml(fileObj.path) + '</span>');
      }
      (fileObj.hunks || []).forEach(function (h) {
        const lines = Array.isArray(h.diff_lines) ? h.diff_lines : [];
        if (h.header && String(h.header).indexOf("@@") === 0 && (!lines.length || String(lines[0]).indexOf("@@") !== 0)) {
          rendered.push('<span class="dl dl-hunk">' + escHtml(h.header) + '</span>');
        }
        lines.forEach(function (ln) {
          let cls = "dl-ctx";
          if (ln.indexOf("@@") === 0) cls = "dl-hunk";
          else if (ln.indexOf("+") === 0) cls = "dl-add";
          else if (ln.indexOf("-") === 0) cls = "dl-del";
          rendered.push('<span class="dl ' + cls + '">' + escHtml(ln) + '</span>');
        });
      });
    });
    if (rendered.length > 65) {
      const head = rendered.slice(0, 65).join("");
      const tail = rendered.slice(65).join("");
      const rem = rendered.length - 65;
      return (
        head +
        '<details class="diff-fold-details">' +
        '<summary class="dl dl-hunk" style="cursor:pointer;">... +' + rem + ' more diff lines folded in compact view (click to expand; Copy/.patch exports full diff) ...</summary>' +
        tail +
        '</details>'
      );
    }
    return rendered.join("");
  }

  function parseHunkHeader(line) {
    const m = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/.exec(line);
    if (!m) return { oldStart: 1, newStart: 1 };
    return { oldStart: parseInt(m[1], 10), newStart: parseInt(m[2], 10) };
  }

  function resolveHunkStarts(parsed, h) {
    const startHint = Number(h && h.start_line) || 1;
    if (parsed.oldStart === 1 && startHint > 1) {
      return { oldLn: startHint, newLn: startHint };
    }
    return { oldLn: parsed.oldStart || 1, newLn: parsed.newStart || 1 };
  }

  function renderUnifiedTable(fileObj) {
    let rows = "";
    (fileObj.hunks || []).forEach(function (h) {
      const rawLines = Array.isArray(h.diff_lines) ? h.diff_lines.slice() : [];
      if (h.header && String(h.header).indexOf("@@") === 0 && (!rawLines.length || String(rawLines[0]).indexOf("@@") !== 0)) {
        rawLines.unshift(String(h.header));
      }
      let oldLn = Number(h.start_line) || 1;
      let newLn = Number(h.start_line) || 1;
      rawLines.forEach(function (ln) {
        if (ln.startsWith("@@")) {
          const st = resolveHunkStarts(parseHunkHeader(ln), h);
          oldLn = st.oldLn;
          newLn = st.newLn;
          rows +=
            '<tr class="dr-hunk"><td class="diff-ln">...</td><td class="diff-ln">...</td>' +
            '<td class="diff-mk">@</td><td class="diff-cell">' + escHtml(ln) + '</td></tr>';
        } else if (ln.startsWith("+")) {
          rows +=
            '<tr class="dr-add"><td class="diff-ln"></td><td class="diff-ln">' + newLn + '</td>' +
            '<td class="diff-mk">+</td><td class="diff-cell">' + escHtml(ln.slice(1)) + '</td></tr>';
          newLn += 1;
        } else if (ln.startsWith("-")) {
          rows +=
            '<tr class="dr-del"><td class="diff-ln">' + oldLn + '</td><td class="diff-ln"></td>' +
            '<td class="diff-mk">-</td><td class="diff-cell">' + escHtml(ln.slice(1)) + '</td></tr>';
          oldLn += 1;
        } else {
          const body = ln.startsWith(" ") ? ln.slice(1) : ln;
          rows +=
            '<tr class="dr-ctx"><td class="diff-ln">' + oldLn + '</td><td class="diff-ln">' + newLn + '</td>' +
            '<td class="diff-mk"> </td><td class="diff-cell">' + escHtml(body) + '</td></tr>';
          oldLn += 1;
          newLn += 1;
        }
      });
    });
    return '<table class="diff-table"><tbody>' + rows + '</tbody></table>';
  }

  function renderSplitTable(fileObj) {
    let rows = "";
    (fileObj.hunks || []).forEach(function (h) {
      const lines = Array.isArray(h.diff_lines) ? h.diff_lines.slice() : [];
      if (h.header && String(h.header).indexOf("@@") === 0 && (!lines.length || String(lines[0]).indexOf("@@") !== 0)) {
        lines.unshift(String(h.header));
      }
      let oldLn = Number(h.start_line) || 1;
      let newLn = Number(h.start_line) || 1;
      let i = 0;
      while (i < lines.length) {
        const ln = lines[i];
        if (ln.startsWith("@@")) {
          const st = resolveHunkStarts(parseHunkHeader(ln), h);
          oldLn = st.oldLn;
          newLn = st.newLn;
          rows += '<tr class="dr-hunk"><td colspan="4">' + escHtml(ln) + '</td></tr>';
          i += 1;
          continue;
        }
        if (ln.startsWith("-") || ln.startsWith("+")) {
          const dels = [];
          const adds = [];
          while (i < lines.length && lines[i].startsWith("-")) {
            dels.push({ ln: oldLn++, txt: lines[i].slice(1) });
            i += 1;
          }
          while (i < lines.length && lines[i].startsWith("+")) {
            adds.push({ ln: newLn++, txt: lines[i].slice(1) });
            i += 1;
          }
          const n = Math.max(dels.length, adds.length);
          for (let k = 0; k < n; k++) {
            const d = dels[k];
            const a = adds[k];
            rows +=
              '<tr>' +
              (d
                ? '<td class="sp-ln sp-del">' + d.ln + '</td><td class="sp-del sp-sep">- ' + escHtml(d.txt) + '</td>'
                : '<td class="sp-ln sp-empty"></td><td class="sp-empty sp-sep"></td>') +
              (a
                ? '<td class="sp-ln sp-add">' + a.ln + '</td><td class="sp-add">+ ' + escHtml(a.txt) + '</td>'
                : '<td class="sp-ln sp-empty"></td><td class="sp-empty"></td>') +
              '</tr>';
          }
          continue;
        }
        const body = ln.startsWith(" ") ? ln.slice(1) : ln;
        rows +=
          '<tr>' +
          '<td class="sp-ln sp-ctx">' + oldLn + '</td><td class="sp-ctx sp-sep">  ' + escHtml(body) + '</td>' +
          '<td class="sp-ln sp-ctx">' + newLn + '</td><td class="sp-ctx">  ' + escHtml(body) + '</td>' +
          '</tr>';
        oldLn += 1;
        newLn += 1;
        i += 1;
      }
    });
    return (
      '<table class="split-table">' +
      '<colgroup><col style="width:42px"><col style="width:calc(50% - 42px)"><col style="width:42px"><col style="width:calc(50% - 42px)"></colgroup>' +
      '<thead><tr><th colspan="2" class="sp-sep">Before (Vulnerable)</th><th colspan="2">After (Patched)</th></tr></thead>' +
      '<tbody>' + rows + '</tbody></table>'
    );
  }

  /* TAB 1 (Default): Two-Column Attack Proof vs Verified Patch */
  function renderProofVsPatchTab(f, idx) {
    const symsHtml = (f.affected_symbols || []).slice(0, 4).map(function (sy) {
      return '<span class="sym-chip">' + escHtml(sy) + '</span>';
    }).join("");

    const evChips = [];
    if (Array.isArray(f.attack_chains) && f.attack_chains.length > 0) {
      evChips.push('<span class="badge badge-purple badge-xs">⛓ Chain (' + f.attack_chains.length + ')</span>');
    }
    (f.cited_labels || []).slice(0, 6).forEach(function (lbl) {
      evChips.push('<span class="ev-chip">' + escHtml(lbl) + '</span>');
    });
    if (f.sast_tools && f.sast_tools.length) {
      evChips.push('<span class="ev-chip">SAST: ' + escHtml(f.sast_tools.join(", ")) + '</span>');
    }

    const blueTxt = f.blue_stance ? f.blue_stance : "not recorded";
    const verIndepBadge = f.verifier_independent ? ' <span class="badge badge-teal badge-xs">Independent</span>' : '';
    const verTxt = f.verifier_stance ? escHtml(f.verifier_stance) + verIndepBadge : escHtml("not recorded");
    const judgeDisBadge = f.judge_disagrees ? ' <span class="badge badge-amber badge-xs">Disagrees</span>' : '';
    const judgeTxt = f.judge_verdict ? escHtml(f.judge_verdict) + judgeDisBadge : escHtml("not invoked");
    const guardNotes = [];
    if (f.blue_challenge && f.blue_challenge.toLowerCase() !== (f.blue_stance || "").toLowerCase()) {
      guardNotes.push('<div><strong>Blue Challenge:</strong> ' + escHtml(f.blue_challenge) + '</div>');
    }
    if (f.blue_rationale) {
      guardNotes.push('<div><strong>Blue Rationale:</strong> ' + escHtml(f.blue_rationale) + '</div>');
    }
    if (f.verifier_rationale) {
      guardNotes.push('<div><strong>Verifier Rationale:</strong> ' + escHtml(f.verifier_rationale) + '</div>');
    }
    if (f.judge_rationale) {
      guardNotes.push('<div><strong>Judge Rationale:</strong> ' + escHtml(f.judge_rationale) + '</div>');
    }

    let pocHtml = "";
    const primaryPocCode = primaryPocText(f);
    const standalonePocCode = pocText(f.poc_standalone_code, f.poc_standalone_filename, f.poc_standalone_altered);
    if (f.has_poc_code || f.poc_omitted_by_budget || (f.poc_status && f.poc_status !== "none")) {
      const policyBadge = '<span class="poc-policy-tag">execution: ' + escHtml(f.poc_execution || POC_POLICY) + '</span>';
      const fnHtml = f.poc_code_filename ? '<span class="poc-fn">' + escHtml(f.poc_code_filename) + '</span>' : '';
      const epBadges = [];
      if (f.poc_entrypoint) epBadges.push('<span class="badge badge-sky badge-xs">entry: ' + escHtml(f.poc_entrypoint) + '</span>');
      if (f.poc_control_entrypoint) epBadges.push('<span class="badge badge-teal badge-xs">control: ' + escHtml(f.poc_control_entrypoint) + '</span>');
      const copyPocBtn = f.has_poc_code
        ? '<button type="button" class="copy-btn" data-act="copy-poc">Copy PoC' + (f.poc_altered ? ' (altered)' : '') + '</button>'
        : '';

      let warnBanner = "";
      if (f.poc_status === "policy_denied" || f.poc_status === "compile_failed") {
        const diagParts = [];
        if (f.poc_policy_verdict) diagParts.push("policy=" + f.poc_policy_verdict);
        if (f.poc_compile_reason || f.poc_reason) diagParts.push(f.poc_compile_reason || f.poc_reason);
        if (Array.isArray(f.poc_policy_violations) && f.poc_policy_violations.length) {
          diagParts.push("violations: " + f.poc_policy_violations.join("; "));
        }
        warnBanner =
          '<div class="poc-warn-banner">' +
            '<strong>PoC Diagnostic (' + escHtml(f.poc_status) + '):</strong> ' +
            escHtml(diagParts.join(" — ") || "Rejected by compile or policy gate; source retained below for developer inspection.") +
          '</div>';
      }

      const cmdBarHtml = f.poc_one_line_command
        ? '<div class="poc-cmd-bar">' +
            '<code class="poc-cmd-code" title="' + escHtml(f.poc_one_line_command) + '">' + escHtml(f.poc_one_line_command) + '</code>' +
            '<button type="button" class="copy-btn" data-act="copy-poc-cmd">Copy 1-Line Repro' + (f.poc_command_altered ? ' (altered)' : '') + '</button>' +
          '</div>' + (f.poc_command_altered ? alteredNote(POC_ALTERED) : '')
        : '';

      let codeBody = "";
      if (f.has_poc_code && primaryPocCode) {
        codeBody = '<div class="code-pre-wrap"><pre class="code-pre"><code>' + renderCodeWithLineNumbers(primaryPocCode) + '</code></pre></div>';
      } else if (!f.has_poc_code && f.poc_omitted_by_budget) {
        codeBody = '<div class="poc-foot"><strong>Omitted by PoC budget cap</strong> — Candidate exceeded run PoC generation budget; rely on direct evidence and FP-guard audit.</div>';
      } else {
        codeBody = '<div class="poc-foot">PoC State: <strong>' + escHtml(f.poc_status) + '</strong> (' + escHtml(f.poc_label) + ') — No reproducer source file emitted.</div>';
      }

      let standaloneHtml = "";
      if (f.poc_standalone_code && f.poc_standalone_code.trim() && f.poc_standalone_code.trim() !== (f.poc_code || f.poc_code_snippet || "").trim()) {
        standaloneHtml =
          '<details class="poc-standalone-details">' +
            '<summary><span>Standalone Reproducer (' + escHtml(f.poc_standalone_filename || "repro_standalone") + ')</span>' +
              '<button type="button" class="copy-btn" data-act="copy-poc-standalone">Copy Standalone' + (f.poc_standalone_altered ? ' (altered)' : '') + '</button></summary>' +
            (f.poc_standalone_altered ? alteredNote(POC_ALTERED) : '') +
            '<div class="code-pre-wrap"><pre class="code-pre"><code>' + renderCodeWithLineNumbers(standalonePocCode) + '</code></pre></div>' +
          '</details>';
      }

      const pocFootTxt = [f.poc_reason, f.poc_description].filter(Boolean).join(" — ");
      pocHtml =
        '<div class="poc-box poc-code">' +
          '<div class="poc-hd">' +
            '<div class="poc-hd-left">' +
              '<span class="badge ' + pocBadgeClass(f.poc_status) + '">' + escHtml(f.poc_label) + '</span>' +
              policyBadge +
              fnHtml +
              epBadges.join("") +
            '</div>' +
            copyPocBtn +
          '</div>' +
          warnBanner +
          cmdBarHtml +
          (f.poc_altered ? alteredNote(POC_ALTERED) : '') +
          codeBody +
          standaloneHtml +
          (pocFootTxt ? '<div class="poc-foot">' + escHtml(pocFootTxt) + '</div>' : '') +
        '</div>';
    } else {
      pocHtml =
        '<div class="no-poc-box mono">' +
          '<strong>PoC State:</strong> <code>no_poc_candidate</code> &mdash; No PoC candidate was generated for this finding; ' +
          'rely on direct source/graph/binary evidence and the Adversarial FP-Guard Trail above.' +
        '</div>';
    }

    const invParts = [];
    if (f.violated_invariant) {
      invParts.push('<div class="inv-card inv-violated"><div class="inv-lbl">Violated Invariant</div><div>' + escHtml(f.violated_invariant) + '</div></div>');
    }
    if (f.corrected_invariant) {
      invParts.push('<div class="inv-card inv-corrected"><div class="inv-lbl">Corrected Invariant</div><div>' + escHtml(f.corrected_invariant) + '</div></div>');
    }
    if (!invParts.length && f.remediation_reason) {
      invParts.push('<div class="inv-card"><div class="inv-lbl">Remediation Status (' + escHtml(f.remediation_status) + ')</div><div>' + escHtml(f.remediation_reason) + '</div></div>');
    }
    if (!invParts.length) {
      invParts.push('<div class="inv-card"><div class="inv-lbl">Invariant Custody</div><div>No automated remediation proposal emitted for this record; developer invariant design required.</div></div>');
    }

    let diffHtml = "";
    if (f.has_patch && f.diff && f.diff.files && f.diff.files.length) {
      const fileCount = Number(f.diff.file_count) || f.diff.files.length;
      const linesAdded = Number(f.diff.lines_added) || 0;
      const linesRemoved = Number(f.diff.lines_removed) || 0;
      const firstPath = f.diff.files[0].path + (fileCount > 1 ? " (+" + (fileCount - 1) + " files)" : "");
      diffHtml =
        '<div class="diff-dark diff-code">' +
          '<div class="diff-dark-hd">' +
            '<div class="diff-hd-left">' +
              '<span class="diff-file">' + escHtml(firstPath) + '</span>' +
              '<span class="diff-stat-add">+' + linesAdded + '</span>' +
              '<span class="diff-stat-del">-' + linesRemoved + '</span>' +
            '</div>' +
            (f.patch_altered ? '' : '<div class="diff-hd-btns">' +
              '<button type="button" class="copy-btn" data-act="copy-patch">Copy Patch</button>' +
              '<button type="button" class="copy-btn" data-act="dl-patch">.patch</button>' +
            '</div>') +
          '</div>' +
          (f.patch_altered ? alteredNote(PATCH_ALTERED) : '') +
          '<div class="diff-pre">' + renderCompactDiffLines(f.diff) + '</div>' +
        '</div>';
    } else {
      diffHtml =
        '<div class="no-poc-box mono">' +
          '<strong>Patch Diff:</strong> None (<code>' + escHtml(f.remediation_status || "no_proposal") + '</code>)' +
          (f.remediation_reason ? ' &mdash; ' + escHtml(f.remediation_reason) : '') +
        '</div>';
    }

    const ctrlBadges = ['<span class="badge badge-blue">' + escHtml(f.cwe_id || "Unmapped") + '</span>'];
    if (f.asvs_sections && f.asvs_sections.length) {
      f.asvs_sections.slice(0, 6).forEach(function (sec, aIdx) {
        const tip = (f.asvs_titles && f.asvs_titles[aIdx]) ? f.asvs_titles[aIdx] : ("OWASP ASVS 5.0.0 " + sec);
        ctrlBadges.push('<span class="badge badge-teal" title="' + escHtml(tip) + '">ASVS ' + escHtml(sec) + '</span>');
      });
    } else {
      ctrlBadges.push('<span class="badge badge-slate">ASVS Unmapped</span>');
    }

    const summaryText = f.summary || f.rationale || "No narrative summary attached to claim.";
    const directEv = Number(f.direct_evidence_count) || 0;
    const analystEv = Number(f.analyst_evidence_count) || 0;

    return (
      '<div class="atlas-split">' +
        '<div class="atlas-col atlas-col-left">' +
          '<div class="col-banner col-banner-attack">' +
            '<span>ATTACK PROOF &amp; FP-GUARD AUDIT</span>' +
            '<span>#' + (idx + 1) + '</span>' +
          '</div>' +
          '<div class="loc-bar">' +
            '<span class="loc-chip">' + escHtml(f.primary_location) + '</span>' +
            '<button type="button" class="btn-copy-inline" data-act="copy-loc">Copy</button>' +
            symsHtml +
          '</div>' +
          '<div class="ev-strip">' +
            '<span class="mono" style="font-weight:800;color:var(--ink);">Direct Ev: ' + directEv + '</span>' +
            '<span>&middot;</span>' +
            '<span class="mono" style="font-weight:700;">Analyst Ev: ' + analystEv + '</span>' +
            evChips.join("") +
          '</div>' +
          '<p class="summary-prose">' + escHtml(summaryText) + '</p>' +
          '<div class="guard-box">' +
            '<div class="guard-hd">Adversarial False-Positive Guard Trail</div>' +
            '<div class="guard-steps">' +
              '<div class="guard-step"><span class="guard-role">1. Blue Team</span><span class="guard-val">' + escHtml(blueTxt) + '</span></div>' +
              '<div class="guard-step"><span class="guard-role">2. Verifier</span><span class="guard-val">' + verTxt + '</span></div>' +
              '<div class="guard-step"><span class="guard-role">3. Judge</span><span class="guard-val">' + judgeTxt + '</span></div>' +
            '</div>' +
            (guardNotes.length ? '<div class="guard-note">' + guardNotes.join("") + '</div>' : '') +
          '</div>' +
          pocHtml +
        '</div>' +

        '<div class="atlas-col atlas-col-right">' +
          '<div class="col-banner col-banner-fix">' +
            '<span>VERIFIED PATCH &amp; INVARIANT</span>' +
            '<span>' + escHtml(f.validation_label) + '</span>' +
          '</div>' +
          '<div class="inv-stack">' + invParts.join("") + '</div>' +
          diffHtml +
          '<div class="receipt-strip">' +
            '<div class="receipt-top">' +
              '<span class="badge ' + valBadgeClass(f.validation_status) + '">' + escHtml(f.validation_label) + '</span>' +
              '<span class="mono muted" style="font-size:10.5px;font-weight:700;">Receipt: ' + escHtml(f.validation_status) + '</span>' +
            '</div>' +
            '<div class="receipt-reason">' + escHtml(f.validation_reason || "No automated validation receipt emitted for this finding.") + '</div>' +
            '<div class="ctrl-badges">' + ctrlBadges.join("") + '</div>' +
          '</div>' +
        '</div>' +
      '</div>'
    );
  }

  /* TAB 2: Full Interactive Side-by-Side / Unified IDE Diff Viewer */
  function renderSideBySideDiffTab(f) {
    let diffBlock = "";
    if (!f.has_patch || !f.diff || !f.diff.files || !f.diff.files.length) {
      diffBlock =
        '<div class="no-poc-box">' +
        '<strong>No Source Diff Attached</strong> &mdash; Remediation status: <code>' +
        escHtml(f.remediation_status || "none") + '</code>.' +
        (f.remediation_reason ? '<div style="margin-top:6px;">' + escHtml(f.remediation_reason) + '</div>' : '') +
        '</div>';
    } else {
      const themeCls = state.diffTheme === "light" ? " light-theme" : "";
      const fileCount = Number(f.diff.file_count) || f.diff.files.length;
      const linesAdded = Number(f.diff.lines_added) || 0;
      const linesRemoved = Number(f.diff.lines_removed) || 0;
      let filesHtml = "";
      f.diff.files.forEach(function (fileObj) {
        const hcount = (fileObj.hunks || []).length;
        const lineSpan = (fileObj.hunks || [])
          .map(function (h) {
            const hdr = h.header || ((h.diff_lines && h.diff_lines[0] && h.diff_lines[0].indexOf("@@") === 0) ? h.diff_lines[0] : "");
            const st = hdr ? resolveHunkStarts(parseHunkHeader(hdr), h).oldLn : (Number(h.start_line) || 0);
            return st ? "L" + st + (h.end_line && Number(h.end_line) >= st ? "-" + Number(h.end_line) : "") : "";
          })
          .filter(Boolean)
          .join(", ");
        filesHtml +=
          '<div class="diff-file-hdr">' +
          '<span>' + escHtml(fileObj.path || f.file_path) + '</span>' +
          '<span>' + hcount + ' hunk' + (hcount === 1 ? '' : 's') + (lineSpan ? ' &middot; ' + escHtml(lineSpan) : '') + '</span>' +
          '</div>' +
          '<div class="diff-scroll">' +
          (state.diffMode === "split" ? renderSplitTable(fileObj) : renderUnifiedTable(fileObj)) +
          '</div>';
      });
      diffBlock =
        '<div class="ide-diff-box' + themeCls + '">' +
        '<div class="diff-toolbar">' +
          '<div class="dt-left">' +
            '<span class="dt-title">IDE SOURCE DIFF</span>' +
            '<span class="dt-stats">' +
              fileCount + ' file' + (fileCount === 1 ? '' : 's') + ' &middot; ' +
              '<span class="dt-add">+' + linesAdded + '</span> ' +
              '<span class="dt-del">-' + linesRemoved + '</span>' +
            '</span>' +
          '</div>' +
          '<div class="dt-actions">' +
            '<div class="diff-mode-seg" role="group" aria-label="Diff view mode">' +
              '<button type="button" class="dm-btn' + (state.diffMode === "split" ? " active" : "") + '" data-diff-mode="split">Split Before | After</button>' +
              '<button type="button" class="dm-btn' + (state.diffMode === "unified" ? " active" : "") + '" data-diff-mode="unified">Unified Diff</button>' +
            '</div>' +
            '<button type="button" class="dt-btn" data-act="diff-theme">' + (state.diffTheme === "dark" ? "Light IDE" : "Dark IDE") + '</button>' +
            (f.patch_altered ? '' : '<button type="button" class="dt-btn" data-act="copy-patch">Copy Patch</button>' +
            '<button type="button" class="dt-btn dt-btn-primary" data-act="dl-patch">Download .patch</button>') +
          '</div>' +
        '</div>' +
        (f.patch_altered ? alteredNote(PATCH_ALTERED) : '') +
        filesHtml +
        '</div>';
    }

    const gates = (f.validation_gate_checks && typeof f.validation_gate_checks === "object") ? f.validation_gate_checks : {};
    const bc = (f.build_comparison && typeof f.build_comparison === "object") ? f.build_comparison : {};
    const sc = (f.static_checks && typeof f.static_checks === "object") ? f.static_checks : {};
    const sem = (f.semantic_assessment && typeof f.semantic_assessment === "object") ? f.semantic_assessment : null;

    let bcHtml = "";
    if (bc.status || bc.reason || bc.compiler || bc.baseline_exit_code != null || bc.patched_exit_code != null) {
      const ecParts = [];
      if (bc.compiler) ecParts.push("compiler: <code>" + escHtml(bc.compiler) + "</code>");
      if (bc.baseline_exit_code != null || bc.baseline_status) {
        ecParts.push("baseline: <code>" + escHtml(bc.baseline_exit_code != null ? ("exit " + bc.baseline_exit_code) : bc.baseline_status) + "</code>");
      }
      if (bc.patched_exit_code != null || bc.patched_status) {
        ecParts.push("patched: <code>" + escHtml(bc.patched_exit_code != null ? ("exit " + bc.patched_exit_code) : bc.patched_status) + "</code>");
      }
      bcHtml =
        '<div>' +
          (bc.status ? '<span class="badge badge-teal badge-xs">' + escHtml(bc.status) + '</span> ' : '') +
          (ecParts.length ? '<span class="mono" style="font-size:11px;">' + ecParts.join(" &middot; ") + '</span>' : '') +
          (bc.reason ? '<div style="margin-top:4px;">' + escHtml(bc.reason) + '</div>' : '') +
        '</div>';
    } else if (gates.build && (gates.build.status || gates.build.reason)) {
      bcHtml =
        '<div><span class="badge badge-slate badge-xs">' + escHtml(gates.build.status || "not_performed") + '</span> ' +
        escHtml(gates.build.reason || "Build comparison not performed.") + '</div>';
    } else {
      bcHtml = '<span class="muted">No build comparison recorded.</span>';
    }

    let scHtml = "";
    if (sc.patched || sc.status || (Array.isArray(sc.languages) && sc.languages.length)) {
      const scBadges = [];
      if (sc.patched || sc.status) scBadges.push('<span class="badge badge-teal badge-xs">' + escHtml(sc.patched || sc.status) + '</span>');
      if (Array.isArray(sc.languages) && sc.languages.length) scBadges.push('<span class="mono">lang: ' + escHtml(sc.languages.join(", ")) + '</span>');
      if (sc.parser) scBadges.push('<span class="mono">parser: ' + escHtml(sc.parser) + '</span>');
      if (sc.syntax_valid != null) scBadges.push('<span class="mono">syntax_valid=' + escHtml(String(sc.syntax_valid)) + '</span>');
      if (sc.guard_pattern_detected != null) scBadges.push('<span class="mono">guard=' + escHtml(String(sc.guard_pattern_detected)) + '</span>');
      if (sc.function_names_preserved != null) scBadges.push('<span class="mono">fn_preserved=' + escHtml(String(sc.function_names_preserved)) + '</span>');
      const diagHtml = (Array.isArray(sc.diagnostics) && sc.diagnostics.length)
        ? '<ul class="spec-list">' + sc.diagnostics.map(function (d) { return '<li>' + escHtml(d) + '</li>'; }).join("") + '</ul>'
        : '';
      scHtml = '<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">' + scBadges.join(" &middot; ") + '</div>' + diagHtml;
    } else if ((gates.static_checks || gates.static) && ((gates.static_checks || gates.static).reason || (gates.static_checks || gates.static).status)) {
      const sg = gates.static_checks || gates.static;
      scHtml = '<span class="badge badge-slate badge-xs">' + escHtml(sg.status || "unknown") + '</span> ' + escHtml(sg.reason || "");
    } else {
      scHtml = '<span class="muted">No static AST/lexical check receipt recorded.</span>';
    }

    let semHtml = '<span class="muted">No semantic assessment receipt.</span>';
    if (sem) {
      const evCnt = Number(sem.evidence_count) || (Array.isArray(sem.evidence_ids) ? sem.evidence_ids.length : 0);
      const rcHtml = (Array.isArray(sem.residual_concerns) && sem.residual_concerns.length)
        ? '<div style="margin-top:5px;"><strong>Residual Concerns:</strong><ul class="spec-list">' +
          sem.residual_concerns.map(function (c) { return '<li>' + escHtml(c) + '</li>'; }).join("") + '</ul></div>'
        : '';
      semHtml =
        '<div><span class="badge badge-green badge-xs">' + escHtml(sem.decision || "assessed") + '</span>' +
        (evCnt ? ' <span class="mono" style="font-size:11px;">(' + evCnt + ' cited evidence relations)</span>' : '') +
        (sem.reason ? '<div style="margin-top:5px;">' + escHtml(sem.reason) + '</div>' : '') +
        rcHtml + '</div>';
    }

    return (
      '<div class="detail-tab-pad">' +
        diffBlock +
        '<div class="vr-grid">' +
          '<div class="vr-item"><div class="vr-k">Validation Status &amp; Reason</div><div class="vr-v">' +
            '<span class="badge ' + valBadgeClass(f.validation_status) + '">' + escHtml(f.validation_label) + ' (' + escHtml(f.validation_status) + ')</span>' +
            '<div style="margin-top:6px;">' + escHtml(f.validation_reason || "No validation receipt emitted.") + '</div>' +
          '</div></div>' +
          '<div class="vr-item"><div class="vr-k">Build Comparison</div><div class="vr-v">' + bcHtml + '</div></div>' +
        '</div>' +
        '<div class="vr-grid">' +
          '<div class="vr-item"><div class="vr-k">Static AST / Lexical Checks</div><div class="vr-v">' + scHtml + '</div></div>' +
          '<div class="vr-item"><div class="vr-k">Semantic Assessment</div><div class="vr-v">' + semHtml + '</div></div>' +
        '</div>' +
      '</div>'
    );
  }

  /* TAB 3: Full Evidence, Compiler/Binary/DWARF/Decompiler, ASVS, Validation Gates, Attack Chains & Raw JSON */
  function renderFullEvidenceTab(f) {
    const locsHtml = (f.affected_locations || []).length
      ? f.affected_locations.map(function (l) { return '<code>' + escHtml(l) + '</code>'; }).join(" ")
      : '<span class="muted">None recorded</span>';
    const citedPills = (f.cited_labels || []).length
      ? f.cited_labels.map(function (c) { return '<span class="badge badge-teal badge-xs">' + escHtml(c) + '</span>'; }).join(" ")
      : '<span class="muted">None recorded</span>';
    const toolsPills = (f.sast_tools || []).length
      ? f.sast_tools.map(function (t) { return '<span class="badge badge-blue badge-xs">' + escHtml(t) + '</span>'; }).join(" ")
      : '<span class="badge badge-purple badge-xs">No SAST Tool (Blind Discovery)</span>';
    const asvsDetail = (f.asvs_titles && f.asvs_titles.length)
      ? '<ul class="spec-list">' + f.asvs_titles.map(function (t) { return '<li>' + escHtml(t) + '</li>'; }).join("") + '</ul>'
      : ((f.asvs_sections || []).length ? '<div class="mono">' + escHtml(f.asvs_sections.join(", ")) + '</div>' : '<span class="muted">No ASVS 5.0.0 mapping recorded.</span>');

    let advHtml = '<div class="spec-subcard"><h4>Adversarial Adjudication Trail (Red / Blue / Verifier / Judge)</h4>';
    if (f.red_statement) {
      advHtml += '<div style="margin-bottom:5px;"><strong>Red Hypothesis:</strong> ' + escHtml(f.red_statement) + '</div>';
    }
    advHtml += '<div style="margin-bottom:5px;"><strong>Blue Team (' + escHtml(f.blue_stance || "not recorded") + '):</strong> ' +
      escHtml(f.blue_rationale || f.blue_challenge || "No Blue rationale recorded.") + '</div>';
    advHtml += '<div style="margin-bottom:5px;"><strong>Verifier (' + escHtml(f.verifier_stance || "not recorded") + ')' +
      (f.verifier_independent ? ' <span class="badge badge-teal badge-xs">Independent</span>' : '') + ':</strong> ' +
      escHtml(f.verifier_rationale || "No separate verifier rationale recorded.") + '</div>';
    advHtml += '<div><strong>Judge (' + escHtml(f.judge_verdict || "not invoked") + ')' +
      (f.judge_disagrees ? ' <span class="badge badge-amber badge-xs">Disagrees</span>' : '') + ':</strong> ' +
      escHtml(f.judge_rationale || "No judge rationale recorded.") + '</div>';
    if (f.ship_block_status === "ship_blocking" && Array.isArray(f.ship_block_reasons) && f.ship_block_reasons.length) {
      advHtml += '<div style="margin-top:6px;color:var(--red);"><strong>Ship-Blocking Reasons:</strong> ' + escHtml(f.ship_block_reasons.join("; ")) + '</div>';
    }
    advHtml += '</div>';

    let evPrevHtml = "";
    if (Array.isArray(f.evidence_preview) && f.evidence_preview.length) {
      evPrevHtml =
        '<div class="spec-subcard"><h4>Evidence Relations Preview (' + f.evidence_preview.length + ')</h4>' +
        '<table class="gate-tbl"><thead><tr><th>Relation ID</th><th>Locator</th><th>Kind / Admissibility</th><th>Predicate</th></tr></thead><tbody>' +
        f.evidence_preview.map(function (ev) {
          return '<tr><td class="mono">' + escHtml(ev.relation_id || "—") + '</td>' +
            '<td class="mono">' + escHtml(ev.locator || "—") + '</td>' +
            '<td class="mono">' + escHtml([ev.kind, ev.admissibility].filter(Boolean).join(" / ") || "—") + '</td>' +
            '<td>' + escHtml(ev.predicate || "—") + '</td></tr>';
        }).join("") +
        '</tbody></table></div>';
    }

    let chainsHtml = "";
    if (Array.isArray(f.attack_chains) && f.attack_chains.length) {
      chainsHtml =
        '<div class="spec-subcard"><h4>Attack Chains (' + f.attack_chains.length + ')</h4><ul class="spec-list">' +
        f.attack_chains.map(function (ch) {
          const cid = ch.chain_id || "chain";
          const meta = [ch.composed_severity, ch.status, ch.disposition].filter(Boolean).join(" · ");
          const comp = Array.isArray(ch.component_claim_ids) && ch.component_claim_ids.length
            ? " [" + ch.component_claim_ids.length + " claims]"
            : "";
          return '<li><code>' + escHtml(cid) + '</code>' + (meta ? ' (' + escHtml(meta) + ')' : '') +
            (ch.objective ? ' — ' + escHtml(ch.objective) : '') + escHtml(comp) + '</li>';
        }).join("") +
        '</ul></div>';
    }

    let gatesHtml = "";
    const gatesObj = (f.validation_gate_checks && typeof f.validation_gate_checks === "object") ? f.validation_gate_checks : {};
    const gateKeys = Object.keys(gatesObj);
    if (gateKeys.length) {
      gatesHtml =
        '<div class="spec-subcard"><h4>Validation Gate Checks (' + gateKeys.length + ' Gates)</h4>' +
        '<table class="gate-tbl"><thead><tr><th>Gate</th><th>Status</th><th>Reason</th></tr></thead><tbody>' +
        gateKeys.map(function (gk) {
          const gv = gatesObj[gk] || {};
          return '<tr><td class="mono">' + escHtml(gk) + '</td>' +
            '<td class="mono"><strong>' + escHtml(gv.status || "—") + '</strong></td>' +
            '<td>' + escHtml(gv.reason || "—") + '</td></tr>';
        }).join("") +
        '</tbody></table></div>';
    }

    let regHtml = '<div class="spec-subcard"><h4>Regression Specification</h4>';
    const reg = f.regression_spec && typeof f.regression_spec === "object" ? f.regression_spec : null;
    if (reg) {
      if (reg.before) regHtml += '<div style="margin-bottom:5px;"><strong>Before:</strong> ' + escHtml(reg.before) + '</div>';
      if (reg.after) regHtml += '<div style="margin-bottom:5px;"><strong>After:</strong> ' + escHtml(reg.after) + '</div>';
      if (reg.safety_assertion) regHtml += '<div style="margin-bottom:5px;"><strong>Safety Assertion:</strong> ' + escHtml(reg.safety_assertion) + '</div>';
      ["assertions", "positive_cases", "negative_cases", "fixtures"].forEach(function (k) {
        if (Array.isArray(reg[k]) && reg[k].length) {
          regHtml += '<strong>' + escHtml(k.replace("_", " ")) + ':</strong><ul class="spec-list">' +
            reg[k].map(function (a) { return '<li>' + escHtml(typeof a === "string" ? a : JSON.stringify(a)) + '</li>'; }).join("") + '</ul>';
        }
      });
    } else {
      regHtml += '<div class="muted">No structured regression spec emitted for this finding.</div>';
    }
    regHtml += '</div>';

    let extraLists = "";
    [
      ["Compatibility Effects", f.compatibility_effects],
      ["Affected Interfaces", f.affected_interfaces],
      ["Deployment Prerequisites", f.deployment_prerequisites],
      ["Residual Risks", f.residual_risks],
      ["Validation Checks", f.validation_checks],
    ].forEach(function (pair) {
      const items = pair[1];
      if (Array.isArray(items) && items.length) {
        extraLists += '<div class="spec-subcard"><h4>' + escHtml(pair[0]) + ' (' + items.length + ')</h4><ul class="spec-list">' +
          items.map(function (x) { return '<li>' + escHtml(typeof x === "string" ? x : JSON.stringify(x)) + '</li>'; }).join("") +
          '</ul></div>';
      } else if (typeof items === "string" && items.trim()) {
        extraLists += '<div class="spec-subcard"><h4>' + escHtml(pair[0]) + '</h4><div>' + escHtml(items) + '</div></div>';
      }
    });

    let pocTab3Html = "";
    if (f.poc_readme || f.poc_one_line_command || (!f.has_poc_code && f.poc_omitted_by_budget)) {
      pocTab3Html = '<div class="spec-subcard"><h4>PoC Reproducer README &amp; Execution Metadata</h4>';
      if (f.poc_one_line_command) {
        pocTab3Html += '<div style="margin-bottom:6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">' +
          '<strong>1-Line Repro:</strong> <code>' + escHtml(f.poc_one_line_command) + '</code> ' +
          '<button type="button" class="btn-copy-inline" data-act="copy-poc-cmd">Copy 1-Line Repro' + (f.poc_command_altered ? ' (altered)' : '') + '</button></div>' +
          (f.poc_command_altered ? alteredNote(POC_ALTERED) : '');
      }
      if (!f.has_poc_code && f.poc_omitted_by_budget) {
        pocTab3Html += '<div style="margin-bottom:6px;"><strong>PoC Budget Custody:</strong> Omitted by PoC budget cap.</div>';
      }
      if (f.poc_readme) {
        pocTab3Html += '<div style="font-size:12px;color:var(--ink-2);white-space:pre-wrap;">' + escHtml(f.poc_readme) + '</div>';
      }
      pocTab3Html += '</div>';
    }

    const rawJsonStr = JSON.stringify(f, null, 2);

    return (
      '<div class="detail-tab-pad">' +
        '<div class="vr-grid">' +
          '<div class="vr-item"><div class="vr-k">Claim Identity &amp; Custody</div><div class="vr-v mono" style="font-size:11px;">' +
            'Claim: ' + escHtml(f.claim_id) + '<br>' +
            'Package: ' + escHtml(f.finding_package_id || "none") + '<br>' +
            'Adjudicated: ' + escHtml(f.adjudicated_state || f.triage_label) +
            (f.technical_severity_floor ? '<br>Severity Floor: ' + escHtml(f.technical_severity_floor) : '') +
            (f.proposing_team ? '<br>Proposer: ' + escHtml(f.proposing_team) : '') +
            (f.review_area ? '<br>Area: ' + escHtml(f.review_area) : '') +
          '</div></div>' +
          '<div class="vr-item"><div class="vr-k">Affected Locations &amp; SAST Corroboration</div><div class="vr-v">' +
            '<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:6px;">' + locsHtml + '</div>' +
            '<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:4px;">' + toolsPills + '</div>' +
            '<div class="mono muted" style="font-size:10.5px;">Rules: ' + escHtml((f.sast_rules || []).join(", ") || "None") + '</div>' +
          '</div></div>' +
        '</div>' +
        '<div class="vr-grid">' +
          '<div class="vr-item"><div class="vr-k">Cited Evidence Proof Sources (Compiler / Binary / DWARF / Decompiler / Graph / Source)</div>' +
            '<div class="vr-v" style="display:flex;flex-wrap:wrap;gap:4px;margin-top:4px;">' + citedPills + '</div>' +
            (f.cited_summary ? '<div class="vr-v" style="margin-top:6px;">' + escHtml(f.cited_summary) + '</div>' : '') +
          '</div>' +
          '<div class="vr-item"><div class="vr-k">OWASP ASVS 5.0.0 &amp; CWE Mapping (' + escHtml(f.cwe_id) + ')</div><div class="vr-v">' + asvsDetail + '</div></div>' +
        '</div>' +
        advHtml +
        evPrevHtml +
        chainsHtml +
        gatesHtml +
        (f.rationale ? '<div class="spec-subcard"><h4>Full Triage / Adjudication Rationale</h4><div style="font-size:12px;color:var(--ink-2);">' + escHtml(f.rationale) + '</div></div>' : '') +
        pocTab3Html +
        regHtml +
        extraLists +
        '<details class="raw-json-details">' +
          '<summary><span>Raw Sealed Finding Record JSON (' + escHtml(f.ticket_id) + ')</span><button type="button" class="copy-btn" data-act="copy-json">Copy JSON</button></summary>' +
          '<pre class="raw-json-pre"><code>' + escHtml(rawJsonStr) + '</code></pre>' +
        '</details>' +
      '</div>'
    );
  }

  function renderDetailPane(f, idx) {
    const pane = document.getElementById("detail-pane");
    if (!pane) return;
    if (!FINDINGS.length) {
      pane.innerHTML =
        '<div style="padding:54px 24px;text-align:center;color:var(--muted);">' +
        '<strong>No findings recorded for this run yet.</strong>' +
        '<div style="margin-top:8px;">When findings, PoC reproducers, or validated remediation diffs are published for this run, they will appear here for split-pane triage.</div></div>';
      return;
    }
    if (!f) {
      const actCount = Number(SUMMARY.actionable_count) || 0;
      pane.innerHTML =
        '<div style="padding:54px 24px;text-align:center;color:var(--muted);">' +
        '<strong>No finding matches the active filters.</strong>' +
        '<div style="margin-top:8px;">Click <strong>Clear Filters</strong> or select <strong>All (' + actCount + ')</strong> in the Proof Tier bar above.</div></div>';
      return;
    }

    const isFixed = state.fixedSet.has(f.ticket_id);
    const storyPts = Number(f.story_points) || 0;
    const diffAdd = (f.diff && Number(f.diff.lines_added)) || 0;
    const diffDel = (f.diff && Number(f.diff.lines_removed)) || 0;
    const shipBadge = f.ship_block_status === "ship_blocking"
      ? '<span class="badge badge-red" title="' + escHtml((f.ship_block_reasons || []).join("; ") || "Ship blocking finding") + '">SHIP BLOCKING</span>'
      : '';
    const floorBadge = f.technical_severity_floor
      ? '<span class="badge badge-amber" title="Technical severity floor">Floor: ' + escHtml(f.technical_severity_floor) + '</span>'
      : '';
    let bodyHtml = "";
    if (state.inspectorTab === "proof_patch") {
      bodyHtml = renderProofVsPatchTab(f, idx);
    } else if (state.inspectorTab === "side_by_side") {
      bodyHtml = renderSideBySideDiffTab(f);
    } else {
      bodyHtml = renderFullEvidenceTab(f);
    }

    pane.innerHTML =
      '<div class="detail-sticky-hdr">' +
        '<div class="dsh-meta-row">' +
          '<div class="dsh-meta-left">' +
            '<span class="tier-pill tier-pill-' + escHtml(f.tier) + '">' + escHtml(TIER_BADGES[f.tier] || f.tier) + '</span>' +
            '<span class="ticket-id-tag">' + escHtml(f.ticket_id) + ' &middot; ' + escHtml(f.short_id) + '</span>' +
            '<span class="badge ' + sevBadgeClass(f.severity) + '">' + escHtml(sevLabel(f.severity)) + '</span>' +
            shipBadge +
            floorBadge +
            overlapBadgeHtml(f.overlap_tag) +
            '<span class="badge badge-slate">' + escHtml(f.lane) + '</span>' +
          '</div>' +
          '<div class="dsh-meta-right">' +
            '<span class="dsh-effort">' + escHtml(f.component) + ' &middot; ' + escHtml(f.language) + ' &middot; ' + escHtml(f.effort_label) + ' (' + storyPts + ' pts)</span>' +
            '<button type="button" class="hdr-btn" data-act="copy-patch"' + (f.has_patch && !f.patch_altered ? '' : ' disabled') + (f.patch_altered ? ' title="' + escHtml(PATCH_ALTERED) + '"' : '') + '>Copy Patch</button>' +
            '<button type="button" class="hdr-btn hdr-btn-primary" data-act="dl-patch"' + (f.has_patch && !f.patch_altered ? '' : ' disabled') + (f.patch_altered ? ' title="' + escHtml(PATCH_ALTERED) + '"' : '') + '>Download .patch</button>' +
            '<button type="button" class="hdr-btn" data-act="copy-poc"' + (f.has_poc_code ? '' : ' disabled') + '>Copy PoC' + (f.poc_altered ? ' (altered)' : '') + '</button>' +
            '<button type="button" class="btn-mark-fixed' + (isFixed ? ' fixed' : '') + '" data-act="toggle-fixed">' + (isFixed ? 'Fixed ✓' : 'Mark Fixed ✓') + '</button>' +
          '</div>' +
        '</div>' +
        '<div class="dsh-title-row">' +
          '<h3 class="dsh-title">' + escHtml(f.title) + '</h3>' +
        '</div>' +
        '<div class="insp-tab-bar" role="tablist" aria-label="Inspector View">' +
          '<button type="button" class="insp-tab' + (state.inspectorTab === "proof_patch" ? " active" : "") + '" data-insp-tab="proof_patch">Proof vs Patch</button>' +
          '<button type="button" class="insp-tab' + (state.inspectorTab === "side_by_side" ? " active" : "") + '" data-insp-tab="side_by_side">Side-by-Side Diff' + (f.has_patch ? ' (+' + diffAdd + '/-' + diffDel + ')' : '') + '</button>' +
          '<button type="button" class="insp-tab' + (state.inspectorTab === "full_evidence" ? " active" : "") + '" data-insp-tab="full_evidence">Full Evidence &amp; Context</button>' +
        '</div>' +
      '</div>' +
      bodyHtml;
  }

  let currentList = [];

  function renderWorkbench(scrollSelected) {
    currentList = getFilteredFindings();
    if (!currentList.length) {
      state.selectedId = null;
    } else if (!state.selectedId || !currentList.some(function (x) { return x.ticket_id === state.selectedId; })) {
      state.selectedId = currentList[0].ticket_id;
    }

    const selIdx = currentList.findIndex(function (x) { return x.ticket_id === state.selectedId; });
    const selected = selIdx >= 0 ? currentList[selIdx] : null;

    const countEl = document.getElementById("master-count");
    if (countEl) {
      const baseTotal = state.triage === "real_issue" ? (Number(SUMMARY.actionable_count) || 0)
        : (state.triage === "not_an_issue" ? (Number(SUMMARY.dismissed_count) || 0)
        : (state.triage === "unclear" ? (Number(SUMMARY.unclear_count) || 0) : (Number(SUMMARY.total_unified_records) || 0)));
      countEl.textContent = "Showing " + currentList.length + " of " + baseTotal;
    }
    const posEl = document.getElementById("nav-pos");
    if (posEl) posEl.textContent = currentList.length ? (selIdx + 1) + " / " + currentList.length : "0 / 0";
    const btnPrev = document.getElementById("btn-prev");
    const btnNext = document.getElementById("btn-next");
    if (btnPrev) btnPrev.disabled = selIdx <= 0;
    if (btnNext) btnNext.disabled = selIdx < 0 || selIdx >= currentList.length - 1;

    const listEl = document.getElementById("master-list");
    if (listEl) {
      if (!FINDINGS.length) {
        listEl.innerHTML = '<div class="q-empty">No findings recorded for this run yet.</div>';
      } else if (!currentList.length) {
        listEl.innerHTML = '<div class="q-empty">No findings match the current filters.</div>';
      } else {
        listEl.innerHTML = currentList.map(function (f) {
          const isAct = f.ticket_id === state.selectedId;
          const isFix = state.fixedSet.has(f.ticket_id);
          const tierShort = f.tier === "DISMISSED" ? "FP" : (f.tier === "UNCLEAR" ? "UNC" : f.tier);
          return (
            '<button type="button" class="q-card' + (isAct ? ' active' : '') + (isFix ? ' is-fixed' : '') + '" data-tid="' + escHtml(f.ticket_id) + '">' +
              '<div class="qc-top">' +
                '<span class="qc-left">' +
                  '<span class="tier-pill tier-pill-xs tier-pill-' + escHtml(f.tier) + '">' + escHtml(tierShort) + '</span>' +
                  '<span class="qc-id">' + escHtml(f.ticket_id) + '</span>' +
                '</span>' +
                '<span class="qc-right">' +
                  (isFix ? '<span class="q-fixed-pill">\u2713 FIXED</span>' : '') +
                  '<span class="badge ' + sevBadgeClass(f.severity) + ' badge-xs">' + escHtml(sevLabel(f.severity)) + '</span>' +
                '</span>' +
              '</div>' +
              '<div class="q-title">' + escHtml(f.short_title) + (f.cwe_id && f.cwe_id !== "Unmapped" && String(f.short_title || "").indexOf(f.cwe_id) === -1 ? ' (' + escHtml(f.cwe_id) + ')' : '') + '</div>' +
              '<div class="qc-bot">' +
                '<span class="q-loc" title="' + escHtml(f.primary_location) + '">' + escHtml(f.primary_location) + '</span>' +
                '<span class="q-dots">' +
                  '<span class="mdot" style="background:' + escHtml(f.severity_color) + '" title="Severity: ' + escHtml(sevLabel(f.severity)) + '"></span>' +
                  '<span class="mdot" style="background:' + escHtml(f.validation_color) + '" title="Validation: ' + escHtml(f.validation_label) + '"></span>' +
                  '<span class="mdot" style="background:' + escHtml(f.poc_color) + '" title="PoC: ' + escHtml(f.poc_label) + '"></span>' +
                '</span>' +
              '</div>' +
            '</button>'
          );
        }).join("");

        if (scrollSelected && state.selectedId) {
          const activeCard = listEl.querySelector(".q-card.active");
          if (activeCard) activeCard.scrollIntoView({ block: "nearest" });
        }
      }
    }

    syncToolbarUI();
    updateSessionProgress();
    renderDetailPane(selected, selIdx);
  }

  function syncToolbarUI() {
    document.querySelectorAll(".triage-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-triage") === state.triage);
    });
    document.querySelectorAll(".tchip[data-tier-pill]").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-tier-pill") === state.tier);
    });
    document.querySelectorAll(".tier-card[data-select-tier]").forEach(function (card) {
      const tk = card.getAttribute("data-select-tier");
      const isActive = state.tier === tk;
      card.classList.toggle("active-tier", isActive);
      card.setAttribute("aria-pressed", isActive ? "true" : "false");
    });
    document.querySelectorAll(".qchip[data-chip]").forEach(function (b) {
      const k = b.getAttribute("data-chip");
      b.classList.toggle("active", !!state.chips[k]);
    });
    const compSel = document.getElementById("wb-comp-select");
    if (compSel) compSel.value = state.component;
    const discSel = document.getElementById("wb-disc-select");
    if (discSel) discSel.value = state.discovery;
    const valSel = document.getElementById("wb-val-select");
    if (valSel) valSel.value = state.validation;
    const searchEl = document.getElementById("wb-search");
    if (searchEl && searchEl.value !== state.search) searchEl.value = state.search;
    const sortEl = document.getElementById("master-sort");
    if (sortEl) sortEl.value = state.sort;
    const fileBadge = document.getElementById("wb-file-pill");
    if (fileBadge) {
      if (state.file !== "ALL") {
        fileBadge.style.display = "inline-flex";
        fileBadge.textContent = "File: " + state.file + " ×";
      } else {
        fileBadge.style.display = "none";
      }
    }
  }

  function toggleFixed(ticketId) {
    if (state.fixedSet.has(ticketId)) {
      state.fixedSet.delete(ticketId);
      showToast(ticketId + " unmarked");
    } else {
      state.fixedSet.add(ticketId);
      showToast(ticketId + " marked Fixed \u2713");
    }
    saveFixedSet();
    renderWorkbench(false);
  }

  function stepSelection(delta) {
    if (!currentList.length) return;
    const idx = currentList.findIndex(function (x) { return x.ticket_id === state.selectedId; });
    const nextIdx = Math.max(0, Math.min(currentList.length - 1, (idx < 0 ? 0 : idx) + delta));
    state.selectedId = currentList[nextIdx].ticket_id;
    renderWorkbench(true);
  }

  function clearAllFilters() {
    state.tier = "ALL";
    state.component = "ALL";
    state.file = "ALL";
    state.discovery = "ALL";
    state.validation = "ALL";
    state.search = "";
    Object.keys(state.chips).forEach(function (k) { state.chips[k] = false; });
    state.selectedId = null;
    renderWorkbench(true);
  }

  function selectProofTier(tk, scrollToWb) {
    state.triage = "real_issue";
    state.tier = (state.tier === tk) ? "ALL" : tk;
    state.selectedId = null;
    renderWorkbench(true);
    const actCount = Number(SUMMARY.actionable_count) || 0;
    showToast(state.tier === "ALL" ? ("Showing all " + actCount + " actionable findings") : ("Filtered Workbench to " + (TIER_BADGES[state.tier] || state.tier)));
    if (scrollToWb) {
      const wb = document.getElementById("sec-workbench");
      if (wb) wb.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function selectValidationFilter(valKey, scrollToWb) {
    state.triage = "real_issue";
    state.tier = "ALL";
    state.validation = (state.validation === valKey) ? "ALL" : valKey;
    state.selectedId = null;
    renderWorkbench(true);
    showToast(state.validation === "ALL" ? "Cleared validation filter" : "Filtered Workbench by validation: " + state.validation);
    if (scrollToWb) {
      const wb = document.getElementById("sec-workbench");
      if (wb) wb.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function exportCsv() {
    const rows = currentList.length ? currentList : FINDINGS;
    const cols = [
      "ticket_id", "claim_id", "tier", "triage_status", "severity", "cwe_id", "component",
      "primary_location", "overlap_tag", "lane", "validation_status", "poc_status",
      "poc_execution", "has_patch", "story_points", "fixed_in_session", "title"
    ];
    const csvEsc = function (v) {
      const s = String(v == null ? "" : v);
      return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    const lines = [cols.join(",")];
    rows.forEach(function (f) {
      lines.push([
        f.ticket_id,
        f.claim_id,
        f.tier,
        f.triage_status,
        sevLabel(f.severity),
        f.cwe_id,
        f.component,
        f.primary_location,
        f.overlap_tag,
        f.lane,
        f.validation_status,
        f.poc_status,
        f.poc_execution || POC_POLICY,
        f.has_patch ? "true" : "false",
        f.story_points,
        state.fixedSet.has(f.ticket_id) ? "true" : "false",
        f.title,
      ].map(csvEsc).join(","));
    });
    downloadFile("developer-workbench-" + RUN_SLUG + ".csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
    showToast("Exported " + rows.length + " rows to CSV");
  }

  function exportJson() {
    const out = {
      run_id: SUMMARY.run_id || "unknown",
      target_repo: SUMMARY.target_repo || "unknown",
      target_commit: SUMMARY.target_commit || null,
      target_changelist: SUMMARY.target_changelist || null,
      target_fingerprint: SUMMARY.target_fingerprint || null,
      target_revision_kind: SUMMARY.target_revision_kind || "unknown",
      target_revision: SUMMARY.target_revision || "Revision not recorded",
      profile: SUMMARY.profile || "default",
      poc_execution_policy: POC_POLICY,
      tier_counts: TIER_COUNTS,
      fixed_in_session: Array.from(state.fixedSet),
      active_filter_count: currentList.length,
      findings: currentList,
    };
    downloadFile("developer-workbench-" + RUN_SLUG + ".json", JSON.stringify(out, null, 2), "application/json;charset=utf-8");
    showToast("Exported " + currentList.length + " findings to JSON");
  }

  /* Event Delegation for Detail Inspector */
  const detailPaneEl = document.getElementById("detail-pane");
  if (detailPaneEl) {
    detailPaneEl.addEventListener("click", function (ev) {
      const f = currentList.find(function (x) { return x.ticket_id === state.selectedId; });
      if (!f) return;

      const tabBtn = ev.target.closest("[data-insp-tab]");
      if (tabBtn) {
        state.inspectorTab = tabBtn.getAttribute("data-insp-tab");
        renderWorkbench(false);
        return;
      }

      const modeBtn = ev.target.closest("[data-diff-mode]");
      if (modeBtn) {
        state.diffMode = modeBtn.getAttribute("data-diff-mode");
        renderWorkbench(false);
        return;
      }

      const actBtn = ev.target.closest("[data-act]");
      if (!actBtn) return;
      const act = actBtn.getAttribute("data-act");
      if (f.patch_altered && (act === "copy-patch" || act === "dl-patch")) {
        showToast(PATCH_ALTERED);
      } else if (act === "copy-patch") {
        copyText(buildFullPatchText(f), f.ticket_id + " unified patch");
      } else if (act === "dl-patch") {
        const safeBase = f.ticket_id.toLowerCase() + "-" + (f.file_path || "fix").replace(/[^a-zA-Z0-9._-]+/g, "_");
        downloadFile(safeBase + ".patch", buildFullPatchText(f), "text/x-diff;charset=utf-8");
        showToast("Downloaded " + safeBase + ".patch");
      } else if (act === "copy-poc") {
        copyText(primaryPocText(f), (f.poc_code_filename || "PoC code") + (f.poc_altered ? ", altered: see its first line" : ""));
      } else if (act === "copy-poc-cmd") {
        copyText(pocCommandText(f), "1-Line Repro command" + (f.poc_command_altered ? ", altered: see its first line" : ""));
      } else if (act === "copy-poc-standalone") {
        ev.preventDefault();
        ev.stopPropagation();
        copyText(pocText(f.poc_standalone_code, f.poc_standalone_filename, f.poc_standalone_altered), (f.poc_standalone_filename || "Standalone reproducer") + (f.poc_standalone_altered ? ", altered: see its first line" : ""));
      } else if (act === "copy-loc") {
        copyText(f.primary_location, f.primary_location);
      } else if (act === "toggle-fixed") {
        toggleFixed(f.ticket_id);
      } else if (act === "diff-theme") {
        state.diffTheme = state.diffTheme === "dark" ? "light" : "dark";
        renderWorkbench(false);
      } else if (act === "copy-json") {
        ev.preventDefault();
        ev.stopPropagation();
        copyText(JSON.stringify(f, null, 2), f.ticket_id + " JSON");
      }
    });
  }

  /* Master Queue Click */
  const masterListEl = document.getElementById("master-list");
  if (masterListEl) {
    masterListEl.addEventListener("click", function (ev) {
      const card = ev.target.closest(".q-card[data-tid]");
      if (!card) return;
      state.selectedId = card.getAttribute("data-tid");
      renderWorkbench(false);
    });
  }

  /* §01 Tier Cards & SVG Segments -> Live Filter on §02 Workbench */
  document.querySelectorAll("[data-select-tier]").forEach(function (el) {
    el.addEventListener("click", function () {
      const tk = el.getAttribute("data-select-tier");
      selectProofTier(tk, true);
    });
  });

  document.querySelectorAll("[data-select-val]").forEach(function (el) {
    el.addEventListener("click", function () {
      const vk = el.getAttribute("data-select-val");
      selectValidationFilter(vk, true);
    });
  });

  /* §02 Proof Tier Pill Bar */
  document.querySelectorAll(".tchip[data-tier-pill]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const tk = btn.getAttribute("data-tier-pill");
      if (tk !== "ALL") state.triage = "real_issue";
      state.tier = tk;
      state.selectedId = null;
      renderWorkbench(true);
    });
  });

  /* Status Tabs (Actionable / Dismissed / Unclear / All) */
  document.querySelectorAll(".triage-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      state.triage = btn.getAttribute("data-triage");
      if (state.triage !== "real_issue") state.tier = "ALL";
      state.selectedId = null;
      renderWorkbench(true);
    });
  });

  /* Quick Filter Chips */
  document.querySelectorAll(".qchip[data-chip]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const k = btn.getAttribute("data-chip");
      state.chips[k] = !state.chips[k];
      state.selectedId = null;
      renderWorkbench(true);
    });
  });

  const btnClear = document.getElementById("btn-clear-filters");
  if (btnClear) btnClear.addEventListener("click", clearAllFilters);

  const compSelectEl = document.getElementById("wb-comp-select");
  if (compSelectEl) {
    compSelectEl.addEventListener("change", function (ev) {
      state.component = ev.target.value;
      state.file = "ALL";
      state.selectedId = null;
      renderWorkbench(true);
    });
  }
  const filePillBtn = document.getElementById("wb-file-pill");
  if (filePillBtn) {
    filePillBtn.addEventListener("click", function () {
      state.file = "ALL";
      state.selectedId = null;
      renderWorkbench(true);
    });
  }

  const discSelectEl = document.getElementById("wb-disc-select");
  if (discSelectEl) {
    discSelectEl.addEventListener("change", function (ev) {
      state.discovery = ev.target.value;
      state.selectedId = null;
      renderWorkbench(true);
    });
  }

  const valSelectEl = document.getElementById("wb-val-select");
  if (valSelectEl) {
    valSelectEl.addEventListener("change", function (ev) {
      state.validation = ev.target.value;
      state.selectedId = null;
      renderWorkbench(true);
    });
  }

  const wbSearchEl = document.getElementById("wb-search");
  if (wbSearchEl) {
    wbSearchEl.addEventListener("input", function (ev) {
      state.search = ev.target.value;
      state.selectedId = null;
      renderWorkbench(false);
    });
  }

  const wbSearchClear = document.getElementById("wb-search-clear");
  if (wbSearchClear) {
    wbSearchClear.addEventListener("click", function () {
      state.search = "";
      renderWorkbench(true);
    });
  }

  const masterSortEl = document.getElementById("master-sort");
  if (masterSortEl) {
    masterSortEl.addEventListener("change", function (ev) {
      state.sort = ev.target.value;
      renderWorkbench(true);
    });
  }

  const btnPrevEl = document.getElementById("btn-prev");
  if (btnPrevEl) btnPrevEl.addEventListener("click", function () { stepSelection(-1); });
  const btnNextEl = document.getElementById("btn-next");
  if (btnNextEl) btnNextEl.addEventListener("click", function () { stepSelection(1); });

  const btnResetEl = document.getElementById("btn-reset-session");
  if (btnResetEl) {
    btnResetEl.addEventListener("click", function () {
      state.fixedSet.clear();
      saveFixedSet();
      showToast("Session progress reset");
      renderWorkbench(false);
    });
  }

  /* §03 Quick-Jump Component & File Hotspots */
  document.querySelectorAll("[data-jump-comp]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const comp = btn.getAttribute("data-jump-comp");
      state.triage = "real_issue";
      state.tier = "ALL";
      state.file = "ALL";
      state.discovery = "ALL";
      state.validation = "ALL";
      Object.keys(state.chips).forEach(function (k) { state.chips[k] = false; });
      state.search = "";
      state.component = comp;
      state.selectedId = null;
      renderWorkbench(true);
      const wbSec = document.getElementById("sec-workbench");
      if (wbSec) wbSec.scrollIntoView({ behavior: "smooth" });
      showToast("Filtered to component: " + comp);
    });
  });

  document.querySelectorAll("[data-jump-file]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const fp = btn.getAttribute("data-jump-file");
      state.triage = "real_issue";
      state.tier = "ALL";
      state.discovery = "ALL";
      state.validation = "ALL";
      Object.keys(state.chips).forEach(function (k) { state.chips[k] = false; });
      state.component = "ALL";
      state.search = "";
      state.file = fp;
      state.selectedId = null;
      renderWorkbench(true);
      const wbSec = document.getElementById("sec-workbench");
      if (wbSec) wbSec.scrollIntoView({ behavior: "smooth" });
      showToast("Filtered to file: " + fp);
    });
  });

  /* Export & Print Buttons */
  ["btn-print"].forEach(function (id) {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", function () { window.print(); });
  });
  ["btn-export-csv", "btn-export-csv-2"].forEach(function (id) {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", exportCsv);
  });
  ["btn-export-json", "btn-export-json-2"].forEach(function (id) {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", exportJson);
  });
  ["btn-export-patch-bundle", "btn-export-patch-bundle-2"].forEach(function (id) {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", exportPatchBundle);
  });

  /* Keyboard Shortcuts: J/K navigate, M mark fixed, 1/2/3 tabs, / search */
  document.addEventListener("keydown", function (ev) {
    const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select") {
      if (ev.key === "Escape") ev.target.blur();
      return;
    }
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
    const k = ev.key.toLowerCase();
    if (k === "j" || ev.key === "ArrowDown") {
      ev.preventDefault();
      stepSelection(1);
    } else if (k === "k" || ev.key === "ArrowUp") {
      ev.preventDefault();
      stepSelection(-1);
    } else if (k === "m" && state.selectedId) {
      ev.preventDefault();
      toggleFixed(state.selectedId);
    } else if (k === "1") {
      state.inspectorTab = "proof_patch";
      renderWorkbench(false);
    } else if (k === "2") {
      state.inspectorTab = "side_by_side";
      renderWorkbench(false);
    } else if (k === "3") {
      state.inspectorTab = "full_evidence";
      renderWorkbench(false);
    } else if (ev.key === "/") {
      ev.preventDefault();
      const s = document.getElementById("wb-search");
      if (s) s.focus();
    }
  });

  /* Sticky Left Outline Rail IntersectionObserver */
  const railLinks = Array.from(document.querySelectorAll(".rail-link"));
  const sections = railLinks
    .map(function (a) { return document.querySelector(a.getAttribute("href")); })
    .filter(Boolean);

  if ("IntersectionObserver" in window && sections.length) {
    const obs = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            const id = "#" + entry.target.id;
            railLinks.forEach(function (l) {
              l.classList.toggle("active", l.getAttribute("href") === id);
            });
          }
        });
      },
      { rootMargin: "-15% 0px -65% 0px", threshold: 0.05 }
    );
    sections.forEach(function (sec) { obs.observe(sec); });
  }

  /* Initial Render: selects first T1 Gold Proof finding, else first actionable, else first record, else empty state */
  renderWorkbench(false);
})();
"""


def render_developer_workbench_html(findings_bundle: Mapping[str, Any]) -> str:
    """Render Artifact #5 (Developer Action & Remediation Workbench) as a self-contained HTML string."""
    bundle = findings_bundle if isinstance(findings_bundle, Mapping) else {}
    enriched, tier_counts = _prepare_enriched_findings(bundle)
    components = _normalize_components(bundle.get("components"))
    hotspots = _normalize_hotspots(bundle.get("file_hotspots"))
    top_chains = _normalize_attack_chains(bundle.get("attack_chains"))
    if not top_chains:
        seen_cids: set[str] = set()
        for r in enriched:
            for ch in r.get("attack_chains") or []:
                cid = str(ch.get("chain_id") or "")
                if cid and cid not in seen_cids:
                    seen_cids.add(cid)
                    top_chains.append(ch)
    summary = _normalize_summary(bundle.get("summary"), enriched, components, hotspots, top_chains)
    poc_policy = _derive_poc_execution_policy(enriched, summary)

    actionable = [r for r in enriched if r["triage_bucket"] == "real_issue"]
    crit_high_count = summary["critical_count"] + summary["high_count"]
    actionable_count = summary["actionable_count"]
    val_pct = (
        100.0 * summary["validated_patches"] / actionable_count
        if actionable_count > 0
        else 0.0
    )
    blind_pct = (
        100.0 * summary["blind_only_count"] / actionable_count
        if actionable_count > 0
        else 0.0
    )
    no_patch_cnt = summary["no_patch_count"]

    tier_svg = _build_tier_stratification_svg(summary, tier_counts, poc_policy)

    # 4 clickable Tier Cards directly below SVG
    t2_build = max(0, summary["build_checked"] - tier_counts["T1"])
    t2_static = summary["static_checked"]
    tier_cards_parts: list[str] = []
    total_act = len(actionable)
    for tk in TIER_ORDER:
        tm = TIER_META[tk]
        rows = [r for r in actionable if r["tier"] == tk]
        cnt = len(rows)
        pct = (100.0 * cnt / total_act) if total_act > 0 else 0.0
        poc_cnt = sum(1 for r in rows if r["has_poc_code"])
        patch_cnt = sum(1 for r in rows if r["has_patch"])
        blind_cnt = sum(1 for r in rows if r["overlap_tag"] == "Blind-Only")
        pts = sum(r["story_points"] for r in rows)
        if tk == "T2" and (t2_build > 0 or t2_static > 0):
            tier_desc = (
                "Drop-in code diff passing identical pinned native syntax/build checks "
                f"({t2_build} build_checked + {t2_static} static_checked)."
            )
        else:
            tier_desc = tm["desc"]
        tier_cards_parts.append(
            f'<button type="button" class="tier-card" data-select-tier="{tk}" '
            f'style="--tier-col:{tm["color"]};--tier-tint:{tm["tint"]};--tier-bdr:{tm["border"]};">'
            f'<div class="tier-card-top">'
            f'<span class="tier-tag mono">{esc(tm["badge"])}</span>'
            f'<span class="tier-pct mono">{pct:.1f}%</span>'
            f"</div>"
            f'<div class="tier-card-num mono">{fmt_int(cnt)} <span class="tier-card-unit">findings</span></div>'
            f'<div class="tier-card-title">{esc(tm["title"])}</div>'
            f'<p class="tier-card-desc">{esc(tier_desc)}</p>'
            f'<div class="tier-card-stats mono">'
            f"<span>PoC Code: <strong>{poc_cnt}</strong></span>"
            f"<span>Diffs: <strong>{patch_cnt}</strong></span>"
            f"<span>Blind: <strong>{blind_cnt}</strong></span>"
            f"<span>Est: <strong>{pts} pts</strong></span>"
            f"</div>"
            f'<div class="tier-card-cta mono">Filter Workbench to {tk} &rarr;</div>'
            f"</button>"
        )
    tier_cards_html = "\n".join(tier_cards_parts)

    # Embedded JSON payload (XSS & script-breakout hardened)
    payload = {
        "summary": summary,
        "tier_counts": tier_counts,
        "findings": enriched,
        "attack_chains": top_chains,
        "components": components,
        "file_hotspots": hotspots[:20],
        "meta": {
            "crit_high_count": crit_high_count,
            "poc_execution_policy": poc_policy,
            "sev_colors": SEV_COLORS,
            "val_labels": VAL_LABELS,
            "val_colors": VAL_COLORS,
            "poc_labels": POC_LABELS,
            "poc_colors": POC_COLORS,
        },
    }
    embedded_json = _safe_json_for_script(payload)

    # Component dropdown options
    comp_opts = [f'<option value="ALL">All Components ({len(components)})</option>']
    for c in components:
        comp_opts.append(
            f'<option value="{esc(c["component"])}">{esc(c["component"])} ({c["total"]})</option>'
        )
    comp_opts_html = "\n".join(comp_opts)

    # Section 3: Component Quick-Jump Chips
    if components:
        comp_chips_parts = []
        for c in components:
            ch = c["critical"] + c["high"]
            ch_badge = (
                f'<span class="badge badge-red badge-xs">{ch} Crit/High</span>'
                if ch > 0
                else '<span class="badge badge-slate badge-xs">0 Crit/High</span>'
            )
            comp_chips_parts.append(
                f'<button type="button" class="qj-comp-card" data-jump-comp="{esc(c["component"])}">'
                f'<div class="qjc-top">'
                f'<span class="qjc-name mono">{esc(c["component"])}</span>'
                f'<span class="qjc-cnt mono">{c["total"]}</span>'
                f"</div>"
                f'<div class="qjc-meta">'
                f"{ch_badge}"
                f'<span class="badge badge-green badge-xs">{c["validated_patches"]} Validated</span>'
                f'<span class="badge badge-teal badge-xs">{c["blind_only"]} Blind</span>'
                f"</div>"
                f'<div class="qjc-sub mono">{len(c["files"])} files &middot; {c["poc_compile_verified"]} PoC CV &middot; {c["story_points"]} pts</div>'
                f"</button>"
            )
        comp_chips_html = "\n".join(comp_chips_parts)
    else:
        comp_chips_html = (
            '<div class="q-empty" style="grid-column:1/-1;">'
            "No component breakdown recorded for this run yet.</div>"
        )

    # Section 3: Top-10 File Hotspot Quick-Jump Buttons
    if hotspots:
        hotspot_parts = []
        for idx, h in enumerate(hotspots[:10], 1):
            ch = h["critical"] + h["high"]
            cwes_preview = ", ".join(h["cwes"][:3]) + (
                f" +{len(h['cwes']) - 3}" if len(h["cwes"]) > 3 else ""
            )
            if not cwes_preview:
                cwes_preview = "Unmapped CWE"
            hotspot_parts.append(
                f'<button type="button" class="qj-file-btn" data-jump-file="{esc(h["file_path"])}">'
                f'<div class="qjf-hdr">'
                f'<span class="qjf-rank mono">#{idx:02d}</span>'
                f'<span class="qjf-path mono" title="{esc(h["file_path"])}">{esc(h["file_path"])}</span>'
                f'<span class="qjf-cnt mono">{h["count"]}</span>'
                f"</div>"
                f'<div class="qjf-badges">'
                f'<span class="badge badge-slate badge-xs">{esc(h["component"])}</span>'
                f'<span class="badge badge-sky badge-xs">{esc(h["language"])}</span>'
                f'<span class="badge badge-green badge-xs">{h["validated"]} Val</span>'
                + (
                    f'<span class="badge badge-red badge-xs">{ch} C/H</span>'
                    if ch
                    else ""
                )
                + (
                    f'<span class="badge badge-blue badge-xs">{h["poc_verified"]} PoC</span>'
                    if h["poc_verified"]
                    else ""
                )
                + "</div>"
                f'<div class="qjf-cwes mono">{esc(cwes_preview)}</div>'
                f"</button>"
            )
        hotspot_html = "\n".join(hotspot_parts)
    else:
        hotspot_html = (
            '<div class="q-empty" style="grid-column:1/-1;">'
            "No file hotspots recorded for this run yet.</div>"
        )

    prov_notes = _safe_str_list(bundle.get("provenance_notes"))
    prov_items = "\n".join(
        f"<li>{esc(_scrub_inline_urls(n))}</li>" for n in prov_notes
    )
    if summary["poc_candidates"] > 0:
        poc_prov_li = (
            f'<li><strong>PoC Execution Boundary:</strong> All {summary["poc_candidates"]} PoC candidates '
            f'ran under policy <code>{esc(poc_policy)}</code>; <code>compile_verified</code> '
            f'({summary["poc_compile_verified"]}) confirms clean compilation &amp; target linkage across '
            f'{summary["poc_with_code"]} emitted code files without live exploit execution.</li>'
        )
    else:
        poc_prov_li = (
            "<li><strong>PoC Execution Boundary:</strong> No PoC candidates were recorded for this run.</li>"
        )

    initial_pos = f"1 / {actionable_count}" if actionable_count > 0 else "0 / 0"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AppSec Review &middot; Developer Action &amp; Remediation Workbench &mdash; {esc(summary['run_id'])}</title>
<style>
{_WORKBENCH_CSS}
</style>
</head>
<body>
<div class="app-shell">
  <aside class="doc-rail" aria-label="Document Outline">
    <div class="rail-eyebrow">ARTIFACT #5 &middot; WORKBENCH</div>
    <div class="rail-title">Developer Workbench</div>
    <nav class="rail-nav">
      <a class="rail-link active" href="#sec-hero"><span class="rail-num">00</span><span>Overview &amp; KPIs</span></a>
      <a class="rail-link" href="#sec-tiers"><span class="rail-num">01</span><span>4-Tier Proof Matrix</span></a>
      <a class="rail-link" href="#sec-workbench"><span class="rail-num">02</span><span>IDE Split-Pane Queue</span></a>
      <a class="rail-link" href="#sec-hotspots"><span class="rail-num">03</span><span>Component &amp; File Jump</span></a>
      <a class="rail-link" href="#sec-provenance"><span class="rail-num">04</span><span>Provenance &amp; Custody</span></a>
    </nav>

    <div class="rail-facts">
      <div class="rail-facts-hdr">Quick Facts</div>
      <div class="rf-row"><span class="rf-k">Run ID</span><span class="rf-v mono">{esc(summary['run_id'])}</span></div>
      <div class="rf-row"><span class="rf-k">Actionable</span><span class="rf-v mono">{fmt_int(summary['actionable_count'])} / {fmt_int(summary['total_unified_records'])}</span></div>
      <div class="rf-row"><span class="rf-k">T1 Gold Proof</span><span class="rf-v rf-green mono">{fmt_int(tier_counts['T1'])}</span></div>
      <div class="rf-row"><span class="rf-k">Validated</span><span class="rf-v rf-teal mono">{fmt_int(summary['validated_patches'])} ({summary['build_checked']}B+{summary['static_checked']}S)</span></div>
      <div class="rf-row"><span class="rf-k">Source Diffs</span><span class="rf-v mono">{fmt_int(summary['patches_with_diff'])}</span></div>
      <div class="rf-row"><span class="rf-k">PoCs (CV/Code)</span><span class="rf-v rf-sky mono">{fmt_int(summary['poc_candidates'])} ({summary['poc_compile_verified']}/{summary['poc_with_code']})</span></div>
      <div class="rf-row"><span class="rf-k">Session Fixed</span><span class="rf-pill-teal mono" id="rail-fixed-val">0 / {summary['actionable_count']}</span></div>
    </div>

    <div class="rail-actions">
      <button type="button" class="btn-print" id="btn-print">Print / Export PDF</button>
      <button type="button" class="btn-bundle" id="btn-export-patch-bundle">Export .patch Bundle</button>
      <div class="rail-export-row">
        <button type="button" class="btn-mini" id="btn-export-csv">Export CSV</button>
        <button type="button" class="btn-mini" id="btn-export-json">Export JSON</button>
      </div>
    </div>
  </aside>

  <main class="doc-main">
    <!-- §00 Slate-to-Teal Hero + Verdict Alert Bar + 6-KPI Strip -->
    <section class="hero-card" id="sec-hero">
      <div class="hero-eyebrow">ARTIFACT #5 &middot; DEVELOPER ACTION &amp; REMEDIATION WORKBENCH</div>
      <h1 class="hero-title">AppSec Review &middot; Developer Action &amp; Remediation Workbench</h1>
      <p class="hero-sub">
        Developer remediation cockpit for <strong>{esc(summary['target_repo'])}</strong>
        (<code>{esc(summary['target_revision'])}</code>) uniting <strong>4-Tier Empirical Proof Stratification</strong>,
        <strong>Keyboard-Driven IDE Split-Pane Triage</strong> across all <strong>{fmt_int(summary['total_unified_records'])} unified records</strong>
        ({fmt_int(summary['actionable_count'])} actionable, {summary['dismissed_count']} dismissed, {summary['unclear_count']} unclear), and
        side-by-side <strong>Attack Proof &amp; FP-Guard Audit vs. Verified Patch &amp; Invariant</strong> inspection.
      </p>
      <div class="hero-pills">
        <span class="hpill hpill-primary">Run {esc(summary['run_id'])} &middot; {esc(summary['profile'])}</span>
        <span class="hpill">Target: {esc(summary['target_repo'])} &middot; {esc(summary['target_revision'])}</span>
        <span class="hpill hpill-amber">PoC Execution: {esc(poc_policy)}</span>
        <span class="hpill">{fmt_int(summary['unrated_count'])} Unrated (Blind)</span>
        <span class="hpill">{fmt_int(summary['total_unified_records'])} Total Unified Records</span>
      </div>
      <div class="verdict-bar">
        <div class="vb-left">
          <span class="vb-tag">PROOF VERDICT</span>
          <span class="vb-green">{fmt_int(summary['validated_patches'])} Validated Patches ({summary['build_checked']} build_checked + {summary['static_checked']} static_checked)</span>
          <span class="vb-sep">|</span>
          <span class="vb-teal">{fmt_int(summary['patches_with_diff'])} Real Source Diffs</span>
          <span class="vb-sep">|</span>
          <span class="vb-sky">{fmt_int(summary['poc_candidates'])} PoCs ({summary['poc_compile_verified']} Compile-Verified &middot; {summary['poc_with_code']} Code Files)</span>
          <span class="vb-sep">|</span>
          <span class="vb-amber">T1={tier_counts['T1']} &middot; T2={tier_counts['T2']} &middot; T3={tier_counts['T3']} &middot; T4={tier_counts['T4']}</span>
        </div>
        <div class="vb-right mono">Sealed Read-Only Extract</div>
      </div>
      <div class="hero-kpis">
        <div class="hkpi">
          <div class="hkpi-lbl">ACTIONABLE / TOTAL</div>
          <div class="hkpi-val mono">{fmt_int(summary['actionable_count'])} <span class="hkpi-unit">/ {fmt_int(summary['total_unified_records'])}</span></div>
          <div class="hkpi-sub">{summary['dismissed_count']} Dismissed &middot; {summary['unclear_count']} Unclear &middot; {summary['unrated_count']} Unrated</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">T1 GOLD PROOF</div>
          <div class="hkpi-val mono">{fmt_int(tier_counts['T1'])}</div>
          <div class="hkpi-sub"><span class="hk-good">Compile-verified PoC</span> + build-checked diff</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">VALIDATED PATCHES</div>
          <div class="hkpi-val mono">{fmt_int(summary['validated_patches'])} <span class="hkpi-unit">/ {fmt_int(summary['patches_with_diff'])}</span></div>
          <div class="hkpi-sub"><span class="hk-good">{summary['build_checked']} build</span> + {summary['static_checked']} static ({val_pct:.1f}%)</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">POC REPRODUCERS</div>
          <div class="hkpi-val mono">{fmt_int(summary['poc_candidates'])}</div>
          <div class="hkpi-sub">{summary['poc_compile_verified']} CV &middot; {summary['poc_with_code']} code &middot; <span class="hk-warn">{esc(poc_policy)}</span></div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">BLIND-ONLY CATCHES</div>
          <div class="hkpi-val mono">{fmt_int(summary['blind_only_count'])}</div>
          <div class="hkpi-sub">{blind_pct:.1f}% SAST-missed &middot; {summary['sast_corroborated_count']} Corrob &middot; {summary['sast_lead_count']} Lead</div>
        </div>
        <div class="hkpi">
          <div class="hkpi-lbl">CODE FOOTPRINT</div>
          <div class="hkpi-val mono">{fmt_int(summary['unique_files'])} files</div>
          <div class="hkpi-sub">{summary['unique_components']} components &middot; {summary['unique_cwes']} CWEs &middot; {summary['unique_asvs']} ASVS</div>
        </div>
      </div>
    </section>

    <!-- §01 4-Tier Proof Strength Stratification -->
    <section class="sec-block" id="sec-tiers">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 01 &middot; 4-TIER PROOF STRENGTH STRATIFICATION</div>
          <h2 class="sec-title">Empirical Proof Matrix &amp; Patch Validation Receipt Custody</h2>
        </div>
        <div class="sec-note">Click any Tier Card or bar segment to live-filter the §02 IDE Split-Pane Workbench below</div>
      </div>
      <div class="svg-panel">
        {tier_svg}
      </div>
      <div class="tier-grid" role="group" aria-label="Filter Workbench by Proof Tier">
        {tier_cards_html}
      </div>
      <div class="session-progress-card">
        <div class="sp-top">
          <div class="sp-title-wrap">
            <span class="sp-label">Developer Session Progress</span>
            <span class="sp-counter" id="sp-counter">0 / {summary['actionable_count']} Marked Fixed (0.0%)</span>
          </div>
          <div class="sp-substats" id="sp-substats"></div>
          <button type="button" class="btn-reset-session" id="btn-reset-session">Reset</button>
        </div>
        <div class="sp-track" role="progressbar" aria-label="Session fix completion progress">
          <div class="sp-fill" id="sp-fill"></div>
        </div>
      </div>
    </section>

    <!-- §02 IDE Split-Pane Code-Fix Workbench -->
    <section class="sec-block" id="sec-workbench">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 02 &middot; IDE SPLIT-PANE CODE-FIX WORKBENCH</div>
          <h2 class="sec-title">Master Queue &amp; Proof-vs-Patch Split Inspector</h2>
        </div>
        <div class="kbd-hint">
          Keys: <kbd>J</kbd>/<kbd>K</kbd> next/prev &middot; <kbd>M</kbd> mark fixed &middot;
          <kbd>1</kbd>/<kbd>2</kbd>/<kbd>3</kbd> inspector tabs &middot; <kbd>/</kbd> search
        </div>
      </div>

      <div class="wb-toolbar">
        <div class="wbt-row">
          <div class="triage-seg" role="group" aria-label="Finding status filter">
            <button type="button" class="triage-btn active" data-triage="real_issue">Actionable ({summary['actionable_count']})</button>
            <button type="button" class="triage-btn" data-triage="not_an_issue">Dismissed ({summary['dismissed_count']})</button>
            <button type="button" class="triage-btn" data-triage="unclear">Unclear ({summary['unclear_count']})</button>
            <button type="button" class="triage-btn" data-triage="all">All ({summary['total_unified_records']})</button>
          </div>
          <div class="wbt-controls">
            <select id="wb-comp-select" class="wb-select" aria-label="Filter by component">
              {comp_opts_html}
            </select>
            <select id="wb-disc-select" class="wb-select" aria-label="Filter by discovery lane">
              <option value="ALL">All Discovery</option>
              <option value="Blind-Only">Blind-Only ({summary['blind_only_count']})</option>
              <option value="SAST-Corroborated">SAST-Corroborated ({summary['sast_corroborated_count']})</option>
              <option value="SAST Lead">SAST Lead ({summary['sast_lead_count']})</option>
            </select>
            <select id="wb-val-select" class="wb-select" aria-label="Filter by validation receipt">
              <option value="ALL">All Validation</option>
              <option value="build_checked">Build Checked ({summary['build_checked']})</option>
              <option value="static_checked">Static Checked ({summary['static_checked']})</option>
              <option value="manual_with_patch">Manual Val &middot; Patch ({summary['manual_validation_patched']})</option>
              <option value="manual_validation_required">Manual Val &middot; All ({summary['manual_validation']})</option>
              <option value="rejected_or_inconclusive">Rejected / Inconc. ({summary['rejected_or_inconclusive']})</option>
              <option value="no_patch">No Patch ({no_patch_cnt})</option>
            </select>
            <div class="wb-search-wrap">
              <input id="wb-search" class="wb-search" type="search" placeholder="Search ticket ID, file:line, CWE, ASVS, symbol, PoC..." aria-label="Search findings">
              <button type="button" class="wb-search-clear" id="wb-search-clear" title="Clear search">&times;</button>
            </div>
          </div>
          <div class="wb-nav-cluster">
            <button type="button" class="btn-nav" id="btn-prev">&larr; Prev (K)</button>
            <span class="nav-pos" id="nav-pos">{initial_pos}</span>
            <button type="button" class="btn-nav" id="btn-next">Next (J) &rarr;</button>
          </div>
        </div>
        <div class="chip-row">
          <div class="tier-pill-bar" role="group" aria-label="Proof Tier quick filter">
            <button type="button" class="tchip active" data-tier-pill="ALL">All ({summary['actionable_count']})</button>
            <button type="button" class="tchip tchip-T1" data-tier-pill="T1">T1 Gold ({tier_counts['T1']})</button>
            <button type="button" class="tchip tchip-T2" data-tier-pill="T2">T2 Verified ({tier_counts['T2']})</button>
            <button type="button" class="tchip tchip-T3" data-tier-pill="T3">T3 PoC/Conf ({tier_counts['T3']})</button>
            <button type="button" class="tchip tchip-T4" data-tier-pill="T4">T4 Rework ({tier_counts['T4']})</button>
          </div>
          <span class="chip-divider" aria-hidden="true"></span>
          <button type="button" class="qchip" data-chip="blind_only">&#127919; Blind-Only ({summary['blind_only_count']})</button>
          <button type="button" class="qchip" data-chip="poc_code">PoC Code ({summary['poc_with_code']})</button>
          <button type="button" class="qchip" data-chip="crit_high">&#128293; Crit/High ({crit_high_count})</button>
          <button type="button" class="qchip" data-chip="hide_fixed">Hide Fixed</button>
          <button type="button" class="file-filter-pill" id="wb-file-pill" style="display:none;cursor:pointer;" title="Clear file filter"></button>
          <button type="button" class="qchip-clear" id="btn-clear-filters">Clear Filters</button>
        </div>
      </div>

      <div class="ide-split">
        <div class="master-pane" aria-label="Finding Master Queue">
          <div class="master-hdr">
            <span class="master-count" id="master-count">Showing {summary['actionable_count']} of {summary['actionable_count']}</span>
            <select id="master-sort" class="master-sort" aria-label="Sort queue">
              <option value="tier">Sort: Proof Tier (T1&rarr;T4)</option>
              <option value="priority">Sort: Severity Priority</option>
              <option value="file">Sort: File Path</option>
              <option value="validation">Sort: Validation</option>
              <option value="points">Sort: Effort (Low&rarr;High)</option>
            </select>
          </div>
          <div class="master-list" id="master-list"></div>
        </div>
        <div class="detail-pane" id="detail-pane" aria-label="Finding Proof and Fix Inspector"></div>
      </div>
    </section>

    <!-- §03 Component & File Quick-Jump + Batch Export -->
    <section class="sec-block" id="sec-hotspots">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 03 &middot; COMPONENT &amp; FILE QUICK-JUMP</div>
          <h2 class="sec-title">Batch Fixes by Component or Top-10 File Hotspot</h2>
        </div>
        <div class="sec-note">Clicking any component or file hotspot immediately filters the §02 IDE Master Queue above</div>
      </div>
      <h3 class="qj-subhdr">Components ({len(components)} Areas &middot; {summary['actionable_count']} Actionable Findings)</h3>
      <div class="qj-comp-grid">
        {comp_chips_html}
      </div>
      <h3 class="qj-subhdr">Top-10 File Hotspots (Highest PR-Batching Leverage)</h3>
      <div class="qj-file-grid">
        {hotspot_html}
      </div>
      <div class="export-bar">
        <div class="mono" style="font-size:11.5px;color:var(--ink-2);">
          <strong>Filtered Batch Exports:</strong> Export the currently filtered workbench queue as a unified <code>.patch</code> bundle, JSON, or CSV.
        </div>
        <div class="export-bar-btns">
          <button type="button" class="hdr-btn hdr-btn-primary" id="btn-export-patch-bundle-2">Download .patch Bundle</button>
          <button type="button" class="hdr-btn" id="btn-export-json-2">Export JSON</button>
          <button type="button" class="hdr-btn" id="btn-export-csv-2">Export CSV</button>
        </div>
      </div>
    </section>

    <!-- §04 Provenance & Epistemic Custody Footer -->
    <section class="sec-block" id="sec-provenance">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 04 &middot; PROVENANCE &amp; EPISTEMIC CUSTODY</div>
          <h2 class="sec-title">Sealed Data Sources &amp; Reconciled Counts</h2>
        </div>
        <div class="sec-note mono">Zero external URLs &middot; 100% offline self-contained</div>
      </div>
      <div class="prov-grid">
        <ul class="prov-list">
          {prov_items}
          <li><strong>Severity Epistemic Boundary:</strong> {summary['unrated_count']} actionable findings discovered via blind hunt carry no upstream CVSS/SAST severity label and are explicitly shown as <code>Unrated (Blind)</code> rather than imputed.</li>
          {poc_prov_li}
        </ul>
        <div class="custody-card mono">
          <div class="custody-row"><span class="muted">Run ID</span><strong>{esc(summary['run_id'])}</strong></div>
          <div class="custody-row"><span class="muted">Target Repo</span><strong>{esc(summary['target_repo'])}</strong></div>
          <div class="custody-row"><span class="muted">Revision</span><strong>{esc(summary['target_revision'])}</strong></div>
          <div class="custody-row"><span class="muted">Unified Records</span><strong>{summary['total_unified_records']} ({summary['actionable_count']} act / {summary['dismissed_count']} dism / {summary['unclear_count']} uncl)</strong></div>
          <div class="custody-row"><span class="muted">Proof Tiers</span><strong>T1={tier_counts['T1']} &middot; T2={tier_counts['T2']} &middot; T3={tier_counts['T3']} &middot; T4={tier_counts['T4']}</strong></div>
          <div class="custody-row"><span class="muted">Validated / Diffs</span><strong>{summary['validated_patches']} ({summary['build_checked']}B + {summary['static_checked']}S) / {summary['patches_with_diff']} diffs</strong></div>
          <div class="custody-row"><span class="muted">PoC Custody</span><strong>{summary['poc_candidates']} total ({summary['poc_compile_verified']} CV / {summary['poc_with_code']} code)</strong></div>
        </div>
      </div>
    </section>
  </main>
</div>

<div class="wb-toast" id="wb-toast" role="status" aria-live="polite"></div>

<script id="workbench-data" type="application/json">{embedded_json}</script>
<script>
{_WORKBENCH_JS}
</script>
</body>
</html>
"""


__all__ = ["render_developer_workbench_html"]
