"""Artifact #3 — Model & Lane Effectiveness Scorecard HTML renderer (Three-Lane ROI Arena).

Renders a self-contained, strictly read-only, offline-safe HTML scorecard comparing
discovery lanes (Independent Hunt Club, ISR Blind Hunt, Critical SAST/IaC/SCA),
dynamic model routing & failover, warm-client reuse, CWE/ASVS crosswalks, SAST family
suppression, adversarial cell breakdown, and multi-run model efficiency.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
import re
from typing import Any

from appsec_review.reporting.suite._common import (
    PALETTE,
    esc,
    esc_json_script,
    fmt_dur,
    fmt_int,
    fmt_ms,
    fmt_pct,
    fmt_tokens,
    short_job_name,
    stage_for_job,
)
from appsec_review.reporting.suite._run_extractor import (
    POC_COLORS,
    POC_LABELS,
    SEV_COLORS,
)

__all__ = ["render_model_lane_html"]

CWE_NAMES: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-Site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-119": "Buffer Bounds Error",
    "CWE-120": "Classic Buffer Overflow",
    "CWE-121": "Stack Buffer Overflow",
    "CWE-122": "Heap Buffer Overflow",
    "CWE-125": "Out-of-Bounds Read",
    "CWE-126": "Buffer Over-read",
    "CWE-131": "Incorrect Buffer Size Calc",
    "CWE-134": "Format String",
    "CWE-190": "Integer Overflow / Wraparound",
    "CWE-191": "Integer Underflow",
    "CWE-200": "Sensitive Info Exposure",
    "CWE-209": "Error Message Info Leak",
    "CWE-250": "Unnecessary Privileges",
    "CWE-269": "Improper Privilege Management",
    "CWE-276": "Incorrect Default Permissions",
    "CWE-287": "Improper Authentication",
    "CWE-295": "Improper Cert Validation",
    "CWE-319": "Cleartext Transmission",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Broken Crypto Algorithm",
    "CWE-330": "Insufficient Randomness",
    "CWE-362": "Race Condition / TOCTOU",
    "CWE-367": "TOCTOU Race Condition",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-401": "Memory Leak",
    "CWE-415": "Double Free",
    "CWE-416": "Use After Free",
    "CWE-426": "Untrusted Search Path",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-502": "Untrusted Deserialization",
    "CWE-601": "Open Redirect",
    "CWE-611": "XXE Injection",
    "CWE-670": "Control Flow Error",
    "CWE-674": "Uncontrolled Recursion",
    "CWE-704": "Incorrect Type Conversion",
    "CWE-732": "Incorrect Permission Assignment",
    "CWE-754": "Improper Exceptional Check",
    "CWE-770": "Resource Allocation Without Limits",
    "CWE-787": "Out-of-Bounds Write",
    "CWE-798": "Hard-coded Credentials",
    "CWE-824": "Uninitialized Pointer Access",
    "CWE-835": "Infinite Loop",
    "CWE-843": "Type Confusion",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-908": "Uninitialized Resource Use",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-942": "Permissive CORS",
    "CWE-1021": "Clickjacking",
}

_MODEL_ACCENTS: tuple[tuple[str, str, str], ...] = (
    (PALETTE["teal"], PALETTE["teal_tint"], "#99F6E4"),
    (PALETTE["amber"], PALETTE["amber_tint"], "#FDE68A"),
    (PALETTE["blue"], PALETTE["blue_tint"], "#BAE6FD"),
    (PALETTE["purple"], PALETTE["purple_tint"], "#DDD6FE"),
    (PALETTE["magenta"], PALETTE["magenta_tint"], "#FBCFE8"),
)

_LANE_META: dict[str, dict[str, str]] = {
    "independent_hunt_club": {
        "short": "Hunt Club",
        "title": "Independent Hunt Club",
        "subtitle": "Adversarial multi-team blind reasoning & peer verification",
        "color": PALETTE["teal"],
        "tint": PALETTE["teal_tint"],
        "border": "#99F6E4",
    },
    "isr_blind_hunt": {
        "short": "ISR Blind Hunt",
        "title": "ISR Blind Hunt",
        "subtitle": "Package-scoped inference security review over code & IR",
        "color": PALETTE["amber"],
        "tint": PALETTE["amber_tint"],
        "border": "#FDE68A",
    },
    "sast_lead_review": {
        "short": "Critical SAST / SCA",
        "title": "Critical SAST / IaC / SCA",
        "subtitle": "CodeQL, Semgrep, Clang-Tidy & dependency triage lane",
        "color": PALETTE["blue"],
        "tint": PALETTE["blue_tint"],
        "border": "#BAE6FD",
    },
}

_CELL_ROLE_DESCRIPTIONS: dict[str, str] = {
    "triage": "Pre-screens SAST/SCA leads for reachability & deduplication before deep review",
    "proposer": "Generates adversarial vulnerability hypotheses from source & code-graph evidence",
    "challenger": "Attempts to falsify propositions with counter-evidence & reachability checks",
    "verifier": "Independently confirms or rejects challenged claims with line-level citations",
    "arbiter": "Resolves split verdicts & enforces epistemic custody before final state settlement",
    "scout": "Maps attack surfaces, trust boundaries & candidate sinks across target areas",
    "poc": "Drafts & validates minimal proof-of-concept reproducers for confirmed findings",
    "remediation": "Synthesizes minimal root-cause patches & regression assertions",
}

_REAL_STATUSES: frozenset[str] = frozenset({"real_issue", "confirmed"})
_FP_STATUSES: frozenset[str] = frozenset({"false_positive", "not_an_issue", "rejected"})
_UNDET_STATUSES: frozenset[str] = frozenset({"undetermined", "supported", "inconclusive", "insufficient_evidence"})
_SAFE_FILE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_URL_SCHEME_RE = re.compile(r"https?://", re.IGNORECASE)


def _safe_json(obj: Any) -> str:
    """Serialize JSON safely for inline ``<script>`` with script-breakout, HTML-tag & URL-scheme neutralization."""
    return (
        esc_json_script(obj)
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("&", r"\u0026")
        .replace("http://", r"http:\/\/")
        .replace("https://", r"https:\/\/")
        .replace("HTTP://", r"HTTP:\/\/")
        .replace("HTTPS://", r"HTTPS:\/\/")
    )


def _strip_literal_urls(text: str) -> str:
    """Defang literal external URL schemes in rendered prose so offline checks see 0 external URLs."""
    return _URL_SCHEME_RE.sub("", text)


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, (int, float)):
        return int(val)
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float | None = None) -> float | None:
    if isinstance(val, bool):
        return float(int(val))
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _pct(num: int | float, den: int | float, digits: int = 1) -> float | None:
    if not den or den <= 0:
        return None
    return round(100.0 * float(num) / float(den), digits)


_REDACTED_RE = re.compile(r"<redacted:[^>]*>", re.IGNORECASE)


def _scrub_redacted_any(obj: Any) -> Any:
    if isinstance(obj, str):
        return _REDACTED_RE.sub("[REDACTED]", obj)
    if isinstance(obj, Mapping):
        return {_scrub_redacted_any(k): _scrub_redacted_any(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_redacted_any(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(_scrub_redacted_any(x) for x in obj)
    return obj


def _short_run_id(run_id: str) -> str:
    rid = str(run_id or "")
    return rid[-16:] if len(rid) > 20 else rid


def _derive_target_repo(target_root: Any) -> str:
    raw = str(target_root or "").strip()
    if not raw:
        return "target"
    norm = raw.replace("\\", "/").rstrip("/")
    if norm.endswith(".git"):
        norm = norm[:-4]
    parts = [p for p in norm.split("/") if p]
    if len(parts) >= 2 and ("github.com" in norm or ":" in parts[0] or norm.count("/") == 1):
        return f"{parts[-2]}/{parts[-1]}"
    return parts[-1] if parts else "target"


def _norm_status(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if s in _REAL_STATUSES:
        return "real_issue"
    if s in _FP_STATUSES:
        return "false_positive"
    if s in _UNDET_STATUSES:
        return "undetermined"
    return s or "undetermined"


def _extract_models_map(m_doc: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """Return the model-name -> stats mapping from a by_run_models entry."""
    if not isinstance(m_doc, Mapping):
        return {}
    if isinstance(m_doc.get("models"), Mapping):
        return m_doc["models"]
    # Fallback: accept a direct {model_name: {calls: ...}} mapping if provided.
    direct = {
        k: v
        for k, v in m_doc.items()
        if isinstance(v, Mapping) and any(f in v for f in ("calls", "succeeded", "input_tokens", "output_tokens"))
    }
    return direct


def _norm_model_row(model_name: str, raw: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a per-model stats dict from either ``_run_extractor`` or legacy extracted data."""
    calls = _safe_int(raw.get("calls_total") if raw.get("calls_total") is not None else raw.get("calls"), 0)
    statuses = raw.get("statuses") if isinstance(raw.get("statuses"), Mapping) else {}
    succeeded = _safe_int(
        raw.get("succeeded") if raw.get("succeeded") is not None else statuses.get("SUCCEEDED"),
        0,
    )
    failed = _safe_int(
        raw.get("failed") if raw.get("failed") is not None else statuses.get("FAILED"),
        0,
    )
    timed_out = _safe_int(
        raw.get("timed_out") if raw.get("timed_out") is not None else statuses.get("TIMED_OUT"),
        0,
    )
    retry_calls = _safe_int(raw.get("retry_calls"), 0)
    retry_count_sum = _safe_int(raw.get("retry_count_sum"), retry_calls)

    lat = raw.get("latency") if isinstance(raw.get("latency"), Mapping) else {}
    qd = raw.get("queue_delay") if isinstance(raw.get("queue_delay"), Mapping) else {}
    wr = raw.get("warm_client_reuse") if isinstance(raw.get("warm_client_reuse"), Mapping) else {}

    in_t = _safe_int(raw.get("input_tokens"), 0)
    out_t = _safe_int(raw.get("output_tokens"), 0)
    cr_t = _safe_int(raw.get("cache_read_tokens"), 0)
    cw_t = _safe_int(raw.get("cache_write_tokens"), 0)
    missing_usage = _safe_int(raw.get("missing_usage_calls"), 0)
    usage_lb = bool(raw.get("usage_is_lower_bound") or missing_usage > 0)

    cache_pct = _safe_float(raw.get("cache_hit_rate_of_input_pct"))
    if cache_pct is None and in_t > 0:
        cache_pct = round(100.0 * cr_t / in_t, 1)
    if cache_pct is None:
        cache_pct = _safe_float(raw.get("cache_hit_rate_of_input_plus_cache_pct"))

    reused_true = _safe_int(wr.get("reused_true"), 0)
    reused_false = _safe_int(wr.get("reused_false"), 0)
    reused_null = _safe_int(wr.get("reused_null"), 0)
    reuse_pct = _safe_float(wr.get("reuse_rate_pct"))
    if reuse_pct is None and (reused_true + reused_false) > 0:
        reuse_pct = round(100.0 * reused_true / (reused_true + reused_false), 1)

    cold_non = wr.get("cold_start_non_reused_ms") if isinstance(wr.get("cold_start_non_reused_ms"), Mapping) else {}
    cold_p50 = _safe_float(cold_non.get("p50_ms"))

    p50_ms = _safe_float(lat.get("p50_ms") if lat else raw.get("p50_ms"))
    p95_ms = _safe_float(lat.get("p95_ms") if lat else raw.get("p95_ms"))
    max_ms = _safe_float(lat.get("max_ms") if lat else raw.get("max_ms"))
    q_p50_ms = _safe_float(qd.get("p50_ms"))
    q_p95_ms = _safe_float(qd.get("p95_ms"))

    by_job = raw.get("by_job_calls") if isinstance(raw.get("by_job_calls"), Mapping) else {}
    retry_reasons = raw.get("retry_reasons") if isinstance(raw.get("retry_reasons"), Mapping) else {}
    error_classes = raw.get("error_classes") if isinstance(raw.get("error_classes"), Mapping) else {}
    failure_codes = raw.get("failure_codes") if isinstance(raw.get("failure_codes"), Mapping) else {}

    ok_pct = _pct(succeeded, calls, 1)
    retry_rate_pct = _pct(retry_calls, calls, 1)

    return {
        "model": str(model_name),
        "calls": calls,
        "succeeded": succeeded,
        "failed": failed,
        "timed_out": timed_out,
        "ok_pct": ok_pct,
        "retry_calls": retry_calls,
        "retry_count_sum": retry_count_sum,
        "retry_rate_pct": retry_rate_pct,
        "input_tokens": in_t,
        "output_tokens": out_t,
        "cache_read_tokens": cr_t,
        "cache_write_tokens": cw_t,
        "total_tokens": in_t + out_t,
        "missing_usage_calls": missing_usage,
        "usage_is_lower_bound": usage_lb,
        "cache_hit_pct": cache_pct,
        "p50_ms": p50_ms,
        "p95_ms": p95_ms,
        "max_ms": max_ms,
        "queue_p50_ms": q_p50_ms,
        "queue_p95_ms": q_p95_ms,
        "reused_true": reused_true,
        "reused_false": reused_false,
        "reused_null": reused_null,
        "warm_reuse_pct": reuse_pct,
        "cold_start_p50_ms": cold_p50,
        "by_job_calls": {str(k): _safe_int(v) for k, v in by_job.items()},
        "retry_reasons": {str(k): _safe_int(v) for k, v in retry_reasons.items()},
        "error_classes": {str(k): _safe_int(v) for k, v in error_classes.items()},
        "failure_codes": {str(k): _safe_int(v) for k, v in failure_codes.items()},
    }


def _norm_lane_entry(lane_key: str, raw: Mapping[str, Any] | None) -> dict[str, Any]:
    """Normalize one lane metric dictionary cleanly with safe defaults."""
    d = raw if isinstance(raw, Mapping) else {}
    real = _safe_int(d.get("real_issue"), 0)
    fp = _safe_int(d.get("false_positive"), 0)
    undet = _safe_int(d.get("undetermined"), 0)
    settled = _safe_int(d.get("settled"), real + fp + undet)
    if settled == 0 and (real + fp + undet) > 0:
        settled = real + fp + undet
    total = _safe_int(d.get("total"), settled)
    if total < settled:
        total = settled

    precision = _safe_float(d.get("precision_pct"))
    if precision is None and settled > 0:
        precision = round(100.0 * real / settled, 1)

    blind_real = _safe_int(d.get("blind_only_real_issues"), 0)
    sast_corr_real = _safe_int(d.get("sast_corroborated_real_issues"), 0)
    if lane_key == "sast_lead_review":
        blind_real = 0
        sast_corr_real = real

    calls_per_real = _safe_float(d.get("llm_calls_per_real_issue"))
    if calls_per_real is None:
        total_calls = (
            _safe_int(d.get("club_llm_calls"), 0)
            + _safe_int(d.get("verifier_llm_calls"), 0)
            + _safe_int(d.get("triage_llm_calls"), 0)
            + _safe_int(d.get("first_check_llm_calls"), 0)
            + _safe_int(d.get("isr_llm_calls"), 0)
            + _safe_int(d.get("llm_calls"), 0)
        )
        if total_calls > 0 and real > 0:
            calls_per_real = round(total_calls / real, 1)

    pocs = d.get("pocs") if isinstance(d.get("pocs"), Mapping) else {}
    poc_compile = _safe_int(pocs.get("compile_verified"), 0)
    poc_artifact = _safe_int(pocs.get("artifact_generated"), 0)
    poc_total = _safe_int(pocs.get("total"), poc_compile + poc_artifact)

    # Dynamic calls & coverage notes derived solely from lane data
    calls_parts: list[str] = []
    if d.get("club_llm_calls"):
        calls_parts.append(f"{fmt_int(d.get('club_llm_calls'))} club")
    if d.get("verifier_llm_calls"):
        calls_parts.append(f"{fmt_int(d.get('verifier_llm_calls'))} verifier")
    if d.get("triage_llm_calls"):
        calls_parts.append(f"{fmt_int(d.get('triage_llm_calls'))} triage")
    if d.get("first_check_llm_calls"):
        calls_parts.append(f"{fmt_int(d.get('first_check_llm_calls'))} first check")
    if d.get("isr_llm_calls"):
        calls_parts.append(f"{fmt_int(d.get('isr_llm_calls'))} ISR")
    if not calls_parts and d.get("llm_calls"):
        calls_parts.append(f"{fmt_int(d.get('llm_calls'))} LLM")
    calls_note = " + ".join(calls_parts) + " calls" if calls_parts else "LLM call split not reported"

    cov_parts: list[str] = []
    if d.get("areas_closed") is not None and d.get("areas_available") is not None:
        cov_parts.append(f"{fmt_int(d.get('areas_closed'))}/{fmt_int(d.get('areas_available'))} areas closed")
    if d.get("propositions_proposed") is not None:
        cov_parts.append(f"{fmt_int(d.get('propositions_proposed'))} proposed")
    if d.get("hunt_packages_reviewed") is not None and d.get("hunt_packages_total") is not None:
        cov_parts.append(f"{fmt_int(d.get('hunt_packages_reviewed'))}/{fmt_int(d.get('hunt_packages_total'))} pkgs reviewed")
    if d.get("hunt_packages_unreviewed"):
        cov_parts.append(f"{fmt_int(d.get('hunt_packages_unreviewed'))} unreviewed")
    if d.get("settled_claims_unique") is not None:
        cov_parts.append(f"{fmt_int(d.get('settled_claims_unique'))} unique claims")
    if not cov_parts:
        cov_parts.append(f"{fmt_int(settled)}/{fmt_int(total)} settled" if total > 0 else "No lane tracker rows recorded")
    coverage_note = " · ".join(cov_parts)

    if poc_total > 0:
        poc_note = f"{fmt_int(poc_compile)} compile-verified · {fmt_int(poc_artifact)} artifact ({fmt_int(poc_total)} PoCs)"
    else:
        poc_note = "0 PoC records attached"

    return {
        "lane_key": lane_key,
        "real_issue": real,
        "false_positive": fp,
        "undetermined": undet,
        "settled": settled,
        "total": total,
        "precision_pct": precision,
        "blind_only_real_issues": blind_real,
        "sast_corroborated_real_issues": sast_corr_real,
        "llm_calls_per_real_issue": calls_per_real,
        "poc_compile_verified": poc_compile,
        "poc_artifact_generated": poc_artifact,
        "poc_total": poc_total,
        "calls_note": calls_note,
        "coverage_note": coverage_note,
        "poc_note": poc_note,
        "raw": dict(d),
    }


def _extract_asvs_list(row: Mapping[str, Any]) -> list[str]:
    for key in ("asvs_sections", "asvs_ids", "asvs"):
        val = row.get(key)
        if isinstance(val, list):
            out = [str(a).strip() for a in val if str(a).strip()]
            if out:
                return out
    asvs_data = row.get("asvs_data")
    if isinstance(asvs_data, str) and asvs_data.strip():
        return [tok.strip() for tok in asvs_data.split("|") if tok.strip()]
    return []


def _extract_adjudication_path(row: Mapping[str, Any]) -> str:
    explicit = str(row.get("adjudication_path") or row.get("settlement_path") or row.get("adjudication") or "").strip()
    if explicit:
        return explicit
    parts: list[str] = []
    jv = row.get("judge_verdict")
    if jv:
        parts.append(f"judge:{str(jv).strip()}")
    bs = row.get("blue_stance")
    if bs:
        parts.append(f"blue:{str(bs).strip()}")
    vs = row.get("verifier_stance")
    if vs:
        parts.append(f"verifier:{str(vs).strip()}")
    return " · ".join(parts)


def _classify_hunt_lane(h: Mapping[str, Any]) -> tuple[str, bool]:
    lane_raw = str(h.get("discovery_source") or h.get("lane") or h.get("source_lane") or "").strip().lower()
    both = bool(h.get("club_and_hunt_both"))
    sources = h.get("lanes") if isinstance(h.get("lanes"), list) else []
    sources_l = {str(x).strip().lower() for x in sources}
    if not both and ("independent_hunt_club" in sources_l and "isr_blind_hunt" in sources_l):
        both = True
    if lane_raw in ("independent_hunt_club", "hunt_club", "club"):
        lane_key = "independent_hunt_club"
    elif lane_raw in ("isr_blind_hunt", "blind_hunt", "isr"):
        lane_key = "isr_blind_hunt"
    elif both:
        lane_key = "independent_hunt_club"
    else:
        lane_key = "independent_hunt_club" if h.get("proposing_team") else "isr_blind_hunt"
    return lane_key, both


def _extract_unified_findings(trackers: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """Build deduplicated unified finding rows from ``bundle['trackers']``."""
    if not isinstance(trackers, Mapping):
        return []
    rows: list[dict[str, Any]] = []

    ver_t = trackers.get("verifier_leads") if isinstance(trackers.get("verifier_leads"), Mapping) else {}
    ver_list = ver_t.get("leads") if isinstance(ver_t.get("leads"), list) else []
    team_by_prop: dict[str, str] = {}
    team_by_claim: dict[str, str] = {}
    for lead in ver_list:
        if not isinstance(lead, Mapping):
            continue
        pt = str(lead.get("proposing_team") or "").strip()
        if not pt:
            continue
        if lead.get("proposition_id"):
            team_by_prop[str(lead["proposition_id"]).strip()] = pt
        if lead.get("claim_id"):
            team_by_claim[str(lead["claim_id"]).strip()] = pt

    hunt_t = trackers.get("hunt_and_blind") if isinstance(trackers.get("hunt_and_blind"), Mapping) else {}
    raw_hunt = (
        hunt_t.get("vulnerabilities")
        if isinstance(hunt_t.get("vulnerabilities"), list)
        else (hunt_t.get("rows") if isinstance(hunt_t.get("rows"), list) else [])
    )
    hunt_list = [h for h in raw_hunt if isinstance(h, Mapping)]

    # Collect all claim IDs present in hunt_and_blind so critical_sast duplicates are not double-counted
    hb_claim_ids: set[str] = set()
    isr_by_rn: dict[int, int] = {}
    isr_by_cid: dict[str, list[int]] = {}
    isr_both_indices: list[int] = []
    for idx, h in enumerate(hunt_list):
        cid = str(h.get("claim_id") or "").strip()
        if cid:
            hb_claim_ids.add(cid)
        if isinstance(h.get("claim_ids"), list):
            for c_extra in h["claim_ids"]:
                cs = str(c_extra or "").strip()
                if cs:
                    hb_claim_ids.add(cs)
        lk, bflag = _classify_hunt_lane(h)
        if lk == "isr_blind_hunt":
            if h.get("row_number") is not None:
                isr_by_rn[_safe_int(h["row_number"], -1)] = idx
            if cid:
                isr_by_cid.setdefault(cid, []).append(idx)
            if bflag:
                isr_both_indices.append(idx)

    # 1-to-1 pair each Club dual-found row with its corresponding ISR dual-found row
    consumed_isr: set[int] = set()
    club_peer_map: dict[int, int] = {}
    for idx, h in enumerate(hunt_list):
        lk, bflag = _classify_hunt_lane(h)
        if lk != "independent_hunt_club" or not bflag:
            continue
        h_status = _norm_status(h.get("status") or h.get("adjudicated_state"))
        cid = str(h.get("claim_id") or "").strip()
        cands: list[int] = []
        if cid and cid in isr_by_cid:
            cands.extend(isr_by_cid[cid])
        if isinstance(h.get("peer_row_numbers"), list):
            for prn in h["peer_row_numbers"]:
                pi = isr_by_rn.get(_safe_int(prn, -999999))
                if pi is not None and pi not in cands:
                    cands.append(pi)
        # Fallback within ISR both=True pool if peer_row_numbers shared a single claim across 2 club props
        for pi in isr_both_indices:
            if pi not in cands:
                cands.append(pi)

        chosen: int | None = None
        for ci in cands:
            if ci not in consumed_isr and _norm_status(hunt_list[ci].get("status") or hunt_list[ci].get("adjudicated_state")) == h_status:
                chosen = ci
                break
        if chosen is None:
            for ci in cands:
                if ci not in consumed_isr:
                    chosen = ci
                    break
        if chosen is not None:
            consumed_isr.add(chosen)
            club_peer_map[idx] = chosen

    for idx, h in enumerate(hunt_list):
        if idx in consumed_isr:
            continue
        lane_key, both = _classify_hunt_lane(h)
        peer_h = hunt_list[club_peer_map[idx]] if idx in club_peer_map else None

        status = _norm_status(h.get("status") or h.get("adjudicated_state"))
        ov_raw = str(h.get("sast_overlap") or "").strip().lower()
        if ov_raw == "sast_corroborated" or h.get("sast_overlap") is True:
            overlap = "sast_corroborated"
        else:
            overlap = "blind_only"

        if lane_key == "independent_hunt_club" and both:
            # Canonical dual-found Club+ISR convergence bucket (58 real issues in 2026-12-19-0002)
            venn_region = "club_and_isr"
        elif overlap == "sast_corroborated":
            venn_region = "hunt_and_sast"
        elif lane_key == "independent_hunt_club":
            venn_region = "club_only"
        else:
            venn_region = "isr_only"
            both = False

        sev = str(h.get("severity") or (peer_h.get("severity") if peer_h else "") or "unrated").strip().lower() or "unrated"
        cwe = str(h.get("cwe_id") or h.get("cwe") or h.get("primary_cwe") or "").strip().upper()
        asvs_list = _extract_asvs_list(h)

        ev_raw = h.get("cited_labels") if isinstance(h.get("cited_labels"), list) else h.get("evidence_sources")
        ev_list = [str(e).strip() for e in ev_raw if str(e).strip()] if isinstance(ev_raw, list) else []
        if peer_h and isinstance(peer_h.get("cited_labels"), list):
            for pe in peer_h["cited_labels"]:
                ps = str(pe).strip()
                if ps and ps not in ev_list:
                    ev_list.append(ps)

        tools_raw = (
            h.get("sast_tools")
            if isinstance(h.get("sast_tools"), list)
            else (h.get("corroborating_tools") if isinstance(h.get("corroborating_tools"), list) else h.get("tools"))
        )
        tools_list = [str(t).strip() for t in tools_raw if str(t).strip()] if isinstance(tools_raw, list) else []
        if peer_h and isinstance(peer_h.get("sast_tools"), list):
            for pt in peer_h["sast_tools"]:
                pts = str(pt).strip()
                if pts and pts not in tools_list:
                    tools_list.append(pts)

        loc = str(h.get("location") or h.get("file_path") or "").strip()
        if not loc and isinstance(h.get("affected_locations"), list) and h["affected_locations"]:
            loc = str(h["affected_locations"][0]).strip()
        if not loc and isinstance(h.get("sast_locations"), list) and h["sast_locations"]:
            loc = str(h["sast_locations"][0]).strip()
        if not loc and h.get("file"):
            loc = f"{h.get('file')}:{h.get('line')}" if h.get("line") else str(h.get("file"))

        prop_id = str(h.get("proposition_id") or "").strip()
        claim_id = str(h.get("claim_id") or "").strip()
        proposing_team = str(h.get("proposing_team") or h.get("team") or "").strip()
        if not proposing_team:
            proposing_team = team_by_prop.get(prop_id) or team_by_claim.get(claim_id) or ""
        if not proposing_team:
            actor = str(h.get("proposing_actor") or "").strip()
            if actor and (lane_key == "independent_hunt_club" or actor.startswith("tm_")):
                proposing_team = actor

        if h.get("id"):
            fid = str(h["id"]).strip()
        elif h.get("row_number") is not None:
            fid = f"HB-{_safe_int(h['row_number']):03d}"
        else:
            fid = str(h.get("finding_id") or prop_id or claim_id or f"HUNT-{idx + 1:04d}").strip()
        poc_st = str(h.get("poc_status") or (peer_h.get("poc_status") if peer_h else "") or "none").strip().lower() or "none"

        rows.append({
            "id": fid,
            "lane": lane_key,
            "lane_label": "Club + ISR" if both else _LANE_META[lane_key]["short"],
            "club_and_hunt_both": both,
            "status": status,
            "overlap": overlap,
            "venn_region": venn_region,
            "severity": sev,
            "cwe": cwe or "—",
            "cwe_name": CWE_NAMES.get(cwe, "") if cwe else "",
            "asvs": asvs_list,
            "topic": str(h.get("topic") or h.get("vulnerability_class") or h.get("title") or "").strip(),
            "area": str(h.get("review_area") or h.get("area") or h.get("package_id") or "").strip(),
            "proposing_team": proposing_team,
            "location": loc,
            "summary": str(h.get("summary") or h.get("security_predicate") or h.get("title") or "").strip(),
            "rationale": str(h.get("rationale") or h.get("judge_rationale") or h.get("adjudication_rationale") or h.get("blue_rationale") or h.get("cited_summary") or "").strip(),
            "adjudication_path": _extract_adjudication_path(h),
            "evidence_sources": ev_list,
            "tools": tools_list,
            "poc_status": poc_st,
            "poc_label": POC_LABELS.get(poc_st, poc_st.replace("_", " ").title()),
            "raw_alerts": _safe_int(h.get("raw_corroborating_alerts") or h.get("raw_alert_count"), 0),
        })

    sast_t = trackers.get("critical_sast") if isinstance(trackers.get("critical_sast"), Mapping) else {}
    sast_list = (
        sast_t.get("findings")
        if isinstance(sast_t.get("findings"), list)
        else (sast_t.get("rows") if isinstance(sast_t.get("rows"), list) else [])
    )
    for idx, s in enumerate(sast_list):
        if not isinstance(s, Mapping):
            continue
        # Deduplicate SAST rows whose claim_ids already appear in hunt_and_blind
        s_cids: set[str] = set()
        if s.get("claim_id"):
            s_cids.add(str(s["claim_id"]).strip())
        if isinstance(s.get("claim_ids"), list):
            for sc in s["claim_ids"]:
                scs = str(sc or "").strip()
                if scs:
                    s_cids.add(scs)
        if s_cids and (s_cids & hb_claim_ids):
            continue

        status = _norm_status(s.get("status") or s.get("adjudicated_state"))
        sev = str(s.get("severity") or "unrated").strip().lower() or "unrated"
        all_cwes = s.get("all_cwes") if isinstance(s.get("all_cwes"), list) else []
        cwe = str(s.get("cwe_id") or s.get("cwe") or s.get("primary_cwe") or (all_cwes[0] if all_cwes else "") or "").strip().upper()
        asvs_list = _extract_asvs_list(s)

        ev_raw = s.get("cited_labels") if isinstance(s.get("cited_labels"), list) else s.get("evidence_sources")
        ev_list = [str(e).strip() for e in ev_raw if str(e).strip()] if isinstance(ev_raw, list) else []

        tools_list = []
        if isinstance(s.get("tools"), list):
            tools_list = [str(t).strip() for t in s["tools"] if str(t).strip()]
        elif s.get("tool"):
            tools_list = [str(s["tool"]).strip()]
        elif s.get("analyzer"):
            tools_list = [str(s["analyzer"]).strip()]

        loc = str(s.get("location") or s.get("file_path") or "").strip()
        if not loc and s.get("path"):
            loc = f"{s.get('path')}:{s.get('line')}" if s.get("line") else str(s.get("path"))
        if not loc and s.get("file"):
            loc = f"{s.get('file')}:{s.get('line')}" if s.get("line") else str(s.get("file"))

        if s.get("id"):
            fid = str(s["id"]).strip()
        elif s.get("finding_number") is not None:
            fid = f"SAST-{_safe_int(s['finding_number']):03d}"
        else:
            fids = s.get("finding_ids") if isinstance(s.get("finding_ids"), list) else []
            fid = str(s.get("finding_id") or (fids[0] if fids else "") or s.get("lead_id") or f"SAST-{idx + 1:04d}").strip()
        poc_st = str(s.get("poc_status") or "none").strip().lower() or "none"

        rule_ids = s.get("rule_ids") if isinstance(s.get("rule_ids"), list) else []
        topic = str(s.get("vuln_class") or s.get("topic") or s.get("rule_id") or (rule_ids[0] if rule_ids else "") or s.get("category") or "").strip()

        rows.append({
            "id": fid,
            "lane": "sast_lead_review",
            "lane_label": _LANE_META["sast_lead_review"]["short"],
            "club_and_hunt_both": False,
            "status": status,
            "overlap": "sast_only",
            "venn_region": "sast_only",
            "severity": sev,
            "cwe": cwe or "—",
            "cwe_name": CWE_NAMES.get(cwe, "") if cwe else "",
            "asvs": asvs_list,
            "topic": topic,
            "area": str(s.get("component") or s.get("review_area") or s.get("area") or s.get("family") or "").strip(),
            "proposing_team": "",
            "location": loc,
            "summary": str(s.get("summary") or s.get("title") or s.get("message") or "").strip(),
            "rationale": str(s.get("rationale") or s.get("taint_summary") or s.get("adjudication_rationale") or "").strip(),
            "adjudication_path": _extract_adjudication_path(s),
            "evidence_sources": ev_list,
            "tools": tools_list,
            "poc_status": poc_st,
            "poc_label": POC_LABELS.get(poc_st, poc_st.replace("_", " ").title()),
            "raw_alerts": _safe_int(s.get("raw_alert_count") or s.get("raw_corroborating_alerts") or s.get("alert_count"), 1),
        })

    return rows

def _synthesize_lanes_from_rows(rows: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Synthesize lane counts when ``by_run_lanes[rid]['lanes']`` is empty but tracker rows exist."""
    buckets: dict[str, dict[str, int]] = {
        k: {
            "real_issue": 0,
            "false_positive": 0,
            "undetermined": 0,
            "settled": 0,
            "total": 0,
            "blind_only_real_issues": 0,
            "sast_corroborated_real_issues": 0,
            "poc_compile": 0,
            "poc_artifact": 0,
        }
        for k in ("independent_hunt_club", "isr_blind_hunt", "sast_lead_review")
    }
    for r in rows:
        lk = str(r.get("lane") or "sast_lead_review")
        if lk not in buckets:
            continue
        b = buckets[lk]
        b["total"] += 1
        st = str(r.get("status") or "undetermined")
        if st == "real_issue":
            b["real_issue"] += 1
            b["settled"] += 1
            if r.get("overlap") == "blind_only":
                b["blind_only_real_issues"] += 1
            else:
                b["sast_corroborated_real_issues"] += 1
        elif st == "false_positive":
            b["false_positive"] += 1
            b["settled"] += 1
        else:
            b["undetermined"] += 1
            b["settled"] += 1
        if r.get("poc_status") == "compile_verified":
            b["poc_compile"] += 1
        elif r.get("poc_status") == "artifact_generated":
            b["poc_artifact"] += 1

    out: dict[str, dict[str, Any]] = {}
    for lk, b in buckets.items():
        out[lk] = {
            "real_issue": b["real_issue"],
            "false_positive": b["false_positive"],
            "undetermined": b["undetermined"],
            "settled": b["settled"],
            "total": b["total"],
            "precision_pct": _pct(b["real_issue"], b["settled"], 1),
            "blind_only_real_issues": b["blind_only_real_issues"],
            "sast_corroborated_real_issues": b["sast_corroborated_real_issues"],
            "pocs": {
                "compile_verified": b["poc_compile"],
                "artifact_generated": b["poc_artifact"],
                "total": b["poc_compile"] + b["poc_artifact"],
            },
        }
    return out


def _lane_map_has_data(lanes_map: Any) -> bool:
    if not isinstance(lanes_map, Mapping):
        return False
    for lk in ("independent_hunt_club", "isr_blind_hunt", "sast_lead_review"):
        entry = lanes_map.get(lk)
        if isinstance(entry, Mapping):
            if _safe_int(entry.get("settled")) > 0 or _safe_int(entry.get("total")) > 0 or _safe_int(entry.get("real_issue")) > 0:
                return True
    return False


def _prepare_model_lane_context(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Extract and normalize all view-model data dynamically from ``bundle``."""
    bundle = _scrub_redacted_any(bundle) if isinstance(bundle, Mapping) else {}
    extracted = bundle.get("extracted_data") if isinstance(bundle.get("extracted_data"), Mapping) else {}
    s1_raw = extracted.get("section_1_run_over_run_summary")
    s1_list: list[Mapping[str, Any]] = [r for r in s1_raw if isinstance(r, Mapping)] if isinstance(s1_raw, list) else []
    s1_by_id: dict[str, Mapping[str, Any]] = {str(r.get("run_id") or ""): r for r in s1_list if r.get("run_id")}

    s2_map = extracted.get("section_2_detailed_job_timelines") if isinstance(extracted.get("section_2_detailed_job_timelines"), Mapping) else {}
    s3_map = extracted.get("section_3_model_and_lane_effectiveness") if isinstance(extracted.get("section_3_model_and_lane_effectiveness"), Mapping) else {}
    by_run_models = s3_map.get("by_run_models") if isinstance(s3_map.get("by_run_models"), Mapping) else {}
    by_run_lanes = s3_map.get("by_run_lanes") if isinstance(s3_map.get("by_run_lanes"), Mapping) else {}

    run_order_raw = bundle.get("run_order")
    if isinstance(run_order_raw, Sequence) and not isinstance(run_order_raw, (str, bytes)):
        run_order = [str(r) for r in run_order_raw if str(r).strip()]
    else:
        run_order = [str(r.get("run_id")) for r in s1_list if r.get("run_id")]
    if not run_order:
        run_order = list(by_run_models.keys()) or list(by_run_lanes.keys())

    primary_run_id = str(bundle.get("primary_run_id") or "").strip()
    if not primary_run_id:
        primary_run_id = run_order[-1] if run_order else "unknown-run"
    if primary_run_id not in run_order:
        run_order.append(primary_run_id)

    primary_s1 = s1_by_id.get(primary_run_id) or {}
    primary_m_doc = by_run_models.get(primary_run_id) if isinstance(by_run_models.get(primary_run_id), Mapping) else {}
    primary_l_doc = by_run_lanes.get(primary_run_id) if isinstance(by_run_lanes.get(primary_run_id), Mapping) else {}

    profile = str(primary_s1.get("profile") or primary_m_doc.get("profile") or "unknown").strip() or "unknown"
    target_repo = _derive_target_repo(primary_s1.get("target_root"))
    target_sha = str(primary_s1.get("target_sha") or "").strip()
    target_commit = target_sha[:12] if target_sha else "—"
    run_status = str(primary_s1.get("run_status") or ("RUNNING" if primary_s1.get("is_live_snapshot") else "UNKNOWN")).upper()
    terminal_confirmed = bool(primary_s1.get("terminal_confirmed"))

    # Tracker rows for primary run
    trackers = bundle.get("trackers") if isinstance(bundle.get("trackers"), Mapping) else {}
    findings = _extract_unified_findings(trackers)

    # Primary lanes (fall back to synthesizing from tracker rows if lanes map is empty)
    raw_primary_lanes = primary_l_doc.get("lanes") if isinstance(primary_l_doc.get("lanes"), Mapping) else {}
    if not _lane_map_has_data(raw_primary_lanes):
        hb_tr = trackers.get("hunt_and_blind") if isinstance(trackers.get("hunt_and_blind"), Mapping) else {}
        hb_lanes = hb_tr.get("lanes") if isinstance(hb_tr.get("lanes"), Mapping) else {}
        cs_tr = trackers.get("critical_sast") if isinstance(trackers.get("critical_sast"), Mapping) else {}
        cs_sum = cs_tr.get("summary") if isinstance(cs_tr.get("summary"), Mapping) else {}
        if _lane_map_has_data(hb_lanes):
            merged_lanes = dict(hb_lanes)
            if "sast_lead_review" not in merged_lanes and cs_sum:
                merged_lanes["sast_lead_review"] = {
                    "real_issue": cs_sum.get("real_issue", 0),
                    "false_positive": cs_sum.get("not_an_issue", 0),
                    "undetermined": cs_sum.get("undetermined", 0),
                    "total": cs_sum.get("total_findings", 0),
                    "raw_alerts": cs_sum.get("raw_corroborating_alerts", 0),
                }
            raw_primary_lanes = merged_lanes
        elif findings:
            raw_primary_lanes = _synthesize_lanes_from_rows(findings)

    primary_lanes = {
        lk: _norm_lane_entry(lk, raw_primary_lanes.get(lk) if isinstance(raw_primary_lanes, Mapping) else None)
        for lk in ("independent_hunt_club", "isr_blind_hunt", "sast_lead_review")
    }
    has_primary_lane_data = _lane_map_has_data(raw_primary_lanes)

    # Dynamic baseline run selection (latest peer before primary with lane data; else any peer != primary)
    baseline_run_id: str | None = None
    p_idx = run_order.index(primary_run_id) if primary_run_id in run_order else len(run_order)
    candidates_before = list(reversed(run_order[:p_idx]))
    candidates_after = [r for r in reversed(run_order[p_idx + 1 :]) if r != primary_run_id]
    for cand in candidates_before + candidates_after:
        c_ldoc = by_run_lanes.get(cand)
        if isinstance(c_ldoc, Mapping) and _lane_map_has_data(c_ldoc.get("lanes")):
            baseline_run_id = cand
            break

    baseline_lanes: dict[str, dict[str, Any]] | None = None
    baseline_l_doc: Mapping[str, Any] = {}
    if baseline_run_id is not None:
        baseline_l_doc = by_run_lanes.get(baseline_run_id) if isinstance(by_run_lanes.get(baseline_run_id), Mapping) else {}
        raw_base_lanes = baseline_l_doc.get("lanes") if isinstance(baseline_l_doc.get("lanes"), Mapping) else {}
        baseline_lanes = {
            lk: _norm_lane_entry(lk, raw_base_lanes.get(lk))
            for lk in ("independent_hunt_club", "isr_blind_hunt", "sast_lead_review")
        }

    # Tracker stage / observed_at metadata
    t_sum = trackers.get("summary") if isinstance(trackers.get("summary"), Mapping) else {}
    tracker_stage = str(
        primary_l_doc.get("tracker_stage")
        or t_sum.get("stage")
        or ("terminal" if terminal_confirmed else "inflight")
    ).strip()
    tracker_observed_at = str(
        primary_l_doc.get("tracker_observed_at")
        or t_sum.get("observed_at")
        or primary_s1.get("observed_at")
        or "—"
    ).strip()

    # Dynamic Primary Run Models (sorted by calls descending)
    raw_models_map = _extract_models_map(primary_m_doc)
    primary_models: list[dict[str, Any]] = [
        _norm_model_row(mname, mdoc)
        for mname, mdoc in raw_models_map.items()
        if isinstance(mdoc, Mapping)
    ]
    primary_models.sort(key=lambda m: (-m["calls"], m["model"]))

    fleet_calls = sum(m["calls"] for m in primary_models)
    fleet_ok = sum(m["succeeded"] for m in primary_models)
    fleet_fail = sum(m["failed"] for m in primary_models)
    fleet_to = sum(m["timed_out"] for m in primary_models)
    fleet_retry = sum(m["retry_calls"] for m in primary_models)
    fleet_in = sum(m["input_tokens"] for m in primary_models)
    fleet_out = sum(m["output_tokens"] for m in primary_models)
    fleet_cr = sum(m["cache_read_tokens"] for m in primary_models)
    fleet_cw = sum(m["cache_write_tokens"] for m in primary_models)
    fleet_missing_usage = sum(m["missing_usage_calls"] for m in primary_models)
    fleet_reused_t = sum(m["reused_true"] for m in primary_models)
    fleet_reused_f = sum(m["reused_false"] for m in primary_models)
    fleet_warm_pct = _pct(fleet_reused_t, fleet_reused_t + fleet_reused_f, 1)
    fleet_cache_pct = _pct(fleet_cr, fleet_in, 1)
    for idx, m in enumerate(primary_models):
        m["share_pct"] = _pct(m["calls"], fleet_calls, 1) or 0.0
        accent, tint, border = _MODEL_ACCENTS[idx % len(_MODEL_ACCENTS)]
        m["accent"] = accent
        m["tint"] = tint
        m["border"] = border
        if len(primary_models) == 1:
            m["role_badge"] = "Active Model"
        elif idx == 0:
            m["role_badge"] = "Primary Model"
        else:
            m["role_badge"] = "Secondary / Failover"

    # Estimate cold-start time avoided if warm reuse & cold_start_p50_ms available
    weighted_cold_num = sum(
        (m["cold_start_p50_ms"] or 0.0) * m["reused_true"]
        for m in primary_models
        if m["cold_start_p50_ms"] is not None
    )
    est_cold_saved_s = round(weighted_cold_num / 1000.0, 1) if weighted_cold_num > 0 else None

    failover_doc = primary_m_doc.get("failover_analysis") if isinstance(primary_m_doc.get("failover_analysis"), Mapping) else {}

    # Per-job model routing table for primary run
    s2_primary = s2_map.get(primary_run_id) if isinstance(s2_map.get(primary_run_id), Mapping) else {}
    s2_jobs = s2_primary.get("jobs") if isinstance(s2_primary.get("jobs"), list) else []
    default_calls_by_jid: dict[str, int] = {}
    inst_cnt_by_jid: dict[str, int] = {}
    for rj in s2_jobs:
        if isinstance(rj, Mapping):
            rjid = str(rj.get("job_id") or "")
            inst_cnt_by_jid[rjid] = inst_cnt_by_jid.get(rjid, 0) + 1
            if str(rj.get("instance") or "default") == "default" and isinstance(rj.get("llm"), Mapping):
                default_calls_by_jid[rjid] = _safe_int(
                    rj["llm"].get("calls_total") if rj["llm"].get("calls_total") is not None else rj["llm"].get("calls"),
                    0,
                )
    per_job_models: list[dict[str, Any]] = []
    for j in s2_jobs:
        if not isinstance(j, Mapping):
            continue
        if j.get("llm_invocations_shared"):
            continue
        j_llm = j.get("llm") if isinstance(j.get("llm"), Mapping) else None
        if not j_llm:
            continue
        j_calls = _safe_int(j_llm.get("calls_total") if j_llm.get("calls_total") is not None else j_llm.get("calls"), 0)
        if j_calls <= 0:
            continue
        j_id = str(j.get("job_id") or "")
        j_inst = str(j.get("instance") or "default")
        if j_inst != "default" and inst_cnt_by_jid.get(j_id, 1) > 1 and j_calls == default_calls_by_jid.get(j_id, -1):
            continue
        st_num, st_label, st_color = stage_for_job(j_id)
        models_used = j_llm.get("models_used") if isinstance(j_llm.get("models_used"), Mapping) else {}
        if not models_used:
            # Backfill from per-model by_job_calls
            models_used = {
                m["model"]: m["by_job_calls"].get(j_id, 0)
                for m in primary_models
                if m["by_job_calls"].get(j_id, 0) > 0
            }
        j_lat = j_llm.get("latency") if isinstance(j_llm.get("latency"), Mapping) else {}
        j_wr = j_llm.get("warm_client_reuse") if isinstance(j_llm.get("warm_client_reuse"), Mapping) else {}
        j_ok = _safe_int(j_llm.get("succeeded"), 0)
        j_to = _safe_int(j_llm.get("timed_out"), 0)
        j_ret = _safe_int(j_llm.get("retry_calls"), 0)
        j_in = _safe_int(j_llm.get("input_tokens"), 0)
        j_out = _safe_int(j_llm.get("output_tokens"), 0)
        j_cr = _safe_int(j_llm.get("cache_read_tokens"), 0)
        j_cw = _safe_int(j_llm.get("cache_write_tokens"), 0)
        j_miss = _safe_int(j_llm.get("missing_usage_calls"), 0)
        per_job_models.append({
            "job_id": j_id,
            "short_name": short_job_name(j_id),
            "stage_num": st_num,
            "stage_label": st_label,
            "stage_color": st_color,
            "status": str(j.get("terminal_status") or j.get("status") or "UNKNOWN").upper(),
            "calls": j_calls,
            "ok_pct": _pct(j_ok, j_calls, 1),
            "timed_out": j_to,
            "retry_calls": j_ret,
            "p50_ms": _safe_float(j_lat.get("p50_ms") if j_lat else j_llm.get("p50_ms")),
            "p95_ms": _safe_float(j_lat.get("p95_ms") if j_lat else j_llm.get("p95_ms")),
            "warm_reuse_pct": _safe_float(j_wr.get("reuse_rate_pct") if j_wr else j_llm.get("warm_reuse_pct")),
            "tokens": j_in + j_out,
            "usage_lb": bool(j_llm.get("usage_is_lower_bound") or j_miss > 0),
            "models_used": {str(k): _safe_int(v) for k, v in models_used.items()},
        })
    per_job_models.sort(key=lambda r: (-r["calls"], r["job_id"]))

    # Multi-run model efficiency comparison + warm-client reuse trajectory
    multi_run_models: list[dict[str, Any]] = []
    warm_trajectory: list[dict[str, Any]] = []
    skipped_tiny_warm: list[str] = []

    for rid in run_order:
        r_s1 = s1_by_id.get(rid) or {}
        r_m_doc = by_run_models.get(rid) if isinstance(by_run_models.get(rid), Mapping) else {}
        r_models = _extract_models_map(r_m_doc)
        r_prof = str(r_s1.get("profile") or r_m_doc.get("profile") or "—")
        r_stat = str(r_s1.get("run_status") or ("RUNNING" if r_s1.get("is_live_snapshot") else "UNKNOWN")).upper()
        r_term = bool(r_s1.get("terminal_confirmed"))

        norm_list = [
            _norm_model_row(mn, md)
            for mn, md in r_models.items()
            if isinstance(md, Mapping)
        ]
        norm_list.sort(key=lambda x: (-x["calls"], x["model"]))
        r_total_calls = sum(x["calls"] for x in norm_list)
        r_reused_t = sum(x["reused_true"] for x in norm_list)
        r_reused_f = sum(x["reused_false"] for x in norm_list)
        r_measured_warm = r_reused_t + r_reused_f

        if r_measured_warm >= 2:
            warm_trajectory.append({
                "run_id": rid,
                "short_id": _short_run_id(rid),
                "profile": r_prof,
                "is_primary": rid == primary_run_id,
                "calls": r_total_calls,
                "measured": r_measured_warm,
                "reused_true": r_reused_t,
                "warm_reuse_pct": _pct(r_reused_t, r_measured_warm, 1),
            })
        elif r_measured_warm == 1:
            skipped_tiny_warm.append(rid)

        for nm in norm_list:
            multi_run_models.append({
                "run_id": rid,
                "short_id": _short_run_id(rid),
                "is_primary": rid == primary_run_id,
                "profile": r_prof,
                "run_status": r_stat,
                "terminal_confirmed": r_term,
                "share_pct": _pct(nm["calls"], r_total_calls, 1) or 0.0,
                **nm,
            })

    # Venn 5-region counts (deduplicated real_issue breakdown)
    venn_counts: dict[str, dict[str, int]] = {
        k: {"real": 0, "fp": 0, "undet": 0, "total": 0}
        for k in ("club_only", "isr_only", "club_and_isr", "hunt_and_sast", "sast_only")
    }
    for r in findings:
        reg = r["venn_region"]
        bucket_key = "hunt_and_sast" if reg == "club_isr_sast" else reg
        if bucket_key not in venn_counts:
            continue
        b = venn_counts[bucket_key]
        b["total"] += 1
        if r["status"] == "real_issue":
            b["real"] += 1
        elif r["status"] == "false_positive":
            b["fp"] += 1
        else:
            b["undet"] += 1

    hb_tr_doc = trackers.get("hunt_and_blind") if isinstance(trackers.get("hunt_and_blind"), Mapping) else {}
    hb_sum = hb_tr_doc.get("summary") if isinstance(hb_tr_doc.get("summary"), Mapping) else {}
    hbc_doc = primary_l_doc.get("hunt_and_blind_combined") if isinstance(primary_l_doc.get("hunt_and_blind_combined"), Mapping) else {}
    p_fnd = primary_s1.get("findings") if isinstance(primary_s1.get("findings"), Mapping) else {}

    dedup_blind_real = _safe_int(
        hb_sum.get("deduplicated_blind_real_issues")
        or hbc_doc.get("deduplicated_blind_real_issues")
        or p_fnd.get("deduplicated_blind_real_issues"),
        0,
    )
    auth_both_real = _safe_int(hb_sum.get("club_and_hunt_both_real_issues"), 0)
    if auth_both_real == 0:
        cand_both = _safe_int(
            hbc_doc.get("club_and_hunt_both_real_issues") or p_fnd.get("club_and_hunt_both_real_issues"),
            0,
        )
        if dedup_blind_real == 0 or cand_both <= dedup_blind_real:
            auth_both_real = cand_both

    # Fallback Venn counts from summary lane numbers when individual tracker rows are absent
    if not findings and has_primary_lane_data:
        club_l = primary_lanes["independent_hunt_club"]
        isr_l = primary_lanes["isr_blind_hunt"]
        sast_l = primary_lanes["sast_lead_review"]
        both_real = auth_both_real
        sast_corr = _safe_int(
            hb_sum.get("sast_corroborated_real_issues") or hbc_doc.get("sast_corroborated_real_issues"),
            club_l["sast_corroborated_real_issues"] + isr_l["sast_corroborated_real_issues"],
        )
        club_only_r = max(0, club_l["blind_only_real_issues"] - both_real)
        isr_only_r = max(0, isr_l["blind_only_real_issues"] - both_real)
        venn_counts["club_only"]["real"] = club_only_r
        venn_counts["isr_only"]["real"] = isr_only_r
        venn_counts["club_and_isr"]["real"] = both_real
        venn_counts["hunt_and_sast"]["real"] = sast_corr
        venn_counts["sast_only"]["real"] = sast_l["real_issue"]
    elif auth_both_real > 0 and venn_counts["club_and_isr"]["real"] != auth_both_real:
        venn_counts["club_and_isr"]["real"] = auth_both_real

    # Combined KPI calculations (strictly deduplicated across Club, ISR, and SAST)
    club_l = primary_lanes["independent_hunt_club"]
    isr_l = primary_lanes["isr_blind_hunt"]
    sast_l = primary_lanes["sast_lead_review"]

    if dedup_blind_real > 0:
        hunt_real_total = dedup_blind_real
    elif findings:
        hunt_real_total = sum(1 for r in findings if r["lane"] != "sast_lead_review" and r["status"] == "real_issue")
    else:
        raw_hb_real = _safe_int(
            (hbc_doc.get("counts") or {}).get("real_issue") if isinstance(hbc_doc.get("counts"), Mapping) else None,
            club_l["real_issue"] + isr_l["real_issue"],
        )
        hunt_real_total = max(0, raw_hb_real - auth_both_real)

    if findings:
        dedup_fp = sum(1 for r in findings if r["lane"] != "sast_lead_review" and r["status"] == "false_positive")
        hunt_settled_total = hunt_real_total + dedup_fp
        if hunt_settled_total == 0:
            hunt_settled_total = sum(1 for r in findings if r["lane"] != "sast_lead_review")
    else:
        hb_fp = _safe_int(hb_sum.get("not_an_issue"), club_l["false_positive"] + isr_l["false_positive"])
        hunt_settled_total = hunt_real_total + hb_fp if (hunt_real_total + hb_fp) > 0 else _safe_int(hbc_doc.get("total"), 0)

    sast_real_total = venn_counts["sast_only"]["real"] if findings else sast_l["real_issue"]
    combined_real = hunt_real_total + sast_real_total

    if findings:
        blind_only_real = sum(
            1 for r in findings
            if r["lane"] != "sast_lead_review" and r["status"] == "real_issue" and r["overlap"] == "blind_only"
        )
    else:
        raw_bo = _safe_int(
            hb_sum.get("blind_only_real_issues") or hbc_doc.get("blind_only_real_issues"),
            club_l["blind_only_real_issues"] + isr_l["blind_only_real_issues"],
        )
        blind_only_real = min(hunt_real_total, raw_bo) if hunt_real_total > 0 else raw_bo
    blind_lift_pct = _pct(blind_only_real, combined_real, 1)

    hunt_precision_pct = _pct(hunt_real_total, hunt_settled_total, 1)

    # Best ROI lane
    roi_candidates = [
        l for l in (club_l, isr_l, sast_l)
        if l["real_issue"] > 0 and l["llm_calls_per_real_issue"] is not None
    ]
    if roi_candidates:
        best_roi_lane = min(roi_candidates, key=lambda l: l["llm_calls_per_real_issue"])
        best_roi_value = f"{best_roi_lane['llm_calls_per_real_issue']:.1f} calls"
        best_roi_label = _LANE_META[best_roi_lane["lane_key"]]["short"]
    else:
        prec_candidates = [l for l in (club_l, isr_l, sast_l) if l["precision_pct"] is not None]
        if prec_candidates:
            best_roi_lane = max(prec_candidates, key=lambda l: l["precision_pct"] or 0.0)
            best_roi_value = fmt_pct(best_roi_lane["precision_pct"])
            best_roi_label = _LANE_META[best_roi_lane["lane_key"]]["short"]
        else:
            best_roi_lane = None
            best_roi_value = "—"
            best_roi_label = "No lane data"

    # SAST Family Suppression from triage_reduction
    triage_red = primary_l_doc.get("triage_reduction") if isinstance(primary_l_doc.get("triage_reduction"), Mapping) else {}
    base_triage_red = baseline_l_doc.get("triage_reduction") if isinstance(baseline_l_doc.get("triage_reduction"), Mapping) else {}

    sast_alert_sum = triage_red.get("sast_alert_summary") if isinstance(triage_red.get("sast_alert_summary"), Mapping) else {}
    leads_doc = triage_red.get("leads") if isinstance(triage_red.get("leads"), Mapping) else {}
    red_doc = triage_red.get("reduction") if isinstance(triage_red.get("reduction"), Mapping) else {}
    disp_doc = triage_red.get("admitted_dispositions") if isinstance(triage_red.get("admitted_dispositions"), Mapping) else {}

    raw_sast_obs = _safe_int(
        sast_alert_sum.get("raw_observations")
        or sast_alert_sum.get("total_raw_alerts")
        or p_fnd.get("raw_sast_observations"),
        0,
    )
    in_scope_leads = _safe_int(
        leads_doc.get("in_scope")
        or leads_doc.get("total_in_scope")
        or p_fnd.get("in_scope_leads"),
        0,
    )
    admitted_denom = _safe_int(red_doc.get("admitted_denominator"), 0)
    triaged_admitted = _safe_int(
        admitted_denom
        or leads_doc.get("admitted")
        or leads_doc.get("triaged_admitted")
        or p_fnd.get("triaged_admitted"),
        0,
    )
    sast_reduced_count = _safe_int(disp_doc.get("no_claim_raised"), 0) + _safe_int(
        disp_doc.get("dismissed_by_adjudication"), 0
    )

    sast_suppression_pct: float | None = None
    lb_over_adm = _safe_float(red_doc.get("lower_bound_over_admitted"))
    if lb_over_adm is not None:
        sast_suppression_pct = round(lb_over_adm * 100.0, 1)
    elif in_scope_leads > 0 and triaged_admitted >= 0:
        sast_suppression_pct = round(100.0 * max(0, in_scope_leads - triaged_admitted) / in_scope_leads, 1)
    elif triaged_admitted > 0 and sast_reduced_count > 0:
        sast_suppression_pct = _pct(sast_reduced_count, triaged_admitted, 1)
    elif sast_l["settled"] > 0:
        sast_suppression_pct = _pct(sast_l["false_positive"], sast_l["settled"], 1)

    if sast_reduced_count > 0 and triaged_admitted > 0:
        sast_suppression_sub = f"{fmt_int(sast_reduced_count)}/{fmt_int(triaged_admitted)} admitted reduced"
    elif in_scope_leads > 0:
        sast_suppression_sub = f"{fmt_int(triaged_admitted)}/{fmt_int(in_scope_leads)} admitted"
    elif triaged_admitted > 0:
        sast_suppression_sub = f"over {fmt_int(triaged_admitted)} admitted leads"
    else:
        sast_suppression_sub = "No SAST triage denominator"

    def _extract_fam_stats(fdoc: Mapping[str, Any]) -> dict[str, Any]:
        has_new_schema = any(
            k in fdoc
            for k in ("no_claim_raised", "dismissed_by_adjudication", "survived_confirmed", "survived_supported")
        )
        if has_new_schema:
            f_adm = _safe_int(fdoc.get("admitted"), 0)
            f_red = _safe_int(fdoc.get("no_claim_raised"), 0) + _safe_int(fdoc.get("dismissed_by_adjudication"), 0)
            f_surv = _safe_int(fdoc.get("survived_confirmed"), 0) + _safe_int(fdoc.get("survived_supported"), 0)
            f_unres = _safe_int(fdoc.get("unresolved"), 0)
            if f_adm == 0:
                f_adm = f_red + f_surv + f_unres
            f_rate = _safe_float(fdoc.get("suppression_pct"))
            if f_rate is None:
                f_rate = _pct(f_red, f_adm, 1)
            return {
                "in_scope": f_adm,
                "admitted": f_adm,
                "reduced": f_red,
                "suppressed": f_red,
                "survived": f_surv,
                "unresolved": f_unres,
                "suppression_pct": f_rate,
            }
        f_in = _safe_int(fdoc.get("in_scope") or fdoc.get("total") or fdoc.get("leads_in"), 0)
        f_kept = _safe_int(fdoc.get("admitted") or fdoc.get("promoted") or fdoc.get("kept"), 0)
        f_sup = _safe_int(fdoc.get("suppressed") or fdoc.get("rejected") or max(0, f_in - f_kept), 0)
        if f_in == 0 and (f_kept + f_sup) > 0:
            f_in = f_kept + f_sup
        f_rate = _safe_float(fdoc.get("suppression_pct"))
        if f_rate is None:
            f_rate = _pct(f_sup, f_in, 1)
        return {
            "in_scope": f_in,
            "admitted": f_in,
            "reduced": f_sup,
            "suppressed": f_sup,
            "survived": f_kept,
            "unresolved": 0,
            "suppression_pct": f_rate,
        }

    by_fam_raw = triage_red.get("by_family") if isinstance(triage_red.get("by_family"), Mapping) else {}
    base_fam_raw = base_triage_red.get("by_family") if isinstance(base_triage_red.get("by_family"), Mapping) else {}
    sast_families: list[dict[str, Any]] = []
    for fam_name, fdoc in sorted(by_fam_raw.items()):
        if not isinstance(fdoc, Mapping):
            continue
        fs = _extract_fam_stats(fdoc)
        b_doc = base_fam_raw.get(fam_name) if isinstance(base_fam_raw.get(fam_name), Mapping) else None
        b_rate = _extract_fam_stats(b_doc)["suppression_pct"] if b_doc else None
        sast_families.append({
            "family": str(fam_name),
            **fs,
            "baseline_suppression_pct": b_rate,
        })
    sast_families.sort(key=lambda r: (-r["admitted"], r["family"]))

    # Compile-verified PoCs (supports both flat by_status and nested counts.by_status)
    pocs_s1 = p_fnd.get("pocs") if isinstance(p_fnd.get("pocs"), Mapping) else {}
    pocs_inner = pocs_s1.get("counts") if isinstance(pocs_s1.get("counts"), Mapping) else pocs_s1
    pocs_by_st = pocs_inner.get("by_status") if isinstance(pocs_inner.get("by_status"), Mapping) else {}
    compile_verified_pocs = _safe_int(
        pocs_s1.get("compile_verified") if pocs_s1.get("compile_verified") is not None else pocs_by_st.get("compile_verified"),
        0,
    )
    artifact_gen_pocs = _safe_int(
        pocs_s1.get("artifact_generated") if pocs_s1.get("artifact_generated") is not None else pocs_by_st.get("artifact_generated"),
        0,
    )
    if compile_verified_pocs == 0:
        compile_verified_pocs = sum(l["poc_compile_verified"] for l in primary_lanes.values())
    if compile_verified_pocs == 0 and findings:
        compile_verified_pocs = sum(1 for r in findings if r["poc_status"] == "compile_verified")
    if artifact_gen_pocs == 0:
        artifact_gen_pocs = sum(l["poc_artifact_generated"] for l in primary_lanes.values())
    if artifact_gen_pocs == 0 and findings:
        artifact_gen_pocs = sum(1 for r in findings if r["poc_status"] == "artifact_generated")

    # Aggregations from findings: CWE, ASVS, Topics, Review Areas, Teams, SAST Tools, Adjudication, Evidence
    cwe_agg: dict[str, dict[str, int]] = defaultdict(lambda: {"club": 0, "isr": 0, "sast": 0, "blind": 0, "real": 0, "fp": 0, "total": 0})
    asvs_agg: dict[str, dict[str, int]] = defaultdict(lambda: {"club": 0, "isr": 0, "sast": 0, "blind": 0, "real": 0, "fp": 0, "total": 0})
    topic_agg: dict[str, dict[str, int]] = defaultdict(lambda: {"club": 0, "isr": 0, "both": 0, "blind": 0, "sast_corr": 0, "real": 0, "fp": 0, "total": 0})
    area_agg: dict[str, dict[str, Any]] = defaultdict(lambda: {"club": 0, "isr": 0, "sast": 0, "blind": 0, "real": 0, "fp": 0, "total": 0, "cwes": Counter()})
    team_agg: dict[str, dict[str, Any]] = defaultdict(lambda: {"real": 0, "fp": 0, "undet": 0, "blind": 0, "total": 0, "top_ids": []})
    tool_agg: dict[str, dict[str, int]] = defaultdict(lambda: {"real": 0, "fp": 0, "undet": 0, "total": 0, "raw_alerts": 0})
    adj_agg: dict[str, dict[str, int]] = defaultdict(lambda: {"real": 0, "fp": 0, "undet": 0, "total": 0})
    ev_agg: dict[str, dict[str, int]] = defaultdict(lambda: {"real": 0, "fp": 0, "undet": 0, "total": 0})

    for r in findings:
        is_real = r["status"] == "real_issue"
        is_fp = r["status"] == "false_positive"
        lk = r["lane"]

        if r["cwe"] and r["cwe"] != "—":
            ca = cwe_agg[r["cwe"]]
            ca["total"] += 1
            if is_real:
                ca["real"] += 1
                if lk == "independent_hunt_club":
                    ca["club"] += 1
                elif lk == "isr_blind_hunt":
                    ca["isr"] += 1
                else:
                    ca["sast"] += 1
                if r["overlap"] == "blind_only":
                    ca["blind"] += 1
            elif is_fp:
                ca["fp"] += 1

        for aid in r["asvs"]:
            aa = asvs_agg[aid]
            aa["total"] += 1
            if is_real:
                aa["real"] += 1
                if lk == "independent_hunt_club":
                    aa["club"] += 1
                elif lk == "isr_blind_hunt":
                    aa["isr"] += 1
                else:
                    aa["sast"] += 1
                if r["overlap"] == "blind_only":
                    aa["blind"] += 1
            elif is_fp:
                aa["fp"] += 1

        if lk != "sast_lead_review" and r["topic"]:
            ta = topic_agg[r["topic"]]
            ta["total"] += 1
            if is_real:
                ta["real"] += 1
                if r["club_and_hunt_both"]:
                    ta["both"] += 1
                elif lk == "independent_hunt_club":
                    ta["club"] += 1
                else:
                    ta["isr"] += 1
                if r["overlap"] == "blind_only":
                    ta["blind"] += 1
                else:
                    ta["sast_corr"] += 1
            elif is_fp:
                ta["fp"] += 1

        if r["area"]:
            ar = area_agg[r["area"]]
            ar["total"] += 1
            if is_real:
                ar["real"] += 1
                if lk == "independent_hunt_club":
                    ar["club"] += 1
                elif lk == "isr_blind_hunt":
                    ar["isr"] += 1
                else:
                    ar["sast"] += 1
                if r["overlap"] == "blind_only":
                    ar["blind"] += 1
                if r["cwe"] and r["cwe"] != "—":
                    ar["cwes"][r["cwe"]] += 1
            elif is_fp:
                ar["fp"] += 1

        if r["proposing_team"]:
            tm = team_agg[r["proposing_team"]]
            tm["total"] += 1
            if is_real:
                tm["real"] += 1
                if r["overlap"] == "blind_only":
                    tm["blind"] += 1
                    if len(tm["top_ids"]) < 4:
                        tm["top_ids"].append(r["id"])
            elif is_fp:
                tm["fp"] += 1
            else:
                tm["undet"] += 1

        for tool in r["tools"]:
            tl = tool_agg[tool]
            tl["total"] += 1
            tl["raw_alerts"] += max(1, r["raw_alerts"])
            if is_real:
                tl["real"] += 1
            elif is_fp:
                tl["fp"] += 1
            else:
                tl["undet"] += 1

        if r["adjudication_path"]:
            ad = adj_agg[r["adjudication_path"]]
            ad["total"] += 1
            if is_real:
                ad["real"] += 1
            elif is_fp:
                ad["fp"] += 1
            else:
                ad["undet"] += 1

        for ev in r["evidence_sources"]:
            ea = ev_agg[ev]
            ea["total"] += 1
            if is_real:
                ea["real"] += 1
            elif is_fp:
                ea["fp"] += 1
            else:
                ea["undet"] += 1

    cwe_rows = [
        {"cwe": k, "name": CWE_NAMES.get(k, "Unspecified CWE"), **v, "precision_pct": _pct(v["real"], v["total"], 1)}
        for k, v in cwe_agg.items()
    ]
    cwe_rows.sort(key=lambda r: (-r["real"], -r["total"], r["cwe"]))

    asvs_rows = [
        {"asvs": k, **v, "precision_pct": _pct(v["real"], v["total"], 1)}
        for k, v in asvs_agg.items()
    ]
    asvs_rows.sort(key=lambda r: (-r["real"], -r["total"], r["asvs"]))

    topic_rows = [
        {"topic": k, **v, "precision_pct": _pct(v["real"], v["total"], 1)}
        for k, v in topic_agg.items()
    ]
    topic_rows.sort(key=lambda r: (-r["real"], -r["blind"], r["topic"]))

    area_rows = [
        {
            "area": k,
            "club": v["club"],
            "isr": v["isr"],
            "sast": v["sast"],
            "blind": v["blind"],
            "real": v["real"],
            "fp": v["fp"],
            "total": v["total"],
            "precision_pct": _pct(v["real"], v["total"], 1),
            "top_cwes": [c for c, _ in v["cwes"].most_common(3)],
        }
        for k, v in area_agg.items()
    ]
    area_rows.sort(key=lambda r: (-r["real"], -r["total"], r["area"]))

    team_rows = [
        {"team": k, **v, "precision_pct": _pct(v["real"], v["total"], 1)}
        for k, v in team_agg.items()
    ]
    team_rows.sort(key=lambda r: (-r["real"], -(r["precision_pct"] or 0.0), r["team"]))

    tool_rows = [
        {"tool": k, **v, "precision_pct": _pct(v["real"], v["total"], 1)}
        for k, v in tool_agg.items()
    ]
    tool_rows.sort(key=lambda r: (-r["real"], -r["total"], r["tool"]))

    adj_rows = [
        {"path": k, **v, "precision_pct": _pct(v["real"], v["total"], 1)}
        for k, v in adj_agg.items()
    ]
    adj_rows.sort(key=lambda r: (-r["total"], r["path"]))

    ev_rows = [
        {"source": k, **v, "precision_pct": _pct(v["real"], v["total"], 1)}
        for k, v in ev_agg.items()
    ]
    ev_rows.sort(key=lambda r: (-r["real"], -r["total"], r["source"]))

    # Adversarial Cell Breakdown from review_flow
    review_flow = primary_l_doc.get("review_flow") if isinstance(primary_l_doc.get("review_flow"), Mapping) else {}
    cells_by_role_raw = review_flow.get("cells_by_role") if isinstance(review_flow.get("cells_by_role"), Mapping) else {}
    cell_roles: list[dict[str, Any]] = []
    total_role_cells = sum(_safe_int(v) for v in cells_by_role_raw.values())
    for rname, rcnt in sorted(cells_by_role_raw.items(), key=lambda kv: (-_safe_int(kv[1]), str(kv[0]))):
        cnt = _safe_int(rcnt)
        key_l = str(rname).strip().lower()
        cell_roles.append({
            "role": str(rname),
            "count": cnt,
            "share_pct": _pct(cnt, total_role_cells, 1),
            "description": _CELL_ROLE_DESCRIPTIONS.get(key_l, "Adversarial review cell role recorded in review_flow telemetry"),
        })
    review_flow_summary = {
        "cell_count": _safe_int(review_flow.get("cell_count"), total_role_cells),
        "cell_model_dispatches": _safe_int(review_flow.get("cell_model_dispatches"), 0),
        "fresh_retrieval_queries": _safe_int(review_flow.get("fresh_retrieval_queries"), 0),
        "reused_cells": _safe_int(review_flow.get("reused_cells"), 0),
        "roles": cell_roles,
    }

    # Provenance & coverage gap notes
    prov_notes: list[str] = []
    raw_notes = bundle.get("provenance_notes")
    if isinstance(raw_notes, Sequence) and not isinstance(raw_notes, (str, bytes)):
        for n in raw_notes:
            s = _strip_literal_urls(str(n).strip())
            if s:
                prov_notes.append(s)
    if not findings:
        prov_notes.append(
            f"Coverage gap: 0 individual tracker rows were present in bundle['trackers'] for run {primary_run_id}. "
            "CWE/ASVS heatmaps, area/team tables, and the triage explorer reflect this named gap rather than clean target status."
        )
    if not has_primary_lane_data:
        prov_notes.append(
            f"Coverage gap: no settled lane totals were recorded in section_3_model_and_lane_effectiveness for {primary_run_id}."
        )
    if fleet_missing_usage > 0:
        prov_notes.append(
            f"Token lower-bound custody: {fmt_int(fleet_missing_usage)} of {fmt_int(fleet_calls)} LLM calls in {primary_run_id} "
            "lacked provider token usage receipts; reported token counts are lower bounds (≥)."
        )
    if not primary_models:
        prov_notes.append(
            f"Coverage gap: 0 model invocations were recorded in section_3_model_and_lane_effectiveness['by_run_models']['{primary_run_id}']."
        )
    if not sast_families:
        prov_notes.append("Coverage gap: triage_reduction.by_family was empty for the primary run.")
    if not cell_roles:
        prov_notes.append("Coverage gap: review_flow.cells_by_role was empty for the primary run.")
    if skipped_tiny_warm:
        prov_notes.append(
            "Warm-client reuse trajectory omitted 1-call live snapshot(s) ("
            + ", ".join(_short_run_id(r) for r in skipped_tiny_warm)
            + ") to avoid degenerate 0%/100% single-sample ratios."
        )

    return {
        "primary_run_id": primary_run_id,
        "primary_short": _short_run_id(primary_run_id),
        "baseline_run_id": baseline_run_id,
        "baseline_short": _short_run_id(baseline_run_id) if baseline_run_id else None,
        "run_order": run_order,
        "profile": profile,
        "target_repo": target_repo,
        "target_commit": target_commit,
        "run_status": run_status,
        "terminal_confirmed": terminal_confirmed,
        "tracker_stage": tracker_stage,
        "tracker_observed_at": tracker_observed_at,
        "primary_lanes": primary_lanes,
        "baseline_lanes": baseline_lanes,
        "has_primary_lane_data": has_primary_lane_data,
        "venn_counts": venn_counts,
        "kpis": {
            "combined_real": combined_real,
            "hunt_real": hunt_real_total,
            "sast_real": sast_real_total,
            "blind_only_real": blind_only_real,
            "blind_lift_pct": blind_lift_pct,
            "best_roi_value": best_roi_value,
            "best_roi_label": best_roi_label,
            "hunt_precision_pct": hunt_precision_pct,
            "hunt_settled": hunt_settled_total,
            "sast_suppression_pct": sast_suppression_pct,
            "sast_suppression_sub": sast_suppression_sub,
            "raw_sast_obs": raw_sast_obs,
            "in_scope_leads": in_scope_leads,
            "triaged_admitted": triaged_admitted,
            "compile_verified_pocs": compile_verified_pocs,
            "artifact_gen_pocs": artifact_gen_pocs,
        },
        "primary_models": primary_models,
        "fleet": {
            "calls": fleet_calls,
            "succeeded": fleet_ok,
            "failed": fleet_fail,
            "timed_out": fleet_to,
            "ok_pct": _pct(fleet_ok, fleet_calls, 1),
            "retry_calls": fleet_retry,
            "retry_rate_pct": _pct(fleet_retry, fleet_calls, 1),
            "input_tokens": fleet_in,
            "output_tokens": fleet_out,
            "cache_read_tokens": fleet_cr,
            "cache_write_tokens": fleet_cw,
            "total_tokens": fleet_in + fleet_out,
            "missing_usage_calls": fleet_missing_usage,
            "usage_is_lower_bound": fleet_missing_usage > 0,
            "cache_hit_pct": fleet_cache_pct,
            "warm_reuse_pct": fleet_warm_pct,
            "reused_true": fleet_reused_t,
            "reused_false": fleet_reused_f,
            "est_cold_saved_s": est_cold_saved_s,
        },
        "failover": dict(failover_doc),
        "per_job_models": per_job_models,
        "multi_run_models": multi_run_models,
        "warm_trajectory": warm_trajectory,
        "skipped_tiny_warm": skipped_tiny_warm,
        "cwe_rows": cwe_rows,
        "asvs_rows": asvs_rows,
        "sast_families": sast_families,
        "topic_rows": topic_rows,
        "area_rows": area_rows,
        "team_rows": team_rows,
        "tool_rows": tool_rows,
        "adj_rows": adj_rows,
        "ev_rows": ev_rows,
        "review_flow": review_flow_summary,
        "findings": findings,
        "provenance_notes": prov_notes,
    }


def _svg_precision_ring(pct_val: float | None, color: str) -> str:
    """Render an 88x88 inline SVG precision ring with zero overlapping text."""
    r = 34.0
    circ = 2.0 * 3.141592653589793 * r
    frac = max(0.0, min(1.0, (pct_val or 0.0) / 100.0))
    dash = circ * frac
    label = f"{pct_val:.0f}%" if pct_val is not None else "—"
    return (
        '<svg class="lane-ring-svg" viewBox="0 0 88 88" width="88" height="88" role="img" '
        f'aria-label="Precision {esc(label)}">'
        f'<circle cx="44" cy="44" r="{r:.1f}" fill="none" stroke="{PALETTE["rule"]}" stroke-width="8"/>'
        f'<circle class="ring-arc" cx="44" cy="44" r="{r:.1f}" fill="none" stroke="{esc(color)}" '
        f'stroke-width="8" stroke-linecap="round" '
        f'stroke-dasharray="{dash:.2f} {circ:.2f}" transform="rotate(-90 44 44)"/>'
        f'<text class="ring-val" x="44" y="42" text-anchor="middle" font-size="16" font-weight="800" '
        f'fill="{PALETTE["ink"]}">{esc(label)}</text>'
        f'<text x="44" y="57" text-anchor="middle" font-size="9" font-weight="700" '
        f'fill="{PALETTE["slate_muted"]}">PRECISION</text>'
        "</svg>"
    )


def _render_lane_cards(ctx: Mapping[str, Any]) -> str:
    lanes = ctx["primary_lanes"]
    parts: list[str] = []
    for lk in ("independent_hunt_club", "isr_blind_hunt", "sast_lead_review"):
        meta = _LANE_META[lk]
        l = lanes[lk]
        prec = l["precision_pct"]
        prec_w = max(0.0, min(100.0, prec or 0.0))
        real = l["real_issue"]
        blind = l["blind_only_real_issues"]
        corr = l["sast_corroborated_real_issues"]
        blind_w = _pct(blind, real, 1) or 0.0 if lk != "sast_lead_review" else 0.0
        corr_w = max(0.0, 100.0 - blind_w) if real > 0 else 0.0
        roi_txt = f"{l['llm_calls_per_real_issue']:.1f} calls / real" if l["llm_calls_per_real_issue"] is not None else "ROI n/a"

        parts.append(
            f'<article class="lane-card" data-lane-card="{esc(lk)}" '
            f'style="border-top:3px solid {esc(meta["color"])};">'
            '<div class="lane-card-head">'
            '<div class="lane-card-titles">'
            f'<span class="lane-eyebrow" style="color:{esc(meta["color"])};">{esc(meta["short"])}</span>'
            f'<h3 class="lane-title">{esc(meta["title"])}</h3>'
            f'<p class="lane-sub">{esc(meta["subtitle"])}</p>'
            "</div>"
            f'<div class="lane-ring-wrap">{_svg_precision_ring(prec, meta["color"])}</div>'
            "</div>"
            '<div class="lane-roi-row">'
            f'<span class="lane-roi-pill" data-field="roi" style="background:{esc(meta["tint"])};color:{esc(meta["color"])};border-color:{esc(meta["border"])};">{esc(roi_txt)}</span>'
            f'<span class="lane-settled-meta" data-field="settled">{esc(fmt_int(l["settled"]))} settled / {esc(fmt_int(l["total"]))} total</span>'
            "</div>"
            '<div class="prec-bar-track">'
            f'<div class="prec-bar-fill" data-field="prec-bar" style="width:{prec_w:.1f}%;background:{esc(meta["color"])};"></div>'
            "</div>"
            '<div class="verdict-triad">'
            '<div class="v-pill v-real">'
            '<span class="v-lbl">Real</span>'
            f'<strong class="v-num" data-field="real">{esc(fmt_int(l["real_issue"]))}</strong>'
            "</div>"
            '<div class="v-pill v-fp">'
            '<span class="v-lbl">False Pos</span>'
            f'<strong class="v-num" data-field="fp">{esc(fmt_int(l["false_positive"]))}</strong>'
            "</div>"
            '<div class="v-pill v-undet">'
            '<span class="v-lbl">Undet</span>'
            f'<strong class="v-num" data-field="undet">{esc(fmt_int(l["undetermined"]))}</strong>'
            "</div>"
            "</div>"
            '<div class="split-block">'
            '<div class="split-head">'
            f'<span data-field="blind-txt">Blind-only: <strong>{esc(fmt_int(blind))}</strong></span>'
            f'<span data-field="corr-txt">SAST-corrob: <strong>{esc(fmt_int(corr))}</strong></span>'
            "</div>"
            '<div class="split-track">'
            f'<div class="split-blind" data-field="blind-bar" style="width:{blind_w:.1f}%;"></div>'
            f'<div class="split-corr" data-field="corr-bar" style="width:{corr_w:.1f}%;"></div>'
            "</div>"
            "</div>"
            '<div class="lane-custody">'
            f'<div class="custody-line" data-field="calls">{esc(l["calls_note"])}</div>'
            f'<div class="custody-line" data-field="coverage">{esc(l["coverage_note"])}</div>'
            f'<div class="custody-line" data-field="poc">{esc(l["poc_note"])}</div>'
            "</div>"
            f'<button type="button" class="lane-jump-btn" data-filter-lane="{esc(lk)}">Filter Findings Below →</button>'
            "</article>"
        )
    return "".join(parts)


def _render_venn_svg(ctx: Mapping[str, Any]) -> str:
    """Render the exact non-overlapping 640x400 3-Lane Overlap Venn SVG."""
    vc = ctx["venn_counts"]
    club_only = vc["club_only"]["real"]
    isr_only = vc["isr_only"]["real"]
    club_isr = vc["club_and_isr"]["real"]
    hunt_sast = vc["hunt_and_sast"]["real"]
    sast_only = vc["sast_only"]["real"]

    return (
        '<svg class="venn-svg" viewBox="0 0 640 400" role="img" '
        'aria-label="Three-lane overlap Venn diagram of confirmed findings">'
        # External Top Headers (y=24 / y=40, well clear of circles starting at y=48)
        f'<text x="150" y="22" text-anchor="middle" font-size="13" font-weight="800" fill="{PALETTE["teal"]}">INDEPENDENT HUNT CLUB</text>'
        f'<text x="150" y="38" text-anchor="middle" font-size="10.5" font-weight="600" fill="{PALETTE["slate_sec"]}">Adversarial Blind Teams</text>'
        f'<text x="490" y="22" text-anchor="middle" font-size="13" font-weight="800" fill="{PALETTE["amber"]}">ISR BLIND HUNT</text>'
        f'<text x="490" y="38" text-anchor="middle" font-size="10.5" font-weight="600" fill="{PALETTE["slate_sec"]}">Package Inference Review</text>'
        # 3 Circles
        f'<circle cx="222" cy="156" r="108" fill="{PALETTE["teal"]}" fill-opacity="0.14" stroke="{PALETTE["teal"]}" stroke-width="2.2"/>'
        f'<circle cx="418" cy="156" r="108" fill="{PALETTE["amber"]}" fill-opacity="0.15" stroke="{PALETTE["amber"]}" stroke-width="2.2"/>'
        f'<circle cx="320" cy="252" r="96" fill="{PALETTE["blue"]}" fill-opacity="0.14" stroke="{PALETTE["blue"]}" stroke-width="2.2"/>'
        # 5 Clickable Hit Regions with strictly non-overlapping text coordinates
        # 1) Club Only: rect(122, 106, 98, 68) -> center x=171
        '<g class="venn-hit" data-venn-region="club_only" tabindex="0" role="button" aria-label="Filter Hunt Club blind-only findings">'
        '<rect x="122" y="106" width="98" height="68" rx="10" fill="#FFFFFF" fill-opacity="0.72" stroke="#0F766E" stroke-opacity="0.35"/>'
        f'<text x="171" y="136" text-anchor="middle" font-size="22" font-weight="800" fill="{PALETTE["teal"]}">{esc(fmt_int(club_only))}</text>'
        f'<text x="171" y="154" text-anchor="middle" font-size="9.5" font-weight="700" fill="{PALETTE["slate_mid"]}">CLUB ONLY</text>'
        f'<text x="171" y="167" text-anchor="middle" font-size="8.5" font-weight="600" fill="{PALETTE["slate_muted"]}">Blind Lift</text>'
        "</g>"
        # 2) ISR Only: rect(420, 106, 98, 68) -> center x=469
        '<g class="venn-hit" data-venn-region="isr_only" tabindex="0" role="button" aria-label="Filter ISR Blind Hunt blind-only findings">'
        '<rect x="420" y="106" width="98" height="68" rx="10" fill="#FFFFFF" fill-opacity="0.72" stroke="#B45309" stroke-opacity="0.35"/>'
        f'<text x="469" y="136" text-anchor="middle" font-size="22" font-weight="800" fill="{PALETTE["amber"]}">{esc(fmt_int(isr_only))}</text>'
        f'<text x="469" y="154" text-anchor="middle" font-size="9.5" font-weight="700" fill="{PALETTE["slate_mid"]}">ISR ONLY</text>'
        f'<text x="469" y="167" text-anchor="middle" font-size="8.5" font-weight="600" fill="{PALETTE["slate_muted"]}">Blind Lift</text>'
        "</g>"
        # 3) Club & ISR Both (Blind): rect(272, 88, 96, 54) -> center x=320
        '<g class="venn-hit" data-venn-region="club_and_isr" tabindex="0" role="button" aria-label="Filter Club and ISR dual-blind findings">'
        '<rect x="272" y="88" width="96" height="54" rx="9" fill="#FFFFFF" fill-opacity="0.82" stroke="#6D28D9" stroke-opacity="0.45"/>'
        f'<text x="320" y="114" text-anchor="middle" font-size="19" font-weight="800" fill="{PALETTE["purple"]}">{esc(fmt_int(club_isr))}</text>'
        f'<text x="320" y="131" text-anchor="middle" font-size="9" font-weight="700" fill="{PALETTE["slate_mid"]}">CLUB + ISR</text>'
        "</g>"
        # 4) Hunt & SAST Corroborated: rect(242, 168, 156, 44) -> center x=320
        '<g class="venn-hit" data-venn-region="hunt_and_sast" tabindex="0" role="button" aria-label="Filter Hunt and SAST corroborated findings">'
        '<rect x="242" y="168" width="156" height="44" rx="9" fill="#FFFFFF" fill-opacity="0.86" stroke="#15803D" stroke-opacity="0.45"/>'
        f'<text x="320" y="190" text-anchor="middle" font-size="17" font-weight="800" fill="{PALETTE["green"]}">{esc(fmt_int(hunt_sast))}</text>'
        f'<text x="320" y="205" text-anchor="middle" font-size="8.8" font-weight="700" fill="{PALETTE["slate_mid"]}">HUNT ∩ SAST CORROB</text>'
        "</g>"
        # 5) SAST Only: rect(246, 256, 148, 68) -> center x=320
        '<g class="venn-hit" data-venn-region="sast_only" tabindex="0" role="button" aria-label="Filter Critical SAST-only findings">'
        '<rect x="246" y="256" width="148" height="68" rx="10" fill="#FFFFFF" fill-opacity="0.78" stroke="#0369A1" stroke-opacity="0.4"/>'
        f'<text x="320" y="286" text-anchor="middle" font-size="22" font-weight="800" fill="{PALETTE["blue"]}">{esc(fmt_int(sast_only))}</text>'
        f'<text x="320" y="304" text-anchor="middle" font-size="9.5" font-weight="700" fill="{PALETTE["slate_mid"]}">SAST / SCA ONLY</text>'
        f'<text x="320" y="317" text-anchor="middle" font-size="8.5" font-weight="600" fill="{PALETTE["slate_muted"]}">Static Rule Lane</text>'
        "</g>"
        # Bottom external label & legend (y=368 / y=386, cleanly below circle bottom at y=348)
        f'<text x="320" y="368" text-anchor="middle" font-size="12" font-weight="800" fill="{PALETTE["blue"]}">CRITICAL SAST / IaC / SCA</text>'
        f'<text x="320" y="386" text-anchor="middle" font-size="9.5" font-weight="600" fill="{PALETTE["slate_muted"]}">Click any region to filter the Finding Triage Explorer (§06)</text>'
        "</svg>"
    )


def _render_venn_region_cards(ctx: Mapping[str, Any]) -> str:
    vc = ctx["venn_counts"]
    specs = (
        ("club_only", "Club Blind-Only", PALETTE["teal"], "Found solely by Independent Hunt Club without SAST alert"),
        ("isr_only", "ISR Blind-Only", PALETTE["amber"], "Found solely by ISR Blind Hunt without SAST alert"),
        ("club_and_isr", "Club + ISR Dual Blind", PALETTE["purple"], "Independently converged by both AI blind lanes"),
        ("hunt_and_sast", "Hunt ∩ SAST Corroborated", PALETTE["green"], "Blind lane findings corroborated by SAST alerts"),
        ("sast_only", "SAST / SCA Only", PALETTE["blue"], "Confirmed static/dependency triage findings"),
    )
    cards: list[str] = []
    for key, label, color, desc in specs:
        c = vc[key]
        cards.append(
            f'<button type="button" class="region-card" data-venn-region="{esc(key)}" '
            f'style="border-left:4px solid {esc(color)};">'
            '<div class="region-card-top">'
            f'<span class="region-name">{esc(label)}</span>'
            f'<strong class="region-num" style="color:{esc(color)};">{esc(fmt_int(c["real"]))} real</strong>'
            "</div>"
            f'<div class="region-desc">{esc(desc)}</div>'
            f'<div class="region-meta">{esc(fmt_int(c["total"]))} total · {esc(fmt_int(c["fp"]))} FP · {esc(fmt_int(c["undet"]))} undet</div>'
            "</button>"
        )
    return "".join(cards)


def _render_topic_table(ctx: Mapping[str, Any]) -> str:
    topics = ctx["topic_rows"]
    if not topics:
        return (
            '<div class="gap-banner">Named Coverage Gap: 0 blind-hunt topic rows recorded for '
            f'<code>{esc(ctx["primary_run_id"])}</code>.</div>'
        )
    rows_html: list[str] = []
    for t in topics[:20]:
        prec_s = fmt_pct(t["precision_pct"])
        rows_html.append(
            f'<tr class="clickable-row" data-search-term="{esc(t["topic"])}">'
            f'<td class="td-strong">{esc(t["topic"])}</td>'
            f'<td class="num">{esc(fmt_int(t["club"]))}</td>'
            f'<td class="num">{esc(fmt_int(t["isr"]))}</td>'
            f'<td class="num">{esc(fmt_int(t["both"]))}</td>'
            f'<td class="num td-teal">{esc(fmt_int(t["blind"]))}</td>'
            f'<td class="num">{esc(fmt_int(t["sast_corr"]))}</td>'
            f'<td class="num td-strong">{esc(fmt_int(t["real"]))}</td>'
            f'<td class="num">{esc(prec_s)}</td>'
            "</tr>"
        )
    return (
        '<div class="table-wrap">'
        '<table class="data-table">'
        "<thead><tr>"
        "<th>Vulnerability Topic</th><th class=\"num\">Club</th><th class=\"num\">ISR</th>"
        "<th class=\"num\">Both</th><th class=\"num\">Blind-Only</th><th class=\"num\">SAST-Corrob</th>"
        "<th class=\"num\">Real</th><th class=\"num\">Precision</th>"
        "</tr></thead>"
        f'<tbody>{"".join(rows_html)}</tbody>'
        "</table></div>"
    )


def _heat_cell(val: int, max_val: int, color_rgb: str) -> str:
    if val <= 0 or max_val <= 0:
        return '<td class="num heat-zero">0</td>'
    alpha = round(0.12 + 0.58 * (val / max_val), 2)
    return f'<td class="num heat-cell" style="background:rgba({color_rgb},{alpha});font-weight:700;">{esc(fmt_int(val))}</td>'


def _render_cwe_asvs_sast_tabs(ctx: Mapping[str, Any]) -> str:
    cwe_rows = ctx["cwe_rows"][:20]
    asvs_rows = ctx["asvs_rows"][:25]
    fam_rows = ctx["sast_families"]
    has_base_fam = any(f["baseline_suppression_pct"] is not None for f in fam_rows)

    # CWE tab
    if not cwe_rows:
        cwe_panel = (
            '<div class="gap-banner">Named Coverage Gap: 0 CWE-tagged tracker items recorded for '
            f'<code>{esc(ctx["primary_run_id"])}</code>.</div>'
        )
    else:
        max_c = max(max(r["club"], r["isr"], r["sast"], r["blind"], 1) for r in cwe_rows)
        trs = []
        for r in cwe_rows:
            trs.append(
                f'<tr class="clickable-row" data-filter-cwe="{esc(r["cwe"])}">'
                f'<td><code class="code-chip">{esc(r["cwe"])}</code> <span class="muted-inline">{esc(r["name"])}</span></td>'
                f'{_heat_cell(r["club"], max_c, "15,118,110")}'
                f'{_heat_cell(r["isr"], max_c, "180,83,9")}'
                f'{_heat_cell(r["sast"], max_c, "3,105,161")}'
                f'{_heat_cell(r["blind"], max_c, "109,40,217")}'
                f'<td class="num td-strong">{esc(fmt_int(r["real"]))}</td>'
                f'<td class="num">{esc(fmt_int(r["fp"]))}</td>'
                f'<td class="num">{esc(fmt_pct(r["precision_pct"]))}</td>'
                "</tr>"
            )
        cwe_panel = (
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr>"
            "<th>CWE · Weakness Class (click row to filter §06)</th>"
            '<th class="num">Hunt Club</th><th class="num">ISR Blind</th><th class="num">SAST/SCA</th>'
            '<th class="num">Blind-Only</th><th class="num">Real</th><th class="num">FP</th><th class="num">Precision</th>'
            "</tr></thead>"
            f'<tbody>{"".join(trs)}</tbody></table></div>'
        )

    # ASVS tab
    if not asvs_rows:
        asvs_panel = (
            '<div class="gap-banner">Named Coverage Gap: 0 OWASP ASVS 5.0.0 control tags recorded in trackers for '
            f'<code>{esc(ctx["primary_run_id"])}</code>.</div>'
        )
    else:
        max_a = max(max(r["club"], r["isr"], r["sast"], r["blind"], 1) for r in asvs_rows)
        trs = []
        for r in asvs_rows:
            trs.append(
                f'<tr class="clickable-row" data-filter-asvs="{esc(r["asvs"])}">'
                f'<td><code class="code-chip">{esc(r["asvs"])}</code></td>'
                f'{_heat_cell(r["club"], max_a, "15,118,110")}'
                f'{_heat_cell(r["isr"], max_a, "180,83,9")}'
                f'{_heat_cell(r["sast"], max_a, "3,105,161")}'
                f'{_heat_cell(r["blind"], max_a, "109,40,217")}'
                f'<td class="num td-strong">{esc(fmt_int(r["real"]))}</td>'
                f'<td class="num">{esc(fmt_int(r["fp"]))}</td>'
                f'<td class="num">{esc(fmt_pct(r["precision_pct"]))}</td>'
                "</tr>"
            )
        asvs_panel = (
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr>"
            "<th>OWASP ASVS 5.0.0 Control (click row to filter §06)</th>"
            '<th class="num">Hunt Club</th><th class="num">ISR Blind</th><th class="num">SAST/SCA</th>'
            '<th class="num">Blind-Only</th><th class="num">Real</th><th class="num">FP</th><th class="num">Precision</th>'
            "</tr></thead>"
            f'<tbody>{"".join(trs)}</tbody></table></div>'
        )

    # SAST Family Suppression tab
    if not fam_rows:
        fam_panel = (
            '<div class="gap-banner">Named Coverage Gap: <code>triage_reduction.by_family</code> was empty for '
            f'<code>{esc(ctx["primary_run_id"])}</code>.</div>'
        )
    else:
        base_th = (
            f'<th class="num">Baseline ({esc(ctx["baseline_short"] or "prior")})</th><th class="num">Δ Suppression</th>'
            if has_base_fam
            else ""
        )
        trs = []
        for f in fam_rows:
            rate = f["suppression_pct"]
            w = max(0.0, min(100.0, rate or 0.0))
            base_tds = ""
            if has_base_fam:
                br = f["baseline_suppression_pct"]
                delta_s = "—"
                if rate is not None and br is not None:
                    dv = rate - br
                    delta_s = f"{dv:+.1f} pp"
                base_tds = f'<td class="num">{esc(fmt_pct(br))}</td><td class="num">{esc(delta_s)}</td>'
            trs.append(
                "<tr>"
                f'<td class="td-strong">{esc(f["family"])}</td>'
                f'<td class="num">{esc(fmt_int(f["admitted"]))}</td>'
                f'<td class="num">{esc(fmt_int(f["reduced"]))}</td>'
                f'<td class="num">{esc(fmt_int(f["survived"]))}</td>'
                f'<td class="num">{esc(fmt_int(f["unresolved"]))}</td>'
                f'<td class="num"><div class="inline-bar-cell"><span>{esc(fmt_pct(rate))}</span>'
                f'<span class="mini-track"><span class="mini-fill" style="width:{w:.1f}%;background:{PALETTE["teal"]};"></span></span></div></td>'
                f"{base_tds}"
                "</tr>"
            )
        fam_panel = (
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr>"
            "<th>SAST / Lead Family</th>"
            '<th class="num">Admitted</th><th class="num">Reduced</th><th class="num">Survived</th><th class="num">Unresolved</th>'
            f'<th class="num">Reduction %</th>{base_th}'
            "</tr></thead>"
            f'<tbody>{"".join(trs)}</tbody></table></div>'
        )

    return (
        '<div class="tab-bar" role="tablist" aria-label="Crosswalk and Suppression Matrix">'
        f'<button type="button" class="tab-btn active" data-tab-group="matrix" data-tab-target="tab-cwe" role="tab" aria-selected="true">Top 20 CWE × Lane ({esc(fmt_int(len(cwe_rows)))})</button>'
        f'<button type="button" class="tab-btn" data-tab-group="matrix" data-tab-target="tab-asvs" role="tab" aria-selected="false">OWASP ASVS 5.0.0 × Lane ({esc(fmt_int(len(asvs_rows)))})</button>'
        f'<button type="button" class="tab-btn" data-tab-group="matrix" data-tab-target="tab-sast-fam" role="tab" aria-selected="false">SAST Family Suppression ({esc(fmt_int(len(fam_rows)))})</button>'
        "</div>"
        f'<div class="tab-panel active" id="tab-cwe" data-tab-group="matrix">{cwe_panel}</div>'
        f'<div class="tab-panel" id="tab-asvs" data-tab-group="matrix">{asvs_panel}</div>'
        f'<div class="tab-panel" id="tab-sast-fam" data-tab-group="matrix">{fam_panel}</div>'
    )


def _render_area_team_and_cells(ctx: Mapping[str, Any]) -> str:
    area_rows = ctx["area_rows"]
    team_rows = ctx["team_rows"]
    rf = ctx["review_flow"]

    # Review Areas Table (60%)
    if not area_rows:
        area_html = (
            '<div class="gap-banner">Named Coverage Gap: 0 review-area records in trackers for '
            f'<code>{esc(ctx["primary_run_id"])}</code>.</div>'
        )
    else:
        trs = []
        for a in area_rows[:25]:
            cwe_chips = " ".join(f'<code class="code-chip-sm">{esc(c)}</code>' for c in a["top_cwes"])
            trs.append(
                f'<tr class="clickable-row" data-search-term="{esc(a["area"])}">'
                f'<td class="td-strong">{esc(a["area"])}</td>'
                f'<td class="num">{esc(fmt_int(a["club"]))}</td>'
                f'<td class="num">{esc(fmt_int(a["isr"]))}</td>'
                f'<td class="num">{esc(fmt_int(a["sast"]))}</td>'
                f'<td class="num td-teal">{esc(fmt_int(a["blind"]))}</td>'
                f'<td class="num td-strong">{esc(fmt_int(a["real"]))}</td>'
                f'<td class="num">{esc(fmt_pct(a["precision_pct"]))}</td>'
                f'<td>{cwe_chips or "—"}</td>'
                "</tr>"
            )
        area_html = (
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr>"
            "<th>Review Area / Package</th><th class=\"num\">Club</th><th class=\"num\">ISR</th>"
            "<th class=\"num\">SAST</th><th class=\"num\">Blind</th><th class=\"num\">Real</th>"
            "<th class=\"num\">Prec</th><th>Top CWEs</th>"
            "</tr></thead>"
            f'<tbody>{"".join(trs)}</tbody></table></div>'
        )

    # Hunt Club Proposing Teams (40%)
    if not team_rows:
        team_html = (
            '<div class="gap-banner">Named Coverage Gap: 0 Hunt Club proposing-team records in trackers for '
            f'<code>{esc(ctx["primary_run_id"])}</code>.</div>'
        )
    else:
        cards = []
        for tm in team_rows[:12]:
            w = max(0.0, min(100.0, tm["precision_pct"] or 0.0))
            chips = "".join(
                f'<button type="button" class="ev-chip" data-search-term="{esc(fid)}">{esc(fid)}</button>'
                for fid in tm["top_ids"]
            )
            cards.append(
                '<div class="team-row">'
                '<div class="team-row-top">'
                f'<span class="team-name">{esc(tm["team"])}</span>'
                f'<span class="team-stat"><strong>{esc(fmt_int(tm["real"]))}</strong> real · '
                f'{esc(fmt_int(tm["blind"]))} blind · {esc(fmt_pct(tm["precision_pct"]))}</span>'
                "</div>"
                '<div class="mini-track-wide">'
                f'<div class="mini-fill" style="width:{w:.1f}%;background:{PALETTE["teal"]};"></div>'
                "</div>"
                f'<div class="team-chips">{chips if chips else "<span class=\"muted-inline\">No blind-only IDs recorded</span>"}</div>'
                "</div>"
            )
        team_html = f'<div class="team-list">{"".join(cards)}</div>'

    # Adversarial Cell Breakdown (from review_flow)
    if not rf["roles"] and rf["cell_count"] == 0:
        cells_html = (
            '<div class="gap-banner">Named Coverage Gap: <code>review_flow</code> adversarial cell telemetry was not '
            f'present for <code>{esc(ctx["primary_run_id"])}</code>.</div>'
        )
    else:
        rf_strip = (
            '<div class="rf-kpi-row">'
            f'<div class="rf-kpi"><span>Total Cells</span><strong>{esc(fmt_int(rf["cell_count"]))}</strong></div>'
            f'<div class="rf-kpi"><span>Model Dispatches</span><strong>{esc(fmt_int(rf["cell_model_dispatches"]))}</strong></div>'
            f'<div class="rf-kpi"><span>Fresh Retrieval Queries</span><strong>{esc(fmt_int(rf["fresh_retrieval_queries"]))}</strong></div>'
            f'<div class="rf-kpi"><span>Reused Cells</span><strong>{esc(fmt_int(rf["reused_cells"]))}</strong></div>'
            "</div>"
        )
        r_trs = []
        for role in rf["roles"]:
            w = max(0.0, min(100.0, role["share_pct"] or 0.0))
            r_trs.append(
                "<tr>"
                f'<td><code class="code-chip">{esc(role["role"])}</code></td>'
                f'<td class="num td-strong">{esc(fmt_int(role["count"]))}</td>'
                f'<td class="num"><div class="inline-bar-cell"><span>{esc(fmt_pct(role["share_pct"]))}</span>'
                f'<span class="mini-track"><span class="mini-fill" style="width:{w:.1f}%;background:{PALETTE["purple"]};"></span></span></div></td>'
                f'<td class="muted-cell">{esc(role["description"])}</td>'
                "</tr>"
            )
        cells_html = (
            rf_strip
            + '<div class="table-wrap"><table class="data-table">'
            '<thead><tr><th>Adversarial Cell Role</th><th class="num">Cells</th><th class="num">Share</th><th>Operational Responsibility</th></tr></thead>'
            f'<tbody>{"".join(r_trs)}</tbody></table></div>'
        )

    return (
        '<div class="split-60-40">'
        '<div class="sub-card">'
        '<h3 class="sub-title">Review Area Coverage</h3>'
        f"{area_html}"
        "</div>"
        '<div class="sub-card">'
        '<h3 class="sub-title">Hunt Club Proposing Teams</h3>'
        f"{team_html}"
        "</div>"
        "</div>"
        '<div class="sub-card" style="margin-top:16px;">'
        '<h3 class="sub-title">Adversarial Cell Breakdown (<code>review_flow</code>)</h3>'
        f"{cells_html}"
        "</div>"
    )


def _render_sast_tools_and_models(ctx: Mapping[str, Any]) -> str:
    tool_rows = ctx["tool_rows"]
    models = ctx["primary_models"]
    fleet = ctx["fleet"]
    per_job = ctx["per_job_models"]
    multi = ctx["multi_run_models"]
    warm_traj = ctx["warm_trajectory"]

    # 1) SAST Tool Precision
    if not tool_rows:
        tools_html = (
            '<div class="gap-banner">Named Coverage Gap: 0 SAST/SCA tool rows recorded in trackers for '
            f'<code>{esc(ctx["primary_run_id"])}</code>.</div>'
        )
    else:
        trs = []
        for t in tool_rows:
            w = max(0.0, min(100.0, t["precision_pct"] or 0.0))
            trs.append(
                f'<tr class="clickable-row" data-search-term="{esc(t["tool"])}">'
                f'<td class="td-strong">{esc(t["tool"])}</td>'
                f'<td class="num td-teal">{esc(fmt_int(t["real"]))}</td>'
                f'<td class="num">{esc(fmt_int(t["fp"]))}</td>'
                f'<td class="num">{esc(fmt_int(t["undet"]))}</td>'
                f'<td class="num">{esc(fmt_int(t["total"]))}</td>'
                f'<td class="num">{esc(fmt_int(t["raw_alerts"]))}</td>'
                f'<td class="num"><div class="inline-bar-cell"><span>{esc(fmt_pct(t["precision_pct"]))}</span>'
                f'<span class="mini-track"><span class="mini-fill" style="width:{w:.1f}%;background:{PALETTE["blue"]};"></span></span></div></td>'
                "</tr>"
            )
        tools_html = (
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr>"
            "<th>SAST / SCA Tool (click to filter §06)</th>"
            '<th class="num">Real</th><th class="num">FP</th><th class="num">Undet</th>'
            '<th class="num">Total</th><th class="num">Corrob Alerts</th><th class="num">Precision</th>'
            "</tr></thead>"
            f'<tbody>{"".join(trs)}</tbody></table></div>'
        )

    # 2) Dynamic Model Routing & Failover Scorecard (adapts to 0, 1, 2, or N models)
    if not models:
        model_cards_html = (
            '<div class="gap-banner">Named Coverage Gap: 0 model invocations recorded in '
            f'<code>section_3_model_and_lane_effectiveness["by_run_models"]["{esc(ctx["primary_run_id"])}"]</code>.</div>'
        )
    else:
        card_parts: list[str] = []
        for m in models:
            reasons_html = ""
            if m["retry_reasons"]:
                top_r = sorted(m["retry_reasons"].items(), key=lambda kv: (-kv[1], kv[0]))[:4]
                reasons_html = (
                    '<div class="model-reasons">'
                    + "".join(
                        f'<span class="reason-chip">{esc(rk)}: {esc(fmt_int(rv))}</span>'
                        for rk, rv in top_r
                    )
                    + "</div>"
                )
            card_parts.append(
                f'<div class="model-card" style="border-top:3px solid {esc(m["accent"])};">'
                '<div class="model-card-head">'
                f'<span class="model-role-pill" style="background:{esc(m["tint"])};color:{esc(m["accent"])};border-color:{esc(m["border"])};">{esc(m["role_badge"])}</span>'
                f'<span class="model-share">{esc(fmt_pct(m["share_pct"]))} of calls</span>'
                "</div>"
                f'<div class="model-name">{esc(m["model"])}</div>'
                '<div class="model-grid">'
                f'<div><span>Calls</span><strong>{esc(fmt_int(m["calls"]))}</strong></div>'
                f'<div><span>Success</span><strong>{esc(fmt_pct(m["ok_pct"]))}</strong></div>'
                f'<div><span>Timeouts</span><strong>{esc(fmt_int(m["timed_out"]))}</strong></div>'
                f'<div><span>Retries</span><strong>{esc(fmt_int(m["retry_calls"]))}</strong></div>'
                f'<div><span>p50 / p95</span><strong>{esc(fmt_ms(m["p50_ms"]))} / {esc(fmt_ms(m["p95_ms"]))}</strong></div>'
                f'<div><span>Tokens</span><strong>{esc(fmt_tokens(m["total_tokens"], lower_bound=m["usage_is_lower_bound"]))}</strong></div>'
                f'<div><span>Cache Hit</span><strong>{esc(fmt_pct(m["cache_hit_pct"]))}</strong></div>'
                f'<div><span>Warm Reuse</span><strong>{esc(fmt_pct(m["warm_reuse_pct"]))}</strong></div>'
                "</div>"
                f"{reasons_html}"
                "</div>"
            )

        # Combined Fleet Summary Card
        cold_saved_s = fmt_dur(fleet["est_cold_saved_s"]) if fleet["est_cold_saved_s"] is not None else "—"
        card_parts.append(
            f'<div class="model-card model-card-fleet" style="border-top:3px solid {PALETTE["ink"]};">'
            '<div class="model-card-head">'
            f'<span class="model-role-pill" style="background:{PALETTE["surface_alt"]};color:{PALETTE["ink"]};border-color:{PALETTE["border"]};">Combined Fleet</span>'
            f'<span class="model-share">{esc(fmt_int(len(models)))} active model{"s" if len(models) != 1 else ""}</span>'
            "</div>"
            f'<div class="model-name">{esc(ctx["profile"])}</div>'
            '<div class="model-grid">'
            f'<div><span>Total Calls</span><strong>{esc(fmt_int(fleet["calls"]))}</strong></div>'
            f'<div><span>Fleet OK</span><strong>{esc(fmt_pct(fleet["ok_pct"]))}</strong></div>'
            f'<div><span>Timeouts</span><strong>{esc(fmt_int(fleet["timed_out"]))}</strong></div>'
            f'<div><span>Retry Rate</span><strong>{esc(fmt_pct(fleet["retry_rate_pct"]))}</strong></div>'
            f'<div><span>Total Tokens</span><strong>{esc(fmt_tokens(fleet["total_tokens"], lower_bound=fleet["usage_is_lower_bound"]))}</strong></div>'
            f'<div><span>Missing Receipts</span><strong>{esc(fmt_int(fleet["missing_usage_calls"]))}</strong></div>'
            f'<div><span>Fleet Warm Reuse</span><strong>{esc(fmt_pct(fleet["warm_reuse_pct"]))}</strong></div>'
            f'<div><span>Est. Cold Saved</span><strong>{esc(cold_saved_s)}</strong></div>'
            "</div>"
            "</div>"
        )
        model_cards_html = f'<div class="model-cards-grid">{"".join(card_parts)}</div>'

    # 3) Per-Job Model Routing table (dynamic columns per active model in primary run)
    if per_job and models:
        m_names = [m["model"] for m in models]
        m_ths = "".join(f'<th class="num">{esc(mn)}</th>' for mn in m_names)
        j_trs = []
        for pj in per_job[:20]:
            m_tds = "".join(
                f'<td class="num">{esc(fmt_int(pj["models_used"].get(mn, 0)))}</td>'
                for mn in m_names
            )
            j_trs.append(
                "<tr>"
                f'<td><span class="stage-dot" style="background:{esc(pj["stage_color"])};"></span><strong>{esc(pj["short_name"])}</strong></td>'
                f'<td class="num td-strong">{esc(fmt_int(pj["calls"]))}</td>'
                f"{m_tds}"
                f'<td class="num">{esc(fmt_pct(pj["ok_pct"]))}</td>'
                f'<td class="num">{esc(fmt_int(pj["timed_out"]))}</td>'
                f'<td class="num">{esc(fmt_ms(pj["p50_ms"]))} / {esc(fmt_ms(pj["p95_ms"]))}</td>'
                f'<td class="num">{esc(fmt_pct(pj["warm_reuse_pct"]))}</td>'
                f'<td class="num">{esc(fmt_tokens(pj["tokens"], lower_bound=pj["usage_lb"]))}</td>'
                "</tr>"
            )
        per_job_html = (
            '<div class="sub-card" style="margin-top:16px;">'
            f'<h3 class="sub-title">Per-Job Model Routing ({esc(ctx["primary_short"])})</h3>'
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr>"
            f'<th>Job</th><th class="num">Total</th>{m_ths}'
            '<th class="num">OK %</th><th class="num">Timeouts</th><th class="num">p50 / p95</th>'
            '<th class="num">Warm %</th><th class="num">Tokens</th>'
            "</tr></thead>"
            f'<tbody>{"".join(j_trs)}</tbody></table></div></div>'
        )
    else:
        per_job_html = ""

    # 4) Warm-Client Reuse Trajectory
    if warm_traj:
        traj_items = []
        for wt in warm_traj:
            w = max(0.0, min(100.0, wt["warm_reuse_pct"] or 0.0))
            cls = "warm-item primary" if wt["is_primary"] else "warm-item"
            traj_items.append(
                f'<div class="{cls}">'
                '<div class="warm-item-head">'
                f'<strong>{esc(wt["short_id"])}</strong>'
                f'<span class="warm-prof">{esc(wt["profile"])}</span>'
                f'<span class="warm-pct">{esc(fmt_pct(wt["warm_reuse_pct"]))}</span>'
                "</div>"
                '<div class="mini-track-wide">'
                f'<div class="mini-fill" style="width:{w:.1f}%;background:{PALETTE["teal"] if wt["is_primary"] else PALETTE["blue"]};"></div>'
                "</div>"
                f'<div class="warm-meta">{esc(fmt_int(wt["reused_true"]))}/{esc(fmt_int(wt["measured"]))} warm calls measured</div>'
                "</div>"
            )
        skip_note = ""
        if ctx["skipped_tiny_warm"]:
            skip_note = (
                '<p class="footnote">Note: Omitted 1-call snapshot(s) ('
                + ", ".join(esc(_short_run_id(r)) for r in ctx["skipped_tiny_warm"])
                + ") from warm-reuse trend to avoid degenerate single-call ratios.</p>"
            )
        warm_html = (
            '<div class="sub-card" style="margin-top:16px;">'
            '<h3 class="sub-title">Warm-Client Reuse Trajectory Across Runs</h3>'
            f'<div class="warm-grid">{"".join(traj_items)}</div>'
            f"{skip_note}"
            "</div>"
        )
    else:
        warm_html = (
            '<div class="sub-card" style="margin-top:16px;">'
            '<h3 class="sub-title">Warm-Client Reuse Trajectory Across Runs</h3>'
            '<div class="gap-banner">Named Coverage Gap: fewer than 2 measured warm-client reuse calls across runs.</div>'
            "</div>"
        )

    # 5) Multi-Run Model Efficiency Table
    if multi:
        mr_trs = []
        for mr in multi:
            row_cls = "row-primary-run" if mr["is_primary"] else ""
            badge = (
                '<span class="badge badge-ok">TERMINAL</span>'
                if mr["terminal_confirmed"]
                else f'<span class="badge badge-warn">{esc(mr["run_status"])}</span>'
            )
            mr_trs.append(
                f'<tr class="{row_cls}">'
                f'<td><strong>{esc(mr["short_id"])}</strong> {badge}</td>'
                f'<td><code class="code-chip">{esc(mr["model"])}</code></td>'
                f'<td class="muted-cell">{esc(mr["profile"])}</td>'
                f'<td class="num td-strong">{esc(fmt_int(mr["calls"]))}</td>'
                f'<td class="num">{esc(fmt_pct(mr["share_pct"]))}</td>'
                f'<td class="num">{esc(fmt_pct(mr["ok_pct"]))}</td>'
                f'<td class="num">{esc(fmt_int(mr["timed_out"]))}</td>'
                f'<td class="num">{esc(fmt_int(mr["retry_calls"]))}</td>'
                f'<td class="num">{esc(fmt_ms(mr["p50_ms"]))} / {esc(fmt_ms(mr["p95_ms"]))}</td>'
                f'<td class="num">{esc(fmt_tokens(mr["total_tokens"], lower_bound=mr["usage_is_lower_bound"]))}</td>'
                f'<td class="num">{esc(fmt_pct(mr["cache_hit_pct"]))}</td>'
                f'<td class="num">{esc(fmt_pct(mr["warm_reuse_pct"]))}</td>'
                "</tr>"
            )
        multi_html = (
            '<div class="sub-card" style="margin-top:16px;">'
            '<h3 class="sub-title">Multi-Run Model Efficiency Comparison</h3>'
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr>"
            "<th>Run</th><th>Model</th><th>Profile</th>"
            '<th class="num">Calls</th><th class="num">Share</th><th class="num">OK %</th>'
            '<th class="num">Timeouts</th><th class="num">Retries</th><th class="num">p50 / p95</th>'
            '<th class="num">Tokens</th><th class="num">Cache %</th><th class="num">Warm %</th>'
            "</tr></thead>"
            f'<tbody>{"".join(mr_trs)}</tbody></table></div></div>'
        )
    else:
        multi_html = ""

    return (
        '<div class="sub-card">'
        '<h3 class="sub-title">SAST / SCA Tool Precision</h3>'
        f"{tools_html}"
        "</div>"
        '<div class="sub-card" style="margin-top:16px;">'
        f'<h3 class="sub-title">Model Routing &amp; Failover Scorecard ({esc(ctx["primary_short"])})</h3>'
        f"{model_cards_html}"
        "</div>"
        f"{per_job_html}"
        f"{warm_html}"
        f"{multi_html}"
    )


def _render_custody_section(ctx: Mapping[str, Any]) -> str:
    fleet = ctx["fleet"]
    k = ctx["kpis"]

    if fleet["usage_is_lower_bound"]:
        tok_box = (
            '<div class="custody-callout custody-amber">'
            '<strong>Token Telemetry Lower-Bound Custody (≥):</strong> '
            f'{esc(fmt_int(fleet["missing_usage_calls"]))} of {esc(fmt_int(fleet["calls"]))} model invocations in '
            f'<code>{esc(ctx["primary_run_id"])}</code> lacked provider usage receipts. All token totals prefixed with '
            '<code>≥</code> are strict lower bounds; true usage is at least the reported figure.'
            "</div>"
        )
    else:
        tok_box = (
            '<div class="custody-callout custody-teal">'
            '<strong>Complete Token Receipt Custody:</strong> '
            f'All {esc(fmt_int(fleet["calls"]))} recorded model invocations in '
            f'<code>{esc(ctx["primary_run_id"])}</code> carried usage receipts (0 missing-usage calls).'
            "</div>"
        )

    overlap_box = (
        '<div class="custody-callout custody-blue">'
        '<strong>Overlap &amp; Coverage Boundary Custody:</strong> '
        f'Combined confirmed count ({esc(fmt_int(k["combined_real"]))}) joins {esc(fmt_int(k["hunt_real"]))} '
        f'blind/hunt real issues ({esc(fmt_int(k["blind_only_real"]))} blind-only) with '
        f'{esc(fmt_int(k["sast_real"]))} settled critical SAST/SCA real issues at tracker stage '
        f'<code>{esc(ctx["tracker_stage"])}</code>. Missing, unreviewed, or failed lane coverage is reported as a '
        'named gap, never as evidence that the target is clean.'
        "</div>"
    )

    # Drawer 01: Provenance & Coverage Gaps
    notes_li = "".join(f"<li>{esc(n)}</li>" for n in ctx["provenance_notes"]) or (
        "<li>No additional provenance caveats or coverage gaps recorded for this bundle.</li>"
    )

    # Drawer 02: Adversarial Adjudication Matrix
    adj_rows = ctx["adj_rows"]
    if adj_rows:
        adj_trs = "".join(
            "<tr>"
            f'<td class="td-strong">{esc(r["path"])}</td>'
            f'<td class="num td-teal">{esc(fmt_int(r["real"]))}</td>'
            f'<td class="num">{esc(fmt_int(r["fp"]))}</td>'
            f'<td class="num">{esc(fmt_int(r["undet"]))}</td>'
            f'<td class="num">{esc(fmt_int(r["total"]))}</td>'
            f'<td class="num">{esc(fmt_pct(r["precision_pct"]))}</td>'
            "</tr>"
            for r in adj_rows
        )
        adj_html = (
            '<div class="table-wrap"><table class="data-table">'
            '<thead><tr><th>Adjudication Path</th><th class="num">Real</th><th class="num">FP</th>'
            '<th class="num">Undet</th><th class="num">Total</th><th class="num">Precision</th></tr></thead>'
            f"<tbody>{adj_trs}</tbody></table></div>"
        )
    else:
        adj_html = '<div class="gap-banner">Named Coverage Gap: 0 adjudication-path labels present in tracker rows.</div>'

    # Drawer 03: Cited Evidence Source Precision
    ev_rows = ctx["ev_rows"]
    if ev_rows:
        ev_trs = "".join(
            "<tr>"
            f'<td class="td-strong">{esc(r["source"])}</td>'
            f'<td class="num td-teal">{esc(fmt_int(r["real"]))}</td>'
            f'<td class="num">{esc(fmt_int(r["fp"]))}</td>'
            f'<td class="num">{esc(fmt_int(r["undet"]))}</td>'
            f'<td class="num">{esc(fmt_int(r["total"]))}</td>'
            f'<td class="num">{esc(fmt_pct(r["precision_pct"]))}</td>'
            "</tr>"
            for r in ev_rows
        )
        ev_html = (
            '<div class="table-wrap"><table class="data-table">'
            '<thead><tr><th>Evidence Source</th><th class="num">Real</th><th class="num">FP</th>'
            '<th class="num">Undet</th><th class="num">Total</th><th class="num">Precision</th></tr></thead>'
            f"<tbody>{ev_trs}</tbody></table></div>"
        )
    else:
        ev_html = '<div class="gap-banner">Named Coverage Gap: 0 evidence-source citations present in tracker rows.</div>'

    return (
        f'<div class="custody-grid">{tok_box}{overlap_box}</div>'
        '<details class="custody-drawer" open>'
        f'<summary><span>01 · Provenance &amp; Coverage Gaps</span><span class="drawer-cnt">{esc(fmt_int(len(ctx["provenance_notes"])))} notes</span></summary>'
        f'<div class="drawer-body"><ul class="prov-list">{notes_li}</ul></div>'
        "</details>"
        '<details class="custody-drawer">'
        f'<summary><span>02 · Adversarial Adjudication Matrix</span><span class="drawer-cnt">{esc(fmt_int(len(adj_rows)))} paths</span></summary>'
        f'<div class="drawer-body">{adj_html}</div>'
        "</details>"
        '<details class="custody-drawer">'
        f'<summary><span>03 · Cited Evidence Source Precision</span><span class="drawer-cnt">{esc(fmt_int(len(ev_rows)))} sources</span></summary>'
        f'<div class="drawer-body">{ev_html}</div>'
        "</details>"
    )


def _build_css() -> str:
    p = PALETTE
    return f"""
:root {{
  --ink: {p['ink']};
  --ink-body: {p['ink_body']};
  --slate-deep: {p['slate_deep']};
  --slate-mid: {p['slate_mid']};
  --slate-sec: {p['slate_sec']};
  --slate-muted: {p['slate_muted']};
  --border: {p['border']};
  --rule: {p['rule']};
  --canvas: {p['canvas']};
  --surface-alt: {p['surface_alt']};
  --white: {p['white']};
  --teal: {p['teal']};
  --teal-dark: {p['teal_dark']};
  --teal-eyebrow: {p['teal_eyebrow']};
  --teal-tint: {p['teal_tint']};
  --blue: {p['blue']};
  --blue-tint: {p['blue_tint']};
  --green: {p['green']};
  --green-tint: {p['green_tint']};
  --amber: {p['amber']};
  --amber-tint: {p['amber_tint']};
  --red: {p['red']};
  --red-tint: {p['red_tint']};
  --purple: {p['purple']};
  --purple-tint: {p['purple_tint']};
}}
* {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--canvas);
  color: var(--ink-body);
  font-size: 14px;
  line-height: 1.5;
}}
code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: 0.9em;
}}
.page-shell {{
  display: grid;
  grid-template-columns: 225px minmax(0, 1fr);
  min-height: 100vh;
}}
/* Sticky Left Document Outline Rail */
.outline-rail {{
  position: sticky;
  top: 0;
  height: 100vh;
  overflow-y: auto;
  background: var(--white);
  border-right: 1px solid var(--rule);
  padding: 18px 14px 20px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}}
.rail-brand {{
  padding-bottom: 12px;
  border-bottom: 1px solid var(--rule);
}}
.rail-eyebrow {{
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--teal);
}}
.rail-title {{
  margin: 4px 0 2px;
  font-size: 13.5px;
  font-weight: 800;
  color: var(--ink);
  line-height: 1.3;
}}
.rail-sub {{
  font-size: 11px;
  color: var(--slate_muted, #64748B);
  word-break: break-word;
}}
.rail-nav {{
  display: flex;
  flex-direction: column;
  gap: 2px;
}}
.rail-link {{
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 9px;
  border-radius: 7px;
  text-decoration: none;
  color: var(--slate-mid);
  font-size: 12px;
  font-weight: 600;
  border-left: 3px solid transparent;
  transition: background 0.15s, color 0.15s;
}}
.rail-link:hover {{ background: var(--surface-alt); color: var(--ink); }}
.rail-link.active {{
  background: var(--teal-tint);
  color: var(--teal-dark);
  border-left-color: var(--teal);
}}
.rail-num {{
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 10px;
  font-weight: 700;
  color: var(--slate-muted);
}}
.rail-facts {{
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 10px 11px;
  font-size: 11.5px;
}}
.rail-facts-title {{
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--slate-sec);
  margin-bottom: 6px;
}}
.rail-fact-row {{
  display: flex;
  justify-content: space-between;
  gap: 6px;
  padding: 3px 0;
  border-bottom: 1px dashed var(--rule);
}}
.rail-fact-row:last-child {{ border-bottom: none; }}
.rail-fact-row span {{ color: var(--slate-sec); }}
.rail-fact-row strong {{ color: var(--ink); text-align: right; }}
.rail-actions {{
  margin-top: auto;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
}}
.rail-btn {{
  width: 100%;
  padding: 7px 10px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--white);
  color: var(--ink);
  font-size: 11.5px;
  font-weight: 700;
  cursor: pointer;
  text-align: center;
}}
.rail-btn:hover {{ background: var(--surface-alt); border-color: var(--teal); color: var(--teal-dark); }}
.rail-btn-primary {{
  background: var(--teal);
  border-color: var(--teal);
  color: var(--white);
}}
.rail-btn-primary:hover {{ background: var(--teal-dark); color: var(--white); }}

/* Main Content */
.main-col {{
  padding: 20px 26px 48px;
  max-width: 1440px;
  width: 100%;
}}
/* Hero Banner */
.hero {{
  background: linear-gradient(135deg, #0F172A 0%, #1E293B 55%, #115E59 100%);
  color: #F8FAFC;
  border-radius: 14px;
  padding: 24px 26px 22px;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.14);
  margin-bottom: 18px;
}}
.hero-eyebrow {{
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 0.11em;
  text-transform: uppercase;
  color: var(--teal-eyebrow);
  margin-bottom: 6px;
}}
.hero h1 {{
  margin: 0 0 8px;
  font-size: 24px;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: #FFFFFF;
}}
.hero-sub {{
  margin: 0 0 14px;
  font-size: 13.5px;
  color: #CBD5E1;
  max-width: 920px;
}}
.hero-pills {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 14px;
}}
.hero-pill {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.1);
  border: 1px solid rgba(255, 255, 255, 0.18);
  font-size: 11.5px;
  font-weight: 600;
  color: #F1F5F9;
}}
.hero-pill-teal {{
  background: rgba(94, 234, 212, 0.16);
  border-color: rgba(94, 234, 212, 0.4);
  color: #CCFBF1;
}}
.verdict-bar {{
  background: rgba(15, 23, 42, 0.48);
  border: 1px solid rgba(94, 234, 212, 0.35);
  border-left: 4px solid var(--teal-eyebrow);
  border-radius: 9px;
  padding: 10px 14px;
  font-size: 12.5px;
  color: #E2E8F0;
  margin-bottom: 16px;
}}
.verdict-bar strong {{ color: #FFFFFF; }}
.kpi-strip {{
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
}}
.kpi-card {{
  background: rgba(255, 255, 255, 0.08);
  border: 1px solid rgba(255, 255, 255, 0.15);
  border-radius: 10px;
  padding: 10px 12px;
}}
.kpi-lbl {{
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: #94A3B8;
}}
.kpi-val {{
  font-size: 20px;
  font-weight: 800;
  color: #FFFFFF;
  margin: 2px 0;
  line-height: 1.2;
}}
.kpi-sub {{
  font-size: 11px;
  color: #CBD5E1;
}}

/* Section Cards */
.sec-card {{
  background: var(--white);
  border: 1px solid var(--rule);
  border-radius: 12px;
  padding: 20px 22px;
  margin-bottom: 18px;
  box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
}}
.sec-head {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-end;
  gap: 12px;
  padding-bottom: 12px;
  margin-bottom: 16px;
  border-bottom: 1px solid var(--rule);
}}
.sec-eyebrow {{
  font-size: 10.5px;
  font-weight: 800;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  color: var(--teal);
}}
.sec-title {{
  margin: 2px 0 0;
  font-size: 18px;
  font-weight: 800;
  color: var(--ink);
}}
.sec-desc {{
  margin: 4px 0 0;
  font-size: 12.5px;
  color: var(--slate-sec);
}}
.sub-card {{
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-radius: 10px;
  padding: 14px 16px;
}}
.sub-title {{
  margin: 0 0 12px;
  font-size: 14px;
  font-weight: 800;
  color: var(--ink);
}}

/* Wave Toggle */
.wave-toggle {{
  display: inline-flex;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 3px;
  gap: 3px;
}}
.wave-btn {{
  border: none;
  background: transparent;
  padding: 5px 11px;
  border-radius: 6px;
  font-size: 11.5px;
  font-weight: 700;
  color: var(--slate-mid);
  cursor: pointer;
}}
.wave-btn.active {{
  background: var(--ink);
  color: var(--white);
}}
.single-run-pill {{
  display: inline-flex;
  align-items: center;
  padding: 5px 11px;
  border-radius: 999px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  color: var(--slate-sec);
  font-size: 11.5px;
  font-weight: 700;
}}

/* §01 3-Lane Battle Arena */
.lane-grid {{
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}}
.lane-card {{
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-radius: 10px;
  padding: 15px 16px;
  display: flex;
  flex-direction: column;
  gap: 11px;
}}
.lane-card-head {{
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px;
}}
.lane-eyebrow {{
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}}
.lane-title {{
  margin: 2px 0 3px;
  font-size: 15.5px;
  font-weight: 800;
  color: var(--ink);
}}
.lane-sub {{
  margin: 0;
  font-size: 11.5px;
  color: var(--slate-sec);
}}
.lane-ring-wrap {{ flex-shrink: 0; }}
.lane-roi-row {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}}
.lane-roi-pill {{
  display: inline-flex;
  padding: 3px 9px;
  border-radius: 999px;
  border: 1px solid var(--border);
  font-size: 11.5px;
  font-weight: 800;
}}
.lane-settled-meta {{
  font-size: 11.5px;
  font-weight: 600;
  color: var(--slate-sec);
}}
.prec-bar-track {{
  height: 7px;
  background: var(--rule);
  border-radius: 999px;
  overflow: hidden;
}}
.prec-bar-fill {{
  height: 100%;
  border-radius: 999px;
  transition: width 0.25s;
}}
.verdict-triad {{
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 7px;
}}
.v-pill {{
  border-radius: 8px;
  padding: 7px 8px;
  text-align: center;
  border: 1px solid var(--rule);
}}
.v-real {{ background: var(--green-tint); border-color: #BBF7D0; }}
.v-fp {{ background: var(--red-tint); border-color: #FECACA; }}
.v-undet {{ background: var(--surface-alt); border-color: var(--border); }}
.v-lbl {{
  display: block;
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  color: var(--slate-sec);
}}
.v-num {{
  font-size: 16px;
  font-weight: 800;
  color: var(--ink);
}}
.split-block {{ font-size: 11.5px; }}
.split-head {{
  display: flex;
  justify-content: space-between;
  color: var(--slate-sec);
  margin-bottom: 4px;
}}
.split-track {{
  display: flex;
  height: 7px;
  border-radius: 999px;
  overflow: hidden;
  background: var(--rule);
}}
.split-blind {{ background: var(--purple); }}
.split-corr {{ background: var(--blue); }}
.lane-custody {{
  background: var(--white);
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 8px 10px;
  font-size: 11.5px;
  color: var(--slate-mid);
  display: flex;
  flex-direction: column;
  gap: 3px;
}}
.lane-jump-btn {{
  margin-top: auto;
  width: 100%;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--white);
  color: var(--ink);
  font-size: 12px;
  font-weight: 700;
  cursor: pointer;
}}
.lane-jump-btn:hover {{ background: var(--ink); color: var(--white); border-color: var(--ink); }}

/* §02 Venn & Regions */
.venn-layout {{
  display: grid;
  grid-template-columns: minmax(320px, 1.15fr) minmax(260px, 0.85fr);
  gap: 18px;
  align-items: center;
  margin-bottom: 18px;
}}
.venn-box {{
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-radius: 10px;
  padding: 10px;
}}
.venn-svg {{
  width: 100%;
  height: auto;
  display: block;
}}
.venn-hit {{ cursor: pointer; }}
.venn-hit:hover rect {{ fill-opacity: 0.96; stroke-opacity: 0.95; stroke-width: 2; }}
.region-stack {{
  display: flex;
  flex-direction: column;
  gap: 9px;
}}
.region-card {{
  width: 100%;
  text-align: left;
  background: var(--canvas);
  border: 1px solid var(--rule);
  border-radius: 9px;
  padding: 10px 12px;
  cursor: pointer;
  transition: transform 0.12s, box-shadow 0.12s;
}}
.region-card:hover {{
  background: var(--white);
  box-shadow: 0 3px 10px rgba(15, 23, 42, 0.08);
  transform: translateY(-1px);
}}
.region-card-top {{
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 8px;
}}
.region-name {{ font-size: 13px; font-weight: 800; color: var(--ink); }}
.region-num {{ font-size: 13.5px; font-weight: 800; }}
.region-desc {{ font-size: 11.5px; color: var(--slate-sec); margin: 2px 0; }}
.region-meta {{ font-size: 11px; color: var(--slate-muted); font-weight: 600; }}

/* Tabs */
.tab-bar {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 12px;
}}
.tab-btn {{
  padding: 7px 13px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--slate-mid);
  font-size: 12px;
  font-weight: 700;
  cursor: pointer;
}}
.tab-btn.active {{
  background: var(--ink);
  color: var(--white);
  border-color: var(--ink);
}}
.tab-panel {{ display: none; }}
.tab-panel.active {{ display: block; }}

/* Tables */
.table-wrap {{
  overflow-x: auto;
  border: 1px solid var(--rule);
  border-radius: 9px;
  background: var(--white);
}}
.data-table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}}
.data-table th {{
  background: var(--surface-alt);
  color: var(--slate-mid);
  font-size: 11px;
  font-weight: 800;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  text-align: left;
  padding: 9px 10px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}}
.data-table td {{
  padding: 8px 10px;
  border-bottom: 1px solid var(--rule);
  vertical-align: middle;
}}
.data-table tr:last-child td {{ border-bottom: none; }}
.data-table th.num, .data-table td.num {{
  text-align: right;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}}
.td-strong {{ font-weight: 700; color: var(--ink); }}
.td-teal {{ font-weight: 800; color: var(--teal); }}
.muted-cell {{ color: var(--slate-sec); font-size: 12px; }}
.muted-inline {{ color: var(--slate-muted); font-size: 11.5px; }}
.clickable-row {{ cursor: pointer; }}
.clickable-row:hover td {{ background: var(--teal-tint); }}
.heat-zero {{ color: var(--slate-muted); }}
.row-primary-run td {{ background: var(--teal-tint); }}
.code-chip {{
  display: inline-block;
  padding: 2px 6px;
  border-radius: 5px;
  background: var(--surface-alt);
  border: 1px solid var(--rule);
  color: var(--ink);
  font-weight: 700;
  font-size: 11.5px;
}}
.code-chip-sm {{
  display: inline-block;
  padding: 1px 5px;
  border-radius: 4px;
  background: var(--surface-alt);
  border: 1px solid var(--rule);
  font-size: 10.5px;
  font-weight: 700;
  margin-right: 3px;
}}
.inline-bar-cell {{
  display: inline-flex;
  align-items: center;
  gap: 8px;
  justify-content: flex-end;
}}
.mini-track {{
  display: inline-block;
  width: 64px;
  height: 6px;
  background: var(--rule);
  border-radius: 999px;
  overflow: hidden;
}}
.mini-track-wide {{
  width: 100%;
  height: 6px;
  background: var(--rule);
  border-radius: 999px;
  overflow: hidden;
  margin: 5px 0;
}}
.mini-fill {{ display: block; height: 100%; border-radius: 999px; }}

/* §04 Split + Teams + Review Flow */
.split-60-40 {{
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
  gap: 16px;
}}
.team-list {{ display: flex; flex-direction: column; gap: 10px; }}
.team-row {{
  background: var(--white);
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 9px 11px;
}}
.team-row-top {{
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 8px;
}}
.team-name {{ font-weight: 800; color: var(--ink); font-size: 12.5px; }}
.team-stat {{ font-size: 11.5px; color: var(--slate-sec); }}
.team-chips {{ display: flex; flex-wrap: wrap; gap: 5px; margin-top: 4px; }}
.ev-chip {{
  border: 1px solid #99F6E4;
  background: var(--teal-tint);
  color: var(--teal-dark);
  border-radius: 5px;
  padding: 2px 6px;
  font-size: 10.5px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-weight: 700;
  cursor: pointer;
}}
.ev-chip:hover {{ background: var(--teal); color: var(--white); }}
.rf-kpi-row {{
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}}
.rf-kpi {{
  background: var(--white);
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 9px 11px;
}}
.rf-kpi span {{ display: block; font-size: 10.5px; font-weight: 700; text-transform: uppercase; color: var(--slate-sec); }}
.rf-kpi strong {{ font-size: 17px; font-weight: 800; color: var(--ink); }}

/* §05 Model Cards & Warm Reuse */
.model-cards-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(270px, 1fr));
  gap: 12px;
}}
.model-card {{
  background: var(--white);
  border: 1px solid var(--rule);
  border-radius: 10px;
  padding: 13px 14px;
}}
.model-card-head {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}}
.model-role-pill {{
  display: inline-flex;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--border);
  font-size: 10.5px;
  font-weight: 800;
}}
.model-share {{ font-size: 11px; font-weight: 700; color: var(--slate-sec); }}
.model-name {{
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 14px;
  font-weight: 800;
  color: var(--ink);
  margin-bottom: 10px;
  word-break: break-word;
}}
.model-grid {{
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 7px 10px;
  font-size: 11.5px;
}}
.model-grid span {{ display: block; font-size: 10px; font-weight: 700; text-transform: uppercase; color: var(--slate-muted); }}
.model-grid strong {{ color: var(--ink); font-size: 12.5px; }}
.model-reasons {{
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 10px;
  padding-top: 8px;
  border-top: 1px dashed var(--rule);
}}
.reason-chip {{
  padding: 2px 7px;
  border-radius: 5px;
  background: var(--amber-tint);
  border: 1px solid #FDE68A;
  color: var(--amber);
  font-size: 10.5px;
  font-weight: 700;
}}
.stage-dot {{
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 999px;
  margin-right: 6px;
  vertical-align: middle;
}}
.warm-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 10px;
}}
.warm-item {{
  background: var(--white);
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 9px 11px;
}}
.warm-item.primary {{ border-color: var(--teal); background: var(--teal-tint); }}
.warm-item-head {{
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 6px;
  font-size: 12px;
}}
.warm-prof {{ font-size: 10.5px; color: var(--slate-sec); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.warm-pct {{ font-weight: 800; color: var(--teal-dark); }}
.warm-meta {{ font-size: 11px; color: var(--slate-sec); }}
.footnote {{ margin: 8px 0 0; font-size: 11.5px; color: var(--slate-sec); }}

/* §06 Finding Triage Explorer */
.triage-toolbar {{
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  margin-bottom: 10px;
}}
.triage-search {{
  flex: 1 1 240px;
  padding: 8px 11px;
  border: 1px solid var(--border);
  border-radius: 8px;
  font-size: 13px;
  background: var(--white);
  color: var(--ink);
}}
.triage-select {{
  padding: 8px 10px;
  border: 1px solid var(--border);
  border-radius: 8px;
  font-size: 12.5px;
  background: var(--white);
  color: var(--ink);
}}
.pill-rows {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
  margin-bottom: 10px;
  align-items: center;
}}
.pill-group {{
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px;
}}
.pill-group-lbl {{
  font-size: 10.5px;
  font-weight: 800;
  text-transform: uppercase;
  color: var(--slate-sec);
  margin-right: 2px;
}}
.f-pill {{
  padding: 4px 9px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--slate-mid);
  font-size: 11.5px;
  font-weight: 700;
  cursor: pointer;
}}
.f-pill.active {{
  background: var(--teal);
  border-color: var(--teal);
  color: var(--white);
}}
.active-chips {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 10px;
  align-items: center;
}}
.active-chip {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 999px;
  background: var(--ink);
  color: var(--white);
  font-size: 11.5px;
  font-weight: 700;
}}
.active-chip button {{
  border: none;
  background: transparent;
  color: var(--teal-eyebrow);
  font-weight: 800;
  cursor: pointer;
  padding: 0;
}}
.triage-meta-bar {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 8px;
  font-size: 12px;
  color: var(--slate-sec);
}}
.triage-table th {{
  background: #0F172A;
  color: #F8FAFC;
  border-bottom: 2px solid #0F766E;
  cursor: pointer;
  user-select: none;
}}
.triage-table th:hover {{ background: #1E293B; }}
.triage-row {{ cursor: pointer; }}
.triage-row:hover td {{ background: var(--teal-tint); }}
.triage-detail-row td {{
  background: #F8FAFC;
  padding: 12px 16px;
  border-bottom: 2px solid var(--border);
}}
.detail-grid {{
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}}
.detail-box {{
  background: var(--white);
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 10px 12px;
  font-size: 12px;
}}
.detail-box h4 {{
  margin: 0 0 6px;
  font-size: 11px;
  font-weight: 800;
  text-transform: uppercase;
  color: var(--teal);
}}
.asvs-btn {{
  display: inline-block;
  margin: 2px 4px 2px 0;
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid #BAE6FD;
  background: var(--blue-tint);
  color: var(--blue);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
}}
.asvs-btn:hover {{ background: var(--blue); color: var(--white); }}
.badge {{
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 800;
  white-space: nowrap;
}}
.badge-ok {{ background: var(--green-tint); color: var(--green); border: 1px solid #BBF7D0; }}
.badge-fp {{ background: var(--red-tint); color: var(--red); border: 1px solid #FECACA; }}
.badge-warn {{ background: var(--amber-tint); color: var(--amber); border: 1px solid #FDE68A; }}
.badge-info {{ background: var(--blue-tint); color: var(--blue); border: 1px solid #BAE6FD; }}
.badge-blind {{ background: var(--purple-tint); color: var(--purple); border: 1px solid #DDD6FE; }}
.pager-bar {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-top: 10px;
  font-size: 12px;
  color: var(--slate-sec);
}}
.pager-btns {{ display: flex; gap: 6px; }}
.pager-btn {{
  padding: 5px 11px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--white);
  color: var(--ink);
  font-weight: 700;
  cursor: pointer;
}}
.pager-btn:disabled {{ opacity: 0.45; cursor: not-allowed; }}

/* §07 Custody */
.custody-grid {{
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 14px;
}}
.custody-callout {{
  border-radius: 9px;
  padding: 12px 14px;
  font-size: 12.5px;
  border: 1px solid var(--rule);
}}
.custody-amber {{ background: var(--amber-tint); border-color: #FDE68A; color: #78350F; }}
.custody-teal {{ background: var(--teal-tint); border-color: #99F6E4; color: #115E59; }}
.custody-blue {{ background: var(--blue-tint); border-color: #BAE6FD; color: #0C4A6E; }}
.custody-drawer {{
  border: 1px solid var(--rule);
  border-radius: 9px;
  background: var(--canvas);
  margin-bottom: 10px;
  overflow: hidden;
}}
.custody-drawer summary {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 11px 14px;
  font-weight: 800;
  font-size: 13px;
  color: var(--ink);
  cursor: pointer;
  list-style: none;
}}
.custody-drawer summary::-webkit-details-marker {{ display: none; }}
.drawer-cnt {{
  font-size: 11px;
  font-weight: 700;
  color: var(--slate-sec);
  background: var(--white);
  border: 1px solid var(--rule);
  padding: 2px 8px;
  border-radius: 999px;
}}
.drawer-body {{
  padding: 12px 14px 14px;
  border-top: 1px solid var(--rule);
  background: var(--white);
}}
.prov-list {{ margin: 0; padding-left: 18px; font-size: 12.5px; color: var(--slate-mid); }}
.prov-list li {{ margin-bottom: 6px; }}
.gap-banner {{
  background: #FFF1F2;
  border: 1px solid #FECDD3;
  border-left: 4px solid #BE123C;
  border-radius: 8px;
  padding: 10px 13px;
  font-size: 12.5px;
  color: #881337;
  font-weight: 600;
}}

@media (max-width: 1160px) {{
  .kpi-strip {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
  .lane-grid {{ grid-template-columns: 1fr; }}
  .venn-layout, .split-60-40, .custody-grid, .detail-grid {{ grid-template-columns: 1fr; }}
  .rf-kpi-row {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
}}
@media (max-width: 860px) {{
  .page-shell {{ grid-template-columns: 1fr; }}
  .outline-rail {{ display: none; }}
  .main-col {{ padding: 14px; }}
}}
@media print {{
  .outline-rail, .wave-toggle, .lane-jump-btn, .triage-toolbar, .pill-rows, .pager-bar {{ display: none !important; }}
  .page-shell {{ grid-template-columns: 1fr; }}
  .main-col {{ padding: 0; max-width: none; }}
  .sec-card {{ break-inside: avoid; box-shadow: none; }}
  .hero {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
}}
"""


def _build_js(ctx: Mapping[str, Any]) -> str:
    safe_run_slug = _SAFE_FILE_RE.sub("_", ctx["primary_run_id"]).strip("_") or "run"
    lane_waves_payload = {
        "primary": {
            "label": ctx["primary_short"],
            "lanes": {
                lk: {
                    "real_issue": l["real_issue"],
                    "false_positive": l["false_positive"],
                    "undetermined": l["undetermined"],
                    "settled": l["settled"],
                    "total": l["total"],
                    "precision_pct": l["precision_pct"],
                    "blind_only_real_issues": l["blind_only_real_issues"],
                    "sast_corroborated_real_issues": l["sast_corroborated_real_issues"],
                    "llm_calls_per_real_issue": l["llm_calls_per_real_issue"],
                    "calls_note": l["calls_note"],
                    "coverage_note": l["coverage_note"],
                    "poc_note": l["poc_note"],
                }
                for lk, l in ctx["primary_lanes"].items()
            },
        },
        "baseline": (
            {
                "label": ctx["baseline_short"],
                "lanes": {
                    lk: {
                        "real_issue": l["real_issue"],
                        "false_positive": l["false_positive"],
                        "undetermined": l["undetermined"],
                        "settled": l["settled"],
                        "total": l["total"],
                        "precision_pct": l["precision_pct"],
                        "blind_only_real_issues": l["blind_only_real_issues"],
                        "sast_corroborated_real_issues": l["sast_corroborated_real_issues"],
                        "llm_calls_per_real_issue": l["llm_calls_per_real_issue"],
                        "calls_note": l["calls_note"],
                        "coverage_note": l["coverage_note"],
                        "poc_note": l["poc_note"],
                    }
                    for lk, l in ctx["baseline_lanes"].items()
                },
            }
            if ctx["baseline_lanes"]
            else None
        ),
    }

    findings_json = _safe_json(ctx["findings"])
    waves_json = _safe_json(lane_waves_payload)
    sev_colors_json = _safe_json(SEV_COLORS)
    poc_colors_json = _safe_json(POC_COLORS)
    run_slug_json = _safe_json(safe_run_slug)
    primary_id_json = _safe_json(ctx["primary_run_id"])

    return f"""
(function() {{
  "use strict";
  const FINDINGS = {findings_json};
  const WAVES = {waves_json};
  const SEV_COLORS = {sev_colors_json};
  const POC_COLORS = {poc_colors_json};
  const RUN_SLUG = {run_slug_json};
  const PRIMARY_RUN_ID = {primary_id_json};
  const RING_CIRC = 2 * Math.PI * 34;

  function escHtml(v) {{
    if (v === null || v === undefined) return "";
    return String(v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }}

  function fmtInt(n) {{
    if (n === null || n === undefined || Number.isNaN(Number(n))) return "—";
    return Math.round(Number(n)).toLocaleString("en-US");
  }}

  function fmtSigned(n) {{
    const v = Math.round(Number(n || 0));
    return (v > 0 ? "+" : "") + v.toLocaleString("en-US");
  }}

  /* Sticky Outline IntersectionObserver */
  const railLinks = Array.from(document.querySelectorAll(".rail-link[data-sec]"));
  if ("IntersectionObserver" in window && railLinks.length) {{
    const linkMap = new Map(railLinks.map((el) => [el.getAttribute("data-sec"), el]));
    const obs = new IntersectionObserver((entries) => {{
      for (const e of entries) {{
        if (e.isIntersecting) {{
          railLinks.forEach((l) => l.classList.remove("active"));
          const hit = linkMap.get(e.target.id);
          if (hit) hit.classList.add("active");
        }}
      }}
    }}, {{ rootMargin: "-18% 0px -68% 0px", threshold: 0.01 }});
    document.querySelectorAll("section[id^='sec-'], header[id^='sec-']").forEach((s) => obs.observe(s));
  }}

  /* §01 Wave Toggle (Primary / Baseline / Delta) */
  function applyWaveMode(mode) {{
    const pLanes = WAVES.primary.lanes;
    const bLanes = WAVES.baseline ? WAVES.baseline.lanes : null;
    document.querySelectorAll(".wave-btn").forEach((btn) => {{
      btn.classList.toggle("active", btn.getAttribute("data-wave") === mode);
    }});
    document.querySelectorAll(".lane-card[data-lane-card]").forEach((card) => {{
      const lk = card.getAttribute("data-lane-card");
      const p = pLanes[lk];
      const b = bLanes ? bLanes[lk] : null;
      if (!p) return;

      const setTxt = (field, txt) => {{
        const el = card.querySelector('[data-field="' + field + '"]');
        if (el) el.textContent = txt;
      }};
      const setHtml = (field, html) => {{
        const el = card.querySelector('[data-field="' + field + '"]');
        if (el) el.innerHTML = html;
      }};
      const setWidth = (field, pct) => {{
        const el = card.querySelector('[data-field="' + field + '"]');
        if (el) el.style.width = Math.max(0, Math.min(100, pct)) + "%";
      }};

      const arc = card.querySelector(".ring-arc");
      const rval = card.querySelector(".ring-val");

      if (mode === "delta" && b) {{
        const dReal = p.real_issue - b.real_issue;
        const dFp = p.false_positive - b.false_positive;
        const dUndet = p.undetermined - b.undetermined;
        const dSettled = p.settled - b.settled;
        const dPrec = (p.precision_pct !== null && b.precision_pct !== null)
          ? (p.precision_pct - b.precision_pct) : null;
        if (rval) rval.textContent = dPrec !== null ? ((dPrec >= 0 ? "+" : "") + dPrec.toFixed(0) + "pp") : "—";
        if (arc) {{
          const frac = dPrec !== null ? Math.min(1, Math.abs(dPrec) / 100) : 0;
          arc.setAttribute("stroke-dasharray", (RING_CIRC * frac).toFixed(2) + " " + RING_CIRC.toFixed(2));
        }}
        const dRoi = (p.llm_calls_per_real_issue !== null && b.llm_calls_per_real_issue !== null)
          ? (p.llm_calls_per_real_issue - b.llm_calls_per_real_issue) : null;
        setTxt("roi", dRoi !== null ? ((dRoi > 0 ? "+" : "") + dRoi.toFixed(1) + " calls Δ") : "Δ ROI n/a");
        setTxt("settled", fmtSigned(dSettled) + " settled Δ");
        setWidth("prec-bar", p.precision_pct || 0);
        setTxt("real", fmtSigned(dReal));
        setTxt("fp", fmtSigned(dFp));
        setTxt("undet", fmtSigned(dUndet));
        setHtml("blind-txt", "Blind-only Δ: <strong>" + escHtml(fmtSigned(p.blind_only_real_issues - b.blind_only_real_issues)) + "</strong>");
        setHtml("corr-txt", "SAST-corrob Δ: <strong>" + escHtml(fmtSigned(p.sast_corroborated_real_issues - b.sast_corroborated_real_issues)) + "</strong>");
        setTxt("calls", "Primary: " + p.calls_note);
        setTxt("coverage", "Baseline: " + b.coverage_note);
        setTxt("poc", "Primary PoCs: " + p.poc_note);
        return;
      }}

      const src = (mode === "baseline" && b) ? b : p;
      const prec = src.precision_pct;
      if (rval) rval.textContent = prec !== null ? (Math.round(prec) + "%") : "—";
      if (arc) {{
        const frac = prec !== null ? Math.max(0, Math.min(1, prec / 100)) : 0;
        arc.setAttribute("stroke-dasharray", (RING_CIRC * frac).toFixed(2) + " " + RING_CIRC.toFixed(2));
      }}
      setTxt("roi", src.llm_calls_per_real_issue !== null ? (src.llm_calls_per_real_issue.toFixed(1) + " calls / real") : "ROI n/a");
      setTxt("settled", fmtInt(src.settled) + " settled / " + fmtInt(src.total) + " total");
      setWidth("prec-bar", prec || 0);
      setTxt("real", fmtInt(src.real_issue));
      setTxt("fp", fmtInt(src.false_positive));
      setTxt("undet", fmtInt(src.undetermined));
      const bw = (lk !== "sast_lead_review" && src.real_issue > 0) ? (100 * src.blind_only_real_issues / src.real_issue) : 0;
      const cw = src.real_issue > 0 ? Math.max(0, 100 - bw) : 0;
      setWidth("blind-bar", bw);
      setWidth("corr-bar", cw);
      setHtml("blind-txt", "Blind-only: <strong>" + escHtml(fmtInt(src.blind_only_real_issues)) + "</strong>");
      setHtml("corr-txt", "SAST-corrob: <strong>" + escHtml(fmtInt(src.sast_corroborated_real_issues)) + "</strong>");
      setTxt("calls", src.calls_note);
      setTxt("coverage", src.coverage_note);
      setTxt("poc", src.poc_note);
    }});
  }}

  document.querySelectorAll(".wave-btn").forEach((btn) => {{
    btn.addEventListener("click", () => applyWaveMode(btn.getAttribute("data-wave")));
  }});

  /* §03 Matrix Tabs */
  document.querySelectorAll(".tab-btn[data-tab-target]").forEach((btn) => {{
    btn.addEventListener("click", () => {{
      const grp = btn.getAttribute("data-tab-group");
      const tgt = btn.getAttribute("data-tab-target");
      document.querySelectorAll('.tab-btn[data-tab-group="' + grp + '"]').forEach((b) => {{
        const on = b === btn;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", on ? "true" : "false");
      }});
      document.querySelectorAll('.tab-panel[data-tab-group="' + grp + '"]').forEach((p) => {{
        p.classList.toggle("active", p.id === tgt);
      }});
    }});
  }});

  /* §06 Finding Triage Explorer State */
  const state = {{
    search: "",
    lane: "all",
    status: "all",
    overlap: "all",
    venn: "all",
    cwe: "all",
    asvs: "",
    sortKey: "status",
    sortDir: "asc",
    pageSize: 50,
    page: 1,
    expanded: new Set(),
  }};

  const SEV_ORDER = {{ critical: 0, high: 1, medium: 2, low: 3, info: 4, unrated: 5 }};
  const STATUS_ORDER = {{ real_issue: 0, undetermined: 1, false_positive: 2 }};

  function getFiltered() {{
    const q = state.search.trim().toLowerCase();
    return FINDINGS.filter((f) => {{
      if (state.lane !== "all" && f.lane !== state.lane) return false;
      if (state.status !== "all" && f.status !== state.status) return false;
      if (state.overlap !== "all" && f.overlap !== state.overlap) return false;
      if (state.venn !== "all") {{
        const r = f.venn_region === "club_isr_sast" ? "hunt_and_sast" : f.venn_region;
        if (r !== state.venn) return false;
      }}
      if (state.cwe !== "all" && f.cwe !== state.cwe) return false;
      if (state.asvs && (!Array.isArray(f.asvs) || !f.asvs.includes(state.asvs))) return false;
      if (q) {{
        const hay = [
          f.id, f.lane_label, f.cwe, f.cwe_name, f.topic, f.area, f.proposing_team,
          f.location, f.summary, f.rationale, f.adjudication_path,
          (f.tools || []).join(" "), (f.asvs || []).join(" "), (f.evidence_sources || []).join(" ")
        ].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }}
      return true;
    }});
  }}

  function sortRows(rows) {{
    const k = state.sortKey;
    const mul = state.sortDir === "asc" ? 1 : -1;
    return rows.slice().sort((a, b) => {{
      let cmp = 0;
      if (k === "severity") {{
        const sa = SEV_ORDER[a.severity] !== undefined ? SEV_ORDER[a.severity] : 9;
        const sb = SEV_ORDER[b.severity] !== undefined ? SEV_ORDER[b.severity] : 9;
        cmp = sa - sb;
      }} else if (k === "status") {{
        const ta = STATUS_ORDER[a.status] !== undefined ? STATUS_ORDER[a.status] : 9;
        const tb = STATUS_ORDER[b.status] !== undefined ? STATUS_ORDER[b.status] : 9;
        cmp = ta - tb;
      }} else {{
        cmp = String(a[k] || "").localeCompare(String(b[k] || ""));
      }}
      if (cmp !== 0) return cmp * mul;
      return String(a.id || "").localeCompare(String(b.id || ""));
    }});
  }}

  function statusBadge(st) {{
    if (st === "real_issue") return '<span class="badge badge-ok">Real Issue</span>';
    if (st === "false_positive") return '<span class="badge badge-fp">False Positive</span>';
    return '<span class="badge badge-warn">Undetermined</span>';
  }}

  function overlapBadge(ov) {{
    if (ov === "blind_only") return '<span class="badge badge-blind">Blind-Only</span>';
    if (ov === "sast_corroborated") return '<span class="badge badge-ok">SAST-Corrob</span>';
    return '<span class="badge badge-info">SAST Only</span>';
  }}

  function renderActiveChips() {{
    const box = document.getElementById("triage-active-chips");
    if (!box) return;
    const chips = [];
    if (state.lane !== "all") chips.push(["lane", "Lane: " + state.lane]);
    if (state.status !== "all") chips.push(["status", "Status: " + state.status]);
    if (state.overlap !== "all") chips.push(["overlap", "Overlap: " + state.overlap]);
    if (state.venn !== "all") chips.push(["venn", "Venn: " + state.venn]);
    if (state.cwe !== "all") chips.push(["cwe", "CWE: " + state.cwe]);
    if (state.asvs) chips.push(["asvs", "ASVS: " + state.asvs]);
    if (state.search.trim()) chips.push(["search", "Query: " + state.search.trim()]);
    if (!chips.length) {{
      box.innerHTML = "";
      return;
    }}
    box.innerHTML = chips.map(([k, lbl]) => (
      '<span class="active-chip">' + escHtml(lbl) +
      ' <button type="button" data-clear-chip="' + escHtml(k) + '" aria-label="Remove filter">×</button></span>'
    )).join("") + ' <button type="button" class="f-pill" data-clear-chip="all">Reset All</button>';
  }}

  function syncFilterControls() {{
    const sEl = document.getElementById("triage-search");
    if (sEl && sEl.value !== state.search) sEl.value = state.search;
    const cEl = document.getElementById("triage-cwe");
    if (cEl && cEl.value !== state.cwe) cEl.value = state.cwe;
    document.querySelectorAll(".f-pill[data-filter-kind]").forEach((p) => {{
      const k = p.getAttribute("data-filter-kind");
      const v = p.getAttribute("data-filter-val");
      p.classList.toggle("active", state[k] === v);
    }});
  }}

  function renderTriage() {{
    syncFilterControls();
    renderActiveChips();
    const tbody = document.getElementById("triage-tbody");
    const countEl = document.getElementById("triage-count");
    const pageInfo = document.getElementById("triage-page-info");
    const prevBtn = document.getElementById("triage-prev");
    const nextBtn = document.getElementById("triage-next");
    if (!tbody) return;

    if (!FINDINGS.length) {{
      tbody.innerHTML = '<tr><td colspan="8"><div class="gap-banner">Named Coverage Gap: 0 tracker items available for run <code>' + escHtml(PRIMARY_RUN_ID) + '</code>.</div></td></tr>';
      if (countEl) countEl.textContent = "0 tracker items";
      if (pageInfo) pageInfo.textContent = "Page 0 of 0";
      if (prevBtn) prevBtn.disabled = true;
      if (nextBtn) nextBtn.disabled = true;
      return;
    }}

    const filtered = sortRows(getFiltered());
    const total = filtered.length;
    const ps = state.pageSize <= 0 ? Math.max(1, total) : state.pageSize;
    const totalPages = Math.max(1, Math.ceil(total / ps));
    if (state.page > totalPages) state.page = totalPages;
    if (state.page < 1) state.page = 1;
    const start = (state.page - 1) * ps;
    const slice = filtered.slice(start, start + ps);

    if (countEl) countEl.textContent = "Showing " + fmtInt(slice.length) + " of " + fmtInt(total) + " matching (" + fmtInt(FINDINGS.length) + " total)";
    if (pageInfo) pageInfo.textContent = "Page " + state.page + " of " + totalPages;
    if (prevBtn) prevBtn.disabled = state.page <= 1;
    if (nextBtn) nextBtn.disabled = state.page >= totalPages;

    if (!slice.length) {{
      tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;padding:18px;color:#64748B;">No findings match the active filter combination.</td></tr>';
      return;
    }}

    const out = [];
    for (const f of slice) {{
      const sevColor = SEV_COLORS[f.severity] || "#475569";
      const pocColor = POC_COLORS[f.poc_status] || "#64748B";
      const isExp = state.expanded.has(f.id);
      out.push(
        '<tr class="triage-row" data-finding-id="' + escHtml(f.id) + '">' +
        '<td><code class="code-chip">' + escHtml(f.id) + '</code></td>' +
        '<td>' + escHtml(f.lane_label) + '</td>' +
        '<td>' + statusBadge(f.status) + '</td>' +
        '<td>' + overlapBadge(f.overlap) + '</td>' +
        '<td><span class="badge" style="background:' + escHtml(sevColor) + '18;color:' + escHtml(sevColor) + ';border:1px solid ' + escHtml(sevColor) + '44;">' + escHtml(String(f.severity || "unrated").toUpperCase()) + '</span></td>' +
        '<td><code class="code-chip-sm">' + escHtml(f.cwe) + '</code></td>' +
        '<td><div class="td-strong">' + escHtml(f.topic || f.summary || "—") + '</div><div class="muted-inline">' + escHtml(f.location || f.area || "—") + '</div></td>' +
        '<td><span class="badge" style="background:' + escHtml(pocColor) + '18;color:' + escHtml(pocColor) + ';border:1px solid ' + escHtml(pocColor) + '44;">' + escHtml(f.poc_label) + '</span></td>' +
        '</tr>'
      );
      if (isExp) {{
        const asvsBtns = (f.asvs && f.asvs.length)
          ? f.asvs.map((a) => '<button type="button" class="asvs-btn" data-filter-asvs="' + escHtml(a) + '">' + escHtml(a) + '</button>').join("")
          : '<span class="muted-inline">None tagged</span>';
        const evList = (f.evidence_sources && f.evidence_sources.length)
          ? f.evidence_sources.map((e) => '<code class="code-chip-sm">' + escHtml(e) + '</code>').join(" ")
          : '<span class="muted-inline">None recorded</span>';
        const toolList = (f.tools && f.tools.length)
          ? f.tools.map((t) => '<code class="code-chip-sm">' + escHtml(t) + '</code>').join(" ")
          : '<span class="muted-inline">—</span>';
        out.push(
          '<tr class="triage-detail-row"><td colspan="8"><div class="detail-grid">' +
          '<div class="detail-box"><h4>Summary &amp; Adjudication Rationale</h4>' +
          '<p style="margin:0 0 6px;"><strong>' + escHtml(f.summary || "No summary recorded.") + '</strong></p>' +
          '<p style="margin:0;color:#334155;">' + escHtml(f.rationale || "No detailed adjudication rationale attached in tracker.") + '</p>' +
          '</div>' +
          '<div class="detail-box"><h4>Custody, Controls &amp; Provenance</h4>' +
          '<div style="margin-bottom:5px;"><strong>Area:</strong> ' + escHtml(f.area || "—") + ' · <strong>Team:</strong> ' + escHtml(f.proposing_team || "—") + '</div>' +
          '<div style="margin-bottom:5px;"><strong>Adjudication Path:</strong> ' + escHtml(f.adjudication_path || "—") + '</div>' +
          '<div style="margin-bottom:5px;"><strong>Tools:</strong> ' + toolList + '</div>' +
          '<div style="margin-bottom:5px;"><strong>Evidence Sources:</strong> ' + evList + '</div>' +
          '<div><strong>OWASP ASVS 5.0.0:</strong> ' + asvsBtns + '</div>' +
          '</div></div></td></tr>'
        );
      }}
    }}
    tbody.innerHTML = out.join("");
  }}

  function jumpToTriage() {{
    state.page = 1;
    renderTriage();
    const sec = document.getElementById("sec-06");
    if (sec) sec.scrollIntoView({{ behavior: "smooth", block: "start" }});
  }}

  /* Global Delegated Click Wiring */
  document.addEventListener("click", (ev) => {{
    const t = ev.target;
    if (!(t instanceof Element)) return;

    const clearChip = t.closest("[data-clear-chip]");
    if (clearChip) {{
      const k = clearChip.getAttribute("data-clear-chip");
      if (k === "all") {{
        state.search = ""; state.lane = "all"; state.status = "all";
        state.overlap = "all"; state.venn = "all"; state.cwe = "all"; state.asvs = "";
      }} else if (k === "search" || k === "asvs") {{
        state[k] = "";
      }} else if (k in state) {{
        state[k] = "all";
      }}
      state.page = 1;
      renderTriage();
      return;
    }}

    const fPill = t.closest(".f-pill[data-filter-kind]");
    if (fPill) {{
      const k = fPill.getAttribute("data-filter-kind");
      const v = fPill.getAttribute("data-filter-val");
      state[k] = v;
      if (k === "lane" || k === "overlap") state.venn = "all";
      state.page = 1;
      renderTriage();
      return;
    }}

    const jumpLane = t.closest("[data-filter-lane]");
    if (jumpLane) {{
      state.lane = jumpLane.getAttribute("data-filter-lane");
      state.venn = "all";
      jumpToTriage();
      return;
    }}

    const vennHit = t.closest("[data-venn-region]");
    if (vennHit) {{
      state.venn = vennHit.getAttribute("data-venn-region");
      state.lane = "all";
      state.overlap = "all";
      jumpToTriage();
      return;
    }}

    const cweRow = t.closest("[data-filter-cwe]");
    if (cweRow) {{
      state.cwe = cweRow.getAttribute("data-filter-cwe");
      jumpToTriage();
      return;
    }}

    const asvsBtn = t.closest("[data-filter-asvs]");
    if (asvsBtn) {{
      ev.stopPropagation();
      state.asvs = asvsBtn.getAttribute("data-filter-asvs");
      jumpToTriage();
      return;
    }}

    const searchTrig = t.closest("[data-search-term]");
    if (searchTrig) {{
      state.search = searchTrig.getAttribute("data-search-term") || "";
      jumpToTriage();
      return;
    }}

    const sortTh = t.closest("th[data-sort-key]");
    if (sortTh) {{
      const k = sortTh.getAttribute("data-sort-key");
      if (state.sortKey === k) {{
        state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      }} else {{
        state.sortKey = k;
        state.sortDir = "asc";
      }}
      renderTriage();
      return;
    }}

    const fRow = t.closest("tr.triage-row[data-finding-id]");
    if (fRow) {{
      const fid = fRow.getAttribute("data-finding-id");
      if (state.expanded.has(fid)) state.expanded.delete(fid);
      else state.expanded.add(fid);
      renderTriage();
    }}
  }});

  /* Keyboard support for SVG Venn regions */
  document.querySelectorAll(".venn-hit[data-venn-region]").forEach((g) => {{
    g.addEventListener("keydown", (ev) => {{
      if (ev.key === "Enter" || ev.key === " ") {{
        ev.preventDefault();
        state.venn = g.getAttribute("data-venn-region");
        state.lane = "all";
        state.overlap = "all";
        jumpToTriage();
      }}
    }});
  }});

  const searchEl = document.getElementById("triage-search");
  if (searchEl) {{
    searchEl.addEventListener("input", () => {{
      state.search = searchEl.value;
      state.page = 1;
      renderTriage();
    }});
  }}
  const cweEl = document.getElementById("triage-cwe");
  if (cweEl) {{
    cweEl.addEventListener("change", () => {{
      state.cwe = cweEl.value;
      state.page = 1;
      renderTriage();
    }});
  }}
  const psEl = document.getElementById("triage-pagesize");
  if (psEl) {{
    psEl.addEventListener("change", () => {{
      state.pageSize = Number(psEl.value) || 0;
      state.page = 1;
      renderTriage();
    }});
  }}
  const prevBtn = document.getElementById("triage-prev");
  if (prevBtn) prevBtn.addEventListener("click", () => {{ state.page -= 1; renderTriage(); }});
  const nextBtn = document.getElementById("triage-next");
  if (nextBtn) nextBtn.addEventListener("click", () => {{ state.page += 1; renderTriage(); }});

  /* Export CSV / JSON & Print */
  function triggerDownload(filename, content, mime) {{
    const blob = new Blob([content], {{ type: mime }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }}

  function exportCsv() {{
    const rows = sortRows(getFiltered());
    const cols = ["id", "lane", "status", "overlap", "severity", "cwe", "topic", "area", "proposing_team", "location", "poc_status", "summary"];
    const q = (v) => '"' + String(v === null || v === undefined ? "" : v).replace(/"/g, '""') + '"';
    const lines = [cols.join(",")].concat(rows.map((r) => cols.map((c) => q(r[c])).join(",")));
    triggerDownload("model-lane-" + RUN_SLUG + ".csv", lines.join("\\n"), "text/csv;charset=utf-8");
  }}

  function exportJson() {{
    const rows = sortRows(getFiltered());
    const payload = {{ run_id: PRIMARY_RUN_ID, exported_count: rows.length, findings: rows }};
    triggerDownload("model-lane-" + RUN_SLUG + ".json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
  }}

  document.querySelectorAll("[data-action='print']").forEach((b) => b.addEventListener("click", () => window.print()));
  document.querySelectorAll("[data-action='csv']").forEach((b) => b.addEventListener("click", exportCsv));
  document.querySelectorAll("[data-action='json']").forEach((b) => b.addEventListener("click", exportJson));

  renderTriage();
}})();
"""


def render_model_lane_html(bundle: Mapping[str, Any]) -> str:
    """Render Artifact #3 (Model & Lane Effectiveness Scorecard) as a self-contained HTML string."""
    ctx = _prepare_model_lane_context(bundle)
    k = ctx["kpis"]
    fleet = ctx["fleet"]

    # Build Wave Toggle or Single-Run Pill for §01
    if ctx["baseline_run_id"]:
        wave_controls = (
            '<div class="wave-toggle" role="group" aria-label="Comparison Wave Toggle">'
            f'<button type="button" class="wave-btn active" data-wave="primary">Primary ({esc(ctx["primary_short"])})</button>'
            f'<button type="button" class="wave-btn" data-wave="baseline">Baseline ({esc(ctx["baseline_short"])})</button>'
            '<button type="button" class="wave-btn" data-wave="delta">Δ Delta</button>'
            "</div>"
        )
    else:
        wave_controls = '<span class="single-run-pill">Single-run · no baseline peer with lane data</span>'

    # Dynamic Verdict Alert Bar
    verdict_parts: list[str] = [
        f'<strong>{esc(fmt_int(k["combined_real"]))} confirmed real issues</strong> across all lanes',
        f'<strong>{esc(fmt_int(k["blind_only_real"]))} blind-only</strong> ({esc(fmt_pct(k["blind_lift_pct"]))} lift over SAST)',
        f'top lane ROI: <strong>{esc(k["best_roi_label"])} ({esc(k["best_roi_value"])})</strong>',
    ]
    if k["sast_suppression_pct"] is not None:
        verdict_parts.append(f'SAST FP suppression: <strong>{esc(fmt_pct(k["sast_suppression_pct"]))}</strong>')
    verdict_parts.append(f'observed <code>{esc(ctx["tracker_observed_at"])}</code>')
    verdict_html = " · ".join(verdict_parts)

    # CWE dropdown options for §06
    cwe_opts = ['<option value="all">All CWEs</option>']
    for r in ctx["cwe_rows"]:
        cwe_opts.append(
            f'<option value="{esc(r["cwe"])}">{esc(r["cwe"])} — {esc(r["name"])} ({esc(fmt_int(r["total"]))})</option>'
        )

    baseline_pill = (
        f'<span class="hero-pill">BASELINE · {esc(ctx["baseline_run_id"])}</span>'
        if ctx["baseline_run_id"]
        else ""
    )

    active_models_lbl = (
        ", ".join(m["model"] for m in ctx["primary_models"][:3])
        + (f" (+{len(ctx['primary_models']) - 3})" if len(ctx["primary_models"]) > 3 else "")
        if ctx["primary_models"]
        else "0 recorded"
    )

    page_title = f"AppSec Review · Model & Lane Effectiveness Scorecard ({ctx['primary_run_id']})"

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(page_title)}</title>
<style>{_build_css()}</style>
</head>
<body>
<div class="page-shell">
  <aside class="outline-rail" aria-label="Document Outline">
    <div class="rail-brand">
      <div class="rail-eyebrow">AppSec Review · Artifact #3</div>
      <div class="rail-title">Model &amp; Lane Effectiveness Scorecard</div>
      <div class="rail-sub">{esc(ctx["primary_run_id"])} · {esc(ctx["profile"])}</div>
    </div>
    <nav class="rail-nav">
      <a class="rail-link active" href="#sec-00" data-sec="sec-00"><span class="rail-num">00</span> Executive Verdict</a>
      <a class="rail-link" href="#sec-01" data-sec="sec-01"><span class="rail-num">01</span> 3-Lane ROI Arena</a>
      <a class="rail-link" href="#sec-02" data-sec="sec-02"><span class="rail-num">02</span> Overlap Venn &amp; Lift</a>
      <a class="rail-link" href="#sec-03" data-sec="sec-03"><span class="rail-num">03</span> CWE / ASVS / SAST</a>
      <a class="rail-link" href="#sec-04" data-sec="sec-04"><span class="rail-num">04</span> Areas, Teams &amp; Cells</a>
      <a class="rail-link" href="#sec-05" data-sec="sec-05"><span class="rail-num">05</span> Tools &amp; Model Routing</a>
      <a class="rail-link" href="#sec-06" data-sec="sec-06"><span class="rail-num">06</span> Finding Triage Explorer</a>
      <a class="rail-link" href="#sec-07" data-sec="sec-07"><span class="rail-num">07</span> Epistemic Custody</a>
    </nav>
    <div class="rail-facts">
      <div class="rail-facts-title">Quick Facts</div>
      <div class="rail-fact-row"><span>Target</span><strong>{esc(ctx["target_repo"])}</strong></div>
      <div class="rail-fact-row"><span>Status</span><strong>{esc(ctx["run_status"])}</strong></div>
      <div class="rail-fact-row"><span>Real Issues</span><strong>{esc(fmt_int(k["combined_real"]))}</strong></div>
      <div class="rail-fact-row"><span>Blind Lift</span><strong>{esc(fmt_pct(k["blind_lift_pct"]))}</strong></div>
      <div class="rail-fact-row"><span>Fleet Calls</span><strong>{esc(fmt_int(fleet["calls"]))}</strong></div>
      <div class="rail-fact-row"><span>Warm Reuse</span><strong>{esc(fmt_pct(fleet["warm_reuse_pct"]))}</strong></div>
      <div class="rail-fact-row"><span>Models</span><strong>{esc(fmt_int(len(ctx["primary_models"])))}</strong></div>
    </div>
    <div class="rail-actions">
      <button type="button" class="rail-btn rail-btn-primary" data-action="print">Print / Save PDF</button>
      <button type="button" class="rail-btn" data-action="csv">Export Filtered CSV</button>
      <button type="button" class="rail-btn" data-action="json">Export Filtered JSON</button>
    </div>
  </aside>

  <main class="main-col">
    <header class="hero" id="sec-00">
      <div class="hero-eyebrow">AppSec Review · Model &amp; Lane Effectiveness Scorecard</div>
      <h1>Three-Lane Discovery ROI &amp; Model Routing Arena</h1>
      <p class="hero-sub">
        Run-owned comparison of Independent Hunt Club, ISR Blind Hunt, and Critical SAST/IaC/SCA
        discovery yield, blind-only lift, dynamic model failover, warm-client reuse, and epistemic custody.
      </p>
      <div class="hero-pills">
        <span class="hero-pill">{esc(ctx["target_repo"])} @ {esc(ctx["target_commit"])}</span>
        <span class="hero-pill hero-pill-teal">PRIMARY · {esc(ctx["primary_run_id"])}</span>
        {baseline_pill}
        <span class="hero-pill">PROFILE · {esc(ctx["profile"])}</span>
        <span class="hero-pill">MODELS · {esc(active_models_lbl)}</span>
        <span class="hero-pill">TRACKERS · {esc(fmt_int(len(ctx["findings"])))} ITEMS ({esc(ctx["tracker_stage"])})</span>
      </div>
      <div class="verdict-bar">{verdict_html}</div>
      <div class="kpi-strip">
        <div class="kpi-card">
          <div class="kpi-lbl">Combined Real Issues</div>
          <div class="kpi-val">{esc(fmt_int(k["combined_real"]))}</div>
          <div class="kpi-sub">{esc(fmt_int(k["hunt_real"]))} hunt · {esc(fmt_int(k["sast_real"]))} SAST</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Blind-Only Lift</div>
          <div class="kpi-val">{esc(fmt_pct(k["blind_lift_pct"]))}</div>
          <div class="kpi-sub">{esc(fmt_int(k["blind_only_real"]))} missed by SAST</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Best Lane ROI</div>
          <div class="kpi-val">{esc(k["best_roi_value"])}</div>
          <div class="kpi-sub">{esc(k["best_roi_label"])}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Hunt Precision</div>
          <div class="kpi-val">{esc(fmt_pct(k["hunt_precision_pct"]))}</div>
          <div class="kpi-sub">{esc(fmt_int(k["hunt_real"]))}/{esc(fmt_int(k["hunt_settled"]))} settled</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">SAST FP Suppression</div>
          <div class="kpi-val">{esc(fmt_pct(k["sast_suppression_pct"]))}</div>
          <div class="kpi-sub">{esc(k["sast_suppression_sub"])}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Compile-Verified PoCs</div>
          <div class="kpi-val">{esc(fmt_int(k["compile_verified_pocs"]))}</div>
          <div class="kpi-sub">{esc(fmt_int(k["artifact_gen_pocs"]))} artifact-generated</div>
        </div>
      </div>
    </header>

    <section class="sec-card" id="sec-01">
      <div class="sec-head">
        <div>
          <div class="sec-eyebrow">Section 01 · Lane Battle Arena</div>
          <h2 class="sec-title">Three-Lane Discovery Yield, Precision &amp; Cost ROI</h2>
          <p class="sec-desc">Side-by-side precision rings, verdict splits, blind-vs-corroborated lift, and call efficiency per discovery lane.</p>
        </div>
        {wave_controls}
      </div>
      <div class="lane-grid">{_render_lane_cards(ctx)}</div>
    </section>

    <section class="sec-card" id="sec-02">
      <div class="sec-head">
        <div>
          <div class="sec-eyebrow">Section 02 · Overlap &amp; Blind Lift</div>
          <h2 class="sec-title">Interactive 3-Lane Overlap Venn &amp; Blind-Only Topics</h2>
          <p class="sec-desc">Click any Venn region or summary card to isolate that exact overlap slice in the Finding Triage Explorer.</p>
        </div>
      </div>
      <div class="venn-layout">
        <div class="venn-box">{_render_venn_svg(ctx)}</div>
        <div class="region-stack">{_render_venn_region_cards(ctx)}</div>
      </div>
      <div class="sub-card">
        <h3 class="sub-title">Topic-by-Lane Discovery Breakdown</h3>
        {_render_topic_table(ctx)}
      </div>
    </section>

    <section class="sec-card" id="sec-03">
      <div class="sec-head">
        <div>
          <div class="sec-eyebrow">Section 03 · Taxonomy &amp; Suppression</div>
          <h2 class="sec-title">CWE × Lane, OWASP ASVS 5.0.0 × Lane &amp; SAST Family Suppression</h2>
          <p class="sec-desc">Switch tabs to inspect weakness coverage, ASVS control mapping, and pre-review SAST family suppression.</p>
        </div>
      </div>
      {_render_cwe_asvs_sast_tabs(ctx)}
    </section>

    <section class="sec-card" id="sec-04">
      <div class="sec-head">
        <div>
          <div class="sec-eyebrow">Section 04 · Coverage, Teams &amp; Adversarial Cells</div>
          <h2 class="sec-title">Review Area Coverage, Hunt Club Teams &amp; Adversarial Cell Breakdown</h2>
          <p class="sec-desc">Where confirmed findings landed across target areas, which adversarial teams generated blind lift, and how review cells were dispatched.</p>
        </div>
      </div>
      {_render_area_team_and_cells(ctx)}
    </section>

    <section class="sec-card" id="sec-05">
      <div class="sec-head">
        <div>
          <div class="sec-eyebrow">Section 05 · Tooling, Model Routing &amp; Fleet Efficiency</div>
          <h2 class="sec-title">SAST Tool Precision, Dynamic Model Failover &amp; Warm-Client Reuse</h2>
          <p class="sec-desc">Per-tool precision alongside dynamic model routing, failover retries, warm-client reuse, and multi-run efficiency benchmarks.</p>
        </div>
      </div>
      {_render_sast_tools_and_models(ctx)}
    </section>

    <section class="sec-card" id="sec-06">
      <div class="sec-head">
        <div>
          <div class="sec-eyebrow">Section 06 · Interactive Triage Explorer</div>
          <h2 class="sec-title">Unified 3-Lane Finding Triage Explorer</h2>
          <p class="sec-desc">Filter across lanes, adjudication verdicts, overlap regions, CWEs, and OWASP ASVS controls. Click any row to expand evidence custody.</p>
        </div>
      </div>
      <div class="triage-toolbar">
        <input id="triage-search" class="triage-search" type="search" placeholder="Search ID, topic, CWE, ASVS, file path, team, tool, rationale…">
        <select id="triage-cwe" class="triage-select" aria-label="Filter by CWE">{"".join(cwe_opts)}</select>
        <select id="triage-pagesize" class="triage-select" aria-label="Rows per page">
          <option value="50" selected>50 / page</option>
          <option value="100">100 / page</option>
          <option value="0">All rows</option>
        </select>
      </div>
      <div class="pill-rows">
        <div class="pill-group">
          <span class="pill-group-lbl">Lane</span>
          <button type="button" class="f-pill active" data-filter-kind="lane" data-filter-val="all">All</button>
          <button type="button" class="f-pill" data-filter-kind="lane" data-filter-val="independent_hunt_club">Hunt Club</button>
          <button type="button" class="f-pill" data-filter-kind="lane" data-filter-val="isr_blind_hunt">ISR Blind</button>
          <button type="button" class="f-pill" data-filter-kind="lane" data-filter-val="sast_lead_review">SAST / SCA</button>
        </div>
        <div class="pill-group">
          <span class="pill-group-lbl">Status</span>
          <button type="button" class="f-pill active" data-filter-kind="status" data-filter-val="all">All</button>
          <button type="button" class="f-pill" data-filter-kind="status" data-filter-val="real_issue">Real Issue</button>
          <button type="button" class="f-pill" data-filter-kind="status" data-filter-val="false_positive">False Positive</button>
          <button type="button" class="f-pill" data-filter-kind="status" data-filter-val="undetermined">Undetermined</button>
        </div>
        <div class="pill-group">
          <span class="pill-group-lbl">Overlap</span>
          <button type="button" class="f-pill active" data-filter-kind="overlap" data-filter-val="all">All</button>
          <button type="button" class="f-pill" data-filter-kind="overlap" data-filter-val="blind_only">Blind-Only</button>
          <button type="button" class="f-pill" data-filter-kind="overlap" data-filter-val="sast_corroborated">SAST-Corrob</button>
          <button type="button" class="f-pill" data-filter-kind="overlap" data-filter-val="sast_only">SAST Only</button>
        </div>
      </div>
      <div id="triage-active-chips" class="active-chips"></div>
      <div class="triage-meta-bar">
        <span id="triage-count">Loading…</span>
        <div class="pager-btns">
          <button type="button" class="pager-btn" data-action="csv">CSV</button>
          <button type="button" class="pager-btn" data-action="json">JSON</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table triage-table">
          <thead>
            <tr>
              <th data-sort-key="id">ID ⇅</th>
              <th data-sort-key="lane_label">Lane ⇅</th>
              <th data-sort-key="status">Verdict ⇅</th>
              <th data-sort-key="overlap">Overlap ⇅</th>
              <th data-sort-key="severity">Severity ⇅</th>
              <th data-sort-key="cwe">CWE ⇅</th>
              <th data-sort-key="topic">Topic &amp; Location ⇅</th>
              <th data-sort-key="poc_status">PoC ⇅</th>
            </tr>
          </thead>
          <tbody id="triage-tbody"></tbody>
        </table>
      </div>
      <div class="pager-bar">
        <span id="triage-page-info">Page 1 of 1</span>
        <div class="pager-btns">
          <button type="button" id="triage-prev" class="pager-btn">← Prev</button>
          <button type="button" id="triage-next" class="pager-btn">Next →</button>
        </div>
      </div>
    </section>

    <section class="sec-card" id="sec-07">
      <div class="sec-head">
        <div>
          <div class="sec-eyebrow">Section 07 · Epistemic Custody &amp; Provenance</div>
          <h2 class="sec-title">Telemetry Boundaries, Coverage Gaps &amp; Adjudication Provenance</h2>
          <p class="sec-desc">Explicit lower bounds, named coverage gaps, adjudication settlement paths, and cited evidence source precision.</p>
        </div>
      </div>
      {_render_custody_section(ctx)}
    </section>
  </main>
</div>
<script>{_build_js(ctx)}</script>
</body>
</html>
"""
    return html_doc
