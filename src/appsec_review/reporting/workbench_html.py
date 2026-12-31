"""Interactive, developer-first single-file HTML report workbench (`final-report.html`).

Pure, deterministic renderer over accepted `final-report.json` and hash-bound `BoundDossier`
records (plus optional gate-bound PoC/remediation metadata). Performs zero network, clock, random,
or filesystem operations. Every untrusted/target/artifact string passes through `esc` / `esc_line`
(`html.escape(..., quote=True)` after control/bidi stripping), and the single static inline
`<script>` is locked by an exact `'sha256-<base64>'` Content-Security-Policy digest.
"""
from __future__ import annotations

import base64
from collections import Counter
from dataclasses import dataclass
import hashlib
import html as _stdlib_html
from pathlib import PurePosixPath
import re
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from appsec_review.jobs.completion_contracts import DOSSIER_SCHEMA
from appsec_review.observability.funnel import (
    COST_BASIS,
    FUNNEL_STAGE_ORDER,
    RATE_CARD_VERSION,
    SCHEMA as EFFECTIVENESS_FUNNEL_SCHEMA,
    STAGE_LABELS,
    compute_report_funnel,
)

from .dimensions import DIMENSIONS, build_radar_tracker, dimension_of_package, owasp_of_cwe_or_domain
from .dossiers import _format_unified_patch_diff
from .executive_candidates import (
    _ACTIVE_CHAIN_STATUSES,
    _FIX_LABELS,
    _FIX_RANK,
    _POC_DRAFT_STATES,
    _POC_VERIFIED_STATES,
    _SEVERITY_RANK,
    _SHIP_BLOCK_RANK,
    _classify_poc,
)
from appsec_review.review import verifier_models
from appsec_review.review.secret_redaction import redact_source_for_people, redact_with_arguments
from .executive_posture import build_attack_chain_cards, build_executive_posture
from .html import _badge, _block, _radar_chart, csp_header_for_script, css as base_css
from .lean_marks import LABEL as LEAN_LABEL, MARK, NONE_LEFT, SECTION as LEAN_SECTION, SET_APART, FindingMark
from .model import Box, Para, RadarAxis, RadarChart, RadarLegendRow, RadarSeries
from .review_scope import rating_fields, rating_label
from .technical_evidence import Citation, PathRow, attack_path, citations, provider_scores, source_location, standards
from .text import clean, esc, esc_line, metric_text
from .tokens import VERDICT_COLOR

WORKBENCH_RENDERER = "appsec-review/executive-report/1"
FAST_TRIAGE_PROFILES = frozenset({"fast-triage", "copilot-fast-triage"})
_CWE_RE = re.compile(r"CWE-[1-9][0-9]*", re.IGNORECASE)
_REDACTED_MARKER_RE = re.compile(r"<redacted:\d+\s*chars?>", re.IGNORECASE)
_ESCAPED_REDACTED_MARKER_RE = re.compile(r"&lt;redacted:\d+\s*chars?&gt;", re.IGNORECASE)
_LOCATOR_SPAN_RE = re.compile(r"^([A-Za-z0-9_./-]+):(\d+)(?:-(\d+))?(?:#.*)?$")
_DIM_BY_KEY = {dim.key: dim for dim in DIMENSIONS}
_VALIDATED_FIX_RAW = frozenset({
    "build_checked",
    "validated_compile_only",
    "static_checked",
    "in_memory_patch_and_syntax_verified",
})
_PROPOSAL_FIX_RAW = _VALIDATED_FIX_RAW | frozenset({
    "proposal_generated",
    "proposal_only",
    "patch_synthesized",
    "proposed",
})

_STRIDE_BY_DOMAIN: Mapping[str, str] = MappingProxyType({
    "authentication_session": "Spoofing / Elevation of Privilege",
    "authorization_access_control": "Elevation of Privilege",
    "injection_interpreters": "Tampering / Elevation of Privilege",
    "memory_safety_native": "Tampering / Denial of Service",
    "parsing_deserialization": "Tampering / Denial of Service",
    "cryptography_secrets": "Information Disclosure",
    "network_api_surface": "Spoofing / Information Disclosure",
    "filesystem_path_resources": "Tampering / Information Disclosure",
    "business_logic_state": "Tampering / Repudiation",
    "supply_chain_dependencies": "Tampering / Elevation of Privilege",
    "ci_cd_build_integrity": "Tampering / Elevation of Privilege",
    "container_deployment_hardening": "Elevation of Privilege / Information Disclosure",
})

WORKBENCH_CSS = """
.wb-truncation-banner{background:#fff8eb;border:1.5px solid #9a4d00;border-left:5px solid #9a4d00;
  padding:.65rem .85rem;margin:.75rem 0}
.wb-truncation-banner .wb-banner-title{font:700 .78rem/1.3 var(--mono);letter-spacing:.04em;
  text-transform:uppercase;color:#7a3b00;margin:0 0 .3rem}
.wb-truncation-banner p{margin:.22rem 0;font-size:.83rem;color:var(--ink)}
.wb-pill-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(9.5rem,1fr));gap:.35rem;margin:.45rem 0 .2rem}
.wb-pill{background:#fff;border:1px solid #dcc3a1;padding:.28rem .45rem}
.wb-pill .pk{font:600 .62rem/1.2 var(--mono);text-transform:uppercase;color:#7a3b00;letter-spacing:.03em}
.wb-pill .pv{font:700 .86rem/1.3 var(--mono);color:var(--ink);margin-top:.08rem}
.wb-funnel-dashboard{background:#fff;border:1px solid var(--rule);border-top:2.5px solid var(--brand);
  padding:.65rem .8rem;margin:.75rem 0}
.wb-dash-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:.4rem;
  border-bottom:1px solid var(--rule);padding-bottom:.3rem;margin-bottom:.5rem}
.wb-dash-head h2{font-size:1.05rem;font-weight:700;margin:0;color:var(--brand)}
.wb-dash-sub{font:.72rem/1.3 var(--mono);color:var(--muted)}
.wb-funnel-bars{margin:.45rem 0 .6rem}
.wb-stage-bar{display:grid;grid-template-columns:13.5rem 1fr 4.8rem 5.4rem;gap:.45rem;align-items:center;
  font-size:.76rem;margin:.18rem 0}
.wb-stage-name{font-family:var(--mono);font-size:.73rem;overflow-wrap:anywhere}
.wb-stage-track{background:var(--panel);border:1px solid var(--rule);height:.58rem;overflow:hidden}
.wb-stage-fill{height:100%;background:var(--brand)}
.wb-stage-fill.wb-na{width:0;background:transparent}
.wb-stage-cnt{font:700 .76rem/1.2 var(--mono);text-align:right}
.wb-stage-ret{font:.72rem/1.2 var(--mono);color:var(--muted);text-align:right}
.wb-toolbar{background:var(--panel);border:1px solid var(--rule);border-left:3px solid var(--brand);
  padding:.65rem .75rem;margin:.65rem 0}
.wb-toolbar-top{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;justify-content:space-between;margin-bottom:.5rem}
.wb-search-input{flex:1 1 18rem;min-width:13rem;padding:.36rem .55rem;border:1px solid var(--rule);
  background:#fff;color:var(--ink);font:.83rem/1.35 var(--sans)}
.wb-search-input:focus{outline:2px solid var(--brand);outline-offset:0}
.wb-toolbar-meta{display:flex;align-items:center;gap:.55rem;flex-wrap:wrap}
.wb-counter{font:700 .78rem/1.3 var(--mono);color:var(--brand)}
.wb-reset-btn{padding:.3rem .6rem;border:1px solid var(--brand);background:#fff;color:var(--brand);
  font:600 .72rem/1.2 var(--mono);cursor:pointer;text-transform:uppercase;letter-spacing:.03em}
.wb-reset-btn:hover{background:var(--brand);color:#fff}
.wb-filter-rows{display:grid;gap:.38rem}
.wb-filter-row{display:flex;flex-wrap:wrap;align-items:center;gap:.28rem .35rem}
.wb-filter-label{font:600 .66rem/1.2 var(--mono);text-transform:uppercase;letter-spacing:.04em;
  color:var(--muted);min-width:6.8rem}
.wb-chip-btn{padding:.18rem .46rem;border:1px solid var(--rule);background:#fff;color:var(--ink);
  font:600 .68rem/1.25 var(--mono);cursor:pointer}
.wb-chip-btn.active,.wb-chip-btn[aria-pressed="true"]{background:var(--brand);border-color:var(--brand);color:#fff}
.wb-select{padding:.22rem .42rem;border:1px solid var(--rule);background:#fff;color:var(--ink);
  font:.75rem/1.3 var(--mono);max-width:20rem}
.wb-empty{padding:.75rem;border:1px dashed var(--rule);background:var(--panel);color:var(--muted);
  font:.82rem/1.4 var(--mono);text-align:center;margin:.6rem 0}
.finding-card{background:#fff;border:1px solid var(--rule);border-left:4px solid var(--brand);
  padding:.7rem .85rem;margin:.75rem 0}
.finding-card[data-severity="critical"]{border-left-color:#9e1c23}
.finding-card[data-severity="high"]{border-left-color:#b5381a}
.finding-card[data-severity="medium"]{border-left-color:#8a5a00}
.finding-card[data-severity="low"]{border-left-color:#2b5b84}
.finding-card[data-state="supported"]{border-style:solid;background:#fcfcfd}
.fc-header{border-bottom:1px solid var(--rule);padding-bottom:.45rem;margin-bottom:.5rem}
.fc-title-row{display:flex;flex-wrap:wrap;align-items:baseline;gap:.35rem .55rem}
.fc-id{font:700 .82rem/1.2 var(--mono);color:var(--brand);background:var(--panel);
  border:1px solid var(--rule);padding:.08rem .36rem}
.fc-title{font-size:.98rem;font-weight:700;margin:0;color:var(--ink)}
.fc-badges{display:flex;flex-wrap:wrap;gap:.28rem .36rem;margin-top:.35rem;align-items:center}
.fc-pill{display:inline-block;padding:.07rem .38rem;border:1px solid var(--rule);background:var(--panel);
  font:600 .64rem/1.25 var(--mono);color:var(--ink)}
.fc-pill.sev-critical,.fc-pill.sev-high{border-color:#9e1c23;color:#9e1c23;background:#fff5f5}
.fc-pill.sev-medium{border-color:#8a5a00;color:#7a4f00;background:#fffaf0}
.fc-pill.sev-low{border-color:#2b5b84;color:#2b5b84;background:#f4f8fc}
.fc-pill.ok{border-color:#1b6e32;color:#1b6e32;background:#f3fbf5}
.fc-pill.warn{border-color:#8a5a00;color:#7a4f00;background:#fffaf0}
.fc-section{margin:.55rem 0;padding-top:.4rem;border-top:1px dotted var(--rule)}
.fc-section:first-of-type{border-top:none;padding-top:.1rem}
.fc-section h4{font:700 .72rem/1.3 var(--mono);text-transform:uppercase;letter-spacing:.05em;
  color:var(--brand);margin:0 0 .25rem}
.wb-cmd{border-left:3px solid var(--brand)}
.wb-diff{border-left:3px solid #1b6e32}
.wb-excerpt{border-left:3px solid #8a5a00}
details.provenance-details{margin-top:.55rem;padding-top:.38rem;border-top:1px solid var(--rule)}
details.provenance-details>summary{cursor:pointer;font:600 .72rem/1.35 var(--mono);color:var(--muted);
  text-transform:uppercase;letter-spacing:.04em}
details.provenance-details>summary:hover{color:var(--brand)}
.wb-prov-body{margin-top:.4rem;padding:.45rem .55rem;background:var(--panel);border:1px solid var(--rule)}
.wb-nav-links{display:flex;flex-wrap:wrap;gap:.32rem .48rem;margin-top:.55rem;padding-top:.45rem;border-top:1px solid var(--rule)}
.wb-nav-link{display:inline-block;padding:.14rem .45rem;border:1px solid var(--rule);background:#fff;
  font:600 .68rem/1.3 var(--mono);text-decoration:none;color:var(--brand)}
.wb-nav-link:hover{background:var(--brand);color:#fff;border-color:var(--brand)}
@media (max-width:42rem){
  .wb-stage-bar{grid-template-columns:1fr}
  .wb-stage-cnt,.wb-stage-ret{text-align:left}
}
@media print{
  .wb-toolbar{display:none}
  .finding-card[hidden]{display:block!important}
  .finding-card{break-inside:avoid}
}
"""

WORKBENCH_SCRIPT = (
    "(function(){"
    "window.addEventListener('beforeprint',function(){"
    "document.querySelectorAll('details').forEach(function(d){d.setAttribute('open','');});"
    "});"
    "var searchEl=document.getElementById('wb-search');"
    "var cweEl=document.getElementById('wb-cwe');"
    "var fileEl=document.getElementById('wb-file');"
    "var resetEl=document.getElementById('wb-reset');"
    "var counterEl=document.getElementById('wb-counter');"
    "var emptyEl=document.getElementById('wb-empty-filter');"
    "var cards=Array.prototype.slice.call(document.querySelectorAll('.finding-card'));"
    "var chipBtns=Array.prototype.slice.call(document.querySelectorAll('.wb-chip-btn[data-filter-group]'));"
    "var st={q:'',severity:'all',state:'all',cwe:'all',file:'all',fixPoc:'all'};"
    "function hasToken(raw,val,sep){"
    "if(val==='all'){return true;}"
    "if(!raw){return false;}"
    "var parts=raw.split(sep);"
    "for(var i=0;i<parts.length;i++){if(parts[i]===val){return true;}}"
    "return false;"
    "}"
    "function apply(){"
    "var shown=0;"
    "for(var i=0;i<cards.length;i++){"
    "var c=cards[i];"
    "var ok=(st.severity==='all'||c.getAttribute('data-severity')===st.severity)"
    "&&(st.state==='all'||c.getAttribute('data-state')===st.state)"
    "&&hasToken(c.getAttribute('data-cwe')||'',st.cwe,' ')"
    "&&(st.file==='all'||c.getAttribute('data-file')===st.file||c.getAttribute('data-component')===st.file||hasToken(c.getAttribute('data-file-tokens')||'',st.file,'|'))"
    "&&hasToken(c.getAttribute('data-fix-poc')||'',st.fixPoc,' ');"
    "if(ok&&st.q){"
    "var hay=(c.getAttribute('data-search')||'')+' '+((c.textContent||'').toLowerCase());"
    "ok=hay.indexOf(st.q)!==-1;"
    "}"
    "c.hidden=!ok;"
    "if(ok){shown++;}"
    "}"
    "if(counterEl){counterEl.textContent='Showing '+shown+' of '+cards.length+' findings';}"
    "if(emptyEl){emptyEl.hidden=!(cards.length>0&&shown===0);}"
    "}"
    "function syncChips(group,val){"
    "for(var i=0;i<chipBtns.length;i++){"
    "var b=chipBtns[i];"
    "if(b.getAttribute('data-filter-group')===group){"
    "var on=b.getAttribute('data-filter-value')===val;"
    "b.setAttribute('aria-pressed',on?'true':'false');"
    "if(on){b.classList.add('active');}else{b.classList.remove('active');}"
    "}"
    "}"
    "}"
    "for(var i=0;i<chipBtns.length;i++){"
    "chipBtns[i].addEventListener('click',function(ev){"
    "var btn=ev.currentTarget;"
    "var g=btn.getAttribute('data-filter-group');"
    "var v=btn.getAttribute('data-filter-value')||'all';"
    "if(g){st[g]=v;syncChips(g,v);apply();}"
    "});"
    "}"
    "if(searchEl){searchEl.addEventListener('input',function(){st.q=(searchEl.value||'').trim().toLowerCase();apply();});}"
    "if(cweEl){cweEl.addEventListener('change',function(){st.cwe=cweEl.value||'all';apply();});}"
    "if(fileEl){fileEl.addEventListener('change',function(){st.file=fileEl.value||'all';apply();});}"
    "if(resetEl){resetEl.addEventListener('click',function(){"
    "st={q:'',severity:'all',state:'all',cwe:'all',file:'all',fixPoc:'all'};"
    "if(searchEl){searchEl.value='';}"
    "if(cweEl){cweEl.value='all';}"
    "if(fileEl){fileEl.value='all';}"
    "syncChips('severity','all');syncChips('state','all');syncChips('fixPoc','all');"
    "apply();"
    "});}"
    "apply();"
    "})();"
)

WORKBENCH_SCRIPT_SHA256_B64 = base64.b64encode(
    hashlib.sha256(WORKBENCH_SCRIPT.encode("utf-8")).digest()
).decode("ascii")
WORKBENCH_CSP = csp_header_for_script(WORKBENCH_SCRIPT)


@dataclass(frozen=True, slots=True)
class _CardModel:
    rank_id: str
    title: str
    severity: str
    state: str
    ship_block_status: str
    lane: str
    cwes: tuple[str, ...]
    primary_file: str
    primary_line_label: str
    component: str
    domain_id: str
    domain_label: str
    owasp_category: str
    stride_category: str
    reachability: str
    poc_raw_status: str
    poc_label: str
    poc_verified: bool
    poc_reproduced: bool
    one_line_command: str
    repro_file_name: str
    repro_preview: str
    sandbox_status: str
    sandbox_neg_ctrl: bool | None
    poc_interp: str
    fix_raw_status: str
    fix_label: str
    patch_stops_repro: bool | None
    repro_validation_status: str
    proposed_diff: str
    violated_invariant: str
    corrected_invariant: str
    fix_interp: str
    fix_details: tuple[tuple[str, tuple[str, ...]], ...]
    fix_checks: tuple[tuple[str, str, str], ...]
    fix_poc_tokens: tuple[str, ...]
    statement: str
    security_predicate: str
    preconditions: tuple[str, ...]
    missing_factors: tuple[str, ...]
    severity_bounds: str
    verification_text: str
    sources: tuple[Mapping[str, Any], ...]
    unreferenced_source_locs: tuple[str, ...]
    path_rows: tuple[PathRow, ...]
    refs: tuple[Citation, ...]
    limits: tuple[str, ...]
    chain_summaries: tuple[str, ...]
    trust_boundary: str
    finding_package_id: str
    claim_id: str
    adjudication_id: str
    finding_sha256: str
    dossier_id: str
    dossier_standards: tuple[tuple[str, str], ...]
    provider_score_lines: tuple[str, ...]
    decision_basis_lines: tuple[str, ...]
    severity_floor: str = ""
    rating_not_final: str = ""
    rating_rows: tuple[tuple[str, str], ...] = ()
    is_slim_reproducer: bool = False
    dossier_html_href: str = ""
    state_words: str = "supported (unconfirmed)"
    lean_mark: FindingMark | None = None
    set_apart: bool = False


def _words(value: Any) -> str:
    return clean(value).replace("_", " ")


def _yes(value: Any) -> str:
    return {True: "yes", False: "no"}.get(value, "unknown")


def _norm_sev(value: Any) -> str:
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _SEVERITY_RANK:
            return low
    return "unrated"


def _fmt_int(value: Any) -> str:
    if value is None or isinstance(value, bool) or not isinstance(value, int):
        return "N/A"
    return str(value)


def _fmt_pct(value: Any) -> str:
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return "N/A"
    return f"{float(value) * 100.0:.1f}%"


def _fmt_usd(value: Any) -> str:
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return "N/A"
    return f"${float(value):.4f}"


def _wb_clean(value: Any, *, keep_newlines: bool = False, code: bool = False) -> str:
    return _REDACTED_MARKER_RE.sub("[REDACTED]", clean(value, keep_newlines=keep_newlines, code=code))


def _scrub_html_redactions(html_fragment: str) -> str:
    return _ESCAPED_REDACTED_MARKER_RE.sub(
        "[REDACTED]",
        _REDACTED_MARKER_RE.sub("[REDACTED]", html_fragment),
    )


def _redact_code(text: str) -> str:
    return _REDACTED_MARKER_RE.sub("[REDACTED]", redact_with_arguments(
        text.replace("\r\n", "\n").replace("\r", "\n"),
        lambda whole: "\n".join(redact_source_for_people(line) for line in whole.split("\n")),
    ))


def _redact_exact_patch(patch: Mapping[str, Any]) -> dict[str, Any]:
    files_out: list[dict[str, Any]] = []
    for f_entry in patch.get("files") or ():
        if not isinstance(f_entry, Mapping):
            continue
        edits_out: list[dict[str, Any]] = []
        for ed in f_entry.get("edits") or ():
            if not isinstance(ed, Mapping):
                continue
            old_txt = str(ed.get("old") or "")
            new_txt = str(ed.get("new") or "")
            edits_out.append({**dict(ed), "old": _redact_code(old_txt), "new": _redact_code(new_txt)})
        files_out.append({**dict(f_entry), "edits": edits_out})
    return {**dict(patch), "files": files_out}


def _esc_code(value: Any) -> str:
    """HTML-escape code/diff text while preserving indentation spaces."""
    return _stdlib_html.escape(_wb_clean(value, keep_newlines=True, code=True), quote=True)


def _esc_csp_attr(value: str) -> str:
    """Escape double-quoted CSP meta content while keeping single-quoted CSP keywords literal."""
    return _stdlib_html.escape(clean(value), quote=False).replace('"', "&quot;")


def _resolve_workbench_funnel(report: Mapping[str, Any]) -> dict[str, Any]:
    cfg_prof = (
        (report.get("provenance") or {}).get("configuration_profile")
        if isinstance(report.get("provenance"), Mapping)
        else None
    )
    prof_name = (
        cfg_prof.get("name")
        if isinstance(cfg_prof, Mapping) and isinstance(cfg_prof.get("name"), str)
        else None
    )
    raw = report.get("effectiveness_funnel")
    if (
        isinstance(raw, Mapping)
        and raw.get("schema") == EFFECTIVENESS_FUNNEL_SCHEMA
        and isinstance(raw.get("stages"), Mapping)
        and isinstance(raw.get("stage_rows"), Sequence)
        and len(raw["stage_rows"]) == len(FUNNEL_STAGE_ORDER)
        and isinstance(raw.get("truncation_and_exclusions"), Mapping)
    ):
        out = dict(raw)
        trunc = dict(raw["truncation_and_exclusions"])
        if prof_name and not trunc.get("profile"):
            trunc["profile"] = prof_name
        if (trunc.get("profile") or prof_name) in FAST_TRIAGE_PROFILES:
            if trunc.get("club_enabled") is None:
                trunc["club_enabled"] = False
            if trunc.get("judge_mode") is None:
                trunc["judge_mode"] = "conflict"
            trunc["has_truncations_or_skips"] = True
        if out.get("build_mode") not in {"enabled", "disabled"}:
            out["build_mode"] = (
                "disabled"
                if isinstance(prof_name, str) and prof_name.endswith("-no-build")
                else "enabled"
            )
        out["context_condition"] = (
            "source_only" if out["build_mode"] == "disabled" else "build_context"
        )
        out["truncation_and_exclusions"] = trunc
        return out

    hints: dict[str, Any] | None = dict(raw) if isinstance(raw, Mapping) else None
    if prof_name in FAST_TRIAGE_PROFILES:
        hints = dict(hints or {})
        htrunc = dict(hints.get("truncation_and_exclusions") or {})
        htrunc.setdefault("profile", prof_name)
        if htrunc.get("club_enabled") is None:
            htrunc["club_enabled"] = False
        if htrunc.get("judge_mode") is None:
            htrunc["judge_mode"] = "conflict"
        hints["truncation_and_exclusions"] = htrunc
    return compute_report_funnel(report, run_funnel=hints)


def _extract_cwes(
    item: Mapping[str, Any],
    dossier: Mapping[str, Any],
    poc_dossier: Mapping[str, Any],
) -> tuple[str, ...]:
    found: list[str] = []

    def _collect(raw: Any) -> None:
        if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
            tok = f"CWE-{raw}"
            if tok not in found:
                found.append(tok)
        elif isinstance(raw, str):
            for match in _CWE_RE.findall(raw):
                tok = match.upper()
                if tok not in found:
                    found.append(tok)
        elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
            for sub in raw:
                _collect(sub)

    for src in (dossier, poc_dossier, item):
        _collect(src.get("weakness_cwe"))
        _collect(src.get("cwe"))
        _collect(src.get("cwe_id"))
        _collect(src.get("cwes"))
    _collect(item.get("title"))
    _collect(dossier.get("title"))
    return tuple(found)


def _derive_component(file_path: str, item: Mapping[str, Any], dossier: Mapping[str, Any], domain_id: str) -> str:
    for candidate in (item.get("component"), dossier.get("component")):
        cleaned = clean(candidate)
        if cleaned:
            return cleaned
    if file_path and file_path != "unmapped":
        norm = file_path.strip().lstrip("./")
        parts = [p for p in PurePosixPath(norm).parts if p and p != "."]
        if len(parts) >= 2:
            return "/".join(parts[:2]) if parts[0] in {"src", "app", "lib", "pkg", "packages", "services"} and len(parts) >= 3 else parts[0]
        if parts:
            return parts[0]
    return domain_id if domain_id and domain_id != "unclassified" else "unmapped"


def _parse_relation_locator(raw_loc: Any) -> tuple[str, str, bool] | None:
    if not isinstance(raw_loc, str) or not raw_loc.strip():
        return None
    cleaned = _REDACTED_MARKER_RE.sub("", raw_loc).strip().lstrip(":")
    if not cleaned:
        return None
    if ":asr:" in cleaned:
        prefix = cleaned.split(":asr:", 1)[0].strip().lstrip("./")
        if prefix and not prefix.startswith("["):
            return prefix, prefix, False
        return None
    head = cleaned.split("#", 1)[0].split("@", 1)[0].strip().lstrip("./")
    m = _LOCATOR_SPAN_RE.match(head)
    if m:
        p = m.group(1)
        s_ln = int(m.group(2))
        e_ln = int(m.group(3)) if m.group(3) else s_ln
        if s_ln > 0:
            span = f"{p}:{s_ln}" if e_ln <= s_ln else f"{p}:{s_ln}-{e_ln}"
            return p, span, True
        return p, p, True
    if "/" in head or "." in head:
        return head, head, True
    return None


def _extract_primary_location(
    item: Mapping[str, Any],
    sources: Sequence[Mapping[str, Any]],
    path_rows: Sequence[PathRow],
    *,
    evidence: Sequence[Mapping[str, Any]] = (),
    patch_obj: Mapping[str, Any] | None = None,
    claim_meta: Mapping[str, Any] | None = None,
) -> tuple[str, str]:
    for src in sources:
        p = _wb_clean(src.get("path"))
        if p:
            s_ln, e_ln = src.get("start_line"), src.get("end_line")
            if type(s_ln) is int and type(e_ln) is int and 0 < s_ln <= e_ln:
                span = f"{p}:{s_ln}" if s_ln == e_ln else f"{p}:{s_ln}-{e_ln}"
                return p, span
            return p, p
    for cand_prim in (item.get("primary_location"), (claim_meta or {}).get("primary_location")):
        if isinstance(cand_prim, Mapping) and _wb_clean(cand_prim.get("path")):
            p = _wb_clean(cand_prim["path"])
            s_ln, e_ln = cand_prim.get("start_line"), cand_prim.get("end_line")
            if type(s_ln) is int and s_ln > 0:
                span = f"{p}:{s_ln}" if not (type(e_ln) is int and e_ln > s_ln) else f"{p}:{s_ln}-{e_ln}"
                return p, span
            return p, p
    file_Fallback: tuple[str, str] | None = None
    art_fallback: tuple[str, str] | None = None
    for ev_seq in (evidence, (claim_meta or {}).get("relations") or ()):
        for ev in ev_seq:
            if not isinstance(ev, Mapping):
                continue
            parsed = _parse_relation_locator(ev.get("locator"))
            if parsed is None:
                continue
            p_val, span_val, is_source_file = parsed
            if is_source_file:
                if ":" in span_val:
                    return p_val, span_val
                if file_Fallback is None:
                    file_Fallback = (p_val, span_val)
            elif art_fallback is None:
                art_fallback = (p_val, span_val)
    if file_Fallback is not None:
        return file_Fallback
    if isinstance(patch_obj, Mapping):
        for pfile in patch_obj.get("files") or ():
            if isinstance(pfile, Mapping) and _wb_clean(pfile.get("path")):
                pp = _wb_clean(pfile["path"]).lstrip("/")
                return pp, pp
    if art_fallback is not None:
        return art_fallback
    loc_str = _wb_clean(item.get("location"))
    if loc_str:
        file_part = loc_str.split(":", 1)[0].strip() or "unmapped"
        return file_part, loc_str
    for prow in path_rows:
        m = re.search(r"([A-Za-z0-9_./-]+\.[A-Za-z0-9_+]+):(\d+(?:-\d+)?)", prow.assessment)
        if m:
            return m.group(1), f"{m.group(1)}:{m.group(2)}"
    return "unmapped", "location not recorded"


def _build_card_models(
    report: Mapping[str, Any],
    dossiers: Sequence[Any],
    *,
    ordered_confirmed: Sequence[tuple[Mapping[str, Any], str, str]],
    verification_fn: Any,
    classify_fix_fn: Any,
    poc_interp_fn: Any,
    fix_interp_fn: Any,
    poc_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    remediation_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    claim_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    dossier_links: Mapping[str, str] | None = None,
) -> list[_CardModel]:
    confirmed_by_claim = {
        row.finding["claim_id"]: row
        for row in dossiers
        if row.kind == "confirmed_finding" and isinstance(row.finding, Mapping) and "claim_id" in row.finding
    }
    poc_by_claim = {
        row.finding["claim_id"]: row
        for row in dossiers
        if row.kind == "poc" and isinstance(row.finding, Mapping) and "claim_id" in row.finding
    }

    poc_out_by_key: dict[str, Mapping[str, Any]] = {}
    for sec_key in ("poc_outcomes", "poc"):
        sec = report.get(sec_key)
        if isinstance(sec, Mapping):
            for row in sec.get("items") or ():
                if isinstance(row, Mapping):
                    binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
                    for k in (
                        row.get("finding_package_id"),
                        row.get("claim_id"),
                        binding.get("finding_package_id"),
                        binding.get("claim_id"),
                    ):
                        if isinstance(k, str) and k and k not in poc_out_by_key:
                            poc_out_by_key[k] = row

    plan_by_key: dict[str, Mapping[str, Any]] = {}
    for row in ((report.get("remediation_planning") or {}).get("items") or ()):
        if isinstance(row, Mapping):
            binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
            for k in (
                binding.get("finding_package_id"),
                binding.get("claim_id"),
                row.get("finding_package_id"),
                row.get("claim_id"),
            ):
                if isinstance(k, str) and k and k not in plan_by_key:
                    plan_by_key[k] = row

    val_by_key: dict[str, Mapping[str, Any]] = {}
    for sec_key in ("remediation_validation", "remediation"):
        sec = report.get(sec_key)
        if isinstance(sec, Mapping):
            for row in sec.get("items") or ():
                if isinstance(row, Mapping):
                    binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
                    for k in (
                        binding.get("finding_package_id"),
                        binding.get("claim_id"),
                        row.get("finding_package_id"),
                        row.get("claim_id"),
                    ):
                        if isinstance(k, str) and k and k not in val_by_key:
                            val_by_key[k] = row

    roadmap_by_key: dict[str, Mapping[str, Any]] = {}
    for row in (report.get("remediation_roadmap") or ()):
        if isinstance(row, Mapping):
            for k in (row.get("finding_package_id"), row.get("claim_id")):
                if isinstance(k, str) and k:
                    roadmap_by_key[k] = row

    chain_cards = report.get("attack_chain_cards")
    if chain_cards is None:
        chain_cards = build_attack_chain_cards(report)
    chains_by_claim: dict[str, list[Mapping[str, Any]]] = {}
    for card in chain_cards:
        if isinstance(card, Mapping):
            for step in card.get("steps") or ():
                if isinstance(step, Mapping) and isinstance(step.get("claim_id"), str):
                    chains_by_claim.setdefault(step["claim_id"], []).append(card)
    raw_chains = (report.get("attack_chains") or {}).get("items") or ()
    for ch in raw_chains:
        if isinstance(ch, Mapping) and str(ch.get("status") or "") in _ACTIVE_CHAIN_STATUSES:
            for cid in ch.get("component_claim_ids") or ():
                if isinstance(cid, str) and cid not in chains_by_claim:
                    chains_by_claim.setdefault(cid, []).append({
                        "chain_id": ch.get("chain_id"),
                        "status": ch.get("status"),
                        "composed_severity": "unrated",
                        "trust_boundary_crossed": "[unverified link]",
                    })

    poc_meta_map = poc_metadata or {}
    rem_meta_map = remediation_metadata or {}
    claim_meta_map = claim_metadata or {}
    dossier_link_map = dossier_links or {}

    def _lookup_meta(meta: Mapping[str, Mapping[str, Any]], f_id: str, c_id: str) -> Mapping[str, Any]:
        if f_id and isinstance(meta.get(f_id), Mapping):
            return meta[f_id]
        if c_id and isinstance(meta.get(c_id), Mapping):
            return meta[c_id]
        return {}

    def _one_card(rank_id: str, item: Mapping[str, Any], *, default_state: str, poc_lbl_hint: str | None, fix_lbl_hint: str | None) -> _CardModel:
        f_id = clean(item.get("finding_package_id"))
        c_id = clean(item.get("claim_id"))
        state = clean(item.get("state") or default_state).lower() or default_state
        bound = confirmed_by_claim.get(c_id)
        poc_bound = poc_by_claim.get(c_id)
        dossier: Mapping[str, Any] = bound.document if bound and isinstance(bound.document, Mapping) else {}
        poc_ddoc: Mapping[str, Any] = poc_bound.document if poc_bound and isinstance(poc_bound.document, Mapping) else {}
        roadmap = roadmap_by_key.get(f_id) or roadmap_by_key.get(c_id) or {}

        sb = item.get("ship_block") if isinstance(item.get("ship_block"), Mapping) else {}
        score_sev = None
        for sc in item.get("scores") or ():
            if isinstance(sc, Mapping) and isinstance(sc.get("technical_severity"), Mapping):
                score_sev = sc["technical_severity"].get("rating")
                if score_sev:
                    break
        sev = _norm_sev(
            sb.get("technical_severity")
            or roadmap.get("technical_severity")
            or item.get("technical_severity")
            or item.get("severity")
            or score_sev
        )
        cmeta = _lookup_meta(claim_meta_map, f_id, c_id)
        rmeta = _lookup_meta(rem_meta_map, f_id, c_id)
        sev_floor = _wb_clean(sb.get("technical_severity_floor")).lower()
        sb_status = _wb_clean(sb.get("status") or roadmap.get("ship_block_status") or "not_ship_blocking") or "not_ship_blocking"
        lane = _wb_clean(item.get("lane")) or "unknown"
        title = _wb_clean(item.get("title") or dossier.get("title") or poc_ddoc.get("title") or f_id or c_id or rank_id)

        cwes = _extract_cwes(
            {**dict(cmeta), **dict(item)} if cmeta else item,
            dossier,
            poc_ddoc,
        )
        sec_pred = _wb_clean(
            dossier.get("security_predicate")
            or poc_ddoc.get("security_predicate")
            or item.get("security_predicate")
            or cmeta.get("security_predicate")
        )
        badge_info = dossier.get("classification_badge") if isinstance(dossier.get("classification_badge"), Mapping) else {}
        dim_key = dimension_of_package(
            {"title": title, "security_predicate": sec_pred},
            {"weakness_cwe": cwes[0] if cwes else "", "security_predicate": sec_pred},
        )
        dim = _DIM_BY_KEY.get(dim_key) if dim_key else None
        domain_id = clean(badge_info.get("radar_domain_id")) or (dim.domain_id if dim else "unclassified")
        domain_label = clean(badge_info.get("radar_domain_label")) or (dim.label if dim else "Unclassified")
        owasp_cat = clean(badge_info.get("owasp_2025")) or owasp_of_cwe_or_domain(cwes[0] if cwes else None, domain_id if dim else None) or "unmapped"
        stride_cat = _STRIDE_BY_DOMAIN.get(domain_id, "Unmapped (domain not classified)")
        reachability = clean(badge_info.get("reachability_badge") or item.get("reachability")) or "unknown"

        raw_sources: list[Mapping[str, Any]] = []
        for candidate_sources in (dossier.get("sources"), poc_ddoc.get("sources"), item.get("sources")):
            if isinstance(candidate_sources, Sequence) and not isinstance(candidate_sources, (str, bytes)):
                for s in candidate_sources:
                    if isinstance(s, Mapping):
                        raw_sources.append(s)
                if raw_sources:
                    break

        refs = citations(dossier) if dossier else (citations(poc_ddoc) if poc_ddoc else ())
        path_rows = attack_path(dossier or poc_ddoc, refs)
        cited_entities = {row.get("entity_id") for row in (dossier.get("evidence") or ())}
        unref_locs = tuple(
            source_location(src)
            for src in (dossier.get("sources") or ())
            if isinstance(src, Mapping) and src.get("entity_id") not in cited_entities
        )
        combined_evidence = tuple(
            ev
            for seq in (dossier.get("evidence"), poc_ddoc.get("evidence"))
            if isinstance(seq, Sequence) and not isinstance(seq, (str, bytes))
            for ev in seq
            if isinstance(ev, Mapping)
        )
        early_patch = rmeta.get("exact_patch") if isinstance(rmeta.get("exact_patch"), Mapping) else None
        primary_file, primary_line_label = _extract_primary_location(
            item,
            raw_sources,
            path_rows,
            evidence=combined_evidence,
            patch_obj=early_patch,
            claim_meta=cmeta,
        )
        component = _derive_component(primary_file, item, dossier, domain_id)

        # Root cause statement (preserving exact unloaded/unavailable dossier phrasing)
        unchecked = item.get("label") == verifier_models.UNCHECKED
        missing_dossier_msg = (
            "The certified protected dossier was not loaded into this rendering; see its certified reference."
            if bound and (bound.gap or "").startswith("executive_dossier_not_loaded:")
            else (
                f"Verification-backlog finding, {verifier_models.UNCHECKED_WORDS}; protected confirmed-finding dossiers are "
                "generated for confirmed findings only."
                if unchecked
                else "Unconfirmed verification-backlog finding; protected confirmed-finding dossier not generated for unconfirmed claims."
                if state != "confirmed"
                else "The finding's dossier was not available to this report. Its narrative is unavailable, not evidence against the accepted finding."
            )
        )
        raw_stmt = (
            dossier.get("statement")
            or poc_ddoc.get("statement")
            or item.get("statement")
            or cmeta.get("statement")
        )
        statement = _wb_clean(raw_stmt) or missing_dossier_msg
        preconditions = tuple(
            _wb_clean(p)
            for p in (
                dossier.get("preconditions")
                or poc_ddoc.get("preconditions")
                or item.get("preconditions")
                or cmeta.get("preconditions")
                or ()
            )
            if _wb_clean(p)
        )
        missing_factors = tuple(clean(mf) for mf in (sb.get("missing_factors") or ()) if clean(mf))
        sev_bounds = ""
        if sb.get("technical_severity_floor") is not None:
            sev_bounds = f"{clean(sb.get('technical_severity_floor'))} to {clean(sb.get('technical_severity_ceiling'))}"

        # PoC & Slim Reproducer resolution
        pmeta = _lookup_meta(poc_meta_map, f_id, c_id)
        poc_out = poc_out_by_key.get(f_id) or poc_out_by_key.get(c_id) or {}
        inline_poc = item.get("poc") if isinstance(item.get("poc"), Mapping) else {}
        doc_poc = (
            dossier.get("poc")
            if isinstance(dossier.get("poc"), Mapping)
            else (poc_ddoc.get("poc") if isinstance(poc_ddoc.get("poc"), Mapping) else {})
        )
        roadmap_poc = roadmap.get("poc_posture") if isinstance(roadmap.get("poc_posture"), Mapping) else {}
        poc_raw = clean(
            inline_poc.get("status")
            or (item.get("poc") if isinstance(item.get("poc"), str) else "")
            or pmeta.get("status")
            or poc_out.get("status")
            or doc_poc.get("status")
            or roadmap_poc.get("status")
            or roadmap.get("poc_status")
            or "not_run"
        )
        poc_verified, computed_poc_lbl = _classify_poc(poc_raw)
        poc_label = poc_lbl_hint or computed_poc_lbl

        slim_obj: Mapping[str, Any] = {}
        for candidate_slim in (
            pmeta.get("slim_reproducer"),
            poc_out.get("slim_reproducer"),
            doc_poc.get("slim_reproducer"),
            inline_poc.get("slim_reproducer"),
            item.get("slim_reproducer"),
        ):
            if isinstance(candidate_slim, Mapping) and candidate_slim:
                slim_obj = candidate_slim
                break

        sbx_obj: Mapping[str, Any] = {}
        for candidate_sbx in (
            pmeta.get("sandbox_execution"),
            poc_out.get("sandbox_execution"),
            doc_poc.get("sandbox_execution"),
            inline_poc.get("sandbox_execution"),
            item.get("sandbox_execution"),
        ):
            if isinstance(candidate_sbx, Mapping) and candidate_sbx:
                sbx_obj = candidate_sbx
                break

        one_line_cmd = clean(
            slim_obj.get("one_line_command")
            or pmeta.get("one_line_command")
            or poc_out.get("one_line_command")
            or doc_poc.get("one_line_command")
            or inline_poc.get("one_line_command")
        )
        repro_file_name = _wb_clean(slim_obj.get("file_name") or pmeta.get("file_name"))
        slim_preview_raw = (
            slim_obj.get("preview_excerpt")
            or slim_obj.get("source_text")
            or pmeta.get("preview_excerpt")
        )
        is_slim_reproducer = bool(slim_preview_raw)
        raw_repro_preview = (
            slim_preview_raw
            or doc_poc.get("source")
            or inline_poc.get("source")
            or ""
        )
        repro_preview = _wb_clean(raw_repro_preview, keep_newlines=True, code=True) if raw_repro_preview else ""
        poc_reproduced = bool(sbx_obj.get("crash_reproduced") is True)
        sandbox_status = _wb_clean(sbx_obj.get("status"))
        sandbox_neg_ctrl = sbx_obj.get("negative_control_passed") if isinstance(sbx_obj.get("negative_control_passed"), bool) else None

        # Remediation, Patch Diff & Validation Status resolution
        val_row = val_by_key.get(f_id) or val_by_key.get(c_id) or {}
        plan_row = plan_by_key.get(f_id) or plan_by_key.get(c_id) or {}
        inline_rem = item.get("remediation") if isinstance(item.get("remediation"), Mapping) else {}
        rem_guide = dossier.get("remediation_guide") if isinstance(dossier.get("remediation_guide"), Mapping) else {}
        remedies = [r for r in (dossier.get("remediation") or ()) if isinstance(r, Mapping)]
        doc_rem_status = ""
        for r_entry in remedies:
            if r_entry.get("status"):
                doc_rem_status = str(r_entry["status"])
        roadmap_val = clean(roadmap.get("validation_status") or roadmap.get("remediation_tier"))
        non_default_roadmap = roadmap_val if roadmap_val != "manual_design_required" else ""
        fix_raw = clean(
            val_row.get("status")
            or rmeta.get("validation_status")
            or inline_rem.get("status")
            or (item.get("remediation_status") if isinstance(item.get("remediation_status"), str) else "")
            or plan_row.get("status")
            or rmeta.get("planning_status")
            or non_default_roadmap
            or doc_rem_status
            or roadmap_val
            or "pending"
        )
        computed_fix_lbl, _ = classify_fix_fn(fix_raw)
        fix_label = fix_lbl_hint or computed_fix_lbl

        patch_stops_repro: bool | None = None
        for cand_psr in (
            rmeta.get("patch_stops_repro"),
            val_row.get("patch_stops_repro"),
            (val_row.get("sandbox_repro_validation") or {}).get("patch_stops_repro")
            if isinstance(val_row.get("sandbox_repro_validation"), Mapping)
            else None,
            inline_rem.get("patch_stops_repro"),
            *(r_entry.get("patch_stops_repro") for r_entry in remedies),
        ):
            if isinstance(cand_psr, bool):
                patch_stops_repro = cand_psr
                break
        repro_val_status = clean(
            rmeta.get("repro_validation_status")
            or val_row.get("sandbox_repro_status")
            or (
                (val_row.get("sandbox_repro_validation") or {}).get("status")
                if isinstance(val_row.get("sandbox_repro_validation"), Mapping)
                else ""
            )
        )

        exact_patch_obj = (
            _redact_exact_patch(rmeta["exact_patch"])
            if isinstance(rmeta.get("exact_patch"), Mapping) and isinstance(rmeta["exact_patch"].get("files"), Sequence)
            else None
        )
        patch_obj: Mapping[str, Any] | None = exact_patch_obj
        if patch_obj is None:
            for cand_patch in (
                *(r_entry.get("patch") for r_entry in reversed(remedies)),
                val_row.get("patch"),
                plan_row.get("patch"),
                inline_rem.get("patch"),
            ):
                if isinstance(cand_patch, Mapping) and isinstance(cand_patch.get("files"), Sequence):
                    patch_obj = cand_patch
                    break

        has_truncated_dossier_patch = any(
            isinstance(c, Mapping) and str(c.get("field") or "").startswith("remediation.patch.")
            for c in (dossier.get("truncations") or ())
        )
        exact_full_diff = (
            _format_unified_patch_diff(exact_patch_obj, raw_sources)
            if exact_patch_obj is not None
            else None
        )
        raw_diff = (
            exact_full_diff
            or rem_guide.get("proposed_diff")
            or rmeta.get("proposed_diff")
            or val_row.get("proposed_diff")
            or plan_row.get("proposed_diff")
            or inline_rem.get("proposed_diff")
            or (
                _format_unified_patch_diff(patch_obj, raw_sources)
                if patch_obj is not None and not has_truncated_dossier_patch
                else None
            )
            or ""
        )
        proposed_diff = _wb_clean(raw_diff, keep_newlines=True, code=True) if raw_diff else ""

        violated_inv = _wb_clean(
            next((r_entry.get("violated_invariant") for r_entry in remedies if _wb_clean(r_entry.get("violated_invariant"))), "")
            or rem_guide.get("violated_invariant")
            or rmeta.get("violated_invariant")
            or inline_rem.get("violated_invariant")
        )
        corrected_inv = _wb_clean(
            next((r_entry.get("corrected_invariant") for r_entry in remedies if _wb_clean(r_entry.get("corrected_invariant"))), "")
            or rem_guide.get("corrected_invariant")
            or rmeta.get("corrected_invariant")
            or inline_rem.get("corrected_invariant")
        )

        fix_details_list: list[tuple[str, tuple[str, ...]]] = []
        seen_detail_labels: set[str] = set()
        for r_entry in remedies:
            for d_name in (
                "affected_interfaces",
                "compatibility_effects",
                "deployment_prerequisites",
                "validation_checks",
                "residual_risks",
                "scope_limitations",
            ):
                lbl_d = _words(d_name).capitalize()
                vals = tuple(_wb_clean(x) for x in (r_entry.get(d_name) or ()) if _wb_clean(x))
                if vals and lbl_d not in seen_detail_labels:
                    seen_detail_labels.add(lbl_d)
                    fix_details_list.append((lbl_d, vals))
        rmeta_plan_details = rmeta.get("plan_details") if isinstance(rmeta.get("plan_details"), Mapping) else {}
        for d_name in (
            "affected_interfaces",
            "compatibility_effects",
            "deployment_prerequisites",
            "validation_checks",
            "residual_risks",
            "scope_limitations",
        ):
            lbl_d = _words(d_name).capitalize()
            if lbl_d in seen_detail_labels:
                continue
            vals = tuple(_wb_clean(x) for x in (rmeta_plan_details.get(d_name) or ()) if _wb_clean(x))
            if vals:
                seen_detail_labels.add(lbl_d)
                fix_details_list.append((lbl_d, vals))

        def _format_check_sidecar_note(dim_key: str, details: Mapping[str, Any] | None) -> str:
            if not isinstance(details, Mapping) or not details:
                return ""
            if dim_key == "build":
                comp = _wb_clean(details.get("compiler"))
                b_rc = details.get("baseline_exit_code")
                p_rc = details.get("patched_exit_code")
                bits = []
                if comp:
                    bits.append(f"compiler={comp}")
                if isinstance(b_rc, int):
                    bits.append(f"baseline_rc={b_rc}")
                if isinstance(p_rc, int):
                    bits.append(f"patched_rc={p_rc}")
                return f" [{', '.join(bits)}]" if bits else ""
            if dim_key == "static_checks":
                spv = details.get("static_patch_validation") if isinstance(details.get("static_patch_validation"), Mapping) else details
                bits = []
                if spv.get("validation_tier"):
                    bits.append(f"tier={_wb_clean(spv.get('validation_tier'))}")
                if isinstance(spv.get("lexical_checks_passed"), bool):
                    bits.append(f"lexical={spv['lexical_checks_passed']}")
                if isinstance(spv.get("guard_pattern_detected"), bool):
                    bits.append(f"guard_pattern={spv['guard_pattern_detected']}")
                if isinstance(spv.get("function_names_preserved"), bool):
                    bits.append(f"fn_names={spv['function_names_preserved']}")
                return f" [{', '.join(bits)}]" if bits else ""
            if dim_key == "semantic_review":
                dec = _wb_clean(details.get("decision"))
                return f" [decision={dec}]" if dec else ""
            return ""

        rmeta_checks_by_dim: dict[str, Mapping[str, Any]] = {}
        for rchk in (rmeta.get("checks") or ()):
            if isinstance(rchk, Mapping) and isinstance(rchk.get("dimension"), str):
                rmeta_checks_by_dim[rchk["dimension"]] = rchk

        fix_checks_list: list[tuple[str, str, str]] = []
        for r_entry in remedies:
            for chk in r_entry.get("checks") or ():
                if isinstance(chk, Mapping):
                    raw_dim = str(chk.get("dimension") or "")
                    rm_match = rmeta_checks_by_dim.get(raw_dim) or {}
                    base_rsn = _wb_clean(chk.get("reason") or rm_match.get("reason"))
                    sidecar_det = chk.get("details") if isinstance(chk.get("details"), Mapping) else rm_match.get("details")
                    extra_note = _format_check_sidecar_note(raw_dim, sidecar_det if isinstance(sidecar_det, Mapping) else None)
                    fix_checks_list.append((
                        _words(raw_dim),
                        _words(chk.get("status")),
                        f"{base_rsn}{extra_note}".strip(),
                    ))
        if not fix_checks_list and rmeta.get("checks"):
            for rchk in (rmeta.get("checks") or ()):
                if isinstance(rchk, Mapping):
                    raw_dim = str(rchk.get("dimension") or "")
                    base_rsn = _wb_clean(rchk.get("reason"))
                    sidecar_det = rchk.get("details") if isinstance(rchk.get("details"), Mapping) else None
                    extra_note = _format_check_sidecar_note(raw_dim, sidecar_det)
                    fix_checks_list.append((
                        _words(raw_dim),
                        _words(rchk.get("status")),
                        f"{base_rsn}{extra_note}".strip(),
                    ))

        # Fix / PoC filter tokens
        low_fix = fix_raw.lower()
        tokens: list[str] = []
        if patch_stops_repro is True:
            tokens.append("patch_stops_repro")
        if low_fix in _VALIDATED_FIX_RAW:
            tokens.append("build_checked")
        if low_fix in _PROPOSAL_FIX_RAW or bool(proposed_diff):
            tokens.append("proposal_ready")
        if poc_reproduced:
            tokens.append("poc_reproduced")
        if poc_verified:
            tokens.append("poc_compiled")
        if (
            state != "confirmed"
            or (low_fix not in _VALIDATED_FIX_RAW and patch_stops_repro is not True)
            or sb_status == "decision_pending"
        ):
            tokens.append("needs_attention")
        if not tokens:
            tokens.append("needs_attention")

        # Limits & gaps (skip bare legacy <redacted:NN chars> placeholders when item.gap_ids already records real gap IDs)
        lim_list: list[str] = [
            *(_wb_clean(mp) for mp in (item.get("missing_predicates") or ()) if _wb_clean(mp)),
            *(
                _wb_clean(g)
                for g in (dossier.get("gaps") or ())
                if isinstance(g, str) and not _REDACTED_MARKER_RE.fullmatch(g.strip()) and _wb_clean(g)
            ),
        ]
        if bound and bound.gap:
            lim_list.append(_wb_clean(bound.gap))
        for cut in dossier.get("truncations") or ():
            if isinstance(cut, Mapping):
                lim_list.append(
                    f"Upstream truncation: {clean(cut.get('field'))}; {cut.get('omitted')} "
                    f"{clean(cut.get('unit'))}; original SHA-256 {clean(cut.get('sha256'))}."
                )

        # Threat-model boundary & chains
        matched_chains = chains_by_claim.get(c_id, [])
        chain_summaries: list[str] = []
        boundary_notes: list[str] = []
        for mc in matched_chains:
            ch_id = clean(mc.get("chain_id"))
            ch_st = clean(mc.get("status"))
            ch_sev = clean(mc.get("composed_severity") or "unrated")
            tb = clean(mc.get("trust_boundary_crossed") or "[unverified link]")
            chain_summaries.append(f"{ch_id} ({ch_st}; composed severity {ch_sev})")
            if tb and tb not in boundary_notes:
                boundary_notes.append(tb)
        for dch in dossier.get("chains") or ():
            if isinstance(dch, Mapping) and clean(dch.get("chain_id")):
                entry_txt = f"{clean(dch['chain_id'])} ({clean(dch.get('status'))}): {clean(dch.get('objective'))}"
                if entry_txt not in chain_summaries:
                    chain_summaries.append(entry_txt)
        if not boundary_notes:
            tb_row = next((r.assessment for r in path_rows if "boundary" in r.stage.lower() or "guard" in r.stage.lower()), "")
            boundary_notes.append(clean(tb_row) or "[unverified link] Specific trust-boundary crossing not established in static projection.")

        # Decision basis lines (kept inside collapsed provenance)
        basis = dossier.get("decision_basis") if isinstance(dossier.get("decision_basis"), Mapping) else {}
        basis_lines: list[str] = []
        if basis.get("available"):
            basis_lines.append(
                f"Decision basis: {clean(basis.get('record_id'))}; SHA-256 {clean(basis.get('sha256'))}. Judge dissent is nondeciding."
            )
            for dec in basis.get("decisions") or ():
                if isinstance(dec, Mapping):
                    basis_lines.append(
                        f"Accepted decision {clean(dec.get('record_id'))}: {_words(dec.get('outcome'))}; "
                        f"{clean(dec.get('explanation')) or clean(dec.get('explanation_absence_reason'))}."
                    )
            for rel in basis.get("relations") or ():
                if isinstance(rel, Mapping):
                    basis_lines.append(
                        f"Decision relation {clean(rel.get('relation_id'))}: {_words(rel.get('kind'))}; "
                        f"{_words(rel.get('predicate'))}; counted by existing policy: {_yes(rel.get('counted_by_existing_policy'))}; "
                        f"{clean(rel.get('noncounted_reason'))}."
                    )
        else:
            basis_lines.append("Decision basis: detailed record unavailable in this report. The accepted finding state is unchanged.")

        resolved_dossier_id = (
            bound.dossier_id
            if bound is not None
            else (poc_bound.dossier_id if poc_bound is not None else "unavailable")
        )

        return _CardModel(
            rank_id=rank_id,
            title=title,
            severity=sev,
            state=state,
            state_words=("confirmed" if state == "confirmed" else f"supported ({verifier_models.UNCHECKED_WORDS})"
                         if unchecked else "supported (unconfirmed)"),
            ship_block_status=sb_status,
            lane=lane,
            cwes=cwes,
            primary_file=primary_file,
            primary_line_label=primary_line_label,
            component=component,
            domain_id=domain_id,
            domain_label=domain_label,
            owasp_category=owasp_cat,
            stride_category=stride_cat,
            reachability=reachability,
            poc_raw_status=poc_raw,
            poc_label=poc_label,
            poc_verified=poc_verified,
            poc_reproduced=poc_reproduced,
            one_line_command=one_line_cmd,
            repro_file_name=repro_file_name,
            repro_preview=repro_preview,
            sandbox_status=sandbox_status,
            sandbox_neg_ctrl=sandbox_neg_ctrl,
            poc_interp=poc_interp_fn(poc_raw),
            fix_raw_status=fix_raw,
            fix_label=fix_label,
            patch_stops_repro=patch_stops_repro,
            repro_validation_status=repro_val_status,
            proposed_diff=proposed_diff,
            violated_invariant=violated_inv,
            corrected_invariant=corrected_inv,
            fix_interp=fix_interp_fn(fix_raw),
            fix_details=tuple(fix_details_list),
            fix_checks=tuple(fix_checks_list),
            fix_poc_tokens=tuple(dict.fromkeys(tokens)),
            statement=statement,
            security_predicate=sec_pred,
            preconditions=preconditions,
            missing_factors=missing_factors,
            severity_bounds=sev_bounds,
            verification_text=verification_fn(item),
            sources=tuple(raw_sources),
            unreferenced_source_locs=unref_locs,
            path_rows=path_rows,
            refs=refs,
            limits=tuple(lim_list),
            chain_summaries=tuple(chain_summaries),
            trust_boundary="; ".join(boundary_notes),
            finding_package_id=f_id or "unavailable",
            claim_id=c_id or "unavailable",
            adjudication_id=clean(item.get("adjudication_id")) or "unavailable",
            finding_sha256=clean(item.get("sha256")) or "unavailable",
            dossier_id=clean(resolved_dossier_id) or "unavailable",
            dossier_standards=standards(dossier) if dossier else standards({"weakness_cwe": cwes[0] if cwes else ""}),
            provider_score_lines=tuple(_wb_clean(ln) for ln in provider_scores(dossier)) if dossier else (),
            decision_basis_lines=tuple(_wb_clean(ln) for ln in basis_lines),
            severity_floor=sev_floor,
            rating_not_final=rating_label(item) if sev == "unrated" else "",
            rating_rows=rating_fields(item) if sev == "unrated" else (),
            is_slim_reproducer=is_slim_reproducer,
            dossier_html_href=dossier_link_map.get(resolved_dossier_id, ""),
            lean_mark=item.get(MARK),
            set_apart=bool(item.get(SET_APART)),
        )

    cards: list[_CardModel] = []
    for idx, (f_item, poc_lbl, fix_lbl) in enumerate(ordered_confirmed, 1):
        cards.append(_one_card(f"F{idx:02}", f_item, default_state="confirmed", poc_lbl_hint=poc_lbl, fix_lbl_hint=fix_lbl))

    backlog_items = [b for b in (report.get("verification_backlog") or ()) if isinstance(b, Mapping)]
    backlog_sorted = sorted(
        backlog_items,
        key=lambda b: (
            bool(b.get(SET_APART)),
            _SEVERITY_RANK.get(_norm_sev((b.get("ship_block") or {}).get("technical_severity") or b.get("severity")), 99),
            _SHIP_BLOCK_RANK.get(str((b.get("ship_block") or {}).get("status") or "needs_verification"), 99),
            str(b.get("finding_package_id") or ""),
            str(b.get("claim_id") or ""),
        ),
    )
    for b_idx, b_item in enumerate(backlog_sorted, 1):
        cards.append(_one_card(f"B{b_idx:02}", b_item, default_state="supported", poc_lbl_hint=None, fix_lbl_hint=None))

    return cards


def _render_truncation_banner_html(funnel: Mapping[str, Any]) -> str:
    trunc = funnel.get("truncation_and_exclusions")
    if not isinstance(trunc, Mapping):
        return ""
    prof_raw = trunc.get("profile")
    prof_str = clean(prof_raw) if isinstance(prof_raw, str) and prof_raw else "N/A"
    active = bool(trunc.get("has_truncations_or_skips")) or prof_str in FAST_TRIAGE_PROFILES
    if not active:
        return ""

    club_val = trunc.get("club_enabled")
    club_str = "disabled" if club_val is False else ("enabled" if club_val is True else "N/A")
    jmode_val = trunc.get("judge_mode")
    jmode_str = clean(jmode_val) if isinstance(jmode_val, str) and jmode_val else "N/A"
    jmode_disp = f"{jmode_str} (non-conflict off)" if jmode_str == "conflict" else jmode_str

    lead_msg = (
        f"Fast-triage profile <code>{esc_line(prof_str)}</code> prioritizes rapid developer triage and is "
        "<strong>NOT an exhaustive full-corpus security audit</strong>."
        if prof_str in FAST_TRIAGE_PROFILES
        else "Bounded triage exclusions, lead skips, or package caps apply; this scan is <strong>NOT an exhaustive full-corpus security audit</strong>."
    )
    pills = [
        ("Profile", prof_str),
        ("Skipped medium leads", _fmt_int(trunc.get("skipped_medium_leads"))),
        ("Skipped low leads", _fmt_int(trunc.get("skipped_low_leads"))),
        ("Left out by severity policy or first check", _fmt_int(trunc.get("skipped_severity_policy_total"))),
        ("Excluded observations", _fmt_int(trunc.get("excluded_observations_total"))),
        ("Truncated packages", _fmt_int(trunc.get("truncated_packages_count"))),
        ("Capped remediations", _fmt_int(trunc.get("capped_remediation_candidates"))),
        ("SAST-blind Club", club_str),
        ("Judge mode", jmode_disp),
    ]
    pill_html = "".join(
        f'<div class="wb-pill"><div class="pk">{esc_line(k)}</div><div class="pv">{esc_line(v)}</div></div>'
        for k, v in pills
    )
    return (
        '<section class="wb-truncation-banner" data-banner="truncation-exclusion" role="region" '
        'aria-label="Truncation and exclusion notice">'
        '<div class="wb-banner-title">Truncation &amp; Exclusion Callout &mdash; Bounded Scan Scope</div>'
        f"<p>{lead_msg}</p>"
        f'<div class="wb-pill-grid">{pill_html}</div>'
        "<p class=\"muted\">Skipped leads, excluded paths, and budget-truncated packages are named scope limits, "
        "never evidence that unreviewed code is clean.</p>"
        "</section>"
    )


def _render_funnel_dashboard_html(funnel: Mapping[str, Any]) -> str:
    stages = funnel.get("stages") if isinstance(funnel.get("stages"), Mapping) else {}
    stage_rows = funnel.get("stage_rows") if isinstance(funnel.get("stage_rows"), Sequence) else ()
    trunc = funnel.get("truncation_and_exclusions") if isinstance(funnel.get("truncation_and_exclusions"), Mapping) else {}
    costs = funnel.get("costs") if isinstance(funnel.get("costs"), Mapping) else {}
    timing = funnel.get("timing") if isinstance(funnel.get("timing"), Mapping) else {}
    scanners = [s for s in (funnel.get("scanner_matrix") or ()) if isinstance(s, Mapping)]

    prof_str = clean(trunc.get("profile")) if isinstance(trunc.get("profile"), str) and trunc.get("profile") else "N/A"
    club_val = trunc.get("club_enabled")
    club_str = "disabled" if club_val is False else ("enabled" if club_val is True else "N/A")
    jmode_str = clean(trunc.get("judge_mode")) if isinstance(trunc.get("judge_mode"), str) and trunc.get("judge_mode") else "N/A"

    basis = clean(costs.get("cost_basis") or COST_BASIS)
    rc_ver = clean(costs.get("rate_card_version") or RATE_CARD_VERSION)
    disp_calls = costs.get("dispatched_calls")
    reused_calls = costs.get("reused_calls")
    in_tok = costs.get("input_tokens")
    out_tok = costs.get("output_tokens")
    cache_tok = costs.get("cache_tokens")
    by_model = [r for r in (costs.get("by_model") or ()) if isinstance(r, Mapping)]
    has_cost_telemetry = bool(
        (isinstance(disp_calls, int) and disp_calls > 0)
        or (isinstance(reused_calls, int) and reused_calls > 0)
        or (isinstance(in_tok, int) and in_tok > 0)
        or (isinstance(out_tok, int) and out_tok > 0)
        or by_model
    )
    if has_cost_telemetry:
        usd = costs.get("estimated_usd_cost")
        usd_disp = (f"${float(usd):.4f}" if isinstance(usd, (int, float)) and not isinstance(usd, bool)
                    else "no price" if costs.get("unpriced_models") else "N/A")
        cpf = costs.get("cost_per_confirmed_finding")
        cpf_disp = f"${float(cpf):.4f}" if isinstance(cpf, (int, float)) and not isinstance(cpf, bool) else "N/A"
        tok_disp = f"{_fmt_int(in_tok)} in / {_fmt_int(out_tok)} out / {_fmt_int(cache_tok)} cache ({_fmt_int(disp_calls)} calls)"
    else:
        usd_disp = "N/A"
        cpf_disp = "N/A"
        tok_disp = ("none logged before assembly" if costs.get("pricing_complete") is True
                    else "N/A (call log not readable)")

    wall_s = timing.get("total_wall_clock_seconds")
    crit_s = timing.get("critical_path_seconds")
    wall_disp = f"{float(wall_s):.1f}s" if isinstance(wall_s, (int, float)) and not isinstance(wall_s, bool) else "N/A"
    crit_disp = f"{float(crit_s):.1f}s" if isinstance(crit_s, (int, float)) and not isinstance(crit_s, bool) else "N/A"
    timing_disp = f"{wall_disp} wall / {crit_disp} crit" if (wall_disp != "N/A" or crit_disp != "N/A") else "N/A"

    bmode_str = clean(funnel.get("build_mode") or "enabled")
    ccond_str = clean(
        funnel.get("context_condition")
        or ("source_only" if bmode_str == "disabled" else "build_context")
    )
    kpi_cards = [
        ("Rate-Card Est. Cost", usd_disp),
        ("Cost / Confirmed Finding", cpf_disp),
        ("Model Tokens & Calls", tok_disp),
        ("Wall / Critical Path", timing_disp),
        ("Profile & Build / Club / Judge", f"{prof_str} | Build: {ccond_str} | Club: {club_str} | Judge: {jmode_str}"),
    ]
    kpi_html = "".join(
        f'<div class="stat"><div class="k">{esc_line(k)}</div><div class="v">{esc_line(v)}</div></div>'
        for k, v in kpi_cards
    )

    row_by_stage = {
        str(r.get("stage")): r
        for r in stage_rows
        if isinstance(r, Mapping) and isinstance(r.get("stage"), str)
    }
    max_stage_count = max(
        (
            int(v)
            for v in (
                (row_by_stage.get(st) or {}).get("count", stages.get(st))
                for st in FUNNEL_STAGE_ORDER
            )
            if isinstance(v, int) and not isinstance(v, bool) and v > 0
        ),
        default=0,
    )

    bar_rows_html: list[str] = []
    table_rows_html: list[str] = []
    for idx, st_key in enumerate(FUNNEL_STAGE_ORDER, 1):
        row = row_by_stage.get(st_key) or {}
        cnt = row.get("count") if "count" in row else stages.get(st_key)
        cnt_str = _fmt_int(cnt)
        step_ret = "-" if idx == 1 else _fmt_pct(row.get("retention_from_previous"))
        raw_conv = _fmt_pct(row.get("conversion_from_raw"))
        desc = clean(row.get("label") or STAGE_LABELS.get(st_key, st_key))
        sub = row.get("sub_metric")
        if isinstance(sub, Mapping) and sub.get("name"):
            note_html = f"<code>{esc_line(sub['name'])}</code>: {esc_line(_fmt_int(sub.get('count')))}"
        elif cnt is None:
            note_html = '<span class="muted">stage not run or artifact not bound</span>'
        else:
            note_html = "-"

        if isinstance(cnt, int) and not isinstance(cnt, bool) and max_stage_count > 0:
            pct_w = min(100.0, max(1.5 if cnt > 0 else 0.0, 100.0 * cnt / max_stage_count))
            fill_html = f'<div class="wb-stage-fill" style="width:{pct_w:.1f}%"></div>'
        else:
            fill_html = '<div class="wb-stage-fill wb-na"></div>'

        bar_rows_html.append(
            f'<div class="wb-stage-bar" data-funnel-stage="{esc_line(st_key)}">'
            f'<div class="wb-stage-name">{idx}. {esc_line(st_key)}</div>'
            f'<div class="wb-stage-track">{fill_html}</div>'
            f'<div class="wb-stage-cnt">{esc_line(cnt_str)}</div>'
            f'<div class="wb-stage-ret">{esc_line(step_ret)}</div>'
            "</div>"
        )
        table_rows_html.append(
            f"<tr><td>{idx}</td><td><code>{esc_line(st_key)}</code></td><td>{esc_line(desc)}</td>"
            f"<td><code>{esc_line(cnt_str)}</code></td><td><code>{esc_line(step_ret)}</code></td>"
            f"<td><code>{esc_line(raw_conv)}</code></td><td>{note_html}</td></tr>"
        )

    parts = [
        '<section class="wb-funnel-dashboard" id="effectiveness-funnel">',
        '<div class="wb-dash-head">'
        "<h2>AppSec Effectiveness, Rate-Card Cost &amp; 10-Stage Loss Funnel</h2>"
        f'<span class="wb-dash-sub">Cost basis: <code>{esc_line(basis)}</code> ({esc_line(rc_ver)} &mdash; rate-card estimate, not billing)</span>'
        "</div>",
        f'<div class="stats">{kpi_html}</div>',
        f'<div class="wb-funnel-bars">{"".join(bar_rows_html)}</div>',
        '<details class="inner"><summary>Show full 10-stage funnel conversion table</summary>'
        '<div class="tw"><table><thead><tr>'
        "<th>#</th><th>Stage</th><th>Description</th><th>Count</th><th>Step Retention</th><th>From Raw</th><th>Sub-Metrics / Notes</th>"
        f'</tr></thead><tbody>{"".join(table_rows_html)}</tbody></table></div></details>',
    ]

    if scanners:
        st_counts = Counter(clean(s.get("status") or "unknown") for s in scanners)
        tally = ", ".join(f"{esc_line(k)}={v}" for k, v in sorted(st_counts.items()))
        sc_rows = "".join(
            f"<tr><td><code>{esc_line(s.get('scanner') or 'unknown')}</code></td>"
            f"<td><code>{esc_line(s.get('job_id') or 'unknown')}</code></td>"
            f"<td><code>{esc_line(s.get('status') or 'unknown')}</code></td>"
            f"<td><code>{esc_line(_fmt_int(s.get('raw_findings')))}</code></td>"
            f"<td><code>{esc_line(_fmt_int(s.get('gap_count')))}</code></td>"
            f"<td>{esc_line(s.get('detail') or '-')}</td></tr>"
            for s in scanners
        )
        parts.append(
            f'<p class="note"><strong>Scanner execution summary:</strong> <code>{tally}</code></p>'
            '<div class="tw"><table><thead><tr>'
            "<th>Scanner</th><th>Job</th><th>Status</th><th>Raw Findings</th><th>Gaps</th><th>Detail</th>"
            f"</tr></thead><tbody>{sc_rows}</tbody></table></div>"
        )
    else:
        parts.append(
            '<p class="note">Scanner execution summary: <code>N/A</code> '
            "(per-scanner invocation logs are not bound into the gate projection).</p>"
        )

    unpriced = [clean(m) for m in (costs.get("unpriced_models") or ()) if clean(m)]
    if unpriced:
        parts.append(
            '<p class="note">Unpriced models (excluded from rate-card USD sum): '
            + ", ".join(f"<code>{esc_line(m)}</code>" for m in unpriced)
            + ".</p>"
        )

    if has_cost_telemetry:
        missing = costs.get("missing_usage_calls")
        missing_note = (
            f" {esc_line(_fmt_int(missing))} calls reported incomplete token counts, so the estimate is low."
            if isinstance(missing, int) and missing > 0
            else ""
        )
        parts.append(
            '<p class="note">Cost and tokens count the model calls logged before this report was assembled.'
            f"{missing_note}</p>"
        )

    if by_model:
        m_rows = "".join(
            f"<tr><td><code>{esc_line(m.get('provider') or 'unknown')}</code></td>"
            f"<td><code>{esc_line(m.get('model') or 'unknown')}</code></td>"
            f"<td><code>{esc_line(_fmt_int(m.get('dispatched_calls')))}</code></td>"
            f"<td><code>{esc_line(_fmt_int(m.get('input_tokens')))}</code></td>"
            f"<td><code>{esc_line(_fmt_int(m.get('output_tokens')))}</code></td>"
            f"<td><code>{esc_line(_fmt_int(m.get('cache_tokens')))}</code></td>"
            f"<td><code>{esc_line(_fmt_usd(m.get('estimated_usd_cost')))}</code></td></tr>"
            for m in by_model
        )
        parts.append(
            '<details class="inner"><summary>Show per-model rate-card token &amp; USD breakdown</summary>'
            '<div class="tw"><table><thead><tr>'
            "<th>Provider</th><th>Model</th><th>Calls</th><th>Input Tokens</th><th>Output Tokens</th><th>Cache Tokens</th><th>Rate-Card USD</th>"
            f"</tr></thead><tbody>{m_rows}</tbody></table></div></details>"
        )

    crit_jobs = [clean(j) for j in (timing.get("critical_path_jobs") or ()) if clean(j)]
    if crit_jobs:
        parts.append(
            '<p class="note">Critical path chain: '
            + " &rarr; ".join(f"<code>{esc_line(j)}</code>" for j in crit_jobs)
            + ".</p>"
        )

    parts.append("</section>")
    return "".join(parts)


def _render_toolbar_html(cards: Sequence[_CardModel]) -> str:
    total = len(cards)
    all_cwes = sorted({cwe for c in cards for cwe in c.cwes if cwe})
    has_unmapped_cwe = any(not c.cwes for c in cards)
    file_options: list[tuple[str, str]] = []
    seen_files: set[str] = set()
    for f_val in sorted({c.primary_file for c in cards if c.primary_file and c.primary_file != "unmapped"}):
        seen_files.add(f_val)
        file_options.append((f_val, f"File: {f_val}"))
    for comp_val in sorted({c.component for c in cards if c.component and c.component != "unmapped"}):
        if comp_val not in seen_files:
            seen_files.add(comp_val)
            file_options.append((comp_val, f"Component: {comp_val}"))
    if any(c.primary_file == "unmapped" and c.component == "unmapped" for c in cards):
        file_options.append(("unmapped", "Unmapped location"))

    def _chips(group: str, choices: Sequence[tuple[str, str]]) -> str:
        out: list[str] = []
        for idx, (val, lbl) in enumerate(choices):
            active_cls = " active" if idx == 0 else ""
            pressed = "true" if idx == 0 else "false"
            out.append(
                f'<button type="button" class="wb-chip-btn{active_cls}" '
                f'data-filter-group="{esc_line(group)}" data-filter-value="{esc_line(val)}" '
                f'aria-pressed="{pressed}">{esc_line(lbl)}</button>'
            )
        return "".join(out)

    sev_chips = _chips("severity", (
        ("all", "All"),
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
        ("unrated", "Unrated"),
    ))
    state_chips = _chips("state", (
        ("all", "All"),
        ("confirmed", "Confirmed"),
        ("supported", "Supported (Backlog)"),
    ))
    fix_poc_chips = _chips("fixPoc", (
        ("all", "All"),
        ("patch_stops_repro", "patch_stops_repro"),
        ("build_checked", "build_checked"),
        ("proposal_ready", "proposal_ready"),
        ("poc_reproduced", "poc_reproduced"),
        ("poc_compiled", "poc_compiled"),
        ("needs_attention", "needs_attention"),
    ))

    cwe_opts = ['<option value="all">All CWEs</option>'] + [
        f'<option value="{esc_line(cwe)}">{esc_line(cwe)}</option>' for cwe in all_cwes
    ]
    if has_unmapped_cwe:
        cwe_opts.append('<option value="unmapped">Unmapped CWE</option>')

    file_opts = ['<option value="all">All files &amp; components</option>'] + [
        f'<option value="{esc_line(val)}">{esc_line(lbl)}</option>' for val, lbl in file_options
    ]

    return (
        '<section class="wb-toolbar" id="workbench-controls" aria-label="Developer workbench search and filters">'
        '<div class="wb-toolbar-top">'
        '<input type="search" id="wb-search" class="wb-search-input" '
        'placeholder="Search title, CWE, file path, component, claim ID, root cause..." '
        'aria-label="Search findings">'
        '<div class="wb-toolbar-meta">'
        f'<span id="wb-counter" class="wb-counter" aria-live="polite">Showing {total} of {total} findings</span>'
        '<button type="button" id="wb-reset" class="wb-reset-btn">Reset</button>'
        "</div>"
        "</div>"
        '<div class="wb-filter-rows">'
        f'<div class="wb-filter-row"><span class="wb-filter-label">Severity</span>{sev_chips}</div>'
        f'<div class="wb-filter-row"><span class="wb-filter-label">State</span>{state_chips}</div>'
        f'<div class="wb-filter-row"><span class="wb-filter-label">Fix / PoC Status</span>{fix_poc_chips}</div>'
        '<div class="wb-filter-row">'
        '<label class="wb-filter-label" for="wb-cwe">CWE / Location</label>'
        f'<select id="wb-cwe" class="wb-select" data-filter="cwe" aria-label="Filter by CWE">{"".join(cwe_opts)}</select>'
        f'<select id="wb-file" class="wb-select" data-filter="file" aria-label="Filter by file or component">{"".join(file_opts)}</select>'
        "</div>"
        "</div>"
        "</section>"
    )


def _format_code_with_lines(excerpt: str, start_line: Any) -> str:
    lines = excerpt.split("\n")
    if isinstance(start_line, int) and not isinstance(start_line, bool) and start_line > 0:
        width = len(str(start_line + len(lines) - 1))
        numbered = [f"{start_line + i:>{width}} | {line}" for i, line in enumerate(lines)]
        return "\n".join(numbered)
    return excerpt


def _render_card_html(card: _CardModel) -> str:
    cwe_attr = " ".join(card.cwes) if card.cwes else "unmapped"
    file_tokens = "|".join(dict.fromkeys(tok for tok in (card.primary_file, card.component, card.domain_id) if tok))
    fix_poc_attr = " ".join(card.fix_poc_tokens)
    search_blob = " ".join([
        card.rank_id,
        card.title,
        cwe_attr,
        card.primary_file,
        card.primary_line_label,
        card.component,
        card.domain_id,
        card.domain_label,
        card.claim_id,
        card.finding_package_id,
        card.statement,
        card.security_predicate,
    ]).lower()

    cwe_pills = "".join(f'<span class="fc-pill">{esc_line(cwe)}</span>' for cwe in card.cwes) or '<span class="fc-pill muted">CWE unmapped</span>'
    poc_cls = "ok" if (card.poc_reproduced or card.poc_verified) else ("warn" if card.poc_raw_status in _POC_DRAFT_STATES else "")
    poc_badge_txt = f"PoC: Sandbox Reproduced ({card.poc_label})" if card.poc_reproduced else f"PoC: {card.poc_label}"
    fix_ok = card.patch_stops_repro is True or card.fix_raw_status.lower() in _VALIDATED_FIX_RAW
    fix_cls = "ok" if fix_ok else ("warn" if "proposal_ready" in card.fix_poc_tokens else "")
    fix_badge_txt = (
        f"Fix: {card.fix_label} (patch_stops_repro=true)"
        if card.patch_stops_repro is True
        else f"Fix: {card.fix_label}"
    )

    # 1. Header
    sev_pill_cls = f"sev-{card.severity_floor}" if card.severity == "unrated" and card.severity_floor else f"sev-{card.severity}"
    sev_pill_txt = (
        f"Severity: UNRATED (floor: {card.severity_floor.upper()})"
        if card.severity == "unrated" and card.severity_floor
        else f"Severity: {card.severity.upper()}"
    )
    if card.rating_not_final:
        sev_pill_cls, sev_pill_txt = "sev-unrated", f"Severity: {card.rating_not_final}"
    badge_state_tok = card.state if card.state in VERDICT_COLOR else "unresolved"
    dossier_pill = (
        f'<a class="fc-pill wb-nav-link" href="{esc_line(card.dossier_html_href)}">Open Dossier HTML</a>'
        if card.dossier_html_href
        else ""
    )
    lean_pill = f'<span class="fc-pill">Lean: {esc_line(card.lean_mark.label)}</span>' if card.lean_mark else ""
    lean_row = f"<dt>{LEAN_LABEL}</dt><dd>{esc_line(card.lean_mark.text)}</dd>" if card.lean_mark else ""
    header_html = (
        f'<header class="fc-header">'
        f'<div class="fc-title-row">'
        f'<span class="fc-id">{esc_line(card.rank_id)}</span>'
        f'<h3 class="fc-title" id="{esc_line(card.rank_id)}">{esc_line(card.rank_id)} &mdash; {esc_line(card.title)}</h3>'
        "</div>"
        '<div class="fc-badges">'
        f'<span class="fc-pill {esc_line(sev_pill_cls)}">{esc_line(sev_pill_txt)}</span>'
        f'{_badge(badge_state_tok, card.state_words)}'
        f'<span class="fc-pill">Ship-block: {esc_line(_words(card.ship_block_status))}</span>'
        f"{cwe_pills}"
        f'<span class="fc-pill {poc_cls}">{esc_line(poc_badge_txt)}</span>'
        f'<span class="fc-pill {fix_cls}">{esc_line(fix_badge_txt)}</span>'
        f'<span class="fc-pill"><code>{esc_line(card.primary_line_label)}</code></span>'
        f"{lean_pill}{dossier_pill}"
        "</div>"
        "</header>"
    )

    # 2. Root Cause & Impact
    tech_sev_dd = (
        card.severity
        if card.severity != "unrated"
        else (
            f"N/A — not rated (accepted floor: {card.severity_floor}); scoring factors unavailable"
            if card.severity_floor
            else "N/A — not rated; scoring factors unavailable"
        )
    )
    rating_rows = "".join(f"<dt>{esc_line(label)}</dt><dd>{esc_line(text)}</dd>" for label, text in card.rating_rows)
    rc_parts = [
        '<section class="fc-section fc-root-cause" data-section="root-cause">',
        "<h4>Root Cause &amp; Impact</h4>",
        f'<p class="para">{esc(card.statement)}</p>',
        '<p class="para muted">Accepted impact classification: '
        f"{esc_line(_words(card.security_predicate) or 'unavailable')}. "
        "Specific attacker gain beyond the accepted statement is not established; "
        "a weakness category alone does not prove code execution, data loss or reachability.</p>",
        '<dl class="kv">'
        f"<dt>Accepted state</dt><dd>{esc_line(_words(card.state))}</dd>"
        f"<dt>Technical severity</dt><dd>{esc_line(tech_sev_dd)}</dd>{rating_rows}"
        f"<dt>Independently confirmed</dt><dd>{esc_line(card.verification_text)}</dd>{lean_row}"
        "</dl>",
    ]
    if card.missing_factors:
        rc_parts.append(
            '<p class="para">Severity factors unavailable: '
            + ", ".join(f"<code>{esc_line(mf)}</code>" for mf in card.missing_factors)
            + ".</p>"
        )
    if card.severity_bounds:
        rc_parts.append(f'<p class="para">Accepted severity bounds: {esc_line(card.severity_bounds)}.</p>')
    precond_items = card.preconditions or ("Not recorded; no prerequisites are inferred.",)
    rc_parts.append(
        '<div class="sub-label">Preconditions (accepted claim assumptions)</div>'
        '<ul class="bl">' + "".join(f"<li>{esc_line(p)}</li>" for p in precond_items) + "</ul>"
    )
    if card.limits:
        rc_parts.append(
            '<div class="sub-label">Recorded limits &amp; missing predicates</div>'
            '<ul class="bl">' + "".join(f"<li>{esc_line(lim)}</li>" for lim in card.limits) + "</ul>"
        )
    rc_parts.append("</section>")

    # 3. Grounded Code Excerpt & Taint / Call Flow
    cf_parts = [
        '<section class="fc-section fc-code-flow" data-section="code-flow">',
        "<h4>Grounded Code Excerpt &amp; Taint / Call Flow</h4>",
    ]
    rendered_excerpt = False
    for src in card.sources:
        loc_desc = source_location(src)
        cf_parts.append(f'<p class="para muted"><strong>Location:</strong> {esc_line(loc_desc)}</p>')
        raw_ex = src.get("excerpt")
        if isinstance(raw_ex, str) and raw_ex.strip():
            rendered_excerpt = True
            formatted_ex = _format_code_with_lines(clean(raw_ex, keep_newlines=True, code=True), src.get("start_line"))
            ex_block = f'<pre class="code wb-excerpt"><code>{_esc_code(formatted_ex)}</code></pre>'
            if formatted_ex.count("\n") + 1 > 40:
                cf_parts.append(
                    f'<details class="inner" open><summary>Grounded excerpt ({formatted_ex.count(chr(10)) + 1} lines)</summary>{ex_block}</details>'
                )
            else:
                cf_parts.append(ex_block)
    for extra_loc in card.unreferenced_source_locs:
        cf_parts.append(f'<p class="para muted">Source context (not an execution edge): {esc_line(extra_loc)}</p>')
    if not rendered_excerpt:
        cf_parts.append(
            f'<p class="para muted">Primary location: <code>{esc_line(card.primary_line_label)}</code>. '
            "No grounded source excerpt was loaded into this rendering.</p>"
        )

    path_tr = "".join(
        f"<tr><td>{esc_line(r.stage)}</td><td>{esc_line(r.assessment)}</td><td><code>{esc_line(r.references)}</code></td></tr>"
        for r in card.path_rows
    )
    cf_parts.append(
        '<div class="sub-label">Attack path: entry to vulnerable function (cited static evidence)</div>'
        '<div class="tw"><table><thead><tr><th>Stage</th><th>Accepted path evidence / limits</th><th>Evidence</th></tr></thead>'
        f"<tbody>{path_tr}</tbody></table></div>"
    )
    cf_parts.append("</section>")

    # 4. Slim Reproducer & 1-Line Command
    rep_parts = [
        '<section class="fc-section fc-reproducer" data-section="reproducer">',
        "<h4>Slim Reproducer &amp; 1-Line Command</h4>",
        '<dl class="kv">'
        f"<dt>PoC status</dt><dd><code>{esc_line(card.poc_label)}</code> ({esc_line(card.poc_raw_status)}) &mdash; {esc_line(card.poc_interp)}</dd>",
    ]
    if card.sandbox_status:
        neg_txt = "unknown" if card.sandbox_neg_ctrl is None else ("true" if card.sandbox_neg_ctrl else "false")
        rep_parts.append(
            f"<dt>Isolated sandbox</dt><dd>status=<code>{esc_line(card.sandbox_status)}</code>, "
            f"crash_reproduced=<code>{'true' if card.poc_reproduced else 'false'}</code>, "
            f"negative_control_passed=<code>{neg_txt}</code></dd>"
        )
    else:
        rep_parts.append(
            "<dt>Execution policy</dt><dd><code>not_performed_by_policy</code> (compiled/checked only; never executed in report generation)</dd>"
        )
    rep_parts.append("</dl>")
    if card.one_line_command:
        file_lbl = f" ({esc_line(card.repro_file_name)})" if card.repro_file_name else ""
        rep_parts.append(
            f'<div class="code-cap">1-line standalone build &amp; reproducer command{file_lbl}</div>'
            f'<pre class="code wb-cmd"><code>{_esc_code(card.one_line_command)}</code></pre>'
        )
    if card.repro_preview:
        repro_pre = f'<pre class="code wb-repro"><code>{_esc_code(card.repro_preview)}</code></pre>'
        line_cnt = card.repro_preview.count("\n") + 1
        if card.is_slim_reproducer:
            repro_cap = "Slim standalone reproducer preview"
            repro_sum = f"Show slim standalone reproducer ({line_cnt} lines)"
        elif card.poc_raw_status in {"policy_denied", "compile_failed", "insufficient_evidence", "not_applicable", "unsafe_to_attempt"}:
            repro_cap = f"Generated PoC harness ({card.poc_raw_status} — not standalone)"
            repro_sum = f"Show generated PoC harness ({card.poc_raw_status} — not standalone, {line_cnt} lines)"
        else:
            repro_cap = "Generated PoC harness"
            repro_sum = f"Show generated PoC harness ({line_cnt} lines)"
        if line_cnt > 32:
            rep_parts.append(
                f'<details class="inner"><summary>{esc_line(repro_sum)}</summary>{repro_pre}</details>'
            )
        else:
            rep_parts.append(f'<div class="code-cap">{esc_line(repro_cap)}</div>' + repro_pre)
    elif not card.one_line_command:
        rep_parts.append(
            '<p class="para muted">No standalone reproducer source or command is attached for this finding.</p>'
        )
    rep_parts.append("</section>")

    # 5. Unified Patch Diff & Validation Status
    rem_parts = [
        '<section class="fc-section fc-remediation" data-section="remediation">',
        "<h4>Unified Patch Diff &amp; Validation Status</h4>",
        '<dl class="kv">'
        f"<dt>Validation status</dt><dd><code>{esc_line(card.fix_label)}</code> ({esc_line(card.fix_raw_status)}) &mdash; {esc_line(card.fix_interp)}</dd>",
    ]
    if card.patch_stops_repro is not None:
        psr_str = "true" if card.patch_stops_repro else "false"
        rv_note = f" ({esc_line(card.repro_validation_status)})" if card.repro_validation_status else ""
        rem_parts.append(f"<dt>Sandbox repro check</dt><dd><code>patch_stops_repro={psr_str}</code>{rv_note}</dd>")
    if card.violated_invariant:
        rem_parts.append(f"<dt>Violated invariant</dt><dd>{esc_line(card.violated_invariant)}</dd>")
    if card.corrected_invariant:
        rem_parts.append(f"<dt>Corrected invariant</dt><dd>{esc_line(card.corrected_invariant)}</dd>")
    rem_parts.append("</dl>")

    if card.proposed_diff:
        diff_pre = f'<pre class="code wb-diff"><code>{_esc_code(card.proposed_diff)}</code></pre>'
        d_lines = card.proposed_diff.count("\n") + 1
        if d_lines > 45:
            rem_parts.append(
                f'<details class="inner" open><summary>Proposed unified patch diff ({d_lines} lines)</summary>{diff_pre}</details>'
            )
        else:
            rem_parts.append('<div class="code-cap">Proposed unified patch diff</div>' + diff_pre)
    else:
        rem_parts.append('<p class="para muted">No accepted unified patch diff was supplied for this finding.</p>')

    if card.fix_checks:
        chk_rows = "".join(
            f"<tr><td><code>{esc_line(dim)}</code></td><td><code>{esc_line(st)}</code></td><td>{esc_line(rsn)}</td></tr>"
            for dim, st, rsn in card.fix_checks
        )
        rem_parts.append(
            '<div class="tw"><table><thead><tr><th>Check</th><th>Status</th><th>Assessment</th></tr></thead>'
            f"<tbody>{chk_rows}</tbody></table></div>"
        )
    for det_lbl, det_vals in card.fix_details:
        rem_parts.append(
            f'<div class="sub-label">{esc_line(det_lbl)}</div>'
            '<ul class="bl">' + "".join(f"<li>{esc_line(v)}</li>" for v in det_vals) + "</ul>"
        )
    rem_parts.append("</section>")

    # 6. Threat-Model Boundary
    tm_parts = [
        '<section class="fc-section fc-threat-boundary" data-section="threat-boundary">',
        "<h4>Threat-Model Boundary</h4>",
        '<dl class="kv">'
        f"<dt>Component</dt><dd><code>{esc_line(card.component)}</code></dd>"
        f"<dt>Security domain</dt><dd>{esc_line(card.domain_label)} (<code>{esc_line(card.domain_id)}</code>)</dd>"
        f"<dt>OWASP Top 10 (2025)</dt><dd><code>{esc_line(card.owasp_category)}</code></dd>"
        f"<dt>STRIDE category</dt><dd>{esc_line(card.stride_category)}</dd>"
        f"<dt>Reachability posture</dt><dd><code>{esc_line(card.reachability)}</code></dd>"
        f"<dt>Trust boundary</dt><dd>{esc_line(card.trust_boundary)}</dd>",
    ]
    if card.chain_summaries:
        tm_parts.append(
            "<dt>Attack chains</dt><dd>"
            + "; ".join(f"<code>{esc_line(cs)}</code>" for cs in card.chain_summaries)
            + "</dd>"
        )
    tm_parts.append("</dl></section>")

    # 7. Collapsed Cryptographic Provenance
    std_rows = "".join(f"<dt>{esc_line(k)}</dt><dd>{esc_line(v)}</dd>" for k, v in card.dossier_standards)
    prov_parts = [
        '<details class="provenance-details" data-section="provenance">',
        "<summary>Cryptographic provenance &amp; audit hashes</summary>",
        '<div class="wb-prov-body">',
        '<dl class="kv">'
        f"<dt>Finding package</dt><dd><code>{esc_line(card.finding_package_id)}</code></dd>"
        f"<dt>Claim ID</dt><dd><code>{esc_line(card.claim_id)}</code></dd>"
        f"<dt>Adjudication ID</dt><dd><code>{esc_line(card.adjudication_id)}</code></dd>"
        f"<dt>Finding SHA-256</dt><dd><code>{esc_line(card.finding_sha256)}</code></dd>"
        + (
            f'<dt>Certified dossier</dt><dd><a href="{esc_line(card.dossier_html_href)}"><code>{esc_line(card.dossier_id)}</code></a></dd>'
            if card.dossier_html_href
            else f"<dt>Certified dossier</dt><dd><code>{esc_line(card.dossier_id)}</code></dd>"
        )
        + f"<dt>Review lane</dt><dd><code>{esc_line(card.lane)}</code></dd>"
        f"{std_rows}"
        "</dl>",
    ]
    if card.refs:
        prov_parts.append('<div class="sub-label">Cited evidence relations &amp; retrieval receipts</div>')
        for ref in card.refs:
            prov_parts.append(
                f'<p class="para">{esc_line(ref.label)}: <code>{esc_line(ref.relation_id)}</code>; '
                f"predicate {esc_line(_words(ref.predicate))}; {esc_line(ref.attribution)}. "
                f"{esc_line(ref.source)} Content SHA-256 <code>{esc_line(ref.content_sha256)}</code>; "
                f"retrieval receipt SHA-256 <code>{esc_line(ref.receipt_sha256)}</code>.</p>"
            )
    else:
        prov_parts.append('<p class="para muted">No retained predicate citation was supplied.</p>')
    for sline in card.provider_score_lines:
        prov_parts.append(f'<p class="para muted">{esc_line(sline)}</p>')
    for bline in card.decision_basis_lines:
        prov_parts.append(f'<p class="para muted">{esc_line(bline)}</p>')
    prov_parts.append("</div></details>")

    return (
        f'<article class="finding-card" id="card-{esc_line(card.rank_id)}" '
        f'data-severity="{esc_line(card.severity)}" '
        f'data-state="{esc_line(card.state)}" '
        f'data-cwe="{esc_line(cwe_attr)}" '
        f'data-file="{esc_line(card.primary_file)}" '
        f'data-component="{esc_line(card.component)}" '
        f'data-file-tokens="{esc_line(file_tokens)}" '
        f'data-fix-poc="{esc_line(fix_poc_attr)}" '
        f'data-claim-id="{esc_line(card.claim_id)}" '
        f'data-package-id="{esc_line(card.finding_package_id)}" '
        f'data-search="{esc_line(search_blob)}">'
        f"{header_html}"
        f'{"".join(rc_parts)}'
        f'{"".join(cf_parts)}'
        f'{"".join(rep_parts)}'
        f'{"".join(rem_parts)}'
        f'{"".join(tm_parts)}'
        f'{"".join(prov_parts)}'
        "</article>"
    )


def _render_radar_tracker_workbench_html(radar: Mapping[str, Any]) -> str:
    raw_axes = radar.get("axes")
    if not isinstance(raw_axes, Sequence) or isinstance(raw_axes, (str, bytes)) or len(raw_axes) < 3:
        return ""
    axes: list[RadarAxis] = []
    vc_vals: list[float | None] = []
    vc_disps: list[str] = []
    conf_counts: list[int] = []
    hc_counts: list[int] = []
    legend: list[RadarLegendRow] = []
    for idx, entry in enumerate(raw_axes[:12]):
        if not isinstance(entry, Mapping):
            continue
        key = _wb_clean(entry.get("key") or f"D{idx + 1}")
        lbl = _wb_clean(entry.get("label") or key)
        axes.append(RadarAxis(label=lbl, key=key))
        smap = entry.get("series") if isinstance(entry.get("series"), Mapping) else {}
        vc = smap.get("verified_coverage") if isinstance(smap.get("verified_coverage"), Mapping) else {}
        chc = smap.get("confirmed_high_critical") if isinstance(smap.get("confirmed_high_critical"), Mapping) else {}
        vc_sc = vc.get("score")
        if isinstance(vc_sc, (int, float)) and not isinstance(vc_sc, bool):
            norm_vc = max(0.0, min(1.0, float(vc_sc) / 100.0 if float(vc_sc) > 1.0 else float(vc_sc)))
            vc_vals.append(norm_vc)
            vc_disps.append(f"{round(norm_vc * 100)}%")
        else:
            vc_vals.append(None)
            vc_disps.append("N/A (unverified gap)")
        all_c = chc.get("all_confirmed_count", 0)
        hc_c = chc.get("raw_count", 0)
        conf_counts.append(int(all_c) if isinstance(all_c, int) and not isinstance(all_c, bool) else 0)
        hc_counts.append(int(hc_c) if isinstance(hc_c, int) and not isinstance(hc_c, bool) else 0)
        legend.append(RadarLegendRow(
            kind="axis",
            key=key,
            label=lbl,
            meaning=_wb_clean(entry.get("coverage_status") or "unverified_gap"),
        ))
    if len(axes) < 3:
        return ""
    max_conf = max(conf_counts, default=0)
    conf_vals = tuple(round(c / max_conf, 4) if max_conf > 0 else 0.0 for c in conf_counts)
    conf_disps = tuple(f"{c} confirmed ({hc} H/C)" for c, hc in zip(conf_counts, hc_counts))
    series_list = [
        RadarSeries(
            label="Confirmed Findings (Normalized)",
            tone="contradicted" if max_conf > 0 else "insufficient_evidence",
            values=conf_vals,
            displays=conf_disps,
        ),
    ]
    if any(v is not None for v in vc_vals):
        series_list.insert(
            0,
            RadarSeries(
                label="Verified Coverage",
                tone="confirmed",
                values=tuple(vc_vals),
                displays=tuple(vc_disps),
            ),
        )
    chart = RadarChart(
        title="12-Axis Security Domain Radar Tracker",
        axes=tuple(axes),
        series=tuple(series_list),
        scale_note="Normalized [0.0, 1.0] confirmed findings per security domain; unmeasured coverage remains N/A (Unverified Coverage Gap \u2014 zero findings never establish cleanliness).",
        caption="Gate-certified 12-axis security domain distribution.",
        legend=tuple(legend),
    )
    rendered_chart = _radar_chart(chart)
    svg_match = re.search(r"<svg\b[^>]*>.*?</svg>", rendered_chart, flags=re.DOTALL)
    if svg_match is None:
        return ""
    raw_svg = svg_match.group(0)
    if 'xmlns=' not in raw_svg:
        raw_svg = raw_svg.replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ', 1)
    b64_svg = base64.b64encode(raw_svg.encode("utf-8")).decode("ascii")
    img_tag = f'<img class="dfd-svg radar-img" src="data:image/svg+xml;base64,{b64_svg}" alt="{esc_line(chart.title)}"/>'
    swatches_match = re.search(r'<div class="radar-series-key">.*?</div>', rendered_chart, flags=re.DOTALL)
    swatches_html = swatches_match.group(0) if swatches_match else ""
    return (
        '<section class="chart-card" id="radar-tracker-chart">'
        f'<div class="chart-head"><h4>{esc_line(chart.title)}</h4><span class="chart-unit">{len(axes)}-axis radar</span></div>'
        f'<div class="radar-wrap"><div class="radar-svg-box">{img_tag}</div></div>'
        f"{swatches_html}"
        f'<p class="note">{esc_line(chart.scale_note)}</p>'
        "</section>"
    )


def _render_coverage_blocks_html(coverage_blocks: Sequence[Any], radar: Mapping[str, Any]) -> str:
    parts: list[str] = []
    radar_img_html = _render_radar_tracker_workbench_html(radar)
    inserted_radar = False
    for b in coverage_blocks:
        if isinstance(b, Box) and b.title == "Accepted coverage":
            if radar_img_html and not inserted_radar:
                parts.append(radar_img_html)
                inserted_radar = True
            rendered_box = _block(b)
            gap_prefix = '<p class="para">Recorded gap identifiers: '
            if gap_prefix in rendered_box:
                before_p, rest_p = rendered_box.split(gap_prefix, 1)
                if "</p>" in rest_p:
                    gap_body, after_p = rest_p.split("</p>", 1)
                    gap_tokens = [tok.strip() for tok in gap_body.split(",") if tok.strip()]
                    if len(gap_tokens) > 8:
                        rendered_box = (
                            f"{before_p}"
                            f'<details class="inner"><summary>Recorded gap identifiers ({len(gap_tokens)})</summary>'
                            f"{gap_prefix}{gap_body}</p></details>"
                            f"{after_p}"
                        )
            parts.append(rendered_box)
        else:
            rendered = _block(b)
            if rendered:
                parts.append(rendered)
    return "\n".join(parts)


def _render_reference_blocks_html(
    reference_blocks: Sequence[Any],
    dossier_links: Mapping[str, str],
) -> str:
    parts: list[str] = []
    for b in reference_blocks:
        if isinstance(b, Box) and b.title == "Accepted artifact bindings":
            top_items = []
            dossier_items: list[str] = []
            current_dossier_href = ""
            dossier_count = 0
            for it in b.items:
                if isinstance(it, Para) and it.text.startswith("Dossier "):
                    dossier_count += 1
                    did = it.text.split(":", 1)[0].removeprefix("Dossier ").strip()
                    current_dossier_href = dossier_links.get(did, "")
                    if current_dossier_href:
                        dossier_items.append(
                            f'<p class="para">Dossier <a href="{esc_line(current_dossier_href)}">'
                            f'<code>{esc_line(did)}</code></a>:{esc(it.text.split(":", 1)[1])}</p>'
                        )
                    else:
                        dossier_items.append(f'<p class="para">{esc(it.text)}</p>')
                elif dossier_count > 0 and isinstance(it, Para) and not it.text.startswith(("Protected dossier references", "Renderer family:")):
                    if it.text.startswith("html: ") and current_dossier_href:
                        dossier_items.append(
                            f'<p class="para"><a href="{esc_line(current_dossier_href)}">{esc(it.text)}</a></p>'
                        )
                    else:
                        cls = "para muted" if it.muted else "para"
                        dossier_items.append(f'<p class="{cls}">{esc(it.text)}</p>')
                else:
                    top_items.append(it)
            rebuilt = Box(b.kind, b.title, meta=b.meta, badges=b.badges, items=tuple(top_items), chip=b.chip)
            box_html = _block(rebuilt)
            if dossier_items:
                collapsed_dossiers = (
                    f'<details class="inner"><summary>Certified dossier bindings ({dossier_count} dossiers)</summary>'
                    + "".join(dossier_items)
                    + "</details>"
                )
                if box_html.endswith("</div></section>"):
                    box_html = box_html[:-len("</div></section>")] + collapsed_dossiers + "</div></section>"
                else:
                    box_html += collapsed_dossiers
            parts.append(box_html)
        else:
            rendered = _block(b)
            if rendered:
                parts.append(rendered)
    return "\n".join(parts)


def render_workbench_html(
    report: Mapping[str, Any],
    dossiers: Sequence[Any] = (),
    *,
    title: str,
    subtitle: str,
    renderer: str = WORKBENCH_RENDERER,
    not_clean_notice: str,
    ordered_confirmed: Sequence[tuple[Mapping[str, Any], str, str]],
    summary_blocks: Sequence[Any],
    backlog_blocks: Sequence[Any],
    attachment_blocks: Sequence[Any],
    coverage_blocks: Sequence[Any],
    reference_blocks: Sequence[Any],
    unchecked_blocks: Sequence[Any] = (),
    verification_fn: Any,
    classify_fix_fn: Any,
    poc_interp_fn: Any,
    fix_interp_fn: Any,
    status_tones: Mapping[str, str],
    poc_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    remediation_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    claim_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    dossier_links: Mapping[str, str] | None = None,
    companion_links: Mapping[str, str] | None = None,
) -> str:
    """Render the self-contained developer workbench HTML for ``final-report.json``.

    ``unchecked_blocks`` is a section of its own between the confirmed cards and those of the backlog.
    """
    for row in dossiers:
        if row.document is not None and row.document.get("schema") != DOSSIER_SCHEMA:
            raise ValueError(f"unsupported dossier model for {row.dossier_id}")

    funnel = _resolve_workbench_funnel(report)
    radar = report.get("radar_tracker") or build_radar_tracker(report)
    posture = report.get("executive_posture") or build_executive_posture(report, radar)
    cards = _build_card_models(
        report,
        dossiers,
        ordered_confirmed=ordered_confirmed,
        verification_fn=verification_fn,
        classify_fix_fn=classify_fix_fn,
        poc_interp_fn=poc_interp_fn,
        fix_interp_fn=fix_interp_fn,
        poc_metadata=poc_metadata,
        remediation_metadata=remediation_metadata,
        claim_metadata=claim_metadata,
        dossier_links=dossier_links,
    )

    run_id = clean(report.get("run_id") or "unknown")
    status_obj = report.get("status") if isinstance(report.get("status"), Mapping) else {}
    rev_status = clean(status_obj.get("review") or "UNKNOWN")
    pub_status = clean(status_obj.get("publication") or "UNKNOWN")
    raw_tone = status_tones.get(rev_status, "unresolved")
    status_tone = raw_tone if raw_tone in VERDICT_COLOR else "unresolved"
    ledger_head = clean((report.get("provenance") or {}).get("ledger_head_sha256") or "unavailable")
    release_readiness = clean(posture.get("release_readiness") or "UNKNOWN")
    wb_build_mode = clean(funnel.get("build_mode") or "enabled")
    wb_context_cond = clean(
        funnel.get("context_condition")
        or ("source_only" if wb_build_mode == "disabled" else "build_context")
    )
    build_mode_dd = (
        f'<span class="fc-pill warn" data-build-mode="disabled">Build Mode: Source-Only (--no-build)</span> '
        f'<span class="muted">(<code>{esc_line(wb_context_cond)}</code>)</span>'
        if wb_build_mode == "disabled"
        else f'<span class="fc-pill ok" data-build-mode="enabled">Build Mode: Enabled</span> '
             f'<span class="muted">(<code>{esc_line(wb_context_cond)}</code>)</span>'
    )

    toc_items = [
        ("effectiveness-funnel", "Effectiveness, cost & loss funnel"),
        ("summary", "Scope and summary"),
        ("findings", f"Developer workbench findings ({len(cards)})"),
        ("backlog", "Verification backlog and withheld packages"),
        ("attachments", "Related analysis and validation"),
        ("limitations", "Coverage and limitations"),
        ("provenance", "References and provenance"),
    ]
    apart_cards = [card for card in cards if card.set_apart]
    main_cards = [card for card in cards if not card.set_apart]
    if apart_cards:
        toc_items[2:3] = [("findings", f"Developer workbench findings ({len(main_cards)})"),
                          ("lean-refuted", f"{LEAN_SECTION} ({len(apart_cards)})")]
    confirmed_cards, backlog_cards = main_cards, []
    if unchecked_blocks:
        at = next(index for index, (anchor, _label) in enumerate(toc_items) if anchor == "findings") + 1
        toc_items.insert(at, (unchecked_blocks[0].anchor, unchecked_blocks[0].text))
        confirmed_cards = [card for card in main_cards if card.rank_id.startswith("F")]
        backlog_cards = [card for card in main_cards if not card.rank_id.startswith("F")]
    toc_html = "".join(
        f'<li class="l1"><a href="#{esc_line(anchor)}">{esc_line(lbl)}</a></li>'
        for anchor, lbl in toc_items
    )

    cards_html = (
        _scrub_html_redactions("\n".join(_render_card_html(c) for c in confirmed_cards))
        if confirmed_cards
        else (
            '<div class="wb-empty" data-empty-findings="true">'
            + (esc_line(NONE_LEFT) if apart_cards else
               f"No confirmed {'' if unchecked_blocks else 'or verification-backlog '}findings recorded. "
               f"{esc_line(not_clean_notice)}")
            + "</div>"
        )
    )
    apart_html = (
        f'<h2 class="l1" id="lean-refuted">{LEAN_SECTION}</h2>\n<div class="wb-cards">'
        + _scrub_html_redactions("\n".join(_render_card_html(c) for c in apart_cards)) + "</div>"
        if apart_cards else ""
    )

    unchecked_html = _scrub_html_redactions("\n".join(filter(None, (_block(b) for b in unchecked_blocks))))
    if backlog_cards:
        unchecked_html += ('\n<h2 class="l1" id="backlog-findings">Verification backlog findings</h2>\n<div class="wb-cards">'
                           + _scrub_html_redactions("\n".join(_render_card_html(c) for c in backlog_cards)) + "</div>")

    pre_coverage_html = "\n".join(
        filter(
            None,
            (
                _block(b)
                for group in (backlog_blocks, attachment_blocks)
                for b in group
            ),
        )
    )
    cov_blocks_html = _render_coverage_blocks_html(coverage_blocks, radar)
    tail_blocks_html = _scrub_html_redactions("\n".join(filter(None, (pre_coverage_html, cov_blocks_html))))
    ref_blocks_html = _scrub_html_redactions(_render_reference_blocks_html(reference_blocks, dossier_links or {}))
    summary_blocks_html = _scrub_html_redactions("\n".join(filter(None, (_block(b) for b in summary_blocks))))

    default_companions: dict[str, str] = {
        "Candidate A (Brief)": "executive-report-candidate-a.html",
        "Candidate B (Matrix)": "executive-report-candidate-b.html",
        "Candidate C (Funnel)": "executive-report-candidate-c.html",
        "Verifier Leads Tracker": "verifier-leads-tracker.html",
        "Critical SAST Tracker": "critical-sast-tracker.html",
        "Hunt & Blind Vulns Tracker": "hunt-and-blind-vulns-tracker.html",
        "Markdown Report": "final-report.md",
    }
    if isinstance(companion_links, Mapping):
        default_companions.update({str(k): str(v) for k, v in companion_links.items() if k and v})
    nav_links_html = (
        '<div class="wb-nav-links" aria-label="Companion reports and trackers">'
        + "".join(
            f'<a class="wb-nav-link" href="{esc_line(href)}">{esc_line(lbl)}</a>'
            for lbl, href in default_companions.items()
        )
        + "</div>"
    )

    full_css = base_css() + "\n" + WORKBENCH_CSS
    doc_title = f"{title} {run_id}"

    return "\n".join([
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{_esc_csp_attr(WORKBENCH_CSP)}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta name="generator" content="{esc_line(renderer)}">',
        f"<title>{esc_line(doc_title)}</title>",
        f"<style>{full_css}</style>",
        "</head>",
        '<body><div class="page">',
        '<header class="cover">',
        '<div class="eyebrow">appsec-review &middot; interactive developer workbench</div>',
        f"<h1>{esc_line(title)}</h1>",
        f'<div class="sub">{esc_line(subtitle)}</div>',
        '<dl class="meta-grid">',
        f"<dt>Run</dt><dd><code>{esc_line(run_id)}</code></dd>",
        f"<dt>Status</dt><dd>{_badge(status_tone, rev_status.upper().replace('_', ' '))} "
        f'<span class="muted">({esc_line(pub_status)} &middot; {esc_line(release_readiness)})</span></dd>',
        f"<dt>Build Mode</dt><dd>{build_mode_dd}</dd>",
        f"<dt>Renderer</dt><dd><code>{esc_line(renderer)}</code></dd>",
        f'<dt>Ledger head</dt><dd><details class="inner"><summary>Show ledger SHA-256</summary>'
        f"<code>{esc_line(ledger_head)}</code></details></dd>",
        "</dl>",
        f'<nav class="toc" aria-label="Contents"><div class="eyebrow">Contents</div><ol>{toc_html}</ol></nav>',
        nav_links_html,
        "</header>",
        "<main>",
        _render_truncation_banner_html(funnel),
        _render_funnel_dashboard_html(funnel),
        summary_blocks_html,
        '<h2 class="l1" id="findings">Developer workbench findings</h2>',
        '<p class="hsub">Filter by severity, verification state, CWE, file/component, or fix/PoC status. '
        "All cards remain in semantic HTML for offline, print, and no-JS inspection.</p>",
        _render_toolbar_html(cards),
        '<div id="wb-empty-filter" class="wb-empty" hidden>No findings match the active search or filter criteria.</div>',
        f'<div class="wb-cards" id="wb-cards">{cards_html}</div>',
        *(part for part in (unchecked_html, apart_html) if part),
        tail_blocks_html,
        '<details class="provenance-details wb-global-provenance" open>'
        "<summary>Run-level artifact bindings &amp; certified dossier references</summary>"
        f"{ref_blocks_html}"
        "</details>",
        "</main>",
        "</div>",
        f"<script>{WORKBENCH_SCRIPT}</script>",
        "</body>",
        "</html>",
        "",
    ])


__all__ = [
    "WORKBENCH_CSP",
    "WORKBENCH_RENDERER",
    "WORKBENCH_SCRIPT",
    "WORKBENCH_SCRIPT_SHA256_B64",
    "render_workbench_html",
]
