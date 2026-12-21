"""Production renderer for Artifact #6: Lean 4 Formalization & Finding Verification Scorecard.

Generates a completely self-contained, zero-external-URL interactive HTML report
uniting Baseline ``formalization/`` Audit, ``check-sources.sh`` SHA-256 Excerpt Pins,
Findings vs. Formalization Crossover Analysis, Formalization Expansion ROI Backlog,
Side-by-Side Target C++ vs. Generated Lean 4 Inspector, and ``tool-lean`` / LLM
Fault-Barrier Telemetry.

Public entrypoint:
    render_lean_verification_html(lean_bundle: Mapping[str, Any]) -> str
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any

from ._common import PALETTE, esc, esc_json_script, fmt_dur, fmt_int, fmt_tokens
from ._run_extractor import SEV_COLORS

_URL_SCHEME_RE = re.compile(r"(?i)(https?)://")
_REDACTED_RE = re.compile(r"<redacted:[^>]*>", re.IGNORECASE)
_DUP_CWE_RE = re.compile(r"\((CWE-\d+)\)\s*\(\1\)")
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{3,8}$")

VERDICT_META: dict[str, dict[str, str]] = {
    "corroborated_by_counterexample": {
        "filter": "counterexample",
        "short": "Counterexample Witness",
        "badge": "COUNTEREXAMPLE_CHECKED",
        "badge_cls": "badge-red",
        "color": PALETTE["red"],
    },
    "refuted_by_proof": {
        "filter": "refuted",
        "short": "Kernel Proof Refuted",
        "badge": "SOURCE_PROPERTY_PROVEN",
        "badge_cls": "badge-green",
        "color": PALETTE["green"],
    },
    "model_proven_correspondence_assumed": {
        "filter": "model_proven",
        "short": "Model Proven (Assumed)",
        "badge": "MODEL_PROVEN · ASSUMED",
        "badge_cls": "badge-teal",
        "color": PALETTE["teal"],
    },
    "inconclusive": {
        "filter": "inconclusive",
        "short": "Inconclusive",
        "badge": "INCONCLUSIVE",
        "badge_cls": "badge-amber",
        "color": PALETTE["amber"],
    },
    "unmodeled_scope": {
        "filter": "unmodeled",
        "short": "Unmodeled Scope",
        "badge": "UNMODELED_SCOPE",
        "badge_cls": "badge-slate",
        "color": PALETTE["slate_muted"],
    },
}


def _scrub_text(val: Any, default: str = "") -> str:
    if val is None or isinstance(val, (Mapping, list, tuple)):
        return default
    text = _REDACTED_RE.sub("[REDACTED]", str(val))
    text = _URL_SCHEME_RE.sub(r"\1 [scheme] ", text)
    return _DUP_CWE_RE.sub(r"(\1)", text)


def _esc_clean(val: Any, default: str = "") -> str:
    return esc(_scrub_text(val, default))


def _esc_code(val: Any) -> str:
    """Escape code blocks preserving exact syntax while scrubbing redaction placeholders."""
    if val is None:
        return ""
    cleaned = _REDACTED_RE.sub("[REDACTED]", str(val))
    cleaned = _URL_SCHEME_RE.sub(r"\1://", cleaned)
    return esc(cleaned)


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _safe_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return list(val)
    if isinstance(val, tuple):
        return list(val)
    return []


def _safe_color(val: Any, fallback: str) -> str:
    s = str(val or "").strip()
    return s if _HEX_COLOR_RE.fullmatch(s) else fallback


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely inside ``<script type="application/json">`` with zero breakout risk."""
    raw = esc_json_script(obj)
    raw = _REDACTED_RE.sub("[REDACTED]", raw)
    raw = raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return _URL_SCHEME_RE.sub(r"\1:\\/\\/", raw)


def _job_status_badge_cls(status: str) -> str:
    st = status.strip().upper()
    if st == "SUCCEEDED":
        return "badge-green"
    if st == "COMPLETED_WITH_GAPS":
        return "badge-amber"
    if st in {"PENDING", "RUNNING", "STARTED"}:
        return "badge-sky"
    if st == "NOT_APPLICABLE":
        return "badge-slate"
    return "badge-red"


def _correspondence_badge_cls(corr: str) -> str:
    c = corr.strip().upper()
    if c == "EXCERPT_SHA256_VERIFIED":
        return "badge-green"
    if c == "SOURCE_CORRESPONDENCE_ASSUMED":
        return "badge-teal"
    if c == "EXCERPT_MISMATCH":
        return "badge-red"
    return "badge-slate"


def _proof_badge_cls(strength: str) -> str:
    s = strength.strip().upper()
    if s == "COUNTEREXAMPLE_CHECKED":
        return "badge-red"
    if s == "SOURCE_PROPERTY_PROVEN":
        return "badge-green"
    if s == "MODEL_PROVEN":
        return "badge-teal"
    return "badge-slate"


def _build_crossover_svg(
    summary: Mapping[str, Any],
    by_cov: Mapping[str, Mapping[str, Any]],
) -> str:
    """Build dual stacked-bar SVG comparing coverage stratification and Lean verification outcomes."""
    W, H = 1120, 236
    x0 = 20.0
    bar_w = float(W - 40)

    cov_segments = [
        ("whole_value_model", "Whole-Value Model", _safe_int((by_cov.get("whole_value_model") or {}).get("total")), PALETTE["green"]),
        ("projection", "Partial Projection", _safe_int((by_cov.get("projection") or {}).get("total")), PALETTE["teal"]),
        ("Excluded", "Excluded (coverage.md)", _safe_int((by_cov.get("Excluded") or {}).get("total")), PALETTE["amber"]),
        ("Unsupported", "Unsupported", _safe_int((by_cov.get("Unsupported") or {}).get("total")), PALETTE["purple"]),
        ("outside_formalization_tree", "Outside Formalization Tree", _safe_int((by_cov.get("outside_formalization_tree") or {}).get("total")), PALETTE["slate_muted"]),
    ]
    cov_total = sum(c for _k, _l, c, _col in cov_segments)
    cov_denom = max(1, cov_total)

    modeled_findings = cov_segments[0][2] + cov_segments[1][2]
    modeled_pct = (100.0 * modeled_findings / cov_total) if cov_total > 0 else 0.0

    parts: list[str] = [
        f'<svg id="lean-crossover-svg" viewBox="0 0 {W} {H}" width="100%" '
        'role="img" aria-label="Pipeline Findings vs. Lean 4 Formalization Coverage and Verification Outcomes">',
        "<title>Pipeline Findings Stratified by formalization/coverage.md Fidelity and Lean 4 Kernel Verdicts</title>",
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="8" class="svg-card-bg" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1"/>',
        f'<text x="{x0:.0f}" y="24" font-family="ui-monospace, monospace" font-size="11" font-weight="700" class="svg-ink" fill="#0F172A">'
        f"A. PIPELINE FINDINGS ACROSS FORMALIZATION COVERAGE TIERS (N = {cov_total} TOTAL UNIFIED RECORDS)</text>",
        f'<text x="{W - 20}" y="24" text-anchor="end" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" fill="#0F766E">'
        f"IN MODELED FILES: {modeled_findings} ({modeled_pct:.1f}%)</text>",
    ]

    by1, bh1 = 34.0, 30.0
    if cov_total == 0:
        parts.append(
            f'<rect x="{x0:.1f}" y="{by1:.1f}" width="{bar_w:.1f}" height="{bh1:.1f}" rx="4" fill="#F1F5F9" stroke="#CBD5E1" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x0 + bar_w / 2:.1f}" y="{by1 + 19:.1f}" text-anchor="middle" '
            'font-family="ui-monospace, monospace" font-size="10.5" font-weight="700" fill="#64748B">'
            "No pipeline findings recorded for this run yet</text>"
        )
    else:
        cx = x0
        for _key, lbl, cnt, col in cov_segments:
            if cnt <= 0:
                continue
            pct = 100.0 * cnt / cov_denom
            sw = (cnt / cov_denom) * bar_w
            parts.append(
                f'<rect x="{cx:.1f}" y="{by1:.1f}" width="{max(2.0, sw - 2.0):.1f}" height="{bh1:.1f}" rx="3.5" fill="{col}">'
                f"<title>{esc(lbl)}: {cnt} ({pct:.1f}%)</title></rect>"
            )
            if sw >= 150:
                parts.append(
                    f'<text x="{cx + sw / 2:.1f}" y="{by1 + 19:.1f}" text-anchor="middle" '
                    'font-family="ui-monospace, monospace" font-size="10" font-weight="700" fill="#FFFFFF">'
                    f"{esc(lbl)}: {cnt} ({pct:.1f}%)</text>"
                )
            elif sw >= 44:
                parts.append(
                    f'<text x="{cx + sw / 2:.1f}" y="{by1 + 19:.1f}" text-anchor="middle" '
                    'font-family="ui-monospace, monospace" font-size="10" font-weight="700" fill="#FFFFFF">'
                    f"{cnt}</text>"
                )
            cx += sw

    for idx, (_key, lbl, cnt, col) in enumerate(cov_segments):
        lx = 20 + idx * 216
        pct = (100.0 * cnt / cov_total) if cov_total > 0 else 0.0
        parts.append(f'<rect x="{lx}" y="76" width="9" height="9" rx="2" fill="{col}"/>')
        parts.append(
            f'<text x="{lx + 14}" y="84" font-family="ui-monospace, monospace" font-size="9.8" font-weight="700" class="svg-ink" fill="#0F172A">'
            f"{esc(lbl)}</text>"
        )
        parts.append(
            f'<text x="{lx + 14}" y="98" font-family="ui-monospace, monospace" font-size="9.4" fill="#64748B">'
            f"{cnt} ({pct:.1f}%)</text>"
        )

    parts.append(f'<line x1="20" y1="112" x2="{W - 20}" y2="112" stroke="#E2E8F0" stroke-width="1"/>')

    ver_segments = [
        ("counterexample", "Counterexample Witness", _safe_int(summary.get("corroborated_count")), PALETTE["red"]),
        ("refuted", "Kernel Proof Refuted", _safe_int(summary.get("refuted_source_proven_count")), PALETTE["green"]),
        ("model_proven", "Model Proven (Assumed)", _safe_int(summary.get("model_proven_assumed_count")), PALETTE["teal"]),
        ("inconclusive", "Inconclusive", _safe_int(summary.get("inconclusive_count")), PALETTE["amber"]),
        ("unmodeled", "Unmodeled Scope", _safe_int(summary.get("unmodeled_count")), PALETTE["slate_muted"]),
    ]
    ver_total = sum(c for _k, _l, c, _col in ver_segments)
    ver_denom = max(1, ver_total)
    v_job_st = str(summary.get("verification_job_status") or "NOT_APPLICABLE")

    parts.append(
        f'<text x="{x0:.0f}" y="133" font-family="ui-monospace, monospace" font-size="11" font-weight="700" class="svg-ink" fill="#0F172A">'
        f"B. LEAN 4 KERNEL FINDING VERIFICATION OUTCOMES (N = {ver_total} VETTED CANDIDATES · STATUS: {esc(v_job_st)})</text>"
    )
    parts.append(
        f'<text x="{W - 20}" y="133" text-anchor="end" font-family="ui-monospace, monospace" font-size="10.2" font-weight="700" fill="#0369A1">'
        f"BASELINE EXCERPTS: {_safe_int(summary.get('excerpts_matched'))}/{_safe_int(summary.get('excerpts_total'))} · "
        f"THEOREMS AUDITED: {_safe_int(summary.get('declarations_audited'))}</text>"
    )

    by2, bh2 = 143.0, 30.0
    if ver_total == 0:
        empty_msg = (
            "job_lean_finding_verification is PENDING (awaiting upstream AI review settlement)"
            if v_job_st == "PENDING"
            else "No forked Lean finding verification candidates recorded (NOT_APPLICABLE or 0 candidates)"
        )
        parts.append(
            f'<rect x="{x0:.1f}" y="{by2:.1f}" width="{bar_w:.1f}" height="{bh2:.1f}" rx="4" fill="#F1F5F9" stroke="#CBD5E1" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x0 + bar_w / 2:.1f}" y="{by2 + 19:.1f}" text-anchor="middle" '
            'font-family="ui-monospace, monospace" font-size="10.2" font-weight="700" fill="#64748B">'
            f"{esc(empty_msg)}</text>"
        )
    else:
        cx2 = x0
        for fkey, lbl, cnt, col in ver_segments:
            if cnt <= 0:
                continue
            pct = 100.0 * cnt / ver_denom
            sw = (cnt / ver_denom) * bar_w
            parts.append(f'<g class="svg-lean-seg" data-select-filter="{fkey}" style="cursor:pointer;">')
            parts.append(
                f'<rect x="{cx2:.1f}" y="{by2:.1f}" width="{max(2.0, sw - 2.0):.1f}" height="{bh2:.1f}" rx="3.5" fill="{col}">'
                f"<title>{esc(lbl)}: {cnt} ({pct:.1f}%) — click to filter §03 Inspector</title></rect>"
            )
            if sw >= 160:
                parts.append(
                    f'<text x="{cx2 + sw / 2:.1f}" y="{by2 + 19:.1f}" text-anchor="middle" '
                    'font-family="ui-monospace, monospace" font-size="9.8" font-weight="700" fill="#FFFFFF">'
                    f"{esc(lbl)}: {cnt} ({pct:.1f}%)</text>"
                )
            elif sw >= 44:
                parts.append(
                    f'<text x="{cx2 + sw / 2:.1f}" y="{by2 + 19:.1f}" text-anchor="middle" '
                    'font-family="ui-monospace, monospace" font-size="10" font-weight="700" fill="#FFFFFF">'
                    f"{cnt}</text>"
                )
            parts.append("</g>")
            cx2 += sw

    for idx, (fkey, lbl, cnt, col) in enumerate(ver_segments):
        lx = 20 + idx * 216
        pct = (100.0 * cnt / ver_total) if ver_total > 0 else 0.0
        parts.append(f'<g class="svg-lean-seg" data-select-filter="{fkey}" style="cursor:pointer;">')
        parts.append(f'<rect x="{lx}" y="185" width="9" height="9" rx="2" fill="{col}"/>')
        parts.append(
            f'<text x="{lx + 14}" y="193" font-family="ui-monospace, monospace" font-size="9.8" font-weight="700" class="svg-ink" fill="#0F172A">'
            f"{esc(lbl)}</text>"
        )
        parts.append(
            f'<text x="{lx + 14}" y="207" font-family="ui-monospace, monospace" font-size="9.4" fill="#64748B">'
            f"{cnt} ({pct:.1f}%)</text>"
        )
        parts.append("</g>")

    parts.append(
        '<text x="20" y="226" font-family="ui-monospace, monospace" font-size="9.2" fill="#64748B">'
        "Click any Lean Outcome segment above or Filter Pill in §03 to filter the Side-by-Side C++ &amp; Lean 4 Inspector.</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


_LEAN_REPORT_CSS = r"""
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
  --teal-tint: #F0FDFA;
  --green: #15803D;
  --green-tint: #F0FDF4;
  --amber: #B45309;
  --amber-tint: #FFFBEB;
  --red: #B91C1C;
  --red-tint: #FEF2F2;
  --purple: #6D28D9;
  --purple-tint: #F5F3FF;
  --sky: #0369A1;
  --sky-tint: #F0F9FF;
  --cobalt: #1D4ED8;
  --cobalt-tint: #EFF6FF;
  --code-bg: #0F172A;
  --code-hdr: #1E293B;
  --code-ink: #E2E8F0;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}

html[data-theme="dark"] {
  --bg: #0B1120;
  --surface: #111827;
  --surface-alt: #1E293B;
  --ink: #F1F5F9;
  --ink-2: #CBD5E1;
  --muted: #94A3B8;
  --rule: #1E293B;
  --border: #334155;
  --teal-tint: rgba(15, 118, 110, 0.22);
  --green-tint: rgba(21, 128, 61, 0.22);
  --amber-tint: rgba(180, 83, 9, 0.22);
  --red-tint: rgba(185, 28, 28, 0.22);
  --purple-tint: rgba(109, 40, 217, 0.22);
  --sky-tint: rgba(3, 105, 161, 0.22);
  --cobalt-tint: rgba(29, 78, 216, 0.22);
}
html[data-theme="dark"] .svg-card-bg { fill: #111827; stroke: #334155; }
html[data-theme="dark"] .svg-ink { fill: #F1F5F9; }
html[data-theme="dark"] code { background: #1E293B; color: #E2E8F0; }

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
  background: var(--surface-alt);
  color: var(--ink);
  padding: 1px 5px;
  border-radius: 4px;
}
.code-pre, .code-pre code {
  background: transparent !important;
  color: var(--code-ink);
  padding: 0;
  border-radius: 0;
  font-size: 11.5px;
  line-height: 1.48;
}

.app-shell {
  max-width: 1720px;
  margin: 0 auto;
  padding: 18px 20px 56px;
  display: grid;
  grid-template-columns: 230px minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}
@media (max-width: 1100px) {
  .app-shell { grid-template-columns: 1fr; }
  .doc-rail { position: static !important; }
}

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
  border: 1px solid #5EEAD4;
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
.rail-nav { display: flex; flex-direction: column; gap: 3px; }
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
}
.rail-link:hover { background: var(--surface-alt); color: var(--ink); }
.rail-num { font-family: var(--font-mono); font-size: 10.5px; color: var(--muted); min-width: 22px; }

.rail-facts {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.rf-row { display: flex; justify-content: space-between; align-items: center; font-size: 11.2px; gap: 6px; }
.rf-k { color: var(--muted); }
.rf-v { font-weight: 700; color: var(--ink); font-family: var(--font-mono); }

.rail-actions {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--rule);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.btn-rail {
  width: 100%;
  padding: 7px 10px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--ink);
  font-family: var(--font-mono);
  font-weight: 700;
  font-size: 11px;
  cursor: pointer;
}
.btn-rail:hover { border-color: var(--teal); }
.btn-rail-primary {
  background: var(--teal);
  border-color: var(--teal);
  color: #FFFFFF;
}
.btn-rail-primary:hover { background: var(--teal-dark); }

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

.hero-card {
  background: linear-gradient(115deg, #0F172A 0%, #1E293B 55%, #115E59 100%);
  color: #F8FAFC;
  border-radius: 14px;
  padding: 22px 24px 18px;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.16);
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
.hero-sub { margin: 7px 0 0; max-width: 1120px; font-size: 13px; color: #CBD5E1; }
.hero-pills { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
.hpill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  font-family: var(--font-mono);
  border: 1px solid rgba(255, 255, 255, 0.22);
  background: rgba(15, 23, 42, 0.5);
  color: #E2E8F0;
}
.state-banner {
  margin-top: 13px;
  padding: 10px 14px;
  border-radius: 8px;
  background: rgba(15, 23, 42, 0.58);
  border: 1px solid rgba(94, 234, 212, 0.35);
  border-left: 4px solid #5EEAD4;
  font-size: 12px;
  color: #E2E8F0;
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-top: 14px;
}
@media (max-width: 1200px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 680px) { .kpi-grid { grid-template-columns: 1fr; } }

.kpi-card {
  background: var(--surface);
  border: 1px solid var(--rule);
  border-top: 3px solid var(--teal);
  border-radius: 10px;
  padding: 12px 14px;
}
.kpi-lbl {
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--muted);
}
.kpi-val {
  font-family: var(--font-mono);
  font-size: 24px;
  font-weight: 800;
  color: var(--ink);
  margin: 4px 0 3px;
  line-height: 1.15;
}
.kpi-sub { font-size: 11.2px; color: var(--muted); }

.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 700;
  font-family: var(--font-mono);
  letter-spacing: 0.02em;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-green { background: var(--green-tint); color: #15803D; border-color: #86EFAC; }
.badge-teal { background: var(--teal-tint); color: #0F766E; border-color: #5EEAD4; }
.badge-purple { background: var(--purple-tint); color: #6D28D9; border-color: #C4B5FD; }
.badge-red { background: var(--red-tint); color: #B91C1C; border-color: #FCA5A5; }
.badge-amber { background: var(--amber-tint); color: #B45309; border-color: #FCD34D; }
.badge-sky { background: var(--sky-tint); color: #0369A1; border-color: #7DD3FC; }
.badge-slate { background: var(--surface-alt); color: var(--muted); border-color: var(--border); }
html[data-theme="dark"] .badge-green { color: #86EFAC; }
html[data-theme="dark"] .badge-teal { color: #5EEAD4; }
html[data-theme="dark"] .badge-purple { color: #C4B5FD; }
html[data-theme="dark"] .badge-red { color: #FCA5A5; }
html[data-theme="dark"] .badge-amber { color: #FCD34D; }
html[data-theme="dark"] .badge-sky { color: #7DD3FC; }

.table-wrap { overflow-x: auto; border: 1px solid var(--rule); border-radius: 8px; margin-top: 10px; }
table.data-tbl {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.2px;
}
table.data-tbl th {
  background: var(--surface-alt);
  color: var(--ink-2);
  font-family: var(--font-mono);
  font-size: 10.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  text-align: left;
  padding: 9px 11px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
table.data-tbl td {
  padding: 8px 11px;
  border-bottom: 1px solid var(--rule);
  vertical-align: top;
  color: var(--ink);
}
table.data-tbl tr:last-child td { border-bottom: none; }
table.data-tbl tr.total-row td {
  background: var(--surface-alt);
  font-weight: 700;
  border-top: 2px solid var(--border);
}
.num-col { text-align: right !important; font-family: var(--font-mono); }

.sub-hdr {
  font-size: 13.5px;
  font-weight: 800;
  color: var(--ink);
  margin: 18px 0 6px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.epistemic-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin-top: 12px;
}
@media (max-width: 980px) { .epistemic-grid { grid-template-columns: 1fr; } }
.ep-card {
  border: 1px solid var(--rule);
  border-radius: 8px;
  padding: 10px 12px;
  background: var(--surface-alt);
  font-size: 12px;
}
.ep-card strong { display: block; margin-bottom: 3px; font-family: var(--font-mono); font-size: 11px; }

.filter-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 10px 12px;
  background: var(--surface-alt);
  border: 1px solid var(--rule);
  border-radius: 9px;
  margin-bottom: 12px;
}
.pill-group { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.fpill {
  padding: 5px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink-2);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  cursor: pointer;
}
.fpill:hover { border-color: var(--teal); color: var(--teal); }
.fpill.active {
  background: var(--teal);
  border-color: var(--teal-dark);
  color: #FFFFFF;
}
.search-box {
  padding: 6px 11px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-family: var(--font-mono);
  font-size: 12px;
  min-width: 250px;
}

details.lean-drawer {
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
  margin-bottom: 10px;
  overflow: hidden;
}
details.lean-drawer > summary {
  list-style: none;
  cursor: pointer;
  padding: 11px 14px;
  background: var(--surface-alt);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  font-weight: 700;
}
details.lean-drawer > summary::-webkit-details-marker { display: none; }
details.lean-drawer[open] > summary { border-bottom: 1px solid var(--rule); }
.drawer-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.drawer-right { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.drawer-body { padding: 14px 16px; display: flex; flex-direction: column; gap: 12px; }

.soundness-strip {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  padding: 8px 11px;
  border-radius: 8px;
  background: var(--surface-alt);
  border: 1px solid var(--rule);
  font-size: 11.5px;
}

.side-by-side {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 12px;
}
@media (max-width: 1080px) { .side-by-side { grid-template-columns: 1fr; } }

.code-pane {
  border-radius: 9px;
  overflow: hidden;
  border: 1px solid #334155;
  background: var(--code-bg);
  display: flex;
  flex-direction: column;
}
.code-pane-hdr {
  background: var(--code-hdr);
  color: #CBD5E1;
  padding: 7px 12px;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  border-bottom: 1px solid #334155;
}
.btn-copy {
  padding: 2px 8px;
  border-radius: 5px;
  border: 1px solid #475569;
  background: #0F172A;
  color: #5EEAD4;
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  cursor: pointer;
}
.btn-copy:hover { background: #115E59; color: #FFFFFF; }
.code-pre {
  margin: 0;
  padding: 11px 13px;
  overflow-x: auto;
  max-height: 430px;
  overflow-y: auto;
  font-family: var(--font-mono);
  white-space: pre;
}

.telem-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}
@media (max-width: 1080px) { .telem-grid { grid-template-columns: 1fr; } }
.telem-card {
  border: 1px solid var(--rule);
  border-radius: 10px;
  padding: 13px 15px;
  background: var(--surface-alt);
}
.telem-card h4 {
  margin: 0 0 8px;
  font-size: 13px;
  font-weight: 800;
  color: var(--ink);
}
.kv-list { display: flex; flex-direction: column; gap: 5px; font-size: 12px; }
.kv-row { display: flex; justify-content: space-between; gap: 10px; border-bottom: 1px dashed var(--rule); padding-bottom: 3px; }
.kv-row:last-child { border-bottom: none; }
.kv-k { color: var(--muted); }
.kv-v { font-family: var(--font-mono); font-weight: 700; color: var(--ink); text-align: right; }

.empty-state {
  padding: 20px;
  border: 1px dashed var(--border);
  border-radius: 10px;
  background: var(--surface-alt);
  color: var(--ink-2);
  font-size: 12.8px;
}
.roi-bar-track {
  width: 96px;
  height: 8px;
  border-radius: 4px;
  background: var(--rule);
  overflow: hidden;
  display: inline-block;
  vertical-align: middle;
  margin-right: 6px;
}
.roi-bar-fill { height: 100%; background: var(--teal); border-radius: 4px; }

@media print {
  .doc-rail, .filter-bar, .btn-copy { display: none !important; }
  .app-shell { grid-template-columns: 1fr; padding: 0; }
  details.lean-drawer { break-inside: avoid; }
}
"""


_LEAN_REPORT_JS = r"""
(function () {
  "use strict";
  var rootEl = document.documentElement;
  var themeBtn = document.getElementById("btn-theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var cur = rootEl.getAttribute("data-theme") || "light";
      var next = cur === "dark" ? "light" : "dark";
      rootEl.setAttribute("data-theme", next);
      themeBtn.textContent = next === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme";
    });
  }

  var printBtn = document.getElementById("btn-print-report");
  if (printBtn) {
    printBtn.addEventListener("click", function () { window.print(); });
  }

  var exportBtn = document.getElementById("btn-export-json");
  if (exportBtn) {
    exportBtn.addEventListener("click", function () {
      var scriptEl = document.getElementById("lean-verification-data");
      if (!scriptEl) return;
      var blob = new Blob([scriptEl.textContent || "{}"], { type: "application/json" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "lean-verification-bundle.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 500);
    });
  }

  // Per-finding inspector filtering & search
  var activeBucket = "all";
  var activeLane = "all";
  var searchQuery = "";
  var drawers = Array.prototype.slice.call(document.querySelectorAll(".lean-finding-drawer"));
  var filterPills = Array.prototype.slice.call(document.querySelectorAll("[data-lean-filter]"));
  var lanePills = Array.prototype.slice.call(document.querySelectorAll("[data-lane-filter]"));
  var searchInput = document.getElementById("lean-inspector-search");
  var visibleCounter = document.getElementById("lean-visible-count");

  function applyInspectorFilters() {
    var shown = 0;
    var q = searchQuery.trim().toLowerCase();
    drawers.forEach(function (el) {
      var b = el.getAttribute("data-bucket") || "";
      var l = el.getAttribute("data-lane") || "";
      var hay = (el.getAttribute("data-search") || "").toLowerCase();
      var okB = (activeBucket === "all" || b === activeBucket);
      var okL = (activeLane === "all" || l === activeLane);
      var okQ = (!q || hay.indexOf(q) !== -1);
      if (okB && okL && okQ) {
        el.classList.remove("hidden");
        shown += 1;
      } else {
        el.classList.add("hidden");
      }
    });
    if (visibleCounter) {
      visibleCounter.textContent = String(shown) + " / " + String(drawers.length) + " shown";
    }
  }

  function setBucketFilter(bucket) {
    activeBucket = bucket || "all";
    filterPills.forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-lean-filter") === activeBucket);
    });
    applyInspectorFilters();
  }

  filterPills.forEach(function (btn) {
    btn.addEventListener("click", function () {
      setBucketFilter(btn.getAttribute("data-lean-filter") || "all");
    });
  });

  lanePills.forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeLane = btn.getAttribute("data-lane-filter") || "all";
      lanePills.forEach(function (b) {
        b.classList.toggle("active", b.getAttribute("data-lane-filter") === activeLane);
      });
      applyInspectorFilters();
    });
  });

  if (searchInput) {
    searchInput.addEventListener("input", function () {
      searchQuery = searchInput.value || "";
      applyInspectorFilters();
    });
  }

  Array.prototype.slice.call(document.querySelectorAll(".svg-lean-seg")).forEach(function (seg) {
    seg.addEventListener("click", function () {
      var f = seg.getAttribute("data-select-filter") || "all";
      setBucketFilter(f);
      var sec = document.getElementById("sec-inspector");
      if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  var expAllBtn = document.getElementById("btn-expand-all");
  var colAllBtn = document.getElementById("btn-collapse-all");
  if (expAllBtn) {
    expAllBtn.addEventListener("click", function () {
      drawers.forEach(function (d) { if (!d.classList.contains("hidden")) d.open = true; });
    });
  }
  if (colAllBtn) {
    colAllBtn.addEventListener("click", function () {
      drawers.forEach(function (d) { d.open = false; });
    });
  }

  // ROI Backlog quick filter
  var roiPills = Array.prototype.slice.call(document.querySelectorAll("[data-roi-filter]"));
  var roiRows = Array.prototype.slice.call(document.querySelectorAll(".roi-row"));
  roiPills.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var mode = btn.getAttribute("data-roi-filter") || "all";
      roiPills.forEach(function (b) { b.classList.toggle("active", b === btn); });
      roiRows.forEach(function (tr) {
        var isCpp = tr.getAttribute("data-cpp") === "1";
        var fid = tr.getAttribute("data-fidelity") || "";
        var cov = tr.getAttribute("data-cov") || "";
        var hasF = parseInt(tr.getAttribute("data-actionable") || "0", 10) > 0;
        var show = true;
        if (mode === "cpp") show = isCpp;
        else if (mode === "projection") show = (fid === "projection");
        else if (mode === "unmodeled") show = (cov === "Excluded" || cov === "Unsupported" || cov === "Unlisted");
        else if (mode === "findings") show = hasF;
        tr.classList.toggle("hidden", !show);
      });
    });
  });

  // Copy buttons for C++ excerpts & .lean modules
  Array.prototype.slice.call(document.querySelectorAll("[data-copy-target]")).forEach(function (btn) {
    btn.addEventListener("click", function () {
      var id = btn.getAttribute("data-copy-target");
      var pre = id ? document.getElementById(id) : null;
      if (!pre || !navigator.clipboard) return;
      var orig = btn.textContent;
      navigator.clipboard.writeText(pre.textContent || "").then(function () {
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = orig; }, 1200);
      });
    });
  });
})();
"""


def _render_inspector_drawer(item: Mapping[str, Any], idx: int) -> str:
    cid = _scrub_text(item.get("claim_id"), f"claim-{idx}")
    short_id = _scrub_text(item.get("short_id"), cid[:8].upper())
    ticket_id = _scrub_text(item.get("ticket_id"), f"LEAN-{idx:03d}")
    title = _scrub_text(item.get("title"), cid)
    sev = _scrub_text(item.get("severity"), "unrated").lower()
    sev_label = "Unrated (Blind)" if sev in {"", "unrated"} else sev.capitalize()
    sev_col = _safe_color(item.get("severity_color"), SEV_COLORS.get(sev, "#475569"))
    cwe_id = _scrub_text(item.get("cwe_id"), "Unmapped")
    lane = _scrub_text(item.get("lane"), "ISR Blind Hunt")
    lane_key = _scrub_text(item.get("lane_key"), "isr_blind")
    verdict = _scrub_text(item.get("verdict"), "inconclusive")
    vmeta = VERDICT_META.get(verdict, VERDICT_META["inconclusive"])
    proof_strength = _scrub_text(item.get("proof_strength"), "NONE")
    corr_status = _scrub_text(item.get("correspondence_status"), "UNMODELED")
    decl_name = _scrub_text(item.get("declaration_name"), "")
    lean_mods = [_scrub_text(m) for m in _safe_list(item.get("lean_modules")) if _scrub_text(m)]
    laws = [_scrub_text(lw) for lw in _safe_list(item.get("laws")) if _scrub_text(lw)]
    axioms = [_scrub_text(ax) for ax in _safe_list(item.get("axioms_used")) if _scrub_text(ax)]
    forb_axioms = [_scrub_text(ax) for ax in _safe_list(item.get("forbidden_axioms")) if _scrub_text(ax)]
    kernel_checked = bool(item.get("kernel_checked"))
    lc_verified = bool(item.get("leanchecker_verified"))

    cpp_ex = item.get("cpp_excerpt") if isinstance(item.get("cpp_excerpt"), Mapping) else {}
    cpp_loc = _scrub_text(cpp_ex.get("locator") or item.get("primary_location"), "unspecified")
    cpp_focus = _scrub_text(cpp_ex.get("focus_locator") or cpp_loc, cpp_loc)
    cpp_text = str(cpp_ex.get("text") or "// Source excerpt unavailable")
    cpp_fid = _scrub_text(cpp_ex.get("model_fidelity"), "unmodeled")
    cpp_range_st = _scrub_text(cpp_ex.get("in_modeled_range"), "unmodeled_file")

    lean_src = str(item.get("lean_source") or "")
    has_lean_src = bool(lean_src.strip())
    lean_origin = _scrub_text(item.get("lean_source_origin"), "none")

    cpp_id = f"cpp-pre-{idx}"
    lean_id = f"lean-pre-{idx}"

    search_blob = " ".join([
        ticket_id, short_id, cid, title, cwe_id, lane, verdict, proof_strength,
        corr_status, decl_name, cpp_focus, " ".join(lean_mods), " ".join(laws),
    ])

    is_open = " open" if (idx <= 3 or verdict in {"corroborated_by_counterexample", "refuted_by_proof"}) else ""

    axioms_badge = (
        f'<span class="badge badge-teal">axioms: {esc(", ".join(axioms))}</span>'
        if axioms
        else (
            '<span class="badge badge-green">axioms: [] (pure kernel term)</span>'
            if kernel_checked
            else '<span class="badge badge-slate">axioms: not checked</span>'
        )
    )
    forb_badge = (
        f'<span class="badge badge-red">forbidden_axioms: {esc(", ".join(forb_axioms))}</span>'
        if forb_axioms
        else '<span class="badge badge-green">forbidden_axioms: 0</span>'
    )
    range_badge_map = {
        "full": ('badge-green', 'Lines Inside SHA-256 Pin'),
        "partial": ('badge-amber', 'Partial Overlap w/ Excerpt Pin'),
        "outside": ('badge-amber', 'Outside Modeled Excerpt Lines'),
        "unmodeled_file": ('badge-slate', 'Unmodeled File'),
    }
    rng_cls, rng_lbl = range_badge_map.get(cpp_range_st, ('badge-slate', cpp_range_st))

    # Witness bindings block
    witness_html = ""
    wb_rows = [w for w in _safe_list(item.get("witness_bindings")) if isinstance(w, Mapping)]
    if wb_rows or verdict == "corroborated_by_counterexample":
        exp_viol = _esc_clean(item.get("expected_violation"), "")
        tr_list = []
        for wb in wb_rows:
            tr_list.append(
                "<tr>"
                f"<td class='mono'><strong>{_esc_clean(wb.get('parameter'))}</strong></td>"
                f"<td class='mono'><code>{_esc_clean(wb.get('lean_value'))}</code></td>"
                f"<td>{_esc_clean(wb.get('concrete_summary'))}</td>"
                "</tr>"
            )
        tbl_part = (
            "<div class='table-wrap'><table class='data-tbl'>"
            "<thead><tr><th>Parameter</th><th>Kernel-Checked Lean Value</th><th>Concrete C++ / Security Interpretation</th></tr></thead>"
            f"<tbody>{''.join(tr_list)}</tbody></table></div>"
            if tr_list
            else ""
        )
        witness_html = (
            "<div style='border:1px solid #FCA5A5;border-radius:8px;padding:10px 12px;background:var(--red-tint);'>"
            "<div class='mono' style='font-size:11px;font-weight:800;color:#B91C1C;margin-bottom:4px;'>"
            "CONCRETE COUNTEREXAMPLE WITNESS (KERNEL-VERIFIED · 0 sorryAx)</div>"
            + (f"<div style='font-size:12px;margin-bottom:6px;'><strong>Specification Violation:</strong> {exp_viol}</div>" if exp_viol else "")
            + tbl_part
            + "</div>"
        )

    # Compiler / leanchecker / #print axioms output block
    comp = item.get("compiler_output") if isinstance(item.get("compiler_output"), Mapping) else {}
    form = item.get("formulation") if isinstance(item.get("formulation"), Mapping) else {}
    comp_lines: list[str] = []
    comp_lines.append(
        f"lean_check: status={_scrub_text(comp.get('lean_status'), 'not_run')} "
        f"exit_code={comp.get('lean_exit_code') if comp.get('lean_exit_code') is not None else 'n/a'} | "
        f"leanchecker: status={_scrub_text(comp.get('leanchecker_status'), 'not_run')} | "
        f"obligation_writer: status={_scrub_text(form.get('status'), 'n/a')} "
        f"calls={_safe_int(form.get('attempts'))} remediations={_safe_int(form.get('remediation_attempts_used'))}"
    )
    if comp.get("lean_stdout"):
        comp_lines.append(f"\n--- lean stdout (#print axioms) ---\n{comp['lean_stdout']}")
    if comp.get("lean_stderr"):
        comp_lines.append(f"\n--- lean stderr ---\n{comp['lean_stderr']}")
    if comp.get("leanchecker_stdout"):
        comp_lines.append(f"\n--- leanchecker stdout ---\n{comp['leanchecker_stdout']}")
    if comp.get("leanchecker_stderr"):
        comp_lines.append(f"\n--- leanchecker stderr ---\n{comp['leanchecker_stderr']}")
    for gap_msg in _safe_list(item.get("gaps")):
        if gap_msg:
            comp_lines.append(f"\n[gap] {gap_msg}")

    lean_pane_body = (
        f'<pre id="{lean_id}" class="code-pre lean-code-pre" data-claim-id="{esc(cid)}"><code>{_esc_code(lean_src)}</code></pre>'
        if has_lean_src
        else (
            f'<pre id="{lean_id}" class="code-pre"><code>'
            f"-- No Lean 4 obligation module emitted for {esc(cid)}\n"
            f"-- Verdict: {esc(verdict)} ({esc(corr_status)})\n"
            f"-- Reason: {_esc_code(item.get('summary') or 'Outside modeled formalization coverage or unformulated')}"
            f"</code></pre>"
        )
    )

    laws_str = ", ".join(laws) if laws else "none"
    mods_str = ", ".join(lean_mods) if lean_mods else "none"

    return (
        f'<details class="lean-drawer lean-finding-drawer"{is_open} '
        f'data-bucket="{esc(vmeta["filter"])}" data-lane="{esc(lane_key)}" '
        f'data-claim-id="{esc(cid)}" data-search="{_esc_clean(search_blob)}">'
        "<summary>"
        '<div class="drawer-left">'
        f'<span class="badge {vmeta["badge_cls"]}">{esc(vmeta["badge"])}</span>'
        f'<span class="mono" style="font-size:11.5px;color:var(--muted);">{esc(ticket_id)} · {esc(short_id)}</span>'
        f'<span>{_esc_clean(title)}</span>'
        "</div>"
        '<div class="drawer-right">'
        f'<span class="badge" style="background:{sev_col};color:#FFFFFF;">{esc(sev_label)}</span>'
        + (f'<span class="badge badge-slate">{esc(cwe_id)}</span>' if cwe_id and cwe_id != "Unmapped" else "")
        + f'<span class="badge badge-sky">{esc(lane)}</span>'
        + f'<code style="font-size:11px;">{esc(cpp_focus)}</code>'
        + "</div></summary>"
        '<div class="drawer-body">'
        '<div class="soundness-strip">'
        f'<span class="badge {_proof_badge_cls(proof_strength)}">proof_assurance: {esc(proof_strength)}</span>'
        f'<span class="badge {_correspondence_badge_cls(corr_status)}">source_correspondence: {esc(corr_status)}</span>'
        f'<span class="badge {"badge-green" if kernel_checked else "badge-slate"}">kernel_checked: {str(kernel_checked).lower()}</span>'
        f'<span class="badge {"badge-green" if lc_verified else "badge-slate"}">leanchecker: {str(lc_verified).lower()}</span>'
        f"{axioms_badge}{forb_badge}"
        f'<span class="badge {rng_cls}">{esc(rng_lbl)} ({esc(cpp_fid)})</span>'
        f'<span class="mono muted" style="font-size:11px;">Laws: {esc(laws_str)} · Modules: {esc(mods_str)}'
        + (f" · Decl: {esc(decl_name)}" if decl_name else "")
        + "</span></div>"
        f'<div style="font-size:12.4px;color:var(--ink-2);"><strong>Lean Verification Summary:</strong> {_esc_clean(item.get("summary"))}</div>'
        f"{witness_html}"
        '<div class="side-by-side">'
        '<div class="code-pane">'
        '<div class="code-pane-hdr">'
        f'<span>TARGET SOURCE EXCERPT · {esc(cpp_loc)} ([M]=SHA-256 Modeled, [*]=Finding Span)</span>'
        f'<button type="button" class="btn-copy" data-copy-target="{cpp_id}">Copy C++</button>'
        "</div>"
        f'<pre id="{cpp_id}" class="code-pre cpp-code-pre"><code>{_esc_code(cpp_text)}</code></pre>'
        "</div>"
        '<div class="code-pane">'
        '<div class="code-pane-hdr">'
        f'<span>GENERATED LEAN 4 MODULE ({esc(lean_origin)})'
        + (f" · {esc(decl_name)}" if decl_name else "")
        + "</span>"
        f'<button type="button" class="btn-copy" data-copy-target="{lean_id}">Copy .lean</button>'
        "</div>"
        f"{lean_pane_body}"
        "</div>"
        "</div>"
        '<div class="code-pane">'
        '<div class="code-pane-hdr"><span>LEAN 4 KERNEL / LEANCHECKER / #PRINT AXIOMS COMPILER OUTPUT</span></div>'
        f'<pre class="code-pre" style="max-height:190px;"><code>{_esc_code("".join(comp_lines))}</code></pre>'
        "</div>"
        "</div></details>"
    )


def render_lean_verification_html(lean_bundle: Mapping[str, Any]) -> str:
    """Render self-contained offline ``lean-verification-report.html`` from ``lean_bundle``."""
    summary = lean_bundle.get("summary") if isinstance(lean_bundle.get("summary"), Mapping) else {}
    crossover = lean_bundle.get("crossover") if isinstance(lean_bundle.get("crossover"), Mapping) else {}
    by_cov = crossover.get("by_coverage_bucket") if isinstance(crossover.get("by_coverage_bucket"), Mapping) else {}
    ag_matrix = crossover.get("agreement_matrix") if isinstance(crossover.get("agreement_matrix"), Mapping) else {}
    law_rows = [r for r in _safe_list(crossover.get("law_intersections")) if isinstance(r, Mapping)]
    roi_rows = [r for r in _safe_list(lean_bundle.get("roi_backlog")) if isinstance(r, Mapping)]
    vetted = [r for r in _safe_list(lean_bundle.get("vetted_findings")) if isinstance(r, Mapping)]
    excerpt_pins = [r for r in _safe_list(lean_bundle.get("excerpt_pins")) if isinstance(r, Mapping)]
    cov_files = [r for r in _safe_list(lean_bundle.get("coverage_files")) if isinstance(r, Mapping)]
    wvm_rows = [r for r in _safe_list(lean_bundle.get("whole_value_models")) if isinstance(r, Mapping)]
    proj_rows = [r for r in _safe_list(lean_bundle.get("projections")) if isinstance(r, Mapping)]
    audited_decls = [r for r in _safe_list(lean_bundle.get("audited_declarations")) if isinstance(r, Mapping)]
    neg_controls = [r for r in _safe_list(lean_bundle.get("negative_controls")) if isinstance(r, Mapping)]
    telemetry = lean_bundle.get("telemetry") if isinstance(lean_bundle.get("telemetry"), Mapping) else {}
    caps = telemetry.get("container_caps") if isinstance(telemetry.get("container_caps"), Mapping) else {}
    fb_info = telemetry.get("fault_barrier") if isinstance(telemetry.get("fault_barrier"), Mapping) else {}

    run_id = _scrub_text(summary.get("run_id"), "unknown-run")
    target_repo = _scrub_text(summary.get("target_repo"), "target")
    target_sha_disp = _scrub_text(
        summary.get("target_git_sha") or summary.get("target_commit") or str(summary.get("target_sha") or "")[:12],
        "unpinned",
    )
    toolchain = _scrub_text(summary.get("toolchain"), "leanprover/lean4:v4.37.1")
    f_status = _scrub_text(summary.get("formalization_job_status"), "NOT_APPLICABLE").upper()
    v_status = _scrub_text(summary.get("verification_job_status"), "NOT_APPLICABLE").upper()

    modeled_files = _safe_int(summary.get("modeled_files_count"))
    wvm_files = _safe_int(summary.get("whole_value_files_count"))
    proj_files = _safe_int(summary.get("projection_files_count"))
    excl_files = _safe_int(summary.get("excluded_files_count"))
    unsup_files = _safe_int(summary.get("unsupported_files_count"))
    ex_matched = _safe_int(summary.get("excerpts_matched"))
    ex_total = _safe_int(summary.get("excerpts_total"))
    ex_mismatch = _safe_int(summary.get("excerpts_mismatched"))
    decls_audited = _safe_int(summary.get("declarations_audited"))
    forb_cnt = _safe_int(summary.get("forbidden_axioms_count"))
    total_cands = _safe_int(summary.get("total_candidates"))
    modeled_cands = _safe_int(summary.get("modeled_candidates"))
    corr_cnt = _safe_int(summary.get("corroborated_count"))
    refuted_cnt = _safe_int(summary.get("refuted_source_proven_count"))
    mprov_cnt = _safe_int(summary.get("model_proven_assumed_count"))
    unmod_cnt = _safe_int(summary.get("unmodeled_count"))
    inconc_cnt = _safe_int(summary.get("inconclusive_count"))
    wit_cnt = _safe_int(summary.get("witnesses_count"))
    pipe_total = _safe_int(summary.get("pipeline_findings_total"))
    pipe_act = _safe_int(summary.get("pipeline_actionable_total"))

    # Contextual run-state banner
    if f_status == "NOT_APPLICABLE" and v_status == "NOT_APPLICABLE":
        banner_html = (
            '<div class="state-banner">'
            "<strong>Historical / Formalization-Free Run State (NOT_APPLICABLE):</strong> "
            "Neither <code>job_lean_formalization</code> nor <code>job_lean_finding_verification</code> executed on this run "
            "(either a pre-Lean historical run or a target repository without <code>formalization/</code>). "
            f"Pipeline findings ({fmt_int(pipe_total)} records, {fmt_int(pipe_act)} actionable) are ranked below in §02 to guide initial Lean 4 formalization onboarding."
            "</div>"
        )
    elif v_status == "PENDING":
        banner_html = (
            '<div class="state-banner">'
            f"<strong>Mid-Flight Run State (Formalization Sealed · Finding Verification PENDING):</strong> "
            f"<code>job_lean_formalization</code> completed (<code>{esc(f_status)}</code>) with "
            f"<strong>{ex_matched}/{ex_total}</strong> SHA-256 source excerpts verified and "
            f"<strong>{fmt_int(decls_audited)}</strong> kernel-replayed theorems (<code>{forb_cnt}</code> forbidden axioms). "
            "<code>job_lean_finding_verification</code> is awaiting upstream AI review settlement and will populate §03 automatically once sealed."
            "</div>"
        )
    else:
        banner_html = (
            '<div class="state-banner">'
            f"<strong>End-to-End Lean 4 Verification Complete:</strong> "
            f"Baseline formalization (<code>{esc(f_status)}</code>: {ex_matched}/{ex_total} excerpts, {fmt_int(decls_audited)} theorems) "
            f"and forked finding verification (<code>{esc(v_status)}</code>: {fmt_int(total_cands)} vetted candidates — "
            f"{corr_cnt} counterexample-corroborated, {refuted_cnt} kernel-refuted, {mprov_cnt} model-proven w/ assumed correspondence, "
            f"{inconc_cnt} inconclusive, {unmod_cnt} outside formalized scope)."
            "</div>"
        )

    crossover_svg = _build_crossover_svg(summary, by_cov)

    # §01 Table 1A: Coverage Fidelity Breakdown
    cov_tier_defs = [
        ("whole_value_model", "Modeled · Whole-Value Model (whole_value_model)", "badge-green"),
        ("projection", "Modeled · Partial Projection (projection)", "badge-teal"),
        ("Excluded", "Excluded in coverage.md", "badge-amber"),
        ("Unsupported", "Unsupported in coverage.md", "badge-purple"),
        ("outside_formalization_tree", "Outside Formalization Coverage Tree", "badge-slate"),
    ]
    cov_tbl_rows_html: list[str] = []
    tot_acc = {k: 0 for k in ("total", "confirmed", "supported", "refuted_or_dismissed", "sast_lead", "hunt_club", "isr_blind", "lean_corroborated", "lean_refuted", "lean_model_proven", "lean_rest")}
    for bkey, blabel, bcls in cov_tier_defs:
        br = by_cov.get(bkey) if isinstance(by_cov.get(bkey), Mapping) else {}
        t_v = _safe_int(br.get("total"))
        c_v = _safe_int(br.get("confirmed"))
        s_v = _safe_int(br.get("supported"))
        r_v = _safe_int(br.get("refuted_or_dismissed"))
        sast_v = _safe_int(br.get("sast_lead"))
        hc_v = _safe_int(br.get("hunt_club"))
        isr_v = _safe_int(br.get("isr_blind"))
        lc_v = _safe_int(br.get("lean_corroborated"))
        lr_v = _safe_int(br.get("lean_refuted"))
        lm_v = _safe_int(br.get("lean_model_proven"))
        lrest_v = _safe_int(br.get("lean_inconclusive")) + _safe_int(br.get("lean_unmodeled"))
        for k_acc, val_acc in (
            ("total", t_v), ("confirmed", c_v), ("supported", s_v), ("refuted_or_dismissed", r_v),
            ("sast_lead", sast_v), ("hunt_club", hc_v), ("isr_blind", isr_v),
            ("lean_corroborated", lc_v), ("lean_refuted", lr_v), ("lean_model_proven", lm_v), ("lean_rest", lrest_v),
        ):
            tot_acc[k_acc] += val_acc
        cov_tbl_rows_html.append(
            "<tr>"
            f'<td><span class="badge {bcls}">{esc(blabel)}</span></td>'
            f'<td class="num-col">{fmt_int(t_v)}</td>'
            f'<td class="num-col">{fmt_int(c_v)}</td>'
            f'<td class="num-col">{fmt_int(s_v)}</td>'
            f'<td class="num-col">{fmt_int(r_v)}</td>'
            f'<td class="num-col">{fmt_int(sast_v)}</td>'
            f'<td class="num-col">{fmt_int(hc_v)}</td>'
            f'<td class="num-col">{fmt_int(isr_v)}</td>'
            f'<td class="num-col">{fmt_int(lc_v)}</td>'
            f'<td class="num-col">{fmt_int(lr_v)}</td>'
            f'<td class="num-col">{fmt_int(lm_v)}</td>'
            f'<td class="num-col">{fmt_int(lrest_v)}</td>'
            "</tr>"
        )
    cov_tbl_rows_html.append(
        '<tr class="total-row">'
        "<td>Total Pipeline Findings</td>"
        f'<td class="num-col">{fmt_int(tot_acc["total"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["confirmed"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["supported"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["refuted_or_dismissed"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["sast_lead"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["hunt_club"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["isr_blind"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["lean_corroborated"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["lean_refuted"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["lean_model_proven"])}</td>'
        f'<td class="num-col">{fmt_int(tot_acc["lean_rest"])}</td>'
        "</tr>"
    )

    # §01 Table 1B: LLM vs. Lean Agreement Matrix
    ag_row_defs = [
        ("confirmed", "LLM Confirmed", "badge-green"),
        ("supported", "LLM Supported / Real Issue", "badge-teal"),
        ("refuted_dismissed", "LLM Refuted / Dismissed", "badge-slate"),
        ("undetermined", "Undetermined / In-Flight", "badge-amber"),
    ]
    ag_cols = (
        "corroborated_by_counterexample",
        "refuted_by_proof",
        "model_proven_correspondence_assumed",
        "inconclusive",
        "unmodeled_scope",
        "not_vetted",
    )
    ag_rows_html: list[str] = []
    for rk, rlabel, rcls in ag_row_defs:
        rmap = ag_matrix.get(rk) if isinstance(ag_matrix.get(rk), Mapping) else {}
        vals = [_safe_int(rmap.get(ck)) for ck in ag_cols]
        row_sum = sum(vals)
        cells = "".join(f'<td class="num-col">{fmt_int(v)}</td>' for v in vals)
        ag_rows_html.append(
            f'<tr><td><span class="badge {rcls}">{esc(rlabel)}</span></td>'
            f'{cells}<td class="num-col"><strong>{fmt_int(row_sum)}</strong></td></tr>'
        )

    # §01 Table 1C: Discovery Lanes × Formalized Laws (A-H, P1-P3)
    law_rows_html: list[str] = []
    for lr in law_rows:
        lid = _esc_clean(lr.get("law_id"))
        lmods = ", ".join(_esc_clean(m) for m in _safe_list(lr.get("lean_modules"))[:8]) or "—"
        law_rows_html.append(
            "<tr>"
            f'<td><span class="badge badge-teal">Law {lid}</span></td>'
            f'<td class="mono" style="font-size:11px;">{lmods}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(lr.get("modeled_files_count")))}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(lr.get("sast_lead")))}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(lr.get("hunt_club")))}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(lr.get("isr_blind")))}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(lr.get("confirmed")))}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(lr.get("lean_corroborated")))}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(lr.get("lean_refuted")))}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(lr.get("lean_model_proven")))}</td>'
            f'<td>{_esc_clean(lr.get("summary"))}</td>'
            "</tr>"
        )
    laws_section_body = (
        "<div class='table-wrap'><table class='data-tbl'>"
        "<thead><tr><th>Law</th><th>Lean 4 Modules</th><th class='num-col'>Modeled Files</th>"
        "<th class='num-col'>SAST</th><th class='num-col'>Hunt Club</th><th class='num-col'>ISR Blind</th>"
        "<th class='num-col'>Confirmed</th><th class='num-col'>Counterexample</th>"
        "<th class='num-col'>Refuted</th><th class='num-col'>Model Proven</th><th>Specification Law Summary</th></tr></thead>"
        f"<tbody>{''.join(law_rows_html)}</tbody></table></div>"
        if law_rows_html
        else '<div class="empty-state">No formalized laws (<code>A–H</code>, <code>P1–P3</code>) recorded for this run (target formalization absent or <code>NOT_APPLICABLE</code>).</div>'
    )

    # §02 Formalization Expansion ROI Backlog
    max_roi = max([_safe_int(r.get("roi_score"), 1) for r in roi_rows] or [1])
    roi_rows_html: list[str] = []
    for r in roi_rows:
        score = _safe_int(r.get("roi_score"))
        pct_bar = max(4.0, min(100.0, 100.0 * score / max(1, max_roi)))
        gap_kind = _scrub_text(r.get("gap_kind"), "Unmodeled")
        gk_cls = (
            "badge-teal"
            if "Projection" in gap_kind
            else ("badge-amber" if gap_kind == "Excluded" else ("badge-purple" if gap_kind == "Unsupported" else "badge-slate"))
        )
        cwes_disp = ", ".join(_esc_clean(c) for c in _safe_list(r.get("cwes"))[:5]) or "—"
        lanes_disp = ", ".join(_esc_clean(l) for l in _safe_list(r.get("lanes"))) or "—"
        roi_rows_html.append(
            f'<tr class="roi-row" data-cpp="{"1" if r.get("is_cpp") else "0"}" '
            f'data-fidelity="{_esc_clean(r.get("model_fidelity"))}" '
            f'data-cov="{_esc_clean(r.get("coverage_status"))}" '
            f'data-actionable="{_safe_int(r.get("actionable_count"))}">'
            f'<td class="num-col">#{_safe_int(r.get("rank"))}</td>'
            f'<td class="mono"><strong>{_esc_clean(r.get("path"))}</strong></td>'
            f'<td><span class="badge {gk_cls}">{esc(gap_kind)}</span></td>'
            f'<td class="num-col">{fmt_int(_safe_int(r.get("confirmed_count")))} '
            f'<span class="muted">({fmt_int(_safe_int(r.get("crit_high_count")))} C/H)</span></td>'
            f'<td class="num-col">{fmt_int(_safe_int(r.get("poc_count")))}</td>'
            f'<td class="mono" style="font-size:11px;">{cwes_disp}</td>'
            f'<td style="font-size:11.5px;">{lanes_disp}</td>'
            f'<td class="num-col" style="white-space:nowrap;">'
            f'<span class="roi-bar-track"><span class="roi-bar-fill" style="width:{pct_bar:.1f}%"></span></span>'
            f'{fmt_int(score)}</td>'
            f'<td>{_esc_clean(r.get("recommended_action"))}</td>'
            "</tr>"
        )
    roi_body_html = (
        "<div class='table-wrap'><table class='data-tbl'>"
        "<thead><tr><th class='num-col'>Rank</th><th>Target File</th><th>Current Coverage</th>"
        "<th class='num-col'>Confirmed (Crit/High)</th><th class='num-col'>PoCs</th><th>CWE Classes</th>"
        "<th>Discovery Lanes</th><th class='num-col'>ROI Priority</th><th>Recommended formalization/LEAN/ Engineering Action</th></tr></thead>"
        f"<tbody>{''.join(roi_rows_html)}</tbody></table></div>"
        if roi_rows_html
        else '<div class="empty-state">No unmodeled or projection-only target files with expansion opportunities recorded for this run.</div>'
    )

    # §03 Per-Finding Lean Inspector
    if vetted:
        inspector_drawers_html = "\n".join(
            _render_inspector_drawer(item, idx) for idx, item in enumerate(vetted, 1)
        )
    elif v_status == "PENDING":
        inspector_drawers_html = (
            '<div class="empty-state">'
            "<strong>Forked Finding Verification Pending (<code>job_lean_finding_verification = PENDING</code>):</strong> "
            f"Baseline <code>job_lean_formalization</code> has already sealed the prebuilt <code>.olean</code> Lake cache "
            f"(<code>{ex_matched}/{ex_total}</code> SHA-256 source excerpts matched, <code>{fmt_int(decls_audited)}</code> kernel-audited theorems). "
            "Once <code>job_inference_security_review</code> finishes adjudicating claims, <code>lean_obligation_writer</code> and "
            "<code>tool-lean</code> will populate every candidate's C++ excerpt, generated <code>.lean</code> obligation, counterexample witness, and <code>#print axioms</code> receipt here."
            "</div>"
        )
    else:
        inspector_drawers_html = (
            '<div class="empty-state">'
            f"<strong>No Vetted Lean Finding Obligations (<code>job_lean_finding_verification = {esc(v_status)}</code>):</strong> "
            "This run either predates the Lean 4 verification jobs, targets a repository without <code>formalization/</code>, or produced zero eligible candidate claims."
            "</div>"
        )

    # §04 Excerpt SHA-256 Pin Table & Coverage.md Table & Negative Control
    pin_rows_html: list[str] = []
    for idx, pin in enumerate(excerpt_pins, 1):
        p_st = _scrub_text(pin.get("status"), "MISSING").upper()
        p_cls = "badge-green" if p_st == "MATCHED" else ("badge-red" if p_st == "MISMATCHED" else "badge-amber")
        exp_h = _scrub_text(pin.get("expected_sha256"), "")
        obs_h = _scrub_text(pin.get("observed_sha256"), "")
        exp_disp = f"{exp_h[:16]}…{exp_h[-8:]}" if len(exp_h) >= 28 else (exp_h or "—")
        obs_disp = f"{obs_h[:16]}…{obs_h[-8:]}" if len(obs_h) >= 28 else (obs_h or "missing")
        laws_p = ", ".join(_esc_clean(x) for x in _safe_list(pin.get("laws"))) or "—"
        pin_rows_html.append(
            "<tr>"
            f'<td class="num-col">{idx}</td>'
            f'<td class="mono"><strong>{_esc_clean(pin.get("path"))}</strong></td>'
            f'<td class="mono" style="font-size:11px;max-width:300px;word-break:break-all;"><code>{_esc_clean(pin.get("sed_spec"))}</code></td>'
            f'<td class="mono" title="{esc(exp_h)}" style="font-size:11px;">{esc(exp_disp)}</td>'
            f'<td class="mono" title="{esc(obs_h)}" style="font-size:11px;">{esc(obs_disp)}</td>'
            f'<td>{_esc_clean(pin.get("coverage_status"))} · <span class="mono muted">{laws_p}</span></td>'
            f'<td><span class="badge {p_cls}">{esc(p_st)}</span></td>'
            "</tr>"
        )
    pin_tbl_html = (
        "<div class='table-wrap'><table class='data-tbl'>"
        "<thead><tr><th class='num-col'>#</th><th>Target Path</th><th>check-sources.sh sed Line Selector</th>"
        "<th>Expected SHA-256</th><th>Observed SHA-256</th><th>Coverage / Laws</th><th>Pin Status</th></tr></thead>"
        f"<tbody>{''.join(pin_rows_html)}</tbody></table></div>"
        if pin_rows_html
        else '<div class="empty-state">No <code>check-sources.sh</code> SHA-256 excerpt bindings present for this run.</div>'
    )

    cov_file_rows_html: list[str] = []
    for cf in cov_files:
        cst = _scrub_text(cf.get("coverage_status"), "Unsupported")
        cfid = _scrub_text(cf.get("model_fidelity"), "unmodeled")
        c_cls = (
            "badge-green"
            if (cst == "Partial" and cfid == "whole_value_model")
            else ("badge-teal" if cst == "Partial" else ("badge-amber" if cst == "Excluded" else "badge-purple"))
        )
        rngs_raw = _safe_list(cf.get("modeled_line_ranges"))
        rngs_str = ", ".join(
            f"{int(r[0])}-{int(r[1])}" if int(r[0]) != int(r[1]) else f"{int(r[0])}"
            for r in rngs_raw[:8]
            if isinstance(r, Sequence) and len(r) == 2
        )
        if len(rngs_raw) > 8:
            rngs_str += f" (+{len(rngs_raw) - 8} spans)"
        cov_file_rows_html.append(
            "<tr>"
            f'<td class="mono"><strong>{_esc_clean(cf.get("path"))}</strong></td>'
            f'<td><span class="badge {c_cls}">{esc(cst)} · {esc(cfid)}</span></td>'
            f'<td><span class="badge {"badge-green" if cf.get("excerpt_verified") else "badge-slate"}">'
            f'{"SHA-256 Verified" if cf.get("excerpt_verified") else "Unpinned"}</span></td>'
            f'<td class="mono" style="font-size:11px;">{esc(rngs_str or "—")}</td>'
            f'<td class="mono" style="font-size:11px;">{", ".join(_esc_clean(x) for x in _safe_list(cf.get("laws"))) or "—"}</td>'
            f'<td class="mono" style="font-size:11px;">{", ".join(_esc_clean(x) for x in _safe_list(cf.get("lean_modules"))[:6]) or "—"}</td>'
            f'<td class="num-col">{fmt_int(_safe_int(cf.get("actionable_findings")))}</td>'
            f'<td>{_esc_clean(cf.get("notes"))}</td>'
            "</tr>"
        )
    cov_map_html = (
        "<div class='table-wrap'><table class='data-tbl'>"
        "<thead><tr><th>Target File</th><th>Status · Fidelity</th><th>Excerpt Pin</th><th>Modeled Lines</th>"
        "<th>Laws</th><th>Lean Modules</th><th class='num-col'>Findings</th><th>Boundary Notes</th></tr></thead>"
        f"<tbody>{''.join(cov_file_rows_html)}</tbody></table></div>"
        if cov_file_rows_html
        else '<div class="empty-state">No <code>formalization/coverage.md</code> file correspondence table present for this run.</div>'
    )

    neg_cards_html: list[str] = []
    for nc in neg_controls:
        nc_ok = bool(nc.get("passed"))
        nc_out = str(nc.get("compiler_output") or "").strip()
        neg_cards_html.append(
            '<div class="ep-card" style="margin-top:10px;">'
            f'<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">'
            f'<strong>Negative Control: <code>{_esc_clean(nc.get("path"))}</code></strong>'
            f'<span class="badge {"badge-green" if nc_ok else "badge-red"}">'
            f'{"PASSED · Soundly Rejected / Verified" if nc_ok else "FAILED NEGATIVE CONTROL"}</span>'
            "</div>"
            + (
                f'<pre class="code-pre" style="background:#0F172A !important;border-radius:6px;padding:8px 10px;margin-top:8px;max-height:140px;">'
                f'<code>{_esc_code(nc_out)}</code></pre>'
                if nc_out
                else ""
            )
            + "</div>"
        )
    neg_section_html = (
        "".join(neg_cards_html)
        if neg_cards_html
        else '<div class="empty-state" style="margin-top:8px;">No negative-control counterexample modules (such as <code>AxisSwap.lean</code>) executed on this run.</div>'
    )

    # Optional expandable drawer of audited declarations (#print axioms) & WVM/Projection symbol boundaries
    decl_drawer_html = ""
    if audited_decls or wvm_rows or proj_rows:
        decl_lines = [
            f"{d.get('declaration')}: [{', '.join(_safe_list(d.get('axioms')))}]"
            for d in audited_decls
        ]
        b_items = [
            f"[whole_value_model] {', '.join(_safe_list(w.get('symbols')))} -> {', '.join(_safe_list(w.get('lean_modules')))} :: {w.get('assumptions')}"
            for w in wvm_rows
        ] + [
            f"[projection] {', '.join(_safe_list(p.get('symbols')))} -> {', '.join(_safe_list(p.get('lean_modules')))} :: {p.get('assumptions')}"
            for p in proj_rows
        ]
        decl_drawer_html = (
            '<details class="lean-drawer" style="margin-top:12px;">'
            f"<summary><span>Inspect All {fmt_int(len(audited_decls))} Kernel-Audited Declarations (<code>#print axioms</code>) "
            f"&amp; {fmt_int(len(wvm_rows) + len(proj_rows))} Fidelity Boundary Rules</span>"
            '<span class="badge badge-teal">Expand Audit Ledger</span></summary>'
            '<div class="drawer-body"><div class="side-by-side">'
            '<div class="code-pane"><div class="code-pane-hdr"><span>KERNEL-AUDITED THEOREMS &amp; AXIOM FOOTPRINT</span></div>'
            f'<pre class="code-pre" style="max-height:280px;"><code>{_esc_code(chr(10).join(decl_lines) or "No declarations listed in stdout")}</code></pre></div>'
            '<div class="code-pane"><div class="code-pane-hdr"><span>WHOLE-VALUE MODEL VS. PROJECTION ASSUMPTION BOUNDARIES</span></div>'
            f'<pre class="code-pre" style="max-height:280px;"><code>{_esc_code(chr(10).join(b_items) or "No symbol boundary rows parsed")}</code></pre></div>'
            "</div></div></details>"
        )

    # §05 Telemetry & 3-Layer Fault Barrier
    form_wall = fmt_dur(_safe_float(telemetry.get("formalization_wall_s")))
    verif_wall = fmt_dur(_safe_float(telemetry.get("verification_wall_s")))
    tool_wall = fmt_dur(_safe_float(telemetry.get("formalization_tool_wall_s")))
    cpus_cap = _esc_clean(caps.get("cpus"), "2")
    mem_cap = _esc_clean(caps.get("memory"), "4g")
    swap_cap = _esc_clean(caps.get("memory_swap"), "4g")
    img_tag = _esc_clean(caps.get("image_tag"), "appsec-review/tool-lean:4.37.1")
    img_dig_raw = _scrub_text(caps.get("image_digest"), "")
    img_dig_disp = f"{img_dig_raw[:23]}…" if len(img_dig_raw) > 24 else (img_dig_raw or "host-pinned at runtime")
    served_models_disp = ", ".join(_esc_clean(m) for m in _safe_list(telemetry.get("served_models"))) or "none invoked"

    fb_layers = [r for r in _safe_list(fb_info.get("layers")) if isinstance(r, Mapping)]
    fb_gaps = [_scrub_text(g) for g in _safe_list(fb_info.get("gaps")) if _scrub_text(g)]
    fb_rows_html = "".join(
        "<tr>"
        f"<td><strong>{_esc_clean(l.get('layer'))}</strong></td>"
        f"<td class='mono'><code>{_esc_clean(l.get('mechanism'))}</code></td>"
        f"<td>{_esc_clean(l.get('guarantee'))}</td>"
        "</tr>"
        for l in fb_layers
    )
    gaps_banner = (
        f'<div class="ep-card" style="margin-top:10px;border-color:#FCD34D;background:var(--amber-tint);">'
        f'<strong>Recorded Non-Halting Producer Gaps ({len(fb_gaps)}):</strong>'
        "<ul style='margin:6px 0 0;padding-left:18px;'>"
        + "".join(f"<li>{_esc_clean(g)}</li>" for g in fb_gaps[:16])
        + "</ul></div>"
        if fb_gaps
        else (
            '<div class="ep-card" style="margin-top:10px;border-color:#86EFAC;background:var(--green-tint);">'
            "<strong>Zero Lean Producer Gaps Recorded (0 <code>producer-gap/1</code> events):</strong> "
            "All executed Lean formalization and verification units completed within memory, heartbeat, and schema bounds."
            "</div>"
        )
    )

    embedded_json = _safe_json_for_script(lean_bundle)

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Lean 4 Formalization &amp; Finding Verification Scorecard — {_esc_clean(run_id)}</title>
<style>{_LEAN_REPORT_CSS}</style>
</head>
<body>
<div class="app-shell">
  <aside class="doc-rail" aria-label="Report Navigation">
    <div class="rail-eyebrow">SUITE ARTIFACT #06 · LEAN</div>
    <div class="rail-title">Lean 4 Verification Scorecard</div>
    <nav class="rail-nav">
      <a class="rail-link" href="#sec-overview"><span class="rail-num">§00</span><span>Executive KPI Strip</span></a>
      <a class="rail-link" href="#sec-crossover"><span class="rail-num">§01</span><span>Findings × Formalization</span></a>
      <a class="rail-link" href="#sec-roi"><span class="rail-num">§02</span><span>Expansion ROI Backlog</span></a>
      <a class="rail-link" href="#sec-inspector"><span class="rail-num">§03</span><span>Per-Finding Lean Inspector</span></a>
      <a class="rail-link" href="#sec-baseline"><span class="rail-num">§04</span><span>Baseline Audit &amp; SHA Pins</span></a>
      <a class="rail-link" href="#sec-telemetry"><span class="rail-num">§05</span><span>Container &amp; Fault Barrier</span></a>
    </nav>
    <div class="rail-facts">
      <div class="rf-row"><span class="rf-k">Run ID</span><span class="rf-v">{_esc_clean(run_id)}</span></div>
      <div class="rf-row"><span class="rf-k">Formalization</span><span class="rf-v">{esc(f_status)}</span></div>
      <div class="rf-row"><span class="rf-k">Verification</span><span class="rf-v">{esc(v_status)}</span></div>
      <div class="rf-row"><span class="rf-k">Excerpts</span><span class="rf-v">{ex_matched}/{ex_total}</span></div>
      <div class="rf-row"><span class="rf-k">Theorems</span><span class="rf-v">{fmt_int(decls_audited)}</span></div>
      <div class="rf-row"><span class="rf-k">Vetted Claims</span><span class="rf-v">{fmt_int(total_cands)}</span></div>
    </div>
    <div class="rail-actions">
      <button type="button" id="btn-theme-toggle" class="btn-rail">Switch to Dark Theme</button>
      <button type="button" id="btn-print-report" class="btn-rail btn-rail-primary">Print / Save PDF</button>
      <button type="button" id="btn-export-json" class="btn-rail">Export Lean JSON</button>
    </div>
  </aside>

  <main class="doc-main">
    <section id="sec-overview" class="hero-card">
      <div class="hero-eyebrow">APPSEC REVIEW · INTERACTIVE SUITE ARTIFACT #06 · OFFLINE KERNEL CUSTODY</div>
      <h1 class="hero-title">Lean 4 Formalization &amp; Finding Verification Scorecard</h1>
      <p class="hero-sub">
        Cryptographically pinned source-excerpt verification (<code>check-sources.sh</code>), offline
        <code>leanchecker</code> kernel replay, and constructive counterexample vs. universal safety-theorem
        adjudication for <strong>{_esc_clean(target_repo)}</strong>.
      </p>
      <div class="hero-pills">
        <span class="hpill">Run: {_esc_clean(run_id)}</span>
        <span class="hpill">Target SHA: {_esc_clean(target_sha_disp)}</span>
        <span class="hpill">Toolchain: {_esc_clean(toolchain)}</span>
        <span class="hpill" data-job-badge="formalization">Formalization Job: <span class="badge {_job_status_badge_cls(f_status)}">{esc(f_status)}</span></span>
        <span class="hpill" data-job-badge="verification">Verification Job: <span class="badge {_job_status_badge_cls(v_status)}">{esc(v_status)}</span></span>
      </div>
      {banner_html}
    </section>

    <div class="kpi-grid" aria-label="Executive Lean KPI Cards">
      <div class="kpi-card" data-kpi="modeled_files">
        <div class="kpi-lbl">Modeled Target Files</div>
        <div class="kpi-val">{fmt_int(modeled_files)}</div>
        <div class="kpi-sub">{wvm_files} Whole-Value · {proj_files} Projection · {excl_files} Excluded · {unsup_files} Unsupported</div>
      </div>
      <div class="kpi-card" data-kpi="excerpts_verified">
        <div class="kpi-lbl">Excerpts Pin-Verified</div>
        <div class="kpi-val">{ex_matched}/{ex_total}</div>
        <div class="kpi-sub">SHA-256 byte-exact ({ex_mismatch} mismatched · {_safe_int(summary.get("excerpts_missing"))} missing)</div>
      </div>
      <div class="kpi-card" data-kpi="audited_theorems">
        <div class="kpi-lbl">Kernel-Audited Theorems</div>
        <div class="kpi-val">{fmt_int(decls_audited)}</div>
        <div class="kpi-sub">{forb_cnt} forbidden axioms · leanchecker {"verified" if summary.get("leanchecker_verified") else "not run"}</div>
      </div>
      <div class="kpi-card" data-kpi="findings_vetted">
        <div class="kpi-lbl">Findings Vetted by Lean</div>
        <div class="kpi-val">{fmt_int(total_cands)}</div>
        <div class="kpi-sub">{fmt_int(modeled_cands)} in modeled files · {fmt_int(wit_cnt)} witness artifacts ({esc(v_status)})</div>
      </div>
      <div class="kpi-card" style="border-top-color:#B91C1C;" data-kpi="corroborated_counterexample">
        <div class="kpi-lbl">Corroborated by Counterexample</div>
        <div class="kpi-val">{fmt_int(corr_cnt)}</div>
        <div class="kpi-sub"><code>COUNTEREXAMPLE_CHECKED</code> · constructive witness (0 sorryAx)</div>
      </div>
      <div class="kpi-card" style="border-top-color:#15803D;" data-kpi="refuted_kernel_proof">
        <div class="kpi-lbl">Refuted by Kernel Proof</div>
        <div class="kpi-val">{fmt_int(refuted_cnt)}</div>
        <div class="kpi-sub"><code>SOURCE_PROPERTY_PROVEN</code> · SHA-256 whole-value excerpt</div>
      </div>
      <div class="kpi-card" style="border-top-color:#0F766E;" data-kpi="model_proven_assumed">
        <div class="kpi-lbl">Model Proven (Assumed)</div>
        <div class="kpi-val">{fmt_int(mprov_cnt)}</div>
        <div class="kpi-sub"><code>MODEL_PROVEN</code> · <code>SOURCE_CORRESPONDENCE_ASSUMED</code></div>
      </div>
      <div class="kpi-card" style="border-top-color:#64748B;" data-kpi="unmodeled_scope">
        <div class="kpi-lbl">Outside Formalized Scope</div>
        <div class="kpi-val">{fmt_int(unmod_cnt)}</div>
        <div class="kpi-sub"><code>unmodeled_scope</code> (+ {fmt_int(inconc_cnt)} <code>inconclusive</code>)</div>
      </div>
    </div>

    <section id="sec-crossover" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 01 · EPISTEMIC CROSSOVER</div>
          <h2 class="sec-title">Findings vs. Formalization Crossover Analysis</h2>
        </div>
        <div class="sec-note">How SAST, Hunt Club &amp; ISR Blind Hunt findings intersect <code>formalization/coverage.md</code> and Lean 4 proofs</div>
      </div>

      {crossover_svg}

      <div class="sub-hdr"><span>1A. Pipeline Findings by <code>coverage.md</code> Fidelity Tier</span></div>
      <div class="table-wrap">
        <table class="data-tbl">
          <thead>
            <tr>
              <th>Coverage Tier</th>
              <th class="num-col">Total</th>
              <th class="num-col">Confirmed</th>
              <th class="num-col">Supported</th>
              <th class="num-col">Refuted / Dismissed</th>
              <th class="num-col">SAST</th>
              <th class="num-col">Hunt Club</th>
              <th class="num-col">ISR Blind</th>
              <th class="num-col">Lean Counterexample</th>
              <th class="num-col">Lean Refuted</th>
              <th class="num-col">Model Proven</th>
              <th class="num-col">Inconcl. / Unmodeled</th>
            </tr>
          </thead>
          <tbody>{''.join(cov_tbl_rows_html)}</tbody>
        </table>
      </div>

      <div class="sub-hdr"><span>1B. LLM Adjudication vs. Lean 4 Kernel Agreement Matrix</span></div>
      <div class="table-wrap">
        <table class="data-tbl">
          <thead>
            <tr>
              <th>LLM Pipeline State</th>
              <th class="num-col">COUNTEREXAMPLE_CHECKED</th>
              <th class="num-col">SOURCE_PROPERTY_PROVEN</th>
              <th class="num-col">MODEL_PROVEN (Assumed)</th>
              <th class="num-col">Inconclusive</th>
              <th class="num-col">Unmodeled Scope</th>
              <th class="num-col">Pending / Not Vetted</th>
              <th class="num-col">Row Total</th>
            </tr>
          </thead>
          <tbody>{''.join(ag_rows_html)}</tbody>
        </table>
      </div>

      <div class="epistemic-grid">
        <div class="ep-card">
          <strong style="color:#B91C1C;">COUNTEREXAMPLE_CHECKED (Corroborated)</strong>
          Lean kernel verified a concrete witness violating the formal specification predicate with zero <code>sorryAx</code>, feeding directly into <code>job_poc_generation</code> and developer dossiers.
        </div>
        <div class="ep-card">
          <strong style="color:#15803D;">SOURCE_PROPERTY_PROVEN (False-Positive Refuted)</strong>
          Universal safety theorem replayed by <code>leanchecker</code> over a SHA-256-verified <code>whole_value_model</code> C++ excerpt (no <code>native_decide</code>/<code>bv_decide</code>) refutes the claimed defect.
        </div>
        <div class="ep-card">
          <strong style="color:#0F766E;">MODEL_PROVEN · SOURCE_CORRESPONDENCE_ASSUMED</strong>
          Abstract functional law holds in Lean's <code>projection</code>, while a real C++ vulnerability can still exist in unmodeled framing, integer bounds, parser I/O, or memory ownership—never auto-suppressed.
        </div>
      </div>

      <div class="sub-hdr"><span>1C. Discovery Lanes (<code>SAST</code>, <code>Hunt Club</code>, <code>ISR Blind Hunt</code>) × Formalized Laws (<code>A–H</code>, <code>P1–P3</code>)</span></div>
      {laws_section_body}
    </section>

    <section id="sec-roi" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 02 · ENGINEERING ROADMAP</div>
          <h2 class="sec-title">Formalization Expansion ROI Backlog (“What To Formalize Next”)</h2>
        </div>
        <div class="sec-note">Unmodeled (<code>Excluded</code> / <code>Unsupported</code>) and <code>projection</code>-only files ranked by confirmed + high-severity density &amp; PoC count</div>
      </div>
      <div class="filter-bar">
        <div class="pill-group">
          <button type="button" class="fpill active" data-roi-filter="all">All Candidates ({len(roi_rows)})</button>
          <button type="button" class="fpill" data-roi-filter="cpp">C/C++ Native Files</button>
          <button type="button" class="fpill" data-roi-filter="projection">Projection -> Whole-Value Upgrades</button>
          <button type="button" class="fpill" data-roi-filter="unmodeled">Excluded / Unsupported</button>
          <button type="button" class="fpill" data-roi-filter="findings">With Actionable Findings</button>
        </div>
      </div>
      {roi_body_html}
    </section>

    <section id="sec-inspector" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 03 · SIDE-BY-SIDE PROOF INSPECTOR</div>
          <h2 class="sec-title">Interactive Per-Finding Target C++ &amp; Lean 4 Inspector</h2>
        </div>
        <div id="lean-visible-count" class="sec-note mono">{len(vetted)} / {len(vetted)} shown</div>
      </div>
      <div class="filter-bar">
        <div class="pill-group" role="group" aria-label="Filter by Lean Verdict">
          <button type="button" class="fpill active" data-lean-filter="all">All ({len(vetted)})</button>
          <button type="button" class="fpill" data-lean-filter="counterexample">Counterexample Witness ({corr_cnt})</button>
          <button type="button" class="fpill" data-lean-filter="refuted">Kernel Proof Refuted ({refuted_cnt})</button>
          <button type="button" class="fpill" data-lean-filter="model_proven">Model Proven (Assumed) ({mprov_cnt})</button>
          <button type="button" class="fpill" data-lean-filter="inconclusive">Inconclusive ({inconc_cnt})</button>
          <button type="button" class="fpill" data-lean-filter="unmodeled">Unmodeled Scope ({unmod_cnt})</button>
        </div>
        <div class="pill-group">
          <button type="button" class="fpill active" data-lane-filter="all">All Lanes</button>
          <button type="button" class="fpill" data-lane-filter="sast_lead">SAST</button>
          <button type="button" class="fpill" data-lane-filter="hunt_club">Hunt Club</button>
          <button type="button" class="fpill" data-lane-filter="isr_blind">ISR Blind</button>
          <input type="search" id="lean-inspector-search" class="search-box" placeholder="Search claim, file, CWE, module, theorem..." aria-label="Search vetted findings"/>
          <button type="button" id="btn-expand-all" class="fpill">Expand All</button>
          <button type="button" id="btn-collapse-all" class="fpill">Collapse All</button>
        </div>
      </div>
      {inspector_drawers_html}
    </section>

    <section id="sec-baseline" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 04 · BASELINE CUSTODY &amp; CORRESPONDENCE</div>
          <h2 class="sec-title">Baseline <code>formalization/</code> Audit, <code>check-sources.sh</code> SHA-256 Pins &amp; Negative Controls</h2>
        </div>
        <div class="sec-note">Pure-Python byte-exact excerpt verification (never executing target shell scripts) + <code>AxisSwap.lean</code> soundness check</div>
      </div>

      <div class="sub-hdr">
        <span>4A. <code>check-sources.sh</code> SHA-256 Source-Excerpt Bindings ({ex_matched}/{ex_total} Verified)</span>
      </div>
      {pin_tbl_html}

      <div class="sub-hdr">
        <span>4B. Negative Control Counterexample Verification (<code>AxisSwap.lean</code>)</span>
      </div>
      {neg_section_html}

      <div class="sub-hdr">
        <span>4C. Per-File <code>formalization/coverage.md</code> Status, Fidelity &amp; Law Mapping ({len(cov_files)} Files)</span>
      </div>
      {cov_map_html}
      {decl_drawer_html}
    </section>

    <section id="sec-telemetry" class="sec-block">
      <div class="sec-hdr">
        <div>
          <div class="sec-eyebrow">SECTION 05 · ISOLATION, RESOURCE CAPS &amp; RESILIENCE</div>
          <h2 class="sec-title"><code>tool-lean</code> Container Telemetry, <code>lean_obligation_writer</code> Usage &amp; 3-Layer Fault Barrier</h2>
        </div>
        <div class="sec-note">Offline container caps (<code>--cpus {cpus_cap} --memory {mem_cap}</code>) and non-halting <code>COMPLETED_WITH_GAPS</code> guarantees</div>
      </div>

      <div class="telem-grid">
        <div class="telem-card">
          <h4><code>tool-lean</code> Offline Container Caps</h4>
          <div class="kv-list">
            <div class="kv-row"><span class="kv-k">Catalog Image</span><span class="kv-v">{img_tag}</span></div>
            <div class="kv-row"><span class="kv-k">Pinned Digest</span><span class="kv-v">{esc(img_dig_disp)}</span></div>
            <div class="kv-row"><span class="kv-k">Docker CPU / Memory</span><span class="kv-v">--cpus {cpus_cap} --memory {mem_cap} (swap {swap_cap})</span></div>
            <div class="kv-row"><span class="kv-k">Lean Heap / Heartbeats</span><span class="kv-v">-M {fmt_int(_safe_int(caps.get("lean_memory_mb"), 3072))} MiB · -T {fmt_int(_safe_int(caps.get("lean_max_heartbeats"), 200000))}</span></div>
            <div class="kv-row"><span class="kv-k">Isolation Posture</span><span class="kv-v">network={_esc_clean(caps.get("network"), "none")} · rootfs={_esc_clean(caps.get("root_filesystem"), "read-only")}</span></div>
            <div class="kv-row"><span class="kv-k">Formalization Wall / Tool</span><span class="kv-v">{esc(form_wall)} (tool {esc(tool_wall)})</span></div>
            <div class="kv-row"><span class="kv-k">Kernel Checks / Timeouts / OOMs</span><span class="kv-v">{fmt_int(_safe_int(telemetry.get("kernel_checks_total")))} checks · {_safe_int(telemetry.get("kernel_timeouts"))} T/O · {_safe_int(telemetry.get("kernel_ooms"))} OOM</span></div>
          </div>
        </div>

        <div class="telem-card">
          <h4><code>lean_obligation_writer</code> LLM Telemetry</h4>
          <div class="kv-list">
            <div class="kv-row"><span class="kv-k">Worker Role</span><span class="kv-v">lean_obligation_writer</span></div>
            <div class="kv-row"><span class="kv-k">Served / Configured Model</span><span class="kv-v">{served_models_disp}</span></div>
            <div class="kv-row"><span class="kv-k">LLM Invocations</span><span class="kv-v">{fmt_int(_safe_int(telemetry.get("llm_calls")))}</span></div>
            <div class="kv-row"><span class="kv-k">Input / Output Tokens</span><span class="kv-v">{fmt_tokens(_safe_int(telemetry.get("llm_input_tokens")))} in / {fmt_tokens(_safe_int(telemetry.get("llm_output_tokens")))} out</span></div>
            <div class="kv-row"><span class="kv-k">Total Tokens</span><span class="kv-v">{fmt_tokens(_safe_int(telemetry.get("llm_total_tokens")))}</span></div>
            <div class="kv-row"><span class="kv-k">Response Remediations Used</span><span class="kv-v">{fmt_int(_safe_int(telemetry.get("llm_remediations_used")))} (3-retry contract)</span></div>
            <div class="kv-row"><span class="kv-k">Verification Job Wall</span><span class="kv-v">{esc(verif_wall)}</span></div>
          </div>
        </div>

        <div class="telem-card">
          <h4>Soundness &amp; Custody Summary</h4>
          <div class="kv-list">
            <div class="kv-row"><span class="kv-k">lake build Verified</span><span class="kv-v">{str(bool(summary.get("build_verified"))).lower()}</span></div>
            <div class="kv-row"><span class="kv-k">leanchecker Kernel Replay</span><span class="kv-v">{str(bool(summary.get("leanchecker_verified"))).lower()}</span></div>
            <div class="kv-row"><span class="kv-k">Axiom Audit Passed</span><span class="kv-v">{str(bool(summary.get("axiom_audit_passed"))).lower()} ({forb_cnt} forbidden)</span></div>
            <div class="kv-row"><span class="kv-k">Sealed .olean Cache Published</span><span class="kv-v">{str(bool(summary.get("cache_published"))).lower()}</span></div>
            <div class="kv-row"><span class="kv-k">Negative Controls Passed</span><span class="kv-v">{_safe_int(summary.get("negative_controls_passed"))}/{_safe_int(summary.get("negative_controls_total"))}</span></div>
            <div class="kv-row"><span class="kv-k">Forbidden Tactics Blocked</span><span class="kv-v">sorry · native_decide · bv_decide</span></div>
            <div class="kv-row"><span class="kv-k">Recorded Lean Gaps</span><span class="kv-v">{fmt_int(_safe_int(summary.get("lean_gaps_count")))}</span></div>
          </div>
        </div>
      </div>

      <div class="sub-hdr"><span>3-Layer Non-Halting <code>COMPLETED_WITH_GAPS</code> Fault Barrier</span></div>
      <div class="table-wrap">
        <table class="data-tbl">
          <thead><tr><th>Fault-Barrier Layer</th><th>Runtime Wrapper</th><th>Non-Halting Pipeline Guarantee</th></tr></thead>
          <tbody>{fb_rows_html}</tbody>
        </table>
      </div>
      {gaps_banner}
    </section>
  </main>
</div>
<script id="lean-verification-data" type="application/json">{embedded_json}</script>
<script>{_LEAN_REPORT_JS}</script>
</body>
</html>
"""


__all__ = ["render_lean_verification_html"]
