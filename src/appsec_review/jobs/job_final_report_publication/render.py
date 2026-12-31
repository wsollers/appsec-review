"""Render ``final-report.md`` from ``final-report.json``, deterministically.

The renderer is a pure function of the report, verified private-format references and two display
bounds: the same input gives byte-identical output. It reads no clock, locale, environment or file.
Every string that came from a
review artifact is shown inside a code span after control characters and backticks are removed, so
document text can never become Markdown structure or HTML.
"""
from __future__ import annotations

from collections import Counter
import re
from typing import Any, Iterable, Mapping, Sequence

from appsec_review.jobs import library_reachability_view, source_only_view, verifier_results_view
from appsec_review.observability.funnel import (
    COST_BASIS,
    FUNNEL_STAGE_ORDER,
    RATE_CARD_VERSION,
    SCHEMA as EFFECTIVENESS_FUNNEL_SCHEMA,
    STAGE_LABELS,
    compute_report_funnel,
)
from appsec_review.reporting.dimensions import build_radar_tracker
from appsec_review.reporting.dossier_receipts import FORMAT_LEGACY, FORMAT_UNLOADED
from appsec_review.reporting.lean_marks import (
    NONE_LEFT,
    NOTICE,
    NOTICE_TITLE,
    PAGE_HTML,
    PAGE_MARKDOWN,
    SECTION,
    SEE_PAGE,
    main_list,
    mark_fields,
    notice_lines,
    set_apart,
)
from appsec_review.reporting.review_scope import (
    issue_markdown, owasp_markdown, rating_fields, rating_label, summary_line,
)
from appsec_review.reporting.text import metric_text
from appsec_review.reporting.unchecked_claims import left_out_note, listed_claims
from appsec_review.reporting.executive_posture import (
    SUPPLY_CHAIN_REACHABILITY_REASON,
    build_attack_chain_cards,
    build_executive_posture,
    build_named_coverage_gaps,
    build_remediation_roadmap,
)
from appsec_review.review import verifier_models

from .report import FAST_TRIAGE_PROFILES, RENDERER, default_profile_funnel_hints

DIMENSION_LABELS = (("technical_severity", "Technical severity"),
                    ("exploitability_confidence", "Exploitability confidence"),
                    ("environmental_business_impact", "Environmental and business impact"),
                    ("remediation_priority", "Remediation priority"))
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def code(value: Any) -> str:
    """A value as an inline code span that cannot break out of itself."""
    text = _CONTROL.sub(" ", str(value)).replace("`", "'").strip()
    return f"`{text}`"


def plain(value: Any) -> str:
    """Prose from a fixed generator, with markup characters neutralised."""
    text = _CONTROL.sub(" ", str(value)).strip()
    return re.sub(r"([\\`*{}\[\]<>#|~])", r"\\\1", text)


def _ids(values: Sequence[str], limit: int) -> str:
    shown = ", ".join(code(item) for item in values[:limit])
    rest = len(values) - limit
    if not values:
        return "none"
    if limit == 0:
        return f"{len(values)} (not listed here; see final-report.json)"
    return shown + (f" and {rest} more (see final-report.json)" if rest > 0 else "")


def _counts(counts: Mapping[str, int]) -> str:
    return ", ".join(f"{key} {value}" for key, value in counts.items()) or "none"


def _dimension(value: Mapping[str, Any] | None) -> str:
    if value is None:
        return "not produced (a gap, not a low value)"
    rating = "unrated" if value["rating"] is None else code(value["rating"])
    number = "" if value.get("value") is None else f", value {value['value']}"
    return f"{rating} on scale {code(value['scale'])}{number}"


def _pending_lines(block: Mapping[str, Any]) -> list[str]:
    """The explicit label of a finding whose ship-block decision is pending (never "does not block")."""
    if block["status"] != "decision_pending":
        return []
    missing = ", ".join(code(name) for name in block["missing_factors"]) or "the technical severity rating itself"
    bounds = ""
    if block["technical_severity_floor"] is not None:
        bounds = (f"; the missing factors leave the severity between {code(block['technical_severity_floor'])} "
                  f"and {code(block['technical_severity_ceiling'])}")
    return [f"- **decision pending: severity not yet rated; what is missing: {missing}{bounds}**. "
            "This is neither a ship-blocking decision nor a release decision."]


def _judge(verdict: Mapping[str, Any] | None, independence: Mapping[str, Any]) -> str:
    """The accepted judge verdict, shown beside the state; a disagreement with the state is never hidden."""
    if verdict is None:
        return "no judge verdict (the judge did not run for this claim)"
    note = "; the judge disagrees with this finding's state" if verdict["disagrees_with_state"] else ""
    distinct = {True: "yes", False: "no", None: "unknown"}[independence.get("judge_model_distinct")]
    return f"{code(verdict['verdict'])}{note}; judge model distinct {distinct}"


def _finding(index: int, item: Mapping[str, Any], settings: Mapping[str, int], *, unconfirmed: bool = False) -> list[str]:
    block, independence = item["ship_block"], item["independence"]
    heading = "unconfirmed " if unconfirmed and item["label"] != verifier_models.UNCHECKED else ""
    lines = [f"### {index}. {code(item['title'])}", "",
             f"- {heading}finding package {code(item['finding_package_id'])}, claim {code(item['claim_id'])}, "
             f"lane {code(item['lane'])}, state {code(item['state'])} ({code(item['label'])})",
             f"- ship-block status {code(block['status'])} under {code(block['policy'])}; reasons: "
             f"{', '.join(code(reason) for reason in block['reasons']) or 'none'}",
             f"- technical severity used by the policy: {'unrated' if block['technical_severity'] is None else code(block['technical_severity'])}",
             *(f"- {label}: {plain(text)}" for label, text in (*rating_fields(item), *mark_fields(item))),
             *_pending_lines(block),
             f"- independence: independent verifier {'yes' if independence['independent'] else 'no'}, provider distinct "
             f"{'yes' if independence['provider_distinct'] else 'no'}, verifier model distinct "
             f"{'yes' if independence['verifier_model_distinct'] else 'no'}",
             f"- verifiers: {plain(verifier_models.finding_words(independence))}",
             f"- judge: {_judge(item['judge_verdict'], independence)}",
             f"- direct evidence relations ({len(item['direct_evidence'])}): "
             f"{_ids(item['direct_evidence'], settings['evidence'])}",
             f"- analyst-assessed relations, recorded but not counted ({len(item['analyst_assessed_evidence'])}): "
             f"{_ids(item['analyst_assessed_evidence'], settings['evidence'])}"]
    if item["missing_predicates"]:
        lines.append("- missing predicates: " + ", ".join(code(name) for name in item["missing_predicates"]))
    lines.append(f"- gaps ({len(item['gap_ids'])}): {_ids(item['gap_ids'], settings['gaps'])}")
    if item["scores"]:
        lines.append("- scores (separate dimensions, never combined):")
        for score in item["scores"]:
            provider = score["provider"]
            native = score["native"]
            label = "no native rating" if native["rating"] is None else f"native rating {code(native['rating'])}"
            lines.append(f"  - {code(provider['id'])} ({code(provider['implementation'])}), {label}")
            lines.extend(f"    - {title}: {_dimension(score[key])}" for key, title in DIMENSION_LABELS)
            assessment = score["severity_assessment"]
            bounds = (f", severity between {code(assessment['severity_floor'])} and {code(assessment['severity_ceiling'])}"
                      if assessment["assessment"] == "unrated" and assessment["severity_floor"] is not None else "")
            lines.append(f"    - severity assessment: {code(assessment['assessment'])}{bounds}")
            if score["missing_factors"]:
                lines.append("    - missing factors: " + ", ".join(code(name) for name in score["missing_factors"]))
    else:
        lines.append("- scores: none (a gap)")
    return lines + [""]


def _section(title: str, items: Iterable[Mapping[str, Any]], settings: Mapping[str, int], empty: str,
             *, unconfirmed: bool = False, note: str | None = None) -> list[str]:
    items = list(items)
    lines = [f"## {title}", ""]
    if not items:
        return lines + [empty, ""]
    if note:
        lines += [note, ""]
    for index, item in enumerate(items, 1):
        lines.extend(_finding(index, item, settings, unconfirmed=unconfirmed))
    return lines


def _marked_section(title: str, items: Sequence[Mapping[str, Any]], settings: Mapping[str, int], empty: str,
                    *, unconfirmed: bool = False, note: str | None = None) -> list[str]:
    """A main list without the findings that have a section of their own."""
    return _section(title, main_list(items), settings, NONE_LEFT if items else empty, unconfirmed=unconfirmed, note=note)


def _set_apart_lines(report: Mapping[str, Any], settings: Mapping[str, int]) -> list[str]:
    findings, backlog = set_apart(report["findings"]), set_apart(report["verification_backlog"])
    if not findings and not backlog:
        return []
    lines = [f"## {SECTION}", "", SEE_PAGE, ""]
    for index, item in enumerate([*findings, *backlog], 1):
        lines += _finding(index, item, settings, unconfirmed=index > len(findings))
    return lines


def _dimensions(radar: Mapping[str, Any]) -> list[str]:
    """The 12-axis, 4-series security radar & verification funnel table."""
    axes = radar["axes"]
    unclassified = radar["unclassified_packages"]
    lines = [
        "## Coverage by security dimension",
        "",
        "| Key | Dimension | Surface exposure | Verified coverage | Corroborated leads | Confirmed High/Crit (All) | Coverage posture |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for ax in axes:
        s = ax["series"]
        posture = (
            code("UNVERIFIED_COVERAGE_GAP")
            if ax["coverage_status"] in {"unverified_gap", "partial_coverage_gap"}
            else code(ax["coverage_status"])
        )
        qualifications = list(ax["gap_reasons"]) + [
            f"metric: {reason}" for reason in s["corroborated_leads"].get("gap_reasons", ())
        ]
        lines.append(
            f"| {ax['key']} | {plain(ax['label'])} | {metric_text(s['surface_exposure']['raw_count'])} "
            f"({metric_text(s['surface_exposure']['score'])}) | {metric_text(s['verified_coverage']['score'], '%')} | "
            f"{metric_text(s['corroborated_leads']['raw_count'])} | "
            f"{s['confirmed_high_critical']['raw_count']} ({s['confirmed_high_critical']['all_confirmed_count']}) | "
            f"{posture}{'; ' + plain(', '.join(qualifications)) if qualifications else ''} |"
        )
    lines += [
        "",
        f"Claim and finding counts come from accepted packages' titles (`<predicate> (<CWE>)`); {unclassified} package(s) "
        "named no member of the vocabulary and are counted in no dimension. Missing, skipped or partial coverage "
        "is explicitly marked as an Unverified Coverage Gap and is never evidence that a security domain is clean. "
        "Exposure, inspection and corroboration require explicit telemetry; N/A means unknown, not zero. "
        "Corroboration metric gaps do not change independently measured coverage.",
        "",
    ]
    return lines


def _roadmap(report: Mapping[str, Any]) -> list[str]:
    roadmap = report.get("remediation_roadmap")
    if roadmap is None:
        roadmap = build_remediation_roadmap(report)
    title_by_pkg = {
        str(f.get("finding_package_id")): str(f.get("title") or f.get("finding_package_id"))
        for f in (report.get("findings") or ())
        if isinstance(f, Mapping) and f.get("finding_package_id")
    }
    not_final = {str(row["finding_package_id"]): label for row in report.get("findings") or ()
                 if (label := rating_label(row))}
    lines = ["## Prioritized remediation roadmap", ""]
    if not roadmap:
        return lines + ["No confirmed finding packages require remediation scheduling.", ""]
    lines += [
        "| Rank | Tier | Severity | Domain | Issue | Package | Validation status | PoC posture |",
        "|---:|---|---|---|---|---|---|---|",
    ]
    for row in roadmap:
        poc = row["poc_posture"]
        pkg_id = str(row["finding_package_id"])
        issue_lbl = plain(title_by_pkg.get(pkg_id) or pkg_id)
        severity = code(row["technical_severity"]) + (f"; {plain(not_final[pkg_id])}" if pkg_id in not_final else "")
        lines.append(
            f"| {row['rank']} | {code(row['priority_tier'])} | {severity} | "
            f"{code(row['domain_id'])} | {issue_lbl} | {code(pkg_id)} | "
            f"{code(row['validation_status'])} | "
            f"{code(poc['status'])} ({code(poc['generated_code_execution'])}) |"
        )
    lines.append("")
    return lines


def resolve_report_funnel(report: Mapping[str, Any]) -> dict[str, Any]:
    """Return a complete, deterministic 10-stage effectiveness funnel without mutating ``report``."""
    cfg_prof = ((report.get("provenance") or {}).get("configuration_profile")
                if isinstance(report.get("provenance"), Mapping) else None)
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
        prof_name = (
            cfg_prof.get("name")
            if isinstance(cfg_prof, Mapping) and isinstance(cfg_prof.get("name"), str)
            else trunc.get("profile")
        )
        if isinstance(prof_name, str) and not trunc.get("profile"):
            trunc["profile"] = prof_name
        if prof_name in FAST_TRIAGE_PROFILES:
            if trunc.get("club_enabled") is None:
                trunc["club_enabled"] = False
            if trunc.get("judge_mode") is None:
                trunc["judge_mode"] = "conflict"
            trunc["has_truncations_or_skips"] = True
        out["truncation_and_exclusions"] = trunc
        return out
    hints = default_profile_funnel_hints(cfg_prof, raw if isinstance(raw, Mapping) else None)
    return compute_report_funnel(report, run_funnel=hints)


def _fmt_funnel_int(val: Any) -> str:
    if val is None or isinstance(val, bool) or not isinstance(val, int):
        return "N/A"
    return str(val)


def _fmt_funnel_pct(val: Any) -> str:
    if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
        return "N/A"
    return f"{float(val) * 100.0:.1f}%"


def _truncation_banner_lines(funnel: Mapping[str, Any]) -> list[str]:
    trunc = funnel.get("truncation_and_exclusions")
    if not isinstance(trunc, Mapping):
        return []
    prof = trunc.get("profile")
    prof_str = str(prof) if isinstance(prof, str) and prof else "N/A"
    active = bool(trunc.get("has_truncations_or_skips")) or prof_str in FAST_TRIAGE_PROFILES
    if not active:
        return []
    club_val = trunc.get("club_enabled")
    club_str = "disabled" if club_val is False else ("enabled" if club_val is True else "N/A")
    jmode_val = trunc.get("judge_mode")
    jmode_str = str(jmode_val) if isinstance(jmode_val, str) and jmode_val else "N/A"
    judge_suffix = " (non-conflict judging disabled)" if jmode_str == "conflict" else ""
    fast_note = (
        f" Fast-triage configuration {code(prof_str)} prioritizes rapid signal and is NOT an exhaustive full-corpus audit."
        if prof_str in FAST_TRIAGE_PROFILES
        else " Bounded triage exclusions or caps apply; this scan is NOT an exhaustive full-corpus audit."
    )
    return [
        "> **TRUNCATION & EXCLUSION CALLOUT — BOUNDED SCAN SCOPE**",
        f">{fast_note}",
        f"> - Posture: configuration profile {code(prof_str)}; "
        f"6-team SAST-blind Independent Review Club {code(club_str)}; "
        f"adjudication judge mode {code(jmode_str)}{judge_suffix}.",
        f"> - Skipped & capped counts: skipped medium leads {code(_fmt_funnel_int(trunc.get('skipped_medium_leads')))}, "
        f"skipped low leads {code(_fmt_funnel_int(trunc.get('skipped_low_leads')))}, "
        f"left out by severity policy or first check {code(_fmt_funnel_int(trunc.get('skipped_severity_policy_total')))}, "
        f"excluded out-of-scope observations {code(_fmt_funnel_int(trunc.get('excluded_observations_total')))}, "
        f"budget-truncated packages {code(_fmt_funnel_int(trunc.get('truncated_packages_count')))}, "
        f"capped remediation candidates {code(_fmt_funnel_int(trunc.get('capped_remediation_candidates')))}.",
        "> - Skipped leads, excluded paths, and truncated packages are named scope limits, never evidence that unreviewed code is clean.",
        "",
    ]


def _effectiveness_funnel_lines(funnel: Mapping[str, Any]) -> list[str]:
    stages = funnel.get("stages") if isinstance(funnel.get("stages"), Mapping) else {}
    stage_rows = funnel.get("stage_rows") if isinstance(funnel.get("stage_rows"), Sequence) else ()
    trunc = funnel.get("truncation_and_exclusions") if isinstance(funnel.get("truncation_and_exclusions"), Mapping) else {}
    costs = funnel.get("costs") if isinstance(funnel.get("costs"), Mapping) else {}
    timing = funnel.get("timing") if isinstance(funnel.get("timing"), Mapping) else {}
    scanners = funnel.get("scanner_matrix") if isinstance(funnel.get("scanner_matrix"), Sequence) else ()

    prof_val = trunc.get("profile")
    prof_str = str(prof_val) if isinstance(prof_val, str) and prof_val else "N/A"
    bmode_val = funnel.get("build_mode")
    bmode_str = str(bmode_val) if bmode_val in {"enabled", "disabled"} else (
        "disabled" if prof_str.endswith("-no-build") else "enabled"
    )
    ccond_str = "source_only" if bmode_str == "disabled" else "build_context"
    club_val = trunc.get("club_enabled")
    club_str = "disabled" if club_val is False else ("enabled" if club_val is True else "N/A")
    jmode_val = trunc.get("judge_mode")
    jmode_str = str(jmode_val) if isinstance(jmode_val, str) and jmode_val else "N/A"

    chain_parts = [
        f"{code(st)} ({_fmt_funnel_int(stages.get(st))})"
        for st in FUNNEL_STAGE_ORDER
    ]
    lines: list[str] = [
        "## Effectiveness, cost, and loss funnel",
        "",
        f"- triage & verification posture: configuration profile {code(prof_str)}; "
        f"build mode {code(bmode_str)} ({code(ccond_str)}); "
        f"6-team SAST-blind Independent Review Club {code(club_str)}; "
        f"adjudication judge mode {code(jmode_str)}",
    ]

    basis = str(costs.get("cost_basis") or COST_BASIS)
    rc_ver = str(costs.get("rate_card_version") or RATE_CARD_VERSION)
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
        cpf = costs.get("cost_per_confirmed_finding")
        cpf_txt = f"${float(cpf):.4f}" if isinstance(cpf, (int, float)) and not isinstance(cpf, bool) else "N/A"
        unpriced = [str(m) for m in (costs.get("unpriced_models") or ()) if m]
        usd_txt = (f"${float(usd):.4f}" if isinstance(usd, (int, float)) and not isinstance(usd, bool)
                   else "no price" if unpriced else "N/A")
        unpriced_note = (
            "; unpriced models: " + ", ".join(code(m) for m in unpriced)
            if unpriced
            else ""
        )
        missing = costs.get("missing_usage_calls")
        missing_note = (
            f"; {_fmt_funnel_int(missing)} calls reported incomplete token counts, so the estimate is low"
            if isinstance(missing, int) and missing > 0
            else ""
        )
        lines.append(
            f"- rate-card model cost estimate ({code(basis)}, rate card {code(rc_ver)} — estimate, not billing): "
            f"{code(usd_txt)} across {_fmt_funnel_int(disp_calls)} dispatched / {_fmt_funnel_int(reused_calls)} reused calls "
            f"({_fmt_funnel_int(in_tok)} input / {_fmt_funnel_int(out_tok)} output / {_fmt_funnel_int(cache_tok)} cache tokens); "
            f"cost per confirmed finding {code(cpf_txt)}{unpriced_note}{missing_note}; "
            "counts the calls logged before this report was assembled"
        )
        for mrow in by_model:
            m_usd = mrow.get("estimated_usd_cost")
            m_usd_txt = f"${float(m_usd):.4f}" if isinstance(m_usd, (int, float)) and not isinstance(m_usd, bool) else "N/A (unpriced)"
            lines.append(
                f"  - model {code(str(mrow.get('provider') or 'unknown') + '/' + str(mrow.get('model') or 'unknown'))}: "
                f"{code(m_usd_txt)} ({_fmt_funnel_int(mrow.get('dispatched_calls'))} calls; "
                f"{_fmt_funnel_int(mrow.get('input_tokens'))} in / {_fmt_funnel_int(mrow.get('output_tokens'))} out / "
                f"{_fmt_funnel_int(mrow.get('cache_tokens'))} cache)"
            )
    else:
        lines.append(
            f"- rate-card model cost estimate ({code(basis)}, rate card {code(rc_ver)} — estimate, not billing): "
            + ("no model calls were logged before this report was assembled" if costs.get("pricing_complete") is True
               else "N/A (this run's model call log could not be read)")
        )

    wall_s = timing.get("total_wall_clock_seconds")
    crit_s = timing.get("critical_path_seconds")
    crit_jobs = [str(j) for j in (timing.get("critical_path_jobs") or ()) if j]
    if (isinstance(wall_s, (int, float)) and not isinstance(wall_s, bool)) or (
        isinstance(crit_s, (int, float)) and not isinstance(crit_s, bool)
    ):
        wall_txt = f"{float(wall_s):.1f}s" if isinstance(wall_s, (int, float)) and not isinstance(wall_s, bool) else "N/A"
        crit_txt = f"{float(crit_s):.1f}s" if isinstance(crit_s, (int, float)) and not isinstance(crit_s, bool) else "N/A"
        crit_chain = " -> ".join(code(j) for j in crit_jobs) if crit_jobs else "N/A"
        lines.append(
            f"- execution timing: total wall-clock {code(wall_txt)}; critical path {code(crit_txt)} ({crit_chain})"
        )
    else:
        lines.append("- execution timing: N/A (job timing logs are not bound into the gate projection)")

    valid_scanners = [s for s in scanners if isinstance(s, Mapping)]
    if valid_scanners:
        st_counts = Counter(str(s.get("status") or "unknown") for s in valid_scanners)
        tally = ", ".join(f"{code(k)}={v}" for k, v in sorted(st_counts.items()))
        lines.append(f"- scanner execution summary: {tally}")
    else:
        lines.append("- scanner execution summary: N/A (scanner telemetry not bound into the gate projection)")

    lines.extend([
        "- 10-stage funnel progression: " + " -> ".join(chain_parts),
        "",
        "| # | Stage | Description | Count | Step retention | From raw | Sub-metrics / notes |",
        "|---:|---|---|---:|---:|---:|---|",
    ])

    row_by_stage = {
        str(r.get("stage")): r
        for r in stage_rows
        if isinstance(r, Mapping) and isinstance(r.get("stage"), str)
    }
    for idx, st_key in enumerate(FUNNEL_STAGE_ORDER, 1):
        row = row_by_stage.get(st_key) or {}
        cnt = row.get("count") if "count" in row else stages.get(st_key)
        step_ret = "-" if idx == 1 else _fmt_funnel_pct(row.get("retention_from_previous"))
        raw_conv = _fmt_funnel_pct(row.get("conversion_from_raw"))
        sub = row.get("sub_metric")
        if isinstance(sub, Mapping) and sub.get("name"):
            note = f"{code(sub['name'])}: {_fmt_funnel_int(sub.get('count'))}"
        elif cnt is None:
            note = "stage not run or artifact not bound"
        else:
            note = "-"
        desc = plain(row.get("label") or STAGE_LABELS.get(st_key, st_key))
        lines.append(
            f"| {idx} | {code(st_key)} | {desc} | {_fmt_funnel_int(cnt)} | {step_ret} | {raw_conv} | {note} |"
        )
    lines.append("")

    if valid_scanners:
        lines.extend([
            "| Scanner | Producer job | Status | Raw findings | Gaps | Detail |",
            "|---|---|---|---:|---:|---|",
        ])
        for sc in valid_scanners:
            det_raw = sc.get("detail")
            det_txt = plain(det_raw) if isinstance(det_raw, str) and det_raw.strip() else "-"
            lines.append(
                f"| {code(sc.get('scanner') or 'unknown')} | {code(sc.get('job_id') or 'unknown')} | "
                f"{code(sc.get('status') or 'unknown')} | {_fmt_funnel_int(sc.get('raw_findings'))} | "
                f"{_fmt_funnel_int(sc.get('gap_count'))} | {det_txt} |"
            )
        lines.append("")

    return lines


def _source_only_lines(document: Mapping[str, Any] | None) -> list[str]:
    """Both verdicts on every finding. The findings on which they differ come first and are marked."""
    if document is None:
        return []
    lines = [f"## {source_only_view.TITLE}", "", source_only_view.NOTE, ""]
    lines += [f"- {label.lower()}: {plain(text)}" for label, text in source_only_view.summary_lines(document)]
    lines += [f"- gap: {plain(gap)}" for gap in source_only_view.general_gaps(document)]
    rows = source_only_view.ordered_rows(document)
    if rows:
        lines += ["", "| | Finding | Review | Source only | Statement and reason |", "|---|---|---|---|---|"]
    for row in rows:
        lines.append(" | ".join((
            "| **differs**" if row.get("comparison") == "differ" else "| ", plain(row.get("claim_id")),
            plain(source_only_view.review_words(row)),
            source_only_view.VERDICT_WORDS.get(row.get("verdict"), "unknown"),
            f"{plain(row.get('statement'))} — {plain(source_only_view.row_reason(row))} |")))
    return [*lines, ""]


def _unchecked_lines(report: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """The claims that all verifiers confirmed and no machine check could judge, next to the confirmed findings."""
    if not rows:
        return []
    lines = [f"## {verifier_results_view.UNCHECKED_TITLE}", "", verifier_results_view.UNCHECKED_NOTE, ""]
    if left_out := left_out_note(report, rows):
        lines += [left_out, ""]
    for index, row in enumerate(rows, 1):
        lines += [f"### {index}. {plain(row['title'] or row['claim_id'])}", "",
                  *(f"- {label}: {plain(text)}" for label, text in row["facts"]), ""]
    return lines


def _verifier_lines(document: Mapping[str, Any] | None) -> list[str]:
    """The claims on which the verifiers have no joint result, apart from the findings."""
    if document is None:
        return []
    lines = [f"## {verifier_results_view.title(document)}", "", verifier_results_view.note(document), ""]
    lines += [f"- {label.lower()}: {plain(text)}" for label, text in verifier_results_view.summary_lines(document)]
    lines += [f"- {plain(text)}" for text in verifier_results_view.chain_lines(document)]
    rows = verifier_results_view.table_rows(document)
    if rows:
        lines += ["", "| " + " | ".join(verifier_results_view.HEADINGS) + " |", "|---|---|---|"]
        lines += ["| " + " | ".join(plain(value) for value in row) + " |" for row in rows]
    return [*lines, ""]


def _library_lines(document: Mapping[str, Any] | None) -> list[str]:
    """Known vulnerabilities of bundled libraries, the reachable ones first."""
    if document is None:
        return []
    lines = [f"## {library_reachability_view.TITLE}", "", library_reachability_view.NOTE, ""]
    lines += [f"- {label.lower()}: {plain(text)}" for label, text in library_reachability_view.summary_lines(document)]
    lines += [f"- {plain(note)}" for note in library_reachability_view.notes(document)]
    rows, _left_out = library_reachability_view.table_rows(document)
    if rows:
        lines += ["", "| " + " | ".join(library_reachability_view.HEADINGS) + " |", "|" + "---|" * len(library_reachability_view.HEADINGS)]
        lines += ["| " + " | ".join(plain(value) for value in row) + " |" for row in rows]
    return [*lines, ""]


def _lean_verification_lines(lean_context: Any) -> list[str]:
    if lean_context is None:
        return []
    if isinstance(lean_context, Mapping):
        available = bool(lean_context.get("available", False))
        form_status = str(lean_context.get("formalization_status") or "unavailable")
        verif_status = str(lean_context.get("verification_status") or "unavailable")
        form_summary = lean_context.get("formalization_summary")
        verif_summary = lean_context.get("verification_summary")
        raw_items = lean_context.get("items") or ()
        raw_gaps = lean_context.get("gaps") or ()
    else:
        available = bool(getattr(lean_context, "available", False))
        form_status = str(getattr(lean_context, "formalization_status", "unavailable") or "unavailable")
        verif_status = str(getattr(lean_context, "verification_status", "unavailable") or "unavailable")
        form_summary = getattr(lean_context, "formalization_summary", None)
        verif_summary = getattr(lean_context, "verification_summary", None)
        raw_items = getattr(lean_context, "items", ()) or ()
        raw_gaps = getattr(lean_context, "gaps", ()) or ()

    items_list = list(raw_items) if isinstance(raw_items, Sequence) and not isinstance(raw_items, (str, bytes)) else []
    gaps_list = [str(g) for g in raw_gaps if isinstance(g, str) and g.strip()] if isinstance(raw_gaps, Sequence) and not isinstance(raw_gaps, (str, bytes)) else []

    if (
        not available
        and not items_list
        and form_status in {"unavailable", "not_applicable"}
        and verif_status in {"unavailable", "not_applicable"}
        and not gaps_list
    ):
        return []

    lines: list[str] = ["### Lean 4 Formalization & Forked Finding Verification", ""]
    if isinstance(form_summary, Mapping):
        axiom_audit = form_summary.get("axiom_audit") if isinstance(form_summary.get("axiom_audit"), Mapping) else {}
        f_counts = form_summary.get("counts") if isinstance(form_summary.get("counts"), Mapping) else {}
        lines.append(
            f"- baseline formalization status: {code(form_status)}; "
            f"build verified {code('yes' if form_summary.get('build_verified') else 'no')}, "
            f"leanchecker verified {code('yes' if form_summary.get('leanchecker_verified') else 'no')}, "
            f"axiom audit passed {code('yes' if axiom_audit.get('passed') else 'no')}; "
            f"modeled files {_fmt_funnel_int(f_counts.get('modeled_files_count'))}, "
            f"laws {_fmt_funnel_int(f_counts.get('laws_count'))}"
        )
    else:
        lines.append(f"- baseline formalization status: {code(form_status)}")

    v_counts = (
        verif_summary.get("counts")
        if isinstance(verif_summary, Mapping) and isinstance(verif_summary.get("counts"), Mapping)
        else None
    )
    if v_counts is not None:
        lines.append(
            f"- forked finding verification status: {code(verif_status)}; "
            f"corroborated counterexamples {_fmt_funnel_int(v_counts.get('corroborated_count'))}, "
            f"source-property refutations {_fmt_funnel_int(v_counts.get('refuted_source_proven_count'))}, "
            f"model-only proofs (correspondence assumed) {_fmt_funnel_int(v_counts.get('model_proven_assumed_count'))}, "
            f"unmodeled {_fmt_funnel_int(v_counts.get('unmodeled_count'))}, "
            f"inconclusive {_fmt_funnel_int(v_counts.get('inconclusive_count'))}"
        )
    else:
        lines.append(
            f"- forked finding verification status: {code(verif_status)}; "
            f"verified finding entries {len(items_list)}"
        )

    for raw_item in items_list:
        res = raw_item.result if hasattr(raw_item, "result") else (raw_item.get("result") if isinstance(raw_item, Mapping) and isinstance(raw_item.get("result"), Mapping) else raw_item)
        wit = raw_item.witness if hasattr(raw_item, "witness") else (raw_item.get("witness") if isinstance(raw_item, Mapping) and isinstance(raw_item.get("witness"), Mapping) else None)
        if not isinstance(res, Mapping):
            continue
        claim_id = str(res.get("claim_id") or getattr(raw_item, "claim_id", "") or "unknown")
        pkg_id = res.get("finding_package_id") if isinstance(res.get("finding_package_id"), str) and res.get("finding_package_id") else getattr(raw_item, "finding_package_id", None)
        ident_txt = f"{code(pkg_id)} (claim {code(claim_id)})" if pkg_id else f"claim {code(claim_id)}"
        verdict = str(res.get("verdict") or "inconclusive")
        strength = str(res.get("proof_strength") or "NONE")
        corr = str(res.get("correspondence_status") or "UNMODELED")
        decl = res.get("declaration_name")
        axioms = res.get("axioms_used")
        decl_part = f", declaration {code(decl)}" if isinstance(decl, str) and decl.strip() else ""
        ax_part = (
            f", axioms {code(','.join(str(a) for a in axioms) or 'none')}"
            if isinstance(axioms, Sequence) and not isinstance(axioms, (str, bytes))
            else ""
        )
        lines.append(
            f"- {ident_txt}: verdict {code(verdict)}, proof strength {code(strength)}, "
            f"correspondence {code(corr)}{decl_part}{ax_part}"
        )
        if isinstance(wit, Mapping) and isinstance(wit.get("expected_violation"), str) and wit["expected_violation"].strip():
            lines.append(f"  - counterexample witness: {plain(wit['expected_violation'][:240])}")
        elif isinstance(res.get("summary"), str) and res["summary"].strip():
            lines.append(f"  - summary: {plain(res['summary'][:240])}")

    if gaps_list:
        lines.append(
            f"- recorded Lean verification gaps ({len(gaps_list)}): "
            + ", ".join(code(g[:180]) for g in gaps_list[:8])
        )

    lines.extend([
        "",
        "Formal proofs establish properties only over SHA-256-verified whole-value source excerpts "
        f"({code('SOURCE_PROPERTY_PROVEN')}); model-only projections ({code('MODEL_PROVEN')}) retain "
        "source-to-model correspondence as an explicit assumption and never silently refute native code findings.",
        "",
    ])
    return lines


def render_markdown(report: Mapping[str, Any], *, evidence_ids: int, gap_ids: int,
                    dossier_formats: Mapping[str, Mapping[str, Mapping[str, str]] | None] | None = None,
                    lean_context: Any | None = None,
                    source_only: Mapping[str, Any] | None = None,
                    libraries: Mapping[str, Any] | None = None) -> str:
    settings = {"evidence": evidence_ids, "gaps": gap_ids}
    status, summary = report["status"], report["summary"]
    counts, accounting = summary["package_counts"], summary["accounting"]
    block = summary["ship_block"]
    radar = report.get("radar_tracker") or build_radar_tracker(report)
    posture = report.get("executive_posture") or build_executive_posture(report, radar)
    funnel = resolve_report_funnel(report)
    sev = posture["confirmed_by_severity"]
    cci = posture["coverage_confidence_index"]

    lines = [
        "# Final security review report", "",
        f"- run {code(report['run_id'])}",
        f"- review status {code(status['review'])}; publication status {code(status['publication'])}; "
        f"release readiness {code(posture['release_readiness'])}",
        f"- review presented as complete: **{'yes' if status['review_complete'] else 'no'}**",
        *(
            [f"- build mode {code('disabled')} ({code('source_only')} ? `--no-build` source-only condition)"]
            if str(funnel.get("build_mode") or "") == "disabled"
            else []
        ),
        f"- report renderer {code(RENDERER)}; PDF: {plain(report['renderers']['pdf']['reason'])}", ""]
    if not status["review_complete"]:
        lines += ["> This review is not complete. The limitations section lists why; none of it is a clean verdict.", ""]
    lines += _truncation_banner_lines(funnel)
    if radar.get("schema") == "appsec-review/security-radar-tracker/1":
        lines += ["> Legacy radar /1 estimates are retained as recorded, not certified exposure or inspection measurements.", ""]
    lines += _effectiveness_funnel_lines(funnel)
    if NOTICE in report:
        lines += [f"## {NOTICE_TITLE}", "", *(f"- {plain(text)}" for text in notice_lines(report)),
                  f"- Details of the Lean run: [{PAGE_MARKDOWN}]({PAGE_MARKDOWN}), [{PAGE_HTML}]({PAGE_HTML})", ""]
    unchecked = verifier_models.unchecked_count(report["verification_backlog"])
    unchecked_claims = listed_claims(report)
    lines += ["## Summary", "",
              f"- executive risk posture: confirmed critical {sev['critical']}, high {sev['high']}, "
              f"medium {sev['medium']}, low {sev['low']}, unrated {sev['unrated']}; "
              f"chain-elevated findings {posture['chain_elevated_findings_count']}; "
              f"reachable supply-chain advisories {metric_text(posture['reachable_supply_chain_advisories_count'])}",
              *([f"- {SUPPLY_CHAIN_REACHABILITY_REASON}"]
                if posture.get("reachable_supply_chain_gap_reasons") else []),
              f"- coverage confidence index: {metric_text(cci['score'], '/100')} ({cci['verified_axes']}/12 verified domains, "
              f"{cci['gap_axes']}/12 unverified coverage gap domains)",
              f"- claims reviewed: {accounting['claims_total']} "
              f"({_counts({k: v for k, v in accounting['claims_by_state'].items() if v})})",
              f"- finding packages: {counts['total']} = {counts['publishable']} publishable (confirmed) + "
              f"{counts['verification_backlog']} verification backlog ({'not confirmed' if unchecked else 'unconfirmed'}) + "
              f"{counts['withheld']} withheld",
              *([f"  - {unchecked}"] if unchecked else []),
              *([f"- {verifier_results_view.UNCHECKED_TITLE.lower()}: "
                 f"{verifier_results_view.unchecked_total(unchecked_claims)}"] if unchecked_claims else []),
              *([f"- before vetting: {plain(before)}"] if (before := summary_line(report)) else []),
              f"- ship-block status counts under {code(block['policy'])}: {_counts(block['by_status'])}",
              f"  - lead lane: {_counts(block['by_lane']['lead'])}",
              f"  - hunt lane: {_counts(block['by_lane']['hunt'])}",
              *([f"- decision pending: {block['by_status']['decision_pending']} finding(s) have no technical severity "
                 "yet, so they are neither ship-blocking nor cleared; each is marked below with what is missing"]
                if block["by_status"]["decision_pending"] else []),
              f"- gap ratio of the whole review {accounting['gap_ratio']:.3f}; the review is incomplete if this or any "
              f"one lane is above {accounting['incomplete_gap_ratio']:.3f}; "
              f"gaps by class: {_counts({k: v for k, v in accounting['gaps_by_class'].items() if v})}", ""]
    lines += _dimensions(radar)
    lines += _roadmap(report)
    lines += _marked_section("Findings (confirmed)", report["findings"], settings, "No confirmed finding packages are publishable.")
    lines += _unchecked_lines(report, unchecked_claims)
    lines += ["## Attack chains", "", f"Status {code(report['attack_chains']['status'])}: {plain(report['attack_chains']['reason'])}"]
    chain_cards = report.get("attack_chain_cards")
    if chain_cards is None:
        chain_cards = build_attack_chain_cards(report)
    card_by_id = {c["chain_id"]: c for c in chain_cards}
    for item in report["attack_chains"]["items"]:
        lines.append(f"- {code(item['chain_id'])}: {code(item['status'])}; artifact {code(item['artifact']['path'])}")
        card = card_by_id.get(item["chain_id"])
        if card:
            boundary = (
                "reported domain transition (not a source-resolved boundary)"
                if card["trust_boundary_crossed"] == "[unverified link]"
                else f"source-resolved boundary {code(card['trust_boundary_crossed'])}"
            )
            lines.append(
                f"  - composed severity {code(card['composed_severity'])}; "
                f"{boundary}; "
                "component claims (not path order): " + ", ".join(code(s["claim_id"]) for s in card["steps"])
            )
    lines += [""]
    lines += ["## Proof-of-trigger outcomes", "",
              f"Status {code(report['poc_outcomes']['status'])}: {plain(report['poc_outcomes']['reason'])}"]
    for item in report["poc_outcomes"]["items"]:
        lines.append(f"- {code(item['finding_package_id'])}: {code(item['status'])}")
        if "claim_id" in item:
            lines.append(f"  - claim {code(item['claim_id'])}: {plain(item['description'])}")
            if item.get("functions"):
                lines.append(f"  - test function {code(item['functions']['test_function'])}, negative control "
                             f"{code(item['functions']['negative_control'])}")
            if item.get("files"):
                lines.append("  - files: " + ", ".join(code(item["files"][key]["path"]) for key in (
                    "source", "compile", "readme", "provenance")))
    lines += [""]
    lines += ["Execution and negative controls: **not performed by policy**. Compilation is not runtime proof.", ""]
    lines += _lean_verification_lines(lean_context)
    lines += _source_only_lines(source_only)
    lines += issue_markdown(report, plain)
    lines += _library_lines(libraries)
    for key, title, artifact_key in (("remediation_planning", "Remediation proposals", "plan"),
                                     ("remediation_validation", "Remediation validation", "validation")):
        section = report[key]
        lines += [f"## {title}", "", plain(section["reason"])]
        for item in section["items"]:
            artifact = item[artifact_key]
            lines.append(f"- {code(item['finding']['finding_package_id'])}: {code(item['status'])}; "
                         + (f"artifact {code(artifact['path'])}" if artifact else "no artifact available"))
        lines += ["", "These attachments do not change finding state or shipment decisions. "
                  "No regression was executed.", ""]
    lines += ["## Protected developer dossiers", "", plain(report["dossiers"]["reason"])]
    for item in report["dossiers"]["items"]:
        lines.append(f"- {code(item['dossier_id'])} ({code(item['kind'])}): {code(item['status'])}; "
                     + ", ".join(f"{key} {code(ref['path'])}" for key, ref in item["files"].items() if ref is not None))
        formats = (dossier_formats or {}).get(item["dossier_id"])
        if formats:
            lines.extend(f"  - certified protected {name} {code(ref['path'])}; SHA-256 {code(ref['sha256'])}"
                         for name, ref in sorted(formats.items()))
        else:
            lines.append("  - " + plain(FORMAT_UNLOADED if formats is None else FORMAT_LEGACY))
    lines += ["", "Dossier contents are protected developer artifacts, not embedded public report content.", ""]
    lines += ["## Capability accounting", ""]
    lines += [f"- {code(name)}: {code(record['disposition'])}; outcomes {record['item_count']}, "
              f"omitted {record['omitted_count']}, gaps {record['gap_count']}"
              for name, record in sorted(report["capabilities"].items())] + [""]
    lines += _marked_section("Verification backlog" if unchecked else "Verification backlog (unconfirmed)",
                             report["verification_backlog"], settings, "The verification backlog is empty.",
                             unconfirmed=True, note=unchecked)
    lines += _set_apart_lines(report, settings)
    lines += _verifier_lines(report.get("verifier_results"))
    lines += ["## Withheld packages", ""]
    if not report["withheld"]:
        lines += ["No finding package is withheld.", ""]
    for item in report["withheld"]:
        lines += [f"- {code(item['finding_package_id'])}, claim {code(item['claim_id'])}, lane {code(item['lane'])}, "
                  f"state {code(item['state'])}, ship-block status {code(item['ship_block']['status'])}; withheld because: "
                  + ", ".join(code(reason) for reason in item["withheld_reasons"])
                  + "".join(f"; {label}: {plain(text)}" for label, text in (*rating_fields(item), *mark_fields(item)))]
    if report["withheld"]:
        lines += [""]
    lines += owasp_markdown(report, plain)
    lines += ["## Limitations and gaps", ""]
    for item in report["limitations"]:
        lines.append(f"- {code(item['limitation_id'])} ({item['kind']}): {plain(item['statement'])}")
    named_gaps = report.get("named_coverage_gaps")
    if named_gaps is None:
        named_gaps = build_named_coverage_gaps(report, radar)
    if named_gaps:
        lines += [
            "",
            "| Gap ID | Category | Scope | Disposition |",
            "|---|---|---|---|",
        ]
        for ng in named_gaps:
            lines.append(
                f"| {code(ng['gap_id'])} | {code(ng['category'])} | "
                f"{plain(ng['affected_scope'])} | {code(ng['disposition'])} |"
            )
    lines += ["", f"Recorded gap identifiers ({len(report['gap_ids'])}): {_ids(report['gap_ids'], gap_ids)}", ""]
    lines += ["## Notices", ""] + [f"- {plain(text)}" for text in report["notices"]] + [""]
    provenance = report["provenance"]
    lines += ["## Provenance", "",
              f"- gate handoff {code(provenance['gate_handoff']['sha256'])}",
              f"- gate document {code(provenance['gate_document']['sha256'])}",
              f"- review handoff {code(provenance['review_handoff']['sha256'])}",
              f"- accepted manifest {code(provenance['accepted_manifest_sha256'])}",
              f"- ledger head {code(provenance['ledger_head_sha256'])}",
              f"- configuration {code(provenance['configuration_sha256'])}",
              f"- ship-block policy {code(provenance['ship_block_policy_sha256'])}", ""]
    if "configuration_profile" in provenance:
        lines.insert(-1, f"- runtime profile {code(provenance['configuration_profile']['name'])}")
    return "\n".join(lines).rstrip("\n") + "\n"
