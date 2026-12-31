"""Technical-leadership report over accepted final-report and hash-bound dossier fields.

No model, target, network or clock is consulted. Narrative appears once per publishable finding;
backlog, withheld packages and coverage remain distinct. Source excerpts and payloads stay in the
protected dossiers. Rendering never changes adjudication, scoring or release policy.
"""
from __future__ import annotations

from collections import ChainMap
from dataclasses import dataclass
import re
from typing import Any, Iterable, Mapping, Sequence

from appsec_review.jobs import library_reachability_view, source_only_view, verifier_results_view
from appsec_review.jobs.completion_contracts import DOSSIER_SCHEMA
from appsec_review.review import verifier_models
from .dimensions import build_radar_tracker
from .dossier_receipts import FORMAT_LEGACY, FORMAT_UNLOADED
from .executive_candidates import (
    _ACTIVE_CHAIN_STATUSES,
    _FIX_LABELS,
    _FIX_RANK,
    _POC_DRAFT_STATES,
    _POC_LABELS,
    _POC_VERIFIED_STATES,
    _SEVERITY_RANK,
    _SHIP_BLOCK_RANK,
    _classify_poc,
    _extract_independent_club_summary,
)
from .executive_posture import SUPPLY_CHAIN_REACHABILITY_REASON, build_attack_chain_cards, build_named_coverage_gaps
from .html import render_html
from .lean_marks import (
    LABEL,
    MARK,
    NONE_LEFT,
    NOTICE,
    NOTICE_TITLE,
    PAGE_HTML,
    SECTION,
    SEE_PAGE,
    SET_APART,
    main_list,
    mark_cells,
    mark_fields,
    mark_heads,
    notice_lines,
    set_apart,
)
from .model import Box, Bullets, Cell, Document, Field, Fields, Heading, Para, Table
from .review_scope import issue_box, owasp_box, rating_fields, rating_label, summary_line
from .technical_evidence import attack_path, citations, provider_scores, source_location, standards
from .text import clean, metric_text
from .tokens import BoxKind, STATUS_TONES
from .unchecked_claims import left_out_note, listed_claims
from .workbench_html import render_workbench_html

# The schema's renderer-family identifier is unchanged; the measured source/template hashes
# distinguish this presentation from historical renders without rewriting historical contracts.
RENDERER = "appsec-review/executive-report/1"
TITLE = "Application security review"
SUBTITLE = "Technical report"
NOT_CLEAN = "This is a limit of the review, never evidence that the target is clean."
MAX_PRINTED_GAP_IDS = 10_000
POLICY_STATEMENT = (
    "Generated proof-of-concept code and regression tests were compiled only and never executed. "
    "Compilation is not runtime proof; a failed or missing PoC does not contradict a finding, "
    "and a build-checked remediation proposal is not a verified fix.")


@dataclass(frozen=True, slots=True)
class BoundDossier:
    """One certified dossier, loaded only after its gate-bound bytes and identity are verified."""
    dossier_id: str
    kind: str
    finding: Mapping[str, Any]
    document: Mapping[str, Any] | None
    gap: str | None = None
    additional_formats: Mapping[str, Mapping[str, str]] | None = None


_REDACTED_MARKER_RE = re.compile(r"<redacted:\d+\s*chars?>", re.IGNORECASE)


def _clean_exec(value: Any) -> str:
    return _REDACTED_MARKER_RE.sub("[REDACTED]", clean(value))


def words(value: Any) -> str:
    return _clean_exec(value).replace("_", " ")


def _bullets(values: Iterable[Any]) -> Bullets:
    return Bullets(tuple(_clean_exec(value) for value in values))


def _fields(rows: Iterable[tuple[str, Any]]) -> Fields:
    return Fields(tuple(Field(label, _clean_exec(value)) for label, value in rows))


def _table(headers: tuple[str, ...], rows: Iterable[Sequence[Any]], widths: tuple[float, ...]) -> Table:
    # The accepted inputs are already bounded. Do not truncate them again to force a page layout.
    return Table(headers, tuple(tuple(Cell(_clean_exec(value)) for value in row) for row in rows), widths)


def _yes(value: Any) -> str:
    return {True: "yes", False: "no"}.get(value, "unknown")


def _verification(item: Mapping[str, Any]) -> str:
    independence = item.get("independence") or {}
    if item.get("state") == "confirmed":
        if independence.get("independent") is True:
            who = (f"all independent verifiers confirmed this finding: {verifier_models.finding_words(independence)}"
                   if independence.get("verifiers") else "an independent verifier confirmed this finding")
            text = (f"Yes: {who} "
                    f"(separate provider: {_yes(independence.get('provider_distinct'))}; "
                    f"distinct verifier model: {_yes(independence.get('verifier_model_distinct'))}).")
        elif independence.get("independent") is False:
            text = "No: the accepted finding is confirmed, but its independence record explicitly says no."
        else:
            text = "Unknown: the accepted finding is confirmed, but verifier independence is not recorded."
    elif item.get("label") == verifier_models.UNCHECKED:
        text = (f"By every verifier ({verifier_models.finding_words(independence)}), but no machine check could judge "
                "whether the bound is missing. It is not machine-proven and stays in the verification backlog.")
    else:
        text = f"No: this finding is {words(item.get('label'))} and stays in the verification backlog."
    verdict = item.get("judge_verdict")
    if verdict:
        text += f" Advisory judge verdict: {words(verdict.get('verdict'))}"
        text += " (the judge disagrees with the finding's state)." if verdict.get("disagrees_with_state") else "."
    return text


def merge_spans(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted((min(a, b), max(a, b)) for a, b in spans):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = merged[-1][0], max(merged[-1][1], end)
        else:
            merged.append((start, end))
    return merged


def _norm_sev(value: Any) -> str:
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _SEVERITY_RANK:
            return low
    return "unrated"


def _classify_fix_status(raw_status: str) -> tuple[str, int]:
    lowered = raw_status.strip().lower()
    if not lowered:
        return "Pending", 4
    rank = _FIX_RANK.get(lowered, 4)
    label = _FIX_LABELS.get(lowered)
    if label is not None:
        return label, rank
    return clean(lowered.replace("_", " ").title()) or "Pending", rank


def _poc_interpretation(raw_status: str) -> str:
    lowered = raw_status.strip().lower()
    if lowered == "static_ast_verified":
        return "Verified by static AST and harness checks without execution; not runtime proof."
    if lowered in _POC_VERIFIED_STATES:
        return "Verified against project build flags without execution; not runtime proof."
    if lowered in _POC_DRAFT_STATES:
        return "Unverified draft PoC source; build or AST verification did not pass (named gap)."
    return "See technical finding / protected attachment; no runtime verification asserted."


def _fix_interpretation(raw_status: str) -> str:
    lowered = raw_status.strip().lower()
    if lowered in ("build_checked", "validated_compile_only"):
        return "Patch applicability and syntax/build checks passed; runtime regression not executed."
    if lowered == "static_checked":
        return "Patch applicability and static AST/lexical checks passed; runtime regression not executed."
    if lowered == "in_memory_patch_and_syntax_verified":
        return "In-memory patch and syntax checks passed; runtime regression not executed."
    if lowered in ("proposal_generated", "proposal_only", "patch_synthesized", "proposed"):
        return "Remediation proposal recorded; build/static validation not completed."
    return "See technical finding / protected attachment; no runtime verification asserted."


def _ordered_findings(
    report: Mapping[str, Any],
    by_claim: Mapping[str, BoundDossier] | None = None,
) -> list[tuple[Mapping[str, Any], str, str]]:
    by_claim_map = by_claim or {}

    planning_by_key: dict[str, str] = {}
    for row in ((report.get("remediation_planning") or {}).get("items") or ()):
        if isinstance(row, Mapping):
            binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
            status = str(row.get("status") or "")
            for k in (binding.get("finding_package_id"), binding.get("claim_id"), row.get("finding_package_id"), row.get("claim_id")):
                if isinstance(k, str) and k and status:
                    planning_by_key[k] = status

    validation_by_key: dict[str, str] = {}
    for sec_key in ("remediation_validation", "remediation"):
        sec_obj = report.get(sec_key)
        if not isinstance(sec_obj, Mapping):
            continue
        for row in sec_obj.get("items") or ():
            if isinstance(row, Mapping):
                binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
                status = str(row.get("status") or "")
                for k in (binding.get("finding_package_id"), binding.get("claim_id"), row.get("finding_package_id"), row.get("claim_id")):
                    if isinstance(k, str) and k and status and k not in validation_by_key:
                        validation_by_key[k] = status

    roadmap_by_key: dict[str, Mapping[str, Any]] = {}
    for row in (report.get("remediation_roadmap") or ()):
        if isinstance(row, Mapping):
            for k in (row.get("finding_package_id"), row.get("claim_id")):
                if isinstance(k, str) and k:
                    roadmap_by_key[k] = row

    poc_by_key: dict[str, str] = {}
    for sec_key in ("poc_outcomes", "poc"):
        sec_obj = report.get(sec_key)
        if not isinstance(sec_obj, Mapping):
            continue
        for row in sec_obj.get("items") or ():
            if isinstance(row, Mapping):
                binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
                status = str(row.get("status") or "")
                for k in (binding.get("finding_package_id"), binding.get("claim_id"), row.get("finding_package_id"), row.get("claim_id")):
                    if isinstance(k, str) and k and status and k not in poc_by_key:
                        poc_by_key[k] = status

    chain_keys: set[str] = set()
    for card in (report.get("attack_chain_cards") or ()):
        if isinstance(card, Mapping):
            for step in (card.get("steps") or ()):
                if isinstance(step, Mapping):
                    for k in (step.get("finding_package_id"), step.get("claim_id")):
                        if isinstance(k, str) and k:
                            chain_keys.add(k)
    chains_sec = report.get("attack_chains")
    if isinstance(chains_sec, Mapping):
        for ch in (chains_sec.get("items") or ()):
            if isinstance(ch, Mapping) and str(ch.get("status") or "") in _ACTIVE_CHAIN_STATUSES:
                for cid in (ch.get("component_claim_ids") or ()):
                    if isinstance(cid, str) and cid:
                        chain_keys.add(cid)

    staged: list[tuple[tuple[int, int, int, int, int, str, str], tuple[Mapping[str, Any], str, str]]] = []
    for item in (report.get("findings") or ()):
        if not isinstance(item, Mapping):
            continue
        f_id = str(item.get("finding_package_id") or "")
        c_id = str(item.get("claim_id") or "")
        roadmap = roadmap_by_key.get(f_id) or roadmap_by_key.get(c_id) or {}
        bound = by_claim_map.get(c_id)
        ddoc = bound.document if bound and isinstance(bound.document, Mapping) else {}

        sb = item.get("ship_block") if isinstance(item.get("ship_block"), Mapping) else {}
        sev = _norm_sev(
            sb.get("technical_severity")
            or roadmap.get("technical_severity")
            or item.get("technical_severity")
            or item.get("severity")
        )
        sb_status = str(sb.get("status") or roadmap.get("ship_block_status") or "not_ship_blocking").strip()

        poc_field = item.get("poc")
        poc_raw = ""
        if isinstance(poc_field, Mapping):
            poc_raw = str(poc_field.get("status") or "")
        elif isinstance(poc_field, str):
            poc_raw = poc_field
        doc_poc = ddoc.get("poc")
        doc_poc_status = str(doc_poc.get("status") or "") if isinstance(doc_poc, Mapping) else (doc_poc if isinstance(doc_poc, str) else "")
        roadmap_poc = roadmap.get("poc_posture") if isinstance(roadmap.get("poc_posture"), Mapping) else {}
        if not poc_raw:
            poc_raw = (
                poc_by_key.get(f_id)
                or poc_by_key.get(c_id)
                or doc_poc_status
                or str(roadmap_poc.get("status") or roadmap.get("poc_status") or "not_run")
            )
        poc_verified, poc_label = _classify_poc(poc_raw)

        inline_rem = ""
        if isinstance(item.get("remediation"), Mapping):
            inline_rem = str(item["remediation"].get("status") or "")
        elif isinstance(item.get("remediation_status"), str):
            inline_rem = item["remediation_status"]
        doc_rem = ""
        for rem_entry in (ddoc.get("remediation") or ()):
            if isinstance(rem_entry, Mapping) and rem_entry.get("status"):
                doc_rem = str(rem_entry["status"])
        roadmap_val = str(roadmap.get("validation_status") or roadmap.get("remediation_tier") or "")
        non_default_roadmap = roadmap_val if roadmap_val != "manual_design_required" else ""
        chosen_fix = (
            validation_by_key.get(f_id)
            or validation_by_key.get(c_id)
            or inline_rem
            or planning_by_key.get(f_id)
            or planning_by_key.get(c_id)
            or non_default_roadmap
            or doc_rem
            or roadmap_val
            or "pending"
        )
        fix_label, fix_rank = _classify_fix_status(chosen_fix)

        chain_flag = (
            bool(item.get("attack_chains"))
            or (f_id in chain_keys)
            or (c_id in chain_keys)
            or bool(roadmap.get("chain_participating"))
        )
        sort_key = (
            _SEVERITY_RANK.get(sev, 99),
            _SHIP_BLOCK_RANK.get(sb_status, 99),
            0 if chain_flag else 1,
            0 if poc_verified else 1,
            fix_rank,
            f_id,
            c_id,
        )
        staged.append((sort_key, (item, poc_label, fix_label)))

    staged.sort(key=lambda pair: pair[0])
    # Findings with a section of their own come last, so the numbers of the main list have no holes.
    return sorted((row for _key, row in staged), key=lambda row: bool(row[0].get(SET_APART)))


def _finding_blocks(index: int, item: Mapping[str, Any], bound: BoundDossier | None, *, poc_label: str | None = None) -> list[Any]:
    dossier = bound.document if bound and bound.document is not None else {}
    identifier = f"F{index:02}"
    title = clean(item.get("title") or dossier.get("title") or item["finding_package_id"])
    refs = citations(dossier)
    missing = ("The certified protected dossier was not loaded into this rendering; see its certified reference."
               if bound and (bound.gap or "").startswith("executive_dossier_not_loaded:") else
               "The finding's dossier was not available to this report. Its narrative is unavailable, "
               "not evidence against the accepted finding.")
    items: list[Any] = [
        _fields((("Accepted state", words(item.get("state"))),
                 ("Technical severity", clean((item.get("ship_block") or {}).get("technical_severity"))
                  or "N/A — not rated; scoring factors unavailable"),
                 *rating_fields(item), ("Independently confirmed", _verification(item)), *mark_fields(item))),
        Para("Mechanism and impact", muted=True),
        Para(clean(dossier.get("statement")) or missing),
        Para("Accepted impact classification: " + (
            words(dossier.get("security_predicate")) or "unavailable")
             + ". Specific attacker gain beyond the accepted statement is not established; "
             "a weakness category alone does not prove code execution, data loss or reachability.", muted=True),
    ]
    severity = item.get("ship_block") or {}
    if severity.get("missing_factors"):
        items.append(Para("Severity factors unavailable: " + ", ".join(
            clean(value) for value in severity["missing_factors"]) + "."))
    if severity.get("technical_severity_floor") is not None:
        items.append(Para("Accepted severity bounds: " + clean(severity["technical_severity_floor"])
                          + " to " + clean(severity.get("technical_severity_ceiling")) + "."))
    preconditions = dossier.get("preconditions") or ()
    items += [Para("Preconditions (accepted claim assumptions, not independently observed here)", muted=True),
              _bullets(preconditions or ["Not recorded; no prerequisites are inferred."]),
              Para("Attack path: entry to vulnerable function (cited static evidence)", muted=True),
              Para("Cited means retained predicate evidence, not an observed execution. Analyst-assessed evidence "
                   "remains noncounted; claim preconditions remain assumed; missing transitions remain unknown. "
                   "Neither citation order nor a conditional CBMC witness establishes an ordered execution path.",
                   muted=True),
              _table(("Stage", "Accepted path evidence / limits", "Evidence"),
                     ((row.stage, row.assessment, row.references) for row in attack_path(dossier, refs)),
                     (.19, .65, .16)),
              Para("Evidence and limits", muted=True)]
    if refs:
        for ref in refs:
            items.append(Para(
                f"{ref.label}: {ref.relation_id}; predicate {words(ref.predicate)}; {ref.attribution}. "
                f"{ref.source} Content SHA-256 {ref.content_sha256}; retrieval receipt SHA-256 "
                f"{ref.receipt_sha256}."))
    else:
        items.append(Para("No retained predicate citation was supplied."))
    # Sources can be present without an evidence relation; retain them as context, not as a path.
    cited_entities = {row.get("entity_id") for row in dossier.get("evidence") or ()}
    for source in dossier.get("sources") or ():
        if source.get("entity_id") not in cited_entities:
            items.append(Para("Source context (not an execution edge): " + source_location(source)))
    limits = [*item.get("missing_predicates", ()), *dossier.get("gaps", ())]
    if bound and bound.gap:
        limits.append(bound.gap)
    for cut in dossier.get("truncations") or ():
        limits.append(f"Upstream truncation: {clean(cut.get('field'))}; {cut.get('omitted')} "
                      f"{clean(cut.get('unit'))}; original SHA-256 {clean(cut.get('sha256'))}.")
    if limits:
        items.append(_bullets(limits))
    basis = dossier.get("decision_basis") or {}
    if basis.get("available"):
        items.append(Para("Decision basis: " + clean(basis.get("record_id")) + "; SHA-256 "
                          + clean(basis.get("sha256")) + ". Judge dissent is nondeciding.", muted=True))
        for decision in basis.get("decisions") or ():
            items.append(Para(f"Accepted decision {clean(decision.get('record_id'))}: "
                              f"{words(decision.get('outcome'))}; "
                              f"{clean(decision.get('explanation')) or clean(decision.get('explanation_absence_reason'))}."))
        for relation in basis.get("relations") or ():
            items.append(Para(f"Decision relation {clean(relation.get('relation_id'))}: "
                              f"{words(relation.get('kind'))}; {words(relation.get('predicate'))}; "
                              f"counted by existing policy: {_yes(relation.get('counted_by_existing_policy'))}; "
                              f"{clean(relation.get('noncounted_reason'))}.", muted=True))
    else:
        items.append(Para("Decision basis: detailed record unavailable in this report. "
                          "The accepted finding state is unchanged.", muted=True))
    items += [Para("CVE, CWE and scores", muted=True), _fields(standards(dossier))]
    items += [Para(score) for score in provider_scores(dossier)]
    items += [Para("Technical remediation and verification", muted=True)]
    resolved_poc_label = poc_label
    if resolved_poc_label is None:
        raw_dpoc = dossier.get("poc")
        dpoc_status = str(raw_dpoc.get("status") or "") if isinstance(raw_dpoc, Mapping) else (raw_dpoc if isinstance(raw_dpoc, str) else "")
        if dpoc_status:
            _, resolved_poc_label = _classify_poc(dpoc_status)
    if resolved_poc_label and resolved_poc_label != "Not Run":
        items.append(Para(f"Proof-of-concept verification status: {resolved_poc_label} (never executed by policy).", muted=True))
    remedies = dossier.get("remediation") or ()
    if not remedies:
        items.append(Para("No accepted remediation proposal or validation was supplied."))
    else:
        shown_invariants = False
        for remedy in remedies:
            items.append(Para(f"{words(remedy.get('stage'))}: {words(remedy.get('status'))}. "
                              f"{clean(remedy.get('reason'))}"))
            v_inv = clean(remedy.get("violated_invariant"))
            c_inv = clean(remedy.get("corrected_invariant"))
            if v_inv or c_inv or not shown_invariants:
                items.append(_fields((("Violated invariant", v_inv or "not recorded"),
                                      ("Corrected invariant", c_inv or "not recorded"))))
                shown_invariants = True
            for name in ("affected_interfaces", "compatibility_effects", "deployment_prerequisites",
                         "validation_checks", "residual_risks", "scope_limitations"):
                if remedy.get(name):
                    items += [Para(words(name).capitalize(), muted=True), _bullets(remedy[name])]
            if remedy.get("regression_safety"):
                items.append(Para("Proposed regression safety assertion: " + clean(remedy["regression_safety"])))
            for check in remedy.get("checks") or ():
                items.append(Para(f"{words(check.get('dimension'))}: {words(check.get('status'))}; "
                                  f"{clean(check.get('reason'))}."))
        items.append(Para("Proposal/checks only; not a verified fix. Runtime regression was not performed by policy.",
                          muted=True))
    items.append(_fields((("Finding package", item["finding_package_id"]),
                          ("Finding SHA-256", item.get("sha256")),
                          ("Dossier", bound.dossier_id if bound else "unavailable"))))
    return [Heading(2, f"{identifier} — {title}", identifier, new_page=index > 1),
            Box(BoxKind.CLAIM, "Technical finding", items=tuple(items))]


def _finding_names(report: Mapping[str, Any], ordered: Sequence[tuple[Mapping[str, Any], str, str]]) -> dict[str, str]:
    """How this report names each finding: by its number, or by the title in the table of withheld packages."""
    return {**{row["claim_id"]: f"F{index:02}" for index, (row, *_) in enumerate(ordered, 1)},
            **{row["claim_id"]: f'"{row.get("title") or row["finding_package_id"]}" (withheld)'
               for row in report["withheld"]}}


def _summary_blocks(
    report: Mapping[str, Any],
    ordered_rows: Sequence[tuple[Mapping[str, Any], str, str]] | None = None,
) -> list[Any]:
    counts, status = report["summary"]["package_counts"], report["status"]
    accounting = report["summary"].get("accounting") or {}
    states = accounting.get("claims_by_state") or {}
    ordered = ordered_rows if ordered_rows is not None else _ordered_findings(report)
    ranked = [row for row in ordered if not row[0].get(SET_APART)]
    more = mark_heads(report)
    club = _extract_independent_club_summary(report)
    complete = ("It may be presented as complete." if status["review_complete"] else
                "It may not be presented as complete. See Coverage and limitations for the recorded gaps.")
    ef_meta = report.get("effectiveness_funnel") if isinstance(report.get("effectiveness_funnel"), Mapping) else {}
    prof_meta = ((report.get("provenance") or {}).get("configuration_profile") or {}) if isinstance(report.get("provenance"), Mapping) else {}
    is_no_build = (
        ef_meta.get("build_mode") == "disabled"
        or (isinstance(prof_meta, Mapping) and str(prof_meta.get("name") or "").endswith("-no-build"))
    )
    scope_items: list[Any] = [
        Para(f"Run {clean(report['run_id'])}. Accepted review status: {words(status['review'])}; "
             f"publication status: {words(status['publication'])}. {complete}"),
        *(
            [Para("Build mode: disabled (source_only / --no-build). Target builds and compiled artifact "
                  "synthesis were disabled by configuration; findings reflect source-only analysis.")]
            if is_no_build
            else []
        ),
        Para("This report uses the accepted final gate and its hash-bound dossier summaries. "
             "The retained bindings identify the reviewed scope; no additional target or deployment "
             "inspection was performed by this renderer."),
        Para(f"{counts['total']} finding packages: {counts['publishable']} publishable confirmed findings; "
             f"{counts['verification_backlog']} verification backlog; {counts['withheld']} withheld. "
             "Support alone does not establish a finding. Withholding is not a refutation."),
        *([Para(f"{verifier_results_view.UNCHECKED_TITLE}: {verifier_results_view.unchecked_total(unchecked)}.")]
          if (unchecked := listed_claims(report)) else ()),
        *([Para(f"Before vetting: {before}.")] if (before := summary_line(report)) else ()),
        Para(f"Selected outcomes across {accounting.get('claims_total', 'N/A')} recorded claims. "
             f"Insufficient evidence: {states.get('insufficient_evidence', 'N/A')}. "
             f"Explicit negatives (reviewed scope only) — contradicted: {states.get('contradicted', 'N/A')}; "
             f"not reachable: {states.get('not_reachable', 'N/A')}; not exploitable in the observed "
             f"configuration: {states.get('not_exploitable_in_observed_configuration', 'N/A')}. "
             "N/A means no count recorded. Unassessed work is not a negative decision."),
    ]
    if club is not None:
        scope_items.append(Para(
            f"SAST-blind Independent Review Club verification: {club.evaluated} proposition(s) evaluated — "
            f"{club.confirmed} confirmed, {club.supported} supported, {club.contradicted} contradicted, "
            f"{club.insufficient_evidence} insufficient evidence "
            f"({club.novel} novel with no primary-lane overlap; {club.overlapping} overlapping with primary lanes)."
            + (f" {club.places_text}" if club.places_text else "")
            + (f" {club.not_vetted_text}" if club.not_vetted else "")
        ))
    scope_items.append(
        _table(
            ("ID", "Technical issue", "Severity", "PoC", "Fix validation", *more),
            (
                (
                    f"F{index:02}",
                    row.get("title") or row["finding_package_id"],
                    (row.get("ship_block") or {}).get("technical_severity")
                    or rating_label(row)
                    or (
                        f"unrated (floor: {(row.get('ship_block') or {}).get('technical_severity_floor')})"
                        if (row.get("ship_block") or {}).get("technical_severity_floor")
                        else None
                    )
                    or row.get("technical_severity")
                    or row.get("severity")
                    or "N/A",
                    poc_lbl,
                    fix_lbl,
                    *mark_cells(row),
                )
                for index, (row, poc_lbl, fix_lbl) in enumerate(ranked, 1)
            ),
            (.08, .34, .12, .16, .16, .14) if more else (.08, .48, .12, .16, .16),
        )
        if ranked else Para(NONE_LEFT if report["findings"] else "No publishable confirmed findings. " + NOT_CLEAN)
    )
    scope_items.append(Para(
        "Summary IDs refer to the technical details below, ordered by severity, ship-block status, "
        "verified PoC strength and patch validation tier; severity is the accepted provider rating, "
        "not an inferred CVSS score. "
        + ("A severity that is marked as not final has no influence on this order. "
           if any(rating_label(row) for row, _poc, _fix in ranked) else "")
        + "No release recommendation is made here.",
        muted=True,
    ))
    return [
        Heading(1, "Scope and summary", "summary"),
        *((Box(BoxKind.PROVENANCE, NOTICE_TITLE, items=(
            _bullets((*notice_lines(report, _finding_names(report, ordered)), SEE_PAGE)),)),) if NOTICE in report else ()),
        Box(BoxKind.RESULT, "Review scope", items=tuple(scope_items)),
        Box(BoxKind.RESULT, "Method and assurance", items=(
            Para(POLICY_STATEMENT),
            Para("CVSS describes technical severity for a versioned vector; EPSS is FIRST's date-specific "
                 "CVE-level forecast of exploitation in the wild over 30 days, not local compromise probability. "
                 "Neither is derived from severity words, CWE, or the other score. "
                 "This report does not fetch scores or infer advisory linkage."),
            Para("Standards references: FIRST CVSS — https://www.first.org/cvss/ ; "
                 "FIRST EPSS — https://www.first.org/epss/ ; MITRE CWE — https://cwe.mitre.org/ . "
                 "These explain terminology; they are not run evidence.", muted=True))),
    ]


def _source_only_box(document: Mapping[str, Any]) -> Box:
    """Both verdicts on every finding. The findings on which they differ come first."""
    rows = [("differs" if row.get("comparison") == "differ" else "", row.get("claim_id"),
             source_only_view.review_words(row), source_only_view.VERDICT_WORDS.get(row.get("verdict"), "unknown"),
             f"{row.get('statement')} — {source_only_view.row_reason(row)}")
            for row in source_only_view.ordered_rows(document)]
    gaps = source_only_view.general_gaps(document)
    items: list[Any] = [_fields(source_only_view.summary_lines(document)), Para(source_only_view.NOTE, muted=True)]
    if rows:
        items.append(_table(("", "Finding", "Review", "Source only", "Statement and reason"), rows,
                            (.09, .20, .14, .12, .45)))
    if gaps:
        items.append(_bullets(gaps))
    return Box(BoxKind.GAP if document.get("gaps") else BoxKind.RESULT, source_only_view.TITLE, items=tuple(items))


def _unchecked_blocks(report: Mapping[str, Any]) -> list[Any]:
    """The claims that all verifiers confirmed and no machine check could judge, next to the confirmed findings."""
    rows = listed_claims(report)
    if not rows:
        return []
    left_out = left_out_note(report, rows)
    return [
        Heading(1, verifier_results_view.UNCHECKED_TITLE, "confirmed-unchecked"),
        Box(BoxKind.RESULT, f"Claims to look at first: {len(rows)}", items=(
            Para(verifier_results_view.UNCHECKED_NOTE), *((Para(left_out, muted=True),) if left_out else ()))),
        *(Box(BoxKind.CLAIM, clean(row["title"] or row["claim_id"]), items=(_fields(row["facts"]),)) for row in rows),
    ]


def _verifier_box(document: Mapping[str, Any]) -> Box:
    """The claims on which the verifiers have no joint result, apart from the findings."""
    rows, chains = verifier_results_view.table_rows(document), verifier_results_view.chain_lines(document)
    items: list[Any] = [_fields(verifier_results_view.summary_lines(document)),
                        Para(verifier_results_view.note(document), muted=True)]
    if rows:
        items.append(_table(verifier_results_view.HEADINGS, rows, (.28, .16, .56)))
    if chains:
        items.append(_bullets(chains))
    return Box(BoxKind.GAP if rows or chains else BoxKind.RESULT, verifier_results_view.title(document),
               items=tuple(items))


def _library_box(document: Mapping[str, Any]) -> Box:
    """Known vulnerabilities of bundled libraries, the reachable ones first."""
    rows, _left_out = library_reachability_view.table_rows(document)
    notes = library_reachability_view.notes(document)
    items: list[Any] = [_fields(library_reachability_view.summary_lines(document)), Para(library_reachability_view.NOTE, muted=True)]
    if rows:
        items.append(_table(library_reachability_view.HEADINGS, rows, (.13, .12, .17, .07, .10, .15, .26)))
    if notes:
        items.append(_bullets(notes))
    return Box(BoxKind.GAP if document.get("gaps") else BoxKind.RESULT, library_reachability_view.TITLE, items=tuple(items))


def _attachment_blocks(report: Mapping[str, Any]) -> list[Any]:
    blocks: list[Any] = [Heading(1, "Related analysis and validation", "attachments")]
    cards = report.get("attack_chain_cards")
    if cards is None:
        cards = build_attack_chain_cards(report)
    blocks.append(Box(BoxKind.RESULT, "Attack-chain availability", items=(
        Para(clean(report["attack_chains"]["reason"])),
        Para("Certified component membership is not an ordered entry/hop/sink path. "
             "Any certified composed severity is retained separately from standalone findings.", muted=True))))
    for card in cards:
        blocks.append(Box(BoxKind.CLAIM, "Chain " + clean(card["chain_id"]),
                          meta=f"composed severity {clean(card['composed_severity'])}", items=(
            _fields((("Accepted chain status", card["status"]),
                     ("Composed severity", card["composed_severity"]),
                     ("Recorded chain gaps", card["gap_count"]),
                     ("Reported domain transition (not a source-resolved boundary)",
                      card.get("trust_boundary_crossed") or "unavailable"))),
            _bullets(f"Component {clean(step['claim_id'])}: {clean(step['title'])}"
                     for step in card["steps"]),
            Para("Components above are unordered for this presentation; no connecting execution edge is inferred.",
                 muted=True))))
    club = _extract_independent_club_summary(report)
    if club is not None:
        blocks.append(Box(BoxKind.RESULT, "Independent Review Club verification (SAST-blind)", items=(
            _fields((
                ("SAST-blind isolation", "yes" if club.sast_blind else "unknown"),
                ("Propositions evaluated", str(club.evaluated)),
                *((("Not vetted", str(club.not_vetted)),) if club.not_vetted else ()),
                (
                    "Adjudicated outcomes",
                    f"{club.confirmed} confirmed, {club.supported} supported, "
                    f"{club.contradicted} contradicted, {club.insufficient_evidence} insufficient evidence",
                ),
                ("Novel (no primary-lane overlap)", str(club.novel)),
                ("Overlapping with primary lanes", str(club.overlapping)),
            )),
            Para(
                "Propositions were generated under SAST-blind isolation and verified against the accepted "
                "adjudication policy. Novel counts reflect confirmed or supported propositions with empty "
                "overlapping_lanes.",
                muted=True,
            ),
        )))
    if isinstance(report.get("verifier_results"), Mapping):
        blocks.append(_verifier_box(report["verifier_results"]))
    if isinstance(report.get("source_only_judgment"), Mapping):
        blocks.append(_source_only_box(report["source_only_judgment"]))
    if isinstance(report.get("library_vulnerabilities"), Mapping):
        blocks.append(_library_box(report["library_vulnerabilities"]))
    for key, title in (("poc_outcomes", "Proof-of-concept outcomes (compile only)"),
                       ("remediation_planning", "Remediation proposals"),
                       ("remediation_validation", "Remediation validation")):
        section = report.get(key) or {"items": (), "reason": "Not recorded."}
        rows = []
        for row in section.get("items") or ():
            finding = row.get("finding") or row
            raw_st = str(row.get("status") or "")
            if key == "poc_outcomes":
                _, out_lbl = _classify_poc(raw_st)
                interp = _poc_interpretation(raw_st)
            else:
                out_lbl, _ = _classify_fix_status(raw_st)
                interp = _fix_interpretation(raw_st)
            rows.append((
                finding.get("finding_package_id") or "unavailable",
                out_lbl,
                interp,
            ))
        blocks.append(Box(BoxKind.RESULT if rows else BoxKind.GAP, title, items=(
            Para(clean(section.get("reason") or "")),
            _table(("Finding package", "Outcome", "Interpretation"), rows, (.40, .20, .40))
            if rows else Para("None available. " + NOT_CLEAN))))
    return blocks


def _backlog_verification(row: Mapping[str, Any]) -> str:
    independence = row.get("independence") or {}
    if row.get("label") == verifier_models.UNCHECKED:
        return (f"{verifier_models.UNCHECKED_WORDS.capitalize()} ({verifier_models.finding_words(independence)}). "
                "Not machine-proven; needs a human decision before shipping.")
    independent = independence.get("independent")
    if "verification_review_id" not in row:
        link = "Review link unknown"
    elif row["verification_review_id"] is None:
        if independent is False:
            return "No independent decision recorded; no verification review linked."
        link = "No verification review linked"
    else:
        link = "Verification review linked"
    return f"{link}. Verifier independence: {_yes(independent)}."


def _backlog_table(rows: Sequence[Mapping[str, Any]], more: tuple[str, ...]) -> Any:
    return _table(("Title / package", "Accepted state", "Missing predicates", "Verification record", *more),
                  ((row.get("title") or row["finding_package_id"], words(row.get("state")),
                    "Unknown" if row.get("missing_predicates") is None else
                    ", ".join(words(value) for value in row["missing_predicates"]) or "None listed",
                    _backlog_verification(row), *mark_cells(row)) for row in rows),
                  (.28, .13, .22, .22, .15) if more else (.30, .15, .25, .30))


def _set_apart_blocks(report: Mapping[str, Any], ordered_rows: Sequence[tuple[Mapping[str, Any], str, str]],
                      by_claim: Mapping[str, BoundDossier]) -> list[Any]:
    """The refuted findings in full when they are not in the main lists. The numbers go on from there."""
    backlog = set_apart(report["verification_backlog"])
    findings = [(index, row, poc) for index, (row, poc, _fix) in enumerate(ordered_rows, 1) if row.get(SET_APART)]
    if not backlog and not findings:
        return []
    blocks: list[Any] = [Heading(1, SECTION, "lean-refuted"), Box(BoxKind.PROVENANCE, "Where the reasons are", items=(Para(SEE_PAGE),))]
    for index, row, poc in findings:
        blocks += _finding_blocks(index, row, by_claim.get(row["claim_id"]), poc_label=poc)
    if backlog:
        blocks.append(Box(BoxKind.COUNTER, "From the verification backlog", items=(
            _backlog_table(backlog, (LABEL,)), *(Para(f"{row.get('title') or row['finding_package_id']}: "
                                                      f"{row[MARK].text}") for row in backlog))))
    return blocks


def _backlog_blocks(report: Mapping[str, Any]) -> list[Any]:
    backlog, withheld = main_list(report["verification_backlog"]), report["withheld"]
    more = mark_heads(report)
    unchecked = verifier_models.unchecked_count(report["verification_backlog"])
    return [
        Heading(1, "Verification backlog and withheld packages", "backlog"),
        Box(BoxKind.COUNTER, "Supported but not fully confirmed" if unchecked else
            "Supported but not independently confirmed", items=(
            *((Para(unchecked),) if unchecked else ()),
            Para("Missing predicates are requirements not established by the accepted evidence. "
                 "An empty list or a linked review does not establish confirmation."),
            _backlog_table(backlog, more),
        ) if backlog else (Para(NONE_LEFT if report["verification_backlog"] else "None recorded."),)),
        Box(BoxKind.COUNTER, "Withheld from publication", items=(
            _table(("Title / package", "Accepted state", "Withholding reason", *more),
                   ((row.get("title") or row["finding_package_id"], words(row.get("state")),
                     "; ".join(words(value) for value in row.get("withheld_reasons") or ()) or "Not recorded",
                     *mark_cells(row))
                    for row in withheld), (.40, .15, .30, .15) if more else (.45, .15, .40))
            if withheld else Para("None recorded."),)),
    ]


def _coverage_blocks(report: Mapping[str, Any], dossiers: Sequence[BoundDossier]) -> list[Any]:
    radar = report.get("radar_tracker") or build_radar_tracker(report)
    gaps = build_named_coverage_gaps(report, radar)
    other_gaps = [row for row in gaps if not row["gap_id"].startswith("radar_domain:")]
    not_run = {row["limitation_id"] for row in report["limitations"] if row["kind"] == "not_run"}
    # The named-gap projection includes the gate's gap/not-run rows. Print each there, not twice.
    items: list[Any] = [
        Para("Missing, skipped and partial coverage is not a clean verdict. " + NOT_CLEAN),
        _table(("Gap / scope", "Kind / disposition", "Limitation"),
               ((f"{row['gap_id']} / {row['affected_scope']}",
                 "Not assessed (stage not run)" if row["gap_id"] in not_run else
                 f"{row['category']} / {row['disposition']}",
                 row["statement"]) for row in other_gaps), (.32, .20, .48))
        if other_gaps else Para("No additional gate/producer gaps recorded; domain coverage is below."),
    ]
    items += [Para(f"{row['limitation_id']}: " + (
        "See Method and assurance for compile-only nonexecution limits."
        if row["limitation_id"] == "compile_only_nonexecution" else row["statement"]))
              for row in report["limitations"]
              if row["kind"] == "notice"]
    gap_ids = list(report.get("gap_ids") or ())
    items.append(Para("Recorded gap identifiers: " + (", ".join(gap_ids[:MAX_PRINTED_GAP_IDS]) or "none") + (
        f" (the first {MAX_PRINTED_GAP_IDS} of {len(gap_ids)}; all of them are in final-report.json)"
        if len(gap_ids) > MAX_PRINTED_GAP_IDS else "")))
    items.append(Para(f"{sum(row.document is not None for row in dossiers)} of {len(dossiers)} "
                      "gate-certified dossier documents verified against the gate's hashes and were read."))
    items += [Para(row.gap) for row in dossiers if row.gap]
    coverage = report["summary"].get("coverage") or {}
    items.append(Para(clean(coverage.get("statement")) or "No coverage statement recorded."))
    axes = radar["axes"]
    metric_rows = []
    for axis in axes:
        series = axis["series"]
        metric_rows.append((
            axis["label"], metric_text(series["surface_exposure"]["raw_count"]),
            metric_text(series["verified_coverage"]["score"], "%"),
            metric_text(series["corroborated_leads"]["raw_count"]),
            str(series["confirmed_high_critical"]["all_confirmed_count"]),
            words(axis["coverage_status"]) + "; " + ", ".join([
                *axis["gap_reasons"], *series["corroborated_leads"].get("gap_reasons", ())]),
        ))
    items += [
        Para("Domain measurements", muted=True),
        _table(("Domain", "Exposure", "Verified", "Leads", "Confirmed", "Limits"),
               metric_rows, (.24, .10, .10, .09, .11, .36)),
        Para("N/A means unknown, not measured zero. Package counts do not establish exposure, inspection or "
             "corroboration.", muted=True),
        Para(f"{radar['unclassified_packages']} packages are unclassified by the accepted domain vocabulary."),
    ]
    if radar.get("schema") == "appsec-review/security-radar-tracker/1":
        items.append(Para("Legacy radar /1 estimates are retained as recorded, not certified exposure, "
                          "inspection or corroboration measurements; legacy package-count estimates, "
                          "not measured corroboration."))
    posture = report.get("executive_posture") or {}
    reachable = posture.get("reachable_supply_chain_advisories_count")
    items.append(Para("Reported reachable supply-chain advisories: " + metric_text(reachable)
                      + (" (historical value, not a new certification)." if report.get("schema") in {
                          "appsec-review/final-report/2", "appsec-review/final-report/3"} else ".")))
    if reachable is None:
        items.append(Para(SUPPLY_CHAIN_REACHABILITY_REASON, muted=True))
    return [Heading(1, "Coverage and limitations", "limitations"),
            Box(BoxKind.GAP, "Accepted coverage", items=tuple(items)), *issue_box(report), *owasp_box(report)]


def _reference_blocks(report: Mapping[str, Any], dossiers: Sequence[BoundDossier]) -> list[Any]:
    provenance = report["provenance"]
    rows = []
    for key, value in provenance.items():
        if isinstance(value, Mapping):
            rows.append((words(key), value.get("path") or value.get("name") or "", value.get("sha256") or ""))
        else:
            rows.append((words(key), "", value))
    items: list[Any] = [_table(("Artifact", "Run-relative path / name", "SHA-256"), rows, (.22, .42, .36))]
    refs = {entry["dossier_id"]: entry for entry in report["dossiers"]["items"]}
    for row in dossiers:
        files = (refs.get(row.dossier_id) or {}).get("files") or {}
        items.append(Para(f"Dossier {row.dossier_id}: {words(row.kind)}; "
                          f"{'read' if row.document is not None else 'unavailable'}."))
        for name, ref in sorted({**files, **(row.additional_formats or {})}.items()):
            if isinstance(ref, Mapping):
                items.append(Para(f"{name}: {clean(ref.get('path'))}; SHA-256 {clean(ref.get('sha256'))}."))
        if not row.additional_formats:
            items.append(Para(FORMAT_UNLOADED if row.additional_formats is None else FORMAT_LEGACY, muted=True))
    items += [Para("Protected dossier references retain source excerpts and code; neither is reproduced here."),
              Para(f"Renderer family: {RENDERER}; report schema: {clean(report.get('schema'))}. "
                   "Exact implementation and template identities are retained in the run receipts.")]
    return [Heading(1, "References and provenance", "provenance"),
            Box(BoxKind.PROVENANCE, "Accepted artifact bindings", items=tuple(items))]


def _normalize_dossiers(
    report: Mapping[str, Any],
    dossiers: Sequence[BoundDossier] = (),
) -> tuple[BoundDossier, ...]:
    loaded_ids = {row.dossier_id for row in dossiers}
    dossier_items = ((report.get("dossiers") or {}).get("items") or ()) if isinstance(report.get("dossiers"), Mapping) else ()
    normalized = tuple(sorted((*dossiers, *(
        BoundDossier(row["dossier_id"], row["kind"], row["finding"], None,
                     f"executive_dossier_not_loaded: {row['dossier_id']}: certified protected document "
                     "not loaded into this rendering; see its certified reference.")
        for row in dossier_items if row["dossier_id"] not in loaded_ids
    )), key=lambda row: row.dossier_id))
    for row in normalized:
        if row.document is not None and row.document.get("schema") != DOSSIER_SCHEMA:
            raise ValueError(f"unsupported dossier model for {row.dossier_id}")
    return normalized


def with_attached_records(report: Mapping[str, Any], **records: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """The report together with gate-bound records that ``final-report.json`` itself does not carry."""
    added = {name: value for name, value in records.items() if isinstance(value, Mapping) and name not in report}
    return ChainMap(added, report) if added else report


def executive_document(
    report: Mapping[str, Any],
    dossiers: Sequence[BoundDossier] = (),
    *,
    source_date_epoch: int = 0,
    independent_club_verification: Mapping[str, Any] | None = None,
) -> Document:
    report = with_attached_records(report, independent_club_verification=independent_club_verification)
    dossiers = _normalize_dossiers(report, dossiers)
    by_claim = {row.finding["claim_id"]: row for row in dossiers if row.kind == "confirmed_finding"}
    ordered_rows = _ordered_findings(report, by_claim)
    blocks = _summary_blocks(report, ordered_rows)
    blocks.append(Heading(1, "Technical findings", "findings", new_page=bool(ordered_rows)))
    main_rows = [row for row in ordered_rows if not row[0].get(SET_APART)]
    for index, (item, poc_lbl, _fix_lbl) in enumerate(main_rows, 1):
        blocks += _finding_blocks(index, item, by_claim.get(item["claim_id"]), poc_label=poc_lbl)
    if ordered_rows and not main_rows:
        blocks.append(Box(BoxKind.PROVENANCE, "No finding in the main list", items=(Para(NONE_LEFT),)))
    if not report["findings"]:
        blocks.append(Box(BoxKind.GAP, "No publishable confirmed findings", items=(
            Para("No finding package is publishable as confirmed. " + NOT_CLEAN),)))
    blocks += _unchecked_blocks(report)
    blocks += _backlog_blocks(report)
    blocks += _set_apart_blocks(report, ordered_rows, by_claim)
    blocks += _attachment_blocks(report)
    blocks += _coverage_blocks(report, dossiers)
    blocks += _reference_blocks(report, dossiers)
    status = clean(report["status"]["review"])
    return Document(TITLE, clean(report["run_id"]), SUBTITLE, status.upper(),
                    STATUS_TONES.get(status, "unresolved"), source_date_epoch,
                    clean(report["provenance"].get("ledger_head_sha256")), tuple(blocks),
                    tuple(sorted(row.gap for row in dossiers if row.gap)), RENDERER)


def _build_dossier_relative_links(
    report: Mapping[str, Any],
    dossiers: Sequence[BoundDossier],
) -> dict[str, str]:
    links: dict[str, str] = {}
    items_by_id = {
        str(entry.get("dossier_id")): entry
        for entry in (((report.get("dossiers") or {}).get("items")) or ())
        if isinstance(entry, Mapping) and entry.get("dossier_id")
    }
    for row in dossiers:
        did = row.dossier_id
        candidate_path = ""
        if isinstance(row.additional_formats, Mapping) and isinstance(row.additional_formats.get("html"), Mapping):
            candidate_path = str(row.additional_formats["html"].get("path") or "")
        if not candidate_path:
            files = (items_by_id.get(did) or {}).get("files")
            if isinstance(files, Mapping) and isinstance(files.get("json"), Mapping):
                candidate_path = str(files["json"].get("path") or "")
        if "/items/" in candidate_path and candidate_path.startswith("jobs/job_dossier_publication/"):
            rel_parts = candidate_path.split("/")
            # jobs / job_dossier_publication / <instance> / <attempt_or_current> / out / dossier_publications / items / <slug> / ...
            if len(rel_parts) >= 9:
                inst = rel_parts[2]
                slug = rel_parts[7]
                links[did] = (
                    f"../../../../../job_dossier_publication/{inst}/current/out/"
                    f"dossier_publications/items/{slug}/dossier.html"
                )
    return links


def render_executive_html(
    report: Mapping[str, Any],
    dossiers: Sequence[BoundDossier] = (),
    *,
    source_date_epoch: int = 0,
    poc_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    remediation_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    claim_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    independent_club_verification: Mapping[str, Any] | None = None,
    source_only_judgment: Mapping[str, Any] | None = None,
    library_vulnerabilities: Mapping[str, Any] | None = None,
    companion_links: Mapping[str, str] | None = None,
) -> str:
    _ = source_date_epoch  # HTML rendering is pure and reads no clock or epoch formatting
    report_view = with_attached_records(report, independent_club_verification=independent_club_verification,
                                        source_only_judgment=source_only_judgment,
                                        library_vulnerabilities=library_vulnerabilities)
    normalized_dossiers = _normalize_dossiers(report_view, dossiers)
    by_claim = {row.finding["claim_id"]: row for row in normalized_dossiers if row.kind == "confirmed_finding"}
    ordered_rows = _ordered_findings(report_view, by_claim)
    dossier_links = _build_dossier_relative_links(report_view, normalized_dossiers)
    return render_workbench_html(
        report_view,
        normalized_dossiers,
        title=TITLE,
        subtitle=SUBTITLE,
        renderer=RENDERER,
        not_clean_notice=NOT_CLEAN,
        ordered_confirmed=ordered_rows,
        summary_blocks=_summary_blocks(report_view, ordered_rows),
        unchecked_blocks=_unchecked_blocks(report_view),
        backlog_blocks=_backlog_blocks(report_view),
        attachment_blocks=_attachment_blocks(report_view),
        coverage_blocks=_coverage_blocks(report_view, normalized_dossiers),
        reference_blocks=_reference_blocks(report_view, normalized_dossiers),
        verification_fn=_verification,
        classify_fix_fn=_classify_fix_status,
        poc_interp_fn=_poc_interpretation,
        fix_interp_fn=_fix_interpretation,
        status_tones=STATUS_TONES,
        poc_metadata=poc_metadata,
        remediation_metadata=remediation_metadata,
        claim_metadata=claim_metadata,
        dossier_links=dossier_links,
        companion_links={**(companion_links or {}), NOTICE_TITLE: PAGE_HTML} if NOTICE in report_view else companion_links,
    )


__all__ = ["BoundDossier", "RENDERER", "executive_document", "render_executive_html", "words"]
