"""Read-only collector and interactive HTML/JSON renderer for Independent Review Club Verifier Leads."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.review.claims import normalize_cwe
from appsec_review.review.independent_club import count_places
from appsec_review.review.risk_exceptions import keep_rows
from appsec_review.review.shown_places import locators_to_show, row_fields, symbols_to_show
from appsec_review.review.team_contracts import SAST_SET_ASIDE_PREFIX
from appsec_review.review.verification_queue import NOT_CHOSEN

from ._tracker_common import (
    NOT_CHALLENGED,
    STATUS_LABELS,
    STATUS_NOT_AN_ISSUE,
    STATUS_ORDER,
    STATUS_REAL_ISSUE,
    STATUS_UNDETERMINED,
    AsvsCrosswalk,
    DownstreamDecisionSnapshot,
    RunMetadata,
    clean_tracker_str,
    cwe_numeric_key,
    esc,
    find_job_attempt,
    is_epoch_placeholder,
    normalize_redacted_text,
    open_sqlite_readonly,
    render_asvs_select_options,
    render_bar_column,
    render_dossier_sources_html,
    render_poc_details_html,
    render_remediation_details_html,
    render_status_chips_html,
    render_status_pill,
    safe_read_json,
    sha256_file_safe,
    tracker_stylesheet,
)

VERIFIER_LEADS_TRACKER_SCHEMA = "appsec-review/verifier-leads-tracker/1"

PREDICATE_TO_TOPIC: Mapping[str, str] = {
    "authn_bypass": "Authentication",
    "authz_bypass": "Authorization",
    "command_injection": "Command handling",
    "crypto_weakness": "Cryptography",
    "deserialization": "Injection",
    "info_disclosure": "Information exposure",
    "injection": "Injection",
    "insecure_configuration": "Configuration",
    "integer_error": "Integer handling",
    "memory_corruption": "Memory safety",
    "other": "Other",
    "out_of_bounds_read": "Memory safety",
    "path_traversal": "Path confinement",
    "privilege_escalation": "Authorization",
    "race_condition": "Concurrency",
    "resource_exhaustion": "Resource limits",
    "sql_injection": "Injection",
    "ssrf": "Outbound requests",
    "supply_chain_compromise": "Supply chain",
    "use_after_free": "Object lifetime",
    "xss": "Injection",
}

REQUESTED_CHECK_LABELS: Mapping[str, str] = {
    "affected_construct": "Affected code or configuration",
    "attacker_input_control": "Control over the input",
    "source_to_sink_reachability": "Path from input to sink",
    "missing_or_ineffective_guard": "Missing or ineffective safeguard",
    "security_impact": "Security impact",
    "configuration_enables": "Enabling configuration",
}

_PREDICATE_QUESTION_TEMPLATES: Mapping[str, str] = {
    "authn_bypass": "Does {subject} verify caller credentials before establishing identity?",
    "authz_bypass": "Is the caller authorized before {subject} accesses or mutates protected state?",
    "command_injection": "Are command arguments in {subject} isolated from untrusted input?",
    "crypto_weakness": "Does {subject} enforce strong cryptographic keys, algorithms, and verification?",
    "info_disclosure": "Does {subject} prevent unauthorized exposure of sensitive state or secrets?",
    "injection": "Are untrusted inputs parameterized or sanitized before {subject} interprets them?",
    "insecure_configuration": "Does {subject} enforce least-privilege and hardened runtime configuration?",
    "integer_error": "Are integer bounds and signedness validated before arithmetic or conversion in {subject}?",
    "memory_corruption": "Are destination buffer bounds enforced before memory writes in {subject}?",
    "out_of_bounds_read": "Are read lengths and offsets bounded against buffer size in {subject}?",
    "path_traversal": "Are filesystem paths canonicalized and confined within the allowed root in {subject}?",
    "race_condition": "Are state checks and updates synchronized atomically in {subject}?",
    "resource_exhaustion": "Are untrusted allocation, collection, and request bounds enforced in {subject}?",
    "ssrf": "Are outbound request destinations restricted against untrusted hosts in {subject}?",
    "supply_chain_compromise": "Are build and dependency inputs pinned and verified in {subject}?",
    "use_after_free": "Does {subject} guarantee object lifetime across all references and callbacks?",
}


@dataclass(frozen=True, slots=True)
class EntityCatalogEntry:
    entity_id: str
    kind: str
    evidence_label: str
    name: str | None
    path: str | None
    line: int | None


def _classify_entity_evidence_label(
    *,
    index_name: str,
    shard_id: str,
    producer_job: str,
    producer_kind: str,
    entity_kind: str,
    payload: Mapping[str, Any],
) -> str:
    if entity_kind == "source_file" or index_name == "source":
        return "Source-file record"
    if entity_kind == "document_record" or index_name == "documents":
        return "Target document"
    if entity_kind == "executable" or index_name == "artifacts":
        return "Executable inventory"
    if entity_kind in {"binary_function", "binary_call_site"} or index_name == "build_security":
        return "PE/ELF binary analysis"
    if entity_kind == "ir_entity" or index_name == "debug_symbols":
        return "Debug-symbol index"
    if entity_kind in {"build_action", "compile_unit", "object_file"} or index_name == "build":
        return "Build record"

    prod_raw = payload.get("producer")
    prod_str = json.dumps(prod_raw, sort_keys=True).lower() if isinstance(prod_raw, Mapping) else str(prod_raw or "").lower()
    if producer_job == "job_cpp_symbol_index" or "clangd" in shard_id.lower() or "clangd" in prod_str:
        return "clangd symbol"
    if producer_job == "job_target_catalog" and entity_kind == "symbol":
        return "Catalog symbol"
    if producer_kind == "alternate_cpg" or shard_id == "alternate-cpg":
        return "Alternate code graph"
    if producer_job == "job_tree_sitter_ast" or "tree-sitter" in prod_str or "tree_sitter" in prod_str:
        return "Tree-sitter graph"
    if "clang" in prod_str and "clangd" not in prod_str:
        return "Clang static-analysis graph"
    if index_name == "graph" or "codeql" in shard_id.lower() or "codeql" in prod_str:
        return "CodeQL graph / symbol"
    return "Alternate code graph"


def _resolve_club_entities(
    run_root: Path,
    entity_ids: set[str],
    *,
    include_inflight: bool,
) -> tuple[dict[str, EntityCatalogEntry], tuple[str, str] | None]:
    idx_att = find_job_attempt(run_root, "job_review_data_indexing", include_inflight=include_inflight)
    if idx_att is None or not entity_ids:
        return {}, None

    manifest_path = idx_att.out_dir / "index_manifest" / "index-manifest.json"
    if not manifest_path.is_file():
        manifest_path = idx_att.out_dir / "index-manifest.json"
    manifest_doc = safe_read_json(manifest_path)
    if not isinstance(manifest_doc, Mapping) or not isinstance(manifest_doc.get("indexes"), list):
        return {}, None

    manifest_rel = manifest_path.resolve().relative_to(run_root.resolve()).as_posix()
    manifest_sha = sha256_file_safe(manifest_path) or ""

    # Rank index specificity so source_file always resolves as "Source-file record"
    # and clangd symbol wins over generic producer_neighborhood copies.
    priority_rank: dict[str, int] = {
        "Source-file record": 0,
        "Target document": 1,
        "Executable inventory": 2,
        "PE/ELF binary analysis": 3,
        "Debug-symbol index": 4,
        "Build record": 5,
        "clangd symbol": 6,
        "Catalog symbol": 7,
        "Clang static-analysis graph": 8,
        "Tree-sitter graph": 9,
        "CodeQL graph / symbol": 10,
        "Alternate code graph": 11,
    }

    best: dict[str, tuple[int, EntityCatalogEntry]] = {}
    id_list = sorted(entity_ids)
    placeholders = ",".join("?" for _ in id_list)

    for idx_entry in manifest_doc["indexes"]:
        if not isinstance(idx_entry, Mapping):
            continue
        idx_name = str(idx_entry.get("name") or "")
        if idx_name == "observations":
            continue
        rel_p = idx_entry.get("relative_path")
        if not isinstance(rel_p, str) or not rel_p:
            continue
        db_path = run_root / rel_p
        if not db_path.is_file():
            continue
        shard_id = str(idx_entry.get("shard_id") or "")
        prod = idx_entry.get("producer") if isinstance(idx_entry.get("producer"), Mapping) else {}
        prod_job = str(prod.get("job") or "")
        prod_kind = str(prod.get("kind") or "")
        try:
            conn = open_sqlite_readonly(db_path)
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "entities" not in tables:
                    continue
                cols = {r[1] for r in conn.execute("PRAGMA table_info(entities)").fetchall()}
                has_locs = "locations" in tables
                name_expr = "e.name" if "name" in cols else "NULL"
                pay_expr = "e.payload_json" if "payload_json" in cols else "NULL"
                if has_locs:
                    query = (
                        f"SELECT e.identity, e.kind, {name_expr}, {pay_expr}, l.path, l.start_line "
                        f"FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                        f"WHERE e.identity IN ({placeholders})"
                    )
                else:
                    query = f"SELECT e.identity, e.kind, {name_expr}, {pay_expr}, NULL, NULL FROM entities e WHERE e.identity IN ({placeholders})"
                for eid, ekind, ename, pjson, loc_tbl_path, loc_tbl_line in conn.execute(query, id_list):
                    payload = json.loads(pjson) if isinstance(pjson, str) and pjson else {}
                    if not isinstance(payload, Mapping):
                        payload = {}
                    label = _classify_entity_evidence_label(
                        index_name=idx_name,
                        shard_id=shard_id,
                        producer_job=prod_job,
                        producer_kind=prod_kind,
                        entity_kind=str(ekind or ""),
                        payload=payload,
                    )
                    path_val: str | None = loc_tbl_path if isinstance(loc_tbl_path, str) and loc_tbl_path else None
                    line_val: int | None = (
                        int(loc_tbl_line)
                        if str(ekind) != "source_file"
                        and isinstance(loc_tbl_line, int)
                        and not isinstance(loc_tbl_line, bool)
                        and loc_tbl_line > 0
                        else None
                    )
                    loc = payload.get("location")
                    if isinstance(loc, Mapping):
                        if isinstance(loc.get("path"), str) and loc["path"]:
                            path_val = loc["path"]
                        raw_ln = loc.get("start_line") if loc.get("start_line") is not None else loc.get("line")
                        if isinstance(raw_ln, int) and not isinstance(raw_ln, bool) and raw_ln > 0:
                            line_val = raw_ln
                    if path_val is None and isinstance(payload.get("path"), str):
                        path_val = payload["path"]
                    if path_val is None and isinstance(payload.get("source_file"), str):
                        path_val = payload["source_file"]
                        if isinstance(payload.get("source_line"), int):
                            line_val = int(payload["source_line"])
                    if path_val is None and str(ekind) == "source_file" and isinstance(ename, str) and "/" in ename:
                        path_val = ename
                    sym_name = str(ename).strip() if isinstance(ename, str) and str(ename).strip() else None
                    if sym_name is None and isinstance(payload.get("qualified_name"), str):
                        sym_name = payload["qualified_name"].strip() or None
                    rank = priority_rank.get(label, 99)
                    if path_val:
                        path_val = path_val.replace("\\", "/").removeprefix("/target/source/").lstrip("./")
                        if path_val.startswith("source/") and path_val.count("/") >= 2:
                            path_val = path_val.removeprefix("source/")
                    if str(ekind) == "source_file":
                        line_val = None
                    cand_entry = EntityCatalogEntry(
                        entity_id=str(eid),
                        kind=str(ekind or ""),
                        evidence_label=label,
                        name=sym_name,
                        path=path_val,
                        line=line_val,
                    )
                    prev = best.get(str(eid))
                    if (
                        prev is None
                        or rank < prev[0]
                        or (rank == prev[0] and prev[1].path is None and cand_entry.path is not None)
                        or (rank == prev[0] and prev[1].path == cand_entry.path and prev[1].line is None and cand_entry.line is not None)
                    ):
                        best[str(eid)] = (rank, cand_entry)
            finally:
                conn.close()
        except Exception:
            continue

    return {eid: item[1] for eid, item in best.items()}, (manifest_rel, manifest_sha)


def _fallback_evidence_label(entity_id: str) -> str:
    parts = entity_id.split(":", 2)
    kind = parts[1] if len(parts) >= 2 else ""
    fallback = {
        "source_file": "Source-file record",
        "document_record": "Target document",
        "executable": "Executable inventory",
        "binary_function": "PE/ELF binary analysis",
        "binary_call_site": "PE/ELF binary analysis",
        "ir_entity": "Debug-symbol index",
        "build_action": "Build record",
        "compile_unit": "Build record",
    }
    return fallback.get(kind, "Alternate code graph")


def _synthesize_question(
    *,
    security_predicate: str,
    neutral_predicate: str,
    area_name: str,
    affected_symbol: str | None,
) -> str:
    stmt = " ".join(neutral_predicate.split()).strip()
    if stmt.endswith("?"):
        return stmt
    subject = affected_symbol or ""
    if not subject:
        m_fn = re.match(r"^([A-Za-z_][\w:./-]{1,48})", stmt)
        if m_fn and m_fn.group(1).lower() not in {"in", "when", "neither", "both", "while", "if", "the", "a", "an", "no"}:
            subject = m_fn.group(1)
        else:
            subject = area_name
    if len(subject) > 48:
        subject = subject[:45] + "..."
    tmpl = _PREDICATE_QUESTION_TEMPLATES.get(security_predicate)
    if tmpl:
        return tmpl.format(subject=subject)
    first_sentence = stmt.split(". ", 1)[0].rstrip(".")
    if len(first_sentence) > 130:
        first_sentence = first_sentence[:127].rstrip() + "..."
    return f"Does verified evidence confirm: {first_sentence}?"


def _format_label_counts(counts: Counter[str]) -> str:
    if not counts:
        return "None."
    parts = [f"{lbl} ({counts[lbl]})" for lbl in sorted(counts)]
    return "; ".join(parts) + "."


def _affected_places(entity_ids: Iterable[Any], entity_catalog: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """The names and the ``path:line`` places of these entities."""
    symbols: list[str] = []
    locations: list[str] = []
    for eid in entity_ids:
        cat = entity_catalog.get(str(eid))
        if cat is None:
            continue
        if (
            cat.name
            and cat.kind in {"symbol", "binary_function", "ir_entity"}
            and "[" not in cat.name
            and " -> " not in cat.name
            and cat.name not in symbols
        ):
            symbols.append(cat.name)
        if cat.path:
            loc_str = f"{cat.path}:{cat.line}" if cat.line else cat.path
            if loc_str not in locations:
                locations.append(loc_str)
    return symbols, locations


def _withdrawn_claims(
    reconciliations: Iterable[Mapping[str, Any]], area_names: Mapping[str, str], entity_catalog: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """By area, the claims that a team didn't make any more in its answer to the club's own challenge."""
    areas: list[dict[str, Any]] = []
    for reconciliation in reconciliations:
        claims: list[dict[str, Any]] = []
        for claim in reconciliation.get("withdrawn_propositions") or ():
            symbols, locations = _affected_places(claim.get("affected_entities") or (), entity_catalog)
            claims.append({
                "proposition_id": claim.get("proposition_id"),
                "claim_id": claim.get("claim_id"),
                "statement": clean_tracker_str(claim.get("neutral_predicate")).strip(),
                "security_predicate": claim.get("security_predicate"),
                "cwe_id": claim.get("cwe_id"),
                "affected_symbols": symbols,
                "affected_locations": locations,
                "club_challenge": _challenge_label(claim.get("blue_disposition"), None),
                "blue_rationale": normalize_redacted_text(claim.get("blue_critique")),
                "reason": clean_tracker_str(claim.get("reason")).strip(),
            })
        if claims:
            area_id = str(reconciliation["area_id"])
            areas.append({
                "area_id": area_id,
                "review_area": area_names.get(area_id) or area_id.split(":")[-1],
                "team_id": reconciliation.get("team_id"),
                "claims_left": len(reconciliation.get("propositions") or ()),
                "withdrawn": claims,
            })
    return areas


def _challenge_label(disposition: Any, decision: Mapping[str, Any] | None) -> str:
    """What the club's Blue challenger made of a proposition, or why there is no challenge.

    The issue gate sets a proposition aside before the challenge; ``decision`` is its published word. Others have no
    challenge because the club's deadline came first or the challenger's answer left them out.
    """
    if disposition:
        return {"narrows": "Narrowed", "contradicts": "Contradicted"}.get(str(disposition).lower(), "Unresolved")
    return f"{NOT_CHALLENGED} ({(decision or {}).get('label') or 'no challenge recorded'})"


def build_verifier_leads_tracker(
    run_root: Path,
    *,
    downstream: DownstreamDecisionSnapshot,
    crosswalk: AsvsCrosswalk,
    run_meta: RunMetadata,
    observed_at: str,
    include_inflight: bool = True,
) -> tuple[dict[str, Any], str] | None:
    club_att = find_job_attempt(run_root, "job_independent_review_club", include_inflight=include_inflight)
    if club_att is None:
        return None

    vh_path = club_att.out_dir / "verifier_handoffs" / "verifier-handoffs.json"
    vh_doc = safe_read_json(vh_path)
    if not isinstance(vh_doc, Mapping) or not isinstance(vh_doc.get("propositions"), list):
        return None

    acc_path = club_att.out_dir / "club_accounting_and_metrics" / "accounting.json"
    board_path = club_att.out_dir / "club_board_and_coverage" / "board.json"
    rec_path = club_att.out_dir / "sealed_observations" / "reconciliations.json"
    acc_doc = safe_read_json(acc_path) or {}
    board_doc = safe_read_json(board_path) or {}
    rec_doc = safe_read_json(rec_path) or {}

    area_names: dict[str, str] = {}
    for bi in board_doc.get("board_items") or ():
        if isinstance(bi, Mapping) and bi.get("area_id"):
            area_names[str(bi["area_id"])] = str(bi.get("name") or bi["area_id"])

    # Index team reconciliations by area_id
    recs_by_area: dict[str, list[Mapping[str, Any]]] = {}
    all_entity_ids: set[str] = set()
    for p in vh_doc["propositions"]:
        if isinstance(p, Mapping):
            all_entity_ids.update(str(e) for e in (p.get("admitted_evidence_ids") or ()))
            all_entity_ids.update(str(e) for e in (p.get("affected_entities") or ()))
    for r in rec_doc.get("reconciliations") or ():
        if not isinstance(r, Mapping) or not r.get("area_id"):
            continue
        recs_by_area.setdefault(str(r["area_id"]), []).append(r)
        for rp in r.get("propositions") or ():
            if isinstance(rp, Mapping):
                all_entity_ids.update(str(e) for e in (rp.get("citations") or ()))
        for rp in r.get("withdrawn_propositions") or ():
            all_entity_ids.update(str(e) for e in (rp.get("affected_entities") or ()))

    entity_catalog, index_manifest_info = _resolve_club_entities(
        run_root, all_entity_ids, include_inflight=include_inflight
    )

    propositions = [p for p in vh_doc["propositions"] if isinstance(p, Mapping)]
    issue_decisions = vh_doc.get("issue_decisions") or {}       # absent when the club ran without an issue gate
    used_team_props: set[tuple[str, int]] = set()

    lead_rows: list[dict[str, Any]] = []
    all_cited_labels: set[str] = set()
    all_asvs_sections: set[str] = set()
    mapped_cwe_count = 0
    unlinked_cwe_count = 0
    no_cwe_count = 0

    for handoff_idx, prop in enumerate(propositions, start=1):
        prop_id = str(prop.get("proposition_id") or f"prop-{handoff_idx}")
        claim_id = downstream.club_claim_ids.get(prop_id) or str(prop.get("claim_id") or "")
        area_id = str(prop.get("area_id") or "")
        area_label = area_names.get(area_id) or area_id.split(":")[-1] or "unknown"
        sec_pred = str(prop.get("security_predicate") or "other")
        topic = PREDICATE_TO_TOPIC.get(sec_pred, "Other")
        cwe_id = normalize_cwe(str(prop.get("cwe_id") or "")) if prop.get("cwe_id") else None
        challenge_label = _challenge_label(prop.get("blue_disposition"), issue_decisions.get(prop_id))
        challenged = not challenge_label.startswith(NOT_CHALLENGED)
        neutral_stmt = clean_tracker_str(prop.get("neutral_predicate") or "").strip()

        # Match originating team reconciliation proposition
        proposing_team = "unknown"
        rec_id = "unavailable"
        team_citations: list[str] = []
        best_match: tuple[int, str, str, list[str], tuple[str, int]] | None = None
        aff_set = {str(e) for e in (prop.get("affected_entities") or ())}
        for r_entry in recs_by_area.get(area_id, ()):
            r_id = str(r_entry.get("reconciliation_id") or "unavailable")
            t_id = str(r_entry.get("team_id") or "unknown")
            for rp_i, rp in enumerate(r_entry.get("propositions") or ()):
                if not isinstance(rp, Mapping) or (r_id, rp_i) in used_team_props:
                    continue
                score = 0
                if clean_tracker_str(rp.get("neutral_predicate") or "").strip() == neutral_stmt and neutral_stmt:
                    score += 100
                if str(rp.get("security_predicate") or "") == sec_pred:
                    score += 20
                rp_cwe = normalize_cwe(str(rp.get("cwe_id") or "")) if rp.get("cwe_id") else None
                if rp_cwe == cwe_id:
                    score += 15
                rp_aff = {str(e) for e in (rp.get("affected_entities") or ())}
                score += 5 * len(aff_set & rp_aff)
                if score > 0 and (best_match is None or score > best_match[0]):
                    cites = [str(c) for c in (rp.get("citations") or ())]
                    best_match = (score, t_id, r_id, cites, (r_id, rp_i))

        if best_match is not None:
            _, proposing_team, rec_id, team_citations, used_key = best_match
            used_team_props.add(used_key)
        elif recs_by_area.get(area_id):
            first_r = recs_by_area[area_id][0]
            proposing_team = str(first_r.get("team_id") or "unknown")
            rec_id = str(first_r.get("reconciliation_id") or "unavailable")

        admitted_ids = [str(e) for e in (prop.get("admitted_evidence_ids") or ())]
        team_cite_set = set(team_citations) if team_citations else set(admitted_ids)
        extra_handoff_ids = [e for e in admitted_ids if e not in team_cite_set]

        team_label_counts: Counter[str] = Counter()
        for eid in team_cite_set:
            cat = entity_catalog.get(eid)
            lbl = cat.evidence_label if cat is not None else _fallback_evidence_label(eid)
            team_label_counts[lbl] += 1
            all_cited_labels.add(lbl)

        extra_label_counts: Counter[str] = Counter()
        for eid in extra_handoff_ids:
            cat = entity_catalog.get(eid)
            lbl = cat.evidence_label if cat is not None else _fallback_evidence_label(eid)
            extra_label_counts[lbl] += 1

        # Resolve affected file & symbol
        affected_symbols, affected_locs = _affected_places(prop.get("affected_entities") or (), entity_catalog)

        # Live verification & downstream adjudication state
        club_ver = downstream.club_by_prop.get(prop_id)
        claim_dec = downstream.claims.get(claim_id)

        if club_ver is not None:
            status = club_ver.status
            live_stage = club_ver.stage
            verifier_stance = club_ver.verifier_disposition
            verifier_indep = club_ver.verifier_independent
            adj_state = club_ver.adjudicated_state
            dec_row = club_ver.deciding_row
            rationale = club_ver.rationale
            if club_ver.primary_locator and club_ver.primary_locator not in affected_locs:
                affected_locs.insert(0, club_ver.primary_locator)
            gaps = list(club_ver.gaps)
        elif claim_dec is not None:
            status = claim_dec.status
            live_stage = claim_dec.stage
            verifier_stance = claim_dec.verifier_stance
            verifier_indep = claim_dec.verifier_independent
            adj_state = claim_dec.state
            dec_row = claim_dec.deciding_row
            rationale = claim_dec.rationale
            if claim_dec.primary_locator and claim_dec.primary_locator not in affected_locs:
                affected_locs.insert(0, claim_dec.primary_locator)
            gaps = list(claim_dec.gaps)
        else:
            status = STATUS_UNDETERMINED
            live_stage = downstream.club_set_aside.get(prop_id, "queued_for_verification")
            verifier_stance = None
            verifier_indep = None
            adj_state = None
            dec_row = None
            rationale = None
            gaps = []

        shown = downstream.places.get(claim_id)
        if shown is not None:
            affected_locs = locators_to_show(shown, affected_locs)
            affected_symbols = symbols_to_show(shown, affected_symbols)

        finding_id = claim_dec.finding_package_id if claim_dec is not None else None
        severity = claim_dec.severity if claim_dec is not None else None
        severity_floor = claim_dec.severity_floor if claim_dec is not None else None
        judge_verdict = claim_dec.judge_verdict if claim_dec is not None else None
        judge_rationale = claim_dec.judge_rationale if claim_dec is not None else None
        b_info = downstream.club_blue_by_prop.get(prop_id) or {}
        blue_rationale = (
            b_info.get("rationale")
            or (club_ver.blue_rationale if club_ver is not None else None)
            or (claim_dec.blue_rationale if claim_dec is not None and challenged else None)
        )
        bounces_executed = int(club_ver.bounces_executed) if club_ver is not None else 0

        cids_for_join = [claim_id] if claim_id else []
        fids_for_join = [finding_id] if finding_id else []
        poc_detail = downstream.resolve_poc_detail(
            claim_ids=cids_for_join,
            finding_ids=fids_for_join,
            fallback_status=claim_dec.poc_status if (claim_dec is not None and not claim_dec.poc_omitted_by_budget) else None,
        )
        poc_omitted_by_budget = bool(poc_detail.get("omitted_by_budget")) if isinstance(poc_detail, Mapping) else False
        poc_status = (
            str(poc_detail["status"])
            if isinstance(poc_detail, Mapping) and poc_detail.get("status")
            else None
        )
        remediation = downstream.resolve_remediation(claim_ids=cids_for_join, finding_ids=fids_for_join)
        dossier_sources = downstream.resolve_dossier_sources(claim_ids=cids_for_join, finding_ids=fids_for_join)

        primary_symbol = next(
            (s for s in affected_symbols if not s.startswith("<anonymous")),
            None,
        )
        question = _synthesize_question(
            security_predicate=sec_pred,
            neutral_predicate=neutral_stmt,
            area_name=area_label,
            affected_symbol=primary_symbol,
        )

        asvs_attr, asvs_html = crosswalk.data_attr_and_html(cwe_id)
        if cwe_id is None:
            no_cwe_count += 1
        elif asvs_attr == "no-link":
            unlinked_cwe_count += 1
        else:
            mapped_cwe_count += 1
            for sec in asvs_attr.split("|"):
                all_asvs_sections.add(sec)

        req_checks = [
            REQUESTED_CHECK_LABELS.get(str(p), str(p).replace("_", " ").capitalize())
            for p in (prop.get("required_predicates") or ())
        ]

        lead_rows.append({
            "lead_number": handoff_idx,
            "proposition_id": prop_id,
            "claim_id": claim_id,
            "finding_package_id": finding_id,
            "status": status,
            "status_label": STATUS_LABELS[status],
            "live_stage": live_stage,
            "review_area": area_label,
            "area_id": area_id,
            "lead_source": "Independent Review Club",
            "topic": topic,
            "security_predicate": sec_pred,
            "cwe_id": cwe_id,
            "question": question,
            "neutral_predicate": neutral_stmt,
            "same_place_as": [str(other) for other in prop.get("same_place_as") or ()],
            "same_place_lane_claims": downstream.club_lane_claims.get(prop_id, []),
            "represented_by": downstream.club_same_claim.get(prop_id),
            "club_challenge": challenge_label,
            "blue_rationale": blue_rationale,
            "proposing_team": proposing_team,
            "reconciliation_id": rec_id,
            "cited_labels": sorted(team_label_counts),
            "cited_summary": _format_label_counts(team_label_counts),
            "extra_handoff_summary": _format_label_counts(extra_label_counts),
            "distinct_evidence_count": len(set(admitted_ids)),
            "requested_checks": req_checks,
            "affected_locations": affected_locs[:4],
            "affected_symbols": affected_symbols[:4],
            **(row_fields(shown) if shown is not None else {}),
            "asvs_data": asvs_attr,
            "asvs_html": asvs_html,
            "asvs_sections": [] if asvs_attr in ("no-link", "no-cwe") else asvs_attr.split("|"),
            "verifier_stance": verifier_stance,
            "verifier_independent": verifier_indep,
            "bounces_executed": bounces_executed,
            "judge_verdict": judge_verdict,
            "judge_rationale": judge_rationale,
            "adjudicated_state": adj_state,
            "deciding_row": dec_row,
            "severity": severity,
            "severity_floor": severity_floor,
            "poc_status": poc_status,
            "poc_omitted_by_budget": poc_omitted_by_budget,
            "poc_detail": poc_detail,
            "remediation": remediation,
            "dossier_sources": dossier_sources,
            "rationale": normalize_redacted_text(rationale),
            "gaps": [clean_tracker_str(g) for g in gaps if g],
        })

    lead_rows = keep_rows(downstream.risk_exceptions, lead_rows, "topic")
    places = {
        "places": count_places((r["proposition_id"], r["same_place_as"]) for r in lead_rows),
        "places_real_issue": count_places(
            (r["proposition_id"], r["same_place_as"]) for r in lead_rows if r["status"] == STATUS_REAL_ISSUE),
    }
    by_proposition = {r["proposition_id"]: r for r in lead_rows}
    for row in lead_rows:
        others = [by_proposition[other] for other in row["same_place_as"] if other in by_proposition]
        row["same_place_as"] = _named_leads(others)
        row["stands_for"] = _named_leads(other for other in lead_rows if other["represented_by"] == row["proposition_id"])
    for row in lead_rows:
        standing = by_proposition.get(row["represented_by"] or "")
        row["represented_by"] = _named_leads([standing])[0] if standing else None

    # Sort identically to reference-87-verifier-leads.html: topic (A-Z), then numeric CWE (unassigned last), then lead_number
    lead_rows.sort(
        key=lambda r: (
            r["topic"].lower(),
            cwe_numeric_key(r["cwe_id"]),
            r["lead_number"],
        )
    )

    status_counts = Counter(r["status"] for r in lead_rows)
    area_counts = Counter(r["review_area"] for r in lead_rows)
    topic_counts = Counter(r["topic"] for r in lead_rows)
    challenge_counts = Counter(r["club_challenge"] for r in lead_rows)
    not_challenged = sum(count for label, count in challenge_counts.items() if label.startswith(NOT_CHALLENGED))

    areas_available = int(acc_doc.get("areas_available") or board_doc.get("areas_available") or len(area_names))
    areas_closed = int(acc_doc.get("areas_closed") or board_doc.get("areas_closed") or len(area_names))
    props_emitted = int(acc_doc.get("propositions_emitted") or len(propositions))
    total_leads = len(lead_rows)

    club_digests: dict[str, str] = {}
    bc_path = club_att.out_dir / "embedded_blue_challenges" / "blue-challenges.json"
    for rel_name, p_obj in (
        ("club_accounting_and_metrics/accounting.json", acc_path),
        ("club_board_and_coverage/board.json", board_path),
        ("embedded_blue_challenges/blue-challenges.json", bc_path),
        ("verifier_handoffs/verifier-handoffs.json", vh_path),
        ("sealed_observations/reconciliations.json", rec_path),
    ):
        d = sha256_file_safe(p_obj)
        if d:
            club_digests[rel_name] = d

    withdrawn = _withdrawn_claims((r for rows in recs_by_area.values() for r in rows), area_names, entity_catalog)

    json_doc: dict[str, Any] = {
        "schema": VERIFIER_LEADS_TRACKER_SCHEMA,
        "run_id": run_meta.run_id,
        "dagster_run_id": run_meta.dagster_run_id,
        "profile": run_meta.profile,
        "observed_at": observed_at,
        "stage": downstream.stage,
        "include_inflight": include_inflight,
        "club_attempt_id": club_att.attempt_id,
        "club_terminal_status": club_att.terminal_status,
        "club_completed_at": club_att.completed_at,
        **({"place_gaps": list(downstream.places.gaps)} if downstream.places.gaps else {}),
        "summary": {
            "total_leads": total_leads,
            **places,
            "propositions_proposed": props_emitted,
            "areas_available": areas_available,
            "areas_closed": areas_closed,
            "areas_over_limit": int(acc_doc.get("areas_over_limit") or 0),
            "real_issue": int(status_counts.get(STATUS_REAL_ISSUE, 0)),
            "not_an_issue": int(status_counts.get(STATUS_NOT_AN_ISSUE, 0)),
            "undetermined": int(status_counts.get(STATUS_UNDETERMINED, 0)),
            "narrowed_by_challenger": int(challenge_counts.get("Narrowed", 0)),
            "unresolved_by_challenger": int(challenge_counts.get("Unresolved", 0)),
            "not_challenged": not_challenged,
            "set_aside_before_verification": sum(1 for r in lead_rows if r["proposition_id"] in downstream.club_set_aside),
            "same_claim_as_another": sum(1 for r in lead_rows if r["proposition_id"] in downstream.club_same_claim),
            "not_verified_by_choice": sum(
                1 for r in lead_rows
                if downstream.club_set_aside.get(r["proposition_id"]) == SAST_SET_ASIDE_PREFIX + NOT_CHOSEN),
            "withdrawn_by_club": sum(len(area["withdrawn"]) for area in withdrawn),
            "asvs_mapped": mapped_cwe_count,
            "asvs_no_exact_link": unlinked_cwe_count,
            "asvs_no_cwe": no_cwe_count,
        },
        "source_digests": {
            "club": club_digests,
            "index_manifest": (
                {"path": index_manifest_info[0], "sha256": index_manifest_info[1]}
                if index_manifest_info is not None
                else None
            ),
            "downstream": dict(sorted(downstream.source_digests.items())),
            "asvs_modes": {
                "path": crosswalk.modes_rel_path,
                "sha256": crosswalk.modes_sha256,
            },
        },
        "leads": [
            {k: v for k, v in row.items() if k != "asvs_html"}
            for row in lead_rows
        ],
        "withdrawn": withdrawn,
    }

    html_text = _render_verifier_leads_html(
        json_doc=json_doc,
        lead_rows=lead_rows,
        area_counts=area_counts,
        topic_counts=topic_counts,
        all_cited_labels=sorted(all_cited_labels),
        all_asvs_sections=all_asvs_sections,
        crosswalk=crosswalk,
    )
    return json_doc, html_text


def _named_leads(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [{key: row[key] for key in ("lead_number", "proposition_id", "status", "status_label")}
            for row in sorted(rows, key=lambda row: row["lead_number"])]


def _lead_link(lead: Mapping[str, Any]) -> str:
    return f'<a href="#lead-{int(lead["lead_number"])}">lead {int(lead["lead_number"])}</a> ({esc(lead["status_label"])})'


def _render_same_claim(row: Mapping[str, Any]) -> str:
    """The lead that was checked in place of this one, or those that this one stands for."""
    if row["represented_by"]:
        return (f'<br><small class="same-claim">Says the same as {_lead_link(row["represented_by"])} in other words. '
                "This one isn't checked by itself.</small>")
    if row["stands_for"]:
        return (f'<br><small class="same-claim">Stands for these as well, which say the same in other words: '
                f'{", ".join(map(_lead_link, row["stands_for"]))}.</small>')
    return ""


def _render_same_place(row: Mapping[str, Any]) -> str:
    """The other statements about this place, each with its own verdict, and the claims the lanes have about it.

    No verdict stands for another statement.
    """
    others = [
        _lead_link(other) for other in row["same_place_as"]
    ] + [
        f'claim <code>{esc(claim["claim_id"])}</code> of the review lanes ({esc(", ".join(claim["lanes"]))})'
        for claim in row["same_place_lane_claims"]
    ]
    if not others:
        return ""
    return (f'<br><small class="same-place">Same place and weakness type as {", ".join(others)}. '
            "Each was checked by itself.</small>")


def _render_withdrawn(areas: Sequence[Mapping[str, Any]]) -> list[str]:
    """What the club withdrew, by area. No table rows: the filters of the page count those as leads."""
    if not areas:
        return []
    parts = [
        '<h2 id="withdrawn">Withdrawn by the club</h2>'
        "<p>The team claimed these at first and no longer did in its answer to the club's own challenge. Nobody else checked "
        "them, and they aren't leads. So an area with none left isn't one where nothing was found.</p>"
    ]
    for area in areas:
        claims = area["withdrawn"]
        parts.append(
            f'<details><summary>{esc(area["review_area"])}: {len(claims)} withdrawn, {int(area["claims_left"])} left</summary><ul>'
        )
        for claim in claims:
            where = ", ".join(esc(x) for x in (claim["affected_locations"] or claim["affected_symbols"]))
            blue = f': {esc(claim["blue_rationale"])}' if claim["blue_rationale"] else ""
            parts.append(
                f'<li>{esc(claim["statement"])} <small>{esc(claim["cwe_id"] or "No CWE")}'
                f'{f" &middot; <code>{where}</code>" if where else ""} &middot; <code>{esc(claim["proposition_id"])}</code></small>'
                f'<br><strong>Challenge ({esc(claim["club_challenge"])})</strong>{blue}'
                f'<br><strong>The team\'s answer:</strong> {esc(claim["reason"])}</li>'
            )
        parts.append("</ul></details>")
    return parts


def _render_record_details(row: Mapping[str, Any]) -> str:
    req_str = "; ".join(row["requested_checks"]) if row["requested_checks"] else "None"
    aff_parts: list[str] = []
    if row["affected_locations"]:
        aff_parts.append("Location: <code>" + "</code>, <code>".join(esc(x) for x in row["affected_locations"]) + "</code>")
    if row["affected_symbols"]:
        aff_parts.append("Symbol: <code>" + "</code>, <code>".join(esc(x) for x in row["affected_symbols"]) + "</code>")
    aff_line = ("<br>" + " &middot; ".join(aff_parts)) if aff_parts else ""
    aff_line += "".join(f"<br>{esc(remark)}" for remark in row.get("location_remarks") or ())

    live_bits: list[str] = [
        f"<strong>Live status:</strong> {esc(row['status_label'])} (<code>{esc(row['live_stage'])}</code>)"
    ]
    if row.get("verifier_stance"):
        ind_tag = (
            "independent"
            if row.get("verifier_independent") is True
            else "non-distinct/gated"
            if row.get("verifier_independent") is False
            else "pending"
        )
        live_bits.append(f"Verifier stance: <code>{esc(row['verifier_stance'])}</code> ({esc(ind_tag)})")
    if row.get("bounces_executed"):
        live_bits.append(f"Verifier bounces: <b>{int(row['bounces_executed'])}</b>")
    if row.get("judge_verdict"):
        j_suf = f" &mdash; {esc(row['judge_rationale'])}" if row.get("judge_rationale") else ""
        live_bits.append(f"Judge: <code>{esc(row['judge_verdict'])}</code>{j_suf}")
    if row.get("adjudicated_state"):
        dec_suffix = f" / {row['deciding_row']}" if row.get("deciding_row") else ""
        live_bits.append(f"Adjudication: <code>{esc(row['adjudicated_state'])}{esc(dec_suffix)}</code>")
    if row.get("severity"):
        live_bits.append(f"Severity: <code>{esc(str(row['severity']).upper())}</code>")
    if row.get("poc_status"):
        live_bits.append(f"PoC: <code>{esc(row['poc_status'])}</code>")
    if row.get("remediation"):
        rem_st = row["remediation"].get("validation_status") or row["remediation"].get("plan_status")
        if rem_st:
            live_bits.append(f"Remediation: <code>{esc(rem_st)}</code>")
    if row.get("finding_package_id"):
        live_bits.append(f"Finding: <code>{esc(row['finding_package_id'])}</code>")

    blue_html = ""
    if row.get("blue_rationale"):
        blue_html = f"<p><strong>Embedded Blue critique ({esc(row['club_challenge'])}):</strong> {esc(row['blue_rationale'])}</p>"
    rationale_html = ""
    if row.get("rationale"):
        rationale_html = f"<br><strong>Verifier / adjudication summary:</strong> {esc(row['rationale'])}"
    gaps_html = ""
    if row.get("gaps"):
        gaps_html = f"<br><strong>Recorded gaps:</strong> {esc('; '.join(row['gaps'][:3]))}"

    poc_html = render_poc_details_html(row.get("poc_detail"))
    rem_html = render_remediation_details_html(row.get("remediation"))
    src_html = render_dossier_sources_html(row.get("dossier_sources"))

    return (
        "<details><summary>Record</summary>"
        f"<p><strong>Club proposition:</strong> {esc(row['neutral_predicate'])}{aff_line}</p>"
        f"{blue_html}"
        f"<p>{'<br>'.join(live_bits)}{rationale_html}{gaps_html}</p>"
        f"{poc_html}{rem_html}{src_html}"
        f"<p><strong>Proposing team:</strong> <code>{esc(row['proposing_team'])}</code><br>"
        f"Team reconciliation: <code>{esc(row['reconciliation_id'])}</code><br>"
        f"<strong>Cited by the proposing team:</strong> {esc(row['cited_summary'])}<br>"
        f"<strong>Additional references in the verifier handoff:</strong> {esc(row['extra_handoff_summary'])}</p>"
        f"<p>Proposition: <code>{esc(row['proposition_id'])}</code><br>"
        f"Claim: <code>{esc(row['claim_id'])}</code><br>"
        f"Requested checks: {esc(req_str)}.<br>"
        f"Distinct evidence references supplied: <b>{int(row['distinct_evidence_count'])}</b>.</p>"
        "</details>"
    )


def _render_verifier_leads_html(
    *,
    json_doc: Mapping[str, Any],
    lead_rows: Sequence[Mapping[str, Any]],
    area_counts: Counter[str],
    topic_counts: Counter[str],
    all_cited_labels: Sequence[str],
    all_asvs_sections: set[str],
    crosswalk: AsvsCrosswalk,
) -> str:
    summary = json_doc["summary"]
    total = int(summary["total_leads"])
    real_cnt = int(summary["real_issue"])
    no_cnt = int(summary["not_an_issue"])
    unk_cnt = int(summary["undetermined"])
    areas_closed = int(summary["areas_closed"])
    areas_avail = int(summary["areas_available"])
    over_limit = int(summary["areas_over_limit"])
    left_out = f" {over_limit} more areas were not checked, because max_areas_per_run left them out." if over_limit else ""
    proposed = int(summary["propositions_proposed"])
    narrowed = int(summary["narrowed_by_challenger"])
    unresolved = int(summary["unresolved_by_challenger"])
    not_challenged = int(summary["not_challenged"])
    set_aside = int(summary["set_aside_before_verification"])
    sent = total - set_aside
    heading = f"{total} club leads, {sent} sent to verification" if set_aside else f"{total} leads sent to verification"
    repeats = int(summary["same_claim_as_another"])
    not_chosen = int(summary["not_verified_by_choice"])
    said_twice = (f", {repeats} more say the same as another one" if repeats else "") + (
        f", {not_chosen} more are not verified because the settings of the review left them out" if not_chosen else "")
    handed_over = (
        f"handed over {total} propositions. The issue gate set {set_aside - repeats - not_chosen} of them aside{said_twice}, "
        f"the independent verifier got {sent}."
        if set_aside else f"sent {total} propositions to the independent verifier."
    )
    withdrawn = int(summary["withdrawn_by_club"])
    if withdrawn:
        handed_over += f' <a href="#withdrawn">{withdrawn} more</a> {"was" if withdrawn == 1 else "were"} withdrawn after the club\'s own challenge.'
    dups_removed = max(0, proposed - total)
    places, real_places = int(summary["places"]), int(summary["places_real_issue"])
    about_places = "" if places == total else (
        f" The {total} are statements about {places} places. Several statements about one place and weakness type can be "
        f"several faults or one in other words. Of the {real_cnt} real issues, {real_places} are at different places."
    )

    run_id = str(json_doc["run_id"])
    profile = str(json_doc.get("profile") or "default")
    stage = str(json_doc.get("stage") or "initialized")
    observed_at = str(json_doc.get("observed_at") or "")

    obs_prefix = (
        f"Stage: {stage.replace('_', ' ')}. "
        if is_epoch_placeholder(observed_at)
        else f"Observed at {observed_at} (stage: {stage.replace('_', ' ')}). "
    )
    stage_note = (
        obs_prefix
        +
        f"Live verification status tracks each Club handoff proposition across independent blind verification, "
        f"R5 evidence-qualified adjudication, PoC generation, and final report publication: "
        f"✅ Real issue ({real_cnt}), ❌ Not an issue ({no_cnt}), and ❓ Unclear / undetermined ({unk_cnt})."
    )

    status_bars = [
        (STATUS_LABELS[STATUS_REAL_ISSUE], real_cnt, "bar-real"),
        (STATUS_LABELS[STATUS_NOT_AN_ISSUE], no_cnt, "bar-no"),
        (STATUS_LABELS[STATUS_UNDETERMINED], unk_cnt, "bar-unk"),
    ]
    area_bars = [(k, v, None) for k, v in sorted(area_counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    topic_bars = [(k, v, None) for k, v in sorted(topic_counts.items(), key=lambda kv: (-kv[1], kv[0]))]

    area_options = '<option value="">All</option>' + "".join(
        f"<option>{esc(a)}</option>" for a in sorted(area_counts)
    )
    topic_options = '<option value="">All</option>' + "".join(
        f"<option>{esc(t)}</option>" for t in sorted(topic_counts)
    )
    challenge_vals = sorted({str(r["club_challenge"]) for r in lead_rows})
    challenge_options = '<option value="">All</option>' + "".join(
        f"<option>{esc(c)}</option>" for c in challenge_vals
    )
    evidence_options = '<option value="">All</option>' + "".join(
        f"<option>{esc(lbl)}</option>" for lbl in all_cited_labels
    )
    status_options = (
        '<option value="">All</option>'
        + "".join(
            f'<option value="{esc(st)}">{esc(STATUS_LABELS[st])}</option>'
            for st in STATUS_ORDER
        )
    )
    asvs_options = render_asvs_select_options(crosswalk, all_asvs_sections)

    tr_lines: list[str] = []
    for row in lead_rows:
        lid = int(row["lead_number"])
        cited_attr = "|".join(row["cited_labels"])
        cwe_html = f"<br><small>{esc(row['cwe_id'])}</small>" if row["cwe_id"] else '<br><small class="muted">No CWE</small>'
        tr_lines.append(
            f'<tr id="lead-{lid}" data-status="{esc(row["status"])}" '
            f'data-cited="{esc(cited_attr)}" data-asvs="{esc(row["asvs_data"])}" '
            f'data-area="{esc(row["review_area"])}" data-topic="{esc(row["topic"])}" '
            f'data-challenge="{esc(row["club_challenge"])}">'
            f'<td class="num"><a href="#lead-{lid}">{lid}</a></td>'
            f"<td>{render_status_pill(str(row['status']))}{render_status_chips_html(row.get('poc_status'), row.get('remediation'))}</td>"
            f'<td class="area">{esc(row["review_area"])}</td>'
            f'<td class="lead-source">{esc(row["lead_source"])}</td>'
            f"<td>{esc(row['question'])}{_render_same_claim(row)}{_render_same_place(row)}{_render_record_details(row)}</td>"
            f"<td>{esc(row['topic'])}{cwe_html}</td>"
            f'<td class="asvs-cell">{row["asvs_html"]}</td>'
            f"<td>{esc(row['club_challenge'])}</td></tr>"
        )

    digests = json_doc["source_digests"]
    digest_items: list[str] = []
    for rel_name, sha in sorted((digests.get("club") or {}).items()):
        digest_items.append(
            f"<li><code>jobs/job_independent_review_club/default/current/out/{esc(rel_name)}</code>"
            f"<br><code>{esc(sha)}</code></li>"
        )
    idx_info = digests.get("index_manifest")
    if isinstance(idx_info, Mapping) and idx_info.get("path"):
        digest_items.append(
            f"<li><code>{esc(idx_info['path'])}</code><br><code>{esc(idx_info.get('sha256') or '')}</code></li>"
        )
    for rel_name, sha in sorted((digests.get("downstream") or {}).items()):
        digest_items.append(f"<li><code>{esc(rel_name)}</code><br><code>{esc(sha)}</code></li>")
    modes_info = digests.get("asvs_modes")
    if isinstance(modes_info, Mapping) and modes_info.get("sha256"):
        digest_items.append(
            f"<li><code>{esc(modes_info['path'])}</code><br><code>{esc(modes_info['sha256'])}</code></li>"
        )

    dagster_str = str(json_doc.get("dagster_run_id") or "unavailable")
    club_att_id = str(json_doc.get("club_attempt_id") or "attempt_0001")
    club_term = str(json_doc.get("club_terminal_status") or "SUCCEEDED")
    club_pub = str(json_doc.get("club_completed_at") or ("sealed" if is_epoch_placeholder(observed_at) else observed_at))

    return "\n".join([
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta name="color-scheme" content="light dark"><title>{heading} | {esc(run_id)}</title>',
        "<style>",
        tracker_stylesheet(),
        "</style></head><body><main>",
        f'<header><div class="eyebrow">Independent Review Club &middot; {esc(profile)} &middot; Run {esc(run_id)}</div>',
        f"<h1>{heading}</h1>",
        f"<p>Scanner-blind teams reviewed {areas_closed} of {areas_avail} areas without seeing SAST alerts.{left_out} "
        f"They proposed {proposed} leads, removed {dups_removed} duplicate{'s' if dups_removed != 1 else ''}, "
        f"and {handed_over}{about_places}</p></header>",
        '<div class="stats">'
        f'<div class="stat-real"><strong>{real_cnt}</strong>{esc(STATUS_LABELS[STATUS_REAL_ISSUE])}</div>'
        f'<div class="stat-no"><strong>{no_cnt}</strong>{esc(STATUS_LABELS[STATUS_NOT_AN_ISSUE])}</div>'
        f'<div class="stat-unk"><strong>{unk_cnt}</strong>{esc(STATUS_LABELS[STATUS_UNDETERMINED])}</div>'
        f"<div><strong>{areas_closed} / {areas_avail}</strong>assigned areas closed</div>"
        f"<div><strong>{proposed} &rarr; {total}</strong>proposed &rarr; handed off</div>"
        f"<div><strong>{narrowed} / {unresolved} / {not_challenged}</strong>narrowed / unresolved / no challenge</div>"
        "</div>",
        f'<p class="note"><strong>Live verification tracker.</strong> {esc(stage_note)}</p>',
        f'<nav><a href="#origin">Lead sources</a> &nbsp;&middot;&nbsp; <a href="#inventory">Go to the {total} leads</a> '
        '&nbsp;&middot;&nbsp; <a href="#sources">Sources and counting rules</a></nav>',
        '<h2 id="origin">Who raised the leads and how are they verified?</h2>',
        f"<p><strong>All {total} originated in the Independent Review Club.</strong> Each matches a proposition recorded by "
        "a scanner-blind club team. None entered this queue as a SAST alert, an OWASP control-review lead, or a threat-model "
        "prompt. Downstream, each proposition that was sent on is checked in a blinded independent-verifier session and "
        "scored by deterministic R5 evidence-qualified adjudication.</p>",
        "<h2>Verification status, areas, and topics</h2>"
        '<div class="columns">',
        render_bar_column("Verification status", status_bars),
        render_bar_column("Review area", area_bars),
        render_bar_column("Club-assigned topic", topic_bars),
        '</div><h2 id="inventory">Lead inventory</h2>',
        "<p>Rows are sorted by club topic (A&ndash;Z), then by numeric CWE, with unassigned CWEs last within a topic. "
        "Lead numbers and links retain the original handoff order. Expand <em>Record</em> on any row to inspect both the "
        "original Club handoff metadata and the live Verifier / Judge / Adjudicator / PoC decision, rationale, affected "
        "file/symbol, and claim/finding IDs.</p>",
        f"<p><strong>ASVS mapping:</strong> {int(summary['asvs_mapped'])} of {total} leads have at least one candidate "
        f"ASVS 5.0.0 control area via an exact CWE match in <code>asvs-5.0.0-r2/modes.tsv</code>; "
        f"{int(summary['asvs_no_exact_link'])} have a CWE with no exact link and {int(summary['asvs_no_cwe'])} have no assigned CWE.</p>",
        '<div class="filters" id="filters" hidden>'
        '<label>Search<input id="search" type="search" placeholder="Question, CWE, file/symbol or ID"></label>',
        f'<label>Status<select id="status">{status_options}</select></label>',
        f'<label>Review area<select id="area">{area_options}</select></label>',
        f'<label>Topic<select id="topic">{topic_options}</select></label>',
        f'<label>Club challenge<select id="challenge">{challenge_options}</select></label>',
        f'<label>Evidence cited<select id="evidence">{evidence_options}</select></label>',
        f'<label>ASVS control area<select id="asvs">{asvs_options}</select></label>',
        f'<button type="button" id="reset">Reset</button></div><p id="shown" role="status">Showing all {total} leads.</p>',
        '<div class="scroll"><table><caption class="muted">One row per proposition that the club handed over</caption>'
        '<thead><tr><th scope="col">Lead ID</th><th scope="col">Status</th><th scope="col">Review area</th>'
        '<th scope="col">Lead source</th><th scope="col">Question for verification</th>'
        '<th scope="col" aria-sort="ascending">Club topic / CWE &#8593;</th>'
        '<th scope="col">ASVS 5.0.0 control area</th><th scope="col">Club challenge</th></tr></thead><tbody>',
        *tr_lines,
        "</tbody></table></div>",
        *_render_withdrawn(json_doc["withdrawn"]),
        '<footer><h2 id="sources">Sources and counting rules</h2>',
        f"<p>Application run <code>{esc(run_id)}</code> &middot; Dagster dispatch <code>{esc(dagster_str)}</code> &middot; "
        f"Tracker stage <code>{esc(stage)}</code><br>"
        f"Club job <code>job_independent_review_club</code> &middot; <code>{esc(club_att_id)}</code> &middot; "
        f"<code>{esc(club_term)}</code><br>Club publication: {esc(club_pub)}.</p>",
        "<p><strong>Classification source:</strong> Project crosswalk <code>asvs-5.0.0-r2/modes.tsv</code> "
        "(CWE &rarr; project failure mode &rarr; ASVS 5.0.0 requirement). Section titles come from the pinned OWASP ASVS 5.0.0 "
        "catalog (CC BY-SA 4.0). No parent-CWE or topic-only fallback is used.</p>",
        "<details><summary>Published source files and SHA-256 digests</summary><ul>",
        *digest_items,
        "</ul></details></footer></main>",
        "<script>",
        'const $=id=>document.getElementById(id), rows=Array.from(document.querySelectorAll("tbody tr"));',
        f"const TOTAL={total};",
        'function filter(){const query=$("search").value.trim().toLowerCase();let n=0;',
        '  for(const row of rows){const keep=["status","area","topic","challenge"].every(k=>!$(k).value||row.dataset[k]===$(k).value)'
        '&&(!$("evidence").value||row.dataset.cited.split("|").filter(Boolean).includes($("evidence").value))'
        '&&(!$("asvs").value||row.dataset.asvs.split("|").includes($("asvs").value))'
        '&&row.textContent.toLowerCase().includes(query);row.hidden=!keep;if(keep)n++;}',
        '  $("shown").textContent=n===TOTAL?`Showing all ${TOTAL} leads.`:`Showing ${n} of ${TOTAL} leads.`;}',
        '$("filters").hidden=false;for(const k of ["status","area","topic","challenge","evidence","asvs"])$(k).addEventListener("change",filter);',
        '$("search").addEventListener("input",filter);$("reset").addEventListener("click",()=>{for(const k of ["search","status","area","topic","challenge","evidence","asvs"])$(k).value="";filter();});',
        "</script></body></html>",
    ]) + "\n"

resolve_club_entities = _resolve_club_entities
fallback_evidence_label = _fallback_evidence_label
