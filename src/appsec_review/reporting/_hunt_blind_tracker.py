"""Read-only collector, SAST-lift classifier, efficiency scorecard, and HTML/JSON renderer
for Hunt Club & ISR Blind Hypothesis Vulnerability Discovery."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.review.budget_archive import settled_calls
from appsec_review.review.claims import normalize_claim, normalize_cwe
from appsec_review.review.models import Lane
from appsec_review.review.risk_exceptions import keep_rows
from appsec_review.review.shown_places import locators_to_show, row_fields, symbols_to_show

from ._critical_sast_tracker import (
    FALLBACK_RULE_CWES,
    PocOutcomeJoiner,
    best_poc_status,
    build_poc_outcome_joiner,
    canonical_tool_name,
    is_excluded_sast_path,
    is_noise_scanner_rule,
)
from ._tracker_common import (
    NOT_CHALLENGED,
    STATUS_LABELS,
    STATUS_NOT_AN_ISSUE,
    STATUS_ORDER,
    STATUS_REAL_ISSUE,
    STATUS_UNDETERMINED,
    AsvsCrosswalk,
    ClaimDecisionRecord,
    DownstreamDecisionSnapshot,
    JobAttemptRef,
    RunMetadata,
    clean_tracker_str,
    cwe_numeric_key,
    esc,
    find_job_attempt,
    is_epoch_placeholder,
    load_rule_cwe_map,
    normalize_redacted_text,
    open_sqlite_readonly,
    parse_locator_path_line,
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
from ._verifier_leads_tracker import (
    PREDICATE_TO_TOPIC,
    fallback_evidence_label,
    resolve_club_entities,
)
from .sources import ledger_lines

HUNT_BLIND_TRACKER_SCHEMA = "appsec-review/hunt-and-blind-vulns-tracker/1"

SOURCE_CLUB = "independent_hunt_club"
SOURCE_ISR_HUNT = "isr_blind_hunt"

SOURCE_LABELS: Mapping[str, str] = {
    SOURCE_CLUB: "Independent Hunt Club",
    SOURCE_ISR_HUNT: "ISR Blind Hunt",
}

LIFT_BLIND_ONLY = "blind_only"
LIFT_SAST_CORROBORATED = "sast_corroborated"

LIFT_LABELS: Mapping[str, str] = {
    LIFT_BLIND_ONLY: "?? Blind-Only (0 SAST hits)",
    LIFT_SAST_CORROBORATED: "?? Also hit by SAST",
}

_EXTRA_NON_VULN_SAST_RULES: frozenset[str] = frozenset({
    "rules.appsec-review.review-signal.sink.cpp-banned-function-review",
    "cpp/cert/container-access-without-range-check-cert",
    "cpp/cert/remove-const-or-volatile-qualification-cert",
    "cpp/cert/do-not-depend-on-the-order-of-scalar-object-evaluation-for-side-effects",
    "CHECK_LIBC_PORTABILITY",
    "CHECK_ABI_FLOOR",
    "cert-err33-c",
    "bugprone-easily-swappable-parameters",
    "bugprone-empty-catch",
    "DL3008",
})

_CWE_TO_FAMILIES: Mapping[str, frozenset[str]] = {
    "CWE-119": frozenset({"memory_bounds"}),
    "CWE-120": frozenset({"memory_bounds"}),
    "CWE-121": frozenset({"memory_bounds"}),
    "CWE-122": frozenset({"memory_bounds"}),
    "CWE-124": frozenset({"memory_bounds"}),
    "CWE-125": frozenset({"memory_bounds", "oob_read"}),
    "CWE-126": frozenset({"memory_bounds", "oob_read"}),
    "CWE-127": frozenset({"memory_bounds", "oob_read"}),
    "CWE-131": frozenset({"memory_bounds", "integer_alloc"}),
    "CWE-787": frozenset({"memory_bounds"}),
    "CWE-788": frozenset({"memory_bounds"}),
    "CWE-805": frozenset({"memory_bounds"}),
    "CWE-190": frozenset({"integer_alloc", "memory_bounds"}),
    "CWE-191": frozenset({"integer_alloc", "memory_bounds"}),
    "CWE-195": frozenset({"integer_alloc", "memory_bounds"}),
    "CWE-680": frozenset({"integer_alloc", "memory_bounds"}),
    "CWE-681": frozenset({"integer_alloc"}),
    "CWE-789": frozenset({"integer_alloc", "resource_exhaustion"}),
    "CWE-415": frozenset({"object_lifetime"}),
    "CWE-416": frozenset({"object_lifetime"}),
    "CWE-672": frozenset({"object_lifetime"}),
    "CWE-825": frozenset({"object_lifetime"}),
    "CWE-476": frozenset({"null_deref"}),
    "CWE-77": frozenset({"command_injection"}),
    "CWE-78": frozenset({"command_injection"}),
    "CWE-88": frozenset({"command_injection"}),
    "CWE-134": frozenset({"format_string"}),
    "CWE-74": frozenset({"injection"}),
    "CWE-79": frozenset({"injection", "xss"}),
    "CWE-89": frozenset({"injection", "sql_injection"}),
    "CWE-90": frozenset({"injection"}),
    "CWE-94": frozenset({"injection"}),
    "CWE-917": frozenset({"injection"}),
    "CWE-22": frozenset({"path_traversal"}),
    "CWE-23": frozenset({"path_traversal"}),
    "CWE-36": frozenset({"path_traversal"}),
    "CWE-59": frozenset({"path_traversal"}),
    "CWE-61": frozenset({"path_traversal"}),
    "CWE-73": frozenset({"path_traversal"}),
    "CWE-287": frozenset({"authn"}),
    "CWE-288": frozenset({"authn"}),
    "CWE-290": frozenset({"authn"}),
    "CWE-294": frozenset({"authn"}),
    "CWE-306": frozenset({"authn"}),
    "CWE-307": frozenset({"authn"}),
    "CWE-345": frozenset({"authn", "crypto_tls"}),
    "CWE-347": frozenset({"authn", "crypto_tls"}),
    "CWE-522": frozenset({"authn"}),
    "CWE-798": frozenset({"authn", "secrets"}),
    "CWE-250": frozenset({"authz_privilege", "config_hardening"}),
    "CWE-269": frozenset({"authz_privilege"}),
    "CWE-276": frozenset({"authz_privilege", "config_hardening"}),
    "CWE-284": frozenset({"authz_privilege", "config_hardening"}),
    "CWE-285": frozenset({"authz_privilege"}),
    "CWE-639": frozenset({"authz_privilege"}),
    "CWE-732": frozenset({"authz_privilege", "config_hardening"}),
    "CWE-862": frozenset({"authz_privilege"}),
    "CWE-863": frozenset({"authz_privilege"}),
    "CWE-295": frozenset({"crypto_tls"}),
    "CWE-311": frozenset({"crypto_tls", "config_hardening"}),
    "CWE-312": frozenset({"crypto_tls", "info_disclosure"}),
    "CWE-319": frozenset({"crypto_tls", "config_hardening"}),
    "CWE-326": frozenset({"crypto_tls"}),
    "CWE-327": frozenset({"crypto_tls"}),
    "CWE-328": frozenset({"crypto_tls"}),
    "CWE-330": frozenset({"crypto_tls"}),
    "CWE-338": frozenset({"crypto_tls"}),
    "CWE-200": frozenset({"info_disclosure", "config_hardening"}),
    "CWE-203": frozenset({"info_disclosure", "authn"}),
    "CWE-209": frozenset({"info_disclosure"}),
    "CWE-532": frozenset({"info_disclosure"}),
    "CWE-362": frozenset({"race_condition"}),
    "CWE-367": frozenset({"race_condition", "path_traversal"}),
    "CWE-601": frozenset({"ssrf_redirect"}),
    "CWE-918": frozenset({"ssrf_redirect"}),
    "CWE-400": frozenset({"resource_exhaustion"}),
    "CWE-674": frozenset({"resource_exhaustion"}),
    "CWE-770": frozenset({"resource_exhaustion"}),
    "CWE-502": frozenset({"deserialization"}),
    "CWE-829": frozenset({"supply_chain"}),
    "CWE-843": frozenset({"type_confusion"}),
    "CWE-1104": frozenset({"supply_chain"}),
    "CWE-1395": frozenset({"supply_chain"}),
}

_PREDICATE_TO_FAMILIES: Mapping[str, frozenset[str]] = {
    "authn_bypass": frozenset({"authn"}),
    "authz_bypass": frozenset({"authz_privilege"}),
    "privilege_escalation": frozenset({"authz_privilege"}),
    "command_injection": frozenset({"command_injection"}),
    "sql_injection": frozenset({"injection", "sql_injection"}),
    "xss": frozenset({"injection", "xss"}),
    "injection": frozenset({"injection", "format_string", "command_injection"}),
    "deserialization": frozenset({"deserialization"}),
    "path_traversal": frozenset({"path_traversal"}),
    "memory_corruption": frozenset({"memory_bounds"}),
    "out_of_bounds_read": frozenset({"memory_bounds", "oob_read"}),
    "integer_error": frozenset({"integer_alloc", "memory_bounds"}),
    "use_after_free": frozenset({"object_lifetime"}),
    "race_condition": frozenset({"race_condition"}),
    "crypto_weakness": frozenset({"crypto_tls"}),
    "info_disclosure": frozenset({"info_disclosure"}),
    "insecure_configuration": frozenset({"config_hardening", "authz_privilege", "crypto_tls"}),
    "resource_exhaustion": frozenset({"resource_exhaustion", "integer_alloc"}),
    "ssrf": frozenset({"ssrf_redirect"}),
    "supply_chain_compromise": frozenset({"supply_chain"}),
}

_INLINE_PATH_LINE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?P<path>(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+|Dockerfile|openapi\.ya?ml):(?P<line>\d{1,6})\b"
)
_CELL_OWNER_RE = re.compile(r":(cell-[0-9a-f]{16,64}):")


def _norm_rel_path(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = str(raw).strip().replace("\\", "/").removeprefix("/target/source/").lstrip("./")
    if cleaned.startswith("source/") and cleaned.count("/") >= 2:
        cleaned = cleaned.removeprefix("source/")
    return cleaned or None


_AST_NODE_NAMES: frozenset[str] = frozenset({
    "function_definition", "call", "call_expression", "if_statement", "for_statement",
    "while_statement", "return_statement", "expression_statement", "assignment",
    "assignment_expression", "member", "field_expression", "subscript_expression",
    "declaration", "compound_statement", "binary_expression",
})


def _leaf_symbol(sym: str | None) -> str | None:
    if not sym:
        return None
    s = str(sym).strip()
    if not s or s.startswith("<anonymous") or "[" in s or " -> " in s or s.startswith("ControlFlowNode "):
        return None
    s = s.split("(", 1)[0].strip()
    if "::" in s:
        s = s.rsplit("::", 1)[-1].strip()
    if "." in s and not s.endswith((".h", ".hpp", ".c", ".cpp", ".py", ".js")):
        s = s.rsplit(".", 1)[-1].strip()
    if not s or s.lower() in {"anonymous", "namespace"} or s.lower() in _AST_NODE_NAMES or "@" in s:
        return None
    return s.lower()


def _weakness_families(cwe_id: str | None, security_predicate: str | None = None) -> set[str]:
    fams: set[str] = set()
    norm_c = normalize_cwe(str(cwe_id or "")) if cwe_id else None
    if norm_c:
        if norm_c in _CWE_TO_FAMILIES:
            fams.update(_CWE_TO_FAMILIES[norm_c])
        else:
            fams.add(norm_c)
    if norm_c != "CWE-843":
        pred = str(security_predicate or "").strip().lower()
        if pred and pred in _PREDICATE_TO_FAMILIES:
            fams.update(_PREDICATE_TO_FAMILIES[pred])
    if norm_c and norm_c != "CWE-134":
        fams.discard("format_string")
    return fams


def _is_iac_or_config_path(path: str) -> bool:
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    return (
        base == "dockerfile"
        or base.startswith("dockerfile.")
        or low.endswith((".tf", ".tfvars", ".yaml", ".yml", ".json", ".toml"))
        or low.startswith(("deploy/", "infra/", "k8s/", "helm/", ".github/"))
    )


@dataclass(slots=True)
class SastAlertAnchor:
    path: str
    line: int | None
    leaf_symbol: str | None
    cwe_id: str | None
    families: frozenset[str]
    tools: tuple[str, ...]
    rule_ids: tuple[str, ...]
    is_sca: bool = False


def _build_sast_corroboration_index(
    run_root: Path,
    *,
    sast_doc: Mapping[str, Any] | None,
    isr_att: JobAttemptRef | None,
    repository_root: Path | None,
    include_inflight: bool,
) -> dict[str, list[SastAlertAnchor]]:
    by_path: dict[str, list[SastAlertAnchor]] = defaultdict(list)
    rule_cwe_map = load_rule_cwe_map(repository_root)

    if isinstance(sast_doc, Mapping) and isinstance(sast_doc.get("findings"), list):
        for f in sast_doc["findings"]:
            if not isinstance(f, Mapping):
                continue
            kind = str(f.get("kind") or "sast")
            is_sca = kind == "sca"
            cwe_id = normalize_cwe(str(f.get("cwe_id") or "")) if f.get("cwe_id") else None
            fams = set(_weakness_families(cwe_id))
            if is_sca:
                fams.add("supply_chain")
            elif kind == "iac":
                fams.add("config_hardening")
            tools = tuple(str(t) for t in (f.get("tools") or ()) if t)
            rules = tuple(str(r) for r in (f.get("rule_ids") or ()) if r and str(r) not in _EXTRA_NON_VULN_SAST_RULES)
            sym = None if is_sca else _leaf_symbol(str(f.get("symbol") or ""))

            paths_lines: list[tuple[str, int | None]] = []
            p_main = _norm_rel_path(f.get("path"))
            ln_main = int(f["line"]) if isinstance(f.get("line"), int) and f["line"] > 0 else None
            if p_main:
                paths_lines.append((p_main, ln_main))
            for cs in f.get("call_sites") or ():
                cp, cln = parse_locator_path_line(str(cs))
                cp_norm = _norm_rel_path(cp)
                if cp_norm:
                    paths_lines.append((cp_norm, cln))

            for p_val, ln_val in paths_lines:
                by_path[p_val].append(
                    SastAlertAnchor(
                        path=p_val,
                        line=ln_val,
                        leaf_symbol=sym,
                        cwe_id=cwe_id,
                        families=frozenset(fams),
                        tools=tools,
                        rule_ids=rules,
                        is_sca=is_sca,
                    )
                )

    ec_att = find_job_attempt(run_root, "job_evidence_collection", include_inflight=include_inflight)
    if ec_att is not None:
        corr_doc = safe_read_json(ec_att.out_dir / "corroborated_sast_evidence" / "corroborated-sast-evidence.json")
        if isinstance(corr_doc, Mapping) and isinstance(corr_doc.get("clusters"), list):
            for cl in corr_doc["clusters"]:
                if not isinstance(cl, Mapping):
                    continue
                loc = cl.get("location") or cl.get("primary_location") or {}
                if not isinstance(loc, Mapping):
                    continue
                p_val = _norm_rel_path(loc.get("path"))
                if not p_val or is_excluded_sast_path(p_val):
                    continue
                ln_val = int(loc["start_line"]) if isinstance(loc.get("start_line"), int) and loc["start_line"] > 0 else None
                scanners = [str(s) for s in (cl.get("corroborating_scanners") or ()) if s]
                s_rules_map = cl.get("scanner_rule_ids")
                raw_rules: list[str] = []
                if isinstance(s_rules_map, Mapping):
                    for rlist in s_rules_map.values():
                        if isinstance(rlist, list):
                            raw_rules.extend(str(x) for x in rlist if x)
                        elif isinstance(rlist, str):
                            raw_rules.append(rlist)
                kept_tools: list[str] = []
                kept_rules: list[str] = []
                for sc in scanners:
                    if is_noise_scanner_rule(sc, raw_rules[0] if len(raw_rules) == 1 else ""):
                        continue
                    t_lbl = canonical_tool_name(sc)
                    if t_lbl not in kept_tools:
                        kept_tools.append(t_lbl)
                for rid in raw_rules:
                    if rid in _EXTRA_NON_VULN_SAST_RULES:
                        continue
                    if any(is_noise_scanner_rule(sc, rid) for sc in (scanners or [""])):
                        continue
                    if rid not in kept_rules:
                        kept_rules.append(rid)
                if not kept_tools or (raw_rules and not kept_rules):
                    continue
                cwe_fam = normalize_cwe(str(cl.get("cwe_family") or "")) if cl.get("cwe_family") else None
                if cwe_fam is None:
                    for sc in scanners:
                        sc_k = sc.lower().removeprefix("tool-")
                        for rid in kept_rules:
                            if (sc_k, rid) in rule_cwe_map:
                                cwe_fam = rule_cwe_map[(sc_k, rid)][0]
                                break
                            if rid in FALLBACK_RULE_CWES:
                                cwe_fam = FALLBACK_RULE_CWES[rid]
                                break
                        if cwe_fam:
                            break
                if cwe_fam is None and not _is_iac_or_config_path(p_val):
                    continue
                fams = set(_weakness_families(cwe_fam))
                if _is_iac_or_config_path(p_val):
                    fams.add("config_hardening")
                if not fams:
                    continue
                by_path[p_val].append(
                    SastAlertAnchor(
                        path=p_val,
                        line=ln_val,
                        leaf_symbol=None,
                        cwe_id=cwe_fam,
                        families=frozenset(fams),
                        tools=tuple(kept_tools),
                        rule_ids=tuple(kept_rules),
                    )
                )

    if isr_att is not None:
        for saa_rel in (
            "scores_and_findings/sast-alert-accounting.json",
            "review_packages/sast-alert-accounting.json",
            "review_packages/sast-alert-accounting-initial.json",
        ):
            saa_doc = safe_read_json(isr_att.out_dir / saa_rel)
            if not isinstance(saa_doc, Mapping) or not isinstance(saa_doc.get("alerts"), list):
                continue
            for a in saa_doc["alerts"]:
                if not isinstance(a, Mapping) or not a.get("admitted", True):
                    continue
                sc = str(a.get("scanner") or "").strip()
                rid = str(a.get("rule_id") or "").strip()
                p_val = _norm_rel_path(a.get("path"))
                if not p_val or is_excluded_sast_path(p_val):
                    continue
                if rid in _EXTRA_NON_VULN_SAST_RULES or is_noise_scanner_rule(sc, rid):
                    continue
                eff = str(a.get("effective_severity") or a.get("reported_severity") or "").lower()
                if eff in {"info", "low"}:
                    continue
                sc_k = sc.lower().removeprefix("tool-")
                cwe_id = None
                for k_try in ((sc_k, rid), ("clang-static-analyzer", rid), ("cppcheck", rid), ("infer", rid)):
                    if k_try in rule_cwe_map:
                        cwe_id = rule_cwe_map[k_try][0]
                        break
                if cwe_id is None and rid in FALLBACK_RULE_CWES:
                    cwe_id = FALLBACK_RULE_CWES[rid]
                if cwe_id is None and rid.upper().startswith("CVE-"):
                    cwe_id = "CWE-1395"
                if cwe_id is None and not _is_iac_or_config_path(p_val):
                    continue
                fams = set(_weakness_families(cwe_id))
                if _is_iac_or_config_path(p_val):
                    fams.add("config_hardening")
                if not fams:
                    continue
                ln_val = int(a["start_line"]) if isinstance(a.get("start_line"), int) and a["start_line"] > 0 else None
                by_path[p_val].append(
                    SastAlertAnchor(
                        path=p_val,
                        line=ln_val,
                        leaf_symbol=None,
                        cwe_id=cwe_id,
                        families=frozenset(fams),
                        tools=(canonical_tool_name(sc),),
                        rule_ids=(rid,) if rid else (),
                        is_sca=rid.upper().startswith("CVE-"),
                    )
                )
            break

    return by_path


def _match_sast_overlap(
    *,
    locations: Sequence[str],
    symbols: Sequence[str],
    cwe_id: str | None,
    security_predicate: str | None,
    sast_index: Mapping[str, Sequence[SastAlertAnchor]],
) -> tuple[str, list[str], list[str], list[str]]:
    vuln_fams = _weakness_families(cwe_id, security_predicate)
    leaf_syms = {ls for s in symbols if (ls := _leaf_symbol(s)) is not None}

    parsed_locs: list[tuple[str, int | None]] = []
    for loc in locations:
        p, ln = parse_locator_path_line(loc)
        p_norm = _norm_rel_path(p or loc)
        if p_norm and ":" not in p_norm:
            parsed_locs.append((p_norm, ln))

    matched_tools: list[str] = []
    matched_rules: list[str] = []
    matched_locs: list[str] = []

    for p_val, ln_val in parsed_locs:
        anchors = sast_index.get(p_val)
        if not anchors:
            continue
        is_iac = _is_iac_or_config_path(p_val)
        for anc in anchors:
            if anc.is_sca and "supply_chain" not in vuln_fams:
                continue
            if vuln_fams and anc.families and not (vuln_fams & anc.families):
                continue
            loc_ok = False
            if anc.leaf_symbol and anc.leaf_symbol in leaf_syms and (
                ln_val is None or anc.line is None or abs(ln_val - anc.line) <= 40
            ):
                loc_ok = True
            elif ln_val is not None and anc.line is not None:
                window = 30 if is_iac else 15
                if abs(ln_val - anc.line) <= window:
                    loc_ok = True
            elif is_iac and (ln_val in (None, 1) or anc.line in (None, 1)):
                loc_ok = True
            elif ln_val is None and not leaf_syms and anc.cwe_id and cwe_id and anc.cwe_id == normalize_cwe(cwe_id):
                loc_ok = True

            if loc_ok:
                for t in anc.tools:
                    if t not in matched_tools:
                        matched_tools.append(t)
                for r in anc.rule_ids:
                    if r not in matched_rules:
                        matched_rules.append(r)
                loc_tag = f"{anc.path}:{anc.line}" if anc.line else anc.path
                if loc_tag not in matched_locs:
                    matched_locs.append(loc_tag)

    if matched_tools:
        return LIFT_SAST_CORROBORATED, matched_tools, matched_rules[:6], matched_locs[:4]
    return LIFT_BLIND_ONLY, [], [], []


def _extract_inline_locations(text: str | None) -> list[str]:
    if not text:
        return []
    out: list[str] = []
    for m in _INLINE_PATH_LINE_RE.finditer(text):
        p = _norm_rel_path(m.group("path"))
        ln = int(m.group("line"))
        if p and ln > 0:
            tag = f"{p}:{ln}"
            if tag not in out:
                out.append(tag)
    return out


def _collect_lane_llm_calls(
    run_root: Path,
    *,
    isr_att: JobAttemptRef | None,
    include_inflight: bool,
) -> dict[str, Any]:
    counts: dict[str, Any] = {
        "lead_review": 0,
        "lead_triage": 0,
        "lead_first_check": 0,
        "club": 0,
        "club_verifier": 0,
        "hunt_review": 0,
        "hunt_plan": 0,
        "club_input_tokens": None,
        "club_output_tokens": None,
        "club_by_role": None,
        "lead_input_tokens": 0,
        "lead_output_tokens": 0,
        "hunt_input_tokens": 0,
        "hunt_output_tokens": 0,
        "club_verifier_input_tokens": 0,
        "club_verifier_output_tokens": 0,
    }

    club_att = find_job_attempt(run_root, "job_independent_review_club", include_inflight=include_inflight)
    if club_att is not None:
        metrics_doc = safe_read_json(club_att.out_dir / "club_accounting_and_metrics" / "metrics.json")
        totals_blk = metrics_doc.get("totals") if isinstance(metrics_doc, Mapping) else None
        if isinstance(totals_blk, Mapping) and totals_blk.get("model_turns") is not None:
            counts["club"] = int(totals_blk.get("model_turns") or 0)
            if isinstance(totals_blk.get("input_tokens"), int):
                counts["club_input_tokens"] = int(totals_blk["input_tokens"])
            if isinstance(totals_blk.get("output_tokens"), int):
                counts["club_output_tokens"] = int(totals_blk["output_tokens"])
            by_role_raw = metrics_doc.get("by_role") if isinstance(metrics_doc, Mapping) else None
            if isinstance(by_role_raw, Mapping):
                counts["club_by_role"] = {
                    str(rk): {
                        "calls_total": int(rv.get("calls_total") or 0),
                        "input_tokens": int(rv.get("input_tokens") or 0),
                        "output_tokens": int(rv.get("output_tokens") or 0),
                    }
                    for rk, rv in sorted(by_role_raw.items())
                    if isinstance(rv, Mapping)
                }
        else:
            cells_root = club_att.attempt_dir / "cells"
            if cells_root.is_dir():
                for af in sorted(cells_root.rglob("attempt-*.json")):
                    cdoc = safe_read_json(af)
                    if isinstance(cdoc, Mapping):
                        turns = cdoc.get("turns")
                        if isinstance(turns, list) and turns:
                            counts["club"] += len(turns)
                        elif isinstance(cdoc.get("counts"), Mapping) and isinstance(cdoc["counts"].get("turns"), int):
                            counts["club"] += int(cdoc["counts"]["turns"])

    if isr_att is None:
        return counts

    icv_cell_ids: set[str] = set()
    icv_cells_dir = isr_att.out_dir / "independent_club_verification" / "cells"
    if icv_cells_dir.is_dir():
        for af in sorted(icv_cells_dir.glob("cell-*/attempt-*.json")):
            icv_cell_ids.add(af.parent.name)
            cdoc = safe_read_json(af)
            if isinstance(cdoc, Mapping):
                if cdoc.get("cell_id"):
                    icv_cell_ids.add(str(cdoc["cell_id"]))
                turns = cdoc.get("turns")
                if isinstance(turns, list) and turns:
                    counts["club_verifier"] += len(turns)
                elif isinstance(cdoc.get("counts"), Mapping) and isinstance(cdoc["counts"].get("turns"), int):
                    counts["club_verifier"] += int(cdoc["counts"]["turns"])

    lt_doc = safe_read_json(isr_att.out_dir / "lead_triage" / "lead-triage.json")
    if isinstance(lt_doc, Mapping) and isinstance(lt_doc.get("counts"), Mapping):
        counts["lead_triage"] = int(lt_doc["counts"].get("model_calls") or 0)
        first_check = lt_doc.get("first_check")
        if isinstance(first_check, Mapping) and isinstance(first_check.get("counts"), Mapping):
            counts["lead_first_check"] = int(first_check["counts"].get("model_calls") or 0)
    hp_plan = safe_read_json(isr_att.out_dir / "review_packages" / "hunt-plan.json")
    if isinstance(hp_plan, Mapping) and isinstance(hp_plan.get("attempts"), list):
        counts["hunt_plan"] = len(hp_plan["attempts"])

    lead_cell_ids: set[str] = set()
    hunt_cell_ids: set[str] = set()

    ll_doc = safe_read_json(isr_att.out_dir / "review_cells" / "lead-lane.json")
    hl_doc = safe_read_json(isr_att.out_dir / "review_cells" / "hunt-lane.json")
    if isinstance(ll_doc, Mapping):
        lead_cell_ids.update(str(k) for k in (ll_doc.get("expected_cells") or ()))
        for c in ll_doc.get("capabilities") or ():
            if isinstance(c, Mapping) and c.get("cell_id"):
                lead_cell_ids.add(str(c["cell_id"]))
    if isinstance(hl_doc, Mapping):
        hunt_cell_ids.update(str(k) for k in (hl_doc.get("expected_cells") or ()))
        for c in hl_doc.get("capabilities") or ():
            if isinstance(c, Mapping) and c.get("cell_id"):
                hunt_cell_ids.add(str(c["cell_id"]))

    lead_pkgs: set[str] = set()
    hunt_pkgs: set[str] = set()
    basis_to_lane: dict[str, str] = {}
    for lane_key, fname, target_set in (
        ("lead", "lead-packages.json", lead_pkgs),
        ("hunt", "hunt-packages.json", hunt_pkgs),
    ):
        pdoc = safe_read_json(isr_att.out_dir / "review_packages" / fname)
        if isinstance(pdoc, Mapping):
            for p in pdoc.get("packages") or ():
                if not isinstance(p, Mapping) or not p.get("package_id"):
                    continue
                pid = str(p["package_id"])
                target_set.add(pid)
                for bk in ("basis", "sha256"):
                    if p.get(bk):
                        basis_to_lane[str(p[bk])] = lane_key
                if p.get("path"):
                    ap = safe_read_json(run_root / str(p["path"]))
                    if isinstance(ap, Mapping) and ap.get("input_fingerprint"):
                        basis_to_lane[str(ap["input_fingerprint"])] = lane_key

    claim_to_lane: dict[str, str] = {}
    for lane_key, dir_name in (("lead", "lead_review"), ("hunt", "hunt_review")):
        tdir = isr_att.attempt_dir / "teams" / dir_name
        if not tdir.is_dir():
            continue
        ledger_p = tdir / "ledger.jsonl"
        if ledger_p.is_file():
            try:
                for line in ledger_lines(ledger_p):
                    if not line.strip():
                        continue
                    ev = json.loads(line)
                    if isinstance(ev, Mapping) and ev.get("kind") == "cell_terminal":
                        subj = str(ev.get("subject_id") or "")
                        if subj.startswith("cell-"):
                            (lead_cell_ids if lane_key == "lead" else hunt_cell_ids).add(subj)
                    elif isinstance(ev, Mapping) and ev.get("kind") == "claim_proposed":
                        subj = str(ev.get("subject_id") or "")
                        if subj.startswith("claim-"):
                            claim_to_lane[subj] = lane_key
            except Exception:
                pass
        for sf in sorted(tdir.rglob("*.json")):
            if sf.name in {"status.json", "result.json"}:
                continue
            sdoc = safe_read_json(sf)
            pay = sdoc.get("payload") if isinstance(sdoc, Mapping) else None
            if isinstance(pay, Mapping) and isinstance(pay.get("claim_id"), str):
                claim_to_lane[pay["claim_id"]] = lane_key

    cells_dir = isr_att.attempt_dir / "cells"
    cell_turns_from_receipts: dict[str, int] = defaultdict(int)
    if cells_dir.is_dir():
        for af in sorted(cells_dir.glob("cell-*/attempt-*.json")):
            cdoc = safe_read_json(af)
            if not isinstance(cdoc, Mapping):
                continue
            cid = str(cdoc.get("cell_id") or af.parent.name)
            turns_list = cdoc.get("turns")
            t_cnt = (
                len(turns_list)
                if isinstance(turns_list, list) and turns_list
                else int((cdoc.get("counts") or {}).get("turns") or (1 if cdoc.get("status") == "succeeded" else 0))
                if isinstance(cdoc.get("counts"), Mapping)
                else (1 if cdoc.get("status") == "succeeded" else 0)
            )
            cell_turns_from_receipts[cid] += t_cnt

            if cid not in lead_cell_ids and cid not in hunt_cell_ids and cid not in icv_cell_ids:
                res = cdoc.get("result") if isinstance(cdoc.get("result"), Mapping) else {}
                pkg_f = res.get("package")
                pid_cand = (
                    pkg_f.get("package_id")
                    if isinstance(pkg_f, Mapping)
                    else (pkg_f if isinstance(pkg_f, str) else None)
                )
                b_cand = pkg_f.get("basis_sha256") if isinstance(pkg_f, Mapping) else None
                c_cand = str(res.get("claim_id") or "")
                if pid_cand in hunt_pkgs or basis_to_lane.get(str(b_cand or "")) == "hunt" or claim_to_lane.get(c_cand) == "hunt":
                    hunt_cell_ids.add(cid)
                elif pid_cand in lead_pkgs or basis_to_lane.get(str(b_cand or "")) == "lead" or claim_to_lane.get(c_cand) == "lead":
                    lead_cell_ids.add(cid)
                elif isinstance(ll_doc, Mapping) and not isinstance(hl_doc, Mapping):
                    hunt_cell_ids.add(cid)
                elif isinstance(hl_doc, Mapping) and not isinstance(ll_doc, Mapping):
                    lead_cell_ids.add(cid)

    budget_doc = (
        safe_read_json(isr_att.attempt_dir / "budget" / "budget.json")
        if (isr_att.is_sealed or include_inflight)
        else None
    )
    calls = _settled_cell_calls(budget_doc, isr_att.attempt_dir / "budget")
    if calls is not None:
        for cell_id, in_tok, out_tok in calls:
            if cell_id in lead_cell_ids:
                counts["lead_review"] += 1
                counts["lead_input_tokens"] += in_tok
                counts["lead_output_tokens"] += out_tok
            elif cell_id in hunt_cell_ids:
                counts["hunt_review"] += 1
                counts["hunt_input_tokens"] += in_tok
                counts["hunt_output_tokens"] += out_tok
            elif cell_id in icv_cell_ids:
                counts["club_verifier_input_tokens"] += in_tok
                counts["club_verifier_output_tokens"] += out_tok
    else:
        for cid, t_cnt in cell_turns_from_receipts.items():
            if cid in lead_cell_ids:
                counts["lead_review"] += t_cnt
            elif cid in hunt_cell_ids:
                counts["hunt_review"] += t_cnt

    return counts


def _settled_cell_calls(ledger: Any, root: Path) -> list[tuple[str, int, int]] | None:
    """Cell, input and output tokens of every settled call, or ``None`` without a complete ledger."""
    if not isinstance(ledger, Mapping):
        return None
    calls: list[tuple[str, int, int]] = []
    settled = False
    try:
        for entry in settled_calls(ledger, root):
            settled = True
            if not isinstance(entry, Mapping) or not entry.get("dispatched", True):
                continue
            found = _CELL_OWNER_RE.search(str((entry.get("reservation") or {}).get("owner_id") or ""))
            if found:
                usage = entry.get("usage") if isinstance(entry.get("usage"), Mapping) else {}
                calls.append((found.group(1), int(usage.get("input_tokens") or 0), int(usage.get("output_tokens") or 0)))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return calls if settled else None


def _build_enclosing_symbol_lookup(
    run_root: Path,
    *,
    isr_att: JobAttemptRef,
    needed_entity_ids: set[str],
    include_inflight: bool,
):
    if not needed_entity_ids:
        return lambda _eid: None

    acc_scope = safe_read_json(isr_att.out_dir / "accepted_scope" / "accepted-scope.json") or {}
    admitted_shas = {
        str(s["sha256"])
        for s in (acc_scope.get("shards") or ())
        if isinstance(s, Mapping) and s.get("sha256")
    }
    idx_att = find_job_attempt(run_root, "job_review_data_indexing", include_inflight=include_inflight)
    if idx_att is None:
        return lambda _eid: None
    manifest_path = idx_att.out_dir / "index_manifest" / "index-manifest.json"
    if not manifest_path.is_file():
        manifest_path = idx_att.out_dir / "index-manifest.json"
    manifest = safe_read_json(manifest_path)
    if not isinstance(manifest, Mapping) or not isinstance(manifest.get("indexes"), list):
        return lambda _eid: None

    symbols_by_path: dict[str, list[tuple[int, int | None, str]]] = defaultdict(list)
    all_symbol_ids: set[str] = set()
    admitted_dbs: list[Path] = []

    for idx_entry in manifest["indexes"]:
        if not isinstance(idx_entry, Mapping):
            continue
        if admitted_shas and str(idx_entry.get("sha256") or "") not in admitted_shas:
            continue
        rel_p = idx_entry.get("relative_path")
        if not isinstance(rel_p, str) or not rel_p:
            continue
        db_p = run_root / rel_p
        if not db_p.is_file():
            continue
        admitted_dbs.append(db_p)
        try:
            conn = open_sqlite_readonly(db_p)
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "entities" not in tables:
                    continue
                if "locations" in tables:
                    q = (
                        "SELECT e.identity, l.path, l.start_line, l.end_line "
                        "FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                        "WHERE e.kind='symbol'"
                    )
                else:
                    q = "SELECT identity, NULL, NULL, NULL FROM entities WHERE kind='symbol'"
                for eid, lp, ls, le in conn.execute(q):
                    eid_s = str(eid)
                    all_symbol_ids.add(eid_s)
                    if isinstance(lp, str) and isinstance(ls, int):
                        symbols_by_path[lp].append((ls, le if isinstance(le, int) else None, eid_s))
            finally:
                conn.close()
        except Exception:
            continue

    for p_key in list(symbols_by_path):
        seen_s: dict[str, tuple[int, int | None, str]] = {}
        for s_ln, e_ln, eid_s in symbols_by_path[p_key]:
            if eid_s not in seen_s or (seen_s[eid_s][1] is None and e_ln is not None):
                seen_s[eid_s] = (s_ln, e_ln, eid_s)
        symbols_by_path[p_key] = sorted(seen_s.values(), key=lambda x: (x[0], x[2]))

    def _symbol_at(path: str | None, line: int | None) -> str | None:
        if not path or not isinstance(line, int):
            return None
        spans = symbols_by_path.get(path, ())
        enclosing: tuple[int, str] | None = None
        preceding: tuple[int, str] | None = None
        extents = False
        for start, end, ident in spans:
            if end is not None and end > start:
                extents = True
                if start <= line <= end:
                    cand = (end - start, ident)
                    if enclosing is None or cand < enclosing:
                        enclosing = cand
            if start <= line:
                cand = (-start, ident)
                if preceding is None or cand < preceding:
                    preceding = cand
        if enclosing is not None:
            return enclosing[1]
        return preceding[1] if preceding and not extents else None

    resolved_map: dict[str, str | None] = {}
    eid_list = sorted(needed_entity_ids)
    placeholders = ",".join("?" for _ in eid_list)
    for db_p in admitted_dbs:
        try:
            conn = open_sqlite_readonly(db_p)
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "entities" not in tables:
                    continue
                if "locations" in tables:
                    q = (
                        f"SELECT e.identity, e.payload_json, l.path, l.start_line "
                        f"FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                        f"WHERE e.identity IN ({placeholders})"
                    )
                else:
                    q = f"SELECT identity, payload_json, NULL, NULL FROM entities WHERE identity IN ({placeholders})"
                for eid, pjson, lp, ls in conn.execute(q, eid_list):
                    eid_s = str(eid)
                    if resolved_map.get(eid_s) is not None:
                        continue
                    pay = json.loads(pjson) if isinstance(pjson, str) and pjson else {}
                    res_b = pay.get("result") if isinstance(pay, Mapping) and isinstance(pay.get("result"), Mapping) else {}
                    named = None
                    for fn_key in ("enclosing_function", "caller"):
                        fn_b = res_b.get(fn_key) if isinstance(res_b.get(fn_key), Mapping) else {}
                        cand = fn_b.get("symbol")
                        if isinstance(cand, str) and cand.startswith("asr:symbol:") and cand in all_symbol_ids:
                            named = cand
                            break
                    if named is None:
                        loc = pay.get("location") if isinstance(pay, Mapping) and isinstance(pay.get("location"), Mapping) else {}
                        p_val = lp if isinstance(lp, str) else (loc.get("path") if isinstance(loc.get("path"), str) else None)
                        s_val = ls if isinstance(ls, int) else (loc.get("start_line") if isinstance(loc.get("start_line"), int) else None)
                        named = _symbol_at(p_val, s_val)
                    if named is not None or eid_s not in resolved_map:
                        resolved_map[eid_s] = named
            finally:
                conn.close()
        except Exception:
            continue

    return lambda eid: resolved_map.get(str(eid))


def _format_label_counts(counts: Counter[str]) -> str:
    if not counts:
        return "None."
    return "; ".join(f"{lbl} ({counts[lbl]})" for lbl in sorted(counts)) + "."


def _collect_isr_blind_hunt(
    run_root: Path,
    *,
    isr_att: JobAttemptRef | None,
    downstream: DownstreamDecisionSnapshot,
    poc_joiner: PocOutcomeJoiner | None = None,
    include_inflight: bool,
    source_digests: dict[str, str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    stats: dict[str, Any] = {
        "available": False,
        "hunt_packages_total": 0,
        "hunt_packages_reviewed": 0,
        "hunt_packages_with_claims": 0,
        "hunt_packages_clean_no_proposal": 0,
        "hunt_packages_unreviewed": 0,
        "claims_total": 0,
        "settled_claims_unique": 0,
        "settled_tickets_total": 0,
        "judging_inflight_claims": 0,
        "degraded": False,
        "degraded_reason": None,
    }
    if isr_att is None:
        return [], stats

    def _rec_digest(path: Path | None) -> None:
        if path is not None and path.is_file():
            try:
                rel = path.resolve().relative_to(run_root.resolve()).as_posix()
            except ValueError:
                rel = path.name
            d = sha256_file_safe(path)
            if d:
                source_digests[rel] = d

    hp_path = isr_att.out_dir / "review_packages" / "hunt-packages.json"
    hp_doc = safe_read_json(hp_path)
    hunt_lane_path = isr_att.out_dir / "review_cells" / "hunt-lane.json"
    hunt_lane_doc = safe_read_json(hunt_lane_path)
    hunt_ledger_path = isr_att.attempt_dir / "teams" / "hunt_review" / "ledger.jsonl"
    hunt_res_path = isr_att.attempt_dir / "teams" / "hunt_review" / "result.json"
    hunt_res_doc = safe_read_json(hunt_res_path)
    spool_root = isr_att.attempt_dir / "teams" / "hunt_review" / "hunt-handoff-spool"

    if not isinstance(hp_doc, Mapping) and not isinstance(hunt_lane_doc, Mapping) and not hunt_ledger_path.is_file() and not spool_root.is_dir():
        return [], stats

    stats["available"] = True
    _rec_digest(hp_path)
    _rec_digest(hunt_lane_path)

    if isinstance(hunt_res_doc, Mapping) and (
        hunt_res_doc.get("degraded_after_retry_fault") or hunt_res_doc.get("terminal_status") == "COMPLETED_WITH_GAPS"
    ):
        stats["degraded"] = True
        gaps_list = hunt_res_doc.get("gaps") or ()
        if gaps_list and isinstance(gaps_list[0], Mapping) and gaps_list[0].get("reason"):
            stats["degraded_reason"] = str(gaps_list[0]["reason"])
    elif (isr_att.out_dir / "claim_ledger" / "degraded-claim-ledger.json").is_file():
        stats["degraded"] = True

    accepted_cwes = frozenset(str(c) for c in ((hp_doc or {}).get("accepted_cwe_ids") or ()))
    hunt_pkgs: dict[str, dict[str, Any]] = {}
    pkg_order: list[str] = []
    basis_to_pkg: dict[str, str] = {}

    for idx, p in enumerate((hp_doc or {}).get("packages") or (), start=1):
        if not isinstance(p, Mapping) or not p.get("package_id"):
            continue
        pid = str(p["package_id"])
        pkg_order.append(pid)
        ap = safe_read_json(run_root / str(p["path"])) if p.get("path") else None
        hunt_pkgs[pid] = {
            "order": idx,
            "package_id": pid,
            "entry": p,
            "asm": ap if isinstance(ap, Mapping) else {},
        }
        for bk in ("basis", "sha256"):
            if p.get(bk):
                basis_to_pkg[str(p[bk])] = pid
        if isinstance(ap, Mapping) and ap.get("input_fingerprint"):
            basis_to_pkg[str(ap["input_fingerprint"])] = pid

    stats["hunt_packages_total"] = len(hunt_pkgs)

    ledger_claims: dict[str, dict[str, Any]] = {}
    ledger_locators: dict[str, list[str]] = defaultdict(list)
    ledger_entities: dict[str, set[str]] = defaultdict(set)
    if hunt_ledger_path.is_file():
        _rec_digest(hunt_ledger_path)
        try:
            for line in ledger_lines(hunt_ledger_path):
                if not line.strip():
                    continue
                ev = json.loads(line)
                if not isinstance(ev, Mapping):
                    continue
                kind = str(ev.get("kind") or "")
                body = ev.get("body") if isinstance(ev.get("body"), Mapping) else {}
                if kind == "claim_proposed":
                    c_obj = body.get("claim") if isinstance(body.get("claim"), Mapping) else body
                    cid = str(c_obj.get("claim_id") or ev.get("subject_id") or "")
                    if cid:
                        ledger_claims[cid] = dict(c_obj)
                        for eid in c_obj.get("affected_entities") or ():
                            ledger_entities[cid].add(str(eid))
                elif kind == "relation_added":
                    r_obj = body.get("relation") if isinstance(body.get("relation"), Mapping) else body
                    cid = str(r_obj.get("claim_id") or ev.get("subject_id") or "")
                    if cid:
                        if isinstance(r_obj.get("entity_id"), str):
                            ledger_entities[cid].add(r_obj["entity_id"])
                        if isinstance(r_obj.get("locator"), str):
                            lp, lln = parse_locator_path_line(r_obj["locator"])
                            if lp:
                                loc_s = f"{lp}:{lln}" if lln else lp
                                if loc_s not in ledger_locators[cid]:
                                    ledger_locators[cid].append(loc_s)
        except Exception:
            pass

    spool_claims: dict[str, dict[str, Any]] = {}
    settled_tickets_total = 0
    stage_priority = {
        "analysis_inbox": 1,
        "analysis_done": 2,
        "judging_inbox": 3,
        "judging_done": 4,
        "settled_inbox": 5,
        "settled_done": 6,
    }
    if spool_root.is_dir() and (isr_att.is_sealed or include_inflight or not hunt_ledger_path.is_file()):
        for sub_name, prio in stage_priority.items():
            sub_dir = spool_root / sub_name
            if not sub_dir.is_dir():
                continue
            for sf in sorted(sub_dir.glob("*.json")):
                sdoc = safe_read_json(sf)
                pay = sdoc.get("payload") if isinstance(sdoc, Mapping) else None
                if not isinstance(pay, Mapping):
                    continue
                if sub_name == "settled_done":
                    settled_tickets_total += 1
                cid = pay.get("claim_id")
                if not isinstance(cid, str) or not cid:
                    continue
                rec = spool_claims.setdefault(
                    cid,
                    {
                        "claim_id": cid,
                        "package_id": None,
                        "top_spool_stage": sub_name,
                        "top_prio": prio,
                        "settled_tickets": 0,
                        "stop_reasons": [],
                        "bounces": 0,
                        "target_entities": set(),
                    },
                )
                if prio >= rec["top_prio"]:
                    rec["top_prio"] = prio
                    rec["top_spool_stage"] = sub_name
                if sub_name == "settled_done":
                    rec["settled_tickets"] += 1
                if isinstance(pay.get("package_id"), str) and pay["package_id"]:
                    rec["package_id"] = pay["package_id"]
                if isinstance(pay.get("stop_reason"), str) and pay["stop_reason"] not in rec["stop_reasons"]:
                    rec["stop_reasons"].append(pay["stop_reason"])
                rec["bounces"] = max(rec["bounces"], int(pay.get("bounce_index") or 0))
                for te in pay.get("target_entities") or ():
                    rec["target_entities"].add(str(te))

    stats["settled_tickets_total"] = settled_tickets_total

    cells_dir = isr_att.attempt_dir / "cells"
    hunt_red_cells: list[tuple[str, str, Mapping[str, Any]]] = []
    pkgs_with_succeeded_red: set[str] = set()
    pkgs_red_proposal_counts: Counter[str] = Counter()
    cell_citations_by_claim: dict[str, set[str]] = defaultdict(set)
    cell_locators_by_claim: dict[str, list[str]] = defaultdict(list)
    needed_for_enclosing: set[str] = set()

    if cells_dir.is_dir() and (isr_att.is_sealed or include_inflight or not hunt_ledger_path.is_file()):
        for af in sorted(cells_dir.glob("cell-*/attempt-*.json")):
            cdoc = safe_read_json(af)
            if not isinstance(cdoc, Mapping) or cdoc.get("status") != "succeeded":
                continue
            res = cdoc.get("result")
            if not isinstance(res, Mapping):
                continue
            rschema = str(res.get("schema") or "")
            cell_id = str(cdoc.get("cell_id") or af.parent.name)
            if rschema == "appsec-review/red-discovery-result/1":
                pkg_f = res.get("package")
                pid_cand = (
                    pkg_f.get("package_id")
                    if isinstance(pkg_f, Mapping)
                    else (pkg_f if isinstance(pkg_f, str) else None)
                )
                b_cand = pkg_f.get("basis_sha256") if isinstance(pkg_f, Mapping) else None
                pid = (
                    str(pid_cand)
                    if (isinstance(pid_cand, str) and pid_cand in hunt_pkgs)
                    else basis_to_pkg.get(str(b_cand or ""))
                )
                if pid is None and isinstance(pid_cand, str) and pid_cand.startswith("hunt-"):
                    pid = pid_cand
                if pid:
                    pkgs_with_succeeded_red.add(pid)
                    props = [pr for pr in (res.get("proposals") or ()) if isinstance(pr, Mapping)]
                    pkgs_red_proposal_counts[pid] += len(props)
                    hunt_red_cells.append((pid, cell_id, res))
                    for pr in props:
                        for eid in pr.get("affected_entities") or ():
                            needed_for_enclosing.add(str(eid))
                        for eid in pr.get("evidence_ids") or ():
                            needed_for_enclosing.add(str(eid))
            elif rschema in {"appsec-review/verifier-result/1", "appsec-review/blue-result/1", "appsec-review/judge-result/1"}:
                cid = str(res.get("claim_id") or "")
                if not cid:
                    continue
                cites = res.get("citations")
                if isinstance(cites, Mapping):
                    for elist in cites.values():
                        if isinstance(elist, list):
                            for e in elist:
                                cell_citations_by_claim[cid].add(str(e))
                elif isinstance(cites, list):
                    for e in cites:
                        cell_citations_by_claim[cid].add(str(e))
                for rel in res.get("proposed_relations") or ():
                    if isinstance(rel, Mapping):
                        if isinstance(rel.get("entity_id"), str):
                            cell_citations_by_claim[cid].add(rel["entity_id"])
                        if isinstance(rel.get("locator"), str):
                            lp, lln = parse_locator_path_line(rel["locator"])
                            if lp:
                                ls_str = f"{lp}:{lln}" if lln else lp
                                if ls_str not in cell_locators_by_claim[cid]:
                                    cell_locators_by_claim[cid].append(ls_str)

    enclosing_fn = _build_enclosing_symbol_lookup(
        run_root,
        isr_att=isr_att,
        needed_entity_ids=needed_for_enclosing,
        include_inflight=include_inflight,
    )

    proposals_by_claim: dict[str, dict[str, Any]] = {}
    proposals_by_pkg: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for pid, cell_id, res in hunt_red_cells:
        for pr in res.get("proposals") or ():
            if not isinstance(pr, Mapping):
                continue
            aff_raw = [str(e) for e in (pr.get("affected_entities") or ()) if e]
            ev_raw = [str(e) for e in (pr.get("evidence_ids") or ()) if e]
            weakness = pr.get("weakness")
            w_cwe = (
                normalize_cwe(str(weakness.get("id") or ""))
                if isinstance(weakness, Mapping) and weakness.get("id")
                else (normalize_cwe(str(weakness)) if isinstance(weakness, str) else None)
            )
            sec_pred = str(pr.get("security_predicate") or "other")
            preconds = (
                [str(x) for x in ((pr.get("attacker_entry") or {}).get("preconditions") or ()) if x]
                if isinstance(pr.get("attacker_entry"), Mapping)
                else []
            )
            stmt = " ".join(str(pr.get("statement") or pr.get("mechanism") or "").split()).strip()
            norm_cid = None
            norm_entities: tuple[str, ...] = tuple(aff_raw)
            for enc_try in (enclosing_fn, None):
                try:
                    norm_res = normalize_claim(
                        lane=Lane.HUNT,
                        package_id=pid,
                        affected_entities=aff_raw,
                        weakness_cwe=w_cwe,
                        security_predicate=sec_pred,
                        preconditions=preconds,
                        statement=stmt or sec_pred,
                        accepted_cwe_ids=accepted_cwes or ({w_cwe} - {None}) or {"CWE-20"},
                        enclosing_symbol=enc_try,
                        origin_cell_ids=(cell_id,),
                    )
                    norm_cid = norm_res.claim.claim_id
                    norm_entities = norm_res.claim.affected_entities
                    if norm_cid in spool_claims or norm_cid in ledger_claims:
                        break
                except Exception:
                    continue

            p_entry = {
                "claim_id": norm_cid,
                "package_id": pid,
                "cell_id": cell_id,
                "local_id": str(pr.get("local_id") or ""),
                "cwe_id": w_cwe,
                "security_predicate": sec_pred,
                "statement": stmt,
                "affected_entities": list(norm_entities) if norm_entities else aff_raw,
                "raw_entities": aff_raw,
                "evidence_ids": ev_raw,
                "cites_tool_obs": any(e.startswith("asr:tool_observation:") for e in (aff_raw + ev_raw)),
            }
            proposals_by_pkg[pid].append(p_entry)
            if norm_cid and norm_cid not in proposals_by_claim:
                proposals_by_claim[norm_cid] = p_entry

    used_pkg_props: set[tuple[str, str, str]] = {
        (v["package_id"], v["cell_id"], v["local_id"])
        for cid_k, v in proposals_by_claim.items()
        if cid_k in spool_claims or cid_k in ledger_claims
    }
    for cid, s_rec in sorted(spool_claims.items()):
        if cid in proposals_by_claim or cid in ledger_claims:
            continue
        pid = s_rec.get("package_id")
        if not pid or pid not in proposals_by_pkg:
            continue
        claim_eids = cell_citations_by_claim.get(cid, set()) | set(s_rec.get("target_entities") or ())
        best_prop: tuple[int, dict[str, Any]] | None = None
        for cand_p in proposals_by_pkg[pid]:
            key_p = (cand_p["package_id"], cand_p["cell_id"], cand_p["local_id"])
            if key_p in used_pkg_props:
                continue
            cand_eids = set(cand_p["raw_entities"]) | set(cand_p["affected_entities"]) | set(cand_p["evidence_ids"])
            overlap = len(claim_eids & cand_eids)
            score = overlap * 10 + (1 if not cand_p["cites_tool_obs"] else 0)
            if best_prop is None or score > best_prop[0]:
                best_prop = (score, cand_p)
        if best_prop is not None:
            proposals_by_claim[cid] = best_prop[1]
            used_pkg_props.add((best_prop[1]["package_id"], best_prop[1]["cell_id"], best_prop[1]["local_id"]))

    pkgs_covered_by_ledger_or_spool = {
        str(c.get("package_id") or "") for c in ledger_claims.values() if c.get("package_id")
    } | {
        str(s.get("package_id") or "") for s in spool_claims.values() if s.get("package_id")
    }

    all_hunt_claim_ids: list[str] = (
        sorted(ledger_claims)
        if (isr_att.is_sealed and ledger_claims)
        else sorted(set(ledger_claims) | set(spool_claims))
    )
    if not isr_att.is_sealed:
        for pid in pkg_order:
            if pid in pkgs_covered_by_ledger_or_spool:
                continue
            for p_entry in proposals_by_pkg.get(pid, ()):
                if p_entry["cites_tool_obs"]:
                    continue
                cid_cand = p_entry["claim_id"]
                if cid_cand and cid_cand not in all_hunt_claim_ids:
                    all_hunt_claim_ids.append(cid_cand)

    if isinstance(hunt_lane_doc, Mapping):
        for launched_pid in hunt_lane_doc.get("launched") or ():
            pkgs_with_succeeded_red.add(str(launched_pid))

    all_hunt_entity_ids: set[str] = set()
    for cid in all_hunt_claim_ids:
        if cid in ledger_claims:
            all_hunt_entity_ids.update(str(e) for e in (ledger_claims[cid].get("affected_entities") or ()))
        all_hunt_entity_ids.update(ledger_entities.get(cid, set()))
        all_hunt_entity_ids.update(cell_citations_by_claim.get(cid, set()))
        if cid in proposals_by_claim:
            p_ent = proposals_by_claim[cid]
            all_hunt_entity_ids.update(p_ent["affected_entities"])
            all_hunt_entity_ids.update(p_ent["raw_entities"])
            all_hunt_entity_ids.update(p_ent["evidence_ids"])
        if cid in spool_claims:
            all_hunt_entity_ids.update(spool_claims[cid]["target_entities"])

    entity_catalog, _ = resolve_club_entities(run_root, all_hunt_entity_ids, include_inflight=include_inflight)

    raw_rows: list[dict[str, Any]] = []
    pkgs_with_claims: set[str] = set()

    for cid in all_hunt_claim_ids:
        l_claim = ledger_claims.get(cid, {})
        s_claim = spool_claims.get(cid, {})
        p_claim = proposals_by_claim.get(cid, {})
        dec: ClaimDecisionRecord | None = downstream.claims.get(cid)

        pkg_id = str(
            l_claim.get("package_id")
            or s_claim.get("package_id")
            or p_claim.get("package_id")
            or ""
        )
        if pkg_id:
            pkgs_with_claims.add(pkg_id)

        pkg_info = hunt_pkgs.get(pkg_id, {})
        asm = pkg_info.get("asm") if isinstance(pkg_info.get("asm"), Mapping) else {}
        camp = asm.get("campaign_area") if isinstance(asm.get("campaign_area"), Mapping) else {}
        area_label = str(camp.get("area_id") or "").strip()

        sec_pred = str(
            l_claim.get("security_predicate")
            or p_claim.get("security_predicate")
            or "other"
        )
        cwe_raw = l_claim.get("weakness_cwe") or p_claim.get("cwe_id")
        cwe_id = normalize_cwe(str(cwe_raw)) if cwe_raw else None
        topic = PREDICATE_TO_TOPIC.get(sec_pred, "Other")

        stmt = clean_tracker_str(l_claim.get("statement") or p_claim.get("statement") or "").strip()
        if not stmt and dec is not None and dec.rationale:
            stmt = clean_tracker_str(dec.rationale)

        primary_eids = list(
            dict.fromkeys(
                [str(e) for e in (l_claim.get("affected_entities") or ())]
                + list(p_claim.get("affected_entities") or ())
                + list(p_claim.get("raw_entities") or ())
            )
        )
        cite_eids = (
            set(p_claim.get("evidence_ids") or ())
            | set(primary_eids)
            | ledger_entities.get(cid, set())
            | cell_citations_by_claim.get(cid, set())
        )
        cite_counts: Counter[str] = Counter()
        for eid in cite_eids:
            cat = entity_catalog.get(eid)
            lbl = cat.evidence_label if cat is not None else fallback_evidence_label(eid)
            cite_counts[lbl] += 1

        locs: list[str] = []
        syms: list[str] = []
        if dec is not None and dec.primary_locator:
            locs.append(dec.primary_locator)
        for l_loc in ledger_locators.get(cid, ()):
            if l_loc not in locs:
                locs.append(l_loc)
        for inline_loc in _extract_inline_locations(stmt):
            if inline_loc not in locs:
                locs.append(inline_loc)
        # Extract symbols and primary locations strictly from the claim's own affected_entities
        for eid in primary_eids:
            cat = entity_catalog.get(eid)
            if cat is None:
                continue
            if (
                cat.name
                and cat.kind in {"symbol", "binary_function", "ir_entity"}
                and "[" not in cat.name
                and " -> " not in cat.name
                and not cat.name.startswith("ControlFlowNode ")
                and cat.name.lower() not in _AST_NODE_NAMES
                and cat.name not in syms
            ):
                syms.append(cat.name)
            if cat.path:
                p_norm = _norm_rel_path(cat.path)
                if p_norm:
                    loc_s = f"{p_norm}:{cat.line}" if cat.line else p_norm
                    if loc_s not in locs:
                        locs.append(loc_s)
        if not locs:
            for c_loc in cell_locators_by_claim.get(cid, ()):
                if c_loc not in locs:
                    locs.append(c_loc)
        if not locs and dec is not None and dec.rationale:
            for inline_loc in _extract_inline_locations(dec.rationale):
                if inline_loc not in locs:
                    locs.append(inline_loc)
        if not locs and isinstance(camp.get("functions"), list) and camp["functions"]:
            fn0 = camp["functions"][0]
            if isinstance(fn0, Mapping) and fn0.get("path"):
                fp = _norm_rel_path(str(fn0["path"]))
                fln = fn0.get("line")
                if fp:
                    locs.append(f"{fp}:{fln}" if isinstance(fln, int) and fln > 0 else fp)
                if fn0.get("name") and str(fn0["name"]) not in syms:
                    syms.append(str(fn0["name"]))

        files_with_lines = {l.split(":", 1)[0] for l in locs if ":" in l}
        locs = [l for l in locs if ":" in l or l not in files_with_lines]
        shown = downstream.places.get(cid)
        if shown is not None:
            locs, syms = locators_to_show(shown, locs), symbols_to_show(shown, syms)

        if not area_label:
            if locs:
                p0 = locs[0].split(":", 1)[0]
                parts = p0.split("/")
                area_label = f"{parts[0]}/{parts[1]}" if len(parts) > 2 else parts[0]
            else:
                area_label = "hunt_scope"

        spool_stage = s_claim.get("top_spool_stage")
        stop_reasons = list(s_claim.get("stop_reasons") or ())
        if dec is not None and (
            dec.stage.startswith("final_report:")
            or dec.stage in {"scores_and_findings", "isr_adjudicated"}
        ):
            status = dec.status
            live_stage = dec.stage
        elif dec is not None:
            status = dec.status
            if spool_stage == "settled_done":
                live_stage = f"hunt_settled:{stop_reasons[-1]}" if stop_reasons else "hunt_settled"
            elif spool_stage:
                live_stage = f"hunt_{spool_stage}"
            else:
                live_stage = dec.stage
        else:
            status = STATUS_UNDETERMINED
            live_stage = f"hunt_{spool_stage}" if spool_stage else "hunt_proposed"

        if spool_stage == "settled_done":
            stats["settled_claims_unique"] += 1
        elif spool_stage:
            stats["judging_inflight_claims"] += 1

        blue_stance = dec.blue_stance if dec is not None else None
        blue_cls = dec.blue_classification if dec is not None else None
        b_low = (blue_stance or "").lower()
        if b_low == "contradicts":
            blue_challenge = "Contradicted"
        elif b_low in {"narrows", "qualifies", "challenged_overridden"}:
            blue_challenge = "Narrowed / Qualified"
        elif b_low == "retained_unchallenged" or (b_low == "unresolved" and blue_cls == "retained_unchallenged"):
            blue_challenge = "Unchallenged (retained)"
        elif b_low == "not_referred":
            blue_challenge = "Unchallenged (not referred)"
        elif b_low == "dismissed_non_blue":
            blue_challenge = "Dismissed (non-Blue)"
        elif blue_stance:
            blue_challenge = "Unresolved"
        elif isr_att.is_sealed:
            if blue_cls == "retained_unchallenged" or status == STATUS_REAL_ISSUE:
                blue_challenge = "Unchallenged (retained)"
            else:
                blue_challenge = "Unchallenged (not referred)"
        else:
            blue_challenge = "Pending"

        proposing_actor = p_claim.get("cell_id") or (
            (l_claim.get("origin_cell_ids") or [None])[0]
            if isinstance(l_claim.get("origin_cell_ids"), list) and l_claim.get("origin_cell_ids")
            else "hunt_red"
        )

        fids_h = [dec.finding_package_id] if (dec is not None and dec.finding_package_id) else []
        joined_poc_st = poc_joiner.resolve(claim_ids=[cid], finding_ids=fids_h) if poc_joiner is not None else None
        dec_poc_st = dec.poc_status if (dec is not None and not dec.poc_omitted_by_budget) else None
        poc_st_h = best_poc_status([dec_poc_st, joined_poc_st])
        if poc_st_h is None and (
            (poc_joiner is not None and poc_joiner.is_omitted(claim_ids=[cid], finding_ids=fids_h))
            or (dec is not None and dec.poc_omitted_by_budget)
        ):
            poc_omitted_h = True
            poc_detail_h = downstream.make_omitted_poc_detail()
        else:
            poc_detail_h = (
                poc_joiner.resolve_detail(
                    claim_ids=[cid],
                    finding_ids=fids_h,
                    fallback_status=poc_st_h,
                    downstream=downstream,
                )
                if poc_joiner is not None
                else downstream.resolve_poc_detail(
                    claim_ids=[cid],
                    finding_ids=fids_h,
                    fallback_status=poc_st_h,
                )
            )
            poc_omitted_h = bool(poc_detail_h.get("omitted_by_budget")) if isinstance(poc_detail_h, Mapping) else False

        remediation_h = downstream.resolve_remediation(claim_ids=[cid], finding_ids=fids_h)
        dossier_sources_h = downstream.resolve_dossier_sources(claim_ids=[cid], finding_ids=fids_h)

        raw_rows.append({
            "row_kind": "blind_claim",
            "discovery_source": SOURCE_ISR_HUNT,
            "discovery_source_label": SOURCE_LABELS[SOURCE_ISR_HUNT],
            "claim_id": cid,
            "proposition_id": None,
            "package_id": pkg_id or None,
            "finding_package_id": dec.finding_package_id if dec is not None else None,
            "status": status,
            "status_label": STATUS_LABELS[status],
            "live_stage": live_stage,
            "review_area": area_label,
            "topic": topic,
            "security_predicate": sec_pred,
            "cwe_id": cwe_id,
            "summary": stmt or f"Blind hunt hypothesis ({sec_pred}) in {area_label}",
            "question": None,
            "proposing_actor": str(proposing_actor),
            "reconciliation_id": None,
            "blue_challenge": blue_challenge,
            "blue_stance": blue_stance,
            "blue_rationale": normalize_redacted_text(dec.blue_rationale) if dec is not None else None,
            "verifier_stance": dec.verifier_stance if dec is not None else None,
            "verifier_independent": dec.verifier_independent if dec is not None else None,
            "judge_verdict": dec.judge_verdict if dec is not None else None,
            "judge_rationale": normalize_redacted_text(dec.judge_rationale) if dec is not None else None,
            "adjudicated_state": dec.state if dec is not None else None,
            "deciding_row": dec.deciding_row if dec is not None else None,
            "severity": dec.severity if dec is not None else None,
            "severity_floor": dec.severity_floor if dec is not None else None,
            "poc_status": poc_st_h,
            "poc_omitted_by_budget": poc_omitted_h,
            "poc_detail": poc_detail_h,
            "remediation": remediation_h,
            "dossier_sources": dossier_sources_h,
            "rationale": normalize_redacted_text(dec.rationale) if dec is not None else None,
            "settled_tickets": int(s_claim.get("settled_tickets") or (1 if cid in ledger_claims else 0)),
            "stop_reasons": stop_reasons,
            "bounces_executed": int(s_claim.get("bounces") or 0),
            "cited_labels": sorted(cite_counts),
            "cited_summary": _format_label_counts(cite_counts),
            "affected_locations": locs[:4],
            "affected_symbols": [s for s in syms if not s.startswith("<anonymous")][:4] or syms[:2],
            **(row_fields(shown) if shown is not None else {}),
            "gaps": [clean_tracker_str(g) for g in (dec.gaps if dec is not None else ()) if g],
        })

    stats["claims_total"] = len(raw_rows)
    if hunt_ledger_path.is_file() and (isr_att.is_sealed or stats["settled_claims_unique"] == 0):
        stats["settled_claims_unique"] = len(ledger_claims)

    reviewed_pkgs = pkgs_with_succeeded_red | pkgs_with_claims
    clean_no_prop_pkgs = {
        pid for pid in pkgs_with_succeeded_red
        if pid not in pkgs_with_claims and (isr_att.is_sealed or pkgs_red_proposal_counts.get(pid, 0) == 0)
    }
    unreviewed_pkgs = [pid for pid in pkg_order if pid not in reviewed_pkgs]

    stats["hunt_packages_reviewed"] = len(reviewed_pkgs)
    stats["hunt_packages_with_claims"] = len(pkgs_with_claims)
    stats["hunt_packages_clean_no_proposal"] = len(clean_no_prop_pkgs)
    stats["hunt_packages_unreviewed"] = len(unreviewed_pkgs)

    unreviewed_stage = "degraded_unreviewed_package" if stats["degraded"] else "queued_hunt_package"
    gap_note = (
        stats["degraded_reason"]
        or "Blind hunt package did not complete Red discovery before snapshot / lane termination."
    )

    for pid in unreviewed_pkgs:
        p_meta = hunt_pkgs[pid]
        asm = p_meta["asm"]
        camp = asm.get("campaign_area") if isinstance(asm.get("campaign_area"), Mapping) else {}
        area_label = str(camp.get("area_id") or "hunt_scope")
        locs_u: list[str] = []
        syms_u: list[str] = []
        for fn in camp.get("functions") or ():
            if isinstance(fn, Mapping):
                fp = _norm_rel_path(fn.get("path"))
                fln = fn.get("line")
                if fp:
                    ls = f"{fp}:{fln}" if isinstance(fln, int) and fln > 0 else fp
                    if ls not in locs_u:
                        locs_u.append(ls)
                if fn.get("name") and str(fn["name"]) not in syms_u:
                    syms_u.append(str(fn["name"]))
        for ep in camp.get("entry_points") or ():
            if isinstance(ep, Mapping):
                fp = _norm_rel_path(ep.get("path"))
                fln = ep.get("line")
                if fp:
                    ls = f"{fp}:{fln}" if isinstance(fln, int) and fln > 0 else fp
                    if ls not in locs_u:
                        locs_u.append(ls)
                if ep.get("display") and len(syms_u) < 3:
                    syms_u.append(str(ep["display"]).split(",")[0].strip())

        if not locs_u and isinstance(asm.get("scope"), Mapping):
            op = asm["scope"].get("operation")
            if isinstance(op, Mapping) and isinstance(op.get("path"), str):
                op_p = _norm_rel_path(op["path"])
                op_ln = op.get("start_line") or op.get("line")
                if op_p:
                    locs_u.append(f"{op_p}:{op_ln}" if isinstance(op_ln, int) and op_ln > 0 else op_p)
        mission = " ".join(str(camp.get("mission") or "").split()).strip()
        if len(mission) > 220:
            mission = mission[:217].rstrip() + "..."
        target_desc = syms_u[0] if syms_u else (locs_u[0] if locs_u else pid[:18])
        summary_txt = (
            f"Unreviewed degraded blind hunt package ({area_label} ? {target_desc})"
            if stats["degraded"]
            else f"Queued blind hunt package ({area_label} ? {target_desc})"
        )
        if mission:
            summary_txt += f": {mission}"

        raw_rows.append({
            "row_kind": "unreviewed_hunt_package",
            "discovery_source": SOURCE_ISR_HUNT,
            "discovery_source_label": SOURCE_LABELS[SOURCE_ISR_HUNT],
            "claim_id": None,
            "proposition_id": None,
            "package_id": pid,
            "finding_package_id": None,
            "status": STATUS_UNDETERMINED,
            "status_label": STATUS_LABELS[STATUS_UNDETERMINED],
            "live_stage": unreviewed_stage,
            "review_area": area_label,
            "topic": "Unreviewed Hunt Scope",
            "security_predicate": "unreviewed_scope",
            "cwe_id": None,
            "summary": summary_txt,
            "question": None,
            "proposing_actor": "unstarted_or_interrupted",
            "reconciliation_id": None,
            "blue_challenge": "Not reached",
            "blue_stance": None,
            "blue_rationale": None,
            "verifier_stance": None,
            "verifier_independent": None,
            "judge_verdict": None,
            "judge_rationale": None,
            "adjudicated_state": None,
            "deciding_row": None,
            "severity": None,
            "severity_floor": None,
            "poc_status": None,
            "poc_omitted_by_budget": False,
            "poc_detail": None,
            "remediation": None,
            "dossier_sources": [],
            "rationale": clean_tracker_str(gap_note),
            "settled_tickets": 0,
            "stop_reasons": ["degraded_before_discovery"] if stats["degraded"] else ["queued"],
            "bounces_executed": 0,
            "cited_labels": [],
            "cited_summary": "None (package not completed).",
            "affected_locations": locs_u[:4],
            "affected_symbols": syms_u[:4],
            "gaps": [gap_note],
        })

    return raw_rows, stats


def _rows_match_same_vulnerability(row_a: Mapping[str, Any], row_b: Mapping[str, Any]) -> bool:
    if row_a.get("row_kind") != "blind_claim" or row_b.get("row_kind") != "blind_claim":
        return False
    cid_a = row_a.get("claim_id")
    cid_b = row_b.get("claim_id")
    if cid_a and cid_b and cid_a == cid_b:
        return True

    fams_a = _weakness_families(row_a.get("cwe_id"), row_a.get("security_predicate"))
    fams_b = _weakness_families(row_b.get("cwe_id"), row_b.get("security_predicate"))
    if fams_a and fams_b and not (fams_a & fams_b):
        return False

    syms_a = {ls for s in (row_a.get("affected_symbols") or ()) if (ls := _leaf_symbol(s))}
    syms_b = {ls for s in (row_b.get("affected_symbols") or ()) if (ls := _leaf_symbol(s))}

    locs_a = [parse_locator_path_line(l) for l in (row_a.get("affected_locations") or ())]
    locs_b = [parse_locator_path_line(l) for l in (row_b.get("affected_locations") or ())]
    norm_a = [(p_n, ln) for p, ln in locs_a if (p_n := _norm_rel_path(p))]
    norm_b = [(p_n, ln) for p, ln in locs_b if (p_n := _norm_rel_path(p))]

    for pa, lna in norm_a:
        for pb, lnb in norm_b:
            if pa != pb:
                continue
            if syms_a and syms_b and (syms_a & syms_b):
                return True
            if lna is not None and lnb is not None and abs(lna - lnb) <= 15:
                return True
            if _is_iac_or_config_path(pa) and (lna in (None, 1) or lnb in (None, 1)):
                return True
    return False


def _precision_pct(real_cnt: int, not_issue_cnt: int) -> float | None:
    denom = real_cnt + not_issue_cnt
    if denom <= 0:
        return None
    return round(100.0 * real_cnt / denom, 1)


def _calls_per_real(calls: int, real_cnt: int) -> float | None:
    if real_cnt <= 0:
        return None
    return round(calls / real_cnt, 2)


def build_hunt_blind_tracker(
    run_root: Path,
    *,
    downstream: DownstreamDecisionSnapshot,
    crosswalk: AsvsCrosswalk,
    run_meta: RunMetadata,
    observed_at: str,
    verifier_doc: Mapping[str, Any] | None = None,
    sast_doc: Mapping[str, Any] | None = None,
    repository_root: Path | None = None,
    include_inflight: bool = True,
) -> tuple[dict[str, Any], str] | None:
    source_digests: dict[str, str] = {}
    isr_att = downstream.isr_attempt

    poc_joiner = build_poc_outcome_joiner(
        run_root,
        downstream,
        include_inflight=include_inflight,
        source_digests=source_digests,
    )

    isr_rows, isr_stats = _collect_isr_blind_hunt(
        run_root,
        isr_att=isr_att,
        downstream=downstream,
        poc_joiner=poc_joiner,
        include_inflight=include_inflight,
        source_digests=source_digests,
    )
    isr_rows = keep_rows(downstream.risk_exceptions, isr_rows, "topic")

    has_club = isinstance(verifier_doc, Mapping) and isinstance(verifier_doc.get("leads"), list)
    if not has_club and not isr_stats["available"]:
        return None

    if isinstance(verifier_doc, Mapping) and isinstance(verifier_doc.get("source_digests"), Mapping):
        for rel_name, sha in (verifier_doc["source_digests"].get("club") or {}).items():
            source_digests[f"jobs/job_independent_review_club/default/current/out/{rel_name}"] = str(sha)
    if isinstance(sast_doc, Mapping) and isinstance(sast_doc.get("source_digests"), Mapping):
        for rel_name, sha in (sast_doc["source_digests"].get("artifacts") or {}).items():
            source_digests.setdefault(str(rel_name), str(sha))
    for rel_name, sha in downstream.source_digests.items():
        source_digests.setdefault(rel_name, sha)

    sast_index = _build_sast_corroboration_index(
        run_root,
        sast_doc=sast_doc,
        isr_att=isr_att,
        repository_root=repository_root,
        include_inflight=include_inflight,
    )

    club_rows: list[dict[str, Any]] = []
    if has_club:
        for lead in sorted(verifier_doc["leads"], key=lambda x: int(x.get("lead_number", 0))):
            if not isinstance(lead, Mapping):
                continue
            locs = list(lead.get("affected_locations") or ())
            for in_loc in _extract_inline_locations(str(lead.get("neutral_predicate") or "")):
                if in_loc not in locs:
                    locs.insert(0, in_loc)
            files_with_ln = {l.split(":", 1)[0] for l in locs if ":" in l}
            locs = [l for l in locs if ":" in l or l not in files_with_ln]
            syms = [str(s) for s in (lead.get("affected_symbols") or ()) if s and not str(s).startswith("<anonymous")]
            concrete_stmt = clean_tracker_str(lead.get("neutral_predicate") or lead.get("question") or "").strip()
            c_cid = str(lead["claim_id"]) if lead.get("claim_id") else ""
            shown = downstream.places.get(c_cid)
            if shown is not None:
                locs = locators_to_show(shown, locs)
            c_fid = str(lead["finding_package_id"]) if lead.get("finding_package_id") else ""
            c_pid = str(lead["proposition_id"]) if lead.get("proposition_id") else ""
            c_cids = [c_cid] if c_cid else []
            c_fids = [c_fid] if c_fid else []

            club_ver_info = downstream.club_by_prop.get(c_pid) if c_pid else None
            claim_dec_c = downstream.claims.get(c_cid) if c_cid else None
            b_info_c = downstream.club_blue_by_prop.get(c_pid) or {}
            c_challenge = str(lead["club_challenge"])
            c_challenged = not c_challenge.startswith(NOT_CHALLENGED)
            c_stage = str(lead.get("live_stage") or "queued_for_verification")

            c_bounces = (
                int(lead["bounces_executed"])
                if lead.get("bounces_executed") is not None
                else (int(club_ver_info.bounces_executed) if club_ver_info is not None else 0)
            )
            c_blue_rat = (
                lead.get("blue_rationale")
                or b_info_c.get("rationale")
                or (club_ver_info.blue_rationale if club_ver_info is not None else None)
                or (claim_dec_c.blue_rationale if claim_dec_c is not None and c_challenged else None)
            )
            c_judge_rat = (
                lead.get("judge_rationale")
                or (claim_dec_c.judge_rationale if claim_dec_c is not None else None)
            )

            joined_c_poc = poc_joiner.resolve(claim_ids=c_cids, finding_ids=c_fids)
            lead_poc_raw = None if lead.get("poc_omitted_by_budget") else lead.get("poc_status")
            c_poc_status = best_poc_status([lead_poc_raw, joined_c_poc])
            if c_poc_status is None and (
                lead.get("poc_omitted_by_budget")
                or poc_joiner.is_omitted(claim_ids=c_cids, finding_ids=c_fids)
            ):
                c_poc_omitted = True
                c_poc_detail = (
                    dict(lead["poc_detail"])
                    if isinstance(lead.get("poc_detail"), Mapping)
                    else downstream.make_omitted_poc_detail()
                )
            else:
                c_poc_detail = (
                    dict(lead["poc_detail"])
                    if isinstance(lead.get("poc_detail"), Mapping) and lead["poc_detail"].get("status")
                    else poc_joiner.resolve_detail(
                        claim_ids=c_cids,
                        finding_ids=c_fids,
                        fallback_status=c_poc_status,
                        downstream=downstream,
                    )
                )
                c_poc_omitted = bool(c_poc_detail.get("omitted_by_budget")) if isinstance(c_poc_detail, Mapping) else False

            c_remediation = (
                dict(lead["remediation"])
                if isinstance(lead.get("remediation"), Mapping)
                else downstream.resolve_remediation(claim_ids=c_cids, finding_ids=c_fids)
            )
            c_dossier_sources = (
                list(lead["dossier_sources"])
                if isinstance(lead.get("dossier_sources"), list) and lead["dossier_sources"]
                else downstream.resolve_dossier_sources(claim_ids=c_cids, finding_ids=c_fids)
            )

            club_rows.append({
                "row_kind": "blind_claim",
                "discovery_source": SOURCE_CLUB,
                "discovery_source_label": SOURCE_LABELS[SOURCE_CLUB],
                "club_lead_number": int(lead.get("lead_number") or 0),
                "claim_id": lead.get("claim_id"),
                "proposition_id": lead.get("proposition_id"),
                "package_id": f"independent_club:{lead.get('proposition_id')}" if lead.get("proposition_id") else None,
                "finding_package_id": lead.get("finding_package_id"),
                "status": str(lead.get("status") or STATUS_UNDETERMINED),
                "status_label": str(lead.get("status_label") or STATUS_LABELS[STATUS_UNDETERMINED]),
                "live_stage": c_stage,
                "review_area": str(lead.get("review_area") or "unknown"),
                "topic": str(lead.get("topic") or "Other"),
                "security_predicate": str(lead.get("security_predicate") or "other"),
                "cwe_id": lead.get("cwe_id"),
                "summary": concrete_stmt,
                "question": clean_tracker_str(lead.get("question")) if lead.get("question") else None,
                "proposing_actor": str(lead.get("proposing_team") or "unknown"),
                "reconciliation_id": lead.get("reconciliation_id"),
                "blue_challenge": c_challenge,
                "blue_stance": c_challenge.lower() if c_challenged else None,
                "blue_rationale": normalize_redacted_text(c_blue_rat),
                "verifier_stance": lead.get("verifier_stance"),
                "verifier_independent": lead.get("verifier_independent"),
                "judge_verdict": lead.get("judge_verdict"),
                "judge_rationale": normalize_redacted_text(c_judge_rat),
                "adjudicated_state": lead.get("adjudicated_state"),
                "deciding_row": lead.get("deciding_row"),
                "severity": lead.get("severity") or (claim_dec_c.severity if claim_dec_c else None),
                "severity_floor": lead.get("severity_floor") or (claim_dec_c.severity_floor if claim_dec_c else None),
                "poc_status": c_poc_status,
                "poc_omitted_by_budget": c_poc_omitted,
                "poc_detail": c_poc_detail,
                "remediation": c_remediation,
                "dossier_sources": c_dossier_sources,
                "rationale": normalize_redacted_text(lead.get("rationale")),
                "settled_tickets": int(c_stage not in ("queued_for_verification", downstream.club_set_aside.get(c_pid))),
                "stop_reasons": [],
                "bounces_executed": c_bounces,
                "cited_labels": list(lead.get("cited_labels") or ()),
                "cited_summary": str(lead.get("cited_summary") or "None."),
                "affected_locations": locs[:4],
                "affected_symbols": syms[:4],
                **(row_fields(shown) if shown is not None else {}),
                "gaps": [clean_tracker_str(g) for g in (lead.get("gaps") or ()) if g],
            })

    all_rows = club_rows + isr_rows

    all_asvs_sections: set[str] = set()
    asvs_mapped = 0
    asvs_no_link = 0
    asvs_no_cwe = 0

    for row in all_rows:
        sast_ov, s_tools, s_rules, s_locs = _match_sast_overlap(
            locations=row["affected_locations"],
            symbols=row["affected_symbols"],
            cwe_id=row["cwe_id"],
            security_predicate=None if row["row_kind"] == "unreviewed_hunt_package" else row["security_predicate"],
            sast_index=sast_index,
        )
        row["sast_overlap"] = sast_ov
        row["sast_overlap_label"] = LIFT_LABELS[sast_ov]
        row["sast_tools"] = s_tools
        row["sast_rules"] = s_rules
        row["sast_locations"] = s_locs

        cwe_id = row["cwe_id"]
        asvs_attr, asvs_html = crosswalk.data_attr_and_html(cwe_id)
        row["asvs_data"] = asvs_attr
        row["asvs_html"] = asvs_html
        row["asvs_sections"] = [] if asvs_attr in ("no-link", "no-cwe") else asvs_attr.split("|")
        if cwe_id is None:
            asvs_no_cwe += 1
        elif asvs_attr == "no-link":
            asvs_no_link += 1
        else:
            asvs_mapped += 1
            for sec in row["asvs_sections"]:
                all_asvs_sections.add(sec)

        row["club_and_hunt_both"] = False
        row["peer_row_numbers"] = []

    status_rank = {STATUS_REAL_ISSUE: 0, STATUS_NOT_AN_ISSUE: 1, STATUS_UNDETERMINED: 2}
    all_rows.sort(
        key=lambda r: (
            status_rank.get(r["status"], 9),
            0 if r["row_kind"] == "blind_claim" else 1,
            0 if r["sast_overlap"] == LIFT_BLIND_ONLY else 1,
            (r["affected_locations"][0] if r["affected_locations"] else f"zzzz:{r['review_area']}"),
            cwe_numeric_key(r["cwe_id"]),
            0 if r["discovery_source"] == SOURCE_CLUB else 1,
            str(r["claim_id"] or r["proposition_id"] or r["package_id"] or ""),
        )
    )
    for idx, row in enumerate(all_rows, start=1):
        row["row_number"] = idx

    club_indexed = [r for r in all_rows if r["discovery_source"] == SOURCE_CLUB and r["row_kind"] == "blind_claim"]
    hunt_indexed = [r for r in all_rows if r["discovery_source"] == SOURCE_ISR_HUNT and r["row_kind"] == "blind_claim"]
    matched_club_nums: set[int] = set()
    for c_row in club_indexed:
        for h_row in hunt_indexed:
            if _rows_match_same_vulnerability(c_row, h_row):
                c_row["club_and_hunt_both"] = True
                h_row["club_and_hunt_both"] = True
                if h_row["row_number"] not in c_row["peer_row_numbers"]:
                    c_row["peer_row_numbers"].append(h_row["row_number"])
                if c_row["row_number"] not in h_row["peer_row_numbers"]:
                    h_row["peer_row_numbers"].append(c_row["row_number"])
                if c_row["status"] == STATUS_REAL_ISSUE and h_row["status"] == STATUS_REAL_ISSUE:
                    matched_club_nums.add(int(c_row["row_number"]))

    llm_counts = _collect_lane_llm_calls(run_root, isr_att=isr_att, include_inflight=include_inflight)

    sast_sum = sast_doc.get("summary") if isinstance(sast_doc, Mapping) else {}
    sast_total = int(sast_sum.get("total_findings") or 0)
    sast_real = int(sast_sum.get("real_issue") or 0)
    sast_no = int(sast_sum.get("not_an_issue") or 0)
    sast_unk = int(sast_sum.get("undetermined") or 0)
    lead_calls = int(llm_counts["lead_review"])

    club_sum = verifier_doc.get("summary") if isinstance(verifier_doc, Mapping) else {}
    club_total = len(club_rows)
    club_real = sum(1 for r in club_rows if r["status"] == STATUS_REAL_ISSUE)
    club_no = sum(1 for r in club_rows if r["status"] == STATUS_NOT_AN_ISSUE)
    club_unk = sum(1 for r in club_rows if r["status"] == STATUS_UNDETERMINED)
    club_blind_real = sum(
        1 for r in club_rows if r["status"] == STATUS_REAL_ISSUE and r["sast_overlap"] == LIFT_BLIND_ONLY
    )
    club_sast_real = club_real - club_blind_real
    club_calls_only = int(llm_counts["club"])
    club_ver_calls = int(llm_counts["club_verifier"])
    club_total_calls = club_calls_only + club_ver_calls

    hunt_total_rows = len(isr_rows)
    hunt_real = sum(1 for r in isr_rows if r["status"] == STATUS_REAL_ISSUE)
    hunt_no = sum(1 for r in isr_rows if r["status"] == STATUS_NOT_AN_ISSUE)
    hunt_unk = sum(1 for r in isr_rows if r["status"] == STATUS_UNDETERMINED)
    hunt_blind_real = sum(
        1 for r in isr_rows if r["status"] == STATUS_REAL_ISSUE and r["sast_overlap"] == LIFT_BLIND_ONLY
    )
    hunt_sast_real = hunt_real - hunt_blind_real
    hunt_calls = int(llm_counts["hunt_review"])

    club_bounces_total = sum(int(r.get("bounces_executed") or 0) for r in club_rows)
    hunt_bounces_total = sum(int(r.get("bounces_executed") or 0) for r in isr_rows)
    club_in_tok = llm_counts.get("club_input_tokens")
    club_out_tok = llm_counts.get("club_output_tokens")
    ver_in_tok = int(llm_counts.get("club_verifier_input_tokens") or 0)
    ver_out_tok = int(llm_counts.get("club_verifier_output_tokens") or 0)

    lanes_doc: dict[str, Any] = {
        "sast_lead_review": {
            "lane_id": "sast_lead_review",
            "label": "High/Critical SAST, IaC & SCA (lead_review)",
            "available": isinstance(sast_doc, Mapping),
            "total": sast_total,
            "real_issue": sast_real,
            "not_an_issue": sast_no,
            "undetermined": sast_unk,
            "precision_pct": _precision_pct(sast_real, sast_no),
            "blind_only_real_issues": 0,
            "sast_corroborated_real_issues": sast_real,
            "llm_calls": lead_calls,
            "triage_llm_calls": int(llm_counts["lead_triage"]),
            "first_check_llm_calls": int(llm_counts["lead_first_check"]),
            "input_tokens": int(llm_counts.get("lead_input_tokens") or 0) or None,
            "output_tokens": int(llm_counts.get("lead_output_tokens") or 0) or None,
            "calls_per_real_issue": _calls_per_real(lead_calls, sast_real),
        },
        "independent_hunt_club": {
            "lane_id": "independent_hunt_club",
            "label": "Independent Hunt Club (club -> club_verification)",
            "available": has_club,
            "total": club_total,
            "areas_closed": int(club_sum.get("areas_closed") or 0),
            "areas_available": int(club_sum.get("areas_available") or 0),
            "areas_over_limit": int(club_sum.get("areas_over_limit") or 0),
            "propositions_proposed": int(club_sum.get("propositions_proposed") or club_total),
            "real_issue": club_real,
            "not_an_issue": club_no,
            "undetermined": club_unk,
            "precision_pct": _precision_pct(club_real, club_no),
            "blind_only_real_issues": club_blind_real,
            "sast_corroborated_real_issues": club_sast_real,
            "llm_calls": club_total_calls,
            "club_llm_calls": club_calls_only,
            "verifier_llm_calls": club_ver_calls,
            "bounces_executed": club_bounces_total,
            "club_input_tokens": club_in_tok,
            "club_output_tokens": club_out_tok,
            "verifier_input_tokens": ver_in_tok or None,
            "verifier_output_tokens": ver_out_tok or None,
            "input_tokens": (int(club_in_tok) + ver_in_tok) if club_in_tok is not None else None,
            "output_tokens": (int(club_out_tok) + ver_out_tok) if club_out_tok is not None else None,
            "by_role": llm_counts.get("club_by_role"),
            "calls_per_real_issue": _calls_per_real(club_total_calls, club_real),
            "club_only_calls_per_real_issue": _calls_per_real(club_calls_only, club_real),
        },
        "isr_blind_hunt": {
            "lane_id": "isr_blind_hunt",
            "label": "Main Inference Blind Hunt (ISR hunt_review.teams)",
            "available": bool(isr_stats["available"]),
            "degraded": bool(isr_stats["degraded"]),
            "total": hunt_total_rows,
            "claims_proposed": int(isr_stats["claims_total"]),
            "settled_claims_unique": int(isr_stats["settled_claims_unique"]),
            "settled_tickets_total": int(isr_stats["settled_tickets_total"]),
            "judging_inflight_claims": int(isr_stats["judging_inflight_claims"]),
            "bounces_executed": hunt_bounces_total,
            "hunt_packages_total": int(isr_stats["hunt_packages_total"]),
            "hunt_packages_reviewed": int(isr_stats["hunt_packages_reviewed"]),
            "hunt_packages_with_claims": int(isr_stats["hunt_packages_with_claims"]),
            "hunt_packages_clean_no_proposal": int(isr_stats["hunt_packages_clean_no_proposal"]),
            "hunt_packages_unreviewed": int(isr_stats["hunt_packages_unreviewed"]),
            "real_issue": hunt_real,
            "not_an_issue": hunt_no,
            "undetermined": hunt_unk,
            "undetermined_claims": hunt_unk - int(isr_stats["hunt_packages_unreviewed"]),
            "undetermined_unreviewed_packages": int(isr_stats["hunt_packages_unreviewed"]),
            "precision_pct": _precision_pct(hunt_real, hunt_no),
            "blind_only_real_issues": hunt_blind_real,
            "sast_corroborated_real_issues": hunt_sast_real,
            "llm_calls": hunt_calls,
            "hunt_plan_llm_calls": int(llm_counts["hunt_plan"]),
            "input_tokens": int(llm_counts.get("hunt_input_tokens") or 0) or None,
            "output_tokens": int(llm_counts.get("hunt_output_tokens") or 0) or None,
            "calls_per_real_issue": _calls_per_real(hunt_calls, hunt_real),
        },
    }

    total_real = club_real + hunt_real
    total_no = club_no + hunt_no
    total_unk = club_unk + hunt_unk
    total_blind_only_real = club_blind_real + hunt_blind_real
    total_sast_corr_real = club_sast_real + hunt_sast_real
    both_real_pairs = len(matched_club_nums)
    both_rows_total = sum(1 for r in all_rows if r["club_and_hunt_both"])

    json_doc: dict[str, Any] = {
        "schema": HUNT_BLIND_TRACKER_SCHEMA,
        "run_id": run_meta.run_id,
        "dagster_run_id": run_meta.dagster_run_id,
        "profile": run_meta.profile,
        "observed_at": observed_at,
        "stage": downstream.stage,
        "include_inflight": include_inflight,
        "summary": {
            "total_rows": len(all_rows),
            "club_rows": club_total,
            "isr_hunt_rows": hunt_total_rows,
            "isr_hunt_claims": int(isr_stats["claims_total"]),
            "isr_hunt_unreviewed_packages": int(isr_stats["hunt_packages_unreviewed"]),
            "real_issue": total_real,
            "not_an_issue": total_no,
            "undetermined": total_unk,
            "blind_only_real_issues": total_blind_only_real,
            "sast_corroborated_real_issues": total_sast_corr_real,
            "club_and_hunt_both_rows": both_rows_total,
            "club_and_hunt_both_real_issues": both_real_pairs,
            "deduplicated_blind_real_issues": max(0, total_real - both_real_pairs),
            "asvs_mapped": asvs_mapped,
            "asvs_no_exact_link": asvs_no_link,
            "asvs_no_cwe": asvs_no_cwe,
        },
        "lanes": lanes_doc,
        **({"place_gaps": list(downstream.places.gaps)} if downstream.places.gaps else {}),
        "source_digests": {
            "artifacts": dict(sorted(source_digests.items())),
            "asvs_modes": {
                "path": crosswalk.modes_rel_path,
                "sha256": crosswalk.modes_sha256,
            },
        },
        "vulnerabilities": [
            {k: v for k, v in row.items() if k != "asvs_html"}
            for row in all_rows
        ],
    }

    html_text = _render_hunt_blind_html(
        json_doc=json_doc,
        all_rows=all_rows,
        all_asvs_sections=all_asvs_sections,
        crosswalk=crosswalk,
    )
    return json_doc, html_text


def _fmt_pct(val: float | None) -> str:
    return f"{val:.1f}%" if val is not None else "?"


def _fmt_ratio(val: float | None) -> str:
    return f"{val:.2f}" if val is not None else "?"


def _render_lift_cell(row: Mapping[str, Any]) -> str:
    src_pill = f'<span class="src-pill">{esc(row["discovery_source_label"])}</span>'
    if row["sast_overlap"] == LIFT_BLIND_ONLY:
        lift_pill = f'<span class="lift-pill lift-blind">{esc(LIFT_LABELS[LIFT_BLIND_ONLY])}</span>'
        tools_html = ""
    else:
        lift_pill = f'<span class="lift-pill lift-sast">{esc(LIFT_LABELS[LIFT_SAST_CORROBORATED])}</span>'
        chips = "".join(f'<span class="tool-chip">{esc(t)}</span>' for t in row["sast_tools"])
        tools_html = f"<br>{chips}" if chips else ""

    both_html = ""
    if row.get("club_and_hunt_both"):
        peers = row.get("peer_row_numbers") or ()
        links = ", ".join(f'<a href="#vuln-{int(n)}">#{int(n)}</a>' for n in peers[:3])
        suffix = f" ({links})" if links else ""
        both_html = f'<br><span class="lift-pill lift-both">?? Club + ISR Both</span><small>{suffix}</small>'

    return f"{src_pill}<br>{lift_pill}{tools_html}{both_html}"


def _render_vuln_record_details(row: Mapping[str, Any]) -> str:
    actor_lbl = "Proposing Club team" if row["discovery_source"] == SOURCE_CLUB else "ISR Red discovery cell"
    actor_line = f"<strong>{actor_lbl}:</strong> <code>{esc(row['proposing_actor'])}</code>"
    if row.get("reconciliation_id"):
        actor_line += f" &middot; Reconciliation: <code>{esc(row['reconciliation_id'])}</code>"
    if row.get("package_id"):
        actor_line += f"<br><strong>Package:</strong> <code>{esc(row['package_id'])}</code>"

    live_bits: list[str] = [
        f"<strong>Live status:</strong> {esc(row['status_label'])} (<code>{esc(row['live_stage'])}</code>)"
    ]
    if row.get("blue_challenge"):
        b_rat = f" &mdash; {esc(row['blue_rationale'])}" if row.get("blue_rationale") else ""
        live_bits.append(f"<strong>Blue challenge:</strong> <code>{esc(row['blue_challenge'])}</code>{b_rat}")
    if row.get("verifier_stance"):
        ind_tag = (
            "independent"
            if row.get("verifier_independent") is True
            else "non-distinct/gated"
            if row.get("verifier_independent") is False
            else "cell"
        )
        live_bits.append(f"<strong>Independent Verifier:</strong> <code>{esc(row['verifier_stance'])}</code> ({esc(ind_tag)})")
    if row.get("judge_verdict"):
        j_rat = f" &mdash; {esc(row['judge_rationale'])}" if row.get("judge_rationale") else ""
        live_bits.append(f"<strong>Judge verdict:</strong> <code>{esc(row['judge_verdict'])}</code>{j_rat}")
    if row.get("adjudicated_state"):
        dec_suf = f" / {row['deciding_row']}" if row.get("deciding_row") else ""
        live_bits.append(f"<strong>Adjudication:</strong> <code>{esc(row['adjudicated_state'])}{esc(dec_suf)}</code>")
    if row.get("bounces_executed"):
        live_bits.append(f"<strong>Bounces:</strong> <b>{int(row['bounces_executed'])}</b>")
    if row.get("severity"):
        live_bits.append(f"<strong>Severity:</strong> <code>{esc(str(row['severity']).upper())}</code>")
    if row.get("poc_status"):
        live_bits.append(f"<strong>PoC:</strong> <code>{esc(row['poc_status'])}</code>")
    if row.get("remediation"):
        rem_st = row["remediation"].get("validation_status") or row["remediation"].get("plan_status")
        if rem_st:
            live_bits.append(f"<strong>Remediation:</strong> <code>{esc(rem_st)}</code>")

    rat_html = ""
    if row.get("rationale"):
        rat_html = f"<p><strong>Verifier / adjudication rationale:</strong> {esc(row['rationale'])}</p>"

    q_html = ""
    if row.get("question") and row["question"] != row["summary"]:
        q_html = f"<p><strong>Verification question:</strong> {esc(row['question'])}</p>"

    if row["sast_overlap"] == LIFT_BLIND_ONLY:
        sast_check_html = (
            "<p><strong>SAST overlap check:</strong> <code>blind_only</code> &mdash; "
            "0 first-party security SAST / IaC / SCA alerts matched this file, symbol/line window, and weakness family.</p>"
        )
    else:
        rules_str = ", ".join(f"<code>{esc(r)}</code>" for r in row["sast_rules"]) if row["sast_rules"] else "matched family"
        locs_str = ", ".join(f"<code>{esc(l)}</code>" for l in row["sast_locations"])
        tools_str = ", ".join(esc(t) for t in row["sast_tools"])
        sast_check_html = (
            f"<p><strong>SAST overlap check:</strong> <code>sast_corroborated</code> &mdash; "
            f"Corroborated by <b>{tools_str}</b> at {locs_str} ({rules_str}).</p>"
        )

    poc_html = render_poc_details_html(row.get("poc_detail"))
    rem_html = render_remediation_details_html(row.get("remediation"))
    src_html = render_dossier_sources_html(row.get("dossier_sources"))

    id_bits: list[str] = []
    if row.get("proposition_id"):
        id_bits.append(f"Proposition: <code>{esc(row['proposition_id'])}</code>")
    if row.get("claim_id"):
        id_bits.append(f"Claim: <code>{esc(row['claim_id'])}</code>")
    if row.get("finding_package_id"):
        id_bits.append(f"Finding: <code>{esc(row['finding_package_id'])}</code>")
    if row.get("settled_tickets"):
        stop_s = f" ({', '.join(row['stop_reasons'])})" if row.get("stop_reasons") else ""
        id_bits.append(f"Settled tickets: <b>{int(row['settled_tickets'])}</b>{esc(stop_s)}")
    id_bits.extend(esc(remark) for remark in row.get("location_remarks") or ())
    if row.get("gaps"):
        id_bits.append("Recorded gaps: " + esc("; ".join(str(g) for g in row["gaps"][:3])))

    ids_html = f"<p>{'<br>'.join(id_bits)}</p>" if id_bits else ""

    return (
        "<details><summary>Record</summary>"
        f"<p>{actor_line}<br><strong>Cited evidence types:</strong> {esc(row['cited_summary'])}</p>"
        f"<p>{'<br>'.join(live_bits)}</p>"
        f"{rat_html}{q_html}{poc_html}{rem_html}{src_html}{sast_check_html}{ids_html}"
        "</details>"
    )


def _render_hunt_blind_html(
    *,
    json_doc: Mapping[str, Any],
    all_rows: Sequence[Mapping[str, Any]],
    all_asvs_sections: set[str],
    crosswalk: AsvsCrosswalk,
) -> str:
    summary = json_doc["summary"]
    lanes = json_doc["lanes"]
    l_sast = lanes["sast_lead_review"]
    l_club = lanes["independent_hunt_club"]
    l_hunt = lanes["isr_blind_hunt"]

    total = int(summary["total_rows"])
    real_cnt = int(summary["real_issue"])
    dedup_real = int(summary["deduplicated_blind_real_issues"])
    no_cnt = int(summary["not_an_issue"])
    unk_cnt = int(summary["undetermined"])
    blind_only_real = int(summary["blind_only_real_issues"])
    sast_corr_real = int(summary["sast_corroborated_real_issues"])
    both_real = int(summary["club_and_hunt_both_real_issues"])

    run_id = str(json_doc["run_id"])
    profile = str(json_doc.get("profile") or "default")
    stage = str(json_doc.get("stage") or "initialized")
    observed_at = str(json_doc.get("observed_at") or "")
    dagster_str = str(json_doc.get("dagster_run_id") or "unavailable")

    over_limit = f", {l_club['areas_over_limit']} more not checked" if l_club["areas_over_limit"] else ""
    club_sub = (
        f"{l_club['total']} propositions ({l_club['areas_closed']}/{l_club['areas_available']} areas{over_limit})"
        if l_club["available"]
        else "Waiting"
    )
    hunt_sub_parts = [f"{l_hunt['claims_proposed']} claims"]
    if l_hunt["settled_tickets_total"]:
        hunt_sub_parts.append(f"{l_hunt['settled_tickets_total']} settled tickets")
    if l_hunt["hunt_packages_total"]:
        hunt_sub_parts.append(
            f"{l_hunt['hunt_packages_reviewed']}/{l_hunt['hunt_packages_total']} pkgs reviewed"
            + (f", {l_hunt['hunt_packages_unreviewed']} unreviewed" if l_hunt["hunt_packages_unreviewed"] else "")
        )
    hunt_sub = f"{l_hunt['total']} items (" + "; ".join(hunt_sub_parts) + ")" if l_hunt["available"] else "Waiting"

    club_calls_disp = (
        f'<b>{l_club["llm_calls"]}</b><br><small class="muted">{l_club["club_llm_calls"]} Club + {l_club["verifier_llm_calls"]} Verifier</small>'
        if l_club["available"]
        else "0"
    )
    lead_calls_disp = (
        f'<b>{l_sast["llm_calls"]}</b>'
        + (f'<br><small class="muted">+{l_sast["triage_llm_calls"]} triage</small>' if l_sast["triage_llm_calls"] else "")
        + (f'<br><small class="muted">+{l_sast["first_check_llm_calls"]} first check</small>'
           if l_sast.get("first_check_llm_calls") else "")
    )
    hunt_calls_disp = (
        f'<b>{l_hunt["llm_calls"]}</b>'
        + (
            f'<br><small class="muted">+{l_hunt["hunt_plan_llm_calls"]} plan'
            + (" &middot; degraded" if l_hunt["degraded"] else "")
            + "</small>"
            if l_hunt["hunt_plan_llm_calls"] or l_hunt["degraded"]
            else ""
        )
    )

    scorecard_html = "\n".join([
        '<div class="scroll"><table class="scorecard">',
        '<caption class="muted">Side-by-side discovery yield, precision, pure blind lift (0 SAST hits), and LLM call efficiency on this run</caption>',
        "<thead><tr>",
        '<th scope="col">Discovery Engine / Lane</th>',
        '<th scope="col">Total Leads / Claims</th>',
        '<th scope="col" class="num">? Real issue</th>',
        '<th scope="col" class="num">? Not an issue</th>',
        '<th scope="col" class="num">? Undetermined</th>',
        '<th scope="col" class="num">Precision %</th>',
        '<th scope="col" class="num">?? Blind-Only Real</th>',
        '<th scope="col" class="num">LLM Calls</th>',
        '<th scope="col" class="num">Calls / ? Real</th>',
        "</tr></thead><tbody>",
        "<tr>"
        '<td><strong>1. High/Critical SAST, IaC &amp; SCA</strong><br><small class="muted"><code>lead_review</code> (scanner-seeded)</small></td>'
        f'<td><b>{l_sast["total"]}</b> signal leads</td>'
        f'<td class="num"><b>{l_sast["real_issue"]}</b></td>'
        f'<td class="num">{l_sast["not_an_issue"]}</td>'
        f'<td class="num">{l_sast["undetermined"]}</td>'
        f'<td class="num"><b>{_fmt_pct(l_sast["precision_pct"])}</b></td>'
        '<td class="num"><span class="muted">0 (SAST-seeded)</span></td>'
        f'<td class="num">{lead_calls_disp}</td>'
        f'<td class="num"><b>{_fmt_ratio(l_sast["calls_per_real_issue"])}</b></td>'
        "</tr>",
        '<tr class="lane-highlight">'
        '<td><strong>2. Independent Hunt Club</strong><br><small class="muted"><code>job_independent_review_club</code> &rarr; <code>club_verification</code></small></td>'
        f'<td><b>{l_club["total"]}</b><br><small class="muted">{esc(club_sub)}</small></td>'
        f'<td class="num"><b>{l_club["real_issue"]}</b></td>'
        f'<td class="num">{l_club["not_an_issue"]}</td>'
        f'<td class="num">{l_club["undetermined"]}</td>'
        f'<td class="num"><b>{_fmt_pct(l_club["precision_pct"])}</b></td>'
        f'<td class="num"><span class="lift-pill lift-blind">?? {l_club["blind_only_real_issues"]}</span>'
        f'<br><small class="muted">+{l_club["sast_corroborated_real_issues"]} SAST-hit</small></td>'
        f'<td class="num">{club_calls_disp}</td>'
        f'<td class="num"><b>{_fmt_ratio(l_club["calls_per_real_issue"])}</b>'
        f'<br><small class="muted">{_fmt_ratio(l_club["club_only_calls_per_real_issue"])} Club-only</small></td>'
        "</tr>",
        "<tr>"
        '<td><strong>3. Main Inference Blind Hunt</strong><br><small class="muted"><code>ISR hunt_review.teams</code></small></td>'
        f'<td><b>{l_hunt["total"]}</b><br><small class="muted">{esc(hunt_sub)}</small></td>'
        f'<td class="num"><b>{l_hunt["real_issue"]}</b></td>'
        f'<td class="num">{l_hunt["not_an_issue"]}</td>'
        f'<td class="num">{l_hunt["undetermined"]}'
        + (
            f'<br><small class="muted">{l_hunt["undetermined_claims"]} claims + {l_hunt["undetermined_unreviewed_packages"]} pkgs</small>'
            if l_hunt["undetermined_unreviewed_packages"]
            else ""
        )
        + "</td>"
        f'<td class="num"><b>{_fmt_pct(l_hunt["precision_pct"])}</b></td>'
        f'<td class="num"><span class="lift-pill lift-blind">?? {l_hunt["blind_only_real_issues"]}</span>'
        f'<br><small class="muted">+{l_hunt["sast_corroborated_real_issues"]} SAST-hit</small></td>'
        f'<td class="num">{hunt_calls_disp}</td>'
        f'<td class="num"><b>{_fmt_ratio(l_hunt["calls_per_real_issue"])}</b></td>'
        "</tr>",
        "</tbody></table></div>",
    ])

    status_bars = [
        (STATUS_LABELS[STATUS_REAL_ISSUE], real_cnt, "bar-real"),
        (STATUS_LABELS[STATUS_NOT_AN_ISSUE], no_cnt, "bar-no"),
        (STATUS_LABELS[STATUS_UNDETERMINED], unk_cnt, "bar-unk"),
    ]
    lift_bars = [
        ("?? Blind-Only (? Real)", blind_only_real, "bar-real"),
        ("?? Also hit by SAST (? Real)", sast_corr_real, None),
        ("?? Club + ISR Both (? Real pairs)", both_real, None),
        ("Unreviewed hunt packages (?)", int(l_hunt["hunt_packages_unreviewed"]), "bar-unk"),
    ]
    topic_counts = Counter(str(r["topic"]) for r in all_rows)
    topic_bars = [(k, v, None) for k, v in sorted(topic_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]]

    area_counts = Counter(str(r["review_area"]) for r in all_rows)
    status_options = '<option value="">All</option>' + "".join(
        f'<option value="{esc(st)}">{esc(STATUS_LABELS[st])}</option>' for st in STATUS_ORDER
    )
    source_options = (
        '<option value="">All</option>'
        f'<option value="{SOURCE_CLUB}">{esc(SOURCE_LABELS[SOURCE_CLUB])}</option>'
        f'<option value="{SOURCE_ISR_HUNT}">{esc(SOURCE_LABELS[SOURCE_ISR_HUNT])}</option>'
        '<option value="both">?? Found by Both (Club + ISR)</option>'
    )
    lift_options = (
        '<option value="">All</option>'
        f'<option value="{LIFT_BLIND_ONLY}">{esc(LIFT_LABELS[LIFT_BLIND_ONLY])}</option>'
        f'<option value="{LIFT_SAST_CORROBORATED}">{esc(LIFT_LABELS[LIFT_SAST_CORROBORATED])}</option>'
    )
    area_options = '<option value="">All</option>' + "".join(
        f"<option>{esc(a)}</option>" for a in sorted(area_counts)
    )
    topic_options = '<option value="">All</option>' + "".join(
        f"<option>{esc(t)}</option>" for t in sorted(topic_counts)
    )
    asvs_options = render_asvs_select_options(crosswalk, all_asvs_sections)

    tr_lines: list[str] = []
    for row in all_rows:
        rid = int(row["row_number"])
        locs = row["affected_locations"]
        syms = row["affected_symbols"]
        loc_html = (
            "<br>".join(f"<code>{esc(l)}</code>" for l in locs[:2])
            if locs
            else '<span class="muted">scope-level</span>'
        )
        sym_html = f"<br><small><code>{esc(syms[0])}</code></small>" if syms else ""
        cwe_html = (
            f'<br><small>{esc(row["cwe_id"])}</small>'
            if row["cwe_id"]
            else '<br><small class="muted">No CWE</small>'
        )
        status_chips = render_status_chips_html(row.get("poc_status"), row.get("remediation"))
        stage_sub = f'<br><small class="muted"><code>{esc(row["live_stage"])}</code></small>{status_chips}'
        both_attr = "true" if row.get("club_and_hunt_both") else "false"

        tr_lines.append(
            f'<tr id="vuln-{rid}" data-status="{esc(row["status"])}" '
            f'data-source="{esc(row["discovery_source"])}" data-both="{both_attr}" '
            f'data-lift="{esc(row["sast_overlap"])}" data-area="{esc(row["review_area"])}" '
            f'data-topic="{esc(row["topic"])}" data-asvs="{esc(row["asvs_data"])}">'
            f'<td class="num"><a href="#vuln-{rid}">{rid}</a></td>'
            f'<td>{render_status_pill(str(row["status"]))}{stage_sub}</td>'
            f"<td>{_render_lift_cell(row)}</td>"
            f'<td class="area"><strong>{esc(row["review_area"])}</strong><br>{loc_html}{sym_html}</td>'
            f'<td>{esc(row["summary"])}{_render_vuln_record_details(row)}</td>'
            f'<td>{esc(row["topic"])}{cwe_html}</td>'
            f'<td class="asvs-cell">{row["asvs_html"]}</td></tr>'
        )

    digests = json_doc["source_digests"]
    digest_items: list[str] = []
    for rel_name, sha in sorted((digests.get("artifacts") or {}).items()):
        digest_items.append(f"<li><code>{esc(rel_name)}</code><br><code>{esc(sha)}</code></li>")
    modes_info = digests.get("asvs_modes")
    if isinstance(modes_info, Mapping) and modes_info.get("sha256"):
        digest_items.append(
            f'<li><code>{esc(modes_info["path"])}</code><br><code>{esc(modes_info["sha256"])}</code></li>'
        )

    return "\n".join([
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta name="color-scheme" content="light dark"><title>Hunt &amp; Blind Vulnerability Discovery Tracker | {esc(run_id)}</title>',
        "<style>",
        tracker_stylesheet(),
        "</style></head><body><main>",
        f'<header><div class="eyebrow">Scanner-Blind Discovery &amp; Lift Scorecard &middot; {esc(profile)} &middot; Run {esc(run_id)}</div>',
        f"<h1>{real_cnt} verified blind-hunt issues ({blind_only_real} ?? Blind-Only, 0 SAST hits)</h1>",
        f"<p>Side-by-side discovery efficiency and unified vulnerability inventory across the run&rsquo;s two scanner-blind "
        f'AI discovery engines &mdash; <strong>Independent Hunt Club</strong> ({l_club["total"]} propositions) and '
        f'<strong>Main Inference Blind Hunt</strong> (<code>ISR hunt_review.teams</code>: {l_hunt["claims_proposed"]} proposed '
        f'claims + {l_hunt["hunt_packages_unreviewed"]} unreviewed of {l_hunt["hunt_packages_total"]} hunt packages) &mdash; '
        "benchmarked directly against High/Critical SAST, IaC &amp; SCA (<code>lead_review</code>).</p></header>",
        '<div class="stats">'
        f'<div class="stat-real"><strong>{real_cnt}</strong>? Real issues ({dedup_real} unique)</div>'
        f'<div class="stat-real"><strong>?? {blind_only_real}</strong>Blind-Only Real (0 SAST hits)</div>'
        f"<div><strong>?? {sast_corr_real}</strong>SAST-Corroborated Real</div>"
        f"<div><strong>?? {both_real}</strong>Found by Both (Club + ISR)</div>"
        f'<div class="stat-no"><strong>{no_cnt}</strong>{esc(STATUS_LABELS[STATUS_NOT_AN_ISSUE])}</div>'
        f'<div class="stat-unk"><strong>{unk_cnt}</strong>{esc(STATUS_LABELS[STATUS_UNDETERMINED])}</div>'
        "</div>",
        (
            f'<p class="note"><strong>Live blind-discovery &amp; SAST-lift tracker.</strong> Stage: <code>{esc(stage)}</code>. '
            if is_epoch_placeholder(observed_at)
            else f'<p class="note"><strong>Live blind-discovery &amp; SAST-lift tracker.</strong> Observed at {esc(observed_at)} (stage: <code>{esc(stage)}</code>). '
        )
        + "Every scanner-blind finding is cross-referenced by normalized "
        "<code>(file_path, symbol_or_line_window, cwe_family)</code> against first-party SAST, IaC, and SCA security alerts "
        "to separate pure AI blind lift (<code>?? Blind-Only</code>) from static-scanner overlap (<code>?? Also hit by SAST</code>).</p>",
        '<nav><a href="#scorecard">3-Lane Efficiency Scorecard</a> &nbsp;&middot;&nbsp; '
        '<a href="#breakdown">Lift &amp; Topic Breakdown</a> &nbsp;&middot;&nbsp; '
        f'<a href="#inventory">Go to the {total} items</a> &nbsp;&middot;&nbsp; '
        '<a href="#sources">Sources &amp; rules</a></nav>',
        '<h2 id="scorecard">3-Lane Discovery &amp; Efficiency Scorecard</h2>',
        scorecard_html,
        '<h2 id="breakdown">Verification status, blind discovery lift, and vulnerability classes</h2>'
        '<div class="columns">',
        render_bar_column("Blind lanes verification status", status_bars),
        render_bar_column("Blind lift & cross-corroboration", lift_bars),
        render_bar_column("Vulnerability class / topic", topic_bars),
        '</div><h2 id="inventory">Unified Hunt Club &amp; ISR Blind Hunt inventory</h2>',
        "<p>Rows are ordered by verification status (<code>? Real issue</code> &rarr; <code>? Not an issue</code> &rarr; "
        "<code>? Unclear / undetermined</code>), pure blind lift (<code>?? Blind-Only</code> first), and source location. "
        "Unreviewed degraded hunt packages remain explicitly visible under <code>? Unclear / undetermined</code> so coverage "
        "gaps are never hidden. Expand <em>Record</em> on any row for hunter/team provenance, Blue challenge, Independent "
        "Verifier / Judge rationale, SAST overlap details, cited evidence types, and IDs.</p>",
        f'<p><strong>ASVS mapping:</strong> {int(summary["asvs_mapped"])} of {total} items map to an ASVS 5.0.0 control '
        f'area via exact CWE match in <code>asvs-5.0.0-r2/modes.tsv</code>; {int(summary["asvs_no_exact_link"])} have a CWE '
        f'with no exact link and {int(summary["asvs_no_cwe"])} have no CWE assigned.</p>',
        '<div class="filters" id="filters" hidden>'
        '<label>Search<input id="search" type="search" placeholder="Statement, file:line, symbol, CWE, team or ID"></label>',
        f'<label>Status<select id="status">{status_options}</select></label>',
        f'<label>Discovery Source<select id="source">{source_options}</select></label>',
        f'<label>Blind Lift<select id="lift">{lift_options}</select></label>',
        f'<label>Area / Component<select id="area">{area_options}</select></label>',
        f'<label>Topic / Vulnerability Class<select id="topic">{topic_options}</select></label>',
        f'<label>ASVS 5.0.0 control area<select id="asvs">{asvs_options}</select></label>',
        f'<button type="button" id="reset">Reset</button></div><p id="shown" role="status">Showing all {total} items.</p>',
        '<div class="scroll"><table id="inventory-table"><caption class="muted">Unified inventory of Independent Hunt Club propositions, ISR Blind Hunt claims, and unreviewed blind hunt packages</caption>'
        '<thead><tr><th scope="col">#</th><th scope="col">Status</th><th scope="col">Discovery Source &amp; Blind Lift</th>'
        '<th scope="col">Area &amp; Location</th><th scope="col">Vulnerability Summary &amp; Evidence</th>'
        '<th scope="col">Topic / CWE</th><th scope="col">ASVS 5.0.0</th></tr></thead><tbody>',
        *tr_lines,
        '</tbody></table></div><footer><h2 id="sources">Sources and counting rules</h2>',
        f"<p>Application run <code>{esc(run_id)}</code> &middot; Dagster dispatch <code>{esc(dagster_str)}</code> &middot; "
        f"Tracker stage <code>{esc(stage)}</code>.</p>",
        "<p><strong>Precision &amp; efficiency formulas:</strong> Precision = <code>? / (? + ?)</code> over resolved items. "
        "Calls per ? Real Issue = lane LLM turns divided by confirmed/supported <code>? Real issue</code> count. "
        "<code>?? Blind-Only</code> requires zero matching first-party security SAST/IaC/SCA alerts on the normalized "
        "<code>(file_path, symbol_or_line_window, cwe_family)</code> tuple (vendored/test paths, non-scanner prompts, "
        "and stylistic/portability lint rules are excluded).</p>",
        "<details><summary>Published source files and SHA-256 digests</summary><ul>",
        *digest_items,
        "</ul></details></footer></main>",
        "<script>",
        'const $=id=>document.getElementById(id), rows=Array.from(document.querySelectorAll("#inventory-table tbody tr"));',
        f"const TOTAL={total};",
        'function filter(){const query=$("search").value.trim().toLowerCase(),src=$("source").value;let n=0;',
        '  for(const row of rows){const srcOk=!src||(src==="both"?row.dataset.both==="true":row.dataset.source===src);'
        'const keep=srcOk&&["status","lift","area","topic"].every(k=>!$(k).value||row.dataset[k]===$(k).value)'
        '&&(!$("asvs").value||row.dataset.asvs.split("|").includes($("asvs").value))'
        '&&row.textContent.toLowerCase().includes(query);row.hidden=!keep;if(keep)n++;}',
        '  $("shown").textContent=n===TOTAL?`Showing all ${TOTAL} items.`:`Showing ${n} of ${TOTAL} items.`;}',
        '$("filters").hidden=false;for(const k of ["status","source","lift","area","topic","asvs"])$(k).addEventListener("change",filter);',
        '$("search").addEventListener("input",filter);$("reset").addEventListener("click",()=>{for(const k of ["search","status","source","lift","area","topic","asvs"])$(k).value="";filter();});',
        "</script></body></html>",
    ]) + "\n"
