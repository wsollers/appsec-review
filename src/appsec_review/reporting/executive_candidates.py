"""Compact visual Executive Report layouts (Candidate A, Candidate B, Candidate C).

Each candidate projects the gate-certified ``final-report.json`` document (optionally
enriched with certified location, CWE, invariant, and hop metadata from bound dossiers)
into a concise, deterministic :class:`ReportDocument` without raw source code excerpts
or multi-page evidence/gap identifier dumps.
"""
from __future__ import annotations

from collections import Counter, ChainMap
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from appsec_review.review.models import IntegrityError
from appsec_review.review.secret_redaction import redact_prose_for_people

from .code_flow import to_mermaid
from .html import render_html
from .latex import default_template_dir, render_latex
from .model import (
    Bar,
    BarChart,
    Box,
    Bullets,
    Cell,
    Document,
    Field,
    Fields,
    FlowDiagram,
    FlowEdge,
    FlowNode,
    FlowNodeRole,
    Heading,
    Note,
    Para,
    RadarAxis,
    RadarChart,
    RadarLegendRow,
    RadarSeries,
    Stat,
    Stats,
    Table,
    Truncation,
)
from .review_scope import rating_label, short_box
from .tokens import STATUS_TONES, VERDICT_COLOR, BoxKind

ReportDocument = Document

CANDIDATE_IDS: tuple[str, str, str] = ("a", "b", "c")
CANDIDATE_LABELS: Mapping[str, str] = MappingProxyType({
    "a": "Candidate A",
    "b": "Candidate B",
    "c": "Candidate C",
})
CANDIDATE_TITLES: Mapping[str, str] = MappingProxyType({
    "a": "Executive Security Review \u2014 Candidate A",
    "b": "Executive Security Review \u2014 Candidate B",
    "c": "Executive Security Review \u2014 Candidate C",
})
CANDIDATE_SUBTITLES: Mapping[str, str] = MappingProxyType({
    "a": "Compact Posture and Priority Action Brief",
    "b": "Visual Triage and Remediation Matrix",
    "c": "Assurance Funnel and Coverage Summary",
})
CANDIDATE_RENDERER = "appsec-review/executive-candidate/1"

_REDACTED_MARKER_RE = re.compile(r"<redacted:\d+\s*chars>", re.IGNORECASE)
_PREFIXED_SHA_RE = re.compile(r"\b([a-z][a-z0-9_]*)-([0-9a-f]{64})\b", re.IGNORECASE)
_BARE_SHA_RE = re.compile(r"\b([0-9a-f]{64})\b", re.IGNORECASE)

_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "unrated")
_SEVERITY_RANK: Mapping[str, int] = {name: idx for idx, name in enumerate(_SEVERITY_ORDER)}
_SEVERITY_TONE: Mapping[str, str] = {
    "critical": "contradicted",
    "high": "contradicted",
    "medium": "insufficient_evidence",
    "low": "not_exploitable_in_observed_configuration",
    "unrated": "unresolved",
}
_SHIP_BLOCK_RANK: Mapping[str, int] = {
    "ship_blocking": 0,
    "ship_blocking_pending_distinct_verification": 1,
    "decision_pending": 2,
    "needs_verification": 3,
    "not_ship_blocking": 4,
}
_FIX_LABELS: Mapping[str, str] = MappingProxyType({
    "build_checked": "Build-Checked",
    "validated_compile_only": "Build-Checked",
    "static_checked": "Static-Checked",
    "in_memory_patch_and_syntax_verified": "Syntax-Checked",
    "proposal_generated": "Patch Proposed",
    "proposal_only": "Patch Proposed",
    "patch_synthesized": "Patch Proposed",
    "proposed": "Patch Proposed",
    "rejected": "Rejected",
    "inconclusive": "Inconclusive",
    "manual_validation_required": "Manual Validation",
    "manual_design_required": "Manual Design",
    "insufficient_evidence": "Insufficient Evidence",
    "capped": "Capped",
    "not_launched": "Not Launched",
    "pending": "Pending",
})
_FIX_RANK: Mapping[str, int] = MappingProxyType({
    "build_checked": 0,
    "validated_compile_only": 0,
    "static_checked": 1,
    "in_memory_patch_and_syntax_verified": 2,
    "proposal_generated": 3,
    "proposal_only": 3,
    "patch_synthesized": 3,
    "proposed": 3,
})
_POC_VERIFIED_STATES: frozenset[str] = frozenset({
    "compile_verified",
    "compile_only_verified",
    "static_ast_verified",
    "compiled",
    "build_succeeded",
    "succeeded",
    "verified",
})
_POC_DRAFT_STATES: frozenset[str] = frozenset({
    "artifact_generated",
    "generated",
})
_POC_COMPILED_STATES = _POC_VERIFIED_STATES
_POC_LABELS: Mapping[str, str] = MappingProxyType({
    "compile_verified": "Compile-Verified",
    "compile_only_verified": "Compile-Verified",
    "compiled": "Compile-Verified",
    "build_succeeded": "Compile-Verified",
    "static_ast_verified": "AST-Verified",
    "succeeded": "Verified",
    "verified": "Verified",
    "artifact_generated": "Draft (Unverified)",
    "generated": "Draft (Unverified)",
    "compile_failed": "Compile Failed",
    "policy_denied": "Policy Denied",
    "insufficient_evidence": "Insufficient Evidence",
    "not_applicable": "Not Applicable",
    "unsafe_to_attempt": "Unsafe to Attempt",
    "not_available": "Not Run",
    "not_run": "Not Run",
    "none": "Not Run",
})
_ACTIVE_CHAIN_STATUSES: frozenset[str] = frozenset({
    "confirmed",
    "qualified_supported",
    "confirmed_chain",
    "qualified_chain",
})


def normalize_candidate_id(candidate_id: str) -> str:
    """Normalize a candidate identifier to ``'a'``, ``'b'``, or ``'c'``."""
    if not isinstance(candidate_id, str):
        raise ValueError(f"candidate_id must be a string, got {type(candidate_id).__name__}")
    cleaned = candidate_id.strip().lower()
    for prefix in ("executive-report-candidate-", "candidate-", "candidate_", "candidate "):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):].strip()
    if cleaned not in CANDIDATE_IDS:
        raise ValueError(f"unsupported executive candidate {candidate_id!r}; expected one of {CANDIDATE_IDS}")
    return cleaned


def _scrub_text(value: Any, *, max_len: int = 160) -> str:
    if value is None:
        return ""
    raw = " ".join(str(value).replace("\x00", " ").split())
    if not raw:
        return ""
    redacted = redact_prose_for_people(raw, secret_context=False)
    scrubbed = _REDACTED_MARKER_RE.sub("[redacted]", redacted)
    scrubbed = _PREFIXED_SHA_RE.sub(lambda m: f"{m.group(1)}-{m.group(2)[:8]}", scrubbed)
    scrubbed = _BARE_SHA_RE.sub(lambda m: f"{m.group(1)[:12]}", scrubbed)
    scrubbed = " ".join(scrubbed.split())
    if len(scrubbed) > max_len:
        if max_len <= 3:
            return scrubbed[:max_len]
        return scrubbed[: max_len - 3].rstrip() + "..."
    return scrubbed


def _short_id(value: Any, *, fallback: str = "unassigned") -> str:
    if not isinstance(value, str) or not value.strip():
        return fallback
    text = value.strip()
    matched = _PREFIXED_SHA_RE.fullmatch(text)
    if matched:
        return f"{matched.group(1)}-{matched.group(2)[:8]}"
    if _BARE_SHA_RE.fullmatch(text):
        return text[:12]
    return _scrub_text(text, max_len=36) or fallback


def _short_digest(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        return "unavailable"
    text = value.strip()
    return text[:12] if len(text) >= 12 else text


def _short_truncation(omitted_items: Sequence[Any], *, unit: str = "rows") -> Truncation | None:
    if not omitted_items:
        return None
    digest12 = hashlib.sha256(
        "\n".join(repr(item) for item in omitted_items).encode("utf-8")
    ).hexdigest()[:12]
    return Truncation(omitted=len(omitted_items), unit=unit, sha256=digest12)


_LOCATOR_FILE_LINE_RE = re.compile(r"^([A-Za-z0-9_./-]+):(\d+)(?:-\d+)?(?:#.*)?$")


def _parse_locator_path_line(locator: Any) -> tuple[str, int] | None:
    if not isinstance(locator, str) or not locator.strip():
        return None
    raw = locator.strip()
    if "<redacted:" in raw.lower():
        raw = _REDACTED_MARKER_RE.sub("", raw).lstrip(":")
    if ":asr:" in raw:
        prefix = raw.split(":asr:", 1)[0].strip().lstrip("./")
        if prefix and not prefix.startswith("["):
            return (_scrub_text(prefix, max_len=76), 0)
        return None
    base = raw.split("#", 1)[0].split("@", 1)[0].strip().lstrip("./")
    matched = _LOCATOR_FILE_LINE_RE.match(base)
    if matched:
        return (_scrub_text(matched.group(1), max_len=76), int(matched.group(2)))
    if "/" in base or "." in base:
        return (_scrub_text(base, max_len=76), 0)
    return None


def assert_candidate_output_clean(text: str, *, label: str = "executive candidate output") -> None:
    """Fail closed if a redaction-marker token, NUL byte, or raw 64-hex hash survives into rendered output."""
    if "\x00" in text:
        raise IntegrityError(f"{label} contains NUL byte")
    if _REDACTED_MARKER_RE.search(text):
        raise IntegrityError(f"{label} leaked raw redaction marker")
    normalized = text.replace(r"\allowbreak{}", "")
    if _PREFIXED_SHA_RE.search(normalized) or _BARE_SHA_RE.search(normalized):
        raise IntegrityError(f"{label} leaked raw 64-hex digest")


@dataclass(frozen=True, slots=True)
class _SanitizedHop:
    role: FlowNodeRole
    label: str
    location: str
    detail: str


@dataclass(frozen=True, slots=True)
class _SanitizedDossierMeta:
    finding_package_id: str
    claim_id: str
    kind: str
    cwe: str
    security_predicate: str
    locations: tuple[tuple[str, int], ...]
    hops: tuple[_SanitizedHop, ...]
    poc_status: str = ""


@dataclass(frozen=True, slots=True)
class _FindingRow:
    rank: int
    finding_package_id: str
    short_id: str
    claim_id: str
    claim_short_id: str
    title: str
    severity: str
    ship_block_status: str
    lane: str
    cwe: str
    domain: str
    primary_location: str
    files: tuple[str, ...]
    fix_bucket: str
    fix_label: str
    poc_status: str
    poc_compiled: bool
    violated_invariant: str
    qualification_summary: str
    chain_elevated: bool
    hops: tuple[_SanitizedHop, ...]
    severity_floor: str = ""
    rating_not_final: str = ""


def _normalize_hop_role(raw_role: Any, index: int, total: int) -> FlowNodeRole:
    token = str(raw_role or "").strip().lower()
    if token in ("entry", "source", "hop", "guard", "sink", "callee"):
        return token  # type: ignore[return-value]
    if token in ("sanitizer", "validator", "check", "barrier"):
        return "guard"
    if index == 0:
        return "source"
    if index == total - 1:
        return "sink"
    return "hop"


def _extract_sanitized_dossiers(dossiers: Sequence[Any]) -> dict[str, _SanitizedDossierMeta]:
    """Project ONLY non-excerpt location, CWE, invariant, and hop metadata from bound dossiers."""
    by_key: dict[str, _SanitizedDossierMeta] = {}
    for entry in dossiers:
        doc: Mapping[str, Any] | None = None
        kind = "confirmed_finding"
        binding: Mapping[str, Any] = {}
        if hasattr(entry, "document") and isinstance(getattr(entry, "document"), Mapping):
            doc = getattr(entry, "document")
            kind = str(getattr(entry, "kind", "confirmed_finding") or "confirmed_finding")
            raw_finding = getattr(entry, "finding", None)
            if isinstance(raw_finding, Mapping):
                binding = raw_finding
        elif isinstance(entry, Mapping):
            if isinstance(entry.get("document"), Mapping):
                doc = entry["document"]
                kind = str(entry.get("kind", "confirmed_finding") or "confirmed_finding")
                if isinstance(entry.get("finding"), Mapping):
                    binding = entry["finding"]
            else:
                doc = entry
                kind = str(entry.get("kind", "confirmed_finding") or "confirmed_finding")
        if not isinstance(doc, Mapping):
            continue
        doc_finding = doc.get("finding") if isinstance(doc.get("finding"), Mapping) else {}
        f_id = str(binding.get("finding_package_id") or doc_finding.get("finding_package_id") or "")
        c_id = str(binding.get("claim_id") or doc_finding.get("claim_id") or "")
        if not f_id and not c_id:
            continue

        cwe = _scrub_text(doc_finding.get("weakness_cwe") or doc.get("weakness_cwe") or "", max_len=32)
        predicate = _scrub_text(doc_finding.get("security_predicate") or doc.get("security_predicate") or "", max_len=120)

        # Never read raw source code excerpts; fall back to structured path:line locators only when sources=[]
        locs: list[tuple[str, int]] = []
        raw_sources = doc.get("sources")
        if isinstance(raw_sources, Sequence) and not isinstance(raw_sources, (str, bytes)):
            for src in raw_sources:
                if not isinstance(src, Mapping):
                    continue
                src_path = _scrub_text(src.get("path") or src.get("file_path") or "", max_len=96)
                if not src_path:
                    continue
                line_val = src.get("start_line", src.get("line", 0))
                line_num = int(line_val) if isinstance(line_val, int) and not isinstance(line_val, bool) and line_val > 0 else 0
                pair = (src_path, line_num)
                if pair not in locs:
                    locs.append(pair)
        if not locs:
            raw_rems = doc.get("remediation")
            if isinstance(raw_rems, Sequence) and not isinstance(raw_rems, (str, bytes)):
                for rem_entry in raw_rems:
                    if not isinstance(rem_entry, Mapping) or not isinstance(rem_entry.get("patch"), Mapping):
                        continue
                    for pfile in rem_entry["patch"].get("files") or ():
                        if isinstance(pfile, Mapping) and pfile.get("path"):
                            p_clean = _scrub_text(pfile["path"], max_len=96)
                            if p_clean and (p_clean, 0) not in locs:
                                locs.append((p_clean, 0))
            raw_evs = doc.get("evidence")
            if isinstance(raw_evs, Sequence) and not isinstance(raw_evs, (str, bytes)):
                file_ev_locs: list[tuple[str, int]] = []
                art_ev_locs: list[tuple[str, int]] = []
                for ev in raw_evs:
                    if not isinstance(ev, Mapping):
                        continue
                    ekind = str(ev.get("entity_kind") or "")
                    if ekind and ekind not in {
                        "source_span", "sink_site", "call_site", "ast_node", "symbol",
                        "source_file", "compile_unit", "executable", "build_action", "object_file",
                    }:
                        continue
                    parsed = _parse_locator_path_line(ev.get("locator"))
                    if parsed is None:
                        continue
                    if parsed[1] > 0 or "." in parsed[0].rsplit("/", 1)[-1]:
                        if parsed not in file_ev_locs:
                            file_ev_locs.append(parsed)
                    elif parsed not in art_ev_locs:
                        art_ev_locs.append(parsed)
                for pair in (file_ev_locs or art_ev_locs):
                    if pair not in locs:
                        locs.append(pair)

        hops: list[_SanitizedHop] = []
        raw_hops = doc.get("finding_path_rows")
        if isinstance(raw_hops, Sequence) and not isinstance(raw_hops, (str, bytes)):
            valid_rows = [r for r in raw_hops if isinstance(r, Mapping)][:5]
            total = len(valid_rows)
            for idx, hop in enumerate(valid_rows):
                raw_stage = str(hop.get("stage") or "")
                stage_role = raw_stage.split(".", 1)[-1].strip() if "." in raw_stage else raw_stage
                role = _normalize_hop_role(hop.get("role") or hop.get("kind") or hop.get("step_kind") or stage_role, idx, total)
                assessment = str(hop.get("assessment") or "")
                fn_from_assess = ""
                loc_from_assess = ""
                if " at " in assessment:
                    head_part, tail_part = assessment.split(" at ", 1)
                    fn_from_assess = head_part.strip()
                    loc_from_assess = tail_part.split(";", 1)[0].strip()
                fn_name = _scrub_text(hop.get("function") or hop.get("symbol") or hop.get("label") or fn_from_assess or "", max_len=48)
                hop_path = _scrub_text(hop.get("file_path") or hop.get("path") or loc_from_assess or "", max_len=72)
                hop_line_raw = hop.get("line", hop.get("start_line", 0))
                hop_line = int(hop_line_raw) if isinstance(hop_line_raw, int) and not isinstance(hop_line_raw, bool) and hop_line_raw > 0 else 0
                loc_str = f"{hop_path}:{hop_line}" if hop_path and hop_line and ":" not in hop_path else (hop_path or "bound-step")
                label = fn_name or f"{role.capitalize()} Step {idx + 1}"
                detail = _scrub_text(hop.get("references") or f"Certified {role} step", max_len=56)
                hops.append(_SanitizedHop(role=role, label=label, location=loc_str, detail=detail))

        raw_doc_poc = doc.get("poc")
        doc_poc_status = ""
        if isinstance(raw_doc_poc, Mapping) and isinstance(raw_doc_poc.get("status"), str):
            doc_poc_status = raw_doc_poc["status"].strip()
        elif isinstance(raw_doc_poc, str):
            doc_poc_status = raw_doc_poc.strip()

        meta = _SanitizedDossierMeta(
            finding_package_id=f_id,
            claim_id=c_id,
            kind=kind,
            cwe=cwe,
            security_predicate=predicate,
            locations=tuple(locs),
            hops=tuple(hops),
            poc_status=doc_poc_status,
        )
        for key in (f_id, c_id):
            if not key:
                continue
            existing = by_key.get(key)
            if existing is None or (existing.kind != "confirmed_finding" and kind == "confirmed_finding"):
                by_key[key] = meta
    return by_key


def _normalize_severity(raw: Any) -> str:
    if isinstance(raw, str):
        lowered = raw.strip().lower()
        if lowered in _SEVERITY_RANK:
            return lowered
    return "unrated"


def _fix_rank(raw_status: str) -> int:
    return _FIX_RANK.get(raw_status.strip().lower(), 4)


def _classify_fix(validation_status: str, planning_status: str, inline_status: str) -> tuple[str, str, int]:
    chosen = validation_status or inline_status or planning_status or "pending"
    lowered = chosen.strip().lower()
    rank = _fix_rank(lowered)
    if lowered in ("build_checked", "validated_compile_only"):
        return "build_checked", _FIX_LABELS["build_checked"], rank
    if lowered in ("static_checked", "in_memory_patch_and_syntax_verified"):
        return "static_checked", _FIX_LABELS[lowered], rank
    if lowered in ("proposal_generated", "proposal_only", "patch_synthesized", "proposed"):
        return "proposed", _FIX_LABELS[lowered], rank
    if lowered in ("rejected", "inconclusive"):
        return "rejected_or_unchecked", _FIX_LABELS.get(lowered, lowered.replace("_", " ").title()), rank
    label = _FIX_LABELS.get(lowered, _scrub_text(lowered.replace("_", " ").title(), max_len=28) or "Pending")
    return "pending", label, rank


def _classify_poc(poc_raw: str) -> tuple[bool, str]:
    lowered = poc_raw.strip().lower()
    if not lowered:
        return False, "Not Run"
    verified = lowered in _POC_VERIFIED_STATES
    if lowered in _POC_LABELS:
        return verified, _POC_LABELS[lowered]
    return verified, _scrub_text(lowered.replace("_", " ").title(), max_len=28) or "Not Run"


def _format_location(path: str, line: int) -> str:
    return f"{path}:{line}" if line > 0 else path


def _extract_finding_locations(
    finding: Mapping[str, Any],
    dossier_meta: _SanitizedDossierMeta | None,
) -> tuple[str, tuple[str, ...]]:
    files: list[str] = []
    primary = ""

    raw_primary = finding.get("primary_location")
    if isinstance(raw_primary, str) and raw_primary.strip():
        primary = _scrub_text(raw_primary, max_len=84)
        file_part = primary.split(":", 1)[0].strip()
        if file_part:
            files.append(file_part)
    elif isinstance(raw_primary, Mapping):
        p_path = _scrub_text(raw_primary.get("path") or raw_primary.get("file") or "", max_len=76)
        p_line = raw_primary.get("line", raw_primary.get("start_line", 0))
        line_no = int(p_line) if isinstance(p_line, int) and not isinstance(p_line, bool) and p_line > 0 else 0
        if p_path:
            primary = _format_location(p_path, line_no)
            files.append(p_path)

    raw_locs = finding.get("locations")
    if isinstance(raw_locs, Sequence) and not isinstance(raw_locs, (str, bytes)):
        for loc in raw_locs:
            if isinstance(loc, str) and loc.strip():
                cleaned = _scrub_text(loc, max_len=84)
                if not primary:
                    primary = cleaned
                f_part = cleaned.split(":", 1)[0].strip()
                if f_part and f_part not in files:
                    files.append(f_part)
            elif isinstance(loc, Mapping):
                l_path = _scrub_text(loc.get("path") or loc.get("file") or "", max_len=76)
                l_line = loc.get("line", loc.get("start_line", 0))
                line_no = int(l_line) if isinstance(l_line, int) and not isinstance(l_line, bool) and l_line > 0 else 0
                if l_path:
                    formatted = _format_location(l_path, line_no)
                    if not primary:
                        primary = formatted
                    if l_path not in files:
                        files.append(l_path)

    if dossier_meta is not None:
        for d_path, d_line in dossier_meta.locations:
            if not primary:
                primary = _format_location(d_path, d_line)
            if d_path not in files:
                files.append(d_path)

    if not primary:
        primary = "gate-certified-package"
    return primary, tuple(files)


def _sev_badge_label(row: _FindingRow) -> str:
    if row.severity == "unrated" and row.severity_floor:
        return f"UNRATED (floor: {row.severity_floor.upper()})"
    return row.severity.upper()


def _severity_cell(row: _FindingRow, text: str = "") -> Cell:
    """The severity as a badge, or as text if it isn't final: a badge would hide the text of its cell."""
    if row.rating_not_final:
        return Cell(" ".join(part for part in (text, row.rating_not_final) if part))
    return Cell(text, mono=bool(text), badge=_SEVERITY_TONE.get(row.severity), badge_label=_sev_badge_label(row))


def _extract_findings(
    final_report: Mapping[str, Any],
    dossiers: Sequence[Any],
    *,
    claim_metadata: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[_FindingRow, ...]:
    dossier_map = _extract_sanitized_dossiers(dossiers)

    planning_by_key: dict[str, str] = {}
    for row in (final_report.get("remediation_planning") or {}).get("items") or ():
        if isinstance(row, Mapping):
            binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
            status = str(row.get("status") or "")
            for k in (
                binding.get("finding_package_id"),
                binding.get("claim_id"),
                row.get("finding_package_id"),
                row.get("claim_id"),
            ):
                if isinstance(k, str) and k and status:
                    planning_by_key[k] = status

    validation_by_key: dict[str, str] = {}
    for sec_key in ("remediation_validation", "remediation"):
        sec_obj = final_report.get(sec_key)
        if not isinstance(sec_obj, Mapping):
            continue
        for row in sec_obj.get("items") or ():
            if isinstance(row, Mapping):
                binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
                status = str(row.get("status") or "")
                for k in (
                    binding.get("finding_package_id"),
                    binding.get("claim_id"),
                    row.get("finding_package_id"),
                    row.get("claim_id"),
                ):
                    if isinstance(k, str) and k and status and k not in validation_by_key:
                        validation_by_key[k] = status

    roadmap_by_key: dict[str, Mapping[str, Any]] = {}
    for row in final_report.get("remediation_roadmap") or ():
        if isinstance(row, Mapping):
            for k in (row.get("finding_package_id"), row.get("claim_id")):
                if isinstance(k, str) and k:
                    roadmap_by_key[k] = row

    poc_by_key: dict[str, str] = {}
    for sec_key in ("poc_outcomes", "poc"):
        sec_obj = final_report.get(sec_key)
        if not isinstance(sec_obj, Mapping):
            continue
        for row in sec_obj.get("items") or ():
            if isinstance(row, Mapping):
                binding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
                status = str(row.get("status") or "")
                for k in (
                    binding.get("finding_package_id"),
                    binding.get("claim_id"),
                    row.get("finding_package_id"),
                    row.get("claim_id"),
                ):
                    if isinstance(k, str) and k and status and k not in poc_by_key:
                        poc_by_key[k] = status

    domain_by_key: dict[str, str] = {}
    chain_elevated_keys: set[str] = set()
    for card in final_report.get("attack_chain_cards") or ():
        if not isinstance(card, Mapping):
            continue
        for step in card.get("steps") or ():
            if not isinstance(step, Mapping):
                continue
            dom = _scrub_text(step.get("domain_id") or "", max_len=36)
            for k in (step.get("finding_package_id"), step.get("claim_id")):
                if isinstance(k, str) and k:
                    chain_elevated_keys.add(k)
                    if dom and k not in domain_by_key:
                        domain_by_key[k] = dom
    chains_sec = final_report.get("attack_chains")
    if isinstance(chains_sec, Mapping):
        for ch in chains_sec.get("items") or ():
            if isinstance(ch, Mapping) and str(ch.get("status") or "") in _ACTIVE_CHAIN_STATUSES:
                for cid in ch.get("component_claim_ids") or ():
                    if isinstance(cid, str) and cid:
                        chain_elevated_keys.add(cid)

    raw_findings = [f for f in (final_report.get("findings") or ()) if isinstance(f, Mapping)]
    staged: list[tuple[tuple[int, int, int, int, int, str, str], dict[str, Any]]] = []
    for raw_idx, item in enumerate(raw_findings, start=1):
        f_id = str(item.get("finding_package_id") or f"finding-{raw_idx:04d}")
        c_id = str(item.get("claim_id") or f"claim-{raw_idx:04d}")
        d_meta = dossier_map.get(f_id) or dossier_map.get(c_id)
        roadmap = roadmap_by_key.get(f_id) or roadmap_by_key.get(c_id) or {}

        ship_block = item.get("ship_block") if isinstance(item.get("ship_block"), Mapping) else {}
        sev = _normalize_severity(
            ship_block.get("technical_severity")
            or roadmap.get("technical_severity")
            or roadmap.get("severity")
            or item.get("technical_severity")
            or item.get("severity")
        )
        raw_sb = str(ship_block.get("status") or roadmap.get("ship_block_status") or "not_ship_blocking").strip()
        sb_status = _scrub_text(raw_sb, max_len=44)
        lane = _scrub_text(item.get("lane") or "lead", max_len=16)

        cmeta_map = claim_metadata or {}
        cmeta = cmeta_map.get(f_id) or cmeta_map.get(c_id) or {}
        sev_floor_raw = ship_block.get("technical_severity_floor")
        sev_floor = (
            _scrub_text(sev_floor_raw, max_len=16).lower()
            if isinstance(sev_floor_raw, str) and sev_floor_raw.strip()
            else ""
        )

        cwe_raw = item.get("cwe") or item.get("weakness_cwe") or (d_meta.cwe if d_meta else "") or cmeta.get("weakness_cwe")
        cwe = _scrub_text(cwe_raw, max_len=28) or "CWE-unmapped"

        domain_raw = (
            item.get("domain_id")
            or item.get("domain")
            or item.get("security_domain")
            or roadmap.get("domain_id")
            or domain_by_key.get(f_id)
            or domain_by_key.get(c_id)
            or ""
        )
        domain = _scrub_text(domain_raw, max_len=36) or "general"

        loc_item: Mapping[str, Any] = item
        if not item.get("primary_location") and not item.get("locations") and (cmeta.get("primary_location") or cmeta.get("locations")):
            loc_item = ChainMap(
                {
                    k: cmeta[k]
                    for k in ("primary_location", "locations")
                    if k in cmeta
                },
                item,
            )
        primary_loc, file_list = _extract_finding_locations(loc_item, d_meta)

        inline_rem = ""
        if isinstance(item.get("remediation"), Mapping):
            inline_rem = str(item["remediation"].get("status") or "")
        elif isinstance(item.get("remediation_status"), str):
            inline_rem = item["remediation_status"]
        roadmap_val = str(roadmap.get("validation_status") or roadmap.get("remediation_tier") or "")
        val_status = validation_by_key.get(f_id) or validation_by_key.get(c_id) or inline_rem or roadmap_val
        plan_status = planning_by_key.get(f_id) or planning_by_key.get(c_id) or str(roadmap.get("planning_status") or "")
        fix_bucket, fix_label, fix_rank = _classify_fix(val_status, plan_status, inline_rem)

        poc_field = item.get("poc")
        poc_raw = ""
        if isinstance(poc_field, Mapping):
            poc_raw = str(poc_field.get("status") or "")
        elif isinstance(poc_field, str):
            poc_raw = poc_field
        roadmap_poc = roadmap.get("poc_posture") if isinstance(roadmap.get("poc_posture"), Mapping) else {}
        if not poc_raw:
            poc_raw = (
                poc_by_key.get(f_id)
                or poc_by_key.get(c_id)
                or (d_meta.poc_status if d_meta and d_meta.poc_status else "")
                or str(roadmap_poc.get("status") or roadmap.get("poc_status") or "not_run")
            )
        poc_compiled, poc_clean = _classify_poc(poc_raw)

        inv_raw = item.get("violated_invariant") or (d_meta.security_predicate if d_meta else "")
        if inv_raw:
            violated_invariant = _scrub_text(inv_raw, max_len=104)
        else:
            missing_preds = [str(p) for p in (item.get("missing_predicates") or ()) if p]
            if missing_preds:
                violated_invariant = _scrub_text(
                    f"Confirmed {lane}-lane defect; unresolved predicates: {', '.join(missing_preds[:2])}",
                    max_len=104,
                )
            else:
                violated_invariant = _scrub_text(
                    f"Confirmed {lane}-lane defect ({cwe}); all required security predicates satisfied",
                    max_len=104,
                )

        direct_cnt = len(item.get("direct_evidence") or ())
        assessed_cnt = len(item.get("analyst_assessed_evidence") or ())
        indep = item.get("independence") if isinstance(item.get("independence"), Mapping) else {}
        indep_tag = "distinct-verifier" if indep.get("verifier_model_distinct") else (
            "independent" if indep.get("independent") else "single-lane"
        )
        qual_summary = f"{direct_cnt} direct, {assessed_cnt} assessed ({indep_tag})"

        chain_flag = (
            bool(item.get("attack_chains"))
            or (f_id in chain_elevated_keys)
            or (c_id in chain_elevated_keys)
            or bool(roadmap.get("chain_participating"))
        )
        hops = d_meta.hops if d_meta is not None else ()

        sort_key = (
            _SEVERITY_RANK.get(sev, 99),
            _SHIP_BLOCK_RANK.get(raw_sb, 99),
            0 if chain_flag else 1,
            0 if poc_compiled else 1,
            fix_rank,
            f_id,
            c_id,
        )
        staged.append((
            sort_key,
            {
                "finding_package_id": f_id,
                "short_id": _short_id(f_id),
                "claim_id": c_id,
                "claim_short_id": _short_id(c_id),
                "raw_title": item.get("title"),
                "severity": sev,
                "ship_block_status": sb_status,
                "lane": lane,
                "cwe": cwe,
                "domain": domain,
                "primary_location": primary_loc,
                "files": file_list,
                "fix_bucket": fix_bucket,
                "fix_label": fix_label,
                "poc_status": poc_clean,
                "poc_compiled": poc_compiled,
                "violated_invariant": violated_invariant,
                "qualification_summary": qual_summary,
                "chain_elevated": chain_flag,
                "hops": hops,
                "severity_floor": sev_floor,
                "rating_not_final": rating_label(item) if sev == "unrated" else "",
            },
        ))

    staged.sort(key=lambda pair: pair[0])
    rows: list[_FindingRow] = []
    for idx, (_key, fields) in enumerate(staged, start=1):
        raw_title = fields.pop("raw_title")
        rows.append(_FindingRow(
            rank=idx,
            title=_scrub_text(raw_title or f"Confirmed Defect {idx}", max_len=88),
            **fields,
        ))
    return tuple(rows)


def _build_finding_flow_diagram(row: _FindingRow, *, index_prefix: str) -> FlowDiagram:
    """Build a concise 4-node linear FlowDiagram from certified hops or finding metadata."""
    if len(row.hops) >= 2:
        nodes_list: list[FlowNode] = []
        edges_list: list[FlowEdge] = []
        for idx, hop in enumerate(row.hops[:5], start=1):
            node_id = f"{index_prefix}_n{idx}"
            nodes_list.append(FlowNode(
                node_id=node_id,
                label=hop.label,
                role=hop.role,
                location=hop.location,
                detail=hop.detail,
            ))
            if idx > 1:
                edges_list.append(FlowEdge(
                    source=f"{index_prefix}_n{idx - 1}",
                    target=node_id,
                    label=f"hop {idx - 1}",
                ))
        return FlowDiagram(
            nodes=tuple(nodes_list),
            edges=tuple(edges_list),
            lane_badge=f"{row.lane.upper()} | {row.severity.upper()}",
            caption=f"{row.short_id}: {row.title} ({row.cwe}) -> {row.fix_label}",
            orientation="LR",
        )

    n1 = f"{index_prefix}_n1"
    n2 = f"{index_prefix}_n2"
    n3 = f"{index_prefix}_n3"
    n4 = f"{index_prefix}_n4"
    nodes = (
        FlowNode(
            node_id=n1,
            label="Primary Defect Site",
            role="source",
            location=row.primary_location,
            detail=f"Confirmed {row.lane}-lane locus",
        ),
        FlowNode(
            node_id=n2,
            label=row.cwe,
            role="hop",
            location=row.short_id,
            detail=_scrub_text(row.title, max_len=64),
        ),
        FlowNode(
            node_id=n3,
            label="Violated Invariant",
            role="sink",
            location=row.severity.upper(),
            detail=_scrub_text(row.violated_invariant, max_len=68),
        ),
        FlowNode(
            node_id=n4,
            label=f"Remedy: {row.fix_label}",
            role="guard",
            location=f"PoC: {row.poc_status}",
            detail=row.ship_block_status.replace("_", " "),
        ),
    )
    edges = (
        FlowEdge(source=n1, target=n2, label="exhibits"),
        FlowEdge(source=n2, target=n3, label="violates"),
        FlowEdge(source=n3, target=n4, label="mitigation"),
    )
    return FlowDiagram(
        nodes=nodes,
        edges=edges,
        lane_badge=f"{row.lane.upper()} | {row.severity.upper()}",
        caption=f"{row.short_id} ({row.severity.upper()}): {row.title}",
        orientation="LR",
    )


def _severity_bar_chart(rows: Sequence[_FindingRow], *, title: str) -> BarChart:
    counts = Counter(r.severity for r in rows)
    bars: list[Bar] = []
    for sev in _SEVERITY_ORDER:
        cnt = counts.get(sev, 0)
        if cnt == 0 and sev == "unrated":
            continue
        bars.append(Bar(
            label=sev.capitalize(),
            value=float(cnt),
            display=f"{cnt} finding{'s' if cnt != 1 else ''}",
            tone=_SEVERITY_TONE.get(sev, "neutral"),
        ))
    if not bars:
        bars.append(Bar(label="Confirmed", value=0.0, display="0 findings", tone="supported"))
    return BarChart(
        title=title,
        unit="confirmed findings",
        bars=tuple(bars),
        caption="Gate-certified confirmed findings grouped by technical severity.",
    )


def _domain_posture_chart(
    final_report: Mapping[str, Any],
    rows: Sequence[_FindingRow],
) -> RadarChart | BarChart:
    """Build a RadarChart when >=3 security domains have scores, else a compact HorizontalBar."""
    raw_domains = final_report.get("domain_posture") or final_report.get("security_domains")
    parsed_axes: list[RadarAxis] = []
    parsed_vals: list[float | None] = []
    parsed_disp: list[str] = []
    legend_rows: list[RadarLegendRow] = []

    rt_defect_counts: list[int] = []
    radar_tracker = final_report.get("radar_tracker")
    if isinstance(radar_tracker, Mapping) and not raw_domains:
        rt_axes = radar_tracker.get("axes")
        if isinstance(rt_axes, Sequence) and not isinstance(rt_axes, (str, bytes)):
            seen_rt: set[str] = set()
            for idx, entry in enumerate(rt_axes):
                if not isinstance(entry, Mapping) or len(parsed_axes) >= 12:
                    continue
                label = _scrub_text(entry.get("label") or entry.get("domain_id") or f"Domain {idx + 1}", max_len=24)
                key = re.sub(r"[^a-zA-Z0-9_]+", "_", str(entry.get("key") or entry.get("domain_id") or label)).strip("_") or f"d{idx}"
                if key in seen_rt:
                    key = f"{key}_{idx}"
                seen_rt.add(key)
                series_map = entry.get("series") if isinstance(entry.get("series"), Mapping) else {}
                vc = series_map.get("verified_coverage") if isinstance(series_map.get("verified_coverage"), Mapping) else {}
                chc = series_map.get("confirmed_high_critical") if isinstance(series_map.get("confirmed_high_critical"), Mapping) else {}
                raw_score = vc.get("score")
                if raw_score is None:
                    for flat_key in ("posture_score", "score", "verified_coverage"):
                        cand_val = entry.get(flat_key)
                        if isinstance(cand_val, (int, float)) and not isinstance(cand_val, bool):
                            raw_score = cand_val
                            break
                if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
                    norm = float(raw_score) / 100.0 if float(raw_score) > 1.0 else float(raw_score)
                    clamped = max(0.0, min(1.0, norm))
                    parsed_vals.append(clamped)
                    parsed_disp.append(f"{round(clamped * 100)}%")
                else:
                    parsed_vals.append(None)
                    parsed_disp.append("N/A")
                def_cnt_raw = chc.get("all_confirmed_count", chc.get("raw_count", entry.get("confirmed_findings", 0)))
                def_cnt = int(def_cnt_raw) if isinstance(def_cnt_raw, int) and not isinstance(def_cnt_raw, bool) and def_cnt_raw >= 0 else 0
                rt_defect_counts.append(def_cnt)
                parsed_axes.append(RadarAxis(label=label, key=key))
                legend_rows.append(RadarLegendRow(
                    kind="axis",
                    key=key,
                    label=label,
                    meaning=_scrub_text(entry.get("coverage_status") or f"Verified coverage for {label}", max_len=64),
                ))

    if isinstance(raw_domains, Sequence) and not isinstance(raw_domains, (str, bytes)):
        seen_keys: set[str] = set()
        for idx, entry in enumerate(raw_domains):
            if not isinstance(entry, Mapping) or len(parsed_axes) >= 8:
                continue
            label = _scrub_text(entry.get("label") or entry.get("domain_id") or f"Domain {idx + 1}", max_len=24)
            key = re.sub(r"[^a-z0-9_]+", "_", str(entry.get("domain_id") or label).lower()).strip("_") or f"d{idx}"
            if key in seen_keys:
                key = f"{key}_{idx}"
            seen_keys.add(key)
            raw_score = entry.get("score")
            if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
                clamped = max(0.0, min(1.0, float(raw_score)))
                parsed_vals.append(clamped)
                parsed_disp.append(f"{round(clamped * 100)}%")
            else:
                parsed_vals.append(None)
                parsed_disp.append("N/A")
            parsed_axes.append(RadarAxis(label=label, key=key))
            legend_rows.append(RadarLegendRow(
                kind="axis",
                key=key,
                label=label,
                meaning=_scrub_text(entry.get("summary") or f"Observed posture for {label}", max_len=64),
            ))

    if len(parsed_axes) >= 3 and any(v is not None for v in parsed_vals):
        return RadarChart(
            title="Security Domain Posture",
            axes=tuple(parsed_axes),
            series=(
                RadarSeries(
                    label="Observed Posture",
                    tone="supported",
                    values=tuple(parsed_vals),
                    displays=tuple(parsed_disp),
                ),
            ),
            scale_note="Normalized [0.0, 1.0] domain posture; unmeasured axes remain N/A.",
            caption="Domain-level posture derived from gate-certified review signals.",
            legend=tuple(legend_rows[:6]),
        )

    if len(parsed_axes) >= 3 and len(rt_defect_counts) == len(parsed_axes):
        max_rt_cnt = max(rt_defect_counts, default=0)
        defect_vals = tuple(
            round(cnt / max_rt_cnt, 4) if max_rt_cnt > 0 else 0.0
            for cnt in rt_defect_counts
        )
        defect_disps = tuple(
            f"{cnt} confirmed (Unverified Coverage)"
            for cnt in rt_defect_counts
        )
        return RadarChart(
            title="Confirmed Defects by Security Domain (Unverified Coverage)",
            axes=tuple(parsed_axes),
            series=(
                RadarSeries(
                    label="Confirmed Defects (Unverified Coverage)",
                    tone="contradicted" if max_rt_cnt > 0 else "insufficient_evidence",
                    values=defect_vals,
                    displays=defect_disps,
                ),
            ),
            scale_note="Normalized [0.0, 1.0] confirmed defect count; verified coverage is N/A (Unverified Coverage ? zero findings never establish cleanliness).",
            caption="12-axis security domain defect distribution; unmeasured coverage remains an explicit coverage gap.",
            legend=tuple(legend_rows[:6]),
        )

    bucket_counts: Counter[str] = Counter()
    for r in rows:
        key_label = r.domain if r.domain != "general" else r.cwe
        bucket_counts[key_label] += 1

    bars = tuple(
        Bar(
            label=_scrub_text(lbl, max_len=28),
            value=float(cnt),
            display=f"{cnt} finding{'s' if cnt != 1 else ''}",
            tone="contradicted" if cnt > 1 else "insufficient_evidence",
        )
        for lbl, cnt in sorted(bucket_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
    ) or (
        Bar(label="No Confirmed Weaknesses", value=0.0, display="0 findings", tone="supported"),
    )
    return BarChart(
        title="Weakness Category Breakdown",
        unit="confirmed findings",
        bars=bars,
        caption="Confirmed defect concentration by weakness category.",
    )


@dataclass(frozen=True, slots=True)
class _ReportMeta:
    run_id: str
    snapshot_head: str
    gate_verdict: str
    confirmed_cnt: int
    backlog_cnt: int
    withheld_cnt: int
    total_packages: int
    backlog_items: tuple[Mapping[str, Any], ...]


def _extract_report_meta(
    final_report: Mapping[str, Any],
    rows: Sequence[_FindingRow],
    *,
    ledger_head: str | None = None,
) -> _ReportMeta:
    run_id = _scrub_text(
        final_report.get("run_id") or final_report.get("application_run_id") or "unknown-run",
        max_len=64,
    ) or "unknown-run"
    prov = final_report.get("provenance") if isinstance(final_report.get("provenance"), Mapping) else {}
    snapshot_head = _short_digest(
        ledger_head or prov.get("ledger_head_sha256") or final_report.get("target_snapshot_sha256") or "unavailable"
    )
    status_map = final_report.get("status") if isinstance(final_report.get("status"), Mapping) else {}
    gate_verdict = _scrub_text(
        status_map.get("publication") or final_report.get("gate_terminal_status") or "COMPLETED",
        max_len=36,
    ) or "COMPLETED"
    raw_backlog_seq = (
        final_report.get("verification_backlog")
        if final_report.get("verification_backlog") is not None
        else (final_report.get("backlog") or ())
    )
    backlog_items = tuple(b for b in raw_backlog_seq if isinstance(b, Mapping))
    summary = final_report.get("summary") if isinstance(final_report.get("summary"), Mapping) else {}
    pkg_counts = summary.get("package_counts") if isinstance(summary.get("package_counts"), Mapping) else {}

    if "publishable" in pkg_counts:
        confirmed_cnt = int(pkg_counts.get("publishable") or 0)
    else:
        confirmed_cnt = int(summary.get("confirmed_finding_count", len(rows)) or 0)
    if "verification_backlog" in pkg_counts:
        backlog_cnt = int(pkg_counts.get("verification_backlog") or 0)
    else:
        backlog_cnt = int(summary.get("supported_backlog_count", len(backlog_items)) or 0)
    if "withheld" in pkg_counts:
        withheld_cnt = int(pkg_counts.get("withheld") or 0)
    else:
        withheld_cnt = int(summary.get("withheld_count", len(final_report.get("withheld") or ())) or 0)
    if "total" in pkg_counts:
        total_packages = int(pkg_counts.get("total") or 0)
    else:
        total_packages = int(summary.get("total_finding_packages", confirmed_cnt + backlog_cnt + withheld_cnt) or 0)

    return _ReportMeta(
        run_id=run_id,
        snapshot_head=snapshot_head,
        gate_verdict=gate_verdict,
        confirmed_cnt=confirmed_cnt,
        backlog_cnt=backlog_cnt,
        withheld_cnt=withheld_cnt,
        total_packages=total_packages,
        backlog_items=backlog_items,
    )


def _summarize_gaps_with_cut(
    final_report: Mapping[str, Any],
) -> tuple[int, tuple[tuple[str, str, int, str], ...], Truncation | None]:
    """Group named gaps by (source, category), preserving limitation counts and prioritizing producer/ledger gaps."""
    raw_gaps = [g for g in (final_report.get("named_coverage_gaps") or ()) if isinstance(g, Mapping)]
    lim_by_id: dict[str, Mapping[str, Any]] = {}
    for row in (final_report.get("limitations") or ()):
        if isinstance(row, Mapping) and row.get("kind") in ("gap", "not_run") and isinstance(row.get("limitation_id"), str):
            lim_by_id[row["limitation_id"]] = row

    grouped: dict[tuple[bool, str, str], tuple[int, str]] = {}
    total_count = 0
    if raw_gaps:
        for gap in raw_gaps:
            gid = str(gap.get("gap_id") or "")
            is_radar = gid.startswith("radar_domain:")
            src = _scrub_text(gap.get("source") or gap.get("affected_scope") or "pipeline", max_len=36) or "pipeline"
            raw_cat = str(gap.get("category") or "")
            raw_text = str(gap.get("gap") or gap.get("statement") or raw_cat or "unspecified_gap")
            head = raw_cat or raw_text.split(":", 1)[0].strip()
            category = _scrub_text(head or "coverage_gap", max_len=44) or "coverage_gap"
            sample = _scrub_text(raw_text, max_len=84)
            if gid in lim_by_id:
                raw_lim_cnt = lim_by_id[gid].get("count")
                item_cnt = max(int(raw_lim_cnt), 1) if isinstance(raw_lim_cnt, int) and not isinstance(raw_lim_cnt, bool) else 1
            elif isinstance(gap.get("count"), int) and not isinstance(gap.get("count"), bool):
                item_cnt = max(int(gap["count"]), 1)
            else:
                item_cnt = 1
            total_count += item_cnt
            key = (is_radar, src, category)
            prev_cnt, prev_sample = grouped.get(key, (0, sample))
            grouped[key] = (prev_cnt + item_cnt, prev_sample)
    else:
        for row in lim_by_id.values():
            src = _scrub_text(row.get("source") or row.get("limitation_id") or "pipeline", max_len=36) or "pipeline"
            cat = _scrub_text(row.get("limitation_id") or row.get("kind") or "coverage_gap", max_len=44) or "coverage_gap"
            cnt = max(int(row.get("count", 1) or 1), 1)
            sample = _scrub_text(row.get("statement") or cat, max_len=84)
            total_count += cnt
            key = (False, src, cat)
            prev_cnt, prev_sample = grouped.get(key, (0, sample))
            grouped[key] = (prev_cnt + cnt, prev_sample)

    ordered = sorted(grouped.items(), key=lambda kv: (1 if kv[0][0] else 0, -kv[1][0], kv[0][1], kv[0][2]))
    all_rows = tuple(
        (src, cat, cnt, sample)
        for (_is_radar, src, cat), (cnt, sample) in ordered
    )
    return total_count, all_rows[:10], _short_truncation(all_rows[10:], unit="rows")


def _summarize_gaps(final_report: Mapping[str, Any]) -> tuple[int, tuple[tuple[str, str, int, str], ...]]:
    total_count, summary_rows, _cut = _summarize_gaps_with_cut(final_report)
    return total_count, summary_rows


def _gate_status_badge_and_tone(final_report: Mapping[str, Any], confirmed_count: int) -> tuple[str, str]:
    status_map = final_report.get("status") if isinstance(final_report.get("status"), Mapping) else {}
    gate_status = str(status_map.get("review") or status_map.get("publication") or final_report.get("gate_terminal_status") or "")
    total_gaps, _ = _summarize_gaps(final_report)
    if confirmed_count > 0:
        badge = "CONFIRMED FINDINGS"
        tone = STATUS_TONES.get(gate_status, "confirmed") if gate_status in ("EMPTY",) else "confirmed"
    elif gate_status in ("COMPLETED_WITH_GAPS", "DEGRADED") or total_gaps > 0:
        badge = "COMPLETED WITH GAPS"
        tone = "coverage_gap"
    else:
        badge = "GATE CERTIFIED"
        tone = "supported"
    if tone not in VERDICT_COLOR:
        tone = "unresolved"
    return badge, tone


@dataclass(frozen=True, slots=True)
class _IndependentClubSummary:
    sast_blind: bool
    evaluated: int
    confirmed: int
    supported: int
    contradicted: int
    insufficient_evidence: int
    novel: int
    overlapping: int
    not_vetted: int = 0
    evaluated_places: int | None = None     # None: the review job of that run counted statements only
    confirmed_places: int | None = None
    places_shared_with_lanes: int = 0
    same_claim: int = 0         # of ``not_vetted``: another proposition says the same
    not_chosen: int = 0         # of ``not_vetted``: left out by the settings of the review

    @property
    def places_text(self) -> str:
        """Empty when every evaluated proposition is about a place of its own, or when the run didn't count them."""
        if self.evaluated_places is None or self.evaluated_places == self.evaluated:
            return ""
        return (f"The {self.evaluated} propositions are statements about {self.evaluated_places} places, "
                f"the {self.confirmed} confirmed ones about {self.confirmed_places}."
                + (f" The review lanes have claims about {self.places_shared_with_lanes} of these places too. "
                   "Those are the same places, not further ones." if self.places_shared_with_lanes else ""))

    @property
    def not_vetted_text(self) -> str:
        """Empty when every proposition was verified."""
        by_gate = self.not_vetted - self.same_claim - self.not_chosen
        parts = []
        if by_gate:
            parts.append(f"{by_gate} more not vetted: rated below the line, or no input path was found. "
                         "That says nothing about whether they are real.")
        if self.not_chosen:
            parts.append(f"{self.not_chosen} more passed that filter and were not verified, because the settings of this "
                         "review left them out. They are open.")
        if self.same_claim:
            parts.append(f"{self.same_claim} more say the same as another proposition and were not checked by themselves.")
        return " ".join(parts)


def _extract_independent_club_summary(final_report: Mapping[str, Any]) -> _IndependentClubSummary | None:
    raw = final_report.get("independent_club_verification")
    if not isinstance(raw, Mapping):
        att = final_report.get("attachments")
        raw = att.get("independent_club_verification") if isinstance(att, Mapping) else None
    if not isinstance(raw, Mapping):
        return None
    status_str = str(raw.get("status") or "").strip().lower()
    raw_props = raw.get("propositions")
    if not (isinstance(raw_props, Sequence) and not isinstance(raw_props, (str, bytes))):
        raw_props = raw.get("items")
    props = (
        [p for p in raw_props if isinstance(p, Mapping)]
        if isinstance(raw_props, Sequence) and not isinstance(raw_props, (str, bytes))
        else []
    )
    counts_raw = raw.get("counts") if isinstance(raw.get("counts"), Mapping) else (
        raw.get("summary") if isinstance(raw.get("summary"), Mapping) else {}
    )
    if status_str in ("none_available", "disabled", "not_run") and not props and not counts_raw:
        return None
    if not props and not counts_raw:
        return None

    def _int_val(key: str, default: int) -> int:
        val = counts_raw.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return max(0, val)
        return default

    prop_confirmed = sum(1 for p in props if str(p.get("state") or "") == "confirmed")
    prop_supported = sum(1 for p in props if str(p.get("state") or "") == "supported")
    prop_contradicted = sum(
        1
        for p in props
        if str(p.get("state") or "") in (
            "contradicted",
            "not_reachable",
            "not_exploitable_in_observed_configuration",
        )
    )
    prop_insufficient = sum(1 for p in props if str(p.get("state") or "") == "insufficient_evidence")

    total = _int_val("propositions_total", _int_val("total", len(props)))
    if status_str in ("none_available", "disabled", "not_run") and total == 0 and not props:
        return None
    not_vetted = _int_val("not_vetted", 0)
    evaluated = max(0, total - not_vetted)
    confirmed = _int_val("confirmed", prop_confirmed)
    supported = _int_val("supported", prop_supported)
    contradicted = _int_val("contradicted", prop_contradicted)
    insufficient = _int_val("insufficient_evidence", prop_insufficient)

    if props:
        has_states = any(bool(p.get("state")) for p in props)
        eligible = (
            [p for p in props if str(p.get("state") or "") in ("confirmed", "supported")]
            if has_states
            else props
        )
        computed_novel = sum(
            1
            for p in eligible
            if isinstance(p.get("overlapping_lanes"), Sequence)
            and not isinstance(p.get("overlapping_lanes"), (str, bytes))
            and len(p["overlapping_lanes"]) == 0
        )
        computed_overlapping = sum(
            1
            for p in eligible
            if isinstance(p.get("overlapping_lanes"), Sequence)
            and not isinstance(p.get("overlapping_lanes"), (str, bytes))
            and len(p["overlapping_lanes"]) > 0
        )
        novel = _int_val("unique_to_independent_club", _int_val("novel", computed_novel))
        overlapping = _int_val("overlapping_with_lanes", _int_val("overlapping", computed_overlapping))
    else:
        novel = _int_val("unique_to_independent_club", _int_val("novel", 0))
        overlapping = _int_val("overlapping_with_lanes", _int_val("overlapping", 0))

    sast_blind = raw.get("sast_blind") is not False
    return _IndependentClubSummary(
        sast_blind=sast_blind,
        evaluated=evaluated,
        confirmed=confirmed,
        supported=supported,
        contradicted=contradicted,
        insufficient_evidence=insufficient,
        novel=novel,
        overlapping=overlapping,
        not_vetted=not_vetted,
        evaluated_places=_int_val("places_evaluated", evaluated) if "places_evaluated" in counts_raw else None,
        confirmed_places=_int_val("places_confirmed", confirmed) if "places_evaluated" in counts_raw else None,
        places_shared_with_lanes=_int_val("places_shared_with_lanes", 0),
        same_claim=_int_val("same_claim_as_another", 0),
        not_chosen=_int_val("not_verified_by_choice", 0),
    )


def _count_fix_states(final_report: Mapping[str, Any], rows: Sequence[_FindingRow]) -> tuple[int, int, int]:
    val_summary = (final_report.get("remediation_validation") or {}).get("summary") or {}
    if isinstance(val_summary, Mapping) and val_summary:
        build_checked = int(val_summary.get("build_checked", 0) or 0)
        static_checked = int(val_summary.get("static_checked", 0) or 0)
        rejected_unchecked = (
            int(val_summary.get("rejected", 0) or 0)
            + int(val_summary.get("inconclusive", 0) or 0)
            + int(val_summary.get("manual_validation_required", 0) or 0)
            + int(val_summary.get("capped", 0) or 0)
            + int(val_summary.get("not_launched", 0) or 0)
        )
        return build_checked, static_checked, rejected_unchecked
    bc = sum(1 for r in rows if r.fix_bucket == "build_checked")
    sc = sum(1 for r in rows if r.fix_bucket == "static_checked")
    ru = sum(1 for r in rows if r.fix_bucket not in ("build_checked", "static_checked"))
    return bc, sc, ru


def _count_pocs(final_report: Mapping[str, Any], rows: Sequence[_FindingRow]) -> int:
    for sec_key in ("poc_outcomes", "poc"):
        sec_obj = final_report.get(sec_key)
        poc_items = sec_obj.get("items") if isinstance(sec_obj, Mapping) else None
        if isinstance(poc_items, Sequence) and not isinstance(poc_items, (str, bytes)) and poc_items:
            return sum(
                1
                for item in poc_items
                if isinstance(item, Mapping)
                and str(item.get("status") or "").strip().lower() in _POC_VERIFIED_STATES
            )
    return sum(1 for r in rows if r.poc_compiled)


def _build_candidate_a_blocks(
    final_report: Mapping[str, Any],
    rows: Sequence[_FindingRow],
) -> tuple[Any, ...]:
    """Candidate A: Compact Posture & Priority Action Brief (~4-6 pages)."""
    meta = _extract_report_meta(final_report, rows)
    confirmed_cnt = meta.confirmed_cnt
    high_crit_cnt = sum(1 for r in rows if r.severity in ("critical", "high"))
    build_checked, _static_checked, _unchecked = _count_fix_states(final_report, rows)
    poc_cnt = _count_pocs(final_report, rows)
    total_gaps, gap_groups, gap_cut = _summarize_gaps_with_cut(final_report)
    gate_verdict = meta.gate_verdict
    backlog_cnt = meta.backlog_cnt

    posture_summary = (
        f"Publication gate completed with status {gate_verdict}: {confirmed_cnt} confirmed "
        f"publishable finding(s) ({high_crit_cnt} high/critical), {build_checked} build-checked "
        f"remediation patch(es), {poc_cnt} verified PoC artifact(s), and {total_gaps} named coverage gap(s)."
    )

    blocks: list[Any] = [
        Heading(
            level=1,
            text="1. Posture Overview and Key Metrics",
            anchor="cand-a-posture",
            subtitle="Gate-certified posture snapshot and priority remediation indicators",
        ),
        Box(
            kind=BoxKind.VERIFICATION,
            title="Publication Posture Summary",
            chip="POSTURE",
            items=(
                Para(_scrub_text(posture_summary, max_len=320)),
                Fields(rows=(
                    Field("Target Snapshot", meta.snapshot_head),
                    Field("Gate Verdict", gate_verdict),
                    Field("Supported Backlog", str(backlog_cnt)),
                )),
            ),
        ),
        Stats(items=(
            Stat("Publication Verdict", gate_verdict.replace("_", " "), tone="coverage_gap" if total_gaps else "supported"),
            Stat("Confirmed Findings", str(confirmed_cnt), tone="confirmed" if confirmed_cnt else "supported"),
            Stat("High / Critical", str(high_crit_cnt), tone="contradicted" if high_crit_cnt else "supported"),
            Stat("Build-Checked Fixes", str(build_checked), tone="supported" if build_checked else "neutral"),
            Stat("PoC Artifacts", str(poc_cnt), tone="confirmed" if poc_cnt else "neutral"),
            Stat("Open Coverage Gaps", str(total_gaps), tone="coverage_gap" if total_gaps else "supported"),
        )),
        Heading(
            level=1,
            text="2. Severity and Security Domain Distribution",
            anchor="cand-a-charts",
            subtitle="Confirmed severity distribution paired with domain posture",
        ),
        _severity_bar_chart(rows, title="Confirmed Findings by Technical Severity"),
        _domain_posture_chart(final_report, rows),
        Heading(
            level=1,
            text="3. Priority Remediation Action Table",
            anchor="cand-a-actions",
            subtitle="Ordered by technical severity and ship-block disposition",
        ),
    ]

    if rows:
        cap_a = 25
        action_rows = tuple(
            (
                Cell(str(r.rank), mono=True),
                Cell(r.short_id, mono=True),
                Cell(r.title),
                _severity_cell(r),
                Cell(r.cwe, mono=True),
                Cell(r.primary_location, mono=True),
                Cell(f"{r.fix_label} | {r.poc_status}"),
                Cell(r.ship_block_status.replace("_", " ")),
            )
            for r in rows[:cap_a]
        )
        action_title = (
            f"Top {cap_a} of {len(rows)} Confirmed Priority Actions"
            if len(rows) > cap_a
            else f"Priority Action Queue ({len(rows)} Confirmed)"
        )
        blocks.append(Box(
            kind=BoxKind.RESULT,
            title=action_title,
            chip="ACTIONS",
            items=(
                Table(
                    headers=("Rank", "Finding ID", "Title", "Severity", "CWE", "Primary Location", "Fix / PoC", "Disposition"),
                    rows=action_rows,
                    widths=(0.06, 0.13, 0.19, 0.09, 0.10, 0.17, 0.15, 0.11),
                    omitted=_short_truncation(rows[cap_a:], unit="rows"),
                ),
            ),
        ))
    else:
        blocks.append(Note(
            "No confirmed publishable findings were certified in this run. "
            "Missing or skipped producer coverage remains recorded below and does not prove absence of defects."
        ))

    blocks.append(Heading(
        level=1,
        text="4. Representative Defect Flow Snapshot",
        anchor="cand-a-flow",
        subtitle="Top-ranked defect mechanism and remediation boundary",
    ))
    if rows:
        blocks.append(_build_finding_flow_diagram(rows[0], index_prefix="ca_f1"))
    else:
        blocks.append(Note("No confirmed defect flow is present in this gate snapshot."))

    blocks.append(Heading(
        level=1,
        text="5. Coverage and Qualification Summary",
        anchor="cand-a-coverage",
        subtitle="Grouped producer coverage gaps and non-confirmed qualification counts",
    ))
    if gap_groups:
        gap_table_rows = tuple(
            (
                Cell(src, mono=True),
                Cell(cat, mono=True),
                Cell(str(cnt), mono=True, badge="coverage_gap", badge_label="gap"),
                Cell(sample),
            )
            for src, cat, cnt, sample in gap_groups
        )
        blocks.append(Box(
            kind=BoxKind.GAP,
            title=f"Coverage Gap Summary ({total_gaps} Total Across {len(gap_groups)} Group(s))",
            chip="COVERAGE",
            items=(
                Table(
                    headers=("Producer / Source", "Gap Category", "Count", "Representative Condition"),
                    rows=gap_table_rows,
                    widths=(0.24, 0.24, 0.10, 0.42),
                    omitted=gap_cut,
                ),
            ),
        ))
    else:
        blocks.append(Box(
            kind=BoxKind.VERIFICATION,
            title="Coverage Status",
            chip="COVERAGE",
            items=(Para("Zero named producer coverage gaps were recorded in the gate-certified report."),),
        ))

    return tuple(blocks)


def _build_candidate_b_blocks(
    final_report: Mapping[str, Any],
    rows: Sequence[_FindingRow],
) -> tuple[Any, ...]:
    """Candidate B: Visual Triage & Remediation Matrix (~6-9 pages)."""
    meta = _extract_report_meta(final_report, rows)
    confirmed_cnt = meta.confirmed_cnt
    backlog_cnt = meta.backlog_cnt
    build_checked, static_checked, unchecked_cnt = _count_fix_states(final_report, rows)
    poc_cnt = _count_pocs(final_report, rows)

    file_counter: Counter[str] = Counter()
    file_severities: dict[str, Counter[str]] = {}
    file_fixes: dict[str, int] = {}
    for r in rows:
        primary_path = r.primary_location.split(":", 1)[0].strip()
        if not primary_path and r.files:
            primary_path = r.files[0].strip()
        if not primary_path or primary_path == "gate-certified-package":
            continue
        file_counter[primary_path] += 1
        file_severities.setdefault(primary_path, Counter())[r.severity] += 1
        if r.fix_bucket == "build_checked":
            file_fixes[primary_path] = file_fixes.get(primary_path, 0) + 1

    affected_file_cnt = len(file_counter)

    fix_bars: list[Bar] = []
    for sev in _SEVERITY_ORDER:
        sev_rows = [r for r in rows if r.severity == sev]
        if not sev_rows and sev == "unrated":
            continue
        bc = sum(1 for r in sev_rows if r.fix_bucket == "build_checked")
        sc = sum(1 for r in sev_rows if r.fix_bucket == "static_checked")
        other = len(sev_rows) - bc - sc
        fix_bars.append(Bar(
            label=f"{sev.capitalize()} ({len(sev_rows)})",
            value=float(len(sev_rows)),
            display=f"{bc} build-checked | {sc} static | {other} pending",
            tone="supported" if (sev_rows and bc == len(sev_rows)) else _SEVERITY_TONE.get(sev, "neutral"),
        ))
    if not fix_bars:
        fix_bars.append(Bar(label="All Severities (0)", value=0.0, display="0 findings", tone="supported"))

    all_hotspot_items = sorted(file_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    hotspot_items = all_hotspot_items[:8]
    hotspot_cut = _short_truncation(all_hotspot_items[8:], unit="rows")
    hotspot_bars = tuple(
        Bar(
            label=_scrub_text(path, max_len=42),
            value=float(cnt),
            display=f"{cnt} defect{'s' if cnt != 1 else ''} ({file_fixes.get(path, 0)} build-checked)",
            tone="contradicted" if cnt >= 2 else "insufficient_evidence",
        )
        for path, cnt in hotspot_items
    ) or (
        Bar(label="No Affected Source Paths", value=0.0, display="0 defects", tone="supported"),
    )

    blocks: list[Any] = [
        Heading(
            level=1,
            text="1. Triage Overview and Remediation Readiness",
            anchor="cand-b-overview",
            subtitle="Patch validation readiness, affected file concentration, and backlog scope",
        ),
        Box(
            kind=BoxKind.CLAIM,
            title="Remediation Triage Summary",
            chip="TRIAGE",
            items=(
                Para(_scrub_text(
                    f"Triage matrix covers {confirmed_cnt} confirmed defect(s) across {affected_file_cnt} "
                    f"source path(s): {build_checked} build-checked patch(es), {static_checked} static-checked, "
                    f"{unchecked_cnt} unchecked/rejected/manual, and {backlog_cnt} supported backlog lead(s).",
                    max_len=320,
                )),
            ),
        ),
        Stats(items=(
            Stat("Confirmed", str(confirmed_cnt), tone="confirmed" if confirmed_cnt else "supported"),
            Stat("Build-Checked Fixes", str(build_checked), tone="supported" if build_checked else "neutral"),
            Stat("Unchecked / Rejected", str(unchecked_cnt), tone="insufficient_evidence" if unchecked_cnt else "supported"),
            Stat("Affected Files", str(affected_file_cnt), tone="neutral"),
            Stat("PoC Artifacts", str(poc_cnt), tone="confirmed" if poc_cnt else "neutral"),
            Stat("Backlog Supported", str(backlog_cnt), tone="proposed" if backlog_cnt else "neutral"),
        )),
        Heading(
            level=1,
            text="2. Fix Readiness by Severity and Hotspot Concentration",
            anchor="cand-b-charts",
            subtitle="Remediation verification breakdown paired with top affected paths",
        ),
        BarChart(
            title="Fix Readiness Breakdown by Severity",
            unit="confirmed findings",
            bars=tuple(fix_bars),
            caption="Each severity bar reports build-checked, static-checked, and pending/rejected counts.",
        ),
        BarChart(
            title="Hotspot File Concentration",
            unit="defects per path",
            bars=hotspot_bars,
            caption="Top primary source paths ranked by confirmed defect count (1 finding = 1 primary path).",
            omitted=hotspot_cut,
        ),
        Heading(
            level=1,
            text="3. Component Hotspots and Confirmed Defect Matrix",
            anchor="cand-b-matrix",
            subtitle="Hotspot concentration table followed by the complete defect and patch matrix",
        ),
    ]

    if hotspot_items:
        hotspot_table_rows = tuple(
            (
                Cell(_scrub_text(path, max_len=56), mono=True),
                Cell(str(cnt), mono=True),
                Cell(str(file_severities[path].get("critical", 0) + file_severities[path].get("high", 0))),
                Cell(str(file_fixes.get(path, 0))),
            )
            for path, cnt in hotspot_items
        )
        blocks.append(Box(
            kind=BoxKind.EVIDENCE,
            title="File and Component Hotspot Summary",
            chip="HOTSPOTS",
            items=(
                Table(
                    headers=("Source Path", "Confirmed Defects", "High / Critical", "Build-Checked Fixes"),
                    rows=hotspot_table_rows,
                    widths=(0.48, 0.18, 0.17, 0.17),
                    omitted=hotspot_cut,
                ),
            ),
        ))

    if rows:
        cap_b = 30
        matrix_rows = tuple(
            (
                _severity_cell(r, r.short_id),
                Cell(r.primary_location, mono=True),
                Cell(f"{r.cwe} / {r.domain}", mono=True),
                Cell(_scrub_text(r.violated_invariant, max_len=84)),
                Cell(r.fix_label),
                Cell(r.poc_status),
            )
            for r in rows[:cap_b]
        )
        matrix_title = (
            f"Top {cap_b} of {len(rows)} Confirmed Defects and Patches"
            if len(rows) > cap_b
            else f"Complete Confirmed Defect and Patch Matrix ({len(rows)} Item(s))"
        )
        blocks.append(Box(
            kind=BoxKind.RESULT,
            title=matrix_title,
            chip="MATRIX",
            items=(
                Table(
                    headers=("Finding (Sev)", "Primary Location", "CWE / Domain", "Violated Invariant Summary", "Remediation", "PoC"),
                    rows=matrix_rows,
                    widths=(0.15, 0.19, 0.14, 0.30, 0.12, 0.10),
                    omitted=_short_truncation(rows[cap_b:], unit="rows"),
                ),
            ),
        ))
    else:
        blocks.append(Note("Zero confirmed findings to tabulate in the defect and patch matrix."))

    blocks.append(Heading(
        level=1,
        text="4. Top Defect Code-Flow Visuals",
        anchor="cand-b-flows",
        subtitle="Up to three highest-severity confirmed defect chains",
    ))
    if rows:
        for idx, r in enumerate(rows[:3], start=1):
            blocks.append(_build_finding_flow_diagram(r, index_prefix=f"cb_f{idx}"))
    else:
        blocks.append(Note("No confirmed defect code flows were produced in this run."))

    blocks.append(Heading(
        level=1,
        text="5. Supported Backlog and Residual Qualification",
        anchor="cand-b-backlog",
        subtitle="Non-confirmed leads retained for follow-up verification",
    ))
    raw_backlog = list(meta.backlog_items)
    if raw_backlog:
        cap_bl = 15
        backlog_rows = tuple(
            (
                Cell(_short_id(b.get("finding_package_id") or b.get("claim_id")), mono=True),
                Cell(_scrub_text(b.get("title") or "Supported Lead", max_len=68)),
                Cell(_scrub_text(b.get("lane") or "lead", max_len=16), mono=True),
                Cell(_scrub_text(", ".join(str(p) for p in (b.get("missing_predicates") or ())[:3]) or "verification_pending", max_len=64)),
            )
            for b in raw_backlog[:cap_bl]
        )
        bl_title = (
            f"Top {cap_bl} of {len(raw_backlog)} Supported Backlog Leads"
            if len(raw_backlog) > cap_bl
            else f"Supported Backlog Summary ({len(raw_backlog)} Total)"
        )
        blocks.append(Box(
            kind=BoxKind.FEEDBACK,
            title=bl_title,
            chip="BACKLOG",
            items=(
                Table(
                    headers=("Lead ID", "Title", "Lane", "Remaining Verification Predicate(s)"),
                    rows=backlog_rows,
                    widths=(0.16, 0.38, 0.12, 0.34),
                    omitted=_short_truncation(raw_backlog[cap_bl:], unit="rows"),
                ),
            ),
        ))
    else:
        blocks.append(Box(
            kind=BoxKind.FEEDBACK,
            title="Supported Backlog Summary",
            chip="BACKLOG",
            items=(Para("Zero supported backlog leads remain outside the confirmed set."),),
        ))

    return tuple(blocks)



def _build_candidate_c_blocks(
    final_report: Mapping[str, Any],
    rows: Sequence[_FindingRow],
) -> tuple[Any, ...]:
    """Candidate C: Assurance Funnel & Coverage Summary (~6-9 pages)."""
    meta = _extract_report_meta(final_report, rows)
    confirmed_cnt = meta.confirmed_cnt
    backlog_cnt = meta.backlog_cnt
    withheld_cnt = meta.withheld_cnt
    total_packages = meta.total_packages
    build_checked, static_checked, _unchecked = _count_fix_states(final_report, rows)
    verified_remedies = build_checked + static_checked
    poc_cnt = _count_pocs(final_report, rows)
    total_gaps, gap_groups, gap_cut = _summarize_gaps_with_cut(final_report)
    gate_verdict = meta.gate_verdict
    club_summary = _extract_independent_club_summary(final_report)

    funnel_bars_list: list[Bar] = [
        Bar("Total Gate Packages", float(total_packages), f"{total_packages} package(s)", tone="neutral"),
        Bar("Confirmed Publishable", float(confirmed_cnt), f"{confirmed_cnt} confirmed", tone="confirmed" if confirmed_cnt else "supported"),
        Bar("Build-Checked Fix", float(build_checked), f"{build_checked} patch(es)", tone="supported" if build_checked else "neutral"),
        Bar("Verified PoC", float(poc_cnt), f"{poc_cnt} artifact(s)", tone="confirmed" if poc_cnt else "neutral"),
        Bar("Supported Backlog", float(backlog_cnt), f"{backlog_cnt} lead(s)", tone="proposed" if backlog_cnt else "neutral"),
    ]
    if club_summary is not None:
        funnel_bars_list.append(Bar(
            "SAST-Blind Club Confirmed",
            float(club_summary.confirmed),
            f"{club_summary.confirmed} confirmed ({club_summary.novel} novel)",
            tone="confirmed" if club_summary.confirmed else "neutral",
        ))
    funnel_bars = tuple(funnel_bars_list)

    boundary_rows_list: list[tuple[Cell, Cell, Cell, Cell]] = [
        (
            Cell("Confirmed Findings"),
            Cell(str(confirmed_cnt), mono=True),
            Cell("", badge="confirmed" if confirmed_cnt else "supported", badge_label="Publishable"),
            Cell("Gate-certified defects with qualifying evidence and verification metadata."),
        ),
        (
            Cell("Supported Backlog"),
            Cell(str(backlog_cnt), mono=True),
            Cell("", badge="proposed" if backlog_cnt else "unresolved", badge_label="Retained Lead"),
            Cell("Credible leads awaiting distinct-verifier or predicate completion."),
        ),
        (
            Cell("Withheld Packages"),
            Cell(str(withheld_cnt), mono=True),
            Cell("", badge="not_reachable" if withheld_cnt else "unresolved", badge_label="Excluded"),
            Cell("Contradicted, duplicate, out-of-scope, or unverified packages held at gate."),
        ),
        (
            Cell("Named Coverage Gaps"),
            Cell(str(total_gaps), mono=True),
            Cell("", badge="coverage_gap" if total_gaps else "supported", badge_label="Coverage Gap" if total_gaps else "Clean"),
            Cell("Producer skips, timeouts, or bounded omissions; never treated as clean coverage."),
        ),
    ]
    if club_summary is not None:
        boundary_rows_list.append((
            Cell("SAST-Blind Independent Club"),
            Cell(str(club_summary.evaluated), mono=True),
            Cell(
                "",
                badge="confirmed" if club_summary.confirmed else ("proposed" if club_summary.supported else "unresolved"),
                badge_label=f"{club_summary.confirmed} Confirmed",
            ),
            Cell(
                f"SAST-blind propositions: {club_summary.confirmed} confirmed, {club_summary.supported} supported, "
                f"{club_summary.contradicted} contradicted; {club_summary.novel} novel vs {club_summary.overlapping} overlapping."
                + (f" {club_summary.places_text}" if club_summary.places_text else "")
                + (f" {club_summary.not_vetted_text}" if club_summary.not_vetted else "")
            ),
        ))
    boundary_rows = tuple(boundary_rows_list)

    blocks: list[Any] = [
        Heading(
            level=1,
            text="1. Gate Certification and Assurance Indicators",
            anchor="cand-c-gate",
            subtitle="Publication gate boundary, verification funnel totals, and coverage accounting",
        ),
        Box(
            kind=BoxKind.PROVENANCE,
            title="Publication Gate Certification",
            chip="ASSURANCE",
            items=(
                Para(_scrub_text(
                    f"Gate evaluated {total_packages} finding package(s) under verdict {gate_verdict}: "
                    f"{confirmed_cnt} confirmed publishable, {backlog_cnt} supported backlog, "
                    f"{withheld_cnt} withheld, {verified_remedies} verified remedy artifact(s), "
                    f"and {total_gaps} named coverage gap(s).",
                    max_len=320,
                )),
                Fields(rows=(
                    Field("Schema", _scrub_text(final_report.get("schema") or "appsec-review/final-report/4", max_len=44)),
                    Field("Target Snapshot", meta.snapshot_head),
                    Field("Gate Status", gate_verdict),
                )),
            ),
        ),
        Stats(items=(
            Stat("Gate Status", gate_verdict.replace("_", " "), tone="coverage_gap" if total_gaps else "supported"),
            Stat("Confirmed Publishable", str(confirmed_cnt), tone="confirmed" if confirmed_cnt else "supported"),
            Stat("Backlog Supported", str(backlog_cnt), tone="proposed" if backlog_cnt else "neutral"),
            Stat("Withheld", str(withheld_cnt), tone="neutral"),
            Stat("Verified Remedies", str(verified_remedies), tone="supported" if verified_remedies else "neutral"),
            Stat("Coverage Gaps", str(total_gaps), tone="coverage_gap" if total_gaps else "supported"),
        )),
        *([Box(
            kind=BoxKind.VERIFICATION,
            title="SAST-Blind Independent Review Club Verification",
            chip="CLUB",
            items=(
                Para(_scrub_text(
                    f"SAST-blind Independent Club evaluated {club_summary.evaluated} proposition(s): "
                    f"{club_summary.confirmed} confirmed, {club_summary.supported} supported, "
                    f"{club_summary.contradicted} contradicted, and {club_summary.insufficient_evidence} insufficient evidence "
                    f"({club_summary.novel} novel with no primary-lane overlap; {club_summary.overlapping} overlapping).",
                    max_len=320,
                )),
                *([Para(club_summary.places_text)] if club_summary.places_text else []),
                *([Para(club_summary.not_vetted_text)] if club_summary.not_vetted else []),
                Fields(rows=(
                    Field("SAST-Blind Isolation", "yes" if club_summary.sast_blind else "unknown"),
                    Field("Propositions Evaluated", str(club_summary.evaluated)),
                    *([Field("Not Vetted", str(club_summary.not_vetted))] if club_summary.not_vetted else []),
                    Field(
                        "Adjudicated Outcomes",
                        f"{club_summary.confirmed} confirmed / {club_summary.supported} supported / {club_summary.contradicted} contradicted",
                    ),
                    Field(
                        "Novel vs Overlapping",
                        f"{club_summary.novel} novel (no lane overlap) / {club_summary.overlapping} overlapping",
                    ),
                )),
            ),
        )] if club_summary is not None else []),
        Heading(
            level=1,
            text="2. Review Qualification Funnel and Severity Profile",
            anchor="cand-c-funnel",
            subtitle="Progression from candidate gate packages to verified remedies and PoCs",
        ),
        BarChart(
            title="Review Qualification Funnel",
            unit="finding packages",
            bars=funnel_bars,
            caption="Gate qualification progression across total packages, confirmed defects, remedies, PoCs, and backlog.",
        ),
        _severity_bar_chart(rows, title="Confirmed Defect Severity Distribution"),
        Heading(
            level=1,
            text="3. Qualification Boundary and Confirmed Defect Ledger",
            anchor="cand-c-ledger",
            subtitle="Gate disposition classes paired with evidence-qualification ledger",
        ),
        Box(
            kind=BoxKind.VERIFICATION,
            title="Publication Gate and Qualification Boundary Summary",
            chip="BOUNDARY",
            items=(
                Table(
                    headers=("Disposition Class", "Count", "Gate Treatment", "Qualification Rule"),
                    rows=boundary_rows,
                    widths=(0.23, 0.09, 0.20, 0.48),
                ),
            ),
        ),
    ]

    if rows:
        cap_c = 25
        ledger_rows = tuple(
            (
                _severity_cell(r),
                Cell(f"{r.short_id}: {r.title}"),
                Cell(r.primary_location, mono=True),
                Cell(r.qualification_summary),
                Cell(f"{r.fix_label} | PoC: {r.poc_status}"),
            )
            for r in rows[:cap_c]
        )
        ledger_title = (
            f"Top {cap_c} of {len(rows)} Confirmed Defect Qualifications"
            if len(rows) > cap_c
            else f"Confirmed Defect Qualification Ledger ({len(rows)} Confirmed)"
        )
        blocks.append(Box(
            kind=BoxKind.RESULT,
            title=ledger_title,
            chip="LEDGER",
            items=(
                Table(
                    headers=("Severity", "Finding", "Primary Location", "Evidence Qualification", "Remediation & PoC"),
                    rows=ledger_rows,
                    widths=(0.11, 0.27, 0.20, 0.22, 0.20),
                    omitted=_short_truncation(rows[cap_c:], unit="rows"),
                ),
            ),
        ))
    else:
        blocks.append(Note("No confirmed defects appear in the qualification ledger for this run."))

    blocks.append(Heading(
        level=1,
        text="4. Representative High-Impact Code-Flow Diagram",
        anchor="cand-c-flow",
        subtitle="Highest-impact defect chain and verification boundary",
    ))
    if rows:
        chosen = next((r for r in rows if r.chain_elevated), rows[0])
        blocks.append(_build_finding_flow_diagram(chosen, index_prefix="cc_f1"))
    else:
        blocks.append(Note("No high-impact confirmed defect flow is present in this gate snapshot."))

    blocks.append(Heading(
        level=1,
        text="5. Producer Coverage and Gap Category Breakdown",
        anchor="cand-c-coverage",
        subtitle="Bounded accounting of producer skips, omissions, and coverage limits",
    ))
    if gap_groups:
        gap_bars = tuple(
            Bar(
                label=f"{src} / {cat}"[:42],
                value=float(cnt),
                display=f"{cnt} gap{'s' if cnt != 1 else ''}",
                tone="coverage_gap",
            )
            for src, cat, cnt, _sample in gap_groups[:8]
        )
        blocks.append(BarChart(
            title="Coverage Gaps by Producer and Category",
            unit="named gaps",
            bars=gap_bars,
            caption="Aggregated producer coverage gaps; missing coverage is never treated as proof of cleanliness.",
            omitted=_short_truncation(gap_groups[8:], unit="groups"),
        ))
        gap_rows = tuple(
            (
                Cell(src, mono=True),
                Cell(cat, mono=True),
                Cell(str(cnt), mono=True, badge="coverage_gap", badge_label="gap"),
                Cell(sample),
            )
            for src, cat, cnt, sample in gap_groups
        )
        blocks.append(Box(
            kind=BoxKind.GAP,
            title="Producer Coverage Gap Ledger",
            chip="GAPS",
            items=(
                Table(
                    headers=("Producer", "Gap Category", "Count", "Representative Summary"),
                    rows=gap_rows,
                    widths=(0.24, 0.24, 0.10, 0.42),
                    omitted=gap_cut,
                ),
            ),
        ))
    else:
        blocks.append(Box(
            kind=BoxKind.VERIFICATION,
            title="Producer Coverage Accounting",
            chip="COVERAGE",
            items=(Para("All upstream producers completed without named coverage gaps."),),
        ))

    return tuple(blocks)


def build_executive_candidate_document(
    candidate_id: str,
    final_report: Mapping[str, Any],
    *,
    dossiers: Sequence[Any] = (),
    source_date_epoch: int = 0,
    ledger_head: str | None = None,
    claim_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    independent_club_verification: Mapping[str, Any] | None = None,
) -> ReportDocument:
    """Build a deterministic :class:`ReportDocument` for Candidate A, B, or C."""
    cid = normalize_candidate_id(candidate_id)
    if not isinstance(final_report, Mapping):
        raise ValueError("final_report must be a mapping")
    if isinstance(independent_club_verification, Mapping) and "independent_club_verification" not in final_report:
        final_report = ChainMap({"independent_club_verification": independent_club_verification}, final_report)

    rows = _extract_findings(final_report, dossiers, claim_metadata=claim_metadata)
    meta = _extract_report_meta(final_report, rows, ledger_head=ledger_head)
    run_id = meta.run_id
    snapshot_head = meta.snapshot_head
    confirmed_cnt = meta.confirmed_cnt
    badge, tone = _gate_status_badge_and_tone(final_report, confirmed_cnt)

    if cid == "a":
        blocks = _build_candidate_a_blocks(final_report, rows)
    elif cid == "b":
        blocks = _build_candidate_b_blocks(final_report, rows)
    else:
        blocks = _build_candidate_c_blocks(final_report, rows)

    total_gaps, gap_groups = _summarize_gaps(final_report)
    concise_gaps = tuple(
        f"{src} ({cat}): {cnt} occurrence(s) \u2014 {sample}"
        for src, cat, cnt, sample in gap_groups[:6]
    )
    if total_gaps > sum(cnt for _s, _c, cnt, _sm in gap_groups[:6]):
        rem = total_gaps - sum(cnt for _s, _c, cnt, _sm in gap_groups[:6])
        concise_gaps = (*concise_gaps, f"additional grouped coverage gaps: {rem} occurrence(s)")

    return Document(
        title=CANDIDATE_TITLES[cid],
        run_id=run_id,
        subtitle=CANDIDATE_SUBTITLES[cid],
        status_badge=badge,
        status_tone=tone,
        source_date_epoch=int(source_date_epoch),
        ledger_head=snapshot_head,
        blocks=(*blocks, *short_box(final_report)),
        named_gaps=concise_gaps,
        renderer=CANDIDATE_RENDERER,
        head_label="target snapshot",
    )


def _md_escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _render_candidate_markdown_item(item: Any) -> list[str]:
    lines: list[str] = []
    if isinstance(item, Para):
        lines.append(item.text)
        lines.append("")
    elif isinstance(item, Note):
        lines.append(f"> **NOTE:** {item.text}")
        lines.append("")
    elif isinstance(item, Fields):
        for f in item.rows:
            val = f"`{f.value}`" if f.mono else f.value
            lines.append(f"- **{f.label}:** {val}")
        lines.append("")
    elif isinstance(item, Bullets):
        for b in item.items:
            lines.append(f"- {b}")
        lines.append("")
    elif isinstance(item, Table):
        headers = " | ".join(_md_escape_cell(h) for h in item.headers)
        sep = " | ".join("---" for _ in item.headers)
        lines.append(f"| {headers} |")
        lines.append(f"| {sep} |")
        for row in item.rows:
            cells = []
            for c in row:
                txt = _md_escape_cell(c.text)
                if c.mono and txt:
                    txt = f"`{txt}`"
                if c.badge:
                    b_lbl = _md_escape_cell(c.badge_label or c.badge)
                    txt = f"{txt} [{b_lbl}]".strip() if txt else f"**{b_lbl}**"
                cells.append(txt)
            lines.append(f"| {' | '.join(cells)} |")
        lines.append("")
    return lines


def render_executive_candidate_markdown(doc: ReportDocument) -> str:
    """Render a candidate :class:`ReportDocument` to deterministic UTF-8 Markdown."""
    lines: list[str] = [
        f"# {doc.title}",
        "",
        f"*{doc.subtitle}*",
        "",
        f"- **Run ID:** `{doc.run_id}`",
        f"- **Status:** `{doc.status_badge}`",
        f"- **{doc.head_label.title()}:** `{doc.ledger_head}`",
        "",
    ]

    for block in doc.blocks:
        if isinstance(block, Heading):
            prefix = "#" * min(max(block.level + 1, 2), 4)
            lines.append(f"{prefix} {block.text}")
            if block.subtitle:
                lines.append(f"*{block.subtitle}*")
            lines.append("")
        elif isinstance(block, Stats):
            lines.append("| Metric | Value |")
            lines.append("| --- | --- |")
            for st in block.items:
                lines.append(f"| {_md_escape_cell(st.label)} | **{_md_escape_cell(st.value)}** |")
            lines.append("")
        elif isinstance(block, BarChart):
            lines.append(f"### {block.title} ({block.unit})")
            lines.append("")
            lines.append("| Category | Metric | Value |")
            lines.append("| --- | --- | --- |")
            for bar in block.bars:
                lines.append(f"| {_md_escape_cell(bar.label)} | {_md_escape_cell(bar.display)} | {bar.value:g} |")
            if block.caption:
                lines.append("")
                lines.append(f"*{block.caption}*")
            lines.append("")
        elif isinstance(block, RadarChart):
            lines.append(f"### {block.title}")
            lines.append("")
            lines.append("| Axis | Score | Summary |")
            lines.append("| --- | --- | --- |")
            series = block.series[0] if block.series else None
            for idx, axis in enumerate(block.axes):
                val = series.values[idx] if series and idx < len(series.values) else None
                disp = series.displays[idx] if series and series.displays and idx < len(series.displays) else (
                    f"{val:.2f}" if val is not None else "N/A"
                )
                score_str = f"{val:.2f}" if val is not None else "N/A"
                lines.append(f"| {_md_escape_cell(axis.label)} | {score_str} | {_md_escape_cell(disp)} |")
            if block.scale_note:
                lines.append("")
                lines.append(f"*{block.scale_note}*")
            lines.append("")
        elif isinstance(block, FlowDiagram):
            if block.caption:
                lines.append(f"**{block.caption}**")
                lines.append("")
            lines.append("```mermaid")
            lines.append(to_mermaid(block).rstrip())
            lines.append("```")
            lines.append("")
        elif isinstance(block, Box):
            lines.append(f"### {block.title}")
            lines.append("")
            for item in block.items:
                lines.extend(_render_candidate_markdown_item(item))
        elif isinstance(block, (Para, Note)):
            lines.extend(_render_candidate_markdown_item(block))

    rendered = "\n".join(lines).rstrip() + "\n"
    assert_candidate_output_clean(rendered, label=f"{doc.title} markdown")
    return rendered


def render_executive_candidate_html(doc: ReportDocument) -> str:
    """Render a candidate :class:`ReportDocument` to deterministic self-contained HTML."""
    rendered = render_html(doc)
    assert_candidate_output_clean(rendered, label=f"{doc.title} html")
    return rendered


def render_executive_candidate_latex(
    doc: ReportDocument,
    *,
    template_dir: Path | None = None,
) -> str:
    """Render a candidate :class:`ReportDocument` to deterministic XeLaTeX."""
    rendered = render_latex(doc, template_dir=template_dir or default_template_dir())
    assert_candidate_output_clean(rendered, label=f"{doc.title} latex")
    return rendered


@dataclass(frozen=True, slots=True)
class RenderedExecutiveCandidate:
    candidate_id: str
    label: str
    document: ReportDocument
    markdown: str
    html: str
    latex: str


def render_executive_candidates(
    final_report: Mapping[str, Any],
    *,
    dossiers: Sequence[Any] = (),
    candidate_ids: Sequence[str] = CANDIDATE_IDS,
    source_date_epoch: int = 0,
    template_dir: Path | None = None,
    claim_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    independent_club_verification: Mapping[str, Any] | None = None,
) -> dict[str, RenderedExecutiveCandidate]:
    """Build and render the requested executive report candidates (defaults to A, B, C)."""
    out: dict[str, RenderedExecutiveCandidate] = {}
    for raw_id in candidate_ids:
        cid = normalize_candidate_id(raw_id)
        doc = build_executive_candidate_document(
            cid,
            final_report,
            dossiers=dossiers,
            source_date_epoch=source_date_epoch,
            claim_metadata=claim_metadata,
            independent_club_verification=independent_club_verification,
        )
        out[cid] = RenderedExecutiveCandidate(
            candidate_id=cid,
            label=CANDIDATE_LABELS[cid],
            document=doc,
            markdown=render_executive_candidate_markdown(doc),
            html=render_executive_candidate_html(doc),
            latex=render_executive_candidate_latex(doc, template_dir=template_dir),
        )
    return out


__all__ = [
    "CANDIDATE_IDS",
    "CANDIDATE_LABELS",
    "CANDIDATE_RENDERER",
    "CANDIDATE_SUBTITLES",
    "CANDIDATE_TITLES",
    "RenderedExecutiveCandidate",
    "ReportDocument",
    "assert_candidate_output_clean",
    "build_executive_candidate_document",
    "normalize_candidate_id",
    "render_executive_candidate_html",
    "render_executive_candidate_latex",
    "render_executive_candidate_markdown",
    "render_executive_candidates",
]
