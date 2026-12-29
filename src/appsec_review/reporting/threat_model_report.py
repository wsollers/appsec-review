"""Deterministic Threat Model Report builder and multi-format renderers.

Pairs generated Data-Flow Diagrams (overall system and per-functional-piece views) from
``job_threat_model_generation`` with structured STRIDE candidate threat issue tables
and threat-scoped control assessments. Boundary observations are a separate DFD view.

Every threat entry remains a bounded candidate review question (``THREATS_ARE_QUESTIONS = True``),
never a confirmed security defect. Missing or unassessed coverage is surfaced explicitly as a
named gap, never as proof that a scope is clean.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from appsec_review.jobs.engineering_contracts import THREAT_MODEL_REPORT_SCHEMA
from appsec_review.reporting.detailed_finding_report import (
    sanitize_report_path,
    sanitize_report_text as _base_sanitize_report_text,
)
from appsec_review.reporting.html import render_html
from appsec_review.reporting.latex import (
    DEFAULT_HEAD_LABEL,
    SKELETON,
    _ASCII,
    _DFD_STRUCTURAL_KINDS,
    _bar_chart,
    _chart_close,
    _chart_open,
    _fit,
    _flow_diagram,
    _inline_cut,
    _legend,
    _pt,
    _stats,
    _trunc,
    badge as _latex_badge,
    default_template_dir,
)
from appsec_review.reporting.model import (
    Bar,
    BarChart,
    Block,
    Box,
    Bullets,
    Cell,
    Code,
    DfdBoundary,
    DfdDiagram,
    DfdEdge,
    DfdNode,
    Document,
    Field,
    Fields,
    FlowDiagram,
    Heading,
    IdList,
    Item,
    Legend,
    Note,
    PageBreak,
    Para,
    PngFigure,
    Stat,
    Stats,
    Table,
    Truncation,
)
from appsec_review.reporting.text import clean, tex, tex_code_line, tex_mono
from appsec_review.reporting.threat_model_coverage import (
    COVERAGE_TITLE,
    build_coverage,
    coverage_blocks,
    coverage_intro,
    more_reasons_line,
    reason_line,
)
from appsec_review.reporting.tokens import STYLE_BY_KIND, BoxKind
from appsec_review.storage import atomic_bytes
from appsec_review.threat_model.contract import (
    THREAT_MODEL_SCHEMA,
    ControlAssessment,
    ControlAssessmentState,
    ExpectedControl,
    Limits,
    MitigationState,
    PriorityFactorKind,
)
from appsec_review.threat_model.control_places import failure_note
from appsec_review.threat_model.layout import LayoutGraph, layout_dfd

RENDERER_ID = "appsec-review-threat-model-report/2"
LEGACY_MODEL_SCHEMA = "appsec-review/generated-threat-model/1"
SOURCE_DATE_EPOCH = 0

ISSUE_TABLE_HEADERS: tuple[str, str, str, str] = (
    "Finding ID",
    "STRIDE CAT",
    "Expected controls",
    "Description of issue",
)
ISSUE_TABLE_WIDTHS: tuple[float, float, float, float] = (0.19, 0.14, 0.22, 0.45)

PIECE_ISSUE_TABLE_HEADERS: tuple[str, str, str, str, str] = (
    "Finding ID",
    "STRIDE CAT",
    "Priority",
    "Affected Element / Flow",
    "Title & Control Status",
)
PIECE_ISSUE_TABLE_WIDTHS: tuple[float, float, float, float, float] = (0.14, 0.14, 0.08, 0.26, 0.38)

_FINDING_ID_RE = re.compile(r"^TM-\d+$")
_CARD_TITLE_FINDING_RE = re.compile(r"^(TM-\d+)\s+\u2014\s+")
_LEADING_PRIORITY_RE = re.compile(r"^\[P\d+\]\s*")
_TRAILING_THREAT_ID_RE = re.compile(r"\s*\[threat:[^\]]+\]\s*$")

STRIDE_SHORT_LABELS: Mapping[str, tuple[str, str]] = {
    "spoofing": ("S", "S (Spoofing)"),
    "tampering": ("T", "T (Tampering)"),
    "repudiation": ("R", "R (Repudiation)"),
    "information_disclosure": ("I", "I (Info Disclosure)"),
    "denial_of_service": ("D", "D (Denial of Service)"),
    "elevation_of_privilege": ("E", "E (Elevation of Priv.)"),
}
STRIDE_ORDER: Mapping[str, int] = {
    "spoofing": 0,
    "tampering": 1,
    "repudiation": 2,
    "information_disclosure": 3,
    "denial_of_service": 4,
    "elevation_of_privilege": 5,
}
PRIORITY_ORDER: Mapping[str, tuple[int, str]] = {
    "priority_1_immediate": (1, "P1"),
    "priority_1_critical": (1, "P1"),
    "priority_2_elevated": (2, "P2"),
    "priority_3_standard": (3, "P3"),
    "priority_4_background": (4, "P4"),
}
MITIGATION_ORDER: Mapping[str, int] = {
    "unmitigated": 0,
    "unknown": 1,
    "partially_mitigated": 2,
    "mitigated": 3,
}

_SLUG_UNSAFE_RE = re.compile(r"[^a-z0-9-]+")
_OWASP_GAP_TOKEN_RE = re.compile(r"\bowasp-gap:[0-9a-f]{16,64}\b", re.IGNORECASE)
_BARE_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def sanitize_report_text(value: Any, *, code: bool = False, single_line: bool = True, max_len: int = 512) -> str:
    raw = "" if value is None else str(value)
    if not raw:
        return ""
    saved: list[str] = []

    def _stash(match: re.Match[str]) -> str:
        idx = len(saved)
        saved.append(match.group(0))
        return f"__OWASP_GAP_REF_{idx}__"

    shielded = _OWASP_GAP_TOKEN_RE.sub(_stash, raw)
    cleaned = _base_sanitize_report_text(shielded, code=code, single_line=single_line, max_len=max_len + 64 * len(saved))
    for idx, token_val in enumerate(saved):
        cleaned = cleaned.replace(f"__OWASP_GAP_REF_{idx}__", token_val)
    if len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


@dataclass(frozen=True, slots=True)
class PieceReportView:
    """Resolved piece-scoped DFD, threat model, evidence, and standalone SVG."""

    piece_id: str
    slug: str
    name: str
    kind: str
    summary: str
    dfd: Mapping[str, Any]
    threat_model: Mapping[str, Any]
    evidence: Mapping[str, Any]
    svg: str


@dataclass(frozen=True, slots=True)
class BuiltThreatModelReport:
    """Deterministic report payload, Document AST, and diagram SVG map."""

    payload: Mapping[str, Any]
    document: Document
    diagrams: Mapping[str, bytes]


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def piece_slug(piece: Mapping[str, Any], used_slugs: set[str]) -> str:
    raw_slug = _text(piece.get("slug") or piece.get("name") or piece.get("id")).lower()
    base = _SLUG_UNSAFE_RE.sub("-", raw_slug).strip("-")[:48] or "piece"
    slug = base
    pid = _text(piece.get("id"))
    if slug in used_slugs:
        suffix = pid.split(":", 1)[-1][:8] or str(len(used_slugs) + 1)
        slug = f"{base[:39]}-{suffix}"
    used_slugs.add(slug)
    return slug


def _layout_to_dfd_diagram(
    *,
    title: str,
    graph: LayoutGraph,
    svg: str,
    caption: str,
    unit: str,
) -> DfdDiagram:
    nodes = tuple(
        DfdNode(
            node_id=node.id,
            kind=node.kind,
            label=sanitize_report_text(node.label, max_len=96),
            x=round(float(node.x), 2),
            y=round(float(node.y), 2),
            width=round(float(node.width), 2),
            height=round(float(node.height), 2),
            stride_letters=tuple(node.stride_letters),
            threat_count=int(node.threat_count),
        )
        for node in graph.nodes
    )
    boundaries = tuple(
        DfdBoundary(
            boundary_id=bnd.id,
            kind=bnd.kind,
            label=sanitize_report_text(bnd.label, max_len=96),
            x=round(float(bnd.x), 2),
            y=round(float(bnd.y), 2),
            width=round(float(bnd.width), 2),
            height=round(float(bnd.height), 2),
            header_lines=tuple(sanitize_report_text(line, max_len=80) for line in bnd.header_lines),
            header_height=round(float(bnd.header_height), 2),
        )
        for bnd in graph.boundaries
    )
    edges = tuple(
        DfdEdge(
            edge_id=edge.id,
            source=edge.source,
            sink=edge.sink,
            label=sanitize_report_text(edge.label, max_len=96),
            crosses_boundary=bool(edge.crosses_boundary),
            points=tuple((round(float(px), 2), round(float(py), 2)) for px, py in edge.points),
            label_x=round(float(edge.label_x), 2),
            label_y=round(float(edge.label_y), 2),
            stride_letters=tuple(edge.stride_letters),
            threat_count=int(edge.threat_count),
            callout_width=round(float(edge.callout_width), 2),
            callout_height=round(float(edge.callout_height), 2),
        )
        for edge in graph.edges
    )
    return DfdDiagram(
        title=sanitize_report_text(title, max_len=140),
        nodes=nodes,
        boundaries=boundaries,
        edges=edges,
        width=int(graph.width),
        height=int(graph.height),
        svg=svg,
        caption=sanitize_report_text(caption, max_len=280),
        unit=sanitize_report_text(unit, max_len=96),
    )


def _clean_locator(raw_loc: Any) -> str:
    txt = _text(raw_loc)
    if not txt:
        return ""
    # Strip trailing @<file_sha256> and #b<start>-<end> byte span for concise human-readable display.
    head = re.sub(r"(?:#b\d+-\d+)?@[a-f0-9]{64}$", "", txt)
    return sanitize_report_path(head, max_len=120)


def _evidence_locator_map(evidence_doc: Mapping[str, Any]) -> dict[str, str]:
    locators: dict[str, str] = {}
    for item in (evidence_doc.get("references") or evidence_doc.get("items") or ()):
        if not isinstance(item, Mapping):
            continue
        ref_id = _text(item.get("ref") or item.get("id"))
        if not ref_id:
            continue
        locator = item.get("locator")
        if isinstance(locator, str) and locator.strip():
            loc_raw = locator.strip()
            if item.get("kind") == "run_artifact" and loc_raw.startswith("/records/"):
                locators[ref_id] = sanitize_report_text(f"{item['entity_id']}#{loc_raw}", code=True, max_len=512)
            elif item.get("kind") == "run_artifact" and _BARE_SHA256_RE.fullmatch(loc_raw):
                src = _text(item.get("entity_kind") or "artifact").strip() or "artifact"
                locators[ref_id] = sanitize_report_text(f"{src}#{loc_raw[:16]}", code=True, max_len=120)
            else:
                locators[ref_id] = _clean_locator(loc_raw)
            continue
        if isinstance(locator, Mapping):
            path = _text(locator.get("path") or locator.get("file") or locator.get("uri"))
            line = locator.get("start_line") or locator.get("line")
            if path and isinstance(line, int) and line > 0:
                locators[ref_id] = sanitize_report_path(f"{path}:{line}", max_len=120)
                continue
            if path:
                locators[ref_id] = sanitize_report_path(path, max_len=120)
                continue
        loc_str = _text(item.get("path") or item.get("entity_id") or item.get("detail"))
        if loc_str:
            locators[ref_id] = sanitize_report_text(loc_str, code=True, max_len=120)
    return locators


def _flow_boundary_controls_list(flow: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    attrs = flow.get("attributes") if isinstance(flow.get("attributes"), Mapping) else {}
    raw = attrs.get("boundary_controls") or flow.get("boundary_controls") or ()
    return [c for c in raw if isinstance(c, Mapping)]


def _subject_names_map(dfd_doc: Mapping[str, Any]) -> dict[str, str]:
    names: dict[str, str] = {}
    for el in dfd_doc.get("elements") or ():
        if isinstance(el, Mapping) and _text(el.get("id")):
            names[_text(el.get("id"))] = sanitize_report_text(el.get("name") or el.get("id"), max_len=80)
    for bnd in (dfd_doc.get("boundaries") or dfd_doc.get("trust_boundaries") or ()):
        if isinstance(bnd, Mapping) and _text(bnd.get("id")):
            names[_text(bnd.get("id"))] = sanitize_report_text(
                bnd.get("name") or f"{bnd.get('kind', 'trust')} boundary",
                max_len=80,
            )
    for flow in dfd_doc.get("flows") or ():
        if isinstance(flow, Mapping) and _text(flow.get("id")):
            fid = _text(flow.get("id"))
            src = names.get(_text(flow.get("source")), _text(flow.get("source")))
            tgt_raw = _text(flow.get("target") or flow.get("sink"))
            snk = names.get(tgt_raw, tgt_raw)
            data = sanitize_report_text(flow.get("data") or flow.get("interaction") or "flow", max_len=48)
            names[fid] = f"{src} -> {snk} ({data})"
    return names


def _primary_subject_id(threat: Mapping[str, Any]) -> str:
    explicit = _text(threat.get("subject"))
    if explicit:
        return explicit
    for fid in threat.get("flow_ids") or ():
        if _text(fid):
            return _text(fid)
    for eid in threat.get("element_ids") or ():
        if _text(eid):
            return _text(eid)
    for bid in threat.get("boundary_ids") or ():
        if _text(bid):
            return _text(bid)
    return ""


def _control_details(
    threat: Mapping[str, Any], model_schema: str, locators: Mapping[str, str],
) -> dict[str, Any]:
    mitigation = threat["mitigation"]
    mitigation_refs = {item["ref"] for item in mitigation["evidence"]}

    def citations(refs: Sequence[str]) -> list[dict[str, str]]:
        result = []
        for ref in refs:
            if ref not in mitigation_refs or ref not in locators:
                raise ValueError(f"{threat['id']}: unresolved threat-specific mitigation citation {ref}")
            result.append({"ref": ref, "locator": locators[ref]})
        return result

    if model_schema == LEGACY_MODEL_SCHEMA:
        labels = []
        for control in threat.get("related_controls") or ():
            label = _text(control.get("control_id") or control.get("name") or control.get("title"))
            state = _text(control.get("status") or control.get("state"))
            if label:
                labels.append(sanitize_report_text(f"{label} ({state})" if state else label, max_len=180))
        return {"legacy_mitigation": {
            "state": sanitize_report_text(mitigation["state"]),
            "related_controls": labels,
            "citations": citations(sorted(mitigation_refs)),
        }}

    assessments = []
    for record in threat["control_assessments"]:
        expected = record["expected"]
        assessment = ControlAssessment(**{
            **record,
            "expected": ExpectedControl(**expected) if expected is not None else None,
            "state": ControlAssessmentState(record["state"]),
            "evidence_refs": tuple(record["evidence_refs"]),
        })
        assessments.append({
            "expected": {**expected, "release": sanitize_report_text(expected["release"])} if expected else None,
            "unmapped_reason": sanitize_report_text(assessment.unmapped_reason) if assessment.unmapped_reason else None,
            "state": assessment.state.value,
            "established": sanitize_report_text(assessment.established) if assessment.established else None,
            "citations": citations(assessment.evidence_refs),
            "missing_fact": sanitize_report_text(assessment.missing_fact),
            "supplier_role": sanitize_report_text(assessment.supplier_role),
        })
    if mitigation["state"] != MitigationState.GAP_IDENTIFIED.value:
        return {"control_assessments": assessments}
    supporting = {item["ref"] for row in assessments for item in row["citations"]}
    failure = next((item["reason"] for item in threat.get("priority_factors") or ()
                    if item["factor"] == PriorityFactorKind.MITIGATION.value), "verified control failure")
    return {"control_assessments": assessments, "verified_failure": {
        "summary": sanitize_report_text(failure), "citations": citations(sorted(mitigation_refs - supporting))}}


def _threat_stride(item: Mapping[str, Any]) -> str:
    return _text(item.get("stride") or item.get("category"))


def _sort_threats(threats: Sequence[Mapping[str, Any]], *, legacy: bool) -> list[Mapping[str, Any]]:
    def _key(item: Mapping[str, Any]) -> tuple[int, int, int, str]:
        prio_rank = PRIORITY_ORDER.get(_text(item.get("priority")), (9, "P?"))[0]
        mit = item.get("mitigation") if isinstance(item.get("mitigation"), Mapping) else {}
        mit_rank = MITIGATION_ORDER.get(_text(mit.get("state")), 9) if legacy else 0
        cat_rank = STRIDE_ORDER.get(_threat_stride(item), 9)
        return (prio_rank, mit_rank, cat_rank, _text(item.get("id")))

    return sorted(
        (t for t in threats if isinstance(t, Mapping) and _text(t.get("id"))),
        key=_key,
    )


def _build_issue_entries(
    threats: Sequence[Mapping[str, Any]],
    *,
    dfd_doc: Mapping[str, Any],
    model_schema: str,
    evidence_doc: Mapping[str, Any],
    max_threats: int,
    finding_ids: Mapping[str, str] | None = None,
) -> tuple[list[dict[str, Any]], Truncation | None, dict[str, str]]:
    if model_schema not in (THREAT_MODEL_SCHEMA, LEGACY_MODEL_SCHEMA):
        raise ValueError(f"unsupported generated threat model schema: {model_schema!r}")
    ordered = _sort_threats(threats, legacy=model_schema == LEGACY_MODEL_SCHEMA)
    resolved_ids: dict[str, str] = dict(finding_ids or {})
    next_seq = len(resolved_ids) + 1
    for item in ordered:
        raw_id = _text(item.get("id"))
        if raw_id and raw_id not in resolved_ids:
            resolved_ids[raw_id] = f"TM-{next_seq:04d}"
            next_seq += 1

    locators = _evidence_locator_map(evidence_doc)
    subject_names = _subject_names_map(dfd_doc)

    truncation: Truncation | None = None
    if len(ordered) > max_threats:
        omitted = ordered[max_threats:]
        whole_ids = "\n".join(_text(item.get("id")) for item in ordered).encode("utf-8")
        truncation = Truncation(
            omitted=len(omitted),
            unit="candidate threats",
            sha256=hashlib.sha256(whole_ids).hexdigest(),
        )
        ordered = ordered[:max_threats]

    entries: list[dict[str, Any]] = []
    for threat in ordered:
        raw_tid = _text(threat.get("id"))
        tid = resolved_ids.get(raw_tid) or sanitize_report_text(raw_tid, code=True, max_len=64)
        cat_raw = _threat_stride(threat)
        stride_letter, stride_display = STRIDE_SHORT_LABELS.get(
            cat_raw,
            ("?", sanitize_report_text(cat_raw or "unknown", max_len=32)),
        )
        prio_tag = PRIORITY_ORDER.get(_text(threat.get("priority")), (9, "P4"))[1]
        title = sanitize_report_text(threat.get("title"), max_len=140)
        question = sanitize_report_text(threat.get("question"), max_len=200)
        subject_id = _primary_subject_id(threat)
        subject_disp = subject_names.get(subject_id, sanitize_report_text(subject_id, max_len=72))

        primary_loc = ""
        for ev_ref in threat.get("evidence") or ():
            if isinstance(ev_ref, Mapping) and ev_ref.get("locator"):
                primary_loc = _clean_locator(ev_ref.get("locator"))
                if primary_loc:
                    break
            ev_key = _text(ev_ref.get("ref")) if isinstance(ev_ref, Mapping) else _text(ev_ref)
            if ev_key in locators:
                primary_loc = locators[ev_key]
                break

        desc_parts = [f"[{prio_tag}]"]
        if title:
            desc_parts.append(f"{title}:")
        if question:
            desc_parts.append(question)
        elif subject_disp:
            desc_parts.append(f"Subject: {subject_disp}.")
        if primary_loc:
            desc_parts.append(f"(Question source: {primary_loc})")
        if raw_tid:
            desc_parts.append(f"[{sanitize_report_text(raw_tid, code=True, max_len=40)}]")
        description = sanitize_report_text(" ".join(desc_parts), max_len=360)

        entries.append(
            {
                "finding_id": tid,
                "stride_letter": stride_letter,
                "stride_category": cat_raw or "unknown",
                "stride_display": stride_display,
                "priority": _text(threat.get("priority")) or "priority_4_background",
                "threat_id": raw_tid,
                **_control_details(threat, model_schema, locators),
                "subject": subject_id,
                "subject_display": subject_disp,
                "primary_locator": primary_loc,
                "description": description,
            }
        )
    return entries, truncation, resolved_ids


def _expected_summary(row: Mapping[str, Any]) -> str:
    if "legacy_mitigation" in row:
        return "Not assessed (legacy model)"
    if not row["control_assessments"]:
        return "No scoped assessment recorded"
    labels = list(dict.fromkeys(
        a["expected"]["requirement_id"] if a["expected"] else "No supported exact ASVS mapping"
        for a in row["control_assessments"]
    ))
    return ", ".join(labels[:3]) + (f" (+{len(labels) - 3} more; see details)" if len(labels) > 3 else "")


def _assessment_fields(row: Mapping[str, Any]) -> list[tuple[str, tuple[Field, ...]]]:
    def cited(items: Sequence[Mapping[str, str]]) -> list[Field]:
        return [Field("Citation", f"{item['ref']} — {item['locator']}") for item in items]

    finding = row["finding_id"]
    if "legacy_mitigation" in row:
        legacy = row["legacy_mitigation"]
        return [(f"{finding} — Legacy recorded mitigation", (
            Field("Recorded state", legacy["state"]),
            *(Field("Recorded related control", label) for label in legacy["related_controls"]),
            *cited(legacy["citations"]),
            Field("Scope", "Historical record; no threat-specific control assessment was recorded."),
        ))]

    details = []
    if (failure := row.get("verified_failure")) is not None:
        details.append((f"{finding} — Verified control failure", (
            Field("Verified failure", failure["summary"]), *cited(failure["citations"]))))
    for item in row["control_assessments"]:
        expected = item["expected"]
        nothing = ("No supporting evidence; see the verified failure." if failure_note(item["missing_fact"])
                   else "Nothing established by threat-specific evidence.")
        if expected is None:
            title = f"{finding} — No supported exact ASVS mapping"
            mapping = (Field("Mapping gap", item["unmapped_reason"]),)
        else:
            title = f"{finding} — Expected control {expected['requirement_id']}"
            mapping = (
                Field("Failure mode", expected["failure_mode"]),
                Field("Crosswalk release", expected["release"]),
                Field("Release SHA-256", expected["release_sha256"], mono=True),
            )
        details.append((title, (
            *mapping,
            Field("Assessment", item["state"].replace("_", " ").capitalize()),
            Field("Established", item["established"] or nothing),
            *cited(item["citations"]),
            Field("Missing fact", item["missing_fact"]),
            Field("Who can supply it", item["supplier_role"]),
        )))
    return details


def _concise_piece_issue_summary(row: Mapping[str, Any]) -> str:
    raw_desc = str(row.get("description") or "")
    stripped = _TRAILING_THREAT_ID_RE.sub("", _LEADING_PRIORITY_RE.sub("", raw_desc)).strip()
    title_part = sanitize_report_text(stripped or raw_desc, max_len=140)
    if "legacy_mitigation" in row:
        state_part = f"Legacy recorded mitigation ({row['legacy_mitigation']['state']})"
    elif not row.get("control_assessments"):
        state_part = "No scoped assessment recorded"
    else:
        assessed = row["control_assessments"]
        failed = [bool(failure_note(a["missing_fact"])) for a in assessed]
        statuses = [f"{a['expected']['requirement_id'] if a['expected'] else 'Unmapped'}: "
                    f"{'Verified failure' if fails else a['state'].replace('_', ' ').capitalize()}"
                    for fails, a in sorted(zip(failed, assessed), key=lambda item: not item[0])]
        if "verified_failure" in row and not any(failed):
            statuses.insert(0, "Verified failure")
        statuses = list(dict.fromkeys(statuses))
        extra = f" (+{len(statuses) - 3} more)" if len(statuses) > 3 else ""
        state_part = "; ".join(statuses[:3]) + extra
    return f"{title_part} — {state_part}" if title_part else state_part


def _piece_xref_cells(row: Mapping[str, Any]) -> tuple[str, str, str, str, str]:
    prio_short = PRIORITY_ORDER.get(str(row.get("priority") or ""), (9, str(row.get("priority") or "P4")))[1]
    subject_disp = sanitize_report_text(
        row.get("subject_display") or row.get("subject") or row.get("primary_locator") or "unscoped",
        max_len=120,
    )
    return (
        str(row["finding_id"]),
        str(row["stride_display"]),
        prio_short,
        subject_disp,
        _concise_piece_issue_summary(row),
    )


def _issue_table_boxes(
    *,
    section_title: str,
    entries: Sequence[Mapping[str, Any]],
    truncation: Truncation | None,
    canonical_rendered_ids: set[str] | None = None,
) -> list[Box]:
    if not entries:
        return [
            Box(
                kind=BoxKind.GAP,
                title=f"{section_title} — Candidate Threat Issues (0)",
                badges=("coverage_gap",),
                items=(
                    Para(
                        "Zero candidate STRIDE threats were enumerated for this scope. "
                        "Treat as an unverified coverage gap, never proof that the scope is clean."
                    ),
                ),
            )
        ]

    rendered_ids = canonical_rendered_ids if canonical_rendered_ids is not None else set()
    rows = tuple(
        (
            Cell(text=str(row["finding_id"]), mono=True),
            Cell(text=str(row["stride_display"])),
            Cell(text=_expected_summary(row)),
            Cell(text=str(row["description"])),
        )
        for row in entries
    )
    boxes: list[Box] = [
        Box(
            kind=BoxKind.CLAIM,
            chip="STRIDE",
            title=f"{section_title} — Candidate Threat Issues ({len(entries)})",
            meta="Candidate review questions (THREATS_ARE_QUESTIONS); verify source before filing findings",
            items=(
                Table(
                    headers=ISSUE_TABLE_HEADERS,
                    rows=rows,
                    widths=ISSUE_TABLE_WIDTHS,
                    omitted=truncation,
                ),
            ),
        )
    ]
    for row in entries:
        fid = str(row["finding_id"])
        if fid in rendered_ids:
            continue
        rendered_ids.add(fid)
        for title, fields in _assessment_fields(row):
            boxes.append(Box(kind=BoxKind.VERIFICATION, title=title, items=(Fields(rows=fields),)))
    return boxes


def _piece_issue_xref_boxes(
    *,
    section_title: str,
    entries: Sequence[Mapping[str, Any]],
    truncation: Truncation | None,
    canonical_rendered_ids: set[str],
) -> list[Box]:
    if not entries:
        return [
            Box(
                kind=BoxKind.GAP,
                title=f"{section_title} — Candidate Threat Issues (0)",
                badges=("coverage_gap",),
                items=(
                    Para(
                        "Zero candidate STRIDE threats were enumerated for this scope. "
                        "Treat as an unverified coverage gap, never proof that the scope is clean."
                    ),
                ),
            )
        ]

    rows = tuple(
        tuple(Cell(text=text, mono=(idx == 0)) for idx, text in enumerate(_piece_xref_cells(row)))
        for row in entries
    )
    boxes: list[Box] = [
        Box(
            kind=BoxKind.CLAIM,
            chip="STRIDE",
            title=f"{section_title} — Candidate Threat Cross-Reference ({len(entries)})",
            meta=(
                "Compact piece summary; full control assessments appear once in the canonical "
                "Overall System Threat Model catalog (follow Finding ID links)."
            ),
            items=(
                Table(
                    headers=PIECE_ISSUE_TABLE_HEADERS,
                    rows=rows,
                    widths=PIECE_ISSUE_TABLE_WIDTHS,
                    omitted=truncation,
                ),
            ),
        )
    ]
    for row in entries:
        fid = str(row["finding_id"])
        if fid in canonical_rendered_ids:
            continue
        canonical_rendered_ids.add(fid)
        for title, fields in _assessment_fields(row):
            boxes.append(Box(kind=BoxKind.VERIFICATION, title=title, items=(Fields(rows=fields),)))
    return boxes


def _boundary_observations(dfd_doc: Mapping[str, Any]) -> list[dict[str, str]]:
    names = _subject_names_map(dfd_doc)
    observations = []
    for flow in sorted(
        (f for f in (dfd_doc.get("flows") or ()) if isinstance(f, Mapping) and f.get("crosses")),
        key=lambda item: _text(item.get("id")),
    ):
        fid = sanitize_report_text(flow.get("id"), code=True, max_len=48)
        tgt_raw = _text(flow.get("target") or flow.get("sink"))
        route = sanitize_report_text(
            f"{names.get(_text(flow.get('source')), _text(flow.get('source')))} -> "
            f"{names.get(tgt_raw, tgt_raw)}",
            max_len=110,
        )
        crosses = ", ".join(
            names.get(_text(bid), sanitize_report_text(bid, max_len=48))
            for bid in (flow.get("crosses") or ())
            if _text(bid)
        )
        controls = _flow_boundary_controls_list(flow)
        crossing = {"flow_id": fid, "route": route, "boundary": sanitize_report_text(crosses, max_len=160)}
        for control in controls:
            ev = control.get("evidence") if isinstance(control.get("evidence"), Mapping) else {}
            raw_ctrl_loc = _text(control.get("locator")).strip() or _text(ev.get("locator")).strip()
            if _BARE_SHA256_RE.fullmatch(raw_ctrl_loc):
                src = _text(control.get("source") or ev.get("entity_kind") or "artifact").strip() or "artifact"
                ev_ref = _text(ev.get("ref")).strip()
                formatted_loc = f"{src}#{raw_ctrl_loc[:16]}" + (f" ({ev_ref})" if ev_ref else "")
                ctrl_locator = sanitize_report_text(formatted_loc, code=True, max_len=120)
            else:
                ctrl_locator = _clean_locator(raw_ctrl_loc)
            observations.append({
                **crossing,
                "label": sanitize_report_text(control.get("control_id") or control.get("name"), max_len=120),
                "state": sanitize_report_text(control.get("state") or control.get("status"), max_len=64),
                "summary": sanitize_report_text(control.get("summary") or control.get("guard_fact"), max_len=320),
                "locator": ctrl_locator,
            })
        attrs = flow.get("attributes") if isinstance(flow.get("attributes"), Mapping) else {}
        gs = attrs.get("guard_summary") if isinstance(attrs.get("guard_summary"), Mapping) else {}
        if gs or not controls:
            summary = (f"Guard observations at {gs.get('guarded_sites', 'unknown')}/"
                       f"{gs.get('total_sites', 'unknown')} sites." if gs else "No boundary observation recorded.")
            observations.append({**crossing, "label": "", "state": "", "summary": summary, "locator": ""})
    return observations


BOUNDARY_TITLE = "Other boundary observations"
BOUNDARY_NOTE = "Crossing context only. These observations are not evidence for any threat-specific control."
BOUNDARY_HEADERS = ("Flow ID", "Source -> Sink", "Trust boundary", "Recorded observation")


def _boundary_cells(row: Mapping[str, str]) -> tuple[str, str, str, str]:
    details = "; ".join(filter(None, (row["label"], row["summary"], row["state"], row["locator"])))
    return row["flow_id"], row["route"], row["boundary"], details


def _coalesce_boundary_observations(observations: Sequence[Mapping[str, str]]) -> list[dict[str, str]]:
    grouped: dict[tuple[str, str, str, str], list[Mapping[str, str]]] = {}
    for obs in observations:
        key = (obs["label"], obs["state"], obs["summary"], obs["locator"])
        grouped.setdefault(key, []).append(obs)
    coalesced: list[dict[str, str]] = []
    for group in grouped.values():
        first = group[0]
        if len(group) == 1:
            coalesced.append(dict(first))
            continue
        flows = list(dict.fromkeys(r["flow_id"] for r in group if r["flow_id"]))
        routes = list(dict.fromkeys(r["route"] for r in group if r["route"]))
        bounds = list(dict.fromkeys(r["boundary"] for r in group if r["boundary"]))
        flow_disp = flows[0] if len(flows) <= 1 else f"{flows[0]} (+{len(flows) - 1} more)"
        route_disp = routes[0] if len(routes) <= 1 else f"{routes[0]} (+{len(routes) - 1} routes)"
        bound_disp = (
            bounds[0]
            if len(bounds) <= 1
            else sanitize_report_text(f"{bounds[0]} (+{len(bounds) - 1} more)", max_len=160)
        )
        coalesced.append({
            "flow_id": flow_disp,
            "route": route_disp,
            "boundary": bound_disp,
            "label": first["label"],
            "state": first["state"],
            "summary": first["summary"],
            "locator": first["locator"],
        })
    return coalesced


def _boundary_controls_box(observations: Sequence[Mapping[str, str]], table_page_rows: int) -> list[Box]:
    _ = table_page_rows
    display_obs = _coalesce_boundary_observations(observations)
    crossing_rows = tuple(
        tuple(Cell(text=text, mono=(i == 0)) for i, text in enumerate(_boundary_cells(row)))
        for row in display_obs
    )

    if not crossing_rows:
        return [
            Box(
                kind=BoxKind.EVIDENCE,
                title=f"{BOUNDARY_TITLE} (0 crossings)",
                items=(Para("No trust-boundary crossing flows were observed in the generated DFD."),),
            )
        ]

    raw_total = len(observations)
    count_label = (
        f"{raw_total}"
        if len(crossing_rows) == raw_total
        else f"{len(crossing_rows)} unique across {raw_total} observations"
    )
    return [
        Box(
            kind=BoxKind.EVIDENCE,
            title=f"{BOUNDARY_TITLE} ({count_label})",
            meta=BOUNDARY_NOTE,
            items=(
                Table(
                    headers=BOUNDARY_HEADERS,
                    rows=crossing_rows,
                    widths=(0.20, 0.30, 0.22, 0.28),
                ),
            ),
        )
    ]


def _sliced_bullets(lines: Sequence[str], cap: int, unit: str) -> Bullets:
    shown = tuple(lines[:cap])
    omitted = (
        Truncation(
            omitted=len(lines) - cap,
            unit=unit,
            sha256=hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest(),
        )
        if len(lines) > cap
        else None
    )
    return Bullets(items=shown, omitted=omitted)


def _roles_and_assumptions_boxes(tm_doc: Mapping[str, Any]) -> list[Box]:
    boxes: list[Box] = []
    roles = [r for r in (tm_doc.get("roles") or ()) if isinstance(r, Mapping)]
    if roles:
        all_roles = [
            sanitize_report_text(
                f"{r.get('name') or r.get('id')} [{r.get('trust_level') or r.get('privilege') or r.get('kind') or 'unspecified'}]: "
                f"{r.get('description') or 'Observed principal/role'}",
                max_len=220,
            )
            for r in roles
        ]
        boxes.append(
            Box(
                kind=BoxKind.VERIFICATION,
                chip="ROLES",
                title=f"Documented Security Roles & Principals ({len(roles)})",
                items=(_sliced_bullets(all_roles, 24, "roles"),),
            )
        )

    assumptions = [a for a in (tm_doc.get("assumptions") or ()) if isinstance(a, Mapping)]
    if assumptions:
        all_assumptions = [
            sanitize_report_text(
                f"[{a.get('category') or 'scope'} | {a.get('state') or a.get('status') or 'unverified'}] "
                f"{a.get('statement') or a.get('id')}",
                max_len=240,
            )
            for a in assumptions
        ]
        boxes.append(
            Box(
                kind=BoxKind.RESULT,
                chip="ASSUMPTIONS",
                title=f"STRIDE Scope & Trust Assumptions ({len(assumptions)})",
                items=(_sliced_bullets(all_assumptions, 24, "assumptions"),),
            )
        )

    return boxes


def build_threat_model_report(
    *,
    run_id: str,
    target_snapshot_id: str,
    upstream_handoff: Mapping[str, Any],
    system_dfd: Mapping[str, Any],
    system_threat_model: Mapping[str, Any],
    system_evidence: Mapping[str, Any],
    system_result: Mapping[str, Any],
    system_svg: str,
    pieces: Sequence[PieceReportView] = (),
    layout_limits: Limits | None = None,
    max_threats_per_section: int = 200,
    table_page_rows: int = 18,
    include_pieces: bool = True,
    include_roles_and_assumptions: bool = True,
    include_boundary_controls: bool = True,
    gaps_path: str | None = None,
    model_path: str | None = None,
) -> BuiltThreatModelReport:
    """Build deterministic Threat Model Report JSON payload, Document AST, and SVG bundle."""
    limits = layout_limits or Limits()
    diagrams: dict[str, bytes] = {}
    system_svg_rel = "diagrams/system-dfd.svg"
    if system_svg.strip():
        diagrams[system_svg_rel] = system_svg.encode("utf-8")

    sys_graph = layout_dfd(system_dfd, system_threat_model, limits, piece_id=None)
    sys_threats = [t for t in (system_threat_model.get("threats") or ()) if isinstance(t, Mapping)]
    sys_entries, sys_trunc, finding_ids = _build_issue_entries(
        sys_threats,
        dfd_doc=system_dfd,
        model_schema=_text(system_threat_model.get("schema")),
        evidence_doc=system_evidence,
        max_threats=max_threats_per_section,
    )

    gaps = [g for g in (system_result.get("gaps") or ()) if isinstance(g, Mapping)]
    crossing_count = sum(
        1 for f in (system_dfd.get("flows") or ()) if isinstance(f, Mapping) and f.get("crosses")
    )

    stride_counts: dict[str, int] = {cat: 0 for cat in STRIDE_ORDER}
    for threat in sys_threats:
        cat = _threat_stride(threat)
        if cat in stride_counts:
            stride_counts[cat] += 1

    blocks: list[Block] = [
        Heading(
            level=1,
            text="Executive Threat Model Summary",
            anchor="threat-model-summary",
            subtitle="Generated STRIDE architecture views, boundary controls, and candidate review questions",
        ),
        Note(
            "Generated DFD diagrams and STRIDE threat rows are routing context derived from accepted "
            "analysis artifacts (THREATS_ARE_QUESTIONS). Every row requires source verification before "
            "becoming a confirmed defect; missing or skipped inputs remain named coverage gaps."
        ),
        Stats(
            items=(
                Stat("DFD Elements", str(len(system_dfd.get("elements") or ()))),
                Stat("Flows (Crossings)", f"{len(system_dfd.get('flows') or ())} ({crossing_count})"),
                Stat("Candidate Threats", str(len(sys_threats)), tone="proposed" if sys_threats else "coverage_gap"),
                Stat("Functional Pieces", str(len(pieces) if include_pieces else 0)),
                Stat("Named Gaps", str(len(gaps)), tone="coverage_gap" if gaps else "confirmed"),
            )
        ),
        BarChart(
            title="Candidate Threats by STRIDE Category",
            unit="candidate questions",
            bars=tuple(
                Bar(
                    label=STRIDE_SHORT_LABELS[cat][1],
                    value=float(stride_counts[cat]),
                    display=str(stride_counts[cat]),
                    tone="proposed" if stride_counts[cat] > 0 else "neutral",
                )
                for cat in STRIDE_ORDER
            ),
            caption="Counts reflect enumerated STRIDE review questions across the system DFD; 0 is never proof of absence.",
        ),
    ]

    coverage = build_coverage(system_threat_model, system_result, gaps_path=gaps_path, model_path=model_path)
    blocks.extend(coverage_blocks(coverage))

    sys_observations = _boundary_observations(system_dfd) if include_boundary_controls else None
    if sys_observations is not None:
        blocks.extend(_boundary_controls_box(sys_observations, table_page_rows))
    if include_roles_and_assumptions:
        blocks.extend(_roles_and_assumptions_boxes(system_threat_model))

    # Section 2: Overall System Threat Model (SVG + 4-column issues table underneath)
    blocks.append(
        Heading(
            level=1,
            text="Overall System Threat Model",
            anchor="overall-system-threat-model",
            subtitle="High-level subsystem & data-store DFD paired with system-wide STRIDE candidate issues",
            new_page=True,
        )
    )
    declared_sys_boundaries = len(system_dfd.get("boundaries") or system_dfd.get("trust_boundaries") or ())
    sys_boundary_caption = (
        f"{len(sys_graph.boundaries)} boundaries "
        f"({len(sys_graph.boundaries)} active of {declared_sys_boundaries} declared boundaries)"
        if declared_sys_boundaries > len(sys_graph.boundaries)
        else f"{len(sys_graph.boundaries)} boundaries"
    )
    blocks.append(
        _layout_to_dfd_diagram(
            title="Overall System Data-Flow & STRIDE Diagram",
            graph=sys_graph,
            svg=system_svg,
            caption=(
                f"System DFD: {len(sys_graph.nodes)} elements, {len(sys_graph.edges)} flows, "
                f"{sys_boundary_caption}, {len(sys_threats)} candidate threats."
            ),
            unit=f"{len(sys_graph.nodes)} nodes / {len(sys_graph.edges)} flows",
        )
    )
    canonical_rendered_ids: set[str] = set()
    blocks.extend(
        _issue_table_boxes(
            section_title="Overall System",
            entries=sys_entries,
            truncation=sys_trunc,
            canonical_rendered_ids=canonical_rendered_ids,
        )
    )

    piece_sections_json: list[dict[str, Any]] = []
    if include_pieces and pieces:
        blocks.append(
            Heading(
                level=1,
                text="Subsystem & Functional Piece Threat Models",
                anchor="piece-threat-models",
                subtitle="Per-piece isolated DFDs paired with piece-scoped STRIDE candidate issues",
                new_page=True,
            )
        )
        ordered_pieces = sorted(pieces, key=lambda p: (p.slug, p.piece_id))
        for idx, piece in enumerate(ordered_pieces):
            if idx > 0:
                blocks.append(PageBreak())
            piece_svg_rel = f"diagrams/pieces/{piece.slug}.svg"
            if piece.svg.strip():
                diagrams[piece_svg_rel] = piece.svg.encode("utf-8")

            has_piece_decl = any(
                isinstance(p_rec, Mapping) and _text(p_rec.get("id")) in {piece.piece_id, piece.slug}
                for p_rec in (piece.threat_model.get("pieces") or ())
            )
            piece_graph = layout_dfd(
                piece.dfd,
                piece.threat_model,
                limits,
                piece_id=piece.piece_id if has_piece_decl else None,
            )
            piece_node_count = (
                len(piece_graph.nodes)
                if (piece_graph.nodes or has_piece_decl)
                else len(piece.dfd.get("elements") or ())
            )
            piece_flow_count = (
                len(piece_graph.edges)
                if (piece_graph.edges or has_piece_decl)
                else len(piece.dfd.get("flows") or ())
            )
            piece_threats = [t for t in (piece.threat_model.get("threats") or ()) if isinstance(t, Mapping)]
            piece_entries, piece_trunc, finding_ids = _build_issue_entries(
                piece_threats,
                dfd_doc=piece.dfd,
                model_schema=_text(piece.threat_model.get("schema")),
                evidence_doc=piece.evidence,
                max_threats=max_threats_per_section,
                finding_ids=finding_ids,
            )

            anchor = f"piece-{piece.slug}"
            blocks.append(
                Heading(
                    level=2,
                    text=f"Piece: {sanitize_report_text(piece.name, max_len=96)}",
                    anchor=anchor,
                    subtitle=sanitize_report_text(
                        f"[{piece.kind}] {piece.summary}" if piece.summary else f"[{piece.kind}] {piece.piece_id}",
                        max_len=180,
                    ),
                )
            )
            blocks.append(
                Box(
                    kind=BoxKind.PROVENANCE,
                    chip="PIECE",
                    title=f"{sanitize_report_text(piece.name, max_len=80)} — Scope Metadata",
                    items=(
                        Fields(
                            rows=(
                                Field("Piece ID", piece.piece_id, mono=True),
                                Field("Category", piece.kind, mono=True),
                                Field(
                                    "DFD Scope",
                                    f"{piece_node_count} nodes / {piece_flow_count} flows, "
                                    f"{len(piece_threats)} candidate threats",
                                ),
                            )
                        ),
                    ),
                )
            )
            blocks.append(
                _layout_to_dfd_diagram(
                    title=f"Piece DFD — {sanitize_report_text(piece.name, max_len=80)}",
                    graph=piece_graph,
                    svg=piece.svg,
                    caption=(
                        f"Piece {piece.slug}: {len(piece_graph.nodes)} elements, "
                        f"{len(piece_graph.edges)} flows, {len(piece_threats)} candidate threats."
                    ),
                    unit=f"{len(piece_graph.nodes)} nodes / {len(piece_graph.edges)} flows",
                )
            )
            blocks.extend(
                _piece_issue_xref_boxes(
                    section_title=sanitize_report_text(piece.name, max_len=64),
                    entries=piece_entries,
                    truncation=piece_trunc,
                    canonical_rendered_ids=canonical_rendered_ids,
                )
            )
            piece_observations = _boundary_observations(piece.dfd) if include_boundary_controls else None
            if piece_observations is not None:
                blocks.extend(_boundary_controls_box(piece_observations, table_page_rows))

            piece_sections_json.append(
                {
                    "piece_id": piece.piece_id,
                    "slug": piece.slug,
                    "name": sanitize_report_text(piece.name, max_len=120),
                    "kind": piece.kind,
                    "summary": sanitize_report_text(piece.summary, max_len=280),
                    "diagram_svg_path": piece_svg_rel if piece_svg_rel in diagrams else None,
                    "element_count": piece_node_count,
                    "flow_count": piece_flow_count,
                    "threat_count": len(piece_threats),
                    "truncated_threats": piece_trunc.omitted if piece_trunc else 0,
                    "model_schema": piece.threat_model["schema"],
                    "boundary_observations": piece_observations,
                    "issues": piece_entries,
                }
            )

    has_gaps = bool(gaps) or sys_trunc is not None
    status_badge = "DEGRADED" if has_gaps else ("COMPLETE" if sys_threats or system_dfd.get("elements") else "EMPTY")
    status_tone = "coverage_gap" if has_gaps else ("confirmed" if status_badge == "COMPLETE" else "unresolved")
    handoff_sha = str(upstream_handoff.get("handoff_sha256") or "")

    document = Document(
        title="STRIDE Threat Model Report",
        run_id=run_id,
        subtitle="System and subsystem data-flow diagrams paired with STRIDE candidate threat tables",
        status_badge=status_badge,
        status_tone=status_tone,
        source_date_epoch=SOURCE_DATE_EPOCH,
        ledger_head=handoff_sha[:16] or target_snapshot_id[:16] or "unpinned",
        blocks=tuple(blocks),
        renderer=RENDERER_ID,
        head_label="threat-model handoff",
    )

    payload: dict[str, Any] = {
        "schema": THREAT_MODEL_REPORT_SCHEMA,
        "renderer": RENDERER_ID,
        "run_id": run_id,
        "target_snapshot_id": target_snapshot_id,
        "threats_are_questions": True,
        "upstream": {
            "job_id": str(upstream_handoff.get("job_id") or "job_threat_model_generation"),
            "attempt_id": str(upstream_handoff.get("attempt_id") or ""),
            "handoff_sha256": handoff_sha,
            "terminal_status": str(upstream_handoff.get("terminal_status") or "SUCCEEDED"),
        },
        "counts": {
            "elements": len(system_dfd.get("elements") or ()),
            "flows": len(system_dfd.get("flows") or ()),
            "boundary_crossings": crossing_count,
            "system_threats": len(sys_threats),
            "displayed_system_threats": len(sys_entries),
            "pieces": len(piece_sections_json),
            "roles": len(system_threat_model.get("roles") or ()),
            "assumptions": len(system_threat_model.get("assumptions") or ()),
            "upstream_gaps": len(gaps),
        },
        "coverage": coverage,
        "stride_counts": stride_counts,
        "system": {
            "title": "Overall System Threat Model",
            "diagram_svg_path": system_svg_rel if system_svg_rel in diagrams else None,
            "truncated_threats": sys_trunc.omitted if sys_trunc else 0,
            "model_schema": system_threat_model["schema"],
            "boundary_observations": sys_observations,
            "issues": sys_entries,
        },
        "pieces": piece_sections_json,
    }
    return BuiltThreatModelReport(
        payload=payload,
        document=document,
        diagrams=dict(sorted(diagrams.items())),
    )


def _md_cell(value: Any) -> str:
    return _md_text(sanitize_report_text(value, max_len=640))


def _md_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", r"\|")


def _coverage_markdown(coverage: Mapping[str, Any]) -> list[str]:
    lines = [f"## {COVERAGE_TITLE}", ""]
    for text in coverage_intro(coverage):
        lines.extend([_md_cell(text), ""])
    for topic in coverage["topics"]:
        lines.extend([f"### {_md_cell(topic['title'])} ({topic['count']})", "", _md_cell(topic["explanation"]), ""])
        lines.extend(f"- {_md_text(reason_line(reason))}" for reason in topic["reasons"])
        if more := more_reasons_line(topic):
            lines.append(f"- {more}")
        lines.append("")
    return lines


def render_threat_model_markdown(payload: Mapping[str, Any]) -> str:
    """Render deterministic Markdown threat model report embedding SVGs and 4-column STRIDE tables."""
    if payload.get("schema") != THREAT_MODEL_REPORT_SCHEMA:
        raise ValueError("unsupported threat model report schema; use the original run's rendered report")
    lines: list[str] = [
        f"# STRIDE Threat Model Report — `{_md_cell(payload.get('run_id'))}`",
        "",
        "> **Routing Context (`THREATS_ARE_QUESTIONS`):** Generated diagrams and STRIDE rows are "
        "candidate review questions derived from accepted static/graph artifacts, never confirmed findings. "
        "Missing or skipped upstream coverage remains an unverified gap.",
        "",
        f"- **Target snapshot:** `{_md_cell(payload.get('target_snapshot_id'))}`",
        f"- **Upstream handoff:** `{_md_cell((payload.get('upstream') or {}).get('handoff_sha256'))}`",
    ]
    counts = payload.get("counts") if isinstance(payload.get("counts"), Mapping) else {}
    lines.extend(
        [
            f"- **System DFD:** `{counts.get('elements', 0)}` elements, "
            f"`{counts.get('flows', 0)}` flows (`{counts.get('boundary_crossings', 0)}` boundary crossings), "
            f"`{counts.get('system_threats', 0)}` candidate threats, `{counts.get('pieces', 0)}` pieces",
            "",
        ]
    )

    if isinstance(coverage := payload.get("coverage"), Mapping):
        lines.extend(_coverage_markdown(coverage))

    canonical_md_ids: set[str] = set()

    def _append_section_preamble(
        heading: str,
        section: Mapping[str, Any],
        summary: str = "",
    ) -> None:
        lines.append(heading)
        lines.append("")
        if summary:
            lines.append(sanitize_report_text(summary, max_len=280))
            lines.append("")
        svg_path = section["diagram_svg_path"]
        if svg_path:
            lines.append(f"![{_md_cell(heading.lstrip('# ').strip())}]({svg_path})")
            lines.append("")
        else:
            lines.append("_No SVG diagram available for this scope._")
            lines.append("")

        observations = section["boundary_observations"]
        if observations is not None:
            lines.extend([f"**{BOUNDARY_TITLE}**", "", BOUNDARY_NOTE, ""])
            if observations:
                lines.extend(["| " + " | ".join(BOUNDARY_HEADERS) + " |", "| :--- | :--- | :--- | :--- |"])
                for obs in _coalesce_boundary_observations(observations):
                    lines.append("| " + " | ".join(_md_cell(cell) for cell in _boundary_cells(obs)) + " |")
            else:
                lines.append("No trust-boundary crossing flows were observed in the generated DFD.")
            lines.append("")

    def _append_canonical_cards(issues: Sequence[Mapping[str, Any]]) -> None:
        any_cards = False
        for row in issues:
            fid = str(row.get("finding_id") or "")
            if fid in canonical_md_ids:
                continue
            canonical_md_ids.add(fid)
            cards = _assessment_fields(row)
            if not cards:
                continue
            if not any_cards:
                lines.append("")
                any_cards = True
            for idx, (title, fields) in enumerate(cards):
                anchor_prefix = f'<a id="tm-{fid}"></a>' if idx == 0 and _FINDING_ID_RE.fullmatch(fid) else ""
                lines.extend([f"{anchor_prefix}**{_md_cell(title)}**", ""])
                lines.extend(f"- **{field.label}:** {_md_cell(field.value)}" for field in fields)
                lines.append("")

    def _append_system_section(section: Mapping[str, Any]) -> None:
        _append_section_preamble("## Overall System Threat Model", section)
        issues = section["issues"]
        if not issues:
            lines.append(
                "_Zero candidate STRIDE threats enumerated for this scope "
                "(unverified coverage gap, never proof of clean scope)._"
            )
            lines.append("")
            return

        lines.append("| " + " | ".join(ISSUE_TABLE_HEADERS) + " |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for row in issues:
            fid = str(row.get("finding_id") or "")
            has_cards = bool(_assessment_fields(row))
            if _FINDING_ID_RE.fullmatch(fid):
                fid_cell = f"[`{fid}`](#tm-{fid})" if has_cards else f'<a id="tm-{fid}"></a>`{fid}`'
            else:
                fid_cell = f"`{_md_cell(fid)}`"
            lines.append(
                f"| {fid_cell} "
                f"| {_md_cell(row.get('stride_display'))} "
                f"| {_md_cell(_expected_summary(row))} "
                f"| {_md_cell(row.get('description'))} |"
            )
        _append_canonical_cards(issues)
        truncated = section["truncated_threats"]
        if truncated > 0:
            lines.append(f"_Truncated {truncated} additional candidate threat row(s) per configured limit._")
            lines.append("")
        elif lines[-1] != "":
            lines.append("")

    def _append_piece_section(piece: Mapping[str, Any]) -> None:
        _append_section_preamble(
            f"### Piece: {_md_cell(piece.get('name') or piece.get('slug'))}",
            piece,
            summary=f"[{piece.get('kind')}] {piece.get('summary') or piece.get('piece_id')}",
        )
        issues = piece["issues"]
        if not issues:
            lines.append(
                "_Zero candidate STRIDE threats enumerated for this scope "
                "(unverified coverage gap, never proof of clean scope)._"
            )
            lines.append("")
            return

        lines.append("| " + " | ".join(PIECE_ISSUE_TABLE_HEADERS) + " |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for row in issues:
            fid, stride_disp, prio_short, subj_disp, status_disp = _piece_xref_cells(row)
            if _FINDING_ID_RE.fullmatch(fid):
                has_target = fid in canonical_md_ids or bool(_assessment_fields(row))
                fid_cell = f"[`{fid}`](#tm-{fid})" if has_target else f'<a id="tm-{fid}"></a>`{fid}`'
            else:
                fid_cell = f"`{_md_cell(fid)}`"
            lines.append(
                f"| {fid_cell} "
                f"| {_md_cell(stride_disp)} "
                f"| {_md_cell(prio_short)} "
                f"| {_md_cell(subj_disp)} "
                f"| {_md_cell(status_disp)} |"
            )
        _append_canonical_cards(issues)
        truncated = piece["truncated_threats"]
        if truncated > 0:
            lines.append(f"_Truncated {truncated} additional candidate threat row(s) per configured limit._")
            lines.append("")
        elif lines[-1] != "":
            lines.append("")

    system_sec = payload.get("system") if isinstance(payload.get("system"), Mapping) else {}
    _append_system_section(system_sec)

    pieces = [p for p in (payload.get("pieces") or ()) if isinstance(p, Mapping)]
    if pieces:
        lines.append("## Subsystem & Functional Piece Threat Models")
        lines.append("")
        for piece in pieces:
            _append_piece_section(piece)

    return "\n".join(lines).rstrip() + "\n"


_HTML_CARD_H4_RE = re.compile(r"<h4>(TM-\d+)(\s+\u2014\s+[^<]*)</h4>")
_HTML_TABLE_FID_RE = re.compile(r"<td><code>(TM-\d+)</code></td>")


def render_threat_model_html(document: Document) -> str:
    raw = render_html(document)
    anchored: set[str] = set()

    def _anchor_card(match: re.Match[str]) -> str:
        fid, rest = match.group(1), match.group(2)
        if fid in anchored:
            return match.group(0)
        anchored.add(fid)
        return f'<h4 id="tm-{fid}">{fid}{rest}</h4>'

    with_card_anchors = _HTML_CARD_H4_RE.sub(_anchor_card, raw)

    def _link_table_cell(match: re.Match[str]) -> str:
        fid = match.group(1)
        if fid in anchored:
            return f'<td><a href="#tm-{fid}"><code>{fid}</code></a></td>'
        anchored.add(fid)
        return f'<td id="tm-{fid}"><code>{fid}</code></td>'

    return _HTML_TABLE_FID_RE.sub(_link_table_cell, with_card_anchors)


_TM_LATEX_PREAMBLE_EXTRAS = r"""\usepackage{longtable}
\setlength{\headheight}{18pt}
\setlength{\LTleft}{0pt}
\setlength{\LTright}{0pt}
\setlength{\LTpre}{3pt}
\setlength{\LTpost}{4pt}
\makeatletter
\renewcommand{\@pnumwidth}{2.4em}
\renewcommand{\@tocrmarg}{3.2em}
\makeatother
\renewcommand{\chip}[2]{{\setlength{\fboxsep}{2.2pt}\colorbox{#1-accent}{\sffamily\bfseries\fontsize{6.6}{7.4}\selectfont\textcolor{white}{\strut #2}}}}
\renewcommand{\badge}[2]{{\setlength{\fboxsep}{2.2pt}\colorbox{verdict-#1}{\sffamily\bfseries\fontsize{6.8}{7.6}\selectfont\textcolor{white}{\strut #2}}}}
\AtBeginDocument{%
  \begingroup\sffamily\bfseries\fontsize{8}{9.5}\selectfont\xdef\dfdbndfnt{\the\font}\endgroup
  \begingroup\sffamily\fontsize{7.2}{8.6}\selectfont\xdef\dfdedgefnt{\the\font}\endgroup
  \begingroup\sffamily\bfseries\fontsize{8.8}{10.5}\selectfont\xdef\dfdnodefnt{\the\font}\endgroup
  \begingroup\sffamily\bfseries\fontsize{6.4}{7.6}\selectfont\xdef\dfdkindfnt{\the\font}\endgroup
  \begingroup\ttfamily\bfseries\fontsize{6.2}{7.2}\selectfont\xdef\dfdstridefnt{\the\font}\endgroup
}
\newcommand{\dfdbnd}[6]{%
  \begingroup\colorlet{dfdtmp}{#1!55!white}%
  \pgfsetfillcolor{dfdtmp}\pgfsetstrokecolor{#2}\pgfsetlinewidth{0.9pt}%
  \pgfsetdash{{3pt}{2pt}}{0pt}\pgfsetcornersarced{\pgfpoint{5pt}{5pt}}%
  \pgfpathrectanglecorners{\pgfpointxy{#3}{#4}}{\pgfpointxy{#5}{#6}}%
  \pgfusepath{fill,stroke}\endgroup}
\newcommand{\dfdrect}[8]{%
  \begingroup\pgfsetfillcolor{#1}\pgfsetstrokecolor{#2}\pgfsetlinewidth{#3}%
  \pgfsetcornersarced{\pgfpoint{#4}{#4}}%
  \pgfpathrectanglecorners{\pgfpointxy{#5}{#6}}{\pgfpointxy{#7}{#8}}%
  \pgfusepath{fill,stroke}\endgroup}
\newcommand{\dfdstore}[4]{%
  \begingroup\pgfsetfillcolor{feedback-fill}%
  \pgfpathrectanglecorners{\pgfpointxy{#1}{#2}}{\pgfpointxy{#3}{#4}}\pgfusepath{fill}%
  \pgfsetstrokecolor{feedback-accent}\pgfsetlinewidth{1.35pt}%
  \pgfpathmoveto{\pgfpointxy{#1}{#2}}\pgfpathlineto{\pgfpointxy{#3}{#2}}%
  \pgfpathmoveto{\pgfpointxy{#1}{#4}}\pgfpathlineto{\pgfpointxy{#3}{#4}}%
  \pgfusepath{stroke}\endgroup}
\newcommand{\dfdpoly}[3]{%
  \begingroup\pgfsetstrokecolor{#1}\pgfsetlinewidth{0.95pt}#2%
  #3\pgfusepath{stroke}\endgroup}
\newcommand{\dfdarrow}[7]{%
  \begingroup\pgfsetfillcolor{#1}%
  \pgfpathmoveto{\pgfpointxy{#2}{#3}}\pgfpathlineto{\pgfpointxy{#4}{#5}}%
  \pgfpathlineto{\pgfpointxy{#6}{#7}}\pgfpathclose\pgfusepath{fill}\endgroup}
\newcommand{\dfdtw}[4]{\pgftext[left,at={\pgfpointxy{#1}{#2}}]{\color{#3}\dfdbndfnt #4}}
\newcommand{\dfdtc}[5]{\pgftext[at={\pgfpointxy{#1}{#2}}]{\color{#3}#4 #5}}
\newcommand{\dfdtag}[3]{\pgftext[at={\pgfpointxy{#1}{#2}}]{{\setlength{\fboxsep}{1.2pt}\fboxrule=0.4pt\fcolorbox{claim-accent}{claim-fill}{\color{claim-accent}\dfdstridefnt #3}}}}
\newcommand{\tmboxheader}[5]{%
  \par\vspace{5pt}\needspace{5\baselineskip}%
  \noindent{\setlength{\fboxsep}{0pt}\colorbox{#1-accent}{\hspace{2.6pt}%
    \colorbox{#1-fill}{\hspace{7pt}\parbox{\dimexpr\linewidth-16.6pt\relax}{%
      \vspace{4pt}\raggedright%
      \chip{#1}{#2}\enspace{\sffamily\bfseries\fontsize{9.2}{11.5}\selectfont\textcolor{ink}{#3}}%
      \ifstrempty{#5}{}{\enspace #5}%
      \ifstrempty{#4}{}{\par\vspace{1.5pt}{\fontsize{7.4}{9.5}\selectfont\color{muted}#4}}%
      \vspace{4pt}%
    }\hspace{7pt}}%
  }}\par\nopagebreak\vspace{1pt}%
}
\newenvironment{tmcard}[5]{%
  \tmboxheader{#1}{#2}{#3}{#4}{#5}%
  \par\begingroup\leftskip=9.6pt\rightskip=2pt\parindent=0pt\small\vspace{1pt}%
}{%
  \par\vspace{2pt}\endgroup\noindent{\color{rule}\hrule height 0.35pt}\par\vspace{3pt}%
}"""

_MAX_TIKZ_DIM_PT = 2400.0
_DENSE_DFD_EDGE_THRESHOLD = 120


def _tm_latex_field(row: Field) -> str:
    if row.badge:
        value = _latex_badge(row.badge, row.badge_label)
    elif row.mono:
        value = rf"\mono{{{tex_mono(row.value)}}}"
    else:
        value = tex(row.value)
    if row.truncation:
        value += _inline_cut(row.truncation)
    return rf"\kv{{{tex(row.label)}}}{{{value}}}"


def _tm_latex_longtable(
    item: Table,
    *,
    card_targets: frozenset[str],
    emitted_targets: set[str],
) -> list[str]:
    col_count = len(item.widths)
    columns = []
    for index, width in enumerate(item.widths):
        mono = any(row[index].mono for row in item.rows if index < len(row))
        columns.append(rf"{'M' if mono else 'Y'}{{\dimexpr {width:.3f}\textwidth-2\tabcolsep\relax}}")
    header_line = " & ".join(rf"\thead{{{tex(header)}}}" for header in item.headers) + r" \tabularnewline"
    lines = [
        r"\begingroup\arrayrulecolor{rule}",
        r"\begin{longtable}{@{}" + "".join(columns) + r"@{}}",
        header_line,
        r"\midrule",
        r"\endfirsthead",
        rf"\multicolumn{{{col_count}}}{{@{{}}l@{{}}}}{{\scriptsize\itshape\color{{muted}}Continued from previous page}} \tabularnewline",
        header_line,
        r"\midrule",
        r"\endhead",
        r"\bottomrule",
        r"\endlastfoot",
    ]
    for row in item.rows:
        cells = []
        for idx, cell in enumerate(row):
            if cell.badge:
                cells.append(rf"\cellbadge{{{_latex_badge(cell.badge, cell.badge_label)}}}")
            elif cell.mono and idx == 0 and _FINDING_ID_RE.fullmatch(cell.text):
                fid = cell.text
                mono_fid = rf"\mono{{{tex_mono(fid)}}}"
                if fid in card_targets or fid in emitted_targets:
                    cells.append(rf"\hyperlink{{tm-{fid}}}{{{mono_fid}}}")
                else:
                    emitted_targets.add(fid)
                    cells.append(rf"\hypertarget{{tm-{fid}}}{{{mono_fid}}}")
            elif cell.mono:
                cells.append(tex_mono(cell.text))
            else:
                cells.append(tex(cell.text))
        lines.append(" & ".join(cells) + r" \tabularnewline")
    lines.append(r"\end{longtable}")
    lines.append(r"\endgroup")
    if item.omitted:
        lines.append(_trunc(item.omitted))
    return lines


def _tm_latex_item(
    item: Item,
    *,
    card_targets: frozenset[str],
    emitted_targets: set[str],
) -> list[str]:
    if isinstance(item, Para):
        text = tex(item.text)
        lines = [rf"\boxmuted{{{text}}}" if item.muted else rf"\boxpara{{{text}}}"]
        if item.truncation:
            lines.append(_trunc(item.truncation))
        return lines
    if isinstance(item, Fields):
        return [_tm_latex_field(row) for row in item.rows]
    if isinstance(item, Code):
        lines = [r"\begin{codebox}"]
        if item.caption:
            lines.append(rf"\codecaption{{{tex(item.caption)}}}")
        lines += (
            [rf"\codeline{{{tex_code_line(line)}}}" for line in item.text.split("\n")]
            if item.text
            else [r"\codeline{}"]
        )
        if item.truncation:
            lines.append(_trunc(item.truncation))
        lines.append(r"\end{codebox}")
        return lines
    if isinstance(item, Table):
        return _tm_latex_longtable(item, card_targets=card_targets, emitted_targets=emitted_targets)
    if isinstance(item, IdList):
        lines = [rf"\sublabel{{{tex(item.label)}}}"] + [rf"\idrow{{{tex_mono(identity)}}}" for identity in item.ids]
        if item.omitted:
            lines.append(_trunc(item.omitted))
        return lines
    if isinstance(item, Bullets):
        lines = [rf"\bulletitem{{{tex(text)}}}" for text in item.items]
        if item.omitted:
            lines.append(_trunc(item.omitted))
        return lines
    raise TypeError(f"unknown item {type(item).__name__}")


def _tm_latex_box(
    box: Box,
    *,
    card_targets: frozenset[str],
    emitted_targets: set[str],
) -> list[str]:
    style = STYLE_BY_KIND[box.kind]
    badges = " ".join(_latex_badge(state) for state in box.badges)
    chip_tex = tex(box.chip or style.chip)
    title_tex = tex(box.title)
    meta_tex = tex(box.meta)

    target_prefix: list[str] = []
    if box.kind is BoxKind.VERIFICATION:
        match = _CARD_TITLE_FINDING_RE.match(box.title)
        if match:
            fid = match.group(1)
            if fid not in emitted_targets:
                emitted_targets.add(fid)
                target_prefix.append(rf"\hypertarget{{tm-{fid}}}{{}}%")

    if style.dashed and not any(isinstance(it, Table) for it in box.items):
        lines = [
            *target_prefix,
            rf"\begin{{gapbox}}{{{box.kind.value}}}{{{chip_tex}}}{{{title_tex}}}{{{meta_tex}}}{{{badges}}}",
        ]
        for item in box.items:
            lines.extend(_tm_latex_item(item, card_targets=card_targets, emitted_targets=emitted_targets))
        lines.append(r"\end{gapbox}")
        return lines

    if any(isinstance(it, Table) for it in box.items):
        lines = [
            *target_prefix,
            rf"\tmboxheader{{{box.kind.value}}}{{{chip_tex}}}{{{title_tex}}}{{{meta_tex}}}{{{badges}}}",
        ]
        for item in box.items:
            lines.extend(_tm_latex_item(item, card_targets=card_targets, emitted_targets=emitted_targets))
        return lines

    lines = [
        *target_prefix,
        rf"\begin{{tmcard}}{{{box.kind.value}}}{{{chip_tex}}}{{{title_tex}}}{{{meta_tex}}}{{{badges}}}",
    ]
    for item in box.items:
        lines.extend(_tm_latex_item(item, card_targets=card_targets, emitted_targets=emitted_targets))
    lines.append(r"\end{tmcard}")
    return lines


def _tex_dfd_line(text: str) -> str:
    """Escape single-line pre-truncated diagram text without break tokens."""
    return tex(text).replace(r"\allowbreak{}", "").replace("%\n", "").replace("\n", " ")


def _tm_latex_dfd_diagram(block: DfdDiagram) -> list[str]:
    lines = _chart_open(block.title, block.unit)
    if not block.nodes:
        lines.append(r"\chartempty{No DFD elements}")
        return lines + _chart_close(block.caption, None)

    raw_w = max(120.0, float(block.width))
    raw_h = max(80.0, float(block.height))
    max_dim = max(raw_w, raw_h)
    scale = (_MAX_TIKZ_DIM_PT / max_dim) if max_dim > _MAX_TIKZ_DIM_PT else 1.0

    def sc(val: float) -> str:
        return f"{val * scale:.3f}"

    width = raw_w * scale
    height = raw_h * scale
    if height / width > 185.0 / 168.0:
        open_box = r"\noindent\makebox[\linewidth][c]{\resizebox{!}{185mm}{\begin{tikzpicture}[x=1pt,y=-1pt]"
        close_box = r"\end{tikzpicture}}}\par"
    else:
        open_box = r"\noindent\resizebox{\linewidth}{!}{\begin{tikzpicture}[x=1pt,y=-1pt]"
        close_box = r"\end{tikzpicture}}\par"

    lines += [
        open_box,
        rf"\useasboundingbox {_pt(0.0, 0.0)} rectangle {_pt(width, height)};",
        rf"\fill[white] {_pt(0.0, 0.0)} rectangle {_pt(width, height)};",
    ]

    for bnd in block.boundaries:
        is_structural = bnd.kind in _DFD_STRUCTURAL_KINDS
        fill_col = "provenance-fill" if is_structural else "gap-fill"
        draw_col = "provenance-accent" if is_structural else "gap-accent"
        lines.append(
            rf"\dfdbnd{{{fill_col}}}{{{draw_col}}}{{{sc(bnd.x)}}}{{{sc(bnd.y)}}}"
            rf"{{{sc(bnd.x + bnd.width)}}}{{{sc(bnd.y + bnd.height)}}}"
        )
        hdr_lines = bnd.header_lines or (f"[{bnd.kind.upper()}] {bnd.label}",)
        max_chars = max(16, int((bnd.width - 16.0) / 5.2))
        for idx, hdr in enumerate(hdr_lines[:2]):
            hy = bnd.y + 11.0 + idx * 11.0
            lines.append(
                rf"\dfdtw{{{sc(bnd.x + 8.0)}}}{{{sc(hy)}}}{{{draw_col}}}{{{_tex_dfd_line(_fit(hdr, max_chars))}}}"
            )

    dense_edges = len(block.edges) > _DENSE_DFD_EDGE_THRESHOLD
    for edge in block.edges:
        if len(edge.points) < 2:
            continue
        stroke_col = "gap-accent" if edge.crosses_boundary else "muted"
        dash_cmd = r"\pgfsetdash{{3pt}{2pt}}{0pt}" if edge.crosses_boundary else ""
        p0x, p0y = edge.points[0]
        segs = [rf"\pgfpathmoveto{{\pgfpointxy{{{sc(p0x)}}}{{{sc(p0y)}}}}}"]
        for px, py in edge.points[1:]:
            segs.append(rf"\pgfpathlineto{{\pgfpointxy{{{sc(px)}}}{{{sc(py)}}}}}")
        lines.append(rf"\dfdpoly{{{stroke_col}}}{{{dash_cmd}}}{{{''.join(segs)}}}")

        (x_prev, y_prev), (x_end, y_end) = edge.points[-2], edge.points[-1]
        dx = (x_end - x_prev) * scale
        dy = (y_end - y_prev) * scale
        seg_len = math.hypot(dx, dy)
        if seg_len > 1e-3:
            ux, uy = dx / seg_len, dy / seg_len
            ex, ey = x_end * scale, y_end * scale
            ax1, ay1 = ex - 4.8 * ux + 2.0 * uy, ey - 4.8 * uy - 2.0 * ux
            ax2, ay2 = ex - 4.8 * ux - 2.0 * uy, ey - 4.8 * uy + 2.0 * ux
            lines.append(
                rf"\dfdarrow{{{stroke_col}}}{{{ex:.3f}}}{{{ey:.3f}}}"
                rf"{{{ax1:.3f}}}{{{ay1:.3f}}}{{{ax2:.3f}}}{{{ay2:.3f}}}"
            )

        if dense_edges and not edge.crosses_boundary and not edge.stride_letters:
            continue
        raw_lbl = edge.label.strip()
        if edge.stride_letters:
            stride_tag = "/".join(edge.stride_letters)
            raw_lbl = f"{raw_lbl} [{stride_tag}]" if raw_lbl else f"[{stride_tag}]"
        if raw_lbl:
            cw = edge.callout_width if edge.callout_width > 12.0 else min(168.0, max(42.0, len(raw_lbl) * 5.0 + 12.0))
            ch = edge.callout_height if edge.callout_height > 10.0 else 16.0
            max_lbl_chars = max(10, int((cw - 8.0) / 4.8))
            lx0 = edge.label_x - cw / 2.0
            ly0 = edge.label_y - ch / 2.0
            lines.append(
                rf"\dfdrect{{white}}{{{stroke_col}}}{{0.45pt}}{{2.5pt}}"
                rf"{{{sc(lx0)}}}{{{sc(ly0)}}}{{{sc(lx0 + cw)}}}{{{sc(ly0 + ch)}}}"
            )
            lines.append(
                rf"\dfdtc{{{sc(edge.label_x)}}}{{{sc(edge.label_y)}}}{{ink}}{{\dfdedgefnt}}"
                rf"{{{_tex_dfd_line(_fit(raw_lbl, max_lbl_chars))}}}"
            )

    for node in block.nodes:
        x, y, w, h = node.x, node.y, node.width, node.height
        if node.kind == "external_entity":
            lines.append(
                rf"\dfdrect{{evidence-fill}}{{evidence-accent}}{{1.1pt}}{{0pt}}"
                rf"{{{sc(x)}}}{{{sc(y)}}}{{{sc(x + w)}}}{{{sc(y + h)}}}"
            )
            sub_txt = "EXTERNAL ENTITY"
            accent = "evidence-accent"
        elif node.kind == "data_store":
            lines.append(rf"\dfdstore{{{sc(x)}}}{{{sc(y)}}}{{{sc(x + w)}}}{{{sc(y + h)}}}")
            sub_txt = "DATA STORE"
            accent = "feedback-accent"
        else:
            lines.append(
                rf"\dfdrect{{result-fill}}{{result-accent}}{{1.1pt}}{{7pt}}"
                rf"{{{sc(x)}}}{{{sc(y)}}}{{{sc(x + w)}}}{{{sc(y + h)}}}"
            )
            sub_txt = "PROCESS"
            accent = "result-accent"

        cx = x + w / 2.0
        cy = y + h / 2.0
        max_node_chars = max(10, int((w - 14.0) / 5.4))
        title_y = cy - 6.0 if node.stride_letters else cy - 3.5
        sub_y = cy + 6.5 if node.stride_letters else cy + 8.5
        lines.append(
            rf"\dfdtc{{{sc(cx)}}}{{{sc(title_y)}}}{{ink}}{{\dfdnodefnt}}"
            rf"{{{_tex_dfd_line(_fit(node.label, max_node_chars))}}}"
        )
        if h >= 34.0:
            lines.append(
                rf"\dfdtc{{{sc(cx)}}}{{{sc(sub_y)}}}{{{accent}}}{{\dfdkindfnt}}{{{sub_txt}}}"
            )
        if node.stride_letters and h >= 48.0:
            stride_str = " ".join(node.stride_letters)
            count_sfx = f" ({node.threat_count})" if node.threat_count > 0 else ""
            lines.append(
                rf"\dfdtag{{{sc(cx)}}}{{{sc(y + h - 8.5)}}}{{{_tex_dfd_line(stride_str + count_sfx)}}}"
            )

    lines.append(close_box)
    return lines + _chart_close(block.caption, None)


def _tm_latex_block(
    block: Block,
    *,
    card_targets: frozenset[str],
    emitted_targets: set[str],
) -> list[str]:
    if isinstance(block, Heading):
        command = {1: r"\rsection", 2: r"\rsubsection", 3: r"\rsubsubsection", 4: r"\rminor"}.get(
            block.level, r"\rminor"
        )
        lines = [r"\clearpage"] if block.new_page else []
        lines.append(rf"{command}{{{tex(block.text)}}}{{{tex(block.subtitle)}}}{{{clean(block.anchor)}}}")
        return lines
    if isinstance(block, Box):
        return _tm_latex_box(block, card_targets=card_targets, emitted_targets=emitted_targets)
    if isinstance(block, Stats):
        return _stats(block)
    if isinstance(block, Note):
        return [rf"\par{{\small\muted{{{tex(block.text)}}}}}"]
    if isinstance(block, Legend):
        return _legend()
    if isinstance(block, PageBreak):
        return [r"\clearpage"]
    if isinstance(block, PngFigure):
        return [
            rf"\noindent\includegraphics[width=\linewidth,height=0.78\textheight,keepaspectratio]{{{block.filename}}}\par"
        ]
    if isinstance(block, BarChart):
        return _bar_chart(block)
    if isinstance(block, FlowDiagram):
        return _flow_diagram(block)
    if isinstance(block, DfdDiagram):
        return _tm_latex_dfd_diagram(block)
    raise TypeError(f"unknown block {type(block).__name__}")


def render_threat_model_latex(document: Document, template_dir: Path | None = None) -> str:
    """Render deterministic XeLaTeX threat-model report with pageable longtables and canonical anchors."""
    directory = Path(template_dir) if template_dir else default_template_dir()
    try:
        skeleton = (directory / SKELETON).read_text(encoding="utf-8")
    except OSError as exc:
        raise FileNotFoundError(
            f"LaTeX template skeleton not found at {directory / SKELETON}; pass --template-dir"
        ) from exc

    card_ids: set[str] = set()
    for block in document.blocks:
        if isinstance(block, Box) and block.kind is BoxKind.VERIFICATION:
            match = _CARD_TITLE_FINDING_RE.match(block.title)
            if match:
                card_ids.add(match.group(1))
    card_targets = frozenset(card_ids)
    emitted_targets: set[str] = set()

    pdftitle = _ASCII.sub("", f"{document.title} {document.run_id}").strip() or "Security review report"
    status = _latex_badge(document.status_tone, document.status_badge.replace("_", " "))
    setup = [
        _TM_LATEX_PREAMBLE_EXTRAS,
        r"\reportsetup{",
        rf"  title={{{tex(document.title)}}},",
        rf"  subtitle={{{tex(document.subtitle)}}},",
        rf"  run={{{tex_mono(document.run_id)}}},",
        rf"  status={{{status}}},",
        rf"  head={{{tex_mono(document.ledger_head)}}},",
    ]
    if document.head_label != DEFAULT_HEAD_LABEL:
        setup.append(rf"  headlabel={{{tex(document.head_label)}}},")
    setup += [
        rf"  renderer={{{tex(document.renderer)}}},",
        rf"  pdftitle={{{pdftitle}}}}}",
    ]
    preamble = "\n".join(setup)
    if any(isinstance(block, PngFigure) for block in document.blocks):
        preamble = "\\usepackage{graphicx}\n\\geometry{landscape,margin=15mm}\n" + preamble

    body: list[str] = []
    for block in document.blocks:
        body.extend(_tm_latex_block(block, card_targets=card_targets, emitted_targets=emitted_targets))
        body.append("")
    text = skeleton.replace("%%PREAMBLE%%", preamble).replace("%%BODY%%", "\n".join(body))
    return text if text.endswith("\n") else text + "\n"


def write_threat_model_diagram_files(
    output_root: Path,
    diagrams: Mapping[str, bytes],
) -> list[dict[str, Any]]:
    """Atomically write standalone SVGs under ``output_root`` and return sorted artifact records."""
    written: list[dict[str, Any]] = []
    for rel_path, data in sorted(diagrams.items()):
        dest = output_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        atomic_bytes(dest, data)
        written.append(
            {
                "path": rel_path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size_bytes": len(data),
            }
        )
    return written


def canonical_report_bytes(payload: Mapping[str, Any]) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
