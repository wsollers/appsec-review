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
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from appsec_review.jobs.engineering_contracts import THREAT_MODEL_REPORT_SCHEMA
from appsec_review.reporting.detailed_finding_report import sanitize_report_text
from appsec_review.reporting.html import render_html
from appsec_review.reporting.latex import render_latex
from appsec_review.reporting.model import (
    Bar,
    BarChart,
    Block,
    Box,
    Bullets,
    Cell,
    DfdBoundary,
    DfdDiagram,
    DfdEdge,
    DfdNode,
    Document,
    Field,
    Fields,
    Heading,
    Note,
    PageBreak,
    Para,
    Stat,
    Stats,
    Table,
    Truncation,
)
from appsec_review.reporting.tokens import BoxKind
from appsec_review.storage import atomic_bytes
from appsec_review.threat_model.contract import (
    THREAT_MODEL_SCHEMA,
    ControlAssessment,
    ControlAssessmentState,
    ExpectedControl,
    Limits,
)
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
    return sanitize_report_text(head, code=True, max_len=120)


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
            locators[ref_id] = (sanitize_report_text(f"{item['entity_id']}#{locator}", code=True, max_len=512)
                                if item.get("kind") == "run_artifact" and locator.startswith("/records/")
                                else _clean_locator(locator))
            continue
        if isinstance(locator, Mapping):
            path = _text(locator.get("path") or locator.get("file") or locator.get("uri"))
            line = locator.get("start_line") or locator.get("line")
            if path and isinstance(line, int) and line > 0:
                locators[ref_id] = sanitize_report_text(f"{path}:{line}", code=True, max_len=120)
                continue
            if path:
                locators[ref_id] = sanitize_report_text(path, code=True, max_len=120)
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
    return {"control_assessments": assessments}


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
    for item in row["control_assessments"]:
        expected = item["expected"]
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
            Field("Established", item["established"] or "Nothing established by threat-specific evidence."),
            *cited(item["citations"]),
            Field("Missing fact", item["missing_fact"]),
            Field("Who can supply it", item["supplier_role"]),
        )))
    return details


def _issue_table_boxes(
    *,
    section_title: str,
    entries: Sequence[Mapping[str, Any]],
    truncation: Truncation | None,
    table_page_rows: int,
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

    page_size = max(1, int(table_page_rows))
    total = len(entries)
    boxes: list[Box] = []
    for start in range(0, total, page_size):
        chunk = entries[start : start + page_size]
        end = start + len(chunk)
        is_last = end >= total
        rows = tuple(
            (
                Cell(text=str(row["finding_id"]), mono=True),
                Cell(text=str(row["stride_display"])),
                Cell(text=_expected_summary(row)),
                Cell(text=str(row["description"])),
            )
            for row in chunk
        )
        range_label = f"{total}" if total <= page_size else f"{start + 1}-{end} of {total}"
        boxes.append(
            Box(
                kind=BoxKind.CLAIM,
                chip="STRIDE",
                title=f"{section_title} — Candidate Threat Issues ({range_label})",
                meta="Candidate review questions (THREATS_ARE_QUESTIONS); verify source before filing findings",
                items=(
                    Table(
                        headers=ISSUE_TABLE_HEADERS,
                        rows=rows,
                        widths=ISSUE_TABLE_WIDTHS,
                        omitted=truncation if is_last else None,
                    ),
                ),
            )
        )
        for row in chunk:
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
            observations.append({
                **crossing,
                "label": sanitize_report_text(control.get("control_id") or control.get("name"), max_len=120),
                "state": sanitize_report_text(control.get("state") or control.get("status"), max_len=64),
                "summary": sanitize_report_text(control.get("summary") or control.get("guard_fact"), max_len=320),
                "locator": _clean_locator(control.get("locator")),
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


def _boundary_controls_box(observations: Sequence[Mapping[str, str]], table_page_rows: int) -> list[Box]:
    crossing_rows = [
        tuple(Cell(text=text, mono=(i == 0)) for i, text in enumerate(_boundary_cells(row)))
        for row in observations
    ]

    if not crossing_rows:
        return [
            Box(
                kind=BoxKind.EVIDENCE,
                title=f"{BOUNDARY_TITLE} (0 crossings)",
                items=(Para("No trust-boundary crossing flows were observed in the generated DFD."),),
            )
        ]

    # Long observation summaries wrap in the narrow fourth column; a PDF tabular cannot split.
    page_size = max(1, min(4, table_page_rows))
    boxes: list[Box] = []
    total = len(crossing_rows)
    for start in range(0, total, page_size):
        chunk = tuple(crossing_rows[start : start + page_size])
        end = start + len(chunk)
        label = f"{total}" if total <= page_size else f"{start + 1}-{end} of {total}"
        boxes.append(
            Box(
                kind=BoxKind.EVIDENCE,
                title=f"{BOUNDARY_TITLE} ({label})",
                meta=BOUNDARY_NOTE,
                items=(
                    Table(
                        headers=BOUNDARY_HEADERS,
                        rows=chunk,
                        widths=(0.20, 0.30, 0.22, 0.28),
                    ),
                ),
            )
        )
    return boxes


def _roles_and_assumptions_boxes(tm_doc: Mapping[str, Any], result_doc: Mapping[str, Any]) -> list[Box]:
    boxes: list[Box] = []
    roles = [r for r in (tm_doc.get("roles") or ()) if isinstance(r, Mapping)]
    if roles:
        bullets = tuple(
            sanitize_report_text(
                f"{r.get('name') or r.get('id')} [{r.get('trust_level') or r.get('privilege') or r.get('kind') or 'unspecified'}]: "
                f"{r.get('description') or 'Observed principal/role'}",
                max_len=220,
            )
            for r in roles[:24]
        )
        boxes.append(
            Box(
                kind=BoxKind.VERIFICATION,
                chip="ROLES",
                title=f"Documented Security Roles & Principals ({len(roles)})",
                items=(Bullets(items=bullets),),
            )
        )

    assumptions = [a for a in (tm_doc.get("assumptions") or ()) if isinstance(a, Mapping)]
    if assumptions:
        bullets = tuple(
            sanitize_report_text(
                f"[{a.get('category') or 'scope'} | {a.get('state') or a.get('status') or 'unverified'}] "
                f"{a.get('statement') or a.get('id')}",
                max_len=240,
            )
            for a in assumptions[:24]
        )
        boxes.append(
            Box(
                kind=BoxKind.RESULT,
                chip="ASSUMPTIONS",
                title=f"STRIDE Scope & Trust Assumptions ({len(assumptions)})",
                items=(Bullets(items=bullets),),
            )
        )

    gaps = [g for g in (result_doc.get("gaps") or ()) if isinstance(g, Mapping)]
    unknowns = [u for u in (tm_doc.get("unknowns") or ()) if isinstance(u, Mapping)]
    if gaps or unknowns:
        gap_lines: list[str] = []
        for g in gaps[:16]:
            gap_lines.append(
                sanitize_report_text(
                    f"[{g.get('code') or 'gap'}] {g.get('detail') or g.get('scope_id') or 'Upstream gap'}",
                    max_len=220,
                )
            )
        for u in unknowns[:12]:
            gap_lines.append(
                sanitize_report_text(
                    f"[unknown:{u.get('kind') or u.get('scope') or 'model'}] "
                    f"{u.get('statement') or u.get('question') or u.get('reason') or u.get('id')}",
                    max_len=220,
                )
            )
        boxes.append(
            Box(
                kind=BoxKind.GAP,
                title=f"Named Coverage Gaps & Model Unknowns ({len(gaps)} gaps, {len(unknowns)} unknowns)",
                badges=("coverage_gap",),
                items=(Bullets(items=tuple(gap_lines)),),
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

    sys_observations = _boundary_observations(system_dfd) if include_boundary_controls else None
    if sys_observations is not None:
        blocks.extend(_boundary_controls_box(sys_observations, table_page_rows))
    if include_roles_and_assumptions:
        blocks.extend(_roles_and_assumptions_boxes(system_threat_model, system_result))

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
    blocks.append(
        _layout_to_dfd_diagram(
            title="Overall System Data-Flow & STRIDE Diagram",
            graph=sys_graph,
            svg=system_svg,
            caption=(
                f"System DFD: {len(sys_graph.nodes)} elements, {len(sys_graph.edges)} flows, "
                f"{len(sys_graph.boundaries)} boundaries, {len(sys_threats)} candidate threats."
            ),
            unit=f"{len(sys_graph.nodes)} nodes / {len(sys_graph.edges)} flows",
        )
    )
    blocks.extend(
        _issue_table_boxes(
            section_title="Overall System",
            entries=sys_entries,
            truncation=sys_trunc,
            table_page_rows=table_page_rows,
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

            piece_graph = layout_dfd(piece.dfd, piece.threat_model, limits, piece_id=None)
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
                                    f"{len(piece.dfd.get('elements') or ())} elements, "
                                    f"{len(piece.dfd.get('flows') or ())} flows, "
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
                _issue_table_boxes(
                    section_title=sanitize_report_text(piece.name, max_len=64),
                    entries=piece_entries,
                    truncation=piece_trunc,
                    table_page_rows=table_page_rows,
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
                    "element_count": len(piece.dfd.get("elements") or ()),
                    "flow_count": len(piece.dfd.get("flows") or ()),
                    "threat_count": len(piece_threats),
                    "truncated_threats": piece_trunc.omitted if piece_trunc else 0,
                    "model_schema": piece.threat_model["schema"],
                    "boundary_observations": piece_observations,
                    "issues": piece_entries,
                }
            )

    has_gaps = bool(gaps) or sys_trunc is not None
    status_badge = "DEGRADED" if has_gaps else ("COMPLETE" if sys_threats or system_dfd.get("elements") else "EMPTY")
    status_tone = "coverage_gap" if has_gaps else ("confirmed" if status_badge == "COMPLETE" else "unknown")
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
        named_gaps=tuple(_text(g.get("code")) for g in gaps if _text(g.get("code"))),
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
    text = sanitize_report_text(value, max_len=640)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", r"\|")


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

    def _append_section(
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
                for obs in observations:
                    lines.append("| " + " | ".join(_md_cell(cell) for cell in _boundary_cells(obs)) + " |")
            else:
                lines.append("No trust-boundary crossing flows were observed in the generated DFD.")
            lines.append("")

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
            lines.append(
                f"| `{_md_cell(row.get('finding_id'))}` "
                f"| {_md_cell(row.get('stride_display'))} "
                f"| {_md_cell(_expected_summary(row))} "
                f"| {_md_cell(row.get('description'))} |"
            )
        truncated = section["truncated_threats"]
        if truncated > 0:
            lines.append("")
            for row in issues:
                for title, fields in _assessment_fields(row):
                    lines.extend([f"**{_md_cell(title)}**", ""])
                    lines.extend(f"- **{field.label}:** {_md_cell(field.value)}" for field in fields)
                    lines.append("")
            lines.append(f"_Truncated {truncated} additional candidate threat row(s) per configured limit._")
        lines.append("")

    system_sec = payload.get("system") if isinstance(payload.get("system"), Mapping) else {}
    _append_section(
        "## Overall System Threat Model",
        system_sec,
    )

    pieces = [p for p in (payload.get("pieces") or ()) if isinstance(p, Mapping)]
    if pieces:
        lines.append("## Subsystem & Functional Piece Threat Models")
        lines.append("")
        for piece in pieces:
            _append_section(
                f"### Piece: {_md_cell(piece.get('name') or piece.get('slug'))}",
                piece,
                summary=f"[{piece.get('kind')}] {piece.get('summary') or piece.get('piece_id')}",
            )

    return "\n".join(lines).rstrip() + "\n"


def render_threat_model_html(document: Document) -> str:
    return render_html(document)


def render_threat_model_latex(document: Document, template_dir: Path | None = None) -> str:
    return render_latex(document, template_dir=template_dir)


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
