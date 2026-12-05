"""Deterministic OASIS SARIF 2.1.0 exporter and citation-span resolver for threat models.

Pure projection over validated ``dfd.json``, ``threat-model.json``, ``evidence.json`` and
``result.json`` payloads: no wall clock, randomness, target-tree access or network calls.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping, Sequence

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.reporting.sarif import SARIF_SCHEMA_URI, SARIF_VERSION
from appsec_review.reporting.sarif_export import validate_sarif_log
from appsec_review.threat_model.contract import Limits

STRIDE_CODE: Mapping[str, str] = {
    "spoofing": "S",
    "tampering": "T",
    "repudiation": "R",
    "information_disclosure": "I",
    "denial_of_service": "D",
    "elevation_of_privilege": "E",
}

STRIDE_TITLE: Mapping[str, str] = {
    "spoofing": "Spoofing",
    "tampering": "Tampering",
    "repudiation": "Repudiation",
    "information_disclosure": "Information Disclosure",
    "denial_of_service": "Denial of Service",
    "elevation_of_privilege": "Elevation of Privilege",
}

PRIORITY_TO_SEVERITY: Mapping[str, str] = {
    "priority_1_immediate": "critical",
    "priority_2_elevated": "high",
    "priority_3_standard": "medium",
    "priority_4_background": "low",
}

_SEVERITY_TO_LEVEL: Mapping[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_SEVERITY_TO_SCORE: Mapping[str, str] = {
    "critical": "9.0",
    "high": "7.5",
    "medium": "5.5",
    "low": "3.0",
}

_SPAN_LOCATOR_RE = re.compile(
    r"^(?P<path>[^:@#]+):(?P<start_line>[1-9]\d*)-(?P<end_line>[1-9]\d*)"
    r"(?:#b(?P<start_byte>\d+)-(?P<end_byte>\d+))?@(?P<file_sha256>[0-9a-f]{64})$"
)
_PLAIN_LINE_LOCATOR_RE = re.compile(
    r"^(?P<path>[^:@#]+):(?P<start_line>[1-9]\d*)(?:-(?P<end_line>[1-9]\d*))?$"
)
_CWE_RE = re.compile(r"\bCWE-([1-9]\d*)\b", re.IGNORECASE)


def clean_repo_uri(raw_path: Any) -> str | None:
    """Return a clean repository-relative POSIX path suitable for SARIF, or ``None``."""
    if not isinstance(raw_path, str):
        return None
    text = raw_path.strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    if (
        not text
        or text == "unknown"
        or text.startswith("/")
        or ":" in text
        or any(part in {"", ".."} for part in text.split("/"))
    ):
        return None
    return text


def extract_cwe_ids(crosswalk: Any) -> tuple[str, ...]:
    """Extract normalized ``CWE-NNN`` identifiers in deterministic numerical order."""
    if not isinstance(crosswalk, Mapping):
        return ()
    numbers: set[int] = set()
    for value in crosswalk.values():
        items = value if isinstance(value, Sequence) and not isinstance(value, (str, bytes)) else (value,)
        for item in items:
            if isinstance(item, int) and item >= 1:
                numbers.add(item)
            elif isinstance(item, str):
                for match in _CWE_RE.finditer(item):
                    numbers.add(int(match.group(1)))
    return tuple(f"CWE-{num}" for num in sorted(numbers))


def threat_rule_id(threat: Mapping[str, Any]) -> str:
    stride = str(threat.get("stride") or "tampering")
    code = STRIDE_CODE.get(stride, "T")
    template_id = str(threat.get("template_id") or "").strip()
    if not template_id:
        slug = re.sub(r"[^a-z0-9._-]+", "_", str(threat.get("title") or "candidate").lower()).strip("_")
        template_id = slug[:48] or "candidate"
    return f"TM.{code}.{template_id}"


def _parse_verified_span(ref_id: str, locator: Any) -> dict[str, Any] | None:
    if not isinstance(locator, str):
        return None
    match = _SPAN_LOCATOR_RE.match(locator.strip())
    if match is None:
        return None
    uri = clean_repo_uri(match.group("path"))
    if uri is None:
        return None
    start_line = int(match.group("start_line"))
    end_line = max(start_line, int(match.group("end_line")))
    start_byte = int(match.group("start_byte")) if match.group("start_byte") is not None else 0
    end_byte = int(match.group("end_byte")) if match.group("end_byte") is not None else start_byte
    return {
        "ref": ref_id,
        "locator": locator.strip(),
        "path": uri,
        "file_sha256": match.group("file_sha256"),
        "start_line": start_line,
        "end_line": end_line,
        "start_byte": start_byte,
        "end_byte": max(start_byte, end_byte),
    }


def _collect_ref_ids(record: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    for item in record.get("evidence", ()):
        if isinstance(item, Mapping) and item.get("ref"):
            out.append(str(item["ref"]))
        elif isinstance(item, str):
            out.append(item)
    mit = record.get("mitigation")
    if isinstance(mit, Mapping):
        for item in mit.get("evidence", ()):
            if isinstance(item, Mapping) and item.get("ref"):
                out.append(str(item["ref"]))
            elif isinstance(item, str):
                out.append(item)
    return out


def resolve_threat_spans(
    threat: Mapping[str, Any],
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any],
    evidence: Mapping[str, Any],
) -> tuple[dict[str, Any], ...]:
    """Return verified ``SourceSpan`` dictionaries for *threat* in deterministic citation order.

    Only spans carrying an authenticated 64-hex ``file_sha256`` are returned here so index builders
    can construct exact ``SourceLocation`` and ``SOURCE_FILE`` records without guessing hashes.
    """
    ev_by_ref = {
        str(item["ref"]): item
        for item in evidence.get("references", ())
        if isinstance(item, Mapping) and item.get("ref")
    }
    elements_by_id = {
        str(el["id"]): el
        for el in dfd.get("elements", ())
        if isinstance(el, Mapping) and el.get("id")
    }
    flows_by_id = {
        str(fl["id"]): fl
        for fl in dfd.get("flows", ())
        if isinstance(fl, Mapping) and fl.get("id")
    }
    pieces_by_id = {
        str(pc["id"]): pc
        for pc in threat_model.get("pieces", ())
        if isinstance(pc, Mapping) and pc.get("id")
    }

    candidate_ref_groups: list[list[str]] = [_collect_ref_ids(threat)]

    subject_refs: list[str] = []
    for fid in threat.get("flow_ids", ()):
        flow = flows_by_id.get(str(fid))
        if flow is not None:
            subject_refs.extend(_collect_ref_ids(flow))
            for endpoint_key in ("source", "destination"):
                ep = elements_by_id.get(str(flow.get(endpoint_key) or ""))
                if ep is not None:
                    subject_refs.extend(_collect_ref_ids(ep))
    for eid in threat.get("element_ids", ()):
        el = elements_by_id.get(str(eid))
        if el is not None:
            subject_refs.extend(_collect_ref_ids(el))
    candidate_ref_groups.append(subject_refs)

    piece_refs: list[str] = []
    for pid in threat.get("piece_ids", ()):
        piece = pieces_by_id.get(str(pid))
        if piece is not None:
            piece_refs.extend(_collect_ref_ids(piece))
            for eid in piece.get("element_ids", ()):
                el = elements_by_id.get(str(eid))
                if el is not None:
                    piece_refs.extend(_collect_ref_ids(el))
    candidate_ref_groups.append(piece_refs)

    seen_keys: set[tuple[str, int, int, str]] = set()
    resolved: list[dict[str, Any]] = []
    for group in candidate_ref_groups:
        for ref_id in group:
            ev_item = ev_by_ref.get(ref_id)
            if ev_item is None:
                continue
            parsed = _parse_verified_span(ref_id, ev_item.get("locator"))
            if parsed is None:
                continue
            dedup_key = (parsed["path"], parsed["start_line"], parsed["end_line"], parsed["file_sha256"])
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                resolved.append(parsed)
        if resolved:
            break
    return tuple(resolved)


def _resolve_fallback_sarif_location(
    threat: Mapping[str, Any],
    dfd: Mapping[str, Any],
    evidence: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Resolve a repository-relative ``(uri, startLine, endLine)`` when only build/config paths exist."""
    ev_by_ref = {
        str(item["ref"]): item
        for item in evidence.get("references", ())
        if isinstance(item, Mapping) and item.get("ref")
    }
    elements_by_id = {
        str(el["id"]): el
        for el in dfd.get("elements", ())
        if isinstance(el, Mapping) and el.get("id")
    }
    flows_by_id = {
        str(fl["id"]): fl
        for fl in dfd.get("flows", ())
        if isinstance(fl, Mapping) and fl.get("id")
    }

    # 1. Plain path:line locators in cited evidence (e.g., CMakeLists.txt:4)
    ref_ids = list(_collect_ref_ids(threat))
    for fid in threat.get("flow_ids", ()):
        fl = flows_by_id.get(str(fid))
        if fl is not None:
            ref_ids.extend(_collect_ref_ids(fl))
    for eid in threat.get("element_ids", ()):
        el = elements_by_id.get(str(eid))
        if el is not None:
            ref_ids.extend(_collect_ref_ids(el))

    for ref_id in ref_ids:
        ev_item = ev_by_ref.get(ref_id)
        if ev_item is None:
            continue
        loc_text = ev_item.get("locator")
        if isinstance(loc_text, str):
            m = _PLAIN_LINE_LOCATOR_RE.match(loc_text.strip())
            if m is not None:
                uri = clean_repo_uri(m.group("path"))
                if uri is not None:
                    start = int(m.group("start_line"))
                    end = max(start, int(m.group("end_line") or start))
                    return {"uri": uri, "start_line": start, "end_line": end}
            uri_only = clean_repo_uri(loc_text.strip())
            if uri_only is not None:
                return {"uri": uri_only, "start_line": 1, "end_line": 1}

    # 2. Element attributes carrying explicit source_paths or path
    involved_elements: list[Mapping[str, Any]] = []
    for eid in threat.get("element_ids", ()):
        el = elements_by_id.get(str(eid))
        if el is not None:
            involved_elements.append(el)
    for fid in threat.get("flow_ids", ()):
        fl = flows_by_id.get(str(fid))
        if fl is not None:
            for endpoint_key in ("source", "destination"):
                ep = elements_by_id.get(str(fl.get(endpoint_key) or ""))
                if ep is not None:
                    involved_elements.append(ep)

    for el in involved_elements:
        attrs = el.get("attributes")
        if not isinstance(attrs, Mapping):
            continue
        for key in ("path", "source_path", "manifest_path"):
            uri = clean_repo_uri(attrs.get(key))
            if uri is not None:
                return {"uri": uri, "start_line": 1, "end_line": 1}
        src_paths = attrs.get("source_paths") or attrs.get("sources")
        if isinstance(src_paths, Sequence) and not isinstance(src_paths, (str, bytes)):
            for candidate in src_paths:
                uri = clean_repo_uri(candidate)
                if uri is not None:
                    return {"uri": uri, "start_line": 1, "end_line": 1}

    # 3. Any verified span in the evidence bundle (system-level anchor)
    for item in evidence.get("references", ()):
        if isinstance(item, Mapping) and item.get("ref"):
            parsed = _parse_verified_span(str(item["ref"]), item.get("locator"))
            if parsed is not None:
                return {
                    "uri": parsed["path"],
                    "start_line": parsed["start_line"],
                    "end_line": parsed["end_line"],
                }
    return None


def format_threat_control_summary(threat: Mapping[str, Any]) -> str:
    if threat.get("control_assessments"):
        return "; ".join(f"{row['expected']['requirement_id']} ({row['expected']['failure_mode']}): {row['state']}"
                         if row["expected"] else f"Unmapped: {row['state']} ({row['unmapped_reason']})"
                         for row in threat["control_assessments"])
    mit = threat.get("mitigation")
    mit_state = str(mit.get("state") if isinstance(mit, Mapping) else "unverified") or "unverified"
    controls = [str(c) for c in threat.get("related_controls", ()) if str(c).strip()]
    if controls:
        shown = ", ".join(controls[:4])
        if len(controls) > 4:
            shown += f" (+{len(controls) - 4} more)"
        return f"{shown} [{mit_state}]"
    return f"None observed [{mit_state}]"


def render_sarif(
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any],
    evidence: Mapping[str, Any],
    result: Mapping[str, Any],
    limits: Limits,
    *,
    unit_id: str = "publication.render",
) -> tuple[dict[str, Any], list[Mapping[str, Any]]]:
    """Render validated threat-model issues to an OASIS SARIF 2.1.0 log and validate invariants."""
    del result  # reserved for future invocation metadata
    gaps: list[Mapping[str, Any]] = []
    threats = list(threat_model.get("threats", ()))
    max_items = limits.max_threats
    if len(threats) > max_items:
        threats = threats[:max_items]
        gaps.append(producer_gap(
            GapCode.TRUNCATED,
            f"SARIF export capped at max_threats={max_items}",
            unit_id=unit_id,
            scope_id="exports.sarif",
        ))

    all_cwes: list[str] = sorted({
        cwe
        for threat in threats
        for cwe in extract_cwe_ids(threat.get("crosswalk"))
    }, key=lambda item: int(item.split("-")[1]))
    cwe_index = {cwe: idx for idx, cwe in enumerate(all_cwes)}

    rules: list[dict[str, Any]] = []
    rule_index_by_id: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for threat in threats:
        threat_id = str(threat["id"])
        spans = resolve_threat_spans(threat, dfd, threat_model, evidence)
        sarif_locs: list[dict[str, Any]] = []
        for sp in spans[:4]:
            sarif_locs.append({
                "physicalLocation": {
                    "artifactLocation": {"uri": sp["path"], "uriBaseId": "%SRCROOT%"},
                    "region": {
                        "startLine": sp["start_line"],
                        "endLine": sp["end_line"],
                    },
                },
            })
        if not sarif_locs:
            fallback = _resolve_fallback_sarif_location(threat, dfd, evidence)
            if fallback is None:
                gaps.append(producer_gap(
                    GapCode.LOCATION_UNRESOLVED,
                    f"threat {threat_id} has no repository-relative source path for SARIF physicalLocation",
                    unit_id=unit_id,
                    scope_id=threat_id,
                ))
                continue
            sarif_locs.append({
                "physicalLocation": {
                    "artifactLocation": {"uri": fallback["uri"], "uriBaseId": "%SRCROOT%"},
                    "region": {
                        "startLine": fallback["start_line"],
                        "endLine": fallback["end_line"],
                    },
                },
            })

        rule_id = threat_rule_id(threat)
        stride = str(threat.get("stride") or "tampering")
        stride_code = STRIDE_CODE.get(stride, "T")
        stride_label = STRIDE_TITLE.get(stride, stride)
        priority = str(threat.get("priority") or "priority_3_standard")
        severity = PRIORITY_TO_SEVERITY.get(priority, "medium")
        level = _SEVERITY_TO_LEVEL[severity]
        score = _SEVERITY_TO_SCORE[severity]
        cwes = extract_cwe_ids(threat.get("crosswalk"))

        if rule_id not in rule_index_by_id:
            rule_index_by_id[rule_id] = len(rules)
            tags = ["security", "threat-model", f"stride/{stride}"]
            tags.extend(f"external/cwe/{cwe.lower()}" for cwe in cwes)
            rules.append({
                "id": rule_id,
                "name": f"Stride{stride_label.replace(' ', '')}_{threat.get('template_id') or 'Candidate'}",
                "shortDescription": {"text": f"[{stride_code}] {threat['title']}"},
                "fullDescription": {"text": str(threat.get("question") or threat["title"])},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "problem.severity": level,
                    "security-severity": score,
                    "stride": stride,
                    "strideCode": stride_code,
                    "tags": tags,
                },
            })

        r_idx = rule_index_by_id[rule_id]
        ctrl_summary = format_threat_control_summary(threat)
        msg_text = (
            f"[{stride_code} / {stride_label}] {threat['title']} — "
            f"Controls: {ctrl_summary}. Verification question: {threat['question']}"
        )
        mit = threat.get("mitigation")
        mit_state = str(mit.get("state") if isinstance(mit, Mapping) else "unverified") or "unverified"
        fingerprint = hashlib.sha256(
            f"{threat_id}|{rule_id}|{sarif_locs[0]['physicalLocation']['artifactLocation']['uri']}".encode("utf-8")
        ).hexdigest()

        result_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": r_idx,
            "level": level,
            "message": {"text": msg_text},
            "locations": sarif_locs,
            "partialFingerprints": {
                "primaryLocationLineHash": fingerprint[:32],
                "threatModelFindingId": threat_id,
            },
            "properties": {
                "threatId": threat_id,
                "stride": stride,
                "strideCode": stride_code,
                "priority": priority,
                "severity": severity,
                "mitigationState": mit_state,
                "controlSummary": ctrl_summary,
                "relatedControls": list(threat.get("related_controls", ())),
                "controlAssessments": list(threat.get("control_assessments", ())),
                "obligations": list(threat.get("obligations", ())),
                "elementIds": list(threat.get("element_ids", ())),
                "flowIds": list(threat.get("flow_ids", ())),
                "boundaryIds": list(threat.get("boundary_ids", ())),
                "pieceIds": list(threat.get("piece_ids", ())),
                "authority": "routing_context",
            },
        }
        if cwes:
            result_entry["taxa"] = [
                {
                    "id": cwe,
                    "index": cwe_index[cwe],
                    "toolComponent": {"name": "CWE", "index": 0},
                }
                for cwe in cwes
            ]
        results.append(result_entry)

    run_obj: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "appsec-review-threat-model-stride",
                "semanticVersion": "1.0.0",
                "informationUri": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/",
                "rules": rules,
            },
        },
        "columnKind": "utf16CodeUnits",
        "results": results,
    }
    if all_cwes:
        run_obj["taxonomies"] = [
            {
                "name": "CWE",
                "version": "4.15",
                "organization": "MITRE",
                "shortDescription": {"text": "The MITRE Common Weakness Enumeration"},
                "taxa": [{"id": cwe, "name": cwe} for cwe in all_cwes],
            },
        ]

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [run_obj],
    }
    validate_sarif_log(sarif_doc)
    return sarif_doc, gaps
