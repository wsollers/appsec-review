from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath
import re
from typing import Any, Callable, Iterable, Mapping

from appsec_review.jobs.job_tree_sitter_ast.model import (
    VENDOR_DIRECTORY_SEGMENTS,
    is_vendor_source_path,
)
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import reference
from appsec_review.provenance import common_metadata, merge_native_references


SECRET_FIELDS = {"secret", "match", "password", "token", "apikey", "api_key", "private_key"}
VENDOR_EXCLUDED_SAST_TOOLS = frozenset({
    "tool-semgrep",
    "tool-opengrep",
    "tool-cppcheck",
    "cppcheck",
})
SEMGREP_VENDOR_EXCLUDED_TOOLS = VENDOR_EXCLUDED_SAST_TOOLS
SEMGREP_ENGINE_FAMILY = "semgrep_family"
_SEMGREP_FAMILY_SCANNERS = frozenset({"semgrep", "tool-semgrep", "opengrep", "tool-opengrep"})
_EXTRA_VENDOR_SEGMENTS = VENDOR_DIRECTORY_SEGMENTS | frozenset({
    "deps",
    "3rdparty",
    "3rd_party",
    "3rd-party",
})
NORMALIZER_IDENTITY = "static-evidence/5"


def _is_excluded_vendor_sast_path(path: str | None) -> bool:
    if is_vendor_source_path(path):
        return True
    if not path:
        return False
    raw = str(path).replace("\\", "/").removeprefix("/target/").removeprefix("/scratch/inputs/")
    trailing = raw.endswith("/")
    parts = [seg for seg in raw.split("/") if seg and seg != "."]
    dir_parts = parts if trailing else parts[:-1]
    return any(seg.lower() in _EXTRA_VENDOR_SEGMENTS for seg in dir_parts)


def corroborating_scanner_family(scanner_id: str | None) -> str:
    """Normalize scanner IDs into independent rule-engine families (semgrep + opengrep -> semgrep_family)."""
    token = str(scanner_id or "").strip().lower().split(":", 1)[0].strip()
    if not token:
        return ""
    if token in _SEMGREP_FAMILY_SCANNERS:
        return SEMGREP_ENGINE_FAMILY
    if token in {"codeql", "tool-codeql", "codeql-sarif", "job_codeql_analysis"}:
        return "codeql"
    if token in {"clang-static-analyzer", "clang-static-analysis", "tool-clang-static-analysis", "clangsa"}:
        return "clang-static-analysis"
    return token.removeprefix("tool-")


def independent_scanner_families(scanners: Iterable[str | None]) -> tuple[str, ...]:
    """Return sorted distinct independent rule-engine families across ``scanners``."""
    return tuple(sorted({fam for raw in scanners if (fam := corroborating_scanner_family(raw))}))
_ASSIGNMENT = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*([\"']?)([^\s,;\"']+)\2"
)
_CWE_NUMBER_RE = re.compile(r"(?i)\bcwe[-_:\s]*(\d+)\b")

_SEVERITY_RANK: Mapping[str, int] = {
    "CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "UNKNOWN": 1,
}

_CWE_FAMILY_MAP: Mapping[int, str] = {
    **{n: "CWE-89" for n in (89, 564)},
    **{n: "CWE-78" for n in (77, 78, 88)},
    **{n: "CWE-79" for n in (79, 80, 83, 87)},
    **{n: "CWE-22" for n in (22, 23, 36, 73)},
    502: "CWE-502",
    918: "CWE-918",
    **{n: "CWE-611" for n in (611, 776)},
    **{n: "CWE-119" for n in (119, 120, 121, 122, 125, 787)},
    **{n: "CWE-416" for n in (415, 416)},
    **{n: "CWE-190" for n in (190, 191)},
    **{n: "CWE-327" for n in (326, 327, 328)},
    **{n: "CWE-338" for n in (330, 338)},
    **{n: "CWE-94" for n in (94, 95, 96)},
    **{n: "CWE-798" for n in (259, 321, 798)},
    476: "CWE-476",
}

_KNOWN_RULE_CWE: Mapping[str, int] = {
    "g201": 89, "g202": 89, "b608": 89, "sqlinjection": 89,
    "g204": 78, "b602": 78, "b605": 78, "b607": 78, "commandinjection": 78,
    "b301": 502, "b302": 502, "b506": 502,
    "g401": 327, "g501": 327, "b303": 327, "b324": 327,
    "g404": 338, "b311": 338,
    "deallocuse": 416, "doublefree": 415,
    "bufferaccessoutofbounds": 119, "arrayindexoutofbounds": 119,
    "nullpointer": 476,
}


@dataclass(frozen=True, slots=True)
class EvidenceBounds:
    max_records: int = 5_000
    max_field_bytes: int = 8_192
    max_total_bytes: int = 8 * 1024 * 1024


def _text(value: object, limit: int) -> tuple[str, bool]:
    rendered = "" if value is None else str(value)
    redacted = _ASSIGNMENT.sub(lambda match: f"{match.group(1)}=<redacted>", rendered)
    payload = redacted.encode("utf-8")
    if len(payload) <= limit:
        return redacted, False
    return payload[:limit].decode("utf-8", "ignore"), True


def redact_structure(value: Any) -> Any:
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, child in value.items():
            if str(key).lower() in SECRET_FIELDS and child not in (None, ""):
                digest = hashlib.sha256(str(child).encode()).hexdigest()
                result[str(key)] = {"redacted": True, "correlation_sha256": digest}
            else:
                result[str(key)] = redact_structure(child)
        return result
    if isinstance(value, list):
        return [redact_structure(child) for child in value]
    if isinstance(value, str):
        return _ASSIGNMENT.sub(lambda match: f"{match.group(1)}=<redacted>", value)
    return value


def severity(value: object) -> str:
    native = str(value or "UNKNOWN").upper()
    if native in {"CRITICAL", "HIGH", "ERROR"}:
        return "HIGH" if native == "ERROR" else native
    if native in {"MEDIUM", "MODERATE", "WARNING", "WARN"}:
        return "MEDIUM"
    if native in {"LOW", "INFO", "INFORMATIONAL", "STYLE"}:
        return "LOW"
    return "UNKNOWN"


def _rule_mapping(value: object) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    mapping: dict[str, Any] = {}
    for key, item in sorted(value.items()):
        if isinstance(item, str):
            mapping[str(key)] = item[:512]
        elif isinstance(item, list) and all(isinstance(entry, str) for entry in item):
            mapping[str(key)] = [entry[:128] for entry in item[:32]]
    return mapping or None


def safe_location(path: object, start_line: object, end_line: object, cataloged: set[str]) -> dict[str, Any] | None:
    if path is None:
        return None
    candidate = str(path).replace("\\", "/")
    for prefix in ("/target/", "target/"):
        if candidate.startswith(prefix):
            candidate = candidate[len(prefix):]
    pure = PurePosixPath(candidate)
    if pure.is_absolute() or ".." in pure.parts or candidate not in cataloged:
        return None
    if isinstance(start_line, str) and "-" in start_line:
        left, right = start_line.split("-", 1)
        if left.strip().isdigit() and right.strip().isdigit():
            first = max(1, int(left.strip()))
            parsed_end = max(first, int(right.strip()))
            try:
                explicit_end = int(end_line) if end_line not in (None, 1, "1") else parsed_end
            except (TypeError, ValueError):
                explicit_end = parsed_end
            return {"path": candidate, "start_line": first, "end_line": max(first, explicit_end)}
    try:
        first = max(1, int(start_line or 1))
        last = max(first, int(end_line or first))
    except (TypeError, ValueError):
        first = last = 1
    return {"path": candidate, "start_line": first, "end_line": last}


def _normalize_trace_node(node: object, cataloged: set[str], max_field_bytes: int, *, text_key: str) -> dict[str, Any] | None:
    if not isinstance(node, Mapping):
        return None
    raw_path = node.get("path")
    raw_start = node.get("start_line", 1)
    raw_end = node.get("end_line", raw_start)
    resolved = safe_location(raw_path, raw_start, raw_end, cataloged)
    if resolved is not None:
        norm_path: str | None = resolved["path"]
        start_line, end_line = resolved["start_line"], resolved["end_line"]
    else:
        norm_path = None
        try:
            start_line = max(1, int(raw_start or 1))
            end_line = max(start_line, int(raw_end or start_line))
        except (TypeError, ValueError):
            start_line = end_line = 1
    raw_text = node.get(text_key) or node.get("label") or node.get("symbol") or ""
    rendered, _ = _text(raw_text, min(max_field_bytes, 512))
    return {"path": norm_path, "start_line": start_line, "end_line": end_line, text_key: rendered}


def normalize_dataflow_trace(raw_trace: object, cataloged: set[str], max_field_bytes: int = 8_192) -> dict[str, Any] | None:
    if not isinstance(raw_trace, Mapping):
        return None
    source_loc = _normalize_trace_node(raw_trace.get("source_location"), cataloged, max_field_bytes, text_key="label")
    sink_loc = _normalize_trace_node(raw_trace.get("sink_location"), cataloged, max_field_bytes, text_key="label")
    intermediate_vars: list[dict[str, Any]] = []
    for item in (raw_trace.get("intermediate_vars") or [])[:30]:
        norm_var = _normalize_trace_node(item, cataloged, max_field_bytes, text_key="symbol")
        if norm_var is not None:
            intermediate_vars.append(norm_var)
    steps: list[dict[str, Any]] = []
    raw_steps = raw_trace.get("steps")
    if isinstance(raw_steps, list) and raw_steps:
        for idx, raw_step in enumerate(raw_steps[:32]):
            if not isinstance(raw_step, Mapping):
                continue
            norm_step = _normalize_trace_node(raw_step, cataloged, max_field_bytes, text_key="label")
            if norm_step is None:
                continue
            kind = str(raw_step.get("kind") or ("source" if idx == 0 else "step"))
            if kind not in {"source", "step", "sink"}:
                kind = "step"
            steps.append({
                "index": len(steps), "kind": kind, "path": norm_step["path"],
                "start_line": norm_step["start_line"], "end_line": norm_step["end_line"],
                "label": norm_step["label"],
            })
    else:
        if source_loc is not None:
            steps.append({
                "index": len(steps), "kind": "source", "path": source_loc["path"],
                "start_line": source_loc["start_line"], "end_line": source_loc["end_line"], "label": source_loc["label"],
            })
        for var in intermediate_vars:
            steps.append({
                "index": len(steps), "kind": "step", "path": var["path"],
                "start_line": var["start_line"], "end_line": var["end_line"], "label": var["symbol"],
            })
        if sink_loc is not None:
            steps.append({
                "index": len(steps), "kind": "sink", "path": sink_loc["path"],
                "start_line": sink_loc["start_line"], "end_line": sink_loc["end_line"], "label": sink_loc["label"],
            })
    if source_loc is None and sink_loc is None and not intermediate_vars and not steps:
        return None
    return {"source_location": source_loc, "intermediate_vars": intermediate_vars, "steps": steps, "sink_location": sink_loc}


def extract_cwe_family(record_or_obs: Mapping[str, Any]) -> str | None:
    explicit = record_or_obs.get("cwe_family")
    if isinstance(explicit, str) and explicit.strip():
        match = _CWE_NUMBER_RE.search(explicit)
        if match:
            num = int(match.group(1))
            return _CWE_FAMILY_MAP.get(num, f"CWE-{num}")
        return explicit.strip()
    candidates: list[str] = []
    rule_mapping = record_or_obs.get("rule_mapping")
    if isinstance(rule_mapping, Mapping):
        cwe_val = rule_mapping.get("cwe")
        if isinstance(cwe_val, str):
            candidates.append(cwe_val)
        elif isinstance(cwe_val, list):
            candidates.extend(str(item) for item in cwe_val if item is not None)
    raw_cwe = record_or_obs.get("cwe")
    if isinstance(raw_cwe, (str, int)):
        candidates.append(f"CWE-{raw_cwe}" if str(raw_cwe).isdigit() else str(raw_cwe))
    elif isinstance(raw_cwe, Mapping) and str(raw_cwe.get("id") or "").strip().isdigit():
        candidates.append(f"CWE-{int(str(raw_cwe['id']).strip())}")
    rule_id = str(record_or_obs.get("native_rule_id") or record_or_obs.get("rule_id") or "")
    if rule_id:
        candidates.append(rule_id)
    for text in candidates:
        match = _CWE_NUMBER_RE.search(text)
        if match:
            num = int(match.group(1))
            if num > 0:
                return _CWE_FAMILY_MAP.get(num, f"CWE-{num}")
    normalized_rule = rule_id.rsplit(".", 1)[-1].rsplit("/", 1)[-1].strip().lower()
    if normalized_rule in _KNOWN_RULE_CWE:
        num = _KNOWN_RULE_CWE[normalized_rule]
        return _CWE_FAMILY_MAP.get(num, f"CWE-{num}")
    return None


def line_bucket_for_location(location: Mapping[str, Any], *, bucket_size: int = 5) -> int:
    start_line = max(1, int(location.get("start_line") or 1))
    return (start_line - 1) // max(1, bucket_size)


def _spans_corroborate(loc_a: Mapping[str, Any], loc_b: Mapping[str, Any], *, bucket_size: int = 5) -> bool:
    if loc_a.get("path") != loc_b.get("path"):
        return False
    a_start, a_end = int(loc_a.get("start_line") or 1), int(loc_a.get("end_line") or 1)
    b_start, b_end = int(loc_b.get("start_line") or 1), int(loc_b.get("end_line") or 1)
    if ((a_start - 1) // bucket_size <= (b_end - 1) // bucket_size
            and (b_start - 1) // bucket_size <= (a_end - 1) // bucket_size):
        return True
    return a_start <= b_end + 2 and b_start <= a_end + 2


def _prefer_trace(existing: dict[str, Any] | None, incoming: dict[str, Any] | None) -> dict[str, Any] | None:
    if existing is None:
        return incoming
    if incoming is None:
        return existing
    return min((existing, incoming), key=lambda trace: (-len(trace.get("steps") or ()), canonical_json(trace)))


def _record_order(record: Mapping[str, Any]) -> tuple[Any, ...]:
    location = record.get("location") or {}
    return (not bool(location), str(location.get("path") or ""), str(extract_cwe_family(record) or ""),
            int(location.get("start_line") or 0), int(location.get("end_line") or 0),
            canonical_json({key: value for key, value in record.items() if key != "common"}))


def _representative_rank(
    record: Mapping[str, Any], tool_id: str, extra_tie: bytes = b"",
) -> tuple[Any, ...]:
    return (
        -_SEVERITY_RANK.get(str(record.get("severity") or "UNKNOWN"), 0),
        -(1 if record.get("dataflow_trace") is not None else 0),
        -(1 if isinstance(record.get("rule_mapping"), Mapping) and bool(record.get("rule_mapping")) else 0),
        _record_order(record),
        tool_id,
        extra_tie,
    )


def _cluster_priority(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    rec = entry["record"]
    return (
        -len(independent_scanner_families(entry["scanners"])),
        -(1 if rec.get("dataflow_trace") is not None else 0),
        -_SEVERITY_RANK.get(str(rec.get("severity") or "UNKNOWN"), 0),
        -len(entry["scanners"]),
        -len(entry["rule_ids"]),
        _record_order(rec),
    )


def build_envelope(
    *, tool: Mapping[str, Any], target_fingerprint: str, applicability: Mapping[str, Any],
    coverage_scope: Mapping[str, Any], gaps: Iterable[object], raw_artifacts: Iterable[Path],
    parser_identity: str, observations: Iterable[Mapping[str, Any]], cataloged_paths: Iterable[str],
    terminal_status: str, run_root: Path, bounds: EvidenceBounds = EvidenceBounds(),
    source_hashes: Mapping[str, str] | None = None,
    pre_cap_sink: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    paths = set(cataloged_paths)
    default_tool_id = str(tool.get("id") or tool.get("name") or "unknown")
    bounded_gaps = [str(item) for item in gaps]
    clusters: list[dict[str, Any]] = []
    exact_by_id: dict[str, dict[str, Any]] = {}
    corroborable_by_path_cwe: dict[tuple[str, str], list[dict[str, Any]]] = {}
    raw_scanner_findings = 0
    normalized: list[tuple[dict[str, Any], list[dict[str, Any]], str, tuple[str, ...], tuple[str, ...]]] = []

    for observation in observations:
        obs_tool_id = str(observation.get("tool_id") or observation.get("scanner_id") or default_tool_id)
        if obs_tool_id in VENDOR_EXCLUDED_SAST_TOOLS:
            raw_obs_path = observation.get("path")
            if isinstance(raw_obs_path, str):
                rel_obs_path = raw_obs_path.removeprefix("/target/").removeprefix("/scratch/inputs/")
                if _is_excluded_vendor_sast_path(rel_obs_path):
                    continue
        raw_scanner_findings += 1
        obs_gaps: list[str] = []
        references = merge_native_references(observation.get("_native_refs", ()))
        if not references:
            obs_gaps.append("provenance_unavailable: observation has no retained native result")
        native = redact_structure({key: value for key, value in observation.items()
                                   if key not in {"_native_refs", "_native_selector", "tool_id", "scanner_id"}})
        message, truncated = _text(native.get("message", ""), bounds.max_field_bytes)
        if truncated:
            obs_gaps.append("one or more normalized fields were truncated")
        location = safe_location(native.get("path"), native.get("start_line"), native.get("end_line"), paths)
        if location is not None and source_hashes and source_hashes.get(location["path"]):
            location["source_sha256"] = source_hashes[location["path"]]
        record: dict[str, Any] = {
            "native_rule_id": _text(native.get("rule_id", "unknown"), bounds.max_field_bytes)[0],
            "native_severity": _text(native.get("severity", "UNKNOWN"), 128)[0],
            "severity": severity(native.get("severity")),
            "category": _text(native.get("category", "unspecified"), 256)[0],
            "message": message, "location": location,
            "component": native.get("component"), "package": native.get("package"),
            "advisory": native.get("advisory"), "language": native.get("language"),
        }
        for field in ("version", "purl", "repository_url", "raw_selector"):
            if native.get(field) is not None:
                rendered, field_truncated = _text(native[field], bounds.max_field_bytes)
                if field_truncated:
                    obs_gaps.append(f"normalized {field} exceeded its field bound")
                else:
                    record[field] = rendered
        rule_mapping = _rule_mapping(native.get("rule_mapping"))
        if rule_mapping is not None:
            record["rule_mapping"] = rule_mapping
        trace = normalize_dataflow_trace(native.get("dataflow_trace"), paths, bounds.max_field_bytes)
        if trace is not None:
            record["dataflow_trace"] = trace
        if location is None:
            record["artifact_evidence"] = True
        location_gaps: tuple[str, ...] = ()
        if location is None and native.get("path"):
            obs_gaps.append("location_unresolved: native source path is not in the accepted catalog")
            location_gaps = ("location_unresolved",)
        record["evidence_id"] = "evidence-" + hashlib.sha256(canonical_json(record)).hexdigest()[:24]
        normalized.append((record, references, obs_tool_id, location_gaps, tuple(obs_gaps)))

    # Ascending intervals form connected components, including a late bridge between buckets.
    for record, references, obs_tool_id, location_gaps, obs_gaps in sorted(
            normalized,
            key=lambda item: (_record_order(item[0]), item[2], item[3], canonical_json(item[1]), item[4])):
        bounded_gaps.extend(obs_gaps)
        location = record["location"]
        rule_tag = f"{obs_tool_id}:{record['native_rule_id']}"
        cwe_family = extract_cwe_family(record) if record["category"] == "source_sast" else None

        if record["evidence_id"] in exact_by_id:
            entry = exact_by_id[record["evidence_id"]]
            entry["members"].append((record, references, obs_tool_id, location_gaps))
            entry["scanners"].add(obs_tool_id)
            entry["rule_ids"].add(rule_tag)
            continue

        matched_cluster: dict[str, Any] | None = None
        if location is not None and cwe_family is not None:
            for candidate in corroborable_by_path_cwe.get((location["path"], cwe_family), ())[-1:]:
                if _spans_corroborate(candidate["match_location"], location):
                    matched_cluster = candidate
                    break

        if matched_cluster is not None:
            matched_cluster["members"].append((record, references, obs_tool_id, location_gaps))
            matched_cluster["scanners"].add(obs_tool_id)
            matched_cluster["rule_ids"].add(rule_tag)
            new_end = max(int(matched_cluster["match_location"]["end_line"]), int(location["end_line"]))
            matched_cluster["match_location"] = {**location, "end_line": new_end}
            exact_by_id[record["evidence_id"]] = matched_cluster
            continue

        entry = {
            "members": [(record, references, obs_tool_id, location_gaps)],
            "scanners": {obs_tool_id},
            "rule_ids": {rule_tag},
            "cwe_family": cwe_family,
            "match_location": dict(location) if location is not None else None,
        }
        clusters.append(entry)
        exact_by_id[record["evidence_id"]] = entry
        if location is not None and cwe_family is not None:
            corroborable_by_path_cwe.setdefault((location["path"], cwe_family), []).append(entry)

    finalized_clusters: list[dict[str, Any]] = []
    corroborated_clusters = 0

    for entry in clusters:
        ranked_members = sorted(
            entry["members"],
            key=lambda m: _representative_rank(m[0], m[2], canonical_json(m[1])),
        )
        best_rec = ranked_members[0][0]
        record = dict(best_rec)
        if record.get("location") is not None:
            min_start = min(
                int(m[0]["location"]["start_line"]) for m in ranked_members if m[0].get("location") is not None
            )
            max_end = max(
                int(m[0]["location"]["end_line"]) for m in ranked_members if m[0].get("location") is not None
            )
            record["location"] = {**record["location"], "start_line": min_start, "end_line": max_end}
        merged_trace: dict[str, Any] | None = None
        for member_rec, _, _, _ in ranked_members:
            merged_trace = _prefer_trace(merged_trace, member_rec.get("dataflow_trace"))
        if merged_trace is not None:
            record["dataflow_trace"] = merged_trace
        if "rule_mapping" not in record:
            fallback_mapping = next(
                (dict(m[0]["rule_mapping"]) for m in ranked_members if isinstance(m[0].get("rule_mapping"), Mapping)),
                None,
            )
            if fallback_mapping is not None:
                record["rule_mapping"] = fallback_mapping
        if record.get("language") is None:
            record["language"] = next(
                (m[0]["language"] for m in ranked_members if m[0].get("language") is not None),
                None,
            )
        scanners_sorted = sorted(entry["scanners"])
        families_sorted = list(independent_scanner_families(scanners_sorted))
        rules_sorted = sorted(entry["rule_ids"])
        if len(rules_sorted) > 1 or len(scanners_sorted) > 1:
            record["corroborating_scanners"] = scanners_sorted
            record["corroboration_count"] = len(scanners_sorted)
            record["corroborating_tool_families"] = families_sorted
            record["corroborating_family_count"] = len(families_sorted)
            record["multi_tool_corroborated"] = len(families_sorted) >= 2
            record["scanner_rule_ids"] = rules_sorted
            if entry["cwe_family"] is not None:
                record["cwe_family"] = entry["cwe_family"]
            if len(families_sorted) >= 2:
                corroborated_clusters += 1
            without_id = {k: v for k, v in record.items() if k != "evidence_id"}
            record["evidence_id"] = "evidence-" + hashlib.sha256(canonical_json(without_id)).hexdigest()[:24]

        finalized_clusters.append({
            "record": record,
            "ref_batches": [m[1] for m in ranked_members],
            "scanners": entry["scanners"],
            "rule_ids": entry["rule_ids"],
            "location_gaps": tuple(sorted({gap for m in ranked_members for gap in m[3]})),
        })

    records: list[dict[str, Any]] = []
    total = 0
    omitted: Counter[str] = Counter()

    for finalized in sorted(finalized_clusters, key=_cluster_priority):
        record = finalized["record"]
        ref_batches = finalized["ref_batches"]
        first_refs = ref_batches[0] if ref_batches else []
        common = common_metadata(
            {"tool_id": default_tool_id, **record},
            evidence_refs=first_refs, payload_schema="appsec-review/static-tool-evidence/2",
            record_kind="observation" if record["category"] == "software_inventory" else "finding",
            gaps=finalized["location_gaps"],
        )
        if pre_cap_sink is not None:
            pre_cap_sink({**record, "common": {
                **common, "evidence_refs": merge_native_references(*ref_batches)}})
        if len(records) >= bounds.max_records:
            bounded_gaps.append("normalized record count bound reached")
            omitted[str(record.get("severity") or "unrated").lower()] += 1
            continue
        record["common"] = common
        encoded = canonical_json(record)
        if total + len(encoded) > bounds.max_total_bytes:
            bounded_gaps.append("normalized total byte bound reached")
            omitted[str(record.get("severity") or "unrated").lower()] += 1
            continue
        total += len(encoded)
        for extra_refs in ref_batches[1:]:
            merged = merge_native_references(record["common"]["evidence_refs"], extra_refs)
            delta = len(canonical_json(merged)) - len(canonical_json(record["common"]["evidence_refs"]))
            if total + delta > bounds.max_total_bytes:
                bounded_gaps.append("normalized total byte bound reached")
                continue
            record["common"]["evidence_refs"] = merged
            total += delta
        records.append(record)
    if omitted:
        detail = ", ".join(f"{count} {severity}" for severity, count in sorted(omitted.items()))
        bounded_gaps.append(
            f"{sum(omitted.values())} of {len(finalized_clusters)} normalized records were omitted at the bound ({detail})")

    taint_traces_preserved = sum(1 for item in records if item.get("dataflow_trace") is not None)
    artifacts = [reference(run_root, path) for path in raw_artifacts]
    return {
        "schema": "appsec-review/static-tool-evidence/2",
        "tool": dict(tool), "target_fingerprint": target_fingerprint,
        "applicability": dict(applicability), "coverage_scope": dict(coverage_scope),
        "exclusions_and_gaps": list(dict.fromkeys(bounded_gaps)),
        "raw_artifacts": artifacts, "parser_identity": parser_identity,
        "records": records, "record_count": len(records), "terminal_status": terminal_status,
        "security_findings": [],
        "telemetry": {
            "raw_scanner_findings": raw_scanner_findings,
            "corroborated_clusters": corroborated_clusters,
            "taint_traces_preserved": taint_traces_preserved,
            "post_dedupe_capped_count": len(records),
            "pre_cap_record_count": len(clusters),
            "omitted_record_count": len(clusters) - len(records),
        },
    }


def corroborate_sast_records(
    tool_envelopes: Mapping[str, Mapping[str, Any]],
    *,
    target_fingerprint: str,
    max_findings_per_scope: int = 5_000,
) -> dict[str, Any]:
    if type(max_findings_per_scope) is not int or not 1 <= max_findings_per_scope <= 1_000_000:
        raise ValueError("max_findings_per_scope must be an integer in [1, 1000000]")
    raw_clusters: list[dict[str, Any]] = []
    by_path_cwe: dict[tuple[str, str], list[dict[str, Any]]] = {}
    exact_fallback: dict[tuple[str, str, int, str], dict[str, Any]] = {}
    raw_scanner_findings = 0
    inputs: list[tuple[str, Mapping[str, Any]]] = []
    for tool_id in sorted(tool_envelopes):
        envelope = tool_envelopes[tool_id]
        raw_env_records = [rec for rec in (envelope.get("records") or ()) if isinstance(rec, Mapping)]
        if tool_id in VENDOR_EXCLUDED_SAST_TOOLS:
            env_records = [
                rec
                for rec in raw_env_records
                if not _is_excluded_vendor_sast_path(
                    str((rec.get("location") or {}).get("path") or "")
                    if isinstance(rec.get("location"), Mapping)
                    else None
                )
            ]
            dropped_vendor = len(raw_env_records) - len(env_records)
        else:
            env_records = raw_env_records
            dropped_vendor = 0
        env_telemetry = envelope.get("telemetry") if isinstance(envelope.get("telemetry"), Mapping) else {}
        raw_reported = max(0, int(env_telemetry.get("raw_scanner_findings", len(raw_env_records))) - dropped_vendor)
        raw_scanner_findings += max(len(env_records), raw_reported)
        inputs.extend((tool_id, rec) for rec in env_records)
    for tool_id, rec in sorted(
        inputs,
        key=lambda item: (_record_order(item[1]), item[0], canonical_json(item[1].get("common"))),
    ):
        if rec.get("category") != "source_sast":
            continue
        loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else None
        cwe_family = extract_cwe_family(rec)
        rule_id = str(rec.get("native_rule_id") or rec.get("rule_id") or "unknown")
        scanners = set(rec.get("corroborating_scanners") or [tool_id])
        scanners.add(tool_id)
        rule_ids = set(rec.get("scanner_rule_ids") or [f"{tool_id}:{rule_id}"])
        rule_ids.add(f"{tool_id}:{rule_id}")

        if loc is not None and cwe_family is not None:
            path_str = str(loc.get("path") or "")
            matched = None
            for candidate in by_path_cwe.get((path_str, cwe_family), ())[-1:]:
                if _spans_corroborate(candidate["match_location"], loc):
                    matched = candidate
                    break
            if matched is not None:
                matched["members"].append((tool_id, rec))
                matched["scanners"].update(scanners)
                matched["rule_ids"].update(rule_ids)
                new_end = max(int(matched["match_location"].get("end_line") or 1), int(loc.get("end_line") or 1))
                matched["match_location"] = {**dict(loc), "end_line": new_end}
                continue
            cluster = {
                "cwe_family": cwe_family,
                "match_location": dict(loc),
                "members": [(tool_id, rec)],
                "scanners": scanners,
                "rule_ids": rule_ids,
            }
            raw_clusters.append(cluster)
            by_path_cwe.setdefault((path_str, cwe_family), []).append(cluster)
        else:
            path_str = str(loc.get("path") or "") if loc is not None else ""
            start_line = int(loc.get("start_line") or 1) if loc is not None else 0
            fb_key = (path_str, rule_id, start_line, str(rec.get("message") or ""))
            if fb_key in exact_fallback:
                existing = exact_fallback[fb_key]
                existing["members"].append((tool_id, rec))
                existing["scanners"].update(scanners)
                existing["rule_ids"].update(rule_ids)
                continue
            cluster = {
                "cwe_family": cwe_family,
                "match_location": dict(loc) if loc is not None else None,
                "members": [(tool_id, rec)],
                "scanners": scanners,
                "rule_ids": rule_ids,
            }
            raw_clusters.append(cluster)
            exact_fallback[fb_key] = cluster

    clusters: list[dict[str, Any]] = []
    for raw in raw_clusters:
        ranked_members = sorted(
            raw["members"],
            key=lambda m: _representative_rank(m[1], m[0], canonical_json(m[1].get("common"))),
        )
        _, best_rec = ranked_members[0]
        merged_trace: dict[str, Any] | None = None
        for _, m_rec in ranked_members:
            trace = m_rec.get("dataflow_trace")
            if isinstance(trace, Mapping):
                merged_trace = _prefer_trace(merged_trace, dict(trace))
        best_loc = best_rec.get("location") if isinstance(best_rec.get("location"), Mapping) else None
        if best_loc is not None:
            loc_members = [
                m_rec["location"] for _, m_rec in ranked_members
                if isinstance(m_rec.get("location"), Mapping)
            ]
            min_start = min(int(item.get("start_line") or 1) for item in loc_members)
            max_end = max(int(item.get("end_line") or 1) for item in loc_members)
            merged_loc: dict[str, Any] | None = {**dict(best_loc), "start_line": min_start, "end_line": max_end}
            if not merged_loc.get("source_sha256"):
                sha = next((item.get("source_sha256") for item in loc_members if item.get("source_sha256")), None)
                if sha is not None:
                    merged_loc["source_sha256"] = sha
        else:
            merged_loc = None
        merged_lang = next(
            (m_rec.get("language") for _, m_rec in ranked_members if m_rec.get("language") is not None),
            None,
        )
        merged_mapping = next(
            (
                dict(m_rec["rule_mapping"])
                for _, m_rec in ranked_members
                if isinstance(m_rec.get("rule_mapping"), Mapping) and m_rec["rule_mapping"]
            ),
            None,
        )
        merged_refs = merge_native_references(
            *(list((m_rec.get("common") or {}).get("evidence_refs") or ()) for _, m_rec in ranked_members)
        )
        clusters.append({
            "cwe_family": raw["cwe_family"],
            "severity": str(best_rec.get("severity") or "UNKNOWN"),
            "category": "source_sast",
            "message": str(best_rec.get("message") or ""),
            "location": merged_loc,
            "language": merged_lang,
            "rule_mapping": merged_mapping,
            "scanners": raw["scanners"],
            "rule_ids": raw["rule_ids"],
            "dataflow_trace": merged_trace,
            "evidence_refs": merged_refs,
        })

    by_scope: dict[str, list[dict[str, Any]]] = {}
    for cluster in clusters:
        loc = cluster["location"]
        if isinstance(loc, Mapping) and loc.get("path"):
            parts = PurePosixPath(str(loc["path"])).parts
            scope = parts[0] if len(parts) > 1 else "."
        else:
            scope = "."
        by_scope.setdefault(scope, []).append(cluster)

    emitted: list[dict[str, Any]] = []
    cap = max_findings_per_scope
    for scope in sorted(by_scope):
        ranked = sorted(
            by_scope[scope],
            key=lambda item: (
                -len(independent_scanner_families(item["scanners"])),
                -(1 if item["dataflow_trace"] is not None else 0),
                -_SEVERITY_RANK.get(item["severity"], 0),
                -len(item["scanners"]),
                str((item["location"] or {}).get("path") or ""),
                int((item["location"] or {}).get("start_line") or 0),
                int((item["location"] or {}).get("end_line") or 0),
                sorted(item["rule_ids"])[0],
                str(item.get("cwe_family") or ""),
                str(item.get("message") or ""),
                tuple(sorted(item["rule_ids"])),
            ),
        )
        for item in ranked[:cap]:
            corroborating_scanners = sorted(item["scanners"])
            corroborating_families = list(independent_scanner_families(corroborating_scanners))
            scanner_rule_ids = sorted(item["rule_ids"])
            cluster_payload: dict[str, Any] = {
                "cwe_family": item["cwe_family"], "severity": item["severity"],
                "category": item["category"], "message": item["message"],
                "location": item["location"],
                "corroborating_scanners": corroborating_scanners,
                "corroboration_count": len(corroborating_scanners),
                "corroborating_tool_families": corroborating_families,
                "corroborating_family_count": len(corroborating_families),
                "multi_tool_corroborated": len(corroborating_families) >= 2,
                "scanner_rule_ids": scanner_rule_ids,
                "dataflow_trace": item["dataflow_trace"],
            }
            if item.get("language") is not None:
                cluster_payload["language"] = item["language"]
            if item.get("rule_mapping") is not None:
                cluster_payload["rule_mapping"] = item["rule_mapping"]
            if item.get("evidence_refs"):
                cluster_payload["evidence_refs"] = item["evidence_refs"]
            cluster_id = "sast-cluster-" + hashlib.sha256(canonical_json(cluster_payload)).hexdigest()[:24]
            emitted.append({"cluster_id": cluster_id, **cluster_payload})

    corroborated_clusters = sum(
        1 for item in emitted if item["corroborating_family_count"] >= 2
    )
    taint_traces_preserved = sum(1 for item in emitted if item.get("dataflow_trace") is not None)
    return {
        "schema": "appsec-review/corroborated-sast-evidence/1",
        "target_fingerprint": target_fingerprint,
        "max_findings_per_scope": cap,
        "cluster_count": len(emitted),
        "clusters": emitted,
        "telemetry": {
            "raw_scanner_findings": raw_scanner_findings,
            "corroborated_clusters": corroborated_clusters,
            "taint_traces_preserved": taint_traces_preserved,
            "post_dedupe_capped_count": len(emitted),
            "pre_cap_cluster_count": len(clusters),
            "omitted_cluster_count": len(clusters) - len(emitted),
        },
    }


def write_envelope(path: Path, envelope: Mapping[str, Any]) -> dict[str, Any]:
    atomic_json(path, dict(envelope))
    return {"path": path.as_posix(), "sha256": file_sha256(path), "size_bytes": path.stat().st_size}
