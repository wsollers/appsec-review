"""Join a classified value to an accepted output path, never to a whole file or component."""

from collections.abc import Callable, Mapping, Sequence
import re
from typing import Any

from appsec_review.graph.contract import validate_payload
from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation
from appsec_review.retrieval.source_resolution import source_native
from appsec_review.storage import canonical_json

from .behavior import behavior_evidence
from .producers import AcceptedIndexes, Row, Scope, _resolving_span
from appsec_review.identifiable_data import Category
from .taxonomy import CapabilityRules, Vocabulary, assignment, merge_assignments


def _span(location: Mapping[str, Any]) -> tuple:
    return tuple(location[key] for key in ("target_snapshot", "path", "file_sha256", "start_byte", "end_byte"))


def _citation(ev: Mapping[str, Any]) -> dict[str, Any]:
    # Do not publish display strings, excerpts, argument values or arbitrary producer fields.
    location = {k: ev["location"][k] for k in (
        "target_snapshot", "path", "file_sha256", "start_byte", "end_byte", "start_line", "end_line",
        "start_column", "end_column", "mapping_method", "confidence")}
    location["producer_location"] = source_native(ev["location"].get("producer_location", {}))
    return {**{key: ev[key] for key in ("ref", "index", "shard_id", "index_sha256")},
            "path": location["path"], "file_sha256": location["file_sha256"],
            "span": {"start_line": location["start_line"], "end_line": location["end_line"]}, "location": location}


def _connects(row: Row, source: Mapping[str, Any], sink: Mapping[str, Any], snapshot: str) -> bool:
    payload = row.payload
    validate_payload(payload)
    if (row.kind != "dataflow_path" or payload["family"] != row.kind or row.native_id != row.identity
            or LogicalIdentity.parse(row.identity).kind != EntityKind.DATAFLOW_PATH
            or payload["producer"] != source["graph_producer"] or payload["producer"] != sink["graph_producer"]
            or payload["producer"]["name"] != "codeql-export"
            or payload["scope"] != source["graph_scope"] or payload["scope"] != sink["graph_scope"]
            or payload["admissibility"]["direct_eligible"] is not True):
        return False
    result = payload["result"]
    steps = result.get("steps")
    if (result["source"]["source_class"] != source["source_class"]
            or result["sink"]["sink_class"] != sink["output_class"]
            or result.get("truncated_steps") is not False or result.get("sanitizers") != []
            or not any(pin["index"] == "codeql-graph-export"
                       and pin["shard_id"] == payload["scope"]["scope_id"] + ":path_sanitizers"
                       for pin in payload["upstream"])
            or not isinstance(steps, list) or len(steps) < 2 or result.get("hop_count") != len(steps) - 1
            or steps[0]["role"] != "source" or steps[-1]["role"] != "sink"):
        return False
    for ordinal, step in enumerate(steps):
        location = SourceLocation(**step["location"])
        if (step["n"] != ordinal or location.target_snapshot != snapshot or location.ambiguous
                or location.confidence != 1.0 or location.start_byte >= location.end_byte):
            return False
    return (_span(steps[0]["location"]) == _span(source["location"])
            and _span(steps[-1]["location"]) == _span(sink["output_operand"])
            and row.location is not None and _span(row.location) == _span(sink["location"]))


_LOCAL = rb"([A-Za-z_][A-Za-z0-9_]*)"
_PLAIN_LOCAL = {
    "cpp": re.compile(rb"(?:^|[;{}])\s*(?:const\s+)?char\s*(?:const\s*)?\*\s*(?:const\s+)?" + _LOCAL + rb"\s*=\s*$"),
    "java": re.compile(rb"(?:^|[;{}])\s*(?:final\s+)?(?:java\.lang\.)?String\s+" + _LOCAL + rb"\s*=\s*$"),
}
_OUTPUT_CALL = re.compile(rb"(?:[A-Za-z_][A-Za-z0-9_]*(?:\.|::))*[A-Za-z_][A-Za-z0-9_]*\s*\(\s*"
                          rb"(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+)(?:\s*,\s*(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+))*\s*\)")
_PART_BYTES = re.compile(rb"\s*\.\s*getInputStream\s*\(\s*\)\s*\.\s*readAllBytes\s*\(\s*\)")


def _value_binding(resolve: Callable[[Mapping], SourceFile], row: Row, source: Mapping, sink: Mapping,
                   category: Category) -> str | None:
    """Taint can survive hashing/redaction. Only attest the operand itself or a plain local copy."""
    start, end = source["location"], sink["output_operand"]
    if category.kind == "potential_upload":
        # Servlet getPart returns a handle. Logging it, its size, or its filename does not carry the body.
        if (source["behavior"]["operation"] != "upload-read" or source["source_class"] != "remote"
                or LANGUAGE_ALIASES.get(row.payload["scope"]["language"].strip().lower()) != "java"
                or sink["output_class"] not in {"file_write", "network_output"}
                or _span(start)[:4] != _span(end)[:4] or start["end_byte"] >= end["end_byte"]):
            return None
        file = resolve(start)
        if (_resolving_span(SourceLocation(**start), file) and _resolving_span(SourceLocation(**sink["location"]), file)
                and _PART_BYTES.fullmatch(file.data, start["end_byte"], end["end_byte"])):
            return "servlet-part-bytes"
        return None
    if _span(start) == _span(end):
        return "same-expression"
    lang = LANGUAGE_ALIASES.get(row.payload["scope"]["language"].strip().lower())
    pattern = _PLAIN_LOCAL.get(lang)
    site = sink["location"]
    if (pattern is None or _span(start)[:3] != _span(site)[:3] or _span(site)[:3] != _span(end)[:3]
            or not start["end_byte"] < site["start_byte"] <= end["start_byte"] < end["end_byte"] <= site["end_byte"]
            or not all(step["role"] == "step" for step in row.payload["result"]["steps"][1:-1])):
        return None
    file = resolve(start)
    if not _resolving_span(SourceLocation(**start), file) or not _resolving_span(SourceLocation(**site), file):
        return None
    data = file.data
    # Restrict the grammar to two consecutive statements; never retain identifiers or source bytes.
    decl = pattern.search(data, max(0, start["start_byte"] - 512), start["start_byte"])
    if (decl is None or data[end["start_byte"]:end["end_byte"]] != decl[1]
            or not re.fullmatch(rb"\s*;\s*", data[start["end_byte"]:site["start_byte"]])
            or not _OUTPUT_CALL.fullmatch(data, site["start_byte"], site["end_byte"])):
        return None
    for step in row.payload["result"]["steps"][1:-1]:
        mid = _span(step["location"])
        if mid[:3] != _span(start)[:3] or not decl.start(1) <= mid[3] < mid[4] <= site["end_byte"]:
            return None
    return "immediate-local-copy"


def collect_pii_flows(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary, rules: CapabilityRules,
                      sites: Sequence[Mapping[str, Any]], limit: int) -> tuple[list[dict[str, Any]], list[str]]:
    """Only join exact endpoint IDs from this attempt's already source-verified graph assignments."""
    if rules.privacy is None:
        return [], []
    categories = {c.tag(): c for c in rules.privacy.selectors.values()}
    sources: dict[str, tuple[Category, Mapping[str, Any]]] = {}
    legacy: set[str] = set()
    conflicts: set[str] = set()
    unbound_reads: set[str] = set()
    sinks: dict[str, Mapping[str, Any]] = {}
    for site in sites:
        ev = site["evidence"][0]
        if site["basis"] != "invoked" or ev.get("index_producer", {}).get("job") != "job_code_graph_index":
            continue
        if (ev.get("graph_family") == "entry_point" and ev.get("source_class")
                and (category := categories.get(site["tag"])) is not None):
            if sources.setdefault(ev["ref"], (category, ev))[0] != category:
                conflicts.add(ev["ref"])
        elif site["tag"] in categories and ev.get("graph_family") == "call_site":
            unbound_reads.add(ev["ref"])
        elif site["tag"] == "data:pii" and site["producer"]["rule_id"] == "pii-environment-read":
            legacy.add(ev["ref"])
        elif ev.get("output_class") in rules.privacy.output_classes:
            sinks[ev["ref"]] = ev
    records: list[dict[str, Any]] = []
    gaps: set[str] = set()
    if unbound_reads:
        gaps.add(f"pii-flow:unbound_read: {len(unbound_reads)} observed accessor(s) without a bound graph entry")
    if not sources:
        return [], sorted(gaps)
    if conflicts:
        gaps.add("pii-flow:ambiguous_category: conflicting classifications of the same entry point")
    connected: set[str] = set()
    cached_key, cached_file = None, None

    def resolve(location: Mapping) -> SourceFile:
        nonlocal cached_key, cached_file
        key = (location["path"], location["file_sha256"], canonical_json(source_native(location["producer_location"])))
        if key != cached_key or cached_file is None:
            cached_file = SourceFile(location["file_sha256"], indexes.source_bytes(location))
            cached_key = key
        return cached_file

    for shard in indexes.shards("graph"):
        producer = shard.get("producer", {})
        if producer.get("job") != "job_code_graph_index" or producer.get("family") != "dataflow_path":
            continue
        rows, truncated = indexes.rows(shard, ("dataflow_path",), limit)
        if truncated:
            gaps.add(f"pii-flow:entity_bound: {shard['shard_id']}: {limit}")
        incomplete_export = any("export_truncated:" in gap and any(query in gap for query in (
            "path_sanitizers", "path_edges", "path_flows")) for gap in shard.get("gaps", ()))
        for row in rows:
            try:
                result = row.payload["result"]
                entry = result["source"]["entry_point"]
                classified = sources.get(entry)
                sink = sinks.get(result["sink"]["sink_site"])
                if classified is None or sink is None or entry in conflicts:
                    continue
                category, source = classified
                if incomplete_export:
                    gaps.add("pii-flow:incomplete_export: path or sanitizer evidence was bounded")
                    continue
                if (producer.get("scope_id") != row.payload["scope"]["scope_id"]
                        or not _connects(row, source, sink, scope.target_snapshot)):
                    gaps.add("pii-flow:unsupported_connection: path did not resolve to the required endpoints")
                    continue
            except (TypeError, KeyError, ValueError, AttributeError):
                gaps.add("pii-flow:malformed_path: invalid path or endpoint metadata")
                continue
            try:
                binding = _value_binding(resolve, row, source, sink, category)
            except (ValueError, KeyError, TypeError, OSError) as exc:
                raise_machine_fault(exc)
                gaps.add("pii-flow:value_source_unavailable: unable to verify the source binding")
                continue
            tags = []
            if binding is not None:
                tags.append(category.tag(flow=True))
                connected.add(source["ref"])
            else:
                gaps.add("pii-flow:value_binding_unavailable: taint dependence alone cannot carry the category")
            if category.kind == "personal_field" and (binding is not None or entry in legacy):
                tags.append("data:pii-flow")
            if not tags:
                continue
            primary = {**_citation(sink), "ref": row.identity, "index_sha256": shard["sha256"],
                       "shard_id": shard["shard_id"], "graph_family": row.kind,
                       "graph_scope": dict(row.payload["scope"]), "graph_producer": dict(row.payload["producer"]),
                       "graph_upstream": row.payload["upstream"], "value_binding": binding or "modeled-dependence",
                       "behavior": behavior_evidence("upload-flow" if category.kind == "potential_upload" else "pii-flow",
                                                     evidence_origin="scanner_independent",
                                                     selection_origin=source["behavior"]["selection_origin"])}
            if "selection_card" in source:
                primary["selection_card"] = source["selection_card"]
            for subject in scope.subjects("dataflow_path", row.identity, sink["path"]):
                records.extend(assignment(
                    vocabulary=vocabulary, tag=tag, basis="invoked", subject=subject,
                    producer={"name": "codeql-export", "rule_id": "pii-output-path", "version": rules.sha256},
                    evidence=[primary, _citation(source), _citation(sink)]) for tag in tags)
    if unmatched := len(sources) - len(connected):
        gaps.add(f"pii-flow:unlinked_sources: {unmatched} classified source(s) without a supported output path")
    return merge_assignments(records), sorted(gaps)
