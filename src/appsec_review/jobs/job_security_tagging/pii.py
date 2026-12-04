"""Join a classified value to an accepted output path, never to a whole file or component."""

from collections.abc import Mapping, Sequence
from typing import Any

from appsec_review.graph.contract import validate_payload
from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation
from appsec_review.retrieval.source_resolution import source_native

from .behavior import behavior_evidence
from .producers import AcceptedIndexes, Row, Scope
from .taxonomy import CapabilityRules, Vocabulary, assignment, merge_assignments


def _span(location: Mapping[str, Any]) -> tuple:
    return tuple(location[key] for key in ("target_snapshot", "path", "file_sha256", "start_byte", "end_byte"))


def _citation(ev: Mapping[str, Any]) -> dict[str, Any]:
    # Do not publish display strings, excerpts, argument values or arbitrary producer fields.
    location = dict(ev["location"])
    location["producer_location"] = source_native(location.get("producer_location", {}))
    return {**{key: ev[key] for key in ("ref", "index", "shard_id", "index_sha256", "path", "file_sha256", "span")},
            "location": location}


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
    if (result["source"]["source_class"] != "environment" or result["sink"]["sink_class"] != sink["output_class"]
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


def collect_pii_flows(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary, rules: CapabilityRules,
                      sites: Sequence[Mapping[str, Any]], limit: int) -> tuple[list[dict[str, Any]], list[str]]:
    """Only join exact endpoint IDs from this attempt's already source-verified graph assignments."""
    sources: dict[str, Mapping[str, Any]] = {}
    sinks: dict[str, Mapping[str, Any]] = {}
    for site in sites:
        ev = site["evidence"][0]
        if site["basis"] != "invoked" or ev.get("index_producer", {}).get("job") != "job_code_graph_index":
            continue
        if site["tag"] == "data:pii" and site["producer"]["rule_id"] == "pii-environment-read":
            sources[ev["ref"]] = ev
        elif ev.get("output_class") in rules.pii_output_classes:
            sinks[ev["ref"]] = ev
    if not sources:
        return [], []
    records: list[dict[str, Any]] = []
    gaps: set[str] = set()
    connected: set[str] = set()
    for shard in indexes.shards("graph"):
        producer = shard.get("producer", {})
        if producer.get("job") != "job_code_graph_index" or producer.get("family") != "dataflow_path":
            continue
        rows, truncated = indexes.rows(shard, ("dataflow_path",), limit)
        if truncated:
            gaps.add(f"pii-flow:entity_bound: {shard['shard_id']}: {limit}")
        for row in rows:
            try:
                result = row.payload["result"]
                source = sources.get(result["source"]["entry_point"])
                sink = sinks.get(result["sink"]["sink_site"])
                if source is None or sink is None:
                    continue
                if (producer.get("scope_id") != row.payload["scope"]["scope_id"]
                        or not _connects(row, source, sink, scope.target_snapshot)):
                    gaps.add(f"pii-flow:unsupported_connection: {row.identity}")
                    continue
            except (TypeError, KeyError, ValueError):
                gaps.add(f"pii-flow:malformed_path: {row.identity}")
                continue
            primary = {**_citation(sink), "ref": row.identity, "index_sha256": shard["sha256"],
                       "shard_id": shard["shard_id"], "graph_family": row.kind,
                       "graph_scope": dict(row.payload["scope"]), "graph_producer": dict(row.payload["producer"]),
                       "graph_upstream": row.payload["upstream"],
                       "behavior": behavior_evidence("pii-flow", evidence_origin="scanner_independent",
                                                     selection_origin=source.get("selection_origin", "unknown"))}
            if "selection_card" in source:
                primary["selection_card"] = source["selection_card"]
            for subject in scope.subjects("dataflow_path", row.identity, sink["path"]):
                records.append(assignment(
                    vocabulary=vocabulary, tag="data:pii-flow", basis="invoked", subject=subject,
                    producer={"name": "codeql-export", "rule_id": "pii-output-path", "version": rules.sha256},
                    evidence=[primary, _citation(source), _citation(sink)]))
            connected.add(source["ref"])
    if unmatched := len(sources) - len(connected):
        gaps.add(f"pii-flow:unlinked_sources: {unmatched} classified source(s) without a supported output path")
    return merge_assignments(records), sorted(gaps)
