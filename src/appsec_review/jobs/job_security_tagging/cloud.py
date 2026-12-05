"""Deterministic, bounded tag-cloud rollup over validated assignment records."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

from .taxonomy import BASIS_RANK, Vocabulary
from appsec_review.identifiable_data import CATEGORY_PREFIXES, category_state


CLOUD_SCHEMA = "appsec-review/tag-cloud/1"
FILL = {"confirmed": "solid", "reported": "strong-tint", "invoked": "light-tint",
        "declared": "outline", "derived": "outline"}
RED_NAMESPACES = {"surface", "capec", "attack", "vuln"}
BLUE_NAMESPACES = {"asvs5", "masvs2", "nist53r5", "ssdf", "k8s-pss", "slsa1"}
BLUE_TAGS = {"func:telemetry:audit-log", "infra:cloud:audit-log"}


def _lens(record: Mapping[str, Any]) -> set[str]:
    lenses = set()
    namespace = record["namespace"]
    if namespace in RED_NAMESPACES or (namespace == "func" and record.get("flow_role") in {"source", "sink"}):
        lenses.add("red")
    if (namespace in BLUE_NAMESPACES or record["tag"] in BLUE_TAGS or
            (namespace == "func" and record.get("flow_role") in {"guard", "sanitizer"})):
        lenses.add("blue")
    return lenses


def _component_bucket(subject: Mapping[str, Any]) -> str:
    """Bucket by component, or by ownership status so not-applicable, ambiguous, and unowned differ."""
    component_id = subject.get("component_id")
    if component_id:
        return str(component_id)
    return f"ownership:{subject.get('component_ownership') or 'unrecorded'}"


def build_cloud(vocabulary: Vocabulary, records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Keep distinct physical operation sites separate from ownership buckets and scanner hits."""
    nodes: dict[str, dict[str, Any]] = {}
    subjects: dict[str, set[str]] = defaultdict(set)
    components: dict[str, set[str]] = defaultdict(set)
    leaves: dict[str, set[str]] = defaultdict(set)
    lenses: dict[str, set[str]] = defaultdict(set)
    owned: dict[str, set[str]] = defaultdict(set)
    observed_sites: dict[str, set[tuple]] = defaultdict(set)
    candidates: dict[str, set[tuple]] = defaultdict(set)
    functions: dict[str, set[str]] = defaultdict(set)
    flows: dict[str, set[str]] = defaultdict(set)
    origins: dict[str, dict[tuple[str, str], set[tuple]]] = defaultdict(lambda: defaultdict(set))
    states: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    observations: dict[str, set[str]] = defaultdict(set)
    gaps: dict[str, set[tuple]] = defaultdict(set)
    rollup_gaps: set[str] = set()
    for record in records:
        namespace = vocabulary.namespaces[record["namespace"]]
        node_id = vocabulary.rollup(record["tag"])
        node = nodes.setdefault(node_id, {
            "node": node_id, "namespace": namespace.name, "family": namespace.family,
            "assignment_count": 0, "strongest_basis": record["basis"], "derived_only": True,
        })
        node["assignment_count"] += 1
        if BASIS_RANK[record["basis"]] > BASIS_RANK[node["strongest_basis"]]:
            node["strongest_basis"] = record["basis"]
        node["derived_only"] = node["derived_only"] and record["basis"] == "derived"
        subjects[node_id].add(record["subject"]["logical_id"])
        components[node_id].add(_component_bucket(record["subject"]))
        subject = record["subject"]
        if state := category_state(record["tag"], record["basis"]):
            states[node_id][state].add(subject["logical_id"])
        if cid := subject.get("component_id"):
            owned[node_id].add(cid)
        if record["family"] == "gap":
            gaps[node_id].add((record["tag"], subject["logical_id"]))
        elif subject["kind"] == "tool_observation" and record["basis"] == "reported":
            observations[node_id].add(subject["logical_id"])
        if (record["basis"] in {"invoked", "declared"} and subject["kind"] in {"source_span", "dataflow_path"}
                and record["evidence"] and record["evidence"][0].get("location")):
            primary = record["evidence"][0]
            loc = primary["location"]
            site = (loc["target_snapshot"], loc["path"], loc["file_sha256"], loc["start_byte"], loc["end_byte"])
            if subject["kind"] == "dataflow_path":
                flows[node_id].add(subject["logical_id"])
            (candidates if record["basis"] == "declared" else observed_sites)[node_id].add(site)
            if behavior := primary.get("behavior"):
                origins[node_id][behavior["evidence_origin"], behavior["selection_origin"]].add(site)
                if function_id := behavior["function_id"]:
                    functions[node_id].add(function_id)
        leaves[node_id].add(record["tag"])
        lenses[node_id] |= _lens(record)
        if namespace.rollup_gap:
            rollup_gaps.add(f"{namespace.name}: {namespace.rollup_gap}")
    result = []
    single_component = len(set().union(*owned.values())) <= 1
    for node_id in sorted(nodes, key=lambda key: (nodes[key]["family"], key)):
        node = nodes[node_id]
        fill = "hatched" if node["family"] == "gap" else FILL[node["strongest_basis"]]
        sites = observed_sites[node_id] | candidates[node_id]
        if flows[node_id]:
            size_basis, display_count = "flow_count", len(flows[node_id])
        elif sites and (node_id in vocabulary.namespaces[node["namespace"]].behavior_leaves
                        or node_id.startswith(CATEGORY_PREFIXES)):
            size_basis, display_count = "site_count", len(sites)
        elif single_component or not owned[node_id]:
            size_basis, display_count = "subject_count", len(subjects[node_id])
        else:
            size_basis, display_count = "owned_component_count", len(owned[node_id])
        if node_id in states:
            node["privacy_state_counts"] = {key: len(ids) for key, ids in sorted(states[node_id].items())}
        result.append({**node, "fill": fill, "subject_count": len(subjects[node_id]),
                       "component_count": len(components[node_id]), "owned_component_count": len(owned[node_id]),
                       "site_count": len(sites),
                       "candidate_only_site_count": len(candidates[node_id] - observed_sites[node_id]),
                       "invoked_site_count": len(observed_sites[node_id]), "function_count": len(functions[node_id]),
                       "flow_count": len(flows[node_id]), "scanner_observation_count": len(observations[node_id]),
                       "gap_count": len(gaps[node_id]), "size_basis": size_basis, "display_count": display_count,
                       "site_provenance": [{"evidence_origin": evidence, "selection_origin": selection,
                                            "site_count": len(group)}
                                           for (evidence, selection), group in sorted(origins[node_id].items())],
                       "leaves": sorted(leaves[node_id]),
                       "lenses": sorted(lenses[node_id])})
    families: dict[str, int] = defaultdict(int)
    for node in result:
        families[node["family"]] += 1
    return {"schema": CLOUD_SCHEMA, "vocabulary_sha256": vocabulary.sha256, "size_metric": "display_count",
            "nodes": result, "node_count_by_family": dict(sorted(families.items())),
            "views": {lens: [node["node"] for node in result if lens in node["lenses"]]
                      for lens in ("red", "blue")},
            "rollup_gaps": sorted(rollup_gaps),
            "reading_rule": "An absent node is never evidence that a property is absent; see gap nodes."}
