"""Addressable behavior observations and their modeled context, never model-derived observations."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from heapq import nsmallest
import re
from typing import TYPE_CHECKING, Any

from appsec_review.indexing.derive import Derived, fact
from appsec_review.indexing.store import ShardSet
from appsec_review.identifiable_data import FLOW_PREFIXES, SCHEMA as PRIVACY_SCHEMA, category_state
from appsec_review.tag_subjects import subject_components
from appsec_review.retrieval.model import EntityRecord, LogicalIdentity, RelationKind, SourceLocation
from appsec_review.retrieval.source_resolution import source_native

if TYPE_CHECKING:
    from appsec_review.indexing.products import ProductContext


PROJECTION_RULE = "behavior-membership/4"
_ORIGINS = {"scanner_derived", "scanner_independent", "unknown"}
_QUERY_SET = "threat_boundaries"


@dataclass
class _Term:
    declared_sites: set[tuple] = field(default_factory=set)
    invoked_sites: set[tuple] = field(default_factory=set)
    functions: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    components: set[str] = field(default_factory=set)
    origins: dict[tuple[str, str], set[tuple]] = field(default_factory=lambda: defaultdict(set))
    privacy_states: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    catalog_pins: set[str] = field(default_factory=set)

    def summary(self) -> dict[str, Any]:
        limit = 3
        return {"site_count": len(self.declared_sites | self.invoked_sites), "function_count": len(self.functions),
                "invoked_site_count": len(self.invoked_sites),
                "candidate_only_site_count": len(self.declared_sites - self.invoked_sites),
                "flow_count": len(self.paths), "owned_component_count": len(self.components),
                "example_limit": limit, "function_examples": nsmallest(limit, self.functions),
                "graph_path_examples": nsmallest(limit, self.paths),
                "component_examples": nsmallest(limit, self.components),
                **({"privacy_state_counts": {state: len(ids) for state, ids in sorted(self.privacy_states.items())}}
                   if self.privacy_states else {}),
                **({"catalog_schema": PRIVACY_SCHEMA, "capability_rule_pins": sorted(self.catalog_pins)}
                   if self.catalog_pins else {}),
                "site_provenance": [{"evidence_origin": evidence, "selection_origin": selection,
                                     "site_count": len(sites)}
                                    for (evidence, selection), sites in sorted(self.origins.items())]}


def _citation(raw: Mapping[str, Any]) -> dict[str, str] | None:
    fields = ("ref", "index", "shard_id", "index_sha256")
    if (not all(isinstance(raw.get(k), str) and raw[k] for k in fields)
            or not re.fullmatch(r"[0-9a-f]{64}", raw["index_sha256"])):
        return None
    try:
        LogicalIdentity.parse(raw["ref"])
    except ValueError:
        return None
    return {k: raw[k] for k in fields}


def _location(raw: Mapping[str, Any], snapshot: str) -> SourceLocation | None:
    loc = raw.get("location")
    if (not isinstance(loc, Mapping) or loc.get("target_snapshot") != snapshot
            or loc.get("path") in ("<redacted>", "<truncated>")):
        return None
    try:
        return SourceLocation(**{**loc, "producer_location": source_native(loc.get("producer_location", {}))})
    except (ValueError, KeyError, TypeError):
        return None


def _site_key(site: SourceLocation) -> tuple[str, str, str, int, int]:
    return site.target_snapshot, site.path, site.file_sha256, site.start_byte, site.end_byte


def _flow_citations(dfd: Mapping[str, Any], selected: Sequence[Mapping[str, Any]]) -> dict:
    # Match the complete publication address, not just a logical ID from an earlier shard revision.
    pins = {(s["name"], s.get("shard_id", "default"), s["sha256"]): s.get("producer", {}).get("job")
            for s in selected}
    flows = defaultdict(dict)
    for flow in dfd.get("flows") or ():
        if not isinstance(flow, Mapping) or not isinstance(flow.get("id"), str):
            continue
        for ev in flow.get("evidence") or ():
            if (not isinstance(ev, Mapping) or not isinstance(ev.get("entity_id"), str)
                    or not isinstance(ev.get("ref"), str) or not ev["ref"]):
                continue
            pub = ev.get("publication")
            if not isinstance(pub, Mapping):
                continue
            pin = (pub.get("index"), pub.get("shard_id"), pub.get("sha256"))
            if (ev.get("kind") == "index_entity" and ev["entity_id"].startswith(f"asr:{ev.get('entity_kind')}:")
                    and pin in pins and pins[pin] == pub.get("job")):
                flows[(*pin, ev["entity_id"])][flow["id"]] = (flow, ev)
    return flows


def project_behaviors(context: ProductContext, derived: Derived, selected: Sequence[Mapping[str, Any]],
                      dfd: Mapping[str, Any], model_pin: list[dict[str, str]],
                      source_files: Mapping[tuple[str, str], str]) -> None:
    """Append facts under the existing product ceiling, retaining only emitted navigation targets."""
    tag_shards = tuple(s for s in selected if s["name"] == "tags" and
                       s.get("producer", {}).get("job") == "job_security_tagging")

    def emit(kind: str, key: dict, *, name: str, text: str, basis: str, result: dict, upstream: list[dict],
             subject: str | None = None, path: str | None = None, location: SourceLocation | None = None
             ) -> EntityRecord | None:
        if len(derived.entities) >= context.max_facts:
            derived.count("omitted_behavior_facts")
            return None
        record = fact(context.snapshot, _QUERY_SET, context.rule_version, {"kind": kind, **key},
                      name=name, text=text, basis=basis, upstream=upstream, subject_identity=subject,
                      subject_path=path, location=location, fact_type=kind,
                      result={"authority": "routing_context", **result})
        derived.entities.append(record)
        derived.count(kind)
        return record

    catalog_pins = ShardSet.identities(s for s in selected if s["name"] == "source"
                                      and s.get("producer", {}).get("job") == "job_target_catalog")
    members = defaultdict(list)
    listed = defaultdict(list)  # the long file lists: a module fact is made only for a file with a behavior
    waiting = []
    processes = (p for p in dfd.get("elements") or () if isinstance(p, Mapping) and
                 p.get("kind") == "process" and isinstance(p.get("id"), str))
    for process in sorted(processes, key=lambda p: p["id"]):
        pid = process["id"]
        label = process.get("name") or pid
        attrs = process["attributes"] if isinstance(process.get("attributes"), Mapping) else {}
        modules, files = (sorted({p for p in declared if isinstance(p, str) and p}
                                 if isinstance(declared := attrs.get(name), (list, tuple)) else ())
                          for name in ("source_modules", "source_files"))
        node = emit("modeled_subsystem", {"process": pid}, name=pid, text=f"subsystem {pid} {label}",
                    basis="process in accepted DFD; not an observation of behavior", upstream=model_pin,
                    result={"process_id": pid, "process_name": label, "model_basis": process.get("basis"),
                            "subsystem_role": attrs.get("subsystem_role"), "declared_module_count": len({*modules, *files})})
        if not node:
            continue
        for path in files:
            if path not in modules:
                listed[path].append((pid, node.identity.value))
        for path in modules:
            member = emit("modeled_module", {"process": pid, "module": path}, name=f"module {path}",
                          text=f"modeled module {path} {pid}", subject=node.identity.value,
                          path=path, upstream=model_pin,
                          basis="explicit DFD process.attributes.source_modules membership; no behavior asserted",
                          result={"process_id": pid, "subsystem_identity": node.identity.value})
            if member:
                members[path].append((pid, node.identity.value, member.identity.value))

    flows = _flow_citations(dfd, selected) if tag_shards else {}
    terms: dict[str, _Term] = {}
    summary_rows = {}
    remaining = context.max_facts
    for shard in tag_shards:
        tag_pin, = ShardSet.identities((shard,))
        for row in context.shards.behavior_assignments(shard, remaining + 1):
            if not remaining:
                derived.gap("truncated: behavior assignment input bound reached; term counts are lower bounds")
                break
            remaining -= 1
            record = row["payload"]
            evidence = record.get("evidence") or ()
            if (record.get("schema") != "appsec-review/tag-assignment/1"
                    or record.get("basis") not in {"invoked", "declared"}
                    or not evidence or not isinstance(evidence[0].get("behavior"), Mapping)):
                continue
            primary = evidence[0]
            annotation = primary["behavior"]
            if not isinstance(annotation.get("operation"), str) or not annotation["operation"]:
                continue
            subject = record["subject"]
            site = _location(primary, context.snapshot)
            cite = _citation(primary)
            if not site or not cite or site.path != subject.get("path"):
                derived.count("unresolved_behavior_observations")
                continue
            assignment = row["identity"]
            tag = record["tag"]
            path_id = (subject["logical_id"] if subject["kind"] == "dataflow_path" and cite["index"] == "graph"
                       and subject["logical_id"] == cite["ref"] and cite["ref"].startswith("asr:dataflow_path:")
                       else None)
            flow_label = tag == "data:pii-flow" or tag.startswith(FLOW_PREFIXES)
            if flow_label and not path_id:
                derived.count("unresolved_behavior_observations")
                continue
            origins = {k: annotation[k] if annotation.get(k) in _ORIGINS else "unknown"
                       for k in ("evidence_origin", "selection_origin")}
            if tag not in terms:
                terms[tag] = _Term()
                summary_rows[tag] = emit(
                    "behavior_term", {"tag": tag}, name=f"behavior {tag}", text=f"behavior summary {tag}",
                    upstream=ShardSet.identities(tag_shards), result={"tag": tag},
                    basis="distinct primary sites (snapshot, path, digest, byte range) and linked identities; "
                          "not scanner hit counts, coverage or semantic proof")
            term = terms[tag]
            site_key = _site_key(site)
            (term.invoked_sites if record["basis"] == "invoked" else term.declared_sites).add(site_key)
            function_id = annotation.get("function_id")
            component_id = subject.get("component_id")
            if isinstance(function_id, str) and function_id not in {"", "<redacted>", "<truncated>"}:
                term.functions.add(function_id)
            if path_id:
                term.paths.add(path_id)
            term.components.update(item for item in subject_components(subject)
                                   if item not in {"", "<redacted>", "<truncated>"})
            term.origins[origins["evidence_origin"], origins["selection_origin"]].add(site_key)
            source_id = source_files.get((site.path, site.file_sha256))
            state = category_state(tag, record["basis"])
            privacy = {}
            if state:
                term.privacy_states[state].add(subject["logical_id"])
                privacy = {"privacy_state": state, "category": tag.rsplit(":", 1)[1]}
                pin = record.get("producer", {}).get("version")
                if isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{64}", pin):
                    term.catalog_pins.add(pin)
                    privacy.update(catalog_schema=PRIVACY_SCHEMA, capability_rules_sha256=pin)
            if flow_label and primary.get("value_binding") in {
                    "same-expression", "immediate-local-copy", "modeled-dependence", "servlet-part-bytes"}:
                privacy["value_binding"] = primary["value_binding"]
            observation = {"tag": tag, "basis": record["basis"], "operation": annotation["operation"],
                           **privacy,
                           "origin_scope": "behavior_assignment",
                           **origins, "function_id": function_id, "component_id": component_id,
                           "graph_path_identity": path_id, "source_snapshot": site.target_snapshot,
                           "source_file_identity": source_id,
                           "assignment_identity": assignment, "behavior_subject": subject["logical_id"],
                           "subject_kind": subject["kind"]}
            observation_row = emit("behavior_observation", {"assignment": assignment}, name=tag,
                                   text=f"{tag} {annotation['operation']} {site.path}",
                                   basis="primary behavior citation",
                                   subject=subject["logical_id"], path=site.path, location=site,
                                   upstream=[tag_pin, *catalog_pins] if source_id else [tag_pin],
                                   result={**observation, "citation": cite, "citation_count": len(evidence),
                                           "producer": {k: record["producer"][k] for k in ("name", "rule_id", "version")
                                                        if k in record.get("producer", {})},
                                           "vocabulary_sha256": record["vocabulary_sha256"]})
            if not observation_row:
                continue
            direct = observation_row.identity.value
            if source_id:
                derived.relate(RelationKind.OBSERVED_AT, direct, source_id, exact=True, confidence=1.0,
                               method="behavior-site-catalog-path-and-digest")
            derived.relate(RelationKind.DERIVED_FROM, direct, assignment, exact=True, confidence=1.0,
                           method="accepted-behavior-assignment")
            if summary := summary_rows[tag]:
                derived.relate(RelationKind.DERIVED_FROM, summary.identity.value, direct,
                               exact=True, confidence=1.0, method="behavior-term-member")
            output_sink = None
            for i, support in enumerate(evidence[1:], 1):
                secondary = _citation(support)
                if not secondary:
                    derived.count("unresolved_behavior_citations")
                    continue
                loc = _location(support, context.snapshot)
                role = "supporting_evidence"
                if flow_label:
                    if i == 1:
                        role = "classified_source"
                    elif (i == 2 and loc and _site_key(loc) == site_key and secondary["index"] == "graph" and
                          secondary["ref"].startswith("asr:sink_site:")):
                        role = "output_sink"
                        output_sink = secondary
                emit("behavior_support", {"assignment": assignment, "ordinal": i}, name=f"support {tag}",
                     text=f"supporting citation {tag}", subject=direct, path=loc.path if loc else None,
                     location=loc, upstream=[tag_pin], basis="supporting citation, not another behavior site",
                     result={**observation, "citation": secondary, "citation_role": role, "ordinal": i})
            for pid, node, member in members.get(site.path, ()):
                rollup = emit("inherited_behavior", {"module": member, "assignment": assignment},
                              name=f"inherited {tag}", text=f"inherited {pid} {tag} {site.path}", subject=node,
                              path=site.path, upstream=[tag_pin, *model_pin],
                              basis="inherited from a member module; not direct evidence about the subsystem",
                              result={**observation, "process_id": pid, "module_identity": member,
                                      "observation_identity": direct})
                if rollup:
                    derived.relate(RelationKind.DERIVED_FROM, rollup.identity.value, direct,
                                   exact=True, confidence=1.0, method="modeled-module-behavior-rollup")
            if site.path in listed:
                waiting.append((tag_pin, tag, assignment, direct, site.path, observation))
            elif site.path not in members and derived.counts.get("modeled_subsystem"):
                derived.count("unmapped_behavior_observations")
            # A file, enclosing function, or supporting PII classification is not a DFD flow use.
            if state and not flow_label:
                continue
            addresses = []
            if LogicalIdentity.parse(cite["ref"]).kind.value in {
                    "dataflow_path", "source_span", "ast_node", "call_site", "sink_site", "entry_point", "tool_observation"}:
                addresses.append(((cite["index"], cite["shard_id"], cite["index_sha256"], cite["ref"]),
                                  "graph_path" if path_id else "primary_site"))
            if output_sink:
                addresses.append(((output_sink["index"], output_sink["shard_id"], output_sink["index_sha256"],
                                   output_sink["ref"]), "output_sink"))
            if not flow_label:
                addresses.append(((tag_pin["name"], tag_pin["shard_id"], tag_pin["sha256"], assignment), "assignment"))
            matches = {}
            for address, role in addresses:
                for fid, (flow, ev) in flows.get(address, {}).items():
                    matches.setdefault(fid, (flow, ev, role))
            for fid, (flow, ev, role) in sorted(matches.items()):
                emit("modeled_flow_reference", {"flow": fid, "assignment": assignment}, name=fid,
                     text=f"modeled flow {fid} {tag}", subject=direct, path=site.path, upstream=[tag_pin, *model_pin],
                     basis="shared pinned citation; not proof of data on the modeled flow",
                     result={**observation, "flow_id": fid, "flow_source": flow.get("source"),
                             "flow_target": flow.get("target"), "matching_citation_role": role,
                             "flow_evidence_ref": ev["ref"], "flow_evidence_entity": ev["entity_id"],
                             "flow_evidence_publication": ev["publication"], "model_basis": flow.get("basis")})
    # Last, so that a file in many processes never takes the place of an observation.
    modules_of: dict[tuple[str, str], str | None] = {}
    for tag_pin, tag, assignment, direct, path, observation in waiting:
        holders = listed[path]
        shared = {"shared_with_processes": [pid for pid, _ in holders]} if len(holders) > 1 else {}
        for pid, node in holders:
            if (pid, path) not in modules_of:
                member = emit("modeled_module", {"process": pid, "module": path}, name=f"module {path}",
                              text=f"modeled module {path} {pid}", subject=node, path=path, upstream=model_pin,
                              basis="explicit DFD process.attributes.source_files membership; no behavior asserted",
                              result={"process_id": pid, "subsystem_identity": node, **shared})
                modules_of[pid, path] = member.identity.value if member else None
            if (module := modules_of[pid, path]) is None:
                continue
            rollup = emit("inherited_behavior", {"module": module, "assignment": assignment},
                          name=f"inherited {tag}", text=f"inherited {pid} {tag} {path}", subject=node, path=path,
                          upstream=[tag_pin, *model_pin],
                          basis="inherited from a member module; not direct evidence about the subsystem",
                          result={**observation, "process_id": pid, "module_identity": module,
                                  "observation_identity": direct, **shared})
            if rollup:
                derived.relate(RelationKind.DERIVED_FROM, rollup.identity.value, direct,
                               exact=True, confidence=1.0, method="modeled-module-behavior-rollup")
    for tag, summary in summary_rows.items():
        if summary:
            summary.payload["result"].update(terms[tag].summary())
    for counter, reason in (
        ("omitted_behavior_facts", "truncated: behavior or membership facts exceeded the product bound; "
                                   "dependent details may also be omitted; omitted at least"),
        ("unresolved_behavior_observations", "behavior observations lacked a resolving primary subject location"),
        ("unresolved_behavior_citations", "behavior supporting citations lacked a pinned entity address"),
        ("unmapped_behavior_observations", "behavior observations without an indexed DFD module membership"),
    ):
        if count := derived.counts.get(counter):
            derived.gap(f"{reason}: {count}")
    observed = derived.counts.get("behavior_observation", 0)
    if observed and derived.counts.get("unmapped_behavior_observations") == observed:
        derived.gap(f"nothing mapped: 0 of {observed} behavior observations are in a file that a process lists")
    if derived.counts.get("modeled_subsystem") and not tag_shards:
        derived.gap("behavior assignments unavailable: no admitted security tagging shard")
