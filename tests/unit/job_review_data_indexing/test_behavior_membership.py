"""Published behavior observations, model membership and the bounded operator routes between them."""

from dataclasses import asdict, replace
import hashlib
import json

import pytest

from appsec_review.indexing.derive import publish_derived
from appsec_review.indexing.products import ProductContext, product_rule
from appsec_review.indexing.store import ShardSet, as_identity
from appsec_review.mcp import RetrievalMcpAdapter
from appsec_review.retrieval import EntityKind, LogicalIdentity, RetrievalCore, SourceLocation, write_manifest
from appsec_review.storage import file_sha256
from tests.unit.job_review_data_indexing.test_audit_semantics import JOB_ID, SNAPSHOT, _entity, _shard


TAG_JOB = "job_security_tagging"
PRODUCT = "threat_boundaries"


def _loc(path):
    return SourceLocation(SNAPSHOT, path, "7" * 64, 10, 14, 2, 2, 1, 5, {}, "fixture-span", 1.0)


def _cite(entity, shard):
    return {"ref": entity.identity.value, "index": shard["name"], "shard_id": shard["shard_id"],
            "index_sha256": shard["sha256"], "location": asdict(entity.location)}


def _dfd_cite(entity, shard):
    return {"kind": "index_entity", "ref": "dfd-evidence-" + entity.native_id,
            "entity_id": entity.identity.value, "entity_kind": entity.identity.kind.value,
            "publication": {"job": shard["producer"]["job"], "index": shard["name"],
                            "shard_id": shard["shard_id"], "sha256": shard["sha256"]}}


def _assignment(tag, subject, *citations, operation, selection, function_id=None):
    annotation = {"operation": operation, "evidence_origin": "scanner_independent",
                  "selection_origin": selection, "function_id": function_id}
    return _entity(EntityKind.TAG_ASSIGNMENT, tag, {
        "schema": "appsec-review/tag-assignment/1", "tag": tag, "basis": "invoked",
        "vocabulary_sha256": "1" * 64, "producer": {"name": "same-for-both"},
        "subject": {"kind": subject.identity.kind.value, "logical_id": subject.identity.value,
                    "path": subject.location.path},
        "evidence": [{**citations[0], "behavior": annotation}, *citations[1:]]}, location=subject.location)


def _observations(run):
    native_path = _entity(EntityKind.DATAFLOW_PATH, "bounded-path", location=_loc("src/member.c"))
    classified = _entity(EntityKind.ENTRY_POINT, "classified", location=_loc("src/classified.c"))
    sink = _entity(EntityKind.SINK_SITE, "output", location=native_path.location)
    graph = _shard(run, "graph", "scope-a", "job_code_graph_index", [native_path, classified, sink])
    extra = _entity(EntityKind.SOURCE_FILE, "outside", location=_loc("src/outside.c"))
    member = _entity(EntityKind.SOURCE_FILE, "member-source", location=native_path.location)
    files = _shard(run, "source", "catalog", "job_target_catalog", [extra, member])
    func = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"symbol": "owner"}).value
    pii = _assignment("data:pii-flow", native_path, _cite(native_path, graph), _cite(classified, graph),
                      _cite(sink, graph), operation="pii-flow", selection="scanner_derived")
    op = _assignment("func:memory:allocate", _entity(EntityKind.SOURCE_SPAN, "site", location=extra.location),
                     _cite(extra, files), operation="allocate", selection="scanner_independent", function_id=func)
    tags = _shard(run, "tags", "facts", TAG_JOB, [pii, op])
    flow_refs = {"matching": _dfd_cite(native_path, graph), "output": _dfd_cite(sink, graph),
                 "same-file": _dfd_cite(extra, files), "ancillary": _dfd_cite(classified, graph),
                 "assignment-only": _dfd_cite(pii, tags),
                 "stale": _dfd_cite(native_path, {**graph, "sha256": "f" * 64})}
    return (files, graph, tags), flow_refs, pii, op


def _build(run, shards, state, *, maximum=80):
    store = ShardSet(run, shards)
    rule = product_rule(PRODUCT)
    ctx = ProductContext(run, SNAPSHOT, store, {}, {}, {}, maximum, rule.version, threat_model=state)
    return rule.build(ctx, rule.select(store))


def _operator(tmp_path, run, derived, shards):
    rule = product_rule(PRODUCT)
    publication = publish_derived(run, index="precomputed", shard_id=f"qs-{PRODUCT}", job_id=JOB_ID,
                                  unit_id=f"precompute.{PRODUCT}", rule=PRODUCT, rule_version=rule.version,
                                  snapshot=SNAPSHOT, inputs={"shards": ShardSet.identities(shards)},
                                  build=lambda: derived, producer={"query_set": PRODUCT})
    manifest = run / "data/indices/manifests/behavior.json"
    target = tmp_path / "target"
    target.mkdir()
    write_manifest(manifest, run_id=run.name, target_snapshot=SNAPSHOT, target_root=target,
                   indexes=[as_identity(s) for s in (*shards, publication["index_identity"])])
    core = RetrievalCore(tmp_path, run.name, manifest_path=manifest, manifest_sha256=file_sha256(manifest))
    return RetrievalMcpAdapter(core)


def test_published_two_way_navigation_preserves_sites_membership_and_flow_provenance(tmp_path):
    run = tmp_path / "2026-11-19-5174"
    shards, references, pii, op = _observations(run)
    processes = [{"id": pid, "kind": "process", "name": label, "attributes": {"source_modules": modules}}
                 for pid, label, modules in (("proc-one", "First", ["src/member.c"]),
                                            ("proc-two", "Second", ["src/classified.c"]))]
    dfd = {"elements": processes, "boundaries": [{"id": "boundary-one", "inside": ["proc-one"]}],
           "flows": [{"id": fid, "source": "proc-one", "target": "proc-two", "evidence": [ref]}
                     for fid, ref in references.items()]}
    state = {"status": "accepted", "handoff_sha256": "a" * 64, "dfd": dfd}
    mcp = _operator(tmp_path, run, _build(run, shards, state), shards)

    def named(name):
        return mcp.call("find", {"name": name, "indexes": ["precomputed"], "limit": 4})["results"]

    def query(**params):
        return mcp.call("query_precomputed", {"query_set": PRODUCT, **params})

    direct, = named("data:pii-flow")
    result = direct["payload"]["result"]
    assert direct["payload"]["fact_type"] == "behavior_observation"
    assert result["citation"]["ref"] == direct["payload"]["subject_identity"] == pii.payload["subject"]["logical_id"]
    assert result["graph_path_identity"] == result["citation"]["ref"]
    assert direct["location"]["path"] == "src/member.c"
    assert (result["evidence_origin"], result["selection_origin"]) == ("scanner_independent", "scanner_derived")
    assert result["assignment_identity"] == pii.identity.value
    assert direct["payload"]["upstream"] == [*ShardSet.identities(shards[-1:]), *ShardSet.identities(shards[:1])]
    unmodeled, = named("func:memory:allocate")
    assert unmodeled["location"]["path"] == "src/outside.c"
    assert unmodeled["payload"]["result"]["selection_origin"] == "scanner_independent"
    assert unmodeled["payload"]["result"]["function_id"] == op.payload["evidence"][0]["behavior"]["function_id"]
    assert [r["identity"] for r in query(path="src/outside.c")["results"]] == [unmodeled["identity"]]
    term, = named("behavior data:pii-flow")
    assert term["payload"]["result"]["graph_path_examples"] == [result["graph_path_identity"]]
    assert term["payload"]["result"]["site_count"] == 1

    first, = named("proc-one")
    page = query(subject=first["identity"], limit=1)
    follow = query(subject=first["identity"], limit=1, cursor=page["pagination"]["next_cursor"])
    assert follow["pagination"]["next_cursor"] is None
    members = {r["payload"]["fact_type"]: r for r in page["results"] + follow["results"]}
    assert set(members) == {"modeled_module", "inherited_behavior"}
    module_source = members["inherited_behavior"]["payload"]["result"]["source_file_identity"]
    assert mcp.call("find", {"identity": module_source, "limit": 1})["results"][0]["location"]["path"] == "src/member.c"
    inherited = members["inherited_behavior"]
    assert inherited["identity"] != direct["identity"] and "location" not in inherited
    assert inherited["payload"]["result"]["observation_identity"] == direct["identity"]
    assert inherited["payload"]["result"]["module_identity"] == members["modeled_module"]["identity"]
    assert inherited["payload"]["result"]["selection_origin"] == "scanner_derived"
    assert inherited["payload"]["upstream"][1]["sha256"] == state["handoff_sha256"]
    assert {r["payload"]["fact_type"] for r in query(subject=named("proc-two")[0]["identity"])["results"]} == {
        "modeled_module"}
    context = query(subject=direct["identity"])["results"]
    supports = {r["payload"]["result"]["citation_role"]: r for r in context
                if r["payload"]["fact_type"] == "behavior_support"}
    assert supports["classified_source"]["location"]["path"] == "src/classified.c"
    assert supports["classified_source"]["payload"]["result"]["citation"]["index_sha256"] == shards[1]["sha256"]
    assert supports["output_sink"]["location"] == direct["location"]
    assert {r["payload"]["result"]["flow_id"]: r["payload"]["result"]["matching_citation_role"]
            for r in context if r["payload"]["fact_type"] == "modeled_flow_reference"} == {
                "matching": "graph_path", "output": "output_sink"}
    assert not any(named(fid) for fid in ("stale", "same-file", "ancillary", "assignment-only"))
    assert [r["payload"]["fact_type"] for r in mcp.call("query_threat_boundaries", {})["results"]] == [
        "threat_boundary"]


def test_long_file_lists_roll_behaviors_up_and_name_shared_files(tmp_path):
    shards, _, _, _ = _observations(tmp_path)

    def build(*files):
        return _build(tmp_path, shards, {"status": "accepted", "handoff_sha256": "a" * 64, "dfd": {"elements": [
            {"id": f"proc-{number}", "kind": "process", "attributes": {"source_files": list(paths)}}
            for number, paths in enumerate(files)]}})

    result = build(("src/member.c", "src/quiet.c"), ("src/member.c",))
    facts = {kind: [r.payload["result"] for r in result.entities if r.payload["fact_type"] == kind]
             for kind in ("modeled_module", "inherited_behavior", "modeled_subsystem")}
    assert len(facts["modeled_module"]) == 2, "no fact for a listed file without a behavior"
    assert [r["process_id"] for r in facts["inherited_behavior"]] == ["proc-0", "proc-1"]
    assert all(r["shared_with_processes"] == ["proc-0", "proc-1"] for r in facts["inherited_behavior"])
    assert [r["declared_module_count"] for r in facts["modeled_subsystem"]] == [2, 1]
    assert "behavior observations without an indexed DFD module membership: 1" in result.gaps
    assert not any("nothing mapped" in gap for gap in result.gaps)
    assert any(gap.startswith("nothing mapped: 0 of 2 behavior") for gap in build(("src/quiet.c",)).gaps)


@pytest.mark.parametrize("model", [
    {"status": "unavailable"},
    {"status": "accepted", "handoff_sha256": "c" * 64, "dfd": {"elements": [], "flows": []}},
    {"status": "accepted", "handoff_sha256": "d" * 64, "dfd": {"boundaries": [{"id": "edge"}]},
     "gaps": ["model inputs incomplete"]},
], ids=["unavailable", "empty", "incomplete"])
def test_model_gaps_never_erase_direct_observations_or_create_membership(tmp_path, model):
    shards, _, _, _ = _observations(tmp_path)
    result = _build(tmp_path, shards, model)
    observations = [r for r in result.entities if r.payload["fact_type"] == "behavior_observation"]
    assert {r.location.path for r in observations} == {"src/member.c", "src/outside.c"}
    assert result.counts.get("inherited_behavior", 0) == 0
    assert result.coverage[0][1] == "partial" and any("membership unavailable" in gap for gap in result.gaps)


def test_model_only_subsystems_remain_addressable_and_the_total_fact_cap_is_honored(tmp_path):
    model = {"status": "accepted", "handoff_sha256": "a" * 64, "dfd": {
        "elements": [{"kind": "process", "id": "empty"},
                     {"kind": "process", "id": "member", "attributes": {"source_modules": ["first.c", "last.c"]}}]}}
    result = _build(tmp_path, (), model, maximum=3)
    assert [r.name for r in result.entities] == ["empty", "member", "module first.c"]
    assert result.counts["omitted_behavior_facts"] == 1
    assert any("no admitted security tagging shard" in gap for gap in result.gaps)
    assert not any(r.location for r in result.entities)


def test_behavior_term_counts_are_qualified_when_the_assignment_input_is_bounded(tmp_path):
    shards, _, _, _ = _observations(tmp_path)
    result = _build(tmp_path, shards, {"status": "unavailable"}, maximum=1)
    assert len(result.entities) == 1
    assert any("input bound reached; term counts are lower bounds" in gap for gap in result.gaps)


def test_category_queries_separate_declared_uploads_from_paths_and_withhold_excerpts(tmp_path):
    run = tmp_path / "2026-11-19-5174"
    shards, refs, pii, op = _observations(run)
    marker = "synthetic-fixture-never-index-this"
    marker_hash = hashlib.sha256(marker.encode()).hexdigest()
    category = "data:personal-flow:email"
    primary, *rest = pii.payload["evidence"]
    primary = {**primary, "value_binding": "same-expression", "sample": marker, "value_hash": marker_hash}
    path = replace(pii, payload={**pii.payload, "tag": category, "evidence": [primary, *rest]})
    decl = replace(op, payload={
        **op.payload, "tag": "data:potential-upload:photo", "basis": "declared",
        "evidence": [{**op.payload["evidence"][0], "behavior": {
            **op.payload["evidence"][0]["behavior"], "operation": "possible-upload"}}],
    })
    subject_only = _entity(EntityKind.SOURCE_SPAN, "privacy-site", {
        "privacy_metadata_only": True, "sample": marker, "value_hash": marker_hash,
        "subject": {"kind": "source_span", "logical_id": op.identity.value, "sample": marker},
    }, native=marker, location=op.location)
    tags = _shard(run, "tags", "categories", TAG_JOB, [path, decl, subject_only])
    state = {"status": "accepted", "handoff_sha256": "a" * 64, "dfd": {
        "flows": [{"id": name, "evidence": [ref]} for name, ref in refs.items()]}}
    input_shards = [*shards[:2], tags]
    mcp = _operator(tmp_path, run, _build(run, input_shards, state), input_shards)
    def named(name):
        return mcp.call("find", {"name": name, "indexes": ["precomputed"]})["results"]

    specific, = named(category)
    assert specific["payload"]["result"]["privacy_state"] == "category_transit"
    assert named("behavior " + category)[0]["payload"]["result"]["privacy_state_counts"] == {"category_transit": 1}
    assert named("behavior data:potential-upload:photo")[0]["payload"]["result"]["privacy_state_counts"] == {
        "potential_content": 1}
    projected = mcp.call("query_precomputed", {"query_set": PRODUCT, "subject": specific["identity"]})
    assert {row["payload"]["result"]["flow_id"] for row in projected["results"]
            if row["payload"]["fact_type"] == "modeled_flow_reference"} == {"output", "matching"}
    raw_assignment, = mcp.call("find", {"identity": path.identity.value, "indexes": ["tags"]})["results"]
    citation = raw_assignment["payload"]["evidence"][0]
    assert citation["ref"] == primary["ref"] and citation["value_binding"] == "same-expression"
    subject, = mcp.call("find", {"identity": subject_only.identity.value, "indexes": ["tags"]})["results"]
    assert subject["payload"] == {"privacy_metadata_only": True, "subject": {
        "kind": "source_span", "logical_id": op.identity.value}}
    assert mcp.call("read_excerpt", {"identity": subject_only.identity.value})["coverage_gaps"] == [
        "identifiable-data routing records expose metadata, not source text"]
    text = json.dumps([specific, projected, raw_assignment, subject])
    assert marker not in text and marker_hash not in text
    reply = mcp.call("read_excerpt", {"identity": specific["identity"]})
    assert not reply["results"] and any("metadata, not source text" in gap for gap in reply["coverage_gaps"])


def test_summary_counts_distinct_sites_functions_paths_and_owned_components_not_hits(tmp_path):
    shards, _, pii, _ = _observations(tmp_path)
    copies = []
    shared = {"component_id": None, "component_ownership": "shared", "component_candidates": ["comp-5", "comp-6"]}
    linked_function = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"symbol": "linked"}).value
    for i in range(6):
        payload = pii.payload.copy()
        primary = payload["evidence"][0].copy()
        # A second range on the same line is another site. Component ambiguity is not ownership.
        primary["location"] = {**primary["location"], "end_byte": 14 + i % 2}
        primary["behavior"] = {**primary["behavior"], "function_id": linked_function,
                               "evidence_origin": "scanner_derived" if i == 2 else "scanner_independent",
                               "selection_origin": "scanner_derived" if i else "scanner_independent"}
        payload["evidence"] = [primary, *payload["evidence"][1:]]
        payload["subject"] = {**payload["subject"], "component_id": f"comp-{i}" if i else None,
                              "component_candidates": ["candidate-only"], **(shared if i == 5 else {})}
        copies.append(_entity(EntityKind.TAG_ASSIGNMENT, f"assignment-{i}", payload,
                              location=replace(pii.location, end_byte=14 + i % 2)))
    tags = _shard(tmp_path, "tags", "duplicates", TAG_JOB, copies)
    result = _build(tmp_path, [*shards[:2], tags], {})
    summary, = [r.payload["result"] for r in result.entities if r.payload["fact_type"] == "behavior_term"]
    assert (summary["site_count"], summary["function_count"], summary["flow_count"],
            summary["owned_component_count"]) == (2, 1, 1, 6)
    assert summary["function_examples"] == [linked_function]
    assert summary["component_examples"] == ["comp-1", "comp-2", "comp-3"]
    assert {(s["evidence_origin"], s["selection_origin"]): s["site_count"] for s in summary["site_provenance"]} == {
        ("scanner_independent", "scanner_independent"): 1, ("scanner_independent", "scanner_derived"): 2,
        ("scanner_derived", "scanner_derived"): 1}


def _boundary_lookup(tmp_path):
    """Two programs with more source files than a boundary row lists, and one file built into both."""
    run = tmp_path / "2026-11-19-5174"
    shared = "src/shared/net.c"
    modules = {"proc-server": [*(f"src/server/{i:02}.c" for i in range(20)), shared],
               "proc-client": [*(f"src/client/{i:02}.c" for i in range(20)), shared]}
    dfd = {"elements": [{"id": pid, "kind": "process", "name": pid, "attributes": {"source_modules": files}}
                        for pid, files in modules.items()],
           "boundaries": [{"id": "server-file", "inside": ["proc-server"], "trust_level": "local"},
                          {"id": "server-network", "inside": ["proc-server"], "trust_level": "remote"},
                          {"id": "client-network", "inside": ["proc-client"], "trust_level": "remote"}]}
    shards, _, _, _ = _observations(run)
    mcp = _operator(tmp_path, run, _build(run, shards, {
        "status": "accepted", "handoff_sha256": "a" * 64, "dfd": dfd}, maximum=200), shards)

    def lookup(**params):
        return mcp.call("query_threat_boundaries", params)

    return lookup, shared


def _ids(response):
    return sorted(row["payload"]["result"]["boundary_id"] for row in response["results"])


def test_boundary_lookup_finds_every_source_file_of_a_process(tmp_path):
    lookup, shared = _boundary_lookup(tmp_path)
    listed = {path for row in lookup()["results"] for path in row["payload"]["result"]["source_paths"]}
    assert "src/server/00.c" in listed and not {"src/server/19.c", shared} & listed

    for path in ("src/server/00.c", "src/server/19.c"):
        assert _ids(lookup(path=path)) == ["server-file", "server-network"]
    assert _ids(lookup(path="src/client/19.c")) == ["client-network"]
    assert _ids(lookup(path=shared)) == ["client-network", "server-file", "server-network"]
    assert _ids(lookup(path="src/member.c")) == _ids(lookup(path="src/server/19.h")) == []


def test_boundary_lookup_through_a_process_keeps_filters_and_pages(tmp_path):
    lookup, shared = _boundary_lookup(tmp_path)
    assert _ids(lookup(path=shared, trust_level="remote")) == ["client-network", "server-network"]
    assert _ids(lookup(path="src/server/19.c", boundary_id="client-network")) == []

    pages, cursor = [], None
    while not pages or cursor:
        page = lookup(path=shared, limit=1, **({"cursor": cursor} if cursor else {}))
        pages.append(_ids(page))
        cursor = page["pagination"]["next_cursor"]
    assert sorted(pages) == [["client-network"], ["server-file"], ["server-network"]]
