from copy import deepcopy
from dataclasses import replace
import hashlib
import json

import pytest

from appsec_review.graph.contract import fact_identity
from appsec_review.jobs.job_security_tagging.pii import collect_pii_flows
from appsec_review.jobs.job_security_tagging.producers import collect_graph_facts
from appsec_review.storage import canonical_json

from .helpers import CannedIndexes, SNAPSHOT, fact, payload_change, scope, shard, taxonomy


def graph(read=b'getenv("GIT_AUTHOR_EMAIL")'):
    src, dst = "a.c", "b.c"
    sink_code = b"fwrite(value, 1, n, out)"
    entry = fact("environment", family="entry_point", language="cpp", path=src, data=read)
    entry = payload_change(entry, result={
        **entry.payload["result"], "catalog_rule": "cpp.source.api.getenv",
        "api_or_parameter": {"api": "getenv", "node_kind": "return_value", "index": -1},
    })
    sink = fact("file_write", language="cpp", path=dst, data=sink_code)
    operand = {**sink.location, "start_byte": 7, "end_byte": 12, "start_column": 8, "end_column": 13}
    sink = payload_change(sink, result={**sink.payload["result"], "operand": {"exact": True, "location": operand}})
    steps = [{"n": 0, "role": "source", "location": entry.location, "display": "must-not-be-indexed"},
             {"n": 1, "role": "sink", "location": operand, "display": "must-not-be-indexed"}]
    identity = fact_identity("dataflow_path", SNAPSHOT, {
        "scope_id": "scope", "source_identity": entry.identity, "sink_identity": sink.identity,
        "step_locations_sha256": hashlib.sha256(canonical_json(
            [[src, 1, 1, 1, len(read)], [dst, 1, 8, 1, 12]])).hexdigest(),
    }).value
    flow = replace(sink, kind="dataflow_path", identity=identity, native_id=identity)
    flow = payload_change(flow, family=flow.kind, result={
        "source": {"entry_point": entry.identity, "source_class": "environment"},
        "sink": {"sink_site": sink.identity, "sink_class": "file_write"}, "hop_count": 1, "steps": steps,
        "sanitizers": [], "truncated_steps": False,
    }, upstream=[{"shard_id": "scope:path_sanitizers", "index": "codeql-graph-export", "sha256": "f" * 64}])
    return entry, sink, flow, {src: read, dst: sink_code}


def collect(entry, sink, flow, files):
    family = shard(shard_id="graph-scope-dataflow_path", digest="b")
    family["producer"]["family"] = "dataflow_path"
    indexes = CannedIndexes(groups=[(shard(), [entry, sink]), (family, [flow] if flow else [])], data=files)
    vocab, rules, _ = taxonomy()
    sites, _ = collect_graph_facts(indexes, scope(), vocab, rules, 20)
    paths, gaps = collect_pii_flows(indexes, scope(), vocab, rules, sites, 20)
    return [s for s in sites if s["tag"] == "data:pii"], paths, gaps


def test_pii_flow_is_bound_to_a_classified_value_and_an_exact_output_operand():
    entry, sink, flow, files = graph()
    pii, paths, gaps = collect(entry, sink, flow, files)
    assert len(pii) == 1 and pii[0]["subject"]["kind"] == "source_span"
    # The legacy broad model connected the two files; taint reachability does not prove
    # the email itself (rather than a transformed derivative) was written.
    assert any("value_binding_unavailable" in gap for gap in gaps) and len(paths) == 1
    tag = paths[0]
    assert (tag["tag"], tag["subject"]["logical_id"]) == ("data:pii-flow", flow.identity)
    assert [ev["ref"] for ev in tag["evidence"]] == [flow.identity, entry.identity, sink.identity]
    assert [ev["path"] for ev in tag["evidence"]] == ["b.c", "a.c", "b.c"]
    assert "must-not-be-indexed" not in json.dumps(tag)


def local_copy(middle=b"; ", declaration=b"const char *"):
    entry, sink, flow, _ = graph()
    read = b'getenv("GIT_AUTHOR_EMAIL")'
    prefix = b"{ " + declaration + b"value = "
    output = b"fwrite(value, 1, n, out)"
    data = prefix + read + middle + output
    path = "src/local.c"
    source = fact("environment", family="entry_point", language="cpp", path=path, data=data,
                  start=len(prefix), end=len(prefix) + len(read))
    source = payload_change(source, result=entry.payload["result"])
    offset = data.index(output)
    site = fact("file_write", language="cpp", path=path, data=data, start=offset, end=len(data))
    operand = {**site.location, "start_byte": offset + 7, "end_byte": offset + 12,
               "start_column": offset + 8, "end_column": offset + 13}
    site = payload_change(site, result={**sink.payload["result"], "operand": {"exact": True, "location": operand}})
    result = deepcopy(flow.payload["result"])
    result["source"]["entry_point"], result["sink"]["sink_site"] = source.identity, site.identity
    result["steps"][0]["location"], result["steps"][1]["location"] = source.location, operand
    path_id = fact_identity("dataflow_path", SNAPSHOT, {
        "scope_id": "scope", "source_identity": source.identity, "sink_identity": site.identity,
        "step_locations_sha256": hashlib.sha256(canonical_json([
            [path, 1, len(prefix) + 1, 1, len(prefix) + len(read)], [path, 1, offset + 8, 1, offset + 12]
        ])).hexdigest()}).value
    flow = payload_change(replace(flow, location=site.location, identity=path_id, native_id=path_id), result=result)
    return source, site, flow, {path: data}


@pytest.mark.parametrize(("middle", "specific"), [(b"; ", True), (b"; value = mask(value); ", False),
                                                  (b" + offset; ", False)])
def test_category_transit_needs_value_preservation_not_just_taint(middle, specific):
    source, sink, flow, files = local_copy(middle)
    _, paths, _ = collect(source, sink, flow, files)
    assert "data:pii-flow" in {r["tag"] for r in paths}
    category = [r for r in paths if r["tag"] == "data:personal-flow:email"]
    assert bool(category) is specific
    if category:
        assert category[0]["evidence"][0]["value_binding"] == "immediate-local-copy"
        assert category[0]["subject"]["logical_id"] == flow.identity
    assert "must-not-be-indexed" not in json.dumps(paths) and "GIT_AUTHOR_EMAIL" not in json.dumps(paths)


def test_category_cloud_keeps_broad_and_specific_counts_separate():
    from appsec_review.jobs.job_security_tagging.cloud import build_cloud

    _, paths, _ = collect(*local_copy())
    nodes = {node["node"]: node for node in build_cloud(taxonomy()[0], paths)["nodes"]}
    assert nodes["data:personal-flow:email"]["privacy_state_counts"] == {"category_transit": 1}
    assert nodes["data:pii-flow"]["flow_count"] == nodes["data:personal-flow:email"]["flow_count"] == 1


@pytest.mark.parametrize("reason", ["no-path", "wrong-source", "other-operand", "incomplete", "sanitizer",
                                    "missing-sanitizer-coverage", "foreign-scope"])
def test_classification_survives_without_supported_movement(reason):
    entry, sink, flow, files = graph()
    result = deepcopy(flow.payload["result"])
    if reason == "wrong-source":
        result["source"]["entry_point"] = sink.identity
    elif reason == "other-operand":
        result["steps"][-1]["location"]["start_byte"] += 1
    elif reason == "incomplete":
        result["truncated_steps"] = True
    elif reason == "sanitizer":
        result["sanitizers"] = [{"api": "redact"}]
    elif reason == "missing-sanitizer-coverage":
        flow = payload_change(flow, upstream=[])
    elif reason == "foreign-scope":
        flow = payload_change(flow, scope={**flow.payload["scope"], "scope_id": "other"})
    pii, paths, gaps = collect(entry, sink, None if reason == "no-path" else payload_change(flow, result=result), files)
    assert pii and not paths and any("unlinked_sources" in gap for gap in gaps)


@pytest.mark.parametrize("read", [b'getenv("LOG_LEVEL")', b"getenv(email_field)", b'other("GIT_AUTHOR_EMAIL")'])
def test_unclassified_or_name_only_read_is_not_pii(read):
    pii, paths, _ = collect(*graph(read))
    assert not pii and not paths
