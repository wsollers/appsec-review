from dataclasses import replace
import json

import pytest

from appsec_review.graph.contract import fact_identity
from appsec_review.jobs.job_security_tagging.producers import collect_graph_facts
from appsec_review.retrieval import EntityKind, LogicalIdentity

from .helpers import CannedIndexes, SNAPSHOT, fact, payload_change, scope, shard, taxonomy


FUNCTION = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fixture": "handler"}).value
MARKER = "synthetic-content-not-for-publication"


def servlet(data, api, owner, *, start=0, end=None, scope_id="scope"):
    entry = fact("remote", family="entry_point", language="java", path="Example.java",
                 data=data, start=start, end=end, scope_id=scope_id)
    entry = replace(entry, location={**entry.location, "producer_location": {"display": MARKER}})
    function = {"symbol": FUNCTION, "display": MARKER}
    entry = payload_change(entry, result={
        "source_class": "remote", "catalog_rule": "java.source.model.remote", "model": "RemoteFlowSource",
        "enclosing_function": function, "source_type": MARKER,
        "api_or_parameter": {"api": api, "index": -1, "node_kind": "return_value", "display": MARKER},
    })
    identity = fact_identity("call_site", SNAPSHOT, {
        "scope_id": scope_id, "caller_symbol": FUNCTION, "callee_name": api, "path": entry.location["path"],
        "start_byte": entry.location["start_byte"], "end_byte": entry.location["end_byte"],
    }).value
    call = replace(entry, identity=identity, native_id=identity, kind="call_site", name=MARKER)
    call = payload_change(call, family="call_site", result={
        "callee": {"symbol": None, "display": api, "declared_in": owner, "dispatch": "external_undefined",
                   "candidate_count": 1},
        "caller": function, "argument_count": 1, "in_loop": False,
    })
    return call, entry


def collect(data, *rows, gaps=(), selection=None):
    groups = []
    for row in rows:
        scope_id = row.payload["scope"]["scope_id"]
        source = shard(shard_id=f"graph-{scope_id}-{row.kind}")
        source.update(gaps=gaps, producer={**source["producer"], "scope_id": scope_id, "family": row.kind,
                                           "language": row.payload["scope"]["language"], "notes": MARKER})
        groups.append((source, [row]))
    vocabulary, rules, _ = taxonomy()
    records, gaps = collect_graph_facts(CannedIndexes(groups=groups, data=data), scope(), vocabulary, rules,
                                        20, selection_cards=selection)
    assert MARKER not in json.dumps([records, gaps])
    reads = [r for r in records if r["tag"].startswith("data:")]
    tags = {r["tag"]: r for r in reads}
    assert len(tags) == len(reads)
    return tags, gaps


@pytest.mark.parametrize("api,owner,key,tag,operation,personal", [
    ("getParameter", "javax.servlet.ServletRequest", "phoneNumber", "data:personal-field:phone", "field-read", True),
    ("getPart", "jakarta.servlet.http.HttpServletRequest", "profilePhoto", "data:potential-upload:photo",
     "upload-read", False),
])
def test_bound_literal_read_keeps_the_entry_result_and_single_resolved_accessor(api, owner, key, tag, operation,
                                                                               personal):
    data = f'request.{api}("{key}")'.encode()
    call, entry = servlet(data, api, owner)
    card = {"ref": "card", "index": "graph", "shard_id": "card", "index_sha256": "d" * 64, "mode": "seeded"}
    tags, gaps = collect(data, entry, call, selection={"scope": ("scanner_derived", {**card, "notes": MARKER})})
    assert not gaps and set(tags) == ({tag, "data:pii"} if personal else {tag})
    assert tags[tag]["basis"] == "invoked" and tags[tag]["subject"]["kind"] == "source_span"
    primary, accessor = tags[tag]["evidence"]
    assert primary["ref"] == entry.identity and primary["graph_family"] == "entry_point"
    assert primary["source_class"] == "remote" and primary["selection_card"] == card
    assert primary["behavior"] == {"operation": operation, "evidence_origin": "scanner_independent",
                                   "selection_origin": "scanner_derived", "function_id": FUNCTION}
    assert accessor["ref"] == call.identity and accessor["graph_family"] == "call_site"
    assert key not in json.dumps(tags)


@pytest.mark.parametrize("case", ["other-span", "other-scope", "other-release", "other-snapshot", "other-function",
                                  "parameter", "wrong-api", "call-only"])
def test_resolved_call_without_its_own_modeled_return_classifies_only_the_call(case):
    expr = b'req.getParameter("customerId")'
    data = expr + b"; " + expr
    call, entry = servlet(data, "getParameter", "jakarta.servlet.ServletRequest", end=len(expr))
    if case == "other-span":
        _, entry = servlet(data, "getParameter", "jakarta.servlet.ServletRequest", start=len(expr) + 2)
    elif case == "other-scope":
        _, entry = servlet(data, "getParameter", "jakarta.servlet.ServletRequest", end=len(expr), scope_id="other")
    elif case == "other-release":
        entry = payload_change(entry, producer={**entry.payload["producer"], "export_pack_sha256": "e" * 64})
    elif case == "other-snapshot":
        entry = replace(entry, location={**entry.location, "target_snapshot": "target-sha256:" + "f" * 64})
    elif case == "other-function":
        entry = payload_change(entry, result={**entry.payload["result"], "enclosing_function": {
            "symbol": LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fixture": "other"}).value}})
    elif case in ("parameter", "wrong-api"):
        result = entry.payload["result"]
        entry = payload_change(entry, result={**result, "api_or_parameter": {
            **result["api_or_parameter"], **({"node_kind": "parameter", "index": 0}
                                              if case == "parameter" else {"api": "getPart"})}})
    tags, _ = collect(data, call, *([] if case == "call-only" else [entry]))
    primary, = tags["data:personal-field:account-id"]["evidence"]
    assert primary["ref"] == call.identity and primary["graph_family"] == "call_site"
    assert "source_class" not in primary


@pytest.mark.parametrize("change", [
    {"declared_in": None}, {"declared_in": "example.Replacement"},
    {"declared_in": "example.Replacement,javax.servlet.ServletRequest"},
    {"dispatch": "unresolved_indirect"}, {"dispatch": "virtual_resolved"},
    {"candidate_count": 2}, {"candidate_count": True}, {"symbol": FUNCTION},
])
def test_source_spelling_and_even_a_modeled_remote_entry_cannot_establish_a_servlet_target(change):
    data = b'req.getParameter("latitude")'
    call, entry = servlet(data, "getParameter", "javax.servlet.ServletRequest")
    result = call.payload["result"]
    call = payload_change(call, result={**result, "callee": {**result["callee"], **change}})
    assert not collect(data, call, entry)[0]


@pytest.mark.parametrize("data", [
    b'req.getParameter("profilePhoto")', b'req.getParameter(key)', b'req.getParameter("email" + suffix)',
    b'req.getParameter(other("email"))', b'other("latitude"); req.getParameter("ordinary")',
    b'req.getParameter("' + MARKER.encode() + b'")',
])
def test_selector_must_be_the_exact_pinned_literal_of_that_accessor(data):
    call, entry = servlet(data, "getParameter", "jakarta.servlet.ServletRequest")
    assert not collect(data, call, entry, gaps=[MARKER])[0]


def test_failed_source_resolution_and_producer_gaps_never_quote_target_values():
    call, entry = servlet(b'req.getPart("document")', "getPart", "javax.servlet.http.HttpServletRequest")
    call = payload_change(call, gaps=[MARKER])
    tags, gaps = collect(ValueError(MARKER), call, entry, gaps=[MARKER])
    assert not tags and any("source_unresolved" in gap for gap in gaps)


@pytest.mark.parametrize("api,language,prefix", [("getenv", "c", ""), ("secure_getenv", "c/c++", "::")])
def test_catalog_environment_return_preserves_broad_and_specific_tags(api, language, prefix):
    data = f'{prefix}{api}("GIT_COMMITTER_EMAIL")'.encode()
    entry = fact("environment", family="entry_point", language=language, path="env.c", data=data)
    entry = payload_change(entry, result={**entry.payload["result"], "catalog_rule": "cpp.source.api." + api,
                                         "api_or_parameter": {"api": api, "index": -1, "node_kind": "return_value"}})
    tags, gaps = collect(data, entry)
    assert not gaps and set(tags) == {"data:pii", "data:personal-field:email"}
    assert tags["data:pii"]["producer"]["rule_id"] == "pii-environment-read"
    primary, = tags["data:personal-field:email"]["evidence"]
    assert primary["ref"] == entry.identity and primary["source_class"] == "environment"
    assert primary["behavior"]["function_id"] is None and primary["behavior"]["operation"] == "field-read"
