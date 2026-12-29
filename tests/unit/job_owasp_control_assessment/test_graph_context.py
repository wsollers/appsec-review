"""The graph context of a component is shared between builds and kinds, and its most useful rows come first."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace

from appsec_review.inference.wire_codec import WireCodec, _encode_owasp_prompt
from appsec_review.jobs.job_owasp_control_assessment.job import scope_package_context
from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.build_files import BuildFiles

SOURCE = "int value;\n" * 800


def rows(scope, kind, count, *, path="app.c"):
    return [{"identity": f"asr:{kind}:{scope}-{number:04d}", "kind": kind, "index": "graph",
             "shard_id": f"graph-{scope}-{kind}", "name": f"{scope} {kind} {number}",
             "payload": {"component_id": "api", "scope": {"scope_id": scope, "language": "cpp"}, "result": {}},
             "location": {"path": path, "file_sha256": sha256(SOURCE.encode()).hexdigest(), "start_line": number + 1, "end_line": number + 1}}
            for number in range(count)]


def collect(accepted, settings, monkeypatch, graph, *, cap, builds=None):
    shards = tuple({"name": "graph", "shard_id": shard_id, "sha256": "4" * 64,
                    "producer": {"job": "job_code_graph_index"}}
                   for shard_id in sorted({row["shard_id"] for row in graph}))
    boundary = accepted({"app.c": SOURCE}, languages={"app.c": "C/C++"}, extra_rows=graph,
                        extra_shards=shards)
    monkeypatch.setattr(evidence, "accept_manifest", lambda *args, **kwargs: boundary.scope)
    monkeypatch.setattr(evidence, "EvidenceResolver", lambda *args, **kwargs: boundary.resolver)
    # Only the reads of the context facts are counted.
    boundary.resolver.subject_index = lambda bound: evidence._SubjectIndex()
    reads = Counter()
    entities = boundary.scope.store.entities

    def counted(selected, *, kinds=(), limit):
        for row in entities(selected, kinds=kinds, limit=limit):
            if row["index"] == "graph" and kinds:
                reads[row["shard_id"]] += 1
            yield row

    boundary.scope.store = SimpleNamespace(entities=counted)
    result = evidence.accepted_inputs(boundary.resolver.core, replace(settings, max_evidence_per_component=cap),
                                      manifest_path=boundary.scope.manifest_path, builds=builds)
    [component] = result["components"]
    return component["graph_context"], result["limitations"], reads


def mix(context):
    return Counter((record["context"]["scope"]["scope_id"], record["kind"]) for record in context)


def test_two_builds_share_the_context_and_calls_do_not_crowd_out_entry_points_and_sinks(
        accepted, settings, monkeypatch):
    graph = [row for scope in ("a-server", "b-client")
             for row in (*rows(scope, "call_site", 700), *rows(scope, "symbol", 300), *rows(scope, "entry_point", 5),
                         *rows(scope, "sink_site", 40))]
    context, limitations, reads = collect(accepted, settings, monkeypatch, graph, cap=40)
    chosen = mix(context)
    assert len(context) == 40
    for scope in ("a-server", "b-client"):
        assert chosen[scope, "entry_point"] == 5
        assert chosen[scope, "sink_site"] > chosen[scope, "call_site"] > 0
    assert Counter(scope for scope, _ in chosen.elements()) == {"a-server": 20, "b-client": 20}
    # Any prefix keeps the mix, so a later cut does not undo it.
    assert {(scope, kind) for scope, kind in mix(context[:16])} == {
        (scope, kind) for scope in ("a-server", "b-client") for kind in ("entry_point", "sink_site")}
    assert context[0]["label"] == "a-server entry_point 0" and context[0]["location"] == {"path": "app.c", "lines": [1, 1]}
    [line] = [item for item in limitations if item.startswith("api: routing cap reached")]
    assert "at least 1265 priority/graph context records omitted" in line
    assert any("routing index scan cap reached" in item and "call_site in 2 index parts" in item for item in limitations)
    again = collect(accepted, settings, monkeypatch, list(reversed(graph)), cap=40)
    assert again[:2] == (context, limitations)


def test_the_builds_that_read_the_files_of_a_component_come_first(accepted, settings, monkeypatch):
    graph = [row for scope in ("a-server", "b-client", "c-scripts") for row in rows(scope, "sink_site", 30)]
    builds = BuildFiles({"a-server": frozenset({"other.c"}), "b-client": frozenset({"app.c"})})
    context, limitations, _ = collect(accepted, settings, monkeypatch, graph, cap=60, builds=builds)
    # A scope without a list of its own is not taken for another build.
    assert mix(context) == {("b-client", "sink_site"): 30, ("c-scripts", "sink_site"): 30}
    assert "api: routing cap reached; 30 priority/graph context records omitted" in limitations
    context, _, _ = collect(accepted, settings, monkeypatch, graph, cap=80, builds=builds)
    assert mix(context)["a-server", "sink_site"] == 20


def test_one_large_index_part_does_not_use_the_whole_scan(accepted, settings, monkeypatch):
    graph = [*rows("a-server", "sink_site", 390), *rows("b-client", "sink_site", 20)]
    context, limitations, reads = collect(accepted, settings, monkeypatch, graph, cap=10)
    assert mix(context) == {("a-server", "sink_site"): 5, ("b-client", "sink_site"): 5}
    assert reads["graph-b-client-sink_site"] == 20 <= reads["graph-a-server-sink_site"] < 40
    assert any("sink_site in 1 index part" in item for item in limitations)


def test_an_unmatched_package_keeps_the_mix_of_kinds_and_the_model_sees_the_facts():
    def record(kind, number, **context):
        return {"identity": f"asr:{kind}:{number}", "kind": kind, "index": "graph", "usage": "routing_only",
                "label": f"{kind} {number}", "location": {"path": f"far{number}.c", "lines": [number + 1, number + 1]},
                "context": context}

    graph = [item for number in range(40) for item in (record("entry_point", number),
                                                       record("priority_item", number, rank=100 - number))]
    package = {"proof_obligations": [{"supported": True, "subject": {"locator": {"path": "near.c", "lines": [1, 2]}}}],
               "routing_context": [], "graph_context": graph}
    kept = scope_package_context(package)["graph_context"]
    assert Counter(item["kind"] for item in kept) == {"entry_point": 16, "priority_item": 16}
    assert [item["context"]["rank"] for item in kept if item["kind"] == "priority_item"][:2] == [61, 62]

    sent = _encode_owasp_prompt({"task_input": {"components": {"api": {"roles": [], "graph_context": kept}}}},
                                WireCodec("appsec-review/owasp-assessment-turn/1", "control_assessor"))["task_input"]
    facts = sent["components"]["api"]["code_facts"]
    assert len(facts) == 24 and facts[:2] == ["entry_point | far0.c:1 | entry_point 0",
                                              "priority_item | far39.c:40 | priority_item 39"]
    assert "not evidence" in sent["code_facts_note"]
