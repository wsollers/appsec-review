"""The interaction lane (T-107): graph facts, call sites and signals become interaction facts."""
from __future__ import annotations

import json
import random
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.interchange import GAP_SCHEMA, GapCode
from appsec_review.threat_model.contract import (
    AuthProof, Basis, EvidenceRecord, FactKind, InputState, Interaction, LaneResult, Limits, canonical,
)
from appsec_review.threat_model.lanes.interactions import _callee_interaction, interactions
from appsec_review.threat_model.view import CallArgument
from tests.threat_model_support import FakeEvidenceView, record, span

GRAPH = ("job_code_graph_index", "code_graph_facts")
SYNTAX = ("job_tree_sitter_ast", "tree_sitter_ast")
SIGNALS = ("job_review_prioritization", "priority_items")
CLANGD = ("job_cpp_symbol_index", "clangd_symbols")
SVF = ("job_svf_alias_analysis", "svf_alias_sets")
BINARY = ("job_binary_evidence_indexing", "binary_functions")
DECLARED = ("job_code_graph_index", "alternate_cpg_index")
EXTRA_CPP = (CLANGD, SVF, BINARY, DECLARED)
UNIT = "facts.interactions"


class FakeRules:
    """A literal interaction catalog; nothing here names a target."""

    sources = {"remote": Interaction.NETWORK_LISTEN, "file": Interaction.FILE_READ, "argv": Interaction.ARGUMENT_READ}
    sinks = {"command_execution": Interaction.PROCESS_SPAWN, "sql_query": Interaction.DATASTORE_QUERY}
    signals = {("ingress", "route_handler"): Interaction.NETWORK_RECEIVE,
               ("privilege_shift", None): Interaction.PRIVILEGE_CHANGE,
               ("semantic_path", "dataflow"): Interaction.NETWORK_RECEIVE}
    callees = {"accept": Interaction.NETWORK_LISTEN, "connect": Interaction.NETWORK_CONNECT,
               "recv": Interaction.NETWORK_RECEIVE}

    def interaction_for_source_class(self, source_class: str) -> Interaction | None:
        return self.sources.get(source_class)

    def interaction_for_sink_class(self, sink_class: str) -> Interaction | None:
        return self.sinks.get(sink_class)

    def interaction_for_signal(self, category: str, surface: str | None) -> Interaction | None:
        return self.signals.get((category, surface), self.signals.get((category, None)))

    def callee_names(self) -> tuple[str, ...]:
        return tuple(sorted(self.callees))

    def interaction_for_callee(self, name: str) -> Interaction | None:
        return self.callees.get(name)

    def languages_for_callee(self, name: str) -> tuple[str, ...]:
        return ("c", "cpp")

    def proof_for_callee(self, name: str) -> AuthProof:
        return AuthProof.IDENTITY


def _scope(build_unit_id: str | None = "unit-server", component_id: str | None = "component-net") -> dict[str, Any]:
    return {"scope_id": "scope-1", "language": "cpp", "build_unit_id": build_unit_id, "component_id": component_id}


def entry_point(entity_id: str, source_class: str, path: str, line: int, *, function: str = "net::serve",
                api: str | None = "recv") -> EvidenceRecord:
    payload = {"family": "entry_point", "scope": _scope(), "exact": True,
               "producer": {"name": "codeql-export"}, "coverage_status": "complete",
               "cross_check": {"state": "not_covered"}, "admissibility": {"direct_eligible": True}, "result": {
        "source_class": source_class,
        "api_or_parameter": {"display": f"call to {api}", "node_kind": "call", "api": api, "index": 1},
        "enclosing_function": {"symbol": f"symbol:{function}", "display": function},
        "exposure": {"basis": "catalog", "contract_id": None}, "catalog_rule": "rule-1", "model": "remote",
        "source_type": None}}
    return record(*GRAPH, "entry_point", entity_id, payload, at=span(path, line))


def sink_site(entity_id: str, sink_class: str, path: str, line: int, *, function: str = "run_job",
              api: str = "system") -> EvidenceRecord:
    payload = {"family": "sink_site", "scope": _scope("unit-worker", None), "exact": True,
               "producer": {"name": "codeql-export"}, "coverage_status": "complete",
               "cross_check": {"state": "not_covered"}, "admissibility": {"direct_eligible": True}, "result": {
        "sink_class": sink_class, "cwe_family": "CWE-78", "api": {"display": api, "declared_in": "stdlib.h"},
        "argument_index": 0, "display": f"{api}(...)", "enclosing_function": {"symbol": None, "display": function},
        "dominating_sanitizer_count": 0, "catalog_rule": "rule-2", "model": "command", "models": ["command"]}}
    return record(*GRAPH, "sink_site", entity_id, payload, at=span(path, line))


def call_site(entity_id: str, written_name: str, path: str | None, line: int = 1, *,
              enclosing: str | None = "handle_client", build_unit_id: str | None = "unit-server") -> EvidenceRecord:
    payload = {"grammar_native_type": "call_expression", "language": "c", "syntax_only": True,
               "build_unit_id": build_unit_id, "scope_id": "scope-ts",
               "syntax": {"category": "call_expression", "written_name": written_name,
                          "enclosing_definition": f"ast_node:{enclosing}" if enclosing else None,
                          "syntactic_qualifiers": [enclosing] if enclosing else [],
                          "resolution": "unresolved", "syntax_only": True}}
    return record(*SYNTAX, "ast_node", entity_id, payload, at=span(path, line) if path else None)


def signal(entity_id: str, rule_id: str, category: str, surface: str | None, path: str, line: int, *,
           basis: str = "observed_syntax", function: str | None = "Api.handle") -> EvidenceRecord:
    payload = {"rule_id": rule_id, "producer": "tree-sitter", "basis": basis, "category": category, "path": path,
               "function_id": f"{path}#{function}@{line}:1" if function else None, "detail": {},
               "authority": "review lead; not a finding"}
    if surface is not None:
        payload["surface"] = surface
    return record(*SIGNALS, "review_signal", entity_id, payload, at=span(path, line))


def run(view: FakeEvidenceView, limits: Limits = Limits()) -> LaneResult:
    return interactions(view, FakeRules(), limits)


def codes(result: LaneResult) -> list[tuple[str, str | None]]:
    return [(gap["code"], gap["scope_id"]) for gap in result.gaps]


def test_graph_entry_point_yields_a_verified_semantic_fact_with_its_source_class() -> None:
    result = run(FakeEvidenceView().add(entry_point("entry:1", "remote", "src/net/server.cpp", 42)))
    (fact,) = result.facts
    assert (fact.kind, fact.basis) == (FactKind.INTERACTION, Basis.VERIFIED_SEMANTIC)
    assert dict(fact.attributes) == {
        "interaction": "network_listen", "path": "src/net/server.cpp", "source_class": "remote", "sink_class": None,
        "callee": "recv", "enclosing_symbol": "net::serve", "build_unit_id": "unit-server",
        "component_id": "component-net"}
    assert fact.native_identity["build_unit_id"] == "unit-server"
    assert fact.native_identity["file_sha256"] == span("src/net/server.cpp", 42).file_sha256
    (evidence,) = fact.evidence
    assert (evidence.entity_id, evidence.entity_kind, evidence.basis, evidence.rule) == (
        "entry:1", "entry_point", Basis.VERIFIED_SEMANTIC, "graph.entry_point.remote")
    assert evidence.locator is not None and evidence.locator.startswith("src/net/server.cpp:42-42@")
    graph_row = result.ledger[0]
    assert (graph_row.producer, graph_row.state, graph_row.records_read) == (GRAPH[0], InputState.READ, 1)


def test_graph_sink_site_maps_through_its_sink_class_and_an_unmapped_class_yields_nothing() -> None:
    view = FakeEvidenceView().add(
        sink_site("sink:1", "command_execution", "src/worker/job.c", 17),
        sink_site("sink:2", "memory_write", "src/worker/copy.c", 9, api="memcpy"),
        entry_point("entry:9", "internal", "src/worker/job.c", 3))
    result = run(view)
    (fact,) = result.facts
    assert fact.basis is Basis.VERIFIED_SEMANTIC
    assert dict(fact.attributes) == {
        "interaction": "process_spawn", "path": "src/worker/job.c", "source_class": None,
        "sink_class": "command_execution", "callee": "system", "enclosing_symbol": "run_job",
        "build_unit_id": "unit-worker", "component_id": None}
    assert [item.rule for item in fact.evidence] == ["graph.sink_site.command_execution"]
    assert result.ledger[0].records_read == 3, "unmapped records were read, they just establish nothing"


def test_call_site_by_name_yields_an_observed_syntax_fact_only() -> None:
    result = run(FakeEvidenceView().add_call("recv", call_site("ast:1", "recv", "src/io.c", 12)))
    (fact,) = result.facts
    assert fact.basis is Basis.OBSERVED_SYNTAX
    assert dict(fact.attributes) == {
        "interaction": "network_receive", "path": "src/io.c", "source_class": None, "sink_class": None,
        "callee": "recv", "enclosing_symbol": "handle_client", "build_unit_id": "unit-server", "component_id": None}
    assert [(item.basis, item.rule) for item in fact.evidence] == [(Basis.OBSERVED_SYNTAX, "syntax.call.recv")]
    syntax_row = result.ledger[1]
    assert (syntax_row.producer, syntax_row.output_kind, syntax_row.records_read) == (*SYNTAX, 1)


def test_graph_fact_wins_only_over_syntax_with_the_same_span_and_ownership() -> None:
    graph = entry_point("entry:1", "remote", "src/net/server.cpp", 42, api="accept")
    graph = replace(graph, span=replace(graph.span, start_byte=100, end_byte=120))
    syntax = call_site("ast:7", "accept", "src/net/server.cpp", 42, enclosing="net::serve")
    syntax = replace(syntax, span=graph.span, payload={
        **syntax.payload, "scope_id": "scope-1", "component_id": "component-net"})
    view = FakeEvidenceView().add(graph).add_call("accept", syntax)
    result = run(view)
    (fact,) = result.facts
    assert fact.basis is Basis.VERIFIED_SEMANTIC
    assert (fact.attributes["source_class"], fact.attributes["enclosing_symbol"], fact.attributes["build_unit_id"]) == (
        "remote", "net::serve", "unit-server")
    assert fact.native_identity["enclosing_symbol"] == "net::serve"
    assert [(item.basis, item.rule) for item in fact.evidence] == [
        (Basis.VERIFIED_SEMANTIC, "graph.entry_point.remote"), (Basis.OBSERVED_SYNTAX, "syntax.call.accept")]
    bounded = run(view, Limits(max_evidence_refs_per_element=1))
    assert [item.basis for item in bounded.facts[0].evidence] == [Basis.VERIFIED_SEMANTIC]


def test_prioritization_signal_maps_by_category_and_surface() -> None:
    view = FakeEvidenceView().add(
        signal("sig:1", "route.handler", "ingress", "route_handler", "app/routes.ts", 30),
        signal("sig:2", "ingress.request-property", "ingress", "untrusted_input", "app/routes.ts", 31),
        signal("sig:3", "privilege.insecure_verification.verify", "privilege_shift", "insecure_verification",
               "app/tls.ts", 8, basis="heuristic_inference", function=None),
        signal("sig:4", "cpp/path-injection", "semantic_path", "dataflow", "app/files.ts", 77,
               basis="verified_semantic_path", function=None),
        signal("sig:5", "suppression.nolint", "suppression", None, "app/tls.ts", 2))
    result = run(view)
    found = {fact.evidence[0].rule: fact for fact in result.facts}
    assert sorted(found) == ["signal.cpp/path-injection", "signal.privilege.insecure_verification.verify",
                             "signal.route.handler"]
    handler = found["signal.route.handler"]
    assert (handler.basis, handler.attributes["interaction"], handler.attributes["enclosing_symbol"]) == (
        Basis.OBSERVED_SYNTAX, "network_receive", "Api.handle")
    assert (handler.attributes["build_unit_id"], handler.attributes["callee"]) == (None, None)
    privilege = found["signal.privilege.insecure_verification.verify"]
    assert (privilege.basis, privilege.attributes["interaction"], privilege.attributes["enclosing_symbol"]) == (
        Basis.OBSERVED_SYNTAX, "privilege_change", None)
    assert found["signal.cpp/path-injection"].basis is Basis.VERIFIED_SEMANTIC
    signal_row = result.ledger[2]
    assert (signal_row.producer, signal_row.records_read) == (SIGNALS[0], 5)


def test_without_graph_facts_the_lane_reports_the_gap_and_uses_syntax() -> None:
    view = FakeEvidenceView().add_call("connect", call_site("ast:3", "connect", "src/client.c", 5))
    view.set_status(*SIGNALS, InputState.DISABLED)
    result = run(view)
    assert [(fact.basis, fact.attributes["interaction"]) for fact in result.facts] == [
        (Basis.OBSERVED_SYNTAX, "network_connect")]
    assert codes(result) == [
        (GapCode.INPUT_UNAVAILABLE.value, GRAPH[0]),
        (GapCode.INPUT_UNAVAILABLE.value, SIGNALS[0]),
        *((GapCode.INPUT_UNAVAILABLE.value, p) for p, _ in EXTRA_CPP),
    ]
    assert all(gap["schema"] == GAP_SCHEMA and gap["unit_id"] == UNIT for gap in result.gaps)
    assert [gap["retryable"] for gap in result.gaps] == [False] * 6
    assert [(row.producer, row.output_kind, row.state, row.records_read) for row in result.ledger] == [
        (*GRAPH, InputState.ABSENT, 0), (*SYNTAX, InputState.READ, 1), (*SIGNALS, InputState.DISABLED, 0),
        *((*pair, InputState.ABSENT, 0) for pair in EXTRA_CPP),
    ]
    assert not [query for query in view.queries if query[0] == "entities"], "an unreadable input is never queried"


def test_a_reason_that_repeats_is_one_gap_that_counts_its_sites_and_names_their_files() -> None:
    weak = [replace(item, payload={**item.payload, "exact": False}) for item in (
        entry_point("ent:1", "remote", "src/b.c", 4), entry_point("ent:2", "remote", "src/b.c", 9),
        entry_point("ent:3", "remote", "src/a.c", 2))]
    other = entry_point("ent:4", "remote", "src/c.c", 2)
    other = replace(other, payload={**other.payload, "coverage_status": "partial"})
    result = interactions(FakeEvidenceView().add(*weak, other), FakeRules(), Limits())
    repeated, single = sorted((item for item in result.gaps if "was not established" in item["reason"]),
                              key=lambda item: "sites: 1," in item["reason"])
    assert repeated["reason"].endswith("; sites: 3, files: 2: src/a.c (1), src/b.c (2)")
    assert single["reason"].endswith("; sites: 1, files: 1: src/c.c (1)") and single["scope_id"] == "ent:4"


def test_query_bound_reached_is_a_truncated_gap_naming_the_query() -> None:
    view = FakeEvidenceView().add(
        *(entry_point(f"entry:{index}", "remote", "src/a.c", 10 + index) for index in range(3)),
        sink_site("sink:1", "sql_query", "src/db.c", 4, api="sqlite3_exec"),
        *(signal(f"sig:{index}", "route.handler", "ingress", "route_handler", "app/r.ts", 5 + index)
          for index in range(3)))
    view.add_call("recv", *(call_site(f"ast:{index}", "recv", "src/b.c", 20 + index) for index in range(3)))
    view.add_call("accept", call_site("ast:9", "accept", "src/b.c", 2), call_site("ast:8", "accept", None))
    result = run(view, Limits(max_query_rows=2))
    assert codes(result) == [
        (GapCode.TRUNCATED.value, "syntax.call.recv"), (GapCode.LOCATION_UNRESOLVED.value, "syntax.call"),
        *((GapCode.INPUT_UNAVAILABLE.value, p) for p, _ in EXTRA_CPP),
    ]
    assert "bound of 2" in result.gaps[0]["reason"]
    assert "1 records without a source span" in result.gaps[1]["reason"]
    assert [row.records_read for row in result.ledger] == [4, 4, 3, 0, 0, 0, 0], "the tree-sitter row totals every name query"
    assert len(result.facts) == 3 + 1 + 2 + 1 + 3


def test_entry_point_limit_reached_is_a_truncated_gap() -> None:
    view = FakeEvidenceView().add(entry_point("entry:1", "remote", "src/z.c", 90),
                                  sink_site("sink:1", "command_execution", "src/y.c", 80))
    view.add_call("recv", *(call_site(f"ast:{index}", "recv", "src/a.c", index + 1) for index in range(4)))
    result = run(view, Limits(max_entry_points=3))
    assert codes(result) == [(GapCode.INPUT_UNAVAILABLE.value, SIGNALS[0]),
                             *((GapCode.INPUT_UNAVAILABLE.value, p) for p, _ in EXTRA_CPP),
                             (GapCode.TRUNCATED.value, "interactions.max_entry_points")]
    assert "bound of 3" in result.gaps[-1]["reason"]
    kept = [(fact.basis, fact.attributes["path"], fact.native_identity["start_line"]) for fact in result.facts]
    assert sorted(kept) == sorted([(Basis.VERIFIED_SEMANTIC, "src/z.c", 90), (Basis.VERIFIED_SEMANTIC, "src/y.c", 80),
                                   (Basis.OBSERVED_SYNTAX, "src/a.c", 1)]), "the strongest basis is kept first"
    assert [canonical(fact.native_identity) for fact in result.facts] == sorted(
        canonical(fact.native_identity) for fact in result.facts)


def test_a_callee_name_outside_the_catalog_yields_nothing() -> None:
    view = FakeEvidenceView()
    view.add_call("memcpy", call_site("ast:1", "memcpy", "src/a.c", 3))
    view.add_call("recv", call_site("ast:2", "recvfrom", "src/a.c", 4), call_site("ast:3", "RECV", "src/a.c", 5))
    result = run(view)
    assert result.facts == ()
    assert [query[1] for query in view.queries if query[0] == "search_calls"] == [
        "accept", "::accept", "connect", "::connect", "recv", "::recv"]
    assert result.ledger[1].records_read == 2
    assert codes(result)[-1] == (GapCode.EMPTY_RESULT.value, "interactions")


def cpg_node(entity_id: str, line: int, *declared: tuple[str, str], kind: str = "symbol", located: bool = True,
             as_text: bool = False) -> EvidenceRecord:
    path = "src/handlers.cpp"
    node = {"node_kind": "function", "node_id": entity_id, "declared_entry_points": [
        {"position": 0, "path": path, "line": line, "sender": sender, "source": source,
         "certain": source != "declared_possible_entry_point"} for sender, source in declared]}
    payload = {"cpg_node_json": json.dumps(node)} if as_text else {"cpg_node": node}
    return record(*DECLARED, kind, entity_id, payload, at=span(path, line) if located else None, name=f"handler{line}")


def test_a_handler_named_by_the_operator_is_an_input_with_its_sender() -> None:
    sure, local, possible = ("declared_entry_point", "declared_local_entry_point", "declared_possible_entry_point")
    rules = FakeRules()
    rules.sources = {"remote": Interaction.NETWORK_RECEIVE, "local_user": Interaction.ARGUMENT_READ}
    view = FakeEvidenceView().add(
        cpg_node("node:player", 10, ("logged_in_user", sure), ("unauthenticated_remote", possible), as_text=True),
        cpg_node("node:shell", 20, ("local_user", local)),
        cpg_node("node:maybe", 30, ("other_user_through_server", possible)),
        cpg_node("node:twice", 40, ("server_only", sure), kind="entry_point", located=False),
        cpg_node("node:twice-function", 40, ("server_only", sure)),
        cpg_node("node:lost", 50, ("unknown", sure), located=False),
        record(*DECLARED, "symbol", "node:plain", {"cpg_node": {"node_kind": "function"}}, at=span("src/a.cpp", 1)))
    result = interactions(view, rules, Limits())
    found = {fact.evidence[0].entity_id: (fact.attributes["interaction"], fact.attributes["source_class"],
                                          fact.evidence[0].rule) for fact in result.facts}
    assert found == {
        "node:player": ("network_receive", "logged_in_user", sure),
        "node:shell": ("argument_read", "local_user", local),
        "node:maybe": ("network_receive", "other_user_through_server (possible)", possible),
        "node:twice-function": ("network_receive", "server_only", sure)}
    assert {fact.basis for fact in result.facts} == {Basis.DECLARED}
    assert {gap["scope_id"]: gap["reason"].split()[0] for gap in result.gaps
            if str(gap["scope_id"]).startswith("graph.")} == {
        "graph.declared_entry": "graph.declared_entry", "graph.declared_entry.possible": "1"}
    assert result.ledger[-1].output_kind == DECLARED[1] and result.ledger[-1].records_read == 6


def test_no_handler_named_by_the_operator_is_said_plainly() -> None:
    view = FakeEvidenceView().add(record(*DECLARED, "symbol", "node:plain", {"cpg_node": {}}, at=span("src/a.cpp", 1)))
    (gap,) = [gap for gap in run(view).gaps if gap["scope_id"] == "graph.declared_entry"]
    assert gap["reason"].startswith("no function in the code graph is named by the operator")


def _hookup(entity_id: str, line: int, *arguments: CallArgument) -> tuple[EvidenceRecord, tuple[CallArgument, ...]]:
    return call_site(entity_id, "connect", "src/ui/window.cpp", line), arguments


def test_only_calls_written_like_the_socket_function_are_network_use() -> None:
    plain = CallArgument("identifier")
    others = [
        _hookup("ast:member", 1, plain, CallArgument("pointer_expression", None, True), plain),
        _hookup("ast:macro", 2, plain, CallArgument("call_expression", "SIGNAL"), plain),
        _hookup("ast:lambda", 3, plain, plain, CallArgument("lambda_expression")),
        _hookup("ast:four", 4, plain, plain, plain, plain),
        (call_site("ast:dialog", "accept", "src/ui/window.cpp", 5), ()),
        (call_site("ast:unknown", "accept", "src/ui/window.cpp", 6), None),
    ]
    view = FakeEvidenceView()
    view.add_call("connect", call_site("ast:real", "connect", "src/net/client.cpp", 7))
    view.add_call("::connect", call_site("ast:global", "::connect", "src/net/client.cpp", 8))
    for site, arguments in others:
        view.add_call(site.payload["syntax"]["written_name"], site).set_arguments(site.entity_id, arguments)
    result = run(view)
    assert sorted(fact.evidence[0].entity_id for fact in result.facts) == ["ast:global", "ast:real"]
    assert {fact.attributes["interaction"] for fact in result.facts} == {"network_connect"}
    (gap,) = [gap for gap in result.gaps if gap["scope_id"] == "syntax.socket_call"]
    assert gap["reason"].startswith("6 calls ")
    assert result.ledger[1].records_read == 8


def test_an_outbound_signal_on_a_socket_name_needs_the_socket_call_it_points_at() -> None:
    def outbound(entity_id: str, callee: str, line: int) -> EvidenceRecord:
        found = signal(entity_id, "sink.outbound.c-family", "semantic_path", "dataflow", "src/net/client.cpp", line)
        return replace(found, payload={**found.payload, "detail": {"callee": callee, "receiver": ""}})

    view = FakeEvidenceView().add(outbound("sig:real", "connect", 7), outbound("sig:hookup", "connect", 9),
                                  outbound("sig:curl", "curl_easy_perform", 11))
    view.add_call("connect", call_site("ast:real", "connect", "src/net/client.cpp", 7))
    result = run(view)
    assert {item.entity_id for fact in result.facts for item in fact.evidence} == {"ast:real", "sig:real", "sig:curl"}
    (gap,) = [gap for gap in result.gaps if gap["scope_id"] == "signal.socket_call"]
    assert gap["reason"].startswith("1 outbound-request signals ")


@pytest.mark.parametrize("name,known", [("connect", True), ("::connect", True), ("QObject::connect", False),
                                        ("widget.connect", False), ("net::connect", False)],
                         ids=["bare", "global", "class", "member", "namespace"])
def test_a_qualified_name_is_not_the_socket_function(name: str, known: bool) -> None:
    assert (_callee_interaction(name, "cpp", FakeRules()) is not None) is known


def _populated(order: random.Random | None) -> FakeEvidenceView:
    graph = [entry_point("entry:1", "remote", "src/net/server.cpp", 42, api="accept"),
             entry_point("entry:2", "file", "src/conf.c", 7, function="load", api="fread"),
             entry_point("entry:3", "argv", "src/main.c", 3, function="main", api=None),
             sink_site("sink:1", "command_execution", "src/worker/job.c", 17),
             sink_site("sink:2", "sql_query", "src/db.c", 4, api="sqlite3_exec")]
    calls = {"accept": [call_site("ast:1", "accept", "src/net/server.cpp", 42, enclosing="serve"),
                        call_site("ast:2", "accept", "src/net/admin.c", 11, enclosing=None)],
             "recv": [call_site("ast:3", "recv", "src/io.c", 12), call_site("ast:4", "recv", "src/io.c", 19),
                      call_site("ast:5", "recv", None)]}
    signals = [signal("sig:1", "route.handler", "ingress", "route_handler", "src/io.c", 12),
               signal("sig:2", "annotation.route", "ingress", "route_handler", "src/io.c", 12),
               signal("sig:3", "privilege.setuid", "privilege_shift", "setuid", "src/main.c", 30)]
    groups = [graph, signals, *calls.values()]
    for group in groups:
        group.reverse() if order is None else order.shuffle(group)
    view = FakeEvidenceView().add(*graph, *signals)
    for name in sorted(calls, reverse=order is None):
        view.add_call(name, *calls[name])
    return view


def test_result_is_independent_of_record_order() -> None:
    expected = canonical(run(_populated(random.Random(0))))
    assert canonical(run(_populated(None))) == expected
    for seed in (1, 2, 3):
        assert canonical(run(_populated(random.Random(seed)))) == expected
    result = run(_populated(None))
    identities = [canonical(fact.native_identity) for fact in result.facts]
    assert identities == sorted(identities) and len(set(identities)) == len(identities) == 12
    distinct = [fact for fact in result.facts if fact.attributes["path"] == "src/io.c"
                and fact.native_identity["start_line"] == 12]
    assert len(distinct) == 3 and all(len(fact.evidence) == 1 for fact in distinct)
    assert codes(result) == [
        (GapCode.LOCATION_UNRESOLVED.value, "syntax.call"),
        *((GapCode.INPUT_UNAVAILABLE.value, p) for p, _ in EXTRA_CPP),
    ]


def test_nothing_established_is_an_empty_result_gap() -> None:
    view = FakeEvidenceView().add(sink_site("sink:2", "memory_write", "src/copy.c", 9, api="memcpy"))
    view.set_status(*SYNTAX, InputState.PARTIAL, coverage="partial", upstream_gap_count=2)
    result = run(view)
    assert result.facts == ()
    assert codes(result) == [(GapCode.PRODUCER_REPORTED_GAP.value, "/".join(SYNTAX)),
                             (GapCode.EMPTY_RESULT.value, "/".join(SYNTAX)),
                             (GapCode.INPUT_UNAVAILABLE.value, SIGNALS[0]),
                             *((GapCode.INPUT_UNAVAILABLE.value, p) for p, _ in EXTRA_CPP),
                             (GapCode.EMPTY_RESULT.value, "interactions")]
    assert [row.state for row in result.ledger] == [InputState.READ, InputState.PARTIAL, InputState.ABSENT,
                                                    InputState.ABSENT, InputState.ABSENT, InputState.ABSENT,
                                                    InputState.ABSENT]
    assert "0 records were read from it for " in result.gaps[1]["reason"]
    nothing_read = run(FakeEvidenceView())
    assert nothing_read.facts == () and [code for code, _ in codes(nothing_read)] == [GapCode.INPUT_UNAVAILABLE.value] * 7


def test_cpp_clangd_svf_and_binary_inputs_yield_verified_and_heuristic_interactions() -> None:
    clangd_rec = record(*CLANGD, "symbol", "sym:1",
                        {"lang": "cpp", "name": "fetch", "scope": "net::", "build_unit_id": "unit-1"},
                        at=span("src/net.cpp", 44), name="fetch")
    svf_rec = record(*SVF, "indirect_call_targets", "svf:1",
                     {"function_demangled": "net::dispatch", "targets": [{"demangled": "connect"}]},
                     at=span("src/net.cpp", 58))
    clangd_socket = record(*CLANGD, "symbol", "sym:2",
                           {"lang": "cpp", "name": "recv", "scope": "net::", "build_unit_id": "unit-1"},
                           at=span("src/net.cpp", 50), name="recv")
    exported = record(*BINARY, "binary_function", "bin:2", {"name": "connect"}, at=span("src/net.cpp", 90),
                      name="connect")
    bin_rec = record(*BINARY, "binary_call_site", "bin:1",
                     {"resolved_name": "accept", "caller_name": "net::listen"},
                     at=span("src/net.cpp", 72), name="accept")
    rules = FakeRules()
    rules.callees = {**rules.callees, "fetch": Interaction.NETWORK_RECEIVE}
    result = interactions(FakeEvidenceView().add(clangd_rec, clangd_socket, svf_rec, bin_rec, exported), rules, Limits())
    by_rule = {fact.evidence[0].rule: fact for fact in result.facts}
    assert sorted(by_rule) == ["binary.call_site.accept", "clangd.symbol.fetch", "svf.indirect_call.connect"]
    assert by_rule["clangd.symbol.fetch"].basis is Basis.VERIFIED_SEMANTIC
    assert by_rule["svf.indirect_call.connect"].basis is Basis.VERIFIED_SEMANTIC
    assert by_rule["binary.call_site.accept"].basis is Basis.OBSERVED_SYNTAX


def test_non_first_party_vendored_generated_and_test_candidates_are_filtered() -> None:
    from appsec_review.review.dispositions import SourceDispositions

    dispositions = SourceDispositions.from_mapping({
        "vendored": ["**/third_party/**", "**/vendor/**", "custom_vendor/**"],
        "test": ["**/tests/**", "*_test.*"],
        "generated": ["**/generated/**"],
    })
    view = FakeEvidenceView().add(
        entry_point("ep:fp", "remote", "src/protocol.cpp", 42),
        entry_point("ep:tp", "remote", "third_party/studio_compat/httplib.h", 571),
        sink_site("sink:tp", "command_execution", "third_party/bzip2/bzlib.c", 1425),
        sink_site("sink:custom", "command_execution", "custom_vendor/exec.c", 19),
        signal("sig:tp", "r-tp", "ingress", "route_handler", "vendor/http/router.cpp", 88),
        signal("sig:test", "r-test", "ingress", "route_handler", "app/src/udp_protocol_test.cpp", 14),
        record(*CLANGD, "symbol", "sym:tp",
               {"lang": "cpp", "name": "recv", "scope": "httplib::", "build_unit_id": "unit-1"},
               at=span("third_party/studio_compat/httplib.h", 600), name="recv"),
    )
    view.add_call("recv", call_site("call:tp", "recv", "third_party/bzip2/bzlib.c", 30),
                  call_site("call:gen", "recv", "src/generated/wire.c", 11))

    result = interactions(view, FakeRules(), Limits(), dispositions=dispositions)
    (fact,) = result.facts
    assert fact.attributes["path"] == "src/protocol.cpp"
    assert fact.evidence[0].entity_id == "ep:fp"


def test_job_dispositions_loads_from_settings_or_resolved_configuration(tmp_path) -> None:
    import json
    from types import SimpleNamespace
    from appsec_review.jobs.job_threat_model_generation.job import _dispositions

    cfg_dir = tmp_path / "data" / "configuration"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "resolved.json").write_text(
        json.dumps({
            "jobs": {
                "job_inference_security_review": {
                    "settings": {
                        "source_dispositions": {
                            "vendored": ["custom_third_party/**"],
                            "test": ["custom_tests/**"],
                        }
                    }
                }
            }
        }),
        encoding="utf-8",
    )
    fallback_ctx = SimpleNamespace(config=SimpleNamespace(settings={}), run_root=tmp_path)
    resolved_disp = _dispositions(fallback_ctx)
    assert resolved_disp is not None
    assert resolved_disp.classify("custom_third_party/lib.c") == "vendored"
    assert resolved_disp.classify("custom_tests/check.cpp") == "test"

    direct_ctx = SimpleNamespace(
        config=SimpleNamespace(settings={"source_dispositions": {"sdk": ["external_sdk/**"]}}),
        run_root=tmp_path,
    )
    direct_disp = _dispositions(direct_ctx)
    assert direct_disp is not None
    assert direct_disp.classify("external_sdk/api.h") == "sdk"


def test_calls_are_matched_by_language_family_under_the_names_the_index_stores() -> None:
    view = FakeEvidenceView()
    for number, language in enumerate(("C", "C++", "C/C++", "Python")):
        item = call_site(f"ast:{number}", "recv", f"src/file{number}", 1)
        view.add_call("recv", replace(item, payload={**item.payload, "language": language}))
    result = run(view)
    assert sorted(fact.attributes["path"] for fact in result.facts) == ["src/file0", "src/file1", "src/file2"]
    assert result.ledger[1].records_read == 3 and not [gap for gap in result.gaps if gap["scope_id"] == "/".join(SYNTAX)]


def test_one_call_seen_by_graph_and_syntax_is_one_site_even_when_syntax_knows_no_build() -> None:
    graph = entry_point("entry:1", "remote", "src/net.cpp", 42, api="accept")
    graph = replace(graph, span=replace(graph.span, start_byte=100, end_byte=120))
    same = replace(call_site("ast:1", "accept", "src/net.cpp", 42, enclosing=None, build_unit_id=None), span=graph.span)
    elsewhere = replace(same, entity_id="ast:2", span=replace(graph.span, start_byte=130, end_byte=150))
    result = run(FakeEvidenceView().add(graph).add_call("accept", same, elsewhere))
    assert sorted((fact.basis.value, len(fact.evidence)) for fact in result.facts) == sorted(
        [(Basis.VERIFIED_SEMANTIC.value, 2), (Basis.OBSERVED_SYNTAX.value, 1)])


def test_a_review_signal_at_a_known_call_adds_evidence_not_a_second_site() -> None:
    def at(item: EvidenceRecord, start: int, end: int) -> EvidenceRecord:
        return replace(item, span=replace(item.span, start_byte=start, end_byte=end))

    def lead(entity_id: str, start: int, end: int) -> EvidenceRecord:
        return at(signal(entity_id, "network", "ingress", "route_handler", "src/net.cpp", 42), start, end)

    call = at(call_site("ast:1", "recv", "src/net.cpp", 42), 100, 120)
    view = FakeEvidenceView().add(lead("sig:same", 100, 120), lead("sig:longer", 100, 140)).add_call("recv", call)
    sites = {frozenset(ref.entity_id for ref in fact.evidence): fact for fact in run(view).facts}
    assert set(sites) == {frozenset({"ast:1", "sig:same"}), frozenset({"sig:longer"})}
    assert sites[frozenset({"ast:1", "sig:same"})].attributes["build_unit_id"] == "unit-server"
