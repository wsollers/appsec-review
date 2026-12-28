"""Focused unit tests for ``extract_interactions`` across all 18 ``Interaction`` members and code-guard mitigations."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

import pytest

from appsec_review.threat_model.contract import (
    Basis,
    FactKind,
    Interaction,
    Limits,
    MitigationState,
    Stride,
    Stride,
    canonical,
)
from appsec_review.threat_model.lanes import extract_interactions, interactions
from appsec_review.threat_model.lanes.interactions import GRAPH_INPUT, SIGNAL_INPUT, SYNTAX_INPUT
from appsec_review.threat_model.reference import load_reference
from tests.threat_model_support import FakeEvidenceView, record, span

ROOT = Path(__file__).resolve().parents[1]
UNIT = "unit-core"
COMP = "comp-api"


def _graph_envelope(family: str, result: Mapping[str, Any], *, language: str = "cpp",
                    component_id: str = COMP, build_unit_id: str = UNIT) -> dict[str, Any]:
    return {
        "schema": "appsec-review/graph-fact/1",
        "family": family,
        "exact": True,
        "coverage_status": "complete",
        "producer": {"name": "codeql-export", "version": "1"},
        "admissibility": {"direct_eligible": True},
        "cross_check": {"state": "agree"},
        "scope": {
            "scope_id": "scope-1",
            "language": language,
            "component_id": component_id,
            "build_unit_id": build_unit_id,
        },
        "result": dict(result),
    }


def _call_node(entity_id: str, written_name: str, *, path: str, line: int, language: str,
               enclosing: str = "handle_request") -> Any:
    return record(
        SYNTAX_INPUT[0],
        SYNTAX_INPUT[1],
        "ast_node",
        entity_id,
        {
            "language": language,
            "build_unit_id": UNIT,
            "component_id": COMP,
            "syntax": {
                "category": "call_expression",
                "written_name": written_name,
                "enclosing_definition": f"def:{enclosing}",
                "syntactic_qualifiers": [enclosing],
            },
        },
        name=written_name,
        at=span(path, line, line),
    )


def test_extract_interactions_alias_matches_interactions() -> None:
    assert extract_interactions is interactions


@pytest.mark.parametrize(
    ("callee", "language", "expected"),
    [
        ("SSL_write", "c", Interaction.NETWORK_SEND),
        ("ServeHTTP", "go", Interaction.HTTP_REQUEST_HANDLE),
        ("RegisterServer", "go", Interaction.RPC_HANDLE),
        ("VerifyToken", "go", Interaction.AUTH_VERIFY),
        ("PEM_read_PrivateKey", "c", Interaction.SECRET_READ),
        ("Unmarshal", "go", Interaction.DESERIALIZE),
    ],
)
def test_extract_interactions_handles_six_expanded_interactions_via_syntax_calls(
    callee: str, language: str, expected: Interaction,
) -> None:
    rules = load_reference(ROOT)
    assert rules.interaction_for_callee(callee) is expected
    view = FakeEvidenceView().add_call(
        callee,
        _call_node(f"call:{callee}", callee, path="src/handler.go", line=25, language=language),
    )
    result = extract_interactions(view, rules, Limits())
    ix_facts = [fact for fact in result.facts if fact.kind is FactKind.INTERACTION]
    assert len(ix_facts) == 1
    fact = ix_facts[0]
    assert fact.basis is Basis.OBSERVED_SYNTAX
    assert fact.attributes["interaction"] == expected.value
    assert fact.attributes["callee"] == callee
    assert fact.attributes["component_id"] == COMP
    assert fact.attributes["build_unit_id"] == UNIT
    if expected is Interaction.AUTH_VERIFY:
        mit_facts = [item for item in result.facts if item.kind is FactKind.MITIGATION_HINT]
        assert len(mit_facts) == 1
        assert mit_facts[0].attributes["mitigation_kind"] == "auth_verification"
        assert mit_facts[0].attributes["state_hint"] == MitigationState.EVIDENCE_FOUND.value
        assert "proves" not in fact.attributes


def test_a_shared_key_callback_is_an_auth_check_that_does_not_name_the_user() -> None:
    callee = "SSL_CTX_set_psk_server_callback"
    view = FakeEvidenceView().add_call(
        callee, _call_node("call:psk", callee, path="src/tls.cpp", line=25, language="cpp"))
    facts = extract_interactions(view, load_reference(ROOT), Limits()).facts
    check = next(fact for fact in facts if fact.kind is FactKind.INTERACTION)
    assert (check.attributes["interaction"], check.attributes["proves"]) == ("auth_verify", "shared_key")
    mitigation = next(fact for fact in facts if fact.kind is FactKind.MITIGATION_HINT)
    assert "holds the shared key, not who the user is" in mitigation.attributes["summary"]
    assert mitigation.attributes["mitigation_kind"] == "shared_key_check"
    assert tuple(mitigation.attributes["stride_hints"]) == (Stride.SPOOFING.value,)


def test_extract_interactions_handles_six_expanded_interactions_via_graph_sink_entry_and_flow() -> None:
    rules = load_reference(ROOT)
    view = FakeEvidenceView().add(
        # 1. network_send via sink_site (network_output + SSL_write)
        record(
            *GRAPH_INPUT,
            "sink_site",
            "sink:net_send",
            _graph_envelope("sink_site", {
                "sink_class": "network_output",
                "api": {"display": "SSL_write"},
                "enclosing_function": {"display": "reply_client"},
            }, language="c"),
            at=span("src/net.c", 10),
        ),
        # 2. http_request_handle via remote entry_point refined by ServeHTTP API
        record(
            *GRAPH_INPUT,
            "entry_point",
            "entry:http_handle",
            _graph_envelope("entry_point", {
                "source_class": "remote",
                "api_or_parameter": {"api": "ServeHTTP"},
                "enclosing_function": {"display": "Router.ServeHTTP"},
            }, language="go"),
            at=span("src/http.go", 20),
        ),
        # 3. rpc_handle via remote entry_point refined by RegisterServer API
        record(
            *GRAPH_INPUT,
            "entry_point",
            "entry:rpc_handle",
            _graph_envelope("entry_point", {
                "source_class": "remote",
                "api_or_parameter": {"api": "RegisterServer"},
                "enclosing_function": {"display": "StartGrpc"},
            }, language="go"),
            at=span("src/rpc.go", 30),
        ),
        # 4. auth_verify via crypto_misuse sink_site refined by VerifyToken API
        record(
            *GRAPH_INPUT,
            "sink_site",
            "sink:auth_verify",
            _graph_envelope("sink_site", {
                "sink_class": "crypto_misuse",
                "api": {"display": "auth::VerifyToken"},
                "enclosing_function": {"display": "Authenticate"},
            }, language="go"),
            at=span("src/auth.go", 40),
        ),
        # 5. secret_read via crypto_misuse sink_site with PEM_read_PrivateKey
        record(
            *GRAPH_INPUT,
            "sink_site",
            "sink:secret_read",
            _graph_envelope("sink_site", {
                "sink_class": "crypto_misuse",
                "api": {"display": "PEM_read_PrivateKey"},
                "enclosing_function": {"display": "load_tls_key"},
            }, language="c"),
            at=span("src/tls.c", 50),
        ),
        # 6. deserialize via dataflow_path to deserialization sink
        record(
            *GRAPH_INPUT,
            "dataflow_path",
            "flow:deserialize",
            _graph_envelope("dataflow_path", {
                "source": {"entry_point": "entry:http_handle", "source_class": "remote"},
                "sink": {"sink_site": "sink:deser", "sink_class": "deserialization", "cwe_family": "CWE-502"},
                "enclosing_function": {"display": "decode_body"},
                "guards": [],
                "sanitizers": [],
            }, language="java"),
            at=span("src/Codec.java", 60),
        ),
    )
    result = extract_interactions(view, rules, Limits())
    ix_facts = [fact for fact in result.facts if fact.kind is FactKind.INTERACTION]
    observed_kinds = {Interaction(fact.attributes["interaction"]) for fact in ix_facts}
    assert observed_kinds == {
        Interaction.NETWORK_SEND,
        Interaction.HTTP_REQUEST_HANDLE,
        Interaction.RPC_HANDLE,
        Interaction.AUTH_VERIFY,
        Interaction.SECRET_READ,
        Interaction.DESERIALIZE,
    }
    assert all(fact.basis is Basis.VERIFIED_SEMANTIC for fact in ix_facts)


def test_catalog_covers_all_eighteen_interaction_enum_members() -> None:
    rules = load_reference(ROOT)
    reachable: set[Interaction] = set()
    for src in ("remote", "file", "database", "environment", "cli", "ipc", "user_input"):
        found = rules.interaction_for_source_class(src)
        if found is not None:
            reachable.add(found)
    for sink in ("command_execution", "code_injection", "sql_query", "deserialization", "xml_external_entity",
                 "path_access", "file_write", "ssrf", "ldap_query", "dynamic_load"):
        found = rules.interaction_for_sink_class(sink)
        if found is not None:
            reachable.add(found)
    for name in rules.callee_names():
        found = rules.interaction_for_callee(name)
        if found is not None:
            reachable.add(found)
    assert reachable == set(Interaction)


def test_extract_interactions_emits_mitigation_hints_from_guards_sanitizers_and_flows() -> None:
    rules = load_reference(ROOT)
    view = FakeEvidenceView().add(
        # Protective CodeQL guard_fact
        record(
            *GRAPH_INPUT,
            "guard_fact",
            "guard:1",
            _graph_envelope("guard_fact", {
                "sink_site": "sink:sql",
                "guard_kind": "branch_condition",
                "guard_state": "dominating",
                "condition_display": "is_authorized(ctx)",
                "enclosing_function": {"display": "query_account"},
            }),
            at=span("src/db.cpp", 15),
        ),
        # Non-protective guard_fact (post_dominating_only) must NOT emit MITIGATION_HINT
        record(
            *GRAPH_INPUT,
            "guard_fact",
            "guard:non_protective",
            _graph_envelope("guard_fact", {
                "sink_site": "sink:sql",
                "guard_kind": "branch_condition",
                "guard_state": "post_dominating_only",
                "condition_display": "check_after()",
            }),
            at=span("src/db.cpp", 99),
        ),
        # Direct sanitizer entity
        record(
            *GRAPH_INPUT,
            "sanitizer",
            "san:1",
            {
                "component_id": COMP,
                "build_unit_id": UNIT,
                "callee": "escape_sql_identifier",
                "symbol": "run_report",
                "verified": True,
            },
            at=span("src/report.cpp", 32),
        ),
        # Taint flow carrying verified guards/sanitizers
        record(
            *GRAPH_INPUT,
            "taint_flow",
            "flow:guarded",
            {
                "component_id": COMP,
                "build_unit_id": UNIT,
                "sink_class": "sql_query",
                "guards": ["param_validator"],
                "sanitizers": [{"api": "bind_parameter"}],
                "verified": True,
                "enclosing_symbol": "fetch_orders",
            },
            at=span("src/orders.cpp", 48),
        ),
    )
    # Also include a review_signal for privilege_shift/access_control_bypass -> AUTH_VERIFY
    view.add(
        record(
            *SIGNAL_INPUT,
            "review_signal",
            "sig:auth",
            {
                "rule_id": "auth.token_gate",
                "basis": "verified_semantic_path",
                "category": "privilege_shift",
                "surface": "access_control_bypass",
                "path": "src/gate.cpp",
                "function_id": "src/gate.cpp#verify_jwt@70:1",
            },
            at=span("src/gate.cpp", 70),
        )
    )

    result = extract_interactions(view, rules, Limits())
    mit_facts = [fact for fact in result.facts if fact.kind is FactKind.MITIGATION_HINT]
    assert len(mit_facts) == 4  # guard:1, san:1, flow:guarded, sig:auth (guard:non_protective excluded)

    by_path = {fact.attributes["path"]: fact for fact in mit_facts}
    assert set(by_path) == {"src/db.cpp", "src/report.cpp", "src/orders.cpp", "src/gate.cpp"}

    for fact in mit_facts:
        assert fact.basis is Basis.VERIFIED_SEMANTIC
        assert fact.native_identity[0] == "code_guard"
        assert len(fact.native_identity) == 4
        assert fact.attributes["source"] == "code_analysis"
        assert fact.attributes["state_hint"] == MitigationState.EVIDENCE_FOUND.value
        assert fact.attributes["mitigation_kind"]
        assert fact.attributes["summary"]
        assert all(item in {s.value for s in Stride} for item in fact.attributes["stride_hints"])

    assert by_path["src/gate.cpp"].attributes["stride_hints"] == (
        Stride.SPOOFING.value, Stride.ELEVATION_OF_PRIVILEGE.value,
    )
    # Canonical ordering invariant across mixed INTERACTION + MITIGATION_HINT facts
    identities = [canonical(fact.native_identity) for fact in result.facts]
    assert identities == sorted(identities)


def test_extract_interactions_reads_every_guard_in_batches() -> None:
    rules = load_reference(ROOT)
    view = FakeEvidenceView().add(
        record(*GRAPH_INPUT, "guard", "guard:1", {"component_id": COMP, "verified": True}, at=span("src/a.c", 1)),
        record(*GRAPH_INPUT, "guard", "guard:2", {"component_id": COMP, "verified": True}, at=span("src/a.c", 2)),
        record(*GRAPH_INPUT, "guard", "guard:3", {"component_id": COMP, "verified": True}, at=span("src/a.c", 3)),
    )
    result = extract_interactions(view, rules, Limits(max_query_rows=2))
    assert not [gap for gap in result.gaps if gap["code"] == "truncated"]
    assert result.ledger[0].records_read == 3


def test_crypto_signal_is_not_a_secret_read_but_credential_calls_are() -> None:
    rules = load_reference(ROOT)
    assert rules.interaction_for_signal("sensitive_wrapper", "crypto") is None
    view = FakeEvidenceView().add(record(
        *SIGNAL_INPUT, "review_signal", "sig:hash",
        {"rule_id": "crypto.hash", "basis": "verified_semantic_path", "category": "sensitive_wrapper",
         "surface": "crypto", "path": "src/checksum.cpp", "function_id": "src/checksum.cpp#sum@9:1"},
        at=span("src/checksum.cpp", 9)))
    for line, callee in ((20, "CredReadW"), (31, "CryptUnprotectData")):
        view.add_call(callee, _call_node(
            f"call:{callee}", callee, path="src/login_store.cpp", line=line, language="cpp"))
    result = extract_interactions(view, rules, Limits())
    assert {(fact.attributes["interaction"], fact.attributes["path"], fact.attributes["callee"])
            for fact in result.facts if fact.kind is FactKind.INTERACTION} == {
        ("secret_read", "src/login_store.cpp", "CredReadW"),
        ("secret_read", "src/login_store.cpp", "CryptUnprotectData"),
    }


def test_input_at_the_start_of_a_data_flow_is_placed_where_it_arrives() -> None:
    def flow(identity: str, entry: str) -> Any:
        return record(*GRAPH_INPUT, "dataflow_path", identity, _graph_envelope("dataflow_path", {
            "source": {"entry_point": entry, "source_class": "remote"},
            "sink": {"sink_site": "sink:copy", "sink_class": "memory_write"},
        }), at=span("src/strings.cpp", 400))

    entry = record(*GRAPH_INPUT, "entry_point", "entry:recv", _graph_envelope("entry_point", {
        "source_class": "remote", "api_or_parameter": {"api": "recv"},
    }), at=span("src/socket.cpp", 12))
    view = FakeEvidenceView()
    view.add(entry, flow("flow:known", "entry:recv"), flow("flow:unknown", "entry:absent"))

    result = extract_interactions(view, load_reference(ROOT), Limits())

    site, = (fact for fact in result.facts if fact.kind is FactKind.INTERACTION)
    assert (site.attributes["interaction"], site.attributes["path"], site.attributes["callee"]) == (
        "network_receive", "src/socket.cpp", "recv")
    assert {ev.entity_id for ev in site.evidence} == {"entry:recv"}
    gap, = (item for item in result.gaps if item["scope_id"] == "graph.flow_source")
    assert gap["reason"].startswith("1 data flows")
