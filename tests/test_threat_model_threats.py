"""Deterministic threat enumeration (T-107): candidate threats from the real template catalog."""
from __future__ import annotations

import json

from appsec_review.interchange import GapCode
from appsec_review.threat_model.assemble import Assembly
from appsec_review.threat_model.contract import (
    Basis, ElementKind, Fact, FactKind, Interaction, Limits, Mitigation, MitigationState, Origin, Stride,
    ThreatPriority, ThreatState, canonical, cite, element_id,
)
from appsec_review.threat_model.documents import build_documents, plain
from appsec_review.threat_model.pieces import assign_pieces, link_piece_threats
from appsec_review.threat_model.threats import enumerate_threats
from appsec_review.threat_model.validate import validate_documents
from tests.test_threat_model_assembly import LIMITS, built, hint_fact, pid, process, reference, site
from tests.threat_model_support import record, span


def _assembly() -> Assembly:
    return built(process("server"), site(Interaction.NETWORK_RECEIVE, "server/net.c", 40),
                 site(Interaction.NETWORK_RECEIVE, "server/net.c", 90), site(Interaction.NETWORK_CONNECT, "server/up.c", 9),
                 site(Interaction.ARGUMENT_READ, "server/main.c", 3), site(Interaction.DATASTORE_QUERY, "server/db.c", 7),
                 site(Interaction.FILE_WRITE, "server/log.c", 2))


def test_each_crossing_gets_exactly_the_templates_the_catalog_selects() -> None:
    assembly = _assembly()
    flow_only, gaps = enumerate_threats(assembly, reference(), LIMITS, emit_element_stride_threats=False)
    all_threats, all_gaps = enumerate_threats(assembly, reference(), LIMITS, emit_element_stride_threats=True)

    kinds = {boundary.id: boundary.kind for boundary in assembly.boundaries}
    expected = 0
    for flow in assembly.flows:
        selected = {item.template_id: item for item in reference().templates_for(
            flow.interaction, kinds[flow.crosses[0]], flow.attributes["direction"])} if flow.crosses else {}
        raised = [item for item in all_threats if item.flow_ids == (flow.id,)]
        assert raised == [item for item in flow_only if item.flow_ids == (flow.id,)]
        assert sorted(item.template_id for item in raised) == sorted(selected)
        for threat in raised:
            template = selected[threat.template_id]
            assert threat.id == element_id("threat", {"template": template.template_id, "flow": flow.id})
            assert (threat.state, threat.stride, threat.title, threat.question, threat.obligations) == (
                ThreatState.CANDIDATE, template.stride, template.title, template.question, template.obligations)
            assert threat.element_ids == tuple(sorted((flow.source, flow.target)))
            assert threat.boundary_ids == flow.crosses and threat.related_controls == ()
            assert threat.precondition and threat.impact_summary
            assert json.loads(canonical(threat.crosswalk)) == {
                key: list(values) for key, values in reference().crosswalk_for(template.template_id).items()}
        expected += len(selected)
    assert len(flow_only) == expected and expected == 6 + 5 + 3  # receive, connect and argument templates
    element_threats = [item for item in all_threats if not item.flow_ids]
    assert element_threats and len(all_threats) == len(flow_only) + len(element_threats)
    assert [item.id for item in all_threats] == sorted(item.id for item in all_threats)
    assert gaps == () and all_gaps == ()


def test_candidate_threat_cites_the_flow_evidence() -> None:
    assembly = _assembly()
    threats, _ = enumerate_threats(assembly, reference(), LIMITS)

    flows = {flow.id: flow for flow in assembly.flows}
    elems = {elem.id: elem for elem in assembly.elements}
    assert threats
    for threat in threats:
        assert threat.evidence
        if threat.flow_ids:
            assert threat.evidence == flows[threat.flow_ids[0]].evidence
        else:
            assert len(threat.element_ids) == 1 and threat.element_ids[0] in elems
    receive = next(flow for flow in assembly.flows if flow.interaction is Interaction.NETWORK_RECEIVE)
    assert len(receive.evidence) == 2  # both receive sites are cited by each of its threats


def test_mitigation_state_is_never_absent() -> None:
    threats, _ = enumerate_threats(_assembly(), reference(), LIMITS)

    assert threats and all(item.mitigation == Mitigation(MitigationState.NOT_EXAMINED) for item in threats)
    published = {json.loads(canonical(item))["mitigation"]["state"] for item in threats}
    assert published == {"not_examined"}
    # The closed vocabulary covers corroborated states without ever claiming a control is "absent".
    assert "absent" not in {item.value for item in MitigationState}
    assert {item.value for item in MitigationState} == {
        "evidence_found",
        "partially_mitigated",
        "gap_identified",
        "not_found_in_evidence",
        "not_examined",
    }


def test_attacker_position_is_offered_as_candidates_only() -> None:
    assembly = _assembly()
    threats, _ = enumerate_threats(assembly, reference(), LIMITS)

    assert assembly.actors
    by_peer = {actor.external_entity: actor for actor in assembly.actors}
    for peer, actor in by_peer.items():
        offered = {position for threat in threats if peer in threat.element_ids
                   for position in threat.crosswalk["attacker_positions"]}
        assert set(actor.attacker_position_candidates) == offered and offered
    for record in (*assembly.flows, *assembly.elements, *assembly.entry_points, *threats):
        published = json.loads(canonical(record))
        assert "attacker_position" not in published and "attacker_positions" not in published
        assert "attacker_position" not in published.get("attributes", {})
    for flow in assembly.flows:
        assert set(flow.attributes) == {"direction", "site_count", "ownership"}


def test_flows_without_a_crossing_yield_no_threat() -> None:
    assembly = built(process("server"), site(Interaction.DATASTORE_QUERY, "server/db.c", 7),
                     site(Interaction.FILE_WRITE, "server/log.c", 2))

    assert len(assembly.flows) == 2 and all(flow.crosses == () for flow in assembly.flows)
    assert enumerate_threats(assembly, reference(), LIMITS) == ((), ())


def test_threat_limit_reached_is_a_truncated_gap() -> None:
    assembly = _assembly()
    full, _ = enumerate_threats(assembly, reference(), LIMITS)
    threats, gaps = enumerate_threats(assembly, reference(), Limits(max_threats=2))

    assert threats == full[:2]
    (gap,) = gaps
    assert (gap["code"], gap["scope_id"], gap["unit_id"]) == (GapCode.TRUNCATED.value, "threats.max_threats",
                                                             "threats.enumerate")
    assert enumerate_threats(assembly, reference(), Limits(max_threats=len(full)))[1] == ()


def _mitigation_fact(
    name: str,
    *,
    basis: Basis = Basis.VERIFIED_SEMANTIC,
    state_hint: str = "evidence_found",
    path: str = "server/guard.py",
    **attributes: object,
) -> Fact:
    ev = cite(
        record("job_code_graph_index", "code_graph_facts", "guard", f"ent:mit:{name}", at=span(path, 10)),
        basis,
        "mitigation.fixture",
    )
    attrs = {"state_hint": state_hint, "path": path, **attributes}
    return Fact(FactKind.MITIGATION_HINT, {"name": name}, name, basis, (ev,), attrs)


def test_new_interactions_and_element_stride_templates_enumerate_cleanly() -> None:
    srv = process("api", roots=("api/",))
    db = hint_fact(FactKind.DATA_STORE, "orders-db", basis=Basis.OBSERVED_SYNTAX, store_type="sql", path="api/db.py")
    assembly = built(
        srv,
        db,
        site(Interaction.HTTP_REQUEST_HANDLE, "api/http.py", 10),
        site(Interaction.RPC_HANDLE, "api/rpc.py", 20),
        site(Interaction.NETWORK_SEND, "api/egress.py", 30),
        site(Interaction.AUTH_VERIFY, "api/auth.py", 40),
        site(Interaction.SECRET_READ, "api/secret.py", 50),
        site(Interaction.DESERIALIZE, "api/serde.py", 60),
        site(Interaction.DATASTORE_QUERY, "api/db.py", 70),
        site(Interaction.FILE_WRITE, "api/audit.py", 80),
    )

    with_elements, _ = enumerate_threats(assembly, reference(), LIMITS, emit_element_stride_threats=True)
    flow_only, _ = enumerate_threats(assembly, reference(), LIMITS, emit_element_stride_threats=False)

    flow_template_ids = {t.template_id for t in flow_only}
    assert {
        "http-request-caller-identity",
        "rpc-caller-authentication",
        "network-send-confidentiality",
        "auth-verify-credential-spoofing",
        "secret-read-material-disclosure",
        "deserialize-gadget-execution",
    } <= flow_template_ids

    elem_threats = [t for t in with_elements if not t.flow_ids]
    elem_template_ids = {t.template_id for t in elem_threats}
    assert {
        "process-identity-spoofing",
        "process-boundary-elevation",
        "datastore-at-rest-confidentiality",
        "datastore-query-parameterization",
        "file-write-path-and-content",
        "external-entity-actor-repudiation",
    } <= elem_template_ids
    for et in elem_threats:
        assert et.id == element_id("threat", {"element": et.element_ids[0], "template": et.template_id})
        assert et.boundary_ids


def test_mitigation_evaluation_covers_all_states_and_ignores_declared_positive_claims() -> None:
    srv = process("server", roots=("server/",))
    assembly = built(
        srv,
        site(Interaction.HTTP_REQUEST_HANDLE, "server/http.py", 10),
        site(Interaction.AUTH_VERIFY, "server/auth.py", 20),
        site(Interaction.DESERIALIZE, "server/serde.py", 30),
        site(Interaction.ARGUMENT_READ, "server/cli.py", 40),
    )

    hints = (
        # Declared-only positive claim on ARGUMENT_READ: MUST be ignored and fall back to NOT_FOUND_IN_EVIDENCE.
        _mitigation_fact(
            "declared-cli-sanitization",
            basis=Basis.DECLARED,
            state_hint="evidence_found",
            path="server/cli.py",
            interaction_hints=["argument_read"],
            control_id="ASVS-V5.1",
        ),
        # Verified positive mitigation on HTTP spoofing -> EVIDENCE_FOUND.
        _mitigation_fact(
            "verified-jwt-middleware",
            basis=Basis.VERIFIED_SEMANTIC,
            state_hint="evidence_found",
            path="server/http.py",
            stride_hints=["spoofing"],
            interaction_hints=["http_request_handle"],
            control_id="ASVS-V2.1",
        ),
        # Both positive and gap hints on AUTH_VERIFY -> PARTIALLY_MITIGATED.
        _mitigation_fact(
            "auth-rate-limit-present",
            basis=Basis.VERIFIED_SEMANTIC,
            state_hint="evidence_found",
            path="server/auth.py",
            interaction_hints=["auth_verify"],
            control_id="ASVS-V2.2",
        ),
        _mitigation_fact(
            "auth-lockout-bypass-gap",
            basis=Basis.VERIFIED_SEMANTIC,
            state_hint="gap_identified",
            path="server/auth.py",
            interaction_hints=["auth_verify"],
            control_id="ASVS-V2.2-GAP",
        ),
        # Gap-only hint on DESERIALIZE -> GAP_IDENTIFIED.
        _mitigation_fact(
            "unsafe-pickle-loads",
            basis=Basis.VERIFIED_SEMANTIC,
            state_hint="gap_identified",
            path="server/serde.py",
            interaction_hints=["deserialize"],
            control_id="CWE-502-GAP",
        ),
    )

    threats, _ = enumerate_threats(assembly, reference(), LIMITS, mitigation_facts=hints)
    states = {t.mitigation.state for t in threats}
    assert states == {
        MitigationState.EVIDENCE_FOUND,
        MitigationState.PARTIALLY_MITIGATED,
        MitigationState.GAP_IDENTIFIED,
        MitigationState.NOT_FOUND_IN_EVIDENCE,
    }

    # Prove Basis.DECLARED never yielded EVIDENCE_FOUND or PARTIALLY_MITIGATED on argument_read threats.
    arg_flow = next(f for f in assembly.flows if f.interaction is Interaction.ARGUMENT_READ)
    arg_threats = [t for t in threats if t.flow_ids == (arg_flow.id,)]
    assert arg_threats and all(
        t.mitigation.state is MitigationState.NOT_FOUND_IN_EVIDENCE and t.mitigation.evidence == ()
        for t in arg_threats
    )

    http_spoof = next(t for t in threats if t.template_id == "http-request-caller-identity")
    assert http_spoof.mitigation.state is MitigationState.EVIDENCE_FOUND
    assert http_spoof.mitigation.evidence and "ASVS-V2.1" in [
        c["control_id"] for c in http_spoof.related_controls
    ]

    from appsec_review.threat_model.threats import bind_boundary_controls
    bound_assembly = bind_boundary_controls(assembly, hints, LIMITS)
    http_flow = next(f for f in bound_assembly.flows if f.interaction is Interaction.HTTP_REQUEST_HANDLE)
    assert "boundary_controls" in http_flow.attributes
    assert any(c.get("control_id") == "ASVS-V2.1" for c in http_flow.attributes["boundary_controls"])
    assert http_flow.attributes["control_state"] in {
        "evidence_found",
        "partially_mitigated",
        "gap_identified",
        "not_found_in_evidence",
    }


def test_priority_scoring_rich_linkages_and_end_to_end_document_validation() -> None:
    srv = process("api", roots=("api/",))
    db = hint_fact(FactKind.DATA_STORE, "vault-db", basis=Basis.OBSERVED_SYNTAX, store_type="secret", path="api/vault.py")
    raw = built(
        srv,
        db,
        site(Interaction.HTTP_REQUEST_HANDLE, "api/http.py", 12),
        site(Interaction.AUTH_VERIFY, "api/auth.py", 24),
        site(Interaction.SECRET_READ, "api/vault.py", 36),
        site(Interaction.DESERIALIZE, "api/serde.py", 48),
        site(Interaction.ARGUMENT_READ, "api/cli.py", 5),
    )
    decomposed = assign_pieces(raw, reference(), LIMITS)

    hints = (
        _mitigation_fact(
            "deser-gap",
            basis=Basis.VERIFIED_SEMANTIC,
            state_hint="gap_identified",
            path="api/serde.py",
            interaction_hints=["deserialize"],
        ),
        _mitigation_fact(
            "cli-hardened",
            basis=Basis.VERIFIED_SEMANTIC,
            state_hint="evidence_found",
            path="api/cli.py",
            interaction_hints=["argument_read"],
        ),
    )
    threats, threat_gaps = enumerate_threats(decomposed, reference(), LIMITS, mitigation_facts=hints)
    linked_asm, linked_threats, link_gaps = link_piece_threats(decomposed, threats, LIMITS)

    priorities = {t.priority for t in linked_threats}
    assert priorities == {
        ThreatPriority.PRIORITY_1_IMMEDIATE,
        ThreatPriority.PRIORITY_2_ELEVATED,
        ThreatPriority.PRIORITY_3_STANDARD,
        ThreatPriority.PRIORITY_4_BACKGROUND,
    }
    assert any(t.asset_ids for t in linked_threats)
    assert any(t.role_ids for t in linked_threats)
    assert any(t.assumption_ids for t in linked_threats)
    assert all(t.piece_ids for t in linked_threats)
    assert all(t.precondition and t.impact_summary for t in linked_threats)

    origin = Origin("run-threats", "attempt-1", "snap-1", dict(reference().sha256s))
    docs = build_documents(
        origin, linked_asm, linked_threats, (), [*linked_asm.gaps, *threat_gaps, *link_gaps],
    )
    validate_documents(plain(docs.dfd), plain(docs.threat_model), plain(docs.evidence), plain(docs.result))
