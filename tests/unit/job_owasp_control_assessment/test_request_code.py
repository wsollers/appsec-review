"""Code that acts on what another machine sent is recognised and gets the access-control questions."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import c_subjects as c
from appsec_review.owasp_workbench import evidence as evidence_module
from appsec_review.owasp_workbench import request_code
from appsec_review.owasp_workbench.engine import build_finding_packages
from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.obligations import PROCEDURES

HANDLER = """void MoveBoxMsg::Execute(const PeerConnection& connection) const {
  User* user = FindUser(connection);
  if (!user) {
    return;
  }
  Box* box = FindBox(boxId);
  MoveItems(box, user, count);
}
"""


def phases(text: str) -> set[str]:
    return {phase for item in c.scan(text).functions for phase in item.apart_phases.get(c.REMOTE_REQUEST, ())}


@pytest.mark.parametrize("text, expected", [
    (HANDLER, {request_code.OBJECT, request_code.CLAIMED}),
    # The sender is not looked at, but the name says that somebody asked: this is what the question is for.
    ("void DeleteRequest::Handle(const PeerConnection&) {\n  DeleteRecord(recordId);\n}\n", {request_code.OBJECT}),
    ("Status Shop::HandleSell(ServerContext* context, const SellRequest* request, SellReply* reply) {\n"
     "  Ledger::AddFunds(context->user(), request->price());\n  return Status::OK;\n}\n", {request_code.CLAIMED}),
    # The sender names nothing here: ``EntityId`` is only a type.
    ("void LeaveRequest::Handle(const PeerConnection& connection) {\n"
     "  RemoveUser(static_cast<EntityId>(connection.user()));\n}\n", {request_code.OPERATION}),
    ("void UnlinkRequest::Handle(const PeerConnection& connection) {\n"
     "  RemoveLinks(connection.user(), RemovedLinkIDs);\n}\n", {request_code.OBJECT}),
    ("void Router::OnMessage(ClientSession& session, const Message& message) {\n"
     "  if (!session.ready()) return;\n  StartJob(session);\n}\n", {request_code.OPERATION}),
], ids=["message", "unnamed-sender", "service", "type-only", "list-of-ids", "router"])
def test_a_handler_of_any_transport_is_recognised_with_what_it_shows(text, expected) -> None:
    assert expected == phases(text)


@pytest.mark.parametrize("text", [
    # The receiving side of an answer or a notice does not decide what its sender may do.
    "void BoxMovedMsg::Execute(const PeerConnection& connection) const {\n  UNUSED(connection);\n  MoveItems(id, n);\n}\n",
    "void Client::OnMoveResponse(ServerSession& session, const Msg& m) {\n  SetState(session, m.id);\n}\n",
    # This program's own request, and what happens to it.
    "void Api::RequestPrice(HttpClient& client, PriceCallback callback) {\n  client.StartRequest(callback);\n}\n",
    # A sender, the transport itself, telemetry, and a function that changes nothing.
    "void SendMove(PeerConnection& connection, const MoveMsg& msg) {\n  connection.QueuePacket(msg);\n}\n",
    "void PeerConnection::OnPacket(Peer& peer, const Packet& packet) {\n  AddBytes(peer, packet.size);\n}\n",
    "void Telemetry::OnMessage(ClientSession& session, const Msg& msg) {\n  AddRow(session, msg.id);\n}\n",
    "int HandleSize(const PeerConnection& connection, const Msg& msg) {\n  return connection.size + msg.size;\n}\n",
], ids=["notice", "answer", "own-request", "callback", "transport", "telemetry", "reads-only"])
def test_code_that_decides_nothing_for_a_remote_sender_is_not_asked(text) -> None:
    assert phases(text) == set()


@pytest.mark.parametrize("name, kind", [
    ("Box::IsOwnedBy", 0), ("ValidateMove", 0), ("HasPermission", 0), ("GetOwner", 0),
    ("MoveItems", 1), ("Ledger::AddFunds", 1), ("LogError", None), ("GetName", None), ("size", None)])
def test_called_functions_are_told_apart_by_whether_they_check_or_change(name, kind) -> None:
    assert request_code.called_function(name) == kind


def _package(fixture, evidence, control_id, **bounds):
    rule = next(item for item in PROCEDURES if item.control == control_id and item.language == "c-cpp")
    identity = f"ASVS:5.0.0:{control_id}"
    row = {"row_id": "r", "target_id": fixture.scope.target_snapshot, "project_id": "project", "component_id": "api",
           "standard": "ASVS", "version": "5.0.0", "profile": "L2", "control_identity": identity,
           "control_id": control_id, "evidence_mode": "static_source", "required_tools": []}
    control = {"control_identity": identity, "family": "ASVS", "id": control_id, "version": "5.0.0",
               "title": "control", "text": rule.control_text}
    [package] = build_finding_packages(
        {"batch_id": "b", "row_ids": ["r"], "required_tools": []}, [row], [control],
        [{"component_id": "api", "roles": ["network"], "evidence": [],
          "source_support": {"languages": ["c-cpp"]}}], evidence, retrieval_manifest={}, assessment_mode="assessment",
        **bounds)
    return package


def test_handlers_reach_only_the_access_control_questions(accepted, settings) -> None:
    parser = "int parse_size(const char *text) {\n  char copy[8];\n  strcpy(copy, text);\n  return atoi(copy);\n}\n"
    plain = accepted({"src/size.cpp": parser}, languages={"src/size.cpp": "C++"})
    before, _ = component_evidence(plain.resolver, "api", plain.files, settings)
    assert _package(plain, before, "V8.3.1")["proof_obligations"][0]["supported"] is False

    both = accepted({"src/size.cpp": parser, "src/move.cpp": HANDLER},
                    languages={"src/size.cpp": "C++", "src/move.cpp": "C++"})
    after, _ = component_evidence(both.resolver, "api", both.files, settings)
    asked = [item["subject"]["source_subject"]["name"] for item in
             _package(both, after, "V8.3.1")["proof_obligations"] if item["supported"]]
    assert asked == ["MoveBoxMsg::Execute"]
    memory = _package(both, after, "V1.4.1")
    assert [item["source_subject"]["name"] for item in memory["evidence_references"]] == ["parse_size"]


def test_handlers_over_their_own_bounds_are_a_counted_gap(accepted, settings, monkeypatch) -> None:
    monkeypatch.setattr(evidence_module, "_MAX_APART_SUBJECTS", 5)
    files = {f"src/move{number}.cpp": HANDLER.replace("MoveBoxMsg", f"Move{number}Msg") for number in range(7)}
    fixture = accepted(files, languages=dict.fromkeys(files, "C++"))
    left_out: dict[str, int] = {}
    evidence, _ = component_evidence(fixture.resolver, "api", fixture.files, settings, omitted_by_kind=left_out)
    assert left_out == {c.REMOTE_REQUEST: 2}
    obligations = _package(fixture, evidence, "V8.3.1", max_subjects=1)["proof_obligations"]
    assert sum(item["supported"] for item in obligations) == 4
    assert "1 subjects omitted by max_subjects_per_control" in str(obligations[-1])
