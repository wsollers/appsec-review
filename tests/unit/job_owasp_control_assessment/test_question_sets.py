"""The question sets: declared message handlers, the code that does their work, and functions found late."""
from __future__ import annotations

import errno
import json

import pytest

from appsec_review.machine_faults import MachineFault
from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.obligations import PROCEDURES, subjects
from appsec_review.owasp_workbench.question_sets import handler_gap, question_sets, uncovered_handlers
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute

LIST = "MSG_TO_SERVER(BeginTradeMsg)\nMSG_TO_SERVER(EndTradeMsg)\nMSG_TO_SERVER(StopMsg)\nMSG_TO_SERVER(PingMsg)\n"
HANDLERS = """void BeginTradeMsg::Execute(const Link& link) const {
  AddOffer(link, itemCount);
}
void EndTradeMsg::Execute(const Link& link) const {
  Market::Settle(link);
}
void StopMsg::Execute(const Link& link) const {
  worker.Enqueue(Command::kStop, link);
}
void PingMsg::Execute(const Link& link) const {
  UNUSED(link);
}
"""
WORK = """void Market::Settle(const Link& link) {
  if (!Known(link)) {
    LOG_ERROR("unknown trader");
  }
  PayOut(link);
}
void Worker::Next(const Job& job) {
  switch (job.kind) {
  case Command::kStop:
    if (!job.ready) {
      LOG_ERROR("not ready");
    }
    StopAll(job);
  }
}
void Market::Unrelated(const Link& link) {
  if (!Known(link)) {
    LOG_ERROR("unknown trader");
  }
  PayOut(link);
}
"""
FILES = {"list.inl": LIST, "messages.cpp": HANDLERS, "work.cpp": WORK}
LANGUAGES = {path: "C++" for path in FILES}


def sets(accepted, settings, files=FILES, *, limit=None):
    boundary = accepted(files, languages={path: "C++" for path in files})
    evidence, _ = component_evidence(boundary.resolver, "api", boundary.files, settings)
    if limit:
        boundary.resolver.max_source_lines = limit
    return question_sets(boundary.resolver, boundary.files, None, evidence)


def asks(found) -> dict[str, dict[str, list[int]]]:
    return {item["question_set"]["function"]: item["question_set"]["asks"] for item in found.evidence
            if item["question_set"]["name"] == "messages"}


def test_every_declared_handler_is_known_and_asked_or_named(accepted, settings) -> None:
    found = sets(accepted, settings)
    assert [(item["function"], item["messages"], "reason" in item) for item in found.handlers] == [
        ("BeginTradeMsg::Execute", ["BeginTradeMsg"], False), ("EndTradeMsg::Execute", ["EndTradeMsg"], False),
        ("StopMsg::Execute", ["StopMsg"], False), ("PingMsg::Execute", ["PingMsg"], True)]
    asked = asks(found)
    assert asked["BeginTradeMsg::Execute"]["V2.2.1"] == [2] and "V2.3.1" in asked["EndTradeMsg::Execute"]
    begin = next(item for item in found.evidence if item["question_set"]["function"] == "BeginTradeMsg::Execute")
    assert begin["question_set"]["partner_messages"] == ["EndTradeMsg"]
    assert begin["question_set"]["list"] == {"path": "list.inl", "line": 1}
    assert begin["reference"]["locator"]["lines"] == [1, 3] and "AddOffer(link, itemCount)" in begin["excerpt"]


def test_an_inherited_handler_is_asked_and_places_without_a_certain_handler_are_named(accepted, settings) -> None:
    classes = """class TakeMsg {
 public:
  virtual void Execute(const Link& link) const;
};
class TakeOneMsg : public TakeMsg {
};
class LostMsg : public OtherLibraryMsg {
};
"""
    code = """void TakeMsg::Execute(const Link& link) const {
  RemoveCoins(link, coinAmount);
}
"""
    table = "void Hub::Start() {\n  handlers[OP_JUMP] = [this](Link& link) { Jump(link); };\n}\n"
    found = sets(accepted, settings, {
        **FILES, "list.inl": LIST + "MSG_TO_SERVER(TakeOneMsg)\nMSG_TO_SERVER(LostMsg)\n", "take.h": classes,
        "take.cpp": code, "hub.cpp": table})
    assert asks(found)["TakeMsg::Execute"]["V2.2.1"] == [2]
    assert next(item for item in found.handlers if item["function"] == "TakeMsg::Execute")["messages"] == ["TakeOneMsg"]
    lost, = (item for item in found.gaps if "LostMsg" in item)
    assert "no handler of its own" in lost and "may be inherited from OtherLibraryMsg" in lost
    assert any("OP_JUMP" in item and "hub.cpp" in item for item in found.gaps) and found.unsure == found.undefined == 1


def test_a_handler_is_not_asked_an_access_question_that_the_normal_questions_ask(accepted, settings) -> None:
    code = """void TakeItemMsg::Execute(const Connection& sender) const {
  storage.TransferItem(sender, itemId, itemCount);
}
"""
    files = {**FILES, "list.inl": LIST + "MSG_TO_SERVER(TakeItemMsg)\n", "take.cpp": code}
    boundary = accepted(files, languages={path: "C++" for path in files})
    evidence, _ = component_evidence(boundary.resolver, "api", boundary.files, settings)
    normal = question_sets(boundary.resolver, boundary.files, None, evidence)
    alone = question_sets(boundary.resolver, boundary.files, None, [])
    access = {"V8.2.1", "V8.2.2", "V8.3.1"}
    assert access & set(asks(alone)["TakeItemMsg::Execute"]) and not access & set(asks(normal)["TakeItemMsg::Execute"])
    assert "V2.2.1" in asks(normal)["TakeItemMsg::Execute"]


def test_an_ignored_problem_is_also_searched_in_called_code_and_where_queued_work_is_done(accepted, settings) -> None:
    found = sets(accepted, settings)
    asked = asks(found)
    assert asked["Market::Settle"] == {"V16.5.3": [2]} and asked["Worker::Next"] == {"V16.5.3": [10]}
    assert "Market::Unrelated" not in asked
    of = {item["question_set"]["function"]: item["question_set"] for item in found.evidence}
    assert of["Market::Settle"]["messages"] == ["EndTradeMsg"] and "queued_values" not in of["Market::Settle"]
    assert (of["Worker::Next"]["messages"], of["Worker::Next"]["queued_values"]) == (["StopMsg"], ["Command::kStop"])


def test_a_function_that_is_too_long_is_named_with_its_place(accepted, settings) -> None:
    found = sets(accepted, settings, limit=5)
    gap, = (item for item in found.gaps if "Worker::Next" in item)
    assert gap.startswith("not checked for ignored rule breaks: Worker::Next (work.cpp:7-15)") and "5 of max_source_lines" in gap
    long = {**FILES, "messages.cpp": HANDLERS.replace("  AddOffer", "  int a;\n  int b;\n  int c;\n  AddOffer")}
    handler = sets(accepted, settings, long, limit=5).handlers[0]
    assert handler["function"] == "BeginTradeMsg::Execute" and "the function has 6 lines" in handler["reason"]


def test_a_block_that_cannot_be_read_is_a_named_gap_and_a_late_function_gets_its_own_record(accepted, settings) -> None:
    copy = "void copy(char *out, const char *in) {\n  strcpy(out, in);\n}\n"
    found = sets(accepted, settings, {"late.cpp": "AREA(Items)\nnamespace items {\n" + copy + "}\n",
                                      "odd.cpp": "WHEN 3 + + {\n  run(out);\n}\n"})
    assert found.unread == [{"path": "odd.cpp", "lines": [[1, 3]]}]
    assert any(item.startswith("not checked: odd.cpp lines 1-3:") for item in found.gaps)
    late, = found.evidence
    assert late["question_set"] == {"name": "late-read"} and late["source_subject"]["name"] == "copy"
    assert late["reference"]["locator"]["lines"] == [3, 5]
    assert {rule.control for rule in PROCEDURES if subjects(rule, late)} == {"V1.4.1"}


@pytest.mark.parametrize("cause, stops", [(OSError(errno.EIO, "I/O error"), True), (KeyError("content"), False)],
                         ids=["disk", "content"])
def test_a_fault_of_the_machine_is_not_reported_as_a_file_that_cannot_be_read(accepted, settings, cause, stops) -> None:
    boundary = accepted(FILES, languages=LANGUAGES)
    evidence, _ = component_evidence(boundary.resolver, "api", boundary.files, settings)

    def fail(*_: object) -> None:
        raise ValueError("lookup failed") from cause

    boundary.resolver._source = fail
    if stops:
        with pytest.raises(MachineFault, match="I/O error"):
            question_sets(boundary.resolver, boundary.files, None, evidence)
    else:
        assert any("work.cpp can't be read" in gap for gap in question_sets(
            boundary.resolver, boundary.files, None, evidence).gaps)


def test_a_handler_without_an_asked_question_is_named() -> None:
    handler = {"path": "a.cpp", "lines": [1, 3], "function": "AMsg::Execute", "messages": ["AMsg"]}
    package = {"proof_obligations": [{"supported": True, "subject": {"locator": {"path": "a.cpp", "lines": [1, 3]}}}]}
    assert uncovered_handlers([handler], [package]) == []
    package["proof_obligations"][0]["supported"] = False
    left, = uncovered_handlers([handler], [package])
    assert handler_gap(left) == ("not checked: AMsg::Execute (a.cpp:1-3), handler of AMsg: the questions that fit it are not "
                                 "asked in this run")
    assert uncovered_handlers([{**handler, "reason": "too long"}], [])[0]["reason"] == "too long"


ODD = "WHEN 3 + + {\n  run(out);\n}\n"


@pytest.fixture
def server(tmp_path):
    return accepted_fixture(tmp_path, facets="native-network-service", extra_files={
        **{f"native/src/{path}": ("C++", text) for path, text in FILES.items()}, "native/src/odd.cpp": ("C++", ODD)})


def run(fixture, tmp_path, name, **changes):
    transport = ScriptedAssessment("cannot_verify")
    outputs = execute(fixture, transport, asvs_level=2, changes=changes)
    published = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text(
        encoding="utf-8"))
    # Without its receipts the next run has to send every request again.
    (fixture.run_root / "data/indexes/owasp").rename(tmp_path / f"{name}-receipts")
    (fixture.run_root / "jobs/job_owasp_control_assessment").rename(tmp_path / f"{name}-attempt")
    return outputs, transport, published


def sent(transport) -> list[str]:
    return sorted(json.dumps([call.role, call.task_input], sort_keys=True, default=str) for call in transport.calls)


def test_the_other_questions_stay_the_same_beside_the_ones_about_handlers(server, tmp_path) -> None:
    few = {"only_controls": ["V2.2.1", "V2.3.1", "V16.5.3", "V1.2.5"]}
    before, plain, _ = run(server, tmp_path, "without", handler_questions=False, network_first=False, **few)
    after, asked, _ = run(server, tmp_path, "with", handler_questions=True, network_first=True, **few)
    assert set(sent(plain)) < set(sent(asked))
    old, new = (outputs["batching.partition_work"]["work"]["batches"] for outputs in (before, after))
    assert [item["batch_id"] for item in new][:len(old)] == [item["batch_id"] for item in old]
    assert old and {item["question_set"] for item in new[len(old):]} == {"messages"}


def test_the_job_asks_about_the_handlers_and_publishes_what_it_did_not_ask(server, tmp_path) -> None:
    _, asked, published = run(server, tmp_path, "with")
    questions = {(package["control"]["id"], item["subject"]["name"]) for call in asked.calls
                 for package in call.task_input["packages"] for item in package["proof_obligations"] if item["supported"]}
    assert {("V2.2.1", "remote message in BeginTradeMsg::Execute"), ("V2.3.1", "remote message in EndTradeMsg::Execute"),
            ("V16.5.3", "rule break in Market::Settle"), ("V16.5.3", "rule break in Worker::Next")} <= questions
    coverage = published["coverage"]
    assert coverage["source_not_read"] == {"files": 1, "blocks": 1, "lines": 3}
    handlers = coverage["message_handlers"]
    assert (handlers["declared"], handlers["with_a_question"]) == (4, 3)
    assert [item["function"] for item in handlers["not_checked"]] == ["PingMsg::Execute"]
    gaps = json.dumps(published)
    assert "native/src/odd.cpp lines 1-3" in gaps and "in the reviewed builds it changes and calls nothing but a log" in gaps


def test_a_limit_on_the_questions_is_published_with_what_it_leaves_out(server, tmp_path) -> None:
    _, everything, full = run(server, tmp_path, "all")
    outputs, limited, published = run(server, tmp_path, "limited", max_questions=2)
    assert full["coverage"]["questions_asked"] > 2 == published["coverage"]["questions_asked"]
    left = sum(published["coverage"]["questions_beyond_limit"].values())
    assert left == full["coverage"]["questions_asked"] - 2 and full["coverage"]["questions_beyond_limit"] == {}
    assert len(limited.calls) < len(everything.calls)
    assert f"max_questions = 2 left out {left} questions" in json.dumps(outputs["batching.build_packages"]["gaps"])
    coverage = published["coverage"]
    not_asked = sum(sum(counts.values()) for counts in coverage["questions_not_asked_by_reason"].values())
    assert coverage["questions"] == (
        coverage["questions_asked"] + coverage["questions_in_batches_not_run"] + coverage["repeated_questions"]
        + coverage["questions_left_out_by_control_group"] + not_asked + left)
