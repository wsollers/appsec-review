"""The assessor's step, its saved record and the separate review step, over the compact wire form, in both flows."""
from __future__ import annotations

from dataclasses import replace
import json

import pytest

from appsec_review.config.owasp import ReviewFlow
from appsec_review.inference import ModelResult
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.assessment import ModelOutputError
from appsec_review.owasp_workbench.missing_source import READ_FIRST
from tests.unit.job_owasp_control_assessment.test_audit_assessment import BATCH, ROOT
from tests.unit.job_owasp_control_assessment.test_call_context import world  # noqa: F401

ASSESSOR = {"provider": "copilot-sdk", "model": "first-model", "reasoning": "low", "retries": 0,
            "timeout_seconds": 5, "max_input_tokens": 60_000, "max_output_tokens": 5_000}
REVIEWER = {**ASSESSOR, "model": "second-model"}
FLOWS = [ReviewFlow.DIRECT, ReviewFlow.STAGED]
STAGES = ["consider", "elaborate", "assess", "conclude"]
NA = "not_applicable"
SOURCES = {
    "src/run.c": "".join(f"void run{n}(const char *a) {{\n  check_line(a);\n  write_log(a);\n}}\n" for n in range(2)),
    "src/run.h": "static void flush_all(void) {\n  puts(\"flushed\");\n}\nvoid run0(const char *a);\n",
    "src/limits.h": "#pragma once\nenum { MAX_LINE = 80 };\n",
    "src/parts.cpp": "void check_line(const char *a) {\n  puts(a);\n}\nvoid write_log(const char *a) {\n  mask(a);\n}\n"
                     "void mask(const char *a) {\n  puts(\"masked\");\n}\n",
}


class Model:
    """Answers over the wire labels it was sent; ``judge(role, text, question)`` gives an outcome and a reason."""

    def __init__(self, judge, *, change=None):
        self.judge, self.change, self.sent = judge, change, []

    def __call__(self, request, **_):
        wire, codec = encode_request_for_wire(request)
        assert request.provider == "copilot-sdk" and wire is not request
        self.sent.append(wire)
        answer = self._answer(wire)
        if self.change:
            answer = self.change(wire, answer)
        return ModelResult(codec.reconstitute(answer))

    def _answer(self, wire):
        task, stage = wire.task_input, wire.task_input.get("review_stage")
        shape = {"schema": wire.schema, "action": stage or "final"}
        rows = [row["row_id"] for row in task["packages"]]
        if stage == "consider":
            return {**shape, "questions": dict.fromkeys(rows, f"question of the {wire.role}")}
        if stage == "elaborate":
            return {**shape, "criteria": dict.fromkeys(rows, f"criterion of the {wire.role}"), "requests": []}
        text = json.dumps([task, wire.transcript])
        said = {(row["row_id"], item["obligation_id"]): (*self.judge(wire.role, text, item), item)
                for row in task["packages"] for item in row["proof_obligations"]}
        if stage == "assess":
            return {**shape, "assessments": {row: {
                oid: {"outcome": outcome, "basis": reason, "evidence_ids": item["decisive_evidence_ids"][:1]}
                for (rid, oid), (outcome, reason, item) in said.items() if rid == row} for row in rows}}
        return {"schema": wire.schema, "action": "final", "results": [{"row_id": row, "obligations": [
            {"obligation_id": oid, "outcome": outcome, "rationale": reason,
             "supporting": item["decisive_evidence_ids"][:1] if outcome == NA else [], "contradictory": [],
             "assumptions": [], "evidence_requests": [], "hypotheses": [], "limitations": []}
            for (rid, oid), (outcome, reason, item) in said.items() if rid == row]} for row in rows]}

    def of(self, role):
        return [wire for wire in self.sent if wire.role == role]


@pytest.fixture
def steps(world, settings, tmp_path):  # noqa: F811
    item = world(SOURCES)
    for name, path, first in (("check_line", "src/parts.cpp", 1), ("write_log", "src/parts.cpp", 4),
                              ("mask", "src/parts.cpp", 7), ("flush_all", "src/run.h", 1)):
        item.merged.symbol(name, path, first, first + 2)
    for n in range(2):
        item.merged.symbol(f"run{n}", "src/run.c", 4 * n + 1, 4 * n + 4)
        for line, name in enumerate(("check_line", "write_log"), 2):
            item.merged.call(f"run{n}", name, "src/run.c", 4 * n + line, "qualified")
    package, _ = item.package("V16.2.1")
    package["proof_obligations"] = [
        entry for entry in package["proof_obligations"]
        if entry["supported"] and entry["subject"]["source_subject"]["name"].startswith("run")]
    assert len(package["proof_obligations"]) == 2

    def go(flow, model, **limits):
        """As the job does it: the review step reads the assessor's record back from disk."""
        run = dict(repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package],
                   resolver=item.resolver, infer=model, worker_profile=ASSESSOR, reviewer_profile=REVIEWER,
                   settings=replace(settings, review_flow=flow, cannot_verify_review_share=1.0, **limits))
        first = json.loads(json.dumps(assessment.run_batch(**run, independent=False)))
        assert not model.of("independent_reviewer")
        return first, assessment.run_batch(**run, worker_result=first["worker"])
    go.item = item
    return go


def excerpts(wire):
    return [record.get("excerpt", "") for record in (
        *wire.task_input.get("evidence", {}).values(),
        *(entry for item in wire.transcript for entry in item.get("evidence", ())))]


def undecided(role, text, question):
    return "cannot_verify", "What the entry holds is not established."


def missing(role, text, question):
    name = "mask" if role == "control_assessor" else "flush_all"
    return "cannot_verify", f"OPINION of the {role}: the body of {name}() is not in the evidence."


@pytest.mark.parametrize("flow", FLOWS)
def test_both_steps_get_the_called_functions_once_and_the_names_of_the_readable_files(steps, flow):
    model = Model(undecided)
    steps(flow, model)
    for role in ("control_assessor", "independent_reviewer"):
        sent = [wire for wire in model.of(role) if wire.task_input.get("review_stage") != "consider"]
        assert len(sent) == (1 if flow is ReviewFlow.DIRECT else 3)
        for wire in sent:
            for function in ("check_line", "write_log"):
                assert [f"void {function}" in text for text in excerpts(wire)].count(True) == 1
            listed = wire.task_input["expansion_paths"]
            readable = {listed[name] for name in wire.task_input["packages"][0]["expansion_identities"]}
            assert {"src/run.h", "src/parts.cpp"} <= readable


@pytest.mark.parametrize("flow", FLOWS)
def test_each_step_reads_what_its_answer_calls_missing_once_also_after_its_last_turn(steps, flow):
    model = Model(missing)
    first, second = steps(flow, model, max_turns=1 if flow is ReviewFlow.DIRECT else 4)
    assessor, reviewer = model.of("control_assessor"), model.of("independent_reviewer")
    for sent, body in ((assessor, "void mask"), (reviewer, "void flush_all")):
        if flow is ReviewFlow.STAGED:
            assert [wire.task_input["review_stage"] for wire in sent] == [*STAGES[:3], "assess", "conclude"]
            before, after = sent[2:4]
        else:
            before, after = sent
        assert body not in "\n".join(excerpts(before)) and body in "\n".join(excerpts(after))
        assert {"read_first": READ_FIRST} in after.transcript
        assert after.task_input["contract"]["last_round"]
    # The reviewer has the source the assessor looked up from the start, and none of its words.
    assert "void mask" in "\n".join(excerpts(reviewer[0] if flow is ReviewFlow.DIRECT else reviewer[1]))
    sent = json.dumps([[wire.task_input, wire.transcript] for wire in reviewer])
    assert "of the control_assessor" not in sent
    assert first["worker"]["retrieval_requests"] == second["independent_review"]["retrieval_requests"] == 1
    assert second["worker"]["status"] == second["independent_review"]["status"] == "succeeded"


@pytest.mark.parametrize("flow", FLOWS)
def test_each_step_gets_the_definitions_of_included_headers_that_its_answer_calls_missing(steps, flow):
    macro = {"kind": "macro", "name": "TRACE_LINE", "further_definitions": 0, "definitions": [
        {"path": "src/trace.h", "line": 3, "definition": "#define TRACE_LINE(x) keep(__FILE__, x)"}]}
    records = {file.path: file.identity for file in steps.item.fixture.files}
    used = {record["evidence_id"]: {"TRACE_LINE": ["k"]} for record in steps.item.evidence}
    steps.item.resolver.definitions = {"entries": {"k": macro}, "used": used, "behind": {},
                                       "files": [records["src/limits.h"]], "around": {"src/run.c": [0]}}
    said = {"control_assessor": "The value of MAX_LINE is not in the evidence.",
            "independent_reviewer": "The definition of TRACE_LINE was not supplied."}
    model = Model(lambda role, text, question: ("cannot_verify", said[role]))
    first, second = steps(flow, model)
    assessor, reviewer = model.of("control_assessor"), model.of("independent_reviewer")
    for sent, body in ((assessor, "MAX_LINE = 80"), (reviewer, "#define TRACE_LINE(x)")):
        notes = [[item for item in wire.transcript if "read_first" in item] for wire in sent]
        assert [len(note) for note in notes] == ([0, 1] if flow is ReviewFlow.DIRECT else [0, 0, 0, 1, 0])
        (note,), = (note for note in notes if note)
        entry, = note["definitions"]
        assert body in json.dumps(entry) and entry["asked"] == ["run0", "run1"]
        assert body not in json.dumps(sent[0].task_input) or sent is reviewer
    # The reviewer has the constant from the start, for both questions and without the assessor's words.
    given, = (entry for entry in reviewer[-1].task_input["packages"][0]["call_context"]["context"]
              if entry.get("path") == "src/limits.h")
    assert "MAX_LINE = 80" in given["text"] and len(given["primary_evidence_ids"]) == 2
    assert first["worker"]["retrieval_requests"] == second["independent_review"]["retrieval_requests"] == 0
    assert second["worker"]["status"] == second["independent_review"]["status"] == "succeeded"


@pytest.mark.parametrize("limits", [{"max_queries": 0}, {}], ids=["no-lookups-left", "nothing-named"])
def test_the_staged_flow_keeps_its_four_turns_when_nothing_can_be_read(steps, limits):
    model = Model(missing if limits else undecided)
    steps(ReviewFlow.STAGED, model, **limits)
    assert [wire.task_input["review_stage"] for wire in model.sent] == STAGES * 2


def test_the_staged_flow_concludes_from_the_first_assessment_when_the_second_fails(steps):
    def broken(wire, answer):
        if wire.task_input["review_stage"] == "assess" and any("read_first" in item for item in wire.transcript):
            raise ModelOutputError("no usable answer")
        return answer

    model = Model(missing, change=broken)
    _, result = steps(ReviewFlow.STAGED, model)
    for role in ("control_assessor", "independent_reviewer"):
        last = model.of(role)[-1]
        assert last.task_input["review_stage"] == "conclude"
        assert last.transcript[-1]["action"] == "assess" and not any("read_first" in item for item in last.transcript)
    assert result["worker"]["status"] == result["independent_review"]["status"] == "succeeded"


@pytest.mark.parametrize("obeys", [True, False])
@pytest.mark.parametrize("flow", FLOWS)
def test_the_last_turn_takes_only_verdicts_and_asks_for_them_once_more(steps, flow, obeys):
    def reads_on(wire, answer):
        if answer["action"] != "final" or obeys and wire.repair_errors:
            return answer
        label = wire.task_input["packages"][0]["expansion_identities"][0]
        return {"schema": wire.schema, "action": "retrieve", "requests": [{"source_identity": label, "locator": None}]}

    model = Model(undecided, change=reads_on)
    first, result = steps(flow, model, max_turns=1 if flow is ReviewFlow.DIRECT else 4)
    last, repair = [wire for wire in model.of("control_assessor") if wire.task_input["contract"].get("actions") == ["final"]]
    assert last.task_input["contract"]["last_round"] == assessment.LAST_ROUND
    assert repair.repair_errors == (assessment.VERDICT_REPAIR,)
    if obeys:
        assert result["worker"]["status"] == result["independent_review"]["status"] == "succeeded"
        assert first["terminal_state"] == "succeeded"
    else:
        assert first["worker"]["status"] == assessment.ROUND_LIMIT and first["terminal_state"] == "incomplete"
        assert not model.of("independent_reviewer") and result["terminal_state"] == "incomplete"


@pytest.mark.parametrize("reviewer, status", [(NA, NA), ("cannot_verify", "cannot_verify")])
@pytest.mark.parametrize("flow", FLOWS)
def test_does_not_apply_counts_only_when_the_review_step_says_so_too(steps, flow, reviewer, status):
    model = Model(lambda role, text, question: (
        NA if role == "control_assessor" else reviewer, "The function only forwards its argument."))
    first, result = steps(flow, model)
    row, = result["results"]
    assert first["results"][0]["status"] == "cannot_verify" and row["status"] == status
    assert not row["observations"] and not row["lead_eligible"]
