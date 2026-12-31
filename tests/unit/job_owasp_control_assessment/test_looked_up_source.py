"""The reviewer gets the source the assessor looked up, and nothing the assessor said about it."""
from __future__ import annotations

from dataclasses import replace
import errno
import json
import os
import sys

import pytest

from appsec_review.inference import ModelResult
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.owasp_workbench import assessment, evidence
from appsec_review.owasp_workbench.batching import _slice_package_obligations, assemble, estimate_tokens, plan_parts, trim
from appsec_review.owasp_workbench.looked_up import DID_NOT_FIT, with_gaps, with_looked_up
from appsec_review.retrieval.source_resolution import SourceUnreadable, read_source_bytes
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, SQL, assessment_package, unknown_turn,
)

HELPER = "def clean_name(name):\n    return name.replace(\"'\", '')\n"
REVIEWER = {**PROFILE, "model": "another"}
SAID = "ASSESSOR-OPINION-7"


@pytest.fixture
def case(accepted, settings):
    boundary = accepted({"app.py": SQL, "helper.py": HELPER, "large.py": "value = 1  # filler text\n" * 60})
    first, *others = boundary.files
    package = assessment_package(boundary.resolver.materialize(first.identity, component_id="api"))
    package["expansion_identities"] += [item.identity for item in others]
    return boundary, package, replace(settings, cannot_verify_review_share=1.0)


def request_for(boundary, path, last):
    item = next(item for item in boundary.files if item.path == path)
    location = boundary.entities[item.identity]["location"]
    return {"source_identity": item.identity, "locator": {
        "kind": "source", "path": path, "file_sha256": location["file_sha256"], "lines": [1, last],
        "source_custody": location.get("producer_location")}}


def assess(case, tmp_path, calls, *, reads=(("helper.py", 2),)):
    boundary, package, limits = case

    def infer(request, **_):
        calls.append(request)
        if request.role == "control_assessor" and not request.transcript:
            return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve",
                                "requests": [request_for(boundary, *read) for read in reads]})
        turn = unknown_turn(request)
        for item in turn["results"][0]["obligations"]:
            item["rationale"] = SAID
            item["evidence_requests"] = [SAID]
        return ModelResult(turn)

    return assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package], settings=limits,
        worker_profile=PROFILE, reviewer_profile=REVIEWER, resolver=boundary.resolver, infer=infer)


def reviews(calls):
    return [request for request in calls if request.role == "independent_reviewer"]


def test_the_review_holds_the_looked_up_source_and_nothing_of_the_assessor(case, tmp_path):
    calls = []
    assess(case, tmp_path, calls)
    review, = reviews(calls)
    sent = json.dumps([review.task_input, review.transcript])
    assert "def clean_name" in sent
    assert SAID not in sent and not review.transcript


def test_on_the_wire_the_looked_up_source_is_context_and_decides_nothing(case, tmp_path):
    calls = []
    assess(case, tmp_path, calls)
    sent = encode_request_for_wire(reviews(calls)[0])[0].task_input
    alias, = [name for name, record in sent["evidence"].items() if "def clean_name" in record.get("excerpt", "")]
    question, = sent["packages"][0]["proof_obligations"]
    assert alias in question["context_only_evidence_ids"] and alias not in question["decisive_evidence_ids"]


def test_a_reused_answer_gives_the_reviewer_the_same_request(case, tmp_path):
    first, second = [], []
    assess(case, tmp_path, first)
    receipts = tmp_path / "data/indexes/owasp/receipts"
    for path in receipts.rglob("*.json"):
        if json.loads(path.read_text(encoding="utf-8"))["attempts"][0]["requested_model"] == REVIEWER["model"]:
            path.unlink()
    assess(case, tmp_path, second)
    assert {request.role for request in second} == {"independent_reviewer"}
    assert reviews(second)[0].task_input == reviews(first)[0].task_input


def test_looked_up_source_has_a_share_of_the_input_and_goes_first_when_room_is_short(case, tmp_path):
    boundary, package, limits = case
    asked = next(item for item in package["proof_obligations"] if item["supported"])
    question, name = asked["obligation_id"], (asked.get("subject") or {}).get("name") or asked["obligation_id"]
    lookups = [{"component_id": "api", "obligation_ids": [question], **request_for(boundary, *read)}
               for read in (("large.py", 60), ("helper.py", 2))]

    def given(limit):
        chosen, = with_looked_up([package], lookups, resolver=boundary.resolver, max_lines=limits.max_source_lines,
                                 max_input_tokens=limit, wire=False)
        return chosen

    def paths(chosen):
        return [record["reference"]["locator"]["path"] for record in chosen["evidence_references"]]

    assert paths(given(40_000)) == ["app.py", "large.py", "helper.py"]
    assert paths(given(3_750)) == ["app.py", "helper.py"]
    assert paths(given(100)) == ["app.py"] and paths(package) == ["app.py"]
    assert not any(DID_NOT_FIT in text for text in given(40_000).get("limitations", []))
    assert f"{DID_NOT_FIT}: large.py lines 1-60, for {name}" in given(3_750)["limitations"]
    lookups.append({"component_id": "api", "obligation_ids": [question], "context": {
        "kind": "macro", "name": "KEEP_LINE", "further_definitions": 0, "definitions": [], "primary_evidence_ids": [
            package["evidence_references"][0]["evidence_id"]]}})
    small = given(100)
    left_out = [f"{DID_NOT_FIT}: {place}, for {name}" for place in (
        "large.py lines 1-60", "helper.py lines 1-2", "macro KEEP_LINE")]
    assert not small.get("call_context") and small["limitations"][-3:] == left_out
    assert with_gaps({"row_gaps": {"other": ["b"]}}, [small])["row_gaps"] == {
        "other": ["b"], small["row_id"]: left_out}
    kept = _slice_package_obligations(given(40_000), package["proof_obligations"])
    assert paths(kept) == ["app.py", "large.py", "helper.py"]
    view = assemble([kept])
    size = estimate_tokens(view)
    trimmed, tiers, after = trim(view, estimate=estimate_tokens, budget=size - 1, before=size,
                                 tiers=("looked_up_source", "uncited_evidence"))
    assert tiers == ["looked_up_source"] and after < size and len(trimmed["evidence"]) == 1


def two_questions(package):
    """The package with one more question, about its second piece of evidence."""
    asked = next(item for item in package["proof_obligations"] if item["supported"])
    return {**package, "proof_obligations": [
        {**asked, "obligation_id": question, "evidence_ids": [identity], "subject": {"name": question}}
        for question, identity in (("first", asked["evidence_ids"][0]), ("second", "other"))]}


def test_the_looked_up_source_of_one_question_takes_no_room_of_another(case):
    boundary, package, limits = case
    package = two_questions(package)
    lookups = [{"component_id": "api", "obligation_ids": [question], **request_for(boundary, *read)}
               for question, read in (("first", ("large.py", 60)), ("second", ("large.py", 59)))]

    def given(limit):
        return with_looked_up([package], lookups, resolver=boundary.resolver, max_lines=limits.max_source_lines,
                              max_input_tokens=limit, wire=False)[0]

    def lines(chosen):
        return [record["reference"]["locator"]["lines"] for record in chosen["evidence_references"]
                if record["reference"]["locator"]["path"] == "large.py"]

    size = next(limit for limit in range(1_000, 60_000, 250) if lines(given(limit)))
    chosen = given(size + 250)
    assert len(lines(chosen)) == 1  # the longer one holds the lines of the other
    assert not any(DID_NOT_FIT in text for text in chosen.get("limitations", []))
    for item in chosen["proof_obligations"]:
        assert lines(_slice_package_obligations(chosen, [item])) == [[1, 60]]


def test_a_question_keeps_evidence_of_another_one_that_was_looked_up_for_it(case):
    boundary, package, limits = case
    package = two_questions(package)
    held = package["evidence_references"][0]
    lookups = [{"component_id": "api", "obligation_ids": ["first", "second"],
                "source_identity": held["reference"]["source_identity"], "locator": held["reference"]["locator"]}]
    chosen, = with_looked_up([package], lookups, resolver=boundary.resolver, max_lines=limits.max_source_lines,
                             max_input_tokens=40_000, wire=False)
    assert chosen["evidence_references"] == package["evidence_references"]
    second = _slice_package_obligations(chosen, chosen["proof_obligations"][1:])
    assert held["evidence_id"] in {record["evidence_id"] for record in second["evidence_references"]}
    small, = with_looked_up([package], lookups, resolver=boundary.resolver, max_lines=limits.max_source_lines,
                            max_input_tokens=9, wire=False)
    assert small["limitations"][-1].endswith("for second")


@pytest.mark.parametrize("most", [None, 2])
def test_questions_are_asked_apart_before_their_looked_up_source_is_left_out(case, most):
    boundary, package, limits = case
    package = two_questions(package)
    lookups = [{"component_id": "api", "obligation_ids": [question], **request_for(boundary, path, last)}
               for question, path, last in (("first", "large.py", 60), ("second", "helper.py", 2))]
    chosen, = with_looked_up([package], lookups, resolver=boundary.resolver, max_lines=limits.max_source_lines,
                             max_input_tokens=100_000, wire=False)
    budget = estimate_tokens(assemble([chosen])) - 1
    parts = plan_parts([chosen], estimate=estimate_tokens, budget=budget, max_supported_obligations=most)
    assert len(parts) == 2 and all(part.dispatch and not part.gaps for part in parts)
    assert [any(record.get("looked_up") for record in part.view["evidence"].values()) for part in parts] == [True, True]


@pytest.mark.parametrize("plan, most", [(plan_parts, None), (assessment._plan_packed_parts, 2)])
def test_a_smaller_part_is_split_too_before_its_looked_up_source_is_left_out(case, plan, most):
    boundary, package, limits = case
    package = two_questions(package)
    package["proof_obligations"] = [
        {**item, "obligation_id": name, "evidence_ids": [f"of {name}"]}
        for item, name in zip([*package["proof_obligations"], *package["proof_obligations"]], "abcd")]
    lookups = [{"component_id": "api", "obligation_ids": [question], **request_for(boundary, path, last)}
               for question, path, last in (
                   ("c", "large.py", 15), ("d", "large.py", 30), ("a", "large.py", 60), ("b", "helper.py", 2))]
    chosen, = with_looked_up([package], lookups, resolver=boundary.resolver, max_lines=limits.max_source_lines,
                             max_input_tokens=100_000, wire=False)
    pair = assemble([_slice_package_obligations(chosen, chosen["proof_obligations"][:2])])
    budget = estimate_tokens(pair) * 5 // 4 - 10  # just too small for the two questions together
    parts = plan([chosen], estimate=estimate_tokens, budget=budget, max_supported_obligations=most)
    assert all(part.dispatch and not part.gaps for part in parts)
    assert sum(record.get("looked_up", False) for part in parts for record in part.view["evidence"].values()) == 4


def test_the_share_of_a_question_counts_all_its_source_and_the_same_source_one_time(case):
    boundary, package, limits = case
    package = two_questions(package)
    first, second, wide = (request_for(boundary, "large.py", last) for last in (30, 31, 32))
    lookup = {"component_id": "api", "obligation_ids": ["first"]}

    def given(limit, *places):
        chosen, = with_looked_up([package], [{**lookup, **place} for place in places], resolver=boundary.resolver,
                                 max_lines=limits.max_source_lines, max_input_tokens=limit, wire=False)
        return [record["reference"]["locator"]["lines"][1] for record in chosen["evidence_references"][1:]]

    room = next(limit for limit in range(300, 60_000, 30) if given(limit, first))
    assert given(room, first, first) == [30] and given(room, first, second) == [30]
    assert given(2 * room + 120, first, first, second, wide) == [30, 31]


def _link(path, to):
    path.unlink()
    path.symlink_to(to)


ODD_FILES = {
    "missing": (lambda path: path.unlink(), "unavailable"),
    "unreadable": (lambda path: path.chmod(0), "cannot be opened: Permission denied"),
    "link": (lambda path: _link(path, "app.py"), "symlink"),
    "link-loop": (lambda path: _link(path, path.name), "symlink"),
    "too-large": (lambda path: os.truncate(path, 16_777_217), "exceeds"),
}


@pytest.mark.parametrize("kind", ODD_FILES)
def test_an_odd_file_gets_a_named_answer_and_the_assessment_goes_on(case, tmp_path, monkeypatch, kind):
    """With the real reader and real files; the case otherwise reads from memory."""
    if kind == "unreadable" and os.geteuid() == 0:
        pytest.skip("root reads every file")
    boundary, target, calls = case[0], tmp_path / "target", []
    for path, content in boundary.data.items():
        (target / path).parent.mkdir(parents=True, exist_ok=True)
        (target / path).write_bytes(content)
    monkeypatch.setattr(evidence, "read_source_bytes", read_source_bytes)
    spoil, named = ODD_FILES[kind]
    spoil(target / "helper.py")
    result = assess(case, tmp_path / "run", calls)
    told = json.dumps([request.transcript for request in calls if request.role == "control_assessor"])
    assert named in told and len(reviews(calls)) == 1
    assert result["terminal_state"] == "succeeded"


@pytest.mark.parametrize("asking, answers, whole", [
    ("_investigate_part", 1, True), ("with_looked_up", 2, True), ("_with_shared_room", 2, False)])
def test_a_fault_of_the_machine_is_not_a_source_that_cannot_be_read(case, tmp_path, monkeypatch, asking, answers, whole):
    """No further answer is paid for after it, and the reviewer isn't asked without the source."""
    boundary, package, limits = case
    case = boundary, package, replace(limits, whole_source_lookups=whole)
    resolver, calls, errors = boundary.resolver, [], []
    real = type(resolver).materialize

    def materialize(self, *args, **options):
        if errors and sys._getframe(1).f_code.co_name == asking:
            raise errors[0]
        return real(self, *args, **options)

    monkeypatch.setattr(type(resolver), "materialize", materialize)
    errors.append(OSError(errno.EMFILE, "too many open files"))
    with pytest.raises(OSError, match="too many open files"):
        assess(case, tmp_path / "fault", calls)
    assert len(calls) == answers and not reviews(calls)

    errors[:] = [SourceUnreadable("indexed source cannot be opened: refused")]
    calls.clear()
    assess(case, tmp_path / "refused", calls)
    assert len(reviews(calls)) == 1
