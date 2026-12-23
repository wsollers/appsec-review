"""Whether an input that a contract condition leaves out can arrive is asked with the finding in view."""
from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_statement_check.answers import attempt_of
from appsec_review.jobs.job_lean_statement_check.questions import Questions, questions_about
from appsec_review.lean.determination import dependencies
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.statement_check import CheckTask
from appsec_review.lean.determination.vocabulary import CheckSubject, Disposition, PropertyTemplate
from appsec_review.lean.statement_check_cli import add_parser, check_statements
from tests.unit.job_lean_statement_check import test_job
from tests.unit.job_lean_statement_check.scene import (
    BUFFER_SOURCE, SOURCE, Model, buffer_target, code, code_of, configuration, finding, says, shared_target, target,
)
from tests.unit.job_lean_statement_check.test_job import FINDINGS, Published, earlier_round, inputs, run
from tests.unit.lean_determination.examples import PATH, claim_set, freeze
from tests.unit.lean_determination.scenes import Scene

DUTY, ASKED = "caller-length", CheckSubject.REPORTED_INPUT


def reported(found: Questions) -> list[CheckTask]:
    return [row for row in found.tasks if row.subject is ASKED]


def shown(task: CheckTask) -> str:
    return "\n".join(row.text for row in task.request.excerpts)


def test_each_finding_that_disputes_a_condition_is_asked_about_with_what_can_call_the_function(tmp_path: Path) -> None:
    scene, claims = target(("parse",)), {row.claim_id: row for row in FINDINGS}
    statements = [freeze(scene, row, disputed=(DUTY,)) for row in FINDINGS]
    found = questions_about(code(tmp_path, called=("parse",)), claims, statements)
    assert found.unasked == () and [row.subject_id for row in reported(found)] == [DUTY, DUTY]
    for task, claim in zip(reported(found), FINDINGS):
        request = task.request
        assert request.finding is not None and (task.claim, request.finding.statement) == (claim.ref, claim.statement)
        assert [row.statement for row in request.conditions] == ["Callers pass the real buffer length."]
        assert "Called from outside the source: A packet from any host on the network." in request.reading
        assert "int serve(" in shown(task) and "int parse(" in shown(task) and "int unrelated(" not in shown(task)
    awaited = {(kind, name, digest) for row in statements
               for kind, name, digest in dependencies.questions(claims[row.claim.id], row, scene.state) if kind is ASKED}
    assert {(row.subject, row.subject_id, row.subject_sha256) for row in reported(found)} == awaited


def test_only_a_disputed_condition_is_asked_about_and_only_once_for_each_finding(tmp_path: Path) -> None:
    scene, claim = target(("parse",)), finding()
    first = freeze(scene, claim, disputed=(DUTY,))
    second = freeze(scene, claim, disputed=(DUTY,), proposition_id="second",
                    property=Property(PropertyTemplate.POSTCONDITION, ensures="result.toNat = 0"))
    held = code(tmp_path, called=("parse",))
    assert reported(questions_about(held, {claim.claim_id: claim}, [freeze(scene, claim)])) == []
    assert len(reported(questions_about(held, {claim.claim_id: claim}, [first, second]))) == 1


def test_the_request_does_not_say_who_disputes_the_condition_or_why(tmp_path: Path) -> None:
    scene, claim = target(("parse",)), finding(source_id="upstream-tool")
    frozen = freeze(scene, claim, disputed=(DUTY,))
    (task,) = reported(questions_about(code(tmp_path, called=("parse",)), {claim.claim_id: claim}, [frozen]))
    said = json.dumps(task.request.to_dict())
    hidden = (claim.claim_id, claim.source_finding_id, claim.source_id, claim.source_kind.value, frozen.proposition_id,
              frozen.mapping.rationale, DUTY, "DISPUTES", str(tmp_path))
    assert [text for text in hidden if text in said] == []
    assert task.request.formal_text is None and claim.title in said


def test_a_function_that_nothing_is_known_to_call_is_not_asked_about(tmp_path: Path) -> None:
    """Without a path to look at, no path would deliver the input, and that would look like a yes."""
    claim = finding()
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [freeze(target(), claim, disputed=(DUTY,))])
    (missing,) = found.unasked
    assert reported(found) == [] and "nothing is known to call parse" in missing.reason
    assert (missing.kind, missing.subject, missing.claim_id) == (ASKED, DUTY, claim.claim_id)


def test_a_place_that_the_finding_names_is_shown_wherever_it_is(tmp_path: Path) -> None:
    claim = replace(finding(), locations=(SourceLocation(PATH, 7, 7), SourceLocation(PATH, 13, 13)))
    frozen = freeze(target(("parse",)), claim, disputed=(DUTY,))
    (task,) = reported(questions_about(code(tmp_path, called=("parse",)), {claim.claim_id: claim}, [frozen]))
    assert "int unrelated(" in shown(task)


def test_a_condition_about_an_object_is_shown_with_what_can_change_the_object(tmp_path: Path) -> None:
    scene, claim = buffer_target(called=("parse",)), finding()
    found = questions_about(code_of(scene, tmp_path), {claim.claim_id: claim},
                            [freeze(scene, claim, disputed=("buffer-count",))])
    (task,) = reported(found)
    for part in ("int serve(", "Buffer::add()", "Buffer::drop()", "void fill("):
        assert part in shown(task)


def test_a_condition_that_another_contract_keeps_is_not_asked_about_without_that_contract(tmp_path: Path) -> None:
    scene, claim = replace(shared_target(), called=("parse",)), finding()
    found = questions_about(code_of(scene, tmp_path), {claim.claim_id: claim},
                            [freeze(scene, claim, disputed=("buffer-count",))])
    assert reported(found) == []
    assert "buffers" in next(row.reason for row in found.unasked if row.kind is ASKED)


def test_a_condition_about_a_library_is_asked_about_as_a_matter_of_its_documentation(tmp_path: Path) -> None:
    item, claim = "external:atoi", finding()
    scene = Scene.of(target=target(("parse",)), outside={"atoi": ("i32 (ptr)", "returns; ensures result.toInt ≥ 0")})
    (task,) = reported(questions_about(code_of(scene, tmp_path, SOURCE), {claim.claim_id: claim}, [
        scene.frozen(claim, disputed_assumption_ids=(item,))]))
    assert "documentation" in task.request.question and "every path" not in task.request.question
    assert [row.statement for row in task.request.conditions] == ["It does what its manual says."]


def published() -> Published:
    """What ``inputs`` publishes, with both findings disputing a condition of a function the network calls."""
    scene = target(("parse",))
    return {**inputs([freeze(scene, row, disputed=(DUTY,)) for row in FINDINGS]),
            A.LEAN_CLAIM_SET: {"lean-claim-set.json": claim_set(scene, *FINDINGS).to_dict()},
            A.LEAN_COMPONENT_CONTRACT: {"packet/component-contract.json": scene.contract.to_dict()},
            A.LEAN_MODEL_MANIFEST: {"packet/model-manifest.json": scene.manifest.to_dict()}}


def about_the_input(request: Mapping[str, Any]) -> bool:
    return bool(request["finding"]) and request["formal_text"] is None


def test_the_job_records_one_answer_for_each_finding(tmp_path: Path) -> None:
    done = run(tmp_path, published(), Model(lambda request: says(
        "no" if about_the_input(request) and "two bytes" in json.dumps(request["finding"]) else "yes")))
    answers = {row.claim.id: row for row in done.checks if row.subject is ASKED and row.claim is not None}
    assert {name: row.answer.value for name, row in answers.items()} == {"FINDING-1": "yes", "FINDING-2": "no"}
    assert done.unit["terminal_status"] == "SUCCEEDED"
    assert {f"reported_input:{DUTY}:{row.subject_sha256[:12]}" for row in answers.values()} == {
        row.subject for row in done.items[0].items if row.subject.startswith("reported_input:")}


def test_an_earlier_answer_is_only_used_for_the_finding_it_was_about(tmp_path: Path) -> None:
    first = run(tmp_path, published())
    second = run(tmp_path, published(), name="run-2", previous=(earlier_round(first.checks),))
    assert second.model.requests == [] and set(second.checks) == set(first.checks)
    assert {row.disposition for row in second.items[0].items} == {Disposition.REUSED}

    third = run(tmp_path, published(), name="run-3", previous=(earlier_round(first.checks),),
                models={"default": {"model": "another-model"}})
    known = {row.ref: row for row in first.checks}
    asked = [row for row in third.items[0].items if row.subject.startswith("reported_input:")]
    assert len(asked) == 2
    for row in asked:
        assert row.previous is not None and row.subject.endswith(known[row.previous].subject_sha256[:12])


def test_the_command_asks_what_the_job_asks_and_names_the_finding(tmp_path: Path) -> None:
    done = run(tmp_path, published())
    options = ["--source", str(tmp_path / "source"), "--output", str(tmp_path / "command")]
    for name, artifact in (("claims", A.LEAN_CLAIM_SET), ("inventory", A.LEAN_SNAPSHOT_INVENTORY),
                           ("contract", A.LEAN_COMPONENT_CONTRACT), ("manifest", A.LEAN_MODEL_MANIFEST),
                           ("statement", A.LEAN_FROZEN_PROPOSITION)):
        for row in done.context.inputs(artifact):
            options += [f"--{name}", str(row.path)]
    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers())
    report = check_statements(parser.parse_args(["lean", "check-statement", *options]), configuration,
                              infer=Model(lambda _: says()))
    by_command = {row.name: json.loads(row.read_bytes())
                  for row in (tmp_path / "command" / A.LEAN_STATEMENT_CHECK_REQUEST.name).glob("*.json")}
    assert by_command == done.documents(A.LEAN_STATEMENT_CHECK_REQUEST)
    assert sorted((row["id"], row["claim"]) for row in report["answers"] if row["subject"] == ASKED.value) == [
        (DUTY, "FINDING-1"), (DUTY, "FINDING-2")]
