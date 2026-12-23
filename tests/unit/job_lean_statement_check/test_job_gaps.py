"""What the job reports when a question, a response or some of the source is missing."""
from __future__ import annotations

import argparse
from collections.abc import Mapping
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.inference import ModelResult, ProviderError
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_statement_check.records import QuestionResult
from appsec_review.jobs.job_lean_statement_check.settings import StatementCheckSettings
from appsec_review.lean.determination.vocabulary import CheckSubject
from appsec_review.lean.statement_check_cli import add_parser, check_statements
from tests.unit.job_lean_statement_check import scene, test_job
from tests.unit.job_lean_statement_check.scene import says
from tests.unit.job_lean_statement_check.test_job import FINDINGS, inputs, run
from tests.unit.lean_determination.examples import freeze


def test_a_statement_that_cannot_be_asked_about_is_reported_as_a_gap(tmp_path: Path) -> None:
    code = scene.target()
    done = run(tmp_path, inputs([freeze(code, FINDINGS[0]), freeze(code, scene.finding(3))]))
    (gap,) = done.unit["gaps"]
    assert (done.unit["terminal_status"], gap["scope_id"]) == ("COMPLETED_WITH_GAPS", "proposition:FINDING-3")
    checked = {row.subject_id for row in done.checks}
    assert "proposition:FINDING-1" in checked and "proposition:FINDING-3" not in checked
    assert [row.subject_id for row in done.items[0].questions if row.result is QuestionResult.NOT_ASKED] == [
        "proposition:FINDING-3"]


@pytest.mark.parametrize(("problem", "again"), [
    (ProviderError("not logged in"), True), (TimeoutError("no reply"), True), (says("perhaps"), False),
], ids=["provider-error", "timeout", "unreadable-answer"])
def test_only_a_job_that_never_reached_the_model_is_run_again(
        tmp_path: Path, problem: ModelResult | Exception, again: bool) -> None:
    done = run(tmp_path, inputs(), scene.Model(lambda _: problem))
    assert done.checks == () and len(done.unit["gaps"]) == 4
    assert {row["retryable"] for row in done.unit["gaps"]} == {again}


def test_an_answer_kept_from_an_earlier_round_is_enough_to_reuse_the_job(tmp_path: Path) -> None:
    first = run(tmp_path, inputs([freeze(scene.target(), FINDINGS[0])]))
    second = run(tmp_path, inputs(), scene.Model(lambda _: ProviderError("down")), name="run-2",
                 previous=(test_job.earlier_round(first.checks),))
    (gap,) = second.unit["gaps"]
    assert (gap["scope_id"], gap["retryable"]) == ("proposition:FINDING-2", False)


def test_an_answer_without_its_response_is_refused(tmp_path: Path) -> None:
    done = run(tmp_path, inputs())
    next(done.context.output_dir(A.LEAN_STATEMENT_CHECK_RESPONSE).glob("*.json")).unlink()
    with pytest.raises(ValueError, match="does not match its request and response"):
        done.check_output()


def test_the_job_and_the_command_leave_out_the_same_source(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    long = scene.SOURCE.replace("buffer[1] << 8;", "buffer[1] << 8; // " + "x" * 1200)
    monkeypatch.setattr(scene, "SOURCE", long)
    monkeypatch.setattr(test_job, "write_source", lambda root: scene.write_source(root, long))
    limit = {"max_source_characters": 1000}
    done = run(tmp_path, inputs(), **limit)
    options = ["--source", str(tmp_path / "source"), "--output", str(tmp_path / "command"), "--requests-only"]
    for name, artifact in (("claims", A.LEAN_CLAIM_SET), ("contract", A.LEAN_COMPONENT_CONTRACT),
                           ("manifest", A.LEAN_MODEL_MANIFEST), ("inventory", A.LEAN_SNAPSHOT_INVENTORY),
                           ("statement", A.LEAN_FROZEN_PROPOSITION)):
        for row in done.context.inputs(artifact):
            options += [f"--{name}", str(row.path)]
    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers())
    settings = SimpleNamespace(job=lambda _: SimpleNamespace(typed_settings=StatementCheckSettings.from_mapping(limit)))
    check_statements(parser.parse_args(["lean", "check-statement", *options]), lambda: settings)
    by_command = {row.name: json.loads(row.read_bytes())
                  for row in (tmp_path / "command" / A.LEAN_STATEMENT_CHECK_REQUEST.name).glob("*.json")}
    assert any("read_u16" in json.dumps(row["omitted"]) for row in by_command.values())
    assert done.documents(A.LEAN_STATEMENT_CHECK_REQUEST) == by_command


def test_an_assumption_whose_kind_stays_open_is_named_apart_from_the_assumption_itself(tmp_path: Path) -> None:
    def choose(request: Mapping[str, Any]) -> ModelResult | Exception:
        return ProviderError("down") if request["subject"] == CheckSubject.ASSUMPTION_KIND.value else says()

    done = run(tmp_path, inputs(), scene.Model(choose))
    (gap,) = done.unit["gaps"]
    assert gap["scope_id"] == "assumption_kind:caller-length" and gap["scope_id"] in gap["reason"]
    assert ("caller-length", CheckSubject.ASSUMPTION) in {(row.subject_id, row.subject) for row in done.checks}
