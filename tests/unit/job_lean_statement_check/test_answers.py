"""How a question gets its one standing answer, and what happens when the model does not give one."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.inference import ModelTimeout, ProviderError
from appsec_review.jobs.job_lean_statement_check.answers import Answers, answer_all, attempt_of
from appsec_review.jobs.job_lean_statement_check.asking import Checker, ask
from appsec_review.jobs.job_lean_statement_check.questions import questions_about
from appsec_review.lean.determination.statement_check import CheckTask, StatementCheck
from appsec_review.lean.determination.vocabulary import CheckAnswer, CheckSubject
from tests.unit.job_lean_statement_check.scene import (
    Model, another_model, checker, code, failure_reader, finding, reply, says, target,
)
from tests.unit.lean_determination.examples import freeze


def tasks(root: Path, **changes: Any) -> tuple[CheckTask, ...]:
    """The question about one statement, then the two about the assumption it uses."""
    claim = finding(**changes)
    return questions_about(code(root), {claim.claim_id: claim}, [freeze(target(), claim)]).tasks


def answered(agent: Checker, asked: tuple[CheckTask, ...], earlier: tuple[StatementCheck, ...],
             model: Model) -> Answers:
    return answer_all(agent, failure_reader(), asked, earlier, nonce="order", parallel=2, on_reply=lambda _: None, infer=model)


def test_an_unreadable_answer_is_asked_for_again_and_both_calls_are_counted(tmp_path: Path) -> None:
    said = iter([reply({"answer": "maybe"}), says("cannot_tell")])
    model = Model(lambda _: next(said))
    found = ask(checker(), tasks(tmp_path)[0], infer=model)
    assert found.check is not None and found.check.answer is CheckAnswer.CANNOT_TELL
    assert (found.cost.model_calls, found.cost.input_tokens) == (2, 200)
    assert model.requests[1].repair_errors and not model.requests[0].repair_errors


def test_the_model_reads_every_source_line_with_its_real_number(tmp_path: Path) -> None:
    model, task = Model(lambda _: says()), tasks(tmp_path)[0]
    ask(checker(), task, infer=model)
    shown = [(row["path"], *line.split(": ", 1)) for row in model.requests[0].summary["check"]["excerpts"]
             for line in row["text"].split("\n")]
    assert len(shown) == sum(row.end_line - row.start_line + 1 for row in task.request.excerpts) > 1
    for path, number, text in shown:
        assert (tmp_path / path).read_text().split("\n")[int(number) - 1] == text


def test_a_reason_with_unusual_characters_is_still_recorded(tmp_path: Path) -> None:
    said = "Line\u00a07\r\nshows\u200b it."
    found = ask(checker(), tasks(tmp_path)[0], infer=Model(lambda _: says(reason=said)))
    assert found.check is not None and found.check.reason == "Line 7 \nshows? it."
    assert found.response is not None and found.response["answer"]["reason"] == said


@pytest.mark.parametrize("failure, category", [
    (ProviderError("down"), "provider_error"), (ModelTimeout("slow"), "timeout"),
    (reply({"answer": "maybe"}), "model_output_invalid"),
])
def test_a_question_without_a_readable_answer_stays_open(tmp_path: Path, failure: Any, category: str) -> None:
    found = ask(checker(), tasks(tmp_path)[0], infer=Model(lambda _: failure))
    assert found.check is None and found.category == category and found.problem
    assert found.cost.model_calls == checker().retry.max_attempts


def test_only_the_same_checker_keeps_an_earlier_answer(tmp_path: Path) -> None:
    asked, agent = tasks(tmp_path), checker()
    first = answered(agent, asked, (), Model(lambda _: says()))
    checks = tuple(row.check for row in first.replies if row.check is not None)
    again, changed = Model(lambda _: says()), Model(lambda _: says())
    assert len(checks) == 3
    assert len(answered(agent, asked, checks, again).kept) == 3 and again.requests == []
    assert answered(another_model(agent), asked, checks, changed).kept == () and len(changed.requests) == 3


def test_the_worse_of_two_earlier_answers_stands(tmp_path: Path) -> None:
    asked, agent = tasks(tmp_path)[:1], checker()
    rows = tuple(row for answer in ("no", "yes")
                 if (row := ask(agent, asked[0], infer=Model(lambda _, said=answer: says(said))).check) is not None)
    (kept,) = answered(agent, asked, rows, Model(lambda _: says())).kept
    assert kept.check.answer is CheckAnswer.NO


def test_a_rewritten_statement_is_a_new_try_until_the_finding_changes(tmp_path: Path) -> None:
    statement, *about_the_assumption = tasks(tmp_path)
    earlier = ask(checker(), statement, attempt=2, infer=Model(lambda _: says("no"))).check
    assert earlier is not None and statement.subject is CheckSubject.LEAN_STATEMENT
    rewritten = replace(statement, subject_sha256="f" * 64)
    other_finding, *_ = tasks(tmp_path, statement="parse reads two bytes past a short packet.")
    assert attempt_of(statement, [earlier]) == 2
    assert attempt_of(rewritten, [earlier]) == 3
    assert attempt_of(other_finding, [earlier]) == 1
    assert [attempt_of(row, [earlier]) for row in about_the_assumption] == [1, 1]


def test_tries_from_before_a_change_of_the_code_no_longer_count(tmp_path: Path) -> None:
    statement, *_ = tasks(tmp_path)
    third = ask(checker(), statement, attempt=3, infer=Model(lambda _: says("no"))).check
    assert third is not None
    restarted = replace(third, subject_sha256="e" * 64, attempt=1)
    assert attempt_of(replace(statement, subject_sha256="f" * 64), [third, restarted]) == 2


def test_the_caller_decides_whether_an_earlier_claim_was_the_same_finding(tmp_path: Path) -> None:
    (statement, *_), (reworded, *_) = tasks(tmp_path), tasks(tmp_path, statement="parse reads past a short packet.")
    earlier = ask(checker(), statement, infer=Model(lambda _: says("no"))).check
    assert earlier is not None
    assert attempt_of(replace(reworded, subject_sha256="f" * 64), [earlier], lambda *_: True) == 2
