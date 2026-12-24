"""A failing input that depends on what an outside function answered: who is asked, and what the answer does."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.inference import ModelRequest, ProviderError
from appsec_review.jobs.job_lean_determination import decide
from appsec_review.lean.determination.counterexample import SearchResult
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import ScriptedAnswer
from appsec_review.lean.determination.vocabulary import CheckAnswer
from tests.unit.job_lean_determination.run import (
    Given, Ran, Writer, edited, fails, finding, native, passes, proves, run, target,
)
from tests.unit.job_lean_determination.test_rounds import given
from tests.unit.job_lean_statement_check.scene import SOURCE, says

ATOI = ScriptedAnswer("atoi", ("text at p: 12",), "2147483647", ())
STRLEN = ScriptedAnswer("strlen", ("text at p: 12",), "70000", ("nothing",))
CONFIRMED, REFUTED = ("confirmed", None), ("refuted", None)
NOT_SUPPORTED = ("undecided", "outside_answer_not_supported")


def agents(answer: Callable[[str], Any] = lambda _: "yes") -> Writer:
    """The proof writer and the checking agent. ``answer`` gets the name of the outside function."""
    def say(task: Any) -> Any:
        if "check" not in task:
            return proves()
        said = answer(next(name for name in ("atoi", "strlen", "unrelated") if name in str(task)))
        return said if isinstance(said, Exception) else says(said, "The manual says so.", None)
    return Writer(say)


def relies_on(*answers: ScriptedAnswer, **changes: Any) -> Callable[[Any, FrozenProposition], SearchResult]:
    """A search that finds a failing input, on which outside functions gave these answers."""
    return lambda _, statement: fails(statement, replace(native(), scripted=answers), **changes)


def asked(done: Ran) -> list[ModelRequest]:
    return [row for row in done.writer.requests if "check" in row.summary]


def test_with_a_yes_the_failure_counts(tmp_path: Path) -> None:
    done = run(tmp_path, given(target()), agents(), searched=relies_on(ATOI, STRLEN))
    assert done.decided == {"V-1": CONFIRMED}
    first, second = done.row().steps[1:]
    assert (first.kind.value, first.result.value, first.cost.model_calls) == ("outside_answer", "found", 1)
    assert first.detail == f"{ATOI.answer_id}: yes: The manual says so." and second.detail.startswith("strlen:")
    assert done.results["V-1"].cost == done.row().item.cost and done.row().item.cost.model_calls == 2
    assert {row.subject_id for row in done.outside_answers} == {ATOI.answer_id, STRLEN.answer_id}
    assert {row.ref for row in done.outside_answers} == {*done.items.outside_answers} and done.unit["outside_answers"] == 2


def test_the_checking_agent_is_asked_without_the_finding(tmp_path: Path) -> None:
    """It gets instructions of its own, and nothing about the claim, the contract or who chose the answer."""
    done = run(tmp_path, given(target()), agents(), searched=relies_on(ATOI))
    request, = asked(done)
    text, (row,) = str(request.summary), done.given.claims
    assert request.role == "lean_statement_checker" and "The answer: 2147483647" in text
    for hidden in (row.claim_id, row.source_finding_id, row.statement, "one past", "counterexample", "assumption"):
        assert hidden not in text, hidden
    check, = done.outside_answers
    assert check.claim is None and check.checker.name != check.author.name == "counterexample-search"
    assert done.saved("**/outside-answers/01/asked.json") and done.saved("**/outside-answers/01/answered.json")


@pytest.mark.parametrize("answer", [CheckAnswer.NO, CheckAnswer.CANNOT_TELL])
def test_without_a_yes_nothing_is_confirmed_and_the_next_run_does_not_ask_again(tmp_path: Path, answer: CheckAnswer) -> None:
    before = run(tmp_path, given(target()), agents(lambda _: answer.value), searched=relies_on(ATOI))
    assert before.decided == {"V-1": NOT_SUPPORTED} and before.results["V-1"].undecided_subject == ATOI.answer_id
    assert before.steps()[1:] == [("outside_answer", "not_found")]
    now = run(tmp_path, given(edited(before.given.target, "parse")), agents(), name="run-2", previous=[before.as_round()],
              searched=relies_on(ATOI))
    assert now.used("search") == ["V-1"] and now.decided == {"V-1": NOT_SUPPORTED}
    assert not asked(now) and not now.outside_answers


def test_a_question_that_fails_leaves_only_its_claims_open_and_is_asked_again_later(tmp_path: Path) -> None:
    place = target()
    three = Given.of(place, *(finding(place, number, statement=f"Issue {number}.") for number in (1, 2, 3)))
    before = run(tmp_path, three, agents(lambda _: ProviderError("the model is down")),
                 searched=lambda row, statement: passes(statement) if row.claim_id == "V-3" else relies_on(ATOI)(row, statement))
    assert before.decided == {"V-1": ("undecided", "tool_failure"), "V-2": ("undecided", "tool_failure"), "V-3": REFUTED}
    assert "the model is down" in before.results["V-1"].explanation and "atoi" in before.results["V-2"].explanation
    assert len(asked(before)) == 3, "one question with the configured number of tries"
    assert before.unit["gaps"] and not before.outside_answers
    now = run(tmp_path, three, agents(), name="run-2", previous=[before.as_round()], searched=relies_on(ATOI))
    assert {now.decided["V-1"], now.decided["V-2"]} == {CONFIRMED} and len(asked(now)) == 1


def test_a_no_to_one_answer_counts_even_if_the_question_about_another_fails(tmp_path: Path) -> None:
    done = run(tmp_path, given(target()), agents(lambda name: "no" if name == "strlen" else ProviderError("down")),
               searched=relies_on(ATOI, STRLEN))
    assert done.decided == {"V-1": NOT_SUPPORTED}


def test_two_claims_share_one_question(tmp_path: Path) -> None:
    place = target()
    done = run(tmp_path, Given.of(place, finding(place), finding(place, 2, statement="Another one.")), agents(),
               searched=relies_on(ATOI))
    assert done.decided == {"V-1": CONFIRMED, "V-2": CONFIRMED} and len(asked(done)) == 1


@pytest.mark.parametrize("answers, run_with, reason", [
    ({}, native(), None),
    ({}, replace(native(reproduced=False), scripted=(ATOI,)), "counterexample_not_reproduced"),
    ({"limits": CheckAnswer.NO}, replace(native(), scripted=(ATOI,)), "input_limits_not_accepted"),
], ids=["nothing was scripted", "the code did not fail", "the input may be impossible"])
def test_nobody_is_asked_when_the_answer_could_not_matter(tmp_path: Path, answers: Any, run_with: Any,
                                                          reason: str | None) -> None:
    place = target()
    done = run(tmp_path, Given.of(place, finding(place), **answers), agents(),
               searched=lambda _, statement: fails(statement, run_with))
    assert not asked(done)
    assert done.decided == {"V-1": ("undecided", reason) if reason else CONFIRMED}


def test_after_the_end_of_its_time_the_job_asks_nobody(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]

    def searched(row: Any, statement: FrozenProposition) -> SearchResult:
        now[0] = float("inf")
        return relies_on(ATOI)(row, statement)

    monkeypatch.setattr(decide, "time", SimpleNamespace(monotonic=lambda: now[0]))
    done = run(tmp_path, given(target()), agents(), searched=searched)
    assert done.decided == {"V-1": ("undecided", "not_reached")} and not asked(done)
    assert "atoi" in done.results["V-1"].explanation


@pytest.mark.parametrize("source, shown", [(SOURCE, True), (SOURCE.replace("unrelated", "unrelatet"), False)],
                         ids=["as compiled", "changed since"])
def test_a_function_of_the_target_is_shown_if_its_source_is_the_compiled_one(tmp_path: Path, source: str,
                                                                            shown: bool) -> None:
    done = run(tmp_path, given(target()), agents(), searched=relies_on(replace(ATOI, symbol="unrelated")), source=source)
    text = str(asked(done)[0].summary)
    assert done.decided == {"V-1": CONFIRMED}
    assert (SOURCE.split("\n")[12] in text) is shown and ("its source is not shown" in text) is not shown
