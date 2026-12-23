"""How the job and the command ask which kinds of failure a finding reports, and what they publish."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.inference import ModelResult, ProviderError
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_statement_check.job import UNIT_ID, _items_digest
from appsec_review.jobs.job_lean_statement_check.records import QuestionResult, QuestionRow
from appsec_review.lean.determination.claims import Claim, HistoryLead
from appsec_review.lean.determination.finding_words import FindingWords
from appsec_review.lean.determination.identity import Agent, Cost
from appsec_review.lean.determination.statement_check import FINDING, StatementCheck, failure_check
from appsec_review.lean.determination.vocabulary import CheckSubject, ClaimSourceKind, Disposition, FailureClass
from tests.unit.job_lean_statement_check.scene import (
    Model,
    another_model,
    failure_reader,
    finding,
    names,
    says,
    target,
)
from tests.unit.job_lean_statement_check.test_job import FINDINGS, Ran, command, earlier_round, inputs, run
from tests.unit.lean_determination.examples import freeze, sha

BOUNDS, LEAK = FailureClass.OUT_OF_BOUNDS, FailureClass.RESOURCE_NOT_RELEASED


def unnamed(number: int, **changes: Any) -> Claim:
    """A finding whose rule says nothing about the kind of failure, so that two agents have to name it."""
    return finding(number, **{"cwe": None, "hint": None, **changes})


def files(*claims: Claim) -> dict[Any, dict[str, Any]]:
    """The author named a kind for each finding without a rule."""
    statements = []
    for row in claims:
        statement = freeze(target(), row)
        if row.cwe is None:
            statement = freeze(target(), row, mapping=replace(statement.mapping, failure_classes=(BOUNDS,)))
        statements.append(statement)
    return inputs(statements, claims)


def naming(answer: ModelResult | Exception) -> Model:
    """Gives ``answer`` about the words of findings, and yes to every other question."""
    def choose(shown: Mapping[str, Any]) -> ModelResult | Exception:
        return answer if "finding" in shown else says()
    return Model(choose, about=None)


def about_words(done: Ran) -> list[QuestionRow]:
    return [row for record in done.items for row in record.questions if row.subject is CheckSubject.FAILURE_CLASS]


def named(done: Ran) -> list[StatementCheck]:
    return [row for row in done.checks if row.subject is CheckSubject.FAILURE_CLASS]


def said_before(row: Claim, *classes: FailureClass, said: str = "reply", reader: Agent | None = None) -> StatementCheck:
    return failure_check(FindingWords.of(row), reader or failure_reader().agent, classes, "The text says so.",
                         response_sha256=sha(said), cost=Cost(model_calls=1))


def test_only_a_finding_whose_author_had_to_name_kinds_is_asked_about(tmp_path: Path) -> None:
    lead = unnamed(1)
    done = run(tmp_path, files(lead, FINDINGS[1]), naming(names("wrong_value", "out_of_bounds")))
    [check], [question], words = named(done), about_words(done), FindingWords.of(lead)
    assert check.failure_classes == (BOUNDS, FailureClass.WRONG_VALUE)
    assert (check.checker, done.items[0].reader) == (failure_reader().agent,) * 2 != (done.items[0].checker,) * 2
    assert (question.subject_id, question.check, question.cost.model_calls) == (FINDING, check.ref, 1)
    assert done.documents(A.LEAN_STATEMENT_CHECK_REQUEST)[f"{words.identity_sha256}.json"] == words.to_dict()
    [item] = [row for row in done.items[0].items if row.current == check.ref]
    assert item.subject == f"failure_class:finding:{words.identity_sha256[:12]}"
    assert (done.unit["failures_named"], done.unit["yes"], done.unit["gaps"]) == (1, 4, [])


def test_findings_with_the_same_words_share_one_answer(tmp_path: Path) -> None:
    done = run(tmp_path, files(unnamed(1), unnamed(2), unnamed(3, statement="parse writes behind the packet.")),
               naming(names("out_of_bounds")))
    assert len(named(done)) == len(about_words(done)) == 2
    assert sum("finding" in row.summary for row in done.model.requests) == 2


def test_the_chosen_failure_is_shown_for_a_finding_without_a_text(tmp_path: Path) -> None:
    lead = HistoryLead(("a" * 40,), "A length check here was changed three times.", "churn", "1")
    row = unnamed(1, statement=None, source_kind=ClaimSourceKind.HISTORY, history=lead)
    done = run(tmp_path, files(row), naming(names("out_of_bounds")))
    [request] = [row.summary["finding"] for row in done.model.requests if "finding" in row.summary]
    assert request["description"] == "parse reads past the end of p"


def test_a_failed_call_is_a_gap_and_says_nothing_about_the_finding(tmp_path: Path) -> None:
    done = run(tmp_path, files(unnamed(1)), naming(ProviderError("down")))
    [gap], [question] = done.unit["gaps"], about_words(done)
    assert named(done) == [] and question.result is QuestionResult.FAILED
    assert gap["scope_id"].startswith("failure_class:finding:") and done.unit["yes"] == 3


def test_no_kinds_is_a_published_answer_and_no_gap(tmp_path: Path) -> None:
    done = run(tmp_path, files(unnamed(1)), naming(names(reason="It\u00a0reports no failure.")))
    [check] = named(done)
    assert (check.failure_classes, check.reason) == ((), "It reports no failure.")
    assert (done.unit["gaps"], done.unit["no"], done.unit["failures_named"]) == ([], 0, 1)


def test_every_standing_answer_of_earlier_rounds_is_published(tmp_path: Path) -> None:
    lead = unnamed(1)
    old = (said_before(lead, BOUNDS), said_before(lead, LEAK, said="another reply"))
    done = run(tmp_path, files(lead), naming(ProviderError("must not be asked")), previous=(earlier_round(old),))
    assert set(named(done)) == set(old) == {row for row in done.checks if row.ref in
                                            {question.check for question in about_words(done)}}
    [item] = [row for row in done.items[0].items if row.subject.startswith("failure_class")]
    assert item.disposition is Disposition.REUSED and done.unit["gaps"] == []


def test_answers_of_another_agent_or_about_other_words_do_not_stand(tmp_path: Path) -> None:
    lead = unnamed(1)
    old = (said_before(lead, LEAK, reader=another_model(failure_reader()).agent),
           said_before(unnamed(1, statement="load never closes the file."), LEAK))
    done = run(tmp_path, files(lead), naming(names("out_of_bounds")), previous=(earlier_round(old),))
    [check] = named(done)
    assert check.failure_classes == (BOUNDS,)
    [item] = [row for row in done.items[0].items if row.current == check.ref]
    assert (item.disposition, item.previous) == (Disposition.REGENERATED, old[0].ref)


def test_an_answer_of_the_checker_about_kinds_is_refused(tmp_path: Path) -> None:
    done = run(tmp_path, files(unnamed(1)), naming(names("out_of_bounds")))
    [path] = done.context.output_dir(A.LEAN_STATEMENT_CHECK_ROUND_ITEMS).glob("*.json")
    document = json.loads(path.read_bytes())
    document["reader"] = document["checker"]
    path.write_text(json.dumps(document))
    unit = {**done.unit, "sha256": _items_digest([document])}
    with pytest.raises(ValueError, match="not from the agent that is configured for it"):
        replace(done, result={**done.result, "outputs": {UNIT_ID: unit}}).check_output()


def test_the_command_asks_and_answers_the_same(tmp_path: Path) -> None:
    model = naming(names("out_of_bounds"))
    done = run(tmp_path, files(unnamed(1), FINDINGS[1]), model)
    report = command(done, tmp_path, model=model)
    written = (tmp_path / "command" / A.LEAN_STATEMENT_CHECK_REQUEST.name).glob("*.json")
    assert {row.name: json.loads(row.read_bytes()) for row in written} == done.documents(A.LEAN_STATEMENT_CHECK_REQUEST)
    [answer] = [row for row in report["answers"] if row["subject"] == "failure_class"]
    assert (answer["failure_classes"], report["reader"]["name"]) == (["out_of_bounds"], failure_reader().agent.name)
    assert answer["request_sha256"] == FindingWords.of(unnamed(1)).identity_sha256
