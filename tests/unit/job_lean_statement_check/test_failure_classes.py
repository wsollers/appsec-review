"""The question about the kinds of failure that a finding reports."""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
import json
from typing import Any

import pytest

from appsec_review.inference import ModelResult
from appsec_review.jobs.job_lean_statement_check.asking import Checker
from appsec_review.jobs.job_lean_statement_check.failure_classes import configured, name_failures
from appsec_review.jobs.job_lean_statement_check.settings import StatementCheckSettings
from appsec_review.lean.determination.claims import SourceLocation
from appsec_review.lean.determination.finding_words import FindingWords
from appsec_review.lean.determination.vocabulary import FailureClass

from tests.unit.job_lean_statement_check.scene import ROOT, Model, checker, finding, reply


def reader(**settings: Any) -> Checker:
    return configured(StatementCheckSettings.from_mapping(settings), ROOT)


def names(*classes: str) -> ModelResult:
    return reply({"schema": "appsec-review/failure-classes-answer/1", "reason": "The handle stays open.",
                  "failure_classes": list(classes)})


def replies(*rows: ModelResult) -> Model:
    left: Iterator[ModelResult] = iter(rows)
    return Model(lambda _: next(left), about="finding")


WORDS = FindingWords("Handle kept", "load returns early and never closes the file.")


def test_the_agent_sees_what_the_finding_says_and_nothing_else_about_it() -> None:
    claim = replace(finding(), cwe="CWE-772", property_class="resource_lifetime", locations=(
        SourceLocation("src/secret_place.cpp", 41, 43, None, "load_everything", None),))
    model = replies(names("resource_not_released"))
    named = name_failures(reader(), FindingWords.of(claim, "The author chose this."), subject_id="F-1", infer=model)
    assert named.classes == {FailureClass.RESOURCE_NOT_RELEASED} and named.problem is None
    [request] = model.requests
    assert request.summary["finding"] == {"title": claim.title, "description": claim.statement}
    shown = json.dumps(dict(request.summary)) + request.guidance
    for hidden in ("CWE-772", "resource_lifetime", "secret_place", "load_everything", "The author chose this",
                   claim.claim_id + '"', "template"):
        assert hidden not in shown
    assert not request.allowed_paths


def test_the_kinds_are_listed_by_name_so_that_their_order_says_nothing() -> None:
    listed = [row["failure_class"] for row in WORDS.to_dict()["choose_from"]]
    assert listed == sorted(FailureClass)


def test_the_chosen_failure_stands_in_only_for_a_finding_without_a_text() -> None:
    lead = replace(finding(), statement=None)
    assert FindingWords.of(lead, "load reads past the table.").description == "load reads past the table."
    with pytest.raises(ValueError, match="without a text"):
        FindingWords.of(lead)


def test_no_kinds_is_an_answer_and_differs_from_no_answer() -> None:
    assert name_failures(reader(), WORDS, subject_id="F-1", infer=replies(names())).classes == frozenset()
    twice = {"models": {"default": {}}, "retry": {"max_attempts": 2}}
    lost = name_failures(reader(**twice), WORDS, subject_id="F-1", infer=replies(names("leak"), names("leak")))
    assert lost.classes is None and lost.category == "model_output_invalid"
    assert lost.problem is not None and "'leak'" in lost.problem


def test_a_kind_that_is_not_listed_is_sent_back_once_more() -> None:
    model = replies(names("leak"), names("resource_not_released"))
    named = name_failures(reader(), WORDS, subject_id="F-1", infer=model)
    assert named.classes == {FailureClass.RESOURCE_NOT_RELEASED} and named.cost.model_calls == 2
    assert "leak" in str(model.requests[1].repair_errors)


def test_an_earlier_answer_counts_for_the_same_words_only() -> None:
    claim = finding()
    same = FindingWords.of(replace(claim, cwe="CWE-400", locations=()))
    assert same.identity_sha256 == FindingWords.of(claim).identity_sha256
    assert FindingWords.of(replace(claim, statement="load loops forever.")).identity_sha256 != same.identity_sha256
    assert reader().agent != checker().agent
