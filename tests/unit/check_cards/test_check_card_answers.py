from __future__ import annotations

import pytest

from appsec_review.check_cards.answers import (
    ANSWERS_SCHEMA, FirstReading, build_question, estimate, settle, settle_tools,
)
from appsec_review.check_cards.library import CheckCardError
from appsec_review.check_cards.selection import Settings, select
from tests.unit.check_cards.cards import LOG, card, item, library, place, tool

SHOWN = {"src/a.cpp": [(1, 40)]}
CITED = [{"path": "src/a.cpp", "lines": [12, 14]}]


@pytest.fixture
def question(tmp_path):
    book = library(tmp_path)
    chosen = select(book, [place("a")], settings=Settings(min_places_per_component=1))
    return build_question(book, chosen, FirstReading("a", "r1", ()), SHOWN)


def reply(*items, **rest) -> dict:
    return {"schema": ANSWERS_SCHEMA, "items": list(items), "anything_else": [], **rest}


def entry(outcome, name="copy.size", **rest) -> dict:
    return {"item": name, "outcome": outcome, "citations": CITED, "reason": "stated", **rest}


def first(question, *items, state="complete", **rest):
    return settle(question, reply(*items, **rest), state).answers[0]


def test_the_question_holds_every_due_item_once_and_needs_the_first_reading(tmp_path, question):
    assert question.items == ("copy.size", "copy.lifetime")
    assert all(question.text.count(f"[{name}]") == 1 for name in question.items)
    book = library(tmp_path)
    chosen = select(book, [place("a", reach="reachable")])
    with pytest.raises(CheckCardError, match="first reading"):
        build_question(book, chosen, None, SHOWN)
    with pytest.raises(CheckCardError, match="unknown place"):
        build_question(book, chosen, FirstReading("elsewhere", "r1", ()), SHOWN)


def test_a_reviewer_who_reads_without_cards_gets_no_question(tmp_path):
    book, spot = library(tmp_path), [place("a", reach="reachable")]
    with pytest.raises(CheckCardError, match="without cards"):
        build_question(book, select(book, spot), FirstReading("a", "club_outside_in_reviewer", ()), SHOWN)
    listed = Settings(reviewers_without_cards=("club_outside_in_reviewer", "second"))
    with pytest.raises(CheckCardError, match="without cards"):
        build_question(book, select(book, spot, settings=listed), FirstReading("a", "second", ()), SHOWN)


def test_the_question_does_not_depend_on_what_was_found_but_records_it(tmp_path, question):
    book = library(tmp_path)
    chosen = select(book, [place("a", reach="reachable")])
    other = build_question(book, chosen, FirstReading("a", "r1", ("an early finding",)), SHOWN)
    assert other.text == question.text and other.reading_sha256 != question.reading_sha256


def test_items_answered_elsewhere_are_not_asked_again(tmp_path):
    book = library(tmp_path)
    chosen = select(book, [place("a", reach="reachable")])
    reading = FirstReading("a", "r1", ())
    assert build_question(book, chosen, reading, SHOWN, answered={"copy.size"}).items == ("copy.lifetime",)
    assert build_question(book, chosen, reading, SHOWN, answered={"copy.size", "copy.lifetime"}) is None


@pytest.mark.parametrize("outcome", ["no_problem_found", "problem_found", "does_not_apply"])
def test_a_cited_answer_is_kept(question, outcome):
    answer = first(question, entry(outcome))
    assert (answer.outcome, answer.citations[0].lines, answer.detail) == (outcome, (12, 14), "stated")


@pytest.mark.parametrize("citations", [
    [], None, "12", [{"path": "src/b.cpp", "lines": [12, 14]}], [{"path": "src/a.cpp", "lines": [39, 41]}],
    [{"path": "src/a.cpp", "lines": [14, 12]}], [{"path": "src/a.cpp"}], ["src/a.cpp:12"],
], ids=["empty", "absent", "text", "other-file", "past-the-end", "reversed", "no-lines", "not-an-object"])
@pytest.mark.parametrize("outcome", ["no_problem_found", "problem_found", "does_not_apply"])
def test_an_answer_without_shown_lines_says_nothing_but_the_claim_is_kept(question, outcome, citations):
    answer = first(question, entry(outcome, citations=citations))
    assert (answer.outcome, answer.reason, answer.claimed) == ("could_not_tell", "no_valid_citation", outcome)


@pytest.mark.parametrize(("row", "outcome", "reason"), [
    (entry("could_not_tell", missing_fact="the callers"), "could_not_tell", "missing_fact"),
    (entry("could_not_tell"), "could_not_tell", "missing_fact_not_named"),
    (entry("does_not_apply", reason=" "), "could_not_tell", "no_reason_given"),
    (entry("safe"), "not_checked", "invalid_answer"),
    (entry("not_checked"), "not_checked", "invalid_answer"),
    (entry(None), "not_checked", "invalid_answer"),
    (entry(["problem_found"]), "not_checked", "invalid_answer"),
], ids=["fact-named", "fact-not-named", "no-reason", "own-word", "not-checked", "nothing", "a-list"])
def test_incomplete_answers_are_never_counted_as_checked(question, row, outcome, reason):
    answer = first(question, row)
    assert (answer.outcome, answer.reason) == (outcome, reason)


@pytest.mark.parametrize(("state", "reason"), [
    ("complete", "no_answer"), ("truncated", "truncated"), ("refused", "refusal"), ("failed", "failure"),
    ("budget", "budget"), ("limit", "limit")])
def test_an_absent_item_gets_the_reason_of_the_call_and_the_others_stay(question, state, reason):
    answers = settle(question, reply(entry("no_problem_found", "copy.lifetime")), state).answers
    assert [(answer.item, answer.outcome, answer.reason) for answer in answers] == [
        ("copy.size", "not_checked", reason), ("copy.lifetime", "no_problem_found", "")]


@pytest.mark.parametrize(("response", "state", "reason"), [
    (None, "refused", "refusal"), ("I cannot help", "complete", "invalid_answer"), ({}, "complete", "invalid_answer"),
    (reply(schema="other/1"), "complete", "invalid_answer"), (reply(items="all fine"), "complete", "no_answer"),
], ids=["refused", "prose", "empty", "wrong-schema", "wrong-items"])
def test_a_useless_response_still_settles_every_item(question, response, state, reason):
    settled = settle(question, response, state)
    assert [(answer.outcome, answer.reason) for answer in settled.answers] == [("not_checked", reason)] * 2


def test_two_answers_to_one_item_count_only_when_one_is_a_cited_problem(question):
    clean, problem = entry("no_problem_found"), entry("problem_found")
    for rows in ([clean, problem], [problem, clean]):
        assert first(question, *rows).outcome == "problem_found"
    assert first(question, clean, clean).reason == "answered_more_than_once"
    unclear = first(question, clean, entry("problem_found", citations=[]))
    assert (unclear.reason, unclear.detail) == ("answered_more_than_once", "no_problem_found, problem_found")


def test_other_concerns_and_answers_to_unasked_items_are_kept(question):
    settled = settle(question, reply(entry("problem_found", "copy.extra"), anything_else=[{"summary": "odd"}]))
    assert settled.anything_else == ({"summary": "odd"},) and settled.anything_else_answered
    assert settled.unmatched[0]["item"] == "copy.extra"
    silent = reply()
    del silent["anything_else"]
    assert not settle(question, silent).anything_else_answered


@pytest.mark.parametrize(("states", "outcome"), [
    (["PASS", "PASS"], "no_problem_found"), (["PASS", "FAIL"], "problem_found"), (["PASS", "UNKNOWN"], "could_not_tell"),
    (["NOT_APPLICABLE"], "does_not_apply"), ([], "not_checked")], ids=lambda value: "-".join(value) or "none"
    if isinstance(value, list) else value)
def test_a_tool_answers_for_the_component(tmp_path, states, outcome):
    book = library(tmp_path, card(items=[tool()]))
    rows = [{"check_id": "pe.nx_compat", "status": state, "scope": f"file{n}"} for n, state in enumerate(states)]
    other = [{"check_id": "pe.guard_cf", "status": "FAIL", "scope": "file"}]
    answer, = settle_tools(book, select(book, [place("a"), place("b")]), {"server": rows + other, "web": other})
    assert (answer.outcome, answer.source, len(answer.evidence)) == (outcome, "tool", len(states))


def test_the_estimate_counts_each_question_as_built(tmp_path):
    book = library(tmp_path, card(items=[item(), tool()]), card("log", cwes=["CWE-532"], applies_to=[LOG]))
    chosen = select(book, [place("a"), place("b", facts=[LOG]), place("c", LOG)], settings=Settings(1, 1))
    built = [build_question(book, chosen, FirstReading(name, "r", ()), {}) for name in "abc"]
    assert estimate(book, chosen) == {
        "questions": 3, "items": 6, "input_tokens": sum(entry.input_tokens for entry in built),
        "output_tokens": sum(entry.output_tokens for entry in built)}
    left = estimate(book, chosen, {"a": {"copy.size"}, "b": {"copy.size"}})
    assert (left["questions"], left["items"]) == (2, 6 - 2)
