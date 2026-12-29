from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.check_cards.answers import (
    ANSWERS_SCHEMA, OUTPUT_TOKENS_PER_ROW, BatchLimits, FirstReading, PlaceEvidence, Shown, build_questions, estimate,
    settle, settle_tools, unused_tool_rows,
)
from appsec_review.check_cards.library import CheckCardError
from appsec_review.check_cards.selection import BuiltFile, Settings, select
from tests.unit.check_cards.cards import LOG, card, item, library, place, tool

READER = "hypothesis_hunter"
SHOWN = (Shown("src/a.cpp", (1, 40)), Shown("src/b.cpp", (50, 60), "caller"), Shown("src/b.cpp", (70, 80)))
CITED = [{"path": "src/a.cpp", "lines": [12, 14]}]


def seen(name, reader=READER, shown=None, tokens=0, findings=()):
    return PlaceEvidence(FirstReading(name, reader, findings), shown or (Shown(f"src/{name}.cpp", (1, 40)),), tokens)


def ask(book, chosen, *names, **rest):
    return build_questions(book, chosen, {name: seen(name) for name in names}, **rest)[0]


@pytest.fixture
def question(tmp_path):
    book = library(tmp_path)
    chosen = select(book, [place("a", reach="reachable")])
    return build_questions(book, chosen, {"a": seen("a", shown=SHOWN)})[0][0]


def reply(*items, **rest) -> dict:
    return {"schema": ANSWERS_SCHEMA, "items": list(items), "anything_else": [{"place": "P1", "concerns": []}], **rest}


def entry(outcome, name="copy.size", **rest) -> dict:
    return {"place": "P1", "item": name, "outcome": outcome, "citations": CITED, "reason": "stated", **rest}


def first(question, *items, state="complete", **rest):
    return settle(question, reply(*items, **rest), state).answers[0]


def test_a_question_needs_the_first_reading_of_the_place(tmp_path):
    book = library(tmp_path)
    chosen = select(book, [place("a", reach="reachable")])
    with pytest.raises(CheckCardError, match="first reading"):
        build_questions(book, chosen, {"a": PlaceEvidence(None, SHOWN)})
    for name, reading in (("a", "elsewhere"), ("elsewhere", "elsewhere")):
        with pytest.raises(CheckCardError, match="no first reading of the place"):
            build_questions(book, chosen, {name: seen(reading)})


def test_a_reviewer_who_reads_without_cards_gets_no_question(tmp_path):
    book, spot = library(tmp_path), [place("a", reach="reachable")]
    listed = Settings(reviewers_without_cards=("club_outside_in_reviewer", "red_team_analyst"))
    for reader in listed.reviewers_without_cards:
        with pytest.raises(CheckCardError, match="without cards"):
            build_questions(book, select(book, spot, settings=listed), {"a": seen("a", reader)})


def test_an_unknown_role_is_an_error_and_never_a_card_reader(tmp_path):
    book, spot = library(tmp_path), [place("a", reach="reachable")]
    with pytest.raises(CheckCardError, match="unknown reviewer role 'club_outside_in_reveiwer'"):
        build_questions(book, select(book, spot), {"a": seen("a", "club_outside_in_reveiwer")})
    with pytest.raises(CheckCardError, match="unknown roles"):
        select(book, spot, settings=Settings(reviewers_without_cards=("club_outside_in_reviewer", "second")))


def test_the_text_does_not_depend_on_what_was_found(tmp_path, question):
    book = library(tmp_path)
    chosen = select(book, [place("a", reach="reachable")])
    other, = build_questions(book, chosen, {"a": seen("a", findings=("an early finding",))})[0]
    assert other.text == question.text
    assert other.parts["P1"].evidence.reading.sha256 != question.parts["P1"].evidence.reading.sha256


def test_items_answered_elsewhere_are_not_asked_again(tmp_path):
    book = library(tmp_path)
    chosen = select(book, [place("a", reach="reachable")])
    assert ask(book, chosen, "a", answered={"a": {"copy.size"}})[0].parts["P1"].items == ("copy.lifetime",)
    assert ask(book, chosen, "a", answered={"a": {"copy.size", "copy.lifetime"}}) == ()


# Several places in one question

def places(book, names="abc"):
    return select(book, [place(name, reach="reachable") for name in names])


def test_a_question_holds_each_item_once_and_answers_go_to_the_named_place(tmp_path):
    book = library(tmp_path)
    question, = ask(book, places(book), "a", "b", "c")
    assert question.text.count("[copy.size]") == 1 and "P2: src/b.cpp lines 10-19: copy.size, copy.lifetime" in question.text
    second = entry("problem_found", place="P2", citations=[{"path": "src/b.cpp", "lines": [12, 12]}])
    settled = settle(question, reply(second, entry("no_problem_found", place="P9"), {**second, "place": None}))
    assert {(answer.subject, answer.item): answer.outcome for answer in settled.answers} == {
        (name, item): "problem_found" if (name, item) == ("b", "copy.size") else "not_checked"
        for name in "abc" for item in ("copy.size", "copy.lifetime")}
    assert len(settled.unmatched) == 2 and settled.anything_else_missing == ("b", "c")


def test_a_cut_off_batch_keeps_what_arrived_and_names_the_rest(tmp_path):
    book = library(tmp_path)
    question, = ask(book, places(book), "a", "b", "c")
    settled = settle(question, {"schema": ANSWERS_SCHEMA, "items": [entry("no_problem_found")]}, "truncated")
    assert [(answer.subject, answer.outcome, answer.reason) for answer in settled.answers] == [
        ("a", "no_problem_found", ""), *(("a", "not_checked", "truncated"),),
        *[(name, "not_checked", "truncated") for name in "bbcc"]]
    assert settled.anything_else_missing == ("a", "b", "c")


def test_batches_fit_the_output_limit_with_its_margin_and_lose_nothing(tmp_path):
    book = library(tmp_path, card(items=[item(f"i{n}") for n in range(7)]))
    limits = BatchLimits(max_output_tokens=1000, output_margin=0.25)
    chosen = places(book, "abcdef")
    questions = ask(book, chosen, *"abcdef", limits=limits)
    assert limits.rows == 8 and len(questions) == 6
    assert all(question.output_tokens <= 750 for question in questions)
    tight = BatchLimits(max_output_tokens=600, output_margin=0.25)  # five rows: a place needs two questions
    parts = [part for question in ask(book, chosen, "a", limits=tight) for part in question.parts.values()]
    assert [len(part.items) for part in parts] == [4, 3]
    assert tuple(name for part in parts for name in part.items) == chosen.asked("a")


def test_batches_fit_the_input_limit_and_what_never_fits_is_named(tmp_path):
    book = library(tmp_path)
    chosen = places(book)
    whole, = ask(book, chosen, *"abc")
    split = ask(book, chosen, *"abc", limits=BatchLimits(max_input_tokens=whole.input_tokens - 1))
    assert [len(question.parts) for question in split] == [2, 1]
    assert len(ask(book, chosen, *"abc", limits=BatchLimits(max_places=1))) == 3
    questions, not_asked = build_questions(book, chosen, {"a": seen("a", tokens=30000), "b": seen("b", tokens=9000)})
    assert [list(question.parts.values())[0].location.id for question in questions] == ["b"]
    assert questions[0].input_tokens > 9000
    assert [(answer.subject, answer.outcome, answer.reason) for answer in not_asked] == [("a", "not_checked", "limit")] * 2


def test_a_question_holds_one_reviewer_and_one_language(tmp_path):
    book = library(tmp_path)
    chosen = select(book, [place("a", reach="reachable"), place("b", reach="reachable", language="c"),
                           place("c", reach="reachable")])
    questions, _ = build_questions(book, chosen, {"a": seen("a"), "b": seen("b"), "c": seen("c", "red_team_analyst")})
    assert sorted(part.location.id for question in questions for part in question.parts.values()) == ["a", "b", "c"]
    assert len(questions) == 3


# What an answer is worth

@pytest.mark.parametrize("outcome", ["no_problem_found", "problem_found", "does_not_apply"])
def test_a_cited_answer_is_kept(question, outcome):
    answer = first(question, entry(outcome))
    assert (answer.outcome, answer.citations[0].lines, answer.detail) == (outcome, (12, 14), "stated")
    assert answer.source_sha256 == "hash of a"


def test_a_citation_in_a_named_function_counts_and_names_it(question):
    answer = first(question, entry("no_problem_found", citations=[{"path": "src/b.cpp", "lines": [52, 53]}]))
    assert (answer.outcome, answer.citations[0].function) == ("no_problem_found", "caller")


@pytest.mark.parametrize("citations", [
    [], None, "12", [{"path": "src/c.cpp", "lines": [12, 14]}], [{"path": "src/a.cpp", "lines": [18, 41]}],
    [{"path": "src/a.cpp", "lines": [14, 12]}], [{"path": "src/a.cpp"}], ["src/a.cpp:12"],
    [{"path": "src/a.cpp", "lines": [1, 40]}], [{"path": "src/a.cpp", "lines": [30, 31]}],
    [{"path": "src/b.cpp", "lines": [72, 73]}], [{"path": "src/b.cpp", "lines": [50, 60]}],
    [*CITED, {"path": "src/c.cpp", "lines": [1, 2]}],
], ids=["empty", "absent", "text", "other-file", "past-the-end", "reversed", "no-lines", "not-an-object", "all-shown",
        "beside-the-place", "function-not-named", "whole-function", "one-of-two"])
@pytest.mark.parametrize("outcome", ["no_problem_found", "problem_found", "does_not_apply"])
def test_an_answer_with_a_wrong_citation_is_rejected_but_the_claim_is_kept(question, outcome, citations):
    answer = first(question, entry(outcome, citations=citations))
    assert (answer.outcome, answer.reason, answer.claimed) == ("not_checked", "citation_rejected", outcome)


@pytest.mark.parametrize(("row", "outcome", "reason"), [
    (entry("could_not_tell", missing_fact="the callers"), "could_not_tell", "missing_fact"),
    (entry("could_not_tell", reason="", missing_fact="the callers"), "could_not_tell", "missing_fact"),
    (entry("could_not_tell"), "could_not_tell", "missing_fact_not_named"),
    (entry("could_not_tell", reason=""), "not_checked", "no_reason_given"),
    (entry("does_not_apply", reason=" "), "not_checked", "no_reason_given"),
    (entry("no_problem_found", reason=""), "not_checked", "no_reason_given"),
    (entry("problem_found", reason=None), "not_checked", "no_reason_given"),
    (entry("safe"), "not_checked", "invalid_answer"),
    (entry("not_checked"), "not_checked", "invalid_answer"),
    (entry(None), "not_checked", "invalid_answer"),
    (entry(["problem_found"]), "not_checked", "invalid_answer"),
], ids=["fact-named", "only-the-fact", "fact-not-named", "nothing-said", "no-reason", "no-problem-no-reason",
        "problem-no-reason", "own-word", "not-checked", "nothing", "a-list"])
def test_incomplete_answers_are_never_counted_as_checked(question, row, outcome, reason):
    answer = first(question, row)
    assert (answer.outcome, answer.reason) == (outcome, reason)


@pytest.mark.parametrize(("state", "reason"), [("complete", "no_answer"), ("truncated", "truncated")])
def test_an_absent_item_gets_the_reason_of_the_call_and_the_others_stay(question, state, reason):
    answers = settle(question, reply(entry("no_problem_found", "copy.lifetime")), state).answers
    assert [(answer.item, answer.outcome, answer.reason) for answer in answers] == [
        ("copy.size", "not_checked", reason), ("copy.lifetime", "no_problem_found", "")]


@pytest.mark.parametrize(("state", "reason"), [
    ("refused", "refusal"), ("failed", "failure"), ("budget", "budget"), ("limit", "limit"), ("off", "turned_off")])
def test_a_call_that_did_not_answer_cannot_bring_answers(question, state, reason):
    settled = settle(question, reply(entry("no_problem_found")), state)
    assert [(answer.outcome, answer.reason) for answer in settled.answers] == [("not_checked", reason)] * 2
    assert len(settled.unmatched) == 2 and settled.anything_else_missing == ("a",)


@pytest.mark.parametrize(("response", "state", "reason"), [
    (None, "refused", "refusal"), ("I cannot help", "complete", "invalid_answer"), ({}, "complete", "invalid_answer"),
    (reply(schema="other/1"), "complete", "invalid_answer"), (reply(items="all fine"), "complete", "no_answer"),
], ids=["refused", "prose", "empty", "wrong-schema", "wrong-items"])
def test_a_useless_response_still_settles_every_item(question, response, state, reason):
    settled = settle(question, response, state)
    assert [(answer.outcome, answer.reason) for answer in settled.answers] == [("not_checked", reason)] * 2


def test_two_answers_to_one_item_count_only_when_one_is_a_cited_problem(question):
    fine, problem = entry("no_problem_found"), entry("problem_found")
    for rows in ([fine, problem], [problem, fine]):
        assert first(question, *rows).outcome == "problem_found"
    assert first(question, fine, fine).reason == "answered_more_than_once"
    unclear = first(question, fine, entry("problem_found", citations=[]))
    assert (unclear.reason, unclear.claimed) == ("answered_more_than_once", "problem_found")


def test_other_concerns_and_answers_to_unasked_items_are_kept(question):
    settled = settle(question, reply(entry("problem_found", "copy.extra"), anything_else=[
        {"place": "P1", "concerns": [{"summary": "odd"}]}]))
    assert settled.anything_else == {"a": ({"summary": "odd"},)} and settled.anything_else_missing == ()
    assert settled.unmatched[0]["item"] == "copy.extra"
    for rest in ({"anything_else": []}, {"anything_else": [{"place": "P1", "concerns": "none"}]}):
        assert settle(question, reply(**rest)).anything_else_missing == ("a",)


# Tools

PE = [BuiltFile("server", name, "pe", name) for name in ("one.exe", "two.dll")]


def results(*states, check="pe.nx_compat"):
    return [{"check_id": check, "status": state, "scope": file.name} for file, state in zip(PE, states)]


@pytest.mark.parametrize(("rows", "outcome", "reason"), [
    (results("PASS", "PASS"), "no_problem_found", ""), (results("PASS", "NOT_APPLICABLE"), "no_problem_found", ""),
    (results("PASS", "FAIL"), "problem_found", ""), (results("PASS", "UNKNOWN"), "could_not_tell", "tool_could_not_read"),
    (results("NOT_APPLICABLE", "NOT_APPLICABLE"), "does_not_apply", ""), ([], "not_checked", "tool_result_missing"),
    (results("PASS"), "not_checked", "tool_result_missing"), (results("FAIL"), "problem_found", ""),
    (results("PASS", "PASS", check="pe.guard_cf"), "not_checked", "tool_result_missing"),
], ids=["pass", "one-not-applicable", "fail", "unreadable", "not-applicable", "none", "one-file-missing",
        "fail-and-missing", "another-check"])
def test_a_tool_answers_only_when_every_built_file_has_its_checks(tmp_path, rows, outcome, reason):
    book = library(tmp_path, card(items=[tool()]))
    answer, = settle_tools(book, select(book, [place("a"), place("b")], built=PE), {"server": rows})
    assert (answer.outcome, answer.reason, answer.source) == (outcome, reason, "tool")


def test_a_tool_item_is_open_without_a_known_file_and_not_in_question_for_other_formats(tmp_path):
    book, elf = library(tmp_path, card(items=[tool(checks=["pe.nx_compat"])])), BuiltFile("web", "srv", "elf", "x")
    answers = settle_tools(book, select(book, [place("a")], built=[elf]), {})
    assert {answer.subject: (answer.outcome, answer.reason) for answer in answers} == {
        "component:server": ("not_checked", "tool_result_missing"), "component:web": ("does_not_apply", "")}
    with pytest.raises(CheckCardError, match="unknown file"):
        settle_tools(book, select(book, [place("a")]), {"server": results("PASS")})


# Cost

def test_the_estimate_counts_the_questions_as_built(tmp_path):
    book = library(tmp_path, card(items=[item(), tool()]), card("log", cwes=["CWE-532"], applies_to=[LOG]))
    chosen = select(book, [place("a"), place("b", facts=[LOG]), place("c", LOG)], settings=Settings(1, 1))
    built = build_questions(book, chosen, {name: seen(name, tokens=500) for name in "abc"})[0]
    whole = estimate(book, chosen, source_tokens=500)
    assert whole["input_tokens"] + whole["reread_tokens"] == sum(entry.input_tokens for entry in built)
    assert whole["output_tokens"] == sum(entry.output_tokens for entry in built) == (6 + 3) * OUTPUT_TOKENS_PER_ROW
    assert (whole["questions"], whole["items"], whole["reread_tokens"], whole["reasoning_tokens"]) == (1, 6, 1500, None)
    left = estimate(book, chosen, source_tokens=0, answered={"a": {"copy.size"}, "b": {"copy.size"}})
    assert (left["items"], left["reread_tokens"]) == (6 - 2, 0)
    twice = estimate(book, chosen, source_tokens=500, reviewers=2, reasoning_tokens=1000)
    assert (twice["output_tokens"], twice["reasoning_tokens"]) == (2 * whole["output_tokens"], 2000)


@pytest.mark.parametrize(("lines", "settings", "accepted"), [
    ([[5, 24]], {}, True), ([[5, 25]], {}, False), ([[2, 39]], {}, False), ([[1, 12], [13, 24]], {}, False),
    ([[5, 24], [6, 20]], {}, True), ([[2, 39]], {"cited_share_above": 40}, True), ([[1, 40]], {"cited_share_above": 40}, False),
    ([[2, 30]], {"max_cited_share": 0.8}, True)],
    ids=["half", "over-half", "nearly-all", "in-two-parts", "overlap", "short-source", "short-source-whole", "higher-share"])
def test_citing_most_of_the_shown_source_is_no_citation(tmp_path, lines, settings, accepted):
    book = library(tmp_path)
    chosen = select(book, [replace(place("a", reach="reachable"), lines=(1, 40))], settings=Settings(**settings))
    given = first(ask(book, chosen, "a")[0], entry("no_problem_found", citations=[
        {"path": "src/a.cpp", "lines": pair} for pair in lines]))
    assert (given.outcome, given.reason) == (("no_problem_found", "") if accepted else ("not_checked", "citation_rejected"))


def test_tool_rows_that_no_item_uses_are_ignored_and_counted(tmp_path):
    book = library(tmp_path, card(items=[tool()]))
    chosen, extra = select(book, [place("a")], built=PE), {"check_id": "pe.checksum", "status": "ODD", "scope": "elsewhere"}
    rows = {"server": [*results("PASS", "PASS"), extra, extra]}
    assert settle_tools(book, chosen, rows) == settle_tools(book, chosen, {"server": results("PASS", "PASS")})
    assert unused_tool_rows(book, rows) == {"pe.checksum": 2}
