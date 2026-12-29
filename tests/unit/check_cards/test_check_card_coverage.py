from __future__ import annotations

import json
import re
from dataclasses import replace

import pytest

from appsec_review.check_cards.answers import ANSWERS_SCHEMA, Answer, FirstReading, build_question, settle, settle_tools
from appsec_review.check_cards.coverage import build_coverage, render
from appsec_review.check_cards.library import CheckCardError
from appsec_review.check_cards.selection import Finding, Settings, select
from tests.unit.check_cards.cards import LOG, card, item, library, place, tool

LOGS = card("log", cwes=["CWE-532"], languages=["any"], applies_to=[LOG], items=[item("personal-data", controls=["V16.2.5"])])


def answer_all(book, chosen, outcome="no_problem_found", skip=()):
    out = []
    for location in chosen.locations:
        question = build_question(book, chosen, FirstReading(location.id, "r", ()), {location.path: [location.lines]})
        if question is None or location.id in skip:
            continue
        cited = [{"path": location.path, "lines": list(location.lines)}]
        out += settle(question, {"schema": ANSWERS_SCHEMA, "anything_else": [], "items": [
            {"item": name, "outcome": outcome, "citations": cited, "reason": "why"} for name in question.items]}).answers
    return out


@pytest.fixture
def case(tmp_path):
    book = library(tmp_path, card(items=[item(), item("lifetime", controls=["V1.4.3"]), tool()]), LOGS)
    spots = [place("a", reach="reachable"), place("b"), place("c", component="tool", reach="reachable"),
             place("l1", LOG), place("other", "tag:func:net:dns"), place("go", component="tool", language="go")]
    return book, select(book, spots, count_gaps={"server": ["2 files were not parsed"]})


def test_every_total_balances_and_silence_is_not_checked(case):
    book, chosen = case
    record = build_coverage(book, chosen, answer_all(book, chosen, skip={"a"}))
    assert record["total"]["due"] == len(chosen.due) == sum(record["total"]["outcomes"].values())
    for rows in (record["components"].values(), [entry for shown in record["cards"] for entry in shown["items"]],
                 record["controls"].values()):
        for row in rows:
            assert sum(row["outcomes"].values()) == row["due"]
            assert sum(row["not_checked_reasons"].values()) == row["outcomes"]["not_checked"]
            for name, value in row["outcomes"].items():
                if "components" in row:
                    assert sum(part["outcomes"][name] for part in row["components"].values()) == value
    assert record["total"]["not_checked_reasons"] == {
        "below_minimum_size": 1, "language_unsupported": 2, "no_answer": 4}
    assert record["controls"]["V1.4.1"]["components"]["server"]["outcomes"]["no_problem_found"] == 1


def test_what_was_left_out_shows_its_size_setting_and_incomplete_count(case):
    book, chosen = case
    record = build_coverage(book, chosen, answer_all(book, chosen))
    group = next(row for row in record["groups"] if row["card"] == "log")
    assert (group["decision"], group["places"], group["places_left_out"], group["count_complete"]) == (
        "below_minimum_size", 1, 1, False)
    log = record["cards"][1]["items"][0]
    assert log["outcomes"] == {"no_problem_found": 0, "problem_found": 0, "could_not_tell": 0, "does_not_apply": 0,
                               "not_checked": 1}
    row = next(line for line in render(record).splitlines() if line.startswith("| log | server"))
    assert row == ("| log | server | 1 | 1 | 1 | 0 | min_places_per_component=3 | incomplete: 2 files were not parsed |")


def test_a_sample_balances_in_the_record(tmp_path):
    book = library(tmp_path, LOGS)
    chosen = select(book, [place(f"p{n}", LOG) for n in range(100)], settings=Settings(sample_share={"log": 0.2}))
    row = build_coverage(book, chosen, answer_all(book, chosen))["total"]
    assert (row["due"], row["outcomes"]["no_problem_found"], row["not_checked_reasons"]) == (100, 20, {"not_in_sample": 80})


def test_sampled_places_of_unknown_reachability_are_shown_apart(tmp_path):
    book = library(tmp_path, LOGS)
    spots = [place(f"p{n}", LOG, reach="unknown" if n < 60 else "not_reachable") for n in range(100)]
    chosen = select(book, spots, settings=Settings(sample_share={"log": 0.2}))
    unknown = sum(entry.reach == "unknown" and entry.id not in chosen.questions for entry in spots)
    record = build_coverage(book, chosen, answer_all(book, chosen))
    assert record["total"]["not_in_sample_reachability_unknown"] == unknown > 0
    assert f"80 (not_in_sample 80; {unknown} of not_in_sample with reachability unknown)" in render(record)
    assert f"| log | server | 100 | 100 | 80 | {unknown} | sample_share=0.2" in render(record)


def test_unfinished_checklists_are_shown_plainly_and_apart_from_what_was_left_out(case):
    book, chosen = case
    question = build_question(book, chosen, FirstReading("b", "r", ()), {"src/b.cpp": [(10, 19)]})
    cut = settle(question, {"schema": ANSWERS_SCHEMA, "items": [
        {"item": "copy.size", "outcome": "could_not_tell", "missing_fact": "the caller"}]}, "truncated").answers
    off = settle(build_question(book, chosen, FirstReading("c", "r", ()), {}), None, "off").answers
    record = build_coverage(book, chosen, [*cut, *off])
    # a: no reply; b: cut after one item; c: switched off by a setting; the tool items have no result yet
    assert record["unfinished"]["reasons"] == {"no_answer": 4, "truncated": 1}
    assert record["total"]["unfinished"] == 5 and record["total"]["not_checked_reasons"]["turned_off"] == 2
    assert [(row["subject"], row["items"], row["expected"]) for row in record["unfinished"]["checklists"]] == [
        ("a", 2, 2), ("b", 1, 2), ("component:server", 1, 1), ("component:tool", 1, 1)]
    view = render(record)
    assert view.index("5 questions in 4 checklists were due and have no answer") < view.index("## Total and components")
    assert "| server | 3 | 2 | 4 | no_answer 3, truncated 1 |" in view and "does not wait" in view


def test_a_raised_problem_is_not_an_issue_until_it_is_confirmed(case):
    book, chosen = case
    answers = answer_all(book, chosen, "problem_found")
    raised = build_coverage(book, chosen, answers)
    assert raised["total"]["problem_found"] == {"confirmed": 0, "refuted": 0, "raised_not_confirmed": 6}
    assert "6 raised, not confirmed; 0 confirmed; 0 not upheld" in render(raised)
    later = build_coverage(book, chosen, answers, confirmations={
        ("a", "copy.size"): "confirmed", ("b", "copy.size"): "refuted"})
    assert later["total"]["problem_found"] == {"confirmed": 1, "refuted": 1, "raised_not_confirmed": 4}
    assert later["total"]["outcomes"] == raised["total"]["outcomes"]


def test_an_answer_from_elsewhere_counts_even_where_the_item_was_left_out(case):
    book, chosen = case
    reused = Answer(book.sha256, "l1", "log.personal-data", "does_not_apply", "reused", evidence=("procedure V16.2.5",))
    assert build_coverage(book, chosen, [reused])["cards"][1]["items"][0]["outcomes"]["does_not_apply"] == 1


@pytest.mark.parametrize(("change", "message"), [
    (lambda answers: [*answers, answers[0]], "settled twice"),
    (lambda answers: [replace(answers[0], item="copy.other")], "never due"),
    (lambda answers: [replace(answers[0], release="0" * 64)], "another card release"),
], ids=["twice", "unknown", "release"])
def test_answers_that_do_not_belong_fail(case, change, message):
    book, chosen = case
    with pytest.raises(CheckCardError, match=message):
        build_coverage(book, chosen, change(answer_all(book, chosen)))


def test_findings_the_cards_miss_are_counted_and_nothing_is_changed(case):
    book, chosen = case
    findings = [
        Finding("f1", "review_club", frozenset({"CWE-787"}), "server", "src/a.cpp", (12, 13), verified=True),
        Finding("f2", "review_club", frozenset({"CWE-787"}), "server", "src/z.cpp", (1, 2), saw_cards=True),
        Finding("f3", "sast", frozenset({"CWE-89"}), "server", "src/a.cpp", (12, 13)),
    ]
    record = build_coverage(book, chosen, answer_all(book, chosen), findings=findings)
    assert record["findings"]["all"] == {"total": 3, "place_and_weakness_answered": 1,
                                         "weakness_has_card_place_not_answered": 1, "no_card_for_weakness": 1}
    assert record["findings"]["reviewer_saw_no_cards"]["total"] == 2
    assert record["findings"]["verified"]["total"] == 1
    assert [(row["finding"], row["item"]) for row in record["look_again"]] == [
        ("f1", "copy.size"), ("f1", "copy.lifetime")]
    assert record["cards"][0]["items"][0]["components"]["server"]["outcomes"]["no_problem_found"] == 2


def test_the_record_names_what_no_question_covers(case):
    book, chosen = case
    missing = build_coverage(book, chosen, [])["not_covered"]
    assert missing["locations_without_card"] == {"server": 1}
    assert missing["weaknesses_without_a_card"] == book.left_out
    assert "V1.4.1" not in missing["controls_without_an_item"] and "V1.2.4" in missing["controls_without_an_item"]
    empty = build_coverage(book, select(book, [], count_gaps={"*": ["no index"]}), [])["not_covered"]
    assert empty["cards_without_a_place"] == ["copy", "log"] and not empty["cards_without_a_place_count_complete"]


def test_the_record_is_plain_json_and_promises_nothing(case):
    book, chosen = case
    tools = settle_tools(book, chosen, {"server": [{"check_id": "pe.nx_compat", "status": "PASS", "scope": "a"}]})
    record = build_coverage(book, chosen, [*answer_all(book, chosen), *tools], how_found={"recognizer": "by name"})
    assert json.loads(json.dumps(record)) == record
    view = render(record)
    assert "not proof that a problem is absent" in view and "by name" in view
    assert not re.search(r"\b(safe|secure|verified secure|clean|passed)\b", view, re.I)
