from __future__ import annotations

import json
import re
from dataclasses import replace

import pytest

from appsec_review.check_cards.answers import (
    ANSWERS_SCHEMA, Answer, Citation, FirstReading, PlaceEvidence, Shown, build_questions, settle, settle_tools,
)
from appsec_review.check_cards.coverage import build_coverage, render
from appsec_review.check_cards.library import CheckCardError
from appsec_review.check_cards.selection import BuiltFile, Finding, Settings, select
from tests.unit.check_cards.cards import LOG, card, item, library, place, tool

LOGS = card("log", cwes=["CWE-532"], languages=["any"], applies_to=[LOG], items=[item("personal-data", controls=["V16.2.5"])])


def record_of(book, chosen, answers, *, more=(), **rest):
    """The record for places whose readers saw lines 1 to 40 of the file and the pieces in ``more``."""
    receipts = {entry.id: (Shown(entry.path, (1, 40)), *more) for entry in chosen.locations}
    return build_coverage(book, chosen, answers, **{"shown": receipts, **rest})


def one(book, chosen, name):
    location = next(entry for entry in chosen.locations if entry.id == name)
    seen = PlaceEvidence(FirstReading(name, "hypothesis_hunter", ()), (Shown(location.path, (1, 40)),))
    return next(iter(build_questions(book, chosen, {name: seen})[0]), None)


def answer_all(book, chosen, outcome="no_problem_found", skip=(), **changes):
    out = []
    for location in chosen.locations:
        question = one(book, chosen, location.id)
        if question is None or location.id in skip:
            continue
        cited = [{"path": location.path, "lines": [12, 13]}]
        out += settle(question, {"schema": ANSWERS_SCHEMA, "anything_else": [], "items": [
            {"place": "P1", "item": name, "outcome": outcome, "citations": cited, "reason": "why", **changes}
            for name in question.parts["P1"].items]}).answers
    return out


@pytest.fixture
def case(tmp_path):
    book = library(tmp_path, card(items=[item(cwes=["CWE-787"]), item("lifetime", controls=["V1.4.3"]), tool()]), LOGS)
    spots = [place("a", reach="reachable"), place("b", reach="reachable"), place("c", component="tool", reach="reachable"),
             place("l1", LOG), place("other", "tag:func:net:dns"), place("go", component="tool", language="go")]
    return book, select(book, spots, count_gaps={"server": ["2 files were not parsed"]},
                        built=[BuiltFile("server", "srv.exe", "pe", "1")])


def test_every_total_balances_and_silence_is_not_checked(case):
    book, chosen = case
    record = record_of(book, chosen, answer_all(book, chosen, skip={"a"}))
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
    record = record_of(book, chosen, answer_all(book, chosen))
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
    chosen = select(book, [place(f"p{n}", LOG) for n in range(200)], settings=Settings(sample_share={"log": 0.2}))
    row = record_of(book, chosen, answer_all(book, chosen))["total"]
    assert (row["due"], row["outcomes"]["no_problem_found"], row["not_checked_reasons"]) == (
        200, len(chosen.questions), {"not_in_sample": 200 - len(chosen.questions)})
    assert 25 <= len(chosen.questions) <= 55


def test_sampled_places_of_unknown_reachability_are_shown_apart(tmp_path):
    book = library(tmp_path, LOGS)
    spots = [place(f"p{n}", LOG, reach="unknown" if n < 60 else "not_reachable") for n in range(100)]
    chosen = select(book, spots, settings=Settings(sample_share={"log": 0.2}))
    unknown = sum(entry.reach == "unknown" and entry.id not in chosen.questions for entry in spots)
    record = record_of(book, chosen, answer_all(book, chosen))
    assert record["total"]["not_in_sample_reachability_unknown"] == unknown > 0
    out = 100 - len(chosen.questions)
    assert f"{out} (not_in_sample {out}; {unknown} of not_in_sample with reachability unknown)" in render(record)
    assert f"| log | server | 100 | 100 | {out} | {unknown} | sample_share=0.2" in render(record)


def test_unfinished_checklists_are_shown_plainly_and_apart_from_what_was_left_out(case):
    book, chosen = case
    cut = settle(one(book, chosen, "b"), {"schema": ANSWERS_SCHEMA, "items": [
        {"place": "P1", "item": "copy.size", "outcome": "could_not_tell", "missing_fact": "the caller"}]}, "truncated").answers
    off = settle(one(book, chosen, "c"), None, "off").answers
    record = record_of(book, chosen, [*cut, *off])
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
    raised = record_of(book, chosen, answers)
    assert raised["total"]["problem_found"] == {"confirmed": 0, "refuted": 0, "raised_not_confirmed": 6}
    assert "6 raised, not confirmed; 0 confirmed; 0 not upheld" in render(raised)
    later = record_of(book, chosen, answers, confirmations={
        ("a", "copy.size"): "confirmed", ("b", "copy.size"): "refuted"})
    assert later["total"]["problem_found"] == {"confirmed": 1, "refuted": 1, "raised_not_confirmed": 4}
    assert later["total"]["outcomes"] == raised["total"]["outcomes"]


def answer(book, chosen, subject, item, outcome="no_problem_found", source="inference", **rest):
    given = {"citations": (Citation(f"src/{subject}.cpp", (12, 13)),), "source_sha256": chosen.sources[subject], **rest}
    return Answer(book.sha256, subject, item, outcome, source, **given)


@pytest.mark.parametrize(("reason", "unfinished"), [("set_aside", 4), ("refusal", 5)])
def test_a_question_set_aside_before_is_no_gap_and_a_refused_one_is(case, reason, unfinished):
    book, chosen = case
    rest = [entry for entry in answer_all(book, chosen, skip={"b"}) if entry.subject != "a" or entry.item != "copy.size"]
    record = record_of(book, chosen, [*rest, answer(book, chosen, "a", "copy.size", "not_checked", reason=reason)])
    assert record["total"]["not_checked_reasons"][reason] == 1
    assert record["total"]["unfinished"] == unfinished  # with the two items of b and the two tool items


@pytest.mark.parametrize(("subject", "item", "changes", "message"), [
    ("component:server", "copy.protections", {}, "a inference answer to a tool item"),
    ("a", "copy.size", {"source": "tool", "citations": (), "evidence": ("row",)}, "a tool answer to a inference item"),
    ("a", "copy.size", {"citations": (), "evidence": ("row",)}, "without a citation"),
    ("component:server", "copy.protections", {"source": "tool"}, "without a tool result"),
    ("a", "copy.size", {"citations": (Citation("src/a.cpp", (30, 31)),)}, "neither at the place"),
    ("a", "copy.size", {"source_sha256": "an older file"}, "about another source"),
    ("a", "copy.size", {"source_sha256": ""}, "about another source"),
    ("l1", "log.personal-data", {}, "left out \\(below_minimum_size\\)"),
    ("go", "copy.size", {}, "left out \\(language_unsupported\\)"),
    ("a", "copy.size", {"source": "reused"}, "reused for ''"),
    ("a", "copy.size", {"source": "reused", "control": "V1.4.3"}, "reused for 'V1.4.3'"),
], ids=["reviewer-to-tool", "tool-to-reviewer", "no-citation", "no-tool-row", "elsewhere", "moved", "no-hash",
        "left-out", "language", "reused-for-nothing", "reused-for-another"])
def test_an_answer_that_was_not_settled_for_this_selection_is_refused(case, subject, item, changes, message):
    book, chosen = case
    with pytest.raises(CheckCardError, match=message):
        record_of(book, chosen, [answer(book, chosen, subject, item, **changes)])


def test_a_citation_in_a_named_function_is_accepted(case):
    book, chosen = case
    far = answer(book, chosen, "a", "copy.size", citations=(Citation("src/z.cpp", (1, 2), "caller"),))
    seen = [Shown("src/z.cpp", (1, 9), "caller")]
    assert record_of(book, chosen, [far], more=seen)["total"]["outcomes"]["no_problem_found"] == 1


@pytest.mark.parametrize(("source", "control"), [("inference", ""), ("reused", "V1.4.1")])
@pytest.mark.parametrize("cited", [
    Citation("src/z.cpp", (1, 2), "made_up"), Citation("src/z.cpp", (8, 12), "caller"), Citation("src/y.cpp", (1, 2), "caller"),
    Citation("src/z.cpp", (1, 2)), Citation("src/a.cpp", (12, 900)), Citation("src/a.cpp", (13, 12))],
    ids=["name", "past-the-function", "file", "not-named", "past-what-was-shown", "reversed"])
def test_a_made_up_citation_is_refused(case, source, control, cited):
    book, chosen = case
    given = answer(book, chosen, "a", "copy.size", source=source, control=control, citations=(cited,))
    with pytest.raises(CheckCardError, match="a citation is not in the shown source"):
        record_of(book, chosen, [given], more=[Shown("src/z.cpp", (1, 9), "caller")])


def test_a_cited_answer_needs_the_receipt_and_may_not_cite_most_of_it(case):
    book, chosen = case
    with pytest.raises(CheckCardError, match="no receipt of the source"):
        build_coverage(book, chosen, [answer(book, chosen, "a", "copy.size")])
    with pytest.raises(CheckCardError, match="cites most of what was shown"):
        record_of(book, chosen, [answer(book, chosen, "a", "copy.size", citations=(Citation("src/a.cpp", (2, 39)),))])


def test_a_tool_answer_must_be_what_the_accepted_rows_say(case):
    book, chosen = case
    rows = {"server": [{"check_id": "pe.nx_compat", "status": "PASS", "scope": "srv.exe"},
                       {"check_id": "pe.checksum", "status": "ODD", "scope": "srv.exe"}]}
    true, = (entry for entry in settle_tools(book, chosen, rows) if entry.subject == "component:server")
    accepted = record_of(book, chosen, [true], tool_rows=rows)
    assert accepted["total"]["outcomes"]["no_problem_found"] == 1
    assert accepted["tool_rows_without_an_item"] == {"pe.checksum": 1}
    assert "Tool results that no question uses: 1; pe.checksum 1." in render(accepted)
    failed = {"server": [{**rows["server"][0], "status": "FAIL"}]}
    for given, other in ((true, {}), (true, failed), (replace(true, evidence=("pe.nx_compat PASS other.exe",)), rows)):
        with pytest.raises(CheckCardError, match="not what the accepted tool result says"):
            record_of(book, chosen, [given], tool_rows=other)


# OWASP controls

BOTH = card(applies_to=["tag:func:db:sql-query", "tag:func:auth:ldap-query"], items=[
    item("bound", controls=["V1.2.4", "V1.2.6"]), item("rights", controls=None, partial={"V13.2.2": "who reviews them"})])


def two_kinds(tmp_path):
    from appsec_review.check_cards.library import reference

    sql, ldap = (sorted(fact for fact in reference().facts if fact.endswith(name))[0] for name in ("sql-query", "ldap-query"))
    book = library(tmp_path, {**BOTH, "applies_to": [sql, ldap]}, control_facts={"V1.2.4": [sql], "V1.2.6": [ldap]})
    return book, select(book, [place("a", sql, reach="reachable"), place("b", ldap, reach="reachable")])


def test_a_control_counts_only_where_it_applies(tmp_path):
    book, chosen = two_kinds(tmp_path)
    controls = record_of(book, chosen, answer_all(book, chosen, skip={"b"}))["controls"]
    assert controls["V1.2.4"]["outcomes"]["no_problem_found"] == controls["V1.2.4"]["due"] == 1
    assert controls["V1.2.6"]["outcomes"]["not_checked"] == controls["V1.2.6"]["due"] == 1


def test_a_control_asked_only_in_part_is_shown_apart_with_what_is_missing(tmp_path):
    book, chosen = two_kinds(tmp_path)
    record = record_of(book, chosen, answer_all(book, chosen))
    assert "V13.2.2" not in record["controls"] and "V13.2.2" not in record["not_covered"]["controls_without_an_item"]
    assert record["controls_partly"]["V13.2.2"]["items"] == {"copy.rights": "who reviews them"}
    view = render(record)
    assert view.index("## OWASP controls asked only in part") < view.index("| V13.2.2 | who reviews them | 2 |")
    empty = record_of(book, select(book, []), [])["not_covered"]
    assert empty["controls_without_a_place"] == ["V1.2.4", "V1.2.6", "V13.2.2"]


def test_a_reused_answer_credits_only_the_control_that_was_judged(tmp_path):
    book = library(tmp_path, card(items=[item(controls=["V1.4.1", "V1.4.2"])]))
    chosen = select(book, [place("a", reach="reachable")])
    record = record_of(book, chosen, [answer(book, chosen, "a", "copy.size", source="reused", control="V1.4.1")])
    assert record["total"]["outcomes"]["no_problem_found"] == 1
    assert record["controls"]["V1.4.1"]["outcomes"]["no_problem_found"] == 1
    assert record["controls"]["V1.4.2"]["not_checked_reasons"] == {"answered_for_another_control": 1}


def test_a_claimed_problem_that_was_rejected_stays_visible(case):
    book, chosen = case
    record = record_of(book, chosen, answer_all(book, chosen, "problem_found", skip={"b", "c"}, citations=[]))
    assert record["total"]["outcomes"]["problem_found"] == 0
    assert {(row["subject"], row["claimed"], row["reason"]) for row in record["rejected_answers"]} == {
        ("a", "problem_found", "citation_rejected")}
    assert "| server | a | copy.size | citation_rejected | why |" in render(record)


def test_places_in_another_language_are_listed(case):
    record = record_of(*case, [])
    group = next(row for row in record["groups"] if row["component"] == "tool")
    assert (group["places"], group["places_language_unsupported"]) == (1, 1)
    assert "| copy | tool | 1 |" in render(record)


@pytest.mark.parametrize(("change", "message"), [
    (lambda answers: [*answers, answers[0]], "settled twice"),
    (lambda answers: [replace(answers[0], item="copy.other")], "never due"),
    (lambda answers: [replace(answers[0], release="0" * 64)], "another card release"),
], ids=["twice", "unknown", "release"])
def test_answers_that_do_not_belong_fail(case, change, message):
    book, chosen = case
    with pytest.raises(CheckCardError, match=message):
        record_of(book, chosen, change(answer_all(book, chosen)))


def test_findings_the_cards_miss_are_counted_and_nothing_is_changed(case):
    book, chosen = case
    findings = [
        Finding("f1", "review_club", frozenset({"CWE-787"}), "server", "src/a.cpp", (12, 13), verified=True),
        Finding("f2", "review_club", frozenset({"CWE-787"}), "server", "src/z.cpp", (1, 2), saw_cards=True),
        Finding("f3", "sast", frozenset({"CWE-89"}), "server", "src/a.cpp", (12, 13)),
    ]
    record = record_of(book, chosen, answer_all(book, chosen), findings=findings)
    assert record["findings"]["all"] == {"total": 3, "place_and_weakness_answered": 1,
                                         "weakness_answered_only_in_part": 0,
                                         "weakness_has_card_place_not_answered": 1, "no_card_for_weakness": 1}
    assert record["findings"]["reviewer_saw_no_cards"]["total"] == 2
    assert record["findings"]["verified"]["total"] == 1
    assert [(row["finding"], row["item"]) for row in record["look_again"]] == [
        ("f1", "copy.size"), ("f1", "copy.lifetime")]
    assert record["cards"][0]["items"][0]["components"]["server"]["outcomes"]["no_problem_found"] == 2


def test_the_record_names_what_no_question_covers(case):
    book, chosen = case
    missing = record_of(book, chosen, [])["not_covered"]
    assert missing["locations_without_card"] == {"server": 1}
    assert missing["weaknesses_without_a_card"] == book.left_out
    assert "V1.4.1" not in missing["controls_without_an_item"] and "V1.2.4" in missing["controls_without_an_item"]
    empty = record_of(book, select(book, [], count_gaps={"*": ["no index"]}), [])["not_covered"]
    assert empty["cards_without_a_place"] == ["copy", "log"] and not empty["cards_without_a_place_count_complete"]


def test_the_record_is_plain_json_and_promises_nothing(case):
    book, chosen = case
    rows = {"server": [{"check_id": "pe.nx_compat", "status": "PASS", "scope": "srv.exe"}]}
    tools = settle_tools(book, chosen, rows)
    record = record_of(book, chosen, [*answer_all(book, chosen), *tools], tool_rows=rows, how_found={"recognizer": "by name"})
    assert json.loads(json.dumps(record)) == record
    view = render(record)
    assert "not proof that a problem is absent" in view and "by name" in view
    assert not re.search(r"\b(safe|secure|verified secure|clean|passed)\b", view, re.I)


def test_a_finding_is_covered_only_when_a_question_about_its_weakness_was_answered_there(tmp_path):
    book = library(tmp_path, card(cwes=["CWE-787", "CWE-121", "CWE-416"], items=[
        item("write", cwes=["CWE-787"]), item("read", cwes=["CWE-121"]),
        item("release", partial_cwes={"CWE-416": "Objects that another thread releases."})]))
    chosen = select(book, [place("a", reach="reachable")])
    answers = [entry for entry in answer_all(book, chosen) if entry.item != "copy.read"]
    findings = [Finding(cwe, "sast", frozenset({cwe}), "server", "src/a.cpp", (12, 12)) for cwe in book.homes]
    record = record_of(book, chosen, answers, findings=findings)
    assert record["findings"]["all"] == {"total": 3, "place_and_weakness_answered": 1, "weakness_answered_only_in_part": 1,
                                         "weakness_has_card_place_not_answered": 1, "no_card_for_weakness": 0}
    assert ("CWE-416", "copy.release") in {(row["finding"], row["item"]) for row in record["look_again"]}
    assert "| CWE-416 | Objects that another thread releases. |" in render(record)


def test_a_finding_that_matches_nothing_is_listed(case):
    book, _ = case
    lost = Finding("lost", "review_club", frozenset({"CWE-787"}), path="src/nowhere.cpp")
    record = record_of(book, select(book, [place("a")], findings=[lost]), [], findings=[lost])
    assert record["findings_without_a_place"] == ["lost"]
    assert "Findings of an unknown component in no file with a place: 1; lost." in render(record)


@pytest.mark.parametrize(("level", "asked"), [(1, True), (2, True), (3, False)])
def test_a_control_that_level_3_widens_is_asked_only_below_it(tmp_path, level, asked):
    book = library(tmp_path, card(items=[item(level3={"V1.4.1": "Whether it is hardware."})]))
    chosen = select(book, [place("a", reach="reachable")], settings=Settings(review_level=level))
    record = record_of(book, chosen, answer_all(book, chosen))
    assert ("V1.4.1" in record["controls"], "V1.4.1" in record["controls_partly"]) == (asked, not asked)
    assert record["controls_asked_but_not_for_level_3"] == ({"V1.4.1": "Whether it is hardware."} if asked else {})
    view = render(record)
    assert ("## What level 3 also requires" in view) is asked and "Whether it is hardware." in view
