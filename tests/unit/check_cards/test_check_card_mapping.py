from __future__ import annotations

import shutil

import pytest

from appsec_review.application_paths import application_root
from appsec_review.check_cards.answers import Citation, FirstReading, PlaceEvidence, Shown, build_questions
from appsec_review.check_cards.coverage import build_coverage
from appsec_review.check_cards.library import DIRECTORY, CheckCardError, load_library
from appsec_review.check_cards.mapping import ProcedureResult, control_report, load_mapping, render_controls, reuse
from appsec_review.check_cards.selection import Location, select

LINES = (Citation("a.cpp", (3, 5)),)
RELEASE_OF_MEMORY = "V1.4.3 c_memory_release/1"


@pytest.fixture(scope="module")
def book():
    return load_library()


@pytest.fixture(scope="module")
def mapping(book):
    """The committed mapping names every procedure and every threat template, or this fails."""
    return load_mapping(book)


def chosen(book, *recognisers):
    return select(book, [Location("a", "server", "a.cpp", (1, 9), frozenset(f"recognizer:{name}" for name in recognisers), "cpp",
                                  source_sha256="now")])


SHOWN = (Shown("a.cpp", (1, 60)),)


def result(outcome, citations=LINES, source="now", shown=SHOWN):
    return ProcedureResult(outcome, citations, source, shown)


def outcomes(answers):
    return {answer.item: answer.outcome for answer in answers}


def test_a_satisfied_procedure_answers_its_items_and_only_the_rest_is_asked(book, mapping):
    selection = chosen(book, "c_memory_release/1")
    reused = reuse(book, mapping, selection, "a", {RELEASE_OF_MEMORY: result("satisfied")})
    assert outcomes(reused) == {"object-lifetime.use-after-release": "no_problem_found",
                                "object-lifetime.release-twice": "no_problem_found"}
    assert {(answer.source, answer.control) for answer in reused} == {("reused", "V1.4.3")}
    seen = PlaceEvidence(FirstReading("a", "hypothesis_hunter", ()), (Shown("a.cpp", (1, 20)),))
    (question,), _ = build_questions(book, selection, {"a": seen}, answered={"a": outcomes(reused)})
    assert set(question.parts["P1"].items) == set(selection.asked("a")) - set(outcomes(reused))


@pytest.mark.parametrize("given", [
    result("not_satisfied"), result("cannot_verify"), result("satisfied", ()), result("satisfied", source="older"),
    result("satisfied", (Citation("a.cpp", (40, 41)),)), result("satisfied", (*LINES, Citation("b.cpp", (3, 5)))),
    result("satisfied", shown=()), result("satisfied", (Citation("a.cpp", (3, 5), "made_up"),)),
    result("satisfied", (Citation("a.cpp", (3, 90)),))],
    ids=["failure-of-one-of-two", "undecided", "uncited", "older-source", "elsewhere", "one-elsewhere",
         "no-receipt", "made-up-function", "past-what-was-shown"])
def test_a_result_that_does_not_settle_an_item_leaves_it_to_be_asked(book, mapping, given):
    assert reuse(book, mapping, chosen(book, "c_memory_release/1"), "a", {RELEASE_OF_MEMORY: given}) == ()


def test_a_result_counts_only_where_its_recogniser_found_the_place(book, mapping):
    assert reuse(book, mapping, chosen(book, "c_copy_sink/1"), "a", {RELEASE_OF_MEMORY: result("satisfied")}) == ()


@pytest.mark.parametrize(("procedure", "untouched"), [
    ("V1.2.4 python_sql_call/1", ("V1.2.6", "V1.2.7", "V1.3.8")), ("V5.3.2 c_file_path/1", ("V5.4.1",)),
    ("V8.2.2 c_remote_request/1", ("V8.4.1",)), ("V12.3.2 c_cryptography/1", ("V16.5.3",))],
    ids=["query", "path", "object-access", "channel"])
def test_one_accepted_result_is_no_answer_for_another_control(book, mapping, procedure, untouched):
    selection = chosen(book, procedure.split()[1])
    reused = reuse(book, mapping, selection, "a", {procedure: result("satisfied")})
    record = build_coverage(book, selection, reused, shown={"a": SHOWN})
    credited = {name for part in ("controls", "controls_partly") for name, row in record[part].items()
                if row["outcomes"]["no_problem_found"]}
    assert credited == {procedure.split()[0]}
    assert credited.isdisjoint(untouched)


def test_an_item_that_asks_for_a_second_control_here_is_still_asked(book, mapping):
    entry = {"V1.2.4 python_sql_call/1": result("satisfied")}
    both = Location("a", "server", "a.py", (1, 9), frozenset({"recognizer:python_sql_call/1", "tag:func:data:ldap-query"}),
                    "python", source_sha256="now")
    reused = outcomes(reuse(book, mapping, select(book, [both]), "a", {
        key: ProcedureResult(value.outcome, (Citation("a.py", (3, 5)),), "now", (Shown("a.py", (1, 60)),)) for key, value in entry.items()}))
    assert "query-injection.values-bound" not in reused


def test_the_error_path_result_does_not_answer_whether_state_is_restored(book, mapping):
    given = {"V16.5.3 c_error_path/1": result("satisfied")}
    assert outcomes(reuse(book, mapping, chosen(book, "c_error_path/1"), "a", given)) == {
        "failure-handling.stays-closed": "no_problem_found"}


def test_a_problem_wins_over_another_procedure_in_any_order(book, mapping):
    selection = chosen(book, "c_remote_request/1", "python_http_operation/1")
    results = {"V8.2.1 c_remote_request/1": result("not_satisfied"), "V8.2.1 python_http_operation/1": result("satisfied")}
    for order in (results, dict(reversed(results.items()))):
        assert outcomes(reuse(book, mapping, selection, "a", order)) == {"object-access.action-allowed": "problem_found"}


@pytest.mark.parametrize(("old", "new", "message"), [
    ("[templates.connect-data-sent]", "[templates.connect-data]", "missing \\['connect-data-sent'\\], unknown"),
    ('"object-lifetime.release-twice"]', '"object-lifetime.release-thrice"]', "unknown items"),
    ('"object-lifetime.release-twice"]', '"sessions.idle-end"]', "does not apply where"),
    ('satisfied = ["object-lifetime.use-after-release"', 'satisfied = ["object-lifetime.pending-work"', "both whole and part"),
], ids=["template", "item", "place", "twice"])
def test_a_mapping_that_no_longer_fits_is_refused(tmp_path, book, old, new, message):
    source = application_root(DIRECTORY / "mapping.toml") / DIRECTORY / "mapping.toml"
    text = source.read_text(encoding="utf-8")
    assert old in text
    shutil.copy(source, tmp_path)
    (tmp_path / "mapping.toml").write_text(text.replace(old, new), encoding="utf-8")
    with pytest.raises(CheckCardError, match=message):
        load_mapping(book, tmp_path)


def test_the_control_report_places_every_control_once_and_gives_a_reason_for_no_card(book):
    report = control_report(book)
    assert len({row["control"] for row in report["controls"]}) == len(report["controls"]) == sum(report["counts"].values())
    rows = {row["control"]: row for row in report["controls"]}
    assert rows["V1.4.1"]["state"] == "asked" and "received-sizes.destination-size" in rows["V1.4.1"]["items"]
    assert rows["V12.2.2"]["state"] == "linked" and rows["V12.2.2"]["cards"] == ["encrypted-channel"]
    assert rows["V11.1.1"]["state"] == "no_card" and rows["V11.1.1"]["reason"].startswith("CWE-1059")
    assert all(row["reason"] for row in report["controls"] if row["state"] == "no_card")
    assert "| V11.1.1 | 2 |" in render_controls(report)


@pytest.mark.parametrize(("level", "state"), [(1, "asked"), (2, "asked"), (3, "partial")])
def test_what_level_3_adds_is_shown_and_makes_the_control_partial_there(book, level, state):
    report = control_report(book, level)
    rows = {row["control"]: row for row in report["controls"] if row["not_asked_at_level_3"]}
    assert set(rows) == {"V3.4.3", "V6.3.3", "V13.3.1", "V16.3.2", "V10.4.5"}
    assert {row["state"] for row in rows.values()} == {state}
    assert "hardware device that resists phishing" in render_controls(report)
