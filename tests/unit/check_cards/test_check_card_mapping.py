from __future__ import annotations

import shutil

import pytest

from appsec_review.application_paths import application_root
from appsec_review.check_cards.answers import Citation, FirstReading, build_question
from appsec_review.check_cards.library import DIRECTORY, CheckCardError, load_library
from appsec_review.check_cards.mapping import control_report, load_mapping, render_controls, reuse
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


def chosen(book, recogniser):
    return select(book, [Location("a", "server", "a.cpp", (1, 9), frozenset({f"recognizer:{recogniser}"}), "cpp")])


def outcomes(answers):
    return {answer.item: answer.outcome for answer in answers}


def test_a_satisfied_procedure_answers_its_items_and_only_the_rest_is_asked(book, mapping):
    selection = chosen(book, "c_memory_release/1")
    reused = reuse(mapping, selection, "a", {RELEASE_OF_MEMORY: ("satisfied", LINES)})
    assert outcomes(reused) == {"object-lifetime.use-after-release": "no_problem_found",
                                "object-lifetime.release-twice": "no_problem_found"}
    assert {answer.source for answer in reused} == {"reused"}
    question = build_question(book, selection, FirstReading("a", "r1", ()), {}, answered=outcomes(reused))
    assert set(question.items) == set(selection.asked("a")) - set(outcomes(reused))


@pytest.mark.parametrize(("outcome", "citations"), [
    ("not_satisfied", LINES), ("cannot_verify", LINES), ("satisfied", ())],
    ids=["failure-of-one-of-two", "undecided", "uncited"])
def test_an_answer_that_does_not_settle_an_item_leaves_it_to_be_asked(book, mapping, outcome, citations):
    assert reuse(mapping, chosen(book, "c_memory_release/1"), "a", {RELEASE_OF_MEMORY: (outcome, citations)}) == ()


def test_a_problem_wins_over_another_procedure_in_any_order(book, mapping):
    selection = chosen(book, "c_session_state/1")
    results = {"V7.2.2 c_session_state/1": ("not_satisfied", LINES), "V7.2.3 c_session_state/1": ("satisfied", LINES)}
    for order in (results, dict(reversed(results.items()))):
        assert outcomes(reuse(mapping, selection, "a", order)) == {"sessions.unguessable": "problem_found"}


@pytest.mark.parametrize(("old", "new", "message"), [
    ("[templates.connect-data-sent]", "[templates.connect-data]", "missing \\['connect-data-sent'\\], unknown"),
    ('"object-lifetime.release-twice"]', '"object-lifetime.release-thrice"]', "unknown items"),
    ('"object-lifetime.release-twice"]', '"sessions.ends"]', "does not apply where"),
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
