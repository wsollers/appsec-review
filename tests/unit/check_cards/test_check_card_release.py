"""The committed cards: what the loader cannot know."""
from __future__ import annotations

import re

import pytest

from appsec_review.check_cards.__main__ import main
from appsec_review.check_cards.library import load_library
from appsec_review.check_cards.selection import Location, select
from appsec_review.owasp_workbench.obligations import PROCEDURES

CLAIMS = re.compile(r"\b(?:un|in)?(?:safe|secure)(?:ly)?\b|\bvulnerab|\bclean\b", re.IGNORECASE)

LEADING = re.compile(r"^(?:\w+n't|Why)\b|\b(?:ever|really|obviously|surely|clearly|certainly|of course)\b",
                     re.IGNORECASE)


def test_every_question_is_one_question_without_a_leading_word():
    questions = {item.id: item.question for item in load_library().items.values() if item.owner == "inference"}
    assert {where: text for where, text in questions.items()
            if LEADING.search(text) or text.count("?") != 1 or not text.endswith("?")} == {}


def test_no_card_text_claims_that_something_is_free_of_problems():
    book = load_library()
    # The notes name language keywords such as "unsafe".
    texts = [(card.id, text) for card in book.cards for text in (card.title, card.intent)]
    texts += [(item.id, text) for item in book.items.values()
              for text in (item.question, item.problem, item.ruled_out, item.attacker, *item.partial.values(),
                           *item.level3.values(), *item.partial_cwes.values())]
    assert [(where, text) for where, text in texts if CLAIMS.search(text)] == []


def test_every_cwe_of_a_card_is_asked_at_least_in_part_by_one_of_its_items():
    assert {card.id: missing for card in load_library().cards
            if (missing := set(card.cwes) - {cwe for item in card.items
                                                for cwe in (*item.cwes, *item.partial_cwes)})} == {}
    assert set(load_library().partial_cwes) == {"CWE-451", "CWE-668"}


@pytest.mark.parametrize("procedure", [rule for rule in PROCEDURES if rule.recognizer != "unsupported_runtime_adapter/1"],
                         ids=lambda rule: f"{rule.control}-{rule.recognizer.split('/')[0]}")
def test_the_place_of_each_procedure_gets_a_card_that_asks_about_its_control(procedure):
    fact = f"recognizer:{procedure.recognizer}"
    assert [card.id for card in load_library().cards
            if fact in card.applies_to and procedure.control in {*card.controls, *card.partial_controls}]


def test_volume_cards_are_not_marked_always_ask():
    marked = {card.id for card in load_library().cards if card.always_ask_area}
    assert not marked & {"log-content", "failure-handling", "object-lifetime", "integer-arithmetic", "local-input"}
    assert {"login", "object-access", "crypto-use", "secrets", "query-injection", "command-execution",
            "deserialisation", "received-sizes"} <= marked


def test_the_busiest_place_fits_in_one_question_without_a_limit():
    busy = Location("a", "server", "net/receive.cpp", (1, 90), frozenset({
        "interaction:network_receive", "recognizer:c_remote_request/1", "recognizer:c_copy_sink/1",
        "recognizer:c_input_entry/1"}), "cpp",
        source_sha256="0" * 64)
    chosen = select(load_library(), [busy])
    assert not [row for row in chosen.due if row.left_out]
    assert len(chosen.questions["a"]) > 40


def test_the_command_line_checks_the_committed_release(capsys):
    assert main(["check"]) == 0
    assert "174 CWEs of the crosswalk" in capsys.readouterr().out
