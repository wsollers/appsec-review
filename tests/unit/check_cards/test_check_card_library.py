from __future__ import annotations

import pytest

from appsec_review.check_cards.library import TOOL_CHECKS, CheckCardError, load_library, pin
from tests.unit.check_cards.cards import COPY, LOG, LOG_CARD, card, item, library, tool, write


def test_a_valid_release_loads_with_unique_item_ids(tmp_path):
    book = library(tmp_path, card(items=[item(), tool()]), LOG_CARD)
    assert list(book.items) == ["copy.size", "copy.protections", "log.personal-data"]
    assert book.homes == {"CWE-787": "copy", "CWE-532": "log"}


@pytest.mark.parametrize(("changes", "message"), [
    ({"cwes": ["CWE-99999"]}, "unknown cwes"),
    ({"capecs": ["CAPEC-99999"]}, "unknown capecs"),
    ({"applies_to": ["recognizer:c_copy_sinks/1"]}, "unknown applies_to"),
    ({"languages": ["c++"]}, "unknown languages"),
    ({"applies_to": []}, "applies to nothing"),
    ({"items": []}, "no items"),
    ({"items": [item(), item()]}, "duplicate item id"),
    ({"items": [item(controls=["V99.1.1"])]}, "unknown controls"),
    ({"items": [item(problem=None)]}, "missing"),
    ({"items": [item(ruled_out=" ")]}, "ruled_out must be text"),
    ({"items": [item(owner="person")]}, "unknown owner"),
    ({"items": [item(tool_checks=["elf.pie"])]}, "tool_checks belong"),
    ({"items": [item(owner="tool")]}, "tool_checks belong"),
    ({"items": [tool(checks=["elf.magic"])]}, "unknown tool_checks"),
    ({"items": [item(facts=[])]}, "names no fact"),
    ({"items": [item(facts=["weather"])]}, "unknown facts"),
    ({"items": [item(hint="x")]}, "unknown \\['hint'\\]"),
    ({"items": [item(partial={"V99.1.1": "x"})]}, "unknown \\['V99.1.1'\\]"),
    ({"items": [item(partial={"V1.4.3": " "})]}, "must be text"),
    ({"items": [item(partial={"V1.4.1": "the rest"})]}, "both asked and partly asked"),
    ({"items": [item(), item("b", controls=None, partial={"V1.4.1": "the rest"})]}, "both asked and partly asked"),
    ({"always_ask": {"area": "logging", "reason": "x"}}, "unknown always_ask area"),
    ({"always_ask": {"area": "injection", "reason": ""}}, "reason must be text"),
], ids=lambda value: value.replace(" ", "-")[:24] if isinstance(value, str) else None)
def test_a_card_that_breaks_the_contract_does_not_load(tmp_path, changes, message):
    with pytest.raises(CheckCardError, match=message):
        library(tmp_path, card(**changes))


def test_every_crosswalk_cwe_needs_one_home_or_a_reason(tmp_path):
    with pytest.raises(CheckCardError, match="without a card or a reason"):
        load_library(write(tmp_path / "a", card(), left_out={}))
    with pytest.raises(CheckCardError, match="two home cards"):
        library(tmp_path / "b", card(), card("other"))


def test_a_control_applies_only_at_its_facts_and_else_wherever_the_card_does(tmp_path):
    book = library(tmp_path, card(applies_to=[COPY, LOG]), control_facts={"V1.4.1": [LOG, "lang:c", "cwe:CWE-787"]})
    assert [book.control_applies("V1.4.1", *seen) for seen in (
        ({COPY}, "cpp"), ({LOG}, "cpp"), ({COPY}, "c"), ({"cwe:CWE-787"}, "cpp"))] == [False, True, True, True]
    assert book.control_applies("V1.4.3", {COPY}, "cpp")


@pytest.mark.parametrize(("facts", "message"), [
    ({"V1.2.4": [COPY]}, "no item names the control"), ({"V1.4.1": ["recognizer:other"]}, "unknown V1.4.1"),
    ({"V1.4.1": [LOG]}, "never applies there")], ids=["control", "fact", "card"])
def test_control_facts_that_do_not_fit_the_cards_are_refused(tmp_path, facts, message):
    with pytest.raises(CheckCardError, match=message):
        library(tmp_path, card(), control_facts=facts)


def test_the_order_under_a_limit_names_only_controls_that_a_card_asks_about(tmp_path):
    assert library(tmp_path, card(), priority=["V1.4.3", "V1.4.1"]).priority == ("V1.4.3", "V1.4.1")
    with pytest.raises(CheckCardError, match="no item names"):
        library(tmp_path, card(), priority=["V1.2.4"])


def test_an_edited_card_is_refused_until_it_is_pinned_again(tmp_path):
    library(tmp_path)
    path = tmp_path / "cards" / "copy.toml"
    path.write_text(path.read_text().replace("About copy.", "About copies."))
    with pytest.raises(CheckCardError, match="not the pinned one"):
        load_library(tmp_path)
    before = (tmp_path / "release.toml").read_bytes()
    assert pin(tmp_path) == 1
    assert (tmp_path / "release.toml").read_bytes() != before
    assert load_library(tmp_path).card("copy").intent == "About copies."


def test_a_card_file_that_the_release_does_not_name_is_refused(tmp_path):
    library(tmp_path)
    (tmp_path / "cards" / "stray.toml").write_text("")
    with pytest.raises(CheckCardError, match="not listed"):
        load_library(tmp_path)


def test_tool_checks_are_those_of_the_hardening_job():
    from appsec_review.jobs.job_post_build_security_assessment import hardening

    assert TOOL_CHECKS == {*hardening.ELF_CHECKS, *hardening.PE_CHECKS}


@pytest.mark.parametrize(("items", "message"), [
    ([item(level3={"V1.4.3": "More."})], "level3"),
    ([item(level3={"V1.4.1": ""})], "V1.4.1"),
    ([item(partial_cwes={"CWE-121": "More."})], "has no home here"),
    ([item(partial_cwes={"CWE-787": "More."}), item("lifetime", cwes=["CWE-787"])], "both asked and partly asked"),
], ids=["control-not-asked", "no-text", "weakness-of-another-card", "asked-and-partly"])
def test_what_is_not_asked_must_belong_to_the_item(tmp_path, items, message):
    with pytest.raises(CheckCardError, match=message):
        library(tmp_path, card(items=items))
