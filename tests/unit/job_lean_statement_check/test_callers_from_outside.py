"""A caller with source that something outside the source calls as well, so that its own callers don't tell all it gets."""

from __future__ import annotations

from dataclasses import replace

import pytest

from tests.unit.job_lean_statement_check.test_callers_that_no_list_has import EVERY, PROGRAM, recorded, told
from tests.unit.job_lean_statement_check.test_direct_callers import REFUTED, Asked, decide
from tests.unit.job_lean_statement_check.test_direct_callers_only import PART, TWO, both, calls

NETWORK = "A packet from any host on the network."
#: Who else gets the address of ``serve``, besides ``outer``, which calls it with a good size.
GIVES_IT_AWAY = {
    "to a library": ("int start(const uint8_t *packet, size_t size) {\n    return visit(packet, size, serve);\n}\n",
                     {"external_callees": ("visit",)}),
    "in a table": ("int (*const g_table[])(const uint8_t *, size_t) = {serve};\nint start(const uint8_t *packet) {\n"
                   "    return each(packet, g_table);\n}\n", {"external_callees": ("each",)}),
}


def from_the_network(place):
    return replace(place, scope=(*place.scope, "serve"), called=("serve",))


def left_out(named: str) -> bool:
    """Whether the agent was told not to ask about ``serve`` by itself."""
    return PART in named and "serve" in named.split(PART, 1)[1].splitlines()[0]


def test_a_caller_that_the_network_calls_too_is_asked_about_by_itself(tmp_path) -> None:
    """parse <- serve <- outer, and the contract says that packets from the network come to ``serve``."""
    place, source = calls(TWO, {"outer": ("serve",)})
    asks = Asked("no")
    decide(tmp_path, both(from_the_network(place), "parse", "serve"), source, asks)
    assert len(asks.about_callers) == 1
    assert not left_out(told(asks)[1])


@pytest.mark.parametrize("records", ["two levels", EVERY, PROGRAM], ids=str)
def test_the_question_says_what_calls_from_outside_the_source(tmp_path, records) -> None:
    """The contract knows it, and the questions about reported inputs and input limits say it."""
    place, source = calls(TWO, {"outer": ("serve",)})
    place = from_the_network(place)
    asks = Asked("no")
    decide(tmp_path, both(place, "parse", "serve") if records == "two levels" else recorded(place, records), source, asks)
    asked = [row.summary["check"] for row in asks.requests if row.summary["check"]["subject"] == "assumption"]
    assert asked and all(NETWORK in str(row) for row in asked)


@pytest.mark.parametrize("records", ["two levels", EVERY], ids=str)
def test_an_earlier_yes_ends_when_the_contract_names_a_new_way_in(tmp_path, records) -> None:
    """No code of the condition changes, but now the contract says that the network calls ``serve``."""
    place, source = calls(TWO, {"outer": ("serve",)})
    place = replace(place, scope=(*place.scope, "serve"))
    place = both(place, "parse", "serve") if records == "two levels" else recorded(place, records)
    before = decide(tmp_path, place, source, Asked("no"))
    assert before.decided == {"V-1": REFUTED}
    asks = Asked("no")
    decide(tmp_path, from_the_network(replace(place, scope=place.scope[:-1])), source, asks, before=before)
    assert "assumption" in [row.summary["check"]["subject"] for row in asks.requests]


@pytest.mark.parametrize("way", GIVES_IT_AWAY)
def test_a_caller_that_a_library_can_call_is_asked_about_by_itself(tmp_path, way) -> None:
    """Whatever the library passes to ``serve`` is not in the source, and ``serve`` hands it on."""
    text, changes = GIVES_IT_AWAY[way]
    place, source = calls(TWO + text, {"outer": ("serve",), "start": ()})
    more = {"serve": {"address_taken": True}, "start": changes}
    place = replace(place, functions=tuple(replace(row, **more.get(row.linkage_name, {})) for row in place.functions))
    asks = Asked("no")
    decide(tmp_path, both(place, "parse", "serve"), source, asks)
    named = told(asks)[1]
    assert len(asks.about_callers) == 1 and "serve may also be called through a pointer" in named
    assert not left_out(named)


def test_a_caller_with_no_other_way_in_is_still_part_of_its_callers(tmp_path) -> None:
    place, source = calls(TWO, {"outer": ("serve",)})
    asks = Asked("no")
    assert decide(tmp_path, both(place, "parse", "serve"), source, asks).decided["V-1"] == REFUTED
    assert left_out(told(asks)[1])
