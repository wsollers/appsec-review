"""After a change of the code, an agreeing run ends a difference only for functions whose own code is new."""
from __future__ import annotations

from itertools import product
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from tests.unit.lean_determination.examples import Target, function, seen, tool
from tests.unit.lean_determination.test_disagreements import answering, held
from tests.unit.lean_determination.test_disagreements_changed_code import SERVE, rounds

DIFFERS, NO_RUN = V.DisagreementKind.DIFFERS, V.DisagreementKind.NO_MATCHING_RUN
BOTH = ("parse", "read_u16")
NEW_TEXT = {"rewritten": BOTH}
OTHER = {"translator": tool("translator", "2")}, {"support": tool("support", "2")}
TOOLS = {"same-tools": {}, "translator": OTHER[0], "support": OTHER[1], "translator-new-text": {**OTHER[0], **NEW_TEXT},
         "support-new-text": {**OTHER[1], **NEW_TEXT}}
RAN: dict[str, dict[str, Any]] = {
    "unknown": {}, "both-ran": {"functions": BOTH}, "one-ran": {"functions": ("parse",)}, "problem": {"problem": "no"}}
HARNESS = {"harness": "another test program"}


def target(name: str, read: bool = False, parse: bool = False, **more: Any) -> Target:
    return Target(name=name, functions=(
        function("read_u16", 1, "read 2" if read else "read"),
        function("parse", 11, "parse 2" if parse else "parse", ("read_u16",)), SERVE), **more)


def expected(kind: V.DisagreementKind, read: bool, parse: bool, text: bool, harness: bool, ran: str) -> list[str]:
    new_code = {"parse": parse, "read_u16": read}
    new_model = {"parse": read or parse or text, "read_u16": read or text}
    listed = BOTH if ran == "both-ran" else ("parse",)
    if ran == "problem":
        ended: set[str] = set()
    elif not (read or parse):
        everything = ran != "one-ran" or not harness
        ended = set(BOTH if everything else listed) if text or harness else set()
    else:
        ended = {name for name in listed if new_code[name]}
    return [name for name in BOTH if name not in ended and not (kind is NO_RUN and new_model[name])]


@pytest.mark.parametrize("ran", RAN)
@pytest.mark.parametrize("tools", TOOLS)
@pytest.mark.parametrize("kind", [DIFFERS, NO_RUN], ids=["differs", "no-run"])
def test_a_new_translator_alone_ends_nothing_after_a_change(kind: V.DisagreementKind, tools: str, ran: str) -> None:
    item = seen(target("one"), kind=kind)
    for read, parse, harness in product([False, True], repeat=3):
        now = target("two", read, parse, **TOOLS[tools], **(HARNESS if harness else {}))
        assert held(answering(now, item, **RAN[ran]), item) == expected(
            kind, read, parse, "rewritten" in TOOLS[tools], harness, ran), (read, parse, harness)


@pytest.mark.parametrize("read, parse, left", [
    (True, False, ["parse"]), (False, True, ["read_u16"]), (True, True, [])],
    ids=["called-code", "own-code", "both"])
@pytest.mark.parametrize("fixed", ["translator-new-text", "support-new-text", "test-program"])
def test_an_agreement_before_the_code_changed_counts_only_if_a_round_saved_it(
        tmp_path: Any, fixed: str, read: bool, parse: bool, left: list[str]) -> None:
    """First the correction, with a run of the same code that agrees, and only then a change of the code.

    ``test_disagreements_remembered`` has the same with rounds that saved it.
    """
    more = HARNESS if fixed == "test-program" else TOOLS[fixed]
    one = target("one")
    item = seen(one)
    two = answering(target("two", earlier=one, **more), item, functions=BOTH)
    assert held(two, item) == []
    three = target("three", read, parse, earlier=two, **more)
    saved = rounds(tmp_path, item, one, two, three)
    now = held(answering(three, item, functions=BOTH), *saved)
    four = target("four", read, parse, earlier=three, **more)
    later = held(answering(four, item, functions=BOTH), *saved)
    back = held(answering(target("back", earlier=three, **more), item, functions=BOTH), *saved)
    assert now == later == left
    assert back == []
