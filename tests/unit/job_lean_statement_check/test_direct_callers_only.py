"""Duties that record only direct callers: which missing code rules a yes out, and duties about two levels of callers."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields, replace
from functools import cached_property
from pathlib import Path

import pytest

from appsec_review.lean.determination.component import ExternalAssumption
from appsec_review.lean.determination.vocabulary import DependencyKind
from tests.unit.job_lean_determination.run import usable
from tests.unit.job_lean_statement_check.scene import SOURCE, functions_in, target
from tests.unit.job_lean_statement_check.test_callers_that_no_list_has import (
    DIRECT, EVERY, LONG, PROGRAM, Recorded, recorded, told,
)
from tests.unit.job_lean_statement_check.test_direct_callers import (
    GENERATED, NO_SOURCE, REFUTED, UNDECIDED, Asked, decide,
)
from tests.unit.lean_determination.examples import Target, function

PART = "READ EACH OF THESE AS PART OF EVERY FUNCTION THAT CALLS IT: "
SERVE = "return parse(packet, size);"


class Both(Recorded):
    """The duty records the direct callers of each of these functions."""

    @cached_property
    def assumption(self) -> ExternalAssumption:
        return replace(super().assumption, describes=tuple(
            self.graph.dependency(DependencyKind.DIRECT_CALLERS, name) for name in sorted(self.of.split())))


def calls(more: str, callees: Mapping[str, tuple[str, ...]], serve: str = SERVE) -> tuple[Target, str]:
    """The usual program with ``more`` functions, where ``serve`` calls ``parse`` like this."""
    source, place = SOURCE.replace(SERVE, serve) + more, usable(target(("parse",)))
    same = [row for row in place.functions if row.linkage_name != "serve"]
    return replace(place, functions=(*same, *functions_in(source, {"serve": ("parse",), **callees}))), source


def both(place: Target, *names: str) -> Both:
    return Both(**{row.name: getattr(place, row.name) for row in fields(Target)}, kinds=(DIRECT,), of=" ".join(names))


def far(body: str, name: str = "outer") -> str:
    return f"int {name}(const uint8_t *packet) {{\n{LONG}    {body}\n}}\n"


HANDED_ON = {
    "a parameter": (SERVE, "return serve(packet, 4);"),
    "a global": ("return parse(packet, g_size);", "g_size = 4; return serve(packet, 0);"),
    "a field": ("return parse(packet, g_state->size);", "g_state->size = 4; return serve(packet, 0);"),
}


@pytest.mark.parametrize("what", HANDED_ON)
@pytest.mark.parametrize(("passes_on", "ends"), [
    ("yes", UNDECIDED), ("cannot_tell", UNDECIDED), (None, UNDECIDED), ("no", REFUTED)], ids=["yes", "unknown", "silent", "no"])
def test_a_missing_function_further_up_is_named_and_only_the_second_answer_decides(
        tmp_path: Path, passes_on: str | None, ends: str, what: str) -> None:
    """``outer`` sets what ``serve`` hands on, and is too large to show."""
    serve, sets = HANDED_ON[what]
    place, source = calls(far(sets), {"outer": ("serve",)}, serve)
    asks = Asked(passes_on)
    assert decide(tmp_path, recorded(place, DIRECT), source, asks).decided["V-1"] == ends
    assert len(asks.about_callers) == 1
    shown, named = told(asks)
    assert serve in shown and sets not in shown
    assert "NOT SHOWN, BUT THEY CALL ONE OF THE CALLERS: outer" in named
    assert "THEY CAN CALL THE FUNCTION" not in named and PART not in named


@pytest.mark.parametrize("kinds", [(EVERY,), (PROGRAM,), (DIRECT, EVERY), (DIRECT, PROGRAM)],
                         ids=lambda kinds: "+".join(kind.value for kind in kinds))
def test_a_duty_that_records_more_than_direct_callers_still_needs_everything_further_up(
        tmp_path: Path, kinds: tuple[DependencyKind, ...]) -> None:
    place, source = calls(far("return serve(packet, 4);"), {"outer": ("serve",)})
    asks = Asked("no")
    assert decide(tmp_path, recorded(place, *kinds), source, asks).decided["V-1"] == UNDECIDED
    assert "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION: outer" in told(asks)[1]


@pytest.mark.parametrize("how", ["calls it", "calls a pointer", "hands it on"])
def test_a_missing_direct_caller_still_rules_a_yes_out(tmp_path: Path, how: str) -> None:
    body = {"calls it": "return parse(packet, 4);", "calls a pointer": "return g_handler(packet, 4);",
            "hands it on": "return visit(packet, 4, parse);"}[how]
    place, source = calls(far(body, "bulk"), {"bulk": ("parse",) if how == "calls it" else ()})
    changes = {} if how == "calls it" else {"parse": {"address_taken": True},
                                            "bulk": {"has_indirect_calls": how == "calls a pointer"}}
    place = replace(place, functions=tuple(replace(row, **changes.get(row.linkage_name, {})) for row in place.functions))
    asks = Asked("no")
    assert decide(tmp_path, recorded(place, DIRECT), source, asks).decided["V-1"] == UNDECIDED
    assert "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION: bulk" in told(asks)[1]


TWO = "int outer(const uint8_t *packet) {\n    return serve(packet, 4);\n}\n"


def test_a_direct_caller_whose_callers_are_recorded_is_read_as_part_of_them(tmp_path: Path) -> None:
    place, source = calls(TWO + far("return outer(packet);", "top"), {"outer": ("serve",), "top": ("outer",)})
    asks = Asked("no")
    assert decide(tmp_path / "both", both(place, "parse", "serve"), source, asks).decided["V-1"] == REFUTED
    shown, named = told(asks)
    assert "return serve(packet, 4);" in shown
    assert PART + "serve (src/packet.cpp:9)." in named
    assert "NOT SHOWN, BUT THEY CALL ONE OF THE CALLERS: top" in named
    assert "as part of every function that calls them" in asks.about_callers[0]["caller_question"]
    asks = Asked("yes")
    assert decide(tmp_path / "handed", both(place, "parse", "serve"), source, asks).decided["V-1"] == UNDECIDED
    asks = Asked("no")
    decide(tmp_path / "one", both(place, "parse"), source, asks)
    assert PART not in told(asks)[1]


def test_a_missing_or_unreadable_caller_of_a_recorded_caller_rules_a_yes_out(tmp_path: Path) -> None:
    place, source = calls(TWO + far("return serve(packet, 9);", "bulk"), {"outer": ("serve",), "bulk": ("serve",)})
    asks = Asked("no")
    assert decide(tmp_path / "large", both(place, "parse", "serve"), source, asks).decided["V-1"] == UNDECIDED
    assert "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION: bulk" in told(asks)[1]
    place, source = calls(TWO, {"outer": ("serve",)})
    place = replace(place, functions=(*place.functions, function("invoke", 900, "invoke", ("serve",), **GENERATED)))
    assert decide(tmp_path / "made", both(place, "parse", "serve"), source, Asked("no")).decided["V-1"] == NO_SOURCE


def test_only_the_direct_caller_whose_callers_are_recorded_leaves_the_question(tmp_path: Path) -> None:
    other = "int other(const uint8_t *packet, size_t size) {\n    return parse(packet, size);\n}\n"
    place, source = calls(TWO + other, {"outer": ("serve",), "other": ("parse",)})
    asks = Asked("no")
    decide(tmp_path, both(place, "parse", "serve"), source, asks)
    assert [row for row in told(asks)[1].split("\n") if row.startswith(PART)] == [PART + "serve (src/packet.cpp:9)."]


@pytest.mark.parametrize(("callees", "names", "part"), [
    ({"outer": ("serve",)}, ("outer", "parse", "serve"), ["serve"]),
    ({"outer": ("serve",), "top": ("outer",)}, ("outer", "parse", "serve"), ["outer", "serve"]),
    ({"outer": ("serve",), "serve": ("outer", "parse")}, ("outer", "parse", "serve"), []),
    ({"outer": ("serve",), "serve": ("parse", "serve")}, ("parse", "serve"), []),
    ({}, ("parse", "serve"), [])],
    ids=["nobody-above", "three-levels", "cycle", "calls-itself", "no-caller-yet"])
def test_somebody_is_always_asked(tmp_path: Path, callees: dict[str, tuple[str, ...]], names: tuple[str, ...],
                                  part: list[str]) -> None:
    """A caller that nobody calls, or that recorded calls lead back to, has no function that it could be read with."""
    more = TWO + "int top(const uint8_t *packet) {\n    return outer(packet);\n}\n"
    place, source = calls(more, callees)
    asks = Asked("no")
    decide(tmp_path, both(place, *names), source, asks)
    rows = [row for row in told(asks)[1].split("\n") if row.startswith(PART)]
    assert [name.split(" (")[0] for row in rows for name in row[len(PART):].split("; ")] == part
    assert asks.about_callers
