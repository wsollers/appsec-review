"""Callers that the call graph does not have: a library that is given the function, and duties about the whole program."""
from __future__ import annotations

from dataclasses import dataclass, fields, replace
from functools import cached_property
from pathlib import Path

import pytest

from appsec_review.lean.determination.component import ExternalAssumption
from appsec_review.lean.determination.vocabulary import DependencyKind
from tests.unit.job_lean_determination.run import usable
from tests.unit.job_lean_statement_check.scene import SOURCE, functions_in, target
from tests.unit.job_lean_statement_check.test_direct_callers import (
    GENERATED, LIBRARY, REFUTED, UNDECIDED, Asked, decide, scene,
)
from tests.unit.lean_determination.examples import Target, function

DIRECT, EVERY, PROGRAM = DependencyKind.DIRECT_CALLERS, DependencyKind.TRANSITIVE_CALLERS, DependencyKind.PROGRAM
LONG = "    size += 1;\n" * 30_000


@dataclass(frozen=True)
class Recorded(Target):
    """The duty records exactly this about ``parse``."""

    kind: DependencyKind = DIRECT

    @cached_property
    def assumption(self) -> ExternalAssumption:
        return replace(super().assumption, describes=(
            self.graph.dependency(self.kind, "program" if self.kind is PROGRAM else "parse"),))


def recorded(place: Target, kind: DependencyKind) -> Recorded:
    return Recorded(**{row.name: getattr(place, row.name) for row in fields(Target)}, kind=kind)


def handed_over(kind: DependencyKind, padding: str = "", *, dispatcher: bool = False) -> tuple[Target, str]:
    """``serve_all`` gives ``parse`` to a library that calls it. With ``dispatcher`` other code makes a call through a pointer."""
    source = (SOURCE.replace("return parse(packet, size);", "return 0;")
              + f"int serve_all(uint8_t *packet, size_t size) {{\n{padding}    return visit(packet, size, parse);\n}}\n")
    changed = {"parse": {"address_taken": True}, "serve": {"callees": ()}, "unrelated": {"has_indirect_calls": dispatcher}}
    place = usable(target(("parse",)))
    return recorded(replace(place, functions=(
        *(replace(row, **changed.get(row.linkage_name, {})) for row in place.functions),
        *(replace(row, external_callees=("visit",)) for row in functions_in(source, {"serve_all": ()})))), kind), source


def told(asks: Asked) -> tuple[str, str]:
    """What the question about the duty showed, and what it named."""
    checks = [row.summary["check"] for row in asks.requests if row.summary["check"]["subject"] == "assumption"]
    return ("\n".join(row["text"] for check in checks for row in check["excerpts"]),
            "\n".join(row for check in checks for row in check["omitted"]))


@pytest.mark.parametrize("dispatcher", [False, True], ids=["nobody-calls", "another-calls-through-a-pointer"])
@pytest.mark.parametrize("kind", [DIRECT, EVERY, PROGRAM])
def test_a_function_that_gives_it_to_a_library_is_shown_and_named(
        tmp_path: Path, kind: DependencyKind, dispatcher: bool) -> None:
    asks = Asked("no")
    done = decide(tmp_path, *handed_over(kind, dispatcher=dispatcher), asks)
    shown, named = told(asks)
    assert "return visit(packet, size, parse);" in shown
    assert "serve_all" in named
    assert done.decided["V-1"] == REFUTED


@pytest.mark.parametrize("kind", [DIRECT, EVERY, PROGRAM])
def test_a_yes_does_not_count_when_the_function_that_gives_it_to_a_library_does_not_fit(
        tmp_path: Path, kind: DependencyKind) -> None:
    asks = Asked("no")
    assert decide(tmp_path, *handed_over(kind, LONG), asks).decided["V-1"] == UNDECIDED


@pytest.mark.parametrize("missing", ["too-large", "not-in-the-source"])
@pytest.mark.parametrize("kind", [EVERY, PROGRAM])
def test_a_yes_does_not_count_for_a_duty_of_the_program_when_a_caller_is_missing(
        tmp_path: Path, kind: DependencyKind, missing: str) -> None:
    place, source = scene()
    if missing == "too-large":
        source += f"int bulk(uint8_t *packet, size_t size) {{\n{LONG}    return parse(packet, size);\n}}\n"
        more = functions_in(source, {"bulk": ("parse",)})
    else:
        more = (function("made", 900, "made", ("parse",), source_path="build/made.cpp"),)
    place = recorded(replace(place, functions=(*place.functions, *more)), kind)
    assert decide(tmp_path, place, source, Asked("no")).decided["V-1"] == UNDECIDED


@pytest.mark.parametrize("where", [GENERATED, LIBRARY], ids=["generated", "library"])
@pytest.mark.parametrize("kind", [EVERY, PROGRAM])
def test_a_caller_without_source_is_named_for_a_duty_of_the_program(
        tmp_path: Path, kind: DependencyKind, where: dict[str, object]) -> None:
    place, source = scene()
    asks = Asked("no")
    decide(tmp_path, recorded(replace(place, functions=(
        *place.functions, function("invoke", 900, "invoke", ("parse",), **where))), kind), source, asks)
    assert "NO SOURCE HERE, BUT THEY CALL THE FUNCTION DIRECTLY: invoke" in told(asks)[1]
