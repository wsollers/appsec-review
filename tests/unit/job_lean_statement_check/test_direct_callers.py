"""From the answers about direct callers to the decision, for callers that only hand on what they were given."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from functools import cached_property
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.statement_check import StatementCheck
from tests.unit.job_lean_determination import run as decision
from tests.unit.job_lean_determination.run import Given, Ran, edited, usable
from tests.unit.job_lean_statement_check import test_job as checking
from tests.unit.job_lean_statement_check.scene import SOURCE, Model, functions_in, says, target
from tests.unit.lean_determination.examples import Target, freeze, function, sha

DUTY = "caller-length"
SHORT = "int outer(const uint8_t *packet) {\n    return serve(packet, 4);\n}\n"
LONG = SHORT.replace("{\n", "{\n" + checking.LONG, 1)
REFUTED = ("refuted", None)
UNDECIDED = ("undecided", "assumption_not_supported")
NO_SOURCE = ("undecided", "caller_without_source")


class Asked(Model):
    """Says yes to everything, and ``passes_on`` when it is also asked whether a direct caller hands something on."""

    def __init__(self, passes_on: str | None, answer: str = "yes") -> None:
        self.about_callers: list[Mapping[str, Any]] = []

        def choose(request: Mapping[str, Any]) -> dict[str, Any]:
            if not request.get("caller_question"):
                return says()
            self.about_callers.append(request)
            return says(answer, "src/packet.cpp:10 hands on size.", passes_on)

        super().__init__(choose)


def scene(more: str = SHORT) -> tuple[Target, str]:
    """``serve`` hands its size on to ``parse``, and ``outer`` in ``more`` gives it that size."""
    place, source = usable(target(("parse",))), SOURCE + more
    return replace(place, functions=(*place.functions, *functions_in(source, {"outer": ("serve",)}))), source


def decide(root: Path, place: Target, source: str, asks: Model, *, before: Ran | None = None,
           checks: tuple[StatementCheck, ...] | None = None) -> Ran:
    """Asks about the statement, and decides with the answers. ``checks`` are the answers if nobody is asked."""
    name, earlier = ("run-2", (before.as_round(),)) if before else ("run-1", ())
    claim = decision.finding(place)
    given = Given.of(place, claim, freezes=(lambda *_: before.given.statements[0]) if before else freeze)
    if checks is None:
        checks = checking.run(root / name / "check", checking.inputs(given.statements, (claim,), place), asks, name=name,
                              previous=earlier, source=source, max_source_characters=60_000).checks
    (root / name / "decide").mkdir(parents=True)
    return decision.run(root / name / "decide", replace(given, checks=checks), name=name, previous=earlier,
                        source=source)


@pytest.mark.parametrize(("answer", "passes_on", "ends"), [
    ("yes", "no", REFUTED), ("yes", "yes", UNDECIDED), ("yes", "cannot_tell", UNDECIDED), ("yes", None, UNDECIDED),
    ("cannot_tell", "no", UNDECIDED)])
def test_a_refutation_needs_a_direct_caller_that_hands_nothing_on(
        tmp_path: Path, answer: str, passes_on: str | None, ends: tuple[str, str | None]) -> None:
    asks = Asked(passes_on, answer)
    done = decide(tmp_path, *scene(LONG), asks)
    assert len(asks.about_callers) == 1
    assert done.decided == {"V-1": ends}


@pytest.mark.parametrize(("passes_on", "ends"), [
    ("no", REFUTED), ("yes", UNDECIDED), (None, UNDECIDED), ("not asked again", UNDECIDED)])
def test_an_earlier_yes_without_an_answer_about_the_callers_does_not_count(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, passes_on: str | None, ends: tuple[str, str | None]) -> None:
    place, source = scene(LONG)
    checks = decide(tmp_path / "answers", place, source, Asked("no")).given.checks
    old = tuple(replace(row, passes_on=None) for row in checks)
    assert old != checks
    with monkeypatch.context() as earlier:
        earlier.setattr(StatementCheck, "counts", lambda *_: True)
        before = decide(tmp_path, place, source, Asked(None), checks=old)
        assert before.decided == {"V-1": REFUTED}
    asks, again = Asked(passes_on), passes_on != "not asked again"
    done = decide(tmp_path, edited(place, "unrelated"), source, asks, before=before, checks=None if again else ())
    assert len(asks.about_callers) == again
    assert done.decided == {"V-1": ends}


@dataclass(frozen=True)
class Refers(Target):
    """The author of the statement refers to ``outer``, so it is shown, but the condition does not record it."""

    @cached_property
    def assumption(self) -> Any:
        return replace(super().assumption, source_refs=("src/packet.cpp:15-17",))


def through(place: Target, caller: str, called: str, where: Mapping[str, Any]) -> Target:
    """``caller`` reaches ``called`` only through a function that has no source here."""
    between = function("invoke", 900, "invoke", (called,), **where)
    return replace(place, functions=(*(replace(row, callees=("invoke",)) if row.linkage_name == caller else row
                                       for row in place.functions), between))


GENERATED = {"compiler_generated": True, "source_path": None, "start_line": None, "end_line": None,
             "source_text_sha256": None}
LIBRARY = {"outside": OutsideSource("image", sha("image")), "source_path": "include/functional", "start_line": 5,
           "end_line": 9}


@pytest.mark.parametrize("how", ["referred to", "through generated code", "through a library", "nobody yet"])
def test_a_yes_never_rests_on_who_calls_the_direct_callers(tmp_path: Path, how: str) -> None:
    """Nothing records the code above the direct callers, so no later round would notice a change there."""
    place, source = scene()
    if how == "referred to":
        place = Refers(**{row.name: getattr(place, row.name) for row in fields(Target)})
    elif how == "nobody yet":
        place, source = usable(target(("parse",))), SOURCE
    else:
        place = through(place, "outer", "serve", LIBRARY if how == "through a library" else GENERATED)
    asks = Asked("yes")
    assert decide(tmp_path, place, source, asks).decided == {"V-1": UNDECIDED}
    assert len(asks.about_callers) == 1


def test_a_new_caller_of_a_direct_caller_does_not_leave_an_unchecked_refutation(tmp_path: Path) -> None:
    """Round 1 has only ``serve``. Round 2 adds ``outer``, which gives it a size of 4 whatever the packet is."""
    place = usable(target(("parse",)))
    before = decide(tmp_path, place, SOURCE, Asked("yes"))
    after, source = scene()
    done = decide(tmp_path, place.changed("next", *after.functions), source, Asked("yes"), before=before)
    assert done.decided == {"V-1": UNDECIDED}


def test_what_a_direct_caller_makes_sure_of_itself_stays_refuted_when_its_callers_change(tmp_path: Path) -> None:
    place = usable(target(("parse",)))
    before = decide(tmp_path, place, SOURCE, Asked("no"))
    after, source = scene()
    asks = Asked("no")
    done = decide(tmp_path, place.changed("next", *after.functions), source, asks, before=before)
    assert (before.decided, done.decided, asks.about_callers) == ({"V-1": REFUTED}, {"V-1": REFUTED}, [])


@pytest.mark.parametrize("where", [GENERATED, LIBRARY], ids=["generated", "library"])
def test_a_direct_caller_without_source_leaves_the_claim_undecided(tmp_path: Path, where: Mapping[str, Any]) -> None:
    """``serve`` calls ``parse`` only through ``invoke``, so the agent sees no caller of ``parse``."""
    place, source = scene()
    place, asks = through(place, "serve", "parse", where), Asked("no")
    before = decide(tmp_path, place, source, asks)
    after = decide(tmp_path, edited(place, "serve"), source, Asked("no"), before=before)
    assert (before.decided, after.decided) == ({"V-1": NO_SOURCE}, {"V-1": NO_SOURCE})
    named = "NO SOURCE HERE, BUT THEY CALL THE FUNCTION DIRECTLY: invoke, called by serve (src/packet.cpp:9)."
    assert [row for request in asks.about_callers for row in request["omitted"] if row.startswith("NO SOURCE")] == [named]
