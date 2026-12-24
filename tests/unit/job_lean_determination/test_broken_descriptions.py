"""A search that sees a real function break its description: what that stops, and what ends it."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.compare.inputs import read_case
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.claims import Claim, SourceLocation
from appsec_review.lean.determination.counterexample import BrokenDescription, SearchResult
from appsec_review.lean.determination.description_tests import input_sha256
from appsec_review.lean.determination.model import RepeatedInput
from appsec_review.lean.determination.proposition import FrozenProposition
from tests.unit.job_lean_determination.run import Given, Ran, edited, finding, passes, run, target
from tests.unit.job_lean_determination.test_rounds import REFUTED, first, given, pinned
from tests.unit.lean_determination.examples import Target, describing, freeze, sha

STOPPED = ("undecided", "description_contradicted")
INPUT = "case 0 0 1 i 1"


def broke(statement: FrozenProposition, **changes: Any) -> SearchResult:
    """A search in which the real ``recv`` did what its description rules out, and the model did the same as the code."""
    return passes(statement, contradictions=(BrokenDescription(
        "external:recv", statement.function_id, INPUT, 0, "returns", "it did not return", ("-O0",), sha("binary"), 1,
        sha(f"log of {statement.function_id}")),), **changes)


def descriptions() -> tuple[Target, Target]:
    """A target whose contract says something wrong about ``recv``, and the same target with corrected words, which
    the call that broke the wrong ones fits."""
    wrong = pinned(target(**describing("parse")))
    fact, = wrong.facts
    return wrong, replace(wrong, name="corrected", facts=(
        replace(fact, statement="recv returns or ends.", lean_expr="returns or ends"),),
        recorded=(("parse", {"repeated": (RepeatedInput(input_sha256(INPUT)),)}),))


def in_unrelated(place: Target) -> Claim:
    row = next(row for row in place.functions if row.linkage_name == "unrelated")
    return finding(place, 2, statement="unrelated reads one byte past a short packet.",
                   locations=(SourceLocation(row.source_path, row.start_line, row.start_line, None, "unrelated"),))


def frozen(place: Target, row: Claim, *args: Any, **changes: Any) -> FrozenProposition:
    return freeze(place, row, *args, function_id="unrelated" if row.claim_id == "V-2" else "parse", **changes)


@pytest.mark.parametrize("finder, other", [("V-1", "V-2"), ("V-2", "V-1")])
def test_it_stops_every_refutation_that_rests_on_the_description(tmp_path: Path, finder: str, other: str) -> None:
    """Both functions call ``recv``, and neither calls the other. Only the search for ``finder`` sees it."""
    place = pinned(target(scope=("parse", "read_u16", "unrelated"), **describing("parse", "unrelated")))
    now = run(tmp_path, Given.of(place, finding(place), in_unrelated(place), freezes=frozen),
              searched=lambda row, statement: broke(statement) if row.claim_id == finder else passes(statement))
    assert now.decided == dict.fromkeys(("V-1", "V-2"), STOPPED) and not now.disagreements
    assert now.results[other].undecided_subject == "external:recv" and "a real call" in now.results[other].explanation
    row = {"V-1": finding(place), "V-2": in_unrelated(place)}[other]
    later = run(tmp_path, Given.of(place, row, freezes=frozen), name="run-2", previous=[now.as_round()])
    assert later.decided == {other: STOPPED} and not later.writer.requests


@pytest.mark.parametrize("finder, other", [("V-1", "V-2"), ("V-2", "V-1")])
def test_it_stops_refutations_of_every_contract_that_says_the_same(tmp_path: Path, finder: str, other: str) -> None:
    second = pinned(replace(target(), component="server", scope=("unrelated",), called=("unrelated",),
                            **describing("unrelated")))
    place = replace(pinned(target(**describing("parse"))), beside=(second,))

    def of(place: Target, *claims: str) -> Given:
        home = {"V-1": place, "V-2": place.beside[0]}
        rows = {"V-1": finding(place), "V-2": in_unrelated(place)}
        parts = [Given.of(home[name], rows[name], freezes=frozen) for name in claims]
        return replace(parts[0], target=place, claims=tuple(row for part in parts for row in part.claims),
                       statements=tuple(row for part in parts for row in part.statements),
                       checks=tuple(row for part in parts for row in part.checks))

    now = run(tmp_path, of(place, "V-1", "V-2"),
              searched=lambda row, statement: broke(statement) if row.claim_id == finder else passes(statement))
    assert now.decided == dict.fromkeys(("V-1", "V-2"), STOPPED)
    later = run(tmp_path, of(edited(place, "serve"), other), name="run-2", **now.as_run())
    assert later.decided == {other: STOPPED} and not later.writer.requests


def test_an_input_can_show_a_wrong_description_and_a_wrong_model(tmp_path: Path) -> None:
    """Then a corrected description ends only the first."""
    wrong, right = descriptions()
    before = first(tmp_path, wrong, searched=lambda _, statement: broke(statement, disagreements=("n = 3: 0 and 7",)))
    (one,), (two,) = before.contradictions, before.disagreements
    assert (one.assumption.id, two.function_id, before.unit["contradictions"]) == ("external:recv", "parse", 1)
    now = run(tmp_path, given(right), name="run-2", previous=[before.as_round()])
    assert now.decided == {"V-1": ("undecided", "model_contradicted")}


def test_the_comparison_can_read_the_input_back(tmp_path: Path) -> None:
    done = first(tmp_path, descriptions()[0], searched=lambda _, statement: broke(statement))
    (found,), = (row.contradictions for row in done.contradictions)
    assert found.case == read_case(found.case).line("case", 0)


def test_a_corrected_description_ends_it_until_the_wrong_one_is_back(tmp_path: Path) -> None:
    wrong, right = descriptions()
    before = first(tmp_path, wrong, searched=lambda _, statement: broke(statement))
    assert before.decided == {"V-1": STOPPED}
    assert wrong.manifest.function("parse").model_sha256 == right.manifest.function("parse").model_sha256

    def after(place: Target, name: str, previous: RoundBundle) -> Ran:
        return run(tmp_path, given(place), name=name, previous=[previous])

    untried = after(replace(right, recorded=()), "run-1b", before.as_round())
    assert untried.decided == {"V-1": ("undecided", "description_tests_missing")}
    corrected = after(right, "run-2", before.as_round())
    assert corrected.decided == REFUTED
    saved = corrected.as_round(before.as_round())
    assert after(edited(right, "parse"), "run-3", saved).decided == REFUTED
    assert after(wrong, "run-4", saved).decided == {"V-1": STOPPED}
