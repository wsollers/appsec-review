"""What the job keeps, tries again or gives up of the decisions of an earlier run."""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import fields, replace
from functools import cached_property
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.jobs.artifacts import LEAN_DESCRIPTION_TESTS
from appsec_review.jobs.job_lean_determination import decide
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract, Precondition
from appsec_review.lean.determination.counterexample import SearchResult
from appsec_review.lean.determination.model import Rechecked
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.vocabulary import DecisionBasis, DependencyKind, FailureClass, UndecidedReason
from appsec_review.reporting.formalization_answers import answers_from_parts
from tests.unit.job_lean_determination.run import (
    Calling,
    Given,
    Ran,
    Writer,
    differing,
    edited,
    fails,
    finding,
    gives_up,
    lemma,
    lemmas,
    needs,
    passes,
    proves,
    run,
    target,
)
from tests.unit.job_lean_statement_check import scene
from tests.unit.lean_determination.examples import (
    RECV,
    Target,
    closed,
    contradicting,
    describing,
    function,
    seen,
    sha,
    throwing,
    tool,
)
from tests.unit.lean_determination.runs import make_run, no_contract

OTHER_PROOF = "by\n  decide"
REFUTED, CONFIRMED = {"V-1": ("refuted", None)}, {"V-1": ("confirmed", None)}


def given(place: Target) -> Given:
    return Given.of(place, finding(place))


def kept(before: Ran, place: Target) -> Given:
    """The same claim in the next snapshot, with the statement that the freeze job left as it was."""
    return Given.of(place, finding(place), freezes=lambda *_: before.given.statements[0])


def first(root: Path, place: Target | None = None, **answers: object) -> Ran:
    return run(root, given(place or target()), **answers)


@pytest.mark.parametrize("named", ["", "bundle.json"], ids=["folder", "file"])
def test_a_decision_is_kept_when_nothing_it_rests_on_changed(tmp_path: Path, named: str) -> None:
    before = first(tmp_path)
    done = run(tmp_path, kept(before, edited(before.given.target, "unrelated")), name="run-2",
               previous=[before.as_round()], named=named)
    assert done.decided == REFUTED and not done.bench.used and not done.writer.requests
    result, old = done.results["V-1"], before.results["V-1"]
    assert (result.basis, result.previous.result, result.proof) == (DecisionBasis.CARRIED_OVER, old.ref, old.proof)
    assert (done.row().route.value, done.row().cost.wall_ms) == ("kept", 0)


def test_a_claim_that_the_time_was_too_short_for_is_decided_in_the_next_run(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as over:
        over.setattr(decide, "time", SimpleNamespace(monotonic=lambda: float("inf")))
        before = first(tmp_path)
    assert before.decided == {"V-1": ("undecided", "not_reached")}
    done = run(tmp_path, kept(before, edited(before.given.target, "unrelated")), name="run-2",
               previous=[before.as_round()])
    assert done.decided == REFUTED


def test_another_checker_checks_the_old_proof_without_a_model_call(tmp_path: Path) -> None:
    before = first(tmp_path)
    checker = replace(before.given.target.checker, sha256="7" * 64)
    done = run(tmp_path, kept(before, edited(before.given.target, "unrelated", checker=checker)), name="run-2",
               previous=[before.as_round()])
    assert done.decided == REFUTED and not done.writer.requests
    result, old = done.results["V-1"], before.results["V-1"]
    assert (result.basis, result.evidence_from.result) == (DecisionBasis.RECHECKED, old.ref)
    assert result.proof.checker == checker and done.row().route.value == "rechecked"


def test_a_proof_in_several_modules_is_checked_again_as_a_whole(tmp_path: Path) -> None:
    before = first(tmp_path, Calling.of(target()), writer=Writer.in_turn(
        needs("read_u16"), lemmas(lemma("small")), proves("by\n  exact read_u16_1.small")))
    done = run(tmp_path, kept(before, edited(before.given.target, "unrelated", checker=replace(
        before.given.target.checker, sha256="7" * 64))), name="run-2", previous=[before.as_round()])
    old, new = before.results["V-1"].proof.modules, done.results["V-1"].proof.modules
    assert done.decided == REFUTED and len(old) == 2 and new == old and set(done.sources) == {row.sha256 for row in old}


def test_the_failures_that_a_finding_reports_are_asked_once_and_can_only_become_harder_to_show(tmp_path: Path) -> None:
    def later(before: Ran) -> Given:
        return Given.unnamed(edited(before.given.target, "unrelated"), lambda *_: before.given.statements[0])

    waiting = run(tmp_path, Given.unnamed(target()))
    assert waiting.decided == {"V-1": ("undecided", "failure_class_not_confirmed")}
    first_round = waiting.as_round()
    answered = run(tmp_path, later(waiting).read_as(FailureClass.OUT_OF_BOUNDS), name="run-2", previous=[first_round])
    assert answered.decided == REFUTED
    second_round = answered.as_round(first_round)
    kept = run(tmp_path, later(answered), name="run-3", previous=[second_round])
    assert kept.decided == REFUTED and not kept.bench.used and kept.row().route.value == "kept"
    refused = run(tmp_path, later(answered).read_as(said="nothing found"), name="run-4", previous=[second_round])
    assert refused.decided == {"V-1": ("undecided", "failure_class_not_confirmed")} and not refused.writer.requests


def test_a_claim_with_another_statement_is_decided_from_the_start(tmp_path: Path) -> None:
    before = first(tmp_path)
    more = Precondition("short", "a packet has at most 1500 bytes", "n.toNat <= 1500", ("caller-length",))
    done = run(tmp_path, given(edited(before.given.target, "parse", on_entry=(more,))), name="run-2",
               previous=[before.as_round()], writer=Writer.in_turn(proves(OTHER_PROOF)),
               refuses=lambda text: None if "decide" in text else "unsolved goals")
    result, old = done.results["V-1"], before.results["V-1"]
    assert done.decided == REFUTED and result.basis is DecisionBasis.REDONE
    assert result.previous.result == old.ref and result.evidence_from is None
    assert done.steps()[-2:] == [("rerun", "not_found"), ("proof", "found")]
    (request,) = done.writer.requests
    assert "earlier_proof" not in json.dumps(request.summary)


def test_a_function_that_only_compiles_differently_keeps_a_proof_that_still_holds(tmp_path: Path) -> None:
    before = first(tmp_path)
    done = run(tmp_path, given(edited(before.given.target, "parse")), name="run-2", previous=[before.as_round()])
    result = done.results["V-1"]
    assert done.decided == REFUTED and result.basis is DecisionBasis.RECHECKED and not done.writer.requests
    assert [name for name, _ in done.steps()] == ["counterexample", "sensitivity", "rerun"]


def test_an_old_proof_that_no_longer_holds_is_withdrawn(tmp_path: Path) -> None:
    before = first(tmp_path)
    done = run(tmp_path, given(edited(before.given.target, "parse")), Writer.in_turn(gives_up("a bound")),
               name="run-2", previous=[before.as_round()], refuses=lambda _: "unsolved goals")
    result = done.results["V-1"]
    assert done.decided == {"V-1": ("undecided", "no_proof_or_counterexample")}
    assert (result.basis, result.previous.result) == (DecisionBasis.WITHDRAWN, before.results["V-1"].ref)
    assert [name for name, _ in done.steps()] == ["counterexample", "sensitivity", "rerun", "proof"]
    assert "omega" in done.writer.requests[0].summary["earlier_proof"]["modules"][0]["lean"]


class LibraryPin(Target):
    """``RECV`` is pinned to its library alone, so an edit elsewhere in the program does not change it."""

    @cached_property
    def contract(self) -> ComponentContract:
        made = super().contract
        return closed(replace(made, assumptions=tuple(
            replace(row, describes=RECV.describes) if row.assumption_id == RECV.assumption_id else row
            for row in made.assumptions)))


def pinned(place: Target) -> LibraryPin:
    return LibraryPin(**{row.name: getattr(place, row.name) for row in fields(Target)})


def test_a_refutation_is_reopened_when_a_real_call_contradicts_a_description_that_it_uses(tmp_path: Path) -> None:
    """The call is made by a function that the finding has nothing to do with, and only that one changed."""
    place = pinned(target(scope=("parse", "read_u16", "unrelated"), **describing("parse", "unrelated")))
    before = first(tmp_path, place)
    assert before.decided == REFUTED
    fits = run(tmp_path, kept(before, edited(place, "unrelated")), name="run-2", previous=[before.as_round()])
    assert fits.decided == REFUTED and fits.results["V-1"].basis is DecisionBasis.CARRIED_OVER
    done = run(tmp_path, kept(before, edited(place, "unrelated", recorded=(contradicting("unrelated"),))),
               name="run-3", previous=[before.as_round()])
    result = done.results["V-1"]
    assert done.decided == {"V-1": ("undecided", "description_contradicted")} and not done.writer.requests
    assert result.undecided_subject == RECV.assumption_id
    assert (result.basis, result.previous.result) == (DecisionBasis.WITHDRAWN, before.results["V-1"].ref)


def test_a_refutation_is_reopened_when_a_real_call_of_another_contract_contradicts_its_description(tmp_path: Path) -> None:
    """Both contracts say the same about ``recv``. The code and the contract of the finding stay as they were."""
    other = pinned(replace(target(), component="server", scope=("unrelated",), called=("unrelated",),
                           **describing("unrelated")))
    place = replace(pinned(target(**describing("parse"))), beside=(other,))
    before = first(tmp_path, place)
    assert before.decided == REFUTED
    after = edited(place, "unrelated")
    fits = run(tmp_path, kept(before, after), name="run-2", **before.as_run())
    assert fits.decided == REFUTED and fits.results["V-1"].basis is DecisionBasis.CARRIED_OVER
    wrong = replace(after, beside=(replace(after.beside[0], recorded=(contradicting("unrelated"),)),))
    done = run(tmp_path, kept(before, wrong), name="run-3", **before.as_run())
    result = done.results["V-1"]
    assert done.decided == {"V-1": ("undecided", "description_contradicted")} and not done.writer.requests
    assert result.undecided_subject == RECV.assumption_id
    assert (result.basis, result.previous.result) == (DecisionBasis.WITHDRAWN, before.results["V-1"].ref)


def test_nothing_is_refuted_when_the_tests_of_a_description_are_gone(tmp_path: Path) -> None:
    place = given(target(**describing("parse")))
    assert run(tmp_path, place).decided == REFUTED
    done = run(tmp_path, place, name="run-2", without=[LEAN_DESCRIPTION_TESTS])
    assert done.decided == {"V-1": ("undecided", "description_tests_missing")} and not done.writer.requests
    gap, = done.unit["gaps"]
    assert gap["scope_id"] == "packet" and gap["reason"].startswith("packet: 1 record(s)")


def test_a_refutation_is_reopened_when_a_function_outside_the_contract_starts_to_catch(tmp_path: Path) -> None:
    """The refutation assumes that an exception from ``recv`` ends the program. Only ``main`` changes."""
    place = pinned(target()).changed(
        "one", function("main", 61, "main", ("serve",)), **throwing(("server", True)))
    before = first(tmp_path, place)
    assert before.decided == REFUTED
    done = run(tmp_path, kept(before, edited(place, "main", **throwing(("server", False)))), name="run-2",
               previous=[before.as_round()])
    result = done.results["V-1"]
    assert done.decided == {"V-1": ("undecided", "assumption_unconfirmed")}
    assert (result.basis, result.undecided_subject) == (DecisionBasis.WITHDRAWN, RECV.assumption_id)
    assert [(row.kind, row.subject) for row in done.row().item.changes] == [
        (DependencyKind.UNCAUGHT_EXCEPTIONS, RECV.assumption_id)]
    assert result.previous.result == before.results["V-1"].ref
    assert not done.writer.requests and not done.used("check")


@pytest.mark.parametrize("wrong", ["V-1", "V-2"], ids=["earlier", "now"])
def test_a_disagreement_of_another_round_or_claim_stops_a_refutation(tmp_path: Path, wrong: str) -> None:
    """V-2 is new in the second round. The model of ``parse`` is the same in both."""
    def searched(row: Claim, statement: FrozenProposition) -> SearchResult:
        found = ("n = 3: the model returned 0 and the code 7",) if row.claim_id == wrong else ()
        return passes(statement, disagreements=found)

    before = first(tmp_path, searched=searched)
    place = before.given.target
    done = run(tmp_path, Given.of(place, finding(place), finding(place, 2)), name="run-2",
               previous=[before.as_round()], searched=searched)
    assert {name: outcome for name, (outcome, _) in done.decided.items()} == {"V-1": "undecided", "V-2": "undecided"}


WRONG = "n = 3: the model returned 0 and the code 7"


@pytest.mark.parametrize("change", [
    lambda place: edited(place, "parse"),
    lambda place: edited(place, "read_u16"),
    lambda place: place.changed("next", function("read_u16_a", 1, "read"),
                                function("parse", 11, "parse", ("read_u16_a",)), removed=("read_u16",)),
], ids=["own-code", "called-code", "called-name"])
def test_a_disagreement_outlives_a_change_of_the_code(tmp_path: Path, change: Callable[[Target], Target]) -> None:
    """The next search doesn't hit the input again, and nothing ran it with the new model."""
    before = first(tmp_path, target(scope=("parse",)),
                   searched=lambda _, statement: passes(statement, disagreements=(WRONG,)))
    place = change(before.given.target)
    done = run(tmp_path, given(place), name="run-2", previous=[before.as_round()])
    assert done.decided == {"V-1": ("undecided", "model_contradicted")} and not done.writer.requests


@pytest.mark.parametrize("name", ["parse", "read_u16"])
def test_a_difference_that_the_comparison_found_stops_a_refutation(tmp_path: Path, name: str) -> None:
    place = target()
    done = run(tmp_path, given(place), files=differing(given(place), seen(place, name, claim=None)))
    assert done.decided == {"V-1": ("undecided", "model_contradicted")} and not done.writer.requests
    assert f"The comparison of {name} found it: n = 3: 0 and 7" in done.results["V-1"].explanation
    assert not done.unit["gaps"] and not done.disagreements


def test_a_disagreement_ends_when_the_comparison_ran_the_input_again(tmp_path: Path) -> None:
    before = first(tmp_path, searched=lambda _, statement: passes(statement, disagreements=(WRONG,)))
    item, = before.disagreements
    place = before.given.target.changed("next", translator=tool("translator", "2"), rewritten=("parse", "read_u16"))
    record = place.compared.correspondences["parse"]
    again = replace(record, tested=replace(record.tested, rechecked=(
        Rechecked(item.ref.sha256, functions=("parse", "read_u16")),)))
    done = run(tmp_path, given(replace(place, kept=(again,))), name="run-2", previous=[before.as_round()])
    assert done.decided == REFUTED and not done.unit["gaps"]


@pytest.mark.parametrize("changed", ["read_u16", "parse"])
def test_a_corrected_translator_still_counts_when_the_code_changes_later(tmp_path: Path, changed: str) -> None:
    """The decision names the comparisons it relies on, and the report comes to the same decision."""
    before = first(tmp_path, searched=lambda _, statement: passes(statement, disagreements=(WRONG,)))
    item, = before.disagreements

    def again(place: Target) -> Given:
        record = place.compared.correspondences["parse"]
        return given(replace(place, kept=(replace(record, tested=replace(record.tested, rechecked=(
            Rechecked(item.ref.sha256, functions=("parse", "read_u16")),))),)))

    def problems(bundle: RoundBundle) -> tuple[str, ...]:
        found, = answers_from_parts("list-1", [[bundle]], {row.source_id: row.sha256 for row in bundle.claims.sources}).rows.values()
        assert found.outcome == "refuted"
        return found.problems

    corrected = replace(before.given.target, name="corrected", earlier=before.given.target,
                        translator=tool("translator", "2"), rewritten=("parse", "read_u16"))
    second = run(tmp_path, again(corrected), name="run-2", previous=[before.as_round()])
    two = second.as_round(before.as_round())
    third = run(tmp_path, again(edited(corrected, changed)), name="run-3", previous=[two])
    three = third.as_round(two)
    agreed = [row.given.target.compared.correspondences["parse"].ref for row in (second, third)]

    assert second.decided == third.decided == REFUTED and not third.unit["gaps"]
    used = {row.function_id: [(use.disagreement, use.record) for use in row.ended]
            for row in third.results["V-1"].correspondence}
    kept_name = "parse" if changed == "read_u16" else "read_u16"
    assert used == {name: [(item.ref.sha256, agreed[name != kept_name])] for name in ("parse", "read_u16")}
    assert not problems(three)
    assert problems(replace(three, kept_clearances=()))


@pytest.mark.parametrize("changes, said", [
    ({}, "read_u16_a has the same name or code"),
    ({"representation_sha256": sha("another body")}, "Nothing modeled has the same name or code"),
], ids=["same-code", "other-code"])
def test_a_gap_names_a_function_with_a_wrong_model_that_no_build_has_any_more(
        tmp_path: Path, changes: dict[str, str], said: str) -> None:
    before = first(tmp_path, target(scope=("parse",)),
                   searched=lambda _, statement: passes(statement, disagreements=(WRONG,)))
    item, = before.disagreements
    rows = before.given.target.graph.rows
    place = before.given.target.changed(
        "next", replace(rows["read_u16"], linkage_name="read_u16_a", **changes),
        replace(rows["parse"], callees=("read_u16_a",)), removed=("read_u16",))
    done = run(tmp_path, given(place), name="run-2", previous=[before.as_round()])
    gap, = (row for row in done.unit["gaps"] if row["scope_id"] == item.disagreement_id)
    assert "where read_u16 can have run" in gap["reason"] and said in gap["reason"]


def test_a_confirmed_claim_is_not_refuted_while_its_code_is_the_same(tmp_path: Path) -> None:
    before = first(tmp_path, searched=lambda _, statement: fails(statement))
    assert before.decided == CONFIRMED
    checker = replace(before.given.target.checker, sha256="7" * 64)
    place = edited(before.given.target, "unrelated", checker=checker)
    done = run(tmp_path, kept(before, place), name="run-2", previous=[before.as_round()])
    assert done.decided == {"V-1": ("undecided", "conflicting_evidence")}
    assert done.results["V-1"].previous.result == before.results["V-1"].ref


def test_a_claim_that_no_contract_covered_before_follows_that_decision(tmp_path: Path) -> None:
    place = target()
    row = finding(place)
    before = make_run(place, (row,), (), (no_contract(row),))
    done = run(tmp_path, given(edited(place, "unrelated")), previous_run=before.saved)
    result = done.results["V-1"]
    assert done.decided == REFUTED and result.basis is DecisionBasis.REDONE
    assert result.previous == before.decision("V-1") and result.evidence_from is None


@pytest.mark.parametrize(("name", "outcome"), [("unrelated", ("undecided", "conflicting_evidence")),
                                               ("parse", ("refuted", None))])
def test_a_confirmation_under_another_contract_stands_while_the_code_is_the_same(
        tmp_path: Path, name: str, outcome: tuple[str, str | None]) -> None:
    before = first(tmp_path, searched=lambda _, statement: fails(statement))
    done = run(tmp_path, given(edited(before.given.target, name, component="other")), name="run-2",
               previous=[before.as_round()])
    result = done.results["V-1"]
    assert done.decided == {"V-1": outcome} and done.row().contract_id == "other"
    assert result.previous.result == before.results["V-1"].ref and result.evidence_from is None


def without_parse(place: Target) -> Target:
    serve = next(row for row in place.functions if row.linkage_name == "serve")
    return place.changed("next", replace(serve, callees=("read_u16",), representation_sha256=sha("serve alone")),
                         removed=("parse",), scope=("read_u16", "serve"))


def gone(place: Target) -> Given:
    """What the freeze job leaves of a claim whose function no build has any more."""
    row = finding(place)
    return Given.of(place, row, settled=(undecided(
        row, UndecidedReason.CODE_NOT_TRACEABLE, "The source must be searched to confirm it."),))


WITHOUT_PARSE = "\n".join(line for number, line in enumerate(scene.SOURCE.splitlines(), 1) if not 6 <= number <= 8)


def test_code_is_removed_only_when_the_source_has_no_definition_of_it(tmp_path: Path) -> None:
    before = first(tmp_path)
    place = without_parse(before.given.target)
    done = run(tmp_path, gone(place), name="run-2", previous=[before.as_round()], source=WITHOUT_PARSE)
    assert done.decided == {"V-1": ("code_removed", None)} and done.row().route.value == "removed"
    assert done.steps() == [("source_search", "not_found")] and done.saved("source-search/*/search.json")

    still = run(tmp_path, gone(place), name="run-3", previous=[before.as_round()])
    assert still.decided == {"V-1": ("undecided", "code_not_traceable")}
    assert still.steps() == [("source_search", "found")]


def test_code_that_another_build_still_has_is_not_removed(tmp_path: Path) -> None:
    before = first(tmp_path)
    place = without_parse(before.given.target)
    other = replace(before.given.target.changed("next").graph.inventory, build_profile="debug")
    done = run(tmp_path, replace(gone(place), other_builds=(other,)), name="run-2", previous=[before.as_round()],
               source=WITHOUT_PARSE)
    assert done.decided == {"V-1": ("undecided", "code_not_traceable")}
    assert "debug" in done.results["V-1"].explanation and not done.steps()
