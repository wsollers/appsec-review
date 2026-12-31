"""Inputs that broke an earlier text of a description run again, and a call that nobody could check again is named."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_lean_correspondence import job as correspondence_job
from appsec_review.jobs.job_lean_correspondence.broken import Replay, open_gaps
from appsec_review.jobs.job_lean_correspondence.correspond import ComponentRound
from appsec_review.jobs.job_lean_correspondence.shared import SharedComparisons
from appsec_review.lean.compare.descriptions import CallChecks, Contradiction
from appsec_review.lean.determination.bundle import save_bundle
from appsec_review.lean.determination.description_tests import (
    ComparedPart,
    DescriptionRecord,
    checkable_descriptions,
    description_sha256,
    index_tests,
    input_sha256,
    told,
)
from appsec_review.lean.determination.model import DescriptionTests, RepeatedInput
from tests.unit.job_lean_claim_intake.review import undecided_round
from tests.unit.job_lean_correspondence.fakes import Fake, run, saved, update_of
from tests.unit.job_lean_correspondence.test_described import ALL_GOOD, WRONG, by_function, checks, dispositions, target
from tests.unit.job_lean_correspondence.test_job import context, execute, install, published
from tests.unit.job_lean_correspondence.test_shared import BUDGET, OTHER
from tests.unit.lean_determination.examples import RECV, Target, claim, closed

CASE = "3 0 p 4 00000000"
DIGEST = input_sha256(CASE)
OLD, NEW = target(), target("returns")
KEPT = [RECV.assumption_id, 1, "kept", "", ""]


def ran(*calls: Sequence[Any], case: str = CASE, **row: Any) -> dict[str, str]:
    """The transcript of a comparison that ran a saved input."""
    rows = [{"function": "parse"}, {"case": 0, "result": "value"},
            {"case": 1, "result": "value", "why": "", "calls": list(calls), **row, "again": input_sha256(case)}]
    return {"transcript": "".join(json.dumps(one) + "\n" for one in rows)}


def wrong(old: Target = OLD, **changes: Any) -> DescriptionTests:
    """A call in ``parse`` that broke the text of ``old`` in an earlier round."""
    found = by_function(run(old, Fake({**ALL_GOOD, "parse": WRONG})))["parse"]
    return replace(found, contradictions=(replace(found.contradictions[0], **changes),))


def part_of(done: ComponentRound, now: Target = NEW) -> ComparedPart:
    return ComparedPart(now.contract, now.manifest, done.records, tuple(done.described.values()))


def left(done: ComponentRound, *earlier: DescriptionTests, now: Target = NEW) -> list[str]:
    rows = open_gaps([part_of(done, now)], earlier, "compare.x")
    assert not any(row["retryable"] for row in rows)
    assert {row["scope_id"] for row in rows} <= {RECV.assumption_id}
    return [row["reason"] for row in rows]


def contradicted(done: ComponentRound, *earlier: DescriptionTests, now: Target = NEW) -> list[str | None]:
    """The inputs that count against the description as it is now."""
    return [row.found.case for row in known(done, *earlier, now=now).contradictions]


def known(done: ComponentRound, *earlier: DescriptionTests, now: Target = NEW) -> DescriptionRecord:
    """What the decisions of this round know about the description as it is now."""
    text = checkable_descriptions(now.contract, now.manifest)[RECV.assumption_id]
    return index_tests([part_of(done, now)], earlier)[description_sha256(text, now.contract)]


def test_a_call_that_breaks_the_corrected_text_as_well_counts_against_it() -> None:
    first = run(OLD, Fake({**ALL_GOOD, "parse": WRONG}))
    before = by_function(first)["parse"]
    fake = Fake({**ALL_GOOD, "parse": {**WRONG, **ran([RECV.assumption_id, 1, "contradicted", "changes", "byte 0"])}})
    second = run(NEW, fake, saved(OLD, first), broken=[before])

    assert fake.again == [{"parse": (CASE,)}]
    assert second.records["parse"].ref == first.records["parse"].ref
    assert closed(by_function(second)["parse"]).repeated == (RepeatedInput(DIGEST),)
    assert contradicted(second, before) == [CASE] and left(second, before) == []

    again = Fake()
    third = run(NEW, again, saved(NEW, second), broken=[before])
    assert again.calls == [] and third.described == second.described, "one run is enough for each text"
    back = Fake(ALL_GOOD)
    run(OLD, back, saved(NEW, second), broken=[before])
    assert back.calls and back.again == [], "the text that it broke already has the contradiction"


def test_a_corrected_text_that_allows_the_call_is_free_of_the_contradiction() -> None:
    before = wrong()
    done = run(NEW, Fake({**ALL_GOOD, "parse": {**ALL_GOOD["parse"], **ran(KEPT)}}), broken=[before])
    assert by_function(done)["parse"].repeated == (RepeatedInput(DIGEST),)
    assert contradicted(done, before) == left(done, before) == []


@pytest.mark.parametrize("result, why", [
    (ran(case="another"), "the comparison did not report on the input"),
    ({"transcript": json.dumps({"again": DIGEST, "result": "open", "why": "it has 2 parameters"})}, "it has 2 parameters"),
    (ran([RECV.assumption_id, 1, "undecided", "", "byte 3 is not set"]), "could not be judged: byte 3 is not set"),
    (ran(), "led to no such call"),
    ({"transcript": "", **checks(not_run="calls recv, which no run may call")}, "calls recv, which no run may call"),
    ({"reason": "no input generator for a callback"}, "no input generator for a callback"),
], ids=["lost", "does-not-fit", "undecided", "same-code-without-the-call", "not-callable", "not-compared"])
def test_an_input_that_was_not_judged_again_stands_against_the_corrected_text(result: dict[str, Any], why: str) -> None:
    before = wrong()
    done = run(NEW, Fake({**ALL_GOOD, "parse": {**ALL_GOOD["parse"], **result}}), broken=[before])

    row, = closed(by_function(done)["parse"]).repeated
    assert row.input_sha256 == DIGEST and why in (row.problem or "")
    gap, = left(done, before)
    assert RECV.assumption_id in gap and "parse" in gap and DIGEST[:12] in gap and why in gap
    assert "Nothing is refuted" in gap
    item = known(done, before)
    assert item.contradictions == [] and [text for _, text in told(item.open)] == [gap], "both say the same"
    fake = Fake()
    run(NEW, fake, saved(NEW, done), broken=[before])
    assert fake.calls == []


@pytest.mark.parametrize("calls, problem", [
    ([(1, "contradicted")], None),
    ([(1, "uncovered")], None),
    ([(0, "undecided"), (1, "kept"), (3, "kept")], None),
    ([(1, "undecided"), (3, "kept")], "the call could not be judged: bytes"),
    ([(1, "kept"), (4, "undecided")], "the call could not be judged: bytes"),
    ([(1, "kept"), (2, "kept")], "the input led to no such call that could be checked: stopped"),
], ids=["contradicted", "uncovered", "kept", "first-undecided", "second-undecided", "second-missing"])
def test_each_call_that_broke_the_old_text_needs_an_answer(calls: list[tuple[int, str]], problem: str | None) -> None:
    rows = tuple(("recv", number, result, "bytes" if result == "undecided" else "") for number, result in calls)
    other = ("send", 3, "undecided", "another function")
    answer = Replay((*rows, other), "stopped", True).answer(DIGEST, "recv", {1, 3} if problem or len(calls) > 1 else {1})
    assert answer == RepeatedInput(DIGEST, problem, "no such call" in (problem or ""))


@pytest.mark.parametrize("changes, now, why", [
    ({"function_id": "gone"}, NEW, "no compared model has the function"),
    ({"function_id": "read_u16"}, NEW, "the function no longer calls it"),
], ids=["function-gone", "no-call"])
def test_a_function_that_no_longer_makes_the_call_is_named(changes: dict[str, Any], now: Target, why: str) -> None:
    before, fake = wrong(**changes), Fake(ALL_GOOD)
    done = run(now, fake, broken=[before])
    gap, = left(done, before)
    assert fake.again == [] and why in gap and DIGEST[:12] in gap and "refuted" not in gap
    assert known(done, before).open == []


@pytest.mark.parametrize("row, blocks", [
    ({}, False), ({"result": "error"}, False), ({"result": "inconclusive", "why": "time limit"}, True),
    ({"result": "mismatch"}, True),
], ids=["returned", "same-error", "stopped", "ended-differently"])
def test_changed_code_that_no_longer_makes_the_call_ends_what_the_call_said(row: dict[str, Any], blocks: bool) -> None:
    before = wrong()
    before = replace(before, basis=replace(before.basis, code_sha256="0" * 64))
    done = run(NEW, Fake({**ALL_GOOD, "parse": {**ALL_GOOD["parse"], **ran(**row)}}), broken=[before])
    gap, = left(done, before)
    assert "led to no such call" in gap and ("refuted" in gap) == blocks == bool(known(done, before).open)


def test_only_the_function_that_made_the_call_can_answer_for_it() -> None:
    before = wrong(function_id="serve")
    before = replace(before, basis=replace(before.basis, function_id="serve"))
    done = run(NEW, Fake(ALL_GOOD), broken=[before])
    assert [row.repeated for row in by_function(done).values()].count(()) == len(done.described) - 1
    mine = by_function(done)["serve"]
    other = {name: replace(row, repeated=(RepeatedInput(DIGEST),) if row is not mine else ())
             for name, row in done.described.items()}
    assert known(replace(done, described=other), before).open


def test_a_call_without_its_input_counts_against_the_corrected_text_as_well() -> None:
    before, fake = wrong(case=None), Fake(ALL_GOOD)
    done = run(NEW, fake, broken=[before])
    assert fake.again == [] and contradicted(done, before) == [None]
    gap, = left(done, before)
    assert "too long to be kept" in gap and "counts against the new text" in gap
    assert [row.outdated for row in known(done, before).contradictions] == [True]


def test_a_lost_input_of_code_that_has_changed_says_nothing_about_the_corrected_text() -> None:
    before = wrong(case=None)
    before = replace(before, basis=replace(before.basis, code_sha256="0" * 64))
    done = run(NEW, Fake(ALL_GOOD), broken=[before])
    gap, = left(done, before)
    assert contradicted(done, before) == [] and known(done, before).open == []
    assert "has changed since" in gap and "refuted" not in gap


def test_a_result_taken_over_from_another_contract_brings_its_answers() -> None:
    known, before, later = SharedComparisons(), wrong(), Fake(ALL_GOOD)
    plan = {**ALL_GOOD, "parse": {**ALL_GOOD["parse"], **ran(KEPT)}}
    for scene, fake in ((NEW, Fake(plan)), (replace(NEW, component=OTHER), later)):
        update = update_of(scene, fake, shared=known, broken=[before])
        budget = replace(BUDGET, clock=fake.clock)
        update.compare(budget)
    assert later.calls == []
    assert by_function(update.finish(budget))["parse"].repeated == (RepeatedInput(DIGEST),)


def test_the_job_reads_the_inputs_from_earlier_rounds_and_reports_those_left_open(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    before = wrong()
    fake = Fake({**ALL_GOOD, "parse": checks(undecided=Counter(bytes=1)) | ran([RECV.assumption_id, 1, "undecided", "", "bytes"])})
    install(monkeypatch, fake)
    ref = save_bundle(tmp_path / "round", replace(undecided_round(OLD, [claim(OLD)]), kept_description_tests=(before,)))
    rounds = [{"contract_id": OLD.contract.contract_id, "path": str((tmp_path / "round").relative_to(
        Path(correspondence_job.__file__).parents[4])), "sha256": ref.sha256}]
    job = context(tmp_path / "run", published(NEW, "p", OLD.contract.contract_id), NEW.graph.inventory,
                  {"previous_rounds": rounds})

    result = execute(job)

    assert fake.again == [{"parse": (CASE,)}] and result["terminal_status"] == "COMPLETED_WITH_GAPS"
    gap, = (row for row in result["gaps"] if DIGEST[:12] in row["reason"])
    assert gap["scope_id"] == RECV.assumption_id and "could not be judged: bytes" in gap["reason"]


def test_inputs_of_a_document_are_unique_and_need_a_reason_if_nothing_ran() -> None:
    done = run(NEW, Fake({**ALL_GOOD, "parse": {**ALL_GOOD["parse"], "reason": "no generator"}}))
    empty = by_function(done)["parse"]
    assert empty.not_run and "repeated" not in empty.to_dict()
    with pytest.raises(ValueError, match="did not run"):
        DescriptionTests.from_mapping(replace(empty, repeated=(RepeatedInput(DIGEST),)).to_dict())
    twice = (RepeatedInput(DIGEST), RepeatedInput(DIGEST, "why"))
    with pytest.raises(ValueError, match="repeated"):
        DescriptionTests.from_mapping(replace(by_function(done)["serve"], repeated=twice).to_dict())
