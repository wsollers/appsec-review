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
from appsec_review.jobs.job_lean_correspondence.broken import Checked, Replay, input_sha256, open_inputs
from appsec_review.jobs.job_lean_correspondence.correspond import ComponentRound
from appsec_review.jobs.job_lean_correspondence.shared import SharedComparisons
from appsec_review.lean.compare.descriptions import CallChecks, Contradiction
from appsec_review.lean.determination.bundle import save_bundle
from appsec_review.lean.determination.description_tests import (
    ComparedPart,
    checkable_descriptions,
    description_sha256,
    index_tests,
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


def left(done: ComponentRound, *earlier: DescriptionTests, now: Target = NEW) -> list[str]:
    rows = open_inputs(earlier, [Checked(now.contract, now.manifest, tuple(done.described.values()))], "compare.x")
    assert not any(row["retryable"] for row in rows)
    assert {row["scope_id"] for row in rows} <= {RECV.assumption_id}
    return [row["reason"] for row in rows]


def contradicted(done: ComponentRound, *earlier: DescriptionTests, now: Target = NEW) -> list[str | None]:
    """The inputs that count against the description as it is now."""
    part = ComparedPart(now.contract, now.manifest, done.records, tuple(done.described.values()))
    text = checkable_descriptions(now.contract, now.manifest)[RECV.assumption_id]
    return [row.found.case for row in index_tests([part], earlier)[description_sha256(text, now.contract)].contradictions]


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
    ({"transcript": "", **checks(not_run="calls recv, which no run may call")}, "calls recv, which no run may call"),
    ({"reason": "no input generator for a callback"}, "no input generator for a callback"),
], ids=["lost", "does-not-fit", "not-callable", "not-compared"])
def test_an_input_that_cannot_run_any_more_is_named_and_blocks_nothing(result: dict[str, Any], why: str) -> None:
    before = wrong()
    done = run(NEW, Fake({**ALL_GOOD, "parse": {**ALL_GOOD["parse"], **result}}), broken=[before])

    row, = closed(by_function(done)["parse"]).repeated
    assert row.input_sha256 == DIGEST and why in (row.problem or "")
    gap, = left(done, before)
    assert RECV.assumption_id in gap and "parse" in gap and DIGEST[:12] in gap and why in gap
    assert contradicted(done, before) == []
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
    assert Replay((*rows, other), "stopped").problem("recv", {1, 3} if problem or len(calls) > 1 else {1}) == problem


@pytest.mark.parametrize("changes, now, why", [
    ({"function_id": "gone"}, NEW, "no compared model has the function"),
    ({"function_id": "read_u16"}, NEW, "the function no longer calls it"),
], ids=["function-gone", "no-call"])
def test_a_function_that_no_longer_makes_the_call_is_named(changes: dict[str, Any], now: Target, why: str) -> None:
    before, fake = wrong(**changes), Fake(ALL_GOOD)
    done = run(now, fake, broken=[before])
    gap, = left(done, before)
    assert fake.again == [] and why in gap and DIGEST[:12] in gap


def test_a_call_without_its_input_counts_against_the_corrected_text_as_well() -> None:
    before, fake = wrong(case=None), Fake(ALL_GOOD)
    done = run(NEW, fake, broken=[before])
    assert fake.again == [] and contradicted(done, before) == [None]
    gap, = left(done, before)
    assert "was not kept" in gap and "counts against the new text" in gap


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
