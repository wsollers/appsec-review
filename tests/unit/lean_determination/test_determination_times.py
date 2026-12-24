"""How long the Lean jobs took is on the page, and what the log of the run does not show is never a zero."""
from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.jobs.artifacts import LEAN_RUN_RECORD
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.observability.events import PipelineLog
from appsec_review.reporting.linked_page import render_markdown
from appsec_review.reporting.suite.lean_determination import LeanDecisions
from appsec_review.reporting.suite.lean_determination_pages import Places, decision_page
from appsec_review.reporting.suite.lean_determination_times import JobTime, job_times

from .examples import Target, claim
from .runs import DONE, Decided, Run, make_run

INTAKE, MODEL, OFF = "job_lean_claim_intake", "job_lean_model_generation", "job_lean_correspondence"
SAVING = LEAN_RUN_RECORD.job
RAN = (INTAKE, MODEL, DONE.job_id, SAVING)
Entry = tuple[int, str, str, int]  # second, event, job, attempt


def log(root: Path, entries: Iterable[Entry], broken: str = "") -> Path:
    path = PipelineLog(root).path
    path.parent.mkdir(parents=True)
    path.write_text("".join(json.dumps({
        "sequence": at, "timestamp": f"2026-01-01T{second // 3600:02}:{second // 60 % 60:02}:{second % 60:02}+00:00",
        "event_type": event, "job_id": job, "attempt_id": f"attempt_{attempt:04}"}) + "\n"
        for at, (second, event, job, attempt) in enumerate(entries, 1)) + broken, encoding="utf-8")
    return root


def lean_run() -> Run:
    """One undecided finding. ``OFF`` left nothing at all, as a job does that is switched off."""
    target = Target()
    row = claim(target)
    result = undecided(row, V.UndecidedReason.CORRESPONDENCE_MISSING, "No comparison ran.", contract=target.contract.ref)
    return make_run(target, (row,), (Decided(target, (result,)),), jobs=(
        replace(DONE, job_id=INTAKE), replace(DONE, job_id=MODEL), replace(DONE, job_id=OFF, status=None), DONE))


def page(root: Path) -> str:
    run = lean_run()
    decisions = LeanDecisions.of(run.saved, run.bundles)
    names = [*(row.job_id for row in decisions.record.jobs), SAVING]
    return render_markdown(decision_page(decisions, Places(None, {}), times=job_times(root, names)))


def rows(root: Path) -> dict[str, list[str]]:
    """The table of the page by job, with its last row under ``Sum``."""
    table = page(root).split("### Time from start to end")[1].split("\n###")[0].splitlines()
    cells = [[cell.strip(" `*") for cell in line.strip("|").split(" | ")] for line in table if line.startswith("|")]
    return {name: rest for name, *rest in cells[2:]}


def ran(names: Iterable[str], second: int = 0, took: int = 60) -> list[Entry]:
    return [entry for name in names for entry in (
        (second, "JOB_STARTED", name, 1), (second + took, "JOB_SUCCEEDED", name, 1))]


def test_all_attempts_of_a_job_are_added_up(tmp_path: Path) -> None:
    root = log(tmp_path, [
        (0, "JOB_STARTED", "a", 1), (5, "JOB_STARTED", "other", 1), (10, "JOB_FAILED", "a", 1),
        (100, "JOB_STARTED", "a", 2), (103, "JOB_FAILED", "a", 2), (107, "JOB_COMPLETED_WITH_GAPS", "a", 2),
        (900, "JOB_REUSED", "a", 2)])
    assert job_times(root, ["b", "a"]) == {"b": JobTime(), "a": JobTime(2, 0, 17_000)}


def test_an_attempt_without_an_end_counts_up_to_its_last_entry(tmp_path: Path) -> None:
    root = log(tmp_path, [
        (0, "JOB_STARTED", "a", 1), (200, "OPERATION_PROGRESS", "a", 1), (900, "JOB_STARTED", "a", 2),
        (960, "JOB_SUCCEEDED", "a", 2), (1000, "JOB_STARTED", "b", 1), (990, "JOB_SUCCEEDED", "b", 1)])
    assert job_times(root, ["a", "b"]) == {"a": JobTime(2, 1, 260_000), "b": JobTime(1, 1, 0)}


def test_the_page_has_the_time_of_each_job_and_the_sum(tmp_path: Path) -> None:
    found = rows(log(tmp_path, [*ran(RAN[:-1]), *ran([SAVING], 100, 7200)]))
    assert found == {INTAKE: ["1", "1m 00.0s"], MODEL: ["1", "1m 00.0s"], OFF: ["none", "did not start in this run"],
                     DONE.job_id: ["1", "1m 00.0s"], SAVING: ["1", "2h 00m 00s"], "Sum": ["4", "2h 03m 00s"]}


def test_a_time_that_is_not_known_is_not_a_zero(tmp_path: Path) -> None:
    found = rows(log(tmp_path, [
        *ran([SAVING]), (0, "JOB_STARTED", INTAKE, 1), (90, "TASK_FAILED", INTAKE, 1), (95, "JOB_STARTED", OFF, 1)]))
    assert found[INTAKE] == ["1", "at least 1m 30.0s: the log does not show the end of 1 attempt"]
    assert found[OFF] == ["1", "unknown: the log does not show the end of 1 attempt"]
    assert found[MODEL][0] == "unknown" and found[MODEL][1].startswith("unknown: this run's log does not show the job")
    assert found["Sum"] == ["3", "at least 2m 30.0s"]


def test_a_job_whose_result_is_from_an_earlier_run_makes_the_sum_a_lower_bound(tmp_path: Path) -> None:
    assert rows(log(tmp_path, ran(name for name in RAN if name != MODEL)))["Sum"] == ["3", "at least 3m 00.0s"]


@pytest.mark.parametrize("broken", [None, "{not JSON}\n"], ids=["missing", "damaged"])
def test_a_run_without_a_readable_log_still_has_its_page(tmp_path: Path, broken: str | None) -> None:
    if broken:
        log(tmp_path, ran(RAN), broken)
    assert "Unknown, because this run has no log that can be read." in page(tmp_path)
