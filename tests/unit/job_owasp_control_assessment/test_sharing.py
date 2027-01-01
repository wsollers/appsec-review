"""Seats, claims and failures shared by the cell processes of the assessment."""
from __future__ import annotations

import multiprocessing
import os
from pathlib import Path

import pytest

from appsec_review.jobs.job_owasp_control_assessment import sharing
from appsec_review.jobs.job_owasp_control_assessment.sharing import OpenWork, Team
from appsec_review.owasp_workbench.containment import EARLY_STOP_MINIMUM, OwaspAssessmentError

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="cells run in forked processes")
FAILED = {"contained_failure": True}


def _in_child(function) -> int:
    child = multiprocessing.get_context("fork").Process(target=function)
    child.start()
    child.join(timeout=5)
    assert child.exitcode == 0
    return child.pid


def _room_for(monkeypatch: pytest.MonkeyPatch, allowed: int) -> None:
    monkeypatch.setattr(sharing.host_sizing, "slots", lambda *_args, **_options: lambda live, waiting: allowed)


@pytest.mark.parametrize(("allowed", "alone", "seated"), ((4, False, 4), (2, False, 2), (4, True, 1), (1, False, 1)))
def test_cells_work_together_as_far_as_the_machine_has_room(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allowed: int, alone: bool, seated: int) -> None:
    _room_for(monkeypatch, allowed)
    seats = [Team(tmp_path / "spool", 4).seat(alone=alone) for _ in range(4)]
    assert sum([seat.__enter__() for seat in seats]) == seated
    assert sharing.cells_working(tmp_path / "spool", 4) == seated
    assert Team(tmp_path / "spool", 4).open_batches() == 12  # The others may still be starting.
    monkeypatch.setattr(sharing, "_JOIN_SECONDS", 0)
    assert Team(tmp_path / "spool", 4).open_batches() == {1: 24, 2: 24, 4: 12}[seated]
    for seat in seats:
        seat.__exit__(None, None, None)
    assert not list((tmp_path / "spool").iterdir())


def test_the_first_cell_leaves_the_other_cells_their_share_of_the_questions(tmp_path: Path) -> None:
    questions = dict(enumerate([135, 116, 115, 101, 85, 85, 81, 79, 78, 76, 70, 67, *[30] * 30, 0, 0]))
    share = sum(questions.values()) / 4
    claimed: set[int] = set()
    for _cell in range(4):  # Each cell takes all it may before the next one starts.
        work, taken = OpenWork(questions, questions, Team(tmp_path / "spool", 4)), 0
        while (pos := work.take()) is not None:
            if pos in claimed:
                work.done(pos)
                continue
            claimed.add(pos)
            taken += questions[pos]
        assert share * 0.5 < taken < share + questions[0]


@pytest.mark.parametrize("join_seconds", (0, 60))
def test_a_cell_alone_takes_every_batch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, join_seconds: int) -> None:
    monkeypatch.setattr(sharing, "_JOIN_SECONDS", join_seconds)
    questions = {number: 50 - number for number in range(40)}
    work = OpenWork(questions, questions, Team(tmp_path / "spool", 4))
    done: list[int] = []
    while work:
        opened = []
        while (pos := work.take()) is not None:
            opened.append(pos)
        assert opened and (join_seconds or len(opened) >= 16)
        for pos in opened:
            work.done(pos)
        done += opened
    assert done == list(questions)


def test_one_process_takes_over_the_claim_of_a_process_that_is_gone(tmp_path: Path) -> None:
    claims = tmp_path / "spool" / "claims"
    paths = [claims / f"batch_{number}.claim" for number in range(40)]
    _in_child(lambda: [sharing.claim_batch(path) for path in paths])
    assert not any(map(sharing.batch_claimed, paths))
    fork = multiprocessing.get_context("fork")
    start, done = fork.Event(), fork.Event()
    won = fork.SimpleQueue()

    def race() -> None:
        start.wait(5)
        won.put([path.name for path in paths if sharing.claim_batch(path)])
        done.wait(5)

    racers = [fork.Process(target=race) for _ in range(4)]
    for racer in racers:
        racer.start()
    start.set()
    winners = [name for _ in racers for name in won.get()]
    done.set()
    for racer in racers:
        racer.join(timeout=5)
    assert sorted(winners) == sorted(path.name for path in paths)


def test_failures_of_all_cells_count_together(tmp_path: Path) -> None:
    first, second = Team(tmp_path / "spool", 4), Team(tmp_path / "spool", 4)
    for number in range(EARLY_STOP_MINIMUM):
        first.check()
        (first, second)[number % 2].add(FAILED)
    for team in (first, second):
        with pytest.raises(OwaspAssessmentError):
            team.check()


def test_a_failure_that_must_stop_the_job_stops_the_other_cells(tmp_path: Path) -> None:
    first, second = Team(tmp_path / "spool", 4), Team(tmp_path / "spool", 4)
    first.stop(OSError(12, "no memory"))
    second.check()
    first.stop(OwaspAssessmentError("too many failures"))
    with pytest.raises(OwaspAssessmentError, match="another cell stopped the assessment: .*too many failures") as told:
        second.check()
    second.stop(told.value)
    assert len(list((tmp_path / "spool" / "progress").iterdir())) == 1


def test_a_new_try_ignores_what_an_ended_process_reported(tmp_path: Path) -> None:
    running = Team(tmp_path / "spool", 4)
    _in_child(lambda: Team(tmp_path / "spool", 4).stop(OwaspAssessmentError("too many failures")))
    Team(tmp_path / "spool", 4).check()
    with pytest.raises(OwaspAssessmentError):
        running.check()
