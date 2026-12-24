"""Infer captures and analyzes under one time limit that follows the file count, and a cut-off run says how far it got."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_cpp_compiled_analysis import job as cpp_job
from tests.unit.job_cpp_compiled_analysis.test_job_pipeline import _exec_result, _prepared_catalog_inputs


@pytest.mark.parametrize("files,seconds", [(1, 3600), (334, 6680), (5000, 7200)])
def test_limit_follows_the_file_count_between_two_bounds(files: int, seconds: int) -> None:
    assert cpp_job._infer_timeout_seconds(files) == seconds


class _Infer:
    """Plays the two Infer calls: how each one ends, what it captured and what it logged."""

    def __init__(self, run_root: Path, *, captured: int | None, log: str = "", capture_cut_off: bool = False,
                 analysis_cut_off: bool = False, report: bool = True) -> None:
        self.run_root, self.captured, self.log, self.report = run_root, captured, log, report
        self.cut_off = {"capture": capture_cut_off, "analyze": analysis_cut_off}
        self.calls: list[str] = []

    def execute(self, request: Any) -> Any:
        name = request.argv[1]
        self.calls.append(name)
        out = request.scratch_root / "infer-out"
        out.mkdir(exist_ok=True)
        if name == "capture" and self.captured is not None:
            with sqlite3.connect(out / "capture.db") as db:
                db.execute("CREATE TABLE source_files (source_file TEXT PRIMARY KEY)")
                db.executemany("INSERT INTO source_files VALUES (?)", [(f"{i}.cpp",) for i in range(self.captured)])
            db.close()
        elif name == "analyze":
            (out / "logs").write_text(self.log, encoding="utf-8")
            if self.report:
                (out / "report.json").write_text("[]", encoding="utf-8")
        cut_off = self.cut_off[name]
        return _exec_result(self.run_root, request.scratch_root, request.tool_id, 124 if cut_off else 0,
                            timed_out=cut_off)


def _infer_project(tmp_path: Path, **behavior: Any) -> tuple[_Infer, dict[str, Any]]:
    unit, handlers = _prepared_catalog_inputs(tmp_path)
    unit._store["catalog.projects"] = handlers["catalog.projects"](unit)
    infer = _Infer(unit.job.run_root, **behavior)
    job = cpp_job.build_job(executor_factory=lambda _unit: infer)
    handler = next(item.handler for item in job.units if item.unit_id == "infer.projects")
    return infer, next(iter(handler(unit)["projects"].values()))


DONE = "[1][   progress] source/src/main.cpp starting\n[1][   progress] source/src/main.cpp DONE\n"


def test_files_captured_before_the_limit_are_still_analyzed(tmp_path: Path) -> None:
    infer, project = _infer_project(tmp_path, captured=1, capture_cut_off=True,
                                    log="Found 1 source file to analyze\n" + DONE)
    assert infer.calls == ["capture", "analyze"]
    expected = project["expected_source_files"]
    assert f"Infer capture was cut off at its time limit: 1 of {expected} source files captured, 1 analyzed" in project["gaps"]
    assert project["checkpointable"] is False


def test_a_cut_off_analysis_counts_captured_files_without_a_logged_total(tmp_path: Path) -> None:
    infer, project = _infer_project(tmp_path, captured=1, analysis_cut_off=True, report=False)
    assert infer.calls == ["capture", "analyze"]
    expected = project["expected_source_files"]
    assert f"Infer analysis was cut off at its time limit: 1 of {expected} source files captured, 0 analyzed" in project["gaps"]
    assert "Infer capture count was unavailable" not in project["gaps"]


def test_counts_are_unknown_only_when_infer_left_nothing_to_count(tmp_path: Path) -> None:
    infer, project = _infer_project(tmp_path, captured=None, capture_cut_off=True)
    assert infer.calls == ["capture"]
    expected = project["expected_source_files"]
    assert (f"Infer capture was cut off at its time limit: unknown of {expected} source files captured, unknown analyzed"
            in project["gaps"])


def test_the_log_of_a_large_build_is_read_to_its_end(tmp_path: Path) -> None:
    filler = ("x" * 1023 + "\n") * (17 * 1024)
    _infer, project = _infer_project(tmp_path, captured=1, log=filler + "Found 1 source file to analyze\n" + DONE)
    assert (project["captured_source_files"], project["analyzed_source_files"]) == (1, 1)


def test_capture_and_analysis_share_the_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unit, handlers = _prepared_catalog_inputs(tmp_path)
    catalog = next(iter(handlers["catalog.projects"](unit)["projects"].values()))
    clock = iter([1000.0, 1100.0])
    monkeypatch.setattr(cpp_job.time, "monotonic", lambda: next(clock))
    limits: list[int] = []

    def executor(_unit: Any, _catalog: Any, seconds: int) -> _Infer:
        limits.append(seconds)
        return _Infer(unit.job.run_root, captured=1)

    monkeypatch.setattr(cpp_job, "_infer_executor", executor)
    cpp_job._run_infer(unit, "proj-app", catalog)
    assert limits == [1800, 3500]
