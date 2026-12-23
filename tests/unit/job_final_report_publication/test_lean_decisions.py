"""The final report with the Lean decisions of the run: which files change, which never do, and what stops it."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from appsec_review.jobs.artifacts import LEAN_CLAIM_INTAKE, LEAN_RUN_RECORD
from appsec_review.jobs.job_final_report_publication import build_job
from appsec_review.jobs.job_final_report_publication import job as report_job
from appsec_review.jobs.lean_decisions import PAGE_INPUTS, read_decisions
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.reporting.lean_marks import PAGE_HTML, PAGE_MARKDOWN, SECTION, LeanReportError
from appsec_review.runtime.registry import builtin_registry
from tests.unit.lean_determination.published import full_run, publish, run_before

from .test_job_units import _setup_run, fake_executor, run_units

READ_BY_PEOPLE = {"final-report.md", "final-report.html", "final-report.tex"}
PAGES = {PAGE_MARKDOWN, PAGE_HTML}
REFUTED, UNDECIDED = "V-1", "V-6"


def written(root: Path, monkeypatch: pytest.MonkeyPatch, *, lean: bool = True, saved: bool = True,
            move: bool = False) -> dict[str, str]:
    """The text files that the job publishes, without the digests that differ from folder to folder.

    Without ``lean`` the job is the one from before, which did not know the Lean jobs.
    """
    with monkeypatch.context() as patch:
        if not lean:
            patch.setattr(report_job, "CONSUMES", tuple(
                row for row in report_job.CONSUMES if row not in PAGE_INPUTS))
        run = _setup_run(root, patch)
        if move:
            run.job_ctx.config.settings["move_refuted_findings"] = True
        if saved:
            ids = [row["claim_id"] for row in run.verified["packages"]]
            decided = zip(ids, (REFUTED, UNDECIDED), strict=True)
            publish(run.root, full_run(), {name: [claim] for name, claim in decided}, run_before())
        run_units(run, build_job(executor_factory=fake_executor([])))
        folder = run.root / "jobs/job_final_report_publication/default/attempt_0001/out"
        return {row.name: re.sub(r"[0-9a-f]{64}", "digest", row.read_text(encoding="utf-8"))
                for row in sorted(folder.rglob("*"))
                if row.suffix in {".md", ".html", ".tex", ".json", ".sarif", ".jsonl"} and "container" not in row.name
                and not row.name.startswith("receipt")}


@pytest.mark.parametrize("name", ["job_detailed_finding_report", report_job.JOB_ID])
def test_the_report_waits_for_the_lean_run_when_it_is_on(name: str) -> None:
    waits_for = wave1_dependencies(set(builtin_registry().job_ids()))[name]
    assert waits_for == ("job_final_publication_gate", LEAN_RUN_RECORD.job)


def test_the_decisions_change_only_what_people_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    off = written(tmp_path / "off", monkeypatch, lean=False)
    kept = written(tmp_path / "kept", monkeypatch)
    moved = written(tmp_path / "moved", monkeypatch, move=True)
    assert {"final-report.json", *READ_BY_PEOPLE} < set(off) and any("sarif" in name for name in off)
    for files in (kept, moved):
        assert set(files) - set(off) == PAGES
        assert {name for name in off if files[name] != off[name]} == READ_BY_PEOPLE
    assert not [name for name, text in off.items() if "Lean" in text]

    listed = json.loads(off["final-report.json"])
    (title,), (other,) = ([row["title"] for row in listed[name]] for name in ("findings", "verification_backlog"))
    for name in READ_BY_PEOPLE:
        assert "Refuted by a proof about the generated model. Rests on 1 assumption" in kept[name]
        assert "Undecided" in kept[name] and SECTION not in kept[name]
        text, gone = moved[name], moved[name].index("Every finding of this list was refuted.")
        assert title in text[gone:] and text.index("Refuted by a proof about", gone) > text.index(title, gone)
        assert other in text
    for files in (kept, moved):
        assert "## Refuted (1)" in files[PAGE_MARKDOWN] and "What it rests on" in files[PAGE_MARKDOWN]


def test_a_run_without_a_saved_lean_run_reports_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert written(tmp_path / "off", monkeypatch, lean=False) == written(tmp_path / "none", monkeypatch, saved=False)


def test_no_page_names_a_path_outside_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = written(tmp_path, monkeypatch)
    for name in (*PAGES, *READ_BY_PEOPLE):
        assert str(tmp_path) not in files[name]
    folder = tmp_path / "run-report/jobs/job_final_report_publication/default/attempt_0001/out/final_report_publications"
    page = (folder / PAGE_MARKDOWN).read_text(encoding="utf-8")
    links = [row for row in re.findall(r"\]\(([^)#]+)\)", page)]
    assert links and all((folder / row).resolve().is_relative_to(tmp_path / "run-report") for row in links)
    assert all((folder / row).exists() for row in links)


def test_findings_that_were_read_again_later_stop_the_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _setup_run(tmp_path, monkeypatch)
    publish(run.root, full_run(), {}, run_before())
    assert read_decisions(run.job_ctx, move_refuted=False)
    path, = (path for path in (run.root / "jobs" / LEAN_CLAIM_INTAKE.job).rglob("*.json") if path.name != "status.json")
    record = json.loads(path.read_bytes())
    record["claim_set"]["sha256"] = "0" * 64
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(LeanReportError, match="read again after the Lean run was saved"):
        read_decisions(run.job_ctx, move_refuted=False)
