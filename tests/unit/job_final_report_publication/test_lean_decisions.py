"""The final report with the Lean decisions of the run: which files change, which never do, and what stops it."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

import pytest

from appsec_review.interchange import ProducerStatus
from appsec_review.jobs import job_dependency_intelligence, job_lean_claim_intake, job_lean_round_record
from appsec_review.jobs.artifacts import (
    LEAN_CLAIM_INTAKE,
    LEAN_COVERAGE_INDEX,
    LEAN_RUN_RECORD,
)
from appsec_review.jobs.job_final_report_publication import build_job
from appsec_review.jobs.job_final_report_publication import job as report_job
from appsec_review.jobs.lean_decisions import PAGE_INPUTS, NoDecisions, read_decisions
from appsec_review.observability.events import PipelineLog
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.reporting.lean_marks import LABEL, PAGE_HTML, PAGE_MARKDOWN, SECTION, LeanReportError
from appsec_review.reporting.linked_page import render_markdown
from appsec_review.runtime import Job
from appsec_review.runtime.registry import builtin_registry
from tests.unit.lean_determination.published import (
    full_run,
    publish,
    publish_failed_twice,
    publish_without_decisions,
    run_before,
    small_run,
)

from .test_job_units import _setup_run, fake_executor, run_units

READ_BY_PEOPLE = {"final-report.md", "final-report.html", "final-report.tex"}
PAGES = {PAGE_MARKDOWN, PAGE_HTML}
REFUTED, CONFIRMED, UNDECIDED = "V-1", "V-2", "V-6"


def written(root: Path, monkeypatch: pytest.MonkeyPatch, *, lean: bool = True, saved: bool = True,
            move: bool = False, publishing: Callable[[Path], None] | None = None) -> dict[str, str]:
    """The text files that the job publishes, without the digests that differ from folder to folder.

    Without ``lean`` the job is the one from before, which did not know the Lean jobs. ``publishing`` gets
    the run folder and leaves there what the Lean jobs of another run would have.
    """
    with monkeypatch.context() as patch:
        if not lean:
            patch.setattr(report_job, "CONSUMES", tuple(
                row for row in report_job.CONSUMES if row not in PAGE_INPUTS))
        run = _setup_run(root, patch)
        if move:
            run.job_ctx.config.settings["move_refuted_findings"] = True
        if publishing:
            publishing(run.root)
        elif lean and saved:
            ids = [row["claim_id"] for row in run.verified["packages"]]
            decided = zip((*ids, "rejected"), (REFUTED, UNDECIDED, CONFIRMED), strict=True)
            publish(run.root, full_run(), {name: [claim] for name, claim in decided}, run_before(), {"rejected"})
        run_units(run, build_job(executor_factory=fake_executor([])))
        folder = run.root / "jobs/job_final_report_publication/default/attempt_0001/out"
        return {row.name: re.sub(r"[0-9a-f]{64}", "digest", row.read_text(encoding="utf-8"))
                for row in sorted(folder.rglob("*"))
                if row.suffix in {".md", ".html", ".tex", ".json", ".sarif", ".jsonl"} and "container" not in row.name
                and not row.name.startswith("receipt")}


@pytest.mark.parametrize("name", ["job_detailed_finding_report", report_job.JOB_ID])
def test_the_report_waits_for_the_lean_run_when_it_is_on(name: str) -> None:
    jobs = set(builtin_registry().job_ids())
    assert LEAN_RUN_RECORD.job in wave1_dependencies(jobs - {LEAN_COVERAGE_INDEX.job})[name]
    waits_for = wave1_dependencies(jobs)
    assert LEAN_COVERAGE_INDEX.job in waits_for[name] and LEAN_RUN_RECORD.job in waits_for[LEAN_COVERAGE_INDEX.job]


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
        finding = listed["findings"][0]["claim_id"] if name.endswith("md") else "F01"
        for shown in (kept[name], text):
            assert ("The review and Lean contradict each other on 2 findings. Confirmed by the review and refuted by "
                    f"Lean: {finding}. Rejected by the review and confirmed by Lean: V-2.") in shown.replace(r"\allowbreak{}", "").replace("{-}", "-")
    for files in (kept, moved):
        assert "## Refuted (1)" in files[PAGE_MARKDOWN] and "What it rests on" in files[PAGE_MARKDOWN]


def test_the_page_has_the_job_times_from_the_log_of_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _setup_run(tmp_path, monkeypatch)
    publish(run.root, small_run(), {})
    for event in ("JOB_STARTED", "JOB_SUCCEEDED"):
        PipelineLog(run.root).write(event, run_id=run.root.name, job_id=LEAN_RUN_RECORD.job, attempt_id="attempt_0001")
    found = read_decisions(run.job_ctx, move_refuted=False)
    assert found
    text = render_markdown(found.page(run.job_ctx, run.root / "out"))
    assert re.search(rf"^\| `{LEAN_RUN_RECORD.job}` \| 1 \| \d+ms \|$", text, re.M)


def test_a_run_without_a_saved_lean_run_reports_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert written(tmp_path / "off", monkeypatch, lean=False) == written(tmp_path / "none", monkeypatch, saved=False)


def test_a_run_without_any_model_shows_the_reason_and_marks_no_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    off = written(tmp_path / "off", monkeypatch, lean=False)
    none = written(tmp_path / "none", monkeypatch, publishing=lambda root: publish_without_decisions(
        root, full_run(), ProducerStatus.COMPLETED_WITH_GAPS,
        [("packet", f"packet got no model: {root}/tool.log says that memory ran out.")]))
    assert set(none) - set(off) == PAGES
    assert {name for name in off if none[name] != off[name]} == READ_BY_PEOPLE
    titles = [row["title"] for name in ("findings", "verification_backlog")
              for row in json.loads(off["final-report.json"])[name]]
    for name in READ_BY_PEOPLE:
        assert all(title in none[name] for title in titles)
        assert "judged no finding. They were given 7 findings." in none[name]
        assert "No model for packet: tool.log says that memory ran out." in none[name]
        assert "The next run can still start from the earlier saved run." in none[name]
        assert LABEL not in none[name].replace(f"{LABEL}s", "")
    assert "- No model for `packet`: tool.log says" in none[PAGE_MARKDOWN]
    assert "## Findings without a decision (7)" in none[PAGE_MARKDOWN]


@pytest.mark.parametrize(("status", "reason"), [
    (ProducerStatus.NOT_APPLICABLE, "No component contract is for this target"),
    (None, "job_lean_round_record did not run or did not finish"),
    (ProducerStatus.SUCCEEDED, None)], ids=["no contract", "unfinished", "no reason"])
def test_a_run_without_a_run_record_says_why(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                             status: ProducerStatus | None, reason: str | None) -> None:
    run = _setup_run(tmp_path, monkeypatch)
    publish_without_decisions(run.root, small_run(), status)
    if reason is None:
        with pytest.raises(LeanReportError, match="without a run record and does not say why"):
            read_decisions(run.job_ctx, move_refuted=False)
        return
    found = read_decisions(run.job_ctx, move_refuted=False)
    assert found is not None and reason in " ".join(found.shown["notice"])


@pytest.mark.parametrize("saving", [job_lean_round_record.build_job(), None], ids=["failed too", "unfinished"])
def test_a_run_whose_findings_could_not_be_read_still_has_its_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                     saving: Job | None) -> None:
    def publishing(root: Path) -> None:
        publish_failed_twice(root, job_lean_claim_intake.build_job(), f"{root}/source.json is not JSON.")
        if saving:
            publish_failed_twice(root, saving, "The intake published no claims.")

    off = written(tmp_path / "off", monkeypatch, lean=False)
    none = written(tmp_path / "none", monkeypatch, publishing=publishing)
    assert set(none) - set(off) == PAGES
    assert {name for name in off if none[name] != off[name]} == READ_BY_PEOPLE
    then = "The intake published no claims." if saving else "did not run or did not finish"
    for name in (*READ_BY_PEOPLE, *PAGES):
        text = none[name].replace(r"\allowbreak{}", "").replace(r"\_", "_").replace("`", "")
        assert "The Lean jobs were on, but they judged no finding." in text
        assert "There is no record of the findings that Lean was given. job_lean_claim_intake failed twice: " in text
        assert text.index("source.json is not JSON.") < text.index(then)
        assert str(tmp_path) not in text


def test_a_failed_job_that_saves_the_run_keeps_the_findings_in_the_report(tmp_path: Path,
                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    run = _setup_run(tmp_path, monkeypatch)
    publish_without_decisions(run.root, small_run(), None)
    publish_failed_twice(run.root, job_lean_round_record.build_job(), "The rounds do not belong together.")
    found = read_decisions(run.job_ctx, move_refuted=False)
    assert isinstance(found, NoDecisions) and found.found.supplied
    assert any(row.startswith("Reason: job_lean_round_record failed twice: ") and "The rounds do not belong together." in row
               for row in found.shown["notice"])


def test_failed_dependency_records_count_as_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def publishing(root: Path) -> None:
        publish(root, full_run(), {}, run_before())
        if root.is_relative_to(tmp_path / "failed"):
            publish_failed_twice(root, job_dependency_intelligence.build_job(), "The lookup stopped.")

    missing = written(tmp_path / "missing", monkeypatch, publishing=publishing)[PAGE_MARKDOWN]
    assert "Not looked up: this run published no advisory lookup." in missing
    assert written(tmp_path / "failed", monkeypatch, publishing=publishing)[PAGE_MARKDOWN] == missing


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
