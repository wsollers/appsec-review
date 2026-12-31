"""The detailed report with the Lean decisions of the run: which files change, and that no finding leaves them."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs import job_lean_claim_intake
from appsec_review.jobs.artifacts import DETAILED_FINDING_REPORTS
from appsec_review.jobs.job_detailed_finding_report import build_job
from appsec_review.jobs.job_detailed_finding_report import job as report_job
from appsec_review.jobs.lean_decisions import INPUTS
from appsec_review.reporting.lean_marks import LABEL, SECTION
from appsec_review.runtime import JobRunner
from tests.unit.lean_determination.published import (
    full_run,
    publish,
    publish_failed_twice,
    publish_without_decisions,
    run_before,
)

from .test_detailed_finding_report import JOB_ID, ROOT, SNAPSHOT, _publish_gate_and_cpg, _runner_environment

READ_BY_PEOPLE = {f"detailed-finding-report.{kind}" for kind in ("md", "html", "tex")}
REFUTED, UNDECIDED = "V-1", "V-6"


def written(root: Path, monkeypatch: pytest.MonkeyPatch, *, lean: bool = True, saved: bool = True,
            move: bool = False, publishing: Callable[[Path], None] | None = None) -> dict[str, str]:
    """The job's status and published text files, without the digests that differ from folder to folder.

    ``publishing`` gets the run folder and leaves there what the Lean jobs of another run would have.
    """
    root.mkdir()
    with monkeypatch.context() as patch:
        if not lean:
            patch.setattr(report_job, "CONSUMES", tuple(
                row for row in report_job.CONSUMES if row not in INPUTS))
        config, runner = _runner_environment(root, include_backlog=True, render_pdf=False)
        if move:
            path, = root.glob("*.toml")
            path.write_text(path.read_text(encoding="utf-8").replace(
                "include_backlog = true", "include_backlog = true\nmove_refuted_findings = true"), encoding="utf-8")
            config = load_config(path)
            runner = JobRunner(config)
        made = _publish_gate_and_cpg(runner, config)
        gate, = (made["run_root"] / "jobs/job_final_publication_gate/default/current/out").rglob(
            "final-publication-gate.json")
        ids = [row["claim_id"] for row in json.loads(gate.read_bytes())["packages"]]
        if publishing:
            publishing(made["run_root"])
        elif lean and saved:
            decided = zip(ids, (REFUTED, UNDECIDED), strict=False)
            publish(made["run_root"], full_run(), {name: [claim] for name, claim in decided}, run_before())
        outcome = runner.run(build_job(repository_root=ROOT), run_id=made["run_id"], source_fingerprint=SNAPSHOT,
                             upstream_handoffs=made["upstreams"])
        folder = made["run_root"] / "jobs" / JOB_ID / "default/current/out" / DETAILED_FINDING_REPORTS.name
        return {"terminal status": outcome["status"]["terminal_status"]} | {
            row.name: re.sub(r"[0-9a-f]{64}", "digest", row.read_text(encoding="utf-8").replace(r"\allowbreak{}", ""))
            for row in sorted(folder.rglob("*")) if row.is_file() and row.name != "receipt.json"}


def test_the_decisions_change_only_what_people_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    off = written(tmp_path / "off", monkeypatch, lean=False)
    kept = written(tmp_path / "kept", monkeypatch)
    moved = written(tmp_path / "moved", monkeypatch, move=True)
    assert {"detailed-finding-report.json", *READ_BY_PEOPLE} < set(off)
    assert not [name for name, text in off.items() if "Lean" in text]
    for files in (kept, moved):
        assert set(files) == set(off)
        assert {name for name in off if files[name] != off[name]} == READ_BY_PEOPLE

    listed = json.loads(off["detailed-finding-report.json"])
    titles = [row["title"] for name in ("defects", "backlog_defects") for row in listed[name]]
    refuted = listed["defects"][0]
    assert refuted["disposition"] == "confirmed"
    for name in READ_BY_PEOPLE:
        assert SECTION not in kept[name] and SECTION in moved[name]
        for text in (kept[name], moved[name]):
            assert all(title in text for title in titles)
            assert "Refuted by a proof about the generated model. Rests on 1 assumption" in text
            assert "Undecided. The model was not compared with the code." in text
            line = ("The review and Lean contradict each other on 1 finding. Confirmed by the review and refuted by "
                    f"Lean: {refuted['finding_id']}.")
            text = text.replace("{-}", "-")
            assert line in text and text.index(line) < text.index("Each finding shows its Lean decision")


def test_a_run_without_any_model_shows_the_reason_and_marks_no_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    off = written(tmp_path / "off", monkeypatch, lean=False)
    none = written(tmp_path / "none", monkeypatch, publishing=lambda root: publish_without_decisions(
        root, full_run(), ProducerStatus.COMPLETED_WITH_GAPS,
        [("packet", f"packet got no model: {root}/tool.log says that memory ran out.")]))
    assert set(none) == set(off)
    assert {name for name in off if none[name] != off[name]} == READ_BY_PEOPLE
    titles = [row["title"] for name in ("defects", "backlog_defects")
              for row in json.loads(off["detailed-finding-report.json"])[name]]
    for name in READ_BY_PEOPLE:
        assert all(title in none[name] for title in titles)
        assert "judged no finding. They were given 7 findings." in none[name]
        assert "No model for packet: tool.log says that memory ran out." in none[name]
        assert LABEL not in none[name].replace(f"{LABEL}s", "")


def test_a_run_whose_findings_could_not_be_read_still_has_its_report(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    off = written(tmp_path / "off", monkeypatch, lean=False)
    none = written(tmp_path / "none", monkeypatch, publishing=lambda root: publish_failed_twice(
        root, job_lean_claim_intake.build_job(), "The source is not JSON."))
    assert {name for name in {*off, *none} if none.get(name) != off.get(name)} == READ_BY_PEOPLE
    for name in READ_BY_PEOPLE:
        assert "failed twice" in none[name] and "The source is not JSON." in none[name]


def test_a_run_without_a_saved_lean_run_reports_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert written(tmp_path / "off", monkeypatch, lean=False) == written(tmp_path / "none", monkeypatch, saved=False)
