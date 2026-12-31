"""Those who may use the index: the operator tool, the two report jobs and the run monitor."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
import json
from pathlib import Path
import shutil
from typing import Any

import pytest

from appsec_review import private_index
from appsec_review.jobs.artifacts import DETAILED_REPORT_LEAN_COVERAGE, FINAL_REPORT_LEAN_COVERAGE
from appsec_review.jobs.job_final_report_publication.job import build_job as build_final_report
from appsec_review.lean.coverage import report
from appsec_review.lean.coverage.query import LOOKUP_ONLY, LeanCoverage
from appsec_review.mcp.operator import OperatorMcpAdapter
from appsec_review.mcp.operator_schema import OPERATOR_TOOLS
from appsec_review.observability.monitor import poll_run, render_report
from appsec_review.runtime.job import JobContext
from tests.test_run_monitor import configured
from tests.unit.job_final_report_publication.test_job_units import _setup_run, fake_executor, run_units
from tests.unit.job_lean_coverage_indexing.run import Outcome, built, findings, lean, run
from tests.unit.lean_determination.examples import PATH, Target, claim

TOOL = "query_lean_coverage"
MODES = next(tool for tool in OPERATOR_TOOLS if tool["name"] == TOOL)["inputSchema"]["properties"]["mode"]["enum"]


@pytest.fixture(scope="module")
def outcome(tmp_path_factory: pytest.TempPathFactory) -> Outcome:
    root, target = tmp_path_factory.mktemp("run"), Target()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("os.fsync", lambda _file: None)
        return run(root / "run", [*lean(target), *findings(target, (claim(target),)), *built(root / "built")])


def operator(run_root: Path) -> OperatorMcpAdapter:
    return OperatorMcpAdapter(run_root.parent, run_root.name)


def test_the_operator_can_use_every_mode(outcome: Outcome) -> None:
    arguments: dict[str, dict[str, Any]] = {"function": {"function": "parse"}}
    for mode in MODES:
        answer = operator(outcome.run_root).call(TOOL, {"mode": mode, **arguments.get(mode, {})})
        assert answer["note"] == LOOKUP_ONLY
        assert answer["results"] or mode in ("earlier_jobs", "issues"), mode


def test_the_operator_pages_through_all_functions_without_loss(outcome: Outcome) -> None:
    tool, rows, cursor = operator(outcome.run_root), [], {}
    while True:
        answer = tool.call(TOOL, {"mode": "functions", "limit": 2, **cursor})
        assert len(answer["results"]) <= 2
        rows += answer["results"]
        if answer["pagination"]["next_cursor"] is None:
            break
        cursor = {"cursor": answer["pagination"]["next_cursor"]}
    assert rows == outcome.rows("functions") and len(rows) > 2
    with pytest.raises(ValueError):
        tool.call(TOOL, {"mode": "assumptions", "limit": 2, **cursor})


def test_a_run_without_the_index_is_a_gap_for_the_operator(tmp_path: Path) -> None:
    (tmp_path / "2030-01-01-0001").mkdir()
    answer = operator(tmp_path / "2030-01-01-0001").call(TOOL, {"mode": "summary"})
    assert answer["results"] == [] and answer["coverage_gaps"] == ["lean_coverage_index_unavailable"]


def test_the_operator_and_the_monitor_show_refused_requests(tmp_path: Path) -> None:
    root = tmp_path / "2030-01-01-0001"
    configured(root)
    assert "refused_index_requests" not in poll_run(root) and "Issue:" not in render_report(poll_run(root))
    for job_id in ("job_poc_generation", "job_poc_generation", "job_security_tagging"):
        private_index.log_request(root, TOOL, {"mode": "findings"}, job_id=job_id, role="writer")

    rows = operator(root).call(TOOL, {"mode": "issues"})["results"]
    shown = [line for line in render_report(poll_run(root)).splitlines() if line.startswith("Issue:")]

    assert {(row["job_id"], row["role"], row["asked"], row["count"]) for row in rows} == {
        ("job_poc_generation", "writer", "tool", 2), ("job_security_tagging", "writer", "tool", 1)}
    assert all(row["first_time"] <= row["last_time"] for row in rows)
    assert len(shown) == 1 and shown[0].startswith("Issue: 3 requests for lean_coverage from 2 jobs")


def as_report_job(outcome: Outcome, job_id: str, artifact, write: Callable[[JobContext], None]) -> dict[str, Any] | None:
    """What ``job_id`` writes in this run."""
    found = []

    def handler(context: JobContext) -> dict[str, Any]:
        write(replace(context, config=replace(context.config, job_id=job_id), produces=(artifact,)))
        found.extend(context.attempt_root.rglob(report.FILE_NAME))
        found[:] = [json.loads(path.read_text(encoding="utf-8")) for path in found]
        return {"terminal_status": "SUCCEEDED"}

    assert outcome.another("job_review_intake", handler)["status"]["terminal_status"] == "SUCCEEDED"
    return found[0] if found else None


def test_the_detailed_report_gets_what_lean_has_about_each_finding(outcome: Outcome) -> None:
    def defect(line: int | None) -> dict[str, Any]:
        return {"finding_id": "V-1", "finding_package_id": "P-1",
                "primary_location": {"path": PATH, "start_line": line, "end_line": line, "display": PATH}}

    kept = as_report_job(outcome, "job_detailed_finding_report", DETAILED_REPORT_LEAN_COVERAGE,
                         lambda context: report.write_defects(context, DETAILED_REPORT_LEAN_COVERAGE,
                                                              [defect(14), defect(None)]))
    assert kept is not None and kept["note"] == LOOKUP_ONLY
    first, second = kept["findings"]
    assert [row["qualified_name"] for row in first["functions"]] == ["parse"]
    assert [row["claim_id"] for row in first["lean"]] == ["V-1"]
    assert all(row["sources"] for row in (*first["functions"], *first["lean"]))
    assert second["functions"] == [] and second["no_function_because"]


def test_a_report_job_goes_on_when_the_index_or_its_file_fails(outcome: Outcome, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("disk")

    def write(context: JobContext) -> None:
        report.write_run_summary(context, FINAL_REPORT_LEAN_COVERAGE)

    with monkeypatch.context() as patch:
        patch.setattr(LeanCoverage, "open", fail)
        kept = as_report_job(outcome, "job_final_report_publication", FINAL_REPORT_LEAN_COVERAGE, write)
    assert kept is not None and (kept["index"], kept["unusable_because"]) == ("unusable", "OSError")
    with monkeypatch.context() as patch:
        patch.setattr(JobContext, "write_json", fail)
        assert as_report_job(outcome, "job_final_report_publication", FINAL_REPORT_LEAN_COVERAGE, write) is None


def _final_report(root: Path, monkeypatch: pytest.MonkeyPatch, index: Path | None) -> tuple[dict[str, Any], dict[str, bytes]]:
    shutil.rmtree(root, ignore_errors=True)
    setup = _setup_run(root, monkeypatch, render_pdf=False)
    if index is not None:
        shutil.copytree(index, setup.root / "jobs" / private_index.JOB_ID, symlinks=True)
    outputs = run_units(setup, build_final_report(executor_factory=fake_executor([])))
    folder = setup.job_ctx.attempt_root
    return outputs, {path.relative_to(folder).as_posix(): path.read_bytes()
                     for path in sorted(folder.rglob("*")) if path.is_file()}


def test_the_final_report_itself_does_not_mention_the_index(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: Outcome) -> None:
    """An exported report can come back as the claim list of a later run, so only the separate file differs."""
    without = _final_report(tmp_path / "report", monkeypatch, None)
    outputs, files = _final_report(tmp_path / "report", monkeypatch,
                                   outcome.run_root / "jobs" / private_index.JOB_ID)

    added = set(files) - set(without[1])
    assert {Path(name).name for name in added} == {report.FILE_NAME}
    kept = json.loads(files[added.pop()])
    assert kept["index"] == "available" and kept["functions"] and kept["components"]
    assert outputs == without[0]
    assert {name for name, content in without[1].items() if files[name] != content} == set()
