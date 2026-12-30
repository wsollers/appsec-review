"""A cell of the control assessment whose model provider gives no answer."""
from __future__ import annotations

import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.job_owasp_control_assessment import job
from appsec_review.review.provider_outage import NOT_CHECKED, ProviderOutageError
from tests.guarded_step import Calls, run_step
from tests.test_owasp_assessment_job import _base_app_config
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, SQL, assessment_package, unknown_turn,
)

JOB = "job_owasp_control_assessment"
ROWS = ["row-0", "row-4", "row-8", "row-12", "row-16"]                       # every fourth batch belongs to the cell


@pytest.fixture
def cell(accepted, tmp_path, monkeypatch):
    """Run a cell with five batches: ``run(attempt, fail)``, where ``fail(row, nth)`` may raise."""
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    document = json.loads(_base_app_config().resolved_json)
    settings = deepcopy(document["jobs"][JOB]["settings"])
    settings["review_flow"] = "direct"
    settings["model"] = {**settings["model"], **PROFILE, "retries": 0}
    configuration = tmp_path / "data" / "configuration"
    configuration.mkdir(parents=True, exist_ok=True)
    (configuration / "resolved.json").write_text(json.dumps(document), encoding="utf-8")
    batches = [{**BATCH, "batch_id": f"batch-{index}"} for index in range(17)]
    outputs = {"batching.partition_work": {"work": {"batches": batches}}, "batching.build_packages": {"packages": {
        batch["batch_id"]: [assessment_package(evidence, row_id=f"row-{index}")] for index, batch in enumerate(batches)}}}
    monkeypatch.setattr(job, "_resolver", lambda _unit: boundary.resolver)
    asked = Calls(tmp_path / "asked")

    def unit(unit_id: str, attempt: int, seen: dict) -> SimpleNamespace:
        return SimpleNamespace(
            job=SimpleNamespace(config=SimpleNamespace(settings=settings), repository_root=ROOT, run_root=tmp_path,
                                run_id="unit-run", attempt_id=f"attempt_{attempt:04d}",
                                output_file=lambda _artifact, name: tmp_path / name),
            unit_id=unit_id, output=seen.__getitem__)

    def handle(unit_id: str, attempt: int, fail=lambda _row, _time: None, seen: dict | None = None, count: int = 5):
        def infer(request, **_):
            row, = (package["row_id"] for package in request.task_input["packages"])
            fail(row, asked.add(row))
            return ModelResult(unknown_turn(request))

        handler = next(item.handler for item in job.build_job(infer=infer).units if item.unit_id == unit_id)
        return handler(unit(unit_id, attempt, seen or {
            **outputs, "batching.partition_work": {"work": {"batches": batches[:4 * count]}}}))

    def run(attempt: int, fail, *, count: int = 5) -> list | None:
        found = tmp_path / f"{attempt}.json"

        def step():
            result = handle("validation.cell_01", attempt, fail, count=count)
            found.write_text(json.dumps([row for batch in result["batch_results"] for row in batch["results"]]),
                             encoding="utf-8")
            return {"done_count": 1}

        status = run_step(tmp_path / f"job-{attempt}", monkeypatch, JOB, step)
        return None if status is None else json.loads(found.read_text(encoding="utf-8"))
    return SimpleNamespace(run=run, handle=handle, asked=asked)


def _open_rows(rows: list) -> list[str]:
    return [row["row_id"] for row in rows if any(NOT_CHECKED in gap for gap in row["gaps"])]


def _down(*rows: str):
    def fail(row: str, _time: int) -> None:
        if row in rows:
            raise ProviderError("scripted outage", code="upstream_error")
    return fail


def test_a_short_outage_leaves_no_gap(cell) -> None:
    def fail(_row: str, time: int) -> None:
        if time == 1:
            raise ProviderError("scripted outage", code="upstream_error")

    rows = cell.run(1, fail)
    assert sorted(row["row_id"] for row in rows) == sorted(ROWS) and _open_rows(rows) == []
    assert {row["execution_completion"] for row in rows} == {"succeeded"}
    assert sorted(cell.asked.all()) == sorted(2 * ROWS)


def test_an_outage_above_the_allowed_share_stops_and_the_restart_asks_only_what_is_missing(cell) -> None:
    assert cell.run(1, _down(*ROWS[:4])) is None                             # four, and 25% allowed
    assert sorted(cell.asked.all()) == sorted(ROWS + ROWS[:4])
    rows = cell.run(2, _down())
    assert _open_rows(rows) == [] and sorted(cell.asked.all()) == sorted(ROWS + 2 * ROWS[:4])


@pytest.mark.parametrize("lost", [["row-8"], ["row-0", "row-4"]], ids=["20%", "40%, but only two"])
def test_a_few_controls_without_an_answer_are_named_gaps(cell, lost) -> None:
    rows = cell.run(1, _down(*lost))
    assert _open_rows(rows) == sorted(lost) and {cell.asked.all().count(row) for row in lost} == {2}


@pytest.mark.parametrize("elsewhere", [False, True], ids=["down", "answers another cell"])
def test_a_cell_without_any_answer_stops_if_the_provider_is_down(cell, elsewhere) -> None:
    def fail(row: str, time: int) -> None:
        if row == "row-0":
            if elsewhere and time == 2:
                cell.handle("validation.cell_02", 1, count=1)
            raise ProviderError("scripted outage", code="upstream_error")

    rows = cell.run(1, fail, count=1)
    assert cell.asked.all().count("row-0") == 2 and cell.asked.all().count("row-1") == elsewhere
    assert (rows and _open_rows(rows)) == (["row-0"] if elsewhere else None)


def test_a_cell_without_any_answer_stops_once_and_is_a_named_gap_the_next_time(cell) -> None:
    assert cell.run(1, _down("row-0"), count=1) is None
    row, = cell.run(2, _down("row-0"), count=1)
    assert cell.asked.all() == ["row-0"] * 4
    assert any(f"{NOT_CHECKED}, asked in 2 attempts of this run (" in gap for gap in row["gaps"])


def _part(gone: bool, attempts: int = 1) -> dict:
    return {"dispatch": True, "status": "invalid_or_provider_error" if gone else "succeeded", **({
        "no_answer": ["row"], "first_miss": {"at": 0.0, "providers": ["p"], "question": "q", "attempts": attempts},
    } if gone else {})}


@pytest.mark.parametrize("attempts", [(1,), (2, 2), (2, 1)])
def test_cells_that_only_together_have_no_answer_stop_once(cell, attempts) -> None:
    outputs = {f"verification.{name}": {"verified_results": (), "gaps": (), "batch_results": [
        {"batch_id": name, "worker": {"parts": [_part(True, tries)]}} for tries in attempts[number:number + 1]]}
        for number, name in enumerate(job.CELLS)}
    if 1 in attempts:
        with pytest.raises(ProviderOutageError, match="100% of this step"):
            cell.handle("verification.independent_review", 2, seen=outputs)
    else:
        cell.handle("verification.independent_review", 2, seen=outputs)


@pytest.mark.parametrize("role", ["worker", "independent_review"])
@pytest.mark.parametrize("lost", [3, 4])
def test_an_outage_that_is_spread_over_the_cells_counts_as_one(cell, role, lost) -> None:
    outputs = {f"verification.{name}": {"verified_results": (), "gaps": (), "batch_results": [
        {"batch_id": name, role: {"parts": [_part(number < lost), _part(False)]}}]}
        for number, name in enumerate(job.CELLS)}
    if lost == 4:
        with pytest.raises(ProviderOutageError, match="50% of this step"):
            cell.handle("verification.independent_review", 1, seen=outputs)
    else:
        cell.handle("verification.independent_review", 1, seen=outputs)


def test_refusals_never_count_as_an_outage(cell) -> None:
    def fail(_row: str, _time: int) -> None:
        raise ProviderError("The model declined", code="content_filter")

    rows = cell.run(1, fail)
    assert len(rows) == len(ROWS) and _open_rows(rows) == [] and sorted(cell.asked.all()) == sorted(ROWS)
