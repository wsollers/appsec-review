"""A cell of the control assessment whose model provider gives no answer."""
from __future__ import annotations

import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.job_owasp_control_assessment import job
from appsec_review.review.provider_outage import NOT_CHECKED
from tests.guarded_step import Calls, run_step
from tests.test_owasp_assessment_job import _base_app_config
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, SQL, assessment_package, unknown_turn,
)

JOB = "job_owasp_control_assessment"
ROWS = ["row-0", "row-4", "row-8", "row-12", "row-16"]                       # every fourth batch belongs to the cell


@pytest.fixture
def cell(accepted, tmp_path, monkeypatch):
    """Run a cell with five batches: ``run(attempt, fail)``, where ``fail(row)`` may raise."""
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

    def run(attempt: int, fail) -> list | None:
        def infer(request, **_):
            row, = (package["row_id"] for package in request.task_input["packages"])
            fail(row, asked.add(row))
            return ModelResult(unknown_turn(request))

        unit = SimpleNamespace(
            job=SimpleNamespace(config=SimpleNamespace(settings=settings), repository_root=ROOT, run_root=tmp_path,
                                run_id="unit-run", attempt_id=f"attempt_{attempt:04d}"),
            unit_id="validation.cell_01", output=outputs.__getitem__)
        handler = next(item.handler for item in job.build_job(infer=infer).units if item.unit_id == unit.unit_id)
        found = tmp_path / f"{attempt}.json"

        def step():
            result = handler(unit)
            found.write_text(json.dumps([row for batch in result["batch_results"] for row in batch["results"]]),
                             encoding="utf-8")
            return {"done_count": 1}

        status = run_step(tmp_path / f"job-{attempt}", monkeypatch, JOB, step)
        return None if status is None else json.loads(found.read_text(encoding="utf-8"))
    return SimpleNamespace(run=run, asked=asked)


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
    assert cell.run(1, _down("row-0", "row-4")) is None                      # 40%, 25% allowed
    assert sorted(cell.asked.all()) == sorted(ROWS + ["row-0", "row-4"])
    rows = cell.run(2, _down())
    assert _open_rows(rows) == [] and sorted(cell.asked.all()) == sorted(ROWS + 2 * ["row-0", "row-4"])


def test_an_outage_below_the_allowed_share_is_a_named_gap_of_the_control(cell) -> None:
    rows = cell.run(1, _down("row-8"))                                       # 20%
    assert _open_rows(rows) == ["row-8"] and cell.asked.all().count("row-8") == 2


def test_refusals_never_count_as_an_outage(cell) -> None:
    def fail(_row: str, _time: int) -> None:
        raise ProviderError("The model declined", code="content_filter")

    rows = cell.run(1, fail)
    assert len(rows) == len(ROWS) and _open_rows(rows) == [] and sorted(cell.asked.all()) == sorted(ROWS)
