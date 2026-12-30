"""A cell of the control assessment whose model provider gives no answer."""
from __future__ import annotations

import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTokenCapExceeded, ProviderError
from appsec_review.jobs.job_owasp_control_assessment import job
from appsec_review.owasp_workbench import assessment
from appsec_review.review.provider_outage import NOT_CHECKED, HealthCheck, OutageGate, ProviderOutageError
from tests.guarded_step import Calls, run_step
from tests.test_owasp_assessment_job import _base_app_config
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, SQL, assessment_package, unknown_turn,
)

JOB = "job_owasp_control_assessment"
HEALTH = "health"
ROWS = [f"row-{4 * number}" for number in range(130)]                        # every fourth batch belongs to the cell


@pytest.fixture
def cell(accepted, tmp_path, monkeypatch):
    """Run a cell with ``count`` batches: ``run(attempt, fail)``, where ``fail(row, nth)`` may raise; ``row`` can be HEALTH."""
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    document = json.loads(_base_app_config().resolved_json)
    settings = deepcopy(document["jobs"][JOB]["settings"])
    settings["review_flow"] = "direct"
    settings["model"] = {**settings["model"], **PROFILE, "retries": 0}
    configuration = tmp_path / "data" / "configuration"
    configuration.mkdir(parents=True, exist_ok=True)
    (configuration / "resolved.json").write_text(json.dumps(document), encoding="utf-8")
    package = assessment_package(evidence)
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
            if request.role == "provider-health":
                fail(HEALTH, asked.add(HEALTH))
                return ModelResult(request.task_input)
            row, = (package["row_id"] for package in request.task_input["packages"])
            fail(row, asked.add(row))
            return ModelResult(unknown_turn(request))

        batches = [{**BATCH, "batch_id": f"batch-{index}"} for index in range(4 * count - 3)]
        handler = next(item.handler for item in job.build_job(infer=infer).units if item.unit_id == unit_id)
        return handler(unit(unit_id, attempt, seen or {
            "batching.partition_work": {"work": {"batches": batches}}, "batching.build_packages": {"packages": {
                batch["batch_id"]: [{**package, "row_id": f"row-{index}", "package_id": f"row-{index}"}]
                for index, batch in enumerate(batches)}}}))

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


def _outage() -> ProviderError:
    return ProviderError("scripted outage", code="upstream_error")


def _down(*rows: str):
    def fail(row: str, _time: int) -> None:
        if row in rows:
            raise _outage()
    return fail


@pytest.mark.parametrize("checks", [1, 3], ids=["back at once", "back after a while"])
def test_a_short_outage_leaves_no_gap(cell, checks) -> None:
    def fail(row: str, time: int) -> None:
        if time < (checks if row == HEALTH else 2):
            raise _outage()

    rows = cell.run(1, fail)
    assert sorted(row["row_id"] for row in rows) == sorted(ROWS[:5]) and _open_rows(rows) == []
    assert {row["execution_completion"] for row in rows} == {"succeeded"}
    assert sorted(cell.asked.all()) == sorted([*2 * ROWS[:5], *checks * [HEALTH]])


@pytest.mark.parametrize("count", [1, 5])
def test_a_dead_provider_stops_the_job_and_the_restart_asks_everything_again(cell, count) -> None:
    assert cell.run(1, _down(HEALTH, *ROWS), count=count) is None
    asked = [row for row in cell.asked.all() if row != HEALTH]
    assert set(asked) == set(ROWS[:count]) and len(asked) == count
    rows = cell.run(2, _down(), count=count)
    assert len(rows) == count and _open_rows(rows) == []


def test_too_many_questions_without_an_answer_stop_and_the_restart_asks_only_what_is_missing(cell) -> None:
    assert cell.run(1, _down(*ROWS[:4])) is None                             # four, and 25% allowed
    before = cell.asked.all()
    assert [before.count(row) for row in ROWS[:5]] == [2, 2, 2, 2, 1]
    rows = cell.run(2, _down())
    assert _open_rows(rows) == [] and sorted(cell.asked.all()) == sorted(before + ROWS[:4])


@pytest.mark.parametrize("count, lost", [(1, 1), (5, 1), (5, 2)], ids=["the only one", "20%", "40%, but only two"])
def test_a_few_controls_without_an_answer_are_named_gaps_at_once(cell, count, lost) -> None:
    rows = cell.run(1, _down(*ROWS[:lost]), count=count)
    assert _open_rows(rows) == sorted(ROWS[:lost]) and {cell.asked.all().count(row) for row in ROWS[:lost]} == {2}


def test_a_healthy_provider_never_stops_the_job_because_the_first_fifth_gets_no_answer(cell) -> None:
    result = cell.handle("validation.cell_01", 1, _down(*ROWS[:31]), count=130)
    rows = [row for batch in result["batch_results"] for row in batch["results"]]
    assert len(rows) == 130 and _open_rows(rows) == ROWS[:31]


def test_more_than_the_allowed_share_stops_with_the_setting_to_change(cell) -> None:
    with pytest.raises(ProviderOutageError, match="60% of this step .* lanes.incomplete_gap_ratio allows 25%"):
        cell.handle("validation.cell_01", 1, _down(*ROWS[:30]), count=50)


def _part(gone: bool, row: str) -> dict:
    return {"dispatch": True, "row_ids": [row], "status": "invalid_or_provider_error" if gone else "succeeded",
            **({"no_answer": [row]} if gone else {})}


@pytest.mark.parametrize("role", ["worker", "independent_review"])
@pytest.mark.parametrize("lost, same_row", [(3, False), (4, False), (4, True)], ids=["three", "four", "four parts of one"])
def test_an_outage_that_is_spread_over_the_cells_counts_as_one(cell, role, lost, same_row) -> None:
    outputs = {f"verification.{name}": {"verified_results": (), "gaps": (), "batch_results": [{
        "batch_id": name, role: {"parts": [
            _part(number < lost, "row" if same_row else f"{name}-a"), _part(False, "row" if same_row else f"{name}-b")]}}]}
        for number, name in enumerate(job.CELLS)}
    if lost == 4 and not same_row:
        with pytest.raises(ProviderOutageError, match="50% of this step"):
            cell.handle("verification.independent_review", 1, seen=outputs)
    else:
        cell.handle("verification.independent_review", 1, seen=outputs)


@pytest.mark.parametrize("rows", [2, 1], ids=["half of the rows", "half of the questions of a row"])
def test_what_the_first_ask_answered_is_kept(accepted, settings, tmp_path, rows) -> None:
    """A request that is too large is halved, and only the first half gets an answer. The second ask gets none at all."""
    boundary = accepted({"app.py": SQL})
    evidence = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    packages = [assessment_package(evidence, row_id=f"row-{number}") for number in range(rows)]
    if rows == 1:
        packages[0]["proof_obligations"] = [{**item, "obligation_id": item["obligation_id"][:-1] + copy}
                                            for item in packages[0]["proof_obligations"] for copy in "ab"]
    asked: list[int] = []

    def infer(request, **_):
        asked.append(sum(bool(item.get("supported")) for row in request.task_input["packages"] for item in row["proof_obligations"]))
        if len(asked) == 1:
            raise ModelTokenCapExceeded(None, tokens=9000, cap=5000, dimension="output")
        if len(asked) > 2:
            raise _outage()
        return ModelResult(unknown_turn(request))

    gate = OutageGate(0.25, health=HealthCheck(lambda *_a, **_o: ModelResult({"reply_with": "OK"}), tmp_path, "run", JOB, "1"))
    result = assessment.investigate(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=packages, role="control_assessor",
        profile={**PROFILE, "retries": 0}, settings=settings, resolver=boundary.resolver, infer=infer, outage_gate=gate)
    assert asked == [2, 1, 1, 2] and len(result["attempts"]) == 4
    assert [(row["row_id"], len(row["obligations"])) for row in result["proposal"]["results"]] == [("row-0", 1)]
    assert result["parts"][0]["no_answer"] == [f"row-{rows - 1}"] == list(result["row_gaps"])


def test_refusals_never_count_as_an_outage(cell) -> None:
    def fail(_row: str, _time: int) -> None:
        raise ProviderError("The model declined", code="content_filter")

    rows = cell.run(1, fail)
    assert len(rows) == 5 and _open_rows(rows) == [] and sorted(cell.asked.all()) == sorted(ROWS[:5])
