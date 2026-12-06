"""The control records inside job attempt directories carry schema ids and validate against docs/schemas."""
from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError
import pytest

from appsec_review.config import load_config
from appsec_review.interchange import (
    ATTEMPT_STATUS_SCHEMA,
    GAP_SCHEMA,
    GapCode,
    ProducerStatus,
    TASK_RECEIPT_SCHEMA,
    UNIT_EXECUTION_SCHEMA,
    UNIT_OUTPUT_KEYS,
    UnitOutputContractError,
    gap_id,
    producer_gap,
    validate_unit_output,
)
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA, unit_step_dir
from tests.test_job_runtime import write_config

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "docs/schemas/job-control.schema.json").read_text(encoding="utf-8"))
DEFS = SCHEMA["$defs"]


def _validator(name: str) -> Draft202012Validator:
    return Draft202012Validator({"$schema": SCHEMA["$schema"], "$defs": DEFS, "$ref": f"#/$defs/{name}"})


def _setup(tmp_path: Path, handler):
    config = load_config(write_config(tmp_path))
    job = Job("job_fixture", "fixture", handler, units=(Unit("work.only", handler),))
    runner = JobRunner(config)
    return config, job, runner


def _publish(tmp_path: Path, handler):
    config, job, runner = _setup(tmp_path, handler)
    outcome = runner.run(job, source_fingerprint="snapshot")
    run_root = config.runtime.runs_dir / outcome["run_id"]
    return config, job, runner, outcome, run_root


def test_schema_is_valid_and_its_vocabularies_match_the_code() -> None:
    Draft202012Validator.check_schema(SCHEMA)
    assert set(DEFS["producerStatus"]["enum"]) == {str(item) for item in ProducerStatus}
    assert set(DEFS["producerGap"]["properties"]["code"]["enum"]) == {str(item) for item in GapCode}
    assert set(UNIT_OUTPUT_KEYS) <= set(DEFS["unitOutput"]["properties"])
    assert DEFS["taskReceipt"]["properties"]["schema"]["const"] == TASK_RECEIPT_SCHEMA
    assert DEFS["attemptStatus"]["properties"]["schema"]["const"] == ATTEMPT_STATUS_SCHEMA
    assert DEFS["producerGap"]["properties"]["schema"]["const"] == GAP_SCHEMA


def test_runner_receipts_and_results_carry_schema_ids_and_validate(tmp_path: Path) -> None:
    _, _, _, outcome, _root = _publish(
        tmp_path,
        lambda _unit: {
            "value": 7,
            "terminal_status": "COMPLETED_WITH_GAPS",
            "gaps": [producer_gap("truncated", "bounded to 10 rows", unit_id="work.only", scope_id="scope-a")],
        },
    )
    attempt = Path(outcome["attempt_root"])
    unit_dir = unit_step_dir(attempt, "work.only")
    receipt = json.loads((unit_dir / "status.json").read_text(encoding="utf-8"))
    assert receipt["schema"] == TASK_RECEIPT_SCHEMA and receipt["status"] == "SUCCEEDED"
    _validator("taskReceipt").validate(receipt)

    status = json.loads((attempt / "status.json").read_text(encoding="utf-8"))
    assert status["schema"] == INSTANCE_STATUS_SCHEMA
    assert status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert status["gap_count"] == 1

    result = json.loads((attempt / "result.json").read_text(encoding="utf-8"))
    assert result["schema"] == UNIT_EXECUTION_SCHEMA

    unit_result = json.loads((unit_dir / "result.json").read_text(encoding="utf-8"))
    _validator("unitOutput").validate(unit_result)

    root_validator = Draft202012Validator(SCHEMA)
    for record in (receipt, unit_result):
        root_validator.validate(record)

    _validator("producerGap").validate(unit_result["gaps"][0])
    gap_lines = [
        json.loads(line)
        for line in (attempt / "gaps.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(gap_lines) == 1
    _validator("producerGap").validate(gap_lines[0])
    assert gap_lines[0]["code"] == "truncated"


@pytest.mark.parametrize(("damage",), [("missing",), ("extra",), ("status",)])
def test_root_schema_rejects_malformed_reserved_receipts(tmp_path: Path, damage: str) -> None:
    _, _, _, outcome, _root = _publish(tmp_path, lambda _unit: {"value": 7})
    attempt = Path(outcome["attempt_root"])
    path = unit_step_dir(attempt, "work.only") / "status.json"
    record = json.loads(path.read_bytes())
    if damage == "missing":
        del record["unit_id"]
    elif damage == "extra":
        record["arbitrary_permission"] = True
    else:
        record["status"] = "NOT_A_STATUS"
    with pytest.raises(ValidationError):
        Draft202012Validator(SCHEMA).validate(record)


def test_producer_gap_identity_matches_the_runtime_derivation() -> None:
    gap = producer_gap(GapCode.INPUT_UNAVAILABLE, "no catalog", unit_id="load.inputs", scope_id=None, retryable=True)
    assert gap["schema"] == GAP_SCHEMA and gap["code"] == "input_unavailable" and gap["retryable"] is True
    assert gap["gap_id"] == gap_id(
        {"unit_id": "load.inputs", "scope_id": None, "code": "input_unavailable", "reason": "no catalog"}
    )
    with pytest.raises(ValueError):
        producer_gap("not_a_code", "reason")


@pytest.mark.parametrize(
    ("result", "message"),
    [
        ({"terminal_status": "NOT_RUN"}, "ProducerStatus"),
        ({"terminal_status": ["SUCCEEDED"]}, "ProducerStatus"),
        ({"dispositions": [{"scope_id": "a", "terminal_status": "REUSED"}]}, "ProducerStatus"),
        ({"dispositions": [{"scope_id": "", "terminal_status": "FAILED"}]}, "scope_id"),
        ({"coverage_disposition": "mostly"}, "CoverageDisposition"),
        ({"gaps": "text"}, "gaps must be an array"),
        ({"gaps": [""]}, "empty text"),
        ({"gaps": [{}]}, "nonempty text or a record"),
        ({"gaps": [{"schema": GAP_SCHEMA, "gap_id": "x"}]}, "producer-gap/1"),
    ],
)
def test_unit_output_contract_violations_are_named(result, message) -> None:
    with pytest.raises(UnitOutputContractError, match=message):
        validate_unit_output(result, unit_id="work.only")


def test_strict_gaps_reject_free_text_and_accept_records() -> None:
    validate_unit_output({"gaps": ["free text"]}, unit_id="work.only")
    with pytest.raises(UnitOutputContractError, match="producer-gap/1"):
        validate_unit_output({"gaps": ["free text"]}, unit_id="work.only", strict_gaps=True)
    validate_unit_output(
        {"gaps": [producer_gap("empty_result", "nothing to index")]},
        unit_id="work.only",
        strict_gaps=True,
    )


def test_strict_gaps_job_rejects_publication_of_a_free_text_gap(tmp_path: Path) -> None:
    config = load_config(write_config(tmp_path))
    runner = JobRunner(config)
    unit = Unit(
        "work.only",
        lambda _u: {"terminal_status": "COMPLETED_WITH_GAPS", "gaps": ["free"]},
        output_validators=(lambda ctx, res: validate_unit_output(res, unit_id=ctx.unit_id, strict_gaps=True),),
    )
    strict = Job("job_fixture", "fixture", unit.handler, units=(unit,), strict_gaps=True)
    with pytest.raises(RuntimeError, match="producer-gap/1"):
        runner.run(strict, source_fingerprint="snapshot")
    status_path = next(config.runtime.runs_dir.glob("*/jobs/job_fixture/default/attempt_*/status.json"))
    assert json.loads(status_path.read_text(encoding="utf-8"))["terminal_status"] == "FAILED"
    assert not (status_path.parent.parent / "current").exists()


@pytest.mark.parametrize("fails", (False, True), ids=("success", "failure"))
def test_typed_task_receipts_validate_without_open_fields(tmp_path: Path, fails: bool) -> None:
    def handler(_unit):
        if fails:
            raise RuntimeError("after unit start")
        return {"value": 2}

    config, job, runner = _setup(tmp_path, handler)
    claim = runner.begin_attempt(job, source_fingerprint="snapshot")
    root = config.runtime.runs_dir / claim["run_id"]
    if fails:
        with pytest.raises(RuntimeError, match="after unit start"):
            runner.execute_or_reuse_unit(job, claim, "work.only")
    else:
        runner.execute_or_reuse_unit(job, claim, "work.only")
    attempt = root / claim["attempt_path"]
    receipt = json.loads((unit_step_dir(attempt, "work.only") / "status.json").read_bytes())
    _validator("taskReceipt").validate(receipt)
    Draft202012Validator(SCHEMA).validate(receipt)
    with pytest.raises(ValidationError):
        _validator("taskReceipt").validate({**receipt, "arbitrary_permission": True})
