"""``appsec-review lean check-statement`` asks what the job asks and writes what the job writes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.inference import ProviderError
from appsec_review.jobs.job_lean_statement_check.questions import questions_about
from appsec_review.jobs.job_lean_statement_check.settings import StatementCheckSettings
from appsec_review.lean.determination.statement_check import StatementCheck, StatementCheckRequest
from appsec_review.lean.statement_check_cli import add_parser, check_statements, run
from appsec_review.storage.atomic import canonical_json_sha256
from tests.unit.job_lean_statement_check.scene import Model, code, finding, says, target, write_source
from tests.unit.lean_determination.examples import claim_set, freeze


def arguments(root: Path, *extra: str) -> argparse.Namespace:
    scene, claim = target(), finding()
    given = {"claims": claim_set(scene, claim), "statement": freeze(scene, claim), "contract": scene.contract,
             "manifest": scene.manifest, "inventory": scene.graph.inventory}
    options = ["--source", str(write_source(root / "source"))]
    for name, document in given.items():
        (root / f"{name}.json").write_text(json.dumps(document.to_dict()))
        options += [f"--{name}", str(root / f"{name}.json")]
    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers())
    return parser.parse_args(["lean", "check-statement", *options, *extra])


def configuration() -> Any:
    return SimpleNamespace(job=lambda _: SimpleNamespace(typed_settings=StatementCheckSettings.from_mapping({})))


def written(output: Path, artifact: str) -> dict[str, dict[str, Any]]:
    return {path.stem: json.loads(path.read_bytes()) for path in sorted((output / artifact).glob("*.json"))}


def test_every_answer_is_written_beside_its_request(tmp_path: Path) -> None:
    output = tmp_path / "out"
    model = Model(lambda request: says("no" if request["finding"] else "yes"))
    report = check_statements(arguments(tmp_path, "--output", str(output)), configuration, infer=model)
    requests, responses = (written(output, f"lean_statement_check_{name}") for name in ("request", "response"))
    checks = [StatementCheck.from_mapping(row) for row in written(output, "lean_statement_check").values()]
    assert sorted(row.answer.value for row in checks) == ["no", "yes"] and report["unanswered"] == []
    for row in checks:
        assert StatementCheckRequest.from_mapping(requests[row.request_sha256]).identity_sha256 == row.request_sha256
        assert canonical_json_sha256(responses[row.response_sha256]) == row.response_sha256


def test_it_builds_the_requests_the_job_builds(tmp_path: Path) -> None:
    output, claim = tmp_path / "out", finding()
    check_statements(arguments(tmp_path, "--output", str(output), "--requests-only"), configuration)
    questions = questions_about(code(tmp_path / "source"), {claim.claim_id: claim}, [freeze(target(), claim)])
    assert written(output, "lean_statement_check_request") == {
        row.request.identity_sha256: row.request.to_dict() for row in questions.tasks}


def test_a_failed_call_leaves_only_its_own_question_open(tmp_path: Path) -> None:
    output = tmp_path / "out"
    model = Model(lambda request: ProviderError("down") if request["finding"] else says())
    report = check_statements(arguments(tmp_path, "--output", str(output)), configuration, infer=model)
    assert [row["category"] for row in report["unanswered"]] == ["provider_error"]
    assert [row["id"] for row in report["answers"]] == ["caller-length"]
    assert len(written(output, "lean_statement_check_request")) == 2


def test_earlier_output_is_kept_instead_of_asked_again(tmp_path: Path) -> None:
    first, second, model = tmp_path / "first", tmp_path / "second", Model(lambda _: says())
    check_statements(arguments(tmp_path, "--output", str(first)), configuration, infer=model)
    report = check_statements(arguments(tmp_path, "--earlier", str(first), "--output", str(second)), configuration,
                              infer=model)
    assert len(model.requests) == 2 and all(row["kept"] for row in report["answers"])
    assert written(second, "lean_statement_check") == written(first, "lean_statement_check")


def test_unusable_input_is_reported_and_writes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "out"
    args = arguments(tmp_path, "--output", str(output))
    args.statement[0].write_text("{}")
    assert run(args, configuration) == 1
    assert "statement.json" in json.loads(capsys.readouterr().out)["error"] and not output.exists()
