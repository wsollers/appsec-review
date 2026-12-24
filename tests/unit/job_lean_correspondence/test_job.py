"""The job from published inputs to published records, with the comparison itself replaced."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import json
import time
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import JobConfig
from appsec_review.jobs.artifacts import (
    LEAN_COMPONENT_CONTRACT,
    LEAN_CORRESPONDENCE_ROUND_ITEMS,
    LEAN_CORRESPONDENCE_TOOL_IO,
    LEAN_DESCRIPTION_TESTS,
    LEAN_FUNCTION_CORRESPONDENCE,
    LEAN_MODEL_GENERATION_TOOL_IO,
    LEAN_MODEL_MANIFEST,
    LEAN_SNAPSHOT_INVENTORY,
)
from appsec_review.jobs.job_lean_correspondence import job as correspondence_job, saved
from appsec_review.jobs.job_lean_correspondence.correspond import ComponentUpdate, ImageNotUsable
from appsec_review.jobs.job_lean_correspondence.job import JOB_ID, UNIT_ID, ROUND_ITEMS_NAME, record_name
from appsec_review.jobs.job_lean_model_generation import JOB_ID as MODEL_JOB_ID
from appsec_review.lean.compare.descriptions import CallChecks, Contradiction
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.bundle import save_bundle
from appsec_review.lean.determination.model import (
    BoundaryBody,
    BoundaryFunction,
    DescriptionTests,
    FunctionCorrespondence,
)
from appsec_review.lean.determination.vocabulary import BoundarySource
from appsec_review.lean.saved_capture import save_capture
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.artifacts import (
    artifact_output_dir,
    flip_current_symlink,
    instance_root,
    next_attempt_dir,
    write_instance_status,
)
from appsec_review.storage.atomic import atomic_json, file_sha256
from tests.unit.job_lean_claim_intake.review import undecided_round
from tests.unit.job_lean_correspondence.fakes import DISAGREED, HARNESS, Fake, ids_of
from tests.unit.lean.test_saved_capture import made
from tests.unit.lean_determination.examples import RECV, Target, claim, throwing

ROOT = Path(__file__).resolve().parents[3]
Outputs = Mapping[tuple[Any, str], dict[str, Any]]


class _Events:
    def __getattr__(self, _name: str) -> Any:
        return lambda *_args, **_values: None


def published(target: Target, folder: str, contract_id: str = "packet") -> Outputs:
    contract = replace(target.contract, contract_id=contract_id)
    manifest = replace(target.manifest, contract=contract.ref)
    return {(LEAN_COMPONENT_CONTRACT, f"{folder}/component-contract.json"): contract.to_dict(),
            (LEAN_MODEL_MANIFEST, f"{folder}/model-manifest.json"): manifest.to_dict(),
            (LEAN_SNAPSHOT_INVENTORY, "release/snapshot-inventory.json"): target.graph.inventory.to_dict()}


def context(run: Path, outputs: Outputs, inventory: Any = None, generation: Mapping[str, Any] | None = None,
            **settings: Any) -> JobContext:
    """This job in a run where the generation job has published ``outputs``."""
    instance = instance_root(run, MODEL_JOB_ID, "default")
    attempt_id, attempt = next_attempt_dir(instance)
    for (artifact, name), document in outputs.items():
        path = artifact_output_dir(attempt, artifact) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, document)
    if inventory is not None:
        folder = artifact_output_dir(attempt, LEAN_MODEL_GENERATION_TOOL_IO) / "release" / "capture"
        save_capture(folder, made(run / "case"), inventory.ref, HARNESS.compiler, HARNESS.image, run)
    write_instance_status(attempt, run_id=run.name, job_id=MODEL_JOB_ID, instance="default", attempt_id=attempt_id,
                          terminal_status="SUCCEEDED", started_at="2026-12-21T00:00:00+00:00",
                          completed_at="2026-12-21T00:00:05+00:00", duration_ms=5000, gap_count=0, error=None)
    flip_current_symlink(instance, attempt_id)

    values = {"enabled": True, "cases": HARNESS.cases, "seed": HARNESS.seed, "controls": HARNESS.controls, **settings}
    configuration = run / "data" / "configuration"
    configuration.mkdir(parents=True)
    (configuration / "appsec-review.toml").write_text("# made up\n")
    atomic_json(configuration / "resolved.json", {"jobs": {MODEL_JOB_ID: {"settings": {"enabled": True, **(generation or {})}}}})
    resolved = file_sha256(configuration / "resolved.json")
    atomic_json(configuration / "manifest.json", {
        "schema": "appsec-review/run-configuration/2", "resolved_sha256": resolved,
        "source_sha256": file_sha256(configuration / "appsec-review.toml")})
    own = run / "jobs" / JOB_ID / "default" / "attempt_0001"
    own.mkdir(parents=True)
    return JobContext(run.name, "attempt_0001", "unit-fixture", ROOT, run, own, run / "metadata", {},
                      JobConfig(JOB_ID, "lean_correspondence", 1, None, values, {}), _Events(),  # type: ignore[arg-type]
                      produces=correspondence_job.PRODUCES, consumes=correspondence_job.CONSUMES,
                      resolved_config_sha256=resolved)


def execute(job: JobContext) -> dict[str, Any]:
    step, task = UNIT_ID.split(".")
    root = Path(job.attempt_root) / "steps" / step / task
    root.mkdir(parents=True)
    result = dict(correspondence_job._compare(UnitContext(job, UNIT_ID, step, task, root, {})))
    correspondence_job._validate_output(job, {"outputs": {UNIT_ID: result}})
    return result


def install(monkeypatch: pytest.MonkeyPatch, fake: Fake) -> None:
    monkeypatch.setattr(saved, "Program", lambda capture: None)
    monkeypatch.setattr(saved, "with_boundary", lambda _program, symbols: list(symbols))
    monkeypatch.setattr(correspondence_job, "start_comparisons", lambda *_: fake)
    monkeypatch.setattr(correspondence_job, "names_for_callbacks", lambda *_: lambda _row: ())
    monkeypatch.setattr(correspondence_job, "function_ids", lambda manifest, _program: ids_of(manifest))


def test_a_target_without_a_contract_is_not_applicable(tmp_path: Path) -> None:
    result = execute(context(tmp_path / "run", {}))
    assert result == {"terminal_status": "NOT_APPLICABLE", "components": [], "gaps": []}


def test_each_function_gets_one_record_with_what_it_rests_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = Target()
    install(monkeypatch, Fake({"parse": DISAGREED}))
    job = context(tmp_path / "run", published(target, "p"), target.graph.inventory)

    result = execute(job)

    assert result["terminal_status"] == "SUCCEEDED" and result["gaps"] == []
    row, = result["components"]
    assert (row["contract_id"], row["functions"], row["tested"], row["disagreed"]) == ("packet", 2, 1, 1)
    records = job.output_dir(LEAN_FUNCTION_CORRESPONDENCE)
    parse = FunctionCorrespondence.from_mapping(json.loads((records / record_name("p", "parse")).read_bytes()))
    assert parse.level.value == "none" and parse.tested is not None and parse.tested.disagreed == 1
    transcripts = job.output_dir(LEAN_CORRESPONDENCE_TOOL_IO) / "p" / "transcripts"
    assert (transcripts / f"{parse.tested.transcript_sha256}.jsonl").read_text() == "parse\n"
    items = json.loads((job.output_dir(LEAN_CORRESPONDENCE_ROUND_ITEMS) / "p" / ROUND_ITEMS_NAME).read_bytes())
    assert [item["subject"] for item in items["items"]] == ["parse", "read_u16"]
    assert items["native_environment_sha256"] == HARNESS.sha256 and items["previous_round"] is None
    assert not (Path(job.attempt_root) / "steps" / "compare" / "function_correspondence" / "work").exists() or not any(
        (Path(job.attempt_root) / "steps" / "compare" / "function_correspondence" / "work").iterdir())


def test_what_the_calls_say_about_a_description_is_published(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = Target(**throwing(("server", True)))
    wrong = CallChecks("recv", checked=2, contradicted=1, contradictions=[Contradiction("0 p 0", 1, "returns", "ends")])
    install(monkeypatch, Fake({"parse": {"described": {RECV.assumption_id: wrong}}}))
    job = context(tmp_path / "run", published(target, "p"), target.graph.inventory)

    row, = execute(job)["components"]

    assert (row["descriptions"], row["contradicted"]) == (1, 1)
    file, = (job.output_dir(LEAN_DESCRIPTION_TESTS) / "p").iterdir()
    tests = DescriptionTests.from_mapping(json.loads(file.read_bytes()))
    assert file.name == Path(record_name("p", tests.tests_id)).name
    assert tests.assumption.id == RECV.assumption_id and tests.contradictions[0].function_id == "parse"
    file.unlink()
    with pytest.raises(ValueError):
        correspondence_job._validate_output(job, {"outputs": {UNIT_ID: {"components": [row]}}})


@pytest.mark.parametrize("named", ["", "bundle.json"], ids=["folder", "file"])
def test_the_configured_round_is_the_one_continued_from(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: str) -> None:
    target = Target()
    install(monkeypatch, Fake())
    ref = save_bundle(tmp_path / "round", undecided_round(target, [claim(target)]))
    earlier = {"contract_id": "packet", "path": str((tmp_path / "round" / named).relative_to(ROOT)), "sha256": ref.sha256}
    job = context(tmp_path / "run", published(target, "p"), target.graph.inventory, {"previous_rounds": [earlier]})

    assert execute(job)["gaps"] == []
    items = json.loads((job.output_dir(LEAN_CORRESPONDENCE_ROUND_ITEMS) / "p" / ROUND_ITEMS_NAME).read_bytes())
    assert items["previous_round"] == ref.id


def test_a_component_that_cannot_be_read_does_not_stop_the_others(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = Target()
    other = {key: value for key, value in published(target, "a", "another").items() if key[0] is LEAN_COMPONENT_CONTRACT}
    install(monkeypatch, Fake())

    result = execute(context(tmp_path / "run", {**other, **published(target, "p")}, target.graph.inventory))

    assert result["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert [row["contract_id"] for row in result["components"]] == ["packet"]
    gap, = result["gaps"]
    assert gap["scope_id"] == "another" and "no model was generated for this contract" in gap["reason"]


@pytest.mark.parametrize("blocked, error, retryable", [
    ({"packet", "another"}, RuntimeError("no space left"), True),
    ({"another"}, RuntimeError("no space left"), False),
    ({"another"}, ImageNotUsable("local image digest mismatch"), True),
], ids=["no-result", "one-component", "one-component-without-image"])
def test_a_job_is_worth_repeating_without_any_result_or_without_its_image(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, blocked: set[str], error: Exception, retryable: bool) -> None:
    target, fake = Target(), Fake()
    install(monkeypatch, fake)

    def start(state: Any, *_: Any) -> Fake:
        if state.contract.contract_id in blocked:
            raise error
        return fake

    monkeypatch.setattr(correspondence_job, "start_comparisons", start)
    # With other models, neither can use what was compared for the other one.
    outputs = {**published(replace(target, rewritten=("parse", "read_u16")), "a", "another"), **published(target, "p")}

    result = execute(context(tmp_path / "run", outputs, target.graph.inventory))

    assert {gap["scope_id"]: gap["retryable"] for gap in result["gaps"]} == dict.fromkeys(blocked, retryable)


def test_the_largest_component_goes_last_and_gets_the_time_the_others_left(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    small, large = Target(), Target(scope=("serve",))
    install(monkeypatch, Fake())
    deadlines = []
    compare = ComponentUpdate.compare

    def watched(self: ComponentUpdate, budget: Any) -> None:
        deadlines.append((self.state.contract.contract_id, budget.deadline - time.monotonic()))
        compare(self, budget)

    monkeypatch.setattr(ComponentUpdate, "compare", watched)
    outputs = {**published(large, "a", "another"), **published(small, "p")}

    execute(context(tmp_path / "run", outputs, small.graph.inventory, total_seconds=1000))

    (first, share), (last, rest) = deadlines
    assert (first, last) == ("packet", "another")
    assert share <= 500 < 900 < rest


def test_a_component_that_ran_out_of_its_share_gets_the_time_that_is_left(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    small, large, fake = Target(), Target(scope=("serve",)), Fake()
    install(monkeypatch, fake)
    passes = []
    compare = ComponentUpdate.compare

    def watched(self: ComponentUpdate, budget: Any) -> None:
        contract_id = self.state.contract.contract_id
        late = contract_id == "another" and contract_id not in passes
        passes.append(contract_id)
        compare(self, replace(budget, deadline=0) if late else budget)

    monkeypatch.setattr(ComponentUpdate, "compare", watched)
    outputs = {**published(large, "a", "another"), **published(small, "p")}
    job = context(tmp_path / "run", outputs, small.graph.inventory)

    result = execute(job)

    assert passes == ["packet", "another", "another"] and result["gaps"] == []
    assert sorted(name for call in fake.calls for name in call) == ["parse", "read_u16", "serve"]
    assert {row["contract_id"]: (row["tested"], row["taken_over"]) for row in result["components"]} == {
        "packet": (2, 0), "another": (3, 2)}
    assert len(list(job.output_dir(LEAN_CORRESPONDENCE_TOOL_IO).glob("*/transcripts/*.jsonl"))) == 3


def test_each_component_is_compared_with_the_boundary_its_models_were_made_with(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = Target()
    fake, boundaries = Fake(), []
    install(monkeypatch, fake)

    def start(state: Any, _harness: Any, _saved: Any, program: Any, *_: Any) -> Fake:
        boundaries.append((state.contract.contract_id, program))
        return fake

    monkeypatch.setattr(correspondence_job, "start_comparisons", start)
    outputs = {**published(target, "a", "another"), **published(target, "p")}
    outputs[LEAN_MODEL_MANIFEST, "p/model-manifest.json"]["boundary_functions"] = [
        plain(BoundaryFunction.of("_Z4dumpv", BoundarySource.CONTRACT, (), (
            BoundaryBody("_Z4dumpv", "src/packet.cpp", None, True, (), ()),)))]

    execute(context(tmp_path / "run", outputs, target.graph.inventory,
                    {"boundary_functions": [{"contract_id": "another", "functions": ["_Z4lateri"]}]}))

    assert boundaries == [("another", []), ("packet", ["_Z4dumpv"])], "the manifest decides, not the setting"


def test_the_job_fails_when_no_component_can_be_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = Target()
    install(monkeypatch, Fake())
    with pytest.raises(RuntimeError, match="no saved capture belongs to inventory"):
        execute(context(tmp_path / "run", published(target, "p")))


def test_a_record_changed_after_it_was_written_is_noticed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = Target()
    install(monkeypatch, Fake())
    job = context(tmp_path / "run", published(target, "p"), target.graph.inventory)
    result = execute(job)
    (job.output_dir(LEAN_FUNCTION_CORRESPONDENCE) / record_name("p", "parse")).unlink()
    with pytest.raises(ValueError, match="not the ones this job made"):
        correspondence_job._validate_output(job, {"outputs": {UNIT_ID: result}})
