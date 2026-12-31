"""The job from published inputs to checked output, with made-up answers."""
from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import JobConfig, StepConfig, TaskConfig
from appsec_review.inference import ModelOutputError, ProviderError
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_statement_check import CONSUMES, JOB_ID, PRODUCES, build_job
from appsec_review.jobs.job_lean_statement_check.job import UNIT_ID
from appsec_review.jobs.job_lean_statement_check.records import QuestionResult, StatementCheckRoundItems
from appsec_review.lean.determination.acceptance import refutation_obstacles
from appsec_review.lean.determination.bundle import RoundBundle, save_bundle
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.identity import FileRef
from appsec_review.lean.determination.proposition import FrozenProposition, Property
from appsec_review.lean.determination.statement_check import StatementCheck, index_checks
from appsec_review.lean.determination.vocabulary import (
    CheckAnswer, CheckSubject, DependencyKind, Disposition, PropertyTemplate,
)
from appsec_review.lean.statement_check_cli import add_parser, check_statements
from appsec_review.observability import EventLog, PipelineLog
from appsec_review.runtime import JobContext
from appsec_review.runtime.artifacts import Artifact, artifact_output_dir, flip_current_symlink, write_instance_status
from tests.unit.job_lean_statement_check.scene import (
    BUFFER_SOURCE, SOURCE, Model, buffer_target, configuration, finding, functions_in, says, target, write_source,
)
from tests.unit.lean_determination.examples import PATH, ROOT, Target, claim_set, finished, freeze, refuted, sha

FINDINGS = (finding(1), finding(2, statement="parse reads two bytes from a one byte packet."))
Published = Mapping[Artifact, Mapping[str, Any]]


def publish(run_root: Path, files: Published) -> None:
    for job_id in sorted({row.job for row in files}):
        attempt = run_root / "jobs" / job_id / "default" / "attempt_0001"
        for artifact, documents in files.items():
            if artifact.job == job_id:
                folder = artifact_output_dir(attempt, artifact)
                for name, document in documents.items():
                    (folder / name).parent.mkdir(parents=True, exist_ok=True)
                    (folder / name).write_text(document if isinstance(document, str) else json.dumps(document))
        write_instance_status(attempt, run_id=run_root.name, job_id=job_id, instance="default",
                              attempt_id="attempt_0001", terminal_status="SUCCEEDED",
                              started_at="2026-01-01T00:00:00+00:00", completed_at="2026-01-01T00:00:01+00:00",
                              duration_ms=1000)
        flip_current_symlink(attempt.parent, "attempt_0001")


def inputs(statements: Iterable[FrozenProposition] | None = None,
           claims: tuple[Claim, ...] = FINDINGS, scene: Target | None = None) -> dict[Artifact, dict[str, Any]]:
    scene = scene or target()
    frozen = [freeze(scene, row) for row in claims] if statements is None else list(statements)
    return {
        A.LEAN_CLAIM_SET: {"lean-claim-set.json": claim_set(scene, *claims).to_dict()},
        A.LEAN_COMPONENT_CONTRACT: {"packet/component-contract.json": scene.contract.to_dict()},
        A.LEAN_MODEL_MANIFEST: {"packet/model-manifest.json": scene.manifest.to_dict()},
        A.LEAN_SNAPSHOT_INVENTORY: {"release/snapshot-inventory.json": scene.graph.inventory.to_dict()},
        A.LEAN_FROZEN_PROPOSITION: {f"{row.ref.sha256}.json": row.to_dict() for row in frozen},
    }


@dataclass(frozen=True)
class Ran:
    context: JobContext
    result: Mapping[str, Any]
    model: Model

    def documents(self, artifact: Artifact) -> dict[str, Any]:
        return {path.name: json.loads(path.read_bytes())
                for path in sorted(self.context.output_dir(artifact).glob("*.json"))}

    @property
    def unit(self) -> Mapping[str, Any]:
        return self.result["outputs"][UNIT_ID]

    @property
    def checks(self) -> tuple[StatementCheck, ...]:
        return tuple(StatementCheck.from_mapping(row) for row in self.documents(A.LEAN_STATEMENT_CHECK).values())

    @property
    def items(self) -> tuple[StatementCheckRoundItems, ...]:
        return tuple(StatementCheckRoundItems.from_mapping(row)
                     for row in self.documents(A.LEAN_STATEMENT_CHECK_ROUND_ITEMS).values())

    def check_output(self) -> None:
        for row in self.result["units"].values():
            if row["status"] == "FAILED":
                raise RuntimeError(row["error"]["message"])
        for validate in build_job().output_validators:
            validate(self.context, self.result)


def run(root: Path, files: Published, model: Model | None = None, *, name: str = "run-1",
        previous: tuple[RoundBundle, ...] = (), named: str = "", source: str | None = SOURCE, **settings: Any) -> Ran:
    """Run the job with its validators. Each saved round of ``previous`` is configured, oldest first.

    ``named`` is the file in its folder that the configured path names, if any.
    """
    run_root, rounds = root / name, []
    publish(run_root, files)
    for number, bundle in enumerate(previous):
        folder = root / f"{name}-round-{number}"
        rounds.append({"contract_id": bundle.contract.contract_id, "path": str((folder / named).relative_to(ROOT)),
                       "sha256": save_bundle(folder, bundle).sha256})
    configuration = run_root / "data" / "configuration" / "resolved.json"
    configuration.parent.mkdir(parents=True)
    configuration.write_text(json.dumps(
        {"jobs": {"job_lean_model_generation": {"settings": {"previous_rounds": rounds}}}}))
    attempt = run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    attempt.mkdir(parents=True)
    model = model or Model(lambda _: says())
    job = build_job(infer=model)
    context = JobContext(
        name, "attempt_0001", "unit", ROOT, run_root, attempt, root / "metadata", {},
        JobConfig(JOB_ID, "lean_statement_check", 1, None, {"enabled": True, **settings},
                  {"check": StepConfig("check", 1, {}, {"statement_questions": TaskConfig("statement_questions", 1, {})})}),
        EventLog(attempt / "events.jsonl"), target_root=write_source(root / "source", source),
        produces=PRODUCES, consumes=CONSUMES)
    for validate in job.input_validators:
        validate(context, None)
    done = Ran(context, job.handler(context), model)
    done.check_output()
    return done


def about(kind: CheckSubject, answer: str) -> Model:
    """Gives ``answer`` about statements or about assumptions, and yes about the rest."""
    return Model(lambda request: says(answer if bool(request["finding"]) == (kind is CheckSubject.LEAN_STATEMENT)
                                      else "yes"))


@pytest.mark.parametrize("answer", ["no", "cannot_tell"])
def test_an_answer_other_than_yes_is_published_and_the_job_succeeds(tmp_path: Path, answer: str) -> None:
    done = run(tmp_path, inputs(), about(CheckSubject.LEAN_STATEMENT, answer))
    assert (done.unit["terminal_status"], done.unit["gaps"]) == ("SUCCEEDED", [])
    assert sorted((row.subject_id, row.answer.value) for row in done.checks) == [
        ("caller-length", "yes"), ("caller-length", "yes"),
        ("proposition:FINDING-1", answer), ("proposition:FINDING-2", answer)]


LONG = "    // " + "x" * 3000 + "\n"


@pytest.mark.parametrize(("scene", "source", "more", "calls"), [
    (replace(target(("parse",)), describes=DependencyKind.TRANSITIVE_CALLERS), SOURCE,
     "int outer(const uint8_t *packet) {\n" + LONG + "    return serve(packet, 4);\n}\n",
     {"outer": ("serve",)}),
    (buffer_target(scope=("buffer_drop",), keepers={"kept_by": ("buffer_add", "buffer_drop", "parse")}), BUFFER_SOURCE,
     "void wipe(net::Buffer *buffer) {\n" + LONG + "    buffer->count = 5;\n}\n",
     {"wipe": ()}),
], ids=["caller", "may-change-the-object"])
def test_no_refutation_rests_on_a_yes_when_a_function_that_rules_it_out_was_not_shown(
        tmp_path: Path, scene: Target, source: str, more: str, calls: dict[str, tuple[str, ...]]) -> None:
    scene = replace(scene, functions=(*scene.functions, *functions_in(source + more, calls)))
    claim = FINDINGS[0]
    frozen = freeze(scene, claim)
    state, stopped = scene.checked(claim, frozen), {}
    for limit in (60_000, 1_500):
        done = run(tmp_path, inputs([frozen], (claim,), scene), name=f"run-{limit}", source=source + more,
                   max_source_characters=limit)
        stopped[limit] = bool(refutation_obstacles(claim, frozen, replace(state, checks=index_checks(done.checks))))
    assert stopped == {60_000: False, 1_500: True}


def test_an_assumption_of_two_findings_is_asked_about_once(tmp_path: Path) -> None:
    done = run(tmp_path, inputs())
    (record,) = done.items
    assert len(done.model.requests) == 4 == len(done.documents(A.LEAN_STATEMENT_CHECK_REQUEST))
    assert [row.disposition for row in record.items] == [Disposition.GENERATED] * 4
    assert sum(row.cost.model_calls for row in record.items) == 4
    assert {row.subject for row in record.items} == {
        "proposition:FINDING-1", "proposition:FINDING-2", "caller-length", "assumption_kind:caller-length"}


def test_a_failed_call_affects_only_its_own_finding(tmp_path: Path) -> None:
    done = run(tmp_path, inputs(), Model(
        lambda request: ProviderError("down") if "two bytes" in json.dumps(request["finding"]) else says()))
    assert {row.subject_id for row in done.checks} == {"caller-length", "proposition:FINDING-1"}
    (gap,) = done.unit["gaps"]
    assert done.unit["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert (gap["scope_id"], gap["retryable"]) == ("proposition:FINDING-2", False)
    (failed,) = (row for row in done.items[0].questions if row.result is QuestionResult.FAILED)
    assert failed.category == "provider_error" and failed.cost.model_calls == 3


def test_every_model_call_is_in_the_telemetry_of_the_run(tmp_path: Path) -> None:
    said = iter([ModelOutputError("cut off", usage={"input_tokens": 70, "output_tokens": 9})])
    done = run(tmp_path, inputs(), Model(lambda _: next(said, None) or says()))
    records, _ = PipelineLog(done.context.run_root).read()
    calls = [row["details"] | {"job_id": row["job_id"]} for row in records if row["event_type"] == "MODEL_CALL_COMPLETED"]
    assert {(row["job_id"], row["attempt_id"]) for row in calls} == {(JOB_ID, "attempt_0001")}
    assert sorted(row["retry_count"] for row in calls) == [0, 0, 0, 0, 1]
    # The telemetry has the tokens of answers. Those of the rejected one are only in the job's own cost.
    for name, rejected in (("input_tokens", 70), ("output_tokens", 9)):
        cost = sum(getattr(row.cost, name) for row in done.items[0].items)
        assert sum(row[name] or 0 for row in calls) == cost - rejected, name


def test_no_request_names_the_finding_or_where_it_came_from(tmp_path: Path) -> None:
    done = run(tmp_path, inputs())
    shown = [json.dumps(row) for row in done.documents(A.LEAN_STATEMENT_CHECK_REQUEST).values()]
    shown += [json.dumps([row.summary, row.repair_errors], default=str) for row in done.model.requests]
    given = FINDINGS[0]
    assert any(given.statement in text for text in shown if given.statement)
    for hidden in ("FINDING-1", "UPSTREAM-1", given.source_id, given.source_kind.value, str(tmp_path)):
        assert not [text for text in shown if hidden in text], hidden


@pytest.mark.parametrize("artifact", [A.LEAN_FREEZE_ROUND_ITEMS, A.LEAN_PROPOSITION_FREEZE_TOOL_IO],
                         ids=lambda row: row.name)
def test_the_statement_authors_reasoning_cannot_be_read(tmp_path: Path, artifact: Artifact) -> None:
    done = run(tmp_path, {**inputs(), artifact: {"lean-freeze-round-items.json": {"reasoning": "because"}}})
    with pytest.raises(ValueError, match="undeclared"):
        done.context.inputs(artifact)


def earlier_round(checks: tuple[StatementCheck, ...]) -> RoundBundle:
    scene = target()
    statements = tuple(freeze(scene, row) for row in FINDINGS)
    bundle = finished(scene, FINDINGS, statements, tuple(map(refuted, [scene] * 2, FINDINGS, statements)))
    return replace(bundle, statement_checks=(*bundle.statement_checks, *checks))


@pytest.mark.parametrize("named", ["", "bundle.json"], ids=["folder", "file"])
def test_answers_of_an_earlier_round_are_kept(tmp_path: Path, named: str) -> None:
    first = run(tmp_path, inputs(), about(CheckSubject.LEAN_STATEMENT, "no"))
    second = run(tmp_path, inputs(), name="run-2", previous=(earlier_round(first.checks),), named=named)
    assert second.model.requests == [] and set(second.checks) == set(first.checks)
    assert second.documents(A.LEAN_STATEMENT_CHECK_REQUEST) == {}
    assert {row.disposition for row in second.items[0].items} == {Disposition.REUSED}


def test_a_rewritten_statement_is_asked_about_again_as_the_next_try(tmp_path: Path) -> None:
    first = run(tmp_path, inputs(), about(CheckSubject.LEAN_STATEMENT, "no"))
    scene = target()
    statements = [freeze(scene, FINDINGS[0], property=Property(PropertyTemplate.POSTCONDITION, ensures="result.toNat = 0")),
                  freeze(scene, FINDINGS[1])]
    second = run(tmp_path, inputs(statements), name="run-2", previous=(earlier_round(first.checks),))
    (asked,) = (row for row in second.checks if row not in first.checks)
    assert (asked.subject_id, asked.attempt, asked.answer) == ("proposition:FINDING-1", 2, CheckAnswer.YES)
    (item,) = (row for row in second.items[0].items if row.disposition is Disposition.REGENERATED)
    assert item.previous in {row.ref for row in first.checks} and item.current == asked.ref


def test_a_question_that_two_components_need_is_asked_and_paid_for_once(tmp_path: Path) -> None:
    scene = target()
    contract = replace(scene.contract, contract_id="other")
    manifest = replace(scene.manifest, manifest_id="other-model", contract=contract.ref)
    statements = [freeze(scene, FINDINGS[0]),
                  freeze(scene, FINDINGS[1], contract=contract.ref, model=manifest.ref)]
    files = {**inputs(statements),
             A.LEAN_COMPONENT_CONTRACT: {
                 f"{row.contract_id}/component-contract.json": row.to_dict() for row in (scene.contract, contract)},
             A.LEAN_MODEL_MANIFEST: {
                 f"{row.manifest_id}/model-manifest.json": row.to_dict() for row in (scene.manifest, manifest)}}
    done = run(tmp_path, files)
    assert len(done.model.requests) == 4 and len(done.items) == 2
    shared = [row for record in done.items for row in record.questions if row.subject is CheckSubject.ASSUMPTION]
    assert sorted((row.counted_under, row.cost.model_calls) for row in shared if row.counted_under) == [("other", 0)]
    assert sum(row.cost.model_calls for record in done.items for row in record.questions) == 4


def command(done: Ran, root: Path, *options: str, model: Model | None = None) -> dict[str, Any]:
    """What the command reports about the files that the job read. It writes to ``root / "command"``."""
    options = (*options, "--source", str(root / "source"), "--output", str(root / "command"))
    for name, artifact in (("claims", A.LEAN_CLAIM_SET), ("contract", A.LEAN_COMPONENT_CONTRACT),
                           ("manifest", A.LEAN_MODEL_MANIFEST), ("inventory", A.LEAN_SNAPSHOT_INVENTORY),
                           ("statement", A.LEAN_FROZEN_PROPOSITION)):
        for row in done.context.inputs(artifact):
            options += (f"--{name}", str(row.path))
    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers())
    return check_statements(parser.parse_args(["lean", "check-statement", *options]), configuration, infer=model)


def test_the_command_asks_the_same_about_the_files_the_job_read(tmp_path: Path) -> None:
    done = run(tmp_path, inputs())
    command(done, tmp_path, "--requests-only")
    requests = sorted((tmp_path / "command" / A.LEAN_STATEMENT_CHECK_REQUEST.name).glob("*.json"))
    assert len(requests) == 4
    assert done.documents(A.LEAN_STATEMENT_CHECK_REQUEST) == {row.name: json.loads(row.read_bytes()) for row in requests}


def excerpts(done: Ran) -> list[str]:
    return sorted(json.dumps(row.summary["check"]["excerpts"], default=str) for row in done.model.requests)


def test_code_that_the_build_generated_is_shown_like_the_targets_own(tmp_path: Path) -> None:
    own, scene = run(tmp_path, inputs()), replace(target(), build_wrote=(FileRef(PATH, sha(SOURCE)),))
    files = {**inputs(scene=scene), A.LEAN_GENERATED_SOURCES: {f"release/{PATH}": SOURCE, f"debug/{PATH}": "int x;\n"}}
    (tmp_path / "source" / PATH).unlink()
    done = run(tmp_path, files, name="run-2", source=None)

    assert excerpts(done) == excerpts(own)
    folder = done.context.run_root / "jobs/job_lean_model_generation/default/current/out/lean_generated_sources/release"
    command(done, tmp_path, "--requests-only", "--generated", str(folder))
    assert len(list((tmp_path / "command" / A.LEAN_STATEMENT_CHECK_REQUEST.name).glob("*.json"))) == 4
    for options, texts in ((), {}), (("--generated", str(folder.parent / "debug")), {f"release/{PATH}": "int x;\n"}):
        with pytest.raises(ValueError, match="1 generated files of inventory-one are missing or have another text"):
            command(done, tmp_path, "--requests-only", *options)
        with pytest.raises(RuntimeError, match="1 generated files of inventory-one are missing or have another text"):
            run(tmp_path, {**files, A.LEAN_GENERATED_SOURCES: texts}, name=f"run-{len(texts) + 3}", source=None)


def test_without_a_contract_it_does_not_apply(tmp_path: Path) -> None:
    files = {**inputs(), A.LEAN_COMPONENT_CONTRACT: {}, A.LEAN_MODEL_MANIFEST: {}, A.LEAN_FROZEN_PROPOSITION: {}}
    done = run(tmp_path, files)
    assert done.unit["terminal_status"] == "NOT_APPLICABLE" and done.model.requests == []


def test_without_a_claim_set_it_reports_a_gap(tmp_path: Path) -> None:
    done = run(tmp_path, {**inputs(), A.LEAN_CLAIM_SET: {}})
    assert (done.unit["terminal_status"], len(done.unit["gaps"])) == ("COMPLETED_WITH_GAPS", 1)


def test_an_answer_changed_after_it_was_written_is_refused(tmp_path: Path) -> None:
    done = run(tmp_path, inputs(), about(CheckSubject.LEAN_STATEMENT, "no"))
    path = next(row for row in sorted(done.context.output_dir(A.LEAN_STATEMENT_CHECK).glob("*.json"))
                if json.loads(row.read_text())["answer"] == "no")
    path.write_text(path.read_text().replace('"no"', '"yes"'))
    with pytest.raises(ValueError, match="was not published"):
        done.check_output()
