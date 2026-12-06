"""Direct adapter begin-op execution against an immutable published synthetic upstream."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from types import SimpleNamespace
from unittest.mock import Mock

from dagster import DagsterRun
import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import REVIEW_INTAKE
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.orchestration.dagster.adapter import _build_dagster_graph
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit, UnitExecutor
from appsec_review.runtime.registry import builtin_registry
from tests.downstream_contract_fixture import configuration


@pytest.mark.parametrize("supply", ("published", "missing", "composite"))
def test_adapter_existing_run_uses_the_same_contract_selection_as_runner(tmp_path, monkeypatch, supply):
    config = configuration(tmp_path)
    runner = JobRunner(config)
    target = tmp_path / "source"
    target.mkdir()
    (target / "input.txt").write_text("bounded fixture\n", encoding="utf-8")
    monkeypatch.setenv("APPSEC_REVIEW_TARGET", str(target))
    registry = builtin_registry()
    intake = registry.build("job_review_intake")
    snapshot = source_fingerprint(target)

    def publish_intake(unit_ctx):
        out_dir = unit_ctx.job.output_dir(REVIEW_INTAKE)
        (out_dir / "intake.json").write_text(
            json.dumps({"schema": "appsec-review/review-intake/1", "source_fingerprint": snapshot}),
            encoding="utf-8",
        )
        return {"terminal_status": "SUCCEEDED"}

    units = (Unit("publish_intake.publish_handoff", publish_intake),)
    producer = Job(
        intake.job_id,
        intake.name,
        UnitExecutor(units).execute,
        units=units,
        produces=(REVIEW_INTAKE,),
        target_access=TargetAccess.CHECKOUT,
        strict_gaps=True,
    )
    if supply == "missing":
        run_id, root = runner.runs.create(datetime.now(timezone.utc))
        runner._bind_configuration(root, target_root=target, source_fingerprint=snapshot)
    else:
        published = runner.run(producer, target_root=target, source_fingerprint=snapshot)
        assert published["status"]["status"] == "SUCCEEDED"
        run_id = published["status"]["run_id"]
        root = runner.runs.resolve(run_id)
        accepted = accepted_handoff(root, intake.job_id)
        assert accepted is not None

    catalog = registry.build("job_target_catalog")
    if supply == "composite":
        model_gate = registry.build("job_model_connectivity")
        pin_gate = registry.build("job_image_pin_verification")
        jobs = (model_gate, producer, catalog, pin_gate)
        edges = {
            model_gate.job_id: (),
            producer.job_id: (),
            catalog.job_id: (producer.job_id,),
            pin_gate.job_id: (model_gate.job_id, catalog.job_id),
        }
    else:
        jobs = (producer, catalog)
        edges = {producer.job_id: (), catalog.job_id: (producer.job_id,)}

    definition = _build_dagster_graph("fixture_catalog", jobs, config, JobRunner, job_dependencies=edges)
    graph = definition.graph
    begin = graph.node_named("target_catalog__begin").definition
    dependencies = graph.dependency_structure
    for job in jobs:
        prefix = job.job_id.removeprefix("job_")
        for suffix in (*[unit.unit_id.replace(".", "__") for unit in job.units], "finalize"):
            inputs = dependencies.input_to_upstream_outputs_for_node(f"{prefix}__{suffix}")
            claim_sources = [
                output.node_name
                for item, outputs in inputs.items()
                if item.input_name == "claim"
                for output in outputs
            ]
            assert claim_sources == [f"{prefix}__begin"]
    if supply == "composite":
        upstream = set(dependencies.all_upstream_outputs_from_node("image_pin_verification__begin"))
        assert {(output.node_name, output.output_name) for output in upstream} >= {
            ("target_catalog__finalize", "result")
        }

    dagster_run = DagsterRun(
        job_name=definition.name,
        tags={
            "appsec/application_run_id": run_id,
            "appsec/restart_from_job": catalog.job_id,
        },
    )
    context = SimpleNamespace(
        dagster_run=dagster_run,
        run_id=dagster_run.run_id,
        op=begin,
        job_def=definition,
        instance=SimpleNamespace(add_run_tags=Mock()),
        add_output_metadata=Mock(),
    )
    upstream_kw = {"upstream_0": {"run_id": run_id, "completed_attempts": {}}}
    if supply == "missing":
        claim = begin.compute_fn.decorated_fn(context, **upstream_kw)
        assert claim["upstream_attempts"] == {intake.job_id: {}}
        with pytest.raises(FileNotFoundError):
            runner._context(catalog, claim).inputs(REVIEW_INTAKE)
        assert not (root / f"jobs/{catalog.job_id}/default/current").exists()
    else:
        claim = begin.compute_fn.decorated_fn(context, **upstream_kw)
        assert claim["upstream_attempts"] == {intake.job_id: {"default": "attempt_0001"}}
        persisted = json.loads((root / claim["attempt_path"] / "claim.json").read_bytes())
        assert persisted["upstream_attempts"] == claim["upstream_attempts"]
        context.instance.add_run_tags.assert_called_once_with(
            dagster_run.run_id,
            {"appsec/application_run_id": run_id, "appsec/trigger": "manual"},
        )
        context.add_output_metadata.assert_called_once_with(
            {
                "application_run_id": run_id,
                "application_attempt_id": claim["attempt_id"],
                "job_id": catalog.job_id,
            }
        )
    assert claim["job_id"] == catalog.job_id
    assert claim["run_id"] == run_id
    assert claim["source_fingerprint"] == snapshot
    assert claim["target_root"] == str(target.resolve())
    assert claim["orchestration"] == {
        "system": "dagster",
        "run_id": dagster_run.run_id,
        "workflow": definition.name,
        "node": begin.name,
    }
