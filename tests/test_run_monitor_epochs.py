from __future__ import annotations

import hashlib
import json

import pytest

from appsec_review.observability.events import PipelineLog
from appsec_review.observability.monitor import MonitorFollower, poll_run, render_report
from appsec_review.observability.monitor_inputs import freeze_run_graph
from appsec_review.storage import canonical_json
from tests.test_run_monitor import DAGSTER, configured, emit

OTHER = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def select(root, jobs, *, dispatch=None, partial=()):
    config = json.loads((root / "data/configuration/manifest.json").read_bytes())
    binding = json.loads((root / "data/recovery/current.json").read_bytes())
    ref = freeze_run_graph(
        root, {job: () for job in jobs}, config_sha256=config["resolved_sha256"],
        profile=config["selection"]["profile"], source_sha256=binding["release_sha256"],
        dagster_run_id=dispatch, partial_jobs=partial)
    emit(root, "RUN_GRAPH_SNAPSHOT", graph_reference=ref, dagster_run_id=dispatch)
    return ref


@pytest.mark.parametrize("graph_state", ["matching", "missing", "corrupt", "unbound", "other"])
def test_explicit_dispatch_terminal_requires_positive_graph_binding(tmp_path, graph_state):
    configured(tmp_path, graph=graph_state != "missing")
    if graph_state == "corrupt":
        next((tmp_path / "data/configuration/graphs").glob("*.json")).write_text("{}")
    elif graph_state == "unbound":
        select(tmp_path, ("job_a", "job_b", "job_c"))
    emit(tmp_path, "RUN_COMPLETED", completion_status="SUCCEEDED", dagster_run_id=DAGSTER)
    requested = DAGSTER if graph_state == "matching" else OTHER
    report = poll_run(tmp_path, dagster_run_id=requested)
    if graph_state == "matching":
        assert report["state"]["terminal_confirmed"] and report["state"]["status"] == "SUCCEEDED"
    else:
        assert not report["state"]["terminal_confirmed"]
        assert report["state"]["status"] == "UNKNOWN" and not report["coverage"]["complete"]
        assert any(gap.startswith("dagster_graph_identity_") for gap in report["gaps"])


@pytest.mark.parametrize("graph_state", ["missing", "unbound"])
def test_default_monitor_does_not_adopt_unbound_dispatch_terminal(tmp_path, graph_state):
    configured(tmp_path, graph=False, dagster_run_id=None)
    if graph_state == "unbound":
        select(tmp_path, ("job_a", "job_b", "job_c"))
    emit(tmp_path, "RUN_COMPLETED", completion_status="SUCCEEDED", dagster_run_id=DAGSTER)
    report = poll_run(tmp_path)
    assert not report["state"]["terminal_confirmed"]
    assert report["state"]["gaps"]["terminal_dispatch_identity_unconfirmed"] == 1
    assert report["dagster_run_id"] is None


def test_matching_new_dispatch_does_not_inherit_late_old_terminal(tmp_path):
    configured(tmp_path)
    emit(tmp_path, "RUN_COMPLETED", completion_status="SUCCEEDED", dagster_run_id=DAGSTER)
    select(tmp_path, ("job_a", "job_b", "job_c"), dispatch=OTHER)
    emit(tmp_path, "JOB_STARTED", "job_a", "attempt-2", dagster_run_id=OTHER)
    emit(tmp_path, "RUN_COMPLETED", completion_status="SUCCEEDED", dagster_run_id=DAGSTER)
    waiting = poll_run(tmp_path, dagster_run_id=OTHER)
    assert not waiting["state"]["terminal_confirmed"]
    assert waiting["state"]["status"] == "ACTIVE_UNCONFIRMED"
    assert waiting["state"]["gaps"]["terminal_dispatch_identity_unconfirmed"] == 1
    epoch = waiting["state"]["run_epoch_sequence"]
    # Another begin's identical metadata must not let the old terminal reset the current epoch.
    select(tmp_path, ("job_a", "job_b", "job_c"), dispatch=OTHER)
    assert poll_run(tmp_path, dagster_run_id=OTHER)["state"]["run_epoch_sequence"] == epoch
    emit(tmp_path, "RUN_COMPLETED", completion_status="FAILED", dagster_run_id=OTHER)
    finished = poll_run(tmp_path, dagster_run_id=OTHER)
    assert finished["state"]["terminal_confirmed"] and finished["state"]["status"] == "FAILED"


def test_real_forced_restart_requires_current_admission_for_each_prior_job(tmp_path):
    from appsec_review.inference.execution import CallContext, Execution
    from appsec_review.runtime import GraphRunner, Job, Unit
    from tests.test_bounded_execution import answer, request
    from tests.test_repair_admission import fixture

    config, _, _ = fixture(tmp_path, ("job_a", "job_b"))
    snapshots = []

    def produce(unit):
        if unit.job.attempt_id == "attempt_0001" and unit.job.config.job_id == "job_a":
            engine = Execution(timeout_seconds=10, max_calls=1, context=CallContext(
                unit.job.run_root, unit.job.run_id, "job_a", unit.job.attempt_id, "work", "only"))
            engine.call(lambda *_args, **_kwargs: answer(), request(), timeout_seconds=10)
        if unit.job.attempt_id == "attempt_0002" and unit.job.config.job_id == "job_a":
            snapshots.append(poll_run(unit.job.run_root))
        return {"value": 7}

    jobs = tuple(Job(job_id, job_id, produce, units=(Unit("work.only", produce),))
                 for job_id in ("job_a", "job_b"))
    runner = GraphRunner(config, jobs, dependencies={"job_a": (), "job_b": ("job_a",)})
    first = runner.run(target_root=tmp_path, source_fingerprint="none")
    second = runner.run(target_root=tmp_path, source_fingerprint="none", run_id=first["run_id"], force_from="job_a")
    assert second["status"] == "SUCCEEDED" and len(snapshots) == 1
    state = snapshots[0]["state"]
    assert (state["jobs"]["completed"], state["jobs"]["running"], state["jobs"]["remaining"]) == (0, 1, 1)
    assert state["jobs"]["accounting_complete"]
    assert state["attempts"]["total_observed"] == 3 and state["epoch_attempts"]["total_observed"] == 1
    assert all(row["job"] == "job_a" for row in state["current"])
    assert snapshots[0]["models"]["scope"] == "application_run_all_epochs"
    assert snapshots[0]["models"]["totals"]["fresh_calls"] == 1
    assert snapshots[0]["models"]["totals"]["usage"]["input_tokens"]["known_sum"] == 10


@pytest.mark.parametrize("selection", ["whole", "partial", "missing"])
def test_current_subset_or_missing_graph_never_uses_old_denominator(tmp_path, selection):
    configured(tmp_path, ("job_a", "job_b"))
    for job in ("job_a", "job_b"):
        emit(tmp_path, "JOB_SUCCEEDED", job, "attempt-1")
    emit(tmp_path, "RUN_COMPLETED", completion_status="SUCCEEDED")
    emit(tmp_path, "RUN_STARTED", dagster_run_id=None)
    if selection != "missing":
        select(tmp_path, ("job_a",), partial=("job_a",) if selection == "partial" else ())
    emit(tmp_path, "JOB_STARTED", "job_a", "attempt-2", dagster_run_id=None)
    report = poll_run(tmp_path)
    state = report["state"]
    assert not state["terminal_confirmed"]
    assert state["attempts"]["total_observed"] == 3 and state["epoch_attempts"]["total_observed"] == 1
    if selection == "whole":
        assert (state["jobs"]["total"], state["jobs"]["completed"], state["jobs"]["running"]) == (1, 0, 1)
        assert "observed_jobs_outside_frozen_graph" not in state["gaps"]
    else:
        assert state["jobs"]["total"] is None and state["jobs"]["completed"] is None
        assert not state["jobs"]["accounting_complete"]


@pytest.mark.parametrize("dispatch", [None, OTHER], ids=["application", "dagster"])
def test_real_direct_graph_reuse_is_observed_and_legacy_absence_is_unknown(tmp_path, dispatch):
    from appsec_review.runtime import GraphRunner
    from tests.test_repair_admission import fixture

    config, jobs, calls = fixture(tmp_path, ("job_a", "job_b"))
    runner = GraphRunner(config, jobs, dependencies={"job_a": (), "job_b": ("job_a",)})
    first = runner.run(target_root=tmp_path, source_fingerprint="none")
    call_count = len(calls)
    root = config.runtime.runs_dir / first["run_id"]
    pre_events, _ = PipelineLog(root).read()
    pre_count = len(pre_events)
    second = runner.run(target_root=tmp_path, source_fingerprint="none", run_id=first["run_id"],
                        orchestration={"system": "dagster", "run_id": dispatch} if dispatch else None)
    assert len(calls) == call_count and all(row["action"] == "REUSE" for row in second["decisions"])
    if dispatch:
        post_events, _ = PipelineLog(root).read()
        for event in post_events[pre_count:]:
            if event.get("orchestrator") == "dagster" and event["details"].get("dagster_run_id") is None:
                event["details"]["dagster_run_id"] = dispatch
        PipelineLog(root).path.write_bytes(b"".join(canonical_json(event) for event in post_events))
    report = poll_run(root, dagster_run_id=dispatch)
    state = report["state"]
    assert state["terminal_confirmed"] and state["jobs"]["completed"] == 2
    assert state["epoch_attempts"]["reused"] == 2 and state["attempts"]["total_observed"] == 2
    assert state["epoch_attempts"]["reused_tasks"] is None
    assert "whole_job_task_reuse_unmeasured" in state["epoch_attempts"]["reuse_gaps"]
    events, _ = PipelineLog(root).read()
    actual = [event for event in events if event["event_type"] == "JOB_REUSED"]
    assert len(actual) == 2 and all(event["details"]["completion_status"] == "SUCCEEDED" for event in actual)
    # Reproduce a historical writer: keep its real RESUME_PLANNED records but remove only the new observations.
    historical = [event for event in events if event["event_type"] != "JOB_REUSED"]
    for sequence, event in enumerate(historical, 1):
        event["sequence"] = sequence
        event["event_id"] = hashlib.sha256(f"{root.name}:{sequence}:{event['event_type']}".encode()).hexdigest()
    PipelineLog(root).path.write_bytes(b"".join(canonical_json(event) for event in historical))
    legacy = poll_run(root, dagster_run_id=dispatch)
    assert legacy["state"]["jobs"]["completed"] == 0 and not legacy["state"]["jobs"]["accounting_complete"]
    reuse = legacy["state"]["epoch_attempts"]
    assert reuse["reused"] is None and reuse["reused_tasks"] is None
    assert "planned_reuse_without_observed_consumption" in reuse["reuse_gaps"]
    assert "Historical attempts" in render_report(legacy) and "Model totals (all epochs)" in render_report(legacy)


def test_old_checkpoint_missing_structured_resume_observations_names_gap(tmp_path):
    configured(tmp_path)
    emit(tmp_path, "RESUME_PLANNED", decisions=[{"job_id": "job_a", "action": "REUSE",
                                               "handoff_sha256": "a" * 64, "reasons": ["PRIVATE_PLAN_PROSE"]}])
    follower = MonitorFollower(tmp_path)
    follower.poll()
    follower.records = {key: event for key, event in follower.records.items()
                        if event["event_type"] != "RESUME_PLANNED"}
    follower.save_checkpoint(tmp_path / "data/telemetry/monitor/checkpoint.json")
    report = poll_run(tmp_path, save=True)
    assert report["state"]["attempts"]["reused"] is None
    assert "resume_observation_coverage_incomplete" in report["state"]["attempts"]["reuse_gaps"]
    assert "PRIVATE_PLAN_PROSE" not in (tmp_path / "data/telemetry/monitor/checkpoint.json").read_text()


def _admitted_operational_revision_run(tmp_path):
    from appsec_review.config import load_config
    from appsec_review.observability.monitor_inputs import (
        BINDING_SCHEMA,
        REPAIR_SCHEMA,
        record_graph_selection,
    )
    from appsec_review.runtime import GraphRunner
    from appsec_review.runtime.configuration import persist_configuration_revision
    from appsec_review.runtime.release import load_release
    from appsec_review.runtime.repair import plan_repair
    from appsec_review.storage import atomic_json
    from appsec_review.storage.shared import reference
    from tests.handoff_fixture import _normalize_configuration_manifest
    from tests.test_repair_admission import fixture

    config, jobs, _ = fixture(tmp_path, ("job_a", "job_post_build_security_assessment"))
    with config.source_path.open("a", encoding="utf-8") as stream:
        stream.write(
            '\n[jobs.job_post_build_security_assessment.settings.model]\n'
            'enabled = false\nprovider = "fixture-rev"\nmodel = "rev-model"\n'
            'timeout_seconds = 30\nretries = 0\nmax_input_tokens = 1000\nmax_output_tokens = 500\n'
        )
    base_config = load_config(config.source_path)
    deps = {"job_a": (), "job_post_build_security_assessment": ("job_a",)}
    first = GraphRunner(base_config, jobs, dependencies=deps).run(
        target_root=tmp_path, source_fingerprint="none")
    root = base_config.runtime.runs_dir / first["run_id"]
    _normalize_configuration_manifest(root)
    config.source_path.write_text(
        config.source_path.read_text(encoding="utf-8").replace("enabled = false", "enabled = true"),
        encoding="utf-8",
    )
    revised_config = load_config(config.source_path)
    # An unreferenced revision directory on disk must never become effective before repair binding.
    persist_configuration_revision(revised_config, root)
    before_admission = poll_run(root)
    assert before_admission["configuration_sha256"] == base_config.resolved_sha256
    assert before_admission["configured_models"] == []

    plan = plan_repair(revised_config, root, jobs, "none")
    assert plan["run_id"] == root.name
    release_doc = load_release(revised_config.runtime.repository_root)
    assert release_doc is not None
    release_sha = release_doc["sha256"]
    release_path = root / "data/recovery/release.json"
    atomic_json(release_path, release_doc)
    rev_manifest_path = root / "data/configuration/revisions" / revised_config.resolved_sha256 / "manifest.json"
    repair_path = root / "data/recovery/repair-0001.json"
    atomic_json(repair_path, {
        "schema": REPAIR_SCHEMA,
        "admitted": True,
        "run_id": root.name,
        "release_sha256": release_sha,
        "deployment": "local-fixture",
        "resolved_config_sha256": revised_config.resolved_sha256,
        "configuration": reference(root, rev_manifest_path),
    })
    atomic_json(root / "data/recovery/current.json", {
        "schema": BINDING_SCHEMA,
        "release": reference(root, release_path),
        "release_sha256": release_sha,
        "deployment": "local-fixture",
        "repair": reference(root, repair_path),
    })
    graph_ref = record_graph_selection(revised_config, root, deps, dagster_run_id=OTHER)
    emit(root, "JOB_REUSED", "job_a", "attempt_0001",
         dagster_run_id=OTHER, completion_status="SUCCEEDED")
    emit(root, "JOB_STARTED", "job_post_build_security_assessment", "attempt_0002",
         dagster_run_id=OTHER)
    emit(root, "JOB_SUCCEEDED", "job_post_build_security_assessment", "attempt_0002",
         dagster_run_id=OTHER, completion_status="SUCCEEDED")
    emit(root, "RUN_COMPLETED", completion_status="SUCCEEDED", dagster_run_id=OTHER)
    return root, base_config, revised_config, graph_ref


def test_admitted_operational_configuration_revision_binds_epoch_graph_and_models(tmp_path):
    root, base_config, revised_config, graph_ref = _admitted_operational_revision_run(tmp_path)
    assert base_config.resolved_sha256 != revised_config.resolved_sha256
    report = poll_run(root, dagster_run_id=OTHER)
    assert report["configuration_sha256"] == revised_config.resolved_sha256
    assert report["graph_sha256"] == graph_ref["sha256"]
    assert report["gaps"] == []
    assert report["state"]["terminal_confirmed"] is True
    assert report["state"]["status"] == "SUCCEEDED"
    assert report["configured_enabled_jobs"] == 3
    assert report["configured_models"] == [{"provider": "fixture-rev", "model": "rev-model"}]


@pytest.mark.parametrize(
    "tamper",
    ["base_mismatch", "delta_mismatch", "resolved_hash", "repair_run_id", "symlink", "oversize"],
)
def test_tampered_operational_configuration_revision_fails_closed(tmp_path, tamper):
    from appsec_review.observability.monitor_inputs import MAX_JSON_BYTES
    from appsec_review.storage import atomic_json
    from appsec_review.storage.shared import reference

    root, _base, revised, _graph_ref = _admitted_operational_revision_run(tmp_path)
    rev_dir = root / "data/configuration/revisions" / revised.resolved_sha256
    binding_path = root / "data/recovery/current.json"
    binding = json.loads(binding_path.read_bytes())
    repair_path = root / binding["repair"]["path"]
    repair_doc = json.loads(repair_path.read_bytes())

    def rewrite_repair(updated_doc):
        repair_path.chmod(0o644)
        repair_path.write_bytes(canonical_json(updated_doc))
        binding["repair"] = reference(root, repair_path)
        atomic_json(binding_path, binding)

    if tamper in ("base_mismatch", "delta_mismatch"):
        manifest_path = rev_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        if tamper == "base_mismatch":
            manifest["base_resolved_sha256"] = "0" * 64
        else:
            manifest["operational_changes"] = []
        manifest_path.chmod(0o644)
        manifest_path.write_bytes(canonical_json(manifest))
        repair_doc["configuration"] = reference(root, manifest_path)
        rewrite_repair(repair_doc)
    elif tamper == "resolved_hash":
        resolved_path = rev_dir / "resolved.json"
        resolved_path.chmod(0o644)
        resolved_path.write_bytes(b'{"jobs": {}}')
    elif tamper == "repair_run_id":
        repair_doc["run_id"] = "other-run"
        rewrite_repair(repair_doc)
    elif tamper == "symlink":
        outside = tmp_path / "outside-resolved.json"
        outside.write_bytes((rev_dir / "resolved.json").read_bytes())
        rev_dir.chmod(0o755)
        (rev_dir / "resolved.json").unlink()
        (rev_dir / "resolved.json").symlink_to(outside)
    elif tamper == "oversize":
        resolved_path = rev_dir / "resolved.json"
        resolved_path.chmod(0o644)
        resolved_path.write_bytes(b" " * (MAX_JSON_BYTES + 1))

    report = poll_run(root, dagster_run_id=OTHER)
    assert report["configuration_sha256"] is None
    assert report["graph_sha256"] is None
    assert not report["state"]["terminal_confirmed"]
    assert "frozen_configuration_unavailable_or_invalid" in report["gaps"]
    assert "actual_run_graph_unavailable_or_invalid" in report["gaps"]
