"""Focused Wave-4 Stream 6 unit tests (BN-W4-05a, BN-W4-05b, M2-04)."""
from __future__ import annotations

import argparse
from dataclasses import asdict
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from typing import Any

from dagster import (
    DagsterInstance,
    DagsterRunStatus,
    Definitions,
    RunRequest,
    build_schedule_context,
)
from dagster._core.remote_origin import (
    InProcessCodeLocationOrigin,
    RemoteJobOrigin,
    RemoteRepositoryOrigin,
)
from dagster._core.types.loadable_target_origin import LoadableTargetOrigin
import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import OWASP_CONTROL_GAPS, OWASP_WORKBENCH
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_threat_model_generation import JOB_ID, build_job
from appsec_review.jobs.job_threat_model_generation.job import CONSUMES, LOAD, PUBLISH
from appsec_review.observability import EventLog
from appsec_review.orchestration.dagster.adapter import build_definitions
from appsec_review.orchestration.topology import enabled_wave1_dependencies, upstream_closure
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.runtime import JobContext
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import atomic_json
from appsec_review.threat_model.codec import evidence_ref_from_plain
from appsec_review.threat_model.contract import InputState, Limits
from appsec_review.threat_model.index_view import (
    DECLARED_INPUTS,
    OWASP_CONTROL_GAP_SCHEMA,
    OWASP_SHARD_SCHEMA,
    IndexEvidenceView,
)
from appsec_review.threat_model.lanes import extract_declarations
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.validate import validate_documents
from tests.handoff_fixture import write_fixture_handoff

REPO_ROOT = Path(__file__).resolve().parents[3]
DEPLOY_BIN = REPO_ROOT / "deploy" / "dagster" / "bin"
if str(DEPLOY_BIN) not in sys.path:
    sys.path.insert(0, str(DEPLOY_BIN))

import host as dagster_host  # noqa: E402
import lifecycle  # noqa: E402
import ops  # noqa: E402
import ops_readiness  # noqa: E402

SNAPSHOT = "target-sha256:" + "7" * 64
BUILD_UNIT = "native-cmake-0001"
SERVER_C = b'int main(void) { int s = listen(0, 1); int c = accept(s, 0, 0); recv(c, 0, 0, 0); fopen("cfg", "r"); }\n'
CLIENT_C = b"int main(void) { connect(0, 0, 0); recv(0, 0, 0, 0); }\n"


@pytest.fixture(autouse=True)
def _fast_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


@lru_cache(maxsize=1)
def _cached_definitions() -> Definitions:
    return build_definitions(REPO_ROOT / "appsec-review.toml")


def _remote_job_origin(job_name: str) -> RemoteJobOrigin:
    loc = InProcessCodeLocationOrigin(
        LoadableTargetOrigin(executable_path=sys.executable, module_name="dagster")
    )
    repo = RemoteRepositoryOrigin(loc, "__repository__")
    return RemoteJobOrigin(repo, job_name)


def _record_run(instance: DagsterInstance, *, job_name: str, run_id: str, status: DagsterRunStatus) -> None:
    instance.create_run(
        job_name=job_name,
        run_id=run_id,
        run_config={},
        status=status,
        tags={},
        root_run_id=None,
        parent_run_id=None,
        step_keys_to_execute=None,
        execution_plan_snapshot=None,
        job_snapshot=None,
        parent_job_snapshot=None,
        asset_selection=None,
        asset_check_selection=None,
        resolved_op_selection=None,
        op_selection=None,
        remote_job_origin=_remote_job_origin(job_name),
        job_code_origin=None,
        asset_graph=None,
    )


# -- BN-W4-05a: Schedule mutex against active review runs -----------------------------------------


def test_third_party_data_sync_schedule_loads_and_grants_run_request_when_idle(tmp_path: Path) -> None:
    defs = _cached_definitions()
    schedule = defs.resolve_schedule_def("third_party_data_sync_schedule")
    assert schedule.name == "third_party_data_sync_schedule"

    no_inst_data = schedule.evaluate_tick(build_schedule_context())
    assert len(no_inst_data.run_requests) == 1
    assert no_inst_data.skip_message is None

    dg_dir = tmp_path / "dg_idle"
    dg_dir.mkdir()
    with DagsterInstance.local_temp(str(dg_dir)) as instance:
        _record_run(
            instance,
            job_name="wave1_review",
            run_id="00000000-0000-0000-0000-000000000099",
            status=DagsterRunStatus.SUCCESS,
        )
        _record_run(
            instance,
            job_name="wave1_error_state",
            run_id="00000000-0000-0000-0000-000000000098",
            status=DagsterRunStatus.STARTED,
        )
        idle_data = schedule.evaluate_tick(build_schedule_context(instance=instance))
        assert len(idle_data.run_requests) == 1
        assert idle_data.skip_message is None


@pytest.mark.parametrize(
    ("active_job", "status"),
    [
        ("wave1_review", DagsterRunStatus.QUEUED),
        ("wave1_review", DagsterRunStatus.NOT_STARTED),
        ("wave1_review", DagsterRunStatus.STARTING),
        ("wave1_review", DagsterRunStatus.STARTED),
        ("third_party_data_sync", DagsterRunStatus.STARTED),
    ],
    ids=[
        "wave1-queued",
        "wave1-not-started",
        "wave1-starting",
        "wave1-started",
        "self-started",
    ],
)
def test_third_party_data_sync_schedule_skips_when_active_run_is_in_progress(
    tmp_path: Path,
    active_job: str,
    status: DagsterRunStatus,
) -> None:
    defs = _cached_definitions()
    schedule = defs.resolve_schedule_def("third_party_data_sync_schedule")
    run_id = "11111111-2222-3333-4444-555555555555"

    dg_dir = tmp_path / "dg_active"
    dg_dir.mkdir()
    with DagsterInstance.local_temp(str(dg_dir)) as instance:
        _record_run(instance, job_name=active_job, run_id=run_id, status=status)
        tick = schedule.evaluate_tick(build_schedule_context(instance=instance))

    assert tick.run_requests == []
    assert tick.skip_message == (
        f"Deferring third_party_data_sync schedule while active run {run_id} ({active_job}) is in progress"
    )

    fake_ctx = SimpleNamespace(instance=None)
    assert isinstance(schedule._execution_fn(fake_ctx), RunRequest)


# -- BN-W4-05b: Host systemd cgroup slice memory envelope verification ----------------------------


def test_cgroup_slice_helper_accepts_absent_unlimited_and_provisioned_28g_20g(tmp_path: Path) -> None:
    absent = ops_readiness.check_cgroup_slice_memory_envelopes(cgroup_root=tmp_path / "missing")
    assert absent.ok is True and absent.errors == ()
    assert all(not item.present for item in absent.checks)

    unlimited_root = tmp_path / "unlimited"
    (unlimited_root / "appsecreview.slice").mkdir(parents=True)
    (unlimited_root / "appsecreview-services.slice").mkdir(parents=True)
    (unlimited_root / "appsecreview.slice" / "memory.max").write_text("max\n", encoding="utf-8")
    (unlimited_root / "appsecreview-services.slice" / "memory.max").write_text("max\n", encoding="utf-8")
    unlimited = ops_readiness.check_cgroup_slice_memory_envelopes(cgroup_root=unlimited_root)
    assert unlimited.ok is True and unlimited.errors == ()

    for nested, root_val, svc_val in (
        (False, str(28 * 1024**3), str(20 * 1024**3)),
        (True, "28G", "20G"),
    ):
        cg_root = tmp_path / ("nested" if nested else "flat")
        (cg_root / "appsecreview.slice").mkdir(parents=True)
        (cg_root / "appsecreview.slice" / "memory.max").write_text(root_val + "\n", encoding="utf-8")
        svc_dir = (
            cg_root / "appsecreview.slice" / "appsecreview-services.slice"
            if nested
            else cg_root / "appsecreview-services.slice"
        )
        svc_dir.mkdir(parents=True)
        (svc_dir / "memory.max").write_text(svc_val + "\n", encoding="utf-8")
        res = ops_readiness.check_cgroup_slice_memory_envelopes(cgroup_root=cg_root)
        assert res.ok is True and res.errors == ()
        assert "28.00 GiB" in res.summary() and "20.00 GiB" in res.summary()


def test_cgroup_slice_helper_and_lifecycle_flag_drifted_8g_services_slice(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    drifted_root = tmp_path / "cgroup_drifted"
    (drifted_root / "appsecreview.slice").mkdir(parents=True)
    (drifted_root / "appsecreview-services.slice").mkdir(parents=True)
    (drifted_root / "appsecreview.slice" / "memory.max").write_text(str(28 * 1024**3) + "\n", encoding="utf-8")
    (drifted_root / "appsecreview-services.slice" / "memory.max").write_text(str(8 * 1024**3) + "\n", encoding="utf-8")

    report = ops_readiness.check_cgroup_slice_memory_envelopes(cgroup_root=drifted_root)
    assert report.ok is False
    assert len(report.errors) == 1
    assert "appsecreview-services.slice" in report.errors[0]
    assert "8.00 GiB" in report.errors[0]
    assert "sudo scripts/configure-wsl-slices.sh" in report.errors[0]

    (drifted_root / "appsecreview.slice" / "memory.max").write_text(str(16 * 1024**3) + "\n", encoding="utf-8")
    both_bad = ops_readiness.check_cgroup_slice_memory_envelopes(cgroup_root=drifted_root)
    assert both_bad.ok is False and len(both_bad.errors) == 2
    assert all("sudo scripts/configure-wsl-slices.sh" in err for err in both_bad.errors)

    (drifted_root / "appsecreview.slice" / "memory.max").write_text(str(28 * 1024**3) + "\n", encoding="utf-8")
    signed = "sha256:" + "a" * 64
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"APPSEC_COMPOSE_PROJECT=appsec-review-dagster-wsl\n{dagster_host.IMAGE_VARIABLE}={signed}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(lifecycle, "environment_file", env_file)
    monkeypatch.setattr(lifecycle, "CGROUP_ROOT", drifted_root)
    monkeypatch.setattr(lifecycle, "compose_environment", lambda env: dict(env))
    monkeypatch.setattr(lifecycle, "verified_image", lambda *_a, **_k: signed)
    monkeypatch.setattr(
        lifecycle,
        "signing_settings",
        lambda _env: SimpleNamespace(compose_environment=lambda: {}),
    )
    monkeypatch.setattr(
        lifecycle,
        "module_environment",
        lambda *_a, **_k: {"APPSEC_SIGNED_MODULES": "1", "APPSEC_MODULE_SIGNATURE": "/opt/sig.json"},
    )

    compose_invocations: list[list[str]] = []

    def fake_runner(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        compose_invocations.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    rc_reload = lifecycle.run_action("reload", "wsl", "dev", {"PATH": "/usr/bin"}, runner=fake_runner)
    err_reload = capsys.readouterr().err
    assert rc_reload == lifecycle.REFUSED
    assert compose_invocations == []
    assert "appsecreview-services.slice" in err_reload
    assert "sudo scripts/configure-wsl-slices.sh" in err_reload

    rc_status = lifecycle.run_action("status", "wsl", "dev", {"PATH": "/usr/bin"}, runner=fake_runner)
    err_status = capsys.readouterr().err
    assert rc_status == lifecycle.FAILED
    assert len(compose_invocations) == 1
    assert "sudo scripts/configure-wsl-slices.sh" in err_status

    monkeypatch.setattr(ops_readiness, "CGROUP_ROOT", drifted_root)
    host_obj = ops_readiness.Host(tmp_path, tmp_path / "logs", dry_run=False)
    monkeypatch.setattr(host_obj, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        host_obj,
        "output",
        lambda argv, _step, **_kw: (
            "default"
            if argv[:3] == ["docker", "context", "show"]
            else "ext4"
            if argv[0] == "findmnt"
            else ""
            if argv[:2] == ["git", "status"]
            else "ok"
        ),
    )
    (tmp_path / ".venv" / "bin").mkdir(parents=True)
    (tmp_path / ".venv" / "bin" / "appsec-review").write_text("#!/bin/sh\n", encoding="utf-8")
    with pytest.raises(ops_readiness.ReadinessError, match="configure-wsl-slices.sh") as exc_info:
        ops_readiness.step_host(host_obj, argparse.Namespace(docker_context="default"))
    assert exc_info.value.code == ops_readiness.REFUSED


# -- Host capacity: the limits a large native target needs ------------------------------------------

LARGE_OVERLAY = "/opt/app/test/acceptance/large-native-capacity-overlay.toml"
LARGE_ENV = {
    "APPSEC_REVIEW_CODE_LOCATION_MEMORY": "26g",
    "APPSEC_REVIEW_SLICE_MEMORY": "42G",
    "APPSEC_REVIEW_SERVICES_SLICE_MEMORY": "32G",
    "APPSEC_REVIEW_ACTIONS_SLICE_MEMORY": "21G",
}


def _slices(root: Path, *, services: str = "32G", actions: str = "21G") -> Path:
    for name, value in ((".", "42G"), ("appsecreview-services.slice", services), ("appsecreview-actions.slice", actions)):
        directory = root / "appsecreview.slice" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "memory.max").write_text(value + "\n", encoding="utf-8")
    return root


def _capacity_errors(values: dict[str, str], cgroup_root: Path, unit_dir: Path, **kwargs: Any) -> tuple[str, ...]:
    (capacity,) = ops_readiness.required_capacities(REPO_ROOT, values, overlay=LARGE_OVERLAY)
    budget = ops_readiness.capacity_budget_mb(REPO_ROOT, capacity.name)
    return ops_readiness.check_host_capacity(capacity, values, cgroup_root=cgroup_root, unit_dir=unit_dir,
                                             **{"platform": "wsl", "budget_mb": budget, **kwargs})


def test_large_native_capacity_accepts_a_host_with_its_limits_and_an_idle_actions_slice(tmp_path: Path) -> None:
    units = tmp_path / "units"
    units.mkdir()
    cgroups = _slices(tmp_path / "cgroup")
    assert _capacity_errors(LARGE_ENV, cgroups, units) == ()

    actions = cgroups / "appsecreview.slice" / "appsecreview-actions.slice"
    (actions / "memory.max").unlink()
    (missing,) = _capacity_errors(LARGE_ENV, cgroups, units)
    assert "appsecreview-actions.slice is not installed" in missing
    unit = units / "appsecreview-actions.slice"
    unit.write_text("[Slice]\nMemoryMax=21G\n", encoding="utf-8")
    assert _capacity_errors(LARGE_ENV, cgroups, units) == ()
    unit.write_text("[Slice]\nMemoryMax=10G\n", encoding="utf-8")
    assert "10.00 GiB" in " ".join(_capacity_errors(LARGE_ENV, cgroups, units))
    assert _capacity_errors(LARGE_ENV, tmp_path / "absent", tmp_path / "absent", platform="windows") == ()


@pytest.mark.parametrize("variable", sorted(LARGE_ENV))
def test_large_native_capacity_refuses_a_lost_env_value(tmp_path: Path, variable: str) -> None:
    values = {key: value for key, value in LARGE_ENV.items() if key != variable}
    (error,) = _capacity_errors(values, _slices(tmp_path / "cgroup"), tmp_path)
    assert error.startswith(f"{variable} is not set, so the default ")


def test_capacity_refuses_an_actions_slice_below_the_review_budget(tmp_path: Path) -> None:
    errors = _capacity_errors(LARGE_ENV, _slices(tmp_path / "cgroup"), tmp_path, budget_mb=21 * 1024 + 1)
    assert len(errors) == 1 and "review_policy.resources.memory_mb = 21505" in errors[0]
    assert "APPSEC_REVIEW_ACTIONS_SLICE_MEMORY" in errors[0]


def test_lifecycle_enforces_the_capacity_recorded_in_env_and_nothing_else(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = tmp_path / ".env"
    monkeypatch.setattr(lifecycle, "environment_file", env)
    monkeypatch.setattr(lifecycle, "CGROUP_ROOT", _slices(tmp_path / "cgroup", services="20G"))
    env.write_text("APPSEC_REVIEW_CONFIG_OVERLAY=/opt/app/test/acceptance/prod-capacity-overlay.toml\n", encoding="utf-8")
    assert lifecycle.check_host_capacity_readiness("wsl", {}) == ((), None)

    recorded = "".join(f"{key}={value}\n" for key, value in LARGE_ENV.items())
    env.write_text(recorded + "APPSEC_REVIEW_CAPACITY=large-native\n", encoding="utf-8")
    names, problem = lifecycle.check_host_capacity_readiness("wsl", {})
    assert names == () and problem is not None
    assert "appsecreview-services.slice" in problem and "20.00 GiB" in problem and "32.00 GiB" in problem
    assert "scripts/configure-wsl-slices.sh" in problem and "lifecycle.py reload" in problem
    _slices(tmp_path / "cgroup")
    assert lifecycle.check_host_capacity_readiness("wsl", {}) == (("large-native",), None)

    env.write_text(recorded + "APPSEC_REVIEW_CAPACITY=no-such-capacity\n", encoding="utf-8")
    _, problem = lifecycle.check_host_capacity_readiness("wsl", {})
    assert problem is not None and "deploy/dagster/capacity/no-such-capacity.toml" in problem


def test_review_start_enforces_a_required_capacity_and_otherwise_only_warns(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    said: list[str] = []
    monkeypatch.setattr(ops, "say", said.append)
    monkeypatch.setattr(ops, "actual_platform", lambda: "wsl")
    monkeypatch.setattr(ops, "DEPLOYMENT", tmp_path)
    monkeypatch.setattr(ops, "host_budget", lambda *_: SimpleNamespace(
        review_policy=SimpleNamespace(resources=SimpleNamespace(memory_mb=19456))))
    monkeypatch.setattr(ops_readiness, "windows_drive_free_bytes", lambda: 9 * 1024**3)
    monkeypatch.setattr(ops_readiness, "CGROUP_ROOT", _slices(tmp_path / "cgroup", actions="10G"))

    def code(gib: int) -> ops.Container:
        return ops.Container("id", "code", "code-location", "running", "healthy", "image", (),
                             memory_limit=gib * 1024**3)

    ops.guard_host_capacity(code(14), "dev", "")
    assert len(said) == 2 and "Windows system drive" in said[0] and "memory_mb = 19456" in said[1]

    (tmp_path / ".env").write_text("".join(f"{key}={value}\n" for key, value in LARGE_ENV.items()), encoding="utf-8")
    with pytest.raises(ops.OpsError, match="appsecreview-actions.slice") as refused:
        ops.guard_host_capacity(code(26), "dev", LARGE_OVERLAY)
    assert refused.value.code == ops.REFUSED
    _slices(tmp_path / "cgroup")
    with pytest.raises(ops.OpsError, match="running container code is limited to 14.00 GiB"):
        ops.guard_host_capacity(code(14), "dev", LARGE_OVERLAY)
    ops.guard_host_capacity(code(26), "dev", LARGE_OVERLAY)
    assert said[-1] == "host capacity large-native: ok"


# -- M2-04: Wire OWASP_WORKBENCH & OWASP_CONTROL_GAPS into job_threat_model_generation ------------


def test_threat_model_generation_consumes_owasp_and_wave1_dag_is_acyclic() -> None:
    assert OWASP_WORKBENCH in CONSUMES
    assert OWASP_CONTROL_GAPS in CONSUMES
    assert ("job_owasp_control_assessment", "owasp_workbench") in DECLARED_INPUTS
    assert ("job_owasp_control_assessment", "owasp_control_gaps") in DECLARED_INPUTS

    registry = builtin_registry()
    config = load_config(REPO_ROOT / "appsec-review.toml")
    registry.require_matches(config.jobs, surface="w4-tm-owasp")

    all_ids = set(registry.job_ids())
    deps = enabled_wave1_dependencies(all_ids, all_ids)
    assert deps is not None

    order = list(deps)
    assert (
        order.index("job_owasp_control_assessment")
        < order.index("job_threat_model_generation")
        < order.index("job_review_data_indexing")
    )
    assert "job_owasp_control_assessment" in deps["job_threat_model_generation"]
    assert "job_threat_model_generation" not in upstream_closure("job_owasp_control_assessment", deps, all_ids)
    assert "job_threat_model_report" not in upstream_closure("job_owasp_control_assessment", deps, all_ids)
    assert {
        "job_owasp_control_assessment",
        "job_threat_model_generation",
    } <= set(upstream_closure("job_review_data_indexing", deps, all_ids))


def _seed_minimal_catalog_and_syntax(run_root: Path) -> dict[str, dict[str, str]]:
    """Create sealed ``current/`` instances for ``job_target_catalog`` and ``job_tree_sitter_ast``."""
    seq = 0

    def make_shard(producer: str, index: str, shard_id: str, entities: list[EntityRecord]) -> IndexIdentity:
        nonlocal seq
        seq += 1
        fp = hashlib.sha256(f"{producer}/{index}/{shard_id}/{seq}".encode()).hexdigest()
        path = run_root / "data" / "indices" / index / f"{producer}-{shard_id}-{fp[:8]}.sqlite"
        b = IndexBuilder(path, name=index, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for item in entities:
            b.add_entity(item)
        b.add_coverage("unit", "complete")
        unit = f"indexing.shard{seq}"
        return IndexIdentity(
            index,
            "appsec-review/retrieval-index/2",
            b.build(),
            fp,
            path.relative_to(run_root).as_posix(),
            {"job": producer, "unit": unit},
            (),
            shard_id,
        )

    def accept_producer(producer: str, shards: list[IndexIdentity]) -> None:
        stub = run_root / "fixture_handoffs" / f"{producer}.json"
        write_fixture_handoff(
            run_root,
            stub,
            {
                "job_id": producer,
                "source_fingerprint": SNAPSHOT,
                "outputs": {s.producer["unit"]: {"index_identity": asdict(s)} for s in shards},
                "artifacts": [artifact_ref(run_root, run_root / s.relative_path) for s in shards],
            },
            target_snapshot=SNAPSHOT,
        )

    build_action = EntityRecord(
        LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"unit": BUILD_UNIT}),
        BUILD_UNIT,
        "cmake",
        "cmake",
        {
            "build_unit_id": BUILD_UNIT,
            "root": ".",
            "family": "native",
            "build_system": "cmake",
            "build_points": [
                {
                    "name": "echo-server",
                    "kind": "executable",
                    "evidence": "CMakeLists.txt:4",
                    "sources": ["server.c"],
                    "include_dirs": [],
                },
                {
                    "name": "echo-client",
                    "kind": "executable",
                    "evidence": "CMakeLists.txt:5",
                    "sources": ["client.c"],
                    "include_dirs": [],
                },
            ],
        },
        None,
    )
    cat_job = "job_target_catalog"
    accept_producer(
        cat_job,
        [
            make_shard(cat_job, index, "default", [build_action] if index == "build" else [])
            for index in ("analysis", "build", "components", "documents", "source")
        ],
    )

    ts_job = "job_tree_sitter_ast"
    ts_nodes: list[EntityRecord] = []
    for filename, data, callees in (
        ("server.c", SERVER_C, ("listen", "accept", "recv", "fopen")),
        ("client.c", CLIENT_C, ("connect", "recv")),
    ):
        digest = hashlib.sha256(data).hexdigest()
        for idx, callee in enumerate(callees, start=1):
            start = data.index(callee.encode("ascii"))
            loc = SourceLocation(
                SNAPSHOT,
                filename,
                digest,
                start,
                start + len(callee),
                1,
                1,
                start + 1,
                start + len(callee) + 1,
                {},
                "unit",
                1.0,
            )
            key = f"{filename}:{idx}:{callee}"
            ts_nodes.append(
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"unit": key}),
                    key,
                    "call_expression",
                    f"call_expression {callee}",
                    {
                        "schema": "appsec-review/tree-sitter-normalizer/1",
                        "grammar_native_type": "call_expression",
                        "language": "c",
                        "syntax_only": True,
                        "build_unit_id": BUILD_UNIT,
                        "syntax": {
                            "category": "call_expression",
                            "written_name": callee,
                            "enclosing_definition": None,
                            "syntactic_qualifiers": [],
                            "resolution": "unresolved",
                        },
                    },
                    loc,
                )
            )
    ts_shard = make_shard(ts_job, "analysis", "ts-c", ts_nodes)
    accept_producer(ts_job, [ts_shard])
    tm_input_manifest = run_root / "jobs" / JOB_ID / "default" / "attempt_0001" / "inputs" / "retrieval-manifest.json"
    write_manifest(
        tm_input_manifest,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=run_root.parent / "target",
        indexes=[ts_shard],
    )
    return {
        cat_job: {"default": "attempt_0001"},
        ts_job: {"default": "attempt_0001"},
    }


def test_wave1_threat_model_generation_ingests_verified_owasp_control_gaps(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-19-0001"
    upstream_attempts = _seed_minimal_catalog_and_syntax(run_root)

    owasp_job = "job_owasp_control_assessment"
    owasp_att = run_root / "jobs" / owasp_job / "default" / "attempt_0001"
    wb_shard = owasp_att / "out" / "owasp_workbench" / "control-result" / "attempt_0001" / "shard-0000.json"
    atomic_json(
        wb_shard,
        {
            "schema": OWASP_SHARD_SCHEMA,
            "family": "control-result",
            "target_snapshot": SNAPSHOT,
            "records": [
                {
                    "row_id": "row-authz-1",
                    "assessment_mode": "assessment",
                    "component_id": "comp-api",
                    "control_identity": "ASVS:5.0.0:V8.2.1",
                    "control_status": "not_satisfied",
                    "verification_status": "independently_assessed",
                }
            ],
        },
    )
    atomic_json(
        owasp_att / "out" / "owasp_documents" / "owasp-workbench-result.json",
        {"schema": "appsec-review/owasp-workbench-result/1", "assessment_mode": "assessment"},
    )
    (owasp_att / "out" / "owasp_workbench" / "owasp_workbench.sqlite").write_bytes(b"")

    srv_sha = hashlib.sha256(SERVER_C).hexdigest()
    gap_file = owasp_att / "out" / "owasp_control_gaps" / "owasp-control-gaps.json"
    atomic_json(
        gap_file,
        {
            "schema": OWASP_CONTROL_GAP_SCHEMA,
            "run_id": run_root.name,
            "assessment_mode": "assessment",
            "controls_assessed": 5,
            "verified_gaps_indexed": 2,
            "gaps_by_verdict": {"not_satisfied": 2},
            "control_gaps": [
                {
                    "gap_id": "owasp-gap:v8-2-1-route",
                    "row_id": "row-authz-1",
                    "component_id": "comp-api",
                    "control_identity": "ASVS:5.0.0:V8.2.1",
                    "asvs_id": "V8.2.1",
                    "verdict": "not_satisfied",
                    "control_status": "not_satisfied",
                    "verification_status": "independently_assessed",
                    "lead_eligible": True,
                    "cwe_ids": ["CWE-862"],
                    "mechanisms": ["missing_function_level_authz"],
                    "subject_spans": [
                        {
                            "citation_type": "source_span",
                            "ref": "server.c:1-1",
                            "path": "server.c",
                            "start_line": 1,
                            "end_line": 1,
                            "evidence_reference": {
                                "schema": "appsec-review/owasp-evidence-reference/1",
                                "source_identity": "asr:symbol:" + "a" * 64,
                                "content_sha256": srv_sha,
                                "publication": {
                                    "manifest_sha256": "b" * 64,
                                    "index": "analysis",
                                    "shard_id": "default",
                                    "sha256": "c" * 64,
                                },
                                "locator": {"kind": "source"},
                            },
                        }
                    ],
                },
                {
                    "gap_id": "owasp-gap:v6-2-1-crypto",
                    "row_id": "row-crypto-2",
                    "component_id": "unknown",
                    "control_identity": "ASVS:5.0.0:V6.2.1",
                    "asvs_id": "V6.2.1",
                    "verdict": "not_satisfied",
                    "control_status": "not_satisfied",
                    "verification_status": "independently_assessed",
                    "lead_eligible": True,
                    "cwe_ids": ["CWE-327"],
                    "mechanisms": ["weak_cipher"],
                    "subject_spans": [
                        {
                            "citation_type": "source_span",
                            "ref": "crypto.c:5-9",
                            "path": "crypto.c",
                            "start_line": 5,
                            "end_line": 9,
                            "evidence_reference": {
                                "schema": "appsec-review/owasp-evidence-reference/1",
                                "source_identity": "asr:symbol:" + "d" * 64,
                                "content_sha256": srv_sha,
                                "publication": {
                                    "manifest_sha256": "b" * 64,
                                    "index": "analysis",
                                    "shard_id": "default",
                                    "sha256": "c" * 64,
                                },
                                "locator": {"kind": "source"},
                            },
                        }
                    ],
                },
                {"gap_id": "owasp-gap:unconfirmed", "row_id": "row-bounds-3", "component_id": "comp-api",
                 "control_identity": "ASVS:5.0.0:V1.4.1", "asvs_id": "V1.4.1", "verdict": "not_satisfied",
                 "control_status": "not_satisfied", "verification_status": "independently_assessed",
                 "lead_eligible": True, "untrusted_input": "not_shown", "cwe_ids": [], "mechanisms": ["overflow"],
                 "subject_spans": []},
            ],
            "coverage_gaps": [],
            "telemetry": {"owasp.controls_assessed": 5, "owasp.verified_gaps_indexed": 2},
        },
    )
    write_instance_status(
        owasp_att,
        run_id=run_root.name,
        job_id=owasp_job,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=SNAPSHOT,
        started_at="2026-12-19T00:00:01Z",
        completed_at="2026-12-19T00:00:02Z",
        duration_ms=1000,
    )
    flip_current_symlink(owasp_att.parent, "attempt_0001")
    upstream_attempts[owasp_job] = {"default": "attempt_0001"}

    cfg = load_config(REPO_ROOT / "appsec-review.toml")
    tm_job_cfg = cfg.job(JOB_ID)
    tm_att = run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    tm_att.mkdir(parents=True, exist_ok=True)
    atomic_json(tm_att / "claim.json", {"upstream_attempts": upstream_attempts})

    job = build_job()
    ctx = JobContext(
        run_id=run_root.name,
        attempt_id="attempt_0001",
        trigger="dagster",
        repository_root=REPO_ROOT,
        run_root=run_root,
        attempt_root=tm_att,
        metadata_root=run_root / "metadata",
        orchestration={"system": "dagster", "workflow": "wave1_review"},
        config=tm_job_cfg,
        events=EventLog(tm_att / "logs" / "events.jsonl"),
        evidence_target_snapshot=SNAPSHOT,
        produces=job.produces,
        consumes=job.consumes,
    )
    execution = job.handler(ctx)
    assert execution["outputs"][PUBLISH]["terminal_status"] == "SUCCEEDED"

    out = tm_att / "out"
    dfd = json.loads((out / "generated_dfd" / "dfd.json").read_bytes())
    model = json.loads((out / "generated_threat_model" / "threat-model.json").read_bytes())
    evidence = json.loads((out / "generated_model_evidence" / "evidence.json").read_bytes())
    result = json.loads((out / "threat_model_documents" / "result.json").read_bytes())
    validate_documents(dfd, model, evidence, result)

    ledger = {(row["producer"], row["output_kind"]): row for row in result["input_ledger"]}
    assert ledger[(owasp_job, "owasp_workbench")]["state"] == "read"
    assert ledger[(owasp_job, "owasp_workbench")]["records_read"] == 1
    assert ledger[(owasp_job, "owasp_control_gaps")]["state"] == "read"
    assert ledger[(owasp_job, "owasp_control_gaps")]["records_read"] == 1

    contradicted = [a for a in model["assumptions"] if a["state"] == "contradicted_by_evidence"]
    statements = " | ".join(a["statement"] + " " + a["rationale"] for a in contradicted)
    assert len(contradicted) == 2
    assert "1 OWASP control failure(s) are not in this model" in json.dumps(result)
    assert "V8.2.1" in statements
    assert "V6.2.1" in statements

    boundary_controls = [
        bc
        for flow in dfd["flows"]
        for bc in flow.get("attributes", {}).get("boundary_controls", ())
        if bc.get("source") == "owasp_control_gaps"
    ]
    assert any("V8.2.1" in bc["control_id"] for bc in boundary_controls)

    view = IndexEvidenceView(run_root, ctx.upstream_handoffs)
    refs = [evidence_ref_from_plain(item) for item in evidence["references"]]
    assert refs and all(view.resolves(ref) for ref in refs)


def test_wave1_threat_model_handles_not_applicable_and_empty_owasp_gracefully(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-19-0002"
    upstream_attempts = _seed_minimal_catalog_and_syntax(run_root)

    owasp_job = "job_owasp_control_assessment"
    owasp_att = run_root / "jobs" / owasp_job / "default" / "attempt_0001"
    (owasp_att / "out" / "owasp_workbench").mkdir(parents=True, exist_ok=True)
    (owasp_att / "out" / "owasp_workbench" / "owasp_workbench.sqlite").write_bytes(b"")
    write_instance_status(
        owasp_att,
        run_id=run_root.name,
        job_id=owasp_job,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="NOT_APPLICABLE",
        source_fingerprint=SNAPSHOT,
        started_at="2026-12-19T00:00:01Z",
        completed_at="2026-12-19T00:00:02Z",
        duration_ms=500,
    )
    flip_current_symlink(owasp_att.parent, "attempt_0001")
    upstream_attempts[owasp_job] = {"default": "attempt_0001"}

    tm_att = run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    tm_att.mkdir(parents=True, exist_ok=True)
    atomic_json(tm_att / "claim.json", {"upstream_attempts": upstream_attempts})

    cfg = load_config(REPO_ROOT / "appsec-review.toml")
    job = build_job()
    ctx = JobContext(
        run_id=run_root.name,
        attempt_id="attempt_0001",
        trigger="dagster",
        repository_root=REPO_ROOT,
        run_root=run_root,
        attempt_root=tm_att,
        metadata_root=run_root / "metadata",
        orchestration={"system": "dagster", "workflow": "wave1_review"},
        config=cfg.job(JOB_ID),
        events=EventLog(tm_att / "logs" / "events.jsonl"),
        evidence_target_snapshot=SNAPSHOT,
        produces=job.produces,
        consumes=job.consumes,
    )

    view = IndexEvidenceView(run_root, ctx.upstream_handoffs)
    assert view.input_status(owasp_job, "owasp_workbench").state is InputState.EMPTY
    assert view.input_status(owasp_job, "owasp_control_gaps").state is InputState.EMPTY
    lane = extract_declarations(view, load_reference(REPO_ROOT), Limits())
    assert not any(owasp_job in str(gap.get("scope_id", "")) for gap in lane.gaps)

    execution = job.handler(ctx)
    assert execution["outputs"][LOAD]["terminal_status"] == "SUCCEEDED"
    assert execution["outputs"][PUBLISH]["terminal_status"] == "SUCCEEDED"
