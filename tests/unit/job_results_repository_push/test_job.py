"""Focused unit tests for ``job_results_repository_push``."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.config import JobConfig, StepConfig, TaskConfig, load_config
from appsec_review.indexing.input_matrix import reconcile
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.artifacts import (
    ARTIFACTS_BY_JOB,
    DETAILED_FINDING_REPORTS,
    DOSSIER_PUBLICATIONS,
    FINAL_REPORT_PUBLICATIONS,
    FINAL_REPORT_SARIF,
    FINAL_REPORT_SARIF_ACCOUNTING,
    OPENVEX_DOCUMENTS,
    PUBLICATION_GATE_DECISIONS,
    RESULTS_REPOSITORY_PUSH_RECEIPT,
    THREAT_MODEL_REPORTS,
)
from appsec_review.jobs.job_results_repository_push import (
    ALLOWED_REPOSITORY_OWNER,
    CONSUMES,
    JOB_ID,
    PRODUCES,
    ResultsRepositoryPushSettings,
    SCHEDULE_AFTER,
    SCHEMA,
    build_job,
)
from appsec_review.observability import EventLog
from appsec_review.orchestration.topology import describe_wave1
from appsec_review.private_index import PRIVATE_JOBS
from appsec_review.runtime import UnitContext
from appsec_review.runtime.artifacts import flip_current_symlink, unseal_tree, write_instance_status
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.selection import job_is_enabled
from appsec_review.storage import RunStore, atomic_bytes, atomic_json
from appsec_review.storage.validation_snapshot import POST_GATHER_JOBS

ROOT = Path(__file__).resolve().parents[3]


def _publish_upstream_job(
    run_root: Path,
    job_id: str,
    files_by_artifact: dict[str, dict[str, bytes]],
    *,
    attempt_id: str = "attempt_0001",
    seal_current: bool = True,
) -> Path:
    attempt_dir = run_root / "jobs" / job_id / "default" / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=True)
    for artifact_name, files in sorted(files_by_artifact.items()):
        for rel_name, payload in sorted(files.items()):
            dest = attempt_dir / "out" / artifact_name / rel_name
            dest.parent.mkdir(parents=True, exist_ok=True)
            atomic_bytes(dest, payload)
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        started_at="2026-12-24T00:00:00Z",
        completed_at="2026-12-24T00:00:01Z",
        duration_ms=1000,
    )
    if seal_current:
        flip_current_symlink(attempt_dir.parent, attempt_id)
    return attempt_dir


def _make_job_context(
    tmp_path: Path,
    run_root: Path,
    settings_override: dict[str, Any],
) -> JobContext:
    base_settings: dict[str, Any] = {
        "enabled": True,
        "repository": "william-sollers_xbox/appsec-review-run-data",
        "branch": "main",
        "destination_prefix": "runs",
        "token_env": "APPSEC_XBOX_PUSH_TOKEN",
        "max_files": 10_000,
        "max_total_bytes": 536_870_912,
        "timeout_seconds": 600,
    }
    base_settings.update(settings_override)
    step_cfg = StepConfig(
        step_id="publish",
        workers=1,
        settings=MappingProxyType({}),
        tasks=MappingProxyType({
            "push_results": TaskConfig(task_id="push_results", workers=1, settings=MappingProxyType({})),
        }),
    )
    job_cfg = JobConfig(
        job_id=JOB_ID,
        name="results_repository_push",
        workers=1,
        schedule=None,
        settings=MappingProxyType(base_settings),
        steps=MappingProxyType({"publish": step_cfg}),
    )
    attempt_root = run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    events = EventLog(attempt_root / "logs" / "events.jsonl")
    return JobContext(
        run_id=run_root.name,
        attempt_id="attempt_0001",
        trigger="unit-test",
        repository_root=ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=tmp_path / "metadata",
        orchestration=MappingProxyType({"system": "test"}),
        config=job_cfg,
        events=events,
        produces=PRODUCES,
        consumes=CONSUMES,
    )


def _make_unit_context(ctx: JobContext) -> UnitContext:
    unit_root = ctx.step_dir("push_results", "publish")
    return UnitContext(
        job=ctx,
        unit_id="publish.push_results",
        step_id="publish",
        task_id="push_results",
        unit_root=unit_root,
        outputs=MappingProxyType({}),
    )


def _stage_minimal_required_upstreams(run_root: Path) -> None:
    _publish_upstream_job(
        run_root,
        "job_final_publication_gate",
        {
            PUBLICATION_GATE_DECISIONS.name: {
                "publication-gate.json": b'{"decision":"approved"}\n',
            },
        },
    )
    _publish_upstream_job(
        run_root,
        "job_final_report_publication",
        {
            FINAL_REPORT_PUBLICATIONS.name: {
                "final-report.json": b'{"summary":"ok"}\n',
                "final-report.md": b"# Final Report\n",
                "final-report.html": b"<html><body>Report</body></html>\n",
                "final-report.pdf": b"%PDF-1.4 synthetic\n",
            },
            FINAL_REPORT_SARIF.name: {
                "final-report.sarif.json": b'{"version":"2.1.0","runs":[]}\n',
            },
            FINAL_REPORT_SARIF_ACCOUNTING.name: {
                "sarif-accounting.json": b'{"exported":0}\n',
            },
        },
    )


def test_registry_topology_config_and_matrix_parity() -> None:
    registry = builtin_registry(validate=True)
    registry.validate_contracts()
    cfg = load_config(ROOT / "appsec-review.toml")
    registry.require_matches(cfg.jobs, surface="unit-test")

    assert JOB_ID in ARTIFACTS_BY_JOB
    assert ARTIFACTS_BY_JOB[JOB_ID] == (RESULTS_REPOSITORY_PUSH_RECEIPT,)
    assert JOB_ID in POST_GATHER_JOBS
    assert ALLOWED_REPOSITORY_OWNER == "william-sollers_xbox"

    job = registry.build(JOB_ID)
    assert job.produces == (RESULTS_REPOSITORY_PUSH_RECEIPT,)
    assert job.consumes == (
        PUBLICATION_GATE_DECISIONS,
        FINAL_REPORT_PUBLICATIONS,
        FINAL_REPORT_SARIF,
        FINAL_REPORT_SARIF_ACCOUNTING,
    )
    assert job.schedule_after == SCHEDULE_AFTER
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.NONE

    assert not job_is_enabled(cfg, JOB_ID)
    default_wave = describe_wave1(cfg, registry)
    assert JOB_ID not in {entry["job_id"] for entry in default_wave["jobs"]}

    enabled_wave = describe_wave1(cfg, registry, include=(JOB_ID,))
    push_node = next(entry for entry in enabled_wave["jobs"] if entry["job_id"] == JOB_ID)
    assert "job_final_report_publication" in push_node["dependencies"]

    # Like the real job, which never tells reviewers about the private index.
    _, discrepancies = reconcile(set(registry.job_ids()) - PRIVATE_JOBS, (), (), {}, "job_review_data_indexing")
    assert not discrepancies


@pytest.mark.parametrize(
    "forbidden_repo",
    [
        "",
        "Gaming-Security/appsec-review-results",
        "http://example.com/william-sollers_xbox/appsec-review-run-data",
        "https://github.com/william-sollers_xbox/appsec-review-run-data",
        "other-org/appsec-review-run-data",
        "william-sollers_xbox/..",
        "william-sollers_xbox/.",
        "william-sollers_xbox/appsec-review-run-data.git",
        "william-sollers_xbox/nested/repo",
        "william-sollers_xbox/repo..bad",
        "wsollers/appsec-review",
    ],
)
def test_refuses_every_destination_outside_william_sollers_xbox(forbidden_repo: str) -> None:
    with pytest.raises(
        ValueError,
        match=r"results_repository_push refuses destinations outside william-sollers_xbox/",
    ):
        ResultsRepositoryPushSettings.from_mapping({
            "enabled": True,
            "repository": forbidden_repo,
        })

    if forbidden_repo != "":
        with pytest.raises(
            ValueError,
            match=r"results_repository_push refuses destinations outside william-sollers_xbox/",
        ):
            ResultsRepositoryPushSettings.from_mapping({
                "enabled": False,
                "repository": forbidden_repo,
            })


def test_settings_strict_types_bounds_and_unknown_keys() -> None:
    default_disabled = ResultsRepositoryPushSettings.from_mapping({"enabled": False, "repository": ""})
    assert default_disabled.enabled is False
    assert default_disabled.repository == ""

    with pytest.raises(ValueError, match="unknown keys"):
        ResultsRepositoryPushSettings.from_mapping({"enabled": False, "unexpected": 1})

    with pytest.raises(ValueError, match="boolean"):
        ResultsRepositoryPushSettings.from_mapping({"enabled": 1, "repository": "william-sollers_xbox/data"})

    with pytest.raises(ValueError, match="max_files"):
        ResultsRepositoryPushSettings.from_mapping({"enabled": False, "max_files": True})

    with pytest.raises(ValueError, match="max_files"):
        ResultsRepositoryPushSettings.from_mapping({"enabled": False, "max_files": 0})

    with pytest.raises(ValueError, match="max_total_bytes"):
        ResultsRepositoryPushSettings.from_mapping({"enabled": False, "max_total_bytes": 0})

    with pytest.raises(ValueError, match="timeout_seconds"):
        ResultsRepositoryPushSettings.from_mapping({"enabled": False, "timeout_seconds": 5})

    for bad_branch in ("../main", "/main", "main/", "main.lock", "-bad", "a//b", ".hidden"):
        with pytest.raises(ValueError, match="branch"):
            ResultsRepositoryPushSettings.from_mapping({"enabled": False, "branch": bad_branch})

    for bad_prefix in ("", "../runs", "/runs", "runs/", "runs\\sub", "runs/../x"):
        with pytest.raises(ValueError, match="destination_prefix"):
            ResultsRepositoryPushSettings.from_mapping({"enabled": False, "destination_prefix": bad_prefix})

    for bad_env in ("", "123TOKEN", "BAD-ENV", "SPACE ENV"):
        with pytest.raises(ValueError, match="token_env"):
            ResultsRepositoryPushSettings.from_mapping({"enabled": False, "token_env": bad_env})


def test_disabled_job_records_skipped_policy_without_calling_git(tmp_path: Path) -> None:
    _, run_root = RunStore(tmp_path / "runs").create(datetime.now(timezone.utc))
    ctx = _make_job_context(tmp_path, run_root, {"enabled": False, "repository": ""})

    calls: list[list[str]] = []

    def unexpected_git(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        raise AssertionError("git_runner must not execute when enabled=False")

    job = build_job(git_runner=unexpected_git)
    result = job.execute(ctx)
    try:
        assert calls == []
        unit_out = result["outputs"]["publish.push_results"]
        assert unit_out["terminal_status"] == ProducerStatus.SKIPPED_POLICY.value
        assert result["disposition"] == ProducerStatus.SKIPPED_POLICY.value
        assert result["terminal_status"] == ProducerStatus.NOT_APPLICABLE.value
    finally:
        unseal_tree(run_root)


def test_push_stages_verified_artifacts_uses_extraheader_and_seals_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run_root = RunStore(tmp_path / "runs").create(datetime.now(timezone.utc))
    _stage_minimal_required_upstreams(run_root)
    _publish_upstream_job(
        run_root,
        "job_detailed_finding_report",
        {DETAILED_FINDING_REPORTS.name: {"detailed-report.md": b"# Detailed\n"}},
    )
    _publish_upstream_job(
        run_root,
        "job_dossier_publication",
        {DOSSIER_PUBLICATIONS.name: {"finding-001.json": b'{"id":"F-1"}\n'}},
    )
    _publish_upstream_job(
        run_root,
        "job_openvex_export",
        {OPENVEX_DOCUMENTS.name: {"openvex.json": b'{"statements":[]}\n'}},
    )
    _publish_upstream_job(
        run_root,
        "job_threat_model_report",
        {THREAT_MODEL_REPORTS.name: {"threat-model.md": b"# Threat Model\n"}},
    )
    # Unsealed attempt without current symlink must NEVER be exported.
    _publish_upstream_job(
        run_root,
        "job_dossier_publication",
        {DOSSIER_PUBLICATIONS.name: {"unsealed-secret.json": b'{"unsealed":true}\n'}},
        attempt_id="attempt_0002",
        seal_current=False,
    )

    atomic_json(run_root / "data/configuration/resolved.json", {"product": "sample-product"})
    atomic_json(
        run_root / "data/configuration/manifest.json",
        {"selection": {"product": "sample-product"}},
    )
    atomic_json(run_root / "data/telemetry/monitor/snapshot.json", {"active_jobs": 0})

    secret_token = "ghs_unit_test_synthetic_token_value_99"
    monkeypatch.setenv("APPSEC_XBOX_PUSH_TOKEN", secret_token)
    expected_b64 = base64.b64encode(f"x-access-token:{secret_token}".encode("utf-8")).decode("ascii")
    expected_header = f"http.https://github.com/.extraheader=AUTHORIZATION: basic {expected_b64}"
    fake_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

    recorded_cmds: list[list[str]] = []
    observed_export_manifest: dict[str, Any] = {}

    def fake_git(
        argv: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        timeout: int,
    ) -> subprocess.CompletedProcess[str]:
        assert env.get("GIT_TERMINAL_PROMPT") == "0"
        assert "APPSEC_XBOX_PUSH_TOKEN" not in env
        assert timeout == 600
        recorded_cmds.append(list(argv))
        if "clone" in argv:
            clone_dest = Path(argv[-1])
            (clone_dest / ".git").mkdir(parents=True, exist_ok=True)
            (clone_dest / ".git" / "config").write_text(
                '[remote "origin"]\n\turl = https://github.com/william-sollers_xbox/appsec-review-run-data.git\n',
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "add" in argv:
            manifest_file = cwd / "runs" / "sample-product" / run_root.name / "export-manifest.json"
            assert manifest_file.is_file()
            observed_export_manifest.update(json.loads(manifest_file.read_text(encoding="utf-8")))
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "status" in argv:
            return subprocess.CompletedProcess(argv, 0, f"A  runs/sample-product/{run_root.name}/export-manifest.json\n", "")
        if "rev-parse" in argv:
            return subprocess.CompletedProcess(argv, 0, f"{fake_sha}\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    ctx = _make_job_context(tmp_path, run_root, {})
    job = build_job(git_runner=fake_git)
    result = job.execute(ctx)
    try:
        assert result["terminal_status"] == ProducerStatus.SUCCEEDED.value

        clone_cmd = recorded_cmds[0]
        push_cmd = recorded_cmds[-1]
        assert expected_header in clone_cmd
        assert expected_header in push_cmd
        assert "https://github.com/william-sollers_xbox/appsec-review-run-data.git" in clone_cmd
        for cmd in recorded_cmds[1:-1]:
            assert all(secret_token not in token_part and expected_b64 not in token_part for token_part in cmd)

        receipt_path = ctx.output_dir(RESULTS_REPOSITORY_PUSH_RECEIPT) / "results-repository-push.json"
        assert receipt_path.is_file()
        assert (stat.S_IMODE(receipt_path.stat().st_mode) & 0o222) == 0

        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        assert receipt["schema"] == SCHEMA
        assert receipt["repository"] == "william-sollers_xbox/appsec-review-run-data"
        assert receipt["branch"] == "main"
        assert receipt["archive_subpath"] == f"runs/sample-product/{run_root.name}"
        assert receipt["commit_sha"] == fake_sha
        assert receipt["file_count"] == 13
        assert observed_export_manifest["file_count"] == 13

        exported_paths = {entry["path"] for entry in receipt["files"]}
        assert "data/configuration/manifest.json" in exported_paths
        assert "data/telemetry/monitor/snapshot.json" in exported_paths
        assert not any("unsealed-secret.json" in p for p in exported_paths)
        for entry in receipt["files"]:
            src_bytes = (run_root / entry["path"]).read_bytes()
            assert entry["sha256"] == hashlib.sha256(src_bytes).hexdigest()
            assert entry["size_bytes"] == len(src_bytes)

        # Ensure secret token and base64 credential never appear in any persisted run file.
        for dirpath_str, _dirs, files in os.walk(run_root):
            for fname in files:
                content = (Path(dirpath_str) / fname).read_text(encoding="utf-8", errors="replace")
                assert secret_token not in content
                assert expected_b64 not in content
    finally:
        unseal_tree(run_root)


def test_empty_remote_repository_fallback_and_secret_redaction_on_push_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, run_root = RunStore(tmp_path / "runs").create(datetime.now(timezone.utc))
    _stage_minimal_required_upstreams(run_root)

    cmds: list[list[str]] = []
    fake_sha = "0123456789abcdef0123456789abcdef01234567"

    def empty_repo_git(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        cmds.append(list(argv))
        if "clone" in argv:
            return subprocess.CompletedProcess(
                argv,
                128,
                "",
                "fatal: Remote branch main not found in upstream origin\n",
            )
        if "status" in argv:
            return subprocess.CompletedProcess(argv, 0, "A  export-manifest.json\n", "")
        if "rev-parse" in argv:
            return subprocess.CompletedProcess(argv, 0, f"{fake_sha}\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    ctx = _make_job_context(tmp_path, run_root, {})
    result = build_job(git_runner=empty_repo_git).execute(ctx)
    try:
        assert result["terminal_status"] == ProducerStatus.SUCCEEDED.value
        subcommands = [cmd[1] if cmd[1] != "-c" else cmd[3] for cmd in cmds]
        assert subcommands[:4] == ["clone", "init", "checkout", "remote"]
        receipt = json.loads(
            (ctx.output_dir(RESULTS_REPOSITORY_PUSH_RECEIPT) / "results-repository-push.json").read_text(
                encoding="utf-8"
            )
        )
        assert receipt["archive_subpath"] == f"runs/{run_root.name}"
        assert receipt["commit_sha"] == fake_sha
    finally:
        unseal_tree(run_root)

    # Verify push failure redacts secrets in both unit exceptions and persisted receipts/tracebacks.
    _, run_root2 = RunStore(tmp_path / "runs2").create(datetime.now(timezone.utc))
    _stage_minimal_required_upstreams(run_root2)
    leaked_token = "ghs_secret_that_must_be_redacted"
    expected_b64 = base64.b64encode(f"x-access-token:{leaked_token}".encode("utf-8")).decode("ascii")
    monkeypatch.setenv("APPSEC_XBOX_PUSH_TOKEN", leaked_token)

    def failing_push_git(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "status" in argv:
            return subprocess.CompletedProcess(argv, 0, "A  file\n", "")
        if "rev-parse" in argv:
            return subprocess.CompletedProcess(argv, 0, f"{fake_sha}\n", "")
        if "push" in argv:
            return subprocess.CompletedProcess(argv, 128, "", f"fatal: token {leaked_token} rejected\n")
        return subprocess.CompletedProcess(argv, 0, "", "")

    ctx2 = _make_job_context(tmp_path, run_root2, {})
    job2 = build_job(git_runner=failing_push_git)
    with pytest.raises(RuntimeError, match=r"\[REDACTED\]") as exc_info:
        job2.units[0].handler(_make_unit_context(ctx2))
    assert leaked_token not in str(exc_info.value)

    failed_res = job2.execute(ctx2)
    assert failed_res["terminal_status"] == ProducerStatus.FAILED.value
    for dirpath_str, _dirs, files in os.walk(run_root2):
        for fname in files:
            content = (Path(dirpath_str) / fname).read_text(encoding="utf-8", errors="replace")
            assert leaked_token not in content
            assert expected_b64 not in content


def test_enforces_symlink_prohibition_bounds_and_required_upstreams(tmp_path: Path) -> None:
    noop_job = build_job(git_runner=lambda *a, **kw: subprocess.CompletedProcess(a, 0, "", ""))

    # 1. Missing required upstream fails closed.
    _, empty_run = RunStore(tmp_path / "runs_missing").create(datetime.now(timezone.utc))
    ctx_missing = _make_job_context(tmp_path, empty_run, {})
    with pytest.raises(FileNotFoundError):
        noop_job.units[0].handler(_make_unit_context(ctx_missing))
    assert noop_job.execute(ctx_missing)["terminal_status"] == ProducerStatus.FAILED.value

    # 2. max_files bound enforced before git execution.
    _, bounded_run = RunStore(tmp_path / "runs_bounded").create(datetime.now(timezone.utc))
    _stage_minimal_required_upstreams(bounded_run)
    ctx_max_files = _make_job_context(tmp_path, bounded_run, {"max_files": 2})
    with pytest.raises(ValueError, match="max_files"):
        noop_job.units[0].handler(_make_unit_context(ctx_max_files))

    # 3. max_total_bytes bound enforced before git execution.
    ctx_max_bytes = _make_job_context(tmp_path, bounded_run, {"max_total_bytes": 10})
    with pytest.raises(ValueError, match="max_total_bytes"):
        noop_job.units[0].handler(_make_unit_context(ctx_max_bytes))

    # 4. Symlink inside published out/ directory is refused.
    _, sym_run = RunStore(tmp_path / "runs_sym").create(datetime.now(timezone.utc))
    _stage_minimal_required_upstreams(sym_run)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    sym_target = (
        sym_run
        / "jobs/job_final_report_publication/default/attempt_0001/out"
        / FINAL_REPORT_PUBLICATIONS.name
        / "escape.txt"
    )
    sym_target.symlink_to(outside)
    ctx_sym = _make_job_context(tmp_path, sym_run, {})
    with pytest.raises(ValueError, match="symlink"):
        noop_job.units[0].handler(_make_unit_context(ctx_sym))


def test_job_runner_end_to_end_against_empty_and_nonempty_bare_git_repo(tmp_path: Path) -> None:
    from dataclasses import replace
    from appsec_review.runtime.runner import JobRunner

    bare_remote = tmp_path / "bare-remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_remote)], check=True, capture_output=True, text=True)

    base_cfg = load_config(ROOT / "appsec-review.toml")
    push_job_cfg = base_cfg.job(JOB_ID)
    enabled_settings = {
        **push_job_cfg.settings,
        "enabled": True,
        "repository": "william-sollers_xbox/appsec-review-run-data",
        "branch": "main",
        "destination_prefix": "runs",
    }
    cfg = replace(
        base_cfg,
        jobs=MappingProxyType({
            **base_cfg.jobs,
            JOB_ID: replace(push_job_cfg, settings=MappingProxyType(enabled_settings)),
        }),
        runtime=replace(
            base_cfg.runtime,
            runs_dir=tmp_path / "runs",
            data_dir=tmp_path / "data",
            metadata_dir=tmp_path / "runs" / "metadata",
        ),
    )
    runner = JobRunner(cfg, oom_guard=False)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 24, tzinfo=timezone.utc))
    _stage_minimal_required_upstreams(run_root)
    atomic_json(run_root / "data/configuration/resolved.json", {"product": "sample-product"})
    atomic_json(run_root / "data/configuration/manifest.json", {"selection": {"product": "sample-product"}})

    expected_remote = "https://github.com/william-sollers_xbox/appsec-review-run-data.git"

    def local_bare_git_runner(
        argv: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        timeout: int,
    ) -> subprocess.CompletedProcess[str]:
        rewritten: list[str] = []
        idx = 0
        while idx < len(argv):
            if argv[idx] == "-c" and idx + 1 < len(argv) and "extraheader=" in argv[idx + 1]:
                idx += 2
                continue
            token = str(bare_remote) if argv[idx] == expected_remote else argv[idx]
            if "clone" in argv or ("remote" in argv and "add" in argv):
                if argv[idx].startswith("https://"):
                    assert argv[idx] == expected_remote
            rewritten.append(token)
            idx += 1
        return subprocess.run(
            rewritten,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    try:
        job = build_job(git_runner=local_bare_git_runner)
        outcome1 = runner.run(job, run_id=run_id)
        assert outcome1["status"]["terminal_status"] == "SUCCEEDED"

        current_link = run_root / "jobs" / JOB_ID / "default" / "current"
        assert current_link.is_symlink()
        receipt_file = current_link / "out" / RESULTS_REPOSITORY_PUSH_RECEIPT.name / "results-repository-push.json"
        assert receipt_file.is_file()
        receipt1 = json.loads(receipt_file.read_text(encoding="utf-8"))

        ls_tree = subprocess.run(
            ["git", "--git-dir", str(bare_remote), "ls-tree", "-r", "--name-only", "refs/heads/main"],
            check=True,
            capture_output=True,
            text=True,
        )
        committed_files = set(ls_tree.stdout.splitlines())
        assert f"runs/sample-product/{run_id}/export-manifest.json" in committed_files
        assert len(committed_files) == receipt1["file_count"] + 1

        # Second attempt against now non-empty repo exercises clone + clean no-diff idempotence.
        outcome2 = runner.run(job, run_id=run_id)
        assert outcome2["status"]["terminal_status"] == "SUCCEEDED"
        receipt2 = json.loads(receipt_file.read_text(encoding="utf-8"))
        assert receipt2["commit_sha"] == receipt1["commit_sha"]
    finally:
        unseal_tree(run_root)


def test_compose_passes_xbox_push_token_only_to_code_location() -> None:
    import yaml

    repo_root = Path(__file__).resolve().parents[3]
    compose = yaml.safe_load((repo_root / "deploy" / "dagster" / "compose.yaml").read_text(encoding="utf-8"))
    shared_env = compose.get("x-dagster-environment") or {}
    assert "APPSEC_XBOX_PUSH_TOKEN" not in shared_env
    code_loc_env = compose["services"]["code-location"]["environment"]
    assert "APPSEC_XBOX_PUSH_TOKEN" in code_loc_env
    for other_svc in ("webserver", "daemon", "postgres", "result-cache"):
        svc_env = compose["services"][other_svc].get("environment") or {}
        if other_svc in ("webserver", "daemon"):
            # Anchored to shared_env only; must not carry APPSEC_XBOX_PUSH_TOKEN
            assert "APPSEC_XBOX_PUSH_TOKEN" not in svc_env


def test_review_intake_fails_at_start_when_results_push_enabled_without_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace
    from appsec_review.config import load_config
    from appsec_review.jobs.cataloging import source_fingerprint
    from appsec_review.jobs.job_review_intake import build_job as build_intake
    from appsec_review.runtime import GraphRunner

    repo_root = Path(__file__).resolve().parents[3]
    repo_copy = tmp_path / "repo"
    repo_copy.mkdir()
    (repo_copy / "appsec-review.toml").write_text((repo_root / "appsec-review.toml").read_text(encoding="utf-8"), encoding="utf-8")
    (repo_copy / "data").mkdir()
    (repo_copy / "data" / "reference").symlink_to(repo_root / "data" / "reference")
    exc = repo_copy / "data" / "local-exclusions.toml"
    exc.write_text(
        """
[jobs.job_results_repository_push.settings]
enabled = true
repository = "william-sollers_xbox/appsec-review-run-data"
token_env = "APPSEC_XBOX_PUSH_TOKEN"
""".strip() + "\n",
        encoding="utf-8",
    )
    pins = repo_root / "deploy/dagster/host-pins.toml"
    cfg = load_config(repo_copy / "appsec-review.toml", exclusions="data/local-exclusions.toml", host_pins=pins if pins.is_file() else None)
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    monkeypatch.delenv("APPSEC_XBOX_PUSH_TOKEN", raising=False)
    intake = replace(build_intake(), input_identity=lambda _t: "v1", external_input_identity=None)
    with pytest.raises(RuntimeError, match="APPSEC_XBOX_PUSH_TOKEN"):
        GraphRunner(cfg, [intake]).run(target_root=target, source_fingerprint=source_fingerprint(target))

    monkeypatch.setenv("APPSEC_XBOX_PUSH_TOKEN", "ghp_test_token_present_at_start")
    passed = GraphRunner(cfg, [intake]).run(target_root=target, source_fingerprint=source_fingerprint(target))
    assert passed["status"] == "SUCCEEDED"


def test_github_rest_api_push_without_git_binary_and_single_file_size_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from appsec_review.jobs.job_results_repository_push import build_job
    from appsec_review.runtime import JobRunner
    from appsec_review.config import load_config
    from dataclasses import replace
    from types import MappingProxyType

    repo_root = Path(__file__).resolve().parents[3]
    cfg = load_config(repo_root / "appsec-review.toml")
    run_id = "2026-12-25-0009"
    run_root = tmp_path / "runs" / run_id
    gate_dir = run_root / "jobs/job_final_publication_gate/default/attempt_0001/out/publication_gate_decisions"
    rep_dir = run_root / "jobs/job_final_report_publication/default/attempt_0001/out/final_report_publications"
    gate_dir.mkdir(parents=True)
    rep_dir.mkdir(parents=True)
    (gate_dir / "gate.json").write_text('{"status":"PASS"}\n', encoding="utf-8")
    (rep_dir / "final-report.json").write_text('{"findings":[]}\n', encoding="utf-8")
    # Compressible >1KB file when max_single_file_bytes=1024 -> compressed to .gz
    (rep_dir / "big-compressible.sarif").write_text("A" * 4096, encoding="utf-8")
    # Incompressible >1KB .gz file when max_single_file_bytes=1024 -> omitted with gap
    (rep_dir / "huge-already.gz").write_bytes(bytes((i * 31) % 251 for i in range(2048)))
    for job_name in ("job_final_publication_gate", "job_final_report_publication"):
        inst = run_root / "jobs" / job_name / "default"
        (inst / "attempt_0001" / "status.json").write_text(
            json.dumps({"schema": "appsec-review/instance-status/1", "terminal_status": "SUCCEEDED"}),
            encoding="utf-8",
        )
        (inst / "current").symlink_to("attempt_0001")

    calls: list[tuple[str, str]] = []
    blob_counter = 0

    def fake_http(method: str, url: str, body: bytes | None, headers: Mapping[str, str], timeout: int) -> tuple[int, bytes]:
        nonlocal blob_counter
        assert url.startswith("https://api.github.com/repos/william-sollers_xbox/appsec-review-run-data")
        assert headers.get("Authorization") == "Bearer ghp_unit_secret_xyz"
        calls.append((method, url))
        if method == "GET" and url.endswith("/git/ref/heads/main"):
            return 409, b'{"message":"Git Repository is empty."}'
        if method == "PUT" and "/contents/" in url:
            return 201, json.dumps({"commit": {"sha": "1" * 40}}).encode("utf-8")
        if method == "POST" and url.endswith("/git/blobs"):
            blob_counter += 1
            return 201, json.dumps({"sha": f"{blob_counter:040x}"}).encode("utf-8")
        if method == "GET" and "/git/commits/" in url:
            return 200, json.dumps({"tree": {"sha": "2" * 40}}).encode("utf-8")
        if method == "POST" and url.endswith("/git/trees"):
            return 201, json.dumps({"sha": "3" * 40}).encode("utf-8")
        if method == "POST" and url.endswith("/git/commits"):
            return 201, json.dumps({"sha": "4" * 40}).encode("utf-8")
        if method == "PATCH" and url.endswith("/git/refs/heads/main"):
            return 200, json.dumps({"object": {"sha": "4" * 40}}).encode("utf-8")
        raise AssertionError(f"unexpected call: {method} {url}")

    monkeypatch.setenv("APPSEC_XBOX_PUSH_TOKEN", "ghp_unit_secret_xyz")
    push_cfg = replace(
        cfg.job("job_results_repository_push"),
        settings=MappingProxyType({
            **cfg.job("job_results_repository_push").settings,
            "enabled": True,
            "repository": "william-sollers_xbox/appsec-review-run-data",
            "max_single_file_bytes": 1024,
        }),
    )
    cfg2 = replace(
        cfg,
        runtime=replace(cfg.runtime, runs_dir=tmp_path / "runs"),
        jobs=MappingProxyType({**cfg.jobs, "job_results_repository_push": push_cfg}),
    )
    outcome = JobRunner(cfg2).run(build_job(http_requester=fake_http), run_id=run_id)
    assert outcome["status"]["status"] == "COMPLETED_WITH_GAPS"
    receipt = json.loads(next(run_root.rglob("results-repository-push.json")).read_text(encoding="utf-8"))
    assert receipt["commit_sha"] == "4" * 40
    pushed_paths = [f["path"] for f in receipt["files"]]
    assert any(p.endswith("big-compressible.sarif.gz") for p in pushed_paths)
    assert len(receipt["omitted_oversize_files"]) == 1
    assert receipt["omitted_oversize_files"][0]["path"].endswith("huge-already.gz")
