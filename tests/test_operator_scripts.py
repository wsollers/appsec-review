"""Operator scripts: syntax, help, and behavior against fakes (never the real Dagster stack)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import pytest

from tests.operator_support import (
    CODE_ID, PROJECT, REPOSITORY, WEBSERVER_ID, FakeDagster, Sandbox, container, plan_data, run, run_data, runs_data,
    reset_sensor_cursor_data, sensors_data, start_sensor_data, step,
)

import types as _types
import appsec_review.orchestration.topology as _topology
import appsec_review.runtime.repair as _repair
from tests.handoff_fixture import frozen_job_config_sha256 as _frozen_job_config_sha256

if "appsec_review.runtime.inputs" not in sys.modules:
    _m_in = _types.ModuleType("appsec_review.runtime.inputs")
    _m_in.PARENT_REEXECUTION_SCHEMA = "appsec-review/parent-reexecution-plan/1"
    sys.modules["appsec_review.runtime.inputs"] = _m_in
if "appsec_review.runtime.handoff" not in sys.modules:
    _m_ho = _types.ModuleType("appsec_review.runtime.handoff")
    _m_ho.frozen_job_config_sha256 = _frozen_job_config_sha256
    sys.modules["appsec_review.runtime.handoff"] = _m_ho
if not hasattr(_topology, "tagged_upstream_handoffs"):
    _topology.tagged_upstream_handoffs = lambda *_a, **_kw: {}
for _attr, _val in (
    ("REPAIR_SCHEMA", "appsec-review/repair-admission/1"),
    ("current_binding", lambda *_a, **_kw: None),
    ("verify_publication", lambda *_a, **_kw: None),
):
    if not hasattr(_repair, _attr):
        setattr(_repair, _attr, _val)

import ops  # noqa: E402  (tests.operator_support puts deploy/dagster/bin on sys.path)
import ops_clean  # noqa: E402
import ops_readiness  # noqa: E402
import ops_restart  # noqa: E402
import ops_tests  # noqa: E402
import reexecute_run  # noqa: E402
import review_run  # noqa: E402

SCRIPTS = REPOSITORY / "scripts"
NAMES = ("stack-start", "stack-stop", "stack-restart", "stack-rebuild", "stack-status", "stack-logs", "review-start",
         "review-watch", "review-status", "review-stop", "review-stop-id", "review-recover", "review-restart", "clean-temp",
         "run-tests", "run-readiness", "host-limits")
APP_ID = "2026-10-21-0007"
UUID_ONE = "11111111-1111-4111-8111-111111111111"
UUID_TWO = "22222222-2222-4222-8222-222222222222"
HOUR = 3600


@pytest.fixture
def dagster():
    if os.name == "nt":
        pytest.skip("legacy Bash/shebang operator sandbox requires POSIX; native acceptance is tested separately")
    server = FakeDagster()
    yield server
    server.close()


@pytest.fixture
def box(tmp_path: Path, dagster: FakeDagster) -> Sandbox:
    class SubmissionSandbox(Sandbox):
        def save(self) -> None:
            for item in self.state.get("containers", []):
                item["Image"] = "sha256:" + "2" * 64
            super().save()

    sandbox = SubmissionSandbox(tmp_path, dagster)
    (sandbox.repo / "targets" / "appsec-multi-vuln" / ".git").mkdir(parents=True)
    (sandbox.repo / "targets" / "demo" / ".git").mkdir(parents=True, exist_ok=True)
    (sandbox.repo / "profiles").mkdir()
    for profile in ops.PROFILES:
        if profile == "dev":
            continue
        (sandbox.repo / "profiles" / f"{profile}.toml").write_text("# test profile\n", encoding="utf-8")
    git = sandbox.bin / "git"
    git.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "merged = os.environ.get('FAKE_GIT_MERGED', '')\n"  # the file that a merge that works leaves behind
        "if args[2:] == ['rev-parse', '--show-toplevel']: print(args[1])\n"
        "elif args[2:] == ['rev-parse', 'HEAD']:\n"
        "    print(open(merged).read() if os.path.exists(merged) else os.environ.get('FAKE_GIT_HEAD', '1' * 40))\n"
        "elif args[2] == 'merge' and merged: open(merged, 'w').write(args[-1])\n"
        "elif args[2:4] == ['status', '--porcelain']: print(os.environ.get('FAKE_GIT_STATUS', ''))\n"
        "elif 'FAKE_GIT_UPSTREAM' not in os.environ or args[2] in ('cat-file', 'merge'): sys.exit(1)\n"
        "elif args[2:] == ['rev-parse', 'origin/main']: print(os.environ['FAKE_GIT_UPSTREAM'])\n"
        "elif args[2] == 'archive':\n"
        "    import tarfile\n"
        "    with tarfile.open(args[args.index('-o') + 1], 'w') as archive:\n"
        "        for name in ('appsec-review.toml', 'profiles'): archive.add(os.path.join(args[1], name), name)\n"
        "elif args[2] in ('fetch', 'merge-base'): pass\n"
        "else: sys.exit(1)\n",
        encoding="utf-8")
    git.chmod(0o755)
    reexec_path = sandbox.repo / "deploy" / "dagster" / "bin" / "reexecute_run.py"
    if reexec_path.is_file():
        reexec_path.write_text(
            reexec_path.read_text(encoding="utf-8").replace(
                "from appsec_review.runtime.inputs import PARENT_REEXECUTION_SCHEMA as SCHEMA",
                'SCHEMA = "appsec-review/parent-reexecution-plan/1"',
            ),
            encoding="utf-8",
        )
    rewind_path = sandbox.repo / "deploy" / "dagster" / "bin" / "stepwise_rewind.py"
    if rewind_path.is_file():
        rtxt = rewind_path.read_text(encoding="utf-8")
        rtxt = rtxt.replace(
            "from appsec_review.orchestration.topology import tagged_upstream_handoffs",
            "tagged_upstream_handoffs = lambda *_a, **_kw: {}",
        ).replace(
            "from appsec_review.runtime.handoff import frozen_job_config_sha256",
            "frozen_job_config_sha256 = lambda *_a, **_kw: ''",
        ).replace(
            "from appsec_review.runtime.repair import (\n    PLAN_SCHEMA, REPAIR_SCHEMA, current_binding, verify_publication,\n)",
            'from appsec_review.runtime.repair import PLAN_SCHEMA\nREPAIR_SCHEMA = "appsec-review/repair-admission/1"\ncurrent_binding = verify_publication = lambda *_a, **_kw: None',
        )
        rewind_path.write_text(rtxt, encoding="utf-8")
    return sandbox


def real(script: str, *arguments: str) -> subprocess.CompletedProcess:
    if os.name == "nt":
        pytest.skip("legacy Bash wrapper probe requires POSIX paths; native acceptance is tested separately")
    environment = {**os.environ, "APPSEC_PYTHON": sys.executable}
    return subprocess.run(["bash", str(SCRIPTS / f"{script}.sh"), *arguments], text=True, capture_output=True,
                          env=environment, cwd="/", timeout=60, check=False)


# -- syntax, twins, help --------------------------------------------------------------------------
@pytest.mark.parametrize("name", NAMES)
@pytest.mark.skipif(os.name == "nt", reason="legacy Bash syntax probe requires POSIX script paths")
def test_scripts_are_executable_strict_bash_with_a_powershell_twin(name: str) -> None:
    script = SCRIPTS / f"{name}.sh"
    text = script.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env bash\n") and "set -euo pipefail" in text
    assert os.access(script, os.X_OK)
    assert subprocess.run(["bash", "-n", str(script)], check=False).returncode == 0
    twin = (SCRIPTS / f"{name}.ps1").read_text(encoding="utf-8")
    assert "Set-StrictMode -Version Latest" in twin and "$ErrorActionPreference = 'Stop'" in twin
    assert "[switch]$Wsl" in twin and "[switch]$Help" in twin and "Ubuntu-24.04" in twin
    if "DryRun" in twin:
        assert "--dry-run" in real(name, "--help").stdout
    # Shared logic lives in the lib files, never copied into a script.
    assert "docker" not in text and "curl" not in text


@pytest.mark.skipif(os.name == "nt", reason="legacy Bash syntax probe requires POSIX script paths")
def test_shared_libraries_are_strict() -> None:
    assert subprocess.run(["bash", "-n", str(SCRIPTS / "lib" / "common.sh")], check=False).returncode == 0
    assert "Set-StrictMode -Version Latest" in (SCRIPTS / "lib" / "common.ps1").read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck is not installed")
def test_shellcheck_is_clean() -> None:
    files = [str(path) for path in [*SCRIPTS.glob("*.sh"), SCRIPTS / "lib" / "common.sh"]]
    result = subprocess.run(["shellcheck", "-x", *files], text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stdout


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not installed")
def test_powershell_finds_the_checkout_from_a_subdirectory_and_honours_the_override(tmp_path: Path) -> None:
    checkout = tmp_path / "elsewhere" / "appsec-review"
    (checkout / "deploy" / "dagster" / "bin").mkdir(parents=True)
    (checkout / "appsec-review.toml").write_text("", encoding="utf-8")
    (checkout / "deploy" / "dagster" / "bin" / "ops.py").write_text("", encoding="utf-8")
    nested = checkout / "src" / "deep"
    nested.mkdir(parents=True)
    lib = SCRIPTS / "lib" / "common.ps1"

    def probe(start: Path, environment: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        command = f". '{lib}'; '{{0}}|{{1}}' -f $script:OpsRoot, $script:OpsRootSource"
        env = {**os.environ, "APPSEC_REPO_ROOT": "", **(environment or {})}
        return subprocess.run(["pwsh", "-NoProfile", "-Command", command], cwd=start, env=env, text=True,
                              capture_output=True, check=False)

    found = probe(nested)
    assert found.stdout.strip() == f"{checkout}|current directory", found.stderr
    outside = probe(tmp_path)  # no checkout above this directory: the script's own checkout is used
    assert outside.stdout.strip().endswith("|script location"), outside.stderr
    chosen = probe(tmp_path, {"APPSEC_REPO_ROOT": str(checkout)})
    assert chosen.stdout.strip() == f"{checkout}|APPSEC_REPO_ROOT", chosen.stderr
    bad = probe(tmp_path, {"APPSEC_REPO_ROOT": str(tmp_path)})
    assert bad.returncode != 0 and "not an appsec-review checkout" in bad.stderr


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not installed")
@pytest.mark.parametrize("path", sorted(SCRIPTS.rglob("*.ps1")), ids=lambda path: path.name)
def test_powershell_scripts_parse(path: Path) -> None:
    command = ("$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
               f"'{path}', [ref]$t, [ref]$e); if ($e.Count) {{ $e | Out-String | Write-Error; exit 1 }}")
    result = subprocess.run(["pwsh", "-NoProfile", "-Command", command], text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("name", NAMES)
def test_help_lists_usage_and_the_powershell_twin(name: str) -> None:
    result = real(name, "--help")
    assert result.returncode == 0
    assert f"usage: scripts/{name}.sh" in result.stdout and f"scripts/{name}.ps1" in result.stdout


@pytest.mark.parametrize("name,arguments", [
    ("stack-start", ["--bogus"]), ("stack-logs", ["nosuchservice"]), ("review-stop-id", []),
    ("review-stop-id", ["not-an-id"]), ("review-recover", []), ("review-recover", ["not-an-id", "--dry-run"]),
    ("review-restart", []), ("review-restart", ["--run-id", "latest"]),
    ("run-tests", ["nosuchsuite", "--dry-run"]),
    ("clean-temp", ["--yes", "--dry-run"]), ("clean-temp", ["--older-than", "soon"]), ("review-watch", ["--interval"]),
])
def test_bad_arguments_exit_with_usage_status(name: str, arguments: list[str]) -> None:
    result = real(name, *arguments)
    assert result.returncode == 2, result.stdout + result.stderr
    assert result.stderr.strip()


def test_arguments_after_double_dash_are_only_for_run_tests() -> None:
    assert real("stack-status", "--", "x").returncode == 2


# -- stack ----------------------------------------------------------------------------------------
def test_stack_start_runs_lifecycle_start_and_checks_health_overlay_and_probe(box: Sandbox) -> None:
    box.dagster.runs()
    result = box.run("stack-start")
    assert result.returncode == 0, result.stdout + result.stderr
    assert [call["argv"] for call in box.lifecycle_calls()] == [["start"]]
    for service in ops.SERVICES:
        assert f"{service}" in result.stdout
    assert "overlay        ok" in result.stdout and "model probe    ok" in result.stdout
    exec_calls = [call for call in box.docker_calls() if call[:1] == ["exec"]]
    assert exec_calls and exec_calls[0][1] == CODE_ID and exec_calls[0][2:4] == ["claude", "-p"]
    assert "hunter2-secret" not in result.stdout + result.stderr


@pytest.mark.parametrize("requested", [True, False], ids=["explicit", "first-image-missing"])
def test_stack_start_builds_when_asked_or_when_the_image_is_missing(box: Sandbox, requested: bool) -> None:
    box.dagster.runs()
    if not requested:
        del box.state["images"][ops.image_tag()]
        box.save()
    arguments = ["--no-probe", *(["--build"] if requested else [])]
    result = box.run("stack-start", *arguments)
    assert result.returncode == 0, result.stdout + result.stderr
    assert [call["argv"] for call in box.lifecycle_calls()] == [["build"], ["start"]]
    assert box.lifecycle_calls()[-1]["env"]["APPSEC_REVIEW_DAGSTER_IMAGE"] == "sha256:" + "c" * 64


def test_stack_rebuild_selects_its_new_image_over_an_exported_old_pin(box: Sandbox) -> None:
    box.dagster.runs()
    result = box.run("stack-rebuild", "--no-probe", extra={"APPSEC_REVIEW_DAGSTER_IMAGE": "sha256:" + "a" * 64})
    assert result.returncode == 0, result.stdout + result.stderr
    assert [call["argv"] for call in box.lifecycle_calls()] == [["build"], ["start"]]
    assert box.lifecycle_calls()[0]["env"]["APPSEC_REVIEW_DAGSTER_IMAGE"] == "sha256:" + "a" * 64
    assert box.lifecycle_calls()[1]["env"]["APPSEC_REVIEW_DAGSTER_IMAGE"] == "sha256:" + "c" * 64


@pytest.mark.parametrize("source", ["shell", "file"])
def test_stack_start_never_autobuilds_when_an_image_is_pinned(box: Sandbox, source: str) -> None:
    box.dagster.runs()
    del box.state["images"][ops.image_tag()]
    box.save()
    pin = "sha256:" + "a" * 64
    extra = {"FAKE_LIFECYCLE_RC": "3"}
    if source == "shell":
        extra["APPSEC_REVIEW_DAGSTER_IMAGE"] = pin
    else:
        with (box.deploy / ".env").open("a", encoding="utf-8") as stream:
            stream.write(f"APPSEC_REVIEW_DAGSTER_IMAGE={pin}\n")
    result = box.run("stack-start", "--no-probe", extra=extra)
    assert result.returncode == 3, result.stdout + result.stderr
    assert [call["argv"] for call in box.lifecycle_calls()] == [["start"]]
    assert not [call for call in box.docker_calls() if call[:2] == ["image", "inspect"]]


def test_stack_start_dry_run_changes_nothing(box: Sandbox) -> None:
    box.dagster.runs()
    result = box.run("stack-start", "--build", "--dry-run")
    assert result.returncode == 0 and "lifecycle.py build" in result.stdout and "lifecycle.py start" in result.stdout
    assert box.lifecycle_calls() == []


def test_stack_start_refuses_when_lifecycle_cannot_verify_the_image_signature(box: Sandbox) -> None:
    box.dagster.runs()
    result = box.run("stack-start", "--no-probe", extra={"FAKE_LIFECYCLE_RC": "3"})
    assert result.returncode == 3, result.stdout + result.stderr
    assert "image signature did not verify" in result.stderr
    assert [call["argv"] for call in box.lifecycle_calls()] == [["start"]]
    assert not [call for call in box.docker_calls() if call[:1] == ["exec"]]
    reload = box.run("stack-restart", "--code-location-only", extra={"FAKE_LIFECYCLE_RC": "3"})
    assert reload.returncode == 3 and "image signature did not verify" in reload.stderr


def test_stack_start_reports_a_missing_claude_overlay(box: Sandbox) -> None:
    box.stack(files=[str(box.deploy / "compose.yaml")])
    box.dagster.runs()
    result = box.run("stack-start", "--no-probe")
    assert result.returncode == 1
    assert "overlay        MISSING" in result.stdout and ops.overlay_name() in result.stdout


def test_stack_start_explains_an_expired_oauth_token(box: Sandbox) -> None:
    box.stack(probe={"match": "claude -p", "rc": 1, "stderr": "API Error: 401 OAuth token has expired. Please run /login"})
    box.dagster.runs()
    result = box.run("stack-start")
    assert result.returncode == 1
    assert "expired or missing" in result.stdout and 'claude -p "ok"' in result.stdout


def test_stack_start_redacts_a_token_in_probe_output(box: Sandbox) -> None:
    box.stack(probe={"match": "claude -p", "rc": 2, "stderr": "boom sk-ant-api03-ABCDEFGH_secret"})
    box.dagster.runs()
    result = box.run("stack-start")
    assert "sk-ant" not in result.stdout and "[redacted]" in result.stdout


def test_stack_start_with_unhealthy_service_fails(box: Sandbox) -> None:
    box.state["containers"][2]["State"]["Health"]["Status"] = "unhealthy"
    box.save()
    box.dagster.runs()
    result = box.run("stack-start", "--no-probe")
    assert result.returncode == 1 and "daemon" in result.stdout and "unhealthy" in result.stdout


@pytest.mark.parametrize("health", ["unhealthy", None])
def test_stack_start_reports_but_does_not_require_the_optional_result_cache(box: Sandbox, health) -> None:
    if health:
        box.state["containers"].append(container("result-cache", box.deploy, health=health))
        box.save()
    box.dagster.runs()
    result = box.run("stack-start", "--no-probe")
    assert result.returncode == 0, result.stdout + result.stderr
    expected = "running (unhealthy) (optional: reviews run uncached)" if health else "MISSING (optional"
    line, = [item for item in result.stdout.splitlines() if item.strip().startswith("result-cache")]
    assert expected in line


def test_stack_start_guards_a_rebuild_while_a_run_is_active(box: Sandbox) -> None:
    box.dagster.runs(run(UUID_ONE, "STARTED", app=APP_ID))
    refused = box.run("stack-start", "--build", "--no-probe")
    assert refused.returncode == 3 and UUID_ONE in refused.stderr
    assert box.lifecycle_calls() == []
    forced = box.run("stack-start", "--build", "--no-probe", "--force")
    assert forced.returncode == 0 and "warning" in forced.stdout
    assert [call["argv"] for call in box.lifecycle_calls()] == [["build"], ["start"]]
    # A plain start of a running stack recreates nothing, so it is not blocked.
    box.lifecycle_log.unlink()
    assert box.run("stack-start", "--no-probe").returncode == 0


def test_stack_scripts_refuse_a_stack_created_by_another_checkout(box: Sandbox) -> None:
    box.stack(files=["/elsewhere/appsec-review/deploy/dagster/compose.yaml"])
    box.dagster.runs()
    for name in ("stack-start", "stack-stop", "stack-restart", "stack-rebuild", "review-start"):
        result = box.run(name, "--dry-run")
        assert result.returncode == 3 and "/elsewhere/appsec-review" in result.stderr, name
    assert box.lifecycle_calls() == []


def test_stack_stop_refuses_while_a_run_is_active_unless_forced(box: Sandbox) -> None:
    box.dagster.runs(run(UUID_ONE, "STARTED", app=APP_ID))
    refused = box.run("stack-stop")
    assert refused.returncode == 3 and "--force" in refused.stderr and box.lifecycle_calls() == []
    forced = box.run("stack-stop", "--force")
    assert forced.returncode == 0 and [call["argv"] for call in box.lifecycle_calls()] == [["stop"]]
    assert "volumes and images are kept" in forced.stdout


def test_stack_stop_with_no_active_run_stops_and_keeps_volumes(box: Sandbox) -> None:
    box.dagster.runs(run(UUID_ONE, "SUCCESS", app=APP_ID))
    assert box.run("stack-stop").returncode == 0
    assert [call["argv"] for call in box.lifecycle_calls()] == [["stop"]]
    assert not [call for call in box.docker_calls() if call[:1] == ["rm"] or call[:2] == ["volume", "rm"]]


def test_purge_volumes_needs_yes_and_prints_what_it_removes(box: Sandbox) -> None:
    box.dagster.runs()
    refused = box.run("stack-stop", "--purge-volumes")
    assert refused.returncode == 3 and "--yes" in refused.stderr
    assert f"{PROJECT}_postgres-data" in refused.stdout and f"{PROJECT}_dagster-storage" in refused.stdout
    assert box.lifecycle_calls() == []
    confirmed = box.run("stack-stop", "--purge-volumes", "--yes")
    assert confirmed.returncode == 0
    calls = box.docker_calls()
    assert ["volume", "rm", f"{PROJECT}_postgres-data", f"{PROJECT}_dagster-storage"] in calls
    assert any(call[0] == "rm" and len(call) == 5 for call in calls)


def test_purge_volumes_dry_run_removes_nothing(box: Sandbox) -> None:
    box.dagster.runs()
    result = box.run("stack-stop", "--purge-volumes", "--yes", "--dry-run")
    assert result.returncode == 0
    assert not [call for call in box.docker_calls() if call[:1] == ["rm"] or call[:2] == ["volume", "rm"]]
    assert box.lifecycle_calls() == []


def stack_settings(call: dict) -> dict[str, str]:
    """The settings of a lifecycle call, without the memory limit that each start reads from the host."""
    return {key: value for key, value in call["env"].items() if key != "APPSEC_REVIEW_EFFECTIVE_MEMORY_MAX_BYTES"}


def test_stack_restart_stops_then_starts_and_carries_the_running_settings_over(box: Sandbox) -> None:
    box.stack(settings={ops.TARGET_VARIABLE: "/opt/app/targets/demo", ops.RECORDING_VARIABLE: "record",
                        ops.OVERLAY_VARIABLE: ""})
    box.dagster.runs()
    result = box.run("stack-restart", "--no-probe")
    assert result.returncode == 0, result.stdout + result.stderr
    calls = box.lifecycle_calls()
    assert [call["argv"] for call in calls] == [["stop"], ["start"]]
    for call in calls:
        # The explicit empty overlay travels too: exported empty, it keeps .env's old overlay out.
        assert stack_settings(call) == {ops.TARGET_VARIABLE: "/opt/app/targets/demo",
                                        ops.RECORDING_VARIABLE: "record", ops.OVERLAY_VARIABLE: ""}
    assert "carried over from the running stack" in result.stdout


def test_stack_restart_applies_requested_settings_and_is_guarded(box: Sandbox) -> None:
    (box.repo / "test" / "acceptance" / "cap.toml").write_text("x = 1\n", encoding="utf-8")
    box.dagster.runs(run(UUID_ONE, "STARTED", app=APP_ID))
    assert box.run("stack-restart", "--target", "demo").returncode == 3
    assert box.lifecycle_calls() == []
    box.dagster.runs()
    result = box.run("stack-restart", "--no-probe", "--target", "demo", "--overlay", "cap.toml", "--recording", "record")
    assert result.returncode == 0, result.stdout + result.stderr
    assert stack_settings(box.lifecycle_calls()[-1]) == {
        ops.TARGET_VARIABLE: "/opt/app/targets/demo", ops.OVERLAY_VARIABLE: "/opt/app/test/acceptance/cap.toml",
        ops.RECORDING_VARIABLE: "record"}


def test_stack_restart_code_location_only_uses_reload(box: Sandbox) -> None:
    box.dagster.runs()
    assert box.run("stack-restart", "--code-location-only").returncode == 0
    assert [call["argv"] for call in box.lifecycle_calls()] == [["reload"]]


def test_stack_rebuild_builds_then_recreates_with_the_guard(box: Sandbox) -> None:
    box.dagster.runs(run(UUID_ONE, "QUEUED"))
    assert box.run("stack-rebuild").returncode == 3 and box.lifecycle_calls() == []
    box.dagster.runs()
    result = box.run("stack-rebuild", "--no-probe")
    assert result.returncode == 0
    assert [call["argv"] for call in box.lifecycle_calls()] == [["build"], ["start"]]


def test_stack_commands_never_call_compose_directly(box: Sandbox) -> None:
    box.dagster.runs()
    box.run("stack-restart", "--no-probe")
    box.run("stack-stop")
    assert not [call for call in box.docker_calls() if call[:1] == ["compose"]]


def test_stack_status_gives_the_one_screen_overview(box: Sandbox) -> None:
    box.dagster.runs(run(UUID_TWO, "STARTED", app="2026-10-21-0008"), run(UUID_ONE, "SUCCESS", app=APP_ID))
    result = box.run("stack-status")
    assert result.returncode == 0, result.stdout
    for text in ("postgres", "code-location", "compose.claude.yaml", ops.image_tag(), "2026-10-20T00:00:00",
                 "1 non-terminal run(s)", "2026-10-21-0008", "runs/", "test/tmp", "GiB free", "127.0.0.1"):
        assert text in result.stdout or text == "compose.claude.yaml" and ops.overlay_name() in result.stdout, text
    assert "hunter2-secret" not in result.stdout


def test_stack_status_exits_nonzero_when_the_stack_is_down(box: Sandbox) -> None:
    box.stack(running=False)
    box.dagster.script("OpsRuns", runs_data())
    assert box.run("stack-status").returncode == 1


def test_stack_logs_reads_one_service_through_docker_logs(box: Sandbox) -> None:
    result = box.run("stack-logs", "daemon", "--tail", "5")
    assert result.returncode == 0 and "log line from" in result.stdout
    logs = [call for call in box.docker_calls() if call[:1] == ["logs"]]
    assert len(logs) == 1 and logs[0][:3] == ["logs", "--tail", "5"]
    assert box.run("stack-logs", "--follow").returncode == 2


# -- review start ---------------------------------------------------------------------------------
@pytest.mark.parametrize("stop_policy", [False, True])
def test_review_start_launches_wave1_review_through_the_webserver(box: Sandbox, stop_policy: bool) -> None:
    box.dagster.runs()
    box.dagster.script("OpsRun", run_data(run("x", "STARTED", app="2026-10-21-0012")))
    result = box.run("review-start", "--id-wait", "2",
                     *(["--stop-on-first-error"] if stop_policy else []))
    assert result.returncode == 0, result.stdout + result.stderr
    launch = [call for call in box.docker_calls() if "launch" in call]
    assert len(launch) == 1
    argv = launch[0]
    assert argv[:4] == ["exec", WEBSERVER_ID, "dagster", "job"] and argv[4] == "launch"
    assert argv[argv.index("-j") + 1] == "wave1_review"
    assert argv[argv.index("-w") + 1] == "/opt/dagster/home/workspace.yaml" and argv[argv.index("-l") + 1] == "appsec_review"
    tags = json.loads(argv[argv.index("--tags") + 1])
    assert set(tags) == ({"appsec/submission_identity", "appsec/safety_identity", "dagster/max_retries"}
                         if stop_policy else {"appsec/submission_identity"}) | {
                             "appsec/profile", "appsec/overlay", "appsec/compiler_target"}
    assert tags["appsec/profile"] == "dev" and tags["appsec/overlay"] == "none"
    intent = review_run.read_submission(box.repo)
    assert intent["state"] == "SUBMITTED"
    assert tags["appsec/submission_identity"] == intent["identity_sha256"]
    dagster_id = argv[argv.index("--run-id") + 1]
    if stop_policy:
        from appsec_review.runtime import execution_safety as safety
        envelope = json.loads(argv[argv.index("--config-json") + 1])["execution"]["config"]["safety"]
        assert envelope["dagster_run_id"] == dagster_id
        assert envelope["submission"] == intent["identity"]
        assert tags["appsec/safety_identity"] == safety.identity(envelope)
        assert tags["dagster/max_retries"] == "0"
        assert "[switch]$StopOnFirstError" in (REPOSITORY / "scripts/review-start.ps1").read_text()
    else:
        assert "--config-json" not in argv
    assert f"dagster run id:      {dagster_id}" in result.stdout
    assert "application run id:  2026-10-21-0012" in result.stdout and f"/runs/{dagster_id}" in result.stdout
    assert box.dagster.calls("OpsRun")[0] == {"runId": dagster_id}


def test_review_start_passes_the_application_run_tag_to_resume_a_run(box: Sandbox) -> None:
    box.dagster.runs()
    (box.repo / "runs" / "2026-10-21-0003").mkdir()
    result = box.run("review-start", "--run-id", "2026-10-21-0003")
    assert result.returncode == 0
    argv = next(call for call in box.docker_calls() if "launch" in call)
    tags = json.loads(argv[argv.index("--tags") + 1])
    assert tags["appsec/application_run_id"] == "2026-10-21-0003"
    assert tags["appsec/submission_identity"] == review_run.read_submission(box.repo)["identity_sha256"]
    assert "application run id:  2026-10-21-0003" in result.stdout
    missing = box.run("review-start", "--run-id", "2026-10-21-0999")
    assert missing.returncode == 4
    assert box.run("review-start", "--run-id", "latest").returncode == 2


def _parent_preview(**more):
    import hashlib
    from reexecute_run import SCHEMA, canonical
    value = {
        "schema": SCHEMA, "application_run_id": APP_ID,
        "parent_run_id": UUID_ONE, "from_job": "job_security_tagging",
        "step_keys": ["security_tagging__begin", "security_tagging__finalize"],
        "retained_outputs": [{"step_key": "catalog__finalize", "output_name": "result",
                              "sha256": "e" * 64, "size_bytes": 12, "run_id": UUID_ONE}],
        "retained_step_count": 30,
        "retained_handoffs": {"job_catalog": "e" * 64}, "source_repair": None, **more,
    }
    return {**value, "sha256": hashlib.sha256(canonical(value)).hexdigest()}


def test_review_start_parent_reexecution_never_launches_the_full_graph(box: Sandbox) -> None:
    box.dagster.runs()
    (box.repo / "runs" / APP_ID).mkdir()
    box.state["exec"] = [
        {"match": '"action": "preview"', "stdout": json.dumps(_parent_preview())},
        {"match": '"action": "launch"', "stdout": "{}"},
        *box.state.get("exec", []),
    ]
    box.save()
    result = box.run("review-start", "--run-id", APP_ID, "--parent-run-id", UUID_ONE,
                     "--restart-from-job", "job_security_tagging")
    assert result.returncode == 0, result.stdout + result.stderr
    calls = [call for call in box.docker_calls() if call[:4] == ["exec", CODE_ID, "python", "-c"]]
    requests = [json.loads(call[-1]) for call in calls if '"action":' in call[-1]]
    assert [request["action"] for request in requests] == ["preview", "launch"]
    assert requests[-1]["plan"] == _parent_preview()
    assert not any("launch" in call for call in box.docker_calls())
    intent = review_run.read_submission(box.repo)
    assert intent["state"] == "SUBMITTED"
    assert intent["identity"]["parent_reexecution"]["plan_sha256"] == _parent_preview()["sha256"]
    assert requests[-1]["dagster_run_id"] == intent["dagster_run_id"]
    assert requests[-1]["tags"]["appsec/submission_identity"] == intent["identity_sha256"]
    assert "2 selected; 30 retained" in result.stdout


@pytest.mark.parametrize(("steps", "checked"), [
    (["security_tagging__begin", "security_tagging__finalize"], False),
    (["security_tagging__begin", "security_tagging__finalize", "program_reachability__default__query"], True),
], ids=["no-windows-job", "windows-job"])
def test_a_restart_needs_windows_codeql_only_for_jobs_that_use_it(box: Sandbox, steps, checked) -> None:
    box.dagster.runs()
    (box.repo / "runs" / APP_ID).mkdir()
    box.state["exec"] = [
        {"match": '"action": "preview"', "stdout": json.dumps(_parent_preview(step_keys=steps))},
        {"match": "appsec_review.codeql.windows_preflight", "rc": 1, "stderr": "294 GiB free, 300 needed"},
        *box.state.get("exec", []),
    ]
    box.save()
    result = box.run("review-start", "--run-id", APP_ID, "--parent-run-id", UUID_ONE,
                     "--restart-from-job", "job_security_tagging", "--dry-run")
    assert any("appsec_review.codeql.windows_preflight" in call for call in box.docker_calls()) is checked
    assert result.returncode == (3 if checked else 0), result.stdout + result.stderr
    assert ("Windows CodeQL is not ready" in result.stderr) is checked


def test_a_restart_of_a_first_error_run_gets_its_own_policy(box: Sandbox) -> None:
    from appsec_review.runtime import execution_safety as safety
    box.dagster.runs()
    configuration = box.repo / "runs" / APP_ID / "data/configuration"
    configuration.mkdir(parents=True)
    (configuration / "execution-safety.json").write_text("{}")
    plan = _parent_preview(continues_safety_policy="f" * 64)
    box.state["exec"] = [
        {"match": '"action": "preview"', "stdout": json.dumps(plan)},
        {"match": '"action": "launch"', "stdout": "{}"},
        *box.state.get("exec", []),
    ]
    box.save()
    whole_graph = box.run("review-start", "--run-id", APP_ID)
    assert whole_graph.returncode == 3 and "review-restart" in whole_graph.stderr
    result = box.run("review-start", "--run-id", APP_ID, "--parent-run-id", UUID_ONE,
                     "--restart-from-job", "job_security_tagging")
    assert result.returncode == 0, result.stdout + result.stderr
    requests = [json.loads(call[-1]) for call in box.docker_calls()
                if call[:4] == ["exec", CODE_ID, "python", "-c"] and '"action":' in call[-1]]
    launch, intent = requests[-1], review_run.read_submission(box.repo)
    assert launch["action"] == "launch" and safety.validate(launch["safety"]) == launch["safety"]
    assert launch["safety"]["dagster_run_id"] == launch["dagster_run_id"] == intent["dagster_run_id"]
    assert launch["safety"]["submission"] == intent["identity"]
    assert launch["tags"]["appsec/safety_identity"] == safety.identity(launch["safety"])
    assert launch["tags"]["dagster/max_retries"] == "0"


def test_parent_reexecution_preflight_refusal_does_not_record_or_submit(box: Sandbox) -> None:
    box.dagster.runs()
    (box.repo / "runs" / APP_ID).mkdir()
    box.state["exec"] = [
        {"match": '"action": "preview"', "rc": 1, "stderr": "retained parent output is unavailable"},
        *box.state.get("exec", []),
    ]
    box.save()
    result = box.run("review-start", "--run-id", APP_ID, "--parent-run-id", UUID_ONE,
                     "--restart-from-job", "job_security_tagging")
    assert result.returncode == 3
    assert "retained parent output is unavailable" in result.stderr
    assert review_run.read_submission(box.repo) is None
    assert not any('"action": "launch"' in " ".join(call) for call in box.docker_calls())


def test_parent_reexecution_rejects_invalid_retained_step_accounting(box: Sandbox) -> None:
    import hashlib
    from reexecute_run import canonical
    box.dagster.runs()
    (box.repo / "runs" / APP_ID).mkdir()
    plan = _parent_preview()
    plan["retained_step_count"] = -1
    plan["sha256"] = hashlib.sha256(canonical({key: value for key, value in plan.items() if key != "sha256"})).hexdigest()
    box.state["exec"] = [
        {"match": '"action": "preview"', "stdout": json.dumps(plan)}, *box.state.get("exec", [])]
    box.save()
    result = box.run("review-start", "--run-id", APP_ID, "--parent-run-id", UUID_ONE,
                     "--restart-from-job", "job_security_tagging")
    assert result.returncode == 3 and "no valid bounded plan" in result.stderr
    assert review_run.read_submission(box.repo) is None


@pytest.mark.parametrize("arguments", [
    ("--run-id", APP_ID, "--parent-run-id", UUID_ONE),
    ("--run-id", APP_ID, "--restart-from-job", "job_security_tagging"),
    ("--parent-run-id", UUID_ONE, "--restart-from-job", "job_security_tagging"),
], ids=["missing-boundary", "missing-parent", "missing-application"])
def test_parent_reexecution_requires_an_explicit_complete_selection(box: Sandbox, arguments) -> None:
    result = box.run("review-start", *arguments)
    assert result.returncode == 2
    assert "require each other and --run-id" in result.stderr
    assert box.docker_calls() == []
    assert review_run.read_submission(box.repo) is None


def test_review_start_refuses_when_a_run_is_active_unless_forced(box: Sandbox) -> None:
    box.dagster.runs(run(UUID_ONE, "STARTED", app=APP_ID))
    refused = box.run("review-start", "--id-wait", "1")
    assert refused.returncode == 3 and UUID_ONE in refused.stderr
    assert not [call for call in box.docker_calls() if "launch" in call]
    forced = box.run("review-start", "--force", "--id-wait", "1")
    assert forced.returncode == 0 and len([call for call in box.docker_calls() if "launch" in call]) == 1


def test_review_start_refuses_when_the_stack_is_down(box: Sandbox) -> None:
    box.stack(running=False)
    result = box.run("review-start")
    assert result.returncode == 3 and "stack-start" in result.stderr
    assert not [call for call in box.docker_calls() if "launch" in call]


def test_review_start_refuses_a_target_the_container_was_not_created_with(box: Sandbox) -> None:
    (box.repo / "targets" / "other").mkdir()
    box.stack(settings={ops.TARGET_VARIABLE: "/opt/app/targets/demo"})
    box.dagster.runs()
    result = box.run("review-start", "--target", "other")
    assert result.returncode == 3 and "stack-restart --target" in result.stderr and "/opt/app/targets/demo" in result.stderr
    assert box.run("review-start", "--target", "missing").returncode == 4
    accepted = box.run("review-start", "--target", "demo", "--id-wait", "1")
    assert accepted.returncode == 0 and "target:    /opt/app/targets/demo" in accepted.stdout
    container_path = box.run("review-start", "--target", "/opt/app/targets/demo", "--dry-run")
    assert container_path.returncode == 3 and "remains SUBMITTED" in container_path.stderr


def test_review_start_checks_recording_and_selects_the_overlay_per_run(box: Sandbox) -> None:
    (box.repo / "test" / "acceptance" / "cap.toml").write_text("x = 1\n", encoding="utf-8")
    box.stack(settings={ops.OVERLAY_VARIABLE: "/opt/app/test/acceptance/cap.toml", ops.RECORDING_VARIABLE: "record"})
    box.dagster.runs()
    default = box.run("review-start", "--recording", "record", "--dry-run")
    assert default.returncode == 0 and "overlay:   /opt/app/test/acceptance/cap.toml (container default)" in default.stdout
    mismatch = box.run("review-start", "--recording", "off", "--dry-run")
    assert mismatch.returncode == 3 and "APPSEC_REVIEW_MODEL_RECORDING=record" in mismatch.stderr
    dropped = box.run("review-start", "--overlay", "none", "--id-wait", "1")
    assert dropped.returncode == 0 and "overlay:   (none) (requested)" in dropped.stdout
    argv = next(call for call in box.docker_calls() if "launch" in call)
    assert json.loads(argv[argv.index("--tags") + 1])["appsec/overlay"] == "none"
    outside = box.base / "outside.toml"
    outside.write_text("x = 1\n", encoding="utf-8")
    assert box.run("review-start", "--overlay", str(outside), "--dry-run").returncode == 2


def test_review_start_dry_run_prints_the_launch_command_and_launches_nothing(box: Sandbox) -> None:
    box.dagster.runs()
    result = box.run("review-start", "--dry-run")
    assert result.returncode == 0 and "dagster job launch" in result.stdout and "dry run: nothing launched" in result.stdout
    assert not [call for call in box.docker_calls() if "launch" in call]
    assert not review_run.submission_directory(box.repo).exists()


def test_review_start_stops_on_a_moved_image_pin(box: Sandbox) -> None:
    box.state["images"]["img:p1"]["id"] = "sha256:moved"
    box.save()
    box.dagster.runs()
    result = box.run("review-start")
    assert result.returncode == 3 and "preflight failed" in result.stderr
    assert not [call for call in box.docker_calls() if "launch" in call]


# -- review start: the model login is probed before anything is recorded (T-078) --------------------
EXPIRED_LOGIN = {"match": "claude -p", "rc": 1,
                 "stderr": "API Error: 401 OAuth access token has expired sk-ant-oat01-ABCDEFGH_secret"}


def exec_calls(box: Sandbox) -> list[list[str]]:
    """The ``docker exec`` calls, without the check that Windows CodeQL is ready, which every start makes first."""
    return [call for call in box.docker_calls()
            if call[:1] == ["exec"] and "appsec_review.codeql.windows_preflight" not in call]


def test_review_start_probes_the_model_login_and_then_launches_as_before(box: Sandbox) -> None:
    box.dagster.runs()
    result = box.run("review-start", "--id-wait", "0")
    assert result.returncode == 0, result.stdout + result.stderr
    probe, launch = exec_calls(box)  # exactly the probe stack-start uses, then the one launch
    assert sum("appsec_review.codeql.windows_preflight" in call for call in box.docker_calls()) == 1
    assert probe[1:4] == [CODE_ID, "claude", "-p"]
    assert launch[1:5] == [WEBSERVER_ID, "dagster", "job", "launch"]
    assert "model probe    ok" in result.stdout
    assert result.stdout.index("model probe") < result.stdout.index("submission intent:")
    assert review_run.read_submission(box.repo)["state"] == "SUBMITTED"


@pytest.mark.parametrize("probe,reason", [
    (EXPIRED_LOGIN, "the Claude OAuth token looks expired or missing"),
    ({"match": "claude -p", "rc": 2, "stderr": "boom Bearer abc.def-ghi sk-ant-api03-ABCDEFGH_secret"}, "exit 2: boom"),
    ({"match": "claude -p", "rc": 0, "stdout": ""}, "exit 0"),
], ids=["expired-login", "other-failure", "empty-reply"])
def test_review_start_refuses_an_unanswered_model_probe_and_records_nothing(box: Sandbox, probe: dict,
                                                                             reason: str) -> None:
    box.stack(probe=probe)
    box.dagster.runs()
    result = box.run("review-start", "--id-wait", "0")
    assert result.returncode == 3, result.stdout + result.stderr
    assert "did not answer the probe" in result.stderr and reason in result.stderr
    assert 'claude -p "ok"' in result.stderr and "--no-probe" in result.stderr  # the documented remedy
    assert review_run.read_submission(box.repo) is None
    assert not (review_run.submission_directory(box.repo) / "active.json").exists()
    assert [call[2] for call in exec_calls(box)] == ["claude"]  # the probe only: Dagster was never called
    shown = result.stdout + result.stderr
    assert "sk-ant" not in shown and "abc.def-ghi" not in shown and "ABCDEFGH" not in shown


def test_review_start_probes_only_after_the_other_guards_passed(box: Sandbox) -> None:
    box.stack(probe=EXPIRED_LOGIN)
    box.dagster.runs(run(UUID_ONE, "STARTED", app=APP_ID))
    active = box.run("review-start")
    assert active.returncode == 3 and UUID_ONE in active.stderr
    box.dagster.runs()
    box.state["images"]["img:p1"]["id"] = "sha256:moved"
    box.save()
    moved = box.run("review-start")
    assert moved.returncode == 3 and "preflight failed" in moved.stderr
    assert exec_calls(box) == []  # a launch another guard refuses never calls the model


def test_review_start_no_probe_skips_the_model_probe(box: Sandbox) -> None:
    box.stack(probe=EXPIRED_LOGIN)
    box.dagster.runs()
    result = box.run("review-start", "--no-probe", "--id-wait", "0")
    assert result.returncode == 0, result.stdout + result.stderr
    assert [call[2] for call in exec_calls(box)] == ["dagster"]
    assert "not probed (--no-probe)" in result.stdout
    assert "[switch]$NoProbe" in (REPOSITORY / "scripts/review-start.ps1").read_text(encoding="utf-8")


def test_review_start_dry_run_never_calls_the_model(box: Sandbox) -> None:
    box.stack(probe=EXPIRED_LOGIN)
    box.dagster.runs()
    result = box.run("review-start", "--dry-run")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "not probed in a dry run" in result.stdout and "dry run: nothing launched" in result.stdout
    assert exec_calls(box) == []
    assert not review_run.submission_directory(box.repo).exists()


def test_review_start_probes_the_selected_profiles_provider(box: Sandbox) -> None:
    box.stack(settings={ops.PROFILE_VARIABLE: "copilot-dev"},
              probe={"match": "copilot_sdk", "rc": 1, "stderr": "CopilotAuthError: not signed in"})
    box.dagster.runs()
    result = box.run("review-start", "--profile", "copilot-prod", "--id-wait", "0")
    assert result.returncode == 3, result.stdout + result.stderr
    assert "profile copilot-prod did not answer the probe" in result.stderr and "CopilotAuthError" in result.stderr
    assert "model-profiles.md" in result.stderr
    assert [call[2] for call in exec_calls(box)] == ["python"]  # the Copilot catalog check, never `claude`
    assert review_run.read_submission(box.repo) is None


def test_review_run_submit_runs_the_same_probe_and_honours_no_probe(box: Sandbox) -> None:
    box.stack(probe=EXPIRED_LOGIN)
    box.dagster.runs()
    box.dagster.script("ReviewRun", run_data(run(UUID_ONE, "STARTED")))
    command = [sys.executable, str(box.deploy / "bin" / "review_run.py"), "submit", "--run-id", UUID_ONE,
               "--url", box.dagster.url]
    refused = subprocess.run(command, env=box.environment(), capture_output=True, text=True, timeout=30, check=False)
    assert refused.returncode == 3 and "did not answer the probe" in refused.stderr
    assert review_run.read_submission(box.repo) is None
    assert [call[2] for call in exec_calls(box)] == ["claude"]
    skipped = subprocess.run([*command, "--no-probe"], env=box.environment(), capture_output=True, text=True,
                             timeout=30, check=False)
    assert skipped.returncode == 0, skipped.stdout + skipped.stderr
    assert review_run.read_submission(box.repo)["dagster_run_id"] == UUID_ONE
    assert [call[2] for call in exec_calls(box)] == ["claude", "dagster"]


@pytest.mark.parametrize("stop_policy", [False, True])
def test_single_submission_concurrent_invocations_launch_once(box: Sandbox, stop_policy: bool) -> None:
    box.dagster.runs()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: box.run("review-start", "--id-wait", "0",
            *(["--stop-on-first-error"] if stop_policy else [])), range(2)))
    assert sorted(result.returncode for result in results) == [0, 3]
    assert len([call for call in box.docker_calls() if "launch" in call]) == 1
    record = review_run.read_submission(box.repo)
    assert record["state"] == "SUBMITTED"
    assert record["identity"]["source_commit"] == "1" * 40
    assert record["identity"]["target_commit"] == "1" * 40
    assert record["identity"]["configuration"]["base_sha256"]


@pytest.mark.parametrize("stop_policy", [False, True])
def test_single_submission_lost_response_retains_intent(box: Sandbox, stop_policy: bool) -> None:
    box.dagster.runs()
    box.stack(probe={"match": "dagster job launch", "rc": 1, "stderr": "connection lost after submission"})
    box.state["exec"].insert(0, {"match": "claude -p", "stdout": "ok\n"})  # the model answers; the launch is lost
    box.save()
    flags = ["--stop-on-first-error"] if stop_policy else []
    result = box.run("review-start", "--id-wait", "0", *flags)
    assert result.returncode == 1 and "UNCERTAIN" in result.stderr
    record = review_run.read_submission(box.repo)
    assert record["state"] == "UNCERTAIN"
    again = box.run("review-start", "--force", "--id-wait", "0", *flags)
    assert again.returncode == 3 and record["dagster_run_id"] in again.stderr
    assert review_run.read_submission(box.repo) == record
    assert len([call for call in box.docker_calls() if "launch" in call]) == 1


def test_single_submission_preflight_failure_does_not_launch(box: Sandbox) -> None:
    box.dagster.runs()
    box.state["images"]["img:p1"]["id"] = "sha256:moved"
    box.save()
    result = box.run("review-start", "--id-wait", "0")
    assert result.returncode == 3 and "preflight failed" in result.stderr
    assert review_run.read_submission(box.repo) is None
    assert not [call for call in box.docker_calls() if "launch" in call]


@pytest.mark.parametrize("changed", ["source", "target", "configuration", "image"])
def test_single_submission_identity_mismatch_refuses(box: Sandbox, changed: str) -> None:
    box.dagster.runs()
    assert box.run("review-start", "--id-wait", "0").returncode == 0
    record = review_run.read_submission(box.repo)
    extra = {}
    if changed == "source":
        extra["FAKE_GIT_HEAD"] = "3" * 40
    elif changed == "target":
        box.stack(settings={ops.TARGET_VARIABLE: "/opt/app/targets/demo"})
    elif changed == "configuration":
        with (box.repo / "appsec-review.toml").open("a", encoding="utf-8") as stream:
            stream.write("\n# changed configuration\n")
    else:
        for item in box.state["containers"]:
            item["Image"] = "sha256:" + "4" * 64
        box.state_file.write_text(json.dumps(box.state), encoding="utf-8")
    result = box.run("review-start", "--id-wait", "0", extra=extra)
    assert result.returncode == 3 and "identity mismatch" in result.stderr
    assert review_run.read_submission(box.repo) == record
    assert len([call for call in box.docker_calls() if "launch" in call]) == 1


def test_single_submission_helper_cannot_bypass_guard(box: Sandbox) -> None:
    box.dagster.runs()
    assert box.run("review-start", "--id-wait", "0").returncode == 0
    result = subprocess.run(
        [sys.executable, str(box.deploy / "bin" / "review_run.py"), "submit",
         "--run-id", UUID_TWO, "--url", box.dagster.url],
        env=box.environment(), capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 3 and "remains SUBMITTED" in result.stderr
    assert len([call for call in box.docker_calls() if "launch" in call]) == 1


def test_single_submission_helper_binds_explicit_uuid(box: Sandbox) -> None:
    box.dagster.runs()
    box.dagster.script("ReviewRun", run_data(run(UUID_ONE, "STARTED")))
    result = subprocess.run(
        [sys.executable, str(box.deploy / "bin" / "review_run.py"), "submit",
         "--run-id", UUID_ONE, "--url", box.dagster.url],
        env=box.environment(), capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    record = review_run.read_submission(box.repo)
    assert record["dagster_run_id"] == UUID_ONE and record["state"] == "SUBMITTED"
    assert len([call for call in box.docker_calls() if "launch" in call]) == 1


def test_single_submission_explicit_terminal_reconciliation_does_not_launch(box: Sandbox) -> None:
    box.dagster.runs()
    assert box.run("review-start", "--id-wait", "0").returncode == 0
    record = review_run.read_submission(box.repo)
    item = run(record["dagster_run_id"], "FAILURE")
    item["tags"].append({"key": "appsec/submission_identity", "value": record["identity_sha256"]})
    box.dagster.script("ReviewRun", run_data(item))
    result = subprocess.run(
        [sys.executable, str(box.deploy / "bin" / "review_run.py"), "reconcile",
         "--run-id", record["dagster_run_id"], "--url", box.dagster.url],
        env=box.environment(), capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert review_run.read_submission(box.repo)["state"] == "RECONCILED"
    assert len([call for call in box.docker_calls() if "launch" in call]) == 1
    assert box.run("review-start", "--id-wait", "0").returncode == 0
    archived = review_run.submission_directory(box.repo) / f"{record['dagster_run_id']}.json"
    assert json.loads(archived.read_text())["terminal_status"] == "FAILURE"
    assert len([call for call in box.docker_calls() if "launch" in call]) == 2


@pytest.mark.parametrize("status,matching", [("STARTED", True), ("FAILURE", False)])
def test_single_submission_unconfirmed_reconciliation_retains_intent(
        box: Sandbox, status: str, matching: bool) -> None:
    box.dagster.runs()
    assert box.run("review-start", "--id-wait", "0").returncode == 0
    record = review_run.read_submission(box.repo)
    item = run(record["dagster_run_id"], status)
    if matching:
        item["tags"].append({"key": "appsec/submission_identity", "value": record["identity_sha256"]})
    box.dagster.script("ReviewRun", run_data(item))
    result = subprocess.run(
        [sys.executable, str(box.deploy / "bin" / "review_run.py"), "reconcile",
         "--run-id", record["dagster_run_id"], "--url", box.dagster.url],
        env=box.environment(), capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 1 and "intent retained" in result.stderr
    assert review_run.read_submission(box.repo) == record


def test_single_submission_dirty_checkout_refuses_without_intent(box: Sandbox) -> None:
    box.dagster.runs()
    result = box.run("review-start", "--id-wait", "0", extra={"FAKE_GIT_STATUS": " M source.c"})
    assert result.returncode == 3 and "clean target" in result.stderr
    assert review_run.read_submission(box.repo) is None
    assert not [call for call in box.docker_calls() if "launch" in call]


# -- review watch / status ------------------------------------------------------------------------
T0 = 1_700_000_000.0


def watch_script(dagster: FakeDagster) -> None:
    first = [step("model_connectivity__begin", "SUCCESS", T0 + 1, T0 + 2)]
    second = first + [step("target_catalog__begin", "IN_PROGRESS", T0 + 120)]
    third = second + [step("target_catalog__scan", "FAILURE", T0 + 150, T0 + 160),
                      step("source_history__begin", "SUCCESS", T0 + 180, T0 + 181)]
    dagster.runs(run(UUID_ONE, "STARTED", app=APP_ID, start=T0))
    dagster.script("OpsRun", run_data(run(UUID_ONE, "STARTED", app=APP_ID, start=T0, steps=first)),
                   run_data(run(UUID_ONE, "STARTED", app=APP_ID, start=T0, steps=second)),
                   run_data(run(UUID_ONE, "STARTED", app=APP_ID, start=T0, steps=second)),
                   run_data(run(UUID_ONE, "FAILURE", app=APP_ID, start=T0, end=T0 + 300, steps=third)))
    dagster.script("OpsPlan", plan_data("model_connectivity", "target_catalog", "source_history"))


def test_review_watch_prints_one_line_per_new_job_and_the_final_status(box: Sandbox) -> None:
    watch_script(box.dagster)
    result = box.run("review-watch", "--interval", "0.05")
    lines = result.stdout.splitlines()
    started = [line for line in lines if line.startswith("[")]
    assert [line.split("started ")[1] for line in started] == [
        "model_connectivity (1/3 jobs)", "target_catalog (2/3 jobs)", "source_history (3/3 jobs)"]
    assert "[   2.0 min] started target_catalog" in result.stdout
    assert [line for line in lines if line.startswith("FAILED step")] == ["FAILED step target_catalog__scan"]
    assert lines[-1].startswith("FINAL FAILURE after 5.0 min, 3/3 jobs started") and APP_ID in lines[-1]
    assert result.returncode == 1


def test_review_watch_exits_zero_on_success_and_accepts_an_application_run_id(box: Sandbox) -> None:
    box.dagster.runs(run(UUID_ONE, "SUCCESS", app=APP_ID, start=T0))
    box.dagster.script("OpsRun", run_data(run(UUID_ONE, "SUCCESS", app=APP_ID, start=T0, end=T0 + 60,
                                              steps=[step("a__begin", "SUCCESS", T0 + 1, T0 + 5)])))
    box.dagster.script("OpsPlan", plan_data("a"))
    result = box.run("review-watch", "--run", APP_ID)
    assert result.returncode == 0 and result.stdout.splitlines()[-1].startswith("FINAL SUCCESS")
    assert result.stdout.count("started a") == 1


def test_review_watch_once_prints_a_snapshot(box: Sandbox) -> None:
    watch_script(box.dagster)
    result = box.run("review-watch", "--once")
    assert result.returncode == 0
    assert result.stdout.count("started ") == 1 and "status STARTED" in result.stdout
    assert len(box.dagster.calls("OpsRun")) == 1


def test_review_watch_gives_up_when_dagster_stays_unreachable(box: Sandbox) -> None:
    result = box.run("review-watch", "--run", UUID_ONE, "--interval", "0.01", extra={"APPSEC_DAGSTER_URL": "http://127.0.0.1:9/graphql"})
    assert result.returncode in {1, 3, 4} and "unreachable" in result.stdout + result.stderr


def test_review_status_lists_runs_and_the_active_runs_steps(box: Sandbox) -> None:
    active = run(UUID_ONE, "STARTED", app=APP_ID, start=T0, steps=[
        step("a__begin", "SUCCESS", T0 + 1, T0 + 2), step("a__finalize", "SUCCESS", T0 + 3, T0 + 4),
        step("b__begin", "SUCCESS", T0 + 5, T0 + 6), step("b__unit", "IN_PROGRESS", T0 + 7)])
    box.dagster.runs(active, run(UUID_TWO, "FAILURE", start=T0 - 100, end=T0 - 50))
    box.dagster.script("OpsRun", run_data(active))
    box.dagster.script("OpsPlan", plan_data("a", "b", "c"))
    result = box.run("review-status", "--limit", "5")
    assert result.returncode == 0
    assert "STARTED" in result.stdout and "FAILURE" in result.stdout and APP_ID in result.stdout
    assert f"active {UUID_ONE}: 2/3 jobs started, 1 finished; current steps: b__unit" in result.stdout


# -- review stop ----------------------------------------------------------------------------------
def stop_script(dagster: FakeDagster, *active: dict) -> None:
    dagster.runs(*active)
    finished = [{**item, "status": "CANCELED"} for item in active]
    dagster.script("RecoveryRuns", runs_data(*active), runs_data(*finished))
    dagster.script("RecoverRun", {"terminateRun": {"__typename": "TerminateRunSuccess"}})


def evidence(box: Sandbox) -> dict:
    files = sorted((box.repo / "runs" / "metadata" / "dagster-recovery").glob("*.json"))
    assert len(files) == 1
    return json.loads(files[0].read_text(encoding="utf-8"))


def test_review_stop_ends_the_single_active_run_with_the_safe_policy(box: Sandbox) -> None:
    one = run(UUID_ONE, "STARTED", app=APP_ID)
    stop_script(box.dagster, one)
    box.dagster.routes["OpsRuns"] = [runs_data(one, run(UUID_TWO, "SUCCESS"))]
    result = box.run("review-stop")
    assert result.returncode == 0, result.stdout + result.stderr
    assert box.dagster.calls("RecoverRun") == [{"runId": UUID_ONE, "policy": "SAFE_TERMINATE"}]
    report = evidence(box)
    assert report["policy"] == "SAFE_TERMINATE" and report["runs"][0]["finalStatus"] == "CANCELED"
    assert report["reason"].startswith("operator review-stop")


def test_review_stop_now_uses_the_immediate_policy_and_a_reason(box: Sandbox) -> None:
    one = run(UUID_ONE, "STARTED", app=APP_ID)
    stop_script(box.dagster, one)
    result = box.run("review-stop", "--now", "--reason", "owner asked")
    assert result.returncode == 0
    assert box.dagster.calls("RecoverRun")[0]["policy"] == "MARK_AS_CANCELED_IMMEDIATELY"
    assert evidence(box)["reason"] == "owner asked"


def test_review_stop_needs_yes_for_more_than_one_run(box: Sandbox) -> None:
    runs = [run(UUID_ONE, "STARTED", app=APP_ID), run(UUID_TWO, "QUEUED")]
    stop_script(box.dagster, *runs)
    refused = box.run("review-stop")
    assert refused.returncode == 3 and "--yes" in refused.stderr and UUID_TWO in refused.stdout
    assert box.dagster.calls("RecoverRun") == []
    confirmed = box.run("review-stop", "--yes")
    assert confirmed.returncode == 0
    assert sorted(call["runId"] for call in box.dagster.calls("RecoverRun")) == [UUID_ONE, UUID_TWO]


def test_review_stop_with_nothing_active_is_a_no_op(box: Sandbox) -> None:
    box.dagster.runs(run(UUID_ONE, "SUCCESS"))
    result = box.run("review-stop")
    assert result.returncode == 0 and "nothing to stop" in result.stdout and box.dagster.calls("RecoverRun") == []


def test_review_stop_dry_run_terminates_nothing(box: Sandbox) -> None:
    stop_script(box.dagster, run(UUID_ONE, "STARTED"))
    result = box.run("review-stop", "--dry-run")
    assert result.returncode == 0 and "recover_runs.py" in result.stdout and box.dagster.calls("RecoverRun") == []


def test_review_stop_id_resolves_an_application_run_id(box: Sandbox) -> None:
    other = run(UUID_TWO, "STARTED", app="2026-10-21-0009")
    target = run(UUID_ONE, "STARTED", app=APP_ID)
    stop_script(box.dagster, target, other)
    result = box.run("review-stop-id", APP_ID)
    assert result.returncode == 0, result.stdout + result.stderr
    assert box.dagster.calls("RecoverRun") == [{"runId": UUID_ONE, "policy": "SAFE_TERMINATE"}]


def test_review_stop_id_accepts_a_dagster_run_id_and_now(box: Sandbox) -> None:
    one = run(UUID_ONE, "STARTED", app=APP_ID)
    stop_script(box.dagster, one)
    box.dagster.script("OpsRun", run_data(one))
    result = box.run("review-stop-id", UUID_ONE, "--now")
    assert result.returncode == 0
    assert box.dagster.calls("RecoverRun") == [{"runId": UUID_ONE, "policy": "MARK_AS_CANCELED_IMMEDIATELY"}]


def test_review_stop_id_refuses_a_terminal_run_and_reports_unknown_ids(box: Sandbox) -> None:
    done = run(UUID_ONE, "SUCCESS", app=APP_ID)
    box.dagster.runs(done)
    box.dagster.script("OpsRun", run_data(done))
    terminal = box.run("review-stop-id", APP_ID)
    assert terminal.returncode == 3 and "already terminal (SUCCESS)" in terminal.stderr
    assert box.run("review-stop-id", UUID_ONE).returncode == 3
    missing = box.run("review-stop-id", "2026-01-01-0001")
    assert missing.returncode == 4 and "no Dagster run belongs to application run 2026-01-01-0001" in missing.stderr
    box.dagster.script("OpsRun", {"runOrError": {"__typename": "RunNotFoundError", "message": "Run does not exist"}})
    assert box.run("review-stop-id", UUID_TWO).returncode == 4
    assert box.dagster.calls("RecoverRun") == []


def test_review_stop_id_needs_yes_when_an_application_run_has_several_active_runs(box: Sandbox) -> None:
    stop_script(box.dagster, run(UUID_ONE, "STARTED", app=APP_ID), run(UUID_TWO, "STARTED", app=APP_ID))
    assert box.run("review-stop-id", APP_ID).returncode == 3
    assert box.run("review-stop-id", APP_ID, "--yes").returncode == 0
    assert len(box.dagster.calls("RecoverRun")) == 2


# -- review recover: the existing steps in order, stopping at the first refusal (T-079) -------------
RECOVER_ID = "2026-11-11-0001"
PLAN_SHA = "5" * 64
PLAN_FILE = f"runs/metadata/review-recover/{RECOVER_ID}/repair-plan-{PLAN_SHA}.json"
STEP_MARKS = (("verify-stops", "verify-stops"), ("plan-repair", "plan-repair"), ("admit-repair", "admit-repair"),
              ("model-probe", "claude -p"), ("launch", "dagster job launch"))


def recover_plan(**changes) -> dict:
    from appsec_review.runtime.repair import PLAN_SCHEMA
    return {"schema": PLAN_SCHEMA, "run_id": RECOVER_ID, "plan_sha256": PLAN_SHA,
            "release_sha256": "9" * 64, "admissible": True, "refusals": [], "decisions": [
                {"job_id": "job_model_connectivity", "action": "RUN", "reasons": ["live gate always executes"],
                 "handoff_sha256": None},
                {"job_id": "job_review_intake", "action": "REUSE", "reasons": [], "handoff_sha256": "a" * 64},
                {"job_id": "job_target_catalog", "action": "INVALIDATE", "reasons": ["previous attempt failed"],
                 "handoff_sha256": None}], **changes}


def exec_rule(box: Sandbox, match: str, **rule) -> None:
    box.state["exec"] = [{"match": match, **rule} if item["match"] == match else item for item in box.state["exec"]]
    box.save()


def recoverable(box: Sandbox, *, status: str = "FAILURE", state: str | None = "SUBMITTED", accepted: bool = True,
                submitted: str = UUID_ONE) -> dict:
    """A failed application run as review-start leaves it: one Dagster dispatch, its claim and its intent."""
    jobs = box.repo / "runs" / RECOVER_ID / "data" / "jobs"
    claim = jobs / "job_target_catalog" / "attempts" / "attempt_0001" / "claim.json"
    claim.parent.mkdir(parents=True)
    claim.write_text(json.dumps({"run_id": RECOVER_ID, "orchestration": {"system": "dagster", "run_id": UUID_ONE}}),
                     encoding="utf-8")
    if accepted:
        (jobs / "job_review_intake").mkdir()
        (jobs / "job_review_intake" / "latest.json").write_text(json.dumps({"handoff_sha256": "a" * 64}),
                                                                 encoding="utf-8")
    identity = {"url": box.dagster.url, "application_run_id": None, "configuration": {}}
    record = {"schema": review_run.SUBMISSION_SCHEMA, "dagster_run_id": submitted, "identity": identity,
              "identity_sha256": review_run.submission_identity_sha256(identity), "state": state,
              "created_at": "2026-11-11T00:00:00+00:00"}
    if state:
        review_run.write_submission(box.repo, record)
    item = run(UUID_ONE, status, app=RECOVER_ID)
    item["tags"].append({"key": "appsec/submission_identity", "value": record["identity_sha256"]})
    box.dagster.runs(item)
    box.dagster.script("ReviewRun", run_data(item))
    box.state["exec"] = [
        {"match": "verify-stops", "stdout": json.dumps({"run_id": RECOVER_ID, "refusals": [],
                                                        "verified_dispatches": [UUID_ONE]})},
        {"match": "plan-repair", "stdout": json.dumps(recover_plan(), indent=2) + "\n"},
        {"match": "admit-repair", "stdout": "{}\n"}, *box.state["exec"]]
    box.save()
    return record


def recover_steps(box: Sandbox) -> list[str]:
    """The container boundary calls a recovery made, in order."""
    return [next(name for name, mark in STEP_MARKS if mark in " ".join(call)) for call in exec_calls(box)]


def intent_state(box: Sandbox) -> str:
    return review_run.read_submission(box.repo)["state"]


def test_review_recover_runs_the_existing_steps_in_their_documented_order(box: Sandbox) -> None:
    import stepwise_rewind

    recoverable(box)
    result = box.run("review-recover", RECOVER_ID, "--yes", "--id-wait", "0")
    assert result.returncode == 0, result.stdout + result.stderr
    assert recover_steps(box) == ["verify-stops", "plan-repair", "admit-repair", "model-probe", "launch"]
    # Dagster: this run's dispatches, the active-run guard, the reconcile, then the resume's own guard.
    assert [name for name, _ in box.dagster.requests] == ["OpsRuns", "OpsRuns", "ReviewRun", "OpsRuns"]
    assert box.dagster.calls("ReviewRun") == [{"runId": UUID_ONE}]
    verify, plan, admit, _probe, launch = exec_calls(box)
    # Exactly the probe `stepwise.py recover` sends, for every recorded dispatch, inside the code location.
    assert verify == ["exec", CODE_ID, "python", "-c", stepwise_rewind.RUNTIME_PROBE, RECOVER_ID,
                      json.dumps([UUID_ONE]), "verify-stops"]
    assert plan == ["exec", CODE_ID, "python", "-m", "appsec_review", "plan-repair", "--run-id", RECOVER_ID,
                    "--target", "/opt/app/targets/appsec-multi-vuln"]
    assert admit == ["exec", CODE_ID, "python", "-m", "appsec_review", "admit-repair", "--run-id", RECOVER_ID,
                     "--target", "/opt/app/targets/appsec-multi-vuln", "--plan", f"/opt/app/{PLAN_FILE}"]
    # Admission is handed exactly the plan that was printed.
    assert (box.repo / PLAN_FILE).read_text(encoding="utf-8") == json.dumps(recover_plan(), indent=2) + "\n"
    tags = json.loads(launch[launch.index("--tags") + 1])
    assert launch[1] == WEBSERVER_ID and tags["appsec/application_run_id"] == RECOVER_ID
    archived = json.loads((review_run.submission_directory(box.repo) / f"{UUID_ONE}.json").read_text(encoding="utf-8"))
    assert archived["state"] == "RECONCILED" and archived["terminal_status"] == "FAILURE"
    assert intent_state(box) == "SUBMITTED" and review_run.read_submission(box.repo)["dagster_run_id"] != UUID_ONE
    order = [result.stdout.index(text) for text in (
        "step 1/5", "step 2/5", "reconciled_dagster_run_id", "step 3/5", f"verified stopped: {UUID_ONE}", "step 4/5",
        f"repair plan {PLAN_SHA}", "reused (1): job_review_intake", "re-run (2):",
        "job_model_connectivity  RUN  live gate always executes",
        "job_target_catalog  INVALIDATE  previous attempt failed", "refusals (0): none", "step 5/5",
        "confirmed by --yes", f"admitted repair plan {PLAN_SHA}", "dagster run id:")]
    assert order == sorted(order)
    assert box.lifecycle_calls() == []  # recovery never rebuilds, restarts or reloads the stack


@pytest.mark.parametrize("answer,flags", [("n\n", []), ("", []), ("", ["--force"])],
                         ids=["answered-no", "no-answer", "force-is-not-yes"])
def test_review_recover_declined_confirmation_admits_and_resumes_nothing(box: Sandbox, answer: str,
                                                                          flags: list[str]) -> None:
    recoverable(box)
    result = box.run("review-recover", RECOVER_ID, *flags, stdin=answer)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "declined: nothing was admitted and nothing was resumed" in result.stderr
    assert f"Admit repair plan {PLAN_SHA[:12]} and resume {RECOVER_ID}? [y/N]" in result.stdout
    assert recover_steps(box) == ["verify-stops", "plan-repair"]
    assert (box.repo / PLAN_FILE).is_file()  # kept for inspection
    assert review_run.read_submission(box.repo)["dagster_run_id"] == UUID_ONE  # no new submission


def test_review_recover_asks_once_and_proceeds_on_yes(box: Sandbox) -> None:
    recoverable(box)
    result = box.run("review-recover", RECOVER_ID, "--id-wait", "0", stdin="y\n")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.count("[y/N]") == 1
    assert recover_steps(box) == ["verify-stops", "plan-repair", "admit-repair", "model-probe", "launch"]


def test_review_recover_refuses_a_non_terminal_dispatch_even_with_force(box: Sandbox) -> None:
    recoverable(box, status="STARTED")
    for flags in ([], ["--force", "--yes"]):
        result = box.run("review-recover", RECOVER_ID, *flags)
        assert result.returncode == 3, result.stdout + result.stderr
        assert f"{UUID_ONE} STARTED" in result.stderr and "--force does not override this" in result.stderr
    assert exec_calls(box) == [] and box.dagster.calls("ReviewRun") == []
    assert intent_state(box) == "SUBMITTED"


def test_review_recover_respects_the_active_run_guard_for_other_reviews(box: Sandbox) -> None:
    recoverable(box)
    box.dagster.runs(*box.dagster.routes["OpsRuns"][0]["runsOrError"]["results"],
                     run(UUID_TWO, "STARTED", app="2026-11-11-0002"))
    refused = box.run("review-recover", RECOVER_ID, "--yes")
    assert refused.returncode == 3 and UUID_TWO in refused.stderr and "recover a review" in refused.stderr
    assert exec_calls(box) == [] and box.dagster.calls("ReviewRun") == [] and intent_state(box) == "SUBMITTED"
    forced = box.run("review-recover", RECOVER_ID, "--yes", "--force", "--id-wait", "0")
    assert forced.returncode == 0, forced.stdout + forced.stderr
    assert recover_steps(box)[-1] == "launch" and "warning" in forced.stdout


@pytest.mark.parametrize("case,reason", [
    ("identity", "reconcile refused: submission is not a confirmed terminal run with matching identity; intent retained"),
    ("uncertain", "is UNCERTAIN"),
    ("foreign", f"submission {UUID_TWO} remains SUBMITTED and is not a dispatch of {RECOVER_ID}"),
], ids=["identity-mismatch", "uncertain-intent", "another-runs-intent"])
def test_review_recover_stops_at_an_unreconcilable_submission(box: Sandbox, case: str, reason: str) -> None:
    record = recoverable(box, state="UNCERTAIN" if case == "uncertain" else "SUBMITTED",
                         submitted=UUID_TWO if case == "foreign" else UUID_ONE)
    if case == "identity":
        box.dagster.script("ReviewRun", run_data(run(UUID_ONE, "FAILURE", app=RECOVER_ID)))
    result = box.run("review-recover", RECOVER_ID, "--yes", "--force")
    assert result.returncode == 3, result.stdout + result.stderr
    assert reason in result.stderr
    assert exec_calls(box) == []  # no stop verification, plan, admission or launch after the refusal
    assert review_run.read_submission(box.repo) == record  # an unreconciled submission still blocks a launch
    assert len(box.dagster.calls("ReviewRun")) == (1 if case == "identity" else 0)


@pytest.mark.parametrize("rule,reason", [
    ({"stdout": json.dumps({"run_id": RECOVER_ID, "verified_dispatches": [],
                            "refusals": [f"dispatch {UUID_ONE} worker stop is uncertain: RUNNING"]})},
     f"recovery requires verified stopped execution: dispatch {UUID_ONE} worker stop is uncertain: RUNNING"),
    ({"rc": 1, "stderr": "ValueError: Dagster code server did not answer; worker stop cannot be verified"},
     "stop verification refused (exit 1): ValueError: Dagster code server did not answer"),
    ({"stdout": json.dumps({"run_id": RECOVER_ID, "verified_dispatches": [], "refusals": []})},
     f"stop verification did not cover dispatch(es) {UUID_ONE}"),
    ({"stdout": json.dumps({"run_id": "2026-11-11-0009", "verified_dispatches": [UUID_ONE], "refusals": []})},
     "returned no usable result"),
], ids=["live-worker", "probe-error", "dispatch-not-covered", "another-run"])
def test_review_recover_stops_when_a_worker_stop_is_not_verified(box: Sandbox, rule: dict, reason: str) -> None:
    recoverable(box)
    exec_rule(box, "verify-stops", **rule)
    result = box.run("review-recover", RECOVER_ID, "--yes")
    assert result.returncode == 3, result.stdout + result.stderr
    assert reason in result.stderr
    assert recover_steps(box) == ["verify-stops"]  # a failed step is not proof: no plan, admission or launch
    assert not (box.repo / PLAN_FILE).exists()


@pytest.mark.parametrize("rule,reason", [
    ({"rc": 2, "stdout": json.dumps(recover_plan(
        admissible=False, refusals=["Dagster dispatch stop requires verify-repair-stop, not just a failed step"]))},
     "the repair plan is not admissible"),
    ({"rc": 1, "stderr": "ValueError: unsupported implementation binding"},
     "plan-repair refused (exit 1): ValueError: unsupported implementation binding"),
    ({"stdout": json.dumps(recover_plan(run_id="2026-11-11-0009"))}, "plan-repair refused (exit 0)"),
    ({"stdout": json.dumps(recover_plan(schema="appsec-review/repair-plan/1"))}, "plan-repair refused (exit 0)"),
], ids=["plan-refusals", "plan-error", "another-runs-plan", "old-plan-schema"])
def test_review_recover_stops_at_a_plan_that_cannot_be_admitted(box: Sandbox, rule: dict, reason: str) -> None:
    recoverable(box)
    exec_rule(box, "plan-repair", **rule)
    result = box.run("review-recover", RECOVER_ID, "--yes")
    assert result.returncode == 3, result.stdout + result.stderr
    assert reason in result.stderr and "[y/N]" not in result.stdout
    assert recover_steps(box) == ["verify-stops", "plan-repair"]
    if "refusals" in reason or "admissible" in reason:
        assert "refusals (1):" in result.stdout
        assert "Dagster dispatch stop requires verify-repair-stop, not just a failed step" in result.stdout


def test_review_recover_stops_when_admission_refuses_the_plan(box: Sandbox) -> None:
    recoverable(box)
    exec_rule(box, "admit-repair", rc=1, stderr="ValueError: repair plan changed; inspect a fresh plan before admission")
    result = box.run("review-recover", RECOVER_ID, "--yes")
    assert result.returncode == 3, result.stdout + result.stderr
    assert "admit-repair refused (exit 1)" in result.stderr and "repair plan changed" in result.stderr
    assert "nothing was resumed" in result.stderr
    assert recover_steps(box) == ["verify-stops", "plan-repair", "admit-repair"]


def test_review_recover_resume_keeps_every_launch_guard(box: Sandbox) -> None:
    recoverable(box)
    exec_rule(box, "claude -p", **{key: value for key, value in EXPIRED_LOGIN.items() if key != "match"})
    result = box.run("review-recover", RECOVER_ID, "--yes")
    assert result.returncode == 3, result.stdout + result.stderr
    assert "did not answer the probe" in result.stderr
    assert recover_steps(box) == ["verify-stops", "plan-repair", "admit-repair", "model-probe"]
    assert intent_state(box) == "RECONCILED"  # no new submission was recorded


def test_review_recover_dry_run_prints_the_ordered_commands_and_executes_none(box: Sandbox) -> None:
    record = recoverable(box)
    result = box.run("review-recover", RECOVER_ID, "--dry-run", "--yes")
    assert result.returncode == 0, result.stdout + result.stderr
    order = [result.stdout.index(text) for text in (
        f"review_run.py reconcile --run-id {UUID_ONE} --url {box.dagster.url}", "verify-stops",
        f"plan-repair --run-id {RECOVER_ID}", "one confirmation (pre-confirmed by --yes)",
        f"admit-repair --run-id {RECOVER_ID}", f"scripts/review-start.sh --url {box.dagster.url} --run-id {RECOVER_ID}",
        "dry run: nothing executed")]
    assert order == sorted(order)
    assert exec_calls(box) == [] and box.lifecycle_calls() == []
    assert [name for name, _ in box.dagster.requests] == ["OpsRuns", "OpsRuns"]  # read-only listing only
    assert review_run.read_submission(box.repo) == record
    assert not (box.repo / "runs" / "metadata" / "review-recover").exists()
    # A dry run still reports what the real run would refuse.
    box.dagster.runs(run(UUID_ONE, "STARTED", app=RECOVER_ID))
    assert box.run("review-recover", RECOVER_ID, "--dry-run").returncode == 3


def test_review_recover_offers_a_fresh_review_when_nothing_was_accepted(box: Sandbox) -> None:
    recoverable(box, accepted=False)
    planned = box.run("review-recover", RECOVER_ID, "--dry-run")
    assert planned.returncode == 0 and "no job of" in planned.stdout and intent_state(box) == "SUBMITTED"
    result = box.run("review-recover", RECOVER_ID, "--yes")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"no job of {RECOVER_ID} has an accepted handoff" in result.stdout
    assert "start a fresh review instead (not launched here" in result.stdout
    assert "\n  scripts/review-start.sh\n" in result.stdout
    assert exec_calls(box) == []  # no repair is planned and the fresh review is not launched
    assert intent_state(box) == "RECONCILED"  # the terminal submission no longer blocks that fresh launch


def test_review_recover_plans_and_admits_under_the_runs_recorded_selection(box: Sandbox) -> None:
    recoverable(box)
    manifest = box.repo / "runs" / RECOVER_ID / "data" / "configuration" / "manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"selection": {"profile": "prod", "overlay": None}}), encoding="utf-8")
    result = box.run("review-recover", RECOVER_ID, "--yes", "--id-wait", "0")
    assert result.returncode == 0, result.stdout + result.stderr
    selected = ["exec", "-e", f"{ops.PROFILE_VARIABLE}=prod", "-e", f"{ops.OVERLAY_VARIABLE}=", CODE_ID, "python", "-m",
                "appsec_review"]
    _verify, plan, admit, _probe, launch = exec_calls(box)
    assert plan[:len(selected)] == selected and admit[:len(selected)] == selected
    assert json.loads(launch[launch.index("--tags") + 1])["appsec/profile"] == "prod"


def test_review_recover_finds_a_dispatch_recorded_only_by_an_attempt_claim(box: Sandbox) -> None:
    recoverable(box, state=None)
    box.dagster.runs()  # no run carries the application tag: the claim is the only record
    box.dagster.script("OpsRun", run_data(run(UUID_ONE, "FAILURE", app=RECOVER_ID)))
    found = box.run("review-recover", RECOVER_ID, "--dry-run")
    assert found.returncode == 0 and f"{UUID_ONE} FAILURE" in found.stdout and "(nothing to reconcile)" in found.stdout
    box.dagster.script("OpsRun", {"runOrError": {"__typename": "RunNotFoundError", "message": "Run does not exist"}})
    unknown = box.run("review-recover", RECOVER_ID, "--yes")
    assert unknown.returncode == 3 and "its state is unknown" in unknown.stderr
    assert exec_calls(box) == []


def test_review_recover_refuses_runs_it_cannot_recover(box: Sandbox) -> None:
    box.dagster.runs()
    assert box.run("review-recover", RECOVER_ID).returncode == 4  # no such application run
    (box.repo / "runs" / RECOVER_ID).mkdir()
    local = box.run("review-recover", RECOVER_ID)
    assert local.returncode == 4 and "no Dagster dispatch is recorded" in local.stderr
    walk = box.repo / "runs" / "metadata" / "stepwise" / RECOVER_ID / "state.json"
    walk.parent.mkdir(parents=True)
    walk.write_text("{}", encoding="utf-8")
    stepwise = box.run("review-recover", RECOVER_ID, "--yes")
    assert stepwise.returncode == 3 and f"stepwise.py recover --app-run {RECOVER_ID}" in stepwise.stderr
    walk.unlink()
    box.stack(running=False)
    down = box.run("review-recover", RECOVER_ID, "--yes")
    assert down.returncode == 3 and "stack-start" in down.stderr
    assert exec_calls(box) == []


# -- review restart: one command over stop, reload, reconcile and targeted re-execution -------------
RESTART_JOB = "job_security_tagging"
KEPT_JOB = "job_source_history_analysis"
OUTSIDE_PLAN = ("job_cbmc_analysis", "job_cpg_analysis", "job_esbmc_analysis", "job_lean_claim_intake",
                "job_lean_correspondence", "job_lean_coverage_indexing", "job_lean_determination", "job_lean_fact_proof",
                "job_lean_history", "job_lean_model_generation", "job_lean_proposition_freeze", "job_lean_round_record",
                 "job_lean_statement_check", "job_library_reachability", "job_linked_binary_index", "job_memory_introspection",
                "job_results_repository_push", "job_svf_alias_analysis")
ADDED_JOB = "job_program_reachability"


def seal(run_root: Path, job: str, *, terminal: str = "SUCCEEDED", artifacts: tuple[str, ...] = ("report",),
         result: dict | None = None, configuration: str | None = None) -> None:
    """A finished default instance of ``job`` as the runtime publishes it."""
    from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA
    attempt = run_root / "jobs" / job / "default" / "attempt_0001"
    for name in artifacts:
        (attempt / "out" / name).mkdir(parents=True)
    (attempt / "status.json").write_text(json.dumps({
        "schema": INSTANCE_STATUS_SCHEMA, "job_id": job, "terminal_status": terminal,
        "published_artifacts": list(artifacts), "resolved_config_sha256": configuration}), encoding="utf-8")
    if result is not None:
        (attempt / "result.json").write_text(json.dumps(result), encoding="utf-8")
    (attempt.parent / "current").symlink_to(attempt.name)


def frozen_configuration(box: Sandbox, *added: str, checkers: dict[str, bool] | None = None):
    """This checkout's configuration, frozen in the run as a version without the ``added`` jobs would have done."""
    from appsec_review.config import load_config
    from appsec_review.config.host_pins import HostPins
    from appsec_review.container_runtime.identity import application_runtime_user
    from appsec_review.runtime import JobRunner
    from tests.host_pins_support import fixture_preinstalled, write_host_pins

    shutil.copyfile(REPOSITORY / "appsec-review.toml", box.repo / "appsec-review.toml")
    runtimes = [{**item, "runtime_user": application_runtime_user(item["runtime_user"])}
                for item in fixture_preinstalled()]
    pins = write_host_pins(box.deploy / "host-pins.toml", runtimes=runtimes)
    config = load_config(box.repo / "appsec-review.toml", profile="dev", compiler_target="clang",
                         host_pins=HostPins(pins, pins.read_bytes()), **(checkers or {}))
    images = {profile["tag"]: profile["image_id"]
              for profile in config.jobs["job_project_build"].settings["profiles"].values()}
    images |= {item["runtime_image_id"]: item["runtime_image_id"] for item in runtimes}
    box.state["images"] |= {name: {"id": image, "created": "2026-10-20T00:00:00.000000000Z"}
                            for name, image in images.items()}
    box.save()
    run_root = box.repo / "runs" / APP_ID
    run_root.mkdir(exist_ok=True)
    JobRunner(config)._bind_configuration(run_root)
    if added:
        folder = run_root / "data" / "configuration"
        document = json.loads((folder / "resolved.json").read_bytes())
        for job in added:
            del document["jobs"][job]
        (folder / "resolved.json").write_text(json.dumps(document), encoding="utf-8")
        sha = hashlib.sha256((folder / "resolved.json").read_bytes()).hexdigest()
        manifest = json.loads((folder / "manifest.json").read_bytes())
        manifest.update(resolved_sha256=sha, resolved={"path": "resolved.json", "sha256": sha})
        (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return config


def stored_job(steps: dict) -> dict:
    """Dagster's answer about the job of a run, for the steps of ``restart_graph.plan_steps``."""
    return {"pipelineSnapshotOrError": {"__typename": "PipelineSnapshot", "name": "wave1_review", "solidHandles": [
        {"handleID": key, "solid": {
            "name": key, "isDynamicMapped": False,
            "inputs": [{"definition": {"name": name, "type": {"key": kind}}, "dependsOn": [
                {"definition": {"name": output}, "solid": {"name": source}} for source, output, _mapping in handles]}
                for name, kind, handles in step["inputs"]],
            "outputs": [{"definition": {"name": name, "type": {"key": kind}, "isDynamic": dynamic}}
                        for name, kind, dynamic in step["outputs"]]}}
        for key, step in steps.items()]}}


def chain_run(uuid: str, finished: list[str], parent: str | None = None) -> dict:
    return {"runOrError": {"__typename": "Run", "runId": uuid, "parentRunId": parent, "pipelineSnapshotId": "a" * 40,
                           "stepStats": [{"stepKey": key, "status": "SUCCESS"} for key in finished]}}


def restartable(box: Sandbox, status: str = "FAILURE", *, end: float | None = 1_700_000_100.0,
                boundary: str = RESTART_JOB, added: tuple[str, ...] = (), changed: str | None = None,
                described: bool = False, checkers: dict[str, bool] | None = None) -> dict:
    """A run whose ``boundary`` job never finished; every job that does not depend on it is sealed.

    ``added`` are jobs that the run's version did not have, and ``changed`` is a step it had differently. With
    ``described`` the checkout's graph and configuration are worked out here, once, not by each check of the command;
    ``graph-reads`` in the sandbox gets a line for each time the command asks for them. ``checkers`` are the model
    checkers that the parent launch switched on or off.
    """
    from appsec_review.orchestration.restart_graph import describe, plan_steps
    from appsec_review.orchestration.topology import project_dependencies
    from appsec_review.runtime.configuration import base_configuration_sha256
    from appsec_review.runtime.repair import transitive_descendants

    run_root = box.repo / "runs" / APP_ID
    config = frozen_configuration(box, *added, checkers=checkers)
    facts = describe(config, run_root)
    graph = project_dependencies(facts["edges"], set(facts["enabled"]) - set(added))
    unfinished = {boundary, *transitive_descendants(boundary, graph)}
    for job in graph.keys() - unfinished:
        seal(run_root, job, configuration=base_configuration_sha256(run_root))
    if described:
        package = box.repo / "src" / "appsec_review" / "orchestration"
        package.mkdir(parents=True)
        for folder in (package.parent, package):
            (folder / "__init__.py").touch()
        (package / "restart_graph.py").write_text(
            f"open({str(box.base / 'graph-reads')!r}, 'a').write('read\\n')\n"
            f"print({json.dumps(describe(config, run_root))!r})\n", encoding="utf-8")
    steps = plan_steps(facts["units"], graph)
    if changed is not None:
        name, *rest = steps[changed]["inputs"][-1]
        steps[changed]["inputs"][-1] = (f"{name}_before", *rest)
    box.dagster.script("OpsJobSnapshot", stored_job(steps))
    box.dagster.script("OpsChainRun", chain_run(
        UUID_ONE, [job.removeprefix("job_") + "__finalize" for job in sorted(graph.keys() - unfinished)]))
    identity = {"url": box.dagster.url, "application_run_id": None, "target": None, "configuration": {}}
    review_run.write_submission(box.repo, {
        "schema": review_run.SUBMISSION_SCHEMA, "dagster_run_id": UUID_ONE, "identity": identity,
        "identity_sha256": review_run.submission_identity_sha256(identity), "state": "SUBMITTED",
        "created_at": "2026-10-21T00:00:00+00:00"})
    parent = run(UUID_ONE, status, app=APP_ID, end=end)
    parent["tags"] += [{"key": key, "value": value} for key, value in (
        ("appsec/submission_identity", review_run.submission_identity_sha256(identity)),
        (ops.PROFILE_TAG, "dev"), (ops.OVERLAY_TAG, ops.NO_OVERLAY), (ops.COMPILER_TARGET_TAG, "clang"),
        *((ops.CHECKERS[name][1], "true" if choice else "false") for name, choice in (checkers or {}).items()))]
    box.dagster.runs(parent)
    box.dagster.script("OpsRun", run_data(parent))
    box.dagster.script("ReviewRun", run_data(parent))
    keys = [job.removeprefix("job_") + suffix for job in graph for suffix in ("__begin", "__finalize")]
    box.dagster.script("OpsPlan", {"runOrError": {"__typename": "Run", "executionPlan": {
        "steps": [{"key": key} for key in keys]}}})
    return parent


def answer_launch(box: Sandbox, preview: dict) -> None:
    box.state["exec"] = [{"match": '"action": "preview"', "stdout": json.dumps(preview)},
                         {"match": '"action": "launch"', "stdout": "{}"}, *box.state["exec"]]
    box.save()


def launch_requests(box: Sandbox) -> list[dict]:
    return [json.loads(call[-1]) for call in exec_calls(box) if '"action":' in call[-1]]


def test_restart_plan_picks_the_fewest_roots_and_reruns_placeholder_only_jobs(tmp_path: Path) -> None:
    graph = {"job_a": (), "job_b": ("job_a",), "job_c": ("job_b",), "job_d": ("job_a",), "job_e": ("job_d", "job_c"),
             "job_f": ("job_a",)}
    keys = [job.removeprefix("job_") + suffix for job in graph for suffix in ("__begin", "__finalize", "__cell")]
    # A disabled job has no boundary steps in the parent plan, so it is never offered as a root.
    assert ops_restart.plan_job_ids([*keys, "disabled__report", "half__begin"]) == set(graph)

    gaps = {"degraded_after_retry_fault": True, "synthesized_artifacts": ["report"]}
    seal(tmp_path, "job_a")
    seal(tmp_path, "job_d", terminal="COMPLETED_WITH_GAPS", result=gaps)
    seal(tmp_path, "job_e", terminal="COMPLETED_WITH_GAPS", artifacts=("report", "facts"), result=gaps)
    seal(tmp_path, "job_f", terminal="COMPLETED_WITH_GAPS", result={"synthesized_artifacts": []})
    from appsec_review.runtime.artifacts import completed_instances
    assert completed_instances(tmp_path, "job_a") and not completed_instances(tmp_path, "job_b")
    states = {job: ops_restart.degraded_state(completed_instances(tmp_path, job)) for job in graph}
    assert states == {"job_a": None, "job_b": None, "job_c": None, "job_d": "placeholder", "job_e": "partial",
                      "job_f": None}

    sealed = ["job_a", "job_d", "job_e", "job_f"]
    plan = ops_restart.plan_restart(graph, sealed, {"job_d": ops_restart.PLACEHOLDER})
    assert plan.roots == ("job_b", "job_d")  # job_c is reached from job_b
    assert plan.kept == ("job_a", "job_f") and plan.sealed_rerun == ("job_d", "job_e") and plan.uncovered == ()
    kept_degraded = ops_restart.plan_restart(graph, sealed, {})
    assert kept_degraded.roots == ("job_b",) and "job_d" in kept_degraded.kept
    assert ops_restart.plan_restart(graph, graph, {}).roots == ()


def fault_event(job: str, unit: str, fault: str, *, event: str = "EXECUTION_RETRY_OUTCOME", **details: str) -> str:
    details = {"unit_id": unit, "outcome": "FAULTED_AGAIN", "fault_type": fault,
               "error_summary": f"{unit} summary", **details}
    return json.dumps({"event_type": event, "job_id": job, "attempt_id": "attempt_0001", "details": details}) + "\n"


def degraded(run_root: Path, job: str, unit: str, text: str | None = None) -> None:
    from appsec_review.interchange import producer_gap

    seal(run_root, job, terminal="COMPLETED_WITH_GAPS", artifacts=("report", "facts"),
         result={"degraded_after_retry_fault": True, "degraded_units": [unit], "synthesized_artifacts": ["report"]})
    if text:
        gap = producer_gap("producer_reported_gap", text, unit_id=unit)
        (run_root / "jobs" / job / "default" / "attempt_0001" / "gaps.jsonl").write_text(
            json.dumps(gap) + "\n", encoding="utf-8")


def error_gaps(run_root: Path, *jobs: str):
    from appsec_review.runtime.artifacts import completed_instances
    return ops_restart.error_gaps(run_root, {job: completed_instances(run_root, job) for job in jobs})


def test_restart_lists_gaps_of_internal_errors_and_no_others(tmp_path: Path) -> None:
    text = "job_a.scan degraded to COMPLETED_WITH_GAPS after retry fault: attempt_1(unit_exception: KeyError: 'x')"
    degraded(tmp_path, "job_a", "scan", text)
    degraded(tmp_path, "job_b", "scan", text.replace("unit_exception: KeyError: 'x'", "oom_sigkill"))
    degraded(tmp_path, "job_c", "finalize")  # its gap was not stored: the event's summary is shown
    degraded(tmp_path, "job_d", "scan", text)  # no event: the cause isn't guessed from the gap's text
    seal(tmp_path, "job_e", terminal="COMPLETED_WITH_GAPS", result={"gaps": ["a tool was missing"]})
    seal(tmp_path, "job_f", terminal="COMPLETED_WITH_GAPS")
    seal(tmp_path, "job_g")
    lane = "INFERENCE_REVIEW_LANE_FAILED"
    log = tmp_path / "data" / "logs" / "pipeline.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text("".join((
        fault_event("job_a", "scan", "unit_exception"),
        fault_event("job_a", "other", "unit_exception", outcome="SUCCEEDED"),
        fault_event("job_a", "old", "unit_exception").replace("attempt_0001", "attempt_0002"),
        fault_event("job_b", "scan", "oom_sigkill"),
        fault_event("job_c", "finalize", "unit_exception"),
        fault_event("job_e", "", "", event="TOOL_FAILED", note="EXECUTION_RETRY_OUTCOME"),
        fault_event("job_f", "", "", event=lane, lane="hunt", error_type="TypeError"),
        fault_event("job_f", "", "", event=lane, lane="lead", error_type="RetryFaultSalvaged"),
        fault_event("job_g", "scan", "unit_exception"),
        '{"event_type": "EXECUTION_RETRY_OUTCOME", "job_id"')), encoding="utf-8")

    rows, unknown, complete = error_gaps(tmp_path, *(f"job_{name}" for name in "abcdefg"))
    assert rows == [("job_a", text), ("job_c", "finalize: finalize summary"),
                    ("job_f", "the review lane hunt failed: TypeError")]
    assert unknown == ["job_d"] and complete


def test_restart_reads_only_the_end_of_a_huge_log_and_says_so(tmp_path: Path, monkeypatch) -> None:
    degraded(tmp_path, "job_a", "scan")
    assert error_gaps(tmp_path, "job_a") == ([], ["job_a"], False)  # no log at all
    log = tmp_path / "data" / "logs" / "pipeline.jsonl"
    log.parent.mkdir(parents=True)
    last = fault_event("job_a", "late", "unit_exception")
    log.write_text(fault_event("job_a", "early", "unit_exception") * 3 + last, encoding="utf-8")
    monkeypatch.setattr(ops_restart, "LOG_BYTES", len(last) + 10)
    assert error_gaps(tmp_path, "job_a") == ([("job_a", "late: late summary")], [], False)


def test_review_restart_waits_for_the_error_state_run_before_the_reload_and_launches_once(box: Sandbox) -> None:
    box.stack(settings={ops.OVERLAY_VARIABLE: "/opt/app/test/acceptance/cap.toml",  # the parent recorded none
                        ops.RECORDING_VARIABLE: "reuse"})
    now = time.time()
    active = restartable(box, "STARTED", end=None, described=True)
    ended = {**active, "status": "CANCELED", "endTime": now}
    sensor = {**run(UUID_TWO, "STARTED", job="wave1_error_state", start=now),
              "tags": [{"key": "appsec/source_dagster_run_id", "value": UUID_ONE}]}
    stop_script(box.dagster, active)
    box.dagster.script("OpsRuns", runs_data(active), runs_data(active), runs_data(ended), runs_data(ended),
                       runs_data(sensor, ended), runs_data({**sensor, "status": "SUCCESS"}, ended))
    box.dagster.script("OpsRun", run_data(active), run_data(ended), run_data({**active, "status": "QUEUED"}),
                       run_data(active))
    box.dagster.script("ReviewRun", run_data(ended))
    preview = _parent_preview()
    answer_launch(box, preview)

    result = box.run("review-restart", "--run-id", APP_ID, "--interval", "0.05")
    assert result.returncode == 0, result.stdout + result.stderr
    order = [result.stdout.index(text) for text in (
        "step 1/9", "step 2/9", f"waiting for the wave1_error_state run of {UUID_ONE} to appear",
        f"waiting for {UUID_TWO} to finish", "no wave1_error_state run is active", "step 3/9", "step 4/9",
        "step 5/9", "step 6/9", "reconciled_dagster_run_id", "step 7/9", "step 8/9", "step 9/9",
        f"old Dagster run: {UUID_ONE}", "new Dagster run: ")]
    assert order == sorted(order)
    assert box.dagster.calls("RecoverRun") == [{"runId": UUID_ONE, "policy": "MARK_AS_CANCELED_IMMEDIATELY"}]
    assert [call["argv"] for call in box.lifecycle_calls()] == [["reload"]]
    assert box.lifecycle_calls()[0]["env"][ops.OVERLAY_VARIABLE] == ""
    assert box.lifecycle_calls()[0]["env"][ops.RECORDING_VARIABLE] == "reuse"  # the parent has no tag for it
    requests = launch_requests(box)
    assert [request["action"] for request in requests] == ["preview", "preview", "launch"]
    assert requests[-1]["plan"] == preview and requests[0]["from_job"] == RESTART_JOB
    # The parent's steps are compared before the stop and again before the reload, with the graph read once.
    assert result.stdout.count("the configuration fit the parent run") == 2
    assert (box.base / "graph-reads").read_text(encoding="utf-8") == "read\n"
    receipts = list((box.repo / "runs" / "metadata" / "review-restart" / APP_ID).glob("*.json"))
    receipt = json.loads(receipts[0].read_text(encoding="utf-8"))
    assert len(receipts) == 1 and receipt["state"] == "STARTED" and receipt["roots"] == [RESTART_JOB]
    assert receipt["parent_dagster_run_id"] == UUID_ONE
    assert receipt["dagster_run_id"] == requests[-1]["dagster_run_id"] != UUID_ONE


def test_review_restart_dry_run_plans_an_active_run_and_changes_nothing(box: Sandbox) -> None:
    restartable(box, "STARTED", end=None)
    run_root = box.repo / "runs" / APP_ID
    shutil.rmtree(run_root / "jobs" / KEPT_JOB)
    degraded(run_root, KEPT_JOB, "scan", "scan degraded after retry fault: attempt_1(unit_exception: KeyError)")
    log = run_root / "data" / "logs" / "pipeline.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text(fault_event(KEPT_JOB, "scan", "unit_exception"), encoding="utf-8")
    before = {path: path.read_bytes() for path in (box.repo / "runs").rglob("*") if path.is_file()}
    result = box.run("review-restart", "--run-id", APP_ID, "--dry-run", "--update",
                     extra={"FAKE_GIT_UPSTREAM": "2" * 40})
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"stop {UUID_ONE} STARTED" in result.stdout
    assert f"git merge --ff-only {'2' * 40} (origin/main, fetched and checked just now)" in result.stdout
    assert f"restart from (1): {RESTART_JOB}" in result.stdout
    assert f"not in this run's graph, so not restarted ({len(OUTSIDE_PLAN)}): {', '.join(OUTSIDE_PLAN)}" in result.stdout
    assert (f"--profile dev --overlay none --compiler-target clang --run-id {APP_ID} --parent-run-id {UUID_ONE} "
            f"--restart-from-job {RESTART_JOB} --dry-run") in result.stdout
    assert "kept with a gap from an unexpected internal error (1)" in result.stdout
    assert f"--rerun-job {KEPT_JOB}  scan degraded after retry fault: attempt_1(" in result.stdout
    assert "dry run: nothing changed" in result.stdout
    assert exec_calls(box) == [] and box.lifecycle_calls() == []
    assert {name for name, _ in box.dagster.requests} == {"OpsRuns", "OpsRun", "OpsPlan", "OpsChainRun", "OpsJobSnapshot"}
    assert {path: path.read_bytes() for path in (box.repo / "runs").rglob("*") if path.is_file()} == before
    assert not (box.repo / "runs" / "metadata" / "review-restart").exists()  # the checked copy is gone


@pytest.mark.parametrize("arguments,status,reason", [
    (("--rerun-job", "job_project_build"), "", "would repeat the finished build job(s) job_project_build"),
    (("--rerun-job", OUTSIDE_PLAN[0]), "", "not in this run's Dagster graph"),
    (("--compiler-target", "msvc"), "", "differs from the parent run's clang"),
    ((), " M src/x.py", "uncommitted changes"),
], ids=["rebuild", "outside-the-graph", "other-configuration", "dirty-checkout"])
def test_review_restart_refuses_before_the_stop(box: Sandbox, arguments: tuple[str, ...], status: str,
                                                reason: str) -> None:
    restartable(box, "STARTED", end=None)
    result = box.run("review-restart", "--run-id", APP_ID, *arguments, extra={"FAKE_GIT_STATUS": status})
    assert result.returncode == 3 and reason in result.stderr, result.stdout + result.stderr
    assert box.dagster.calls("RecoverRun") == [] and box.lifecycle_calls() == [] and exec_calls(box) == []


def test_review_restart_repeats_a_finished_build_only_when_allowed(box: Sandbox) -> None:
    restartable(box)
    result = box.run("review-restart", "--run-id", APP_ID, "--rerun-job", "job_project_build", "--allow-rebuild",
                     "--dry-run")
    assert result.returncode == 0 and "job_project_build  named by --rerun-job" in result.stdout, result.stderr


def test_review_restart_repeats_the_parents_choice_for_each_model_checker(box: Sandbox) -> None:
    restartable(box, checkers=dict.fromkeys(ops.CHECKERS, False))
    result = box.run("review-restart", "--run-id", APP_ID, "--dry-run")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "--compiler-target clang --no-cbmc --no-esbmc --run-id" in result.stdout


def test_review_restart_names_the_failed_step_and_can_continue(box: Sandbox) -> None:
    restartable(box, described=True)
    failed = box.run("review-restart", "--run-id", APP_ID, "--update")  # the fake git cannot fetch
    assert failed.returncode == 3 and "git fetch failed" in failed.stderr, failed.stdout + failed.stderr
    assert "Nothing was stopped or reloaded" in failed.stderr and "step 1/9" not in failed.stdout
    failed = box.run("review-restart", "--run-id", APP_ID, "--update",  # it can fetch, but not merge
                     extra={"FAKE_GIT_UPSTREAM": "2" * 40})
    assert failed.returncode == 1, failed.stdout + failed.stderr
    assert "step 3/9 (update the checkout) failed: git merge failed" in failed.stderr
    assert "run the same review-restart command again" in failed.stderr
    assert "already ended; nothing to stop" in failed.stdout and box.lifecycle_calls() == []
    # A launch whose start was not confirmed is waited for, not stopped and launched a second time.
    receipt = box.repo / "runs" / "metadata" / "review-restart" / APP_ID / "20261021T000000Z-22222222.json"
    receipt.parent.mkdir(parents=True)
    receipt.write_text(json.dumps({"schema": ops_restart.RECEIPT_SCHEMA, "state": "SUBMITTED",
                                   "dagster_run_id": UUID_TWO, "parent_dagster_run_id": UUID_ONE}), encoding="utf-8")
    queued = run(UUID_TWO, "QUEUED", app=APP_ID)
    box.dagster.runs(queued)
    box.dagster.script("OpsRun", run_data(queued), run_data({**queued, "status": "STARTED"}))
    resumed = box.run("review-restart", "--run-id", APP_ID, "--interval", "0.05")
    assert resumed.returncode == 0, resumed.stdout + resumed.stderr
    assert json.loads(receipt.read_text(encoding="utf-8"))["state"] == "STARTED"
    assert box.dagster.calls("RecoverRun") == [] and box.lifecycle_calls() == []
    assert launch_requests(box) == []


@pytest.mark.parametrize("status, boundary, roots", [
    ("CANCELED", "job_independent_review_club", {ADDED_JOB}),  # the club is reached from it, through the OWASP job
    ("FAILURE", "job_code_graph_index", {ADDED_JOB, "job_code_graph_index"}),
], ids=["stopped-late", "failed-early"])
def test_review_restart_runs_a_job_that_is_new_since_the_run_started(box: Sandbox, status: str, boundary: str,
                                                                     roots: set[str]) -> None:
    restartable(box, status, boundary=boundary, added=(ADDED_JOB,))
    result = box.run("review-restart", "--run-id", APP_ID, "--dry-run")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"{ADDED_JOB}  {ops_restart.NEW_JOB}" in result.stdout
    assert f"    {boundary}  " in result.stdout and "--left-out-job" not in result.stdout
    assert set(re.findall(r"--restart-from-job (\S+)", result.stdout)) == roots
    assert "the configuration fit the parent run" in result.stdout
    assert box.dagster.calls("RecoverRun") == [] and box.lifecycle_calls() == []


def test_review_restart_leaves_out_a_new_job_that_nothing_needs(box: Sandbox) -> None:
    restartable(box, boundary="job_detailed_finding_report", added=(ADDED_JOB,), described=True)
    preview = {key: value for key, value in _parent_preview().items() if key != "sha256"}
    preview |= {"from_job": "job_detailed_finding_report", "left_out_jobs": [ADDED_JOB]}
    answer_launch(box, {**preview, "sha256": hashlib.sha256(reexecute_run.canonical(preview)).hexdigest()})
    started = run(UUID_TWO, "STARTED", app=APP_ID)
    first = box.dagster.routes["OpsRun"][0]
    box.dagster.script("OpsRun", *[first] * 2, run_data(started))
    result = box.run("review-restart", "--run-id", APP_ID, "--interval", "0.05")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"left out (1): {ADDED_JOB} (add --rerun-job <job> to run one)" in result.stdout
    requests = [request for request in launch_requests(box) if request["action"] == "preview"]
    assert [request["left_out_jobs"] for request in requests] == [[ADDED_JOB]] * 2
    receipt = json.loads(next((box.repo / "runs/metadata/review-restart" / APP_ID).glob("*.json")).read_text())
    assert receipt["left_out"] == [ADDED_JOB] and receipt["new"] == [] and ADDED_JOB not in receipt["rerun"]


def test_review_restart_runs_a_new_job_by_name(box: Sandbox) -> None:
    restartable(box, boundary="job_detailed_finding_report", added=(ADDED_JOB,))
    named = box.run("review-restart", "--run-id", APP_ID, "--rerun-job", ADDED_JOB, "--dry-run")
    assert named.returncode == 0 and f"{ADDED_JOB}  {ops_restart.NEW_JOB}" in named.stdout, named.stderr


@pytest.mark.parametrize("arguments", [(), ("--update",)], ids=["checkout", "update"])
def test_review_restart_refuses_another_changed_step_before_the_stop(box: Sandbox, arguments: tuple[str, ...]) -> None:
    restartable(box, "STARTED", end=None, added=(ADDED_JOB,), changed="target_catalog__finalize")
    result = box.run("review-restart", "--run-id", APP_ID, *arguments, extra={"FAKE_GIT_UPSTREAM": "2" * 40})
    assert result.returncode == 3, result.stdout + result.stderr
    assert "would not run again: target_catalog__finalize" in result.stderr
    assert "Nothing was stopped or reloaded" in result.stderr
    assert box.dagster.calls("RecoverRun") == [] and box.lifecycle_calls() == []
    assert not (box.repo / "runs" / "metadata" / "review-restart").exists()


def no_python_starts(box: Sandbox, **condition: str) -> None:
    """As in the real container, whose Python compares the sources with the signed list at every start."""
    box.state["exec"] = [{"match": " python ", "rc": 78, "stderr": "signing verifier: a mounted source changed\n",
                          "until": str(box.lifecycle_log), **condition}, *box.state["exec"]]
    box.save()


def test_review_restart_works_when_the_fix_is_already_in_the_checkout(box: Sandbox) -> None:
    parent = restartable(box, described=True)
    answer_launch(box, _parent_preview())
    no_python_starts(box)
    planned = box.run("review-restart", "--run-id", APP_ID, "--dry-run")
    assert planned.returncode == 0 and "fit the parent run" in planned.stdout, planned.stdout + planned.stderr
    assert exec_calls(box) == []
    box.dagster.script("OpsRun", *[run_data(parent)] * 2, run_data({**parent, "status": "STARTED"}))
    result = box.run("review-restart", "--run-id", APP_ID, "--interval", "0.05")
    assert result.returncode == 0, result.stdout + result.stderr
    assert [request["action"] for request in launch_requests(box)] == ["preview", "preview", "launch"]
    assert [call["argv"] for call in box.lifecycle_calls()] == [["reload"]]


def test_review_restart_goes_on_after_the_stop_and_the_update_of_the_checkout(box: Sandbox) -> None:
    active = restartable(box, "STARTED", end=None, described=True)
    ended = {**active, "status": "CANCELED", "endTime": time.time()}
    sensor = {**run(UUID_TWO, "SUCCESS", job="wave1_error_state", start=time.time()),
              "tags": [{"key": "appsec/source_dagster_run_id", "value": UUID_ONE}]}
    stop_script(box.dagster, active)
    box.dagster.script("OpsRuns", *[runs_data(active)] * 2, runs_data(sensor, ended))
    box.dagster.script("OpsRun", run_data(active), *[run_data(ended)] * 2, run_data(active))
    box.dagster.script("ReviewRun", run_data(ended))
    answer_launch(box, _parent_preview())
    merged = box.base / "merged"
    no_python_starts(box, **{"from": str(merged)})
    result = box.run("review-restart", "--run-id", APP_ID, "--update", "--interval", "0.05",
                     extra={"FAKE_GIT_UPSTREAM": "2" * 40, "FAKE_GIT_MERGED": str(merged)})
    assert result.returncode == 0, result.stdout + result.stderr
    assert merged.read_text(encoding="utf-8") == "2" * 40
    assert result.stdout.index("continuing with the updated command") < result.stdout.index("step 5/9")
    assert len(box.dagster.calls("RecoverRun")) == 1
    assert [request["action"] for request in launch_requests(box)] == ["preview", "preview", "launch"]


@pytest.mark.parametrize("route, reason", [
    (None, "is unreachable"), ("OpsChainRun", "cannot read the steps of the parent run from Dagster"),
    ("OpsJobSnapshot", "cannot read the steps of the parent run from Dagster"),
], ids=["dagster", "run", "steps"])
def test_review_restart_refuses_before_the_stop_when_dagster_does_not_answer(box: Sandbox, route: str | None,
                                                                              reason: str) -> None:
    restartable(box, "STARTED", end=None, described=True)
    box.dagster.routes.pop(route, None)
    extra = {} if route else {"APPSEC_DAGSTER_URL": "http://127.0.0.1:1/graphql"}
    result = box.run("review-restart", "--run-id", APP_ID, extra=extra)
    assert result.returncode in (ops.FAILED, ops.REFUSED) and reason in result.stderr, result.stdout + result.stderr
    assert "step 1/9" not in result.stdout and exec_calls(box) == []
    assert box.dagster.calls("RecoverRun") == [] and box.lifecycle_calls() == []


def test_review_restart_finds_kept_results_in_the_runs_that_the_parent_continues(box: Sandbox) -> None:
    restartable(box, described=True)
    finished = [step["stepKey"] for step in box.dagster.routes["OpsChainRun"][0]["runOrError"]["stepStats"]]
    box.dagster.script("OpsChainRun", chain_run(UUID_ONE, [], UUID_TWO), chain_run(UUID_TWO, finished))
    result = box.run("review-restart", "--run-id", APP_ID, "--dry-run")
    assert result.returncode == 0, result.stdout + result.stderr
    assert box.dagster.calls("OpsChainRun") == [{"runId": UUID_ONE}, {"runId": UUID_TWO}]
    box.dagster.script("OpsChainRun", chain_run(UUID_ONE, [], UUID_TWO), chain_run(UUID_TWO, []))
    result = box.run("review-restart", "--run-id", APP_ID, "--dry-run")
    assert result.returncode == 3 and "Dagster holds no result of" in result.stderr, result.stdout + result.stderr
    assert "Nothing was stopped or reloaded" in result.stderr


def test_a_new_job_gets_its_settings_and_finished_jobs_stay_valid(box: Sandbox) -> None:
    from appsec_review.runtime.configuration import (
        base_configuration_sha256, configuration_matches, configuration_snapshot, persist_configuration_revision)

    config = frozen_configuration(box, ADDED_JOB)
    run_root = box.repo / "runs" / APP_ID
    before = base_configuration_sha256(run_root)
    assert ADDED_JOB not in configuration_snapshot(run_root).document["jobs"]
    revision = persist_configuration_revision(config, run_root)
    assert revision.document["jobs"][ADDED_JOB]["settings"]["enabled"] is True
    assert configuration_matches(config, run_root, before) and base_configuration_sha256(run_root) == before


# -- clean-temp -----------------------------------------------------------------------------------
def aged(path: Path, hours: float) -> None:
    stamp = time.time() - hours * HOUR
    for item in [path, *(path.rglob("*") if path.is_dir() else [])]:
        os.utime(item, (stamp, stamp), follow_symlinks=False)


def temp_tree(box: Sandbox) -> Path:
    tmp = box.repo / "test" / "tmp"
    (tmp / "old-session").mkdir()
    (tmp / "old-session" / "data.bin").write_bytes(b"x" * 2048)
    (tmp / "fresh-session").mkdir()
    (tmp / "fresh-session" / "data.bin").write_bytes(b"y" * 10)
    (tmp / "old.log").write_text("log", encoding="utf-8")
    aged(tmp / "old-session", 5)
    aged(tmp / "old.log", 3)
    return tmp


def protected_files(box: Sandbox) -> list[Path]:
    files = [box.repo / "runs" / "run.json", box.repo / "data" / "feed.json", box.repo / "targets" / "demo" / "src.c",
             box.repo / "test" / "acceptance" / "expect.toml", box.repo / "old" / "legacy.txt"]
    for path in files:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("keep", encoding="utf-8")
        aged(path, 100)
    return files


def test_clean_temp_is_a_dry_run_by_default(box: Sandbox) -> None:
    tmp = temp_tree(box)
    result = box.run("clean-temp")
    assert result.returncode == 0, result.stderr
    assert "would delete" in result.stdout and "old-session" in result.stdout and "fresh-session" in result.stdout
    assert "nothing was deleted; add --yes" in result.stdout and "2 to delete" in result.stdout
    assert (tmp / "old-session").is_dir() and (tmp / "old.log").exists()


def test_clean_temp_yes_deletes_only_old_entries_and_never_protected_trees(box: Sandbox) -> None:
    tmp = temp_tree(box)
    keep = protected_files(box)
    result = box.run("clean-temp", "--yes")
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (tmp / "old-session").exists() and not (tmp / "old.log").exists()
    assert (tmp / "fresh-session" / "data.bin").is_file()
    assert all(path.read_text(encoding="utf-8") == "keep" for path in keep)
    assert "2 deleted" in result.stdout and "1 kept (recent)" in result.stdout
    assert "protected and never touched: runs/, data/, targets/, old/, test/acceptance/" in result.stdout


def test_clean_temp_age_option_and_zero(box: Sandbox) -> None:
    tmp = temp_tree(box)
    assert box.run("clean-temp", "--yes", "--older-than", "10h").returncode == 0
    assert (tmp / "old-session").exists()
    assert box.run("clean-temp", "--yes", "--older-than", "0").returncode == 0
    assert not list(tmp.iterdir())


def test_clean_temp_refuses_symlink_escapes(box: Sandbox) -> None:
    tmp = box.repo / "test" / "tmp"
    outside = box.base / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("keep", encoding="utf-8")
    (tmp / "escape").mkdir()
    (tmp / "escape" / "link").symlink_to(outside, target_is_directory=True)
    (tmp / "toplink").symlink_to(outside, target_is_directory=True)
    inner = tmp / "inside"
    inner.mkdir()
    (inner / "target.txt").write_text("t", encoding="utf-8")
    (inner / "ok-link").symlink_to(inner / "target.txt")
    for path in (tmp / "escape", inner):
        aged(path, 5)
    result = box.run("clean-temp", "--yes", "--older-than", "0")
    assert result.returncode == 0, result.stdout
    assert (outside / "precious.txt").read_text(encoding="utf-8") == "keep"
    assert (tmp / "escape").is_dir() and os.path.lexists(tmp / "toplink")
    assert "points outside test/tmp" in result.stdout and "top-level symlink" in result.stdout
    assert not inner.exists()


def test_clean_temp_refuses_a_test_tmp_that_leaves_the_repository(box: Sandbox) -> None:
    outside = box.base / "elsewhere"
    outside.mkdir()
    (outside / "file.txt").write_text("keep", encoding="utf-8")
    shutil.rmtree(box.repo / "test" / "tmp")
    (box.repo / "test" / "tmp").symlink_to(outside, target_is_directory=True)
    for flags in ([], ["--yes", "--older-than", "0"]):
        result = box.run("clean-temp", *flags)
        assert result.returncode == 3 and "outside the repository's test/tmp" in result.stderr + result.stdout
    assert (outside / "file.txt").exists()


def test_clean_temp_skips_git_tracked_entries(box: Sandbox) -> None:
    tmp = box.repo / "test" / "tmp"
    (tmp / "tracked").mkdir()
    (tmp / "tracked" / "file.txt").write_text("t", encoding="utf-8")
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(box.repo)]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-f", "test/tmp/tracked/file.txt"], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    # Submission tests fake Git; this cleanup test must query the real index it just created.
    (box.bin / "git").unlink()
    aged(tmp / "tracked", 9)
    result = box.run("clean-temp", "--yes")
    assert result.returncode == 0 and "contains git-tracked files" in result.stdout
    assert (tmp / "tracked" / "file.txt").exists()


def test_clean_temp_works_from_any_directory(box: Sandbox, tmp_path: Path) -> None:
    elsewhere = tmp_path / "other dir"
    elsewhere.mkdir()
    temp_tree(box)
    result = box.run("clean-temp", cwd=elsewhere)
    assert result.returncode == 0 and str(box.repo / "test" / "tmp") in result.stdout


def test_clean_temp_docker_only_lists(box: Sandbox) -> None:
    box.state["ps_names"] = ["appsec-review-build-abc\tExited (0) 2 hours ago", "unrelated\tUp"]
    box.state["volumes"] = ["appsec-codeql-123", f"{PROJECT}_postgres-data"]
    box.save()
    result = box.run("clean-temp", "--docker")
    assert result.returncode == 0
    assert "container: appsec-review-build-abc" in result.stdout and "volume: appsec-codeql-123" in result.stdout
    assert "unrelated" not in result.stdout and PROJECT not in result.stdout
    assert not [call for call in box.docker_calls() if call[:1] in (["rm"], ["rmi"]) or call[:2] == ["volume", "rm"]]


def test_clean_temp_without_a_test_tmp_directory(box: Sandbox) -> None:
    shutil.rmtree(box.repo / "test" / "tmp")
    result = box.run("clean-temp", "--yes")
    assert result.returncode == 0 and "does not exist" in result.stdout


def test_parse_age() -> None:
    assert ops_clean.parse_age("2h") == 7200 and ops_clean.parse_age("30m") == 1800 and ops_clean.parse_age("0") == 0
    assert ops_clean.parse_age("1.5d") == 129600
    with pytest.raises(ValueError):
        ops_clean.parse_age("2 hours")


# -- run-tests ------------------------------------------------------------------------------------
def test_run_tests_builds_the_pytest_command_for_a_suite(box: Sandbox) -> None:
    for name in ("tests/review", "tests/orchestration", "tests/graph"):
        (box.repo / name).mkdir(parents=True)
    (box.repo / "tests" / "test_documentation.py").write_text("", encoding="utf-8")
    result = box.run("run-tests", "review", "--dry-run")
    assert result.returncode == 0
    command = next(line for line in result.stdout.splitlines() if line.startswith("+ "))
    assert " -m pytest -p ops_test_guard " in command and " -q -rfE --basetemp=test/tmp/tests-review-" in command
    assert command.endswith(" tests/review")
    assert "test/tmp/logs/tests-review-" in result.stdout
    default = box.run("run-tests", "--dry-run")
    assert default.returncode == 2 and "no default broad run" in default.stderr
    explicit = box.run("run-tests", "fast", "--dry-run")
    assert "--basetemp=test/tmp/tests-fast-" in explicit.stdout and "--ignore=tests/live" in explicit.stdout
    assert "--ignore=tests/integration" in explicit.stdout and "--ignore=tests/acceptance" in explicit.stdout
    docs = box.run("run-tests", "docs", "--dry-run")
    assert "tests/test_documentation.py" in docs.stdout


def test_run_tests_free_expression_after_double_dash(box: Sandbox) -> None:
    (box.repo / "tests").mkdir()
    (box.repo / "tests/test_config.py").write_text("")
    result = box.run("run-tests", "--dry-run", "--", "tests/test_config.py", "-k", "overlay and not slow")
    assert result.returncode == 0
    assert "--basetemp=test/tmp/tests-custom-" in result.stdout
    assert "tests/test_config.py -k 'overlay and not slow'" in result.stdout
    assert box.run("run-tests", "review", "--dry-run", "--", "x").returncode == 2


def test_run_tests_live_prints_a_warning(box: Sandbox) -> None:
    (box.repo / "tests/live").mkdir(parents=True)
    result = box.run("run-tests", "live", "--dry-run")
    assert "WARNING: the live suite needs Docker" in result.stdout


def test_run_tests_recognizes_known_failures_and_reports_counts(box: Sandbox) -> None:
    box.pytest_output.write_text("FAILED tests/a.py::test_known - assert 0\nFAILED tests/b.py::test_new - boom\n"
                                 "2 failed, 5 passed in 1.20s\n", encoding="utf-8")
    known = box.repo / "scripts" / "known-failures.txt"
    known.write_text(known.read_text(encoding="utf-8") + "tests/a.py::test_known | seeded for the test\n", encoding="utf-8")
    environment = {"APPSEC_PYTHON": box.install_fake_python(), "FAKE_PYTEST_RC": "1"}
    result = box.run("run-tests", "--", "tests/a.py", extra=environment)
    assert result.returncode == 1
    assert "2 failures, 1 known" in result.stdout and "NEW     tests/b.py::test_new" in result.stdout
    assert "known   tests/a.py::test_known  (seeded for the test)" in result.stdout
    assert "2 failed, 5 passed" in result.stdout
    logs = list((box.repo / "test" / "tmp" / "logs").glob("tests-custom-*.log"))
    assert len(logs) == 2 and any("test_new" in log.read_text(encoding="utf-8") for log in logs)
    assert "--basetemp=test/tmp/tests-custom-" in box.pytest_log.read_text(encoding="utf-8")


def test_run_tests_succeeds_when_only_known_failures_remain_unless_strict(box: Sandbox) -> None:
    box.pytest_output.write_text("FAILED tests/test_documentation.py::test_current_documentation_local_links_resolve - x\n"
                                 "1 failed, 9 passed in 1s\n", encoding="utf-8")
    environment = {"APPSEC_PYTHON": box.install_fake_python(), "FAKE_PYTEST_RC": "1"}
    ok = box.run("run-tests", "--", "tests/test_documentation.py", extra=environment)
    assert ok.returncode == 0 and "1 failures, 1 known" in ok.stdout and "only known failures remain" in ok.stdout
    assert box.run("run-tests", "--strict", "--", "tests/test_documentation.py", extra=environment).returncode == 1


def test_run_tests_parallel_never_silently_falls_back_without_xdist(box: Sandbox) -> None:
    box.pytest_output.write_text("3 passed in 1s\n", encoding="utf-8")
    environment = {"APPSEC_PYTHON": box.install_fake_python(), "FAKE_NO_XDIST": "1"}
    result = box.run("run-tests", "--parallel", "--", "tests/a.py", extra=environment)
    assert result.returncode == 4 and "unrecognized arguments: -n" in result.stdout
    assert "3 passed" not in result.stdout


def _run_tests_args(*argv: str):
    options, extra = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, ())
    args = ops.build_parser().parse_args(["run-tests", *options])
    args.extra = list(extra)
    if not args.extra:
        args.suite = args.suite or "fast"
    return args


def test_run_tests_parallel_uses_a_bounded_worker_count_never_auto(tmp_path: Path) -> None:
    default = ops_tests.build_command(tmp_path, _run_tests_args("--no-shuffle", "--", "tests"), "py", "s", True)
    assert default[default.index("-n") + 1] == "8" and "auto" not in default
    chosen = ops_tests.build_command(tmp_path, _run_tests_args("--test-workers", "3", "--", "tests"), "py", "s", True)
    assert chosen[chosen.index("-n") + 1] == "3"
    assert "-n" not in ops_tests.build_command(tmp_path, _run_tests_args("--", "tests"), "py", "s", False)
    with pytest.raises(SystemExit):
        _run_tests_args("--test-workers", "0")


def test_run_tests_shuffles_named_suites_except_live(tmp_path: Path) -> None:
    def seeds(*argv: str) -> list[str]:
        command = ops_tests.build_command(tmp_path, _run_tests_args(*argv), "py", "s", False)
        return [item for item in command if item.startswith("--shuffle-seed")]

    shuffled = seeds("fast")
    assert len(shuffled) == 1 and int(shuffled[0].split("=", 1)[1]) > 0
    assert seeds("fast", "--shuffle-seed", "42") == ["--shuffle-seed=42"]
    assert seeds("fast", "--no-shuffle") == [] and seeds("live") == []
    assert seeds("--", "tests") == []
    assert seeds("--shuffle-seed", "7", "--", "tests") == ["--shuffle-seed=7"]
    assert seeds("--shuffle-seed", "7", "--", "tests", "--shuffle-seed=9") == ["--shuffle-seed=9"]


def test_run_tests_prints_the_shuffle_seed_for_reproduction(box: Sandbox) -> None:
    (box.repo / "tests").mkdir()
    result = box.run("run-tests", "fast", "--dry-run")
    command = next(line for line in result.stdout.splitlines() if line.startswith("+ "))
    assert result.returncode == 0 and " --shuffle-seed=" in command


def test_run_tests_refuses_unsupervised_detached_background(box: Sandbox) -> None:
    box.pytest_output.write_text("3 passed in 1s\n", encoding="utf-8")
    environment = {"APPSEC_PYTHON": box.install_fake_python()}
    result = box.run("run-tests", "--background", "--", "tests/a.py", extra=environment)
    assert result.returncode == 2 and "background the entire run-tests command" in result.stderr
    assert not box.pytest_log.exists()


def test_run_tests_refuses_the_arguments_it_owns(box: Sandbox) -> None:
    for extra in (["-n", "auto"], ["-nauto"], ["--numprocesses=auto"], ["--basetemp=test/tmp/x"], ["--junitxml=x.xml"]):
        result = box.run("run-tests", "--dry-run", "--", "tests/test_config.py", *extra)
        assert result.returncode == 2 and "run-tests owns these arguments" in result.stderr, extra
    assert ops_tests.reserved_extra_arguments(["tests", "-n", "4", "-k", "x"]) == []


def test_run_tests_fixed_report_names_counts_slow_tests_and_every_failure_verbatim(tmp_path: Path) -> None:
    junit = tmp_path / "run.junit.xml"
    junit.write_text(
        '<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" time="12.5">'
        '<testcase classname="tests.test_a" name="test_ok" file="tests/test_a.py" line="1" time="0.1" />'
        '<testcase classname="tests.test_a" name="test_slow" file="tests/test_a.py" line="5" time="11.2" />'
        '<testcase classname="tests.test_a.TestGroup" name="test_method" file="tests/test_a.py" line="9" time="0.2">'
        '<failure message="assert False">def test_method(self):\n&gt;       assert False\nE       assert False\n</failure></testcase>'
        '<testcase classname="tests.test_b" name="test_param[2]" file="tests/test_b.py" line="3" time="0.0">'
        '<error message="fixture error">E   RuntimeError: fixture error\n</error></testcase>'
        '<testcase classname="tests.test_b" name="test_xfail" file="tests/test_b.py" line="7" time="0.0">'
        '<skipped type="pytest.xfail" message="pending" /></testcase>'
        '</testsuite></testsuites>', encoding="utf-8")
    log = ("FAILED tests/test_a.py::TestGroup::test_method - assert False\n"
           "ERROR tests/test_b.py::test_param[2] - RuntimeError\n"
           "1 failed, 2 passed, 1 xfailed, 1 error in 12.50s\n")
    report = ops_tests.junit_report(junit, log, slow_seconds=10.0)
    assert report["counts"] == {"failed": 1, "passed": 2, "xfailed": 1, "error": 1}
    assert report["elapsed_s"] == 12.5 and report["junit_present"]
    assert report["slow"] == [{"node": "tests/test_a.py::test_slow", "duration_s": 11.2}]
    assert [(f["status"], f["node"], f["lines"]) for f in report["failures"]] == [
        ("FAILED", "tests/test_a.py::TestGroup::test_method", ["E       assert False"]),
        ("ERROR", "tests/test_b.py::test_param[2]", ["E   RuntimeError: fixture error"])]
    assert report["ran"] == ["tests/test_a.py::TestGroup::test_method", "tests/test_a.py::test_ok", "tests/test_a.py::test_slow",
                             "tests/test_b.py::test_param[2]", "tests/test_b.py::test_xfail"]
    baseline = tmp_path / "baseline.txt"
    baseline.write_text("# ids that fail without this change\nFAILED tests/test_a.py::TestGroup::test_method - old reason\n"
                        "tests/test_a.py::test_ok | fixed since\nERROR tests/test_c.py::test_absent\n", encoding="utf-8")
    ids = ops_tests.load_baseline(baseline)
    assert ids == {"tests/test_a.py::TestGroup::test_method", "tests/test_a.py::test_ok", "tests/test_c.py::test_absent"}
    diff = ops_tests.differential(report, ids)
    assert diff == {"new": ["tests/test_b.py::test_param[2]"], "unchanged": ["tests/test_a.py::TestGroup::test_method"],
                    "fixed": ["tests/test_a.py::test_ok"], "not_run": ["tests/test_c.py::test_absent"]}
    rendered = ops_tests.render_report(report, log=tmp_path / "run.log", timings=tmp_path / "run.timings.sqlite", diff=diff, baseline=baseline)
    assert "counts: 2 passed, 1 failed, 1 error, 1 xfailed" in rendered and "slower than 10s: tests/test_a.py::test_slow (11.2s)" in rendered
    assert "  FAILED tests/test_a.py::TestGroup::test_method\n    E       assert False" in rendered
    assert "1 new, 1 fixed, 1 unchanged, 1 not run" in rendered and "  NEW     tests/test_b.py::test_param[2]" in rendered
    # Without a junit file the log still yields the ids; nothing is invented about durations.
    missing = ops_tests.junit_report(tmp_path / "absent.xml", log)
    assert not missing["junit_present"] and [f["node"] for f in missing["failures"]] == [
        "tests/test_a.py::TestGroup::test_method", "tests/test_b.py::test_param[2]"] and missing["slow"] == []


def test_run_tests_report_groups_failures_that_end_in_the_same_error_text() -> None:
    def failure(node: str, *lines: str) -> dict:
        return {"node": node, "status": "FAILED", "lines": list(lines), "duration_s": 0.1}

    report = {"counts": {"failed": 5}, "elapsed_s": 1.0, "slow": [], "ran": [], "junit": "x.xml", "junit_present": True,
              "failures": [
                  failure("tests/a.py::t1", "E   AttributeError: 'NoneType' object has no attribute 'encode'"),
                  failure("tests/a.py::t2", "E   some earlier line", "E     AttributeError:  'NoneType' object has no attribute 'encode'"),
                  failure("tests/b.py::t3", "E   Failed at <object at 0x7f0000000001>"),
                  failure("tests/b.py::t4", "E   Failed at <object at 0x7f0000000abc>"),
                  failure("tests/c.py::t5", "E   assert 1 == 2"),
                  {"node": "tests/c.py::t6", "status": "ERROR", "lines": [], "duration_s": None}]}
    groups = ops_tests.shared_error_groups(report)
    assert groups == [
        {"signature": "AttributeError: 'NoneType' object has no attribute 'encode'", "count": 2,
         "nodes": ["tests/a.py::t1", "tests/a.py::t2"]},
        {"signature": "Failed at <object at 0x…>", "count": 2, "nodes": ["tests/b.py::t3", "tests/b.py::t4"]}]
    rendered = ops_tests.render_report(report, log=Path("run.log"), timings=Path("run.sqlite"), diff=None, baseline=None)
    assert "shared error text: 2 group(s)" in rendered
    assert "  2 failures end in: AttributeError: 'NoneType' object has no attribute 'encode'\n    tests/a.py::t1" in rendered
    assert "assert 1 == 2" in rendered and "end in: assert 1 == 2" not in rendered, "a group of one is not reported"
    assert ops_tests.shared_error_groups({"failures": []}) == []


def test_run_tests_baseline_differential_is_the_verdict_and_writes_a_report(box: Sandbox) -> None:
    box.pytest_output.write_text("FAILED tests/a.py::test_old - assert 0\nFAILED tests/b.py::test_new - boom\n"
                                 "2 failed, 5 passed in 1.20s\n", encoding="utf-8")
    baseline = box.base / "baseline.txt"
    baseline.write_text("tests/a.py::test_old\n", encoding="utf-8")
    environment = {"APPSEC_PYTHON": box.install_fake_python(), "FAKE_PYTEST_RC": "1"}
    result = box.run("run-tests", "--baseline", str(baseline), "--write-baseline", str(box.base / "next.txt"),
                     "--", "tests/a.py", extra=environment)
    assert result.returncode == 1, result.stdout
    assert "1 new, 0 fixed, 1 unchanged, 0 not run" in result.stdout and "  NEW     tests/b.py::test_new" in result.stdout
    assert "junit: " in result.stdout and "(missing)" in result.stdout, "the fake pytest writes no junit file; the report says so"
    report_path = Path(next(line for line in result.stdout.splitlines() if line.startswith("report: ")).removeprefix("report: "))
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["exit_code"] == 1 and report["differential"]["new"] == ["tests/b.py::test_new"]
    assert "--junitxml=test/tmp/tests-custom-" in " ".join(report["command"]) and "junit_family=legacy" in report["command"]
    assert (box.base / "next.txt").read_text(encoding="utf-8") == "FAILED tests/a.py::test_old\nFAILED tests/b.py::test_new\n"
    # Only baseline failures left: the differential verdict is success even though pytest exited 1.
    box.pytest_output.write_text("FAILED tests/a.py::test_old - assert 0\n1 failed, 6 passed in 1.00s\n", encoding="utf-8")
    assert box.run("run-tests", "--baseline", str(baseline), "--", "tests/a.py", extra=environment).returncode == 0
    assert box.run("run-tests", "--baseline", str(box.base / "missing.txt"), "--dry-run", "--", "tests/a.py").returncode == 2


# -- python helpers -------------------------------------------------------------------------------
@pytest.mark.parametrize("suite", sorted(ops_tests.SUITES))
def test_every_suite_names_existing_paths(suite: str) -> None:
    arguments = ops_tests.suite_arguments(REPOSITORY, suite)
    paths = [item for item in arguments if not item.startswith("-")]
    assert paths and all((REPOSITORY / item).exists() for item in paths)


def test_fast_suite_excludes_live_and_integration_tests() -> None:
    arguments = ops_tests.suite_arguments(REPOSITORY, "fast")
    assert "--ignore=tests/live" in arguments and "--ignore=tests/integration" in arguments
    assert "--ignore-glob=tests/test_live_*.py" in arguments
    assert "tests/live" in ops_tests.suite_arguments(REPOSITORY, "live")


def test_parse_output_separates_known_from_new_failures() -> None:
    text = "FAILED a.py::one - x\nERROR b.py::two - y\nFAILED a.py::one - x\n= 1 failed, 1 error, 7 passed, 2 skipped in 3s =\n"
    result = ops_tests.parse_output(text, {"a.py::one": "known"})
    assert result.known == ["a.py::one"] and result.failures == ["b.py::two"]
    assert result.counts == {"failed": 1, "error": 1, "passed": 7, "skipped": 2}


def test_acceptance_public_dispatch_has_explicit_strict_budgets_without_xdist() -> None:
    environment = {key: value for key, value in os.environ.items() if not key.startswith("APPSEC_NATIVE_")}
    command = [sys.executable, str(REPOSITORY / "deploy" / "dagster" / "bin" / "ops.py"),
               "run-tests", "--acceptance", "quick", "--workers", "2",
               "--deadline", "30", "--case-deadline", "20", "--dry-run"]
    result = subprocess.run(command, cwd=REPOSITORY, env=environment, text=True, capture_output=True,
                            timeout=20, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    plan = json.loads(result.stdout)
    assert plan["strict"] and plan["workers"] == 2
    assert plan["deadline_seconds"] == 30 and plan["case_deadline_seconds"] == 20
    assert plan["nodes"] and "-n auto" not in result.stdout


def test_acceptance_native_host_entrypoint_forwards_options_without_deployment_state() -> None:
    environment = {**os.environ, "APPSEC_PYTHON": sys.executable, "APPSEC_REPO_ROOT": str(REPOSITORY),
                   "APPSEC_NATIVE_CONFIG": "must-not-reach-compose"}
    if os.name == "nt":
        shell = shutil.which("powershell")
        assert shell, "Windows acceptance forwarding requires the native PowerShell host"
        command = [shell, "-NoProfile", "-File", str(SCRIPTS / "run-tests.ps1"),
                   "-Acceptance", "quick", "-Workers", "2", "-Deadline", "30", "-CaseDeadline", "20", "-DryRun"]
    else:
        shell = shutil.which("bash")
        assert shell, "Linux acceptance forwarding requires Bash"
        command = [shell, str(SCRIPTS / "run-tests.sh"), "--acceptance", "quick",
                   "--workers", "2", "--deadline", "30", "--case-deadline", "20", "--dry-run"]
    result = subprocess.run(command, cwd=REPOSITORY, env=environment, text=True, capture_output=True,
                            timeout=30, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    plan = json.loads(next(line for line in result.stdout.splitlines() if line.startswith("{")))
    assert plan["workers"] == 2 and plan["deadline_seconds"] == 30 and plan["case_deadline_seconds"] == 20
    assert plan["strict"] and "docker" not in result.stdout


def test_watch_prints_each_job_once_across_polls() -> None:
    watch = ops.Watch(total=2)
    snapshot = run(UUID_ONE, "STARTED", start=T0, steps=[step("a__begin", "SUCCESS", T0 + 60, T0 + 61)])
    assert watch.update(snapshot) == ["[   1.0 min] started a (1/2 jobs)"]
    assert watch.update(snapshot) == []
    assert watch.update({**snapshot, "status": "SUCCESS", "endTime": T0 + 120})[-1].startswith("FINAL SUCCESS after 2.0 min")


@pytest.mark.skipif(os.name == "nt", reason="legacy /opt/app mount contract requires POSIX path semantics")
def test_resolve_target_and_overlay_validate_their_inputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ops, "ROOT", tmp_path)
    (tmp_path / "targets" / "demo").mkdir(parents=True)
    (tmp_path / "test" / "acceptance" / "set").mkdir(parents=True)
    (tmp_path / "test" / "acceptance" / "set" / "o.toml").write_text("x=1", encoding="utf-8")
    assert ops.resolve_target("demo") == "/opt/app/targets/demo"
    assert ops.resolve_target("/opt/app/targets/x/") == "/opt/app/targets/x"
    for bad in ("../etc", "a/b", ""):
        with pytest.raises(ops.OpsError):
            ops.resolve_target(bad)
    with pytest.raises(ops.OpsError) as missing:
        ops.resolve_target("nope")
    assert missing.value.code == ops.NOT_FOUND
    assert ops.resolve_overlay("set/o.toml") == "/opt/app/test/acceptance/set/o.toml"
    assert ops.resolve_overlay("none") == ""
    from appsec_review.inference.recording import MODES
    assert {ops.resolve_recording(mode) for mode in ops.RECORDING_MODES} == {"", *MODES}


def test_effective_settings_carry_running_values_and_report_changes() -> None:
    code = ops.Container("1", "n", "code-location", "running", "healthy", "i", (), {
        ops.TARGET_VARIABLE: "/a", ops.RECORDING_VARIABLE: ""})
    settings, changed = ops.effective_settings([code], {})
    # The explicit empty recording is carried as empty, so .env cannot resurrect an old value on restart.
    assert settings == {ops.TARGET_VARIABLE: "/a", ops.RECORDING_VARIABLE: ""} and not changed
    settings, changed = ops.effective_settings([code], {ops.TARGET_VARIABLE: "/b"})
    assert settings == {ops.TARGET_VARIABLE: "/b", ops.RECORDING_VARIABLE: ""} and changed
    assert ops.effective_settings([], {ops.TARGET_VARIABLE: "/b"}) == ({ops.TARGET_VARIABLE: "/b"}, False)


def test_a_running_container_is_preferred_over_a_stopped_leftover_of_the_same_service() -> None:
    stopped = ops.Container("1", "old", "code-location", "exited", "none", "i", (), {ops.OVERLAY_VARIABLE: "/old.toml"})
    running = ops.Container("2", "new", "code-location", "running", "healthy", "i", (), {ops.OVERLAY_VARIABLE: ""})
    assert ops.by_service([running, stopped])["code-location"] is running
    assert ops.by_service([stopped, running])["code-location"] is running
    assert ops.effective_settings([stopped, running], {})[0] == {ops.OVERLAY_VARIABLE: ""}


def test_redact_hides_tokens_and_truncates() -> None:
    text = "failed with sk-ant-api03-abcdef and Bearer abc.def and " + "x" * 80
    cleaned = ops.redact(text, 500)
    assert "sk-ant" not in cleaned and "abc.def" not in cleaned and "xxxx" not in cleaned
    assert len(ops.redact("y " * 500)) <= 400


# -- runtime profile ------------------------------------------------------------------------------
def test_stack_start_passes_the_requested_profile_to_lifecycle_and_prints_it(box: Sandbox) -> None:
    box.dagster.runs()
    dev = box.run("stack-start", "--no-probe")
    assert dev.returncode == 0 and f"profile: {ops.deployment_profile(box.repo / 'deploy' / 'dagster' / '.env')}" in dev.stdout and "more capable models" not in dev.stdout
    assert ops.PROFILE_VARIABLE not in box.lifecycle_calls()[-1]["env"]
    prod = box.run("stack-start", "--no-probe", "--profile", "prod")
    assert prod.returncode == 0, prod.stdout + prod.stderr
    assert box.lifecycle_calls()[-1]["env"][ops.PROFILE_VARIABLE] == "prod"
    assert "profile: prod" in prod.stdout and "more capable models" in prod.stdout


def test_profile_must_be_dev_or_prod(box: Sandbox) -> None:
    for script in ("stack-start", "stack-restart", "stack-rebuild", "review-start"):
        assert box.run(script, "--profile", "staging").returncode == 2


def test_stack_restart_carries_the_running_profile_over_and_switches_it_when_asked(box: Sandbox) -> None:
    box.stack(settings={ops.PROFILE_VARIABLE: "prod"})
    box.dagster.runs()
    assert box.run("stack-restart", "--no-probe").returncode == 0
    assert [stack_settings(call) for call in box.lifecycle_calls()] == [{ops.PROFILE_VARIABLE: "prod"}] * 2
    assert box.run("stack-restart", "--no-probe", "--profile", "dev").returncode == 0
    assert stack_settings(box.lifecycle_calls()[-1]) == {ops.PROFILE_VARIABLE: "dev"}


@pytest.mark.parametrize("profile", ["prod", "copilot-prod"])
def test_changing_the_profile_of_a_running_stack_is_guarded_by_active_runs(box: Sandbox, profile: str) -> None:
    box.dagster.runs(run(UUID_ONE, "STARTED", app=APP_ID))
    assert box.run("stack-restart", "--profile", profile).returncode == 3
    assert box.lifecycle_calls() == []


@pytest.mark.parametrize("profile", ["prod", "copilot-prod"])
def test_stack_rebuild_takes_the_profile(box: Sandbox, profile: str) -> None:
    box.dagster.runs()
    assert box.run("stack-rebuild", "--no-probe", "--profile", profile).returncode == 0
    assert [call["env"][ops.PROFILE_VARIABLE] for call in box.lifecycle_calls()] == [profile, profile]


def test_review_start_selects_the_profile_per_run_within_the_provider_family(box: Sandbox) -> None:
    box.dagster.runs()
    refused = box.run("review-start", "--profile", "copilot-prod", "--dry-run")
    assert refused.returncode == 3 and "stack-restart --profile copilot-prod" in refused.stderr
    assert "profile:   dev (container default)" in box.run("review-start", "--dry-run").stdout
    accepted = box.run("review-start", "--profile", "prod", "--id-wait", "1")
    assert accepted.returncode == 0, accepted.stdout + accepted.stderr
    assert "profile:   prod (requested)" in accepted.stdout and "more capable models" in accepted.stdout
    argv = next(call for call in box.docker_calls() if "launch" in call)
    tags = json.loads(argv[argv.index("--tags") + 1])
    assert tags["appsec/profile"] == "prod" and tags["appsec/overlay"] == "none"
    assert review_run.read_submission(box.repo)["identity"]["configuration"]["profile"] == "prod"


def test_review_start_keeps_a_copilot_stack_on_copilot_profiles(box: Sandbox) -> None:
    box.stack(settings={ops.PROFILE_VARIABLE: "copilot-dev"})
    box.dagster.runs()
    refused = box.run("review-start", "--profile", "dev", "--dry-run")
    assert refused.returncode == 3 and "stack-restart --profile dev" in refused.stderr
    copilot = box.run("review-start", "--profile", "copilot-prod", "--dry-run")
    assert copilot.returncode == 0, copilot.stdout + copilot.stderr
    assert "profile:   copilot-prod (requested)" in copilot.stdout
    assert "profile:   copilot-dev (container default)" in box.run("review-start", "--dry-run").stdout


def test_stack_status_shows_the_profile(box: Sandbox) -> None:
    box.dagster.runs()
    assert "profile: dev" in box.run("stack-status").stdout
    box.stack(settings={ops.PROFILE_VARIABLE: "prod"})
    assert "profile: prod" in box.run("stack-status").stdout


@pytest.mark.parametrize("profile", ["copilot-dev", "copilot-dev-astra-6.2", "copilot-dev-gemini",
                                    "copilot-dev-opus-5.5", "copilot-prod", "copilot-carbon-prod",
                                    "copilot-prod-astra-6.2", "copilot-prod-opus-5.5"])
def test_copilot_stack_keeps_its_overlay_image_and_account_probe(box: Sandbox, profile: str) -> None:
    box.stack(settings={ops.PROFILE_VARIABLE: profile},
              files=[str(box.deploy / "compose.yaml"), str(box.deploy / "compose.copilot.yaml")])
    box.dagster.runs()
    result = box.run("stack-start", "--profile", profile)
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("more capable models" in result.stdout) == (
        profile in {"copilot-prod", "copilot-carbon-prod", "copilot-prod-astra-6.2", "copilot-prod-opus-5.5"}
    )
    if profile == "copilot-carbon-prod":
        assert "Gemini 4 Carbon high across all roles" in result.stdout
    if profile == "copilot-prod-astra-6.2":
        assert "GPT 6.2 Astra high across all roles" in result.stdout
    if profile == "copilot-prod-opus-5.5":
        assert "Claude Opus 5.5 high across all roles" in result.stdout
    if profile in {"copilot-dev", "copilot-dev-astra-6.2", "copilot-dev-gemini", "copilot-dev-opus-5.5"}:
        assert "prod-like per-call token limits, timeouts, turns" in result.stdout
        assert "24h review timeout, all packages" in result.stdout
    assert "model catalog  ok" in result.stdout
    probes = [call for call in box.docker_calls() if "exec" in call and "-c" in call]
    assert any("copilot_sdk import verify" in call[-1] for call in probes)
    assert not any("claude" in call for call in box.docker_calls())
    assert box.lifecycle_calls()[-1]["env"][ops.PROFILE_VARIABLE] == profile
    assert ops.image_tag(profile).endswith("-copilot")
    stopped = box.run("stack-stop")
    assert stopped.returncode == 0, stopped.stdout + stopped.stderr
    assert box.lifecycle_calls()[-1]["env"][ops.PROFILE_VARIABLE] == profile


@pytest.mark.parametrize("name", ["stack-start", "stack-restart", "stack-rebuild", "review-start"])
def test_powershell_twins_take_a_profile_parameter(name: str) -> None:
    text = (SCRIPTS / f"{name}.ps1").read_text(encoding="utf-8")
    match = re.search(r"\[ValidateSet\(([^)]*)\)\]\[string\]\$Profile", text)
    assert match and re.findall(r"'([^']+)'", match[1]) == list(ops.PROFILES)
    assert "--profile" in real(name, "--help").stdout


def test_powershell_review_start_offers_the_same_restart_options() -> None:
    text = (SCRIPTS / "review-start.ps1").read_text(encoding="utf-8")
    usage = real("review-start", "--help").stdout
    for parameter, option in (("ParentRunId", "--parent-run-id"), ("RestartFromJob", "--restart-from-job"),
                              ("RestartFromStep", "--restart-from-step"), ("LeftOutJob", "--left-out-job")):
        assert f"${parameter}" in text and option in usage


@pytest.mark.parametrize("profile,model", [
    pytest.param("copilot-dev-astra-6.2", "GPT 6.2 Astra high", id="astra"),
    pytest.param("copilot-dev-gemini", "Gemini 4 Carbon high", id="gemini"),
    pytest.param("copilot-dev-opus-5.5", "Claude Opus 5.5 high", id="opus"),
])
def test_comparison_profile_launch_uses_exact_tags_and_copilot_preflight(box, profile, model):
    box.stack(settings={ops.PROFILE_VARIABLE: "copilot-dev"})
    box.dagster.runs()
    result = box.run("review-start", "--profile", profile, "--id-wait", "1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"profile:   {profile} (requested)" in result.stdout
    assert model in result.stdout and "prod-like per-call token limits, timeouts, turns" in result.stdout
    calls = box.docker_calls()
    probe = next(call for call in calls if "exec" in call and "-c" in call and "copilot_sdk" in call[-1])
    assert f"verify({profile!r})" in probe[-1]
    launch = next(call for call in calls if "launch" in call)
    assert calls.index(probe) < calls.index(launch)
    assert json.loads(launch[launch.index("--tags") + 1])["appsec/profile"] == profile
    assert review_run.read_submission(box.repo)["identity"]["configuration"]["profile"] == profile
    assert box.lifecycle_calls() == []
    assert not any("claude" in call for call in calls)


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="Linux pwsh is not installed; PowerShell profile execution unverified")
@pytest.mark.parametrize("name", ["stack-start", "stack-restart", "stack-rebuild", "review-start"])
@pytest.mark.parametrize("profile", ["copilot-dev-astra-6.2", "copilot-dev-gemini", "copilot-dev-opus-5.5"], ids=["astra", "gemini", "opus"])
def test_powershell_accepts_comparison_profiles_without_launching(name, profile):
    result = subprocess.run(["pwsh", "-NoProfile", "-File", str(SCRIPTS / f"{name}.ps1"),
                             "-Profile", profile, "-Help"], text=True, capture_output=True,
                            env={**os.environ, "APPSEC_PYTHON": sys.executable}, timeout=8, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "--profile" in result.stdout


# -- run-readiness --------------------------------------------------------------------------------
class FakeHost(ops_readiness.Host):
    """Records every command; answers from a table keyed on the command's first words."""

    def __init__(self, root: Path, log_dir: Path, *, dry_run: bool, answers: dict[str, object] | None = None,
                 present: set[str] | None = None) -> None:
        super().__init__(root, log_dir, dry_run=dry_run)
        self.commands: list[list[str]] = []
        self.answers = answers or {}
        self.present = present if present is not None else {".venv/bin/appsec-review"}
        self.tools = {"docker", "findmnt", "openssl", "git", "sudo"}

    def run(self, argv, step, *, capture=False, check=True, cwd=None, timeout=None):
        argv = [str(a) for a in argv]
        self.commands.append(argv)
        matches = [k for k in self.answers if k in " ".join(argv)]
        key = max(matches, key=len) if matches else None  # the most specific answer wins
        answer = self.answers.get(key, "") if key else ""
        code = 0
        if isinstance(answer, tuple):
            answer, code = answer
        if check and code != 0:
            raise ops_readiness.ReadinessError(f"{argv[0]} exited {code}")
        return subprocess.CompletedProcess(argv, code, stdout=str(answer) + "\n", stderr="")

    def which(self, name):
        return f"/usr/bin/{name}" if name in self.tools else None

    def exists(self, path):
        return any(str(path).endswith(p) for p in self.present)

    def writable(self, path):
        return str(path) in self.present


def _readiness(tmp_path: Path, *arguments: str, **host_kwargs) -> tuple[int, FakeHost, str]:
    args = ops.build_parser().parse_args(["run-readiness", *arguments])
    holder: dict[str, FakeHost] = {}

    def factory(root, log_dir, *, dry_run):
        holder["host"] = FakeHost(root, log_dir, dry_run=dry_run, **host_kwargs)
        return holder["host"]

    import io, contextlib
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ops_readiness.run(args, tmp_path, host_factory=factory)  # reports its own errors; never raises
    return code, holder["host"], out.getvalue() + err.getvalue()


GOOD_HOST = {"docker context show": "default", "docker info": "27.3.1 overlay2", "findmnt": "ext4",
             "git status --porcelain --untracked-files=no": "", "git status --porcelain --untracked-files=normal": "",
             "git rev-parse --short HEAD": "abc1234", "openssl version": "OpenSSL 3.0.13"}


def test_run_readiness_runs_six_steps_and_commits_only_the_public_anchor(tmp_path: Path) -> None:
    answers = {**GOOD_HOST, "git status --porcelain -- deploy/dagster/trusted-keys": "?? deploy/dagster/trusted-keys/ab.pem"}
    args = ops.build_parser().parse_args(["run-readiness", "--host-label", "HAL5000 WSL", "--jobs", "3"])
    host = FakeHost(tmp_path, tmp_path / "logs", dry_run=False, answers=answers)
    import io, contextlib
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert ops_readiness.run(args, tmp_path, host_factory=lambda *a, **k: host) == 0
    joined = [" ".join(c) for c in host.commands]
    order = [next(i for i, c in enumerate(joined) if marker in c) for marker in (
        "docker context show", "signing keygen", "export-trust-anchor", "git commit -q -m Trust anchor: HAL5000 WSL operator public key",
        "install-trust-anchors", "build.py validate", "build --all --jobs 3 --continue-on-error", "smoke --all", "build.py report",
        "update-image-pins --write",
        "sudo install -d -m 0755", "sign-image --all-pinned", "compile-codeql-queries.sh")]
    assert order == sorted(order), joined
    # The envelope directory is made once for the operator (HAL5000: /var/lib "Permission denied"), never with -R.
    mkdir = next(c for c in host.commands if c[:3] == ["sudo", "install", "-d"])
    assert mkdir[-1] == "/var/lib/appsec-review/signing/images" and "-R" not in mkdir
    assert len([c for c in joined if c.startswith("git commit ")]) == 1
    assert not any(c in {"git add -A", "git add -u"} for c in joined)
    assert "no tracked pin edits or commit" in out.getvalue()
    assert not any("git push" in c for c in joined)
    assert "finished steps 1-5" in out.getvalue()


def test_run_readiness_refuses_the_wrong_docker_context_a_non_ext4_checkout_and_a_dirty_tree(tmp_path: Path) -> None:
    code, host, out = _readiness(tmp_path, answers={**GOOD_HOST, "docker context show": "desktop-linux"})
    assert code == ops.REFUSED and "desktop-linux" in out and "docker context use default" in out
    assert "--docker-context desktop-linux" in out
    assert not any("build.py" in " ".join(c) for c in host.commands)
    # A Docker Desktop host declares its daemon; the same context then passes and names the re-pin commit.
    code, host, out = _readiness(tmp_path, "--only", "host", "--docker-context", "desktop-linux",
                                 answers={**GOOD_HOST, "docker context show": "desktop-linux"})
    assert code == 0 and "docker context: desktop-linux" in out
    code, _host, out = _readiness(tmp_path, answers={**GOOD_HOST, "findmnt": "9p"})
    assert code == ops.REFUSED and "9p" in out and "ext4" in out
    code, _host, out = _readiness(tmp_path, answers={**GOOD_HOST, "git status --porcelain --untracked-files=no": " M src/x.py"})
    assert code == ops.REFUSED and "uncommitted" in out
    # Untracked paths (an operator's acceptance output, say) are reported and left alone, never a refusal.
    code, _host, out = _readiness(tmp_path, "--only", "host",
                                  answers={**GOOD_HOST, "git status --porcelain --untracked-files=normal": "?? test/acceptance/AcceptanceTest/"})
    assert code == 0 and "left alone" in out and "AcceptanceTest" in out


def test_run_readiness_stops_at_a_failed_image_build_after_printing_the_report(tmp_path: Path) -> None:
    code, host, out = _readiness(tmp_path, "--from", "images", answers={"build --all": ("", 1)})
    assert code == ops.FAILED and "did not build" in out and "disabled in the catalog" in out
    joined = [" ".join(c) for c in host.commands]
    assert any("build.py report" in c for c in joined) and not any("smoke" in c for c in joined)
    assert not any("update-image-pins" in c for c in joined)


def test_run_readiness_sign_step_skips_the_sudo_mkdir_when_the_operator_already_owns_the_envelope_dir(
        tmp_path: Path) -> None:
    (tmp_path / "appsec-review.toml").write_text('[signing]\nimage_signatures_dir = "/srv/sigs"\n', encoding="utf-8")
    code, host, _ = _readiness(tmp_path, "--only", "sign", answers=GOOD_HOST,
                               present={".venv/bin/appsec-review", "/srv/sigs"})
    assert code == 0
    assert not any(c[:2] == ["sudo", "install"] for c in host.commands)
    code, host, _ = _readiness(tmp_path, "--only", "sign", answers=GOOD_HOST)
    assert code == 0
    assert [c[-1] for c in host.commands if c[:2] == ["sudo", "install"]] == ["/srv/sigs"]


def test_run_readiness_key_step_never_overwrites_an_existing_key_and_skips_an_unchanged_anchor(tmp_path: Path) -> None:
    code, host, out = _readiness(tmp_path, "--only", "key", answers={**GOOD_HOST},
                                 present={".venv/bin/appsec-review", "operator.pem"})
    assert code == 0
    joined = [" ".join(c) for c in host.commands]
    assert not any("keygen" in c for c in joined) and "never overwritten" in out
    assert any("export-trust-anchor" in c for c in joined) and not any("git commit" in c for c in joined)
    install = next(c for c in joined if "install-trust-anchors" in c)
    # Root-owned trust directory: elevate unless this process already is root.
    assert install.startswith("sudo ") == (os.geteuid() != 0)


def test_run_readiness_dry_run_prints_every_command_and_changes_nothing(tmp_path: Path) -> None:
    code, host, out = _readiness(tmp_path, "--dry-run", answers={})
    assert code == 0 and "(dry run)" in out
    assert not (tmp_path / "runs").exists()
    joined = "\n".join(" ".join(c) for c in host.commands)
    for marker in ("docker context show", "signing keygen", "build --all", "update-image-pins --write", "sign-image", "compile-codeql"):
        assert marker in joined
    assert subprocess.run(["bash", str(SCRIPTS / "run-readiness.sh"), "--only", "bogus"], capture_output=True).returncode == 2


def test_run_readiness_errors_reach_the_operator_as_exit_codes_not_tracebacks(tmp_path: Path, monkeypatch) -> None:
    """ops.py runs as __main__; a failure must be reported by this module, never escape as a traceback."""
    monkeypatch.setattr(ops_readiness, "Host", lambda root, log_dir, *, dry_run: FakeHost(
        root, log_dir, dry_run=dry_run, answers={**GOOD_HOST, "docker context show": "desktop-linux"}))
    monkeypatch.setattr(ops, "reject_native_environment", lambda: None)
    import io, contextlib
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ops.main(["run-readiness"])
    assert code == ops.REFUSED and "desktop-linux" in err.getvalue() and "resume with --from host" in out.getvalue()


@pytest.mark.parametrize("command", [
    ("stack-start", "--no-probe"),
    ("stack-restart", "--code-location-only", "--no-probe"),
], ids=["stack-start", "stack-restart-reload"])
def test_stack_bringup_and_reload_start_persisted_stopped_error_sensors(
        box: Sandbox, command: tuple[str, ...]) -> None:
    box.dagster.runs()
    box.dagster.script("OpsSensors", sensors_data({
        "wave1_canceled_state": "STOPPED",
        "wave1_failure_state": "STOPPED",
        "wave1_step_failure_state": "RUNNING",
    }))
    box.dagster.script(
        "OpsResetSensorCursor",
        reset_sensor_cursor_data("wave1_canceled_state"),
        reset_sensor_cursor_data("wave1_failure_state"),
    )
    box.dagster.script(
        "OpsStartSensor",
        start_sensor_data("wave1_canceled_state"),
        start_sensor_data("wave1_failure_state"),
    )
    result = box.run(*command)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "error sensors  ok (started wave1_canceled_state, wave1_failure_state)" in result.stdout
    reset = [call["sensorSelector"]["sensorName"] for call in box.dagster.calls("OpsResetSensorCursor")]
    started = [call["sensorSelector"]["sensorName"] for call in box.dagster.calls("OpsStartSensor")]
    assert reset == ["wave1_canceled_state", "wave1_failure_state"]
    assert started == ["wave1_canceled_state", "wave1_failure_state"]


# -- host-limits ----------------------------------------------------------------------------------
def test_host_limits_shows_the_named_values_and_nothing_else_of_the_local_files(tmp_path):
    import ops_host_limits

    (tmp_path / "deploy" / "dagster").mkdir(parents=True)
    (tmp_path / "data").mkdir()
    (tmp_path / "appsec-review.toml").write_text(
        "[review_policy.resources]\ncpu = 12\nmemory_mb = 16384\n"
        "[jobs.job_codeql_analysis.settings]\nthreads = 4\nram_mb = 8192\nconcurrency = 4\n", encoding="utf-8")
    (tmp_path / "data" / "local.toml").write_text(
        "[jobs.job_codeql_analysis.settings]\nthreads = 6\n"
        "[jobs.job_codeql_analysis.settings.windows_analysis]\nenabled = true\nconcurrency = 3\nimage = 'private-name'\n",
        encoding="utf-8")
    env = tmp_path / "deploy" / "dagster" / ".env"
    env.write_text("SOME_TOKEN=do-not-show\nAPPSEC_REVIEW_SLICE_MEMORY=40G\n"
                   "APPSEC_REVIEW_EXCLUSIONS_FILE=data/local.toml\n", encoding="utf-8")
    before = env.read_bytes()

    text = ops_host_limits.report(tmp_path, cpus=16, memory_bytes=48174 * 1024 ** 2, physical_bytes=64 * 1024 ** 3)

    rows = {line.split("  ")[0]: line.split() for line in text.splitlines()}
    assert rows["APPSEC_REVIEW_SLICE_MEMORY"][1:3] == ["42G", "40G"]
    assert rows["APPSEC_REVIEW_CODE_LOCATION_MEMORY"][1:4] == ["26g", "14g", "(default)"]
    assert rows["CodeQL threads"][2:4] == ["8", "6"]
    assert rows["CodeQL windows_analysis.concurrency"][2:4] == ["2", "3"]
    assert "do-not-show" not in text and "private-name" not in text and "SOME_TOKEN" not in text
    assert env.read_bytes() == before
