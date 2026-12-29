"""Focused unit tests for ``windows_build_script`` configuration and ``job_project_build`` hook."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

import pytest

from appsec_review.config import load_config
from appsec_review.config.windows_build_script import (
    WindowsBuildScriptSettings,
    build_windows_script_argv,
    parse_windows_build_script,
)
from appsec_review.jobs.job_project_build.job import (
    build_job as build_project_build_job,
    configured_windows_build_script_recipe,
)
from appsec_review.observability import EventLog
from appsec_review.runtime.job import JobContext

ROOT = Path(__file__).resolve().parents[1]


def test_parse_windows_build_script_disabled_and_none() -> None:
    assert parse_windows_build_script(None) is None
    assert parse_windows_build_script({"enabled": False}) is None
    assert parse_windows_build_script({"enabled": False, "script": ""}) is None
    assert parse_windows_build_script({"enabled": False, "script": "justBuildIt.ps1"}) is None


@pytest.mark.parametrize(
    ("shell", "script", "args", "expected_argv"),
    [
        (
            "powershell",
            "justBuildIt.ps1",
            ["-Configuration", "Release"],
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                "justBuildIt.ps1",
                "-Configuration",
                "Release",
            ],
        ),
        (
            "pwsh",
            "scripts/justBuildIt.ps1",
            ["-Target", "sample-product"],
            [
                "pwsh",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                "scripts/justBuildIt.ps1",
                "-Target",
                "sample-product",
            ],
        ),
        (
            "cmd",
            "tools\\compileSample.cmd",
            ["/clean", "/x64"],
            [
                "cmd.exe",
                "/d",
                "/c",
                "tools\\compileSample.cmd",
                "/clean",
                "/x64",
            ],
        ),
    ],
    ids=["powershell", "pwsh", "cmd"],
)
def test_parse_and_build_windows_script_argv(
    shell: str,
    script: str,
    args: list[str],
    expected_argv: list[str],
) -> None:
    parsed = parse_windows_build_script({
        "enabled": True,
        "script": script,
        "arguments": args,
        "shell": shell,
        "working_directory": "src/client",
        "timeout_seconds": 3600,
    })
    assert isinstance(parsed, WindowsBuildScriptSettings)
    assert parsed.enabled is True
    assert parsed.arguments == tuple(args)
    assert parsed.working_directory == "src/client"
    assert parsed.timeout_seconds == 3600
    assert build_windows_script_argv(parsed) == expected_argv


@pytest.mark.parametrize(
    "bad_mapping",
    [
        "not-a-dict",
        {},
        {"enabled": "true", "script": "justBuildIt.ps1"},
        {"enabled": 1, "script": "justBuildIt.ps1"},
        {"enabled": False, "unknown_key": "value"},
        {"enabled": False, "shell": "bash"},
        {"enabled": False, "timeout_seconds": True},
        {"enabled": False, "timeout_seconds": 0},
        {"enabled": False, "timeout_seconds": 86401},
        {"enabled": False, "working_directory": "../escape"},
        {"enabled": False, "arguments": "not-a-list"},
        {"enabled": False, "arguments": ["bad\narg"]},
        {"enabled": False, "script": "../escape.ps1"},
        {"enabled": True, "script": ""},
        {"enabled": True, "script": "../justBuildIt.ps1"},
        {"enabled": True, "script": "scripts/../justBuildIt.ps1"},
        {"enabled": True, "script": "/abs/justBuildIt.ps1"},
        {"enabled": True, "script": "C:\\repo\\justBuildIt.ps1"},
        {"enabled": True, "script": "\\\\server\\share\\justBuildIt.ps1"},
        {"enabled": True, "script": "justBuildIt.sh"},
        {"enabled": True, "script": ".ps1"},
        {"enabled": True, "script": "justBuildIt.ps1", "arguments": [f"a{i}" for i in range(65)]},
        {"enabled": True, "script": "justBuildIt.ps1", "arguments": ["nul\x00byte"]},
        {"enabled": True, "script": "justBuildIt.ps1", "working_directory": "C:\\work"},
    ],
)
def test_parse_windows_build_script_rejects_invalid_inputs(bad_mapping: object) -> None:
    with pytest.raises(ValueError):
        parse_windows_build_script(bad_mapping)


def test_disabled_settings_cannot_build_argv() -> None:
    disabled = WindowsBuildScriptSettings(enabled=False, script="justBuildIt.ps1")
    with pytest.raises(ValueError, match="disabled"):
        build_windows_script_argv(disabled)


def test_job_project_build_validator_and_recipe_helper(tmp_path: Path) -> None:
    assert configured_windows_build_script_recipe({}) is None
    assert configured_windows_build_script_recipe({"windows_build_script": {"enabled": False}}) is None

    recipe = configured_windows_build_script_recipe({
        "windows_build_script": {
            "enabled": True,
            "script": "justBuildIt.bat",
            "arguments": ["/release"],
            "shell": "cmd",
            "working_directory": ".",
            "timeout_seconds": 7200,
        },
    })
    assert recipe == {
        "id": "default",
        "configure_commands": [],
        "build_commands": [["cmd.exe", "/d", "/c", "justBuildIt.bat", "/release"]],
        "source_root": ".",
        "working_directory": ".",
        "environment": {},
        "timeout_seconds": 7200,
        "provenance": "operator-windows-build-script",
    }

    cfg = load_config(ROOT / "appsec-review.toml")
    base_job_cfg = cfg.job("job_project_build")
    project_build_job = build_project_build_job(infer=lambda *_a, **_kw: None)  # type: ignore[arg-type]

    def make_ctx(ws_value: object) -> JobContext:
        merged_settings = dict(base_job_cfg.settings)
        merged_settings["windows_build_script"] = ws_value
        updated_job_cfg = replace(base_job_cfg, settings=MappingProxyType(merged_settings))
        run_root = tmp_path / "run"
        attempt_root = run_root / "jobs/job_project_build/default/attempt_0001"
        attempt_root.mkdir(parents=True, exist_ok=True)
        return JobContext(
            run_id="run_001",
            attempt_id="attempt_0001",
            trigger="unit-test",
            repository_root=ROOT,
            run_root=run_root,
            attempt_root=attempt_root,
            metadata_root=tmp_path / "meta",
            orchestration=MappingProxyType({}),
            config=updated_job_cfg,
            events=EventLog(attempt_root / "logs/events.jsonl"),
            produces=project_build_job.produces,
            consumes=project_build_job.consumes,
        )

    valid_ctx = make_ctx({
        "enabled": True,
        "script": "justBuildIt.ps1",
        "arguments": ["-Fast"],
        "shell": "powershell",
        "working_directory": ".",
        "timeout_seconds": 1800,
    })
    for validator in project_build_job.input_validators:
        validator(valid_ctx, None)

    invalid_ctx = make_ctx({
        "enabled": True,
        "script": "../outside.ps1",
    })
    with pytest.raises(ValueError):
        for validator in project_build_job.input_validators:
            validator(invalid_ctx, None)
