"""Typed operator configuration for explicit Windows build scripts."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

ALLOWED_SHELLS = frozenset({"powershell", "pwsh", "cmd"})
ALLOWED_SCRIPT_EXTENSIONS = (".ps1", ".bat", ".cmd")
MAX_ARGUMENTS = 64
MAX_TIMEOUT_SECONDS = 86_400

_ALLOWED_KEYS = frozenset({
    "enabled",
    "script",
    "arguments",
    "shell",
    "working_directory",
    "timeout_seconds",
})


def _validate_no_control_chars(value: str, field_name: str) -> None:
    if "\x00" in value or "\r" in value or "\n" in value:
        raise ValueError(f"{field_name} must not contain NUL or newline characters")


def _validate_relative_path(value: Any, field_name: str, *, allow_dot: bool) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    _validate_no_control_chars(value, field_name)
    if not value or not value.strip():
        raise ValueError(f"{field_name} must be non-empty")
    if ":" in value or value.startswith(("/", "\\")):
        raise ValueError(f"{field_name} must be a relative path without drive or root prefix")
    normalized = value.replace("\\", "/")
    if normalized == ".":
        if allow_dot:
            return value
        raise ValueError(f"{field_name} must name a script file")
    if normalized.endswith("/"):
        raise ValueError(f"{field_name} must not end with a path separator")
    parts = normalized.split("/")
    for idx, part in enumerate(parts):
        if part == "" or part == "..":
            raise ValueError(f"{field_name} must be a relative path without '..' or empty segments")
        if part == "." and idx > 0:
            raise ValueError(f"{field_name} must not contain interior '.' segments")
    return value


def _validate_script_path(script: Any, *, enabled: bool) -> str:
    if not isinstance(script, str):
        raise ValueError("windows_build_script.script must be a string")
    _validate_no_control_chars(script, "windows_build_script.script")
    if not enabled and script == "":
        return ""
    validated = _validate_relative_path(script, "windows_build_script.script", allow_dot=False)
    if not validated.lower().endswith(ALLOWED_SCRIPT_EXTENSIONS):
        raise ValueError("windows_build_script.script must end in .ps1, .bat, or .cmd")
    leaf = validated.replace("\\", "/").rsplit("/", 1)[-1]
    if leaf in ALLOWED_SCRIPT_EXTENSIONS or leaf.startswith("-"):
        raise ValueError("windows_build_script.script must have a valid filename")
    return validated


def _coerce_arguments(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        raise ValueError("windows_build_script.arguments must be a list or tuple of strings")
    if len(raw) > MAX_ARGUMENTS:
        raise ValueError(f"windows_build_script.arguments exceeds max {MAX_ARGUMENTS} items")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("windows_build_script.arguments entries must be strings")
        _validate_no_control_chars(item, "windows_build_script.arguments")
        out.append(item)
    return tuple(out)


@dataclass(frozen=True, slots=True)
class WindowsBuildScriptSettings:
    enabled: bool = False
    script: str = ""
    arguments: tuple[str, ...] = ()
    shell: str = "powershell"
    working_directory: str = "."
    timeout_seconds: int = 21600

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("windows_build_script.enabled must be a boolean")
        _validate_script_path(self.script, enabled=self.enabled)
        coerced_args = _coerce_arguments(self.arguments)
        if type(self.arguments) is not tuple:
            object.__setattr__(self, "arguments", coerced_args)
        if not isinstance(self.shell, str) or self.shell not in ALLOWED_SHELLS:
            raise ValueError(f"windows_build_script.shell must be one of {sorted(ALLOWED_SHELLS)}")
        _validate_relative_path(self.working_directory, "windows_build_script.working_directory", allow_dot=True)
        if type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError(
                f"windows_build_script.timeout_seconds must be an integer in [1, {MAX_TIMEOUT_SECONDS}]"
            )


def parse_windows_build_script(value: Any) -> WindowsBuildScriptSettings | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError("windows_build_script must be a mapping")
    unknown = sorted(set(value) - _ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"windows_build_script has unknown keys: {', '.join(unknown)}")
    if "enabled" not in value or type(value["enabled"]) is not bool:
        raise ValueError("windows_build_script.enabled must be a boolean")
    kwargs: dict[str, Any] = {"enabled": value["enabled"]}
    if "script" in value:
        kwargs["script"] = value["script"]
    if "arguments" in value:
        kwargs["arguments"] = _coerce_arguments(value["arguments"])
    if "shell" in value:
        kwargs["shell"] = value["shell"]
    if "working_directory" in value:
        kwargs["working_directory"] = value["working_directory"]
    if "timeout_seconds" in value:
        kwargs["timeout_seconds"] = value["timeout_seconds"]
    parsed = WindowsBuildScriptSettings(**kwargs)
    if not parsed.enabled:
        return None
    return parsed


def build_windows_script_argv(settings: WindowsBuildScriptSettings) -> list[str]:
    if not isinstance(settings, WindowsBuildScriptSettings):
        raise TypeError("settings must be a WindowsBuildScriptSettings instance")
    if not settings.enabled:
        raise ValueError("cannot build command argv for disabled windows_build_script")
    if settings.shell == "powershell":
        return [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            settings.script,
            *settings.arguments,
        ]
    if settings.shell == "pwsh":
        return [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            settings.script,
            *settings.arguments,
        ]
    if settings.shell == "cmd":
        return [
            "cmd.exe",
            "/d",
            "/c",
            settings.script,
            *settings.arguments,
        ]
    raise ValueError(f"unsupported windows_build_script.shell: {settings.shell!r}")
