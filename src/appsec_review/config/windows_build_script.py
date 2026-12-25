"""Typed operator configuration for explicit Windows build scripts (single or multi-target)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import re
from types import MappingProxyType
from typing import Any

ALLOWED_SHELLS = frozenset({"powershell", "pwsh", "cmd"})
ALLOWED_SCRIPT_EXTENSIONS = (".ps1", ".bat", ".cmd")
MAX_ARGUMENTS = 64
MAX_ENV_VARS = 64
MAX_TIMEOUT_SECONDS = 86_400
_BUILD_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_FORBIDDEN_ENV_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "PYTHONHOME",
})

_ALLOWED_KEYS = frozenset({
    "id",
    "enabled",
    "script",
    "arguments",
    "shell",
    "source_root",
    "working_directory",
    "clean_command",
    "script_handles_clean",
    "environment",
    "timeout_seconds",
})


def _validate_no_control_chars(value: str, field_name: str) -> None:
    if "\x00" in value or "\r" in value or "\n" in value:
        raise ValueError(f"{field_name} must not contain NUL or newline characters")


def _validate_safe_path(value: Any, field_name: str, *, allow_dot: bool, allow_host_absolute: bool) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    _validate_no_control_chars(value, field_name)
    if not value or not value.strip():
        raise ValueError(f"{field_name} must be non-empty")
    normalized = value.replace("\\", "/")
    if normalized == ".":
        if allow_dot:
            return value
        raise ValueError(f"{field_name} must name a script file")
    is_win_drive = bool(re.match(r"^[A-Za-z]:/", normalized))
    is_posix_abs = normalized.startswith("/") and not normalized.startswith("//")
    if (":" in value or value.startswith(("/", "\\"))) and not (allow_host_absolute and (is_win_drive or is_posix_abs)):
        raise ValueError(f"{field_name} must be a safe path without unsupported prefix")
    if normalized.endswith("/") and not (allow_dot and (is_win_drive and len(normalized) == 3)):
        raise ValueError(f"{field_name} must not end with a path separator")
    check_body = normalized[3:] if is_win_drive else (normalized[1:] if is_posix_abs else normalized)
    parts = check_body.split("/") if check_body else []
    for idx, part in enumerate(parts):
        if part == "" or part == "..":
            raise ValueError(f"{field_name} must not contain '..' or empty segments")
        if part == "." and (idx > 0 or is_win_drive or is_posix_abs):
            raise ValueError(f"{field_name} must not contain interior '.' segments")
    return value


def _validate_script_path(script: Any, *, enabled: bool, allow_host_absolute: bool = False) -> str:
    if not isinstance(script, str):
        raise ValueError("windows_build_script.script must be a string")
    _validate_no_control_chars(script, "windows_build_script.script")
    if not enabled and script == "":
        return ""
    validated = _validate_safe_path(
        script, "windows_build_script.script", allow_dot=False, allow_host_absolute=allow_host_absolute
    )
    if not validated.lower().endswith(ALLOWED_SCRIPT_EXTENSIONS):
        raise ValueError("windows_build_script.script must end in .ps1, .bat, or .cmd")
    leaf = validated.replace("\\", "/").rsplit("/", 1)[-1]
    if leaf in ALLOWED_SCRIPT_EXTENSIONS or leaf.startswith("-"):
        raise ValueError("windows_build_script.script must have a valid filename")
    return validated


def _coerce_str_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{field_name} must be a list or tuple of strings")
    if len(raw) > MAX_ARGUMENTS:
        raise ValueError(f"{field_name} exceeds max {MAX_ARGUMENTS} items")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} entries must be strings")
        _validate_no_control_chars(item, field_name)
        out.append(item)
    return tuple(out)


def _coerce_environment(raw: Any) -> Mapping[str, str]:
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise ValueError("windows_build_script.environment must be a mapping of string keys to string values")
    if len(raw) > MAX_ENV_VARS:
        raise ValueError(f"windows_build_script.environment exceeds max {MAX_ENV_VARS} entries")
    cleaned: dict[str, str] = {}
    for k, v in sorted(raw.items()):
        if not isinstance(k, str) or not _ENV_KEY_RE.fullmatch(k):
            raise ValueError(f"windows_build_script.environment key is invalid: {k!r}")
        if k.upper() in _FORBIDDEN_ENV_KEYS:
            raise ValueError(f"windows_build_script.environment key is forbidden: {k!r}")
        if not isinstance(v, str):
            raise ValueError(f"windows_build_script.environment[{k!r}] must be a string")
        _validate_no_control_chars(v, f"windows_build_script.environment[{k!r}]")
        cleaned[k] = v
    return MappingProxyType(cleaned)


@dataclass(frozen=True, slots=True)
class WindowsBuildScriptSettings:
    enabled: bool = False
    script: str = ""
    arguments: tuple[str, ...] = ()
    shell: str = "powershell"
    working_directory: str = "."
    timeout_seconds: int = 21600
    id: str = "default"
    source_root: str = "."
    clean_command: tuple[str, ...] = ()
    script_handles_clean: bool = True
    environment: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    allow_host_paths: bool = False

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("windows_build_script.enabled must be a boolean")
        if type(self.allow_host_paths) is not bool:
            raise ValueError("windows_build_script.allow_host_paths must be a boolean")
        if not isinstance(self.id, str) or not _BUILD_ID_RE.fullmatch(self.id):
            raise ValueError("windows_build_script.id is invalid")
        _validate_script_path(self.script, enabled=self.enabled, allow_host_absolute=self.allow_host_paths)
        coerced_args = _coerce_str_tuple(self.arguments, "windows_build_script.arguments")
        if type(self.arguments) is not tuple:
            object.__setattr__(self, "arguments", coerced_args)
        coerced_clean = _coerce_str_tuple(self.clean_command, "windows_build_script.clean_command")
        if type(self.clean_command) is not tuple:
            object.__setattr__(self, "clean_command", coerced_clean)
        if type(self.script_handles_clean) is not bool:
            raise ValueError("windows_build_script.script_handles_clean must be a boolean")
        if self.enabled and not self.script_handles_clean and not coerced_clean:
            raise ValueError(
                "windows_build_script requires non-empty clean_command when script_handles_clean is false"
            )
        if not isinstance(self.shell, str) or self.shell not in ALLOWED_SHELLS:
            raise ValueError(f"windows_build_script.shell must be one of {sorted(ALLOWED_SHELLS)}")
        _validate_safe_path(
            self.working_directory,
            "windows_build_script.working_directory",
            allow_dot=True,
            allow_host_absolute=self.allow_host_paths,
        )
        _validate_safe_path(
            self.source_root,
            "windows_build_script.source_root",
            allow_dot=True,
            allow_host_absolute=self.allow_host_paths,
        )
        coerced_env = _coerce_environment(self.environment)
        object.__setattr__(self, "environment", coerced_env)
        if type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError(
                f"windows_build_script.timeout_seconds must be an integer in [1, {MAX_TIMEOUT_SECONDS}]"
            )


def parse_windows_build_script(value: Any, *, allow_host_paths: bool = False) -> WindowsBuildScriptSettings | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError("windows_build_script must be a mapping")
    unknown = sorted(set(value) - _ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"windows_build_script has unknown keys: {', '.join(unknown)}")
    if "enabled" not in value or type(value["enabled"]) is not bool:
        raise ValueError("windows_build_script.enabled must be a boolean")
    kwargs: dict[str, Any] = {"enabled": value["enabled"], "allow_host_paths": allow_host_paths}
    for key in (
        "id",
        "script",
        "shell",
        "source_root",
        "working_directory",
        "script_handles_clean",
        "timeout_seconds",
    ):
        if key in value:
            kwargs[key] = value[key]
    if "arguments" in value:
        kwargs["arguments"] = _coerce_str_tuple(value["arguments"], "windows_build_script.arguments")
    if "clean_command" in value:
        kwargs["clean_command"] = _coerce_str_tuple(value["clean_command"], "windows_build_script.clean_command")
    if "environment" in value:
        kwargs["environment"] = _coerce_environment(value["environment"])
    parsed = WindowsBuildScriptSettings(**kwargs)
    if not parsed.enabled:
        return None
    return parsed


def parse_windows_build_scripts(
    value: Any, *, allow_host_paths: bool = True
) -> tuple[WindowsBuildScriptSettings, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise ValueError("windows_build_scripts must be a list of tables")
    seen_ids: set[str] = set()
    out: list[WindowsBuildScriptSettings] = []
    for idx, entry in enumerate(value):
        if not isinstance(entry, Mapping):
            raise ValueError("windows_build_scripts entries must be tables")
        with_id = dict(entry)
        with_id.setdefault("id", f"build-{idx + 1}")
        parsed = parse_windows_build_script(with_id, allow_host_paths=allow_host_paths)
        if parsed is None:
            continue
        if parsed.id in seen_ids:
            raise ValueError(f"windows_build_scripts has duplicate id: {parsed.id!r}")
        seen_ids.add(parsed.id)
        out.append(parsed)
    return tuple(out)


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
