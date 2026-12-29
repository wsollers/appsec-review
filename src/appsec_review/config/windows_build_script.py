"""Typed operator configuration for explicit Windows container build scripts (single or multi-target)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
import json
import re
from types import MappingProxyType
from typing import Any

ALLOWED_SHELLS = frozenset({"powershell", "pwsh", "cmd"})
ALLOWED_LANGUAGES = frozenset({"cpp", "csharp"})
ALLOWED_ISOLATIONS = frozenset({"process", "hyperv"})
FORBIDDEN_DOCKER_NETWORKS = frozenset({"nat", "default", "host", "transparent", "l2bridge", "ics"})
ALLOWED_VCVARS_MODES = frozenset({"none", "auto", "explicit"})
ALLOWED_SCRIPT_EXTENSIONS = (".ps1", ".bat", ".cmd")
MAX_ARGUMENTS = 64
MAX_ENV_VARS = 64
MAX_TIMEOUT_SECONDS = 86_400
_BUILD_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_CONTEXT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_IMAGE_PIN_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_FORBIDDEN_ENV_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "PYTHONHOME",
})

WINDOWS_BUILD_SCRIPT_KEYS = frozenset({
    "id",
    "enabled",
    "language",
    "target_root",
    "script",
    "script_content",
    "arguments",
    "shell",
    "source_root",
    "working_directory",
    "clean_command",
    "script_handles_clean",
    "environment",
    "timeout_seconds",
    "stall_timeout_seconds",
    "docker_context",
    "docker_host",
    "docker_network",
    "docker_image",
    "docker_image_id",
    "isolation",
    "vcvars_mode",
    "vcvars_path",
    "artifact_directories",
    "mount_roots",
    "windows_scratch_root",
    "threads",
    "ram_mb",
    "max_parallel_compile_jobs",
    "min_compiled_files",
    "cpu_count",
    "memory_limit_gb",
})
_ALLOWED_KEYS = WINDOWS_BUILD_SCRIPT_KEYS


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
    script_content: str = ""
    arguments: tuple[str, ...] = ()
    shell: str = "powershell"
    working_directory: str = "."
    timeout_seconds: int = 21600
    id: str = "default"
    language: str = "cpp"
    target_root: str = "."
    source_root: str = "."
    clean_command: tuple[str, ...] = ()
    script_handles_clean: bool = True
    environment: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    stall_timeout_seconds: int = 1800
    docker_context: str = ""
    docker_host: str = "npipe:////./pipe/docker_windows"
    docker_network: str = "appsec-build-offline"
    docker_image: str = "audit-codeql-windows:custom-2.27.0"
    docker_image_id: str = ""
    isolation: str = "process"
    vcvars_mode: str = "none"
    vcvars_path: str = ""
    artifact_directories: tuple[str, ...] = ()
    mount_roots: tuple[str, ...] = ()
    windows_scratch_root: str = ""
    threads: int = 8
    ram_mb: int = 32768
    max_parallel_compile_jobs: int = 8
    min_compiled_files: int = 1
    cpu_count: int = 12
    memory_limit_gb: int = 48
    allow_host_paths: bool = False

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("windows_build_script.enabled must be a boolean")
        if type(self.allow_host_paths) is not bool:
            raise ValueError("windows_build_script.allow_host_paths must be a boolean")
        if not isinstance(self.id, str) or not _BUILD_ID_RE.fullmatch(self.id):
            raise ValueError("windows_build_script.id is invalid")
        if not isinstance(self.language, str) or self.language not in ALLOWED_LANGUAGES:
            raise ValueError(f"windows_build_script.language must be one of {sorted(ALLOWED_LANGUAGES)}")
        _validate_safe_path(
            self.target_root,
            "windows_build_script.target_root",
            allow_dot=True,
            allow_host_absolute=False,
        )
        _validate_script_path(self.script, enabled=self.enabled, allow_host_absolute=self.allow_host_paths)
        coerced_args = _coerce_str_tuple(self.arguments, "windows_build_script.arguments")
        if type(self.arguments) is not tuple:
            object.__setattr__(self, "arguments", coerced_args)
        coerced_clean = _coerce_str_tuple(self.clean_command, "windows_build_script.clean_command")
        if type(self.clean_command) is not tuple:
            object.__setattr__(self, "clean_command", coerced_clean)
        coerced_artifacts = _coerce_str_tuple(self.artifact_directories, "windows_build_script.artifact_directories")
        for item in coerced_artifacts:
            _validate_safe_path(
                item, "windows_build_script.artifact_directories", allow_dot=True, allow_host_absolute=self.allow_host_paths
            )
        if type(self.artifact_directories) is not tuple:
            object.__setattr__(self, "artifact_directories", coerced_artifacts)
        coerced_mounts = _coerce_str_tuple(self.mount_roots, "windows_build_script.mount_roots")
        for item in coerced_mounts:
            _validate_safe_path(
                item, "windows_build_script.mount_roots", allow_dot=False, allow_host_absolute=self.allow_host_paths
            )
        if type(self.mount_roots) is not tuple:
            object.__setattr__(self, "mount_roots", coerced_mounts)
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
        if not isinstance(self.docker_context, str):
            raise ValueError("windows_build_script.docker_context must be a string")
        _validate_no_control_chars(self.docker_context, "windows_build_script.docker_context")
        if self.docker_context and not _CONTEXT_NAME_RE.fullmatch(self.docker_context):
            raise ValueError("windows_build_script.docker_context is invalid")
        if not isinstance(self.docker_host, str):
            raise ValueError("windows_build_script.docker_host must be a string")
        _validate_no_control_chars(self.docker_host, "windows_build_script.docker_host")
        if not isinstance(self.script_content, str):
            raise ValueError("windows_build_script.script_content must be a string")
        if "\x00" in self.script_content or len(self.script_content.encode("utf-8")) > 1_048_576:
            raise ValueError("windows_build_script.script_content is invalid or exceeds 1 MiB")
        if not isinstance(self.docker_network, str) or not _CONTEXT_NAME_RE.fullmatch(self.docker_network):
            raise ValueError("windows_build_script.docker_network is invalid")
        if self.docker_network.lower() in FORBIDDEN_DOCKER_NETWORKS:
            raise ValueError(f"windows_build_script.docker_network forbids non-isolated network {self.docker_network!r}")
        if not isinstance(self.docker_image, str) or not self.docker_image.strip():
            raise ValueError("windows_build_script.docker_image must be a non-empty string")
        _validate_no_control_chars(self.docker_image, "windows_build_script.docker_image")
        if not isinstance(self.docker_image_id, str):
            raise ValueError("windows_build_script.docker_image_id must be a string")
        if self.docker_image_id and not _IMAGE_PIN_RE.fullmatch(self.docker_image_id):
            raise ValueError("windows_build_script.docker_image_id must match sha256:<64-hex>")
        if not isinstance(self.isolation, str) or self.isolation not in ALLOWED_ISOLATIONS:
            raise ValueError(f"windows_build_script.isolation must be one of {sorted(ALLOWED_ISOLATIONS)}")
        if not isinstance(self.vcvars_mode, str) or self.vcvars_mode not in ALLOWED_VCVARS_MODES:
            raise ValueError(f"windows_build_script.vcvars_mode must be one of {sorted(ALLOWED_VCVARS_MODES)}")
        if not isinstance(self.vcvars_path, str):
            raise ValueError("windows_build_script.vcvars_path must be a string")
        _validate_no_control_chars(self.vcvars_path, "windows_build_script.vcvars_path")
        if self.vcvars_mode == "explicit" and not self.vcvars_path.strip():
            raise ValueError("windows_build_script.vcvars_path is required when vcvars_mode is 'explicit'")
        if not isinstance(self.windows_scratch_root, str):
            raise ValueError("windows_build_script.windows_scratch_root must be a string")
        if self.windows_scratch_root:
            _validate_safe_path(
                self.windows_scratch_root,
                "windows_build_script.windows_scratch_root",
                allow_dot=False,
                allow_host_absolute=True,
            )
        coerced_env = _coerce_environment(self.environment)
        object.__setattr__(self, "environment", coerced_env)
        if type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError(
                f"windows_build_script.timeout_seconds must be an integer in [1, {MAX_TIMEOUT_SECONDS}]"
            )
        if type(self.stall_timeout_seconds) is not int or not 1 <= self.stall_timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError(
                f"windows_build_script.stall_timeout_seconds must be an integer in [1, {MAX_TIMEOUT_SECONDS}]"
            )
        for non_neg in ("threads", "ram_mb", "max_parallel_compile_jobs", "min_compiled_files", "cpu_count", "memory_limit_gb"):
            val = getattr(self, non_neg)
            if type(val) is not int or val < 0:
                raise ValueError(f"windows_build_script.{non_neg} must be a non-negative integer")

    @property
    def family(self) -> str:
        return "native" if self.language == "cpp" else "dotnet"

    @property
    def build_unit_id(self) -> str:
        return f"windows_script_{self.id}".replace("-", "_")

    def view(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "enabled": self.enabled,
            "language": self.language,
            "target_root": self.target_root.replace("\\", "/"),
            "script": self.script,
            "script_content": self.script_content,
            "arguments": list(self.arguments),
            "shell": self.shell,
            "source_root": self.source_root,
            "working_directory": self.working_directory,
            "clean_command": list(self.clean_command),
            "script_handles_clean": self.script_handles_clean,
            "environment": dict(self.environment),
            "timeout_seconds": self.timeout_seconds,
            "stall_timeout_seconds": self.stall_timeout_seconds,
            "docker_context": self.docker_context,
            "docker_host": self.docker_host,
            "docker_network": self.docker_network,
            "docker_image": self.docker_image,
            "docker_image_id": self.docker_image_id,
            "isolation": self.isolation,
            "vcvars_mode": self.vcvars_mode,
            "vcvars_path": self.vcvars_path,
            "artifact_directories": list(self.artifact_directories),
            "mount_roots": list(self.mount_roots),
            "windows_scratch_root": self.windows_scratch_root,
            "threads": self.threads,
            "ram_mb": self.ram_mb,
            "max_parallel_compile_jobs": self.max_parallel_compile_jobs,
            "min_compiled_files": self.min_compiled_files,
            "cpu_count": self.cpu_count,
            "memory_limit_gb": self.memory_limit_gb,
        }

    @property
    def identity(self) -> str:
        raw = json.dumps(self.view(), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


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
        "language",
        "target_root",
        "script",
    "script_content",
        "shell",
        "source_root",
        "working_directory",
        "script_handles_clean",
        "timeout_seconds",
        "stall_timeout_seconds",
        "docker_context",
        "docker_host",
    "docker_network",
        "docker_image",
        "docker_image_id",
        "isolation",
        "vcvars_mode",
        "vcvars_path",
        "windows_scratch_root",
        "threads",
        "ram_mb",
        "max_parallel_compile_jobs",
        "min_compiled_files",
        "cpu_count",
        "memory_limit_gb",
    ):
        if key in value:
            kwargs[key] = value[key]
    for tup_key in ("arguments", "clean_command", "artifact_directories", "mount_roots"):
        if tup_key in value:
            kwargs[tup_key] = _coerce_str_tuple(value[tup_key], f"windows_build_script.{tup_key}")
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


def configured_windows_build_scripts(
    settings_map: Mapping[str, Any] | None, *, allow_host_paths: bool = True
) -> tuple[WindowsBuildScriptSettings, ...]:
    if not isinstance(settings_map, Mapping):
        return ()
    items: list[WindowsBuildScriptSettings] = []
    seen_ids: set[str] = set()
    single = parse_windows_build_script(settings_map.get("windows_build_script"), allow_host_paths=allow_host_paths)
    if single is not None:
        items.append(single)
        seen_ids.add(single.id)
    for entry in parse_windows_build_scripts(settings_map.get("windows_build_scripts"), allow_host_paths=allow_host_paths):
        if entry.id in seen_ids:
            raise ValueError(f"windows_build_scripts has duplicate id: {entry.id!r}")
        seen_ids.add(entry.id)
        items.append(entry)
    return tuple(items)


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
