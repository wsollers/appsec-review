"""The settings of ``job_linked_binary_index``, which are facts about the host and its Windows containers."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .windows_build_script import FORBIDDEN_DOCKER_NETWORKS

WHERE = "jobs.job_linked_binary_index.settings"
_IMAGE = re.compile(r"[a-z0-9][A-Za-z0-9._/:-]{0,254}")
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
_HOST = re.compile(r"(?:tcp|npipe|ssh)://[!-~]{1,250}")


@dataclass(frozen=True, slots=True)
class LinkedBinarySettings:
    enabled: bool
    docker_context: str
    docker_host: str
    docker_network: str
    docker_image: str
    docker_image_id: str
    isolation: str
    tool_sha256: str
    threads: int
    memory_mb: int
    memory_wait_seconds: int
    free_disk_mb: int
    timeout_seconds: int
    total_timeout_seconds: int
    max_binaries: int
    binaries: tuple[str, ...]


def _text(pattern: re.Pattern[str]) -> Callable[[Any], bool]:
    return lambda value: isinstance(value, str) and (value == "" or pattern.fullmatch(value) is not None)


def _between(low: int, high: int) -> Callable[[Any], bool]:
    return lambda value: type(value) is int and low <= value <= high


def _patterns(value: Any) -> bool:
    return (isinstance(value, (list, tuple)) and len(set(map(str, value))) == len(value)
            and all(isinstance(item, str) and re.fullmatch(r"[^\s/\\][^/\\\0\n]{0,254}", item) for item in value))


_RULES: Mapping[str, tuple[Callable[[Any], bool], str]] = {
    "enabled": (lambda value: type(value) is bool, "must be true or false"),
    "docker_context": (_text(_NAME), "must be the name of a Docker context, or empty"),
    "docker_host": (_text(_HOST), "must be a tcp, npipe or ssh address, or empty"),
    "docker_network": (lambda value: _text(_NAME)(value) and value.lower() not in FORBIDDEN_DOCKER_NETWORKS,
                       "must be a private network without internet access"),
    "docker_image": (_text(_IMAGE), "must be an image tag, or empty"),
    "docker_image_id": (_text(_IMAGE_ID), "must be sha256:<64 hex>, or empty"),
    "isolation": (lambda value: value in ("process", "hyperv"), "must be process or hyperv"),
    "tool_sha256": (_text(_SHA256), "must be the SHA-256 of peelf-index.exe, or empty"),
    "threads": (_between(1, 64), "must be from 1 to 64"),
    "memory_mb": (_between(2048, 262_144), "must be from 2048 to 262144"),
    "memory_wait_seconds": (_between(0, 86_400), "must be from 0 to 86400"),
    "free_disk_mb": (_between(8192, 4_194_304), "must be from 8192 to 4194304"),
    "timeout_seconds": (_between(60, 172_800), "must be from 60 to 172800"),
    "total_timeout_seconds": (_between(60, 604_800), "must be from 60 to 604800"),
    "max_binaries": (_between(0, 100_000), "must be 0 (no limit) or a positive number"),
    "binaries": (_patterns, "must be a list of different file names or patterns such as \"*.dll\", without a folder"),
}
SETTING_NAMES = frozenset(_RULES)
_NEEDED = ("docker_network", "docker_image", "docker_image_id", "tool_sha256")


def problem(name: str, value: Any) -> str:
    """Why the value of one setting is wrong, or ""."""
    valid, text = _RULES[name]
    return "" if valid(value) else f"{WHERE}.{name} {text}"


def linked_binary_settings(settings: Mapping[str, Any]) -> LinkedBinarySettings:
    if set(settings) != SETTING_NAMES:
        raise ValueError(f"{WHERE} needs exactly these keys: {', '.join(sorted(SETTING_NAMES))}")
    for name, value in settings.items():
        if text := problem(name, value):
            raise ValueError(text)
    if settings["docker_context"] and settings["docker_host"]:
        raise ValueError(f"{WHERE} takes docker_context or docker_host, not both")
    if settings["enabled"]:
        if empty := [name for name in _NEEDED if not settings[name]]:
            raise ValueError(f"{WHERE}.enabled = true also needs {', '.join(empty)}")
    return LinkedBinarySettings(**{**settings, "binaries": tuple(settings["binaries"])})


__all__ = ["LinkedBinarySettings", "SETTING_NAMES", "linked_binary_settings", "problem"]
