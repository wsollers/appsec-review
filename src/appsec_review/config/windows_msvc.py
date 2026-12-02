"""Operator-owned profile for the isolated Windows x64 MSBuild lane."""

from collections.abc import Mapping
from dataclasses import dataclass
import re
from typing import Any


def uses_windows_container(record: Mapping[str, Any]) -> bool:
    image = record.get("image")
    return isinstance(image, Mapping) and image.get("executor_kind") == "windows-container"


def windows_context(value: object) -> str:
    if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", value)
            or value in {"default", "desktop-linux"}):
        raise ValueError("windows_msvc requires a dedicated Windows Docker context")
    return value


@dataclass(frozen=True, slots=True)
class WindowsMsvcProfile:
    docker_context: str
    image_tag: str
    image_id: str
    toolset_version: str
    sdk_version: str
    cl_sha256: str
    link_sha256: str

    def __post_init__(self) -> None:
        fields = {
            "image_tag": r"[a-z0-9][a-z0-9./:_-]{0,254}",
            "image_id": r"sha256:[a-f0-9]{64}",
            "toolset_version": r"14\.[0-9]{1,3}\.[0-9]{1,6}",
            "sdk_version": r"10\.0\.[0-9]{1,6}\.[0-9]{1,6}",
            "cl_sha256": r"[a-f0-9]{64}",
            "link_sha256": r"[a-f0-9]{64}",
        }
        for field, pattern in fields.items():
            value = getattr(self, field)
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                raise ValueError(f"invalid windows_msvc.{field}")
        windows_context(self.docker_context)


def parse_windows_msvc(value: Any) -> WindowsMsvcProfile | None:
    if value is None:
        return None
    if not isinstance(value, Mapping) or type(value.get("enabled")) is not bool:
        raise ValueError("windows_msvc.enabled must be a boolean")
    expected = {"enabled"}
    if value["enabled"]:
        expected.update(WindowsMsvcProfile.__dataclass_fields__)
    if set(value) != expected:
        raise ValueError("windows_msvc fields differ from the selected profile contract")
    if not value["enabled"]:
        return None
    return WindowsMsvcProfile(**{k: v for k, v in value.items() if k != "enabled"})
