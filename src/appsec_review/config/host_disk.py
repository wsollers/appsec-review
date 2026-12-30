"""The drive below a job's own disk, where the machine has one: Windows keeps a WSL disk as a file on it.

That file grows with what is written and never shrinks by itself, so the drive can be full while the disk inside
still shows free space. ``folder`` is any folder on that drive, as the job container sees it. The section is absent
on machines without such a drive, and nothing changes there.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Any


@dataclass(frozen=True, slots=True)
class HostDiskSettings:
    folder: str = ""                  # empty: there is no such drive, or it is not looked at
    keep_free_mb: int = 0             # free space of the drive that copies of a build workspace leave alone

    def view(self) -> dict[str, Any]:
        return asdict(self)


def valid_folder(value: Any) -> bool:
    return isinstance(value, str) and (value == "" or (
        value.isprintable() and PurePosixPath(value).is_absolute() and ".." not in PurePosixPath(value).parts))


def parse_host_disk(raw: Any) -> HostDiskSettings:
    if raw is None:
        return HostDiskSettings()
    if not isinstance(raw, Mapping):
        raise ValueError("[host_disk] must be a TOML table")
    unknown = sorted(set(raw) - set(HostDiskSettings().view()))
    if unknown:
        raise ValueError(f"unknown [host_disk] field(s): {', '.join(unknown)}")
    settings = HostDiskSettings(**raw)
    if not valid_folder(settings.folder):
        raise ValueError("host_disk.folder must be an absolute path in the job container, or empty")
    if type(settings.keep_free_mb) is not int or not 0 <= settings.keep_free_mb <= 2**31:
        raise ValueError(f"host_disk.keep_free_mb must be an integer in 0..{2**31}")
    return settings
