"""How many model calls, threads and worker processes one machine may run at once."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class CapacitySettings:
    """Where the dispatcher starts and how much memory it leaves alone; everything else is measured."""

    start_model_calls: int = 12
    host_memory_floor_mb: int = 4096
    memory_reserve_mb: int = 1024

    def view(self) -> dict[str, Any]:
        return asdict(self)


_FIELDS: dict[str, tuple[int, int]] = {
    "start_model_calls": (1, 4096),
    # An outside memory guard usually stops a run at 3,072 MB; new work has to stop well before that.
    "host_memory_floor_mb": (3584, 2**31),
    "memory_reserve_mb": (256, 2**31),
}


def parse_capacity(raw: Any) -> CapacitySettings:
    if raw is None:
        return CapacitySettings()
    if not isinstance(raw, Mapping):
        raise ValueError("[capacity] must be a TOML table")
    unknown = sorted(set(raw) - set(_FIELDS))
    if unknown:
        raise ValueError(f"unknown [capacity] field(s): {', '.join(unknown)}")
    values = {**CapacitySettings().view(), **raw}
    for key, (low, high) in _FIELDS.items():
        if type(values[key]) is not int or not low <= values[key] <= high:
            raise ValueError(f"capacity.{key} must be an integer in {low}..{high}")
    return CapacitySettings(**values)
