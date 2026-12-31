"""Closed resource and semantic settings for finding-seeded ESBMC analysis."""

from collections.abc import Mapping
from dataclasses import dataclass, fields
import re
from typing import Any


@dataclass(frozen=True, slots=True)
class EsbmcSettings:
    enabled: bool = False
    # The catalog tool, not an image tag or ID: a host that has not built the optional image must
    # still load its configuration and record a gap. A host pin is enforced when one is bound.
    tool_id: str = "tool-esbmc"
    max_scopes: int = 512
    max_seeds_per_scope: int = 512
    max_translation_units: int = 512
    max_functions: int = 1024
    max_output_bytes: int = 16 * 1024 * 1024
    max_source_bytes: int = 128 * 1024 * 1024
    max_source_files: int = 200000
    max_instructions: int = 2000000
    max_properties: int = 5000
    max_property_summaries: int = 16
    max_trace_steps: int = 24
    max_trace_value_chars: int = 200
    max_dependencies: int = 64
    memory_mib: int = 4096
    command_timeout_seconds: int = 60
    #: Stops one large function from using up the job's whole budget.
    function_timeout_seconds: int = 240
    total_timeout_seconds: int = 1200
    #: Paired by position: each input limit is checked with the unwind limit beside it.
    input_limits: tuple[int, ...] = (4, 16, 80)
    unwind_limits: tuple[int, ...] = (6, 20, 84)
    max_proof_runs: int = 4096

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("ESBMC enabled must be Boolean")
        if not isinstance(self.tool_id, str) or not re.fullmatch(r"tool-[a-z0-9][a-z0-9-]*", self.tool_id):
            raise ValueError("ESBMC tool_id must name a cataloged tool")
        upper = {
            "max_scopes": 10000, "max_seeds_per_scope": 10000, "max_translation_units": 10000,
            "max_functions": 10000, "max_output_bytes": 67108864, "max_source_bytes": 2147483648,
            "max_source_files": 1000000, "max_instructions": 10000000, "max_properties": 100000,
            "max_property_summaries": 256, "max_trace_steps": 256, "max_trace_value_chars": 2048,
            "max_dependencies": 1024, "memory_mib": 16384, "command_timeout_seconds": 600,
            "function_timeout_seconds": 3600, "total_timeout_seconds": 3600, "max_proof_runs": 100000,
        }
        for name, maximum in upper.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"ESBMC {name} must be an integer in 1..{maximum}")
        for name in ("input_limits", "unwind_limits"):
            values = getattr(self, name)
            if (not isinstance(values, tuple) or not 1 <= len(values) <= 3
                    or any(type(item) is not int or not 1 <= item <= 256 for item in values)
                    or tuple(sorted(set(values))) != values):
                raise ValueError(f"ESBMC {name} must contain 1..3 increasing integers in 1..256")
        if len(self.input_limits) != len(self.unwind_limits):
            raise ValueError("ESBMC input_limits and unwind_limits must have one entry per round")
        if any(unwind <= limit for limit, unwind in zip(self.input_limits, self.unwind_limits)):
            raise ValueError("each ESBMC unwind limit must exceed its input limit, or no loop over the input completes")
        if self.memory_mib < 512:
            raise ValueError("ESBMC memory_mib must be at least 512")
        if self.command_timeout_seconds > self.total_timeout_seconds:
            raise ValueError("ESBMC command timeout exceeds the total analysis budget")
        if not self.command_timeout_seconds <= self.function_timeout_seconds <= self.total_timeout_seconds:
            raise ValueError("ESBMC function timeout must lie between the command timeout and the total budget")
        if self.command_timeout_seconds <= 3:
            raise ValueError("ESBMC command timeout must reserve more than three seconds for execution and cleanup")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "EsbmcSettings":
        unknown = set(value) - {item.name for item in fields(cls)}
        if unknown:
            raise ValueError(f"unknown ESBMC settings: {sorted(unknown)}")
        values = dict(value)
        for name in ("input_limits", "unwind_limits"):
            if name in values:
                if not isinstance(values[name], (tuple, list)):
                    raise ValueError(f"ESBMC {name} must be an array")
                values[name] = tuple(values[name])
        return cls(**values)
