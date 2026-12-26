"""Closed, bounded settings for the offline debug-symbol producer."""
from __future__ import annotations

from collections.abc import Mapping
import math
from typing import Any

from appsec_review.config.compiler_target import compiler_target
from appsec_review.config.evidence_collection import memory_limit


_READER_DEFAULTS = {
    "max_input_bytes": 536870912,
    "max_output_bytes": 268435456,
    "max_dump_bytes": 2147483648,
    "max_records": 750000,
    "max_records_total": 4000000,
    "max_depth": 128,
    "timeout_seconds": 900,
    "memory": "4g",
}
_BOUNDS = {"max_input_bytes": 4294967296, "max_output_bytes": 268435456,
           "max_dump_bytes": 4294967296, "max_records": 1000000,
           "max_records_total": 10000000, "max_depth": 256, "timeout_seconds": 1800}


def parse_debug_symbol_settings(raw: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, Mapping) or set(raw) - {"enabled", "max_artifacts", "compiler_target", "reader"}:
        raise ValueError("unknown debug-symbol settings")
    enabled = raw.get("enabled", True)
    maximum = raw.get("max_artifacts", 50_000)
    if type(enabled) is not bool or type(maximum) is not int or not 1 <= maximum <= 1_000_000:
        raise ValueError("invalid debug-symbol enabled or max_artifacts setting")
    reader = raw.get("reader", {})
    if not isinstance(reader, Mapping) or set(reader) - set(_READER_DEFAULTS):
        raise ValueError("unknown debug-symbol reader settings")
    resolved = {**_READER_DEFAULTS, **reader}
    for key, upper in _BOUNDS.items():
        value = resolved[key]
        valid_type = type(value) in (int, float) if key == "timeout_seconds" else type(value) is int
        if not valid_type or not 0 < value <= upper or not math.isfinite(value):
            raise ValueError(f"invalid debug-symbol reader limit: {key}")
    memory_limit(resolved["memory"], "jobs.job_debug_symbol_indexing.settings.reader.memory")
    return {"enabled": enabled, "max_artifacts": maximum,
            "compiler_target": compiler_target(raw.get("compiler_target", "clang")).value,
            "reader": resolved}
