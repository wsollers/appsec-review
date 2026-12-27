"""Counts that may be a word: ``all`` works through the whole queue, ``auto`` follows free capacity."""
from __future__ import annotations

from typing import Literal, TypeAlias

ALL: Literal["all"] = "all"
CountLimit: TypeAlias = int | Literal["all"]
AUTO: Literal["auto"] = "auto"
CountOrAuto: TypeAlias = int | Literal["auto"]


def parse_count_limit(value: object, field: str, low: int = 1, high: int = 2**53) -> CountLimit:
    if value == ALL:
        return ALL
    if type(value) is int and low <= value <= high:
        return value
    raise ValueError(f"{field} must be an integer between {low} and {high} or '{ALL}'")


def parse_count_or_auto(value: object, field: str, low: int = 1, high: int = 1024) -> CountOrAuto:
    if value == AUTO:
        return AUTO
    if type(value) is int and low <= value <= high:
        return value
    raise ValueError(f"{field} must be an integer between {low} and {high} or '{AUTO}'")


def limit_count(limit: CountLimit, total: int) -> int:
    """How many of ``total`` queued items ``limit`` admits."""
    return total if limit == ALL else min(limit, total)
