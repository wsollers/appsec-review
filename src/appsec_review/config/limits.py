"""A count that bounds a deliberately small run, or the word ``all``: the whole queue is worked through."""
from __future__ import annotations

from typing import Literal, TypeAlias

ALL: Literal["all"] = "all"
CountLimit: TypeAlias = int | Literal["all"]


def parse_count_limit(value: object, field: str, low: int = 1, high: int = 2**53) -> CountLimit:
    if value == ALL:
        return ALL
    if type(value) is int and low <= value <= high:
        return value
    raise ValueError(f"{field} must be an integer between {low} and {high} or '{ALL}'")


def limit_count(limit: CountLimit, total: int) -> int:
    """How many of ``total`` queued items ``limit`` admits."""
    return total if limit == ALL else min(limit, total)
