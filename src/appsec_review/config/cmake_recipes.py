"""Which CMake recipe a project build uses when the planner supplied one."""
from __future__ import annotations

from typing import Any

CMAKE_RECIPE_PREFERENCES = ("planner", "full_build")


def parse_cmake_recipe_preference(value: Any) -> str:
    if value is None:
        return "planner"
    if value not in CMAKE_RECIPE_PREFERENCES:
        raise ValueError(
            "cmake_recipe_preference must be one of: " + ", ".join(CMAKE_RECIPE_PREFERENCES))
    return value
