"""A PoC compile repeats the header CMake forces on Clang, but never loads the build's precompiled file."""
from __future__ import annotations

import pytest

from appsec_review.jobs.job_poc_generation import buildcheck, sandbox
from tests.poc_support import settings as poc_settings

HEADER = "/workspace/build/CMakeFiles/app.dir/cmake_pch.hxx"
CAPTURED = ("/usr/bin/clang++", "-DA=1", "-Xclang", "-include-pch", "-Xclang", HEADER + ".pch", "-Xclang", "-include",
            "-Xclang", HEADER, "-O2", "-o", "a.o", "-c", "/workspace/a.cpp")
FORCED = ["-Xclang", "-include", "-Xclang", HEADER]
NAMES = buildcheck.Names(".appsec-poc", "poc.cpp")


def _command(kind: str) -> list[str]:
    if kind == "sandbox":
        return sandbox._base_compiler_flags(CAPTURED, "a.cpp", NAMES)
    settings = poc_settings()
    if kind == "ast":
        return buildcheck.derive_ast(CAPTURED, "cxx", NAMES, settings)
    return buildcheck.derive(CAPTURED, "a.cpp", kind, NAMES, settings)[0]


@pytest.mark.parametrize("kind", ["syntax", "object", "sanitized", "ast", "sandbox"])
def test_forced_header_is_repeated_without_its_precompiled_file(kind: str) -> None:
    command = _command(kind)
    start = command.index("-include") - 1
    assert command[start:start + 4] == FORCED
    assert "-DA=1" in command and not [item for item in command if item == "-include-pch" or item.endswith(".pch")]
    # Every other -Xclang must still have its own value.
    assert command.count("-Xclang") == 2 + (kind == "ast")
