"""Which compile commands may be used for a model."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.lean.extract.capture import CaptureError, CompileUnit, base_arguments, capture


def unit(*options: str, path: str = "a.cpp", removed: tuple[str, ...] = ()) -> CompileUnit:
    return CompileUnit(path, "/target/build", ("clang++", *options, "-c", f"/target/{path}"), removed)


@pytest.mark.parametrize("options, shown", [
    (("-fplugin=/opt/p.so",), "-fplugin=/opt/p.so"),
    (("-fpass-plugin=/opt/p.so",), "-fpass-plugin=/opt/p.so"),
    (("-Xclang", "-load", "-Xclang", "/opt/p.so"), "-load"),
    (("-mllvm", "-inline-threshold=0"), "-mllvm"),
    (("-specs=/opt/x.specs",), "-specs=/opt/x.specs"),
    (("--config", "/opt/x.cfg"), "--config"),
    (("-B/opt/bin",), "-B/opt/bin"),
    (("@flags.rsp",), "@flags.rsp"),
], ids=["plugin", "pass-plugin", "load", "llvm", "specs", "config", "tool-folder", "response-file"])
def test_a_command_with_an_option_that_can_change_the_program_is_refused(options: tuple[str, ...], shown: str) -> None:
    with pytest.raises(CaptureError) as error:
        base_arguments(unit(*options), {})
    assert str(error.value).startswith("a.cpp: ") and shown in str(error.value)


def test_a_command_that_already_lost_an_option_is_refused() -> None:
    with pytest.raises(CaptureError, match="a.cpp: .*@flags.rsp"):
        base_arguments(unit("-DA=1", removed=("@flags.rsp",)), {})


def test_ordinary_options_are_kept_as_they_are() -> None:
    options = ("-O2", "-g", "-std=c++20", "-Wall", "-DA=@b", "-DB=-fplugin=x", "-I", "/target/inc", "-isystem",
               "/target/third_party", "-include", "/target/config.h", "-fno-exceptions", "-mavx2", "-pthread")
    assert base_arguments(unit(*options), {}) == ("clang++-18", *options, "/target/a.cpp")


def forced(*options: str) -> tuple[str, ...]:
    return tuple(value for option in options for value in ("-Xclang", option))


HEADER = "/target/build/app.dir/cmake_pch.hxx"
PRECOMPILED = forced("-include-pch", f"{HEADER}.pch")


def test_a_precompiled_header_is_included_as_text_with_the_options_of_the_file() -> None:
    options = ("-DA=1", "-O2", "-Winvalid-pch", *PRECOMPILED, *forced("-include", HEADER), "-O0")
    found = base_arguments(unit(*options), {"/target": "/moved"})
    assert found == ("clang++-18", "-DA=1", "-O2", "-Winvalid-pch", "-O0", "/moved/a.cpp",
                     *forced("-include", HEADER.replace("/target", "/moved")))


@pytest.mark.parametrize("options", [
    PRECOMPILED,
    ("-include-pch", f"{HEADER}.pch"),
    ("-include-pch", f"{HEADER}.pch", "-include", HEADER),
    (*PRECOMPILED, *forced("-include", "/target/build/other.hxx")),
], ids=["alone", "driver option", "driver include", "another header"])
def test_a_precompiled_header_without_its_text_is_refused(options: tuple[str, ...]) -> None:
    with pytest.raises(CaptureError, match="a.cpp: .*doesn't include the header"):
        base_arguments(unit(*options), {})


@pytest.mark.parametrize("other", [
    ("-include", "/target/config.h"), ("-include/target/config.h",), ("--include=/target/config.h",),
    ("-imacros", "/target/config.h"), forced("-include", "/target/config.h"),
], ids=["include", "joined", "long", "macros", "frontend"])
def test_a_precompiled_header_among_other_forced_headers_is_refused(other: tuple[str, ...]) -> None:
    with pytest.raises(CaptureError, match="a.cpp: .*order isn't known"):
        base_arguments(unit(*other, *PRECOMPILED, *forced("-include", HEADER)), {})


def test_a_refused_file_is_never_given_to_the_compiler(tmp_path: Path) -> None:
    compiled: list[str] = []

    class Native:
        def execute(self, request: Any) -> Any:
            rows = json.loads((request.scratch_root / "request.json").read_text())["units"]
            compiled.extend(row["name"] for row in rows)
            (request.scratch_root / "result.json").write_text(json.dumps({"compilers": {}, "units": [
                {"name": row["name"], "ok": True, "sha256": "a" * 64, "error": ""} for row in rows]}))
            return SimpleNamespace(terminal_status="COMPLETED", exit_code=0)

    (tmp_path / "source").mkdir()
    done = capture(Native(), tmp_path / "source", [  # type: ignore[arg-type]
        unit("-fplugin=/opt/p.so"), unit(path="b.cpp", removed=("@flags.rsp",)), unit(path="c.cpp")], tmp_path / "work")

    assert compiled == ["c.cpp"] and not done.units["c.cpp"].error
    assert "-fplugin=/opt/p.so" in done.units["a.cpp"].error and done.units["a.cpp"].ir_path is None
    assert "@flags.rsp" in done.units["b.cpp"].error and done.units["b.cpp"].ir_path is None
