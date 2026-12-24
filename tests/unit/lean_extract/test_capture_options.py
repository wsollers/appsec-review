"""Which compile commands may be used for a model."""
from __future__ import annotations

import importlib
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.lean.extract.capture import HARNESS, CaptureError, CompileUnit, base_arguments, capture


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
               "/target/third_party", "-imacros", "/target/config.h", "-fno-exceptions", "-mavx2", "-pthread")
    assert base_arguments(unit(*options), {}) == ("clang++-18", *options, "/target/a.cpp")


def forced(*options: str) -> tuple[str, ...]:
    return tuple(value for option in options for value in ("-Xclang", option))


HEADER = "/target/build/app.dir/cmake_pch.hxx"


@pytest.mark.parametrize("options", [
    ("-include", HEADER), (f"-include{HEADER}",), ("--include", HEADER), (f"--include={HEADER}",),
    forced("-include", HEADER),
], ids=["include", "joined", "long", "long joined", "frontend"])
def test_an_included_header_is_never_replaced_by_the_precompiled_file_next_to_it(options: tuple[str, ...]) -> None:
    """Clang's driver looks for that file, its front end doesn't."""
    found = base_arguments(unit(*options, "-O0"), {"/target": "/moved"})
    assert sorted(found) == sorted(("clang++-18", *forced("-include", "/moved/build/app.dir/cmake_pch.hxx"), "-O0",
                                    "/moved/a.cpp"))


def test_included_headers_keep_their_order() -> None:
    options = ("-include", "one.h", "-DA=1", *forced("-include", "three.h"), "--include=two.h", "-imacros", "none.h")
    assert base_arguments(unit(*options), {}) == (
        "clang++-18", *forced("-include", "one.h", "-include", "two.h"), "-DA=1", *forced("-include", "three.h"),
        "-imacros", "none.h", "/target/a.cpp")


@pytest.mark.parametrize("options", [
    ("-include-pch", f"{HEADER}.pch"), forced("-include-pch", f"{HEADER}.pch"),
    (*forced("-include-pch", f"{HEADER}.pch"), *forced("-include", HEADER)),
], ids=["driver", "frontend", "with a header"])
def test_a_command_that_loads_a_precompiled_header_is_refused(options: tuple[str, ...]) -> None:
    with pytest.raises(CaptureError, match="a.cpp: .*not used here: -include-pch$"):
        base_arguments(unit(*options), {})


class InPart:
    """A tool image that does only the first ``many`` units it is asked for."""

    def __init__(self, many: int) -> None:
        self.many, self.asked = many, []

    def execute(self, request: Any) -> Any:
        work = request.scratch_root
        asked = json.loads((work / "request.json").read_text())
        self.asked.append([row["name"] for row in asked["units"]])
        for row in asked["units"][:self.many]:
            (work / row["output"]).write_text(row["name"])
        (work / "execution.json").write_text(str(len(self.asked)))
        (work / "result.json").write_text(json.dumps({"compilers": {"clang++-18": "18"}, "units": [
            {"name": row["name"], "ok": True, "sha256": "a" * 64, "error": ""} for row in asked["units"][:self.many]]}))
        return SimpleNamespace(terminal_status="COMPLETED", exit_code=0)


def test_files_that_do_not_fit_into_one_container_run_get_another(tmp_path: Path) -> None:
    names, work, native = [f"{letter}.cpp" for letter in "abcde"], tmp_path / "work", InPart(2)
    done = capture(native, tmp_path, [unit(path=name) for name in names], work)  # type: ignore[arg-type]
    assert native.asked == [names, names[2:], names[4:]]
    assert {name: row.ir_path.read_text() for name, row in done.units.items() if row.ir_path} == {n: n for n in names}
    assert [(work / f"{run}execution.json").read_text() for run in ("1-", "2-", "")] == ["1", "2", "3"]


def test_a_container_run_that_does_nothing_is_not_repeated_forever(tmp_path: Path) -> None:
    native = InPart(0)
    with pytest.raises(CaptureError, match="did none of the 1 files"):
        capture(native, tmp_path, [unit()], tmp_path / "work")  # type: ignore[arg-type]
    assert len(native.asked) == 1


def test_a_container_run_begins_no_file_that_it_may_not_finish(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(HARNESS)
    in_time = importlib.import_module("batches").in_time
    end = threading.Event()

    def work(item: dict[str, int]) -> dict[str, int]:
        if item["n"]:
            assert end.wait(5)
        return item

    threading.Timer(0.2, end.set).start()
    assert in_time(ThreadPoolExecutor(1), work, [{"n": n} for n in range(4)], 0.05) == [{"n": 0}, {"n": 1}]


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
