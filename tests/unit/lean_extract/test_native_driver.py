"""How the comparison binary reaches the functions that are outside the model."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

import appsec_review.lean.extract as extract

FOLDER = Path(extract.__file__).parent / "harness"
SYMBOLS = """
a.o:     file format elf64-x86-64

SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 a.cpp
0000000000000040 g     F .text\t0000000000000019 fill
0000000000000000  w    F .text._Z4sizeIiEiv\t0000000000000006 _Z4sizeIiEiv
0000000000000000         *UND*\t0000000000000000 atoi
0000000000000070 g     F .text\t0000000000000019 use_fill
"""


@pytest.fixture
def driver(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The script runs in the native image, where its folder is the import path."""
    monkeypatch.syspath_prepend(str(FOLDER))
    for name in ("libraries", "skipped"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    spec = importlib.util.spec_from_file_location("native_driver_under_test", FOLDER / "native_driver.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name in ("libraries", "skipped"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    return module


def prints(monkeypatch: pytest.MonkeyPatch, driver: ModuleType, text: str) -> None:
    monkeypatch.setattr(driver.subprocess, "run", lambda *_args, **_values: SimpleNamespace(stdout=text))


def built(monkeypatch: pytest.MonkeyPatch, driver: ModuleType, outside: dict[str, dict[str, int]]) -> list[list[str]]:
    commands: list[list[str]] = []
    prints(monkeypatch, driver, SYMBOLS)
    monkeypatch.setattr(driver, "run", lambda argv, _cwd: commands.append(argv) or (0, ""))
    unit = {"name": "a.cpp", "output": "a.o", "argv": ["clang++-18", "a.cpp"], "cwd": ".", "globalize": ["use_fill"]}
    request = {"units": [unit], "runtime": ["runtime.cpp"], "libraries": [], "outside": outside}
    assert driver.build(request, "address", ["-fsanitize=address", "-g"]) is None
    return [argv for argv in commands if argv[0] == "objcopy"]


def test_calls_go_to_the_recorder_and_the_real_code_keeps_its_name(
    monkeypatch: pytest.MonkeyPatch, driver: ModuleType
) -> None:
    edits, added = built(monkeypatch, driver, {"address": {"fill": 0, "_Z4sizeIiEiv": 1, "atoi": 2}})
    assert "--redefine-sym fill=lx_out_0 --redefine-sym _Z4sizeIiEiv=lx_out_1 --redefine-sym atoi=lx_out_2" in " ".join(edits)
    # The unit defines two of the three. Their old bodies must give way to the recorder's.
    assert [x for x in edits if x.startswith("--weaken")] == ["--weaken-symbol=lx_out_0", "--weaken-symbol=lx_out_1"]
    assert added[1:-1] == [
        "--add-symbol=fill=.text:0x0000000000000040,function,global",
        "--add-symbol=_Z4sizeIiEiv=.text._Z4sizeIiEiv:0x0000000000000000,function,weak",
    ]


def test_a_build_that_records_nothing_renames_nothing(monkeypatch: pytest.MonkeyPatch, driver: ModuleType) -> None:
    edits, = built(monkeypatch, driver, {"memory": {"fill": 0}})
    assert not [x for x in edits if "lx_out_" in x or "--add-symbol" in x]


def test_only_calls_from_functions_in_scope_are_recorded(monkeypatch: pytest.MonkeyPatch, driver: ModuleType) -> None:
    prints(monkeypatch, driver, "".join(f"{row}\n" for row in (
        "0000000000401000 0000000000000019 T use_fill",
        "0000000000401020 0000000000000020 T lx_target_main_0",
        "0000000000401040 0000000000000019 T other",
        "0000000000501000 0000000000000004 B use_fill",
        "0000000000401060 T use_fill",
    )))
    assert driver.code_of("address", ["use_fill", "main"]) == (
        "0000000000401000 0000000000000019 use_fill\n0000000000401020 0000000000000020 main\n"
    )


def test_the_functions_that_the_compiler_put_into_a_caller_come_from_its_own_record(
    driver: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The compiler puts a name in quotes if it has a character that means something in YAML."""
    monkeypatch.chdir(tmp_path)
    row = "--- !Passed\nPass:            inline\nFunction:        flat\nArgs:\n  - String:          \"'\"\n  - Callee:          {}\n...\n"
    (tmp_path / "address-a.o.inlined").write_text(row.format("_Z3lowj") + row.format("'_ZN3$_08__invokeEv'"))
    (tmp_path / "address-b.o.inlined").write_text("")
    request = {"units": [{"output": "a.o"}, {"output": "b.o"}]}
    assert driver.inlined(request, "address") == ["_Z3lowj", "_ZN3$_08__invokeEv"]
