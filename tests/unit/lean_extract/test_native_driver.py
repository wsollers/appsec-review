"""How the comparison binary reaches the functions that are outside the model."""

from __future__ import annotations

import importlib.util
import json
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
    for name in ("blocks", "libraries", "skipped"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    spec = importlib.util.spec_from_file_location("native_driver_under_test", FOLDER / "native_driver.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name in ("blocks", "libraries", "skipped"):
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


def rows(*kinds: str) -> list[dict]:
    return [{"kind": kind, "lines": [["/target/a.cpp", n]], "call": None} for n, kind in enumerate(kinds)]


def test_only_a_table_on_which_all_units_agree_counts(
    driver: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for name, tables in (("a", {"f": rows("code"), "g": rows("code")}), ("b", {"f": rows("code"), "g": rows("edge")})):
        (tmp_path / f"address-{name}.o.blocks").write_text(json.dumps(tables))
    request = {"units": [{"output": "a.o"}, {"output": "b.o"}]}
    assert driver.one_table({**request, "places": ["f"]}, "address") == {"f": rows("code")}
    assert driver.one_table(request, "address") == {}


def test_a_dump_that_cannot_be_read_gives_no_table_and_is_removed(driver: ModuleType, tmp_path: Path) -> None:
    for n, texts in enumerate(((), ("no function",), ("one", "two"))):
        dump = tmp_path / str(n)
        dump.mkdir()
        for k, text in enumerate(texts):
            (dump / f"{k}.ll").write_text(text)
        assert driver.tables_in(dump, ["f"]) == {} and not dump.exists()


def test_the_way_of_a_case_has_the_blocks_in_the_order_of_the_first_time(
    driver: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``f`` has a table, whose second block is a report. The compiler dropped a block of ``g``, so its table does not
    fit and the call at 0x210 in the machine code tells the report. The harness has a ``main`` of its own."""
    monkeypatch.chdir(tmp_path)
    places = ["100 1", "108 0", "110 0", "200 1", "210 0", "300 1", "400 1"]
    (tmp_path / "address.coverage").write_text(
        "".join(f"pc {row}\n" for row in places) + "path 5 3 2+ 0 1 4 6\npath\ntaken 0.0 0\ntaken 0.1 1\n")
    names = {0x100: {"f"}, 0x200: {"g"}, 0x300: {"lx_target_main_0"}, 0x400: {"main"}}
    monkeypatch.setattr(driver, "build", lambda *_: None)
    monkeypatch.setattr(driver, "execute", lambda *_: None)
    monkeypatch.setattr(driver, "layout", lambda _: (names, [0x10C, 0x212]))
    monkeypatch.setattr(driver, "symbolize", lambda _, places: {p: ("", "a.cpp", int(p, 16)) for p in places})
    monkeypatch.setattr(driver, "one_table", lambda *_: {
        "f": rows("code", "report", "code"), "g": rows("code", "code", "report"), "main": rows("code")})
    monkeypatch.setattr(driver, "inlined", lambda *_: [])

    result = driver.compare({"sanitize": {"address": [], "memory": []}, "coverage_functions": ["f", "g", "main"]})
    assert [(name, line, k) for name, _, line, k in result["blocks"]] == [
        ("f", 0x100, 0), ("f", 0x110, 2), ("g", 0x200, 0), ("main", 0x300, 0)]
    assert result["paths"] == [[3, 2, 1, 0], []] and result["again"] == [[1], []]
    assert result["taken"] == {"0.0": 0, "0.1": 1} and result["tables"].keys() == {"f", "main"}
