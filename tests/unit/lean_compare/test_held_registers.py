"""Comparing structures with unused bytes that travel in a register."""

from __future__ import annotations

import importlib
import json
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.lean.compare import run
from appsec_review.lean.compare.calls import Entry, lean_driver, native_shims, native_symbols
from appsec_review.lean.compare.inputs import Case as Input
from appsec_review.lean.compare.inputs import Generator
from appsec_review.lean.compare.judge import Case, Run, judge, parse, same_path
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Project

from ..lean_extract.programs import project
from ..lean_extract.test_unused_bytes import PROGRAM, TYPES

HERE = Path(run.__file__).resolve().parent
DRIVER = HERE.parent / "extract" / "harness"
UNIT = "0.cpp"
#: ``struct Answer { bool ok; int n; }``: byte 0 and bytes 4 to 7.
USED = frozenset({0, 4, 5, 6, 7})
CASE = Case(0, frozenset(), frozenset(), lambda site: None, used=USED)


@pytest.fixture(scope="module")
def program() -> Project:
    return project(PROGRAM + TYPES)


def generator(p: Project, name: str) -> Generator:
    unit = p.units[UNIT]
    fn = unit.module.function(name)
    assert fn is not None
    return Generator(unit.module, unit.layout, fn, [], "malloc", 1, registers=p.registers(UNIT, name))


def test_inputs_leave_unused_bytes_and_some_members_without_a_value(program: Project) -> None:
    cases = generator(program, "take").generate(60)
    texts = [str(c.args[0][1]) for c in cases]
    assert {c.args[0][0] for c in cases} == {"h"}
    assert all(len(t) == 16 and t[2:8] == "??????" for t in texts)
    unset = [t for t in texts if "??" in (t[:2], t[8:10])]
    assert 0 < len(unset) < 30
    assert cases[0].line("0", 3).endswith(f" 1 h {texts[0]}")


def test_both_sides_receive_the_members_only(program: Project) -> None:
    library = Library(program)
    entries = [
        Entry(program.translate(UNIT, name), library.module((UNIT, name)), 9, registers=program.registers(UNIT, name))  # type: ignore[arg-type]
        for name in ("take", "make")
    ]
    text = lean_driver(entries, [], 1000)
    assert "[.held x0]" in text and "(Held.ofBytes 8 [(0, 1), (4, 4)] x0)" in text
    assert "pure [.held r.bytes.toList]" in text


TARGET = """#include <stdint.h>
struct Answer { bool ok; int n; };
extern "C" Answer make() { return {true, 5}; }
extern "C" int take(Answer a) { return a.n + a.ok; }
"""
CALLER = """#include "native_case.h"
[[noreturn]] void lx_bad(const char *) { __builtin_trap(); }
int main() {
  LxValue a[1], r[1];
  lx_functions[0].call(a, r);
  a[0] = r[0];
  lx_functions[1].call(a, r);
  return r[0].i == 6 && lx_functions[0].result[0] == '8' && lx_functions[1].result[0] == 'i' ? 0 : 1;
}
"""


def test_a_structure_reaches_the_target_and_comes_back(program: Project, tmp_path: Path) -> None:
    compiler = shutil.which("g++")
    if compiler is None:
        pytest.skip("g++ is not on this machine")
    unit = program.units[UNIT]
    shims = [(unit.module.function(n), unit.layout, program.registers(UNIT, n)) for n in ("make", "take")]
    shutil.copyfile(HERE / "native_case.h", tmp_path / "native_case.h")
    calls = native_shims(shims) + native_symbols({})  # type: ignore[arg-type]
    for name, text in {"calls.cpp": calls, "target.cpp": TARGET, "caller.cpp": CALLER}.items():
        (tmp_path / name).write_text(text)
    build = [compiler, "-std=gnu++17", "-O1", "calls.cpp", "target.cpp", "caller.cpp", "-o", "check"]
    done = subprocess.run(build, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert not done.returncode, done.stderr
    assert subprocess.run([tmp_path / "check"], check=False).returncode == 0


def outcome(native: str, memory: str, model: str) -> tuple[str, str]:
    first = parse(f"0 ok h {native}")[1]
    first.memory = parse(f"0 ok h {memory}")[1]
    verdict = judge(first, parse(f"0 ok h {model}")[1], None, CASE)
    return verdict.result, verdict.why


@pytest.mark.parametrize(
    ("native", "memory", "model", "why"),
    [
        ("01bebebe05000000", "01??????05000000", "01??????05000000", ""),
        # The compiled code may leave anything in unused bytes.
        ("0100000005000000", "0100000005000000", "01??????05000000", ""),
        ("01bebebebebebebe", "01??????????????", "01??????????????", ""),
        ("01bebebe05000000", "01??????05000000", "02??????05000000", "result byte 0 is 02"),
        ("0100000005000000", "0100000005000000", "0100????05000000", "result byte 1 belongs to no member"),
        ("01bebebe05000000", "01??????05000000", "01??????????????", "result byte 4 was never set in the model"),
        ("01bebebebebebebe", "01??????????????", "01??????bebebebe", "was never set in native"),
        ("01bebebe05000000", "01??????05000000", "01??????", "different size"),
        ("01bebebe05000000", "01??????05000000", "01??????pppppppp", "result byte 4 is pp"),
    ],
    ids=["same", "native-padding", "same-unset", "value", "padding", "model-unset", "model-set", "size", "pointer"],
)
def test_every_member_byte_of_a_result_is_compared(native: str, memory: str, model: str, why: str) -> None:
    result, found = outcome(native, memory, model)
    assert result == ("mismatch" if why else "value")
    assert why in found


def test_a_member_without_a_value_needs_the_memory_build() -> None:
    """If that build stopped, the case proves nothing about which bytes were set."""
    native = parse("0 ok h 01bebebebebebebe")[1]
    native.memory = Run("report", report={"tool": "memory", "message": "use-of-uninitialized-value", "frames": []})
    assert judge(native, parse("0 ok h 01??????????????")[1], None, CASE).result != "value"


def test_both_builds_must_return_the_same_members() -> None:
    first, same, other = (parse(f"0 ok h {x}")[1] for x in ("01bebebe05000000", "01??????05000000", "01??????06000000"))
    assert same_path(first, same)
    assert not same_path(first, other)


DISASSEMBLY = """
0000000000001000 <make>:
    1000:\tcall   9000 <__sanitizer_cov_load8>
    1005:\tmov    (%rax),%rax
    1008:\tcall   9100 <__sanitizer_cov_load4>
    100d:\tmov    (%rax),%eax
0000000000002000 <other>:
    2000:\tcall   9000 <__sanitizer_cov_load8>
    2005:\tret
"""


def driver_copies(monkeypatch: pytest.MonkeyPatch, places: list[list], line: int = 7) -> list[str]:
    def disassembly(binary: str) -> Iterator[str]:
        return iter(DISASSEMBLY.splitlines(keepends=True))

    # The driver runs as a script in its container, next to the module it imports.
    monkeypatch.syspath_prepend(DRIVER)
    native_driver = importlib.import_module("native_driver")
    monkeypatch.setattr(native_driver, "disassembly", disassembly)
    monkeypatch.setattr(native_driver, "functions_of", lambda binary: {0x1000: {"make"}, 0x2000: {"other"}})
    monkeypatch.setattr(
        native_driver, "look_up",
        lambda binary, found: {a: {"FileName": "/target/0.cpp", "Line": line, "Column": 3} for a in found},
    )
    return native_driver.copies("memory", json.loads(json.dumps(places)))


def test_only_the_load_of_the_structure_may_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    place = ["make", "/target/0.cpp", 7, 3, 8]
    assert driver_copies(monkeypatch, [[*place, 0]]) == ["1005 0"]
    assert driver_copies(monkeypatch, [[*place, 0xF1]]) == ["1005 f1"]
    assert driver_copies(monkeypatch, []) == []
    assert driver_copies(monkeypatch, [[*place, 0]], line=8) == []
    assert driver_copies(monkeypatch, [["take", *place[1:], 0]]) == []


def test_the_model_records_where_it_loads_a_structure(program: Project) -> None:
    translated = program.translate(UNIT, "make")
    assert [found for _, *found in translated.copies] == [[8, ()]]  # type: ignore[union-attr]
    assert program.translate(UNIT, "full").copies == []  # type: ignore[union-attr]


#: The load at line 5 can share its place with a second one.
TWO_REGISTERS = """
define {{ ptr, {part} }} @spot() !dbg !90 {{
  %p = alloca {{ i64, i64 }}, align 8
  %a = load {{ ptr, {part} }}, ptr %p, align 8, !dbg !98
  {more}
  ret {{ ptr, {part} }} %a
}}
""" + TYPES.replace("{", "{{").replace("}", "}}") + """
!98 = !DILocation(line: 5, column: 3, scope: !90)
"""


@pytest.mark.parametrize(
    ("part", "more", "places"),
    [
        ("i32", "", [("spot", "/target/0.cpp", 5, 3, 16, 0xFFF)]),
        ("i64", "", []),
        ("i32", "%b = load i64, ptr %p, align 8, !dbg !98", [("spot", "/target/0.cpp", 5, 3, 16, 0xFFF)]),
        ("i32", "%b = load {{ i64, i64 }}, ptr %p, align 8, !dbg !98", []),
        ("i32", "%b = load {{ i32, i64 }}, ptr %p, align 8, !dbg !98", []),
    ],
    ids=["unused", "full", "other-size", "all-needed", "other-bytes"],
)
def test_only_bytes_outside_every_member_go_unchecked(part: str, more: str, places: list[tuple]) -> None:
    library = Library(project(TWO_REGISTERS.format(part=part, more=more.format())))
    plan = SimpleNamespace(library=library, result=SimpleNamespace(key=(UNIT, "spot")))
    assert run.Comparer(library, None, None, None, Path()).copies([plan]) == places  # type: ignore[arg-type,list-item]


def test_the_runtime_checks_each_size_with_the_place_it_returns_to() -> None:
    text = (HERE / "native_runtime.cpp").read_text()
    calls = re.findall(r"__sanitizer_cov_load(\d+)\(\w+ \*p\) \{ loaded\(p, (\d+), __builtin_return_address\(0\)\); \}", text)
    assert [n for n, _ in calls] == [n for _, n in calls] == ["1", "2", "4", "8", "16"]
