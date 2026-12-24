"""The native calls have to reach the target's own functions, not another copy of them."""

from __future__ import annotations

import importlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.lean.compare import run
from appsec_review.lean.compare.calls import native_shims, native_symbols
from appsec_review.lean.compare.judge import report_location
from appsec_review.lean.determination.counterexample import target_place
from appsec_review.lean.extract.library import Library

from ..lean_extract.programs import project

HERE = Path(run.__file__).resolve().parent
MIN = "_ZSt3minImERKT_S2_S2_"
IR = f"""define ptr @{MIN}(ptr %a, ptr %b) {{
  ret ptr %b
}}
"""
#: A target whose ``std::min<unsigned long>`` answers differently from the library's, and a caller.
TARGET = f"""#include <stdint.h>
extern "C" const uint64_t *target_min(const uint64_t *a, const uint64_t *b) __asm__("{MIN}");
extern "C" __attribute__((weak)) const uint64_t *target_min(const uint64_t *, const uint64_t *b) {{ return b; }}
"""
CALLER = """#include "native_case.h"
[[noreturn]] void lx_bad(const char *) { __builtin_trap(); }
int main() {
  uint64_t small = 1, large = 2;
  LxValue a[2], r[2];
  a[0].p = &small, a[1].p = &large;
  lx_functions[0].call(a, r);
  return lx_function_count == 1 && !lx_symbols[0].name && r[0].p == &large ? 0 : 1;
}
"""


def generated() -> str:
    module = project(IR)
    translated = module.translate("0.cpp", MIN)
    return native_shims([(translated.function, module.units["0.cpp"].layout)]) + native_symbols({}, {})


def test_the_main_of_the_target_is_not_the_one_of_the_harness() -> None:
    module = project("define i32 @main() {\n  ret i32 3\n}\n")
    function = module.translate("0.cpp", "main").function
    text = native_shims([(function, module.units["0.cpp"].layout)]) + native_symbols({"main": "main"}, {})
    assert text.count('__asm__("lx_target_main_0")') == 2 and '__asm__("main")' not in text
    assert '{"main", lx_c0, "i"}' in text and '{"main", lx_s0}' in text


def test_a_call_runs_the_copy_of_the_target(tmp_path: Path) -> None:
    compiler = shutil.which("g++")
    if compiler is None:
        pytest.skip("g++ is not on this machine")
    shutil.copyfile(HERE / "native_case.h", tmp_path / "native_case.h")
    for name, text in {"calls.cpp": generated(), "target.cpp": TARGET, "caller.cpp": CALLER}.items():
        (tmp_path / name).write_text(text)
    build = [compiler, "-std=gnu++17", "-O1", "calls.cpp", "target.cpp", "caller.cpp", "-o", "check"]
    done = subprocess.run(build, cwd=tmp_path, capture_output=True, text=True, check=False)
    assert not done.returncode, done.stderr
    assert subprocess.run([tmp_path / "check"], check=False).returncode == 0


def shims(result: str) -> str:
    unit = project(f"define {result} @f() {{\n  ret {result} zeroinitializer\n}}\n").units["0.cpp"]
    return native_shims([(unit.module.function("f"), unit.layout)])


@pytest.mark.parametrize(
    ("result", "fields"),
    [
        ("{ ptr, i32 }", "void * v0; uint32_t v1;"),
        ("{ i8, i64 }", "uint8_t v0; uint64_t v1;"),
        ("{ ptr, ptr }", "void * v0; void * v1;"),
    ],
)
def test_a_result_in_two_registers_is_a_structure_that_uses_both(result: str, fields: str) -> None:
    assert f"struct LxR0 {{ {fields} }};" in shims(result)


#: Headers that define no function template of the C++ library, which this code would keep a copy of.
PLAIN = re.compile(r"c[a-z]+|new|typeinfo|(?:sys/|sanitizer/)?\w+\.h")


def test_the_harness_has_no_copy_of_a_library_template() -> None:
    includes = {
        name: re.findall(r'#include [<"](.+)[>"]', text)
        for name, text in [*((n, (HERE / n).read_text()) for n in run.RUNTIME), (run.CALLS, generated())]
    }
    assert includes[run.CALLS] == ["native_case.h"] and includes["native_case.h"] == ["stdint.h"]
    assert [h for h in includes["native_runtime.cpp"] if not PLAIN.fullmatch(h)] == []


@pytest.mark.parametrize("file", [run.RUNTIME[0], run.CALLS])
def test_a_report_never_blames_the_harness(file: str) -> None:
    frames = [["lx_c0(LxValue const*, LxValue*)", f"/work/{file}", 9], ["caller", "/target/a.cpp", 4]]
    assert report_location({"frames": frames}, set()) == ("/target/a.cpp", 4)


def test_a_target_with_a_main_function_does_not_hide_every_frame() -> None:
    frames = [["fail", "/target/a.c", 3], ["main", f"/work/{run.RUNTIME[0]}", 9]]
    assert report_location({"frames": frames}, {"main"}) == ("/target/a.c", 3)


COPY = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC{}ERKS4_"
RULE = COPY.format(1)
CONSTRUCTORS = f"""
define dso_local void @f(ptr noundef %p, ptr noundef %q) {{
  call void @{RULE}(ptr noundef %p, ptr noundef %q)
  call void @_ZN1XC2Ev(ptr noundef %p)
  ret void
}}
define dso_local void @_ZN1XC2Ev(ptr noundef %p) {{
  store i8 0, ptr %p, align 1
  ret void
}}
define dso_local void @_ZN1XC1Ev(ptr noundef %p) {{
  store i8 0, ptr %p, align 1
  ret void
}}
declare void @{RULE}(ptr noundef, ptr noundef)
"""


@pytest.mark.parametrize(
    "inner, blamed",
    [
        ([[COPY.format(2), "/usr/basic_string.h", 548]], ("/target/a.cpp", 4)),
        ([["_ZN1XC2Ev", "/target/x.cpp", 7]], ("/target/x.cpp", 7)),
    ],
    ids=["rule", "model"],
)
def test_a_constructor_is_known_by_the_name_a_report_has(inner: list[list], blamed: tuple[str, int]) -> None:
    replaced = Library(project(CONSTRUCTORS)).replaced(("0.cpp", "f"))
    assert report_location({"frames": [*inner, ["f", "/target/a.cpp", 4]]}, replaced) == blamed


def test_a_failed_check_in_library_code_belongs_to_its_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    # The driver runs as a script in its container, next to the module it imports.
    monkeypatch.syspath_prepend(HERE.parent / "extract/harness")
    driver = importlib.import_module("native_driver")
    text = """/usr/include/c++/13/bits/basic_string.h:267:6: runtime error: execution reached an unreachable program point
    #0 0x55d0 (/scratch/address+0x1000) (BuildId: 01)
    #1 0x55d1 (/scratch/address+0x2000) (BuildId: 01)
    #2 0x7f00 (/lib/libc.so.6+0x3000) (BuildId: 02)
"""
    report = driver.report(text, 78, "address")
    assert report["frames"] == ["1000", "2000"]
    report["frames"] = [[RULE, report["file"], 267], ["f", "/target/a.cpp", 4]]
    assert report_location(report, {RULE}) == ("/target/a.cpp", 4)
    assert report_location(report, set()) == (report["file"], 267)
    assert target_place(report) == ("a.cpp", 4)


@pytest.mark.parametrize("spelled", ["src/a.c", "../src/a.c", "./src/a.c", "/target/lib/../src/a.c", "/target/src/a.c"])
def test_a_file_gets_its_full_name_however_the_compiler_was_called(spelled: str) -> None:
    report = {"file": spelled, "line": "5", "frames": [["g", "/target/src/a.c", 5], ["f", "/target/b/a.c", 9]]}
    assert report_location(report, set()) == ("/target/src/a.c", 5)


def test_a_file_that_no_frame_names_keeps_its_name() -> None:
    report = {"file": "src/a.c", "line": "5", "frames": [["g", "/target/other-src/a.c", 5]]}
    assert report_location(report, set()) == ("src/a.c", 5)
