"""When several compiled copies of an inline function count as one version."""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Program, code_arguments

from .programs import TARGET

COPY = "define linkonce_odr {mark}i32 @twice(i32 noundef %x) comdat {{\nentry:\n  %r = {step}\n  ret i32 %r\n}}\n"
CALLER = """declare i32 @twice(i32 noundef)
define i32 @f(i32 noundef %x) {
entry:
  %r = call i32 @twice(i32 noundef %x)
  ret i32 %r
}
"""
ADD, MULTIPLY = "add i32 %x, %x", "mul i32 %x, 2"


def program(folder: Path, *units: tuple[str, str, str]) -> Program:
    """A unit with the inline function for each option, mark and step, and ``caller.cpp``, which only calls it."""
    texts = [(f"{n}.cpp", option, "$twice = comdat any\n" + COPY.format(mark=mark, step=step))
             for n, (option, mark, step) in enumerate(units)]
    rows = {}
    for name, option, text in (*texts, ("caller.cpp", "-fPIE", CALLER)):
        ir = folder / f"{name}.ll"
        ir.write_text(TARGET + text, "utf-8")
        rows[name] = CapturedUnit(name, ("clang++", option, "-c", name), "/target", None, ir)
    return Program(Capture(folder, {"clang++": "clang 18"}, rows))


@pytest.mark.parametrize("other,step,keys", [
    ("-fPIE", ADD, {"twice"}),
    ("-fPIE", MULTIPLY, {"twice@0.cpp", "twice@1.cpp"}),
    ("-fwrapv", ADD, {"twice@0.cpp", "twice@1.cpp"}),
], ids=["same-code", "other-code", "other-option"])
def test_position_independence_alone_does_not_make_a_version(
    tmp_path: Path, other: str, step: str, keys: set[str],
) -> None:
    found = program(tmp_path, ("-fPIC", "", ADD), (other, "dso_local ", step))
    assert set(found.by_key) == {"f", *keys}
    assert found.is_ambiguous("caller.cpp", "twice") == (len(keys) > 1)


@pytest.mark.parametrize("options", [("-include", "a.h"), ("-Xclang", "-include", "-Xclang", "a.h")],
                         ids=["driver", "frontend"])
def test_an_included_header_is_left_out_however_it_is_given(options: tuple[str, ...]) -> None:
    """What it changes is visible in the code itself."""
    assert code_arguments(("clang++", *options, "-Xclang", "-other", "-O0"), "a.cpp") == ("-Xclang", "-other", "-O0")


@pytest.mark.parametrize("option", ["-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-PIC", "-fno-pic", "-fno-PIE", "-fno-pie"])
def test_only_the_whole_option_is_left_out(option: str) -> None:
    assert code_arguments(("clang++", option, f"{option}k", "-O0"), "a.cpp") == (f"{option}k", "-O0")
