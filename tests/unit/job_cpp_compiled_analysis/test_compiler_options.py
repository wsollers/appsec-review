from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.jobs.compiler_options import (
    may_carry_macros_or_includes,
    split_code_loading_options,
    split_compiler,
    split_replayed_options,
)
from appsec_review.jobs.job_cpp_compiled_analysis import job as cpp_job

CODE_LOADING = {
    "plugin": ["-fplugin=p.so"],
    "plugin-argument": ["-fplugin-arg-p-level=1"],
    "pass-plugin": ["-fpass-plugin=p.so"],
    "gcc-plugin-directory": ["-iplugindir=plugins"],
    "frontend-load": ["-Xclang", "-load", "-Xclang", "p.so"],
    "frontend-add-plugin": ["-Xclang", "-add-plugin", "-Xclang", "p"],
    "frontend-plugin-argument": ["-Xclang", "-plugin-arg-p", "-Xclang", "level=1"],
    "frontend-pass-plugin": ["-Xclang", "-fpass-plugin=p.so"],
    "frontend-joined": ["-Xclang=-load"],
    "preprocessor-list": ["-Wp,-load,p.so"],
    "preprocessor-list-after-define": ["-Wp,-DA=1,-load,p.so"],
    "preprocessor-list-after-dependency-file": ["-Wp,-MD,a.d,-load,p.so"],
    "preprocessor-forward": ["-Xpreprocessor", "-load", "-Xpreprocessor", "p.so"],
    "analyzer-forward": ["-Xanalyzer", "-load", "-Xanalyzer", "p.so"],
    "architecture-forward": ["-Xarch_host", "-fplugin=p.so"],
    "configuration-file": ["--config=clang.cfg"],
    "configuration-file-separate": ["--config", "clang.cfg"],
    "configuration-directory": ["--config-user-dir=cfg"],
    "response-file": ["@options.rsp"],
    "gcc-specs": ["-specs=gcc.specs"],
    "gcc-specs-long": ["--specs=gcc.specs"],
    "gcc-wrapper": ["-wrapper", "sh,-c"],
    "gcc-module-mapper": ["-fmodule-mapper=|mapper"],
    "program-directory": ["-Btools/"],
    "program-directory-separate": ["-B", "tools"],
    "program-directory-long": ["--prefix=tools"],
    "llvm-option": ["-mllvm", "-inline-threshold=100"],
}
CAN_CARRY_CONTEXT = {
    "preprocessor-list", "preprocessor-list-after-define", "preprocessor-list-after-dependency-file",
    "configuration-file", "configuration-file-separate", "configuration-directory", "response-file", "gcc-specs",
    "gcc-specs-long", "program-directory", "program-directory-separate", "program-directory-long",
}
ORDINARY = [
    "-Wp,-D_FORTIFY_SOURCE=2", "-Wp,-U_FORTIFY_SOURCE,-D_FORTIFY_SOURCE=2", "-Wp,-MD,obj/a.d", "-Wp,-MMD,obj/a.d",
    "-Wall", "-Wl,-Bstatic", "-Wl,-z,relro", "-fPIC", "-fprofile-use=a.profdata", "-ffile-prefix-map=/a=/b",
    "-mavx2", "-march=x86-64-v2", "-lloader", "-DPLUGIN=@name", "-I@generated", "-Xclang", "-fno-validate-pch",
    "-include", "config.h", "-x", "c++", "a.cpp",
]


@pytest.mark.parametrize("option", CODE_LOADING.values(), ids=CODE_LOADING.keys())
def test_code_loading_option_is_dropped_with_its_value(option: list[str]) -> None:
    kept, dropped = split_code_loading_options(["-DA", *option, "-DB", "a.cpp"])
    assert kept == ["-DA", "-DB", "a.cpp"]
    assert " ".join(dropped) == " ".join(option)


@pytest.mark.parametrize("name", CODE_LOADING)
def test_only_option_files_lists_and_directories_can_carry_macros_or_includes(name: str) -> None:
    _, dropped = split_code_loading_options(CODE_LOADING[name])
    assert [may_carry_macros_or_includes(entry) for entry in dropped] == [name in CAN_CARRY_CONTEXT]


def test_forwarded_option_file_can_carry_macros() -> None:
    _, dropped = split_code_loading_options(["-Xpreprocessor", "@more.rsp"])
    assert dropped == ["-Xpreprocessor @more.rsp"] and may_carry_macros_or_includes(dropped[0])


def test_ordinary_options_are_kept_in_order() -> None:
    assert split_code_loading_options(ORDINARY) == (ORDINARY, [])


@pytest.mark.parametrize("prefix", [["-x"], ["-x", "-x"], ["-I"], ["-D"], ["-Xclang", "-Xclang"], ["-o"]],
                         ids=lambda value: " ".join(value))
@pytest.mark.parametrize("option", [["-fplugin=p.so"], ["-Xclang", "-load", "-Xclang", "p.so"], ["@options.rsp"]],
                         ids=["plugin", "frontend-load", "response-file"])
def test_option_in_the_place_of_a_value_is_dropped(tmp_path: Path, prefix: list[str], option: list[str]) -> None:
    arguments = cpp_job._sanitize_arguments(
        {"arguments": ["cc", *prefix, *option, "-DLAST", "a.c"], "directory": "/scratch/source"},
        tmp_path, "/scratch/source/a.c", ".")
    assert not [value for value in arguments if value.endswith("p.so") or "load" in value or "@" in value]
    assert arguments[-1] == "/scratch/source/a.c"


@pytest.mark.parametrize("option", ["-fplugin=p.so", "-fpass-plugin=p.so", "-Wp,-load,p.so", "-mllvm"])
def test_replay_command_has_no_code_loading_option(tmp_path: Path, option: str) -> None:
    dropped: list[str] = []
    arguments = cpp_job._sanitize_arguments(
        {"arguments": ["cc", "-DA=1", "-O2", option, "-DB=1", "-c", "a.c"], "directory": "/scratch/source"},
        tmp_path, "/scratch/source/a.c", ".", dropped=dropped)
    assert option not in arguments
    assert "-DA=1" in arguments and len(dropped) == 1 and dropped[0].startswith(option)


REPEATED = {
    "wrapping": ["-fwrapv"],
    "aliasing": ["-fno-strict-aliasing"],
    "null-checks": ["-fno-delete-null-pointer-checks"],
    "fast-math": ["-ffast-math"],
    "unsigned-char": ["-funsigned-char"],
    "no-exceptions": ["-fno-exceptions"],
    "32-bit": ["-m32"],
    "threads": ["-pthread"],
    "ansi": ["-ansi"],
    "undefine-all": ["-undef"],
    "standard-long": ["--std=c++20"],
    "language-joined": ["-xc++"],
    "target-separate": ["-target", "aarch64-linux-gnu"],
    "define-separate": ["-D", "A=1"],
    "undefine-separate": ["-U", "A"],
    "frontend": ["-Xclang", "-fno-validate-pch"],
}
LEFT_OUT = {
    "optimization": ["-O2"],
    "optimization-fast": ["-Ofast"],
    "system-root": ["-isysroot", "/sdk"],
    "no-system-headers": ["-nostdinc"],
    "no-library-headers": ["-nostdlibinc"],
    "library": ["-stdlib=libc++"],
    "toolchain": ["--gcc-toolchain=/opt/gcc"],
    "precompiled-header": ["-include-pch", "a.pch"],
    "system-after": ["-isystem-after", "inc"],
    "parameter": ["--param", "max-inline-insns-single=100"],
    "objective-c": ["-ObjC"],
    "frontend": ["-Xclang", "-disable-llvm-passes"],
    "unknown": ["-unheard-of"],
    "unknown-with-value": ["-unheard-of", "value"],
}
NO_EFFECT = [
    "-c", "-o", "a.o", "-MD", "-MF", "a.d", "-MTa.o", "-g", "-ggdb3", "-gdwarf-5", "-w", "-W", "-pipe", "-pedantic",
    "-fcolor-diagnostics", "-save-temps=obj", "-L/lib", "-lz", "-L", "lib", "-Xlinker", "--gc-sections", "-shared",
    "-nostdlib", "-pg", "--coverage", "-O2", "-O0",
]


@pytest.mark.parametrize("option", REPEATED.values(), ids=REPEATED.keys())
def test_option_that_changes_the_code_is_repeated(tmp_path: Path, option: list[str]) -> None:
    left_out: list[str] = []
    arguments = cpp_job._sanitize_arguments(
        {"arguments": ["cc", "-DFIRST", *option, "-DLAST", "-c", "a.c"], "directory": "/scratch/source"},
        tmp_path, "/scratch/source/a.c", ".", left_out=left_out)
    assert arguments == ["clang-18", "-DFIRST", *option, "-DLAST", "/scratch/source/a.c"]
    assert left_out == []


@pytest.mark.parametrize("option", LEFT_OUT.values(), ids=LEFT_OUT.keys())
def test_option_that_is_not_repeated_is_left_out_with_its_value(option: list[str]) -> None:
    kept, left_out = split_replayed_options(["-DA", *option, "-c", "a.c", "-o", "a.o"])
    assert (kept, left_out) == ([["-DA"]], [option])


def test_options_that_do_not_change_the_code_are_not_reported() -> None:
    assert split_replayed_options([*NO_EFFECT, "a.c"]) == ([], [])


def test_header_included_through_the_frontend_is_kept_without_its_precompiled_form() -> None:
    arguments = ["-Xclang", "-include-pch", "-Xclang", "p.hxx.pch", "-Xclang", "-include", "-Xclang", "p.hxx", "a.cpp"]
    assert split_replayed_options(arguments) == ([["-include", "p.hxx"]], [])


def test_file_gets_the_language_of_the_compiler_the_build_ran(tmp_path: Path) -> None:
    row = {"arguments": ["ccache", "/usr/bin/x86_64-linux-gnu-g++-13", "-c", "a.c"], "directory": "/scratch/source"}
    assert split_compiler(row["arguments"]) == ("x86_64-linux-gnu-g++-13", ["-c", "a.c"])
    assert cpp_job._sanitize_arguments(row, tmp_path, "/scratch/source/a.c", ".")[0] == "clang++-18"


def test_only_left_out_options_with_macros_or_include_paths_are_a_gap() -> None:
    rows = [{"left_out_options": ["-O2"]}, {"left_out_options": ["-O2", "-isysroot /sdk"]}, {}]
    assert cpp_job.lost_context_gaps(rows)[0].startswith("1 of 3 compile command(s)")
    assert cpp_job.lost_context_gaps(rows[:1]) == []
