from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.jobs.compiler_options import split_code_loading_options
from appsec_review.jobs.job_cpp_compiled_analysis import job as cpp_job

CODE_LOADING = {
    "plugin": ["-fplugin=p.so"],
    "plugin-argument": ["-fplugin-arg-p-level=1"],
    "pass-plugin": ["-fpass-plugin=p.so"],
    "gcc-plugin-directory": ["-iplugindir=plugins"],
    "frontend-load": ["-Xclang", "-load", "-Xclang", "p.so"],
    "frontend-add-plugin": ["-Xclang", "-add-plugin", "-Xclang", "p"],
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
