"""The check of the translation with CBMC: its cases, what it refuses, and how it reads the results."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from appsec_review.container_runtime.executor import ContainerExecutor, ExecutionRequest
from appsec_review.lean.extract.bounded import (
    CONTROLS,
    BoundedCheck,
    BoundedChecker,
    CheckFailed,
    NotCovered,
    arrangements,
    compile_options,
    program,
    read_output,
)
from appsec_review.lean.extract.capture import CapturedUnit
from appsec_review.lean.extract.translate import Translated
from tests.unit.lean_extract.programs import project

DIGEST = "sha256:" + "1" * 64
READ = """
define dso_local i32 @f(ptr noundef %p, i32 noundef %i) {
  %small = icmp ult i32 %i, 4
  br i1 %small, label %yes, label %no
yes:
  %at = zext i32 %i to i64
  %q = getelementptr inbounds i8, ptr %p, i64 %at
  %v = load i8, ptr %q, align 1
  %r = zext i8 %v to i32
  ret i32 %r
no:
  ret i32 -1
}
"""


def translated(text: str) -> Translated:
    found = project(text).translate("0.cpp", "f")
    assert isinstance(found, Translated), found
    return found


def unit(*argv: str, cwd: str = "/build") -> CapturedUnit:
    return CapturedUnit("f.c", argv, cwd, "0" * 64, Path("f.ll"))


def result(*rows: tuple[str, str, str], end: str = "failure", function: str = "f") -> bytes:
    """What CBMC prints for these properties, each with its status and text."""
    return json.dumps([
        {"program": "CBMC 6.11.0 (cbmc-6.11.0)"},
        {"result": [{"property": name, "status": status, "description": text, "sourceLocation": {"function": function}}
                    for name, status, text in rows]},
        {"cProverStatus": end},
    ]).encode()  # fmt: skip


GOOD = result(("f.1", "SUCCESS", "a check"), end="success")


class FakeCbmc:
    """Answers each run by its name, such as ``check`` or ``wrong0``, and the objects of its pointers."""

    def __init__(self, folder: Path, answer: Callable[[str, str], bytes | str]) -> None:
        self.run_root, self.answer = folder, answer
        self.runs: list[tuple[str, str]] = []

    def execute(self, request: ExecutionRequest) -> Any:
        output: bytes | str = b""
        if request.argv[0].endswith("/cbmc"):
            self.runs.append((request.scratch_root.parent.name, request.scratch_root.name))
            output = self.answer(*self.runs[-1])
        text = output if isinstance(output, bytes) else b'[{"program": "CBMC 6.11.0 (cbmc-6.11.0)"},'
        (self.run_root / "stdout").write_bytes(text)
        status = output if isinstance(output, str) else "COMPLETED"
        return SimpleNamespace(
            stdout_path="stdout", exit_code=0 if status == "COMPLETED" else 137, timed_out=status == "TIMEOUT",
            stdout_truncated=False, terminal_status=status, image_digest=DIGEST)


def checked(folder: Path, answer: Callable[[str, str], bytes | str]) -> tuple[BoundedCheck, list[tuple[str, str]]]:
    fake = FakeCbmc(folder, answer)
    checker = BoundedChecker(cast(ContainerExecutor, fake), folder, folder / "work")
    return checker.check(unit("clang", "f.c"), translated(READ), 4), fake.runs


def test_every_different_arrangement_of_the_pointers_is_a_case_once() -> None:
    assert arrangements(0) == [()]
    assert arrangements(1) == [(0,), (-1,)]
    assert arrangements(2) == [(0, 1), (0, 0), (0, -1), (-1, 0), (-1, -1)]
    assert len(arrangements(3)) == len(set(arrangements(3))) == 15


def test_each_end_of_a_path_is_named_by_its_last_condition() -> None:
    assert program(translated(READ), "/f.c", 4)[1].ways == ["return if (i < 4)", "return if not (i < 4)"]


@pytest.mark.parametrize(("body", "reason"), [
    ("%r = add nsw i32 %a, 1\n  ret i32 %r", "addS"),
    ("%r = call i32 @g(i32 noundef %a)\n  ret i32 %r", r"ext\.int"),
    ("%p = alloca [9 x i8], align 1\n  %q = getelementptr inbounds [9 x i8], ptr %p, i64 0, i64 0\n"
     "  store i8 0, ptr %q, align 1\n  %v = load i8, ptr %q, align 1\n  %r = zext i8 %v to i32\n  ret i32 %r", "9 bytes"),
], ids=["checked-addition", "outside-function", "large-variable"])  # fmt: skip
def test_a_statement_without_a_c_version_is_refused_with_the_reason(body: str, reason: str) -> None:
    text = f"declare i32 @g(i32)\ndefine dso_local i32 @f(i32 noundef %a) {{\n  {body}\n}}\n"
    with pytest.raises(NotCovered, match=reason):
        program(translated(text), "/f.c", 8)


def test_the_options_that_change_the_code_are_kept_and_unknown_ones_refused() -> None:
    options, source = compile_options(unit("clang-18", "-Iinclude", "-I", "/other", "-DN=4", "-std=gnu11", "-g", "-Wall", "f.c"))
    assert options == ["-I", "/build/include", "-I", "/other", "-D", "N=4", "-std=gnu11"]
    assert source == "/build/f.c"
    for argv, reason in (
        (("clang", "-fshort-enums", "f.c"), "-fshort-enums"), (("clang", "-O2", "f.c"), "-O2"), (("clang++", "f.c"), r"C\+\+"),
        (("clang", "f.c", "g.c"), "one C file"), (("clang", "-Wp,-DN=5", "f.c"), "-Wp"),
    ):  # fmt: skip
        with pytest.raises(NotCovered, match=reason):
            compile_options(unit(*argv))


def test_a_check_without_a_difference_passes_and_names_what_it_did_not_reach(tmp_path: Path) -> None:
    def answer(run: str, place: str) -> bytes:
        if run == "ways":
            return result(("check.1", "FAILURE" if place == "0" else "SUCCESS", "way 0"), ("check.2", "SUCCESS", "way 1"),
                          end="failure" if place == "0" else "success")
        if run in ("wrong0", "wrong1") and place == "null":
            return result(("check.assertion.1", "FAILURE", "the result is that of the model"), function="check")
        return GOOD

    found, runs = checked(tmp_path, answer)
    assert found.evidence.passed and found.evidence.tool.version == "6.11.0" and not found.differences and not found.stopped
    assert found.unreached == ("return if not (i < 4)",) and found.ways == 2
    assert [caught for _, caught in found.controls] == [True, True] + [False] * (len(found.controls) - 2)
    assert {name for name, _ in found.controls} <= {c.name for c in CONTROLS}
    assert [place for run, place in runs if run == "check"] == ["0", "null"]


def test_a_difference_in_one_case_fails_the_check(tmp_path: Path) -> None:
    broken = result(("f.pointer_dereference.1", "FAILURE", "outside object bounds"), ("f.2", "SUCCESS", ""))
    found, _ = checked(tmp_path, lambda run, place: broken if (run, place) == ("check", "null") else GOOD)
    assert found.evidence.equivalent is False and not found.evidence.passed
    assert found.differences == ("f.pointer_dereference.1: outside object bounds",)


def test_a_loop_that_runs_longer_than_the_bound_leaves_the_check_open(tmp_path: Path) -> None:
    longer = result(("f.unwind.0", "FAILURE", "unwinding assertion loop 0"))
    found, _ = checked(tmp_path, lambda run, _: longer if run == "check" else GOOD)
    assert found.evidence.equivalent is None and not found.evidence.complete_within_bounds and not found.evidence.passed


@pytest.mark.parametrize(("status", "reason"), [("TIMEOUT", "time"), ("OOM", "memory")])
def test_a_check_that_uses_up_its_limit_decides_nothing(tmp_path: Path, status: str, reason: str) -> None:
    found, runs = checked(tmp_path, lambda run, place: status if (run, place) == ("check", "0") else GOOD)
    assert found.evidence.equivalent is None and not found.evidence.passed
    assert found.stopped == (f"f/check/0: not enough {reason}",)
    assert {run for run, _ in runs} == {"check"} and not found.controls and len(found.unreached) == 2


def test_a_wrong_model_that_uses_up_its_limit_is_not_counted_as_found(tmp_path: Path) -> None:
    found, _ = checked(tmp_path, lambda run, _: "TIMEOUT" if run == "wrong0" else GOOD)
    assert found.evidence.passed and found.controls[0][1] is False
    assert found.stopped == ("f/wrong0/0: not enough time", "f/wrong0/null: not enough time")


def test_an_error_in_the_text_of_the_wrong_model_is_no_difference(tmp_path: Path) -> None:
    own = result(("m_load.overflow.1", "FAILURE", "overflow"), function="m_load")
    found, _ = checked(tmp_path, lambda run, _: own if run.startswith("wrong") else GOOD)
    assert found.controls and not any(caught for _, caught in found.controls)


@pytest.mark.parametrize("output", [
    b"", b"[]", b'[{"program": "CBMC 6.11.0"}', result(end="success"),
    result(("f.1", "FAILURE", ""), end="success"), result(("f.1", "SUCCESS", ""), end="failure"),
    result(("f.1", "ERROR", "")), result(("f.1", "SUCCESS", ""), ("f.1", "SUCCESS", ""), end="success"),
    result(("f.1", "SUCCESS", ""), end="error"),
], ids=["nothing", "empty", "cut-off", "no-property", "failure-in-success", "success-in-failure", "error", "twice", "ended-with-error"])  # fmt: skip
def test_an_output_that_is_no_clear_result_is_not_one(output: bytes) -> None:
    with pytest.raises(CheckFailed):
        read_output(output, DIGEST)
