"""Which functions get no model because the build has other code for them, without a container."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_lean_model_generation.project import compile_project, open_project
from appsec_review.lean.extract import build_difference, library
from appsec_review.lean.extract.build_difference import BuildCommand, BuildComparison, FileDifference, differing, front_end
from appsec_review.lean.extract.capture import CaptureError, CompileUnit
from appsec_review.lean.extract.inventory import Program
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.fakes import FakeNative
from tests.unit.job_lean_model_generation.test_job import NAME, Bench, functions_of

TWO_VERSIONS = {"a.c": "slow low and 1\nfast low and 3\nnext call low\nprint call puts\n", "b.c": "other and 7\n"}
SAME = {"a.c": "low and 1\nnext call low\nprint call puts\n", "b.c": "other and 7\n"}
EVERY = ("low", "next", "print", "other")
OPTIMIZED = {"a.c": ["-O2"]}


@pytest.fixture
def jobs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    monkeypatch.setattr(library, "LOCK", tmp_path / "lean.lock")
    return Bench(tmp_path, monkeypatch)


def modeled(outcome: Any) -> set[str]:
    return {name for name, row in functions_of(outcome).items() if row.modeled}


def test_a_function_with_other_code_in_the_build_and_its_callers_get_no_model(jobs: Bench) -> None:
    got = jobs.run({NAME: jobs.contract(TWO_VERSIONS, EVERY)}, scopes=fakes.scopes(TWO_VERSIONS, left_out=OPTIMIZED))

    rows = functions_of(got)
    assert modeled(got) == {"print", "other"}
    assert (rows["low"].not_modeled_reason, rows["next"].not_modeled_reason) == ("source_unavailable", "depends_on_unmodeled")
    assert rows["low"].not_modeled_detail == (
        "The build compiles a.c with -O2, which gives this function other code than a model would have. "
        "The contract lists no compiler or build difference that covers it.")
    assert rows["next"].not_modeled_detail.startswith("It calls low. The build compiles a.c with -O2")
    assert [gap["retryable"] for gap in got.result["gaps"]] == [False]
    a, b = got.component(NAME)["compared_with_build"]
    assert (a["path"], a["same"], a["options"], a["reason"]) == ("a.c", False, ["-O2"], None)
    assert a["functions"] == [{"function_id": rows["low"].function_id, "covered_by": []}]
    assert (b["path"], b["same"], b["functions"]) == ("b.c", True, [])
    assert (a["others"], b["others"]) == (0, 0)


def test_other_code_that_no_model_uses_is_only_counted(jobs: Bench) -> None:
    files = {"a.c": "low and 1\nfast atoi call strtol\nunused call atoi\n"}
    got = jobs.run({NAME: jobs.contract(files, ("low",))}, scopes=fakes.scopes(files, left_out=OPTIMIZED))

    assert modeled(got) == {"low"}
    row = got.component(NAME)["compared_with_build"][0]
    assert (row["same"], row["functions"], row["others"]) == (False, [], 1)


def test_a_library_function_that_only_the_build_compiles_counts_for_its_callers(jobs: Bench) -> None:
    files = {"a.c": "low and 1\nnext call atoi\nfast atoi call strtol\n"}
    got = jobs.run({NAME: jobs.contract(files, ("low", "next"))}, scopes=fakes.scopes(files, left_out=OPTIMIZED))

    assert modeled(got) == {"low"}
    assert "gives atoi, which this function uses, other code" in functions_of(got)["next"].not_modeled_detail


@pytest.mark.parametrize(("name", "paths", "covered"), [
    ("compiler", [], True), ("build", ["a.c"], True), ("build", ["b.c"], False), ("json-library", [], False)])
def test_only_a_listed_build_difference_about_the_function_keeps_its_model(
        jobs: Bench, name: str, paths: list[str], covered: bool) -> None:
    contract = {**jobs.contract(TWO_VERSIONS, EVERY), "differences": [{
        "difference_id": name, "analysed": "Clang 18 without optimization", "deployed": "Clang 18 with -O2",
        "assumptions": [], "source_paths": paths}]}
    got = jobs.run({NAME: contract}, scopes=fakes.scopes(TWO_VERSIONS, left_out=OPTIMIZED))

    assert modeled(got) == (set(EVERY) if covered else {"print", "other"})
    row = got.component(NAME)["compared_with_build"][0]
    assert row["same"] is False and row["functions"][0]["covered_by"] == ([name] if covered else [])


def commands_with(**change: Any) -> Any:
    """The project ``SAME`` with another record of the command for ``a.c``."""
    def load(run_root: Path) -> Any:
        first, (scope,), unavailable = fakes.scopes(SAME)(run_root)
        rows = tuple({key: value for key, value in {**row, **change}.items() if value is not None}
                     if row["target_path"] == "a.c" else row for row in scope.compile_commands)
        return first, [replace(scope, compile_commands=rows)], unavailable
    return load


@pytest.mark.parametrize(("change", "broken", "reason"), [
    ({"build_compiler": "g++"}, None, "the build uses another compiler, g++"),
    ({"build_compiler": None, "left_out_options": None}, None, "the compiler of the build is not recorded"),
    ({"left_out_options": ["-isysroot /opt/sdk", "-O2"]}, None, "it is built with -isysroot /opt/sdk, which cannot be repeated here"),
    ({"left_out_options": ["-O2"]}, CaptureError("native tool run failed: timed_out (exit None)"),
     "native tool run failed: timed_out (exit None)"),
])
def test_a_file_that_cannot_be_compared_gives_no_model(
        jobs: Bench, change: Mapping[str, Any], broken: Exception | None, reason: str) -> None:
    got = jobs.run({NAME: jobs.contract(SAME, EVERY)}, scopes=commands_with(**change), native=FakeNative(broken=broken))

    assert modeled(got) == {"other"}
    assert reason in functions_of(got)["print"].not_modeled_detail
    row = got.component(NAME)["compared_with_build"][0]
    assert (row["same"], row["reason"]) == (False, reason)
    assert not any(gap["retryable"] for gap in got.result["gaps"])


# The comparison itself


def comparison(folder: Path, files: Mapping[str, str], left_out: Mapping[str, Sequence[str]],
               again: Mapping[str, Sequence[str]] | None = None) -> tuple[BuildComparison, Program, FakeNative]:
    """``again`` adds a second command for its files, with these options left out."""
    scope = fakes.project_in(folder / "case", files, left_out=left_out)
    more = tuple({**row, "left_out_options": list((again or {})[row["target_path"]])}
                 for row in scope.compile_commands if row["target_path"] in (again or {}))
    project = open_project(replace(scope, compile_commands=(*scope.compile_commands, *more)), folder / "tool-io")
    native = FakeNative()
    compare = BuildComparison(project.commands, project.recorded, lambda rows: native.front_end(project, rows, folder / "x"))
    return compare, Program(compile_project(native, project, folder / "work")), native


def test_a_build_without_left_out_options_needs_no_compiler_run(tmp_path: Path) -> None:
    compare, program, native = comparison(tmp_path, TWO_VERSIONS, {})
    assert compare.functions(program, [("a.c", "low"), ("b.c", "other")]) == ({}, ("a.c", "b.c"))
    assert native.comparisons == []


def test_every_command_of_a_file_is_compared(tmp_path: Path) -> None:
    compare, program, _ = comparison(tmp_path, TWO_VERSIONS, {}, {"a.c": ["-O2"]})
    found, _ = compare.functions(program, [("a.c", "low"), ("a.c", "print")])
    assert set(found) == {("a.c", "low")}


def test_an_inline_function_is_compared_in_each_file_that_has_other_options(tmp_path: Path) -> None:
    header = "slow image low and 1\nfast image low and 3\n"
    files = {"a.c": header, "b.c": header, "c.c": header}
    compare, program, _ = comparison(tmp_path, files, {"b.c": ["-O2"], "c.c": ["-O2"]})
    assert program.stands_for["b.c", "low"] == ("a.c", "low")

    found, paths = compare.functions(program, [("a.c", "low")])
    assert found["a.c", "low"][0] == "b.c" and paths == ("a.c", "b.c")


def test_files_are_compared_once_and_a_few_in_each_compiler_run(tmp_path: Path) -> None:
    files = {f"{name}.c": f"{name} and 1\n" for name in "abcde"}
    compare, _, native = comparison(tmp_path, files, dict.fromkeys(files, ["-O2"]))
    compare.compare(files)
    compare.compare(files)
    assert [len(run) for run in native.comparisons] == [8, 2]
    assert all(compare.files[path].same for path in files)


def test_one_file_that_does_not_compile_does_not_affect_the_others(tmp_path: Path) -> None:
    files = {"a.c": "low and 1\n", "b.c": "MODE and 1\n"}
    compare, _, _ = comparison(tmp_path, files, {"a.c": ["-O2"], "b.c": ["-O2"]})
    (tmp_path / "case" / "source" / "b.c").write_text("error: no such header\n")
    compare.compare(files)
    assert compare.files["a.c"].same
    assert compare.files["b.c"].reason == "error: no such header"


def test_both_variants_have_the_level_of_the_build_and_one_has_the_macros_of_the_model() -> None:
    def ends(*left_out: str) -> tuple[list[str], list[str]]:
        command = BuildCommand(CompileUnit("a.c", "/target", ("clang", "/target/a.c", "-O0")), left_out, "clang")
        (built, _), (without, _) = command.variants({})
        return list(built[2:]), list(without[2:])

    macros = list(build_difference.WITHOUT_LEVEL)
    assert ends("-nostdinc++", "-Os") == (["-O0", "-nostdinc++", "-Os"], ["-O0", "-Os", *macros])
    # What -Ofast adds to -O3 changes results, so it is not in both.
    assert ends("-Ofast") == (["-O0", "-Ofast"], ["-O0", "-O3", *macros])
    assert ends("-nostdinc") == (["-O0", "-nostdinc"], ["-O0"])


def test_code_that_asks_the_optimizer_or_goes_through_another_alias_differs() -> None:
    def ir(text: str) -> str:
        return fakes.compiled_form("a.c", text)

    asks = ir("low and 1\nask ir %r = call i32 @llvm.is.constant.i32(i32 %x); ret i32 %r\n")
    assert differing(asks, asks)[0] == {"ask"}
    one, two = (ir(f"low and 1\nhigh and 2\nnear alias {name}\n") for name in ("low", "high"))
    assert differing(one, two) == ({"near", "low", "high"}, {"low", "high"})


def test_a_function_that_the_comparison_did_not_see_counts_as_not_compared() -> None:
    file = FileDifference("a.c", ("-O2",), None, frozenset(), frozenset({"low"}))
    assert file.about("low") is None
    assert "gone is missing in the code made for the comparison" in str(file.about("gone"))


def test_the_compiler_runs_where_the_build_did_and_each_result_belongs_to_its_command(tmp_path: Path) -> None:
    seen: list[dict[str, Any]] = []

    class Executor:
        def execute(self, request: Any) -> None:
            rows = json.loads((request.scratch_root / "request.json").read_text())["units"]
            seen.extend(rows)
            (request.scratch_root / rows[0]["output"]).write_text("first")
            (request.scratch_root / "result.json").write_text(json.dumps({"compilers": {}, "units": [
                {"name": "1", "ok": False, "sha256": None, "error": "bad"}, {"name": "0", "ok": True, "sha256": "", "error": ""}]}))

    first, second = front_end(Executor(), tmp_path, [(("clang-18", "a.c"), "/scratch/build"), (("clang-18", "b.c"), "/elsewhere")],
                              tmp_path / "work", {"/scratch/build": "/build"}, {tmp_path: "/build"})
    assert first == "first" and isinstance(second, CaptureError) and "bad" in str(second)
    assert [row["cwd"] for row in seen] == ["/build", "/scratch"]
    assert seen[0]["argv"] == ["clang-18", "a.c", *build_difference.FLAGS]
