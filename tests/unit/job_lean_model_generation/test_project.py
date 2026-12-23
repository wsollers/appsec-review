"""How the accepted C++ build becomes compile commands."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.jobs.job_lean_model_generation.project import choose_scope, open_project, without_optimization
from appsec_review.lean.determination.component import ComponentContract
from tests.unit.job_lean_model_generation.fakes import contract_for, project_in
from tests.unit.job_lean_model_generation.harness import scope_of

COMMAND = {"target_path": "a.c", "directory": "/scratch/build", "arguments": ["clang", "-c", "/scratch/source/a.c"]}


@pytest.mark.parametrize("argv, added", [
    (("clang", "-O2", "-DNDEBUG", "a.c"), ("-O0",)),
    (("clang", "-O0", "-O", "a.c"), ("-O0",)),
    (("clang", "-Ofast", "a.c"), ("-O0",)),
    (("clang", "-O3", "-O0", "a.c"), ()),
    (("clang", "-Output", "a.c"), ()),
    (("clang", "a.c"), ()),
], ids=["release", "last-wins", "fast", "already-off", "other-flag", "none"])
def test_optimization_is_switched_off_and_the_recorded_flags_stay_visible(
        argv: tuple[str, ...], added: tuple[str, ...]) -> None:
    assert without_optimization(argv) == argv + added


def test_a_file_compiled_with_different_arguments_is_a_failed_unit(tmp_path: Path) -> None:
    scope = project_in(tmp_path, {"a.c": "low and 1\n", "b.c": "other and 7\n"})
    twice = [*scope.compile_commands, {**COMMAND, "arguments": ["clang", "-DWIDE", "-c", "/scratch/source/a.c"]}]
    project = open_project(scope_of(tmp_path, twice), tmp_path / "tool-io")

    assert [unit.path for unit in project.units] == ["b.c"]
    assert [(unit.path, unit.error) for unit in project.failed] == [("a.c", "compiled 2 times with different arguments")]


def test_a_project_below_the_target_root_keeps_paths_relative_to_the_target(tmp_path: Path) -> None:
    project_in(tmp_path, {"a.c": "low and 1\n"})
    project = open_project(scope_of(tmp_path, [{**COMMAND, "target_path": "native/a.c"}], root="native"), tmp_path / "tool-io")

    assert [unit.path for unit in project.units] == ["native/a.c"]
    assert (project.source_root / "native" / "a.c").is_file()


def test_a_contract_that_fits_no_project_or_two_equally_is_refused(tmp_path: Path) -> None:
    files = {"a.c": "low and 1\n"}
    contract = ComponentContract.from_mapping(contract_for(tmp_path, files, ("low",)))
    right = project_in(tmp_path / "one", files)
    other = replace(project_in(tmp_path / "two", {"z.c": "low and 1\n"}), scope_id="cpp-scope-other")

    assert choose_scope([other, right], contract) is right
    with pytest.raises(ValueError, match="no accepted C\\+\\+ project"):
        choose_scope([other], contract)
    with pytest.raises(ValueError, match="fits several"):
        choose_scope([right, replace(right, scope_id="cpp-scope-copy")], contract)
