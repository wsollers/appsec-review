"""One real function through the counterexample library: clang, the Lean container and the native build.

The unit tests replace the containers. This checks the parts they cannot: the generated driver compiles
next to a rendered statement, and the native build reports what the search looks for. ``LeanBuild`` takes
the lock that keeps the machine to one Lean container.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.compare.run import Comparer
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.counterexample import Assumptions, Budget, Question, search, sensitivity
from appsec_review.lean.determination.vocabulary import ModelErrorKind, ReproductionLevel
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.extract.translate import Project
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_determination.examples import ROOT
from tests.unit.lean_determination.scenes import NO_UB, Scene
from tests.unit.lean_determination.test_counterexample import SOURCE, UNIT, question

ROW = (("row", "const char *", "Ptr"), ("n", "unsigned int", "BitVec 32"))
NATIVE_IMAGE = "appsec-review/tool-native-cpp"
FEW = Budget(rounds=1, cases=120, edits=4)


@pytest.fixture
def item(tmp_path: Path) -> Question:
    """``item(row, n)``, which reads ``row[n]``, with an out-of-bounds read claimed on that line."""
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in (LEAN_IMAGE_TAG_DEFAULT, NATIVE_IMAGE):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    source = tmp_path / "target"
    (source / "src").mkdir(parents=True)
    (source / UNIT).write_text(SOURCE)
    executor = ContainerExecutor(load_catalog(ROOT), tmp_path)
    unit = CompileUnit(UNIT, str(source), ("clang-18", "-c", UNIT))
    captured = capture(executor, source, [unit], tmp_path / "capture")
    project = Project()
    project.add_unit(UNIT, captured.units[UNIT].text())
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    comparer = Comparer(Library(project), captured, executor, build, tmp_path / "native")
    return replace(question(tmp_path / "records"), comparer=comparer)


def about(asked: Question, need: str) -> Question:
    """The question with a rendered statement: no undefined behaviour when ``need`` holds."""
    statement = Scene.of(need, parameters=ROW, result="BitVec 8",
                         model=asked.comparer.library.module(asked.key).name).statement(NO_UB)
    return replace(asked, proposition=replace(asked.proposition, statement=statement))


def test_a_missing_bound_is_confirmed(item: Question) -> None:
    result = search(about(item, "readable(row, n.toNat)"), FEW)
    example = result.counterexample
    assert not result.reason and result.as_claimed and example is not None and example.native is not None
    assert (example.model_error, example.native.level, example.satisfies_preconditions) == (
        ModelErrorKind.OUT_OF_BOUNDS_READ, ReproductionLevel.FUNCTION_HARNESS, True)


def test_a_sufficient_bound_holds_and_fails_on_a_variant(item: Question) -> None:
    asked = about(item, "plain(row, n.toNat + 1)")
    result = search(asked, FEW)
    assert not result.reason and not result.failing and not result.unanswered and not result.disagreements
    assert result.assumptions is Assumptions.SATISFIED
    # An input that the bound rules out still fails. It is recorded, and it confirms nothing.
    example = result.counterexample
    assert example is not None and not example.satisfies_preconditions and not result.as_claimed

    seeded = sensitivity(asked, FEW)
    assert seeded.check is not None, [(a.edit.what, a.result) for a in seeded.attempts]
