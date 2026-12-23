"""Builds that share compiled Lean modules, with a Lean that needs no container."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.extract import library
from appsec_review.lean.extract.compiled_modules import CompiledModules
from appsec_review.lean.extract.library import LeanBuild, LeanBuildError
from appsec_review.lean.runner import LeanCommandOutcome
from tests.unit.job_lean_model_generation.fakes import FakeLean

LOW = {"Models.Low": "def low := 1\n"}
USER = {"Models.User": "import Models.Low\ndef user := low\n"}


@pytest.fixture(autouse=True)
def small(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(library, "LOCK", tmp_path / "lean.lock")
    monkeypatch.setattr(library, "support_modules", dict)


def build(folder: Path, runner: FakeLean, modules: dict[str, str]) -> LeanBuild:
    made = LeanBuild(runner, folder)  # type: ignore[arg-type]
    made.add(modules)
    return made


def file(made: LeanBuild, module: str, suffix: str = ".olean") -> Path:
    return made.folder / "out" / (module.replace(".", "/") + suffix)


def test_a_later_build_gets_the_modules_that_an_earlier_one_compiled(tmp_path: Path) -> None:
    lean, shared = FakeLean(), CompiledModules()
    modules = {**LOW, **USER}
    first, second = build(tmp_path / "1", lean, modules), build(tmp_path / "2", lean, {**modules, "Models.Own": "def own := 2\n"})

    assert shared.compile(first, first.texts) == shared.compile(second, second.texts) == {}
    assert lean.compiled == ["Models/Low", "Models/User", "Models/Own"]
    assert file(first, "Models.User").samefile(file(second, "Models.User"))
    # Another process that opens the folder later finds a complete build.
    assert build(tmp_path / "2", lean, second.texts).ready("Models.User")


def test_another_text_under_the_same_name_gets_its_own_files(tmp_path: Path) -> None:
    lean, shared = FakeLean(), CompiledModules()
    other = {"Models.Low": "def low := 9\n"}
    first, second = build(tmp_path / "1", lean, {**LOW, **USER}), build(tmp_path / "2", lean, {**other, **USER})
    for made in (first, second):
        assert shared.compile(made, made.texts) == {}

    assert lean.compiled == ["Models/Low", "Models/User"] * 2, "The user imports the module that differs."
    assert [file(made, "Models.Low").read_text() for made in (first, second)] == [*LOW.values(), *other.values()]
    assert first.ready("Models.User") and second.ready("Models.User")


def test_a_build_whose_text_changes_leaves_the_files_of_the_others_alone(tmp_path: Path) -> None:
    lean, shared = FakeLean(), CompiledModules()
    first, second = build(tmp_path / "1", lean, LOW), build(tmp_path / "2", lean, LOW)
    for made in (first, second):
        shared.compile(made, made.texts)
    second.add({"Models.Low": "def low := 9\n"})
    shared.compile(second, second.texts)

    assert {file(first, "Models.Low", suffix).read_text() for suffix in (".olean", ".ilean", ".log")} == set(LOW.values())
    assert file(second, "Models.Low").read_text() == "def low := 9\n"


@pytest.mark.parametrize("harm", ["changed", "gone"])
def test_a_damaged_file_is_compiled_again_and_not_written_to(tmp_path: Path, harm: str) -> None:
    lean, shared = FakeLean(), CompiledModules()
    first, second = build(tmp_path / "1", lean, LOW), build(tmp_path / "2", lean, LOW)
    shared.compile(first, first.texts)
    damaged = file(first, "Models.Low")
    damaged.write_text("half") if harm == "changed" else damaged.unlink()

    assert shared.compile(second, second.texts) == {}
    assert lean.compiled == ["Models/Low"] * 2 and second.ready("Models.Low")
    assert not damaged.exists() if harm == "gone" else damaged.read_text() == "half"


def test_a_rejected_module_is_not_shared(tmp_path: Path) -> None:
    lean, shared = FakeLean(refuse=["low := 1"]), CompiledModules()
    first, second = (build(tmp_path / name, lean, {**LOW, **USER}) for name in "12")
    said = shared.compile(first, first.texts)
    lean.refuse = ()

    assert set(said) == set(first.texts) and shared.compile(second, second.texts) == {}


def test_a_build_that_stops_early_shares_what_it_compiled(tmp_path: Path) -> None:
    class Stopping(FakeLean):
        def execute(self, argv: Sequence[str], *, scratch_dir: Path, **rest: Any) -> LeanCommandOutcome:
            for level in sorted((scratch_dir / "build").glob("level-*"))[1:]:
                level.unlink()
            if self.compiled:
                return LeanCommandOutcome(True, "failed", 124, "", "", None)
            return super().execute(argv, scratch_dir=scratch_dir, **rest)

    shared, lean = CompiledModules(), FakeLean()
    first, second = (build(tmp_path / name, runner, {**LOW, **USER}) for name, runner in (("1", Stopping()), ("2", lean)))
    with pytest.raises(LeanBuildError, match="no module compiled"):
        shared.compile(first, first.texts)

    assert shared.compile(second, second.texts) == {} and lean.compiled == ["Models/User"]
