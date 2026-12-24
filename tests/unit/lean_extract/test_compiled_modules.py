"""Builds that share compiled Lean modules, with a Lean that needs no container."""
from __future__ import annotations

from collections.abc import Callable, Sequence
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.extract import library
from appsec_review.lean.extract.compiled_modules import INDEX_NAME, CompiledModules, load_compiled
from appsec_review.lean.extract.library import LeanBuild, LeanBuildError
from appsec_review.lean.runner import LeanCommandOutcome
from tests.unit.job_lean_model_generation.fakes import FakeLean

LOW = {"Models.Low": "def low := 1\n"}
USER = {"Models.User": "import Models.Low\ndef user := low\n"}
TOOL = Tool("lean", "4", "a" * 64)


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


def saved(folder: Path, modules: dict[str, str]) -> str:
    """A finished run in ``folder``. Returns the digest of its list."""
    shared, made = CompiledModules(), build(folder / "part" / "lean", FakeLean(), modules)
    shared.compile(made, made.texts)
    shared.save(folder, TOOL)
    return hashlib.sha256((folder / INDEX_NAME).read_bytes()).hexdigest()


def test_a_later_run_compiles_only_what_changed_and_gets_its_own_files(tmp_path: Path) -> None:
    digest = saved(tmp_path / "earlier", {**LOW, **USER, "Models.Own": "def own := 2\n"})
    lean, shared = FakeLean(), CompiledModules(load_compiled(tmp_path / "earlier", digest, TOOL))
    first, second = (build(tmp_path / name, lean, {**LOW, **USER, "Models.Own": "def own := 3\n"}) for name in "12")
    for made in (first, second):
        assert shared.compile(made, made.texts) == {}

    assert lean.compiled == ["Models/Own"]
    assert shared.reused == {first.stamp(name) for name in ("Models.Low", "Models.User")}
    before = tmp_path / "earlier" / "part" / "lean" / "out" / "Models" / "User.olean"
    assert file(first, "Models.User").read_bytes() == before.read_bytes()
    assert file(first, "Models.User").samefile(file(second, "Models.User")) and before.stat().st_nlink == 1
    # What this run took over is in its own list, so the run after it needs only this one.
    shared.save(tmp_path, TOOL)
    listed = json.loads((tmp_path / INDEX_NAME).read_text())["modules"]
    assert {row["path"] for row in listed.values()} == {f"1/out/Models/{name}" for name in ("Low", "User", "Own")}


def test_what_a_changed_module_is_imported_by_is_compiled_again(tmp_path: Path) -> None:
    digest = saved(tmp_path / "earlier", {**LOW, **USER})
    lean, shared = FakeLean(), CompiledModules(load_compiled(tmp_path / "earlier", digest, TOOL))
    made = build(tmp_path / "1", lean, {"Models.Low": "def low := 9\n", **USER})

    assert shared.compile(made, made.texts) == {} and shared.reused == set()
    assert lean.compiled == ["Models/Low", "Models/User"]


@pytest.mark.parametrize("harm", [
    lambda olean: olean.write_text("half"),
    lambda olean: olean.unlink(),
    # The stamp beside it fits the damaged file. Only the list, which the settings name by digest, tells.
    lambda olean: (olean.write_text("half"), olean.with_suffix(".stamp").write_text(
        f"{olean.with_suffix('.stamp').read_text().split()[0]}\n{hashlib.sha256(b'half').hexdigest()}\n")),
], ids=["changed", "gone", "changed with its stamp"])
def test_a_damaged_module_of_an_earlier_run_is_compiled_again(tmp_path: Path, harm: Callable[[Path], object]) -> None:
    digest = saved(tmp_path / "earlier", LOW)
    harm(tmp_path / "earlier" / "part" / "lean" / "out" / "Models" / "Low.olean")
    lean, shared = FakeLean(), CompiledModules(load_compiled(tmp_path / "earlier", digest, TOOL))
    made = build(tmp_path / "1", lean, LOW)

    assert shared.compile(made, made.texts) == {}
    assert lean.compiled == ["Models/Low"] and shared.reused == set()
    assert file(made, "Models.Low").read_text() == LOW["Models.Low"]


def test_a_list_that_cannot_be_trusted_is_refused(tmp_path: Path) -> None:
    digest = saved(tmp_path, LOW)
    with pytest.raises(ValueError, match="another Lean compiled them"):
        load_compiled(tmp_path, digest, Tool("lean", "4", "b" * 64))
    with pytest.raises(ValueError, match="SHA-256 differs"):
        load_compiled(tmp_path, "0" * 64, TOOL)
    index = tmp_path / INDEX_NAME
    index.write_text(index.read_text().replace("part/lean", "../part/lean"))
    with pytest.raises(ValueError, match="must stay in the folder"):
        load_compiled(tmp_path, hashlib.sha256(index.read_bytes()).hexdigest(), TOOL)
