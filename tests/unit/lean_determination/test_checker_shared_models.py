"""Compiled models that the checker takes over from the model job, with a Lean that needs no container.

Both kernels check a proof against the compiled model, and neither sees its source. So the checker may take
a compiled file only if it is the one that was made from the text the manifest lists.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination import checker as C
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.determination.model import LeanModule, ModelManifest
from appsec_review.lean.extract import library
from appsec_review.lean.extract.compiled_modules import INDEX_NAME, CompiledModules
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.storage.atomic import canonical_json_sha256
from tests.unit.job_lean_model_generation.fakes import FakeLean

from .examples import Target, sha
from .fake_lean import SOURCE, fake_checker, question
from .tiny_environment import THEOREM

IMAGE = "a" * 64
LEAN = Tool("lean", "Lean (version 4.37.1)", IMAGE)
TEXTS = {"Models.Low": "def low := 1\n", "Models.User": "import Models.Low\ndef user := low\n", "Models.Own": "def own := 2\n"}
CHANGED = {**TEXTS, "Models.Low": "def low := 9\n"}


@dataclass
class Scene:
    """What the model job left in ``job``, and a checker that has not compiled anything yet."""

    root: Path
    checker: C.ProofChecker
    lean: FakeLean = field(default_factory=FakeLean)
    index: str = ""

    @property
    def job(self) -> Path:
        return self.root / "job"

    def compile(self, texts: Mapping[str, str], shared: C.SharedModels | None = None) -> C.CompiledModel:
        package = self.root / sha(repr(texts))[:8]
        for name, text in texts.items():
            path = package / f"{name.replace('.', '/')}.lean"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return self.checker.compile_model(manifest(texts), package, shared)

    def olean(self, name: str) -> Path:
        return self.job / "lean" / "out" / f"{name.replace('.', '/')}.olean"


def manifest(texts: Mapping[str, str]) -> ModelManifest:
    return replace(Target().manifest, modules=tuple(
        LeanModule(name, f"{name.replace('.', '/')}.lean", sha(text)) for name, text in texts.items()))


@pytest.fixture
def scene(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scene:
    monkeypatch.setattr(library, "LOCK", tmp_path / "lean.lock")
    monkeypatch.setattr(library, "support_modules", dict)
    container, checker = fake_checker(tmp_path, monkeypatch)
    container.images["version"] = f"sha256:{IMAGE}"
    assert checker.tool
    made = Scene(tmp_path, checker)
    monkeypatch.setattr(checker, "_runner", made.lean)
    build, modules = LeanBuild(FakeLean(), made.job / "lean"), CompiledModules()  # type: ignore[arg-type]
    build.add(TEXTS)
    assert modules.compile(build, TEXTS) == {}
    modules.save(made.job, LEAN)
    made.index = hashlib.sha256((made.job / INDEX_NAME).read_bytes()).hexdigest()
    return made


def test_an_unchanged_model_is_taken_over_and_named(scene: Scene) -> None:
    model = scene.compile(TEXTS, scene.checker.shared_models(scene.job, scene.index))
    assert scene.lean.compiled == [] and model.index_sha256 == scene.index
    assert model.taken_over == {name: sha(text) for name, text in TEXTS.items()}, "FakeLean leaves the text as compiled file."
    for name in TEXTS:
        mine = model.folder / "out" / f"{name.replace('.', '/')}.olean"
        assert mine.read_bytes() == scene.olean(name).read_bytes() and not mine.samefile(scene.olean(name))


def test_a_module_with_another_text_is_compiled_with_all_that_import_it(scene: Scene) -> None:
    model = scene.compile(CHANGED, scene.checker.shared_models(scene.job, scene.index))
    assert scene.lean.compiled == ["Models/Low", "Models/User"] and set(model.taken_over) == {"Models.Own"}
    assert (model.folder / "out" / "Models" / "Low.olean").read_text() == CHANGED["Models.Low"]


@pytest.mark.parametrize("stamped", [False, True], ids=["file", "file and stamp"])
def test_another_compiled_file_is_compiled_again(stamped: bool, scene: Scene) -> None:
    olean, stamp = scene.olean("Models.Low"), scene.olean("Models.Low").with_suffix(".stamp")
    olean.write_text("def low := 9\n")
    if stamped:
        stamp.write_text(f"{stamp.read_text().split()[0]}\n{sha(olean.read_text())}\n")
    model = scene.compile(TEXTS, scene.checker.shared_models(scene.job, scene.index))
    assert scene.lean.compiled == ["Models/Low"] and set(model.taken_over) == {"Models.User", "Models.Own"}
    assert (model.folder / "out" / "Models" / "Low.olean").read_text() == TEXTS["Models.Low"]


def test_a_list_changed_to_fit_another_compiled_file_is_refused(scene: Scene) -> None:
    scene.olean("Models.Low").write_text("def low := 9\n")
    index = scene.job / INDEX_NAME
    index.write_text(index.read_text().replace(sha(TEXTS["Models.Low"]), sha("def low := 9\n")))
    with pytest.raises(ValueError, match="its SHA-256 differs"):
        scene.checker.shared_models(scene.job, scene.index)


def test_the_models_of_another_lean_image_are_refused(scene: Scene) -> None:
    index = scene.job / INDEX_NAME
    index.write_text(index.read_text().replace(IMAGE, "b" * 64))
    with pytest.raises(ValueError, match="another Lean compiled them"):
        scene.checker.shared_models(scene.job, hashlib.sha256(index.read_bytes()).hexdigest())


def test_a_text_the_manifest_does_not_list_is_unusable_even_if_it_was_compiled(scene: Scene) -> None:
    shared, model = scene.checker.shared_models(scene.job, scene.index), scene.root / "Low.lean"
    model.write_text(TEXTS["Models.Low"])
    asked = replace(Target().manifest, modules=(LeanModule("Models.Low", "Low.lean", sha("def low := 9\n")),))
    with pytest.raises(C.UnusableQuestion, match="does not match the manifest"):
        scene.checker.compile_model(asked, scene.root, shared)


def test_a_module_whose_import_is_missing_is_left_to_lean(scene: Scene) -> None:
    model = scene.compile({"Models.User": TEXTS["Models.User"]}, scene.checker.shared_models(scene.job, scene.index))
    assert scene.lean.compiled == ["Models/User"] and model.taken_over == {}


def test_components_share_what_this_checker_compiled_itself(scene: Scene) -> None:
    shared = C.SharedModels()
    first, second = scene.compile(TEXTS, shared), scene.compile(CHANGED, shared)
    assert scene.lean.compiled == ["Models/Low", "Models/Own", "Models/User", "Models/Low", "Models/User"]
    assert (first.taken_over, first.index_sha256) == (second.taken_over, second.index_sha256) == ({}, None)


def test_the_log_of_a_proof_says_what_was_taken_over(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, checker = fake_checker(tmp_path, monkeypatch)
    asked, taken = question(tmp_path), {"Models.Low": sha("compiled")}

    def said(about: C.Question) -> Any:
        return json.loads(checker.check(about, THEOREM, SOURCE).log_path.read_text())["taken_over"]

    assert said(asked) is None
    assert said(replace(asked, model=replace(asked.model, taken_over=taken, index_sha256=sha("index")))) == {
        "index_sha256": sha("index"), "modules": 1, "modules_sha256": canonical_json_sha256(taken)}
