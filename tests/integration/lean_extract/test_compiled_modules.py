"""Modules that an earlier run compiled, used by the real Lean of a later run in another folder."""
from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.extract.compiled_modules import INDEX_NAME, CompiledModules, load_compiled
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]
TOOL = Tool("lean", "4", "a" * 64)
LOW = {"Models.Low": "def low : Nat := 20\ntheorem low_is : low = 20 := rfl\n"}


def user(value: int) -> dict[str, str]:
    return {**LOW, "Models.User": f"import Models.Low\ntheorem user_is : low + 1 = {value} := by rw [low_is]\n"}


def test_a_changed_module_is_checked_against_what_an_earlier_run_compiled(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None or subprocess.run([docker, "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True,
                                        check=False).returncode:
        pytest.skip(f"the Lean image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the Lean image")

    def build(name: str, modules: dict[str, str]) -> LeanBuild:
        made = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path / name), tmp_path / name / "lean")
        made.add(modules)
        return made

    before, first = CompiledModules(), build("before", LOW)
    assert before.compile(first, LOW) == {}
    before.save(tmp_path / "before", TOOL)
    digest = hashlib.sha256((tmp_path / "before" / INDEX_NAME).read_bytes()).hexdigest()
    now = CompiledModules(load_compiled(tmp_path / "before", digest, TOOL))
    shutil.rmtree(first.folder / "src", ignore_errors=True)

    right, wrong = build("right", user(21)), build("wrong", user(22))
    assert now.compile(right, right.texts) == {} and now.reused == {right.stamp("Models.Low")}
    assert list(now.compile(wrong, wrong.texts)) == ["Models.User"]
