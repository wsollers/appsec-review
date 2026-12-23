"""A comparison of one C++ file in the Lean and native containers, for the tests in this folder."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.compare.run import Comparer
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.extract.translate import Project
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]


def comparer_for(folder: Path, unit: str, text: str) -> Comparer:
    """Compiles ``text`` as the file ``unit``. Skips the test if this machine lacks an image."""
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in (LEAN_IMAGE_TAG_DEFAULT, "appsec-review/tool-native-cpp"):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    source = folder / "target"
    source.mkdir()
    (source / unit).write_text(text)
    executor = ContainerExecutor(load_catalog(ROOT), folder)
    command = ("clang-18", "-c", str(source / unit))
    captured = capture(executor, source, [CompileUnit(unit, str(source), command)], folder / "ir")
    project = Project()
    project.add_unit(unit, captured.units[unit].text())
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder / "lean")
    return Comparer(Library(project), captured, executor, build, folder / "work")
