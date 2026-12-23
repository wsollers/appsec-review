"""Lean accepts the model of a call whose functions use hundreds of constants and variables.

Skips, naming the gap, when Docker or the Lean image is missing.

``LeanBuild`` takes the lock that keeps Lean to one container per host. Do not hold it around this file.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_extract.test_calls_through_pointers import many

ROOT = Path(__file__).resolve().parents[3]


def _lean_ready() -> bool:
    return shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _lean_ready(), reason=f"{LEAN_IMAGE_TAG_DEFAULT} is not built")

CHECK = """import MODEL
open CxxModel
#guard MODEL.globals.length == 300
#guard MODEL.state.length == 300
#guard (MODEL.globals.lookup "text299").isSome
"""


def test_lean_accepts_hundreds_of_constants_and_variables(tmp_path: Path) -> None:
    lib, key = many(300), ("0.cpp", "one")
    module = lib.entry(key)
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add({**lib.texts(key), "Check": CHECK.replace("MODEL", module.name)})
    assert build.compile(["Check"]) == {}
