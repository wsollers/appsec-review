"""Lean accepts a model with more data than one definition can hold."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.runner import LeanContainerRunner
from tests.integration.lean_extract.test_library_rules import SETUP
from tests.unit.lean_extract.programs import many_texts, project

ROOT = Path(__file__).resolve().parents[3]
COUNT = 500
CHECKS = f"""
import Model.x0_cpp.call.Closed
open Model.x0_cpp.call
def start : Mem := {{ glob := Closed.globals }}
#guard (Closed.globals.map (fun g => g.1)).eraseDups.length = {COUNT + 2}

/-- The last digit of text `k`, which the code finds through both tables. -/
def digit (k : Nat) : M (BitVec 8) := do
  loadInt 1 (<- ptrAdd (<- Closed.run 9 (BitVec.ofNat 64 k)) 18 at') 1 at'
#guard answer (digit 0 start) = some 48
#guard answer (digit {COUNT - 1} start) = some 57
#guard says "oobRead" (digit {COUNT} start)
"""


@pytest.mark.time_budget(900, reason="compiles the Lean support library")
def test_a_model_with_much_data_compiles_and_finds_every_entry(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    if not subprocess.run([docker, "image", "ls", "-q", LEAN_IMAGE_TAG_DEFAULT], capture_output=True, check=False).stdout:
        pytest.skip(f"the image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    imports, rest = CHECKS.strip().split("\n", 1)
    build.add({**Library(project(many_texts(COUNT))).texts(("0.cpp", "call")), "Much": f"{imports}\n{SETUP.strip()}\n{rest}"})
    assert build.compile(["Much"]) == {}
