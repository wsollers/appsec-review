"""The blocks that variables start with, in the Lean container: they fit what a model asks of its variables."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.leanprint import storage_text
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.extract.starts import start
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.job_lean_model_generation import fakes

ROOT = Path(__file__).resolve().parents[3]

VARIABLES = {
    "zeros": "global [9000 x i64] zeroinitializer, align 16",
    "mixed": "global { i8, i32 } { i8 5, i32 -2 }, align 4",
    "links": "global { ptr, ptr, i64 } { ptr getelementptr (i8, ptr @mixed, i64 4), ptr @work, i64 3 }, align 8",
    "own": "internal global i32 7, align 4",
    "widest": f"global [1024 x i32] [{', '.join(f'i32 {i}' for i in range(1024))}], align 16",
}

#: What the start contents say when they are read.
READS = """
def m : Mem := { glob := [("mixed", MIXED.block), ("links", LINKS.block)] }
def at' : Site := ⟨"test", 0⟩
def g (name : String) (off : Int := 0) : Ptr := .loc (.glob name) off
#guard (match loadInt 4 (g "mixed" 4) 4 at' m with | .ok v _ => v == (-2 : BitVec 32) | _ => false)
#guard (match loadInt 2 (g "mixed") 1 at' m with | .ub k _ => k == .uninitRead | _ => false)
#guard (match loadPtr (g "links") 8 at' m with | .ok p _ => p == g "mixed" 4 | _ => false)
#guard (match loadPtr (g "links" 8) 8 at' m with | .ok p _ => p == .loc (.code "work") 0 | _ => false)
"""


def test_the_start_of_a_variable_is_a_state_that_the_models_allow(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None or subprocess.run([docker, "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True,
                                        check=False).returncode:
        pytest.skip(f"the Lean image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the Lean image")
    text = "\n".join([*(f"{name} top {body}" for name, body in VARIABLES.items()), "work and 1", ""])
    program, _ = fakes.compiled(tmp_path / "code", {"a.cpp": text})
    statics = program.project.statics
    starts = {name: start(statics, statics.place("a.cpp", name).name) for name in VARIABLES}
    checks = [f"import {row.module}" for row in starts.values()] + ["set_option linter.unusedSimpArgs false", "open CxxModel", ""]
    for row in starts.values():
        name = f'"{row.storage.name}"'
        checks += [f"example (m : Mem) (h : m.glob.lookup {name} = some {row.module}.block) :",
                   f"    m.hasState [{storage_text(row.storage)}] = true := by",
                   f"  simp [Mem.hasState, Storage.present, Storage.kind, h, {row.module}.block, Block.ofNats, Block.ofParts, Part.data,",
                   "    ptrBytes]", ""]
    checks.append(READS.replace("MIXED", starts["mixed"].module).replace("LINKS", starts["links"].module))
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add({row.module: row.text for row in starts.values()})
    build.add({"Checks": "\n".join([*checks, ""])})
    assert build.compile([*(row.module for row in starts.values()), "Checks"]) == {}
