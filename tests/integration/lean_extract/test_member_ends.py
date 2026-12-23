"""An overrun in a called function that ends in the next member stops the model, in the Lean container.

These are the accesses that ``unchecked_limits`` no longer lists because the model checks them. The functions
are those of the unit tests for that list.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.runner import LeanContainerRunner
from tests.integration.lean_extract.test_library_rules import SETUP
from tests.unit.lean_extract.test_limits import UNIT, compiled

ROOT = Path(__file__).resolve().parents[3]

#: ``row`` is a number, 8 characters, 4 more and a number. ``packet`` is 8 characters and 8 more.
OBJECTS = """
def row (name : List Nat := []) : List Byte := text (([1, 0, 0, 0] ++ name ++ List.replicate 20 0).take 20)
def packet : List Byte := text (List.replicate 16 0)
"""
#: The arguments, the objects, and how the call ends.
CASES = [
    ("right_parameter", "(P 0) 8", "[row]", "ok"),
    ("right_parameter", "(P 0) 9", "[row]", "subobjectOob"),
    ("right_parameter", "(P 0) 17", "[row]", "oobWrite"),
    ("right_two_calls", "(P 0) 8", "[row]", "ok"),
    ("right_two_calls", "(P 0) 9", "[row]", "subobjectOob"),
    ("right_first_member", "(P 0) 8", "[packet]", "ok"),
    ("right_first_member", "(P 0) 9", "[packet]", "subobjectOob"),
    ("right_fixed_length", "(P 0)", "[row]", "subobjectOob"),
    ("right_variable", "(P 0) 9", "[row]", "subobjectOob"),
    ("right_thread_member", "8", "[]", "ok"),
    ("right_thread_member", "9", "[]", "subobjectOob"),
    ("right_text", "(P 0) (P 1)", "[row [65, 65], packet]", "ok"),
    ("right_text", "(P 0) (P 1)", "[row [65, 65, 65], packet]", "subobjectOob"),
    ("right_text", "(P 0) (P 1)", "[row (List.replicate 8 65), packet]", "subobjectOob"),
    ("right_in_a_loop_with_a_handler", "(P 0) 8", "[row]", "ok"),
    ("right_in_a_loop_with_a_handler", "(P 0) 9", "[row]", "subobjectOob"),
    ("right_in_a_loop_with_a_handler", "(P 0) 101", "[row]", "ok"),
    # A loop leaves the list only if all its elements are inside the member. The model does not stop at the end
    # of one, so the other loops have to stay in the list.
    ("right_loop_over_an_array", "(P 0)", "[row]", "ok"),
    ("right_loop_in_twos", "(P 0)", "[row]", "ok"),
    ("right_loop_backwards", "(P 0)", "[row]", "ok"),
    ("wrong_loop_to_the_next_member", "(P 0)", "[row]", "ok"),
    # The called function alone does not know where its pointer comes from.
    ("clear", "(P 0 4) 9", "[row]", "ok"),
]


@pytest.mark.time_budget(900, reason="compiles the Lean support library")
def test_the_model_stops_at_the_end_of_the_member(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    if not subprocess.run([docker, "image", "ls", "-q", LEAN_IMAGE_TAG_DEFAULT], capture_output=True, check=False).stdout:
        pytest.skip(f"the image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    limits, names = compiled()
    library = limits.library
    modules = {}
    checks = []
    for name, given, objects, end in CASES:
        used = [library.module(key) for key in library.closure((UNIT, names[name]))]
        modules.update({m.name: m.text for m in used})
        variables = " ++ ".join([f"{m.name}.globals" for m in used]
                                + [f"{m.name}.state.map Storage.zeroed" for m in used if "def state" in m.text])
        steps = "99 " if "def run (fuel : Nat)" in used[-1].text else ""
        checks.append(f'#guard says "{end}" ({used[-1].name}.run {steps}{given} {{ mem {objects} with glob := {variables} }})\n')
    imports = "".join(f"import {name}\n" for name in sorted(modules))
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add({**modules, "Ends": imports + SETUP + OBJECTS + "".join(checks)})
    assert build.compile(["Ends"]) == {}
