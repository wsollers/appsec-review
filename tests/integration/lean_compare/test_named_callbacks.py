"""The model that a contract gets by naming its callbacks, compared with the compiled code.

The comparison hands over functions of its own choice and lets the model run them too. Here the model
can run them already, because the contract names them, so what is compared is exactly that model.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.identity import SnapshotRef
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.inventory import Origins, Program, build_inventory
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.extract.manifest import component_library
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.job_lean_model_generation import fakes

ROOT = Path(__file__).resolve().parents[3]
UNIT = "a.cpp"
SOURCE = """typedef int (*Step)(int);
extern "C" int low(int x) { return x & 1; }
extern "C" int over(int x) { return 100 / (x & 1); }
struct Reader { Step step; const int *base; };
extern "C" int run(Step step, int x) { return step(x); }
extern "C" int pull(const Reader *r, int x) { return *r->base ^ r->step(x); }
"""
#: `over` divides by zero for half of all arguments, so that some of the drawn cases show it.
#: The place of the callback in each function, as a condition writes it.
PLACES = {"run": "step", "pull": "ptr(r)"}


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Comparison]:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in (LEAN_IMAGE_TAG_DEFAULT, "appsec-review/tool-native-cpp"):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    folder = tmp_path_factory.mktemp("callbacks")
    source = folder / "target"
    source.mkdir()
    (source / UNIT).write_text(SOURCE)
    executor = ContainerExecutor(load_catalog(ROOT), folder)
    unit = CompileUnit(UNIT, str(source), ("clang-18", "-c", str(source / UNIT)))
    captured = capture(executor, source, [unit], folder / "ir")
    program = Program(captured)
    snapshot = SnapshotRef.from_mapping({"target": fakes.TARGET, "snapshot_id": fakes.COMMIT, "content_algorithm": None,
                                         "content_sha256": None, "git_sha": fakes.COMMIT})
    origins = Origins(captured.source_root, {"/": fakes.IMAGE})
    graph = CallGraph(build_inventory(program, snapshot, fakes.PROFILE, origins, "callbacks"))
    draft = fakes.draft(graph, PLACES)
    ids = {row["function_id"].split(":")[0]: row for row in draft["functions"]}
    for name, place in PLACES.items():
        ids[name]["preconditions"] = [{
            "precondition_id": name, "statement": "The callback is one of ours.", "assumption_ids": ["callers"],
            "lean_expr": f'is_function({place}, "low", "over")'}]
    draft["assumptions"].append({
        "assumption_id": "callers", "kind": "caller_obligation", "statement": "The callback is one of ours.",
        "guarantor": "caller", "guarantor_detail": "every caller", "formal_role": "ambient", "lean_expr": None,
        "origin": "human", "source_refs": [UNIT], "describes": []})
    library = component_library(ComponentContract.from_mapping(draft), program, graph)
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder / "lean")
    comparer = Comparer(library, captured, executor, build, folder / "work")
    return {row.key[1]: row for row in comparer.compare(UNIT, sorted(PLACES), count=80, seed=1, controls=8)}


@pytest.mark.parametrize("name", PLACES)
def test_the_model_with_the_named_functions_does_what_the_program_does(results: dict[str, Comparison], name: str) -> None:
    row = results[name]
    assert (row.reason, row.mismatches, dict(row.failed), row.given) == ("", [], {}, ())
    assert row.values > 0, "a callback returned"
    assert row.errors["divByZero"] > 0, "the other one failed, at its own line"
    assert row.errors["nullDeref"] > 0, "there was no callback"


@pytest.mark.parametrize("name", PLACES)
def test_a_model_that_runs_the_other_function_is_caught(results: dict[str, Comparison], name: str) -> None:
    row = results[name]
    assert row.tested, row.unexercised
    assert "a pointer leads to another function" in {control.name for control in row.controls if control.detected}
