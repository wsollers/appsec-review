from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.build_topology import (
    compile_build_topology, refine_build_topology, topology_evidence_bundle,
)
from appsec_review.jobs.build_topology_artifacts import (
    bind_actions, guard_action, guard_build_cache, load_refinement,
)
from appsec_review.jobs.job_target_analysis_plan.planning import PLAN_SCHEMA
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import reference
from tests.test_job_runtime import write_config
from tests.test_native_target_enforcement import _native, _profile


def accepted_native(tmp_path: Path):
    config_path = write_config(tmp_path)
    with config_path.open("a", encoding="utf-8") as stream:
        stream.write("""
[review_policy.releases]
platform = "synthetic-platform/1"
validation = "synthetic-validation/1"
build_toolchain = "synthetic-toolchain/1"

[jobs.job_target_analysis_plan]
name = "synthetic accepted source producer"

[jobs.job_project_build]
name = "synthetic native cache producer"
""")
    config = load_config(config_path)
    runner = JobRunner(config)
    source = _native()
    source["recipe"] = None
    profile = _profile()
    graph = compile_build_topology([source], source_fingerprint="synthetic-source", profiles=profile)
    plan = {
        "schema": PLAN_SCHEMA, "source_fingerprint": "synthetic-source",
        "build_topology": {
            "executable_graph": graph, "build_actions": [source],
            "evidence_bundle": topology_evidence_bundle(
                [source], source_fingerprint="synthetic-source", profiles=profile),
            "planning_refinement": refine_build_topology(graph, [source], profiles=profile),
        },
    }

    def publish(context):
        path = context.job.attempt_root / "source-plan.json"
        atomic_json(path, plan)
        return {"artifact": reference(context.job.run_root, path), "terminal_status": "SUCCEEDED"}

    job = Job("job_target_analysis_plan", "synthetic accepted source producer", lambda _: {},
              units=(Unit("plan_acceptance.publish_handoff", publish),))
    outcome = runner.run(job, source_fingerprint="synthetic-source")
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    action = bind_actions(
        root, [_native()], profiles=profile,
        policy=config.job("job_project_build").settings["build_selection"],
        releases=config.review_policy.releases.view())[0]
    action["image"] = {"image_id": profile["image_digest"]}
    return runner, root, graph, action


def native_cache_job(action, calls, *, releases=None):
    from appsec_review.storage import file_sha256

    def output(_):
        calls.append("executed")
        return {"dispatches": [copy.deepcopy(action)], "terminal_status": "SUCCEEDED"}

    def refinement_identity(_target, run_root):
        if run_root is None:
            return None
        index = Path(run_root) / "data/build/topology/accepted-refinements.json"
        return file_sha256(index) if index.is_file() else "missing"

    def check_output(context, result):
        guard_build_cache(
            context.run_root, "job_project_build", result,
            releases=releases or context.review_policy.releases.view(),
            source_fingerprint=context.source_fingerprint,
        )

    return Job("job_project_build", "synthetic native cache producer", lambda _: {},
               units=(Unit("build.native", output),),
               run_input_identity=refinement_identity,
               output_validators=(check_output,))


def test_shared_reader_parses_the_plan_once_and_still_rejects_a_changed_action(tmp_path, monkeypatch):
    from appsec_review.jobs.build_topology_artifacts import AcceptedPlanReader
    from appsec_review.jobs.job_target_analysis_plan import job as plan_job
    _, root, graph, action = accepted_native(tmp_path)
    loads = []
    real = plan_job.load_accepted_plan
    monkeypatch.setattr(plan_job, "load_accepted_plan",
                        lambda *args, **kwargs: loads.append(1) or real(*args, **kwargs))
    reader = AcceptedPlanReader(root)
    expected = guard_action(root, action, graph=graph)
    loads.clear()
    assert [guard_action(root, action, graph=graph, reader=reader) for _ in range(3)] == [expected] * 3
    assert loads == [1]
    changed = copy.deepcopy(action)
    changed["recipe"]["build_commands"][0].append("-g")
    with pytest.raises(ValueError, match="matching immutable refinement"):
        guard_action(root, changed, reader=reader)


def test_late_recipe_gets_new_accepted_sidecar_without_mutating_source_plan(tmp_path):
    runner, root, graph, first = accepted_native(tmp_path)
    before = graph.copy()
    first_refinement = load_refinement(root, first["topology_refinement"])
    second = copy.deepcopy(first)
    second["recipe"]["build_commands"][0].append("-g")
    with pytest.raises(ValueError, match="matching immutable refinement"):
        guard_action(root, second)
    second = bind_actions(
        root, [second], profiles=_profile(),
        policy=runner.config.job("job_project_build").settings["build_selection"],
        releases=runner.config.review_policy.releases.view())[0]
    assert second["topology_refinement"] != first["topology_refinement"]
    assert guard_action(root, first)["recipe_digest"] != guard_action(root, second)["recipe_digest"]
    assert load_refinement(root, first["topology_refinement"]) == first_refinement
    assert graph == before


def test_missing_recipe_cannot_borrow_a_nonnull_accepted_refinement(tmp_path):
    _runner, root, _graph, action = accepted_native(tmp_path)
    guard_action(root, action)
    del action["recipe"]
    with pytest.raises(ValueError, match="exact selected non-null recipe"):
        guard_action(root, action)


def test_direct_resume_planner_reuses_valid_releases_and_rejects_stale_recipe(tmp_path):
    from tests.release_support import write_release
    write_release(tmp_path, ("job_target_analysis_plan", "job_project_build"))
    runner, root, _graph, action = accepted_native(tmp_path)
    calls = []
    job = native_cache_job(action, calls)
    accepted = runner.run(job, run_id=root.name, source_fingerprint="synthetic-source")
    planner = ResumePlanner(runner.config, root, [job], "synthetic-source")
    assert planner.plan(emit_event=False)[0].action == "REUSE"
    assert calls == ["executed"]
    stale = copy.deepcopy(action)
    stale["recipe"]["build_commands"][0].append("-m32")
    with pytest.raises(ValueError, match="matching immutable refinement"):
        guard_build_cache(
            root, job.job_id, {"dispatches": [stale]},
            releases=runner.config.review_policy.releases.view())
    index = root / "data/build/topology/accepted-refinements.json"
    pointer = json.loads(index.read_bytes())
    atomic_json(index, {**pointer, "entries": []})
    decision = planner.plan(emit_event=False)[0]
    assert decision.action == "RUN"
    assert any("input identity" in reason for reason in decision.reasons)
    assert not any("missing_release_identity" in reason for reason in decision.reasons)
    atomic_json(index, pointer)
    assert planner.plan(emit_event=False)[0].action == "REUSE"
    assert accepted["status"]["status"] == "SUCCEEDED"


def test_task_checkpoint_requires_the_same_recipe_refinement_before_reuse(tmp_path):
    runner, root, _graph, action = accepted_native(tmp_path)
    calls = []
    job = native_cache_job(action, calls)
    claim = runner.begin_attempt(job, run_id=root.name, source_fingerprint="synthetic-source")
    first = runner.execute_or_reuse_unit(job, claim, "build.native")
    runner.finalize_attempt(job, claim)
    reused_claim = runner.begin_or_reuse_attempt(job, run_id=root.name, source_fingerprint="synthetic-source")
    assert reused_claim["reused"] is True
    assert runner.execute_or_reuse_unit(job, reused_claim, "build.native") == first
    assert calls == ["executed"]

    bad_claim = runner.begin_attempt(job, run_id=root.name, source_fingerprint="synthetic-source")
    runner.execute_unit(job, bad_claim, "build.native")
    from appsec_review.runtime.artifacts import unit_step_dir
    task_path = unit_step_dir(root / bad_claim["attempt_path"], "build.native") / "result.json"
    result = json.loads(task_path.read_bytes())
    result["dispatches"][0]["recipe"]["build_commands"][0].append("-m32")
    atomic_json(task_path, result)
    status_path = task_path.with_name("status.json")
    status = json.loads(status_path.read_bytes())
    status["result_sha256"] = reference(root, task_path)["sha256"]
    atomic_json(status_path, status)
    with pytest.raises(ValueError, match="matching immutable refinement"):
        runner.finalize_attempt(job, bad_claim)
    assert calls == ["executed", "executed"]


def test_whole_attempt_publication_retry_refuses_lost_native_acceptance(tmp_path):
    runner, root, _graph, action = accepted_native(tmp_path)
    calls = []
    job = native_cache_job(action, calls)
    claim = runner.begin_attempt(job, run_id=root.name, source_fingerprint="synthetic-source")
    runner.execute_or_reuse_unit(job, claim, "build.native")
    index = root / "data/build/topology/accepted-refinements.json"
    before = index.read_bytes()
    atomic_json(index, {"schema": "appsec-review/accepted-topology-refinements/1", "entries": []})
    with pytest.raises(ValueError, match="accepted index entry"):
        runner.finalize_attempt(job, claim)
    index.write_bytes(before)
    retry = runner.begin_attempt(job, run_id=root.name, source_fingerprint="synthetic-source")
    runner.execute_or_reuse_unit(job, retry, "build.native")
    accepted = runner.finalize_attempt(job, retry)
    reused = runner.begin_or_reuse_attempt(job, run_id=root.name, source_fingerprint="synthetic-source")
    assert runner.finalize_attempt(job, reused)["reused"] is True
    assert reused["attempt_id"] == accepted["attempt_id"]
    assert calls == ["executed", "executed"]


def test_native_image_and_descriptor_identity_are_checked_before_cache_admission(tmp_path):
    runner, root, _graph, action = accepted_native(tmp_path)
    guard_action(root, action)
    other_image = copy.deepcopy(action)
    other_image["image"]["image_id"] = "sha256:" + "c" * 64
    with pytest.raises(ValueError, match="different immutable image"):
        guard_build_cache(root, "job_project_build", {"dispatches": [other_image]},
                          releases=runner.config.review_policy.releases.view())
    changed_source = copy.deepcopy(action)
    changed_source["descriptor_package"]["documents"][0]["content"] += "# substituted source\n"
    with pytest.raises(ValueError, match="declaring documents differ"):
        guard_action(root, changed_source)
    with pytest.raises(ValueError, match="immutable image"):
        guard_action(root, {key: value for key, value in action.items() if key != "image"})


def test_workspace_resume_checks_native_refinement_before_reconstruction(tmp_path):
    from appsec_review.jobs.build_iterations import resume_build_workspace, retain
    from appsec_review.jobs.build_workspace import BuildWorkspace
    _runner, root, _graph, action = accepted_native(tmp_path)
    target = tmp_path / "synthetic-target"
    target.mkdir()
    for document in _native()["descriptor_package"]["documents"]:
        (target / document["path"]).write_text(document["content"], encoding="utf-8")
    workspace = BuildWorkspace(root)
    workspace.materialize(target, "synthetic-source")
    request = retain(root, "requests", {"dispatch": action})
    atomic_json(root / "data/build/iterations/pending.json", {"request": request})
    index = root / "data/build/topology/accepted-refinements.json"
    before = index.read_bytes()
    state_path = root / workspace.state_relative
    state = state_path.read_bytes()
    atomic_json(index, {"schema": "appsec-review/accepted-topology-refinements/1", "entries": []})
    with pytest.raises(ValueError, match="accepted index entry"):
        resume_build_workspace(root)
    assert state_path.read_bytes() == state
    assert (workspace.paths.target / "main.c").read_text() == _native()["descriptor_package"]["documents"][1]["content"]
    index.write_bytes(before)
    resume_build_workspace(root)
    assert json.loads(state_path.read_bytes())["condition"] == "clean"


@pytest.mark.parametrize("worker", ["native", "jvm", "wasm"])
def test_direct_workers_reject_stale_recipe_before_constructing_an_executor(tmp_path, worker):
    from appsec_review.jobs.job_language_build.job import _execute_one
    from appsec_review.jobs.job_language_build.jvm import execute_jvm_one
    from appsec_review.jobs.job_language_build.wasm import _execute_one as execute_wasm
    runner, root, _graph, action = accepted_native(tmp_path)
    guard_action(root, action, releases=runner.config.review_policy.releases.view())
    changed = copy.deepcopy(action)
    changed["recipe"]["build_commands"][0].append("-m32")
    unit = SimpleNamespace(job=SimpleNamespace(
        run_root=root, review_policy=runner.config.review_policy))
    constructed = []

    def factory(*args):
        constructed.append(args)
        raise AssertionError("an inadmissible recipe must not create an executor")

    with pytest.raises(ValueError, match="matching immutable refinement"):
        if worker == "native":
            _execute_one(unit, changed, {}, factory)
        elif worker == "jvm":
            execute_jvm_one(unit, changed, {}, factory)
        else:
            execute_wasm(unit, changed, {}, "rust", {}, factory)
    assert constructed == []


@pytest.mark.parametrize("value", [[], None, {"schema": "wrong", "entries": []},
                                  {"schema": "appsec-review/accepted-topology-refinements/1", "entries": {}},
                                  {"schema": "appsec-review/accepted-topology-refinements/1", "entries": [], "extra": 1}])
def test_both_refinement_index_consumers_reject_malformed_closed_shape(tmp_path, value):
    from appsec_review.jobs.build_topology_artifacts import publish_refinement
    _, root, _, action = accepted_native(tmp_path)
    pointer = root / "data/build/topology/accepted-refinements.json"
    atomic_json(pointer, value)
    before = pointer.read_bytes()
    with pytest.raises(ValueError, match="index is malformed"):
        load_refinement(root, action["topology_refinement"])
    with pytest.raises(ValueError, match="index is malformed"):
        publish_refinement(root, [action])
    assert pointer.read_bytes() == before


def test_refinement_index_real_32mib_read_and_growth_bounds(tmp_path, monkeypatch):
    from appsec_review.jobs.build_topology_artifacts import INDEX_BYTE_LIMIT, publish_refinement
    _, root, _, action = accepted_native(tmp_path)
    refinement = load_refinement(root, action["topology_refinement"])
    inputs = {key: refinement[key] for key in ("policy", "profiles", "environment", "releases")}
    # Republish the exact accepted input, not the dispatch record that also carries its receipt and image.
    accepted_input = {key: value for key, value in action.items()
                      if key not in {"topology_refinement", "image"}}
    pointer = root / "data/build/topology/accepted-refinements.json"
    original = pointer.read_bytes()
    assert INDEX_BYTE_LIMIT == 33554432
    real_open = Path.open
    reads = []
    mutation = None

    class ObservedIndexRead:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def read(self, size=-1):
            assert size == 33554433
            reads.append(size)
            if mutation in {"grow-over-limit", "grow-within-limit"}:
                count = 33554433 - len(original) if mutation == "grow-over-limit" else 1
                with real_open(pointer, "ab") as writer:
                    writer.write(b" " * count)
            elif mutation == "shrink":
                with real_open(pointer, "r+b") as writer:
                    writer.truncate(len(original) - 1)
            elif mutation == "replace-after-open":
                replacement = pointer.with_name("replacement-index.json")
                with real_open(replacement, "wb") as writer:
                    writer.write(at_limit + b" ")
                replacement.replace(pointer)
            return self.stream.read(size)

    def observed_open(path, mode="r", *args, **kwargs):
        stream = real_open(path, mode, *args, **kwargs)
        return ObservedIndexRead(stream) if path == pointer and mode == "rb" else stream

    def current_bytes():
        with real_open(pointer, "rb") as stream:
            return stream.read(33554434)

    monkeypatch.setattr(Path, "open", observed_open)
    at_limit = original + b" " * (33554432 - len(original))
    pointer.write_bytes(at_limit)
    assert load_refinement(root, action["topology_refinement"])["refinement_id"]
    assert publish_refinement(root, [accepted_input], **inputs) == action["topology_refinement"]
    assert current_bytes() == at_limit
    assert reads == [33554433, 33554433]
    pointer.write_bytes(at_limit + b" ")
    for consume in (lambda: load_refinement(root, action["topology_refinement"]),
                    lambda: publish_refinement(root, [accepted_input], **inputs)):
        with pytest.raises(ValueError, match="index exceeds its byte bound"):
            consume()
    assert reads == [33554433, 33554433]
    assert current_bytes() == at_limit + b" "
    for mutation in ("grow-over-limit", "grow-within-limit", "shrink", "replace-after-open"):
        expected = (original[:-1] if mutation == "shrink" else
                    original + b" " if mutation == "grow-within-limit" else at_limit + b" ")
        for consume in (lambda: load_refinement(root, action["topology_refinement"]),
                        lambda: publish_refinement(root, [accepted_input], **inputs)):
            pointer.write_bytes(original)
            before_reads = len(reads)
            with pytest.raises(ValueError, match="changed during its bounded read"):
                consume()
            assert len(reads) == before_reads + 1
            assert current_bytes() == expected
    pointer.write_bytes(original)
    assert current_bytes() == original


def test_oversized_canonical_index_replacement_preserves_prior_bytes(tmp_path):
    from appsec_review.jobs.build_topology_artifacts import INDEX_SCHEMA, publish_refinement
    from appsec_review.storage import canonical_json
    _, root, _, action = accepted_native(tmp_path)
    pointer = root / "data/build/topology/accepted-refinements.json"
    index = {"schema": INDEX_SCHEMA, "entries": [""]}
    padding = 33554432 - len(canonical_json(index))
    index["entries"][0] = "x" * padding
    before = canonical_json(index)
    assert len(before) == 33554432
    pointer.write_bytes(before)
    with pytest.raises(ValueError, match="index publication exceeds its byte bound"):
        publish_refinement(root, [action])
    assert pointer.read_bytes() == before


def test_large_publication_is_stored_in_verified_parts_and_graphs_keep_their_strict_bound(tmp_path, monkeypatch):
    from appsec_review.jobs import build_topology_artifacts as artifacts
    from appsec_review.storage import canonical_json
    monkeypatch.setattr(artifacts, "FILE_BYTE_LIMIT", 8192)
    monkeypatch.setattr(artifacts, "PART_BYTES", 4096)
    small = artifacts._retain(tmp_path, "inputs", {"actions": ["small"]})
    assert (tmp_path / small["path"]).read_bytes() == canonical_json({"actions": ["small"]})

    value = {"actions": [f"action-{index:05d}" for index in range(1000)]}
    stored = artifacts._retain(tmp_path, "inputs", value)
    assert stored == artifacts._retain(tmp_path, "inputs", value)
    assert artifacts._read(tmp_path, stored) == value
    manifest = json.loads((tmp_path / stored["path"]).read_bytes())
    assert manifest["schema"] == artifacts.PARTS_SCHEMA
    assert manifest["size_bytes"] == len(canonical_json(value)) == sum(
        part["size_bytes"] for part in manifest["parts"])

    reordered = canonical_json({**manifest, "parts": manifest["parts"][::-1]})
    forged = artifacts.immutable_bytes(tmp_path, "artifacts/build/topology/inputs/forged.json", reordered)
    with pytest.raises(ValueError, match="do not reproduce"):
        artifacts._read(tmp_path, forged)
    monkeypatch.setattr(artifacts, "PARTS_BYTE_LIMIT", 8192)
    with pytest.raises(ValueError, match="exceeds its category byte bound"):
        artifacts._retain(tmp_path, "inputs", {**value, "extra": True})
    with pytest.raises(ValueError, match="exceeds its category byte bound"):
        artifacts._retain(tmp_path, "graphs", {"padding": "x" * (16 * 1024 * 1024)})


def _cmake_unit_with_links(tmp_path: Path, cmake_text: str):
    from appsec_review.jobs.build_discovery import descriptor_package, discover_build_units
    import hashlib

    files_map = {
        "CMakeLists.txt": cmake_text,
        "lib.c": "int helper_fn(void) { return 7; }\n",
        "main.cpp": "extern \"C\" int helper_fn(void); int main() { return helper_fn(); }\n",
    }
    files = []
    for rel, content in files_map.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8")
        path.write_bytes(raw)
        files.append({"path": rel, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)})
    unit = discover_build_units(files)[0]
    unit["descriptor_package"] = descriptor_package(tmp_path, unit, files)
    unit["build_variant"] = {
        "configuration": "release", "target_arch": "x86_64", "execution_role": "target",
        "linkage": "static", "toolchain": "clang", "abi": "linux-gnu",
    }
    unit["recipe"] = {
        "schema": "appsec-review/build-recipe/1",
        "build_unit_id": unit["build_unit_id"],
        "image_profile": "native",
        "source_dir": ".",
        "build_dir": "build",
        "system_packages": [],
        "environment": {},
        "dependency_files": ["CMakeLists.txt"],
        "configure_commands": [["cmake", "-S", ".", "-B", "build", "-G", "Ninja"]],
        "build_commands": [["cmake", "--build", "build", "--parallel", "2"]],
        "expected_outputs": ["build"],
        "network_required": False,
        "reason": "CMakeLists.txt discovered at .",
    }
    return unit


def _publish_cmake_plan_and_bind(case_dir: Path, cmake_text: str):
    src_dir = case_dir / "src"
    run_env = case_dir / "env"
    run_env.mkdir(parents=True, exist_ok=True)
    config_path = write_config(run_env)
    with config_path.open("a", encoding="utf-8") as stream:
        stream.write("""
[review_policy.releases]
platform = "synthetic-platform/1"
validation = "synthetic-validation/1"
build_toolchain = "synthetic-toolchain/1"

[jobs.job_target_analysis_plan]
name = "synthetic accepted source producer"

[jobs.job_project_build]
name = "synthetic native cache producer"
""")
    config = load_config(config_path)
    runner = JobRunner(config)
    unit = _cmake_unit_with_links(src_dir, cmake_text)
    source_unit = copy.deepcopy(unit)
    profile = _profile()
    graph = compile_build_topology([source_unit], source_fingerprint="synthetic-cmake-fp", profiles=profile)
    plan = {
        "schema": PLAN_SCHEMA,
        "source_fingerprint": "synthetic-cmake-fp",
        "build_topology": {
            "executable_graph": graph,
            "build_actions": [source_unit],
            "evidence_bundle": topology_evidence_bundle(
                [source_unit], source_fingerprint="synthetic-cmake-fp", profiles=profile
            ),
            "planning_refinement": refine_build_topology(graph, [source_unit], profiles=profile),
        },
    }

    def publish(context):
        path = context.job.attempt_root / "accepted-analysis-plan.json"
        atomic_json(path, plan)
        return {"artifact": reference(context.job.run_root, path), "terminal_status": "SUCCEEDED"}

    outcome = runner.run(
        Job("job_target_analysis_plan", "synthetic accepted source producer", lambda _: {},
            units=(Unit("plan_acceptance.publish_handoff", publish),)),
        source_fingerprint="synthetic-cmake-fp",
    )
    root = config.runtime.runs_dir / outcome["status"]["run_id"]
    action = bind_actions(
        root, [unit], profiles=profile,
        policy=config.job("job_project_build").settings["build_selection"],
        releases=config.review_policy.releases.view(),
    )[0]
    action["image"] = {"image_id": profile["image_digest"]}
    return root, plan, action


def test_guard_action_admits_cmake_find_threads_and_blocks_unresolved_cmake_target(tmp_path: Path):
    threads_cmake = (
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(smoke_server_fixture LANGUAGES C CXX)\n"
        "find_package(Threads REQUIRED)\n"
        "add_library(helper STATIC lib.c)\n"
        "add_executable(smoke_server main.cpp)\n"
        "target_link_libraries(smoke_server PRIVATE helper Threads::Threads)\n"
    )
    ok_root, ok_plan, ok_action = _publish_cmake_plan_and_bind(tmp_path / "threads-ok", threads_cmake)
    assert ok_plan["build_topology"]["executable_graph"]["external_requirements"] == []
    assert ok_plan["build_topology"]["planning_refinement"]["units"][0]["blockers"] == []
    admitted = guard_action(ok_root, ok_action)
    assert admitted["blockers"] == []

    unresolved_cmake = (
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(smoke_server_fixture LANGUAGES C CXX)\n"
        "find_package(Threads REQUIRED)\n"
        "find_package(UnresolvedPkg REQUIRED)\n"
        "add_library(helper STATIC lib.c)\n"
        "add_executable(smoke_server main.cpp)\n"
        "target_link_libraries(smoke_server PRIVATE helper Threads::Threads UnresolvedPkg::Target)\n"
    )
    bad_root, bad_plan, bad_action = _publish_cmake_plan_and_bind(tmp_path / "pkg-blocked", unresolved_cmake)
    assert [req["interface"] for req in bad_plan["build_topology"]["executable_graph"]["external_requirements"]] == [
        "UnresolvedPkg::Target"
    ]
    assert bad_plan["build_topology"]["planning_refinement"]["units"][0]["blockers"] == [
        "active_coverage_gap:external_requirement",
        "required_external_interface_unresolved:UnresolvedPkg::Target",
    ]
    with pytest.raises(
        ValueError,
        match="build execution blocked: active_coverage_gap:external_requirement; "
              "required_external_interface_unresolved:UnresolvedPkg::Target",
    ):
        guard_action(bad_root, bad_action)
