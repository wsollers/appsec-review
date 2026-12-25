from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import struct

import jsonschema
import pytest
from referencing import Registry, Resource

from appsec_review.jobs.build_discovery import descriptor_package, discover_build_units
from appsec_review.jobs.build_topology import (
    compile_build_topology as source_graph, ready_build_units, topological_order, topology_identity,
    validate_build_topology, refine_build_topology, validate_refinement, refinement_unit, proven_product_axes,
    verify_product_contract, topology_evidence_bundle, bundle_units,
)
from appsec_review.storage import canonical_json


VARIANT = {"configuration": "release", "target_arch": "x86_64", "execution_role": "target",
           "linkage": "static", "toolchain": "clang-17", "abi": "linux-gnu"}
PROFILE = {
    "schema": "appsec-review/static-compiler-profile/1", "executable": "clang",
    "driver_semantics": "clang-target/1", "compiler_sha256": "b" * 64,
    "image_digest": "sha256:" + "a" * 64, "wrapper_closure": [],
    "target_axes": {"os": "linux", "isa": "x86_64", "abi": "gnu"},
    "provenance": {"origin": "synthetic-inline-core-unit", "revision": "1"},
}
RELEASES = {"platform": "synthetic-platform/1", "build_toolchain": "synthetic-toolchain/1",
            "validation": "synthetic-validation/1"}


def compile_build_topology(units, **kwargs):
    return source_graph(units, profiles=PROFILE, **kwargs)


def _units(tmp_path: Path, values: dict[str, str], *, recipes=True):
    files = []
    for relative, text in values.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
        files.append({"path": relative, "sha256": hashlib.sha256(text.encode()).hexdigest(),
                      "size_bytes": len(text.encode())})
    units = discover_build_units(files)
    for unit in units:
        unit["descriptor_package"] = descriptor_package(tmp_path, unit, files)
        package = unit["descriptor_package"]
        for item in files:
            if (Path(item["path"]).parent.as_posix() == unit["root"] and item["path"].endswith((".c", ".h"))
                    and item["path"] not in {doc["path"] for doc in package["documents"]}):
                package["documents"].append({**item, "content": values[item["path"]]})
        package["bounds"]["actual_files"] = len(package["documents"])
        package["bounds"]["actual_bytes"] = sum(len(doc["content"].encode()) for doc in package["documents"])
        unit["build_variant"] = dict(VARIANT)
        root = unit["root"]
        build = f"{root}/build" if root != "." else "build"
        unit["recipe"] = {
            "schema": "appsec-review/build-recipe/1", "build_unit_id": unit["build_unit_id"],
            "image_profile": unit["family"], "source_dir": root, "build_dir": build,
            "system_packages": [], "environment": {},
            "dependency_files": [item["path"] for item in package["documents"]],
            "configure_commands": [],
            "build_commands": [["clang", "--target=x86_64-unknown-linux-gnu", "-c",
                                next((Path(item["path"]).name for item in package["documents"]
                                      if item["path"].endswith(".c")), "uncaptured.c"),
                                "-o", "build/control.o"]],
            "expected_outputs": [build], "network_required": False, "reason": "accepted descriptor recipe",
        } if recipes else None
    return units


def _pair(tmp_path: Path, *, dependency="target_link_libraries(B PRIVATE A)", compiler_flags=None):
    flags = f'set(CMAKE_C_FLAGS "{compiler_flags}")\n' if compiler_flags else ""
    return _units(tmp_path, {
        "z-library/CMakeLists.txt": flags + "project(library)\nadd_library(A STATIC a.c)\n",
        "z-library/a.c": "int a(void) { return 1; }\n",
        "a-consumer/CMakeLists.txt": flags + f"project(consumer)\nadd_executable(B b.c)\n{dependency}\n",
        "a-consumer/b.c": "int main(void) { return 0; }\n",
    })


def _ids(graph):
    return {node["root"]: node["build_unit_id"] for node in graph["nodes"]}


def _refinement(graph, units):
    return refine_build_topology(graph, units, profiles=PROFILE, releases=RELEASES)


def _archive():
    head = bytearray(64)
    head[:7] = b"\x7fELF" + bytes([2, 1, 1])
    struct.pack_into("<HH", head, 16, 1, 62)
    member = ("control.o/".ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6)
              + "100644".ljust(8) + "64".ljust(10) + "`\n").encode()
    return b"!<arch>\n" + member + head


def _record(graph, refinement):
    edge = graph["edges"][0]
    producer = next(node for node in graph["nodes"] if node["build_unit_id"] == edge["producer_build_unit_id"])
    return {**copy.deepcopy(edge["requirement"]), "producer_build_unit_id": producer["build_unit_id"],
            "topology_id": graph["topology_id"],
            "recipe_revision": refinement_unit(graph, refinement, producer["build_unit_id"])["recipe_digest"],
            "role": "static_archive",
            "axes": proven_product_axes(refinement_unit(graph, refinement, producer["build_unit_id"])),
            "path": "install/libA.a", "sha256": hashlib.sha256(_archive()).hexdigest()}


def test_reverse_discovery_order_is_real_dependency_order_and_stable_identity(tmp_path: Path):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    reverse = compile_build_topology(list(reversed(units)), source_fingerprint="snapshot")
    assert graph == reverse
    ids = _ids(graph)
    assert topological_order(graph) == [ids["z-library"], ids["a-consumer"]]
    refinement = _refinement(graph, units)
    assert all(unit["blockers"] == [] for unit in refinement["units"])
    assert ready_build_units(graph, {}, refinement=refinement)["ready"] == [ids["z-library"]]
    assert ready_build_units(graph, {})["ready"] == []
    edge = graph["edges"][0]
    assert edge["producer_build_unit_id"] == ids["z-library"]
    assert edge["consumer_build_unit_id"] == ids["a-consumer"]
    assert edge["requirement"]["interface"] == "cmake-target:A"
    assert edge["evidence"][0]["line"] == 3
    assert edge["evidence"][0]["declaration"] == "target_link_libraries(B PRIVATE A)"
    assert any(gap["code"] == "incomplete_dependency_discovery" and not gap["blocking"]
               for gap in graph["coverage_gaps"])


def test_contained_fragment_belongs_to_exact_parent_and_is_not_built_twice(tmp_path: Path):
    graph = compile_build_topology(_units(tmp_path, {
        "owner/CMakeLists.txt": "project(owner)\nadd_subdirectory(lib)\n",
        "owner/lib/CMakeLists.txt": "add_library(A STATIC a.c)\n",
        "owner/unrelated/CMakeLists.txt": "project(other)\nadd_library(unrelated STATIC x.c)\n",
        "consumer/CMakeLists.txt": "project(app)\nadd_executable(B b.c)\ntarget_link_libraries(B PRIVATE A)\n",
    }), source_fingerprint="snapshot")
    ids = _ids(graph)
    fragment = next(node for node in graph["nodes"] if node["root"] == "owner/lib")
    assert fragment["disposition"] == "contained"
    assert fragment["owner_build_unit_id"] == ids["owner"]
    assert ids["owner/lib"] not in topological_order(graph)
    assert graph["edges"][0]["producer_build_unit_id"] == ids["owner"]
    assert ids["owner/unrelated"] in topological_order(graph)
    assert not any(edge["consumer_build_unit_id"] == ids["owner/lib"] for edge in graph["edges"])


def test_multiple_declared_owners_are_explicit_unresolved_coverage(tmp_path: Path):
    graph = compile_build_topology(_units(tmp_path, {
        "left/CMakeLists.txt": "project(left)\nadd_subdirectory(../shared)\n",
        "right/CMakeLists.txt": "project(right)\nadd_subdirectory(../shared)\n",
        "shared/CMakeLists.txt": "add_library(A STATIC a.c)\n",
    }), source_fingerprint="snapshot")
    shared = next(node for node in graph["nodes"] if node["root"] == "shared")
    assert shared["disposition"] == "unresolved" and shared["owner_build_unit_id"] is None
    assert any(gap["code"] == "ambiguous_owner" for gap in graph["coverage_gaps"])
    assert ready_build_units(graph, {})["ready"] == []


def test_cycles_report_exact_build_unit_cycle(tmp_path: Path):
    units = _units(tmp_path, {
        "one/CMakeLists.txt": "project(one)\nadd_library(A STATIC a.c)\ntarget_link_libraries(A PRIVATE B)\n",
        "two/CMakeLists.txt": "project(two)\nadd_library(B STATIC b.c)\ntarget_link_libraries(B PRIVATE A)\n",
    })
    with pytest.raises(ValueError, match="build dependency cycle:") as error:
        compile_build_topology(units, source_fingerprint="snapshot")
    assert all(unit["build_unit_id"] in str(error.value) for unit in units)


def test_source_self_dependency_and_ownership_cycle_are_not_hidden(tmp_path: Path):
    with pytest.raises(ValueError, match="self build dependency"):
        compile_build_topology(_units(tmp_path, {
            "CMakeLists.txt": "project(lib)\nadd_library(A STATIC a.c)\ntarget_link_libraries(A PRIVATE A)\n",
        }), source_fingerprint="snapshot")
    with pytest.raises(ValueError, match="build ownership cycle"):
        compile_build_topology(_units(tmp_path, {
            "one/CMakeLists.txt": "project(one)\nadd_subdirectory(../two)\n",
            "two/CMakeLists.txt": "project(two)\nadd_subdirectory(../one)\n",
        }), source_fingerprint="snapshot")


@pytest.mark.parametrize("mutation,match", [
    ("unknown", "unknown build edge endpoint"), ("self", "self build dependency"),
    ("duplicate", "duplicate build unit"), ("variant", "exact producer product/variant"),
    ("identity", "changed graph/2 identity"),
])
def test_invalid_graphs_fail_closed(tmp_path: Path, mutation, match):
    graph = compile_build_topology(_pair(tmp_path), source_fingerprint="snapshot")
    if mutation == "unknown":
        graph["edges"][0]["producer_build_unit_id"] = "missing"
    elif mutation == "self":
        graph["edges"][0]["producer_build_unit_id"] = graph["edges"][0]["consumer_build_unit_id"]
    elif mutation == "duplicate":
        graph["nodes"].append(graph["nodes"][0])
    elif mutation == "variant":
        graph["edges"][0]["requirement"]["variant"]["abi"] = "incompatible"
    else:
        graph["source_fingerprint"] = "changed"
    if mutation != "identity":
        graph["topology_id"] = topology_identity(graph)
    with pytest.raises(ValueError, match=match):
        validate_build_topology(graph)


def test_readiness_verifies_actual_producer_product_not_attempt_or_image_status(tmp_path: Path):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    ids = _ids(graph)
    states = {ids["z-library"]: "SUCCEEDED"}
    record = _record(graph, refinement)
    output = tmp_path / record["path"]
    output.parent.mkdir()
    output.write_bytes(_archive())

    def verify(value):
        from appsec_review.jobs.build_workspace import ProductSpec, verify_native_product
        path = tmp_path / value["path"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != value["sha256"]:
            return False
        verify_native_product(path, ProductSpec(
            value["path"], value["kind"], value["product_id"], value["interface"], value["variant"],
            value["role"], value["axes"]))
        return True

    assert ready_build_units(graph, states, refinement=refinement)["ready"] == []
    assert ready_build_units(graph, states, products=[record], verify_product=verify,
                             refinement=refinement)["ready"] == [ids["a-consumer"]]
    output.write_bytes(b"corrupted")
    assert ready_build_units(graph, states, products=[record], verify_product=verify,
                             refinement=refinement)["ready"] == []
    for status in ("RUNNING", "FAILED", "IMAGE_PREPARED", "COMPLETED"):
        assert ids["a-consumer"] not in ready_build_units(
            graph, {ids["z-library"]: status}, products=[record], verify_product=verify,
            refinement=refinement)["ready"]


@pytest.mark.parametrize("field,value", [
    ("abi", "musl"), ("linkage", "shared"), ("execution_role", "host"),
    ("target_arch", "aarch64"), ("configuration", "debug"), ("toolchain", "other"),
])
def test_product_variants_are_not_substitutable(tmp_path: Path, field, value):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    record = _record(graph, refinement)
    record["variant"][field] = value
    assert ready_build_units(graph, {record["producer_build_unit_id"]: "SUCCEEDED"},
                             products=[record], verify_product=lambda _: True,
                             refinement=refinement)["ready"] == []


def test_unknown_variants_and_consumer_abi_do_not_satisfy_readiness(tmp_path: Path):
    units = _pair(tmp_path)
    for unit in units:
        unit["build_variant"]["abi"] = None
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    record = _record(graph, refinement)
    result = ready_build_units(graph, {record["producer_build_unit_id"]: "SUCCEEDED"},
                               products=[record], verify_product=lambda _: True, refinement=refinement)
    assert result["ready"] == []
    assert any("unresolved_product_variant" in reason for row in result["blocked"] for reason in row["reasons"])
    units = _pair(tmp_path)
    next(unit for unit in units if unit["root"] == "a-consumer")["build_variant"]["abi"] = "musl"
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    record = _record(graph, refinement)
    result = ready_build_units(graph, {record["producer_build_unit_id"]: "SUCCEEDED"},
                               products=[record], verify_product=lambda _: True, refinement=refinement)
    assert result["ready"] == []
    assert any("incompatible_consumer_variant" in reason for row in result["blocked"] for reason in row["reasons"])


def test_b_recipe_revision_does_not_invalidate_structural_graph_or_a_product(tmp_path: Path):
    units = _pair(tmp_path)
    before = compile_build_topology(units, source_fingerprint="snapshot")
    initial = _refinement(before, units)
    retained_initial = copy.deepcopy(initial)
    graph_bytes, initial_bytes = canonical_json(before), canonical_json(initial)
    consumer = next(unit for unit in units if unit["root"] == "a-consumer")
    accepted_recipe = copy.deepcopy(consumer["recipe"])
    consumer["recipe"]["build_commands"][0].append("-O2")
    assert canonical_json(before) == graph_bytes
    assert canonical_json(initial) == initial_bytes and initial == retained_initial
    validate_refinement(before, initial)
    assert refinement_unit(before, initial, consumer["build_unit_id"], accepted_recipe)["blockers"] == []
    after = compile_build_topology(units, source_fingerprint="snapshot")
    assert canonical_json(before) == canonical_json(after)
    replacement = _refinement(after, units)
    assert replacement["refinement_id"] != initial["refinement_id"]
    assert all(unit["blockers"] == [] for unit in replacement["units"])
    with pytest.raises(ValueError, match="matching immutable refinement"):
        refinement_unit(after, initial, consumer["build_unit_id"], consumer["recipe"])
    producer = before["edges"][0]["producer_build_unit_id"]
    record = _record(before, initial)
    assert ready_build_units(after, {producer: "SUCCEEDED"}, products=[record],
                             verify_product=lambda _: True, refinement=replacement)["ready"] == [_ids(after)["a-consumer"]]
    assert initial == retained_initial
    producer_unit = next(unit for unit in units if unit["root"] == "z-library")
    replacement_bytes = canonical_json(replacement)
    producer_unit["recipe"]["build_commands"][0].append("-O3")
    assert canonical_json(initial) == initial_bytes
    assert canonical_json(replacement) == replacement_bytes
    validate_refinement(before, initial)
    validate_refinement(before, replacement)
    changed_producer = compile_build_topology(units, source_fingerprint="snapshot")
    assert canonical_json(changed_producer) == canonical_json(before)
    changed = _refinement(changed_producer, units)
    assert ready_build_units(changed_producer, {producer: "SUCCEEDED"}, products=[record],
                             verify_product=lambda _: True, refinement=changed)["ready"] == []
    assert ready_build_units(changed_producer, {producer: "SUCCEEDED"},
                             products=[_record(changed_producer, changed)], verify_product=lambda _: True,
                             refinement=changed)["ready"] == [_ids(after)["a-consumer"]]
    assert canonical_json(initial) == initial_bytes and canonical_json(before) == graph_bytes
    assert canonical_json(replacement) == replacement_bytes


def test_b_execution_cwd_changes_only_recipe_revision_not_structure_or_a_readiness(tmp_path: Path):
    units = _pair(tmp_path)
    original = copy.deepcopy(units)
    before = compile_build_topology(units, source_fingerprint="snapshot")
    initial = _refinement(before, units)
    graph_bytes, initial_bytes = canonical_json(before), canonical_json(initial)
    consumer = next(unit for unit in units if unit["root"] == "a-consumer")
    accepted_recipe = copy.deepcopy(consumer["recipe"])
    consumer["recipe"]["execution_cwd"] = {"configure": "a-consumer", "build": "a-consumer/build"}
    consumer["recipe"]["build_commands"][0][3] = "../b.c"
    consumer["recipe"]["build_commands"][0][-1] = "control.o"
    assert canonical_json(before) == graph_bytes and canonical_json(initial) == initial_bytes
    validate_refinement(before, initial)
    assert refinement_unit(before, initial, consumer["build_unit_id"], accepted_recipe)["blockers"] == []
    after = compile_build_topology(units, source_fingerprint="snapshot")
    assert canonical_json(before) == canonical_json(after)
    replacement = _refinement(after, units)
    assert replacement["refinement_id"] != initial["refinement_id"]
    assert all(unit["blockers"] == [] for unit in replacement["units"])
    with pytest.raises(ValueError, match="matching immutable refinement"):
        refinement_unit(after, initial, consumer["build_unit_id"], consumer["recipe"])
    producer_id = before["edges"][0]["producer_build_unit_id"]
    consumer_id = before["edges"][0]["consumer_build_unit_id"]
    before_nodes = {node["build_unit_id"]: node for node in before["nodes"]}
    after_nodes = {node["build_unit_id"]: node for node in after["nodes"]}
    assert before_nodes[producer_id] == after_nodes[producer_id]
    assert before_nodes[consumer_id] == after_nodes[consumer_id]
    assert before_nodes[consumer_id]["recipe_revision"] is None
    assert ready_build_units(after, {producer_id: "SUCCEEDED"}, products=[_record(before, initial)],
                             verify_product=lambda _: True, refinement=replacement)["ready"] == [consumer_id]
    assert original != units and all("execution_cwd" not in unit["recipe"] for unit in original)
    assert canonical_json(initial) == initial_bytes and canonical_json(before) == graph_bytes


@pytest.mark.parametrize("input_owner", [
    "build_argv", "configure_argv", "recipe_environment", "profile_metadata",
    "context_environment", "release_mapping",
])
def test_refinement_snapshot_detaches_every_nested_caller_input(tmp_path, input_owner):
    units = _pair(tmp_path)
    selected = next(unit for unit in units if unit["root"] == "a-consumer")
    selected["recipe"]["configure_commands"] = [copy.deepcopy(selected["recipe"]["build_commands"][0])]
    selected["recipe"]["environment"] = {"LANG": "C"}
    profiles, releases = copy.deepcopy(PROFILE), dict(RELEASES)
    environment = {"context": {"sdk": "synthetic-sdk/1"}}
    inputs_before = copy.deepcopy([units, profiles, environment, releases])
    graph = source_graph(units, source_fingerprint="snapshot", profiles=profiles, environment=environment)
    graph_bytes = canonical_json(graph)
    initial = refine_build_topology(
        graph, units, profiles=profiles, environment=environment, releases=releases)
    assert [units, profiles, environment, releases] == inputs_before
    assert all(unit["blockers"] == [] for unit in initial["units"])
    snapshot = canonical_json(initial)
    accepted_recipe = copy.deepcopy(selected["recipe"])
    if input_owner == "build_argv":
        selected["recipe"]["build_commands"][0].append("-O2")
    elif input_owner == "configure_argv":
        selected["recipe"]["configure_commands"][0].append("-O2")
    elif input_owner == "recipe_environment":
        selected["recipe"]["environment"]["LANG"] = "C.UTF-8"
    elif input_owner == "profile_metadata":
        profiles["provenance"]["revision"] = "2"
        profiles["wrapper_closure"].append("different-wrapper")
    elif input_owner == "context_environment":
        environment["context"]["sdk"] = "synthetic-sdk/2"
    else:
        releases["platform"] = "synthetic-platform/2"
    assert canonical_json(initial) == snapshot and canonical_json(graph) == graph_bytes
    assert initial["refinement_id"] == hashlib.sha256(
        canonical_json({key: value for key, value in initial.items() if key != "refinement_id"})).hexdigest()
    validate_refinement(graph, initial)
    assert refinement_unit(graph, initial, selected["build_unit_id"], accepted_recipe)["blockers"] == []
    if input_owner in {"build_argv", "configure_argv", "recipe_environment"}:
        with pytest.raises(ValueError, match="matching immutable refinement"):
            refinement_unit(graph, initial, selected["build_unit_id"], selected["recipe"])


@pytest.mark.parametrize("closure_field", ["commands", "environment", "profiles"])
def test_returned_proof_mutation_cannot_mutate_caller_inputs_or_graph(tmp_path, closure_field):
    units = _pair(tmp_path)
    profiles = copy.deepcopy(PROFILE)
    graph = source_graph(units, source_fingerprint="snapshot", profiles=profiles)
    inputs_before, graph_bytes = copy.deepcopy([units, profiles]), canonical_json(graph)
    initial = refine_build_topology(graph, units, profiles=profiles, releases=RELEASES)
    assert all(unit["blockers"] == [] for unit in initial["units"])
    closure = initial["units"][0]["enforcement"][0]["closure_manifest"]
    if closure_field == "commands":
        closure["commands"][0].append("-m32")
    elif closure_field == "environment":
        closure["environment"]["PATH"] = "/different-toolchain"
    else:
        closure["profiles"]["provenance"]["revision"] = "corrupted"
    assert [units, profiles] == inputs_before and canonical_json(graph) == graph_bytes
    with pytest.raises(ValueError, match="refinement has changed or foreign accepted identities"):
        validate_refinement(graph, initial)


def test_cross_family_host_projection_preserves_order_but_requires_source_bound_refinement(tmp_path: Path):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    accepted = copy.deepcopy(graph)
    refinement = _refinement(graph, units)
    producer = graph["edges"][0]["producer_build_unit_id"]
    node = next(node for node in graph["nodes"] if node["build_unit_id"] == producer)
    node["family"] = "java"
    node["variant"]["execution_role"] = "host"
    product = node["products"][0]
    product["kind"] = "executable"
    product["variant"]["execution_role"] = "host"
    graph["edges"][0].update(kind="requires_host_tool", requirement=copy.deepcopy(product))
    graph["topology_id"] = topology_identity(graph)
    # A model's structurally plausible cross-family host-tool projection is not a
    # new source declaration or an accepted refinement.
    assert topological_order(graph)[0] == producer
    validate_build_topology(graph)
    with pytest.raises(ValueError, match="complete accepted source bundle"):
        _refinement(graph, units)
    with pytest.raises(ValueError, match="foreign accepted identities"):
        ready_build_units(graph, {producer: "SUCCEEDED"}, refinement=refinement)
    assert accepted != graph


@pytest.mark.parametrize("kind", ("order_only", "requires_generated_source"))
def test_order_only_and_generated_source_requirements_keep_distinct_semantics(tmp_path: Path, kind):
    units = _pair(tmp_path, dependency="add_dependencies(B A)" if kind == "order_only"
                  else "target_link_libraries(B PRIVATE A)")
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    producer = graph["edges"][0]["producer_build_unit_id"]
    edge = graph["edges"][0]
    if kind == "order_only":
        assert edge["kind"] == kind and edge["requirement"] is None
        assert ready_build_units(graph, {producer: "SUCCEEDED"},
                                 refinement=refinement)["ready"] == [_ids(graph)["a-consumer"]]
    else:
        node = next(node for node in graph["nodes"] if node["build_unit_id"] == producer)
        node["products"][0]["kind"] = "generated_source"
        edge.update(kind=kind, requirement=copy.deepcopy(node["products"][0]))
        graph["topology_id"] = topology_identity(graph)
        validate_build_topology(graph)
        with pytest.raises(ValueError, match="complete accepted source bundle"):
            _refinement(graph, units)
        with pytest.raises(ValueError, match="foreign accepted identities"):
            ready_build_units(graph, {producer: "SUCCEEDED"}, refinement=refinement)


def test_unresolved_external_and_model_assertions_do_not_become_guessed_edges(tmp_path: Path):
    units = _units(tmp_path, {
        "CMakeLists.txt": "project(app)\nadd_executable(B b.c)\ntarget_link_libraries(B PRIVATE unknown)\n",
        "b.c": "int main(void) { return 0; }\n",
    })
    graph = compile_build_topology(units, source_fingerprint="snapshot", component_relationships=[
        {"kind": "depends_on", "component_id": "B", "dependency_component_id": "A"}])
    assert graph == compile_build_topology(units, source_fingerprint="snapshot")
    assert graph["edges"] == []
    assert graph["external_requirements"][0]["interface"] == "unknown"
    assert "external_requirement" in {gap["code"] for gap in graph["coverage_gaps"]}
    assert ready_build_units(graph, {}, refinement=_refinement(graph, units))["ready"] == []


@pytest.mark.parametrize("text", [
    "project(parent)\nif(FALSE)\nadd_subdirectory(child)\nendif()\n",
    "project(parent)\n#[[\nadd_subdirectory(child)\n]]\n",
    'project(parent)\nmessage("text\nadd_subdirectory(child)\n")\n',
    "project(parent)\nadd_subdirectory(${CHILD})\n",
])
def test_unsupported_cmake_syntax_never_invents_ownership(tmp_path: Path, text):
    graph = compile_build_topology(_units(tmp_path, {
        "CMakeLists.txt": text, "child/CMakeLists.txt": "add_library(A STATIC a.c)\n",
    }), source_fingerprint="snapshot")
    child = next(node for node in graph["nodes"] if node["root"] == "child")
    assert child["disposition"] == "unresolved"
    assert graph["edges"] == []


def test_standalone_make_remains_ready_with_partial_topology_but_fragment_does_not(tmp_path: Path):
    units = _units(tmp_path, {
        "standalone/Makefile": "all: main.o\nmain.o: main.c\n\t$(CC) -c main.c -o main.o\n",
        "standalone/main.c": "int main(void) { return 0; }\n",
        "fragment/Makefile": "include ../make.conf\n",
    })
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    ids = _ids(graph)
    refinement = _refinement(graph, units)
    standalone = refinement_unit(graph, refinement, ids["standalone"])
    assert standalone["blockers"] == []
    assert [operation["kind"] for operation in standalone["operations"]] == ["native_compile"]
    assert all(proof["status"] == "proven" and proof["unresolved_inputs"] == []
               for proof in standalone["enforcement"])
    assert any(fact["path"] == "standalone/Makefile" and fact["predicate"] == "make:rule"
               for fact in graph["facts"])
    assert any(binding["build_unit_id"] == ids["standalone"] and binding["stage"] == "source_input"
               and next(fact["path"] for fact in graph["facts"] if fact["fact_id"] == binding["fact_id"])
               == "standalone/main.c" for binding in graph["bindings"])
    result = ready_build_units(graph, {}, refinement=refinement)
    assert result["ready"] == [ids["standalone"]]
    assert next(node for node in graph["nodes"] if node["root"] == "fragment")["disposition"] == "unresolved"
    fragment = refinement_unit(graph, refinement, ids["fragment"])
    assert fragment["blockers"] and any(row["build_unit_id"] == ids["fragment"] for row in result["blocked"])


@pytest.mark.parametrize("source,unresolved", [
    ('#include "uncaptured.h"\nint main(void) { return 0; }\n', "effective_import_unknown"),
    ("#if FEATURE\nint main(void) { return 0; }\n#endif\n", "effective_input_condition_or_parse_unknown"),
])
def test_make_source_closure_cannot_borrow_explicit_target_past_missing_or_conditional_inputs(
        tmp_path, source, unresolved):
    units = _units(tmp_path, {
        "standalone/Makefile": "all: main.o\nmain.o: main.c\n\t$(CC) -c main.c -o main.o\n",
        "standalone/main.c": source,
    })
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    bound = refinement["units"][0]
    assert [operation["kind"] for operation in bound["operations"]] == ["native_compile"]
    assert "unenforced_native_target" not in bound["blockers"]
    assert all(proof["status"] == "unknown" and unresolved in proof["unresolved_inputs"]
               for proof in bound["enforcement"])
    assert ready_build_units(graph, {}, refinement=refinement)["ready"] == [units[0]["build_unit_id"]]


@pytest.mark.parametrize("target,prerequisite", [
    ("main.o", r"actual\ source.c"), ("main.o", '"actual source.c"'),
    (r"actual\ target.o", "source.c"), ('"actual target.o"', "source.c"),
    ("main.o", "$(SOURCE)"), ("main.o", "%.c"),
])
def test_unsupported_make_names_never_bind_a_colliding_literal_tail(tmp_path, target, prerequisite):
    units = _units(tmp_path, {
        "standalone/Makefile": f"all: {target}\n{target}: {prerequisite}\n\t$(CC) -c 'actual source.c' -o main.o\n",
        "standalone/actual source.c": "int actual(void) { return 1; }\n",
        "standalone/source.c": "int unrelated(void) { return 0; }\n",
    })
    unit = units[0]
    unit["recipe"]["build_commands"][0][3] = "actual source.c"
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    graph_bytes = canonical_json(graph)
    declared = next(fact for fact in graph["facts"] if fact["predicate"] == "make:rule" and fact["line"] == 2)
    assert declared["condition"] == "unresolved"
    assert declared["value"] == {"targets": [], "prerequisites": [], "raw": f"{target}: {prerequisite}"}
    assert not any(fact["predicate"] == "make:rule" and fact["line"] == 3 for fact in graph["facts"])
    paths = {fact["fact_id"]: fact["path"] for fact in graph["facts"]}
    assert not any(binding["stage"] == "source_input" and paths[binding["fact_id"]].endswith(".c")
                   for binding in graph["bindings"])
    refinement = _refinement(graph, units)
    bound = refinement["units"][0]
    assert [operation["kind"] for operation in bound["operations"]] == ["native_compile"]
    assert len(bound["enforcement"]) == 1
    assert "unenforced_native_target" not in bound["blockers"]
    assert all(proof["status"] == "unknown" and "make_rule_scope_unresolved" in proof["unresolved_inputs"]
               for proof in bound["enforcement"])
    assert ready_build_units(graph, {}, refinement=refinement)["ready"] == [units[0]["build_unit_id"]]
    assert canonical_json(graph) == graph_bytes


@pytest.mark.parametrize("location,text,reason", [
    ("source", "int actual(void) { return 1; }\n", None),
    ("source", '#include "uncaptured.h"\nint actual(void) { return 1; }\n', "effective_import_unknown"),
    ("source", "#if FEATURE\nint actual(void) { return 1; }\n#endif\n",
     "effective_input_condition_or_parse_unknown"),
    ("header", '#include "uncaptured.h"\n', "effective_import_unknown"),
    ("header", "#if FEATURE\nint declared(void);\n#endif\n", "effective_input_condition_or_parse_unknown"),
])
def test_actual_compiler_inputs_use_whole_bundle_facts_not_unrelated_make_bindings(
        tmp_path, location, text, reason):
    values = {
        "standalone/Makefile": "all: source.o\nsource.o: source.c\n\t$(CC) -c source.c -o source.o\n",
        "standalone/source.c": "int unrelated(void) { return 0; }\n",
        "standalone/actual source.c": text if location == "source" else
        '#include "actual header.h"\nint actual(void) { return 1; }\n',
    }
    if location == "header":
        values["standalone/actual header.h"] = text
    units = _units(tmp_path, values)
    units[0]["recipe"]["build_commands"][0][3] = "actual source.c"
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    graph_bytes = canonical_json(graph)
    facts = {fact["fact_id"]: fact for fact in graph["facts"]}
    scoped_paths = {facts[binding["fact_id"]]["path"] for binding in graph["bindings"]
                    if binding["stage"] == "source_input"}
    assert scoped_paths == {"standalone/source.c"}
    refinement = _refinement(graph, units)
    bound = refinement["units"][0]
    assert [operation["kind"] for operation in bound["operations"]] == ["native_compile"]
    assert len(bound["enforcement"]) == 1
    inspected_paths = {"standalone/actual source.c"}
    if location == "header":
        inspected_paths.add("standalone/actual header.h")
    inspected_ids = {identity for identity, fact in facts.items() if fact["path"] in inspected_paths}
    assert inspected_ids
    for proof in bound["enforcement"]:
        assert inspected_ids <= set(proof["source_evidence_refs"])
        assert inspected_ids <= set(proof["closure_manifest"]["fact_ids"])
        assert set(proof["source_evidence_refs"]) <= set(facts)
        assert "make_rule_scope_unresolved" not in proof["unresolved_inputs"]
        if reason is None:
            assert proof["status"] == "proven" and proof["unresolved_inputs"] == []
        else:
            assert proof["status"] == "unknown" and reason in proof["unresolved_inputs"]
    result = ready_build_units(graph, {}, refinement=refinement)
    assert bound["blockers"] == [] and result["ready"] == [units[0]["build_unit_id"]]
    assert canonical_json(graph) == graph_bytes


def test_recursive_make_invocation_is_not_unproven_whole_unit_precedence(tmp_path: Path):
    units = _units(tmp_path, {
        "owner/Makefile": "all:\n\t$(MAKE) -C child\n",
        "owner/child/Makefile": "all: main.o\nmain.o: main.c\n\t$(CC) -c main.c -o main.o\n",
        "owner/child/main.c": "int main(void) { return 0; }\n",
    })
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    ids = _ids(graph)
    invokes = [relation for relation in graph["relations"] if relation["kind"] == "invokes_unit"]
    assert len(invokes) == 1
    assert invokes[0]["consumer_build_unit_id"] == ids["owner"]
    assert invokes[0]["producer_build_unit_id"] == ids["owner/child"]
    assert invokes[0]["resolution"] == "candidate" and invokes[0]["required"] is False
    assert graph["edges"] == []
    assert ids["owner"] not in ready_build_units(
        graph, {}, refinement=_refinement(graph, units))["ready"]


def test_known_project_without_recipe_is_not_ready(tmp_path: Path):
    units = _units(tmp_path, {
        "CMakeLists.txt": "project(app)\n",
    }, recipes=False)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    result = ready_build_units(graph, {}, refinement=refinement)
    assert result["ready"] == []
    assert result["blocked"][0]["reasons"] == ["recipe_missing"]
    assert all(proof["status"] == "unknown" and proof["recipe_digest"] is None
               for proof in refinement["units"][0]["enforcement"])


def test_durable_logical_paths_are_supported_but_arbitrary_host_paths_are_not(tmp_path: Path):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    record = _record(graph, refinement)
    producer = record["producer_build_unit_id"]
    for path in ("/workspace/build/libA.a", "/install/lib/libA.a"):
        record["path"] = path
        assert ready_build_units(graph, {producer: "SUCCEEDED"}, products=[record],
                                 verify_product=lambda _: True, refinement=refinement)["ready"] == [_ids(graph)["a-consumer"]]
    for path in ("/etc/libA.a", "/install/../etc/libA.a", "C:\\host\\libA.a"):
        record["path"] = path
        assert ready_build_units(graph, {producer: "SUCCEEDED"}, products=[record],
                                 verify_product=lambda _: True, refinement=refinement)["ready"] == []


def test_topology_document_matches_versioned_schema(tmp_path: Path):
    graph = compile_build_topology(_pair(tmp_path), source_fingerprint="snapshot")
    assert graph["facts"] and graph["bindings"]
    assert graph["rules"] == "source-scoped-topology/4"
    assert all(fact["rule"] == graph["rules"] for fact in graph["facts"])
    assert all(binding["scope_rule"] == graph["rules"] for binding in graph["bindings"])
    directory = Path(__file__).parents[1] / "docs" / "schemas"
    schemas = {}
    resources = []
    for name in ("build-topology", "build-topology-v2"):
        path = directory / f"{name}.schema.json"
        schema = json.loads(path.read_text())
        schema["$id"] = path.as_uri()
        jsonschema.Draft202012Validator.check_schema(schema)
        schemas[name] = schema
        resources.append((path.as_uri(), Resource.from_contents(schema)))
    registry = Registry().with_resources(resources)
    validator = jsonschema.Draft202012Validator(schemas["build-topology-v2"], registry=registry)
    validator.validate(graph)
    for previous in ("source-scoped-topology/2", "source-scoped-topology/3"):
        for collection, field in (("facts", "rule"), ("bindings", "scope_rule")):
            old_rule = copy.deepcopy(graph)
            old_rule[collection][0][field] = previous
            error, = validator.iter_errors(old_rule)
            assert list(error.absolute_path) == [collection, 0, field]
            assert error.validator == "const" and error.validator_value == graph["rules"]
    validator.validate(graph)
    assert not jsonschema.Draft202012Validator(schemas["build-topology"], registry=registry).is_valid(graph)


@pytest.mark.parametrize("selection", ["empty", "all", "subset", "reordered"])
def test_whole_bundle_and_source_facts_ignore_model_selection_hints(tmp_path: Path, selection):
    units = _pair(tmp_path)
    original = copy.deepcopy(units)
    all_hints = [{"build_unit_id": unit["build_unit_id"], "invented_target": "windows-x86"} for unit in units]
    hints = {"empty": [], "all": all_hints, "subset": all_hints[:1],
             "reordered": list(reversed(all_hints))}[selection]
    bundle = topology_evidence_bundle(units, source_fingerprint="snapshot", profiles=PROFILE)
    before = compile_build_topology(units, source_fingerprint="snapshot")
    after = compile_build_topology(list(reversed(units)), source_fingerprint="snapshot", hints=hints,
                                   component_relationships=[{"kind": "depends_on", "source": "invented"}])
    assert canonical_json(before) == canonical_json(after)
    assert topology_evidence_bundle(units, source_fingerprint="snapshot", profiles=PROFILE) == bundle
    assert units == original
    assert {node["build_unit_id"] for node in after["nodes"]} == {unit["build_unit_id"] for unit in units}
    assert before["facts"] and before["bindings"] and before["declarations"]


@pytest.mark.parametrize("field,value", [
    ("role", "runtime_shared"), ("axes", {"os": "windows"}), ("axes", {"isa": "x86"}),
    ("sha256", "invalid"), ("recipe_revision", "c" * 64), ("topology_id", "d" * 64),
])
def test_typed_product_role_axes_and_custody_identity_cannot_be_substituted(tmp_path, field, value):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    record = _record(graph, refinement)
    states = {record["producer_build_unit_id"]: "SUCCEEDED"}
    assert ready_build_units(graph, states, products=[record], verify_product=lambda _: True,
                             refinement=refinement)["ready"] == [_ids(graph)["a-consumer"]]
    if field == "axes":
        record[field].update(value)
    else:
        record[field] = value
    assert ready_build_units(graph, states, products=[record], verify_product=lambda _: True,
                             refinement=refinement)["ready"] == []


def test_graph1_is_inspectable_but_has_no_graph2_readiness_or_recipe_reuse(tmp_path):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    legacy = {key: copy.deepcopy(graph[key]) for key in (
        "schema", "source_fingerprint", "nodes", "edges", "external_requirements", "coverage_gaps")}
    legacy["schema"] = "appsec-review/build-topology/1"
    for node in legacy["nodes"]:
        node["recipe_revision"] = "e" * 64
    legacy["topology_id"] = topology_identity(legacy)
    serialized = canonical_json(legacy)
    decoded = json.loads(serialized)
    validate_build_topology(decoded)
    schema = json.loads((Path(__file__).parents[1] / "docs/schemas/build-topology.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(decoded)
    assert topological_order(decoded) == topological_order(graph)
    assert canonical_json(decoded) == serialized
    result = ready_build_units(decoded, {}, products=[_record(graph, _refinement(graph, units))],
                               verify_product=lambda _: True)
    assert result["ready"] == []
    assert all(row["reasons"] == ["legacy_graph_requires_accepted_replanning"] for row in result["blocked"])
    with pytest.raises(ValueError, match="graph/1 is inspectable"):
        _refinement(decoded, units)


def test_observed_32bit_declarations_are_preserved_but_never_native_execution_authority(tmp_path):
    units = _pair(tmp_path, compiler_flags="-m32")
    for unit in units:
        unit["build_variant"]["target_arch"] = "x86"
        unit["recipe"]["build_commands"][0].append("-m32")
    original = copy.deepcopy(units)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    assert all(node["variant"]["target_arch"] == "x86" for node in graph["nodes"])
    assert any(fact["predicate"] == "cmake:set" and "-m32" in fact["value"] for fact in graph["facts"])
    assert all(proof["status"] == "incompatible" for unit in refinement["units"] for proof in unit["enforcement"])
    assert ready_build_units(graph, {}, refinement=refinement)["ready"] == [_ids(graph)["z-library"]]
    assert units == original


@pytest.mark.parametrize("role", ["static_archive", "executable", "native_object", "generated_source", "headers"])
def test_typed_roles_require_exact_axes_without_borrowing_native_compatibility(tmp_path, role):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    refinement = _refinement(graph, units)
    bound = refinement["units"][0]
    product = {"role": role, "axes": proven_product_axes(bound)}
    verify_product_contract(bound, [product])
    if role in {"static_archive", "executable", "native_object"}:
        product["axes"]["isa"] = "x86"
        with pytest.raises(ValueError, match="axis is unresolved or incompatible"):
            verify_product_contract(bound, [product])
    with pytest.raises(ValueError, match="legacy untyped products"):
        verify_product_contract(bound, [{"role": role}])


def test_graph2_readiness_rejects_unknown_state_units(tmp_path):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    with pytest.raises(ValueError, match="state names an unknown build unit"):
        ready_build_units(graph, {"unknown": "SUCCEEDED"}, refinement=_refinement(graph, units))


def test_units_without_declared_edges_keep_a_non_blocking_not_independent_gap(tmp_path):
    units = _pair(tmp_path, dependency="")
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    validate_build_topology(graph)
    assert graph["edges"] == []
    assert {node["build_unit_id"] for node in graph["nodes"]} == {unit["build_unit_id"] for unit in units}
    gaps = [gap for gap in graph["coverage_gaps"] if gap["code"] == "incomplete_dependency_discovery"]
    assert len(gaps) == 1
    assert gaps[0]["blocking"] is False
    assert "absence of an edge is not independence" in gaps[0]["reason"]


def test_graph2_and_evidence_bundle_enforce_their_16_mib_byte_bounds(tmp_path):
    units = _pair(tmp_path)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    with pytest.raises(ValueError, match="16 MiB byte bound"):
        validate_build_topology({**graph, "padding": "x" * (16 * 1024 * 1024)})
    with pytest.raises(ValueError, match="unsupported or changed graph/2 identity"):
        validate_build_topology({**graph, "padding": "x"})
    content = "#" * (16 * 1024 * 1024)
    oversized = copy.deepcopy(units)
    oversized[0]["descriptor_package"]["documents"].append({
        "path": oversized[0]["root"] + "/oversized.cmake", "content": content,
        "sha256": hashlib.sha256(content.encode()).hexdigest(), "size_bytes": len(content)})
    with pytest.raises(ValueError, match="exceeds the accepted graph byte budget"):
        topology_evidence_bundle(oversized, source_fingerprint="snapshot", profiles=PROFILE)


def test_oversized_graph_omits_counted_fact_groups_but_keeps_relations_and_admission(tmp_path, monkeypatch):
    import appsec_review.jobs.build_topology as topology
    units = _units(tmp_path, {
        "z-library/CMakeLists.txt": "project(library)\nadd_library(A STATIC a.c)\n" + "".join(
            f"target_compile_definitions(A PRIVATE VALUE_{i}={i})\n" for i in range(200)),
        "z-library/a.c": "int a(void) { return 1; }\n",
        "a-consumer/CMakeLists.txt": "project(consumer)\nadd_executable(B b.c)\ntarget_link_libraries(B PRIVATE A)\n",
        "a-consumer/b.c": "int main(void) { return 0; }\n",
    })
    complete = compile_build_topology(units, source_fingerprint="snapshot")
    size = len(canonical_json(complete))
    monkeypatch.setattr(topology, "GRAPH_BYTE_LIMIT", size)
    assert compile_build_topology(units, source_fingerprint="snapshot") == complete

    limit = size * 3 // 4
    monkeypatch.setattr(topology, "GRAPH_BYTE_LIMIT", limit)
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    validate_build_topology(graph)
    assert len(canonical_json(graph)) <= limit
    for key in ("nodes", "edges", "relations", "declarations", "bundle_identity"):
        assert graph[key] == complete[key]
    gap, = [item for item in graph["coverage_gaps"] if item["code"] == "graph_evidence_reduced"]
    assert gap["blocking"] is False
    omitted = {fact["fact_id"] for fact in complete["facts"]} - {fact["fact_id"] for fact in graph["facts"]}
    assert omitted
    assert gap["reason"].startswith(
        f"graph byte bound omitted {len(omitted)} facts and "
        f"{len(complete['bindings']) - len(graph['bindings'])} bindings;")

    # Refinement decides from the complete facts and references only the published ones.
    refinement = _refinement(graph, units)
    published = {fact["fact_id"] for fact in graph["facts"]}
    operations = [item for unit in refinement["units"] for item in unit["operations"]]
    assert all(set(item["basis"]) <= published for item in operations)
    assert any(item.get("basis_omitted", {}).get("count") for item in operations)
    monkeypatch.setattr(topology, "GRAPH_BYTE_LIMIT", size)
    unbounded = _refinement(complete, units)
    assert [unit["blockers"] for unit in refinement["units"]] == [unit["blockers"] for unit in unbounded["units"]]


def test_bundle_units_round_trips_and_refuses_unbound_or_noncanonical_bundles(tmp_path):
    units = _pair(tmp_path)
    bundle = topology_evidence_bundle(units, source_fingerprint="snapshot", profiles=PROFILE)
    restored = bundle_units(copy.deepcopy(bundle))
    assert [unit["build_unit_id"] for unit in restored] == sorted(unit["build_unit_id"] for unit in units)
    assert topology_evidence_bundle(restored, source_fingerprint="snapshot", profiles=PROFILE) == bundle

    def refused(mutate, message):
        changed = copy.deepcopy(bundle)
        mutate(changed)
        with pytest.raises(ValueError, match=message):
            bundle_units(changed)

    refused(lambda value: value.update(schema="appsec-review/build-topology-bundle/0"),
            "unsupported topology evidence bundle")
    refused(lambda value: value.update(rules="changed-rules"), "unsupported topology evidence bundle")
    refused(lambda value: value["documents"].pop(0), "bundle document binding changed")
    refused(lambda value: value["units"][0]["documents"][0].update(sha256="0" * 64),
            "bundle document binding changed")
    refused(lambda value: value["units"].reverse(), "not canonical")
    refused(lambda value: value.update(unbound_hint={"invented": True}), "not canonical")
    refused(lambda value: value["documents"][0].update(content="tampered"),
            "does not resolve its accepted bytes")


def test_cmake_builtin_threads_and_posix_toolchain_links_do_not_create_external_blockers(tmp_path: Path):
    units = _units(tmp_path, {
        "CMakeLists.txt": (
            "cmake_minimum_required(VERSION 3.16)\n"
            "project(smoke_like LANGUAGES C CXX)\n"
            "find_package(Threads REQUIRED)\n"
            "add_library(smoke_zlib STATIC z.c)\n"
            "add_library(smoke_cjson STATIC j.c)\n"
            "add_executable(smoke_server srv.c)\n"
            "target_link_libraries(smoke_server PRIVATE smoke_zlib smoke_cjson Threads::Threads m dl rt pthread -pthread)\n"
            "add_subdirectory(sub)\n"
        ),
        "z.c": "int z_fn(void) { return 1; }\n",
        "j.c": "int j_fn(void) { return 2; }\n",
        "srv.c": "int main(void) { return 0; }\n",
        "sub/CMakeLists.txt": (
            "add_executable(sub_worker worker.c)\n"
            "target_link_libraries(sub_worker LINK_PRIVATE smoke_zlib Threads::Threads -lm)\n"
        ),
        "sub/worker.c": "int main(void) { return 0; }\n",
    })
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    validate_build_topology(graph)
    ids = _ids(graph)
    assert graph["external_requirements"] == []
    assert "external_requirement" not in {gap["code"] for gap in graph["coverage_gaps"]}
    assert all(not gap["blocking"] for gap in graph["coverage_gaps"])
    assert any(fact["predicate"] == "cmake:find_package" and fact["value"] == ["Threads", "REQUIRED"]
               for fact in graph["facts"])
    refinement = _refinement(graph, units)
    root_bound = refinement_unit(graph, refinement, ids["."])
    assert root_bound["blockers"] == []
    assert ready_build_units(graph, {}, refinement=refinement) == {
        "ready": [ids["."]],
        "blocked": [{"build_unit_id": ids["sub"], "reasons": ["contained"]}],
    }


@pytest.mark.parametrize("cmake_body,expected_interface", [
    (
        "find_package(UnresolvedPkg REQUIRED)\n"
        "add_executable(B b.c)\n"
        "target_link_libraries(B PRIVATE UnresolvedPkg::Target)\n",
        "UnresolvedPkg::Target",
    ),
    (
        "find_package(OpenSSL REQUIRED)\n"
        "add_executable(B b.c)\n"
        "target_link_libraries(B PRIVATE OpenSSL::SSL)\n",
        "OpenSSL::SSL",
    ),
    (
        "find_package(Boost REQUIRED COMPONENTS system)\n"
        "add_executable(B b.c)\n"
        "target_link_libraries(B PRIVATE Boost::system)\n",
        "Boost::system",
    ),
    (
        "add_executable(B b.c)\n"
        "target_link_libraries(B PRIVATE Threads::Threads)\n",
        "Threads::Threads",
    ),
    (
        "if(ENABLE_THREADS)\nfind_package(Threads REQUIRED)\nendif()\n"
        "add_executable(B b.c)\n"
        "target_link_libraries(B PRIVATE Threads::Threads)\n",
        "Threads::Threads",
    ),
    (
        "find_package(Threads CONFIG REQUIRED)\n"
        "add_executable(B b.c)\n"
        "target_link_libraries(B PRIVATE Threads::Threads)\n",
        "Threads::Threads",
    ),
    (
        "add_executable(B b.c)\n"
        "add_dependencies(B pthread)\n",
        "pthread",
    ),
])
def test_cmake_unresolved_packages_and_unscoped_threads_remain_fail_closed(
    tmp_path: Path, cmake_body: str, expected_interface: str
):
    units = _units(tmp_path, {
        "CMakeLists.txt": "project(app)\n" + cmake_body,
        "b.c": "int main(void) { return 0; }\n",
    })
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    validate_build_topology(graph)
    assert [req["interface"] for req in graph["external_requirements"]] == [expected_interface]
    assert any(gap["code"] == "external_requirement" and gap["blocking"] for gap in graph["coverage_gaps"])
    refinement = _refinement(graph, units)
    bound = refinement_unit(graph, refinement, _ids(graph)["."])
    assert f"required_external_interface_unresolved:{expected_interface}" in bound["blockers"]
    assert "active_coverage_gap:external_requirement" in bound["blockers"]
    assert ready_build_units(graph, {}, refinement=refinement)["ready"] == []


def test_cmake_find_threads_in_sibling_subdirectory_does_not_leak_to_peer(tmp_path: Path):
    units = _units(tmp_path, {
        "CMakeLists.txt": "project(root)\nadd_subdirectory(a)\nadd_subdirectory(b)\n",
        "a/CMakeLists.txt": "find_package(Threads REQUIRED)\nadd_library(a_lib STATIC a.c)\n",
        "a/a.c": "int a_fn(void) { return 1; }\n",
        "b/CMakeLists.txt": "add_executable(b_app b.c)\ntarget_link_libraries(b_app PRIVATE a_lib Threads::Threads)\n",
        "b/b.c": "int main(void) { return 0; }\n",
    })
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    assert [req["interface"] for req in graph["external_requirements"]] == ["Threads::Threads"]
    refinement = _refinement(graph, units)
    assert "required_external_interface_unresolved:Threads::Threads" in refinement_unit(
        graph, refinement, _ids(graph)["."]
    )["blockers"]


class _CountingEdge(dict):
    def __init__(self, mapping, log):
        super().__init__(mapping)
        self._log = log

    def __getitem__(self, key):
        if key in ("producer_build_unit_id", "consumer_build_unit_id", "kind", "requirement"):
            self._log.append((super().__getitem__("producer_build_unit_id"), super().__getitem__("consumer_build_unit_id")))
        return super().__getitem__(key)

    def __deepcopy__(self, memo):
        return _CountingEdge({copy.deepcopy(k, memo): copy.deepcopy(v, memo) for k, v in self.items()}, self._log)


class _IdCountingNode(dict):
    def __init__(self, mapping, counter):
        super().__init__(mapping)
        self._counter = counter

    def __getitem__(self, key):
        if key == "build_unit_id":
            self._counter[0] += 1
        return super().__getitem__(key)

    def __deepcopy__(self, memo):
        return _IdCountingNode(
            {copy.deepcopy(k, memo): copy.deepcopy(v, memo) for k, v in self.items()},
            self._counter,
        )


def _complex_readiness_fixture(tmp_path: Path, *, unrelated_pairs: int = 8):
    files: dict[str, str] = {
        # Chain: c0 (static lib) -> c1 (static lib) -> c2 (order-only executable)
        "chain_0/CMakeLists.txt": "project(c0)\nadd_library(c0_lib STATIC c0.c)\n",
        "chain_0/c0.c": "int c0(void) { return 1; }\n",
        "chain_1/CMakeLists.txt": (
            "project(c1)\nadd_library(c1_lib STATIC c1.c)\ntarget_link_libraries(c1_lib PRIVATE c0_lib)\n"
        ),
        "chain_1/c1.c": "int c1(void) { return 2; }\n",
        "chain_2/CMakeLists.txt": (
            "project(c2)\nadd_executable(c2_app c2.c)\nadd_dependencies(c2_app c1_lib)\n"
        ),
        "chain_2/c2.c": "int main(void) { return 0; }\n",
        # Fan-out: hub -> fo_prod (product), hub -> fo_ord (order-only)
        "fan_hub/CMakeLists.txt": "project(hub)\nadd_library(hub_lib STATIC hub.c)\n",
        "fan_hub/hub.c": "int hub(void) { return 3; }\n",
        "fan_prod/CMakeLists.txt": (
            "project(fo_prod)\nadd_executable(fo_prod_app fp.c)\ntarget_link_libraries(fo_prod_app PRIVATE hub_lib)\n"
        ),
        "fan_prod/fp.c": "int main(void) { return 0; }\n",
        "fan_ord/CMakeLists.txt": (
            "project(fo_ord)\nadd_executable(fo_ord_app fo.c)\nadd_dependencies(fo_ord_app hub_lib)\n"
        ),
        "fan_ord/fo.c": "int main(void) { return 0; }\n",
        # Diamond: d_top -> d_left (product), d_top -> d_right (order-only), d_left + d_right -> d_sink
        "d_top/CMakeLists.txt": "project(d_top)\nadd_library(d_top_lib STATIC dt.c)\n",
        "d_top/dt.c": "int dt(void) { return 4; }\n",
        "d_left/CMakeLists.txt": (
            "project(d_left)\nadd_library(d_left_lib STATIC dl.c)\ntarget_link_libraries(d_left_lib PRIVATE d_top_lib)\n"
        ),
        "d_left/dl.c": "int dl(void) { return 5; }\n",
        "d_right/CMakeLists.txt": (
            "project(d_right)\nadd_executable(d_right_bin dr.c)\nadd_dependencies(d_right_bin d_top_lib)\n"
        ),
        "d_right/dr.c": "int main(void) { return 0; }\n",
        "d_sink/CMakeLists.txt": (
            "project(d_sink)\nadd_executable(d_sink_app ds.c)\n"
            "target_link_libraries(d_sink_app PRIVATE d_left_lib)\n"
            "add_dependencies(d_sink_app d_right_bin)\n"
        ),
        "d_sink/ds.c": "int main(void) { return 0; }\n",
        # Contained child unit
        "parent_pkg/CMakeLists.txt": "project(parent_pkg)\nadd_subdirectory(sub)\nadd_executable(p_app p.c)\n",
        "parent_pkg/p.c": "int main(void) { return 0; }\n",
        "parent_pkg/sub/CMakeLists.txt": "add_library(sub_lib STATIC sub.c)\n",
        "parent_pkg/sub/sub.c": "int sub_fn(void) { return 6; }\n",
        # External-requirement blocked unit
        "ext_pkg/CMakeLists.txt": (
            "project(ext_pkg)\nfind_package(NonexistentVendorPkg REQUIRED)\nadd_executable(ext_app e.c)\n"
        ),
        "ext_pkg/e.c": "int main(void) { return 0; }\n",
    }
    for idx in range(unrelated_pairs):
        files[f"unrel_p_{idx:02d}/CMakeLists.txt"] = (
            f"project(up_{idx:02d})\nadd_library(up_lib_{idx:02d} STATIC up.c)\n"
        )
        files[f"unrel_p_{idx:02d}/up.c"] = f"int up_{idx:02d}(void) {{ return {idx}; }}\n"
        files[f"unrel_c_{idx:02d}/CMakeLists.txt"] = (
            f"project(uc_{idx:02d})\nadd_executable(uc_app_{idx:02d} uc.c)\n"
            f"target_link_libraries(uc_app_{idx:02d} PRIVATE up_lib_{idx:02d})\n"
        )
        files[f"unrel_c_{idx:02d}/uc.c"] = "int main(void) { return 0; }\n"
    units = _units(tmp_path, files)
    graph = compile_build_topology(units, source_fingerprint="readiness-fixture")
    refinement = _refinement(graph, units)
    return units, graph, refinement


def _product_for_edge(graph, refinement, producer_id: str, consumer_id: str, *, path: str, sha256: str):
    edge = next(
        e for e in graph["edges"]
        if e["producer_build_unit_id"] == producer_id and e["consumer_build_unit_id"] == consumer_id
    )
    bound = refinement_unit(graph, refinement, producer_id)
    return {
        **copy.deepcopy(edge["requirement"]),
        "producer_build_unit_id": producer_id,
        "topology_id": graph["topology_id"],
        "recipe_revision": bound["recipe_digest"],
        "role": "static_archive",
        "axes": proven_product_axes(bound),
        "path": path,
        "sha256": sha256,
    }


def _assert_single_matches_whole(graph, states, *, products=(), verify_product=None, refinement=None, index=None):
    from appsec_review.jobs.build_topology import ready_build_unit

    whole = ready_build_units(
        graph, states, products=products, verify_product=verify_product, refinement=refinement
    )
    ready_set = set(whole["ready"])
    blocked_map = {item["build_unit_id"]: item["reasons"] for item in whole["blocked"]}
    for node in graph["nodes"]:
        uid = node["build_unit_id"]
        single = ready_build_unit(
            graph, uid, states, products=products, verify_product=verify_product,
            refinement=refinement, index=index,
        )
        assert single["build_unit_id"] == uid
        assert single["ready"] is (uid in ready_set), (uid, single, whole)
        if uid in blocked_map:
            assert single["reasons"] == blocked_map[uid], (uid, single, blocked_map[uid])
        else:
            assert single["reasons"] == [], (uid, single)


def test_single_node_readiness_matches_whole_graph_across_topologies_and_product_mutations(tmp_path: Path):
    from dataclasses import FrozenInstanceError
    from appsec_review.jobs.build_topology import (
         _compile_graph1, index_build_topology, index_refinement, ready_build_unit,
    )

    units, graph, refinement = _complex_readiness_fixture(tmp_path, unrelated_pairs=8)
    ids = _ids(graph)
    original_graph = copy.deepcopy(graph)
    original_bytes = canonical_json(graph)

    index = index_build_topology(graph)
    ref_index = index_refinement(graph, refinement, index=index)
    assert graph == original_graph
    assert canonical_json(graph) == original_bytes
    validate_build_topology(graph)
    with pytest.raises(FrozenInstanceError):
        index.topology_id = "mutated"  # type: ignore[misc]
    with pytest.raises(TypeError):
        index.nodes_by_id["mutated"] = {}  # type: ignore[index]

    # Legacy graph/1 and missing refinement parity
    legacy = _compile_graph1([{**unit, "recipe": None} for unit in units], source_fingerprint="readiness-fixture")
    _assert_single_matches_whole(legacy, {})
    _assert_single_matches_whole(graph, {}, refinement=None, index=index)

    # Error parity on unknown unit or unknown state key
    with pytest.raises(ValueError, match="unknown build unit"):
        ready_build_unit(graph, "build-unit:missing", {}, refinement=refinement, index=index)
    with pytest.raises(ValueError, match="state names an unknown build unit"):
        ready_build_unit(graph, ids["d_sink"], {"build-unit:missing": "SUCCEEDED"}, refinement=refinement, index=index)

    # Cold states
    _assert_single_matches_whole(graph, {}, refinement=refinement, index=index)

    # Archive file on disk for dynamic custody check
    archive_dir = tmp_path / "custody"
    archive_dir.mkdir()
    left_archive = archive_dir / "libd_left.a"
    left_archive.write_bytes(_archive())
    hub_archive = archive_dir / "libhub.a"
    hub_archive.write_bytes(_archive())

    def verify(record):
        disk_path = archive_dir / Path(record["path"]).name
        if not disk_path.is_file():
            return False
        actual = disk_path.read_bytes()
        return (
            hashlib.sha256(actual).hexdigest() == record["sha256"]
            and actual.startswith(b"!<arch>\n")
        )

    left_prod = _product_for_edge(
        graph, refinement, ids["d_left"], ids["d_sink"],
        path="install/libd_left.a", sha256=hashlib.sha256(_archive()).hexdigest(),
    )
    hub_prod = _product_for_edge(
        graph, refinement, ids["fan_hub"], ids["fan_prod"],
        path="install/libhub.a", sha256=hashlib.sha256(_archive()).hexdigest(),
    )

    # Failed producer, running producer, and missing verify_product
    states = {
        ids["d_top"]: "SUCCEEDED",
        ids["d_left"]: "SUCCEEDED",
        ids["d_right"]: "FAILED",
        ids["chain_0"]: "FAILED",
        ids["fan_hub"]: "SUCCEEDED",
    }
    _assert_single_matches_whole(graph, states, products=[left_prod, hub_prod], verify_product=None,
                                 refinement=refinement, index=index)
    _assert_single_matches_whole(graph, states, products=[left_prod, hub_prod], verify_product=verify,
                                 refinement=refinement, index=index)
    sink_failed_right = ready_build_unit(
        graph, ids["d_sink"], states, products=[left_prod, hub_prod],
        verify_product=verify, refinement=ref_index, index=index,
    )
    assert sink_failed_right == {
        "build_unit_id": ids["d_sink"],
        "ready": False,
        "reasons": [f"producer_not_succeeded:{ids['d_right']}"],
    }

    # Wrong variant, missing variant axis, wrong role, wrong axes
    states[ids["d_right"]] = "SUCCEEDED"
    for bad_mutation in (
        lambda p: p["variant"].__setitem__("abi", "musl"),
        lambda p: p["variant"].__setitem__("abi", None),
        lambda p: p.__setitem__("role", "runtime_shared"),
        lambda p: p.__setitem__("axes", {"os": "windows", "isa": "x86_64", "abi": "msvc"}),
    ):
        bad_prod = copy.deepcopy(left_prod)
        bad_mutation(bad_prod)
        _assert_single_matches_whole(
            graph, states, products=[bad_prod, hub_prod], verify_product=verify,
            refinement=ref_index, index=index,
        )
        assert ready_build_unit(
            graph, ids["d_sink"], states, products=[bad_prod, hub_prod],
            verify_product=verify, refinement=ref_index, index=index,
        )["ready"] is False

    # Valid product -> d_sink is READY; then mutate product on disk WITHOUT rebuilding index/ref_index!
    assert ready_build_unit(
        graph, ids["d_sink"], states, products=[left_prod, hub_prod],
        verify_product=verify, refinement=ref_index, index=index,
    ) == {"build_unit_id": ids["d_sink"], "ready": True, "reasons": []}
    _assert_single_matches_whole(
        graph, states, products=[left_prod, hub_prod], verify_product=verify,
        refinement=ref_index, index=index,
    )

    left_archive.write_bytes(b"corrupted-after-first-check")
    assert ready_build_unit(
        graph, ids["d_sink"], states, products=[left_prod, hub_prod],
        verify_product=verify, refinement=ref_index, index=index,
    ) == {
        "build_unit_id": ids["d_sink"],
        "ready": False,
        "reasons": [f"required_product_unverified:{ids['d_left']}"],
    }
    _assert_single_matches_whole(
        graph, states, products=[left_prod, hub_prod], verify_product=verify,
        refinement=ref_index, index=index,
    )

    left_archive.write_bytes(_archive())
    assert ready_build_unit(
        graph, ids["d_sink"], states, products=[left_prod, hub_prod],
        verify_product=verify, refinement=ref_index, index=index,
    ) == {"build_unit_id": ids["d_sink"], "ready": True, "reasons": []}


def test_single_node_readiness_does_not_revisit_unrelated_edges_or_pending_nodes(tmp_path: Path):
    from appsec_review.jobs.build_topology import index_build_topology, index_refinement, ready_build_unit

    _, graph, refinement = _complex_readiness_fixture(tmp_path, unrelated_pairs=30)
    ids = _ids(graph)
    edge_log: list[tuple[str, str]] = []
    graph["edges"] = [_CountingEdge(edge, edge_log) for edge in graph["edges"]]

    index = index_build_topology(graph)
    ref_index = index_refinement(graph, refinement, index=index)

    archive_bytes = _archive()
    archive_sha = hashlib.sha256(archive_bytes).hexdigest()
    disk_ok = [True]
    verified_producers: list[str] = []

    def verify(record):
        verified_producers.append(record["producer_build_unit_id"])
        return disk_ok[0] and record["sha256"] == archive_sha

    all_products = [
        _product_for_edge(graph, refinement, ids["d_left"], ids["d_sink"],
                          path="install/libd_left.a", sha256=archive_sha),
        *(
            _product_for_edge(
                graph, refinement, ids[f"unrel_p_{idx:02d}"], ids[f"unrel_c_{idx:02d}"],
                path=f"install/libup_{idx:02d}.a", sha256=archive_sha,
            )
            for idx in range(30)
        ),
    ]
    states = {
        ids["d_top"]: "SUCCEEDED",
        ids["d_left"]: "SUCCEEDED",
        ids["d_right"]: "SUCCEEDED",
        **{ids[f"unrel_p_{idx:02d}"]: "SUCCEEDED" for idx in range(30)},
    }

    edge_log.clear()
    verified_producers.clear()
    for step in range(8):
        disk_ok[0] = (step % 2 == 0)
        res = ready_build_unit(
            graph, ids["d_sink"], states, products=all_products,
            verify_product=verify, refinement=ref_index, index=index,
        )
        assert res["ready"] is disk_ok[0]

    # None of the 30 unrelated edges or upstream edges outside d_sink may be visited after indexing.
    assert {consumer for _, consumer in edge_log} <= {ids["d_sink"]}
    assert set(verified_producers) == {ids["d_left"]}
    assert len(verified_producers) == 8


def test_compile_build_topology_indexes_nodes_by_exact_id_without_quadratic_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import appsec_review.jobs.build_topology as bt

    files: dict[str, str] = {
        "Makefile": "all:\n\t$(MAKE) -C sub_make\n",
        "sub_make/Makefile": "all:\n\tclang -c sm.c -o sm.o\n",
        "sub_make/sm.c": "int sm(void) { return 0; }\n",
    }
    for idx in range(20):
        files[f"lib_{idx:02d}/CMakeLists.txt"] = f"project(l{idx:02d})\nadd_library(L{idx:02d} STATIC l.c)\n"
        files[f"lib_{idx:02d}/l.c"] = f"int l{idx:02d}(void) {{ return {idx}; }}\n"
        files[f"app_{idx:02d}/CMakeLists.txt"] = (
            f"project(a{idx:02d})\nadd_executable(A{idx:02d} a.c)\n"
            f"target_link_libraries(A{idx:02d} PRIVATE L{idx:02d})\n"
        )
        files[f"app_{idx:02d}/a.c"] = "int main(void) { return 0; }\n"

    units = _units(tmp_path, files)
    assert len(units) >= 42

    counter = [0]
    real_compile_graph1 = bt._compile_graph1

    def counting_graph1(*args, **kwargs):
        legacy = real_compile_graph1(*args, **kwargs)
        legacy["nodes"] = [_IdCountingNode(node, counter) for node in legacy["nodes"]]
        return legacy

    monkeypatch.setattr(bt, "_compile_graph1", counting_graph1)
    graph = compile_build_topology(units, source_fingerprint="linear-node-join")
    reads = counter[0]
    reverse_graph = compile_build_topology(list(reversed(units)), source_fingerprint="linear-node-join")
    assert graph == reverse_graph
    # validate_build_topology also reads node["build_unit_id"] linearly; quadratic scan would exceed >900 reads.
    assert reads <= 6 * len(units), f"expected linear O(U) node ID lookups, got {reads} for U={len(units)}"


def test_disconnected_multi_root_cmake_trees_scope_targets_and_resolve_linux_conditionals(tmp_path: Path):
    units = _units(tmp_path, {
        "CMakeLists.txt": (
            "cmake_minimum_required(VERSION 3.16)\n"
            "project(studio_monorepo LANGUAGES C CXX)\n"
            "add_library(smoke_cjson STATIC cjson.c)\n"
            "add_library(intake STATIC intake.c)\n"
            "target_link_libraries(intake PUBLIC smoke_cjson)\n"
            "if(UNIX)\n"
            "  add_library(smoke_lz4 STATIC lz4.c)\n"
            "  add_executable(smoke_server srv.c)\n"
            "  target_link_libraries(smoke_server PRIVATE smoke_lz4 smoke_cjson)\n"
            "endif()\n"
            "if(WIN32)\n"
            "  target_link_libraries(intake PUBLIC ws2_32)\n"
            "endif()\n"
            "add_executable(camera-api camera.c)\n"
            "target_link_libraries(camera-api PRIVATE intake pthread m dl)\n"
            "add_executable(media-policy policy.c)\n"
            "target_link_libraries(media-policy PRIVATE intake)\n"
            "add_executable(studio-udp-server udp.c)\n"
            "target_link_libraries(studio-udp-server PRIVATE smoke_cjson)\n"
        ),
        "cjson.c": "int cj(void) { return 1; }\n",
        "intake.c": "int intake_fn(void) { return 1; }\n",
        "lz4.c": "int lz(void) { return 1; }\n",
        "srv.c": "int main(void) { return 0; }\n",
        "camera.c": "int main(void) { return 0; }\n",
        "policy.c": "int main(void) { return 0; }\n",
        "udp.c": "int main(void) { return 0; }\n",
        "app/CMakeLists.txt": (
            "cmake_minimum_required(VERSION 3.22)\n"
            "project(studio_app LANGUAGES C CXX)\n"
            "find_package(PkgConfig REQUIRED)\n"
            "pkg_check_modules(HTTP REQUIRED IMPORTED_TARGET libmicrohttpd)\n"
            "pkg_check_modules(ZIP REQUIRED IMPORTED_TARGET libzip)\n"
            "find_package(nlohmann_json REQUIRED)\n"
            "find_package(OpenSSL REQUIRED)\n"
            "add_library(intake intake.c)\n"
            "target_link_libraries(intake PUBLIC PkgConfig::HTTP PkgConfig::ZIP nlohmann_json::nlohmann_json OpenSSL::SSL OpenSSL::Crypto)\n"
            "add_executable(camera-api main.c)\n"
            "target_link_libraries(camera-api PRIVATE intake PkgConfig::HTTP OpenSSL::SSL OpenSSL::Crypto)\n"
            "include(CTest)\n"
            "if(BUILD_TESTING)\n"
            "  add_executable(media-policy test_main.c)\n"
            "  target_link_libraries(media-policy PRIVATE intake)\n"
            "endif()\n"
        ),
        "app/intake.c": "int intake_app(void) { return 2; }\n",
        "app/main.c": "int main(void) { return 0; }\n",
        "app/test_main.c": "int main(void) { return 0; }\n",
        "gameserver/CMakeLists.txt": (
            "cmake_minimum_required(VERSION 3.22)\n"
            "project(studio_gameserver LANGUAGES C CXX)\n"
            "find_package(nlohmann_json REQUIRED)\n"
            "add_executable(studio-udp-server server.c)\n"
            "target_link_libraries(studio-udp-server PRIVATE nlohmann_json::nlohmann_json)\n"
            "include(CTest)\n"
            "if(BUILD_TESTING)\n"
            "  add_executable(udp-protocol proto_test.c)\n"
            "  target_link_libraries(udp-protocol PRIVATE nlohmann_json::nlohmann_json)\n"
            "endif()\n"
            "if(MSVC)\n"
            "  target_link_libraries(studio-udp-server PRIVATE ws2_32)\n"
            "endif()\n"
        ),
        "gameserver/server.c": "int main(void) { return 0; }\n",
        "gameserver/proto_test.c": "int main(void) { return 0; }\n",
    })
    by_root = {unit["root"]: unit for unit in units}
    assert set(by_root) == {".", "app", "gameserver"}
    by_root["app"]["recipe"]["system_packages"] = [
        "pkg-config", "libmicrohttpd-dev", "libzip-dev", "nlohmann-json3-dev", "libssl-dev",
    ]
    by_root["gameserver"]["recipe"]["system_packages"] = ["nlohmann-json3-dev"]

    graph = compile_build_topology(units, source_fingerprint="snapshot")
    validate_build_topology(graph)
    gap_codes = {gap["code"] for gap in graph["coverage_gaps"]}
    assert gap_codes.isdisjoint({
        "ambiguous_target", "ambiguous_producer", "unresolved_consumer", "unresolved_declaration",
    })
    assert graph["edges"] == []

    refinement = _refinement(graph, units)
    validate_refinement(graph, refinement)
    readiness = ready_build_units(graph, {}, refinement=refinement)
    assert set(readiness["ready"]) == {unit["build_unit_id"] for unit in units}
    assert readiness["blocked"] == []
    for unit in refinement["units"]:
        assert unit["blockers"] == []

    # Fail-closed check: omitting a required -dev package re-blocks the unit on external requirements.
    missing_pkg_units = copy.deepcopy(units)
    for unit in missing_pkg_units:
        if unit["root"] == "app":
            unit["recipe"]["system_packages"] = [
                "pkg-config", "libmicrohttpd-dev", "nlohmann-json3-dev", "libssl-dev",
            ]
    missing_refinement = _refinement(graph, missing_pkg_units)
    app_refined = next(
        u for u in missing_refinement["units"] if u["build_unit_id"] == by_root["app"]["build_unit_id"]
    )
    assert "required_external_interface_unresolved:PkgConfig::ZIP" in app_refined["blockers"]
    assert "active_coverage_gap:external_requirement" in app_refined["blockers"]


def test_cmake_same_tree_ambiguity_remains_fail_closed(tmp_path: Path):
    ambiguous_units = _units(tmp_path / "same_tree", {
        "CMakeLists.txt": (
            "project(dup LANGUAGES C)\n"
            "add_library(dup_target STATIC a.c)\n"
            "add_subdirectory(sub)\n"
        ),
        "a.c": "int a(void) { return 1; }\n",
        "sub/CMakeLists.txt": "add_library(dup_target STATIC b.c)\n",
        "sub/b.c": "int b(void) { return 2; }\n",
    })
    ambiguous_graph = compile_build_topology(ambiguous_units, source_fingerprint="snapshot")
    assert "ambiguous_target" in {gap["code"] for gap in ambiguous_graph["coverage_gaps"]}
    root = next(unit for unit in _refinement(ambiguous_graph, ambiguous_units)["units"]
                if unit["build_unit_id"] == next(u["build_unit_id"] for u in ambiguous_units if u["root"] == "."))
    assert "active_coverage_gap:ambiguous_target" in root["blockers"]


UNREAD = {
    "conditional": ("if(ENABLE_UNBOUNDED_PLUGIN)\nadd_executable(plugin_bin main.c)\nendif()\n",
                    "unresolved_declaration", 3),
    "custom-command": ("add_custom_command(OUTPUT gen.c COMMAND gen)\n", "unresolved_declaration", 2),
    "consumer": ("target_link_libraries(plugin_bin m)\n", "unresolved_consumer", 2),
}


def _gap(tmp_path: Path, body: str, others: dict[str, str], *, hide: str | None = None):
    """The one gap of the root unit's ``body`` and the blockers of the root unit."""
    units = _units(tmp_path, {"CMakeLists.txt": "project(dynamic LANGUAGES C)\n" + body,
                              "main.c": "int main(void) { return 0; }\n", **others})
    units = [unit for unit in units if unit["root"] != hide]
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    validate_build_topology(graph)
    uid = next(unit["build_unit_id"] for unit in units if unit["root"] == ".")
    [gap] = [gap for gap in graph["coverage_gaps"]
             if gap["build_unit_ids"] == [uid] and gap["code"].startswith("unresolved_")]
    refined = next(unit for unit in _refinement(graph, units)["units"] if unit["build_unit_id"] == uid)
    return gap, refined["blockers"]


@pytest.mark.parametrize("case", sorted(UNREAD))
def test_the_only_cmake_unit_records_what_it_could_not_read_and_builds(tmp_path: Path, case):
    body, code, line = UNREAD[case]
    gap, blockers = _gap(tmp_path, body, {})
    assert (gap["code"], gap["blocking"], blockers) == (code, False, [])
    assert [(ref["path"], ref["line"]) for ref in gap["evidence"]] == [("CMakeLists.txt", line)]


@pytest.mark.parametrize("hide", [None, "other"], ids=["separate-unit", "unit-removed-before-planning"])
@pytest.mark.parametrize("case", sorted(UNREAD))
def test_a_cmake_unit_nobody_includes_keeps_unread_declarations_blocking(tmp_path: Path, case, hide):
    body, code, _line = UNREAD[case]
    other = {"other/CMakeLists.txt": "project(other LANGUAGES C)\nadd_library(other STATIC other.c)\n",
             "other/other.c": "int other(void) { return 1; }\n"}
    gap, blockers = _gap(tmp_path, body, other, hide=hide)
    assert (gap["code"], gap["blocking"]) == (code, True)
    assert f"active_coverage_gap:{code}" in blockers


def test_a_cmake_unit_included_literally_is_part_of_the_only_build(tmp_path: Path):
    gap, blockers = _gap(tmp_path, UNREAD["conditional"][0] + "add_subdirectory(part)\n", {
        "part/CMakeLists.txt": "add_library(part STATIC part.c)\n", "part/part.c": "int part(void) { return 1; }\n"})
    assert (gap["blocking"], blockers) == (False, [])


def test_unparsed_text_blocks_the_only_cmake_unit(tmp_path: Path):
    gap, blockers = _gap(tmp_path, "add_executable(app main.c\n", {})
    assert gap["reason"].startswith("unparsed:") and gap["blocking"]
    assert "active_coverage_gap:unresolved_declaration" in blockers


def test_a_unit_without_the_repository_count_keeps_its_gaps_blocking(tmp_path: Path):
    units = _units(tmp_path, {"CMakeLists.txt": "project(p)\n" + UNREAD["conditional"][0], "main.c": "int x;\n"})
    del units[0]["descriptor_facts"]
    graph = compile_build_topology(units, source_fingerprint="snapshot")
    assert [gap["blocking"] for gap in graph["coverage_gaps"] if gap["code"] == "unresolved_declaration"] == [True]


def _cmake_root(tmp_path: Path, text: str):
    graph = compile_build_topology(
        _units(tmp_path, {"CMakeLists.txt": text, "child/CMakeLists.txt": "add_library(A STATIC a.c)\n"}),
        source_fingerprint="snapshot")
    nodes = {node["root"]: node for node in graph["nodes"]}
    return graph, nodes["."], nodes["child"]


@pytest.mark.parametrize("text,lines", [
    pytest.param('if(PATCH STREQUAL "0")\nproject(app VERSION ${MAJOR})\nelse()\n'
                 "project(app VERSION ${MAJOR}.${PATCH})\nendif()\n", [2, 4], id="every-branch"),
    pytest.param("if(A)\nproject(app)\nelseif(B)\nproject(app)\nelse()\n"
                 'message(FATAL_ERROR "unsupported (B)")\nendif()\n', [2, 4], id="other-branch-stops"),
    pytest.param("if(A)\nif(B)\nproject(app)\nelse()\nproject(app)\nendif()\nelse()\nproject(app)\nendif()\n",
                 [3, 5, 8], id="nested"),
    pytest.param("if(A)\nmessage(FATAL_ERROR no)\nendif()\nproject(app VERSION ${MAJOR})\n", [4],
                 id="variable-version"),
])
def test_cmake_project_declared_on_every_path_establishes_ownership(tmp_path: Path, text, lines):
    graph, root, _child = _cmake_root(tmp_path, text)
    assert root["disposition"] == "independent"
    assert sorted(item["line"] for item in root["evidence"] if item["relationship"] == "project") == lines
    assert not [gap for gap in graph["coverage_gaps"]
                if gap["code"] == "unresolved_ownership" and root["build_unit_id"] in gap["build_unit_ids"]]


@pytest.mark.parametrize("text", [
    pytest.param("if(A)\nproject(app)\nelse()\nmessage(WARNING none)\nendif()\n", id="one-branch"),
    pytest.param("if(A)\nproject(app)\nelseif(B)\nproject(app)\nendif()\n", id="no-else"),
    pytest.param("if(A)\nproject(app)\nelse()\nproject(other)\nendif()\n", id="different-names"),
    pytest.param("function(declare)\nproject(app)\nendfunction()\n", id="function"),
    pytest.param("macro(declare)\nproject(app)\nendmacro()\n", id="macro"),
    pytest.param("if(A)\nproject(${NAME})\nelse()\nproject(${NAME})\nendif()\n", id="unresolvable-name"),
    pytest.param("if(A)\nif(B)\nreturn()\nendif()\nproject(app)\nelse()\nproject(app)\nendif()\n",
                 id="early-return"),
    pytest.param("if(UNIX AND (A OR B))\nproject(app)\nendif()\n", id="nested-condition"),
])
def test_cmake_project_missing_on_some_path_never_establishes_ownership(tmp_path: Path, text):
    graph, root, _child = _cmake_root(tmp_path, text)
    assert root["disposition"] == "unresolved"
    assert any(gap["code"] == "unresolved_ownership" and gap["blocking"]
               and root["build_unit_id"] in gap["build_unit_ids"] for gap in graph["coverage_gaps"])


@pytest.mark.parametrize("argument", [
    r'if(LINE MATCHES "([0-9]+)\\.([0-9]+)")' + "\nendif()",
    "if((A AND B) OR (NOT C))\nendif()",
    'message("escaped \\" quote ) project(fake)")',
    "set(TEXT [=[ ) ]] project(fake) \" ]=])",
    "set(TEXT a # comment ) \" (\n b)",
    "#[=[ ) ]] project(fake) \" ]=]",
])
def test_cmake_reader_continues_past_parentheses_inside_arguments(tmp_path: Path, argument):
    graph, root, child = _cmake_root(tmp_path, f"project(app)\n{argument}\nadd_subdirectory(child)\n")
    assert (child["disposition"], child["owner_build_unit_id"]) == ("contained", root["build_unit_id"])
    owned, = [item for item in child["evidence"] if item["relationship"] == "add_subdirectory"]
    assert owned["line"] == 3 + argument.count("\n")
    assert "unresolved_declaration" not in {gap["code"] for gap in graph["coverage_gaps"]}


@pytest.mark.parametrize("text", [
    "add_subdirectory(child\n", 'message("open)\nadd_subdirectory(child)\n',
    "set(X [[open)\nadd_subdirectory(child)\n", "#[[open\nadd_subdirectory(child)\n",
    "stray text\nadd_subdirectory(child)\n", ")\nadd_subdirectory(child)\n",
])
def test_cmake_text_the_reader_cannot_parse_stays_a_blocking_gap(tmp_path: Path, text):
    graph, _root, child = _cmake_root(tmp_path, "project(app)\n" + text)
    assert child["disposition"] == "unresolved"
    gap, = [gap for gap in graph["coverage_gaps"] if gap["code"] == "unresolved_declaration"]
    assert gap["blocking"] and gap["reason"].startswith("unparsed:")
    assert gap["evidence"][0]["line"] == 2
