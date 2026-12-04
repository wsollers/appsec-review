"""Unit regressions for exact-ID build node lookups in topology compilation and target analysis planning."""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.build_discovery import descriptor_package, discover_build_units
from appsec_review.jobs.job_target_analysis_plan.planning import (
    PROPOSAL_SCHEMA,
    deterministic_plan,
    merge_proposal,
    summarize_catalog,
    validate_plan,
    validate_proposal,
)


class _IdCountingNode(dict):
    def __init__(self, mapping: dict[str, Any], counter: list[int]) -> None:
        super().__init__(mapping)
        self._counter = counter

    def __getitem__(self, key: str) -> Any:
        if key == "build_unit_id":
            self._counter[0] += 1
        return super().__getitem__(key)

    def __deepcopy__(self, memo: dict[int, Any]) -> _IdCountingNode:
        return _IdCountingNode(
            {copy.deepcopy(k, memo): copy.deepcopy(v, memo) for k, v in self.items()},
            self._counter,
        )


def _synthetic_catalog(tmp_path: Path, *, unit_pairs: int) -> dict[str, Any]:
    files_map: dict[str, str] = {
        "Makefile": "all:\n\t$(MAKE) -C sub_make\n",
        "sub_make/Makefile": "all:\n\tcc -c sm.c -o sm.o\n",
        "sub_make/sm.c": "int sm(void) { return 0; }\n",
        "contained_parent/CMakeLists.txt": (
            "project(parent_c)\nadd_subdirectory(child)\nadd_executable(parent_bin p.c)\n"
        ),
        "contained_parent/p.c": "int main(void) { return 0; }\n",
        "contained_parent/child/CMakeLists.txt": "add_library(child_lib STATIC c.c)\n",
        "contained_parent/child/c.c": "int child_fn(void) { return 1; }\n",
    }
    for idx in range(unit_pairs):
        files_map[f"comp_{idx:02d}_lib/CMakeLists.txt"] = (
            f"project(lib_{idx:02d})\nadd_library(L_{idx:02d} STATIC l.c)\n"
        )
        files_map[f"comp_{idx:02d}_lib/l.c"] = f"int fn_{idx:02d}(void) {{ return {idx}; }}\n"
        files_map[f"comp_{idx:02d}_app/CMakeLists.txt"] = (
            f"project(app_{idx:02d})\nadd_executable(A_{idx:02d} a.c)\n"
            f"target_link_libraries(A_{idx:02d} PRIVATE L_{idx:02d})\n"
        )
        files_map[f"comp_{idx:02d}_app/a.c"] = "int main(void) { return 0; }\n"

    files = []
    for rel, content in sorted(files_map.items()):
        raw = content.encode()
        full = tmp_path / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(raw)
        files.append({
            "path": rel,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "language": "c" if rel.endswith(".c") else None,
        })

    units = discover_build_units(files)
    for unit in units:
        unit["descriptor_package"] = descriptor_package(tmp_path, unit, files)

    components = [
        {"component_id": "component:root", "root": ".", "manifest": "Makefile"},
        {"component_id": "component:make", "root": "sub_make", "manifest": "sub_make/Makefile"},
        {"component_id": "component:parent", "root": "contained_parent", "manifest": "contained_parent/CMakeLists.txt"},
        *(
            {
                "component_id": f"component:pair_{idx:02d}",
                "root": f"comp_{idx:02d}_app",
                "manifest": f"comp_{idx:02d}_app/CMakeLists.txt",
            }
            for idx in range(unit_pairs)
        ),
    ]
    projects = [
        {"root": unit["root"], "kind": unit["build_system"], "manifest": unit["markers"][0]["path"]}
        for unit in units
    ]
    build_files = [
        {**f, "systems": ["cmake"] if f["path"].endswith("CMakeLists.txt") else ["make"]}
        for f in files
        if f["path"].endswith(("CMakeLists.txt", "Makefile"))
    ]
    return {
        "source_fingerprint": hashlib.sha256(f"catalog-{unit_pairs}".encode()).hexdigest(),
        "catalog_handoff_sha256": "a" * 64,
        "files": files,
        "components": components,
        "projects": projects,
        "build_files": build_files,
        "compile_databases": [],
        "accepted_artifacts": [],
        "build_units": units,
        "gaps": [],
    }


def _bruteforce_first_match(candidates: list[dict[str, Any]], key: str, target_id: str) -> dict[str, Any] | None:
    return next((item for item in candidates if item[key] == target_id), None)


def test_exact_id_node_lookup_matches_bruteforce_across_duplicates_ties_and_gaps(tmp_path: Path) -> None:
    synthetic = [
        {"build_unit_id": "u-1", "rank": "first"},
        {"build_unit_id": "u-2", "rank": "only"},
        {"build_unit_id": "u-1", "rank": "duplicate-second"},
    ]
    indexed: dict[str, dict[str, Any]] = {}
    for entry in synthetic:
        indexed.setdefault(entry["build_unit_id"], entry)
    for probe in ("u-1", "u-2", "u-missing"):
        assert indexed.get(probe) == _bruteforce_first_match(synthetic, "build_unit_id", probe)

    catalog = _synthetic_catalog(tmp_path, unit_pairs=6)
    summary = summarize_catalog(catalog, max_items=200, max_bytes=131072, sample_per_prefix=4)
    plan = deterministic_plan(catalog, summary)
    validate_plan(plan, catalog)

    reversed_catalog = copy.deepcopy(catalog)
    reversed_catalog["build_units"] = list(reversed(reversed_catalog["build_units"]))
    reversed_plan = deterministic_plan(
        reversed_catalog,
        summarize_catalog(reversed_catalog, max_items=200, max_bytes=131072, sample_per_prefix=4),
    )
    validate_plan(reversed_plan, reversed_catalog)

    assert plan["build_topology"]["executable_graph"] == reversed_plan["build_topology"]["executable_graph"]
    assert plan["build_topology"]["evidence_bundle"] == reversed_plan["build_topology"]["evidence_bundle"]
    assert plan["build_topology"]["planning_refinement"] == reversed_plan["build_topology"]["planning_refinement"]
    assert plan["coverage_gaps"] == reversed_plan["coverage_gaps"]


def test_build_plan_publication_and_validation_scale_linearly_without_quadratic_node_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import appsec_review.jobs.build_topology as bt

    counter = [0]
    real_compile_graph1 = bt._compile_graph1

    def counting_graph1(*args: Any, **kwargs: Any) -> dict[str, Any]:
        legacy = real_compile_graph1(*args, **kwargs)
        legacy["nodes"] = [_IdCountingNode(node, counter) for node in legacy["nodes"]]
        return legacy

    monkeypatch.setattr(bt, "_compile_graph1", counting_graph1)

    def measure(unit_pairs: int, subdir: str) -> tuple[int, int, int, int]:
        cat = _synthetic_catalog(tmp_path / subdir, unit_pairs=unit_pairs)
        num_units = len(cat["build_units"])
        summary = summarize_catalog(cat, max_items=300, max_bytes=262144, sample_per_prefix=4)

        counter[0] = 0
        plan = deterministic_plan(cat, summary)
        publish_reads = counter[0]

        first_cmake = next(u for u in cat["build_units"] if u["build_system"] == "cmake" and u["root"] == "comp_00_app")
        proposal = {
            "schema": PROPOSAL_SCHEMA,
            "action": "final",
            "hints": [],
            "abstentions": [
                {"build_unit_id": u["build_unit_id"], "reason": "deferred"}
                for u in cat["build_units"]
                if u["build_unit_id"] != first_cmake["build_unit_id"]
            ],
            "component_proposals": [],
            "build_recipes": [
                {
                    "schema": "appsec-review/build-recipe/1",
                    "build_unit_id": first_cmake["build_unit_id"],
                    "image_profile": "native",
                    "source_dir": first_cmake["root"],
                    "build_dir": f"{first_cmake['root']}/build",
                    "system_packages": [],
                    "environment": {},
                    "dependency_files": [f"{first_cmake['root']}/CMakeLists.txt"],
                    "configure_commands": [["cmake", "-S", first_cmake["root"], "-B", f"{first_cmake['root']}/build"]],
                    "build_commands": [["cmake", "--build", f"{first_cmake['root']}/build"]],
                    "expected_outputs": [f"{first_cmake['root']}/build"],
                    "network_required": False,
                    "reason": "accepted synthetic cmake build recipe",
                }
            ],
        }
        assert validate_proposal(proposal, catalog=cat) == []

        counter[0] = 0
        merged = merge_proposal(plan, proposal, cat)
        merge_reads = counter[0]

        counter[0] = 0
        validate_plan(merged, cat)
        validate_reads = counter[0]
        return num_units, publish_reads, merge_reads, validate_reads

    n_small, pub_small, merge_small, val_small = measure(12, "small")
    n_large, pub_large, merge_large, val_large = measure(24, "large")
    assert n_large >= 50

    assert pub_large <= 8 * n_large, f"_publish_build_graph performed quadratic node scans: {pub_large} for U={n_large}"
    assert merge_large <= 8 * n_large, f"merge_proposal performed quadratic node scans: {merge_large} for U={n_large}"
    assert val_large <= 8 * n_large, f"validate_plan performed quadratic node scans: {validate_reads_msg(val_large, n_large)}"
    assert pub_large / max(pub_small, 1) < 2.3, f"non-linear publish scaling: {pub_small} -> {pub_large}"
    assert val_large / max(val_small, 1) < 2.3, f"non-linear validate scaling: {val_small} -> {val_large}"


def validate_reads_msg(reads: int, n_units: int) -> str:
    return f"{reads} for U={n_units}"
