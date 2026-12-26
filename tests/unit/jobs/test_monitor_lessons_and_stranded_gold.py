"""Focused unit regressions for Stream 4 monitor lessons and stranded-gold fixes:
1. Stranded-gold tool wiring, guidance registry grants, populated_review_tools,
   RetrievalCore._TOOL_INDEXES["query_debug_symbols"], and query_owasp_gaps sealed fallback.
2. blint 3.4.0 security_properties stack-canary False retention and legacy fallback.
3. CMake parent subsumption (add_subdirectory + parent-compiled sources) in planning.py.
4. LLVM_IR flow graph finite-distance-before-None sort order in producers.py.
5. Zero-input NOT_APPLICABLE fast-skips without container launches across all 4 jobs.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

from appsec_review.blint_report import assemble as assemble_blint_report
from appsec_review.config import load_config
from appsec_review.config.host_pins import HostPins, host_pins_path, serialize_host_pins
from appsec_review.container_runtime import ContainerExecutor
from appsec_review.guidance import compose_bundle, load_registry, verify_bundle
from appsec_review.guidance.cards import populated_review_tools, review_population
from appsec_review.indexing.store import ShardSet, accepted_handoff
from appsec_review.jobs.artifacts import (
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    CATALOG_DOCUMENTS,
    LANGUAGE_BUILD_RECEIPTS,
    OWASP_CONTROL_GAPS,
    REVIEW_INTAKE,
    SOURCE_FILES,
)
from appsec_review.jobs.build_discovery import descriptor_package, discover_build_units
from appsec_review.jobs.engineering_contracts import (
    PROFILE_DATA_HANDOFF_SCHEMA,
    TEST_COVERAGE_HANDOFF_SCHEMA,
)
from appsec_review.jobs.job_binary_evidence_indexing import (
    build_job as build_binary_evidence_job,
    load_accepted_binary_evidence,
)
from appsec_review.jobs.job_ci_configuration_analysis.job import (
    build_job as build_ci_job,
)
from appsec_review.jobs.job_code_graph_index.producers import (
    MAX_FLOW_FUNCTIONS,
    ProducerRows,
    _flow_rows,
)
from appsec_review.jobs.job_profile_data import (
    build_job as build_profile_job,
    load_accepted_profile_data,
)
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.jobs.job_target_analysis_plan.planning import (
    PROPOSAL_SCHEMA,
    deterministic_plan,
    merge_proposal,
    summarize_catalog,
    validate_plan,
    validate_proposal,
)
from appsec_review.jobs.job_test_coverage import (
    build_job as build_coverage_job,
    load_accepted_test_coverage,
)
from appsec_review.owasp_workbench.engine import OWASP_GAP_SCHEMA
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    write_manifest,
)
from appsec_review.retrieval.core import retrieval_caller
from appsec_review.retrieval.index import IndexSelection, load_verified_manifest
from appsec_review.retrieval.workers import open_worker_core
from appsec_review.review.capability import Authorized, CellCapability, TOOL_INDEXES
from appsec_review.review.models import Role
from appsec_review.runtime.artifacts import (
    flip_current_symlink,
    read_instance_status,
    seal_tree,
    unseal_tree,
    write_instance_status,
)
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import atomic_json, file_sha256
from tests.container_fixture import copy_containers
from tests.host_pins_support import fixture_bindings, fixture_preinstalled


REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "4f8b92e17c3305d21a6091e84b7320c9a556f41e821c07d91103ab45ef8091cc"


def _run_identity(run_root: Path, path: Path) -> dict[str, Any]:
    return {
        "path": path.resolve().relative_to(run_root.resolve()).as_posix(),
        "sha256": file_sha256(path),
        "size_bytes": path.stat().st_size,
    }


def _isolated_config(root: Path):
    cfg_dir = root / "cfg_repo"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "appsec-review.toml").write_bytes((REPO_ROOT / "appsec-review.toml").read_bytes())
    copy_containers(REPO_ROOT, cfg_dir)
    pins_file = host_pins_path(cfg_dir)
    host_pins = (
        None
        if pins_file.exists()
        else HostPins(pins_file, serialize_host_pins(fixture_bindings(), fixture_preinstalled()))
    )
    return load_config(cfg_dir / "appsec-review.toml", host_pins=host_pins)


# ---------------------------------------------------------------------------
# Finding 1: Stranded-gold tool wiring, guidance registry, debug_symbols, OWASP fallback
# ---------------------------------------------------------------------------


def test_capability_and_populated_tools_unlock_doc_drift_and_sca_reachability() -> None:
    assert TOOL_INDEXES["query_doc_drift"] == frozenset({"precomputed", "observations"})
    assert TOOL_INDEXES["query_sca_reachability"] == frozenset(
        {"precomputed", "components", "observations", "inventory"}
    )

    granted_indexes = ("precomputed", "components", "inventory", "source", "artifacts")
    assert "observations" not in granted_indexes

    cap = CellCapability.issue(
        run_id="2026-12-17-0001",
        manifest_sha256="a" * 64,
        package_id="pkg-blind-001",
        package_sha256="b" * 64,
        role=Role.INDEPENDENT_VERIFIER,
        round=1,
        tools=("query_doc_drift", "query_sca_reachability", "query_artifacts", "read_excerpt"),
        indexes=granted_indexes,
        entity_prefixes=("asr:source_span:", "asr:component:"),
        max_queries=16,
        max_turns=6,
        page_size=20,
        max_depth=4,
        scanner_blind=True,
    )

    auth_drift = cap.authorize({"tool": "query_doc_drift", "parameters": {}})
    auth_sca = cap.authorize({"tool": "query_sca_reachability", "parameters": {}})
    auth_art = cap.authorize({"tool": "query_artifacts", "parameters": {}})
    assert isinstance(auth_drift, Authorized) and auth_drift.tool == "query_doc_drift"
    assert isinstance(auth_sca, Authorized) and auth_sca.tool == "query_sca_reachability"
    assert isinstance(auth_art, Authorized) and auth_art.tool == "query_artifacts"

    class _InventoryStub:
        def dataset_inventory(self, indexes: list[str]) -> dict[str, list[dict[str, Any]]]:
            rows: dict[str, list[dict[str, Any]]] = {
                "precomputed": [
                    {
                        "shard_id": "doc-ctx",
                        "sha256": "1" * 64,
                        "entity_count": 3,
                        "kind_counts": {"precomputed_fact": 3},
                        "producer": {"job": "job_review_data_indexing", "query_set": "document_context"},
                        "coverage_gaps": [],
                    }
                ],
                "components": [
                    {
                        "shard_id": "dep-comp",
                        "sha256": "2" * 64,
                        "entity_count": 4,
                        "kind_counts": {"component": 4},
                        "producer": {"job": "job_dependency_intelligence"},
                        "coverage_gaps": [],
                    }
                ],
                "artifacts": [
                    {
                        "shard_id": "art-cat",
                        "sha256": "3" * 64,
                        "entity_count": 2,
                        "kind_counts": {"artifact": 2},
                        "producer": {"job": "job_artifact_indexing"},
                        "coverage_gaps": [],
                    }
                ],
                "source": [
                    {
                        "shard_id": "src-default",
                        "sha256": "4" * 64,
                        "entity_count": 10,
                        "kind_counts": {"source_file": 10},
                        "producer": {"job": "job_target_catalog"},
                        "coverage_gaps": [],
                    }
                ],
                "inventory": [],
            }
            return {idx: rows.get(idx, []) for idx in indexes}

    population = review_population(_InventoryStub(), granted_indexes)
    assert population["document_context"]["known_row_count"] == 3
    assert population["dependency_advisories"]["known_row_count"] == 4
    assert population["artifacts"]["known_row_count"] == 2

    retained = populated_review_tools(
        ("query_doc_drift", "query_sca_reachability", "query_artifacts", "query_observations"),
        granted_indexes,
        population,
    )
    assert "query_doc_drift" in retained
    assert "query_sca_reachability" in retained
    assert "query_artifacts" in retained
    assert "query_observations" not in retained


def test_guidance_registry_isr_and_club_tool_grants_and_bundle_composition() -> None:
    registry = load_registry(REPO_ROOT)
    roles = registry["roles"]

    isr_roles = (
        "red_team_analyst",
        "hypothesis_hunter",
        "blue_team_refuter",
        "independent_verifier",
        "adjudication_judge",
    )
    expected_isr_grants = {"query_sca_reachability", "query_artifacts", "query_change_context"}
    for role_name in isr_roles:
        role_tools = set(roles[role_name]["tools"])
        missing = expected_isr_grants - role_tools
        assert not missing, f"{role_name} missing expected tool grants: {sorted(missing)}"

    club_roles = (
        "club_team_lead",
        "club_outside_in_reviewer",
        "club_inside_out_reviewer",
        "club_blue_challenger",
    )
    for club_role in club_roles:
        club_tools = set(roles[club_role]["tools"])
        assert "query_artifacts" in club_tools, f"{club_role} must retain query_artifacts"
        assert "query_sca_reachability" not in club_tools, f"{club_role} must stay advisory-blind"
        assert "query_observations" not in club_tools, f"{club_role} must stay SAST-blind"
        assert "query_codeql" not in club_tools, f"{club_role} must stay CodeQL-alert-blind"

    tax_dir = REPO_ROOT / "data" / "reference" / "taxonomy"
    vocabulary = load_vocabulary(tax_dir / "vocabulary.json", file_sha256(tax_dir / "vocabulary.json"))
    crosswalk = load_crosswalk(
        tax_dir / "crosswalk.json", file_sha256(tax_dir / "crosswalk.json"), vocabulary
    )

    isr_cases = (
        ("red_team_analyst", "memory_safety_native", "lead_red_stack"),
        ("hypothesis_hunter", "memory_safety_native", "sink_up"),
        ("blue_team_refuter", "memory_safety_native", "blue_control"),
        ("independent_verifier", "memory_safety_native", "blind_verifier"),
        ("adjudication_judge", "generalist", "adjudicate_claim"),
    )
    for role_name, persona, task_name in isr_cases:
        bundle = compose_bundle(
            REPO_ROOT,
            role=role_name,
            persona=persona,
            stack="cpp_rpc_service",
            task=task_name,
            task_input={"package_id": "pkg-isr-1"},
            capability={
                "granted_tools": [
                    "find",
                    "query_artifacts",
                    "query_change_context",
                    "query_sca_reachability",
                    "read_excerpt",
                ],
                "receipt_id": f"cap-{role_name}",
            },
            vocabulary=vocabulary,
            crosswalk=crosswalk,
        )
        assert verify_bundle(bundle) == bundle["sha256"]

    club_cases = (
        ("club_team_lead", "select_and_frame_area"),
        ("club_outside_in_reviewer", "outside_in_reading"),
        ("club_inside_out_reviewer", "inside_out_reading"),
        ("club_blue_challenger", "embedded_blue_challenge"),
    )
    for club_role, club_task in club_cases:
        club_bundle = compose_bundle(
            REPO_ROOT,
            role=club_role,
            persona="memory_safety_native",
            stack="cpp_rpc_service",
            task=club_task,
            task_input={"cohort": "club-cohort-1"},
            capability={
                "granted_tools": ["find", "query_artifacts", "read_excerpt"],
                "receipt_id": f"cap-{club_role}",
            },
            vocabulary=vocabulary,
            crosswalk=crosswalk,
            job="independent-review-club",
        )
        assert verify_bundle(club_bundle) == club_bundle["sha256"]


def test_retrieval_core_debug_symbols_index_and_owasp_gaps_sealed_fallback(tmp_path: Path) -> None:
    try:
        assert RetrievalCore._TOOL_INDEXES["query_debug_symbols"] == ('debug_symbols',)

        runs_dir = tmp_path / "runs"
        run_id = "2026-12-17-0001"
        run_root = runs_dir / run_id
        run_root.mkdir(parents=True, exist_ok=True)

        prec_shard_path = (
            run_root
            / "jobs/job_review_data_indexing/default/attempt_0001/out/precomputed_shards"
            / ("1" * 64 + ".sqlite")
        )
        prec_builder = IndexBuilder(
            prec_shard_path,
            name="precomputed",
            fingerprint="1" * 64,
            target_snapshot=SNAPSHOT,
            shard_id="control_evidence",
        )
        prec_builder.add_coverage("control_evidence", "unavailable", "no precomputed rows")
        prec_sha = prec_builder.build()

        comp_shard_path = (
            run_root
            / "jobs/job_target_catalog/default/attempt_0001/out/components"
            / ("2" * 64 + ".sqlite")
        )
        comp_builder = IndexBuilder(
            comp_shard_path,
            name="components",
            fingerprint="2" * 64,
            target_snapshot=SNAPSHOT,
            shard_id="components-default",
        )
        comp_id = LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "comp:rng"})
        comp_builder.add_entity(
            EntityRecord(comp_id, "comp:rng", "rng", "PRNG subsystem", {"component_id": "comp:rng"})
        )
        comp_builder.add_coverage("components", "complete")
        comp_sha = comp_builder.build()

        manifest_path = run_root / "data" / "retrieval" / "index-manifest.json"
        write_manifest(
            manifest_path,
            run_id=run_id,
            target_snapshot=SNAPSHOT,
            target_root=tmp_path,
            indexes=(
                IndexIdentity(
                    "precomputed",
                    "appsec-review/retrieval-index/2",
                    prec_sha,
                    "1" * 64,
                    prec_shard_path.relative_to(run_root).as_posix(),
                    {"job": "job_review_data_indexing", "query_set": "control_evidence"},
                    (),
                    "control_evidence",
                ),
                IndexIdentity(
                    "components",
                    "appsec-review/retrieval-index/2",
                    comp_sha,
                    "2" * 64,
                    comp_shard_path.relative_to(run_root).as_posix(),
                    {"job": "job_target_catalog"},
                    (),
                    "components-default",
                ),
            ),
        )
        manifest_sha = file_sha256(manifest_path)

        owasp_attempt = run_root / "jobs/job_owasp_control_assessment/default/attempt_0001"
        owasp_out = owasp_attempt / "out" / OWASP_CONTROL_GAPS.name
        owasp_out.mkdir(parents=True, exist_ok=True)

        src_span_id = LogicalIdentity.derive(
            EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "src/rng.c", "start_line": 14, "end_line": 22}
        ).value
        obs_span_id = LogicalIdentity.derive(
            EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"tool": "semgrep", "id": "obs-rng-1"}
        ).value
        obs_only_id = LogicalIdentity.derive(
            EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"tool": "semgrep", "id": "obs-auth-2"}
        ).value

        owasp_doc = {
            "schema": OWASP_GAP_SCHEMA,
            "run_id": run_id,
            "source_fingerprint": SNAPSHOT,
            "assessment_mode": "assessment",
            "coverage_gaps": [],
            "control_gaps": [
                {
                    "gap_id": "owasp-gap:tp-c19",
                    "row_id": "row-tp-c19",
                    "control_identity": "asvs:5.0:V6.3.1",
                    "asvs_id": "V6.3.1",
                    "component_id": "comp:rng",
                    "control_status": "not_satisfied",
                    "verification_status": "independently_assessed",
                    "lead_eligible": True,
                    "cwe_ids": ["CWE-338"],
                    "mechanisms": ["TP-C19 non-cryptographic xorshift PRNG seeds session tokens"],
                    "subject_spans": [
                        {
                            "path": "src/rng.c",
                            "start_line": 14,
                            "end_line": 22,
                            "citation_type": "primary",
                            "evidence_reference": {
                                "schema": "appsec-review/owasp-evidence-reference/1",
                                "source_identity": src_span_id,
                                "publication": {"index": "source"},
                            },
                        },
                        {
                            "path": "src/rng.c",
                            "start_line": 15,
                            "end_line": 15,
                            "citation_type": "corroborating",
                            "evidence_reference": {
                                "schema": "appsec-review/owasp-evidence-reference/1",
                                "source_identity": obs_span_id,
                                "publication": {"index": "observations"},
                            },
                        },
                    ],
                },
                {
                    "gap_id": "owasp-gap:obs-only",
                    "row_id": "row-obs-only",
                    "control_identity": "asvs:5.0:V2.2.1",
                    "asvs_id": "V2.2.1",
                    "component_id": "comp:rng",
                    "control_status": "not_satisfied",
                    "verification_status": "independently_assessed",
                    "lead_eligible": False,
                    "cwe_ids": ["CWE-307"],
                    "mechanisms": ["Scanner-only observation span"],
                    "subject_spans": [
                        {
                            "path": "src/auth.c",
                            "start_line": 30,
                            "end_line": 34,
                            "evidence_reference": {
                                "schema": "appsec-review/owasp-evidence-reference/1",
                                "source_identity": obs_only_id,
                                "publication": {"index": "observations"},
                            },
                        }
                    ],
                },
                {
                    "gap_id": "owasp-gap:unverified",
                    "row_id": "row-unverified",
                    "control_identity": "asvs:5.0:V8.1.1",
                    "asvs_id": "V8.1.1",
                    "component_id": "comp:rng",
                    "control_status": "not_satisfied",
                    "verification_status": "unverified",
                    "lead_eligible": False,
                    "cwe_ids": ["CWE-200"],
                    "mechanisms": ["Unverified hypothesis must be excluded when verified_only=True"],
                    "subject_spans": [
                        {
                            "path": "src/rng.c",
                            "start_line": 40,
                            "end_line": 41,
                            "evidence_reference": {
                                "schema": "appsec-review/owasp-evidence-reference/1",
                                "source_identity": src_span_id,
                                "publication": {"index": "source"},
                            },
                        }
                    ],
                },
            ],
        }
        atomic_json(owasp_out / "owasp-control-gaps.json", owasp_doc)
        write_instance_status(
            owasp_attempt,
            run_id=run_id,
            job_id="job_owasp_control_assessment",
            instance="default",
            attempt_id="attempt_0001",
            terminal_status="SUCCEEDED",
            source_fingerprint=SNAPSHOT,
            started_at="2026-12-17T00:00:00+00:00",
            completed_at="2026-12-17T00:00:01+00:00",
            duration_ms=100,
        )
        seal_tree(owasp_attempt / "out")
        flip_current_symlink(owasp_attempt.parent, "attempt_0001")

        core = RetrievalCore(
            runs_dir, run_id, manifest_path=manifest_path, manifest_sha256=manifest_sha
        )
        with retrieval_caller(job_id="job_inference_security_review", caller_kind="unit_test"):
            res_all = core.query_owasp_gaps()
            results = res_all["results"]
            assert len(results) == 2
            gap_ids = {item["payload"]["result"]["gap_id"] for item in results}
            assert gap_ids == {"owasp-gap:tp-c19", "owasp-gap:obs-only"}

            tp_c19 = next(
                item for item in results if item["payload"]["result"]["gap_id"] == "owasp-gap:tp-c19"
            )
            parsed_id = LogicalIdentity.parse(tp_c19["identity"])
            assert parsed_id.kind is EntityKind.PRECOMPUTED_FACT
            assert tp_c19["identity"].startswith("asr:precomputed_fact:")
            assert tp_c19["payload"]["subject_identity"] == comp_id.value
            assert tp_c19["payload"]["subject_path"] == "src/rng.c"
            assert tp_c19["payload"]["result"]["verified_gap"] is True
            assert len(tp_c19["payload"]["result"]["evidence"]) == 2

            by_ctrl = core.query_owasp_gaps(control_id="V6.3.1")
            assert [r["identity"] for r in by_ctrl["results"]] == [tp_c19["identity"]]

            page_1 = core.query_owasp_gaps(limit=1)
            assert len(page_1["results"]) == 1
            next_cur = page_1["pagination"]["next_cursor"]
            assert isinstance(next_cur, str) and len(next_cur) > 0
            page_2 = core.query_owasp_gaps(limit=1, cursor=next_cur)
            assert len(page_2["results"]) == 1
            assert page_2["pagination"]["next_cursor"] is None
            assert {
                page_1["results"][0]["identity"],
                page_2["results"][0]["identity"],
            } == {r["identity"] for r in results}

        pop = review_population(core, ("precomputed", "components"))
        assert pop["control_evidence"]["known_row_count"] == 3
        assert pop["control_evidence"]["availability"] == "available"
        assert "query_owasp_gaps" in populated_review_tools(
            ("query_owasp_gaps",), ("precomputed", "components"), pop
        )
        with open_worker_core(core.run_root, manifest_path=manifest_path, manifest_sha256=manifest_sha) as in_workers:
            assert review_population(in_workers, ("precomputed", "components")) == pop

        blind_selection = IndexSelection(
            (
                ("job_review_data_indexing", "precomputed"),
                ("job_target_catalog", "components"),
            )
        )
        blind_core = RetrievalCore(
            runs_dir,
            run_id,
            manifest_path=manifest_path,
            manifest_sha256=manifest_sha,
            selection=blind_selection,
        )
        with retrieval_caller(job_id="job_independent_review_club", caller_kind="unit_test"):
            blind_res = blind_core.query_owasp_gaps()
            assert [r["payload"]["result"]["gap_id"] for r in blind_res["results"]] == [
                "owasp-gap:tp-c19"
            ]
            blind_ev = blind_res["results"][0]["payload"]["result"]["evidence"]
            assert [e["source_identity"] for e in blind_ev] == [src_span_id]
    finally:
        unseal_tree(tmp_path)


# ---------------------------------------------------------------------------
# Finding 2: blint 3.4.0 security_properties stack-canary False retention
# ---------------------------------------------------------------------------


def test_blint_report_preserves_security_properties_false_canary_and_legacy_fallback(
    tmp_path: Path,
) -> None:
    dir_340 = tmp_path / "blint_340"
    dir_340.mkdir(parents=True, exist_ok=True)
    (dir_340 / "gameserver-metadata.json").write_text(
        json.dumps(
            {
                "file_path": "build/gameserver",
                "binary_type": "ELF",
                "exe_type": "ELF64",
                "machine_type": "x86_64",
                "security_properties": {
                    "canary": False,
                    "pie": True,
                    "nx": True,
                    "relro": "partial",
                    "rpath": False,
                    "stripped": False,
                    "fortify": False,
                },
                "functions": [{"name": "heavy_symbol_payload"}],
            }
        ),
        encoding="utf-8",
    )

    assembled_340 = assemble_blint_report(dir_340)
    assert assembled_340["analyzed_count"] == 1
    entry = assembled_340["analyzed"][0]
    assert type(entry["has_canary"]) is bool and entry["has_canary"] is False
    assert type(entry["is_pie"]) is bool and entry["is_pie"] is True
    assert type(entry["has_nx"]) is bool and entry["has_nx"] is True
    assert entry["relro"] == "partial"
    assert type(entry["rpath"]) is bool and entry["rpath"] is False
    assert type(entry["stripped"]) is bool and entry["stripped"] is False
    assert type(entry["fortify"]) is bool and entry["fortify"] is False
    assert type(entry["security_properties"]["canary"]) is bool
    assert entry["security_properties"]["canary"] is False
    assert "functions" not in entry

    dir_legacy = tmp_path / "blint_legacy"
    dir_legacy.mkdir(parents=True, exist_ok=True)
    (dir_legacy / "legacy-bin-metadata.json").write_text(
        json.dumps(
            {
                "file_path": "bin/legacy",
                "binary_type": "ELF",
                "has_canary": False,
                "fortify": True,
                "is_pie": False,
                "has_nx": True,
            }
        ),
        encoding="utf-8",
    )
    assembled_legacy = assemble_blint_report(dir_legacy)
    assert assembled_legacy["analyzed_count"] == 1
    leg_entry = assembled_legacy["analyzed"][0]
    assert type(leg_entry["has_canary"]) is bool and leg_entry["has_canary"] is False
    assert type(leg_entry["fortify"]) is bool and leg_entry["fortify"] is True
    assert type(leg_entry["is_pie"]) is bool and leg_entry["is_pie"] is False
    assert type(leg_entry["has_nx"]) is bool and leg_entry["has_nx"] is True
    assert "security_properties" not in leg_entry


# ---------------------------------------------------------------------------
# Finding 3: CMake parent subsumption in planning.py
# ---------------------------------------------------------------------------


def test_cmake_parent_subsumes_add_subdirectory_and_compiled_child_units_only(
    tmp_path: Path,
) -> None:
    target_dir = tmp_path / "cmake_target"
    files_text = {
        "CMakeLists.txt": (
            "cmake_minimum_required(VERSION 3.20)\n"
            "project(root_suite C)\n"
            "# add_subdirectory(tools/independent)\n"
            "#[[\n"
            "add_subdirectory(tools/independent)\n"
            "]]\n"
            "if(FALSE)\n"
            "  add_subdirectory(tools/independent)\n"
            "endif()\n"
            "add_subdirectory(app)\n"
            "add_executable(gameserver_top gameserver/src/server.c)\n"
        ),
        "app/CMakeLists.txt": "add_executable(app_bin main.c)\n",
        "app/main.c": "int main(void) { return 0; }\n",
        "gameserver/CMakeLists.txt": (
            "project(gameserver C)\n"
            "add_executable(gameserver src/server.c)\n"
        ),
        "gameserver/src/server.c": "int main(void) { return 0; }\n",
        "tools/independent/CMakeLists.txt": (
            "cmake_minimum_required(VERSION 3.20)\n"
            "project(independent_tool C)\n"
            "add_executable(indep tool.c)\n"
        ),
        "tools/independent/tool.c": "int main(void) { return 0; }\n",
    }

    catalog_files: list[dict[str, Any]] = []
    build_files: list[dict[str, Any]] = []
    for rel_path, content in sorted(files_text.items()):
        raw = content.encode("utf-8")
        out_file = target_dir / rel_path
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_bytes(raw)
        entry = {
            "path": rel_path,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "language": "C" if rel_path.endswith(".c") else None,
        }
        catalog_files.append(entry)
        if rel_path.endswith("CMakeLists.txt"):
            build_files.append({**entry, "systems": ["cmake"]})

    units = discover_build_units(catalog_files)
    for unit in units:
        unit["descriptor_package"] = descriptor_package(target_dir, unit, catalog_files)

    units_by_root = {str(u["root"]): u for u in units}
    assert set(units_by_root) == {".", "app", "gameserver", "tools/independent"}
    root_id = str(units_by_root["."]["build_unit_id"])
    app_id = str(units_by_root["app"]["build_unit_id"])
    gs_id = str(units_by_root["gameserver"]["build_unit_id"])
    indep_id = str(units_by_root["tools/independent"]["build_unit_id"])

    catalog = {
        "source_fingerprint": SNAPSHOT,
        "catalog_handoff_sha256": "c" * 64,
        "files": catalog_files,
        "components": [
            {"component_id": "comp:root", "root": ".", "manifest": "CMakeLists.txt"},
            {"component_id": "comp:app", "root": "app", "manifest": "app/CMakeLists.txt"},
            {
                "component_id": "comp:gameserver",
                "root": "gameserver",
                "manifest": "gameserver/CMakeLists.txt",
            },
            {
                "component_id": "comp:indep",
                "root": "tools/independent",
                "manifest": "tools/independent/CMakeLists.txt",
            },
        ],
        "projects": [],
        "build_files": build_files,
        "compile_databases": [],
        "accepted_artifacts": [],
        "build_units": units,
        "gaps": [],
    }

    summary = summarize_catalog(catalog, max_items=200, max_bytes=65536, sample_per_prefix=10)
    assert {str(u["build_unit_id"]) for u in summary["build_units"]} == {root_id, indep_id}
    sum_subsumed = {str(r["build_unit_id"]): r for r in summary["subsumed_build_units"]}
    assert set(sum_subsumed) == {app_id, gs_id}
    assert sum_subsumed[app_id]["via"] == "add_subdirectory"
    assert sum_subsumed[gs_id]["via"] == "parent_compiled_sources"

    plan = deterministic_plan(catalog, summary)
    validate_plan(plan, catalog)
    det_actions = {str(a["build_unit_id"]): a for a in plan["build_topology"]["build_actions"]}
    assert set(det_actions) == {root_id, indep_id}
    det_subsumed = {
        str(r["build_unit_id"]): r for r in plan["build_topology"]["subsumed_build_units"]
    }
    assert set(det_subsumed) == {app_id, gs_id}
    assert det_subsumed[app_id]["subsumed_by"] == root_id
    assert det_subsumed[gs_id]["subsumed_by"] == root_id
    assert "dropped_standalone_recipe" not in det_subsumed[app_id]

    def _recipe(unit_obj: dict[str, Any], *, apt_packages: list[str]) -> dict[str, Any]:
        u_root = str(unit_obj["root"])
        b_dir = "build" if u_root == "." else f"{u_root}/build"
        marker_path = str(unit_obj["markers"][0]["path"])
        return {
            "schema": "appsec-review/build-recipe/1",
            "build_unit_id": str(unit_obj["build_unit_id"]),
            "image_profile": "native",
            "source_dir": u_root,
            "build_dir": b_dir,
            "system_packages": apt_packages,
            "environment": {},
            "dependency_files": [marker_path],
            "configure_commands": [["cmake", "-S", u_root, "-B", b_dir]],
            "build_commands": [["cmake", "--build", b_dir]],
            "expected_outputs": [b_dir],
            "network_required": False,
            "reason": f"CMake build for {u_root}",
        }

    minimal_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "action": "final",
        "component_proposals": [],
        "build_recipes": [
            _recipe(units_by_root["."], apt_packages=["libssl-dev"]),
            _recipe(units_by_root["tools/independent"], apt_packages=[]),
        ],
        "hints": [],
        "abstentions": [],
    }
    assert validate_proposal(minimal_proposal, catalog=catalog) == []

    redundant_proposal = {
        **copy.deepcopy(minimal_proposal),
        "build_recipes": [
            _recipe(units_by_root["."], apt_packages=["libssl-dev"]),
            _recipe(units_by_root["app"], apt_packages=["libcurl4-openssl-dev"]),
            _recipe(units_by_root["gameserver"], apt_packages=["zlib1g-dev", "libsodium-dev"]),
            _recipe(units_by_root["tools/independent"], apt_packages=["pkg-config"]),
        ],
    }
    assert validate_proposal(redundant_proposal, catalog=catalog) == []

    merged = merge_proposal(plan, redundant_proposal, catalog)
    validate_plan(merged, catalog)

    merged_actions = {
        str(a["build_unit_id"]): a for a in merged["build_topology"]["build_actions"]
    }
    assert set(merged_actions) == {root_id, indep_id}
    assert merged_actions[root_id]["recipe"]["system_packages"] == ["libssl-dev"]
    assert merged_actions[indep_id]["recipe"]["system_packages"] == ["pkg-config"]

    merged_subsumed = {
        str(r["build_unit_id"]): r for r in merged["build_topology"]["subsumed_build_units"]
    }
    assert set(merged_subsumed) == {app_id, gs_id}
    for cid, expected_via in ((app_id, "add_subdirectory"), (gs_id, "parent_compiled_sources")):
        rec = merged_subsumed[cid]
        assert rec["subsumed_by"] == root_id
        assert rec["parent_root"] == "."
        assert rec["provenance"] == "deterministic-cmake-subsumption"
        assert rec["via"] == expected_via
        assert rec["dropped_standalone_recipe"] is True


# ---------------------------------------------------------------------------
# Finding 4: LLVM_IR None distance sort order in producers.py
# ---------------------------------------------------------------------------


def test_llvm_ir_flow_rows_sort_finite_distances_before_none(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-0004"
    shard_path = (
        run_root
        / "jobs/job_cpp_compiled_analysis/default/attempt_0001/out/llvm_ir"
        / ("5" * 64 + ".sqlite")
    )
    builder = IndexBuilder(
        shard_path,
        name="compiled",
        fingerprint="5" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="llvm-ir-u1",
    )

    for idx in range(205):
        fn_name = f"unranked_none_{idx:03d}"
        ident = LogicalIdentity.derive(EntityKind.IR_ENTITY, SNAPSHOT, {"fn": fn_name})
        builder.add_entity(
            EntityRecord(
                ident,
                f"ir:{fn_name}",
                fn_name,
                fn_name,
                {"distance": None, "flow": {"blocks": [0], "edges": []}},
            )
        )
    for idx in range(5):
        fn_name = f"unranked_missing_{idx:03d}"
        ident = LogicalIdentity.derive(EntityKind.IR_ENTITY, SNAPSHOT, {"fn": fn_name})
        builder.add_entity(
            EntityRecord(
                ident,
                f"ir:{fn_name}",
                fn_name,
                fn_name,
                {"flow": {"blocks": [0], "edges": []}},
            )
        )

    ranked_specs = (
        ("ranked_seed_d0", {"distance": 0, "seeded": True, "flow": {"blocks": [0, 1], "edges": [[0, 1]]}}),
        ("ranked_hop_d1", {"distance": 1, "flow": {"blocks": [0], "edges": []}}),
        ("ranked_hop_d2", {"distance": 2, "flow": {"blocks": [0], "edges": []}}),
        ("ranked_sink_d3", {"distance": None, "sink_distance": 3, "flow": {"blocks": [0], "edges": []}}),
    )
    for fn_name, payload in ranked_specs:
        ident = LogicalIdentity.derive(EntityKind.IR_ENTITY, SNAPSHOT, {"fn": fn_name})
        builder.add_entity(EntityRecord(ident, f"ir:{fn_name}", fn_name, fn_name, payload))

    builder.add_coverage("llvm_ir", "complete")
    shard_sha = builder.build()

    shard_desc = {
        "name": "compiled",
        "schema": "appsec-review/retrieval-index/2",
        "sha256": shard_sha,
        "fingerprint": "5" * 64,
        "relative_path": shard_path.relative_to(run_root).as_posix(),
        "producer": {"job": "job_cpp_compiled_analysis", "producer": "llvm_ir"},
        "gaps": [],
        "shard_id": "llvm-ir-u1",
    }
    shard_set = ShardSet(run_root, (shard_desc,))
    out = ProducerRows()
    scope = {"scope_id": "codeql:cpp:u1", "language": "cpp", "build_unit_id": "build-unit-u1"}

    _flow_rows(shard_set, (shard_desc,), scope, SNAPSHOT, out)

    assert len(out.entities) == MAX_FLOW_FUNCTIONS == 200
    top_four = [(ent.name, ent.payload["distance"]) for ent in out.entities[:4]]
    assert top_four == [
        ("ranked_seed_d0", 0),
        ("ranked_hop_d1", 1),
        ("ranked_hop_d2", 2),
        ("ranked_sink_d3", 3),
    ]
    assert all(ent.payload["distance"] is None for ent in out.entities[4:])
    assert any("200 nearest of 214 LLVM IR functions" in gap for gap in out.gaps)


# ---------------------------------------------------------------------------
# Finding 5: Zero-input fast-skips across all 4 jobs via JobRunner
# ---------------------------------------------------------------------------


def test_zero_input_jobs_fast_skip_without_containers_and_publish_valid_handoffs(
    tmp_path: Path,
) -> None:
    try:
        cfg = _isolated_config(tmp_path)
        runner = JobRunner(cfg)
        run_id = "2026-12-17-0005"
        run_root = cfg.runtime.runs_dir / run_id
        target_root = tmp_path / "zero_input_target"
        target_root.mkdir(parents=True, exist_ok=True)
        main_bytes = b"int main(void) { return 0; }\n"
        (target_root / "src").mkdir(parents=True, exist_ok=True)
        (target_root / "src" / "main.c").write_bytes(main_bytes)
        catalog_files = [
            {
                "path": "src/main.c",
                "sha256": hashlib.sha256(main_bytes).hexdigest(),
                "size_bytes": len(main_bytes),
                "language": "C",
            }
        ]

        intake_attempt = run_root / "jobs/job_review_intake/default/attempt_0001"
        intake_out = intake_attempt / "out" / REVIEW_INTAKE.name
        intake_out.mkdir(parents=True, exist_ok=True)
        atomic_json(
            intake_out / "review-intake.json",
            {
                "schema": "appsec-review/review-intake/1",
                "target_snapshot": SNAPSHOT,
                "binary_evidence": {
                    "schema": "appsec-review/binary-evidence-intake/1",
                    "data_dir": str(cfg.runtime.data_dir),
                    "binaries": [],
                },
            },
        )
        write_instance_status(
            intake_attempt,
            run_id=run_id,
            job_id="job_review_intake",
            instance="default",
            attempt_id="attempt_0001",
            terminal_status="SUCCEEDED",
            source_fingerprint=SNAPSHOT,
            started_at="2026-12-17T01:00:00+00:00",
            completed_at="2026-12-17T01:00:01+00:00",
            duration_ms=10,
        )
        seal_tree(intake_attempt / "out")
        flip_current_symlink(intake_attempt.parent, "attempt_0001")

        cat_attempt = run_root / "jobs/job_target_catalog/default/attempt_0001"
        cat_docs = cat_attempt / "out" / CATALOG_DOCUMENTS.name
        src_shard_dir = cat_attempt / "out" / SOURCE_FILES.name
        cat_docs.mkdir(parents=True, exist_ok=True)
        src_shard_dir.mkdir(parents=True, exist_ok=True)

        src_shard = src_shard_dir / ("6" * 64 + ".sqlite")
        src_builder = IndexBuilder(
            src_shard,
            name="source",
            fingerprint="6" * 64,
            target_snapshot=SNAPSHOT,
            shard_id="source_files",
        )
        src_fid = LogicalIdentity.derive(
            EntityKind.SOURCE_FILE,
            SNAPSHOT,
            {"path": catalog_files[0]["path"], "sha256": catalog_files[0]["sha256"]},
        )
        src_builder.add_entity(
            EntityRecord(
                src_fid,
                catalog_files[0]["sha256"],
                catalog_files[0]["path"],
                catalog_files[0]["path"],
                dict(catalog_files[0]),
            )
        )
        src_builder.add_coverage("catalog", "complete")
        src_shard_sha = src_builder.build()

        cat_manifest = cat_docs / "index-manifest.json"
        write_manifest(
            cat_manifest,
            run_id=run_id,
            target_snapshot=SNAPSHOT,
            target_root=target_root,
            indexes=(
                IndexIdentity(
                    "source",
                    "appsec-review/retrieval-index/2",
                    src_shard_sha,
                    "6" * 64,
                    src_shard.relative_to(run_root).as_posix(),
                    {"job": "job_target_catalog", "producer": "catalog"},
                    (),
                    "source_files",
                ),
            ),
        )
        cat_children: dict[str, Any] = {}
        for key, fname, field, cschema, payload in (
            (
                "repository_discovery.partition_repository",
                "repository-partition.json",
                "files",
                "appsec-review/repository-partition/1",
                catalog_files,
            ),
            (
                "repository_discovery.discover_projects",
                "projects.json",
                "projects",
                "appsec-review/project-catalog/1",
                [],
            ),
            (
                "component_discovery.catalog_components",
                "components.json",
                "components",
                "appsec-review/component-catalog/1",
                [],
            ),
            (
                "build_discovery.discover_build_systems",
                "build-systems.json",
                "systems",
                "appsec-review/build-systems/4",
                [],
            ),
            (
                "build_discovery.discover_compile_commands",
                "compile-commands.json",
                "compile_databases",
                "appsec-review/compile-commands/1",
                [],
            ),
            (
                "build_discovery.catalog_build_targets",
                "build-targets.json",
                "targets",
                "appsec-review/build-targets/2",
                [],
            ),
        ):
            cp = cat_docs / fname
            atomic_json(cp, {"schema": cschema, "source_fingerprint": SNAPSHOT, field: payload})
            cat_children[key] = _run_identity(run_root, cp)

        target_cat_json = cat_docs / "target-catalog.json"
        atomic_json(
            target_cat_json,
            {
                "schema": "appsec-review/target-catalog/1",
                "source_fingerprint": SNAPSHOT,
                "artifacts": cat_children,
            },
        )
        atomic_json(
            cat_attempt / "result.json",
            {
                "status": "SUCCEEDED",
                "outputs": {
                    "publish_catalog.publish_handoff": {
                        "artifact": _run_identity(run_root, target_cat_json),
                        "index_manifest": _run_identity(run_root, cat_manifest),
                    }
                },
            },
        )
        write_instance_status(
            cat_attempt,
            run_id=run_id,
            job_id="job_target_catalog",
            instance="default",
            attempt_id="attempt_0001",
            terminal_status="SUCCEEDED",
            source_fingerprint=SNAPSHOT,
            started_at="2026-12-17T01:00:02+00:00",
            completed_at="2026-12-17T01:00:03+00:00",
            duration_ms=10,
        )
        seal_tree(cat_attempt / "out")
        flip_current_symlink(cat_attempt.parent, "attempt_0001")

        lb_attempt = run_root / "jobs/job_language_build/default/attempt_0001"
        lb_out = lb_attempt / "out" / LANGUAGE_BUILD_RECEIPTS.name
        lb_out.mkdir(parents=True, exist_ok=True)
        atomic_json(
            lb_out / "accepted-language-builds.json",
            {
                "schema": "appsec-review/language-build-handoff/2",
                "source_fingerprint": SNAPSHOT,
                "upstream_project_build_handoff_sha256": "7" * 64,
                "gaps": [],
                "receipts": [
                    {
                        "build_unit_id": "build-unit-00000000000000000001",
                        "family": "native",
                        "root": ".",
                        "terminal_status": "NOT_APPLICABLE",
                        "artifacts": [],
                    }
                ],
            },
        )
        write_instance_status(
            lb_attempt,
            run_id=run_id,
            job_id="job_language_build",
            instance="default",
            attempt_id="attempt_0001",
            terminal_status="NOT_APPLICABLE",
            source_fingerprint=SNAPSHOT,
            started_at="2026-12-17T01:00:04+00:00",
            completed_at="2026-12-17T01:00:05+00:00",
            duration_ms=10,
        )
        seal_tree(lb_attempt / "out")
        flip_current_symlink(lb_attempt.parent, "attempt_0001")

        ai_attempt = run_root / "jobs/job_artifact_indexing/default/attempt_0001"
        ai_cat_dir = ai_attempt / "out" / ARTIFACT_CATALOG.name
        ai_sum_dir = ai_attempt / "out" / ARTIFACT_INDEX_SUMMARY.name
        ai_cat_dir.mkdir(parents=True, exist_ok=True)
        ai_sum_dir.mkdir(parents=True, exist_ok=True)
        ai_shard = ai_cat_dir / ("8" * 64 + ".sqlite")
        ai_builder = IndexBuilder(
            ai_shard,
            name="artifacts",
            fingerprint="8" * 64,
            target_snapshot=SNAPSHOT,
            shard_id="catalog-empty",
        )
        ai_builder.add_coverage("artifacts:empty", "complete")
        ai_shard_sha = ai_builder.build()
        ai_manifest = ai_sum_dir / "index-manifest.json"
        write_manifest(
            ai_manifest,
            run_id=run_id,
            target_snapshot=SNAPSHOT,
            target_root=target_root,
            indexes=(
                IndexIdentity(
                    "source",
                    "appsec-review/retrieval-index/2",
                    src_shard_sha,
                    "6" * 64,
                    src_shard.relative_to(run_root).as_posix(),
                    {"job": "job_target_catalog", "producer": "catalog"},
                    (),
                    "source_files",
                ),
                IndexIdentity(
                    "artifacts",
                    "appsec-review/retrieval-index/2",
                    ai_shard_sha,
                    "8" * 64,
                    ai_shard.relative_to(run_root).as_posix(),
                    {"job": "job_artifact_indexing"},
                    (),
                    "catalog-empty",
                ),
            ),
            upstream_manifests=(_run_identity(run_root, cat_manifest),),
        )
        atomic_json(
            ai_sum_dir / "accepted-index.json",
            {
                "schema": "appsec-review/artifact-indexing/1",
                "source_fingerprint": SNAPSHOT,
                "index_manifest": _run_identity(run_root, ai_manifest),
                "gaps": [],
            },
        )
        write_instance_status(
            ai_attempt,
            run_id=run_id,
            job_id="job_artifact_indexing",
            instance="default",
            attempt_id="attempt_0001",
            terminal_status="SUCCEEDED",
            source_fingerprint=SNAPSHOT,
            started_at="2026-12-17T01:00:06+00:00",
            completed_at="2026-12-17T01:00:07+00:00",
            duration_ms=10,
        )
        seal_tree(ai_attempt / "out")
        flip_current_symlink(ai_attempt.parent, "attempt_0001")

        container_invocations: list[Any] = []

        def _forbid_container(*args: Any, **kwargs: Any) -> Any:
            container_invocations.append((args, kwargs))
            raise AssertionError("container launched on zero inputs")

        jobs_to_run = (
            build_profile_job(),
            build_coverage_job(),
            build_binary_evidence_job(),
            build_ci_job(executor_factory=_forbid_container),
        )

        with patch.object(ContainerExecutor, "execute", side_effect=_forbid_container):
            outcomes = {
                job.job_id: runner.run(
                    job,
                    run_id=run_id,
                    target_root=target_root,
                    source_fingerprint=SNAPSHOT,
                )
                for job in jobs_to_run
            }

        assert container_invocations == []

        for job_id, out in outcomes.items():
            expected_terminal = "SUCCEEDED" if job_id == "job_ci_configuration_analysis" else "NOT_APPLICABLE"
            assert out["status"]["terminal_status"] == expected_terminal, (
                f"{job_id} expected {expected_terminal}, got {out['status']}"
            )
            disk_status = read_instance_status(run_root, job_id, "default")
            assert disk_status is not None
            assert disk_status["terminal_status"] == expected_terminal
            assert disk_status["gap_count"] == 0

        prof_doc = load_accepted_profile_data(run_root)
        assert prof_doc["schema"] == PROFILE_DATA_HANDOFF_SCHEMA
        assert prof_doc["build_units"] == [] and prof_doc["gaps"] == []
        load_verified_manifest(
            run_root,
            run_root / prof_doc["index_manifest"]["path"],
            prof_doc["index_manifest"]["sha256"],
        )

        cov_doc = load_accepted_test_coverage(run_root)
        assert cov_doc["schema"] == TEST_COVERAGE_HANDOFF_SCHEMA
        assert cov_doc["build_units"] == [] and cov_doc["gaps"] == []
        load_verified_manifest(
            run_root,
            run_root / cov_doc["index_manifest"]["path"],
            cov_doc["index_manifest"]["sha256"],
        )

        bin_doc = load_accepted_binary_evidence(run_root)
        assert bin_doc["schema"] == "appsec-review/binary-evidence-index/1"
        assert bin_doc["binaries"] == [] and bin_doc["gaps"] == []
        load_verified_manifest(
            run_root,
            run_root / bin_doc["index_manifest"]["path"],
            bin_doc["index_manifest"]["sha256"],
        )

        ci_accepted = accepted_handoff(run_root, "job_ci_configuration_analysis")
        assert ci_accepted is not None
        ci_outputs = ci_accepted.handoff["outputs"]
        from appsec_review.jobs.job_ci_configuration_analysis.job import SPECS as CI_SPECS
        assert all(ci_outputs[f"ci_analysis.{spec.key}_scan"]["terminal_status"] == "NOT_APPLICABLE" for spec in CI_SPECS)
        ci_pub = ci_outputs["ci_coverage.publish_handoff"]
        assert ci_pub["schema"] == "appsec-review/ci-configuration-analysis-handoff/1"
        assert ci_pub["finding_count"] == 0 and ci_pub["gap_count"] == 0
        load_verified_manifest(
            run_root,
            run_root / ci_pub["index_manifest"]["path"],
            ci_pub["index_manifest"]["sha256"],
        )
    finally:
        unseal_tree(tmp_path)
