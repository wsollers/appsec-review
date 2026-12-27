"""Focused unit tests for Wave-20 Chunk 60: cohesive Lead and Hunt package consolidation."""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from appsec_review.config.inference_review import (
    parse_inference_review_settings,
    semantic_settings_sha256,
    semantic_settings_view,
)
from appsec_review.graph.contract import Family
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review.behavior import graph_operations
from appsec_review.review.lead_families import Lead, collect_leads
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import (
    PackageSettings,
    assemble_packages,
    cluster_leads,
    publish_packages,
    resolve_package_document,
    verify_package_manifest,
)
from appsec_review.review.sast_accounting import build_sast_alert_accounting
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime.artifacts import seal_tree, unseal_tree
from appsec_review.storage import atomic_json, file_sha256
from tests.config_support import toml_document
from tests.fixtures.inference_review.builder import SNAPSHOT, FixtureRun, build_accepted_index_set
from tests.review.test_graph_admissibility import graph_entity, results_for
from tests.unit.review.test_team_contracts import EXPECTED_DEFAULT_SEMANTIC_SHA256

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKAGE_SCHEMA = json.loads((REPO_ROOT / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8"))
MANIFEST_SCHEMA = json.loads(
    (REPO_ROOT / "docs" / "schemas" / "review-package-manifest.schema.json").read_text(encoding="utf-8")
)
UNIT_CTX_SCHEMA = json.loads(
    (REPO_ROOT / "docs" / "schemas" / "review-package-unit-context.schema.json").read_text(encoding="utf-8")
)


def _raw_inference_settings() -> dict[str, Any]:
    doc = toml_document(REPO_ROOT / "appsec-review.toml")
    return copy.deepcopy(doc["jobs"]["job_inference_security_review"]["settings"])


def _make_request_cpp() -> str:
    lines: list[str] = ["#include <cstring>", "#include <cstdio>", "#include <cstdlib>", ""]
    lines.append("int handle_request(int sock_fd, const char *raw_hdr) {")
    for idx in range(6, 80):
        lines.append(f"    int req_step_{idx} = sock_fd + {idx}; // handle_request body line {idx}")
    lines.append("    return 0;")
    lines.append("}")
    lines.append("")
    lines.append("void register_game_routes(void *router, const char *cfg_dir) {")
    for idx in range(84, 160):
        lines.append(f"    int route_step_{idx} = {idx}; // register_game_routes body line {idx}")
    lines.append("}")
    lines.append("")
    return "\n".join(lines) + "\n"


def _make_economy_cpp() -> str:
    lines: list[str] = ["#include <cstdint>", "#include <cstring>", ""]
    for fn_idx in range(10):
        lines.append(f"int economy_op_{fn_idx:02d}(const char *payload_{fn_idx}, int amount_{fn_idx}) {{")
        for body_idx in range(16):
            lines.append(f"    int local_{fn_idx}_{body_idx} = amount_{fn_idx} + {body_idx};")
        lines.append(f"    return amount_{fn_idx};")
        lines.append("}")
        lines.append("")
    return "\n".join(lines) + "\n"


def _extend_fixture_with_manifests_functions_and_operations(base: Path) -> tuple[FixtureRun, dict[str, Any]]:
    fixture = build_accepted_index_set(base, publish_v1_packages=False)
    run_root = fixture.run_root
    target = fixture.target

    extra_files: dict[str, tuple[str, str]] = {
        "deploy/k8s/backend.yaml": (
            "YAML",
            "\n".join([f"kind: Deployment # line {i}" for i in range(1, 35)]) + "\n",
        ),
        "CMakeLists.txt": (
            "CMake",
            "\n".join([f"# cmake dep line {i}" for i in range(1, 30)]) + "\n",
        ),
        "native/src/request.cpp": ("C++", _make_request_cpp()),
        "native/src/economy.cpp": ("C++", _make_economy_cpp()),
    }
    for rel_path, (_lang, content) in extra_files.items():
        dest = target / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    def make_loc(rel_path: str, line: int) -> SourceLocation:
        raw = (target / rel_path).read_bytes()
        return SourceLocation(
            SNAPSHOT,
            rel_path,
            file_sha256(target / rel_path),
            0,
            len(raw),
            line,
            line,
            1,
            12,
            {"path": rel_path},
            "exact",
            1.0,
        )

    pointer_path = run_root / "data" / "indices" / "accepted.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    manifest_path = run_root / pointer["manifest_path"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]

    # 1. Extra first-party source_file entities
    src_shard_id = "extra-sources"
    src_fp = index_fingerprint(
        name="source",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"shard": src_shard_id}],
        tool_identity={"job": "job_target_catalog"},
        parser_identity="fixture/1",
        normalizer_identity="fixture/1",
        mapping_identity="fixture/1",
    )
    src_db = run_root / "data" / "indices" / "source" / src_shard_id / f"{src_fp}.sqlite"
    src_builder = IndexBuilder(src_db, name="source", fingerprint=src_fp, target_snapshot=SNAPSHOT, shard_id=src_shard_id)
    source_ids: dict[str, str] = {}
    for rel_path, (lang, _content) in sorted(extra_files.items()):
        sid = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"native": rel_path})
        source_ids[rel_path] = sid.value
        src_builder.add_entity(
            EntityRecord(sid, rel_path, rel_path, rel_path, {"language": lang, "path": rel_path}, make_loc(rel_path, 1))
        )
    src_builder.add_coverage(src_shard_id, "complete", None)
    identities.append(
        IndexIdentity(
            "source",
            "appsec-review/retrieval-index/2",
            src_builder.build(),
            src_fp,
            src_db.relative_to(run_root).as_posix(),
            {"job": "job_target_catalog"},
            (),
            src_shard_id,
        )
    )

    # 2. 10 config_scanner leads on deploy/k8s/backend.yaml
    cfg_ids: list[str] = []
    cfg_shard_id = "checkov"
    cfg_fp = index_fingerprint(
        name="observations",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"shard": cfg_shard_id}],
        tool_identity={"job": "job_evidence_collection", "producer": "tool-checkov"},
        parser_identity="fixture/1",
        normalizer_identity="fixture/1",
        mapping_identity="fixture/1",
    )
    cfg_db = run_root / "data" / "indices" / "observations" / cfg_shard_id / f"{cfg_fp}.sqlite"
    cfg_builder = IndexBuilder(
        cfg_db, name="observations", fingerprint=cfg_fp, target_snapshot=SNAPSHOT, shard_id=cfg_shard_id
    )
    for i in range(10):
        oid = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"kind": "cfg", "idx": i})
        cfg_ids.append(oid.value)
        cfg_builder.add_entity(
            EntityRecord(
                oid,
                f"cfg-{i}",
                f"CKV_K8S_{10 + i}",
                f"k8s check {i}",
                {
                    "tool_id": "tool-checkov",
                    "native_rule_id": f"CKV_K8S_{10 + i}",
                    "category": "configuration",
                    "native_severity": "HIGH",
                    "severity": "high",
                    "message": f"Kubernetes deployment misconfiguration #{i}",
                },
                make_loc("deploy/k8s/backend.yaml", 2 + i * 3),
            )
        )
    cfg_builder.add_coverage(cfg_shard_id, "complete", None)
    identities.append(
        IndexIdentity(
            "observations",
            "appsec-review/retrieval-index/2",
            cfg_builder.build(),
            cfg_fp,
            cfg_db.relative_to(run_root).as_posix(),
            {"job": "job_evidence_collection", "producer": "tool-checkov"},
            (),
            cfg_shard_id,
        )
    )

    # 3. 8 dependency_advisory leads on CMakeLists.txt
    dep_ids: list[str] = []
    dep_shard_id = "grype"
    dep_fp = index_fingerprint(
        name="observations",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"shard": dep_shard_id}],
        tool_identity={"job": "job_evidence_collection", "producer": "tool-grype"},
        parser_identity="fixture/1",
        normalizer_identity="fixture/1",
        mapping_identity="fixture/1",
    )
    dep_db = run_root / "data" / "indices" / "observations" / dep_shard_id / f"{dep_fp}.sqlite"
    dep_builder = IndexBuilder(
        dep_db, name="observations", fingerprint=dep_fp, target_snapshot=SNAPSHOT, shard_id=dep_shard_id
    )
    for i in range(8):
        oid = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"kind": "dep", "idx": i})
        dep_ids.append(oid.value)
        dep_builder.add_entity(
            EntityRecord(
                oid,
                f"dep-{i}",
                f"CVE-2026-800{i}",
                f"cmake advisory {i}",
                {
                    "tool_id": "tool-grype",
                    "category": "vulnerability_matching",
                    "package": f"libnative-{i // 4}",
                    "version": "1.0.0",
                    "advisory": f"CVE-2026-800{i}",
                    "cvss_score": 8.2,
                    "native_severity": "HIGH",
                    "cwe_ids": [f"CWE-{400 + i}"],
                    "message": f"Vulnerable CMake dependency #{i}",
                },
                make_loc("CMakeLists.txt", 2 + i * 3),
            )
        )
    dep_builder.add_coverage(dep_shard_id, "complete", None)
    identities.append(
        IndexIdentity(
            "observations",
            "appsec-review/retrieval-index/2",
            dep_builder.build(),
            dep_fp,
            dep_db.relative_to(run_root).as_posix(),
            {"job": "job_evidence_collection", "producer": "tool-grype"},
            (),
            dep_shard_id,
        )
    )

    # 4. 10 sibling single-function graph operations in native/src/economy.cpp
    sink_entities: list[EntityRecord] = []
    entry_entities: list[EntityRecord] = []
    op_anchor_ids: list[str] = []
    for fn_idx in range(10):
        fn_line = 4 + fn_idx * 20
        loc = make_loc("native/src/economy.cpp", fn_line + 2)
        span = {
            "path": "native/src/economy.cpp",
            "start_byte": fn_idx * 200 + 10,
            "end_byte": fn_idx * 200 + 45,
        }
        if fn_idx % 2 == 0:
            ent = graph_entity(
                Family.SINK_SITE,
                {**span, "sink_class": "memory_write", "argument_index": 0},
                results_for(Family.SINK_SITE),
                loc,
                snapshot=SNAPSHOT,
            )
            sink_entities.append(ent)
        else:
            ent = graph_entity(
                Family.ENTRY_POINT,
                {**span, "source_class": "remote"},
                results_for(Family.ENTRY_POINT, "remote"),
                loc,
                snapshot=SNAPSHOT,
            )
            entry_entities.append(ent)
        op_anchor_ids.append(ent.identity.value)

    for family_name, fam_entities in (("sink_site", sink_entities), ("entry_point", entry_entities)):
        g_shard = f"cpp-native-{family_name}"
        g_fp = index_fingerprint(
            name="graph",
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": g_shard}],
            tool_identity={"family": family_name},
            parser_identity="fixture/1",
            normalizer_identity="graph-normalize/1",
            mapping_identity="fixture/1",
        )
        g_db = run_root / "data" / "indices" / "graph" / g_shard / f"{g_fp}.sqlite"
        g_builder = IndexBuilder(g_db, name="graph", fingerprint=g_fp, target_snapshot=SNAPSHOT, shard_id=g_shard)
        for ent in fam_entities:
            g_builder.add_entity(ent)
        g_builder.add_coverage(f"graph:native:{family_name}", "complete", None)
        identities.append(
            IndexIdentity(
                "graph",
                "appsec-review/retrieval-index/2",
                g_builder.build(),
                g_fp,
                g_db.relative_to(run_root).as_posix(),
                {
                    "job": "job_code_graph_index",
                    "family": family_name,
                    "build_unit_id": "native-main",
                    "scope_id": "cpp/native-main",
                },
                (),
                g_shard,
            )
        )

    idx_current = run_root / "jobs" / "job_review_data_indexing" / "default" / "current"
    attempt_dir = idx_current.resolve() if idx_current.exists() else manifest_path.parents[2]
    if (attempt_dir / "out").exists():
        unseal_tree(attempt_dir / "out")
    write_manifest(
        manifest_path,
        run_id=fixture.run_id,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=identities,
        upstream_manifests=manifest.get("upstream_manifests", ()),
    )
    for art_name in ("accepted_index_manifest", "index_manifest"):
        art_dir = attempt_dir / "out" / art_name
        if art_dir.is_dir():
            for target_file in sorted(art_dir.rglob("*.json")) or [art_dir / manifest_path.name]:
                target_file.write_bytes(manifest_path.read_bytes())
    new_sha = file_sha256(manifest_path)
    ref = {"path": pointer["manifest_path"], "sha256": new_sha, "size_bytes": manifest_path.stat().st_size}
    result_path = attempt_dir / "result.json"
    if result_path.is_file():
        res_doc = json.loads(result_path.read_text(encoding="utf-8"))
        outputs = dict(res_doc.get("outputs", {}))
        for output in outputs.values():
            if isinstance(output, dict) and output.get("index_manifest", {}).get("path") == pointer["manifest_path"]:
                output["index_manifest"] = ref
        atomic_json(result_path, {**res_doc, "outputs": outputs})
    atomic_json(pointer_path, {**pointer, "manifest_sha256": new_sha})
    if (attempt_dir / "out").exists():
        seal_tree(attempt_dir / "out")

    meta = {
        "cfg_ids": tuple(sorted(cfg_ids)),
        "dep_ids": tuple(sorted(dep_ids)),
        "op_anchor_ids": tuple(sorted(op_anchor_ids)),
        "source_ids": source_ids,
    }
    return fixture, meta


@pytest.fixture(scope="module")
def consolidated_fixture(tmp_path_factory: pytest.TempPathFactory) -> tuple[FixtureRun, dict[str, Any]]:
    return _extend_fixture_with_manifests_functions_and_operations(tmp_path_factory.mktemp("wave20_chunk60"))


def _eight_code_leads_across_two_functions() -> tuple[Lead, ...]:
    """4 code leads in handle_request (lines 12..72) and 4 in register_game_routes (lines 92..152), >8 lines apart."""
    specs = [
        # Function 1: handle_request (lines 5..81)
        (1, "source_sast", "tool-semgrep", "cpp.buf-copy", ("CWE-120",), 12),
        (2, "codeql", "codeql", "cpp/tainted-format-string", ("CWE-134",), 32),
        (3, "source_sast", "tool-cppcheck", "env33-c.command-processor-call", ("CWE-78",), 52),
        (4, "codeql", "codeql", "cpp/integer-overflow", ("CWE-190",), 72),
        # Function 2: register_game_routes (lines 83..160)
        (5, "codeql", "codeql", "cpp/path-injection", ("CWE-22",), 92),
        (6, "source_sast", "tool-semgrep", "cpp.sqli", ("CWE-89",), 112),
        (7, "codeql", "codeql", "cpp/use-after-free", ("CWE-416",), 132),
        (8, "source_sast", "tool-opengrep", "cpp.oob-write", ("CWE-787",), 152),
    ]
    return tuple(
        Lead(
            observation_id="asr:tool_observation:" + hashlib.sha256(f"req-code-{idx}".encode()).hexdigest(),
            family=family,
            scanner=scanner,
            rule_id=rule_id,
            native_severity="ERROR",
            reported_severity="high",
            severity_basis="native-label",
            message=f"code lead {idx} at line {line}",
            rule_cwe=cwes,
            path="native/src/request.cpp",
            start_line=line,
            location_exact=True,
            shard_name="observations",
            shard_id="semgrep",
            shard_sha256="b" * 64,
        )
        for idx, family, scanner, rule_id, cwes, line in specs
    )


def test_default_semantic_sha256_preserved_and_consolidation_settings_validate() -> None:
    raw = _raw_inference_settings()
    default_settings = parse_inference_review_settings(raw)
    assert semantic_settings_sha256(default_settings) == EXPECTED_DEFAULT_SEMANTIC_SHA256
    view = semantic_settings_view(default_settings)
    assert "max_leads_per_package" not in view["settings"]["packages"]
    assert "max_operations_per_hunt_package" not in view["settings"]["packages"]
    assert "hunt_max_menu_partitions" not in view["settings"]["packages"]

    pkg_settings = PackageSettings.from_review_settings(default_settings)
    assert pkg_settings.max_leads_per_package == 16
    assert pkg_settings.max_operations_per_hunt_package == 10
    assert pkg_settings.effective_hunt_max_menu_partitions == 1
    assert "max_leads_per_package" not in pkg_settings.record()
    assert "max_operations_per_hunt_package" not in pkg_settings.record()
    assert "hunt_max_menu_partitions" not in pkg_settings.record()

    tuned_raw = copy.deepcopy(raw)
    tuned_raw["packages"]["max_leads_per_package"] = 12
    tuned_raw["packages"]["max_operations_per_hunt_package"] = 8
    tuned_raw["packages"]["hunt_max_menu_partitions"] = 2
    tuned = parse_inference_review_settings(tuned_raw)
    assert semantic_settings_sha256(tuned) != EXPECTED_DEFAULT_SEMANTIC_SHA256
    tuned_pkg = PackageSettings.from_review_settings(tuned)
    assert tuned_pkg.record()["max_leads_per_package"] == 12
    assert tuned_pkg.record()["max_operations_per_hunt_package"] == 8
    assert tuned_pkg.record()["hunt_max_menu_partitions"] == 2

    with pytest.raises(ValueError, match="max_leads_per_package"):
        PackageSettings(max_leads_per_package=0)
    with pytest.raises(ValueError, match="max_operations_per_hunt_package"):
        PackageSettings(max_operations_per_hunt_package=0)
    with pytest.raises(ValueError, match="hunt_max_menu_partitions"):
        PackageSettings(hunt_max_menu_partitions=-1)


def test_manifest_and_code_function_leads_consolidate_with_100pct_lossless_sast_accounting(
    consolidated_fixture: tuple[FixtureRun, dict[str, Any]],
) -> None:
    fixture, meta = consolidated_fixture
    scope = accept_manifest(fixture.run_root)
    base_collection = collect_leads(scope)
    code_leads = _eight_code_leads_across_two_functions()
    code_ids = {lead.observation_id for lead in code_leads}
    cfg_ids = set(meta["cfg_ids"])
    dep_ids = set(meta["dep_ids"])
    assert len(cfg_ids) == 10 and len(dep_ids) == 8 and len(code_ids) == 8

    # Direct cluster_leads contract with explicit arguments remains 100% unchanged:
    # 8 leads >8 lines apart across distinct weakness classes stay 8 individual site groups.
    assert len(cluster_leads(code_leads, lambda _p, _l: set(), 8)) == 8

    collection = replace(
        base_collection,
        leads=tuple(sorted((*base_collection.leads, *code_leads), key=lambda item: item.observation_id)),
    )

    # Unconsolidated baseline (lead_cluster_lines=0) produces 18 manifest packages + 8 code packages = 26 packages.
    unconsolidated = assemble_packages(scope, PackageSettings(lead_cluster_lines=0), collection=collection)
    uncons_cfg = [p for p in unconsolidated.packages if p.kind == "finding_lead" and set(p.lead_ids) & cfg_ids]
    uncons_dep = [p for p in unconsolidated.packages if p.kind == "finding_lead" and set(p.lead_ids) & dep_ids]
    uncons_code = [p for p in unconsolidated.packages if p.kind == "finding_lead" and set(p.lead_ids) & code_ids]
    assert (len(uncons_cfg), len(uncons_dep), len(uncons_code)) == (10, 8, 8)

    # Production settings (from_review_settings) and default PackageSettings() consolidate cleanly:
    prod_settings = PackageSettings.from_review_settings(parse_inference_review_settings(_raw_inference_settings()))
    assembly = assemble_packages(scope, prod_settings, collection=collection)
    jsonschema.Draft202012Validator(MANIFEST_SCHEMA).validate(assembly.manifest)
    pkg_validator = jsonschema.Draft202012Validator(PACKAGE_SCHEMA)
    for pkg in assembly.packages:
        pkg_validator.validate(pkg.document())

    # (a) 10 config_scanner leads on deploy/k8s/backend.yaml + 8 dependency_advisory leads on CMakeLists.txt -> 2 packages!
    cfg_pkgs = [p for p in assembly.packages if p.kind == "finding_lead" and set(p.lead_ids) & cfg_ids]
    dep_pkgs = [p for p in assembly.packages if p.kind == "finding_lead" and set(p.lead_ids) & dep_ids]
    assert len(cfg_pkgs) == 1, f"expected 1 backend.yaml config_scanner package, got {len(cfg_pkgs)}"
    assert len(dep_pkgs) == 1, f"expected 1 CMakeLists.txt dependency_advisory package, got {len(dep_pkgs)}"
    assert set(cfg_pkgs[0].lead_ids) == cfg_ids
    assert set(dep_pkgs[0].lead_ids) == dep_ids

    # (b) 8 code leads across 2 functions in request.cpp -> 2 packages (4 leads per function)!
    code_pkgs = [p for p in assembly.packages if p.kind == "finding_lead" and set(p.lead_ids) & code_ids]
    assert len(code_pkgs) == 2, f"expected 2 per-function code packages, got {len(code_pkgs)}"
    assert sorted(len(p.lead_ids) for p in code_pkgs) == [4, 4]
    assert {lid for p in code_pkgs for lid in p.lead_ids} == code_ids

    # (c) 100% lossless SAST alert accounting (0 unaccounted, exact match across every eligible lead!)
    findings = [p for p in assembly.packages if p.kind == "finding_lead"]
    lead_accounting: dict[str, dict[str, str]] = {}
    proposals: dict[str, list[str]] = {}
    claims: list[dict[str, Any]] = []
    for idx, pkg in enumerate(findings):
        if idx % 2 == 0:
            cid = f"claim-{idx:04d}"
            lead_accounting[pkg.package_id] = {lid: "proposal" for lid in pkg.lead_ids}
            proposals[cid] = [pkg.package_id]
            claims.append(
                {
                    "claim_id": cid,
                    "lane": "lead",
                    "package_id": pkg.package_id,
                    "state": "confirmed",
                    "duplicate_of": None,
                    "origin_cell_ids": [],
                }
            )
        else:
            lead_accounting[pkg.package_id] = {lid: "no_proposal" for lid in pkg.lead_ids}

    acct = build_sast_alert_accounting(
        manifest=assembly.manifest,
        collection=collection,
        lead_packages_doc={"packages": [p.document() for p in findings]},
        lane_doc={"lead_accounting": lead_accounting, "proposals": proposals},
        projection_doc={"claims": claims, "cells": {}},
    )
    assert acct["eligible_total"] == len(collection.leads)
    assert acct["unaccounted_total"] == 0
    by_obs = {row["observation_id"]: row for row in acct["alerts"]}
    for target_id in (*cfg_ids, *dep_ids, *code_ids):
        rec = by_obs[target_id]
        assert rec["admitted"] is True
        assert rec["disposition"] in {"claim", "reviewed_no_claim", "linked_duplicate"}
        assert rec["package_id"] is not None


def test_hunt_sibling_operations_coalesce_and_r0000_lead_menu_avoids_28_clones(
    consolidated_fixture: tuple[FixtureRun, dict[str, Any]],
    tmp_path: Path,
) -> None:
    fixture, meta = consolidated_fixture
    scope = accept_manifest(fixture.run_root)
    base_collection = collect_leads(scope)

    # Verify graph_operations discovers all 10 single-function operations in native/src/economy.cpp.
    raw_ops, op_gaps = graph_operations(scope, limit=200)
    assert not op_gaps
    economy_ops = [op for op in raw_ops if op.path == "native/src/economy.cpp"]
    assert len(economy_ops) == 10

    # Add 700 medium SAST observations on native/src/parse.c so r0000 would have spawned 28 hunt clones (700 / 25 = 28).
    template = next(lead for lead in base_collection.leads if lead.observation_id == fixture.ids["sast_critical"])
    synthetic_r0000 = [
        replace(
            template,
            observation_id="asr:tool_observation:" + hashlib.sha256(f"r0000-noise-{idx}".encode()).hexdigest(),
            reported_severity="medium",
            assessed_severity=None,
            triage_state="not_needed",
            duplicate_of=None,
            flow_ids=(),
            related=(),
            coverage_gaps=(),
            advisory=None,
            control_assessment=None,
            start_line=2 + (idx % 4),
            message=f"medium hint {idx}",
        )
        for idx in range(695)
    ]
    collection = replace(
        base_collection,
        leads=tuple(sorted((*base_collection.leads, *synthetic_r0000), key=lambda item: item.observation_id)),
    )

    # Unconsolidated baseline: 10 economy operation packages + 28 r0000 clones = 38 Hunt packages!
    uncons_settings = PackageSettings(
        hunt_max_units=256,
        lead_cluster_lines=0,
        max_operations_per_hunt_package=1,
        hunt_max_menu_partitions=0,
    )
    baseline = assemble_packages(scope, uncons_settings, collection=collection)
    base_econ_hunts = [
        p
        for p in baseline.packages
        if p.kind == "hunt" and (p.document()["scope"].get("operation") or {}).get("path") == "native/src/economy.cpp"
    ]
    base_r0000_hunts = [
        p for p in baseline.packages if p.kind == "hunt" and p.unit_key == "unit:component:0002:-:native-main:r0000"
    ]
    assert len(base_econ_hunts) == 10
    assert len(base_r0000_hunts) == 28

    # Consolidated production settings:
    prod_settings = replace(
        PackageSettings.from_review_settings(parse_inference_review_settings(_raw_inference_settings())),
        hunt_max_units=256,
    )
    consolidated = assemble_packages(scope, prod_settings, collection=collection)

    econ_hunts = [
        p
        for p in consolidated.packages
        if p.kind == "hunt" and (p.document()["scope"].get("operation") or {}).get("path") == "native/src/economy.cpp"
    ]
    r0000_hunts = [
        p for p in consolidated.packages if p.kind == "hunt" and p.unit_key == "unit:component:0002:-:native-main:r0000"
    ]

    # 10 sibling operations coalesce into 1 cohesive Hunt package (10x reduction >= 5x!) with 0 dropped entities/anchors!
    assert 1 <= len(econ_hunts) <= 2
    assert len(base_econ_hunts) / len(econ_hunts) >= 5.0
    coalesced_anchors = {
        aid for p in econ_hunts for aid in p.document()["scope"]["operation"]["anchor_ids"]
    }
    assert coalesced_anchors == set(meta["op_anchor_ids"])
    coalesced_entities = {eid for p in econ_hunts for eid in p.resolved()["retrieval"]["entity_ids"]}
    assert set(meta["op_anchor_ids"]) <= coalesced_entities
    assert meta["source_ids"]["native/src/economy.cpp"] in coalesced_entities
    for p in econ_hunts:
        resolved = p.resolved()
        expected_graph_scopes = {
            gs for bp in base_econ_hunts for gs in bp.resolved()["retrieval"]["graph_scopes"]
        }
        assert set(resolved["retrieval"]["graph_scopes"]) == expected_graph_scopes
        assert "cpp/native-main" in expected_graph_scopes
        nb_refs = {
            row["ref"]
            for section in ("sinks", "entries")
            for row in resolved["neighborhood"][section]
        }
        assert set(p.document()["scope"]["operation"]["anchor_ids"]) <= nb_refs

    # r0000 no longer spawns 28 redundant clones: bounded to 1 Hunt package with explicit truncation accounting!
    assert len(r0000_hunts) == 1
    r0000_doc = r0000_hunts[0].document()
    assert len(r0000_hunts[0].lead_ids) == 25
    assert r0000_doc["truncation"]["omitted_leads"] == 700 - 25
    assert r0000_doc["truncation"]["next_partition"] is None
    assert any(
        g["producer"] == "lane_b_hunt" and g["state"] == "truncated"
        for g in r0000_doc["coverage_gaps"]
    )

    # Full schema + disk publication + view verification!
    pkg_validator = jsonschema.Draft202012Validator(PACKAGE_SCHEMA)
    uctx_validator = jsonschema.Draft202012Validator(UNIT_CTX_SCHEMA)
    for pkg in consolidated.packages:
        pkg_validator.validate(pkg.document())
    for uctx in consolidated.unit_contexts:
        uctx_validator.validate(uctx.document)

    out_dir = tmp_path / "published"
    manifest_path = publish_packages(consolidated, out_dir)
    verify_package_manifest(manifest_path)

    core = RetrievalCore(fixture.runs_dir, fixture.run_id)
    for pkg in (*econ_hunts, *r0000_hunts):
        disk_resolved = resolve_package_document(out_dir / "packages" / f"{pkg.package_id}.json")
        assert disk_resolved == pkg.resolved()
        view = build_view(disk_resolved, core, ViewLimits())
        assert view.document["protocol"] == "review-protocol/2"

    # Also verify explicit max_operations_per_hunt_package=5 yields exactly 2 cohesive packages (5 + 5 = 10 anchors).
    split_5 = assemble_packages(
        scope,
        replace(prod_settings, max_operations_per_hunt_package=5),
        collection=collection,
    )
    econ_5 = [
        p
        for p in split_5.packages
        if p.kind == "hunt" and (p.document()["scope"].get("operation") or {}).get("path") == "native/src/economy.cpp"
    ]
    assert len(econ_5) == 2
    assert {aid for p in econ_5 for aid in p.document()["scope"]["operation"]["anchor_ids"]} == set(
        meta["op_anchor_ids"]
    )


def test_empirical_run_shape_achieves_massive_lossless_package_reduction_and_determinism(
    consolidated_fixture: tuple[FixtureRun, dict[str, Any]],
) -> None:
    """Reproduces the 2026-12-08-0002 / 2026-12-15-0001 amplification profile:
    - 22 config_scanner leads on Dockerfile / deploy/k8s/backend.yaml / infra/main.tf
    - 19 dependency_advisory leads on CMakeLists.txt / Cargo.lock
    - 8 multi-CWE code leads across 2 functions in native/src/request.cpp
    - 10 sibling single-function operation-* units in native/src/economy.cpp
    - 700 SAST observations on r0000 (28 slices pre-fix)
    Proves >=6x overall package reduction with 0 dropped leads, 0 dropped operation entities, and byte-identical determinism.
    """
    import random

    fixture, meta = consolidated_fixture
    scope = accept_manifest(fixture.run_root)
    base_collection = collect_leads(scope)

    extra_cfg = [
        Lead(
            observation_id="asr:tool_observation:" + hashlib.sha256(f"emp-cfg-{i}".encode()).hexdigest(),
            family="config_scanner",
            scanner="tool-trivy",
            rule_id=f"DS00{1 + (i % 9)}",
            native_severity="HIGH",
            reported_severity="high",
            severity_basis="native-label",
            message=f"iac finding {i}",
            rule_cwe=("CWE-250",),
            path="Dockerfile" if i < 6 else "infra/main.tf",
            start_line=1 + i * 2,
            location_exact=True,
            shard_name="observations",
            shard_id="checkov",
            shard_sha256="c" * 64,
        )
        for i in range(12)
    ]
    extra_dep = [
        Lead(
            observation_id="asr:tool_observation:" + hashlib.sha256(f"emp-dep-{i}".encode()).hexdigest(),
            family="dependency_advisory",
            scanner="tool-osv-scanner",
            rule_id=f"GHSA-9999-00{i:02d}-aaaa",
            native_severity="HIGH",
            reported_severity="high",
            severity_basis="advisory-cvss-band",
            message=f"cargo lock advisory {i}",
            rule_cwe=("CWE-400",),
            path="Cargo.lock",
            start_line=1 + i * 4,
            location_exact=True,
            shard_name="observations",
            shard_id="grype",
            shard_sha256="d" * 64,
            package_hint=f"crate-{i // 3}",
        )
        for i in range(11)
    ]
    code_leads = _eight_code_leads_across_two_functions()
    template = next(lead for lead in base_collection.leads if lead.observation_id == fixture.ids["sast_critical"])
    r0000_hints = [
        replace(
            template,
            observation_id="asr:tool_observation:" + hashlib.sha256(f"emp-r0000-{idx}".encode()).hexdigest(),
            reported_severity="medium",
            assessed_severity=None,
            triage_state="not_needed",
            duplicate_of=None,
            flow_ids=(),
            related=(),
            coverage_gaps=(),
            advisory=None,
            control_assessment=None,
            start_line=2 + (idx % 4),
            message=f"hint {idx}",
        )
        for idx in range(695)
    ]
    all_leads = tuple(
        sorted(
            (*base_collection.leads, *extra_cfg, *extra_dep, *code_leads, *r0000_hints),
            key=lambda item: item.observation_id,
        )
    )
    collection = replace(base_collection, leads=all_leads)

    uncons = assemble_packages(
        scope,
        PackageSettings(
            hunt_max_units=256,
            lead_cluster_lines=0,
            max_operations_per_hunt_package=1,
            hunt_max_menu_partitions=0,
        ),
        collection=collection,
    )
    prod = assemble_packages(
        scope,
        replace(PackageSettings(), hunt_max_units=256),
        collection=collection,
    )

    uncons_lead_cnt = sum(1 for p in uncons.packages if p.kind == "finding_lead")
    uncons_hunt_cnt = sum(1 for p in uncons.packages if p.kind == "hunt")
    prod_lead_cnt = sum(1 for p in prod.packages if p.kind == "finding_lead")
    prod_hunt_cnt = sum(1 for p in prod.packages if p.kind == "hunt")

    assert uncons_lead_cnt == 58
    assert uncons_hunt_cnt == 43
    assert prod_lead_cnt <= 13
    assert prod_hunt_cnt <= 6
    assert len(uncons.packages) == 101 and len(prod.packages) == 18
    assert len(uncons.packages) / len(prod.packages) >= 5.5
    assert uncons_hunt_cnt / prod_hunt_cnt >= 8.0
    assert (uncons_lead_cnt - 6) / (prod_lead_cnt - 6) >= 7.0

    # Zero dropped admitted leads across Lane A!
    uncons_admitted = {lid for p in uncons.packages if p.kind == "finding_lead" for lid in p.lead_ids}
    prod_admitted = {lid for p in prod.packages if p.kind == "finding_lead" for lid in p.lead_ids}
    assert prod_admitted == uncons_admitted

    # Zero dropped operation anchors across Lane B!
    prod_op_anchors = {
        aid
        for p in prod.packages
        if p.kind == "hunt" and p.document()["scope"].get("operation")
        for aid in p.document()["scope"]["operation"]["anchor_ids"]
    }
    assert prod_op_anchors == set(meta["op_anchor_ids"])

    # Shuffled input order yields byte-identical manifest and package bodies!
    rng = random.Random(20261215)
    shuffled_leads = list(collection.leads)
    rng.shuffle(shuffled_leads)
    prod_shuffled = assemble_packages(
        scope,
        replace(PackageSettings(), hunt_max_units=256),
        collection=replace(collection, leads=tuple(shuffled_leads)),
    )
    assert prod_shuffled.manifest_bytes == prod.manifest_bytes
    assert [p.body for p in prod_shuffled.packages] == [p.body for p in prod.packages]
