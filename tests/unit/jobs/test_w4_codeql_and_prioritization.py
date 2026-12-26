"""Wave-4 regressions for Python Guards.ql anchoring, C++ 1P seed/3P CodeQL filtering, and SAST family corroboration."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace
from typing import Any

import jsonschema
import pytest

from appsec_review import seeding
from appsec_review.config.assurance import ReviewPolicy
from appsec_review.config.codeql import CodeQLExecutionMode
from appsec_review.jobs.job_codeql_analysis import job as codeql_job
from appsec_review.jobs.job_codeql_analysis.planning import build_codeql_plan
from appsec_review.jobs.job_review_prioritization import composite as prio_composite
from appsec_review.jobs.job_review_prioritization import job as prio_job
from appsec_review.jobs.job_review_prioritization.inputs import read_json
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.storage import atomic_json, file_sha256, shared as shared_storage
from appsec_review.storage.shared import SharedArtifacts, reference


REPO_ROOT = Path(__file__).resolve().parents[3]
PYTHON_GUARDS_QL = REPO_ROOT / "rules" / "codeql-graph-export" / "python" / "Guards.ql"
COLUMNS_JSON = REPO_ROOT / "rules" / "codeql-graph-export" / "columns.json"


def test_python_guards_ql_preserves_exact_column_contract_and_anchors_local_flow() -> None:
    ql_text = PYTHON_GUARDS_QL.read_text(encoding="utf-8")
    columns_doc = json.loads(COLUMNS_JSON.read_text(encoding="utf-8"))

    py_guards = next(
        q for q in columns_doc["languages"]["python"]["queries"] if q["query_id"] == "guards"
    )
    cpp_guards = next(
        q for q in columns_doc["languages"]["cpp"]["queries"] if q["query_id"] == "guards"
    )
    expected_params = [(col["type"], col["name"]) for col in py_guards["columns"]]
    assert [col["name"] for col in py_guards["columns"]] == [
        col["name"] for col in cpp_guards["columns"]
    ]
    assert len(expected_params) == 33

    matches = re.findall(r"query predicate (\w+)\(([^)]*)\)", ql_text)
    assert len(matches) == 1
    pred_name, raw_params = matches[0]
    assert pred_name == py_guards["result_set"] == "guards"
    parsed_params = [
        tuple(part.split()) for part in raw_params.split(",") if part.strip()
    ]
    assert parsed_params == expected_params

    assert "i.getTest()" in ql_text
    assert "ie.getTest()" in ql_text
    assert "guardTestSubExpr(" in ql_text
    assert "sinkOperandSubExpr(" in ql_text
    assert "fromNode.getScope() = toNode.getScope()" in ql_text
    assert "fromNode.getScope() = exportedSinkScope()" in ql_text
    assert "pragma[inline]" in ql_text
    assert "bindingset[sinkNode, operand]" in ql_text
    assert "DataFlow::localFlow(fromNode, toNode)" in ql_text
    assert not re.search(r"\bVariable\s+mentioned\s*\(\s*Expr\s+\w+\s*\)", ql_text)

    guard_state_body = ql_text.split("predicate guardState(", 1)[1].split("\n}\n", 1)[0]
    assert "exportedSinkOperand(sinkNode, operand, _)" in guard_state_body


def test_codeql_seed_selection_orders_non_test_1p_ahead_of_tests_and_defaults_to_400(
    tmp_path: Path,
) -> None:
    assert codeql_job.DEFAULT_CODEQL_SEED_LIMIT == 400
    assert codeql_job._effective_seed_limit(SimpleNamespace()) == 400
    assert codeql_job._effective_seed_limit(SimpleNamespace(seed_limit=None)) == 400
    assert codeql_job._effective_seed_limit(SimpleNamespace(seed_limit=175)) == 175

    for prod_path in (
        "app/src/api.cpp",
        "gameserver/src/udp_protocol.hpp",
        "src/contest.cpp",
        "src/latest.h",
        "src/bytestream.cpp",
    ):
        assert codeql_job.codeql_seed_path_tier(prod_path) == seeding.PATH_TIER_FIRST_PARTY

    for test_path in (
        "app/src/economy_test.cpp",
        "gameserver/src/udp_protocol_test.cpp",
        "src/SessionTest.cpp",
        "include/CodecTest.hpp",
        "src/AuthTests.cc",
        "tests/collections_api.py",
        "test/unit_helper.h",
    ):
        assert codeql_job.codeql_seed_path_tier(test_path) == seeding.PATH_TIER_TEST

    for vendor_path in (
        "third_party/studio_compat/httplib.h",
        "vendor/zlib/inflate.c",
        "external/fmt/format.h",
        "web/node_modules/pkg/index.js",
    ):
        assert codeql_job.codeql_seed_path_tier(vendor_path) == seeding.PATH_TIER_VENDORED

    candidates = [
        seeding.Seed("app/src/a_economy_test.cpp", 10, 12, (), rank=0),
        seeding.Seed("app/src/b_SessionTest.cpp", 20, 22, (), rank=0),
        seeding.Seed("include/CodecTest.hpp", 5, 8, (), rank=0),
        seeding.Seed("tests/helper.cpp", 1, 3, (), rank=0),
        seeding.Seed("third_party/studio_compat/httplib.h", 50, 52, (), rank=0),
        seeding.Seed("src/z_production.cpp", 100, 105, (), rank=3),
        seeding.Seed("gameserver/src/udp_protocol.hpp", 70, 72, (), rank=2),
        seeding.Seed("src/contest.cpp", 14, 16, (), rank=3),
    ]
    kept, dropped = codeql_job.select_codeql_seeds(candidates, seed_limit=3)
    assert dropped == 5
    assert [seed.path for seed in kept] == [
        "gameserver/src/udp_protocol.hpp",
        "src/contest.cpp",
        "src/z_production.cpp",
    ]

    run_root = tmp_path / "run"
    shard_path = run_root / "obs" / "upstream.sqlite"
    shard_path.parent.mkdir(parents=True, exist_ok=True)
    snap = "a" * 64
    builder = IndexBuilder(
        shard_path, name="observations", fingerprint="b" * 64, target_snapshot=snap, shard_id="semgrep"
    )
    obs_specs = [
        ("app/src/a_test.cpp", 10, "CRITICAL"),
        ("src/AuthTest.hpp", 15, "CRITICAL"),
        ("src/request.cpp", 40, "LOW"),
        ("app/src/api.cpp", 80, "MEDIUM"),
    ]
    for idx, (rel_p, line_no, sev) in enumerate(obs_specs):
        ident = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snap, {"i": idx})
        loc = SourceLocation(snap, rel_p, "c" * 64, 0, 10, line_no, line_no, 1, 5, {}, "exact", 1.0)
        builder.add_entity(
            EntityRecord(
                ident, f"obs-{idx}", "cpp.rule", "msg",
                {"producer": "tool-semgrep", "severity": sev, "rule_id": "cpp.rule"}, loc,
            )
        )
    sha = builder.build()
    mf_path = run_root / "manifests" / "upstream.json"
    write_manifest(
        mf_path, run_id="run-1", target_snapshot=snap, target_root=tmp_path,
        indexes=(
            IndexIdentity(
                "observations", "appsec-review/retrieval-index/2", sha, "b" * 64,
                shard_path.relative_to(run_root).as_posix(),
                {"job": "job_evidence_collection"}, shard_id="semgrep",
            ),
        ),
    )
    mf_ref = {"path": mf_path.relative_to(run_root).as_posix(), "sha256": file_sha256(mf_path)}
    scope = SimpleNamespace(
        scope_id="cpp-scope", root=".",
        files=[{"path": p, "sha256": "c" * 64} for p, _, _ in obs_specs],
    )
    from dataclasses import replace as _dc_replace
    from tests.test_codeql_seeded_export import _settings as _make_seeded_settings

    typed = _dc_replace(
        _make_seeded_settings("seeded"),
        export_queries=codeql_job.CodeQLExportSettings(seed_limit=2),
    )
    unit = SimpleNamespace(
        job=SimpleNamespace(run_root=run_root, config=SimpleNamespace(typed_settings=typed)),
        output=lambda name: {"upstream_manifests": [mf_ref]} if name == "plan.inventory" else {},
    )
    plan = codeql_job._seed_plan(unit, [scope])
    selected = plan.for_scope("cpp-scope")
    assert selected.total == 4
    assert selected.dropped == 2
    assert [s.path for s in selected.seeds] == ["app/src/api.cpp", "src/request.cpp"]


def test_codeql_normalize_one_filters_third_party_primary_paths_even_without_dispositions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.unit.job_codeql_analysis.test_planning import IMAGE, _receipt

    run_root = tmp_path / "run"
    attempt_root = run_root / "jobs" / "job_codeql_analysis" / "default" / "attempt_0001"
    (attempt_root / "out" / "codeql_observations").mkdir(parents=True, exist_ok=True)
    actor = {
        "run_id": "run-w4", "job_id": "job_codeql_analysis",
        "attempt_id": "attempt_0001", "orchestration": {"system": "fixture"},
    }
    claim_path = attempt_root / "claim.json"
    atomic_json(claim_path, {**actor, "attempt_path": attempt_root.relative_to(run_root).as_posix()})
    owner = SharedArtifacts(run_root, attempt_root, {**actor, "claim": reference(run_root, claim_path)})
    monkeypatch.setattr(shared_storage, "current", lambda: owner)

    settings = SimpleNamespace(
        sarif_bytes_limit=1024 * 1024, result_limit=100, concurrency=1,
        source_dispositions=SourceDispositions(),
    )
    monkeypatch.setattr(codeql_job, "_settings", lambda _unit: settings)

    target_root = run_root / "target"
    file_map = {
        "app/src/api.cpp": b"int main() { return 0; }\n",
        "app/src/pool.inl": b"inline int take() { return 0; }\n",
        "third_party/studio_compat/httplib.h": b"#pragma once\nclass Server {};\n",
        "third_party/studio_compat/zip.h": b"#pragma once\nstruct zip_t {};\n",
        "vendor/zlib/inflate.c": b"int inflate_stub() { return 0; }\n",
        "external/cjson/cJSON.c": b"int cjson_stub() { return 0; }\n",
        "web/node_modules/pkg/index.js": b"module.exports = {};\n",
    }
    catalog_files = []
    for rel, content in sorted(file_map.items()):
        fp = target_root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(content)
        catalog_files.append({
            "path": rel, "sha256": hashlib.sha256(content).hexdigest(),
            "size_bytes": len(content), "language": "cpp",
        })

    planned = build_codeql_plan(
        source_fingerprint="f" * 64, files=tuple(catalog_files),
        receipts=(_receipt("studio", "native", root="."),),
        supported_extractors=("cpp",), source_image_id=IMAGE,
    )
    (scope,) = planned.scopes
    assert "app/src/pool.inl" not in {item["path"] for item in scope.files}
    monkeypatch.setattr(codeql_job, "load_target_catalog", lambda _root: SimpleNamespace(
        source_fingerprint="f" * 64, files=tuple(catalog_files)))

    def _sarif_res(rule_id: str, uri: str, line: int = 1, flows: list[str] | None = None) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ruleId": rule_id, "message": {"text": f"hit in {uri}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line, "startColumn": 1, "endColumn": 5},
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": f"{uri}:{line}"},
        }
        if flows:
            entry["codeFlows"] = [{"threadFlows": [{"locations": [{
                "location": {
                    "message": {"text": "step"},
                    "physicalLocation": {
                        "artifactLocation": {"uri": f_uri, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": 1, "startColumn": 1, "endColumn": 3},
                    },
                }
            } for f_uri in flows]}]}]
        return entry

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [
                {"id": "cpp/cert/remove-const-or-volatile-qualification-cert", "defaultConfiguration": {"level": "warning"}},
                {"id": "cpp/cert/handle-all-exceptions", "defaultConfiguration": {"level": "warning"}},
            ]}},
            "results": [
                _sarif_res("cpp/cert/remove-const-or-volatile-qualification-cert", "third_party/studio_compat/httplib.h"),
                _sarif_res("cpp/cert/remove-const-or-volatile-qualification-cert", "third_party/studio_compat/zip.h"),
                _sarif_res("cpp/cert/remove-const-or-volatile-qualification-cert", "third_party/studio_compat/unlisted_header.hpp"),
                _sarif_res("cpp/cert/remove-const-or-volatile-qualification-cert", "vendor/zlib/inflate.c"),
                _sarif_res("cpp/cert/remove-const-or-volatile-qualification-cert", "external/cjson/cJSON.c"),
                _sarif_res("cpp/cert/remove-const-or-volatile-qualification-cert", "web/node_modules/pkg/index.js"),
                _sarif_res("cpp/cert/handle-all-exceptions", "app/src/api.cpp",
                           flows=["third_party/studio_compat/httplib.h", "app/src/api.cpp"]),
                _sarif_res("cpp/cert/handle-all-exceptions", "app/src/pool.inl"),
            ],
        }],
    }
    sarif_path = run_root / "cert-results.sarif"
    sarif_path.write_text(json.dumps(sarif_doc), encoding="utf-8")
    exec_path = run_root / "query-execution.json"
    exec_path.write_text(json.dumps({"exit_code": 0}), encoding="utf-8")

    def _ref(p: Path) -> dict[str, Any]:
        raw = p.read_bytes()
        return {"path": p.name, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}

    query = {
        "scope": asdict(scope),
        "query_profile": {"query_id": "cert-cpp", "kind": "custom", "query_suite": "cert-cpp-default.qls"},
        "database_identity": "d" * 64, "query_identity": "q" * 64,
        "terminal_status": "SUCCEEDED", "database_reused": False, "query_reused": False,
        "gaps": [], "sarif": _ref(sarif_path), "query_execution": _ref(exec_path),
    }
    unit = SimpleNamespace(
        job=SimpleNamespace(
            run_root=run_root, attempt_root=attempt_root, target_root=target_root,
            attempt_id="attempt_0001", source_fingerprint="f" * 64, review_policy=ReviewPolicy(),
            output_dir=lambda artifact, instance=None: attempt_root / "out" / artifact.name,
            output_file=lambda artifact, filename, instance=None: attempt_root / "out" / artifact.name / filename,
        ),
        unit_id="execution.scopes",
    )

    normalized = codeql_job._normalize_one(unit, query)
    assert normalized["gaps"] == []
    assert normalized["observation_count"] == 2

    shard_file = run_root / normalized["index_identity"]["relative_path"]
    with sqlite3.connect(shard_file) as con:
        obs_rows = con.execute(
            "SELECT e.name, l.path FROM entities e JOIN locations l ON e.identity = l.entity_id "
            "WHERE e.kind = 'tool_observation' ORDER BY l.path"
        ).fetchall()
    assert obs_rows == [("cpp/cert/handle-all-exceptions", "app/src/api.cpp"),
                        ("cpp/cert/handle-all-exceptions", "app/src/pool.inl")]


def test_review_prioritization_refreshes_corroborating_family_count_and_tools(
    tmp_path: Path,
) -> None:
    raw_corr_doc = {
        "schema": "appsec-review/corroborated-sast-evidence/1",
        "target_fingerprint": "f" * 64,
        "max_findings_per_scope": 5000,
        "cluster_count": 2,
        "clusters": [
            {
                "cluster_id": "cl-twin", "cwe_family": "CWE-89", "severity": "HIGH",
                "category": "source_sast", "message": "Twin Semgrep+OpenGrep SQLi",
                "location": {"path": "web/src/server.js", "start_line": 4, "end_line": 8},
                "corroborating_scanners": ["tool-opengrep", "tool-semgrep"],
                "corroboration_count": 2, "corroborating_family_count": 2,
                "scanner_rule_ids": ["tool-opengrep:js.sqli", "tool-semgrep:js.sqli"],
            },
            {
                "cluster_id": "cl-codeql-plus-semgrep", "cwe_family": "CWE-78", "severity": "CRITICAL",
                "category": "source_sast", "message": "Semgrep+OpenGrep corroborated by CodeQL",
                "location": {"path": "rust/src/lib.rs", "start_line": 2, "end_line": 6},
                "corroborating_scanners": ["tool-opengrep", "tool-semgrep"],
                "corroboration_count": 2, "corroborating_family_count": 1,
                "scanner_rule_ids": ["tool-opengrep:rs.cmdi", "tool-semgrep:rs.cmdi"],
            },
        ],
        "telemetry": {
            "raw_scanner_findings": 4, "corroborated_clusters": 2,
            "taint_traces_preserved": 0, "post_dedupe_capped_count": 2,
        },
    }
    norm_doc = prio_job.normalize_corroborated_sast_evidence(
        raw_corr_doc, codeql_loci=[("rust/src/lib.rs", 3, 4)],
    )
    by_id = {cl["cluster_id"]: cl for cl in norm_doc["clusters"]}

    assert by_id["cl-twin"]["corroborating_tool_families"] == ["semgrep_family"]
    assert by_id["cl-twin"]["corroborating_tools"] == ["semgrep_family"]
    assert by_id["cl-twin"]["corroborating_family_count"] == 1
    assert by_id["cl-twin"]["corroboration_count"] == 1
    assert by_id["cl-twin"]["multi_tool_corroborated"] is False

    assert by_id["cl-codeql-plus-semgrep"]["corroborating_tool_families"] == ["codeql", "semgrep_family"]
    assert by_id["cl-codeql-plus-semgrep"]["corroborating_tools"] == ["codeql", "semgrep_family"]
    assert by_id["cl-codeql-plus-semgrep"]["corroborating_family_count"] == 2
    assert by_id["cl-codeql-plus-semgrep"]["corroboration_count"] == 2
    assert by_id["cl-codeql-plus-semgrep"]["multi_tool_corroborated"] is True

    stale_twin_item = {
        "item_id": "file:a.py", "path": "a.py",
        "corroborating_tools": ["semgrep", "opengrep"],
        "corroborating_family_count": 2,
    }
    prio_composite.refresh_item_corroboration(stale_twin_item)
    assert stale_twin_item["corroborating_tools"] == ["semgrep_family"]
    assert stale_twin_item["corroborating_tool_families"] == ["semgrep_family"]
    assert stale_twin_item["corroborating_family_count"] == 1
    assert stale_twin_item["multi_tool_corroborated"] is False

    prio_composite.refresh_item_corroboration(stale_twin_item, extra_scanners=["codeql"])
    assert stale_twin_item["corroborating_tools"] == ["codeql", "semgrep_family"]
    assert stale_twin_item["corroborating_tool_families"] == ["codeql", "semgrep_family"]
    assert stale_twin_item["corroborating_family_count"] == 2
    assert stale_twin_item["multi_tool_corroborated"] is True

    from tests.unit.job_review_prioritization.test_contract import _job_context
    from tests.unit.job_review_prioritization.test_signals_and_rewiring import (
        SIGNALS_REGISTRY, SIGNALS_SCHEMA, _artifact_ref, _publish_handoff, _seed_polyglot_run,
    )

    run_root, target, snapshot, handoffs = _seed_polyglot_run(tmp_path)
    ev_corr = _artifact_ref(
        run_root,
        run_root / "jobs/job_evidence_collection/default/attempt_0001/out/corroborated_sast_evidence/corroborated-sast-evidence.json",
        {
            **raw_corr_doc, "target_fingerprint": snapshot,
            "clusters": [
                {**raw_corr_doc["clusters"][0], "location": {"path": "web/src/server.js", "start_line": 1, "end_line": 15}},
                {**raw_corr_doc["clusters"][1], "location": {"path": "rust/src/lib.rs", "start_line": 1, "end_line": 15}},
            ],
        },
    )
    ev_mf = run_root / "data" / "indices" / "manifests" / "evidence-w4.json"
    write_manifest(ev_mf, run_id=run_root.name, target_snapshot=snapshot, target_root=target, indexes=[])
    ev_doc = _artifact_ref(
        run_root, run_root / "fixture" / "evidence-w4.json",
        {
            "schema": "appsec-review/evidence-collection-handoff/1",
            "target_fingerprint": snapshot,
            "dispositions": [{"tool_id": "tool-semgrep", "terminal_status": "SUCCEEDED"}],
            "gaps": [], "corroborated_sast_evidence": ev_corr,
        },
    )
    handoffs["job_evidence_collection"] = _publish_handoff(
        run_root, "job_evidence_collection",
        {"evidence_publication.publish_handoff": {
            "artifact": ev_doc, "corroborated_sast_evidence": ev_corr,
            "index_manifest": _artifact_ref(run_root, ev_mf),
        }},
    )

    rs_sha = hashlib.sha256((target / "rust/src/lib.rs").read_bytes()).hexdigest()
    cql_shard = run_root / "jobs/job_codeql_analysis/default/attempt_0001/out/codeql_observations/cql-rust.sqlite"
    cql_shard.parent.mkdir(parents=True, exist_ok=True)
    cql_builder = IndexBuilder(
        cql_shard, name="observations", fingerprint="d" * 64, target_snapshot=snapshot, shard_id="cql-rust"
    )
    cql_obs = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"id": "cql-1"})
    cql_loc = SourceLocation(snapshot, "rust/src/lib.rs", rs_sha, 0, 12, 3, 3, 1, 8, {}, "exact", 1.0)
    cql_builder.add_entity(EntityRecord(
        cql_obs, "0:0", "rust/command-injection", "CodeQL command injection",
        {"producer": "codeql", "severity": "HIGH", "rule_id": "rust/command-injection"}, cql_loc,
    ))
    cql_sha = cql_builder.build()
    cql_mf = run_root / "jobs/job_codeql_analysis/default/attempt_0001/out/codeql_plan_and_summary/codeql-attempt_0001.json"
    write_manifest(
        cql_mf, run_id=run_root.name, target_snapshot=snapshot, target_root=target,
        indexes=(IndexIdentity(
            "observations", "appsec-review/retrieval-index/2", cql_sha, "d" * 64,
            cql_shard.relative_to(run_root).as_posix(), {"job": "job_codeql_analysis"}, shard_id="cql-rust",
        ),),
    )
    cql_summary = _artifact_ref(
        run_root,
        run_root / "jobs/job_codeql_analysis/default/attempt_0001/out/codeql_plan_and_summary/summary.json",
        {
            "schema": "appsec-review/codeql-analysis-handoff/1", "source_fingerprint": snapshot,
            "scopes": [], "graph_exports": [], "extractor_inventory": ["rust"],
            "non_applicable": [], "gaps": [], "processing_decisions": [],
            "observation_count": 1, "security_findings": [],
        },
    )
    handoffs["job_codeql_analysis"] = _publish_handoff(
        run_root, "job_codeql_analysis",
        {"acceptance.publish_handoff": {
            "artifact": cql_summary, "index_manifest": _artifact_ref(run_root, cql_mf),
            "terminal_status": "SUCCEEDED",
        }},
    )

    ctx = _job_context(tmp_path, run_root, target, snapshot, handoffs)
    result = prio_job.build_job().execute(ctx)
    pub = result["outputs"]["publish.publish_handoff"]
    signals_doc = read_json(run_root, pub["prioritization_signals_artifact"])
    jsonschema.validate(instance=signals_doc, schema=SIGNALS_SCHEMA, registry=SIGNALS_REGISTRY)

    ranking = read_json(run_root, result["outputs"]["prioritize.score"]["artifact"])
    files_by_path = {item["path"]: item for item in ranking["files"]}

    js_file = files_by_path["web/src/server.js"]
    assert js_file["corroborating_scanners"] == ["tool-opengrep", "tool-semgrep"]
    assert js_file["corroborating_tools"] == ["semgrep_family"]
    assert js_file["corroborating_tool_families"] == ["semgrep_family"]
    assert js_file["corroborating_family_count"] == 1
    assert js_file["corroborating_tool_count"] == 1
    assert js_file["multi_tool_corroborated"] is False

    rs_file = files_by_path["rust/src/lib.rs"]
    assert rs_file["corroborating_scanners"] == ["codeql", "tool-opengrep", "tool-semgrep"]
    assert rs_file["corroborating_tools"] == ["codeql", "semgrep_family"]
    assert rs_file["corroborating_tool_families"] == ["codeql", "semgrep_family"]
    assert rs_file["corroborating_family_count"] == 2
    assert rs_file["corroborating_tool_count"] == 2
    assert rs_file["multi_tool_corroborated"] is True

    js_fns = [
        fn for fn in ranking["functions"]
        if fn["path"] == "web/src/server.js" and fn["start_line"] <= 15
    ]
    rs_fns = [
        fn for fn in ranking["functions"]
        if fn["path"] == "rust/src/lib.rs" and fn["start_line"] <= 15
    ]
    assert js_fns and all(fn["corroborating_family_count"] == 1 for fn in js_fns)
    assert all(fn["corroborating_tools"] == ["semgrep_family"] for fn in js_fns)
    assert rs_fns and any(fn["corroborating_family_count"] == 2 for fn in rs_fns)
    assert any(fn["corroborating_tools"] == ["codeql", "semgrep_family"] for fn in rs_fns)

    handoff_doc = read_json(run_root, pub["artifact"])
    for summary_item in (*handoff_doc["top_files"], *handoff_doc["top_functions"]):
        if summary_item["path"] == "rust/src/lib.rs":
            assert summary_item["corroborating_family_count"] == 2
            assert summary_item["corroborating_tools"] == ["codeql", "semgrep_family"]
        elif summary_item["path"] == "web/src/server.js":
            assert summary_item["corroborating_family_count"] == 1
            assert summary_item["corroborating_tools"] == ["semgrep_family"]
