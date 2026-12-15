"""Focused unit regressions for multi-scope SARIF correlation, path/line normalization, and analyzer sink mapping."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.graph import contract as c
from appsec_review.graph.analyzers import CHECK_SINK_CLASS, apply_analyzer_sinks, sink_class_of
from appsec_review.graph.correlate import (
    CorrelationState,
    correlate,
    normalize_sarif_path,
)
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.job_code_graph_index import JOB_ID, alternate_cpg as alt, build_job
from appsec_review.jobs.job_code_graph_index.job import CONSUMES, PRODUCES
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_json, file_sha256
from tests.fixtures.graph.job.builder import (
    BRIDGED_FLOW,
    CODEQL,
    NATIVE,
    ROOT,
    SNAPSHOT,
    SYNTHETIC,
    SYNTHETIC_PATH,
    stage_run,
)
from tests.fixtures.graph.secondary.builder import build_secondary


def _run_code_graph_job(staged) -> dict[str, Any]:
    attempt_id = "attempt_0001"
    attempt_root = staged.run_root / "jobs" / JOB_ID / "default" / attempt_id
    attempt_root.mkdir(parents=True, exist_ok=True)
    metadata_root = staged.run_root / "metadata"
    metadata_root.mkdir(parents=True, exist_ok=True)
    ctx = JobContext(
        run_id=staged.run_id,
        attempt_id=attempt_id,
        trigger="unit_test",
        repository_root=ROOT,
        run_root=staged.run_root,
        attempt_root=attempt_root,
        metadata_root=metadata_root,
        orchestration=MappingProxyType({"driver": "unit"}),
        config=staged.config.job(JOB_ID),
        events=EventLog(metadata_root / f"{attempt_id}.events.jsonl"),
        target_root=staged.target,
        source_fingerprint=SNAPSHOT,
        review_policy=staged.config.review_policy,
        resolved_config_sha256=staged.config.resolved_sha256,
        produces=PRODUCES,
        consumes=CONSUMES,
    )
    job = build_job()
    for validator in job.input_validators:
        validator(ctx, None)
    result = dict(job.handler(ctx))
    ctx.close_gap_streams()
    return result


def test_multi_scope_sarif_correlation_routes_to_owning_scope_and_reports_unclaimed_once(
    tmp_path: Path,
) -> None:
    staged = stage_run(tmp_path, with_priority=False)
    run_root = staged.run_root
    syn_bytes = (staged.target / SYNTHETIC_PATH).read_bytes()
    syn_source = SourceFile.from_bytes(syn_bytes)

    # Replace the per-scope CodeQL observation shard with a shared multi-scope observation shard
    # plus a cross-scope observation placed in Scope A (NATIVE)'s shard whose file belongs to Scope B (SYNTHETIC).
    obs_b_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"obs": "scope-b-bridged"})
    obs_cross_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"obs": "cross-in-a-shard"})
    obs_unowned_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"obs": "unowned-orphan"})

    uri_variants = (
        f"file:///workspace/{SYNTHETIC_PATH}",
        f"./{SYNTHETIC_PATH}",
        f"file:///scratch/workspace/{SYNTHETIC_PATH}",
        SYNTHETIC_PATH,
        f"file:///workspace/{SYNTHETIC_PATH}",
    )
    bridged_steps = [
        {
            "ordinal": ordinal + 1,
            "code_flow": 0,
            "thread_flow": 0,
            "message": f"step-{ordinal}",
            "location": {
                "path": uri_variants[ordinal],
                "file_sha256": syn_source.sha256,
                "start_line": span[0],
                "start_column": span[1],
                "end_line": span[2],
                "end_column": span[3],
            },
        }
        for ordinal, span in enumerate(BRIDGED_FLOW)
    ]

    obs_b_entity = EntityRecord(
        obs_b_id,
        "scope-b-bridged",
        "cpp/overflow",
        "bridged flow in scope B",
        {"producer": "codeql", "rule_id": "cpp/overflow", "flows": bridged_steps},
        SourceLocation(
            SNAPSHOT, SYNTHETIC_PATH, syn_source.sha256, 0, syn_source.size, 45, 45, 1, 1, {}, "exact", 1.0
        ),
    )
    obs_cross_entity = EntityRecord(
        obs_cross_id,
        "cross-in-a-shard",
        "cpp/overflow",
        "cross-scope flow in scope B file",
        {"producer": "codeql", "rule_id": "cpp/overflow", "flows": bridged_steps},
        SourceLocation(
            SNAPSHOT, SYNTHETIC_PATH, syn_source.sha256, 0, syn_source.size, 45, 45, 1, 1, {}, "exact", 1.0
        ),
    )
    unowned_sha = hashlib.sha256(b"void ghost() {}\n").hexdigest()
    obs_unowned_entity = EntityRecord(
        obs_unowned_id,
        "unowned-orphan",
        "cpp/unowned",
        "unowned flow in no scope",
        {
            "producer": "codeql",
            "rule_id": "cpp/unowned",
            "flows": [
                {
                    "ordinal": 1,
                    "code_flow": 0,
                    "thread_flow": 0,
                    "message": "src",
                    "location": {
                        "path": "file:///workspace/unowned/ghost.cpp",
                        "file_sha256": unowned_sha,
                        "start_line": 1,
                        "start_column": 1,
                        "end_line": 1,
                        "end_column": 5,
                    },
                },
                {
                    "ordinal": 2,
                    "code_flow": 0,
                    "thread_flow": 0,
                    "message": "sink",
                    "location": {
                        "path": "./unowned/ghost.cpp",
                        "file_sha256": unowned_sha,
                        "start_line": 1,
                        "start_column": 6,
                        "end_line": 1,
                        "end_column": 12,
                    },
                },
            ],
        },
        None,
    )

    cql_attempt = run_root / "jobs" / CODEQL / "default" / "attempt_0001"
    obs_dir = cql_attempt / "out" / "codeql_observations"

    def _build_obs_shard(shard_id: str, producer: dict[str, Any], records: list[EntityRecord]) -> IndexIdentity:
        fp = index_fingerprint(
            name="observations",
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": shard_id}],
            tool_identity=producer,
            parser_identity="fixture/1",
            normalizer_identity="fixture/1",
            mapping_identity="fixture/1",
        )
        shard_path = obs_dir / f"{shard_id}-{fp[:16]}.sqlite"
        builder = IndexBuilder(
            shard_path, name="observations", fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id
        )
        for rec in records:
            builder.add_entity(rec)
        builder.add_coverage(shard_id, "complete")
        return IndexIdentity(
            "observations",
            "appsec-review/retrieval-index/2",
            builder.build(),
            fp,
            shard_path.relative_to(run_root).as_posix(),
            producer,
            (),
            shard_id,
        )

    shared_shard = _build_obs_shard(
        "codeql-shared-observations",
        {"job": CODEQL, "unit": "normalize.scopes", "query_profile": "default"},
        [obs_b_entity, obs_unowned_entity],
    )
    native_shard = _build_obs_shard(
        f"codeql-cpp-{NATIVE}-default",
        {"job": CODEQL, "unit": "normalize.scopes", "language": "cpp", "query_profile": "default"},
        [obs_cross_entity],
    )

    accepted_doc = json.loads((run_root / "data" / "indices" / "accepted.json").read_text(encoding="utf-8"))
    manifest_path = run_root / accepted_doc["manifest_path"]
    kept_indexes = [
        IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
        for item in staged.upstream_shards
        if not (item["name"] == "observations" and (item.get("producer") or {}).get("job") == CODEQL)
    ]
    write_manifest(
        manifest_path,
        run_id=staged.run_id,
        target_snapshot=SNAPSHOT,
        target_root=staged.target,
        indexes=[*kept_indexes, shared_shard, native_shard],
    )
    accepted_doc["manifest_sha256"] = file_sha256(manifest_path)
    atomic_json(run_root / "data" / "indices" / "accepted.json", accepted_doc)

    outcome = _run_code_graph_job(staged)
    assert outcome["status"] == "COMPLETED_WITH_GAPS"
    corr_out = outcome["outputs"]["correlate.scopes"]
    pub_out = outcome["outputs"]["acceptance.publish_handoff"]

    scopes_by_id = {sc["scope_id"]: sc for sc in corr_out["scopes"]}
    scope_a = scopes_by_id[NATIVE]
    scope_b = scopes_by_id[SYNTHETIC]

    # Scope A (NATIVE) does not own src/synthetic.cpp or unowned/ghost.cpp -> zero broken SARIF gaps in Scope A!
    assert scope_a["counts"]["correlation_states"] == {"bridged": 0, "partial": 0, "broken": 0}
    assert not any("sarif_correlation_broken" in gap for gap in scope_a["gaps"])

    # Scope B (SYNTHETIC) correlated both obs_b_entity and obs_cross_entity into its dataflow_path!
    assert scope_b["counts"]["correlation_states"] == {"bridged": 2, "partial": 0, "broken": 0}
    assert not any("sarif_correlation_broken" in gap for gap in scope_b["gaps"])

    pub_manifest, _ = load_verified_manifest(
        run_root, run_root / pub_out["index_manifest"]["path"], pub_out["index_manifest"]["sha256"]
    )
    b_path_shards = [
        item
        for item in pub_manifest["indexes"]
        if item["name"] == "graph"
        and (item.get("producer") or {}).get("scope_id") == SYNTHETIC
        and (item.get("producer") or {}).get("family") == "dataflow_path"
    ]
    b_relations = list(ShardSet(run_root, b_path_shards).relations(b_path_shards, kinds=("DERIVED_FROM",)))
    derived_targets = {rel["target_id"] for rel in b_relations}
    assert {obs_b_id.value, obs_cross_id.value} <= derived_targets

    # No spurious sarif_unmapped_step or sarif_correlation_broken for Scope B's correlated observations anywhere!
    all_pub_gaps = pub_out["gaps"]
    assert not any(obs_b_id.value in gap for gap in all_pub_gaps)
    assert not any(obs_cross_id.value in gap for gap in all_pub_gaps)

    # Genuinely unresolvable observation not claimed by ANY scope still emits its honest named gap ONCE!
    broken_unowned = [
        gap for gap in corr_out["gaps"] if "sarif_correlation_broken" in gap and obs_unowned_id.value in gap
    ]
    assert broken_unowned == [
        f"sarif_correlation_broken: observation {obs_unowned_id.value} code_flow 0.0: endpoint_unmapped"
    ]
    unmapped_unowned = [
        gap for gap in all_pub_gaps if gap.startswith("sarif_unmapped_step:") and obs_unowned_id.value in gap
    ]
    assert len(unmapped_unowned) >= 1


def test_sarif_codeflows_path_and_line_normalization_in_correlate_and_alternate_cpg(
    tmp_path: Path,
) -> None:
    assert normalize_sarif_path("file:///workspace/app/src/udp_server.cpp") == "app/src/udp_server.cpp"
    assert normalize_sarif_path("./app/src/udp_server.cpp") == "app/src/udp_server.cpp"
    assert normalize_sarif_path("file:///usr/include/nlohmann/json.hpp") is None

    # 1. Raw SARIF codeFlows with file:///workspace/..., ./..., line-only/parameter-line steps,
    #    contained operand sub-spans, and wrapper-call interior step correlation.
    wrapper_c = (
        "#include <stdio.h>\n"
        "#include <unistd.h>\n"
        "static void log_sink(const char *fmt) {\n"
        "    printf(fmt);\n"
        "}\n"
        "void handle_req(int fd) {\n"
        "    char buf[64];\n"
        "    read(fd, buf, sizeof buf);\n"
        "    log_sink(buf);\n"
        "}\n"
    )
    src_map = {"src/io.c": SourceFile.from_bytes(wrapper_c.encode("utf-8"))}
    fixture = build_secondary(tmp_path, clangd=None, ir_calls=None, ast_calls=None, tree_sitter_calls=None)
    fixture.sources["src/io.c"] = src_map["src/io.c"]

    entry = fixture.entry("read(fd, buf, sizeof buf)", 0)
    whole_printf = fixture.location("src/io.c", "printf(fmt)")
    fmt_arg = fixture.location("src/io.c", "fmt", 1)
    sink_base = fixture.sink("fmt", 1)
    sink = replace(
        sink_base,
        location=whole_printf,
        payload={
            **sink_base.payload,
            "result": {
                **sink_base.payload["result"],
                "operand": {"exact": True, "location": asdict(fmt_arg)},
            },
        },
    )
    path = fixture.path(
        entry,
        sink,
        (
            ("read(fd, buf, sizeof buf)", 0),
            ("buf", 2),  # call-site argument in log_sink(buf) at line 9
            ("fmt", 0),  # parameter const char *fmt at line 3
            ("fmt", 1),  # sink argument in printf(fmt) at line 4
        ),
    )

    # Raw SARIF v2.1.0 codeFlows using file:///workspace/ and ./ paths + line-only endpoints (no endColumn)
    obs_line_sarif = {
        "identity": "asr:tool_observation:" + "1" * 64,
        "kind": "tool_observation",
        "payload": {
            "producer": "semgrep",
            "codeFlows": [
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "file:///workspace/src/io.c"},
                                            "region": {"startLine": 8, "startColumn": 5},
                                        }
                                    }
                                },
                                {
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "./src/io.c"},
                                            "region": {"startLine": 3, "startColumn": 34},
                                        }
                                    }
                                },
                                {
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "file:///scratch/workspace/src/io.c"},
                                            "region": {"startLine": 4},
                                        }
                                    }
                                },
                            ]
                        }
                    ]
                }
            ],
        },
    }
    # Wrapper-call SARIF observation ending at log_sink(buf) (interior path step 1)
    buf_call_loc = fixture.location("src/io.c", "buf", 2)
    entry_loc = entry.location
    assert entry_loc is not None
    obs_wrapper = {
        "identity": "asr:tool_observation:" + "2" * 64,
        "kind": "tool_observation",
        "payload": {
            "producer": "codeql",
            "flows": [
                {
                    "code_flow": 0,
                    "thread_flow": 0,
                    "ordinal": 1,
                    "location": {
                        "path": "file:///workspace/src/io.c",
                        "start_line": entry_loc.start_line,
                        "start_column": entry_loc.start_column,
                        "end_line": entry_loc.end_line,
                        "end_column": entry_loc.end_column,
                    },
                },
                {
                    "code_flow": 0,
                    "thread_flow": 0,
                    "ordinal": 2,
                    "location": {
                        "path": "./src/io.c",
                        "start_line": buf_call_loc.start_line,
                        "start_column": buf_call_loc.start_column,
                        "end_line": buf_call_loc.end_line,
                        "end_column": buf_call_loc.end_column,
                    },
                },
            ],
        },
    }

    corr = correlate([entry, sink, path], [obs_line_sarif, obs_wrapper], sources=src_map)
    by_obs = {item.observation: item for item in corr.correlations}
    assert by_obs[obs_line_sarif["identity"]].state is CorrelationState.PARTIAL
    assert by_obs[obs_line_sarif["identity"]].path == path.identity.value
    assert by_obs[obs_wrapper["identity"]].state is CorrelationState.PARTIAL
    assert by_obs[obs_wrapper["identity"]].path == path.identity.value
    assert corr.summary["states"] == {"bridged": 0, "partial": 2, "broken": 0}
    assert len([r for r in corr.relations if r.kind is RelationKind.DERIVED_FROM and r.source_id == path.identity.value]) == 2

    # 2. Alternate CPG: parameter/header-line matching when tree_sitter body + clangd + codeql point stubs coexist,
    #    plus file:///workspace/... normalization and external system-header intermediate step bridging.
    cpg = alt.synthesize_alternate_cpg(
        tree_sitter_files=[
            {
                "path": "app/src/udp_server.cpp",
                "language": "cpp",
                "functions": [
                    {
                        "function_id": "ts-handle",
                        "name": "handle_datagram",
                        "qualified_name": "handle_datagram",
                        "start_line": 10,
                        "end_line": 25,
                        "parameters": ["data", "len"],
                    },
                    {
                        "function_id": "ts-sink",
                        "name": "on_ticket_join",
                        "qualified_name": "on_ticket_join",
                        "start_line": 30,
                        "end_line": 45,
                        "parameters": ["payload"],
                    },
                ],
                "cfg_nodes": [
                    {"node_id": "b1", "function_id": "ts-handle", "block_kind": "entry", "start_line": 10, "end_line": 25},
                    {"node_id": "b2", "function_id": "ts-sink", "block_kind": "entry", "start_line": 30, "end_line": 45},
                ],
            }
        ],
        clangd_symbols=[
            {
                "identity": "clangd-handle",
                "name": "handle_datagram",
                "payload": {"kind": "Method", "qualified_name": "StudioUdpServer::handle_datagram"},
                "location": {"path": "app/src/udp_server.cpp", "start_line": 10, "end_line": 10},
            },
            {
                "identity": "clangd-sink",
                "name": "on_ticket_join",
                "payload": {"kind": "Method", "qualified_name": "StudioUdpServer::on_ticket_join"},
                "location": {"path": "app/src/udp_server.cpp", "start_line": 30, "end_line": 30},
            },
        ],
        codeql_facts=[
            {
                "identity": "cql-sym-handle",
                "kind": "symbol",
                "name": "handle_datagram",
                "payload": {
                    "kind": "function",
                    "qualified_name": "(unnamed namespace)::StudioUdpServer::handle_datagram",
                    "producer": {"name": "codeql-export"},
                },
                "location": {"path": "app/src/udp_server.cpp", "start_line": 10, "end_line": 10},
            },
            {
                "identity": "cql-sym-sink",
                "kind": "symbol",
                "name": "on_ticket_join",
                "payload": {
                    "kind": "function",
                    "qualified_name": "(unnamed namespace)::StudioUdpServer::on_ticket_join",
                    "producer": {"name": "codeql-export"},
                },
                "location": {"path": "app/src/udp_server.cpp", "start_line": 30, "end_line": 30},
            },
        ],
        sarif_observations=[
            {
                "identity": "asr:tool_observation:" + "3" * 64,
                "payload": {
                    "flows": [
                        {
                            "code_flow": 0,
                            "thread_flow": 0,
                            "ordinal": 1,
                            "location": {"path": "file:///workspace/app/src/udp_server.cpp", "start_line": 10},
                        },
                        {
                            "code_flow": 0,
                            "thread_flow": 0,
                            "ordinal": 2,
                            "location": {
                                "path": None,
                                "start_line": 233,
                                "producer_location": {"artifactLocation": {"uri": "file:///usr/include/string.h"}},
                            },
                        },
                        {
                            "code_flow": 0,
                            "thread_flow": 0,
                            "ordinal": 3,
                            "location": {"path": "./app/src/udp_server.cpp", "start_line": 30},
                        },
                    ]
                },
            }
        ],
    )
    assert not [g for g in cpg["gaps"] if g.startswith(("sarif_unmapped_step:", "ambiguous_enclosing_function:"))]
    nodes_by_id = {n["node_id"]: n for n in cpg["nodes"]}
    taint_edges = [e for e in cpg["edges"] if e["edge_kind"] == "TAINT_STEP"]
    assert [(nodes_by_id[e["source_id"]]["name"], nodes_by_id[e["target_id"]]["name"]) for e in taint_edges] == [
        ("handle_datagram", "on_ticket_join")
    ]


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("clang-analyzer-optin.core.EnumCastOutOfRange", c.SinkClass.INTEGER_CONVERSION),
        ("optin.core.EnumCastOutOfRange", c.SinkClass.INTEGER_CONVERSION),
        ("clang-analyzer-security.ArrayBound", c.SinkClass.MEMORY_READ),
        ("security.insecureAPI.bcopy", c.SinkClass.MEMORY_WRITE),
        ("security.insecureAPI.bzero", c.SinkClass.MEMORY_WRITE),
        ("security.insecureAPI.bcmp", c.SinkClass.MEMORY_READ),
        ("security.insecureAPI.vfork", c.SinkClass.COMMAND_EXECUTION),
        ("clang-analyzer-optin.taint.TaintedFormatString", c.SinkClass.FORMAT_STRING),
        ("cert-fio30-c", c.SinkClass.FORMAT_STRING),
        ("clang-diagnostic-format-security", c.SinkClass.FORMAT_STRING),
        ("bugprone-suspicious-memset-usage", c.SinkClass.MEMORY_WRITE),
        ("bugprone-suspicious-realloc-usage", c.SinkClass.ALLOCATION_SIZE),
        ("bugprone-too-small-loop-variable", c.SinkClass.INTEGER_CONVERSION),
        ("cert-str31-c", c.SinkClass.MEMORY_WRITE),
        ("cert-str32-c", c.SinkClass.MEMORY_READ),
        ("cert-str34-c", c.SinkClass.INTEGER_CONVERSION),
        ("cert-int31-c", c.SinkClass.INTEGER_CONVERSION),
        ("cert-int32-c", c.SinkClass.INTEGER_CONVERSION),
        ("cert-mem35-c", c.SinkClass.ALLOCATION_SIZE),
        ("cert-msc30-c", c.SinkClass.CRYPTO_MISUSE),
        ("cert-msc50-cpp", c.SinkClass.CRYPTO_MISUSE),
    ],
)
def test_newly_mapped_security_analyzer_checks_resolve_to_closed_sink_classes(
    check: str, expected: c.SinkClass
) -> None:
    assert c.SinkClass.UNCLASSIFIED not in CHECK_SINK_CLASS.values()
    assert sink_class_of(check) is expected


def test_newly_mapped_checks_corroborate_sinks_and_keep_non_sink_checks_unmapped(tmp_path: Path) -> None:
    fixture = build_secondary(tmp_path)
    sink = fixture.sink("memcpy(out, buf, k)")
    loc = asdict(fixture.location("src/io.c", "memcpy(out, buf, k)"))
    rows = [
        {
            "identity": "asr:tool_observation:bcopy",
            "name": "clang-analyzer-security.insecureAPI.bcopy",
            "payload": {"scanner": "clang-tidy", "native_rule_id": "clang-analyzer-security.insecureAPI.bcopy"},
            "location": loc,
        },
        {
            "identity": "asr:tool_observation:enum-cast",
            "name": "clang-analyzer-optin.core.EnumCastOutOfRange",
            "payload": {"scanner": "clang-tidy", "native_rule_id": "clang-analyzer-optin.core.EnumCastOutOfRange"},
            "location": loc,
        },
        {
            "identity": "asr:tool_observation:alpha",
            "name": "alpha.security.ArrayBoundV2",
            "payload": {"scanner": "clang-static-analyzer", "native_rule_id": "alpha.security.ArrayBoundV2"},
            "location": loc,
        },
        {
            "identity": "asr:tool_observation:style",
            "name": "performance-avoid-endl",
            "payload": {"scanner": "clang-tidy", "native_rule_id": "performance-avoid-endl"},
            "location": loc,
        },
    ]
    upstream = [{"index": "observations", "shard_id": "clang-static-1", "sha256": "a" * 64}]
    scope = {"scope_id": "codeql-cpp-native-main", "language": "cpp", "build_unit_id": "bu-1", "component_id": None}
    res = apply_analyzer_sinks([sink], rows, upstream, target_snapshot=SNAPSHOT, scope=scope)
    assert res.summary["corroborated"] == 1
    assert res.summary["analyzer_only"] == 1
    assert res.summary["unmapped_checks"] == {"alpha.security.ArrayBoundV2": 1, "performance-avoid-endl": 1}
