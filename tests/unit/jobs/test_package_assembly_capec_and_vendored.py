"""Focused unit tests for Wave-8 Chunk 23: CAPEC/ATT&CK reference intelligence and vendored package assembly."""

from __future__ import annotations

from dataclasses import asdict, replace
from datetime import datetime, timezone
import functools
import hashlib
import json
from pathlib import Path
import sqlite3
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.config import JobConfig, ToolCapabilityConfig, load_config
from appsec_review.config.assurance import ReviewPolicy
from appsec_review.indexing.derive import publish_derived
from appsec_review.indexing.products_base import AcceptedShards, to_derived
from appsec_review.indexing.sast import build_scanner_correlation
from appsec_review.jobs.job_review_data_indexing.job import (
    FEED_STEPS,
    JOB_ID as INDEXING_JOB_ID,
    PRODUCES as INDEXING_PRODUCES,
    TOPOLOGY as INDEXING_TOPOLOGY,
    build_job as build_indexing_job,
    feed_pins,
)
from appsec_review.jobs.job_review_data_indexing.reference_intelligence import (
    UNNORMALIZED_CAPEC_ATTACK_GAP,
)
from appsec_review.jobs.job_review_package_assembly.job import (
    CONSUMES as PACKAGE_CONSUMES,
    JOB_ID as PACKAGE_JOB_ID,
    PRODUCES as PACKAGE_PRODUCES,
    build_job as build_package_job,
    publish_review_packages_with_manifest,
)
from appsec_review.jobs.job_third_party_data_sync.publication import publish_snapshot
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.precomputed import FACT_SCHEMA
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.review_packages import verify_review_packages
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff


REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "target-sha256:" + "c" * 64


@functools.lru_cache(maxsize=1)
def _base_config():
    return load_config(REPO_ROOT / "appsec-review.toml")


def _make_indexing_job_config() -> JobConfig:
    base = _base_config().job(INDEXING_JOB_ID)
    merged = {**dict(base.settings), "fts_image_validation": "disabled"}
    return replace(base, settings=MappingProxyType(merged))


def _make_package_job_config(extra_settings: dict[str, Any] | None = None) -> JobConfig:
    base = _base_config().job(PACKAGE_JOB_ID)
    settings: dict[str, Any] = {"max_page_size": 20}
    if extra_settings:
        settings.update(extra_settings)
    return replace(base, settings=MappingProxyType(settings))


def _create_mitre_sqlite(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE entry("
            "source TEXT NOT NULL, external_id TEXT NOT NULL, object_type TEXT NOT NULL, "
            "name TEXT, description TEXT, modified TEXT, raw_json TEXT, "
            "PRIMARY KEY(source, external_id))"
        )
        conn.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        cwe_rows = [
            ("cwe", "CWE-20", "weakness", "Improper Input Validation", "desc", None, '{"abstraction":"Class","status":"Draft"}'),
            ("cwe", "CWE-89", "weakness", "SQL Injection", "desc", None, '{"abstraction":"Base","status":"Stable"}'),
            ("cwe", "CWE-117", "weakness", "Improper Output Neutralization for Logs", "desc", None, '{"abstraction":"Base","status":"Draft"}'),
            ("cwe", "CWE-120", "weakness", "Classic Buffer Overflow", "desc", None, '{"abstraction":"Base","status":"Incomplete"}'),
            ("cwe", "CWE-287", "weakness", "Improper Authentication", "desc", None, '{"abstraction":"Class","status":"Draft"}'),
        ]
        capec_100_json = json.dumps({
            "external_references": [
                {"source_name": "capec", "external_id": "CAPEC-100"},
                {"source_name": "cwe", "external_id": "CWE-120"},
            ]
        })
        capec_rows = [
            ("capec", "CAPEC-66", "attack-pattern", "SQL Injection", "desc", None, "{}"),
            ("capec", "CAPEC-100", "attack-pattern", "Overflow Buffers", "desc", None, capec_100_json),
            ("capec", "CAPEC-114", "attack-pattern", "Authentication Abuse", "desc", None, "{}"),
            ("capec", "CAPEC-268", "attack-pattern", "Audit Log Manipulation", "desc", None, "{}"),
        ]
        attack_rows = [
            ("enterprise_attack", "T1070", "attack-pattern", "Indicator Removal", "desc", None, "{}"),
            ("enterprise_attack", "T1134", "attack-pattern", "Access Token Manipulation", "desc", None, "{}"),
        ]
        conn.executemany("INSERT INTO entry VALUES (?, ?, ?, ?, ?, ?, ?)", [*cwe_rows, *capec_rows, *attack_rows])
        conn.commit()
    finally:
        conn.close()


def _seed_pinned_mitre_feed(feed_repo_root: Path, run_root: Path, tmp_path: Path) -> dict[str, Any]:
    sqlite_src = tmp_path / "seed_mitre.sqlite"
    _create_mitre_sqlite(sqlite_src)
    mitre_feed_dir = feed_repo_root / "data" / "feeds" / "mitre"
    publish_snapshot(
        mitre_feed_dir,
        feed_id="mitre",
        schema="appsec-review/mitre-feed/1",
        files={"index/mitre.sqlite": sqlite_src},
        manifest_fields={},
    )
    pointer = json.loads((mitre_feed_dir / "current.json").read_text(encoding="utf-8"))
    pointer["published_at"] = "2026-12-14T00:00:00Z"
    atomic_json(mitre_feed_dir / "current.json", pointer)

    resolved_doc = {
        "jobs": {
            "job_third_party_data_sync": {
                "steps": {
                    FEED_STEPS["mitre"]: {"settings": {"feed_root": str(mitre_feed_dir)}},
                }
            }
        }
    }
    cfg_path = run_root / "data" / "configuration" / "resolved.json"
    atomic_json(cfg_path, resolved_doc)
    cfg_sha = file_sha256(cfg_path)
    atomic_json(run_root / "data" / "configuration" / "manifest.json", {"resolved_sha256": cfg_sha})

    pins = feed_pins(
        feed_repo_root,
        resolved_doc,
        max_age_days=365,
        now=datetime(2026, 12, 15, 0, 0, tzinfo=timezone.utc),
    )
    assert pins["mitre"]["status"] == "pinned"
    assert pins["mitre"]["stale"] is False
    return {"pin": pins["mitre"], "resolved_config_sha256": cfg_sha}


def _build_obs_shard(run_root: Path, cwe_list: list[str]) -> IndexIdentity:
    fp = index_fingerprint(
        name="observations",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"shard": "obs-cwe"}],
        tool_identity={"job": "job_evidence_collection"},
        parser_identity="u/1",
        normalizer_identity="u/1",
        mapping_identity="u/1",
    )
    shard_path = run_root / "data" / "indices" / "observations" / "semgrep" / f"{fp}.sqlite"
    builder = IndexBuilder(shard_path, name="observations", fingerprint=fp, target_snapshot=SNAPSHOT, shard_id="semgrep")
    app_src = b"int app(void) { return 0; }\n"
    loc = SourceLocation(SNAPSHOT, "src/app.c", hashlib.sha256(app_src).hexdigest(), 0, len(app_src), 1, 1, 1, len(app_src), {}, "exact", 1.0)
    for idx, cwe in enumerate(cwe_list):
        obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"idx": idx, "cwe": cwe})
        builder.add_entity(
            EntityRecord(
                obs_id,
                f"obs-{idx}",
                f"rule.{cwe.lower()}",
                f"finding {cwe}",
                {
                    "tool_id": "tool-semgrep",
                    "rule_id": f"rule.{cwe.lower()}",
                    "category": "source_sast",
                    "severity": "high",
                    "native_severity": "ERROR",
                    "rule_mapping": {"cwe": [cwe]},
                },
                loc,
            )
        )
    builder.add_coverage("semgrep", "complete", None)
    return IndexIdentity(
        "observations",
        "appsec-review/retrieval-index/2",
        builder.build(),
        fp,
        shard_path.relative_to(run_root).as_posix(),
        {"job": "job_evidence_collection", "unit": "source_sast.semgrep"},
        (),
        "semgrep",
    )


def _run_reference_intelligence_unit(
    tmp_path: Path,
    *,
    repository_root: Path,
    cwe_list: list[str],
) -> tuple[dict[str, Any], Path, Path, IndexIdentity]:
    run_id = "2026-12-15-0023"
    run_root = tmp_path / "runs" / run_id
    target = tmp_path / "target"
    target.mkdir(parents=True, exist_ok=True)
    src_bytes = b"int app(void) { return 0; }\n"
    (target / "src").mkdir(parents=True, exist_ok=True)
    (target / "src" / "app.c").write_bytes(src_bytes)

    feed_repo_root = tmp_path / "feed_host_repo"
    feed_repo_root.mkdir(parents=True, exist_ok=True)
    feed_info = _seed_pinned_mitre_feed(feed_repo_root, run_root, tmp_path)

    obs_shard = _build_obs_shard(run_root, cwe_list)
    inputs_doc_path = run_root / "jobs" / INDEXING_JOB_ID / "default" / "attempt_0001" / "out" / "accepted_input_summary" / "accepted-inputs.json"
    atomic_json(
        inputs_doc_path,
        {
            "target_snapshot": SNAPSHOT,
            "shards": [asdict(obs_shard)],
            "restored_shards": [],
            "feeds": {"mitre": feed_info["pin"]},
            "owasp": {},
            "unit_statuses": {},
            "threat_model": {},
        },
    )

    attempt_root = run_root / "jobs" / INDEXING_JOB_ID / "default" / "attempt_0001"
    job_ctx = JobContext(
        run_id=run_id,
        attempt_id="attempt_0001",
        trigger="unit",
        repository_root=repository_root,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=tmp_path / "runs" / "metadata",
        orchestration={"system": "unit", "run_id": "u-ref"},
        config=_make_indexing_job_config(),
        events=EventLog(attempt_root / "logs" / "events.jsonl"),
        tools=ToolCapabilityConfig(),
        target_root=target,
        source_fingerprint=SNAPSHOT,
        review_policy=ReviewPolicy(),
        produces=INDEXING_PRODUCES,
        resolved_config_sha256=feed_info["resolved_config_sha256"],
    )
    job = build_indexing_job(providers=lambda: ((), {}, {}))
    ref_unit = next(u for u in job.units if u.unit_id == "precompute.reference_intelligence")
    unit_root = attempt_root / "steps" / "precompute" / "tasks" / "reference_intelligence"
    unit_root.mkdir(parents=True, exist_ok=True)
    unit_ctx = UnitContext(
        job_ctx,
        ref_unit.unit_id,
        "precompute",
        "reference_intelligence",
        unit_root,
        {
            "load.accepted_inputs": {
                "artifact": {
                    "path": inputs_doc_path.relative_to(run_root).as_posix(),
                    "sha256": file_sha256(inputs_doc_path),
                }
            },
            "links.cross_domain": {"links": []},
        },
    )
    result = ref_unit.handler(unit_ctx)
    return result, run_root, target, obs_shard


def test_reference_intelligence_normalizes_capec_attack_and_marks_complete(tmp_path: Path) -> None:
    result, run_root, target, obs_shard = _run_reference_intelligence_unit(
        tmp_path,
        repository_root=REPO_ROOT,
        cwe_list=["CWE-20", "CWE-89", "CWE-117", "CWE-120", "CWE-287"],
    )
    assert result["status"] == "complete"
    assert result["terminal_status"] == "SUCCEEDED"
    assert result["gaps"] == []
    assert result["fact_count"] == 5

    ref_ident = IndexIdentity(**{
        **result["index_identity"],
        "gaps": tuple(result["index_identity"].get("gaps", ())),
    })
    assert ref_ident.gaps == ()

    src_bytes = (target / "src" / "app.c").read_bytes()
    src_sha = hashlib.sha256(src_bytes).hexdigest()
    loc = SourceLocation(SNAPSHOT, "src/app.c", src_sha, 0, len(src_bytes), 1, 1, 1, len(src_bytes), {}, "exact", 1.0)
    src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/app.c"})
    fn_id = LogicalIdentity.derive(EntityKind.PRIORITY_ITEM, SNAPSHOT, {"path": "src/app.c", "fn": "app"})
    obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"idx": 0, "cwe": "CWE-20"})
    act_id = LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"act": "1"})
    tag_id = LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, SNAPSHOT, {"tag": "1"})

    shards: list[IndexIdentity] = [obs_shard, ref_ident]

    def add_shard(name: str, shard_id: str, entities: list[EntityRecord], producer_extra: dict[str, Any] | None = None) -> None:
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": shard_id}],
            tool_identity={"job": INDEXING_JOB_ID},
            parser_identity="u/1",
            normalizer_identity="u/1",
            mapping_identity="u/1",
        )
        spath = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
        b = IndexBuilder(spath, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for ent in entities:
            b.add_entity(ent)
        b.add_coverage(shard_id, "complete", None)
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                b.build(),
                fp,
                spath.relative_to(run_root).as_posix(),
                {"job": INDEXING_JOB_ID, "unit": f"test.{shard_id}", **(producer_extra or {})},
                (),
                shard_id,
            )
        )

    add_shard("source", "src-cat", [EntityRecord(src_id, "src/app.c", "src/app.c", "src", {"language": "C"}, loc)])
    add_shard("priority", "prio", [EntityRecord(fn_id, "fn:app", "app", "fn", {"scope": "function", "path": "src/app.c"}, loc)])
    add_shard(
        "tags",
        "tags-main",
        [
            EntityRecord(
                tag_id,
                "t1",
                "role:entry",
                "tag",
                {
                    "tag": "role:entry",
                    "basis": "declared",
                    "family": "collation",
                    "subject": {"kind": "source_file", "path": "src/app.c", "logical_id": src_id.value},
                },
                loc,
            )
        ],
    )
    add_shard(
        "analysis",
        "clang-ast",
        [
            EntityRecord(
                LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"sym": "app"}),
                "sym-app",
                "app",
                "FunctionDecl app",
                {"kind": "FunctionDecl", "compile_unit_id": "cu-1"},
                loc,
            )
        ],
    )
    add_shard("build", "build-acts", [EntityRecord(act_id, "act-1", "cc", "cc", {"tool": "cc"}, None)])
    add_shard(
        "precomputed",
        "qs-history_context",
        [
            EntityRecord(
                LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"qs": "history_context", "p": "src/app.c"}),
                "h1",
                "metric_vector",
                "metrics",
                {
                    "schema": FACT_SCHEMA,
                    "query_set": "history_context",
                    "fact_type": "metric_vector",
                    "subject_path": "src/app.c",
                    "subject_identity": fn_id.value,
                    "result": {
                        "scope": "file",
                        "metrics": [{"scope_id": fn_id.value, "name": "churn", "value": 1, "status": "available", "producer": "git_history", "algorithm_version": "1"}],
                    },
                },
                None,
            )
        ],
        producer_extra={"query_set": "history_context"},
    )
    add_shard(
        "precomputed",
        "qs-build_provenance",
        [
            EntityRecord(
                LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"qs": "build_provenance", "p": "src/app.c"}),
                "b1",
                "build_action",
                "build",
                {
                    "schema": FACT_SCHEMA,
                    "query_set": "build_provenance",
                    "fact_type": "build_action",
                    "coverage_status": "complete",
                    "gaps": [],
                    "result": {
                        "build_action_id": act_id.value,
                        "source_inputs": ["relative:src/app.c"],
                        "produced_artifact_ids": [],
                        "command_facts": [
                            {
                                "build_action_id": act_id.value,
                                "tool_id": "cc",
                                "ordered_tokens": [
                                    {
                                        "ordinal": 0,
                                        "kind": "source_input",
                                        "safe_value": "relative:src/app.c",
                                        "redacted": False,
                                    }
                                ],
                                "exact_artifact_sha256": "2" * 64,
                                "normalization_rule": "command/1",
                            }
                        ],
                        "environment_facts": [],
                        "gaps": [],
                    },
                },
                None,
            )
        ],
        producer_extra={"query_set": "build_provenance"},
    )

    corr = build_scanner_correlation(
        AcceptedShards(run_root, [asdict(s) for s in shards], SNAPSHOT),
        {"files": {"src/app.c": {"component_id": "comp-core", "language": "C", "suppressions": ()}}},
        [],
        {"menu_partition_size": 20},
    )
    corr_pub = publish_derived(
        run_root,
        index="precomputed",
        shard_id="qs-scanner_correlation",
        job_id=INDEXING_JOB_ID,
        unit_id="precompute.scanner_correlation",
        rule="scanner_correlation",
        rule_version=corr.rule_version,
        snapshot=SNAPSHOT,
        inputs={"shards": corr.inputs},
        build=lambda: to_derived(corr, SNAPSHOT, 100),
        producer={"query_set": "scanner_correlation"},
    )
    shards.append(IndexIdentity(**{**corr_pub["index_identity"], "gaps": tuple(corr_pub["index_identity"].get("gaps", ()))}))

    manifest_path = (
        run_root / "jobs" / INDEXING_JOB_ID / "default" / "attempt_0001" / "out" / "index_manifest" / "index-manifest.json"
    )
    write_manifest(manifest_path, run_id=run_root.name, target_snapshot=SNAPSHOT, target_root=target, indexes=shards)
    manifest_sha = file_sha256(manifest_path)

    manifest_ref = {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": manifest_sha}
    idx_handoff_path = run_root / "data" / "jobs" / INDEXING_JOB_ID / "attempts" / "attempt_0001" / "handoff.json"
    write_fixture_handoff(
        run_root,
        idx_handoff_path,
        {
            "job_id": INDEXING_JOB_ID,
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "SUCCEEDED",
            "source_fingerprint": SNAPSHOT,
            "artifacts": [
                manifest_ref,
                *[{"path": s.relative_path, "sha256": s.sha256} for s in shards],
            ],
            "outputs": {
                "publish.inventory_index": {
                    "index_manifest": manifest_ref,
                    "index_identity": asdict(shards[0]),
                    "terminal_status": "SUCCEEDED",
                }
            },
        },
    )
    idx_handoff_sha = file_sha256(idx_handoff_path)
    atomic_json(
        idx_handoff_path.parent.parent.parent / "latest.json",
        {
            "schema": "appsec-review/latest-handoff/1",
            "attempt_id": "attempt_0001",
            "handoff_path": idx_handoff_path.relative_to(run_root).as_posix(),
            "handoff_sha256": idx_handoff_sha,
        },
    )

    core = RetrievalCore(run_root.parent, run_root.name, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    queried = core.query_precomputed(query_set="reference_intelligence", limit=20)
    assert queried["coverage_gaps"] == []
    by_cwe = {row["payload"]["result"]["weakness_id"]: row["payload"]["result"] for row in queried["results"]}

    assert "CAPEC-268" in by_cwe["CWE-117"]["capec"]
    assert "T1070" in by_cwe["CWE-117"]["attack"]
    assert "V16.4.1" in by_cwe["CWE-117"]["asvs_controls"]
    assert any(fm["failure_mode"] == "FM-AUDIT-INJECTION" for fm in by_cwe["CWE-117"]["failure_modes"])
    assert any(d["id"] == "CAPEC-268" and d.get("name") == "Audit Log Manipulation" for d in by_cwe["CWE-117"]["capec_details"])
    assert any(d["id"] == "T1070" and d.get("name") == "Indicator Removal" for d in by_cwe["CWE-117"]["attack_details"])
    assert by_cwe["CWE-117"]["crosswalk"]["release"] == "asvs-5.0.0-r2"

    assert {"CAPEC-114", "CAPEC-115", "CAPEC-151"} <= set(by_cwe["CWE-287"]["capec"])
    assert {"T1040", "T1134", "T1185"} <= set(by_cwe["CWE-287"]["attack"])
    assert "CAPEC-66" in by_cwe["CWE-89"]["capec"]
    assert "V1.2.4" in by_cwe["CWE-89"]["asvs_controls"]
    assert "CAPEC-100" in by_cwe["CWE-120"]["capec"]

    fts_capec = core.search(query="CAPEC-268", indexes=["precomputed"], limit=5)
    assert any(r["name"] == "CWE-117" for r in fts_capec["results"])
    fts_attack = core.search(query="T1070", indexes=["precomputed"], limit=5)
    assert any(r["name"] == "CWE-117" for r in fts_attack["results"])

    pkg_attempt = run_root / "jobs" / PACKAGE_JOB_ID / "default" / "attempt_0001"
    pkg_ctx = JobContext(
        run_id=run_root.name,
        attempt_id="attempt_0001",
        trigger="unit",
        repository_root=REPO_ROOT,
        run_root=run_root,
        attempt_root=pkg_attempt,
        metadata_root=tmp_path / "runs" / "metadata",
        orchestration={"system": "unit", "run_id": "u-pkg"},
        config=_make_package_job_config(),
        events=EventLog(pkg_attempt / "logs" / "events.jsonl"),
        tools=ToolCapabilityConfig(),
        target_root=target,
        source_fingerprint=SNAPSHOT,
        input_manifest_path=manifest_path,
        input_manifest_sha256=manifest_sha,
        review_policy=ReviewPolicy(),
        produces=PACKAGE_PRODUCES,
        consumes=PACKAGE_CONSUMES,
    )
    pkg_outcome = build_package_job().handler(pkg_ctx)
    assert pkg_outcome["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}, pkg_outcome
    pub = pkg_outcome["outputs"]["publication.publish_packages"]
    assert not any("qs-reference_intelligence" in gap["reason"] for gap in pub["gaps"])
    assert pub["terminal_status"] == "SUCCEEDED"
    assert pub["coverage_gap_count"] == 0


@pytest.mark.parametrize("variant", ("absent_crosswalk", "empty_crosswalk", "standards_alt_crosswalk"))
def test_reference_intelligence_crosswalk_fallback_and_alt_directory(tmp_path: Path, variant: str) -> None:
    synth_repo = tmp_path / f"repo_{variant}"
    synth_repo.mkdir(parents=True)

    if variant == "empty_crosswalk":
        cw_dir = synth_repo / "data" / "reference" / "standards" / "owasp" / "asvs-5.0.0-r2"
        cw_dir.mkdir(parents=True)
        (cw_dir / "modes.tsv").write_text(
            "mode_id\tlabel\tcwe\tcontrols\nFM-SQL-STRUCTURE\tSQL query built from input\tCWE-89\tV1.2.4\n",
            encoding="utf-8",
        )
        (cw_dir / "mitre.json").write_text(
            json.dumps({
                "schema": "appsec-review/control-crosswalk-mitre/1",
                "catalogs": {},
                "weaknesses": {"CWE-89": []},
                "patterns": {},
                "techniques": {},
            }),
            encoding="utf-8",
        )
    elif variant == "standards_alt_crosswalk":
        cw_dir = synth_repo / "data" / "reference" / "standards" / "owasp" / "asvs-5.0.0-r2"
        cw_dir.mkdir(parents=True)
        (cw_dir / "modes.tsv").write_text(
            "mode_id\tlabel\tcwe\tcontrols\nFM-AUDIT-INJECTION\tInput changes log record structure\tCWE-117\tV16.4.1\n",
            encoding="utf-8",
        )
        (cw_dir / "mitre.json").write_text(
            json.dumps({
                "schema": "appsec-review/control-crosswalk-mitre/1",
                "catalogs": {},
                "weaknesses": {"CWE-117": ["CAPEC-268"]},
                "patterns": {
                    "CAPEC-268": {
                        "cwe": ["CWE-117"],
                        "attack": ["T1070"],
                        "stix_id": "attack-pattern--capec-268",
                    }
                },
                "techniques": {"T1070": "attack-pattern--t1070"},
            }),
            encoding="utf-8",
        )

    result, run_root, target, obs_shard = _run_reference_intelligence_unit(
        tmp_path / f"work_{variant}",
        repository_root=synth_repo,
        cwe_list=["CWE-117", "CWE-89"],
    )

    if variant in {"absent_crosswalk", "empty_crosswalk"}:
        assert result["status"] == "partial"
        assert result["terminal_status"] == "COMPLETED_WITH_GAPS"
        assert UNNORMALIZED_CAPEC_ATTACK_GAP in result["gaps"]
    else:
        assert result["status"] == "complete"
        assert result["terminal_status"] == "SUCCEEDED"
        assert result["gaps"] == []
        ref_ident = IndexIdentity(**{
            **result["index_identity"],
            "gaps": tuple(result["index_identity"].get("gaps", ())),
        })
        manifest_path = run_root / "data" / "indices" / "manifests" / "check.json"
        write_manifest(manifest_path, run_id=run_root.name, target_snapshot=SNAPSHOT, target_root=target, indexes=[obs_shard, ref_ident])
        core = RetrievalCore(run_root.parent, run_root.name, manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path))
        by_cwe = {
            row["payload"]["result"]["weakness_id"]: row["payload"]["result"]
            for row in core.query_precomputed(query_set="reference_intelligence")["results"]
        }
        assert by_cwe["CWE-117"]["capec"] == ["CAPEC-268"]
        assert by_cwe["CWE-117"]["attack"] == ["T1070"]
        assert by_cwe["CWE-117"]["asvs_controls"] == ["V16.4.1"]


def _build_vendored_package_fixture(
    tmp_path: Path,
    *,
    use_disposition_components: bool,
    tag_first_party: bool,
) -> tuple[JobContext, Path, Path, Path, str]:
    run_id = "2026-12-15-0024"
    run_root = tmp_path / "runs" / run_id
    target = tmp_path / "target"
    files = {
        "src/server.c": b"int handle(void) { return 0; }\n",
        "third_party/zlib/zutil.c": b"const char *zlibVersion(void) { return \"1.2.11\"; }\n",
        "third_party/zlib/gzlib.c": b"int gz_open(void) { return 0; }\n",
        "app/src/economy_test.cpp": b"int test_economy() { return 0; }\n",
    }
    locs: dict[str, SourceLocation] = {}
    for rel, content in files.items():
        full = target / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(content)
        locs[rel] = SourceLocation(
            SNAPSHOT,
            rel,
            hashlib.sha256(content).hexdigest(),
            0,
            len(content),
            1,
            1,
            1,
            len(content),
            {},
            "exact",
            1.0,
        )

    shards: list[IndexIdentity] = []

    def add_shard(
        name: str,
        shard_id: str,
        entities: list[EntityRecord],
        *,
        coverage: list[tuple[str, str, str | None]] | None = None,
        producer_extra: dict[str, Any] | None = None,
    ) -> None:
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": shard_id}],
            tool_identity={"job": INDEXING_JOB_ID},
            parser_identity="u/1",
            normalizer_identity="u/1",
            mapping_identity="u/1",
        )
        spath = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
        builder = IndexBuilder(spath, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for ent in entities:
            builder.add_entity(ent)
        for area, status, gap in coverage or [(shard_id, "complete", None)]:
            builder.add_coverage(area, status, gap)
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                builder.build(),
                fp,
                spath.relative_to(run_root).as_posix(),
                {"job": INDEXING_JOB_ID, "unit": f"fixture.{shard_id}", **(producer_extra or {})},
                (),
                shard_id,
            )
        )

    src_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel}),
            rel,
            rel,
            f"source {rel}",
            {"language": "C++" if rel.endswith(".cpp") else "C"},
            locs[rel],
        )
        for rel in sorted(files)
    ]
    add_shard("source", "source-catalog", src_entities)

    fp_fn_id = LogicalIdentity.derive(EntityKind.PRIORITY_ITEM, SNAPSHOT, {"path": "src/server.c", "fn": "handle"})
    add_shard(
        "priority",
        "priority-items",
        [EntityRecord(fp_fn_id, "fn:handle", "handle", "fn", {"scope": "function", "path": "src/server.c"}, locs["src/server.c"])],
    )

    obs_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"path": rel}),
            f"obs:{rel}",
            "c.unsafe",
            f"finding in {rel}",
            {
                "tool_id": "tool-cppcheck",
                "rule_id": "c.unsafe",
                "category": "source_sast",
                "severity": "high",
                "native_severity": "error",
                "component": "comp-main",
                "language": "C++" if rel.endswith(".cpp") else "C",
            },
            locs[rel],
        )
        for rel in sorted(files)
    ]
    add_shard("observations", "cppcheck", obs_entities)

    fp_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/server.c"})
    tag_entities = (
        [
            EntityRecord(
                LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, SNAPSHOT, {"path": "src/server.c"}),
                "tag:server",
                "role:service",
                "tag",
                {
                    "tag": "role:service",
                    "basis": "declared",
                    "family": "collation",
                    "subject": {"kind": "source_file", "path": "src/server.c", "logical_id": fp_src_id.value},
                },
                locs["src/server.c"],
            )
        ]
        if tag_first_party
        else []
    )
    add_shard("tags", "tag-assignments", tag_entities)

    add_shard(
        "analysis",
        "clang-ast",
        [
            EntityRecord(
                LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"sym": "handle"}),
                "sym:handle",
                "handle",
                "FunctionDecl handle",
                {"kind": "FunctionDecl", "compile_unit_id": "cu-server"},
                locs["src/server.c"],
            )
        ],
        producer_extra={"job": "job_cpp_compiled_analysis"},
    )

    act_id = LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"act": "server"})
    add_shard("build", "build-actions", [EntityRecord(act_id, "act-server", "cc", "cc", {"tool": "cc"}, None)])

    hist_entities = (
        [
            EntityRecord(
                LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"qs": "history_context", "p": "src/server.c"}),
                "hist:server",
                "metric_vector",
                "metrics",
                {
                    "schema": FACT_SCHEMA,
                    "query_set": "history_context",
                    "fact_type": "metric_vector",
                    "subject_path": "src/server.c",
                    "subject_identity": fp_fn_id.value,
                    "result": {
                        "scope": "file",
                        "metrics": [{"scope_id": fp_fn_id.value, "name": "churn", "value": 2, "status": "available", "producer": "git_history", "algorithm_version": "1"}],
                    },
                },
                None,
            )
        ]
        if tag_first_party
        else []
    )
    add_shard("precomputed", "qs-history_context", hist_entities, producer_extra={"query_set": "history_context"})

    add_shard(
        "precomputed",
        "qs-build_provenance",
        [
            EntityRecord(
                LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"qs": "build_provenance", "p": "src/server.c"}),
                "build:server",
                "build_action",
                "build",
                {
                    "schema": FACT_SCHEMA,
                    "query_set": "build_provenance",
                    "fact_type": "build_action",
                    "coverage_status": "complete",
                    "gaps": [],
                    "result": {
                        "build_action_id": act_id.value,
                        "source_inputs": ["relative:src/server.c"],
                        "produced_artifact_ids": [],
                        "command_facts": [
                            {
                                "build_action_id": act_id.value,
                                "tool_id": "cc",
                                "ordered_tokens": [
                                    {
                                        "ordinal": 0,
                                        "kind": "source_input",
                                        "safe_value": "relative:src/server.c",
                                        "redacted": False,
                                    }
                                ],
                                "exact_artifact_sha256": "2" * 64,
                                "normalization_rule": "command/1",
                            }
                        ],
                        "environment_facts": [],
                        "gaps": [],
                    },
                },
                None,
            )
        ],
        producer_extra={"query_set": "build_provenance"},
    )

    dispositions_map = {
        "vendored": ["**/third_party/**"],
        "test": ["*_test.*"],
    }
    corr = build_scanner_correlation(
        AcceptedShards(run_root, [asdict(s) for s in shards], SNAPSHOT),
        {
            "files": {
                rel: {"component_id": "comp-main", "language": "C++" if rel.endswith(".cpp") else "C", "suppressions": ()}
                for rel in files
            }
        },
        [],
        {"menu_partition_size": 20},
        source_dispositions=SourceDispositions.from_mapping(dispositions_map) if use_disposition_components else None,
    )
    corr_pub = publish_derived(
        run_root,
        index="precomputed",
        shard_id="qs-scanner_correlation",
        job_id=INDEXING_JOB_ID,
        unit_id="precompute.scanner_correlation",
        rule="scanner_correlation",
        rule_version=corr.rule_version,
        snapshot=SNAPSHOT,
        inputs={"shards": corr.inputs, "disp": use_disposition_components},
        build=lambda: to_derived(corr, SNAPSHOT, 200),
        producer={"query_set": "scanner_correlation"},
    )
    shards.append(IndexIdentity(**{**corr_pub["index_identity"], "gaps": tuple(corr_pub["index_identity"].get("gaps", ()))}))

    idx_inst = run_root / "jobs" / INDEXING_JOB_ID / "default"
    idx_att = idx_inst / "attempt_0001"
    manifest_path = idx_att / "out" / "index_manifest" / "index-manifest.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=shards)
    manifest_sha = file_sha256(manifest_path)

    summary_path = idx_att / "out" / "accepted_input_summary" / "accepted-inputs.json"
    atomic_json(
        summary_path,
        {
            "schema": "appsec-review/review-data-indexing-inputs/2",
            "target_snapshot": SNAPSHOT,
            "source_dispositions": {"rule": "appsec-review/source-disposition/1", **dispositions_map},
        },
    )
    manifest_ref = {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": manifest_sha}
    summary_ref = {"path": summary_path.relative_to(run_root).as_posix(), "sha256": file_sha256(summary_path)}
    write_instance_status(
        idx_att,
        run_id=run_id,
        job_id=INDEXING_JOB_ID,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=SNAPSHOT,
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:01Z",
        duration_ms=1000,
        published_artifacts={
            "index_manifest": [manifest_ref],
            "accepted_input_summary": [summary_ref],
        },
    )
    flip_current_symlink(idx_inst, "attempt_0001")

    idx_handoff_path = run_root / "data" / "jobs" / INDEXING_JOB_ID / "attempts" / "attempt_0001" / "handoff.json"
    write_fixture_handoff(
        run_root,
        idx_handoff_path,
        {
            "job_id": INDEXING_JOB_ID,
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "SUCCEEDED",
            "source_fingerprint": SNAPSHOT,
            "artifacts": [
                manifest_ref,
                summary_ref,
                *[{"path": s.relative_path, "sha256": s.sha256} for s in shards],
            ],
            "outputs": {
                "publish.inventory_index": {
                    "index_manifest": manifest_ref,
                    "index_identity": asdict(shards[0]),
                    "terminal_status": "SUCCEEDED",
                }
            },
        },
    )
    idx_handoff_sha = file_sha256(idx_handoff_path)
    atomic_json(
        idx_handoff_path.parent.parent.parent / "latest.json",
        {
            "schema": "appsec-review/latest-handoff/1",
            "attempt_id": "attempt_0001",
            "handoff_path": idx_handoff_path.relative_to(run_root).as_posix(),
            "handoff_sha256": idx_handoff_sha,
        },
    )

    pkg_attempt = run_root / "jobs" / PACKAGE_JOB_ID / "default" / "attempt_0001"
    pkg_ctx = JobContext(
        run_id=run_id,
        attempt_id="attempt_0001",
        trigger="unit",
        repository_root=REPO_ROOT,
        run_root=run_root,
        attempt_root=pkg_attempt,
        metadata_root=tmp_path / "runs" / "metadata",
        orchestration={"system": "unit", "run_id": "u-pkg"},
        config=_make_package_job_config(),
        events=EventLog(pkg_attempt / "logs" / "events.jsonl"),
        tools=ToolCapabilityConfig(),
        target_root=target,
        source_fingerprint=SNAPSHOT,
        input_manifest_path=manifest_path,
        input_manifest_sha256=manifest_sha,
        review_policy=ReviewPolicy(),
        produces=PACKAGE_PRODUCES,
        consumes=PACKAGE_CONSUMES,
    )
    return pkg_ctx, run_root, target, manifest_path, manifest_sha


def test_package_assembly_skips_spurious_vendored_and_test_gaps(tmp_path: Path) -> None:
    pkg_ctx, run_root, _target, manifest_path, manifest_sha = _build_vendored_package_fixture(
        tmp_path,
        use_disposition_components=True,
        tag_first_party=True,
    )
    outcome = build_package_job().handler(pkg_ctx)
    assert outcome["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}, outcome
    pub = outcome["outputs"]["publication.publish_packages"]

    assert pub["terminal_status"] == "SUCCEEDED"
    assert pub["coverage_gap_count"] == 0
    assert pub["gaps"] == []

    pkg_dir = run_root / pub["package_directory"]
    core = RetrievalCore(run_root.parent, run_root.name, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    verified = verify_review_packages(core, pkg_dir)
    assert verified["coverage_gaps"] == []
    assert verified["content_sha256"] == pub["content_sha256"]

    direct_dir, direct_manifest = publish_review_packages_with_manifest(core, max_page_size=20)
    assert direct_manifest["coverage_gaps"] == []
    assert verify_review_packages(core, direct_dir)["content_sha256"] == direct_manifest["content_sha256"]


def test_package_assembly_preserves_first_party_gaps_and_strips_vendored_from_mixed_hunts(tmp_path: Path) -> None:
    pkg_ctx, run_root, _target, manifest_path, manifest_sha = _build_vendored_package_fixture(
        tmp_path,
        use_disposition_components=False,
        tag_first_party=False,
    )
    outcome = build_package_job().handler(pkg_ctx)
    assert outcome["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}, outcome
    pub = outcome["outputs"]["publication.publish_packages"]

    assert pub["terminal_status"] == "COMPLETED_WITH_GAPS"
    reasons = [gap["reason"] for gap in pub["gaps"]]
    scopes = [gap["scope_id"] for gap in pub["gaps"]]

    for excluded in ("third_party/zlib/zutil.c", "third_party/zlib/gzlib.c", "app/src/economy_test.cpp"):
        assert not any(excluded in reason for reason in reasons)
        assert not any(excluded in str(scope) for scope in scopes)

    assert any("security_tagging: src/server.c (unavailable)" in reason for reason in reasons)
    assert any("history_context: src/server.c (unavailable)" in reason for reason in reasons)

    pkg_dir = run_root / pub["package_directory"]
    core = RetrievalCore(run_root.parent, run_root.name, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    verified = verify_review_packages(core, pkg_dir)
    assert len(verified["coverage_gaps"]) == pub["coverage_gap_count"]
