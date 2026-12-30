"""Regression tests for package-scoped coverage_gaps, streaming verification, and document_hunt mapping."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import asdict
import gc
import hashlib
import json
from pathlib import Path
import time
from typing import Any
import weakref

import pytest

import appsec_review.jobs.job_review_package_assembly.job as job_module
from appsec_review import review_packages
from appsec_review.jobs.job_review_package_assembly.job import _validate_output, build_job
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
from appsec_review.retrieval.boundary_members import member_pages
from appsec_review.retrieval.precomputed import FACT_SCHEMA
import appsec_review.review_packages as review_packages_module
from appsec_review.review_packages import (
    _membership,
    _validate_package_schema,
    assemble_review_packages,
    publish_review_packages_with_manifest,
    validate_packages,
    verify_review_packages,
)
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.validation import validation_scope
from tests.handoff_fixture import write_fixture_handoff
from .test_handlers import _make_job_context, _make_unit_context


def _build_run(
    tmp_path: Path,
    *,
    files: dict[str, tuple[bytes, str, str]],
    leads_spec: list[tuple[str, str, int]] | None = None,
    extra_coverage: list[tuple[str, str, list[tuple[str, str, str | None]]]] | None = None,
    document_subjects: list[dict[str, Any]] | None = None,
    priority_paths: set[str] | None = None,
    extra_shards: list[dict[str, Any]] | None = None,
    extra_history_entities: list[EntityRecord] | None = None,
    skip_default_history_paths: set[str] | None = None,
    lead_values: dict[int, dict[str, Any]] | None = None,
) -> tuple[Path, Path, str, Path, str]:
    """Create a self-contained accepted run with configurable files, leads, coverage rows, and doc subjects."""
    run_id = "2026-12-05-0916"
    run_root = tmp_path / "runs" / run_id
    target = tmp_path / "target"
    snapshot = "target-sha256:" + "a" * 64

    file_locs: dict[str, SourceLocation] = {}
    source_entities: list[EntityRecord] = []
    component_entities: dict[str, EntityRecord] = {}
    priority_entities: list[EntityRecord] = []
    tag_entities: list[EntityRecord] = []
    hist_entities: list[EntityRecord] = []
    build_entities: list[EntityRecord] = []

    for rel_path, (raw_bytes, language, comp_id) in sorted(files.items()):
        disk_path = target / rel_path
        disk_path.parent.mkdir(parents=True, exist_ok=True)
        disk_path.write_bytes(raw_bytes)
        file_sha = hashlib.sha256(raw_bytes).hexdigest()
        line_count = max(1, raw_bytes.count(b"\n"))
        loc = SourceLocation(
            snapshot, rel_path, file_sha, 0, len(raw_bytes), 1, line_count, 1, 1, {}, "exact", 1.0
        )
        file_locs[rel_path] = loc
        src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": rel_path})
        source_entities.append(
            EntityRecord(src_id, rel_path, Path(rel_path).name, rel_path, {"language": language}, loc)
        )
        comp_root = Path(rel_path).parts[0] if len(Path(rel_path).parts) > 1 else "."
        if comp_id not in component_entities:
            cid = LogicalIdentity.derive(EntityKind.COMPONENT, snapshot, {"component_id": comp_id})
            component_entities[comp_id] = EntityRecord(
                cid,
                comp_id,
                comp_id,
                f"component {comp_id}",
                {"component_id": comp_id, "root": comp_root},
                None,
            )
        fn_id = LogicalIdentity.derive(EntityKind.PRIORITY_ITEM, snapshot, {"path": rel_path, "fn": "handler"})
        if priority_paths is None or rel_path in priority_paths:
            priority_entities.append(
                EntityRecord(
                    fn_id,
                    f"fn:{rel_path}",
                    "handler",
                    f"handler in {rel_path}",
                    {"scope": "function", "score": 90, "component_id": comp_id},
                    loc,
                )
            )
        tag_id = LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, snapshot, {"path": rel_path})
        tag_entities.append(
            EntityRecord(
                tag_id,
                f"tag:{rel_path}",
                "input.http",
                "HTTP input",
                {
                    "tag": "input.http",
                    "basis": "ast",
                    "family": "input",
                    "subject": {"kind": "source_file", "path": rel_path, "logical_id": src_id.value},
                },
                loc,
            )
        )
        if not skip_default_history_paths or rel_path not in skip_default_history_paths:
            hist_id = LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "hist", "p": rel_path})
            hist_entities.append(
                EntityRecord(
                    hist_id,
                    f"hist:{rel_path}",
                    "metric_vector",
                    "history metrics",
                    {
                        "schema": FACT_SCHEMA,
                        "query_set": "history_context",
                        "fact_type": "metric_vector",
                        "subject_path": rel_path,
                        "subject_identity": fn_id.value,
                        "result": {
                            "scope": "file",
                            "metrics": [
                                {
                                    "name": "commits_90d",
                                    "scope_id": fn_id.value,
                                    "value": 2,
                                    "status": "available",
                                    "producer": "job_source_history_analysis",
                                    "algorithm_version": "1",
                                }
                            ],
                        },
                    },
                    None,
                )
            )
        act_id = LogicalIdentity.derive(EntityKind.BUILD_ACTION, snapshot, {"act": rel_path})
        build_id = LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "build", "p": rel_path})
        build_entities.append(
            EntityRecord(
                build_id,
                f"build:{rel_path}",
                "build_action",
                "build action",
                {
                    "schema": FACT_SCHEMA,
                    "query_set": "build_provenance",
                    "fact_type": "build_action",
                    "result": {
                        "build_action_id": act_id.value,
                        "source_inputs": [f"relative:{rel_path}"],
                        "produced_artifact_ids": [],
                        "command_facts": [
                            {
                                "build_action_id": act_id.value,
                                "tool_id": "compiler",
                                "ordered_tokens": [
                                    {
                                        "ordinal": 0,
                                        "kind": "source_input",
                                        "safe_value": f"relative:{rel_path}",
                                        "redacted": False,
                                    }
                                ],
                                "exact_artifact_sha256": "2" * 64,
                                "normalization_rule": "command/1",
                            }
                        ],
                        "environment_facts": [],
                    },
                },
                None,
            )
        )

    shards: list[IndexIdentity] = []

    def add_shard(
        name: str,
        shard_id: str,
        entities: list[EntityRecord],
        *,
        coverage: list[tuple[str, str, str | None]] | None = None,
        producer_extra: dict[str, str] | None = None,
    ) -> None:
        fp = index_fingerprint(
            name=name,
            target_snapshot=snapshot,
            producer_artifacts=[{"shard": shard_id}],
            tool_identity={"job": "job_review_data_indexing"},
            parser_identity="u/1",
            normalizer_identity="u/1",
            mapping_identity="u/1",
        )
        s_path = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
        builder = IndexBuilder(s_path, name=name, fingerprint=fp, target_snapshot=snapshot, shard_id=shard_id)
        for ent in entities:
            builder.add_entity(ent)
        for scope, state, reason in coverage or [(f"{name}:{shard_id}", "complete", None)]:
            builder.add_coverage(scope, state, reason)
        sha = builder.build()
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                s_path.relative_to(run_root).as_posix(),
                {"job": "job_review_data_indexing", "unit": "precompute.scanner_correlation", **(producer_extra or {})},
                (),
                shard_id,
            )
        )

    add_shard("source", "source-files", source_entities)
    add_shard("components", "component-catalog", list(component_entities.values()))
    add_shard("priority", "priority-items", priority_entities)
    add_shard("tags", "tag-assignments", tag_entities)
    if extra_history_entities:
        hist_entities.extend(extra_history_entities)
    add_shard("precomputed", "qs-history-context", hist_entities, producer_extra={"query_set": "history_context"})
    add_shard("precomputed", "qs-build-provenance", build_entities, producer_extra={"query_set": "build_provenance"})

    if leads_spec is not None:
        scanner_entities: list[EntityRecord] = []
        by_comp: dict[str, list[str]] = {}
        for idx, (rel_path, comp_id, line_no) in enumerate(leads_spec):
            loc = file_locs[rel_path]
            obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"idx": idx, "path": rel_path})
            lead_id = LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "lead", "idx": idx})
            scanner_entities.append(
                EntityRecord(
                    lead_id,
                    f"lead-{idx}",
                    "lead",
                    f"lead {idx}",
                    {
                        "schema": FACT_SCHEMA,
                        "query_set": "scanner_correlation",
                        "fact_type": "lead",
                        "result": {
                            "observation_id": obs_id.value,
                            "scanner": "semgrep",
                            "rule_id": "test.rule",
                            "category": "code-injection",
                            "native_severity": "ERROR",
                            "normalized_reported_severity": "high",
                            "severity_rule": "semgrep/1",
                            "component_id": comp_id,
                            "suppression_status": "not_suppressed",
                            "duplicate_of": None,
                            "location": {
                                "exact": True,
                                "mapping_method": "accepted_source_path",
                                "source_path": rel_path,
                                "file_sha256": loc.file_sha256,
                                "start_line": line_no,
                                "end_line": line_no,
                            },
                            "flow_ids": [],
                            **(lead_values or {}).get(idx, {}),
                        },
                    },
                    None,
                )
            )
            by_comp.setdefault(comp_id, []).append(obs_id.value)

        for comp_id, obs_ids in sorted(by_comp.items()):
            ordered = sorted(obs_ids)
            chunks = [ordered[i : i + 20] for i in range(0, len(ordered), 20)]
            for part_idx, chunk in enumerate(chunks):
                next_part = (
                    f"high_critical:{comp_id}:{part_idx + 1:05d}" if part_idx + 1 < len(chunks) else None
                )
                menu_id = LogicalIdentity.derive(
                    EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "menu", "comp": comp_id, "part": part_idx}
                )
                scanner_entities.append(
                    EntityRecord(
                        menu_id,
                        f"menu-{comp_id}-{part_idx}",
                        "menu",
                        "high_critical menu",
                        {
                            "schema": FACT_SCHEMA,
                            "query_set": "scanner_correlation",
                            "fact_type": "menu",
                            "result": {
                                "menu": "high_critical",
                                "component_id": comp_id,
                                "partition": part_idx,
                                "next_partition": next_part,
                                "members": [{"observation_id": oid} for oid in chunk],
                            },
                        },
                        None,
                    )
                )

        audit_id = LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "audit"})
        scanner_entities.append(
            EntityRecord(
                audit_id,
                "audit-1",
                "audit",
                "membership audit",
                {
                    "schema": FACT_SCHEMA,
                    "query_set": "scanner_correlation",
                    "fact_type": "audit",
                    "result": {
                        "status": "passed",
                        "counts": {
                            "source_sast_observations": len(leads_spec),
                            "high_critical": len(leads_spec),
                            "unknown_severity": 0,
                        },
                    },
                },
                None,
            )
        )
        add_shard(
            "precomputed",
            "qs-scanner-correlation",
            scanner_entities,
            producer_extra={"query_set": "scanner_correlation"},
        )

    if document_subjects:
        doc_rel = "docs/architecture.md"
        doc_bytes = b"# Architecture\nService routes and trust boundaries.\n"
        doc_disk = target / doc_rel
        doc_disk.parent.mkdir(parents=True, exist_ok=True)
        doc_disk.write_bytes(doc_bytes)
        doc_sha = hashlib.sha256(doc_bytes).hexdigest()
        doc_loc = SourceLocation(snapshot, doc_rel, doc_sha, 0, len(doc_bytes), 1, 2, 1, 1, {}, "exact", 1.0)
        doc_rec_id = LogicalIdentity.derive(EntityKind.DOCUMENT_RECORD, snapshot, {"path": doc_rel})
        add_shard(
            "documents",
            "document-records",
            [
                EntityRecord(
                    doc_rec_id,
                    doc_rel,
                    "architecture.md",
                    "Architecture spec",
                    {"kind": "markdown"},
                    doc_loc,
                )
            ],
        )
        doc_facts: list[EntityRecord] = []
        for idx, spec in enumerate(document_subjects):
            fact_type = spec["fact_type"]
            subject_type = "route" if fact_type == "route_context" else "boundary"
            fact_id = LogicalIdentity.derive(
                EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "doc", "idx": idx, "key": spec["key"]}
            )
            doc_facts.append(
                EntityRecord(
                    fact_id,
                    f"doc-{idx}",
                    fact_type,
                    spec.get("summary", spec["key"]),
                    {
                        "schema": FACT_SCHEMA,
                        "query_set": "document_context",
                        "fact_type": fact_type,
                        "subject_path": doc_rel,
                        "subject_identity": doc_rec_id.value,
                        "gaps": spec.get("gaps", []),
                        "result": {
                            "subject_type": subject_type,
                            "key": spec["key"],
                            "summary": spec.get("summary", ""),
                            "links": spec.get("links", []),
                            "members": {"declarations": [doc_rec_id.value]},
                        },
                    },
                    None,
                )
            )
        add_shard(
            "precomputed",
            "qs-document-context",
            doc_facts,
            producer_extra={"query_set": "document_context"},
        )
        tb_facts: list[EntityRecord] = []
        for idx, spec in enumerate(document_subjects):
            if spec["fact_type"] == "boundary_context" and spec.get("source_paths"):
                tb_id = LogicalIdentity.derive(
                    EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "tb", "idx": idx, "key": spec["key"]}
                )
                tb_facts.append(
                    EntityRecord(
                        tb_id,
                        f"tb-{idx}",
                        "threat_boundary",
                        spec["key"],
                        {
                            "schema": FACT_SCHEMA,
                            "query_set": "threat_boundaries",
                            "fact_type": "threat_boundary",
                            "result": {
                                "boundary_id": spec["key"],
                                **member_pages("source_paths", spec["source_paths"]),
                                **member_pages("component_ids", spec.get("component_ids", [])),
                            },
                        },
                        None,
                    )
                )
        if tb_facts:
            add_shard(
                "precomputed",
                "qs-threat-boundaries",
                tb_facts,
                producer_extra={"query_set": "threat_boundaries"},
            )

    for name, shard_id, cov_rows in extra_coverage or ():
        add_shard(name, shard_id, [], coverage=cov_rows)
    for spec in extra_shards or ():
        job_name = spec.get("job", "job_review_data_indexing")
        unit_name = spec.get("unit", "analyze")
        s_name = spec["name"]
        s_id = spec["shard_id"]
        fp = index_fingerprint(
            name=s_name,
            target_snapshot=snapshot,
            producer_artifacts=[{"shard": s_id, "job": job_name}],
            tool_identity={"job": job_name},
            parser_identity="u/1",
            normalizer_identity="u/1",
            mapping_identity="u/1",
        )
        s_path = run_root / "data" / "indices" / s_name / s_id / f"{fp}.sqlite"
        builder = IndexBuilder(s_path, name=s_name, fingerprint=fp, target_snapshot=snapshot, shard_id=s_id)
        for ent in spec.get("entities", ()):
            builder.add_entity(ent)
        for scope, state, reason in spec.get("coverage") or [(f"{s_name}:{s_id}", "complete", None)]:
            builder.add_coverage(scope, state, reason)
        sha = builder.build()
        shards.append(
            IndexIdentity(
                s_name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                s_path.relative_to(run_root).as_posix(),
                {"job": job_name, "unit": unit_name, **spec.get("producer_extra", {})},
                tuple(spec.get("gaps", ())),
                s_id,
            )
        )

    manifest_path = run_root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001" / "out" / "index_manifest" / "review-data-indexing-0001.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=snapshot, target_root=target, indexes=shards)
    manifest_sha = file_sha256(manifest_path)
    manifest_ref = {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": manifest_sha}

    idx_att = run_root / "data" / "jobs" / "job_review_data_indexing" / "attempts" / "attempt_0001"
    idx_handoff = idx_att / "handoff.json"
    write_fixture_handoff(
        run_root,
        idx_handoff,
        {
            "job_id": "job_review_data_indexing",
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "SUCCEEDED",
            "source_fingerprint": snapshot,
            "artifacts": [manifest_ref, *({"path": s.relative_path, "sha256": s.sha256} for s in shards)],
            "outputs": {
                "publish.inventory_index": {
                    "index_manifest": manifest_ref,
                    "index_identity": asdict(shards[0]),
                    "terminal_status": "SUCCEEDED",
                }
            },
        },
    )
    idx_handoff_sha = file_sha256(idx_handoff)
    atomic_json(
        idx_att.parent.parent / "latest.json",
        {
            "schema": "appsec-review/latest-handoff/1",
            "attempt_id": "attempt_0001",
            "handoff_path": idx_handoff.relative_to(run_root).as_posix(),
            "handoff_sha256": idx_handoff_sha,
        },
    )
    atomic_json(
        run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": run_id,
            "handoff_path": idx_handoff.relative_to(run_root).as_posix(),
            "handoff_sha256": idx_handoff_sha,
            "manifest_path": manifest_ref["path"],
            "manifest_sha256": manifest_sha,
        },
    )
    return run_root, target, snapshot, manifest_path, manifest_sha


def test_package_coverage_gaps_are_scoped_and_run_shard_gaps_summarized(tmp_path: Path) -> None:
    cpg_rows = [
        (f"cpg:third_party/lib_{i:04d}.c:fn_{i}", "partial", "tree_sitter_cfg_partial")
        for i in range(5000)
    ]
    ts_rows = [
        (f"ts:third_party/lib_{i:04d}.c", "partial", "Syntax error in macro expansion")
        for i in range(400)
    ]
    oversized_reason = "unparsed_files: " + ", ".join(f"vendor/gen_{i:04d}.cpp" for i in range(400))
    path_specific_rows = [
        ("ast:svc/app.py", "partial", "partial AST recovery for svc/app.py"),
        ("ast:other/worker.py", "partial", "partial AST recovery for other/worker.py"),
        ("ast:global-summary", "partial", oversized_reason),
    ]

    run_root, target, _snap, manifest_path, manifest_sha = _build_run(
        tmp_path,
        files={
            "svc/app.py": (b"def handler(req):\n    return eval(req)\n", "Python", "comp-app"),
            "other/worker.py": (b"def handler(job):\n    return eval(job)\n", "Python", "comp-worker"),
        },
        leads_spec=[
            ("svc/app.py", "comp-app", 2),
            ("other/worker.py", "comp-worker", 2),
        ],
        extra_coverage=[
            ("analysis", "alternate-cpg", cpg_rows),
            ("analysis", "tree-sitter-coverage", ts_rows),
            ("analysis", "clang-ast", path_specific_rows),
        ],
    )

    core = RetrievalCore(
        run_root.parent,
        run_root.name,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
    )
    core.target_root = target

    pkg_dir, manifest = publish_review_packages_with_manifest(core, max_page_size=20)
    verified = verify_review_packages(core, pkg_dir)
    assert verified["content_sha256"] == manifest["content_sha256"]

    packages = [
        json.loads((pkg_dir / f"{entry['package_id']}.json").read_text(encoding="utf-8"))
        for entry in manifest["packages"]
    ]
    lead_pkgs = {pkg["scope"]["component_id"]: pkg for pkg in packages if pkg["kind"] == "finding_lead"}
    assert set(lead_pkgs) == {"comp-app", "comp-worker"}

    app_gaps = lead_pkgs["comp-app"]["coverage_gaps"]
    worker_gaps = lead_pkgs["comp-worker"]["coverage_gaps"]
    assert len(app_gaps) == 1
    assert app_gaps[0]["scope"] == "clang-ast:svc/app.py"
    assert len(worker_gaps) == 1
    assert worker_gaps[0]["scope"] == "clang-ast:other/worker.py"

    for entry in manifest["packages"]:
        size_bytes = (pkg_dir / f"{entry['package_id']}.json").stat().st_size
        assert size_bytes < 16_384

    manifest_gaps = manifest["coverage_gaps"]
    assert len(manifest_gaps) <= 10
    assert any("5000 partial coverage rows in analysis:alternate-cpg" in g["reason"] for g in manifest_gaps)
    assert any("400 partial coverage rows in analysis:tree-sitter-coverage" in g["reason"] for g in manifest_gaps)
    assert all(len(g["reason"]) <= 512 for g in manifest_gaps)


def test_assemble_and_validate_1500_packages_completes_quickly(tmp_path: Path) -> None:
    cpg_rows = [
        (f"cpg:third_party/f_{i:04d}.c:fn", "partial", "tree_sitter_cfg_partial")
        for i in range(5000)
    ]
    run_1500, target_1500, _snap_1500, manifest_1500, sha_1500 = _build_run(
        tmp_path,
        files={"svc/app.py": (b"def handler(req):\n    return eval(req)\n", "Python", "comp-scale")},
        leads_spec=[("svc/app.py", "comp-scale", 2) for _ in range(1500)],
        extra_coverage=[("analysis", "alternate-cpg", cpg_rows)],
    )
    core_1500 = RetrievalCore(
        run_1500.parent,
        run_1500.name,
        manifest_path=manifest_1500,
        manifest_sha256=sha_1500,
    )
    core_1500.target_root = target_1500
    t_assemble = time.perf_counter()
    pkgs_1500, mf_1500 = assemble_review_packages(core_1500, max_page_size=20)
    assemble_elapsed = time.perf_counter() - t_assemble
    assert mf_1500["counts"]["finding_lead"] == 1500
    assert mf_1500["counts"]["hunt"] == 75
    assert len(pkgs_1500) == 1575
    assert assemble_elapsed < 9.5


def test_publish_handler_eliminates_redundant_revalidation_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root, target, snapshot, manifest_path, manifest_sha = _build_run(
        tmp_path,
        files={"svc/app.py": (b"def handler(req):\n    return eval(req)\n", "Python", "comp-scale")},
        leads_spec=[("svc/app.py", "comp-scale", 2) for _ in range(80)],
    )

    verify_calls = 0
    real_verify = job_module.verify_review_packages

    def counted_verify(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal verify_calls
        verify_calls += 1
        return real_verify(*args, **kwargs)

    monkeypatch.setattr(job_module, "verify_review_packages", counted_verify)

    ctx = _make_job_context(
        run_root,
        target,
        source_fingerprint=snapshot,
        manifest_path=manifest_path,
        manifest_sha=manifest_sha,
    )
    unit_ctx = _make_unit_context(ctx)

    with validation_scope(run_root):
        out = build_job().units[0].handler(unit_ctx)
        assert verify_calls == 0
        _validate_output(unit_ctx, out)
        assert verify_calls == 1

    assert out["counts"]["finding_lead"] == 80
    assert out["counts"]["hunt"] == 4

    pkg_dir = run_root / out["package_directory"]
    sample_file = next(p for p in pkg_dir.iterdir() if p.name != "manifest.json")
    sample_pkg = json.loads(sample_file.read_text(encoding="utf-8"))
    with pytest.raises(Exception):
        _validate_package_schema({**sample_pkg, "kind": "unknown_kind"})
    with pytest.raises(Exception):
        _validate_package_schema({**sample_pkg, "unexpected_extra": True})
    if sample_pkg["kind"] == "finding_lead":
        with pytest.raises(Exception):
            _validate_package_schema({**sample_pkg, "lead_menu": []})


def test_streaming_verify_review_packages_retains_constant_memory_and_accepts_generators(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root, target, _snap, manifest_path, manifest_sha = _build_run(
        tmp_path,
        files={"svc/app.py": (b"def handler(req):\n    return eval(req)\n", "Python", "comp-stream")},
        leads_spec=[("svc/app.py", "comp-stream", 2) for _ in range(40)],
    )
    core = RetrievalCore(
        run_root.parent,
        run_root.name,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
    )
    core.target_root = target

    packages, _manifest = assemble_review_packages(core, max_page_size=20)
    assert len(packages) == 42

    _view, _facts, _docs, _leads, _menus, audits, expected = _membership(core, 20)
    audit = audits[0] if audits else None

    one_shot_gen = (pkg for pkg in packages)
    assert isinstance(one_shot_gen, Iterator)
    validate_packages(core, one_shot_gen, expected, audit)
    validate_packages(core, list(packages), expected, audit)

    pkg_dir, manifest = publish_review_packages_with_manifest(core, max_page_size=20)

    class _TrackedDict(dict):
        pass

    refs: list[weakref.ReferenceType[_TrackedDict]] = []
    max_live = 0
    real_loads = json.loads

    def tracked_loads(text: str | bytes, *args: Any, **kwargs: Any) -> Any:
        nonlocal max_live
        parsed = real_loads(text, *args, **kwargs)
        if isinstance(parsed, dict) and "package_id" in parsed and "retrieval" in parsed:
            gc.collect(0)
            wrapped = _TrackedDict(parsed)
            refs.append(weakref.ref(wrapped))
            live_now = sum(1 for ref in refs if ref() is not None)
            max_live = max(max_live, live_now)
            return wrapped
        return parsed

    monkeypatch.setattr(review_packages_module.json, "loads", tracked_loads)
    verified = verify_review_packages(core, pkg_dir)
    gc.collect()

    assert verified["content_sha256"] == manifest["content_sha256"]
    assert len(refs) == len(manifest["packages"]) == 42
    assert max_live <= 2
    assert sum(1 for ref in refs if ref() is not None) == 0

    monkeypatch.setattr(review_packages_module.json, "loads", real_loads)
    victim = pkg_dir / f"{manifest['packages'][0]['package_id']}.json"
    victim.write_bytes(victim.read_bytes() + b" ")
    with pytest.raises(ValueError, match="integrity mismatch"):
        verify_review_packages(core, pkg_dir)


def _gaps_besides_ownership(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """These runs have no source lists of security tagging. The manifest says so; no package does, which keeps their
    identities the same as before it was said."""
    ownership, others = [], []
    for gap in manifest["coverage_gaps"]:
        (ownership if gap["reason"].startswith("component ownership: ") else others).append(gap)
    assert [(gap["state"], gap["reason"]) for gap in ownership] == [(
        "partial", "component ownership: security tagging saved no project source lists; "
                   "the components of documents follow folders only")]
    return others


def test_document_hunt_maps_unique_implementations_and_ignores_outbound_cpp_client(
    tmp_path: Path,
) -> None:
    cpp_gateway = (
        b'#include "httplib.h"\n'
        b"void register_routes(httplib::Server& server, httplib::Client& store) {\n"
        b'  server.Get("/api/wallet", [](const auto& req, auto& res) {\n'
        b'    auto upstream = store.Get("/internal/ledger");\n'
        b"  });\n"
        b"}\n"
    )
    py_ledger = (
        b"from flask import Flask\n"
        b"app = Flask(__name__)\n"
        b'@app.get("/internal/ledger")\n'
        b"def handler():\n"
        b"    return {}\n"
    )

    run_root, target, snapshot, manifest_path, manifest_sha = _build_run(
        tmp_path,
        files={
            "gateway/api.cpp": (cpp_gateway, "C++", "comp-gateway"),
            "ledger/service.py": (py_ledger, "Python", "comp-ledger"),
        },
        leads_spec=[("ledger/service.py", "comp-ledger", 4)],
        document_subjects=[
            {"fact_type": "route_context", "key": "GET /api/wallet", "summary": "Wallet endpoint"},
            {"fact_type": "route_context", "key": "GET /internal/ledger", "summary": "Internal ledger endpoint"},
            {
                "fact_type": "boundary_context",
                "key": "gateway_ingress",
                "summary": "Public HTTP ingress handled by gateway/api.cpp",
                "source_paths": ["gateway/api.cpp"],
                "component_ids": ["comp-gateway"],
            },
        ],
    )

    ctx = _make_job_context(
        run_root,
        target,
        source_fingerprint=snapshot,
        manifest_path=manifest_path,
        manifest_sha=manifest_sha,
    )
    unit_ctx = _make_unit_context(ctx)

    with validation_scope(run_root):
        out = build_job().units[0].handler(unit_ctx)
        _validate_output(unit_ctx, out)

    assert out["terminal_status"] == "COMPLETED_WITH_GAPS"
    pkg_dir = run_root / out["package_directory"]
    manifest = json.loads((pkg_dir / "manifest.json").read_text(encoding="utf-8"))
    assert _gaps_besides_ownership(manifest) == []

    doc_pkgs = {
        pkg["scope"]["partition_key"]: pkg
        for entry in manifest["packages"]
        if entry["kind"] == "document_hunt"
        for pkg in [json.loads((pkg_dir / f"{entry['package_id']}.json").read_text(encoding="utf-8"))]
    }
    assert set(doc_pkgs) == {
        "route:GET /api/wallet",
        "route:GET /internal/ledger",
        "boundary:gateway_ingress",
    }
    assert doc_pkgs["route:GET /api/wallet"]["scope"]["component_id"] == "comp-gateway"
    assert doc_pkgs["route:GET /internal/ledger"]["scope"]["component_id"] == "comp-ledger"
    assert doc_pkgs["boundary:gateway_ingress"]["scope"]["component_id"] == "comp-gateway"
    for pkg in doc_pkgs.values():
        assert pkg["coverage_gaps"] == []
        assert pkg["scope"]["source_ids"]


def test_document_hunt_emits_gap_only_when_unmapped_or_ambiguous(tmp_path: Path, monkeypatch) -> None:
    py_a = b'from flask import Flask\napp = Flask(__name__)\n@app.get("/api/dup")\ndef handler():\n    return {}\n'
    py_b = b'from flask import Flask\napp = Flask(__name__)\n@app.get("/api/dup")\ndef handler():\n    return {}\n'

    run_root, target, _snap, manifest_path, manifest_sha = _build_run(
        tmp_path,
        files={
            "svc_a/routes.py": (py_a, "Python", "comp-a"),
            "svc_b/routes.py": (py_b, "Python", "comp-b"),
        },
        leads_spec=[("svc_a/routes.py", "comp-a", 4)],
        document_subjects=[
            {"fact_type": "route_context", "key": "POST /api/missing", "summary": "Unimplemented route"},
            {"fact_type": "route_context", "key": "GET /api/dup", "summary": "Duplicated route"},
        ],
    )

    core = RetrievalCore(
        run_root.parent,
        run_root.name,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
    )
    core.target_root = target
    packages, _manifest = assemble_review_packages(core, max_page_size=20)
    doc_pkgs = {pkg["scope"]["partition_key"]: pkg for pkg in packages if pkg["kind"] == "document_hunt"}

    missing_pkg = doc_pkgs["route:POST /api/missing"]
    assert missing_pkg["scope"]["component_id"] == "document-corpus"
    assert missing_pkg["scope"]["source_ids"] == []
    assert [g["state"] for g in missing_pkg["coverage_gaps"]] == ["unavailable"]

    dup_pkg = doc_pkgs["route:GET /api/dup"]
    assert dup_pkg["scope"]["component_id"] == "document-corpus"
    assert dup_pkg["scope"]["source_ids"] == []
    assert [g["state"] for g in dup_pkg["coverage_gaps"]] == ["ambiguous"]

    # Packages of a run from before the ownership gap was named are the same ones, and stay valid without it.
    with monkeypatch.context() as patched:
        patched.setattr(review_packages, "_ownership_gaps", lambda _owners: [])
        earlier, earlier_manifest = publish_review_packages_with_manifest(core, max_page_size=20)
    assert len(earlier_manifest["coverage_gaps"]) == len(_manifest["coverage_gaps"]) - 1
    assert verify_review_packages(core, earlier)["packages"] == _manifest["packages"]


def test_a_document_subject_in_a_file_without_a_component_is_unassigned(tmp_path: Path) -> None:
    route = b'from flask import Flask\napp = Flask(__name__)\n@app.get("/api/%s")\ndef handler():\n    return {}\n'
    boundary = {"fact_type": "boundary_context", "summary": "Tools ingress"}
    run_root, target, _snap, manifest_path, manifest_sha = _build_run(
        tmp_path,
        files={
            "svc_a/routes.py": (route % b"a", "Python", "component:0001"),
            "svc_b/routes.py": (route % b"b", "Python", "component:0002"),
            "tools/routes.py": (route % b"tools", "Python", ""),
        },
        leads_spec=[("svc_a/routes.py", "component:0001", 4)],
        document_subjects=[
            {"fact_type": "route_context", "key": "GET /api/tools", "summary": "Tools endpoint"},
            {**boundary, "key": "tools_only", "source_paths": ["tools/routes.py"], "component_ids": []},
            {**boundary, "key": "tools_and_b", "source_paths": ["tools/routes.py", "svc_b/routes.py"],
             "component_ids": ["component:0002"]},
            # The only file with code in this review comes after more files than one stored list holds.
            {**boundary, "key": "wide", "component_ids": [],
             "source_paths": [*(f"gone/part{i:03}.c" for i in range(600)), "svc_b/routes.py"]},
        ],
    )
    core = RetrievalCore(run_root.parent, run_root.name, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    core.target_root = target
    packages, _manifest = assemble_review_packages(core, max_page_size=20)
    components = {pkg["scope"]["partition_key"]: pkg["scope"]["component_id"]
                  for pkg in packages if pkg["kind"] == "document_hunt"}
    assert components == {"route:GET /api/tools": "unassigned", "boundary:tools_only": "unassigned",
                          "boundary:tools_and_b": "component:0002", "boundary:wide": "component:0002"}


def test_function_scope_falls_back_to_ast_and_symbols_and_handles_module_level(tmp_path: Path) -> None:
    snapshot = "target-sha256:" + "a" * 64
    pref_bytes = b"def handler(x):\n    return x + 1\n"
    ts_bytes = b"int global_cfg = 1;\n\nint process_req(int x) {\n    return x * 2;\n}\n"
    sym_bytes = b"# module\ndef verify_sig(tok):\n    return bool(tok)\n"
    hdr_bytes = b"#pragma once\nstruct SessionConfig {\n    int timeout = 30;\n};\n"
    sh_bytes = b"#!/usr/bin/env bash\nexec ./server\n"
    broken_bytes = b"int ZEXPORT gz_read(buf) char *buf; {\n    return 0;\n}\n"
    uncovered_bytes = b"def orphan_fn():\n    return 42\n"

    def make_loc(rel_path: str, raw: bytes, start_line: int, end_line: int, start_byte: int = 0) -> SourceLocation:
        return SourceLocation(
            snapshot,
            rel_path,
            hashlib.sha256(raw).hexdigest(),
            start_byte,
            start_byte + max(1, end_line - start_line + 1),
            start_line,
            end_line,
            1,
            1,
            {},
            "exact",
            1.0,
        )

    pref_ast_id = LogicalIdentity.derive(EntityKind.AST_NODE, snapshot, {"p": "app/preferred.py", "fn": "handler"})
    ts_ast_id = LogicalIdentity.derive(EntityKind.AST_NODE, snapshot, {"p": "app/ts_fallback.py", "fn": "process_req"})
    hdr_sf_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"ast_sf": "app/config.hpp"})
    broken_sf_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"ast_sf": "app/broken.c"})
    sym_fn_id = LogicalIdentity.derive(EntityKind.SYMBOL, snapshot, {"p": "app/sym_fallback.py", "fn": "verify_sig"})

    ts_fn_loc = make_loc("app/ts_fallback.py", ts_bytes, 3, 5, start_byte=20)
    other_sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, snapshot, {"p": "app/ts_fallback.py", "fn": "process_req"})
    fn_metric_id = LogicalIdentity.derive(
        EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "hist-fn", "p": "app/ts_fallback.py"}
    )
    fn_metric_entity = EntityRecord(
        fn_metric_id,
        "hist-fn:app/ts_fallback.py",
        "metric_vector",
        "function metrics",
        {
            "schema": FACT_SCHEMA,
            "query_set": "history_context",
            "fact_type": "metric_vector",
            "subject_path": "app/ts_fallback.py",
            "subject_identity": other_sym_id.value,
            "result": {
                "scope": "function",
                "metrics": [
                    {
                        "name": "cyclomatic_complexity",
                        "scope_id": other_sym_id.value,
                        "value": 4,
                        "status": "available",
                        "producer": "job_code_metrics",
                        "algorithm_version": "1",
                    }
                ],
            },
        },
        ts_fn_loc,
    )

    run_root, target, _snap, manifest_path, manifest_sha = _build_run(
        tmp_path,
        files={
            "app/preferred.py": (pref_bytes, "Python", "comp-pref"),
            "app/ts_fallback.py": (ts_bytes, "Python", "comp-ts"),
            "app/sym_fallback.py": (sym_bytes, "Python", "comp-sym"),
            "app/config.hpp": (hdr_bytes, "C++", "comp-hdr"),
            "app/run.sh": (sh_bytes, "Shell", "comp-sh"),
            "app/broken.c": (broken_bytes, "C", "comp-broken"),
            "app/uncovered.py": (uncovered_bytes, "Python", "comp-uncov"),
        },
        priority_paths={"app/preferred.py"},
        skip_default_history_paths={"app/ts_fallback.py"},
        extra_history_entities=[fn_metric_entity],
        leads_spec=[
            ("app/preferred.py", "comp-pref", 2),
            ("app/ts_fallback.py", "comp-ts", 4),
            ("app/sym_fallback.py", "comp-sym", 3),
            ("app/config.hpp", "comp-hdr", 3),
            ("app/run.sh", "comp-sh", 2),
            ("app/broken.c", "comp-broken", 2),
            ("app/uncovered.py", "comp-uncov", 2),
        ],
        extra_shards=[
            {
                "name": "analysis",
                "shard_id": "component-0001-ts",
                "job": "job_tree_sitter_ast",
                "entities": [
                    EntityRecord(
                        pref_ast_id,
                        "ast:pref",
                        "function_definition",
                        "handler",
                        {"kind": "function_definition"},
                        make_loc("app/preferred.py", pref_bytes, 1, 2),
                    ),
                    EntityRecord(
                        ts_ast_id,
                        "ast:ts",
                        "function_definition",
                        "process_req",
                        {"kind": "function_definition"},
                        ts_fn_loc,
                    ),
                    EntityRecord(
                        hdr_sf_id,
                        "sf:hdr",
                        "config.hpp",
                        "config.hpp",
                        {"language": "cpp"},
                        make_loc("app/config.hpp", hdr_bytes, 1, 4),
                    ),
                    EntityRecord(
                        broken_sf_id,
                        "sf:broken",
                        "broken.c",
                        "broken.c",
                        {"language": "c"},
                        make_loc("app/broken.c", broken_bytes, 1, 3),
                    ),
                ],
                "coverage": [
                    ("app/preferred.py", "complete", None),
                    ("app/ts_fallback.py", "complete", None),
                    ("app/config.hpp", "complete", None),
                    ("app/broken.c", "partial", "app/broken.c: parse diagnostics present"),
                ],
            },
            {
                "name": "analysis",
                "shard_id": "alternate-cpg",
                "job": "job_review_data_indexing",
                "entities": [
                    EntityRecord(
                        sym_fn_id,
                        "sym:verify_sig",
                        "verify_sig",
                        "verify_sig",
                        {"node_kind": "function"},
                        make_loc("app/sym_fallback.py", sym_bytes, 2, 3, start_byte=9),
                    ),
                ],
            },
        ],
    )

    core = RetrievalCore(
        run_root.parent,
        run_root.name,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
    )
    core.target_root = target
    # Functions are kept only for files that hold a lead: a large target's others don't fit in memory.
    view = review_packages.AcceptedShards(core.run_root, core.manifest["indexes"], core.manifest["target_snapshot"])
    every = {"app/preferred.py", "app/ts_fallback.py", "app/sym_fallback.py"}
    ts, symbols, _compiled, _complete = review_packages._load_analysis_scopes_and_compiled(view, [], {}, every)
    assert set(ts) == {"app/preferred.py", "app/ts_fallback.py"} and "app/sym_fallback.py" in symbols
    ts_one, symbols_one, _compiled, _complete = review_packages._load_analysis_scopes_and_compiled(
        view, [], {}, {"app/ts_fallback.py"})
    assert ts_one == {"app/ts_fallback.py": ts["app/ts_fallback.py"]} and "app/sym_fallback.py" not in symbols_one

    packages, _manifest = assemble_review_packages(core, max_page_size=20)
    lead_pkgs = {pkg["scope"]["component_id"]: pkg for pkg in packages if pkg["kind"] == "finding_lead"}

    # 1. priority_item preferred over Tree-sitter ast_node when both exist
    pref_scope = lead_pkgs["comp-pref"]["build_context"]["bindings"][0]["function_scope_id"]
    assert pref_scope is not None and pref_scope.startswith("asr:priority_item:")
    assert not [g for g in lead_pkgs["comp-pref"]["coverage_gaps"] if g["producer"] == "function_scope"]

    # 2. Tree-sitter ast_node fallback + function-scoped metric_vector matched by span
    ts_pkg = lead_pkgs["comp-ts"]
    assert ts_pkg["build_context"]["bindings"][0]["function_scope_id"] == ts_ast_id.value
    assert not [g for g in ts_pkg["coverage_gaps"] if g["producer"] == "function_scope"]
    assert [m["name"] for m in ts_pkg["metrics"]] == ["cyclomatic_complexity"]

    # 3. alternate-cpg symbol function fallback
    sym_pkg = lead_pkgs["comp-sym"]
    assert sym_pkg["build_context"]["bindings"][0]["function_scope_id"] == sym_fn_id.value
    assert not [g for g in sym_pkg["coverage_gaps"] if g["producer"] == "function_scope"]

    # 4. Module/class-level line in AST-complete header & non-function shell script: no false gap
    for comp_name in ("comp-hdr", "comp-sh"):
        pkg = lead_pkgs[comp_name]
        assert pkg["build_context"]["bindings"][0]["function_scope_id"] is None
        assert not [g for g in pkg["coverage_gaps"] if g["producer"] == "function_scope"]

    # 5. Parse-incomplete C file & AST-uncovered Python file still emit honest unavailable gap
    for comp_name in ("comp-broken", "comp-uncov"):
        pkg = lead_pkgs[comp_name]
        assert pkg["build_context"]["bindings"][0]["function_scope_id"] is None
        f_gaps = [g for g in pkg["coverage_gaps"] if g["producer"] == "function_scope"]
        assert len(f_gaps) == 1 and f_gaps[0]["state"] == "unavailable"


def test_compiled_context_matches_without_priority_item_and_supports_all_clang_callable_kinds(
    tmp_path: Path,
) -> None:
    snapshot = "target-sha256:" + "a" * 64
    cpp_src = (
        b"struct Packet {\n"
        b"    Packet(int n) {\n"
        b"        size = n;\n"
        b"    }\n"
        b"    ~Packet() {\n"
        b"        size = 0;\n"
        b"    }\n"
        b"    operator bool() const {\n"
        b"        return size > 0;\n"
        b"    }\n"
        b"    int read() {\n"
        b"        return size;\n"
        b"    }\n"
        b"    int size;\n"
        b"};\n"
        b"template <typename T>\n"
        b"T decode(T v) {\n"
        b"    return v;\n"
        b"}\n"
    )
    cpp_sha = hashlib.sha256(cpp_src).hexdigest()

    def clang_decl(
        idx: int,
        kind: str,
        name: str,
        ident_line: int,
        begin_line: int,
        end_line: int,
    ) -> EntityRecord:
        did = LogicalIdentity.derive(EntityKind.AST_NODE, snapshot, {"clang": idx, "kind": kind, "name": name})
        # Clang AST locations place start_line/end_line on the identifier token and the full body in clang_location.range
        loc = SourceLocation(snapshot, "src/packet.cpp", cpp_sha, idx * 10, idx * 10 + 4, ident_line, ident_line, 5, 9, {}, "exact", 1.0)
        return EntityRecord(
            did,
            f"clang:{idx}",
            name,
            f"{kind} {name}",
            {
                "kind": kind,
                "compile_unit_id": "cu-packet",
                "clang_location": {
                    "loc": {"file": "/workspace/src/packet.cpp", "line": ident_line, "col": 5},
                    "range": {
                        "begin": {"line": begin_line, "col": 1},
                        "end": {"line": end_line, "col": 2},
                    },
                },
            },
            loc,
        )

    ctor_ent = clang_decl(1, "CXXConstructorDecl", "Packet", 2, 2, 4)
    dtor_ent = clang_decl(2, "CXXDestructorDecl", "~Packet", 5, 5, 7)
    conv_ent = clang_decl(3, "CXXConversionDecl", "operator bool", 8, 8, 10)
    meth_ent = clang_decl(4, "CXXMethodDecl", "read", 11, 11, 13)
    tmpl_ent = clang_decl(5, "FunctionTemplateDecl", "decode", 17, 16, 19)
    inst_ent = clang_decl(6, "FunctionDecl", "decode", 17, 16, 19)

    ts_read_id = LogicalIdentity.derive(EntityKind.AST_NODE, snapshot, {"ts": "read"})
    ts_read_loc = SourceLocation(snapshot, "src/packet.cpp", cpp_sha, 120, 155, 11, 13, 5, 6, {}, "exact", 1.0)

    run_root, target, _snap, manifest_path, manifest_sha = _build_run(
        tmp_path,
        files={"src/packet.cpp": (cpp_src, "C++", "comp-cpp")},
        priority_paths=set(),  # Zero priority_item rows (simulating capped prioritization)
        leads_spec=[
            ("src/packet.cpp", "comp-cpp", 3),   # inside CXXConstructorDecl (Clang Tier 4 only)
            ("src/packet.cpp", "comp-cpp", 6),   # inside CXXDestructorDecl (Clang Tier 4 only)
            ("src/packet.cpp", "comp-cpp", 9),   # inside CXXConversionDecl (Clang Tier 4 only)
            ("src/packet.cpp", "comp-cpp", 12),  # inside CXXMethodDecl + Tree-sitter Tier 2
            ("src/packet.cpp", "comp-cpp", 18),  # inside FunctionTemplateDecl + FunctionDecl at same span
        ],
        extra_shards=[
            {
                "name": "analysis",
                "shard_id": "component-0001-ts",
                "job": "job_tree_sitter_ast",
                "entities": [
                    EntityRecord(
                        ts_read_id,
                        "ts:read",
                        "function_definition",
                        "read",
                        {"kind": "function_definition"},
                        ts_read_loc,
                    )
                ],
                "coverage": [("src/packet.cpp", "complete", None)],
            },
            {
                "name": "analysis",
                "shard_id": "clang-packet",
                "job": "job_cpp_compiled_analysis",
                "entities": [ctor_ent, dtor_ent, conv_ent, meth_ent, tmpl_ent, inst_ent],
            },
        ],
    )

    core = RetrievalCore(
        run_root.parent,
        run_root.name,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
    )
    core.target_root = target
    packages, _manifest = assemble_review_packages(core, max_page_size=20)
    lead_pkgs = [pkg for pkg in packages if pkg["kind"] == "finding_lead"]
    assert len(lead_pkgs) == 5
    for lpkg in lead_pkgs:
        assert lpkg["coverage_gaps"] == []
        assert lpkg["compiled_context"]

    hunt_pkgs = [pkg for pkg in packages if pkg["kind"] == "hunt"]
    assert len(hunt_pkgs) == 1
    pkg = hunt_pkgs[0]

    # Zero function_scope or compiled_analysis gaps even with priority_items completely empty
    assert pkg["coverage_gaps"] == []

    by_obs_line = {
        line_no: LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"idx": idx, "path": "src/packet.cpp"}).value
        for idx, line_no in enumerate((3, 6, 9, 12, 18))
    }
    bindings_by_obs = {b["observation_id"]: b["function_scope_id"] for b in pkg["build_context"]["bindings"]}
    assert bindings_by_obs[by_obs_line[3]] == ctor_ent.identity.value
    assert bindings_by_obs[by_obs_line[6]] == dtor_ent.identity.value
    assert bindings_by_obs[by_obs_line[9]] == conv_ent.identity.value
    assert bindings_by_obs[by_obs_line[12]] == ts_read_id.value
    # FunctionTemplateDecl + FunctionDecl at identical span deduplicate cleanly and prefer concrete FunctionDecl
    assert bindings_by_obs[by_obs_line[18]] == inst_ent.identity.value

    compiled_kinds = {item["kind"] for item in pkg["compiled_context"]}
    assert compiled_kinds == {
        "CXXConstructorDecl",
        "CXXDestructorDecl",
        "CXXConversionDecl",
        "CXXMethodDecl",
        "FunctionTemplateDecl",
        "FunctionDecl",
    }


_SNAPSHOT = "target-sha256:" + "a" * 64
_CPP = b"int decode(char* in) {\n  return use(in);\n}\nint other() {\n  return 1;\n}\n"


def _fact_shard(query_set: str, facts: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    return {"name": "precomputed", "shard_id": f"qs-{query_set}", "producer_extra": {"query_set": query_set}, "entities": [
        EntityRecord(LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, _SNAPSHOT, {"qs": query_set, "n": number}),
                     f"{query_set}-{number}", fact_type, fact_type,
                     {"schema": FACT_SCHEMA, "query_set": query_set, "fact_type": fact_type, "result": result}, None)
        for number, (fact_type, result) in enumerate(facts)]}


def _boundary(boundary_id: str, paths: list[str], cited: tuple[str, ...] = (), **result: Any) -> tuple[str, dict[str, Any]]:
    return "threat_boundary", {"boundary_id": boundary_id, **member_pages("source_paths", paths),
                               **member_pages("evidence_paths", list(cited)), **result}


def _packages(run: tuple[Path, Path, str, Path, str], **settings: Any) -> list[dict[str, Any]]:
    run_root, target, _snapshot, manifest_path, manifest_sha = run
    core = RetrievalCore(run_root.parent, run_root.name, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    core.target_root = target
    directory, manifest = publish_review_packages_with_manifest(core, max_page_size=20, **settings)
    assert verify_review_packages(core, directory)["counts"] == manifest["counts"]
    packages = [json.loads((directory / f"{item['package_id']}.json").read_text()) for item in manifest["packages"]]
    kinds = [item["kind"] for item in packages]
    assert {kind: kinds.count(kind) for kind in set(kinds)} == {
        key: value for key, value in manifest["counts"].items() if value and key not in {"high_critical", "unknown"}}
    return packages


def test_packages_name_the_trust_boundary_only_when_there_is_exactly_one(tmp_path: Path) -> None:
    files = {f"src/{name}.cpp": (_CPP, "C++", f"comp-{name}") for name in ("only", "two", "none", "half", "rest")}
    packages = _packages(_build_run(
        tmp_path, files=files, leads_spec=[
            ("src/only.cpp", "comp-only", 2), ("src/two.cpp", "comp-two", 2), ("src/none.cpp", "comp-none", 2),
            ("src/half.cpp", "comp-half", 2), ("src/rest.cpp", "comp-half", 2)],
        extra_shards=[_fact_shard("threat_boundaries", [
            _boundary("network", ["src/only.cpp", "src/two.cpp", "src/half.cpp"]),
            _boundary("save_files", ["src/two.cpp"], ("src/two.cpp",)),
            ("behavior", {"boundary_id": "not-a-boundary"})])]))
    hunts = {item["scope"]["component_id"]: item["scope"] for item in packages if item["kind"] == "hunt"}
    network = {"boundary_id": "network", "files": 1, "evidence_files": 0}
    assert {name: (scope["trust_boundary_id"], scope["trust_boundaries"]) for name, scope in hunts.items()} == {
        "comp-only": ("network", {"state": "unique", "package_files": 1, "total": 1, "candidates": [network]}),
        "comp-two": (None, {"state": "ambiguous", "package_files": 1, "total": 2, "candidates": [
            {"boundary_id": "save_files", "files": 1, "evidence_files": 1}, network]}),
        "comp-none": (None, {"state": "none", "package_files": 1, "total": 0, "candidates": []}),
        "comp-half": (None, {"state": "partial", "package_files": 2, "total": 1, "candidates": [network]})}


def test_a_package_says_when_the_file_list_of_a_boundary_that_may_hold_it_was_cut(tmp_path: Path) -> None:
    names = ("listed", "dropped", "elsewhere", "shared", "unowned")
    files = {f"src/{name}.cpp": (_CPP, "C++", f"comp-{name}") for name in names}
    owned = {"component_basis": "security_tagging"}
    packages = _packages(_build_run(
        tmp_path, files=files, leads_spec=[(f"src/{name}.cpp", f"comp-{name}", 2) for name in names],
        lead_values={0: owned, 1: owned, 2: owned, 3: {**owned, "component_ids": ["comp-shared", "comp-dropped"]},
                     4: {"component_basis": "producer"}},
        extra_shards=[_fact_shard("threat_boundaries", [
            _boundary("network", ["src/listed.cpp"], source_path_count=10_003,
                      **member_pages("component_ids", ["comp-dropped", "comp-listed"]),
                      component_links=[{"component_id": "comp-dropped", "basis": "member_files", "files": 1}]),
            _boundary("save_files", ["src/dropped.cpp"], source_path_count=1)])]))
    leads = {Path(item["lead_menu"][0]["location"]["source_path"]).stem: item
             for item in packages if item["kind"] == "finding_lead"}
    found = {name: (item["scope"]["trust_boundary_id"], item["scope"]["trust_boundaries"]["state"],
                    [(gap["scope"], gap["state"]) for gap in item["coverage_gaps"]
                     if gap["producer"] == "threat_boundaries"]) for name, item in leads.items()}
    cut = [("network", "truncated")]
    assert found == {"listed": ("network", "unique", []), "dropped": (None, "unknown", cut),
                     "elsewhere": (None, "none", []), "shared": (None, "unknown", cut),
                     "unowned": (None, "unknown", cut)}
    assert any(gap["reason"].startswith("10002 of 10003 files are missing") for gap in leads["dropped"]["coverage_gaps"])


def _model_check(path: str, line: int, components: list[str]) -> tuple[str, dict[str, Any]]:
    return "model_check", {
        "path": path, "file_sha256": hashlib.sha256(_CPP).hexdigest(), "start_line": line, "end_line": line,
        "interactions": ["auth_verify"], "proves": ["shared_key"], "flow_ids": ["flow-1"], "entry_point_ids": [],
        "boundary_ids": ["network"], "enclosing_symbols": ["decode"], "evidence_refs": [],
        "component_ids": components, "component_basis": "security_tagging", "authority": "routing_context"}


def test_checks_in_too_many_components_are_cut_with_a_gap_and_do_not_fail_the_job(tmp_path: Path) -> None:
    run = _build_run(
        tmp_path, files={"src/net.cpp": (_CPP, "C++", "comp-a")}, leads_spec=[("src/net.cpp", "comp-a", 2)],
        extra_shards=[_fact_shard("threat_boundaries", [
            _boundary("network", ["src/net.cpp"]), _model_check("src/net.cpp", 1, ["comp-a"]),
            _model_check("src/net.cpp", 2, ["comp-b"]), _model_check("src/net.cpp", 4, ["comp-c"]),
            _model_check("src/net.cpp", 5, ["comp-c"])])])
    packages = _packages(run, bounds=review_packages.ReviewPackageBounds(max_scopes=2))
    assert sorted(item["scope"]["component_id"] for item in packages if item["kind"] == "threat_model_hunt") == [
        "comp-a", "comp-b"]
    manifest = json.loads(next(run[0].rglob("review-packages/*/manifest.json")).read_text())
    assert [(gap["state"], gap["reason"]) for gap in manifest["coverage_gaps"]
            if gap["scope"] == "threat-model-checks"] == [("truncated", (
                "1 of 3 components with checks that the threat model names exceeded the package bound; "
                "2 checks have no hunt package"))]


def test_a_check_that_the_threat_model_names_gets_a_hunt_without_a_scanner_lead(tmp_path: Path) -> None:
    packages = _packages(_build_run(
        tmp_path, files={"src/net.cpp": (_CPP, "C++", "comp-net"), "src/app.py": (b"eval(x)\n", "Python", "comp-app")},
        leads_spec=[("src/app.py", "comp-app", 1)],
        extra_shards=[_fact_shard("threat_boundaries", [
            _boundary("network", ["src/net.cpp"]), _model_check("src/net.cpp", 2, ["comp-net", "comp-app"]),
            _model_check("src/net.cpp", 5, ["comp-net", "comp-app"]), _model_check("src/net.cpp", 4, ["comp-net"]),
            _model_check("src/net.cpp", 1, [])])]),
        bounds=review_packages.ReviewPackageBounds(max_findings_per_package=2))
    hunts = {item["scope"]["partition_key"]: item for item in packages if item["kind"] == "threat_model_hunt"}
    assert {key: (len(item["model_checks"]), item["truncation"]["next_partition"]) for key, item in hunts.items()} == {
        "threat_model:comp-net:00000": (2, "threat_model:comp-net:00001"),
        "threat_model:comp-net:00001": (1, None), "threat_model:unassigned:00000": (1, None)}
    assert sorted(site["start_line"] for item in hunts.values() for site in item["model_checks"]) == [1, 2, 4, 5]
    first = hunts["threat_model:comp-net:00000"]
    assert first["lead_menu"] == [] and first["scope"]["trust_boundary_id"] == "network"
    assert first["scope"]["source_ids"] and first["build_context"]["command_facts"]
    assert first["model_checks"][0]["proves"] == ["shared_key"]
    assert {site["start_line"]: site.get("component_ids") for item in hunts.values() for site in item["model_checks"]} == {
        1: None, 2: ["comp-net", "comp-app"], 4: None, 5: ["comp-net", "comp-app"]}
    assert "threat_boundaries" in first["retrieval"]["query_sets"]
    assert all("model_checks" not in item for item in packages if item["kind"] != "threat_model_hunt")


def test_a_lead_without_a_path_says_whose_code_its_archive_is(tmp_path: Path) -> None:
    unlocated = {"exact": False, "mapping_method": "unresolved"}
    packages = _packages(_build_run(
        tmp_path, files={"src/app.py": (b"eval(x)\n", "Python", "comp-app")},
        leads_spec=[("src/app.py", "comp-app", 1), ("src/app.py", "comp-app", 1)],
        lead_values={0: {"location": unlocated, "source_disposition": "undecided", "origin": {
            "rule": "r/1", "basis": "no_decisive_evidence", "detail": "long text", "class_name": "a.B",
            "source_file": None, "archives": [f"libs/{n}.jar" for n in range(5)], "archives_total": 9}}}))
    menu = next(item for item in packages if item["kind"] == "hunt")["lead_menu"]
    assert {item["location"].get("source_path"): item.get("origin") for item in menu} == {
        "src/app.py": None,
        None: {"state": "undecided", "basis": "no_decisive_evidence", "class_name": "a.B",
               "archives": ["libs/0.jar", "libs/1.jar", "libs/2.jar"], "archives_total": 9}}


def _codeql_function(name: str, line: int, **payload: Any) -> EntityRecord:
    return EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, _SNAPSHOT, {"name": name}), name, name, name,
        {"kind": "function", "producer": "codeql-export", "mapping_method": "codeql-location-exact",
         "scope": {"scope_id": "codeql-unit-1", "language": "cpp"}, **payload},
        SourceLocation(_SNAPSHOT, "src/packet.cpp", hashlib.sha256(_CPP).hexdigest(), 0, 9, line, line, 1, 9, {},
                       "codeql-location-exact", 1.0))


@pytest.mark.parametrize("exported", [True, False])
def test_a_build_that_clang_cannot_replay_is_named_and_codeql_functions_are_labelled(
    tmp_path: Path, exported: bool,
) -> None:
    replay = "Linux compiled analysis cannot replay a Windows build"
    functions = [_codeql_function("ns::decode", 1), _codeql_function("Type", 1, kind="class"),
                 _codeql_function("other_tool", 1, producer="tree-sitter")] if exported else []
    packages = _packages(_build_run(
        tmp_path, files={"src/packet.cpp": (_CPP, "C++", "comp-cpp")}, leads_spec=[("src/packet.cpp", "comp-cpp", 2)],
        extra_shards=[
            {"name": "analysis", "shard_id": "cpp-ast", "job": "job_cpp_compiled_analysis", "coverage": [
                ("ast", "unavailable", f"game-{n} (.): {replay}") for n in range(3)]},
            {"name": "graph", "shard_id": "graph-codeql-unit-1", "job": "job_code_graph_index", "entities": functions}]))
    for package in packages:
        gaps = [item for item in package["coverage_gaps"] if item["producer"] == "compiled_analysis"]
        assert len(gaps) == 1
        assert gaps[0]["reason"].startswith(f"no Clang facts for these files: {replay}")
        assert "game-" not in gaps[0]["reason"]
        assert gaps[0]["state"] == ("partial" if exported else "unavailable")
        assert ("proves nothing" in gaps[0]["reason"]) == exported
        assert ("graph" in package["retrieval"]["indexes"]) == exported
        assert [(item["name"], item["source"], item["unit_ids"], item["compile_unit_id"], item["line"])
                for item in package["compiled_context"]] == (
            [("ns::decode", "codeql_database", ["codeql-unit-1"], None, 1)] if exported else [])


@pytest.mark.parametrize("built", [True, False])
def test_a_clang_failure_is_told_only_to_the_files_of_the_build_unit_that_failed(tmp_path: Path, built: bool) -> None:
    def units(path: str) -> list[EntityRecord]:
        return [EntityRecord(
            LogicalIdentity.derive(EntityKind.COMPILE_UNIT, _SNAPSHOT, {"path": path}), path, path, path, {},
            SourceLocation(_SNAPSHOT, path, hashlib.sha256(_CPP).hexdigest(), 0, 9, 1, 1, 1, 9, {}, "exact", 1.0))]

    shards = [
        {"name": "analysis", "shard_id": "cpp-unit-a-ast", "job": "job_cpp_compiled_analysis",
         "coverage": [("ast", "complete", None)]},
        {"name": "analysis", "shard_id": "cpp-unit-b-ast", "job": "job_cpp_compiled_analysis",
         "coverage": [("ast", "unavailable", "unit-b (.): compile command uses response files")]}]
    if built:
        shards += [{"name": "build", "shard_id": f"cpp-unit-{unit}-compiled", "job": "job_cpp_compiled_analysis",
                    "entities": units(f"src/{unit}.cpp")} for unit in ("a", "b")]
    packages = _packages(_build_run(
        tmp_path, files={f"src/{unit}.cpp": (_CPP, "C++", f"comp-{unit}") for unit in ("a", "b")},
        leads_spec=[("src/a.cpp", "comp-a", 2), ("src/b.cpp", "comp-b", 2)], extra_shards=shards))
    reasons = {package["lead_menu"][0]["location"]["source_path"]: " ".join(
        gap["reason"] for gap in package["coverage_gaps"] if gap["producer"] == "compiled_analysis")
        for package in packages if package["kind"] == "finding_lead"}
    assert "response files" not in reasons["src/a.cpp"]
    assert ("response files" in reasons["src/b.cpp"]) == built
    for reason in reasons.values():
        assert ("no accepted fact names the build unit that compiles the file; the compiled analysis could not use "
                "1 of 2 build units" in reason) == (not built)


def test_codeql_functions_are_listed_once_per_source_line_and_bounded_per_lead(tmp_path: Path) -> None:
    source = b"int f() { return 0; }\n" * 12
    functions = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.SYMBOL, _SNAPSHOT, {"name": name, "unit": unit}), name, name, name,
            {"kind": "function", "producer": "codeql-export", "mapping_method": "codeql-location-exact",
             "scope": {"scope_id": unit, "language": "cpp"}},
            SourceLocation(_SNAPSHOT, "src/packet.cpp", hashlib.sha256(source).hexdigest(), 0, 9, line, line, 1, 9, {},
                           "codeql-location-exact", 1.0))
        for line in range(1, 13) for unit in ("unit-a", "unit-b")
        for name in (f"apply_{line}", f"apply_{line}<{'Wide' * 900}>")]
    packages = _packages(_build_run(
        tmp_path, files={"src/packet.cpp": (source, "C++", "comp-cpp")},
        leads_spec=[("src/packet.cpp", "comp-cpp", 1)],
        extra_shards=[
            {"name": "graph", "shard_id": "graph-codeql-unit-a", "job": "job_code_graph_index", "entities": functions}]))
    lead = next(item for item in packages if item["kind"] == "finding_lead")
    assert sorted((item["line"], item["name"], item["records"], tuple(item["unit_ids"]))
                  for item in lead["compiled_context"]) == [
        (line, f"apply_{line}", 4, ("unit-a", "unit-b")) for line in range(1, 9)]
    assert lead["truncation"]["omitted_context"] == 4


def test_components_that_only_member_files_name_do_not_move_a_document_hunt(tmp_path: Path) -> None:
    route = b"def handler():\n    return {}\n"
    run = _build_run(
        tmp_path, files={"svc_a/app.py": (route, "Python", "comp-a"), "svc_b/app.py": (route, "Python", "comp-b")},
        leads_spec=[("svc_a/app.py", "comp-a", 1)],
        document_subjects=[{"fact_type": "boundary_context", "key": "ingress", "summary": "Ingress"}],
        extra_shards=[_fact_shard("threat_boundaries", [_boundary(
            "ingress", ["svc_a/app.py"], **member_pages("component_ids", ["comp-a", "comp-b"]),
            component_links=[{"component_id": "comp-a", "basis": "declared", "files": 1, "shared_files": 1},
                             {"component_id": "comp-b", "basis": "member_files", "files": 1, "shared_files": 1}],
            component_links_omitted=0)])])
    hunt = next(item for item in _packages(run) if item["kind"] == "document_hunt")
    assert hunt["scope"]["component_id"] == "comp-a"
    assert hunt["coverage_gaps"] == []
