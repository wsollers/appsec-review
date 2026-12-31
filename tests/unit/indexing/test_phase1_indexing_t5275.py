"""Unit regressions for Phase-1 T-5275 indexing, seeding, workbench, and producer-fact fixes."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.config.owasp import AssessmentMode, OwaspSettings
from appsec_review.document_issues import RULE, SCHEMA, verify_document_issue_ledger
from appsec_review.indexing.inventory import InventoryInputs, _status_class, build_inventory
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.delivery_scope import scope_fields
from appsec_review.jobs.job_artifact_indexing import canonical_artifact_identity
from appsec_review.jobs.job_artifact_security_analysis import (
    build_job as build_artifact_security_job,
    load_accepted_artifact_security_analysis,
)
from appsec_review.jobs.job_artifact_security_analysis.job import FrameworkIntegrityError
from appsec_review.jobs.job_dependency_intelligence.integration import (
    NativeInputIntegrityError,
    member,
)
from appsec_review.jobs.job_review_data_indexing.job import _unit_statuses
from appsec_review.owasp_workbench import evidence as owasp_evidence
from appsec_review.owasp_workbench.evidence import EvidenceResolver, component_evidence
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
from appsec_review.retrieval.index import INDEX_SCHEMA, load_verified_manifest
from appsec_review.retrieval.model import canonical_json
from appsec_review.retrieval.producer_facts import _Closure, _names
from appsec_review.review.scope import Component, SourceFile
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    flip_current_symlink,
    write_instance_status,
)
from appsec_review.seeding.ledger import SeedIntegrityError, observation_shards
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from appsec_review.storage import shared as shared_storage
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner


ROOT = Path(__file__).resolve().parents[3]


def _artifact_ref(run_root: Path, path: Path) -> dict[str, Any]:
    return {
        "path": path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(path),
        "size_bytes": path.stat().st_size,
    }


def _stage_instance(
    run_root: Path,
    job_id: str,
    attempt_dir: Path,
    *,
    outputs: dict[str, Any],
    fingerprint: str,
    terminal_status: str = "SUCCEEDED",
    gaps: list[Any] | None = None,
) -> str:
    gap_list = list(gaps or [])
    writer = GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=job_id)
    for gap in gap_list:
        writer.write(gap, unit_id="acceptance.publish_handoff")
    writer.close()
    atomic_json(
        attempt_dir / "result.json",
        {"status": terminal_status, "outputs": outputs},
    )
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance=attempt_dir.parent.name,
        attempt_id=attempt_dir.name,
        terminal_status=terminal_status,
        source_fingerprint=fingerprint,
        started_at="2026-12-06T00:00:00Z",
        completed_at="2026-12-06T00:00:01Z",
        duration_ms=1,
        gap_count=writer.gap_count,
        retryable_gap_count=writer.retryable_gap_count,
        retry_required=False,
    )
    flip_current_symlink(attempt_dir.parent, attempt_dir.name)
    pointer = accepted_handoff(run_root, job_id)
    assert pointer is not None
    return pointer.sha256


def _seed_artifact_security_upstreams(tmp_path: Path, fingerprint: str) -> tuple[Path, Path]:
    run_id = "2026-12-06-0001"
    run_root = tmp_path / "runs" / run_id
    target = tmp_path / "target"
    target.mkdir(parents=True, exist_ok=True)

    cat_attempt = run_root / "jobs" / "job_target_catalog" / "default" / "attempt_0001"
    cat_manifest_path = cat_attempt / "out" / "catalog_documents" / "index-manifest.json"
    write_manifest(cat_manifest_path, run_id=run_id, target_snapshot=fingerprint, target_root=target, indexes=[])
    cat_doc_path = cat_attempt / "out" / "catalog_documents" / "accepted-catalog.json"
    atomic_json(
        cat_doc_path,
        {
            "schema": "appsec-review/target-catalog/1",
            "source_fingerprint": fingerprint,
            "target_artifacts": [],
        },
    )
    cat_sha = _stage_instance(
        run_root,
        "job_target_catalog",
        cat_attempt,
        outputs={
            "acceptance.publish_handoff": {
                "artifact": _artifact_ref(run_root, cat_doc_path),
                "index_manifest": _artifact_ref(run_root, cat_manifest_path),
                "gaps": [],
                "terminal_status": "SUCCEEDED",
            }
        },
        fingerprint=fingerprint,
    )

    lang_attempt = run_root / "jobs" / "job_language_build" / "default" / "attempt_0001"
    wasm_path = lang_attempt / "out" / "build_workspaces" / "module.wasm"
    wasm_path.parent.mkdir(parents=True, exist_ok=True)
    wasm_path.write_bytes(b"\0asm\x01\0\0\0")
    artifact = {
        "path": wasm_path.relative_to(run_root).as_posix(),
        "workspace_path": "build/module.wasm",
        "sha256": file_sha256(wasm_path),
        "size_bytes": wasm_path.stat().st_size,
        "kind": "wasm-module",
        "build_unit_id": "unit-wasm",
        "mapping": "exact-workspace-path",
        "mapping_confidence": 1.0,
    }
    lang_manifest_path = lang_attempt / "out" / "language_build_receipts" / "index-manifest.json"
    write_manifest(lang_manifest_path, run_id=run_id, target_snapshot=fingerprint, target_root=target, indexes=[])
    lang_doc_path = lang_attempt / "out" / "language_build_receipts" / "accepted-language-builds.json"
    atomic_json(
        lang_doc_path,
        {
            "schema": "appsec-review/language-build-handoff/2",
            "source_fingerprint": fingerprint,
            "upstream_project_build_handoff_sha256": "c" * 64,
            "receipts": [
                {
                    "build_unit_id": "unit-wasm",
                    "family": "wasm",
                    "fingerprint": "d" * 64,
                    "executor_identity": "fixture",
                    "capture_identity": "fixture",
                    "artifacts": [artifact],
                }
            ],
            "gaps": [],
        },
    )
    lang_sha = _stage_instance(
        run_root,
        "job_language_build",
        lang_attempt,
        outputs={
            "acceptance.publish_handoff": {
                "artifact": _artifact_ref(run_root, lang_doc_path),
                "index_manifest": _artifact_ref(run_root, lang_manifest_path),
                "gaps": [],
                "terminal_status": "SUCCEEDED",
            }
        },
        fingerprint=fingerprint,
    )

    idx_attempt = run_root / "jobs" / "job_artifact_indexing" / "default" / "attempt_0001"
    idx_sqlite = idx_attempt / "out" / "artifact_catalog" / "catalog.sqlite"
    canon = canonical_artifact_identity(
        fingerprint,
        "unit-wasm",
        {**artifact, **scope_fields(artifact)},
    )
    builder = IndexBuilder(
        idx_sqlite,
        name="artifacts",
        fingerprint="b" * 64,
        target_snapshot=fingerprint,
        shard_id="catalog",
    )
    builder.add_entity(
        EntityRecord(
            canon,
            artifact["sha256"],
            "module.wasm",
            "wasm module",
            {**artifact, "canonical_identity": canon.value},
        )
    )
    builder.add_coverage("artifacts", "complete", None)
    idx_sha = builder.build()
    idx_identity = IndexIdentity(
        "artifacts",
        INDEX_SCHEMA,
        idx_sha,
        "b" * 64,
        idx_sqlite.relative_to(run_root).as_posix(),
        {"job": "job_artifact_indexing", "instance": "default"},
        (),
        "catalog",
    )
    idx_manifest_path = idx_attempt / "out" / "artifact_index_summary" / "index-manifest.json"
    write_manifest(
        idx_manifest_path,
        run_id=run_id,
        target_snapshot=fingerprint,
        target_root=target,
        indexes=[idx_identity],
    )
    idx_doc_path = idx_attempt / "out" / "artifact_index_summary" / "accepted-index.json"
    atomic_json(
        idx_doc_path,
        {
            "schema": "appsec-review/artifact-indexing/1",
            "source_fingerprint": fingerprint,
            "target_catalog_handoff_sha256": cat_sha,
            "language_build_handoff_sha256": lang_sha,
            "artifact_shard_count": 1,
            "reused_shard_count": 0,
            "artifact_count": 1,
            "gaps": [],
            "index_manifest": _artifact_ref(run_root, idx_manifest_path),
        },
    )
    _stage_instance(
        run_root,
        "job_artifact_indexing",
        idx_attempt,
        outputs={
            "acceptance.publish_handoff": {
                "artifact": _artifact_ref(run_root, idx_doc_path),
                "index_manifest": _artifact_ref(run_root, idx_manifest_path),
                "gaps": [],
                "terminal_status": "SUCCEEDED",
            }
        },
        fingerprint=fingerprint,
    )
    return run_root, target


def _artifact_security_job_ctx(
    run_root: Path,
    target_root: Path,
    *,
    source_fingerprint: str,
    evidence_target_snapshot: str,
) -> SimpleNamespace:
    config = load_config(ROOT / "appsec-review.toml")
    job_cfg = config.job("job_artifact_security_analysis")
    attempt_root = run_root / "jobs" / "job_artifact_security_analysis" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    releases = {
        "platform": "1",
        "validation": "1",
        **{f"tool-{k}": "1" for k in ("blint", "syft", "grype", "osv-scanner", "spotbugs", "cve-bin-tool")},
    }
    return SimpleNamespace(
        run_id=run_root.name,
        attempt_id="attempt_0001",
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=ROOT,
        target_root=target_root,
        source_fingerprint=source_fingerprint,
        evidence_target_snapshot=evidence_target_snapshot,
        orchestration={"system": "cli"},
        config=SimpleNamespace(job_id="job_artifact_security_analysis", settings=dict(job_cfg.settings)),
        tools=SimpleNamespace(disable_grype=True, enable_cve_bin_tool=False),
        review_policy=ReviewPolicy(releases=ComponentReleases(values=releases)),
        events=SimpleNamespace(write=lambda *_a, **_kw: None),
        record_gap=lambda *_a, **_kw: None,
    )


@pytest.mark.parametrize("evidence_snap_mode", ["concrete", "none"])
def test_artifact_security_target_none_resolves_concrete_target_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    evidence_snap_mode: str,
) -> None:
    if not hasattr(shared_storage, "verify_receipt"):
        def _verify_receipt(root: Path, reference: Mapping[str, Any]) -> dict[str, Any]:
            path = shared_storage.verify_reference(Path(root), reference)
            doc = json.loads(path.read_text(encoding="utf-8"))
            assert isinstance(doc, dict) and doc.get("schema") == shared_storage.RECEIPT_SCHEMA
            shared_storage.verify_reference(Path(root), doc["object"])
            return doc

        monkeypatch.setattr(shared_storage, "verify_receipt", _verify_receipt, raising=False)

    fingerprint = "target-sha256:" + "a" * 64
    run_root, target_root = _seed_artifact_security_upstreams(tmp_path, fingerprint)
    evidence_snap = fingerprint if evidence_snap_mode == "concrete" else "none"
    job_ctx = _artifact_security_job_ctx(
        run_root,
        target_root,
        source_fingerprint="none",
        evidence_target_snapshot=evidence_snap,
    )

    def _scanner(capability: str, _path: Path, _artifact: Mapping[str, Any], _timeout: Any, _limit: Any) -> dict[str, Any]:
        return {
            "stdout": b'{"packages":[]}',
            "stderr": b"",
            "exit_code": 0,
            "observation": {"packages": []},
            "tool_identity": {"scanner": capability, "image": "sha256:" + "e" * 64, "rules": "fixture"},
        }

    job_def = build_artifact_security_job(scanner_runner=_scanner)
    handlers = {u.unit_id: u.handler for u in job_def.units}
    outputs: dict[str, Any] = {}

    def run_unit(unit_id: str) -> Mapping[str, Any]:
        unit_root = job_ctx.attempt_root / unit_id.replace(".", "/")
        unit_root.mkdir(parents=True, exist_ok=True)
        unit = SimpleNamespace(
            unit_id=unit_id,
            unit_root=unit_root,
            job=job_ctx,
            output=outputs.__getitem__,
        )
        owner = SharedArtifacts(
            run_root=run_root,
            attempt_root=job_ctx.attempt_root,
            actor={"run_id": run_root.name, "job_id": "job_artifact_security_analysis", "attempt_id": "attempt_0001"},
            context=job_ctx,
        )
        with publication_scope_for_owner(owner):
            res = handlers[unit_id](unit)
        outputs[unit_id] = res
        return res

    loaded = run_unit("load.accepted_artifacts")
    assert loaded["source_fingerprint"] == fingerprint

    for u in job_def.units:
        if u.unit_id.startswith("analyze."):
            run_unit(u.unit_id)

    indexed = run_unit("index.observations")
    assert indexed["observation_count"] == 3
    manifest_doc, _ = load_verified_manifest(
        run_root,
        run_root / indexed["index_manifest"]["path"],
        indexed["index_manifest"]["sha256"],
    )
    assert manifest_doc["target_snapshot"] == fingerprint

    shard_path = run_root / indexed["index_identity"]["relative_path"]
    with sqlite3.connect(shard_path) as conn:
        meta = dict(conn.execute("SELECT key, value FROM metadata").fetchall())
        obs_ids = [
            row[0]
            for row in conn.execute(
                "SELECT identity FROM entities WHERE kind = ?",
                (EntityKind.TOOL_OBSERVATION.value,),
            ).fetchall()
        ]
    assert meta["target_snapshot"] == fingerprint
    assert obs_ids
    expected_none_prefix = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, "none", {"probe": 1}).value[:12]
    assert all(obs_id != expected_none_prefix for obs_id in obs_ids)

    # Re-running index.observations exercises IndexBuilder.attest_existing() with source_fingerprint == "none".
    reindexed = run_unit("index.observations")
    assert reindexed["index_identity"]["sha256"] == indexed["index_identity"]["sha256"]

    published = run_unit("acceptance.publish_handoff")
    _stage_instance(
        run_root,
        "job_artifact_security_analysis",
        job_ctx.attempt_root,
        outputs={"acceptance.publish_handoff": dict(published)},
        fingerprint="none",
        terminal_status=str(published["terminal_status"]),
    )
    accepted_doc = load_accepted_artifact_security_analysis(run_root)
    assert accepted_doc["source_fingerprint"] == fingerprint


def test_artifact_security_rejects_mismatched_evidence_target_snapshot(tmp_path: Path) -> None:
    fingerprint = "target-sha256:" + "a" * 64
    run_root, target_root = _seed_artifact_security_upstreams(tmp_path, fingerprint)
    job_ctx = _artifact_security_job_ctx(
        run_root,
        target_root,
        source_fingerprint="none",
        evidence_target_snapshot="target-sha256:" + "b" * 64,
    )
    job_def = build_artifact_security_job()
    load_fn = next(u.handler for u in job_def.units if u.unit_id == "load.accepted_artifacts")
    unit = SimpleNamespace(
        unit_id="load.accepted_artifacts",
        unit_root=job_ctx.attempt_root / "load/accepted_artifacts",
        job=job_ctx,
        output={}.__getitem__,
    )
    with pytest.raises(FrameworkIntegrityError, match="artifact-security target snapshot differs from language-build"):
        load_fn(unit)


def test_dependency_intelligence_member_validates_reused_project_build_artifact(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-06-0002"
    proj_attempt = run_root / "jobs" / "job_project_build" / "default" / "attempt_0001"
    cc_path = proj_attempt / "out" / "protected_compile_commands" / "compile_commands.json"
    cc_path.parent.mkdir(parents=True, exist_ok=True)
    cc_path.write_text('[{"directory":"/src","command":"cc -c a.c","file":"a.c"}]\n', encoding="utf-8")
    cc_ref = _artifact_ref(run_root, cc_path)
    _stage_instance(
        run_root,
        "job_project_build",
        proj_attempt,
        outputs={"acceptance.publish_handoff": {"compile_commands": cc_ref, "terminal_status": "SUCCEEDED"}},
        fingerprint="f" * 64,
    )

    language_handoff = {"job_id": "job_language_build", "artifacts": [], "outputs": {}}
    bound = member(language_handoff, cc_ref, run_root=run_root)
    assert bound["path"] == cc_ref["path"]
    assert bound["sha256"] == cc_ref["sha256"]

    # Without run_root or with tampered sha256 or non-language-build job_id, binding must fail.
    with pytest.raises(NativeInputIntegrityError, match="not bound to its accepted handoff"):
        member(language_handoff, cc_ref, run_root=None)
    with pytest.raises(NativeInputIntegrityError, match="not bound to its accepted handoff"):
        member({"job_id": "job_other", "artifacts": []}, cc_ref, run_root=run_root)
    with pytest.raises(NativeInputIntegrityError, match="not bound to its accepted handoff"):
        member(language_handoff, {**cc_ref, "sha256": "0" * 64}, run_root=run_root)


def test_unit_statuses_reads_t5275_layout_multi_instance_and_inventory_classification(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-06-0003"
    ci_attempt = run_root / "jobs" / "job_ci_configuration_analysis" / "default" / "attempt_0001"
    _stage_instance(
        run_root,
        "job_ci_configuration_analysis",
        ci_attempt,
        outputs={"acceptance.publish_handoff": {"terminal_status": "COMPLETED_WITH_GAPS"}},
        fingerprint="1" * 64,
        terminal_status="COMPLETED_WITH_GAPS",
    )
    # T-5275 unit directories live at <attempt>/<task>/<step>/{status,result}.json.
    atomic_json(
        ci_attempt / "analyze_workflows" / "ci_analysis" / "status.json",
        {"unit_id": "ci_analysis.analyze_workflows", "status": "SUCCEEDED"},
    )
    atomic_json(
        ci_attempt / "analyze_workflows" / "ci_analysis" / "result.json",
        {"terminal_status": "NOT_APPLICABLE"},
    )
    atomic_json(
        ci_attempt / "publish_handoff" / "acceptance" / "status.json",
        {"status": "SUCCEEDED"},
    )
    atomic_json(
        ci_attempt / "publish_handoff" / "acceptance" / "result.json",
        {"terminal_status": "COMPLETED_WITH_GAPS"},
    )
    # Excluded directories must be ignored even if status.json exists beneath them.
    atomic_json(ci_attempt / "out" / "ci_trust_findings" / "status.json", {"unit_id": "bad.out", "status": "FAILED"})
    atomic_json(ci_attempt / ".hidden" / "step" / "status.json", {"unit_id": "bad.hidden", "status": "FAILED"})

    ci_handoff = accepted_handoff(run_root, "job_ci_configuration_analysis")
    assert ci_handoff is not None
    ci_units = _unit_statuses(run_root, ci_handoff)
    assert ci_units["ci_analysis.analyze_workflows"] == "NOT_APPLICABLE"
    assert ci_units["acceptance.publish_handoff"] == "COMPLETED_WITH_GAPS"
    assert "bad.out" not in ci_units
    assert "bad.hidden" not in ci_units

    # Multi-instance job where one instance reports COMPLETED_WITH_GAPS without emitting its shard.
    for inst, term in (("cpp", "SUCCEEDED"), ("py", "COMPLETED_WITH_GAPS")):
        att = run_root / "jobs" / "job_codeql_analysis" / inst / "attempt_0001"
        _stage_instance(
            run_root,
            "job_codeql_analysis",
            att,
            outputs={"acceptance.publish_handoff": {"terminal_status": term}},
            fingerprint="1" * 64,
            terminal_status=term,
        )
        atomic_json(att / "codeql" / "scan" / "status.json", {"unit_id": "scan.codeql", "status": "SUCCEEDED"})
        atomic_json(att / "codeql" / "scan" / "result.json", {"terminal_status": term})

    codeql_handoff = accepted_handoff(run_root, "job_codeql_analysis")
    assert codeql_handoff is not None
    codeql_units = _unit_statuses(run_root, codeql_handoff)
    assert "scan.codeql" in codeql_units
    assert any(val == "COMPLETED_WITH_GAPS" for key, val in codeql_units.items() if key.startswith("scan."))

    cls, reason = _status_class(True, list(codeql_units.values()))
    assert cls == "failed"
    assert "COMPLETED_WITH_GAPS" in reason

    ci_analysis_statuses = [s for u, s in ci_units.items() if u.startswith("ci_analysis.")]
    assert bool(ci_analysis_statuses) and all(s == "NOT_APPLICABLE" for s in ci_analysis_statuses)

    inventory = build_inventory(
        InventoryInputs(
            run_root=run_root,
            run_id=run_root.name,
            target_snapshot="1" * 64,
            job_steps={
                "job_ci_configuration_analysis": ("ci_analysis", "acceptance"),
                "job_codeql_analysis": ("scan", "acceptance"),
            },
            handoffs={
                "job_ci_configuration_analysis": ci_handoff,
                "job_codeql_analysis": codeql_handoff,
            },
            unit_statuses={
                "job_ci_configuration_analysis": ci_units,
                "job_codeql_analysis": codeql_units,
            },
        )
    )
    assert inventory["audit"]["status"] == "PASSED"
    assert inventory["audit"]["violations"] == []
    ci_rows = [r for r in inventory["rows"] if r["job_id"] == "job_ci_configuration_analysis"]
    codeql_rows = [r for r in inventory["rows"] if r["job_id"] == "job_codeql_analysis"]
    assert ci_rows and all(r["coverage"]["status_class"] == "skipped" for r in ci_rows)
    assert codeql_rows and all(r["coverage"]["status_class"] == "failed" for r in codeql_rows)


def test_verify_document_issue_ledger_accepts_job_output_and_enforces_integrity(tmp_path: Path) -> None:
    run_id = "2026-12-06-0004"
    run_root = tmp_path / "runs" / run_id
    target = tmp_path / "target"
    target.mkdir(parents=True, exist_ok=True)
    snapshot = "target-sha256:" + "d" * 64

    doc_rel = "docs/architecture.md"
    doc_bytes = b"# Architecture\nAll endpoints require authentication.\n"
    (target / "docs").mkdir(parents=True, exist_ok=True)
    (target / doc_rel).write_bytes(doc_bytes)
    doc_sha = hashlib.sha256(doc_bytes).hexdigest()
    doc_loc = SourceLocation(snapshot, doc_rel, doc_sha, 0, len(doc_bytes), 1, 2, 1, 1, {}, "exact", 1.0)
    doc_id = LogicalIdentity.derive(EntityKind.DOCUMENT_RECORD, snapshot, {"path": doc_rel})

    fp = index_fingerprint(
        name="source",
        target_snapshot=snapshot,
        producer_artifacts=[{"shard": "default"}],
        tool_identity={"job": "job_target_catalog"},
        parser_identity="u/1",
        normalizer_identity="u/1",
        mapping_identity="u/1",
    )
    shard_path = run_root / "data" / "indices" / "source" / "default" / f"{fp}.sqlite"
    builder = IndexBuilder(shard_path, name="source", fingerprint=fp, target_snapshot=snapshot, shard_id="default")
    builder.add_entity(EntityRecord(doc_id, doc_rel, "architecture.md", doc_bytes.decode(), {"path": doc_rel}, doc_loc))
    builder.add_coverage("source:default", "complete", None)
    sha = builder.build()
    shard = IndexIdentity(
        "source",
        INDEX_SCHEMA,
        sha,
        fp,
        shard_path.relative_to(run_root).as_posix(),
        {"job": "job_target_catalog"},
        (),
        "default",
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / "manifest.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=snapshot, target_root=target, indexes=[shard])
    core = RetrievalCore(run_root.parent, run_id, manifest_sha256=file_sha256(manifest_path), manifest_path=manifest_path)

    ledger: dict[str, Any] = {
        "schema": SCHEMA,
        "rule": RULE,
        "run_id": run_id,
        "accepted_manifest_sha256": core.manifest_sha256,
        "review_package_manifest_sha256": "e" * 64,
        "target_snapshot": snapshot,
        "candidates": [],
        "findings": [],
        "scoring_inputs": [],
        "counts": {"candidates": 0, "supported": 0, "unmapped": 0, "ambiguous": 0},
    }
    ledger["content_sha256"] = hashlib.sha256(canonical_json(ledger)).hexdigest()
    job_ledger_path = (
        run_root
        / "jobs"
        / "job_document_issue_analysis"
        / "default"
        / "attempt_0001"
        / "out"
        / "document_issue_ledger"
        / "ledger.json"
    )
    # job_document_issue_analysis writes canonical_json(ledger) without trailing newline via immutable_bytes.
    atomic_bytes(job_ledger_path, canonical_json(ledger))
    verified = verify_document_issue_ledger(core, job_ledger_path)
    assert verified["content_sha256"] == ledger["content_sha256"]
    assert verified["run_id"] == run_id

    other_job_path = run_root / "jobs" / "job_other" / "default" / "attempt_0001" / "out" / "ledger.json"
    atomic_bytes(other_job_path, canonical_json(ledger))
    with pytest.raises(ValueError, match="document issue ledger escapes its run"):
        verify_document_issue_ledger(core, other_job_path)

    non_canonical = (
        run_root
        / "jobs"
        / "job_document_issue_analysis"
        / "default"
        / "attempt_0001"
        / "out"
        / "document_issue_ledger"
        / "pretty.json"
    )
    non_canonical.write_text(json.dumps(ledger, indent=2, sort_keys=True), encoding="utf-8")
    with pytest.raises(ValueError, match="document issue ledger byte integrity mismatch"):
        verify_document_issue_ledger(core, non_canonical)

    tampered = deepcopy(ledger)
    tampered.pop("content_sha256", None)
    tampered["findings"] = [{"id": "unreviewed"}]
    tampered["content_sha256"] = hashlib.sha256(canonical_json(tampered)).hexdigest()
    tampered_path = (
        run_root
        / "jobs"
        / "job_document_issue_analysis"
        / "default"
        / "attempt_0001"
        / "out"
        / "document_issue_ledger"
        / "tampered.json"
    )
    atomic_bytes(tampered_path, canonical_json(tampered))
    with pytest.raises(ValueError, match="unreviewed document issues cannot be published as findings"):
        verify_document_issue_ledger(core, tampered_path)


def test_owasp_evidence_clamps_treesitter_trailing_newline_end_line(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snapshot = "target-sha256:" + "5" * 64
    run_id = "2026-12-06-0005"
    run_root = tmp_path / "runs" / run_id
    target = tmp_path / "target"
    target.mkdir(parents=True, exist_ok=True)
    raw = b"def lookup(cursor, name):\n    return cursor.execute('SELECT id FROM users WHERE name = ?', (name,))\n"
    assert len(raw.splitlines()) == 2
    (target / "app.py").write_bytes(raw)
    file_sha = hashlib.sha256(raw).hexdigest()
    src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": "app.py", "sha": file_sha})
    sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, snapshot, {"path": "app.py", "name": "lookup"})
    comp_id = LogicalIdentity.derive(EntityKind.COMPONENT, snapshot, {"component_id": "api"})

    def build_case(sub_root: Path, *, end_column: int) -> tuple[EvidenceResolver, list[SourceFile]]:
        case_run = sub_root / "runs" / run_id
        shards_out: list[IndexIdentity] = []

        def make_shard(name: str, job_id: str, entities: list[EntityRecord]) -> None:
            fp = index_fingerprint(
                name=name,
                target_snapshot=snapshot,
                producer_artifacts=[{"shard": "default", "end_col": end_column}],
                tool_identity={"job": job_id},
                parser_identity="u/1",
                normalizer_identity="u/1",
                mapping_identity="u/1",
            )
            s_path = case_run / "data" / "indices" / name / "default" / f"{fp}.sqlite"
            b = IndexBuilder(s_path, name=name, fingerprint=fp, target_snapshot=snapshot, shard_id="default")
            for ent in entities:
                b.add_entity(ent)
            b.add_coverage(f"{name}:default", "complete", None)
            s_sha = b.build()
            shards_out.append(
                IndexIdentity(
                    name,
                    INDEX_SCHEMA,
                    s_sha,
                    fp,
                    s_path.relative_to(case_run).as_posix(),
                    {"job": job_id},
                    (),
                    "default",
                )
            )

        src_loc = SourceLocation(snapshot, "app.py", file_sha, 0, len(raw), 1, 2, 1, 1, {}, "exact", 1.0)
        ts_loc = SourceLocation(
            snapshot,
            "app.py",
            file_sha,
            0,
            len(raw),
            1,
            3,
            1,
            end_column,
            {},
            "tree-sitter-byte-and-point-exact",
            1.0,
        )
        make_shard(
            "source",
            "job_target_catalog",
            [EntityRecord(src_id, "app.py", "app.py", raw.decode(), {"language": "Python"}, src_loc)],
        )
        make_shard(
            "analysis",
            "job_tree_sitter_ast",
            [EntityRecord(sym_id, "lookup", "lookup", "def lookup", {"name": "lookup"}, ts_loc)],
        )
        make_shard(
            "components",
            "job_target_catalog",
            [EntityRecord(comp_id, "api", "api", "api", {"root": ".", "component_id": "api"})],
        )
        m_path = case_run / "data" / "indices" / "manifests" / "manifest.json"
        write_manifest(m_path, run_id=run_id, target_snapshot=snapshot, target_root=target, indexes=shards_out)
        m_sha = file_sha256(m_path)
        core = RetrievalCore(case_run.parent, run_id, manifest_sha256=m_sha, manifest_path=m_path)

        rows = [
            {
                "identity": src_id.value,
                "kind": "source_file",
                "index": "source",
                "shard_id": "default",
                "payload": {"language": "Python"},
                "location": {
                    "path": "app.py",
                    "file_sha256": file_sha,
                    "start_byte": 0,
                    "end_byte": len(raw),
                    "start_line": 1,
                    "end_line": 2,
                    "start_column": 1,
                    "end_column": 1,
                    "mapping_method": "exact",
                    "producer_location": {},
                },
            },
            {
                "identity": sym_id.value,
                "kind": "sink_site",  # a plain symbol is no hint for a subject
                "index": "analysis",
                "shard_id": "default",
                "payload": {"name": "lookup"},
                "location": {
                    "path": "app.py",
                    "file_sha256": file_sha,
                    "start_byte": 0,
                    "end_byte": len(raw),
                    "start_line": 1,
                    "end_line": 3,
                    "start_column": 1,
                    "end_column": end_column,
                    "mapping_method": "tree-sitter-byte-and-point-exact",
                    "producer_location": {},
                },
            },
            {
                "identity": comp_id.value,
                "kind": "component",
                "index": "components",
                "shard_id": "default",
                "payload": {"root": ".", "component_id": "api"},
                "location": None,
            },
        ]

        def iter_entities(selected_shards: Any, *, kinds: tuple[str, ...] = (), limit: int = 1000):
            allowed = {(s["name"], str(s.get("shard_id", "default"))) for s in selected_shards}
            matched = [
                deepcopy(r)
                for r in rows
                if (r["index"], r["shard_id"]) in allowed and (not kinds or r["kind"] in kinds)
            ]
            matched.sort(key=lambda r: (r["index"], r["shard_id"], r["identity"]))
            return iter(matched[:limit])

        files = [SourceFile("app.py", src_id.value, "Python")]
        scope = SimpleNamespace(
            run_id=run_id,
            run_root=case_run,
            manifest_sha256=m_sha,
            view_identity=core.view_identity,
            target_snapshot=snapshot,
            components=(Component("api", ".", comp_id.value),),
            build_units=(),
            shards=tuple(core.manifest["indexes"]),
            source_files=tuple(files),
            store=SimpleNamespace(entities=iter_entities),
            verify=lambda: None,
            manifest_path=m_path,
        )
        return EvidenceResolver(core, scope), files

    monkeypatch.setattr(owasp_evidence, "read_source_bytes", lambda *_a, **_kw: raw)
    settings = OwaspSettings(True, AssessmentMode.ASSESSMENT, "reviewer", 60, 120, 8, 10, 4, 8)

    resolver, files = build_case(run_root.parent.parent / "ok", end_column=1)
    materialized = resolver.materialize(sym_id.value, component_id="api")
    assert materialized["reference"]["locator"]["lines"] == [1, 2]

    items, gaps = component_evidence(resolver, "api", files, settings)
    assert not gaps
    assert len(items) >= 1
    src_items = [it for it in items if it["reference"]["source_identity"] == src_id.value]
    assert len(src_items) == 1
    assert src_items[0]["reference"]["locator"]["lines"] == [1, 2]

    # A non-column-1 out-of-range end_line is still refused, as a counted gap rather than a failed job.
    bad_resolver, bad_files = build_case(run_root.parent.parent / "bad", end_column=2)
    items, gaps = component_evidence(bad_resolver, "api", bad_files, settings)
    assert all(it["reference"]["locator"]["lines"][1] <= 2 for it in items)
    assert any("ends after its verified source; 1 location omitted" in gap for gap in gaps)


def test_seeding_ledger_deduplicates_identical_shards_preferring_concrete_attempt_path(tmp_path: Path) -> None:
    run_id = "2026-12-06-0006"
    run_root = tmp_path / "runs" / run_id
    target = tmp_path / "target"
    target.mkdir(parents=True, exist_ok=True)
    snapshot = "target-sha256:" + "6" * 64

    attempt_dir = run_root / "jobs" / "job_evidence_collection" / "default" / "attempt_0001"
    obs_path = attempt_dir / "out" / "observations" / "obs.sqlite"
    builder = IndexBuilder(
        obs_path,
        name="observations",
        fingerprint="7" * 64,
        target_snapshot=snapshot,
        shard_id="evidence",
    )
    builder.add_coverage("observations:evidence", "complete", None)
    obs_sha = builder.build()
    os.symlink("attempt_0001", attempt_dir.parent / "current")

    concrete_rel = obs_path.relative_to(run_root).as_posix()
    current_rel = "jobs/job_evidence_collection/default/current/out/observations/obs.sqlite"

    m_current = run_root / "data" / "indices" / "manifests" / "m-current.json"
    write_manifest(
        m_current,
        run_id=run_id,
        target_snapshot=snapshot,
        target_root=target,
        indexes=[
            IndexIdentity(
                "observations",
                INDEX_SCHEMA,
                obs_sha,
                "7" * 64,
                current_rel,
                {"job": "job_evidence_collection"},
                (),
                "evidence",
            )
        ],
    )
    m_attempt = run_root / "data" / "indices" / "manifests" / "m-attempt.json"
    write_manifest(
        m_attempt,
        run_id=run_id,
        target_snapshot=snapshot,
        target_root=target,
        indexes=[
            IndexIdentity(
                "observations",
                INDEX_SCHEMA,
                obs_sha,
                "7" * 64,
                concrete_rel,
                {"job": "job_evidence_collection"},
                ("partial-gap",),
                "evidence",
            )
        ],
    )

    ref_current = _artifact_ref(run_root, m_current)
    ref_attempt = _artifact_ref(run_root, m_attempt)

    for order in ([ref_current, ref_attempt], [ref_attempt, ref_current]):
        shards = observation_shards(run_root, order)
        assert len(shards) == 1
        assert shards[0]["relative_path"] == concrete_rel
        assert shards[0]["sha256"] == obs_sha

    # Conflicting sha256 for the same (name, shard_id) must still raise SeedIntegrityError.
    other_obs_path = attempt_dir / "out" / "observations" / "obs-conflict.sqlite"
    other_builder = IndexBuilder(
        other_obs_path,
        name="observations",
        fingerprint="8" * 64,
        target_snapshot=snapshot,
        shard_id="evidence",
    )
    other_builder.add_coverage("observations:evidence", "partial", "diff")
    other_sha = other_builder.build()
    m_conflict = run_root / "data" / "indices" / "manifests" / "m-conflict.json"
    write_manifest(
        m_conflict,
        run_id=run_id,
        target_snapshot=snapshot,
        target_root=target,
        indexes=[
            IndexIdentity(
                "observations",
                INDEX_SCHEMA,
                other_sha,
                "8" * 64,
                other_obs_path.relative_to(run_root).as_posix(),
                {"job": "job_evidence_collection"},
                (),
                "evidence",
            )
        ],
    )
    with pytest.raises(SeedIntegrityError, match="seed shard identity conflicts across supplied inputs"):
        observation_shards(run_root, [ref_attempt, _artifact_ref(run_root, m_conflict)])


def test_producer_facts_extracts_itanium_cpp_mangled_identifiers() -> None:
    prefixed = ("f" * 64) + ":_ZN3app6Server12handle_photoERK7Request"
    extracted = _names(prefixed)
    assert "_ZN3app6Server12handle_photoERK7Request" in extracted
    assert "app::Server::handle_photo" in extracted
    assert "handle_photo" in extracted

    assert "handle_photo" in _names("_Z12handle_photoPKcm")
    assert "parse_header" in _names("_ZL12parse_headerPKcm")
    assert "handle_photo" in _names("_ZNK3app6Server12handle_photoEv")
    assert {"app::Parser::parse", "parse"}.issubset(set(_names("_ZN3app6Parser5parseIiEEbT_")))
    assert "Server" in _names("_ZN3app6ServerC1Ev")
    assert "~Server" in _names("_ZN3app6ServerD1Ev")

    closure = _Closure(
        [
            {
                "identity": "sym-1",
                "depth": 0,
                "name": prefixed,
                "names": _names(prefixed),
                "path": "src/server.cpp",
                "start_line": 10,
                "end_line": 25,
            }
        ]
    )
    # Matches Joern unmangled method name in the same file and LLVM IR mangled symbol without path.
    matched_cpg = closure.match({}, None, names=["handle_photo"], path="src/server.cpp")
    assert matched_cpg is not None and matched_cpg["identity"] == "sym-1"
    matched_ir = closure.match({}, None, names=["_ZN3app6Server12handle_photoERK7Request"])
    assert matched_ir is not None and matched_ir["identity"] == "sym-1"
    # Rejects same bare method name in a different file.
    assert closure.match({}, None, names=["handle_photo"], path="src/other.cpp") is None


def test_inventory_compile_glob_matches_root_and_nested_sqlite() -> None:
    from appsec_review.indexing.inventory import compile_glob

    rx = compile_glob("**/*.sqlite")
    assert rx.fullmatch("threat-model-stride-0123456789abcdef.sqlite") is not None
    assert rx.fullmatch("default/abc.sqlite") is not None
    assert rx.fullmatch("nested/sub/abc.sqlite") is not None
    assert rx.fullmatch("abc.json") is None
