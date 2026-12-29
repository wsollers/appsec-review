"""Focused unit regressions for post-gather validation-snapshot consumers and parent re-execution."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pickle
from pathlib import Path
import stat
from types import SimpleNamespace
import typing

import pytest

from appsec_review.indexing.products_base import Row
from appsec_review.jobs.job_openvex_export import contracts as ovx_contracts
from appsec_review.jobs.job_openvex_export import inputs as ovx_inputs
from appsec_review.jobs.job_openvex_export.settings import OpenVexExportSettings
from appsec_review.review import behavior as review_behavior
from appsec_review.review_packages import _build_document_subject_resolver
from appsec_review.runtime.repair import CODE_SERVER_INFO_TAG, code_server_worker_status
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.validation import validation_scope
from appsec_review.storage.validation_snapshot import FileValidationRecord, ValidationSnapshot


def _load_reexecute_module():
    repo_root = Path(__file__).resolve().parents[2]
    path = repo_root / "deploy/dagster/bin/reexecute_run.py"
    spec = importlib.util.spec_from_file_location("_test_reexecute_run", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _file_record(rel_path: str, domain: str, path: Path, sha256: str) -> FileValidationRecord:
    st = path.lstat()
    return FileValidationRecord(
        path=rel_path,
        domain=domain,
        resolved_rel_path=rel_path,
        sha256=sha256,
        size_bytes=st.st_size,
        mtime_ns=st.st_mtime_ns,
        ctime_ns=st.st_ctime_ns,
        dev=st.st_dev,
        ino=st.st_ino,
        mode=stat.S_IMODE(st.st_mode),
    )


def test_review_packages_document_resolver_with_active_validation_snapshot(tmp_path: Path) -> None:
    target_root = tmp_path / "target"
    run_root = tmp_path / "run"
    target_root.mkdir()
    run_root.mkdir()
    src_path = target_root / "src" / "server.py"
    src_path.parent.mkdir()
    content = b'@app.get("/health")\ndef health():\n    return {"ok": True}\n'
    src_path.write_bytes(content)
    src_sha = hashlib.sha256(content).hexdigest()

    snap = ValidationSnapshot(
        run_id="2026-12-13-0002",
        run_root=run_root,
        target_root=target_root,
        target_snapshot="a" * 64,
        resolved_config_sha256="b" * 64,
        swift_enabled=False,
        gather_job_id="job_review_data_indexing",
        snapshot_sha256="c" * 64,
        files={},
        target_files={"src/server.py": _file_record("src/server.py", "target", src_path, src_sha)},
        shards={},
        manifests={},
        handoffs={},
    )
    src_row = Row(
        index="source",
        shard_id="default",
        shard_sha256="a" * 64,
        identity="src:server:1",
        kind="source_file",
        native_id="src/server.py",
        name="server.py",
        payload={"language": "python"},
        location={"path": "src/server.py", "file_sha256": src_sha, "line": 1, "end_line": 3},
    )
    doc_row = SimpleNamespace(identity="doc:route:health")

    def fake_select(name: str, **_kwargs):
        return ["shard0"] if name == "source" else []

    def fake_entities(shards, kinds=()):
        if shards and "source_file" in kinds:
            return [src_row]
        return []

    fake_view = SimpleNamespace(select=fake_select, entities=fake_entities)
    fake_core = SimpleNamespace(
        target_root=target_root.resolve(),
        _validation_snapshot=snap,
    )
    resolve_subject = _build_document_subject_resolver(fake_core, fake_view, {})
    comp_id, matched_rows, gap = resolve_subject(doc_row, {"subject_type": "route", "key": "GET /health"})
    assert gap is None
    assert comp_id == "component:0001"
    assert [r.identity for r in matched_rows] == ["src:server:1"]


def test_openvex_bounded_reader_validation_snapshot_raises_export_error(tmp_path: Path) -> None:
    run_root = tmp_path / "run-ovx"
    target_root = tmp_path / "target"
    (run_root / "data").mkdir(parents=True)
    target_root.mkdir()
    good = b'{"ok": true}\n'
    good_sha = hashlib.sha256(good).hexdigest()
    item_path = run_root / "data" / "input.json"
    item_path.write_bytes(good)

    snap = ValidationSnapshot(
        run_id=run_root.name,
        run_root=run_root,
        target_root=target_root,
        target_snapshot="a" * 64,
        resolved_config_sha256="b" * 64,
        swift_enabled=False,
        gather_job_id="job_review_data_indexing",
        snapshot_sha256="c" * 64,
        files={"data/input.json": _file_record("data/input.json", "run", item_path, good_sha)},
        target_files={},
        shards={},
        manifests={},
        handoffs={},
    )
    settings = OpenVexExportSettings(enabled=True, timeout_seconds=60)
    with validation_scope(run_root, snapshot=snap):
        reader = ovx_inputs.BoundedInputReader(run_root, settings)
        assert reader.json(ovx_contracts.ArtifactRef("data/input.json", good_sha)) == {"ok": True}

        with pytest.raises(ovx_contracts.ExportError) as exc_tamper:
            ovx_inputs.BoundedInputReader(run_root, settings).verify(
                ovx_contracts.ArtifactRef("data/input.json", "f" * 64)
            )
        assert exc_tamper.value.reason == ovx_contracts.ExportFailureReason.INPUT_TAMPERED

        item_path.unlink()
        with pytest.raises(ovx_contracts.ExportError) as exc_missing:
            ovx_inputs.BoundedInputReader(run_root, settings).verify(
                ovx_contracts.ArtifactRef("data/input.json", good_sha)
            )
        assert exc_missing.value.reason == ovx_contracts.ExportFailureReason.INPUT_MISSING


def test_review_behavior_module_resolves_path_annotation() -> None:
    assert review_behavior.Path is Path
    hints = typing.get_type_hints(review_behavior) if hasattr(review_behavior, "__annotations__") else {}
    assert isinstance(hints, dict)


def test_reexecute_retained_handoff_pins_and_binding_accept_immutable_attempts(tmp_path: Path) -> None:
    reexec = _load_reexecute_module()
    storage_dir = tmp_path / "dagster_storage"
    run_id = "2026-12-13-0002"
    parent_uuid = "50a5c676-3aaa-4e4b-be31-7d4d2cc0c958"
    run_root = tmp_path / "runs" / run_id
    config_dir = run_root / "data" / "configuration"
    config_dir.mkdir(parents=True)

    resolved_bytes = canonical_json({"profile": "copilot-prod-opus-5.5"})
    resolved_sha = hashlib.sha256(resolved_bytes).hexdigest()
    (config_dir / "resolved.json").write_bytes(resolved_bytes)
    source_toml = b'[runtime]\nruns_dir = "runs"\n'
    source_sha = hashlib.sha256(source_toml).hexdigest()
    (config_dir / "appsec-review.toml").write_bytes(source_toml)
    atomic_json(
        config_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/3",
            "resolved_sha256": resolved_sha,
            "source_sha256": source_sha,
            "source_layers": [],
        },
    )

    attempt_dir = run_root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001"
    (attempt_dir / "out").mkdir(parents=True)
    atomic_json(
        attempt_dir / "status.json",
        {
            "schema": "appsec-review/instance-status/1",
            "run_id": run_id,
            "job_id": "job_review_data_indexing",
            "instance_id": "default",
            "attempt_id": "attempt_0001",
            "terminal_status": "COMPLETED_WITH_GAPS",
            "resolved_config_sha256": resolved_sha,
            "source_fingerprint": "b" * 64,
        },
    )
    atomic_json(
        attempt_dir / "claim.json",
        {
            "run_id": run_id,
            "job_id": "job_review_data_indexing",
            "attempt_id": "attempt_0001",
            "resolved_config_sha256": resolved_sha,
            "implementation": {"release": {"sha256": "c" * 64}},
        },
    )
    os.symlink("attempt_0001", attempt_dir.parent / "current")

    step_out = storage_dir / parent_uuid / "review_data_indexing__finalize" / "result"
    step_out.parent.mkdir(parents=True)
    payload = pickle.dumps(
        {
            "run_id": run_id,
            "completed_attempts": {"job_review_data_indexing": "attempt_0001"},
            "completion_status": "COMPLETED_WITH_GAPS",
        }
    )
    step_out.write_bytes(payload)

    fake_instance = SimpleNamespace(storage_directory=lambda: str(storage_dir))
    outputs = [
        {
            "run_id": parent_uuid,
            "step_key": "review_data_indexing__finalize",
            "output_name": "result",
            "sha256": file_sha256(step_out),
            "size_bytes": len(payload),
        }
    ]
    pins = reexec.retained_handoff_pins(fake_instance, outputs, run_root)
    assert pins == {"job_review_data_indexing": "attempt_0001"}

    binding = reexec.current_run_binding(run_root, pins)
    assert binding["base_resolved_config_sha256"] == resolved_sha
    assert binding["retained_release_sha256s"] == ["c" * 64]
    assert binding["target_fingerprint"] == "b" * 64

    (attempt_dir.parent / "current").unlink()
    with pytest.raises(ValueError, match="no sealed current publication"):
        reexec.retained_handoff_pins(fake_instance, outputs, run_root)


def test_code_server_worker_status_uses_proxy_can_cancel_fallback() -> None:
    from dagster._grpc.types import CanCancelExecutionResult
    from dagster._serdes import serialize_value

    class ProxyClient:
        def __init__(self, can_cancel: bool) -> None:
            self._can_cancel = can_cancel

        def get_current_runs(self) -> str:
            raise RuntimeError("UNIMPLEMENTED: code-server proxy")

        def can_cancel_execution(self, request) -> str:
            assert request.run_id == "run-123"
            return serialize_value(CanCancelExecutionResult(can_cancel=self._can_cancel))

    run = SimpleNamespace(
        run_id="run-123",
        tags={CODE_SERVER_INFO_TAG: json.dumps({"host": "code-location", "port": 4000})},
    )
    assert code_server_worker_status(run, client_factory=lambda: ProxyClient(False)) == "NOT_FOUND"
    assert code_server_worker_status(run, client_factory=lambda: ProxyClient(True)) == "RUNNING"



def test_reexecute_run_all_appsec_review_imports_resolve() -> None:
    import ast
    src = (Path(__file__).resolve().parents[2] / "deploy" / "dagster" / "bin" / "reexecute_run.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("appsec_review"):
            mod = __import__(node.module, fromlist=[alias.name for alias in node.names])
            for alias in node.names:
                assert hasattr(mod, alias.name), f"missing {node.module}.{alias.name} at line {node.lineno}"



def test_scoped_source_repair_with_real_app_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from appsec_review.config import load_config
    from appsec_review.orchestration.topology import enabled_wave1_dependencies
    from appsec_review.runtime import job_is_enabled
    from appsec_review.runtime.registry import builtin_registry
    from appsec_review.runtime.repair import transitive_descendants

    repo_root = Path(__file__).resolve().parents[2]
    cfg = load_config(repo_root / "appsec-review.toml")
    reg = builtin_registry()
    all_ids = set(reg.job_ids())
    deps = enabled_wave1_dependencies({j for j in all_ids if job_is_enabled(cfg, j)}, all_ids)
    assert deps is not None

    target_dir = tmp_path / "target"
    target_dir.mkdir()
    (target_dir / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    monkeypatch.setattr("appsec_review.runtime.launch.configured_target", lambda *_a, **_k: target_dir)

    run_root = tmp_path / "2026-12-13-0002"
    desc = set(transitive_descendants("job_review_package_assembly", deps))
    retained_handoffs: dict[str, str] = {}
    for job_id in deps:
        if job_id in desc:
            continue
        attempt = run_root / "jobs" / job_id / "default" / "attempt_0001"
        attempt.mkdir(parents=True)
        (attempt / "status.json").write_text(json.dumps({"schema": "appsec-review/instance-status/1", "terminal_status": "SUCCEEDED"}), encoding="utf-8")
        (run_root / "jobs" / job_id / "default" / "current").symlink_to("attempt_0001")
        retained_handoffs[job_id] = "attempt_0001"

    all_steps = {f"{j.removeprefix('job_')}__begin" for j in deps}
    selected = sorted(f"{j.removeprefix('job_')}__begin" for j in desc)
    binding = {
        "base_resolved_config_sha256": cfg.resolved_sha256,
        "retained_config_sha256s": [cfg.resolved_sha256],
        "retained_release_sha256s": ["1" * 64],
        "target_fingerprint": "none",
    }
    repair, active_deps, resolved_target = _load_reexecute_module().scoped_source_repair(
        cfg,
        run_root,
        ["job_review_package_assembly"],
        selected,
        all_steps,
        {"sha256": "2" * 64},
        binding,
        retained_handoffs,
    )
    assert resolved_target == target_dir
    assert len(active_deps) == 46
    assert repair is not None
    assert len(repair["decisions"]) == 12
    assert repair["decisions"][0] == {"job_id": "job_review_package_assembly", "decision": "REEXECUTE"}


def _make_220kb_control_assessment(*, source_id: str, path: str, file_sha: str, pub_sha: str) -> dict:
    resolved_ref = {
        "source_identity": source_id,
        "entity_kind": "source_file",
        "resolved": True,
        "publication": {"path": "jobs/job_source_ingest/default/attempt_0001/out/source.sqlite", "sha256": pub_sha},
        "locator": {
            "kind": "source",
            "path": path,
            "lines": [1, 4],
            "file_sha256": file_sha,
            "excerpt": "int sample_entry(int x) {\n    return x + 1;\n}\n" * 6,
        },
    }
    obligations = []
    for idx in range(9):
        ob_id = f"ASVS:5.0.0:V16.2.1:{'coverage' if idx == 8 else f'ob{idx}'}"
        spec = {
            "obligation_id": ob_id,
            "rule_version": "1",
            "control_identity": "ASVS:5.0.0:V16.2.1",
            "component_id": "component:0001",
            "subject_id": f"subject:{idx:04d}",
            "subject_scope": "component",
            "scope": "Verify structured security logging obligations across authentication boundaries.",
            "invariant": "Authentication and authorization failures emit tamper-evident structured records.",
            "supported": idx < 8,
            "material": True,
            "evidence_mode": "source",
            "required_categories": ["logging"],
            "required_outcome": "satisfied",
            "omitted_subject_count": 42 if idx == 8 else 0,
            "procedure": "STEP-BY-STEP STATIC PROCEDURE TEMPLATE " * 70,
            "subject": {"declarations": ["decl_" + str(j) for j in range(60)], "notes": "S" * 900},
            "static_limits": "STATIC LIMITATION BOILERPLATE " * 30,
            "criteria": "ACCEPTANCE CRITERIA TEMPLATE " * 25,
            "prerequisites": "PREREQUISITE CHECKS " * 15,
            "reason": ("COVERAGE SUBJECT ROLLUP " * 200) if idx == 8 else " bounded check ",
        }
        is_adverse = idx == 0
        outcome = "not_satisfied" if is_adverse else "cannot_verify"
        cites = [resolved_ref] if is_adverse else []
        checks = [{"index": 0, "status": "verified", "detail": "C" * 2000}, {"index": 1, "status": "verified", "detail": "D" * 2000}]
        obligations.append(
            {
                "obligation": spec,
                "outcome": outcome,
                "final_outcome": outcome,
                "disposition": "independently_assessed" if is_adverse else ("pending" if idx == 8 else "unresolved"),
                "rationale": ("Adverse control finding rationale: " + ("R" * 600)) if is_adverse else ("Cannot verify: " + ("U" * 450)),
                "supporting": [],
                "contradictory": cites,
                "citation_checks": checks,
                "limitations": [f"ob-{idx}-lim-{j}: " + ("L" * 180) for j in range(4)],
                "gaps": [("COVERAGE GAP ROLLUP " * 240)] if idx == 8 else [],
                "assumptions": [f"assumption-{idx}: " + ("A" * 120)],
                "evidence_requests": [("REQUESTED SUBJECTS " * 240)] if idx == 8 else [],
                "independent_assessment": {
                    "obligation": dict(spec),
                    "outcome": outcome,
                    "rationale": "Independent reviewer concurs: " + ("I" * 550),
                    "supporting": [],
                    "contradictory": cites,
                    "citation_checks": list(checks),
                    "limitations": [f"ind-{idx}-lim-{j}: " + ("M" * 160) for j in range(3)],
                    "gaps": [],
                },
            }
        )

    return {
        "assessment_mode": "assessment",
        "control_identity": "ASVS:5.0.0:V16.2.1",
        "component_id": "component:0001",
        "applicability": "applicable",
        "control_status": "not_satisfied",
        "verification_status": "independently_assessed",
        "lead_eligible": True,
        "production_eligible": True,
        "provisional": True,
        "verified_gap": True,
        "unresolved_evidence": 0,
        "evidence_truncated": False,
        "rule_cwe": ["CWE-778"],
        "message": "Security logging control ASVS:5.0.0:V16.2.1 is not satisfied on component:0001.",
        "evidence": [resolved_ref],
        "obligations": obligations,
        "observations": [
            {
                "observation_id": "obs:v16.2.1:0",
                "obligation_id": "ASVS:5.0.0:V16.2.1:ob0",
                "kind": "missing_control",
                "severity": "low",
                "mechanism": "Authentication failure handler returns without emitting structured audit record. " + ("X" * 240),
                "evidence": [resolved_ref],
            }
        ],
        "disagreements": [
            {
                "obligation_id": "ASVS:5.0.0:V16.2.1:ob0",
                "worker_outcome": "not_satisfied",
                "reviewer_outcome": "not_satisfied",
                "reviewer_rationale": "Severity/scope nuance noted while confirming control gap. " + ("Y" * 300),
            }
        ],
        "limitations": [f"limitation-{i:03d}: " + ("Z" * 130) for i in range(210)],
        "gaps": ["G1: " + ("Q" * 4800), "G2: secondary static coverage note", "G3: runtime sink config external"],
        "accepted_upstream_manifest": {"path": "data/indices/index-manifest.json", "sha256": "1" * 64},
        "workbench_reference": {
            "manifest_path": "jobs/job_owasp_control_assessment/default/attempt_0001/out/manifest.json",
            "manifest_sha256": "2" * 64,
            "shard_id": "shard-0000",
            "path": "jobs/job_owasp_control_assessment/default/attempt_0001/out/shard-0000.json",
            "sha256": "3" * 64,
            "row_id": "a" * 64,
        },
    }


def test_compact_control_assessment_tiers_preserve_schema_and_shrink_220kb_row() -> None:
    import jsonschema
    from appsec_review.review.packages import MAX_CONTROL_ASSESSMENT_TIER, compact_control_assessment

    repo_root = Path(__file__).resolve().parents[2]
    pkg_schema = json.loads((repo_root / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8"))
    ca_subschema = {
        "$schema": pkg_schema["$schema"],
        "$defs": pkg_schema["$defs"],
        "$ref": "#/$defs/inference_control_assessment",
    }
    validator = jsonschema.Draft202012Validator(ca_subschema)

    raw = _make_220kb_control_assessment(
        source_id="asr:source_file:" + ("b" * 64),
        path="src/app.py",
        file_sha="c" * 64,
        pub_sha="d" * 64,
    )
    sizes = []
    for tier in range(0, MAX_CONTROL_ASSESSMENT_TIER + 1):
        compacted = compact_control_assessment(raw, tier)
        validator.validate(compacted)
        encoded = canonical_json(compacted)
        sizes.append(len(encoded))
        assert compacted["workbench_reference"] == raw["workbench_reference"]
        assert compacted["accepted_upstream_manifest"] == raw["accepted_upstream_manifest"]
        assert "<truncated>" not in encoded.decode("utf-8")

    assert sizes[0] > 215_000
    assert compact_control_assessment(raw, 0) == raw
    assert sizes[1] < 32_768
    assert len(compact_control_assessment(raw, 1)["obligations"]) == 9
    assert sizes[2] < 12_000
    assert len(compact_control_assessment(raw, 2)["obligations"]) == 1
    assert sizes[3] < 8_192
    assert sizes[4] < 2_500
    assert sizes[0] > sizes[1] > sizes[2] > sizes[3] > sizes[4]


def test_oversized_owasp_control_lead_assembles_and_views_within_byte_caps(tmp_path: Path) -> None:
    from dataclasses import replace
    import jsonschema
    from appsec_review.retrieval.core import RetrievalCore
    from appsec_review.review.lead_families import Lead, LeadCollection, collect_leads
    from appsec_review.review.package_view import ViewLimits, build_view
    from appsec_review.review.packages import (
        PackageSettings,
        assemble_packages,
    )
    from appsec_review.review.scope import accept_manifest
    from tests.fixtures.inference_review.builder import FEEDS, build_accepted_index_set

    repo_root = Path(__file__).resolve().parents[2]
    pkg_raw_schema = json.loads((repo_root / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8"))
    pkg_validators = {
        "finding_lead": jsonschema.Draft202012Validator(
            {"$schema": pkg_raw_schema["$schema"], "$defs": pkg_raw_schema["$defs"], "$ref": "#/$defs/inference_finding_lead"}
        ),
        "hunt": jsonschema.Draft202012Validator(
            {"$schema": pkg_raw_schema["$schema"], "$defs": pkg_raw_schema["$defs"], "$ref": "#/$defs/inference_hunt"}
        ),
    }

    fixture = build_accepted_index_set(
        tmp_path,
        omit_feeds=FEEDS,
        stale_feeds=(),
        publish_v1_packages=False,
        omit=("codeql", "osv", "ci", "priority", "history", "dependency_advisories", "reference_intelligence"),
    )
    scope = accept_manifest(fixture.run_root)
    core = RetrievalCore(fixture.runs_dir, fixture.run_id)
    base_collection = collect_leads(scope)

    from appsec_review.owasp_workbench.evidence import EvidenceResolver

    src_id = fixture.ids["svc/api/handler.py"]
    comp_id = scope.components[0].component_id
    bu_id = scope.build_units[0].build_unit_id if scope.build_units else None
    ref = EvidenceResolver(core, scope).materialize(src_id, component_id=comp_id)["reference"]
    src_path = ref["locator"]["path"]
    src_file_sha = ref["content_sha256"]
    src_shard_sha = ref["publication"]["sha256"]

    big_ca = _make_220kb_control_assessment(
        source_id=src_id,
        path=src_path,
        file_sha=src_file_sha,
        pub_sha=src_shard_sha,
    )
    big_ca["evidence"] = [{**ref, "resolved": True}]
    assert len(canonical_json(big_ca)) > 215_000

    owasp_obs_id = "asr:precomputed_fact:" + ("0" * 63) + "1"
    owasp_lead = Lead(
        observation_id=owasp_obs_id,
        family="owasp_control",
        scanner="owasp_workbench",
        rule_id="ASVS:5.0.0:V16.2.1",
        native_severity=None,
        reported_severity="low",
        severity_basis="model_triage",
        message=big_ca["message"],
        rule_cwe=("CWE-778",),
        path=src_path,
        start_line=1,
        location_exact=True,
        shard_name=ref["publication"]["index"],
        shard_id=ref["publication"]["shard_id"],
        shard_sha256=src_shard_sha,
        suppression_status="active",
        duplicate_of=None,
        related=((src_id, "source"),),
        component_hint=comp_id,
        control_assessment=big_ca,
        build_unit_hint=bu_id,
    )
    augmented = replace(
        base_collection,
        leads=(*base_collection.leads, owasp_lead),
        available={**base_collection.available, "owasp_control": True},
    )

    settings = replace(
        PackageSettings(),
        exploration_enabled=True,
        exploration_reserve=20,
        hunt_max_units=20,
    )
    assembly = assemble_packages(scope, settings=settings, collection=augmented)

    lead_pkgs = [p for p in assembly.packages if p.kind == "finding_lead" and owasp_obs_id in p.lead_ids]
    hunt_pkgs = [p for p in assembly.packages if p.kind == "hunt" and owasp_obs_id in p.lead_ids]
    assert len(lead_pkgs) == 1
    assert len(hunt_pkgs) == 1

    for pkg in (*lead_pkgs, *hunt_pkgs):
        assert len(pkg.body) <= settings.max_package_bytes
        doc = pkg.document()
        errs = [f"{list(e.absolute_path)}: {e.message[:160]}" for e in pkg_validators[pkg.kind].iter_errors(doc)]
        assert not errs, errs
        assert any(
            g["producer"] == "owasp_control" and g["state"] == "truncated" and "max_package_bytes" in g["reason"]
            for g in doc["coverage_gaps"]
        )
        view = build_view(pkg.resolved(), core, ViewLimits())
        raw_view = json.dumps(view.document, sort_keys=True, ensure_ascii=False).encode("utf-8")
        assert len(raw_view) <= ViewLimits().max_bytes
        assert "view_over_budget" not in view.document["omitted"]

    lead_doc = lead_pkgs[0].resolved()
    assert src_id in lead_doc["retrieval"]["entity_ids"]
    lead_view = build_view(lead_doc, core, ViewLimits())
    assert any(row["role"] == "cited_source" and row["path"] == src_path for row in lead_view.document["source"])

    # Tight byte-cap cascade (escalates to tier >= 2 on package and view without crashing or overflowing)
    tight_settings = replace(settings, max_package_bytes=14_000)
    tight_assembly = assemble_packages(scope, settings=tight_settings, collection=augmented)
    tight_lead_pkg = next(p for p in tight_assembly.packages if p.kind == "finding_lead" and owasp_obs_id in p.lead_ids)
    assert len(tight_lead_pkg.body) <= 14_000
    tight_view = build_view(tight_lead_pkg.resolved(), core, ViewLimits(max_bytes=9_000))
    assert len(json.dumps(tight_view.document, sort_keys=True, ensure_ascii=False).encode("utf-8")) <= 9_000
    assert "view_over_budget" not in tight_view.document["omitted"]
    assert tight_view.document["omitted"].get("control_assessment", 0) >= 1


def test_owasp_lead_scope_gaps_and_package_gap_compaction_stay_within_budget(tmp_path: Path) -> None:
    from dataclasses import replace
    import jsonschema
    from appsec_review.owasp_workbench.evidence import EvidenceResolver
    from appsec_review.retrieval.core import RetrievalCore
    from appsec_review.review.lead_families import (
        Lead,
        _bounded_owasp_lead_gaps,
        _format_owasp_collection_gap,
        collect_leads,
    )
    from appsec_review.review.package_view import ViewLimits, build_view
    from appsec_review.review.packages import (
        PackageSettings,
        assemble_packages,
        compact_coverage_gaps,
    )
    from appsec_review.review.scope import ScopeGap, accept_manifest
    from tests.fixtures.inference_review.builder import FEEDS, build_accepted_index_set

    small_gaps = ["missing runtime auth trace", "header config only static"]
    assert [g.reason for g in _bounded_owasp_lead_gaps("lead/x", small_gaps)] == small_gaps
    assert _format_owasp_collection_gap(small_gaps) == "; ".join(small_gaps)

    giant_subject_gap = "; ".join(
        f"complete source subject lines {i * 20 + 1}-{i * 20 + 20}; 620 file lines outside subject remain unassessed"
        for i in range(56)
    )
    assert len(giant_subject_gap) > 4_500
    many_limitations = [
        f"obligation {idx % 9 + 1} stage note {idx}: static slice cannot observe runtime log sink wiring ({'z' * 95})"
        for idx in range(209)
    ]
    raw_assessment_gaps = [giant_subject_gap, "partial build coverage on target", *many_limitations]
    bounded = _bounded_owasp_lead_gaps("lead/asr:precomputed_fact:demo", raw_assessment_gaps)
    assert len(bounded) == 13
    assert all(len(g.reason) <= 480 for g in bounded)
    assert all("<truncated>" not in g.reason for g in bounded)
    assert "workbench_reference" in bounded[-1].reason
    col_summary = _format_owasp_collection_gap(raw_assessment_gaps)
    assert len(col_summary) <= 960
    assert "workbench_reference" in col_summary

    repo_root = Path(__file__).resolve().parents[2]
    pkg_raw_schema = json.loads((repo_root / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8"))
    pkg_validators = {
        "finding_lead": jsonschema.Draft202012Validator(
            {"$schema": pkg_raw_schema["$schema"], "$defs": pkg_raw_schema["$defs"], "$ref": "#/$defs/inference_finding_lead"}
        ),
        "hunt": jsonschema.Draft202012Validator(
            {"$schema": pkg_raw_schema["$schema"], "$defs": pkg_raw_schema["$defs"], "$ref": "#/$defs/inference_hunt"}
        ),
    }

    fixture = build_accepted_index_set(
        tmp_path,
        omit_feeds=FEEDS,
        stale_feeds=(),
        publish_v1_packages=False,
        omit=("codeql", "osv", "ci", "priority", "history", "dependency_advisories", "reference_intelligence"),
    )
    scope = accept_manifest(fixture.run_root)
    core = RetrievalCore(fixture.runs_dir, fixture.run_id)
    base_collection = collect_leads(scope)

    src_id = fixture.ids["svc/api/handler.py"]
    comp_id = scope.components[0].component_id
    bu_id = scope.build_units[0].build_unit_id if scope.build_units else None
    ref = EvidenceResolver(core, scope).materialize(src_id, component_id=comp_id)["reference"]
    src_path = ref["locator"]["path"]
    src_file_sha = ref["content_sha256"]
    src_shard_sha = ref["publication"]["sha256"]

    big_ca = _make_220kb_control_assessment(
        source_id=src_id,
        path=src_path,
        file_sha=src_file_sha,
        pub_sha=src_shard_sha,
    )
    big_ca["evidence"] = [{**ref, "resolved": True}]

    owasp_obs_id = "asr:precomputed_fact:" + ("0" * 63) + "9"
    uncompacted_83kb_gaps = tuple(
        ScopeGap("owasp_control", f"lead/{owasp_obs_id}", "partial", f"item-{idx:03d}: " + ("q" * 340))
        for idx in range(215)
    )
    assert sum(len(g.reason) + 120 for g in uncompacted_83kb_gaps) > 85_000
    unit_83kb_gaps = tuple(
        ScopeGap("owasp_control", comp_id, "partial", f"unit-gap-{idx:03d}: " + ("w" * 340))
        for idx in range(215)
    )

    owasp_lead = Lead(
        observation_id=owasp_obs_id,
        family="owasp_control",
        scanner="owasp-workbench",
        rule_id="ASVS:5.0.0:V16.2.1",
        native_severity=None,
        reported_severity="low",
        severity_basis="model_triage",
        message=big_ca["message"],
        rule_cwe=("CWE-778",),
        path=src_path,
        start_line=1,
        location_exact=True,
        shard_name=ref["publication"]["index"],
        shard_id=ref["publication"]["shard_id"],
        shard_sha256=src_shard_sha,
        suppression_status="active",
        duplicate_of=None,
        related=((src_id, "source"),),
        component_hint=comp_id,
        control_assessment=big_ca,
        build_unit_hint=bu_id,
        coverage_gaps=uncompacted_83kb_gaps,
    )
    augmented = replace(
        base_collection,
        leads=(*base_collection.leads, owasp_lead),
        gaps=(*base_collection.gaps, *unit_83kb_gaps),
        available={**base_collection.available, "owasp_control": True},
    )
    settings = replace(
        PackageSettings(),
        exploration_enabled=True,
        exploration_reserve=20,
        hunt_max_units=20,
    )
    assembly = assemble_packages(scope, settings=settings, collection=augmented)
    lead_pkgs = [p for p in assembly.packages if p.kind == "finding_lead" and owasp_obs_id in p.lead_ids]
    hunt_pkgs = [p for p in assembly.packages if p.kind == "hunt" and owasp_obs_id in p.lead_ids]
    assert len(lead_pkgs) == 1
    assert len(hunt_pkgs) == 1

    for pkg in (*lead_pkgs, *hunt_pkgs):
        assert len(pkg.body) <= settings.max_package_bytes
        doc = pkg.document()
        errs = [f"{list(e.absolute_path)}: {e.message[:160]}" for e in pkg_validators[pkg.kind].iter_errors(doc)]
        assert not errs, errs
        view = build_view(pkg.resolved(), core, ViewLimits())
        assert len(json.dumps(view.document, sort_keys=True, ensure_ascii=False).encode("utf-8")) <= ViewLimits().max_bytes
        assert "view_over_budget" not in view.document["omitted"]

    # No gap is lost: those the lead package's body has no room for are in the document it references.
    assert {gap.gap_id for gap in uncompacted_83kb_gaps} <= {g["gap_id"] for g in lead_pkgs[0].resolved()["coverage_gaps"]}
    assert not any(g["producer"] == "package_assembly" for g in lead_pkgs[0].resolved()["coverage_gaps"])

    assert compact_coverage_gaps(uncompacted_83kb_gaps, f"lead/{owasp_obs_id}", 0) == list(uncompacted_83kb_gaps)
    assert len(compact_coverage_gaps(uncompacted_83kb_gaps, f"lead/{owasp_obs_id}", 1)) == 33
    assert len(compact_coverage_gaps(uncompacted_83kb_gaps, f"lead/{owasp_obs_id}", 2)) == 11


def test_reexecute_selected_steps_from_steps_salvages_completed_units() -> None:
    reexec = _load_reexecute_module()
    deps = {
        "independent_review_club__begin": set(),
        "independent_review_club__finalize": {"independent_review_club__begin"},
        "inference_security_review__begin": {"independent_review_club__finalize"},
        "inference_security_review__scope__accept_manifest": {"inference_security_review__begin"},
        "inference_security_review__scope__assemble_scope": {"inference_security_review__scope__accept_manifest"},
        "inference_security_review__triage__lead_severity": {"inference_security_review__scope__assemble_scope"},
        "inference_security_review__packages__plan_hunt_campaign": {"inference_security_review__scope__assemble_scope"},
        "inference_security_review__packages__assemble_lead_packages": {"inference_security_review__triage__lead_severity"},
        "inference_security_review__packages__assemble_hunt_packages": {
            "inference_security_review__triage__lead_severity",
            "inference_security_review__packages__plan_hunt_campaign",
        },
        "inference_security_review__lead_review__teams": {"inference_security_review__packages__assemble_lead_packages"},
        "inference_security_review__hunt_review__teams": {"inference_security_review__packages__assemble_hunt_packages"},
        "inference_security_review__merge__claims": {
            "inference_security_review__lead_review__teams",
            "inference_security_review__hunt_review__teams",
        },
        "inference_security_review__scoring__score_claims": {"inference_security_review__merge__claims"},
        "inference_security_review__publication__build_publications": {"inference_security_review__scoring__score_claims"},
        "inference_security_review__finalize": {"inference_security_review__publication__build_publications"},
        "report_writing__begin": {"inference_security_review__finalize"},
        "report_writing__finalize": {"report_writing__begin"},
    }
    selected = reexec.selected_steps(
        deps,
        "job_inference_security_review",
        from_steps=(
            "inference_security_review__lead_review__teams",
            "inference_security_review__hunt_review__teams",
        ),
    )
    assert selected == [
        "inference_security_review__finalize",
        "inference_security_review__hunt_review__teams",
        "inference_security_review__lead_review__teams",
        "inference_security_review__merge__claims",
        "inference_security_review__publication__build_publications",
        "inference_security_review__scoring__score_claims",
        "report_writing__begin",
        "report_writing__finalize",
    ]
    with pytest.raises(ValueError, match="non-begin step"):
        reexec.selected_steps(
            deps,
            "job_inference_security_review",
            from_steps=("inference_security_review__begin",),
        )
    with pytest.raises(ValueError, match="non-begin step"):
        reexec.selected_steps(
            deps,
            "job_inference_security_review",
            from_steps=("report_writing__begin",),
        )


def _plan_shape(edges: dict[str, tuple[str, ...]]) -> dict:
    return {key: {"inputs": [("start", "Nothing", [(parent, "result", None)]) for parent in parents], "outputs": []}
            for key, parents in edges.items()}


_PARENT_PLAN = {
    "scan__begin": (), "scan__run": ("scan__begin",), "scan__finalize": ("scan__run",),
    "review__begin": ("scan__finalize",), "review__pack": ("review__begin",),
    "review__read": ("review__begin",), "review__finalize": ("review__pack", "review__read"),
}


@pytest.mark.parametrize("edit, expected", [
    ({"review__read": ("review__begin", "review__pack")}, ["review__read"]),
    ({"review__check": ("review__read",)}, ["review__check"]),
    ({"review__read": None, "review__finalize": ("review__pack",)}, ["review__finalize", "review__read"]),
    ({}, []),
], ids=["edge", "added", "removed", "same"])
def test_a_restart_accepts_graph_changes_inside_jobs_that_run_again(edit, expected) -> None:
    mod = _load_reexecute_module()
    edges = {key: parents for key, parents in {**_PARENT_PLAN, **edit}.items() if parents is not None}
    selected = set(mod.selected_steps({key: set(parents) for key, parents in edges.items()}, "job_review"))
    assert mod.changed_steps(_plan_shape(_PARENT_PLAN), _plan_shape(edges), selected) == expected


@pytest.mark.parametrize("edit, from_steps, named", [
    ({"scan__run": ()}, (), "scan__run"),
    ({"scan__run": None, "scan__finalize": ("scan__begin",)}, (), "scan__finalize, scan__run"),
    ({"intake__begin": (), "intake__finalize": ("intake__begin",)}, (), "intake__begin, intake__finalize"),
    ({"review__pack": ()}, ("review__read",), "review__pack"),
    ({"review__pack": None, "review__finalize": ("review__read",)}, ("review__read",), "review__pack"),
], ids=["kept-edge", "kept-removed", "new-upstream-job", "kept-step-of-partial-job", "dropped-step-of-partial-job"])
def test_a_restart_refuses_graph_changes_in_kept_steps(edit, from_steps, named) -> None:
    mod = _load_reexecute_module()
    edges = {key: parents for key, parents in {**_PARENT_PLAN, **edit}.items() if parents is not None}
    selected = set(mod.selected_steps({key: set(parents) for key, parents in edges.items()}, "job_review",
                                      from_steps=from_steps))
    with pytest.raises(ValueError, match=f"would not run again: {named};"):
        mod.changed_steps(_plan_shape(_PARENT_PLAN), _plan_shape(edges), selected)
