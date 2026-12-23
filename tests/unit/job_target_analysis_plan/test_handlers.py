from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import BuildEnvironmentSettings, load_config
from appsec_review.inference import ModelResult
from appsec_review.jobs.artifacts import ANALYSIS_PLAN_DOCUMENTS
from appsec_review.jobs.build_discovery import descriptor_package, discover_build_units
from appsec_review.jobs.job_build_environment_analysis.job import (
    RULES,
    SCHEMA as ENV_SCHEMA,
    planning_environment_inputs,
)
from appsec_review.jobs.job_target_analysis_plan import build_job, load_accepted_plan
from appsec_review.jobs.job_target_analysis_plan.planning import PLAN_SCHEMA, PROPOSAL_SCHEMA, summarize_catalog
from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, write_manifest
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.indexing.store import accepted_handoff
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff


ROOT = Path(__file__).resolve().parents[3]
ENVIRONMENT = "job_build_environment_analysis"


def _write_ref(root: Path, rel_path: str, payload: dict) -> dict:
    path = root / rel_path
    atomic_json(path, payload)
    return {"path": rel_path, "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _canned_upstream(
    run_root: Path,
    target: Path,
    files_map: dict[str, str],
    *,
    source: str,
    config=None,
    binary_artifacts: dict[str, bytes] | None = None,
) -> dict[str, str]:
    target.mkdir(parents=True, exist_ok=True)
    if config is not None:
        JobRunner(config)._bind_configuration(run_root)
    file_entries = []
    for rel_path, content in sorted(files_map.items()):
        full = target / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")
        raw = content.encode("utf-8")
        file_entries.append({
            "path": rel_path,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "language": "C" if rel_path.endswith(".c") else None,
        })
    target_artifact_entries = []
    target_artifact_refs = []
    for rel_path, raw_bytes in sorted((binary_artifacts or {}).items()):
        full = target / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(raw_bytes)
        sha = hashlib.sha256(raw_bytes).hexdigest()
        stored_rel = f"jobs/job_target_catalog/default/attempt_0001/out/target_artifact_inputs/objects/{sha}"
        stored = run_root / stored_rel
        stored.parent.mkdir(parents=True, exist_ok=True)
        stored.write_bytes(raw_bytes)
        target_artifact_refs.append({"path": stored_rel, "sha256": sha, "size_bytes": len(raw_bytes)})
        target_artifact_entries.append({
            "schema": "appsec-review/target-artifact-intake/1",
            "source_fingerprint": source,
            "target_relative_path": rel_path,
            "path": stored_rel,
            "sha256": sha,
            "size_bytes": len(raw_bytes),
        })
    units = discover_build_units(file_entries)
    for unit in units:
        unit["descriptor_package"] = descriptor_package(target, unit, file_entries)

    intake_attempt = run_root / "jobs/job_review_intake/default/attempt_0001"
    preflight_doc = _write_ref(
        run_root,
        "jobs/job_review_intake/default/attempt_0001/out/model_preflight/model-preflight.json",
        {"schema": "appsec-review/model-preflight/1", "source_fingerprint": source},
    )
    binary_doc = _write_ref(
        run_root,
        "jobs/job_review_intake/default/attempt_0001/out/binary_evidence/binary-evidence.json",
        {"schema": "appsec-review/binary-evidence-intake/1", "source_fingerprint": source, "artifacts": []},
    )
    intake_doc = _write_ref(
        run_root,
        "jobs/job_review_intake/default/attempt_0001/out/review_intake/review-intake.json",
        {"schema": "appsec-review/review-intake/1", "source_fingerprint": source},
    )
    write_fixture_handoff(run_root, intake_attempt / "handoff.json", {
        "job_id": "job_review_intake",
        "source_fingerprint": source,
        "outputs": {
            "model_preflight.verify_planning_model": {"artifact": preflight_doc},
            "binary_evidence_intake.catalog_binary_evidence": {"artifact": binary_doc},
            "intake_publication.publish_handoff": {"artifact": intake_doc},
        },
    })
    intake_sha = accepted_handoff(run_root, "job_review_intake").sha256

    cat_attempt = run_root / "jobs/job_target_catalog/default/attempt_0001"
    cat_docs = "jobs/job_target_catalog/default/attempt_0001/out/catalog_documents"
    artifact_inputs = _write_ref(
        run_root,
        "jobs/job_target_catalog/default/attempt_0001/out/target_artifact_inputs/artifact-inputs.json",
        {"schema": "appsec-review/target-artifact-inputs/1", "source_fingerprint": source, "artifacts": []},
    )
    part = _write_ref(run_root, f"{cat_docs}/repository-partition.json", {
        "schema": "appsec-review/repository-partition/1",
        "source_fingerprint": source,
        "files": file_entries,
        "target_artifacts": target_artifact_entries,
        "gaps": [],
    })
    proj = _write_ref(run_root, f"{cat_docs}/projects.json", {
        "schema": "appsec-review/project-catalog/1",
        "projects": [{"root": ".", "kind": "cmake", "manifest": "CMakeLists.txt"}] if "CMakeLists.txt" in files_map else [],
        "gaps": [],
    })
    comp = _write_ref(run_root, f"{cat_docs}/components.json", {
        "schema": "appsec-review/component-catalog/1",
        "components": [
            {"component_id": "component:0001", "root": ".", "manifest": "CMakeLists.txt" if "CMakeLists.txt" in files_map else None},
            {"component_id": "component:0002", "root": "docs", "manifest": None},
        ],
        "gaps": [],
    })
    builds = _write_ref(run_root, f"{cat_docs}/build-systems.json", {
        "schema": "appsec-review/build-systems/4",
        "systems": [{"path": "CMakeLists.txt", "systems": ["cmake"]}] if "CMakeLists.txt" in files_map else [],
        "source_only_scopes": [], "gaps": [],
    })
    comp_db = _write_ref(run_root, f"{cat_docs}/compile-commands.json", {
        "schema": "appsec-review/compile-commands/1", "files": [], "gaps": [],
    })
    targets_ref = _write_ref(run_root, f"{cat_docs}/build-targets.json", {
        "schema": "appsec-review/build-targets/2", "targets": units, "gaps": [],
    })
    cat_ref = _write_ref(run_root, f"{cat_docs}/target-catalog.json", {
        "schema": "appsec-review/target-catalog/1", "source_fingerprint": source,
        "artifacts": {
            "repository_discovery.partition_repository": part,
            "repository_discovery.discover_projects": proj,
            "component_discovery.catalog_components": comp,
            "build_discovery.discover_build_systems": builds,
            "build_discovery.discover_compile_commands": comp_db,
            "build_discovery.catalog_build_targets": targets_ref,
        },
    })

    def _build_shard(out_name: str, index_name: str, shard_name: str, populate=None) -> tuple[IndexIdentity, dict]:
        db_path = cat_attempt / "out" / out_name / f"{shard_name}.sqlite"
        b = IndexBuilder(db_path, name=index_name, fingerprint="f" * 64, target_snapshot=source, shard_id=shard_name)
        if populate is not None:
            populate(b)
        b.add_coverage("catalog", "complete", None)
        sha = b.build()
        rel = db_path.relative_to(run_root).as_posix()
        ident = IndexIdentity(index_name, "appsec-review/retrieval-index/2", sha, "f" * 64, rel,
                              {"job": "job_target_catalog"}, (), shard_name)
        return ident, {"path": rel, "sha256": sha, "size_bytes": db_path.stat().st_size}

    def _populate_source(b: IndexBuilder) -> None:
        for entry in file_entries:
            sid = LogicalIdentity.derive(EntityKind.SOURCE_FILE, source, {"path": entry["path"], "sha256": entry["sha256"]})
            b.add_entity(EntityRecord(sid, entry["path"], "source_file", entry["path"], entry))

    shards, shard_refs = [], []
    for out_name, idx_name, shard_name, pop in [
        ("source_files", "source", "target-catalog-files", _populate_source),
        ("declaration_symbols", "analysis", "declaration-symbols", None),
        ("components", "components", "components", None),
        ("target_documents", "documents", "target-documents", None),
        ("build_units", "build", "build-units", None),
    ]:
        ident, ref = _build_shard(out_name, idx_name, shard_name, pop)
        shards.append(ident)
        shard_refs.append(ref)

    manifest_path = cat_attempt / "out/catalog_documents/index-manifest.json"
    write_manifest(manifest_path, run_id=run_root.name, target_snapshot=source, target_root=target, indexes=shards)
    manifest_ref = {
        "path": manifest_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest_path),
        "size_bytes": manifest_path.stat().st_size,
    }
    write_fixture_handoff(run_root, cat_attempt / "handoff.json", {
        "job_id": "job_target_catalog", "source_fingerprint": source,
        "upstream_handoff_sha256": {"job_review_intake": intake_sha},
        "artifacts": [artifact_inputs, *target_artifact_refs, part, proj, comp, builds, comp_db, targets_ref, cat_ref, manifest_ref, *shard_refs],
        "outputs": {
            "repository_discovery.partition_repository": {"artifact": part, "target_artifact_refs": target_artifact_refs},
            "publish_catalog.publish_handoff": {"artifact": cat_ref, "index_manifest": manifest_ref},
        },
    })
    cat_sha = accepted_handoff(run_root, "job_target_catalog").sha256
    return {"job_review_intake": intake_sha, "job_target_catalog": cat_sha}


def _isolated_config(tmp_path: Path, *, summary_max_items: int | None = None):
    cfg_path = tmp_path / "appsec-review.toml"
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    if summary_max_items is not None:
        base = load_config(ROOT / "appsec-review.toml")
        cur = base.job("job_target_analysis_plan").settings["summary_max_items"]
        cur_sample = base.job("job_target_analysis_plan").settings["summary_sample_per_prefix"]
        text = text.replace(f"summary_max_items = {cur}", f"summary_max_items = {summary_max_items}")
        text = text.replace(
            f"summary_sample_per_prefix = {cur_sample}",
            f"summary_sample_per_prefix = {min(cur_sample, summary_max_items)}",
        )
    cfg_path.write_text(text, encoding="utf-8")
    cfg = load_config(cfg_path)
    return replace(cfg, runtime=replace(cfg.runtime, repository_root=ROOT, runs_dir=tmp_path / "runs"))


def test_fail_task_injection_and_deterministic_environment_gap_branches() -> None:
    failing_job = build_job(fail_task="catalog_summary.summarize_components")
    summarize_unit = next(u for u in failing_job.units if u.unit_id == "catalog_summary.summarize_components")
    with pytest.raises(RuntimeError, match="injected bounded failure: catalog_summary.summarize_components"):
        summarize_unit.handler(SimpleNamespace(unit_id="catalog_summary.summarize_components"))

    det = next(u for u in build_job().units if u.unit_id == "analysis_decisions.apply_deterministic_rules")
    events = []
    empty_cat = {
        "source_fingerprint": "s" * 64, "catalog_handoff_sha256": "c" * 64,
        "files": (), "components": (), "projects": (), "build_files": (),
        "compile_databases": (), "accepted_artifacts": (), "build_units": (), "gaps": (),
    }
    outputs = {
        "catalog_summary.load_accepted_catalog": {
            "catalog": empty_cat, "history": None,
            "environment": {
                "mode": "OPTIONAL_PRIOR", "availability": "UNAVAILABLE",
                "reason": "source_mismatch", "evidence": {"gaps": ["env_probe_gap"]},
            },
        },
        "catalog_summary.summarize_components": {
            "summary": summarize_catalog(empty_cat, max_items=50, max_bytes=16384, sample_per_prefix=5),
        },
    }
    res = det.handler(SimpleNamespace(
        unit_id="analysis_decisions.apply_deterministic_rules",
        output=outputs.__getitem__,
        job=SimpleNamespace(
            tools=SimpleNamespace(enable_swift=False),
            events=SimpleNamespace(write=lambda ev, **kw: events.append((ev, kw))),
        ),
    ))
    assert "build environment: env_probe_gap" in res["plan"]["coverage_gaps"]
    assert "build environment: source_mismatch" in res["plan"]["coverage_gaps"]
    assert events[0][0] == "ANALYSIS_PLAN_DETERMINISTIC_DECISIONS"


def test_job_runner_executes_isolated_planner_succeeded_and_index_attest_reuse(tmp_path: Path) -> None:
    config = _isolated_config(tmp_path)
    run_id = "2026-11-15-0001"
    run_root = config.runtime.runs_dir / run_id
    source = "1" * 64
    target = tmp_path / "target"
    upstream = _canned_upstream(run_root, target, {
        "package.json": '{"name": "app", "scripts": {"build": "tsc"}}\n',
        "src/index.js": "export const x = 1;\n",
    }, source=source, config=config)
    launch, _ = planning_environment_inputs(config, run_root, source, {}, upstream)

    def infer(request, *, timeout_seconds):
        unit = request.summary["build_units"][0]
        return ModelResult({
            "schema": PROPOSAL_SCHEMA, "action": "final", "component_proposals": [],
            "build_recipes": [{
                "schema": "appsec-review/build-recipe/1", "build_unit_id": unit["build_unit_id"],
                "image_profile": "node", "source_dir": ".", "build_dir": "build",
                "system_packages": [], "environment": {}, "dependency_files": ["package.json"],
                "configure_commands": [],
                "build_commands": [["npm", "run", "build"]],
                "expected_outputs": ["build"], "network_required": True, "reason": "accepted node recipe",
            }],
            "hints": [], "abstentions": [],
        }, input_tokens=15, output_tokens=10)

    outcome = JobRunner(config).run(
        build_job(infer=infer), run_id=run_id, target_root=target, source_fingerprint=source,
        upstream_handoffs=upstream, orchestration={"build_environment_contract": json.dumps(launch)},
    )
    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert outcome["result"]["outputs"]["plan_acceptance.publish_handoff"]["terminal_status"] == "SUCCEEDED"
    accepted = load_accepted_plan(run_root)
    assert accepted["schema"] == PLAN_SCHEMA and accepted["model"]["status"] == "ACCEPTED"
    resolved_docs = resolve_artifact_inputs(run_root, ANALYSIS_PLAN_DOCUMENTS)
    assert {entry.path.name for entry in resolved_docs} >= {"catalog-summary.json", "accepted-analysis-plan.json"}
    ref = outcome["result"]["outputs"]["plan_acceptance.publish_handoff"]["artifact"]
    assert ref["path"].endswith("out/analysis_plan_documents/accepted-analysis-plan.json")

    index_unit = next(u for u in build_job(infer=infer).units if u.unit_id == "plan_acceptance.index_plan")
    reused_outputs = {"plan_acceptance.validate_plan": {"plan": accepted, "artifact": ref}}
    attempt_2 = run_root / "jobs/job_target_analysis_plan/default/attempt_0002"
    existing_db = next((Path(outcome["attempt_root"]) / "out/analysis_plan").glob("*.sqlite"))
    (attempt_2 / "out/analysis_plan").mkdir(parents=True, exist_ok=True)
    (attempt_2 / "out/analysis_plan" / existing_db.name).write_bytes(existing_db.read_bytes())
    reused_ctx = SimpleNamespace(
        unit_id="plan_acceptance.index_plan", output=reused_outputs.__getitem__,
        job=SimpleNamespace(
            run_root=run_root, attempt_root=attempt_2, run_id=run_id, attempt_id="attempt_0002",
            source_fingerprint=source, target_root=target, upstream_handoffs=upstream,
            consumes=build_job(infer=infer).consumes,
        ),
    )
    assert index_unit.handler(reused_ctx)["index_reused"] is True


def test_job_runner_normalizes_legacy_gaps_under_registered_non_strict_contract(tmp_path: Path) -> None:
    config = _isolated_config(tmp_path, summary_max_items=8)
    run_id = "2026-11-15-0002"
    run_root = config.runtime.runs_dir / run_id
    source = "2" * 64
    target = tmp_path / "target-gaps"
    files = {f"pkg-{idx:02d}/main.c": "int f(void) { return 0; }\n" for idx in range(25)}
    files["CMakeLists.txt"] = "project(app)\nadd_executable(app pkg-00/main.c)\n"
    upstream = _canned_upstream(run_root, target, files, source=source, config=config)

    env_attempt = run_root / "jobs" / ENVIRONMENT / "default/attempt_0001"
    env_doc = {
        "schema": ENV_SCHEMA, "source_fingerprint": source,
        "catalog_handoff_sha256": upstream["job_target_catalog"], "rules": RULES,
        "availability": "AVAILABLE", "coverage": "partial", "declarations": [],
        "gaps": ["toolchain probe skipped"],
        "bounds": {**asdict(BuildEnvironmentSettings()), "inspected_scripts": 0,
                   "inventory_scope": "accepted inventory only; no whole-target absence claim"},
    }
    env_path = env_attempt / "out/build_environment/build-environment.json"
    atomic_json(env_path, env_doc)
    env_ref = {"path": env_path.relative_to(run_root).as_posix(), "sha256": file_sha256(env_path), "size_bytes": env_path.stat().st_size}
    write_fixture_handoff(run_root, env_attempt / "handoff.json", {
        "job_id": ENVIRONMENT, "source_fingerprint": source, "schema_identity": ENV_SCHEMA,
        "upstream_handoff_sha256": {"job_target_catalog": upstream["job_target_catalog"]},
        "outputs": {"environment_analysis.publish_handoff": {
            "schema": ENV_SCHEMA, "artifact": env_ref,
            "gaps": ["toolchain probe skipped"], "terminal_status": "COMPLETED_WITH_GAPS",
        }},
    })
    env_sha = accepted_handoff(run_root, ENVIRONMENT).sha256
    full_upstream = {**upstream, ENVIRONMENT: env_sha}
    launch, _ = planning_environment_inputs(config, run_root, source, {"workflow": "wave1_review"}, full_upstream)

    outcome = JobRunner(config).run(
        build_job(infer=None), run_id=run_id, target_root=target, source_fingerprint=source,
        upstream_handoffs=full_upstream, orchestration={"build_environment_contract": json.dumps(launch)},
    )
    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    pub = outcome["result"]["outputs"]["plan_acceptance.publish_handoff"]
    assert any("model is unavailable" in str(g) for g in pub["gaps"])
    assert any("toolchain probe skipped" in str(g) for g in pub["gaps"])


def test_index_plan_closes_relations_for_binary_target_artifacts_absent_from_source_shard(tmp_path: Path) -> None:
    from appsec_review.retrieval.index import load_verified_manifest

    config = _isolated_config(tmp_path)
    run_id = "2026-11-15-0003"
    run_root = config.runtime.runs_dir / run_id
    source = "3" * 64
    target = tmp_path / "target-jar"
    files = {
        "CMakeLists.txt": "project(ddnet)\nadd_executable(ddnet src/main.c)\n",
        "src/main.c": "int main(void) { return 0; }\n",
    }
    jar_rel = "scripts/android/files/gradle/wrapper/gradle-wrapper.jar"
    upstream = _canned_upstream(
        run_root,
        target,
        files,
        source=source,
        config=config,
        binary_artifacts={jar_rel: b"PK\x03\x04fake-gradle-wrapper-jar"},
    )

    outcome = JobRunner(config).run(
        build_job(infer=None),
        run_id=run_id,
        target_root=target,
        source_fingerprint=source,
        upstream_handoffs=upstream,
    )
    assert outcome["status"]["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    pub = outcome["result"]["outputs"]["plan_acceptance.publish_handoff"]
    assert pub["schema"] == PLAN_SCHEMA
    manifest_ref = pub["index_manifest"]
    manifest_doc, _ = load_verified_manifest(run_root, run_root / manifest_ref["path"], manifest_ref["sha256"])
    assert any(idx.get("shard_id") == "target-analysis-plan" for idx in manifest_doc["indexes"])
    plan_doc = load_accepted_plan(run_root)
    spotbugs = next(s for s in plan_doc["scanner_selections"] if s["scanner_id"] == "tool-spotbugs")
    assert any(entry["path"] == jar_rel for entry in spotbugs["scope"])
