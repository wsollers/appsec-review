"""Wave 3 Artifact consumption contracts and disabled-producer unavailable paths."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.indexing.store import accepted_handoff, handoff_manifests, shard_key
from appsec_review.jobs.artifacts import CATALOG_DOCUMENTS, LANGUAGE_BUILD_RECEIPTS
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_artifact_security_analysis.scanners import ADAPTERS
from appsec_review.jobs.job_build_iteration import build_job as build_iteration
from appsec_review.jobs.job_change_context_analysis import build_job as build_change_context
from appsec_review.jobs.job_profile_data import ProfileIntegrityError, build_job as build_profile_data, load_accepted_profile_data
from appsec_review.jobs.job_test_coverage import build_job as build_test_coverage, load_accepted_test_coverage
from appsec_review.jobs.job_test_coverage.job import CoverageIntegrityError
from appsec_review.retrieval import write_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import RunStore, file_sha256
from appsec_review.storage.validation import validation_scope
from tests.release_support import declare_releases, write_release

ROOT = Path(__file__).resolve().parents[3]


def _wave3_runner(tmp_path: Path, job_ids: tuple[str, ...], *, disabled_jobs: tuple[str, ...] = ()) -> JobRunner:
    root = tmp_path / "repo"
    root.mkdir(parents=True, exist_ok=True)
    if not (root / "containers").exists():
        (root / "containers").symlink_to(ROOT / "containers")
    if not (root / "rules").exists():
        (root / "rules").mkdir(parents=True, exist_ok=True)
        (root / "rules" / "semgrep").symlink_to(ROOT / "rules" / "semgrep")
    components = ("platform", "validation", *(adapter.tool_id for adapter in ADAPTERS.values()))
    text = declare_releases(
        (ROOT / "appsec-review.toml").read_text(encoding="utf-8"),
        **{key: "fixture/1" for key in components},
    )
    for disabled_id in disabled_jobs:
        if disabled_id == "job_artifact_indexing":
            continue
        header = f"[jobs.{disabled_id}.settings]\n"
        text = text.replace(header, f"{header}enabled = false\n", 1)
    config_path = root / "appsec-review.toml"
    config_path.write_text(text, encoding="utf-8")
    write_release(root, tuple(dict.fromkeys(job_ids)))
    base = load_config(config_path)
    config = replace(
        base,
        runtime=replace(base.runtime, runs_dir=tmp_path / "runs", data_dir=tmp_path / "data", metadata_dir=tmp_path / "metadata"),
        review_policy=replace(
            base.review_policy,
            releases=ComponentReleases({**base.review_policy.releases.values, "platform": "fixture/1", "validation": "fixture/1"}),
        ),
    )
    return JobRunner(config)


def _with_optional_upstreams(job: Job, optional_jobs: tuple[str, ...]) -> Job:
    opt = set(optional_jobs)
    return replace(
        job,
        consumes=tuple(replace(item, optional=True) if item.job in opt else item for item in job.consumes),
    )


def _recorded_catalog_run(tmp_path: Path, extra_job_ids: tuple[str, ...], *, disabled_jobs: tuple[str, ...] = ()):
    job_ids = ("job_target_catalog", *extra_job_ids)
    runner = _wave3_runner(tmp_path, job_ids, disabled_jobs=disabled_jobs)
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    main_c = target / "src" / "main.c"
    main_c.write_text("int hot(void) { return 1; }\nint main(void) { return hot(); }\n", encoding="utf-8")
    snapshot = source_fingerprint(target)
    run_id, run_root = RunStore(runner.config.runtime.runs_dir).create(datetime.now(timezone.utc))
    builtin_cat = builtin_registry().build("job_target_catalog")

    def publish_catalog(unit) -> dict[str, Any]:
        child_docs = {
            "repository_discovery.partition_repository": ("partition.json", {"schema": "appsec-review/repository-partition/1", "source_fingerprint": snapshot, "files": [{"path": "src/main.c", "sha256": file_sha256(main_c)}], "gaps": []}),
            "repository_discovery.discover_projects": ("projects.json", {"schema": "appsec-review/project-catalog/1", "projects": [], "gaps": []}),
            "component_discovery.catalog_components": ("components.json", {"schema": "appsec-review/component-catalog/1", "components": [{"component_id": "comp:root", "root": "."}], "gaps": []}),
            "build_discovery.discover_build_systems": ("build-systems.json", {"schema": "appsec-review/build-systems/4", "systems": [], "source_only_scopes": [], "gaps": []}),
            "build_discovery.discover_compile_commands": ("compile-commands.json", {"schema": "appsec-review/compile-commands/1", "files": [], "gaps": []}),
            "build_discovery.catalog_build_targets": ("build-targets.json", {"schema": "appsec-review/build-targets/2", "targets": [], "gaps": []}),
        }
        refs = {key: artifact_ref(run_root, unit.job.write_json(CATALOG_DOCUMENTS, fn, doc)) for key, (fn, doc) in child_docs.items()}
        manifest_path = unit.job.output_file(CATALOG_DOCUMENTS, "index-manifest.json")
        write_manifest(manifest_path, run_id=run_id, target_snapshot=snapshot, target_root=target, indexes=[])
        mf_ref = artifact_ref(run_root, manifest_path)
        catalog_path = unit.job.write_json(
            CATALOG_DOCUMENTS,
            "target-catalog.json",
            {"schema": "appsec-review/target-catalog/1", "source_fingerprint": snapshot, "artifacts": refs},
        )
        cat_ref = artifact_ref(run_root, catalog_path)
        return {"artifact": cat_ref, "index_manifest": mf_ref, "artifacts": [cat_ref, *refs.values(), mf_ref], "gaps": [], "terminal_status": "SUCCEEDED"}

    cat_job = Job(
        "job_target_catalog", builtin_cat.name, lambda _: {},
        units=(Unit("publish_catalog.publish_handoff", publish_catalog),),
        produces=(CATALOG_DOCUMENTS,), consumes=(), target_access=TargetAccess.CHECKOUT,
        schema_identity=builtin_cat.schema_identity, input_identity=lambda _: snapshot,
    )
    catalog_out = runner.run(cat_job, run_id=run_id, target_root=target, source_fingerprint=snapshot)
    return runner, run_id, run_root, target, snapshot, catalog_out, cat_job


def test_wave3_contract_input_policies_match_confirmed_decisions() -> None:
    registry = builtin_registry()
    bi_job = registry.build("job_build_iteration")
    assert {"job_project_build", "job_target_catalog"} <= set(bi_job.consumed_jobs)

    cc_job = registry.build("job_change_context_analysis")
    assert "job_target_catalog" in {item.job for item in cc_job.consumes if not item.optional}
    assert {"job_target_catalog", "job_source_history_analysis", "job_tree_sitter_ast"} <= set(cc_job.consumed_jobs)

    for job_id in ("job_test_coverage", "job_profile_data"):
        job = registry.build(job_id)
        assert {"job_target_catalog", "job_language_build", "job_artifact_indexing"} <= set(job.consumed_jobs)
        assert "job_artifact_indexing" in job.schedule_after


def test_wave3_jobs_refuse_a_missing_target_catalog(tmp_path: Path) -> None:
    runner = _wave3_runner(
        tmp_path / "missing_catalog",
        ("job_build_iteration", "job_change_context_analysis", "job_test_coverage", "job_profile_data"),
    )
    target = tmp_path / "target"
    target.mkdir()
    snapshot = source_fingerprint(target)
    run_id, _ = RunStore(runner.config.runtime.runs_dir).create(datetime.now(timezone.utc))

    # The runner starts every job; each one checks its own inputs and refuses with the missing one named.
    missing_catalog = "accepted job_target_catalog output is (invalid: )?unavailable"
    for builder, refusal in (
        (build_iteration, "requires an immutable iteration_request reference"),
        (build_change_context, missing_catalog),
        (build_test_coverage, missing_catalog),
        (build_profile_data, missing_catalog),
    ):
        with pytest.raises(RuntimeError, match=refusal):
            runner.run(builder(), run_id=run_id, target_root=target, source_fingerprint=snapshot)


def test_wave3_coverage_names_artifact_indexing_without_an_output_as_a_gap(tmp_path: Path) -> None:
    runner, run_id, run_root, target, snapshot, _cat_out, _cat_job = _recorded_catalog_run(
        tmp_path / "artifact_missing_gap", ("job_test_coverage", "job_profile_data"),
        disabled_jobs=("job_language_build",),
    )
    cov_job = _with_optional_upstreams(build_test_coverage(), ("job_language_build",))
    out = runner.run(cov_job, run_id=run_id, target_root=target, source_fingerprint=snapshot)
    assert out["result"]["outputs"]["acceptance.publish_handoff"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    with validation_scope(run_root):
        doc = load_accepted_test_coverage(run_root)
    assert [gap.split(":")[0] for gap in doc["gaps"]] == ["language_build_unavailable", "artifact_indexing_unavailable"]
    assert set(doc["upstream_handoff_sha256"]) == {"job_target_catalog"} and doc["build_units"] == []


def test_change_context_analysis_publishes_unavailable_handoff_when_source_history_disabled(tmp_path: Path) -> None:
    runner, run_id, run_root, target, snapshot, catalog_out, cat_job = _recorded_catalog_run(
        tmp_path, ("job_change_context_analysis",), disabled_jobs=("job_source_history_analysis",),
    )
    raw_cc = _with_optional_upstreams(build_change_context(), ("job_source_history_analysis", "job_tree_sitter_ast"))
    seen_units: list[str] = []
    expanded_units = []
    for u in raw_cc.units:
        deps = tuple(dict.fromkeys((*seen_units, *u.dependencies)))
        expanded_units.append(replace(u, dependencies=deps))
        seen_units.append(u.unit_id)
    cc_job = replace(raw_cc, units=tuple(expanded_units))
    out = runner.run(cc_job, run_id=run_id, target_root=target, source_fingerprint=snapshot)
    loaded = out["result"]["outputs"]["load.accepted_history"]
    assert loaded["available"] is False and loaded["reason"] == "source_history_unavailable"
    assert loaded["terminal_status"] == "SKIPPED_NA"

    published = out["result"]["outputs"]["publish.publish_handoff"]
    assert published["terminal_status"] == "SKIPPED_NA"
    assert "git_history_unavailable:source_history_unavailable" in published["gaps"]
    cc_doc = json.loads((run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    assert cc_doc["history_handoff_sha256"] is None and cc_doc["history_identity"] is None
    manifest_ref = published["index_manifest"]
    manifest, _ = load_verified_manifest(run_root, run_root / manifest_ref["path"], manifest_ref["sha256"])
    assert any(item["producer"]["job"] == "job_change_context_analysis" for item in manifest["indexes"])

    all_jobs = (cat_job, cc_job)
    accepted_by_job = {item.job_id: accepted_handoff(run_root, item.job_id) for item in all_jobs}
    shards_by_key = {
        shard_key(shard): shard
        for acc in accepted_by_job.values() if acc is not None
        for mf in handoff_manifests(run_root, acc.handoff)
        for shard in mf["document"].get("indexes", ())
    }
    statuses = {
        "job_target_catalog": {k: v.get("terminal_status", "SUCCEEDED") if isinstance(v, dict) else "SUCCEEDED" for k, v in catalog_out["result"]["outputs"].items()},
        cc_job.job_id: {k: v.get("terminal_status", "SUCCEEDED") if isinstance(v, dict) else "SUCCEEDED" for k, v in out["result"]["outputs"].items()},
    }
    inventory = build_inventory(InventoryInputs(
        run_root, run_id, snapshot,
        {item.job_id: tuple(runner.config.job(item.job_id).steps) for item in all_jobs},
        artifacts={item.job_id: item.produces for item in all_jobs},
        handoffs=accepted_by_job, unit_statuses=statuses, shards=list(shards_by_key.values()),
    ))
    assert inventory["audit"]["status"] == "PASSED", inventory["audit"]["violations"]


@pytest.mark.parametrize("consumer", ("coverage", "profile"))
def test_coverage_and_profile_publish_unavailable_gaps_when_build_and_artifact_indexing_disabled(
    tmp_path: Path, consumer: str,
) -> None:
    job = build_test_coverage() if consumer == "coverage" else build_profile_data()
    loader = load_accepted_test_coverage if consumer == "coverage" else load_accepted_profile_data
    runner, run_id, run_root, target, snapshot, _, _ = _recorded_catalog_run(
        tmp_path, (job.job_id,), disabled_jobs=("job_language_build", "job_artifact_indexing"),
    )
    catalog_accepted = accepted_handoff(run_root, "job_target_catalog")
    assert catalog_accepted is not None
    opt_job = _with_optional_upstreams(job, ("job_language_build", "job_artifact_indexing"))
    out = runner.run(opt_job, run_id=run_id, target_root=target, source_fingerprint=snapshot)
    assert out["result"]["outputs"]["acceptance.publish_handoff"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    with validation_scope(run_root):
        doc = loader(run_root)
    assert doc["gaps"] == [
        "language_build_unavailable: job_language_build producer disabled",
        "artifact_indexing_unavailable: job_artifact_indexing producer disabled",
    ]
    assert doc["upstream_handoff_sha256"] == {"job_target_catalog": catalog_accepted.sha256}
    assert doc["build_units"] == []


@pytest.mark.parametrize("consumer", ("coverage", "profile"))
def test_coverage_and_profile_ingest_language_receipts_when_only_artifact_indexing_disabled(
    tmp_path: Path, consumer: str,
) -> None:
    job = build_test_coverage() if consumer == "coverage" else build_profile_data()
    runner, run_id, run_root, target, snapshot, _, _ = _recorded_catalog_run(
        tmp_path, ("job_language_build", job.job_id), disabled_jobs=("job_artifact_indexing",),
    )
    lcov_path = run_root / "data" / "build" / "u1" / "coverage" / "lcov.info"
    lcov_path.parent.mkdir(parents=True, exist_ok=True)
    lcov_path.write_bytes(b"SF:src/main.c\nDA:1,1\nDA:2,0\nend_of_record\n")
    folded_path = run_root / "data" / "build" / "u1" / "profiles" / "hot.folded"
    folded_path.parent.mkdir(parents=True, exist_ok=True)
    folded_path.write_bytes(b"main;hot 9\nmain;cold 1\n")

    def publish_lang(unit) -> dict[str, Any]:
        doc_path = unit.job.write_json(LANGUAGE_BUILD_RECEIPTS, "accepted-language-builds.json", {
            "schema": "appsec-review/language-build-handoff/2",
            "source_fingerprint": snapshot,
            "upstream_project_build_handoff_sha256": "c" * 64,
            "gaps": [],
            "receipts": [{
                "build_unit_id": "build-unit-u1", "family": "native", "root": ".",
                "terminal_status": "SUCCEEDED", "fingerprint": "d" * 64,
                "executor_identity": "fixture", "capture_identity": "fixture",
                "artifacts": [
                    {"path": lcov_path.relative_to(run_root).as_posix(), "workspace_path": "coverage/lcov.info", "sha256": file_sha256(lcov_path), "size_bytes": lcov_path.stat().st_size, "kind": "test-coverage", "artifact_origin": "build-output"},
                    {"path": folded_path.relative_to(run_root).as_posix(), "workspace_path": "profiles/hot.folded", "sha256": file_sha256(folded_path), "size_bytes": folded_path.stat().st_size, "kind": "execution-profile", "artifact_origin": "build-output"},
                ],
            }],
        })
        return {"artifact": artifact_ref(run_root, doc_path), "gaps": [], "terminal_status": "SUCCEEDED"}

    lang_job = Job(
        "job_language_build", "language_build", lambda _: {},
        units=(Unit("acceptance.publish_handoff", publish_lang),),
        produces=(LANGUAGE_BUILD_RECEIPTS,), consumes=(), target_access=TargetAccess.CHECKOUT,
    )
    runner.run(lang_job, run_id=run_id, target_root=target, source_fingerprint=snapshot)
    opt_job = _with_optional_upstreams(job, ("job_language_build", "job_artifact_indexing"))
    runner.run(opt_job, run_id=run_id, target_root=target, source_fingerprint=snapshot)
    with validation_scope(run_root):
        if consumer == "coverage":
            cov_doc = load_accepted_test_coverage(run_root)
            assert cov_doc["totals"]["lines_total"] == 2 and cov_doc["totals"]["lines_covered"] == 1
            assert "artifact_indexing_unavailable: job_artifact_indexing producer disabled" in cov_doc["gaps"]
            assert not any("language_build_unavailable" in gap for gap in cov_doc["gaps"])
        else:
            prof_doc = load_accepted_profile_data(run_root)
            assert len(prof_doc["build_units"]) == 1 and len(prof_doc["build_units"][0]["rows"]) == 3
            assert "artifact_indexing_unavailable: job_artifact_indexing producer disabled" in prof_doc["gaps"]
            assert not any("language_build_unavailable" in gap for gap in prof_doc["gaps"])


def test_language_build_enabled_setting_rejects_non_boolean(tmp_path: Path) -> None:
    runner = _wave3_runner(tmp_path, ("job_language_build",), disabled_jobs=("job_language_build",))
    assert runner.config.job("job_language_build").settings["enabled"] is False
    bad_toml = tmp_path / "repo" / "appsec-review.toml"
    bad_toml.write_text(
        bad_toml.read_text(encoding="utf-8").replace(
            "[jobs.job_language_build.settings]\nenabled = false",
            '[jobs.job_language_build.settings]\nenabled = "no"', 1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="jobs.job_language_build.settings.enabled must be a boolean"):
        load_config(bad_toml)
