"""Mandatory artifact inputs fail at admission, before scanner or container work."""
import json
import shutil
from pathlib import Path

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.runtime.runner import resolve_current_attempt as current_attempt
from appsec_review.jobs.job_artifact_indexing import build_job as indexing_job
from appsec_review.jobs.job_artifact_security_analysis import build_job as security_job
from appsec_review.runtime import JobRunner
from tests.downstream_contract_fixture import configuration
from tests.unit.job_artifact_security_analysis.support import _fixture


def _unseal_tree(root: Path) -> None:
    if not root.exists():
        return
    if root.is_file():
        root.chmod(0o644)
        return
    root.chmod(0o755)
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            continue
        p.chmod(0o755 if p.is_dir() else 0o644)


@pytest.mark.parametrize("factory,unit", [
    (indexing_job, "load.accepted_builds"), (security_job, "load.accepted_artifacts"),
], ids=("indexing", "security"))
def test_artifact_consumers_require_supplied_build_handoffs(tmp_path, factory, unit):
    config = configuration(tmp_path)
    target = tmp_path / "source"
    target.mkdir()
    runner, job = JobRunner(config), factory()
    with pytest.raises((FileNotFoundError, ValueError), match="required|missing|no accepted|unavailable"):
        claim = runner.begin_attempt(job, target_root=target,
                                     source_fingerprint="fixture", upstream_handoffs={})
        runner.execute_or_reuse_unit(job, claim, unit)


@pytest.mark.parametrize("factory,unit", [
    (indexing_job, "load.accepted_builds"), (security_job, "load.accepted_artifacts"),
], ids=("indexing", "security"))
def test_supplied_empty_build_inputs_reach_real_loaders(tmp_path, factory, unit):
    from appsec_review.storage import atomic_json, file_sha256
    config, run_id, root, target, snapshot, _ = _fixture(tmp_path, no_artifacts=True, seed_accepted=True)
    if factory is indexing_job:
        cat_att = root / "jobs" / "job_target_catalog" / "default" / "attempt_0001"
        _unseal_tree(cat_att)
        cat_dir = cat_att / "out" / "catalog_documents"
        cat_dir.mkdir(parents=True, exist_ok=True)
        cat_refs = {}
        for key, fname, payload in (
            ("repository_discovery.partition_repository", "partitions.json", {"partitions": []}),
            ("repository_discovery.discover_projects", "projects.json", {"projects": []}),
            ("build_discovery.catalog_build_targets", "targets.json", {"targets": []}),
            ("build_discovery.discover_compile_commands", "compile-commands.json", {"compile_commands": []}),
        ):
            fp = cat_dir / fname
            atomic_json(fp, payload)
            cat_refs[key] = {"path": fp.relative_to(root).as_posix(), "sha256": file_sha256(fp), "size_bytes": fp.stat().st_size}
        acc_cat = cat_dir / "accepted-catalog.json"
        doc = json.loads(acc_cat.read_text(encoding="utf-8"))
        doc["artifacts"] = cat_refs
        atomic_json(acc_cat, doc)
    names = ("job_language_build",) if factory is indexing_job else ("job_language_build", "job_artifact_indexing")
    supplied = {name: accepted_handoff(root, name).sha256 for name in names}
    job, runner = factory(), JobRunner(config)
    claim = runner.begin_attempt(job, run_id=run_id, target_root=target,
                                 source_fingerprint=snapshot, upstream_handoffs=supplied)
    output = runner.execute_or_reuse_unit(job, claim, unit)
    assert claim["upstream_handoffs"] == supplied
    if factory is indexing_job:
        assert output["receipt_count"] == 0
        assert "no produced artifacts" in output["producer_gaps"]
    else:
        assert output["artifacts"] == []
        assert output["producer_gaps"]


def test_artifact_indexing_reads_catalog_without_undeclared_intake(tmp_path):
    from appsec_review.jobs.job_review_intake import build_job as intake_job
    from appsec_review.jobs.job_target_catalog import build_job as catalog_job
    from appsec_review.runtime import GraphRunner
    from appsec_review.storage import atomic_json, file_sha256
    from tests.artifact_input_support import recorded_job
    from tests.integration.job_artifact_indexing.test_artifact_indexing_graph import _seed

    config, target, snapshot, root, receipts, document, _, _ = _seed(
        tmp_path, source_files={"prebuilt.wasm": "\0asm\x01\0\0\0"},
        build_families=("wasm",), publish=False)
    manifest = root / "data/indices/manifests/language-build.json"
    atomic_json(root / "data/inputs/artifact-fixture/job_language_build.json", {
        "document": json.loads(document.read_bytes()),
        "manifest": {"path": manifest.relative_to(root).as_posix(),
                     "sha256": file_sha256(manifest)},
    })
    GraphRunner(config, [intake_job(), catalog_job(), recorded_job(root, "job_language_build")]).run(
        run_id=root.name, target_root=target, source_fingerprint=snapshot)
    idx_job = indexing_job()
    assert {a.job for a in idx_job.consumes} == {"job_target_catalog", "job_language_build"}
    assert "job_review_intake" not in {a.job for a in idx_job.consumes}
    result = JobRunner(config).run(idx_job, run_id=root.name,
                                   target_root=target, source_fingerprint=snapshot)
    output = result["result"]["outputs"]["acceptance.publish_handoff"]
    indexed = json.loads((root / output["artifact"]["path"]).read_bytes())
    assert indexed["artifact_count"] == len(receipts[0]["artifacts"]) + 1 == 2
    artifact, = indexed["target_artifacts"]
    assert artifact["target_relative_path"] == "prebuilt.wasm"
    assert artifact["sha256"] == file_sha256(target / "prebuilt.wasm")
    assert indexed["target_catalog_handoff_sha256"]


@pytest.mark.parametrize("mutation", ("stale", "tampered", "missing-summary"))
def test_artifact_input_identity_is_checked_before_load(tmp_path, mutation):
    config, run_id, root, target, snapshot, _ = _fixture(tmp_path, no_artifacts=True, seed_accepted=True)
    lang_att = current_attempt(root, "job_language_build")
    assert lang_att is not None
    _unseal_tree(lang_att)
    summary = lang_att / "out" / "language_build_receipts" / "accepted-language-builds.json"
    if mutation == "stale":
        doc = json.loads(summary.read_text(encoding="utf-8"))
        doc["source_fingerprint"] = "0" * 64
        summary.write_text(json.dumps(doc), encoding="utf-8")
    elif mutation == "tampered":
        summary.write_text("{not valid json", encoding="utf-8")
    else:
        shutil.rmtree(lang_att / "out" / "language_build_receipts")
    runner, job = JobRunner(config), indexing_job()
    with pytest.raises((FileNotFoundError, ValueError)):
        claim = runner.begin_attempt(job, run_id=run_id, target_root=target, source_fingerprint=snapshot)
        runner.execute_or_reuse_unit(job, claim, "load.accepted_builds")
