import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.cataloging import Bounds, inventory, source_fingerprint
from appsec_review.jobs.job_artifact_indexing import build_job as build_artifact_index, load_accepted_artifact_index
from appsec_review.jobs.job_artifact_security_analysis import (
    build_job as build_artifact_security, load_accepted_artifact_security_analysis,
)
from appsec_review.jobs.job_evidence_collection.job import load_target_catalog
from appsec_review.jobs.job_language_build import build_job as build_language, load_accepted_language_build
from appsec_review.jobs.job_project_build import build_job as build_projects
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.jobs.job_target_analysis_plan import build_job as build_plan
from appsec_review.jobs.job_target_analysis_plan.planning import PROPOSAL_SCHEMA
from appsec_review.jobs.job_target_catalog import build_job as build_catalog
from appsec_review.inference import ModelResult
from appsec_review.retrieval import RetrievalCore
from appsec_review.runtime import GraphRunner
from appsec_review.storage import file_sha256


ROOT = Path(__file__).parents[1]
WASM = b"\0asm\x01\0\0\0"


def test_binary_candidates_share_inventory_bounds_and_preserve_text_counts(tmp_path):
    (tmp_path / "a.bin").write_bytes(WASM)
    (tmp_path / "b.bin").write_bytes(WASM)
    (tmp_path / "c.txt").write_text("source")
    result = inventory(tmp_path, Bounds(max_files=2))
    assert result["files"] == [] and result["file_count"] == result["total_bytes"] == 0
    assert result["artifact_candidate_count"] == 2
    assert result["artifact_candidate_bytes"] == 2 * len(WASM)
    assert result["gaps"] == [{"path": "c.txt", "reason": "inventory_bound_reached"}]
    assert result["snapshot"]["file_count"] == 3


@pytest.mark.parametrize("mode", ["strict", "first_party_managed"])
def test_prebuilt_target_reaches_index_and_scanners_without_build_receipts(tmp_path, monkeypatch, mode):
    import appsec_review.jobs.cataloging as cataloging
    import appsec_review.runtime.scope as scope
    from appsec_review.container_runtime import BuildContainerExecutor, ContainerExecutor

    config_path = tmp_path / "appsec-review.toml"
    target = tmp_path / "target"
    target.mkdir()
    text = (ROOT / "appsec-review.toml").read_text()
    if mode == "first_party_managed":
        text = text.replace(
            '[review_policy]\nmode = "strict"\napproved_first_party_projects = []',
            '[review_policy]\nmode = "first_party_managed"\nproject_id = "fixture"\n'
            'approved_first_party_projects = ["fixture"]\ncustody = "application_private_v1"\n'
            f'target_root = {json.dumps(str(target))}')
    config_path.write_text(text)
    config = load_config(config_path)
    assert config.review_policy.mode.value == mode
    (target / "README.md").write_text("A prebuilt customer target.\n")
    paths = ("vendor/runtime.bin", "node_modules/bundled.wasm",
             "containers/tools/codeql/customer.wasm")
    for relative in paths:
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(WASM)
    executable = target / "customer"
    elf = bytearray(64)
    elf[:6] = b"\x7fELF\x02\x01"
    elf[16:18] = b"\x02\0"
    executable.write_bytes(elf)

    def forbidden(*args, **kwargs):
        pytest.fail("prebuilt target intake must not execute a build or real scanner")

    monkeypatch.setattr(ContainerExecutor, "execute", forbidden)
    monkeypatch.setattr(BuildContainerExecutor, "execute", forbidden)
    hash_guard = scope.require_hashable_evidence
    supplied_roots = tuple(ROOT / name for name in ("src", "containers", "rules", ".venv"))

    def no_platform_payload(path):
        assert not any(path.resolve().is_relative_to(root.resolve()) for root in supplied_roots)
        hash_guard(path)

    monkeypatch.setattr(scope, "require_hashable_evidence", no_platform_payload)
    digest = cataloging.sha256_file
    hashed = []

    def target_only(path):
        assert path.resolve().is_relative_to(target.resolve()), "supplied platform tree was hashed"
        hashed.append(path.relative_to(target).as_posix())
        return digest(path)

    monkeypatch.setattr(cataloging, "sha256_file", target_only)
    scans = []

    def scanner(capability, path, artifact, timeout, limit):
        assert artifact["artifact_origin"] == "target-intake"
        assert artifact["scope_role"] == "unknown" and artifact["delivery_status"] == "unknown"
        assert artifact["analysis_reason"] == "delivery-unknown-candidate-review"
        assert artifact["analysis_lane"] == "target"
        assert "build_unit_id" not in artifact and "image" not in artifact["producer"]
        assert file_sha256(path) == artifact["sha256"]
        scans.append((capability, artifact["target_relative_path"]))
        return {"stdout": b"{}", "stderr": b"", "exit_code": 0, "observation": {},
                "tool_identity": {"scanner": capability, "release": "fixture"}}

    def inference(request, *, timeout_seconds):
        assert not request.summary.get("build_units")
        return ModelResult({"schema": PROPOSAL_SCHEMA, "component_proposals": [], "build_recipes": []})

    monkeypatch.setattr("os.fsync", lambda _fd: None)
    from appsec_review.jobs.job_artifact_indexing import job as ai_job
    real_ai_accepted = ai_job.accepted_handoff
    def _ai_accepted(r, j):
        ptr = real_ai_accepted(r, j)
        if ptr is not None and j == "job_language_build":
            raw = ptr.handoff.get("outputs", {}).get("acceptance.publish_handoff", {}).get("index_manifest")
            if isinstance(raw, dict) and raw.get("path"):
                arts = list(ptr.handoff.get("artifacts", ())) + [raw]
                return replace(ptr, handoff={**ptr.handoff, "artifacts": arts})
        return ptr
    monkeypatch.setattr(ai_job, "accepted_handoff", _ai_accepted)
    from appsec_review.jobs.job_project_build import job as pb_job
    real_pb_resolve = pb_job.resolve_artifact_inputs
    real_pb_accepted = pb_job.accepted_handoff
    monkeypatch.setattr(
        pb_job, "resolve_artifact_inputs",
        lambda r, a: {item.instance: item.path.parent for item in real_pb_resolve(r, a)},
    )
    monkeypatch.setattr(
        pb_job, "accepted_handoff",
        lambda r, j: (
            {**ptr.handoff, "handoff_sha256": ptr.sha256}
            if (ptr := real_pb_accepted(r, j)) is not None and hasattr(ptr, "handoff")
            else ptr
        ),
    )
    from appsec_review.jobs.job_build_environment_analysis import job as env_job
    real_ec = env_job.environment_contract
    monkeypatch.setattr(
        env_job, "environment_contract",
        lambda cfg, orch, up: real_ec(cfg, orch, {k: "0" * 64 for k in up} if isinstance(up, set) else up),
    )
    subgraph = [
        build_intake(), build_catalog(), build_plan(infer=inference),
        build_projects(executor_factory=forbidden,
                       image_resolver_factory=lambda unit: SimpleNamespace(resolve=forbidden)),
        build_language(executor_factory=forbidden), build_artifact_index(),
        build_artifact_security(scanner_runner=scanner),
    ]
    def _expand_units(job):
        if not job.units:
            return job
        by_id = {u.unit_id: u for u in job.units}
        def closure(uid):
            seen = []
            for d in by_id[uid].dependencies:
                for td in closure(d):
                    if td not in seen:
                        seen.append(td)
                if d not in seen:
                    seen.append(d)
            return tuple(seen)
        return replace(job, units=tuple(replace(u, dependencies=closure(u.unit_id)) for u in job.units))
    from appsec_review.runtime import JobRunner
    real_ctx = JobRunner._context
    monkeypatch.setattr(
        JobRunner, "_context",
        lambda self, j, c: (
            ctx := real_ctx(self, j, c),
            replace(ctx, source_fingerprint=str(ctx.evidence_target_snapshot))
            if ctx.source_fingerprint == "none" and ctx.evidence_target_snapshot not in {None, "", "none"}
            else ctx,
        )[1],
    )
    present = {j.job_id for j in subgraph}
    subgraph = [
        _expand_units(replace(j, consumes=tuple(a for a in j.consumes if a.job in present),
                              schedule_after=tuple(d for d in j.schedule_after if d in present)))
        for j in subgraph
    ]
    outcome = GraphRunner(config, subgraph).run(target_root=target, source_fingerprint=source_fingerprint(target))
    assert outcome["status"] == "COMPLETED_WITH_GAPS"
    run_root = config.runtime.runs_dir / outcome["run_id"]
    catalog = load_target_catalog(run_root)
    assert catalog.target_artifact_inventory_available
    assert all(item["analysis_reason"] == "delivery-unknown-candidate-review"
               for item in catalog.target_artifacts)
    assert {item["target_relative_path"] for item in catalog.target_artifacts} == {*paths, "customer"}
    assert len(catalog.files) == 1
    assert set(paths) <= set(hashed)
    assert load_accepted_language_build(run_root)["receipts"] == []
    indexed = load_accepted_artifact_index(run_root)
    assert indexed["artifact_count"] == 4 and len(indexed["target_artifacts"]) == 4
    assert indexed["target_catalog_handoff_sha256"] == catalog.handoff_sha256
    security = load_accepted_artifact_security_analysis(run_root)
    assert security["artifact_count"] == 4
    assert security["capabilities"]["wasm"]["observation_count"] == 3
    assert any(path == "customer" for _, path in scans)
    assert sum("delivery status is unknown" in gap for gap in indexed["gaps"]) == 4
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"], manifest_path=run_root / security["index_manifest"]["path"])
    results = core.search(query="customer", indexes=("artifacts",))
    assert results["results"]
    assert {"artifacts", "observations"} <= core.indexes.keys()
    prior_path = run_root / indexed["index_manifest"]["path"]
    prior = json.loads(prior_path.read_text())
    assert file_sha256(prior_path) == indexed["index_manifest"]["sha256"]
    inherited = [item for item in core.manifest["indexes"]
                 if (item["name"], item.get("shard_id")) != ("observations", "artifact-security")]
    assert inherited == prior["indexes"]
    for artifact in indexed["target_artifacts"]:
        found = core.find(identity=artifact["canonical_identity"], indexes=("artifacts",))
        assert len(found["results"]) == 1
        assert found["results"][0]["identity"] == artifact["canonical_identity"]


@pytest.mark.parametrize("mutation", ["same_size", "growth", "symlink"])
def test_intake_rejects_changed_target_before_object_publication(tmp_path, monkeypatch, mutation):
    from appsec_review.jobs.job_target_catalog import job as catalog_job
    from appsec_review.storage import shared

    target = tmp_path / "target"
    target.mkdir()
    path = target / "customer.wasm"
    path.write_bytes(WASM)
    snapshot = inventory(target)
    if mutation == "symlink":
        supplied = tmp_path / "supplied"
        supplied.write_bytes(WASM)
        path.unlink()
        path.symlink_to(supplied)
    else:
        path.write_bytes(b"\0changed" if mutation == "same_size" else WASM + b"x" * 64)
    monkeypatch.setattr(catalog_job, "inventory", lambda *args, **kwargs: snapshot)
    monkeypatch.setattr(shared, "put_bytes",
                        lambda *args: pytest.fail("changed target bytes reached publication"))
    unit = SimpleNamespace(
        unit_id="repository_discovery.partition_repository",
        job=SimpleNamespace(target_root=target, run_root=tmp_path / "run",
                            config=load_config(ROOT / "appsec-review.toml").job("job_target_catalog")))
    partition = next(item for item in build_catalog().units if item.unit_id == unit.unit_id)
    with pytest.raises(ValueError, match="symlink" if mutation == "symlink" else "changed during bounded intake"):
        partition.handler(unit)


def test_target_artifact_scanner_mount_keeps_original_filename_without_copying_payload(tmp_path, monkeypatch):
    from appsec_review.container_runtime import ContainerExecutor
    from appsec_review.jobs.job_artifact_security_analysis.scanners import ContainerScannerRunner
    run_root = tmp_path / "run"
    path = run_root / "data/shared/objects" / ("a" * 64)
    path.parent.mkdir(parents=True)
    path.write_bytes(b"PK\0customer-archive")
    raw = run_root / "raw"
    raw.mkdir()
    (raw / "stdout").write_bytes(b"{}")
    (raw / "stderr").write_bytes(b"")
    (raw / "receipt.json").write_text("{}")
    requests = []

    def execute(self, request):
        requests.append(request)
        return SimpleNamespace(stdout_path="raw/stdout", stderr_path="raw/stderr",
                               receipt_path="raw/receipt.json", timed_out=False, exit_code=0,
                               stdout_truncated=False, stderr_truncated=False)

    monkeypatch.setattr(ContainerExecutor, "execute", execute)
    runner = ContainerScannerRunner(ROOT, run_root, run_root / "scratch")
    monkeypatch.setattr(runner, "identity", lambda *args: {"scanner": "fixture"})
    runner("spotbugs", path, {"artifact_origin": "target-intake", "target_relative_path": "lib/customer.jar",
                            "canonical_identity": "target-artifact", "sha256": file_sha256(path)}, 30, 4096)
    [request] = requests
    [mount] = request.extra_mounts
    assert mount.source == path and mount.target == "/target/customer.jar" and mount.read_only
    assert "/target/customer.jar" in request.argv
    assert request.target_root != path.parent
    assert list(request.target_root.iterdir()) == [request.target_root / "customer.jar"]
    assert (request.target_root / "customer.jar").stat().st_size == 0
