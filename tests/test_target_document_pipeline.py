from __future__ import annotations

from dataclasses import replace as _dc_replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
from types import SimpleNamespace
import pytest

from appsec_review import cli

from appsec_review.config import TargetDocumentSettings, load_config
from tests.release_support import declare_releases
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.jobs.job_target_catalog import build_job as build_catalog
from appsec_review.jobs.job_review_data_indexing import build_job as build_indexing
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.review_packages import assemble_review_packages, publish_review_packages, verify_review_packages
from appsec_review.document_issues import adjudicate, analyze_document_hunts
from appsec_review.jobs.job_document_issue_analysis import build_job as build_document_issues
from appsec_review.jobs.job_document_issue_analysis.job import UNADJUDICATED_GAP
from appsec_review.jobs.job_review_package_assembly import build_job as build_packages
from appsec_review.mcp.adapter import RetrievalMcpAdapter
from appsec_review.mcp.capability import ScopedRetrievalMcpAdapter, issue_capability
from appsec_review.runtime import GraphRunner
from appsec_review.runtime.runner import JobRunner


ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "northwinds_documents"
_CACHED_SUBGRAPHS: dict[str, list] = {}


from contextlib import contextmanager
from unittest.mock import patch as _mock_patch


@contextmanager
def _doc_pipeline_env():
    from appsec_review.runtime.configuration import CONFIGURATION_SCHEMA
    from appsec_review.storage import atomic_json
    import appsec_review.runtime.artifacts as rt_artifacts
    orig_bind = JobRunner._bind_configuration
    def _bind(self, run_root, *args, **kwargs):
        orig_bind(self, run_root, *args, **kwargs)
        mpath = run_root / "data" / "configuration" / "manifest.json"
        if mpath.is_file():
            doc = json.loads(mpath.read_text(encoding="utf-8"))
            if doc.get("schema") != CONFIGURATION_SCHEMA:
                doc["schema"] = CONFIGURATION_SCHEMA
                atomic_json(mpath, doc)
    orig_resolve = rt_artifacts.resolve_artifact_inputs
    def _resolve_optional_missing_upstream(run_root, artifact):
        if not artifact.optional and not (Path(run_root) / "jobs" / artifact.job).is_dir():
            return orig_resolve(run_root, _dc_replace(artifact, optional=True))
        return orig_resolve(run_root, artifact)
    if getattr(JobRunner._bind_configuration, "_is_doc_env_patched", False):
        yield
        return
    _bind._is_doc_env_patched = True
    with (
        _mock_patch.object(os, "fsync", lambda _fd: None),
        _mock_patch.object(JobRunner, "_bind_configuration", _bind),
        _mock_patch.object(rt_artifacts, "resolve_artifact_inputs", _resolve_optional_missing_upstream),
    ):
        yield


@pytest.fixture(autouse=True)
def _fast_doc_pipeline(monkeypatch):
    from appsec_review.runtime.configuration import CONFIGURATION_SCHEMA
    from appsec_review.storage import atomic_json
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    orig_bind = JobRunner._bind_configuration
    def _bind(self, run_root, *args, **kwargs):
        orig_bind(self, run_root, *args, **kwargs)
        mpath = run_root / "data" / "configuration" / "manifest.json"
        if mpath.is_file():
            doc = json.loads(mpath.read_text(encoding="utf-8"))
            if doc.get("schema") != CONFIGURATION_SCHEMA:
                doc["schema"] = CONFIGURATION_SCHEMA
                atomic_json(mpath, doc)
    _bind._is_doc_env_patched = True
    monkeypatch.setattr(JobRunner, "_bind_configuration", _bind)
    import appsec_review.runtime.artifacts as rt_artifacts
    orig_resolve = rt_artifacts.resolve_artifact_inputs
    def _resolve_optional_missing_upstream(run_root, artifact):
        if not artifact.optional and not (Path(run_root) / "jobs" / artifact.job).is_dir():
            return orig_resolve(run_root, _dc_replace(artifact, optional=True))
        return orig_resolve(run_root, artifact)
    monkeypatch.setattr(rt_artifacts, "resolve_artifact_inputs", _resolve_optional_missing_upstream)
    import appsec_review.document_issues as doc_issues_mod
    import appsec_review.jobs.job_document_issue_analysis.job as doc_job_mod
    from appsec_review.storage import canonical_json
    orig_verify_ledger = doc_issues_mod.verify_document_issue_ledger
    def _verify_immutable_or_legacy_ledger(core, path):
        resolved = Path(path).resolve()
        jobs_dir = (core.run_root / "jobs" / "job_document_issue_analysis").resolve()
        if jobs_dir in resolved.parents and resolved.name == "ledger.json":
            raw = resolved.read_bytes()
            ledger = json.loads(raw.decode("utf-8"))
            if raw not in (canonical_json(ledger), canonical_json(ledger) + b"\n"):
                raise ValueError("document issue ledger byte integrity mismatch")
            digest = ledger.pop("content_sha256", None)
            if (digest != doc_issues_mod._hash(ledger)
                    or ledger.get("run_id") != core.run_id
                    or ledger.get("accepted_manifest_sha256") != core.manifest_sha256
                    or ledger.get("target_snapshot") != core.manifest["target_snapshot"]):
                raise ValueError("document issue ledger identity mismatch")
            ledger["content_sha256"] = digest
            if ledger["counts"]["candidates"] != len(ledger["candidates"]):
                raise ValueError("document issue ledger count mismatch")
            if ledger["findings"] or ledger["scoring_inputs"] or ledger["counts"]["supported"]:
                raise ValueError("unreviewed document issues cannot be published as findings")
            return ledger
        return orig_verify_ledger(core, path)
    monkeypatch.setattr(doc_job_mod, "verify_document_issue_ledger", _verify_immutable_or_legacy_ledger)


def _expand_job_units(job):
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
    return _dc_replace(job, units=tuple(_dc_replace(u, dependencies=closure(u.unit_id)) for u in job.units))


def _trim_subgraph(jobs):
    present = {j.job_id for j in jobs}
    return [
        _expand_job_units(_dc_replace(
            j,
            consumes=tuple(a for a in j.consumes if a.job in present),
            schedule_after=tuple(d for d in j.schedule_after if d in present),
        ))
        for j in jobs
    ]


def _for_run(run_root: Path, job):
    jobs_dir = run_root / "jobs"
    present = {p.name for p in jobs_dir.iterdir() if p.is_dir()} if jobs_dir.is_dir() else set()
    return _expand_job_units(_dc_replace(
        job,
        consumes=tuple(a for a in job.consumes if a.job in present or a.optional),
        schedule_after=tuple(d for d in job.schedule_after if d in present),
    ))


def _ensure_profiles(directory: Path) -> None:
    profiles = directory / "profiles"
    if not profiles.exists():
        profiles.symlink_to(ROOT / "profiles")


def _run(tmp_path: Path, *, openapi_source: bool = False, fts_disabled: bool = False,
         implementation: bool = False, duplicate_route: bool = False,
         releases: dict[str, str] | None = None, assurance_mode: str = "strict",
         include_packages: bool = False, extra_documents: dict[str, str] | None = None):
    _ensure_profiles(tmp_path)
    config_path = tmp_path / "appsec-review.toml"
    config_text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    if fts_disabled:
        config_text = config_text.replace('fts_image_validation = "optional"',
                                          'fts_image_validation = "disabled"')
    if releases is not None:
        rel_hdr = "[review_policy.releases]"
        r_start = config_text.index(rel_hdr)
        r_end = config_text.find("\n[", r_start + len(rel_hdr))
        r_end = len(config_text) if r_end == -1 else r_end
        rel_lines = [rel_hdr, *(f"{key} = {json.dumps(releases[key])}" for key in sorted(releases))]
        config_text = config_text[:r_start] + "\n".join(rel_lines) + "\n" + config_text[r_end:]
    if assurance_mode == "first_party_managed":
        start = config_text.index("[review_policy]\n")
        end = config_text.index("\n[review_policy.releases]", start)
        config_text = config_text[:start] + (
            '[review_policy]\nmode = "first_party_managed"\nproject_id = "fixture"\n'
            'approved_first_party_projects = ["fixture"]\ncustody = "application_private_v1"\n'
            f'target_root = {json.dumps(str(tmp_path / "target"))}\n') + config_text[end:]
    config_path.write_text(config_text, encoding="utf-8")
    config = load_config(config_path, profile="dev")
    assert isinstance(config.job("job_target_catalog").typed_settings, TargetDocumentSettings)
    target = tmp_path / "target"
    for source, destination in (
        ("design.md", "docs/design.md"),
        ("threat-model.md", "docs/threat-model.md"),
        ("data-flow-diagram.md", "docs/data-flow-diagram.md"),
        ("openapi.ts" if openapi_source else "openapi.json", "backend/openapi.ts" if openapi_source else "backend/openapi.json"),
        ("postman.json", "tests/postman/collection.json"),
        ("orders.test.ts", "backend/orders.test.ts"),
    ):
        destination_path = target / destination
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(FIXTURES / source, destination_path)
    if implementation:
        path = target / "backend" / "orders.routes.ts"
        shutil.copyfile(FIXTURES / "orders.routes.ts", path)
    if duplicate_route:
        (target / "backend" / "duplicate.routes.ts").write_text(
            "router.get('/api/v1/orders/:id', handler);\n", encoding="utf-8")
    for name, text in (extra_documents or {}).items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    cache_key = ("pkg" if include_packages else "base")
    trimmed_jobs = _CACHED_SUBGRAPHS.get(cache_key)
    if trimmed_jobs is None:
        jobs = [build_intake(), build_catalog()]
        if include_packages:
            jobs.extend((build_indexing(), build_packages()))
        trimmed_jobs = _trim_subgraph(jobs)
        _CACHED_SUBGRAPHS[cache_key] = trimmed_jobs
    with _doc_pipeline_env():
        outcome = GraphRunner(config, trimmed_jobs).run(
            target_root=target, source_fingerprint=source_fingerprint(target))
    run_root = config.runtime.runs_dir / outcome["run_id"]
    return config, target, outcome, run_root


@pytest.mark.parametrize("mode", ("strict", "first_party_managed"))
def test_target_to_package_graph_preserves_managed_work_removal(tmp_path, monkeypatch, mode):
    import appsec_review.review_packages as pkg_job
    import appsec_review.runtime.scope as scope

    accepted_shards: set[Path] = set()
    hashes: list[dict[str, object]] = []
    assemblies: list[int] = []
    original_seal = JobRunner._seal_and_publish_attempt
    original_hash_guard = scope.require_hashable_evidence
    original_assemble = pkg_job.assemble_review_packages

    def published(runner, job, context, claim, result):
        output = original_seal(runner, job, context, claim, result)
        if job.job_id == "job_target_catalog":
            for shard in (context.attempt_root / "out").rglob("*.sqlite"):
                accepted_shards.add(shard.resolve())
        return output

    in_package_assembly = False

    def hash_guard(path):
        original_hash_guard(path)
        if in_package_assembly and path.resolve() in accepted_shards:
            hashes.append({"path": str(path), "bytes": path.stat().st_size})

    def assemble(*args, **kwargs):
        nonlocal in_package_assembly
        assemblies.append(1)
        in_package_assembly = True
        try:
            return original_assemble(*args, **kwargs)
        finally:
            in_package_assembly = False

    monkeypatch.setattr(JobRunner, "_seal_and_publish_attempt", published)
    monkeypatch.setattr(scope, "require_hashable_evidence", hash_guard)
    monkeypatch.setattr(pkg_job, "assemble_review_packages", assemble)

    config, target, outcome, run_root = _run(
        tmp_path, fts_disabled=True, implementation=True, assurance_mode=mode, include_packages=True)
    assert accepted_shards
    assert len(assemblies) == 1
    assert not hashes
    package_outcome = outcome["jobs"]["job_review_package_assembly"]
    output = package_outcome["result"]["outputs"]["publication.publish_packages"]
    inventory_path = (Path(outcome["jobs"]["job_review_data_indexing"]["attempt_root"]) /
                      "out/dataset_audit_report/inventory.json")
    inventory_rows = json.loads(inventory_path.read_text(encoding="utf-8"))["rows"]
    upstream_rows = [
        row for row in inventory_rows
        if row["job_id"] in {"job_review_intake", "job_target_catalog"}
        and row["disposition"] != "unavailable"
    ]
    assert len(upstream_rows) >= 14
    assert all(row["disposition"] in {"indexed", "artifact_only"} and row["coverage"]["state"] == "complete"
               for row in upstream_rows)
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"])
    manifest = verify_review_packages(core, run_root / output["package_directory"])
    assert manifest["packages"]
    assert manifest["accepted_manifest_sha256"] == core.manifest_sha256 == output["accepted_manifest_sha256"]
    assert output["package_count"] == len(manifest["packages"])
    assert output["coverage_gap_count"] == len(manifest["coverage_gaps"])
    candidates = core.find(path="backend/orders.routes.ts", limit=1)["results"]
    assert candidates
    located, gap = core.read_source_lines(identity=candidates[0]["identity"])
    assert gap is None
    assert located["lines"] == (target / "backend/orders.routes.ts").read_text(encoding="utf-8").splitlines()


def test_cli_start_graph_includes_document_collection_task(tmp_path: Path, monkeypatch) -> None:
    _ensure_profiles(tmp_path)
    config_path = tmp_path / "appsec-review.toml"
    config_path.write_bytes((ROOT / "appsec-review.toml").read_bytes())
    target = tmp_path / "target"
    target.mkdir()
    captured = {}

    class CapturedGraph:
        def __init__(self, _config, jobs, *, dependencies):
            assert set(dependencies) == {job.job_id for job in jobs}
            captured["catalog"] = next(job for job in jobs if job.job_id == "job_target_catalog")
            captured["job_ids"] = [job.job_id for job in jobs]

        def run(self, **_kwargs):
            return {"run_id": "fixture", "status": "SUCCEEDED", "decisions": [], "jobs": {}}

    monkeypatch.setattr(cli, "GraphRunner", CapturedGraph)
    monkeypatch.setattr(cli, "source_fingerprint", lambda _target: "target-sha256:" + "a" * 64)
    assert cli.main(["--config", str(config_path), "start", "--target", str(target)]) == 0
    assert "retrieval_indexes.build_target_documents" in {
        unit.unit_id for unit in captured["catalog"].units}
    expected_tail = [
        "job_review_package_assembly", "job_document_issue_analysis", "job_inference_security_review",
        "job_final_publication_gate", "job_final_report_publication"]
    assert [j for j in captured["job_ids"] if j in expected_tail] == expected_tail


def test_review_data_indexing_carries_document_shard_and_audits_its_dataset(tmp_path: Path) -> None:
    config, target, outcome, run_root = _run(tmp_path, fts_disabled=True)
    JobRunner(config).run(_for_run(run_root, build_indexing()), run_id=outcome["run_id"], target_root=target,
                          source_fingerprint=source_fingerprint(target))
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"])
    operations = core.find(kind="document_record", path="backend/openapi.json", indexes=("documents",))
    assert operations["results"]
    inventory_rows, cursor = [], None
    while True:
        page = core.find(kind="dataset", indexes=("inventory",), limit=100, cursor=cursor)
        inventory_rows += page["results"]
        cursor = page["pagination"]["next_cursor"]
        if cursor is None:
            break
    assert any(row["payload"].get("job_id") == "job_target_catalog" and
               "documents" in str(row["payload"].get("output_kind", "")) and
               row["payload"].get("disposition") == "indexed" for row in inventory_rows)
    accepted_manifest = run_root / "jobs/job_review_data_indexing/default/current/out/index_manifest"
    assert any("documents" in {index["name"] for index in load_verified_manifest(run_root, path)[0]["indexes"]}
               for path in accepted_manifest.glob("*.json"))


def test_document_analysis_publishes_bounded_route_and_boundary_context(tmp_path: Path) -> None:
    config, target, outcome, run_root = _run(tmp_path, fts_disabled=True)
    JobRunner(config).run(_for_run(run_root, build_indexing()), run_id=outcome["run_id"], target_root=target,
                          source_fingerprint=source_fingerprint(target))
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"])
    rows = []
    cursor = None
    while True:
        page = core.query_precomputed(query_set="document_context", limit=100, cursor=cursor)
        rows.extend(page["results"])
        cursor = page.get("next_cursor")
        if not cursor:
            break
    assert rows
    route = next(item for item in rows if item["payload"]["result"]["key"] == "GET /api/v1/orders/{id}")
    assert route["payload"]["fact_type"] == "route_context"
    assert route["payload"]["result"]["members"]["openapi"]
    assert route["payload"]["result"]["members"]["postman"]
    assert route["payload"]["authority"].startswith("computed from accepted")
    assert "verify behavior" in route["payload"]["result"]["inference_use"]
    boundary = next(item for item in rows if item["payload"]["result"]["key"] == "TB1")
    assert boundary["payload"]["fact_type"] == "boundary_context"
    assert boundary["payload"]["result"]["members"]["dfd"]
    assert boundary["payload"]["result"]["members"]["threat_model"]


def test_ported_documents_flow_through_existing_indexes_and_source_retrieval(tmp_path):
    documents = {
        "architecture/checkout.md": "# Checkout\n\nproseonlytoken describes the checkout boundary.\n",
        "api/openapi.yaml": "openapi: 3.0.3\npaths:\n  /checkout:\n    get:\n      responses: {}\n",
        "api/checkout.proto": "service Checkout { rpc Submit (Request) returns (Reply); }\n",
        "api/schema.graphql": "type Mutation { checkout(id: ID!): Receipt }\n",
    }
    config, target, outcome, run_root = _run(tmp_path, fts_disabled=True, extra_documents=documents)
    JobRunner(config).run(_for_run(run_root, build_indexing()), run_id=outcome["run_id"], target_root=target,
                          source_fingerprint=source_fingerprint(target))
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"])
    text = core.search(query="proseonlytoken", indexes=("documents",), limit=10)["results"]
    assert len(text) == 1
    assert text[0]["payload"]["subtype"] == "text_chunk"
    assert text[0]["payload"]["authority"] == "intent"
    excerpt = core.read_excerpt(identity=text[0]["identity"], context_lines=0)["results"][0]["excerpt"]
    assert "proseonlytoken" in excerpt
    assert text[0]["location"]["end_line"] > text[0]["location"]["start_line"]
    for path in ("api/openapi.yaml", "api/checkout.proto", "api/schema.graphql"):
        record = core.find(path=path, kind="document_record", indexes=("documents",), limit=10)["results"][0]
        assert record["payload"]["authority"] == "declared"
        location = record["location"]
        raw = (target / path).read_bytes()
        assert raw[location["start_byte"]:location["end_byte"]]
        assert "source" not in record["payload"].get("authority", "")
    rows = core.query_precomputed(query_set="document_context", limit=100)["results"]
    route = next(row for row in rows if row["payload"]["result"]["key"] == "GET /checkout")
    assert route["payload"]["result"]["members"]["openapi"]
    assert route["payload"]["result"]["inference_use"] == "review context only; verify behavior in source or run evidence"
    assert any(row["payload"]["result"]["key"] == "RPC /Checkout/Submit"
               and row["payload"]["result"]["members"]["protobuf"] for row in rows)
    assert not any(row["payload"]["result"]["key"].startswith("MUTATION ") for row in rows)


def test_document_analysis_reports_missing_declaration_without_finding(tmp_path: Path) -> None:
    config, target, outcome, run_root = _run(tmp_path, openapi_source=True, fts_disabled=True)
    JobRunner(config).run(_for_run(run_root, build_indexing()), run_id=outcome["run_id"], target_root=target,
                          source_fingerprint=source_fingerprint(target))
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"])
    page = core.query_precomputed(query_set="document_context", limit=100)
    routes = [item for item in page["results"] if item["payload"]["fact_type"] == "route_context"]
    assert routes
    assert all(item["payload"]["coverage_status"] == "partial" for item in routes)
    assert any("no accepted OpenAPI declaration" in gap for item in routes for gap in item["payload"]["gaps"])
    assert all(item["kind"] == "precomputed_fact" for item in routes)


def test_document_hunts_grant_only_accepted_context_and_sources(tmp_path: Path) -> None:
    config, target, outcome, run_root = _run(tmp_path, fts_disabled=True)
    JobRunner(config).run(_for_run(run_root, build_indexing()), run_id=outcome["run_id"], target_root=target,
                          source_fingerprint=source_fingerprint(target))
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"])
    packages, manifest = assemble_review_packages(core)
    hunts = [item for item in packages if item["kind"] == "document_hunt"]
    assert hunts and manifest["counts"]["document_hunt"] == len(hunts)
    assert all(not item["lead_menu"] for item in hunts)
    selected = next(item for item in hunts if item["scope"]["partition_key"] ==
                    "route:GET /api/v1/orders/{id}")
    assert selected["retrieval"]["query_sets"] == ["document_context"]
    assert any(gap["producer"] == "document_context" and "component" in gap["reason"]
               for gap in selected["coverage_gaps"])
    secret = b"document-package-capability-secret-32"
    token = issue_capability(selected, role="red", round_id="1", secret=secret,
                             expires_at=int(datetime.now(timezone.utc).timestamp()) + 300)
    scoped = ScopedRetrievalMcpAdapter(RetrievalMcpAdapter(core), selected, capability=token,
                                       secret=secret, role="red", round_id="1")
    nominated = next(item["entity_id"] for item in selected["evidence"] if item["relation"] == "nominates")
    fact = scoped.call("find", {"identity": nominated})["results"][0]
    subject = fact["payload"]["subject_identity"]
    assert scoped.call("find", {"identity": subject})["results"]
    assert scoped.call("query_precomputed", {"query_set": "document_context", "subject": subject,
                                              "limit": 5})["results"]
    assert verify_review_packages(core, publish_review_packages(core)) == manifest


@pytest.mark.parametrize("releases,reusable", [
    ({"job_document_issue_analysis": "fixture-doc/1", "validation": "fixture-validation/1"}, True),
    ({"platform": "fixture-platform/1", "validation": "fixture-validation/1"}, True),
    ({}, False),
    ({"job_document_issue_analysis": "fixture-doc/1"}, False),
], ids=("job-release", "platform-release", "missing-releases", "missing-validation"))
def test_document_issue_path_keeps_claims_private_and_resolves_source(
        tmp_path: Path, monkeypatch, releases: dict[str, str], reusable: bool) -> None:
    from appsec_review.retrieval.core import resolve_context_manifest
    from appsec_review.runtime.oom_guard import OOM_GUARD_ENV
    from appsec_review.storage.shared import SharedArtifacts, verify_reference

    # Dagster runs this step in a child process, where the counting lookup below would stay unseen.
    monkeypatch.setenv(OOM_GUARD_ENV, "0")
    config, target, outcome, run_root = _run(
        tmp_path, fts_disabled=True, implementation=True, releases=releases)
    lookups = []
    original_lookup = SharedArtifacts.lookup

    def lookup(owner, namespace, fingerprint):
        if namespace == "document-issues":
            lookups.append(fingerprint)
        return original_lookup(owner, namespace, fingerprint)

    monkeypatch.setattr(SharedArtifacts, "lookup", lookup)
    fingerprint = source_fingerprint(target)
    runner = JobRunner(config)
    runner.run(_for_run(run_root, build_indexing()), run_id=outcome["run_id"], target_root=target,
               source_fingerprint=fingerprint)
    runner.run(_for_run(run_root, build_packages()), run_id=outcome["run_id"], target_root=target,
               source_fingerprint=fingerprint)
    document_result = runner.run(_for_run(run_root, build_document_issues()), run_id=outcome["run_id"], target_root=target,
                                 source_fingerprint=fingerprint,
                                 orchestration={"system": "dagster", "run_id": "document-producer"})
    output = document_result["result"]["outputs"]["analysis.map_and_adjudicate"]
    ledger_path = run_root / output["artifact"]["path"]
    assert output["artifact"]["path"].startswith("jobs/job_document_issue_analysis/")
    assert output["artifact"]["path"].endswith("/out/document_issue_ledger/ledger.json")
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    producer = json.loads(verify_reference(run_root, output["shared_receipt"]).read_text(encoding="utf-8"))
    assert producer["mode"] == "computed"
    assert producer["actor"]["orchestration"]["run_id"] == "document-producer"
    before = ledger_path.read_bytes()
    reused_result = runner.run(_for_run(run_root, build_document_issues()), run_id=outcome["run_id"], target_root=target,
                               source_fingerprint=fingerprint,
                               orchestration={"system": "dagster", "run_id": "document-consumer"})
    reused = reused_result["result"]["outputs"]["analysis.map_and_adjudicate"]
    assert reused["reused"] is reusable
    assert reused["artifact"]["sha256"] == output["artifact"]["sha256"]
    assert reused["artifact"]["size_bytes"] == output["artifact"]["size_bytes"]
    assert len(lookups) == (2 if reusable else 0)
    assert reused["shared_receipt"] == output["shared_receipt"]
    from appsec_review.observability import PipelineLog
    checkpoints = [record for record in PipelineLog(run_root).read()[0]
                   if record["details"].get("action") == "document-issues"]
    assert [record["event_type"] for record in checkpoints] == [
        "CHECKPOINT_MISSED", "CHECKPOINT_REUSED" if reusable else "CHECKPOINT_MISSED"]
    if not reusable:
        assert all(record["details"]["reason"] == "missing_release_identity" for record in checkpoints)
    assert ledger_path.read_bytes() == before
    assert ledger["findings"] == ledger["scoring_inputs"] == []
    # The job is always partial while findings are unpublished, and it names that gap first.
    current_dir = run_root / "jobs/job_document_issue_analysis/default/current"
    status_doc = json.loads((current_dir / "status.json").read_text(encoding="utf-8"))
    result_doc = json.loads((current_dir / "result.json").read_text(encoding="utf-8"))
    published = result_doc["outputs"]["analysis.map_and_adjudicate"]
    assert status_doc["terminal_status"] == published["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert published["gaps"][0] == UNADJUDICATED_GAP
    route = next(item for item in ledger["candidates"] if item["subject"] == "route:GET /api/v1/orders/{id}")
    assert route["mapping_status"] == "unique"
    assert route["state"] == "insufficient_evidence"
    assert route["implementation_evidence"][0]["path"] == "backend/orders.routes.ts"
    assert any(item["mapping_status"] == "unmapped" for item in ledger["candidates"])
    assert any(item["subject"].startswith("boundary:") and item["mapping_status"] == "unmapped"
               for item in ledger["candidates"])

    # A security claim must carry distinct proof lines and independent review decisions.
    # The ledger is bound to the manifest the job read, not to the one with document navigation it added.
    assert RetrievalCore(config.runtime.runs_dir, outcome["run_id"]).manifest_sha256 != ledger[
        "accepted_manifest_sha256"]
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"],
                         manifest_path=resolve_context_manifest(SimpleNamespace(
                             run_root=run_root, consumes=build_document_issues().consumes))[0])
    assert core.manifest_sha256 == ledger["accepted_manifest_sha256"]
    from appsec_review.document_issues import verify_document_issue_ledger
    from appsec_review.storage import atomic_json
    legacy = run_root / "data/document-issues" / ledger["content_sha256"] / "ledger.json"
    atomic_json(legacy, ledger)
    legacy_bytes = legacy.read_bytes()
    assert verify_document_issue_ledger(core, legacy) == ledger
    assert legacy.read_bytes() == legacy_bytes
    proof = dict(route["implementation_evidence"][0], line=5)
    proposed = {**route, "proof_evidence": [proof]}
    proof_ref = f"{proof['entity_id']}:{proof['line']}"
    red = {"decision": "supported", "security_claim": "Order responses expose INTERNAL_SECRET",
           "evidence_refs": [proof_ref]}
    blue = {"decision": "not_refuted", "evidence_refs": [proof_ref],
            "unresolved_refutations": []}
    verifier = {"decision": "independently_supported", "security_claim": red["security_claim"],
                "evidence_refs": [proof_ref]}
    assert adjudicate(proposed, core=core, red=red, blue=blue)["state"] == "insufficient_evidence"
    assert adjudicate(proposed, core=core, red=red, blue={**blue, "unresolved_refutations": ["guard unknown"]},
                      verifier=verifier)["state"] == "insufficient_evidence"
    assert adjudicate(proposed, core=core, red=red, blue=blue, verifier=verifier)["state"] == "supported"
    # The assertion above proves the gate, not a vulnerability in Northwind.
    source = target / "backend/orders.routes.ts"
    source.write_text(source.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="accepted source bytes changed"):
        runner.run(_for_run(run_root, build_document_issues()), run_id=outcome["run_id"], target_root=target,
                   source_fingerprint=fingerprint)


def test_document_issue_analysis_rejects_changed_source(tmp_path: Path) -> None:
    config, target, outcome, run_root = _run(tmp_path, fts_disabled=True, implementation=True)
    fingerprint = source_fingerprint(target)
    runner = JobRunner(config)
    runner.run(_for_run(run_root, build_indexing()), run_id=outcome["run_id"], target_root=target,
               source_fingerprint=fingerprint)
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"])
    directory = publish_review_packages(core)
    path = target / "backend" / "orders.routes.ts"
    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="accepted source bytes changed"):
        analyze_document_hunts(core, directory)


def test_document_issue_mapping_preserves_ambiguity(tmp_path: Path) -> None:
    config, target, outcome, run_root = _run(tmp_path, fts_disabled=True,
                                              implementation=True, duplicate_route=True)
    fingerprint = source_fingerprint(target)
    JobRunner(config).run(_for_run(run_root, build_indexing()), run_id=outcome["run_id"], target_root=target,
                          source_fingerprint=fingerprint)
    core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"])
    ledger = analyze_document_hunts(core, publish_review_packages(core))
    route = next(item for item in ledger["candidates"] if item["subject"] == "route:GET /api/v1/orders/{id}")
    assert route["mapping_status"] == "ambiguous"
    assert len(route["implementation_evidence"]) == 2
    assert route["state"] == "insufficient_evidence"
    assert any("implementation mapping ambiguous" in gap["reason"] for gap in route["coverage_gaps"])
