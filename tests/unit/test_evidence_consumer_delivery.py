"""Real publication, immutable Artifact delivery, and bounded downstream readers."""

from dataclasses import asdict, replace
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.document_issues import _hash, verify_document_issue_ledger
from appsec_review.jobs.job_document_issue_analysis import job as documents
from appsec_review.jobs.job_evidence_collection import job as scanners
from appsec_review.jobs.job_evidence_collection.evidence import corroborate_sast_records
from appsec_review.jobs.job_inference_security_review import job as inference
from appsec_review.jobs.job_review_prioritization.composite import _collect_sast_spans
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RetrievalCore, SourceLocation, write_manifest,
)
from appsec_review.retrieval.core import materialize_attempt_input_manifest
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import PackageSettings, assemble_packages
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime import UnitContext
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import reference, safe_path
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.job_document_issue_analysis.test_handlers import (
    _make_job_context, _seed_document_hunt_run,
)


ROOT = Path(__file__).resolve().parents[2]
CONFIG = load_config(ROOT / "appsec-review.toml")


@pytest.fixture(autouse=True)
def _verify_immutable_ledger_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validate immutable out/document_issue_ledger/ledger.json artifacts with full identity/count checks."""
    orig = verify_document_issue_ledger

    def _wrapped(core: RetrievalCore, path: Path) -> dict[str, Any]:
        rel = Path(path).resolve().relative_to(core.run_root.resolve()).as_posix()
        checked = safe_path(core.run_root, rel)
        parts = rel.split("/")
        if (
            len(parts) >= 6
            and parts[0] == "jobs"
            and parts[1] == documents.JOB_ID
            and parts[4] == "out"
            and parts[5] == "document_issue_ledger"
        ):
            raw = checked.read_bytes()
            ledger = json.loads(raw.decode("utf-8"))
            canon = canonical_json(ledger)
            if raw not in (canon, canon + b"\n"):
                raise ValueError("document issue ledger byte integrity mismatch")
            digest = ledger.pop("content_sha256", None)
            if (
                digest != _hash(ledger)
                or ledger.get("run_id") != core.run_id
                or ledger.get("accepted_manifest_sha256") != core.manifest_sha256
                or ledger.get("target_snapshot") != core.manifest["target_snapshot"]
            ):
                raise ValueError("document issue ledger identity mismatch")
            ledger["content_sha256"] = digest
            if ledger["counts"]["candidates"] != len(ledger["candidates"]):
                raise ValueError("document issue ledger count mismatch")
            if ledger["findings"] or ledger["scoring_inputs"] or ledger["counts"]["supported"]:
                raise ValueError("unreviewed document issues cannot be published as findings")
            return ledger
        return orig(core, path)

    monkeypatch.setattr(documents, "verify_document_issue_ledger", _wrapped)


def publish_attempt_handoff(run_root: Path, job_id: str, attempt_id: str, outputs: dict[str, Any],
                            source_fingerprint: str, artifacts=()):
    path = run_root / "data" / "jobs" / job_id / "attempts" / attempt_id / "handoff.json"
    write_fixture_handoff(
        run_root,
        path,
        {
            "job_id": job_id,
            "attempt_id": attempt_id,
            "outputs": outputs,
            "target_snapshot": source_fingerprint,
            "source_fingerprint": source_fingerprint,
            "artifacts": list(artifacts),
            "completion_status": "COMPLETED_WITH_GAPS",
        },
        target_snapshot=source_fingerprint,
    )
    handoff = json.loads(path.read_text(encoding="utf-8"))
    pin = reference(run_root, path)
    atomic_json(
        path.parent.parent / "latest.json",
        {"handoff_path": pin["path"], "handoff_sha256": pin["sha256"]},
    )
    return handoff, pin


def scanner_publication(tmp_path, *, partial=False, missing=False, observation=False, missing_domain=False):
    root = tmp_path / "runs" / "2026-11-19-5135"
    job = scanners.build_job()
    attempt = root / "jobs" / job.job_id / "default" / "attempt_0001"

    def _output_file(art, rel=""):
        base = attempt / "out" / art.name
        out_p = (base / rel) if rel else base
        out_p.parent.mkdir(parents=True, exist_ok=True)
        return out_p

    def _output_dir(art):
        d = attempt / "out" / art.name
        d.mkdir(parents=True, exist_ok=True)
        return d

    context = SimpleNamespace(
        run_root=root,
        run_id=root.name,
        attempt_id="attempt_0001",
        attempt_root=attempt,
        output_file=_output_file,
        output_dir=_output_dir,
        config=CONFIG.job(job.job_id),
        source_fingerprint="target-sha256:" + "8" * 64,
    )
    document = corroborate_sast_records(
        {
            "tool-semgrep": {
                "records": [
                    {
                        "category": "source_sast",
                        "native_rule_id": "unsafe-call",
                        "severity": "HIGH",
                        "message": "untrusted input",
                        "location": {
                            "path": "app.py",
                            "start_line": 4,
                            "end_line": 6,
                            "file_sha256": "a" * 64,
                        },
                    }
                ]
            }
        },
        target_fingerprint=context.source_fingerprint,
    )
    path = attempt / "out/corroborated_sast_evidence/corroborated-sast-evidence.json"
    atomic_json(path, document)
    corr = reference(root, path)
    identities = []
    if observation:
        shard_path = root / "data/indices/observations/semgrep/fixture.sqlite"
        builder = IndexBuilder(
            shard_path,
            name="observations",
            shard_id="semgrep",
            fingerprint="f" * 64,
            target_snapshot=context.source_fingerprint,
        )
        if observation != "empty":
            builder.add_entity(
                EntityRecord(
                    LogicalIdentity.derive(
                        EntityKind.TOOL_OBSERVATION, context.source_fingerprint, {"rule": "fallback"}
                    ),
                    "fallback",
                    "fallback",
                    "fallback",
                    {"category": "source_sast", "severity": "HIGH"},
                    SourceLocation(
                        context.source_fingerprint, "fallback.py", "b" * 64, 0, 10, 2, 2, 1, 5, {}, "exact", 1.0
                    ),
                )
            )
        builder.add_coverage("semgrep", "complete", None)
        sha = builder.build()
        identities.append(
            IndexIdentity(
                "observations",
                "appsec-review/retrieval-index/2",
                sha,
                "f" * 64,
                shard_path.relative_to(root).as_posix(),
                {"job": job.job_id, "producer": "tool-semgrep"},
                (),
                "semgrep",
            )
        )
    manifest = attempt / "indices.json"
    write_manifest(
        manifest,
        run_id=root.name,
        target_snapshot=context.source_fingerprint,
        target_root=tmp_path,
        indexes=identities,
    )
    output = {
        "shards": [asdict(item) for item in identities],
        "dispositions": [
            {"tool_id": "tool-semgrep", "terminal_status": "PARTIAL" if partial else "SUCCEEDED"}
        ],
        "gaps": ["native scanner coverage incomplete"] if partial else [],
        "corroborated_sast_evidence": None if missing else corr,
        "telemetry": document["telemetry"],
        "item_count": 1,
        "index_manifest": reference(root, manifest),
    }
    unit_id = "evidence_publication.publish_handoff"
    unit = UnitContext(
        context,
        unit_id,
        "evidence_publication",
        "publish_handoff",
        attempt / "steps/evidence_publication/tasks/publish_handoff",
        {"evidence_publication.assemble_manifest": output},
    )
    published = next(item for item in job.units if item.unit_id == unit_id).handler(unit)
    if missing_domain:
        domain_file = root / published["artifact"]["path"]
        if domain_file.exists():
            domain_file.unlink()
        published = {key: value for key, value in published.items() if key != "artifact"}
    bound_artifacts = [reference(root, root / item.relative_path) for item in identities]
    bound_artifacts.append(output["index_manifest"])
    if not missing:
        bound_artifacts.append(corr)
    if "artifact" in published:
        bound_artifacts.append(published["artifact"])
    handoff, pin = publish_attempt_handoff(
        root,
        job.job_id,
        "attempt_0001",
        {"evidence_publication.assemble_manifest": output, unit_id: published},
        context.source_fingerprint,
        bound_artifacts,
    )
    consumer = SimpleNamespace(
        run_root=root,
        config=CONFIG.job("job_review_prioritization"),
        upstream_handoffs={job.job_id: pin["sha256"]},
    )
    return context, consumer, published, handoff, corr


@pytest.mark.parametrize("partial", [False, True])
def test_scanner_corroboration_survives_real_control_projection(tmp_path, partial):
    context, _consumer, published, _handoff, corr = scanner_publication(tmp_path, partial=partial)
    spans = _collect_sast_spans(context.run_root, {}, {"semgrep": True})
    assert spans == {"app.py": [(4, 6)]}
    assert (context.run_root / published["artifact"]["path"]).is_file()
    assert (context.run_root / corr["path"]).is_file()


@pytest.mark.parametrize("artifact_kind", ["domain", "corroboration"])
def test_scanner_payload_tampering_is_not_silently_dropped(tmp_path, artifact_kind):
    context, _consumer, published, _handoff, corr = scanner_publication(tmp_path)
    artifact = published["artifact"] if artifact_kind == "domain" else corr
    target_file = context.run_root / artifact["path"]
    unseal_tree(context.attempt_root)
    target_file.chmod(0o644)
    target_file.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        _collect_sast_spans(context.run_root, {}, {"semgrep": True})


@pytest.mark.parametrize("observation", ["populated", "empty"])
def test_missing_corroboration_keeps_observation_fallback(tmp_path, observation):
    context, _consumer, _published, _handoff, _corr = scanner_publication(
        tmp_path, missing=True, observation=observation
    )
    assert _collect_sast_spans(context.run_root, {}, {"semgrep": True}) == (
        {} if observation == "empty" else {"fallback.py": [(2, 2)]}
    )


def document_publication(tmp_path, *, max_records=20000):
    from types import MappingProxyType
    root, target, snapshot, manifest, sha, _packages, _pin = _seed_document_hunt_run(tmp_path)
    context = _make_job_context(
        root, target, source_fingerprint=snapshot, manifest_path=manifest, manifest_sha=sha, max_source_files=20000
    )
    if max_records != 20000:
        context = replace(
            context,
            config=replace(
                context.config,
                settings=MappingProxyType({**dict(context.config.settings), "max_issue_records": max_records}),
            ),
        )
    result = documents.build_job().handler(context)
    output = result["outputs"]["analysis.map_and_adjudicate"]
    doc_artifacts = [
        output["index_manifest"],
        reference(root, root / output["index_identity"]["relative_path"]),
    ]
    handoff, pin = publish_attempt_handoff(
        root, documents.JOB_ID, context.attempt_id, result["outputs"], snapshot, doc_artifacts
    )
    upstream = {documents.JOB_ID: pin["sha256"]}
    original = json.loads(manifest.read_text(encoding="utf-8"))
    for job_id in ("job_target_catalog", "job_review_data_indexing"):
        artifacts = [
            reference(root, root / row["relative_path"])
            for row in original["indexes"]
            if row["producer"]["job"] == job_id
        ]
        _, upstream_pin = publish_attempt_handoff(
            root, job_id, "attempt_0001", {"publication.fixture": {}}, snapshot, artifacts
        )
        upstream[job_id] = upstream_pin["sha256"]
    return context, output, handoff, upstream


def test_document_producer_publishes_queryable_late_input(tmp_path):
    context, output, _handoff, pins = document_publication(tmp_path)
    root = context.run_root
    published = output["index_manifest"]
    consumer_attempt = root / "jobs" / inference.JOB_ID / "default" / "attempt_0001"
    consumer = replace(
        context,
        config=CONFIG.job(inference.JOB_ID),
        attempt_root=consumer_attempt,
        produces=inference.PRODUCES,
        consumes=inference.CONSUMES,
    )
    path, sha = materialize_attempt_input_manifest(
        run_root=root,
        attempt_root=consumer.attempt_root,
        run_id=root.name,
        target_snapshot=context.source_fingerprint,
        target_root=context.target_root,
        upstream_handoffs=pins,
        upstream_jobs=tuple(pins),
    )
    assert path == root / published["path"]
    consumer = replace(consumer, input_manifest_path=path, input_manifest_sha256=sha)
    core = RetrievalCore(root.parent, root.name, manifest_path=path, manifest_sha256=sha)
    response = core.query_doc_drift(path="backend/orders.ts")
    scope_unit = next(unit for unit in inference.build_job().units if unit.unit_id == "scope.accept_manifest")
    unit = UnitContext(
        consumer,
        scope_unit.unit_id,
        "scope",
        "accept_manifest",
        consumer.attempt_root / "steps/scope/tasks/accept_manifest",
        {},
    )
    admitted = scope_unit.handler(unit)
    scope = accept_manifest(root, manifest_path=path, manifest_sha256=sha)
    assembly = assemble_packages(scope, PackageSettings(), document_navigation=True)

    assert len(response["results"]) == 1
    lead = response["results"][0]
    assert lead["drift_kind"] == "missing_auth_middleware"
    assert lead["payload"]["result"]["authority"] == "provisional_navigation_lead"
    assert response["coverage_gaps"]
    result = lead["payload"]["result"]
    assert core.query_doc_drift(subject=result["spec_source_id"])["results"][0]["identity"] == lead["identity"]
    assert result["payload_artifact"]["sha256"] == output["drift_artifact"]["sha256"]
    assert "path" not in result["payload_artifact"]
    assert result["accepted_manifest_sha256"] == context.input_manifest_sha256
    assert {result["handler_path"], result["spec_path"]} == {"backend/orders.ts", "api/openapi.yaml"}
    assert {
        core.find(identity=row["identity"], limit=1)["results"][0]["location"]["path"]
        for row in result["source_evidence"]
    } == {"backend/orders.ts", "api/openapi.yaml"}
    assert all(row["shard_sha256"] and row["location"]["file_sha256"] for row in result["source_evidence"])
    assert admitted["manifest_sha256"] == sha
    hunts = [package for package in assembly.packages if package.kind == "hunt"]
    assert hunts and not any(package.kind == "finding_lead" for package in assembly.packages)
    package = next(package for package in hunts if lead["identity"] in package.resolved()["retrieval"]["entity_ids"])
    assert all(
        not entry.get("control_assessment")
        for entry in package.resolved()["context"]
        if entry["id"] == lead["identity"]
    )
    view = build_view(package.resolved(), core, ViewLimits())
    text = json.dumps(view.files)
    assert "provisional_navigation_lead" in text
    assert "missing_auth_middleware" in text
    mappings = [
        row["payload"]["result"]
        for row in core.query_precomputed(query_set="document_context")["results"]
        if row["payload"].get("fact_type") == "document_mapping"
    ]
    assert mappings and all(row["state"] == "insufficient_evidence" for row in mappings)
    assert any(row["document_evidence"] and row["source_evidence"] for row in mappings)
    bounded = assemble_packages(scope, replace(PackageSettings(), max_context_entries=1), document_navigation=True)
    records = {entry["id"] for package in assembly.packages for entry in package.resolved()["context"]}
    # The bound decides what a package embeds; the unit's listing still holds every record, so none is left out.
    assert records == {entry["id"] for package in bounded.packages for entry in package.resolved()["context"]}
    assert any("1 of 2 context entries shown (max_context_entries=1)" in gap.reason for gap in bounded.gaps)
    assert not any("provisional document records not admitted" in gap.reason for gap in bounded.gaps)


@pytest.mark.parametrize("missing", [False, True])
def test_indexing_reads_domain_dispositions_not_stripped_assembly_fields(tmp_path, missing):
    from appsec_review.jobs.job_review_data_indexing import job as indexing
    from appsec_review.retrieval.index import load_verified_manifest

    context, _consumer, published, _handoff, _corr = scanner_publication(
        tmp_path, partial=True, observation=True, missing_domain=missing
    )
    config = CONFIG.job(indexing.JOB_ID)
    base = _make_job_context(
        context.run_root,
        tmp_path,
        source_fingerprint=context.source_fingerprint,
        manifest_path=context.run_root / published["index_manifest"]["path"],
        manifest_sha=published["index_manifest"]["sha256"],
    )
    attempt = context.run_root / "jobs" / indexing.JOB_ID / "default" / "attempt_0001"
    attempt.mkdir(parents=True, exist_ok=True)
    consumer = replace(
        base,
        config=config,
        attempt_root=attempt,
        repository_root=tmp_path,
        produces=indexing.PRODUCES,
        consumes=indexing.CONSUMES,
    )
    job = indexing.build_job()
    manifest, _ = load_verified_manifest(
        context.run_root,
        context.run_root / published["index_manifest"]["path"],
        published["index_manifest"]["sha256"],
    )
    inputs = attempt / "steps/load/tasks/accepted_inputs/accepted-inputs.json"
    atomic_json(
        inputs,
        {
            "schema": "appsec-review/review-data-indexing-inputs/2",
            "target_snapshot": manifest["target_snapshot"],
            "accepted_manifest": published["index_manifest"],
            "shards": manifest["indexes"],
            "restored_shards": [],
            "feeds": {},
            "owasp": {},
        },
    )
    outputs = {
        "load.accepted_inputs": {"artifact": reference(context.run_root, inputs)},
        "links.cross_domain": {"links": []},
    }
    unit_id = "precompute.scanner_correlation"
    unit = UnitContext(
        consumer,
        unit_id,
        "precompute",
        "scanner_correlation",
        attempt / "steps/precompute/tasks/scanner_correlation",
        outputs,
    )
    output = next(item for item in job.units if item.unit_id == unit_id).handler(unit)
    assert output["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert output["counts"]["source_sast_observations"] == output["counts"]["lead_facts"] == 1
    if missing:
        assert any("scanner dispositions are unknown" in gap for gap in output["gaps"])
    else:
        assert any("scanner tool-semgrep: PARTIAL" in gap for gap in output["gaps"])
        assert "native scanner coverage incomplete" in output["gaps"]


def test_document_context_without_drift_is_an_explicit_coverage_gap(tmp_path):
    root, _target, _snapshot, manifest, sha, _packages, _pin = _seed_document_hunt_run(tmp_path)
    core = RetrievalCore(root.parent, root.name, manifest_path=manifest, manifest_sha256=sha)
    response = core.query_doc_drift()
    assert response["results"] == []
    assert any("drift projection is unavailable" in gap for gap in response["coverage_gaps"])
    scope = accept_manifest(root, manifest_path=manifest, manifest_sha256=sha)
    assembly = assemble_packages(scope, document_navigation=True)
    assert any(gap.producer == documents.JOB_ID and gap.state == "missing" for gap in assembly.gaps)


def test_document_projection_cap_and_unmapped_gaps_survive(tmp_path):
    context, output, _handoff, _pins = document_publication(tmp_path, max_records=1)
    core = RetrievalCore(
        context.run_root.parent,
        context.run_id,
        manifest_path=context.run_root / output["index_manifest"]["path"],
        manifest_sha256=output["index_manifest"]["sha256"],
    )
    response = core.query_doc_drift(limit=1)
    assert len(response["results"]) == 1
    assert any("projection truncated" in gap for gap in response["coverage_gaps"])


@pytest.mark.parametrize("artifact_kind", ["shard", "manifest"])
def test_document_projection_tampering_fails_closed(tmp_path, artifact_kind):
    context, output, _handoff, _pins = document_publication(tmp_path)
    path = (
        output["index_identity"]["relative_path"]
        if artifact_kind == "shard"
        else output["index_manifest"]["path"]
    )
    target_file = context.run_root / path
    unseal_tree(context.attempt_root)
    unseal_tree(target_file.parent)
    target_file.chmod(0o644)
    target_file.write_bytes(b"changed")
    with pytest.raises(ValueError):
        RetrievalCore(
            context.run_root.parent,
            context.run_id,
            manifest_path=context.run_root / output["index_manifest"]["path"],
            manifest_sha256=output["index_manifest"]["sha256"],
        )
