"""Shared unit-test fixture helpers for job_owasp_control_assessment."""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from appsec_review.config import AppConfig, load_config
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_owasp_control_assessment import build_job
from appsec_review.jobs.job_owasp_control_assessment.job import CONSUMES, PRODUCES
from appsec_review.observability.events import EventLog, PipelineLog
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA
from appsec_review.retrieval.core import resolve_accepted_manifest
from appsec_review.runtime import JobContext
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import (
    SharedArtifacts,
    publication_scope as _base_publication_scope,
    publication_scope_for_owner,
)
from tests.fixtures.inference_review import builder
from tests.handoff_fixture import write_fixture_handoff

ROOT = Path(__file__).resolve().parents[3]

DEFAULT_SVC_SOURCE = (
    "def lookup(cursor, name):\n"
    "    return cursor.execute('SELECT id FROM users WHERE name = ?', (name,))\n"
)
NATIVE_IO_SOURCE = (
    "#include <stdio.h>\n"
    "#include <stdlib.h>\n"
    "#include <syslog.h>\n"
    "int io_handle(const char *path, size_t n) {\n"
    "  char *buf = (char *)malloc(n * 4);\n"
    "  FILE *fp = fopen(path, \"r\");\n"
    "  if (fp == NULL) {\n"
    "    perror(\"open\");\n"
    "    free(buf);\n"
    "    return -1;\n"
    "  }\n"
    "  syslog(1, \"%s\", path);\n"
    "  fclose(fp);\n"
    "  free(buf);\n"
    "  return 0;\n"
    "}\n"
)


def _base_app_config() -> AppConfig:
    return load_config(ROOT / "appsec-review.toml")


@dataclass(frozen=True)
class _ClaimAwareArtifacts(SharedArtifacts):
    @property
    def attempt_id(self) -> str:
        return str(self.actor.get("attempt_id", "-"))

    def _claim(self) -> dict[str, Any]:
        claim_path = self.attempt_root / "claim.json"
        if not claim_path.is_file():
            return {}
        return json.loads(claim_path.read_text(encoding="utf-8"))


@contextmanager
def publication_scope(context: JobContext):
    with _base_publication_scope(context):
        owner = _ClaimAwareArtifacts(
            run_root=Path(context.run_root),
            attempt_root=Path(context.attempt_root),
            actor={
                "run_id": context.run_id,
                "job_id": context.config.job_id,
                "attempt_id": context.attempt_id,
                "orchestration": dict(context.orchestration),
            },
            context=context,
        )
        with publication_scope_for_owner(owner):
            yield


class ScriptedAssessment:
    def __init__(self, outcome: str = "not_satisfied") -> None:
        self.outcome = outcome
        self.calls: list[Any] = []

    def __call__(self, request: Any, **_kwargs: Any) -> ModelResult:
        self.calls.append(request)
        evidence_by_id = request.task_input.get("evidence") or {}
        rationale = (
            "WORKER_ONLY_REASON: bounded worker assessment."
            if request.role == "control_assessor"
            else "Independent reviewer assessment."
        )
        results = []
        for pkg in request.task_input.get("packages", ()):
            obligations = []
            for ob in pkg.get("proof_obligations", ()):
                if not ob.get("supported"):
                    continue
                refs = [
                    evidence_by_id[eid]["reference"]
                    for eid in ob.get("evidence_ids", ())
                    if eid in evidence_by_id
                    and isinstance(evidence_by_id[eid], Mapping)
                    and "reference" in evidence_by_id[eid]
                ]
                chosen = self.outcome if refs else "cannot_verify"
                obligations.append(
                    {
                        "obligation_id": ob["obligation_id"],
                        "subject_id": ob["subject_id"],
                        "outcome": chosen,
                        "rationale": rationale,
                        "supporting": refs[:1] if chosen == "satisfied" else [],
                        "contradictory": refs[:1] if chosen == "not_satisfied" else [],
                        "assumptions": [],
                        "evidence_requests": [],
                        "hypotheses": [],
                        "limitations": [],
                    }
                )
            results.append({"row_id": pkg["row_id"], "obligations": obligations})
        return ModelResult({"schema": TURN_SCHEMA, "action": "final", "results": results})


def accepted_fixture(
    tmp_path: Path,
    *,
    source: str | None = None,
    facets: bool | str = True,
    extra_files: Mapping[str, tuple[str, str]] | None = None,
) -> SimpleNamespace:
    patched_files = dict(builder.FILES)
    patched_files["svc/api/handler.py"] = ("Python", source if source is not None else DEFAULT_SVC_SOURCE)
    if extra_files:
        patched_files.update(extra_files)
    omit = (
        "semgrep",
        "opengrep",
        "codeql",
        "osv",
        "ci",
        "priority",
        "history",
        "scanner_correlation",
        "dependency_advisories",
        "reference_intelligence",
    )
    with patch.dict(builder.FILES, patched_files, clear=True):
        fx = builder.build_accepted_index_set(
            tmp_path,
            omit=omit,
            omit_feeds=builder.FEEDS,
            stale_feeds=(),
            publish_v1_packages=False,
            facets=facets,
        )
    manifest_path, manifest_sha256 = resolve_accepted_manifest(fx.run_root)
    return SimpleNamespace(
        runs_dir=fx.runs_dir,
        run_id=fx.run_id,
        run_root=fx.run_root,
        target_root=fx.target,
        target_snapshot=fx.snapshot,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha256,
    )


def context_for(
    fixture: SimpleNamespace,
    *,
    mode: str = "assessment",
    attempt: int = 1,
    asvs_level: int | None = None,
    max_batch_size: int | None = None,
) -> JobContext:
    app_cfg = _base_app_config()
    base_job_cfg = app_cfg.job("job_owasp_control_assessment")
    settings = deepcopy(dict(base_job_cfg.settings))
    settings["mode"] = mode
    if asvs_level is not None:
        settings["asvs_level"] = asvs_level
    if max_batch_size is not None:
        settings["max_batch_size"] = max_batch_size
    if mode == "assessment":
        settings["asvs_level"] = asvs_level if asvs_level is not None else 1
        settings["model"] = {**dict(settings["model"]), "enabled": True}
    else:
        settings["model"] = {**dict(settings["model"]), "enabled": False}
        reviewer_name = settings["reviewer_profile"]
        settings["models"] = {
            **dict(settings["models"]),
            reviewer_name: {**dict(settings["models"][reviewer_name]), "enabled": False},
        }
    job_cfg = replace(base_job_cfg, settings=settings)

    attempt_id = f"attempt_{attempt:04d}"
    attempt_root = (
        fixture.run_root
        / "jobs"
        / "job_owasp_control_assessment"
        / "default"
        / attempt_id
    )
    (attempt_root / "out").mkdir(parents=True, exist_ok=True)
    atomic_json(
        attempt_root / "claim.json",
        {
            "schema": "appsec-review/attempt-claim/2",
            "run_id": fixture.run_id,
            "job_id": "job_owasp_control_assessment",
            "instance": "default",
            "attempt_id": attempt_id,
            "attempt_path": attempt_root.relative_to(fixture.run_root).as_posix(),
            "source_fingerprint": fixture.target_snapshot,
            "evidence_target_snapshot": fixture.target_snapshot,
        },
    )
    event_log = EventLog(
        attempt_root / "events.jsonl",
        pipeline=PipelineLog(fixture.run_root),
        base={
            "run_id": fixture.run_id,
            "job_id": "job_owasp_control_assessment",
            "attempt_id": attempt_id,
        },
    )
    return JobContext(
        run_id=fixture.run_id,
        attempt_id=attempt_id,
        trigger="unit-test",
        repository_root=ROOT,
        run_root=fixture.run_root,
        attempt_root=attempt_root,
        metadata_root=attempt_root / "metadata",
        orchestration={"system": "unit"},
        config=job_cfg,
        events=event_log,
        target_root=fixture.target_root,
        source_fingerprint=fixture.target_snapshot,
        evidence_target_snapshot=fixture.target_snapshot,
        input_manifest_path=fixture.manifest_path if mode == "assessment" else None,
        input_manifest_sha256=fixture.manifest_sha256 if mode == "assessment" else None,
        produces=PRODUCES,
        consumes=CONSUMES,
    )


def _publish_accepted_handoff(
    fixture: SimpleNamespace,
    ctx: JobContext,
    outputs: Mapping[str, Any],
) -> Path:
    handoff_out = ctx.attempt_root / "handoff-payload.json"
    snap = getattr(fixture, "target_snapshot", None) or getattr(fixture, "snapshot")
    return write_fixture_handoff(
        fixture.run_root,
        handoff_out,
        {
            "job_id": "job_owasp_control_assessment",
            "run_id": fixture.run_id,
            "attempt_id": ctx.attempt_id,
            "source_fingerprint": snap,
            "target_snapshot": snap,
            "outputs": dict(outputs),
        },
        target_snapshot=snap,
    )


def publish_owasp_records(fixture, records: list[dict], *, mode: str = "assessment") -> dict:
    """Publish synthetic OWASP control-result records into immutable job output."""
    from appsec_review.owasp_workbench import indexes
    from appsec_review.review.scope import accept_manifest
    from appsec_review.storage.validation import validation_scope

    scope = accept_manifest(fixture.run_root)
    shard = indexes.publish_shard(
        fixture.run_root,
        family="control-result",
        shard_id="downstream-test",
        records=records,
        fingerprint_inputs={"test": "owasp-downstream"},
    )
    manifest = indexes.publish_manifest(
        fixture.run_root,
        run_id=fixture.run_id,
        shards=[shard],
        accepted_upstream_manifest={
            "path": scope.manifest_path.relative_to(fixture.run_root).as_posix(),
            "sha256": scope.manifest_sha256,
        },
        configuration_sha256="b" * 64,
        assessment_mode=mode,
    )
    attempt_id = "attempt_0001"
    handoff_path = (
        fixture.run_root
        / "jobs"
        / "job_owasp_control_assessment"
        / "default"
        / attempt_id
        / "handoff-payload.json"
    )
    outputs = {
        "publication.publish_handoff": {
            "index_manifest": {"path": manifest["path"], "sha256": manifest["sha256"]},
            "terminal_status": "SUCCEEDED",
        }
    }
    snap = getattr(fixture, "target_snapshot", None) or getattr(fixture, "snapshot")
    with validation_scope(fixture.run_root):
        write_fixture_handoff(
            fixture.run_root,
            handoff_path,
            {
                "job_id": "job_owasp_control_assessment",
                "attempt_id": attempt_id,
                "source_fingerprint": snap,
                "outputs": outputs,
                "artifacts": [
                    {"path": manifest["path"], "sha256": manifest["sha256"]},
                    {"path": shard["path"], "sha256": shard["sha256"]},
                ],
            },
            target_snapshot=snap,
        )
    return manifest


def project_and_assemble(fixture):
    """Project an accepted OWASP publication into a downstream retrieval manifest and assemble packages."""
    import json
    from appsec_review.storage import file_sha256
    from appsec_review.indexing import products
    from appsec_review.indexing.derive import publish_derived
    from appsec_review.indexing.store import ShardSet
    from appsec_review.jobs.job_review_data_indexing.job import owasp_status
    from appsec_review.retrieval import IndexIdentity, RetrievalCore, write_manifest
    from appsec_review.review.lead_families import collect_leads
    from appsec_review.review.packages import assemble_packages
    from appsec_review.review.scope import accept_manifest
    from appsec_review.storage.validation import validation_scope
    from tests.test_owasp_downstream import DownstreamArtifacts, _LazyViews

    root = fixture.run_root
    with validation_scope(root):
        scope = accept_manifest(root)
        publication = owasp_status(root)
        store = ShardSet(root, scope.shards)
        rule = products.product_rule("control_evidence")
        context = products.ProductContext(
            root, scope.target_snapshot, store, {}, {}, publication, 1000, rule.version
        )
        derived = rule.build(context, rule.select(store))
        projection = publish_derived(
            root,
            index="precomputed",
            shard_id="owasp-control-evidence",
            job_id="job_review_data_indexing",
            unit_id="owasp-downstream",
            rule="control_evidence",
            rule_version=rule.version,
            snapshot=scope.target_snapshot,
            inputs={"owasp": publication["manifest_sha256"], "manifest": scope.manifest_sha256},
            build=lambda: derived,
            producer={"query_set": "control_evidence"},
        )
        identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in scope.shards]
        raw = dict(projection["index_identity"])
        identities.append(IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}))
        upstream = {"path": scope.manifest_path.relative_to(root).as_posix(), "sha256": scope.manifest_sha256}
        path = root / "data" / "indices" / "manifests" / f"owasp-downstream-{projection['fingerprint']}.json"
        original_manifest = json.loads(scope.manifest_path.read_text(encoding="utf-8"))
        write_manifest(
            path,
            run_id=scope.run_id,
            target_snapshot=scope.target_snapshot,
            target_root=Path(original_manifest["target_root"]),
            indexes=identities,
            upstream_manifests=[upstream],
        )
        rel_manifest = path.relative_to(root).as_posix()
        rel_shard = str(raw["relative_path"])
        write_fixture_handoff(
            root,
            root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0002" / "result.json",
            {
                "job_id": "job_review_data_indexing",
                "attempt_id": "attempt_0002",
                "source_fingerprint": scope.target_snapshot,
                "outputs": {
                    "acceptance.accept_index_set": {
                        "manifest": {"path": rel_manifest, "sha256": file_sha256(path)},
                    }
                },
                "artifacts": [
                    {"path": rel_manifest, "sha256": file_sha256(path)},
                    {"path": rel_shard, "sha256": file_sha256(root / rel_shard)},
                ],
            },
            target_snapshot=scope.target_snapshot,
        )
        projected_scope = accept_manifest(root)
        collection = collect_leads(projected_scope)
        assembly = assemble_packages(projected_scope, collection=collection)
        core = RetrievalCore(root.parent, root.name)
        views = _LazyViews(tuple(assembly.packages), core)
        rows = tuple(
            projected_scope.store.entities(
                projected_scope.producer("control_evidence").shards,
                kinds=("precomputed_fact",),
            )
        )
        return DownstreamArtifacts(
            derived, projection, rows, projected_scope, collection, assembly, core, views
        )


def execute(
    fixture: SimpleNamespace,
    transport: Any,
    *,
    publish_handoff: bool = False,
    asvs_level: int | None = None,
    max_batch_size: int | None = None,
) -> dict[str, Any]:
    ctx = context_for(fixture, asvs_level=asvs_level, max_batch_size=max_batch_size)
    built = build_job(infer=transport)
    with publication_scope(ctx):
        for validator in built.input_validators:
            validator(ctx, None)
        res = built.execute(ctx)
    assert not res["failed_units"], f"failed units: {res['failed_units']}"
    outputs = dict(res["outputs"])
    if publish_handoff:
        _publish_accepted_handoff(fixture, ctx, outputs)
    return outputs
