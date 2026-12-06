"""Tiny original producer publications; no review job, model, target or container execution."""
from dataclasses import asdict
import json
from pathlib import Path
from types import SimpleNamespace
import tomllib

from appsec_review.config.inference_review import DecisionAuditSettings
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.accepted_review import AUDIT_SOURCE_ARTIFACTS
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, write_manifest
from appsec_review.review.decision_audit import contracts as audit_contracts
from appsec_review.review.decision_audit.reader import REVIEW_JOB, _authority_sources, _BoundReader
from appsec_review.runtime.artifacts import (
    GapStreamWriter, flip_current_symlink, write_instance_status, write_run_metadata,
)
from appsec_review.storage import atomic_json, file_sha256

ROOT = Path(__file__).resolve().parents[3]
GATE = "job_final_publication_gate"
DOSSIER = "job_dossier_publication"
OPENVEX = "job_openvex_export"
SCANNER = ("job_evidence_collection", "static_tool_observations", "observations", "scanner-fixture")
POST_BUILD = ("job_post_build_security_assessment", "build_security", "build_security", "hardening-fixture")
HISTORY = ("job_source_history_analysis", "history_signals", "history", "history-fixture")


class SourceRun:
    def __init__(self, base: Path, *, run_id: str = "audit-source-run"):
        self.root = base.resolve() / run_id
        self.target = "fixture-target"
        jobs = sorted({
            REVIEW_JOB,
            GATE,
            DOSSIER,
            OPENVEX,
            HISTORY[0],
            *(artifact.job for artifact in AUDIT_SOURCE_ARTIFACTS),
        })
        config = {
            "build_capture": tomllib.loads((ROOT / "appsec-review.toml").read_text())["build_capture"],
            "jobs": {name: {"name": name, "settings": {}, "workers": 1, "steps": {}} for name in jobs},
        }
        resolved_path = self.root / "data/configuration/resolved.json"
        atomic_json(resolved_path, config)
        resolved_sha = file_sha256(resolved_path)
        atomic_json(self.root / "data/configuration/manifest.json", {"resolved_sha256": resolved_sha})
        write_run_metadata(
            self.root,
            run_id=run_id,
            target_sha=self.target,
            resolved_config_sha256=resolved_sha,
            profile="fixture",
            target_root=str(self.root / "unavailable-checkout"),
        )

    def publish(self, producer: str, outputs: dict, *, instance: str = "default", attempt: str = "attempt_0001",
                upstream=None, artifacts=(), target: str | None = None, declarations=None):
        del declarations, artifacts
        snapshot = target or self.target
        instance_dir = self.root / "jobs" / producer / instance
        attempt_dir = instance_dir / attempt
        (attempt_dir / "out").mkdir(parents=True, exist_ok=True)
        resolved_sha = file_sha256(self.root / "data/configuration/resolved.json")
        upstream_map = dict(upstream or {})
        atomic_json(attempt_dir / "claim.json", {
            "schema": "appsec-review/attempt-claim/2",
            "run_id": self.root.name,
            "job_id": producer,
            "instance": instance,
            "attempt_id": attempt,
            "attempt_path": attempt_dir.relative_to(self.root).as_posix(),
            "source_fingerprint": snapshot,
            "evidence_target_snapshot": snapshot,
            "resolved_config_sha256": resolved_sha,
            "job_config_sha256": "0" * 64,
            "upstream_attempts": upstream_map,
            "upstream_handoff_sha256": upstream_map,
        })
        GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=producer).close()
        atomic_json(attempt_dir / "result.json", {"schema": "appsec-review/unit-execution/2",
            "status": "SUCCEEDED", "outputs": outputs})
        write_instance_status(
            attempt_dir,
            run_id=self.root.name,
            job_id=producer,
            instance=instance,
            attempt_id=attempt,
            terminal_status="SUCCEEDED",
            source_fingerprint=snapshot,
            job_config_sha256="0" * 64,
            resolved_config_sha256=resolved_sha,
            started_at="2026-01-01T00:00:00Z",
            completed_at="2026-01-01T00:00:01Z",
            duration_ms=1000,
        )
        flip_current_symlink(instance_dir, attempt)
        accepted = accepted_handoff(self.root, producer)
        assert accepted is not None
        return accepted

    def source(self, specification, *, instance: str = "default", attempt: str = "attempt_0001",
               target: str | None = None, upstream=None):
        producer, kind, index, shard_id = specification
        target = target or self.target
        declarations = ARTIFACTS_BY_JOB[producer]
        declaration = next(row for row in declarations if row.name == kind)
        manifest_decl = next(
            (row for row in declarations if row.kind == "json"),
            declaration,
        )
        attempt_dir = self.root / "jobs" / producer / instance / attempt
        path = attempt_dir / "out" / declaration.name / f"{shard_id}-{attempt}.sqlite"
        identity = LogicalIdentity.derive(
            EntityKind.TOOL_OBSERVATION, target, {"producer": producer, "attempt": attempt})
        payload = ({"producer": "deterministic-build-security-rules", "check_id": "fixture",
                    "status": "FAIL"} if producer == POST_BUILD[0] else
                   {"tool_id": "tool-semgrep", "category": "source_sast", "native_severity": "HIGH"})
        builder = IndexBuilder(path, name=index, fingerprint="a" * 64, target_snapshot=target, shard_id=shard_id)
        builder.add_entity(EntityRecord(identity, "fixture", "fixture", "Synthetic original observation", payload))
        builder.add_coverage("fixture", "complete", None)
        shard = IndexIdentity(
            index, "appsec-review/retrieval-index/2", builder.build(), "a" * 64,
            path.relative_to(self.root).as_posix(),
            {"job": producer, "instance": instance, "unit": (declaration.step or "publish") + ".fixture"},
            (), shard_id)
        manifest_path = attempt_dir / "out" / manifest_decl.name / f"{shard_id}-{attempt}.manifest.json"
        write_manifest(manifest_path, run_id=self.root.name, target_snapshot=target,
                       target_root=str(self.root / "unavailable-checkout"), indexes=(shard,))
        step_name = declaration.step or "publish"
        accepted = self.publish(
            producer,
            {f"{step_name}.fixture": {
                "index_manifest": artifact_ref(self.root, manifest_path),
                "index_identity": asdict(shard),
            }},
            instance=instance,
            attempt=attempt,
            upstream=upstream,
            target=target,
        )
        return SimpleNamespace(
            accepted=accepted,
            artifact=declaration,
            shard=shard,
            source=audit_contracts.SourceRef(
                self.root.name,
                shard.relative_path,
                shard.sha256,
                audit_contracts.Link(identity.value, None),
                (audit_contracts.EvidenceUse.READ,),
            ),
        )

    def review(self, sources, *, upstream=None):
        indexing_dir = self.root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001"
        manifest_path = indexing_dir / "out" / "index_manifest" / "audit-scope.json"
        write_manifest(manifest_path, run_id=self.root.name, target_snapshot=self.target,
                       target_root=str(self.root / "unavailable-checkout"), indexes=tuple(row.shard for row in sources))
        self.publish("job_review_data_indexing", {
            "acceptance.publish_handoff": {"index_manifest": artifact_ref(self.root, manifest_path)},
        })
        scope_path = (
            self.root
            / f"jobs/{REVIEW_JOB}/default/attempt_0001/out/accepted_scope/accepted-scope.json"
        )
        atomic_json(scope_path, {
            "run_id": self.root.name,
            "target_snapshot": self.target,
            "manifest_path": manifest_path.relative_to(self.root).as_posix(),
            "manifest_sha256": file_sha256(manifest_path),
            "shards": [{"name": row.shard.name, "shard_id": row.shard.shard_id,
                        "sha256": row.shard.sha256} for row in sources],
        })
        pins = {row.accepted.job_id: row.accepted.sha256 for row in sources} if upstream is None else upstream
        return self.publish(
            REVIEW_JOB,
            {"scope.accept_manifest": {"artifact": artifact_ref(self.root, scope_path)}},
            upstream=pins,
        )

    def read_original(self, source):
        accepted = accepted_handoff(self.root, REVIEW_JOB)
        assert accepted is not None
        reader = _BoundReader(self.root, accepted.handoff, DecisionAuditSettings())
        scope = reader.document(accepted.handoff["outputs"]["scope.accept_manifest"]["artifact"])
        _authority_sources(reader, accepted.handoff["outputs"], scope, {"cells": {}})
        data = reader.read(source.source.to_dict())
        return data, reader.receipts[source.source.path]
