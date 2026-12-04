from __future__ import annotations

from collections.abc import Iterator
from collections.abc import Mapping as _MappingBase
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import traceback
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping, TypeVar

from appsec_review.config import AppConfig
from appsec_review.config.assurance import AssuranceMode
from appsec_review.inference.recording import unit_scope
from appsec_review.observability import EventLog, PipelineLog
from appsec_review.observability.spans import configure_operation_sampling, operation_span
from appsec_review.retrieval.index import MANIFEST_SCHEMA as RETRIEVAL_MANIFEST_SCHEMA
from appsec_review.retrieval.core import materialize_attempt_input_manifest
from appsec_review.runtime.resume import ResumePlanner, job_config_sha256
from appsec_review.runtime.datasets import dataset_contract
from appsec_review.runtime.handoff import build_outcomes, collect_artifacts, execution_status
from appsec_review.interchange import HANDOFF_SCHEMA, handoff_input_projection, input_set_sha256
from appsec_review.runtime.job import Job, JobContext
from appsec_review.runtime.units import UnitContext, UnitExecutor
from appsec_review.interchange import ATTEMPT_STATUS_SCHEMA, TASK_RECEIPT_SCHEMA
from appsec_review.runtime import execution_safety as safety
from appsec_review.storage import RunStore, FileLock, LockUnavailable, atomic_bytes, atomic_json, file_sha256
from appsec_review.storage.shared import (
    immutable_bytes, publication_scope, reference, safe_path, verify_handoff, verify_reference,
)
from appsec_review.storage.validation import (
    ValidationContext, _ACTIVE as _ACTIVE_VALIDATION, current_validation, validation_scope,
)
from appsec_review.storage import canonical_json


_PREPARED_VALIDATION: ContextVar[ValidationContext | None] = ContextVar("prepared_validation", default=None)


class _LazyUnitOutputs(_MappingBase[str, Mapping[str, Any]]):
    """Lazily decode SHA-256-verified predecessor unit results on first read."""

    __slots__ = ("_run_root", "_entries", "_decoded")

    def __init__(self, run_root: Path, entries: Mapping[str, tuple[Path, str]]) -> None:
        self._run_root = run_root
        self._entries: dict[str, tuple[Path, str]] = dict(entries)
        self._decoded: dict[str, Mapping[str, Any]] = {}

    def __getitem__(self, key: str) -> Mapping[str, Any]:
        if key not in self._entries:
            raise KeyError(key)
        cached = self._decoded.get(key)
        if cached is not None:
            return cached
        result_path, expected_sha256 = self._entries[key]
        verified_path = safe_path(self._run_root, result_path.relative_to(self._run_root).as_posix())
        if not verified_path.is_file():
            raise ValueError(f"completed unit result changed: {key}")
        raw = verified_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError(f"completed unit result changed: {key}")
        decoded = json.loads(raw.decode("utf-8"))
        self._decoded[key] = decoded
        return decoded

    def get(self, key: str, default: Any = None) -> Any:
        if key not in self._entries:
            return default
        return self[key]

    def __contains__(self, key: object) -> bool:
        return key in self._entries

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:
        return f"_LazyUnitOutputs(keys={tuple(self._entries)!r})"



@contextmanager
def _attempt_preparation_validation(run_root: Path):
    existing = current_validation(run_root)
    if existing is not None:
        yield existing
        return
    saved = _PREPARED_VALIDATION.get()
    if saved is not None and saved.run_root == run_root.resolve():
        token = _ACTIVE_VALIDATION.set(saved)
        try:
            yield saved
        finally:
            _ACTIVE_VALIDATION.reset(token)
        return
    with validation_scope(run_root) as context:
        yield context


def _accepted_retrieval_manifest(run_root: Path, manifests: list[Mapping[str, Any]]):
    selected = None
    for manifest in manifests:
        manifest_path = (run_root / str(manifest.get("path", ""))).resolve()
        if run_root.resolve() not in manifest_path.parents or not manifest_path.is_file():
            raise ValueError("index manifest path escapes run or is unavailable")
        if file_sha256(manifest_path) != manifest.get("sha256"):
            raise ValueError("index manifest artifact hash mismatch")
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
        if document.get("schema") == RETRIEVAL_MANIFEST_SCHEMA:
            selected = manifest, manifest_path
    return selected


_T = TypeVar("_T")


class JobRunner:
    def __init__(self, config: AppConfig):
        self.config = config
        self.runs = RunStore(config.runtime.runs_dir)
        configure_operation_sampling(
            progress_interval_seconds=getattr(config.runtime, "operation_progress_interval_seconds", 60.0),
            sample_interval_seconds=getattr(config.runtime, "operation_sample_interval_seconds", 1.0))

    def _bind_configuration(self, run_root) -> None:
        destination = run_root / "data" / "configuration"
        manifest_path = destination / "manifest.json"
        safety_path = destination / "execution-safety.json"
        envelope = safety.current_policy()
        from appsec_review.runtime.repair import check_successor
        check_successor(self.config, run_root, envelope)
        if safety_path.exists():
            if envelope != json.loads(safety_path.read_text(encoding="utf-8")):
                raise ValueError("run is bound to another execution safety policy")
        elif envelope is not None:
            if manifest_path.exists():
                raise ValueError("legacy run cannot acquire a new execution safety policy")
            atomic_json(safety_path, envelope)
        if envelope is not None:
            safety.bind_run(run_root.name)
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest.get("resolved_sha256") != self.config.resolved_sha256:
                from appsec_review.runtime.configuration import (
                    candidate_configuration_changes, configuration_snapshot,
                )
                candidate_configuration_changes(self.config, run_root)
                from appsec_review.runtime.repair import bind_release
                bind_release(self.config, run_root)
                # Only admit_repair publishes an effective configuration revision.
                configuration_snapshot(run_root, self.config.resolved_sha256)
            if file_sha256(destination / "appsec-review.toml") != manifest.get("source_sha256"):
                raise ValueError("run-owned configuration hash mismatch")
            if file_sha256(destination / "resolved.json") != manifest["resolved_sha256"]:
                raise ValueError("run-owned resolved configuration hash mismatch")
            if (self.config.host_pins is not None and
                    file_sha256(destination / "host-pins.toml") != self.config.host_pins.sha256):
                raise ValueError("run-owned host-pins hash mismatch")
            from appsec_review.runtime.repair import bind_release
            bind_release(self.config, run_root)
            return
        destination.mkdir(parents=True, exist_ok=True)
        atomic_bytes(destination / "appsec-review.toml", self.config.source_path.read_bytes())
        atomic_bytes(destination / "resolved.json", self.config.resolved_json)
        if self.config.host_pins is not None:
            atomic_bytes(destination / "host-pins.toml", self.config.host_pins.content)
        source_layers = []
        for name, source_path, expected in (("profile", self.config.profile_path, self.config.profile_sha256),
                                            ("overlay", self.config.overlay_path, self.config.overlay_sha256)):
            if source_path is None:
                continue
            import hashlib
            content = source_path.read_bytes()
            if hashlib.sha256(content).hexdigest() != expected:
                raise ValueError("configuration source layer changed before run admission")
            filename = name + ".toml"
            atomic_bytes(destination / filename, content)
            source_layers.append({"file": filename, "sha256": expected})
        atomic_json(manifest_path, {
            "source_layers": source_layers,
            "schema": "appsec-review/run-configuration/2",
            "failure_finalization": "appsec-review/split-failure-finalization/1",
            "source_sha256": self.config.source_sha256,
            "resolved_sha256": self.config.resolved_sha256,
            "sources": [dict(layer) for layer in self.config.layers],
            "selection": {"profile": self.config.profile,
                          "overlay": str(self.config.overlay_path) if self.config.overlay_path else None,
                          "compiler_target": self.config.compiler_target.value,
                          "source": self.config.selection_source},
            "resolved": {"path": "resolved.json", "sha256": self.config.resolved_sha256},
        })
        from appsec_review.runtime.repair import bind_release
        bind_release(self.config, run_root)

    def _context_from_claim(self, job: Job, claim: Mapping[str, Any], *,
                            allow_operational_changes: bool = False) -> JobContext:
        safety.check_running()
        safety_path = self.runs.resolve(str(claim["run_id"])) / "data/configuration/execution-safety.json"
        if safety_path.exists() and json.loads(safety_path.read_text()) != safety.current_policy():
            raise ValueError("attempt execution safety identity differs from its frozen run")
        policy = self.config.review_policy
        if "review_policy" not in claim and policy.mode is not AssuranceMode.STRICT:
            raise ValueError("legacy attempt requires strict re-admission before managed assurance")
        if "review_policy" in claim and claim["review_policy"] != policy.view():
            from appsec_review.config.operational import configuration_compatible
            if not configuration_compatible({"review_policy": claim["review_policy"]},
                                            {"review_policy": policy.view()}):
                raise ValueError("attempt claim review authority differs from frozen configuration")
        run_root = self.runs.resolve(str(claim["run_id"]))
        if not claim.get("reused") and claim.get("component_identities") != job.identities(
                self.config.runtime.repository_root, self.config.review_policy.releases):
            raise ValueError("attempt implementation differs from the deployed release")
        if not claim.get("reused") and "deployment_identity" in claim:
            from appsec_review.runtime.repair import deployment_identity
            if claim["deployment_identity"] != deployment_identity(self.config.runtime.repository_root):
                raise ValueError("attempt image/script identity differs from the deployed release")
        configuration_matches_current = claim.get("resolved_config_sha256") == self.config.resolved_sha256
        if not configuration_matches_current and (claim.get("reused") or allow_operational_changes):
            from appsec_review.runtime.configuration import configuration_matches
            configuration_matches_current = configuration_matches(
                self.config, run_root, claim["resolved_config_sha256"])
        if not configuration_matches_current and not claim.get("reused"):
            # An in-flight attempt keeps its claimed configuration and development snapshots when the
            # operator changes only development overrides; the change applies to fresh attempts.
            import hashlib
            from appsec_review.config.development import development_only_change
            from appsec_review.runtime.configuration import configuration_snapshot
            if hashlib.sha256(self.config.resolved_json).hexdigest() != self.config.resolved_sha256:
                raise ValueError("candidate configuration bytes do not match their identity")
            try:
                claimed_snapshot = configuration_snapshot(run_root, claim["resolved_config_sha256"])
            except ValueError:
                configuration_matches_current = False
            else:
                configuration_matches_current = development_only_change(
                    claimed_snapshot.document, json.loads(self.config.resolved_json))
        if (claim.get("job_id") != job.job_id
                or claim.get("repository_root") != str(self.config.runtime.repository_root)
                or not configuration_matches_current):
            raise ValueError("attempt claim job or configuration mismatch")
        if claim.get("configuration") is not None:
            from appsec_review.runtime.configuration import configuration_snapshot
            snapshot = configuration_snapshot(run_root, claim["resolved_config_sha256"])
            if claim["configuration"] != reference(run_root, snapshot.directory / "manifest.json"):
                raise ValueError("attempt configuration reference changed after admission")
        if policy.mode is AssuranceMode.FIRST_PARTY_MANAGED:
            from appsec_review.storage.admission import verify_claim
            verify_claim(run_root, claim)
        persisted = json.loads(safe_path(run_root, str(claim["attempt_path"]) + "/claim.json").read_bytes())
        if job.contract is not None and persisted.get("dataset_contract", {}).get(
                "job_contract") != job.contract.document():
            raise ValueError("attempt input/dispatch contract differs from current job")
        if job.external_input_identity is not None:
            from appsec_review.runtime.inputs import read_external_selection
            read_external_selection(persisted.get("external_input_selection"), job.contract)
        if not claim.get("reused"):
            from appsec_review.storage.admission import claim_identity
            if canonical_json(claim_identity(claim)) != canonical_json(claim_identity(persisted)):
                raise ValueError("attempt claim changed after preparation")
        context = self._context(job, claim)
        if policy.mode is AssuranceMode.FIRST_PARTY_MANAGED:
            verify_claim(run_root, persisted)
            if not claim.get("reused") and (
                    persisted["managed_claim_authentication"] != claim["managed_claim_authentication"]):
                raise ValueError("managed attempt claim changed after preparation")
        if claim.get("reused"):
            from appsec_review.storage.admission import admit_upstreams
            if dict(claim.get("optional_prior_handoffs", {})) != dict(persisted.get("optional_prior_handoffs", {})):
                raise ValueError("reused claim differs from its persisted attempt claim")
            handoff_path = safe_path(run_root, str(claim["handoff_path"]))
            if file_sha256(handoff_path) != claim["handoff_sha256"]:
                raise ValueError("reused handoff changed during Dagster execution")
            handoff = json.loads(handoff_path.read_bytes())
            expected = {"run_id": context.run_id, "job_id": job.job_id, "attempt_id": context.attempt_id,
                        "source_fingerprint": context.source_fingerprint,
                        "target_snapshot": context.evidence_target_snapshot,
                        "upstream_handoff_sha256": dict(claim.get("upstream_handoffs", {}))}
            if any(handoff.get(key) != value for key, value in expected.items()):
                raise ValueError("reused claim differs from its accepted handoff")
            with validation_scope(run_root, target_snapshot=context.evidence_target_snapshot):
                admit_upstreams(context, claim.get("upstream_handoffs", {}))
                if claim.get("optional_prior_handoffs") and job.contract is not None:
                    from appsec_review.runtime.inputs import admit_inputs
                    from appsec_review.runtime.selection import active_job_ids
                    admit_inputs(context, set(active_job_ids(self.config, self.config.jobs)))
                verify_handoff(run_root, handoff)
        return context

    def _context(self, job: Job, claim: Mapping[str, Any]) -> JobContext:
        """Construct internal preparation state; external claims use _context_from_claim."""
        run_root = self.runs.resolve(str(claim["run_id"]))
        attempt_root = (run_root / str(claim["attempt_path"])).resolve()
        if run_root.resolve() not in attempt_root.parents or not attempt_root.is_dir():
            raise ValueError("attempt claim escapes the application run")
        orchestration = dict(claim.get("orchestration", {}))
        events = EventLog(attempt_root / "logs" / "events.jsonl", PipelineLog(run_root), {
            "run_id": claim["run_id"], "job_id": job.job_id, "attempt_id": claim["attempt_id"],
            "trigger": claim["trigger"], "orchestrator": orchestration.get("system", "application"),
            "dagster_run_id": orchestration.get("run_id", "-"),
        })
        effective = self.config
        if claim.get("resolved_config_sha256") != self.config.resolved_sha256:
            from appsec_review.config import load_config
            from appsec_review.runtime.configuration import configuration_snapshot
            effective = load_config(_snapshot=configuration_snapshot(run_root, claim["resolved_config_sha256"]))
        target = claim.get("target_root")
        development_inputs = tuple(claim.get("development_input_overrides", ()))
        if any(item.get("replacement", {}).get("root") != "run" for item in development_inputs):
            raise ValueError("attempt development inputs must be run-owned snapshots")
        return JobContext(
            run_id=str(claim["run_id"]), attempt_id=str(claim["attempt_id"]),
            trigger=str(claim["trigger"]), repository_root=self.config.runtime.repository_root,
            run_root=run_root, attempt_root=attempt_root, metadata_root=self.config.runtime.metadata_dir,
            orchestration=MappingProxyType(orchestration), config=effective.job(job.job_id), events=events,
            tools=effective.tools,
            review_policy=effective.review_policy,
            evidence_target_snapshot=claim.get("evidence_target_snapshot"),
            upstream_handoffs=MappingProxyType(dict(claim.get("upstream_handoffs", {}))),
            optional_prior_handoffs=MappingProxyType(dict(claim.get("optional_prior_handoffs", {}))),
            contract=job.contract,
            external_input_selection=claim.get("external_input_selection"),
            resolved_config_sha256=claim.get("resolved_config_sha256"),
            target_root=Path(str(target)).resolve() if target else None,
            source_fingerprint=str(claim.get("source_fingerprint", "none")),
            input_manifest_path=(run_root / str(claim["input_manifest_path"])).resolve()
                                if claim.get("input_manifest_path") else None,
            input_manifest_sha256=(str(claim["input_manifest_sha256"])
                                   if claim.get("input_manifest_sha256") else None),
            development_inputs=development_inputs,
        )

    def _check_target_inputs(self, job: Job, target_root: Path | None, source_fingerprint: str) -> None:
        from appsec_review.runtime.launch import TARGET_INDEPENDENT_JOBS
        from appsec_review.runtime.contracts import TargetAccess
        independent = (job.contract.target_access is not TargetAccess.CHECKOUT if job.contract is not None
                       else job.job_id in TARGET_INDEPENDENT_JOBS)
        if job.contract is not None and independent and (target_root is not None or source_fingerprint != "none"):
            raise ValueError("target-independent contract cannot grant target checkout access")
        if self.config.review_policy.mode is AssuranceMode.FIRST_PARTY_MANAGED and source_fingerprint == "none":
            if target_root is not None or not independent:
                raise ValueError("managed absent-target claim is not a target-independent job")
            return
        self.config.review_policy.check_target(target_root)

    def begin_attempt(
        self, job: Job, *, run_id: str | None = None, trigger: str = "manual",
        orchestration: Mapping[str, str] | None = None, now: datetime | None = None,
        target_root: Path | None = None, source_fingerprint: str = "none",
        upstream_handoffs: Mapping[str, str] | None = None,
    ) -> Mapping[str, Any]:
        from appsec_review.runtime.repair import worker_scope
        if run_id is None:
            run_id, run_root = self.runs.create(now or datetime.now(timezone.utc))
        else:
            run_root = self.runs.resolve(run_id)
        with worker_scope(self.config, run_root, preparing_job=job.job_id, orchestration=orchestration):
            return self._begin_attempt(job, run_id=run_id, trigger=trigger, orchestration=orchestration,
                                       now=now, target_root=target_root, source_fingerprint=source_fingerprint,
                                       upstream_handoffs=upstream_handoffs)

    def _begin_attempt(
        self, job: Job, *, run_id: str | None = None, trigger: str = "manual",
        orchestration: Mapping[str, str] | None = None, now: datetime | None = None,
        target_root: Path | None = None, source_fingerprint: str = "none",
        upstream_handoffs: Mapping[str, str] | None = None,
    ) -> Mapping[str, Any]:
        instant = now or datetime.now(timezone.utc)
        self._check_target_inputs(job, target_root, source_fingerprint)
        if run_id is None:
            run_id, run_root = self.runs.create(instant)
        else:
            run_root = self.runs.resolve(run_id)
        self._bind_configuration(run_root)
        from appsec_review.storage.admission import prepare_custody
        prepare_custody(run_root, self.config.review_policy)
        with _attempt_preparation_validation(run_root):
            job_config = self.config.job(job.job_id)
            if job.name != job_config.name:
                raise ValueError(f"job name mismatch: code={job.name} config={job_config.name}")
            if not job.units:
                raise ValueError(f"job does not expose orchestratable units: {job.job_id}")
            correlation = dict(orchestration or {})
            from appsec_review.runtime.inputs import resolve_job_inputs
            from appsec_review.runtime.selection import active_job_ids
            enabled_inputs = set(active_job_ids(self.config, self.config.jobs))
            required_upstream, optional_prior, env_contract, _ = resolve_job_inputs(
                self.config, job, run_root, source_fingerprint, correlation,
                upstream_handoffs, enabled=enabled_inputs)
            if env_contract is not None:
                correlation["build_environment_contract"] = canonical_json(env_contract).decode()
            if any(not isinstance(key, str) or not isinstance(value, str) for key, value in correlation.items()):
                raise ValueError("orchestration correlation must contain string keys and values")
            from appsec_review.runtime.consume import consumable_handoffs, upstream_scope
            consumable = consumable_handoffs(run_root, job.job_id, job.consumes, required_upstream)
            with upstream_scope(run_root, job.job_id, required_upstream, contract=job.contract,
                                optional_prior_handoffs=optional_prior):
                input_identity, external_input_selection = job.bind_input_identity(
                    target_root, run_root, repository_root=self.config.runtime.repository_root)
            attempts = run_root / "data" / "jobs" / job.job_id / "attempts"
            attempts.mkdir(parents=True, exist_ok=True)
            for serial in range(1, 10_000):
                attempt_id = f"attempt_{serial:04d}"
                attempt_root = attempts / attempt_id
                try:
                    attempt_root.mkdir()
                    break
                except FileExistsError:
                    continue
            else:
                raise RuntimeError(f"attempt id space exhausted for {run_id}/{job.job_id}")
            claim = {
                "schema": "appsec-review/attempt-claim/1", "run_id": run_id,
                "job_id": job.job_id, "attempt_id": attempt_id,
                "attempt_path": attempt_root.relative_to(run_root).as_posix(), "trigger": trigger,
                "recovery_boundary": "whole_job",
                "orchestration": correlation,
                "target_root": str(target_root.resolve()) if target_root else None,
                "source_fingerprint": source_fingerprint,
                "repository_root": str(self.config.runtime.repository_root),
                "resolved_config_sha256": self.config.resolved_sha256,
                "review_policy": self.config.review_policy.view(),
                "upstream_handoffs": required_upstream,
                "optional_prior_handoffs": optional_prior,
                # Available accepted producers are metadata, never a grant to read them.
                "consumable_handoffs": consumable,
                "input_identity": input_identity,
                "external_input_selection": external_input_selection,
                "job_config_sha256": job_config_sha256(self.config, job.job_id),
                "unit_ids": [unit.unit_id for unit in job.units],
                "unit_dependencies": {unit.unit_id: list(unit.dependencies) for unit in job.units},
                "component_identities": job.identities(
                    self.config.runtime.repository_root, self.config.review_policy.releases),
                "dataset_contract": dataset_contract(
                    job.job_id, sorted(set(job_config.steps) | {unit.unit_id.split(".")[0] for unit in job.units}),
                    job.datasets, job_contract=job.contract.document() if job.contract is not None else None),
                "started_at": instant.isoformat(),
            }
            from appsec_review.runtime.configuration import configuration_snapshot
            snapshot = configuration_snapshot(run_root, self.config.resolved_sha256)
            claim["configuration"] = reference(run_root, snapshot.directory / "manifest.json")
            from appsec_review.runtime.repair import (
                PUBLICATION_PROTOCOL, WORKER_PROTOCOL, current_binding, deployment_identity,
            )
            binding = current_binding(run_root)
            claim.update(
                publication_protocol=PUBLICATION_PROTOCOL, worker_protocol=WORKER_PROTOCOL,
                implementation_release=binding["release"],
                repair_admission_sha256=binding["repair"]["sha256"] if binding["repair"] else None,
                deployment_identity=deployment_identity(self.config.runtime.repository_root),
            )
            from appsec_review.runtime.checkpoints import select_units
            claim["unit_reuse"] = {
                unit.unit_id: {"action": "RUN", "reason": "cross-attempt reuse requires explicit repair admission"}
                for unit in job.units}
            if binding["repair"]:
                from appsec_review.runtime.release import read_document
                read_document(verify_reference(run_root, binding["repair"]))
                claim["unit_reuse"] = select_units(run_root, job, claim)
            context = self._context(job, claim)
            from appsec_review.runtime.scope import review_scope
            from appsec_review.storage.admission import admit_upstreams, resolve_evidence_target, sign_claim
            from appsec_review.runtime.consume import upstream_scope
            try:
                with review_scope(self.config.runtime.repository_root, run_root, target_root), \
                        validation_scope(run_root), operation_span(context.events, "attempt.prepare_inputs"), \
                        upstream_scope(run_root, job.job_id, claim["upstream_handoffs"], contract=job.contract,
                                       optional_prior_handoffs=claim["optional_prior_handoffs"]):
                    snapshot = resolve_evidence_target(context, claim["upstream_handoffs"])
                    claim["evidence_target_snapshot"] = snapshot
                    context = replace(context, evidence_target_snapshot=snapshot)
                    admit_upstreams(context, claim["upstream_handoffs"])
                    from appsec_review.config.development import DEVELOPMENT_PROFILES
                    from appsec_review.runtime.inputs import admit_inputs, upstream_development_tainted
                    claim["input_admission"] = admit_inputs(context, enabled_inputs)
                    # Development overrides are resolved and snapshotted once, for this fresh attempt only.
                    development_inputs = job.resolve_development_inputs(context)
                    upstream_tainted = upstream_development_tainted(
                        run_root, claim["upstream_handoffs"], claim.get("optional_prior_handoffs"))
                    development_tainted = bool(development_inputs) or upstream_tainted
                    if development_tainted and self.config.profile not in DEVELOPMENT_PROFILES:
                        raise ValueError(
                            "development-tainted inputs require an explicitly selected development profile, "
                            f"not {self.config.profile}")
                    if development_inputs:
                        claim["development_input_overrides"] = [dict(item) for item in development_inputs]
                    if development_tainted:
                        claim["development_tainted"] = True
                    input_manifest_path, input_manifest_sha = materialize_attempt_input_manifest(
                        run_root=run_root, attempt_root=attempt_root, run_id=str(run_id),
                        target_snapshot=source_fingerprint, target_root=target_root,
                        upstream_handoffs=claim["upstream_handoffs"],
                        evidence_target_snapshot=context.evidence_target_snapshot,
                    )
                if input_manifest_path is not None:
                    claim["input_manifest_path"] = input_manifest_path.relative_to(run_root).as_posix()
                    claim["input_manifest_sha256"] = input_manifest_sha
                if self.config.review_policy.mode is AssuranceMode.FIRST_PARTY_MANAGED:
                    claim["managed_claim_authentication"] = sign_claim(run_root, claim)
            except BaseException as exc:
                atomic_json(attempt_root / "claim.json", claim)
                self._fail_attempt(context, claim, exc)
                raise
        atomic_json(attempt_root / "claim.json", claim)
        context = self._context_from_claim(job, claim)
        # RUN_STARTED is the log's first record; a streaming scan stops there and never loads the run-wide log.
        if not PipelineLog(run_root).contains(lambda item: item.get("event_type") == "RUN_STARTED"):
            PipelineLog(run_root).write("RUN_STARTED", run_id=run_id, trigger=trigger,
                                        orchestrator=correlation.get("system", "application"),
                                        details={"dagster_run_id": correlation.get("run_id")})
            PipelineLog(run_root).write("GRAPH_STARTED", run_id=run_id, trigger=trigger,
                                        orchestrator=correlation.get("system", "application"),
                                        details={"dagster_run_id": correlation.get("run_id")})
        status = {"schema": ATTEMPT_STATUS_SCHEMA,
                  **{key: claim[key] for key in ("job_id", "run_id", "attempt_id", "trigger", "orchestration", "started_at")}}
        atomic_json(attempt_root / "status.json", {**status, "status": "RUNNING"})
        context.events.write("JOB_STARTED", job_id=job.job_id, run_id=run_id, attempt_id=attempt_id,
                             trigger=trigger, orchestration=correlation)
        try:
            from appsec_review.runtime.inputs import attempt_input_scope
            with publication_scope(context), attempt_input_scope(context):
                admit_upstreams(context, claim["upstream_handoffs"])
                for validator in job.input_validators:
                    validator(context, None)
        except BaseException as exc:
            self._fail_attempt(context, claim, exc)
            raise
        return claim

    def begin_or_reuse_attempt(self, job: Job, **kwargs: Any) -> Mapping[str, Any]:
        run_id = kwargs.get("run_id")
        revalidate = bool(kwargs.pop("revalidate", False))
        upstream = dict(kwargs.get("upstream_handoffs") or {})
        source_fingerprint = str(kwargs.get("source_fingerprint", "none"))
        self._check_target_inputs(job, kwargs.get("target_root"), source_fingerprint)
        prepared_validation: ValidationContext | None = None
        if run_id is not None:
            run_root = self.runs.resolve(str(run_id))
            self._bind_configuration(run_root)
            from appsec_review.storage.admission import prepare_custody
            prepare_custody(run_root, self.config.review_policy)
            with validation_scope(run_root) as prepared_validation:
                from appsec_review.runtime.inputs import resolve_job_inputs
                from appsec_review.runtime.selection import active_job_ids
                required_upstream, optional_prior, contract, upstream = resolve_job_inputs(
                    self.config, job, run_root, source_fingerprint, kwargs.get("orchestration"),
                    kwargs.get("upstream_handoffs"),
                    enabled=set(active_job_ids(self.config, self.config.jobs)))
                if contract is not None:
                    from appsec_review.jobs.job_build_environment_analysis.job import load_environment
                    load_environment(run_root, source_fingerprint, contract)
                from appsec_review.config.development import DEVELOPMENT_PROFILES
                from appsec_review.runtime.inputs import upstream_development_tainted
                if self.config.profile not in DEVELOPMENT_PROFILES and upstream_development_tainted(
                        run_root, required_upstream, optional_prior):
                    raise ValueError(
                        "development-tainted inputs require an explicitly selected development profile, "
                        f"not {self.config.profile}")
                reasons, handoff_hash = ResumePlanner(
                    self.config, run_root, (job,), source_fingerprint,
                    target_root=kwargs.get("target_root"),
                    orchestration=kwargs.get("orchestration")).accepted(job, upstream)
                revalidation = None
                if (reasons == ("upstream handoffs identity changed",) and handoff_hash is not None
                        and job.job_id != "job_target_analysis_plan"):
                    # Only the pins differ and every existing refusal passed. Under a REVALIDATE decision the
                    # accepted attempt is reused when each pinned upstream is equivalent to the one accepted now.
                    from appsec_review.runtime.repair import revalidation_admitted
                    if revalidate or revalidation_admitted(run_root, job.job_id):
                        from appsec_review.runtime.equivalence import equivalent_upstreams
                        pointer = json.loads((run_root / "data" / "jobs" / job.job_id / "latest.json").read_text(encoding="utf-8"))
                        pinned = json.loads(safe_path(run_root, pointer["handoff_path"]).read_text(encoding="utf-8"))
                        if file_sha256(safe_path(run_root, pointer["handoff_path"])) != handoff_hash:
                            raise ValueError("accepted handoff changed during reuse admission")
                        revalidation = equivalent_upstreams(run_root, pinned["upstream_handoff_sha256"], upstream)
                        if revalidation is not None:
                            reasons = ()
                if not reasons and handoff_hash is not None:
                    pointer = json.loads((run_root / "data" / "jobs" / job.job_id / "latest.json").read_text(encoding="utf-8"))
                    handoff_path = safe_path(run_root, pointer["handoff_path"])
                    if file_sha256(handoff_path) != handoff_hash:
                        raise ValueError("accepted handoff changed during reuse admission")
                    handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
                    if revalidation is not None:
                        # The reused attempt is not rewritten: its claim keeps the older pins, which still resolve
                        # to immutable artifacts in this run; the record beside it says why latest.json of a
                        # producer names a newer attempt than the one this consumer cites.
                        required_upstream = dict(handoff["upstream_handoff_sha256"])
                        from appsec_review.runtime.equivalence import REVALIDATION_SCHEMA
                        record = {"schema": REVALIDATION_SCHEMA, "run_id": str(run_id), "job_id": job.job_id,
                                  "attempt_id": handoff["attempt_id"],
                                  "dispatch": dict(kwargs.get("orchestration") or {}),
                                  "producers": revalidation,
                                  "decided_at": datetime.now(timezone.utc).isoformat()}
                        atomic_json(handoff_path.parent / "revalidation.json", record)
                        PipelineLog(run_root).write(
                            "REVALIDATED", run_id=str(run_id), job_id=job.job_id, attempt_id=handoff["attempt_id"],
                            trigger=str(kwargs.get("trigger", "manual")),
                            orchestrator=dict(kwargs.get("orchestration") or {}).get("system", "application"),
                            details={"handoff_sha256": handoff_hash, "producers": revalidation})
                    original_claim_path = f"{handoff['resolving_paths']['attempt']}/claim.json"
                    original_claim_reference = next(
                        (item for item in handoff["artifacts"] if item["path"] == original_claim_path), None)
                    if original_claim_reference is None:
                        raise ValueError("accepted handoff does not bind its original attempt claim")
                    original_claim = json.loads(
                        verify_reference(run_root, original_claim_reference).read_text(encoding="utf-8"))
                    expected_claim = {"run_id": str(run_id), "job_id": job.job_id,
                                      "attempt_id": handoff["attempt_id"],
                                      "attempt_path": handoff["resolving_paths"]["attempt"]}
                    if not isinstance(original_claim, Mapping) or any(
                            original_claim.get(key) != value for key, value in expected_claim.items()):
                        raise ValueError("accepted attempt claim binding differs from its handoff")
                    if dict(original_claim.get("optional_prior_handoffs", {})) != optional_prior:
                        raise ValueError("accepted attempt optional-prior binding differs from requested inputs")
                    self._context_from_claim(job, original_claim, allow_operational_changes=True)
                    claim = {"schema": "appsec-review/attempt-claim/1", "run_id": str(run_id),
                             "job_id": job.job_id, "attempt_id": handoff["attempt_id"],
                             "attempt_path": str(handoff["resolving_paths"]["attempt"]),
                             "trigger": str(kwargs.get("trigger", "manual")),
                             "orchestration": dict(kwargs.get("orchestration") or {}),
                             "target_root": str(kwargs["target_root"].resolve()) if kwargs.get("target_root") else None,
                             "source_fingerprint": source_fingerprint, "upstream_handoffs": required_upstream,
                             "started_at": handoff["started_at"], "reused": True,
                             "handoff_path": handoff_path.relative_to(run_root).as_posix(),
                             "handoff_sha256": handoff_hash,
                             "repository_root": str(self.config.runtime.repository_root),
                             "resolved_config_sha256": original_claim["resolved_config_sha256"]}
                    if contract is not None:
                        claim["orchestration"]["build_environment_contract"] = canonical_json(contract).decode()
                    for key in ("configuration", "evidence_target_snapshot", "input_manifest_path", "input_manifest_sha256",
                                "external_input_selection", "optional_prior_handoffs", "development_input_overrides",
                                "development_tainted"):
                        if key in original_claim:
                            claim[key] = original_claim[key]
                    if "review_policy" in original_claim:
                        claim["review_policy"] = original_claim["review_policy"]
                    if self.config.review_policy.mode is AssuranceMode.FIRST_PARTY_MANAGED:
                        from appsec_review.storage.admission import sign_claim
                        claim.update(
                            evidence_target_snapshot=original_claim["evidence_target_snapshot"],
                            repository_root=str(self.config.runtime.repository_root),
                            resolved_config_sha256=original_claim["resolved_config_sha256"],
                        )
                        for key in ("input_manifest_path", "input_manifest_sha256"):
                            if key in original_claim:
                                claim[key] = original_claim[key]
                        claim["managed_claim_authentication"] = sign_claim(run_root, claim)
                    PipelineLog(run_root).write("JOB_REUSED", run_id=str(run_id), job_id=job.job_id,
                                                attempt_id=handoff["attempt_id"],
                                                trigger=str(kwargs.get("trigger", "manual")),
                                                orchestrator=dict(kwargs.get("orchestration") or {}).get("system", "application"),
                                                details={"handoff_sha256": handoff_hash,
                                                         "dagster_run_id": dict(kwargs.get("orchestration") or {}).get("run_id")})
                    return claim
        token = _PREPARED_VALIDATION.set(prepared_validation)
        try:
            return self.begin_attempt(job, **kwargs)
        finally:
            _PREPARED_VALIDATION.reset(token)

    @staticmethod
    def _unit(job: Job, unit_id: str):
        for unit in job.units:
            if unit.unit_id == unit_id:
                return unit
        raise KeyError(f"unknown job unit: {job.job_id}.{unit_id}")

    @staticmethod
    def _with_lock(path: Path, operation: Callable[[], _T]) -> _T:
        deadline = time.monotonic() + 30
        while True:
            try:
                with FileLock(path):
                    return operation()
            except LockUnavailable:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)

    def _start_step(self, job: Job, context: JobContext, step_id: str) -> None:
        step_root = context.attempt_root / "steps" / step_id
        step_root = safe_path(context.run_root, step_root.relative_to(context.run_root).as_posix())
        marker = step_root / "lifecycle.json"
        def write() -> None:
            if marker.exists():
                return
            started = datetime.now(timezone.utc).isoformat()
            atomic_json(marker, {"step_id": step_id, "status": "STARTED", "started_at": started})
            context.events.write("STEP_STARTED", unit_id=f"{step_id}.-", step_id=step_id)
        self._with_lock(step_root / "lifecycle.lock", write)

    def _complete_step(self, job: Job, context: JobContext, step_id: str) -> None:
        step_root = context.attempt_root / "steps" / step_id
        step_root = safe_path(context.run_root, step_root.relative_to(context.run_root).as_posix())
        marker = step_root / "lifecycle.json"
        def write() -> None:
            current = json.loads(marker.read_text(encoding="utf-8")) if marker.exists() else {}
            if current.get("status") != "STARTED":
                return
            step_units = [unit for unit in job.units if unit.unit_id.startswith(step_id + ".")]
            receipts = []
            dispositions = []
            for unit in step_units:
                _, task_id = unit.unit_id.split(".")
                root = step_root / "tasks" / task_id
                root = safe_path(context.run_root, root.relative_to(context.run_root).as_posix())
                if not (root / "status.json").is_file() or not (root / "result.json").is_file():
                    return
                receipt = json.loads((root / "status.json").read_text(encoding="utf-8"))
                if receipt.get("status") != "SUCCEEDED":
                    return
                receipts.append(receipt)
                output = json.loads((root / "result.json").read_text(encoding="utf-8"))
                if output.get("terminal_status"):
                    dispositions.append(str(output["terminal_status"]))
            completed = datetime.now(timezone.utc).isoformat()
            status = ("COMPLETED_WITH_GAPS" if any(value not in {"SUCCEEDED", "NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"}
                                                    for value in dispositions) else "SUCCEEDED")
            started_at = datetime.fromisoformat(current["started_at"])
            duration = max(0, int((datetime.fromisoformat(completed) - started_at).total_seconds() * 1000))
            atomic_json(marker, {**current, "status": status, "completed_at": completed,
                                 "duration_ms": duration, "dispositions": dispositions})
            context.events.write(f"STEP_{status}", unit_id=f"{step_id}.-", step_id=step_id,
                                 completion_status=status, duration_ms=duration,
                                 dispositions=dispositions)
        self._with_lock(step_root / "lifecycle.lock", write)

    def execute_or_reuse_unit(self, job: Job, claim: Mapping[str, Any], unit_id: str) -> Mapping[str, Any]:
        try:
            from appsec_review.runtime.repair import worker_scope
            with worker_scope(self.config, self.runs.resolve(str(claim["run_id"])),
                              orchestration=claim.get("orchestration")):
                return self._execute_or_reuse_unit(job, claim, unit_id)
        except BaseException as exc:
            try:
                self.fail_attempt(job, claim, exc)
            except Exception as finalization_error:
                exc.add_note(f"failure finalization unavailable: {type(finalization_error).__name__}: {finalization_error}")
            raise

    def _execute_or_reuse_unit(self, job: Job, claim: Mapping[str, Any], unit_id: str) -> Mapping[str, Any]:
        context = self._context_from_claim(job, claim)
        if claim.get("reused"):
            result = json.loads((context.attempt_root / "result.json").read_text(encoding="utf-8"))
            output = dict(result.get("outputs", {}).get(unit_id, {}))
            if job.job_id in {"job_project_build", "job_language_build", "job_build_iteration"}:
                from appsec_review.jobs.build_topology_artifacts import guard_build_cache
                guard_build_cache(
                    context.run_root, job.job_id, output,
                    configuration={"build_selection": self.config.job(
                        "job_project_build").settings["build_selection"]},
                    releases=context.review_policy.releases.view(),
                    source_fingerprint=context.source_fingerprint, unit_id=unit_id)
            context.events.write("TASK_REUSED", unit_id=unit_id, producer=output.get("tool_id"),
                                 disposition=output.get("terminal_status"),
                                 shard_identity=output.get("index_identity"),
                                 prior_attempt_id=context.attempt_id)
            return output
        unit = self._unit(job, unit_id)
        step_id, task_id = unit.unit_id.split(".")
        unit_root = context.attempt_root / "steps" / step_id / "tasks" / task_id
        unit_root = safe_path(context.run_root, unit_root.relative_to(context.run_root).as_posix())
        status_path, result_path = unit_root / "status.json", unit_root / "result.json"
        safe_path(context.run_root, status_path.relative_to(context.run_root).as_posix())
        safe_path(context.run_root, result_path.relative_to(context.run_root).as_posix())
        if status_path.is_file() and result_path.is_file():
            status = json.loads(status_path.read_text(encoding="utf-8"))
            if status.get("status") == "SUCCEEDED" and status.get("result_sha256") == file_sha256(result_path):
                result = json.loads(result_path.read_text(encoding="utf-8"))
                try:
                    if job.job_id in {"job_project_build", "job_language_build", "job_build_iteration"}:
                        from appsec_review.jobs.build_topology_artifacts import guard_build_cache
                        guard_build_cache(
                            context.run_root, job.job_id, result,
                            configuration={"build_selection": self.config.job(
                                "job_project_build").settings["build_selection"]},
                            releases=context.review_policy.releases.view(),
                            source_fingerprint=context.source_fingerprint, unit_id=unit_id)
                except (OSError, ValueError, KeyError, TypeError) as error:
                    context.events.write("CHECKPOINT_MISSED", unit_id=unit_id,
                                         details={"reason": f"build topology admission failed: {error}"})
                else:
                    context.events.write("TASK_REUSED", unit_id=unit_id,
                                         producer=result.get("tool_id"), disposition=result.get("terminal_status"),
                                         shard_identity=result.get("index_identity"))
                    return result
        units_by_id = {candidate.unit_id: candidate for candidate in job.units}
        required_outputs: set[str] = set()
        stack = list(unit.dependencies)
        while stack:
            dependency = stack.pop()
            if dependency in required_outputs:
                continue
            required_outputs.add(dependency)
            dependency_unit = units_by_id.get(dependency)
            if dependency_unit is None:
                raise ValueError(f"unit declares an unknown dependency: {dependency}")
            stack.extend(dependency_unit.dependencies)
        verified_outputs: dict[str, tuple[Path, str]] = {}
        for dependency_unit in job.units:
            dependency = dependency_unit.unit_id
            if dependency not in required_outputs:
                continue
            dependency_step, dependency_task = dependency.split(".")
            root = context.attempt_root / "steps" / dependency_step / "tasks" / dependency_task
            root = safe_path(context.run_root, root.relative_to(context.run_root).as_posix())
            status_file = safe_path(context.run_root, (root / "status.json").relative_to(context.run_root).as_posix())
            result_file = safe_path(context.run_root, (root / "result.json").relative_to(context.run_root).as_posix())
            if not status_file.is_file():
                raise ValueError(f"dependency receipt is unavailable: {dependency}")
            receipt = json.loads(status_file.read_text(encoding="utf-8"))
            if receipt.get("status") != "SUCCEEDED":
                raise ValueError(f"dependency receipt is unavailable: {dependency}")
            expected_sha256 = receipt.get("result_sha256")
            if (
                not isinstance(expected_sha256, str)
                or not result_file.is_file()
                or expected_sha256 != file_sha256(result_file)
            ):
                raise ValueError(f"completed unit result changed: {dependency}")
            verified_outputs[dependency] = (result_file, expected_sha256)
        missing = sorted(required_outputs - set(verified_outputs))
        if missing:
            raise ValueError(f"dependency results are unavailable: {missing}")
        unit_root.mkdir(parents=True, exist_ok=True)
        self._start_step(job, context, step_id)
        started = datetime.now(timezone.utc).isoformat()
        running = {"schema": TASK_RECEIPT_SCHEMA, "unit_id": unit_id, "step_id": step_id, "task_id": task_id,
                   "status": "RUNNING",
                   "started_at": started, "dependencies": list(unit.dependencies),
                   "dagster_run_id": dict(context.orchestration).get("run_id"),
                   "dagster_node": dict(context.orchestration).get("node", unit_id)}
        atomic_json(status_path, running)
        context.events.write("TASK_STARTED", unit_id=unit_id)
        unit_context = UnitContext(
            context,
            unit_id,
            step_id,
            task_id,
            unit_root,
            MappingProxyType(_LazyUnitOutputs(context.run_root, verified_outputs)),
        )
        input_reads = None
        try:
            from appsec_review.runtime.consume import upstream_scope
            from appsec_review.runtime.inputs import attempt_input_scope, input_read_scope
            with attempt_input_scope(context), input_read_scope(context) as input_reads, \
                    operation_span(context.events, "unit.execute", unit_id=unit_id), \
                    publication_scope(context), unit_scope(run_root=context.run_root, job_id=job.job_id,
                            repository_root=context.repository_root, target_root=context.target_root), \
                    upstream_scope(context.run_root, job.job_id,
                                   context.upstream_handoffs, contract=job.contract):
                from appsec_review.storage.admission import admit_upstreams
                admit_upstreams(context, claim.get("upstream_handoffs", {}))
                for validator in unit.input_validators:
                    validator(unit_context, None)
                reuse = claim.get("unit_reuse", {}).get(unit_id, {})
                if reuse.get("action") not in {None, "RUN"}:
                    raise ValueError("cross-attempt unit salvage is not a whole-job recovery")
                result = dict(unit.handler(unit_context))
                for validator in unit.output_validators:
                    validator(unit_context, result)
                input_consumption = input_reads.document() if input_reads is not None else None
            atomic_json(result_path, result)
            completed = datetime.now(timezone.utc).isoformat()
            receipt = {**running, "status": "SUCCEEDED", "completed_at": completed,
                       "result_sha256": file_sha256(result_path),
                       "producer": result.get("tool_id"), "disposition": result.get("terminal_status"),
                       "shard_identity": result.get("index_identity")}
            if input_consumption is not None:
                receipt["input_consumption"] = input_consumption
            self._with_lock(context.attempt_root / "failure.lock",
                            lambda: atomic_json(status_path, receipt))
            from appsec_review.runtime.checkpoints import publish_checkpoint
            publish_checkpoint(context.run_root, unit_root, claim, unit_id, result)
            disposition = result.get("terminal_status")
            task_event = ("TASK_COMPLETED_WITH_GAPS" if disposition not in (None, "SUCCEEDED", "NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY")
                          else "TASK_SUCCEEDED")
            context.events.write(task_event, unit_id=unit_id, producer=result.get("tool_id"),
                                 disposition=disposition if isinstance(disposition, str) else None,
                                 shard_identity=result.get("index_identity"),
                                 duration_ms=max(0, int((datetime.fromisoformat(completed) -
                                                         datetime.fromisoformat(started)).total_seconds() * 1000)))
            self._complete_step(job, context, step_id)
            return result
        except BaseException as exc:
            failed = datetime.now(timezone.utc).isoformat()
            (unit_root / "traceback.txt").write_text(traceback.format_exc(), encoding="utf-8")
            duration = max(0, int((datetime.fromisoformat(failed) -
                                  datetime.fromisoformat(started)).total_seconds() * 1000))
            failed_receipt = {**running, "status": "FAILED", "completed_at": failed,
                              "duration_ms": duration,
                              **({"input_consumption": input_reads.document()}
                                 if input_reads is not None else {}),
                              "error": {"type": type(exc).__name__, "message": str(exc)}}
            self._with_lock(context.attempt_root / "failure.lock",
                            lambda: atomic_json(status_path, failed_receipt))
            context.events.write("TASK_FAILED", unit_id=unit_id, error_type=type(exc).__name__,
                                 duration_ms=duration)
            try:
                self._fail_step(context, step_id, exc)
                self._fail_attempt(context, claim, exc)
            except Exception as finalization_error:
                exc.add_note(f"failure finalization unavailable: {type(finalization_error).__name__}: {finalization_error}")
            raise

    def _fail_step(self, context: JobContext, step_id: str, exc: BaseException) -> None:
        root = context.attempt_root / "steps" / step_id
        marker = root / "lifecycle.json"
        def write() -> None:
            current = json.loads(marker.read_bytes()) if marker.exists() else {}
            if current.get("status") != "FAILED":
                completed = datetime.now(timezone.utc).isoformat()
                duration = max(0, int((datetime.fromisoformat(completed) -
                    datetime.fromisoformat(current.get("started_at", completed))).total_seconds() * 1000))
                current = {**current, "step_id": step_id, "status": "FAILED",
                           "completed_at": completed, "duration_ms": duration,
                           "error": {"type": type(exc).__name__, "message": str(exc)}}
                atomic_json(marker, current)
            if not self._failure_event_exists(context, "STEP_FAILED", step_id=step_id):
                context.events.write("STEP_FAILED", unit_id=f"{step_id}.-", step_id=step_id,
                                     error_type=current["error"]["type"], duration_ms=current["duration_ms"])
        self._with_lock(root / "lifecycle.lock", write)

    @staticmethod
    def _failure_event_exists(context: JobContext, event: str, *, step_id: str | None = None) -> bool:
        return PipelineLog(context.run_root).contains(
            lambda record: record["event_type"] == event and record["job_id"] == context.config.job_id
            and record["attempt_id"] == context.attempt_id
            and (step_id is None or record.get("step_id") == step_id))

    def _fail_attempt(self, context: JobContext, claim: Mapping[str, Any], exc: BaseException) -> None:
        def write() -> None:
            marker = context.attempt_root / "failure-finalized.json"
            if marker.exists():
                return
            self._write_failed_attempt(context, claim, exc)
            atomic_json(marker, {"schema": "appsec-review/failed-attempt-finalization/1",
                                 "status": "FAILED"})
        self._with_lock(context.attempt_root / "failure.lock", write)

    def _write_failed_attempt(self, context: JobContext, claim: Mapping[str, Any], exc: BaseException) -> None:
        failed = datetime.now(timezone.utc).isoformat()
        status = {"schema": ATTEMPT_STATUS_SCHEMA, "job_id": context.config.job_id, "run_id": context.run_id,
                  "attempt_id": context.attempt_id, "trigger": context.trigger,
                  "orchestration": dict(context.orchestration), "status": "FAILED",
                  "started_at": claim["started_at"], "completed_at": failed,
                  "duration_ms": max(0, int((datetime.fromisoformat(failed) -
                      datetime.fromisoformat(str(claim["started_at"]))).total_seconds() * 1000)),
                  "error": {"type": type(exc).__name__, "message": str(exc)}}
        status_path = context.attempt_root / "status.json"
        current = json.loads(status_path.read_bytes()) if status_path.exists() else {}
        if current.get("status") != "FAILED":
            atomic_json(status_path, status)
        else:
            status = current
        trace = context.attempt_root / "logs" / "traceback.txt"
        trace.parent.mkdir(parents=True, exist_ok=True)
        if not trace.exists():
            trace.write_text("".join(traceback.format_exception(exc)), encoding="utf-8")
        if not self._failure_event_exists(context, "JOB_FAILED"):
            context.events.write("JOB_FAILED", job_id=context.config.job_id, run_id=context.run_id,
                                 attempt_id=context.attempt_id, error_type=status["error"]["type"])
        self._publish_rejection(context, claim, exc)

    def _handoff_document(self, context: JobContext, claim: Mapping[str, Any], result: Mapping[str, Any],
                          outcomes: Mapping[str, Any], outcomes_ref: Mapping[str, Any], *,
                          accepted: bool, completed: str, artifacts: list[dict[str, Any]]) -> dict[str, Any]:
        identities = claim["component_identities"]
        from appsec_review.runtime.configuration import configuration_snapshot
        snapshot = configuration_snapshot(context.run_root, claim["resolved_config_sha256"])
        artifacts = collect_artifacts(context.run_root, artifacts, snapshot.artifacts(context.run_root))
        input_manifest = (reference(context.run_root, safe_path(context.run_root, claim["input_manifest_path"]),
                                    expected_sha256=claim["input_manifest_sha256"])
                          if claim.get("input_manifest_path") else None)
        if input_manifest is not None:
            artifacts = collect_artifacts(context.run_root, artifacts, input_manifest)
        handoff_outputs = {}
        for unit_id, output in result.get("outputs", {}).items():
            if isinstance(output, Mapping):
                from appsec_review.interchange import UNIT_OUTPUT_KEYS
                handoff_outputs[unit_id] = {key: output[key] for key in UNIT_OUTPUT_KEYS if key in output}
        attempt = context.attempt_root.relative_to(context.run_root).as_posix()
        handoff = {
            "schema": HANDOFF_SCHEMA, "run_id": context.run_id, "job_id": context.config.job_id,
            "attempt_id": context.attempt_id, "status": "ACCEPTED" if accepted else "REJECTED",
            "execution_status": execution_status(outcomes),
            "completion_status": str(result.get("status", "FAILED" if not accepted else "SUCCEEDED")),
            "outputs": handoff_outputs, "artifacts": artifacts,
            "upstream_handoff_sha256": dict(claim.get("upstream_handoffs", {})),
            "resolved_config_sha256": claim["resolved_config_sha256"],
            "job_config_sha256": claim["job_config_sha256"],
            "source_fingerprint": context.source_fingerprint,
            "target_snapshot": claim.get("evidence_target_snapshot", context.source_fingerprint),
            "evidence_target_snapshot": claim.get("evidence_target_snapshot", context.source_fingerprint),
            "input_manifest": input_manifest, "dataset_contract_sha256": claim["dataset_contract"]["sha256"],
            "coverage": outcomes["coverage"], "outcomes": dict(outcomes_ref),
            "implementation_identity": identities["implementation"],
            "schema_identity": identities["schema"], "validation_identity": identities["validation"],
            "started_at": claim["started_at"], "completed_at": completed,
            "resolving_paths": {"attempt": attempt},
            "tool_identity": {"python": os.sys.version.split()[0]}, "input_identity": claim.get("input_identity"),
        }
        if accepted:
            handoff["resolving_paths"]["result"] = attempt + "/result.json"
        if claim.get("development_tainted") is True:
            handoff["development_tainted"] = True
        handoff["input_set_sha256"] = input_set_sha256(handoff_input_projection(handoff))
        if accepted:
            # Evidence-body identity (docs/architecture/job-interchange.md): absent, never guessed, when a
            # pinned upstream predates it, so equivalence stays transitive.
            from appsec_review.runtime.equivalence import handoff_content_sha256
            identity = handoff_content_sha256(context.run_root, handoff, gaps=list(outcomes.get("gaps", [])),
                                              unit_outputs=dict(result.get("outputs", {})))
            if identity is not None:
                handoff["content_sha256"] = identity
        if (context.config.job_id in {"job_target_analysis_plan", "job_build_environment_analysis"}
                and len(canonical_json(handoff)) > 32 * 1024 * 1024):
            raise ValueError("planning/environment handoff exceeds its bounded accepted reader")
        return handoff

    @staticmethod
    def _handoff_event(context: JobContext, event: str, handoff: Mapping[str, Any] | None,
                       ref: Mapping[str, Any] | None, duration_ms: int, unit_count: int) -> None:
        coverage = handoff["coverage"] if handoff else {
            "disposition": "unavailable", "gap_count": 0, "retry_required": True}
        context.events.write(
            event, handoff_reference=ref, duration_ms=duration_ms,
            execution_status=handoff["execution_status"] if handoff else "SKIPPED",
            admission_status=handoff["status"] if handoff else "REJECTED",
            coverage_disposition=coverage["disposition"], unit_count=unit_count,
            gap_count=coverage["gap_count"], retry_required=coverage["retry_required"],
            **({"handoff_path": ref["path"], "handoff_sha256": ref["sha256"],
                "completion_status": (handoff["completion_status"] if handoff["completion_status"] in {
                    "SUCCEEDED", "FAILED", "SKIPPED", "COMPLETED_WITH_GAPS"} else "UNKNOWN")}
               if event == "HANDOFF_ACCEPTED" and handoff is not None and ref is not None else {}))

    def _publish_rejection(self, context: JobContext, claim: Mapping[str, Any], original: BaseException) -> None:
        started = time.monotonic()
        handoff, handoff_ref, unit_count = None, None, 0
        try:
            root = context.run_root
            saved_outcomes = context.attempt_root / "rejected-outcomes.json"
            saved_handoff = context.attempt_root / "rejected-handoff.json"
            outcomes = json.loads(saved_outcomes.read_bytes()) if saved_outcomes.exists() else build_outcomes(
                root, run_id=context.run_id, job_id=context.config.job_id, attempt_id=context.attempt_id,
                target_snapshot=claim.get("evidence_target_snapshot", context.source_fingerprint),
                unit_ids=claim["unit_ids"], unit_dependencies=claim.get("unit_dependencies"),
                diagnostic=True)
            unit_count = len(outcomes["units"])
            outcomes_ref = immutable_bytes(root, context.attempt_root.relative_to(root).as_posix()
                                          + "/rejected-outcomes.json", canonical_json(outcomes))
            artifacts = collect_artifacts(
                root, reference(root, context.attempt_root / "claim.json"), outcomes_ref, outcomes)
            handoff = json.loads(saved_handoff.read_bytes()) if saved_handoff.exists() else self._handoff_document(
                context, claim, {}, outcomes, outcomes_ref, accepted=False,
                completed=json.loads((context.attempt_root / "status.json").read_bytes())["completed_at"],
                artifacts=artifacts)
            del outcomes
            from appsec_review.runtime.handoff import verify_handoff_integrity
            verify_handoff_integrity(root, handoff, accepted_only=False)
            handoff_ref = immutable_bytes(root, context.attempt_root.relative_to(root).as_posix()
                                         + "/rejected-handoff.json", canonical_json(handoff))
        except Exception as diagnostic_error:
            original.add_note(f"rejected handoff unavailable: {type(diagnostic_error).__name__}")
            handoff = None
        try:
            if not self._failure_event_exists(context, "HANDOFF_REJECTED"):
                self._handoff_event(context, "HANDOFF_REJECTED", handoff, handoff_ref,
                                    max(0, int((time.monotonic() - started) * 1000)), unit_count)
        except Exception as event_error:
            original.add_note(f"handoff rejection telemetry unavailable: {type(event_error).__name__}")

    def fail_attempt(self, job: Job, claim: Mapping[str, Any], exc: BaseException) -> None:
        """Record a claimed attempt as FAILED after one of its units raised."""

        self._fail_attempt(self._context_from_claim(job, claim), claim, exc)

    def finalize_attempt(self, job: Job, claim: Mapping[str, Any]) -> Mapping[str, Any]:
        from appsec_review.runtime.repair import worker_scope
        with worker_scope(self.config, self.runs.resolve(str(claim["run_id"])),
                          orchestration=claim.get("orchestration")):
            return self._finalize_attempt(job, claim)

    def _finalize_attempt(self, job: Job, claim: Mapping[str, Any]) -> Mapping[str, Any]:
        context = self._context_from_claim(job, claim)
        if json.loads((context.attempt_root / "status.json").read_bytes()).get("status") == "FAILED":
            raise ValueError("failed attempt cannot publish an accepted handoff")
        if not claim.get("reused"):
            latest = safe_path(context.run_root, f"data/jobs/{job.job_id}/latest.json")
            if latest.is_file():
                pointer = json.loads(latest.read_bytes())
                expected_path = context.attempt_root.relative_to(context.run_root).as_posix() + "/handoff.json"
                if pointer.get("handoff_path") == expected_path:
                    handoff_path = safe_path(context.run_root, expected_path)
                    if file_sha256(handoff_path) != pointer["handoff_sha256"]:
                        raise ValueError("finalized handoff changed during publication retry")
                    verify_handoff(context.run_root, json.loads(handoff_path.read_bytes()))
                    from appsec_review.runtime.repair import verify_publication
                    verify_publication(context.run_root, json.loads(handoff_path.read_bytes()),
                                       pointer["handoff_sha256"])
                    claim = {**claim, "reused": True, "handoff_path": expected_path,
                             "handoff_sha256": pointer["handoff_sha256"]}
        if claim.get("reused"):
            handoff_path = context.run_root / str(claim["handoff_path"])
            handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
            if file_sha256(handoff_path) != claim["handoff_sha256"]:
                raise ValueError("reused handoff changed during Dagster execution")
            result = json.loads((context.attempt_root / "result.json").read_text(encoding="utf-8"))
            status = json.loads((context.attempt_root / "status.json").read_text(encoding="utf-8"))
            if job.job_id in {"job_project_build", "job_language_build", "job_build_iteration"}:
                from appsec_review.jobs.build_topology_artifacts import guard_build_cache
                guard_build_cache(
                    context.run_root, job.job_id, result,
                    configuration={"build_selection": self.config.job(
                        "job_project_build").settings["build_selection"]},
                    releases=context.review_policy.releases.view(),
                    source_fingerprint=context.source_fingerprint)
            return {"status": status, "result": result, "attempt_root": str(context.attempt_root),
                    "handoff": handoff, "handoff_sha256": claim["handoff_sha256"], "reused": True}
        receipts: dict[str, Mapping[str, Any]] = {}
        outputs: dict[str, Mapping[str, Any]] = {}
        try:
            for unit in job.units:
                step_id, task_id = unit.unit_id.split(".")
                root = context.attempt_root / "steps" / step_id / "tasks" / task_id
                root = safe_path(context.run_root, root.relative_to(context.run_root).as_posix())
                status_path, result_path = root / "status.json", root / "result.json"
                safe_path(context.run_root, status_path.relative_to(context.run_root).as_posix())
                safe_path(context.run_root, result_path.relative_to(context.run_root).as_posix())
                if not status_path.is_file() or not result_path.is_file():
                    raise ValueError(f"unit has no terminal receipt: {unit.unit_id}")
                receipt = json.loads(status_path.read_text(encoding="utf-8"))
                expected_sha256 = receipt.get("result_sha256")
                if receipt.get("status") != "SUCCEEDED" or not isinstance(expected_sha256, str):
                    raise ValueError(f"unit result integrity failed: {unit.unit_id}")
                raw_result = result_path.read_bytes()
                if hashlib.sha256(raw_result).hexdigest() != expected_sha256:
                    raise ValueError(f"unit result integrity failed: {unit.unit_id}")
                receipts[unit.unit_id] = receipt
                outputs[unit.unit_id] = json.loads(raw_result.decode("utf-8"))
            result = UnitExecutor.summarize(job.units, receipts, outputs)
            from appsec_review.runtime.inputs import attempt_input_scope
            with publication_scope(context), attempt_input_scope(context):
                from appsec_review.storage.admission import admit_upstreams
                admit_upstreams(context, claim.get("upstream_handoffs", {}))
                result = dict(job.finalize_result(context, result))
                for validator in job.output_validators:
                    validator(context, result)
                atomic_json(context.attempt_root / "result.json", result)
                return self._publish_attempt(job, context, claim, result)
        except BaseException as exc:
            self._fail_attempt(context, claim, exc)
            raise

    def _publish_attempt(self, job: Job, context: JobContext, claim: Mapping[str, Any],
                         result: Mapping[str, Any]) -> Mapping[str, Any]:
        def publish() -> Mapping[str, Any]:
            if json.loads((context.attempt_root / "status.json").read_bytes()).get("status") == "FAILED":
                raise ValueError("failed attempt cannot publish an accepted handoff")
            with publication_scope(context), operation_span(context.events, "publication.handoff"):
                return self._publish_attempt_scoped(job, context, claim, result)
        return self._with_lock(
            context.run_root / "data/publication.lock",
            lambda: self._with_lock(context.attempt_root / "failure.lock", publish))

    def _publish_attempt_scoped(self, job: Job, context: JobContext, claim: Mapping[str, Any],
                               result: Mapping[str, Any]) -> Mapping[str, Any]:
        started = time.monotonic()
        from appsec_review.storage.admission import admit_upstreams
        admit_upstreams(context, claim.get("upstream_handoffs", {}))
        completed = datetime.now(timezone.utc).isoformat()
        completion_status = str(result.get("status", "SUCCEEDED"))
        status = {"schema": ATTEMPT_STATUS_SCHEMA, "job_id": job.job_id, "run_id": context.run_id,
                  "attempt_id": context.attempt_id,
                  "trigger": context.trigger, "orchestration": dict(context.orchestration),
                  "status": completion_status, "started_at": claim["started_at"], "completed_at": completed,
                  "duration_ms": max(0, int((datetime.fromisoformat(completed) -
                      datetime.fromisoformat(str(claim["started_at"]))).total_seconds() * 1000))}
        root = context.run_root
        with operation_span(context.events, "publication.outcomes"):
            outcomes = build_outcomes(
                root, run_id=context.run_id, job_id=job.job_id, attempt_id=context.attempt_id,
                target_snapshot=claim["evidence_target_snapshot"], unit_ids=claim["unit_ids"],
                unit_dependencies=claim.get("unit_dependencies"),
                strict_gaps=job.strict_gaps)
            if execution_status(outcomes) == "FAILED":
                raise ValueError("failed task execution cannot publish an accepted handoff")
            outcomes_ref = immutable_bytes(root, context.attempt_root.relative_to(root).as_posix()
                                          + "/outcomes.json", canonical_json(outcomes))
            unit_count = len(outcomes["units"])
        result_path = context.attempt_root / "result.json"
        # Manifest verification records this attempt's consumption receipts. Finish
        # that closure before freezing the artifact list, not during admission.
        from appsec_review.runtime.handoff import verify_required_outputs
        with operation_span(context.events, "publication.outputs"):
            if context.input_manifest_path is not None:
                from appsec_review.retrieval.index import load_verified_manifest
                load_verified_manifest(root, context.input_manifest_path, context.input_manifest_sha256)
            verify_required_outputs(root, {
                "job_id": job.job_id, "target_snapshot": claim["evidence_target_snapshot"],
                "resolving_paths": {"attempt": context.attempt_root.relative_to(root).as_posix()},
            }, claim, result)
        from appsec_review.storage.shared import attempt_artifacts
        with operation_span(context.events, "publication.artifacts"):
            attempt_refs = list(attempt_artifacts(root, context.attempt_root))
            from appsec_review.runtime.repair import ComputationAdmission
            computation_admission = ComputationAdmission.for_repair(root, claim)
            if computation_admission is not None:
                from appsec_review.storage.shared import verify_receipt
                prefix = context.attempt_root.relative_to(root).as_posix() + "/shared/"
                for artifact in attempt_refs:
                    if artifact["path"].startswith(prefix):
                        computation_admission.verify(root, verify_receipt(root, artifact))
            artifacts = collect_artifacts(
                root, reference(root, result_path), reference(root, context.attempt_root / "claim.json"),
                outcomes_ref, outcomes, result, attempt_refs)
            from appsec_review.runtime.inputs import check_input_reads, verify_external_inputs
            check_input_reads()
            verify_external_inputs(context, artifacts)
        handoff = self._handoff_document(
            context, claim, result, outcomes, outcomes_ref, accepted=True, completed=completed, artifacts=artifacts)
        del outcomes
        with operation_span(context.events, "publication.verify"):
            verify_handoff(root, handoff)
        manifests = [output["index_manifest"] for output in result.get("outputs", {}).values()
                     if isinstance(output, Mapping) and isinstance(output.get("index_manifest"), Mapping)]
        accepted_manifest = _accepted_retrieval_manifest(root, manifests)
        handoff_path = context.attempt_root / "handoff.json"
        from appsec_review.storage.admission import create_admission
        with operation_span(context.events, "publication.admission"):
            admission = create_admission(context, handoff)
        if admission is not None:
            handoff["validation_record"] = admission
        handoff_ref = immutable_bytes(root, handoff_path.relative_to(root).as_posix(), canonical_json(handoff))
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        self._handoff_event(context, "HANDOFF_VALIDATED", handoff, handoff_ref, duration_ms, unit_count)
        pointer_paths = [safe_path(root, context.attempt_root.parent.parent.relative_to(root).as_posix()
                                   + "/latest.json")]
        if accepted_manifest is not None:
            pointer_paths.append(safe_path(root, "data/indices/accepted.json"))
        check_input_reads()
        previous = {path: path.read_bytes() if path.exists() else None for path in pointer_paths}
        try:
            atomic_json(context.attempt_root / "status.json", status)
            if accepted_manifest is not None:
                manifest, manifest_path = accepted_manifest
                atomic_json(pointer_paths[1], {
                    "schema": "appsec-review/accepted-index-set/1", "run_id": context.run_id,
                    "handoff_path": handoff_ref["path"], "handoff_sha256": handoff_ref["sha256"],
                    "manifest_path": manifest_path.relative_to(root).as_posix(),
                    "manifest_sha256": manifest["sha256"]})
            atomic_json(pointer_paths[0], {
                "schema": "appsec-review/latest-handoff/1", "attempt_id": context.attempt_id,
                "handoff_path": handoff_ref["path"], "handoff_sha256": handoff_ref["sha256"]})
            context.events.write(
                "JOB_COMPLETED_WITH_GAPS" if completion_status == "COMPLETED_WITH_GAPS" else "JOB_SUCCEEDED",
                completion_status=completion_status,
                duration_ms=max(0, int((datetime.fromisoformat(completed) -
                    datetime.fromisoformat(str(claim["started_at"]))).total_seconds() * 1000)))
            # The run-wide summary re-verifies every published handoff, so refreshing it on each
            # publication made finalize cost grow with the run. Run-level drivers write it once.
            self._handoff_event(context, "HANDOFF_ACCEPTED", handoff, handoff_ref, duration_ms, unit_count)
            from appsec_review.runtime.repair import PUBLICATION_PROTOCOL
            atomic_json(context.attempt_root / "published.json", {
                "schema": PUBLICATION_PROTOCOL, "handoff_sha256": handoff_ref["sha256"],
                "status_sha256": file_sha256(context.attempt_root / "status.json"),
            })
        except BaseException as original:
            for path, payload in previous.items():
                try:
                    if payload is None:
                        path.unlink(missing_ok=True)
                    else:
                        atomic_bytes(path, payload)
                except OSError as rollback_error:
                    original.add_note(f"accepted pointer rollback failed: {type(rollback_error).__name__}")
            raise
        return {"status": status, "result": result, "attempt_root": str(context.attempt_root),
                "handoff": handoff, "handoff_sha256": handoff_ref["sha256"]}

    def run(
        self, job: Job, *, run_id: str | None = None, trigger: str = "manual",
        orchestration: Mapping[str, str] | None = None, now: datetime | None = None,
        target_root: Path | None = None, source_fingerprint: str = "none",
        upstream_handoffs: Mapping[str, str] | None = None,
    ) -> Mapping[str, Any]:
        """Claim a fresh attempt and run it to a published handoff in process.

        The lifecycle is the one every driver uses (``appsec_review.runtime.launch``): claim,
        each unit in dependency order, finalize. Callers that already planned reuse, such as the
        graph runner, always execute here.
        """
        from appsec_review.runtime.launch import complete

        claim = self.begin_attempt(job, run_id=run_id, trigger=trigger, orchestration=orchestration, now=now,
                                   target_root=target_root, source_fingerprint=source_fingerprint,
                                   upstream_handoffs=upstream_handoffs)
        return complete(self, job, claim)

    def run_or_reuse(self, job: Job, **kwargs: Any) -> Mapping[str, Any]:
        """The dispatch-time half of a ``REVALIDATE`` decision, in process.

        Reuse the accepted attempt when every identity matches and every pinned upstream is
        equivalent to the one accepted now (``begin_or_reuse_attempt`` with ``revalidate``), else run.
        """
        from appsec_review.runtime.launch import complete

        claim = self.begin_or_reuse_attempt(job, revalidate=True, **kwargs)
        return complete(self, job, claim)
