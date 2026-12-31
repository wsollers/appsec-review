"""Job and JobContext contracts for the immutable directory pipeline."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
import json
import os
from pathlib import Path, PurePosixPath
import tempfile
import threading
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Protocol

from appsec_review import private_index
from appsec_review.fault_context import activity
from appsec_review.config import JobConfig, ToolCapabilityConfig
from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.interchange import ProducerGap
from appsec_review.observability import EventLog
from appsec_review.runtime.artifacts import (
    Artifact,
    GapStreamWriter,
    ResolvedInput,
    artifact_output_dir,
    completed_instances,
    iter_instance_gaps,
    resolve_artifact_inputs,
    step_dir as resolve_step_dir,
    validate_instance_name,
    validate_job_id,
)
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from appsec_review.storage import atomic_bytes, atomic_json
from appsec_review.storage.atomic import timed_fsync

if TYPE_CHECKING:
    from appsec_review.runtime.units import Unit


def _validate_relative_filename(filename: str) -> PurePosixPath:
    raw = str(filename).strip()
    if not raw or "\\" in raw or ":" in raw:
        raise ValueError(f"invalid artifact relative filename: {filename!r}")
    pure = PurePosixPath(raw)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise ValueError(f"artifact filename escapes output directory: {filename!r}")
    return pure


def claimed_upstream_handoffs(job: JobContext) -> Mapping[str, str]:
    """:attr:`JobContext.upstream_handoffs` for a job that must not go on without its claim."""
    from appsec_review.review.models import IntegrityError

    if not (Path(job.attempt_root) / "claim.json").is_file():
        raise IntegrityError(f"{job.config.job_id} has no attempt claim to check its upstream identities against")
    return job.upstream_handoffs


@dataclass(frozen=True, slots=True)
class JobContext:
    run_id: str
    attempt_id: str
    trigger: str
    repository_root: Path
    run_root: Path
    attempt_root: Path
    metadata_root: Path
    orchestration: Mapping[str, str]
    config: JobConfig
    events: EventLog
    tools: ToolCapabilityConfig = ToolCapabilityConfig()
    target_root: Path | None = None
    source_fingerprint: str = "none"
    evidence_target_snapshot: str | None = None
    input_manifest_path: Path | None = None
    input_manifest_sha256: str | None = None
    validation_snapshot_path: Path | None = None
    validation_snapshot_sha256: str | None = None
    review_policy: ReviewPolicy = ReviewPolicy()
    resolved_config_sha256: str | None = None
    produces: tuple[Artifact, ...] = ()
    consumes: tuple[Artifact, ...] = ()
    development_inputs: tuple[Mapping[str, Any], ...] = ()
    _gap_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    _gap_writers: dict[str, GapStreamWriter] = field(
        default_factory=dict, repr=False, compare=False
    )

    def validation_snapshot_copy(self) -> Any:
        """Return an independent per-process/per-caller copy of the gather-point ValidationSnapshot."""
        from appsec_review.storage.validation_snapshot import (
            POST_GATHER_JOBS,
            _PRE_DOC_NAV_JOBS,
            load_validation_snapshot_copy,
            resolve_run_validation_snapshot_copy,
        )

        job_id = self.config.job_id
        if job_id not in POST_GATHER_JOBS:
            return None
        if self.validation_snapshot_path is not None and self.validation_snapshot_sha256 is not None:
            if self.validation_snapshot_path.is_file():
                return load_validation_snapshot_copy(
                    self.run_root,
                    self.validation_snapshot_path,
                    expected_sha256=self.validation_snapshot_sha256,
                )
        resolved = resolve_run_validation_snapshot_copy(
            self.run_root,
            include_document_navigation=job_id not in _PRE_DOC_NAV_JOBS,
        )
        return resolved[0] if resolved is not None else None

    def _require_produced(self, artifact: Artifact) -> None:
        if not isinstance(artifact, Artifact):
            raise TypeError(f"expected Artifact, got {type(artifact)!r}")
        if self.produces and artifact not in self.produces:
            raise ValueError(
                f"{self.config.job_id} attempted to write undeclared artifact "
                f"{artifact.job}.{artifact.name}"
            )
        if artifact.job != self.config.job_id:
            raise ValueError(
                f"{self.config.job_id} cannot write artifact owned by {artifact.job!r} ({artifact.name})"
            )

    @property
    def upstream_handoffs(self) -> Mapping[str, str]:
        """The upstream identities this attempt was admitted with.

        Without a claim there are none: only a context that no runner began has no claim. A claim that is there and
        cannot be read is an error, because an empty answer would switch the caller's identity check off.
        """
        from appsec_review.indexing.store import accepted_handoff_sha256
        from appsec_review.review.models import IntegrityError

        try:
            claim = json.loads((Path(self.attempt_root) / "claim.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            return MappingProxyType({})
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"attempt claim is unreadable: {type(exc).__name__}") from exc
        if not isinstance(claim, Mapping):
            raise IntegrityError("attempt claim is not a mapping")
        explicit, attempts = claim.get("upstream_handoffs"), claim.get("upstream_attempts") or {}
        if not isinstance(attempts, Mapping) or not (explicit is None or isinstance(explicit, Mapping)):
            raise IntegrityError("attempt claim does not name its upstream jobs as a mapping")
        if explicit is not None:
            return MappingProxyType({str(k): str(v) for k, v in explicit.items()})
        result: dict[str, str] = {}
        for up_job, inst_map in attempts.items():
            if inst_map:
                sha256 = accepted_handoff_sha256(Path(self.run_root), str(up_job))
                if sha256 is not None:
                    result[str(up_job)] = sha256
        return MappingProxyType(result)

    def instance_attempt_dir(self, instance: str | None = "default") -> Path:
        if instance is None:
            instance = "default"
        validate_instance_name(instance)
        if instance == "default":
            self.attempt_root.mkdir(parents=True, exist_ok=True)
            return self.attempt_root
        path = Path(self.run_root) / "jobs" / self.config.job_id / instance / self.attempt_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def step_dir(self, task: str, step: str, *, instance: str = "default") -> Path:
        return resolve_step_dir(self.instance_attempt_dir(instance), task, step)

    def output_dir(self, artifact: Artifact, *, instance: str = "default") -> Path:
        self._require_produced(artifact)
        return artifact_output_dir(self.instance_attempt_dir(instance), artifact)

    def output_file(self, artifact: Artifact, filename: str, *, instance: str = "default") -> Path:
        out_root = self.output_dir(artifact, instance=instance)
        rel = _validate_relative_filename(filename)
        destination = out_root.joinpath(*rel.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        return destination

    def write_bytes(
        self,
        artifact: Artifact,
        filename: str,
        payload: bytes,
        *,
        instance: str = "default",
    ) -> Path:
        destination = self.output_file(artifact, filename, instance=instance)
        atomic_bytes(destination, payload)
        return destination

    def write_text(
        self,
        artifact: Artifact,
        filename: str,
        text: str,
        *,
        instance: str = "default",
    ) -> Path:
        return self.write_bytes(artifact, filename, text.encode("utf-8"), instance=instance)

    def write_json(
        self,
        artifact: Artifact,
        filename: str,
        payload: Any,
        *,
        instance: str = "default",
    ) -> Path:
        destination = self.output_file(artifact, filename, instance=instance)
        atomic_json(destination, payload)
        return destination

    def write_jsonl(
        self,
        artifact: Artifact,
        filename: str,
        records: Iterable[Mapping[str, Any]],
        *,
        instance: str = "default",
    ) -> Path:
        destination = self.output_file(artifact, filename, instance=instance)
        with activity("file.open_temporary", path=destination):
            fd, tmp_name = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
        tmp_path = Path(tmp_name)
        try:
            with activity("file.write_temporary", path=destination), os.fdopen(fd, "wb") as stream:
                for record in records:
                    line = json.dumps(dict(record), sort_keys=True, separators=(",", ":")) + "\n"
                    stream.write(line.encode("utf-8"))
                stream.flush()
                timed_fsync(stream.fileno())
            with activity("file.publish_replace", path=destination):
                os.replace(tmp_path, destination)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
        return destination

    def open_sqlite_output(
        self,
        artifact: Artifact,
        filename: str = "index.sqlite",
        *,
        instance: str = "default",
    ) -> Path:
        self._require_produced(artifact)
        if artifact.kind != "sqlite":
            raise ValueError(
                f"open_sqlite_output requires Artifact(kind='sqlite'), got kind={artifact.kind!r}"
            )
        return self.output_file(artifact, filename, instance=instance)

    def record_gap(
        self,
        gap: ProducerGap | Mapping[str, Any] | str,
        *,
        instance: str = "default",
        unit_id: str = "job.execute",
        scope_id: str | None = None,
        code: str = "producer_reported_gap",
        category: str = "tool_unavailable",
        retryable: bool = False,
        classification: str | None = None,
    ) -> ProducerGap:
        """Stream one validated ``producer-gap/1`` record to ``<instance>/<attempt>/gaps.jsonl``."""
        del category, classification
        inst_dir = self.instance_attempt_dir(instance)
        with self._gap_lock:
            writer = self._gap_writers.get(instance)
            if writer is None:
                writer = GapStreamWriter(inst_dir / "gaps.jsonl", job_id=self.config.job_id)
                self._gap_writers[instance] = writer
            return writer.write(
                gap,
                unit_id=unit_id,
                scope_id=scope_id,
                code=code,
                retryable=retryable,
            )

    def close_gap_streams(self) -> None:
        """Flush and fsync all buffered ``gaps.jsonl`` streams for this attempt."""
        with self._gap_lock:
            for writer in self._gap_writers.values():
                writer.close()
            self._gap_writers.clear()

    def _require_consumed(self, artifact: Artifact) -> None:
        if not isinstance(artifact, Artifact):
            raise TypeError(f"expected Artifact, got {type(artifact)!r}")
        if self.consumes and artifact not in self.consumes:
            raise ValueError(
                f"{self.config.job_id} attempted to read undeclared upstream artifact "
                f"{artifact.job}.{artifact.name}"
            )

    def _development_override_inputs(self, artifact: Artifact) -> list[ResolvedInput] | None:
        for item in self.development_inputs:
            if item.get("upstream_job") == artifact.job and (
                item.get("artifact") in {None, artifact.name}
            ):
                source = Path(str(item["source_path"]))
                if source.is_dir() and artifact.kind == "dir":
                    return [ResolvedInput(artifact=artifact, instance="dev", path=source, relative_path=".")]
                if source.is_dir():
                    matched = sorted(p for p in source.glob(artifact.pattern) if p.is_file())
                    return [
                        ResolvedInput(
                            artifact=artifact,
                            instance="dev",
                            path=p,
                            relative_path=p.relative_to(source).as_posix(),
                        )
                        for p in matched
                    ]
                if source.is_file():
                    return [
                        ResolvedInput(
                            artifact=artifact,
                            instance="dev",
                            path=source,
                            relative_path=source.name,
                        )
                    ]
        return None

    def _denied(self, job_id: str, request: list[str]) -> bool:
        """True, with a logged issue, when this job may not read ``job_id`` even if it declares it."""
        if not private_index.is_private(job_id) or private_index.may_read(self.config.job_id):
            return False
        private_index.record_issue(self.run_root, job_id=self.config.job_id, attempt=self.attempt_id,
                                   asked="direct_open", request=request)
        return True

    def inputs(self, artifact: Artifact) -> list[ResolvedInput]:
        if isinstance(artifact, Artifact) and self._denied(artifact.job, [artifact.job, artifact.name]):
            return []
        self._require_consumed(artifact)
        override = self._development_override_inputs(artifact)
        if override is not None:
            return override
        return resolve_artifact_inputs(self.run_root, artifact, reader=self.config.job_id)

    def require_inputs(self, artifact: Artifact) -> list[ResolvedInput]:
        resolved = self.inputs(artifact)
        if not resolved and not artifact.optional:
            raise FileNotFoundError(
                f"{self.config.job_id} required upstream artifact "
                f"{artifact.job}.{artifact.name}, but 0 files/directories matched"
            )
        return resolved

    def read_json_inputs(self, artifact: Artifact) -> list[tuple[str, Any]]:
        return [(item.instance, item.read_json()) for item in self.inputs(artifact)]

    def read_first_json(self, artifact: Artifact) -> Any | None:
        items = self.inputs(artifact)
        if not items:
            return None
        return items[0].read_json()

    def iter_jsonl_inputs(self, artifact: Artifact) -> Iterator[tuple[str, dict[str, Any]]]:
        for item in self.inputs(artifact):
            for record in item.iter_jsonl():
                yield item.instance, record

    def sqlite_inputs(self, artifact: Artifact) -> list[ResolvedInput]:
        return self.inputs(artifact)

    def dir_inputs(self, artifact: Artifact) -> list[ResolvedInput]:
        return self.inputs(artifact)

    def upstream_statuses(self, job_id: str) -> dict[str, dict[str, Any]]:
        validate_job_id(job_id)
        if self._denied(job_id, [job_id, "status"]):
            return {}
        if self.consumes and all(a.job != job_id for a in self.consumes):
            raise ValueError(f"{self.config.job_id} does not declare any Artifact from {job_id!r}")
        return {
            inst_name: status
            for inst_name, _attempt_dir, status in completed_instances(self.run_root, job_id)
        }

    def iter_upstream_gaps(self, job_id: str) -> Iterator[tuple[str, ProducerGap]]:
        validate_job_id(job_id)
        if self._denied(job_id, [job_id, "gaps"]):
            return
        if self.consumes and all(a.job != job_id for a in self.consumes):
            raise ValueError(f"{self.config.job_id} does not declare any Artifact from {job_id!r}")
        for inst_name, _attempt_dir, _status in completed_instances(self.run_root, job_id):
            curr = Path(self.run_root) / "jobs" / job_id / inst_name / "current"
            if curr.exists():
                for record in iter_instance_gaps(curr):
                    yield inst_name, record


class JobHandler(Protocol):
    def __call__(self, context: JobContext) -> Mapping[str, Any]: ...


class JobValidator(Protocol):
    def __call__(self, context: JobContext, result: Mapping[str, Any] | None) -> None: ...


@dataclass(frozen=True, slots=True)
class Job:
    job_id: str
    name: str
    handler: JobHandler
    produces: tuple[Artifact, ...] = ()
    consumes: tuple[Artifact, ...] = ()
    schedule_after: tuple[str, ...] = ()
    dispatch: DispatchClass = DispatchClass.REVIEW_GRAPH
    target_access: TargetAccess = TargetAccess.CHECKOUT
    always_execute: bool = False
    propagate_handoff: bool = True
    strict_gaps: bool = True
    # A second fault fails this job, so the review stops, instead of sealing it with gaps.
    stop_on_fault: bool = False
    # Start even when the run has no review data index. The job checks for itself whether it needs it.
    index_optional: bool = False
    input_validators: tuple[JobValidator, ...] = ()
    output_validators: tuple[JobValidator, ...] = ()
    schema_identity: str = "appsec-review/job-result/1"
    implementation_identity: str | None = None
    validation_identity: str | None = None
    runtime_identity: Callable[[Path], str] | None = None
    units: tuple["Unit", ...] = ()
    result_transform: Callable[[JobContext, Mapping[str, Any]], Mapping[str, Any]] | None = None
    worker_lookup: Callable[[str, str], int] | None = None
    input_identity: Callable[[Path | None], str] | None = None
    run_input_identity: Callable[[Path | None, Path], str] | None = None
    external_input_identity: Callable[[Path | None, Path, Path], str | None] | None = None
    # Units whose rows stay in their own result.json; the attempt result holds a reference to it.
    internal_units: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_job_artifacts(self)
        if unknown := set(self.internal_units) - {unit.unit_id for unit in self.units}:
            raise ValueError(f"internal_units names undeclared units: {self.job_id}: {sorted(unknown)}")
        if self.internal_units and (self.result_transform is not None or self.output_validators):
            raise ValueError(f"internal_units cannot be combined with a reader of the whole result: {self.job_id}")
        if sum(
            item is not None
            for item in (self.input_identity, self.run_input_identity, self.external_input_identity)
        ) > 1:
            raise ValueError(f"job defines multiple input_identity probes: {self.job_id}")

    @property
    def upstream_jobs(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(artifact.job for artifact in self.consumes))

    @property
    def consumed_jobs(self) -> tuple[str, ...]:
        return self.upstream_jobs

    @property
    def all_dependencies(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self.schedule_after, *self.upstream_jobs)))

    def configured_workers(self, step_id: str, task_id: str) -> int:
        return self.worker_lookup(step_id, task_id) if self.worker_lookup is not None else 1

    def identities(
        self,
        repository_root: Path,
        releases: ComponentReleases | None = None,
    ) -> Mapping[str, str]:
        from appsec_review.runtime.release import identities

        return identities(
            self.job_id,
            self.schema_identity,
            repository_root,
            releases.values if releases is not None else {},
        )

    def probe_input_identity(
        self,
        target_root: Path | None,
        run_root: Path | None = None,
        *,
        repository_root: Path | None = None,
    ) -> str | None:
        if self.external_input_identity is not None:
            if run_root is None or repository_root is None:
                raise ValueError(f"external_input_identity requires run_root and repository_root: {self.job_id}")
            return self.external_input_identity(target_root, run_root, repository_root)
        if self.run_input_identity is not None and run_root is not None:
            return self.run_input_identity(target_root, run_root)
        if self.input_identity is not None:
            return self.input_identity(target_root)
        return None

    def finalize_result(self, context: JobContext, result: Mapping[str, Any]) -> Mapping[str, Any]:
        return self.result_transform(context, result) if self.result_transform is not None else result

    def execute(self, context: JobContext) -> Mapping[str, Any]:
        for validator in self.input_validators:
            validator(context, None)
        result = self.finalize_result(context, self.handler(context))
        for validator in self.output_validators:
            validator(context, result)
        return result
