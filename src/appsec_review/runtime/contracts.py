"""Job dispatch classes, target access modes, and Artifact contract validation."""
from __future__ import annotations

from collections.abc import Iterable
from enum import Enum
from typing import TYPE_CHECKING

from appsec_review.runtime.artifacts import Artifact, validate_job_id

if TYPE_CHECKING:
    from appsec_review.runtime.job import Job


class DispatchClass(str, Enum):
    REVIEW_GRAPH = "review_graph"
    INTERNAL_TRANSACTION = "internal_transaction"
    MAINTENANCE = "maintenance"


class TargetAccess(str, Enum):
    CHECKOUT = "checkout"
    ACCEPTED_EVIDENCE = "accepted_evidence"
    NONE = "none"


def validate_job_artifacts(job: "Job") -> None:
    """Validate local producer/consumer Artifact declarations on a single Job."""
    validate_job_id(job.job_id)
    seen_produced: set[str] = set()
    for artifact in job.produces:
        if not isinstance(artifact, Artifact):
            raise TypeError(f"{job.job_id}.produces entries must be Artifact instances, got {type(artifact)!r}")
        if artifact.job != job.job_id:
            raise ValueError(
                f"{job.job_id} cannot declare Artifact owned by {artifact.job!r} ({artifact.name})"
            )
        if artifact.name in seen_produced:
            raise ValueError(f"{job.job_id} declares duplicate produced artifact {artifact.name!r}")
        seen_produced.add(artifact.name)

    seen_consumed: set[tuple[str, str]] = set()
    for artifact in job.consumes:
        if not isinstance(artifact, Artifact):
            raise TypeError(f"{job.job_id}.consumes entries must be Artifact instances, got {type(artifact)!r}")
        if artifact.job == job.job_id:
            raise ValueError(f"{job.job_id} cannot consume its own artifact ({artifact.name})")
        key = (artifact.job, artifact.name)
        if key in seen_consumed:
            raise ValueError(f"{job.job_id} declares duplicate consumed artifact {artifact.job}.{artifact.name}")
        seen_consumed.add(key)

    seen_after: set[str] = set()
    for upstream in job.schedule_after:
        validate_job_id(upstream)
        if upstream == job.job_id:
            raise ValueError(f"{job.job_id} cannot schedule_after itself")
        if upstream in seen_after:
            raise ValueError(f"{job.job_id} declares duplicate schedule_after {upstream!r}")
        seen_after.add(upstream)


def validate_registry_contracts(jobs: Iterable["Job"]) -> None:
    """Verify producer/consumer Artifact alignment and acyclicity across a job set."""
    by_id: dict[str, "Job"] = {}
    for job in jobs:
        validate_job_artifacts(job)
        if job.job_id in by_id:
            raise ValueError(f"duplicate job_id in registry: {job.job_id}")
        by_id[job.job_id] = job

    for job in by_id.values():
        for artifact in job.consumes:
            producer = by_id.get(artifact.job)
            if producer is None:
                raise ValueError(
                    f"{job.job_id} consumes {artifact.job}.{artifact.name}, "
                    f"but producer job {artifact.job!r} is not registered"
                )
            if artifact not in producer.produces:
                raise ValueError(
                    f"{job.job_id} consumes {artifact.job}.{artifact.name}, "
                    f"which is not an exact member of {artifact.job}.produces"
                )
        for upstream in job.schedule_after:
            if upstream not in by_id:
                raise ValueError(
                    f"{job.job_id} declares schedule_after={upstream!r}, which is not registered"
                )

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(job_id: str, trail: tuple[str, ...]) -> None:
        if job_id in visited:
            return
        if job_id in visiting:
            cycle = " -> ".join((*trail, job_id))
            raise ValueError(f"job dependency cycle detected: {cycle}")
        visiting.add(job_id)
        for dep in by_id[job_id].all_dependencies:
            if dep in by_id:
                visit(dep, (*trail, job_id))
        visiting.remove(job_id)
        visited.add(job_id)

    for job_id in by_id:
        visit(job_id, ())


# Transitional legacy contract stubs (removed once all 51 jobs migrate in Phase 3)
class InputChannel(str, Enum):
    HANDOFF = "handoff"
    SHARD = "shard"
    EXTERNAL = "external"
    TRANSACTION = "transaction"


class Availability(str, Enum):
    REQUIRED = "required"
    OPTIONAL = "optional"
    CONDITIONAL = "conditional"
    WHEN_DECLARED = "when_declared"
    WHEN_ENABLED = "when_enabled"


class MissingPolicy(str, Enum):
    FAIL = "fail"
    REJECT = "reject"
    GAP = "gap"
    SKIP = "skip"
    OMIT = "omit"
    NOT_APPLICABLE = "not_applicable"


class CoveragePolicy(str, Enum):
    ALL = "all"
    SELECTED = "selected"


class EvidenceAuthority(str, Enum):
    PRODUCER_EVIDENCE = "producer_evidence"
    ROUTING_CONTEXT = "routing_context"
    OPERATIONAL = "operational"
    REFERENCE = "reference"
    PROVISIONAL = "provisional"


class InputRequirement:
    def __init__(self, *_args: object, **_kwargs: object) -> None:
        pass


class JobContract:
    def __init__(self, *args: object, **kwargs: object) -> None:
        self.inputs = kwargs.get("inputs", args[0] if args else ())
        self.schedule_after = tuple(kwargs.get("schedule_after", ()))
        self.dispatch = kwargs.get("dispatch", DispatchClass.REVIEW_GRAPH)
        self.target_access = kwargs.get("target_access", TargetAccess.CHECKOUT)
        self.always_execute = bool(kwargs.get("always_execute", False))
        self.propagate_handoff = bool(kwargs.get("propagate_handoff", True))
        self.consumes = ()


def accepted_inputs(*_args: object, **_kwargs: object) -> dict[str, object]:
    return {}


def read_job_contract(*_args: object, **_kwargs: object) -> None:
    return None
