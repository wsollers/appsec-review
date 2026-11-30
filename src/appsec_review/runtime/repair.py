"""Explicit, immutable implementation repair admission; no commands or reviews are replayed here."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence
from uuid import uuid4

from appsec_review.config import AppConfig
from appsec_review.runtime.job import Job
from appsec_review.runtime.release import digest, load_release, read_document
from appsec_review.storage import FileLock, atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import immutable_bytes, reference, safe_path, verify_reference

REPAIR_SCHEMA = "appsec-review/repair-admission/1"
PLAN_SCHEMA = "appsec-review/repair-plan/2"  # 2: decisions may be REVALIDATE (reuse decided at dispatch)
COMPATIBILITY = "appsec-review/same-input-contracts/1"
PUBLICATION_PROTOCOL = "appsec-review/committed-publication/1"
WORKER_PROTOCOL = "appsec-review/recovery-worker/1"


class IncompatibleComputation(ValueError):
    """A complete cached computation belongs to an incompatible implementation."""


@dataclass(frozen=True, slots=True)
class ComputationAdmission:
    release: Mapping[str, Any]
    declarations: Mapping[str, str]
    configuration_sha256: str
    deployment: Mapping[str, Any]
    job_id: str
    schema_identity: str
    allow_development_tainted: bool = False
    candidate_configuration: AppConfig | None = field(default=None, repr=False, compare=False)
    _importers: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict, repr=False, compare=False)
    _producers: dict[tuple[str, str], tuple[dict[str, Any], Mapping[str, Any] | None]] = field(
        default_factory=dict, repr=False, compare=False)
    _input_handoffs: dict[tuple[str, str], tuple[Mapping[str, Any], Path]] = field(
        default_factory=dict, repr=False, compare=False)
    _input_handoff_index: dict[
        tuple[str, str],
        tuple[frozenset[tuple[Any, Any, Any]], tuple[Mapping[str, Any], ...]],
    ] = field(default_factory=dict, repr=False, compare=False)
    _shared_inputs_by_object: dict[
        tuple[str, str],
        dict[tuple[Any, Any], tuple[Mapping[str, Any], ...]],
    ] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def for_repair(cls, root: Path, claim: Mapping[str, Any]) -> ComputationAdmission | None:
        if not claim.get("repair_admission_sha256"):
            return None
        from appsec_review.runtime.release import validate_claim_release
        release = validate_claim_release(root, claim)
        if release is None:
            raise ValueError("repair computation admission requires measured implementation evidence")
        allow_tainted = bool(
            claim.get("development_tainted") is True or claim.get("development_input_overrides")
        )
        return cls(release, claim["review_policy"]["releases"], claim["resolved_config_sha256"],
                   claim["deployment_identity"], claim["job_id"], claim["component_identities"]["schema"],
                   allow_development_tainted=allow_tainted)

    def _configuration_matches(self, root: Path, producer_sha256: str) -> bool:
        from appsec_review.runtime.configuration import configuration_matches, configurations_compatible
        if self.candidate_configuration is not None:
            if self.candidate_configuration.resolved_sha256 != self.configuration_sha256:
                raise ValueError("computation admission candidate identity changed")
            return configuration_matches(self.candidate_configuration, root, producer_sha256)
        return configurations_compatible(root, producer_sha256, self.configuration_sha256)

    def verify(self, root: Path, receipt: Mapping[str, Any]) -> None:
        from appsec_review.runtime.release import identities_from_release, validate_claim_release
        from appsec_review.storage.shared import verify_receipt
        value = receipt
        origin_ref = None
        while value.get("producer_receipt") is not None:
            origin_ref = value["producer_receipt"]
            value = verify_receipt(root, origin_ref)
        if origin_ref is not None and self._published_input(root, receipt, origin_ref, value):
            return
        if value.get("layout") == "public-feed" or value.get("mode") != "computed":
            return
        claim_ref = value["actor"]["claim"]
        claim_path = verify_reference(root, claim_ref)
        claim_key = (claim_ref["path"], claim_ref["sha256"])
        cached_producer = self._producers.get(claim_key)
        if cached_producer is None:
            producer = read_document(claim_path)
            original = validate_claim_release(root, producer)
            self._producers[claim_key] = (producer, original)
        else:
            producer, original = cached_producer
        producer_tainted = bool(
            producer.get("development_tainted") is True or producer.get("development_input_overrides")
        )
        if producer_tainted and not self.allow_development_tainted:
            raise IncompatibleComputation(
                f"cached computation from {producer['job_id']}/{producer['attempt_id']} "
                "was produced with development-tainted inputs")
        if original is None:
            raise IncompatibleComputation("cached computation has no measured implementation")
        producer_id = producer["job_id"]
        schema = (self.schema_identity if producer_id == self.job_id
                  else producer["component_identities"]["schema"])
        expected = identities_from_release(self.release, producer_id, schema, self.declarations)
        if ("undeclared" in expected.values() or producer["component_identities"] != expected
                or not self._configuration_matches(root, producer["resolved_config_sha256"])
                or producer.get("deployment_identity") != self.deployment):
            raise IncompatibleComputation(
                f"cached computation from {producer_id}/{producer['attempt_id']} has incompatible "
                "implementation, configuration or deployment")

    def _published_input(self, root: Path, receipt: Mapping[str, Any],
                         origin_ref: Mapping[str, Any], origin: Mapping[str, Any]) -> bool:
        if receipt.get("namespace") != "shared-input" or receipt["actor"]["job_id"] != self.job_id:
            return False
        from appsec_review.runtime.release import identities_from_release, validate_claim_release
        from appsec_review.retrieval.core import _accepted_handoff
        from appsec_review.storage.shared import verify_receipt
        ref = receipt["actor"]["claim"]
        path = verify_reference(root, ref)
        key = ref["path"], ref["sha256"]
        consumer = self._importers.get(key)
        if consumer is None:
            consumer = read_document(path)
            if validate_claim_release(root, consumer) is None:
                raise IncompatibleComputation("input import has no measured consumer implementation")
            expected = identities_from_release(self.release, self.job_id, self.schema_identity, self.declarations)
            if (consumer["component_identities"] != expected
                    or not self._configuration_matches(root, consumer["resolved_config_sha256"])
                    or consumer["deployment_identity"] != self.deployment):
                raise IncompatibleComputation("input import belongs to an incompatible consumer")
            self._importers[key] = consumer
        contract = consumer.get("dataset_contract", {}).get("job_contract", {})
        declared = {item["producer"] for item in contract.get("inputs", ())
                    if item["output_kind"] == "handoff" and item["channel"] == "handoff"}
        supplied = consumer.get("upstream_handoffs", {})
        first = origin["actor"]["job_id"]
        from appsec_review.storage.validation import observed_digest
        origin_triple = (origin_ref.get("path"), origin_ref.get("sha256"), origin_ref.get("size_bytes"))
        for producer in sorted(set(supplied) & declared, key=lambda item: (item != first, item)):
            digest = supplied[producer]
            key = producer, digest
            if key not in self._input_handoffs:
                handoff, path = _accepted_handoff(root, producer, digest)
                if observed_digest(root, path) != digest or not self._configuration_matches(
                        root, handoff["resolved_config_sha256"]):
                    raise IncompatibleComputation("supplied input publication changed")
                verify_publication(root, handoff, digest)
                self._input_handoffs[key] = (handoff, path)
                prefix = handoff["resolving_paths"]["attempt"] + "/shared/shared-input/"
                self._input_handoff_index[key] = (
                    frozenset((item.get("path"), item.get("sha256"), item.get("size_bytes"))
                              for item in handoff["artifacts"]),
                    tuple(item for item in handoff["artifacts"] if item["path"].startswith(prefix)),
                )
            else:
                handoff, path = self._input_handoffs[key]
                if observed_digest(root, path) != digest:
                    raise IncompatibleComputation("supplied input publication changed")
            artifact_set, shared_input_items = self._input_handoff_index[key]
            if origin_triple in artifact_set:
                return True
            by_object = self._shared_inputs_by_object.get(key)
            if by_object is None:
                grouped: dict[tuple[Any, Any], list[Mapping[str, Any]]] = {}
                for item in shared_input_items:
                    metadata = read_document(verify_reference(root, item))
                    obj = metadata.get("object")
                    if isinstance(obj, Mapping):
                        grouped.setdefault((obj.get("path"), obj.get("sha256")), []).append(item)
                by_object = {obj_key: tuple(items) for obj_key, items in grouped.items()}
                self._shared_inputs_by_object[key] = by_object
            target_obj = receipt.get("object")
            obj_key = (target_obj.get("path"), target_obj.get("sha256")) if isinstance(target_obj, Mapping) else (None, None)
            for item in by_object.get(obj_key, ()):
                metadata = read_document(verify_reference(root, item))
                if metadata.get("object") != target_obj:
                    continue
                candidate = item
                value = verify_receipt(root, candidate)
                while value.get("producer_receipt") is not None:
                    candidate = value["producer_receipt"]
                    value = verify_receipt(root, candidate)
                if candidate == origin_ref:
                    return True
        return False


def deployment_identity(repository_root: Path) -> dict[str, Any]:
    release = load_release(repository_root)
    image = os.environ.get("APPSEC_REVIEW_IMAGE_ID")
    if image is not None and not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("APPSEC_REVIEW_IMAGE_ID must be an immutable SHA-256 image ID")
    return {"image_id": image, "scripts_sha256": release["scripts_sha256"] if release else None,
            "python": os.sys.version.split()[0]}


def current_binding(run_root: Path) -> dict[str, Any] | None:
    path = run_root / "data/recovery/current.json"
    if not path.exists():
        return None
    value = read_document(path)
    if value.get("schema") != "appsec-review/implementation-binding/1":
        raise ValueError("unsupported implementation binding")
    release = value.get("release")
    if release is not None:
        from appsec_review.runtime.release import validate_release
        stored = validate_release(read_document(verify_reference(run_root, release)))
        if stored["sha256"] != value.get("release_sha256"):
            raise ValueError("implementation binding release identity mismatch")
    elif value.get("release_sha256") is not None:
        raise ValueError("implementation binding is missing its release manifest")
    repair = value.get("repair")
    if repair is not None:
        document = read_document(verify_reference(run_root, repair))
        if (document.get("schema") != REPAIR_SCHEMA or document.get("admitted") is not True
                or document.get("run_id") != run_root.name
                or document.get("release_sha256") != value["release_sha256"]
                or document.get("deployment") != value["deployment"]):
            raise ValueError("repair publication does not match the implementation binding")
        if document.get("configuration") is not None:
            configuration = read_document(verify_reference(run_root, document["configuration"]))
            if configuration.get("resolved_sha256") != document["resolved_config_sha256"]:
                raise ValueError("repair configuration reference does not match its admitted identity")
    return value


def _release_ref(run_root: Path, release: Mapping[str, Any] | None):
    return (immutable_bytes(run_root, f"data/recovery/releases/{release['sha256']}.json",
                            canonical_json(release)) if release else None)


def bind_release(config: AppConfig, run_root: Path) -> dict[str, Any]:
    release = load_release(config.runtime.repository_root)
    release_sha = release["sha256"] if release else None
    deployment = deployment_identity(config.runtime.repository_root)
    current = current_binding(run_root)
    if current is not None:
        if current["release_sha256"] != release_sha or current["deployment"] != deployment:
            raise ValueError("implementation changed: plan-repair and admit-repair are required before restart")
        from appsec_review.runtime.configuration import admitted_configuration_sha256
        if admitted_configuration_sha256(run_root, current) != config.resolved_sha256:
            raise ValueError("operational configuration changed: plan-repair and admit-repair are required")
        return current
    if any((run_root / "data/jobs").glob("*/attempts/*/claim.json")):
        raise ValueError("historical run requires explicit repair admission before restart")
    current = {"schema": "appsec-review/implementation-binding/1", "release_sha256": release_sha,
               "release": _release_ref(run_root, release), "deployment": deployment, "repair": None}
    atomic_json(run_root / "data/recovery/current.json", current)
    return current


@contextmanager
def worker_scope(config: AppConfig, run_root: Path, *, preparing_job: str | None = None,
                 orchestration: Mapping[str, str] | None = None):
    """Register a worker under the same gate that excludes concurrent repair admission.

    ``orchestration`` is the claim correlation of the attempt being prepared; when it names a
    Dagster dispatch, claims of that same dispatch are the live run's own and need no stop receipt.
    """
    current_dispatch = (orchestration.get("run_id") if orchestration is not None
                        and orchestration.get("system") == "dagster" else None)
    from appsec_review.runtime.resources import process_identity
    from appsec_review.storage import bounded_file_lock
    token = uuid4().hex
    path = run_root / f"data/recovery/workers/{token}.json"
    record = {"schema": WORKER_PROTOCOL, "pid": os.getpid(),
              "process_identity": process_identity(os.getpid()), "status": "ACTIVE",
              "preparing_job": preparing_job, "dispatch": current_dispatch,
              "pid_namespace": os.readlink("/proc/self/ns/pid") if os.name == "posix" else None}
    with bounded_file_lock(run_root / "data/recovery/admission.lock", 30):
        if preparing_job is not None:
            prior = any((run_root / f"data/jobs/{preparing_job}/attempts").glob("*/status.json"))
            simultaneous = any(
                value.get("status") == "ACTIVE" and value.get("preparing_job") == preparing_job
                for value in (read_document(path) for path in (run_root / "data/recovery/workers").glob("*.json")))
            if prior or simultaneous:
                reasons = stopped_reasons(config, run_root, current_dispatch=current_dispatch)
                if reasons:
                    raise ValueError("replacement attempt refused: " + "; ".join(reasons))
        atomic_json(path, record)
    try:
        yield
    finally:
        atomic_json(path, {**record, "status": "EXITED"})


def stopped_reasons(config: AppConfig, run_root: Path, *, current_dispatch: str | None = None) -> tuple[str, ...]:
    """Read-only stop inspection. Retained leases are never silently reconciled or cleared.

    ``current_dispatch`` names the Dagster dispatch that is executing now. Its own claims are not
    historical and are not asked for a stop receipt (a resumed run writes its first claim before its
    second job begins), and its own registered workers are the jobs it is running in parallel, not
    workers that must have stopped. Every other dispatch still needs a verified stop.
    """
    from appsec_review.config.native_dagster import native_execution_requested
    from appsec_review.runtime.resources import process_identity
    reasons = []
    if native_execution_requested():
        reasons.append("native cancellation/cleanup is not commissioned for repair admission")
    safety_path = run_root / "data/configuration/execution-safety.json"
    for path in sorted((run_root / "data/recovery/workers").glob("*.json")):
        worker = read_document(path)
        if worker.get("schema") != WORKER_PROTOCOL or worker.get("status") not in {"ACTIVE", "EXITED"}:
            reasons.append("worker cleanup state is unknown")
        elif worker["status"] == "ACTIVE" and current_dispatch is not None and worker.get("dispatch") == current_dispatch:
            continue
        elif worker["status"] == "ACTIVE":
            local = process_identity(os.getpid())
            same_namespace = (
                bool(local and worker.get("process_identity"))
                and local.split(":")[0] == worker["process_identity"].split(":")[0]
                and worker.get("pid_namespace") == (os.readlink("/proc/self/ns/pid") if os.name == "posix" else None)
            )
            if same_namespace:
                if process_identity(worker["pid"]) == worker["process_identity"]:
                    reasons.append("a registered worker is still active")
            elif not _has_verified_dispatch_stop(run_root, worker.get("dispatch"), safety_path):
                reasons.append("worker belongs to an unverified host or PID namespace")
    if safety_path.exists():
        envelope = read_document(safety_path)
        journal = config.runtime.metadata_dir / "dagster-safety" / f"{envelope['dagster_run_id']}.json"
        if not journal.exists():
            reasons.append("stopped controller and cleanup cannot be verified")
        else:
            state = read_document(journal)
            if (state.get("policy") != envelope or state.get("application_run_id") != run_root.name
                    or state.get("status") not in {"STOPPED", "COMPLETED"}
                    or not state.get("completed_at") or state.get("active")
                    or state.get("cancellation") in {"UNCERTAIN", "REQUESTED", "REQUEST_ACCEPTED"}):
                reasons.append("controller cancellation or retained permits require cleanup verification")
        # Its UUID is part of the immutable safety envelope. Do not pretend a new controller
        # can reopen it; such runs require a separately authorized successor submission.
        reasons.append("frozen first-error controller cannot restart in-place; submit a new run")
    ledger = config.runtime.metadata_dir / "resource-admission/leases.json"
    if ledger.exists():
        leases = read_document(ledger)
        if leases.get("schema") != "appsec-review/resource-leases/1" or not isinstance(leases.get("leases"), dict):
            reasons.append("resource lease ledger is unsupported")
        elif any(not entry.get("persistent") and not (
                     current_dispatch is not None and entry.get("dispatch") == current_dispatch
                     and not entry.get("quarantine"))
                 for entry in leases["leases"].values()):
            # Leases the live dispatch's own units hold (its jobs run in parallel) are not retained
            # leases of a stopped run; a quarantined lease is, whoever took it.
            reasons.append("retained host resource leases require existing cleanup verification")
    for path in sorted((run_root / "data/jobs").glob("*/attempts/*/claim.json")):
        claim = read_document(path)
        if claim.get("worker_protocol") != WORKER_PROTOCOL:
            reasons.append("historical worker stop state is unknown")
        if claim.get("orchestration", {}).get("system") == "dagster" and not safety_path.exists():
            # A failed step is not proof that the Dagster run worker cannot launch another step.
            dispatch_id = claim["orchestration"].get("run_id", "")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", dispatch_id):
                reasons.append("Dagster dispatch identity is unavailable")
                continue
            if current_dispatch is not None and dispatch_id == current_dispatch:
                continue
            stopped = run_root / f"data/recovery/dispatches/{dispatch_id}.json"
            if not stopped.exists():
                reasons.append("Dagster dispatch stop requires verify-repair-stop, not just a failed step")
            else:
                try:
                    read_verified_dispatch_stop(run_root, dispatch_id)
                except (OSError, ValueError):
                    reasons.append("Dagster dispatch stop receipt is invalid")
    for path in sorted((run_root / "data/jobs").glob("*/attempts/*/status.json")):
        if not (path.parent / "claim.json").exists() and read_document(path).get("status") == "RUNNING":
            reasons.append("historical worker stop state is unknown")
    return tuple(sorted(set(reasons)))


def _has_verified_dispatch_stop(run_root: Path, dispatch_id: Any, safety_path: Path) -> bool:
    if safety_path.exists() or not isinstance(dispatch_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", dispatch_id):
        return False
    stopped = run_root / f"data/recovery/dispatches/{dispatch_id}.json"
    if not stopped.exists():
        return False
    try:
        read_verified_dispatch_stop(run_root, dispatch_id)
    except (OSError, ValueError):
        return False
    return True


CODE_SERVER_INFO_TAG = ".dagster/grpc_info"  # DefaultRunLauncher's address of the code server that ran the dispatch


def read_verified_dispatch_stop(run_root: Path, dispatch_id: str) -> dict[str, Any]:
    if not isinstance(dispatch_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", dispatch_id):
        raise ValueError("Dagster dispatch identity is unavailable")
    receipt = read_document(safe_path(run_root, f"data/recovery/dispatches/{dispatch_id}.json"))
    if (receipt.get("schema") != "appsec-review/verified-dispatch-stop/1"
            or receipt.get("run_id") != run_root.name or receipt.get("dispatch_id") != dispatch_id
            or receipt.get("worker_status") not in {"SUCCESS", "NOT_FOUND"}
            or receipt.get("terminal") is not True):
        raise ValueError("Dagster dispatch stop receipt is invalid")
    return receipt


def code_server_worker_status(run: Any, *, client_factory=None) -> str:
    """The worker status of a terminal run launched by ``DefaultRunLauncher``, from the code server's own API.

    That launcher has no ``check_run_worker_health``: each run worker is a subprocess of the code-location
    gRPC server that launched it, and the server keeps the run in its executions table until the
    process has exited (``GetCurrentRuns`` lists exactly the workers still alive). So a terminal run that
    the server no longer lists has a stopped worker (``NOT_FOUND``); one it still lists is ``RUNNING``. An
    unreachable server or a dispatch without the server's address stays uncertain and is refused.

    The stack runs the code location behind ``dagster code-server start``, a proxy that does not
    implement ``GetCurrentRuns`` (``UNIMPLEMENTED``); it does forward ``CanCancelExecution`` to the
    server it currently fronts, which answers from the same executions table. The one case that
    forwarding does not cover is a code-location reload from the Dagster UI between the failure and this
    check (the proxy then fronts a new server while the old one finishes its workers); the stack's own
    ``lifecycle reload`` recreates the container, which ends every worker.
    """
    info = run.tags.get(CODE_SERVER_INFO_TAG)
    if not isinstance(info, str) or not info:
        raise ValueError("Dagster dispatch carries no code-server address; worker stop cannot be verified")
    try:
        address = json.loads(info)
    except ValueError as exc:
        raise ValueError("Dagster dispatch code-server address is unreadable") from exc
    if client_factory is None:
        from dagster._grpc.client import DagsterGrpcClient
        client_factory = lambda: DagsterGrpcClient(  # noqa: E731
            port=address.get("port"), socket=address.get("socket"), host=address.get("host"),
            use_ssl=bool(address.get("use_ssl", False)))
    from dagster._grpc.types import CanCancelExecutionRequest, CanCancelExecutionResult, GetCurrentRunsResult
    from dagster._serdes import deserialize_value
    client = client_factory()
    try:
        result = deserialize_value(client.get_current_runs(), GetCurrentRunsResult)
    except Exception as exc:  # a gRPC failure of any kind: the server's answer is unknown, not "stopped"
        if "UNIMPLEMENTED" not in str(exc):
            raise ValueError(f"Dagster code server did not answer; worker stop cannot be verified ({type(exc).__name__})") from exc
        try:  # the proxy: ask the fronted server whether it still executes (and could cancel) the run
            answer = deserialize_value(client.can_cancel_execution(CanCancelExecutionRequest(run_id=run.run_id)),
                                       CanCancelExecutionResult)
        except Exception as inner:
            raise ValueError(f"Dagster code server did not answer; worker stop cannot be verified ({type(inner).__name__})") from inner
        return "RUNNING" if answer.can_cancel else "NOT_FOUND"
    if result.serializable_error_info is not None:
        raise ValueError("Dagster code server reported an error listing its runs; worker stop cannot be verified")
    return "RUNNING" if run.run_id in set(result.current_runs) else "NOT_FOUND"


def verify_dispatch_stop(config: AppConfig, run_root: Path, dispatch_id: str, *, instance=None) -> dict[str, Any]:
    """Use the launcher's health API, never a captured command or an operator boolean."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", dispatch_id):
        raise ValueError("invalid Dagster dispatch id")
    from appsec_review.config.native_dagster import native_execution_requested
    if native_execution_requested():
        raise ValueError("native cancellation/cleanup is not commissioned")
    if instance is None:
        from dagster import DagsterInstance
        with DagsterInstance.get() as configured:
            return verify_dispatch_stop(config, run_root, dispatch_id, instance=configured)
    run = instance.get_run_by_id(dispatch_id)
    if run is None or run.tags.get("appsec/application_run_id") != run_root.name or not run.is_finished:
        raise ValueError("Dagster dispatch is absent, belongs to another run, or is not terminal")
    launcher = instance.run_launcher
    if launcher.supports_check_run_worker_health:
        status = launcher.check_run_worker_health(run).status.value
    elif type(launcher).__name__ == "DefaultRunLauncher":
        status = code_server_worker_status(run)
    else:
        raise ValueError("Dagster launcher cannot verify stopped workers; cleanup remains uncertain")
    if status not in {"SUCCESS", "NOT_FOUND"}:
        raise ValueError(f"Dagster worker stop is unconfirmed: {status}")
    value = {"schema": "appsec-review/verified-dispatch-stop/1", "run_id": run_root.name,
             "dispatch_id": dispatch_id, "terminal": True, "worker_status": status}
    immutable_bytes(run_root, f"data/recovery/dispatches/{dispatch_id}.json", canonical_json(value))
    return value


def verify_publication(run_root: Path, handoff: Mapping[str, Any], handoff_sha256: str) -> None:
    attempt = safe_path(run_root, handoff["resolving_paths"]["attempt"])
    marker = read_document(attempt / "published.json")
    if (marker.get("schema") != PUBLICATION_PROTOCOL
            or marker.get("handoff_sha256") != handoff_sha256
            or marker.get("status_sha256") != file_sha256(attempt / "status.json")
            or read_document(attempt / "status.json").get("status") != handoff["completion_status"]):
        raise ValueError("job publication is not committed or its completion status changed")


def forced_by_repair(run_root: Path, job_id: str, handoff: Mapping[str, Any]) -> bool:
    binding = current_binding(run_root)
    if not binding or binding["repair"] is None:
        return False
    repair = read_document(verify_reference(run_root, binding["repair"]))
    decision = next((item for item in repair["decisions"] if item["job_id"] == job_id), None)
    if decision is None:
        raise ValueError("job was not included in the admitted repair graph")
    if decision["action"] in {"REUSE", "REVALIDATE"}:
        # REVALIDATE defers to the dispatch-time check: the accepted attempt is reused only when every
        # identity still matches and every pinned upstream is equivalent to the one accepted now.
        return False
    claim = read_document(safe_path(run_root, handoff["resolving_paths"]["attempt"] + "/claim.json"))
    return claim.get("repair_admission_sha256") != binding["repair"]["sha256"]


def revalidation_admitted(run_root: Path, job_id: str) -> bool:
    """Whether the admitted repair plan decided REVALIDATE for ``job_id`` (no binding: no)."""
    binding = current_binding(run_root)
    if not binding or binding["repair"] is None:
        return False
    repair = read_document(verify_reference(run_root, binding["repair"]))
    decision = next((item for item in repair["decisions"] if item["job_id"] == job_id), None)
    return decision is not None and decision["action"] == "REVALIDATE"


def check_successor(config: AppConfig, run_root: Path, envelope: Mapping[str, Any] | None) -> None:
    path = run_root / "data/recovery/successor.json"
    if not path.exists():
        return
    document = read_document(path)
    if (document.get("schema") != "appsec-review/successor-import/1"
            or document["plan"]["resolved_config_sha256"] != config.resolved_sha256):
        raise ValueError("successor must retain the original resolved review configuration")
    required = document.get("required_execution_safety")
    if required is not None and (
            envelope is None or envelope.get("mode") != required["mode"]
            or envelope.get("dagster_run_id") == required["prior_dispatch_id"]
            or envelope.get("submission", {}).get("target_commit") != required["target_commit"]):
        raise ValueError("successor requires a fresh authorized first-error execution-safety envelope")


def _planning_repair_context(config: AppConfig, run_root: Path, jobs: Sequence[Job]) -> dict[str, str]:
    from appsec_review.jobs.job_build_environment_analysis.job import environment_contract
    from appsec_review.retrieval.core import _accepted_handoff

    planner = "job_target_analysis_plan"
    if not any(job.job_id == planner for job in jobs):
        return {}
    pointer_path = safe_path(run_root, f"data/jobs/{planner}/latest.json")
    if not pointer_path.exists():
        return {}
    pointer = read_document(pointer_path)
    handoff, handoff_path = _accepted_handoff(run_root, planner, pointer["handoff_sha256"])
    if handoff_path != safe_path(run_root, pointer["handoff_path"]):
        raise ValueError("published planning handoff pointer changed")
    verify_publication(run_root, handoff, pointer["handoff_sha256"])
    claim_path = handoff["resolving_paths"]["attempt"] + "/claim.json"
    references = [item for item in handoff["artifacts"] if item["path"] == claim_path]
    if handoff["status"] != "ACCEPTED" or len(references) != 1:
        raise ValueError("repair planning context requires a published, hash-pinned claim")
    claim = read_document(verify_reference(run_root, references[0]))
    if any(claim[key] != handoff[key] for key in
           ("run_id", "job_id", "attempt_id", "source_fingerprint", "resolved_config_sha256")):
        raise ValueError("repair planning claim identity differs from its handoff")
    orchestration = claim.get("orchestration")
    if (not isinstance(orchestration, Mapping)
            or not isinstance(orchestration.get("build_environment_contract"), str)):
        raise ValueError("published planning claim has no frozen environment context")
    launch = json.loads(orchestration["build_environment_contract"])
    if not isinstance(launch, dict):
        raise ValueError("published planning environment context is invalid")
    context = {key: orchestration[key] for key in
               ("workflow", "environment_mode", "environment_reference") if key in orchestration}
    prior = dict(claim.get("optional_prior_handoffs", {}))
    if set(prior) & set(claim["upstream_handoffs"]):
        raise ValueError("published planning claim has conflicting current and optional-prior lineages")
    if (any(not isinstance(value, str) for value in context.values())
            or environment_contract(config, context, {**prior, **claim["upstream_handoffs"]}) != launch):
        raise ValueError("published planning environment context does not reproduce from its claim")
    if launch.get("mode") == "OPTIONAL_PRIOR" and "environment_reference" not in context:
        from appsec_review.jobs.job_build_environment_analysis.job import JOB_ID as ENV_JOB_ID
        if ENV_JOB_ID in prior:
            context["environment_reference"] = prior[ENV_JOB_ID]
    return context


_MISSING_STRICTNESS = {"not_applicable": 0, "gap": 1, "reject": 2}


def _compatible_input_requirement(previous: Any, current_inputs: list[Any]) -> bool:
    if not isinstance(previous, Mapping):
        return False
    if previous in current_inputs:
        return True
    old_rank = _MISSING_STRICTNESS.get(previous.get("missing"))
    if old_rank is None:
        return False
    fixed = {key: value for key, value in previous.items() if key != "missing"}
    for candidate in current_inputs:
        if not isinstance(candidate, Mapping):
            continue
        new_rank = _MISSING_STRICTNESS.get(candidate.get("missing"))
        if (new_rank is not None and new_rank >= old_rank
                and {key: value for key, value in candidate.items() if key != "missing"} == fixed):
            return True
    return False


def compatible_dataset_change(previous: Mapping[str, Any], current: Mapping[str, Any]) -> bool:
    """Whether a job's dataset contract only gained datasets or input requirements since ``previous``.

    Narrow by design: the contract schema, job id, steps and shared namespaces must be identical,
    every previously declared dataset must still be declared unchanged, and when the job carries a
    typed contract every other contract field must be identical and every previous input
    requirement must still be present. Anything else (a removed or edited dataset, a removed input,
    a contract schema change, a changed dispatch flag) is an incompatible wire-contract change.
    """
    if not isinstance(previous, Mapping) or not isinstance(current, Mapping):
        return False
    # The recorded contract comes back from JSON (lists); the live one is built from dataclasses
    # (tuples). Compare canonical JSON values, or every unchanged record reads as changed.
    previous = json.loads(canonical_json(previous))
    current = json.loads(canonical_json(current))
    variable = {"sha256", "datasets", "job_contract"}
    if ({key: value for key, value in previous.items() if key not in variable}
            != {key: value for key, value in current.items() if key not in variable}):
        return False
    old_datasets, new_datasets = previous.get("datasets"), current.get("datasets")
    if not isinstance(old_datasets, list) or not isinstance(new_datasets, list):
        return False
    if any(item not in new_datasets for item in old_datasets):
        return False
    if ("job_contract" in previous) != ("job_contract" in current):
        return False
    if "job_contract" in current:
        old_contract, new_contract = previous["job_contract"], current["job_contract"]
        if not isinstance(old_contract, Mapping) or not isinstance(new_contract, Mapping):
            return False
        if ({key: value for key, value in old_contract.items() if key not in {"inputs", "sha256"}}
                != {key: value for key, value in new_contract.items() if key not in {"inputs", "sha256"}}):
            return False
        old_inputs, new_inputs = old_contract.get("inputs"), new_contract.get("inputs")
        if not isinstance(old_inputs, list) or not isinstance(new_inputs, list):
            return False
        if not all(_compatible_input_requirement(item, new_inputs) for item in old_inputs):
            return False
    return True


def plan_repair(config: AppConfig, run_root: Path, jobs: Sequence[Job], source_fingerprint: str, *,
                target_root: Path | None = None, force_from: str | None = None,
                historical_rerun: bool = False, dependencies: Mapping[str, Sequence[str]] | None = None,
                successor: bool = False,
                initial_upstream: Mapping[str, str] | None = None) -> dict[str, Any]:
    from appsec_review.storage.validation import validation_scope
    with validation_scope(run_root):
        return _plan_repair_in_scope(
            config, run_root, jobs, source_fingerprint, target_root=target_root,
            force_from=force_from, historical_rerun=historical_rerun,
            dependencies=dependencies, successor=successor,
            initial_upstream=initial_upstream)


def _plan_repair_in_scope(config: AppConfig, run_root: Path, jobs: Sequence[Job], source_fingerprint: str, *,
                          target_root: Path | None = None, force_from: str | None = None,
                          historical_rerun: bool = False,
                          dependencies: Mapping[str, Sequence[str]] | None = None,
                          successor: bool = False,
                          initial_upstream: Mapping[str, str] | None = None) -> dict[str, Any]:
    from appsec_review.runtime.resume import ResumePlanner
    from appsec_review.runtime.dependencies import graph_dependencies
    release = load_release(config.runtime.repository_root)
    current = current_binding(run_root)
    reasons = list(stopped_reasons(config, run_root))
    if successor:
        reasons = [reason for reason in reasons if reason !=
                   "frozen first-error controller cannot restart in-place; submit a new run"]
    if release is None:
        reasons.append("repaired implementation has no build-time release manifest")
    from appsec_review.config.operational import operational_changes
    from appsec_review.runtime.configuration import (
        admitted_configuration_sha256, candidate_configuration_changes, configuration_snapshot,
    )
    changes = []
    try:
        candidate_configuration_changes(config, run_root)
        prior_configuration = configuration_snapshot(
            run_root, admitted_configuration_sha256(run_root, current))
        changes = operational_changes(prior_configuration.document, json.loads(config.resolved_json))
    except ValueError as exc:
        reasons.append("repair must retain material frozen configuration: " + str(exc))
    historical = current is None or current.get("release") is None
    if historical and not historical_rerun:
        reasons.append("historical implementation is unverified; explicit historical-rerun is required")
    dependencies = graph_dependencies(jobs, dependencies)
    orchestration = (None if historical or successor else _planning_repair_context(config, run_root, jobs))
    retained_upstream = (dict(sorted(initial_upstream.items()))
                         if initial_upstream and not (historical or successor) else None)
    decisions = ResumePlanner(config, run_root, jobs, source_fingerprint, target_root=target_root,
                              orchestration=orchestration, dependencies=dependencies).plan(
                                  force_from=force_from, emit_event=False,
                                  initial_upstream=retained_upstream,
                                  invalidated=historical or successor)
    snapshots, unit_decisions = {}, {}
    for job in jobs:
        if release is not None and job.job_id not in release["jobs"]:
            reasons.append(f"repaired release does not declare {job.job_id}")
        # Changing a wire contract cannot be approved by declaring a source-code repair.
        claims = sorted((run_root / f"data/jobs/{job.job_id}/attempts").glob("*/claim.json"))
        if claims:
            claim = read_document(claims[-1])
            snapshots[job.job_id] = {
                "claim": reference(run_root, claims[-1]),
                "status": reference(run_root, claims[-1].parent / "status.json")
                if (claims[-1].parent / "status.json").exists() else None,
            }
            if claim.get("source_fingerprint") not in {
                    source_fingerprint, "none" if job.always_execute else source_fingerprint}:
                from appsec_review.runtime.launch import TARGET_INDEPENDENT_JOBS
                if job.job_id not in TARGET_INDEPENDENT_JOBS:
                    reasons.append(f"original target fingerprint differs for {job.job_id}")
            if claim.get("component_identities", {}).get("schema") != job.schema_identity:
                reasons.append(f"unsupported schema compatibility change for {job.job_id}")
            from appsec_review.runtime.datasets import dataset_contract
            expected_contract = dataset_contract(
                job.job_id, sorted(set(config.job(job.job_id).steps)
                                   | {unit.unit_id.split(".")[0] for unit in job.units}), job.datasets,
                job_contract=job.contract.document() if job.contract is not None else None)
            recorded_contract = claim.get("dataset_contract", {})
            if recorded_contract.get("sha256") != expected_contract["sha256"]:
                decision = next(item for item in decisions if item.job_id == job.job_id)
                if not compatible_dataset_change(recorded_contract, expected_contract):
                    reasons.append(f"unsupported dataset compatibility change for {job.job_id}")
                elif decision.action not in {"RUN", "INVALIDATE"}:
                    # The widened contract belongs to a fresh attempt; nothing may reuse the old one.
                    reasons.append(f"dataset contract of {job.job_id} changed but its accepted attempt would be reused")
        from appsec_review.runtime.checkpoints import select_units
        unit_decisions[job.job_id] = select_units(run_root, job, {})
    value = {
        "schema": PLAN_SCHEMA, "compatibility": COMPATIBILITY, "run_id": run_root.name,
        "base_binding_sha256": digest(current), "resolved_config_sha256": config.resolved_sha256,
        "source_fingerprint": source_fingerprint, "release_sha256": release["sha256"] if release else None,
        "deployment": deployment_identity(config.runtime.repository_root),
        "historical_rerun": historical_rerun, "force_from": force_from,
        "successor": successor, "attempt_snapshots": snapshots, "unit_decisions": unit_decisions,
        "dependencies": {key: list(value) for key, value in dependencies.items()},
        "decisions": [item.as_dict() for item in decisions], "refusals": sorted(set(reasons)),
        "admissible": not reasons,
    }
    if retained_upstream is not None:
        value["initial_upstream"] = retained_upstream
    if changes:
        value["operational_configuration_changes"] = changes
    return {**value, "plan_sha256": digest(value)}


def admit_repair(config: AppConfig, run_root: Path, jobs: Sequence[Job], plan: Mapping[str, Any], *,
                 target_root: Path | None = None,
                 dependencies: Mapping[str, Sequence[str]] | None = None) -> dict[str, Any]:
    from appsec_review.storage.validation import validation_scope
    with FileLock(run_root / "data/resume.lock"), FileLock(run_root / "data/recovery/admission.lock"), validation_scope(run_root):
        fresh = plan_repair(config, run_root, jobs, plan["source_fingerprint"], target_root=target_root,
                            force_from=plan.get("force_from"), historical_rerun=plan.get("historical_rerun", False),
                            dependencies=dependencies, successor=plan.get("successor", False),
                            initial_upstream=plan.get("initial_upstream"))
        if canonical_json(fresh) != canonical_json(plan):
            raise ValueError("repair plan changed; inspect a fresh plan before admission")
        if not fresh["admissible"]:
            raise ValueError("repair refused: " + "; ".join(fresh["refusals"]))
        release = load_release(config.runtime.repository_root)
        if release is None or release["sha256"] != fresh["release_sha256"]:
            raise ValueError("repaired release changed before admission publication")
        if fresh["successor"]:
            from datetime import datetime, timezone
            from appsec_review.runtime.runner import JobRunner
            runner = JobRunner(config)
            successor_id, successor_root = runner.runs.create(datetime.now(timezone.utc))
            safety_path = run_root / "data/configuration/execution-safety.json"
            required = None
            if safety_path.exists():
                envelope = read_document(safety_path)
                required = {"mode": envelope["mode"], "prior_dispatch_id": envelope["dagster_run_id"],
                            "target_commit": envelope["submission"]["target_commit"]}
            immutable_bytes(successor_root, "data/recovery/successor.json", canonical_json({
                "schema": "appsec-review/successor-import/1", "source_run_id": run_root.name,
                "plan": fresh, "imported_successes": [],
                "required_execution_safety": required,
                "reason": "old evidence is retained in the source run; every job requires fresh admission",
            }))
            if required is None:
                runner._bind_configuration(successor_root)
            return {"successor_run_id": successor_id, "source_run_id": run_root.name,
                    "imported_successes": [], "requires_execution_safety": required is not None,
                    "binding": current_binding(successor_root)}
        from appsec_review.runtime.configuration import persist_configuration_revision
        snapshot = persist_configuration_revision(config, run_root)
        configuration = reference(run_root, snapshot.directory / "manifest.json")
        repair_ref = immutable_bytes(run_root, f"data/recovery/repairs/{fresh['plan_sha256']}.json",
                                     canonical_json({**fresh, "schema": REPAIR_SCHEMA, "admitted": True,
                                                     "configuration": configuration}))
        binding = {"schema": "appsec-review/implementation-binding/1",
                   "release_sha256": release["sha256"], "release": _release_ref(run_root, release),
                   "deployment": fresh["deployment"], "repair": repair_ref}
        # This single atomic pointer is the commit point. Orphaned manifests never grant admission.
        atomic_json(run_root / "data/recovery/current.json", binding)
        return binding
