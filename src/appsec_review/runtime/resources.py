"""Host-metadata leases for aggregate review-action admission."""
from __future__ import annotations

from _thread import RLock
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from functools import wraps
import json
import math
import os
from pathlib import Path
import re
import signal
import time
from typing import Iterator
from uuid import uuid4

from appsec_review.config.assurance import ResourceBudget
from appsec_review.observability.events import EventLog
from appsec_review.storage import atomic_json, bounded_file_lock, canonical_json
from appsec_review.storage.atomic import timed_fsync
from appsec_review.runtime import execution_safety as safety


def process_identity(pid: int) -> str | None:
    try:
        value = Path(f"/proc/{pid}/stat").read_text()
        started = value[value.rfind(")") + 2:].split()[19]
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return f"{boot}:{started}"
    except FileNotFoundError:
        return None


@dataclass
class ActiveLease:
    admission: "ResourceAdmission"
    lease_id: str
    request: "Reservation"
    execution_lock: RLock = field(default_factory=RLock)
    closed: bool = False
    containers: list[str] = field(default_factory=list)
    builds: list[dict] = field(default_factory=list)
    quarantine: str | None = None


_ACTIVE: ContextVar[ActiveLease | None] = ContextVar("resource_lease", default=None)
_OWNER: ContextVar[tuple["ResourceAdmission", EventLog] | None] = ContextVar(
    "review_resource_owner", default=None)


def _ensure_leases_dir(leases_dir: Path) -> None:
    if not leases_dir.is_dir():
        leases_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        try:
            leases_dir.chmod(0o700)
        except OSError:
            pass


def _stage_lease_file(leases_dir: Path, payload: dict) -> Path:
    """Stage lease JSON + fsync to ``leases/.tmp-<uuid4>.json`` outside ``admission.lock``."""
    _ensure_leases_dir(leases_dir)
    staged = leases_dir / f".tmp-{uuid4().hex}.json"
    encoded = canonical_json(payload)
    fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            timed_fsync(stream.fileno())
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    return staged


def _write_lease_file_no_fsync(leases_dir: Path, lease_id: str, payload: dict) -> None:
    _ensure_leases_dir(leases_dir)
    staged = leases_dir / f".tmp-{uuid4().hex}.json"
    encoded = canonical_json(payload)
    fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
        os.replace(staged, leases_dir / f"{lease_id}.json")
    except BaseException:
        staged.unlink(missing_ok=True)
        raise


def _replace_ledger_no_fsync(path: Path, state: dict) -> None:
    """Atomically publish ``leases.json`` without holding ``admission.lock`` across ``fsync``."""
    path = Path(path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    staged = path.parent / f".tmp-{uuid4().hex}.json"
    encoded = canonical_json(state)
    fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
        os.replace(staged, path)
    except BaseException:
        staged.unlink(missing_ok=True)
        raise


def _scan_lease_dir(leases_dir: Path) -> dict[str, dict]:
    """Read committed ``leases/<lease_id>.json`` entries, ignoring ``.tmp-*`` staging files."""
    if not leases_dir.is_dir():
        return {}
    active: dict[str, dict] = {}
    try:
        entries = list(os.scandir(leases_dir))
    except FileNotFoundError:
        return {}
    for item in entries:
        name = item.name
        if name.startswith(".") or not name.endswith(".json"):
            continue
        try:
            if not item.is_file(follow_symlinks=False):
                continue
            raw = Path(item.path).read_bytes()
        except FileNotFoundError:
            continue
        loaded = json.loads(raw.decode("utf-8"))
        if isinstance(loaded, dict):
            active[name[:-5]] = loaded
    return active


def _effective_leases(
    state_leases: dict,
    dir_leases: dict[str, dict],
    *,
    leases_dir_exists: bool,
) -> dict[str, dict]:
    """Combine persistent/quarantined ledger entries with live per-lease ``leases/*.json`` files."""
    combined: dict[str, dict] = {}
    for lease_id, entry in state_leases.items():
        if not isinstance(entry, dict):
            continue
        if (
            not leases_dir_exists
            or "persistent" in entry
            or entry.get("quarantine")
            or entry.get("owner_finished")
        ):
            combined[lease_id] = dict(entry)
    for lease_id, entry in dir_leases.items():
        prior = state_leases.get(lease_id)
        if isinstance(prior, dict):
            merged = {**prior, **entry}
            if "native_engine_scope" in prior and "native_engine_scope" not in entry:
                merged["native_engine_scope"] = prior["native_engine_scope"]
            combined[lease_id] = merged
        else:
            combined[lease_id] = dict(entry)
    return combined


@contextmanager
def review_resource_scope(metadata_root: Path, budget: ResourceBudget, events: EventLog, *,
                          require_container_removal: bool = False, dispatch: str | None = None):
    """``dispatch`` names the orchestrator dispatch whose units take leases in this scope; each lease
    records it so the repair stop gate can tell the live dispatch's own leases from retained ones."""
    from appsec_review.config.native_dagster import native_execution_requested

    if type(require_container_removal) is not bool:
        raise ValueError("container removal policy must be boolean")
    token = _OWNER.set((ResourceAdmission(
        metadata_root, budget,
        require_container_removal=(require_container_removal or native_execution_requested()
                                   or safety.active()), dispatch=dispatch), events))
    try:
        yield
    finally:
        _OWNER.reset(token)


def review_resources_active() -> bool:
    return _OWNER.get() is not None or _ACTIVE.get() is not None


class ImagePreparationUnavailable(RuntimeError):
    """The review has no approved resource-bounded image builder."""


def require_bounded_image_builder() -> None:
    """Require the approved builder when one is configured or native execution is requested.

    Without either, derived images are built into ephemeral run-scoped layers with local ``docker buildx``.
    """
    if review_resources_active():
        from appsec_review.config.native_dagster import native_execution_requested
        from appsec_review.container_runtime.image_builder import builder_configured, require_builder
        if builder_configured() or native_execution_requested():
            require_builder()


@contextmanager
def _reserve_execution(*, cpu: str, memory: str, action: str, timeout_seconds: int):
    owner, active = _OWNER.get(), _ACTIVE.get()
    if owner is None and active is None:
        yield
        return
    if not isinstance(memory, str) or not re.fullmatch(r"[1-9][0-9]*[mg]", memory):
        raise ValueError("container memory must be a bounded MiB/GiB value")
    if active is not None:
        admission = active.admission
        if owner is not None and (
                owner[0].root != admission.root or owner[0].budget != admission.budget
                or owner[0].require_container_removal != admission.require_container_removal):
            raise ValueError("nested execution changed the enclosing resource contract")
    else:
        assert owner is not None
        admission = owner[0]
    request = Reservation(math.ceil(float(cpu)),
                          int(memory[:-1]) * (1024 if memory[-1] == "g" else 1)
                          + admission.budget.staging_memory_mb)
    if active is not None:
        with active.execution_lock:
            if active.closed:
                raise RuntimeError("container launch outlived its resource reservation")
            if any(value > getattr(active.request, name) for name, value in asdict(request).items()):
                raise ValueError("nested container exceeds the enclosing resource reservation")
            yield
        return
    with admission.reserve(request, events=owner[1], action=action, timeout_seconds=timeout_seconds):
        lease = _ACTIVE.get()
        assert lease is not None
        with lease.execution_lock:
            yield


@contextmanager
def reserve_execution(*, cpu: str, memory: str, action: str, timeout_seconds: int):
    with safety.operation(action), _reserve_execution(
            cpu=cpu, memory=memory, action=action, timeout_seconds=timeout_seconds):
        safety.check_running()
        yield


def bounded_execution(*, cpu: str, memory: str, action: str):
    """Reserve preparation and execution together for fixed-limit build executors."""
    def decorate(method):
        @wraps(method)
        def execute(self, *args, **kwargs):
            with reserve_execution(cpu=cpu, memory=memory, action=action,
                                   timeout_seconds=self.timeout_seconds):
                return method(self, *args, **kwargs)
        return execute
    return decorate


@contextmanager
def tracked_container(name: str, runner, *, label: str):
    track_container(name)
    try:
        from appsec_review.runtime import container_memory

        safety.check_running()
        with container_memory.measured(name, label):
            yield
    finally:
        with safety.cleanup_scope():
            _remove_tracked_container(name, runner, label=label)


def _kill_container_clients(name: str) -> None:
    """Kill a dead worker's ``docker run`` client, which could still be about to start ``name``."""
    for entry in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            argv = entry.read_bytes().split(b"\0")
            if Path(os.fsdecode(argv[0])).name == "docker" and os.fsencode(name) in argv:
                os.kill(int(entry.parent.name), signal.SIGKILL)
        except (OSError, ValueError):
            continue


def _remove_tracked_container(name: str, runner, *, label: str):
    removed = runner(("docker", "rm", "--force", name), 60)
    active = _ACTIVE.get()
    require_absence = (safety.active()
                       or active is not None and active.admission.require_container_removal)
    confirmed = not removed[3] and removed[0] == 0
    if require_absence or not confirmed:
        inspected = runner(("docker", "container", "inspect", name,
                            "--format", "{{.State.Running}}"), 60)
        if require_absence:
            absent = {f"{prefix}No such {kind}: {name}".encode()
                      for prefix in ("", "Error: ", "Error response from daemon: ")
                      for kind in ("container", "object")}
            confirmed = (not inspected[3] and inspected[0] not in (None, 0)
                         and inspected[2].strip() in absent)
        else:
            confirmed = not inspected[3] and (
                (inspected[0] == 0 and inspected[1].strip() == b"false")
                or (inspected[0] != 0 and b"No such" in inspected[2]))
    if confirmed:
        container_stopped(name)
    else:
        condition = "removal" if require_absence else "death"
        quarantine_resources(f"{label.lower()}_container_{condition}_unconfirmed")
        raise RuntimeError(f"{label} container {condition} is unconfirmed ({name}); resources quarantined")


def track_container(name: str) -> None:
    current = _ACTIVE.get()
    if current is not None:
        if name not in current.containers:
            current.containers.append(name)
        current.admission._container(current.lease_id, name, stopped=False)


def container_stopped(name: str) -> None:
    current = _ACTIVE.get()
    if current is not None:
        if name in current.containers:
            current.containers.remove(name)
        current.admission._container(current.lease_id, name, stopped=True)


def quarantine_resources(reason: str) -> None:
    current = _ACTIVE.get()
    if current is not None:
        current.quarantine = reason
        current.admission._quarantine(current.lease_id, reason)


def track_image_build(build: dict, *, max_concurrency: int, timeout_seconds: float) -> str:
    active = _ACTIVE.get()
    if active is None or active.closed:
        raise RuntimeError("image builder requires an active resource reservation")
    deadline = time.monotonic() + timeout_seconds
    while True:
        safety.check_running()
        with bounded_file_lock(active.admission.root / "admission.lock", 30):
            path = active.admission.root / "leases.json"
            state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {
                "schema": "appsec-review/resource-leases/1", "leases": {}}
            dir_leases = _scan_lease_dir(active.admission.leases_dir)
            leases = _effective_leases(
                state.get("leases", {}),
                dir_leases,
                leases_dir_exists=active.admission.leases_dir.is_dir(),
            )
            builds = [item for lease in leases.values() for item in lease.get("builds", ())]
            limit = min([max_concurrency, *(item["max_concurrency"] for item in builds)])
            if len(builds) < limit:
                entry = {**build, "max_concurrency": max_concurrency}
                leases[active.lease_id].setdefault("builds", []).append(entry)
                active.builds = list(leases[active.lease_id]["builds"])
                state["leases"] = leases
                if (active.admission.leases_dir / f"{active.lease_id}.json").is_file():
                    _write_lease_file_no_fsync(
                        active.admission.leases_dir, active.lease_id, leases[active.lease_id]
                    )
                atomic_json(path, state)
                return active.lease_id
        if time.monotonic() >= deadline:
            raise TimeoutError("image builder concurrency admission timed out")
        time.sleep(0.05)


def update_image_build(build_id: str, *, worker: dict | None = None, stopped: bool = False) -> None:
    active = _ACTIVE.get()
    if active is None:
        raise RuntimeError("image builder lost its resource reservation")
    with bounded_file_lock(active.admission.root / "admission.lock", 30):
        path = active.admission.root / "leases.json"
        state = json.loads(path.read_text(encoding="utf-8"))
        builds = state["leases"][active.lease_id]["builds"]
        matches = [item for item in builds if item["build_id"] == build_id]
        if len(matches) != 1:
            raise ValueError("image build reservation is missing or ambiguous")
        if stopped:
            builds.remove(matches[0])
        elif worker is not None:
            matches[0]["worker"] = worker
        active.builds = list(builds)
        if (active.admission.leases_dir / f"{active.lease_id}.json").is_file():
            _write_lease_file_no_fsync(
                active.admission.leases_dir, active.lease_id, state["leases"][active.lease_id]
            )
        atomic_json(path, state)


@dataclass(frozen=True, slots=True)
class Reservation:
    cpu: int
    memory_mb: int
    io_slots: int = 1

    def __post_init__(self):
        if (any(type(value) is not int for value in asdict(self).values())
                or self.cpu < 1 or self.memory_mb < 1 or self.io_slots < 0):
            raise ValueError("invalid resource reservation")


class ResourceCapacityInfeasible(RuntimeError):
    """An operator must resolve permanent headroom; queueing cannot make this fit."""

    reason = "persistent_service_capacity_infeasible"
    requirement = "operator_capacity_resolution_required"

    def __init__(self, request: Reservation, permanent: dict, limits: dict):
        self.request = asdict(request)
        self.permanent = dict(permanent)
        self.required_budget = {name: value + permanent[name] for name, value in self.request.items()}
        self.available_budget = dict(limits)
        self.blocking_resources = tuple(name for name, value in self.required_budget.items() if value > limits[name])
        details = "; ".join(
            f"{name}: action {self.request[name]} + permanent {permanent[name]} > budget {limits[name]}"
            for name in self.blocking_resources)
        super().__init__(f"{self.requirement}: {self.reason}; {details}")


LEASE_LIMIT_KEYS: tuple[str, ...] = ("cpu", "memory_mb", "io_slots")


def budget_conflicts(metadata_root: Path, budget: ResourceBudget) -> list[str]:
    """Describe every recorded lease whose limits differ from ``budget``.

    Admission clamps to the minimum limits of all recorded leases (active, persistent, finished but
    quarantined), so a review with another ``review_policy.resources`` budget would silently shrink, or
    be shrunk by, them. Callers that launch a review refuse while this list is non-empty. Reading is
    lock-free: the ledger is replaced atomically, and the check is advisory at launch time.
    """
    root = metadata_root.resolve() / "resource-admission"
    path = root / "leases.json"
    leases_dir = root / "leases"
    state_leases: dict = {}
    if path.exists():
        state = json.loads(path.read_text(encoding="utf-8"))
        if state.get("schema") != "appsec-review/resource-leases/1":
            raise ValueError("unsupported host resource lease schema")
        state_leases = state.get("leases", {})
    dir_leases = _scan_lease_dir(leases_dir)
    if not state_leases and not dir_leases:
        return []
    leases = _effective_leases(state_leases, dir_leases, leases_dir_exists=leases_dir.is_dir())
    wanted = {name: getattr(budget, name) for name in LEASE_LIMIT_KEYS}
    conflicts = []
    for lease_id, entry in sorted(leases.items()):
        limits = {name: entry.get("limits", {}).get(name) for name in LEASE_LIMIT_KEYS}
        if limits != wanted:
            kind = ("persistent" if "persistent" in entry else
                    "quarantined" if entry.get("quarantine") else "active")
            conflicts.append(f"{kind} lease {lease_id} ({entry.get('action', '?')}, pid {entry.get('pid', '?')}) "
                             f"limits {limits} != requested {wanted}")
    return conflicts


class ResourceAdmission:
    def __init__(self, metadata_root: Path, budget: ResourceBudget, *,
                 require_container_removal: bool = False, dispatch: str | None = None):
        if type(require_container_removal) is not bool:
            raise ValueError("container removal policy must be boolean")
        if dispatch is not None and (type(dispatch) is not str or not dispatch):
            raise ValueError("lease dispatch identity must be a non-empty string")
        self.root = metadata_root.resolve() / "resource-admission"
        self.leases_dir = self.root / "leases"
        self.budget = budget
        self.require_container_removal = require_container_removal
        self.dispatch = dispatch

    def _check_permanent_feasibility(self, leases: dict, request: Reservation) -> None:
        persistent = [entry for entry in leases.values() if "persistent" in entry]
        limits = {name: min([getattr(self.budget, name), *(entry["limits"][name] for entry in persistent)])
                  for name in asdict(request)}
        used = {name: sum(entry["reservation"][name] for entry in persistent) for name in limits}
        if any(value + used[name] > limits[name] for name, value in asdict(request).items()):
            raise ResourceCapacityInfeasible(request, used, limits)

    def initialize(self) -> None:
        with bounded_file_lock(self.root / "admission.lock", 30):
            _ensure_leases_dir(self.leases_dir)
            path = self.root / "leases.json"
            if path.exists():
                state = json.loads(path.read_text(encoding="utf-8"))
                if state.get("schema") != "appsec-review/resource-leases/1":
                    raise ValueError("unsupported host resource lease schema")
            else:
                atomic_json(path, {"schema": "appsec-review/resource-leases/1", "leases": {}})
                self._sync_persistent_directory()

    def reserve_persistent(self, lease_id: str, request: Reservation, binding: dict) -> None:
        """Acquire/adopt counted capacity, never tied to the creating process's life.

        Operator services use their UID-dropping broker for client-owned ledgers.
        Ordinary reconciliation cannot remove these leases.
        """
        with bounded_file_lock(self.root / "admission.lock", 30):
            path = self.root / "leases.json"
            state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {
                "schema": "appsec-review/resource-leases/1", "leases": {}}
            if state.get("schema") != "appsec-review/resource-leases/1":
                raise ValueError("unsupported host resource lease schema")
            dir_leases = _scan_lease_dir(self.leases_dir)
            leases = _effective_leases(
                state["leases"], dir_leases, leases_dir_exists=self.leases_dir.is_dir()
            )
            state["leases"] = leases
            if lease_id in leases:
                self._check_persistent(state, lease_id, request, binding)
                return
            self._check_permanent_feasibility(leases, request)
            limits = {name: getattr(self.budget, name) for name in asdict(request)}
            used = {name: sum(entry["reservation"][name] for entry in leases.values())
                    for name in limits}
            effective = {name: min([value, *(entry["limits"][name] for entry in leases.values())])
                         for name, value in limits.items()}
            if any(used[name] + value > effective[name] for name, value in asdict(request).items()):
                raise TimeoutError("persistent service reservation exceeds available aggregate capacity")
            state["leases"][lease_id] = {
                "pid": os.getpid(), "process_identity": process_identity(os.getpid()),
                "containers": [], "builds": [], "reservation": asdict(request),
                "limits": limits, "action": "image.builder.service", "persistent": binding,
            }
            atomic_json(path, state)
            self._sync_persistent_directory()

    def _sync_persistent_directory(self) -> None:
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _check_persistent(self, state: dict, lease_id: str, request: Reservation, binding: dict) -> None:
        limits = {name: getattr(self.budget, name) for name in asdict(request)}
        entry = state.get("leases", {}).get(lease_id)
        if (state.get("schema") != "appsec-review/resource-leases/1" or not isinstance(entry, dict)
                or entry.get("persistent") != binding or entry.get("reservation") != asdict(request)
                or entry.get("limits") != limits or entry.get("action") != "image.builder.service"
                or entry.get("containers") != [] or entry.get("builds") != [] or entry.get("quarantine")):
            raise ValueError("persistent service reservation is missing, rebound or changed")
        for name, limit in limits.items():
            effective = min([limit, *(item["limits"][name] for item in state["leases"].values())])
            if sum(item["reservation"][name] for item in state["leases"].values()) > effective:
                raise ValueError("persistent reservation ledger exceeds the aggregate budget")

    def verify_persistent(self, lease_id: str, request: Reservation, binding: dict) -> None:
        with bounded_file_lock(self.root / "admission.lock", 30):
            state = json.loads((self.root / "leases.json").read_text(encoding="utf-8"))
            dir_leases = _scan_lease_dir(self.leases_dir)
            if dir_leases:
                state = {
                    **state,
                    "leases": _effective_leases(
                        state.get("leases", {}), dir_leases, leases_dir_exists=True
                    ),
                }
            self._check_persistent(state, lease_id, request, binding)

    def _release_persistent(self, lease_id: str, request: Reservation, binding: dict) -> None:
        """Only the operator lifetime adapter calls this after independent shutdown proof."""
        with bounded_file_lock(self.root / "admission.lock", 30):
            path = self.root / "leases.json"
            state = json.loads(path.read_text(encoding="utf-8"))
            self._check_persistent(state, lease_id, request, binding)
            del state["leases"][lease_id]
            atomic_json(path, state)
            self._sync_persistent_directory()

    def _release_sole_persistent(self, lease_id: str, assess) -> dict | None:
        """Drop ``lease_id`` only while it is the ledger's sole lease and ``assess`` returns a receipt."""
        with bounded_file_lock(self.root / "admission.lock", 30):
            path = self.root / "leases.json"
            if not path.exists():
                return None
            state = json.loads(path.read_text(encoding="utf-8"))
            dir_leases = _scan_lease_dir(self.leases_dir)
            leases = state.get("leases")
            if (state.get("schema") != "appsec-review/resource-leases/1" or not isinstance(leases, dict)
                    or set(leases) | set(dir_leases) != {lease_id}):
                return None
            receipt = assess(json.loads(json.dumps(leases[lease_id])))
            if receipt is None:
                return None
            del leases[lease_id]
            state["dropped_persistent"] = [*state.get("dropped_persistent", []), receipt][-32:]
            atomic_json(path, state)
            self._sync_persistent_directory()
            return receipt

    def _container(self, lease_id: str, name: str, *, stopped: bool) -> None:
        with bounded_file_lock(self.root / "admission.lock", 30):
            path = self.root / "leases.json"
            state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {
                "schema": "appsec-review/resource-leases/1", "leases": {}}
            dir_leases = _scan_lease_dir(self.leases_dir)
            leases = _effective_leases(
                state.get("leases", {}), dir_leases, leases_dir_exists=self.leases_dir.is_dir()
            )
            containers = leases[lease_id]["containers"]
            if stopped:
                if name in containers:
                    containers.remove(name)
            elif name not in containers:
                containers.append(name)
            state["leases"] = leases
            if (self.leases_dir / f"{lease_id}.json").is_file():
                _write_lease_file_no_fsync(self.leases_dir, lease_id, leases[lease_id])
            _replace_ledger_no_fsync(path, state)

    def _quarantine(self, lease_id: str, reason: str) -> None:
        with bounded_file_lock(self.root / "admission.lock", 30):
            path = self.root / "leases.json"
            state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {
                "schema": "appsec-review/resource-leases/1", "leases": {}}
            dir_leases = _scan_lease_dir(self.leases_dir)
            leases = _effective_leases(
                state.get("leases", {}), dir_leases, leases_dir_exists=self.leases_dir.is_dir()
            )
            leases[lease_id]["quarantine"] = reason
            state["leases"] = leases
            if (self.leases_dir / f"{lease_id}.json").is_file():
                _write_lease_file_no_fsync(self.leases_dir, lease_id, leases[lease_id])
            atomic_json(path, state)

    def reconcile(self, confirmed_stopped, *, confirmed_cleanup=lambda entry: False,
                  confirmed_build_stopped=lambda build: False, lease_filter=lambda entry: True,
                  confirmed_removed=lambda name: False) -> list[str]:
        """Reclaim dead owners only after recorded containers and builds are independently stopped."""
        path = self.root / "leases.json"
        if not path.exists() and not self.leases_dir.is_dir():
            return []
        removed = []
        with bounded_file_lock(self.root / "admission.lock", 30):
            state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {
                "schema": "appsec-review/resource-leases/1", "leases": {}}
            dir_leases = _scan_lease_dir(self.leases_dir)
            combined = dict(state.get("leases", {}))
            for lid, entry in dir_leases.items():
                combined.setdefault(lid, entry)
            for lease_id, entry in list(combined.items()):
                if "persistent" in entry:
                    continue
                if not lease_filter(dict(entry)):
                    continue
                identity = entry.get("process_identity")
                if identity is None:
                    continue
                if process_identity(entry["pid"]) == identity and not entry.get("owner_finished"):
                    continue
                cleanup = entry.get("container_cleanup", "stopped")
                if cleanup not in {"stopped", "removed"}:
                    raise ValueError("unsupported container cleanup policy")
                confirm = confirmed_removed if cleanup == "removed" else confirmed_stopped
                if (entry.get("quarantine") and not confirmed_cleanup(dict(entry))) or not all(
                        confirm(name) for name in entry.get("containers", ())):
                    continue
                if not all(confirmed_build_stopped(dict(build)) for build in entry.get("builds", ())):
                    continue
                removed.append(lease_id)
                state.get("leases", {}).pop(lease_id, None)
                (self.leases_dir / f"{lease_id}.json").unlink(missing_ok=True)
            if path.exists() or removed:
                atomic_json(path, state)
        return removed

    def _settle(self, active: ActiveLease) -> bool:
        """Release a finished lease, or quarantine it while anything it started may still run."""
        lease_id = active.lease_id
        path = self.root / "leases.json"
        lease_file = self.leases_dir / f"{lease_id}.json"
        if not active.containers and not active.builds and not active.quarantine:
            # Direct atomic unlink frees per-lease directory capacity immediately outside admission.lock.
            lease_file.unlink(missing_ok=True)
            retained = False
            if path.exists():
                with bounded_file_lock(self.root / "admission.lock", 30):
                    if path.exists():
                        state = json.loads(path.read_text(encoding="utf-8"))
                        if isinstance(state.get("leases"), dict) and lease_id in state["leases"]:
                            del state["leases"][lease_id]
                            _replace_ledger_no_fsync(path, state)
        else:
            with bounded_file_lock(self.root / "admission.lock", 30):
                state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {
                    "schema": "appsec-review/resource-leases/1", "leases": {}}
                dir_leases = _scan_lease_dir(self.leases_dir)
                leases = _effective_leases(
                    state.get("leases", {}), dir_leases, leases_dir_exists=True
                )
                if lease_id not in leases:
                    lease_file.unlink(missing_ok=True)
                    raise ValueError("active resource lease disappeared")
                lease = leases[lease_id]
                lease_file.unlink(missing_ok=True)
                retained = bool(lease.get("containers") or lease.get("builds") or lease.get("quarantine"))
                if retained:
                    reason = ("image_builder_cleanup_unconfirmed"
                              if lease.get("builds") and not lease.get("containers")
                              else "container_death_unconfirmed")
                    lease["quarantine"] = lease.get("quarantine", reason)
                    lease["owner_finished"] = True
                    leases[lease_id] = lease
                    state["leases"] = leases
                    atomic_json(path, state)
                else:
                    leases.pop(lease_id, None)
                    state["leases"] = leases
                    _replace_ledger_no_fsync(path, state)
        return retained

    def settle_dead_owner(self, pid: int, identity: str, runner) -> list[tuple[str, dict, bool]]:
        """Finish the leases a killed process left open, stopping their containers first.

        A killed process runs no cleanup of its own, so its containers keep running and its leases
        keep counting against the budget. The caller must be the parent that reaped ``pid``: that is
        the proof that nothing else will use or release them. Leases with image builds or a native
        engine scope belong to the builder's own reconciler and stay. Returns each lease id, its
        recorded entry and whether it had to be quarantined.
        """
        path = self.root / "leases.json"
        state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        leases = _effective_leases(state.get("leases", {}), _scan_lease_dir(self.leases_dir),
                                   leases_dir_exists=self.leases_dir.is_dir())
        settled = []
        for lease_id, entry in sorted(leases.items()):
            if (entry.get("pid") != pid or entry.get("process_identity") != identity
                    or any(entry.get(name) for name in (
                        "persistent", "owner_finished", "quarantine", "builds", "native_engine_scope"))):
                continue
            admission = ResourceAdmission(
                self.root.parent, self.budget,
                require_container_removal=entry.get("container_cleanup") == "removed")
            active = ActiveLease(admission, lease_id, Reservation(**entry["reservation"]),
                                 containers=list(entry.get("containers", ())))
            token = _ACTIVE.set(active)
            try:
                with safety.cleanup_scope():
                    for name in list(active.containers):
                        _kill_container_clients(name)
                        try:
                            _remove_tracked_container(name, runner, label="Orphaned")
                        except RuntimeError:
                            continue
            finally:
                _ACTIVE.reset(token)
            settled.append((lease_id, entry, admission._settle(active)))
        return settled

    @contextmanager
    def reserve(self, request: Reservation, *, events: EventLog, action: str,
                timeout_seconds: int = 3600, unit_id: str | None = None,
                scope_id: str | None = None, query_profile: str | None = None) -> Iterator[str]:
        limits = {name: getattr(self.budget, name) for name in asdict(request)}
        if any(value > limits[name] for name, value in asdict(request).items()):
            raise ValueError(f"{action} reservation exceeds the configured aggregate resource budget")
        lease_id = uuid4().hex
        start = time.monotonic()
        correlation = {"span_id": lease_id, "operation_id": action, "unit_id": unit_id,
                       "scope_id": scope_id, "query_profile": query_profile,
                       "admission_timeout_seconds": timeout_seconds}
        events.write("RESOURCE_ELIGIBLE", **correlation, reservation=asdict(request))
        path = self.root / "leases.json"
        entry_doc: dict = {
            "pid": os.getpid(),
            "process_identity": process_identity(os.getpid()),
            "containers": [],
            "reservation": asdict(request),
            "limits": limits,
            "action": action,
            "dispatch": self.dispatch,
        }
        if self.require_container_removal:
            entry_doc["container_cleanup"] = "removed"

        # Stage lease JSON + fsync outside admission.lock so lock hold is fast check + os.replace.
        staged_lease: Path | None = _stage_lease_file(self.leases_dir, entry_doc)
        lease_file = self.leases_dir / f"{lease_id}.json"
        try:
            while True:
                safety.check_running()
                with bounded_file_lock(self.root / "admission.lock", 30):
                    state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {
                        "schema": "appsec-review/resource-leases/1", "leases": {}}
                    if state.get("schema") != "appsec-review/resource-leases/1":
                        raise ValueError("unsupported host resource lease schema")
                    dir_leases = _scan_lease_dir(self.leases_dir)
                    leases = _effective_leases(
                        state["leases"], dir_leases, leases_dir_exists=self.leases_dir.is_dir()
                    )
                    try:
                        self._check_permanent_feasibility(leases, request)
                    except ResourceCapacityInfeasible as exc:
                        events.write(
                            "RESOURCE_INFEASIBLE", **correlation, reason=exc.reason, requirement=exc.requirement,
                            reservation=exc.request, permanent_reservation=exc.permanent,
                            required_budget=exc.required_budget, available_budget=exc.available_budget,
                            blocking_resources=list(exc.blocking_resources),
                        )
                        raise
                    effective = {name: min([limit, *(entry["limits"][name] for entry in leases.values())])
                                 for name, limit in limits.items()}
                    used = {name: sum(entry["reservation"][name] for entry in leases.values())
                            for name in limits}
                    if all(used[name] + value <= effective[name] for name, value in asdict(request).items()):
                        assert staged_lease is not None
                        os.replace(staged_lease, lease_file)
                        staged_lease = None
                        leases[lease_id] = dict(entry_doc)
                        state["leases"] = leases
                        _replace_ledger_no_fsync(path, state)
                        break
                if time.monotonic() - start >= timeout_seconds:
                    events.write("RESOURCE_TIMED_OUT", **correlation,
                                 queue_delay_ms=int((time.monotonic() - start) * 1000),
                                 reason="admission_timeout_or_unreconciled_lease")
                    raise TimeoutError(f"{action} admission timed out waiting for aggregate capacity")
                time.sleep(0.02)
        finally:
            if staged_lease is not None:
                staged_lease.unlink(missing_ok=True)

        active = ActiveLease(self, lease_id, request)
        token = _ACTIVE.set(active)
        try:
            events.write("RESOURCE_ADMITTED", **correlation,
                         queue_delay_ms=int((time.monotonic() - start) * 1000),
                         reservation=asdict(request))
            safety.check_running()
            yield lease_id
        finally:
            with active.execution_lock:
                active.closed = True
            _ACTIVE.reset(token)
            retained = self._settle(active)
            events.write("RESOURCE_QUARANTINED" if retained else "RESOURCE_RELEASED",
                         **correlation)


ResourceGovernor = ResourceAdmission
