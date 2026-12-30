"""OOM / SIGKILL / crash supervisor, graceful quiesce, reduced-concurrency retry, and gap degradation."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import ctypes
from dataclasses import dataclass, replace as dc_replace
import errno
import gc
import hashlib
import json
import multiprocessing
import os
from pathlib import Path, PurePosixPath
import pickle
import shutil
import signal
import sys
import tempfile
import time
import traceback
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.observability import PipelineLog
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.resources import process_identity
from appsec_review.signing.core import SignatureVerificationError
from appsec_review.signing.sitecustomize_shim import EXIT_VERIFICATION_FAILED
from appsec_review.storage import FileLock, atomic_bytes, atomic_json, file_sha256

if TYPE_CHECKING:
    from appsec_review.config import JobConfig
    from appsec_review.runtime.artifacts import Artifact
    from appsec_review.runtime.job import Job, JobContext

OOM_GUARD_ENV = "APPSEC_REVIEW_OOM_GUARD"
REDUCED_CONCURRENCY_ENV = "APPSEC_REVIEW_REDUCED_CONCURRENCY"
# Set beside it for a retry whose fault had nothing to do with memory; model calls are then only halved.
RETRY_FAULT_ENV = "APPSEC_REVIEW_RETRY_FAULT"
RETRY_NOT_MEMORY = "not_memory"
EFFECTIVE_MEMORY_MAX_BYTES_ENV = "APPSEC_REVIEW_EFFECTIVE_MEMORY_MAX_BYTES"
OOM_WORKER_PID_ENV = "APPSEC_REVIEW_OOM_WORKER_PID"
OOM_WORKER_START_METHOD_ENV = "APPSEC_REVIEW_OOM_WORKER_START_METHOD"
OOM_QUIESCE_MAX_SECONDS_ENV = "APPSEC_REVIEW_OOM_QUIESCE_MAX_SECONDS"
OOM_QUIESCE_POLL_SECONDS_ENV = "APPSEC_REVIEW_OOM_QUIESCE_POLL_SECONDS"
DEGRADED_REVIEW_HANDOFF_SCHEMA = "appsec-review/degraded-review-handoff/1"

OOM_SCORE_ADJ_TARGET = 500
DEFAULT_QUIESCE_MAX_WAIT_SECONDS = 12.0
DEFAULT_QUIESCE_POLL_INTERVAL_SECONDS = 1.0
MEMORY_PRESSURE_RATIO_THRESHOLD = 0.75
MIN_STABLE_MEM_AVAILABLE_BYTES = 256 * 1024 * 1024
_M_ARENA_MAX = -8  # malloc.h

_RESOURCE_ERRNOS = frozenset({
    errno.ENOMEM,
    errno.EMFILE,
    errno.ENFILE,
    errno.EAGAIN,
    errno.ENOSPC,
})

_FAIL_CLOSED_CLASS_SUFFIXES = (
    "SecurityError",
    "SignatureVerificationError",
    "IntegrityError",
    "CustodyError",
    "VerificationError",
    "AdmissionError",
    "PolicyError",
    "UnitOutputContractError",
    "JobStoppedByFaultError",
    "GraphLookupBuildError",
    "PackageAssemblyError",
    "SecurityTaggingError",
    "LeadCheckOutageError",
    "ReachabilityMissingError",
    "ScoringLimitError",
    "UnusableAnswersError",
    "VettingNotConfiguredError",
    "OwaspAssessmentError",
)

_FAIL_CLOSED_VALUE_ERROR_SUBSTRINGS = (
    "escapes run",
    "escapes root",
    "escapes artifact directory",
    "escapes output directory",
    "outside review scope",
    "execution safety",
    "safety envelope",
    "collection refuses",
    "collection requires",
    "partial execution of a collection graph",
    "signed module",
    "shared artifact integrity mismatch",
    "shared artifact symlink",
    "shared artifact path escapes",
    "configuration source changed",
    "configuration source layer changed",
    "native launch differs",
    "unit result integrity failed",
    "completed unit result hash mismatch",
    "completed unit result missing",
    "unit has no terminal receipt",
    "failed result cannot flip current symlink",
    "run-owned artifact changed",
    "run-owned resolved configuration hash mismatch",
    "immutable index shard conflicts",
    "immutable shared artifact conflicts",
    "reused index shard bytes differ",
    "artifact integrity mismatch",
    "accepted file digest changed",
    "accepted file size changed",
)


@dataclass(frozen=True, slots=True)
class MemorySnapshot:
    """Point-in-time cgroup v2 and /proc/meminfo memory telemetry."""

    cgroup_memory_current: int | None = None
    cgroup_memory_max: int | None = None
    cgroup_memory_peak: int | None = None
    cgroup_oom_count: int | None = None
    cgroup_oom_kill_count: int | None = None
    mem_available_bytes: int | None = None
    mem_total_bytes: int | None = None

    def to_dict(self) -> dict[str, int | None]:
        return {
            "cgroup_memory_current": self.cgroup_memory_current,
            "cgroup_memory_max": self.cgroup_memory_max,
            "cgroup_memory_peak": self.cgroup_memory_peak,
            "cgroup_oom_count": self.cgroup_oom_count,
            "cgroup_oom_kill_count": self.cgroup_oom_kill_count,
            "mem_available_bytes": self.mem_available_bytes,
            "mem_total_bytes": self.mem_total_bytes,
        }


@dataclass(frozen=True, slots=True)
class FaultRecord:
    """Normalized fault telemetry captured from an isolated worker crash or exception."""

    fault_type: str
    exit_code: int
    signal_name: str | None
    error_summary: str
    cgroup_oom_kill_delta: int
    cgroup_memory_current: int | None
    cgroup_memory_max: int | None
    cgroup_memory_peak: int | None = None
    mem_available_bytes: int | None = None
    worker_pid: int | None = None
    worker_pgid: int | None = None
    traceback_text: str = ""

    @property
    def may_be_memory(self) -> bool:
        """False only when the fault names another cause; a worker that just died may have run out of memory."""
        if self.cgroup_oom_kill_delta:
            return True
        if self.fault_type == "resource_oserror":
            return f"[Errno {errno.ENOMEM}]" in self.error_summary
        return self.fault_type != "unit_exception"

    def telemetry_details(
        self,
        *,
        job_id: str,
        attempt_id: str,
        unit_id: str,
        attempt_number: int,
    ) -> dict[str, Any]:
        return {
            "job_id": job_id,
            "attempt_id": attempt_id,
            "unit_id": unit_id,
            "attempt_number": attempt_number,
            "fault_type": self.fault_type,
            "exit_code": self.exit_code,
            "signal_name": self.signal_name,
            "cgroup_oom_kill_delta": self.cgroup_oom_kill_delta,
            "cgroup_memory_current": self.cgroup_memory_current,
            "cgroup_memory_max": self.cgroup_memory_max,
            "cgroup_memory_peak": self.cgroup_memory_peak,
            "mem_available_bytes": self.mem_available_bytes,
            "error_summary": self.error_summary[:512],
        }


@dataclass(frozen=True, slots=True)
class GuardedExecutionOutcome:
    """Outcome of executing a unit or finalizer under two-attempt OOM guard supervision."""

    degraded: bool
    value: Any = None
    attempt_count: int = 1
    first_fault: FaultRecord | None = None
    second_fault: FaultRecord | None = None


def is_reduced_concurrency_enabled(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    raw = str(source.get(REDUCED_CONCURRENCY_ENV, "")).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def is_memory_retry(env: Mapping[str, str] | None = None) -> bool:
    """Whether this is the retry of a unit whose fault was, or may have been, a lack of memory."""
    source = os.environ if env is None else env
    return is_reduced_concurrency_enabled(env) and source.get(RETRY_FAULT_ENV) != RETRY_NOT_MEMORY


def in_isolated_worker(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    raw = source.get(OOM_WORKER_PID_ENV, "")
    return bool(raw) and raw == str(os.getpid())


def clamp_job_config_concurrency(
    job_cfg: "JobConfig",
    *,
    max_job_workers: int = 2,
    max_step_workers: int = 2,
    max_task_workers: int = 1,
) -> "JobConfig":
    """Clamp JobConfig/StepConfig/TaskConfig worker counts while preserving exact step/task order."""
    clamped_steps = {}
    changed = False
    target_job_workers = max(1, min(int(job_cfg.workers), int(max_job_workers)))
    if target_job_workers != job_cfg.workers:
        changed = True
    for step_id, step_cfg in job_cfg.steps.items():
        clamped_tasks = {}
        step_changed = False
        target_step_workers = max(1, min(int(step_cfg.workers), int(max_step_workers)))
        if target_step_workers != step_cfg.workers:
            step_changed = True
        for task_id, task_cfg in step_cfg.tasks.items():
            target_task_workers = max(1, min(int(task_cfg.workers), int(max_task_workers)))
            if target_task_workers != task_cfg.workers:
                clamped_tasks[task_id] = dc_replace(task_cfg, workers=target_task_workers)
                step_changed = True
            else:
                clamped_tasks[task_id] = task_cfg
        if step_changed:
            clamped_steps[step_id] = dc_replace(
                step_cfg,
                workers=target_step_workers,
                tasks=MappingProxyType(clamped_tasks),
            )
            changed = True
        else:
            clamped_steps[step_id] = step_cfg
    if not changed:
        return job_cfg
    return dc_replace(
        job_cfg,
        workers=target_job_workers,
        steps=MappingProxyType(clamped_steps),
    )


def _parse_int_file(path: Path) -> int | None:
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw or raw == "max":
        return None
    try:
        val = int(raw)
    except ValueError:
        return None
    # Treat huge sentinel limits (>= 2^60) as unbounded.
    if val >= (1 << 60) or val < 0:
        return None
    return val


def _parse_memory_events(path: Path) -> tuple[int | None, int | None]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None, None
    oom_val: int | None = None
    oom_kill_val: int | None = None
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) != 2:
            continue
        key, raw_num = parts
        try:
            num = int(raw_num)
        except ValueError:
            continue
        if key == "oom":
            oom_val = num
        elif key == "oom_kill":
            oom_kill_val = num
    return oom_val, oom_kill_val


def _parse_meminfo(path: Path) -> tuple[int | None, int | None]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None, None
    avail: int | None = None
    total: int | None = None
    for line in text.splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                avail = int(parts[1]) * 1024
        elif line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                total = int(parts[1]) * 1024
        if avail is not None and total is not None:
            break
    return avail, total


def _candidate_cgroup_dirs(
    cgroup_root: Path,
    proc_cgroup_path: Path,
) -> list[Path]:
    dirs: list[Path] = []
    if (cgroup_root / "memory.current").is_file() or (cgroup_root / "memory.events").is_file():
        dirs.append(cgroup_root)
    try:
        lines = proc_cgroup_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    for line in lines:
        # cgroup v2 format: "0::/some/slice/path"
        if line.startswith("0::"):
            rel = line[3:].strip().lstrip("/")
            if rel:
                leaf = cgroup_root / rel
                cur = leaf
                chain: list[Path] = []
                while True:
                    if cur.is_dir() and cur not in chain:
                        chain.append(cur)
                    if cur == cgroup_root or cur.parent == cur:
                        break
                    cur = cur.parent
                dirs = chain + [d for d in dirs if d not in chain]
            break
    if cgroup_root not in dirs:
        dirs.append(cgroup_root)
    return dirs


def _parse_positive_memory_bytes(raw: str | int | None) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text or text == "max":
        return None
    try:
        val = int(text)
    except ValueError:
        return None
    if val >= (1 << 60) or val <= 0:
        return None
    return val


def _ancestor_cgroup_chain(cg_dir: Path, cgroup_root: Path) -> list[Path]:
    """Return ``cg_dir`` followed by every parent directory up to ``cgroup_root`` inclusive."""
    resolved_root = cgroup_root.resolve()
    cur = cg_dir.resolve()
    chain: list[Path] = []
    while True:
        if cur.is_dir() and cur not in chain:
            chain.append(cur)
        if cur == resolved_root or cur.parent == cur:
            break
        if resolved_root not in cur.parents:
            break
        cur = cur.parent
    if resolved_root.is_dir() and resolved_root not in chain:
        chain.append(resolved_root)
    return chain


def sample_memory_telemetry(
    *,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    meminfo_path: Path = Path("/proc/meminfo"),
    proc_cgroup_path: Path = Path("/proc/self/cgroup"),
    env: Mapping[str, str] | None = None,
) -> MemorySnapshot:
    """Sample cgroup v2 memory counters (taking min(memory.max) across ancestors + env) and /proc/meminfo."""
    root_path = Path(cgroup_root)
    candidates = _candidate_cgroup_dirs(root_path, Path(proc_cgroup_path))
    expanded_dirs: list[Path] = []
    for cand in candidates:
        for anc in _ancestor_cgroup_chain(cand, root_path):
            if anc not in expanded_dirs:
                expanded_dirs.append(anc)

    mem_current: int | None = None
    mem_max_candidates: list[int] = []
    mem_peak: int | None = None
    oom_counts: list[int] = []
    oom_kill_counts: list[int] = []

    for cg_dir in expanded_dirs:
        if mem_current is None:
            mem_current = _parse_int_file(cg_dir / "memory.current")
        parsed_max = _parse_int_file(cg_dir / "memory.max")
        if parsed_max is not None and parsed_max > 0:
            mem_max_candidates.append(parsed_max)
        if mem_peak is None:
            mem_peak = _parse_int_file(cg_dir / "memory.peak")
        ev_oom, ev_kill = _parse_memory_events(cg_dir / "memory.events")
        if ev_oom is not None:
            oom_counts.append(ev_oom)
        if ev_kill is not None:
            oom_kill_counts.append(ev_kill)

    oom_count = max(oom_counts) if oom_counts else None
    oom_kill_count = max(oom_kill_counts) if oom_kill_counts else None

    # cgroup v1 fallback when v2 files are absent
    if mem_current is None:
        mem_current = _parse_int_file(root_path / "memory" / "memory.usage_in_bytes")
    if not mem_max_candidates:
        v1_max = _parse_int_file(root_path / "memory" / "memory.limit_in_bytes")
        if v1_max is not None and v1_max > 0:
            mem_max_candidates.append(v1_max)

    source_env = os.environ if env is None else env
    env_max = _parse_positive_memory_bytes(source_env.get(EFFECTIVE_MEMORY_MAX_BYTES_ENV))
    if env_max is not None:
        mem_max_candidates.append(env_max)

    mem_max = min(mem_max_candidates) if mem_max_candidates else None

    mem_avail, mem_total = _parse_meminfo(Path(meminfo_path))
    return MemorySnapshot(
        cgroup_memory_current=mem_current,
        cgroup_memory_max=mem_max,
        cgroup_memory_peak=mem_peak,
        cgroup_oom_count=oom_count,
        cgroup_oom_kill_count=oom_kill_count,
        mem_available_bytes=mem_avail,
        mem_total_bytes=mem_total,
    )


def reclaimable_file_cache_bytes(cgroup_root: Path = Path("/sys/fs/cgroup"),
                                 proc_cgroup_path: Path = Path("/proc/self/cgroup")) -> int:
    """File cache counted in ``memory.current`` that the kernel gives back when a process needs memory."""
    for directory in _candidate_cgroup_dirs(cgroup_root, proc_cgroup_path):
        try:
            lines = (directory / "memory.stat").read_text(encoding="ascii").splitlines()
            values = dict(line.split() for line in lines)
            return sum(int(values.get(name, 0)) for name in ("inactive_file", "active_file", "slab_reclaimable"))
        except (OSError, ValueError):
            continue
    return 0


def signal_name_for_exit_code(exit_code: int | None) -> str | None:
    if exit_code is None or exit_code == 0:
        return None
    sig_num: int | None = None
    if exit_code < 0:
        sig_num = -exit_code
    elif 128 < exit_code <= 192:
        sig_num = exit_code - 128
    if sig_num is None:
        return None
    try:
        return signal.Signals(sig_num).name
    except ValueError:
        return f"SIG{sig_num}"


def is_fail_closed_exit_code(exit_code: int | None) -> bool:
    if exit_code is None:
        return False
    if exit_code == EXIT_VERIFICATION_FAILED:
        return True
    sig_name = signal_name_for_exit_code(exit_code)
    return sig_name == "SIGINT"


def is_fail_closed_exception(exc: BaseException) -> bool:
    """Return True for cancellation, signing, provenance, custody, scope, and integrity failures."""
    if isinstance(exc, (safety.ReviewStopped, KeyboardInterrupt, SystemExit, GeneratorExit)):
        return True
    if not isinstance(exc, Exception):
        # Includes pytest.fail / OutcomeException and other BaseException control flow.
        return True
    if isinstance(exc, (SignatureVerificationError, PermissionError)):
        return True
    cls_name = type(exc).__name__
    if cls_name.endswith(_FAIL_CLOSED_CLASS_SUFFIXES):
        return True
    cause = getattr(exc, "__cause__", None) or getattr(exc, "__context__", None)
    if cause is not None and cause is not exc and isinstance(cause, safety.ReviewStopped):
        return True
    msg = str(exc)
    msg_lower = msg.lower()
    if isinstance(exc, RuntimeError) and msg_lower.startswith("review stopped:"):
        return True
    if isinstance(exc, ValueError) and any(
        token in msg_lower for token in _FAIL_CLOSED_VALUE_ERROR_SUBSTRINGS
    ):
        return True
    return False


def classify_exception(
    exc: BaseException,
    *,
    before: MemorySnapshot,
    after: MemorySnapshot,
    exit_code: int = 1,
    traceback_text: str = "",
) -> FaultRecord:
    oom_delta = max(
        0,
        int(after.cgroup_oom_kill_count or 0) - int(before.cgroup_oom_kill_count or 0),
    )
    if isinstance(exc, MemoryError):
        fault_type = "memory_error"
    elif isinstance(exc, OSError) and getattr(exc, "errno", None) in _RESOURCE_ERRNOS:
        fault_type = "resource_oserror"
    elif isinstance(exc, ChildProcessError):
        fault_type = "worker_crash"
    elif oom_delta > 0:
        fault_type = "oom_sigkill"
    else:
        fault_type = "unit_exception"
    summary = f"{type(exc).__name__}: {exc}".strip()
    return FaultRecord(
        fault_type=fault_type,
        exit_code=exit_code,
        signal_name=signal_name_for_exit_code(exit_code),
        error_summary=summary[:512],
        cgroup_oom_kill_delta=oom_delta,
        cgroup_memory_current=after.cgroup_memory_current,
        cgroup_memory_max=after.cgroup_memory_max,
        cgroup_memory_peak=after.cgroup_memory_peak,
        mem_available_bytes=after.mem_available_bytes,
        traceback_text=traceback_text or "".join(traceback.format_exception(exc)),
    )


def classify_worker_exit(
    exit_code: int,
    *,
    before: MemorySnapshot,
    after: MemorySnapshot,
    worker_pid: int | None = None,
    worker_pgid: int | None = None,
) -> FaultRecord:
    sig_name = signal_name_for_exit_code(exit_code)
    oom_delta = max(
        0,
        int(after.cgroup_oom_kill_count or 0) - int(before.cgroup_oom_kill_count or 0),
    )
    if sig_name == "SIGKILL" or exit_code in {-9, 137} or oom_delta > 0:
        fault_type = "oom_sigkill"
    else:
        fault_type = "worker_crash"
    sig_desc = f" ({sig_name})" if sig_name else ""
    summary = (
        f"isolated worker pid={worker_pid} terminated abruptly with exit_code={exit_code}{sig_desc}"
    )
    if oom_delta > 0:
        summary += f" [cgroup oom_kill_delta={oom_delta}]"
    return FaultRecord(
        fault_type=fault_type,
        exit_code=exit_code,
        signal_name=sig_name,
        error_summary=summary[:512],
        cgroup_oom_kill_delta=oom_delta,
        cgroup_memory_current=after.cgroup_memory_current,
        cgroup_memory_max=after.cgroup_memory_max,
        cgroup_memory_peak=after.cgroup_memory_peak,
        mem_available_bytes=after.mem_available_bytes,
        worker_pid=worker_pid,
        worker_pgid=worker_pgid,
        traceback_text=f"{summary}\n",
    )


def apply_child_oom_score_adj(
    pid: int | None = None,
    score: int = OOM_SCORE_ADJ_TARGET,
    *,
    proc_root: Path = Path("/proc"),
) -> bool:
    """Best-effort set /proc/<pid|self>/oom_score_adj so Linux OOM targets the worker, not Dagster."""
    target_segment = "self" if pid is None else str(int(pid))
    adj_path = Path(proc_root) / target_segment / "oom_score_adj"
    try:
        adj_path.write_text(f"{int(score)}\n", encoding="ascii")
        return True
    except OSError:
        return False


def limit_malloc_arenas(count: int) -> bool:
    """Let all threads of this process share ``count`` C heaps; each heap keeps its own free memory.

    A worker is forked, so ``MALLOC_ARENA_MAX`` in its environment only reaches programs it starts.
    Call it before the threads start: the C library no longer changes its limit once it has over eight heaps.
    """
    try:
        return bool(ctypes.CDLL(None).mallopt(_M_ARENA_MAX, count))
    except (AttributeError, OSError, TypeError):
        return False


def retry_environment_overrides(sqlite_tmpdir: Path, *, memory_fault: bool = True) -> dict[str, str]:
    sqlite_tmpdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(sqlite_tmpdir, 0o700)
    except OSError:
        pass
    return {
        REDUCED_CONCURRENCY_ENV: "1",
        **({} if memory_fault else {RETRY_FAULT_ENV: RETRY_NOT_MEMORY}),
        "OMP_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
        "NUMEXPR_NUM_THREADS": "1",
        "MALLOC_ARENA_MAX": "2",
        "SQLITE_TMPDIR": str(sqlite_tmpdir),
    }


def _write_ipc_payload(outcome_path: Path, payload: Mapping[str, Any]) -> None:
    raw = pickle.dumps(dict(payload), protocol=pickle.HIGHEST_PROTOCOL)
    tmp_path = outcome_path.with_name(f".{outcome_path.name}.{os.getpid()}.tmp")
    with tmp_path.open("wb") as handle:
        handle.write(raw)
        handle.flush()
    os.replace(tmp_path, outcome_path)


def _reconstruct_exception(payload: Mapping[str, Any]) -> BaseException:
    pickled_exc = payload.get("pickled_exc")
    if isinstance(pickled_exc, (bytes, bytearray)):
        try:
            restored = pickle.loads(pickled_exc)
            if isinstance(restored, BaseException):
                return restored
        except Exception:  # noqa: BLE001
            pass
    if payload.get("is_review_stopped"):
        return safety.ReviewStopped(str(payload.get("message") or "review stopped"))
    if payload.get("is_signature_error"):
        return SignatureVerificationError(str(payload.get("message") or "signature verification failed"))
    if payload.get("is_permission_error"):
        return PermissionError(str(payload.get("message") or "permission denied"))
    if payload.get("is_memory_error"):
        return MemoryError(str(payload.get("message") or "out of memory"))
    err_no = payload.get("errno")
    if isinstance(err_no, int):
        return OSError(err_no, str(payload.get("message") or os.strerror(err_no)))
    exc_type = str(payload.get("exc_type") or "RuntimeError")
    msg = str(payload.get("message") or exc_type)
    if exc_type.endswith("IntegrityError"):
        from appsec_review.review.models import IntegrityError

        return IntegrityError(msg)
    if exc_type == "ChildProcessError":
        return ChildProcessError(msg)
    if exc_type == "ValueError":
        return ValueError(msg)
    return RuntimeError(f"{exc_type}: {msg}")


def _isolated_worker_entry(
    fn: Callable[[], Any],
    outcome_path_str: str,
    env_overrides: Mapping[str, str],
    oom_score_adj: int,
) -> None:
    outcome_path = Path(outcome_path_str)
    if os.name != "nt":
        try:
            os.setpgid(0, 0)
        except OSError:
            pass
    os.environ[OOM_WORKER_PID_ENV] = str(os.getpid())
    apply_child_oom_score_adj(None, oom_score_adj)
    for key, val in env_overrides.items():
        os.environ[str(key)] = str(val)
    if "MALLOC_ARENA_MAX" in env_overrides:
        limit_malloc_arenas(int(env_overrides["MALLOC_ARENA_MAX"]))
    if env_overrides.get(REDUCED_CONCURRENCY_ENV) == "1":
        try:
            gc.set_threshold(400, 5, 5)
            gc.collect()
        except Exception:  # noqa: BLE001
            pass

    try:
        value = fn()
        _write_ipc_payload(outcome_path, {"ok": True, "value": value})
    except BaseException as exc:
        fail_closed = is_fail_closed_exception(exc)
        tb_text = "".join(traceback.format_exception(exc))
        pickled_exc: bytes | None = None
        try:
            pickled_exc = pickle.dumps(exc, protocol=pickle.HIGHEST_PROTOCOL)
        except Exception:  # noqa: BLE001
            pickled_exc = None
        payload = {
            "ok": False,
            "fail_closed": fail_closed,
            "exc_type": type(exc).__name__,
            "exc_module": type(exc).__module__,
            "message": str(exc)[:2048],
            "errno": getattr(exc, "errno", None),
            "is_review_stopped": isinstance(exc, safety.ReviewStopped),
            "is_signature_error": isinstance(exc, SignatureVerificationError),
            "is_permission_error": isinstance(exc, PermissionError),
            "is_memory_error": isinstance(exc, MemoryError),
            "traceback": tb_text,
            "pickled_exc": pickled_exc,
        }
        try:
            _write_ipc_payload(outcome_path, payload)
        except OSError:
            if isinstance(exc, SignatureVerificationError):
                os._exit(EXIT_VERIFICATION_FAILED)
            raise
        if isinstance(exc, SignatureVerificationError):
            os._exit(EXIT_VERIFICATION_FAILED)
        os._exit(1)
    finally:
        try:
            from appsec_review.retrieval.core import close_current_thread_retrieval_pools

            close_current_thread_retrieval_pools()
        except Exception:  # noqa: BLE001
            pass
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:  # noqa: BLE001
            pass


def terminate_worker_process_group(worker_pgid: int | None, *, grace_seconds: float = 0.2) -> None:
    """Terminate and reap any lingering descendants in the isolated worker's process group."""
    if os.name == "nt" or worker_pgid is None or worker_pgid <= 1:
        return
    try:
        my_pgid = os.getpgrp()
    except OSError:
        my_pgid = os.getpid()
    if worker_pgid == my_pgid or worker_pgid == os.getpid():
        return
    try:
        os.killpg(worker_pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except PermissionError:
        pass
    except OSError:
        return

    deadline = time.monotonic() + max(0.0, grace_seconds)
    while time.monotonic() < deadline:
        try:
            os.killpg(worker_pgid, 0)
        except ProcessLookupError:
            break
        except OSError:
            break
        time.sleep(0.02)
    else:
        try:
            os.killpg(worker_pgid, signal.SIGKILL)
        except OSError:
            pass

    while True:
        try:
            reaped_pid, _ = os.waitpid(-1, os.WNOHANG)
            if reaped_pid <= 0:
                break
        except ChildProcessError:
            break
        except OSError:
            break


def repair_truncated_gaps_stream(attempt_root: Path) -> int:
    """Truncate any incomplete trailing record left in ``gaps.jsonl`` by an abrupt SIGKILL."""
    gaps_path = Path(attempt_root) / "gaps.jsonl"
    if not gaps_path.is_file() or gaps_path.is_symlink():
        return 0
    with FileLock(Path(attempt_root) / ".gaps.repair.lock"):
        try:
            raw = gaps_path.read_bytes()
        except OSError:
            return 0
        if not raw:
            return 0
        valid_lines: list[bytes] = []
        repaired_bytes = 0
        for chunk in raw.splitlines(keepends=True):
            if not chunk.endswith(b"\n"):
                repaired_bytes += len(chunk)
                continue
            stripped = chunk.strip()
            if not stripped:
                valid_lines.append(chunk)
                continue
            try:
                parsed = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                repaired_bytes += len(chunk)
                continue
            if isinstance(parsed, dict) and "gap_id" in parsed and "reason" in parsed:
                valid_lines.append(chunk)
            else:
                repaired_bytes += len(chunk)
        if repaired_bytes > 0:
            atomic_bytes(gaps_path, b"".join(valid_lines))
        return repaired_bytes


def _cleanup_transient_files(paths: Sequence[Path]) -> None:
    transient_prefixes = (".building-", ".publish-", ".tmp-", ".oom-")
    for base in paths:
        if not base.exists() or base.is_symlink():
            continue
        sqlite_tmp = base / ".sqlite_tmp"
        if sqlite_tmp.is_dir() and not sqlite_tmp.is_symlink():
            shutil.rmtree(sqlite_tmp, ignore_errors=True)
        try:
            entries = list(base.rglob("*"))
        except OSError:
            continue
        for entry in entries:
            name = entry.name
            if not (name.startswith(transient_prefixes) or name.endswith(".tmp")):
                continue
            try:
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink(missing_ok=True)
            except OSError:
                pass


def quiesce_for_retry(
    *,
    worker_pgid: int | None = None,
    cleanup_dirs: Sequence[Path] = (),
    attempt_root: Path | None = None,
    max_wait_seconds: float | None = None,
    poll_interval_seconds: float | None = None,
    telemetry_fn: Callable[[], MemorySnapshot] = sample_memory_telemetry,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> tuple[int, MemorySnapshot, MemorySnapshot]:
    """Reap crashed worker children, release pools/GC, and poll memory pressure up to 12s."""
    start = clock_fn()
    memory_before = telemetry_fn()

    terminate_worker_process_group(worker_pgid)
    try:
        from appsec_review.retrieval.core import close_current_thread_retrieval_pools

        close_current_thread_retrieval_pools()
    except Exception:  # noqa: BLE001
        pass
    if cleanup_dirs:
        _cleanup_transient_files(cleanup_dirs)
    if attempt_root is not None:
        repair_truncated_gaps_stream(attempt_root)
    gc.collect()

    if max_wait_seconds is None:
        raw_max = os.environ.get(OOM_QUIESCE_MAX_SECONDS_ENV)
        max_wait_seconds = (
            max(0.0, float(raw_max))
            if raw_max is not None
            else DEFAULT_QUIESCE_MAX_WAIT_SECONDS
        )
    if poll_interval_seconds is None:
        raw_poll = os.environ.get(OOM_QUIESCE_POLL_SECONDS_ENV)
        poll_interval_seconds = (
            max(0.001, float(raw_poll))
            if raw_poll is not None
            else DEFAULT_QUIESCE_POLL_INTERVAL_SECONDS
        )

    deadline = start + max(0.0, float(max_wait_seconds))
    prev_avail = memory_before.mem_available_bytes
    current = telemetry_fn()

    while True:
        # 1. Cgroup memory pressure check: memory.current < 0.75 * memory.max
        if (
            current.cgroup_memory_current is not None
            and current.cgroup_memory_max is not None
            and current.cgroup_memory_max > 0
        ):
            if current.cgroup_memory_current < MEMORY_PRESSURE_RATIO_THRESHOLD * current.cgroup_memory_max:
                break
        # 2. /proc/meminfo MemAvailable check when cgroup limit is unbounded ("max") or absent
        elif current.mem_available_bytes is not None:
            if (
                current.mem_total_bytes is not None
                and current.mem_total_bytes > 0
                and current.mem_available_bytes >= (1.0 - MEMORY_PRESSURE_RATIO_THRESHOLD) * current.mem_total_bytes
            ):
                break
            if (
                prev_avail is not None
                and current.mem_available_bytes >= MIN_STABLE_MEM_AVAILABLE_BYTES
                and current.mem_available_bytes >= int(prev_avail * 0.98)
                and clock_fn() > start
            ):
                break
        else:
            # No memory telemetry files available on this host
            break

        now = clock_fn()
        if now >= deadline:
            break
        prev_avail = current.mem_available_bytes
        wait_slice = min(float(poll_interval_seconds), max(0.0, deadline - now))
        if wait_slice > 0:
            sleep_fn(wait_slice)
        gc.collect()
        current = telemetry_fn()

    quiesce_ms = max(0, int((clock_fn() - start) * 1000))
    return quiesce_ms, memory_before, current


def _select_mp_context(preferred: str | None = None) -> multiprocessing.context.BaseContext | None:
    method = preferred or os.environ.get(OOM_WORKER_START_METHOD_ENV, "").strip() or None
    if method is None:
        if sys.platform != "win32":
            all_methods = multiprocessing.get_all_start_methods()
            method = "fork" if "fork" in all_methods else "spawn"
        else:
            return None
    try:
        return multiprocessing.get_context(method)
    except ValueError:
        return None


def run_in_isolated_worker(
    fn: Callable[[], Any],
    *,
    scratch_root: Path,
    env_overrides: Mapping[str, str] | None = None,
    oom_score_adj: int = OOM_SCORE_ADJ_TARGET,
    telemetry_fn: Callable[[], MemorySnapshot] = sample_memory_telemetry,
    start_method: str | None = None,
    on_worker_death: Callable[[int, str], None] | None = None,
) -> tuple[bool, Any, FaultRecord | None]:
    """Run ``fn`` inside an isolated inner child subprocess with oom_score_adj=+500.

    Returns ``(True, value, None)`` on clean completion, ``(False, None, FaultRecord)`` on a
    recoverable crash/OOM/unit fault, or immediately re-raises fail-closed exceptions.

    ``on_worker_death`` gets the worker's pid and process identity once it is dead and reaped
    without a clean exit. Such a worker ran no cleanup, so its resource leases are still held.
    """
    safety.check_running()
    before = telemetry_fn()
    mp_ctx = _select_mp_context(start_method)
    scratch_root.mkdir(parents=True, exist_ok=True)

    if mp_ctx is None:
        # Fallback for platforms without fork/multiprocess support: trap in-process faults.
        old_env = {k: os.environ.get(k) for k in (env_overrides or {})}
        try:
            for k, v in (env_overrides or {}).items():
                os.environ[str(k)] = str(v)
            return True, fn(), None
        except BaseException as exc:
            if is_fail_closed_exception(exc):
                raise
            after = telemetry_fn()
            return False, None, classify_exception(exc, before=before, after=after)
        finally:
            for k, prev in old_env.items():
                if prev is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = prev

    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass

    with tempfile.TemporaryDirectory(prefix=".oom-guard-", dir=scratch_root) as ipc_dir:
        outcome_path = Path(ipc_dir) / "outcome.pkl"
        proc = mp_ctx.Process(
            target=_isolated_worker_entry,
            args=(fn, str(outcome_path), dict(env_overrides or {}), int(oom_score_adj)),
            daemon=False,
        )
        try:
            proc.start()
        except OSError as exc:
            if is_fail_closed_exception(exc):
                raise
            after = telemetry_fn()
            return False, None, classify_exception(exc, before=before, after=after)

        worker_pid = proc.pid
        if worker_pid is not None:
            apply_child_oom_score_adj(worker_pid, oom_score_adj)
        # Read before the join reaps the worker: afterwards the pid can belong to another process.
        worker_identity = process_identity(worker_pid) if worker_pid is not None else None

        def worker_died() -> None:
            if on_worker_death is not None and worker_pid is not None and worker_identity is not None:
                on_worker_death(worker_pid, worker_identity)

        try:
            proc.join()
        except BaseException:
            if proc.is_alive():
                terminate_worker_process_group(worker_pid)
                try:
                    proc.terminate()
                    proc.join(timeout=0.5)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(timeout=0.5)
                except OSError:
                    pass
            worker_died()
            raise

        exit_code = int(proc.exitcode if proc.exitcode is not None else -1)
        if exit_code != 0:
            worker_died()
        after = telemetry_fn()

        # Respect stop-on-first-error / run cancellation immediately before classifying crashes.
        safety.check_running()

        if exit_code == EXIT_VERIFICATION_FAILED:
            if outcome_path.is_file():
                try:
                    err_payload = pickle.loads(outcome_path.read_bytes())
                    if isinstance(err_payload, Mapping) and err_payload.get("ok") is False:
                        restored_sig_exc = _reconstruct_exception(err_payload)
                        if isinstance(restored_sig_exc, SignatureVerificationError):
                            raise restored_sig_exc
                except SignatureVerificationError:
                    raise
                except Exception:  # noqa: BLE001
                    pass
            raise SignatureVerificationError(
                f"isolated worker pid={worker_pid} exited with signed-module verification failure "
                f"(exit code {EXIT_VERIFICATION_FAILED})"
            )
        if is_fail_closed_exit_code(exit_code) and not outcome_path.is_file():
            raise KeyboardInterrupt(
                f"isolated worker pid={worker_pid} interrupted by signal ({signal_name_for_exit_code(exit_code)})"
            )

        if outcome_path.is_file():
            try:
                payload = pickle.loads(outcome_path.read_bytes())
            except Exception as unpickle_exc:  # noqa: BLE001
                fault = classify_exception(
                    unpickle_exc,
                    before=before,
                    after=after,
                    exit_code=exit_code or 1,
                )
                return False, None, dc_replace(fault, worker_pid=worker_pid, worker_pgid=worker_pid)

            if payload.get("ok") is True:
                return True, payload.get("value"), None

            restored_exc = _reconstruct_exception(payload)
            if payload.get("fail_closed") or is_fail_closed_exception(restored_exc):
                if payload.get("traceback"):    # its cause and its lines exist only in the worker
                    restored_exc.add_note(f"in the isolated worker {worker_pid}:\n{payload['traceback']}")
                raise restored_exc

            fault = classify_exception(
                restored_exc,
                before=before,
                after=after,
                exit_code=exit_code if exit_code != 0 else 1,
                traceback_text=str(payload.get("traceback") or ""),
            )
            return False, None, dc_replace(fault, worker_pid=worker_pid, worker_pgid=worker_pid)

        if exit_code == 0:
            fault = FaultRecord(
                fault_type="worker_crash",
                exit_code=0,
                signal_name=None,
                error_summary=f"isolated worker pid={worker_pid} exited 0 without writing outcome receipt",
                cgroup_oom_kill_delta=max(
                    0,
                    int(after.cgroup_oom_kill_count or 0) - int(before.cgroup_oom_kill_count or 0),
                ),
                cgroup_memory_current=after.cgroup_memory_current,
                cgroup_memory_max=after.cgroup_memory_max,
                cgroup_memory_peak=after.cgroup_memory_peak,
                mem_available_bytes=after.mem_available_bytes,
                worker_pid=worker_pid,
                worker_pgid=worker_pid,
            )
            return False, None, fault

        return (
            False,
            None,
            classify_worker_exit(
                exit_code,
                before=before,
                after=after,
                worker_pid=worker_pid,
                worker_pgid=worker_pid,
            ),
        )


def _split_step_task(unit_id: str) -> tuple[str | None, str | None]:
    if "." in unit_id:
        step, _, task = unit_id.partition(".")
        return step or None, task or None
    return unit_id or None, None


class JobStoppedByFaultError(RuntimeError):
    """A job the review cannot do without faulted, was retried once, and faulted again."""


def execute_with_oom_guard(
    fn: Callable[[], Any],
    *,
    run_root: Path,
    attempt_root: Path,
    run_id: str,
    job_id: str,
    attempt_id: str,
    unit_id: str,
    trigger: str = "manual",
    orchestrator: str = "dagster",
    cleanup_dirs: Sequence[Path] = (),
    scratch_root: Path | None = None,
    worker_runner: Callable[..., tuple[bool, Any, FaultRecord | None]] = run_in_isolated_worker,
    telemetry_fn: Callable[[], MemorySnapshot] = sample_memory_telemetry,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
    max_quiesce_seconds: float | None = None,
    poll_quiesce_seconds: float | None = None,
    stop_on_fault: bool = False,
    on_worker_death: Callable[[int, str], None] | None = None,
) -> GuardedExecutionOutcome:
    """Execute ``fn`` with Layer-1 fault trap, graceful quiesce, reduced-concurrency retry, and gap fallback.

    With ``stop_on_fault`` a second fault raises instead of reporting a degraded outcome.
    """
    step_id, task_id = _split_step_task(unit_id)
    pipeline = PipelineLog(run_root)
    effective_cleanup = tuple(cleanup_dirs) or (attempt_root,)
    if scratch_root is None:
        scratch_root = effective_cleanup[0] / ".oom_guard"

    # Attempt 1: normal concurrency inside isolated inner worker (oom_score_adj=+500)
    ok_1, value_1, fault_1 = worker_runner(
        fn,
        scratch_root=scratch_root,
        env_overrides={},
        telemetry_fn=telemetry_fn,
        on_worker_death=on_worker_death,
    )
    if ok_1:
        shutil.rmtree(scratch_root, ignore_errors=True)
        return GuardedExecutionOutcome(degraded=False, value=value_1, attempt_count=1)
    assert fault_1 is not None

    # Step A ??? Log the Fault (pipeline.jsonl)
    pipeline.write(
        "EXECUTION_FAULT_TRAPPED",
        run_id=run_id,
        job_id=job_id,
        attempt_id=attempt_id,
        step_id=step_id,
        task_id=task_id,
        level="WARNING",
        trigger=trigger,
        orchestrator=orchestrator,
        message=(
            f"Trapped {fault_1.fault_type} in {job_id}.{unit_id} "
            f"(exit_code={fault_1.exit_code}, signal={fault_1.signal_name}): {fault_1.error_summary}"
        ),
        details=fault_1.telemetry_details(
            job_id=job_id,
            attempt_id=attempt_id,
            unit_id=unit_id,
            attempt_number=1,
        ),
    )

    # Step B ??? Graceful Quiesce
    quiesce_ms, mem_before, mem_after = quiesce_for_retry(
        worker_pgid=fault_1.worker_pgid,
        cleanup_dirs=effective_cleanup,
        attempt_root=attempt_root,
        max_wait_seconds=max_quiesce_seconds,
        poll_interval_seconds=poll_quiesce_seconds,
        telemetry_fn=telemetry_fn,
        sleep_fn=sleep_fn,
        clock_fn=clock_fn,
    )
    pipeline.write(
        "EXECUTION_QUIESCED_FOR_RETRY",
        run_id=run_id,
        job_id=job_id,
        attempt_id=attempt_id,
        step_id=step_id,
        task_id=task_id,
        level="INFO",
        trigger=trigger,
        orchestrator=orchestrator,
        details={
            "job_id": job_id,
            "attempt_id": attempt_id,
            "unit_id": unit_id,
            "quiesce_ms": quiesce_ms,
            "memory_before": mem_before.to_dict(),
            "memory_after": mem_after.to_dict(),
        },
    )

    # Step C ??? Retry at Reduced Concurrency (attempt_number: 2)
    sqlite_tmpdir = scratch_root / "sqlite_tmp"
    retry_env = retry_environment_overrides(sqlite_tmpdir, memory_fault=fault_1.may_be_memory)
    pipeline.write(
        "EXECUTION_RETRY_STARTED",
        run_id=run_id,
        job_id=job_id,
        attempt_id=attempt_id,
        step_id=step_id,
        task_id=task_id,
        level="INFO",
        trigger=trigger,
        orchestrator=orchestrator,
        details={
            "job_id": job_id,
            "attempt_id": attempt_id,
            "unit_id": unit_id,
            "attempt_number": 2,
            "reduced_concurrency": True,
            "env_overrides": dict(retry_env),
        },
    )

    retry_started = clock_fn()
    ok_2, value_2, fault_2 = worker_runner(
        fn,
        scratch_root=scratch_root,
        env_overrides=retry_env,
        telemetry_fn=telemetry_fn,
        on_worker_death=on_worker_death,
    )
    retry_duration_ms = max(0, int((clock_fn() - retry_started) * 1000))
    shutil.rmtree(sqlite_tmpdir, ignore_errors=True)
    shutil.rmtree(scratch_root, ignore_errors=True)

    if ok_2:
        disposition = (
            str(value_2.get("terminal_status") or value_2.get("status") or "SUCCEEDED")
            if isinstance(value_2, Mapping)
            else "SUCCEEDED"
        )
        retry_outcome = (
            ProducerStatus.COMPLETED_WITH_GAPS.value
            if disposition == ProducerStatus.COMPLETED_WITH_GAPS.value
            else ProducerStatus.SUCCEEDED.value
        )
        pipeline.write(
            "EXECUTION_RETRY_OUTCOME",
            run_id=run_id,
            job_id=job_id,
            attempt_id=attempt_id,
            step_id=step_id,
            task_id=task_id,
            level="INFO",
            trigger=trigger,
            orchestrator=orchestrator,
            details={
                "job_id": job_id,
                "attempt_id": attempt_id,
                "unit_id": unit_id,
                "attempt_number": 2,
                "outcome": retry_outcome,
                "duration_ms": retry_duration_ms,
                "exit_code": 0,
                "error_summary": None,
            },
        )
        return GuardedExecutionOutcome(
            degraded=False,
            value=value_2,
            attempt_count=2,
            first_fault=fault_1,
        )

    assert fault_2 is not None
    terminate_worker_process_group(fault_2.worker_pgid)
    _cleanup_transient_files(effective_cleanup)
    repair_truncated_gaps_stream(attempt_root)

    pipeline.write(
        "EXECUTION_RETRY_OUTCOME",
        run_id=run_id,
        job_id=job_id,
        attempt_id=attempt_id,
        step_id=step_id,
        task_id=task_id,
        level="ERROR",
        trigger=trigger,
        orchestrator=orchestrator,
        message=(
            f"Retry faulted again in {job_id}.{unit_id} "
            f"(exit_code={fault_2.exit_code}, signal={fault_2.signal_name}); "
            + ("stopping the review" if stop_on_fault else "proceeding with gaps")
        ),
        details={
            **fault_2.telemetry_details(
                job_id=job_id,
                attempt_id=attempt_id,
                unit_id=unit_id,
                attempt_number=2,
            ),
            "outcome": "FAULTED_AGAIN",
            "duration_ms": retry_duration_ms,
        },
    )
    if stop_on_fault:
        raise JobStoppedByFaultError(
            f"{job_id}.{unit_id} failed twice, and the review cannot continue without this job: "
            f"{fault_2.error_summary}"
        )
    return GuardedExecutionOutcome(
        degraded=True,
        value=None,
        attempt_count=2,
        first_fault=fault_1,
        second_fault=fault_2,
    )


def build_retry_fault_gap(
    *,
    job_id: str,
    unit_id: str,
    first_fault: FaultRecord,
    second_fault: FaultRecord,
) -> dict[str, Any]:
    """Construct a canonical non-retryable ``appsec-review/producer-gap/1`` record for double-fault degradation."""
    f1_sig = f"/{first_fault.signal_name}" if first_fault.signal_name else ""
    f2_sig = f"/{second_fault.signal_name}" if second_fault.signal_name else ""
    reason = (
        f"{job_id}.{unit_id} degraded to COMPLETED_WITH_GAPS after retry fault: "
        f"attempt_1({first_fault.fault_type}, exit={first_fault.exit_code}{f1_sig}: "
        f"{first_fault.error_summary[:180]}); "
        f"attempt_2({second_fault.fault_type}, exit={second_fault.exit_code}{f2_sig}: "
        f"{second_fault.error_summary[:180]})"
    )
    return producer_gap(
        GapCode.PRODUCER_REPORTED_GAP,
        reason,
        unit_id=unit_id,
        retryable=False,
    )


def build_degraded_unit_output(
    *,
    job: "Job",
    unit_id: str,
    gap_record: Mapping[str, Any],
    upstream_degraded_units: Sequence[str] = (),
) -> dict[str, Any]:
    """Synthesize a schema-safe unit output dictionary marked COMPLETED_WITH_GAPS."""
    payload: dict[str, Any] = {
        "schema": job.schema_identity,
        "job_id": job.job_id,
        "unit_id": unit_id,
        "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
        "status": ProducerStatus.COMPLETED_WITH_GAPS.value,
        "degraded_after_retry_fault": True,
        "gaps": [dict(gap_record)],
    }
    if upstream_degraded_units:
        payload["degraded_upstream_units"] = list(upstream_degraded_units)
    return payload


def _placeholder_filename_for_artifact(artifact: "Artifact") -> str:
    pattern = artifact.pattern
    if "*" not in pattern and "?" not in pattern and "[" not in pattern:
        return pattern
    slug = artifact.name.replace("_", "-")
    if pattern.endswith(".sqlite"):
        return f"degraded-{slug}.sqlite"
    if pattern.endswith(".jsonl"):
        return f"degraded-{slug}.jsonl"
    if ".sarif" in pattern:
        return f"degraded-{slug}.sarif.json"
    if pattern.endswith(".json") or pattern.endswith(".json*"):
        return f"degraded-{slug}.json"
    if "*." in pattern:
        ext = PurePosixPath(pattern).suffix
        if ext and "*" not in ext and "?" not in ext:
            return f"degraded-{slug}{ext}"
    return f"degraded-{slug}.json"


def _validate_sqlite_file(path: Path) -> bool:
    import sqlite3

    try:
        if path.stat().st_size == 0:
            return False
        conn = sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro", uri=True)
        try:
            chk = conn.execute("PRAGMA quick_check(1)").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                return False
            tables = {
                str(r[0])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            return bool(tables)
        finally:
            conn.close()
    except (OSError, sqlite3.Error):
        return False


def _artifact_has_published_output(out_root: Path, artifact: "Artifact") -> bool:
    art_dir = out_root / artifact.name
    if not art_dir.exists():
        return False
    if artifact.kind == "dir" or artifact.pattern == ".":
        return art_dir.is_dir()
    matched = [candidate for candidate in art_dir.glob(artifact.pattern) if candidate.is_file()]
    if not matched:
        return False
    valid_count = 0
    for candidate in matched:
        is_valid = True
        if artifact.kind == "json":
            try:
                raw_text = candidate.read_text(encoding="utf-8")
                parsed = json.loads(raw_text)
                is_valid = isinstance(parsed, (dict, list))
            except (OSError, ValueError):
                is_valid = False
        elif artifact.kind == "sqlite":
            is_valid = _validate_sqlite_file(candidate)
        elif artifact.kind == "jsonl":
            try:
                raw = candidate.read_bytes()
                kept: list[bytes] = []
                dirty = False
                for line in raw.splitlines(keepends=True):
                    if not line.endswith(b"\n"):
                        dirty = True
                        continue
                    s = line.strip()
                    if not s:
                        kept.append(line)
                        continue
                    try:
                        obj = json.loads(s.decode("utf-8"))
                        if isinstance(obj, dict):
                            kept.append(line)
                        else:
                            dirty = True
                    except (UnicodeDecodeError, ValueError):
                        dirty = True
                if dirty:
                    try:
                        os.chmod(candidate, 0o600)
                    except OSError:
                        pass
                    atomic_bytes(candidate, b"".join(kept))
                is_valid = True
            except OSError:
                is_valid = False
        else:
            try:
                is_valid = candidate.stat().st_size > 0
            except OSError:
                is_valid = False

        if is_valid:
            valid_count += 1
        else:
            try:
                os.chmod(candidate.parent, 0o700)
                os.chmod(candidate, 0o600)
            except OSError:
                pass
            candidate.unlink(missing_ok=True)
    return valid_count > 0


def synthesize_degraded_job_artifacts(
    job: "Job",
    context: "JobContext",
    gap_records: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Synthesize valid empty/coverage-only ``out/<artifact_name>/`` placeholders for missing declared outputs."""
    from appsec_review.retrieval.index import (
        INDEX_NAMES,
        INDEX_SCHEMA,
        MANIFEST_SCHEMA,
        IndexBuilder,
        IndexIdentity,
        write_manifest,
    )
    from appsec_review.storage.validation_snapshot import SNAPSHOT_SCHEMA

    out_root = context.attempt_root / "out"
    target_snapshot = str(
        context.evidence_target_snapshot
        if context.evidence_target_snapshot and context.evidence_target_snapshot != "none"
        else context.source_fingerprint
    )
    gap_reasons = tuple(
        str(g.get("reason") or g) if isinstance(g, Mapping) else str(g)
        for g in gap_records
    ) or (f"{job.job_id} degraded to COMPLETED_WITH_GAPS after retry fault",)
    primary_gap_reason = gap_reasons[0][:512]

    synthesized: list[str] = []
    built_identities: list[IndexIdentity] = []
    manifest_artifacts: list[Artifact] = []
    snapshot_artifacts: list[Artifact] = []

    # Pass 1: materialize SQLite shards and ordinary JSON/JSONL/file/dir artifacts first so
    # any index_manifest or validation_snapshot artifact can reference all shards cleanly.
    for artifact in job.produces:
        if _artifact_has_published_output(out_root, artifact):
            continue
        if (
            artifact.kind == "json"
            and (
                artifact.name in {"index_manifest", "catalog_index_manifest"}
                or artifact.schema == MANIFEST_SCHEMA
            )
        ):
            manifest_artifacts.append(artifact)
            continue
        if (
            artifact.kind == "json"
            and (
                artifact.name == "validation_snapshot"
                or artifact.pattern == "validation-snapshot.json"
                or artifact.schema == SNAPSHOT_SCHEMA
            )
        ):
            snapshot_artifacts.append(artifact)
            continue

        if artifact.kind == "dir" or artifact.pattern == ".":
            context.output_dir(artifact)
            synthesized.append(artifact.name)
            continue

        if artifact.kind == "sqlite":
            index_name = next(
                (candidate for candidate in artifact.indexes if candidate in INDEX_NAMES),
                "observations",
            )
            shard_id = f"degraded-{artifact.name.replace('_', '-')}"
            fp = hashlib.sha256(
                f"degraded:{context.run_id}:{job.job_id}:{context.attempt_id}:{artifact.name}".encode(
                    "utf-8"
                )
            ).hexdigest()
            filename = _placeholder_filename_for_artifact(artifact)
            sqlite_path = context.open_sqlite_output(artifact, filename)
            builder = IndexBuilder(
                sqlite_path,
                name=index_name,
                fingerprint=fp,
                target_snapshot=target_snapshot,
                shard_id=shard_id,
            )
            builder.add_coverage(
                f"{job.job_id}:{artifact.name}",
                "unavailable",
                primary_gap_reason,
            )
            digest = builder.build()
            built_identities.append(
                IndexIdentity(
                    name=index_name,
                    schema=INDEX_SCHEMA,
                    sha256=digest,
                    relative_path=sqlite_path.relative_to(context.run_root).as_posix(),
                    fingerprint=fp,
                    producer={"job": job.job_id, "degraded": True},
                    shard_id=shard_id,
                    gaps=(primary_gap_reason,),
                )
            )
            synthesized.append(artifact.name)
            continue

        if artifact.kind == "jsonl":
            filename = _placeholder_filename_for_artifact(artifact)
            context.write_jsonl(artifact, filename, ())
            synthesized.append(artifact.name)
            continue

        placeholder_doc = {
            "schema": artifact.schema or job.schema_identity or "appsec-review/degraded-artifact/1",
            "run_id": context.run_id,
            "job_id": job.job_id,
            "attempt_id": context.attempt_id,
            "artifact": artifact.name,
            "source_fingerprint": context.source_fingerprint,
            "target_snapshot": target_snapshot,
            "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
            "status": ProducerStatus.COMPLETED_WITH_GAPS.value,
            "degraded": True,
            "degraded_after_retry_fault": True,
            "gaps": [dict(g) if isinstance(g, Mapping) else {"reason": str(g)} for g in gap_records],
        }
        filename = _placeholder_filename_for_artifact(artifact)
        if artifact.kind == "json":
            context.write_json(artifact, filename, placeholder_doc)
        else:
            raw_bytes = (
                json.dumps(placeholder_doc, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("utf-8")
            dest = context.output_file(artifact, filename)
            atomic_bytes(dest, raw_bytes)
        synthesized.append(artifact.name)

    if job.job_id == "job_inference_security_review":
        by_name = {art.name: art for art in job.produces}
        scores_art = by_name.get("scores_and_findings")
        ledger_art = by_name.get("claim_ledger")
        if scores_art is not None:
            degraded_handoff_path = out_root / scores_art.name / "degraded-inference-review-handoff.json"
            if not degraded_handoff_path.is_file():
                context.write_json(
                    scores_art,
                    "degraded-inference-review-handoff.json",
                    {
                        "schema": DEGRADED_REVIEW_HANDOFF_SCHEMA,
                        "run_id": context.run_id,
                        "job_id": job.job_id,
                        "attempt_id": context.attempt_id,
                        "status": "DEGRADED",
                        "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                        "degraded_after_retry_fault": True,
                        "review_incomplete": True,
                        "gaps": [
                            dict(g) if isinstance(g, Mapping) else {"reason": str(g)}
                            for g in gap_records
                        ],
                    },
                )
        if ledger_art is not None:
            ledger_jsonl = out_root / ledger_art.name / "claim-ledger.jsonl"
            if not ledger_jsonl.is_file():
                context.write_jsonl(ledger_art, "claim-ledger.jsonl", ())
            proj_path = out_root / ledger_art.name / "projection.json"
            if not proj_path.is_file():
                context.write_json(
                    ledger_art,
                    "projection.json",
                    {
                        "schema": "appsec-review/claim-ledger-projection/1",
                        "run_id": context.run_id,
                        "degraded_after_retry_fault": True,
                        "claims": [],
                        "relations": {},
                        "gaps": [],
                    },
                )
            cov_path = out_root / ledger_art.name / "coverage-matrix.json"
            if not cov_path.is_file():
                context.write_json(
                    ledger_art,
                    "coverage-matrix.json",
                    {
                        "schema": "appsec-review/inference-review-coverage-matrix/1",
                        "run_id": context.run_id,
                        "degraded_after_retry_fault": True,
                        "rows": [],
                        "summary": {},
                        "statement": (
                            "upstream inference review degraded after retry fault; "
                            "zero coverage certified"
                        ),
                    },
                )

    # Carry forward verified upstream shards when synthesizing an index_manifest placeholder.
    carried_identities: list[IndexIdentity] = []
    upstream_manifest_refs: list[dict[str, str]] = []
    if (manifest_artifacts or built_identities) and context.input_manifest_path is not None:
        if context.input_manifest_path.is_file():
            try:
                up_doc = json.loads(context.input_manifest_path.read_text(encoding="utf-8"))
                if isinstance(up_doc, Mapping) and up_doc.get("schema") == MANIFEST_SCHEMA:
                    up_rel = context.input_manifest_path.resolve().relative_to(
                        context.run_root.resolve()
                    ).as_posix()
                    up_sha = context.input_manifest_sha256 or file_sha256(context.input_manifest_path)
                    upstream_manifest_refs.append({"path": up_rel, "sha256": up_sha})
                    for item in up_doc.get("indexes", ()):
                        if not isinstance(item, Mapping):
                            continue
                        rel_p = str(item.get("relative_path") or "")
                        cand = (context.run_root / rel_p).resolve()
                        if context.run_root.resolve() in cand.parents and cand.is_file():
                            carried_identities.append(
                                IndexIdentity(
                                    name=str(item["name"]),
                                    schema=str(item.get("schema") or INDEX_SCHEMA),
                                    sha256=str(item["sha256"]),
                                    relative_path=rel_p,
                                    fingerprint=str(item["fingerprint"]),
                                    producer=dict(item.get("producer") or {"job": job.job_id}),
                                    shard_id=str(item.get("shard_id") or "default"),
                                    gaps=tuple(item.get("gaps") or ()),
                                )
                            )
            except (OSError, ValueError, KeyError, TypeError):
                carried_identities = []

    seen_shard_keys = {(ident.name, ident.shard_id) for ident in carried_identities}
    all_identities = list(carried_identities)
    for ident in built_identities:
        if (ident.name, ident.shard_id) not in seen_shard_keys:
            seen_shard_keys.add((ident.name, ident.shard_id))
            all_identities.append(ident)

    for manifest_art in manifest_artifacts:
        dest_manifest = context.output_file(manifest_art, "index-manifest.json")
        write_manifest(
            dest_manifest,
            run_id=context.run_id,
            target_snapshot=target_snapshot,
            target_root=context.target_root or context.run_root,
            indexes=all_identities,
            upstream_manifests=tuple(upstream_manifest_refs),
        )
        synthesized.append(manifest_art.name)

    # Also write an attempt-level degraded index-manifest.json when SQLite shards were synthesized
    # on a job without a dedicated manifest Artifact so slow-path discovery sees producer metadata.
    if built_identities and not manifest_artifacts:
        fallback_manifest = context.attempt_root / "degraded-index-manifest.json"
        if not fallback_manifest.exists():
            write_manifest(
                fallback_manifest,
                run_id=context.run_id,
                target_snapshot=target_snapshot,
                target_root=context.target_root or context.run_root,
                indexes=built_identities,
                upstream_manifests=tuple(upstream_manifest_refs),
            )

    for snap_art in snapshot_artifacts:
        snap_dest = context.output_file(snap_art, "validation-snapshot.json")
        snap_doc = {
            "schema": SNAPSHOT_SCHEMA,
            "run_id": context.run_id,
            "target_root": str(context.target_root.resolve()) if context.target_root else None,
            "target_snapshot": target_snapshot,
            "resolved_config_sha256": str(context.resolved_config_sha256 or ""),
            "swift_enabled": False,
            "gather_job_id": job.job_id,
            "files": [],
            "target_files": [],
            "shards": [],
            "manifests": [],
            "handoffs": [],
        }
        atomic_json(snap_dest, snap_doc)
        synthesized.append(snap_art.name)

    return synthesized


__all__ = [
    "DEFAULT_QUIESCE_MAX_WAIT_SECONDS",
    "DEFAULT_QUIESCE_POLL_INTERVAL_SECONDS",
    "DEGRADED_REVIEW_HANDOFF_SCHEMA",
    "EFFECTIVE_MEMORY_MAX_BYTES_ENV",
    "FaultRecord",
    "GuardedExecutionOutcome",
    "MemorySnapshot",
    "OOM_GUARD_ENV",
    "OOM_QUIESCE_MAX_SECONDS_ENV",
    "OOM_QUIESCE_POLL_SECONDS_ENV",
    "OOM_SCORE_ADJ_TARGET",
    "OOM_WORKER_PID_ENV",
    "REDUCED_CONCURRENCY_ENV",
    "apply_child_oom_score_adj",
    "build_degraded_unit_output",
    "build_retry_fault_gap",
    "clamp_job_config_concurrency",
    "classify_exception",
    "classify_worker_exit",
    "execute_with_oom_guard",
    "in_isolated_worker",
    "is_fail_closed_exception",
    "is_fail_closed_exit_code",
    "is_memory_retry",
    "is_reduced_concurrency_enabled",
    "quiesce_for_retry",
    "repair_truncated_gaps_stream",
    "retry_environment_overrides",
    "run_in_isolated_worker",
    "sample_memory_telemetry",
    "signal_name_for_exit_code",
    "synthesize_degraded_job_artifacts",
    "terminate_worker_process_group",
]
