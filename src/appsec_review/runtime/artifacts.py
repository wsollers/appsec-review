"""Immutable directory runtime primitives and first-class Python ``Artifact`` contracts."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
from typing import Any, Literal
import uuid

from appsec_review import private_index
from appsec_review.fault_context import activity
from appsec_review.interchange import GAP_SCHEMA, ArtifactReference, GapCode, ProducerGap, artifact_reference_from_mapping
from appsec_review.storage.atomic import atomic_bytes, atomic_json
from appsec_review.storage.whole_file import read_file_bytes, read_file_text

ArtifactKind = Literal["file", "json", "jsonl", "sqlite", "dir"]

RUN_METADATA_SCHEMA = "appsec-review/run-metadata/1"
INSTANCE_STATUS_SCHEMA = "appsec-review/instance-status/1"
MAX_STATUS_JSON_BYTES = 16 * 1024
FINISH_STARTED = ".finish-started"

COMPLETED_TERMINAL_STATUSES = frozenset({
    "SUCCEEDED",
    "COMPLETED_WITH_GAPS",
    "NOT_APPLICABLE",
})
TERMINAL_REUSABLE_STATUSES = COMPLETED_TERMINAL_STATUSES

_JOB_ID_RE = re.compile(r"^job_[a-z0-9_]+$")
_ARTIFACT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
_INSTANCE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_STEP_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ATTEMPT_DIR_RE = re.compile(r"^attempt_([0-9]{4,})$")
ATTEMPT_DIR_RE = _ATTEMPT_DIR_RE
_GIT_COMMIT_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_VALID_KINDS = frozenset({"file", "json", "jsonl", "sqlite", "dir"})


@dataclass(frozen=True, slots=True)
class Artifact:
    """Typed producer/consumer contract for an immutable job output directory."""

    job: str
    name: str
    pattern: str = "*"
    kind: ArtifactKind = "file"
    optional: bool = False
    description: str = field(default="", compare=False)
    schema: str = field(default="", compare=False)
    step: str = field(default="execute", compare=False)
    family: str = field(default="artifacts", compare=False)
    disposition: str = field(default="artifact_only", compare=False)
    authority: str = field(default="producer_evidence", compare=False)
    sensitivity: str = field(default="internal", compare=False)
    store: str = field(default="artifact", compare=False)
    indexes: tuple[str, ...] = field(default=(), compare=False)
    query_route: str = field(default="query_dataset_inventory", compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.job, str) or _JOB_ID_RE.fullmatch(self.job) is None:
            raise ValueError(f"invalid Artifact.job identifier: {self.job!r}")
        if not isinstance(self.name, str) or _ARTIFACT_NAME_RE.fullmatch(self.name) is None:
            raise ValueError(f"invalid Artifact.name identifier: {self.name!r}")
        if self.kind not in _VALID_KINDS:
            raise ValueError(f"invalid Artifact.kind {self.kind!r}; expected one of {sorted(_VALID_KINDS)}")
        if not isinstance(self.pattern, str) or not self.pattern.strip() or "\\" in self.pattern:
            raise ValueError(f"invalid Artifact.pattern: {self.pattern!r}")
        if self.pattern != ".":
            pure = PurePosixPath(self.pattern)
            if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
                raise ValueError(f"Artifact.pattern must be relative without '..': {self.pattern!r}")
        if not isinstance(self.optional, bool):
            raise ValueError("Artifact.optional must be a bool")


@dataclass(frozen=True, slots=True)
class ResolvedInput:
    """One resolved immutable input file or directory clump from an upstream instance."""

    artifact: Artifact
    instance: str
    path: Path
    relative_path: str = "."

    def read_bytes(self) -> bytes:
        with activity("file.read_bytes", path=self.path):
            return read_file_bytes(self.path)

    def read_text(self, encoding: str = "utf-8") -> str:
        with activity("file.read_text", path=self.path):
            return read_file_text(self.path, encoding)

    def read_json(self) -> Any:
        return json.loads(self.read_text())

    def iter_jsonl(self) -> Iterator[dict[str, Any]]:
        with activity("file.open_read", path=self.path):
            handle = self.path.open("r", encoding="utf-8")
        with handle:
            for line_no, raw in enumerate(handle, start=1):
                stripped = raw.strip()
                if not stripped:
                    continue
                payload = json.loads(stripped)
                if not isinstance(payload, dict):
                    raise ValueError(
                        f"expected JSON object in {self.path} at line {line_no}, got {type(payload).__name__}"
                    )
                yield payload

    def connect_sqlite(self) -> sqlite3.Connection:
        uri = f"{self.path.resolve().as_uri()}?mode=ro&immutable=1"
        with activity("sqlite.open", path=self.path):
            conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        return conn


def validate_job_id(job_id: str) -> str:
    """Validate a semantic job identifier (``job_<slug>``)."""
    if not isinstance(job_id, str) or _JOB_ID_RE.fullmatch(job_id) is None:
        raise ValueError(f"invalid job_id: {job_id!r}")
    return job_id


def validate_instance_name(instance: str) -> str:
    """Validate an instance directory slug under ``jobs/<job_id>/<instance>/``."""
    if not isinstance(instance, str) or _INSTANCE_NAME_RE.fullmatch(instance) is None:
        raise ValueError(f"invalid job instance slug: {instance!r}")
    if instance == "current" or instance.startswith("attempt_"):
        raise ValueError(f"reserved job instance slug: {instance!r}")
    return instance


def sanitize_instance_slug(raw: str, *, fallback: str = "default") -> str:
    """Convert an arbitrary project/language/scope identifier into a deterministic safe instance slug."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw).strip()).strip("._-")
    if not cleaned:
        return fallback
    if cleaned == "current" or cleaned.startswith("attempt_"):
        cleaned = f"inst_{cleaned}"
    if len(cleaned) > 120:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        cleaned = f"{cleaned[:100]}_{digest}"
    return validate_instance_name(cleaned)


def validate_relative_output_filename(filename: str) -> PurePosixPath:
    """Validate a relative path inside ``out/<artifact_name>/``."""
    if not isinstance(filename, str) or not filename.strip() or "\\" in filename or ":" in filename:
        raise ValueError(f"invalid relative output filename: {filename!r}")
    pure = PurePosixPath(filename)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        raise ValueError(f"output filename escapes artifact directory: {filename!r}")
    return pure


def run_metadata_path(run_root: Path) -> Path:
    return Path(run_root) / "run.json"


def valid_git_commit(value: Any) -> str | None:
    """``value`` if it is a full lowercase Git object id (SHA-1 or SHA-256), else ``None``."""
    return value if isinstance(value, str) and _GIT_COMMIT_RE.fullmatch(value) else None


def write_run_metadata(
    run_root: Path,
    *,
    run_id: str,
    source_fingerprint: str = "none",
    target_sha: str | None = None,
    resolved_config_sha256: str = "",
    target_git_sha: str | None = None,
    profile: str | None = None,
    target_root: str | None = None,
    image_digests: Mapping[str, str] | None = None,
    created_at: str | None = None,
) -> Path:
    """Write ``runs/<run_id>/run.json`` once at run initialization.

    ``target_sha`` is the digest of the target's files and never stands in for an unknown commit.
    ``target_git_sha`` is the commit established at launch, and ``null`` when there is none.
    """
    path = run_metadata_path(run_root)
    if path.is_file():
        return path
    effective_fp = source_fingerprint if source_fingerprint != "none" or target_sha is None else target_sha
    commit = valid_git_commit(target_git_sha)
    payload: dict[str, Any] = {
        "schema": RUN_METADATA_SCHEMA,
        "run_id": run_id,
        "created_at": created_at or datetime.now(UTC).isoformat(),
        "source_fingerprint": effective_fp,
        "target_git_sha": commit if commit != effective_fp else None,
        "resolved_config_sha256": resolved_config_sha256,
        "image_digests": dict(sorted((image_digests or {}).items())),
    }
    if profile is not None:
        payload["profile"] = profile
    if target_root is not None:
        payload["target_root"] = target_root
    atomic_json(path, payload)
    return path


def job_instances_root(run_root: Path, job_id: str) -> Path:
    if _JOB_ID_RE.fullmatch(job_id) is None:
        raise ValueError(f"invalid job_id: {job_id!r}")
    return Path(run_root) / "jobs" / job_id


def instance_root(run_root: Path, job_id: str, instance: str = "default") -> Path:
    return job_instances_root(run_root, job_id) / validate_instance_name(instance)


def current_link_path(run_root: Path, job_id: str, instance: str = "default") -> Path:
    return instance_root(run_root, job_id, instance) / "current"


def next_attempt_dir(instance_dir: Path) -> tuple[str, Path]:
    """Allocate the next sequential ``attempt_<NNNN>`` directory inside ``instance_dir``."""
    instance_dir.mkdir(parents=True, exist_ok=True)
    highest = 0
    for child in instance_dir.iterdir():
        if child.is_symlink():
            continue
        match = _ATTEMPT_DIR_RE.fullmatch(child.name)
        if match is not None:
            highest = max(highest, int(match.group(1)))
    for number in range(highest + 1, highest + 10_000):
        attempt_id = f"attempt_{number:04d}"
        attempt_path = instance_dir / attempt_id
        try:
            attempt_path.mkdir()
            (attempt_path / "out").mkdir(exist_ok=True)
            return attempt_id, attempt_path
        except FileExistsError:
            continue
    raise RuntimeError(f"unable to allocate attempt directory under {instance_dir}")


def split_unit_task_step(unit_id: str) -> tuple[str, str]:
    """Map ``<step_id>.<task_id>`` unit identifiers onto ``(task, step)`` for ``attempt_<NNNN>/<task>/<step>/``."""
    if not isinstance(unit_id, str) or not unit_id.strip():
        raise ValueError(f"invalid unit_id: {unit_id!r}")
    if "." in unit_id:
        step_raw, task_raw = unit_id.split(".", 1)
    else:
        step_raw, task_raw = "default", unit_id
    task = re.sub(r"[^A-Za-z0-9._-]+", "_", task_raw)
    step = re.sub(r"[^A-Za-z0-9._-]+", "_", step_raw)
    if _STEP_SEGMENT_RE.fullmatch(task) is None or _STEP_SEGMENT_RE.fullmatch(step) is None:
        raise ValueError(f"unit_id cannot map to safe <task>/<step> directory: {unit_id!r}")
    if task in {"out", "current"} or task.startswith("attempt_"):
        task = f"task_{task}"
    return task, step


def step_dir(attempt_root: Path, task: str, step: str) -> Path:
    if _STEP_SEGMENT_RE.fullmatch(task) is None or _STEP_SEGMENT_RE.fullmatch(step) is None:
        raise ValueError(f"invalid task/step path segments: {task!r}/{step!r}")
    if task in {"out", "current"} or task.startswith("attempt_"):
        raise ValueError(f"reserved task directory name: {task!r}")
    target = Path(attempt_root) / task / step
    target.mkdir(parents=True, exist_ok=True)
    return target


def unit_step_dir(attempt_root: Path, unit_id: str) -> Path:
    task, step = split_unit_task_step(unit_id)
    return step_dir(attempt_root, task, step)


def artifact_output_dir(attempt_root: Path, artifact: Artifact) -> Path:
    target = Path(attempt_root) / "out" / artifact.name
    target.mkdir(parents=True, exist_ok=True)
    return target


def fsync_dir(path: Path) -> None:
    """Best-effort POSIX directory fsync for crash-safe metadata durability."""
    if os.name == "nt":
        return
    flags = getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY
    try:
        fd = os.open(path, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def seal_tree(root: Path) -> int:
    """Fsync and remove write permissions on published files and directories under ``root``.

    Files retain read (and existing execute) bits with ``a-w``; directories remain read+traverse
    (``0o555``) so downstream jobs can traverse ``current/out/<artifact>/`` without modifying bytes.
    Returns the number of regular files sealed.
    """
    target = Path(root)
    if not target.exists():
        return 0
    file_count = 0
    dirs_bottom_up: list[Path] = []
    for dirpath_str, dirnames, filenames in os.walk(target, topdown=False, followlinks=False):
        dirpath = Path(dirpath_str)
        for filename in filenames:
            fpath = dirpath / filename
            try:
                st = fpath.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISREG(st.st_mode):
                file_count += 1
                try:
                    fd = os.open(fpath, os.O_RDONLY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                except OSError:
                    pass
                readonly_mode = (stat.S_IMODE(st.st_mode) & ~0o222) | 0o444
                if stat.S_IMODE(st.st_mode) != readonly_mode:
                    try:
                        os.chmod(fpath, readonly_mode)
                    except OSError:
                        pass
        dirs_bottom_up.append(dirpath)
    for dpath in dirs_bottom_up:
        fsync_dir(dpath)
        try:
            st = dpath.lstat()
            if not stat.S_ISLNK(st.st_mode) and stat.S_IMODE(st.st_mode) != 0o555:
                os.chmod(dpath, 0o555)
        except OSError:
            pass
    return file_count


def mark_finish_started(attempt_root: Path) -> bool:
    """Record durably that a finish of this attempt has started; return whether one had started before.

    A process killed while it seals leaves sealed files and no status. Only this record tells the repeat,
    which may be a new process, that those files are leftovers.
    """
    marker = Path(attempt_root) / FINISH_STARTED
    if os.path.lexists(marker):
        return True
    atomic_bytes(marker, b"")
    fsync_dir(marker.parent)
    return False


def unseal_tree(root: Path, *, keep: Callable[[Path, os.stat_result], bool] | None = None) -> None:
    """Restore owner write bits on a sealed tree, except on files for which ``keep`` is true."""
    target = Path(root)
    if not target.exists():
        return
    for dirpath_str, _dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
        dirpath = Path(dirpath_str)
        try:
            st = dirpath.lstat()
            if not stat.S_ISLNK(st.st_mode):
                os.chmod(dirpath, stat.S_IMODE(st.st_mode) | 0o700)
        except OSError:
            pass
        for filename in filenames:
            fpath = dirpath / filename
            try:
                fst = fpath.lstat()
                if not stat.S_ISLNK(fst.st_mode) and not (keep is not None and keep(fpath, fst)):
                    os.chmod(fpath, stat.S_IMODE(fst.st_mode) | 0o600)
            except OSError:
                pass


def flip_current_symlink(instance_dir: Path, attempt_id: str) -> Path:
    """Atomically point ``<instance_dir>/current`` at ``attempt_id`` using ``os.symlink`` + ``os.replace``."""
    if _ATTEMPT_DIR_RE.fullmatch(attempt_id) is None:
        raise ValueError(f"invalid attempt_id for current symlink: {attempt_id!r}")
    attempt_path = instance_dir / attempt_id
    if not attempt_path.is_dir() or attempt_path.is_symlink():
        raise FileNotFoundError(f"cannot flip current to missing attempt directory: {attempt_path}")
    link_path = instance_dir / "current"
    tmp_link = instance_dir / f".current.{os.getpid()}.{uuid.uuid4().hex}"
    try:
        os.symlink(attempt_id, tmp_link)
        with activity("file.publish_current", path=link_path):
            os.replace(tmp_link, link_path)
        fsync_dir(instance_dir)
    finally:
        if tmp_link.is_symlink() or tmp_link.exists():
            try:
                tmp_link.unlink()
            except OSError:
                pass
    return link_path


def unlink_current_symlink(instance_dir: Path) -> bool:
    """Remove ``<instance_dir>/current`` while preserving historical ``attempt_*`` directories."""
    link_path = instance_dir / "current"
    if not link_path.is_symlink() and not link_path.exists():
        return False
    if link_path.is_dir() and not link_path.is_symlink():
        raise ValueError(f"refusing to unlink non-symlink current directory: {link_path}")
    link_path.unlink()
    fsync_dir(instance_dir)
    return True


def unlink_job_current_symlinks(run_root: Path, job_id: str) -> list[str]:
    """Unlink ``current`` across all instances of ``job_id``; returns invalidated instance names."""
    root = job_instances_root(run_root, job_id)
    if not root.is_dir():
        return []
    invalidated: list[str] = []
    for child in sorted(root.iterdir(), key=lambda item: item.name):
        if child.is_dir() and not child.is_symlink():
            if unlink_current_symlink(child):
                invalidated.append(child.name)
    return invalidated


def _gap_text(value: Any) -> str:
    """Escape control characters, so a hostile file name in a gap cannot make the gap itself invalid."""
    text = "".join(
        char if char.isprintable() or char in "\n\t" else char.encode("unicode_escape", "backslashreplace").decode("ascii")
        for char in str(value)
    )
    return text.strip()


def _evidence_refs(values: Any) -> tuple[ArtifactReference, ...]:
    """The valid references of a gap. An invalid one is left out: it must not cost the gap or the job."""
    found = []
    for value in values if isinstance(values, (list, tuple)) else ():
        try:
            found.append(value if isinstance(value, ArtifactReference) else artifact_reference_from_mapping(value))
        except (TypeError, ValueError):
            continue
    return tuple(found)


def coerce_producer_gap(
    gap: ProducerGap | Mapping[str, Any] | str,
    *,
    job_id: str,
    unit_id: str | None = None,
    scope_id: str | None = None,
    code: str | None = None,
    retryable: bool = False,
) -> ProducerGap:
    """Normalize any gap representation into a validated ``ProducerGap`` record."""
    if isinstance(gap, ProducerGap):
        return gap
    if isinstance(gap, str):
        reason = _gap_text(gap) or "unspecified producer gap"
        resolved_code = code or GapCode.PRODUCER_REPORTED_GAP.value
        gap_id = hashlib.sha256(
            f"{job_id}\0{unit_id or ''}\0{scope_id or ''}\0{resolved_code}\0{reason}".encode("utf-8")
        ).hexdigest()
        return ProducerGap(
            gap_id=gap_id,
            code=resolved_code,
            unit_id=unit_id,
            scope_id=scope_id,
            reason=reason,
            retryable=bool(retryable),
        )
    if isinstance(gap, Mapping):
        reason = _gap_text(gap.get("reason") or gap.get("message") or gap.get("detail") or "") or "unspecified producer gap"
        resolved_code = str(gap.get("code") or code or GapCode.PRODUCER_REPORTED_GAP.value)
        if resolved_code not in {member.value for member in GapCode}:
            resolved_code = GapCode.PRODUCER_REPORTED_GAP.value
        resolved_unit = gap.get("unit_id", unit_id)
        resolved_scope = gap.get("scope_id", scope_id)
        resolved_retryable = bool(gap.get("retryable", retryable))
        raw_id = gap.get("gap_id")
        if isinstance(raw_id, str) and len(raw_id) == 64 and all(ch in "0123456789abcdef" for ch in raw_id):
            gap_id = raw_id
        else:
            gap_id = hashlib.sha256(
                f"{job_id}\0{resolved_unit or ''}\0{resolved_scope or ''}\0{resolved_code}\0{reason}".encode("utf-8")
            ).hexdigest()
        return ProducerGap(
            gap_id=gap_id,
            code=resolved_code,
            unit_id=str(resolved_unit) if resolved_unit is not None else None,
            scope_id=str(resolved_scope) if resolved_scope is not None else None,
            reason=reason,
            retryable=resolved_retryable,
            evidence_refs=_evidence_refs(gap.get("evidence_refs")),
        )
    raise TypeError(f"unsupported gap value: {type(gap).__name__}")


class GapStreamWriter:
    """Append-only ``O(1)``-memory ``gaps.jsonl`` writer for an instance attempt."""

    def __init__(self, path: Path, *, job_id: str) -> None:
        self.path = Path(path)
        self.job_id = job_id
        self.gap_count = 0
        self.retryable_gap_count = 0
        self._handle: Any = None
        self._seen_gap_ids: set[str] | None = None

    def _ensure_seen_loaded(self) -> set[str]:
        if self._seen_gap_ids is None:
            seen: set[str] = set()
            if self.path.is_file():
                with self.path.open("r", encoding="utf-8") as existing:
                    for raw_line in existing:
                        stripped = raw_line.strip()
                        if not stripped:
                            continue
                        try:
                            doc = json.loads(stripped)
                        except ValueError:
                            continue
                        if isinstance(doc, Mapping) and isinstance(doc.get("gap_id"), str):
                            seen.add(doc["gap_id"])
            self._seen_gap_ids = seen
        return self._seen_gap_ids

    def _ensure_open(self) -> Any:
        if self._handle is None:
            self._ensure_seen_loaded()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = self.path.open("a", encoding="utf-8", errors="backslashreplace", buffering=65536)
        return self._handle

    def write(
        self,
        gap: ProducerGap | Mapping[str, Any] | str,
        *,
        unit_id: str | None = None,
        scope_id: str | None = None,
        code: str | None = None,
        retryable: bool = False,
    ) -> ProducerGap:
        record = coerce_producer_gap(
            gap,
            job_id=self.job_id,
            unit_id=unit_id,
            scope_id=scope_id,
            code=code,
            retryable=retryable,
        )
        seen = self._ensure_seen_loaded()
        if record.gap_id in seen:
            return record
        seen.add(record.gap_id)
        wire = {
            "schema": GAP_SCHEMA,
            "gap_id": record.gap_id,
            "code": record.code,
            "unit_id": record.unit_id,
            "scope_id": record.scope_id,
            "reason": record.reason,
            "retryable": record.retryable,
            "evidence_refs": [
                {"path": ref.path, "sha256": ref.sha256, "size_bytes": ref.size_bytes}
                for ref in record.evidence_refs
            ],
        }
        handle = self._ensure_open()
        handle.write(json.dumps(wire, separators=(",", ":"), ensure_ascii=False) + "\n")
        self.gap_count += 1
        if record.retryable:
            self.retryable_gap_count += 1
        return record

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._handle.flush()
                if os.name != "nt":
                    os.fsync(self._handle.fileno())
            except OSError:
                pass
            finally:
                self._handle.close()
                self._handle = None
        elif not self.path.exists():
            # Always materialize a deterministic (possibly empty) gaps.jsonl file in completed attempts.
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_bytes(b"")


def iter_instance_gaps(attempt_or_current_dir: Path) -> Iterator[ProducerGap]:
    """Stream ``ProducerGap`` records from ``gaps.jsonl`` in ``O(1)`` memory."""
    gaps_path = Path(attempt_or_current_dir) / "gaps.jsonl"
    if not gaps_path.is_file():
        return
    with gaps_path.open("r", encoding="utf-8") as handle:
        for raw in handle:
            stripped = raw.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            yield ProducerGap(
                gap_id=str(item["gap_id"]),
                code=str(item["code"]),
                unit_id=item.get("unit_id"),
                scope_id=item.get("scope_id"),
                reason=str(item["reason"]),
                retryable=bool(item.get("retryable", False)),
                evidence_refs=_evidence_refs(item.get("evidence_refs")),
                schema=str(item.get("schema", GAP_SCHEMA)),
            )


def write_instance_status(
    attempt_root: Path,
    *,
    run_id: str,
    job_id: str,
    instance: str,
    attempt_id: str,
    terminal_status: str,
    source_fingerprint: str = "none",
    job_config_sha256: str = "",
    resolved_config_sha256: str = "",
    started_at: str,
    completed_at: str,
    duration_ms: int,
    gap_count: int = 0,
    retryable_gap_count: int = 0,
    retry_required: bool = False,
    published_artifacts: Mapping[str, Mapping[str, Any]] | None = None,
    counts: Mapping[str, int] | None = None,
    error: str | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Write ``attempt_<NNNN>/status.json`` strictly bounded under 16 KB."""
    payload: dict[str, Any] = {
        "schema": INSTANCE_STATUS_SCHEMA,
        "run_id": run_id,
        "job_id": job_id,
        "instance": instance,
        "attempt_id": attempt_id,
        "terminal_status": terminal_status,
        "source_fingerprint": source_fingerprint,
        "job_config_sha256": job_config_sha256,
        "resolved_config_sha256": resolved_config_sha256,
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": max(0, int(duration_ms)),
        "gap_count": max(0, int(gap_count)),
        "retryable_gap_count": max(0, int(retryable_gap_count)),
        "retry_required": bool(retry_required or retryable_gap_count > 0),
        "gaps_file": "gaps.jsonl",
        "published_artifacts": dict(sorted((published_artifacts or {}).items())),
        "counts": {str(k): int(v) for k, v in sorted((counts or {}).items())},
    }
    if error:
        if isinstance(error, Mapping):
            payload["error"] = {str(k): str(v)[:512] for k, v in error.items()}
        else:
            payload["error"] = str(error)[:1024]
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_STATUS_JSON_BYTES:
        # Trim optional counts/published_artifacts details so status.json never exceeds 16 KB.
        payload["counts"] = {"items_trimmed": len(payload["counts"])}
        payload["published_artifacts"] = {
            name: {"kind": info.get("kind", "file"), "count": int(info.get("count", 0))}
            for name, info in list(sorted((published_artifacts or {}).items()))[:64]
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > MAX_STATUS_JSON_BYTES:
            raise ValueError(f"status.json exceeded {MAX_STATUS_JSON_BYTES} bytes ({len(encoded)} bytes)")
    status_path = Path(attempt_root) / "status.json"
    atomic_json(status_path, payload)
    return payload


def resolve_current_attempt(run_root: Path, job_id: str, instance: str = "default") -> Path | None:
    """Resolve ``jobs/<job_id>/<instance>/current`` safely inside ``instance_root``."""
    inst_dir = instance_root(run_root, job_id, instance)
    link = inst_dir / "current"
    if not link.is_symlink():
        return None
    target_raw = os.readlink(link)
    if _ATTEMPT_DIR_RE.fullmatch(target_raw) is None:
        raise ValueError(f"invalid current symlink target for {job_id}/{instance}: {target_raw!r}")
    resolved = (inst_dir / target_raw).resolve()
    run_real = Path(run_root).resolve()
    if run_real not in resolved.parents or not resolved.is_dir():
        return None
    return resolved


def read_instance_status(run_root: Path, job_id: str, instance: str = "default") -> dict[str, Any] | None:
    """Read ``status.json`` from ``jobs/<job_id>/<instance>/current`` if completed."""
    attempt_dir = resolve_current_attempt(run_root, job_id, instance)
    if attempt_dir is None:
        return None
    status_path = attempt_dir / "status.json"
    if not status_path.is_file():
        return None
    data = json.loads(status_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != INSTANCE_STATUS_SCHEMA:
        return None
    return data


def completed_instances(run_root: Path, job_id: str) -> list[tuple[str, Path, dict[str, Any]]]:
    """Return ``(instance, attempt_dir, status)`` for all cleanly completed instances of ``job_id``."""
    root = job_instances_root(run_root, job_id)
    if not root.is_dir():
        return []
    results: list[tuple[str, Path, dict[str, Any]]] = []
    for child in sorted(root.iterdir(), key=lambda item: item.name):
        if not child.is_dir() or child.is_symlink():
            continue
        try:
            validate_instance_name(child.name)
        except ValueError:
            continue
        attempt_dir = resolve_current_attempt(run_root, job_id, child.name)
        if attempt_dir is None:
            continue
        status_path = attempt_dir / "status.json"
        if not status_path.is_file():
            continue
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if not isinstance(status, dict) or status.get("schema") != INSTANCE_STATUS_SCHEMA:
            continue
        if status.get("terminal_status") not in COMPLETED_TERMINAL_STATUSES:
            continue
        results.append((child.name, attempt_dir, status))
    return results


def _matching(folder: Path, parts: tuple[str, ...]) -> Iterator[Path]:
    """``folder.glob``, but a folder that can't be listed raises: ``Path.glob`` would only return fewer files."""
    if not parts:
        yield folder
        return
    part, rest = parts[0], parts[1:]
    with os.scandir(folder) as listing:
        entries = list(listing)
    if part == "**":
        yield from _matching(folder, rest)
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                yield from _matching(folder / entry.name, parts)
        return
    for entry in entries:
        if fnmatchcase(entry.name, part) and (not rest or entry.is_dir()):
            yield from _matching(folder / entry.name, rest)


def resolve_artifact_inputs(run_root: Path, artifact: Artifact, *, reader: str | None = None) -> list[ResolvedInput]:
    """Deterministically resolve ``0..N`` completed upstream instances for ``artifact``.

    ``reader`` names the job that reads. Only artifacts of ``private_index.PRIVATE_JOBS`` need it.
    """
    if private_index.is_private(artifact.job) and not private_index.may_read(reader):
        private_index.record_issue(run_root, job_id=reader, asked="direct_open",
                                   request=[artifact.job, artifact.name])
        return []
    instances = completed_instances(run_root, artifact.job)
    if not instances:
        if artifact.optional:
            return []
        raise FileNotFoundError(
            f"required upstream artifact {artifact.job}:{artifact.name} has no completed instance"
        )
    resolved: list[ResolvedInput] = []
    for instance_name, _attempt_dir, _status in instances:
        # Expose paths through the canonical ``jobs/<job>/<instance>/current/out/<name>`` view.
        current_out = current_link_path(run_root, artifact.job, instance_name) / "out" / artifact.name
        if not current_out.exists():
            continue
        if artifact.kind == "dir" or artifact.pattern == ".":
            if current_out.is_dir():
                resolved.append(
                    ResolvedInput(
                        artifact=artifact,
                        instance=instance_name,
                        path=current_out,
                        relative_path=".",
                    )
                )
            continue
        if not current_out.is_dir():
            continue
        matches = {candidate.relative_to(current_out).as_posix(): candidate
                   for candidate in _matching(current_out, PurePosixPath(artifact.pattern).parts) if candidate.is_file()}
        for rel, path in sorted(matches.items()):
            resolved.append(
                ResolvedInput(
                    artifact=artifact,
                    instance=instance_name,
                    path=path,
                    relative_path=rel,
                )
            )
    resolved.sort(key=lambda item: (item.instance, item.relative_path))
    return resolved


__all__ = [
    "Artifact",
    "ArtifactKind",
    "COMPLETED_TERMINAL_STATUSES",
    "GapStreamWriter",
    "INSTANCE_STATUS_SCHEMA",
    "MAX_STATUS_JSON_BYTES",
    "RUN_METADATA_SCHEMA",
    "ResolvedInput",
    "TERMINAL_REUSABLE_STATUSES",
    "artifact_output_dir",
    "coerce_producer_gap",
    "completed_instances",
    "current_link_path",
    "flip_current_symlink",
    "fsync_dir",
    "instance_root",
    "iter_instance_gaps",
    "job_instances_root",
    "mark_finish_started",
    "next_attempt_dir",
    "read_instance_status",
    "resolve_artifact_inputs",
    "resolve_current_attempt",
    "run_metadata_path",
    "sanitize_instance_slug",
    "seal_tree",
    "split_unit_task_step",
    "step_dir",
    "unlink_current_symlink",
    "unlink_job_current_symlinks",
    "unseal_tree",
    "valid_git_commit",
    "validate_instance_name",
    "validate_job_id",
    "validate_relative_output_filename",
    "write_instance_status",
    "write_run_metadata",
]
