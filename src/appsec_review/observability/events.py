from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import dataclass
from functools import lru_cache
import atexit
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import threading
import time
from typing import Any, Mapping

from appsec_review.storage import FileLock, LockUnavailable


MAX_RECORD_BYTES = 64 * 1024
_SECRET = re.compile(r"(?i)(api[_-]?key|authorization|password|secret|token)")
_CONTENT = re.compile(
    r"(?i)^(prompt|response|raw_model_output|model_output|source_text|query_text|"
    r"stdout_text|stderr_text|traceback|error_message|command_line|error|errors)$"
)


def _bounded(value: Any, *, depth: int = 0) -> Any:
    if depth > 6:
        return "<truncated>"
    if isinstance(value, Mapping):
        return {
            str(key)[:128]: "<redacted>" if (
                _CONTENT.fullmatch(str(key)) or
                (str(key).lower() in {"stdout", "stderr"} and not isinstance(child, Mapping)) or
                (_SECRET.search(str(key)) and not str(key).lower().endswith(("_tokens", "_token_count", "_sha256", "_id")))
            )
            else _bounded(child, depth=depth + 1)
            for key, child in list(value.items())[:200]
        }
    if isinstance(value, (list, tuple)):
        return [_bounded(child, depth=depth + 1) for child in list(value)[:200]]
    if isinstance(value, str):
        return "<redacted>" if _SECRET.search(value) else value[:8192]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:8192]


def _valid_lines(payload: bytes) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    offset = 0
    for line in payload.splitlines(keepends=True):
        if not line.endswith(b"\n"):
            break
        try:
            record = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"malformed complete pipeline log record at byte {offset}") from exc
        if not isinstance(record, dict) or record.get("sequence") != len(records) + 1:
            raise ValueError(f"invalid pipeline log sequence at byte {offset}")
        records.append(record)
        offset += len(line)
    return records, offset


@lru_cache(maxsize=256)
def _tail_sequence(line: bytes) -> int:
    if len(line) + 1 > MAX_RECORD_BYTES:
        raise ValueError("pipeline log record exceeds the record bound")
    try:
        record = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("malformed complete pipeline log tail record") from exc
    sequence = record.get("sequence") if isinstance(record, dict) else None
    if type(sequence) is not int or sequence < 1:
        raise ValueError("invalid pipeline log tail sequence")
    return sequence


def _pread_bytes(fd: int, length: int, offset: int) -> bytes:
    if hasattr(os, "pread"):
        return os.pread(fd, length, offset)
    os.lseek(fd, offset, os.SEEK_SET)
    return os.read(fd, length)


def _validate_tail_bytes(tail: bytes, start: int, size: int) -> tuple[int, int, int, bytes]:
    if start:
        boundary = tail.find(b"\n")
        if boundary < 0:
            raise ValueError("pipeline log tail exceeds the record bound")
        start += boundary + 1
        tail = tail[boundary + 1:]
    final_newline = tail.rfind(b"\n")
    if final_newline < 0:
        if start:
            raise ValueError("pipeline log has no bounded complete tail record")
        if len(tail) > MAX_RECORD_BYTES:
            raise ValueError("pipeline log incomplete record exceeds the record bound")
        return 1, 0, size, b""
    complete = tail[:final_newline + 1].splitlines()
    previous = None
    for line in complete:
        sequence = _tail_sequence(line)
        if ((previous is not None and sequence != previous + 1)
                or (previous is None and start == 0 and sequence != 1)):
            raise ValueError("invalid pipeline log tail sequence")
        previous = sequence
    valid_length = start + final_newline + 1
    return previous + 1, valid_length, size - valid_length, complete[-1]


def _append_position_fd(fd: int, size: int) -> tuple[int, int, int, bytes]:
    if size <= 0:
        return 1, 0, 0, b""
    start = max(0, size - 2 * MAX_RECORD_BYTES - 2)
    tail = _pread_bytes(fd, size - start, start)
    return _validate_tail_bytes(tail, start, size)


def _append_position(path: Path) -> tuple[int, int, int]:
    """Validate a bounded tail; only an incomplete final line is recoverable."""
    if not path.exists():
        return 1, 0, 0
    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        start = max(0, size - 2 * MAX_RECORD_BYTES - 2)
        stream.seek(start)
        tail = stream.read()
    seq, valid_length, recovered_bytes, _last_line = _validate_tail_bytes(tail, start, size)
    return seq, valid_length, recovered_bytes


@dataclass(frozen=True)
class EventCursor:
    offset: int = 0
    sequence: int = 0
    device: int = 0
    inode: int = 0
    anchor: str = ""


@dataclass(frozen=True)
class EventPage:
    records: tuple[dict[str, Any], ...]
    cursor: EventCursor
    status: str
    reset_reason: str | None = None
    bytes_read: int = 0


def _anchor(stream: Any, offset: int) -> str:
    stream.seek(max(0, offset - MAX_RECORD_BYTES))
    return hashlib.sha256(stream.read(min(offset, MAX_RECORD_BYTES))).hexdigest()


_SYNC_LEVELS = frozenset({"ERROR", "CRITICAL"})
_TOUCHED: set[Path] = set()
_TOUCHED_LOCK = threading.Lock()


def _needs_sync(level: str, event_type: str) -> bool:
    """Only an error, a failure or a stop is worth a synchronous disk flush of its own.

    Every other record is written through to the kernel at once (other processes read the log as control
    state, so visibility is immediate) and reaches the disk with the exit flush or the next synced record.
    Run ``2026-11-15-0005`` spent 1,303 s of one lane unit's 109 minutes in 22,903 per-record fsyncs (T-5027).
    """
    return level in _SYNC_LEVELS or event_type.endswith("FAILED") or event_type == "STOP"


def sync_all() -> None:
    """fsync every pipeline log this process wrote to; registered at exit, callable at a unit's end."""
    with _TOUCHED_LOCK:
        paths = sorted(_TOUCHED)
        _TOUCHED.clear()
    for path in paths:
        try:
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        except OSError:
            continue


atexit.register(sync_all)


_NODE_NAME = platform.node() or "unknown"
_EVENT_ID_SLOT = f"__appsec_eid_{os.urandom(16).hex()}__"
_SEQ_SLOT = -9007199254740991
_EID_NEEDLE = f'"event_id":"{_EVENT_ID_SLOT}"'.encode("ascii")
_SEQ_NEEDLE = f'"schema":"appsec-review/telemetry-event/1","sequence":{_SEQ_SLOT},'.encode("ascii")
_PIPELINE_LOCKS_GUARD = threading.Lock()
_PIPELINE_LOCKS: dict[Path, threading.Lock] = {}
# Maps absolute pipeline.jsonl Path -> (st_dev, st_ino, st_size, st_mtime_ns, next_sequence, last_line)
_TAIL_CACHE: dict[Path, tuple[int, int, int, int, int, bytes]] = {}


def _pipeline_thread_lock(lock_path: Path) -> threading.Lock:
    key = lock_path.absolute()
    with _PIPELINE_LOCKS_GUARD:
        found = _PIPELINE_LOCKS.get(key)
        if found is None:
            found = threading.Lock()
            _PIPELINE_LOCKS[key] = found
        return found


class PipelineLog:
    """One crash-recovering, process-safe JSONL stream for an application run.

    Every record is appended under the kernel lock and written through at once; the file is fsynced for
    error, failure and stop records and once at interpreter exit (``sync_all``), so a killed worker loses
    nothing and a machine crash loses at most the records since the last synced one.
    """

    def __init__(self, run_root: Path):
        self.path = Path(run_root) / "data" / "logs" / "pipeline.jsonl"
        self.lock_path = self.path.with_suffix(".lock")

    def write(
        self,
        event_type: str,
        *,
        run_id: str,
        job_id: str = "-",
        attempt_id: str = "-",
        step_id: str | None = None,
        task_id: str | None = None,
        level: str = "INFO",
        trigger: str = "application",
        orchestrator: str = "application",
        message: str = "",
        details: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        from appsec_review.observability.spans import operation_phase

        self.path.parent.mkdir(parents=True, exist_ok=True)
        norm_level = level.upper()
        needs_fsync = _needs_sync(norm_level, event_type)
        record: dict[str, Any] = {
            "schema": "appsec-review/telemetry-event/1",
            "sequence": _SEQ_SLOT,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": norm_level,
            "event_type": event_type,
            "run_id": run_id,
            "job_id": job_id,
            "attempt_id": attempt_id,
            "step_id": step_id,
            "task_id": task_id,
            "process": {"pid": os.getpid(), "name": _NODE_NAME},
            "trigger": trigger,
            "orchestrator": orchestrator,
            "message": message or event_type.replace("_", " ").lower(),
            "details": _bounded(dict(details or {})),
            "event_id": _EVENT_ID_SLOT,
        }
        template_bytes = (
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
        ).encode("utf-8")
        p_before_eid, sep_eid, p_after_eid = template_bytes.partition(_EID_NEEDLE)
        p_mid, sep_seq, p_end = p_after_eid.rpartition(_SEQ_NEEDLE)
        can_splice = bool(sep_eid and sep_seq)

        cache_key = self.path.absolute()
        proc_lock = _pipeline_thread_lock(self.lock_path)
        lock = FileLock(self.lock_path)
        deadline = time.monotonic() + 30.0
        with operation_phase("telemetry.lock_wait"):
            proc_lock.acquire()
            try:
                delay = 0.0001
                while True:
                    try:
                        lock.__enter__()
                        break
                    except LockUnavailable:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise
                        time.sleep(min(delay, remaining))
                        delay = min(delay * 2.0, 0.002)
            except BaseException:
                proc_lock.release()
                raise

        fd: int | None = None
        try:
            if not self.path.exists():
                sequence, valid_length, recovered_bytes = 1, 0, 0
            else:
                fd = os.open(self.path, os.O_RDWR | os.O_APPEND)
                stat = os.fstat(fd)
                if stat.st_size == 0:
                    sequence, valid_length, recovered_bytes = 1, 0, 0
                else:
                    cached = _TAIL_CACHE.get(cache_key)
                    if (
                        cached is not None
                        and (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns) == cached[:4]
                        and _pread_bytes(fd, 1, stat.st_size - 1) == b"\n"
                    ):
                        last_seq = _tail_sequence(cached[5])
                        if last_seq + 1 != cached[4]:
                            raise ValueError("invalid pipeline log tail sequence")
                        sequence, valid_length, recovered_bytes = cached[4], stat.st_size, 0
                    else:
                        sequence, valid_length, recovered_bytes, _ = _append_position_fd(fd, stat.st_size)

            if recovered_bytes:
                assert fd is not None
                os.ftruncate(fd, valid_length)
                with operation_phase("telemetry.fsync"):
                    os.fsync(fd)
                record["details"]["log_recovery"] = {"incomplete_tail_bytes": recovered_bytes}

            event_id = hashlib.sha256(f"{run_id}:{sequence}:{event_type}".encode()).hexdigest()
            record["sequence"] = sequence
            record["event_id"] = event_id
            if can_splice and not recovered_bytes:
                line = (
                    p_before_eid
                    + b'"event_id":"'
                    + event_id.encode("ascii")
                    + b'"'
                    + p_mid
                    + b'"schema":"appsec-review/telemetry-event/1","sequence":'
                    + str(sequence).encode("ascii")
                    + b","
                    + p_end
                )
            else:
                line = (
                    json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
                ).encode("utf-8")

            if len(line) > MAX_RECORD_BYTES:
                if event_type != "OPERATION_PROGRESS":
                    raise ValueError("critical pipeline event exceeds the record bound")
                record["details"] = {
                    **{key: record["details"].get(key) for key in ("span_id", "progress_sequence")},
                    "truncated": True,
                    "original_size": len(line),
                }
                line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()

            if fd is None:
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o666)
            view = memoryview(line)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            coarse_ns = os.fstat(fd).st_mtime_ns
            fine_ns = time.time_ns()
            if fine_ns == coarse_ns:
                fine_ns += 1
            os.utime(fd, ns=(fine_ns, fine_ns))
            after = os.fstat(fd)
            if needs_fsync:
                with operation_phase("telemetry.fsync"):
                    os.fsync(fd)
            else:
                with _TOUCHED_LOCK:
                    _TOUCHED.add(self.path)
            _TAIL_CACHE[cache_key] = (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                sequence + 1,
                line[:-1],
            )
            return record
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                lock.__exit__(None, None, None)
            finally:
                proc_lock.release()

    def read(self) -> tuple[list[dict[str, Any]], bool]:
        if not self.path.exists():
            return [], False
        payload = self.path.read_bytes()
        records, valid_length = _valid_lines(payload)
        return records, valid_length != len(payload)

    def iterate(self):
        """Yield the complete, sequence-valid records one at a time, never holding the log in memory.

        The run-wide log grows with every job (smoke-cpp run 2026-11-14-0003 reached 2.06 GB); a
        consumer that needs one fact about it must stream. A torn trailing line is ignored, as in
        :meth:`read`; a malformed complete record or a sequence break is an error, as there.
        """
        if not self.path.exists():
            return
        expected = 1
        offset = 0
        with self.path.open("rb") as stream:
            for line in stream:
                if not line.endswith(b"\n"):
                    return
                try:
                    record = json.loads(line)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValueError(f"malformed complete pipeline log record at byte {offset}") from exc
                if not isinstance(record, dict) or record.get("sequence") != expected:
                    raise ValueError(f"invalid pipeline log sequence at byte {offset}")
                expected += 1
                offset += len(line)
                yield record

    def contains(self, predicate) -> bool:
        """Whether any complete record satisfies ``predicate``; stops at the first match."""
        return any(predicate(record) for record in self.iterate())

    def follow(self, cursor: EventCursor | None = None, *, max_records: int = 256,
               max_bytes: int = 1024 * 1024) -> EventPage:
        """Read a bounded page; never advance past a torn or invalid complete record.

        A changed generation explicitly resets the cursor. Consumers must discard their
        derived state on reset, or replaying the new generation would double count.
        """
        if not 1 <= max_records <= 10000 or not MAX_RECORD_BYTES <= max_bytes <= 16 * 1024 * 1024:
            raise ValueError("event page bounds are invalid")
        cursor = cursor or EventCursor()
        if (type(cursor.offset) is not int or type(cursor.sequence) is not int
                or cursor.offset < 0 or cursor.sequence < 0
                or bool(cursor.offset) != bool(cursor.sequence)):
            raise ValueError("invalid event cursor")
        try:
            stream = self.path.open("rb")
        except FileNotFoundError:
            return EventPage((), EventCursor(), "missing",
                             "log_removed" if cursor.offset else None)
        with stream:
            stat = os.fstat(stream.fileno())
            reset = None
            if cursor.offset and (
                (cursor.device, cursor.inode) != (stat.st_dev, stat.st_ino)
                or cursor.offset > stat.st_size or _anchor(stream, cursor.offset) != cursor.anchor
            ):
                reset, cursor = "log_replaced_or_truncated", EventCursor()
            stream.seek(cursor.offset)
            records = []
            offset, sequence, consumed = cursor.offset, cursor.sequence, 0
            status = "caught_up"
            while len(records) < max_records and consumed < max_bytes:
                allowance = min(MAX_RECORD_BYTES + 1, max_bytes - consumed)
                line = stream.readline(allowance)
                consumed += len(line)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    if len(line) > MAX_RECORD_BYTES:
                        raise ValueError("pipeline record exceeds the record bound")
                    status = "backlog" if stream.tell() < stat.st_size else "torn_tail"
                    break
                if len(line) > MAX_RECORD_BYTES:
                    raise ValueError("pipeline record exceeds the record bound")
                try:
                    record = json.loads(line)
                except (ValueError, UnicodeError) as exc:
                    raise ValueError(f"malformed complete pipeline log record at byte {offset}") from exc
                if (not isinstance(record, dict) or type(record.get("sequence")) is not int
                        or record["sequence"] != sequence + 1):
                    raise ValueError(f"invalid pipeline log sequence at byte {offset}")
                records.append(record)
                sequence += 1
                offset += len(line)
            if status == "caught_up" and offset < stat.st_size:
                status = "backlog"
            return EventPage(tuple(records), EventCursor(
                offset, sequence, stat.st_dev, stat.st_ino, _anchor(stream, offset)),
                status, reset, consumed)


_EVENT_LOG_LOCK = threading.Lock()


def _reset_event_log_lock() -> None:
    global _EVENT_LOG_LOCK, _PIPELINE_LOCKS_GUARD
    _EVENT_LOG_LOCK = threading.Lock()
    _PIPELINE_LOCKS_GUARD = threading.Lock()
    _PIPELINE_LOCKS.clear()
    _TAIL_CACHE.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_event_log_lock)


class EventLog:
    """Local attempt log which mirrors every event through the central run log."""

    def __init__(self, path: Path, pipeline: PipelineLog | None = None, base: Mapping[str, Any] | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.pipeline = pipeline
        self.base = dict(base or {})

    def write(self, event: str, **fields: Any) -> None:
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **fields,
        }
        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        # The operation sampler thread appends progress beside job-thread events.
        with _EVENT_LOG_LOCK:
            with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(line)
                stream.flush()
        if self.pipeline:
            merged = {**self.base, **fields}
            unit_id = str(merged.get("unit_id", ""))
            step_id, _, task_id = unit_id.partition(".")
            self.pipeline.write(
                event,
                run_id=str(merged.get("run_id", "-")),
                job_id=str(merged.get("job_id", "-")),
                attempt_id=str(merged.get("attempt_id", "-")),
                step_id=step_id or None,
                task_id=task_id or None,
                level="ERROR" if event.endswith("FAILED") else "INFO",
                trigger=str(merged.get("trigger", "application")),
                orchestrator=str(merged.get("orchestrator", "application")),
                details=fields,
            )
