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
from typing import Any, Mapping, Sequence

from appsec_review.storage import FileLock, LockUnavailable


MAX_RECORD_BYTES = 64 * 1024
_SECRET = re.compile(r"(?i)(api[_-]?key|authorization|password|secret|token)")
_CONTENT = re.compile(
    r"(?i)^(prompt|response|raw_model_output|model_output|source_text|query_text|"
    r"stdout_text|stderr_text|traceback|error_message|command_line|error|errors)$"
)
_SYNTHETIC_SECRET_MARKER_RE = re.compile(
    r"(?i)^\d+:(?:api[_-]?key|authorization|password|secret|token)-marker\Z"
)

_PEM_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"
)
_PEM_PRIVATE_KEY_UNCLOSED_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*"
)
_AUTH_BEARER_HEADER_RE = re.compile(
    r"(?i)\b(Authorization\s*:\s*Bearer)\s+(?!\[REDACTED\b|<redacted>)[A-Za-z0-9._~+/=-]{8,}"
)
_BEARER_TOKEN_RE = re.compile(
    r"\b(Bearer|BEARER)\s+(?!\[REDACTED\b|<redacted>)[A-Za-z0-9._~+/=-]{16,}"
)
_AUTH_OTHER_HEADER_RE = re.compile(
    r"(?i)\b(Authorization\s*:\s*(?:Basic|Digest|Token|Negotiate)\s+)"
    r"(?!\[REDACTED\b|<redacted>)[A-Za-z0-9._~+/=-]{12,}"
)
_API_KEY_HEADER_RE = re.compile(
    r"(?i)\b((?:x-api-key|api-key|x-auth-token|proxy-authorization)\s*:\s*)"
    r"(?!\[REDACTED\b|<redacted>)[^\s,;\"'}\]]{8,}"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"
)
_GITHUB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"
)
_VENDOR_SK_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|"
    r"sk-svcacct-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])"
)
_AWS_ACCESS_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])"
)
_URL_USERINFO_RE = re.compile(
    r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://)(?!\[REDACTED\]@)([^/\s:?#@\"'<>]+):([^/\s?#@\"'<>]+)@"
)
_CLI_INLINE_SECRET_FLAG_RE = re.compile(
    r"(?i)(^|(?<=[\s\"'(\[{,;]))"
    r"(--(?:[a-z0-9]+-)*(?:api-?key|auth-?token|access-?token|refresh-?token|"
    r"client-?secret|private-?key|access-?key|secret|password|passwd|token))"
    r"(=|[ \t]+)"
    r"(\"[^\"\r\n]+\"|'[^'\r\n]+'|(?!--|\[REDACTED|<redacted>)[^\s,;\"'}\]]{4,})"
)
_CLI_SPLIT_SECRET_FLAG_RE = re.compile(
    r"(?i)^--(?:[a-z0-9]+-)*(?:api-?key|auth-?token|access-?token|refresh-?token|"
    r"client-?secret|private-?key|access-?key|secret|password|passwd|token)\Z"
)
_EXACT_SECRET_VALUE_KEYS = frozenset({
    "api_key", "apikey", "x_api_key", "password", "passwd", "pwd",
    "client_secret", "private_key", "access_key", "secret_key",
    "auth_token", "access_token", "refresh_token", "bearer_token",
    "session_token", "github_token", "gh_token", "authorization",
    "proxy_authorization",
})
_KEY_NORM_RE = re.compile(r"[^a-z0-9]+")


def redact_secret_text(text: str) -> str:
    """Scrub high-confidence secret/token values in-place without false positives on IDs, paths, or prose."""
    if not text:
        return text
    out = text
    if "PRIVATE KEY-----" in out:
        out = _PEM_PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", out)
        if "PRIVATE KEY-----" in out:
            out = _PEM_PRIVATE_KEY_UNCLOSED_RE.sub("[REDACTED_PRIVATE_KEY]", out)
    out = _AUTH_BEARER_HEADER_RE.sub(r"\1 [REDACTED]", out)
    out = _BEARER_TOKEN_RE.sub("Bearer [REDACTED]", out)
    out = _AUTH_OTHER_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = _API_KEY_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)
    out = _GITHUB_TOKEN_RE.sub("[REDACTED]", out)
    out = _VENDOR_SK_KEY_RE.sub("[REDACTED]", out)
    out = _AWS_ACCESS_KEY_RE.sub("[REDACTED]", out)
    if "://" in out and "@" in out:
        out = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", out)
    if "--" in out:
        out = _CLI_INLINE_SECRET_FLAG_RE.sub(r"\1\2\3[REDACTED]", out)
    return out


def _is_exact_secret_value_key(key: str) -> bool:
    norm = _KEY_NORM_RE.sub("_", key.lower()).strip("_")
    if not norm:
        return False
    return norm in _EXACT_SECRET_VALUE_KEYS or norm.endswith(("_api_key", "_auth_token", "_client_secret", "_private_key"))


def redact_secret_values(value: Any, *, redact_secret_keys: bool = True, _depth: int = 0) -> Any:
    """Recursively scrub high-confidence secret values across nested dicts, lists, CLI flags, and strings."""
    if _depth > 64:
        return value
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        for key, child in value.items():
            clean_key = redact_secret_text(key) if isinstance(key, str) else key
            if redact_secret_keys and isinstance(key, str) and _is_exact_secret_value_key(key) and isinstance(child, str) and child:
                out[clean_key] = "[REDACTED]"
            else:
                out[clean_key] = redact_secret_values(child, redact_secret_keys=redact_secret_keys, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        out_list: list[Any] = []
        redact_next = False
        for child in value:
            if redact_next and isinstance(child, str) and not child.startswith("--"):
                out_list.append("[REDACTED]")
                redact_next = False
                continue
            redact_next = isinstance(child, str) and bool(_CLI_SPLIT_SECRET_FLAG_RE.fullmatch(child))
            out_list.append(redact_secret_values(child, redact_secret_keys=redact_secret_keys, _depth=_depth + 1))
        return out_list
    if isinstance(value, str):
        return redact_secret_text(value)
    return value


def _bounded(value: Any, *, depth: int = 0) -> Any:
    if depth > 6:
        return "<truncated>"
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, child in list(value.items())[:200]:
            key_str = redact_secret_text(str(key))[:128]
            key_lower = key_str.lower()
            if (
                _CONTENT.fullmatch(key_str)
                or (key_lower in {"stdout", "stderr"} and not isinstance(child, Mapping))
                or (_SECRET.search(key_str) and not key_lower.endswith(("_tokens", "_token_count", "_sha256", "_id")))
            ):
                result[key_str] = "<redacted>"
            else:
                result[key_str] = _bounded(child, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        out_items: list[Any] = []
        redact_next = False
        for child in list(value)[:200]:
            if redact_next and isinstance(child, str) and not child.startswith("--"):
                out_items.append("[REDACTED]")
                redact_next = False
                continue
            redact_next = isinstance(child, str) and bool(_CLI_SPLIT_SECRET_FLAG_RE.fullmatch(child))
            out_items.append(_bounded(child, depth=depth + 1))
        return out_items
    if isinstance(value, str):
        if _SYNTHETIC_SECRET_MARKER_RE.fullmatch(value):
            return "<redacted>"
        return redact_secret_text(value)[:8192]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_secret_text(str(value))[:8192]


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


# The only records a lookup worker may hold back for a moment; see ``PipelineLog.hold_lookups``.
LOOKUP_EVENTS = frozenset({"RETRIEVAL_QUERY", "RETRIEVAL_SUBOP_COMPLETED"})


@dataclass(slots=True)
class _Entry:
    """One record waiting for its ``sequence``, with its line cut at the two places that depend on it."""

    record: dict[str, Any]
    parts: tuple[bytes, bytes, bytes] | None
    needs_fsync: bool

    def numbered(self, sequence: int) -> bytes:
        record = self.record
        event_type = record["event_type"]
        event_id = hashlib.sha256(f"{record['run_id']}:{sequence}:{event_type}".encode()).hexdigest()
        record["sequence"] = sequence
        record["event_id"] = event_id
        if self.parts is not None:
            before, middle, end = self.parts
            line = (before + b'"event_id":"' + event_id.encode("ascii") + b'"' + middle
                    + b'"schema":"appsec-review/telemetry-event/1","sequence":' + str(sequence).encode("ascii")
                    + b"," + end)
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
        return line


class PipelineLog:
    """One crash-recovering, process-safe JSONL stream for an application run.

    Every record is appended under the kernel lock and written through at once; the file is fsynced for
    error, failure and stop records and once at interpreter exit (``sync_all``), so a killed worker loses
    nothing and a machine crash loses at most the records since the last synced one.

    A lookup worker process asks for the one exception with ``hold_lookups``: its lookup records are kept
    for a moment and appended together under one lock. The lock is there because every process of the run
    takes its record's ``sequence`` from the same count. All other records are still written at once, after
    the lookups held before them.
    """

    def __init__(self, run_root: Path):
        self.path = Path(run_root) / "data" / "logs" / "pipeline.jsonl"
        self.lock_path = self.path.with_suffix(".lock")
        self._held: list[_Entry] | None = None
        self._held_since = 0.0

    def hold_lookups(self) -> None:
        """Keep lookup records until ``flush_lookups``. Only for a process with one thread."""
        self._held = []

    def flush_lookups(self, older_than_s: float = 0.0) -> int:
        """Append the held lookup records if the oldest is ``older_than_s`` old; return how many stay held."""
        if self._held and time.monotonic() - self._held_since >= older_than_s:
            self._append(self._held)
            self._held = []
        return len(self._held or ())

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
        """Append one record and return it. A held lookup record has no ``sequence`` or ``event_id`` yet."""
        norm_level = level.upper()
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
            "message": redact_secret_text(message) if message else event_type.replace("_", " ").lower(),
            "details": _bounded(dict(details or {})),
            "event_id": _EVENT_ID_SLOT,
        }
        template_bytes = (
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
        ).encode("utf-8")
        p_before_eid, sep_eid, p_after_eid = template_bytes.partition(_EID_NEEDLE)
        p_mid, sep_seq, p_end = p_after_eid.rpartition(_SEQ_NEEDLE)
        entry = _Entry(record, (p_before_eid, p_mid, p_end) if sep_eid and sep_seq else None,
                       _needs_sync(norm_level, event_type))
        held = self._held
        if held is None:
            self._append([entry])
        elif event_type in LOOKUP_EVENTS and not entry.needs_fsync:
            if len(template_bytes) + 80 > MAX_RECORD_BYTES:  # Its number and event id take that much more.
                raise ValueError("critical pipeline event exceeds the record bound")
            if not held:
                self._held_since = time.monotonic()
            held.append(entry)
        else:
            self._append([*held, entry])
            self._held = []
        return record

    def _append(self, entries: Sequence[_Entry]) -> None:
        """Number the entries and append them in one piece under the run's log lock."""
        from appsec_review.observability.spans import operation_phase

        self.path.parent.mkdir(parents=True, exist_ok=True)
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
                entries[0].record["details"]["log_recovery"] = {"incomplete_tail_bytes": recovered_bytes}
                entries[0].parts = None

            lines = [entry.numbered(sequence + place) for place, entry in enumerate(entries)]
            sequence += len(entries) - 1
            line = lines[-1]
            if fd is None:
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o666)
            view = memoryview(b"".join(lines))
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            coarse_ns = os.fstat(fd).st_mtime_ns
            fine_ns = time.time_ns()
            if fine_ns == coarse_ns:
                fine_ns += 1
            os.utime(fd, ns=(fine_ns, fine_ns))
            after = os.fstat(fd)
            if any(entry.needs_fsync for entry in entries):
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
    global _EVENT_LOG_LOCK, _PIPELINE_LOCKS_GUARD, _TOUCHED_LOCK
    _EVENT_LOG_LOCK = threading.Lock()
    _PIPELINE_LOCKS_GUARD = threading.Lock()
    _TOUCHED_LOCK = threading.Lock()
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
        scrubbed_fields = redact_secret_values(fields)
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **scrubbed_fields,
        }
        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        # The operation sampler thread appends progress beside job-thread events.
        with _EVENT_LOG_LOCK:
            with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(line)
                stream.flush()
        if self.pipeline:
            merged = {**self.base, **scrubbed_fields}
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
                details=scrubbed_fields,
            )
