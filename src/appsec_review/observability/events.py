from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import dataclass
from functools import lru_cache
import atexit
import copy
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from appsec_review.review.secret_redaction import redact_assignments_for_people
from appsec_review.storage import LockUnavailable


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


def _log_text(text: str) -> str:
    """Text for a log, which only people read: also without a short password after its name.

    ``redact_secret_text`` itself also cleans recorded model answers, which are found again by their bytes.
    """
    return redact_assignments_for_people(redact_secret_text(text))


def _log_values(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _log_values(child) for key, child in value.items()}
    if isinstance(value, list):
        return [_log_values(child) for child in value]
    return redact_assignments_for_people(value) if isinstance(value, str) else value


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
        return _log_text(value)[:8192]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _log_text(str(value))[:8192]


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
# Maps absolute pipeline.jsonl Path -> (st_dev, st_ino, st_size, st_mtime_ns, next_sequence, last_line)
_TAIL_CACHE: dict[Path, tuple[int, int, int, int, int, bytes]] = {}


_BINARY = getattr(os, "O_BINARY", 0)


class _Batch:
    """What one thread wants appended in one piece, and what became of it."""

    __slots__ = ("content", "settled", "error", "left", "wake")

    def __init__(self, content: Any):
        self.content = content
        self.settled = False
        self.error: Exception | None = None
        self.left = False
        self.wake = threading.Lock()
        self.wake.acquire()

    def settle(self, error: Exception | None = None) -> None:
        self.error = error
        self.settled = True


class _SharedAppend:
    """Lets the threads that append to one file share their appends.

    Each thread queues its batch. One of them, the leader, writes all that is queued while the others sleep.
    A group then costs the same few system calls as one batch. This matters because every system call gives
    up the interpreter lock, and a thread that wants it back waits milliseconds for each busy thread.

    A thread returns when its own batch is written or has failed. The leader leads one group only.
    """

    def __init__(self) -> None:
        self.guard = threading.Lock()  # Never held during a system call.
        self.waiting: list[_Batch] = []
        self.taken: list[_Batch] = []
        self.leader: _Batch | None = None

    def run(self, batch: _Batch, write_group: Callable[[], None]) -> None:
        try:
            with self.guard:
                self.waiting.append(batch)
                if self.leader is None:
                    self.leader = batch
            while not batch.settled and self.leader is not batch:
                batch.wake.acquire(timeout=1.0)
            if not batch.settled:
                write_group()
        finally:
            self._leave(batch)
        if batch.error is not None:
            raise batch.error

    def take(self) -> list[_Batch]:
        """Everything queued now, the leader's batch first."""
        with self.guard:
            self.taken, self.waiting = self.waiting, []
            return self.taken

    def wake_settled(self) -> None:
        settled = [batch for batch in self.taken if batch.settled]
        self.taken = [batch for batch in self.taken if not batch.settled]
        for batch in settled:
            if batch is not self.leader:
                batch.wake.release()

    def _leave(self, batch: _Batch) -> None:
        if self.leader is not batch:
            if batch.settled:
                return
            with self.guard:  # The wait was interrupted.
                if self.leader is not batch:
                    batch.left = True
                    if batch in self.waiting:
                        self.waiting.remove(batch)
                    return
        self.wake_settled()
        with self.guard:
            # After an error the rest of the group is written by the next leader.
            self.waiting = [item for item in (*self.taken, *self.waiting) if item is not batch and not item.left]
            self.taken = []
            self.leader = following = self.waiting[0] if self.waiting else None
        if following is not None:
            following.wake.release()


_SHARED_APPENDS_GUARD = threading.Lock()
_SHARED_APPENDS: dict[Path, _SharedAppend] = {}


def _shared_append(path: Path) -> _SharedAppend:
    key = path.absolute()
    with _SHARED_APPENDS_GUARD:
        found = _SHARED_APPENDS.get(key)
        if found is None:
            found = _SHARED_APPENDS[key] = _SharedAppend()
        return found


def _write_batches(fd: int, payloads: Sequence[tuple[_Batch, bytes]],
                   start: int | None = None) -> tuple[list[_Batch], BaseException | None]:
    """Append the payloads in one piece; return the batches that are whole in the file, and the error if any.

    The first batch that is not whole gets the error. ``start`` is the file's size, if no one else can append.
    """
    view = memoryview(b"".join(payload for _batch, payload in payloads))
    written = 0
    failure: BaseException | None = None
    try:
        while written < len(view):
            written += os.write(fd, view[written:])
    except BaseException as error:
        failure = error
        if start is not None:
            try:
                written = os.fstat(fd).st_size - start  # A signal can hide the last write's result.
            except OSError:
                pass
    whole: list[_Batch] = []
    end = 0
    for batch, payload in payloads:
        end += len(payload)
        if end > written:
            if isinstance(failure, Exception):
                batch.settle(failure)
            break
        whole.append(batch)
    return whole, failure


class _LogLock:
    """The kernel lock of ``FileLock`` on the same file, taken with as few system calls as possible."""

    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None

    def acquire(self, deadline: float) -> None:
        delay = 0.0001
        while True:
            try:
                self._try()
                return
            except (FileNotFoundError, NotADirectoryError):
                self.path.parent.mkdir(parents=True, exist_ok=True)
                failure = self._create()
                if failure is None:
                    continue
            except OSError as exc:
                failure = exc
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LockUnavailable(f"lock is already held: {self.path}") from failure
            time.sleep(min(delay, remaining))
            delay = min(delay * 2.0, 0.002)

    def _try(self) -> None:
        if self.fd is None:
            self.fd = os.open(self.path, os.O_RDWR | _BINARY)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(self.fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _create(self) -> OSError | None:
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | _BINARY, 0o666)
        except OSError as exc:
            return exc
        try:
            os.write(fd, b"\0")
        except OSError:  # On Windows another process may hold the lock on this byte already.
            pass
        finally:
            os.close(fd)
        return None

    def release(self) -> None:
        if self.fd is None:
            return
        fd, self.fd = self.fd, None
        try:
            # Closing alone keeps the lock if a process forked meanwhile has the same open file.
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(fd)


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

    Threads that write at the same time share one append (``_SharedAppend``): one lock, one write and at most
    one fsync for all of them. Each still returns only when its own record is written.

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
            "message": _log_text(message) if message else event_type.replace("_", " ").lower(),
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
        """Number the entries and append them in one piece, together with those of other waiting threads."""
        from appsec_review.observability.spans import operation_phase

        shared = _shared_append(self.path)
        # For the thread that writes the group the wait ends at the file lock; for the others when it is written.
        with operation_phase("telemetry.lock_wait") as waiting:
            # Only another process that holds the file is a fault: waiting for this process's threads is load.
            shared.run(_Batch(entries), lambda: self._write_group(shared, waiting, time.monotonic() + 30.0))

    def _write_group(self, shared: _SharedAppend, waiting: Any, deadline: float) -> None:
        lock = _LogLock(self.lock_path)
        fd: int | None = None
        try:
            lock.acquire(deadline)
            waiting.__exit__()
            try:
                fd = os.open(self.path, os.O_RDWR | os.O_APPEND | _BINARY)
            except FileNotFoundError:
                sequence, start, torn_bytes = 1, 0, 0
            else:
                sequence, start, torn_bytes = self._position(fd)
            if torn_bytes:
                os.ftruncate(fd, start)
                self._sync(fd)

            payloads: list[tuple[_Batch, bytes]] = []
            last_line = b""
            for batch in shared.take():
                entries: Sequence[_Entry] = batch.content
                try:
                    if torn_bytes:
                        entries[0].record["details"]["log_recovery"] = {"incomplete_tail_bytes": torn_bytes}
                        entries[0].parts = None
                    lines = [entry.numbered(sequence + place) for place, entry in enumerate(entries)]
                except Exception as error:
                    batch.settle(error)
                    continue
                torn_bytes = 0
                sequence += len(lines)
                last_line = lines[-1]
                payloads.append((batch, b"".join(lines)))
            if not payloads:
                return
            if fd is None:
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND | _BINARY, 0o666)
            whole, failure = _write_batches(fd, payloads, start)

            to_sync = [batch for batch in whole if any(entry.needs_fsync for entry in batch.content)]
            if len(to_sync) < len(whole):
                self._touch()
            for batch in whole:
                if batch not in to_sync:
                    batch.settle()
            shared.wake_settled()
            if to_sync:
                self._sync_batches(fd, to_sync)
                shared.wake_settled()
            if failure is None:
                self._remember_tail(fd, sequence, last_line[:-1])
            elif not isinstance(failure, Exception):
                raise failure
        finally:
            try:
                lock.release()
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def _position(self, fd: int) -> tuple[int, int, int]:
        """The next sequence, the size of the complete records and the size of a torn one after them."""
        stat = os.fstat(fd)
        cached = _TAIL_CACHE.get(self.path.absolute())
        if (
            cached is not None
            and stat.st_size > 0
            and (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns) == cached[:4]
            and _pread_bytes(fd, 1, stat.st_size - 1) == b"\n"
        ):
            if _tail_sequence(cached[5]) + 1 != cached[4]:
                raise ValueError("invalid pipeline log tail sequence")
            return cached[4], stat.st_size, 0
        return _append_position_fd(fd, stat.st_size)[:3]

    def _remember_tail(self, fd: int, next_sequence: int, last_line: bytes) -> None:
        """Let the next append skip reading the tail if the file is unchanged by then."""
        now_ns = time.time_ns()
        try:
            # The kernel's own time is too coarse to tell two changes apart.
            os.utime(fd if os.utime in os.supports_fd else self.path, ns=(now_ns, now_ns))
            stat = os.fstat(fd)
        except OSError:
            return  # The records are written; the next append reads the tail.
        _TAIL_CACHE[self.path.absolute()] = (
            stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, next_sequence, last_line)

    def _sync(self, fd: int) -> None:
        from appsec_review.observability.spans import operation_phase

        with operation_phase("telemetry.fsync"):
            os.fsync(fd)

    def _sync_batches(self, fd: int, batches: Sequence[_Batch]) -> None:
        try:
            self._sync(fd)
        except BaseException as error:
            self._touch()
            failure = error if isinstance(error, Exception) else OSError("the log sync was interrupted")
            for batch in batches:
                batch.settle(copy.copy(failure))  # Each thread raises its own.
            if failure is not error:
                raise
        else:
            for batch in batches:
                batch.settle()

    def _touch(self) -> None:
        with _TOUCHED_LOCK:
            _TOUCHED.add(self.path)

    def read(self, keep: Callable[[dict[str, Any]], bool] | None = None) -> tuple[list[dict[str, Any]], bool]:
        """The complete records, and whether a torn trailing line was left out.

        ``keep`` is shown every record; the ones it refuses aren't held in memory. About 90 % of the log of
        a large review are lookups, and a held record takes about six times its size in the file.
        """
        records = []
        stream = self.iterate()
        while True:
            try:
                record = next(stream)
            except StopIteration as end:
                return records, bool(end.value)
            if keep is None or keep(record):
                records.append(record)

    def iterate(self):
        """Yield the complete, sequence-valid records one at a time, never holding the log in memory.

        The run-wide log grows with every job (smoke-cpp run 2026-11-14-0003 reached 2.06 GB); a
        consumer that needs one fact about it must stream. A torn trailing line is ignored (the generator
        then returns ``True``); a malformed complete record or a sequence break is an error.
        """
        if not self.path.exists():
            return
        expected = 1
        offset = 0
        with self.path.open("rb") as stream:
            for line in stream:
                if not line.endswith(b"\n"):
                    return True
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


def _reset_after_fork() -> None:
    global _SHARED_APPENDS_GUARD, _TOUCHED_LOCK
    _SHARED_APPENDS_GUARD = threading.Lock()
    _TOUCHED_LOCK = threading.Lock()
    _SHARED_APPENDS.clear()
    _TAIL_CACHE.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


class EventLog:
    """Local attempt log which mirrors every event through the central run log."""

    def __init__(self, path: Path, pipeline: PipelineLog | None = None, base: Mapping[str, Any] | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.pipeline = pipeline
        self.base = dict(base or {})

    def write(self, event: str, **fields: Any) -> None:
        scrubbed_fields = _log_values(redact_secret_values(fields))
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **scrubbed_fields,
        }
        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        shared = _shared_append(self.path)
        shared.run(_Batch(line.encode("utf-8")), lambda: self._write_group(shared))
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

    def _write_group(self, shared: _SharedAppend) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _BINARY, 0o666)
        try:
            whole, failure = _write_batches(fd, [(batch, batch.content) for batch in shared.take()])
            for batch in whole:
                batch.settle()
            shared.wake_settled()
        finally:
            os.close(fd)
        if failure is not None and not isinstance(failure, Exception):
            raise failure
