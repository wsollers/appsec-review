"""Immutable, run-owned model recordings: a restarted attempt may use an answer already paid for.

APPSEC_REVIEW_MODEL_RECORDING selects what happens to the model calls of a job unit:

- empty: nothing is recorded or reused.
- `reuse`: every answer is recorded, and a request that is exactly identical to one of an earlier
  attempt of the same run, job and unit gets that answer instead of a provider call. Units that take
  work from a common queue may use each other's answers (`share_answers_with`). Files hold the
  answer and the request's hash: <run>/data/inference-recordings/<job>/<2 hex>/<key>.<ordinal>.json.
- `renew`: like `reuse`, but no answer of an earlier attempt is used, now or by any later attempt.
- `record`: like `reuse`, but each file also holds the full request, directly in the job folder,
  for a replay elsewhere. A repeated request keeps its answer, so a replay sees one conversation.
- `replay`: never calls a provider; reads APPSEC_REVIEW_MODEL_REPLAY_DIR and fails on any mismatch.

An answer that failed validation is reused only as a step of its conversation: the caller validates it
again, rejects it again and builds the repair request itself, which is then looked up like any other.
It is never accepted as a result. `<key>.<ordinal>.ended` next to the conversation's first invalid
answer says how the conversation ended: `valid`, or `failed` when no valid answer came, and then the
provider is asked again from that answer on. A missing or damaged mark means it was still open; its
recorded steps are reused and the next one is asked live, as it would have been without the stop.

A refusal, a timeout, a provider failure, an answer over a limit (`answer_rejected`), one at which the
code that used it failed (`answers_handled`), one that secret redaction changed, a damaged file, another run ID and a request whose rendered text differs always go
to the provider.

The key covers the whole request; only its `cell_id` may be replaced by the caller, with
`recorded(..., cell=...)`, when that also gives the place of the request among others. The rendered
text is compared on its own as well. So a request must not carry a path or an ID of its own attempt.

Outside `replay` recording never fails a model call: a fault is logged and counted, and the call goes
on. The one exception is a `renew` that cannot be written down, which stops the unit before it calls.

Documents are at most 16 MiB, with finite JSON of depth 64 and at most 200,000 values. Error messages
are at most 4 KiB, raw output 2 MiB and rejected output 128 KiB. Explicit causes (not suppressed
implicit contexts) have at most four levels; each error has at most eight 1-KiB notes. Unsupported or
oversized evidence is not recorded, never guessed or silently truncated. Only closed application
error types are reconstructed. V1 successes remain readable; V1 errors are explicitly rejected.

A reused or replayed answer keeps its historical usage but is marked as replay, not new billable
usage. Failed replay requests belong to the replaying run, not the immutable source.
"""

from __future__ import annotations

from bisect import insort
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
import hashlib
import itertools
import json
import logging
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import threading
from typing import Any
from uuid import uuid4

from appsec_review.observability.events import redact_secret_text, redact_secret_values

from .errors import (
    SCHEMA_FAILURE_CLASSES, CopilotRoutingError, ExecutionContractError, ExecutionLimit, FailureCategory, ModelCancelled,
    ModelOutputError, ModelTimeout, PromptLimitExceeded, ProviderError, failure_category, is_system_fault,
    shows_machine_fault,
)
from .cyber_filter import _ACTIVE_DISPATCH, is_json_embedded_cyber_refusal, render_wire_prompts
from .request import FixedTextRequest, Infer, ModelRequest, ModelResult, ReviewModelRequest
from .usage import Usage, token_count

MODE_ENVIRONMENT = "APPSEC_REVIEW_MODEL_RECORDING"
REPLAY_ENVIRONMENT = "APPSEC_REVIEW_MODEL_REPLAY_DIR"
RECORDINGS = Path("data") / "inference-recordings"
MODES = ("record", "reuse", "renew", "replay")
SCHEMA = "appsec-review/model-recording/3"
_PREVIOUS_SCHEMA = "appsec-review/model-recording/2"
_LEGACY_SCHEMA = "appsec-review/model-recording/1"
_ROOT_SCHEMA = "appsec-review/model-recording-root/3"
_PREVIOUS_ROOT_SCHEMA = "appsec-review/model-recording-root/2"
_ROOT_FILE = "recording-root.json"
_DOCUMENT_BYTES = 16 * 1024 * 1024
_RESPONSE_BYTES = 2 * 1024 * 1024
_REJECTED_BYTES = 131072
_MESSAGE_BYTES = 4096
_MAX_SEQUENCE = 10_000
_IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_CODE = re.compile(r"[a-z][a-z0-9_.-]{0,127}\Z")
_ATTEMPT = re.compile(r"attempt_([0-9]{1,9})\Z")
_RECORDING_NAME = re.compile(r"([0-9a-f]{64})\.([0-9]{4})\.(json|rejected|ended)\Z")
_UNRECORDED = "-"
_RENEWED = "renewed"
_REPORTED_FAULTS = 3


class ModelReplayMiss(ExecutionContractError):
    """A replay has no matching call; diagnostic failure never hides the miss."""

    def __init__(self, job_id: str, key: str, sequence: int, request: Mapping[str, Any]):
        super().__init__(f"no recorded model response for {job_id} request {key} (call {sequence}); "
                         "the replaying driver built a request the recording driver did not")
        self.job_id, self.key, self.sequence, self.request = job_id, key, sequence, request
        self.diagnostic_error: str | None = None


@dataclass
class _Shard:
    """The recordings of one key prefix as they were when this unit first asked for one of them."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    earlier: dict[str, list[tuple[int, Path]]] | None = None  # not used yet, oldest first
    rejected: set[Path] = field(default_factory=set)
    ended: set[Path] = field(default_factory=set)
    following: dict[str, int] = field(default_factory=dict)


@dataclass
class _Store:
    directory: Path
    origin: str
    reusable: bool
    first_attempt: int  # answers of attempts before this one were renewed
    flat: dict[str, list[str]]
    shards: dict[str, _Shard] = field(
        default_factory=lambda: {f"{prefix:02x}": _Shard() for prefix in range(256)})


@dataclass
class _Conversation:
    """A conversation that has met an invalid answer. Only its caller's thread changes it."""

    first: Path | None  # the recording of its first invalid answer; the end mark goes next to it
    invalid: str = _UNRECORDED  # `<key>.<ordinal>` of the latest one
    last: str = "invalid"  # what the latest call gave: "invalid", "answer" or "failure"
    decided: str | None = None
    marked: str | None = None


@dataclass
class _Scope:
    run_root: Path
    job_id: str
    literals: tuple[tuple[str, str], ...]
    run_id: str
    attempt_id: str
    unit_id: str
    events: Callable[..., None] | None
    peers: frozenset[str] = frozenset()
    counts: Counter = field(default_factory=Counter)
    replay_root: Path | None = None
    origins: dict[Path, str | None] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    store: _Store | None = None
    calls: Counter = field(default_factory=Counter)
    conversations: dict[str, _Conversation] = field(default_factory=dict)

    def count(self, name: str) -> int:
        with self.lock:
            self.calls[name] += 1
            return self.calls[name]

    def event(self, name: str, **fields: Any) -> None:
        if self.events is None:
            return
        try:
            self.events(name, unit_id=self.unit_id, **fields)
        except Exception:
            _LOG.warning("model recording event %s could not be written", name)

    def fault(self, name: str, error: BaseException) -> None:
        if self.count(name) <= _REPORTED_FAULTS:
            cause = error.__cause__ or error
            detail = f"{type(cause).__name__}: {getattr(cause, 'strerror', None) or error}"
            self.event("MODEL_RECORDING_FAULT", fault=name, reason=detail[:256])


_scope: ContextVar[_Scope | None] = ContextVar("model_recording_scope", default=None)
_active: list[_Scope] = []
_lock = threading.Lock()
_answer = threading.local()
_direct = itertools.count()
_LOG = logging.getLogger(__name__)


@contextmanager
def unit_scope(*, run_root: Path, job_id: str, repository_root: Path | None,
               target_root: Path | None, run_id: str | None = None, attempt_id: str = "-",
               unit_id: str = "-", events: Callable[..., None] | None = None) -> Iterator[None]:
    """The calls of one unit and of the pools it starts. Units may overlap in one process."""
    if not isinstance(job_id, str) or not _IDENTIFIER.fullmatch(job_id):
        raise ExecutionContractError("invalid model recording job identity")
    run_root = Path(run_root).resolve()
    literals = [(str(run_root), "<run>")]
    literals += [(str(Path(root).resolve()), placeholder) for root, placeholder in
                 ((target_root, "<target>"), (repository_root, "<repo>")) if root is not None]
    scope = _Scope(run_root, job_id, tuple(sorted(literals, key=lambda item: -len(item[0]))),
                   run_id or run_root.name, attempt_id, unit_id, events)
    mode = os.environ.get(MODE_ENVIRONMENT, "")
    if mode == "renew":
        _renew(scope)
    token = _scope.set(scope)
    with _lock:
        _active.append(scope)
    stopped = False
    try:
        with answers_handled():
            yield
    except BaseException as error:
        stopped = not isinstance(error, Exception) or failure_category(error) is FailureCategory.CANCELLED
        raise
    finally:
        _scope.reset(token)
        with _lock:
            _active[:] = [item for item in _active if item is not scope]
        for name in () if stopped else list(scope.conversations):
            _settle(scope, name)
        if scope.calls:
            scope.event("MODEL_RECORDING_SUMMARY", mode=mode, **{name: scope.calls[name] for name in (
                "live", "reused", "recorded", "not_recorded", "invalid", "rejected", "damaged",
                "conversations_asked_again")})


def _current() -> _Scope | None:
    """The unit of this call. A thread without a context can belong only to a unit that runs alone."""
    scope = _scope.get()
    if scope is None:
        with _lock:
            scope = _active[0] if len(_active) == 1 else None
    return scope


def share_answers_with(unit_ids: Iterable[str]) -> None:
    """The current unit may also use answers that these units of its own job recorded.

    For units that take work from a common queue: which of them asks a question is chance, so a
    restarted attempt would otherwise find only the answers of the unit that happens to lead again.
    """
    scope = _scope.get()
    if scope is not None:
        scope.peers = frozenset(unit_ids)


def answer_rejected(reason: str = "invalid") -> None:
    """The caller of the last answer in this thread found it unusable.

    `invalid` failed validation and stays a step of its conversation. `refused` is a refusal, `limit`
    broke a cap or deadline and at `unusable` the code failed that used the answer: no later attempt may
    use those.
    """
    last = getattr(_answer, "last", None)
    if last is None:
        return
    _answer.last = None
    scope, path, name = last
    if reason == "invalid":
        _invalid(scope, name, path)
        return
    scope.count("rejected")
    if name in scope.conversations:
        scope.conversations[name].last = "failure"
    if path is not None:
        try:
            _publish_bytes(path.with_suffix(".rejected"), f"{reason}\n".encode())
        except Exception as error:
            if not isinstance(error.__cause__, FileExistsError):
                scope.fault("not_marked", error)


_MISTAKES = (TypeError, ValueError, LookupError, AttributeError, ArithmeticError, RuntimeError, AssertionError)


@contextmanager
def answers_handled() -> Iterator[None]:
    """The caller uses answers of this thread here. If a mistake of the code ends that, the last answer is not used again.

    Otherwise every restart would meet the same error with the same answer. A fault of the machine says nothing about
    the answer.
    """
    _answer.last = None
    try:
        yield
    except Exception as error:
        if not getattr(error, "answer_was_rejected", False) and _is_mistake(error):
            answer_rejected("unusable")
            error.answer_was_rejected = True  # type: ignore[attr-defined]  # callers above keep their own answers
        raise


def _is_mistake(error: Exception) -> bool:
    from appsec_review.review.lead_first_check import VettingStoppedError
    from appsec_review.review.provider_outage import ProviderOutageError
    from appsec_review.runtime.oom_guard import JobStoppedByFaultError

    # These stop a whole step, often in every thread at once, and none of them is about the last answer of a thread.
    if isinstance(error, (JobStoppedByFaultError, ProviderOutageError, VettingStoppedError)):
        return False
    return isinstance(error, _MISTAKES) and is_system_fault(error) and not shows_machine_fault(error)


def conversation_started() -> None:
    """A new conversation starts in this thread; nothing it reports may reach back to the one before."""
    current = getattr(_answer, "conversation", None)
    if current is not None:
        _settle(*current)
    _answer.last = _answer.conversation = None


def conversation_ended(valid: bool | None, cell_id: str = "") -> None:
    """The conversation of this thread's last call, or of `cell_id`, is over; the last report counts.

    None means that the run stopped in the middle of it.
    """
    current = getattr(_answer, "conversation", None)
    if current is None:
        return
    scope, name = current
    state = scope.conversations.get(f"cell:{cell_id}" if cell_id else name)
    if state is not None:
        # After a failed call there is nothing to mark: that call is asked again anyway.
        failed = valid is False and state.last == "invalid"
        _decide(scope, state, "valid" if valid else "failed" if failed else "open")


def _invalid(scope: _Scope, name: str, path: Path | None) -> None:
    scope.count("invalid")
    state = scope.conversations.setdefault(name, _Conversation(path))
    state.invalid = path.stem if path is not None else _UNRECORDED
    state.last, state.decided = "invalid", None


def _settle(scope: _Scope, name: str) -> None:
    """Decide a conversation whose caller did not report its end by what its last call gave."""
    state = scope.conversations.get(name)
    if state is not None and state.decided is None and state.last != "failure":
        _decide(scope, state, "failed" if state.last == "invalid" else "valid")


def _decide(scope: _Scope, state: _Conversation, end: str) -> None:
    state.decided = end
    if state.first is None or end in ("open", state.marked):
        return
    try:
        _publish_bytes(state.first.with_suffix(".ended"), _end_mark(state.first, end), replace=True)
        state.marked = end
    except Exception as error:
        scope.fault("not_marked", error)


def _end_mark(path: Path, end: str) -> bytes:
    return f"{end} {path.stem}\n".encode()


def _has_failed(path: Path) -> bool:
    try:
        with path.with_suffix(".ended").open("rb") as handle:
            return handle.read(256) == _end_mark(path, "failed")
    except OSError:
        return False


def _masked(value: Any, literals: tuple[tuple[str, str], ...]) -> Any:
    if isinstance(value, Mapping):
        return {_masked(key, literals): _masked(child, literals) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_masked(child, literals) for child in value]
    if isinstance(value, str):
        for source, placeholder in literals:
            value = value.replace(source, placeholder)
    return value


def _text(value: Any, limit: int, *, optional: bool = False) -> None:
    if optional and value is None:
        return
    if type(value) is not str or len(value.encode("utf-8")) > limit:
        raise ExecutionContractError("model recording has invalid or oversized text")


def _json_tree(value: Any) -> None:
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if count > 200_000 or depth > 64:
            raise ExecutionContractError("model recording exceeds JSON structure bounds")
        if type(item) is dict:
            for key, child in item.items():
                _text(key, _RESPONSE_BYTES)
                pending.append((child, depth + 1))
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            _text(item, _RESPONSE_BYTES)
        elif item is None or type(item) is bool:
            pass
        elif type(item) is int:
            # Signed 64-bit below, unsigned 64-bit above: debug-symbol addresses are unsigned 64-bit
            # (`appsec_review.debug_symbols.contract`) and the review tool catalog declares that bound.
            if not -(2 ** 63) <= item < 2 ** 64:
                raise ExecutionContractError("model recording integer exceeds its bound")
        elif type(item) is float and math.isfinite(item):
            pass
        else:
            raise ExecutionContractError("model recording requires finite JSON values")


def _encoded(value: Any, *, ordered: bool = False) -> bytes:
    _json_tree(value)
    raw = json.dumps(value, sort_keys=not ordered, separators=(",", ":"), ensure_ascii=False,
                     allow_nan=False).encode("utf-8")
    if len(raw) + 1 > _DOCUMENT_BYTES:
        raise ExecutionContractError("model recording exceeds its document bound")
    return raw


def _identified(request: ModelRequest | ReviewModelRequest, literals: tuple[tuple[str, str], ...],
                cell: str | None = None) -> tuple[str, dict[str, Any]]:
    if type(request) not in (ModelRequest, FixedTextRequest, ReviewModelRequest):
        raise ExecutionContractError("unsupported model recording request")
    content = asdict(request)
    if cell is not None and isinstance(request, ReviewModelRequest):
        content["cell_id"] = cell
    masked = {"type": type(request).__name__, **_masked(content, literals)}
    return hashlib.sha256(_encoded(masked)).hexdigest(), masked


def _redacted(masked: dict[str, Any]) -> dict[str, Any]:
    redacted = redact_secret_values(masked)
    _encoded(redacted)
    return redacted


def request_key(request: ModelRequest | ReviewModelRequest, literals: tuple[tuple[str, str], ...] = (),
                cell: str | None = None) -> tuple[str, dict[str, Any]]:
    key, masked = _identified(request, literals, cell)
    return key, _redacted(masked)


def _wire_sha256(request: ModelRequest | ReviewModelRequest) -> str | None:
    """The text the provider gets. The code that renders it may change between two attempts."""
    from .untrusted_boundary import sanitize_transport_request
    from .wire_codec import encode_request_for_wire

    try:
        # The steps of the providers, in their order: only the Copilot provider compacts a request first.
        if request.provider not in ("anthropic-api", "claude-cli"):
            request, _ = encode_request_for_wire(request)
        request, _ = sanitize_transport_request(request)
        text = "\0".join(part or "" for part in render_wire_prompts(request))
    except Exception:
        return None
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _sealed(document: Mapping[str, Any]) -> dict[str, Any]:
    return {**document, "document_sha256": hashlib.sha256(_encoded(dict(document))).hexdigest()}


def _seal_holds(document: Mapping[str, Any]) -> bool:
    content = {name: value for name, value in document.items() if name != "document_sha256"}
    return document.get("document_sha256") == hashlib.sha256(_encoded(content)).hexdigest()


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ExecutionContractError("model recording contains duplicate JSON keys")
        result[key] = value
    return result


def _read(path: Path) -> dict[str, Any]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > _DOCUMENT_BYTES:
                raise ExecutionContractError("model recording is not a bounded regular file")
            raw = handle.read(_DOCUMENT_BYTES + 1)
        if len(raw) > _DOCUMENT_BYTES:
            raise ExecutionContractError("model recording exceeds its document bound")
        document = json.loads(raw, object_pairs_hook=_object)
        _json_tree(document)
        if type(document) is not dict:
            raise ExecutionContractError("model recording must be a JSON object")
        return document
    except FileNotFoundError:
        raise
    except (OSError, ValueError, UnicodeError, RecursionError) as error:
        raise ExecutionContractError("model recording is unreadable or malformed") from error


def _directory(root: Path, job_id: str) -> Path:
    path = root / job_id
    if path.is_symlink() or root.is_symlink():
        raise ExecutionContractError("model recording directory cannot be a symlink")
    return path


def _run_recordings(scope: _Scope) -> Path:
    root = scope.run_root / RECORDINGS
    if root.parent.is_symlink() or root.is_symlink():
        raise ExecutionContractError("model recording root escapes run-owned directories")
    return root


def _sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _private_opener(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def _publish_bytes(path: Path, raw: bytes, *, replace: bool = False) -> None:
    """Publish complete bytes, by default with a no-replace link; never expose a partial file.

    Answers quote target source, so only the owner may read the files and the new folders.
    """
    missing = [folder for folder in (path.parent, *path.parent.parents) if not folder.is_dir()]
    for folder in reversed(missing):
        folder.mkdir(mode=0o700, exist_ok=True)
        _sync_directory(folder.parent)
    staging = path.with_name(f".{path.name}.{uuid4().hex}.pending")
    created = False
    try:
        with open(staging, "xb", opener=_private_opener) as handle:
            created = True
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        (os.replace if replace else os.link)(staging, path)
        _sync_directory(path.parent)
    except FileExistsError as error:
        raise ExecutionContractError("stale or competing model recording already exists") from error
    except OSError as error:
        raise ExecutionContractError("model recording publication failed") from error
    finally:
        if created:
            staging.unlink(missing_ok=True)


def _publish(path: Path, document: Mapping[str, Any]) -> None:
    _publish_bytes(path, _encoded(document, ordered=True) + b"\n")


def _root_identity(root: Path, *, create_for: str | None) -> dict[str, Any] | None:
    path = root / _ROOT_FILE
    try:
        document = _read(path)
    except FileNotFoundError:
        if create_for is None:
            return None
        document = {"schema": _ROOT_SCHEMA, "recording_id": uuid4().hex, "run_id": create_for}
        try:
            _publish(path, document)
        except ExecutionContractError as error:
            # A concurrent unit may have won root publication; validate its complete identity.
            if not isinstance(error.__cause__, FileExistsError):
                raise
            document = _read(path)
    fields = {_ROOT_SCHEMA: {"schema", "recording_id", "run_id"},
              _PREVIOUS_ROOT_SCHEMA: {"schema", "recording_id"}}.get(str(document.get("schema")))
    if (set(document) != fields or type(document["recording_id"]) is not str
            or not re.fullmatch(r"[0-9a-f]{32}", document["recording_id"])
            or type(document.get("run_id", "")) is not str):
        raise ExecutionContractError("invalid model recording root identity")
    return document


def _attempt_number(attempt_id: Any) -> int:
    found = _ATTEMPT.fullmatch(attempt_id) if isinstance(attempt_id, str) else None
    return int(found[1]) if found else 0


def _renew(scope: _Scope) -> None:
    """Write down that no answer of an earlier attempt of this job may be used again."""
    directory = _directory(_run_recordings(scope), scope.job_id)
    if not directory.exists():
        return
    if not _attempt_number(scope.attempt_id):
        raise ExecutionContractError("model recordings can be renewed only by a numbered attempt")
    try:
        _publish_bytes(directory / _RENEWED / scope.attempt_id, b"renewed\n")
    except ExecutionContractError as error:
        if not isinstance(error.__cause__, FileExistsError):
            raise


def _listed(directory: Path) -> list[str]:
    try:
        return os.listdir(directory)
    except FileNotFoundError:
        return []


def _open_store(scope: _Scope) -> _Store:
    root = _run_recordings(scope)
    identity = _root_identity(root, create_for=scope.run_id)
    assert identity is not None
    directory = _directory(root, scope.job_id)
    flat: dict[str, list[str]] = {}
    for name in _listed(directory):
        if _RECORDING_NAME.fullmatch(name):
            flat.setdefault(name[:2], []).append(name)
    first = max((_attempt_number(name) for name in _listed(directory / _RENEWED)), default=0)
    reusable = identity.get("run_id") == scope.run_id
    if not reusable:
        scope.event("MODEL_RECORDING_REUSE_REFUSED", reason="the recordings belong to another run",
                    recorded_run_id=identity.get("run_id"))
    return _Store(directory, identity["recording_id"], reusable, first, flat)


def _store(scope: _Scope) -> _Store:
    with scope.lock:
        if scope.store is None:
            scope.store = _open_store(scope)
        return scope.store


def _open_shard(store: _Store, prefix: str) -> _Shard:
    """The shard with its listing; the caller holds its lock."""
    shard = store.shards[prefix]
    if shard.earlier is None:
        earlier: dict[str, list[tuple[int, Path]]] = {}
        folders = [(store.directory, store.flat.pop(prefix, [])),
                   (store.directory / prefix, _listed(store.directory / prefix))]
        for folder, names in folders:
            for name in names:
                found = _RECORDING_NAME.fullmatch(name)
                if found is None:
                    continue
                key, sequence = found[1], int(found[2])
                shard.following[key] = max(shard.following.get(key, 0), sequence + 1)
                if found[3] == "json":
                    earlier.setdefault(key, []).append((sequence, folder / name))
                else:
                    marked = shard.rejected if found[3] == "rejected" else shard.ended
                    marked.add((folder / name).with_suffix(".json"))
        for entries in earlier.values():
            entries.sort()
        shard.earlier = earlier
    return shard


def _conversation(request: ModelRequest | ReviewModelRequest) -> str:
    """Whose step this call is. Without any ID, a request that repairs nothing starts a new one."""
    if cell_id := getattr(request, "cell_id", ""):
        return f"cell:{cell_id}"
    dispatch = _ACTIVE_DISPATCH.get()
    if dispatch is not None:
        return f"execution:{dispatch.execution_id}"
    if not _is_repair(request) or not hasattr(_answer, "direct"):
        _answer.direct = next(_direct)
    return f"direct:{_answer.direct}"


def _is_repair(request: ModelRequest | ReviewModelRequest) -> bool:
    rejected = request.rejected_output if isinstance(request, ReviewModelRequest) else request.prior_response
    return bool(request.repair_errors) or rejected is not None or request.remediation_attempt > 0


def _next_step(scope: _Scope, name: str, request: ModelRequest | ReviewModelRequest) -> str | None:
    """Start the next call of a conversation; returns the invalid answer that it follows, if any."""
    before = getattr(_answer, "conversation", None)
    if before is not None and before[0] is scope and before[1] != name:
        _settle(*before)
    _answer.conversation = (scope, name)
    state = scope.conversations.get(name)
    if state is None:
        return None
    if state.decided == "failed" and not name.startswith("cell:") and not _is_repair(request):
        del scope.conversations[name]  # the same `Execution` goes on to its next question
        return None
    state.last, state.decided = "failure", None
    return state.invalid


def _refused(outcome: ModelResult | ModelOutputError) -> bool:
    if isinstance(outcome, ModelResult):
        return is_json_embedded_cyber_refusal(outcome.proposal)
    from .response_remediation import classify_soft_cyber_refusal
    return ("refusal" in (getattr(outcome, "failure_class", None), getattr(outcome, "stop_reason", None))
            or classify_soft_cyber_refusal(outcome) is not None)


def _came_in(scope: _Scope, name: str, outcome: ModelResult | BaseException, path: Path | None) -> None:
    """Note what a call gave; `path` is its recording. The caller may still reject an answer."""
    if not isinstance(outcome, (ModelResult, ModelOutputError)):
        return
    try:
        refused = _refused(outcome)
    except Exception as error:
        scope.fault("not_marked", error)
        return
    if not refused and path is not None and (noted := getattr(_answer, "noted", None)) is not None:
        noted.answers.append((scope, path, name))
    if refused:
        scope.count("rejected")
    elif isinstance(outcome, ModelOutputError):
        _invalid(scope, name, path)
    else:
        _answer.last = (scope, path, name)
        if name in scope.conversations:
            scope.conversations[name].last = "answer"


def _usable(scope: _Scope, store: _Store, shard: _Shard, path: Path, key: str,
            sequence: int) -> dict[str, Any] | None:
    """The recording if this attempt may use it at some point of a conversation; a damaged one raises."""
    document = _read(path)
    if document.get("schema") != SCHEMA:
        return None
    if not _seal_holds(document):
        raise ExecutionContractError("model recording was changed after publication")
    if (document["run_id"], document["job_id"], document["key"], document["sequence"],
            document["origin"]) != (scope.run_id, scope.job_id, key, sequence, store.origin):
        return None
    if document["unit_id"] != scope.unit_id and document["unit_id"] not in scope.peers:
        return None
    if (_attempt_number(document["attempt_id"]) < store.first_attempt or path in shard.rejected
            or document["redacted"]):
        return None
    return document


def _outcome(document: Mapping[str, Any]) -> ModelResult | ModelOutputError | None:
    """The answer to use again, or the error that stands for an answer without a readable reply."""
    outcome: ModelResult | ModelOutputError
    if "error" in document:
        error = _recorded_error(document["error"])
        if not isinstance(error, ModelOutputError):
            return None
        error.usage_source = "replay"
        outcome = error
    else:
        outcome = _as_replay(_result(document["result"]))
    return None if _refused(outcome) else outcome


def _earlier_outcome(scope: _Scope, store: _Store, key: str, wire: str | None,
                     after: str | None) -> tuple[ModelResult | ModelOutputError, Path] | None:
    """What an earlier call gave for this request at the same point of its conversation; used once."""
    failed = False
    with store.shards[key[:2]].lock:
        shard = _open_shard(store, key[:2])
        assert shard.earlier is not None
        usable = store.reusable and wire is not None and after != _UNRECORDED
        entries = shard.earlier.get(key, []) if usable else []
        position = 0
        while position < len(entries):
            sequence, path = entries[position]
            outcome = None
            try:
                document = _usable(scope, store, shard, path, key, sequence)
                if document is not None and document["after"] != after:
                    position += 1
                    continue
                if document is not None and document["wire_sha256"] == wire:
                    outcome = _outcome(document)
            except (OSError, ExecutionContractError, KeyError, TypeError) as error:
                scope.fault("damaged", error)
            del entries[position]
            if outcome is None:
                continue
            if path in shard.ended and _has_failed(path):
                failed = True
                continue
            return outcome, path
    if failed:
        scope.count("conversations_asked_again")
    return None


def _reserve(store: _Store, key: str) -> int:
    """The ordinal of this call. Taken at dispatch, so a replay sees identical requests in that order."""
    shard = store.shards[key[:2]]
    with shard.lock:
        _open_shard(store, key[:2])
        sequence = shard.following.get(key, 0)
        if sequence >= _MAX_SEQUENCE:
            raise ExecutionContractError("model recording sequence space exhausted")
        shard.following[key] = sequence + 1
        return sequence


def _admit(scope: _Scope, key: str) -> tuple[Path, int, str | None]:
    """The next recording of this request in an explicit replay; every mismatch fails closed."""
    with _lock:
        source = os.environ.get(REPLAY_ENVIRONMENT)
        if not source:
            raise ExecutionContractError(f"{MODE_ENVIRONMENT}=replay requires {REPLAY_ENVIRONMENT}")
        root = Path(source).resolve()
        if scope.replay_root is not None and scope.replay_root != root:
            raise ExecutionContractError("model replay source changed during a unit invocation")
        scope.replay_root = root
        identity = _root_identity(root, create_for=None)
        origin = identity["recording_id"] if identity is not None else None
        if root in scope.origins and scope.origins[root] != origin:
            raise ExecutionContractError("model recording root identity changed during invocation")
        scope.origins[root] = origin
        directory = _directory(root, scope.job_id)
        if (directory / _RENEWED).exists():
            raise ExecutionContractError("recordings with renewed answers hold more than one conversation")
        sequence = scope.counts[(root, key)]
        if sequence >= _MAX_SEQUENCE:
            raise ExecutionContractError("model recording sequence space exhausted")
        scope.counts[(root, key)] += 1
        path = directory / f"{key}.{sequence:04d}.json"
        compact = directory / key[:2] / path.name
        return (compact if not os.path.lexists(path) and os.path.lexists(compact) else path), sequence, origin


def _error_envelope(error: BaseException, *, depth: int = 0) -> dict[str, Any]:
    if depth > 3:
        raise ExecutionContractError("model recording error cause chain exceeds its bound")
    category = failure_category(error)
    raw_message = ("model transport timed out" if isinstance(error, subprocess.TimeoutExpired)
                   else str(error))
    preserve_exact_code_msg = (
        category is FailureCategory.BUDGET
        or (category is FailureCategory.CONTRACT and isinstance(error, CopilotRoutingError))
    )
    message = raw_message if preserve_exact_code_msg else redact_secret_text(raw_message)
    value: dict[str, Any] = {"category": category.value, "message": message}
    if category is FailureCategory.TIMEOUT:
        value["code"] = error.code if isinstance(error, ModelTimeout) else "provider_timeout"
    elif category is FailureCategory.CANCELLED:
        value["code"] = "model_cancelled"
    elif category is FailureCategory.PROVIDER:
        value.update(code=error.code, retryable=error.retryable)
    elif category is FailureCategory.SCHEMA:
        # What the success path keeps (T-5022): the bounded reply, the provider's stop reason and
        # usage, the closed failure class and whether the transport clipped the reply.
        raw_resp = redact_secret_text(error.raw_response) if isinstance(error.raw_response, str) else error.raw_response
        rej_out = (
            redact_secret_text(error.rejected_output)
            if isinstance(error.rejected_output, str)
            else error.rejected_output
        )
        value.update(raw_response=raw_resp, rejected_output=rej_out,
                     failure_class=getattr(error, "failure_class", None),
                     stop_reason=getattr(error, "stop_reason", None),
                     usage=getattr(error, "usage", None),
                     raw_response_truncated=bool(getattr(error, "raw_response_truncated", False)))
    elif category is FailureCategory.BUDGET:
        value["code"] = error.code
        if isinstance(error, PromptLimitExceeded):
            value.update(tokens=error.tokens, cap=error.cap)
    else:
        value.update(code="application_contract_failure", exception_type=type(error).__name__)
    raw_notes = getattr(error, "__notes__", [])
    value["notes"] = (
        [redact_secret_text(note) if isinstance(note, str) else note for note in raw_notes]
        if isinstance(raw_notes, list)
        else raw_notes
    )
    value["cause"] = (_error_envelope(error.__cause__, depth=depth + 1)
                      if error.__cause__ is not None else None)
    _recorded_error(value)  # Validate before publishing any evidence.
    return value


def _recorded_error(error: Any, *, depth: int = 0) -> BaseException:
    if (depth > 3 or type(error) is not dict or not {"notes", "cause"} <= set(error)
            or type(error["notes"]) is not list or len(error["notes"]) > 8):
        raise ExecutionContractError("invalid or oversized model recording error evidence")
    result = _primary_error({key: value for key, value in error.items() if key not in {"notes", "cause"}})
    for note in error["notes"]:
        _text(note, 1024)
        result.add_note(note)
    if error["cause"] is not None:
        result.__cause__ = _recorded_error(error["cause"], depth=depth + 1)
    return result


def _primary_error(error: Any) -> BaseException:
    if type(error) is not dict:
        raise ExecutionContractError("invalid model recording error envelope")
    category = error.get("category")
    fields = {
        "timeout": {"code"}, "cancelled": {"code"}, "provider": {"code", "retryable"},
        "schema": {"raw_response", "rejected_output"}, "budget": {"code"},
        "contract": {"code", "exception_type"},
    }
    # Schema envelopes written before T-5022 lack the diagnostic fields; they stay readable.
    optional = {"schema": _SCHEMA_DIAGNOSTICS, "budget": {"tokens", "cap"}}
    if type(category) is not str or category not in fields:
        raise ExecutionContractError("unsupported model recording error semantics")
    present = set(error) - {"category", "message"}
    if not fields[category] <= present or present - fields[category] - optional.get(category, set()):
        raise ExecutionContractError("unsupported model recording error semantics")
    _text(error["message"], _MESSAGE_BYTES)
    message = error["message"]
    if "code" in error:
        if type(error["code"]) is not str or not _CODE.fullmatch(error["code"]):
            raise ExecutionContractError("invalid model recording error code")
    if category == "timeout":
        return ModelTimeout(message, code=error["code"])
    if category == "cancelled":
        if error["code"] != "model_cancelled":
            raise ExecutionContractError("unsupported recorded cancellation")
        return ModelCancelled(message)
    if category == "provider":
        if type(error["retryable"]) is not bool:
            raise ExecutionContractError("invalid recorded provider retryability")
        return ProviderError(message, retryable=error["retryable"], code=error["code"])
    if category == "schema":
        _text(error["raw_response"], _RESPONSE_BYTES, optional=True)
        _text(error["rejected_output"], _REJECTED_BYTES, optional=True)
        return ModelOutputError(message, raw_response=error["raw_response"],
                                rejected_output=error["rejected_output"], **_schema_diagnostics(error))
    if category == "budget":
        if message != error["code"]:
            raise ExecutionContractError("inconsistent recorded execution limit")
        if "tokens" in error or "cap" in error:
            tokens, cap = token_count(error.get("tokens")), token_count(error.get("cap"))
            if tokens is None or cap is None or error["code"] != "model_token_cap":
                raise ExecutionContractError("invalid recorded prompt limit")
            return PromptLimitExceeded(tokens=tokens, cap=cap)
        return ExecutionLimit(error["code"])
    _text(error["exception_type"], 128)
    if error["code"] != "application_contract_failure":
        raise ExecutionContractError("unsupported recorded contract error")
    if error["exception_type"] == "CopilotRoutingError":
        # The contract envelope stores only the rejection code, not a fresh provider observation.
        try:
            return CopilotRoutingError(message)
        except ValueError as exc:
            raise ExecutionContractError("invalid recorded Copilot routing failure") from exc
    return ExecutionContractError(f"recorded {error['exception_type']}: {message}")


_SCHEMA_DIAGNOSTICS = frozenset({"failure_class", "stop_reason", "usage", "raw_response_truncated"})
_USAGE_FIELDS = frozenset({"input_tokens", "output_tokens", "cache_tokens"})


def _schema_diagnostics(error: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the closed diagnostic fields of a schema failure; absent fields are unknown."""
    failure_class = error.get("failure_class")
    if failure_class is not None and (type(failure_class) is not str
                                      or failure_class not in SCHEMA_FAILURE_CLASSES):
        raise ExecutionContractError("unsupported recorded model output failure class")
    stop_reason = error.get("stop_reason")
    _text(stop_reason, 256, optional=True)
    usage = error.get("usage")
    optional_usage = {"cache_write_tokens", "peak_input_tokens", "peak_output_tokens"}
    if usage is not None and (
        type(usage) is not dict
        or not (_USAGE_FIELDS <= set(usage) <= (_USAGE_FIELDS | optional_usage))
        or any(value is not None and token_count(value) is None for value in usage.values())
    ):
        raise ExecutionContractError("invalid recorded failure usage")
    truncated = error.get("raw_response_truncated", False)
    if type(truncated) is not bool:
        raise ExecutionContractError("invalid recorded reply truncation flag")
    return {"failure_class": failure_class, "stop_reason": stop_reason,
            "usage": dict(usage) if usage is not None else None, "raw_response_truncated": truncated}


def _result(value: Any, *, legacy: bool = False) -> ModelResult:
    from .usage import attach_peak_tokens

    required = {"proposal", "input_tokens", "output_tokens", "cache_tokens", "raw_response",
                "served_model", "served_provider"}
    metadata = {"usage_source", "usage_unavailable_reason"}
    optional = {
        "cache_write_tokens",
        "client_reused",
        "client_cold_start_ms",
        "peak_input_tokens",
        "peak_output_tokens",
        "model_limits",
        "model_answer",
        "refusal_fallback",
    }
    if type(value) is not dict or not required <= set(value) or set(value) - required - metadata - optional:
        raise ExecutionContractError("invalid model recording result fields")
    if not legacy and not metadata <= set(value):
        raise ExecutionContractError("incomplete model recording result")
    if type(value["proposal"]) is not dict:
        raise ExecutionContractError("model recording proposal must be an object")
    if not legacy:
        for name in ("input_tokens", "output_tokens", "cache_tokens"):
            if value[name] is not None and token_count(value[name]) is None:
                raise ExecutionContractError("invalid recorded usage")
    for name in ("cache_write_tokens", "client_cold_start_ms", "peak_input_tokens", "peak_output_tokens"):
        if value.get(name) is not None and token_count(value[name]) is None:
            raise ExecutionContractError("invalid recorded usage or connection duration")
    if value.get("client_reused") is not None and type(value["client_reused"]) is not bool:
        raise ExecutionContractError("invalid recorded client reuse")
    for name in ("model_limits", "model_answer", "refusal_fallback"):
        if value.get(name) is not None and type(value[name]) is not dict:
            raise ExecutionContractError("invalid recorded " + name.replace("_", " "))
    _text(value["raw_response"], _RESPONSE_BYTES, optional=True)
    for name in ("served_model", "served_provider"):
        _text(value[name], 256, optional=True)
    _text(value.get("usage_unavailable_reason"), 256, optional=True)
    if value.get("usage_source", "provider") not in ("provider", "replay"):
        raise ExecutionContractError("invalid recorded usage source")
    peak_output_tokens = value.get("peak_output_tokens")
    model_fields = {k: v for k, v in value.items() if k != "peak_output_tokens"}
    result = ModelResult(**model_fields)
    if peak_output_tokens is not None:
        result = attach_peak_tokens(
            result,
            peak_input_tokens=result.peak_input_tokens,
            peak_output_tokens=peak_output_tokens,
        )
    return Usage.from_result(result).normalize(result)


def _record(scope: _Scope, store: _Store, key: str, sequence: int, wire: str | None, after: str | None,
            masked: Mapping[str, Any] | None, *, result: ModelResult | None = None,
            error: BaseException | None = None) -> Path:
    """Publish one outcome; `masked` is the full request, or None for a compact recording."""
    document = {"schema": SCHEMA, "run_id": scope.run_id, "job_id": scope.job_id, "unit_id": scope.unit_id,
                "attempt_id": scope.attempt_id, "key": key, "sequence": 0, "origin": store.origin,
                "wire_sha256": wire, "after": after, "redacted": False}
    if masked is not None:
        document["request"] = masked
    if error is not None:
        kept = document["error"] = _error_envelope(error)
        document["redacted"] = isinstance(error, ModelOutputError) and (
            str(error), error.raw_response, error.rejected_output, getattr(error, "__notes__", [])) != (
            kept["message"], kept["raw_response"], kept["rejected_output"], kept["notes"])
    else:
        result = Usage.from_result(result).normalize(result)
        serialized = asdict(result)
        serialized.pop("transport", None)  # how this one call was sent is for its receipt, not for a replay
        if serialized["refusal_fallback"] is None:
            serialized.pop("refusal_fallback")
        proposal, raw = serialized["proposal"], serialized["raw_response"]
        serialized["proposal"] = redact_secret_values(proposal)
        if isinstance(raw, str):
            serialized["raw_response"] = redact_secret_text(raw)
        # A changed answer would lead the conversation somewhere else, so it is kept but not reused.
        document["redacted"] = serialized["proposal"] != proposal or serialized["raw_response"] != raw
        peak_out = getattr(result, "peak_output_tokens", None)
        if peak_out is not None:
            serialized["peak_output_tokens"] = peak_out
        document["result"] = serialized
        _result(document["result"])
    directory = store.directory if masked is not None else store.directory / key[:2]
    while True:
        path = directory / f"{key}.{sequence:04d}.json"
        try:
            _publish(path, _sealed({**document, "sequence": sequence}))
            return path
        except ExecutionContractError as failure:
            # Another unit process of this job made the same request.
            if not isinstance(failure.__cause__, FileExistsError):
                raise
            sequence = _reserve(store, key)


def _keep_miss(scope: _Scope, missed: ModelReplayMiss) -> None:
    try:
        directory = _directory(_run_recordings(scope), scope.job_id) / "misses"
        if directory.is_symlink():
            raise ExecutionContractError("replay miss directory is not run-owned")
        path = directory / f"{missed.key}.{missed.sequence:04d}.{uuid4().hex}.json"
        _publish(path, {"schema": SCHEMA, "job_id": scope.job_id, "key": missed.key,
                        "sequence": missed.sequence, "request": missed.request,
                        "diagnostic": "replay_miss"})
    except (OSError, ExecutionContractError) as error:
        missed.diagnostic_error = "replay miss diagnostic publication failed"
        missed.add_note(missed.diagnostic_error)
        from appsec_review.runtime import execution_safety as safety
        try:
            safety.retain_failure("inference.recording", missed, diagnostic_error=type(error).__name__)
        except Exception:
            missed.add_note("replay miss failure-evidence publication also failed")


def _replay(scope: _Scope, path: Path, key: str, sequence: int, origin: str | None,
            masked: Mapping[str, Any]) -> ModelResult:
    try:
        document = _read(path)
    except FileNotFoundError:
        missed = ModelReplayMiss(scope.job_id, key, sequence, masked)
        _keep_miss(scope, missed)
        raise missed from None
    schema = document.get("schema")
    legacy = schema == _LEGACY_SCHEMA
    if schema not in (SCHEMA, _PREVIOUS_SCHEMA, _LEGACY_SCHEMA):
        raise ExecutionContractError("unsupported model recording version")
    compact = schema == SCHEMA and "request" not in document
    if (document.get("job_id") != scope.job_id or document.get("key") != key
            or type(document.get("sequence")) is not int or document["sequence"] != sequence
            or not compact and _encoded(document.get("request")) != _encoded(masked)):
        raise ExecutionContractError("model recording does not match job/key/sequence/request")
    fields = {"schema", "job_id", "key", "sequence"} | (set() if compact else {"request"})
    if schema == SCHEMA:
        fields |= {"run_id", "unit_id", "attempt_id", "wire_sha256", "after", "redacted", "document_sha256"}
    if legacy:
        if "error" in document:
            raise ExecutionContractError("v1 recorded errors have unsupported exception semantics")
        if set(document) != fields | {"result"}:
            raise ExecutionContractError("invalid legacy model recording")
    else:
        if origin is None or document.get("origin") != origin:
            raise ExecutionContractError("model recording does not belong to its source root")
        if ("result" in document) == ("error" in document):
            raise ExecutionContractError("model recording requires exactly one result or error")
        outcome = "result" if "result" in document else "error"
        if set(document) != fields | {"origin", outcome}:
            raise ExecutionContractError("invalid model recording envelope fields")
        if schema == SCHEMA and not _seal_holds(document):
            raise ExecutionContractError("model recording was changed after publication")
        if outcome == "error":
            raise _recorded_error(document["error"])
    return _as_replay(_result(document["result"], legacy=legacy))


def _as_replay(result: ModelResult) -> ModelResult:
    from dataclasses import replace
    from .usage import attach_peak_tokens

    peak_out = getattr(result, "peak_output_tokens", None)
    base = ModelResult(**{name: getattr(result, name) for name in ModelResult.__slots__})
    replayed = replace(
        base,
        usage_source="replay",
        usage_unavailable_reason="recorded_replay",
        client_reused=None,
        client_cold_start_ms=None,
        model_limits=None,
        model_answer=None,
        transport=None,
    )
    return attach_peak_tokens(
        replayed,
        peak_input_tokens=replayed.peak_input_tokens,
        peak_output_tokens=peak_out,
    )


def recorded(infer: Infer, *, cell: str | None = None, conversation: str | None = None) -> Infer:
    """Wrap a provider call. Outside `replay` no recording fault reaches the caller.

    A caller whose `cell_id` also numbers retries or the place of a request in its batch names the
    `cell` for the key and the `conversation` that a repair belongs to; both default to `cell_id`.
    """
    def wrapper(request: ModelRequest | ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        _answer.last = None
        mode = os.environ.get(MODE_ENVIRONMENT, "")
        if not mode:
            return infer(request, timeout_seconds=timeout_seconds)
        if mode not in MODES:
            raise ValueError(f"{MODE_ENVIRONMENT} must be {', '.join(MODES[:-1])} or {MODES[-1]}, not {mode!r}")
        scope = _current()
        if mode == "replay":
            if scope is None:
                raise ExecutionContractError("a model call outside a job unit cannot be replayed")
            key, masked = request_key(request, scope.literals, cell)
            path, sequence, origin = _admit(scope, key)
            return _replay(scope, path, key, sequence, origin, masked)
        if scope is None:
            _LOG.warning("a model call that belongs to no single job unit is not recorded")
            return infer(request, timeout_seconds=timeout_seconds)
        name, after, store, earlier = "", None, None, None
        try:
            name = f"cell:{conversation}" if conversation else _conversation(request)
            after = _next_step(scope, name, request)
            store = _store(scope)
            key, masked = _identified(request, scope.literals, cell)
            wire = _wire_sha256(request)
            earlier = _earlier_outcome(scope, store, key, wire, after)
            if earlier is None:
                full = _redacted(masked) if mode == "record" else None
                sequence = _reserve(store, key)
        except Exception as error:
            store = earlier = None
            scope.fault("not_recorded", error)
        noted = getattr(_answer, "noted", None)
        if earlier is not None:
            scope.count("reused")
            if noted is not None:
                noted.reused = True
            _came_in(scope, name, *earlier)
            if isinstance(earlier[0], ModelOutputError):
                raise earlier[0]
            return earlier[0]

        def keep(**outcome: Any) -> Path | None:
            if store is None:
                return None
            try:
                path = _record(scope, store, key, sequence, wire, after, full, **outcome)
            except Exception as error:
                scope.fault("not_recorded", error)
                return None
            scope.count("recorded")
            return path

        scope.count("live")
        if noted is not None:
            noted.asked = True
        try:
            result = infer(request, timeout_seconds=timeout_seconds)
            if not isinstance(result, ModelResult):
                raise ExecutionContractError("Infer must return ModelResult")
            result = Usage.from_result(result).normalize(result)
        except BaseException as failure:
            _came_in(scope, name, failure, keep(error=failure))
            raise
        _came_in(scope, name, result, keep(result=result))
        return result

    wrapper.live = infer  # type: ignore[attr-defined]
    return wrapper


def unrecorded(infer: Infer) -> Infer:
    """The provider call inside: it uses no recording and leaves none."""
    while (live := getattr(infer, "live", None)) is not None:
        infer = live
    return infer


class NotedAnswers:
    """The answers of one question. A call lets them be used once more, as they would be after a restart."""

    def __init__(self) -> None:
        self.answers: list[tuple[_Scope, Path, str]] = []
        self.reused = self.asked = False

    @property
    def only_reused(self) -> bool:
        """Whether recordings answered it without any call to the provider, which so says nothing about it."""
        return self.reused and not self.asked

    def __call__(self) -> None:
        for scope, path, name in self.answers:
            scope.conversations.pop(name, None)
            found = _RECORDING_NAME.fullmatch(path.name)
            if found is None or scope.store is None or path.with_suffix(".rejected").exists():
                continue
            with scope.store.shards[found[1][:2]].lock:
                earlier = _open_shard(scope.store, found[1][:2]).earlier
                assert earlier is not None
                insort(earlier.setdefault(found[1], []), (int(found[2]), path))
        self.answers.clear()


@contextmanager
def answers_to_reuse() -> Iterator[NotedAnswers]:
    """Note the answers that this thread gets inside, for a caller that may have to ask the same again."""
    before, noted = getattr(_answer, "noted", None), NotedAnswers()
    _answer.noted = noted
    try:
        yield noted
    finally:
        _answer.noted = before
