"""Bounded read projections over existing run receipts and the pipeline event stream."""

from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Any, Callable, Mapping

from jsonschema import Draft202012Validator

from appsec_review import private_index
from appsec_review.jobs.artifacts import OWASP_DOCUMENTS, REVIEW_INDEX_MANIFEST
from appsec_review.lean.coverage.query import LOOKUP_ONLY, LeanCoverage, access_issues
from appsec_review.mcp.adapter import RetrievalMcpAdapter
from appsec_review.mcp.operator_schema import ACCEPTED_OPERATOR_TOOLS, OPERATOR_TOOLS
from appsec_review.mcp.schema import TOOLS
from appsec_review.observability import PipelineLog
from appsec_review.observability.events import MAX_RECORD_BYTES
from appsec_review.owasp_workbench.crosswalk import lookup_crosswalk
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.core import RetrievalGap, RetrievalIntegrityError
from appsec_review.retrieval.index import MANIFEST_SCHEMA
from appsec_review.runtime.artifacts import completed_instances, resolve_artifact_inputs
from appsec_review.storage.shared import safe_path

SCHEMA = "appsec-review/operator-response/1"
LOG_PATH = "data/logs/pipeline.jsonl"
MAX_DOCUMENT_BYTES = 1024 * 1024
MAX_SCAN_BYTES = 1024 * 1024
MAX_DIRECTORY_ENTRIES = 4096
CURSOR_TTL_SECONDS = 300
LOGGER = logging.getLogger(__name__)
_RUN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{4}")
_HASH = re.compile(r"[0-9a-f]{64}")
_JOB = re.compile(r"[a-z][a-z0-9_]{0,127}")
_ATTEMPT = re.compile(r"attempt_[0-9]{4,10}")
_STATUSES = frozenset({
    "RUNNING", "FAILED", "SUCCEEDED", "SKIPPED", "NOT_APPLICABLE", "COMPLETED_WITH_GAPS",
    "ACCEPTED", "REJECTED", "CANCELED", "CANCELLED",
})


def validate_selection(run_id: str, manifest_sha256: str | None = None) -> None:
    if not isinstance(run_id, str) or not _RUN.fullmatch(run_id):
        raise ValueError("an explicit application run ID is required (YYYY-MM-DD-NNNN)")
    if manifest_sha256 is not None and (not isinstance(manifest_sha256, str) or not _HASH.fullmatch(manifest_sha256)):
        raise ValueError("manifest pin must be a lowercase SHA-256")


def _json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _identity(info: os.stat_result) -> list[int]:
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


@contextmanager
def _open_regular(path: Path):
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("operator input is not a regular file")
        yield stream


class CursorCodec:
    """Session-private authenticated cursors; scope includes tool, filters, run and manifest."""

    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self.key = secrets.token_bytes(32)

    def encode(self, scope: Any, position: Any) -> str:
        body = _json({"scope": scope, "position": position,
                      "expires_at": self.clock() + CURSOR_TTL_SECONDS})
        return base64.urlsafe_b64encode(body + hmac.digest(self.key, body, "sha256")).decode().rstrip("=")

    def decode(self, cursor: str, scope: Any) -> Any:
        try:
            raw = base64.b64decode(cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True)
            body, signature = raw[:-32], raw[-32:]
            if not hmac.compare_digest(signature, hmac.digest(self.key, body, "sha256")):
                raise ValueError
            value = json.loads(body)
            if value["scope"] != scope or value["expires_at"] <= self.clock():
                raise ValueError
            return value["position"]
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError("cursor is expired, invalid, or bound to another request") from error


class DiagnosticLog(PipelineLog):
    """Operator queries must not modify the observed run to audit their own reads."""

    def write(self, event_type: str, **fields: Any) -> dict[str, Any]:
        LOGGER.info("operator retrieval event=%s", event_type)
        return {}


class OperatorMcpAdapter:
    def __init__(self, runs_dir: Path, run_id: str, *, manifest_sha256: str | None = None,
                 dagster_endpoint: str | None = None):
        validate_selection(run_id, manifest_sha256)
        self.runs_dir = Path(runs_dir).absolute()
        self.run_id = run_id
        self.manifest_sha256 = manifest_sha256
        self.run_root = safe_path(self.runs_dir, run_id)
        self.cursors = CursorCodec()
        self._workbench_identity = None
        self._cached_core: tuple[str, str, RetrievalCore] | None = None
        self.dagster = None
        if dagster_endpoint is not None:
            from appsec_review.mcp.dagster import DagsterReader
            self.dagster = DagsterReader(dagster_endpoint, run_id)
        self._schemas = {tool["name"]: Draft202012Validator(tool["inputSchema"])
                         for tool in (*TOOLS, *OPERATOR_TOOLS)}

    def _snapshot_copy(self):
        from appsec_review.storage.validation_snapshot import resolve_run_validation_snapshot_copy

        root = self._root()
        if not root.is_dir():
            return None
        resolved = resolve_run_validation_snapshot_copy(root)
        return resolved[0] if resolved is not None else None

    def _root(self) -> Path:
        root = safe_path(self.runs_dir, self.run_id)
        if root != self.run_root:
            raise ValueError("application run root changed")
        return root

    def _read(self, relative: str, *, snapshot: Any = None) -> tuple[dict[str, Any], dict[str, Any]]:
        root = self._root()
        snap = snapshot if snapshot is not None else self._snapshot_copy()
        rec = None
        if snap is not None and relative in snap.files:
            verified = snap.verify_run_file(relative)
            if verified is not None:
                path, rec = verified
            else:
                path = safe_path(root, relative)
        else:
            path = safe_path(root, relative)
        with _open_regular(path) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("operator document is not a regular file")
            payload = stream.read(MAX_DOCUMENT_BYTES + 1)
            if len(payload) > MAX_DOCUMENT_BYTES:
                raise ValueError("operator document exceeds byte bound")
            after = os.fstat(stream.fileno())
            if _identity(before) != _identity(after):
                raise ValueError("operator document changed during read")
        value = json.loads(payload)
        if not isinstance(value, dict):
            raise ValueError("operator document must be an object")
        if rec is not None and len(payload) == rec.size_bytes and rec.matches_stat(before) and rec.matches_stat(after):
            sha = rec.sha256
        else:
            sha = hashlib.sha256(payload).hexdigest()
            if rec is not None and sha != rec.sha256:
                raise ValueError("operator document integrity mismatch")
        return value, {"path": relative, "sha256": sha,
                       "size_bytes": len(payload), "acceptance": "not_asserted"}

    def _resolve_index_manifest(self) -> tuple[Path | None, str | None, str | None]:
        root = self._root()
        for _inst, cur_dir, _st in completed_instances(root, "job_document_issue_analysis"):
            cand = (cur_dir / "out" / "document_navigation" / "retrieval-manifest.json").resolve()
            if not cand.is_file() or root not in cand.parents:
                continue
            rel = cand.relative_to(root).as_posix()
            doc, ref = self._read(rel)
            if doc.get("schema") != MANIFEST_SCHEMA:
                continue
            if doc.get("run_id") != self.run_id:
                raise RetrievalIntegrityError("accepted index manifest application run mismatch")
            return safe_path(root, rel), str(ref["sha256"]), None
        resolved = (
            resolve_artifact_inputs(root, REVIEW_INDEX_MANIFEST)
            if completed_instances(root, REVIEW_INDEX_MANIFEST.job)
            else []
        )
        for item in resolved:
            if not item.path.is_file() or item.path.suffix != ".json":
                continue
            cand = item.path.resolve()
            if root not in cand.parents:
                continue
            rel = cand.relative_to(root).as_posix()
            doc, ref = self._read(rel)
            if doc.get("schema") != MANIFEST_SCHEMA:
                continue
            if doc.get("run_id") != self.run_id:
                raise RetrievalIntegrityError("accepted index manifest application run mismatch")
            return safe_path(root, rel), str(ref["sha256"]), None
        try:
            pointer, _ = self._read("data/indices/accepted.json")
        except FileNotFoundError:
            return None, None, "accepted_index_manifest_unavailable"
        if pointer.get("schema") != "appsec-review/accepted-index-set/1":
            return None, None, "accepted_index_pointer_schema_unsupported"
        if pointer.get("run_id") != self.run_id:
            raise RetrievalIntegrityError("accepted pointer application run mismatch")
        manifest_rel = pointer.get("manifest_path")
        if not isinstance(manifest_rel, str):
            raise RetrievalIntegrityError("invalid accepted pointer path")
        if "handoff_path" in pointer:
            handoff_rel = pointer.get("handoff_path")
            if not isinstance(handoff_rel, str):
                raise RetrievalIntegrityError("invalid accepted pointer path")
            safe_path(self.run_root, handoff_rel)
        manifest_path = safe_path(self.run_root, manifest_rel)
        digest = pointer.get("manifest_sha256")
        if not isinstance(digest, str) or not _HASH.fullmatch(digest):
            raise RetrievalIntegrityError("invalid accepted pointer digest")
        return manifest_path, digest, None

    def _core(self, *, snapshot: Any = None) -> RetrievalCore:
        snap = snapshot.copy() if snapshot is not None else self._snapshot_copy()
        manifest_path, resolved_sha, gap = self._resolve_index_manifest()
        if gap == "accepted_index_pointer_schema_unsupported":
            raise RetrievalGap("accepted index pointer schema is unsupported")
        if manifest_path is None or resolved_sha is None:
            raise RetrievalGap("accepted index manifest is unavailable")
        expected_sha = self.manifest_sha256 if self.manifest_sha256 is not None else resolved_sha
        if expected_sha != resolved_sha:
            raise RetrievalIntegrityError("accepted manifest integrity mismatch")
        manifest_rel = manifest_path.resolve().relative_to(self._root().resolve()).as_posix()
        if self._cached_core is not None and self._cached_core[:2] == (manifest_rel, expected_sha):
            cached = self._cached_core[2]
            try:
                if snap is not None and manifest_rel in snap.files:
                    snap.verify_run_file(manifest_rel, expected_sha256=expected_sha)
                    cached._validation_snapshot = snap.copy()
                    self.manifest_sha256 = cached.manifest_sha256
                    return cached
            except (FileNotFoundError, ValueError) as exc:
                cached.close()
                self._cached_core = None
                raise RetrievalIntegrityError("accepted manifest integrity mismatch") from exc
        if self._cached_core is not None:
            self._cached_core[2].close()
            self._cached_core = None
        core = RetrievalCore(
            self.runs_dir,
            self.run_id,
            manifest_path=manifest_path,
            manifest_sha256=expected_sha,
            log=DiagnosticLog(self.run_root),
            snapshot=snap,
        )
        self.manifest_sha256 = core.manifest_sha256
        if snap is not None:
            self._cached_core = (manifest_rel, expected_sha, core)
        return core

    def close(self) -> None:
        if self._cached_core is not None:
            self._cached_core[2].close()
            self._cached_core = None

    def _response(self, tool: str, results: list[dict[str, Any]], *, gaps: tuple[str, ...] = (),
                  cursor: str | None = None) -> dict[str, Any]:
        return {"schema": SCHEMA, "tool": tool, "application_run_id": self.run_id,
                "manifest_sha256": self.manifest_sha256, "results": results,
                "coverage_gaps": list(gaps), "pagination": {"next_cursor": cursor},
                "authority": "read_only_projection_not_restart_admission"}

    def _scope(self, tool: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        return {"run_id": self.run_id, "manifest_sha256": self.manifest_sha256,
                "query": hashlib.sha256(_json([tool, {key: value for key, value in arguments.items()
                                                    if key != "cursor"}])).hexdigest()}

    def inspect_run(self) -> dict[str, Any]:
        if not self._root().is_dir():
            return self._response("inspect_run", [], gaps=("application_run_unavailable",))
        manifest_path, _sha, gap = self._resolve_index_manifest()
        if gap == "accepted_index_pointer_schema_unsupported":
            return self._response("inspect_run", [{"availability": "unsupported"}],
                                  gaps=("accepted_index_pointer_schema_unsupported",))
        if manifest_path is None:
            return self._response("inspect_run", [{"availability": "unaccepted"}],
                                  gaps=("accepted_index_manifest_unavailable",))
        core = self._core()
        try:
            return self._response("inspect_run", [{"availability": "accepted"}])
        finally:
            if self._cached_core is None or self._cached_core[2] is not core:
                core.close()

    def _directory_page(self, tool: str, arguments: Mapping[str, Any], relative: str,
                        pattern: re.Pattern[str], field: str) -> dict[str, Any]:
        directory = safe_path(self._root(), relative)
        if not directory.is_dir():
            return self._response(tool, [], gaps=("requested_job_or_attempt_inventory_unavailable",))
        snapshot = _identity(directory.stat())
        names = []
        with os.scandir(directory) as entries:
            for number, entry in enumerate(entries):
                if number >= MAX_DIRECTORY_ENTRIES:
                    raise ValueError("operator directory inventory exceeds scan bound")
                if pattern.fullmatch(entry.name):
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        raise ValueError("invalid job or attempt directory")
                    names.append(entry.name)
        names.sort()
        scope = self._scope(tool, arguments)
        position = self.cursors.decode(arguments["cursor"], scope) if "cursor" in arguments else {
            "offset": 0, "snapshot": snapshot}
        if position["snapshot"] != snapshot or _identity(directory.stat()) != snapshot:
            raise ValueError("operator inventory changed; restart pagination")
        offset, limit = position["offset"], arguments.get("limit", 20)
        page = names[offset:offset + limit]
        cursor = self.cursors.encode(scope, {"offset": offset + len(page), "snapshot": snapshot}) \
            if offset + len(page) < len(names) else None
        return self._response(tool, [{field: name} for name in page],
                              gaps=() if page else ("no_matching_job_or_attempt",), cursor=cursor)

    def query_lean_coverage(self, **arguments: Any) -> dict[str, Any]:
        tool = private_index.TOOL
        mode, limit = arguments["mode"], int(arguments.get("limit", 20))  # JSON Schema admits 1.0.
        filters = {key: int(value) if key.endswith("_line") else value for key, value in arguments.items()
                   if key not in ("mode", "limit", "cursor")}
        scope = self._scope(tool, arguments)
        position = self.cursors.decode(arguments["cursor"], scope) if "cursor" in arguments else {"offset": 0}
        offset = position["offset"]
        if mode == "issues":
            if filters:
                raise ValueError("issues takes no filter")
            found, notes = access_issues(self._root())
            snapshot, rows, more = "issues", found[offset:offset + limit], len(found) > offset + limit
        else:
            index = LeanCoverage.of_run(self._root(), reader=private_index.OPERATOR)
            if index is None:
                return self._response(tool, [], gaps=("lean_coverage_index_unavailable",))
            snapshot = hashlib.sha256(_json(index.manifest)).hexdigest()
            rows, more = index.query(mode, limit=limit, offset=offset, **filters)
            notes = index.gap_notes(mode)
        if position.get("snapshot", snapshot) != snapshot:
            raise ValueError("the Lean coverage index changed; restart pagination")
        while len(rows) > 1 and len(_json(rows)) > MAX_DOCUMENT_BYTES // 3:  # the transport sends rows twice
            rows, more = rows[:len(rows) // 2], True
        cursor = self.cursors.encode(scope, {"offset": offset + len(rows), "snapshot": snapshot}) if more else None
        return {**self._response(tool, rows, gaps=notes, cursor=cursor), "note": LOOKUP_ONLY}

    def list_jobs(self, **arguments: Any) -> dict[str, Any]:
        rel = "jobs" if safe_path(self._root(), "jobs").is_dir() else "data/jobs"
        return self._directory_page("list_jobs", arguments, rel, _JOB, "job_id")

    def list_attempts(self, **arguments: Any) -> dict[str, Any]:
        job_id = arguments["job_id"]
        job_dir = safe_path(self._root(), f"jobs/{job_id}")
        if not job_dir.is_dir():
            return self._directory_page("list_attempts", arguments,
                                        f"data/jobs/{job_id}/attempts", _ATTEMPT, "attempt_id")
        snapshot_parts = [_identity(job_dir.stat())]
        found: set[str] = set()
        scanned = 0
        with os.scandir(job_dir) as inst_entries:
            for inst_entry in sorted(inst_entries, key=lambda e: e.name):
                scanned += 1
                if scanned > MAX_DIRECTORY_ENTRIES:
                    raise ValueError("operator directory inventory exceeds scan bound")
                if inst_entry.is_symlink() or not inst_entry.is_dir(follow_symlinks=False):
                    raise ValueError("invalid job or attempt directory")
                inst_path = safe_path(self._root(), f"jobs/{job_id}/{inst_entry.name}")
                snapshot_parts.append(_identity(inst_path.stat()))
                with os.scandir(inst_path) as att_entries:
                    for att_entry in att_entries:
                        scanned += 1
                        if scanned > MAX_DIRECTORY_ENTRIES:
                            raise ValueError("operator directory inventory exceeds scan bound")
                        if att_entry.name == "current" and att_entry.is_symlink():
                            continue
                        if _ATTEMPT.fullmatch(att_entry.name):
                            if att_entry.is_symlink() or not att_entry.is_dir(follow_symlinks=False):
                                raise ValueError("invalid job or attempt directory")
                            found.add(att_entry.name)
        names = sorted(found)
        scope = self._scope("list_attempts", arguments)
        position = self.cursors.decode(arguments["cursor"], scope) if "cursor" in arguments else {
            "offset": 0, "snapshot": snapshot_parts}
        if position["snapshot"] != snapshot_parts:
            raise ValueError("operator inventory changed; restart pagination")
        offset, limit = position["offset"], arguments.get("limit", 20)
        page = names[offset:offset + limit]
        cursor = self.cursors.encode(scope, {"offset": offset + len(page), "snapshot": snapshot_parts}) \
            if offset + len(page) < len(names) else None
        return self._response("list_attempts", [{"attempt_id": name} for name in page],
                              gaps=() if page else ("no_matching_job_or_attempt",), cursor=cursor)

    def _locate_attempt_base(self, job_id: str, attempt_id: str) -> str:
        root = self._root()
        default_base = f"jobs/{job_id}/default/{attempt_id}"
        if safe_path(root, default_base + "/status.json").is_file():
            return default_base
        job_dir = safe_path(root, f"jobs/{job_id}")
        if job_dir.is_dir():
            with os.scandir(job_dir) as entries:
                for inst in sorted(entries, key=lambda e: e.name):
                    if inst.is_symlink() or not inst.is_dir(follow_symlinks=False):
                        continue
                    candidate = f"jobs/{job_id}/{inst.name}/{attempt_id}"
                    if safe_path(root, candidate + "/status.json").is_file():
                        return candidate
        return f"data/jobs/{job_id}/attempts/{attempt_id}"

    def inspect_attempt(self, job_id: str, attempt_id: str) -> dict[str, Any]:
        base = self._locate_attempt_base(job_id, attempt_id)
        try:
            status, ref = self._read(base + "/status.json")
        except FileNotFoundError:
            return self._response("inspect_attempt", [], gaps=("attempt_status_unavailable",))
        status_val = status.get("terminal_status") if "terminal_status" in status else status.get("status")
        if (status.get("run_id"), status.get("job_id"), status.get("attempt_id")) != (
                self.run_id, job_id, attempt_id):
            raise ValueError("attempt identity differs from selected run/job/attempt")
        if status_val not in _STATUSES:
            raise ValueError("unsupported attempt status")
        result = {"job_id": job_id, "attempt_id": attempt_id, "status": status_val,
                  "status_reference": ref}
        error = status.get("error")
        if error is not None:
            if not isinstance(error, dict):
                raise ValueError("invalid attempt error")
            kind = error.get("type")
            result["failure"] = {
                "error_type": kind if isinstance(kind, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,127}", kind)
                else "unavailable",
                "message": "withheld_protected_content",
                "protected_reference": {**ref, "content_available": False},
            }
        trace = safe_path(self._root(), base + "/logs/traceback.txt")
        if trace.exists():
            if not trace.is_file():
                raise ValueError("invalid protected traceback")
            result["traceback_reference"] = {"path": base + "/logs/traceback.txt",
                                              "content_available": False, "acceptance": "not_asserted"}
        orchestration = status.get("orchestration")
        if not isinstance(orchestration, dict):
            try:
                claim, _ = self._read(base + "/claim.json")
                orchestration = claim.get("orchestration", {})
            except FileNotFoundError:
                orchestration = {}
        if isinstance(orchestration, dict) and orchestration.get("system") == "dagster":
            from uuid import UUID
            dispatch_id = orchestration.get("run_id")
            if not isinstance(dispatch_id, str) or str(UUID(dispatch_id)) != dispatch_id:
                raise ValueError("invalid Dagster dispatch identity in attempt")
            result["dagster_dispatch_id"] = dispatch_id
        return self._response("inspect_attempt", [result], gaps=(
            "status_is_not_an_accepted_handoff", "raw_failure_messages_and_streams_are_not_exposed"))

    def _event(self, payload: bytes, offset: int) -> dict[str, Any]:
        event = json.loads(payload)
        if (not isinstance(event, dict) or event.get("schema") != "appsec-review/telemetry-event/1"
                or event.get("run_id") != self.run_id or type(event.get("sequence")) is not int
                or event["sequence"] < 1):
            raise ValueError("invalid pipeline event schema or run identity")
        event_type = event.get("event_type")
        if not isinstance(event_type, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", event_type):
            raise ValueError("invalid pipeline event type")
        return event

    @staticmethod
    def _event_reference(payload: bytes, offset: int) -> dict[str, Any]:
        return {"path": LOG_PATH, "offset": offset, "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest()}

    def _event_projection(self, event: Mapping[str, Any], payload: bytes, offset: int) -> dict[str, Any]:
        result = {"sequence": event["sequence"], "event_type": event["event_type"],
                  "reference": self._event_reference(payload, offset)}
        for field, pattern in (("job_id", _JOB), ("attempt_id", _ATTEMPT)):
            value = event.get(field)
            if value is not None and value != "-":
                if not isinstance(value, str) or not pattern.fullmatch(value):
                    raise ValueError("invalid pipeline event scope")
                result[field] = value
        if event.get("level") not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("invalid pipeline event level")
        result["level"] = event["level"]
        return result

    def read_logs(self, **arguments: Any) -> dict[str, Any]:
        path = safe_path(self._root(), LOG_PATH)
        if not path.exists():
            return self._response("read_logs", [], gaps=("pipeline_log_unavailable",))
        scope = self._scope("read_logs", arguments)
        filters = {key: value for key, value in arguments.items() if key not in {"limit", "cursor"}}
        results, gaps = [], []
        with _open_regular(path) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("pipeline log is not a regular file")
            snapshot = _identity(before)
            position = self.cursors.decode(arguments["cursor"], scope) if "cursor" in arguments else {
                "offset": 0, "sequence": 0, "snapshot": snapshot}
            if position["snapshot"] != snapshot:
                raise ValueError("pipeline log changed; restart pagination")
            stream.seek(position["offset"])
            scanned, sequence = 0, position["sequence"]
            while len(results) < arguments.get("limit", 20) and scanned < MAX_SCAN_BYTES:
                offset = stream.tell()
                if scanned >= MAX_SCAN_BYTES and offset < before.st_size:
                    gaps.append("log_scan_byte_bound_reached")
                payload = stream.readline(min(MAX_RECORD_BYTES + 1, MAX_SCAN_BYTES - scanned + 1))
                if not payload:
                    break
                if len(payload) > MAX_RECORD_BYTES:
                    raise ValueError("pipeline event exceeds byte bound")
                if scanned + len(payload) > MAX_SCAN_BYTES:
                    stream.seek(offset)
                    gaps.append("log_scan_byte_bound_reached")
                    break
                scanned += len(payload)
                if not payload.endswith(b"\n"):
                    gaps.append("incomplete_final_log_record_withheld")
                    break
                event = self._event(payload, offset)
                if event["sequence"] != sequence + 1:
                    raise ValueError("pipeline sequence mismatch")
                sequence = event["sequence"]
                projection = self._event_projection(event, payload, offset)
                if all(projection.get(key) == value for key, value in filters.items()):
                    results.append(projection)
            offset = stream.tell()
            if _identity(os.fstat(stream.fileno())) != snapshot or _identity(path.stat()) != snapshot:
                raise ValueError("pipeline log changed during page read")
        cursor = self.cursors.encode(scope, {"offset": offset, "sequence": sequence, "snapshot": snapshot}) \
            if offset < before.st_size else None
        if not results:
            gaps.append("no_matching_events_in_page_not_proof_of_absence")
        gaps.append("messages_details_and_raw_streams_withheld")
        return self._response("read_logs", results, gaps=tuple(gaps), cursor=cursor)

    def inspect_recovery_plan(self, offset: int, sha256: str) -> dict[str, Any]:
        path = safe_path(self._root(), LOG_PATH)
        with _open_regular(path) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("pipeline log is not a regular file")
            if offset:
                stream.seek(offset - 1)
                if stream.read(1) != b"\n":
                    raise ValueError("plan offset is not an event boundary")
            payload = stream.readline(MAX_RECORD_BYTES + 1)
        if len(payload) > MAX_RECORD_BYTES or not payload.endswith(b"\n") or hashlib.sha256(payload).hexdigest() != sha256:
            raise ValueError("recorded recovery plan integrity mismatch")
        event = self._event(payload, offset)
        if event["event_type"] != "RESUME_PLANNED":
            raise ValueError("selected event is not a recorded recovery plan")
        details = event.get("details")
        decisions = details.get("decisions") if isinstance(details, dict) else None
        if not isinstance(decisions, list):
            return self._response("inspect_recovery_plan", [], gaps=("recorded_plan_decisions_unavailable",))
        projected = []
        for decision in decisions[:200]:
            if (not isinstance(decision, dict) or not isinstance(decision.get("job_id"), str)
                    or not _JOB.fullmatch(decision["job_id"])
                    or decision.get("action") not in {"RUN", "REUSE", "INVALIDATE", "REVALIDATE"}):
                raise ValueError("unsupported recorded resume decision")
            item = {"job_id": decision["job_id"], "action": decision["action"]}
            digest = decision.get("handoff_sha256")
            if digest is not None:
                if not isinstance(digest, str) or not _HASH.fullmatch(digest):
                    raise ValueError("invalid recorded handoff hash")
                item["handoff_sha256"] = digest
            projected.append(item)
        result = {"decisions": projected, "reference": self._event_reference(payload, offset),
                  "sequence": event["sequence"], "executes": False,
                  "references": {"unit_regression": "tests/test_wave1_resume.py",
                                 "procedure": "docs/operations/retrieval-mcp.md#triage-and-recovery",
                                 "manual_plan": "appsec-review plan-resume",
                                 "manual_replay": "appsec-review replay-build-recipe"},
                  "remaining_decisions": max(0, len(decisions) - len(projected))}
        return self._response("inspect_recovery_plan", [result], gaps=(
            "historical_plan_not_current_restart_admission", "original_reason_text_withheld",
            "exact_repair_test_and_build_replay_inputs_require_operator_selection",
            *(("recorded_plan_is_empty",) if not projected else ()),
            *(("recorded_plan_truncated",) if len(decisions) > 200 else ())))

    def inspect_dagster(self, dispatch_id: str) -> dict[str, Any]:
        if self.dagster is None:
            return self._response("inspect_dagster", [], gaps=("trusted_dagster_endpoint_not_configured",))
        result = self.dagster.inspect(dispatch_id)
        return self._response("inspect_dagster", [result], gaps=tuple(result["gaps"]))

    def _workbench_pointer(self) -> str | None:
        root = self._root()
        resolved = (
            resolve_artifact_inputs(root, OWASP_DOCUMENTS)
            if completed_instances(root, OWASP_DOCUMENTS.job)
            else []
        )
        for item in resolved:
            if not item.path.is_file() or item.path.suffix != ".json":
                continue
            rel = item.path.relative_to(root).as_posix()
            doc, ref = self._read(rel)
            if doc.get("schema") != "appsec-review/owasp-index-manifest/1":
                continue
            if doc.get("run_id") != self.run_id:
                raise RetrievalIntegrityError("invalid accepted workbench pointer")
            digest = str(ref["sha256"])
            if self._workbench_identity is not None and digest != self._workbench_identity:
                raise RetrievalIntegrityError("accepted workbench manifest changed during operator session")
            return digest
        try:
            pointer, _ = self._read("data/indexes/owasp/accepted.json")
        except FileNotFoundError:
            return None
        digest = pointer.get("manifest_sha256")
        if (pointer.get("run_id") != self.run_id or not isinstance(digest, str)
                or not _HASH.fullmatch(digest) or not isinstance(pointer.get("manifest_path"), str)):
            raise RetrievalIntegrityError("invalid accepted workbench pointer")
        safe_path(root, pointer["manifest_path"])
        if self._workbench_identity is not None and digest != self._workbench_identity:
            raise RetrievalIntegrityError("accepted workbench manifest changed during operator session")
        return digest

    def call(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        validator = self._schemas.get(name)
        if validator is None or not isinstance(arguments, Mapping):
            raise ValueError("unknown tool or invalid arguments")
        if not validator.is_valid(arguments):
            raise ValueError("arguments do not match the tool schema")
        if name == "lookup_control_crosswalk":
            # JSON Schema integers include integral JSON numbers such as 1.0.
            return lookup_crosswalk(arguments["identifier"], direction=arguments["direction"],
                                    offset=int(arguments.get("offset", 0)), limit=int(arguments.get("limit", 10)))
        self._root()
        snap = self._snapshot_copy()
        from appsec_review.storage.validation import validation_scope

        with validation_scope(self.run_root, snapshot=snap):
            accepted_operator = any(tool["name"] == name for tool in ACCEPTED_OPERATOR_TOOLS)
            if not accepted_operator and name in {tool["name"] for tool in OPERATOR_TOOLS}:
                return getattr(self, name)(**arguments)
            core = self._core(snapshot=snap)
            try:
                query = dict(arguments)
                if accepted_operator and "limit" in query:
                    query["limit"] = int(query["limit"])  # JSON Schema admits integral JSON numbers.
                scope = self._scope(name, query)
                if "cursor" in query:
                    query["cursor"] = self.cursors.decode(query["cursor"], scope)
                workbench_pin = self._workbench_pointer() if name == "query_owasp_workbench" else None
                result = RetrievalMcpAdapter(core, operator=True).call(name, query)
            finally:
                if self._cached_core is None or self._cached_core[2] is not core:
                    core.close()
            if name == "query_owasp_workbench" and result.get("manifest_identity") is not None:
                if workbench_pin is None or self._workbench_pointer() != workbench_pin:
                    raise RetrievalIntegrityError("accepted workbench pointer changed during read")
                self._workbench_identity = workbench_pin
                result["manifest_identity"]["sha256"] = workbench_pin
            if not result.get("results") and not result.get("coverage_gaps"):
                result["coverage_gaps"] = ["no_matching_accepted_records_not_proof_of_absence"]
            cursor = result.get("pagination", {}).get("next_cursor")
            if cursor is not None:
                result["pagination"]["next_cursor"] = self.cursors.encode(scope, cursor)
            return result

    def mcp_result(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        result = self.call(name, arguments)
        return {"content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
                "structuredContent": result, "isError": False}
