"""Who may read the index of Lean results, and what happens when someone else asks for it.

Reviewers and proof-search agents must not see earlier Lean results: they could copy an answer, and
nobody could tell afterwards whether Lean added anything. So access is denied unless the reader is in
``ALLOWED``. A denied request gets the answer an unknown name gets, never ends a job, cell or attempt,
and leaves one line in ``ISSUE_LOG`` for the operator.

This module imports only the standard library, so that every layer that has to ask can import it.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import threading
from typing import Any

JOB_ID = "job_lean_coverage_indexing"
TOOL = "query_lean_coverage"
INDEX = "lean_coverage"

#: The read-only operator tools, used by a person or an agent after a run.
OPERATOR = "operator"

#: The one list of readers. Never add a job that finds, ranks, reviews, challenges or judges findings, or
#: that writes, checks or proves Lean statements. Before adding a job, check that nothing it writes can
#: reach such a job, in this run or a later one. That is why ``job_lean_round_record`` must not join: later
#: runs hand its records to the jobs that write, check and prove Lean statements.
ALLOWED = frozenset({OPERATOR, "job_detailed_finding_report", "job_final_report_publication"})

#: Jobs whose outputs only ``ALLOWED`` may read, and which are left out of every list of jobs that a
#: reviewer can query.
PRIVATE_JOBS = frozenset({JOB_ID})

ISSUE_SCHEMA = "appsec-review/private-index-issue/1"
ISSUE_LOG = "data/access-issues/private-index.jsonl"

_LOG = logging.getLogger(__name__)
_HIDDEN_NAMES = frozenset({TOOL, INDEX, JOB_ID})
_INDEX_PARAMETERS = frozenset({"index", "indexes", "indices", "dataset", "job", "job_id"})
_KINDS = frozenset({"tool", "index", "grant", "direct_open"})
_WHO = ("role", "attempt", "cell_id", "turn")
_MAX_LOG_BYTES = 16 * 1024 * 1024

_runs: dict[str, tuple[Path, dict[str, str]]] = {}
_runs_lock = threading.Lock()


def may_read(reader: str | None) -> bool:
    return reader in ALLOWED


def is_private(job_id: str) -> bool:
    return job_id in PRIVATE_JOBS


def _normal(name: object) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") if isinstance(name, str) else ""


def is_hidden_name(name: object) -> bool:
    """True for the tool, index or job name, also with a client prefix such as ``mcp__server__``."""
    text = _normal(name)
    return text in _HIDDEN_NAMES or text.endswith("_" + TOOL)


def asked_for(tool: object, arguments: object = None) -> str | None:
    """``"tool"`` or ``"index"`` when a request names the hidden index, otherwise None.

    Only names count. A search for the text ``lean_coverage`` in the target is an ordinary search.
    """
    if is_hidden_name(tool):
        return "tool"
    if isinstance(arguments, Mapping):
        for key, value in arguments.items():
            if _normal(key) not in _INDEX_PARAMETERS:
                continue
            values = value if isinstance(value, (list, tuple, set, frozenset)) else (value,)
            if any(is_hidden_name(item) for item in values):
                return "index"
    return None


def register_job(run_id: str, run_root: Path, job_id: str, attempt: str) -> None:
    """Remember where a job of this process writes, for code that only knows the run id."""
    with _runs_lock:
        known = _runs.get(run_id)
        jobs = dict(known[1]) if known is not None and known[0] == Path(run_root) else {}
        jobs[job_id] = attempt
        _runs[run_id] = (Path(run_root), jobs)


def drop_grants(run_id: str, tools: Iterable[str], indexes: Iterable[str], *,
                job_id: str | None = None, role: str | None = None, package_id: str | None = None,
                ) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The grants without the hidden names. A dropped grant is logged, and the cell runs without it."""
    tools, indexes = tuple(tools), tuple(indexes)
    dropped = sorted({name for name in (*tools, *indexes) if is_hidden_name(name)})
    if not dropped:
        return tools, indexes
    with _runs_lock:
        run_root = _runs.get(run_id, (None,))[0]
    record_issue(run_root, job_id=job_id, asked="grant", request=dropped, role=role, cell_id=package_id)
    return (tuple(name for name in tools if not is_hidden_name(name)),
            tuple(name for name in indexes if not is_hidden_name(name)))


def _known(run_root: Path | None, job_id: str | None) -> tuple[str | None, str | None]:
    """The job, if this process runs only one in the run, and its attempt."""
    with _runs_lock:
        jobs = next((jobs for root, jobs in _runs.values() if run_root is not None and root == Path(run_root)), {})
    if job_id is None and len(jobs) == 1:
        job_id = next(iter(jobs))
    return job_id, jobs.get(job_id or "")


def record_issue(run_root: Path | None, *, job_id: str | None, asked: str, request: object,
                 role: str | None = None, attempt: str | int | None = None, cell_id: str | None = None,
                 turn: int | None = None) -> None:
    """Append one issue. It never raises, so that a violation can never stop the job that made it.

    The request is stored as a hash only: a query can quote target source.
    """
    try:
        job_id, known_attempt = _known(run_root, job_id)
        attempt = known_attempt if attempt is None else attempt
        body = json.dumps(request, sort_keys=True, default=str, ensure_ascii=False)
        record = {
            "schema": ISSUE_SCHEMA,
            "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "job_id": str(job_id or "unknown")[:128],
            "role": None if role is None else str(getattr(role, "value", role))[:128],
            "attempt": None if attempt is None else str(attempt)[:128],
            "cell_id": None if cell_id is None else str(cell_id)[:256],
            "turn": turn if type(turn) is int else None,
            "asked": asked if asked in _KINDS else "tool",
            "request_sha256": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
        }
        if run_root is None:
            _LOG.warning("private index issue without a run folder: %s", json.dumps(record, sort_keys=True))
            return
        path = Path(run_root) / ISSUE_LOG
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, 0o600)
        try:
            # One write call for the whole line, so that lines of parallel jobs do not mix.
            os.write(descriptor, (json.dumps(record, sort_keys=True) + "\n").encode())
        finally:
            os.close(descriptor)
    except Exception:  # noqa: BLE001 - see the docstring
        _LOG.warning("a private index issue could not be written", exc_info=True)


def log_request(run_root: Path | None, tool: object, arguments: object, *, job_id: str | None = None,
                role: str | None = None) -> None:
    """Log a tool call if it asks for the index. The caller then answers it like any unknown name."""
    asked = asked_for(tool, arguments)
    if asked is not None:
        record_issue(run_root, job_id=job_id, asked=asked, request=[tool, arguments], role=role)


def _lines(path: Path) -> Iterator[Any]:
    with path.open("rb") as stream:
        for line in stream.read(_MAX_LOG_BYTES).splitlines():
            try:
                yield json.loads(line)
            except ValueError:
                yield None


def read_issues(run_root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """The logged issues, one row for each caller and request with how often it asked, and any gaps."""
    path = Path(run_root) / ISSUE_LOG
    if path.is_symlink() or not path.is_file():
        return [], ["the issue log is not a regular file"] if path.is_symlink() or path.exists() else []
    gaps = ["the issue log is cut off"] if path.stat().st_size > _MAX_LOG_BYTES else []
    rows: dict[tuple[Any, ...], dict[str, Any]] = {}
    unreadable = 0
    for line in _lines(path):
        if not isinstance(line, dict) or line.get("schema") != ISSUE_SCHEMA:
            unreadable += 1
            continue
        key = tuple(line.get(name) for name in ("job_id", *_WHO[:3], "asked", "request_sha256"))
        time = str(line.get("time"))
        row = rows.setdefault(key, {
            **{name: line.get(name) for name in ("job_id", *_WHO[:3], "asked", "request_sha256")},
            "count": 0, "first_time": time, "last_time": time})
        row["count"] += 1
        row["first_time"], row["last_time"] = min(row["first_time"], time), max(row["last_time"], time)
    if unreadable:
        gaps.append(f"{unreadable} lines of the issue log cannot be read")
    return sorted(rows.values(), key=lambda row: (row["first_time"], json.dumps(row, sort_keys=True))), gaps
