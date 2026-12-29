"""Read-only access to the target source of the run: list files, read lines, search text.

Every answer comes from the bytes the run indexed. A file that changed since is not served.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Mapping
from contextlib import closing
from dataclasses import dataclass, field
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
from threading import Lock
from typing import Any
from urllib.parse import quote

from appsec_review.jobs.artifacts import SOURCE_FILES
from appsec_review.jobs.job_independent_review_club.dissection_scope import EVALUATOR_ROOTS, TARGET_GUIDANCE_RE
from appsec_review.jobs.job_lean_finding_verification.candidates import normalize_target_path
from appsec_review.retrieval.index import MAX_INDEXED_TEXT_CHARS
from appsec_review.retrieval.source_resolution import read_source_bytes, source_native
from appsec_review.retrieval.source_text import decode_source_lossy
from appsec_review.runtime.job import JobContext

from .findings import index_manifest

MAX_LINE_CHARS = 2000
MAX_MATCH_CHARS = 300
MAX_QUERY_CHARS = 200
MAX_FILE_BYTES = 32 * 1024 * 1024
CACHE_BYTES = 64 * 1024 * 1024

#: Guidance for agents, results of tools and lists of known problems are not source.
_NOT_SOURCE_RE = re.compile(
    r"(?i)(^|/)\x2e(?:git|claude|agents|codex|gemini)/|\x2esarif(?:\x2ejson)?$"
    r"|(^|/)[^/]*(?:answer[-_ ]?key|ground[-_ ]?truth|expected[-_ ]?findings?|known[-_ ]?vulnerabilit|"
    r"seeded[-_ ]?(?:bug|vulnerabilit)|planted[-_ ]?(?:bug|vulnerabilit))[^/]*$")


def is_target_source(path: str) -> bool:
    parts = {part.lower() for part in PurePosixPath(path).parts}
    return not (TARGET_GUIDANCE_RE.search(path) or _NOT_SOURCE_RE.search(path) or parts & set(EVALUATOR_ROOTS))


@dataclass(frozen=True, slots=True)
class SourceFile:
    path: str
    sha256: str
    size: int
    lines: int
    native: Mapping[str, Any]


class SourceTree:
    """The source files of one run. Safe to share between threads."""

    def __init__(self, files: Iterable[SourceFile], *, run_root: Path, target_root: Path,
                 target_snapshot: str, indexes: Iterable[Path] = ()) -> None:
        self.files = {item.path: item for item in sorted(files, key=lambda item: item.path)}
        self.run_root, self.target_root, self.target_snapshot = run_root, target_root, target_snapshot
        self.indexes = tuple(indexes)
        self._cache: OrderedDict[str, tuple[str, ...]] = OrderedDict()
        self._cached_bytes, self._lock = 0, Lock()

    def lines(self, path: str) -> tuple[str, ...]:
        with self._lock:
            if path in self._cache:
                self._cache.move_to_end(path)
                return self._cache[path]
        item = self.files[path]
        data = read_source_bytes(self.run_root, self.target_root, target_snapshot=self.target_snapshot,
                                 path=path, sha256=item.sha256, native=item.native, limit=MAX_FILE_BYTES)
        text = decode_source_lossy(data)
        # Only \n ends a line here, as in the index; str.splitlines() would also split at form feeds.
        lines = tuple(line.removesuffix("\r") for line in text.removesuffix("\n").split("\n")) if text else ()
        with self._lock:
            if path not in self._cache and item.size <= CACHE_BYTES // 4:
                self._cache[path] = lines
                self._cached_bytes += item.size
                while self._cached_bytes > CACHE_BYTES:
                    old, _ = self._cache.popitem(last=False)
                    self._cached_bytes -= self.files[old].size
        return lines

    def similar(self, path: str) -> list[str]:
        name = PurePosixPath(path).name.lower()
        return [known for known in self.files if PurePosixPath(known).name.lower() == name][:5]

    def candidates(self, query: str) -> list[str]:
        """Files that can contain the text: by the index where it holds the whole file, else all."""
        if not self.indexes:
            return list(self.files)
        found, complete = set(), set()
        for index in self.indexes:
            with closing(_open(index)) as database:
                for path, whole, characters, hit in database.execute(
                        "SELECT native_id, length(CAST(text AS BLOB)), length(text), instr(lower(text), lower(?)) > 0 "
                        "FROM entities WHERE kind = 'source_file'", (query,)):
                    item = self.files.get(path)
                    if item is None:
                        continue
                    if whole >= item.size and characters < MAX_INDEXED_TEXT_CHARS:
                        complete.add(path)
                    if hit:
                        found.add(path)
        return [path for path in self.files if path in found or path not in complete]


def _open(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{quote(str(path))}?mode=ro", uri=True)


def _source_rows(index: Path) -> Iterable[SourceFile]:
    with closing(_open(index)) as database:
        for path, payload, sha256, size, lines in database.execute(
                "SELECT e.native_id, e.payload_json, l.file_sha256, l.end_byte, l.end_line FROM entities e "
                "JOIN locations l ON l.entity_id = e.identity WHERE e.kind = 'source_file'"):
            clean = normalize_target_path(path)
            if clean != path or not sha256 or not is_target_source(path):
                continue
            native = source_native(json.loads(payload) if payload else {})
            yield SourceFile(path, sha256, int(size or 0), int(lines or 0), native)


def open_source_tree(job: JobContext) -> SourceTree | None:
    """The indexed source of this run, or None when the run has none."""
    manifest = index_manifest(job)
    if manifest is None:
        return None
    document = json.loads(Path(manifest).read_text(encoding="utf-8"))
    root, snapshot = document.get("target_root"), document.get("target_snapshot")
    if not isinstance(root, str) or not isinstance(snapshot, str) or not Path(root).is_dir():
        return None
    try:
        indexes = [item.path for item in job.sqlite_inputs(SOURCE_FILES)]
    except FileNotFoundError:
        return None
    files = {row.path: row for index in indexes for row in _source_rows(index)}
    if not files:
        return None
    return SourceTree(files.values(), run_root=Path(job.run_root), target_root=Path(root),
                      target_snapshot=snapshot, indexes=indexes)


def tool_catalog(max_window_lines: int = 240, max_search_matches: int = 60,
                 max_listed_files: int = 200) -> list[dict[str, Any]]:
    """What the agent may ask for."""
    text = {"type": "string", "maxLength": MAX_QUERY_CHARS}
    line = {"type": "integer", "minimum": 1}
    return [
        {"name": "list_paths", "description": (
            "List files of the target, with their number of lines. Give a part of the path, or an empty "
            f"string for all. At most {max_listed_files} files per answer."),
         "parameters": {"type": "object", "required": ["contains"], "properties": {"contains": text}}},
        {"name": "read_lines", "description": (
            f"Read numbered lines of one file, at most {max_window_lines} per request."),
         "parameters": {"type": "object", "required": ["path", "start_line", "end_line"], "properties": {
             "path": {"type": "string", "maxLength": 512}, "start_line": line, "end_line": line}}},
        {"name": "search_text", "description": (
            "Find the lines that contain a text, literally and without regard to upper and lower case, in all "
            "files or in those whose path contains a given part. "
            f"At most {max_search_matches} lines per answer. A line of more than {MAX_MATCH_CHARS} characters "
            "is cut and marked with cut; read it with read_lines before you name it as a place."),
         "parameters": {"type": "object", "required": ["text"], "properties": {
             "text": {**text, "minLength": 2}, "path_contains": text}}},
    ]


@dataclass(slots=True)
class SourceDesk:
    """What one agent may ask for, and what it was shown. One per finding."""

    tree: SourceTree
    max_window_lines: int = 240
    max_search_matches: int = 60
    max_listed_files: int = 200
    shown: dict[str, list[tuple[int, int]]] = field(default_factory=dict)

    def answer(self, request: Any) -> dict[str, Any]:
        tool = request.get("tool") if isinstance(request, Mapping) else None
        given = request.get("parameters") if isinstance(request, Mapping) else None
        handler = {"list_paths": self._list, "read_lines": self._read, "search_text": self._search}.get(str(tool))
        if handler is None or not isinstance(given, Mapping):
            return _denied("unknown_tool", "name one of the listed tools and give its parameters")
        try:
            return handler(given)
        except (OSError, ValueError, sqlite3.Error):
            return _denied("source_unavailable", "that source can't be read in this run")

    def was_shown(self, path: str, start: int, end: int) -> bool:
        """Whether every one of these lines was shown, in one window or several."""
        for first, last in sorted(self.shown.get(path, ())):
            if first > start:
                return False
            start = max(start, last + 1)
            if start > end:
                return True
        return False

    def _list(self, given: Mapping[str, Any]) -> dict[str, Any]:
        part = given.get("contains", "")
        if not isinstance(part, str) or len(part) > MAX_QUERY_CHARS:
            return _denied("malformed_request", "give a part of the path, or an empty string")
        found = [item for path, item in self.tree.files.items() if part.lower() in path.lower()]
        return {"status": "ok", "tool": "list_paths", "total": len(found),
                "files": [{"path": item.path, "lines": item.lines} for item in found[:self.max_listed_files]]}

    def _read(self, given: Mapping[str, Any]) -> dict[str, Any]:
        path, start, end = given.get("path"), given.get("start_line"), given.get("end_line")
        if not isinstance(path, str) or type(start) is not int or type(end) is not int or not 1 <= start <= end:
            return _denied("malformed_request", "give path, start_line and end_line, with 1 <= start_line <= end_line")
        clean = normalize_target_path(path) or ""
        if clean not in self.tree.files:
            return {**_denied("no_such_file", "the target has no source file with that path"),
                    "files_with_that_name": self.tree.similar(path)}
        lines = self.tree.lines(clean)
        if start > len(lines):
            return _denied("no_such_lines", f"that file has {len(lines)} lines")
        end = min(end, len(lines), start + self.max_window_lines - 1)
        self.shown.setdefault(clean, []).append((start, end))
        return {"status": "ok", "tool": "read_lines", "path": clean, "start_line": start, "end_line": end,
                "total_lines": len(lines),
                "text": "\n".join(f"{number}| {_cut(lines[number - 1], MAX_LINE_CHARS)}" for number in range(start, end + 1))}

    def _search(self, given: Mapping[str, Any]) -> dict[str, Any]:
        text, part = given.get("text"), given.get("path_contains", "")
        if (not isinstance(text, str) or not 2 <= len(text) <= MAX_QUERY_CHARS or "\n" in text
                or not isinstance(part, str) or len(part) > MAX_QUERY_CHARS):
            return _denied("malformed_request", f"give a text of 2 to {MAX_QUERY_CHARS} characters on one line")
        matches, more = [], False
        for path in self.tree.candidates(text):
            if part.lower() not in path.lower():
                continue
            for number, line in enumerate(self.tree.lines(path), 1):
                if text.lower() not in line.lower():
                    continue
                if len(matches) == self.max_search_matches:
                    more = True
                    break
                line = line.strip()
                match = {"path": path, "line": number, "text": _cut(line, MAX_MATCH_CHARS)}
                if len(line) > MAX_MATCH_CHARS:
                    match["cut"] = True
                else:
                    self.shown.setdefault(path, []).append((number, number))
                matches.append(match)
            if more:
                break
        return {"status": "ok", "tool": "search_text", "matches": matches, "more_matches_exist": more}


def _cut(line: str, limit: int) -> str:
    return line if len(line) <= limit else f"{line[:limit]} [the rest of this line is not shown]"


def _denied(code: str, reason: str) -> dict[str, Any]:
    return {"status": "denied", "code": code, "reason": reason}
