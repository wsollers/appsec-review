from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack
import hashlib
import heapq
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import tempfile
from typing import Any

from appsec_review.indexing.store import open_shard, shard_key
from appsec_review.storage import atomic_json, file_sha256


TOOL_ID = "tool-sqlite-fts"
EXECUTABLE = "/opt/tool/bin/sqlite-fts"
DOCUMENT_SCHEMA = "appsec-review/sqlite-fts-documents/1"
RECEIPT_SCHEMA = "appsec-review/sqlite-fts-validation/1"
MODES = ("disabled", "optional", "required")
DEFAULT_EXPORT_BATCH_SIZE = 1_000
_WRITE_FLUSH_BYTES = 65_536
_TERM = re.compile(r"[A-Za-z][A-Za-z0-9_]{3,31}")
_SENSITIVE_VALUE = re.compile(r"(?i)\b(?:password|passwd|token|secret|api[_-]?key|credential)\s*[:=]\s*\S+")


class FtsValidationError(RuntimeError):
    """The image-built FTS disagrees with the accepted in-process shards in ``required`` mode."""


def _iter_ordered_shard_rows(
    database: sqlite3.Connection, batch_size: int
) -> Iterator[tuple[str, int, str, str, str]]:
    cursor = database.execute("SELECT identity, name, path, text FROM search_fts ORDER BY identity")
    seq = 0
    while True:
        chunk = cursor.fetchmany(batch_size)
        if not chunk:
            break
        for row in chunk:
            yield (str(row[0]), seq, str(row[1]), str(row[2] or ""), str(row[3]))
            seq += 1


def _collect_probe_terms(seen: list[str], name: str, text: str, count: int = 5) -> None:
    if len(seen) >= count:
        return
    for term in _TERM.findall(name + " " + text):
        lowered = term.lower()
        if lowered not in seen:
            seen.append(lowered)
            if len(seen) >= count:
                return


def export_documents(
    run_root: Path,
    shards: Iterable[Mapping[str, Any]],
    destination: Path,
    *,
    max_records: int,
    max_input_bytes: int,
    max_text_bytes: int,
    batch_size: int = DEFAULT_EXPORT_BATCH_SIZE,
) -> dict[str, Any]:
    """Write sanitized, bounded FTS documents in identity order; refuse instead of truncating."""
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
        raise ValueError("FTS export batch size must be a positive integer")
    if max_input_bytes < 0:
        return {"status": "skipped", "reason": f"document stream exceeds the {max_input_bytes}-byte bound"}

    input_bytes = 0
    record_count = 0
    digest = hashlib.sha256()
    probe_terms: list[str] = []
    prev_identity: str | None = None
    prev_value: tuple[str, str, str] | None = None
    buffer = bytearray()
    created_dirs: list[Path] = []
    temp_fd: int | None = None
    temp_path: Path | None = None

    def _ensure_temp_file() -> int:
        nonlocal temp_fd, temp_path
        if temp_fd is not None:
            return temp_fd
        missing: list[Path] = []
        cur_dir = destination.parent
        while not cur_dir.exists():
            missing.append(cur_dir)
            cur_dir = cur_dir.parent
        for folder in reversed(missing):
            folder.mkdir(exist_ok=True)
            created_dirs.append(folder)
        fd, raw_tmp = tempfile.mkstemp(prefix=".fts-export-", dir=destination.parent)
        temp_fd = fd
        temp_path = Path(raw_tmp)
        return fd

    def _cleanup_aborted() -> None:
        nonlocal temp_fd, temp_path
        if temp_fd is not None:
            try:
                os.close(temp_fd)
            except OSError:
                pass
            temp_fd = None
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
            temp_path = None
        for folder in reversed(created_dirs):
            try:
                folder.rmdir()
            except OSError:
                break

    try:
        with ExitStack() as stack:
            streams: list[Iterator[tuple[int, str, int, str, str, str]]] = []
            for shard_index, shard in enumerate(shards):
                database = stack.enter_context(open_shard(run_root, shard))
                streams.append(
                    (shard_index, ident, seq, name, path, text)
                    for ident, seq, name, path, text in _iter_ordered_shard_rows(database, batch_size)
                )
            merged = heapq.merge(*streams, key=lambda item: (item[1], item[0], item[2]))
            for _shard_idx, identity, _seq, name, path, text in merged:
                if _SENSITIVE_VALUE.search(name) or _SENSITIVE_VALUE.search(text):
                    _cleanup_aborted()
                    return {
                        "status": "skipped",
                        "reason": "accepted FTS text contains a sensitive key/value pattern; image export refused",
                    }
                if len(text.encode("utf-8")) > max_text_bytes:
                    _cleanup_aborted()
                    return {"status": "skipped", "reason": f"document {identity} exceeds the text byte bound"}
                value = (name, path, text)
                if prev_identity == identity:
                    if value != prev_value:
                        _cleanup_aborted()
                        return {"status": "skipped", "reason": f"conflicting accepted FTS identity {identity}"}
                    continue
                logical = PurePosixPath(path) if path else None
                if logical is not None and (logical.is_absolute() or ".." in logical.parts or "\\" in path):
                    _cleanup_aborted()
                    return {"status": "skipped", "reason": f"document {identity} has a non-logical path"}
                if record_count >= max_records:
                    _cleanup_aborted()
                    return {"status": "skipped", "reason": f"documents exceed the {max_records}-record bound"}
                encoded = (
                    json.dumps(
                        {"identity": identity, "name": name[:4096], "path": path[:4096], "text": text},
                        sort_keys=True,
                        ensure_ascii=False,
                    ).encode("utf-8")
                    + b"\n"
                )
                input_bytes += len(encoded)
                if input_bytes > max_input_bytes:
                    _cleanup_aborted()
                    return {"status": "skipped", "reason": f"document stream exceeds the {max_input_bytes}-byte bound"}
                prev_identity = identity
                prev_value = value
                record_count += 1
                digest.update(encoded)
                _collect_probe_terms(probe_terms, name, text)
                buffer.extend(encoded)
                if len(buffer) >= _WRITE_FLUSH_BYTES:
                    os.write(_ensure_temp_file(), buffer)
                    buffer.clear()

        fd = _ensure_temp_file()
        if buffer:
            os.write(fd, buffer)
            buffer.clear()
        os.close(fd)
        temp_fd = None
        assert temp_path is not None
        os.replace(temp_path, destination)
        temp_path = None
        return {
            "status": "exported",
            "record_count": record_count,
            "input_sha256": digest.hexdigest(),
            "terms": probe_terms,
        }
    except BaseException:
        _cleanup_aborted()
        raise

def _probe_terms(rows: Mapping[str, tuple[str, str, str]], count: int = 5) -> list[str]:
    seen: list[str] = []
    for identity in sorted(rows):
        for term in _TERM.findall(rows[identity][0] + " " + rows[identity][2]):
            lowered = term.lower()
            if lowered not in seen:
                seen.append(lowered)
            if len(seen) >= count:
                return seen
    return seen


def _matches(database: sqlite3.Connection, term: str) -> set[str]:
    return {str(row[0]) for row in database.execute(
        "SELECT identity FROM search_fts WHERE search_fts MATCH ?", ('"' + term.replace('"', '""') + '"',))}


def validate_shards(run_root: Path, scratch: Path, shards: Sequence[Mapping[str, Any]], *, mode: str,
                    expected_image_id: str | None, executor_factory: Callable[[], Any],
                    request_type: Any, max_records: int, max_input_bytes: int,
                    max_text_bytes: int) -> dict[str, Any]:
    """Return a validation receipt; never alters accepted shards."""
    if mode not in MODES:
        raise ValueError(f"invalid FTS image validation mode: {mode}")
    shard_refs = [{"name": key[0], "shard_id": key[1], "sha256": str(item["sha256"])}
                  for item, key in ((item, shard_key(item)) for item in shards)]
    receipt: dict[str, Any] = {"schema": RECEIPT_SCHEMA, "tool_id": TOOL_ID, "mode": mode,
                               "expected_image_id": expected_image_id, "shards": shard_refs, "gaps": []}

    def finish(status: str, gap: str | None = None, **values: Any) -> dict[str, Any]:
        receipt.update(status=status, **values)
        if gap:
            receipt["gaps"].append(gap)
        scratch.mkdir(parents=True, exist_ok=True)
        path = scratch / "receipt.json"
        atomic_json(path, receipt)
        receipt["receipt"] = {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path)}
        if status in {"mismatch", "unavailable", "skipped"} and mode == "required":
            raise FtsValidationError("; ".join(receipt["gaps"]) or "required FTS image validation did not complete")
        return receipt

    if mode == "disabled":
        return finish("disabled", "image-backed FTS validation disabled by configuration; in-process FTS5 only")
    if not shards:
        return finish("skipped", "no shard was published by this job to validate")
    documents = scratch / "input" / "documents.jsonl"
    exported = export_documents(run_root, shards, documents, max_records=max_records,
                                max_input_bytes=max_input_bytes, max_text_bytes=max_text_bytes)
    if exported["status"] != "exported":
        return finish("skipped", f"image-backed FTS validation skipped: {exported['reason']}")
    documents.chmod(0o444)
    steps: list[dict[str, Any]] = []
    try:
        executor = executor_factory()
        def run(name: str, argv: tuple[str, ...], target: Path) -> tuple[Any, str]:
            result = executor.execute(request_type(TOOL_ID, (EXECUTABLE, *argv), target, scratch / name,
                                                   working_directory="/scratch"))
            stdout = (run_root / result.stdout_path).read_text(encoding="utf-8", errors="replace").strip()
            steps.append({"step": name, "exit_code": result.exit_code, "timed_out": result.timed_out,
                          "image_id": result.image_id, "execution_receipt": result.receipt_path})
            if expected_image_id is not None and result.image_id != expected_image_id:
                raise ValueError(f"{TOOL_ID} image id {result.image_id} differs from the pinned catalog id")
            if result.exit_code != 0 or result.timed_out or result.oom_killed:
                raise RuntimeError(f"{TOOL_ID} {name} failed (exit {result.exit_code})")
            return result, stdout

        _, probe = run("probe", ("probe",), documents.parent)
        if not probe.startswith("FTS5 ready"):
            return finish("unavailable", "image FTS5 capability probe did not report readiness", steps=steps)
        limits = ("--max-records", str(max_records), "--max-input-bytes", str(max_input_bytes),
                  "--max-text-bytes", str(max_text_bytes + 16))
        _, built = run("build", ("build", "--input", "/target/documents.jsonl", "--input-root", "/target",
                                 "--output", "/scratch/search.sqlite", "--output-root", "/scratch", *limits),
                       documents.parent)
        _, verified = run("verify", ("verify", "--index", "/target/search.sqlite", "--input-root", "/target"),
                          scratch / "build")
    except (RuntimeError, ValueError, OSError) as exc:
        return finish("unavailable", f"image-backed FTS validation unavailable: {exc}", steps=steps)
    try:
        build_report = json.loads(built.splitlines()[-1])
        verify_report = json.loads(verified.splitlines()[-1])
        if not isinstance(build_report, dict) or not isinstance(verify_report, dict):
            raise ValueError("tool reports must be objects")
    except (IndexError, ValueError, TypeError) as exc:
        return finish("unavailable", f"image-backed FTS validation returned an invalid report "
                      f"({type(exc).__name__})", steps=steps)
    output = scratch / "build" / "search.sqlite"
    gaps: list[str] = []
    if build_report.get("record_count") != exported["record_count"] or \
            verify_report.get("record_count") != exported["record_count"]:
        gaps.append("image FTS record count differs from the accepted shard documents")
    if build_report.get("input_sha256") != exported["input_sha256"]:
        gaps.append("image FTS input hash differs from the exported document stream")
    probes: list[dict[str, Any]] = []
    try:
        with sqlite3.connect(f"file:{output.as_posix()}?mode=ro&immutable=1", uri=True) as image_db:
            for term in exported["terms"]:
                expected: set[str] = set()
                for shard in shards:
                    with open_shard(run_root, shard) as database:
                        expected |= _matches(database, term)
                actual = _matches(image_db, term)
                probes.append({"term": term, "expected": len(expected), "actual": len(actual),
                               "equal": expected == actual})
                if expected != actual:
                    gaps.append(f"probe term {term!r} returns different identities from the image FTS")
        output_sha256 = file_sha256(output)
    except (OSError, sqlite3.Error) as exc:
        return finish("unavailable", f"image-backed FTS validation output is unreadable "
                      f"({type(exc).__name__})", steps=steps)
    values = {"steps": steps, "image_id": steps[-1]["image_id"] if steps else None,
              "sqlite_version": build_report.get("sqlite_version"), "record_count": exported["record_count"],
              "input_sha256": exported["input_sha256"], "probes": probes,
              "secret_pattern_documents": 0,
              "output": {"path": output.relative_to(run_root).as_posix(), "sha256": output_sha256}}
    if gaps:
        receipt["gaps"].extend(gaps)
        return finish("mismatch", None, **values)
    return finish("verified", None, **values)


def receipt_summary(receipt: Mapping[str, Any]) -> dict[str, Any]:
    return {key: receipt.get(key) for key in ("status", "mode", "tool_id", "image_id", "expected_image_id",
                                               "sqlite_version", "record_count", "input_sha256", "gaps", "secret_pattern_documents")}


__all__ = ["FtsValidationError", "MODES", "TOOL_ID", "receipt_summary", "validate_shards"]
