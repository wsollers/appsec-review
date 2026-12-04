"""Streaming and bounded-batch regressions for indexing.fts_worker.export_documents."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from appsec_review.indexing import fts_worker

SNAPSHOT = "a" * 64


class SinglePassShards(Iterable[Mapping[str, Any]]):
    """Single-pass shard descriptor stream."""

    def __init__(self, items: list[Mapping[str, Any]]) -> None:
        self._items = list(items)
        self.passes = 0

    def __iter__(self) -> Iterator[Mapping[str, Any]]:
        if self.passes >= 1:
            raise RuntimeError("shards iterable traversed more than once")
        self.passes += 1
        yield from self._items


def _write_fts_shard(path: Path, rows: list[tuple[str, str, str, str]]) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE VIRTUAL TABLE search_fts USING fts5("
            "identity UNINDEXED, name, path, text, tokenize='unicode61')"
        )
        conn.executemany(
            "INSERT INTO search_fts(identity, name, path, text) VALUES (?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {
        "name": "source",
        "shard_id": path.stem,
        "relative_path": path.name,
        "sha256": digest,
    }


def _reference_export(
    shard_rows: list[list[tuple[str, str, str, str]]],
) -> tuple[bytes, str, list[str]]:
    merged: dict[str, tuple[str, str, str]] = {}
    for rows in shard_rows:
        for identity, name, path, text in rows:
            merged[identity] = (name, path, text)
    lines = [
        json.dumps(
            {"identity": ident, "name": n[:4096], "path": p[:4096], "text": t},
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        + b"\n"
        for ident, (n, p, t) in sorted(merged.items())
    ]
    raw = b"".join(lines)
    terms = fts_worker._probe_terms(merged)
    return raw, hashlib.sha256(raw).hexdigest(), terms


def test_export_documents_streams_in_bounded_batches_and_collapses_cross_batch_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows_a = [
        (f"id:{idx:03d}", f"symbol_{idx:03d}", f"src/file_{idx}.c", f"alpha_{idx:03d} body")
        for idx in (9, 2, 7, 1, 5, 4, 8, 3)
    ]
    # Duplicate id:002 and id:008 across shards and batch boundaries (batch_size=3).
    rows_b = [
        ("id:008", "symbol_008", "src/file_8.c", "alpha_008 body"),
        ("id:006", "symbol_006", "src/file_6.c", "beta_006 body"),
        ("id:000", "symbol_000", "src/file_0.c", "gamma_000 body"),
        ("id:002", "symbol_002", "src/file_2.c", "alpha_002 body"),
    ]
    shard_a = _write_fts_shard(tmp_path / "shard_a.sqlite", rows_a)
    shard_b = _write_fts_shard(tmp_path / "shard_b.sqlite", rows_b)

    fetchmany_sizes: list[int] = []
    max_batch_returned = 0

    @contextmanager
    def _traced_open_shard(run_root: Path, shard: Mapping[str, Any]):  # type: ignore[no-untyped-def]
        raw_conn = sqlite3.connect(run_root / str(shard["relative_path"]))

        class _TracedCursor:
            def __init__(self, cur: sqlite3.Cursor) -> None:
                self._cur = cur

            def fetchmany(self, size: int = 1):  # type: ignore[no-untyped-def]
                nonlocal max_batch_returned
                fetchmany_sizes.append(size)
                chunk = self._cur.fetchmany(size)
                max_batch_returned = max(max_batch_returned, len(chunk))
                return chunk

            def fetchall(self):  # type: ignore[no-untyped-def]
                raise AssertionError("export_documents must not call fetchall()")

            def __iter__(self):  # type: ignore[no-untyped-def]
                raise AssertionError("export_documents must read bounded fetchmany() batches")

        class _TracedConn:
            def execute(self, sql: str, *args: Any):  # type: ignore[no-untyped-def]
                return _TracedCursor(raw_conn.execute(sql, *args))

        try:
            yield _TracedConn()
        finally:
            raw_conn.close()

    monkeypatch.setattr(fts_worker, "open_shard", _traced_open_shard)

    shards = SinglePassShards([shard_a, shard_b])
    dest = tmp_path / "out" / "documents.jsonl"
    result = fts_worker.export_documents(
        tmp_path,
        shards,
        dest,
        max_records=50,
        max_input_bytes=100_000,
        max_text_bytes=4096,
        batch_size=3,
    )

    expected_bytes, expected_sha, expected_terms = _reference_export([rows_a, rows_b])
    assert shards.passes == 1
    assert fetchmany_sizes and max(fetchmany_sizes) == 3
    assert max_batch_returned <= 3
    assert result == {
        "status": "exported",
        "record_count": 10,
        "input_sha256": expected_sha,
        "terms": expected_terms,
    }
    assert dest.read_bytes() == expected_bytes


def test_export_documents_enforces_exact_limits_and_conflicting_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    @contextmanager
    def _local_open_shard(run_root: Path, shard: Mapping[str, Any]):  # type: ignore[no-untyped-def]
        conn = sqlite3.connect(run_root / str(shard["relative_path"]))
        try:
            yield conn
        finally:
            conn.close()

    monkeypatch.setattr(fts_worker, "open_shard", _local_open_shard)

    # Empty input: zero shards and empty shard.
    empty_dest = tmp_path / "empty" / "documents.jsonl"
    empty_res = fts_worker.export_documents(
        tmp_path,
        SinglePassShards([]),
        empty_dest,
        max_records=5,
        max_input_bytes=1024,
        max_text_bytes=128,
        batch_size=2,
    )
    assert empty_res == {
        "status": "exported",
        "record_count": 0,
        "input_sha256": hashlib.sha256(b"").hexdigest(),
        "terms": [],
    }
    assert empty_dest.read_bytes() == b""

    rows = [
        (f"doc:{idx}", f"func_{idx}", f"pkg/m{idx}.py", "?" * 4)
        for idx in range(5)
    ]
    shard = _write_fts_shard(tmp_path / "five.sqlite", rows)
    expected_bytes, expected_sha, _ = _reference_export([rows])
    exact_byte_len = len(expected_bytes)
    exact_text_bytes = len(("?" * 4).encode("utf-8"))

    # Exact limit succeeds (records == 5, input_bytes == exact_byte_len, text_bytes == exact_text_bytes).
    ok_dest = tmp_path / "exact" / "documents.jsonl"
    ok_res = fts_worker.export_documents(
        tmp_path,
        [shard],
        ok_dest,
        max_records=5,
        max_input_bytes=exact_byte_len,
        max_text_bytes=exact_text_bytes,
        batch_size=2,
    )
    assert ok_res["status"] == "exported"
    assert ok_res["record_count"] == 5
    assert ok_res["input_sha256"] == expected_sha

    # limit + 1 (i.e. cap one below stream size) refuses without writing destination.
    for label, kwargs, expected_reason in (
        (
            "records",
            {"max_records": 4, "max_input_bytes": exact_byte_len, "max_text_bytes": exact_text_bytes},
            "4-record bound",
        ),
        (
            "input_bytes",
            {"max_records": 5, "max_input_bytes": exact_byte_len - 1, "max_text_bytes": exact_text_bytes},
            f"{exact_byte_len - 1}-byte bound",
        ),
        (
            "text_bytes",
            {"max_records": 5, "max_input_bytes": exact_byte_len, "max_text_bytes": exact_text_bytes - 1},
            "exceeds the text byte bound",
        ),
    ):
        refused_dest = tmp_path / f"refused_{label}" / "documents.jsonl"
        refused = fts_worker.export_documents(
            tmp_path,
            [shard],
            refused_dest,
            batch_size=2,
            **kwargs,
        )
        assert refused["status"] == "skipped"
        assert expected_reason in refused["reason"]
        assert not refused_dest.exists()

    # Conflicting duplicate across shards / batch boundaries refuses cleanly.
    conflict_shard = _write_fts_shard(
        tmp_path / "conflict.sqlite",
        [("doc:3", "func_3", "pkg/m3.py", "different text")],
    )
    conflict_dest = tmp_path / "conflict_out" / "documents.jsonl"
    conflict_res = fts_worker.export_documents(
        tmp_path,
        [shard, conflict_shard],
        conflict_dest,
        max_records=10,
        max_input_bytes=10_000,
        max_text_bytes=1024,
        batch_size=2,
    )
    assert conflict_res == {
        "status": "skipped",
        "reason": "conflicting accepted FTS identity doc:3",
    }
    assert not conflict_dest.exists()


def test_default_public_interface_streams_without_iterating_full_cursor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = [
        (f"id:{idx:04d}", f"sym_{idx:04d}", f"src/f_{idx}.c", f"token_{idx:04d} content")
        for idx in range(1_150)
    ]
    shard = _write_fts_shard(tmp_path / "large.sqlite", rows)
    max_chunk = 0

    @contextmanager
    def _traced_open_shard(run_root: Path, item: Mapping[str, Any]):  # type: ignore[no-untyped-def]
        raw_conn = sqlite3.connect(run_root / str(item["relative_path"]))

        class _TracedCursor:
            def __init__(self, cur: sqlite3.Cursor) -> None:
                self._cur = cur

            def fetchmany(self, size: int = 1):  # type: ignore[no-untyped-def]
                nonlocal max_chunk
                chunk = self._cur.fetchmany(size)
                max_chunk = max(max_chunk, len(chunk))
                return chunk

            def __iter__(self):  # type: ignore[no-untyped-def]
                raise AssertionError("export_documents must read bounded fetchmany() batches")

        class _TracedConn:
            def execute(self, sql: str, *args: Any):  # type: ignore[no-untyped-def]
                return _TracedCursor(raw_conn.execute(sql, *args))

        try:
            yield _TracedConn()
        finally:
            raw_conn.close()

    monkeypatch.setattr(fts_worker, "open_shard", _traced_open_shard)
    dest = tmp_path / "default_out" / "documents.jsonl"
    res = fts_worker.export_documents(
        tmp_path,
        [shard],
        dest,
        max_records=2_000,
        max_input_bytes=1_000_000,
        max_text_bytes=4096,
    )
    assert res["status"] == "exported"
    assert res["record_count"] == 1_150
    assert 0 < max_chunk <= 1_000
