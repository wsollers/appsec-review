"""Unit regressions for streaming, bounded-batch EPSS feed normalization."""
from __future__ import annotations

import contextlib
import gzip
import hashlib
from pathlib import Path
import sqlite3
from typing import Any, Iterable, Iterator

import pytest

from appsec_review.jobs.job_third_party_data_sync.publication import verify_current
from appsec_review.jobs.job_third_party_data_sync.steps.epss_sync import feed as epss_feed
from tests.fixtures.reference_feeds import EPSS_URL, epss_settings


def _gzip_csv(text: str) -> bytes:
    return gzip.compress(text.encode("utf-8"), mtime=0)


def _fetched_gz(work: Path, payload: bytes, name: str = "epss_scores.csv.gz") -> dict[str, Any]:
    work.mkdir(parents=True, exist_ok=True)
    source = work / name
    source.write_bytes(payload)
    return {
        "schema": "appsec-review/epss-fetch/1",
        "source": {
            "url": EPSS_URL,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload),
            "etag": None,
            "last_modified": None,
            "retrieved_at": "2026-10-12T00:00:00.000Z",
            "path": str(source),
            "expected_sha256": None,
        },
    }


def _synthetic_rows(count: int) -> list[tuple[str, float, float]]:
    return [
        (
            f"CVE-2026-{(idx * 7919) % 100000:05d}",
            round(((idx * 37) % 10000) / 10000.0, 5),
            round(((idx * 91) % 10000) / 10000.0, 5),
        )
        for idx in range(1, count + 1)
    ]


def _csv_text(
    rows: Iterable[tuple[str, float, float]],
    *,
    score_date: str = "2026-10-11T12:55:00Z",
    model_version: str = "v2025.03.14",
    bom: bool = False,
    line_ending: str = "\n",
    blank_every: int = 0,
) -> str:
    prefix = "\ufeff" if bom else ""
    lines = [f"{prefix}#model_version:{model_version},score_date:{score_date}", "cve,epss,percentile"]
    for idx, (cve, score, pct) in enumerate(rows, start=1):
        if blank_every and idx % blank_every == 0:
            lines.append("")
        lines.append(f"{cve},{score:.5f},{pct:.5f}")
    return line_ending.join(lines) + line_ending


def _reference_sqlite_bytes(
    tmp_path: Path,
    rows: Iterable[tuple[str, float, float]],
    *,
    score_date: str = "2026-10-11T12:55:00Z",
    model_version: str = "v2025.03.14",
) -> bytes:
    ref_db = tmp_path / "reference_epss.sqlite"
    by_cve = {
        cve: (cve, float(f"{score:.5f}"), float(f"{pct:.5f}"), score_date[:10], model_version)
        for cve, score, pct in rows
    }
    with contextlib.closing(sqlite3.connect(ref_db)) as conn:
        conn.executescript("""
            PRAGMA journal_mode=DELETE;
            CREATE TABLE epss(cve_id TEXT PRIMARY KEY, epss REAL NOT NULL, percentile REAL NOT NULL,
                              score_date TEXT NOT NULL, model_version TEXT NOT NULL);
            CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        conn.executemany("INSERT INTO epss VALUES (?, ?, ?, ?, ?)", (by_cve[key] for key in sorted(by_cve)))
        conn.executemany(
            "INSERT INTO metadata VALUES (?, ?)",
            (
                ("schema", epss_feed.INDEX_SCHEMA),
                ("record_count", str(len(by_cve))),
                ("model_version", model_version),
                ("score_date", score_date),
            ),
        )
        conn.commit()
    return ref_db.read_bytes()


class _SinglePassGzipRecorder:
    """Wraps a real GzipFile to record read sizes/bytes and forbid rewinding."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.read_args: list[int | None] = []
        self.total_bytes = 0
        self._started = False

    def read(self, size: int | None = -1) -> bytes:
        self._started = True
        self.read_args.append(size)
        chunk = self._inner.read(size)
        self.total_bytes += len(chunk)
        return chunk

    def read1(self, size: int = -1) -> bytes:
        self._started = True
        self.read_args.append(size)
        chunk = self._inner.read1(size)
        self.total_bytes += len(chunk)
        return chunk

    def readinto(self, b: Any) -> int:
        self._started = True
        mv = memoryview(b)
        self.read_args.append(len(mv))
        n = self._inner.readinto(mv)
        if n:
            self.total_bytes += n
        return n

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def seek(self, offset: int, whence: int = 0) -> int:
        if self._started:
            raise AssertionError("EPSS stream must be consumed in a single forward pass")
        return self._inner.seek(offset, whence)

    def __enter__(self) -> "_SinglePassGzipRecorder":
        self._inner.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        return self._inner.__exit__(exc_type, exc, tb)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _OneShotBatchIterator(Iterator[Any]):
    """Iterator that fails if re-iterated and records exact batch size."""

    def __init__(self, items: list[Any]) -> None:
        self._items = items
        self._index = 0
        self._iterated = False

    def __iter__(self) -> "_OneShotBatchIterator":
        if self._iterated:
            raise AssertionError("Batch sequence was iterated more than once")
        self._iterated = True
        return self

    def __next__(self) -> Any:
        if self._index >= len(self._items):
            raise StopIteration
        item = self._items[self._index]
        self._index += 1
        return item


class _RecordingConnectionProxy:
    """Forwards to a real sqlite3.Connection while recording executemany batch sizes."""

    def __init__(self, inner: sqlite3.Connection, batch_sizes: list[tuple[str, int]],
                 fail_on_sql: str | None = None) -> None:
        self._inner = inner
        self._batch_sizes = batch_sizes
        self._fail_on_sql = fail_on_sql

    def executemany(self, sql: str, seq_of_parameters: Iterable[Any]) -> sqlite3.Cursor:
        if self._fail_on_sql and self._fail_on_sql in sql:
            raise sqlite3.OperationalError("simulated SQLite write failure")
        materialized = list(seq_of_parameters)
        self._batch_sizes.append((sql, len(materialized)))
        return self._inner.executemany(sql, _OneShotBatchIterator(materialized))

    def __enter__(self) -> "_RecordingConnectionProxy":
        self._inner.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        return self._inner.__exit__(exc_type, exc, tb)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def test_normalize_streams_chunks_and_inserts_bounded_single_pass_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = _synthetic_rows(2_400)
    csv_payload = _csv_text(rows, bom=True, line_ending="\r\n", blank_every=250)
    fetched = _fetched_gz(tmp_path / "work", _gzip_csv(csv_payload))
    settings = epss_settings(tmp_path / "feed")

    recorders: list[_SinglePassGzipRecorder] = []
    real_gzip_open = gzip.open

    def wrapped_gzip_open(*args: Any, **kwargs: Any) -> _SinglePassGzipRecorder:
        rec = _SinglePassGzipRecorder(real_gzip_open(*args, **kwargs))
        recorders.append(rec)
        return rec

    batch_sizes: list[tuple[str, int]] = []
    real_connect = sqlite3.connect

    def wrapped_connect(*args: Any, **kwargs: Any) -> _RecordingConnectionProxy:
        return _RecordingConnectionProxy(real_connect(*args, **kwargs), batch_sizes)

    monkeypatch.setattr(epss_feed.gzip, "open", wrapped_gzip_open)
    monkeypatch.setattr(epss_feed.sqlite3, "connect", wrapped_connect)

    normalized = epss_feed.normalize(settings, fetched, tmp_path / "work")
    assert normalized["record_count"] == 2_400
    assert len(recorders) == 1
    assert recorders[0].read_args
    assert all(size is not None and 0 < size <= 65_536 for size in recorders[0].read_args), (
        f"Expected bounded streaming gzip reads, got {recorders[0].read_args[:5]}"
    )

    epss_insert_batches = [size for sql, size in batch_sizes if "INSERT INTO epss" in sql]
    assert len(epss_insert_batches) >= 3
    assert max( size for _sql, size in batch_sizes ) <= 1_000, (
        f"Expected bounded SQLite batches (<=1000), got {batch_sizes}"
    )

    db_path = Path(normalized["database_path"])
    assert db_path.read_bytes() == _reference_sqlite_bytes(tmp_path, rows)


def test_normalize_rejects_duplicate_cve_within_and_across_batch_boundaries(tmp_path: Path) -> None:
    base_rows = _synthetic_rows(2_250)
    first_cve = base_rows[0][0]

    # 1. Duplicate within first batch
    intra_rows = list(base_rows[:50]) + [(first_cve, 0.25, 0.75)]
    work_intra = tmp_path / "intra"
    fetched_intra = _fetched_gz(work_intra, _gzip_csv(_csv_text(intra_rows)))
    with pytest.raises(ValueError, match=f"EPSS repeats {first_cve}"):
        epss_feed.normalize(epss_settings(tmp_path / "feed_intra"), fetched_intra, work_intra)
    assert not (work_intra / "epss.sqlite").exists()

    # 2. Duplicate across >2,000-row batch boundary, followed immediately by an invalid probability
    # so line-order error precedence is also verified.
    cross_text = (
        _csv_text(base_rows).rstrip("\n")
        + f"\n{first_cve},0.31000,0.62000\nCVE-2026-99999,1.50000,0.20000\n"
    )
    work_cross = tmp_path / "cross"
    fetched_cross = _fetched_gz(work_cross, _gzip_csv(cross_text))
    with pytest.raises(ValueError, match=f"EPSS repeats {first_cve}"):
        epss_feed.normalize(epss_settings(tmp_path / "feed_cross"), fetched_cross, work_cross)
    assert sorted(p.name for p in work_cross.iterdir()) == ["epss_scores.csv.gz"]


@pytest.mark.parametrize(
    ("raw_text", "expected_message"),
    [
        ("", "comment line"),
        ("#model_version:v2025.03.14,score_date:2026-10-11T12:55:00Z\n", "header"),
        ("#model_version:v2025.03.14,score_date:2026-10-11T12:55:00Z\ncve,epss,percentile\n", "contains no scores"),
        (
            "#model_version:v2025.03.14,score_date:2026-10-11T12:55:00Z\ncve,epss,percentile\n\n\r\n",
            "contains no scores",
        ),
    ],
    ids=["empty-file", "comment-only", "header-only", "header-plus-blank-lines"],
)
def test_normalize_rejects_empty_and_header_only_inputs(
    tmp_path: Path, raw_text: str, expected_message: str
) -> None:
    work = tmp_path / "work"
    fetched = _fetched_gz(work, _gzip_csv(raw_text))
    with pytest.raises(ValueError, match=expected_message):
        epss_feed.normalize(epss_settings(tmp_path / "feed"), fetched, work)
    assert not (work / "epss.sqlite").exists()


def test_normalize_enforces_max_records_limit_and_stops_streaming_on_limit_plus_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = _synthetic_rows(3_500)
    raw_text = _csv_text(rows)
    full_uncompressed_bytes = len(raw_text.encode("utf-8"))
    payload = _gzip_csv(raw_text)

    # Exact limit succeeds.
    work_ok = tmp_path / "ok"
    fetched_ok = _fetched_gz(work_ok, payload)
    normalized = epss_feed.normalize(epss_settings(tmp_path / "feed_ok", max_records=3_500), fetched_ok, work_ok)
    assert normalized["record_count"] == 3_500

    # limit - 1 (i.e. input has limit + 1 records) fails cleanly.
    work_over = tmp_path / "over"
    fetched_over = _fetched_gz(work_over, payload)
    with pytest.raises(ValueError, match="record count exceeded the configured bound"):
        epss_feed.normalize(epss_settings(tmp_path / "feed_over", max_records=3_499), fetched_over, work_over)
    assert sorted(p.name for p in work_over.iterdir()) == ["epss_scores.csv.gz"]

    # Small max_records stops streaming early without decompressing the entire 3,500-row stream.
    recorders: list[_SinglePassGzipRecorder] = []
    real_gzip_open = gzip.open
    monkeypatch.setattr(
        epss_feed.gzip,
        "open",
        lambda *a, **kw: (rec := _SinglePassGzipRecorder(real_gzip_open(*a, **kw)), recorders.append(rec))[0],
    )
    work_early = tmp_path / "early"
    fetched_early = _fetched_gz(work_early, payload)
    with pytest.raises(ValueError, match="record count exceeded the configured bound"):
        epss_feed.normalize(epss_settings(tmp_path / "feed_early", max_records=5), fetched_early, work_early)
    assert recorders[0].total_bytes < full_uncompressed_bytes
    assert sorted(p.name for p in work_early.iterdir()) == ["epss_scores.csv.gz"]


def test_normalize_enforces_max_uncompressed_bytes_at_limit_and_limit_plus_one_incrementally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = _synthetic_rows(1_200)
    raw_bytes = _csv_text(rows).encode("utf-8")
    exact_len = len(raw_bytes)
    payload = gzip.compress(raw_bytes, mtime=0)

    # Exact uncompressed byte limit succeeds.
    work_exact = tmp_path / "exact"
    fetched_exact = _fetched_gz(work_exact, payload)
    res = epss_feed.normalize(
        epss_settings(tmp_path / "feed_exact", max_uncompressed_bytes=exact_len),
        fetched_exact,
        work_exact,
    )
    assert res["record_count"] == 1_200

    # One byte over bound (max_uncompressed_bytes = exact_len - 1) fails.
    work_over = tmp_path / "over"
    fetched_over = _fetched_gz(work_over, payload)
    with pytest.raises(ValueError, match="uncompressed byte bound"):
        epss_feed.normalize(
            epss_settings(tmp_path / "feed_over", max_uncompressed_bytes=exact_len - 1),
            fetched_over,
            work_over,
        )
    assert sorted(p.name for p in work_over.iterdir()) == ["epss_scores.csv.gz"]

    # Tight uncompressed bound stops incrementally without reading the full uncompressed payload.
    recorders: list[_SinglePassGzipRecorder] = []
    real_gzip_open = gzip.open
    monkeypatch.setattr(
        epss_feed.gzip,
        "open",
        lambda *a, **kw: (rec := _SinglePassGzipRecorder(real_gzip_open(*a, **kw)), recorders.append(rec))[0],
    )
    work_small = tmp_path / "small"
    fetched_small = _fetched_gz(work_small, payload)
    with pytest.raises(ValueError, match="uncompressed byte bound"):
        epss_feed.normalize(
            epss_settings(tmp_path / "feed_small", max_uncompressed_bytes=256),
            fetched_small,
            work_small,
        )
    assert recorders[0].total_bytes <= 512
    assert sorted(p.name for p in work_small.iterdir()) == ["epss_scores.csv.gz"]


def test_normalize_cleans_up_partial_sqlite_files_on_transaction_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = _synthetic_rows(1_500)
    work = tmp_path / "work"
    fetched = _fetched_gz(work, _gzip_csv(_csv_text(rows)))
    # Pre-seed a stale epss.sqlite to prove failure never leaves stale or half-written output behind.
    (work / "epss.sqlite").write_bytes(b"stale-sqlite-placeholder")

    real_connect = sqlite3.connect
    batch_sizes: list[tuple[str, int]] = []
    monkeypatch.setattr(
        epss_feed.sqlite3,
        "connect",
        lambda *a, **kw: _RecordingConnectionProxy(
            real_connect(*a, **kw), batch_sizes, fail_on_sql="INSERT INTO metadata"
        ),
    )

    with pytest.raises(sqlite3.OperationalError, match="simulated SQLite write failure"):
        epss_feed.normalize(epss_settings(tmp_path / "feed"), fetched, work)
    assert sorted(p.name for p in work.iterdir()) == ["epss_scores.csv.gz"]


def test_published_epss_snapshot_preserves_exact_ordering_and_index_hash_across_permutations(
    tmp_path: Path,
) -> None:
    base_rows = _synthetic_rows(2_200)
    permutations = {
        "unsorted": base_rows,
        "sorted": sorted(base_rows, key=lambda item: item[0]),
        "reversed": list(reversed(sorted(base_rows, key=lambda item: item[0]))),
    }
    expected_db_bytes = _reference_sqlite_bytes(tmp_path, base_rows)
    expected_db_sha = hashlib.sha256(expected_db_bytes).hexdigest()

    index_hashes: set[str] = set()
    for name, ordered_rows in permutations.items():
        feed_root = tmp_path / f"feed_{name}"
        work = tmp_path / f"work_{name}"
        settings = epss_settings(feed_root)
        fetched = _fetched_gz(work, _gzip_csv(_csv_text(ordered_rows)))
        normalized = epss_feed.normalize(settings, fetched, work)
        epss_feed.publish(settings, fetched, normalized)
        verified = epss_feed.verify(settings)
        assert verified["record_count"] == 2_200
        identity = verify_current(feed_root, epss_feed.FEED_ID)
        db_path = Path(identity["directory"]) / epss_feed.LOGICAL_PATH
        assert db_path.read_bytes() == expected_db_bytes
        index_hashes.add(hashlib.sha256(db_path.read_bytes()).hexdigest())

        with sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro&immutable=1", uri=True) as conn:
            stored = conn.execute("SELECT cve_id, epss, percentile, score_date, model_version FROM epss").fetchall()
            assert [row[0] for row in stored] == sorted(row[0] for row in base_rows)
            sample_cve, sample_epss, sample_pct = base_rows[777]
            assert epss_feed.lookup(conn, sample_cve) == {
                "cve_id": sample_cve,
                "epss": sample_epss,
                "percentile": sample_pct,
                "score_date": "2026-10-11",
                "model_version": "v2025.03.14",
            }
            assert epss_feed.lookup(conn, "CVE-1999-99999") is None

    assert index_hashes == {expected_db_sha}
