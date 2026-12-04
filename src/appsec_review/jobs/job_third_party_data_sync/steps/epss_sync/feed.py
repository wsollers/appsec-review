"""FIRST EPSS daily score synchronization: fetch, normalize, publish.

The daily ``epss_scores-current.csv.gz`` is downloaded from a configured HTTPS URL on a host
allowlist, bounded in compressed bytes, uncompressed bytes and records, optionally verified against
a SHA-256 pin, and validated: a ``#model_version:...,score_date:...`` comment line, a
``cve,epss,percentile`` header, unique well-formed CVE ids and probabilities in ``[0, 1]``. Rows
are normalized into ``index/epss.sqlite``. EPSS is a population-level exploitation probability; it
is reference context only and never evidence about the target.
"""

from __future__ import annotations

from contextlib import closing
import csv
from dataclasses import dataclass
from datetime import datetime
import gzip
import io
import math
from pathlib import Path
import re
import sqlite3
from typing import Any, Mapping
import urllib.parse
import zlib

from appsec_review.jobs.job_third_party_data_sync.publication import HttpDownloader, publish_snapshot, verify_current

FEED_ID = "epss"
INDEX_SCHEMA = "appsec-review/epss-index/1"
LOGICAL_PATH = "index/epss.sqlite"
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


@dataclass(frozen=True, slots=True)
class EpssSettings:
    feed_root: Path
    url: str
    sha256: str | None
    allowed_hosts: tuple[str, ...]
    max_source_bytes: int
    max_uncompressed_bytes: int
    max_records: int
    timeout_seconds: float

    @classmethod
    def from_mapping(cls, root: Path, value: Mapping[str, Any]) -> "EpssSettings":
        path = Path(str(value.get("feed_root", "")))
        url = str(value.get("url", ""))
        hosts = value.get("allowed_hosts", ["epss.empiricalsecurity.com"])
        if not str(path) or not url:
            raise ValueError("EPSS feed_root and url are required")
        if not isinstance(hosts, list) or not hosts or any(not isinstance(item, str) or not item for item in hosts):
            raise ValueError("EPSS allowed_hosts must be a non-empty list of host names")
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname not in hosts:
            raise ValueError("EPSS url must be HTTPS on an allowed host")
        expected = value.get("sha256")
        if expected is not None and (not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected)):
            raise ValueError("EPSS sha256 pin is invalid")
        settings = cls(
            feed_root=(root / path).resolve() if not path.is_absolute() else path.resolve(),
            url=url, sha256=expected.lower() if expected else None, allowed_hosts=tuple(hosts),
            max_source_bytes=int(value.get("max_source_bytes", 64 * 1024 * 1024)),
            max_uncompressed_bytes=int(value.get("max_uncompressed_bytes", 256 * 1024 * 1024)),
            max_records=int(value.get("max_records", 1_000_000)),
            timeout_seconds=float(value.get("timeout_seconds", 120)),
        )
        if min(settings.max_source_bytes, settings.max_uncompressed_bytes, settings.max_records) < 1 or \
                settings.timeout_seconds <= 0:
            raise ValueError("EPSS bounds must be positive")
        return settings


def fetch(settings: EpssSettings, work: Path, downloader: HttpDownloader | None = None) -> dict[str, Any]:
    client = downloader or HttpDownloader(timeout_seconds=settings.timeout_seconds,
                                          user_agent="appsec-review-epss-sync/1")
    path = work / "epss_scores.csv.gz"
    record = client.download(settings.url, path, max_bytes=settings.max_source_bytes,
                             allowed_hosts=settings.allowed_hosts)
    if int(record["size_bytes"]) > settings.max_source_bytes or path.stat().st_size > settings.max_source_bytes:
        raise ValueError("EPSS download exceeded the configured byte bound")
    if settings.sha256 and record["sha256"].lower() != settings.sha256:
        raise ValueError("EPSS pinned source hash mismatch")
    return {"schema": "appsec-review/epss-fetch/1", "source": {**record, "path": str(path),
                                                               "expected_sha256": settings.sha256}}


def _probability(value: str, field: str, line: int) -> float:
    try:
        number = float(value)
    except ValueError:
        raise ValueError(f"EPSS line {line}: {field} is not a number") from None
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ValueError(f"EPSS line {line}: {field} is outside [0, 1]")
    return number


_READ_CHUNK_BYTES = 64 * 1024
_BATCH_SIZE = 1_000


class _UncompressedBoundError(Exception):
    """Raised immediately when incremental gzip decompression exceeds ``max_uncompressed_bytes``."""


class _BoundedGzipReader(io.RawIOBase):
    """Single-pass bounded-chunk reader over ``gzip.open`` enforcing uncompressed byte bounds."""

    def __init__(self, path: Path, max_bytes: int) -> None:
        self._stream = gzip.open(path, "rb")
        self._max_bytes = max_bytes
        self.total_bytes = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer).cast("B")
        if not view:
            return 0
        limit = min(len(view), _READ_CHUNK_BYTES, max(1, self._max_bytes - self.total_bytes + 1))
        chunk = self._stream.read(limit)
        if not chunk:
            return 0
        self.total_bytes += len(chunk)
        if self.total_bytes > self._max_bytes:
            raise _UncompressedBoundError
        view[: len(chunk)] = chunk
        return len(chunk)

    def close(self) -> None:
        try:
            self._stream.close()
        finally:
            super().close()


def _unlink_sqlite_artifacts(*paths: Path) -> None:
    for base in paths:
        for suffix in ("", "-journal", "-wal", "-shm"):
            candidate = base.with_name(base.name + suffix)
            if candidate.exists():
                candidate.unlink()


def _staged_contains(stage: sqlite3.Connection, cve: str) -> bool:
    return stage.execute("SELECT 1 FROM staged_scores WHERE cve_id = ?", (cve,)).fetchone() is not None


def _flush_staged_batch(
    stage: sqlite3.Connection,
    batch: list[tuple[str, float, float]],
    batch_cves: set[str],
) -> None:
    if not batch:
        return
    stage.execute("SAVEPOINT epss_batch")
    try:
        stage.executemany("INSERT INTO staged_scores VALUES (?, ?, ?)", batch)
    except sqlite3.IntegrityError:
        stage.execute("ROLLBACK TO SAVEPOINT epss_batch")
        stage.execute("RELEASE SAVEPOINT epss_batch")
        for cve, _epss, _percentile in batch:
            if _staged_contains(stage, cve):
                raise ValueError(f"EPSS repeats {cve}") from None
        raise
    stage.execute("RELEASE SAVEPOINT epss_batch")
    batch.clear()
    batch_cves.clear()


def normalize(settings: EpssSettings, fetched: Mapping[str, Any], work: Path) -> dict[str, Any]:
    database = work / "epss.sqlite"
    stage_path = work / ".epss.stage.sqlite"
    temp_database = work / ".epss.sqlite.tmp"
    database.parent.mkdir(parents=True, exist_ok=True)
    _unlink_sqlite_artifacts(database, stage_path, temp_database)

    source = Path(fetched["source"]["path"])
    if source.stat().st_size > settings.max_source_bytes:
        raise ValueError("EPSS source exceeds the configured byte bound")

    record_count = 0
    model_version = ""
    score_date = ""
    try:
        with closing(sqlite3.connect(stage_path)) as stage:
            stage.executescript("""
                PRAGMA journal_mode=MEMORY;
                PRAGMA synchronous=OFF;
                CREATE TABLE staged_scores(
                    cve_id TEXT PRIMARY KEY,
                    epss REAL NOT NULL,
                    percentile REAL NOT NULL
                ) WITHOUT ROWID;
            """)
            batch: list[tuple[str, float, float]] = []
            batch_cves: set[str] = set()
            buffer_size = min(_READ_CHUNK_BYTES, settings.max_uncompressed_bytes + 1)
            try:
                raw_reader = _BoundedGzipReader(source, settings.max_uncompressed_bytes)
                with io.TextIOWrapper(
                    io.BufferedReader(raw_reader, buffer_size=buffer_size),
                    encoding="utf-8-sig",
                    newline="",
                ) as text_stream:
                    first_line = text_stream.readline()
                    if not first_line or not first_line.startswith("#"):
                        raise ValueError("EPSS file has no model_version/score_date comment line")
                    comment = first_line.rstrip("\r\n")
                    fields = dict(item.split(":", 1) for item in comment[1:].split(",") if ":" in item)
                    model_version = fields.get("model_version", "").strip()
                    score_date = fields.get("score_date", "").strip()
                    try:
                        datetime.fromisoformat(score_date.replace("Z", "+00:00"))
                    except ValueError:
                        raise ValueError("EPSS score_date is missing or not ISO 8601") from None
                    if not model_version or len(model_version) > 64:
                        raise ValueError("EPSS model_version is missing")

                    reader = csv.reader(text_stream)
                    header = next(reader, None)
                    if header is None or [item.strip() for item in header] != ["cve", "epss", "percentile"]:
                        raise ValueError("EPSS header must be cve,epss,percentile")

                    for number, row in enumerate(reader, start=3):
                        if not row:
                            continue
                        if len(row) != 3:
                            _flush_staged_batch(stage, batch, batch_cves)
                            raise ValueError(f"EPSS line {number} does not have three columns")
                        cve = row[0].strip()
                        if not _CVE.fullmatch(cve):
                            _flush_staged_batch(stage, batch, batch_cves)
                            raise ValueError(f"EPSS line {number} has an invalid CVE id")
                        if cve in batch_cves:
                            _flush_staged_batch(stage, batch, batch_cves)
                            raise ValueError(f"EPSS repeats {cve}")
                        try:
                            epss_value = _probability(row[1], "epss", number)
                            percentile_value = _probability(row[2], "percentile", number)
                        except ValueError:
                            _flush_staged_batch(stage, batch, batch_cves)
                            if _staged_contains(stage, cve):
                                raise ValueError(f"EPSS repeats {cve}") from None
                            raise
                        record_count += 1
                        if record_count > settings.max_records:
                            _flush_staged_batch(stage, batch, batch_cves)
                            if _staged_contains(stage, cve):
                                raise ValueError(f"EPSS repeats {cve}")
                            raise ValueError("EPSS record count exceeded the configured bound")
                        batch.append((cve, epss_value, percentile_value))
                        batch_cves.add(cve)
                        if len(batch) >= _BATCH_SIZE:
                            _flush_staged_batch(stage, batch, batch_cves)
            except _UncompressedBoundError:
                raise ValueError("EPSS decompression exceeded the configured uncompressed byte bound") from None
            except (OSError, EOFError, UnicodeDecodeError, zlib.error, csv.Error) as exc:
                raise ValueError(f"EPSS source is not a readable gzip CSV: {type(exc).__name__}") from None

            _flush_staged_batch(stage, batch, batch_cves)
            if record_count == 0:
                raise ValueError("EPSS file contains no scores")
            stage.commit()

            score_day = score_date[:10]
            with closing(sqlite3.connect(temp_database)) as connection:
                connection.executescript("""
            PRAGMA journal_mode=DELETE;
            CREATE TABLE epss(cve_id TEXT PRIMARY KEY, epss REAL NOT NULL, percentile REAL NOT NULL,
                              score_date TEXT NOT NULL, model_version TEXT NOT NULL);
            CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
                cursor = stage.execute("SELECT cve_id, epss, percentile FROM staged_scores ORDER BY cve_id")
                while True:
                    chunk_rows = cursor.fetchmany(_BATCH_SIZE)
                    if not chunk_rows:
                        break
                    connection.executemany(
                        "INSERT INTO epss VALUES (?, ?, ?, ?, ?)",
                        [(row[0], row[1], row[2], score_day, model_version) for row in chunk_rows],
                    )
                connection.executemany("INSERT INTO metadata VALUES (?, ?)", (
                    ("schema", INDEX_SCHEMA), ("record_count", str(record_count)), ("model_version", model_version),
                    ("score_date", score_date)))
                connection.commit()
                if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise ValueError("EPSS SQLite quick_check failed")
        temp_database.replace(database)
    except BaseException:
        _unlink_sqlite_artifacts(database, stage_path, temp_database)
        raise
    finally:
        _unlink_sqlite_artifacts(stage_path, temp_database)

    return {"schema": "appsec-review/epss-normalize/1", "database_path": str(database), "record_count": record_count,
            "model_version": model_version, "score_date": score_date}


def publish(settings: EpssSettings, fetched: Mapping[str, Any], normalized: Mapping[str, Any]) -> dict[str, Any]:
    source = {key: value for key, value in fetched["source"].items() if key not in {"path", "retrieved_at",
                                                                                   "etag", "last_modified"}}
    files = {"sources/epss_scores.csv.gz": Path(fetched["source"]["path"]),
             LOGICAL_PATH: Path(normalized["database_path"])}
    return publish_snapshot(settings.feed_root, feed_id=FEED_ID, schema="appsec-review/epss-snapshot/1", files=files,
                            manifest_fields={"source": source, "record_count": normalized["record_count"],
                                             "model_version": normalized["model_version"],
                                             "score_date": normalized["score_date"], "index_schema": INDEX_SCHEMA,
                                             "limitations": ["EPSS is a population-level probability of observed "
                                                             "exploitation activity; it is reference context, not "
                                                             "evidence about this target."]})


def verify(settings: EpssSettings, *, pointer: Mapping[str, Any] | None = None) -> dict[str, Any]:
    identity = verify_current(settings.feed_root, FEED_ID, pointer=pointer)
    database = Path(identity["directory"]) / LOGICAL_PATH
    with sqlite3.connect(f"file:{database}?mode=ro&immutable=1", uri=True) as connection:
        if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("EPSS SQLite verification failed")
        count = connection.execute("SELECT COUNT(*) FROM epss").fetchone()[0]
    return {**identity, "record_count": count}


def lookup(database: sqlite3.Connection, cve_id: str) -> dict[str, Any] | None:
    row = database.execute("SELECT cve_id, epss, percentile, score_date, model_version FROM epss WHERE cve_id = ?",
                           (cve_id,)).fetchone()
    return None if row is None else dict(zip(("cve_id", "epss", "percentile", "score_date", "model_version"),
                                             tuple(row)))
