"""Reproducible, synthetic Linux row-index benchmark (standalone; never opens a target or starts a job)."""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
from tempfile import TemporaryDirectory
import time


def _stat_key(value: os.stat_result) -> tuple[int, ...]:
    def signed(n: int) -> int:
        return n - 2**64 if n >= 2**63 else n

    return value.st_size, value.st_mtime_ns, value.st_ctime_ns, signed(value.st_dev), signed(value.st_ino)


def _readonly_uri(path: Path) -> str:
    return path.as_uri() + "?mode=ro&immutable=1"


def _resolve_binary() -> Path | None:
    configured = os.environ.get("APPSEC_RUST_KERNEL_BIN")
    if configured:
        candidate = Path(configured)
        return candidate if candidate.is_file() and os.access(candidate, os.X_OK) else None
    staged = Path(__file__).resolve().parents[3] / "build" / "rust" / "bin" / "appsec-kernel"
    return staged if staged.is_file() and os.access(staged, os.X_OK) else None


def _inputs(private: Path, shards: list[tuple[Path, str]], wanted: list[str]) -> tuple[int, int]:
    count = size = 0
    with closing(sqlite3.connect(private / "shards.sqlite")) as db, db:
        db.execute("CREATE TABLE shards (shard INTEGER PRIMARY KEY, path TEXT NOT NULL, "
                   "sha256 TEXT NOT NULL, size INTEGER, mtime_ns INTEGER, ctime_ns INTEGER, "
                   "dev INTEGER, ino INTEGER)")
        for path, digest in shards:
            snapshot = path.stat(follow_symlinks=False)
            if not path.is_absolute() or not stat.S_ISREG(snapshot.st_mode):
                raise ValueError("shard path must be an absolute regular file")
            db.execute("INSERT INTO shards VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (count, str(path), digest, *_stat_key(snapshot)))
            count += 1
            size += snapshot.st_size
    with closing(sqlite3.connect(private / "wanted.sqlite")) as db, db:
        db.execute("CREATE TABLE wanted (path TEXT PRIMARY KEY) WITHOUT ROWID")
        db.executemany("INSERT OR IGNORE INTO wanted VALUES (?)", ((p,) for p in wanted))
    return count, size


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--shards", type=int, default=4)
    parser.add_argument("--rows-per-shard", type=int, default=131072)
    args = parser.parse_args()
    if args.shards < 1 or args.rows_per_shard < 1:
        parser.error("counts must be positive")
    binary = _resolve_binary()
    if binary is None:
        parser.error("build appsec-kernel first via: bash scripts/build-rust-kernels.sh build")
    args.scratch.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=args.scratch.resolve()) as name:
        private = Path(name)
        shards: list[tuple[Path, str]] = []
        block = b"".join(json.dumps({"path": f"src/file-{i}.c", "detail": "x" * 224},
                                    separators=(",", ":")).encode() + b"\n" for i in range(256))
        full, tail = divmod(args.rows_per_shard, 256)
        last = b"".join(block.splitlines(keepends=True)[:tail])
        for i in range(args.shards):
            path = private / f"{i}.jsonl"
            digest = hashlib.sha256()
            with path.open("wb") as stream:
                for _ in range(full):
                    stream.write(block)
                    digest.update(block)
                stream.write(last)
                digest.update(last)
            shards.append((path, digest.hexdigest()))
        count, nbytes = _inputs(private, shards, [f"src/file-{i}.c" for i in range(0, 256, 4)])
        output = private / "shard-rows.sqlite"
        request = {"shards": str(private / "shards.sqlite"), "wanted": str(private / "wanted.sqlite"),
                   "output": str(output)}
        envelope = {"schema": "appsec-review/kernel-call/1", "command": "jsonl-row-index", "request": request}
        rss = private / "rss-kib"
        started = time.perf_counter()
        proc = subprocess.run(["/usr/bin/time", "-f", "%M", "-o", str(rss), "--", str(binary),
                               "jsonl-row-index", "--protocol=1"], cwd=private, input=json.dumps(envelope),
                              text=True, stdout=subprocess.PIPE, check=True)
        elapsed = time.perf_counter() - started
        rows = (full * 64 + (tail + 3) // 4) * count
        with closing(sqlite3.connect(_readonly_uri(output), uri=True)) as db:
            if (json.loads(proc.stdout)["result"] != {"shards": count, "bytes": nbytes, "rows": rows}
                    or db.execute("SELECT COUNT(*) FROM rows").fetchone() != (rows,)):
                raise RuntimeError("incorrect native result")
        print(json.dumps({"kernel": envelope["command"], "shards": count, "rows_per_shard": args.rows_per_shard,
                          "input_bytes": nbytes, "indexed_rows": rows, "elapsed_s": round(elapsed, 6),
                          "mib_per_s": round(nbytes / 2**20 / elapsed, 2),
                          "max_rss_kib": int(rss.read_text().strip())}, sort_keys=True))


if __name__ == "__main__":
    main()
