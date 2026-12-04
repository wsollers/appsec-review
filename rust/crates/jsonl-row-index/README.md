# `jsonl-row-index`

> **Status on `main`:** Standalone experimental crate retained for source inspection and manual
> CLI benchmarking only. Not wired into `src/appsec_review/` or `deploy/dagster/Dockerfile`.
> References to Python adapters below describe the prototype boundary preserved on
> `feat/rust-heavy-io-kernels` (`1f0cf4042d1d546acbc8d28578a2718f54ae219a`).


`appsec-kernel jsonl-row-index --protocol=1` accepts a `kernel-call/1` request with three
absolute paths in one caller-owned private directory:

```json
{"schema":"appsec-review/kernel-call/1","command":"jsonl-row-index","request":{"shards":"/private/shards.sqlite","wanted":"/private/wanted.sqlite","output":"/private/shard-rows.sqlite"}}
```

Both inputs are closed SQLite databases, so descriptor or wanted sets exceeding the 1 MiB
control limit do not require multiple subprocesses. No glob, target root, or discovery input is
accepted. Python admits and observes every producer reference before invocation. It writes:

* `shards(shard INTEGER PRIMARY KEY, path TEXT, sha256 TEXT, size INTEGER, mtime_ns INTEGER,
  ctime_ns INTEGER, dev INTEGER, ino INTEGER)`. Contiguous ordinals start at zero in input order.
  `path` is an absolute authorized regular file; the lowercase hex digest covers its exact bytes,
  including blank lines, CRLF and an unterminated last line. The integer stat tuple is Linux
  size in bytes, modification and change time in nanoseconds since the epoch, device and inode.
* `wanted(path TEXT PRIMARY KEY) WITHOUT ROWID`: exact, binary-collated source paths.

Up to four readers partition shard ordinals. Each hashes exactly the bytes it indexes, checks
the opened file's identity before and after scanning, and extracts only the top-level string
`path` from nonblank UTF-8 JSONL records. A path lookup uses a small on-disk database page cache,
not an in-memory copy of the wanted set. Large records stream through the parser; normal
records use a 64 KiB reusable buffer. On the streaming path, an individual materialized field
name or path has a 64 KiB parsing budget (plus bounded reader lookahead); unprojected strings
have no length limit. Excessive nesting also fails rather than growing an unbounded parser
stack. The queue is bounded and SQLite maintains the index
incrementally rather than sorting the entire table in memory.

The output contains `rows(path TEXT, shard INTEGER, offset INTEGER, length INTEGER)` and
`rows_by_path(path, shard, offset)`. Byte spans include the line ending if present. Row insertion
order is unspecified; query with `ORDER BY shard,offset`. On success a closed SQLite file is
atomically linked into place (no overwrites) and the response `result` contains integer `shards`,
`bytes` (all scanned), and `rows` (wanted only). On normal failure no output is installed. Python
removes the entire invocation directory on close/failure, including after a killed subprocess.
Python retains the independently authored path/stat ledger for reread checks. When read receipts
are enabled, `observe_output` can independently hash for admission; that custody check is not
replaced by the kernel's single indexing pass.

## Synthetic benchmark

After staging `build/rust/bin/appsec-kernel` via `bash scripts/build-rust-kernels.sh build`,
on Linux with GNU `time`:

```sh
python3 rust/crates/jsonl-row-index/benchmark.py \
  --scratch test/tmp/rust-rows-benchmark --shards 4 --rows-per-shard 131072
```

This prints one JSON object with `kernel`, `shards`, `rows_per_shard`, `input_bytes`, `indexed_rows`,
`elapsed_s`, `mib_per_s` and `max_rss_kib` (native subprocess high-water RSS). Every fourth
synthetic path is wanted. Timing excludes fixture generation, Python admission and querying.
These are warm-filesystem kernel numbers, not end-to-end job timings or OS page-cache usage.
