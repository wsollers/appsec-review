# `index-build` private row protocol

> **Status on `main`:** Standalone experimental crate retained for source inspection and manual
> CLI benchmarking only. Not wired into `src/appsec_review/` or `deploy/dagster/Dockerfile`.
> References to Python adapters below describe the prototype boundary preserved on
> `feat/rust-heavy-io-kernels` (`1f0cf4042d1d546acbc8d28578a2718f54ae219a`).


`IndexBuilder.build(normalized_records=private_jsonl)` consumes a producer-owned stream instead
of `builder.entities` / `.relations`; `add_coverage` still works. This is an internal boundary for
**already validated, sanitized** rows, never raw target files. Python still owns custody, durable
publication and SHA-256. A configured failure is terminal; no retry with the other writer.
The protocol `probe` must advertise `index-build` in `result.commands`. An absent binary or
a successful legacy probe selects the original typed writer before staging anything. Typed writer
subclasses keep their hooks unless their concrete class declares `_native_typed_records = True`.
`debug_symbols` requires typed records and always uses the existing validated lookup writer.

Each UTF-8 line is one array (64 MiB **including** the newline, no truncation). Accepted shapes:

```
["entity", identity, kind, native_id, full_name, full_text, payload_json, location_or_null]
["relation", relation_id, kind, source_id, target_id, exact_int, confidence, ambiguity_or_null, payload_json]
["coverage", area, status, gap_or_null]
```

A location is `[location_id,target_snapshot,path,file_sha256,start_byte,end_byte,start_line,end_line,
start_column,end_column,producer_location_json,mapping_method,confidence,ambiguous_int]`.
JSON-valued columns are strings **already** produced with the same `json.dumps(sanitize_producer_data(...),
sort_keys=True)` as the reference writer. Names/text for FTS are not sliced; only stored entity
columns are truncated by Unicode code point. Normalized producers must supply unique entity IDs:
there are no unsanitized dataclasses to compare. For typed input, Rust returns first/repeated
ordinals in private staging; Python checks the original records before publication. Relation
reduction keeps the highest `(confidence, payload_json)`, retaining the first exact tie.

The `index-build` command takes `name`, `fingerprint`, `target_snapshot`, `shard_id`, `normalized`
and `layout` (the reference schema ID and exact table/index/syntax DDL), plus the reference `sqlite` identity
(`version`, `source_id`, sorted `compile_options`). Paths are
fixed inside the private invocation directory: `records.jsonl`, optionally `normalized.jsonl`, new
`rows.sqlite`, and (only when compatible) new `shard.sqlite`. The staged tables are disk-backed;
only bounded frames, one sorted row and SQLite's caches need be resident beyond the caller's
original records. The result contains `entities`, `relations`, `duplicates` (entity duplicates),
`sqlite` and `writer`. No private row database, capability probe or JSONL becomes a publication.

The workspace uses **bundled** SQLite. Different sources or compile options select
`reference_sqlite` *before* Rust creates any candidate shard. Rust still deduplicates, ranks and
sorts; the adapter then streams rows into the caller's SQLite, preserving its actual FTS implementation,
page layout and version header. An exact identity match selects `bundled`: the Rust writer uses the
original DDL and per-table insertion order in one private transaction. Both clients use 4096-byte
pages, journaling/synchronization off, exclusive locking, and no vacuum. Never patch a header or
normalize a digest to pretend two SQLite builds are byte-identical.
