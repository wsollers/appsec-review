# Experimental Rust Heavy-I/O & Indexing Kernels (`rust/`)

> **Status on `main`: Inspection & standalone benchmarking only ? NOT enabled in the runtime.**
>
> - All Dagster jobs and `src/appsec_review/` execute **100% pure Python** (`Fix 020`, `Fix 021`, `Fix 022`).
> - `src/appsec_review/` contains **no** Rust dispatch hooks or binary auto-detection (`appsec_review.rust_kernels` is not installed on `main`, and staging `build/rust/bin/appsec-kernel` does **not** alter runtime execution).
> - `deploy/dagster/Dockerfile` builds and packages **no** Rust binary, and `.dockerignore` excludes `rust/` and `build/`.
> - The full hybrid Python-adapter + Dockerfile prototype remains preserved for side-by-side comparison on branch `feat/rust-heavy-io-kernels` (`1f0cf4042d1d546acbc8d28578a2718f54ae219a`).

## Manual Standalone Build & Test

Run from a Linux/WSL checkout using the local `audit-buildenv-rust-wasm:local` (`rustc 1.90.0`)
tooling image and the checked-in `rust/Cargo.lock`:

```bash
bash scripts/build-rust-kernels.sh build   # stages gitignored build/rust/bin/appsec-kernel
bash scripts/build-rust-kernels.sh test    # runs cargo test --release --locked --workspace
bash scripts/build-rust-kernels.sh probe   # prints kernel-call/1 capability list
bash scripts/build-rust-kernels.sh clean   # removes gitignored build/rust/{target,bin}
```

All Cargo crate downloads (`build/rust/cargo-home`), build intermediates (`build/rust/target`),
and compiled host binaries (`build/rust/bin`) stay strictly inside gitignored `/build/rust/` and
never enter Git.

## Workspace Crates

| Crate | Native computation (`appsec-kernel`) | Intended Python custody boundary (prototype design) |
|---|---|---|
| [`kernel-protocol`](crates/kernel-protocol/Cargo.toml) | Bounded 1 MiB `appsec-review/kernel-call/1` stdin/stdout JSON envelope | Caller owns private scratch directory lifecycle |
| [`appsec-kernel`](crates/appsec-kernel/Cargo.toml) | Single CLI entrypoint (`probe` + subcommands below) | Invoked explicitly by CLI/benchmark harnesses only |
| [`index-build`](crates/index-build/README.md) | Stage and deduplicate rows, rank relations, write SQLite and FTS5 when SQLite engine matches | Custody, debug-symbol lookup, durable placement, SHA-256 receipts |
| [`verify-shards`](crates/verify-shards/README.md) | Bounded parallel file hashing, shard metadata/count inspection, spilled endpoint closure | Payload selection, Swift policy, source custody, read receipts |
| [`graph-storage`](crates/graph-storage/Cargo.toml) | Stream precomputed nodes/edges, compact index projections, assign secondary shards | Graph synthesis, canonical digest, gap emission, handoff publication |
| [`treesitter-normalize`](crates/treesitter-normalize/README.md) | Derive AST IDs, function boundaries, syntax anchors, Lengauer-Tarjan dominators, external JSONL merge-sort | Span validation, language CFG lowering, caps, artifact publication |
| [`clangd-normalize`](crates/clangd-normalize/README.md) | Parse tagged `!Symbol`/`!Refs` YAML, map UTF-16 ranges, stage normalized rows | Source admission, `!Relations`/unsupported-tag gap accounting, publication |
| [`jsonl-row-index`](crates/jsonl-row-index/README.md) | Hash JSONL shards while indexing byte spans for wanted paths in SQLite | Shard admission, stat-tuple reread custody verification |
| [`evidence-index`](crates/evidence-index/Cargo.toml) | Join observations to locations, group duplicate scanner records, bounded FTS export/probe | Sensitive-input redaction, tool/custody policy, validation receipts |

## CLI Command Mapping (`--protocol=1`)

`appsec-kernel <command> --protocol=1` reads a `kernel-call/1` JSON object
(`{"schema": "appsec-review/kernel-call/1", "command": "<command>", "request": {...}}`) on stdin
and writes `{"schema": "appsec-review/kernel-call/1", "command": "<command>", "result": {...}}` on
stdout. Bulk inputs and outputs pass through caller-owned private files rather than stdio.

| Workstream area | CLI command(s) | Scope |
|---|---|---|
| Capability discovery | `probe` | Lists supported protocol version and compiled command set |
| SQLite shard staging | `index-build` | Stages/deduplicates entities & relations into SQLite |
| Hashing & shard checks | `hash-files`, `verify-shards` | Parallel SHA-256 + stat tuples; immutable SQLite shard & endpoint checks |
| Graph storage & scopes | `graph-assign-secondary`, `graph-store-artifacts` | Secondary shard scope assignment and finished CPG serialization (no path solver) |
| Tree-sitter helpers | `treesitter-normalize` (`nodes`, `dominance`, `sort`) | AST identity, Lengauer-Tarjan immediate dominators, bounded external sort |
| clangd YAML normalizer | `clangd-normalize` | Streaming `!Symbol`/`!Refs` YAML parser and UTF-16 byte-span mapper |
| JSONL byte-span index | `jsonl-row-index` | Concurrent JSONL hashing + wanted-path SQLite byte-offset index |
| Evidence correlation | `evidence-location-join`, `evidence-duplicate-groups`, `evidence-fts-export`, `evidence-fts-probe` | Location joins, duplicate grouping, and bounded FTS export/probe |
