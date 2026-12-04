# Tree-sitter normalization kernel

> **Status on `main`:** Standalone experimental crate retained for source inspection and manual
> CLI benchmarking only. Not wired into `src/appsec_review/` or `deploy/dagster/Dockerfile`.
> References to Python adapters below describe the prototype boundary preserved on
> `feat/rust-heavy-io-kernels` (`1f0cf4042d1d546acbc8d28578a2718f54ae219a`).


`treesitter-normalize --protocol=1` accepts three operations in a private working directory:

- `nodes` reads `nodes.jsonl`, one already-extracted parser node per line. `path` is an identity
  string, **never** a path to open. The request supplies the scope/grammar/file/snapshot identities,
  row count, maximum staged line size, and the Python CFG builder's syntax vocabulary and field
  precedence. `facts.jsonl` returns `[input_index, ast_identity, is_function, child_index_or_null]`
  per distinct ordinal, in numeric ordinal order. The optional child is a written callee or an
  assignment's left-hand side, not a resolved target. All nested function boundaries are retained;
  Python applies its existing function, block and edge budgets.
- `dominance` consumes a batch of disjoint function CFGs from `cfg.bin`. Each function frame is
  little-endian `u32`: block count, edge count, entry block, then an ordered stream of `(from, to)`
  pairs indexed from zero. There are no source identifiers, edge labels or cross-function edges.
  The request supplies `functions`, `block_limit` and `edge_limit`; a batch fits at most 256
  functions, 100,000 blocks and 500,000 edges total, without truncating graphs. Iterative DFS and
  Lengauer-Tarjan produce `idom.bin`, one immediate-dominator `u32` per block in input order. The
  entry and each unreachable block point to themselves. The result reports the exact `functions`,
  `blocks`, and `edges` counts. Private storage and solver memory are linear in the batch graph.
- `sort` orders `unsorted.jsonl` into `sorted.jsonl`, preserving every byte, newline and duplicate.
  The request supplies `rows`, `max_line_bytes`, and `chunk_lines`. The merge spills at either the
  line bound or 16 MiB and opens at most 64 sorted runs at once. `nodes` and `sort` return `rows`.

Python still admits source bytes, validates spans, projects written names, lowers language-specific
blocks and edges, applies caps, projects guards, and encodes, fsyncs and publishes artifacts. A
kernel failure is terminal for the operation. For the existing `FunctionCfg.dominators` API, Python
reconstructs the same sorted ID tuples from the compact facts. This explicit Python result itself
can be quadratic on a long chain; the subprocess does not transfer or solve for all pairs. Scratch
inputs and outputs never grant custody or establish a finding.

The normalization backend does not choose the SQLite writer. For consuming scopes, the analysis
builder opts into `IndexBuilder.build()`'s standard typed native path; if that builder selects its
Python fallback instead, analysis drains its inputs and streams SQLite rows as before.
