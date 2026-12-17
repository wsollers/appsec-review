---
title: "binary_evidence_indexing"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_binary_evidence_indexing"]
last reconciled: "eb86ab6a86a3b519f8cff0c724a450545ecc7aa0"
---

# binary_evidence_indexing

## Purpose

Make intake-frozen binary decompilation publications retrievable as binary functions, calls,
imports and strings, with pseudo-C locations where supportable. This job does not decompile a
binary, apply debug symbols, establish original-source equivalence, or make vulnerability
findings. Managed-code functions are retained as unlocated metadata, not native pseudo-C evidence.

<!-- generated:begin job=job_binary_evidence_indexing -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

binary_evidence_indexing

Job: `job_binary_evidence_indexing`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_binary_evidence_indexing/job.py#L1085) |
| `index` | `index.binaries` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_binary_evidence_indexing/job.py#L1065) |
| `load` | `load.accepted_publications` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_binary_evidence_indexing/job.py#L1026) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `binary_evidence_summary` | `acceptance` | `appsec-review/binary-evidence-index/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `binary_functions` | `index` | `appsec-review/retrieval-index/2` | indexed | `binary` | `find`, `read_excerpt`, `trace` |
| `binary_pseudo_c` | `index` | `appsec-review/binary-source-backing/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_binary_evidence_indexing/test_binary_evidence_indexing_graph.py` |
| live | None declared |
| unit | `tests/unit/job_binary_evidence_indexing/test_contract.py`<br>`tests/unit/job_binary_evidence_indexing/test_handlers.py`<br>`tests/test_binary_evidence_indexing.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_target_catalog`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_binary_evidence_indexing"]
  producer0["job_review_intake"]
  input0["binary_evidence"]
  input_schema0["appsec-review/binary-evidence-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_intake"]
  input1["review_intake"]
  input_schema1["appsec-review/review-intake/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_catalog"]
  input2["catalog_documents"]
  input_schema2["appsec-review/target-catalog/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["source_files"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["declaration_symbols"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["components"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["build_units"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  output0["binary_evidence_summary"]
  output_schema0["appsec-review/binary-evidence-index/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["binary_functions"]
  output_schema1["appsec-review/retrieval-index/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["binary_pseudo_c"]
  output_schema2["appsec-review/binary-source-backing/1"]
  job --> output2
  output2 -. schema .-> output_schema2
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_binary_evidence_indexing/job.py) resolves upstream
`Artifact` inputs via `Job.consumes` (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`,
`ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/` and re-verifies
publications using the [publication implementation](../../src/appsec_review/binary_decompilation/publication.py).

### `load`

1. Resolve `job_review_intake` outputs from `jobs/job_review_intake/*/current/out/` to locate its
   binary-evidence document; verify run-owned references and schemas. Separate resolved entries
   from unavailable entries by binary ID.
2. For each resolved entry, verify the external publication remains inside its configured store and
   still matches the frozen manifest hash, publication identity and binary SHA-256. Stop on change.
   Record unavailable entries as `binary_decompilation_unavailable` reasons.

### `index`

1. Re-read frozen intake; reject a changed resolved-ID set. For each sorted binary, load verified
   functions, calls, imports, strings and publication-gap tables. Cap functions, call sites,
   imports, strings, string cross-references and searchable text.
2. Create unlocated import entities and thunk mappings. External calls resolve by the exported
   library and symbol-within-library pair, not by an external address's numeric offset. Older
   publications without the library field resolve a qualified or bare spelling only when it
   identifies one import across the full import table, including rows omitted by index bounds.
   An exact, unambiguous admitted thunk can disambiguate a legacy bare name when both identify
   the same import. Conflicting library/name/thunk identities remain unresolved; import bounds
   cannot hide a conflicting thunk owner. For native functions with pseudo-C,
   recheck bytes, write immutable pseudo-C backing under `out/binary_pseudo_c/`, and bind locations
   under `@binary/<sha256>/<address>.c`. Preserve decompile/truncation metadata. Managed routing
   suppresses pseudo-C locations and points to the appropriate managed decompiler without running it.
3. For calls from retained functions, require a valid call-site address. Lexically match a callee
   to an expression inside a pseudo-C body, excluding comments, literals, declarations and
   unevaluated operands. One expression is located; several (even on one line) retain
   `line_match: ambiguous` without a source location; no reliable expression is unlocated.
   Unevaluated unary operands such as `sizeof sink()` are excluded without suppressing a later
   evaluated call in `sizeof(int) + sink()`. Backslash-continued comments are masked with either
   LF or CRLF line endings; accepted source bytes and their location offsets are not rewritten.
   This is a conservative derived-text anchor, not an instruction-to-source map.
   Relate callers/sites/callees when resolved; record unresolved computed calls.
4. Create unlocated string entities and bounded function-reference edges. Value clipping by
   either the exporter or indexer emits `string_value_truncated` with the string address,
   retaining the payload's `truncated` flag. Carry publication gaps and coverage flags, then write
   one SQLite binary shard under `out/binary_functions/`. Zero configured entries is
   `NOT_APPLICABLE`; unavailable entries or any reason prevents clean coverage.

### `acceptance`

1. Use [scope publication](../../src/appsec_review/jobs/cpp_index_scopes.py) to publish SQLite
   shards under `out/binary_functions/` alongside unavailable-scope coverage.
2. Write `binary-evidence-index-summary.json` under `out/binary_evidence_summary/` with counts for
   functions, located functions, call sites, located call sites, imports, strings and relations
   (item count is function count; relation counts come from the persisted SQLite shard), stream
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_binary_evidence_indexing/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  intake["job_review_intake/*/current/out/: frozen binary identities"] --> job["job_binary_evidence_indexing"]
  store["verified decompilation tables + pseudo-C"] --> job
  job --> index["index.binaries"]
  index --> backing["out/binary_pseudo_c/"]
  index --> shards["out/binary_functions/ (sqlite)"]
  shards --> publish["acceptance.publish_handoff -> out/binary_evidence_summary/"]
  backing --> publish
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  index -. "managed / truncated / unresolved" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  intake -. "unavailable publication" .-> gaps
  gaps --> current
  store -. "changed frozen bytes" .-> stop["integrity exception"]
```

## Gaps

Legacy reasons are streamed to `gaps.jsonl` as `appsec-review/producer-gap/1` records with code
`producer_reported_gap` by [interchange](../architecture/job-interchange.md); their default
non-retryable bit is not advisory classification.

- Input absent: `binary_decompilation_unavailable`; unlike no configured binary, this is lost coverage.
- Present but unsupported: `managed_code` routing. Metadata counts do not imply located evidence.
- Coverage missing or failed: inherited `publication_gap` and `publication_coverage` flags
  (analysis timeout, functions/strings not exported); `functions_truncated`, `call_sites_truncated`,
  `imports_truncated`, `strings_truncated`, `pseudo_c_truncated`, `string_xrefs_truncated`,
  `string_value_truncated`, `call_site_unaddressed` and `unresolved_call`.
  Ambiguous/unlocated calls must be inspected even without a separate gap string.
- Store escape, changed publication/manifest/binary hash, changed pseudo-C or changed planned
  entry set raises an exception. It is not evidence of a successfully published unavailable shard.

The walk must separately approve any expected cause and its lost binary coverage.

## Acceptance

1. **A. Inputs:** Compare consumed `job_review_intake` `current` attempt identity and each frozen
   binary SHA, publication identity and manifest hash; verify consumed `job_target_catalog` SQLite
   shards separately.
2. **B. Independent comparison:** Count verified publication-table rows and retained prefixes;
   compare import/function/site counts to the SQLite entities and relation counts to stored edges.
   Independently hash `out/binary_pseudo_c/` files, inspect one uniquely located and one unlocated
   ambiguous call, and verify managed functions have no native pseudo-C locations. Imports and
   strings must not acquire citations.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records by canonical
   code plus retained reason; reconcile unavailable binaries, export flags, truncation and
   unresolved calls against publication tables and the walk's expected list.
4. **D. Baseline:** At authorized acceptance, record corpus namespace and saved `stepwise.py accept`
   baseline with publication identities and located/unlocated counts. No decompiler or live
   acceptance was run to write this page.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_binary_evidence_indexing/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256`, `input_identity`, and upstream `current` attempt bindings match. Topological
`--restart-from-job` unlinks `current` on `job_binary_evidence_indexing` and all transitive
descendants while keeping upstream `*/current` symlinks and historical `attempt_<NNNN>` directories
intact; a rerun writes into a fresh `attempt_<NNNN>/out/`, seals it read-only (`chmod a-w`), and
atomically flips `current -> attempt_<NNNN>`.

A binary shard fingerprint binds target snapshot, binary and publication identities, manifest hash,
Ghidra tool/image/export metadata, parser/normalizer and mapping limits; the binary-ID shard suffix
separates identical bytes reviewed under different IDs. See
[python and retrieval](../architecture/python-and-retrieval.md) ([T-147](../TODO.md)),
[job-local operational tuning](job-tuning.md) and [binary-decompilation](binary-decompilation.md#tuning-and-whole-job-recovery-job_binary_evidence_indexing).
