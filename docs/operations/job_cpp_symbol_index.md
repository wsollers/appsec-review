---
title: "cpp_symbol_index"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_cpp_symbol_index"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# cpp_symbol_index

## Purpose

Recover compiler-aware symbol definitions, declarations and reference/call neighborhoods from
accepted C/C++ compile scopes using clangd. These are navigation and cross-check facts, not
vulnerabilities or proof that every dynamic call is known. Symbols outside accepted sources are
counted but not indexed as source evidence.

<!-- generated:begin job=job_cpp_symbol_index -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

cpp_symbol_index

Job: `job_cpp_symbol_index`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_symbol_index/job.py#L966) |
| `index` | `index.scopes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_symbol_index/job.py#L950) |
| `load` | `load.accepted_cpp` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_symbol_index/job.py#L941) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `clangd_coverage` | `acceptance` | `appsec-review/cpp-index-coverage/1` | indexed | `analysis` | `coverage` |
| `clangd_summary` | `acceptance` | `appsec-review/cpp-symbol-index/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `clangd_symbols` | `index` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `find`, `query_precomputed`, `trace` |
| `clangd_tool_io` | `index` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_cpp_symbol_index/test_cpp_symbol_index_graph.py` |
| live | None declared |
| unit | `tests/unit/job_cpp_symbol_index/test_contract.py`<br>`tests/unit/job_cpp_symbol_index/test_clangd_yaml.py`<br>`tests/unit/job_cpp_symbol_index/test_handlers.py`<br>`tests/unit/job_cpp_symbol_index/test_symbol_budget.py`<br>`tests/test_clangd_indexer_tool.py`<br>`tests/unit/job_code_graph_index/test_graph_truth.py::test_clangd_variable_reference_and_occurrences_survive_real_normalization`<br>`tests/test_analyzer_attempt_scopes.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_cpp_symbol_index"]
  producer0["job_cpp_compiled_analysis"]
  input0["cpp_build_graph"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_cpp_compiled_analysis"]
  input1["clang_ast"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_cpp_compiled_analysis"]
  input2["llvm_ir"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_cpp_compiled_analysis"]
  input3["infer_observations"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_cpp_compiled_analysis"]
  input4["binary_symbols"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_cpp_compiled_analysis"]
  input5["cpp_blocked_branches"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_cpp_compiled_analysis"]
  input6["cpp_plan_and_summary"]
  input_schema6["appsec-review/cpp-compiled-analysis/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_cpp_compiled_analysis"]
  input7["cpp_case_material"]
  input_schema7["application/octet-stream"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_evidence_collection"]
  input8["static_tool_observations"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_evidence_collection"]
  input9["static_tool_evidence"]
  input_schema9["appsec-review/static-tool-evidence/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_evidence_collection"]
  input10["static_tool_io"]
  input_schema10["appsec-review/container-execution/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["target_artifact_inputs"]
  input_schema11["appsec-review/target-artifact-intake/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_catalog"]
  input12["source_files"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_target_catalog"]
  input13["declaration_symbols"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_target_catalog"]
  input14["components"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_target_catalog"]
  input15["target_documents"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_target_catalog"]
  input16["build_units"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_target_catalog"]
  input17["catalog_documents"]
  input_schema17["appsec-review/target-catalog/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  output0["clangd_coverage"]
  output_schema0["appsec-review/cpp-index-coverage/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["clangd_summary"]
  output_schema1["appsec-review/cpp-symbol-index/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["clangd_symbols"]
  output_schema2["appsec-review/retrieval-index/2"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["clangd_tool_io"]
  output_schema3["appsec-review/container-execution/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

Source: [job and normalizer](../../src/appsec_review/jobs/job_cpp_symbol_index/job.py),
[strict YAML parser](../../src/appsec_review/jobs/job_cpp_symbol_index/clangd_yaml.py), and
[accepted scope helpers](../../src/appsec_review/jobs/cpp_index_scopes.py).
Tool binding omissions in the generated metadata remain
[T-147](../TODO.md);
the executed tool is resolved in the handler, not inferred from that table.

### `load`

1. Read the accepted compiled-analysis result and manifest through the
   [input contract](../architecture/job-input-contracts.md). Require this snapshot.
2. Require a `SUCCEEDED` catalog with commands; verify the compile database bytes, equality to
   the catalog's command array, and materialized source/build mapping. The compiled producer,
   not this job, applies `_USABLE_BUILD_STATUSES` to builds and can turn a usable
   `COMPLETED_WITH_GAPS` build into a `SUCCEEDED` catalog. Other catalog statuses and catalogs
   without commands are unavailable cases, not empty scopes.

### `index`

1. Re-load scopes and reject changes to the planned scope-ID set. Partition compile commands by
   declared Clang support; scopes with no supported commands become `SKIPPED_NA` without launch.
2. In bounded parallel scope workers, check the per-scope checkpoint. Otherwise invoke
   `tool-clangd-indexer` over rewritten accepted compile commands using `--executor=all-TUs`
   and YAML output. [Image pinning](image-pin-verification.md) and
   [signing](signing.md) remain shared launch gates.
3. Compare stderr's processed translation units with the supported database, then parse only the
   supported YAML document subset. Preserve timeout, OOM, exit, output truncation, missing units,
   malformed document and document-cap reasons. Diagnostic paths include spaces and must match
   complete accepted filenames, not whitespace-delimited prefixes. Truncated stderr emits an
   incomplete-diagnostics gap and certifies zero processed units, even if all processing markers
   survived; omitted units still count only absent markers.
   Translation-unit counts deduplicate only identical accepted command, source-hash and rebased
   file/working-directory/argument identities. Accepted driver differences survive identity even
   when replay rewrites both drivers to `clang`/`clang++`.
   `compile_contexts` records those hashes and marker/ambiguity/processed flags.
   Distinct commands or working directories for one file cannot be distinguished by these
   diagnostics: all such contexts are unprocessed with a named gap and
   `ambiguous_translation_units` count. Markers are not per-configuration exit receipts.
4. Accept unique clangd IDs with an accepted definition or canonical declaration, preferring the
   definition. Map zero-based UTF-16 positions to half-open byte spans in the same bytes whose
   accepted hash was verified, preserving CRLF and non-ASCII text. Reject out-of-range, reversed,
   mid-surrogate and clangd packed-position overflow coordinates with a source-location gap;
   they are not external symbols. On a line with invalid UTF-8, positions resolve only up to the first
   invalid byte; later ones are gaps. An absent end remains a point, not a whole-file span.
   Count external-only
   symbols separately; admit symbols `first_party` first under `max_symbols_per_scope` using the
   frozen disposition table (`config/first_party.py`), recording `symbols_by_disposition` and
   `excluded_symbols_by_disposition` where only a first-party exclusion emits the symbol-limit gap.
   Identical repeated symbol documents are idempotent. A repeated ID with different contents
   retains the existing first-record behavior but emits an unmerged-record gap; the producer does
   not guess how conflicting definitions or declaration fragments should merge.
   Unknown document tags, invalid symbol IDs and unsupported reference-document shapes are
   counted in `unaccounted_documents` with partial coverage, not silently counted as fully indexed.
   Additional fields within supported records are tolerated; this is not a complete semantic
   YAML schema validator.
5. Link retained reference containers and targets: call-bit references become `CALLS`, others
   `REFERENCES`. Retain recursive calls; resolved non-call self-references do not create edges
   or inflate the unresolved count. Aggregate repeated edges with occurrence counts and bounded,
   byte-validated locations. The relation cap rejects only new edges: later occurrences of
   retained edges still count. Rejected references contribute to `unresolved_references` and
   the relation-limit gap. No over-budget edge or fabricated source position is published.
6. Publish one analysis shard per scope and save its checkpoint. Coverage is unavailable for a
   failed exit with no symbols, partial with reasons, complete otherwise.

Configuration loading and the job boundary validate `workers`, `max_documents_per_scope`
(`2,000,000` AAA-scale default under [T-5275](../TODO.md)), `max_symbols_per_scope` (`500,000`
default), `max_relations_per_scope` (`2,000,000` default) and `locations_per_relation` as positive
integers. Booleans, strings, floats, missing values and nonpositive values are rejected, not
coerced or clamped. There is no additional upper cap. The separate centrally resolved
`source_dispositions` table and generic `enabled` setting retain their existing validation.
Disposition resolution preserves the typed symbol-index bounds.

### `acceptance`

1. Verify per-scope SQLite shards under `out/clangd_symbols/` and unavailable-scope coverage under
   `out/clangd_coverage/` alongside tool receipts in `out/clangd_tool_io/`. Known unsupported-only
   scopes receive empty shards with `SKIPPED_NA` producer metadata, not a fabricated SQLite
   coverage status. Only absent accepted scopes receive the generic
   `unavailable: no accepted C/C++ project scopes` row.
2. Write `cpp-symbol-index-summary.json` under `out/clangd_summary/` retaining upstream attempt
   bindings, per-scope results, counts and reasons (including `not_applicable_scopes` and separate
   `scopes`, `indexed_scopes` and `not_applicable_scopes` counts), stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_cpp_symbol_index/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. Item count is accepted symbols; external symbols are not included.

## Dataflow

```mermaid
flowchart LR
  cpp["jobs/job_cpp_compiled_analysis/*/current/out/cpp_case_material/"] --> job["job_cpp_symbol_index"]
  job --> scopes["load.accepted_cpp"]
  scopes --> run["index.scopes: clangd-indexer -> out/clangd_tool_io/"]
  run --> yaml["strict YAML normalization (2M docs / 500K syms / 2M rels)"]
  yaml --> positions["hash-verified bytes + UTF-16 span validation"]
  positions --> facts["out/clangd_symbols/ (sqlite): symbols + CALLS / REFERENCES"]
  facts --> publish["acceptance -> out/clangd_summary/"]
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  run -. "failed / stdout or stderr truncated / missing units" .-> gaps["out/clangd_coverage/ + gaps.jsonl"]
  run -. "ambiguous compile contexts" .-> gaps
  yaml -. "malformed / capped / unsupported or unmerged records" .-> gaps
  positions -. "unresolvable coordinates" .-> gaps
  facts -. "new-edge cap; retain later occurrences" .-> gaps
  gaps --> current
  scopes -. "unsupported-only: identity + SKIPPED_NA metadata" .-> publish
  scopes -. "changed accepted bytes" .-> stop["integrity exception"]
```

## Gaps

The source streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`;
[interchange](../architecture/job-interchange.md) wraps legacy text reasons as
`producer_reported_gap` (`retryable: false`), which does not make them advisory.

- Input absent or upstream failed: unavailable compiled catalog and no compile commands.
  Unsupported compile units are explicit `SKIPPED_NA` decisions, not missing supported-unit
  failures.
- Tooling failure: clangd timeout, OOM or nonzero exit; malformed YAML and an incomplete final
  document also prevent trustworthy full coverage.
- Coverage missing: processed/expected translation-unit mismatch, truncated stdout or stderr,
  ambiguous compile contexts, unsupported/unmerged documents, unresolved accepted-source positions,
  and document/symbol/relation limits (`2,000,000` / `500,000` / `2,000,000` defaults). External
  symbols and unresolved references are separate counters, not automatically gap records or
  evidence of complete resolution.
- Changed source/database/manifest or a matching checkpoint with missing/changed evidence is an
  integrity exception, not a successfully published gap.

Check each cause and its affected scope against the walk's user-approved expected list.

## Acceptance

1. **A. Inputs:** Match consumed `job_cpp_compiled_analysis` and `job_target_catalog` `current`
   attempt bindings, source-map hashes and normalized compile database; account for supported
   versus skipped commands.
2. **B. Independent comparison:** Compare clangd stderr's processed-file set with exact supported
   compile contexts, retaining the ambiguity gap for a multiply configured filename. Count accepted
   versus external YAML symbols independently; resolve sampled declaration spans against source
   bytes and compare call-bit references to stored edges and occurrence counts.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and compare
   each missing unit, parse failure or truncation to raw stdout/stderr and configured bounds;
   record unsupported inputs separately and stop for any unapproved cause.
4. **D. Baseline:** On authorized acceptance, save the corpus namespace and `stepwise.py accept`
   baseline with symbol/edge counts and translation-unit sets. This documentation is not live
   clangd acceptance.

The native triggers in [T-5233](../TODO.md) remain unverified by offline units. An authorized
acceptance must capture the pinned 23.1.0 YAML/diagnostics for declarations and definitions of the
same symbol and for one filename under distinct arguments and working directories. Does that
release emit duplicate symbol fragments or a different Refs shape, and can it attest each exact
selected configuration? If duplicate fragments occur, the desired merge/conflict policy must be
decided from that evidence before changing first-record semantics. Until then, no merged-symbol
or per-configuration native assurance is claimed. This repair changes no native tool, image,
asset lock or launch grant; build, smoke, integration and live acceptance were not run.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_cpp_symbol_index/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match. Topological `--restart-from-job` unlinks `current` on `job_cpp_symbol_index` and all
transitive descendants while keeping valid upstream `*/current` symlinks and historical
`attempt_<NNNN>` directories intact; any rerun executes all scopes inside a fresh
`jobs/job_cpp_symbol_index/default/attempt_<NNNN>/` directory without consulting another attempt's
scope checkpoint ([analyzer attempt scopes](analyzer-attempt-scopes.md)), seals `out/` read-only
(`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`. Clangd's native YAML is the pinned
stdout stream in `out/clangd_tool_io/`, not a detached `NativeResultReference` product. Composition
follows [python and retrieval](../architecture/python-and-retrieval.md); see
[job-local operational tuning](job-tuning.md) and
[cpp-index-jobs](cpp-index-jobs.md#tuning-and-whole-job-recovery-job_cpp_symbol_index).
