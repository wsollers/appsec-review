---
title: "cpg_analysis"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_cpg_analysis"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---

# cpg_analysis

## Purpose

Retain a bounded Joern CPG for accepted native scopes and, in seeded mode, expose the bounded
per-function export that was actually produced. A retained CPG binary is not usable CPG/PDG
coverage, a security observation, or a finding. The producer deliberately publishes a blocked
evidence marker and zero security observations even when a CPG exists.

Joern remains retired by policy, disabled and omitted from normal execution plans. Omission
produces no skip attempt or handoff. The structured retirement metadata below is emitted only
if acceptance is reached; it is not evidence that the retired tool ran, and this repair does
not authorize enabling it.

<!-- generated:begin job=job_cpg_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

cpg_analysis

Job: `job_cpg_analysis`. Enabled in the dev recipe: **false**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpg_analysis/job.py#L639) |
| `generate` | `generate.scopes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpg_analysis/job.py#L610) |
| `load` | `load.accepted_cpp` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpg_analysis/job.py#L601) |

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
| `cpg_binary` | `generate` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `cpg_graph_coverage` | `generate` | `appsec-review/retrieval-index/2` | indexed | `observations` | `coverage`, `find` |
| `cpg_scope_coverage` | `acceptance` | `appsec-review/cpp-index-coverage/1` | indexed | `observations` | `coverage` |
| `cpg_summary` | `acceptance` | `appsec-review/cpg-analysis/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_cpg_analysis/test_cpg_analysis_graph.py` |
| live | None declared |
| unit | `tests/unit/job_cpg_analysis/test_audit_closure.py`<br>`tests/unit/job_cpg_analysis/test_contract.py`<br>`tests/unit/job_cpg_analysis/test_export_and_seeded.py`<br>`tests/unit/job_cpg_analysis/test_handlers.py`<br>`tests/test_cpg_export.py`<br>`tests/test_seeded_cpg.py`<br>`tests/test_analyzer_attempt_scopes.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **false**.

Declared predecessors: `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_cpg_analysis"]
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
  output0["cpg_binary"]
  output_schema0["application/octet-stream"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["cpg_graph_coverage"]
  output_schema1["appsec-review/retrieval-index/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["cpg_scope_coverage"]
  output_schema2["appsec-review/cpp-index-coverage/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["cpg_summary"]
  output_schema3["appsec-review/cpg-analysis/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

Source: [job](../../src/appsec_review/jobs/job_cpg_analysis/job.py),
[seeded execution](../../src/appsec_review/jobs/job_cpg_analysis/seeded.py) and
[export reader](../../src/appsec_review/jobs/job_cpg_analysis/export.py).

### `load`

1. Read and verify accepted compiled-analysis scopes, compile databases, materialized sources and
   manifest via [scope helpers](../../src/appsec_review/jobs/cpp_index_scopes.py).
2. Require the current target snapshot and retain unavailable cases. Do not repair or rebuild them.

### `generate`

1. Re-read scopes and reject a changed plan. If disabled, launch nothing and return named disabled
   coverage for existing scopes. This describes the handler if dispatched; scheduling enablement
   is separate from the in-job flag.
2. If enabled, plan optional seeds and run bounded scope workers. No seeds, or no supported selected
   rows, yields a seeded ledger and blocked shard without running a container. A whole-program
   scope with no supported compile units instead records not-applicable inputs and an empty
   applicability shard, without launching Joern or inventing missing-tool gaps.
3. Verify a matching checkpoint or invoke `tool-joern` c2cpg on the accepted source root and
   rewritten compile database. Enforce `max_cpg_bytes` with `RLIMIT_FSIZE` at limit plus one;
   discard partial, oversized, empty or non-regular output. Record timeout, OOM and nonzero exits.
4. Retain a valid CPG and its manifest, accepted database, receipt and resource-limit disposition.
   Carry `JOERN_GAP` on analysis scopes: it describes missing general CPG/PDG coverage, not whether
   a binary was generated. Exact selected source identities (relative or under the known source
   mounts), not path suffixes, determine the seeded exclusion predicate.
5. In seeded mode with a valid CPG, run the separate export command with per-file limits. Reject
   failed/missing export output; parse bounded CSV into `cpg-export.json`, retaining per-function
   facts and gaps. Missing table halves, malformed columns/rows/encoding, field/file/row limits
   and unresolved AST ownership are named gaps, never evidence of a clean empty function.
   Optional labels absent in their entirety are not assumed malformed. AST ownership is bounded
   independently of row order; clipped display names never supply logical function identities.
   A unique producer-reported method name, full name, signature, filename and source coordinates
   supply the semantic function identity, hashed before display clipping. Export-local METHOD
   numbers are retained separately as `export_node_id` provenance, never in a semantic ID.
   Consistent node/edge renumbering therefore preserves established logical identities and facts.
   Missing/unresolved fields or an incomplete METHOD table yield `identity_status: unknown`.
   Multiple METHOD nodes with the same semantic key yield `ambiguous`. Both keep
   `function_id: null` and distinct
   export-local records bound to the export artifact and node number, with named gaps rather
   than guessed cross-export equivalence. A repeated native METHOD ID cannot be addressed
   uniquely and is omitted with `cpg_export_duplicate_method_id`, not resolved by row order.
   These identities describe producer-reported data, not proof of source mapping or native
   frontend fidelity. Overloads and unclipped semantic/source differences remain distinct
   through the graph-neighborhood consumer.
   Discard the owned raw export tree and staged CPG copy on every outcome, including parser or
   execution failure. Preserve receipts, streams, input CPG, prior attempts and referenced
   native evidence; an overlap with disposable paths fails integrity rather than deleting it.
6. Publish a blocked evidence entity with zero observations. Exported functions add AST-node
   facts and partial coverage; otherwise coverage is unavailable. Attach seeded ledger/selection
   reasons. A nonempty bounded export with gaps remains partial; a failed/empty export stays
   unavailable. Do not checkpoint a failed seeded build or export. Retry uses a fresh evidence
   generation, retaining earlier evidence bytes; a successful bounded subset can be checkpointed.

### `acceptance`

1. Verify per-scope SQLite shards under `out/cpg_graph_coverage/` and disabled/unavailable coverage
   under `out/cpg_scope_coverage/` alongside retained binaries in `out/cpg_binary/`.
2. Write `cpg-analysis-summary.json` under `out/cpg_summary/` with scope, disabled and
   generated-CPG counts, stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_cpg_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip
   `current -> attempt_<NNNN>`. Observation and item counts remain zero. An analyzed scope finishes
   with gaps; no scopes/cases, or only unsupported whole-program scopes without upstream failures,
   is `NOT_APPLICABLE`.

## Dataflow

```mermaid
flowchart LR
  cpp["jobs/job_cpp_compiled_analysis/*/current/out/cpp_case_material/"] --> job["job_cpg_analysis"]
  job --> enabled{"generate.scopes: enabled?"}
  enabled -->|yes, selected input| cpg["c2cpg -> out/cpg_binary/"]
  cpg -->|seeded only| export["bounded export: cpg-export.json"]
  export --> shard["out/cpg_graph_coverage/ (sqlite)"]
  cpg --> shard
  enabled -. "disabled / no seeds" .-> gaps["out/cpg_scope_coverage/ + gaps.jsonl"]
  enabled -. "unsupported whole-program inputs" .-> na["not-applicable inputs + empty shard"]
  cpg -. "failed / too large / no general export" .-> gaps
  export -. "failed / no usable functions" .-> gaps
  export -. "bounded usable subset + parser gaps" .-> shard
  na --> publish
  gaps --> publish["acceptance -> out/cpg_summary/"]
  shard --> publish
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
```

## Gaps

`JOERN_GAP`, `JOERN_DISABLED`, seeded export-scope/no-export/no-seed messages, selection omissions
and tool reasons are **legacy text**, streamed to `gaps.jsonl` as `appsec-review/producer-gap/1`
with code `producer_reported_gap` by [interchange](../architecture/job-interchange.md) and default
non-retryable metadata, not an advisory waiver.

- Coverage missing: disabled analysis, retained binary without general source-mapped CPG/PDG
  export, seeded-only extent, absent seeds, unsupported selected units and export parser bounds.
- Tooling failure: CPG/export timeout, OOM, exit failure, missing/empty output, file-size ceiling,
  missing export directory or unusable CSV. Partial CPG bytes are discarded, not evidence.
- Input absent/failed: upstream unavailable catalogs and commandless scopes. Changed accepted
  source/database or mismatched matching-checkpoint manifest raises an integrity exception.

The permanent-looking limitation is still a cost that a specific walk must explicitly approve.

## Acceptance

1. **A. Inputs:** Compare consumed `job_cpp_compiled_analysis`, `job_target_catalog`, and optional
   `job_evidence_collection` `current` attempt bindings, scope/database/source identities, enabled
   flag and optional seed plan with actual execution receipts.
2. **B. Independent comparison:** Hash and size-check retained `out/cpg_binary/` bytes against the
   manifest and limit disposition. In seeded mode compare bounded export function rows with indexed
   facts. Verify zero security observations and distinguish blocked markers from exported functions.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and compare
   disabled/no-seed scopes, discarded binaries, export failures and inherited unavailable cases to
   receipts and ledgers. Reconcile all causes with the walk's approved expected list.
4. **D. Baseline:** On authorized acceptance, record corpus namespace and `stepwise.py accept`
   baseline with generated/exported/disabled counts and coverage. No CPG or live acceptance was
   produced by this documentation change.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_cpg_analysis/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match. Topological `--restart-from-job` unlinks `current` on `job_cpg_analysis` and all transitive
descendants while keeping valid upstream `*/current` symlinks and historical `attempt_<NNNN>`
directories intact; any rerun executes all selected scopes inside a fresh
`jobs/job_cpg_analysis/default/attempt_<NNNN>/` directory without reading another attempt's scope
checkpoint ([analyzer attempt scopes](analyzer-attempt-scopes.md)), seals `out/` read-only
(`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`. Disabled work never reuses enabled
success as coverage. [Image pins](image-pin-verification.md) and [signing](signing.md) are shared
gates; the [source](../../src/appsec_review/jobs/job_cpg_analysis/job.py) is authoritative for
seeded per-function export. Generated bindings remain [T-147](../TODO.md).

The CSV reader and job adapters are mounted application sources, not Joern image assets, so source
edits deploy via signed-source reload at an explicit run boundary rather than a Joern image
rebuild. See [job-local operational tuning](job-tuning.md) and [cpp-index-jobs](cpp-index-jobs.md#tuning-and-whole-job-recovery-job_cpg_analysis).
