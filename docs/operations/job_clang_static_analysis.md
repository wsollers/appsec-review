---
title: "clang_static_analysis"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_clang_static_analysis"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---

# clang_static_analysis

## Purpose

Run clang-tidy and Clang's static analyzer over supported accepted compile units and retain
source-bound diagnostics, notes and fix-it presence. This supplies scanner judgments for later
review and graph corroboration, not confirmed vulnerabilities. Seeded mode covers only selected
translation units and explicitly labels diagnostics relative to seeds and their known neighborhood.

<!-- generated:begin job=job_clang_static_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

clang_static_analysis

Job: `job_clang_static_analysis`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_clang_static_analysis/job.py#L978) |
| `analyze` | `analyze.scopes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_clang_static_analysis/job.py#L952) |
| `load` | `load.accepted_cpp` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_clang_static_analysis/job.py#L944) |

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
| `clang_static_observations` | `analyze` | `appsec-review/retrieval-index/2` | indexed | `observations` | `find`, `query_precomputed`, `search` |
| `clang_static_raw` | `analyze` | `application/json` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `clang_static_scope_coverage` | `acceptance` | `appsec-review/cpp-index-coverage/1` | indexed | `observations` | `coverage` |
| `clang_static_summary` | `acceptance` | `appsec-review/clang-static-analysis-handoff/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | `tests/live/test_seeded_clang_live.py` |
| unit | `tests/unit/job_clang_static_analysis/test_diagnostic_fidelity.py`<br>`tests/unit/job_clang_static_analysis/test_outcomes_and_reuse.py`<br>`tests/unit/job_clang_static_analysis/test_plist_fidelity.py`<br>`tests/unit/job_clang_static_analysis/test_source_admission.py`<br>`tests/unit/job_clang_static_analysis/test_clang_static_analysis.py`<br>`tests/unit/job_clang_static_analysis/test_clang_static_tool.py`<br>`tests/unit/job_clang_static_analysis/test_contract.py`<br>`tests/unit/job_clang_static_analysis/test_seeded_clang_static.py`<br>`tests/unit/job_code_graph_index/test_producers.py::test_diagnostic_rows_empty_filtering_sorting_and_truncation`<br>`tests/test_analyzer_attempt_scopes.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_clang_static_analysis"]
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
  output0["clang_static_observations"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["clang_static_raw"]
  output_schema1["application/json"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["clang_static_scope_coverage"]
  output_schema2["appsec-review/cpp-index-coverage/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["clang_static_summary"]
  output_schema3["appsec-review/clang-static-analysis-handoff/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

Source: [handler and diagnostic adapter](../../src/appsec_review/jobs/job_clang_static_analysis/job.py),
[seed selection](../../src/appsec_review/jobs/job_clang_static_analysis/seeded.py) and
[scope custody](../../src/appsec_review/jobs/cpp_index_scopes.py).

### `load`

1. Resolve `cpp_case_material` (`kind="dir"`), `cpp_plan_and_summary`, `catalog_documents`, and
   optional scanner seed `Artifact`s via `Job.consumes` (`ctx.inputs(...)`, `ctx.dir_inputs(...)`,
   `ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/<artifact>/`. Verify compile
   databases, source mappings and target snapshot; preserve failed or commandless projects as
   unavailable cases.
2. Freeze planned scope identities; no build is repeated by this job. Seeded translation-unit
   selection uses the AAA-scale `seeded_bounds.unit_limit = 50000` default ([T-5275](../TODO.md))
   so multi-project C/C++ builds are not silently truncated at small-repo unit caps.

Every normalized compile command already requires exactly one source entry in the compiled
producer's accepted mapping (`normalize_compile_db`). `prepare.projects` constructs that mapping
from materialized files; a missing command source makes `catalog.projects` report
`INVALID_COMPILE_DATABASE`, which `accepted_cpp_scopes` excludes as unavailable. After a successful
catalog, scope loading re-verifies mapped source bytes. Thus a compile row without an accepted
source is not a supported partial Clang input: the pre-execution guard remains fail-closed, with
no unadmitted-source execution or blanket integrity catch. Focused units exercise real prepare,
catalog and scope functions; they do not claim a live end-to-end acceptance run.

### `analyze`

1. Re-read and compare scope sets. Partition supported compile commands; do not launch scopes
   containing only unsupported inputs. In seeded mode, derive an admitted seed plan and the
   compiled-analysis neighborhood per scope.
2. Bind scope, adapter, settings, tool and optional seed/neighborhood identities to a checkpoint.
   Reuse only verified matching evidence. With no seeds or selected supported rows, run no engine
   and preserve the seeded ledger's omissions.
3. Invoke both engines through `tool-clang-static-analysis`, each in its own scratch directory
   with a file-size ceiling and the accepted compile working directory. Clang-tidy uses an explicit
   non-inheriting configuration and clears default checks before applying the central selection;
   target `.clang-tidy` files do not select checks. On tool/image exception, timeout, OOM or truncated streams/output,
   discard that engine's result and record why. A failed exit is discarded except seeded per-unit failure reports allow
   successful units to survive.
4. Read bounded JSON diagnostics and per-unit results. Preserve parse/diagnostic-cap reasons.
   The wrapper drains output incrementally and bounds retained diagnostics before aggregation,
   not after buffering all units. Resolve each diagnostic span to physical accepted bytes;
   reject malformed optional spans, and drop out-of-range primary coordinates with a reason.
   Publish observations, accepted source entities and `OBSERVED_AT` edges, including notes,
   reported severity and fix-it flag. Cross-file notes/ranges carry resolving accepted hashes and
   spans or an explicit unresolved gap. Report trace counts/cuts through graph projection.
5. In seeded mode classify placement and record failed/unresolved seeds; never claim whole-scope
   coverage. Publish an observations shard and coverage row. Save full-mode results, but do not
   checkpoint seeded results with engine or translation-unit failures. Missing/malformed, omitted
   or duplicated per-file outcomes cannot be replaced by aggregate zero-exit success: affected
   seeds are unresolved (`not_run`), and incomplete outcomes are not checkpointed in either mode.
   Successful outcomes and positive diagnostics from unaffected files remain usable. With no
   verified successful file outcome across the executed engines, coverage is unavailable.

Per-unit outcome `compile_unit_id` is the SHA-256 of canonical UTF-8 JSON (sorted keys, compact
separators, unescaped Unicode, trailing newline) containing `schema` with value
`appsec-review/clang-compile-unit/1`, `directory`, `file`, `arguments` and `source_sha256`.
The selected row supplies the rebased directory/arguments and the admitted source mapping supplies
the source hash. The reader and standalone wrapper derive the same identity; it is not an ordinal
or a filename/count approximation. Identical contexts execute once, but distinct command or cwd
variants of a shared source each require exactly one matching outcome. Duplicate, missing,
unexpected or path-mismatched identities block checkpointing and leave the affected seeds unresolved.
Clang-tidy gets a one-row standard compilation database per selected context (without the adapter's
extra source-hash field); otherwise it could load all commands for a shared filename on every call.
Adapter identity `/9` also invalidates pre-byte-range checkpoints; old output is not rewritten or upgraded.

LLVM 18 diagnostic-level notes precede flat path events/control/pop-up pieces in the retained
trace; event depth preserves call nesting. Piece ranges and bounded control-edge spans resolve
against admitted source hashes and bytes. `trace_length`, `trace_retained_count` and
`trace_omissions` distinguish the shared 256-piece cut from the per-retained-piece 16-range/edge
and 4096-character cuts. Malformed arrays, nested call objects and inconsistent counts are not
complete output. The fixtures and hard pre-live image/acceptance gap are described in
[Operating Clang static analysis](clang-static-analysis.md).
Inclusive plist range endpoints are resolved using the boundary after the reported byte, not
diagnostic-point validation. Starts/diagnostic points remain strict, so continuation-byte starts
and split-character or out-of-source ends stay unresolved. Graph projection retains the exact
upstream omission counters separately from any additional display-step clipping.

Seeded placement retains every compiled-analysis function identity associated with a physical
seed; repeated header definitions in different translation units are not reduced to one name.
Range-width selection is per reported compile-unit identity, never a way to select a TU.
Current diagnostic records do not identify their compiling TU, so multiple innermost candidates
produce `function: null`, sorted `function_candidates`, and an explicit `function_ambiguity`.
`in_seed_function` and `seeds` assert only associations shared by all candidates; associations
valid for only some candidates remain in `candidate_seeds` with `in_neighborhood` placement.
Direct `at_seed` matches remain valid regardless of function ambiguity. Legacy single-function
handoffs keep their unambiguous placement.

The seeded checkpoint identity includes all seed-function memberships, ranges, depths and
reported compile-unit identities. Reordered or duplicate seed-function rows are equivalent;
adding/removing an identity or changing its scope invalidates reuse. The consumer implementation
identity is versioned so older last-wins placement is not reused.
It also includes selected seeds' source-observation identities and all output-affecting omitted,
outside-database and unlocated population counts. Changing those refreshes the ledger even when
selected locations are unchanged. Reordering the same identities is equivalent. Distinct scope
identities and non-reused execution generations write separate evidence directories, preserving
previous wrapper, stream and ledger bytes even when incomplete outcomes are retried.

### `acceptance`

1. Verify per-scope SQLite shards under `out/clang_static_observations/` and unavailable-scope
   coverage under `out/clang_static_scope_coverage/` alongside raw tool outputs in
   `out/clang_static_raw/` ([python and retrieval](../architecture/python-and-retrieval.md)).
2. Write `clang-static-analysis-summary.json` under `out/clang_static_summary/` with upstream
   attempt bindings, per-scope results, observation counts and reasons, stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_clang_static_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically
   flip `current -> attempt_<NNNN>`. Summary counts distinguish analyzed and not-applicable scopes.
   Unsupported-only scopes retain `SKIPPED_NA`, identity and input decisions in the summary and an
   empty scope shard's producer metadata. They create neither an unavailable-input row nor a
   fictitious complete-analysis row. No runnable scopes and no unavailable cases is `NOT_APPLICABLE`.

## Dataflow

```mermaid
flowchart LR
  cpp["jobs/job_cpp_compiled_analysis/*/current/out/cpp_case_material/"] --> job["job_clang_static_analysis"]
  seeds["optional scanner seeds + neighborhood"] --> analyze["analyze.scopes (unit_limit=50000)"]
  job --> analyze
  analyze --> engines["clang-tidy + clang --analyze -> out/clang_static_raw/"]
  engines --> mapping["bounded diagnostics + accepted source mapping"]
  mapping --> shard["out/{clang_static_observations,clang_static_scope_coverage}/"]
  shard --> publish["acceptance -> out/clang_static_summary/"]
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  engines -. "failure / bounds" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  mapping -. "unresolved diagnostic" .-> gaps
  gaps --> current
  cpp -. "changed source or checkpoint evidence" .-> stop["integrity exception"]
```

## Gaps

This producer's text reasons stream to `gaps.jsonl` as `appsec-review/producer-gap/1`
(`producer_reported_gap`) through [interchange](../architecture/job-interchange.md). Their default
non-retryable metadata is not advisory classification.

- Input absent/failed: unavailable compiled catalog, missing commands or upstream failure.
  Unsupported units are `SKIPPED_NA`, not failed Clang coverage.
- Tooling failure: unavailable tool/image, timeout, OOM, nonzero engine exit, and seeded per-unit
  failures; malformed/missing JSON is an adapter/output failure.
- Coverage missing: execution/output/diagnostic bounds; diagnostic path outside accepted source;
  invalid physical spans, unresolved trace locations/ranges and missing per-file outcome records;
  no seeds, unselected/unsupported seed units, missing known neighborhood and unresolved seed
  dispositions. Seeded coverage stays partial, or unavailable when every executed engine failed.
- Changed accepted mappings/database or matching checkpoint artifacts raises an integrity error.
  The execution-safety policy may stop at a tool failure before the fallback gap is published.

Read [jobs and runtime](../architecture/jobs-and-runtime.md) separately from coverage. None of
these reasons is automatically expected in a walk.

## Acceptance

1. **A. Inputs:** Compare consumed `job_cpp_compiled_analysis` and `job_target_catalog` `current`
   attempt bindings and source/compile hashes, supported command set, and, for seeded mode, seed
   identities and neighborhood provenance.
2. **B. Independent comparison:** Count diagnostics in each raw engine JSON under
   `out/clang_static_raw/` before normalization; reconcile accepted versus dropped locations against
   source bytes, traces and fix-it flags. Compare executed translation-unit lists and per-seed
   placement with the input plan.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes by code and
   retained reason; compare failures to receipts and parser outputs, and seeded omissions to the
   ledger. Record the cost of any user-approved expected cause.
4. **D. Baseline:** At authorized acceptance, save `stepwise.py accept`, corpus namespace and baseline
   with per-engine diagnostic/coverage counts and seed disposition counts. No live engine run is
   claimed here.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_clang_static_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and upstream
`current` attempt bindings match. Topological `--restart-from-job` unlinks `current` on
`job_clang_static_analysis` and all transitive descendants while keeping valid upstream `*/current`
symlinks and historical `attempt_<NNNN>` directories intact; any rerun executes all selected scopes
inside a fresh `jobs/job_clang_static_analysis/default/attempt_<NNNN>/` directory without reading
another attempt's scope checkpoint ([analyzer attempt scopes](analyzer-attempt-scopes.md)), seals
`out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`. Generated
task/tool bindings remain [T-147](../TODO.md); this is deterministic tool execution, not model
inference. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[job-local operational tuning](job-tuning.md) and
[clang-static-analysis](clang-static-analysis.md#tuning-and-whole-job-recovery-job_clang_static_analysis).
