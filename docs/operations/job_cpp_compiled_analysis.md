---
title: "cpp_compiled_analysis"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_cpp_compiled_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# cpp_compiled_analysis

## Purpose

Turn accepted native build receipts, including captured native components of other build families,
into compile/link provenance, Clang AST, LLVM IR, Infer diagnostics and binary-symbol indices.
This job replays analysis over accepted materialized build inputs; it is not the original language
build, a proof of complete compilation, or an adjudicator of scanner findings.
A [Windows MSVC build](windows-msvc-build.md) can supply PE/PDB artifacts without supplying
a Linux replay environment. This job keeps the affected project blocked with a coverage gap.

<!-- generated:begin job=job_cpp_compiled_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

cpp_compiled_analysis

Job: `job_cpp_compiled_analysis`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4410) |
| `ast` | `ast.projects` | 1 | `cpp_analysis` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4335) |
| `binary` | `binary.projects` | 1 | `cpp_analysis` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4335) |
| `catalog` | `catalog.projects` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4195) |
| `compiled` | `compiled.projects` | 1 | `cpp_analysis` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4335) |
| `infer` | `infer.projects` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4335) |
| `ir` | `ir.projects` | 1 | `cpp_analysis` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4335) |
| `plan` | `plan.accepted_cpp_plan` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L3904) |
| `prepare` | `prepare.projects` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py#L4082) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | current_out | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | current_out | required | reject |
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
| `binary_symbols` | `binary` | `appsec-review/retrieval-index/2` | indexed | `compiled` | `find`, `trace` |
| `clang_ast` | `ast` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `find`, `search` |
| `cpp_blocked_branches` | `acceptance` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `coverage` |
| `cpp_build_graph` | `compiled` | `appsec-review/retrieval-index/2` | indexed | `build` | `find`, `trace` |
| `cpp_case_material` | `prepare` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `cpp_plan_and_summary` | `acceptance` | `appsec-review/cpp-compiled-analysis/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `infer_observations` | `infer` | `appsec-review/retrieval-index/2` | indexed | `observations` | `find`, `query_precomputed`, `search` |
| `llvm_ir` | `ir` | `appsec-review/retrieval-index/2` | indexed | `analysis` | `find`, `trace` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_cpp_compiled_analysis/test_cpp_compiled_analysis_graph.py` |
| live | `tests/live/test_seeded_clang_live.py` |
| unit | `tests/unit/job_cpp_compiled_analysis/test_clang_cfg.py`<br>`tests/unit/job_cpp_compiled_analysis/test_compile_and_replay.py`<br>`tests/unit/job_cpp_compiled_analysis/test_contract.py`<br>`tests/unit/job_cpp_compiled_analysis/test_job_pipeline.py`<br>`tests/unit/job_cpp_compiled_analysis/test_seeded_compiled.py`<br>`tests/unit/job_cpp_compiled_analysis/test_seeded_ir_and_record.py`<br>`tests/unit/job_cpp_compiled_analysis/test_terminal_gap.py`<br>`tests/unit/job_cpp_compiled_analysis/test_binary_and_infer_repairs.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_language_build`, `job_evidence_collection`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_cpp_compiled_analysis"]
  producer0["job_evidence_collection"]
  input0["static_tool_observations"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_evidence_collection"]
  input1["static_tool_evidence"]
  input_schema1["appsec-review/static-tool-evidence/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_evidence_collection"]
  input2["static_tool_io"]
  input_schema2["appsec-review/container-execution/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_language_build"]
  input3["topology_refinement_inputs"]
  input_schema3["appsec-review/build-topology-refinement/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_language_build"]
  input4["build_actions"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_language_build"]
  input5["jvm_build_actions"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_language_build"]
  input6["language_build_receipts"]
  input_schema6["appsec-review/language-build-handoff/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_language_build"]
  input7["build_workspaces"]
  input_schema7["application/octet-stream"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_target_analysis_plan"]
  input8["planning_feedback_cache"]
  input_schema8["appsec-review/target-analysis-proposal/3"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_analysis_plan"]
  input9["analysis_plan"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_target_analysis_plan"]
  input10["analysis_plan_documents"]
  input_schema10["appsec-review/target-analysis-plan/1"]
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
  output0["binary_symbols"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["clang_ast"]
  output_schema1["appsec-review/retrieval-index/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["cpp_blocked_branches"]
  output_schema2["appsec-review/retrieval-index/2"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["cpp_build_graph"]
  output_schema3["appsec-review/retrieval-index/2"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["cpp_case_material"]
  output_schema4["application/octet-stream"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["cpp_plan_and_summary"]
  output_schema5["appsec-review/cpp-compiled-analysis/2"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["infer_observations"]
  output_schema6["appsec-review/retrieval-index/2"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["llvm_ir"]
  output_schema7["appsec-review/retrieval-index/2"]
  job --> output7
  output7 -. schema .-> output_schema7
```

<!-- generated:end -->

## Process

Source: [handler and branch normalizers](../../src/appsec_review/jobs/job_cpp_compiled_analysis/job.py),
[seeded replay](../../src/appsec_review/jobs/job_cpp_compiled_analysis/seeded.py),
[IR normalization](../../src/appsec_review/jobs/job_cpp_compiled_analysis/llvm_ir.py) and
[source CFG parsing](../../src/appsec_review/jobs/job_cpp_compiled_analysis/clang_cfg.py).

### `plan`

1. Load accepted language-build receipts, require this snapshot, and derive native analysis actions.
   Require a capture-backed `native_compile_database` on each materialized native receipt;
   missing capture raises before project preparation. Include captured native components from
   other build families and require unique project keys. A build-system database alone is not
   a substitute for this admitted capture.
2. Sort by root/build system and publish `accepted-cpp-plan.json` with topology counts. No actions
   is explicitly not-applicable, not a successful compiler coverage claim.

### `prepare`

1. For each action recreate mutable source/build/replay staging and local checkpoints, preserving
   content-addressed evidence and ledgers. If an unsuccessful build has no workspace,
   retain a named blocked project instead of attempting analysis.
2. Verify workspace location, manifest schema, complete file-set equality and every file/artifact
   hash. Missing or changed accepted bytes raises; it is not an ordinary parser gap.
3. Copy the project's source and exact accepted recipe build directory. Names such as
   `src/build` and `src/target` do not exclude legitimate sources; only VCS metadata is ignored.
   For native and mixed-family captured components, verify and install their accepted compile
   database. The content-addressed `cpp-source-mapping/4` document binds source and retained build
   hashes, recipe directories, case snapshot and language-build provenance.

### `catalog`

1. Block unsuccessful or empty capture-backed native builds. Otherwise verify/reuse a catalog
   checkpoint keyed by build fingerprint, mapping, accepted compile/link identities and normalizer.
2. Locate and normalize compile commands, source paths, arguments and output paths; write the
   normalized database. Relative paths resolve from the accepted command directory; the recipe's
   exact source/build roots map to distinct scratch roots, including nonstandard build layouts.
   A filename suffix is never source admission. Directory plus arguments define command identity.
   Compiler options the replay tools do not know are dropped and precompiled-header wrappers are
   replaced; see [compiler options](cpp-compiled-analysis.md). The catalog records
   `dropped_compiler_options`, `left_out_compiler_options` and `build_compilers`, and a dropped option
   that can set macros or include paths is a named gap.
   The mutable replay database is reconstructed from verified immutable commands on catalog reuse
   and before AST/IR branch reuse or execution; altered staging never becomes new authority.
   Changed immutable bytes or conflicting embedded command context reject before replay.
   Invalid/missing compile data during normalization yields `INVALID_COMPILE_DATABASE` and reasons.
3. Catalog accepted build objects/libraries/executables and normalize bounded captured link
   commands from the receipt's hash-verified `link_database`, not a guessed workspace filename.
   A valid empty link list is distinct from absent or malformed data. Publish immutable
   artifact/link/compile catalogs and counts, then checkpoint an eligible catalog. Downstream
   C++ scopes verify the database's embedded command context and retained build bytes, preserve
   the working directory, and rebase path operands without changing macro values.
   Account for every accepted input/output link pair: a missing input creates a named relationship
   gap even when other inputs in the same link row survive. Retain the valid edges.

### `compiled`

1. For a blocked project publish unavailable branch coverage without tool execution. A Windows build
   is always blocked here: `Windows build products are available, but Linux compiled analysis cannot
   replay a Windows build`.
2. Otherwise build project, build-action, source, compile-unit and output entities. Use explicit
   compile-output and captured link relationships for `COMPILES_TO` and `LINKS_INTO`.
3. If no exact compile/link relationship resolves, mark shard coverage partial and propagate the
   same reason through the branch, disposition and final summary.

### `ir`

1. For each usable catalog, check the branch checkpoint; select admitted seeds in seeded mode,
   otherwise clear stale subset replay state before invoking `tool-native-cpp` IR analysis.
2. Require usable per-translation-unit replay results in both modes. Exit 2 with explicit
   failed-unit receipts allows unaffected units to survive; unusable receipts or other failed
   executions produce unavailable branch coverage and cannot be checkpointed.
3. Parse bounded LLVM IR and publish function/call/control-flow and def-use context with source
   mappings in both modes, using the same debug-aware parser and source CFG replay. Retain
   TU/linkage identities, accepted source hashes and real debug positions, never exact TU line 1.
   Each IR or source-CFG file is read in its own process, limited to 120 seconds of processor time
   and 1,200 seconds of wall time. A file that reaches a limit is a gap; the others are still read.
   Instruction-detail bounds retain structural successors, dominance and bounded direct calls;
   omitted detail is named. Name missing/malformed/oversized output and ambiguous cross-unit
   callees; do not invent edges. Seeded mode retains its bounded neighborhood/ledger and
   incomplete scope. Parse/CFG failures remain retryable, unlike intentional neighborhood bounds.

### `ast`

1. Run after IR: seeded AST selection uses the IR-defined neighborhood and binds its handoff
   identity. Full mode clears stale seeded replay state.
2. Invoke bounded Clang AST replay for selected or full compile units; preserve per-unit failures
   rather than erasing successful siblings. Full mode uses no guessed source-name/namespace filter.
   The replay container gets 20 seconds per translation unit, at least 1,800 and at most 7,200.
3. Normalize bounded AST declarations/calls. Full-mode source admission uses accepted paths before
   applying the node-detail limit; both source exclusions and detail truncation are named gaps.
   Missing/malformed output is a failed unit, not an empty valid translation unit. Finalize seeded
   resolution only after parsing and observing the requested linkage. Callable declarations include
   functions, methods, conversions, constructors and destructors, each recorded under the name Clang
   gives it. Clang's AST names only the complete-object variant of a constructor or destructor
   (`C1`/`D1`), while the IR often defines only the base or deleting one (`C2`, `D0`/`D2`), so the
   replay requests, and a seed is resolved by, either spelling of the same mangled signature.
   Overloads and other classes are never joined by display name. A failed parse or genuinely absent requested function cannot create a
   reusable resolved-seed result. An unobserved function in a unit stopped at the node-detail limit
   instead keeps an `ast_detail_limit` reason and a named gap, without scanning beyond the cutoff.
   That valid bounded partial result is reusable at the same limit; changing the limit invalidates it.

Seeded IR joins and handoff keys use compile-unit plus compiler linkage identity, never an
overload's display name. Local definitions take precedence; cross-TU matches require unique
external linkage. Ambiguous callees remain scoped declarations with a gap. The handoff retains
display names separately, and AST output is filtered by its mangled identity after the compiler's
broader name query; absent linkage metadata retains a membership-uncertainty gap. Equal innermost
seed ranges are unresolved, not arbitrary overload choices.

AST `loc`/`range.begin` positions and dump-order file elision resolve against accepted source
records and their unchanged bytes. Header tokens retain header hashes and byte positions.
Missing/conflicting positions, ambiguous mappings and macro spelling/expansion alternatives
retain raw metadata and compile-unit scope without normalized locations, with
`ast_location_unresolved` gaps. No absent position becomes exact TU line 1.

Filename tracking is separate from that coordinate uncertainty. Following LLVM 18.1.3's
[`JSONNodeDumper`](https://github.com/llvm/llvm-project/blob/llvmorg-18.1.3/clang/lib/AST/JSONNodeDumper.cpp),
each macro advances filename state through **spelling, then expansion**, in `loc`, range-begin
and range-end emission order. An omitted nested filename retains the preceding bare location's
state; `includedFrom` is not filename authority. The macro itself remains unlocated. Subsequent
file-elided foreign declarations are filtered before the node-detail budget, while accepted
transitions still require the existing cwd, source-hash, coordinate and custody checks. The
regressions for this rule are schema-derived fixtures, not claimed compiler recordings.

Node admission also retains the provenance of each supplied `loc`/`range` point, including both
macro branches, separately from the final stream filename. A node is excluded before detail
accounting only when every relevant branch is known foreign. Valid bare-point filename elision
uses the emitter state at that point; a missing/empty/malformed branch or unknown filename
prevents exclusion, as does any accepted source branch. Mixed and uncertain macros therefore
remain unlocated with their raw evidence and gaps. Neither `includedFrom` nor the final stream
filename establishes whole-node ownership. Filtering a foreign node does not prune its children
or skip filename-state advancement: accepted descendants can still use the detail budget.

### `infer`

1. For a usable project, run `tool-infer` twice on the accepted normalized compile database, each time
   with `memory="4g"`, `OCAMLRUNPARAM="o=40"` and `--compaction-if-heap-greater-equal-to-GB 1`:
   `infer capture --keep-going --jobs 4`, then `infer analyze --jobs 1` with the per-procedure bounds
   `--pulse-max-heap 201326592` and `--timeout 60`. Both share one time limit of 20 seconds per
   distinct source file, at least 3,600 and at most 7,200 seconds. Capture may use half of it.
   When capture is cut off or fails after writing `capture.db`, the captured files are still analyzed.
   If analysis exits before writing `report.json` while `.infer_runstate.json` and `results.db`
   exist, run fallback `infer report --quiet` to salvage completed procedure observations while
   preserving the primary failure receipt. Retain both execution receipts, compile database, report,
   bounded logs and `stats.jsonl`.
2. Parse bounded report JSON; preserve timeout/OOM/exit/malformed-report reasons, incomplete
   per-file progress, and procedures stopped by `--pulse-max-heap` or `--timeout` or skipped for the
   size of their control-flow graph as explicit gaps. A run that stopped early names how many source
   files were captured and analyzed. Compare the captured-source count, from the log or else from
   `capture.db`, with unique accepted compile sources; missing or unequal counts prevent complete
   coverage.
3. Retain only diagnostics mapping to accepted source hashes, with bounded traces and scanner
   severity/category. Unresolved diagnostic paths are gaps; changed mapped source bytes raises.

### `binary`

1. Invoke `tool-native-cpp` symbol inspection for usable projects. Per-artifact `nm`/`readelf`
   receipts must carry a valid `"tools"` subcommand mapping (and replay/catalog records validate
   `compile_unit_id` fail-closed), retaining exit, timeout, bounded stderr and truncation. Exit 2
   permits partial inspection results; other failed execution produces unavailable coverage.
   Missing/invalid `"tools"` or `compile_unit_id` records, missing subcommand receipts and omitted
   accepted artifacts fail closed into named reasons rather than empty clean coverage.
2. Index retained artifact metadata and bounded native symbol-table rows with containment edges.
   Do not assign original-source locations merely from symbol names.
3. Record/symbol/output cuts are explicit gaps. Failed inspection is not reusable complete empty
   symbol coverage; successful inspection with zero symbols remains valid.

### `acceptance`

1. Verify each branch's SQLite shard (`out/cpp_build_graph/`, `out/llvm_ir/`, `out/clang_ast/`,
   `out/infer_observations/`, `out/binary_symbols/`, `out/cpp_blocked_branches/`) and the zero-copy
   `cpp_case_material` directory clump (`kind="dir"`, `out/cpp_case_material/`), including AAA-scale
   seeded bounds (`seeded_bounds.unit_limit = 50000`, `function_limit = 200000`,
   `block_limit = 1000000` under [T-5275](../TODO.md)) that prevent silent translation-unit
   truncation on multi-project native builds.
2. Write `cpp-compiled-summary.json` under `out/cpp_plan_and_summary/` with project/branch counts
   and deduplicated reasons, stream canonical `appsec-review/producer-gap/1` records to
   `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_cpp_compiled_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and atomically
   flip `current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  build["jobs/job_language_build/*/current/out/{language_build_receipts,build_workspaces}"] --> job["job_cpp_compiled_analysis"]
  job --> plan["plan.accepted_cpp_plan"]
  plan --> prepare["prepare.projects -> out/cpp_case_material/ (kind=dir)"]
  prepare --> catalog["catalog.projects: compile / link / artifact catalogs"]
  catalog --> compiled["compiled.projects -> out/cpp_build_graph/"]
  catalog --> ir["ir.projects -> out/llvm_ir/"]
  ir --> ast["ast.projects -> out/clang_ast/"]
  catalog --> infer["infer.projects -> out/infer_observations/"]
  catalog --> binary["binary.projects -> out/binary_symbols/"]
  compiled --> publish["acceptance -> out/cpp_plan_and_summary/"]
  ir --> publish
  ast --> publish
  infer --> publish
  binary --> publish
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  catalog -. "invalid / blocked compile" .-> gaps["out/cpp_blocked_branches/ + gaps.jsonl"]
  ir -. "failed units / bounded output" .-> gaps
  infer -. "capture mismatch / unresolved diagnostics" .-> gaps
  gaps --> current
  prepare -. "accepted bytes changed" .-> stop["integrity exception"]
```

## Gaps

Legacy reasons stream to `gaps.jsonl` as `appsec-review/producer-gap/1` (`producer_reported_gap`)
under [interchange](../architecture/job-interchange.md), with default non-retryable metadata, not
advisory status.

- Input absent/failed: unbuilt planned projects, failed builds, empty captured native database and
  invalid/missing produced compile data during catalog normalization. A materialized native receipt
  lacking the required capture-backed database instead fails planning in `native_analysis_actions`;
  it is not a successful gap publication.
- Tooling failure: AST/IR/binary exit/timeout/OOM, failed replay units, missing/invalid AST, IR,
  binary or Infer reports, Infer capture-count absence/mismatch and unsupported output parsing.
- Coverage missing: no exact compile/link relation, ambiguous cross-unit IR callee, unresolved
  Infer path and seeded selection/no-seed/neighborhood limits (`unit_limit = 50000`,
  `function_limit = 200000`, `block_limit = 1000000`). Inspect branch coverage and seeded ledgers
  as well as canonical outcomes. Named presentation limits do not establish completeness outside
  the retained detail.
- Workspace/artifact/source hash violations raise. The execution-safety policy can stop a tool
  failure before fallback gap publication.

Every cause must be checked against a specific walk's approved expected list; build success alone
does not approve analysis loss.

## Acceptance

1. **A. Inputs:** Compare consumed `job_language_build`, `job_target_catalog`, and optional
   `job_evidence_collection` `current` attempt bindings, workspace/source hashes and captured
   native-component databases with planned project identities and prepared mappings.
2. **B. Independent comparison:** Count native compile and link rows, artifacts and per-unit replay
   outcomes independently. Compare AST/IR records and sampled source locations, Infer capture and
   diagnostic counts, and raw binary symbol counts with retained indexed prefixes.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes, reconcile
   every branch coverage row and seeded ledger, account for omitted slices and partial siblings,
   and compare causes with the expected list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with compile identities and per-branch counts/dispositions. No live compiler acceptance is
   asserted by this page.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_cpp_compiled_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and upstream
`current` attempt bindings match. Topological `--restart-from-job` unlinks `current` on
`job_cpp_compiled_analysis` and all transitive descendants (`job_cpp_symbol_index`,
`job_clang_static_analysis`, `job_cpg_analysis`, `job_cbmc_analysis`,
`job_esbmc_analysis`, `job_code_graph_index`, and
downstream consumers) while keeping valid upstream `*/current` symlinks and historical
`attempt_<NNNN>` directories intact; any rerun executes `prepare.projects` and all enabled
compiler/analyzer branches in a fresh `attempt_<NNNN>/` directory without salvaging branch or unit
checkpoints across attempts, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`.

Historical catalogs cannot retroactively recover lost cwd/link context; regenerate them from
published build receipts. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[job-local operational tuning](job-tuning.md) and
[cpp-compiled-analysis](cpp-compiled-analysis.md#tuning-and-whole-job-recovery-job_cpp_compiled_analysis).
## Deployment boundary

The Python job and scope normalizers are source-mounted; application-code deployment follows the
existing signed-source reload procedure. The native driver follows it too: the job copies
`containers/tools/native-cpp/native.py` from the mounted checkout into the container's scratch folder
as `_native_driver.py` and runs that copy, and the driver's SHA-256 is part of the job's input
identity. A driver change therefore needs a source reload, not an image rebuild. The copy baked into
the image at `/opt/appsec/native.py` runs only when the checkout has no such file. A change to the
image's compilers or packages still needs a rebuild and the normal verified image-pin rollout.

The source's hard-coded compiler/tool labels and generated missing task bindings are not proof of
the executed tool version. Verify execution receipts and [image pins](image-pin-verification.md);
[T-147](../TODO.md) and [T-157](../TODO.md)
remain metadata limitations, not documentation-authorized code repairs.
