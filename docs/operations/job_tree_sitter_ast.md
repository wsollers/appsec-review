---
title: "tree_sitter_ast"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# tree_sitter_ast

## Purpose

Provide source-bound syntax nodes and containment for accepted target and retained generated
sources, with a bounded language-neutral syntax projection where implemented. Parsing is not type
checking, name/import resolution, call-target resolution or vulnerability analysis. A parseable
tree and a complete AST shard do not imply a complete semantic projection.

The normalizer also synthesizes bounded, syntax-derived per-function CFGs and guard polarity
from admitted CST nodes and unchanged source bytes. `tree_sitter_cfg`
(`appsec-review/tree-sitter-cfg/1`) retains node/edge artifacts and a manifest; the analysis shard
exposes function summaries, CFG nodes and guards. Unsupported lowering, truncation and unknown
control flow remain explicit, independently of successful parsing. See
[CFG semantics and limits](../architecture/tree-sitter-ast.md).

<!-- generated:begin job=job_tree_sitter_ast -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

tree_sitter_ast

Job: `job_tree_sitter_ast`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_tree_sitter_ast/job.py#L654) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_tree_sitter_ast/job.py#L654) |
| `parse` | `parse.dynamic_scopes` | 8 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_tree_sitter_ast/job.py#L654) |
| `plan` | `plan.route_scopes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_tree_sitter_ast/job.py#L654) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `generated_source_backing` | `load` | `appsec-review/generated-source-backing/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `tree_sitter_acceptance` | `acceptance` | `appsec-review/tree-sitter-ast/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `tree_sitter_ast` | `parse` | `appsec-review/tree-sitter-normalizer/1` | indexed | `analysis` | `find`, `query_syntax`, `search`, `trace` |
| `tree_sitter_cfg` | `parse` | `appsec-review/tree-sitter-cfg/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `tree_sitter_coverage` | `acceptance` | `appsec-review/tree-sitter-ast/1` | indexed | `analysis` | `coverage` |
| `tree_sitter_node_shards` | `parse` | `appsec-review/tree-sitter-normalizer/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `tree_sitter_scope_results` | `parse` | `appsec-review/tree-sitter-ast/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `tree_sitter_tool_io` | `parse` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_tree_sitter_ast/test_container_parser_routes.py` |
| live | `tests/integration/test_tree_sitter_ast_live.py` |
| unit | `tests/unit/job_tree_sitter_ast/test_cfg_and_guards.py`<br>`tests/unit/job_tree_sitter_ast/test_cfg_control.py`<br>`tests/unit/job_tree_sitter_ast/test_cfg_query_bounds.py`<br>`tests/unit/job_tree_sitter_ast/test_contract.py`<br>`tests/unit/job_tree_sitter_ast/test_model.py`<br>`tests/unit/job_tree_sitter_ast/test_normalize_and_projection.py`<br>`tests/unit/job_tree_sitter_ast/test_scope_execution.py`<br>`tests/unit/job_tree_sitter_ast/test_generated_sources.py`<br>`tests/unit/job_tree_sitter_ast/test_job_and_dagster.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_language_build`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_tree_sitter_ast"]
  producer0["job_review_intake"]
  input0["review_intake"]
  input_schema0["appsec-review/review-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_target_catalog"]
  input1["target_artifact_inputs"]
  input_schema1["appsec-review/target-artifact-intake/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_catalog"]
  input2["source_files"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["declaration_symbols"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["components"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["target_documents"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["build_units"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_target_catalog"]
  input7["catalog_documents"]
  input_schema7["appsec-review/target-catalog/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_language_build"]
  input8["topology_refinement_inputs"]
  input_schema8["appsec-review/build-topology-refinement/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_language_build"]
  input9["build_actions"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_language_build"]
  input10["jvm_build_actions"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_language_build"]
  input11["language_build_receipts"]
  input_schema11["appsec-review/language-build-handoff/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_language_build"]
  input12["build_workspaces"]
  input_schema12["application/octet-stream"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  output0["generated_source_backing"]
  output_schema0["appsec-review/generated-source-backing/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["tree_sitter_acceptance"]
  output_schema1["appsec-review/tree-sitter-ast/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["tree_sitter_ast"]
  output_schema2["appsec-review/tree-sitter-normalizer/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["tree_sitter_cfg"]
  output_schema3["appsec-review/tree-sitter-cfg/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["tree_sitter_coverage"]
  output_schema4["appsec-review/tree-sitter-ast/1"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["tree_sitter_node_shards"]
  output_schema5["appsec-review/tree-sitter-normalizer/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["tree_sitter_scope_results"]
  output_schema6["appsec-review/tree-sitter-ast/1"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["tree_sitter_tool_io"]
  output_schema7["appsec-review/container-execution/1"]
  job --> output7
  output7 -. schema .-> output_schema7
```

<!-- generated:end -->

## Process

Source: [job](../../src/appsec_review/jobs/job_tree_sitter_ast/job.py),
[scope planning](../../src/appsec_review/jobs/job_tree_sitter_ast/model.py),
[execution](../../src/appsec_review/jobs/job_tree_sitter_ast/scope_execution.py), and
[normalization](../../src/appsec_review/jobs/job_tree_sitter_ast/normalize.py).

### `load`

1. Resolve `REVIEW_INTAKE` and `job_target_catalog` `Artifact`s (`CATALOG_DOCUMENTS`,
   `SOURCE_FILES`, `DECLARATION_SYMBOLS`, `COMPONENTS`, `TARGET_DOCUMENTS`, `BUILD_UNITS`,
   `TARGET_ARTIFACT_INPUTS`) from `jobs/<upstream>/*/current/out/<artifact>/` via `Job.consumes`,
   then verify partition, component, and build-target schemas and snapshot agreement.
2. Load generated-source artifacts from `job_language_build` (`LANGUAGE_BUILD_RECEIPTS`,
   `BUILD_ACTIONS`, optional zero-copy `BUILD_WORKSPACES` `kind="dir"` clumps) through the
   [generated-source reader](../../src/appsec_review/jobs/job_tree_sitter_ast/generated_sources.py)
   under file/byte bounds (`max_generated_files = 4096`, `max_generated_total_bytes = 134217728`),
   writing immutable backing copies into `GENERATED_SOURCE_BACKING`
   (`out/generated_source_backing/`, `appsec-review/generated-source-backing/1`); reject
   logical-path collisions with target sources.
3. Load the repository's grammar lock and resolve the pinned Tree-sitter image. Invalid lock,
   untrusted input identity, or snapshot mismatch stops; image/signature policy remains in
   [image verification](image-pin-verification.md) and [signing](signing.md).

### `plan`

1. Select **all** source-in-scope catalog files with languages across unbounded AAA-scale corpora
   without corpus-dropping `max_files` truncation. Assign the deepest component/build root,
   separate generated translation scopes, route TSX explicitly, order each scope's files
   `first_party` first under the frozen review disposition table (`config/first_party.py`,
   [T-5016](../TODO.md)), and chunk sorted files into bounded parser scopes
   (`max_files_per_scope = 256`, `max_source_bytes_per_scope = 33554432`,
   `max_file_bytes = 2097152`). Include relevant catalog exclusions and the disposition table in
   scope identity.
2. Remove Swift scopes when policy disables Swift; partition remaining scopes by locked grammar.
   Preserve missing grammars, generated-source gaps, and exclusions outside any source scope as
   unavailable/partial dispositions, never silently unplanned files.

### `parse`

1. Dispatch all planned scope chunks across the worker pool (`workers = 8`), requiring target and
   generated files to have separate read-only source mounts (`GENERATED_SOURCE_BACKING` is
   read-only backing, never writable scratch).
2. Stage each bounded scope parser request (`max_nodes_per_file = 200000`,
   `max_nodes_per_scope = 5000000`) and record container execution artifacts under
   `TREE_SITTER_TOOL_IO` (`out/tree_sitter_tool_io/`).
3. Invoke the parser container. It holds every syntax node of a scope at once (about 420 MB per MB
   of C++ source), so a scope can be within the planning limits and still not fit the container's
   memory limit. A scope whose parser is killed for memory is halved by source bytes and parsed
   again until each part fits or holds a single file. Each split writes a
   `TREE_SITTER_SCOPE_SPLIT` event, the parts have their own scope ids and name the planned scope
   in `split_from`, and `scope_count` counts the parts. Nonzero exit, timeout, or a single file
   that does not fit yields a failed scope carrying explicit `appsec-review/tree-sitter-ast/1`
   schema metadata and one gap per file without a syntax tree. Missing declared output, wrong
   grammar/image/lock identity, or malformed trusted structure raises an exception.
4. Stream normalized file records into per-scope SQLite shards: `TREE_SITTER_NODE_SHARDS`
   (`out/tree_sitter_node_shards/*.sqlite`, `appsec-review/tree-sitter-normalizer/1`),
   `TREE_SITTER_AST` (`out/tree_sitter_ast/*.sqlite`, `appsec-review/tree-sitter-normalizer/1`),
   and bounded per-function CFGs in `TREE_SITTER_CFG` (`out/tree_sitter_cfg/*.sqlite`,
   `appsec-review/tree-sitter-cfg/1`, `max_cfg_functions_per_file = 4000`,
   `max_cfg_blocks_per_function = 8192`, `max_cfg_edges_per_function = 32768`). Retain parse
   diagnostics, node limits, omitted files, and exclusions; vendored files that a scope node budget
   did not reach are counted under `counts.dispositions.excluded_files` rather than emitted as a
   gap. Add syntax-projection coverage separately: a supported mapping is still a bounded
   unresolved syntax subset; an unmapped grammar has unavailable projection.
5. Sort dispositions into `TREE_SITTER_SCOPE_RESULTS` (`out/tree_sitter_scope_results/*.json`,
   `appsec-review/tree-sitter-ast/1`) and aggregate files/bytes/nodes/diagnostics and reasons.
   Successful scope count includes partial scopes with an index, not just completely parsed scopes.

### `acceptance`

1. Write `TREE_SITTER_COVERAGE` (`out/tree_sitter_coverage/*.sqlite`,
   `appsec-review/tree-sitter-ast/1`) across all scope dispositions, including unavailable scopes.
2. Write `accepted-tree-sitter-ast.json` (`TREE_SITTER_ACCEPTANCE`,
   `out/tree_sitter_acceptance/accepted-tree-sitter-ast.json`, `appsec-review/tree-sitter-ast/1`)
   inside `jobs/job_tree_sitter_ast/default/attempt_<NNNN>/out/` with lock/image,
   `GENERATED_SOURCE_BACKING`, build provenance, per-scope dispositions, disposition counts,
   reasons, and shard manifest. Seal `attempt_<NNNN>` read-only (`chmod a-w`), write compact
   `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. Item count is
   parsed nodes.

## Dataflow

```mermaid
flowchart LR
  inputs["jobs/{job_review_intake,job_target_catalog,job_language_build}/*/current/out/*"] --> job["job_tree_sitter_ast"]
  job --> plan["plan.route_scopes: chunked scopes (max_files_per_scope=256)"]
  plan --> parse["parse.dynamic_scopes: locked parser"]
  parse --> ast["current/out/{tree_sitter_node_shards,tree_sitter_ast}/*.sqlite"]
  ast --> projection["bounded syntax projection + tree_sitter_coverage"]
  ast --> cfg["current/out/tree_sitter_cfg/*.sqlite: per-function CFG / guards"]
  cfg --> publish["acceptance.publish_handoff"]
  cfg --> graph["job_code_graph_index: Alternate CPG context"]
  projection --> publish
  publish --> acc["current/out/tree_sitter_acceptance/accepted-tree-sitter-ast.json"]
  plan -. "disabled / grammar absent / exclusions" .-> gaps["gaps.jsonl"]
  parse -. "failed / diagnostics / limits / omitted files" .-> gaps
  inputs -. "identity collision or changed bytes" .-> stop["integrity exception"]
```

## Gaps

Scope dispositions and parser reasons are streamed as `appsec-review/producer-gap/1` records to
`gaps.jsonl` (`producer_reported_gap`, `retryable=False`); see
[job interchange](../architecture/job-interchange.md). Non-retryable metadata is not an advisory
classification.

- Input absent/failed: generated-source producer unavailable or unsuccessful build, inherited
  catalog/build gaps, container omission of a cataloged file.
- Present but unsupported: unavailable grammar, disabled Swift, target files in UTF-16
  (`<path>: utf_16_source_not_parsed`), generated bytes not UTF-8, and no syntax projection for a
  locked grammar.
- Coverage missing: catalog exclusions/oversize files (`max_file_bytes = 2097152`), generated
  metadata/file-byte/lane bounds, per-file/per-scope node limits (`max_nodes_per_file = 200000`,
  `max_nodes_per_scope = 5000000`), CFG bounds, parse diagnostics, and projection-specific
  limitations.
- Tooling failure: `<path>: no syntax tree: container parser failed with exit <code> (<cause>)`,
  one per missing file, where the cause is `out of memory`, `timeout` or `parser error`. Out of
  memory appears only for a file that does not fit on its own. Input hash/schema/lock mismatch,
  source-domain mixing, and missing/invalid declared parser output raise before `current` moves
  rather than publishing gap evidence.

Projection reasons live in `TREE_SITTER_COVERAGE` rows even when not duplicated into top-level
reasons. Compare both surfaces; none is automatically on a walk's approved expected list.

## Acceptance

1. **A. Inputs:** Compare resolved `jobs/<upstream>/*/current/out/<artifact>/` intake, catalog, and
   language-build digests plus `GENERATED_SOURCE_BACKING` identities with `status.json` and
   `accepted-tree-sitter-ast.json`; reconcile source-in-scope files, disposition ordering,
   exclusions, and grammar assignments against `SOURCE_FILES`.
2. **B. Independent comparison:** Count requested versus returned files across all chunked scopes
   and native parser nodes; compare `TREE_SITTER_NODE_SHARDS` and `TREE_SITTER_AST` SQLite counts.
   Independently resolve sampled byte/line spans and parent-child ordinals against target source
   and `GENERATED_SOURCE_BACKING`. Inspect syntax-projection and `TREE_SITTER_CFG` completeness
   separately from AST completeness.
3. **C. Gaps:** Group `gaps.jsonl` records and reconcile `TREE_SITTER_SCOPE_RESULTS` plus
   `TREE_SITTER_COVERAGE` with omissions, diagnostics, truncation, and disabled/unsupported
   languages. Compare every observed cause with the walk's expected list.
4. **D. Baseline:** On authorized acceptance save corpus namespace and `stepwise.py accept`
   baseline with file/node/disposition counts, grammar/image identities, and coverage. No live
   parser acceptance is established by this page.

## Resume and invalidation

Instances write to `jobs/job_tree_sitter_ast/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse `current` when
upstream `*/current` targets, source snapshot, grammar lock, and configuration match; failed or
invalidated reruns execute all chunked scopes in a fresh `attempt_<NNNN>` directory without
salvaging partial scope outputs from earlier attempts. Running
`--restart-from-job job_tree_sitter_ast` (or any upstream producer) topologically unlinks `current`
on `job_tree_sitter_ast` and its transitive descendants (`job_code_graph_index`,
`job_review_prioritization`, `job_security_tagging`, `job_threat_model_generation`,
`job_review_data_indexing`, etc.) while keeping historical `attempt_<NNNN>` directories and
upstream `*/current` intact. Content-addressed scope shard fingerprints bind snapshot,
component/translation membership, file hashes, disposition table, delivery/source backing,
exclusions, grammar lock, image, normalizer, syntax-projection schema, and parser limits. Generated
task and language/applicability metadata limitations remain [T-147](../TODO.md) and
[T-157](../TODO.md); see [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [job-local operational tuning](job-tuning.md), and
[tree-sitter-ast](tree-sitter-ast.md#tuning-and-whole-job-recovery-job_tree_sitter_ast).
