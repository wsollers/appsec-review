---
title: "review_prioritization"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_review_prioritization"]
last reconciled: "eb86ab6a86a3b519f8cff0c724a450545ecc7aa0"
---

# review_prioritization

## Purpose

Rank accepted source files and functions for review using deterministic complexity, boundary,
dependency, semantic-path and history signals. A high score means “review first,” never
“vulnerable.” Missing features remain missing and reduce feature coverage rather than quietly
becoming zero-valued evidence that code is safe.

Artifact-native leads retain distinct observation/artifact/subject identities and resolving native
evidence references even when they have no source span. Missing severity remains `unknown`, not
`high`; duplicate identity conflicts are rejected rather than overwritten. These changes do not
alter the normalized 0–1 score scale or the typed silence-hunt threshold.
The four artifact metadata fields are optional in `review-prioritization-signals/1`, preserving
older records. Native evidence uses the existing closed `native-result-reference/1` shape; offline
JSON Schema validation registers `job-interchange.schema.json` alongside the signals schema.

<!-- generated:begin job=job_review_prioritization -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

review_prioritization

Job: `job_review_prioritization`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `extract` | `extract.dependency_graph` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_prioritization/job.py#L1185) |
| `extract` | `extract.semantic_evidence` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_prioritization/job.py#L1218) |
| `extract` | `extract.syntax_metrics` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_prioritization/job.py#L959) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_prioritization/job.py#L934) |
| `prioritize` | `prioritize.score` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_prioritization/job.py#L1406) |
| `publish` | `publish.index_priority` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_prioritization/job.py#L1649) |
| `publish` | `publish.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_review_prioritization/job.py#L1951) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_security_analysis` | `artifact_security_results` | `appsec-review/artifact-security-observation/1` | current_out | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_acceptance` | `appsec-review/artifact-security-analysis/1` | current_out | required | reject |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/3` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | current_out | required | reject |
| `job_dependency_intelligence` | `sca_reachability` | `appsec-review/sca-reachability/1` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `corroborated_sast_evidence` | `appsec-review/corroborated-sast-evidence/1` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | current_out | required | reject |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | current_out | required | reject |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | current_out | optional | gap |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `prioritization_documents` | `publish` | `appsec-review/review-prioritization/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `prioritization_signals` | `publish` | `appsec-review/review-prioritization-signals/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `priority_items` | `publish` | `appsec-review/retrieval-index/2` | indexed | `priority` | `find`, `query_hotspots`, `trace` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_review_prioritization/test_review_prioritization_graph.py` |
| live | None declared |
| unit | `tests/unit/job_review_prioritization/test_engineering_status.py`<br>`tests/unit/job_review_prioritization/test_audit_delivery.py`<br>`tests/unit/job_review_prioritization/test_semantic_attribution.py`<br>`tests/unit/job_review_prioritization/test_review_followup.py`<br>`tests/test_review_prioritization.py`<br>`tests/test_syntax_metrics_streaming.py`<br>`tests/unit/job_review_prioritization/test_contract.py`<br>`tests/unit/job_review_prioritization/test_signals_and_rewiring.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_codeql_analysis`, `job_artifact_security_analysis`, `job_change_context_analysis`, `job_ci_configuration_analysis`, `job_dependency_intelligence`, `job_profile_data`, `job_test_coverage`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_review_prioritization"]
  producer0["job_artifact_security_analysis"]
  input0["artifact_security_observations"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_artifact_security_analysis"]
  input1["artifact_security_results"]
  input_schema1["appsec-review/artifact-security-observation/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_artifact_security_analysis"]
  input2["artifact_security_acceptance"]
  input_schema2["appsec-review/artifact-security-analysis/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_change_context_analysis"]
  input3["change_context"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_change_context_analysis"]
  input4["change_context_documents"]
  input_schema4["appsec-review/change-context-analysis/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_ci_configuration_analysis"]
  input5["ci_observations"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_ci_configuration_analysis"]
  input6["ci_findings"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_ci_configuration_analysis"]
  input7["ci_documents"]
  input_schema7["appsec-review/ci-configuration-analysis-handoff/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_codeql_analysis"]
  input8["codeql_database"]
  input_schema8["appsec-review/codeql-database-dir/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_codeql_analysis"]
  input9["codeql_predecessor_import"]
  input_schema9["appsec-review/codeql-predecessor-import/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_codeql_analysis"]
  input10["codeql_graph_export"]
  input_schema10["appsec-review/codeql-graph-export/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_codeql_analysis"]
  input11["codeql_observations"]
  input_schema11["appsec-review/codeql-sarif-normalizer/3"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_codeql_analysis"]
  input12["codeql_plan_and_summary"]
  input_schema12["appsec-review/codeql-analysis-handoff/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_dependency_intelligence"]
  input13["dependency_context"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_dependency_intelligence"]
  input14["dependency_intelligence_handoff"]
  input_schema14["appsec-review/dependency-intelligence-handoff/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_dependency_intelligence"]
  input15["sca_reachability"]
  input_schema15["appsec-review/sca-reachability/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_evidence_collection"]
  input16["static_tool_observations"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_evidence_collection"]
  input17["static_tool_evidence"]
  input_schema17["appsec-review/static-tool-evidence/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_evidence_collection"]
  input18["corroborated_sast_evidence"]
  input_schema18["appsec-review/corroborated-sast-evidence/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_evidence_collection"]
  input19["static_tool_io"]
  input_schema19["appsec-review/container-execution/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_profile_data"]
  input20["profile_data"]
  input_schema20["appsec-review/retrieval-index/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_profile_data"]
  input21["profile_data_handoff"]
  input_schema21["appsec-review/profile-data-handoff/1"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_review_intake"]
  input22["model_preflight"]
  input_schema22["appsec-review/model-preflight/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_review_intake"]
  input23["binary_evidence"]
  input_schema23["appsec-review/binary-evidence-intake/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_review_intake"]
  input24["review_intake"]
  input_schema24["appsec-review/review-intake/1"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_source_history_analysis"]
  input25["history_signals"]
  input_schema25["appsec-review/retrieval-index/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_source_history_analysis"]
  input26["history_documents"]
  input_schema26["appsec-review/source-history-analysis/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_source_history_analysis"]
  input27["raw_git_history"]
  input_schema27["application/octet-stream"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_source_history_analysis"]
  input28["history_tool_io"]
  input_schema28["appsec-review/container-execution/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_target_catalog"]
  input29["target_artifact_inputs"]
  input_schema29["appsec-review/target-artifact-intake/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_target_catalog"]
  input30["source_files"]
  input_schema30["appsec-review/retrieval-index/2"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_target_catalog"]
  input31["declaration_symbols"]
  input_schema31["appsec-review/retrieval-index/2"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_target_catalog"]
  input32["components"]
  input_schema32["appsec-review/retrieval-index/2"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_target_catalog"]
  input33["target_documents"]
  input_schema33["appsec-review/retrieval-index/2"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_target_catalog"]
  input34["build_units"]
  input_schema34["appsec-review/retrieval-index/2"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_target_catalog"]
  input35["catalog_documents"]
  input_schema35["appsec-review/target-catalog/1"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_test_coverage"]
  input36["test_coverage"]
  input_schema36["appsec-review/retrieval-index/2"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_test_coverage"]
  input37["test_coverage_handoff"]
  input_schema37["appsec-review/test-coverage-handoff/1"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_tree_sitter_ast"]
  input38["tree_sitter_ast"]
  input_schema38["appsec-review/tree-sitter-normalizer/1"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_tree_sitter_ast"]
  input39["tree_sitter_coverage"]
  input_schema39["appsec-review/tree-sitter-ast/1"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_tree_sitter_ast"]
  input40["tree_sitter_node_shards"]
  input_schema40["appsec-review/tree-sitter-normalizer/1"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_tree_sitter_ast"]
  input41["tree_sitter_acceptance"]
  input_schema41["appsec-review/tree-sitter-ast/1"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_tree_sitter_ast"]
  input42["generated_source_backing"]
  input_schema42["appsec-review/generated-source-backing/1"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_tree_sitter_ast"]
  input43["tree_sitter_tool_io"]
  input_schema43["appsec-review/container-execution/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  output0["prioritization_documents"]
  output_schema0["appsec-review/review-prioritization/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["prioritization_signals"]
  output_schema1["appsec-review/review-prioritization-signals/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["priority_items"]
  output_schema2["appsec-review/retrieval-index/2"]
  job --> output2
  output2 -. schema .-> output_schema2
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_review_prioritization/job.py) uses the explicit
[scoring rule](../../src/appsec_review/jobs/job_review_prioritization/scoring.py), published syntax
shards, and source custody; it does not dispatch an LLM despite the score's historical name.

### `load`

1. In `load.accepted_inputs`, resolve declared `Job.consumes` `Artifact`s from
   `jobs/<upstream>/*/current/out/<artifact>/` (`REVIEW_INTAKE`, `SOURCE_FILES`,
   `DECLARATION_SYMBOLS`, `COMPONENTS`, `BUILD_UNITS`, `CATALOG_DOCUMENTS`, `TREE_SITTER_AST`,
   `TREE_SITTER_ACCEPTANCE`, and optional `TREE_SITTER_NODE_SHARDS` / `TREE_SITTER_COVERAGE` /
   `GENERATED_SOURCE_BACKING`) and require their source snapshots to agree with the job
   fingerprint.
2. Verify source backing and resolve upstream scanner, CodeQL, dependency/reachability
   (`SCA_REACHABILITY`), profile, test-coverage, change-context, and history `Artifact`s
   (`STATIC_TOOL_OBSERVATIONS`, `CORROBORATED_SAST_EVIDENCE`, `CODEQL_OBSERVATIONS`,
   `HISTORY_SIGNALS`, `PROFILE_DATA`, `TEST_COVERAGE`, `CHANGE_CONTEXT`). Retain policy exclusions,
   including disabled-language coverage, rather than inventing syntax.

### `extract`

1. In `extract.syntax_metrics`, reserve bounded resources and stream syntax rows chunk-by-chunk
   from read-only SQLite shards across the full first-party corpus without corpus-dropping file or
   function truncation (`max_files = 500000`, `max_functions = 500000`,
   `max_file_bytes = 2097152`). Resolve source bytes before deriving function spans, SLOC,
   cyclomatic/cognitive measures, suppressions, and behavior signals.
2. Retain parse errors, unsupported constructs, absent/truncated AST, and unscored languages.
   Keep error-propagation contributions explicit; do not silently substitute lexical guesses
   for verified tree structure.
3. In `extract.dependency_graph`, stream import relationships (`max_import_records = 500000`) and
   compute afferent/efferent coupling. Mark unresolved/dynamic imports as lower-bound context.
4. In `extract.semantic_evidence`, normalize Semgrep signals and CodeQL paths against cataloged
   file identities and bounded flow steps (`max_semantic_paths = 5000`,
   `max_flow_steps_per_path = 128`). A path not bound to cataloged files contributes a gap, not a
   semantic signal.

### `prioritize`

1. In `prioritize.score`, join syntax, coupling, semantic evidence, reachability, coverage,
   profile, change-context, and available history metrics. Keep unavailable semantic/history
   dimensions null and retain their disposition.
2. Normalize each available feature to a zero-anchored mid-rank percentile in the configured
   population, separately for file and function items. Compute the weighted mean over available
   features as `base_score` and record the share of configured weight actually covered.
3. Add the engineering modifiers into `raw_score`, then divide by the fixed configured maximum
   to publish `score` in `[0, 1]` without clipping ([T-5084](../TODO.md)).
   `score_normalization` records the versioned rule, enabled boost maxima, and exact settings hash;
   missing upstream data never changes the divisor. See the
   [score contract](review-prioritization.md#composite-score-contract).
4. Order by descending raw score, boundary count, and feature coverage, then stable source/name
   tie-breakers. Stream the full ranked signal population to `PRIORITIZATION_SIGNALS`
   (`out/prioritization_signals/prioritization-signals.jsonl`,
   `appsec-review/review-prioritization-signals/1`) without corpus-dropping `priority_item` caps,
   and select file and function prefixes under `index.max_indexed_items = 200000` for retrieval
   indexing.

### `publish`

1. In `publish.index_priority`, fingerprint syntax, dependency, semantic, and ranking artifacts,
   settings, and rule identities, including the composite normalization contract. Refuse a cached
   ranking with an older score identity or different settings before writing the immutable
   `PRIORITY_ITEMS` SQLite shard (`out/priority_items/<fingerprint>.sqlite`,
   `appsec-review/retrieval-index/2`).
2. Add selected priority items, bounded resolving evidence, and dependency context, preserving
   location/mapping identities. Record a dependency-context cap rather than silently claiming
   the full graph was indexed.
3. Write `PRIORITIZATION_DOCUMENTS` (`out/prioritization_documents/`,
   `appsec-review/review-prioritization/1`) inside
   `jobs/job_review_prioritization/default/attempt_<NNNN>/out/`, seal the attempt read-only
   (`chmod a-w`), write compact `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus
   streaming `gaps.jsonl` (`appsec-review/producer-gap/1`), and atomically flip
   `current -> attempt_<NNNN>`. Report total ranked counts separately from indexed prefixes and
   retain every extraction/history gap.

## Dataflow

```mermaid
flowchart LR
  job["job_review_prioritization"] --> load["load.accepted_inputs"]
  tree["job_tree_sitter_ast/*/current/out/tree_sitter_ast"] --> load
  source["job_target_catalog/*/current/out/source_files"] --> load
  load --> syntax["extract.syntax_metrics"]
  syntax --> deps["extract.dependency_graph"]
  syntax --> semantic["extract.semantic_evidence"]
  deps --> score["prioritize.score"]
  semantic --> score
  score --> signals["out/prioritization_signals/*.jsonl"]
  score --> index["publish.index_priority"]
  index --> pub["publish.publish_handoff"]
  pub --> items["current/out/priority_items/*.sqlite"]
  pub --> docs["current/out/prioritization_documents/*.json"]
  syntax -. "bounds / absent AST / parse errors" .-> gaps["gaps.jsonl"]
  score -. "history or feature coverage missing" .-> gaps
  load -. "source identity mismatch" .-> reject["reject attempt"]
```

See the [input contract](../architecture/job-input-contracts.md) and the
[location contract](../architecture/python-and-retrieval.md). Retrieval exposure of a rank does not
upgrade it to finding evidence.

## Gaps

Handler/helper reasons are streamed as `appsec-review/producer-gap/1` lines to `gaps.jsonl` in the
instance attempt directory (`producer_reported_gap`, `retryable=False` unless otherwise classified);
see [job interchange](../architecture/job-interchange.md).

| Reason family | Scope and walk interpretation |
| --- | --- |
| Delivery-policy and disabled Swift gaps; `language_not_scored` | Source population excluded or unsupported; absence of rank has no safety meaning. |
| `file_byte_bound_reached`, `file_bound_reached`, `function_bound_reached`, `signals_truncated` | Named file or AAA-scale ceiling (`max_files = 500000`, `max_functions = 500000`) reached. |
| `ast_unavailable`, `ast_truncated`, `parse_errors`, `unsupported_construct`, `parse_error` | Syntax/function metrics incomplete or qualified. |
| `unresolved_or_dynamic_imports`, `import_record_bound_reached` | Coupling is a lower bound, not a complete dependency graph (`max_import_records = 500000`). |
| `semgrep_review_signals_unavailable`, Semgrep review signal without category or location, `semgrep_signal_not_bound_to_accepted_file`; inherited `semgrep` reasons | Scanner signal unavailable, incomplete, or rejected at file association. |
| `semantic_paths_unavailable`, `semantic_paths_partial`, `semantic_path_step_bound_reached`, `semantic_path_flow_boundaries_unavailable`, `semantic_paths_truncated`, semantic path not bound to accepted files | CodeQL path coverage unavailable, capped, missing flow boundaries, or outside cataloged file identities. |
| `history_hotspots_unavailable` | History decision/source does not supply usable hotspot metrics. |
| `dependency_graph_context_bound_reached` | Published retrieval context is smaller than the dependency graph. |

Source/hash disagreement and incompatible input snapshots fail the attempt before `current` moves.
Missing-feature lists and `feature_coverage` must be inspected alongside `gaps.jsonl`; a score
alone conceals what was not measured. Named approximation work remains [T-031](../TODO.md):
resolved call targets, fuller import resolution, API diffs, conditional/macro flow, and additional
language mappings.

## Acceptance

1. **A. Inputs:** Compare resolved `jobs/<upstream>/*/current/out/<artifact>/` intake, catalog,
   Tree-sitter, and optional scanner/history identities with `status.json` and
   `prioritization_documents`. Record scored-language and delivery-scope populations and AAA-scale
   ceilings.
2. **B. Independent comparison:** Count eligible cataloged source files and AST function spans,
   partitioning scored, skipped, and capped cases. Independently recompute representative metrics
   from read-only syntax shards and source bytes plus percentile/weight calculations from the
   streamed `prioritization-signals.jsonl` population. Compare ranked totals with `priority_items`
   SQLite prefix counts and resolving evidence, not just top scores.
3. **C. Gaps:** Group `gaps.jsonl` records by cause and map path/function reasons to omissions,
   missing features, and lower-bound coupling. Unexpected loss or unscored target language stops
   the walk unless its cost was explicitly accepted.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   source/rule hashes, rank population, ranked/indexed counts, and feature-coverage distributions.
   Compare rule/settings changes separately from target changes.

## Resume and invalidation

Instances publish to `jobs/job_review_prioritization/default/attempt_<NNNN>/out/` and atomically
flip `current -> attempt_<NNNN>` once sealed read-only (`chmod a-w`). Reruns reuse an existing
`current` symlink when upstream `*/current` targets and configuration match. Running
`--restart-from-job job_review_prioritization` (or any upstream producer) topologically unlinks
`current` on `job_review_prioritization` and its transitive descendants (`job_security_tagging`,
`job_threat_model_generation`, `job_review_data_indexing`, `job_review_package_assembly`, etc.)
without deleting historical `attempt_<NNNN>` directories or upstream `*/current` outputs.
Content-addressed priority-shard fingerprints bind the computation artifacts, target snapshot,
settings, score/rule identities, Tree-sitter parser, language/delivery mapping, and import-graph
mapping. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [job-local operational tuning](job-tuning.md), and
[review-prioritization](review-prioritization.md#tuning-and-whole-job-recovery-job_review_prioritization).
