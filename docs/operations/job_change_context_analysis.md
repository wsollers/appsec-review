---
title: "change_context_analysis"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_change_context_analysis"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# change_context_analysis

## Purpose

Which accepted changes and ownership/review/deployment patterns deserve closer inspection?
This job combines source history with optional source-scoped records to rank files, functions
and components while retaining missing-signal coverage. It refuses to call a fast review,
concentrated ownership, absent associated tests or a high priority score a vulnerability finding.

<!-- generated:begin job=job_change_context_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

change_context_analysis

Job: `job_change_context_analysis`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `analyze` | `analyze.change_signals` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| `analyze` | `analyze.rank` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| `analyze` | `analyze.unit_signals` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| `attribute` | `attribute.fix_on_fix` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| `attribute` | `attribute.line_attribution` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| `load` | `load.accepted_history` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| `load` | `load.external_sources` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| `publish` | `publish.index_change_context` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |
| `publish` | `publish.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_change_context_analysis/job.py#L110) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | current_out | required | reject |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | current_out | optional | gap |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `change_context` | `publish` | `appsec-review/retrieval-index/2` | indexed | `history` | `query_change_context`, `query_precomputed` |
| `change_context_documents` | `publish` | `appsec-review/change-context-analysis/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `change_context_tool_io` | `attribute` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `operator_exports` | `load` | `application/json` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_change_context_analysis/test_change_context_graph.py` |
| live | None declared |
| unit | `tests/unit/job_change_context_analysis/test_regressions.py`<br>`tests/unit/job_change_context_analysis/test_attribution.py`<br>`tests/unit/job_change_context_analysis/test_contract.py`<br>`tests/unit/job_change_context_analysis/test_handlers.py`<br>`tests/unit/job_change_context_analysis/test_metrics.py`<br>`tests/unit/job_change_context_analysis/test_settings_and_sources.py`<br>`tests/unit/runtime/test_wave3_contracts.py`<br>`tests/test_analyzer_attempt_scopes.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_tree_sitter_ast`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_change_context_analysis"]
  producer0["job_target_catalog"]
  input0["target_artifact_inputs"]
  input_schema0["appsec-review/target-artifact-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_target_catalog"]
  input1["source_files"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_catalog"]
  input2["declaration_symbols"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["components"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["target_documents"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["build_units"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["catalog_documents"]
  input_schema6["appsec-review/target-catalog/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_source_history_analysis"]
  input7["history_signals"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_source_history_analysis"]
  input8["history_documents"]
  input_schema8["appsec-review/source-history-analysis/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_source_history_analysis"]
  input9["raw_git_history"]
  input_schema9["application/octet-stream"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_source_history_analysis"]
  input10["history_tool_io"]
  input_schema10["appsec-review/container-execution/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_tree_sitter_ast"]
  input11["tree_sitter_ast"]
  input_schema11["appsec-review/tree-sitter-normalizer/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_tree_sitter_ast"]
  input12["tree_sitter_coverage"]
  input_schema12["appsec-review/tree-sitter-ast/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_tree_sitter_ast"]
  input13["tree_sitter_node_shards"]
  input_schema13["appsec-review/tree-sitter-normalizer/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_tree_sitter_ast"]
  input14["tree_sitter_acceptance"]
  input_schema14["appsec-review/tree-sitter-ast/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_tree_sitter_ast"]
  input15["generated_source_backing"]
  input_schema15["appsec-review/generated-source-backing/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_tree_sitter_ast"]
  input16["tree_sitter_tool_io"]
  input_schema16["appsec-review/container-execution/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  output0["change_context"]
  output_schema0["appsec-review/retrieval-index/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["change_context_documents"]
  output_schema1["appsec-review/change-context-analysis/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["change_context_tool_io"]
  output_schema2["appsec-review/container-execution/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["operator_exports"]
  output_schema3["application/json"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

Source: [handlers](../../src/appsec_review/jobs/job_change_context_analysis/job.py),
[export admission](../../src/appsec_review/jobs/job_change_context_analysis/sources.py),
[attribution](../../src/appsec_review/jobs/job_change_context_analysis/attribution.py) and
[metrics](../../src/appsec_review/jobs/job_change_context_analysis/metrics.py).
Definitions and operator selections live in [architecture](../architecture/change-context-analysis.md)
and [operations](change-context-analysis.md).

### `load`

1. Require the accepted catalog and matching snapshot. Source history is required when enabled;
   when disabled and unsupplied, retain `source_history_unavailable` and the explicit no-history
   path instead of reading a floating publication or manufacturing history. Verify every supplied
   history artifact and its accepted result.
2. Split history into its existing source lanes. Reuse accepted normalized changes, message
   classifications and GitHub facts; recompute lifetime ownership from all **walked** raw
   commits, not just the recent window. Name truncated/shallow lifetime coverage.
3. Choose review records by configured mode: explicit export, deny, acquired source-scoped
   export, or accepted GitHub enrichment. Do not query a review host here.
4. Load configured deployment/organization exports only beneath repository storage and outside
   the target, with matching pins and byte/record bounds. Reject ambiguous global review or
   deployment attribution across multiple sources; preserve unavailable reasons.
5. Validate the configured time zone and test-association policy; retain bounded normalized
   records and protected raw export copies without treating missing data as empty trusted data.

### `attribute`

1. Select exact, size-bounded files in descending churn order up to the attribution-file bound.
   Resolve optional consumed Tree-sitter `Artifact`s (`tree_sitter_acceptance` and
   `tree_sitter_node_shards` via `Job.consumes` from `jobs/job_tree_sitter_ast/*/current/out/`) for
   the same snapshot; validate source hashes and spans before mapping surviving lines to innermost
   functions.
2. Run bounded Git blame and pseudonymize authors. Record unreliable or absent function mapping
   separately from file ownership. The current blame command names `HEAD`; do not infer that
   an independently moved checkout was revalidated solely from an old history publication.
3. For classified non-bulk fixes deleting lines, bound candidate fix/path checks. Diff against
   the first parent, retain bounded old-line hunks, and blame those parent ranges.
   Keep at most 200 hunks per check, recording candidate/checked/omitted hunk counts and
   `fix_on_fix_hunk_bound_reached`; a bounded prefix is not complete fix-on-fix coverage.
4. Count repeated repairs only when prior lines resolve to a known earlier fix within the
   configured interval; preserve outside-window/unclassified lines and execution failures.

### `analyze`

1. Compute change-level scope-sprawl, review timing/approval, local-time schedule, deployment
   proximity and test-association facts using explicit records and configured thresholds.
   Unknown approvals, unmatched deployments and absent tests are not invented evidence.
2. Aggregate changes to files/components; add lifetime ownership concentration and organization
   status only where known. Function ownership uses surviving-line authorship, not whole-file
   commit ownership. Link history hotspot scores only when identities/spans match.
3. Rank each source and scope independently with configured weights, normalization, missing
   signals and coverage. Do not zero-fill unavailable metrics or globally normalize separate
   repositories.

### `publish`

1. Fingerprint and build a `change-context` SQLite shard under `out/change_context/` (`history`
   index). Bound indexed top files/functions/components and supporting changes.
2. Add resolving file/function locations, supporting change/review/deployment entities and
   `DERIVED_FROM` relations; include coverage rows for each unavailable source or attribution area.
3. Write `change-context.json` under `out/change_context_documents/`, retaining tool I/O
   (`out/change_context_tool_io/`) and operator export copies (`out/operator_exports/`).
4. Publish no-history coverage as `SKIPPED_NA` with reasons when no gap was named; when history is
   missing because of a gap, the status follows that gap. Stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), seal
   `jobs/job_change_context_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`. Attach retry dispositions for execution-failure
   reasons; framework identity/publication errors reject.

## Dataflow

```mermaid
flowchart LR
  history["job_source_history_analysis/*/current/out/{history_documents,raw_git_history}"] --> job["job_change_context_analysis"]
  catalog["job_target_catalog/*/current/out/catalog_documents/"] --> job
  job --> load["load.accepted_history"]
  exports["pinned review / deployment / organization exports"] --> external["load.external_sources"]
  load --> external
  load --> attribution["attribute.line_attribution + attribute.fix_on_fix"]
  tree["job_tree_sitter_ast/*/current/out/"] --> attribution
  external --> changes["analyze.change_signals"]
  changes --> units["analyze.unit_signals"]
  attribution --> units
  units --> rank["analyze.rank"]
  rank --> publish["publish -> out/{change_context,change_context_documents}/"]
  publish --> output["chmod a-w + atomic current -> attempt_<NNNN>"]
  external -. "unavailable sources" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  attribution -. "bounds / execution failures" .-> gaps
  gaps --> output
```

## Gaps

The job streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, converting legacy
strings to `producer_reported_gap`, `retryable=False`. Publication additionally creates `GAP`
dispositions for reasons ending `_execution_failed`; those are distinct retry accounting, not a
blanket retry flag for all missing inputs. See [interchange](../architecture/job-interchange.md).

| Where | Reasons and coverage cost |
| --- | --- |
| `load.accepted_history` | Upstream history gaps, `history_source_unavailable`, `lifetime_history_truncated`, `lifetime_history_shallow`; publication adds `git_history_unavailable` if no bound history exists. |
| `load.external_sources` review branch | `review_records_disabled`, `review_export_source_ambiguous`, `review_records_unavailable`, `review_records_partial`, or export-admission reasons; no review record is not proof of a direct push. |
| `sources.load_export` | For review/deployment/organization: disabled, unpinned, outside repository, inside target, missing, oversized, hash-mismatched or invalid export. These make the source unavailable. |
| External normalization/schedule | `deployment_export_source_ambiguous`, `deployment_events_rejected`, `organization_members_rejected`, `time_zone_not_configured`, `time_zone_database_unavailable`, `test_association_disabled`; invalid source schemas retain their export-invalid reasons. |
| `attribute.line_attribution` | `line_attribution_bound_reached`, `function_spans_unavailable:tree_sitter_not_accepted`, `function_mapping_unreliable`, `line_attribution_execution_failed`. |
| `attribute.fix_on_fix` | `fix_on_fix_disabled`, `fix_on_fix_bound_reached`, `fix_on_fix_hunk_bound_reached`, `fix_on_fix_execution_failed`; unclassified prior lines remain a count, not confirmed repeated repairs. |
| `analyze.change_signals` | `deployment_commit_not_in_history`, `review_records_missing_for_changes`; per-record unavailable fields retain their own explanation. |

Missing required enabled history/catalog, wrong snapshots, changed artifacts and malformed shared
authority can raise rather than publish. Source-local load errors are contained only where the
multi-source handler explicitly does so. Disabled exports and absent time zones are understood
limitations, not automatically authorized expected gaps in a walk.

## Acceptance

1. **A. Inputs:** Compare consumed `job_source_history_analysis`, `job_target_catalog`, and
   optional `job_tree_sitter_ast` `current` attempt bindings with the claim. Verify export pins,
   source association and `out/operator_exports/` copies; a supplied but ambiguous global export
   must not be assigned to every repository.
2. **B. Independent comparison:** Recompute a repeated-fix window, one ownership share and
   one review's approval timing from raw accepted changes/review records. Compare attributed
   line/function counts with independent blame and source spans; check deployment timestamps
   and the explicit time zone. List fields not independently verified.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records by
   reason/source and compare source coverage with available exports/history. Missing signals must
   reduce reported coverage. Stop for causes outside the walk's expected list, including
   policy-disabled but relevant sources.
4. **D. Baseline:** Use `stepwise.py accept` after the checks; record corpus namespace and saved
   per-source baseline of record counts, ranking populations, coverage and export identities.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_change_context_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (including export pins, up to compatible `[operational.*]` tuning),
`input_identity`, and upstream `current` attempt bindings match
([jobs and runtime](../architecture/jobs-and-runtime.md)). Topological `--restart-from-job` unlinks
`current` on `job_change_context_analysis` and all transitive descendants while preserving
historical `attempt_<NNNN>` directories and valid upstream `*/current` symlinks; a rerun executes
all steps in a fresh `attempt_<NNNN>/` directory, seals `out/` read-only (`chmod a-w`), and
atomically flips `current -> attempt_<NNNN>`. Unlike source history, this job installs no
additional `input_identity` probe for live Git metadata or export-file freshness; an executing
loader still checks the pin. Configured export-pin changes require a newly frozen configuration,
not rewriting a sealed run. See [job-local operational tuning](job-tuning.md) and
[change-context-analysis](change-context-analysis.md#tuning-and-whole-job-recovery-job_change_context_analysis).
