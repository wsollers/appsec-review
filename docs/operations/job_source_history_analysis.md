---
title: "source_history_analysis"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_source_history_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# source_history_analysis

## Purpose

Where does the accepted source's change history suggest concentrating review attention? This
job publishes source-bound churn, ownership, complexity and fix-pattern signals, per-source
Security Instability Index rankings, and weaker change-log context. It refuses to interpret a
hotspot score, fix label, missing history or absent symbol as vulnerability evidence or a clean
security result.

<!-- generated:begin job=job_source_history_analysis -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

source_history_analysis

Job: `job_source_history_analysis`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acquire` | `acquire.changelog_history` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `acquire` | `acquire.git_history` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `acquire` | `acquire.github_enrichment` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `acquire` | `acquire.normalize_changes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.blame_age` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.classify_changes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.co_change` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.compute_signals` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.fix_on_fix` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.line_history` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.rank` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.symbol_signals` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `analyze` | `analyze.symbol_spans` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `publish` | `publish.index_history` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `publish` | `publish.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `resolve_sources` | `resolve_sources.bind_snapshot` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |
| `resolve_sources` | `resolve_sources.resolve_history_source` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_source_history_analysis/job.py#L149) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | current_out | required | reject |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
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
| `history_documents` | `publish` | `appsec-review/source-history-analysis/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `history_signals` | `publish` | `appsec-review/retrieval-index/2` | indexed | `history` | `find`, `query_precomputed`, `search`, `trace` |
| `history_tool_io` | `analyze` | `appsec-review/container-execution/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `raw_git_history` | `acquire` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_source_history_analysis/test_analysis.py`<br>`tests/integration/job_source_history_analysis/test_changelog_projection.py`<br>`tests/integration/job_source_history_analysis/test_components.py`<br>`tests/integration/job_source_history_analysis/test_hotspots.py` |
| live | None declared |
| unit | `tests/unit/job_source_history_analysis/test_algorithms.py`<br>`tests/unit/job_source_history_analysis/test_artifacts.py`<br>`tests/unit/job_source_history_analysis/test_changelog.py`<br>`tests/unit/job_source_history_analysis/test_contract.py`<br>`tests/unit/job_source_history_analysis/test_edge_cases.py`<br>`tests/unit/job_source_history_analysis/test_fingerprint.py`<br>`tests/unit/job_source_history_analysis/test_git.py`<br>`tests/unit/job_source_history_analysis/test_github.py`<br>`tests/unit/job_source_history_analysis/test_handlers.py`<br>`tests/unit/job_source_history_analysis/test_legacy_hotspots.py`<br>`tests/unit/job_source_history_analysis/test_publication.py`<br>`tests/unit/job_source_history_analysis/test_proportional_hotspots.py`<br>`tests/unit/job_source_history_analysis/test_settings.py`<br>`tests/unit/job_source_history_analysis/test_sources.py`<br>`tests/unit/job_source_history_analysis/test_symbols_handler.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_target_catalog`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_source_history_analysis"]
  producer0["job_review_intake"]
  input0["model_preflight"]
  input_schema0["appsec-review/model-preflight/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_intake"]
  input1["binary_evidence"]
  input_schema1["appsec-review/binary-evidence-intake/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_review_intake"]
  input2["review_intake"]
  input_schema2["appsec-review/review-intake/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["target_artifact_inputs"]
  input_schema3["appsec-review/target-artifact-intake/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["source_files"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["declaration_symbols"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["components"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_target_catalog"]
  input7["target_documents"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_target_catalog"]
  input8["build_units"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_catalog"]
  input9["catalog_documents"]
  input_schema9["appsec-review/target-catalog/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  output0["history_documents"]
  output_schema0["appsec-review/source-history-analysis/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["history_signals"]
  output_schema1["appsec-review/retrieval-index/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["history_tool_io"]
  output_schema2["appsec-review/container-execution/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["raw_git_history"]
  output_schema3["application/octet-stream"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

Source: [handlers](../../src/appsec_review/jobs/job_source_history_analysis/job.py),
[source discovery](../../src/appsec_review/jobs/job_source_history_analysis/discovery.py),
[Git parsing](../../src/appsec_review/jobs/job_source_history_analysis/git.py), and
[ranking](../../src/appsec_review/jobs/job_source_history_analysis/hotspots.py).
Metric definitions live in [source-history architecture](../architecture/source-history-analysis.md);
operator context is in [source-history operations](source-history-analysis.md).

### `resolve_sources`

1. Resolve `REVIEW_INTAKE`, `MODEL_PREFLIGHT`, optional `BINARY_EVIDENCE`, and
   `job_target_catalog` `Artifact`s (`SOURCE_FILES`, `COMPONENTS`, `BUILD_UNITS`,
   `DECLARATION_SYMBOLS`, `TARGET_DOCUMENTS`, `CATALOG_DOCUMENTS`, `TARGET_ARTIFACT_INPUTS`) from
   `jobs/<upstream>/*/current/out/<artifact>/` through the
   [input contract](../architecture/job-input-contracts.md); require equal source identities. Load
   acquisition identity and catalog component roots. Apply configured exclusions and the Swift
   execution policy without inventing target scope.
2. Discover bounded local/acquired source lanes, retaining source IDs, root mappings, and pinned
   revisions. Each lane owns its files rather than borrowing a neighboring repository's history.
   When repositories are found only below the target root, the inventoried files outside all of them
   become a separate source `.` with the gap `history_paths_unowned`.
3. Resolve local Git metadata. `resolve_git_source` anchors at resolved `HEAD`; only unresolved
   `HEAD` falls back to a known mainline tip, with an observation. Verify acquired revision
   binding; do not silently analyze a newer branch tip.
4. Run the bounded tree listing and compare cataloged SHA-256 file bytes with Git blob IDs.
   Retain exact versus divergent/untracked paths. If no cataloged files match, mark history
   unrelated and empty the eligible set. Changed source bytes raise.
5. Record skipped policy/not-applicable lanes distinctly from discovery or execution gaps.

### `acquire`

1. For bound Git lanes, request first-parent log and message streams with one extra change to
   detect the configured change bound (`max_changes = 20000`, `git.max_changed_paths = 1000000`,
   `git.max_output_bytes = 268435456`). Enforce tool-output/file-size and parser record/path
   bounds; discard incomplete output rather than normalizing it as complete history.
2. Retain protected raw streams under `RAW_GIT_HISTORY` (`out/raw_git_history/`) and
   `HISTORY_TOOL_IO` (`out/history_tool_io/`) with image, command, and source identities. Verify
   their hashes while parsing. Normalize renames/current paths, shallow history, bulk changes, and
   a calendar window anchored at the selected snapshot commit's committer time, not the current
   date.
3. Enrich only eligible repository identities at the configured GitHub endpoint, subject to
   credentials and request/page/record limits. Preserve unavailable/indeterminate review facts.
4. Independently parse cataloged change-log files in shallowest-path order within configured
   AAA-scale file/byte/entry/line/path bounds (`changelog.max_files = 2048`,
   `changelog.max_entries = 100000`). Remove author/message text from normalized output; bind path
   mentions to `CATALOG_DOCUMENTS` identities. Contain ordinary parser failures per file/source,
   but propagate `ChangelogIntegrityError` for changed source bytes.

### `analyze`

1. Classify changes from bounded messages and review labels against `CATALOG_DOCUMENTS` file
   identities. Compute file/component churn, frequency, author, and recency signals; retain SII
   code eligibility for `Dockerfile*`, `.S`/`.s`/`.asm` assembly, and C++ `.ipp`/`.inl`/`.tpp`
   implementation headers while applying ranking exclusions to non-code/tooling files, generated,
   vendored, fixture, documentation, lockfile, bulk, and formatting work as configured.
2. Select highest-churn eligible files up to AAA-scale bounds (`blame_max_files = 250000`,
   `line_history.max_files = 250000`) for blame, co-change, and line-history analysis. Divergent
   files do not acquire exact line attribution.
3. Obtain bounded Tree-sitter spans (`symbols.max_files = 250000`,
   `symbols.max_nodes_per_file = 200000`) only for supported, exact files. Verify grammar/image,
   request scope, file hashes, and returned locations; report missing/truncated parsing.
4. Attribute hunks to innermost symbols and detect fix-on-fix only where line/symbol evidence
   permits it. Preserve undetermined matches and unavailable timing signals.
5. Rank file and symbol populations separately using transformed, min-max-normalized metrics.
   Missing metrics reduce `weight_coverage`, not zero-fill the inputs. Break ties deterministically;
   derive component priority from its best file and retain configured top hotspot counts.
   Shipped configuration uses fixed `hotspot_count`: `proportional_ratio` is unset and defaults
   to `None`. Proportional selection is opt-in; when configured, its population-derived cap
   uses the optional `min_hotspots`/`max_hotspots` bounds.

### `publish`

1. Write immutable `HISTORY_SIGNALS` SQLite shards (`out/history_signals/<shard_id>-<fingerprint>.sqlite`,
   `appsec-review/retrieval-index/2`) for each source, with changes, signals, hotspots, resolving
   locations, coverage, and separately labeled change-log records.
2. Set change-log role to `primary` only when it ranks files and Git ranking is absent or has
   shallow/truncated/unrelated coverage; otherwise use `supplement`. Never add entry mentions
   to Git commit counts or SII.
3. Recompute the history identity before writing `HISTORY_DOCUMENTS` (`out/history_documents/`,
   `appsec-review/source-history-analysis/2`); reject drift. If some inventoried files belong to no
   source, the document's `decision` is `PARTIAL` instead of `SUCCEEDED` and `coverage` holds the
   unowned and inventoried file counts.
4. Seal `jobs/job_source_history_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), write
   compact `<16 KB` `status.json` (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. Multi-source
   publication keeps per-source populations rather than constructing one misleading
   cross-repository ranking.

## Dataflow

```mermaid
flowchart LR
  intake["job_review_intake/*/current/out/review_intake"] --> job["job_source_history_analysis"]
  catalog["job_target_catalog/*/current/out/catalog_documents"] --> job
  job --> resolve["resolve_sources.resolve_history_source"]
  resolve --> bind["resolve_sources.bind_snapshot"]
  bind --> git["acquire.git_history"]
  git --> normalize["acquire.normalize_changes"]
  normalize --> github["acquire.github_enrichment"]
  resolve --> changelog["acquire.changelog_history"]
  catalog --> signals["analyze.compute_signals"]
  catalog --> sii["filters: SII code vs non_code / tooling rules"]
  normalize --> sii
  sii --> signals
  github --> signals
  signals --> spans["analyze.line_history + analyze.symbol_spans"]
  spans --> rank["analyze.rank"]
  rank --> index["publish.index_history"]
  changelog --> index
  index --> output["current/out/history_signals + history_documents"]
  git -. "execution / bounds" .-> gaps["gaps.jsonl"]
  changelog -. "typed change-log gaps" .-> gaps
  spans -. "unavailable attribution" .-> gaps
```

## Gaps

Git, GitHub, and analysis units stream `appsec-review/producer-gap/1` records to `gaps.jsonl`
(`producer_reported_gap`, `retryable=False` by default). Explicit `GAP` dispositions request retry
for Git tree/log/message failures, Git output limits, retryable GitHub enrichment, line-history
execution, and unavailable/failed Tree-sitter execution. Read `gaps.jsonl` for the resulting retry
flag; do not assign true to every string mentioning a tool. Framework failures abort the attempt
before `current` moves; if the job fails twice, the review goes on without the history and the final report says so.

| Observing area | Source-derived reasons and interpretation |
| --- | --- |
| Source discovery/binding | `no_commits` and `no_target` are `SKIPPED_NA`; missing Git metadata is the gap `no_git_metadata`. `history_paths_unowned` names inventoried files outside every discovered repository. Disabled Git/Swift is policy. Outside-target metadata, linked worktrees, unsupported object/ref formats, partial clones, unresolved alternates, invalid shallow data, discovery bounds, unsupported acquisition backends, and revision mismatches leave missing/unsupported history. `tree_listing_truncated`, `submodule_history_not_followed`, `history_not_of_snapshot`, `working_tree_divergent`, and `untracked_path` limit binding; `git_tree_unparseable` means Git's listing could not be read. |
| Acquisition/normalization/classification | `git_log_unparseable`, `commit_date_unreadable:<commit>`, `commit_date_out_of_range`, `git_execution_failed`, `git_output_limit_reached`, `git_record_bound_reached`, `git_changed_path_bound_reached`, `history_window_truncated`, `shallow_history`, `commit_message_bound_reached`, and `message_stream_misaligned` retain incomplete history or classification. |
| GitHub enrichment | Disabled/unidentified repositories are explicit skips. When Git history itself is a gap, enrichment is `PARTIAL` with `no_git_history`. Missing credentials, unavailable/not-found snapshot, transport/auth/rate-limit failures, request budget, malformed/unavailable pages, unsafe pagination, and page/record bounds leave missing or indeterminate review facts; incomplete review history is not proof of bypass. |
| Blame/line/symbol analysis | `blame_bound_reached`, `blame_execution_failed`, `blame_skipped:no_dated_commit`; line-history file/count/truncation/parse/execution limits; disabled/unsupported/oversize/bounded/truncated symbols; unavailable/failed/omitted Tree-sitter results; `fix_on_fix_undetermined` and `symbol_attribution_incomplete`. Per-hotspot coverage also names unavailable complexity, young-line share, PR timing, and deployment timing. |

`acquire.changelog_history` emits typed `producer-gap/1` records, all with `retryable=False`:

| Canonical code | Change-log payload reasons |
| --- | --- |
| `input_unavailable` | `changelog_excluded_from_inventory`, `changelog_unreadable` |
| `truncated` | `changelog_file_bound_reached`, `changelog_bytes_truncated`, `changelog_entry_bound_reached`, `changelog_entry_paths_truncated`, `changelog_line_too_long`, `changelog_message_truncated` |
| `producer_failed` | `changelog_parser_failed`, `changelog_unit_failed` |
| `parser_error` | `changelog_format_unrecognized`, `changelog_mixed_format`, `changelog_unparsed_lines` |
| `location_unresolved` | `changelog_paths_unbound` |

Deleted-file mentions, unsupported prose formats, and shallow histories may be understandable, but
a walk must explicitly approve their cost; no known limitation is automatically expected.
See [job interchange](../architecture/job-interchange.md).

## Acceptance

1. **A. Inputs:** Match resolved `jobs/job_review_intake/*/current/out/` and
   `jobs/job_target_catalog/*/current/out/` digests and acquisition revisions to `status.json` and
   `history_documents`. Verify each source-root/file mapping, Git snapshot, and retained
   `RAW_GIT_HISTORY` stream identity.
2. **B. Independent comparison:** Independently count first-parent commits in the same window,
   compare added/deleted lines for selected files, and recompute one ranking from raw metrics.
   Compare exact/divergent/untracked totals with Git blob/source bytes. Separately count
   change-log entries/path mentions and verify sampled symbol locations; never compare their
   entry counts as if they were commits.
3. **C. Gaps:** Group `gaps.jsonl` records by code, reason, and source; reconcile typed change-log
   records with payload counts and inspect hotspot weight coverage. Classify unsupported
   history, tooling failures, and omitted coverage against the walk's expected list; stop on
   unlisted causes, even when another lane produced useful rankings.
4. **D. Baseline:** After comparison, use `stepwise.py accept`; record corpus namespace and saved
   per-source baseline of snapshot/window, eligible counts, ranking populations, and coverage.

## Resume and invalidation

Target bytes alone exclude VCS metadata, so instance reuse binds `history_identity` and
`_run_history_identity` (bounded source metadata, refs/HEAD, object format, shallow boundaries, and
Git configuration hashes across cataloged component roots) alongside upstream `*/current` targets
and configuration, rechecking that identity before publication. Outputs write to
`jobs/job_source_history_analysis/default/attempt_<NNNN>/out/` and publish by atomically flipping
`current -> attempt_<NNNN>`. Running `--restart-from-job job_source_history_analysis` (or any
upstream producer) topologically unlinks `current` on `job_source_history_analysis` and its
transitive descendants (`job_target_analysis_plan`, `job_review_prioritization`,
`job_security_tagging`, `job_review_data_indexing`, etc.) while keeping historical `attempt_<NNNN>`
directories and upstream `*/current` intact. See
[jobs and runtime](../architecture/jobs-and-runtime.md), [recovery and repair](recovery-repair.md),
[job-local operational tuning](job-tuning.md), and
[source-history-analysis](source-history-analysis.md#tuning-and-whole-job-recovery-job_source_history_analysis).
