---
title: "Change-context analysis operations"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_change_context_analysis", "job_source_history_analysis", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Change-context analysis operations

`job_change_context_analysis` turns accepted source history plus optional review, deployment, and
organization data into review-priority signals for files, functions, and components. Its output
orders review work; it is never a vulnerability finding. Missing data is a named gap, never a clean
result. Design: [`../architecture/change-context-analysis.md`](../architecture/change-context-analysis.md).

## Prerequisites

- An accepted `job_source_history_analysis` in the same run (the job fails without its handoff). If
  no eligible history source is available, this job publishes unavailable coverage with the
  upstream reasons. A composed system root need not contain `.git`: its acquired Git components
  are processed independently, and unavailable components do not discard usable source results.
- The `tool-git` image (`python containers/build.py build tool-git`), used for bounded blame and
  fix-on-fix diffs. If it is unavailable, the affected rows are `*_execution_failed` gaps and the job
  is retried on resume.
- For function scope, an accepted `job_tree_sitter_ast`. Both Dagster `wave1_review` and the direct
  CLI graph run it before this job. When it is not accepted, function records are absent with
  `function_spans_unavailable:tree_sitter_not_accepted`.
- On Windows, Python's `zoneinfo` needs the `tzdata` package for IANA zones. Without it a configured
  zone produces `time_zone_database_unavailable` and off-hours is unavailable.

## Configuration

Everything lives under `[jobs.job_change_context_analysis.settings]` in `appsec-review.toml`.

| Key | Default | Meaning |
|---|---|---|
| `ranking_top_files` / `_functions` / `_components` | 200 / 200 / 100 | bounded number of ranked records indexed and listed per scope |
| `supporting_change_limit` | 20 | linked changes per indexed record |
| `review.source` | `github_enrichment` | `github_enrichment`, `export`, or `none` |
| `review.export_path`, `review.export_sha256` | empty | review export when `source = "export"` |
| `review.fast_review_seconds` | 300 | fast approval/merge bound |
| `schedule.time_zone` | empty | IANA zone; empty makes off-hours unavailable |
| `schedule.business_hours_start` / `_end` | `08:00` / `18:00` | local business window, `[start, end)` |
| `schedule.weekend_days` | saturday, sunday | always off-hours |
| `deployments.enabled`, `export_path`, `export_sha256` | off | deployment events export |
| `deployments.environments` | `production` | environments whose successful events count |
| `deployments.pre_deployment_window_hours` | 24 | lead time that marks a change as pre-deployment |
| `scope_sprawl.min_unrelated_groups` | 3 | unrelated component groups needed to flag sprawl |
| `scope_sprawl.min_churn_lines` | 400 | churn needed to flag sprawl |
| `scope_sprawl.min_group_entropy` | 0.5 | churn must be spread across groups (0–1) |
| `scope_sprawl.related_component_min_support` | 3 | other co-changes that relate two components |
| `repeated_repairs.window_days`, `min_fix_changes` | 60, 4 | "more than three fixes in any rolling 60 days" |
| `repeated_repairs.fix_on_fix_max_checks` | 5000 | fix/path pairs checked for exact same-line fix-on-fix; 0 disables |
| `test_association.enabled` | true | test-to-code churn |
| `test_association.production_extensions`, `test_patterns`, `contract_patterns` | see TOML | explicit path-role rules (`**`-aware globs, `{a,b}` alternatives) |
| `test_association.min_production_churn_lines` | 50 | churn needing associated tests |
| `ownership.dominant_owner_share`, `bus_factor_share` | 0.5, 0.5 | dominant-owner and bus-factor thresholds |
| `ownership.line_attribution_max_files`, `_max_file_bytes` | 20000, 1 MiB | blame bound for function attribution |
| `organization.enabled`, `export_path`, `export_sha256` | off | organization membership export |
| `priority_weights` | see TOML | non-negative weights per signal; at least one positive |

### Review records

- **Default (`review.source = "github_enrichment"`):** reuse accepted history facts, including
  automatically verified review exports from acquired GitLab, Gerrit, or Azure DevOps components.
  An acquired component export takes precedence over that source's GitHub facts.
  There is no per-component export-path/hash wiring. For live GitHub facts, history's default
  `github.enabled = "auto"` resolves eligible repository identities, subject to credentials and
  endpoint policy; see [source-history operations](source-history-analysis.md).
  This job never calls a review host itself. Budget exhaustion or rate limiting in history becomes
  `review_records_partial:<gap>` here.
- **Operator override or offline input:** set `review.source = "export"` and supply a hash-pinned
  `appsec-review/review-records/1` file keyed by commit SHA for a single source. This remains an
  explicit override, not a prerequisite for automatically acquired review records.
- **Policy deny:** `review.source = "none"` disables review signals, including automatic records.

Changes and review records retain their source identity and source-relative/composed path mapping.
Repeated paths or commit ids in separate repositories are not merged into one source's evidence.
An acquired export covers the review facts it actually contains, not every commit in that
component's history; missing approvals, timestamps, or records remain named gaps.
Check `review-records` coverage for both `review_records_missing_for_changes` and
`review_records_incomplete`. Individual metrics with no usable observations remain `null` and
do not contribute rank weight; partial counts are observed lower bounds, while a measured zero
means the flag was observed false. The 1,000-approval ceiling is reported as
`review_approvals_bound_reached`; malformed entries add `review_approvals_rejected`.

### Exports

1. Place each export under the repository (for example `data/change-context/deployments.json`),
   never inside the target.
2. Pin it: `python -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" data/change-context/deployments.json`
   and set `export_sha256`.
3. Enable the source. Re-pin after every change to the file; a stale pin yields
   `*_export_hash_mismatch`, and the metric becomes unavailable rather than using unapproved data.

The legacy global review and deployment exports have no repository-scoped attribution. When more
than one history source is discovered, explicit `review.source = "export"` produces
`review_export_source_ambiguous`, and an enabled deployment export produces
`deployment_export_source_ambiguous`; those exports are not read or assigned across repositories.
Automatically acquired component review exports are already source-scoped and are unaffected.

Organization exports identify people only by `identity_sha256`, the SHA-256 of the lowercased commit
email, for example `python -c "import hashlib;print(hashlib.sha256('dev@example.com'.lower().encode()).hexdigest())"`.
List only people whose status you know; unlisted principals are reported as unavailable, and
inactivity is never treated as departure.

Schemas are in the architecture document.

## Outputs and retrieval

- Accepted `change-context.json`: per-source status and gaps, coverage rows, rules, weights, the
  top-ranked records per scope, pinned export copies, and the index manifest.
- Function top records retain their name, canonical identity, exact span/location, file hash,
  source id and snapshot commit for selective prioritization; they are not file-wide boosts.
- `fix-on-fix.json` records `candidate_count`, `checked`, `omitted_checks`, `hunk_limit_per_check`,
  `hunk_count`, `checked_hunks` and `omitted_hunks`. The fixed 200-hunk-per-check ceiling produces
  `fix_on_fix_hunk_bound_reached` and partial coverage. A zero event count with that gap does not
  establish that omitted hunks contain no repeated repair.
- Composed output lists each source and its accepted artifact under `sources[]` and preserves
  source-local top records with `priority.scope = "per-source"`. Detailed rules, exports, and
  rankings live in the referenced source documents, not in a globally normalized ranking.
- Source-scoped change-context shards in the `history` index are composed into the accepted
  manifest. MCP `query_change_context` reads across those accepted source shards:

  ```json
  {"name": "query_change_context", "arguments": {"scope": "component", "limit": 10}}
  {"name": "query_change_context", "arguments": {"scope": "file", "signal": "repeated_repair_peak"}}
  {"name": "query_change_context", "arguments": {"scope": "function", "path": "src/auth/session.py"}}
  ```

  Each result carries the metric vector, availability, linked changes, the history hotspot rank, and a
  resolvable location for files and functions. `coverage_gaps` lists every incomplete source; check
  it before reading an absent or low-scoring unit as unremarkable. Use `trace` with
  `DERIVED_FROM` to reach supporting `change` entities, and `find` with kind `review_unit` or
  `deployment_event` for the linked artifacts.

## Recovery

The job reruns when its configuration (including export pins) or any accepted upstream handoff
changes. Failed Git executions are retriable on resume. Deterministic gaps (disabled sources,
unpinned or mismatched exports, no time zone, truncated or shallow lifetime history) persist until
configuration or inputs change. Use `--force-from job_change_context_analysis` in the direct graph
to force this producer and invalidate its semantic downstream closure; it does not promise that
only this job runs. Do not edit accepted pointers or delete shards. The
[canonical job page](job_change_context_analysis.md#resume-and-invalidation) distinguishes
configuration/upstream invalidation from the absence of a live export/history freshness probe.
Settings and export-pin changes require a new run: `--force-from` does not replace an existing
run's frozen resolved configuration.


## Tuning and whole-job recovery: `job_change_context_analysis`

Defaults below are the checked-in base recipe; the admitted profile/overlay may override them.
Only the exact declared leaves are mutable; unknown and mixed material changes are refused.

| Exact path relative to this job (unless global) | Base default | Category | Bounds |
| --- | --- | --- | --- |
| `settings.ownership.line_attribution_max_file_bytes` | `1048576` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.ownership.line_attribution_max_files` | `20000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.ranking_top_components` | `100` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.ranking_top_files` | `200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.ranking_top_functions` | `200` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.repeated_repairs.fix_on_fix_max_checks` | `5000` | coverage | positive integer; exact parser/cross-field bounds† |
| `settings.supporting_change_limit` | `20` | coverage | positive integer; exact parser/cross-field bounds† |

† The [executing job/parser](../../src/appsec_review/jobs/job_change_context_analysis/job.py) remains the bounds authority, including hard maxima, numeric types and cross-field checks; compatibility never widens it. A type-only range in this table is not permission to bypass stricter parser limits.

Execution changes affect only new attempts. Coverage changes preserve accepted results with their original limits and gaps; expanded coverage requires an explicit whole-job rerun and reconsideration of affected downstream jobs. New/failed attempts execute every unit, without salvaging earlier cells. Retained accepted jobs are validated with their original configuration. Global scheduler/resource tuning does not alter tool/sandbox authority or resize active leases. See [general tuning](../architecture/runtime-interchange.md#operational-configuration-compatibility-and-attempt-ownership).

### Specifically excluded candidates

| Exact setting | Technical reason it remains material |
| --- | --- |
| `workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `settings.review.fast_review_seconds` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.deployments.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.deployments.pre_deployment_window_hours` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.scope_sprawl.min_unrelated_groups` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.scope_sprawl.min_churn_lines` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.scope_sprawl.min_group_entropy` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.scope_sprawl.related_component_min_support` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.repeated_repairs.window_days` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.repeated_repairs.min_fix_changes` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.test_association.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.test_association.min_production_churn_lines` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.ownership.dominant_owner_share` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.ownership.bus_factor_share` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.organization.enabled` | Changes dispatch, required evidence, retry policy not explicitly declared, or selected feature behavior; not an execution capacity. |
| `settings.priority_weights.fast_review_change_count` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.stale_approval_change_count` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.unapproved_mainline_change_count` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.off_hours_change_count` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.pre_deployment_change_count` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.sprawling_change_count` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.repeated_repair_peak` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.fix_on_fix_event_count` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.untested_production_change_count` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.lifetime_principal_author_share` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `settings.priority_weights.departed_dominant_owner` | Defines a change-risk predicate, ownership/repair/deployment window or score; fast_review_seconds is a scoring threshold, not a wait. |
| `steps.load.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.attribute.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.analyze.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |
| `steps.publish.workers` | Structural plan metadata, not a job-local pool control; use the listed pool/scheduler settings. |

Source/rule/tool/schema identities, model/provider/reasoning, input selection and signing/authorization remain material even when not numeric.
