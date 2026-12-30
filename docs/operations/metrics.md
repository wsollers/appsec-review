---
title: "Review metrics"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_inference_security_review", "job_library_reachability", "job_source_only_judgment"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Review metrics

For scheduled five-minute textual status/model summaries, use the bounded one-shot
[run monitor](run-monitor.md) and its repository-agent kickoff prompt. It reuses the incremental
pipeline cursor and reports identity, graph/attempt partitions, per-model usage/timing and reliable
deltas without recomputing receipt-backed run metrics at every poll. It never changes recording mode.

Run `appsec-review metrics --run-id <id>` after or during a review. The command deterministically
rebuilds `runs/<run-id>/data/telemetry/summary.json` and prints the same document. It does not scan
the target repository. All review-scope values resolve through receipt paths and SHA-256 identities
recorded in the run telemetry stream.

This document covers run execution, scope, timing and provenance metrics. Whether the published
findings are correct, useful, repeatable and acted on is the subject of the
[finding metrics design](../architecture/finding-metrics.md).

The [job interchange telemetry](../architecture/telemetry.md#interchange-instrumentation)
adds a receipt-verified `interchange` section (`appsec-review/interchange-metrics/1`), introduced
in <!-- historical:begin -->`appsec-review/run-metrics/5`<!-- historical:end --> and retained in the current `/7`. It separates handoff admission, execution, coverage, native retention,
and observation provenance. Historical `/4` summaries lack this section; absence is not zero
provenance work. Do not copy claimed event counts into reports:
retention/provenance receipt bytes and computations must verify first. Duplicate publication/receipt
identities must not inflate totals, and reused results must not count as fresh scanner execution.

The new section groups handoff `accepted`, `rejected`, `validated`, unit/retry counts,
`coverage_dispositions`, `execution_statuses`, `producer_gap_codes`, and publication `duration_ms`
(`count`, `sum`, `p50`, `p95`, `max`, once per publication).
`native_outputs` distinguishes reference count from distinct artifact count/bytes, retained
completeness/truncation, and native result count. `observations` distinguishes observation count,
native-reference count, and complete/incomplete/truncated batches. Registered job IDs bound
`by_job`; closed `integrity_gap_codes` classify failures without path/rule/message labels.
Read each section's `accounting_complete`: a null count with an integrity gap is not a measured zero.

Observation `provenance_complete_count` and `provenance_incomplete_count` partition observation
counts by receipt completeness; `provenance_gap_count` is the receipt-computed sum of common
`gap_ids`, not an adjudicated finding count. `interchange.duplicate_events` identifies duplicate event
identities. Receipt references are `HANDOFF_*.handoff_reference`,
`NATIVE_OUTPUT_RETAINED.retention_receipt`, and
`OBSERVATION_PROVENANCE_VALIDATED.provenance_receipt`; metrics verify those artifacts before
using their computations.

Interchange aggregation handles at most 100,000 relevant events. `accounting_bound_exceeded`
means affected totals are incomplete; do not interpret a partial duration distribution, `by_job`,
or known gap-code subtotal as complete when `accounting_complete` is false. An unavailable
section reports an explicit `<section>_unavailable` integrity code and null affected totals,
even when another section is measurable.

Use `review.source_by_language`, `review.projects`, `review.build_units`, and `review.artifacts` for
scope and throughput. Artifact `reference_*` values answer how much work build units reference;
`deduplicated_*` values answer how many distinct content objects were produced. Do not substitute
one for the other when artifacts are shared.

Use `review.codeql_timings.groups` for like-for-like scope comparisons and the `aggregate`,
`by_language`, `by_project`, and `by_profile` views for rollups. `summed_work_ms` includes concurrent
producer work; `wall_span_ms` merges overlapping intervals. Reused checkpoints are visible as
reused work with zero elapsed producer duration.
That zero describes avoided producer execution only. Read `resource_spans` and
`resource_admissions` for cache verification, staging, preparation and admission delay.
Scope/profile, resource lease and tool invocation identifiers correlate concurrent work;
inclusive process resource samples must not be added across overlapping spans.

The current summary schema is `appsec-review/run-metrics/7`. `/7` adds `triage_reduction` (see
[triage reduction](#triage-reduction)); historical `/6` summaries lack it, and its absence is not
zero reduction. Newer `/7` summaries also have `source_only_judgment` (see
[judgment from the source alone](#judgment-from-the-source-alone)); its absence says nothing about agreement. The
newest also have `issue_gate` (see [filter before vetting](#filter-before-vetting)); its absence doesn't mean that
every issue was vetted. The `library_reachability` section is described under
[known vulnerabilities of bundled libraries](#known-vulnerabilities-of-bundled-libraries). `/6` added `operation_progress`,
`operation_hotspots` and the `resource_spans` `phases`, `expected`, `thread_states` and
`progress_count` fields (see [operation progress and hotspots](#operation-progress-and-hotspots)).
Historical `/5` summaries lack them, and their absence is not zero; `/4` summaries also lack
`interchange`.
Use the top-level `codeql` section for CodeQL
execution telemetry: `by_query_pack`, `by_language`, `by_query_pack_language` (pack, then language)
and `by_source_language` each report `count`, `statuses` (`SUCCEEDED`, `FAILED`, `TIMED_OUT`,
`SKIPPED`, `REUSED`, zeroes included), `runtime_ms` (`total`, `min`, `max`, `p50`, `p95` over fresh
executions plus `measured_count`/`unmeasured_count`), `result_count`, `gap_count`,
`truncated_count`, and a `by_action` breakdown. Database creation is grouped under the pack
`(database creation)`. `by_query` holds per-query and per-rule rows, `executions` one row per
action with its `per_query` status, and `gaps` names every missing per-query source or unmeasured
runtime. Sources and limits are described in
[CodeQL execution telemetry](codeql-analysis.md#execution-telemetry).

The top-level `debug_symbols` section records the selected compiler target, decision count,
index attempt count, artifact failures, the latest emitted index snapshot, and query counts
by closed mode. Snapshot record/artifact/gap counts and duration describe the latest
publication, not the sum of repeated attempts. Query totals describe observed retrieval
work. Missing index telemetry or missing/invalid numeric fields remain null with explicit
unavailability or `metric_gaps`; they are not zero-result success. Symbol names, source
paths, and private debug payloads are never metric dimensions.

Pipeline appends still validate the bounded tail and contiguous sequence under the process lock.
Decoded sequence values are cached for at most 256 exact record byte strings (at most 16 MiB of
record bytes), not by path, timestamp or file size. Changed bytes must be decoded again; tail
ordering, complete-record corruption checks, torn-write recovery and durable flushes are unchanged.

`work_counters` contains measured logical hash/copy work, not physical disk occupancy.
`platform_work` reports explicit instrumented zeros separately from missing counters, which
remain null with a reason. Platform exclusion is unconditional in both assurance modes; absent
measurements are not proof that an uninstrumented boundary did no work. Child resources,
peak RSS, model usage and costs remain null when their attribution or provider data is unavailable.
`lifecycle_accounting = "partial"` and `lifecycle_gaps` expose unmatched/conflicting terminals
rather than manufacturing durations. Raw versus deduplicated event counts are reported separately.

For comparison and interpretation limits, see
[performance and customer-evidence assurance](performance-assurance.md#metrics-and-comparison).
The fixture comparisons preserve semantic package membership, resolving evidence and gaps,
alternate trial order and report individual samples plus medians. The operation-telemetry
comparison disables only added operation spans/counters/resource sampling, retaining ordinary
lifecycle logs and evidence validation in both conditions. Thread-state sampling, progress
records and phases attach to operation spans, so they sit inside that comparison.
Its five-percent threshold and the
strict/managed comparison's reduction threshold are reported outcomes, not assumed passes or
production performance claims.

Treat every entry in `review.gaps`, every nonzero `source_gap_count`, and every build or CodeQL gap
as missing coverage. A missing, changed, escaped, or malformed receipt is an integrity gap and is
never evidence that the corresponding scope is clean. `finding_states` counts emitted lifecycle
transitions, not unique accepted final findings. Use the
[finding snapshot and scorecard](../architecture/finding-metrics.md) for that partition;
scanner observations and CodeQL SARIF result counts are not confirmed defects or vulnerabilities.

## Triage reduction

The `triage_reduction` section (`appsec-review/triage-reduction-metrics/1`, scope
`lane_a_scanner_leads`) is the per-run before/after-triage figure: how many scanner leads were
collected and admitted for review, and what the review did with each admitted lead. It reads only
run-owned artifacts bound by the accepted `job_inference_security_review` handoff and re-hashes each
against its reference: the review handoff, the lane A lead package manifest, the lane A document
(`lead_accounting`, `proposals`) and the claim ledger projection. It does not scan the target.

- `leads` — `collected`, `admitted`, `not_admitted` (by `residual_coverage`) and
  `non_lead_observations`. An unadmitted lead got no full review; the `first_check_*` values
  say what the first check answered. It is reported as unreviewed and excluded from every ratio.
- `admitted_dispositions` — each admitted lead lands in exactly one of `survived_confirmed`,
  `survived_supported`, `dismissed_by_adjudication` (every linked final claim is `contradicted`,
  `not_reachable`, `not_exploitable_in_observed_configuration` or `out_of_scope`),
  `no_claim_raised` (the red cells examined it and proposed nothing) or `unresolved`. A `duplicate`
  claim resolves through its `duplicate_of` chain; the strongest linked claim decides.
- `unresolved_by_reason` — `blocked`, `unaccounted`, `insufficient_evidence`, `coverage_gap`,
  `claim_not_final`, `proposal_without_claim` and `set_aside_by_issue_gate` (the
  [filter before vetting](#filter-before-vetting) set the issue aside, so nobody examined it further).
  Unresolved leads never count as reduced.
- `dismissed_by_claim_state` counts each distinct dismissing state once per dismissed lead, so its
  sum may exceed `dismissed_by_adjudication`.
- `by_family` and `by_scanner` break admitted dispositions down by lead family and scanner.
  `hunt_lane_claims_excluded` counts lane B claims, which are not scanner-derived.
- `reduction.ratio_over_resolved` = reduced / (survived + reduced), and
  `reduction.lower_bound_over_admitted` = reduced / admitted, where reduced is
  `dismissed_by_adjudication + no_claim_raised`. Both carry their denominators and are null when
  the denominator is zero.

Dismissed and no-claim leads are triage outcomes, not confirmed false positives: a dismissal is
model judgment over the evidence presented, and absence of a claim is not proof of safety. Read
`accounting_complete` before quoting a ratio; it is false when any lead is unresolved, lane A review
is incomplete, or `integrity_gap_codes` is non-empty (`review_handoff_unavailable`,
`lead_manifest_unavailable`, `lane_document_unavailable`, `claim_projection_unavailable`,
`lead_outcome_mismatch`, `lead_outcome_missing`, `lead_package_unlinked`, `duplicate_unresolved`,
`review_incomplete`, `proposal_claim_missing`). When the inputs cannot be read or verified the
section is `available: false` with null counts and ratios, never zero.

## Filter before vetting

The `issue_gate` section (`appsec-review/issue-gate-metrics/1`) says how many issues the severity score and the
reachability step let through, set aside and held. It has the numbers of the review's own summary. The
[filtered issue stream](../architecture/filtered-issue-stream.md) describes the rule.

- `status`: `published`, `not_in_this_run` (the review ran without the filter) or `review_not_published`.
- `severities`: the severities that were vetted. `not_reachable_is_proof`: the setting with which the review ran.
- `reachability_limits`: why reachability couldn't set any issue, or any C++ finding, aside
  in a review that went on without it (`allow_missing_reachability`), which program stores can't decide every C++ finding,
  how many issues are held because their files
  weren't parsed or are in no analysed build, and how many went on because no program store says anything about their
  file. Empty if nothing stood in its way.
- `lanes`: one entry each for `lead` and `hunt` (SAST) and for `club`. `sast` has both SAST lanes together, and
  `total` has all. An issue that two lanes found counts in both of them, but once in `sast` and in `total`.
- Each entry has `in` = `passed` + `below_severity` + `not_scored` + `set_aside_by_model` + `no_route_found` + `missing_fact` +
  `file_not_built` + `file_not_parsed`, and
  `marks` for issues that went on although something about them isn't known, or only because of their weakness type.
  `a named fact is missing, kept for its weakness type` counts those that would be `missing_fact` if their type needed input.
  With `not_reachable_is_proof = true`, `not_reachable` takes the place of `no_route_found` and `missing_fact`.
  With `allow_files_not_built = true`, there is no `file_not_built`.
- `steps.severity`: issues per level (`by_severity`, with `not_rated`), and `from_cvss`, the number whose level is a
  published CVSS score instead of a model's. `usually_critical` counts, by weakness type (the CWE, or the
  review's own type when there is none), the issues that a model's rating set aside although that type is usually
  critical. It differs from the first check's `critical_types_set_aside`. That one also has leads that were set aside
  for other reasons, and it counts a lead with two such CWEs under both.
  `not_scored` counts the issues that are held because they have no valid score after all tries, and
  `not_scored_by_reported` has them by the severity that a tool reported (`not_rated` if none did, as for every claim). Both
  are absent if every severity is vetted.
- `steps.reachability`: issues per state, and why it stayed `unknown`. `held` counts the issues that weren't vetted and
  aren't ruled out, by severity: `no_route_found`, `missing_fact` if every route lacks a named fact, `file_not_built` if every
  analysed build records the C or C++ file as not compiled, and `file_not_parsed` if tree-sitter has no usable output for the
  file. `missing_facts` counts the facts by name. `without_a_function` counts the issues in C and C++ files for which no
  build has a function: `file_not_built`, and two kinds that go on, `no_function_at_the_place` (a build has the file) and
  `path_without_function_or_gap` (no store says anything about the file). If a store lacks the list of its build's files, the
  last one mixes compiled files without a function with paths that no store has seen, so it doesn't prove that paths are spelled differently.
- `lead_scoring`: all leads that were scored without a lead package.
- `proposals`: rows before issues found several times were joined, and how many of those were set aside although the
  same issue went on elsewhere.
- `vetted_without_record`: supported or confirmed findings that the filter has no record of. Normally empty.

An issue that was set aside or held is unexamined, not disproved. Without a published summary the section has
`available: false` and null values, never zeros.

## Judgment from the source alone

The `source_only_judgment` section (`appsec-review/source-only-judgment-metrics/1`) counts the verdicts of
[`job_source_only_judgment`](job_source_only_judgment.md) and compares them with the review's own states. It
reads only the accepted summary of that job and names it with its hash in `source`.

- `counts`: `findings`, `judged`, `gaps`, `real`, `not_real`, `cannot_tell`, and the comparison `agree`,
  `differ`, `not_comparable`. A finding is not comparable when one of the two sides is undecided.
- `agreement_ratio` = `agree` / (`agree` + `differ`), and null when nothing can be compared.
- `gap_codes`: findings without a verdict, by reason. `answered_by`: verdicts per model that answered.
- `usage`: calls, tokens and time of all findings together. Findings run at the same time, so `elapsed_ms`
  is more than the time the job took.

Agreement compares two opinions. It doesn't show that either of them is right. A run without an accepted
summary has `available: false`, null counts and `integrity_gap_codes: ["summary_unavailable"]`, never zeros.
A run with the job switched off has `status: "disabled"`.

## Known vulnerabilities of bundled libraries

The `library_reachability` section (`appsec-review/library-reachability-metrics/1`) repeats the counts of the accepted
summary of [`job_library_reachability`](job_library_reachability.md#telemetry), named with its hash in `source`:
`libraries`, `versions`, `linkage`, `cves`, `vulnerable_functions`, `binaries`, `paths`, `statuses` and `confidence`.

- `answered_share`: share of the rows with an answer other than "present, reachability unknown". Null without rows.
- `steps`: time, peak memory, bytes read, items in and out and cache hits of each step.
- `gap_counts`: gaps by name.

A low count of CVEs with many gaps says little about the product. `enabled: false` means that the job was off. A run
without an accepted summary has `available: false`, null counts and `integrity_gap_codes: ["summary_unavailable"]`,
never zeros.

## Operation progress and hotspots

[Operation spans](../architecture/telemetry.md#operation-spans-progress-and-phases) report where a
unit's time went. Each `resource_spans` row has `duration_ms`, `resources`, `work` and:

- `phases` — `{count, wall_ms, thread_cpu_ms, off_cpu_ms}` per closed phase name, such as
  `index.sqlite_write` or `storage.fsync`. Nested phases are inclusive, so phase times are not
  additive and need not sum to `duration_ms`.
- `expected` — declared totals for work counters, for example `artifacts_processed`.
- `thread_states` — sampled `R`/`S`/`D`/`other` counts for the span's thread and up to five
  `top_wait_channels`. `samples: 0` means the span was shorter than one sample interval, not that
  it never blocked.
- `progress_count` — the number of `OPERATION_PROGRESS` records the span wrote.

`resources` adds `read_syscalls`/`write_syscalls` (process-inclusive) and thread-scoped
`thread_cpu_seconds`, `thread_off_cpu_seconds`, voluntary/involuntary context switches, block
input/output operations and major page faults (`rusage_scope: "thread"`). Process-inclusive and
thread-scoped values measure different things; do not add or subtract them, and do not add
process-inclusive values across overlapping spans. A null value with an `*_unavailable_reason` was
not measured; it is not zero.

`operation_progress` (at most 200 rows) lists spans that started and have not completed, with their
correlation (`run_id`, `job_id`, `attempt_id`, `span_id`, `parent_span_id`, `stage`, `unit_id`,
`scope_id`) and last progress snapshot: `started_at`, `last_progress_at`, `progress_sequence`,
`elapsed_ms`, cumulative `work`, `expected`, `completion_ratio` per expected counter, `phases`,
`thread_states`, `thread_state_now` and `wait_channel_now`. `state` is `running`, or `lost` when the
attempt has closed or the last progress is older than three progress intervals relative to the newest
run event. A `lost` span's last snapshot is its last known state, not a completion.
`last_progress_at: null` means no progress record was written: the span was younger than one
progress interval, or the completion-side `progress_unavailable_reason` applies (`progress_disabled`,
`sampling_disabled`, `active_span_limit` or `sampler_unavailable`).

`operation_hotspots` ranks the 20 longest completed spans by `duration_ms` with `job_id`,
`attempt_id`, `span_id`, `stage`, `unit_id`, `terminal_status`, `thread_off_cpu_ratio`,
`d_state_ratio` (`D / samples`), `top_wait_channel`, `dominant_phase` and `dominant_phase_wall_ms`
(the phase with the largest `wall_ms`), `ms_per_artifact` (`duration_ms / artifacts_processed`) and
`fsync_calls_per_shard` (`fsync_calls / (shards_built + shards_reused)`). Ratios and rates are null
when their inputs were not recorded or the denominator is zero.

The cadences are configured in the frozen run configuration:

```toml
[runtime]
operation_progress_interval_seconds = 60  # 0 disables OPERATION_PROGRESS
operation_sample_interval_seconds = 1     # 0 disables thread-state sampling
```

Shorter intervals give finer progress and blocked-time estimates at higher overhead; the
performance acceptance comparison measures that overhead at 1 s and 0.1 s.

Progress records are excluded from lifecycle pairing, duration totals, `throughput_totals`,
`dispositions` and `completed_work_count`, so they never inflate those figures. The
[telemetry report](telemetry-report.md) shows running/lost operations in its "Operations in
progress" box and the ranking in its "Operation hotspots" box.

## Diagnosing a slow or stuck step

Use this when a step runs far longer than expected or its worker was killed. Regenerate the summary
first with `appsec-review metrics --run-id <id>`; it is safe while the run is active.

1. **Still running or lost?** Find the step's spans in `operation_progress`. `running` with an
   advancing `last_progress_at` is slow, not stuck. `lost` means the attempt closed or progress
   stopped for three intervals; the worker likely died (for example, SIGKILL or OOM). For a
   completed but slow step, start from `operation_hotspots` instead.
2. **Last known state.** Read the latest `OPERATION_PROGRESS` record for the `span_id` in
   `runs/<run-id>/data/logs/pipeline.jsonl`. It is written through as it is recorded, so it survives a
   killed worker. Compare
   `work` with `expected` (`completion_ratio`) to see how far the unit progressed and its rate per
   minute, and read `thread_state_now` and `wait_channel_now`.
3. **On CPU or blocked?** A high `thread_off_cpu_ratio` (or `thread_off_cpu_seconds` close to wall)
   with many voluntary context switches means the thread was mostly waiting. Then read
   `thread_states`: a high `D / samples` ratio is uninterruptible I/O wait, and `top_wait_channels`
   names the kernel function, for example `jbd2_log_wait_commit` (ext4 journal commit, typically
   fsync-driven). A high `S` ratio points to locks, sleeps or child processes instead.
4. **Which phase?** In `phases`, the phase with the largest `wall_ms`, and how much of it is
   `off_cpu_ms`, locates the cost (`dominant_phase` and `dominant_phase_wall_ms` in a hotspot row):
   `index.sqlite_write` covers SQLite writes (`IndexBuilder` shards use `synchronous=OFF`, so it
   includes no SQLite-internal fsyncs), `storage.fsync` covers explicit storage fsyncs, including
   the single fsync per published shard, and `index.lock_wait` is shard lock contention. Remember nested phases are inclusive.
5. **Per-item cost.** Compare `fsync_calls`, `write_syscalls`, `shards_built`/`shards_reused` and
   `invocations_scanned` with `artifacts_processed`; a hotspot row gives `ms_per_artifact` and
   `fsync_calls_per_shard` directly. A per-item fsync or an
   artifacts × invocations scan shows up as a rate that grows with the input.

Example: in run `2026-10-29-0004` the artifact-indexing relationships step took 45 minutes. Its
completed span showed only 2,711 s wall, 421 s CPU and 3.78 GB of physical writes; live `/proc`
inspection was needed to find the worker in `D` state on `jbd2_log_wait_commit` with about 1.2 million
write syscalls from per-shard fsyncs. With this telemetry the same diagnosis comes from
`thread_states` (D-state ratio and top wait channel), the `index.*`/`storage.fsync` phases and
`fsync_calls`, without live access to the host.

Telemetry locates the cost; it does not prove a cause. Confirm with a focused reproduction before
changing fsync, shard layout or SQLite settings.

## Interchange troubleshooting

For `HANDOFF_REJECTED`, inspect the hash-bound diagnostic handoff and detailed outcomes when
available. Separate framework `execution_status` from `status` admission and `coverage.disposition`;
an accepted partial publication is not a failed runtime, and successful execution need not provide
complete coverage. Read unit status/result references and gap codes before retrying.

A missing, changed, escaped, or malformed handoff, outcomes file, native artifact, retention receipt,
or provenance receipt is an integrity gap. Preserve it for diagnosis and rerun the affected
producer; never repair accepted JSON or reset its pointer. A count disagreement is likewise not
permission to trust the larger number. If receipt metadata is available but its raw report is
protected, use authorized run-artifact access, not an inference retrieval bypass.

Publication preflights required indexes and completes reference closure before admission.
On publication I/O failure, it attempts to restore both latest-job and accepted-index pointers.
If the original error includes an accepted-pointer rollback failure, preserve the affected run
and treat it as an integrity/recovery problem; a surviving pointer is not evidence that publication
succeeded.

For `handoff_schema_changed`, preserve the `/1` attempt and use `plan-resume`/`resume` to produce
new `/2` publications and dependent indexes. For scanner failure, missing output, parser failure,
or truncation, fix the named prerequisite or bound and rerun the affected unit; retain unrelated
verified checkpoints. Disabled, not-applicable, empty, failed, and inventory-only coverage never
establish a security-negative result.

## Completion rollout tracking

The [completion telemetry contract](../architecture/telemetry.md#evidence-completion-tracking-commissioned)
requires PoC, chain, remediation, dossier and final-publication tracking from their first
implementation. The existing `metrics` command and summary path remain the operating surface;
no separate backend is needed. Integration `b702eb7` first added `completion` to <!-- historical:begin -->`run-metrics/3`<!-- historical:end -->;
combined source `6975aef2` retained `completion-process-metrics/1` in <!-- historical:begin -->`run-metrics/4`<!-- historical:end -->;
<!-- historical:begin -->`run-metrics/5`<!-- historical:end --> retained it alongside interchange and the other domain sections, as do `/6` and the current `/7`.
This is observational attempted-work accounting, not
accepted findings or runtime proof. Checkpoint `18eae9f` adds actual status/capability/flag
parity and nonadditive limits; final `dd9c9ad` adds real chain/PoC/gate/report events.
Source support is not proof every candidate or model-usage dimension was measured.

Use `completion.lanes.<lane>.observed` and `.events.<event>` for the seven fixed lane buckets
listed in [telemetry architecture](../architecture/telemetry.md#evidence-completion-tracking-commissioned).
Each event reports `count`, allowlisted `counters`/`outcomes`, fixed `flags`/`dimensions`,
`limits`, `unavailable_token_measurements` and `duration_ms.{count,p50,p95,max,summed_work}`.
Configured dossier/source/evidence limits are observed `{min,max}` ranges, **never sums**.
Capability attachment/gap/omission counts, enabled/disposition maps, explicit manual admission,
render/adapter-attempt flags and fixed kind/role/adapter dimensions are retained where emitted.
Enabled/disposition capability maps belong to `FINAL_PUBLICATION_GATE_CAPABILITIES_VERIFIED`.
Generic step lifecycle disposition lists are not capability maps or measurement failures.
`FINAL_REPORT_ASSEMBLED.counters.certified_outcome_counts.<capability>` counts the gate-certified
attachment rows reported for each fixed capability. These are counts, not dispositions or unique
findings, and do not establish reproduction or a fixed finding.
The same assembly event retains radar verified/gap-axis, chain-elevated, roadmap and named-gap
counters. Its `measurements` map records coverage-confidence, advisory-reachability, per-axis
radar counts and funnel rates as `{count, unavailable, min, max}` observations. Keys are the
event field names, with closed axis/series/rate names appended for nested maps. Repeated report
attempts add observations, **not percentages, ratios or accepted finding counts**. Explicit null
increments `unavailable`; a measured zero contributes to the range as zero. Absent fields remain
absent. `qualifications` counts closed gap-reason labels by field and axis/rate; malformed values
or unknown labels create bounded measurement gaps without retaining untrusted labels.
`FINAL_REPORT_PDF_RENDERED` preserves `rendered`, `render_failed` and `not_rendered` distinctly;
the publication event separately records `pdf.<outcome>`. Disabled rendering and failed rendering
remain incomplete outcomes, never successful PDF production. These observations do not replace
the accepted report, renderer receipt or its integrity checks.
`unavailable_token_measurements` counts explicit-null token fields;
`counters.usage_unavailable_count` counts producer-reported missing-usage turns instead.
Neither means a missing field was measured as zero. An unobserved lane is not an observed zero.
`measurement_gap_count` and bounded `measurement_gaps` identify invalid emitted readings; they
do not independently prove all expected candidates/stages were measured.

Operators must be able to follow stage and candidate progress, terminal dispositions, caps,
coverage/integrity gaps, retry/reuse, adapter/render failures and durations. Correlate individual
outcomes by run/attempt and accepted artifact identities, while grouping rollups by bounded
lane/stage/status/error class. Compare accepted candidate/attachment manifests with event totals:
raw lifecycle volume is not the number of unique eligible findings, proposals or rendered PDFs.
Report missing/duplicate/conflicting process coverage explicitly rather than hiding it in success
counts. Model usage applies only where actually emitted; missing provider tokens/cache/cost data
must remain unavailable, not zero. Remediation follow-up `e769645f` now preserves per-dimension
unknown totals as null, genuine measured zero and unavailable-turn metadata. An invocation with
no completed turns has null totals and an unavailable flag even though its unavailable-turn count
is zero. Generic lifecycle events do not substitute for missing candidate/outcome measurements.
Checkpoint `0ece65d3` includes chain `not_launched` outcomes and a real `CellStatus`-shaped map
regression, resolving that aggregate allowlist gap. These remain attempted-work observations,
not accepted evidence or proof that no challenge was omitted.

Generation unit tests cover the persisted summary, deterministic replay, stale-cache replacement
and unchanged source-log bytes, not just the in-memory aggregate. They also verify that newly
appended producer events update the summary without recounting old events. The owner-reported
historical `039b24e4` all-lane check also verifies actual producer events and derived completion
summary counts through seven lanes, with offline compiler/model/renderer boundary doubles.
`b9e69d17` scopes capability enabled/disposition maps to the gate certification event; generic
step lifecycle lists are not capability maps. Replaying the same owner log preserves producer
buckets while removing 23 false measurement gaps; the native result reports zero.
This does not erase the scenario's four inherited/source dossier gaps. Track bounded results,
focused consumer compatibility and remaining current-main/manual validation in the
[acceptance ledger](../reviews/evidence-completion-documentation-inventory.md#acceptance-ledger).
The parent reports focused certified-report count/persistence tests passed on Windows and Linux;
this docs revision permits Linux-only validation. Zero `completion.measurement_gap_count`
is not zero review/source/redaction coverage gaps or proof of live runtime behavior.

Check frozen run settings before interpreting an absent lane. The
[new-run rollout decision](../architecture/evidence-completion-and-remediation.md#11-parallel-implementation-decisions)
does not enable producers in old immutable configurations. Automatic validation and compile-only
PoC still record no runtime execution; no throughput or successful build metric establishes
reproduction, a passing negative control or a fixed finding. Neither stream nor its metrics may
include raw source, patches, PoC payloads, prompts or credentials.
## OpenVEX metrics

The additive `openvex` section has semantics `appsec-review/openvex-metrics/1` in the
existing run-owned summary, preserving completion/OWASP/review-flow metrics. It is an
**export operator view**, not a final-report block: report `/2` remains gate-only.
At `74d93127`, automatic protected-local export is enabled by default with a truthful tool
author, conservative action and exact accepted-source namespace, without operator setup.
Explicit disable is opt-out; historical frozen disabled runs remain `disabled`, with no new
acceptance or synthetic success. The metric source/semantics and independent gate-only report
are unchanged. Exact focused results and policy-change landing belong in the
[implementation record](../reviews/openvex-export-implementation.md);
the metric contract below is not evidence of a real accepted whole-chain or live execution.
No Prometheus, exporter SDK or network endpoint is added. See the
[operator guide](openvex-export.md) and
[telemetry design](../architecture/openvex-export.md#12-first-class-telemetry-and-metrics).

| Field | Meaning |
| --- | --- |
| `openvex_export_attempts_total` | Terminal fresh attempts by `outcome`: `exported`, `exported_with_gaps`, `no_statements`, `failed`, reconciled against runtime terminals. |
| `openvex_export_reuses_total` | Deduplicated runtime `JOB_REUSED`, without a fresh attempt, duration or document-size sample. |
| `openvex_export_failures_total` | Failures by closed `phase` and `reason`, including pre-domain admission failure from runtime `JOB_FAILED`. |
| `openvex_export_statements_total` | Accepted fresh statements only, with `status = affected`; explicit zero for accepted empty results. |
| `openvex_export_findings_total` | Every gate package once per accepted fresh result, by `disposition = included/excluded` and `reason = included/gate_verification_backlog/gate_withheld`. |
| `openvex_export_document_bytes_total` | Actual canonical document bytes from accepted fresh nonempty results. |
| `openvex_export_duration_seconds` | Measured fresh wall-duration histogram by terminal outcome; failures included when measurable. |
| `openvex_export_phase_duration_seconds` | Fresh operation-duration histograms by phase; inclusive measurements are not necessarily exclusive work. |
| `openvex_export_document_bytes` | Accepted fresh nonempty document-size histogram. |

Phases are `load`, `assemble`, `validate`, `accept`; operation stages are
`openvex.verify_inputs`, `openvex.assemble`, `openvex.validate`, `openvex.accept`.
Failure reasons are restricted to `configuration_invalid`, `input_missing`, `input_stale`,
`input_tampered`, `identity_conflict`, `schema_invalid`, `semantic_invalid`, `bound_exceeded`,
`timed_out`, `io_error`, `internal_error`. Diagnostics must not become unbounded labels.

Duration buckets in seconds are
`0.01, 0.05, 0.1, 0.5, 1, 5, 15, 30, 60, 120, +Inf`;
document-size buckets in bytes are
`1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216, 33554432, +Inf`.
Histogram JSON contains cumulative fixed buckets, `count`, `sum` and measured/unmeasured
counts. With no measured samples `sum` is null, not zero; a measured zero is valid.
Reuse, crashes and missing measurements never supply fake zero durations.
Accepted `no_statements` contributes explicit zero statement/document-byte totals but
no document-size sample, because no document exists.

The section also exposes `configured_enabled`, `latest_state`, `latest_accepted`,
`accepted_fresh_output_count`, zero-filled exclusions in accepted counts and telemetry
`gaps`/`conflicts`, plus `accounting_complete`. `disabled` and
`not_run` are not successful attempts. Missing/unreadable accepted artifacts yield null
accepted counts with a named gap, not zeros. Read counts from bounded, hash-verified
accepted results, not just emitted events; distinguish cumulative work from latest output.

Events are `OPENVEX_EXPORT_STARTED`,
`OPENVEX_INPUTS_VERIFIED`, `OPENVEX_EXPORT_ACCOUNTED`, `OPENVEX_EXPORT_COMPLETED`
and `OPENVEX_EXPORT_FAILED`. A completed domain event followed by failed runner
finalization must not increment accepted statements/bytes. Domain outcome, runtime success
and `HANDOFF_ACCEPTED` are reconciled; semantic counts require full accepted-output verification
of immutable inputs, runtime-declared artifacts and canonical reassembly.

**Current state versus cumulative work:** `latest_accepted`/`latest_state` require current
gate/review/configuration/release authority through `load_export`. Cumulative semantic
counters independently reverify each historical accepted output through `read_accepted_export`
and deduplicate its handoff digest. A legitimate newer pointer can make latest stale without
invalidating historical semantic work. If historical bytes become unreadable/tampered,
known execution counts remain but the unavailable semantic contribution is not counted;
named gaps expose incomplete accounting. With no verifiable accepted output, totals are null,
not manufactured zeros.

Attempts correlate by run/job/attempt and domain `invocation_id`; reuse correlation prefers
`invocation_id`, then `dagster_run_id`, then stable `event_id`, distinguishing real repeated
invocations from duplicate records. Missing/conflicting terminals, phase measurements or
acceptance produce explicit gaps/conflicts. `attempts` holds correlation details and
`duplicate_lifecycle_records` records deduplication.
Timing stays in logs/receipts/summary, outside deterministic document/manifest/result bytes.

Whole-run snapshots are refreshed by run-level completion/error drivers and standalone launch
finalization, not on every `JobRunner` publication. A summary read during a run can therefore lag
`HANDOFF_ACCEPTED`; `appsec-review metrics --run-id <id>` explicitly refreshes accepted semantics.
A missing-acceptance gap/null total in an earlier snapshot is not an accepted empty export.
No runtime sequencing change or background metrics service is added. Corrupt accepted output
is an export-reader integrity failure; the metrics wrapper records `latest_state = stale`
with `latest_accepted_output_unavailable`, not a clean result. The final report does not
read this operator status or gain new publication gaps from it.

No finding/claim/product/run IDs, hashes, filesystem paths, repository/issuer/action text,
source, credentials or model/error strings are permitted as metric labels. Run/job/attempt/
span identifiers are structured log correlation only. Counts cannot establish handoff
acceptance, issuer authority, exploit execution, absence of vulnerabilities or shipping approval.
