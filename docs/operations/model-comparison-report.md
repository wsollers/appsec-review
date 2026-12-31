---
title: "Model-vs-model comparison report (JSON, Markdown, LaTeX/PDF)"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Model-vs-model comparison report (JSON, Markdown, LaTeX/PDF)

The model-vs-model comparison report (`src/appsec_review/reporting/model_comparison_report.py`) joins
per-run model execution telemetry (`appsec-review/run-model-telemetry/1`), longitudinal finding
snapshots (`finding-snapshot/1`), resolved profile configuration (`data/configuration/resolved.json`),
and optional keyed smoke ground truth into one target-grouped comparison document
(`appsec-review/model-comparison-report/1`, rendered as `.json`, `.md`, `.tex`, and `.pdf`).

Where the [end-of-review telemetry report](telemetry-report.md) describes one run's timeline and
where the [longitudinal run-over-run report](finding-metrics.md#1-publish-a-runs-finding-snapshot)
follows one target chronologically, the model comparison report pivots across distinct
`(provider, model, reasoning)` cohorts so rotation schedules (for example `copilot-dev-gemini`,
`copilot-dev-astra-6.2`, and `copilot-dev-opus-5.5` in `high` reasoning) accumulate side-by-side
speed, throttling, reliability, wall-time, and security-efficacy statistics.

## Running it

When `[reporting.efficacy_report]` is enabled in [`appsec-review.toml`](../../appsec-review.toml),
both end-of-run completion (`finalize_efficacy_report`) and the `efficacy` CLI subcommand archive
per-run model telemetry and render the model comparison report automatically alongside
`run-over-run-report.{json,md,tex,pdf}`:

```sh
.venv/bin/python -m appsec_review.reporting efficacy --run <run-id> --config appsec-review.toml
```

To render or preview the comparison directly for a completed run or across a target's history
(including a read-only preview of an active in-progress run via `--include-live-run` that never
mutates `runs/` or `finding-history/`):

```sh
.venv/bin/python -m appsec_review.reporting model-comparison \
  --target <target-id> --runs-dir runs \
  --history-dir runs/metadata/finding-history \
  [--include-live-run <active-run-id>] \
  --format pdf --out <output-dir> --config appsec-review.toml
```

Supported `--format` values are `json`, `md`, `tex`, and `pdf` (`pdf` compiles `model-comparison-report.tex`
with the pinned `tool-report-latex` container image and writes `model-comparison-report.receipt.json` under
schema `appsec-review/model-comparison-receipt/1`).

## Inputs and archived telemetry

For each run in `<history-dir>/<target-id>/`, `extract_run_model_telemetry` reads:

1. `runs/<id>/data/configuration/resolved.json` -- `profile_name`, `profile_sha256`, uniform vs
   mixed slot bindings, `primary_provider`, `primary_model`, `primary_reasoning`, inference team and Dagster pool concurrency (`teams.review_teams`, `hunting.agents`,
   `exploration.enabled`, `dagster.pools`), and
   per-role `max_input_tokens`, `max_output_tokens`, `timeout_seconds`, and `max_turns`.
2. `runs/<id>/data/telemetry/summary.json` (`appsec-review/run-metrics/7`) -- run-level model call
   outcomes, retries, token/cost subtotals, and `wall_time_ms`.
3. `runs/<id>/jobs/<job-id>/<instance>/current/status.json` -- `started_at` / `completed_at` of the
   completed attempts, from the earliest start to the latest end (for old runs without that folder,
   `data/jobs/<job-id>/latest.json` and its handoff), for `job_inference_security_review`, `job_owasp_control_assessment`, and
   engineering qualification jobs (`job_poc_generation`, `job_remediation_planning`,
   `job_remediation_validation`), falling back to event-span wall times while a job is still active.
4. `runs/<id>/data/logs/pipeline.jsonl` -- bounded single-pass extraction of per-invocation
   `MODEL_CALL_STARTED` / `MODEL_CALL_COMPLETED` latencies by `(job_id, role)` and
   `MODEL_CYBER_FILTER_REJECTED` counts (also cross-checked against
   `data/logs/cyber-filter-rejections/*.meta.json`).
5. `verifier-results.json` of the review, in a run with several verifiers -- how many claims they confirmed, disagreed on
   or confirmed without a machine check that could judge them. The last group is also listed claim by claim after the
   table, under "Confirmed by all verifiers, automatic check incomplete", with its severity or the rating before vetting, without accepted risks. As long as the final report has not
   decided which findings are accepted risks, only the count is shown.

Completed runs persist a compact `appsec-review/run-model-telemetry/1` summary at
`runs/metadata/finding-history/<target-id>/model-telemetry/<run-id>.json` so historical comparisons
survive even if raw run directories are later pruned.

## What the report measures

1. **Executive telemetry and speed takeaways**: names the fastest model cohort by pooled
   `job_inference_security_review` succeeded turn `p50`, computes `relative_turn_speed_vs_fastest`
   for every other cohort, and summarizes each model's core inference role `p50` range per turn,
   configured `review_teams` pool concurrency, timeout rate, and cyber-filter rejections.
2. **Side-by-side model speed, throttling and reliability summary**: compares `Inf Turn p50`,
   `Inf Turn p95`, `Role p50 Range / Turn`, `Speed vs Fastest`, `Timeout Rate`, `Cyber Filter`,
   `Mean Inf Wall`, `Mean Run Wall`, and `Mean Tokens` across `(provider, model, reasoning)` groups.
3. **Per-role call latency breakdown by model**: separates succeeded-call `p50` and `p95` from
   `all_calls` `p50` and maximum timeout ceilings across `lead_triager`, `hunt_planner`,
   `hypothesis_hunter`, `red_team_analyst`, `blue_team_refuter`, `independent_verifier`,
   `adjudication_judge`, OWASP `control_assessor` / `independent_reviewer`,
   `job_dependency_intelligence`, `job_poc_generation`, and `job_remediation_planning`. When any
   core inference role has succeeded calls, `inference_role_p50_range_ms` uses succeeded role `p50`
   values so a zero-succeeded timeout ceiling is not conflated with normal turn speed.
4. **Per-run concurrency, budgets and wall-time decomposition**: records each run's profile,
   `review_teams`, `max_input_tokens` / `timeout_seconds`, call outcomes (`OK / TO / Fail`),
   cyber-filter count, `Inf Turn p50`, `Role p50 Range`, `Inf Wall`, `OWASP Wall`, and `Run Wall`.
5. **Model-vs-model security efficacy and ground-truth recall**: aggregates published runs per model
   cohort (`confirmed_mean`, `ship_blockers_mean`, `sast_only_mean`, `hunter_only_mean`, within-model
   relocated-fingerprint Jaccard stability (`within_model_controlled_jaccard`) when `>= 2` comparable runs exist, `mean_tokens_per_confirmed_finding`,
   and known-smoke keyed means for `code_tp_recall`, `sast_only_code_recall`,
   `hunter_only_code_recall`, `vendored_cve_recall`, `planted_fp_trap_rejection_rate`, and
   `precision`). In-progress preview runs (`stage = "in_progress_preview"`) contribute telemetry and
   speed columns while keeping unpublished efficacy cells `n/a`.
6. **Named gaps and provenance**: surfaces missing run directories, missing telemetry summaries,
   unkeyed smoke history, or PDF renderer gaps without treating unavailable inputs as zero.

## Outputs

| Location | Artifact |
| --- | --- |
| `runs/<run-id>/data/efficacy/model-comparison-report.{json,md,tex,pdf}` | Run-scoped copy produced during `efficacy` finalization |
| `runs/<run-id>/data/efficacy/model-comparison-report.receipt.json` | `appsec-review/model-comparison-receipt/1` binding JSON, TeX, PDF SHA-256s, template hashes, and `tool-report-latex` execution metadata |
| `runs/metadata/finding-history/<target-id>/model-telemetry/<run-id>.json` | Archived per-run `appsec-review/run-model-telemetry/1` record |
| `runs/metadata/finding-history/<target-id>/latest-model-comparison.{json,md}` | Target-level rolling latest model comparison |

## Interpretation boundaries

- **Turn speed vs worker-pool concurrency:** Per-turn latency (`Inf Turn p50`, `Role p50 Range`)
  measures single-call provider responsiveness, whereas `Inf Wall` and `Run Wall` also depend on
  worker-pool concurrency (`review_teams`, `hunting_agents`) and per-call timeout/token budgets.
  Always read wall-time shifts alongside `review_teams` (for example `review_teams = 3` vs `7`).
- **Within-model vs cross-model stability:** Within-model exact Jaccard requires matching target,
  source revision, configuration, guidance, and model identities (`observability.findings.stability`).
  Cross-model runs intentionally vary model/profile identity and are never pooled into controlled
  repeat-trial variance.
- **Blindness:** Like `smoke-effectiveness` and `smoke-scorecard`, keyed ground-truth columns are
  populated only on operator/host evaluation when the external smoke guide is present; review
  workers never read answer keys or longitudinal comparison reports.
