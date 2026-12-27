---
title: "Smoke scorecard: funnel stages, axes, radar PDF and trend"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Smoke scorecard

Previously recorded page-specific revision: `d31da01bf3a9e8d62bbe8d5e66e62d6b09ad43f4`; the
frontmatter watermark follows the repository-wide docs-sync record, not this individual revision.

`scripts/smoke-score.py` scores one completed smoke run against the smoke answer key
([test targets, "Scoring a smoke run"](test-targets.md#scoring-a-smoke-run-t-5019)). This document
describes the scorecard built on that score: the loss-funnel stage of every planted item, the per-axis
metrics, the radar chart and PDF, and the run-to-run trend. The code is
`appsec_review.reporting.smoke_score` (stages, axes, per-axis metrics) and
`appsec_review.reporting.smoke_scorecard` (document, LaTeX and PDF, receipt, trend).

```bash
.venv/bin/python scripts/smoke-score.py --run runs/<run-id> --answer-key ~/smoke-work/cpp/answer-key.json
.venv/bin/python scripts/smoke-score.py --run runs/<run-id> --answer-key ~/smoke-work/cpp/answer-key.json --no-pdf
.venv/bin/python scripts/smoke-score.py --run runs/<run-id> --answer-key ~/smoke-work/cpp/answer-key.json --compare <other-run-id>
.venv/bin/python -m appsec_review.reporting efficacy --run <run-id> --config appsec-review.toml
```

In normal mode with the key, the scorecard renders by default (`--pdf`); `--no-pdf` keeps the score only. `--compare`
names another scored run (a run id beside this run, or a run directory) and prints the per-axis recall and
precision deltas from that run to this one, read from both `smoke-score.json` files; nothing else.
For an external, read-only audit instead, see [Decision quality](#decision-quality).

## What it reads and what it writes

The scorecard is an operator-side consumer of the answer key. It reads only the run's published records
(the same set the score reads: accepted index shards, job handoffs, the review package assembly and
manifest admission rows, the claim projection, finding packages, the gate and report documents) and the
key the user names on the command line. It writes only under `runs/<run-id>/data/verification/`:

| File | Content |
| --- | --- |
| `smoke-score.json`, `smoke-score.txt` | the score document (`appsec-review/smoke-score/1`, closed schema `docs/schemas/smoke-score.schema.json`) and its one-screen summary; the per-item `stage`, `stage_evidence`, `axis`, `axis_basis`, `real_severity`, the lead rows' `reported_severity` and `effective_severity`, the finding rows' `technical_severity`, `keyed.by_axis` and `keyed.funnel` live here |
| `smoke-scorecard.tex` | the scorecard document rendered to LaTeX with the report template (`containers/report/latex/template`) |
| `smoke-scorecard.pdf` | the PDF, when the pinned `tool-report-latex` image rendered it (offline, read-only template and input, non-root, `SOURCE_DATE_EPOCH=0`) |
| `smoke-scorecard.log`, `smoke-scorecard.pdfinfo.txt` | the renderer's log and `pdfinfo` output, when it left them |
| `smoke-scorecard-receipt.json` | `appsec-review/smoke-scorecard-receipt/1`: status `rendered`, `render_failed` or `latex_only`; SHA-256 of the score, the `.tex` and the `.pdf`; the template file hashes; the tool identity (image tag, version, manifest hash) and the execution record (exit code, image id); page count and overfull-box count; named gaps |
| `smoke-effectiveness.json`, `smoke-effectiveness.md`, `smoke-effectiveness.tex`, `smoke-effectiveness.pdf` | Known-smoke effectiveness matrix (`reporting/smoke_effectiveness.py`) comparing found `path:line` issues against planted positive (`TP-C`/`TP-D`), fixed-in-history (`FX-C`/`FX-D`), and false-positive decoy (`FP`) items plus SAST-lead (`finding_lead`) versus Hunter-only (`hunt`) attribution (`unkeyed` inside blind Dagster containers; `keyed` when run on the host beside `../appsec-review-smoke-guide`) |
| `../efficacy/run-over-run-report.{json,md,tex,pdf,receipt.json}` | Target-grouped longitudinal efficacy report (`reporting/run_over_run_report.py`) written alongside `data/verification/` under `runs/<run-id>/data/efficacy/` and `runs/metadata/finding-history/<target_id>/` |
| `../efficacy/model-comparison-report.{json,md,tex,pdf,receipt.json}` | Target-grouped model-vs-model telemetry, per-role turn speed, `review_teams` concurrency, timeout/cyber-filter, and efficacy comparison report ([`model-comparison-report.md`](model-comparison-report.md), `reporting/model_comparison_report.py`) written under `runs/<run-id>/data/efficacy/` and `runs/metadata/finding-history/<target_id>/` |

A rendering problem (image absent or unpinned, no container runtime, no signing policy on the host, a
timeout, an invalid PDF) is a named gap in the receipt (`smoke_scorecard_renderer_unavailable`,
`smoke_scorecard_render_failed`, `smoke_scorecard_render_timeout`, `smoke_scorecard_pdf_invalid`,
`smoke_scorecard_tex_too_large`), never a failure of the scoring: the score and the `.tex` stand. A
re-render removes the previous `.pdf`, log and receipt first, so an older PDF never sits beside a newer
`.tex`. The staging directory for the container run lives under `data/verification/` and is removed.

**How a claim is matched to an item.** A claim is on a code item only when the claim's *primary site*
falls inside the item's span (or the function range the key names when it gives no span). The primary
site is the location of the claim's evidence relations with predicate `affected_construct` (the sink or
affected construct; whole-file entities never count); when the claim has none, the dossier `sources` rows
whose entity carries that predicate in the dossier's evidence; and finally a `path:line[-line]` locator in
the finding title. Citations with any other predicate (`attacker_input_control` entry points,
`source_to_sink_reachability`, guards, impact) are context and never a match, so a command-injection claim
whose entry point is cited at `serve_once` does not land on the item that owns `serve_once`'s lines. A
lead matches by its own location only. The claim row's `site_source` says which rule applied
(`relations`, `dossier`, `title`, `none`; `dependency` for dependency items, which match by advisory
lead, component row or the finding-lead package that carries the lead). The matching `citing_lines` are
the primary sites inside the span.

**The key is never read by a review job.** No review worker, prompt, runtime skill or guidance bundle
receives it. The standalone host scorer and isolated post-run scorer read the completed run, not
the other way round. The key stays in the operator guide (never under `targets/` or in the repository).
The unit tests (`tests/unit/reporting/test_smoke_scorecard.py`,
`tests/unit/reporting/test_smoke_score.py`) use synthetic keys and synthetic score rows only.

## Decision quality

`--decision-quality DIR` selects a separate offline export. Use it **after** final publication,
on the operator host. It needs a versioned key, an exact single-repository history binding and
snapshot, the project-build dispatch, accepted review scope, ledger head receipt, claim projection
and final report `/4`. These must be sealed publications of completed default instances. A missing
or mismatched required publication stops the export. An unfinished run is not a cohort of model
misses. The legacy scoring command remains available for older layouts.

```bash
.venv/bin/python scripts/smoke-score.py --run runs/<run-id> --answer-key /private/answer-key.json \
  --decision-quality /private/measurements/unlabelled
.venv/bin/python scripts/smoke-score.py --run runs/<run-id> --answer-key /private/answer-key.json \
  --decision-quality /private/measurements/audited --decision-labels /private/labels.json
```

Choose a **new directory outside the run** for each invocation. The only outputs are
`decision-quality.json` (`appsec-review/decision-quality/1`) and its Markdown summary.
No normal smoke score, PDF, historical report, job artifact or prompt changes. `--compare`
and `--pdf` are incompatible with this mode. Keep the key, labels and exports in operator-only
storage, never in review inputs. No model, second review or job is launched.

1. Export without labels. Mechanical counts use the existing primary-site and dependency joins,
   skipping the legacy lane diagnostics and working ledger shards.
   Each item goes to the first applicable column: published match, verification backlog only,
   another claim, no match. They are **not** a count of grounded decisions. Unlabelled items
   get no positive, negative or abstention credit.
2. Have the independent scorer inspect frozen records. Copy the exact `binding` object from the
   JSON into an object with exactly three fields: `schema` = `appsec-review/decision-labels/1`,
   `binding` and `labels` = an array of [independent grade rows](decision-grades.md). Do not
   use the mechanical column as the answer. `reference` identifies an external audit record;
   the exporter does not fetch or verify that record. A retrospective audit is not a blind trial.
3. Export with the labels to another new directory. The binding includes the run, review attempt,
   repository, revision, target snapshot, accepted manifest and scope, build dispatch, ledger head,
   claim projection, review configuration, final report, key version and digest, scorer schema and
   grading policy. Dispatch, scope and report use canonical JSON (including LF); the projection
   uses the exact bytes pinned by the ledger receipt. The key uses compact JSON without LF.
   `labels_sha256` covers the supplied file bytes. A binding mismatch rejects the whole label set.
   A dispatch fingerprint identifies the recorded build selection, not proof that a build succeeded
   or that a reviewer received its results. The review configuration hash is not the full run hash.

`decisions.items` keeps the mechanical bucket alongside the independent grade. It links the
selected claim's terminal state and original proposal lane to its package, adjudication,
verification, missing predicates and withholding reasons, if recorded. The lead, hunt and
shared columns refer only to explicit submissions for the operator-linked claim.
`unknown` means origin records are insufficient; `no_link`
means no claim was linked. Neither file association nor the claim's final package proves an
assignment. `hunt_scope` reports recorded unit coverage and scanner blinding independently
of these item counts. Each unit counts once even when it has multiple gap reasons. Without
the sealed accounting publication, `artifact_present` is false and counts are unknown; no
assignment is inferred from package metadata. Scope is not a second set of planted positives.
The separate independent review club is not merged into hunt credit.

`publication_coverage` counts unique published claims linked by the auditor and lists the
unlinked IDs. Several questions can refer to the same claim. Unlinked findings are ungraded:
zero unsupported positives on keyed items does **not** establish zero false positives overall.

`requests` reports [team obligations](job_inference_security_review.md#reading-request-outcomes) separately from
item counts. Inspect `reader_gaps` before interpreting a missing match. `review_resources`
counts observed dispatches for the accepted inference attempt, including failures. Undispatched
calls and replays are counted separately and cost no reported tokens. Wall seconds come from
the attempt status, not a sum of overlapping calls. Known provider input and output tokens are
a lower bound when usage is partial. No known count means `null`. Tokens per correct disposition
divide the measured attempt total by grounded positive, grounded negative and justified abstention
labels together, **not** a per-claim cost. The ratio is unknown for partial labels, missing usage,
receipt sequence gaps, no measured calls or a zero denominator. Even continuous sequences cannot
rule out a completely absent execution or a missing tail. These are not prices.

### Paired decision comparison

Use **two completed runs** and two [version 2 label files](decision-grades.md). First export
each unlabelled arm separately and copy its own binding. To record decision boundaries without
a comparison, use `pairing: null`. `traces` in the result reconciles every keyed item once per
class. An unknown step before a documented negative leaves the initial loss unlocated. A
documented negative is not necessarily an error. Read the opportunity and publication judgments
alongside the outcome. The older mechanical loss funnel below is a different measure.

For a paired study, use the following `pairing` shape in each label file. Replace every
placeholder with the lowercase SHA-256 of the corresponding **frozen operator record bytes**.
Use `candidate` instead of `baseline` in the second file. Cluster keys are the complete set of
item IDs, including ungraded items. Assign the same cluster to every item sharing an opening
and answer or a linked claim in either arm. Use a stable ID for singleton responses too.
Cluster IDs start with an ASCII letter or digit and continue with ASCII letters, digits,
`_`, `.` or `-`. They are compared in full within the 64 MiB per-label-file read bound.

```json
{
  "arm": "baseline",
  "protocol_sha256": "<predeclared comparison and change under study>",
  "questions_sha256": "<ordered question set>",
  "model_sha256": "<model and reasoning settings per role>",
  "permitted_evidence_sha256": "<evidence inventory and grants>",
  "read_budget_sha256": "<read, turn and time limits>",
  "held_out": true,
  "independent": true,
  "clusters": {"A": "response-1", "B": "response-1", "C": "response-2"}
}
```

`independent` attests to independent assessment, review and grading; `held_out` means the
questions were reserved before tuning. Use this mode only when those statements are true.
Do not reconstruct a held-out study from a retrospective audit. If study records or grouping
are unknown, use separate single-run exports. Neither mode executes an experiment.

```sh
.venv/bin/python scripts/smoke-score.py \
  --run runs/<candidate> --answer-key /private/answer-key.json \
  --decision-labels /private/candidate.json \
  --decision-baseline runs/<baseline> --baseline-labels /private/baseline.json \
  --decision-quality /private/measurements/paired
```

The reader rebuilds both summaries from accepted publications. It rejects the same run twice,
different repository, revision, target snapshot, **entire canonical build dispatch**, key,
policy, scorer, population, controls or cluster assignment. Even a run-specific difference
in dispatch metadata prevents pairing; use separate exports rather than editing a binding.
If all observed provider dispatches have served identities and no sequence gap, the reader
also compares the distinct provider/model sets, not their names in a prompt. A disagreement
rejects the pair. Missing identity coverage is **unknown**. A matching set does not establish
identical routing by role, and matching control hashes do not validate the attestations.
Check the frozen review configuration hashes and stage receipts before interpreting changes.

The top level describes the candidate. `comparison` contains both outcomes and audit links
per item, the baseline's binding and label hash, and counts by class and cluster. A **gain**
enters the correct-disposition set and a **loss** leaves it. A grounded positive turning into
a justified abstention is `changed_correct`, **not** a detection gain. `changed_other` keeps
changes among the remaining graded outcomes visible. An omitted grade in either arm is
`unpaired`; `missing_final` is an explicit grade and stays in the paired denominator. Read
the counts for unsupported findings, unsupported clearances and missing finals separately.
`entered` and `left` count paired items moving into and out of each outcome, even when the
two totals are identical. Entering an unsupported outcome is adverse, not a gain.
The comparison is descriptive: no significance test, equal-cost assumption or automatic winner.
Inspect each arm's unlinked publications, reader gaps, requests and scope. Resource changes
are candidate minus baseline over **whole accepted attempts**, not just the paired questions.
Unavailable totals and missing or reversed wall-time intervals stay unknown rather than
looking like savings.

## The loss funnel

Every planted item gets exactly one `stage`: the furthest point it reached in the review before it was
lost, or where it arrived. The stage is decided from the item's own scored record (its leads and their
admission, the packages that carried it, the claims raised on it and their states, the finding packages
and their gate bucket, whether a matching finding reached the report, and for dependencies the
inventory component rows, and for `answer_rejected` the red cells the lane ledgers record on its packages, carried
on each package row as `red_cells`), so the same record always yields the same stage; `stage_evidence` is the one
line that justifies it. `outcome` and `observed_disposition` are unchanged and sit beside it.

| Stage | Items | Meaning | Owner (where a loss at this stage points) |
| --- | --- | --- | --- |
| `not_observed` | code true positives | no scanner lead at the planted site, not in a hunt unit, no claim | scanners |
| `not_admitted` | positives with leads | leads exist, none admitted; the evidence lists the exclusion reasons and the reported and effective severities of the leads | admission policy (lead-severity triage, dispositions) |
| `no_claim` | positives | admitted or hunted (in a hunt unit or a lead package), no claim proposed; the red cells on its packages succeeded and declined, or ended on a budget, authority or worker gap | analysts (red / hunters) |
| `answer_rejected` | positives | admitted or hunted, no claim, and every red cell (`red_team_analyst`, `hypothesis_hunter`) on the item's packages ended `invalid` with a `schema_error` gap in the lane ledger's `cell_terminal` records: the analysis was lost to the answer-shape contract, not declined | answer shape contract (compact schema, salvage, role prompts) |
| `set_aside` | positives | an issue at the planted site was found and rated, and the [issue gate](../architecture/filtered-issue-stream.md) left it out of vetting; the evidence names the label and the severity, and the weakness type if that is usually critical | vetting settings and the reachability step |
| `out_of_scope` | positives with claims | every claim decided `out_of_scope` (or `duplicate`, `coverage_gap`) | scope rule |
| `refuted` | positives with claims | a claim `contradicted`, `not_reachable` or `not_exploitable_in_observed_configuration`, none pending | verifier and judge (blue) |
| `unverified` | positives with claims | a claim `supported`, `insufficient_evidence` or `proposed`, or a finding package in `verification_backlog` or `withheld`: decision pending or not independently confirmed | verifier and judge |
| `confirmed` | code true positives | a finding package `confirmed` in bucket `publishable`, or a matching finding in the report | judge |
| `not_identified` | dependency true positives | no `dependency_package` row names the package and no advisory lead | inventory (syft, cve-bin-tool) |
| `no_version` | dependency true positives | component rows exist but carry no version, and no advisory lead | inventory |
| `no_advisory` | dependency true positives | a versioned component row exists, no lead names the advisory (OSV or CVE id) | advisory matching (grype, osv-scanner) |
| `reported` | dependency true positives | the dependency finding is confirmed and publishable or in the report | gate and report |
| `correctly_passed` | fixed and false-positive items | no matching finding reached the report (the evidence names the refuting claim states, or that there was no lead and no claim) | whole pipeline |
| `false_report` | fixed and false-positive items | a matching finding reached the report | whole pipeline |

A dependency item whose advisory lead exists but was not admitted, not claimed or not decided takes the
shared middle stages (`not_admitted`, `no_claim`, `answer_rejected`, `set_aside`, `out_of_scope`, `refuted`, `unverified`)
like a code item. Items at `no_claim` or later were looked at by the review (admitted or hunted); that set is the
*coverage* of the radar chart. An item at `set_aside` is in it only if a lead package, a hunt or a claim existed for it.
One that was only rated was not examined, so it doesn't raise the coverage.

`set_aside` and `kept_for_type` on an item list the issues that the gate left out there, and those that went on only
because their weakness type is usually critical. In the second case `stage_evidence` says so. The scorecard names both
numbers under the table of items.

## Axes and per-axis metrics

Each item is counted on one axis. The axis is the key's `axis` field when it names a member of the
vocabulary; otherwise it is derived from the item's `cwe` through `SECURITY_PREDICATE_CWE_ROLLUP`
(`appsec_review.review.models`) and the executive report's dimension map
(`appsec_review.reporting.dimensions.DIMENSION_OF_PREDICATE`), with CWE-134 kept on `format_string`
because the roll-up folds format strings into memory corruption; a dependency item without a CWE is
`supply_chain`; anything else is `unassigned` and counted in no spoke. `axis_basis` records which rule
applied (`key`, `cwe`, `cwe_rollup`, `class`, `none`).

| Axis | Key | Axis | Key |
| --- | --- | --- | --- |
| `memory_safety` | MEM | `access_control` | ACC |
| `numeric_handling` | NUM | `secrets_crypto` | SEC |
| `control_injection` | INJ | `resource_exhaustion` | RES |
| `format_string` | FMT | `dead_code` | DEAD |
| `concurrency` | CONC | `supply_chain` | SUP |
| `parsing_data` | PARS | | |

Per axis, `keyed.by_axis` gives: `planted` (true positives), `confirmed` (stage `confirmed` or
`reported`), `recall` = confirmed / planted; `covered` and `coverage` = items the review looked at
([as above](#the-loss-funnel)) / planted; `negatives` (fixed and false-positive items),
`correctly_passed`, `false_reports`, and `precision` = confirmed / (confirmed + false_reports); `stages` (count per funnel stage over every item of
the axis); `low_confidence` (fewer than 3 planted true positives: one item decides the whole recall); and
`severity`. Rates are `null` when their denominator is zero. `keyed.funnel` is the stage count over every
item.

**Severity handling** is keyed only when the key carries `real_severity` (`critical`, `high`, `medium`,
`low`). For each such item the axis row compares the planted severity with the most severe
`effective_severity` of the leads the review admitted (all leads at the site when none was admitted,
`admitted_basis` says which) and with the technical severity published with the finding packages
(`ship_block.inputs.technical_severity.rating`); `planted_high_admitted_below` is set when a planted
critical or high item was admitted on a lower effective severity. Without `real_severity` the row says
`keyed: false` and the PDF says "Severity handling: not keyed"; the lead rows still record each lead's
reported and effective severity.

## The radar chart

The scorecard PDF reuses the executive report's `RadarChart` block. Axes are the key's axes that carry
items, in vocabulary order, padded from the fixed list to at least three (a padded axis is drawn at zero
and marked "not keyed" in the key); twelve at most. Three series:

| Series | Line | Value per axis |
| --- | --- | --- |
| Recall | solid | confirmed / planted true positives |
| Precision | dashed | confirmed / (confirmed + false reports) |
| Coverage | dotted | items at stage `no_claim` or later / planted true positives |

Undefined JSON rates remain `null`, but this keyed diagnostic renderer maps them to a `0.0`
vertex and displays the raw fraction (for example `0/0`). That is not measured zero and differs
from the primary executive radar, which omits unknown vertices and breaks the polygon.

The key table below the chart shows the raw fraction per spoke; the legend explains each series and lists
each axis with its planted, confirmed, covered, negative and false-report counts, and marks an axis with
fewer than 3 planted items *low confidence*. Then follow the per-axis funnel table, the per-item table
(id, axis, class, expected disposition, stage, outcome, evidence), the severity-handling table, "What
this does not say" (the corpus size per axis, the low-confidence rule, what precision does and does not
count, that the key is never read by a job) and the provenance box (score document, key SHA-256,
language, tag, version, planted and chain counts).

## The key's v1.1.0 fields

The answer key keeps its schema id `appsec-review/smoke-answer-key/1`. Version 1.1.0 adds per planted
item `axis` (one of the axis ids above) and `real_severity`, and a top-level `chains` list; `version`
names the key version. The scorer accepts both: without `axis` it derives the axis from the CWE, without
`real_severity` the severity comparison is "not keyed", and `answer_key.version` / `answer_key.chains`
(the count) are recorded in the score. Chains are recorded, not yet scored.

## What the scorecard does not say

It measures the run's published records against the planted items of one small corpus: a loss is a loss
of the run on a planted item, never a statement about the target, and a high score is not a clearance of
anything. Scorecard headline/per-axis precision counts only planted negatives that were reported;
findings the run reported outside
the planted items are counted in `smoke-score.json` as unmatched and are neither right nor wrong here. An
axis with fewer than 3 planted items is low-confidence.

The separate `smoke-score.json` `keyed.metrics.precision` uses matching true-positive reported
claim IDs divided by **all** reported claim IDs; unmatched findings remain in that denominator.
It is not interchangeable with the scorecard's planted-item precision.

## Separated team grading, multi-origin attribution, and marginal comparison

Offline accounting bounds in `reporting/smoke_score.py` and `docs/schemas/smoke-score.schema.json`
allow up to `100,000` matched item rows (`leads`, `dependency_rows`, `components`), `4,096`
`citing_lines`, and `10,000` structural-check `offenders` so high-volume SAST runs never truncate
matched observations before grading. Live hunt caps are unaffected.

Each matched claim row in `keyed.items[*].claims` preserves sorted `origin_lanes` and
`proposal_packages` (falling back to `[lane]` and `[package_id]` on pre-Plan-2 runs). Per-lane
discovery and attribution in `smoke_score.py`, `smoke_scorecard.py`, and `smoke_effectiveness.py`
credit **every** lane in `origin_lanes` (`unique_to_hunt`, `overlap_with_lead`, `unique_to_lead`,
`both_lanes`) while overall claim precision and recall stay deduplicated by `claim_id`.

When keyed scoring runs, `keyed.team_grades` scores the separated review responsibilities and cohorts.
The scorer follows the accepted review's `publication.publish_handoff.artifact`, then each
accounting record's `path` and `sha256`. A changed record is an error, not a missing or zero
grade. A same-named file elsewhere in the attempt does not replace a published record.

- **`sast_triage`**: reads `sast_alert_accounting` from the final publication, not the provisional
  accounting written during package assembly. It reports
  `artifact_present`, `eligible_alerts_total`, `accounted_alerts_total`, `unaccounted_alerts_total`,
  `accounting_complete` and `by_disposition`, and computes planted SAST lead retention
  (`true_defect_retention_rate`) and negative-lead filtering (`false_lead_filtering_rate`).
- **`independent_review`**: reads the published `hunt_scope_accounting` reference
  (`cohort`, `scanner_blind`, `leaked_scanner_fields`, unit counts) and computes `scoped_recall`
  over positive code items in assigned hunt scope alongside `unique_to_hunt`, `overlap_with_lead`,
  and `unique_to_lead`.
- **`blue_adjudication`**: grades distinct exposed `claim_id`s mapped to planted items from
  the `blue_adjudication_summary` reference when published, or directly from
  `projection.json` relations, Blue cells, and `adjudications.json` via `classify_blue_claim`.
  Negative controls with zero proposed claims (`negative_items_without_claims`) are **never**
  counted as Blue refutations, passive non-Blue non-reports (`insufficient_evidence` without an
  explicit Blue challenge) are separated from `explicit_false_claim_challenges` and
  `decisive_false_claim_refutations`, and any zero-exposure denominator yields `null` with an
  explicit `*_reason` (`zero_false_claims_exposed`, `zero_true_claims_exposed`), never `1.0` or
  `0.0`. Pre-Plan-2 archived runs without the optional accounting files remain valid without false
  reader gaps.
- **`independent_review_club`**: reads `appsec-review/independent-club-accounting/1`
  (`cohort = "independent_review_club"`, `sast_blind`, `leaked_sast_fields`, board, sealing,
  Embedded Blue, and autonomous follow-up counts) and `appsec-review/independent-club-board/1`
  from the accepted `job_independent_review_club` handoff
  ([`independent-review-club.md`](independent-review-club.md)). It verifies `sast_blind == true`
  with empty `leaked_sast_fields`, computes `scoped_recall` over planted positive code items in
  `areas_claimed` alongside whole-corpus recall, tracks `unique_to_independent_club` and overlap
  with `lead` and `hunt` after downstream blind verification in `job_inference_security_review`,
  and keeps zero-exposure denominators `null` while overall claim recall and precision remain
  deduplicated by `claim_id`.

`smoke_score.compare_smoke_scores(baseline, candidate, ...)` deterministically compares two keyed
`smoke-score/1` documents sharing an answer key and reports `unique_true_defects_candidate_only`,
`unique_true_defects_baseline_only`, `overlapping_true_defects`, `net_additional_true_defects`,
`false_reports_prevented`, `false_reports_added`, `unresolved_challenges_delta`, and optional
telemetry deltas (`per_additional_true_finding`, or `null` with `zero_additional_true_defects`).

## End-of-run benchmark plates

The efficacy finalizer adds a separate **operator benchmark**, without changing review jobs, their
inputs, or the executive report. The host measurement stage (`reporting/smoke_benchmark.py`) runs
after archive/telemetry publication. The publication stage (`reporting/benchmark_publication.py`)
generates the PNGs from that measurement and typesets them. Neither stage opens the target or sends
the answer key, measurements, or historical outcomes to a model.

**Admission is stricter than legacy auto-scoring.** It requires an accepted final gate and an
accepted, hash-pinned, exact single-root source-history binding with a GitHub owner/repository
and full Git revision. Exactly one key in the operator's configured `smoke_guide_dir` must match
both. A similar target name, same basename under another owner, commit prefix, duplicate keys,
unbound `binding.json`, or live target checkout is not sufficient. This works for C++ and other
smoke repositories meeting the same conditions. An ordinary or unprovable target gets no benchmark.

With `[reporting.efficacy_report] enabled = true` and `auto_smoke_score = true`, the **last Python
reporting job** is invoked by normal direct and Dagster completion, after final telemetry and the
existing efficacy archives. The source, gate and final report must all be among that completion's
accepted handoffs at their exact digests. A partial graph cannot trigger it by finding old files.

On Compose start/reload the host projects just `(repository, full revision, key digest)` eligibility
from the configured guide in `appsec-review.toml`. Changing keys requires refreshing that projection
at the next authorized deployment. **No shared service mounts the guide.** For a matching run,
the code location invokes a short-lived Python scorer using its own host-verified image ID and
configured signed-module policy. Only the scorer gets the read-only external guide, published runs,
schemas and runtime source/signature mounts; it gets no network, Docker socket, target mount,
provider credentials or writable evidence. The review stays unkeyed. The scorer returns an aggregate
measurement through temporary run-owned storage; only then does the finalizer compile the charts and
PDF. No polling, watcher or additional long-running service is involved. Direct host completion uses
the same job without the container hop when the guide is local.

Successful duplicate deliveries reuse the verified receipt and files for the same accepted inputs
and PDF mode. A renderer failure leaves a failure receipt; retry only this report from the owning
host without restarting the review or rebuilding unrelated reports:

```bash
.venv/bin/python -m appsec_review.reporting benchmark --run EXACT_APP_ID --config appsec-review.toml --format pdf
```

`--format tex` keeps the measurement, charts, template output and receipt without invoking LaTeX.
The host environment needs the repository's pinned Pillow dependency; deployed application images
install it through the Dagster requirements lock. PDF needs the already pinned `tool-report-latex`
image matching the final-report job's tag and image ID in the run's frozen configuration, and the
owning host's executor/signing policy. The scorer needs read access as the deployment's non-root
UID to the guide and accepted run data. In Compose, history must be under the `runs` bind.

Outputs are under `runs/<run-id>/data/efficacy/smoke-benchmark/` (`efficacy --out DIR` also exports to
`DIR/smoke-benchmark/`). `benchmark.json` contains the chronological measurements, per-run source
paths and SHA-256s, run/revision/key identities, eligibility, event key and named gaps. It uses
the most recent 24 published snapshots through the specified run, in archive run-ID order;
any omitted earlier rows are counted. The scorer does **not** substitute today's key for a missing
historical score. The four regenerated PNGs per sheet of up to eight runs are:

| Plate | Measurement |
| --- | --- |
| `run-efficacy-N.png` | Distinct explicitly confirmed critical/high findings; distinct confirmed claims explicitly marked `artifact_generated` by the accepted PoC job (not evidence of successful execution); the five dispositions of admitted scanner leads, including supported and unresolved. |
| `model-comparison-N.png` | Per run and model: code recall, matched positives / (matched positives + planted false alarms), false alarms / all planted negatives, refuted claims / all claims. The prior-run eligibility column and pair counts use frozen stability comparison fields, not independent trials. |
| `actual-vs-key-N.png` | Code positives and vulnerable dependencies reported / planted; false-positive traps and already-fixed controls falsely reported / planted, separately. Lines stop at gaps and changes of revision, key or model. |
| `team-scorecard-N.png` | Hunt/lead: distinct cases proposed / all code cases, and traps proposed / all planted traps, before adjudication; duplicate origins count once per originating lane. Hunt is not assumed to be scanner-blind. Blue: distinct exposed unambiguous trap claims explicitly challenged vs finally refuted using counted blue contradictions on required predicates; the same refutation test on exposed true code claims measures erroneous refutations. |

`Gap` is missing or unusable evidence, `No cases` is a measured zero denominator, and `0/N`
is a measured zero with opportunities. `benchmark.tex` embeds **these generated images**;
`benchmark.receipt.json` binds the measurement and image hashes, template, TeX, optional PDF and
renderer identity, execution status and gaps. No-PDF and failed renders do not reuse an old PDF.
The other efficacy/verification outputs stay in place.

**Event markers.** The trend marks the first affected run, not the midpoint between runs. Adjacent
recorded revisions, key digests, `lanes.hunt_max_units` and `teams.review_teams` supply automatic
events. A gap does not establish a transition. A shift in findings alone never creates a marker.
For a process change not represented by those fields, an operator may place `benchmark-events.json`
in the trusted guide, with a guide-relative source document (at most 1 MiB) and its actual SHA-256:

```json
{"schema":"appsec-review/benchmark-events/1","events":[
  {"repository":"OWNER/REPOSITORY","first_run_id":"EXACT_APP_ID","label":"Process change: second review",
   "source_ref":"decisions/second-review.txt","source_sha256":"REPLACE_WITH_64_HEX_DIGEST"}
]}
```

Only entries for the exact repository and displayed, verified runs are admitted; unresolvable
sources leave a named gap. Event IDs on the trend resolve to the PDF event key and full source
digests in `benchmark.json`. Markers document changes; they do not prove causation.
