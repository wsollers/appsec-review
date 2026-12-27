---
title: "Risk exceptions (known, accepted, not reported until they expire)"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_detailed_finding_report", "job_final_report_publication", "job_inference_security_review"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Risk exceptions (known, accepted, not reported until they expire)

A risk exception records that somebody accepted a known result and will not fix it for now. Until it
expires, the review spends no model time on that result and the reports do not list it. When it
expires, the result comes back by itself.

1. **Identify.** A review reports the finding as usual.
2. **Record.** Once the risk is accepted, add an entry with a reason, an approver and an expiry date.
3. **Hidden until expiry.** Later runs leave the finding out of the reports and carry one line instead:
   `1 finding is covered by 1 active exception and not listed here; see risk-exceptions.json.`
4. **Returns.** After the expiry date the finding is reviewed and reported again, marked
   `[exception EX-0001 expired on 2026-06-30]`.

An exception never says that a result is safe or wrong. Nothing is deleted: every hidden result is listed
in `risk-exceptions.json` with the entry that hides it.

## The list

The list belongs to the host and is never committed. Put it in `data/local-exclusions.toml`, which Git
ignores, or in the file that `APPSEC_REVIEW_EXCLUSIONS_FILE` names. A `[risk_exceptions]` table in
`appsec-review.toml` is refused.

```toml
[[risk_exceptions.entries]]
id = "EX-0001"
product = "example-product"
reason = "Control Flow Guard stays off in the renderer; the cost per frame was measured."
approved_by = "Example Approver"
recorded_on = "2026-01-15"
expires_on = "2026-06-30"
rules = ["BA2008"]
paths = ["example-renderer*.dll"]
reference = "TICKET-123"
```

| Key | Meaning |
| --- | --- |
| `id`, `reason`, `approved_by` | Required. `id` is unique in the list. |
| `product` | Required. The entry applies to runs of this `product`, and to runs that name none. |
| `recorded_on` | Required, `YYYY-MM-DD`. Information only; it does not delay the entry. |
| `expires_on` | Required, `YYYY-MM-DD`. The last day on which the entry is active. |
| `rules` | Scanner rule ids or canonical rule keys. |
| `scanners` | Scanner names. |
| `cwes` | For example `CWE-693`. |
| `paths` | Globs over source paths or built files. A pattern without `/` matches the file name in any directory. No negation and no spaces; write `?` for a space. |
| `fingerprints` | Exact finding fingerprints, as used by [finding metrics](finding-metrics.md). |
| `reference` | Optional ticket or document. |

Within one key any value may match; every key that is given must match. An entry needs `rules`,
`fingerprints` or `paths`, and a path pattern that matches everything does not count. Unknown keys, bad
dates and duplicate ids are refused when the configuration loads.

An entry hides a result only when it covers all of it:

- A finding with two locations stays in the report when the entry covers only one of them.
- A result merged from two rules stays when the entry names only one.
- A new binary or path that no pattern matches is reported normally.
- A finding that came from a model rather than a scanner has no rule id. Match it by `cwes` with `paths`,
  or by `fingerprints`.
- A fingerprint exists only once a finding is reported, so an entry with `fingerprints` hides the finding
  from the reports but does not save model time.

Hidden results stay in the evidence and the indices. For example, a missing binary mitigation can still
raise the severity of a memory error in the same file.

## The date that decides expiry

Expiry is decided on the run's creation date (`created_at` in `run.json`), not on today's date, so a
rerun gives the same answer. To choose another date, set it in the table:

```toml
[risk_exceptions]
evaluation_date = "2026-07-01"
```

The date used and its source are in `risk-exceptions.json`.

## What applies the list

| Job | Effect |
| --- | --- |
| `job_inference_security_review` | Covered scanner results are set aside before they are grouped, ranked or given to a model. Covered proposals from the review club are dropped before verification. |
| `job_final_report_publication` | Covered findings are absent from the report, its executive versions, SARIF and the trackers. Writes `risk-exceptions.json` and `risk-exceptions.md`. |
| `job_detailed_finding_report` | Covered findings have no detail section. |

`risk-exceptions.json` lists every entry with its status (`active`, `expired` or `other_product`), what it
matched, and whether it is `unused`. Remove or correct unused entries.

Not affected:

- Review prioritization and the review club do not read the list, so the club can still spend time on a
  covered area.
- A model can still find a covered problem by itself. The report then hides it.
- OpenVEX output is unchanged. An accepted risk is not a statement that a product is unaffected.
- Finding metrics see a hidden finding as absent. Record an `accepted_risk` label there as well if the
  metrics matter.

## Changing the list for an existing run

A restart accepts a new or changed list. These jobs become stale and run again:

- `job_inference_security_review`
- `job_source_only_judgment`
- `job_lean_finding_verification`
- `job_poc_generation`
- `job_remediation_planning`
- `job_remediation_validation`
- `job_dossier_publication`
- `job_final_publication_gate`
- `job_openvex_export`
- `job_final_report_publication`
- `job_detailed_finding_report`

Builds, scanners, indices, prioritization and the review club are reused. A repeated inference review
costs model time. To change only the reports, use the command below instead.

## Filtering a finished run

This command writes the reports of a finished run as they read under a list on a given date. It starts no
job and no model, and only reads the run.

```bash
scripts/apply-risk-exceptions.sh --run <run-id> --exceptions data/local-exclusions.toml --as-of 2026-03-01
```

```powershell
scripts\apply-risk-exceptions.ps1 -Run <run-id> -Exceptions data\local-exclusions.toml -AsOf 2026-03-01
```

The output goes to `runs/reports/<run-id>-exceptions-<as-of>/`; `--output-dir` (`-OutputDir`) chooses
another place, which must be outside the run and empty. The same run, list and date always give the same
files, and the matching is the code the jobs use. The exit status is 0, or 2 for a usage or input error.

On Windows, add `-Wsl` for a run made by the Linux stack, because Windows cannot follow the links in it.
The command says so when it meets such a run. `-Distro` names the WSL distribution. The checkout needs a
Linux `.venv`, or the distribution a `python3` of 3.11 or later.

Limits:

- It writes no PDF and none of the detailed report's call-graph pictures.
- If the run was reviewed with a list, results hidden then were never reviewed. When a different list or a
  later date uncovers them, the record names them under `returned_without_review`. Restart the run to
  have them reviewed.
