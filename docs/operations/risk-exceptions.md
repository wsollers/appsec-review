---
title: "Leaving known results out of the reports (risk exceptions)"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_detailed_finding_report", "job_final_report_publication", "job_inference_security_review"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Leaving known results out of the reports (risk exceptions)

List the rules or findings you already know about and will not fix. The reports then leave them out. A
separate list, `risk-exceptions.json` and `risk-exceptions.md`, shows everything that was left out and
which rule or finding hid it. Nothing is deleted, and nothing is called safe.

There are two uses:

| You want to | Use | Costs model time |
| --- | --- | --- |
| Make the reports of a finished run again without some rules or findings | [The command](#make-a-finished-runs-reports-again) | No |
| Keep rules out of every later review | [The list](#keep-rules-out-of-later-reviews) | No, it saves some |

## Make a finished run's reports again

Name what to leave out on the command line. No file is needed.

```bash
scripts/apply-risk-exceptions.sh --run <run-id> --suppress-rule pe.guard_cf --suppress-finding <id>
```

```powershell
scripts\apply-risk-exceptions.ps1 -Run <run-id> -SuppressRule pe.guard_cf -SuppressFinding <id>
```

Or keep the names in a file:

```bash
scripts/apply-risk-exceptions.sh --run <run-id> --exceptions data/local-exclusions.toml
```

```powershell
scripts\apply-risk-exceptions.ps1 -Run <run-id> -Exceptions data\local-exclusions.toml
```

In bash, repeat `--suppress-rule` and `--suppress-finding` for more names. In PowerShell, separate them with
commas. The command line and the file can be combined.

The command starts no review job and no model, and it only reads the run. It writes a new folder,
`runs/reports/<run-id>-exceptions/`; `--output-dir` (`-OutputDir`) chooses another, which must be empty and
outside the run. The folder holds:

- the final report as JSON, Markdown, HTML and LaTeX, its executive versions and SARIF
- the detailed finding report with its diagrams, when the run made one
- the issue trackers
- the PDFs, in `pdf/`
- `risk-exceptions.json` and `risk-exceptions.md`

Totals in these reports count only what is left. The exit status is 0, or 2 for a usage or input error.

The command prints what it could not make again, under `not_regenerated`:

- **PDFs** need Docker and the renderer image that the run recorded. Without them the other files are still
  written, and the message gives the reason.
- **Binary control-flow pictures** in the detailed report are left out, because drawing them writes into the
  run.
- **Lean decisions** are only in the run's own reports.
- **A detailed report** is made only when the run published one.

The separate dossier files are not copied. They stay in the run, and they still include suppressed findings.

On Windows, add `-Wsl` for a run made by the Linux stack, because Windows cannot follow the links in it.
The command says so when it meets such a run. `-Distro` names the WSL distribution.

## Which id names a finding

Use the id exactly as you see it. All of these work:

- the finding, claim, dossier or defect id in the final or detailed report
- the claim, proposition, package or scanner result id in an issue tracker
- the shortened form of these that a report or tracker prints
- the 64-character stable fingerprint used by [finding metrics](finding-metrics.md)

Row numbers do not work, because they change. An id that names nothing in the run is listed as `matched
nothing`; it is not an error. A shortened id that fits more than one item hides neither, and the record
asks for the full id. When several scanner results led to one finding, the finding goes only when you name
the finding itself or all of those results.

Ids belong to one run. Only the stable fingerprint can match in another run, and only while the code
around the finding is unchanged.

## Keep rules out of later reviews

Put the list in `data/local-exclusions.toml`, which Git ignores, or in the file that
`APPSEC_REVIEW_EXCLUSIONS_FILE` names. The list is private to the host. A `[risk_exceptions]` table in
`appsec-review.toml` is refused.

```toml
[risk_exceptions]
rules = ["pe.guard_cf"]
findings = ["<id as shown in the report>"]
```

`rules` takes effect twice. The inference review sets the results of these rules aside before any model
sees them, and the reports leave out findings that rest on them. `findings` works only on the reports.

A rule hides a finding only when it accounts for all of it. A finding that rests on two rules stays until
both are listed. A finding that a model made without a scanner has no rule; name its id instead.

Hidden results stay in the evidence and the indices, so a missing protection is still available when other
findings in the same file are judged.

## Control Flow Guard and the other Windows protections

To leave out missing Control Flow Guard, list `pe.guard_cf`. The name `binary_hardening/control_flow` does
the same. For other protections:

| Protection | Rule |
| --- | --- |
| Control Flow Guard | `pe.guard_cf` |
| Data Execution Prevention (NX) | `pe.nx_compat` |
| Address space layout randomization | `pe.dynamic_base` |
| 64-bit address space layout randomization | `pe.high_entropy_va` |

Do not list `CHECK_DLL_CHARACTERISTICS` for this. That Blint rule reports five protections in one result,
so naming it hides all five, including missing address randomization and NX.

You do not need to name it. Blint's title always lists the same five protections, whatever the file really
lacks. The list therefore looks up what is missing in the inspection record of the same file, matched by
SHA-256 and never by name:

- If every missing protection is listed, the Blint result is hidden too.
- If another one is missing as well, the result stays. `risk-exceptions.md` names it under "Still reported".
- If the run has no inspection record for that exact file, the result stays, and the record says so. This
  happens for files that Blint scanned but the build inspection did not.

`FORCE_INTEGRITY` counts as missing only for a kernel driver. Ordinary programs are not expected to have it,
so it does not keep a result in the report. High-entropy addresses count only for 64-bit files.

The reports still print Blint's fixed title for a result that stays. The record lists what is really
missing.

## Limiting a rule to some files

Use an entry when a rule should be hidden only in some places. Every key is optional except something to
match on.

```toml
[[risk_exceptions.entries]]
id = "EX-0001"
rules = ["pe.guard_cf"]
paths = ["example-renderer*.dll"]
```

| Key | Meaning |
| --- | --- |
| `rules` | Scanner rule ids or canonical rule keys. |
| `paths` | Globs over source paths or built files. A pattern without `/` matches the file name in any directory. No negation and no spaces; write `?` for a space. |
| `scanners` | Scanner names. |
| `cwes` | For example `CWE-693`. |
| `fingerprints` | Stable fingerprints. They hide a finding from the reports but save no model time. |
| `id` | A short name for the record. Without it the record shows what the entry matches on. |
| `product` | The entry applies only to runs of this product, and to runs that name none. |
| `reason`, `approved_by`, `reference`, `recorded_on` | Shown in the record when given. |
| `expires_on` | `YYYY-MM-DD`, the last day on which the entry is active. Without it the entry never expires. |

Within one key any value may match; every key that is given must match. An entry needs `rules`,
`fingerprints` or `paths`, and a path pattern that matches everything does not count. A finding in two files
stays when the entry covers only one of them. Unknown keys and bad dates are refused.

### Entries that expire

After `expires_on` the finding is reviewed and reported again, marked
`[exception EX-0001 expired on 2026-06-30]`.

Expiry is decided on the run's creation date, not on today's date, so a rerun gives the same answer. To
choose another date, set `evaluation_date = "2026-07-01"` under `[risk_exceptions]`, or give the command
`--as-of 2026-07-01` (`-AsOf`). The record shows the date used. Lists without expiry dates need no date.

## What applies the list

| Job | Effect |
| --- | --- |
| `job_inference_security_review` | Results of listed rules are set aside before they are grouped, ranked or given to a model. Matching proposals from the review club are dropped before verification. |
| `job_final_report_publication` | Hidden findings are absent from the report, its executive versions, SARIF and the trackers. Writes the record. |
| `job_detailed_finding_report` | Hidden findings have no detail section. |

The main report carries one line, for example `1 finding is covered by 1 active exception and not listed
here; see risk-exceptions.json.`

Not affected:

- Review prioritization and the review club do not read the list, so the club can still spend time on a
  covered area.
- A model can still find a covered problem by itself. It then has no rule, and the report shows it.
- OpenVEX output is unchanged. An accepted risk is not a statement that a product is unaffected.
- Finding metrics see a hidden finding as absent.

Exceptions don't change the list of [known vulnerabilities in bundled libraries](job_library_reachability.md). It
lists CVEs, not findings of the review.

## Changing the list for an existing run

A restart accepts a new or changed list.

Changing only `findings` makes two jobs run again: `job_final_report_publication` and
`job_detailed_finding_report`.

Changing `rules` or `entries` also makes these run again, which costs model time:

- `job_inference_security_review`
- `job_source_only_judgment`
- `job_lean_finding_verification`
- `job_poc_generation`
- `job_remediation_planning`
- `job_remediation_validation`
- `job_dossier_publication`
- `job_final_publication_gate`
- `job_openvex_export`

Builds, scanners, indices, prioritization and the review club are reused. To change only the reports, use
the command at the top instead.

If a rule is taken off the list later, its results were never reviewed. The report then carries a named gap,
and the record lists them under "No longer covered, not reviewed". Restart the run to have them reviewed.
