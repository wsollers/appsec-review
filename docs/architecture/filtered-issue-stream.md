---
title: "The filtered issue stream"
kind: "architecture"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_detailed_finding_report", "job_dossier_publication", "job_final_publication_gate", "job_final_report_publication", "job_inference_security_review", "job_lean_claim_intake", "job_lean_finding_verification", "job_poc_generation", "job_remediation_planning", "job_remediation_validation", "job_source_only_judgment"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# The filtered issue stream

A large game gives far more potential issues than a review can examine one by one. So every issue is scored
first, and only the critical and high ones that untrusted input can reach are examined further. All of the
expensive work after that takes its issues from one place: the filtered issue stream.

```mermaid
flowchart LR
  sast["SAST leads and hunt"] --> score["Severity score"]
  club["Review club"] --> score
  score -->|"reaches the setting, not rated, or kept for its type"| reach["Reachability"]
  score -->|"below the setting"| aside["Set aside, listed in the reports"]
  reach -->|"reachable, or not known"| vet["Refutation, verification, judgment"]
  reach -->|"no way in"| aside
  vet --> final["Severity after vetting"]
  final -->|"reaches the setting"| stream["Filtered issue stream"]
  final -->|"below the setting"| finding["Ordinary finding in the reports"]
  stream --> later["Source-only judgment, attack chains, proofs of concept, remediation, Lean"]
```

The code is in [`review/issue_stream.py`](../../src/appsec_review/review/issue_stream.py). `decide` holds the
rule, and `filtered_issues` is the only reader for the stages after it.

## What goes on

Severity decides first, then reachability. What isn't known never stops an issue. It goes on with a mark.

| What is known | Goes on? | Shown in the reports as |
| --- | --- | --- |
| The upper end of the severity range is below the setting | No | "not vetted" |
| No valid severity score | Yes | "severity not rated" |
| Only a model rated it below the setting, and its weakness type is usually critical (SAST claims only) | Yes | "rated below the setting, kept for its weakness type" |
| The code shows a way from untrusted input to the issue | Yes | |
| A model confirmed the steps that the code alone doesn't show | Yes | "reachable by model judgement" |
| Reachability is neither shown nor ruled out | Yes | "reachability unknown" |
| Nothing in the analysed builds leads to the issue | No | "not reachable" |
| A model closed every way in, each with cited source lines and twice independently | No | "no input path found (model-judged)" |

The setting is `[vetting] severities`, by default critical and high.
[Which issues are vetted](../operations/job-tuning.md#which-issues-are-vetted) explains how to change it.

An issue that doesn't go on is **set aside**. It keeps its score, place and reason in the reports and counts in
the totals. Nobody examined it further, so no text may call it false, rejected or safe. It isn't in the claim
ledger and doesn't count against the limit of finding packages.

There is no limit on the number of issues, neither for those that go on nor for those set aside.

### Severity

The score is a range from a lower to an upper end. `basis` says where it comes from:

- `model`: a model gave the range. `lines` are the source lines it named.
- `cvss`: the range is a published CVSS score that no model judged.

A model can rate an issue too low. So a claim of the hunt or of a lead package goes on even below the setting if
its weakness type is usually critical, for example an out-of-bounds write. It keeps its real rating. Issues of the
club and leads without a package don't have this rule. They are set aside, and the totals say how many of them there
are for each weakness type.

[The scorer](inference-security-review.md#score-before-vetting) decides this, and `Rating.from_score` takes over its
decision. In the rating, `critical_type` names the usually critical type of an issue that a model rated below the
setting, and `goes_on` says whether it is kept for that. `cause` is a short code for why an issue has no score.

The leads of tools are scored before lead packages are built. A lead below the setting gets no package, so it
never becomes a claim. It is still in the list and in the totals, with its score, place and tool.

### Reachability

The reachability step gives each issue one of five states. What the code shows and what a model judged are
separate states and are counted separately.

| State | Decision | What it rests on |
| --- | --- | --- |
| `reachable` | goes on | Data flow (`data_flow`) or calls (`call_path`) from code that handles untrusted input |
| `model_judged` | goes on | A path on which a model confirmed at least one step, with cited lines |
| `unknown` | goes on | Nothing decided it. `reasons` and `open` say why |
| `not_reachable` | set aside | Nothing in the analysed builds leads to the function |
| `set_aside_by_model` | set aside | A model answered no for every way in, twice and with cited lines |

None of these states shows that input arrives unchanged. A missing decision, or one that can't be read, counts
as `unknown` and says so in `reasons`.

Reachability can be switched on and still set nothing aside. Such a review vets everything that is severe enough and costs
accordingly, so it says this in `reachability_limits` of its summary, as a named gap, in the metrics, and in the
telemetry report above the numbers:

- **No program store at all:** nothing is set aside. The reason is given: the run has no C++ database, the database's
  store wasn't published, or the store has a format that this version doesn't read.
- **One of several C++ databases has no store:** no C++ finding is set aside, because its callers could be in the missing one.
- **No tree-sitter output:** no C++ finding is set aside, because nothing confirms that a line belongs to its function.

`plan-resume` and `plan-repair` print the same sentences before a run starts, under `vetting` with the severities that
will apply and the program stores that will be used. They do so whenever `job_inference_security_review` runs again.

### The club's propositions

The review club stays blind: it neither rates its propositions nor sees any rating. They are rated and checked for
reachability when the inference review takes them over, before the blind verification
([`club_gate.py`](../../src/appsec_review/jobs/job_inference_security_review/club_gate.py)). The propositions of one area are
settled together, and the areas side by side. If the club raised the same claim in several areas, all of its propositions go on
as soon as one of them does.

- **What the scorer sees:** the whole functions that the claim is about and those that hold the evidence the club admitted
  for it. A function longer than `reach_judgments.max_function_lines` is shown in consecutive parts of that length, not cut. If
  one request can't hold them all, the parts with the evidence stay.
- **Reachability** is checked only at the places the claim is about. A claim without a place stays `unknown` and goes on.
- **A rating without source** never sets a claim aside, because a rating below the setting has to name a line it was shown.

A proposition that is set aside gets no verifier and causes no gap. The club verification report lists it under `not_vetted`
with its rating and reason. `counts.not_vetted` counts these, and `counts.propositions_total` includes them.

### Severity after vetting

Vetting can change the severity. A finding whose final severity doesn't reach the setting stays an ordinary
finding in every report, but the later stages don't get it. That also holds for an issue that was kept for its
weakness type if its severity after vetting is still below the setting. A finding without a final severity goes on.

## Who reads the stream

| Reader | What it takes from the stream |
| --- | --- |
| Refuter, verifier and judge, club verification | The issues that go on, before they are vetted |
| Attack chains | Issues whose severity after vetting still reaches the setting and that the gate didn't set aside; two of them need [a link](../operations/inference-security-review.md#which-findings-are-paired) to be composed |
| [`job_source_only_judgment`](../operations/job_source_only_judgment.md) | All, except duplicates, claims outside the scope and coverage gaps |
| [`job_poc_generation`](../operations/job_poc_generation.md) | The review's PoC candidates that are in the stream |
| [`job_remediation_planning`](../operations/job_remediation_planning.md), [`job_remediation_validation`](../operations/job_remediation_validation.md) | Confirmed and supported findings |
| [`job_lean_finding_verification`](../operations/job_lean_finding_verification.md) | Confirmed and supported issues, also those without a finding package |
| [`job_lean_claim_intake`](../operations/job_lean_claim_intake.md) | The run's own findings. The others are listed as excluded |
| [`job_dossier_publication`](../operations/job_dossier_publication.md), [`job_final_publication_gate`](../operations/job_final_publication_gate.md) | The list against which they check what the PoC and remediation jobs delivered |

The SAST review and the club can both find the same issue. It has one `issue_id`, because the id is made from the
content of the claim. `filtered_by_id` gives it once and prefers the finding of the SAST review, so there is one
proof of concept, one plan and one Lean target for it.

A new stage that works on issues must use `filtered_issues` or `filtered_by_id`. It may read the claim ledger for
the content of an issue, but not to choose which issues it works on. Its job consumes `ISSUE_GATE`,
`CLAIM_LEDGER`, `SCORES_AND_FINDINGS` and `INDEPENDENT_CLUB_VERIFICATION`. Every reading job has a test that a
supported issue which was set aside doesn't reach its work list.

All readers use the setting that the review itself ran with. Otherwise two jobs of one run could disagree about
the issues that go on when the setting changes between them.

## What is written

While the lanes run, `IssueGateWriter` appends one row per proposal, in one file per package. `start(scope)`
drops what an earlier try at the same package wrote. Leads without a package share the scope `lead-triage`.

The rows belong to the attempt. A restarted review is a new attempt that runs all its units again, so the gate
decides about every issue again, from the stored model answers, and writes every row there. If an active gate has
no records at all in an attempt, attack chains and publication stop.

When the review is published, `merge_records` joins these rows into the output `issue_gate` of
`job_inference_security_review`. It sorts on disk and holds one issue in memory at a time.

- **`records.jsonl`** has one row per issue, sorted by `issue_id`: lane, package, tools, weaknesses, statement,
  places in the source, `rating`, `reachability`, `outcome`, `marks` and `proposals`. The issues that went on are
  in it too.
- **`summary.json`** has the totals, and `reachability_limits` if reachability couldn't set anything aside. Reports count
  from this file and read the rows one at a time. `vetted_without_record` lists the supported or confirmed findings
  that the gate has no row for. They enter no attack chain. The later jobs still get them, marked `no_record`, and
  the review has a named gap.

An issue that several packages or lanes proposed goes on if one of its proposals does. The one row then has the
best outcome, and `proposals` lists all of them. If a claim names a lead that was set aside, both are one issue
with the claim's id.

## How it is counted

For each lane (`lead`, `hunt`, `club`), for SAST together (`sast`) and for all (`total`):

```text
in = passed + below_severity + not_reachable + set_aside_by_model
```

An issue that two lanes found counts in the column of each lane, but only once in `sast` and in `total`. So the
columns don't add up to the total.

- `steps.severity` has the number per severity level, the unrated issues and those rated from a CVSS score.
  `usually_critical` counts, for each weakness type, the issues that were set aside although that type is usually
  critical. An issue that went on through another proposal isn't among them, so this is what the rule would have
  kept.
- `steps.reachability` has the number per state, the reasons for `unknown` and the questions still open.
- `marks` counts the marks of the issues that went on.
- `lead_scoring` counts all leads that were scored without a package, including those that went on.

The [run metrics](../operations/metrics.md#filter-before-vetting) have the same numbers in the section
`issue_gate`. Every lead that a tool delivered still has exactly one disposition in the review's lead accounting.
For a lead that was set aside it is `set_aside:below_severity`, `set_aside:not_reachable` or
`set_aside:set_aside_by_model`.

## What the reports show

[`job_final_publication_gate`](../operations/job_final_publication_gate.md) writes the view `review-scope.json`
once and binds it. The final report and its candidate layouts show all of it, and the detailed finding report shows
its issue lists. The live report builds the same view from the accepted review, because it is there before the gate.
The view has:

- the totals for SAST leads, SAST hunt, SAST together, the club, and all issues once;
- a list for each group: not vetted, not reachable, no input path found (model-judged), severity not rated,
  rated below the setting but kept for its weakness type, reachable by model judgement, reachability unknown, vetted
  without a record of the filter, and severity after vetting below the setting;
- how many issues were not vetted although their weakness type is usually critical, by type, for the SAST leads and
  the club;
- how many attack chains the review made. They combine issues that were already vetted, so they have no record of the
  filter and aren't in the totals;
- how many OWASP controls have a result. If there is none, the report says that no control was assessed.

A list shows the 10 most severe issues of each lane and says how many more are in `records.jsonl`. Each entry has
its score with basis and cited lines, its place, its tools and the reason.

`final-report.json`, `detailed-finding-report.json` and `findings.sarif` don't contain the view. Their formats
are fixed, and they hold only the findings that the gate certified.

## Runs without the filter

A review that finished before the filter existed has no `issue_gate`. Every vetted issue then counts as passed,
and the reader says `not_in_this_run`. The severity after vetting still applies, with the setting of that run. A
run from before the setting vetted all five levels, so nothing changes for it. The same holds for a review that
was published in a degraded state.

If the review has the filter but no record for a vetted issue, that issue goes on. The reports list it as
"vetted without a record of this filter". Attack chains never appear there. They aren't claims, and the claim ledger
keeps them in a part of their own.
