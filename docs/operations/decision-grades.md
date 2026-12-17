---
title: "Independent decision grades for frozen smoke outputs"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: []
last reconciled: "eb86ab6a86a3b519f8cff0c724a450545ecc7aa0"
---
# Independent decision grades

The [smoke scorecard](smoke-scorecard.md#decision-quality) measures mechanical matches. Decision grades count
what an independent human judged about the **completed review**. They do not establish facts
about the target, change a finding or replace the original score. Keep labels and audit records
outside the worker inputs.

## Label rows

Supply at most one row per keyed item. For example, these are two rows, not a file envelope:

```json
[
  {"id": "A", "outcome": "grounded_positive", "claim_id": "claim-8", "reference": "audit:7#A"},
  {"id": "B", "outcome": "grounded_negative", "claim_id": null, "reference": "audit:7#B"}
]
```

All four fields are required; no others are accepted. `id` is the exact keyed item ID, not a
claim or worker ID. `reference` identifies the independent audit record; do not paste rationale
or worker text. Start with an ASCII letter or digit, followed by ASCII letters, digits or
`._:/@#+=-`. The grader neither opens nor verifies that record. The CLI bounds the whole
label file at 64 MiB, without separately clipping or limiting reference lengths.

| `outcome` | Human judgment |
| --- | --- |
| `grounded_positive` | A published finding answers a `true_positive_code` or `true_positive_dependency` item with adequate support. |
| `grounded_negative` | An explicit, supported negative decision addresses `fixed_code`, `fixed_dependency` or a `false_positive` decoy. Silence is insufficient. |
| `justified_abstention` | The review explicitly declined to decide and the auditor accepted the reason. |
| `unsupported_positive` | The published finding lacks adequate support, even if its direction matches the key. |
| `unsupported_negative` | The review explicitly dismissed the issue without adequate support, even if the key expects a negative. |
| `unresolved` | The decision remains open, without credit for justified abstention. |
| `not_assessed` | The auditor recorded that the review did not assess the item. |
| `missing_final` | The auditor recorded that the expected final decision was missing. |

Both positive outcomes require the exact `claim_id` in **both** the frozen claim projection and
the published report. A proposal or a publishable gate result alone is insufficient. For other
outcomes use a projected, unpublished claim ID when relevant, otherwise `null`. An unrelated
published claim at the same site does not prevent a negative judgment. Without a row the outcome
is `unlabelled` (unknown), never an assumed negative, abstention or missing final. Do not supply
`unlabelled` as a label.

The operator exporter also checks the linked claim's final state. A negative label with a claim
ID requires `contradicted`, `not_reachable` or `not_exploitable_in_observed_configuration`.
Withholding and an empty backlog do not count. For an explicit negative recorded outside the
claim ledger, use `null` and identify that decision in the independent audit record.

The auditor must distinguish the answer-key fact, the information actually available to the
reviewer and the justification for the published disposition. Record the exact subject and
build, decisive evidence or gap, review and publication references in the external audit. A
matching location or an accessible but undelivered record cannot substitute for that evidence.
An auditor can accept a justified abstention on a planted positive without crediting a finding.

## Reading the result

`appsec_review.reporting.decision_grades.grade_decisions(items, labels, *, claim_ids, published_claim_ids)`
works in memory. The caller binds `keyed.items`, labels, all projected IDs and published IDs to the
same frozen outputs. Published IDs must be a subset of projected IDs; use `None` for no report and
an empty set for a report with no findings. Invalid rows, duplicate item or label IDs, foreign IDs
and contradictory links raise `ValueError` rather than producing a partial count.

`items` is sorted by ID. Each row preserves the item class, judgment, linked ID and reference
(both `null` without a label). Compare the link with the claim IDs already matched by the smoke
scorecard, including its dependency matches:

- `claim_overlaps` is `true` for a matching link, `false` for an explicit link outside the
  mechanical matches and `null` when there is no link.
- `unlinked_site_claim_ids` lists all other mechanical matches. They may concern a different
  question; they receive no automatic credit or penalty.
- `published_site_claim_ids` lists mechanical matches that actually reached the report, or
  `null` if no report is available.

For example, if only `claim-3` matched A mechanically but the auditor linked published `claim-8`,
A counts once as `grounded_positive` with `claim_overlaps: false`; `claim-3` stays visible as
unlinked. A mechanical hit without a label still counts as `unlabelled`.

`counts` maps each outcome to an item count, including zeroes. `by_class` gives the same counts
separately for each of the five key classes. Two keyed questions sharing one answer count as two
items, not two independent findings. Do not treat a change in grading as a change in review quality.

## Decision traces

The `appsec-review/decision-labels/1` envelope still takes exactly `schema`, `binding` and
`labels`. Use `appsec-review/decision-labels/2` to include independent observations about
where a decision stopped. It requires two more fields: `traces` (an array, possibly empty)
and `pairing` (a [comparison declaration](smoke-scorecard.md#paired-decision-comparison), or
`null` for a single export). Neither changes a grade.

In this example, replace the abbreviated `{}` binding with the **entire** `binding` object from
the [unlabelled export](smoke-scorecard.md#decision-quality). The auditor recorded a trace for
item A but did not supply a decision label.

```json
{
  "schema": "appsec-review/decision-labels/2",
  "binding": {},
  "labels": [],
  "traces": [{
    "id": "A",
    "fact_reference": "audit:7#fact-A",
    "reviewer_opportunity": {"status": "UNKNOWN", "reference": "audit:7#opportunity-A"},
    "publication_justified": {"status": "NOT_APPLICABLE", "reference": "audit:7#publication-A"},
    "boundaries": {
      "eligible": {"status": "YES", "reference": "audit:7#eligibility-A"},
      "delivered": {"status": "NO", "reference": "audit:7#delivery-A"},
      "cited": {"status": "NO", "reference": "audit:7#citation-A"}
    }
  }],
  "pairing": null
}
```

Each supplied trace must have exactly the five fields shown and a unique keyed ID.
`fact_reference` points to the external record of the benchmark fact. `reviewer_opportunity`
and `publication_justified` record separate judgments, not steps in the sequence. These and
each supplied boundary require exactly `status` (`YES`, `NO`, `UNKNOWN` or `NOT_APPLICABLE`)
and `reference`. All supplied references, including the fact reference, use the
[audit token syntax](#label-rows). The summary checks syntax only; it does not verify the
underlying records or infer fault.

`trace_summary(graded_items, traces)` returns `items` sorted by ID and `counts` by item class
and `first_break`. Each item counts once. A missing trace or omitted boundary gives `UNKNOWN`
with a `null` reference in the output; a missing trace also has a `null` fact reference.
The boundary order, independent of JSON field order, is:

1. `eligible`, `assigned`, `evidence_existed`, `permitted`
2. `offered_or_requested`, `delivered`, `interpreted`, `cited`
3. `independently_reviewed`, `final_recorded`, `semantic_match`

`first_break` names the first `NO` only if every earlier step is `YES` or `NOT_APPLICABLE`.
An earlier `UNKNOWN`, or any `UNKNOWN` with no `NO`, gives `unknown`. Later missing steps
do not erase an established break. If all applicable steps are `YES`, the bucket is `none`;
if all eleven are explicitly `NOT_APPLICABLE`, it is `not_applicable`.

For A, the omitted `assigned` step prevents attribution: `first_break` is `unknown`,
`first_evidenced_no` is `delivered` and `later_no` is `["cited"]`. Without any `NO` the last
two fields are `null` and `[]`. A remains `unlabelled` regardless of those observations.
