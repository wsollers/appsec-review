---
title: "Decision quality implementation plan"
kind: "task"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_final_report_publication", "job_inference_security_review"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---

# Decision quality implementation plan

Improve measurement and presentation of **completed decisions**. A historical site match,
an independently supported decision and a published finding are different events. Preserve
the old measurement for comparison. Do not change review inputs or let a benchmark answer,
operator label or post-run report enter a worker request.

## Design decisions and ownership

1. **Integration (`feature/decision-quality`).** Base all work on WSL local `main` at
   `de9eb4c98ac56fd1ffda578c9cde22ba55c0bdc3`. The coordinator owns the smoke CLI,
   optional post-run JSON and Markdown, pinning, cost and origin reporting, integration tests
   at the unit boundary, README links, job tuning notes and the reporting diagram. The
   existing `RunData` and keyed item contracts are the only shared code dependencies.
2. **Scoring (`feature/dq-score`).** One independent human disposition per keyed item.
   Retain every unlabeled item as unknown, distinguish explicit negatives from silence,
   and reject duplicate, foreign or contradictory labels. Compare the independently
   identified claim with the recorded site match, including matches outside the site.
   Count distinct items, not relations or workers. The coordinator binds the label set
   to the specific frozen run, key and publications.
3. **Team accounting (`feature/dq-receipts`).** Summarize accepted request outcomes and
   repeated requests by lane, preserving unknown coverage. Keep delivery distinct from
   satisfaction. Publish counts, not worker text. Consume existing records only.
4. **Presentation (`feature/dq-report`).** Render the existing executive report with
   decision scope and limits visible. Separate established findings, unresolved decisions,
   coverage limitations and missing information. Do not change gate decisions or infer
   clearance from silence.
5. **Acceptance.** Each owner adds focused regressions and updates the relevant operations
   documentation. Inspect the exact diff and ancestry before merging each accepted commit
   into the integration worktree. Preserve generated job contracts and immutable artifacts.
   No changes to local `main`, remote publication, model runs or automatic regression suites.

## Reading the integrated changes

Use the [operator export](../operations/smoke-scorecard.md#decision-quality) in this order:

1. **Establish the denominator.** Export every keyed item without labels. Apply the
   [independent judgments](../operations/decision-grades.md) only to the same frozen cohort.
   Review disagreement between the linked decision and the mechanical match before comparing
   counts. A corrected scoring error is not a corrected review.
2. **Attribute work, not guesses.** Compare the linked claim's original submissions to the
   recorded hunt cohort, assignment and completion counts. Keep shared origins separate,
   including after reassignment. Missing scope, an absent link or an incomplete unit does not
   identify which reviewer failed. Distinct keyed items, assigned units, calls and
   [request obligations](../operations/job_inference_security_review.md#reading-request-outcomes)
   are different populations.
3. **Check the publication boundary.** Compare the claim state, missing evidence, verification
   record and withholding reasons. The [executive document](../operations/final-report.md#the-executive-pdf)
   shows those limits without disclosing the key or auditor labels. No model or retrieval
   policy, package assignment, budget, evidence grant or publication threshold changes.
4. **Compare efficiency only with coverage.** Use accepted-attempt wall time, measured provider
   usage and the recorded repeat counts. A repeated request is not necessarily a wasted call.
   A lower token total caused by missing records, fewer completed units or absent decisions
   is not a saving.

## Evaluation plan

Freeze each comparison's target, build, questions, available evidence, role independence,
model and read budget. Keep labels outside the worker boundary. First compare mechanical
matches and independently labelled dispositions on the same sealed outputs. Use separate
held-out assignments and preserve clusters of questions that shared an answer. Count paired
gains and losses, unsupported findings and clearances, justified abstentions, missing finals,
wall time and reported tokens; unknown usage is not zero. Report fixed and trap cases separately.
Reject apparent gains obtained by losing correct decisions, increasing unsupported outcomes
or treating missing coverage as a pass. A change in the scorer does not establish a change
in model performance. Keep warrant activation subject to its existing paired evaluation.
