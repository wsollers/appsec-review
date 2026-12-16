---
title: "Decision quality implementation plan"
kind: "task"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_final_report_publication", "job_inference_security_review"]
last reconciled: "ec3571d75b317f74f27d530af1b127352a5fc2b5"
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

## Completing the offline comparison

Continue from the integrated `849042acf669a3892d63a255bde2b2b8dd577633` on the same
three worktrees. The original label envelope stays valid. `appsec-review/decision-labels/2`
has exactly `schema`, `binding`, `labels`, `traces` and `pairing`. The last two fields are a
list (possibly empty) and a comparison declaration or `null`. Neither can change a grade.

6. **Scoring owner:** `decision_grades.trace_summary(graded_items, traces)` returns `items`
   and `counts`, with each keyed ID in exactly one first-break bucket per population. Trace
   rows have `id`, `fact_reference`, `reviewer_opportunity`, `publication_justified` and
   `boundaries`. Each judgment is a `status` and `reference` pair. The ordered boundaries
   are `eligible`, `assigned`, `evidence_existed`, `permitted`, `offered_or_requested`,
   `delivered`, `interpreted`, `cited`, `independently_reviewed`, `final_recorded`,
   `semantic_match`. Use `YES`, `NO`, `UNKNOWN` or `NOT_APPLICABLE`. Missing boundaries
   are unknown. Preserve the first documented no and later obstacles, but do not attribute
   the first loss to a specific stage across an earlier unknown. These are independent
   auditor attestations, not machine-verified receipt contents.
7. **Receipt owner:** add `transport` to each request lane. Use only the sealed obligation
   record's coverage receipt references. Report `states` by distinct receipt identity,
   `obligations_with_refs` and `obligations_without_refs`; `null` when unavailable. Never
   substitute a transport state for a semantic answer or disclose question text.
8. **Integration owner:** join two independently bound, completed runs by identical key,
   target, build dispatch, policy and item classes. Require opposite named arms under the
   same operator-attested held-out protocol, model, evidence, questions, budget, independence
   and shared-answer grouping. Keep charges and unknowns visible. Show paired gains and
   losses as well as changes among correct dispositions. Report descriptive counts only;
   do not certify experimental controls, declare a winner or dispatch any work.
