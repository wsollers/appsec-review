---
title: "Bounded Hunt Club: implementation plan"
kind: "review"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_inference_security_review"]
last reconciled: "992489093b6a0ee78fee4fcf085b62c7c75f017d"
---
# Implementation plan: fixed-question evidence comparison

1. **Freeze the input.** Make an optional owner-authored register part of typed inference settings. Pin the target snapshot, approver and approval ID; separate the canonical question list from the scanner/derived/owner nomination list. Require exact evidence IDs, a binding, a deciding fact, a countercase and a supplier. Do not take instructions from the target. Reject conflicting records and retain unmapped, excluded and deferred nominations. No register means no new work or change to existing fingerprints.
2. **Bind after package assembly.** Match approved questions to existing verified packages and scoped evidence, recording run, manifest, package and evidence pins actually used. Do not require an owner to predict a not-yet-built package hash or approve arbitrary future evidence. An ambiguous match, stale target or unavailable deciding fact must never broaden the search. Approval applies only to the named comparison; do not disclose the whole register.
3. **Perform a bounded comparison.** Use only material already disclosed by the package and approved for this question. Separate the disposition from execution status. A mismatch is a proposal for human referral, not a new discovery seed, attack-chain input, PoC candidate or automatic change to a claim. Already adjudicated claims retain their existing policy state. Reviewers cannot create work or call target tools.
4. **Publish and account.** Attach protected, attempt-owned question and outcome records to the existing inference job; keep both the raw origin counts and the canonical-question denominator. Identify missing evidence and supplier, distinguish dispatch from citation, and do not infer model delivery from a returned lookup. Preserve job failure and explicit whole-job recovery. Do not depend on an unmerged activity reader.
5. **Document the boundary.** Update the operating model, architecture and authored job documentation with the actual inputs, operator procedure, outputs, failure behavior and remaining limits. Add focused synthetic regressions for duplicate origins, stale pins, withheld evidence, counterevidence and accounting; no live review or rollout is part of implementation.

The first worker consumes a fixed disclosure; it never performs an interactive lookup. Account separately for identities in the grant, material actually prepared, material included in an application dispatch, and validated citations. Record the exact supplier and missing selector if an approved, decisive row cannot be shown. A mismatch creates a protected referral with all origin IDs, the question, receipt and any explicitly linked existing claim. A human must decide whether to admit further verification; no automatic downstream dispatch or policy-state transition is part of this slice.

**Placement:** `publication.publish_claim_ledger` → `publication.compare_approved_questions` (direct unit; `inference_teams` in Dagster) → `publication.publish_handoff`. The unit is in the default graph; model work is opt-in by register. The ordinary handoff pins the report only when produced. See [delivery and deferred acceptance criteria](operating-model.md#implementation-status).
