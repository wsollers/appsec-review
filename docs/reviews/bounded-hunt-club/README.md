---
title: "Bounded Hunt Club: design responses and decision"
kind: "review"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_inference_security_review"]
last reconciled: "ea03df9695991eafe37065717624278af845a74c"
---
# Bounded Hunt Club: design responses and decision

**Recommendation:** give the first team an owner-approved queue of questions, not a territory to search. It reviews scanner leads, separately attributed cross-source leads and fixed verification questions. It can earn credit for showing a control holds or identifying exactly what cannot be decided. It cannot declare a finding or create its own work. See the [proposed operating model, worked example and acceptance criteria](operating-model.md).

This is a design collection, not runtime guidance, a deployed job, or a review of a target. The four sources originally considered a broader independent team. The recommendations below adapt their useful parts; none of the four was asked to endorse this synthesis. The [implementation plan](implementation-plan.md) and [delivery boundary](operating-model.md#implementation-status) distinguish the implemented comparison from the broader proposal.

## Provenance index

On 2026-12-05 the app's case-insensitive display-name prefix `Hunt team design` matched **four distinct session IDs**. The assistant's answer was located in the local history by exact ID; for the third row the answer named one Markdown artifact, which was read instead of treating its handoff as the design. Times below are the recorded turn timestamps (UTC), not elapsed times. No common input brief, conversation transcript, tool history, benchmark data or private deliberation is included.

| Source session and collected answer | Recorded turn | What was preserved |
|---|---|---|
| Hunt team design brief · [e42749e9](responses/e42749e9-131c-45bb-9c1d-793f2105337c.md) | 0 · 06:05:59 | **Redacted response**: readiness worksheet before dispatch changes; separate source-footprint and candidate-unit denominators; explicit returned vs. delivered boundary. The independent-team allocation table is omitted. |
| Hunt team design brief · [c7307fa2](responses/c7307fa2-86dc-4d89-bca9-68833603ad24.md) | 0 · 06:04:57 | **Redacted response**: tabletop against existing packages and grants; cross-component deciding evidence; compare common assigned scope and reconcile scanner inventory. The independent-team allocation table is omitted. |
| Hunt team design brief · [5978c678](responses/5978c678-dd20-4b93-a255-a676b3c9b3db.md) | 0 · 06:10:30 | **Redacted Markdown artifact**, `hunt-team-design.md`, not the short chat summary. Cards and outcomes before changing selection; useful supplier and identity distinctions. Independent-team selection procedures, the detailed authorization example and incidental context are omitted. |
| Hunt team design document · [d7f26908](responses/d7f26908-b030-465b-ad55-8a02991dc569.md) | 1 · 06:15:56 | **Redacted response**: promise-and-boundary design, coverage conservation, audience boundaries, impaired evidence and explicit rejection criteria. Kept selected passages rather than the full routing, worker and target-style walkthroughs. |

**Collection result: 4/4 substantive sources located; none pending, unavailable or summary-only.** These are excerpts, not four unabridged originals. Each ID-named file identifies the original and the retained line ranges. Numbering refers to the original assistant answer or named artifact, not the line number in this repository. Editorial notes are separate from source text. Historical descriptions, proposed tool names and numeric settings in a response are that author's assertions, not grants or verified defaults.

## Where the responses disagree

| Decision | What the sources proposed | Decision for the bounded team |
|---|---|---|
| Who chooses the question? | All four prefer a question with deciding evidence over an area with an agent count. `d7f26908` would use coarse scanner coverage or silence to steer selection while hiding alerts from reviewers; the other responses warn that removing alert text does not establish independence of selection. `5978c678` proposes recording selection basis even before changing the selector. | Preserve **who nominated** the question and **why these records were selected**. A scanner-informed comparison can be useful; call it that. No bounded outcome gets independent-discovery credit. An independent verifier is not a second origin. |
| What changes first? | `e42749e9` favors a shadow worksheet; `c7307fa2` a tabletop with existing grants. `5978c678` wants a required runtime outcome immediately, with a ledger later. `d7f26908` wants a structured planner output and role selection together. | Start with the worksheet on a fixed set, then bind an approved card and a required outcome to an existing package and attempt. Keep the stronger requirement from `5978c678`: an empty successful cell is not a completed answer. Do not change planner selection or raise capacity to make the trial succeed. |
| Is “no supported claim” a negative? | `d7f26908` uses it as an answered substate with verified-control citations. `e42749e9`, `c7307fa2` and `5978c678` distinguish finishing without an adverse claim from proving the property. | Separate **control supported**, **evidence-backed mismatch**, **examined, no conclusion** and **blocked**. Only the first two settle the question. A denial, refusal, timeout or lack of evidence settles neither side. |
| What counts as improvement? | The responses variously favor whole-scope recall, unique verified claims, fewer predictable planning misses, more defensible answers or supplier-owned gaps, and caps on cost per assignment. `d7f26908` proposes a 15% cost tolerance under conditions; others argue for unchanged limits or cost. | Keep the whole frozen intake visible; compare the same questions and rights at the same limits. Score resolved comparisons and correct treatment of counterevidence separately from actionable gaps. More claims, more gaps, or fewer assignments is not an improvement by itself. |

Two source assertions in `d7f26908` should **not** become implementation tasks: the blind setting already exists in [configuration](../../../src/appsec_review/config/inference_review.py#L154), and [team contracts](../../../src/appsec_review/review/team_contracts.py#L264) already retain distinct origin submissions at the common reference commit. Nor does a reference to a tool in an example make it available to a cell. The [retrieval boundary](../../architecture/retrieval-surfaces.md) distinguishes current operator tools from in-process cell capabilities. See the [operating model](operating-model.md#what-exists-and-what-would-change) for the separately checked activity-log status.

**Coordinating-session opinion:** choose the lane by who originated the question. Scanner and cross-source nominations remain leads with separate provenance, not independent discoveries. Give each reviewer a question and a stop rule, credit comparisons with counterevidence, and distinguish returned, delivered and cited evidence.

**Synthesis author's opinion:** adopt the first two sources' worksheet and the third's mandatory outcome, not a new planner. The cheapest useful first question is often “which accepted record would change our answer?” If nobody can name it or its supplier, record that before spending a reviewer slot. Preserve the fourth source's objection that a team can look efficient merely by leaving difficult work unassigned. Publish the denominator alongside the answers.
