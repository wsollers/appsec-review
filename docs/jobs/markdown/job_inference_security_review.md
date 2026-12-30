---
title: "job_inference_security_review — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_inference_security_review"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_inference_security_review — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 5 — AI Review | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_inference_security_review.md`](../../operations/job_inference_security_review.md) | **PDF Edition:** [`job_inference_security_review.pdf`](../pdf/job_inference_security_review.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_inference_security_review` (`inference_security_review`) |
| **Stage / Subsystem** | Stage 5 (AI Review) / `review inference and guidance` |
| **Execution Mode** | LLM + Deterministic |
| **Steps / Tasks** | 12 steps / 19 tasks (max workers: `8`) |
| **Accepted Inputs** | 102 artifacts (70 required, 32 optional) from 32 upstream producer(s) |
| **Published Datasets** | 16 datasets (0 indexed, 16 artifact-only) |
| **Downstream Consumers** | 8 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-haiku-5-5`, `claude-sonnet-5-5` · Specialized workers: 0 |
| **Dagster Predecessors** | `job_independent_review_club` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Investigate scanner leads and bounded hunt opportunities through separate review teams, then
publish an auditable claim ledger, scored finding packages, coverage and attack-chain outcomes.
Scanner assertions, priority, tags, document hypotheses and generated threat maps do not establish
claim predicates by themselves. Deterministic evidence/adjudication rules distinguish supported
from confirmed findings; publication, scoring, judge agreement and compile-only PoC eligibility
are separate decisions.

Every issue is scored before it is vetted. Issues below `[vetting] severities`, and issues for which the
reachability step finds no way from untrusted input, are set aside: they aren't refuted, verified or judged, and the
reports list them. The [filtered issue stream](../../architecture/filtered-issue-stream.md) describes the rule
and who reads it.

For a no-claim hunt, use the protected [single-hunter activity query](../../operations/finding-metrics.md#following-one-hunter)
on the accepted run. It resolves the assigned task and the evidence returned, dispatched and cited
without running another review. Neither this projection nor its receipt links change a cell's grant.

An optional owner-supplied `settings.bounded_club` register adds fixed-question comparisons
after the discovery/claim ledger is sealed. Separately, when `job_independent_review_club`
publishes neutral propositions (`verifier_handoffs`, `club_board_and_coverage`,
`club_accounting_and_metrics`) via `Job.consumes`,
[`independent_club_bridge.py`](../../../src/appsec_review/jobs/job_inference_security_review/independent_club_bridge.py)
evaluates every `NeutralVerifierProposition` (including those disputed by Embedded Blue) in
parallel fresh blinded `independent_verifier` sessions (`independent-club-verifier-bridge/1`) using
the shared SAST-blind `open_club_retrieval_core` for depth-1 club follow-ups, receiving only
`proposition.verifier_view()` (zero club prose, zero votes, zero `blue_disposition`), enforcing
`verify_independence()` against `origin_actor_records` and `forbidden_markers`, publishing
`independent_club_verification` without mutating Lane A (`lead`) or Lane B (`hunt`) denominators,
and synthesizing hash-bound `appsec-review/independent-club-promoted-downstream/1` +
`appsec-review/independent-club-promoted-relations/1` packages for novel confirmed/supported Club
findings so they flow into PoC, remediation, dossiers, and `job_final_publication_gate`.
[Configure and inspect the bounded club](../../operations/inference-security-review.md#bounded-hunt-club).

The typed `Job.consumes` contract admits `job_code_graph_index/alternate_cpg_index`
(`appsec-review/alternate-cpg/1`) as optional producer evidence from
`jobs/job_code_graph_index/*/current/out/alternate_cpg_index/`. Reading its
`analysis/alternate-cpg` shard still requires the exact consumed `Artifact` binding and unchanged
shard bytes; availability alone grants no read permission. Missing graph coverage remains a gap,
not evidence of safety. This closes the downstream declaration omission tracked by T-5080.

**Blue-team interpretation.** An operator can use the [ASVS crosswalk](../../architecture/owasp-control-workbench.md#control-to-failure-mode-reference)
to identify candidate attack scenarios for an issue's CWE. As the [audit logging example](../../assets/control-crosswalk.svg)
shows, a neighboring failure mode may lead to a different scenario or none at all. A catalog
path is not an input grant or a claim predicate: blue and verifier cells still need admitted
target evidence for applicability, reachability and mitigation. They do not call operator MCP.

---

## 1. Macro Architecture & Trust Boundaries

```mermaid
flowchart LR
  classDef up fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A
  classDef core fill:#0F172A,stroke:#0F766E,stroke-width:2px,color:#FFFFFF
  classDef iface fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef down fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  subgraph UP["Upstream Producers (sealed current/out/)"]
    UP0["job_target_catalog<br/>7 artifacts (7 req / 0 opt)<br/>target_artifact_inputs, source_files +5"]:::up
    UP1["job_threat_model_generation<br/>9 artifacts (5 req / 4 opt)<br/>generated_dfd, generated_threat_model +7"]:::up
    UP2["job_review_data_indexing<br/>5 artifacts (4 req / 1 opt)<br/>accepted_input_summary, cross_domain_links +3"]:::up
    UP3["job_independent_review_club<br/>4 artifacts (4 req / 0 opt)<br/>club_board_and_coverage, autonomous_followup_ledger +2"]:::up
    UP4["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP5["job_document_issue_analysis<br/>4 artifacts (3 req / 1 opt)<br/>document_issue_ledger, document_drift_issues +2"]:::up
    UP6["job_ci_configuration_analysis<br/>3 artifacts (3 req / 0 opt)<br/>ci_observations, ci_findings +1"]:::up
    UP7["job_dependency_intelligence<br/>3 artifacts (3 req / 0 opt)<br/>native_advisory_observations, dependency_context +1"]:::up
    UP8["job_cbmc_analysis<br/>5 artifacts (2 req / 3 opt)<br/>cbmc_plan, cbmc_results +3"]:::up
    UP9["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP10["job_codeql_analysis<br/>4 artifacts (2 req / 2 opt)<br/>codeql_predecessor_import, codeql_graph_export +2"]:::up
    UP11["job_binary_evidence_indexing<br/>3 artifacts (2 req / 1 opt)<br/>binary_functions, binary_pseudo_c +1"]:::up
    UP_MORE["+20 more upstream jobs<br/>(46 additional artifacts)"]:::up
  end

  subgraph JOB["job_inference_security_review (12 steps · 19 tasks)"]
    ENGINE["job_inference_security_review<br/>Mode: LLM + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-haiku-5-5, claude-sonnet-5-5<br/>0 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>16 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_dossier_publication<br/>13 artifact(s)"]:::down
    DN1["job_final_publication_gate<br/>14 artifact(s)"]:::down
    DN2["job_lean_finding_verification<br/>4 artifact(s)"]:::down
    DN3["job_openvex_export<br/>13 artifact(s)"]:::down
    DN4["job_poc_generation<br/>7 artifact(s)"]:::down
    DN5["job_remediation_planning<br/>7 artifact(s)"]:::down
    DN6["job_remediation_validation<br/>7 artifact(s)"]:::down
    DN7["job_source_only_judgment<br/>3 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  UP4 --> ENGINE
  UP5 --> ENGINE
  UP6 --> ENGINE
  UP7 --> ENGINE
  UP8 --> ENGINE
  UP9 --> ENGINE
  UP10 --> ENGINE
  UP11 --> ENGINE
  UP_MORE --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
  SEAL --> DN6
  SEAL --> DN7
```

---

## 2. Intra-Job Execution & Parallelism DAG

Ordered topologically from declared `task.dependencies` (Kahn wave sort). Tasks within the same wave execute concurrently up to configured pool/worker limits.

```mermaid
flowchart LR
  classDef DET fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef CONTAINER fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef LLM fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef FEED fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0F172A
  classDef INDEX fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef SEAL fill:#F0FDF4,stroke:#15803D,stroke-width:1.6px,color:#0F172A

  subgraph S_scope["Step: scope"]
    T0["accept_manifest<br/>[DET] W0 · 1w · application"]:::DET
    T1["assemble_scope<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_club_verification["Step: club_verification"]
    T2["verify_propositions<br/>[LLM] W1 · 1w · inference_teams"]:::LLM
  end
  subgraph S_triage["Step: triage"]
    T3["lead_severity<br/>[LLM] W2 · 1w · application"]:::LLM
  end
  subgraph S_packages["Step: packages"]
    T4["plan_hunt_campaign<br/>[LLM] W3 · 1w · application"]:::LLM
    T5["assemble_hunt_packages<br/>[LLM] W4 · 1w · application"]:::LLM
    T6["assemble_lead_packages<br/>[DET] W4 · 1w · application"]:::DET
  end
  subgraph S_hunt_review["Step: hunt_review"]
    T7["teams<br/>[LLM] W5 · 1w · inference_teams"]:::LLM
  end
  subgraph S_lead_review["Step: lead_review"]
    T8["teams<br/>[LLM] W5 · 1w · inference_teams"]:::LLM
  end
  subgraph S_merge["Step: merge"]
    T9["claims<br/>[DET] W6 · 1w · application"]:::DET
  end
  subgraph S_adjudicate["Step: adjudicate"]
    T10["apply_policy<br/>[DET] W7 · 1w · application"]:::DET
  end
  subgraph S_scoring["Step: scoring"]
    T11["score_claims<br/>[DET] W8 · 1w · inference_score"]:::DET
  end
  subgraph S_attack_chains["Step: attack_chains"]
    T12["compose_candidates<br/>[DET] W9 · 1w · inference_teams"]:::DET
    T13["refute_edges<br/>[DET] W10 · 1w · inference_teams"]:::DET
    T14["verify_weakest_links<br/>[LLM] W11 · 1w · inference_teams"]:::LLM
  end
  subgraph S_completeness["Step: completeness"]
    T15["audit<br/>[DET] W12 · 1w · application"]:::DET
  end
  subgraph S_publication["Step: publication"]
    T16["publish_claim_ledger<br/>[DET] W13 · 1w · lifecycle"]:::DET
    T17["compare_approved_questions<br/>[DET] W14 · 1w · inference_teams"]:::DET
    T18["publish_handoff<br/>[SEAL] W15 · 1w · lifecycle"]:::SEAL
  end
  T9 --> T10
  T11 --> T12
  T12 --> T13
  T13 --> T14
  T0 --> T2
  T14 --> T15
  T6 --> T7
  T5 --> T7
  T6 --> T8
  T5 --> T8
  T8 --> T9
  T7 --> T9
  T4 --> T5
  T4 --> T6
  T3 --> T4
  T16 --> T17
  T15 --> T16
  T17 --> T18
  T2 --> T18
  T0 --> T1
  T10 --> T11
  T1 --> T3
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: attack_chains"]:::step
  PS1["Step: lead_review"]:::step
  PS2["Step: packages"]:::step
  PS3["Step: publication"]:::step
  PS4["Step: scope"]:::step
  PS5["Step: triage"]:::step
  DS0["accepted_scope<br/>appsec-review/inference-review-accepted-scope/1<br/>(artifact_only)"]:::art
  PS4 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["attack_chains<br/>appsec-review/attack-chain-manifest/1<br/>(protected)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["bounded_club_records<br/>application/json<br/>(protected)"]:::art
  PS3 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["bounded_club_report<br/>appsec-review/bounded-club-report/1<br/>(protected)"]:::art
  PS3 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  DS4["claim_ledger<br/>appsec-review/ledger-event/1<br/>(artifact_only)"]:::art
  PS3 --> DS4
  DS4 --> MCP0
  DS4 --> MCP1
  DS5["independent_club_verification<br/>appsec-review/independent-club-verification/1<br/>(protected)"]:::art
  PS3 --> DS5
  DS5 --> MCP0
  DS5 --> MCP1
  DS6["lead_triage<br/>application/json<br/>(protected)"]:::art
  PS5 --> DS6
  DS6 --> MCP0
  DS6 --> MCP1
  DS7["review_audit_continuations<br/>application/x-ndjson<br/>(protected)"]:::art
  PS3 --> DS7
  DS7 --> MCP0
  DS7 --> MCP1
  DS8["review_audit_metadata<br/>appsec-review/review-audit-publication/1<br/>(protected)"]:::art
  PS3 --> DS8
  DS8 --> MCP0
  DS8 --> MCP1
  DS9["review_cells<br/>appsec-review/cell-attempt-receipt/1<br/>(protected)"]:::art
  PS1 --> DS9
  DS9 --> MCP0
  DS9 --> MCP1
  DS10["review_decision_audit<br/>appsec-review/review-audit-manifest/1<br/>(protected)"]:::art
  PS3 --> DS10
  DS10 --> MCP0
  DS10 --> MCP1
  DS11["review_decision_bases<br/>appsec-review/decision-basis/1<br/>(protected)"]:::art
  PS3 --> DS11
  DS11 --> MCP0
  DS11 --> MCP1
  DS12["review_decisions<br/>appsec-review/review-decision/1<br/>(protected)"]:::art
  PS3 --> DS12
  DS12 --> MCP0
  DS12 --> MCP1
  DS13["review_packages<br/>appsec-review/review-package/7<br/>(artifact_only)"]:::art
  PS2 --> DS13
  DS13 --> MCP0
  DS13 --> MCP1
  DS14["review_verification_coverage<br/>appsec-review/verification-coverage/1<br/>(protected)"]:::art
  PS3 --> DS14
  DS14 --> MCP0
  DS14 --> MCP1
  DS15["scores_and_findings<br/>appsec-review/finding-package/2<br/>(artifact_only)"]:::art
  PS3 --> DS15
  DS15 --> MCP0
  DS15 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `scope` (2 tasks)

1. In `scope.accept_manifest`, resolve upstream SQLite index shards and optional
   `job_independent_review_club` neutral propositions (`verifier_handoffs`,
   `club_board_and_coverage`, `club_accounting_and_metrics`) via `Job.consumes`
   (`ctx.inputs(...)`, `ctx.sqlite_inputs(...)`, `ctx.read_json_inputs(...)`) from
   `jobs/<upstream>/*/current/out/`. Reject evaluator-root input, remove target-owned
   agent-guidance identities from cell scope, and classify each accepted source file's
   `disposition` (`test`, `vendored`, `generated`, `example` or `first_party`) against
   `settings.source_dispositions`.
2. In `scope.assemble_scope`, retain components, source/build languages, deterministically ordered
   `evidence_map` tuples and upstream scope gaps. Freeze the scope binding for all subsequent work.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `scope.accept_manifest` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L617`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L617) |
| W1 | `scope.assemble_scope` | **DET** | `1` / `application` | `scope.accept_manifest` | In-process / undeclared (`T-147`) · [`job.py#L671`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L671) |

### Step 2: `club_verification` (1 task)

1. In `club_verification.verify_propositions`, start immediately after `scope.accept_manifest`—overlapping
   `lead_review.teams` and `hunt_review.teams`—when `job_independent_review_club` published
   `verifier_handoffs`, `club_board_and_coverage`, and `club_accounting_and_metrics`.
2. Evaluate every `NeutralVerifierProposition` in parallel fresh blinded `independent_verifier`
   sessions (`independent-club-verifier-bridge/1`) using the shared SAST-blind
   `open_club_retrieval_core` (`proposition.verifier_view()` only, enforcing `verify_independence()`
   against `origin_actor_records` and `forbidden_markers`), with bounded SAST-blind scope-expansion
   re-verification up to `rounds.max_reanalysis_bounces`, and stage verified proposition results for
   the deterministic novelty join and downstream promotion (`independent-club-promoted-downstream/1`)
   at `publication`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `club_verification.verify_propositions` | **LLM** | `1` / `inference_teams` | `scope.accept_manifest` | In-process / undeclared (`T-147`) · [`job.py#L1947`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1947) |

### Step 3: `triage` (1 task)

1. In `triage.lead_severity`, apply `scope_leads` (`source_dispositions` and
   `lead_filters.stylistic`) before model triage and leave reported scanner severity intact. If
   configured off, publish the disabled triage record without invoking a model.
2. Otherwise collect in-scope unknown-severity leads, resolve bounded accepted source lines and run the
   audited severity triager with pinned CWE context and guidance.
3. With `first_check` on, ask about every in-scope lead that admission would leave out
   ([first check](../../operations/lead-severity-triage.md#first-check-of-every-lead)): one that looks real is admitted, one that needs more
   context gets a second look and is admitted when it stays undecided, one without an answer is recorded as unchecked. Excluded test and style leads are not sent.
4. Reuse only valid triage receipts. Unresolved leads stay unknown with a named coverage gap;
   triage affects routing, not claim confirmation.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `triage.lead_severity` | **LLM** | `1` / `application` | `scope.assemble_scope` | In-process / undeclared (`T-147`) · [`job.py#L684`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L684) |

### Step 4: `packages` (3 tasks)

Before lane assembly, `packages.plan_hunt_campaign` builds a bounded attack-surface brief from
accepted scope, leads, functions and entry points. A tool-free planner assigns missions and
priorities within the configured area/agent budget. Invalid, empty or unavailable plans fall
back to deterministic rank with `hunt_plan_unavailable:<code>`. The accepted plan orders hunt
selection in both lane manifests; `hunt_max_units` still caps packages, and unassigned/not-reached
areas remain coverage gaps. A mission is routing context, never evidence or a retrieval grant.

1. In `packages.assemble_lead_packages` and `packages.assemble_hunt_packages`, assemble the
   same accepted scope into separate lane manifests and select each lane's packages. Operation
   discovery (`graph_operations`) excludes `entry_point`/`sink_site` facts in non-`first_party`
   sources with one `skipped` behavior gap per disposition. Hunt unit assembly restricts candidate
   units to `first_party` files, writes unit-wide context, `unit-facets/2` and
   `hunt-facet-obligations/1` once per hunted unit under `unit-context/<sha256>.json`
   (`package-unit-context/2`), and references it by SHA-256 from each hunt partition
   (`appsec-review/review-package/7`, `package-view/5`); lead assembly records observations on
   non-`first_party` files and `lead_filters.stylistic` rules under `outside_review_scope` with
   explicit `exclusion` provenance, `source_dispositions` and `counts.dispositions`
   ([review scope](../../operations/inference-security-review.md#review-scope-source-dispositions-and-stylistic-observations)).
2. Bind bounded source slices, lead-family admission, operation questions and any admitted
   generated model context. Routing context does not replace original source/tool evidence.
3. Rank lead packages by effective severity and hunt packages by unit position (`review-unit-rank/6`,
   including `exposure:client-facing` and `trust:user-tainted` facet weights); retain caps,
   exclusions, missing strategy/specialist inputs and fallback scope.
4. Bind package content, dependency shard identities, assembly/admissibility/predicate-policy
   versions and accepted CWE set. Missing/stale CWE reference retains a fallback gap.
   Lead admission uses the configured reported/assessed severity basis (default `either`,
   critical/high, plus the KEV exception). Same-site leads can share a bounded cluster;
   `excluded-leads.json` retains omitted leads and their reasons rather than losing them at
   admission. Exact accepted ESBMC and CBMC seed context remains indirect bounded-analysis evidence.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `packages.plan_hunt_campaign` | **LLM** | `1` / `application` | `triage.lead_severity` | In-process / undeclared (`T-147`) · [`job.py#L778`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L778) |
| W4 | `packages.assemble_hunt_packages` | **LLM** | `1` / `application` | `packages.plan_hunt_campaign` | In-process / undeclared (`T-147`) · [`job.py#L1038`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1038) |
| W4 | `packages.assemble_lead_packages` | **DET** | `1` / `application` | `packages.plan_hunt_campaign` | In-process / undeclared (`T-147`) · [`job.py#L1038`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1038) |

### Step 5: `hunt_review` (1 task)

1. In `hunt_review.teams`, use the bounded `(strategy, persona)` hunt panel instead of the lead
   lane's red lenses. Keep operation/site scope and routing/coverage gaps explicit.
2. Normalize discovered hypotheses and apply hunt admission before streaming admitted claims via
   `CooperatingStagePipeline` and lock-free `AtomicMaildirSpool` into the cooperating blue,
   blind-verifier, selected-judge, and optional `max_reanalysis_bounces` (`reanalysis-ticket/1`)
   sequence.
3. Record explored, omitted, failed and no-claim work without claiming whole-file coverage.
   Seal the independent lane shard; the two lane units may execute concurrently.
   Concurrent lane B does not receive lane A's sealed claims; same-defect proposals reconcile
   at merge rather than forcing sequential review.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `hunt_review.teams` | **LLM** | `1` / `inference_teams` | `packages.assemble_lead_packages`, `packages.assemble_hunt_packages` | In-process / undeclared (`T-147`) · [`job.py#L1335`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1335) |

### Step 6: `lead_review` (1 task)

1. In `lead_review.teams`, commission packages in canonical order under the run-wide team semaphore,
   lane allocation and job/package budgets.
2. Run the configured red-team lenses, normalize proposals and evidence, and apply package-local
   admission/caps. Re-resolve every cited relation through its capability.
3. For each admitted claim, run the configured refuters plus a blind independent
   verifier with only the claim identity and original admissible context.
4. For policy-selected claims, run judges over anonymized, deterministically ordered red/blue
   positions. Judges record verdicts and relations but do not set claim state.
5. Account for bounded rounds, follow-up evidence requests, unlaunched work and every terminal
   cell. Seal the lane ledger and retained PoC bases/chain seeds. Handled failures can become
   gaps only while the runtime permits continuation; integrity failures propagate.

Defaults select one round, one analyst, one refuter and one verifier per team, with the verifier
using its own model profile. A configured later evidence round resolves pending obligations only
against already admitted package entities, retaining accepted shard/content identities and
fulfilled/unfulfilled accounting. Delivery of a citation is not satisfaction of its predicate.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `lead_review.teams` | **LLM** | `1` / `inference_teams` | `packages.assemble_lead_packages`, `packages.assemble_hunt_packages` | In-process / undeclared (`T-147`) · [`job.py#L1335`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1335) |

### Step 7: `merge` (1 task)

1. In `merge.claims`, verify both lane shards and package/entity memberships.
2. Merge normalized claims deterministically, recording duplicate proposal counts, possible
   duplicates, scope entities and verifier-independence records. Do not merge claims merely
   because their prose sounds similar.
3. Resolve affected entities through accepted source locations. A symbol inside a package's
   source file remains in scope even if its ID was not listed explicitly. A claim outside its
   proposing packages can be rehomed to an existing owning package with recorded provenance;
   unowned claims remain out of scope. This changes neither retrieval grants nor predicates.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `merge.claims` | **DET** | `1` / `application` | `lead_review.teams`, `hunt_review.teams` | In-process / undeclared (`T-147`) · [`job.py#L1448`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1448) |

### Step 8: `adjudicate` (1 task)

1. In `adjudicate.apply_policy`, require the merged ledger head to match the verified projection.
2. Apply the ordered policy: duplicate, out-of-scope, unresolved contradiction, direct
   contradiction, fully satisfied required predicates with independent verification, partial
   support, or insufficient evidence. When `settings.warrant_policy.enabled` is true (default
   `false`), enforce `predicate-warrant/1` subject/sink/operand/config binding (`WARRANT_POLICY_SHA256`)
   across R5 contradiction and required-predicate evaluation and record warrant continuations for
   `decision_audit`.
3. Only the full direct-predicate/independence condition yields `confirmed`. Partial support is
   `supported`; missing direct evidence and unresolved contradictions remain explicit gaps.
   Judge verdicts do not override this table.
4. Append deterministic transitions/adjudications to a sealed ledger shard.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W7 | `adjudicate.apply_policy` | **DET** | `1` / `application` | `merge.claims` | In-process / undeclared (`T-147`) · [`job.py#L1487`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1487) |

### Step 9: `scoring` (1 task)

1. In `scoring.score_claims`, score supported/confirmed claims with registered deterministic
   providers using re-resolved evidence factors and accepted tags.
2. Keep unknown factors, provider gaps and pinned CWE-class impact/reference limitations.
   Advisory CVSS/KEV context is not a target-specific exploit assessment; EPSS is not a scoring input.
3. With `scoring.assume_real = true` (the checked-in value) the technical severity rates the claimed
   problem as if it is real: verification counts as confirmed, and a missing factor takes its
   fixed low value instead of leaving the severity unrated
   ([details](../../operations/inference-security-review.md#rating-a-finding-as-if-it-is-real)).
4. Retain score packages and ledger events. A score does not alter claim state or fill missing
   evidence; final ship-block policy is evaluated separately.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W8 | `scoring.score_claims` | **DET** | `1` / `inference_score` | `adjudicate.apply_policy` | In-process / undeclared (`T-147`) · [`job.py#L1514`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1514) |

### Step 10: `attack_chains` (3 tasks)

1. The stable `attack_chains.compose_candidates` unit first checks existing, adjudicated findings'
   cited `dataflow_path` facts. It re-resolves the original content hash and reads ordered steps
   from the pinned graph shard. The checker records a contradictory endpoint only for an explicit
   recorded sink mismatch; absent anchors and conflicting evidence are limitations, not proof of
   refutation. It then pairs findings. A pair is considered only when a seed names it or its
   predicates plausibly chain, and a continuity source covers it. With at least two supported or
   confirmed findings and at least one such pair, composer cells (model calls) propose chains;
   otherwise no composer runs.
2. `refute_edges` and `verify_weakest_links` run their challenge cells on the proposed chains. With
   no candidate they make no model call and publish an empty manifest.
3. Publish the bounded static assessments in `finding_paths` on the protected chain manifest.
   Do not change claim state, severity or ship-block policy. Historical chain items are still
   verifiable under their original receipt and ledger contracts.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W9 | `attack_chains.compose_candidates` | **DET** | `1` / `inference_teams` | `scoring.score_claims` | In-process / undeclared (`T-147`) · [`job.py#L1551`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1551) |
| W10 | `attack_chains.refute_edges` | **DET** | `1` / `inference_teams` | `attack_chains.compose_candidates` | In-process / undeclared (`T-147`) · [`job.py#L1573`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1573) |
| W11 | `attack_chains.verify_weakest_links` | **LLM** | `1` / `inference_teams` | `attack_chains.refute_edges` | In-process / undeclared (`T-147`) · [`job.py#L1573`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1573) |

### Step 11: `completeness` (1 task)

1. In `completeness.audit`, record below-cutoff units, producer gaps, lead admission omissions and
   CWE-reference limitations.
2. Reconcile expected cells, terminal records and claims against the merged ledger. Prove exact
   chain-cell accounting separately, then exclude chain cells and chain gaps from base-review
   completeness. Compute the hunt coverage matrix and incomplete-gap ratio; a violated account
   is not clean completion.
3. Verify chain publication and pin ledger/projection hashes. Emit `COMPLETE`, `DEGRADED` or
   `EMPTY` review status from accounting, not from whether any model returned plausible prose.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W12 | `completeness.audit` | **DET** | `1` / `application` | `attack_chains.verify_weakest_links` | In-process / undeclared (`T-147`) · [`job.py#L1618`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1618) |

### Step 12: `publication` (3 tasks)

1. In `publication.publish_claim_ledger`, reverify accepted scope, package manifests, sealed
   shards and retained cell receipts. Require audited ledger/projection hashes to agree and
   write canonical ledger and projection bytes under `out/claim_ledger/` (plus
   `out/independent_club_verification/` when `job_independent_review_club` propositions were
   evaluated through `independent_club_bridge.py` using `open_club_retrieval_core` for SAST-blind
   depth-1 club follow-ups).
2. In `publication.publish_handoff`, re-audit exact accounting and require the published ledger
   bytes to reproduce from its shards. Validate findings/scores/coverage/chain references. Merge the rows of the
   severity and reachability filter into `out/issue_gate/` (`records.jsonl`, `summary.json`). In the lead
   accounting, a lead that was set aside has a disposition of its own (`set_aside:<reason>`): it is neither
   reviewed nor lost.
3. Publish finding packages only for supported/confirmed claims; label supported packages
   `not_independently_confirmed`. Partition confirmed packages into remediation intake and
   supported packages into verification backlog.
4. Evaluate ship-block policy from accepted state, scores, references and verifier distinctness.
   Preserve pending/unrated decisions. Separately select PoC candidates from eligible judge
   verdicts, configured technical-severity ratings and bases with resolving entry/path identities;
   neither selection nor judge agreement confirms a claim.
5. Write the inner review summary under `out/scores_and_findings/` with both lane-manifest hashes,
   ledger/projection, coverage, scores, findings, chain manifest (`out/attack_chains/`), triage
   summary and gaps.
6. Verify the executing attempt, accepted scope and full frozen-configuration identity.
   Project the decision audit from the existing lead, proposal, cell, adjudication and finding
   records without another model call or changes to the original decisions. Cell execution is its
   own stage; an execution result is not a fabricated semantic verdict.
7. Publish the audit descriptor, manifest, bounded record shards and reference continuations under
   `out/decision_audit/`, stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_inference_security_review/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`; upstream reads are not re-owned outputs. Disabled
   or capacity/input-unavailable projection produces a policy-bound unavailable descriptor, never
   invented records. Integrity failures reject the outer job publication.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W13 | `publication.publish_claim_ledger` | **DET** | `1` / `lifecycle` | `completeness.audit` | In-process / undeclared (`T-147`) · [`job.py#L1653`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1653) |
| W14 | `publication.compare_approved_questions` | **DET** | `1` / `inference_teams` | `publication.publish_claim_ledger` | In-process / undeclared (`T-147`) · [`job.py#L1689`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1689) |
| W15 | `publication.publish_handoff` | **SEAL** | `1` / `lifecycle` | `publication.compare_approved_questions`, `club_verification.verify_propositions` | In-process / undeclared (`T-147`) · [`job.py#L1728`](../../../src/appsec_review/jobs/job_inference_security_review/job.py#L1728) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | `optional` | `gap` |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | `required` | `reject` |
| `job_cbmc_analysis` | `cbmc_plan` | `appsec-review/cbmc-plan/1` | `optional` | `gap` |
| `job_cbmc_analysis` | `cbmc_results` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cbmc_analysis` | `cbmc_coverage` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cbmc_analysis` | `cbmc_summary` | `appsec-review/cbmc-summary/1` | `required` | `reject` |
| `job_cbmc_analysis` | `cbmc_raw` | `application/octet-stream` | `optional` | `gap` |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | `required` | `reject` |
| `job_change_context_analysis` | `operator_exports` | `application/json` | `optional` | `gap` |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | `required` | `reject` |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | `required` | `reject` |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | `required` | `reject` |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | `required` | `reject` |
| `job_review_data_indexing` | `accepted_input_summary` | `appsec-review/review-data-indexing-inputs/2` | `required` | `reject` |
| `job_review_data_indexing` | `cross_domain_links` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_data_indexing` | `index_manifest` | `appsec-review/retrieval-manifest/2` | `required` | `reject` |
| `job_review_data_indexing` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | `optional` | `gap` |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | `required` | `reject` |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | `required` | `reject` |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | `required` | `reject` |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_tm7` | `application/xml+tm7` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_otm` | `otm/0.2.0` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_sarif` | `application/sarif+json;version=2.1.0` | `optional` | `gap` |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | `required` | `reject` |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_review_package_assembly` | `review_packages` | `appsec-review/review-package-manifest/2` | `required` | `reject` |
| `job_document_issue_analysis` | `document_issue_ledger` | `appsec-review/document-issue-ledger/1` | `required` | `reject` |
| `job_document_issue_analysis` | `document_drift_issues` | `appsec-review/document-drift-issue/1` | `required` | `reject` |
| `job_document_issue_analysis` | `document_navigation` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_document_issue_analysis` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | `optional` | `gap` |
| `job_independent_review_club` | `club_board_and_coverage` | `appsec-review/independent-club-board/1` | `required` | `reject` |
| `job_independent_review_club` | `autonomous_followup_ledger` | `appsec-review/independent-club-followup-ledger/1` | `required` | `reject` |
| `job_independent_review_club` | `verifier_handoffs` | `appsec-review/independent-club-verifier-handoff/1` | `required` | `reject` |
| `job_independent_review_club` | `club_accounting_and_metrics` | `appsec-review/independent-club-accounting/1` | `required` | `reject` |
| `job_owasp_control_assessment` | `owasp_workbench` | `appsec-review/owasp-index-shard/1` | `required` | `reject` |
| `job_owasp_control_assessment` | `owasp_documents` | `appsec-review/owasp-workbench-result/1` | `required` | `reject` |
| `job_owasp_control_assessment` | `owasp_control_gaps` | `appsec-review/owasp-control-gap/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `accepted_scope` | `scope` | `appsec-review/inference-review-accepted-scope/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `attack_chains` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `bounded_club_records` | `publication` | `application/json` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `bounded_club_report` | `publication` | `appsec-review/bounded-club-report/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `claim_ledger` | `publication` | `appsec-review/ledger-event/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `independent_club_verification` | `publication` | `appsec-review/independent-club-verification/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `lead_triage` | `triage` | `application/json` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `review_audit_continuations` | `publication` | `application/x-ndjson` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `review_audit_metadata` | `publication` | `appsec-review/review-audit-publication/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `review_cells` | `lead_review` | `appsec-review/cell-attempt-receipt/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `review_decision_audit` | `publication` | `appsec-review/review-audit-manifest/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `review_decision_bases` | `publication` | `appsec-review/decision-basis/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `review_decisions` | `publication` | `appsec-review/review-decision/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `review_packages` | `packages` | `appsec-review/review-package/7` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `review_verification_coverage` | `publication` | `appsec-review/verification-coverage/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `scores_and_findings` | `publication` | `appsec-review/finding-package/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `attack_chains` | `{7 keys}` |
| `budgets` | `{10 keys}` |
| `decision_audit` | `{7 keys}` |
| `first_check` | `{11 keys}` |
| `hunting` | `{7 keys}` |
| `lanes` | `{11 keys}` |
| `lead_filters.stylistic` | `{'native_severities': ['style', 'performance', 'portability', 'information'], 'reason': 'cppcheck style, performance, portability and information checks (unusedStructMember, variableScope, constVariablePointer, constParameterPointer, unreadVariable, ...) are readability and maintainability findings', 'scanner': 'tool-cppcheck'}` |
| `models` | `{5 keys}` |
| `packages` | `{19 keys}` |
| `poc` | `{17 keys}` |
| `poc_candidates.accept_partly` | `true` |
| `poc_candidates.risk_ratings` | `[4 items]` |
| `ranking` | `{14 keys}` |
| `red_output` | `{11 keys}` |
| `result_cache` | `{5 keys}` |
| `retry` | `{5 keys}` |
| `roles` | `{2 keys}` |
| `rounds.max_active_claims` | `10000` |
| `rounds.max_attack_chains` | `50` |
| `rounds.max_rounds` | `1` |
| `rounds.stable_rounds_required` | `1` |
| `routing.persona_rule` | `persona-routing/2` |
| `routing.stack_rule` | `stack-routing/1` |
| `scoring` | `{6 keys}` |

### Model Usage & Guidance

[lead_triager](../../generated/guidance.md#roles-lead_triager) uses
[generalist](../../generated/guidance.md#personas-generalist) for unknown-severity routing;
[lead_first_checker](../../generated/guidance.md#roles-lead_first_checker) checks and rates every lead before packages are built, and
[pre_vetting_scorer](../../generated/guidance.md#roles-pre_vetting_scorer) rates every candidate issue before it is vetted.
[red_team_analyst](../../generated/guidance.md#roles-red_team_analyst) uses the package's routed
persona/stack for lead lenses; [hypothesis_hunter](../../generated/guidance.md#roles-hypothesis_hunter)
uses deterministic strategy/persona panel pairs for hunts. Selection follows accepted CWE/tags,
languages and available sources, not an arbitrary “security reviewer” persona.

[blue_team_refuter](../../generated/guidance.md#roles-blue_team_refuter) challenges effective controls
and reachability. [independent_verifier](../../generated/guidance.md#roles-independent_verifier)
uses a fresh blind context; model distinctness is measured separately.
[adjudication_judge](../../generated/guidance.md#roles-adjudication_judge) uses the generalist
viewpoint to assess anonymized positions, without state authority.
`attack_chains` runs the deterministic `finding_paths` check without a model, on the
`inference_teams` pool. [attack_chain_analyst](../../generated/guidance.md#roles-attack_chain_analyst)
proposes chains only when an eligible pair exists, and the chain refuter and weakest-link verifier
challenge what it proposed. The chain settings have no `max_challenge_cells`, `max_queries` or
`max_turns`; the cells use the limits of their role's model profile. Adjudication, scoring and
completeness are deterministic.

Exact personas and strategies are recorded in routing/cell receipts and selected through
[guidance procedures](../../architecture/guidance-procedures.md#selection-and-provenance).
The [worker contract](../../architecture/worker-prompt-contracts.md#dispatch-inventory) and cell
capability, not role prose, determine available evidence and permitted operations.

### Reading cell receipts

Use the admission summary to distinguish a tool the role never had from one removed for
lack of populated data. Compare `candidate_tool_count`, `admitted_tool_count`, and sorted
`omitted_unavailable_tools` with `dataset_availability_counts`, `query_sources`,
`attached_skills`, and `query_procedures`. These describe the grant, not actual tool use.

For a query call, distinguish a core timeout from an empty successful result. `gaps_truncated`
means the gap list was bounded; `oversized_item` and `narrowing_hint_emitted` describe the
result-size limit, and `shortened_row_bytes` is the whole size of a row that was shown shortened. Nonzero `capture_bytes_omitted` and `qualifiers_omitted` total the reported
omissions on returned syntax rows. Durations and cache warmth do not identify evidence.
Verifier attempts distinguish resolved evidence citations from gap citations (`X*`) and
record whether a declared conclusion was downgraded to `insufficient_evidence`. Gap citations
describe missing support, never positive evidence. The verifier result schema is unchanged.

### Reading request outcomes

The offline [decision quality summary](../../operations/smoke-scorecard.md#decision-quality) counts recorded
requests separately for `lead` and `hunt`. `original_requests` counts distinct submissions;
`obligations` counts their canonical questions. `coalesced_repeats` is the difference. The
`outcomes` and `reasons` histograms count each obligation once, not once per cell or round.
A separately superseded obligation still counts. Delivery does not establish satisfaction;
an answered question can support **or contradict** a claim.

The reader uses the accepted `default/current` publication. It reconstructs the two streams
from the sealed merged claim ledger, checking its receipt, each lane's digest and the event
chains. It never opens working ledger shards. Only sealed, hash-pinned lane documents can
supply additional obligation or warrant records. `warrant_outcomes` counts recorded warrant
results per relation, not questions or findings; `null` means unavailable, not zero. No warrant
is evaluated here and the reader adds no job setting.

Each lane's `transport.states` counts the `delivery_state` recorded on each distinct
`(receipt_id, artifact_sha256)` reference. Repeated identical references count once.
Conflicting records or a reference reused across obligations or lanes stop the summary.
`obligations_with_refs` and `obligations_without_refs` count questions, not receipts: one
question can have several references. The reader never follows them. A `delivered` reference
does not verify receipt contents, establish that anyone read them or answer the question.
Without a sealed, hash-bound obligation document, `transport` is `null` with a named gap;
a verified document with no references instead has an empty `states` histogram.

Check `available`, `partial` and `gaps` before comparing lanes. A verified empty stream has
zero recorded requests. An absent lane is omitted with a gap; requests lacking canonical
bindings retain their submission count but have unknown (`null`) obligation metrics.
Sealed obligation records alone give partial coverage when the merged ledger is unavailable.
Inconsistent bindings stop the summary. These counts say nothing about unrecorded work.

### Epistemic Gaps & Fail Gates

Review ledger gaps use the domain `GapClass` taxonomy; they are **not** `producer-gap/1` code
values. Handler summaries stream to `gaps.jsonl` as `appsec-review/producer-gap/1` via
[interchange](../../architecture/job-interchange.md) for producer counting, while the bound ledger
retains detailed cell/claim/predicate coverage.

| Emitted class or summary | Scope and walk meaning |
| --- | --- |
| `worker_gap`, `schema_error`, `authority_error`, `budget_gap` | Failed, invalid, refused or unlaunched cell/claim; terminal accounting does not mean investigation succeeded. |
| `routing_gap`, `coverage_gap` | Missing stack/persona/source strategy, specialist, below-hunt cutoff, admission omission, bounded rounds/follow-ups or upstream coverage. |
| `evidence_gap` | Unresolved/ambiguous citation, missing direct predicate evidence or unresolved contradiction. |
| `independence_gap` | Required verification independence was not established. |
| `score_gap` | Missing provider/factor evidence; do not map unrated to low severity. |
| `chain_gap` | Chain proposal/challenge/weakest-link coverage is qualified or incomplete. |
| `lead_triage`, `cwe_reference`, lane gap counts, `review_incomplete`, accounting violations, non-`COMPLETE` status | Handler summaries of unresolved severity/reference/lane/completeness facts; resolve to underlying receipts, not duplicate gap counts. |
| `decision_audit_<reason>: protected audit unavailable`, for example `decision_audit_max_records` or `decision_audit_max_input_bytes` | Protected trace projection is unavailable; the handler retains a descriptor and reports the limitation without changing existing finding decisions. |

The taxonomy also contains PoC-policy/execution and blocking integrity/publication classes; their
existence does not mean this job ran PoCs. Integrity errors block publication rather than being
accepted coverage. With the opt-in [first-error execution controller](../../../src/appsec_review/runtime/execution_safety.py)
active, failure reporting raises `ReviewStopped` at the first failure instead. Cancellation/admission
refusal is not successful coverage.
Every unexpected canonical or ledger cause stops the walk.

A step that faults is retried once. A second fault of the same step fails the job (`Job.stop_on_fault`):
nothing is sealed as `current`, and no job that needs its results starts. Independent jobs, also paid ones, go on. A package that failed
through the machine or our own code, not through a model answer, faults its step too. Fix the cause and restart
the same run ([recovery runbook](../../operations/recovery-repair.md#a-step-that-fails-twice)).

[T-150](../../TODO.md) is implemented as protected operational traceability, not new evidence or a
worker/MCP grant. Policy-disabled audit publication is explicitly unavailable but adds no audit
failure gap. Historical missing declarations are `legacy_unrecorded` to opted-in consumers;
present invalid declarations or unbound bytes fail verification. [T-151–T-156](../../TODO.md)
remain separate operation/evidence/coverage and stage-loss work.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `current` attempt bindings and SQLite shards with scope and both
   lane package manifests, including frozen `source_dispositions`, `lead_filters`, and optional
   `job_independent_review_club` proposition snapshots. Verify evidence-rule, guidance,
   CWE/reference and any generated-model bindings; distinguish supplied context from actual cell
   retrieval traces.
2. **B. Independent comparison:** Independently enumerate accepted scanner leads, `counts.dispositions`,
   `outside_review_scope` exclusions (`test`, `vendored`, `generated`, `example`, `stylistic`),
   admission partitions, `first_party` hunt units/operation anchors and expected cells. Reconcile launched/reused/
   unlaunched/terminal cells, no-claim work, proposals, duplicates and ledger claims. Resolve
   sampled finding predicates to original source/tool artifacts, recompute adjudication and
   scoring/ship-block partitions, and verify supported versus confirmed versus PoC-candidate
   memberships without using an answer key. Compare each audit population's expected, emitted,
   omitted and unavailable accounting separately against those original inputs and confirm that
   audit projection did not alter findings, scores or eligibility.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and then
   ledger gaps by class/subject/predicate; compare coverage-matrix cells, omissions and incomplete
   ratio with independent input counts. `EMPTY` or `DEGRADED` is not clean. Record every accepted
   cost and stop on unexpected causes.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   both package-manifest hashes, ledger/projection heads, finding/score/chain identities,
   lane/cell partitions and coverage. Record unverified investigation quality separately;
   a structural accounting pass is not findings-quality validation.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_inference_security_review/default/current` as a whole when its
`<16 KB` `status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and upstream
`current` attempt bindings match ([jobs and runtime](../../architecture/jobs-and-runtime.md)).
Topological `--restart-from-job` unlinks `current` on `job_inference_security_review` and
transitive descendants while keeping valid upstream `*/current` symlinks and historical
`attempt_<NNNN>` directories intact; any rerun executes all triage, hunting, package adjudication,
blinded club verification (`independent_club_bridge.py`), `finding_paths`,
`attack_chains`, and audit publication steps inside a fresh
`jobs/job_inference_security_review/default/attempt_<NNNN>/` directory without salvaging individual
failed or prior-attempt model cells, seals `out/` read-only (`chmod a-w`), and atomically flips
`current -> attempt_<NNNN>`. With answer reuse switched on (off by default), a new attempt of the
same run can take a recorded model answer for an exactly identical request; the answer is
validated again and no cell output is carried over
([recovery runbook](../../operations/recovery-repair.md)). Within an attempt, cell provenance binds semantic package content,
dependency shards, lane, claim, role/persona/stack/strategy, task input, round/delta, readable
evidence, guidance, model, capabilities, budgets, output schema and validator versions; bounded
within-attempt blue-cell memoization never shares prior answers with blind verifiers or judges.

Audit settings retain their own frozen policy identity within the resolved configuration; the
sidecar binds the original inner summary and source references while the published artifacts pin
the sidecar and its source closure
([audit contract](../../architecture/triage-verifier-enhancement.md#t-150-implementation-decisions-2026-11-13)).
See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[inference-security-review](../../architecture/inference-security-review.md#tuning-and-whole-job-recovery-job_inference_security_review).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/acceptance/test_prompt_competence.py::test_live_prompt_competence`<br>`tests/acceptance/review_behavior/test_behavioral_review.py` |
| `integration` | `tests/integration/job_inference_security_review/test_inference_security_review_jobrunner.py`<br>`tests/integration/review_behavior/test_package_join.py`<br>`tests/integration/test_review_consumer_acceptance.py` |
| `live` | _None declared_ |
| `unit` | `tests/test_bounded_club_settings.py`<br>`tests/unit/job_inference_security_review/test_bounded_comparison.py`<br>`tests/unit/job_inference_security_review/test_bounded_club_publication.py`<br>`tests/unit/job_inference_security_review/test_ordering_and_cardinality.py`<br>`tests/unit/job_inference_security_review/test_chain_seed_guidance.py`<br>`tests/review/test_attack_chain_job.py`<br>`tests/review/test_attack_chains.py`<br>`tests/review/test_bounded_cells.py`<br>`tests/review/test_discovery_competence.py`<br>`tests/review/test_execution_budget_wiring.py`<br>`tests/review/test_independence.py`<br>`tests/review/test_inference_review_schemas.py`<br>`tests/review/test_prompt_competence.py`<br>`tests/review/test_team_handler.py`<br>`tests/review/test_teams.py`<br>`tests/review/test_verifier_blindness.py`<br>`tests/test_inference_fixture_contracts.py`<br>`tests/test_inference_review_config.py`<br>`tests/test_review_guidance_execution.py`<br>`tests/unit/job_inference_security_review/test_contract.py::test_check_isolation_and_excluded_reject_evaluator_and_target_guidance`<br>`tests/unit/job_inference_security_review/test_contract.py::test_contract_datasets_topology_and_registry_parity`<br>`tests/unit/job_inference_security_review/test_contract.py::test_input_validator_rejects_mismatched_steps_tasks_and_untyped_settings`<br>`tests/unit/job_inference_security_review/test_contract.py::test_sources_index_names_and_package_works_tamper_guard`<br>`tests/unit/job_inference_security_review/test_contract.py::test_status_artifact_and_read_integrity_guards`<br>`tests/unit/job_inference_security_review/test_handlers.py`<br>`tests/unit/job_inference_security_review/test_judge_profiles.py`<br>`tests/unit/job_inference_security_review/test_t173_evidence_and_budgets.py`<br>`tests/unit/job_inference_security_review/test_stages_and_schemas.py`<br>`tests/unit/observability_findings/test_actionability_evidence.py`<br>`tests/unit/review/test_schema_set_messages.py`<br>`tests/unit/review_behavior/test_contract_and_view.py`<br>`tests/unit/review_behavior/test_coverage.py`<br>`tests/unit/review_behavior/test_handler_wiring.py`<br>`tests/unit/review_behavior/test_model_context.py`<br>`tests/unit/review_behavior/test_operations.py`<br>`tests/unit/review_behavior/test_publication_bindings.py`<br>`tests/unit/review_decision_audit_producer/test_adapter.py`<br>`tests/unit/review_decision_audit_producer/test_bounds.py`<br>`tests/unit/review_decision_audit_producer/test_capture.py`<br>`tests/unit/review_decision_audit_producer/test_integrity.py`<br>`tests/unit/review_decision_audit_producer/test_projection.py`<br>`tests/unit/review_decision_audit_producer/test_publication.py`<br>`tests/unit/review_decision_audit_producer/test_review_fixes.py`<br>`tests/unit/review_decision_audit_wiring/test_inference_handler.py`<br>`tests/unit/review_decision_audit_wiring/test_origin.py`<br>`tests/unit/review_obligations/test_pipeline_reconciliation.py`<br>`tests/unit/review_warrants/test_optin_wiring.py`<br>`tests/unit/review_warrants/test_pipeline_audit_wiring.py` |
