---
title: "job_final_publication_gate — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_final_publication_gate"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_final_publication_gate — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_final_publication_gate.md`](../../operations/job_final_publication_gate.md) | **PDF Edition:** [`job_final_publication_gate.pdf`](../pdf/job_final_publication_gate.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_final_publication_gate` (`final_publication_gate`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `reporting and metrics` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 43 artifacts (22 required, 21 optional) from 20 upstream producer(s) |
| **Published Datasets** | 1 datasets (0 indexed, 1 artifact-only) |
| **Downstream Consumers** | 4 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_dossier_publication`, `job_source_only_judgment` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Certify a publication partition over the accepted inference review and commissioned completion
artifacts. Confirmed findings may be publishable, supported findings remain an unconfirmed
verification backlog, and unverifiable referenced outcome classes are withheld. The gate does
not re-adjudicate claims, recompute scores, change shipment decisions or certify runtime proof.

It also writes `review_scope`: what the reports say about the issues that weren't examined further, and about the
OWASP controls. This is only shown. It changes no decision of the gate.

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
    UP0["job_inference_security_review<br/>14 artifacts (4 req / 10 opt)<br/>accepted_scope, lead_triage +12"]:::up
    UP1["job_independent_review_club<br/>4 artifacts (4 req / 0 opt)<br/>club_board_and_coverage, autonomous_followup_ledger +2"]:::up
    UP2["job_poc_generation<br/>3 artifacts (1 req / 2 opt)<br/>poc_generation_summary, poc_writer_cells +1"]:::up
    UP3["job_remediation_planning<br/>2 artifacts (1 req / 1 opt)<br/>remediation_planning_summary, remediation_proposals"]:::up
    UP4["job_remediation_validation<br/>2 artifacts (1 req / 1 opt)<br/>remediation_validation_summary, remediation_validation_receipts"]:::up
    UP5["job_review_data_indexing<br/>2 artifacts (1 req / 1 opt)<br/>precomputed_products, validation_snapshot"]:::up
    UP6["job_artifact_security_analysis<br/>1 artifacts (1 req / 0 opt)<br/>artifact_security_observations"]:::up
    UP7["job_ci_configuration_analysis<br/>1 artifacts (1 req / 0 opt)<br/>ci_observations"]:::up
    UP8["job_clang_static_analysis<br/>1 artifacts (1 req / 0 opt)<br/>clang_static_observations"]:::up
    UP9["job_codeql_analysis<br/>1 artifacts (1 req / 0 opt)<br/>codeql_observations"]:::up
    UP10["job_dependency_intelligence<br/>1 artifacts (1 req / 0 opt)<br/>native_advisory_observations"]:::up
    UP11["job_dossier_publication<br/>1 artifacts (1 req / 0 opt)<br/>dossier_publications"]:::up
    UP_MORE["+8 more upstream jobs<br/>(10 additional artifacts)"]:::up
  end

  subgraph JOB["job_final_publication_gate (3 steps · 3 tasks)"]
    ENGINE["job_final_publication_gate<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>1 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_detailed_finding_report<br/>1 artifact(s)"]:::down
    DN1["job_final_report_publication<br/>1 artifact(s)"]:::down
    DN2["job_openvex_export<br/>1 artifact(s)"]:::down
    DN3["job_results_repository_push<br/>1 artifact(s)"]:::down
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

  subgraph S_load["Step: load"]
    T0["verify_review<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_gate["Step: gate"]
    T1["classify<br/>[SEAL] W1 · 1w · application"]:::SEAL
  end
  subgraph S_acceptance["Step: acceptance"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · application"]:::SEAL
  end
  T0 --> T2
  T1 --> T2
  T0 --> T1
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: acceptance"]:::step
  DS0["publication_gate_decisions<br/>appsec-review/final-publication-gate/2<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.verify_review`, resolve `job_inference_security_review` outputs via `Job.consumes`
   (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   `jobs/job_inference_security_review/*/current/out/` and reverify the review from bound bytes,
   including ledger, projection, packages, scores, evidence and coverage; enforce the package
   bound. Retain each verified package-manifest unit context as a run-relative path/hash binding,
   including contexts shared across packages; do not inline its contents. Explicitly verify the
   decision audit and its declared original scanner/control sources, retaining all certified pins.
   A review from before the audit existed is `legacy_unrecorded`; a present wrong schema/authority
   fails. Read the recorded gaps of `job_review_data_indexing` for missing or stale reference feeds.
2. Read and bind the frozen configuration. Determine enabled completion producers from it;
   attack-chain work is always part of the accepted review. An explicit PoC upstream binding also
   commissions that otherwise optional producer.
3. Verify attachments (`job_dossier_publication`, `job_poc_generation`, `job_remediation_planning`,
   `job_remediation_validation`) from `jobs/<upstream>/*/current/out/` and their exact
   review/finding identities. Reject missing enabled producer artifacts under `Job.consumes` and
   reject corrupt, mismatched or unbound attachments. Disabled producers are not silently
   discovered as evidence. Bind the results of
   [`job_lean_finding_verification`](../../operations/job_lean_finding_verification.md) and
   [`job_source_only_judgment`](../../operations/job_source_only_judgment.md) as well, so the reports can show them. No
   gate decision reads their verdicts.
4. Write the verified snapshot inside `jobs/job_final_publication_gate/default/attempt_<NNNN>/`
   with capabilities, attachments, every binding and only a sanitized audit availability/population
   summary. Add the frozen-configuration binding idempotently; conflicting hashes fail rather than
   being overwritten.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.verify_review` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L146`](../../../src/appsec_review/jobs/job_final_publication_gate/job.py#L146) |

### Step 2: `gate` (1 task)

1. In `gate.classify`, preserve each accepted claim state and ship-block result.
2. Withhold a package if its referenced PoC outcome or attack-chain identity is unavailable.
   Otherwise place confirmed intake in `publishable` and supported intake in
   `verification_backlog`. Reject a package outside its accepted partition.
3. Count exact, disjoint buckets. Derive ordered limitations from review/lane completeness,
   ledger gaps, coverage, scores, independence, duplicate pairs and completion capability status.
   Add audit availability/partial-population limitations without exposing raw audit narratives
   or changing finding, score, ship-block or PoC decisions. Keep `gap`, `not_run` and `notice` distinct.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `gate.classify` | **SEAL** | `1` / `application` | `load.verify_review` | In-process / undeclared (`T-147`) · [`job.py#L270`](../../../src/appsec_review/jobs/job_final_publication_gate/job.py#L270) |

### Step 3: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, recompute classification from the verified review and require
   exact equality with the stored classification, including packages, buckets, counts and limitations.
   Rebuild the gate document and reverify the loaded snapshot.
2. Validate its schema and require bucket totals to equal the package count. The shared certificate
   reader also requires unique package IDs, exact per-bucket membership/counts, and buckets and
   withholding reasons consistent with certified package states and attachments.
3. Write the `publication_gate_decisions` artifact under `out/publication_gate_decisions/`, stream
   only limitations of kind `gap` as canonical `appsec-review/producer-gap/1` records to
   `gaps.jsonl` (notices do not turn into execution claims or clean-target proof), write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal `attempt_<NNNN>/` read-only
   (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.verify_review`, `gate.classify` | In-process / undeclared (`T-147`) · [`job.py#L277`](../../../src/appsec_review/jobs/job_final_publication_gate/job.py#L277) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_data_indexing` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | `optional` | `gap` |
| `job_inference_security_review` | `accepted_scope` | `appsec-review/inference-review-accepted-scope/1` | `required` | `reject` |
| `job_inference_security_review` | `lead_triage` | `application/json` | `optional` | `gap` |
| `job_inference_security_review` | `review_packages` | `appsec-review/review-package/7` | `optional` | `gap` |
| `job_inference_security_review` | `review_cells` | `appsec-review/cell-attempt-receipt/1` | `optional` | `gap` |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | `required` | `reject` |
| `job_inference_security_review` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | `optional` | `gap` |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | `required` | `reject` |
| `job_inference_security_review` | `review_audit_metadata` | `appsec-review/review-audit-publication/1` | `optional` | `gap` |
| `job_inference_security_review` | `review_decision_audit` | `appsec-review/review-audit-manifest/1` | `optional` | `gap` |
| `job_inference_security_review` | `review_decisions` | `appsec-review/review-decision/1` | `required` | `reject` |
| `job_inference_security_review` | `review_verification_coverage` | `appsec-review/verification-coverage/1` | `optional` | `gap` |
| `job_inference_security_review` | `review_decision_bases` | `appsec-review/decision-basis/1` | `optional` | `gap` |
| `job_inference_security_review` | `review_audit_continuations` | `application/x-ndjson` | `optional` | `gap` |
| `job_inference_security_review` | `independent_club_verification` | `appsec-review/independent-club-verification/1` | `optional` | `gap` |
| `job_independent_review_club` | `club_board_and_coverage` | `appsec-review/independent-club-board/1` | `required` | `reject` |
| `job_independent_review_club` | `autonomous_followup_ledger` | `appsec-review/independent-club-followup-ledger/1` | `required` | `reject` |
| `job_independent_review_club` | `verifier_handoffs` | `appsec-review/independent-club-verifier-handoff/1` | `required` | `reject` |
| `job_independent_review_club` | `club_accounting_and_metrics` | `appsec-review/independent-club-accounting/1` | `required` | `reject` |
| `job_poc_generation` | `poc_generation_summary` | `appsec-review/poc-generation-handoff/2` | `required` | `reject` |
| `job_poc_generation` | `poc_writer_cells` | `appsec-review/poc-writer-receipt/1` | `optional` | `gap` |
| `job_poc_generation` | `poc_reproducers` | `appsec-review/poc-provenance/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_remediation_planning` | `remediation_planning_summary` | `appsec-review/remediation-planning/1` | `required` | `reject` |
| `job_remediation_planning` | `remediation_proposals` | `appsec-review/remediation-plan/1` | `optional` | `gap` |
| `job_remediation_validation` | `remediation_validation_summary` | `appsec-review/remediation-validations/1` | `required` | `reject` |
| `job_remediation_validation` | `remediation_validation_receipts` | `appsec-review/remediation-validation/1` | `optional` | `gap` |
| `job_dossier_publication` | `dossier_publications` | `appsec-review/dossier-publication/1` | `required` | `reject` |
| `job_lean_formalization` | `lean_formalization_summary` | `appsec-review/lean-formalization-summary/1` | `optional` | `gap` |
| `job_lean_finding_verification` | `lean_finding_verification_summary` | `appsec-review/lean-finding-verification-summary/1` | `optional` | `gap` |
| `job_lean_finding_verification` | `lean_finding_results` | `appsec-review/lean-finding-result/1` | `optional` | `gap` |
| `job_lean_finding_verification` | `lean_finding_witnesses` | `appsec-review/lean-counterexample-witness/1` | `optional` | `gap` |
| `job_source_only_judgment` | `source_only_judgment_summary` | `appsec-review/source-only-judgment-summary/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `publication_gate_decisions` | `acceptance` | `appsec-review/final-publication-gate/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `enabled` | `true` |
| `max_packages` | `100000` |

### Epistemic Gaps & Fail Gates

The classifier emits limitation IDs, and `gap` limitations stream to `gaps.jsonl` as
`appsec-review/producer-gap/1` via [interchange](../../architecture/job-interchange.md) with no
source-supplied retryability override.

| Limitation IDs or reason | Scope and walk meaning |
| --- | --- |
| `review_degraded`, `review_empty`, `review_incomplete`, `lane_degraded` | Review/lane completion; emptiness or failed coverage is never clean. |
| `jobs_lost` | Optional jobs that failed twice, each with what was not checked because of it. The review went on without their results. The [recovery runbook](../../operations/recovery-repair.md#a-step-that-fails-twice) lists the optional jobs. |
| `gaps_recorded`, `coverage_incomplete` | Ledger gap classes and nonreviewed hunt-coverage rows. |
| `packages_not_checked` | Packages of the inference review, the review club or the OWASP assessment that the model provider gave no answer about, also when asked again, and in how many attempts if more than one ([rule](../../operations/recovery-repair.md#when-the-model-provider-gives-no-answer)). |
| `claims_not_scored` | Claims were held and not vetted because they have no severity rating (`claim_scoring_unrated`, `claim_scoring_unfinished` and the same for the club). The statement repeats those gap texts of the review, and the count is their number. |
| `pending_distinct_verification` | Finding cannot receive the stronger shipment disposition without required independent verification. |
| `technical_severity_unrated`, `decision_pending`, `findings_without_scores` | Missing scoring or decision evidence, not low severity. |
| `withheld_packages`, `possible_duplicates` | Referenced outcome class unavailable, or unresolved duplicate pair. |
| `repeated_patterns` | Further sites of a repeated scanner pattern were reviewed only through their group's representatives. The count is those further sites; the statement names the groups that repeat a supported or confirmed claim. |
| `reference_feed_unavailable`, `reference_feed_stale` | OSV, NVD, KEV, EPSS or MITRE data was missing or out of date when `job_review_data_indexing` built its reference products. Missing severity is not low severity. |
| `poc_generation_gap`, `attack_chains_gap`, `remediation_planning_gap`, `remediation_validation_gap`, `dossiers_gap` | Accepted completion capability has gaps/omissions. |
| `poc_lane_not_run`, `attack_chain_composition_not_run`, `remediation_planning_not_run`, `remediation_validation_not_run`, `dossiers_not_run` | `not_run` limitations when the capability is policy-skipped; not converted to handler gaps. |
| `compile_only_nonexecution` | Notice: generated PoCs, controls and remediation regressions were not executed. |
| `decision_audit_not_run` | Policy-disabled or historical unrecorded audit; a `not_run` limitation, not a clean trace. |
| `decision_audit_unavailable`, `decision_audit_partial` | Capacity/input limitation or incomplete populations. Partial counts are affected population classes, not a sum of unlike records. |
| `decision_audit_scope` | Notice: traceability is not complete investigation, independent verification or target safety. |

Withheld reasons are `poc_outcome_unavailable` and `attack_chain_unavailable`. Corrupt referenced
bytes or failed enabled-input resolution are errors, not withheld-success substitutes.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare consumed `job_inference_security_review` and commissioned-producer
   `current` attempt bindings and hashes with verified artifacts; verify frozen configuration,
   explicit PoC commission, the complete attachment binding set and certified audit/source pins.
2. **B. Independent comparison:** Independently enumerate the accepted review's confirmed and
   supported partitions. Reconcile every finding-package ID into exactly one gate bucket, compare
   hashes and unchanged state/score/ship-block values, and resolve each withheld reason against the
   accepted PoC/chain manifests. Compare the sanitized audit limitations with the verified
   population accounting while confirming unchanged public finding decisions.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and compare
   limitation IDs/counts with ledger gaps, coverage rows, score absence and completion omissions.
   Record `not_run` and notices separately; stop for unconfirmed expected causes.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline with corpus namespace, gate
   hash, input hashes, bucket memberships and limitation counts. A later partition diff must
   identify the changed accepted evidence, not merely a different display status.

### Resume & Invalidation

There is no model, gate-specific semantic cache, or sub-job unit salvage. `ResumePlanner` reuses
`jobs/job_final_publication_gate/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match ([jobs and runtime](../../architecture/jobs-and-runtime.md)). Topological `--restart-from-job`
unlinks `current` on `job_final_publication_gate` and transitive descendants while keeping valid
upstream `*/current` symlinks and historical `attempt_<NNNN>` directories intact; any rerun
executes in full inside a fresh `jobs/job_final_publication_gate/default/attempt_<NNNN>/` directory
and rechecks the snapshot at publication, seals `out/` read-only (`chmod a-w`), and atomically
flips `current -> attempt_<NNNN>`. Snapshot consumers rehash retained unit contexts and certified
bindings so missing or altered bytes fail closed without consulting live pointers;
development-tainted upstream artifacts are refused certification here even in `-dev` profiles. The
public gate remains `/2`; the [current report `/4`](../../operations/final-report.md#domain-coverage-and-unknown-measurements-t-5088)
changes metric representation, not gate certification. See
[job-local operational tuning](../../operations/job-tuning.md) and
[final-report](../../operations/final-report.md#tuning-and-whole-job-recovery-job_final_publication_gate).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/test_final_report.py::test_gate_accounts_for_every_package_in_exactly_one_bucket` |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/test_completion_publication.py`<br>`tests/test_gate_snapshot.py`<br>`tests/unit/job_final_publication_gate/test_snapshot_custody.py`<br>`tests/unit/job_final_publication_gate/test_classify_and_verify.py`<br>`tests/unit/job_final_publication_gate/test_contract_and_settings.py`<br>`tests/unit/job_final_publication_gate/test_job_and_attachments.py`<br>`tests/unit/review_decision_audit_wiring/test_classification.py`<br>`tests/unit/review_decision_audit_wiring/test_gate_handler.py` |
