---
title: "job_remediation_validation — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_remediation_validation"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_remediation_validation — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_remediation_validation.md`](../../operations/job_remediation_validation.md) | **PDF Edition:** [`job_remediation_validation.pdf`](../pdf/job_remediation_validation.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_remediation_validation` (`remediation_validation`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `review inference and guidance` |
| **Execution Mode** | LLM |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 16 artifacts (8 required, 8 optional) from 4 upstream producer(s) |
| **Published Datasets** | 2 datasets (0 indexed, 2 artifact-only) |
| **Downstream Consumers** | 2 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: profile · Models: profile · Specialized workers: 1 |
| **Dagster Predecessors** | `job_remediation_planning`, `job_poc_generation` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Validate an accepted inert remediation proposal through exact scratch application, independent
semantic assessment and, where commissioned and safe, before/after native syntax checks.
`build_checked` is not runtime proof, a fixed finding or a changed ship-block decision.
Generated regression specifications remain unexecuted.

The static artifact is `appsec-review/remediation-static-patch-validation/2`. It reports lexical
checks, Python-only AST parsing, detected function-name retention and added guard-like text.
Other languages have unknown syntax validity, not a clean AST. Function names do not prove
signature preservation; guard patterns do not prove dominance or a corrected sink. Supplied
patched text alone does not prove diff applicability; the job separately verifies exact edits.
This artifact can report only `static_checked` or `rejected`, retains its limitations and
`runtime_verified: false`, and cannot promote the independent semantic or native-build result.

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
    UP0["job_inference_security_review<br/>7 artifacts (3 req / 4 opt)<br/>accepted_scope, lead_triage +5"]:::up
    UP1["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP2["job_poc_generation<br/>2 artifacts (1 req / 1 opt)<br/>poc_generation_summary, poc_reproducers"]:::up
    UP3["job_remediation_planning<br/>2 artifacts (1 req / 1 opt)<br/>remediation_planning_summary, remediation_proposals"]:::up
  end

  subgraph JOB["job_remediation_validation (3 steps · 3 tasks)"]
    ENGINE["job_remediation_validation<br/>Mode: LLM<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>configured model<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>2 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN1["job_final_publication_gate<br/>2 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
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
    T0["verify_inputs<br/>[LLM] W0 · 1w · application"]:::LLM
  end
  subgraph S_assess["Step: assess"]
    T1["validate<br/>[LLM] W1 · 1w · inference_teams"]:::LLM
  end
  subgraph S_acceptance["Step: acceptance"]
    T2["publish_handoff<br/>[SEAL] W2 · 1w · lifecycle"]:::SEAL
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
  PS1["Step: assess"]:::step
  DS0["remediation_validation_receipts<br/>appsec-review/remediation-validation/1<br/>(protected)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["remediation_validation_summary<br/>appsec-review/remediation-validations/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.verify_inputs`, resolve declared `Job.consumes` `Artifact`s
   (`REMEDIATION_PLANNING_SUMMARY` and `REMEDIATION_PROPOSALS` from `job_remediation_planning`,
   `SCORES_AND_FINDINGS` from `job_inference_security_review`, and optional `BUILD_WORKSPACES`
   `kind="dir"` clumps from `job_language_build`) via `ctx.inputs(...)`,
   `ctx.read_json_inputs(...)`, and `ctx.dir_inputs(...)` under `jobs/<upstream>/*/current/out/<artifact>/`,
   verifying planning-to-review identity and that planning worked on exactly the findings in the
   [filtered issue stream](../../architecture/filtered-issue-stream.md).
2. Record bounded candidate/proposal counts and write an immutable `inputs.json` snapshot.
   Missing required upstream `Artifact`s or incompatible schemas fail the attempt.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.verify_inputs` | **LLM** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L251`](../../../src/appsec_review/jobs/job_remediation_validation/job.py#L251) |

### Step 2: `assess` (1 task)

1. In `assess.validate`, emit one outcome for every planning item. Missing proposals, and rows beyond
   a numeric `max_candidates` (shipped as `"all"`), remain `manual_validation_required` with explicit
   reasons. The shared dispatcher decides
   [how many items run at once](../../operations/job-tuning.md#how-many-calls-and-workers-run-at-once).
   `steps.assess.workers` (10) limits only the local work: copying, patching, compiling and the
   optional sandbox. An item gives its slot to another one while its reviewer runs.
2. Verify each plan, adjudication, evidence relations and source context against the accepted
   finding. Parse the exact patch; reject changed baseline hashes, fuzzy edits or invalid scope.
3. Re-admit the complete source context against validation's own `max_source_files`,
   `max_source_bytes` and `max_file_bytes`, even if planning used larger limits. Compare exact
   UTF-8 bytes, source hashes and build identities with the sealed `BUILD_WORKSPACES` clump.
   Refuse an over-budget context before source copying or model dispatch, with a named
   manual-validation reason; never truncate, normalize line endings or silently drop evidence.
   Require a single accepted build identity, distinct from an individual translation-unit
   command identity. Select the affected compile context from patch paths; unmodified related
   files in that same build do not make a proposal multi-build. Foreign-build contexts and
   executable build/tool configuration mutations still require manual validation.
4. Materialize bounded baseline and patched scratch workspaces. Apply exact declared edits only;
   verify untouched files and absence proofs. Check UTF-8 source policy, NUL bytes, new conflict
   markers and the declared edit set.
   Exact-patch baseline reads also enforce `max_file_bytes` before hashing, including during
   scope verification after source admission. Growth past the bound is refused, not fully read
   merely because an earlier admission fit the budget.
5. Ask the independent reviewer about the accepted invariant, evidence and patch. Missing/unresolved
   review is `inconclusive`; contradiction is `rejected`. A supported assessment permits
   `static_checked`, not an assertion of a successful fix.
6. Only if `native_syntax` is commissioned and every changed file is the accepted exact
   translation unit, compare identical pinned before/after syntax checks. Baseline failure is
   inconclusive; patched failure is rejected; unsafe replay needs manual validation.
   The command's cwd comes from the hash-bound protected compile row's recorded
   `working_directory`, mapped from `/workspace` or a canonical workspace-relative directory.
   Recipe build directories, relative include flags and source roots are not substitutes.
   Relative include options use that cwd; the source's own header directory is already
   workspace-relative and is not prefixed with the cwd a second time.
   Historical rows without a resolvable recorded cwd have no usable compile command; they
   retain an explicit source/command gap rather than an invented exact context.
   Both passing gives `build_checked`, with no linking or runtime regression.
   The adapter admits compiler exit `1` as a negative comparison result under first-error
   safety, not a review-wide stop or compile success. Abnormal exits, timeouts, transport and
   cleanup failures, and explicit cancellation still stop; `ReviewStopped` is never swallowed.
7. Always clean scratch state and retain cleanup/check receipts under
   `jobs/job_remediation_validation/default/attempt_<NNNN>/out/remediation_validation_receipts/`.
   Failed cleanup or compiler modification of source is an integrity failure. Preserve
   regression-compile and runtime dimensions as not performed rather than filling them with a
   passing value. Bounded compiler streams and outcome receipts live in the protected host-only
   `<item>/compiler-execution/<container>/` sibling of `scratch/`; each attempted phase in
   `build-comparison.json` binds those files through `execution_evidence` references. The receipt
   directory cannot overlap any container mount. Full baseline/patched manifest comparison remains
   exact, including `.appsec-*` additions or modifications.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `assess.validate` | **LLM** | `1` / `inference_teams` | `load.verify_inputs` | In-process / undeclared (`T-147`) · [`job.py#L667`](../../../src/appsec_review/jobs/job_remediation_validation/job.py#L667) |

### Step 3: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, reload upstream review and planning `Artifact`s from
   `jobs/<upstream>/*/current/out/` and require both digests to match `inputs.json`. Reverify
   review and validation/check/cleanup references.
2. Require exactly one ordered outcome for each planning finding triple; validate each document.
3. Write `out/remediation_validation_summary/remediation-validations.json`, stream row
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, seal `attempt_<NNNN>` read-only
   (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1` — `SKIPPED_NA`
   on empty intake), and atomically flip
   `jobs/job_remediation_validation/default/current -> attempt_<NNNN>`. Neither empty nor
   build-checked output modifies adjudication or shipment state.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `lifecycle` | `load.verify_inputs`, `assess.validate` | In-process / undeclared (`T-147`) · [`job.py#L803`](../../../src/appsec_review/jobs/job_remediation_validation/job.py#L803) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_inference_security_review` | `accepted_scope` | `appsec-review/inference-review-accepted-scope/1` | `required` | `reject` |
| `job_inference_security_review` | `lead_triage` | `application/json` | `optional` | `gap` |
| `job_inference_security_review` | `review_packages` | `appsec-review/review-package/7` | `optional` | `gap` |
| `job_inference_security_review` | `review_cells` | `appsec-review/cell-attempt-receipt/1` | `optional` | `gap` |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | `required` | `reject` |
| `job_inference_security_review` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | `optional` | `gap` |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | `required` | `reject` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_poc_generation` | `poc_generation_summary` | `appsec-review/poc-generation-handoff/2` | `required` | `reject` |
| `job_poc_generation` | `poc_reproducers` | `appsec-review/poc-provenance/2` | `optional` | `gap` |
| `job_remediation_planning` | `remediation_planning_summary` | `appsec-review/remediation-planning/1` | `required` | `reject` |
| `job_remediation_planning` | `remediation_proposals` | `appsec-review/remediation-plan/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `remediation_validation_receipts` | `assess` | `appsec-review/remediation-validation/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `remediation_validation_summary` | `acceptance` | `appsec-review/remediation-validations/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `adapters` | `native_syntax` |
| `bounds` | `{16 keys}` |
| `command_timeout_seconds` | `quick_tool` |
| `enabled` | `true` |
| `output_bytes` | `65536` |
| `reviewer` | `{8 keys}` |

### Model Usage & Guidance

The selected [remediation_reviewer](../../generated/guidance.md#roles-remediation_reviewer) receives
accepted evidence, the invariant and exact patch, independently of the planning conversation.
No persona or stack is selected. Its closed answer cites accepted relation IDs and classifies
semantic support, contradiction or uncertainty; it cannot change claim state or commission
runtime tests. See [worker contracts](../../architecture/worker-prompt-contracts.md#dispatch-inventory)
and [pinned guidance](../../architecture/guidance-procedures.md#selection-and-provenance).

### Epistemic Gaps & Fail Gates

Row and check reasons stream to `jobs/job_remediation_validation/default/attempt_<NNNN>/gaps.jsonl`
as `appsec-review/producer-gap/1` records; see
[job interchange](../../architecture/job-interchange.md).

| Reason or outcome | Scope and walk meaning |
| --- | --- |
| `remediation_validation:<claim>:candidate_bound_reached`, `proposal_unavailable` | Candidate never reached substantive validation. |
| `remediation_validation:<claim>:<status>` for non-`build_checked` status | Named candidate lacks the strongest commissioned compile-only result. |
| `run_owned_source_unavailable`, `multi_build_proposal_requires_manual_validation`, workspace-limit reason | Source or adapter scope unavailable. |
| `source_file_bound_reached`, `source_byte_bound_reached` | Complete accepted context exceeds validation's own source/file budget; no reviewer or compiler was dispatched. |
| `unsafe_build_configuration_mutation`, `patch_scope_not_covered_by_native_adapter`, `accepted_build_profile_uncommissioned`, `accepted_build_replay_unsafe` | Manual validation boundary, not a successful bypass. |
| `patch_rejected`, `static_patch_policy_failed`, `analyst_assessed_contradicted`, `patched_build_failed` | Proposal rejected; the original vulnerability claim is not refuted by this. |
| `independent_semantic_review_unavailable`, `analyst_assessed_unresolved`, `baseline_build_failed` | Inconclusive evidence, not proof the patch fails or succeeds. |
| `selected_static_checks_only`, `build_unavailable_static_checks_only` | Static/semantic subset only; inspect individual check states. |
| Inherited plan/source gaps | Retain planning coverage limitations. |

The runtime-regression policy notice and uncommissioned regression compilation are explicit check
dimensions, not invented producer-gap codes. Integrity failures block flipping `current`.
Cross-revision fixed-state verification is separately tracked by [T-061/T-074](../../TODO.md);
this compile-only job does not implement that verdict.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/{job_inference_security_review,job_remediation_planning,job_language_build}/*/current/out/`
   `Artifact` digests, finding/adjudication identities, patch/source hashes, build command/image
   identity and configured adapters with `inputs.json`.
2. **B. Independent comparison:** Independently enumerate planning items and require one validation
   row each. Compare exact edits and scratch manifests with the sealed baseline; inspect semantic
   citations and before/after compiler receipts. Require identical compiler conditions, unchanged
   original source, successful cleanup and explicit nonexecution dimensions.
3. **C. Gaps:** Reconcile `gaps.jsonl` (`appsec-review/producer-gap/1`) records with row reasons
   and each check's status. Distinguish baseline failure, patch failure, manual policy boundary and
   static-only coverage. Stop on unexpected causes; `build_checked` never substitutes for runtime
   proof.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   plan/validation hashes, outcome partition and per-check evidence under
   `jobs/job_remediation_validation/default/current/out/`. Preserve the unchanged review state and
   shipment decisions in the comparison.

### Resume & Invalidation

No standalone validation semantic cache or sub-job unit salvage is implemented. Each execution runs
in a fresh `jobs/job_remediation_validation/default/attempt_<NNNN>/` directory with clean scratch
trees, reloads upstream `*/current/out/` `Artifact`s at publication, seals `attempt_<NNNN>`
read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.
When the operator switches it on, a restarted attempt can take a
[recorded model answer](../../operations/recovery-repair.md#reusing-paid-answers-after-a-restart) for an identical
reviewer request; copies, checks and publication still run in full.

Running `--restart-from-job` on `job_remediation_validation` or an upstream dependency invokes
`prepare_topological_restart`, unlinking `current` on `job_remediation_validation` and transitive
descendants while preserving historical `attempt_<NNNN>` directories for forensics and keeping
upstream `*/current` symlinks intact.

The capture serializer `src/appsec_review/jobs/job_language_build/native.py` is mounted application
source (`PYTHONPATH=/opt/app/src` in [`deploy/dagster/Dockerfile`](../../../deploy/dagster/Dockerfile)
and [`compose.yaml`](../../../deploy/dagster/compose.yaml)), deployed via signed-source reload at an
explicit run boundary without rewriting immutable compile rows, whereas changes to
`containers/tools/native-cpp/native.py` ([Dockerfile](../../../containers/tools/native-cpp/Dockerfile))
require a `tool-native-cpp` image rollout. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md) and
[remediation](../../operations/remediation.md).

### In-memory patch checks

C++ numeric digit separators are recognized as numeric tokens rather than character quotes;
character/string closure, comment stripping and prohibited-call checks remain separate lexical
checks, not a C++ parser or compiler verdict. The production job still uses `apply_exact` and
passes `after_text` to its static validator.

The exported `apply_unified_diff_in_memory` helper is a separate, nonexecuting API, not the
production job's application path. It anchors zero-context insertions after the named old
line, checks both old/new ranges and counts, preserves line endings and explicit no-final-newline
markers, and refuses truncated hunk records or overlapping/mismatched context. An unterminated
patch payload is not an implicit no-final-newline marker. Passing its unit tests does not establish
that a live validation job used unified diffs.

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/test_remediation_jobs.py::test_real_runner_publishes_build_checked_without_changing_original_state_or_shipment` |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_remediation_validation/test_source_context.py`<br>`tests/unit/job_remediation_validation/test_patch_lexical_edges.py`<br>`tests/test_cpp_memory_safety_rules.py`<br>`tests/test_remediation_compiler.py`<br>`tests/test_remediation_models.py`<br>`tests/test_remediation_patches.py`<br>`tests/unit/job_remediation_validation/test_coverage_edges.py`<br>`tests/unit/job_remediation_validation/test_execution_receipts.py` |
