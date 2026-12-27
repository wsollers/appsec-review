---
title: "job_openvex_export — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_openvex_export"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_openvex_export — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 6 — Validate & Report | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_openvex_export.md`](../../operations/job_openvex_export.md) | **PDF Edition:** [`job_openvex_export.pdf`](../pdf/job_openvex_export.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_openvex_export` (`openvex_export`) |
| **Stage / Subsystem** | Stage 6 (Validate & Report) / `reporting and metrics` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 3 steps / 3 tasks (max workers: `1`) |
| **Accepted Inputs** | 29 artifacts (17 required, 12 optional) from 14 upstream producer(s) |
| **Published Datasets** | 5 datasets (0 indexed, 5 artifact-only) |
| **Downstream Consumers** | 0 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_final_publication_gate` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

The primary document exports all and only the accepted gate's publishable confirmed packages as
OpenVEX `affected` statements, one per package. A protected companion accounts for backlog and
withheld packages, evidence, scoring, shipment decisions and coverage. This projection cannot infer `fixed`,
`not_affected` or runtime exploitation; automatic tool authorship is not vendor attestation.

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
    UP0["job_inference_security_review<br/>13 artifacts (4 req / 9 opt)<br/>accepted_scope, lead_triage +11"]:::up
    UP1["job_dependency_intelligence<br/>3 artifacts (2 req / 1 opt)<br/>dependency_intelligence_handoff, sca_reachability +1"]:::up
    UP2["job_review_data_indexing<br/>2 artifacts (1 req / 1 opt)<br/>precomputed_products, validation_snapshot"]:::up
    UP3["job_artifact_security_analysis<br/>1 artifacts (1 req / 0 opt)<br/>artifact_security_observations"]:::up
    UP4["job_ci_configuration_analysis<br/>1 artifacts (1 req / 0 opt)<br/>ci_observations"]:::up
    UP5["job_clang_static_analysis<br/>1 artifacts (1 req / 0 opt)<br/>clang_static_observations"]:::up
    UP6["job_codeql_analysis<br/>1 artifacts (1 req / 0 opt)<br/>codeql_observations"]:::up
    UP7["job_evidence_collection<br/>1 artifacts (1 req / 0 opt)<br/>static_tool_observations"]:::up
    UP8["job_final_publication_gate<br/>1 artifacts (1 req / 0 opt)<br/>publication_gate_decisions"]:::up
    UP9["job_post_build_security_assessment<br/>1 artifacts (1 req / 0 opt)<br/>build_security"]:::up
    UP10["job_review_intake<br/>1 artifacts (1 req / 0 opt)<br/>review_intake"]:::up
    UP11["job_target_acquisition<br/>1 artifacts (1 req / 0 opt)<br/>target_acquisition"]:::up
    UP_MORE["+2 more upstream jobs<br/>(2 additional artifacts)"]:::up
  end

  subgraph JOB["job_openvex_export (3 steps · 3 tasks)"]
    ENGINE["job_openvex_export<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>5 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Terminal Output Surface"]
    DN0["Run Store / Operator Deliverables<br/>(no downstream DAG consumer)"]:::seal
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
    T0["verify_inputs<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_export["Step: export"]
    T1["assemble<br/>[DET] W1 · 1w · application"]:::DET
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
  PS1["Step: export"]:::step
  PS2["Step: load"]:::step
  DS0["openvex_dependency_accounting<br/>appsec-review/openvex-dependencies/1<br/>(protected)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["openvex_dependency_documents<br/>https://openvex.dev/ns/v0.2.0<br/>(protected)"]:::art
  PS1 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["openvex_documents<br/>https://openvex.dev/ns/v0.2.0<br/>(protected)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["openvex_export_accounting<br/>appsec-review/openvex-export-result/1<br/>(protected)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  DS4["openvex_verified_inputs<br/>appsec-review/openvex-verified-inputs/1<br/>(protected)"]:::art
  PS2 --> DS4
  DS4 --> MCP0
  DS4 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.verify_inputs`, require enabled typed settings and a valid attempt deadline.
   Resolve declared `Job.consumes` `Artifact`s (`PUBLICATION_GATE_DECISIONS` from
   `job_final_publication_gate`, `SCORES_AND_FINDINGS` and audit artifacts from
   `job_inference_security_review`, and optional upstream observation shards) via
   `ctx.inputs(...)` / `ctx.read_json_inputs(...)` from `jobs/<upstream>/*/current/out/<artifact>/`,
   verifying source scope, frozen configuration, finding partitions, and every certified binding.
2. Measure the input inventory and reprove it. Missing, stale, tampered or escaping inputs fail
   closed. Input-byte ceilings are not enforced: the legacy `max_artifact_bytes` and
   `max_total_input_bytes` settings remain in frozen configurations, but do not reject larger
   upstream `Artifact` files; hash-only inventory checks stream bytes rather than holding whole
   artifacts in memory. AAA-scale package and binding ceilings (`max_packages = 100000`,
   `max_bindings = 300000`), deadlines, and output-size limits still apply without silently
   skipping packages to make the export fit.
3. Verify and copy the pinned offline schema resources, upstream lock and license into this
   attempt, writing `openvex_verified_inputs` under
   `jobs/job_openvex_export/default/attempt_<NNNN>/out/openvex_verified_inputs/`; no network schema
   lookup occurs.

The optional dependency companion resolves the `SCA_REACHABILITY` (`sca_reachability`) `Artifact`
from `jobs/job_dependency_intelligence/*/current/out/sca_reachability/` when published.
When `job_dependency_intelligence` has no published `current` output, no companion is emitted; a
corrupted or mismatched `sca_reachability` payload whose snapshot or certified configuration
disagrees with the verified gate inputs fails closed.

This companion is separate from the confirmed-finding export. Its CVE decisions distinguish
`affected`, `not_affected` and `under_investigation`; `not_affected` requires an explicit
`unreachable_in_target` determination with complete, gap-free target coverage. Missing or
degraded evidence cannot supply that negative. The current bounded static source-use producer
retains its static-only coverage limitation, so absence of a call is not such a determination.
Both companion bytes and its resolved `Artifact` identity are rechecked at acceptance; its gaps
remain separate from the primary document's statement count.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.verify_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L371`](../../../src/appsec_review/jobs/job_openvex_export/job.py#L371) |

### Step 2: `export` (1 task)

1. In `export.assemble`, reprove the loaded inventory and schema copies. Check source/configuration
   identities and exact gate counts/bucket membership.
2. Derive product identity from reviewed repository identity, target snapshot and resolved
   configuration. Use the gate completion timestamp, not the current export clock.
3. Emit an `affected` statement for each `publishable` package. Retain all other packages as
   exclusions with `gate_verification_backlog` or `gate_withheld`, not alternate VEX statuses.
4. If no statements exist, emit result and companion only, with `document = null`.
   Otherwise emit canonical document bytes into `out/openvex_documents/` (and optional companion
   outputs into `out/openvex_dependency_documents/` and `out/openvex_dependency_accounting/`).
   Validate schema and semantic accounting with byte/size/hash verification.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `export.assemble` | **DET** | `1` / `application` | `load.verify_inputs` | In-process / undeclared (`T-147`) · [`job.py#L371`](../../../src/appsec_review/jobs/job_openvex_export/job.py#L371) |

### Step 3: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, reprove upstream `Artifact` inputs from `jobs/<upstream>/*/current/out/`
   and reassemble the expected export from the same frozen settings and exporter release.
2. Compare result identity and every emitted file under `attempt_<NNNN>/out/` byte for byte with
   the canonical assembly. For an empty export, reject even an unexpected document file or symlink.
3. Reprove inputs again and enforce the deadline. Write `openvex_export_accounting`, stream any
   inherited `appsec-review/producer-gap/1` records to `gaps.jsonl`, seal `attempt_<NNNN>`
   read-only (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`), and
   atomically flip `jobs/job_openvex_export/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `load.verify_inputs`, `export.assemble` | In-process / undeclared (`T-147`) · [`job.py#L371`](../../../src/appsec_review/jobs/job_openvex_export/job.py#L371) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_target_acquisition` | `target_acquisition` | `appsec-review/target-acquisition-job/2` | `required` | `reject` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | `required` | `reject` |
| `job_dependency_intelligence` | `sca_reachability` | `appsec-review/sca-reachability/1` | `optional` | `gap` |
| `job_final_publication_gate` | `publication_gate_decisions` | `appsec-review/final-publication-gate/2` | `required` | `reject` |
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

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `openvex_dependency_accounting` | `export` | `appsec-review/openvex-dependencies/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `openvex_dependency_documents` | `export` | `https://openvex.dev/ns/v0.2.0` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `openvex_documents` | `export` | `https://openvex.dev/ns/v0.2.0` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `openvex_export_accounting` | `acceptance` | `appsec-review/openvex-export-result/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `openvex_verified_inputs` | `load` | `appsec-review/openvex-verified-inputs/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `action_statement` | `Review and remediate the confirmed findings using the accompanying evidence; validate any fix before relying on it.` |
| `author` | `AppSec Review` |
| `author_kind` | `tool` |
| `enabled` | `true` |
| `max_action_bytes` | `8192` |
| `max_bindings` | `300000` |
| `max_document_bytes` | `33554432` |
| `max_identifier_bytes` | `2048` |
| `max_manifest_bytes` | `134217728` |
| `max_packages` | `100000` |
| `repository_iri` | `` |
| `role` | `Automated local application-security review` |
| `timeout_seconds` | `long_tool` |

### Epistemic Gaps & Fail Gates

Successful result gaps record inherited gate limitation IDs of kind `gap` plus
`openvex_no_publishable_confirmed_findings` when no publishable statement exists, streamed to
`jobs/job_openvex_export/default/attempt_<NNNN>/gaps.jsonl` as `appsec-review/producer-gap/1`
records. `no_statements` is accounted absence, not a clean-product declaration. `not_run`
limitations and the compile-only notice stay in companion context, not the export gap set.

`configuration_invalid`, `input_missing`, `input_stale`, `input_tampered`, `identity_conflict`,
`schema_invalid`, `semantic_invalid`, `bound_exceeded`, `timed_out`, `io_error` and
`internal_error` are failure-event reason values from `ExportFailureReason`, **not**
source-emitted producer-gap codes. They fail the attempt before `current` is updated; there is no
success-shaped partial export for corrupted inputs. Interpret canonical
[interchange outcomes](../../architecture/job-interchange.md) separately.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/job_final_publication_gate/*/current/out/` and
   `jobs/job_inference_security_review/*/current/out/` `Artifact` digests (plus optional
   `SCA_REACHABILITY`), source snapshot, full resolved configuration hash, semantic review settings
   and schema resource hashes with `openvex_verified_inputs`. Confirm author/action/source identity
   come from the frozen policy.
2. **B. Independent comparison:** Independently enumerate gate publishable IDs and require an
   exact one-to-one statement mapping. Check backlog/withheld exclusion totals and all package
   evidence/score references. Recompute product, timestamp and canonical document identities;
   zero eligible packages must mean no document, not an empty document called success.
3. **C. Gaps:** Compare `gaps.jsonl` (`appsec-review/producer-gap/1`), `status.json`
   (`appsec-review/instance-status/1`), and companion gap IDs with gate gap limitations.
   Account for no-statements explicitly; do not count `not_run` or nonexecution notices as new
   vulnerability evidence. Any failed verification stops the walk.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline with corpus namespace,
   gate/export digests, source/configuration identity, included/excluded IDs and statement counts
   under `jobs/job_openvex_export/default/current/out/`.

### Resume & Invalidation

There is no exporter-specific semantic cache or sub-job unit salvage. Each execution runs in a
fresh `jobs/job_openvex_export/default/attempt_<NNNN>/` directory, streaming input reproof across
upstream `*/current/out/` `Artifact`s, frozen settings, ten pinned schema/license/lock digests and
exporter release, sealing `chmod a-w`, and atomically flipping `current -> attempt_<NNNN>` only
when every verification passes.

Running `--restart-from-job` on `job_openvex_export` or any upstream dependency invokes
`prepare_topological_restart`, unlinking `current` on `job_openvex_export` and transitive
descendants while preserving historical `attempt_<NNNN>` directories for forensics and keeping
valid upstream `*/current` symlinks intact. See
[jobs and runtime](../../architecture/jobs-and-runtime.md), [recovery and repair](../../operations/recovery-repair.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[openvex-export](../../architecture/openvex-export.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/test_openvex_contracts.py`<br>`tests/test_openvex_inputs.py`<br>`tests/test_openvex_job_units.py`<br>`tests/test_openvex_metrics.py`<br>`tests/test_openvex_projection.py`<br>`tests/test_openvex_settings.py`<br>`tests/test_openvex_wiring.py`<br>`tests/unit/job_openvex_export/test_coverage_edges.py`<br>`tests/unit/job_openvex_export/test_dependency_publication.py` |
