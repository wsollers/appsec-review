---
title: "openvex_export"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_openvex_export"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# openvex_export

## Purpose

The primary document exports all and only the accepted gate's publishable confirmed packages as
OpenVEX `affected` statements, one per package. A protected companion accounts for backlog and
withheld packages, evidence, scoring, shipment decisions and coverage. This projection cannot infer `fixed`,
`not_affected` or runtime exploitation; automatic tool authorship is not vendor attestation.

<!-- generated:begin job=job_openvex_export -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

openvex_export

Job: `job_openvex_export`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_openvex_export/job.py#L373) |
| `export` | `export.assemble` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_openvex_export/job.py#L373) |
| `load` | `load.verify_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_openvex_export/job.py#L373) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_target_acquisition` | `target_acquisition` | `appsec-review/target-acquisition-job/2` | current_out | required | reject |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | current_out | required | reject |
| `job_dependency_intelligence` | `sca_reachability` | `appsec-review/sca-reachability/1` | current_out | optional | gap |
| `job_library_reachability` | `library_reachability_summary` | `appsec-review/library-reachability/1` | current_out | optional | gap |
| `job_library_reachability` | `library_vulnerabilities` | `appsec-review/library-vulnerability/1` | current_out | optional | gap |
| `job_final_publication_gate` | `publication_gate_decisions` | `appsec-review/final-publication-gate/2` | current_out | required | reject |
| `job_inference_security_review` | `accepted_scope` | `appsec-review/inference-review-accepted-scope/1` | current_out | required | reject |
| `job_inference_security_review` | `lead_triage` | `application/json` | current_out | optional | gap |
| `job_inference_security_review` | `review_packages` | `appsec-review/review-package/7` | current_out | optional | gap |
| `job_inference_security_review` | `review_cells` | `appsec-review/cell-attempt-receipt/1` | current_out | optional | gap |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | current_out | required | reject |
| `job_inference_security_review` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | current_out | optional | gap |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | current_out | required | reject |
| `job_inference_security_review` | `review_audit_metadata` | `appsec-review/review-audit-publication/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decision_audit` | `appsec-review/review-audit-manifest/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decisions` | `appsec-review/review-decision/1` | current_out | required | reject |
| `job_inference_security_review` | `review_verification_coverage` | `appsec-review/verification-coverage/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decision_bases` | `appsec-review/decision-basis/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_audit_continuations` | `application/x-ndjson` | current_out | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_library_reachability` | `library_reachability_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_data_indexing` | `precomputed_products` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_data_indexing` | `validation_snapshot` | `appsec-review/validation-snapshot/2` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `openvex_dependency_accounting` | `export` | `appsec-review/openvex-dependencies/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `openvex_dependency_documents` | `export` | `https://openvex.dev/ns/v0.2.0` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `openvex_documents` | `export` | `https://openvex.dev/ns/v0.2.0` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `openvex_export_accounting` | `acceptance` | `appsec-review/openvex-export-result/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `openvex_verified_inputs` | `load` | `appsec-review/openvex-verified-inputs/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | None declared |
| live | None declared |
| unit | `tests/test_openvex_contracts.py`<br>`tests/test_openvex_inputs.py`<br>`tests/test_openvex_job_units.py`<br>`tests/test_openvex_metrics.py`<br>`tests/test_openvex_projection.py`<br>`tests/test_openvex_settings.py`<br>`tests/test_openvex_wiring.py`<br>`tests/unit/job_openvex_export/test_coverage_edges.py`<br>`tests/unit/job_openvex_export/test_dependency_publication.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_final_publication_gate`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_openvex_export"]
  producer0["job_target_acquisition"]
  input0["target_acquisition"]
  input_schema0["appsec-review/target-acquisition-job/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_intake"]
  input1["review_intake"]
  input_schema1["appsec-review/review-intake/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_dependency_intelligence"]
  input2["dependency_intelligence_handoff"]
  input_schema2["appsec-review/dependency-intelligence-handoff/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_dependency_intelligence"]
  input3["sca_reachability"]
  input_schema3["appsec-review/sca-reachability/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_library_reachability"]
  input4["library_reachability_summary"]
  input_schema4["appsec-review/library-reachability/1"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_library_reachability"]
  input5["library_vulnerabilities"]
  input_schema5["appsec-review/library-vulnerability/1"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_final_publication_gate"]
  input6["publication_gate_decisions"]
  input_schema6["appsec-review/final-publication-gate/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_inference_security_review"]
  input7["accepted_scope"]
  input_schema7["appsec-review/inference-review-accepted-scope/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_inference_security_review"]
  input8["lead_triage"]
  input_schema8["application/json"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_inference_security_review"]
  input9["review_packages"]
  input_schema9["appsec-review/review-package/7"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_inference_security_review"]
  input10["review_cells"]
  input_schema10["appsec-review/cell-attempt-receipt/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_inference_security_review"]
  input11["claim_ledger"]
  input_schema11["appsec-review/ledger-event/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_inference_security_review"]
  input12["attack_chains"]
  input_schema12["appsec-review/attack-chain-manifest/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_inference_security_review"]
  input13["scores_and_findings"]
  input_schema13["appsec-review/finding-package/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_inference_security_review"]
  input14["review_audit_metadata"]
  input_schema14["appsec-review/review-audit-publication/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_inference_security_review"]
  input15["review_decision_audit"]
  input_schema15["appsec-review/review-audit-manifest/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_inference_security_review"]
  input16["review_decisions"]
  input_schema16["appsec-review/review-decision/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_inference_security_review"]
  input17["review_verification_coverage"]
  input_schema17["appsec-review/verification-coverage/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_inference_security_review"]
  input18["review_decision_bases"]
  input_schema18["appsec-review/decision-basis/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_inference_security_review"]
  input19["review_audit_continuations"]
  input_schema19["application/x-ndjson"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_artifact_security_analysis"]
  input20["artifact_security_observations"]
  input_schema20["appsec-review/retrieval-index/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_ci_configuration_analysis"]
  input21["ci_observations"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_clang_static_analysis"]
  input22["clang_static_observations"]
  input_schema22["appsec-review/retrieval-index/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_codeql_analysis"]
  input23["codeql_observations"]
  input_schema23["appsec-review/codeql-sarif-normalizer/4"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_cpp_compiled_analysis"]
  input24["infer_observations"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_dependency_intelligence"]
  input25["native_advisory_observations"]
  input_schema25["appsec-review/retrieval-index/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_library_reachability"]
  input26["library_reachability_observations"]
  input_schema26["appsec-review/retrieval-index/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_evidence_collection"]
  input27["static_tool_observations"]
  input_schema27["appsec-review/retrieval-index/2"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_post_build_security_assessment"]
  input28["build_security"]
  input_schema28["appsec-review/retrieval-index/2"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_review_data_indexing"]
  input29["precomputed_products"]
  input_schema29["appsec-review/retrieval-index/2"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_threat_model_generation"]
  input30["threat_model_observations"]
  input_schema30["appsec-review/retrieval-index/2"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_review_data_indexing"]
  input31["validation_snapshot"]
  input_schema31["appsec-review/validation-snapshot/2"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  output0["openvex_dependency_accounting"]
  output_schema0["appsec-review/openvex-dependencies/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["openvex_dependency_documents"]
  output_schema1["https://openvex.dev/ns/v0.2.0"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["openvex_documents"]
  output_schema2["https://openvex.dev/ns/v0.2.0"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["openvex_export_accounting"]
  output_schema3["appsec-review/openvex-export-result/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["openvex_verified_inputs"]
  output_schema4["appsec-review/openvex-verified-inputs/1"]
  job --> output4
  output4 -. schema .-> output_schema4
```

<!-- generated:end -->

## Process

See the [handler](../../src/appsec_review/jobs/job_openvex_export/job.py),
[bounded verifier](../../src/appsec_review/jobs/job_openvex_export/inputs.py) and
[pure projector](../../src/appsec_review/jobs/job_openvex_export/projection.py).

### `load`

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
   `max_bindings = 3000000`), deadlines, and output-size limits still apply without silently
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

### `export`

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

### `acceptance`

1. In `acceptance.publish_handoff`, reprove upstream `Artifact` inputs from `jobs/<upstream>/*/current/out/`
   and reassemble the expected export from the same frozen settings and exporter release.
2. Compare result identity and every emitted file under `attempt_<NNNN>/out/` byte for byte with
   the canonical assembly. For an empty export, reject even an unexpected document file or symlink.
3. Reprove inputs again and enforce the deadline. Write `openvex_export_accounting`, stream any
   inherited `appsec-review/producer-gap/1` records to `gaps.jsonl`, seal `attempt_<NNNN>`
   read-only (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`), and
   atomically flip `jobs/job_openvex_export/default/current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  job["job_openvex_export"] --> load["load.verify_inputs"]
  gate["job_final_publication_gate / PUBLICATION_GATE_DECISIONS"] --> load
  review["job_inference_security_review / SCORES_AND_FINDINGS"] --> load
  dependency["optional job_dependency_intelligence / SCA_REACHABILITY"] --> load
  load --> inputs["out/openvex_verified_inputs/"]
  inputs --> assemble["export.assemble"]
  assemble --> documents["out/openvex_documents/"]
  assemble --> companion["out/openvex_dependency_documents/ + out/openvex_dependency_accounting/"]
  companion --> accept
  assemble -. "no publishable confirmed packages" .-> empty["document = null"]
  documents --> accept["acceptance.publish_handoff"]
  empty --> accept
  accept --> result["current/out/openvex_export_accounting/ + status.json + gaps.jsonl"]
  load -. "integrity / bounds" .-> reject["fail attempt (no current flip)"]
  accept -. "canonical bytes differ" .-> reject
```

This is a deterministic artifact projection: no model, scanner, subprocess or container is
dispatched. See [job input contracts](../architecture/job-input-contracts.md),
[signing versus byte binding](signing.md#mechanism) and the existing
[specification qualification](../architecture/openvex-export.md).

## Gaps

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
[interchange outcomes](../architecture/job-interchange.md) separately.

## Acceptance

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

## Resume and invalidation

There is no exporter-specific semantic cache or sub-job unit salvage. Each execution runs in a
fresh `jobs/job_openvex_export/default/attempt_<NNNN>/` directory, streaming input reproof across
upstream `*/current/out/` `Artifact`s, frozen settings, ten pinned schema/license/lock digests and
exporter release, sealing `chmod a-w`, and atomically flipping `current -> attempt_<NNNN>` only
when every verification passes.

Running `--restart-from-job` on `job_openvex_export` or any upstream dependency invokes
`prepare_topological_restart`, unlinking `current` on `job_openvex_export` and transitive
descendants while preserving historical `attempt_<NNNN>` directories for forensics and keeping
valid upstream `*/current` symlinks intact. See
[jobs and runtime](../architecture/jobs-and-runtime.md), [recovery and repair](recovery-repair.md),
[job-local operational tuning](job-tuning.md) and
[openvex-export](../architecture/openvex-export.md).
