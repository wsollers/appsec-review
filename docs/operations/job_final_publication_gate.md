---
title: "final_publication_gate"
kind: "operations"
subsystem: "reporting and metrics"
status: "current"
jobs: ["job_final_publication_gate"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# final_publication_gate

## Purpose

Certify a publication partition over the accepted inference review and commissioned completion
artifacts. Confirmed findings may be publishable, supported findings remain an unconfirmed
verification backlog, and unverifiable referenced outcome classes are withheld. The gate does
not re-adjudicate claims, recompute scores, change shipment decisions or certify runtime proof.

It also writes `review_scope`: what the reports say about the issues that weren't examined further, about the
OWASP controls, and about the rating and place of findings that have no final rating or cite no source lines. This is
only shown. It changes no decision of the gate.

<!-- generated:begin job=job_final_publication_gate -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

final_publication_gate

Job: `job_final_publication_gate`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_final_publication_gate/job.py#L296) |
| `gate` | `gate.classify` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_final_publication_gate/job.py#L289) |
| `load` | `load.verify_review` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_final_publication_gate/job.py#L158) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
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
| `job_inference_security_review` | `accepted_scope` | `appsec-review/inference-review-accepted-scope/1` | current_out | required | reject |
| `job_inference_security_review` | `lead_triage` | `application/json` | current_out | optional | gap |
| `job_inference_security_review` | `review_packages` | `appsec-review/review-package/7` | current_out | optional | gap |
| `job_inference_security_review` | `review_cells` | `appsec-review/cell-attempt-receipt/1` | current_out | optional | gap |
| `job_inference_security_review` | `claim_ledger` | `appsec-review/ledger-event/1` | current_out | required | reject |
| `job_inference_security_review` | `attack_chains` | `appsec-review/attack-chain-manifest/1` | current_out | optional | gap |
| `job_inference_security_review` | `scores_and_findings` | `appsec-review/finding-package/2` | current_out | required | reject |
| `job_inference_security_review` | `issue_gate` | `appsec-review/issue-gate/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_audit_metadata` | `appsec-review/review-audit-publication/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decision_audit` | `appsec-review/review-audit-manifest/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decisions` | `appsec-review/review-decision/1` | current_out | required | reject |
| `job_inference_security_review` | `review_verification_coverage` | `appsec-review/verification-coverage/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_decision_bases` | `appsec-review/decision-basis/1` | current_out | optional | gap |
| `job_inference_security_review` | `review_audit_continuations` | `application/x-ndjson` | current_out | optional | gap |
| `job_inference_security_review` | `independent_club_verification` | `appsec-review/independent-club-verification/1` | current_out | optional | gap |
| `job_independent_review_club` | `club_board_and_coverage` | `appsec-review/independent-club-board/1` | current_out | required | reject |
| `job_independent_review_club` | `autonomous_followup_ledger` | `appsec-review/independent-club-followup-ledger/1` | current_out | required | reject |
| `job_independent_review_club` | `verifier_handoffs` | `appsec-review/independent-club-verifier-handoff/1` | current_out | required | reject |
| `job_independent_review_club` | `club_accounting_and_metrics` | `appsec-review/independent-club-accounting/1` | current_out | required | reject |
| `job_poc_generation` | `poc_generation_summary` | `appsec-review/poc-generation-handoff/2` | current_out | required | reject |
| `job_poc_generation` | `poc_writer_cells` | `appsec-review/poc-writer-receipt/1` | current_out | optional | gap |
| `job_poc_generation` | `poc_reproducers` | `appsec-review/poc-provenance/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_remediation_planning` | `remediation_planning_summary` | `appsec-review/remediation-planning/1` | current_out | required | reject |
| `job_remediation_planning` | `remediation_proposals` | `appsec-review/remediation-plan/1` | current_out | optional | gap |
| `job_remediation_validation` | `remediation_validation_summary` | `appsec-review/remediation-validations/1` | current_out | required | reject |
| `job_remediation_validation` | `remediation_validation_receipts` | `appsec-review/remediation-validation/1` | current_out | optional | gap |
| `job_dossier_publication` | `dossier_publications` | `appsec-review/dossier-publication/1` | current_out | required | reject |
| `job_lean_formalization` | `lean_formalization_summary` | `appsec-review/lean-formalization-summary/1` | current_out | optional | gap |
| `job_lean_finding_verification` | `lean_finding_verification_summary` | `appsec-review/lean-finding-verification-summary/1` | current_out | optional | gap |
| `job_lean_finding_verification` | `lean_finding_results` | `appsec-review/lean-finding-result/1` | current_out | optional | gap |
| `job_lean_finding_verification` | `lean_finding_witnesses` | `appsec-review/lean-counterexample-witness/1` | current_out | optional | gap |
| `job_source_only_judgment` | `source_only_judgment_summary` | `appsec-review/source-only-judgment-summary/1` | current_out | optional | gap |
| `job_library_reachability` | `library_reachability_summary` | `appsec-review/library-reachability/1` | current_out | optional | gap |
| `job_library_reachability` | `library_vulnerabilities` | `appsec-review/library-vulnerability/1` | current_out | optional | gap |
| `job_owasp_control_assessment` | `owasp_documents` | `appsec-review/owasp-workbench-result/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `publication_gate_decisions` | `acceptance` | `appsec-review/final-publication-gate/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `review_scope` | `acceptance` | `appsec-review/review-scope/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/test_final_report.py::test_gate_accounts_for_every_package_in_exactly_one_bucket` |
| integration | None declared |
| live | None declared |
| unit | `tests/test_completion_publication.py`<br>`tests/test_gate_snapshot.py`<br>`tests/unit/job_final_publication_gate/test_snapshot_custody.py`<br>`tests/unit/job_final_publication_gate/test_classify_and_verify.py`<br>`tests/unit/job_final_publication_gate/test_contract_and_settings.py`<br>`tests/unit/job_final_publication_gate/test_job_and_attachments.py`<br>`tests/unit/review_decision_audit_wiring/test_classification.py`<br>`tests/unit/review_decision_audit_wiring/test_gate_handler.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_dossier_publication`, `job_source_only_judgment`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_final_publication_gate"]
  producer0["job_artifact_security_analysis"]
  input0["artifact_security_observations"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_ci_configuration_analysis"]
  input1["ci_observations"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_clang_static_analysis"]
  input2["clang_static_observations"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_codeql_analysis"]
  input3["codeql_observations"]
  input_schema3["appsec-review/codeql-sarif-normalizer/4"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_cpp_compiled_analysis"]
  input4["infer_observations"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_dependency_intelligence"]
  input5["native_advisory_observations"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_library_reachability"]
  input6["library_reachability_observations"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_evidence_collection"]
  input7["static_tool_observations"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_post_build_security_assessment"]
  input8["build_security"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_review_data_indexing"]
  input9["precomputed_products"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_threat_model_generation"]
  input10["threat_model_observations"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_review_data_indexing"]
  input11["validation_snapshot"]
  input_schema11["appsec-review/validation-snapshot/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_inference_security_review"]
  input12["accepted_scope"]
  input_schema12["appsec-review/inference-review-accepted-scope/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_inference_security_review"]
  input13["lead_triage"]
  input_schema13["application/json"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_inference_security_review"]
  input14["review_packages"]
  input_schema14["appsec-review/review-package/7"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_inference_security_review"]
  input15["review_cells"]
  input_schema15["appsec-review/cell-attempt-receipt/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_inference_security_review"]
  input16["claim_ledger"]
  input_schema16["appsec-review/ledger-event/1"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_inference_security_review"]
  input17["attack_chains"]
  input_schema17["appsec-review/attack-chain-manifest/1"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_inference_security_review"]
  input18["scores_and_findings"]
  input_schema18["appsec-review/finding-package/2"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_inference_security_review"]
  input19["issue_gate"]
  input_schema19["appsec-review/issue-gate/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_inference_security_review"]
  input20["review_audit_metadata"]
  input_schema20["appsec-review/review-audit-publication/1"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_inference_security_review"]
  input21["review_decision_audit"]
  input_schema21["appsec-review/review-audit-manifest/1"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_inference_security_review"]
  input22["review_decisions"]
  input_schema22["appsec-review/review-decision/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_inference_security_review"]
  input23["review_verification_coverage"]
  input_schema23["appsec-review/verification-coverage/1"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_inference_security_review"]
  input24["review_decision_bases"]
  input_schema24["appsec-review/decision-basis/1"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_inference_security_review"]
  input25["review_audit_continuations"]
  input_schema25["application/x-ndjson"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_inference_security_review"]
  input26["independent_club_verification"]
  input_schema26["appsec-review/independent-club-verification/1"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_independent_review_club"]
  input27["club_board_and_coverage"]
  input_schema27["appsec-review/independent-club-board/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_independent_review_club"]
  input28["autonomous_followup_ledger"]
  input_schema28["appsec-review/independent-club-followup-ledger/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_independent_review_club"]
  input29["verifier_handoffs"]
  input_schema29["appsec-review/independent-club-verifier-handoff/1"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_independent_review_club"]
  input30["club_accounting_and_metrics"]
  input_schema30["appsec-review/independent-club-accounting/1"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_poc_generation"]
  input31["poc_generation_summary"]
  input_schema31["appsec-review/poc-generation-handoff/2"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_poc_generation"]
  input32["poc_writer_cells"]
  input_schema32["appsec-review/poc-writer-receipt/1"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_poc_generation"]
  input33["poc_reproducers"]
  input_schema33["appsec-review/poc-provenance/2"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_language_build"]
  input34["language_build_receipts"]
  input_schema34["appsec-review/language-build-handoff/2"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_remediation_planning"]
  input35["remediation_planning_summary"]
  input_schema35["appsec-review/remediation-planning/1"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_remediation_planning"]
  input36["remediation_proposals"]
  input_schema36["appsec-review/remediation-plan/1"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_remediation_validation"]
  input37["remediation_validation_summary"]
  input_schema37["appsec-review/remediation-validations/1"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_remediation_validation"]
  input38["remediation_validation_receipts"]
  input_schema38["appsec-review/remediation-validation/1"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_dossier_publication"]
  input39["dossier_publications"]
  input_schema39["appsec-review/dossier-publication/1"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_lean_formalization"]
  input40["lean_formalization_summary"]
  input_schema40["appsec-review/lean-formalization-summary/1"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_lean_finding_verification"]
  input41["lean_finding_verification_summary"]
  input_schema41["appsec-review/lean-finding-verification-summary/1"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_lean_finding_verification"]
  input42["lean_finding_results"]
  input_schema42["appsec-review/lean-finding-result/1"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_lean_finding_verification"]
  input43["lean_finding_witnesses"]
  input_schema43["appsec-review/lean-counterexample-witness/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_source_only_judgment"]
  input44["source_only_judgment_summary"]
  input_schema44["appsec-review/source-only-judgment-summary/1"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_library_reachability"]
  input45["library_reachability_summary"]
  input_schema45["appsec-review/library-reachability/1"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  producer46["job_library_reachability"]
  input46["library_vulnerabilities"]
  input_schema46["appsec-review/library-vulnerability/1"]
  producer46 --> input46 --> job
  input46 -. schema .-> input_schema46
  producer47["job_owasp_control_assessment"]
  input47["owasp_documents"]
  input_schema47["appsec-review/owasp-workbench-result/1"]
  producer47 --> input47 --> job
  input47 -. schema .-> input_schema47
  output0["publication_gate_decisions"]
  output_schema0["appsec-review/final-publication-gate/2"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["review_scope"]
  output_schema1["appsec-review/review-scope/1"]
  job --> output1
  output1 -. schema .-> output_schema1
```

<!-- generated:end -->

## Process

See the [handler](../../src/appsec_review/jobs/job_final_publication_gate/job.py),
[attachment verifier](../../src/appsec_review/jobs/job_final_publication_gate/attachments.py) and
[classifier](../../src/appsec_review/jobs/job_final_publication_gate/classify.py).

### `load`

1. In `load.verify_review`, resolve `job_inference_security_review` outputs via `Job.consumes`
   (`ctx.inputs(...)` / `ctx.read_json_inputs(...)`) from
   `jobs/job_inference_security_review/*/current/out/` and reverify the review from bound bytes,
   including ledger, projection, packages, scores, evidence and coverage; check every attack chain in
   full, whatever check the review recorded (`full_chain_check`); enforce the package bound. Retain each verified package-manifest unit context as a run-relative path/hash binding,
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
   discovered as evidence. PoC candidates and planned findings must be the ones in the
   [filtered issue stream](../architecture/filtered-issue-stream.md). Bind the results of
   [`job_lean_finding_verification`](job_lean_finding_verification.md) and
   [`job_source_only_judgment`](job_source_only_judgment.md) as well, so the reports can show them. No
   gate decision reads their verdicts.
4. Build `review-scope.json` from the review's `issue_gate`, its vetted issues and the results of
   [`job_owasp_control_assessment`](job_owasp_control_assessment.md), publish it as `review_scope` and bind it
   ([what it contains](../architecture/filtered-issue-stream.md#what-the-reports-show)).
5. Write the verified snapshot inside `jobs/job_final_publication_gate/default/attempt_<NNNN>/`
   with capabilities, attachments, every binding and only a sanitized audit availability/population
   summary. Add the frozen-configuration binding idempotently; conflicting hashes fail rather than
   being overwritten.

### `gate`

1. In `gate.classify`, preserve each accepted claim state and ship-block result.
2. Withhold a package if its referenced PoC outcome or attack-chain identity is unavailable.
   Otherwise place confirmed intake in `publishable` and supported intake in
   `verification_backlog`. Reject a package outside its accepted partition.
3. Count exact, disjoint buckets. Derive ordered limitations from review/lane completeness,
   ledger gaps, coverage, scores, independence, duplicate pairs and completion capability status.
   Add audit availability/partial-population limitations without exposing raw audit narratives
   or changing finding, score, ship-block or PoC decisions. Keep `gap`, `not_run` and `notice` distinct.

### `acceptance`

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

## Dataflow

```mermaid
flowchart LR
  job["job_final_publication_gate"] --> load["load.verify_review"]
  review["jobs/job_inference_security_review/*/current/out/scores_and_findings/"] --> load
  contexts["Package-manifest unit contexts / exact byte pins"] --> load
  audit["decision_audit + declared original source pins"] --> load
  artifacts["jobs/job_dossier_publication/*/current/out/dossier_publications/"] --> load
  scope["issue_gate + owasp_documents"] --> load
  load -. "display only" .-> view["out/review_scope/review-scope.json"]
  load --> classify["gate.classify"]
  classify --> buckets["publishable / verification_backlog / withheld"]
  buckets --> accept["acceptance.publish_handoff -> out/publication_gate_decisions/"]
  classify -. "gap / not_run / notice" .-> limitations["limitations + streaming gaps.jsonl"]
  limitations --> accept
  accept --> out["chmod a-w + atomic current -> attempt_<NNNN>"]
  load -. "failed consumption or integrity" .-> reject["reject publication"]
  accept -. "partition mismatch" .-> reject
```

The generated contract lists all possible completion inputs; `Job.consumes`
([input contracts](../architecture/job-input-contracts.md)) decides which `*/current/out/`
artifacts this attempt may use. Verified bindings are not new retrieval grants.

## Gaps

The classifier emits limitation IDs, and `gap` limitations stream to `gaps.jsonl` as
`appsec-review/producer-gap/1` via [interchange](../architecture/job-interchange.md) with no
source-supplied retryability override.

| Limitation IDs or reason | Scope and walk meaning |
| --- | --- |
| `review_degraded`, `review_empty`, `review_incomplete`, `lane_degraded` | Review/lane completion; emptiness or failed coverage is never clean. |
| `jobs_lost` | Optional jobs that failed twice, each with what was not checked because of it. The review went on without their results. The [recovery runbook](recovery-repair.md#a-step-that-fails-twice) lists the optional jobs. |
| `gaps_recorded`, `coverage_incomplete` | Ledger gap classes and nonreviewed hunt-coverage rows. |
| `packages_not_checked` | Packages of the inference review, the review club or the OWASP assessment that the model provider gave no answer about, also when asked again. The counts come before the names ([rule](recovery-repair.md#when-the-model-provider-gives-no-answer)). Also the areas that `max_areas_per_run` kept from the review club ([list](../architecture/independent-review-club.md#order-of-the-areas)). |
| `claims_not_scored` | Claims have no severity rating. They were held and not vetted, except those that are known to be exploited or about an open password or key (`claim_scoring_unrated`, `claim_scoring_unfinished` and the same for the club). The statement repeats those gap texts of the review, and the count is their number. |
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

## Acceptance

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

## Resume and invalidation

There is no model, gate-specific semantic cache, or sub-job unit salvage. `ResumePlanner` reuses
`jobs/job_final_publication_gate/default/current` when its `<16 KB` `status.json`
(`appsec-review/instance-status/1`) is reusable and `source_fingerprint`, `job_config_sha256` (up to
compatible `[operational.*]` tuning), `input_identity`, and upstream `current` attempt bindings
match ([jobs and runtime](../architecture/jobs-and-runtime.md)). Topological `--restart-from-job`
unlinks `current` on `job_final_publication_gate` and transitive descendants while keeping valid
upstream `*/current` symlinks and historical `attempt_<NNNN>` directories intact; any rerun
executes in full inside a fresh `jobs/job_final_publication_gate/default/attempt_<NNNN>/` directory
and rechecks the snapshot at publication, seals `out/` read-only (`chmod a-w`), and atomically
flips `current -> attempt_<NNNN>`. Snapshot consumers rehash retained unit contexts and certified
bindings so missing or altered bytes fail closed without consulting live pointers;
development-tainted upstream artifacts are refused certification here even in `-dev` profiles. The
public gate remains `/2`; the [current report `/4`](final-report.md#domain-coverage-and-unknown-measurements-t-5088)
changes metric representation, not gate certification. See
[job-local operational tuning](job-tuning.md) and
[final-report](final-report.md#tuning-and-whole-job-recovery-job_final_publication_gate).
