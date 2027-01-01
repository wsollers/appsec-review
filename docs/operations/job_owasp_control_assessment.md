---
title: "owasp_control_assessment"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_owasp_control_assessment"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# owasp_control_assessment

## Purpose

Assess selected OWASP control/component proof obligations against bounded, accepted evidence and
publish exactly-once scoped results. Source-subject conclusions are not whole-component safety,
runtime/manual evidence or compliance certification. Qualification fixtures remain explicitly
synthetic and cannot produce lead-eligible customer findings; assessment uses independent review
and preserves dissent.

Accepted evidence can include `ALTERNATE_CPG_INDEX` (`alternate_cpg_index`,
`appsec-review/alternate-cpg/1`) from `job_code_graph_index`, explicitly declared as an optional
`Job.consumes` `Artifact` (T-5080). Its `analysis/alternate-cpg` SQLite shard is resolved read-only
from `jobs/job_code_graph_index/*/current/out/alternate_cpg_index/`. This permission does not
establish a satisfied control, complete graph coverage or a model citation; unavailable evidence
remains a named gap.

The summary of [`job_program_reachability`](job_program_reachability.md) is optional too. From its stores a question gets
[callers](../architecture/owasp-control-workbench.md#callers-from-the-program-stores) that the code graph doesn't have,
such as those through a base class, a function pointer or a table of handlers. Without a store the questions are asked as before
and the job has a gap that starts with `caller context:`. What a store itself lacks, such as unknown targets of a pointer, is a gap
of the same form with a count per kind and build. If that job fails, this one isn't started, and neither are the
[jobs after it](job_program_reachability.md#when-a-query-fails); that is intended. When it finishes for the first time in a run that
already has OWASP results, a restart runs this job again.

### Blue-team reference lookup

The assessment job does **not** produce or consume the [control/failure-mode crosswalk](../architecture/owasp-control-workbench.md#control-to-failure-mode-reference).
An operator can look up a requirement or an issue's CWE without a scanner observation using
[`lookup_control_crosswalk`](retrieval-mcp.md). Read all relevant modes: for V16.3.2, omitting
an audit event (CWE-778) differs from logging sensitive data in that event (CWE-532).
Follow only the cited CWE–CAPEC and CAPEC–ATT&CK edges. They identify scenarios to investigate;
whether one applies depends on the issue's prerequisite conditions and accepted target evidence.
A reference path is neither a job result nor a mitigation verdict. Review cells gain no tool
permission, and a missing mapping does not change the job's coverage or assessment status.

![ASVS audit logging: two project judgments lead to different CWEs; only supported upstream links continue to CAPEC and ATT&CK.](../assets/control-crosswalk.svg)

Match the observed issue to the specific failure mode before following its CWE. An absent event
(CWE-778) does not inherit the CAPEC or ATT&CK references of a malformed event (CWE-117).

## Check cards

Many controls have no recogniser or no reviewed question for a language, so the assessment never asks them. The
[check cards](../architecture/check-cards.md#the-owasp-control-assessment) can ask them at the places where the indexes show
a fact of the card. It is off by default and is paid work on top of the assessment:

```toml
[jobs.job_owasp_control_assessment.settings.check_cards]
enabled = true
max_places = 0      # 0: no limit
min_places_per_control = 3
```

First see what it costs for a finished run of the same target:
`python -m appsec_review.check_cards estimate runs/<run-id> --max-places <n>`. A large target needs a limit. With one,
every control that has no answer yet first gets `min_places_per_control` places in each component, those that outside
input reaches before others. Then come more places that outside input reaches, then the rest. Places that only concern
controls with an answer come last. After the minimum, a component gets places in proportion to how many it has, so the
largest and most exposed ones get most. Source that several components own is asked once, counts once, and is answered for each
of them. Everything left out is named as not checked, with the number of places and questions per component and card.

- **Off**, no request, output or gap changes.
- **On**, the coverage record is published in `out/owasp_check_coverage/` as JSON and as a readable page. It tells for
  each question and place what came out. Controls for which no place was found are listed there, never as satisfied.
- A problem that a card names goes to the second reviewer and counts only when confirmed.
- `only_controls` and `skip_controls` don't limit the cards, apart from questions that they set aside at the same place.
  A component whose controls all don't apply gets no card questions.
- If the provider stops answering during the card calls, the job goes on with named gaps. The accepted answers stay.
- A restart of the same run with the setting on uses the paid answers again and pays only for the cards.

<!-- generated:begin job=job_owasp_control_assessment -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

owasp_control_assessment

Job: `job_owasp_control_assessment`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `applicability` | `applicability.build_matrix` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1696) |
| `batching` | `batching.build_packages` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1724) |
| `batching` | `batching.partition_work` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1713) |
| `characterization` | `characterization.classify_components` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1683) |
| `characterization` | `characterization.load_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1675) |
| `join` | `join.deterministic_join` | 1 | `owasp_verification` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2778) |
| `publication` | `publication.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2903) |
| `publication` | `publication.publish_indexes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2829) |
| `standards_selection` | `standards_selection.ingest_catalogs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1663) |
| `standards_selection` | `standards_selection.select_profiles` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1669) |
| `validation` | `validation.cell_01` | 1 | `owasp_validator` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1834) |
| `validation` | `validation.cell_02` | 1 | `owasp_validator` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1834) |
| `validation` | `validation.cell_03` | 1 | `owasp_validator` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1834) |
| `validation` | `validation.cell_04` | 1 | `owasp_validator` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1834) |
| `verification` | `verification.cell_01` | 1 | `owasp_verification` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2640) |
| `verification` | `verification.cell_02` | 1 | `owasp_verification` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2640) |
| `verification` | `verification.cell_03` | 1 | `owasp_verification` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2640) |
| `verification` | `verification.cell_04` | 1 | `owasp_verification` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2640) |
| `verification` | `verification.independent_review` | 1 | `owasp_verification` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2708) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | current_out | required | reject |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | current_out | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | current_out | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | current_out | optional | gap |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | current_out | optional | gap |
| `job_program_reachability` | `program_reachability_summary` | `appsec-review/program-reachability/1` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `owasp_check_coverage` | `publication` | `appsec-review/check-coverage/3` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `owasp_control_gaps` | `publication` | `appsec-review/owasp-control-gap/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `owasp_documents` | `publication` | `appsec-review/owasp-workbench-result/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `owasp_model_receipts` | `verification` | `appsec-review/owasp-model-receipt/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `owasp_workbench` | `publication` | `appsec-review/owasp-index-shard/1` | indexed | `standards`, `component-classification`, `applicability`, `validation-work`, `control-result`, `finding-package` | `query_owasp_workbench`, `query_precomputed` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "model": {
    "enabled": true,
    "max_input_tokens": 24000,
    "max_output_tokens": 6000,
    "model": "claude-haiku-5-5",
    "provider": "claude-cli",
    "reasoning": "medium",
    "retries": 1,
    "timeout_seconds": 120
  },
  "models": {
    "reviewer": {
      "enabled": true,
      "max_input_tokens": 24000,
      "max_output_tokens": 6000,
      "model": "claude-haiku-5-5",
      "provider": "claude-cli",
      "reasoning": "medium",
      "retries": 1,
      "timeout_seconds": 120
    }
  }
}
```


### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/acceptance/job_owasp_control_assessment/test_subject_selection.py` |
| integration | `tests/integration/job_owasp_control_assessment/test_subject_selection.py`<br>`tests/integration/job_owasp_control_assessment/test_dagster_owasp_workbench.py` |
| live | None declared |
| unit | `tests/unit/job_owasp_control_assessment/test_audit_assessment.py`<br>`tests/unit/job_owasp_control_assessment/test_audit_publication.py`<br>`tests/unit/job_owasp_control_assessment/test_c_subjects.py`<br>`tests/unit/job_owasp_control_assessment/test_closure.py`<br>`tests/unit/job_owasp_control_assessment/test_control_roles.py`<br>`tests/unit/job_owasp_control_assessment/test_network_service_class.py`<br>`tests/unit/job_owasp_control_assessment/test_tag_discovery.py`<br>`tests/unit/job_owasp_control_assessment/test_parser_versions.py`<br>`tests/unit/job_owasp_control_assessment/test_request_batching.py`<br>`tests/unit/job_owasp_control_assessment/test_staged_review.py`<br>`tests/unit/job_owasp_control_assessment/test_contract.py`<br>`tests/unit/job_owasp_control_assessment/test_discovery_boundaries.py`<br>`tests/unit/job_owasp_control_assessment/test_package_projection.py`<br>`tests/unit/job_owasp_control_assessment/test_subject_acceptance.py`<br>`tests/unit/job_owasp_control_assessment/test_subject_selection.py`<br>`tests/unit/job_owasp_control_assessment/test_subject_settings.py`<br>`tests/unit/job_owasp_control_assessment/test_target_class.py`<br>`tests/unit/job_owasp_control_assessment/test_target_class_job.py`<br>`tests/test_owasp_assessment_job.py`<br>`tests/test_owasp_catalog_integrity.py`<br>`tests/test_owasp_downstream.py`<br>`tests/test_owasp_evidence_binding.py`<br>`tests/test_owasp_indexes.py`<br>`tests/test_owasp_proof_procedures.py`<br>`tests/test_owasp_telemetry.py`<br>`tests/test_owasp_workbench.py`<br>`tests/orchestration/dagster/test_owasp_workbench.py`<br>`tests/test_analyzer_attempt_scopes.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_security_tagging`, `job_program_reachability`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_owasp_control_assessment"]
  producer0["job_artifact_indexing"]
  input0["artifact_catalog"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_artifact_indexing"]
  input1["archive_members"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_artifact_indexing"]
  input2["artifact_relationships"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_artifact_security_analysis"]
  input3["artifact_security_observations"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_ci_configuration_analysis"]
  input4["ci_observations"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_ci_configuration_analysis"]
  input5["ci_findings"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_clang_static_analysis"]
  input6["clang_static_observations"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_clang_static_analysis"]
  input7["clang_static_scope_coverage"]
  input_schema7["appsec-review/cpp-index-coverage/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_code_graph_index"]
  input8["code_graph_facts"]
  input_schema8["appsec-review/graph-fact/1"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_code_graph_index"]
  input9["alternate_cpg_index"]
  input_schema9["appsec-review/alternate-cpg/1"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_codeql_analysis"]
  input10["codeql_database"]
  input_schema10["appsec-review/codeql-database-dir/1"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_codeql_analysis"]
  input11["codeql_observations"]
  input_schema11["appsec-review/codeql-sarif-normalizer/4"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_codeql_analysis"]
  input12["codeql_plan_and_summary"]
  input_schema12["appsec-review/codeql-analysis-handoff/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_cpg_analysis"]
  input13["cpg_graph_coverage"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_cpg_analysis"]
  input14["cpg_scope_coverage"]
  input_schema14["appsec-review/cpp-index-coverage/1"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_cpp_compiled_analysis"]
  input15["cpp_build_graph"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_cpp_compiled_analysis"]
  input16["clang_ast"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_cpp_compiled_analysis"]
  input17["llvm_ir"]
  input_schema17["appsec-review/retrieval-index/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_cpp_compiled_analysis"]
  input18["infer_observations"]
  input_schema18["appsec-review/retrieval-index/2"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_cpp_compiled_analysis"]
  input19["binary_symbols"]
  input_schema19["appsec-review/retrieval-index/2"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_cpp_compiled_analysis"]
  input20["cpp_blocked_branches"]
  input_schema20["appsec-review/retrieval-index/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_cpp_symbol_index"]
  input21["clangd_symbols"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_cpp_symbol_index"]
  input22["clangd_coverage"]
  input_schema22["appsec-review/cpp-index-coverage/1"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_dependency_intelligence"]
  input23["native_advisory_observations"]
  input_schema23["appsec-review/retrieval-index/2"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_dependency_intelligence"]
  input24["dependency_context"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_evidence_collection"]
  input25["static_tool_observations"]
  input_schema25["appsec-review/retrieval-index/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_language_build"]
  input26["build_actions"]
  input_schema26["appsec-review/retrieval-index/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_language_build"]
  input27["jvm_build_actions"]
  input_schema27["appsec-review/retrieval-index/2"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_post_build_security_assessment"]
  input28["build_security"]
  input_schema28["appsec-review/retrieval-index/2"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_profile_data"]
  input29["profile_data"]
  input_schema29["appsec-review/retrieval-index/2"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_review_prioritization"]
  input30["priority_items"]
  input_schema30["appsec-review/retrieval-index/2"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_security_tagging"]
  input31["tag_assignments"]
  input_schema31["appsec-review/tag-assignment/1"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_svf_alias_analysis"]
  input32["svf_alias_sets"]
  input_schema32["appsec-review/retrieval-index/2"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_svf_alias_analysis"]
  input33["svf_alias_scope_coverage"]
  input_schema33["appsec-review/cpp-index-coverage/1"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_target_analysis_plan"]
  input34["analysis_plan"]
  input_schema34["appsec-review/retrieval-index/2"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_target_catalog"]
  input35["source_files"]
  input_schema35["appsec-review/retrieval-index/2"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_target_catalog"]
  input36["declaration_symbols"]
  input_schema36["appsec-review/retrieval-index/2"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_target_catalog"]
  input37["components"]
  input_schema37["appsec-review/retrieval-index/2"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_target_catalog"]
  input38["target_documents"]
  input_schema38["appsec-review/retrieval-index/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_target_catalog"]
  input39["build_units"]
  input_schema39["appsec-review/retrieval-index/2"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_test_coverage"]
  input40["test_coverage"]
  input_schema40["appsec-review/retrieval-index/2"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_tree_sitter_ast"]
  input41["tree_sitter_ast"]
  input_schema41["appsec-review/tree-sitter-normalizer/1"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_tree_sitter_ast"]
  input42["tree_sitter_coverage"]
  input_schema42["appsec-review/tree-sitter-ast/1"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  producer43["job_tree_sitter_ast"]
  input43["generated_source_backing"]
  input_schema43["appsec-review/generated-source-backing/1"]
  producer43 --> input43 --> job
  input43 -. schema .-> input_schema43
  producer44["job_binary_evidence_indexing"]
  input44["binary_pseudo_c"]
  input_schema44["appsec-review/binary-source-backing/1"]
  producer44 --> input44 --> job
  input44 -. schema .-> input_schema44
  producer45["job_program_reachability"]
  input45["program_reachability_summary"]
  input_schema45["appsec-review/program-reachability/1"]
  producer45 --> input45 --> job
  input45 -. schema .-> input_schema45
  output0["owasp_check_coverage"]
  output_schema0["appsec-review/check-coverage/3"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["owasp_control_gaps"]
  output_schema1["appsec-review/owasp-control-gap/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["owasp_documents"]
  output_schema2["appsec-review/owasp-workbench-result/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["owasp_model_receipts"]
  output_schema3["appsec-review/owasp-model-receipt/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["owasp_workbench"]
  output_schema4["appsec-review/owasp-index-shard/1"]
  job --> output4
  output4 -. schema .-> output_schema4
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_owasp_control_assessment/job.py) composes the
[workbench engine](../../src/appsec_review/owasp_workbench/engine.py),
[assessment validator](../../src/appsec_review/owasp_workbench/assessment.py) and
[evidence resolver](../../src/appsec_review/owasp_workbench/evidence.py).

### `standards_selection`

1. In `standards_selection.ingest_catalogs`, load pinned standards and retain source identity,
   version and fixture limitations. Assessment mode refuses abridged qualification catalogs.
2. In `standards_selection.select_profiles`, select ASVS/MASVS controls under the frozen profile
   policy and retain the selection fingerprint; taxonomy/reference catalogs are not target proof.

### `characterization`

1. In `characterization.load_inputs`, require explicit run-owned fixture inputs only in
   qualification mode. Assessment rejects qualification fixtures and resolves declared `Job.consumes`
   `Artifact`s (`SOURCE_FILES`, `COMPONENTS`, `TAG_ASSIGNMENTS`, optional `ALTERNATE_CPG_INDEX`,
   and upstream `appsec-review/retrieval-index/2` SQLite shards) via `ctx.inputs(...)`,
   `ctx.read_json_inputs(...)`, and read-only `ctx.sqlite_inputs(...)` (`mode=ro&immutable=1`) from
   `jobs/<upstream>/*/current/out/<artifact>/`. `SOURCE_SELECTION` confines reads to the declared
   source view without relying on legacy manifest/read-receipt envelopes.
2. Select accepted components, source subjects and evidence at AAA repository scale
   (`max_discovery_files = 100000`, `max_tag_records = 500000`, `max_components = 10000`,
   `max_batches = 10000`). Record discovery, ownership, language, byte, subject and excerpt
   omissions without converting missing evidence into N/A.
3. Bind each source file to components (`jobs/project_sources.py`, `EvidenceResolver.path_owners`):
   - The accepted `.vcxproj`, `.vcproj`, `.csproj`, `.vbproj` and `.fsproj` manifests are read once and checked
     against their accepted hash; a changed manifest fails the job. Their source lists, including wildcards and
     imported `.vcxitems`, match accepted paths exactly, or without case when only one file fits.
   - A listed file belongs to every project that lists it. The closest folder's component also keeps it unless
     that component's own project states all its sources (CMake, SDK-style and package manifests do not).
   - An unlisted file belongs to every component with the closest root.
   - A file with neither is unassessed and counted in one limitation. Unreadable manifests and entries that use
     build macros, exclusions or unavailable imported files are counted too.
   - A tag or index record marked `shared`, `ambiguous` or `unowned` takes the owners of its first-party source.
     It stays rejected when the source was excluded by disposition or is not in the accepted inventory.
4. Read each component's sources in this order: supported language, build membership, indexed subject, accepted
   review-priority rank, path. Files that a recorded build
   compiled are always read, whatever their number; `max_discovery_bytes` (per component) limits the others, and those
   left unread are counted in one limitation. Functions in files read after that many bytes get the evidence places
   that the earlier files leave, except for a kind of place found nowhere else. An index
   location that ends after its hash-verified source is omitted and counted; one that names other source bytes
   fails the job, because it means mixed or altered publications.
   - Build membership comes from the plan and trace summary of the accepted CodeQL analysis. The order is:
     files a recorded build compiled (and files of languages that are not compiled), headers those builds read,
     unknown files, then files no recorded build compiled. A header that a build read is labelled `compiled` too.
   - A file is `not_compiled` only when every recorded build of its language has a complete compiler list. Without
     one the label is `unknown` and the order stays as if there were no lists; unusable lists are a limitation.
   - Files that no recorded build compiled or included, and functions the preprocessor switched off in every one, are
     not in the evidence and nobody is asked about them. A component with nothing else sends no request. The gaps
     count them as "not in the reviewed builds". This needs, for each build that could contain the code, extractor
     logs accepted as complete and a readable source archive in its CodeQL database; otherwise a limitation says so
     and the code is assessed as before.
   - Lines switched off in every recorded build inside a function that is still assessed are marked in the request.
     Files a model reads itself carry no such marks.
   - `max_evidence_per_component` is shared between the kinds of place the recognisers look for, rarest kind
     first, and within a kind between the files that were read: one subject per file in that
     order, then a second per file, until the cap is used. Files that no recorded build compiled share only what
     the others leave. A control whose matching functions were left out says how many. Omitted subjects are counted exactly, with the part from uncompiled files named.
   - A result that cites such a file says so in its limitations. It is never worded as safe or not applicable:
     the file may belong to a build that was not recorded.
   - `instantiate` keeps at most `max_subjects_per_control` of the subjects its recognizer finds for a control,
     also one per file first, in the same file order.
   - A host with very large components can raise `max_discovery_bytes`, `max_discovery_files`,
     `max_evidence_per_component` and `max_tag_records` in its untracked `APPSEC_REVIEW_EXCLUSIONS_FILE`, also
     for a run that already started. Raise the first and third together: more bytes alone mostly add omissions.
5. In `characterization.classify_components`, derive roles from accepted metadata and eligible
   routing tags. Retain ambiguity when unresolved. The handler does not pass the helper's optional
   inference callback; component classification is deterministic here.

### `applicability`

1. In `applicability.build_matrix`, create selected control/component rows with explicit reasons
   and citations. Positive N/A needs evidence; uncertain routing alone is not N/A.
2. In assessment mode require a reviewed versioned proof procedure and usable source subjects.
   Missing procedures and unavailable environment-bound runtime/manual adapters become
   `unsupported_missing_evidence`; source-supported routing uncertainty can remain conditional.
3. Retain the applicability fingerprint and outcome partition.

### `batching`

1. In `batching.partition_work`, group dispatchable rows by compatible control/domain/evidence
   and deterministic role/persona assignment under batch/component bounds. The rows of a
   [question set](../architecture/owasp-control-workbench.md#handlers-of-remote-messages) (`late-read`, `messages`) get
   batches of their own after the others, so the ids and requests of the others stay the same.
2. In `batching.build_packages`, assemble subject-bound obligations, original evidence and
   prohibited conclusions. Retain subject/evidence omissions and pin the selected guidance bundle.
   - Priority and graph rows are routing context, not evidence. Their limits are shared between kinds, index parts
     and builds, with entry points, sinks and flows first; see
     [the shared limits](../architecture/owasp-control-workbench.md#shared-limits-of-the-priority-and-graph-context).
   Subjects come only from first-party sources (the T-165 `source_dispositions` table the loader
   copies into this job's settings, `config/first_party.py`); excluded vendored, SDK, generated and
   test files are a counted gap on the component.
   - Three kinds of question are set aside before anything is asked (`owasp_workbench/not_asked.py`). Each stays
     `cannot_verify` with its reason, is never satisfied, and is counted by reason and control in
     `coverage.questions_not_asked_by_reason`:
     - `does_nothing`: the whole C or C++ function has an empty body or only a bare `return;`. Markers for unused
       parameters (`(void)x;`, a macro in capitals) count as nothing, any other call does not. The function is still
       asked about when its own name says that it checks, authorises, clears, encrypts, locks or logs something, or
       when a subject rule selects it as session, sign-in, login-check, cryptography or remote-request code: an
       empty check or an empty end of a session is a possible finding. A function that only returns a constant is
       always asked about, whatever the constant is.
     - `not_compiled`: a preprocessor condition leaves the whole function out of every reviewed build, by the
       records that the setting `compiled_branches` names. A build without a record of the file keeps the question.
     - `bundled_library`: the file belongs to a copy of an open-source library inside first-party folders.
       `job_dependency_intelligence` must have corroborated its name and version, found its license, and completed
       a lookup of known vulnerabilities for exactly this dependency and version. When that lookup was disabled,
       cut off, had no database or stopped at a limit, the questions are asked. Only the files that carry the
       library's own name are left out; its helper files, wrappers and other files in the folder are asked about. The
       file is also asked about when its component has no source outside the library folder or is named after the
       library, because the library is then the target. Local changes to such a copy are not reviewed by this job.
3. At the inference seam (`owasp_workbench/batching.py`, run 2026-11-17-0003), the worker's request
   carries each evidence record, component context block and proof procedure once per batch, and rows
   reference them by `evidence_ids` and `procedure`. A request whose estimate exceeds the profile's
   `max_input_tokens` is split in halves down to one row; a lone row that still does not fit is trimmed
   tier by tier (`graph_context`, non-classifying `routing_context`, component limitations, uncited
   evidence, excerpts) with a row gap that names the estimate and the limit. Trimmed material stays
   reachable only through the existing bounded expansion by identity; a row that cannot fit after every
   tier is not dispatched and says so (`input_budget`, estimate, limit).
   The answers to a turn's reads are fitted to the next request; see
   [reads must fit the next request](../architecture/owasp-control-workbench.md#reads-must-fit-the-next-request).

### `validation`

1. Assign batches deterministically by position modulo four to `validation.cell_01`,
   `validation.cell_02`, `validation.cell_03` and `validation.cell_04`.
2. Commission at most `max_batches` batches. Every unlaunched batch still returns
   accounted unresolved rows with the explicit batch-cap reason. With `network_first`, batches with a place that
   [the network reaches](../architecture/owasp-control-workbench.md#places-that-the-network-reaches-come-first) go before
   the others, and `max_questions` limits the questions in the same order. Then the batch with the most valuable
   question comes first:
   1. access control (V8) where requests from other machines arrive;
   2. secrets in logs (V16.2.5) for a function that passes a secret-like value to a logging, print or trace call,
      wherever that function runs;
   3. input handling (V1, V2, V5) where outside input or such requests arrive;
   4. every other question that is not about logging or error handling;
   5. logging and error handling (V16), first where requests arrive.

   The second group is found from the names in the source text of C and C++ functions: a password, token, key,
   session id, credential or personal data that is itself an argument of the call. A size, a comparison, a field
   name or the message text does not count. A value that was first copied to a variable with another name, or built
   into a message, is not recognised; such a question keeps its place among the other logging questions.

   Among equals, a batch that is mostly about logging waits, and then the batches are spread over chapters and
   components. The order never changes what a batch asks, so answers that were already paid for stay usable. With
   a small cap, batches that hold only logging questions are not asked.

   A trial can name its batches instead, with `only_batches`:

   ```toml
   [jobs.job_owasp_control_assessment.settings]
   only_batches = ["batch-0123456789abcdef0123", "batch-89abcdef0123456789ab"]
   ```

   Empty (the default) asks every batch. A wrong or repeated id is refused when the configuration is read. An id
   that the run doesn't have, or a batch with nothing to ask, fails the job before the first model call, and the
   message names it. `max_batches` must stay at 10000 beside it. The batches left out are recorded like those beyond
   the cap: not asked, never clean. The choice changes no request, so a later full attempt of the same run reuses
   the answers.

   The ids are in `validation-work.json` of an attempt, and `finding-packages.json` has the questions of each batch.
   Both are written before the first model call. `scripts/owasp-batches.py --run runs/<run-id> [--attempt attempt_0003]`
   lists the ids of an attempt with the questions per control, and changes nothing. Without an earlier attempt, set
   `only_batches` to an id that doesn't exist: the job stops free of charge, and its attempt has the ids with their
   components, but no questions yet. An id depends on the batch's rows, so take it from the same run and the same
   code.

   A run can also be limited to some controls, or leave some out. Set one of the two:

   ```toml
   [jobs.job_owasp_control_assessment.settings]
   only_controls = ["V8.2.2", "V1.4.1"]   # ask only about these
   skip_controls = []                     # or: ask about all but these
   ```

   A control that the run doesn't have stops the job before any model call, and so does an `only_controls` without a
   single question. Questions of the other controls are recorded as not asked, never as clean: their rows stay
   `cannot_verify`, `coverage.questions_of_controls_not_chosen` counts them per control, and `limitations` names the
   controls. The choice changes no request, so a later attempt of the same run with more controls reuses the answers.

   Optional records of a compiler front end can settle [which definition of a macro](../architecture/owasp-control-workbench.md#what-the-compiler-recorded)
   an asked line uses in each build:

   ```toml
   [jobs.job_owasp_control_assessment.settings]
   macro_facts = "data/macro-facts/expansions.jsonl"
   macro_facts_sha256 = "…"
   ```

   The file is below `data/` of the repository. If it cannot be read, or a line of it is no such record, the job stops
   before any model call. If its hash is another one, the job goes on with possible definitions and a gap says so. The
   same happens per use when a record is missing, not `settled` or made from another version of a file; `limitations`
   counts those per build. Only questions with a recorded definition get another request.

   `compiled_branches` and `compiled_branches_sha256` name the records of the lines that each build leaves out in the
   same way. They set aside questions about functions that are in no reviewed build.

   After either limit, `coverage.limited_run` names the setting, the batches that ran and how many were kept back,
   and `limitations` starts with a sentence that says so. It is `null` when nothing was kept back.
   Subjectless batches do not consume the ready-batch budget or launch assessors/reviewers.
   Their `not_dispatched` outcomes are coverage dispositions, not worker failures; invocation
   guidance fingerprints include only actual dispatches or reused role-specific calls.
3. In assessment mode run the control assessor over supported obligations with bounded in-process
   evidence retrieval. Validate citations, subject scope and closed proposals. Missing evidence,
   failed worker or assumed prerequisites cannot yield a satisfied control.
   Under Dagster the four cells run in processes of their own and work through all batches together: a cell
   claims a batch, whichever cell it was assigned to, and each cell then returns the results of its own
   batches. The first cell always works. Another one joins only when the machine has memory and processors
   for one more process ([sizing](job-tuning.md)), and never after a memory fault or with a fixed number of
   parts; otherwise it waits for its results. The model call limits count the calls of all cells together
   (`metadata/model-calls/`). When a cell process ends early, the others redo the batches it had open.
   Failures are counted over all cells (`progress/` in the validation spool), and a failure that must stop
   the assessment stops every cell.
4. In qualification mode use the synthetic path, retaining qualification-only status; it is not
   an alternate way to obtain assessed target evidence.

The [assessment flow](owasp-control-assessment.md#assessment-flow) is `staged` by default:
consider, elaborate, gather evidence, assess, conclude. Set `review_flow = "direct"` for
the previous retrieve/final protocol. The verifier uses the same configured flow from scratch.
Both staged roles use `settings.max_text_chars` for questions, criteria and assessment bases.
Conclusions must cite assessed references in `supporting` for `satisfied` and
`contradictory` for `not_satisfied`, or narrow to `cannot_verify`. A malformed turn
retries the same stage; the published workbench's `telemetry[].attempts` counts individual
attempts, whereas producer gaps are not a one-to-one record of failed turns.

### `verification`

1. In `verification.cell_01` to `verification.cell_04`, and then in `verification.independent_review`,
   start a fresh reviewer context with original evidence and obligations, not the worker's answer or
   transcript. Each verification cell takes the batches of the validation cell with the same number,
   and only those that need an independent review. Under Dagster the validation cells have
   usually done these reviews already, each one as soon as its own first pass was finished.
   An answer written by the reviewer's own model (as rescue or refusal fallback) is reviewed by the assessor's
   model. When one model served both sides, the obligation stays `unresolved` with a named gap.
   A reply can be valid and still say that the model will not do the task. This is decided for each answer, for
   the assessor and the reviewer: only the refused questions go to the next model of
   `[inference].refusal_fallback_models`, also when the reply comes from a recording. An answer that says what is
   missing in the source, or how far an attack could be followed, is not a refusal. Neither is one with a verdict
   and citations or with requests for more source. A technical error of one fallback model does not end the search: the next model is asked, and the
   reason names who refused and who failed. A row with some refused questions is `incomplete`, and one with only
   refused questions is `refused`. The good answers of the same batch are kept; the batch is `incomplete`, or
   `failed` when every row was refused.
2. Resolve and validate both sets of proof obligations. A satisfied proposal requires agreeing
   independent assessment; otherwise downgrade it to `cannot_verify`.
3. Preserve disagreements and adverse hypotheses separately. A failed obligation without a hypothesis
   becomes an observation built from its rationale and contradicting citations. Observation state is provisional/
   awaiting verification, not an inference-review confirmed finding. Retain worker/reviewer
   attempt and reuse counts, citations and unresolved obligations.
4. Two models that agree on a failure have read the same excerpt, so their agreement does not show that outside
   input reaches it. This matters for controls about input handling, memory safety and access to objects that the
   caller chooses, which `NEEDS_OUTSIDE_INPUT` in `owasp_workbench/engine.py` lists. For these, a C or C++ failure
   counts as a verified gap only when accepted facts show that the failing function reads outside input or handles
   a request from another machine. Otherwise it is still published, with `untrusted_input: "not_shown"` and a
   limitation, but it is not in `verified_gaps_indexed` and has no `verified_gap` in the index. The threat model
   does not take it over and counts it in a gap of its own. It stays a lead for the review jobs, with the same label,
   so that it is scored before anything is filtered. Other controls, such as hard-coded keys, disabled TLS checks or
   secrets in logs, and other languages are not affected.
5. Each function is judged by itself. `failures` of a control gap lists every failing function with its place and its
   own `untrusted_input`; the label of the gap itself is `shown` when at least one of them is. A failure that both
   models agree on is verified even when they disagree about another function of the same row: the gap then holds
   only the agreed failures, with their CWEs and mechanisms, and says `independently_assessed`. The row keeps its own
   `dissent`. The disputed and open answers are not in the gap and are never verified by it. Data indexing makes
   [one lead per failing function](../architecture/owasp-control-workbench.md#one-lead-per-failing-function).

### `join`

1. In `join.deterministic_join`, require one terminal result per dispatchable applicability row,
   no duplicate/out-of-selection results, and none for nondispatchable rows.
2. Preserve applicability, execution, control status, verification, coverage, observations and
   limitations as separate fields. Do not equate completion with satisfaction.

### `publication`

1. In `publication.publish_indexes`, bind standards, selection, classifications, applicability,
   batches, retrieval/configuration, guidance, model and parser identities.
2. Write immutable SQLite shards (`owasp_workbench.sqlite` and domain shards) into
   `jobs/job_owasp_control_assessment/default/attempt_<NNNN>/out/owasp_workbench/`, with
   `owasp-workbench-manifest.json` in `out/owasp_documents/` binding resolved upstream `Artifact`
   digests.
3. In `publication.publish_handoff`, write `out/owasp_documents/` with exact selected/joined
   accounting, catalog/selected/dispatched/assessed/reviewed/unresolved coverage counts (see
   [how the questions add up](#how-the-questions-add-up)) and model
   telemetry, retain protected model receipts in `out/owasp_model_receipts/`, and write the
   control-gap projection to `out/owasp_control_gaps/owasp-control-gaps.json`. Stream scoped
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, seal `attempt_<NNNN>` read-only
   (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`), and atomically
   flip `jobs/job_owasp_control_assessment/default/current -> attempt_<NNNN>`. Typed
   `coverage_disposition` is partial for unresolved applicability/coverage, `cannot_verify`,
   declared gaps or failed cells, and configured `parser_versions` must match implemented rule
   versions before assessment starts.

### How the questions add up

Every question about a function or place is in exactly one of these parts of `coverage`, so
`questions` is their sum:

| Key | Questions |
| --- | --- |
| `questions_asked` | sent to a model |
| `questions_in_batches_not_run` | in a batch beyond `max_batches`, or not named in `only_batches` |
| `repeated_questions` | the same question for another component; it takes over the answer |
| `questions_left_out_by_control_choice` | of a control that `only_controls` doesn't name or `skip_controls` does; `questions_of_controls_not_chosen` has the numbers per control |
| `questions_left_out_by_control_group` | not chosen by a `sample`, or in a group that is `off` |
| `questions_beyond_limit` | beyond `max_questions`, by control; `questions_by_reach` has them by how the place is reached |
| `questions_not_asked_by_reason` | `does_nothing`, `not_compiled` and `bundled_library`, by control |

`refused_questions`, `rows_with_refused_questions` and `refused_reviews` count, within the questions asked, what no
model would answer or review.

## Dataflow

```mermaid
flowchart LR
  upstream["jobs/<upstream>/*/current/out/<artifact>/ (Job.consumes)"] --> inputs["characterization.load_inputs"]
  job["job_owasp_control_assessment"] --> standards["standards_selection"]
  job --> inputs
  inputs --> classify["characterization.classify_components"]
  standards --> app["applicability.build_matrix"]
  classify --> app
  app --> partition["batching.partition_work"]
  partition --> packages["batching.build_packages"]
  packages --> cells["validation.cell_01 / validation.cell_02 / validation.cell_03 / validation.cell_04"]
  cells --> verifycells["verification.cell_01 / cell_02 / cell_03 / cell_04"]
  verifycells --> verify["verification.independent_review"]
  verify --> join["join.deterministic_join"]
  join --> indexes["publication.publish_indexes"]
  indexes --> pub["publication.publish_handoff"]
  pub --> data["current/out/{owasp_workbench,owasp_documents,owasp_model_receipts,owasp_control_gaps}/"]
  app -. "unsupported / unresolved" .-> gaps["streaming gaps.jsonl"]
  cells -. "failed / capped" .-> gaps
  gaps --> join
  join -. "duplicate / missing / foreign row" .-> reject["fail attempt (no current flip)"]
```

`standards_selection` contains the two units described above. All evidence access resolves declared
`Job.consumes` `Artifact`s from `jobs/<upstream>/*/current/out/` within
[job input contracts](../architecture/job-input-contracts.md) and
[bounded retrieval](../architecture/python-and-retrieval.md).

## Gaps

This workbench retains domain strings in row results, evidence, limitations and the result artifact.
At the job boundary `_gap_records` streams scoped `appsec-review/producer-gap/1` records into
`jobs/job_owasp_control_assessment/default/attempt_<NNNN>/gaps.jsonl` with `producer_reported_gap`
and default nonretryable metadata; nonretryable is not advisory. `scope_id` names the component and its
controls (a long list is cut and ends with the number left out). Later units pass a record on unchanged
instead of writing it again, and `reviewer: not_dispatched` stays only on rows no reviewer answered. Inspect both `gaps.jsonl` /
`status.json` (`appsec-review/instance-status/1`) under [job interchange](../architecture/job-interchange.md)
and the bound workbench result in `out/owasp_documents/` and `out/owasp_control_gaps/`.

| Actual reason family | Scope and cost |
| --- | --- |
| Pinned abridged fixture; synthetic qualification input | Standards/input mode cannot establish customer target safety. Assessment rejects fixtures. |
| Unresolved component purpose/trust role or applicability | Component/control routing remains uncertain. |
| No reviewed versioned proof procedure; dynamic/runtime/manual evidence not authorized or no accepted environment-bound adapter | Control dimension unsupported, not satisfied or N/A by absence. |
| Discovery scan/file/byte caps; ambiguous/conflicting/unresolved ownership or location (a source belongs to every accepted Visual Studio project that lists it, otherwise to every component with the closest root, and is assessed under each); unsupported language; Python parse failure; subject/evidence bounds | Named component/file/subject population omitted, with known or explicitly unknown counts. |
| Source lines outside the subject, excerpt/character caps, structured metadata and routing-only evidence notices | The evidence establishes only its stated scope; tags/priority/graph context are not control proof. |
| Worker failed; `batch not launched: max_batches cap; row remains accounted and unresolved`, or `not in only_batches` in place of `max_batches cap` | Failed or unasked batch still needs terminal rows. |
| `not checked: <file> lines <first>-<last>` | C or C++ code whose blocks the scanner can't read. Nobody was asked about the functions in it; `coverage.source_not_read` has the totals. |
| `not checked: <function> …, handler of <message>` | A declared handler of a remote message without a question, with the reason. |
| `not checked: message <name>, declared at ?` | A declared message whose handler isn't known for certain; it may be inherited or written by a macro. `coverage.message_handlers.messages_without_a_known_handler` counts these and the next kind. |
| `not checked: handlers of possible remote messages in <file>: ?` | Places that look like handlers of remote messages, without a certain function. |
| `not checked for ignored rule breaks: …` | Code that does a handler's work, but is too long or belongs to no component that was asked. |
| `max_questions = <n> left out <m> questions` | The places farther from the network; no model was asked about them. |
| Components without a target class | One line names up to 40 components with their number of supported source files, plus the totals. Nothing in them was assessed. A second line per reason says why they have none: empty (no fault), only build code, only code of other origin, no supported language, no C or C++ code to find sockets in, a network client, no input from outside, or no evidence. `scripts/compare-target-classes.py --run runs/<run-id>` shows each component before and after today's rules. |
| `network services: <n> files open a listening socket or call code that does, but belong to no component ?` | They are shared code that no project lists, lie in the top folder, or belong to a program beyond the bound of components that the target catalog finds in source. A run with a catalog from before that step names every listening program without a project file here. Nobody is asked about these files. |
| `accepted subject index scan cap reached` | Names the record kinds and the number of index parts with unread records. File and subject order had fewer hints. |
| `worker: not checked: no answer from the provider (component …, control …)`, also with `reviewer` or `second verifier` | The provider works but didn't answer this question, also when asked again. If this holds for more than `lanes.incomplete_gap_ratio` of a step's rows, and not only for a few requests, the job stops instead. It also stops if the provider is down ([recovery runbook](recovery-repair.md#when-the-model-provider-gives-no-answer)). |
| `worker: input_budget (component …, control …)`, `reviewer: input_budget (…)` | The named obligations have no answer, or no independent review, because the request was too large even after splitting. |
| `review not independent (component …, control …)` | The named model both answered and reviewed; the obligations stay unresolved. |
| `refused: no configured model would answer this question, so nothing is known about it` | Every model refused this question. It says nothing about the code. When a fallback model failed for a technical reason instead, the text names that model and the reason. |
| `worker: incomplete, <n> question(s) were refused` | The other answers of the row are kept. |
| `not assessed: the function does nothing in the reviewed source ...` | A function without effect; no model was asked. |
| `not assessed: the file is a bundled copy of ...` | Known vulnerabilities come from the dependency analysis; local changes to the copy are not reviewed. |
| `worker: <status>`, `reviewer: <status>` | Missing evidence, transport, timeout, invalid answer or bounded protocol failure; inspect the retained model receipt. |
| `model did not return this obligation` or the unsupported obligation's own reason | Exact obligation remains unassessed. |
| Authentic evidence does not concern the named subject; incomplete/redacted/ambiguous evidence; complete function does not resolve external authorization policy/middleware/identity/guard prerequisites | Citation-check reasons are retained with their exception type. A genuine location does not establish a different subject or a missing control prerequisite. |
| Material prerequisites assumed/requested; satisfied proposal has unresolved proof requirements; adverse proposal lacks subject-bound contradiction evidence | Proposition is downgraded to `cannot_verify`. |
| Material obligations unresolved; admissible evidence conflict; elevated observation lacks independent verification | No safe/unsafe conclusion; dissent and provisional observations remain visible. |
| `check card <card>: <n> question(s) at <m> place(s) not checked: <reason>` | Only with [check cards](#check-cards). The reason is the limit, a refusal, a question set aside, or a failed call. For a limit the numbers of each component follow. Source of several components is one place here and counts for each of them there. |
| `check cards: <n> question(s) for build tools not checked: this job reads no tool results` | The hardening checks of the build have them. |
| `check cards: places may be missing: <reason>` | Tags, recognisers or the graph are incomplete, so the number of places is too low. |
| `check card <card>: <n> problem(s) raised and not verified: <why>` | A model named a problem, but the second reviewer could not be asked or did not decide. It is not a finding. |
| `check cards: <n> concern(s) recorded besides the checklist questions; nobody verified them` | They are in the coverage record. |
| Source procedures establish only named subjects; runtime/manual ingestion and live-model efficacy are separate unpassed gates | Standing result limitations, not claims that those checks ran. |

Duplicate/missing join rows, bad accepted hashes, incompatible modes and schema violations fail
the job; they are not successful coverage. Check the real target and the walk's expected cause
list before accepting any coverage cost. [T-001](../TODO.md) names the remaining language/control,
environment-bound runtime/manual and live-model efficacy acceptance work; catalog completeness
does not close it.

A step that faults is retried once. A second fault of the same step fails the job (`Job.stop_on_fault`):
nothing is sealed as `current`, and no job that needs its results starts. Independent jobs, also paid ones, go on. A batch without a
usable answer stays a gap; a batch that failed through the machine or our own code faults its step. Fix
the cause and restart the same run ([recovery runbook](recovery-repair.md#a-step-that-fails-twice)).

## Acceptance

1. **A. Inputs:** Compare pinned standards/profile selection, resolved `jobs/<upstream>/*/current/out/`
   `Artifact` digests, component citations and mode with the claim and result. Record all discovery/
   subject/batch bounds and confirm qualification inputs were not admitted to assessment.
2. **B. Independent comparison:** Independently count selected catalog controls and component/
   control row identities. Reconcile dispatchable, nondispatchable, capped and joined rows exactly
   once; compare subject spans and evidence hashes with accepted sources. Separately count
   worker attempts, independent-review attempts, satisfied/adverse/unresolved obligations and
   lead-eligible provisional observations.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records and reconcile the bound
   result's row/evidence/standing limitations without double counting. Record unknown omitted-subject
   counts honestly, distinguish routing N/A from unsupported evidence, and stop on unexpected causes.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   catalog/selection, row IDs, subject fingerprints, model receipts and coverage partitions under
   `jobs/job_owasp_control_assessment/default/current/out/`. Qualification and assessment baselines
   are not interchangeable.

## Resume and invalidation

Each execution runs as an atomic whole-job attempt inside a fresh
`jobs/job_owasp_control_assessment/default/attempt_<NNNN>/` directory without salvaging partial
batches or unit checkpoints from prior attempts. Within-attempt receipts bind mode, per-component
semantic packages, guidance hash, model policy, result-rule and parser versions and typed
limits, revalidating every cited reference before sealing `attempt_<NNNN>` read-only (`chmod a-w`)
and atomically flipping `current -> attempt_<NNNN>`. The six values in the `parser_versions` table
must equal the versions the code has, or the job stops. Model answers recorded earlier can be used
again when that is switched on; see
[reusing paid answers](recovery-repair.md#reusing-paid-answers-after-a-restart).

`whole_source_lookups` decides whether follow-up turns and review requests stay the same. A run resolved
before the setting existed counts as `false`: its requests are the ones it was paid for, and its recorded
answers can be used again. When such a run takes the setting, the first turn of a question stays the same,
but later turns and reviews get other source and are asked again. Measured on the last two attempts of one
large C++ run: 523 of 954 recorded answers were not used again, about $109 of $176 at the rate card.

It is off by default. In a paid comparison on 139 questions of a large C++ run it found no new real defect
and left all known ones where they were. Six right passes became undecided, and a question cost about 20 to
28 percent more. Asked again, the same passes were lost with the setting and kept without it. The extra
source mostly names more callers and overrides that aren't shown, which raises new doubts. Each question was
asked only once or twice, so a rare find remains possible.

Running `--restart-from-job` on `job_owasp_control_assessment` or any upstream producer invokes
`prepare_topological_restart`, unlinking `current` on `job_owasp_control_assessment` and its
transitive descendants while preserving historical `attempt_<NNNN>` directories for forensics and
retaining valid upstream `*/current` outputs. See
[jobs and runtime](../architecture/jobs-and-runtime.md), [recovery and repair](recovery-repair.md),
[job-local operational tuning](job-tuning.md) and [owasp-control-assessment](owasp-control-assessment.md).
## Model usage

Only [control_assessor](../generated/guidance.md#roles-control_assessor) and
[independent_reviewer](../generated/guidance.md#roles-independent_reviewer) are model-dispatched
here. The deterministic domain mapping selects from
[authentication_session](../generated/guidance.md#personas-authentication_session),
[authorization_access_control](../generated/guidance.md#personas-authorization_access_control),
[cryptography_data_protection](../generated/guidance.md#personas-cryptography_data_protection),
[api_web](../generated/guidance.md#personas-api_web), [mobile_platform](../generated/guidance.md#personas-mobile_platform),
[build_supply_chain](../generated/guidance.md#personas-build_supply_chain) and
[deployment_operations](../generated/guidance.md#personas-deployment_operations), or no mapped
persona. These viewpoints focus the supplied obligation, not the evidence grant. Classification,
applicability, evidence validation and final joining remain deterministic. See
[worker contracts](../architecture/worker-prompt-contracts.md#dispatch-inventory) and
[guidance provenance](../architecture/guidance-procedures.md#selection-and-provenance).
