---
title: "threat_model_generation"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_threat_model_generation"]
last reconciled: "ea03df9695991eafe37065717624278af845a74c"
---

# threat_model_generation

## Purpose

Derive an evidence-linked system-level and per-piece DFD and STRIDE candidate threat model from
accepted structure, interaction and declaration facts, including documented actor/component roles,
security assumptions, sensitive assets and deterministic mitigation corroboration. Outputs remain
artifact-only `routing_context`, never confirmed vulnerability findings or target-supplied design
documents. This deterministic job is enabled by default in the base configuration. Downstream
inference (`review/behavior.py`) may consume an admitted generated model as bounded routing context,
while always returning to original evidence to establish claim predicates.

When supplied, `job_review_data_indexing` projects the accepted root DFD and threat-model documents
into the bounded `threat_boundaries` precomputed product alongside target-authored boundary context,
preserving routing authority, mitigation state/evidence references and citation/omission identities
without claiming deployed runtime topology.

<!-- generated:begin job=job_threat_model_generation -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/datasets.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

threat_model_generation

Job: `job_threat_model_generation`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `assembly` | `assembly.dfd` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L404) |
| `assembly` | `assembly.pieces` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L421) |
| `facts` | `facts.declarations` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L399) |
| `facts` | `facts.interactions` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L393) |
| `facts` | `facts.structure` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L388) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L349) |
| `publication` | `publication.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L525) |
| `publication` | `publication.render` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L509) |
| `threats` | `threats.enumerate` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L439) |
| `validation` | `validation.resolve_citations` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L474) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_clang_static_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_code_graph_index` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | handoff | optional | gap |
| `job_codeql_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/3` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_cpp_symbol_index` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_dependency_intelligence` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | handoff | optional | gap |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_evidence_collection` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_language_build` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_owasp_control_assessment` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_owasp_control_assessment` | `owasp_workbench` | `appsec-review/owasp-index-shard/1` | handoff | optional | gap |
| `job_owasp_control_assessment` | `owasp_control_gaps` | `appsec-review/owasp-control-gap/1` | handoff | optional | gap |
| `job_review_prioritization` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_security_tagging` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | handoff | optional | gap |
| `job_svf_alias_analysis` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `handoff` | `appsec-review/job-handoff/2` | handoff | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | handoff | optional | gap |
| `job_tree_sitter_ast` | `handoff` | `appsec-review/job-handoff/2` | handoff | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | handoff | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `generated_dfd` | `publication` | `appsec-review/generated-dfd/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `generated_model_evidence` | `publication` | `appsec-review/generated-model-evidence/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `generated_model_views` | `publication` | `text/markdown` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `generated_otm` | `publication` | `otm/0.2.0` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `generated_sarif` | `publication` | `application/sarif+json;version=2.1.0` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `generated_threat_model` | `publication` | `appsec-review/generated-threat-model/2` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `generated_tm7` | `publication` | `application/xml+tm7` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `threat_model_documents` | `publication` | `appsec-review/threat-model-generation/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `threat_model_observations` | `publication` | `appsec-review/retrieval-index/2` | indexed | `observations` | `find`, `query_observations`, `query_precomputed`, `search` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

No job-level model declaration; absence of a task binding remains [T-147](../TODO.md), not a nonexecution claim.

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/acceptance/test_threat_model_generation.py` |
| integration | `tests/integration/job_threat_model_generation/test_threat_model_jobrunner.py`<br>`tests/integration/test_threat_model_generation.py` |
| live | None declared |
| unit | `tests/test_threat_model_interaction_fidelity.py`<br>`tests/test_threat_model_projection.py`<br>`tests/unit/job_threat_model_generation/test_contract.py`<br>`tests/unit/job_threat_model_generation/test_handlers.py`<br>`tests/test_threat_model_assembly.py`<br>`tests/test_threat_model_codec.py`<br>`tests/test_threat_model_contract.py`<br>`tests/test_threat_model_declarations_lane.py`<br>`tests/test_threat_model_documents.py`<br>`tests/test_threat_model_generation_job.py`<br>`tests/test_threat_model_index_view.py`<br>`tests/test_threat_model_lane_interactions.py`<br>`tests/test_threat_model_lane_structure.py`<br>`tests/test_threat_model_lanes.py`<br>`tests/test_threat_model_otm.py`<br>`tests/test_threat_model_pieces.py`<br>`tests/test_threat_model_reference.py`<br>`tests/test_threat_model_render.py`<br>`tests/test_threat_model_schemas.py`<br>`tests/test_threat_model_svg.py`<br>`tests/test_threat_model_threats.py`<br>`tests/test_threat_model_tm7.py`<br>`tests/test_threat_model_validation.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_owasp_control_assessment`, `job_cbmc_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_threat_model_generation"]
  producer0["job_artifact_indexing"]
  input0["handoff"]
  input_schema0["appsec-review/job-handoff/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_artifact_indexing"]
  input1["artifact_catalog"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_artifact_indexing"]
  input2["artifact_relationships"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_binary_evidence_indexing"]
  input3["handoff"]
  input_schema3["appsec-review/job-handoff/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_binary_evidence_indexing"]
  input4["binary_functions"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_ci_configuration_analysis"]
  input5["handoff"]
  input_schema5["appsec-review/job-handoff/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_ci_configuration_analysis"]
  input6["ci_observations"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_ci_configuration_analysis"]
  input7["ci_findings"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_clang_static_analysis"]
  input8["handoff"]
  input_schema8["appsec-review/job-handoff/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_clang_static_analysis"]
  input9["clang_static_observations"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_code_graph_index"]
  input10["handoff"]
  input_schema10["appsec-review/job-handoff/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_code_graph_index"]
  input11["code_graph_facts"]
  input_schema11["appsec-review/graph-fact/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_codeql_analysis"]
  input12["handoff"]
  input_schema12["appsec-review/job-handoff/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_codeql_analysis"]
  input13["codeql_observations"]
  input_schema13["appsec-review/codeql-sarif-normalizer/3"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_cpp_compiled_analysis"]
  input14["handoff"]
  input_schema14["appsec-review/job-handoff/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_cpp_compiled_analysis"]
  input15["cpp_build_graph"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_cpp_compiled_analysis"]
  input16["infer_observations"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_cpp_symbol_index"]
  input17["handoff"]
  input_schema17["appsec-review/job-handoff/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_cpp_symbol_index"]
  input18["clangd_symbols"]
  input_schema18["appsec-review/retrieval-index/2"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_dependency_intelligence"]
  input19["handoff"]
  input_schema19["appsec-review/job-handoff/2"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_dependency_intelligence"]
  input20["native_spdx"]
  input_schema20["SPDX-2.3"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_dependency_intelligence"]
  input21["dependency_context"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_evidence_collection"]
  input22["handoff"]
  input_schema22["appsec-review/job-handoff/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_evidence_collection"]
  input23["static_tool_observations"]
  input_schema23["appsec-review/retrieval-index/2"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_language_build"]
  input24["handoff"]
  input_schema24["appsec-review/job-handoff/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_language_build"]
  input25["build_actions"]
  input_schema25["appsec-review/retrieval-index/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_owasp_control_assessment"]
  input26["handoff"]
  input_schema26["appsec-review/job-handoff/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_owasp_control_assessment"]
  input27["owasp_workbench"]
  input_schema27["appsec-review/owasp-index-shard/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_owasp_control_assessment"]
  input28["owasp_control_gaps"]
  input_schema28["appsec-review/owasp-control-gap/1"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_review_prioritization"]
  input29["handoff"]
  input_schema29["appsec-review/job-handoff/2"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_review_prioritization"]
  input30["priority_items"]
  input_schema30["appsec-review/retrieval-index/2"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_security_tagging"]
  input31["handoff"]
  input_schema31["appsec-review/job-handoff/2"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_security_tagging"]
  input32["tag_assignments"]
  input_schema32["appsec-review/tag-assignment/1"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_svf_alias_analysis"]
  input33["handoff"]
  input_schema33["appsec-review/job-handoff/2"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
  producer34["job_svf_alias_analysis"]
  input34["svf_alias_sets"]
  input_schema34["appsec-review/retrieval-index/2"]
  producer34 --> input34 --> job
  input34 -. schema .-> input_schema34
  producer35["job_target_catalog"]
  input35["handoff"]
  input_schema35["appsec-review/job-handoff/2"]
  producer35 --> input35 --> job
  input35 -. schema .-> input_schema35
  producer36["job_target_catalog"]
  input36["source_files"]
  input_schema36["appsec-review/retrieval-index/2"]
  producer36 --> input36 --> job
  input36 -. schema .-> input_schema36
  producer37["job_target_catalog"]
  input37["declaration_symbols"]
  input_schema37["appsec-review/retrieval-index/2"]
  producer37 --> input37 --> job
  input37 -. schema .-> input_schema37
  producer38["job_target_catalog"]
  input38["components"]
  input_schema38["appsec-review/retrieval-index/2"]
  producer38 --> input38 --> job
  input38 -. schema .-> input_schema38
  producer39["job_target_catalog"]
  input39["target_documents"]
  input_schema39["appsec-review/retrieval-index/2"]
  producer39 --> input39 --> job
  input39 -. schema .-> input_schema39
  producer40["job_target_catalog"]
  input40["build_units"]
  input_schema40["appsec-review/retrieval-index/2"]
  producer40 --> input40 --> job
  input40 -. schema .-> input_schema40
  producer41["job_tree_sitter_ast"]
  input41["handoff"]
  input_schema41["appsec-review/job-handoff/2"]
  producer41 --> input41 --> job
  input41 -. schema .-> input_schema41
  producer42["job_tree_sitter_ast"]
  input42["tree_sitter_ast"]
  input_schema42["appsec-review/tree-sitter-normalizer/1"]
  producer42 --> input42 --> job
  input42 -. schema .-> input_schema42
  output0["generated_dfd"]
  output_schema0["appsec-review/generated-dfd/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["generated_model_evidence"]
  output_schema1["appsec-review/generated-model-evidence/1"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["generated_model_views"]
  output_schema2["text/markdown"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["generated_otm"]
  output_schema3["otm/0.2.0"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["generated_sarif"]
  output_schema4["application/sarif+json;version=2.1.0"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["generated_threat_model"]
  output_schema5["appsec-review/generated-threat-model/2"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["generated_tm7"]
  output_schema6["application/xml+tm7"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["threat_model_documents"]
  output_schema7["appsec-review/threat-model-generation/1"]
  job --> output7
  output7 -. schema .-> output_schema7
  output8["threat_model_observations"]
  output_schema8["appsec-review/retrieval-index/2"]
  job --> output8
  output8 -. schema .-> output_schema8
```

<!-- generated:end -->

## Process

The [handler](../../src/appsec_review/jobs/job_threat_model_generation/job.py) uses
[bounded index views](../../src/appsec_review/threat_model/index_view.py), not a checkout or model.
The consumer boundary is explicit in [review behavior context](../../src/appsec_review/review/behavior.py).

### `load`

1. In `load.accepted_inputs`, verify the four reference-data catalogs (`interaction-catalog.json`,
   `threat-templates.json`, `crosswalk.json`, `piece-taxonomy.json`) and require an authenticated
   evidence target snapshot. Record run/attempt/snapshot/reference/settings hashes in `origin`.
2. Open declared inputs across all twelve upstream producers to record exact input-ledger states.
   Record the unregistered deployment-inventory producer (`not_registered` row; `input_unavailable`
   gap emitted when `require_deployment_inventory = true`, while exposure unknowns remain explicit
   in the model documents regardless).
3. Write attempt-owned canonical working records; missing or changed admitted bytes fail.

### `facts`

1. In `facts.structure`, hold the configured resource reservation while reading bounded catalog,
   artifact and build evidence. Derive process/structure facts with bounded link traversal
   (`max_link_depth`), provenance, input counts and explicit unknowns; do not infer deployed
   architecture merely from a directory name.
2. In `facts.interactions`, read eligible graph entry/sink, guard/sanitizer, syntax-call
   (`max_callee_queries`) and priority-signal rows using the pinned interaction catalog. Retain
   evidence basis and location limitations.
3. In `facts.declarations`, read bounded declared interfaces/documents, symbols, dependency and SPDX
   context, security tags, OWASP control results/gaps and CI/static tool observations.
4. Each lane reports only its own unavailable/partial inputs, truncations, empty result and
   provenance/location gaps. Write immutable working references for later assembly.

### `assembly`

1. In `assembly.dfd`, recheck reference hashes and join all three fact lanes into processes, data
   stores, external entities, flows, trust boundaries, entry points, actors, assets, explicit
   `roles`, security `assumptions` and unknowns.
2. Apply deterministic identity/merge and bound rules, retaining stronger evidence first and
   recording truncated populations instead of claiming a complete DFD.
3. In `assembly.pieces`, partition the assembled model into bounded functional subsystem pieces
   (such as authentication, API ingress, persistence or build/CI) using `piece-taxonomy.json`,
   component/tag signals and `max_pieces` / `min_piece_elements` when `emit_piece_models = true`.

### `threats`

1. In `threats.enumerate`, match boundary-crossing flows and (when `emit_element_stride_threats = true`)
   processes, data stores and external entities against pinned STRIDE templates and control crosswalks.
2. Read `threats[].control_assessments` for the exact expected ASVS requirement and failure
   mode, what the cited operation proves, and what is still missing. A `cannot_verify` row
   identifies the missing fact and its supplier; a `partially_supported` row also identifies
   the established fact and its citations. A directory match, component verdict or dependency
   advisory belongs only to boundary context. Do not infer a missing authorization check from
   missing evidence, or promote a partial answer into a finding.
3. For an accepted indexed run, use the [operator and Python lookup](retrieval-mcp.md)
   `query_dfd_controls` with an exact flow or threat ID. Request `view=boundary_context`
   separately for a flow; a missing or historical projection is not evidence of absence.

### `validation`

1. In `validation.resolve_citations`, resolve cited identities across elements, flows, boundaries,
   entry points, actors, assets, roles, assumptions, pieces, threats and mitigation references
   against admitted inputs.
2. Remove records with no resolving support and demote them to `citation_unresolved` unknowns;
   cascade dependent flow/piece/threat removals without reporting duplicate gaps.
3. Write the validated assembly and remaining threats, with citation and demotion counts.

### `publication`

1. In `publication.render`, render overall and per-piece Markdown, Mermaid, Graphviz DOT,
   deterministic SVG diagrams (`emit_svg`), Microsoft Threat Modeling Tool `.tm7` XML (`emit_tm7`)
   and Open Threat Model `otm.json` (`emit_otm`) from validated records and joined prior gaps. If
   a rendering or export bound is reached, record its `truncated` gap and rerender so views name it.
2. In `publication.publish_handoff`, assemble root and per-piece DFD, threat-model, evidence and
   result documents; validate JSON Schemas, cross-references, counts, `max_core_bundle_kb` and
   artifact bindings.
3. Re-render all emitted text, SVG, XML and JSON views and compare exact bytes with `publication.render`.
   Reject changed working files or nonpure rendering. The final unit returns no duplicate gaps:
   originating units already reported each one.

## Dataflow

```mermaid
flowchart LR
  job["job_threat_model_generation"] --> load["load.accepted_inputs"]
  catalog["job_target_catalog + optional upstream shards"] --> load
  load --> structure["facts.structure"]
  load --> interactions["facts.interactions"]
  load --> declarations["facts.declarations"]
  structure --> assembly["assembly.dfd"]
  interactions --> assembly
  declarations --> assembly
  assembly --> pieces["assembly.pieces"]
  pieces --> threats["threats.enumerate"]
  threats --> resolve["validation.resolve_citations"]
  resolve --> render["publication.render"]
  render --> publish["publication.publish_handoff"]
  publish --> dfd["generated_dfd"]
  publish --> tm["generated_threat_model"]
  publish --> evidence["generated_model_evidence"]
  publish --> views["generated_model_views (MD / MMD / DOT / SVG)"]
  publish --> tm7["generated_tm7 (.tm7)"]
  publish --> otm["generated_otm (otm.json)"]
  publish --> result["threat_model_documents"]
  dfd --> pre["job_review_data_indexing / threat_boundaries"]
  tm --> pre
  load -. "input_unavailable" .-> gaps["producer-gap/1"]
  resolve -. "location_unresolved" .-> gaps
  gaps --> result
  publish -. "schema / reference / rerender failure" .-> reject["reject publication"]
```

Each input read follows [accepted-upstream admission](../architecture/job-input-contracts.md#admission-and-read-receipts);
index custody is described in [accepted index sets](../architecture/python-and-retrieval.md#accepted-index-sets).
No model, scanner, network or target execution is commissioned.

## Gaps

This job sets strict gaps. The [constructors](../../src/appsec_review/threat_model/view.py)
use real `producer-gap/1` codes, all with `retryable = false` here. Re-running this consumer over
the same accepted inputs cannot repair upstream coverage. **Nonretryable does not mean advisory.**
See [canonical gap semantics](../architecture/job-interchange.md#the-control-layer-beneath-the-envelope).

| Code | Scope and walk meaning |
| --- | --- |
| `input_unavailable` | Absent or disabled optional producer, or unregistered deployment inventory ([T-108](../TODO.md)) when `require_deployment_inventory = true`. |
| `output_missing` | Declared producer/dataset published no material. |
| `producer_reported_gap` | Dataset accepted with partial upstream coverage; readable, not complete. |
| `truncated` | Named query, element/role/assumption/piece/threat/bundle bound, SVG/render node-edge limit or `.tm7` export cap. |
| `empty_result` | Fact lane read inputs but established no facts. |
| `provenance_unavailable` | Structure names/paths were redacted or truncated by the index; affected processes are identified by record instead of name. |
| `location_unresolved` | Fact lacks a usable location, or final cited record is demoted during citation validation. |

Reference-data corruption, admitted-input tampering, malformed working records, core-bundle budget
violations that fail validation, and non-reproducible renders fail publication. Deployment exposure
remains explicit in `unknowns` until [T-108](../TODO.md) exists, even when `require_deployment_inventory = false`
allows complete upstream inputs to finish without an unregistered-producer gap.

## Acceptance

1. **A. Inputs:** Compare claim pins and input-ledger states/hashes with accepted catalog, artifact,
   build, graph, syntax, declaration, dependency, tagging, OWASP, CI, static-tool and priority
   inputs. Verify target snapshot, `settings_sha256` and four reference hashes; distinguish
   declared-but-unread rows from records actually read.
2. **B. Independent comparison:** Independently count relevant accepted structure, interaction and
   declaration rows and resolve sample DFD elements, flows, roles, assumptions, pieces and entry
   points to them. Reconcile retained, capped and demoted records with model counts. Verify
   evidence-set membership, corroborated/contradicted/unexamined mitigation citations and
   byte-identical fresh rendering of Markdown, Mermaid, DOT, SVG, `.tm7` and OTM artifacts.
3. **C. Gaps:** Group verified outcomes by the seven codes above, preserving originating unit and
   scope. Compare the joined result without double counting. Record deployment-exposure unknowns and
   any active `require_deployment_inventory` gap; stop for any unexpected cause rather than treating
   `retryable = false` as acceptance.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace, with
   origin hashes, ledger states/read counts, model identities, piece count, unknowns and demotions.
   A later comparison must name changed evidence, reference data or bounds.

## Resume and invalidation

Whole-job [runtime reuse](../architecture/jobs-and-runtime.md#wave-1-resumability) binds resolved
configuration (up to compatible `[operational.*]` tuning), dataset contract, target snapshot,
component releases and admitted upstream digests; a repaired upstream producer changes its pin and
invalidates this consumer without rerunning unrelated producers, while any failed or invalidated
threat-model run re-executes in full inside a fresh `attempts/<attempt_id>/` workspace without
copying path/hash-bound working artifacts across attempts. Reference hashes are checked repeatedly
within the attempt, and reference, schema or render changes require fresh validation. See
[job-local operational tuning](job-tuning.md) and [threat-model-generation](threat-model-generation.md#tuning-and-whole-job-recovery-job_threat_model_generation).
