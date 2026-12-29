---
title: "threat_model_generation"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_threat_model_generation"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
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
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

threat_model_generation

Job: `job_threat_model_generation`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `assembly` | `assembly.dfd` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L684) |
| `assembly` | `assembly.pieces` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L701) |
| `facts` | `facts.declarations` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L666) |
| `facts` | `facts.interactions` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L660) |
| `facts` | `facts.structure` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L655) |
| `load` | `load.accepted_inputs` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L610) |
| `publication` | `publication.publish_handoff` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L809) |
| `publication` | `publication.render` | 1 | `lifecycle` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L793) |
| `threats` | `threats.enumerate` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L719) |
| `validation` | `validation.resolve_citations` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_threat_model_generation/job.py#L758) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | current_out | required | reject |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | current_out | optional | gap |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | current_out | required | reject |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | current_out | optional | gap |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | current_out | required | reject |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_owasp_control_assessment` | `owasp_workbench` | `appsec-review/owasp-index-shard/1` | current_out | required | reject |
| `job_owasp_control_assessment` | `owasp_control_gaps` | `appsec-review/owasp-control-gap/1` | current_out | optional | gap |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | current_out | required | reject |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | current_out | optional | gap |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |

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

Declared predecessors: `job_owasp_control_assessment`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_threat_model_generation"]
  producer0["job_target_catalog"]
  input0["build_units"]
  input_schema0["appsec-review/retrieval-index/2"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_target_catalog"]
  input1["components"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_catalog"]
  input2["source_files"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["catalog_documents"]
  input_schema3["appsec-review/target-catalog/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["declaration_symbols"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["target_documents"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_artifact_indexing"]
  input6["artifact_catalog"]
  input_schema6["appsec-review/retrieval-index/2"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_artifact_indexing"]
  input7["artifact_relationships"]
  input_schema7["appsec-review/retrieval-index/2"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_language_build"]
  input8["build_actions"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_cpp_compiled_analysis"]
  input9["cpp_build_graph"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_cpp_compiled_analysis"]
  input10["infer_observations"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_code_graph_index"]
  input11["code_graph_facts"]
  input_schema11["appsec-review/graph-fact/1"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_code_graph_index"]
  input12["alternate_cpg_index"]
  input_schema12["appsec-review/alternate-cpg/1"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_tree_sitter_ast"]
  input13["tree_sitter_ast"]
  input_schema13["appsec-review/tree-sitter-normalizer/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_review_prioritization"]
  input14["priority_items"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_cpp_symbol_index"]
  input15["clangd_symbols"]
  input_schema15["appsec-review/retrieval-index/2"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_svf_alias_analysis"]
  input16["svf_alias_sets"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_binary_evidence_indexing"]
  input17["binary_functions"]
  input_schema17["appsec-review/retrieval-index/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_dependency_intelligence"]
  input18["dependency_context"]
  input_schema18["appsec-review/retrieval-index/2"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_dependency_intelligence"]
  input19["native_spdx"]
  input_schema19["SPDX-2.3"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_security_tagging"]
  input20["tag_assignments"]
  input_schema20["appsec-review/tag-assignment/1"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_ci_configuration_analysis"]
  input21["ci_observations"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_ci_configuration_analysis"]
  input22["ci_findings"]
  input_schema22["appsec-review/retrieval-index/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_evidence_collection"]
  input23["static_tool_observations"]
  input_schema23["appsec-review/retrieval-index/2"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_codeql_analysis"]
  input24["codeql_observations"]
  input_schema24["appsec-review/codeql-sarif-normalizer/4"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_clang_static_analysis"]
  input25["clang_static_observations"]
  input_schema25["appsec-review/retrieval-index/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_owasp_control_assessment"]
  input26["owasp_workbench"]
  input_schema26["appsec-review/owasp-index-shard/1"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_owasp_control_assessment"]
  input27["owasp_control_gaps"]
  input_schema27["appsec-review/owasp-control-gap/1"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  producer28["job_artifact_security_analysis"]
  input28["artifact_security_observations"]
  input_schema28["appsec-review/retrieval-index/2"]
  producer28 --> input28 --> job
  input28 -. schema .-> input_schema28
  producer29["job_language_build"]
  input29["language_build_receipts"]
  input_schema29["appsec-review/language-build-handoff/2"]
  producer29 --> input29 --> job
  input29 -. schema .-> input_schema29
  producer30["job_codeql_analysis"]
  input30["codeql_plan_and_summary"]
  input_schema30["appsec-review/codeql-analysis-handoff/1"]
  producer30 --> input30 --> job
  input30 -. schema .-> input_schema30
  producer31["job_codeql_analysis"]
  input31["codeql_database"]
  input_schema31["appsec-review/codeql-database-dir/1"]
  producer31 --> input31 --> job
  input31 -. schema .-> input_schema31
  producer32["job_post_build_security_assessment"]
  input32["build_security"]
  input_schema32["appsec-review/retrieval-index/2"]
  producer32 --> input32 --> job
  input32 -. schema .-> input_schema32
  producer33["job_debug_symbol_indexing"]
  input33["normalized_symbols"]
  input_schema33["appsec-review/retrieval-index/2"]
  producer33 --> input33 --> job
  input33 -. schema .-> input_schema33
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
   `threat-templates.json`, `threat-crosswalk.json`, `functional-pieces.json`) and require an authenticated
   evidence target snapshot. Record run/attempt/snapshot/reference/settings hashes in `origin`.
   Then check that every upstream relation points at a record some input holds. A missing target
   fails the step here, naming it, instead of failing publication at the end. This is why
   `ARTIFACT_SECURITY_OBSERVATIONS` is an input: security tags may target its findings. The check
   needs that shard and no lane reads it, so its absence is a ledger row and not a gap.
2. Resolve declared read-only SQLite and JSON `Artifact`s from `jobs/<upstream>/*/current/out/<artifact>/`
   via `Job.consumes` (`BUILD_UNITS`, `COMPONENTS`, `SOURCE_FILES`, `DECLARATION_SYMBOLS`,
   `TARGET_DOCUMENTS`, `ARTIFACT_CATALOG`, `BUILD_ACTIONS`, `CPP_BUILD_GRAPH`,
   `LANGUAGE_BUILD_RECEIPTS`, `CODEQL_PLAN_AND_SUMMARY`, `CODEQL_DATABASE`, `CODE_GRAPH_FACTS`,
   `TREE_SITTER_AST`, `PRIORITY_ITEMS`, `CLANGD_SYMBOLS`, `SVF_ALIAS_SETS`, `BINARY_FUNCTIONS`,
   `DEPENDENCY_CONTEXT`, `TAG_ASSIGNMENTS`, `CI_OBSERVATIONS`, `STATIC_TOOL_OBSERVATIONS`,
   `CODEQL_OBSERVATIONS`, `CLANG_STATIC_OBSERVATIONS`, `OWASP_WORKBENCH`, `NORMALIZED_SYMBOLS`, and
   optional siblings)
   to record exact input-ledger states. Record the unregistered deployment-inventory producer
   (`not_registered` row; `input_unavailable` gap emitted when
   `require_deployment_inventory = true`, while exposure unknowns remain explicit in the model
   documents regardless).
3. Write attempt-owned canonical working records; missing or tampered upstream bytes fail before
   `current` moves.

### `facts`

1. In `facts.structure`, hold the configured resource reservation while reading bounded catalog,
   artifact, and build SQLite shards (`max_query_rows = 50000`). Derive process/structure facts
   with bounded link traversal (`max_link_depth = 32`), provenance, input counts, and explicit
   unknowns; do not infer deployed architecture merely from a directory name. A build that
   CodeQL captured (a Windows script build has no `cpp_build_graph` and often no root) also gets its
   CodeQL scope, joined through the build receipt and the CodeQL plan, and the list of target files
   in the accepted database's source archive. The list is used only when its counts equal the
   accepted CodeQL summary; otherwise the build has a `provenance_unavailable` gap. It says what the
   build compiled, not which of its programs contains a file. A compiled file that no project or
   build point lists goes to the one built binary whose debug symbols name it
   (`NORMALIZED_SYMBOLS`, read through its path index only).
2. In `facts.interactions`, read eligible graph entry/sink, guard/sanitizer, syntax-call
   (`max_callee_queries = 1024`), and priority-signal rows using the pinned interaction catalog.
   Retain evidence basis and location limitations. Languages are compared as families
   (`indexing.matrix.canonical_language`), so a catalog name for `c` or `cpp` matches records stored
   as `C`, `C++` or `C/C++`. One call that the graph, the syntax index and a review signal place at
   the same bytes is one site with all their citations. Records are read to the end in batches of
   `max_query_rows`, except syntax calls, where that is the limit for each callee name.
3. In `facts.declarations`, read declared interfaces/documents (`max_declaration_records = 20000`),
   symbols, dependency and SPDX context, security tags, OWASP control results/gaps, and CI/static
   tool observations. Every input is read to the end: `max_query_rows` and `max_owasp_records` are
   batch sizes here, and `max_declaration_records` limits only the facts kept. A component is said
   to satisfy its applicable controls only when every applicable result was assessed and satisfied;
   when none was assessed, the assumption says so and stays `unverified`.
   A `generic-api-key` hit counts as secret material unless its retained scanner result shows a name
   without quotes in program source; the finding itself is kept.
4. Each lane reports only its own unavailable/partial inputs, truncations, empty result, and
   provenance/location gaps. Write immutable working references for later assembly.

### `assembly`

1. In `assembly.dfd`, recheck reference hashes and join all three fact lanes into processes
   (`max_processes = 400`), data stores (`max_data_stores = 400`), external entities
   (`max_external_entities = 400`), flows (`max_flows = 32000`), trust boundaries
   (`max_boundaries = 400`), entry points (`max_entry_points = 16000`), actors, assets, explicit
   `roles`, security `assumptions`, and unknowns.
2. Attribute each interaction site to processes by the most exact accepted evidence: a listed source
   file (named by a project, a build point or debug symbols), the build unit or CodeQL scope, the files
   of a captured build, then a source root. A site known only by a build belongs to a program only
   when no other program of that build could contain it, with `ownership = "build_unit"`. When
   several could, it is given to none. Count the sites with no owner and these undecided sites in two
   gaps.
3. Apply deterministic identity/merge and bound rules, retaining the most important records and then
   the stronger evidence first, and recording truncated populations by kind instead of claiming a
   complete DFD. At `max_assets`, secrets and what the programs and stores of the model hold
   stay before application data named after a class or module. An asset or assumption that no
   evidence ties to an element names none; a gap counts these. The same asset seen twice (name, kind and
   holder, or file when the holder is unknown) is one record. `max_assets` (5000) can be
   raised for a large target: 5,000 assets add about 5 MB to the documents, and an existing run accepts
   the new value and runs this job again.
4. In `assembly.pieces`, partition the assembled model into bounded functional subsystem pieces
   (such as authentication, API ingress, persistence, or build/CI) using `functional-pieces.json`,
   component/tag signals, and `max_pieces = 64` / `min_piece_elements = 1` when
   `emit_piece_models = true`.

### `threats`

1. In `threats.enumerate`, match boundary-crossing flows and (when `emit_element_stride_threats = true`)
   processes, data stores, and external entities against pinned STRIDE templates and control
   crosswalks (`max_threats = 16000`, `max_threats_per_piece = 2000`).
2. Read `threats[].priority_factors` for why a threat has its priority. Input from another machine or
   another user ranks above local input, for the part of a program that receives it first and one step
   lower for its other parts. "Local input only" is said only of a program with a build unit; code
   grouped by folder next to other such code that receives remote input is unknown when both share a
   language and a component, or have no recorded component. Test code and code that is not in the reviewed builds rank lower but stay listed; what
   the evidence does not settle is called unknown and lowers nothing. "Not in the reviewed builds"
   means that the program's own build was captured without it, not that it is not shipped; a program
   that takes remote input or contacts another machine is unknown instead. A program whose own build
   failed, was skipped or has no build unit is unknown; the gap
   `assembly.programs_with_unknown_build_state` counts those that have a build unit, by cause. A
   verified OWASP control failure gives 2 points to a threat whose own flow has an operation in the
   function that failed; the threat cites it and its mitigation is `gap_identified`. The step's count
   `threats_with_verified_failure` says how many there are. A protection lowers no threat.
   A control that both assessments found satisfied in a function of the flow is shown as partial support
   with its place, unless another answer about that function is open; `threats_with_partial_control_support`
   counts those threats. When the gap `declarations.max_declaration_records` names lost verified control
   failures, raise that limit: a lost failure raises no threat.
   `asset_ids` starts with the `relevant_asset_count` assets tied to the threat or seen in its files.
   The points and the asset rules are in the
   [design](../architecture/dfd-and-threat-model-generation.md#63-threat-model).
3. Read `threats[].control_assessments` for the exact expected ASVS requirement and failure
   mode, what the cited operation proves, and what is still missing. A `cannot_verify` row
   identifies the missing fact and its supplier; a `partially_supported` row also identifies
   the established fact and its citations. A directory match, component verdict, or dependency
   advisory belongs only to boundary context. Do not infer a missing authorization check from
   missing evidence, or promote a partial answer into a finding.
4. For an indexed run, use the [operator and Python lookup](retrieval-mcp.md)
   `query_dfd_controls` with an exact flow or threat ID. Request `view=boundary_context`
   separately for a flow; a missing or historical projection is not evidence of absence.

### `validation`

1. In `validation.resolve_citations`, resolve cited identities across elements, flows, boundaries,
   entry points, actors, assets, roles, assumptions, pieces, threats, and mitigation references
   against upstream SQLite shards.
2. Remove records with no resolving support and demote them to `citation_unresolved` unknowns;
   cascade dependent flow/piece/threat removals without reporting duplicate gaps.
3. Write the validated assembly and remaining threats, with citation and demotion counts.

### `publication`

1. In `publication.render`, render overall and per-piece Markdown, Mermaid, Graphviz DOT,
   deterministic SVG diagrams (`emit_svg`, off by default), Microsoft Threat Modeling Tool `.tm7` XML
   (`emit_tm7`), Open Threat Model `otm.json` (`emit_otm`), and SARIF (`emit_sarif`) from validated
   records and joined prior gaps. The three exports cover the whole system, not single pieces. If a rendering or export bound is reached, record its `truncated` gap and
   rerender so views name it.
2. In `publication.publish_handoff`, write `GENERATED_DFD` (`out/generated_dfd/`,
   `appsec-review/generated-dfd/1`), `GENERATED_THREAT_MODEL` (`out/generated_threat_model/`,
   `appsec-review/generated-threat-model/2`), `GENERATED_MODEL_EVIDENCE`
   (`out/generated_model_evidence/`, `appsec-review/generated-model-evidence/1`),
   `GENERATED_MODEL_VIEWS` (`out/generated_model_views/`), `GENERATED_TM7` (`out/generated_tm7/`),
   `GENERATED_OTM` (`out/generated_otm/`), `GENERATED_THREAT_SARIF` (`out/generated_sarif/`),
   `THREAT_MODEL_DOCUMENTS` (`out/threat_model_documents/`,
   `appsec-review/threat-model-generation/1`), and `THREAT_MODEL_OBSERVATIONS`
   (`out/threat_model_observations/*.sqlite`, `appsec-review/retrieval-index/2`) inside
   `jobs/job_threat_model_generation/default/attempt_<NNNN>/out/`; validate JSON Schemas,
   cross-references, counts, `max_core_bundle_kb = 32768`, and artifact bindings.
   The published retrieval manifest leaves out the debug symbol shards: there can be hundreds, a
   reader skips a manifest over its size bound, and a job that needs symbols declares them itself.
3. Re-render all emitted text, SVG, XML, and JSON views and compare exact bytes with
   `publication.render`. Reject changed working files or nonpure rendering. Seal `attempt_<NNNN>`
   read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  job["job_threat_model_generation"] --> load["load.accepted_inputs"]
  catalog["jobs/<upstream>/*/current/out/<artifact>"] --> load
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
  publish --> dfd["current/out/generated_dfd"]
  publish --> tm["current/out/generated_threat_model"]
  publish --> evidence["current/out/generated_model_evidence"]
  publish --> views["current/out/generated_model_views (MD / MMD / DOT / SVG)"]
  publish --> tm7["current/out/generated_tm7 (.tm7)"]
  publish --> otm["current/out/generated_otm (otm.json)"]
  publish --> sarif["current/out/generated_sarif (*.sarif*)"]
  publish --> obs["current/out/threat_model_observations (*.sqlite)"]
  publish --> result["current/out/threat_model_documents"]
  dfd --> pre["job_review_data_indexing / threat_boundaries"]
  tm --> pre
  load -. "input_unavailable" .-> gaps["gaps.jsonl"]
  resolve -. "location_unresolved" .-> gaps
  publish -. "schema / reference / rerender failure" .-> reject["reject attempt"]
```

Each input read follows [job input contracts](../architecture/job-input-contracts.md); SQLite shard
custody follows [Python and retrieval](../architecture/python-and-retrieval.md). No model, scanner,
network, or target execution is commissioned.

## Gaps

This job sets strict gaps. The [constructors](../../src/appsec_review/threat_model/view.py)
emit typed `appsec-review/producer-gap/1` records streamed to `gaps.jsonl`, all with
`retryable = false` here. Re-running this consumer over the same upstream `*/current` inputs cannot
repair upstream coverage. **Nonretryable does not mean advisory.** See
[job interchange](../architecture/job-interchange.md).

| Code | Scope and walk meaning |
| --- | --- |
| `input_unavailable` | Absent or disabled optional producer, or unregistered deployment inventory ([T-108](../TODO.md)) when `require_deployment_inventory = true`. Also: `generic-api-key` hits whose scanner result could not be read, kept as secret material (`declarations.generic_key.unchecked`); no debug symbols to place compiled files with (`structure.debug_symbols`). |
| `output_missing` | Declared producer `Artifact` published no material. |
| `producer_reported_gap` | Upstream `Artifact` completed with partial coverage; readable, not complete. Also: `generic-api-key` hits set aside as ordinary code (`declarations.generic_key.ordinary_code`). |
| `truncated` | With the number left out where it is known: named query, element/role/assumption/piece/threat/bundle bound, SVG/render node-edge limit, or `.tm7` export cap. |
| `empty_result` | Fact lane read inputs but established no facts, or a published input gave zero records. |
| `provenance_unavailable` | Structure names/paths were redacted or truncated by the index; affected processes are identified by record instead of name. Also: the files a captured build compiled could not be established; compiled files that debug symbols place in several binaries, or in one the model does not know (`structure.debug_symbols`). |
| `location_unresolved` | Fact lacks a usable location; interaction sites belong to no known process (`assembly.unowned_interactions`); sites that several programs of a build could contain are given to none and counted once (`assembly.build_wide_interactions`); assets have no known holder (`assembly.assets_without_holder`), or have one while others may hold them too because build records leave a place open (`assembly.assets_with_partly_settled_holders`) or another project has entries that could not be followed (`assembly.assets_with_open_project_lists`); assumptions name no known element (`assembly.assumptions_without_subject`); or final cited record is demoted during citation validation. For programs and libraries: a product name that is unknown or named twice (`structure.project_products`), an imported library name that fits several files (`structure.imported_libraries`), source files not read for run-time loaded libraries (`structure.runtime_libraries`), and programs whose source files are unknown (`structure.programs_without_sources`). |

A step that faults is retried once. A second fault fails the job and stops the review
(`Job.stop_on_fault`), so a failed publication is never sealed as `COMPLETED_WITH_GAPS` with nothing
in it. Fix the cause and restart the job. This includes a second out-of-memory fault.

Reference-data corruption, upstream shard tampering, malformed working records, core-bundle budget
violations that fail validation, and non-reproducible renders abort the attempt before `current`
moves. Deployment exposure remains explicit in `unknowns` until [T-108](../TODO.md) exists, even
when `require_deployment_inventory = false` allows complete upstream inputs to finish without an
unregistered-producer gap.

## Acceptance

1. **A. Inputs:** Compare `status.json` and input-ledger states/hashes in `THREAT_MODEL_DOCUMENTS`
   with resolved `jobs/<upstream>/*/current/out/<artifact>/` catalog, artifact, build, graph,
   syntax, declaration, dependency, tagging, OWASP, CI, static-tool, and priority shards. Verify
   target snapshot, `settings_sha256`, and four reference hashes; distinguish declared-but-unread
   rows from records actually read.
2. **B. Independent comparison:** Independently count relevant structure, interaction, and
   declaration rows in upstream SQLite shards and resolve sample DFD elements, flows, roles,
   assumptions, pieces, and entry points to them. Reconcile retained, capped, and demoted records
   with model counts. Verify evidence-set membership, corroborated/contradicted/unexamined
   mitigation citations, and byte-identical fresh rendering of Markdown, Mermaid, DOT, SVG, `.tm7`,
   SARIF, and OTM artifacts.
3. **C. Gaps:** Group `gaps.jsonl` records by the seven codes above, preserving originating unit
   and scope. Compare the joined result without double counting. Record deployment-exposure
   unknowns and any active `require_deployment_inventory` gap; stop for any unexpected cause rather
   than treating `retryable = false` as acceptance.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace, with
   origin hashes, ledger states/read counts, model identities, piece count, unknowns, and
   demotions. A later comparison must name changed evidence, reference data, or bounds.

## Resume and invalidation

Instances write to `jobs/job_threat_model_generation/default/attempt_<NNNN>/out/` and atomically
flip `current -> attempt_<NNNN>` after sealing the attempt read-only (`chmod a-w`). Reruns reuse
`current` when upstream `*/current` targets, reference hashes, and configuration match. Running
`--restart-from-job job_threat_model_generation` (or any upstream producer) topologically unlinks
`current` on `job_threat_model_generation` and its transitive descendants
(`job_threat_model_report`, `job_review_data_indexing`, `job_review_package_assembly`, etc.) while
keeping historical `attempt_<NNNN>` directories and upstream `*/current` intact. Reference hashes
are checked repeatedly within the attempt, and reference, schema, or render changes require a fresh
`attempt_<NNNN>`. See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [job-local operational tuning](job-tuning.md), and
[threat-model-generation](threat-model-generation.md#tuning-and-whole-job-recovery-job_threat_model_generation).
