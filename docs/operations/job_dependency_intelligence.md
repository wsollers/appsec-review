---
title: "dependency_intelligence"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# dependency_intelligence

## Purpose

Reconcile declared, scanner-observed and native dependency evidence into package/repository context,
an enriched SPDX inventory and bounded OpenSSF Scorecard context. The job distinguishes observed,
inferred, corroborated, conflicted and unknown identity claims. Package presence, inferred upstream,
maximal exposure and Scorecard score are review context, not vulnerability findings or verified
deployment facts.

<!-- generated:begin job=job_dependency_intelligence -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

dependency_intelligence

Job: `job_dependency_intelligence`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1034) |
| `inputs` | `inputs.load_accepted` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L565) |
| `publication` | `publication.native_advisory_lookup` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L728) |
| `publication` | `publication.publish_context` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L855) |
| `publication` | `publication.publish_sbom` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1086) |
| `repositories` | `repositories.deduplicate` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L674) |
| `resolution` | `resolution.curate_components` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1078) |
| `resolution` | `resolution.detect_dependencies` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L605) |
| `resolution` | `resolution.infer_repositories` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L645) |
| `resolution` | `resolution.investigate_components` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1080) |
| `scorecards` | `scorecards.fetch` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L682) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | current_out | required | reject |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | current_out | required | reject |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | current_out | required | reject |
| `job_evidence_collection` | `corroborated_sast_evidence` | `appsec-review/corroborated-sast-evidence/1` | current_out | optional | gap |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | current_out | optional | gap |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | current_out | required | reject |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | current_out | optional | gap |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `dependency_auxiliary_io` | `inventory` | `appsec-review/dependency-auxiliary-io/1` | artifact_only | Not indexed | `query_dataset_inventory` |
| `dependency_context` | `publication` | `appsec-review/retrieval-index/2` | indexed | `inventory` | `find`, `query_precomputed`, `search` |
| `dependency_intelligence_handoff` | `acceptance` | `appsec-review/dependency-intelligence-handoff/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `native_advisory_lookup` | `publication` | `appsec-review/native-advisory-lookup/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `native_advisory_observations` | `publication` | `appsec-review/retrieval-index/2` | indexed | `observations` | `query_observations`, `query_precomputed` |
| `native_component_curation` | `resolution` | `appsec-review/native-component-curation/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `native_discovery` | `resolution` | `appsec-review/native-discovery/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `native_inference_metrics` | `resolution` | `appsec-review/native-inference-metrics/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `native_metadata_investigation` | `resolution` | `appsec-review/native-metadata-investigation/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `native_sbom_metrics` | `publication` | `appsec-review/native-sbom-metrics/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `native_sbom_provenance` | `publication` | `appsec-review/native-sbom-provenance/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `native_spdx` | `publication` | `SPDX-2.3` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `sca_reachability` | `publication` | `appsec-review/sca-reachability/1` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `scorecard_responses` | `scorecards` | `application/json` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "model": {
    "enabled": true,
    "max_input_tokens": 32000,
    "max_output_tokens": 16000,
    "model": "claude-haiku-5-5",
    "provider": "claude-cli",
    "reasoning": "medium",
    "retries": 1,
    "timeout_seconds": 120
  }
}
```

- Role: [native_dependency_resolver](../generated/guidance.md#roles-native_dependency_resolver).
- Persona: [dependency_repository_investigator](../generated/guidance.md#personas-dependency_repository_investigator).
- Task prompt: `native_repository_resolution`.
- Runtime skill: [native-dependency-resolution](../generated/guidance.md#runtime_skills-native-dependency-resolution).
- Role: [native_sbom_investigator](../generated/guidance.md#roles-native_sbom_investigator).
- Persona: [native_dependency_analyst](../generated/guidance.md#personas-native_dependency_analyst).
- Task prompt: `native_component_curation`.
- Runtime skill: [native-sbom-investigation](../generated/guidance.md#runtime_skills-native-sbom-investigation).
- Role: [native_sbom_investigator](../generated/guidance.md#roles-native_sbom_investigator).
- Persona: [native_dependency_analyst](../generated/guidance.md#personas-native_dependency_analyst).
- Task prompt: `native_metadata_investigation`.
- Runtime skill: [native-sbom-investigation](../generated/guidance.md#runtime_skills-native-sbom-investigation).
- Role: [native_sbom_investigator](../generated/guidance.md#roles-native_sbom_investigator).
- Persona: [native_dependency_analyst](../generated/guidance.md#personas-native_dependency_analyst).
- Task prompt: `native_metadata_investigation`.
- Runtime skill: [native-sbom-investigation](../generated/guidance.md#runtime_skills-native-sbom-investigation).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | None declared |
| integration | `tests/integration/job_dependency_intelligence/test_native_sbom_job.py`<br>`tests/integration/test_dependency_job_acceptance.py` |
| live | None declared |
| unit | `tests/unit/job_dependency_intelligence/test_archive_components.py`<br>`tests/unit/job_dependency_intelligence/test_coordinate_consumers.py`<br>`tests/unit/job_dependency_intelligence/test_publication_contract.py`<br>`tests/unit/job_dependency_intelligence/test_contract.py`<br>`tests/unit/job_dependency_intelligence/test_dependency_intelligence.py`<br>`tests/unit/job_dependency_intelligence/test_edge_branches.py`<br>`tests/unit/job_dependency_intelligence/test_job_graph.py`<br>`tests/unit/job_dependency_intelligence/test_native_component_curation.py`<br>`tests/unit/job_dependency_intelligence/test_native_discovery.py`<br>`tests/unit/job_dependency_intelligence/test_native_inference_runtime.py`<br>`tests/unit/job_dependency_intelligence/test_native_inference_wiring.py`<br>`tests/unit/job_dependency_intelligence/test_native_metadata_investigation.py`<br>`tests/unit/job_dependency_intelligence/test_native_advisories.py`<br>`tests/unit/job_dependency_intelligence/test_native_sbom_metrics.py`<br>`tests/unit/job_dependency_intelligence/test_native_spdx.py`<br>`tests/unit/job_dependency_intelligence/test_sca_reachability.py`<br>`tests/unit/job_dependency_intelligence/test_unity_inventory.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_artifact_indexing`, `job_cpp_compiled_analysis`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_dependency_intelligence"]
  producer0["job_target_catalog"]
  input0["target_artifact_inputs"]
  input_schema0["appsec-review/target-artifact-intake/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_target_catalog"]
  input1["source_files"]
  input_schema1["appsec-review/retrieval-index/2"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_target_catalog"]
  input2["declaration_symbols"]
  input_schema2["appsec-review/retrieval-index/2"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_target_catalog"]
  input3["components"]
  input_schema3["appsec-review/retrieval-index/2"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_catalog"]
  input4["target_documents"]
  input_schema4["appsec-review/retrieval-index/2"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_catalog"]
  input5["build_units"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_catalog"]
  input6["catalog_documents"]
  input_schema6["appsec-review/target-catalog/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_language_build"]
  input7["topology_refinement_inputs"]
  input_schema7["appsec-review/build-topology-refinement/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_language_build"]
  input8["build_actions"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_language_build"]
  input9["jvm_build_actions"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_language_build"]
  input10["language_build_receipts"]
  input_schema10["appsec-review/language-build-handoff/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_language_build"]
  input11["build_workspaces"]
  input_schema11["application/octet-stream"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_artifact_indexing"]
  input12["artifact_catalog"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_artifact_indexing"]
  input13["archive_members"]
  input_schema13["appsec-review/retrieval-index/2"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  producer14["job_artifact_indexing"]
  input14["artifact_relationships"]
  input_schema14["appsec-review/retrieval-index/2"]
  producer14 --> input14 --> job
  input14 -. schema .-> input_schema14
  producer15["job_artifact_indexing"]
  input15["artifact_index_summary"]
  input_schema15["appsec-review/artifact-indexing/1"]
  producer15 --> input15 --> job
  input15 -. schema .-> input_schema15
  producer16["job_evidence_collection"]
  input16["static_tool_observations"]
  input_schema16["appsec-review/retrieval-index/2"]
  producer16 --> input16 --> job
  input16 -. schema .-> input_schema16
  producer17["job_evidence_collection"]
  input17["static_tool_evidence"]
  input_schema17["appsec-review/static-tool-evidence/2"]
  producer17 --> input17 --> job
  input17 -. schema .-> input_schema17
  producer18["job_evidence_collection"]
  input18["corroborated_sast_evidence"]
  input_schema18["appsec-review/corroborated-sast-evidence/1"]
  producer18 --> input18 --> job
  input18 -. schema .-> input_schema18
  producer19["job_evidence_collection"]
  input19["static_tool_io"]
  input_schema19["appsec-review/container-execution/1"]
  producer19 --> input19 --> job
  input19 -. schema .-> input_schema19
  producer20["job_cpp_compiled_analysis"]
  input20["cpp_build_graph"]
  input_schema20["appsec-review/retrieval-index/2"]
  producer20 --> input20 --> job
  input20 -. schema .-> input_schema20
  producer21["job_cpp_compiled_analysis"]
  input21["clang_ast"]
  input_schema21["appsec-review/retrieval-index/2"]
  producer21 --> input21 --> job
  input21 -. schema .-> input_schema21
  producer22["job_cpp_compiled_analysis"]
  input22["llvm_ir"]
  input_schema22["appsec-review/retrieval-index/2"]
  producer22 --> input22 --> job
  input22 -. schema .-> input_schema22
  producer23["job_cpp_compiled_analysis"]
  input23["infer_observations"]
  input_schema23["appsec-review/retrieval-index/2"]
  producer23 --> input23 --> job
  input23 -. schema .-> input_schema23
  producer24["job_cpp_compiled_analysis"]
  input24["binary_symbols"]
  input_schema24["appsec-review/retrieval-index/2"]
  producer24 --> input24 --> job
  input24 -. schema .-> input_schema24
  producer25["job_cpp_compiled_analysis"]
  input25["cpp_blocked_branches"]
  input_schema25["appsec-review/retrieval-index/2"]
  producer25 --> input25 --> job
  input25 -. schema .-> input_schema25
  producer26["job_cpp_compiled_analysis"]
  input26["cpp_plan_and_summary"]
  input_schema26["appsec-review/cpp-compiled-analysis/2"]
  producer26 --> input26 --> job
  input26 -. schema .-> input_schema26
  producer27["job_cpp_compiled_analysis"]
  input27["cpp_case_material"]
  input_schema27["application/octet-stream"]
  producer27 --> input27 --> job
  input27 -. schema .-> input_schema27
  output0["dependency_auxiliary_io"]
  output_schema0["appsec-review/dependency-auxiliary-io/1"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["dependency_context"]
  output_schema1["appsec-review/retrieval-index/2"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["dependency_intelligence_handoff"]
  output_schema2["appsec-review/dependency-intelligence-handoff/1"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["native_advisory_lookup"]
  output_schema3["appsec-review/native-advisory-lookup/1"]
  job --> output3
  output3 -. schema .-> output_schema3
  output4["native_advisory_observations"]
  output_schema4["appsec-review/retrieval-index/2"]
  job --> output4
  output4 -. schema .-> output_schema4
  output5["native_component_curation"]
  output_schema5["appsec-review/native-component-curation/1"]
  job --> output5
  output5 -. schema .-> output_schema5
  output6["native_discovery"]
  output_schema6["appsec-review/native-discovery/1"]
  job --> output6
  output6 -. schema .-> output_schema6
  output7["native_inference_metrics"]
  output_schema7["appsec-review/native-inference-metrics/1"]
  job --> output7
  output7 -. schema .-> output_schema7
  output8["native_metadata_investigation"]
  output_schema8["appsec-review/native-metadata-investigation/1"]
  job --> output8
  output8 -. schema .-> output_schema8
  output9["native_sbom_metrics"]
  output_schema9["appsec-review/native-sbom-metrics/1"]
  job --> output9
  output9 -. schema .-> output_schema9
  output10["native_sbom_provenance"]
  output_schema10["appsec-review/native-sbom-provenance/1"]
  job --> output10
  output10 -. schema .-> output_schema10
  output11["native_spdx"]
  output_schema11["SPDX-2.3"]
  job --> output11
  output11 -. schema .-> output_schema11
  output12["sca_reachability"]
  output_schema12["appsec-review/sca-reachability/1"]
  job --> output12
  output12 -. schema .-> output_schema12
  output13["scorecard_responses"]
  output_schema13["application/json"]
  job --> output13
  output13 -. schema .-> output_schema13
```

<!-- generated:end -->

## Process

Source: [handler graph](../../src/appsec_review/jobs/job_dependency_intelligence/job.py),
[accepted-input/SBOM integration](../../src/appsec_review/jobs/job_dependency_intelligence/integration.py),
[discovery](../../src/appsec_review/jobs/job_dependency_intelligence/discovery.py) and
[repository resolution](../../src/appsec_review/jobs/job_dependency_intelligence/resolution.py).
Generated task and applicability bindings remain [T-147](../TODO.md) and [T-157](../TODO.md).

### `inputs`

1. Resolve `job_target_catalog`, `job_language_build`, `job_artifact_indexing`, and
   `job_evidence_collection` outputs via `Job.consumes` (`ctx.inputs(...)`,
   `ctx.read_json_inputs(...)`, `ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/`,
   verifying artifact hashes and snapshot agreement through
   [input contracts](../architecture/job-input-contracts.md).
2. Construct authenticated native-file, invocation and artifact inputs (`max_source_files = 500000`,
   `metadata_file_limit = 100000`, `native_root_limit = 200000` AAA-scale defaults under
   [T-5275](../TODO.md)), preserving target versus workspace domains, backing references,
   exclusions and upstream partial coverage, and write native source inventory records under the
   consolidated `dependency_auxiliary_io` (`out/dependency_auxiliary_io/`) artifact.
3. Retain the source Syft inventory if available and collect bounded Unity package inventory from
   accepted catalog paths under `out/dependency_auxiliary_io/`. Missing source SBOM or unmerged
   artifact inventory remains named coverage loss; changed identity is not an ordinary
   absent-input result.
4. Read the library names that prebuilt `.jar`, `.war` and `.ear` files state in their own metadata and add
   them as dependency components; write `archive-inventory.json` with one outcome per archive. See
   [libraries in prebuilt Java archives](dependency-intelligence.md#libraries-in-prebuilt-java-archives).

### `resolution`

1. In `resolution.detect_dependencies`, inspect only selected authenticated metadata and invocation
   inputs within native bounds. Extract dependency hints from compile/link tokens, loader
   metadata, vendored paths, headers, pkg-config, CMake and package/license documents.
   Preserve competing claims and evidence identities rather than choosing an unsupported version.
   Header discovery and investigation share comment/continuation-aware lexical checks: commented
   examples and continued macro bodies are not release evidence; spliced version definitions and
   incomplete lexical constructs remain unsupported. Retain original source hashes and physical
   line/byte spans, never masked text, in evidence. Only corroborated releases reach normalized
   inventory versions and SPDX `versionInfo`; see [native inventory](native-sbom.md).
2. Write bounded `native-discovery.json` (`out/native_discovery/`); normalize declared, package and
   native candidates under AAA-scale `dependency_limit = 100000` and supported-repository-host
   limits so multi-language monorepos never drop dependencies at small-repo package caps
   ([T-5275](../TODO.md)). Unusable identities are reasons. Conservative maximal exposure retains
   conflicting evidence and defaults to production when no recognized scope exists; that default is
   not observed deployment.
3. In `resolution.curate_components`, run bounded native curation over candidate/catalog paths.
   Evidence records match accepted catalog files by `sha256` and `upstream`, accepting a
   discovery-filled exact-byte `backing` (`sha256` and `size_bytes` matching the catalog file)
   when the catalog published a workspace record with `backing: null`. Optional model proposals
   are validated against allowed identities and bounds; unavailable or rejected proposals leave
   named gaps, not newly authoritative package identities.
4. In `resolution.investigate_components`, choose bounded in-scope metadata paths, authenticate
   their bytes, and validate metadata claims against retained source references. Preserve unread
   files, unresolved locality, conflicting claims and invalid proposals. Write the investigation
   result (`out/native_metadata_investigation/`), the investigated discovery beside the first one
   (`out/native_discovery/investigation-native-discovery.json`), the usage and metrics receipt
   (`out/native_inference_metrics/`), and the inference inputs and prompt/response traces under
   `out/dependency_auxiliary_io/`. The curation step writes the same set under
   `out/native_component_curation/` and the `curation-` file names.
5. In `resolution.infer_repositories`, renormalize the investigated candidates. For unresolved
   native candidates only, optionally request bounded repository inference. Require matching
   candidate/schema, supported consistent host/owner/name/URL fields, supplied evidence references
   and bounded confidence; mark accepted model identities as inexact.
6. Disabled/unavailable inference, exceeded input limits and exhausted retries retain gaps.
   Explicit model abstention leaves the repository unresolved; missing/unsupported repositories
   are recorded even when the inference call itself succeeded.
   Repository resolution shares a per-unit `inference_failure_limit` (default 8) and memoizes
   identical candidate requests, including their failures. Exhaustion stops further model calls
   with `model_failure_bound`; it does not drop unresolved dependencies.

### `repositories`

1. Group resolved dependencies by canonical repository identity so several packages share one
   Scorecard request.
2. Sort and bound unique repositories (`repository_limit = 100000`), retaining a `repository_bound`
   reason for each affected dependency rather than dropping it from dependency inventory.

### `scorecards`

1. Fetch every repository in each new attempt. The job keeps no Scorecard cache between attempts:
   each record carries `cache.status = "disabled"` and `cache_hit_count` is always 0. The
   `scorecard.cache_root`, `cache_max_age_seconds` and `cache_lock_timeout_seconds` settings are
   still required and validated, but nothing reads or writes a cache with them.
2. Fetch only through the configured HTTPS host boundary with request/response/time/retry limits.
   Persist successful raw JSON by hash (`out/scorecard_responses/`) and fan out its context to all
   grouped dependencies.
3. Retain bounded received error/malformed-response bytes where available. Record not-found,
   rate-limit, request, parse, host and bounds failures. The request, repository and cache-hit
   counts are published as `scorecard_metrics` in the handoff document.

### `publication`

1. In `publication.publish_sbom`, convert accepted source Syft using the pinned converter when
   available, retaining container execution receipts and raw streams under
   `out/dependency_auxiliary_io/`. Verify the converter's retained artifact, source identity and
   exact document bytes; integrity/infrastructure exceptions stop rather than masquerading as a
   conversion gap.
2. Merge native discovery and Unity enrichment into bounded SPDX 2.3 (`out/native_spdx/`,
   `out/native_sbom_provenance/`, `out/native_sbom_metrics/`). Preserve provenance and conflicts;
   apply field/package/document/schema bounds. Conversion failure may leave partial inventory;
   schema validation failure publishes no SPDX document, but does retain provenance and metrics
   with failed SBOM status.
3. In `publication.native_advisory_lookup`, decide every corroborated native release
   (`pkg:generic/<name>@<version>` and purl-less native rows with a version) against the NVD CPE
   ranges of the verified cve-bin-tool snapshot, model-free and offline, across every vendor of
   the product name. Index each match as a `finding` observation (`out/native_advisory_observations/`,
   `match_basis: cpe-range`, `confidence: canonical` or `alternate_vendor`) and each component as
   a `scan_summary`; retain the decision record `native-advisory-lookup.json`
   (`out/native_advisory_lookup/`). A disabled tool, an unverifiable snapshot, a version-less
   component, an uncomparable bound and an exceeded bound are named gaps. A match is a lead, not
   a confirmed vulnerability; see
   [native advisory lookup](dependency-intelligence.md#native-advisory-lookup-nvd-cpe-ranges).
4. In `publication.publish_context`, deduplicate reasons and index dependency packages, native
   evidence and Scorecard review signals (`out/dependency_context/`). Link Scorecard context with
   explicit context-only semantics; retain per-dependency coverage and SBOM identities.
   This task also writes `sca-reachability.json` (`appsec-review/sca-reachability/1` under
   `out/sca_reachability/`), joining indexed OSV version decisions (scaled to `500,000` packages
   without small-repo truncation caps), scanner advisories and native advisory matches to bounded
   authenticated source-use evidence. Its inventory `review_signal` records retain package
   coordinates, dependency-instance IDs, resolving call sites and gaps. Import/symbol/FFI
   classifications are static context, not runtime reachability or exploitability proofs.
   Declared constraints and uncorroborated versions cannot become installed versions; ambiguous
   package-instance bindings remain qualified. The document, matcher, settings and verified
   feed identity all participate in the inventory fingerprint.
5. Verify the emitted `dependency_context` and optional `native_advisory_observations` SQLite
   shards inside `jobs/job_dependency_intelligence/default/attempt_<NNNN>/out/`.

### `acceptance`

1. Write `dependency-intelligence-handoff.json` under `out/dependency_intelligence_handoff/` with
   upstream attempt bindings, the resolved dependencies and repositories, Scorecard records and
   metrics, references to the raw and investigated native discovery, the curation and metadata
   results and the Unity inventory, and the SBOM, advisory-lookup and reachability results.
2. Keep `security_findings` empty; item count is dependencies. Stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) with `COMPLETED_WITH_GAPS` when reasons remain, seal
   `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.
   The SBOM's own publication/validation status must still be inspected independently.

## Dataflow

```mermaid
flowchart LR
  accepted["jobs/{job_target_catalog,job_language_build,job_artifact_indexing,job_evidence_collection}/*/current/out/"] --> job["job_dependency_intelligence"]
  job --> inputs["inputs.load_accepted -> out/dependency_auxiliary_io/"]
  inputs --> discover["resolution.detect_dependencies -> out/native_discovery/"]
  discover --> curate["resolution.curate_components"]
  curate --> investigate["resolution.investigate_components -> out/native_metadata_investigation/"]
  investigate --> resolve["resolution.infer_repositories"]
  resolve --> repos["repositories.deduplicate"]
  repos --> score["scorecards.fetch -> out/scorecard_responses/"]
  investigate --> sbom["publication.publish_sbom -> out/{native_spdx,native_sbom_provenance,native_sbom_metrics}/"]
  resolve --> advisory["publication.native_advisory_lookup -> out/{native_advisory_lookup,native_advisory_observations}/"]
  feed["verified cve-bin-tool / NVD snapshot"] --> advisory
  inputs --> sbom
  score --> context["publication.publish_context -> out/dependency_context/"]
  sbom --> context
  advisory --> context
  context --> sca["out/sca_reachability/ + inventory review signals"]
  context --> publish["acceptance -> out/dependency_intelligence_handoff/"]
  publish --> current["chmod a-w + atomic current -> attempt_<NNNN>"]
  investigate -. "unread / conflicting / unsupported / bounded" .-> gaps["streaming gaps.jsonl (producer-gap/1)"]
  score -. "service / parse failure" .-> gaps
  sbom -. "conversion / validation failure" .-> gaps
  gaps --> current
  inputs -. "accepted identity changed" .-> stop["integrity exception"]
```

## Gaps

Dependency-scoped `kind`/`detail` records and native `kind`/`scope`/evidence records stream to
`gaps.jsonl` as `appsec-review/producer-gap/1` (`producer_reported_gap`) via
[interchange](../architecture/job-interchange.md), normally non-retryable; this does not make them
advisory.

- Input absent/partial: `input_missing`, `upstream_partial`, `artifact_inventory_not_merged`,
  missing usable dependency identity and unresolved repository.
- Prebuilt archives: `archive_unidentified`, `archive_identity_incomplete`, `archive_identity_candidate`,
  `archive_coordinate_unresolved`, `archive_coordinate_unpublished`, `archive_unreadable`,
  `archive_metadata_unread` and `archive_companion_skipped`, each naming the archive.
- Present but unsupported: `unsupported_metadata`, `unsupported_response_file`, `unsupported_host`,
  unrecognized literal metadata and unsupported path/repository forms.
- Coverage missing: `bounds`, `repository_bound`, `unmapped_path`, `ambiguous_root`, unread metadata,
  `identity_conflict`, `version_conflict` and `repository_conflict` (with AAA-scale defaults raised
  to `100,000` dependencies/repositories and `200,000` source files under [T-5275](../TODO.md)).
  Preserve unknown or conflicting claims rather than manufacturing a unique package.
- Index rows: `index_rows_truncated` counts list items, keys, characters and deeply nested values the row store leaves out, by field;
  the JSON documents of the job keep them.
- Advisory/source-use coverage: `sca_reachability_gap` retains missing feed (`osv_snapshot_not_admitted`,
  `osv_snapshot_unavailable:<reason>`), undecidable version,
  unsupported source-use and bounded/ambiguous binding reasons. Absence of retained call sites
  is not a closed-world proof of nonreachability.
- Tooling/read/model failures: `read_failed`, `decode_failed`, `model_unavailable`, `model_failure`,
  rejected native proposals, `sbom_conversion_failed`, `sbom_validation_failed`.
- Scorecard failures: `scorecard_not_found`, `scorecard_rate_limit`, `scorecard_request_failure`,
  `scorecard_malformed_response`, `unsupported_host` and `bounds`. A missing Scorecard says nothing about package safety.

Native proposal failures may be represented as `upstream_partial` or `unsupported_metadata` with
the specific stage/reason retained. Inspect SBOM and inference metrics, not only final reason
counts. Accepted hash/schema/snapshot mismatch or converter identity disagreement raises;
execution-safety may also stop before a model fallback is published. No known cause automatically
belongs on the walk's approved expected list.

## Acceptance

1. **A. Inputs:** Compare consumed `job_target_catalog`, `job_language_build`,
   `job_artifact_indexing`, and `job_evidence_collection` `current` attempt bindings, native
   source/workspace references, invocation/artifact identities and exact Syft input.
2. **B. Independent comparison:** Independently count declared/scanner/native candidates and
   repository groups; resolve sampled metadata claims against retained byte/line references.
   Compare SPDX packages/relationships with native evidence and the native Syft baseline, including
   conflicts and Unity additions in `out/dependency_auxiliary_io/`. Compare Scorecard JSON
   identity/score and unique repository, request/cache-hit counts without interpreting score as a
   finding.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes and reconcile
   discovery, inference, SBOM and HTTP/cache receipts with retained omissions/failures; compare
   actual causes and costs with the expected list.
4. **D. Baseline:** On authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with package/repository/SPDX identities, model provenance and Scorecard context. No live model,
   converter, HTTP or acceptance validation is asserted here.

## Resume and invalidation

`ResumePlanner` reuses `jobs/job_dependency_intelligence/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity` (including
external feed identities), and upstream `current` attempt bindings match. Topological
`--restart-from-job` unlinks `current` on `job_dependency_intelligence` and all transitive
descendants while keeping valid upstream `*/current` symlinks and historical `attempt_<NNNN>`
directories intact; any rerun executes all units in a fresh `attempt_<NNNN>/` directory without
cross-attempt unit salvage or persistent `Scorecard` response caching, seals `out/` read-only
(`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.

Changing upstream `current` attempts, model/guidance, normalizers, conversion or feed identities
invalidates reuse under [jobs and runtime](../architecture/jobs-and-runtime.md). Shared tool launch
uses [image pins](image-pin-verification.md) and [signing](signing.md); see
[job-local operational tuning](job-tuning.md) and
[dependency-intelligence](dependency-intelligence.md#tuning-and-whole-job-recovery-job_dependency_intelligence).
## Model usage

The [native SBOM investigator role](../generated/guidance.md#roles-native_sbom_investigator) with
the [native dependency analyst persona](../generated/guidance.md#personas-native_dependency_analyst)
is used for curation, bounded metadata planning and metadata proposals: candidate grouping and
metadata interpretation need judgment, but accepted paths and resolving source references remain
the authority. The model cannot invent an uncataloged file or promote its own recollection into
corroborated metadata.

The [native dependency resolver](../generated/guidance.md#roles-native_dependency_resolver) with
the [repository investigator persona](../generated/guidance.md#personas-dependency_repository_investigator)
addresses only unresolved native repository context. Its output remains model-inferred and
inexact even after structural/evidence validation. These are separate calls, not a model-driven
Scorecard fetch or arbitrary repository browse. Selection and hash-pinned guidance follow
[worker contracts](../architecture/worker-prompt-contracts.md#publication-and-compatibility) and
[guidance procedures](../architecture/guidance-procedures.md#selection-and-provenance);
central configuration controls budgets and retries.
