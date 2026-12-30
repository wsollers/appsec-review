---
title: "project_build"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_project_build"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# project_build

## Purpose

Which accepted build actions have an admitted recipe, target refinement and usable image, and
which isolated native or Unity units can already supply a real execution receipt? This job
publishes preparation/dispatch records and the executions it owns. It refuses to call image
preparation a successful compiler run, a static dispatch an executed scan, or a family/image
label proof of the selected native target.

<!-- generated:begin job=job_project_build -->
<!-- generated from: appsec-review.toml, containers/catalog.toml, pipeline/guidance/registry.json, tests/job-test-map.json, src/appsec_review/runtime/registry.py, src/appsec_review/runtime/contracts.py, src/appsec_review/runtime/artifacts.py, src/appsec_review/jobs/artifacts.py, src/appsec_review/guidance/workers.py, src/appsec_review/mcp/schema.py, src/appsec_review/orchestration/topology.py, src/appsec_review/orchestration/dagster/adapter.py by scripts/generate-docs.py; do not edit -->
## Declared job contract

project_build

Job: `job_project_build`. Enabled in the dev recipe: **true**.
Declarations describe possible work, not successful execution or consumed evidence.

### Steps and tasks

| Step | Task | Workers | Pool | Bound tool or gap | Handler |
| --- | --- | --- | --- | --- | --- |
| `acceptance` | `acceptance.publish_handoff` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.dotnet` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.go` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.java` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.native` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.node` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.php` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.python` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.rust` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `build_dispatch` | `build_dispatch.wasm` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.dotnet` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.go` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.java` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.native` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.node` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.php` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.python` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.rust` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `image` | `image.wasm` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `plan` | `plan.load_recipes` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.dotnet` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.go` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.java` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.native` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.node` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.php` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.python` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.rust` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `probe` | `probe.wasm` | 1 | `cpp_build` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.dotnet` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.global` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.go` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.java` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.native` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.node` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.php` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.python` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.rust` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |
| `static_dispatch` | `static_dispatch.wasm` | 1 | `application` | Undeclared ([T-147](../TODO.md)) | [source](../../src/appsec_review/jobs/job_project_build/job.py#L2720) |

### Accepted input declarations

| Producer | Dataset | Schema | Channel | Availability | Missing policy |
| --- | --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | current_out | required | reject |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | current_out | required | reject |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | current_out | optional | gap |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | current_out | required | reject |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | current_out | optional | gap |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | current_out | required | reject |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | current_out | required | reject |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | current_out | required | reject |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | current_out | required | reject |

### Published dataset declarations

| Dataset | Step | Schema | Stage | Indexes | MCP route |
| --- | --- | --- | --- | --- | --- |
| `image_build_streams` | `image` | `text/plain` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `probe_workspaces` | `probe` | `application/octet-stream` | protected | Not indexed | `coverage`, `query_dataset_inventory` |
| `project_build_dispatch` | `acceptance` | `appsec-review/project-build-dispatch/3` | artifact_only | Not indexed | `coverage`, `query_dataset_inventory` |
| `topology_refinement_inputs` | `plan` | `appsec-review/build-topology-refinement/1` | protected | Not indexed | `coverage`, `query_dataset_inventory` |

Protected and artifact-only routes expose sanitized metadata, not payload access.

### Model and guidance declarations

These are job-level declarations; exact per-task selection is not declared ([T-147](../TODO.md)).

```json
{
  "model": {
    "enabled": true,
    "max_input_tokens": 16000,
    "max_output_tokens": 2000,
    "model": "claude-haiku-5-5",
    "provider": "claude-cli",
    "reasoning": "medium",
    "timeout_seconds": 180
  }
}
```

- Role template: `build_engineer_{family}`; family selected by the accepted build.
- Persona: [devops_engineer](../generated/guidance.md#personas-devops_engineer).
- Task prompt: `build_image_repair`.
- Runtime skill: [build-image-repair](../generated/guidance.md#runtime_skills-build-image-repair).

### Test selection

| Tier | Files or selectors |
| --- | --- |
| acceptance | `tests/acceptance/job_project_build/test_project_build_graph.py`<br>`tests/acceptance/job_project_build/test_project_build_capture.py`<br>`tests/acceptance/job_project_build/test_family_project_builds.py`<br>`tests/acceptance/job_project_build/test_jvm_dotnet_project_builds.py`<br>`tests/acceptance/job_project_build/test_node_project_builds.py`<br>`tests/acceptance/job_project_build/test_native_build_output_layout.py`<br>`tests/acceptance/job_project_build/test_unity_project_builds.py` |
| integration | `tests/integration/job_project_build/test_executor.py`<br>`tests/integration/job_project_build/test_native_artifacts.py`<br>`tests/integration/job_project_build/test_capture_boundary.py`<br>`tests/integration/job_project_build/test_fixture_provenance.py` |
| live | None declared |
| unit | `tests/unit/job_project_build/test_planning_semantics.py`<br>`tests/unit/job_project_build/test_windows_msvc_admission.py`<br>`tests/unit/job_project_build/test_windows_msvc_image_inputs.py`<br>`tests/test_build_topology_refinement.py`<br>`tests/unit/job_project_build/test_job_graph.py`<br>`tests/unit/job_project_build/test_contract.py`<br>`tests/unit/job_project_build/test_project_build_helpers.py`<br>`tests/unit/job_project_build/test_family_recipe_helpers.py`<br>`tests/unit/job_project_build/test_repair.py`<br>`tests/unit/job_project_build/test_enforcement.py`<br>`tests/unit/job_project_build/test_build_recovery.py`<br>`tests/unit/job_project_build/test_handlers.py` |

### Dagster placement

Dispatch: `review_graph`. Review graph member: **true**. Enabled graph member: **true**.

Declared predecessors: `job_target_analysis_plan`.

### Declared dataflow

```mermaid
flowchart LR
  job["job_project_build"]
  producer0["job_build_environment_analysis"]
  input0["build_environment"]
  input_schema0["appsec-review/build-environment-analysis/1"]
  producer0 --> input0 --> job
  input0 -. schema .-> input_schema0
  producer1["job_review_intake"]
  input1["model_preflight"]
  input_schema1["appsec-review/model-preflight/1"]
  producer1 --> input1 --> job
  input1 -. schema .-> input_schema1
  producer2["job_review_intake"]
  input2["binary_evidence"]
  input_schema2["appsec-review/binary-evidence-intake/1"]
  producer2 --> input2 --> job
  input2 -. schema .-> input_schema2
  producer3["job_review_intake"]
  input3["review_intake"]
  input_schema3["appsec-review/review-intake/1"]
  producer3 --> input3 --> job
  input3 -. schema .-> input_schema3
  producer4["job_target_analysis_plan"]
  input4["planning_feedback_cache"]
  input_schema4["appsec-review/target-analysis-proposal/3"]
  producer4 --> input4 --> job
  input4 -. schema .-> input_schema4
  producer5["job_target_analysis_plan"]
  input5["analysis_plan"]
  input_schema5["appsec-review/retrieval-index/2"]
  producer5 --> input5 --> job
  input5 -. schema .-> input_schema5
  producer6["job_target_analysis_plan"]
  input6["analysis_plan_documents"]
  input_schema6["appsec-review/target-analysis-plan/1"]
  producer6 --> input6 --> job
  input6 -. schema .-> input_schema6
  producer7["job_target_catalog"]
  input7["target_artifact_inputs"]
  input_schema7["appsec-review/target-artifact-intake/1"]
  producer7 --> input7 --> job
  input7 -. schema .-> input_schema7
  producer8["job_target_catalog"]
  input8["source_files"]
  input_schema8["appsec-review/retrieval-index/2"]
  producer8 --> input8 --> job
  input8 -. schema .-> input_schema8
  producer9["job_target_catalog"]
  input9["declaration_symbols"]
  input_schema9["appsec-review/retrieval-index/2"]
  producer9 --> input9 --> job
  input9 -. schema .-> input_schema9
  producer10["job_target_catalog"]
  input10["components"]
  input_schema10["appsec-review/retrieval-index/2"]
  producer10 --> input10 --> job
  input10 -. schema .-> input_schema10
  producer11["job_target_catalog"]
  input11["target_documents"]
  input_schema11["appsec-review/retrieval-index/2"]
  producer11 --> input11 --> job
  input11 -. schema .-> input_schema11
  producer12["job_target_catalog"]
  input12["build_units"]
  input_schema12["appsec-review/retrieval-index/2"]
  producer12 --> input12 --> job
  input12 -. schema .-> input_schema12
  producer13["job_target_catalog"]
  input13["catalog_documents"]
  input_schema13["appsec-review/target-catalog/1"]
  producer13 --> input13 --> job
  input13 -. schema .-> input_schema13
  output0["image_build_streams"]
  output_schema0["text/plain"]
  job --> output0
  output0 -. schema .-> output_schema0
  output1["probe_workspaces"]
  output_schema1["application/octet-stream"]
  job --> output1
  output1 -. schema .-> output_schema1
  output2["project_build_dispatch"]
  output_schema2["appsec-review/project-build-dispatch/3"]
  job --> output2
  output2 -. schema .-> output_schema2
  output3["topology_refinement_inputs"]
  output_schema3["appsec-review/build-topology-refinement/1"]
  job --> output3
  output3 -. schema .-> output_schema3
```

<!-- generated:end -->

## Process

The [Windows native build profile](windows-msvc-build.md) selects an isolated MSVC executor for
a supported Visual C++ project. Project preparation pins the descriptor and toolchain for
`job_language_build`; it does not derive a Linux project image or build the project twice.

Source: [handlers](../../src/appsec_review/jobs/job_project_build/job.py),
[native enforcement](../../src/appsec_review/jobs/job_project_build/enforcement.py) and
[project-image resolver](../../src/appsec_review/container_runtime/project_images.py).
See [project-build operations](project-build.md) for operator context and
[topology/iterations](../architecture/build-topology-and-iterations.md) for shared graph dispatch.

### `plan`

1. Resolve declared `Job.consumes` `Artifact`s (`ANALYSIS_PLAN`, `ANALYSIS_PLAN_DOCUMENTS`,
   `BUILD_ENVIRONMENT`, `BUILD_UNITS`, `SOURCE_FILES`, `COMPONENTS`, and `REVIEW_INTAKE`) via
   `ctx.inputs(...)`, `ctx.read_json_inputs(...)`, and `ctx.sqlite_inputs(...)` from
   `jobs/<upstream>/*/current/out/<artifact>/`; reject graphless plans and read dependency edges
   across 100+ projects without inferring order from directory names.
2. Select eligible deterministic CMake, JVM source-set or phpize recipes, otherwise retain the
   accepted recipe. The system packages of an accepted planner recipe are installed into the derived
   image; an invalid or too long package list is only kept as `package_hints`. Honor explicitly
   selected recipe promotions. A CMake recipe that the refinement
   refuses, or every planned CMake recipe with `cmake_recipe_preference = "full_build"`, is replaced by
   the offline build of all default targets when that build is admitted (`recipe_replacements`).
   A unit whose family and root are covered by an enabled Windows build script is not built a second
   time.
3. Bind the chosen actions to immutable topology refinement (`PROJECT_TOPOLOGY_REFINEMENT_INPUTS`)
   and build-selection policy. Evaluate build-capture applicability and account for source-only
   scopes separately.
4. Retain actions selected to run, naming missing recipes and unavailable native capabilities;
   preserve processing decisions and the selected graph without `max_units` truncation. Do not
   execute source-only syntax work as if it were a material build.

### `image`

1. For each family, skip Unity's separate engine path. Reject unavailable native capabilities,
   missing recipes or failed target/refinement guards before constructing the resolver.
2. Resolve the required image profile. Recheck the base tag against its expected ID; use the
   base image when no customization is needed.
3. For customized images, verify base admission and dependency hashes; reuse an exact valid
   image cache or invoke bounded image preparation with retained definition and streams in
   `out/image_build_streams/`. A moved/missing image is not a cache hit.
4. Revalidate any accepted repair-cache recipe and image against the current refinement
   (`runs/metadata/project-build-repairs/`). Retain image/preparation/command identities and bounded
   diagnostics. When the planned packages cannot be installed, prepare the default image without them
   and keep the failure as `initial_image_error`. Expected unavailability becomes `BLOCKED`; other
   preparation failures become `FAILED`, with scoped gap records.

### `static_dispatch`

1. Partition accepted scanner scopes by planned family roots. Keep paths outside all roots in
   the global lane; keep each selected family action's applicable tool scopes.
2. Publish `global_jobflow_static` or `lang_jobflow_static` dispatch descriptions and counts.
   This step depends on planning, not successful compilation, and does not run the scanners.

### `probe`

1. For native actions, identify graph-connected units and leave them for the shared-workspace
   iteration owner (`job_language_build`). For isolated units, preserve failed preparation as an
   empty blocked receipt.
2. Execute admitted isolated native units through the captured container executor into
   per-unit `PROBE_WORKSPACES` (`kind="dir"`) zero-copy clumps under
   `jobs/job_project_build/<unit_slug>/attempt_<NNNN>/out/probe_workspaces/`, preserving native
   Make optimization/hardening flags (such as `-O2` and `_FORTIFY_SOURCE`) and transitive CMake
   `PUBLIC`/`INTERFACE` header search paths without before/after SHA-256 workspace diff walks or
   `artifact_count_limit` truncation. Retain real commands, outputs and native
   enforcement. A unit whose accepted source or recipe can't be built here (an unsupported
   symlink, a command whose operands don't fit) gets an empty blocked receipt with a gap, and
   the other units go on. Any other native execution error writes `failure.json` and raises
   `ProjectBuildFailed`.
3. When the first build of an isolated native unit fails, ask the model for an image repair, rebuild
   the image and build again, up to `repair_attempts` (6) times. The last executed image and recipe
   replace the ones from the `image` step. See
   [image repair](project-build.md#typed-image-repair-and-detached-recipe-recovery).
4. In the native and .NET families, run the enabled Windows build scripts (`cpp` in native, `csharp` in
   .NET) one after another. A script that fails gives a `FAILED` receipt and a gap; the job goes on.
5. In the .NET family, execute Unity once through its configured engine capability into its
   `PROBE_WORKSPACES` clump; do not infer or replay generated project files through a generic SDK.
6. Other families have no production probe here. Return no receipts as `NOT_APPLICABLE`,
   not a fabricated successful build.

### `build_dispatch`

1. Select successful image preparations and construct `lang_jobflow_build` dispatches from
   exact recipe/image/preparation identities.
2. For native work already executed here, attach `execution_owner`, captured receipt hash and
   zero-copy `PROBE_WORKSPACES` clump reference so `job_language_build` and downstream analyzers
   consume the sealed build output directly instead of compiling again or copying trees.
3. Guard each final dispatch against the accepted refinement. Preserve failed-preparation gaps;
   dispatch availability is not universal proof that its eventual build will succeed.

### `acceptance`

1. Gather family image preparations, probe receipts and static/build dispatches.
2. Finalize processing decisions where an actual receipt exists; retain unresolved or failed
   processing rather than inferring success from a selected action.
3. Write `accepted-project-build-dispatch.json` into `out/project_build_dispatch/` with
   `execution_mode=iterative`, graph, actions, receipts and scoped gaps, stream
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, seal `attempt_<NNNN>` read-only
   (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`), and atomically
   flip `current -> attempt_<NNNN>`.

## Dataflow

```mermaid
flowchart LR
  plan["job_target_analysis_plan / ANALYSIS_PLAN_DOCUMENTS"] --> job["job_project_build"]
  job --> select["plan.load_recipes"]
  select --> refinement["out/topology_refinement_inputs/"]
  select --> image["image"]
  select --> static["static_dispatch"]
  image --> probe["probe.native / probe.dotnet"]
  probe -->|"failed isolated native build"| repair["model image repair (up to 6)"]
  repair --> probe
  image --> dispatch["build_dispatch"]
  probe --> dispatch
  dispatch --> accept["acceptance.publish_handoff"]
  static --> accept
  accept --> output["current/out/project_build_dispatch/ + status.json + gaps.jsonl"]
  image -. "producer_reported_gap" .-> gaps["streaming gaps.jsonl"]
  gaps --> accept
  probe -. "native exception" .-> failed["ProjectBuildFailed (no current flip)"]
  probe --> protected["out/probe_workspaces/ (kind='dir' zero-copy clumps)"]
```

## Gaps

The `typed` wrapper uses `scoped_gaps`, streaming `appsec-review/producer-gap/1` records to
`gaps.jsonl` (`producer_reported_gap`, `retryable=False`, scoped to the named build unit or
handler; existing typed records are preserved). These are preparation/execution coverage failures,
not automatically advisory.

| Where | Source-derived failure/coverage cases |
| --- | --- |
| `plan.load_recipes` | Build applicability gap, unavailable native capability, missing validated recipe, a preferred full CMake build that was refused; source-only policy/not-applicable decisions remain distinct. |
| `image` | Missing recipe/target closure, refinement or image admission refusal, base/derived identity mismatch, unavailable bounded builder, image build timeout/failure and invalid repair-cache identity. |
| `probe.native` | Failed preparation, command/capture/output gaps, missing expected outputs and unresolved compiler/target enforcement; `build remained unavailable after N image repair attempts`, `build image repair stopped after attempt N`, `initial project image customization failed`. Thrown execution/integrity errors retain a `producer_failed` diagnostic and fail the attempt. |
| `probe.native`, `probe.dotnet` with a Windows build script | `Windows CodeQL container build '<id>' failed: ...`, and the CodeQL extraction gaps [below](#windows-build-script-declarations-and-imported-codeql-runs). |
| `probe.dotnet` | Unity engine-specific capability, execution, output and capture gaps retained from its executor. |
| `build_dispatch`, `acceptance` | Failed preparation propagated, processing capability/toolchain/evidence/artifact-validation reasons and nested receipt gaps. |

Failed or blocked native statuses/dispositions may also produce runtime retry accounting; read
`gaps.jsonl` and `status.json` (`appsec-review/instance-status/1`) rather than guessing
retryability from a message. Missing source/plan identities and publication failures prevent
flipping `current`. [Job interchange](../architecture/job-interchange.md) defines these boundaries.
No image build, repair or native limitation is automatically a walk's expected gap.

## Acceptance

1. **A. Inputs:** Match resolved `jobs/<upstream>/*/current/out/` plan/catalog/environment
   `Artifact` digests to the claim. Verify selected recipe promotions, topology refinement,
   dependency hashes and image preparations against their upstream inputs.
2. **B. Independent comparison:** Compare planned unit IDs across all projects with
   prepared/blocked/dispatch IDs. Compare image IDs with daemon evidence under
   [host pin procedures](image-pin-verification.md). For executed native/Unity units compare
   command exits, capture counts and sealed `PROBE_WORKSPACES` outputs with raw receipts; for
   preparation-only families record explicitly that no compiler ran.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records by unit and stage;
   distinguish unavailable preparation, unsupported target proof and failed execution. Verify
   native rejected outputs are not counted as accepted artifacts. Stop on causes outside the
   walk's expected list.
4. **D. Baseline:** After comparison use `stepwise.py accept`; record corpus namespace and the
   saved baseline of actions, preparations, dispatches, `PROBE_WORKSPACES` instances and coverage
   under `jobs/job_project_build/*/current/out/`.

## Resume and invalidation

Each execution runs inside a fresh `jobs/job_project_build/<instance>/attempt_<NNNN>/` directory
without salvaging failed unit checkpoints, sealing `PROBE_WORKSPACES` (`kind="dir"`) clumps and
JSON dispatch outputs read-only (`chmod a-w`) before atomically flipping
`current -> attempt_<NNNN>`. `guard_build_cache` rechecks recipe-bound refinement rather than
trusting stale state; verified project-image cache lookups bind recipe, dependency-file hashes,
profile/base image, retained definition/preparation receipts and component releases, and accepted
repair reuse requires matching base recipe and validated repair/image identity.

Running `--restart-from-job` on `job_project_build` or an upstream planning job invokes
`prepare_topological_restart`, unlinking `current` on `job_project_build` and transitive
descendants (such as `job_language_build` and downstream analyzers) while preserving historical
`attempt_<NNNN>` directories for forensics and keeping valid upstream `*/current` symlinks intact.
See [jobs and runtime](../architecture/jobs-and-runtime.md),
[recovery and repair](recovery-repair.md), [signing](signing.md),
[job-local operational tuning](job-tuning.md) and [project-build](project-build.md).
## Model usage

`probe.native` calls the model only after the first build of an isolated native unit has failed, once
for each repair attempt. A successful first build makes no call, and accepted repair-cache reuse is not
a new inference call. The `build_repair` worker combines the
[DevOps persona](../generated/guidance.md#personas-devops_engineer) with a family Build Engineer
([native](../generated/guidance.md#roles-build_engineer_native) here) to propose a bounded
image/recipe repair, not to authorize target execution. It follows a
[registered procedure](../generated/guidance.md#runtime_skills-build-image-repair). Settings are in
`[jobs.job_project_build.settings.model]`; `enabled = false` turns the repair off.
See [worker prompt contracts](../architecture/worker-prompt-contracts.md).

## Windows build-script declarations and imported CodeQL runs

`windows_build_script` and `windows_build_scripts` under `[jobs.job_project_build.settings]` validate
operator-declared Windows build scripts (`source_root`, `working_directory`, `clean_command` /
`script_handles_clean`, and `environment`). Both are unset in the checked-in recipe.
`job_project_build` runs each enabled script in a Windows container and
publishes its products and CodeQL database under the unit's `probe_workspaces`. The receipt names the
Windows container executor and carries no Linux enforcement record, because none was measured. Later
jobs recognize that executor through `jobs/windows_script_receipts.py`, and `job_language_build`
writes the typed product manifest they read. `job_codeql_analysis` imports the captured database on its
own; it needs no `external_databases` entry. Linux native and MSVC receipts keep their own strict
checks.

A script is a `.ps1`, `.bat` or `.cmd` file for `powershell`, `pwsh` or `cmd`. The main defaults are:

| Setting | Default |
| --- | --- |
| `docker_image`, `docker_image_id` | `audit-codeql-windows:custom-2.27.0`, not pinned until an ID is set |
| `docker_context` or `docker_host`, `docker_network` | the local Windows Docker pipe, `appsec-build-offline` |
| `isolation`, `cpu_count`, `memory_limit_gb` | `process`, 12, 48 |
| `threads`, `ram_mb` for CodeQL | 8, 32768 |
| `max_parallel_compile_jobs`, `min_compiled_files` | 8, 1 |
| `timeout_seconds`, `stall_timeout_seconds` | 21600, 1800 |

Build paths must be a directory below the root of a data drive, not on `C:`. Only the named directories
are mounted. The host and image checks before a start are in
[Windows build scripts and container hosts](../architecture/build-environments-and-execution-capture.md#windows-build-scripts-and-container-hosts).
Logs and progress are copied out even when the build failed.

Without a Windows Docker host for the review, a Windows C++ codebase can still be reviewed on Linux/WSL with
finalized CodeQL databases, for example from
[`scripts/windows-codeql-capture.ps1`](../../scripts/README.md), configured under
`[[jobs.job_codeql_analysis.settings.external_databases]]`: launch the full graph normally with
`--compiler-target msvc` (without `--no-build`): `native_build_capability_gap` immediately classifies
Visual C++ `.sln`/`.vcxproj` MSBuild units as `unavailable_native_project_toolchain` (`BLOCKED` ->
`COMPLETED_WITH_GAPS`) without attempting Linux C++ compilation, any cross-platform helper projects
still build normally, and `job_codeql_analysis` imports and analyzes every configured external
database.

After a successful `cpp` build script, the receipt records which source files the CodeQL extractor
stopped reading partway, taken from the logs in `codeql-db/log/extractor`. The usual cause is a header
the compiler could open and the extractor could not. The rest of such a file is missing from the
database although the file is in the source archive. The build stays `SUCCEEDED` and raises
`codeql_extraction_incomplete`; the Windows path limit is named as the likely cause only for header
paths of 260 or more characters. `codeql_extraction_not_fully_checked` means logs were missing,
unreadable or over the reading limits, so a count of zero is not a clean result. The receipt's
`codeql_extraction` holds the counts and the first 20 files, and `codeql-extractor-failures.json`,
beside the database, holds the full list. Failures at the path limit usually mean the image lacks the
[long-path fix](../../containers/tools/codeql/README.md#header-paths-of-260-or-more-characters);
rebuild and re-pin it.
