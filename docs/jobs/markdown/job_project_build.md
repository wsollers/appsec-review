---
title: "job_project_build — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "target acquisition and build"
status: "current"
jobs: ["job_project_build"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_project_build — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 2 — Understand & Build | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_project_build.md`](../../operations/job_project_build.md) | **PDF Edition:** [`job_project_build.pdf`](../pdf/job_project_build.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_project_build` (`project_build`) |
| **Stage / Subsystem** | Stage 2 (Understand & Build) / `target acquisition and build` |
| **Execution Mode** | LLM + Deterministic |
| **Steps / Tasks** | 6 steps / 39 tasks (max workers: `8`) |
| **Accepted Inputs** | 14 artifacts (12 required, 2 optional) from 4 upstream producer(s) |
| **Published Datasets** | 4 datasets (0 indexed, 4 artifact-only) |
| **Downstream Consumers** | 6 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-haiku-5-5` · Specialized workers: 1 |
| **Dagster Predecessors** | `job_target_analysis_plan` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Which accepted build actions have an admitted recipe, target refinement and usable image, and
which isolated native or Unity units can already supply a real execution receipt? This job
publishes preparation/dispatch records and the executions it owns. It refuses to call image
preparation a successful compiler run, a static dispatch an executed scan, or a family/image
label proof of the selected native target.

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
    UP0["job_target_catalog<br/>7 artifacts (7 req / 0 opt)<br/>target_artifact_inputs, source_files +5"]:::up
    UP1["job_review_intake<br/>3 artifacts (2 req / 1 opt)<br/>model_preflight, binary_evidence +1"]:::up
    UP2["job_target_analysis_plan<br/>3 artifacts (2 req / 1 opt)<br/>planning_feedback_cache, analysis_plan +1"]:::up
    UP3["job_build_environment_analysis<br/>1 artifacts (1 req / 0 opt)<br/>build_environment"]:::up
  end

  subgraph JOB["job_project_build (6 steps · 39 tasks)"]
    ENGINE["job_project_build<br/>Mode: LLM + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-haiku-5-5<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_build_iteration<br/>4 artifact(s)"]:::down
    DN1["job_codeql_analysis<br/>4 artifact(s)"]:::down
    DN2["job_independent_review_club<br/>2 artifact(s)"]:::down
    DN3["job_language_build<br/>4 artifact(s)"]:::down
    DN4["job_post_build_security_assessment<br/>4 artifact(s)"]:::down
    DN5["job_review_data_indexing<br/>4 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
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

  STEP0["Step: plan<br/>1 tasks · DET<br/>load_recipes"]:::DET
  STEP1["Step: image<br/>9 tasks · DET<br/>dotnet, go, java, native, +5 more"]:::DET
  STEP2["Step: static_dispatch<br/>10 tasks · DET<br/>dotnet, global, go, java, +6 more"]:::DET
  STEP3["Step: probe<br/>9 tasks · DET<br/>dotnet, go, java, native, +5 more"]:::DET
  STEP4["Step: build_dispatch<br/>9 tasks · DET<br/>dotnet, go, java, native, +5 more"]:::DET
  STEP5["Step: acceptance<br/>1 tasks · SEAL<br/>publish_handoff"]:::SEAL
  STEP4 --> STEP5
  STEP1 --> STEP4
  STEP1 --> STEP3
  STEP0 --> STEP1
  STEP0 --> STEP2
  STEP3 --> STEP4
  STEP2 --> STEP5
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
  PS1["Step: image"]:::step
  PS2["Step: plan"]:::step
  PS3["Step: probe"]:::step
  DS0["image_build_streams<br/>text/plain<br/>(protected)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["probe_workspaces<br/>application/octet-stream<br/>(protected)"]:::art
  PS3 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["project_build_dispatch<br/>appsec-review/project-build-dispatch/3<br/>(artifact_only)"]:::art
  PS0 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["topology_refinement_inputs<br/>appsec-review/build-topology-refinement/1<br/>(protected)"]:::art
  PS2 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `plan` (1 task)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `plan.load_recipes` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |

### Step 2: `image` (9 tasks)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `image.dotnet` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `image.go` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `image.java` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `image.native` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `image.node` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `image.php` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `image.python` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `image.rust` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `image.wasm` | **DET** | `1` / `cpp_build` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |

### Step 3: `static_dispatch` (10 tasks)

1. Partition accepted scanner scopes by planned family roots. Keep paths outside all roots in
   the global lane; keep each selected family action's applicable tool scopes.
2. Publish `global_jobflow_static` or `lang_jobflow_static` dispatch descriptions and counts.
   This step depends on planning, not successful compilation, and does not run the scanners.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `static_dispatch.dotnet` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.global` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.go` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.java` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.native` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.node` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.php` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.python` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.rust` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W1 | `static_dispatch.wasm` | **DET** | `1` / `application` | `plan.load_recipes` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |

### Step 4: `probe` (9 tasks)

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
   [image repair](../../operations/project-build.md#typed-image-repair-and-detached-recipe-recovery).
4. In the native and .NET families, run the enabled Windows build scripts (`cpp` in native, `csharp` in
   .NET) one after another. A script that fails gives a `FAILED` receipt and a gap; the job goes on.
5. In the .NET family, execute Unity once through its configured engine capability into its
   `PROBE_WORKSPACES` clump; do not infer or replay generated project files through a generic SDK.
6. Other families have no production probe here. Return no receipts as `NOT_APPLICABLE`,
   not a fabricated successful build.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `probe.dotnet` | **DET** | `1` / `cpp_build` | `image.dotnet` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W2 | `probe.go` | **DET** | `1` / `cpp_build` | `image.go` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W2 | `probe.java` | **DET** | `1` / `cpp_build` | `image.java` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W2 | `probe.native` | **DET** | `1` / `cpp_build` | `image.native` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W2 | `probe.node` | **DET** | `1` / `cpp_build` | `image.node` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W2 | `probe.php` | **DET** | `1` / `cpp_build` | `image.php` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W2 | `probe.python` | **DET** | `1` / `cpp_build` | `image.python` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W2 | `probe.rust` | **DET** | `1` / `cpp_build` | `image.rust` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W2 | `probe.wasm` | **DET** | `1` / `cpp_build` | `image.wasm` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |

### Step 5: `build_dispatch` (9 tasks)

1. Select successful image preparations and construct `lang_jobflow_build` dispatches from
   exact recipe/image/preparation identities.
2. For native work already executed here, attach `execution_owner`, captured receipt hash and
   zero-copy `PROBE_WORKSPACES` clump reference so `job_language_build` and downstream analyzers
   consume the sealed build output directly instead of compiling again or copying trees.
3. Guard each final dispatch against the accepted refinement. Preserve failed-preparation gaps;
   dispatch availability is not universal proof that its eventual build will succeed.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `build_dispatch.dotnet` | **DET** | `1` / `application` | `image.dotnet`, `probe.dotnet` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W3 | `build_dispatch.go` | **DET** | `1` / `application` | `image.go`, `probe.go` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W3 | `build_dispatch.java` | **DET** | `1` / `application` | `image.java`, `probe.java` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W3 | `build_dispatch.native` | **DET** | `1` / `application` | `image.native`, `probe.native` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W3 | `build_dispatch.node` | **DET** | `1` / `application` | `image.node`, `probe.node` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W3 | `build_dispatch.php` | **DET** | `1` / `application` | `image.php`, `probe.php` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W3 | `build_dispatch.python` | **DET** | `1` / `application` | `image.python`, `probe.python` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W3 | `build_dispatch.rust` | **DET** | `1` / `application` | `image.rust`, `probe.rust` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |
| W3 | `build_dispatch.wasm` | **DET** | `1` / `application` | `image.wasm`, `probe.wasm` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |

### Step 6: `acceptance` (1 task)

1. Gather family image preparations, probe receipts and static/build dispatches.
2. Finalize processing decisions where an actual receipt exists; retain unresolved or failed
   processing rather than inferring success from a selected action.
3. Write `accepted-project-build-dispatch.json` into `out/project_build_dispatch/` with
   `execution_mode=iterative`, graph, actions, receipts and scoped gaps, stream
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, seal `attempt_<NNNN>` read-only
   (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`), and atomically
   flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `static_dispatch.global`, `static_dispatch.native`, `static_dispatch.rust`, `static_dispatch.go`, `static_dispatch.java`, `static_dispatch.node`, `static_dispatch.dotnet`, `static_dispatch.python`, `static_dispatch.php`, `static_dispatch.wasm`, `build_dispatch.native`, `build_dispatch.rust`, `build_dispatch.go`, `build_dispatch.java`, `build_dispatch.node`, `build_dispatch.dotnet`, `build_dispatch.python`, `build_dispatch.php`, `build_dispatch.wasm` | In-process / undeclared (`T-147`) · [`job.py#L2705`](../../../src/appsec_review/jobs/job_project_build/job.py#L2705) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | `required` | `reject` |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `image_build_streams` | `image` | `text/plain` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `probe_workspaces` | `probe` | `application/octet-stream` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `project_build_dispatch` | `acceptance` | `appsec-review/project-build-dispatch/3` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `topology_refinement_inputs` | `plan` | `appsec-review/build-topology-refinement/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `build_capture.event_count_limit` | `2000000` |
| `build_capture.raw_trace_bytes_limit` | `536870912` |
| `build_capture.retain_raw_traces` | `true` |
| `build_selection` | `{5 keys}` |
| `command_timeout_seconds` | `7200` |
| `force_buildability_probe` | `false` |
| `image_build_timeout_seconds` | `3600` |
| `model` | `{7 keys}` |
| `output_bytes` | `33554432` |
| `profiles` | `{10 keys}` |
| `repair_attempts` | `6` |
| `repair_bounds` | `{5 keys}` |
| `unity.enabled` | `false` |
| `windows_msvc.enabled` | `false` |

### Model Usage & Guidance

`probe.native` calls the model only after the first build of an isolated native unit has failed, once
for each repair attempt. A successful first build makes no call, and accepted repair-cache reuse is not
a new inference call. The `build_repair` worker combines the
[DevOps persona](../../generated/guidance.md#personas-devops_engineer) with a family Build Engineer
([native](../../generated/guidance.md#roles-build_engineer_native) here) to propose a bounded
image/recipe repair, not to authorize target execution. It follows a
[registered procedure](../../generated/guidance.md#runtime_skills-build-image-repair). Settings are in
`[jobs.job_project_build.settings.model]`; `enabled = false` turns the repair off.
See [worker prompt contracts](../../architecture/worker-prompt-contracts.md).

### Epistemic Gaps & Fail Gates

The `typed` wrapper uses `scoped_gaps`, streaming `appsec-review/producer-gap/1` records to
`gaps.jsonl` (`producer_reported_gap`, `retryable=False`, scoped to the named build unit or
handler; existing typed records are preserved). These are preparation/execution coverage failures,
not automatically advisory.

| Where | Source-derived failure/coverage cases |
| --- | --- |
| `plan.load_recipes` | Build applicability gap, unavailable native capability, missing validated recipe, a preferred full CMake build that was refused; source-only policy/not-applicable decisions remain distinct. |
| `image` | Missing recipe/target closure, refinement or image admission refusal, base/derived identity mismatch, unavailable bounded builder, image build timeout/failure and invalid repair-cache identity. |
| `probe.native` | Failed preparation, command/capture/output gaps, missing expected outputs and unresolved compiler/target enforcement; `build remained unavailable after N image repair attempts`, `build image repair stopped after attempt N`, `initial project image customization failed`. Thrown execution/integrity errors retain a `producer_failed` diagnostic and fail the attempt. |
| `probe.native`, `probe.dotnet` with a Windows build script | `Windows CodeQL container build '<id>' failed: ...`, and the CodeQL extraction gaps [below](../../operations/job_project_build.md#windows-build-script-declarations-and-imported-codeql-runs). |
| `probe.dotnet` | Unity engine-specific capability, execution, output and capture gaps retained from its executor. |
| `build_dispatch`, `acceptance` | Failed preparation propagated, processing capability/toolchain/evidence/artifact-validation reasons and nested receipt gaps. |

Failed or blocked native statuses/dispositions may also produce runtime retry accounting; read
`gaps.jsonl` and `status.json` (`appsec-review/instance-status/1`) rather than guessing
retryability from a message. Missing source/plan identities and publication failures prevent
flipping `current`. [Job interchange](../../architecture/job-interchange.md) defines these boundaries.
No image build, repair or native limitation is automatically a walk's expected gap.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match resolved `jobs/<upstream>/*/current/out/` plan/catalog/environment
   `Artifact` digests to the claim. Verify selected recipe promotions, topology refinement,
   dependency hashes and image preparations against their upstream inputs.
2. **B. Independent comparison:** Compare planned unit IDs across all projects with
   prepared/blocked/dispatch IDs. Compare image IDs with daemon evidence under
   [host pin procedures](../../operations/image-pin-verification.md). For executed native/Unity units compare
   command exits, capture counts and sealed `PROBE_WORKSPACES` outputs with raw receipts; for
   preparation-only families record explicitly that no compiler ran.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records by unit and stage;
   distinguish unavailable preparation, unsupported target proof and failed execution. Verify
   native rejected outputs are not counted as accepted artifacts. Stop on causes outside the
   walk's expected list.
4. **D. Baseline:** After comparison use `stepwise.py accept`; record corpus namespace and the
   saved baseline of actions, preparations, dispatches, `PROBE_WORKSPACES` instances and coverage
   under `jobs/job_project_build/*/current/out/`.

### Resume & Invalidation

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
See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [signing](../../operations/signing.md),
[job-local operational tuning](../../operations/job-tuning.md) and [project-build](../../operations/project-build.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/acceptance/job_project_build/test_project_build_graph.py`<br>`tests/acceptance/job_project_build/test_project_build_capture.py`<br>`tests/acceptance/job_project_build/test_family_project_builds.py`<br>`tests/acceptance/job_project_build/test_jvm_dotnet_project_builds.py`<br>`tests/acceptance/job_project_build/test_node_project_builds.py`<br>`tests/acceptance/job_project_build/test_native_build_output_layout.py`<br>`tests/acceptance/job_project_build/test_unity_project_builds.py` |
| `integration` | `tests/integration/job_project_build/test_executor.py`<br>`tests/integration/job_project_build/test_native_artifacts.py`<br>`tests/integration/job_project_build/test_capture_boundary.py`<br>`tests/integration/job_project_build/test_fixture_provenance.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_project_build/test_planning_semantics.py`<br>`tests/unit/job_project_build/test_windows_msvc_admission.py`<br>`tests/unit/job_project_build/test_windows_msvc_image_inputs.py`<br>`tests/test_build_topology_refinement.py`<br>`tests/unit/job_project_build/test_job_graph.py`<br>`tests/unit/job_project_build/test_contract.py`<br>`tests/unit/job_project_build/test_project_build_helpers.py`<br>`tests/unit/job_project_build/test_family_recipe_helpers.py`<br>`tests/unit/job_project_build/test_repair.py`<br>`tests/unit/job_project_build/test_enforcement.py`<br>`tests/unit/job_project_build/test_build_recovery.py`<br>`tests/unit/job_project_build/test_handlers.py` |
