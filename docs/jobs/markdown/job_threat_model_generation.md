---
title: "job_threat_model_generation — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_threat_model_generation"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_threat_model_generation — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 4 — Index & Posture | **Dispatch:** `review_graph` | **Target Access:** `accepted_evidence` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_threat_model_generation.md`](../../operations/job_threat_model_generation.md) | **PDF Edition:** [`job_threat_model_generation.pdf`](../pdf/job_threat_model_generation.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_threat_model_generation` (`threat_model_generation`) |
| **Stage / Subsystem** | Stage 4 (Index & Posture) / `review inference and guidance` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 6 steps / 10 tasks (max workers: `2`) |
| **Accepted Inputs** | 30 artifacts (25 required, 5 optional) from 18 upstream producer(s) |
| **Published Datasets** | 9 datasets (1 indexed, 8 artifact-only) |
| **Downstream Consumers** | 13 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `observations` / `coverage`, `find`, `query_dataset_inventory`, `query_observations`, `query_precomputed`, `search` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_owasp_control_assessment` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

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
    UP0["job_target_catalog<br/>5 artifacts (5 req / 0 opt)<br/>build_units, components +3"]:::up
    UP1["job_codeql_analysis<br/>3 artifacts (2 req / 1 opt)<br/>codeql_observations, codeql_plan_and_summary +1"]:::up
    UP2["job_ci_configuration_analysis<br/>2 artifacts (2 req / 0 opt)<br/>ci_observations, ci_findings"]:::up
    UP3["job_language_build<br/>2 artifacts (2 req / 0 opt)<br/>build_actions, language_build_receipts"]:::up
    UP4["job_artifact_indexing<br/>2 artifacts (1 req / 1 opt)<br/>artifact_catalog, artifact_relationships"]:::up
    UP5["job_cpp_compiled_analysis<br/>2 artifacts (1 req / 1 opt)<br/>cpp_build_graph, infer_observations"]:::up
    UP6["job_dependency_intelligence<br/>2 artifacts (1 req / 1 opt)<br/>dependency_context, native_spdx"]:::up
    UP7["job_owasp_control_assessment<br/>2 artifacts (1 req / 1 opt)<br/>owasp_workbench, owasp_control_gaps"]:::up
    UP8["job_artifact_security_analysis<br/>1 artifacts (1 req / 0 opt)<br/>artifact_security_observations"]:::up
    UP9["job_binary_evidence_indexing<br/>1 artifacts (1 req / 0 opt)<br/>binary_functions"]:::up
    UP10["job_clang_static_analysis<br/>1 artifacts (1 req / 0 opt)<br/>clang_static_observations"]:::up
    UP11["job_code_graph_index<br/>1 artifacts (1 req / 0 opt)<br/>code_graph_facts"]:::up
    UP_MORE["+6 more upstream jobs<br/>(6 additional artifacts)"]:::up
  end

  subgraph JOB["job_threat_model_generation (6 steps · 10 tasks)"]
    ENGINE["job_threat_model_generation<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>9 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>9 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>9 artifact(s)"]:::down
    DN2["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN3["job_independent_review_club<br/>5 artifact(s)"]:::down
    DN4["job_inference_security_review<br/>9 artifact(s)"]:::down
    DN5["job_lean_finding_verification<br/>9 artifact(s)"]:::down
    DN6["job_openvex_export<br/>1 artifact(s)"]:::down
    DN7["job_poc_generation<br/>9 artifact(s)"]:::down
    DN8["job_remediation_planning<br/>9 artifact(s)"]:::down
    DN9["job_review_data_indexing<br/>9 artifact(s)"]:::down
    DN10["job_review_package_assembly<br/>9 artifact(s)"]:::down
    DN11["job_source_only_judgment<br/>9 artifact(s)"]:::down
    DN_MORE["+1 more downstream jobs"]:::down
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
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
  SEAL --> DN6
  SEAL --> DN7
  SEAL --> DN8
  SEAL --> DN9
  SEAL --> DN10
  SEAL --> DN11
  SEAL --> DN_MORE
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
    T0["accepted_inputs<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_facts["Step: facts"]
    T1["declarations<br/>[DET] W1 · 1w · application"]:::DET
    T2["interactions<br/>[DET] W1 · 1w · application"]:::DET
    T3["structure<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_assembly["Step: assembly"]
    T4["dfd<br/>[DET] W2 · 1w · application"]:::DET
    T5["pieces<br/>[DET] W3 · 1w · application"]:::DET
  end
  subgraph S_threats["Step: threats"]
    T6["enumerate<br/>[DET] W4 · 1w · application"]:::DET
  end
  subgraph S_validation["Step: validation"]
    T7["resolve_citations<br/>[DET] W5 · 1w · application"]:::DET
  end
  subgraph S_publication["Step: publication"]
    T8["render<br/>[DET] W6 · 1w · lifecycle"]:::DET
    T9["publish_handoff<br/>[SEAL] W7 · 1w · lifecycle"]:::SEAL
  end
  T3 --> T4
  T2 --> T4
  T1 --> T4
  T4 --> T5
  T0 --> T1
  T0 --> T2
  T0 --> T3
  T8 --> T9
  T7 --> T8
  T5 --> T6
  T6 --> T7
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: publication"]:::step
  DS0["generated_dfd<br/>appsec-review/generated-dfd/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["generated_model_evidence<br/>appsec-review/generated-model-evidence/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["generated_model_views<br/>text/markdown<br/>(artifact_only)"]:::art
  PS0 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["generated_otm<br/>otm/0.2.0<br/>(artifact_only)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  DS4["generated_sarif<br/>application/sarif+json;version=2.1.0<br/>(artifact_only)"]:::art
  PS0 --> DS4
  DS4 --> MCP0
  DS4 --> MCP1
  DS5["generated_threat_model<br/>appsec-review/generated-threat-model/2<br/>(artifact_only)"]:::art
  PS0 --> DS5
  DS5 --> MCP0
  DS5 --> MCP1
  DS6["generated_tm7<br/>application/xml+tm7<br/>(artifact_only)"]:::art
  PS0 --> DS6
  DS6 --> MCP0
  DS6 --> MCP1
  DS7["threat_model_documents<br/>appsec-review/threat-model-generation/1<br/>(artifact_only)"]:::art
  PS0 --> DS7
  DS7 --> MCP0
  DS7 --> MCP1
  DS8["threat_model_observations<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS8
  MCP2["MCP: find"]:::mcp
  DS8 --> MCP2
  MCP3["MCP: query_observations"]:::mcp
  DS8 --> MCP3
  MCP4["MCP: query_precomputed"]:::mcp
  DS8 --> MCP4
  MCP5["MCP: search"]:::mcp
  DS8 --> MCP5
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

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
   `CODEQL_OBSERVATIONS`, `CLANG_STATIC_OBSERVATIONS`, `OWASP_WORKBENCH`, and optional siblings)
   to record exact input-ledger states. Record the unregistered deployment-inventory producer
   (`not_registered` row; `input_unavailable` gap emitted when
   `require_deployment_inventory = true`, while exposure unknowns remain explicit in the model
   documents regardless).
3. Write attempt-owned canonical working records; missing or tampered upstream bytes fail before
   `current` moves.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L572`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L572) |

### Step 2: `facts` (3 tasks)

1. In `facts.structure`, hold the configured resource reservation while reading bounded catalog,
   artifact, and build SQLite shards (`max_query_rows = 50000`). Derive process/structure facts
   with bounded link traversal (`max_link_depth = 32`), provenance, input counts, and explicit
   unknowns; do not infer deployed architecture merely from a directory name. A build that
   CodeQL captured (a Windows script build has no `cpp_build_graph` and often no root) also gets its
   CodeQL scope, joined through the build receipt and the CodeQL plan, and the list of target files
   in the accepted database's source archive. The list is used only when its counts equal the
   accepted CodeQL summary; otherwise the build has a `provenance_unavailable` gap. It says what the
   build compiled, not which of its programs contains a file.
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
4. Each lane reports only its own unavailable/partial inputs, truncations, empty result, and
   provenance/location gaps. Write immutable working references for later assembly.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `facts.declarations` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L625`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L625) |
| W1 | `facts.interactions` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L619`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L619) |
| W1 | `facts.structure` | **DET** | `1` / `application` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L614`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L614) |

### Step 3: `assembly` (2 tasks)

1. In `assembly.dfd`, recheck reference hashes and join all three fact lanes into processes
   (`max_processes = 400`), data stores (`max_data_stores = 400`), external entities
   (`max_external_entities = 400`), flows (`max_flows = 32000`), trust boundaries
   (`max_boundaries = 400`), entry points (`max_entry_points = 16000`), actors, assets, explicit
   `roles`, security `assumptions`, and unknowns.
2. Attribute each interaction site to processes by the most exact accepted evidence: a listed source
   file, the build unit or CodeQL scope, the files of a captured build, then a source root. A site
   known only by a build is attributed to every program of that build, with
   `ownership = "build_unit"`. Count the sites with no owner and the sites shared by several programs
   of one build in two gaps.
3. Apply deterministic identity/merge and bound rules, retaining stronger evidence first and
   recording truncated populations instead of claiming a complete DFD.
4. In `assembly.pieces`, partition the assembled model into bounded functional subsystem pieces
   (such as authentication, API ingress, persistence, or build/CI) using `functional-pieces.json`,
   component/tag signals, and `max_pieces = 64` / `min_piece_elements = 1` when
   `emit_piece_models = true`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `assembly.dfd` | **DET** | `1` / `application` | `facts.structure`, `facts.interactions`, `facts.declarations` | In-process / undeclared (`T-147`) · [`job.py#L643`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L643) |
| W3 | `assembly.pieces` | **DET** | `1` / `application` | `assembly.dfd` | In-process / undeclared (`T-147`) · [`job.py#L660`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L660) |

### Step 4: `threats` (1 task)

1. In `threats.enumerate`, match boundary-crossing flows and (when `emit_element_stride_threats = true`)
   processes, data stores, and external entities against pinned STRIDE templates and control
   crosswalks (`max_threats = 16000`, `max_threats_per_piece = 2000`).
2. Read `threats[].control_assessments` for the exact expected ASVS requirement and failure
   mode, what the cited operation proves, and what is still missing. A `cannot_verify` row
   identifies the missing fact and its supplier; a `partially_supported` row also identifies
   the established fact and its citations. A directory match, component verdict, or dependency
   advisory belongs only to boundary context. Do not infer a missing authorization check from
   missing evidence, or promote a partial answer into a finding.
3. For an indexed run, use the [operator and Python lookup](../../operations/retrieval-mcp.md)
   `query_dfd_controls` with an exact flow or threat ID. Request `view=boundary_context`
   separately for a flow; a missing or historical projection is not evidence of absence.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `threats.enumerate` | **DET** | `1` / `application` | `assembly.pieces` | In-process / undeclared (`T-147`) · [`job.py#L678`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L678) |

### Step 5: `validation` (1 task)

1. In `validation.resolve_citations`, resolve cited identities across elements, flows, boundaries,
   entry points, actors, assets, roles, assumptions, pieces, threats, and mitigation references
   against upstream SQLite shards.
2. Remove records with no resolving support and demote them to `citation_unresolved` unknowns;
   cascade dependent flow/piece/threat removals without reporting duplicate gaps.
3. Write the validated assembly and remaining threats, with citation and demotion counts.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `validation.resolve_citations` | **DET** | `1` / `application` | `threats.enumerate` | In-process / undeclared (`T-147`) · [`job.py#L713`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L713) |

### Step 6: `publication` (2 tasks)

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
3. Re-render all emitted text, SVG, XML, and JSON views and compare exact bytes with
   `publication.render`. Reject changed working files or nonpure rendering. Seal `attempt_<NNNN>`
   read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `publication.render` | **DET** | `1` / `lifecycle` | `validation.resolve_citations` | In-process / undeclared (`T-147`) · [`job.py#L748`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L748) |
| W7 | `publication.publish_handoff` | **SEAL** | `1` / `lifecycle` | `publication.render` | In-process / undeclared (`T-147`) · [`job.py#L764`](../../../src/appsec_review/jobs/job_threat_model_generation/job.py#L764) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | `optional` | `gap` |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_owasp_control_assessment` | `owasp_workbench` | `appsec-review/owasp-index-shard/1` | `required` | `reject` |
| `job_owasp_control_assessment` | `owasp_control_gaps` | `appsec-review/owasp-control-gap/1` | `optional` | `gap` |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `generated_dfd` | `publication` | `appsec-review/generated-dfd/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `generated_model_evidence` | `publication` | `appsec-review/generated-model-evidence/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `generated_model_views` | `publication` | `text/markdown` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `generated_otm` | `publication` | `otm/0.2.0` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `generated_sarif` | `publication` | `application/sarif+json;version=2.1.0` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `generated_threat_model` | `publication` | `appsec-review/generated-threat-model/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `generated_tm7` | `publication` | `application/xml+tm7` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `threat_model_documents` | `publication` | `appsec-review/threat-model-generation/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `threat_model_observations` | `publication` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `find`, `query_observations`, `query_precomputed`, `search` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `emit_element_stride_threats` | `true` |
| `emit_otm` | `true` |
| `emit_piece_models` | `true` |
| `emit_sarif` | `true` |
| `emit_svg` | `false` |
| `emit_tm7` | `true` |
| `enabled` | `true` |
| `max_assets` | `5000` |
| `max_assumptions` | `600` |
| `max_boundaries` | `400` |
| `max_callee_queries` | `1024` |
| `max_core_bundle_kb` | `32768` |
| `max_data_stores` | `400` |
| `max_declaration_records` | `20000` |
| `max_entry_points` | `16000` |
| `max_evidence_refs_per_element` | `16` |
| `max_evidence_refs_per_threat` | `12` |
| `max_external_entities` | `400` |
| `max_flows` | `32000` |
| `max_link_depth` | `32` |
| `max_mitigation_refs_per_threat` | `12` |
| `max_owasp_records` | `16000` |
| `max_pieces` | `64` |
| `max_processes` | `400` |

### Epistemic Gaps & Fail Gates

This job sets strict gaps. The [constructors](../../../src/appsec_review/threat_model/view.py)
emit typed `appsec-review/producer-gap/1` records streamed to `gaps.jsonl`, all with
`retryable = false` here. Re-running this consumer over the same upstream `*/current` inputs cannot
repair upstream coverage. **Nonretryable does not mean advisory.** See
[job interchange](../../architecture/job-interchange.md).

| Code | Scope and walk meaning |
| --- | --- |
| `input_unavailable` | Absent or disabled optional producer, or unregistered deployment inventory ([T-108](../../TODO.md)) when `require_deployment_inventory = true`. |
| `output_missing` | Declared producer `Artifact` published no material. |
| `producer_reported_gap` | Upstream `Artifact` completed with partial coverage; readable, not complete. |
| `truncated` | With the number left out where it is known: named query, element/role/assumption/piece/threat/bundle bound, SVG/render node-edge limit, or `.tm7` export cap. |
| `empty_result` | Fact lane read inputs but established no facts, or a published input gave zero records. |
| `provenance_unavailable` | Structure names/paths were redacted or truncated by the index; affected processes are identified by record instead of name. Also: the files a captured build compiled could not be established. |
| `location_unresolved` | Fact lacks a usable location; interaction sites belong to no known process (`assembly.unowned_interactions`) or only to a build of several programs (`assembly.build_wide_interactions`); or final cited record is demoted during citation validation. |

A step that faults is retried once. A second fault fails the job and stops the review
(`Job.stop_on_fault`), so a failed publication is never sealed as `COMPLETED_WITH_GAPS` with nothing
in it. Fix the cause and restart the job. This includes a second out-of-memory fault.

Reference-data corruption, upstream shard tampering, malformed working records, core-bundle budget
violations that fail validation, and non-reproducible renders abort the attempt before `current`
moves. Deployment exposure remains explicit in `unknowns` until [T-108](../../TODO.md) exists, even
when `require_deployment_inventory = false` allows complete upstream inputs to finish without an
unregistered-producer gap.

### Acceptance Checks (Charter A–D)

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

### Resume & Invalidation

Instances write to `jobs/job_threat_model_generation/default/attempt_<NNNN>/out/` and atomically
flip `current -> attempt_<NNNN>` after sealing the attempt read-only (`chmod a-w`). Reruns reuse
`current` when upstream `*/current` targets, reference hashes, and configuration match. Running
`--restart-from-job job_threat_model_generation` (or any upstream producer) topologically unlinks
`current` on `job_threat_model_generation` and its transitive descendants
(`job_threat_model_report`, `job_review_data_indexing`, `job_review_package_assembly`, etc.) while
keeping historical `attempt_<NNNN>` directories and upstream `*/current` intact. Reference hashes
are checked repeatedly within the attempt, and reference, schema, or render changes require a fresh
`attempt_<NNNN>`. See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md), and
[threat-model-generation](../../operations/threat-model-generation.md#tuning-and-whole-job-recovery-job_threat_model_generation).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/acceptance/test_threat_model_generation.py` |
| `integration` | `tests/integration/job_threat_model_generation/test_threat_model_jobrunner.py`<br>`tests/integration/test_threat_model_generation.py` |
| `live` | _None declared_ |
| `unit` | `tests/test_threat_model_interaction_fidelity.py`<br>`tests/test_threat_model_projection.py`<br>`tests/unit/job_threat_model_generation/test_contract.py`<br>`tests/unit/job_threat_model_generation/test_handlers.py`<br>`tests/test_threat_model_assembly.py`<br>`tests/test_threat_model_codec.py`<br>`tests/test_threat_model_contract.py`<br>`tests/test_threat_model_declarations_lane.py`<br>`tests/test_threat_model_documents.py`<br>`tests/test_threat_model_generation_job.py`<br>`tests/test_threat_model_index_view.py`<br>`tests/test_threat_model_lane_interactions.py`<br>`tests/test_threat_model_lane_structure.py`<br>`tests/test_threat_model_lanes.py`<br>`tests/test_threat_model_otm.py`<br>`tests/test_threat_model_pieces.py`<br>`tests/test_threat_model_reference.py`<br>`tests/test_threat_model_render.py`<br>`tests/test_threat_model_schemas.py`<br>`tests/test_threat_model_svg.py`<br>`tests/test_threat_model_threats.py`<br>`tests/test_threat_model_tm7.py`<br>`tests/test_threat_model_validation.py` |
