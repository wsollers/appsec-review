---
title: "job_review_data_indexing — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "runtime interchange"
status: "current"
jobs: ["job_review_data_indexing"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_review_data_indexing — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 4 — Index & Posture | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_review_data_indexing.md`](../../operations/job_review_data_indexing.md) | **PDF Edition:** [`job_review_data_indexing.pdf`](../pdf/job_review_data_indexing.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_review_data_indexing` (`review_data_indexing`) |
| **Stage / Subsystem** | Stage 4 (Index & Posture) / `runtime interchange` |
| **Execution Mode** | Index |
| **Steps / Tasks** | 7 steps / 17 tasks (max workers: `1`) |
| **Accepted Inputs** | 153 artifacts (79 required, 74 optional) from 35 upstream producer(s) |
| **Published Datasets** | 10 datasets (3 indexed, 7 artifact-only) |
| **Downstream Consumers** | 11 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `inventory`, `links`, `precomputed` / `coverage`, `find`, `query_dataset_inventory`, `query_observations`, `query_precomputed`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_sanitizer_build`, `job_threat_model_generation`, `job_cbmc_analysis` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Reconcile accepted producer datasets, build bounded cross-domain links and stage-1 query products,
and publish a queryable inventory with coverage matrices. The inventory distinguishes declared,
available, consumed and cited evidence. Derived facts are not scanner findings, and an audit
violation blocks index acceptance rather than becoming a successful empty inventory.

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
    UP1["job_threat_model_generation<br/>9 artifacts (5 req / 4 opt)<br/>generated_dfd, generated_threat_model +7"]:::up
    UP2["job_dependency_intelligence<br/>14 artifacts (3 req / 11 opt)<br/>native_discovery, native_component_curation +12"]:::up
    UP3["job_debug_symbol_indexing<br/>6 artifacts (3 req / 3 opt)<br/>normalized_symbols, symbol_coverage +4"]:::up
    UP4["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP5["job_ci_configuration_analysis<br/>4 artifacts (3 req / 1 opt)<br/>ci_observations, ci_findings +2"]:::up
    UP6["job_target_acquisition<br/>4 artifacts (3 req / 1 opt)<br/>target_acquisition, target_acquisition_plan +2"]:::up
    UP7["job_cpp_compiled_analysis<br/>8 artifacts (2 req / 6 opt)<br/>cpp_build_graph, clang_ast +6"]:::up
    UP8["job_tree_sitter_ast<br/>8 artifacts (2 req / 6 opt)<br/>tree_sitter_ast, tree_sitter_coverage +6"]:::up
    UP9["job_code_graph_index<br/>7 artifacts (2 req / 5 opt)<br/>code_graph_facts, code_graph_stages +5"]:::up
    UP10["job_codeql_analysis<br/>6 artifacts (2 req / 4 opt)<br/>codeql_database, codeql_predecessor_import +4"]:::up
    UP11["job_cbmc_analysis<br/>5 artifacts (2 req / 3 opt)<br/>cbmc_plan, cbmc_results +3"]:::up
    UP_MORE["+23 more upstream jobs<br/>(70 additional artifacts)"]:::up
  end

  subgraph JOB["job_review_data_indexing (7 steps · 17 tasks)"]
    ENGINE["job_review_data_indexing<br/>Mode: Index<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>10 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>5 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>5 artifact(s)"]:::down
    DN2["job_final_publication_gate<br/>2 artifact(s)"]:::down
    DN3["job_independent_review_club<br/>6 artifact(s)"]:::down
    DN4["job_inference_security_review<br/>5 artifact(s)"]:::down
    DN5["job_lean_finding_verification<br/>5 artifact(s)"]:::down
    DN6["job_openvex_export<br/>2 artifact(s)"]:::down
    DN7["job_poc_generation<br/>5 artifact(s)"]:::down
    DN8["job_remediation_planning<br/>5 artifact(s)"]:::down
    DN9["job_review_package_assembly<br/>5 artifact(s)"]:::down
    DN10["job_source_only_judgment<br/>5 artifact(s)"]:::down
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
    T0["accepted_inputs<br/>[INDEX] W0 · 1w · index"]:::INDEX
  end
  subgraph S_links["Step: links"]
    T1["cross_domain<br/>[INDEX] W1 · 1w · index"]:::INDEX
  end
  subgraph S_precompute["Step: precompute"]
    T2["artifact_inventory<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T3["build_provenance<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T4["ci_trust<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T5["control_evidence<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T6["dependency_advisories<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T7["document_context<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T8["history_context<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T9["reference_intelligence<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T10["scanner_correlation<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T11["symbol_links<br/>[INDEX] W2 · 1w · index"]:::INDEX
    T12["threat_boundaries<br/>[INDEX] W2 · 1w · index"]:::INDEX
  end
  subgraph S_fts["Step: fts"]
    T13["image_validation<br/>[INDEX] W3 · 1w · index"]:::INDEX
  end
  subgraph S_audit["Step: audit"]
    T14["inventory<br/>[INDEX] W4 · 1w · index"]:::INDEX
  end
  subgraph S_matrix["Step: matrix"]
    T15["coverage<br/>[INDEX] W5 · 1w · index"]:::INDEX
  end
  subgraph S_publish["Step: publish"]
    T16["inventory_index<br/>[INDEX] W6 · 1w · lifecycle"]:::INDEX
  end
  T0 --> T14
  T1 --> T14
  T3 --> T14
  T2 --> T14
  T6 --> T14
  T10 --> T14
  T4 --> T14
  T8 --> T14
  T5 --> T14
  T9 --> T14
  T11 --> T14
  T7 --> T14
  T12 --> T14
  T13 --> T14
  T1 --> T13
  T3 --> T13
  T2 --> T13
  T6 --> T13
  T10 --> T13
  T4 --> T13
  T8 --> T13
  T5 --> T13
  T9 --> T13
  T11 --> T13
  T7 --> T13
  T12 --> T13
  T0 --> T1
  T0 --> T15
  T14 --> T15
  T3 --> T15
  T2 --> T15
  T6 --> T15
  T10 --> T15
  T4 --> T15
  T8 --> T15
  T5 --> T15
  T9 --> T15
  T11 --> T15
  T7 --> T15
  T12 --> T15
  T0 --> T2
  T1 --> T2
  T0 --> T3
  T1 --> T3
  T0 --> T4
  T1 --> T4
  T0 --> T5
  T1 --> T5
  T0 --> T6
  T1 --> T6
  T0 --> T7
  T1 --> T7
  T0 --> T8
  T1 --> T8
  T0 --> T9
  T1 --> T9
  T0 --> T10
  T1 --> T10
  T0 --> T11
  T1 --> T11
  T0 --> T12
  T1 --> T12
  T0 --> T16
  T1 --> T16
  T3 --> T16
  T2 --> T16
  T6 --> T16
  T10 --> T16
  T4 --> T16
  T8 --> T16
  T5 --> T16
  T9 --> T16
  T11 --> T16
  T7 --> T16
  T12 --> T16
  T13 --> T16
  T14 --> T16
  T15 --> T16
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: audit"]:::step
  PS1["Step: fts"]:::step
  PS2["Step: index"]:::step
  PS3["Step: links"]:::step
  PS4["Step: load"]:::step
  PS5["Step: matrix"]:::step
  PS6["Step: precompute"]:::step
  PS7["Step: publish"]:::step
  DS0["accepted_input_summary<br/>appsec-review/review-data-indexing-inputs/2<br/>(artifact_only)"]:::art
  PS4 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["coverage_matrices<br/>appsec-review/coverage-matrices/2<br/>(artifact_only)"]:::art
  PS5 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["cross_domain_links<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS3 --> DS2
  MCP2["MCP: find"]:::mcp
  DS2 --> MCP2
  MCP3["MCP: trace"]:::mcp
  DS2 --> MCP3
  DS3["dataset_audit_report<br/>appsec-review/dataset-inventory/1<br/>(artifact_only)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
  DS4["dataset_inventory<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS7 --> DS4
  DS4 --> MCP1
  DS5["derived_checkpoints<br/>appsec-review/derived-shard/1<br/>(artifact_only)"]:::art
  PS6 --> DS5
  DS5 --> MCP0
  DS5 --> MCP1
  DS6["fts_image_validation<br/>appsec-review/sqlite-fts-validation/1<br/>(artifact_only)"]:::art
  PS1 --> DS6
  DS6 --> MCP0
  DS6 --> MCP1
  DS7["index_manifest<br/>appsec-review/retrieval-manifest/2<br/>(artifact_only)"]:::art
  PS2 --> DS7
  DS7 --> MCP1
  DS8["precomputed_products<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS6 --> DS8
  MCP4["MCP: query_observations"]:::mcp
  DS8 --> MCP4
  MCP5["MCP: query_precomputed"]:::mcp
  DS8 --> MCP5
  DS9["validation_snapshot<br/>appsec-review/validation-snapshot/2<br/>(artifact_only)"]:::art
  PS7 --> DS9
  DS9 --> MCP0
  DS9 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. In `load.accepted_inputs`, resolve declared `Job.consumes` `Artifact`s directly from completed
   producer instances under `jobs/<producer>/*/current/out/<artifact>/` (`ctx.inputs(...)`,
   `ctx.read_json_inputs(...)`, and read-only `ctx.sqlite_inputs(...)` with `mode=ro&immutable=1`),
   reconciling registered jobs, frozen configuration, dispatch classes, disabled jobs, target
   snapshot, and downstream `Artifact` declarations without relying on legacy glob-claim registries
   or mutable shared directories.
2. Merge and verify every upstream `appsec-review/retrieval-index/2` SQLite shard across multi-instance
   producers, retaining any conflicting shard identities for `audit.inventory` rather than choosing
   an arbitrary winner.
3. Write `out/accepted_input_summary/accepted-inputs.json` recording resolved `Artifact`
   declarations, unit statuses, feed pin/freshness identities, and accepted OWASP status.
4. Read `SANITIZER_BUILD_SUMMARY` (`sanitizer_build_summary`) from
   `jobs/job_sanitizer_build/*/current/out/sanitizer_build_summary/` when published, verifying
   source/run identities, payload digest, and `job_language_build` lineage. Disabled or absent
   sanitizer builds stay unavailable; no sanitizer binary is executed here.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_inputs` | **INDEX** | `1` / `index` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1204`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1204) |

### Step 2: `links` (1 task)

1. In `links.cross_domain`, select only the read-only upstream SQLite shards each explicit link
   rule declares.
2. Derive relationships up to `max_links_per_rule = 500000`, retaining exact versus ambiguous joins
   and source provenance, and write one immutable fingerprinted SQLite shard per rule into
   `out/cross_domain_links/` with its checkpoint receipt in `out/derived_checkpoints/`.
3. The symbol rule and the history rule both need Tree-sitter nodes. They share one pass over the
   syntax shards, which reads several shards at a time and keeps only the requested lines and spans.
   A rule whose link shard is reused does not build, so the other rule then reads the shards itself.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `links.cross_domain` | **INDEX** | `1` / `index` | `load.accepted_inputs` | In-process / undeclared (`T-147`) · [`job.py#L1381`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1381) |

### Step 3: `precompute` (11 tasks)

1. Dispatch the configured units `precompute.build_provenance`, `precompute.artifact_inventory`,
   `precompute.dependency_advisories`, `precompute.scanner_correlation`, `precompute.ci_trust`,
   `precompute.history_context`, `precompute.control_evidence`, `precompute.reference_intelligence`,
   `precompute.symbol_links`, `precompute.document_context` and `precompute.threat_boundaries`.
2. For each product, select its declared upstream SQLite shards, `CROSS_DOMAIN_LINKS` shards, feed
   pins and optional OWASP manifest; bind the rule version and AAA-scale fact ceiling
   (`max_facts_per_product = 500000`). Preserve unavailable/partial source status.
3. Add source-matched scanner menu accounting, history metric vectors or safe build/capture facts
   only in their respective product handlers. Bind their extra inputs and bounds to reuse.
4. Write each immutable derived SQLite shard into `out/precomputed_products/` and its checkpoint
   receipt into `out/derived_checkpoints/`. Publish facts with provenance, counts and coverage; do
   not rerun raw tools or parse arbitrary unbound scanner output. `threat_boundaries` projects
   `GENERATED_DFD` / `GENERATED_THREAT_MODEL` records and cataloged target DFD/STRIDE documents
   into bounded context, retaining source/citation identities and omitted-detail counts; it is
   neither runtime exposure proof nor adjudicated findings. Build-provenance and history
   composition enforce `max_facts_per_product` after supplemental facts are merged, removing
   relations to omitted facts and retaining composition gaps.
   A generated threat model whose own publication ended degraded, or whose producer recorded gaps that
   the model doesn't list, is still projected, but with status `degraded` and those gaps first.

`precompute.threat_boundaries` also indexes the **behavior cloud** from accepted tagging shards.
Use `find` in `precomputed` with `name:"behavior func:memory:release"` (or
`name:"behavior func:thread:synchronize"`) for distinct site/function/path/component counts.
The bare leaf name returns direct sites. A modeled subsystem can have no observed behavior, and
an observed site outside the model remains searchable. Inherited module rows point back to
direct observations rather than duplicating evidence.

The same routes support `data:potential-upload:*`, `data:personal-field:*`, `data:personal-flow:*`
and `data:upload-flow:*`. For example `find` with `name:"behavior data:personal-field:email"`
returns separate declared/read counts. Resolve the **bare** `data:personal-flow:email` leaf
and page `query_precomputed(query_set="threat_boundaries", subject=<observation identity>)`
for the source and output citations. Only a shared pinned path/output citation links category
transit to a DFD flow. A declaration or read is not transit, and archive/photo labels do not
assert their contents. Category IDs and their allowed selectors come from `identifiable_data`
in `data/reference/taxonomy/capability-rules.json`, pinned by `capability_rules_sha256`. Change
the [catalog once in tagging](../../operations/job_security_tagging.md#edit-the-pii-and-upload-catalog);
this job does not reclassify values. Its privacy projections contain metadata and locations, not
samples, uploaded bytes or value hashes. Missing DFD, graph, selector or input coverage
remains a gap; operator and cell grants are unchanged.

If an expected term is missing, first look for the bare leaf in the accepted `tags` index.
If it exists there, inspect coverage for `precomputed/threat_boundaries`: a missing model can
explain missing membership, but not the loss of a direct observation. A reached product bound
can omit rows. If the leaf is absent upstream, inspect tagging coverage and the run's pinned
selectors instead of inferring that the target handles no such data.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `precompute.artifact_inventory` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.build_provenance` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.ci_trust` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.control_evidence` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.dependency_advisories` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.document_context` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.history_context` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.reference_intelligence` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.scanner_correlation` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.symbol_links` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |
| W2 | `precompute.threat_boundaries` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain` | In-process / undeclared (`T-147`) · [`job.py#L1405`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1405) |

### Step 4: `fts` (1 task)

1. In `fts.image_validation`, collect this job's `CROSS_DOMAIN_LINKS` and `PRECOMPUTED_PRODUCTS`
   SQLite shards.
2. When commissioned, require the pinned FTS image and perform bounded text-index rebuilding/
   cross-checking into `out/fts_image_validation/`. Retain the receipt and actual `verified`,
   `disabled`, `skipped`, `unavailable` or `mismatch` status. In `required` mode,
   skipped/unavailable/mismatched validation raises after retaining its receipt. Disabled validation
   is a named gap, not image verification.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `fts.image_validation` | **INDEX** | `1` / `index` | `links.cross_domain`, `precompute.build_provenance`, `precompute.artifact_inventory`, `precompute.dependency_advisories`, `precompute.scanner_correlation`, `precompute.ci_trust`, `precompute.history_context`, `precompute.control_evidence`, `precompute.reference_intelligence`, `precompute.symbol_links`, `precompute.document_context`, `precompute.threat_boundaries` | In-process / undeclared (`T-147`) · [`job.py#L1561`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1561) |

### Step 5: `audit` (1 task)

1. In `audit.inventory`, compare sealed `jobs/<producer>/*/current/out/<artifact>/` files, SQLite
   shard owners, registered `Artifact` declarations (`ARTIFACTS_BY_JOB`), registered versus
   configured jobs and `Job.consumes` relationships. The audit reads declared artifact directories
   only; it does not walk the whole run tree. The setting `max_run_files` (1000000) limits nothing
   today, because no code reads it.
2. Write `out/dataset_audit_report/inventory.json` (`DATASET_AUDIT_REPORT`) before deciding
   acceptance. Registry/configuration mismatch, a missing required output, an unregistered shard
   producer and other audit violations raise an error and prevent flipping `current`.
3. Return only a passed audit with its warnings as coverage gaps; do not reclassify a failed
   inventory as partial success.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `audit.inventory` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `links.cross_domain`, `precompute.build_provenance`, `precompute.artifact_inventory`, `precompute.dependency_advisories`, `precompute.scanner_correlation`, `precompute.ci_trust`, `precompute.history_context`, `precompute.control_evidence`, `precompute.reference_intelligence`, `precompute.symbol_links`, `precompute.document_context`, `precompute.threat_boundaries`, `fts.image_validation` | In-process / undeclared (`T-147`) · [`job.py#L1598`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1598) |

### Step 6: `matrix` (1 task)

1. In `matrix.coverage`, reconcile source languages, build units, product states and producer/
   consumer cells with resolved `Artifact` inputs, writing `out/coverage_matrices/coverage-matrices.json`
   (`COVERAGE_MATRICES`).
2. Keep availability, published `current` supply, and downstream `Job.consumes` resolution distinct;
   a topology edge alone is not proof that an optional upstream produced rows.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `matrix.coverage` | **INDEX** | `1` / `index` | `load.accepted_inputs`, `audit.inventory`, `precompute.build_provenance`, `precompute.artifact_inventory`, `precompute.dependency_advisories`, `precompute.scanner_correlation`, `precompute.ci_trust`, `precompute.history_context`, `precompute.control_evidence`, `precompute.reference_intelligence`, `precompute.symbol_links`, `precompute.document_context`, `precompute.threat_boundaries` | In-process / undeclared (`T-147`) · [`job.py#L1654`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1654) |

### Step 7: `publish` (1 task)

1. In `publish.inventory_index`, merge audited producer `Artifact` rows with this job's completed
   outputs to build `DATASET_INVENTORY` (`out/dataset_inventory/*.sqlite`,
   `appsec-review/retrieval-index/2`) containing inventory entities, audit facts and coverage cells.
   Add sanitized per-unit/per-sanitizer readiness from `SANITIZER_BUILD_SUMMARY`, bounded by
   `max_facts_per_product`. Preserve unknown counts as null, measured zeros, nonnative/omitted
   dispositions and named gaps. Readiness is runtime-reference build evidence, not a runtime test.
   Evaluate each sanitizer independently using explicit build/catalog completeness and known
   reference counts, retaining the aggregate required-evidence verdict and `unit_gaps` separately.
2. Fingerprint inventory/audit/matrix/FTS content (including sanitizer summary identity, projection
   version, and fact bound), write the immutable `DATASET_INVENTORY` SQLite shard, and compose
   `INDEX_MANIFEST` (`REVIEW_INDEX_MANIFEST`, `out/index_manifest/index-manifest.json`,
   `appsec-review/retrieval-manifest/2`) binding every completed upstream
   `jobs/<producer>/*/current/out/<artifact>/` SQLite shard together with `CROSS_DOMAIN_LINKS`,
   `PRECOMPUTED_PRODUCTS`, and `DATASET_INVENTORY`.
3. Verify `index-manifest.json`, stream `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   seal `attempt_<NNNN>` read-only (`chmod a-w`), write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`), and atomically flip
   `jobs/job_review_data_indexing/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `publish.inventory_index` | **INDEX** | `1` / `lifecycle` | `load.accepted_inputs`, `links.cross_domain`, `precompute.build_provenance`, `precompute.artifact_inventory`, `precompute.dependency_advisories`, `precompute.scanner_correlation`, `precompute.ci_trust`, `precompute.history_context`, `precompute.control_evidence`, `precompute.reference_intelligence`, `precompute.symbol_links`, `precompute.document_context`, `precompute.threat_boundaries`, `fts.image_validation`, `audit.inventory`, `matrix.coverage` | In-process / undeclared (`T-147`) · [`job.py#L1712`](../../../src/appsec_review/jobs/job_review_data_indexing/job.py#L1712) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_model_connectivity` | `model_connectivity` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_image_pin_verification` | `image_pin_verification` | `appsec-review/image-pin-verification/1` | `required` | `reject` |
| `job_target_acquisition` | `target_acquisition` | `appsec-review/target-acquisition-job/2` | `required` | `reject` |
| `job_target_acquisition` | `target_acquisition_plan` | `appsec-review/target-acquisition-job/2` | `required` | `reject` |
| `job_target_acquisition` | `target_acquisition_result` | `appsec-review/target-acquisition-job/2` | `required` | `reject` |
| `job_target_acquisition` | `target_acquisition_system_manifest` | `appsec-review/target-system-acquisition/1` | `optional` | `gap` |
| `job_review_intake` | `model_preflight` | `appsec-review/model-preflight/1` | `required` | `reject` |
| `job_review_intake` | `binary_evidence` | `appsec-review/binary-evidence-intake/1` | `optional` | `gap` |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_build_environment_analysis` | `build_environment` | `appsec-review/build-environment-analysis/1` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | `required` | `reject` |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | `optional` | `gap` |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | `required` | `reject` |
| `job_change_context_analysis` | `operator_exports` | `application/json` | `optional` | `gap` |
| `job_change_context_analysis` | `change_context_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_project_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_project_build` | `project_build_dispatch` | `appsec-review/project-build-dispatch/3` | `required` | `reject` |
| `job_project_build` | `probe_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_project_build` | `image_build_streams` | `text/plain` | `optional` | `gap` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_sanitizer_build` | `sanitizer_build_summary` | `appsec-review/sanitizer-build-handoff/1` | `required` | `reject` |
| `job_sanitizer_build` | `sanitizer_build_index` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_sanitizer_build` | `sanitizer_build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_cfg` | `appsec-review/tree-sitter-cfg/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_scope_results` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_acceptance` | `appsec-review/tree-sitter-ast/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_discovery` | `appsec-review/native-discovery/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_component_curation` | `appsec-review/native-component-curation/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_metadata_investigation` | `appsec-review/native-metadata-investigation/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_inference_metrics` | `appsec-review/native-inference-metrics/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_sbom_provenance` | `appsec-review/native-sbom-provenance/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_sbom_metrics` | `appsec-review/native-sbom-metrics/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `native_advisory_lookup` | `appsec-review/native-advisory-lookup/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `sca_reachability` | `appsec-review/sca-reachability/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `scorecard_responses` | `application/json` | `optional` | `gap` |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_auxiliary_io` | `appsec-review/dependency-auxiliary-io/1` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | `required` | `reject` |
| `job_debug_symbol_indexing` | `target_decision` | `appsec-review/debug-symbol-decision/2` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `raw_artifact_refs` | `appsec-review/debug-symbol-inputs/1` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `reader_executions` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `debug_symbol_summary` | `appsec-review/debug-symbol-indexing/1` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_security_results` | `appsec-review/artifact-security-observation/1` | `optional` | `gap` |
| `job_artifact_security_analysis` | `artifact_security_acceptance` | `appsec-review/artifact-security-analysis/1` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_scanner_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | `optional` | `gap` |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | `required` | `reject` |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | `required` | `reject` |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_summary` | `appsec-review/cpp-symbol-index/1` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_clang_static_analysis` | `clang_static_summary` | `appsec-review/clang-static-analysis-handoff/1` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_raw` | `application/json` | `optional` | `gap` |
| `job_cbmc_analysis` | `cbmc_plan` | `appsec-review/cbmc-plan/1` | `optional` | `gap` |
| `job_cbmc_analysis` | `cbmc_results` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cbmc_analysis` | `cbmc_coverage` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cbmc_analysis` | `cbmc_summary` | `appsec-review/cbmc-summary/1` | `required` | `reject` |
| `job_cbmc_analysis` | `cbmc_raw` | `application/octet-stream` | `optional` | `gap` |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | `optional` | `gap` |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_raw` | `application/json` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `corroborated_sast_evidence` | `appsec-review/corroborated-sast-evidence/1` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_cache_initialization` | `appsec-review/codeql-cache-initialization/1` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | `required` | `reject` |
| `job_code_graph_index` | `code_graph_stages` | `appsec-review/code-graph-stage/1` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_checkpoints` | `appsec-review/code-graph-checkpoint/1` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | `required` | `reject` |
| `job_code_graph_index` | `code_graph_scorecard` | `appsec-review/graph-quality-scorecard/1` | `optional` | `gap` |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_code_graph_index` | `alternate_cpg` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | `required` | `reject` |
| `job_review_prioritization` | `prioritization_signals` | `appsec-review/review-prioritization-signals/1` | `optional` | `gap` |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | `required` | `reject` |
| `job_security_tagging` | `tagging_documents` | `appsec-review/security-tagging-handoff/1` | `required` | `reject` |
| `job_owasp_control_assessment` | `owasp_model_receipts` | `appsec-review/owasp-model-receipt/1` | `optional` | `gap` |
| `job_owasp_control_assessment` | `owasp_workbench` | `appsec-review/owasp-index-shard/1` | `required` | `reject` |
| `job_owasp_control_assessment` | `owasp_documents` | `appsec-review/owasp-workbench-result/1` | `required` | `reject` |
| `job_owasp_control_assessment` | `owasp_control_gaps` | `appsec-review/owasp-control-gap/1` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_dfd` | `appsec-review/generated-dfd/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_threat_model` | `appsec-review/generated-threat-model/2` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | `required` | `reject` |
| `job_threat_model_generation` | `generated_model_views` | `text/markdown` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_tm7` | `application/xml+tm7` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_otm` | `otm/0.2.0` | `optional` | `gap` |
| `job_threat_model_generation` | `generated_sarif` | `application/sarif+json;version=2.1.0` | `optional` | `gap` |
| `job_threat_model_generation` | `threat_model_documents` | `appsec-review/threat-model-generation/1` | `required` | `reject` |
| `job_threat_model_generation` | `threat_model_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `accepted_input_summary` | `load` | `appsec-review/review-data-indexing-inputs/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `coverage_matrices` | `matrix` | `appsec-review/coverage-matrices/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `cross_domain_links` | `links` | `appsec-review/retrieval-index/2` | `indexed` | `links` | `find`, `trace` |
| `dataset_audit_report` | `audit` | `appsec-review/dataset-inventory/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `dataset_inventory` | `publish` | `appsec-review/retrieval-index/2` | `indexed` | `inventory` | `query_dataset_inventory` |
| `derived_checkpoints` | `precompute` | `appsec-review/derived-shard/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `fts_image_validation` | `fts` | `appsec-review/sqlite-fts-validation/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `index_manifest` | `index` | `appsec-review/retrieval-manifest/2` | `artifact_only` | — | `query_dataset_inventory` |
| `precomputed_products` | `precompute` | `appsec-review/retrieval-index/2` | `indexed` | `precomputed` | `query_observations`, `query_precomputed` |
| `validation_snapshot` | `publish` | `appsec-review/validation-snapshot/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `feed_max_age_days` | `14` |
| `feed_max_age_days_overrides.epss` | `3` |
| `feed_max_age_days_overrides.kev` | `7` |
| `feed_max_age_days_overrides.mitre` | `365` |
| `fts_image_validation` | `optional` |
| `fts_max_input_bytes` | `16777216` |
| `fts_max_records` | `250000` |
| `fts_max_text_bytes` | `131072` |
| `max_build_exec_events` | `20000` |
| `max_commands_per_action` | `64` |
| `max_facts_per_product` | `500000` |
| `max_links_per_rule` | `500000` |
| `max_run_files` | `1000000` |
| `menu_partition_size` | `20` |
| `osv_version_matching` | `index` |

### Epistemic Gaps & Fail Gates

Product, link, audit, and FTS reasons stream to
`jobs/job_review_data_indexing/default/attempt_<NNNN>/gaps.jsonl` as `appsec-review/producer-gap/1`
records; resolve them under [job interchange](../../architecture/job-interchange.md) back to the named
product/link/audit/FTS receipt rather than treating strings as standalone gap codes.

| Emitted source/reason family | Scope and interpretation |
| --- | --- |
| `restored dropped shard` | Shard reconciliation recovered a completed upstream SQLite shard; inspect the upstream producer's coverage rather than treating it as a new scanner result. |
| `links/<rule>`: link bound, artifact catalog unavailable, `stale_source_hash`, `missing_source_map`, `conflicting_artifact_mapping`, unmatched build artifacts | Rule-selected relationship populations; a missing/ambiguous join is not an exact link. |
| `links/<rule>`: `uncertain_package_identity`, `unavailable_language_or_scope`, no accepted Tree-sitter shards, history shards unavailable, source-to-build mapping unavailable outside C/C++ | Limited identity/language/capture support; inspect link basis rather than inferring reachability. |
| `no <query_set> fact was derivable`, unavailable input statements, inherited index/shard coverage and `truncated` bounds | Empty or bounded products are not complete coverage. |
| Build/artifact `missing_capture`, `ambiguous_producing_action`, `missing_source_map`, no catalogued produced artifact, exec-event/per-action command bounds and unbound protected capture | Provenance gaps; exact argv/environment remain protected rather than being exposed as safe facts. |
| Dependency/reference `unresolved_dependency_identity`, `feed_unavailable` and `stale_feed` (each says how many advisory facts are affected), `identity_mismatch`, `uncertain_package_identity`, `applicability_unverified`, `no_cve_identity` | Package/advisory matches are qualified; inspect OSV version-decision reasons and feed-specific prefixes. |
| `nvd_rejected_cve`, CVE alias/pair bounds, missing CAPEC/ATT&CK normalization and discarded weakness identifiers | Pinned reference intelligence has missing or rejected dimensions, not a clean dependency conclusion. |
| Scanner coverage, unlocated observations, `conflicting_locations` and menu/fact bounds | Lead correlation does not establish a source path or vulnerability by proximity. |
| CI-to-build mapping unavailable; history signals/change-context unavailable, missing/ambiguous source binding | No inferred deployment or history evidence beyond the accepted mapping. |
| `history_unavailable:<reason>`, `history_scope_unmatched`, "priority item(s) belong to a source without history" | The first means the item's source has no history at all, for the named reason. The second means the source has history but nothing for that path or span. Neither is zero churn. |
| "the generated threat model is incomplete: job_threat_model_generation ended degraded" | The degraded model is still used, and this gap comes first on every row it feeds. |
| OWASP `assessment_unavailable`, `validator_gap` | Qualification-only, empty or nonresolving control evidence cannot become assessed target proof. |
| Symbol no-linked-syntax/ambiguous/unavailable-link reasons and unresolved overload/template/indirect-dispatch limitation | Symbol context is not a resolved call graph. |
| No accepted OpenAPI declaration/DFD boundary; document relation/fact bounds | Target-document context is incomplete and is never behavioral proof. |
| `threat_boundaries`: unavailable documents, unresolved admitted citations or bounded details | Preserve generated-versus-target-document origin and missing context; boundaries are not deployed trust guarantees. |
| FTS disabled, no published shard, export skipped, capability probe unready, unavailable/invalid/unreadable report | Inspect the FTS receipt. Skipped export includes sensitive key/value text, nonlogical paths, conflicting identity and text/record/stream bounds. |
| FTS record-count/input-hash mismatch or probe term returning different identities | Image cross-check did not verify; `required` mode fails. |
| `upstream_not_run` | The inventory warning code in `DATASET_AUDIT_REPORT`; audit violations instead fail the attempt. |
| Input-source matrix discrepancies | Declared/available/consumed dimensions disagree and require investigation. |
| `<query_set>: partial` or `<query_set>: unavailable` | Summary dispositions of product coverage, not additional independent failures. |

These families come from [link rules](../../../src/appsec_review/indexing/links.py),
[product constructors](../../../src/appsec_review/indexing/products.py),
[build-capture facts](../../../src/appsec_review/indexing/build_facts.py) and the
[FTS validator](../../../src/appsec_review/indexing/fts_worker.py). Preserve the complete emitted
reason and scope in the walk record; a shared prefix does not erase individual coverage costs.

Known absent exact task/dataset publication bindings remain [T-147](../../TODO.md).
Deferred consumers and protected decision products remain [T-149/T-150](../../TODO.md);
this inventory does not create their future readers or grants.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/<producer>/*/current/out/<artifact>/` SQLite shard digests,
   registry/configuration membership, feed identities and `accepted-inputs.json` with the claim.
   Separate disabled/downstream jobs from active producer omissions.
2. **B. Independent comparison:** Independently enumerate upstream `current/out/` SQLite shards and
   declared `Artifact`s, then compare `DATASET_INVENTORY`, `DATASET_AUDIT_REPORT`, and
   `INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`) ownership and dispositions. Reconcile
   per-product source/fact counts, exact/ambiguous links, scanner menu membership, safe
   build-command origins, FTS receipt counts, and `COVERAGE_MATRICES` cells.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records and reconcile them with
   underlying product, FTS and `DATASET_AUDIT_REPORT` receipts. Any audit violation or unexpected
   discrepancy stops acceptance.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   `Artifact` identities/dispositions, `index-manifest.json` SHA-256, product fingerprints and
   coverage matrices under `jobs/job_review_data_indexing/default/current/out/`. Distinguish
   changed feeds/rules from newly produced evidence on subsequent comparisons.

### Resume & Invalidation

Each execution runs in full inside a fresh `jobs/job_review_data_indexing/default/attempt_<NNNN>/`
directory without cross-attempt unit salvage, writing fingerprinted `CROSS_DOMAIN_LINKS`,
`PRECOMPUTED_PRODUCTS`, `DATASET_INVENTORY`, `DATASET_AUDIT_REPORT`, `COVERAGE_MATRICES`, and
`INDEX_MANIFEST` (`appsec-review/retrieval-manifest/2`) outputs, sealing `attempt_<NNNN>` read-only
(`chmod a-w`), and atomically flipping `current -> attempt_<NNNN>`.

Running `--restart-from-job` on `job_review_data_indexing` or any upstream producer invokes
`prepare_topological_restart`, unlinking `current` on `job_review_data_indexing` and transitive
descendants (`job_review_package_assembly`, `job_inference_security_review`, etc.) while preserving
historical `attempt_<NNNN>` directories for forensics and keeping valid upstream `*/current`
symlinks intact. No model is dispatched; see
[jobs and runtime](../../architecture/jobs-and-runtime.md), [recovery and repair](../../operations/recovery-repair.md),
[job-local operational tuning](../../operations/job-tuning.md) and [review-data-indexing](../../operations/review-data-indexing.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_review_data_indexing/test_review_data_indexing_jobrunner.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/test_t172_indexing_and_retrieval.py::test_t172_retrieval_core_all_ten_query_methods_over_immutable_shards`<br>`tests/unit/job_review_data_indexing/test_sanitizer_readiness.py`<br>`tests/unit/job_review_data_indexing/test_audit_semantics.py`<br>`tests/unit/job_review_data_indexing/test_codeql_scope_binding.py`<br>`tests/unit/job_review_data_indexing/test_contract.py`<br>`tests/unit/job_review_data_indexing/test_handlers.py`<br>`tests/test_review_data_indexing.py`<br>`tests/test_inventory_resume.py` |
