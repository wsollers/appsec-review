---
title: "job_dependency_intelligence — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_dependency_intelligence — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_dependency_intelligence.md`](../../operations/job_dependency_intelligence.md) | **PDF Edition:** [`job_dependency_intelligence.pdf`](../pdf/job_dependency_intelligence.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_dependency_intelligence` (`dependency_intelligence`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `scanners and evidence collection` |
| **Execution Mode** | LLM + Feed/Net + Deterministic |
| **Steps / Tasks** | 6 steps / 11 tasks (max workers: `4`) |
| **Accepted Inputs** | 28 artifacts (16 required, 12 optional) from 5 upstream producer(s) |
| **Published Datasets** | 14 datasets (2 indexed, 12 artifact-only) |
| **Downstream Consumers** | 15 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `inventory`, `observations` / `coverage`, `find`, `query_dataset_inventory`, `query_observations`, `query_precomputed`, `search` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-haiku-5-5` · Specialized workers: 4 |
| **Dagster Predecessors** | `job_artifact_indexing`, `job_cpp_compiled_analysis` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Reconcile declared, scanner-observed and native dependency evidence into package/repository context,
an enriched SPDX inventory and bounded OpenSSF Scorecard context. The job distinguishes observed,
inferred, corroborated, conflicted and unknown identity claims. Package presence, inferred upstream,
maximal exposure and Scorecard score are review context, not vulnerability findings or verified
deployment facts.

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
    UP1["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP2["job_cpp_compiled_analysis<br/>8 artifacts (2 req / 6 opt)<br/>cpp_build_graph, clang_ast +6"]:::up
    UP3["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP4["job_evidence_collection<br/>4 artifacts (2 req / 2 opt)<br/>static_tool_observations, static_tool_evidence +2"]:::up
  end

  subgraph JOB["job_dependency_intelligence (6 steps · 11 tasks)"]
    ENGINE["job_dependency_intelligence<br/>Mode: LLM + Feed/Net + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-haiku-5-5<br/>4 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>14 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>3 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>3 artifact(s)"]:::down
    DN2["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN3["job_inference_security_review<br/>3 artifact(s)"]:::down
    DN4["job_lean_finding_verification<br/>3 artifact(s)"]:::down
    DN5["job_openvex_export<br/>3 artifact(s)"]:::down
    DN6["job_owasp_control_assessment<br/>2 artifact(s)"]:::down
    DN7["job_poc_generation<br/>3 artifact(s)"]:::down
    DN8["job_remediation_planning<br/>3 artifact(s)"]:::down
    DN9["job_review_data_indexing<br/>14 artifact(s)"]:::down
    DN10["job_review_package_assembly<br/>3 artifact(s)"]:::down
    DN11["job_review_prioritization<br/>3 artifact(s)"]:::down
    DN_MORE["+3 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  UP4 --> ENGINE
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

  subgraph S_inputs["Step: inputs"]
    T0["load_accepted<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_resolution["Step: resolution"]
    T1["detect_dependencies<br/>[DET] W1 · 1w · application"]:::DET
    T2["curate_components<br/>[LLM] W2 · 1w · application"]:::LLM
    T3["investigate_components<br/>[SEAL] W3 · 1w · application"]:::SEAL
    T4["infer_repositories<br/>[LLM] W4 · 1w · application"]:::LLM
  end
  subgraph S_publication["Step: publication"]
    T5["publish_sbom<br/>[DET] W4 · 1w · application"]:::DET
    T6["native_advisory_lookup<br/>[DET] W5 · 1w · application"]:::DET
    T7["publish_context<br/>[DET] W7 · 1w · application"]:::DET
  end
  subgraph S_repositories["Step: repositories"]
    T8["deduplicate<br/>[DET] W5 · 1w · application"]:::DET
  end
  subgraph S_scorecards["Step: scorecards"]
    T9["fetch<br/>[FEED] W6 · 1w · application"]:::FEED
  end
  subgraph S_acceptance["Step: acceptance"]
    T10["publish_handoff<br/>[SEAL] W8 · 1w · application"]:::SEAL
  end
  T0 --> T10
  T4 --> T10
  T8 --> T10
  T9 --> T10
  T7 --> T10
  T5 --> T10
  T6 --> T10
  T1 --> T10
  T2 --> T10
  T3 --> T10
  T0 --> T6
  T4 --> T6
  T0 --> T7
  T1 --> T7
  T2 --> T7
  T3 --> T7
  T4 --> T7
  T8 --> T7
  T9 --> T7
  T5 --> T7
  T6 --> T7
  T0 --> T5
  T3 --> T5
  T2 --> T5
  T4 --> T8
  T0 --> T2
  T1 --> T2
  T0 --> T1
  T0 --> T4
  T3 --> T4
  T0 --> T3
  T2 --> T3
  T8 --> T9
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
  PS1["Step: inventory"]:::step
  PS2["Step: publication"]:::step
  PS3["Step: resolution"]:::step
  PS4["Step: scorecards"]:::step
  DS0["dependency_auxiliary_io<br/>appsec-review/dependency-auxiliary-io/1<br/>(artifact_only)"]:::art
  PS1 --> DS0
  MCP0["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP0
  DS1["dependency_context<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS1
  MCP1["MCP: find"]:::mcp
  DS1 --> MCP1
  MCP2["MCP: query_precomputed"]:::mcp
  DS1 --> MCP2
  MCP3["MCP: search"]:::mcp
  DS1 --> MCP3
  DS2["dependency_intelligence_handoff<br/>appsec-review/dependency-intelligence-handoff/1<br/>(artifact_only)"]:::art
  PS0 --> DS2
  MCP4["MCP: coverage"]:::mcp
  DS2 --> MCP4
  DS2 --> MCP0
  DS3["native_advisory_lookup<br/>appsec-review/native-advisory-lookup/1<br/>(artifact_only)"]:::art
  PS2 --> DS3
  DS3 --> MCP4
  DS3 --> MCP0
  DS4["native_advisory_observations<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS4
  MCP5["MCP: query_observations"]:::mcp
  DS4 --> MCP5
  DS4 --> MCP2
  DS5["native_component_curation<br/>appsec-review/native-component-curation/1<br/>(artifact_only)"]:::art
  PS3 --> DS5
  DS5 --> MCP4
  DS5 --> MCP0
  DS6["native_discovery<br/>appsec-review/native-discovery/1<br/>(artifact_only)"]:::art
  PS3 --> DS6
  DS6 --> MCP4
  DS6 --> MCP0
  DS7["native_inference_metrics<br/>appsec-review/native-inference-metrics/1<br/>(artifact_only)"]:::art
  PS3 --> DS7
  DS7 --> MCP4
  DS7 --> MCP0
  DS8["native_metadata_investigation<br/>appsec-review/native-metadata-investigation/1<br/>(artifact_only)"]:::art
  PS3 --> DS8
  DS8 --> MCP4
  DS8 --> MCP0
  DS9["native_sbom_metrics<br/>appsec-review/native-sbom-metrics/1<br/>(artifact_only)"]:::art
  PS2 --> DS9
  DS9 --> MCP4
  DS9 --> MCP0
  DS10["native_sbom_provenance<br/>appsec-review/native-sbom-provenance/1<br/>(artifact_only)"]:::art
  PS2 --> DS10
  DS10 --> MCP4
  DS10 --> MCP0
  DS11["native_spdx<br/>SPDX-2.3<br/>(artifact_only)"]:::art
  PS2 --> DS11
  DS11 --> MCP4
  DS11 --> MCP0
  DS12["sca_reachability<br/>appsec-review/sca-reachability/1<br/>(artifact_only)"]:::art
  PS2 --> DS12
  DS12 --> MCP4
  DS12 --> MCP0
  DS13["scorecard_responses<br/>application/json<br/>(artifact_only)"]:::art
  PS4 --> DS13
  DS13 --> MCP4
  DS13 --> MCP0
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `inputs` (1 task)

1. Resolve `job_target_catalog`, `job_language_build`, `job_artifact_indexing`, and
   `job_evidence_collection` outputs via `Job.consumes` (`ctx.inputs(...)`,
   `ctx.read_json_inputs(...)`, `ctx.sqlite_inputs(...)`) from `jobs/<upstream>/*/current/out/`,
   verifying artifact hashes and snapshot agreement through
   [input contracts](../../architecture/job-input-contracts.md).
2. Construct authenticated native-file, invocation and artifact inputs (`max_source_files = 500000`,
   `metadata_file_limit = 100000`, `native_root_limit = 200000` AAA-scale defaults under
   [T-5275](../../TODO.md)), preserving target versus workspace domains, backing references,
   exclusions and upstream partial coverage, and write native source inventory records under the
   consolidated `dependency_auxiliary_io` (`out/dependency_auxiliary_io/`) artifact.
3. Retain the source Syft inventory if available and collect bounded Unity package inventory from
   accepted catalog paths under `out/dependency_auxiliary_io/`. Missing source SBOM or unmerged
   artifact inventory remains named coverage loss; changed identity is not an ordinary
   absent-input result.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `inputs.load_accepted` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L521`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L521) |

### Step 2: `resolution` (4 tasks)

1. In `resolution.detect_dependencies`, inspect only selected authenticated metadata and invocation
   inputs within native bounds. Extract dependency hints from compile/link tokens, loader
   metadata, vendored paths, headers, pkg-config, CMake and package/license documents.
   Preserve competing claims and evidence identities rather than choosing an unsupported version.
   Header discovery and investigation share comment/continuation-aware lexical checks: commented
   examples and continued macro bodies are not release evidence; spliced version definitions and
   incomplete lexical constructs remain unsupported. Retain original source hashes and physical
   line/byte spans, never masked text, in evidence. Only corroborated releases reach normalized
   inventory versions and SPDX `versionInfo`; see [native inventory](../../operations/native-sbom.md).
2. Write bounded `native-discovery.json` (`out/native_discovery/`); normalize declared, package and
   native candidates under AAA-scale `dependency_limit = 100000` and supported-repository-host
   limits so multi-language monorepos never drop dependencies at small-repo package caps
   ([T-5275](../../TODO.md)). Unusable identities are reasons. Conservative maximal exposure retains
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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `resolution.detect_dependencies` | **DET** | `1` / `application` | `inputs.load_accepted` | In-process / undeclared (`T-147`) · [`job.py#L559`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L559) |
| W2 | `resolution.curate_components` | **LLM** | `1` / `application` | `inputs.load_accepted`, `resolution.detect_dependencies` | In-process / undeclared (`T-147`) · [`job.py#L1025`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1025) |
| W3 | `resolution.investigate_components` | **SEAL** | `1` / `application` | `inputs.load_accepted`, `resolution.curate_components` | In-process / undeclared (`T-147`) · [`job.py#L1027`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1027) |
| W4 | `resolution.infer_repositories` | **LLM** | `1` / `application` | `inputs.load_accepted`, `resolution.investigate_components` | In-process / undeclared (`T-147`) · [`job.py#L594`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L594) |

### Step 3: `publication` (3 tasks)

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
   [native advisory lookup](../../operations/dependency-intelligence.md#native-advisory-lookup-nvd-cpe-ranges).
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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `publication.publish_sbom` | **DET** | `1` / `application` | `inputs.load_accepted`, `resolution.investigate_components`, `resolution.curate_components` | In-process / undeclared (`T-147`) · [`job.py#L1033`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1033) |
| W5 | `publication.native_advisory_lookup` | **DET** | `1` / `application` | `inputs.load_accepted`, `resolution.infer_repositories` | In-process / undeclared (`T-147`) · [`job.py#L677`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L677) |
| W7 | `publication.publish_context` | **DET** | `1` / `application` | `inputs.load_accepted`, `resolution.detect_dependencies`, `resolution.curate_components`, `resolution.investigate_components`, `resolution.infer_repositories`, `repositories.deduplicate`, `scorecards.fetch`, `publication.publish_sbom`, `publication.native_advisory_lookup` | In-process / undeclared (`T-147`) · [`job.py#L804`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L804) |

### Step 4: `repositories` (1 task)

1. Group resolved dependencies by canonical repository identity so several packages share one
   Scorecard request.
2. Sort and bound unique repositories (`repository_limit = 100000`), retaining a `repository_bound`
   reason for each affected dependency rather than dropping it from dependency inventory.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `repositories.deduplicate` | **DET** | `1` / `application` | `resolution.infer_repositories` | In-process / undeclared (`T-147`) · [`job.py#L623`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L623) |

### Step 5: `scorecards` (1 task)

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

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `scorecards.fetch` | **FEED** | `1` / `application` | `repositories.deduplicate` | In-process / undeclared (`T-147`) · [`job.py#L631`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L631) |

### Step 6: `acceptance` (1 task)

1. Write `dependency-intelligence-handoff.json` under `out/dependency_intelligence_handoff/` with
   upstream attempt bindings, the resolved dependencies and repositories, Scorecard records and
   metrics, references to the raw and investigated native discovery, the curation and metadata
   results and the Unity inventory, and the SBOM, advisory-lookup and reachability results.
2. Keep `security_findings` empty; item count is dependencies. Stream canonical
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) with `COMPLETED_WITH_GAPS` when reasons remain, seal
   `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flip `current -> attempt_<NNNN>`.
   The SBOM's own publication/validation status must still be inspected independently.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W8 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `inputs.load_accepted`, `resolution.infer_repositories`, `repositories.deduplicate`, `scorecards.fetch`, `publication.publish_context`, `publication.publish_sbom`, `publication.native_advisory_lookup`, `resolution.detect_dependencies`, `resolution.curate_components`, `resolution.investigate_components` | In-process / undeclared (`T-147`) · [`job.py#L981`](../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L981) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `corroborated_sast_evidence` | `appsec-review/corroborated-sast-evidence/1` | `optional` | `gap` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `dependency_auxiliary_io` | `inventory` | `appsec-review/dependency-auxiliary-io/1` | `artifact_only` | — | `query_dataset_inventory` |
| `dependency_context` | `publication` | `appsec-review/retrieval-index/2` | `indexed` | `inventory` | `find`, `query_precomputed`, `search` |
| `dependency_intelligence_handoff` | `acceptance` | `appsec-review/dependency-intelligence-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_advisory_lookup` | `publication` | `appsec-review/native-advisory-lookup/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_advisory_observations` | `publication` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `query_observations`, `query_precomputed` |
| `native_component_curation` | `resolution` | `appsec-review/native-component-curation/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_discovery` | `resolution` | `appsec-review/native-discovery/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_inference_metrics` | `resolution` | `appsec-review/native-inference-metrics/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_metadata_investigation` | `resolution` | `appsec-review/native-metadata-investigation/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_sbom_metrics` | `publication` | `appsec-review/native-sbom-metrics/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_sbom_provenance` | `publication` | `appsec-review/native-sbom-provenance/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_spdx` | `publication` | `SPDX-2.3` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `sca_reachability` | `publication` | `appsec-review/sca-reachability/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `scorecard_responses` | `scorecards` | `application/json` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `command_token_limit` | `4096` |
| `dependency_limit` | `100000` |
| `inference_candidate_bytes` | `32768` |
| `inference_failure_limit` | `8` |
| `max_advisories` | `5000` |
| `max_bytes_per_file` | `524288` |
| `max_call_sites_per_advisory` | `32` |
| `max_osv_candidates_per_package` | `500` |
| `max_source_files` | `500000` |
| `metadata_bytes_per_file` | `1048576` |
| `metadata_file_limit` | `100000` |
| `model` | `{8 keys}` |
| `native_advisory_lookup.component_limit` | `4096` |
| `native_advisory_lookup.match_limit` | `20000` |
| `native_advisory_lookup.rows_per_component` | `512` |
| `native_candidate_limit` | `10000` |
| `native_evidence_limit` | `200000` |
| `native_evidence_per_candidate` | `32` |
| `native_field_bytes` | `4096` |
| `native_inference` | `{10 keys}` |
| `native_path_chars` | `512` |
| `native_root_limit` | `200000` |
| `native_source_bytes_limit` | `67108864` |
| `osv_version_matching` | `index` |

### Model Usage & Guidance

The [native SBOM investigator role](../../generated/guidance.md#roles-native_sbom_investigator) with
the [native dependency analyst persona](../../generated/guidance.md#personas-native_dependency_analyst)
is used for curation, bounded metadata planning and metadata proposals: candidate grouping and
metadata interpretation need judgment, but accepted paths and resolving source references remain
the authority. The model cannot invent an uncataloged file or promote its own recollection into
corroborated metadata.

The [native dependency resolver](../../generated/guidance.md#roles-native_dependency_resolver) with
the [repository investigator persona](../../generated/guidance.md#personas-dependency_repository_investigator)
addresses only unresolved native repository context. Its output remains model-inferred and
inexact even after structural/evidence validation. These are separate calls, not a model-driven
Scorecard fetch or arbitrary repository browse. Selection and hash-pinned guidance follow
[worker contracts](../../architecture/worker-prompt-contracts.md#publication-and-compatibility) and
[guidance procedures](../../architecture/guidance-procedures.md#selection-and-provenance);
central configuration controls budgets and retries.

### Epistemic Gaps & Fail Gates

Dependency-scoped `kind`/`detail` records and native `kind`/`scope`/evidence records stream to
`gaps.jsonl` as `appsec-review/producer-gap/1` (`producer_reported_gap`) via
[interchange](../../architecture/job-interchange.md), normally non-retryable; this does not make them
advisory.

- Input absent/partial: `input_missing`, `upstream_partial`, `artifact_inventory_not_merged`,
  missing usable dependency identity and unresolved repository.
- Present but unsupported: `unsupported_metadata`, `unsupported_response_file`, `unsupported_host`,
  unrecognized literal metadata and unsupported path/repository forms.
- Coverage missing: `bounds`, `repository_bound`, `unmapped_path`, `ambiguous_root`, unread metadata,
  `identity_conflict`, `version_conflict` and `repository_conflict` (with AAA-scale defaults raised
  to `100,000` dependencies/repositories and `200,000` source files under [T-5275](../../TODO.md)).
  Preserve unknown or conflicting claims rather than manufacturing a unique package.
- Advisory/source-use coverage: `sca_reachability_gap` retains missing feed, undecidable version,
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

### Acceptance Checks (Charter A–D)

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

### Resume & Invalidation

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
invalidates reuse under [jobs and runtime](../../architecture/jobs-and-runtime.md). Shared tool launch
uses [image pins](../../operations/image-pin-verification.md) and [signing](../../operations/signing.md); see
[job-local operational tuning](../../operations/job-tuning.md) and
[dependency-intelligence](../../operations/dependency-intelligence.md#tuning-and-whole-job-recovery-job_dependency_intelligence).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_dependency_intelligence/test_native_sbom_job.py`<br>`tests/integration/test_dependency_job_acceptance.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_dependency_intelligence/test_coordinate_consumers.py`<br>`tests/unit/job_dependency_intelligence/test_publication_contract.py`<br>`tests/unit/job_dependency_intelligence/test_contract.py`<br>`tests/unit/job_dependency_intelligence/test_dependency_intelligence.py`<br>`tests/unit/job_dependency_intelligence/test_edge_branches.py`<br>`tests/unit/job_dependency_intelligence/test_job_graph.py`<br>`tests/unit/job_dependency_intelligence/test_native_component_curation.py`<br>`tests/unit/job_dependency_intelligence/test_native_discovery.py`<br>`tests/unit/job_dependency_intelligence/test_native_inference_runtime.py`<br>`tests/unit/job_dependency_intelligence/test_native_inference_wiring.py`<br>`tests/unit/job_dependency_intelligence/test_native_metadata_investigation.py`<br>`tests/unit/job_dependency_intelligence/test_native_advisories.py`<br>`tests/unit/job_dependency_intelligence/test_native_sbom_metrics.py`<br>`tests/unit/job_dependency_intelligence/test_native_spdx.py`<br>`tests/unit/job_dependency_intelligence/test_sca_reachability.py`<br>`tests/unit/job_dependency_intelligence/test_unity_inventory.py` |
