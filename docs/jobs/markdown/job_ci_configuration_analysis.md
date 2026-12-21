---
title: "job_ci_configuration_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_ci_configuration_analysis"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# job_ci_configuration_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_ci_configuration_analysis.md`](../../operations/job_ci_configuration_analysis.md) | **PDF Edition:** [`job_ci_configuration_analysis.pdf`](../pdf/job_ci_configuration_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_ci_configuration_analysis` (`ci_configuration_analysis`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `scanners and evidence collection` |
| **Execution Mode** | Container + Index + Deterministic |
| **Steps / Tasks** | 7 steps / 51 tasks (max workers: `8`) |
| **Accepted Inputs** | 7 artifacts (7 required, 0 optional) from 1 upstream producer(s) |
| **Published Datasets** | 4 datasets (2 indexed, 2 artifact-only) |
| **Downstream Consumers** | 15 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `evidence`, `observations` / `coverage`, `query_ci_configuration`, `query_dataset_inventory`, `query_precomputed` |
| **Bound Tools** | Container: `tool-actionlint`, `tool-checkov`, `tool-zizmor` · Internal: `ci-jenkins-structural`, `ci-schema`, `ci-teamcity-structural`, `supported_discovery_without_linter` |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_target_catalog` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Identify accepted CI definitions, run applicable provider linters and structural rules, and
correlate exact duplicate observations into canonical CI records. The job answers which
configuration concerns have bounded source support, not whether a pipeline is exploitable or a
repository is secure. Its canonical “findings” are correlated scanner/rule judgments. The handoff's
`security_findings` contains the canonical `lead_candidate` subset, deliberately consumed by review
prioritization as leads, not adjudicated vulnerabilities. Lower-signal observations remain indexed.

Generic external-linter records retain absent severity as null rather than defaulting to medium.
The observation remains available with `severity_missing_or_unrated`, which propagates through
normalization and the scan's producer gaps so an unrated observation is not silently lost.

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
  end

  subgraph JOB["job_ci_configuration_analysis (7 steps · 51 tasks)"]
    ENGINE["job_ci_configuration_analysis<br/>Mode: Container + Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    TOOLS["Bound Tooling<br/>tool-actionlint, tool-checkov, tool-zizmor, ci-jenkins-structural, ci-schema, ci-teamcity-structural +1"]:::iface
    ENGINE <--> TOOLS
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>3 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>3 artifact(s)"]:::down
    DN2["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN3["job_independent_review_club<br/>3 artifact(s)"]:::down
    DN4["job_inference_security_review<br/>3 artifact(s)"]:::down
    DN5["job_lean_finding_verification<br/>3 artifact(s)"]:::down
    DN6["job_openvex_export<br/>1 artifact(s)"]:::down
    DN7["job_owasp_control_assessment<br/>2 artifact(s)"]:::down
    DN8["job_poc_generation<br/>3 artifact(s)"]:::down
    DN9["job_remediation_planning<br/>3 artifact(s)"]:::down
    DN10["job_review_data_indexing<br/>4 artifact(s)"]:::down
    DN11["job_review_package_assembly<br/>3 artifact(s)"]:::down
    DN_MORE["+3 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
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

  STEP0["Step: ci_discovery<br/>2 tasks · DET<br/>discover_definitions, classify_providers"]:::DET
  STEP1["Step: ci_analysis<br/>15 tasks · CONTAINER<br/>azure_checkov_scan, azure_schema_scan, bitbucket_checkov_scan, bitbucket_schema_scan, +11 more"]:::CONTAINER
  STEP2["Step: ci_normalization<br/>15 tasks · CONTAINER, DET<br/>azure_checkov_normalize, azure_schema_normalize, bitbucket_checkov_normalize, bitbucket_schema_normalize, +11 more"]:::CONTAINER
  STEP3["Step: ci_enrichment<br/>1 tasks · DET<br/>build_hierarchy"]:::DET
  STEP4["Step: ci_observation_publication<br/>15 tasks · INDEX<br/>azure_checkov_index, azure_schema_index, bitbucket_checkov_index, bitbucket_schema_index, +11 more"]:::INDEX
  STEP5["Step: ci_correlation<br/>1 tasks · DET<br/>correlate_findings"]:::DET
  STEP6["Step: ci_coverage<br/>2 tasks · DET, SEAL<br/>join_coverage, publish_handoff"]:::DET
  STEP1 --> STEP2
  STEP5 --> STEP6
  STEP0 --> STEP1
  STEP0 --> STEP3
  STEP3 --> STEP6
  STEP3 --> STEP4
  STEP2 --> STEP3
  STEP2 --> STEP4
  STEP4 --> STEP5
  STEP4 --> STEP6
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: ci_analysis"]:::step
  PS1["Step: ci_correlation"]:::step
  PS2["Step: ci_coverage"]:::step
  PS3["Step: ci_observation_publication"]:::step
  DS0["ci_documents<br/>appsec-review/ci-configuration-analysis-handoff/1<br/>(artifact_only)"]:::art
  PS2 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["ci_findings<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS1 --> DS1
  MCP2["MCP: query_ci_configuration"]:::mcp
  DS1 --> MCP2
  DS2["ci_observations<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS3 --> DS2
  DS2 --> MCP2
  MCP3["MCP: query_precomputed"]:::mcp
  DS2 --> MCP3
  DS3["ci_tool_io<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS0 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `ci_discovery` (2 tasks)

1. Verify the accepted target catalog and snapshot through
   [job input contracts](../../architecture/job-input-contracts.md); use its enumerated files,
   not repository-wide discovery outside that inventory.
2. Identify and bound CI definitions, then sort by provider/path. The discovery bound emits
   `truncated` records. Publish definition catalog and provider classification.
3. Carry discovery gap records as classification payload without re-declaring them in the unit's
   gap array, so the control layer counts each cause once.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `ci_discovery.discover_definitions` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1099`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1099) |
| W1 | `ci_discovery.classify_providers` | **DET** | `1` / `application` | `ci_discovery.discover_definitions` | In-process / undeclared (`T-147`) · [`job.py#L1116`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1116) |

### Step 2: `ci_analysis` (15 tasks)

1. Select definitions per provider/tool spec. No definitions is not-applicable without gaps;
   inputs outside an external linter's declared support are skipped before image resolution.
2. Run GitHub zizmor/actionlint and provider-specific Checkov frameworks where configured.
   Resolve pinned offline images; unavailable resolution emits retryable `producer_blocked`.
   Execute per definition with bounded container policy, accepting the adapter's diagnostic
   exit convention. Failed invocation/timeout/OOM emits `producer_failed`.
3. Parse native output with tool-specific mappings. Preserve actionlint's native top-level
   line/column coordinates, including distinct diagnostics on one line. A column without known
   byte coordinates does not establish a column encoding or an exact span: indexed locations use
   an explicitly ambiguous line range, retaining native coordinates in `producer_location`.
   Zizmor byte spans and Checkov source-range reconstruction retain exact or ambiguous mapping
   provenance; malformed native output emits `parser_error`, not a clean empty result.
4. For static specs, read bounded UTF-8 definitions and run source structural rules. Jenkins and
   TeamCity use structural analysis, not target-language execution. Unreadable/invalid text emits
   `parser_error`; file bounds emit `producer_reported_gap`. Other-provider discovery without a
   configured linter emits `producer_reported_gap`.
5. Cap observations with `truncated`, redact credential-like message values, and retain raw
   observations plus execution identities. External gaps with no records mean failed scan;
   otherwise reasons make it partial.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `ci_analysis.azure_checkov_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `tool-checkov` · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.azure_schema_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `ci-schema` (internal) · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.bitbucket_checkov_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `tool-checkov` · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.bitbucket_schema_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `ci-schema` (internal) · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.circleci_checkov_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `tool-checkov` · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.circleci_schema_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `ci-schema` (internal) · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.github_actionlint_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `tool-actionlint` · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.github_checkov_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `tool-checkov` · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.github_schema_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `ci-schema` (internal) · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.github_zizmor_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `tool-zizmor` · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.gitlab_checkov_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `tool-checkov` · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.gitlab_schema_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `ci-schema` (internal) · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.jenkins_structural_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `ci-jenkins-structural` (internal) · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.other_discovery_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `supported_discovery_without_linter` (internal) · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |
| W2 | `ci_analysis.teamcity_structural_scan` | **CONTAINER** | `1` / `ci_linter` | `ci_discovery.classify_providers` | `ci-teamcity-structural` (internal) · [`job.py#L1160`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1160) |

### Step 3: `ci_normalization` (15 tasks)

1. Read and verify each raw artifact, normalize source ranges and identity fields, and derive
   deterministic observation IDs. Deduplicate exact IDs, preserving raw and duplicate counts.
2. Publish normalized observations. Normalization's own success does not erase the scan outcome:
   scan status and gap records travel in payload fields rather than being declared a second time.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `ci_normalization.azure_checkov_normalize` | **CONTAINER** | `1` / `application` | `ci_analysis.azure_checkov_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.azure_schema_normalize` | **DET** | `1` / `application` | `ci_analysis.azure_schema_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.bitbucket_checkov_normalize` | **CONTAINER** | `1` / `application` | `ci_analysis.bitbucket_checkov_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.bitbucket_schema_normalize` | **DET** | `1` / `application` | `ci_analysis.bitbucket_schema_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.circleci_checkov_normalize` | **CONTAINER** | `1` / `application` | `ci_analysis.circleci_checkov_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.circleci_schema_normalize` | **DET** | `1` / `application` | `ci_analysis.circleci_schema_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.github_actionlint_normalize` | **CONTAINER** | `1` / `application` | `ci_analysis.github_actionlint_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.github_checkov_normalize` | **CONTAINER** | `1` / `application` | `ci_analysis.github_checkov_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.github_schema_normalize` | **DET** | `1` / `application` | `ci_analysis.github_schema_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.github_zizmor_normalize` | **CONTAINER** | `1` / `application` | `ci_analysis.github_zizmor_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.gitlab_checkov_normalize` | **CONTAINER** | `1` / `application` | `ci_analysis.gitlab_checkov_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.gitlab_schema_normalize` | **DET** | `1` / `application` | `ci_analysis.gitlab_schema_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.jenkins_structural_normalize` | **DET** | `1` / `application` | `ci_analysis.jenkins_structural_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.other_discovery_normalize` | **DET** | `1` / `application` | `ci_analysis.other_discovery_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |
| W3 | `ci_normalization.teamcity_structural_normalize` | **DET** | `1` / `application` | `ci_analysis.teamcity_structural_scan` | In-process / undeclared (`T-147`) · [`job.py#L1162`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1162) |

### Step 4: `ci_enrichment` (1 task)

1. Read accepted definitions within the file-byte/UTF-8 bounds and derive structural stage/job/step
   hierarchy. Over-bound files emit `producer_reported_gap`; unreadable hierarchy emits `parser_error`.
2. Publish `hierarchy.json`. GitHub workflow block mappings distinguish the `jobs`/`steps`
   containers from actual job IDs and sequence items. Job/step ranges end at their structural
   boundaries; named steps include their command bodies, and block-scalar command text cannot
   invent hierarchy nodes. Enrichment requires the observation to lie within those ranges, so
   context cannot leak from a preceding job or step. Other definitions retain conservative
   latest-preceding structural context. Neither path proves CI runtime control flow or resolves
   aliases, generated definitions or dynamic expressions.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `ci_enrichment.build_hierarchy` | **DET** | `1` / `application` | `ci_discovery.classify_providers`, `ci_normalization.github_zizmor_normalize`, `ci_normalization.github_checkov_normalize`, `ci_normalization.github_actionlint_normalize`, `ci_normalization.github_schema_normalize`, `ci_normalization.azure_checkov_normalize`, `ci_normalization.azure_schema_normalize`, `ci_normalization.gitlab_checkov_normalize`, `ci_normalization.gitlab_schema_normalize`, `ci_normalization.circleci_checkov_normalize`, `ci_normalization.circleci_schema_normalize`, `ci_normalization.bitbucket_checkov_normalize`, `ci_normalization.bitbucket_schema_normalize`, `ci_normalization.jenkins_structural_normalize`, `ci_normalization.teamcity_structural_normalize`, `ci_normalization.other_discovery_normalize` | In-process / undeclared (`T-147`) · [`job.py#L850`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L850) |

### Step 5: `ci_observation_publication` (15 tasks)

1. Enrich normalized records with pipeline/workflow and hierarchy context. Map retained locations
   against source bytes while preserving mapping confidence and ambiguity.
2. Write one observations SQLite shard per provider/tool under `out/ci_observations/` with scan
   coverage: complete for successful scan, unavailable for failed/not-applicable or
   `CONFIGURED_DISABLED` scans, partial otherwise. Publication's own status remains success,
   carrying scan gaps only as payload.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `ci_observation_publication.azure_checkov_index` | **INDEX** | `1` / `index` | `ci_normalization.azure_checkov_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.azure_schema_index` | **INDEX** | `1` / `index` | `ci_normalization.azure_schema_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.bitbucket_checkov_index` | **INDEX** | `1` / `index` | `ci_normalization.bitbucket_checkov_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.bitbucket_schema_index` | **INDEX** | `1` / `index` | `ci_normalization.bitbucket_schema_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.circleci_checkov_index` | **INDEX** | `1` / `index` | `ci_normalization.circleci_checkov_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.circleci_schema_index` | **INDEX** | `1` / `index` | `ci_normalization.circleci_schema_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.github_actionlint_index` | **INDEX** | `1` / `index` | `ci_normalization.github_actionlint_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.github_checkov_index` | **INDEX** | `1` / `index` | `ci_normalization.github_checkov_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.github_schema_index` | **INDEX** | `1` / `index` | `ci_normalization.github_schema_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.github_zizmor_index` | **INDEX** | `1` / `index` | `ci_normalization.github_zizmor_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.gitlab_checkov_index` | **INDEX** | `1` / `index` | `ci_normalization.gitlab_checkov_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.gitlab_schema_index` | **INDEX** | `1` / `index` | `ci_normalization.gitlab_schema_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.jenkins_structural_index` | **INDEX** | `1` / `index` | `ci_normalization.jenkins_structural_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.other_discovery_index` | **INDEX** | `1` / `index` | `ci_normalization.other_discovery_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |
| W5 | `ci_observation_publication.teamcity_structural_index` | **INDEX** | `1` / `index` | `ci_normalization.teamcity_structural_normalize`, `ci_enrichment.build_hierarchy` | In-process / undeclared (`T-147`) · [`job.py#L1168`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1168) |

### Step 6: `ci_correlation` (1 task)

1. Group only exact provider/path/range/category/message matches with compatible byte ranges and
   identical mapping provenance, confidence and ambiguity, for precise as well as coarse records.
   Preserve those fields in canonical payloads and indexed locations; an exact byte span, including
   a zero-length span, is never reconstructed as a whole line. Out-of-source byte spans fail rather
   than being silently clipped into an exact location. Do not merge merely similar wording or
   neighboring spans.
2. Write `canonical-findings.json` plus an evidence SQLite shard under `out/ci_findings/` linking
   canonical records to their observation IDs/tool lists. Duplicate count is an accounting fact,
   not confidence in exploitability.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `ci_correlation.correlate_findings` | **DET** | `1` / `application` | `ci_observation_publication.github_zizmor_index`, `ci_observation_publication.github_checkov_index`, `ci_observation_publication.github_actionlint_index`, `ci_observation_publication.github_schema_index`, `ci_observation_publication.azure_checkov_index`, `ci_observation_publication.azure_schema_index`, `ci_observation_publication.gitlab_checkov_index`, `ci_observation_publication.gitlab_schema_index`, `ci_observation_publication.circleci_checkov_index`, `ci_observation_publication.circleci_schema_index`, `ci_observation_publication.bitbucket_checkov_index`, `ci_observation_publication.bitbucket_schema_index`, `ci_observation_publication.jenkins_structural_index`, `ci_observation_publication.teamcity_structural_index`, `ci_observation_publication.other_discovery_index` | In-process / undeclared (`T-147`) · [`job.py#L1170`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1170) |

### Step 7: `ci_coverage` (2 tasks)

1. Join discovery, scan and hierarchy gaps by stable gap ID; write `coverage.json` under
   `out/ci_documents/` with provider counts, tool statuses and skipped-input accounting. Do not
   re-declare joined records.
2. Write the domain CI summary document (`appsec-review/ci-configuration-analysis-handoff/1`) under
   `out/ci_documents/` with coverage/canonical-record references, finding count and the canonical
   `lead_candidate` subset in `security_findings` (alongside execution receipts in
   `out/ci_tool_io/`), stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`,
   write `<16 KB` `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_ci_configuration_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`. Lead promotion retains attack-class/severity hints
   for downstream prioritization; it is not final adjudication. Originating unit gaps determine job
   coverage.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W7 | `ci_coverage.join_coverage` | **DET** | `1` / `application` | `ci_correlation.correlate_findings`, `ci_enrichment.build_hierarchy`, `ci_observation_publication.github_zizmor_index`, `ci_observation_publication.github_checkov_index`, `ci_observation_publication.github_actionlint_index`, `ci_observation_publication.github_schema_index`, `ci_observation_publication.azure_checkov_index`, `ci_observation_publication.azure_schema_index`, `ci_observation_publication.gitlab_checkov_index`, `ci_observation_publication.gitlab_schema_index`, `ci_observation_publication.circleci_checkov_index`, `ci_observation_publication.circleci_schema_index`, `ci_observation_publication.bitbucket_checkov_index`, `ci_observation_publication.bitbucket_schema_index`, `ci_observation_publication.jenkins_structural_index`, `ci_observation_publication.teamcity_structural_index`, `ci_observation_publication.other_discovery_index` | In-process / undeclared (`T-147`) · [`job.py#L1172`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1172) |
| W8 | `ci_coverage.publish_handoff` | **SEAL** | `1` / `application` | `ci_coverage.join_coverage`, `ci_correlation.correlate_findings`, `ci_observation_publication.github_zizmor_index`, `ci_observation_publication.github_checkov_index`, `ci_observation_publication.github_actionlint_index`, `ci_observation_publication.github_schema_index`, `ci_observation_publication.azure_checkov_index`, `ci_observation_publication.azure_schema_index`, `ci_observation_publication.gitlab_checkov_index`, `ci_observation_publication.gitlab_schema_index`, `ci_observation_publication.circleci_checkov_index`, `ci_observation_publication.circleci_schema_index`, `ci_observation_publication.bitbucket_checkov_index`, `ci_observation_publication.bitbucket_schema_index`, `ci_observation_publication.jenkins_structural_index`, `ci_observation_publication.teamcity_structural_index`, `ci_observation_publication.other_discovery_index` | In-process / undeclared (`T-147`) · [`job.py#L1175`](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py#L1175) |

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

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `ci_documents` | `ci_coverage` | `appsec-review/ci-configuration-analysis-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `ci_findings` | `ci_correlation` | `appsec-review/retrieval-index/2` | `indexed` | `evidence` | `query_ci_configuration` |
| `ci_observations` | `ci_observation_publication` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `query_ci_configuration`, `query_precomputed` |
| `ci_tool_io` | `ci_analysis` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `correlation` | `exact-only/1` |
| `max_file_bytes` | `1048576` |
| `max_files` | `4096` |
| `max_observations_per_tool` | `5000` |
| `providers` | `{8 keys}` |
| `ruleset` | `ci-static-reviewed-rules/1` |

### Epistemic Gaps & Fail Gates

These are structured `appsec-review/producer-gap/1` records streamed to `gaps.jsonl` by the
[handler helpers](../../../src/appsec_review/jobs/job_ci_configuration_analysis/job.py), not inferred
codes. Their semantics follow [interchange](../../architecture/job-interchange.md).

- `producer_blocked`, retryable **true**: unavailable pinned offline image; tooling failure
  requiring operator action.
- `producer_failed`, retryable **false**: failed/exceptional linter invocation, timeout, OOM or
  unacceptable exit. Non-retryable here is **not advisory**.
- `parser_error`, retryable **false**: malformed linter output, invalid source-range reconstruction
  or unreadable/invalid UTF-8 static/hierarchy input.
- `truncated`, retryable **false**: discovery definition or observation cap; coverage missing.
- `producer_reported_gap`, retryable **false**: file/hierarchy byte bound or discovery without
  enabled provider linter; coverage missing or present-but-unsupported capability.

No definitions and declared unsupported inputs are not-applicable/skip decisions, not linter
failures. Changed own artifact hashes and unusable internal commands raise
`CiConfigurationAnalysisFailed`; accepted-input integrity failures also stop, rather than producing
successful gap artifacts. Execution-safety may stop before a tool fallback is published.
Known causes still need the particular walk's user-approved expected classification.

### Acceptance Checks (Charter A–D)

Focused offline units include
[`test_job_graph.py`](../../../tests/unit/job_ci_configuration_analysis/test_job_graph.py) for real
native/static decoding through normalization, immutable indexes, canonical byte locations and
job/step queries, plus
[`test_lead_promotion.py`](../../../tests/unit/job_ci_configuration_analysis/test_lead_promotion.py)
for promoted versus non-lead patterns. Unit fixtures replace only the external executor; they do
not establish live linter or pipeline execution.

1. **A. Inputs:** Compare consumed `job_target_catalog` `current` attempt identity and definition
   paths/hashes, provider assignment and supported input decisions; match actual linter image and
   argv receipts in `out/ci_tool_io/` to selected definitions.
2. **B. Independent comparison:** Independently count provider definitions and native linter records;
   inspect structural rule spans against source bytes. Recalculate exact correlation groups and
   duplicate counts, including two ambiguous mappings that must remain distinct. Compare hierarchy
   attachment to source ordering, not assumed pipeline execution semantics.
3. **C. Gaps:** Read streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records and compare
   unique gap IDs to `coverage.json`; each originating cause should occur once despite
   normalization/index joins. Reconcile failed tools, bounds and unsupported providers with raw
   evidence and the approved expected list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with definition/observation/canonical counts, mapping identities and gap IDs. This page asserts
   no live CI linter acceptance.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_ci_configuration_analysis/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and the upstream
`job_target_catalog` `current` attempt match. Topological `--restart-from-job` unlinks `current` on
`job_ci_configuration_analysis` and all transitive descendants while keeping valid upstream
`*/current` symlinks and historical `attempt_<NNNN>` directories intact; a rerun executes every
unit in a fresh `attempt_<NNNN>/` directory without cross-attempt unit-receipt or external-linter
salvage, seals `out/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.
Observation fingerprints bind snapshot, normalized artifact, hierarchy, provider/tool/framework,
ruleset, settings and parser/normalizer/mapping identities; canonical evidence fingerprints bind
the exact correlation document. Shared [image pins](../../operations/image-pin-verification.md),
[signing](../../operations/signing.md), [python and retrieval](../../architecture/python-and-retrieval.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[ci-configuration-analysis](../../operations/ci-configuration-analysis.md#tuning-and-whole-job-recovery-job_ci_configuration_analysis)
remain independent boundaries.

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_ci_configuration_analysis/test_ci_configuration_analysis_graph.py` |
| `live` | `tests/live/test_ci_configuration_analysis_multivuln.py` |
| `unit` | `tests/unit/job_ci_configuration_analysis/test_lead_promotion.py`<br>`tests/unit/job_ci_configuration_analysis/test_contract.py`<br>`tests/unit/job_ci_configuration_analysis/test_native_contracts.py`<br>`tests/unit/job_ci_configuration_analysis/test_discovery_and_static_rules.py`<br>`tests/unit/job_ci_configuration_analysis/test_checkov_locations.py`<br>`tests/unit/job_ci_configuration_analysis/test_zizmor_output.py`<br>`tests/unit/job_ci_configuration_analysis/test_job_graph.py` |
