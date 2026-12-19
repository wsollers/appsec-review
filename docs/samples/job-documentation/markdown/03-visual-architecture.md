---
title: "dependency_intelligence — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence"]
last reconciled: "eb86ab6a86a3b519f8cff0c724a450545ecc7aa0"
---

# `job_dependency_intelligence` — Visual Architecture & Dataflow Dossier

> **Sample 03 (Visual Architecture & Dataflow Dossier)** — Diagram-first architectural view emphasizing system boundaries, parallel execution paths, artifact provenance lineage, and compact `INPUTS → ENGINE → OUTPUTS → GAPS` flow strips for every step and task.

---

## 1. Macro System Context (5 Upstream → Job → 6 Downstream)

```mermaid
flowchart LR
  subgraph UP["Upstream Accepted Producers (28 Declared Inputs)"]
    U1["job_target_catalog<br/>7 req: catalog, source, symbols,<br/>components, build_units, artifacts"]
    U2["job_language_build<br/>3 req + 2 opt: build receipts,<br/>actions, workspaces"]
    U3["job_artifact_indexing<br/>2 req + 2 opt: artifact catalog,<br/>archives, relationships"]
    U4["job_evidence_collection<br/>2 req + 2 opt: source Syft JSON,<br/>scanner advisories, tool I/O"]
    U5["job_cpp_compiled_analysis<br/>8 declared (pin-only SHA<br/>in inputs.load_accepted)"]
  end

  subgraph EXT["External & Offline Tooling Boundaries"]
    E1[("cve-bin-tool NVD DB<br/>verified offline SQLite")]
    E2[("OSV Feed Snapshot<br/>verified offline index")]
    E3["tool-syft:1.52.0<br/>offline container"]
    E4["claude-haiku-5-5<br/>bounded LLM (3 tasks)"]
    E5["api.securityscorecards.dev<br/>allowlisted HTTPS"]
  end

  JOB[["job_dependency_intelligence<br/>6 Steps · 11 Tasks · 14 Datasets<br/>security_findings = [] (Context & Leads Only)"]]

  subgraph DOWN["Downstream Consumers"]
    D1["job_threat_model_generation<br/>DEPENDENCY_CONTEXT, NATIVE_SPDX"]
    D2["job_security_tagging<br/>CONTEXT, HANDOFF, ADVISORIES, SPDX"]
    D3["job_owasp_control_assessment<br/>CONTEXT, ADVISORIES"]
    D4["job_review_prioritization<br/>CONTEXT, HANDOFF, SCA_REACHABILITY"]
    D5["job_openvex_export<br/>HANDOFF, SCA_REACHABILITY"]
    D6["job_inference_security_review<br/>MCP: find, search, query_observations"]
  end

  U1 & U2 & U3 & U4 --> JOB
  U5 -. "optional handoff SHA pin" .-> JOB
  E1 & E2 & E3 & E4 & E5 -. "bounded interfaces" .-> JOB
  JOB --> D1 & D2 & D3 & D4 & D5 & D6
```

---

## 2. Intra-Job Execution & Parallelism DAG (6 Steps · 11 Tasks)

Notice how **3 independent workstreams** fan out after `resolution.investigate_components` and `resolution.infer_repositories` before synchronizing at the `publication.publish_context` barrier:

1. **SBOM Stream**: `2.3 investigate` → `5.1 publish_sbom` (offline `tool-syft:1.52.0` + SPDX 2.3 schema validation)
2. **Scorecard Stream**: `2.4 infer_repositories` → `3.1 deduplicate` → `4.1 scorecards.fetch` (HTTPS)
3. **Native Advisory Stream**: `2.4 infer_repositories` → `5.2 native_advisory_lookup` (offline `cve-bin-tool` NVD SQLite)

```mermaid
flowchart TB
  classDef det fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A
  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#3B0764
  classDef ext fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0C4A6E
  classDef cnt fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#134E4A
  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:2px,color:#14532D

  T1["Step 1 · 1.1 inputs.load_accepted<br/>[DET] Auth handoffs, Syft JSON, Unity inventory"]:::det
  T2["Step 2 · 2.1 resolution.detect_dependencies<br/>[DET] Lexical headers, linker, ELF, CMake, .pc"]:::det
  T3["Step 2 · 2.2 resolution.curate_components<br/>[LLM] native_component_curation (Haiku 5.5)"]:::llm
  T4["Step 2 · 2.3 resolution.investigate_components<br/>[LLM] native_metadata_investigation + literal gate"]:::llm
  T5["Step 2 · 2.4 resolution.infer_repositories<br/>[DET+LLM] Normalize + maximal_exposure + repo LLM"]:::llm

  T8["Step 5 · 5.1 publication.publish_sbom<br/>[CONTAINER] tool-syft:1.52.0 + SPDX 2.3 schema"]:::cnt
  T6["Step 3 · 3.1 repositories.deduplicate<br/>[DET] Canonical repo grouping (cap 100k)"]:::det
  T7["Step 4 · 4.1 scorecards.fetch<br/>[HTTPS] api.securityscorecards.dev (4 workers)"]:::ext
  T9["Step 5 · 5.2 publication.native_advisory_lookup<br/>[FEED] cve-bin-tool NVD CPE ranges (offline)"]:::ext

  T10["Step 5 · 5.3 publication.publish_context<br/>[DET+FEED] OSV + Python-AST/FFI reachability + inventory shard"]:::det
  T11["Step 6 · 6.1 acceptance.publish_handoff<br/>[SEAL] handoff JSON + gaps.jsonl + chmod a-w + current flip"]:::seal

  T1 --> T2 --> T3 --> T4
  T4 --> T5
  T4 --> T8
  T5 --> T6 --> T7
  T5 --> T9
  T8 & T7 & T9 --> T10 --> T11
```

---

## 3. SBOM, Advisory & Retrieval Artifact Lineage

```mermaid
flowchart LR
  SYFT["Source Syft JSON<br/>(job_evidence_collection)"] --> BASE["baseline.spdx.json<br/>via tool-syft:1.52.0"]
  NAT["Investigated Native Candidates<br/>(2.1 → 2.2 → 2.3)"] --> MERGE["spdx merge +<br/>SPDX 2.3 schema gate"]
  UNI["unity-inventory.json<br/>(1.1 load_accepted)"] --> MERGE
  BASE --> MERGE
  MERGE --> SPDX["enriched.spdx.json<br/>(NATIVE_SPDX)"]
  MERGE --> PROV["NATIVE_SBOM_PROVENANCE<br/>& NATIVE_SBOM_METRICS"]

  RES["Normalized Dependencies<br/>(2.4 infer_repositories)"] --> CPE["NVD CPE Lookup<br/>(5.2 cve-bin-tool DB)"]
  CPE --> NADV["native-advisory-lookup.json<br/>+ native-advisory.sqlite"]

  RES & NADV & OSV["OSV Snapshot +<br/>Source AST/FFI"] --> REACH["sca-reachability.json<br/>(5.3 publish_context)"]
  SC["Scorecard Responses<br/>(4.1 scorecards.fetch)"] --> IDX["dependency-intelligence.sqlite<br/>(DEPENDENCY_CONTEXT)"]
  RES & REACH & SPDX --> IDX
  IDX & NADV & SPDX & PROV --> HO["dependency-intelligence-handoff.json<br/>(6.1 acceptance.publish_handoff)"]
```

---

## 4. Visual Step Swimlanes & Per-Task Flow Strips

### Step 1: `inputs` (`workers = 1`) — Intake & Fingerprint Gate

| Task & Handler | Inputs | Engine & Bounds | Outputs | Gaps / Failure Gate |
| --- | --- | --- | --- | --- |
| **`1.1 inputs.load_accepted`**<br/>[`job.py#L521`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L521) | 4 active upstream `current/out/` trees + optional `job_cpp_compiled_analysis` SHA pin | **Deterministic Python**<br/>`max_source_files=200k`, `metadata_file_limit=100k`, `native_root_limit=50k` | `out/dependency_auxiliary_io/` (`unity-inventory.json`, native intake), authenticated in-memory bundle | Missing Syft / `artifact_inventory_not_merged` → gap.<br/>**Fail-closed**: fingerprint mismatch. |

### Step 2: `resolution` (`workers = 2`) — Discovery, Bounded LLM Enrichment & Repo Resolution

| Task & Handler | Inputs | Engine, Guidance & Bounds | Outputs | Gaps / Failure Gate |
| --- | --- | --- | --- | --- |
| **`2.1 resolution.detect_dependencies`**<br/>[`job.py#L559`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L559) | `1.1` (`native_files`, `invocations`, `artifacts`, `declared`, `packages`) | **Deterministic Python** (lexical headers, ELF, CMake, `.pc`, linker tokens)<br/>`native_candidate_limit=10k`, `64 MiB` src, `50k` evidence (`32`/cand), `command_token_limit=4096` | `NATIVE_DISCOVERY` (`native-discovery.json`), span `native-sbom.discovery` | Cap truncation & competing claims → gaps.<br/>**Fail-closed**: output > `32 MiB`. |
| **`2.2 resolution.curate_components`**<br/>[`job.py#L1025`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1025) | `1.1` catalog hashes + `2.1` `native-discovery.json` | **Bounded LLM** (`claude-haiku-5-5`, `medium`, 32k/16k tok, `120s`)<br/>Role `native_sbom_investigator` · Persona `native_dependency_analyst` · Task `native_component_curation` · Skill `native-sbom-investigation`<br/>`batch=10`, `96 KiB`, `max_calls=256`, `group_limit=2048` | `NATIVE_COMPONENT_CURATION`, `NATIVE_INFERENCE_METRICS`, aux traces | Never merges distinct vendored copies; rejected/unavailable LLM → gap. |
| **`2.3 resolution.investigate_components`**<br/>[`job.py#L1027`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1027) | `1.1` target/workspace files + `2.2` curated groups | **Bounded LLM + Literal/Byte-Offset Gate** (`claude-haiku-5-5`)<br/>Task `native_metadata_investigation` (same role/persona/skill)<br/>`files_per_root=128`, `256 KiB`/file, `8 MiB` total | `NATIVE_METADATA_INVESTIGATION`, updated effective `native_discovery`, aux receipts | Uncorroborated claims rejected; unread files & conflicts → gaps. |
| **`2.4 resolution.infer_repositories`**<br/>[`job.py#L594`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L594) | `1.1` (`declared`, `packages`) + `2.3` effective native candidates | **Deterministic Normalization + Bounded LLM (unresolved native only)**<br/>Role `native_dependency_resolver` · Persona `dependency_repository_investigator` · Task `native_repository_resolution` · Skill `native-dependency-resolution`<br/>`dependency_limit=100k`, hosts `github.com`/`gitlab.com`, `failure_limit=8`, `32 KiB`/cand | Normalized `dependencies` with `maximal_exposure` (default `PROD`) & repo bindings (inferred = inexact) | `unresolved_repository`, `unsupported_host`, `model_failure_bound` (memoized). |

### Step 3: `repositories` (`workers = 1`) — Canonical Deduplication

| Task & Handler | Inputs | Engine & Bounds | Outputs | Gaps / Failure Gate |
| --- | --- | --- | --- | --- |
| **`3.1 repositories.deduplicate`**<br/>[`job.py#L623`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L623) | `2.4` `dependencies` | **Deterministic Python**<br/>`repository_limit = 100000` | Canonical `repositories` groups (`repository_id`, `dependency_ids`) | `repository_bound` gap on cap (dependencies retained). |

### Step 4: `scorecards` (`workers = 4`) — Bounded OpenSSF Context

| Task & Handler | Inputs | Engine & Bounds | Outputs | Gaps / Failure Gate |
| --- | --- | --- | --- | --- |
| **`4.1 scorecards.fetch`**<br/>[`job.py#L631`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L631) | `3.1` `repositories` | **Bounded HTTPS Client** (`api.securityscorecards.dev`, no redirects)<br/>`max_requests=10000`, `1 MiB` resp, `30s` timeout, `2` retries, 7d cache config | `SCORECARD_RESPONSES` (`<repo_id>.json` / `.error.json`), fanned-out context records | `scorecard_not_found`, `scorecard_rate_limit`, `scorecard_request_failure`, `scorecard_malformed_response`, `bounds`, `unsupported_host`. |

### Step 5: `publication` (`workers = 1`) — Deliverables & Retrieval Shards

| Task & Handler | Inputs | Engine, Tool/Feed & Bounds | Outputs | Gaps / Failure Gate |
| --- | --- | --- | --- | --- |
| **`5.1 publication.publish_sbom`**<br/>[`job.py#L1033`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1033) | `1.1` (Syft + Unity), `2.2`, `2.3` *(skips `2.4`–`4.1`)* | **Offline Container `tool-syft:1.52.0`** + SPDX 2.3 schema (`239208b7...43490b89b`)<br/>`16 MiB` in, `100k` elems, `32 MiB` out, `120s` | `NATIVE_SPDX` (`enriched.spdx.json`), `NATIVE_SBOM_PROVENANCE`, `NATIVE_SBOM_METRICS`, `baseline.spdx.json`, event `NATIVE_SBOM_RESULT` | Schema failure suppresses SPDX (retains provenance/metrics as `FAILED`).<br/>**Fail-closed**: converter tamper/integrity error. |
| **`5.2 publication.native_advisory_lookup`**<br/>[`job.py#L677`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L677) | `1.1`, `2.4` *(parallel with `3.1`–`4.1` & `5.1`)* | **Offline Feed Lookup** (`cve-bin-tool` verified NVD SQLite, model-free)<br/>`component_limit=4096`, `rows_per_component=512`, `match_limit=20000` | `NATIVE_ADVISORY_LOOKUP` (`native-advisory-lookup.json`), `NATIVE_ADVISORY_OBSERVATIONS` (`native-advisory-<fp>.sqlite` `observations` shard) | Disabled → `NOT_APPLICABLE`. Unverifiable DB, version-less native, or cap → gap. Matches are `cpe-range` leads. |
| **`5.3 publication.publish_context`**<br/>[`job.py#L804`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L804) | **Fan-in: all 9 prior tasks** + scanner advisories + source files | **Deterministic Python + OSV Snapshot + Python-AST/FFI**<br/>`osv="index"`, `max_source_files=200k`, `512 KiB`/file, `32` call sites/adv, `5000` advs, `500` OSV cands/pkg | `SCA_REACHABILITY` (`sca-reachability.json`), `DEPENDENCY_CONTEXT` (`<fp>.sqlite` `inventory` shard), manifest `dependency-intelligence-<attempt>.json`, event `SCA_REACHABILITY_COMPLETED` | `sca_reachability_gap` on caps/missing OSV.<br/>**Fail-closed**: manifest verification error. |

### Step 6: `acceptance` (`workers = 1`) — Canonical Handoff & Atomic Seal

| Task & Handler | Inputs | Engine & Bounds | Outputs | Gaps / Failure Gate |
| --- | --- | --- | --- | --- |
| **`6.1 acceptance.publish_handoff`**<br/>[`job.py#L981`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L981) | **All 10 prior tasks** | **Deterministic Seal**: `fsync` + `chmod a-w` + atomic `current -> attempt_<NNNN>` | `DEPENDENCY_HANDOFF` (`dependency-intelligence-handoff.json`), `gaps.jsonl`, `<16 KB` `status.json` | `security_findings: []`. Status `COMPLETED_WITH_GAPS` if any gap remains. Inspect `sbom.status` separately. |

---

## 5. Retrieval Indexes, MCP Surface & Test Footprint

| Retrieval Surface | Shard / Dataset | MCP Routes | Visibility |
| --- | --- | --- | --- |
| **Inventory Index** | `dependency_context` (`dependency-intelligence`) | `find`, `query_precomputed`, `search` | Indexed entities: `DEPENDENCY_PACKAGE`, `TOOL_OBSERVATION`, `SOURCE_SPAN`, `EVIDENCE_ARTIFACT`, `REVIEW_SIGNAL` (Scorecard + SCA) |
| **Observations Index** | `native_advisory_observations` (`native-advisory`) | `query_observations`, `query_precomputed` | Indexed entities: `TOOL_OBSERVATION` (`finding`, `scan_summary`) linked via `DERIVED_FROM` |
| **Artifact-Only Datasets (12)** | `native_spdx`, `sca_reachability`, `dependency_intelligence_handoff`, etc. | `coverage`, `query_dataset_inventory` | Sanitized metadata only — never raw payload access |

- **Tests**: 16 unit files under `tests/unit/job_dependency_intelligence/` · 2 integration files (`test_native_sbom_job.py`, `test_dependency_job_acceptance.py`) · 0 acceptance/live declared.
