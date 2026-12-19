---
title: "dependency_intelligence — Technical Reference Specification"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence"]
last reconciled: "eb86ab6a86a3b519f8cff0c724a450545ecc7aa0"
---

# `job_dependency_intelligence` — Technical Reference Specification

> **Sample 01 (Technical Reference Specification)** — Formal RFC-style engineering specification designed to serve as the canonical per-job, per-step, per-task source of truth and future `scripts/generate-docs.py` target.

---

## 1.0 Job Contract & Architectural Placement

### 1.1 Identity & Runtime Metadata

| Field | Value |
| --- | --- |
| **Job ID / Logical Name** | `job_dependency_intelligence` / `dependency_intelligence` |
| **Enabled (dev recipe)** | `true` |
| **Dagster Placement** | Dispatch: `review_graph` · Review graph member: `true` · Enabled graph member: `true` |
| **Dagster Declared Predecessors** | `job_artifact_indexing`, `job_cpp_compiled_analysis` |
| **Configured Concurrency** | Job `workers = 4` · Step workers: `inputs=1`, `resolution=2`, `repositories=1`, `scorecards=4`, `publication=1`, `acceptance=1` |
| **Unit Execution Pool** | `application` (`workers = 1` per `Unit`; intra-job DAG fans out across independent task branches) |
| **Handoff Schema Identity** | `appsec-review/dependency-intelligence-handoff/1` |
| **Internal Identities** | Parser: `dependency-intelligence-parser/2` · Normalizer: `dependency-intelligence-normalizer/2` · Mapping: `dependency-intelligence-evidence-map/2` |
| **Source Root** | [`src/appsec_review/jobs/job_dependency_intelligence/`](../../../../src/appsec_review/jobs/job_dependency_intelligence/) |

### 1.2 Purpose & Epistemic Boundary

Reconciles declared manifests, scanner-observed packages, native C/C++/binary/header/build-action hints, and Unity package manifests into a provenance-tracked dependency inventory, a schema-validated **SPDX 2.3** SBOM, canonical public repository identities, bounded **OpenSSF Scorecard** context, offline **NVD CPE** native advisory leads, and static **SCA reachability** signals.

| Epistemic Guarantee | Specification |
| --- | --- |
| **What this job proves / produces** | Authenticated, hash-bound package inventory distinguishing `observed`, `inferred`, `corroborated`, `conflicted`, and `unknown` claims; official schema-validated SPDX 2.3 JSON; reproducible SQLite retrieval shards (`dependency-intelligence` inventory and `native-advisory` observations); explicit machine-readable coverage gaps (`gaps.jsonl`). |
| **What this job refuses to claim** | `security_findings` is strictly `[]`. Package presence, model-inferred repositories (marked inexact), conservative default `maximal_exposure = PROD`, OpenSSF Scorecard scores (`review-context-and-red-team-seed-only`), NVD CPE matches (`cpe-range`), and static import/symbol/FFI reachability are **review context and leads** — never confirmed vulnerabilities, exploitability proofs, or verified runtime deployment facts. Artifact-level Syft scans (`job_artifact_security_analysis`) are not merged into source SPDX (`artifact_inventory_not_merged`). |

### 1.3 Upstream Producers & Downstream Consumers

| Direction | Job ID | Dataset Count / Names | Contract Policy & Usage |
| --- | --- | --- | --- |
| **Upstream** | `job_target_catalog` | 7 datasets (`target_artifact_inputs`, `catalog_documents`, `source_files`, `declaration_symbols`, `components`, `target_documents`, `build_units`) | All 7 `required / reject`; active source & catalog intake |
| **Upstream** | `job_language_build` | 5 datasets (`language_build_receipts`, `topology_refinement_inputs`, `build_actions` required; `jvm_build_actions`, `build_workspaces` optional) | 3 `required / reject`, 2 `optional / gap`; compile/link rows & modified workspaces |
| **Upstream** | `job_artifact_indexing` | 4 datasets (`artifact_index_summary`, `artifact_catalog` required; `archive_members`, `artifact_relationships` optional) | 2 `required / reject`, 2 `optional / gap`; binary/archive metadata |
| **Upstream** | `job_evidence_collection` | 4 datasets (`static_tool_evidence`, `static_tool_observations` required; `corroborated_sast_evidence`, `static_tool_io` optional) | 2 `required / reject`, 2 `optional / gap`; source Syft JSON & scanner advisories |
| **Upstream** | `job_cpp_compiled_analysis` | 8 datasets (`cpp_build_graph`, `cpp_plan_and_summary` required; 6 optional) | **Pin-only** in `inputs.load_accepted` (optional handoff SHA recorded; payloads not read) |
| **Downstream** | `job_threat_model_generation` | `DEPENDENCY_CONTEXT`, `NATIVE_SPDX` | Component inventory and SBOM context for threat modeling |
| **Downstream** | `job_security_tagging` | `DEPENDENCY_CONTEXT`, `DEPENDENCY_HANDOFF`, `NATIVE_ADVISORY_OBSERVATIONS`, `NATIVE_SPDX` | Dependency risk tagging and surface classification |
| **Downstream** | `job_owasp_control_assessment` | `DEPENDENCY_CONTEXT`, `NATIVE_ADVISORY_OBSERVATIONS` | Software supply-chain and component control assessment |
| **Downstream** | `job_review_prioritization` | `DEPENDENCY_CONTEXT`, `DEPENDENCY_HANDOFF`, `SCA_REACHABILITY` | Prioritizing review packages with advisory & reachability signals |
| **Downstream** | `job_openvex_export` | `DEPENDENCY_HANDOFF`, `SCA_REACHABILITY` | VEX status export for dependency advisories |
| **Downstream** | `job_inference_security_review` | `DEPENDENCY_CONTEXT`, `NATIVE_ADVISORY_OBSERVATIONS`, `DEPENDENCY_HANDOFF` | Bounded MCP retrieval (`find`, `search`, `query_observations`, `query_precomputed`, `coverage`) |

### 1.4 Execution Topology (Topological Order)

Unlike alphabetical listings, tasks execute according to the `UnitExecutor` dependency graph below. Note the two internal parallel branches after `resolution.investigate_components` and `resolution.infer_repositories`, converging at `publication.publish_context`.

```mermaid
flowchart LR
  subgraph S1["Step 1: inputs"]
    T1["1.1 inputs.load_accepted"]
  end
  subgraph S2["Step 2: resolution"]
    T2["2.1 resolution.detect_dependencies"]
    T3["2.2 resolution.curate_components"]
    T4["2.3 resolution.investigate_components"]
    T5["2.4 resolution.infer_repositories"]
    T2 --> T3 --> T4 --> T5
  end
  subgraph S3["Step 3: repositories"]
    T6["3.1 repositories.deduplicate"]
  end
  subgraph S4["Step 4: scorecards"]
    T7["4.1 scorecards.fetch"]
  end
  subgraph S5["Step 5: publication"]
    T8["5.1 publication.publish_sbom"]
    T9["5.2 publication.native_advisory_lookup"]
    T10["5.3 publication.publish_context"]
  end
  subgraph S6["Step 6: acceptance"]
    T11["6.1 acceptance.publish_handoff"]
  end

  T1 --> T2
  T4 --> T8
  T5 --> T6 --> T7
  T5 --> T9
  T8 --> T10
  T7 --> T10
  T9 --> T10
  T10 --> T11
```

---

## 2.0 Step-by-Step & Task-by-Task Specification

### Step 1: `inputs` — Accepted Upstream Intake & Authentication

- **Objective**: Authenticate upstream handoffs, verify target `source_fingerprint` agreement, extract bounded native/build/artifact/Syft inputs, and assemble the bounded Unity package inventory.
- **Concurrency**: TOML `workers = 1` · Unit pool `application` · 1 task.
- **Entry Gate**: Accepted `current/out/` directories from `job_target_catalog`, `job_language_build`, `job_artifact_indexing`, and `job_evidence_collection`.
- **Exit Gate**: Authenticated input bundle + `unity-inventory.json` under `out/dependency_auxiliary_io/`.

#### Task 1.1: `inputs.load_accepted`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`load`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L521) · helper [`collect_inputs`](../../../../src/appsec_review/jobs/job_dependency_intelligence/integration.py) |
| **Depends On** | *None (job entry task)* |
| **Execution Mode** | `deterministic-python` |
| **Bound Tool / Feed / Model** | None (pure Python intake & SHA-256 verification) |
| **Inputs Consumed** | Upstream `current/out/` artifacts from `job_target_catalog`, `job_language_build`, `job_artifact_indexing`, `job_evidence_collection`; optional `job_cpp_compiled_analysis` handoff SHA pin |
| **Governing Config Bounds** | `max_source_files = 200000`, `metadata_file_limit = 100000`, `native_root_limit = 50000` |
| **Outputs & Telemetry** | `DEPENDENCY_AUXILIARY_IO` (`out/dependency_auxiliary_io/`: native source inventory records, `unity-inventory.json`); in-memory bundle (`declared`, `packages`, `receipts`, `native_files`, `native_invocations`, `native_artifacts`, `upstream_handoffs`) |
| **Terminal Statuses** | `SUCCEEDED` (normal), `FAILED` (fingerprint mismatch or missing required upstream handoff) |

**Deterministic Behavior**
1. Loads declared target dependencies (`_target_dependencies`), accepted language build receipts (`load_accepted_language_build`), evidence-collection package inventory (`_evidence_packages`), and accepted artifact index (`load_accepted_artifact_index`).
2. Enforces strict `source_fingerprint` equality between `job_language_build` and the current job; fails closed on mismatch (`ValueError`).
3. Calls `collect_inputs` to build authenticated file, compile/link invocation, and artifact records preserving target vs. workspace domains, backing references, configured exclusions, and inherited upstream partial coverage.
4. Retains the source Syft raw JSON reference if present and extracts bounded Unity package inventory (`unity-inventory.json`) from accepted catalog paths.
5. Optionally pins `job_cpp_compiled_analysis` handoff SHA if admitted; normalizes inherited language-build gaps.

**Named Gaps & Failure Modes**
- Missing source Syft JSON or unmerged artifact Syft inventory (`artifact_inventory_not_merged`) is recorded as a named coverage gap, never silently dropped.
- **Fail-closed trigger**: Changed `source_fingerprint`, missing required upstream handoff, or corrupted artifact hash raises and aborts the job.

---

### Step 2: `resolution` — Native Discovery, Bounded Model Enrichment & Repository Resolution

- **Objective**: Discover native dependencies deterministically, refine component grouping and metadata via bounded model-assisted investigation with strict deterministic verification gates, normalize all dependency classes, and resolve canonical public repository URLs.
- **Concurrency**: TOML `workers = 2` · Unit pool `application` · 4 sequential tasks (`detect` → `curate` → `investigate` → `infer_repositories`).
- **Entry Gate**: Authenticated input bundle from `inputs.load_accepted`.
- **Exit Gate**: Normalized, exposure-classified dependency rows with canonical repository bindings plus `native_discovery`, `native_component_curation`, `native_metadata_investigation`, and `native_inference_metrics` artifacts.

#### Task 2.1: `resolution.detect_dependencies`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`detect`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L559) · core [`discover_native_dependencies`](../../../../src/appsec_review/jobs/job_dependency_intelligence/discovery.py) |
| **Depends On** | `inputs.load_accepted` |
| **Execution Mode** | `deterministic-python` (non-executing static lexical & metadata inspection) |
| **Bound Tool / Feed / Model** | None (pure Python parsers) |
| **Inputs Consumed** | `inputs.load_accepted` (`native_files`, `native_invocations`, `native_artifacts`, `native_workspace_roots`, `declared`, `packages`) |
| **Governing Config Bounds** | `native_candidate_limit = 10000`, `command_token_limit = 4096`, `metadata_bytes_per_file = 1048576`, `native_source_bytes_limit = 67108864`, `native_evidence_limit = 50000`, `native_evidence_per_candidate = 32`, `native_field_bytes = 4096`, `native_path_chars = 512`, `sbom_output_bytes = 33554432`, `dependency_limit = 100000`, `repository_hosts = ["github.com", "gitlab.com"]` |
| **Outputs & Telemetry** | `NATIVE_DISCOVERY` (`out/native_discovery/native-discovery.json`, `appsec-review/native-discovery/1`); span `native-sbom.discovery` |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS`, `FAILED` (exceeds `sbom_output_bytes`) |

**Deterministic Behavior**
1. Inspects authenticated metadata files, compile/link flags, ELF `DT_NEEDED`/`SONAME` metadata, vendored directories, C/C++ headers, pkg-config `.pc`, CMake files, and package/license documents without executing target code.
2. Applies comment- and line-continuation-aware lexical checks on headers: commented examples and continued macro bodies are rejected as release evidence; spliced version definitions remain unsupported.
3. Retains original file SHA-256 digests and physical line/byte spans (`start_byte`, `end_byte`, `start_line`, `end_line`) — never masked text.
4. Preserves competing version/identity claims rather than guessing; only corroborated releases populate normalized version fields.
5. Writes `native-discovery.json` (failing closed if canonical JSON exceeds `sbom_output_bytes`) and runs initial `normalize_dependencies`.

**Named Gaps & Failure Modes**
- Bound truncations (`native_candidate_limit`, `native_source_bytes_limit`, `native_evidence_limit`), unread files, competing claims, and inherited catalog gaps mark `COMPLETED_WITH_GAPS`.
- **Fail-closed trigger**: Serialized `native-discovery.json` exceeding `sbom_output_bytes` raises `ValueError`.

#### Task 2.2: `resolution.curate_components`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`run_native_inference(..., investigate=False)`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1025) · core [`curation.py`](../../../../src/appsec_review/jobs/job_dependency_intelligence/curation.py) |
| **Depends On** | `inputs.load_accepted`, `resolution.detect_dependencies` |
| **Execution Mode** | `bounded-llm-inference` + deterministic proposal validator |
| **Bound Tool / Feed / Model** | Model: `claude-cli` / `claude-haiku-5-5` (`reasoning = medium`, `max_input_tokens = 32000`, `max_output_tokens = 16000`, `timeout_seconds = 120`, `retries = 1`) · Role: `native_sbom_investigator` · Persona: `native_dependency_analyst` · Task Prompt: `native_component_curation` · Runtime Skill: `native-sbom-investigation` |
| **Inputs Consumed** | `inputs.load_accepted` (catalog paths/hashes), `resolution.detect_dependencies` (`native-discovery.json`) |
| **Governing Config Bounds** | `native_inference.enabled = true`, `batch_candidates = 10`, `max_payload_bytes = 98304`, `max_calls = 256`, `component_limit = 10000`, `group_limit = 2048`, `field_bytes = 4096` |
| **Outputs & Telemetry** | `NATIVE_COMPONENT_CURATION` (`appsec-review/native-component-curation/1`), `NATIVE_INFERENCE_METRICS` (`appsec-review/native-inference-metrics/1`), auxiliary prompt/response receipts under `out/dependency_auxiliary_io/` |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS` |

**Deterministic Behavior**
1. Batches native discovery candidates (`batch_candidates = 10`, payload ≤ `98304` bytes) and submits bounded curation prompts under hash-pinned guidance (`native_component_curation`).
2. Groups related libraries and SDK families logically **without** merging distinct vendored copies at different filesystem paths.
3. Validates every evidence record against accepted catalog files by `sha256` and `upstream`, accepting a discovery-filled exact-byte `backing` when the catalog published a workspace record with `backing: null`.
4. Rejects any proposal referencing out-of-scope identities, invalid schemas, or exceeded bounds; model output is never trusted without validator acceptance.

**Named Gaps & Failure Modes**
- Disabled/unavailable inference, rejected proposals, call budget exhaustion (`max_calls = 256`), or payload bounds leave named gaps while retaining deterministic discovery candidates intact.

#### Task 2.3: `resolution.investigate_components`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`run_native_inference(..., investigate=True)`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1027) · core [`investigation.py`](../../../../src/appsec_review/jobs/job_dependency_intelligence/investigation.py) |
| **Depends On** | `inputs.load_accepted`, `resolution.curate_components` |
| **Execution Mode** | `bounded-llm-inference` + deterministic literal & byte-span verification |
| **Bound Tool / Feed / Model** | Model: `claude-cli` / `claude-haiku-5-5` (`reasoning = medium`, 32k in / 16k out, 120s timeout, 1 retry) · Role: `native_sbom_investigator` · Persona: `native_dependency_analyst` · Task Prompt: `native_metadata_investigation` · Runtime Skill: `native-sbom-investigation` |
| **Inputs Consumed** | `inputs.load_accepted` (authenticated target/workspace files), `resolution.curate_components` (curated groups) |
| **Governing Config Bounds** | `native_inference.files_per_root = 128`, `bytes_per_file = 262144`, `source_bytes_limit = 8388608`, `max_calls = 256`, `max_payload_bytes = 98304`, `field_bytes = 4096` |
| **Outputs & Telemetry** | `NATIVE_METADATA_INVESTIGATION` (`appsec-review/native-metadata-investigation/1`), updated effective `native_discovery` (`out/native_discovery_investigated/`), updated `NATIVE_INFERENCE_METRICS`, prompt/response traces in `out/dependency_auxiliary_io/` |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS` |

**Deterministic Behavior**
1. Selects bounded in-scope metadata files per component root (`files_per_root = 128`, `bytes_per_file = 262144`, `source_bytes_limit = 8388608`) and authenticates their bytes against catalog hashes.
2. Prompts the bounded investigator to propose structured `version`, `purl`, `supplier`, `download_location`, `license`, and `upstream` claims with exact citations.
3. Applies deterministic literal verification and comment/continuation-aware byte-offset checks: only claims corroborated by retained source bytes are promoted into the effective `native_discovery_document`.
4. Preserves unread files, unresolved locality, conflicting claims, and invalid model proposals as explicit metadata and gaps.

**Named Gaps & Failure Modes**
- Uncorroborated claims are rejected (never promoted into SPDX `versionInfo`); file/byte cap truncation, model errors, or conflicting metadata emit named gaps and set `COMPLETED_WITH_GAPS`.

#### Task 2.4: `resolution.infer_repositories`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`infer_repositories`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L594) · helpers [`normalize_dependencies`](../../../../src/appsec_review/jobs/job_dependency_intelligence/resolution.py), [`resolve_with_inference`](../../../../src/appsec_review/jobs/job_dependency_intelligence/inference.py) |
| **Depends On** | `inputs.load_accepted`, `resolution.investigate_components` |
| **Execution Mode** | `deterministic-python` + `bounded-llm-inference` (unresolved native candidates only) |
| **Bound Tool / Feed / Model** | Model: `claude-cli` / `claude-haiku-5-5` (`reasoning = medium`, 32k in / 16k out, 120s timeout, 1 retry) · Role: `native_dependency_resolver` · Persona: `dependency_repository_investigator` · Task Prompt: `native_repository_resolution` · Runtime Skill: `native-dependency-resolution` |
| **Inputs Consumed** | `inputs.load_accepted` (`declared`, `packages`), `resolution.investigate_components` (effective native candidates) |
| **Governing Config Bounds** | `dependency_limit = 100000`, `repository_hosts = ["github.com", "gitlab.com"]`, `inference_candidate_bytes = 32768`, `inference_failure_limit = 8` |
| **Outputs & Telemetry** | Normalized, repository-resolved `dependencies` list (consumed by Steps 3, 5.2, 5.3, 6) |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS` |

**Deterministic Behavior**
1. Re-normalizes declared, Syft/scanner, and effective investigated native candidates up to `dependency_limit = 100000`.
2. Assigns deterministic `maximal_exposure` (`DEV < DEBUG < QA < PREPROD < PROD`), retaining conflicting evidence and conservatively defaulting unrecognized scopes to `PROD` (never claimed as verified deployment).
3. For unresolved native candidates only, invokes `resolve_with_inference` under a shared memoized `ResolutionBudget(inference_failure_limit = 8)` (identical requests and failures are memoized).
4. Requires matching candidate/schema, consistent supported host (`github.com` or `gitlab.com`), owner/name/URL fields, supplied evidence refs, and bounded confidence; marks accepted inferred repositories as **inexact**.
5. Emits `unsupported_host` when observed repository metadata names an unsupported host, or `unresolved_repository` when no supported public identity resolves.

**Named Gaps & Failure Modes**
- `model_failure_bound` stops further inference calls after 8 distinct failures without dropping dependencies.
- Explicit model abstention, `unsupported_host`, and `unresolved_repository` are retained per `dependency_id` as named gaps.

---

### Step 3: `repositories` — Canonical Repository Deduplication

- **Objective**: Collapse multiple packages pointing to the same canonical public repository so downstream OpenSSF Scorecard requests execute at most once per unique repository.
- **Concurrency**: TOML `workers = 1` · Unit pool `application` · 1 task.
- **Entry Gate**: Resolved `dependencies` from `resolution.infer_repositories`.
- **Exit Gate**: Deduplicated, bounded canonical `repositories` group list.

#### Task 3.1: `repositories.deduplicate`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`repositories`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L623) · core [`deduplicate_repositories`](../../../../src/appsec_review/jobs/job_dependency_intelligence/resolution.py) |
| **Depends On** | `resolution.infer_repositories` |
| **Execution Mode** | `deterministic-python` |
| **Bound Tool / Feed / Model** | None |
| **Inputs Consumed** | `resolution.infer_repositories` (`dependencies`) |
| **Governing Config Bounds** | `repository_limit = 100000` |
| **Outputs & Telemetry** | Deduplicated `repositories` list (`repository_id`, canonical `repository`, grouped `dependency_ids`), `dependency_count`, `repository_count` |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS` |

**Deterministic Behavior**
1. Groups all dependencies with a resolved canonical public repository by canonical host/owner/name identity.
2. Sorts groups deterministically and bounds total unique repositories to `repository_limit = 100000`.
3. Emits a `repository_bound` gap for each dependency beyond the cap while keeping every dependency in the inventory.

**Named Gaps & Failure Modes**
- `repository_bound`: Emitted when unique repositories exceed `repository_limit`; never drops dependencies from inventory.

---

### Step 4: `scorecards` — OpenSSF Scorecard Context Retrieval

- **Objective**: Retrieve bounded OpenSSF Scorecard signals once per canonical public repository over a strict HTTPS allowlist and fan out context-only records to all grouped dependencies.
- **Concurrency**: TOML `workers = 4` · Unit pool `application` · 1 task.
- **Entry Gate**: Deduplicated `repositories` from `repositories.deduplicate`.
- **Exit Gate**: Raw Scorecard JSON/error artifacts under `out/scorecard_responses/` and fanned-out context records.

#### Task 4.1: `scorecards.fetch`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`scorecards`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L631) · core [`ScorecardClient`](../../../../src/appsec_review/jobs/job_dependency_intelligence/scorecard.py) |
| **Depends On** | `repositories.deduplicate` |
| **Execution Mode** | `bounded-https-client` |
| **Bound Tool / Feed / Model** | HTTPS API `https://api.securityscorecards.dev` (host allowlist enforced, no redirects) |
| **Inputs Consumed** | `repositories.deduplicate` (`repositories`) |
| **Governing Config Bounds** | `scorecard.base_url = "https://api.securityscorecards.dev"`, `allowed_hosts = ["api.securityscorecards.dev"]`, `max_requests = 10000`, `max_response_bytes = 1048576`, `timeout_seconds = 30`, `retries = 2`, `cache_root = "data/feeds/openssf-scorecard"`, `cache_max_age_seconds = 604800`, `cache_lock_timeout_seconds = 5` |
| **Outputs & Telemetry** | `SCORECARD_RESPONSES` (`out/scorecard_responses/<repository_id>.json` and `<repository_id>.error.json`, `application/json`), `request_count`, `repository_count`, `cache_hit_count` |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS` |

**Deterministic Behavior**
1. Initializes `ScorecardClient` enforcing `allowed_hosts`, `max_requests`, `max_response_bytes`, `timeout_seconds`, and `retries`.
2. For each canonical repository group, fetches the Scorecard JSON payload, atomically persists raw bytes (`<repository_id>.json`), and fans out context records to every `dependency_id` in the group.
3. On `ScorecardError`, retains bounded raw error/malformed response bytes (`<repository_id>.error.json`) with `http_status` and `request_url`, attaching scoped gaps to every affected `dependency_id`.

**Named Gaps & Failure Modes**
- Mapped gap kinds: `scorecard_not_found`, `scorecard_rate_limit`, `scorecard_request_failure`, `scorecard_malformed_response`, `bounds`, `unsupported_host`. All are non-fatal (`COMPLETED_WITH_GAPS`).

---

### Step 5: `publication` — SBOM Assembly, Offline Native Advisory Lookup & Retrieval Indexing

- **Objective**: Produce the three major consumer deliverables: (5.1) validated SPDX 2.3 SBOM, (5.2) offline NVD CPE native advisory observations shard, and (5.3) SCA reachability document plus immutable `dependency-intelligence` inventory SQLite shard.
- **Concurrency**: TOML `workers = 1` · Unit pool `application` · 3 tasks (`5.1` and `5.2` are parallel-eligible precursors that converge at fan-in barrier `5.3`).
- **Entry Gate**: `inputs.load_accepted` + Step 2 (`publish_sbom` after `2.3`, `native_advisory_lookup` after `2.4`) + Step 4 (`publish_context` after all 9 prior tasks).
- **Exit Gate**: Verified SPDX 2.3 JSON, `native-advisory` observations shard, `sca-reachability.json`, and `dependency-intelligence` inventory shard + verified manifest.

#### Task 5.1: `publication.publish_sbom`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`publish_sbom`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1033) · cores [`integration.py`](../../../../src/appsec_review/jobs/job_dependency_intelligence/integration.py), [`sbom.py`](../../../../src/appsec_review/jobs/job_dependency_intelligence/sbom.py), [`unity.py`](../../../../src/appsec_review/jobs/job_dependency_intelligence/unity.py) |
| **Depends On** | `inputs.load_accepted`, `resolution.curate_components`, `resolution.investigate_components` *(does NOT wait for `infer_repositories` or `scorecards.fetch`)* |
| **Execution Mode** | `offline-container` + `deterministic-python` merge & JSON Schema validation |
| **Bound Tool / Feed / Model** | Container image `tool-syft:1.52.0` (`--network none`, read-only); pinned SPDX 2.3 JSON Schema (`schemas/spdx-2.3.schema.json`, SHA-256 `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b`) |
| **Inputs Consumed** | Source Syft raw JSON (`inputs.load_accepted`), Unity inventory (`unity-inventory.json`), curated & investigated native discovery (`resolution.curate_components`, `resolution.investigate_components`) |
| **Governing Config Bounds** | `sbom_input_bytes = 16777216`, `sbom_element_limit = 100000`, `sbom_output_bytes = 33554432`, `sbom_conversion_timeout_seconds = 120` |
| **Outputs & Telemetry** | `NATIVE_SPDX` (`out/native_spdx/enriched.spdx.json`, `SPDX-2.3`), `NATIVE_SBOM_PROVENANCE` (`appsec-review/native-sbom-provenance/1`), `NATIVE_SBOM_METRICS` (`appsec-review/native-sbom-metrics/1`), `baseline.spdx.json` & converter execution receipts (`out/dependency_auxiliary_io/`); event `NATIVE_SBOM_RESULT` |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS`, `FAILED` (SBOM validation or converter integrity failure) |

**Deterministic Behavior**
1. When source Syft JSON is available, invokes offline pinned `tool-syft:1.52.0` (`syft convert /inputs/syft.json --output spdx-json=/scratch/baseline.spdx.json`) within `120s`, verifying retained converter receipt, source identity, and exact output bytes.
2. Deterministically merges corroborated native discovery components (`sbom.py::build_spdx`) and Unity package metadata (`unity.py::enrich_unity_spdx`) into SPDX 2.3, preserving conflicts and provenance without inventing uncorroborated `versionInfo`.
3. Enforces element and byte bounds (`sbom_element_limit = 100000`, `sbom_output_bytes = 33554432`) and validates against the SHA-256-pinned official SPDX 2.3 JSON schema.
4. Publishes `enriched.spdx.json` only on passing schema validation; always retains provenance and metrics documents with explicit SBOM status.

**Named Gaps & Failure Modes**
- Missing source Syft JSON or conversion failure leaves partial/native-only inventory (`COMPLETED_WITH_GAPS`).
- Schema validation failure suppresses `enriched.spdx.json` while retaining `NATIVE_SBOM_PROVENANCE` and `NATIVE_SBOM_METRICS` with `FAILED` SBOM status.
- **Fail-closed trigger**: Converter integrity or artifact verification exceptions halt immediately rather than degrading into a gap.

#### Task 5.2: `publication.native_advisory_lookup`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`native_advisory_lookup`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L677) · core [`native_advisories.py`](../../../../src/appsec_review/jobs/job_dependency_intelligence/native_advisories.py) |
| **Depends On** | `inputs.load_accepted`, `resolution.infer_repositories` *(parallel-eligible with Steps 3–4 and Task 5.1)* |
| **Execution Mode** | `offline-feed-lookup` (model-free deterministic SQLite range evaluation) |
| **Bound Tool / Feed / Model** | Verified immutable `cve-bin-tool` NVD SQLite database snapshot (`data/feeds/cve-bin-tool/`, pointer + manifest + file hashes + build record) |
| **Inputs Consumed** | `inputs.load_accepted` (`upstream_handoffs`), `resolution.infer_repositories` (`dependencies`), `tools.enable_native_advisory_lookup` |
| **Governing Config Bounds** | `native_advisory_lookup.component_limit = 4096`, `rows_per_component = 512`, `match_limit = 20000` |
| **Outputs & Telemetry** | `NATIVE_ADVISORY_LOOKUP` (`out/native_advisory_lookup/native-advisory-lookup.json`, `appsec-review/native-advisory-lookup/1`), `NATIVE_ADVISORY_OBSERVATIONS` (`native-advisory-<fp>.sqlite`, `appsec-review/retrieval-index/2`, `observations` shard); event `TOOL_CONFIGURED_DISABLED` when disabled |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS`, `NOT_APPLICABLE` (configured disabled) |

**Deterministic Behavior**
1. If `tools.enable_native_advisory_lookup` is `false`, writes `TOOL_CONFIGURED_DISABLED`, an empty partial-coverage SQLite shard, and returns `NOT_APPLICABLE`.
2. Selects corroborated native releases (`pkg:generic/<name>@<version>` and versioned purl-less native rows) up to `component_limit = 4096`; version-less native components become named gaps.
3. Verifies the immutable `cve-bin-tool` NVD snapshot; if unavailable or unverifiable, records a named coverage gap for every component without crashing.
4. Evaluates NVD CPE version ranges across **every vendor** of the product name (up to `rows_per_component = 512`, total `match_limit = 20000`), tagging `match_basis: cpe-range` and `confidence: canonical | alternate_vendor`.
5. Indexes each match as a `TOOL_OBSERVATION` (`finding`) linked via `DERIVED_FROM` to its dependency entity, plus per-component `scan_summary`, in the `native-advisory` SQLite shard.

**Named Gaps & Failure Modes**
- Disabled tool (`CONFIGURED_DISABLED`), unverifiable snapshot (`unavailable`), version-less component, uncomparable version bound, or exceeded limits (`component_limit`, `rows_per_component`, `match_limit`) are all recorded as named gaps. Matches are leads, never confirmed vulnerabilities.

#### Task 5.3: `publication.publish_context`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`publish_context`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L804) · core [`reachability.py`](../../../../src/appsec_review/jobs/job_dependency_intelligence/reachability.py) |
| **Depends On** | **Fan-in barrier (all 9 prior tasks)**: `inputs.load_accepted`, `resolution.detect_dependencies`, `resolution.curate_components`, `resolution.investigate_components`, `resolution.infer_repositories`, `repositories.deduplicate`, `scorecards.fetch`, `publication.publish_sbom`, `publication.native_advisory_lookup` |
| **Execution Mode** | `deterministic-python` + `offline-feed-lookup` (OSV snapshot) + static Python-AST/FFI analysis |
| **Bound Tool / Feed / Model** | Verified OSV feed snapshot (`osv_version_matching = "index"`); `osv_matching` matcher (`SCHEMA`, `SEMVER`, `ECOSYSTEM_ORDERINGS`) |
| **Inputs Consumed** | All 9 prior tasks, scanner advisories (`_evidence_advisories`), verified OSV snapshot, authenticated target source files |
| **Governing Config Bounds** | `osv_version_matching = "index"`, `reachability_enabled = true`, `max_source_files = 200000`, `max_bytes_per_file = 524288`, `max_call_sites_per_advisory = 32`, `max_advisories = 5000`, `max_osv_candidates_per_package = 500` |
| **Outputs & Telemetry** | `SCA_REACHABILITY` (`out/sca_reachability/sca-reachability.json`, `appsec-review/sca-reachability/1`), `DEPENDENCY_CONTEXT` (`<fp>.sqlite`, `appsec-review/retrieval-index/2`, `inventory` shard `dependency-intelligence`), verified manifest (`out/dependency_auxiliary_io/dependency-intelligence-<attempt>.json`); event `SCA_REACHABILITY_COMPLETED` |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS` |

**Deterministic Behavior**
1. Runs `evaluate_sca_reachability`, joining indexed OSV version decisions, scanner advisories, and native advisory matches to static Python-AST import/symbol/FFI source-use evidence; declared constraints and uncorroborated versions cannot become installed versions.
2. Persists `sca-reachability.json` and emits `SCA_REACHABILITY_COMPLETED` telemetry.
3. Deduplicates all accumulated gaps across all 9 prior tasks plus SCA reachability into a deterministic canonical list.
4. Computes a content-addressed `index_fingerprint` binding upstream handoffs, dependency context, native advisory lookup, `sca-reachability.json`, SPDX SHA-256, OSV matcher/settings, and feed identity.
5. Builds the immutable `dependency-intelligence` SQLite `inventory` shard indexing `DEPENDENCY_PACKAGE` entities, native `TOOL_OBSERVATION`/`SOURCE_SPAN`/`EVIDENCE_ARTIFACT` entities, Scorecard `REVIEW_SIGNAL` entities (`context_only = true`, `security_finding = false`), and SCA reachability `REVIEW_SIGNAL` entities.
6. Writes and immediately verifies (`load_verified_manifest`) the combined index manifest binding both `inventory` and optional `observations` shards.

**Named Gaps & Failure Modes**
- `sca_reachability_gap` records unreadable files, missing OSV snapshot, ambiguous package-instance bindings, or call-site/advisory caps.
- **Fail-closed trigger**: Manifest verification failure (`load_verified_manifest`) or SQLite shard integrity error aborts publication.

---

### Step 6: `acceptance` — Final Handoff Publication & Immutable Seal

- **Objective**: Publish the canonical job handoff binding every upstream pin, artifact, index shard, SBOM, advisory lookup, and reachability result, stream canonical gaps, and atomically seal the attempt.
- **Concurrency**: TOML `workers = 1` · Unit pool `application` · 1 task.
- **Entry Gate**: All 10 prior tasks completed.
- **Exit Gate**: Read-only `attempt_<NNNN>/` sealed (`chmod a-w`) and `current -> attempt_<NNNN>` flipped atomically.

#### Task 6.1: `acceptance.publish_handoff`

| Property | Contract Specification |
| --- | --- |
| **Handler** | [`publish_handoff`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L981) · reader [`load_accepted_dependency_intelligence`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1063) |
| **Depends On** | **All 10 prior tasks** |
| **Execution Mode** | `deterministic-python` |
| **Bound Tool / Feed / Model** | None (runtime interchange publication & seal) |
| **Inputs Consumed** | Outputs of all 10 prior tasks |
| **Governing Config Bounds** | Runtime interchange `<16 KB` `status.json` cap |
| **Outputs & Telemetry** | `DEPENDENCY_HANDOFF` (`out/dependency_intelligence_handoff/dependency-intelligence-handoff.json`, `appsec-review/dependency-intelligence-handoff/1`), `gaps.jsonl` (`appsec-review/producer-gap/1`), `status.json` (`appsec-review/instance-status/1`) |
| **Terminal Statuses** | `SUCCEEDED` (0 gaps), `COMPLETED_WITH_GAPS` (≥1 gap) |

**Deterministic Behavior**
1. Assembles `dependency-intelligence-handoff.json` binding `upstream_handoffs`, `dependencies`, `repositories`, `scorecards`, `scorecard_metrics`, `gaps`, `index_identity`, `index_manifest`, raw & investigated `native_discovery`, `native_curation`, `native_metadata`, `unity_inventory`, `sbom`, `native_advisory_lookup`, `sca_reachability`, and `telemetry`.
2. Hard-codes `security_findings = []` and `scorecard_semantics = "review-context-and-red-team-seed-only"`; sets `item_count = len(dependencies)`.
3. Runtime streams `appsec-review/producer-gap/1` records to `gaps.jsonl`, writes `<16 KB` `status.json`, `fsync`s all outputs, sets `chmod a-w` on published files, and atomically flips `jobs/job_dependency_intelligence/default/current -> attempt_<NNNN>`.

**Named Gaps & Failure Modes**
- Any retained gap yields `COMPLETED_WITH_GAPS`; downstream consumers must still inspect `sbom.status` independently because SBOM validation failure can coexist with a published partial inventory handoff.

---

## 3.0 Cross-Cutting Contracts

### 3.1 Accepted Input Declarations (28 Datasets across 5 Producers)

| Producer Job | Required (`reject` on missing) | Optional (`gap` on missing) | Active Read Status |
| --- | --- | --- | --- |
| `job_target_catalog` (7) | `target_artifact_inputs`, `catalog_documents`, `source_files`, `declaration_symbols`, `components`, `target_documents`, `build_units` | *(none)* | Actively read (`1.1`, `2.1`, `2.2`, `2.3`, `5.3`) |
| `job_language_build` (5) | `language_build_receipts`, `topology_refinement_inputs`, `build_actions` | `jvm_build_actions`, `build_workspaces` | Actively read (`1.1`, `2.1`) |
| `job_artifact_indexing` (4) | `artifact_index_summary`, `artifact_catalog` | `archive_members`, `artifact_relationships` | Actively read (`1.1`, `2.1`) |
| `job_evidence_collection` (4) | `static_tool_evidence`, `static_tool_observations` | `corroborated_sast_evidence`, `static_tool_io` | Actively read (`1.1`, `5.1`, `5.3`) |
| `job_cpp_compiled_analysis` (8) | `cpp_build_graph`, `cpp_plan_and_summary` | `clang_ast`, `llvm_ir`, `infer_observations`, `binary_symbols`, `cpp_blocked_branches`, `cpp_case_material` | **Pin-only** (optional handoff SHA recorded in `1.1`) |

### 3.2 Published Dataset & Retrieval Index Declarations (14 Datasets)

| Dataset | Producing Task | Schema | Stage | Index Shard | MCP Route |
| --- | --- | --- | --- | --- | --- |
| `dependency_auxiliary_io` | `1.1`, `2.2`, `2.3`, `5.1`, `5.3` | `appsec-review/dependency-auxiliary-io/1` | `artifact_only` | — | `query_dataset_inventory` |
| `native_discovery` | `2.1`, `2.3` | `appsec-review/native-discovery/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_component_curation` | `2.2` | `appsec-review/native-component-curation/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_metadata_investigation` | `2.3` | `appsec-review/native-metadata-investigation/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_inference_metrics` | `2.2`, `2.3` | `appsec-review/native-inference-metrics/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `scorecard_responses` | `4.1` | `application/json` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_spdx` | `5.1` | `SPDX-2.3` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_sbom_provenance` | `5.1` | `appsec-review/native-sbom-provenance/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_sbom_metrics` | `5.1` | `appsec-review/native-sbom-metrics/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_advisory_lookup` | `5.2` | `appsec-review/native-advisory-lookup/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `native_advisory_observations` | `5.2` | `appsec-review/retrieval-index/2` | `indexed` | `observations` (`native-advisory`) | `query_observations`, `query_precomputed` |
| `sca_reachability` | `5.3` | `appsec-review/sca-reachability/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `dependency_context` | `5.3` | `appsec-review/retrieval-index/2` | `indexed` | `inventory` (`dependency-intelligence`) | `find`, `query_precomputed`, `search` |
| `dependency_intelligence_handoff` | `6.1` | `appsec-review/dependency-intelligence-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

> Protected and `artifact_only` MCP routes expose sanitized metadata only, never raw payload access.

### 3.3 Configuration & Tuning Bounds (`appsec-review.toml`)

| TOML Section & Key | Default | Governing Task(s) | Breach Behavior |
| --- | --- | --- | --- |
| `settings.max_source_files` | `200000` | `1.1`, `5.3` | Truncates intake/reachability scan with named gap |
| `settings.metadata_file_limit` / `native_root_limit` | `100000` / `50000` | `1.1`, `2.1` | Bounds native intake; records coverage gap |
| `settings.dependency_limit` / `repository_limit` | `100000` / `100000` | `2.1`, `2.4`, `3.1` | Emits `repository_bound` / normalization gap; preserves inventory |
| `settings.native_candidate_limit` / `command_token_limit` | `10000` / `4096` | `2.1` | Bounds native extraction; records named gap |
| `settings.metadata_bytes_per_file` / `native_source_bytes_limit` | `1 MiB` / `64 MiB` | `2.1` | Stops reading beyond byte cap; retains unread file gap |
| `settings.native_evidence_limit` / `native_evidence_per_candidate` | `50000` / `32` | `2.1` | Caps evidence rows per run/candidate with gap |
| `settings.native_field_bytes` / `native_path_chars` | `4096` / `512` | `2.1`, `5.1` | Bounds string fields & paths |
| `settings.repository_hosts` | `["github.com", "gitlab.com"]` | `2.1`, `2.4` | Other hosts emit `unsupported_host` gap |
| `settings.inference_candidate_bytes` / `inference_failure_limit` | `32768` / `8` | `2.4` | Stops repo inference via `model_failure_bound` after 8 failures |
| `settings.model.*` | `claude-haiku-5-5`, `medium`, 32k/16k tok, `120s`, 1 retry | `2.2`, `2.3`, `2.4` | Retries once; records inference gap on failure/abstention |
| `settings.native_inference.*` | `batch=10`, `96 KiB`, `max_calls=256`, `files_per_root=128`, `256 KiB`/file, `8 MiB` total | `2.2`, `2.3` | Stops model batching on budget cap; keeps deterministic discovery |
| `settings.scorecard.*` | `max_requests=10000`, `1 MiB`, `30s`, 2 retries, 7d cache | `4.1` | Maps HTTP/parse/cap failures to `scorecard_*` gaps |
| `settings.sbom_input_bytes` / `sbom_output_bytes` / `sbom_element_limit` / `timeout` | `16 MiB` / `32 MiB` / `100000` / `120s` | `2.1`, `5.1` | `native-discovery.json` > 32 MiB fails closed; SBOM limits emit gaps/failed SBOM |
| `settings.native_advisory_lookup.*` | `components=4096`, `rows=512`, `matches=20000` | `5.2` | Emits named bound gaps; partial coverage recorded on shard |
| `settings.osv_version_matching`, `reachability_enabled`, `max_bytes_per_file`, `max_call_sites_per_advisory`, `max_advisories`, `max_osv_candidates_per_package` | `"index"`, `true`, `512 KiB`, `32`, `5000`, `500` | `5.3` | Emits `sca_reachability_gap`; never promotes uncorroborated versions |

---

## 4.0 Operations, Triage & Verification

### 4.1 Gap Taxonomy & Recovery Boundary

- **Atomic recovery boundary**: The job is the atomic recovery unit. Keep successful upstream jobs' accepted outputs; rerun `job_dependency_intelligence` as a whole if it fails, invalidating downstream consumers (`job_threat_model_generation`, `job_security_tagging`, `job_owasp_control_assessment`, `job_review_prioritization`, `job_openvex_export`). Never salvage partial `attempt_*` directories.
- **Expected / Non-Fatal Gaps** (`COMPLETED_WITH_GAPS`): `artifact_inventory_not_merged`, `unresolved_repository`, `unsupported_host`, `model_failure_bound`, `repository_bound`, `scorecard_not_found`, `scorecard_rate_limit`, `scorecard_request_failure`, `scorecard_malformed_response`, `sca_reachability_gap`, version-less native component gaps, or disabled/unavailable feed snapshots.
- **Fail-Closed Errors** (`FAILED`): Upstream `source_fingerprint` mismatch (`1.1`), missing required upstream handoff (`1.1`), `native-discovery.json` > `sbom_output_bytes` (`2.1`), `tool-syft` integrity/artifact tamper error (`5.1`), or index manifest verification failure (`5.3`).

### 4.2 Test Selectors (`tests/job-test-map.json`)

| Tier | Declared Test Files |
| --- | --- |
| **Unit (16 files)** | `tests/unit/job_dependency_intelligence/test_{contract,coordinate_consumers,dependency_intelligence,edge_branches,job_graph,native_advisories,native_component_curation,native_discovery,native_inference_runtime,native_inference_wiring,native_metadata_investigation,native_sbom_metrics,native_spdx,publication_contract,sca_reachability,unity_inventory}.py` |
| **Integration (2 files)** | `tests/integration/job_dependency_intelligence/test_native_sbom_job.py`, `tests/integration/test_dependency_job_acceptance.py` |
| **Acceptance / Live** | None declared |
