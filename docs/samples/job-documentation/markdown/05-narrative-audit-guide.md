---
title: "dependency_intelligence — Narrative Walkthrough & Audit Evidence Guide"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# `job_dependency_intelligence` — Narrative Walkthrough & Audit Evidence Guide

> **Sample 05 (Narrative Walkthrough & Audit Evidence Guide)** — Prose-led lifecycle walkthrough tailored for AppSec auditors, security leadership, and deep-dive onboarding, pairing clear explanation of *how* and *why* each step works with embedded per-task contract and epistemic custody boxes.

---

## Executive Overview

Modern polyglot repositories rarely tell the full dependency story in a single lockfile. Package manifests cover managed ecosystems (npm, PyPI, Maven, NuGet, Cargo), while C/C++ codebases hide vendored trees, header version macros, pkg-config files, CMake scripts, and linker flags (`-l`, ELF `DT_NEEDED`/`SONAME`), and game projects introduce Unity package inventories.

**`job_dependency_intelligence`** (`dependency_intelligence`, enabled in the dev recipe, dispatched under `review_graph` after `job_artifact_indexing` and `job_cpp_compiled_analysis`) reconciles all of these sources into a single authenticated, hash-pinned dependency record. Across **6 ordered steps and 11 tasks**, it produces an official schema-validated **SPDX 2.3 SBOM**, canonical public repository links, bounded **OpenSSF Scorecard** context, offline **NVD CPE** advisory leads for native libraries, static **OSV + Python-AST/FFI SCA reachability** signals, and two immutable SQLite retrieval shards (`dependency-intelligence` and `native-advisory`).

> **Core Audit Invariant — Context and Leads, Never Confirmed Findings**
> `job_dependency_intelligence` hard-codes `security_findings = []` in its handoff and tags every OpenSSF Scorecard record with `scorecard_semantics = "review-context-and-red-team-seed-only"`. A package version, an inferred upstream repository (marked inexact), a conservative default `maximal_exposure = PROD`, an NVD CPE range hit, or a static import/FFI match is **evidence for downstream security review** — never a confirmed vulnerability or proof of runtime exploitability. Every unverified assumption, missing feed, cap overflow, or unmerged artifact scan (`artifact_inventory_not_merged`) is recorded openly as a named gap in `gaps.jsonl`.

---

## Phase 1 — Authenticating Upstream Inputs (`inputs`)

Before inspecting a single header or package file, the job establishes cryptographic custody over everything produced upstream.

### 1.1 `inputs.load_accepted` — Upstream Handoff Authentication & Unity Intake

The pipeline opens in [`load`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L521) (`workers = 1`), reading sealed `current/out/` directories from four active upstream producers: `job_target_catalog` (7 required datasets), `job_language_build` (3 required, 2 optional), `job_artifact_indexing` (2 required, 2 optional), and `job_evidence_collection` (2 required, 2 optional). If `job_cpp_compiled_analysis` was admitted, its handoff SHA is pinned for provenance, though its 8 datasets are not directly read.

First, the handler verifies that `job_language_build` targeted the exact same `source_fingerprint`; any drift fails closed with `ValueError`. Next, `collect_inputs` constructs bounded sets of authenticated native files (`max_source_files = 200,000`, `metadata_file_limit = 100,000`, `native_root_limit = 50,000`), compile/link invocations, and indexed artifacts, strictly separating target-tree paths from build-workspace paths. Finally, it retains the source Syft JSON produced by `job_evidence_collection` and extracts Unity package manifests into `unity-inventory.json`.

> **Task 1.1 Contract & Custody Box**
> - **Mode**: `deterministic-python` · **Deps**: *None* · **Outputs**: `DEPENDENCY_AUXILIARY_IO` (`unity-inventory.json`, native intake records)
> - **Proves**: All consumed upstream files match their accepted SHA-256 digests and target snapshot.
> - **Refuses to claim**: Does not merge artifact-level Syft inventories from `job_artifact_security_analysis` (retained as `artifact_inventory_not_merged`).

---

## Phase 2 — Native Discovery, Bounded Model Investigation & Repository Resolution (`resolution`)

Step 2 (`workers = 2` in TOML) is a strict four-stage funnel that starts with pure deterministic parsing, layers bounded model assistance only where heuristic grouping or metadata extraction helps, and subjects every model proposal to deterministic cryptographic and literal verification before allowing it to influence the SBOM.

### 2.1 `resolution.detect_dependencies` — Non-Executing Static Native Discovery

[`detect`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L559) scans authenticated target and workspace metadata without ever executing target code. It inspects compile/link command tokens (`command_token_limit = 4,096`), ELF `SONAME`/`DT_NEEDED` entries, vendored directories, CMake scripts, `.pc` files, license/package docs, and C/C++ headers (bounded at `10,000` candidates, `64 MiB` total source bytes, `1 MiB`/file, `50,000` evidence rows, `32`/candidate).

Crucially, its header scanner is **comment- and line-continuation-aware**: commented-out examples and multi-line macro continuations are excluded as release evidence, and spliced version macros remain unsupported rather than guessed. Every evidence row stores the original file's SHA-256 and physical line/byte offsets (`start_byte`..`end_byte`, `start_line`..`end_line`) — never masked text. Competing version claims are preserved intact rather than arbitrarily collapsed. The result is serialized to `native-discovery.json` (failing closed if it exceeds `32 MiB`) under operation span `native-sbom.discovery`.

> **Task 2.1 Contract & Custody Box**
> - **Mode**: `deterministic-python` · **Deps**: `1.1` · **Outputs**: `NATIVE_DISCOVERY` (`native-discovery.json`)
> - **Proves**: Exact byte-span provenance for every deterministically observed native library hint.
> - **Refuses to claim**: Uncorroborated or conflicting versions are never promoted to authoritative release versions.

### 2.2 `resolution.curate_components` — Bounded Model-Assisted Family Curation

Raw static discovery often emits fragmented hints for multi-library SDKs (e.g., separate header, CMake, and linker signals for one vendored library). [`curate_components`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1025) sends batches of up to `10` candidates (`96 KiB` max payload, `256` max calls, `group_limit = 2,048`) to `claude-haiku-5-5` (`reasoning = medium`, `32k` input / `16k` output tokens, `120s` timeout, `1` retry) under hash-pinned guidance: role `native_sbom_investigator`, persona `native_dependency_analyst`, task `native_component_curation`, skill `native-sbom-investigation`.

The model may group related headers/libraries within a single SDK family, but **it is forbidden from merging distinct vendored copies** living at separate paths. Every evidence reference is validated against catalog `sha256` and `upstream` records (accepting exact-byte `backing` filled by discovery when the catalog recorded a workspace file with `backing: null`). Rejected proposals or disabled inference simply leave deterministic discovery intact and record named gaps.

> **Task 2.2 Contract & Custody Box**
> - **Mode**: `bounded-llm-inference` + deterministic validator · **Deps**: `1.1`, `2.1`
> - **Outputs**: `NATIVE_COMPONENT_CURATION`, `NATIVE_INFERENCE_METRICS`, auxiliary prompt/response receipts
> - **Proves**: Only schema-valid, hash-matched curation groups enter downstream investigation.

### 2.3 `resolution.investigate_components` — Root-Scoped Metadata Investigation

[`investigate_components`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1027) opens bounded metadata files inside each curated component root (`files_per_root = 128`, `bytes_per_file = 256 KiB`, `source_bytes_limit = 8 MiB`), authenticates every byte against catalog hashes, and invokes `claude-haiku-5-5` with task prompt `native_metadata_investigation` to propose structured `version`, `purl`, `supplier`, `download_location`, `license`, and `upstream` claims.

Model claims never bypass deterministic ground truth: each proposed value must pass literal verification and comment/continuation-aware byte-offset citation checks against retained source bytes before promoting into the effective `native_discovery` document (`out/native_discovery_investigated/`). Unread files, conflicting claims, and unverified proposals are retained transparently as gaps.

> **Task 2.3 Contract & Custody Box**
> - **Mode**: `bounded-llm-inference` + literal byte-span gate · **Deps**: `1.1`, `2.2`
> - **Outputs**: `NATIVE_METADATA_INVESTIGATION`, updated `native_discovery`, updated `NATIVE_INFERENCE_METRICS`
> - **Proves**: Every promoted native version/metadata attribute traces back to verified target bytes.

### 2.4 `resolution.infer_repositories` — Unified Normalization, Exposure & Repo Resolution

[`infer_repositories`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L594) merges declared dependencies, Syft scanner packages, and the newly investigated native candidates into one normalized dependency table (`dependency_limit = 100,000`). Each dependency receives a deterministic `maximal_exposure` along the ordered lattice `DEV < DEBUG < QA < PREPROD < PROD`; conflicting evidence is retained, and unrecognized scopes conservatively default to `PROD` (explicitly marked as a conservative default, never observed deployment).

For **unresolved native candidates only**, the task invokes bounded repository inference (`claude-haiku-5-5`, role `native_dependency_resolver`, persona `dependency_repository_investigator`, task `native_repository_resolution`, skill `native-dependency-resolution`, `32 KiB`/candidate) restricted to allowlisted public hosts (`github.com`, `gitlab.com`). Requests and failures are memoized behind `ResolutionBudget(inference_failure_limit = 8)`: hitting 8 failures stops further model calls with `model_failure_bound` without dropping any dependency. Every model-inferred repository is flagged **inexact**; unsupported hosts and abstentions produce `unsupported_host` or `unresolved_repository` gaps.

> **Task 2.4 Contract & Custody Box**
> - **Mode**: `deterministic-python` + `bounded-llm-inference` · **Deps**: `1.1`, `2.3`
> - **Outputs**: Normalized `dependencies` list with `maximal_exposure` & canonical/inexact repo bindings
> - **Refuses to claim**: Default `PROD` exposure is not observed deployment; inferred repositories are inexact.

---

## Phases 3 & 4 — Canonical Deduplication & OpenSSF Scorecard Context (`repositories` → `scorecards`)

### 3.1 `repositories.deduplicate` & 4.1 `scorecards.fetch`

Multiple packages (for example, dozens of sub-crates or monorepo libraries) often originate from one upstream Git repository. [`repositories.deduplicate`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L623) (`workers = 1`) groups resolved dependencies by canonical public host/owner/name up to `repository_limit = 100,000` (emitting `repository_bound` gaps without dropping dependencies if exceeded).

[`scorecards.fetch`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L631) (`workers = 4`) then queries `https://api.securityscorecards.dev` once per unique repository through a strict allowlist with redirects disabled (`max_requests = 10,000`, `1 MiB` response cap, `30s` timeout, `2` retries, 7-day cache configuration). Successful raw payloads are stored atomically as `out/scorecard_responses/<repository_id>.json` and fanned out to every grouped `dependency_id`. Errors (`scorecard_not_found`, `scorecard_rate_limit`, `scorecard_request_failure`, `scorecard_malformed_response`, `bounds`, `unsupported_host`) retain raw bounded `.error.json` bytes plus HTTP status and request URL.

> **Tasks 3.1 & 4.1 Contract & Custody Box**
> - **Modes**: `deterministic-python` (`3.1`), `bounded-https-client` (`4.1`) · **Outputs**: `SCORECARD_RESPONSES`
> - **Refuses to claim**: Scorecard scores are supply-chain posture signals (`context_only = true`, `security_finding = false`), never vulnerability findings.

---

## Phase 5 — SBOM Publication, Offline Native Advisories & Indexed Retrieval (`publication`)

Step 5 produces the job's three major analytical artifacts. Internally, `5.1 publish_sbom` forks immediately after `2.3 investigate_components`, while `5.2 native_advisory_lookup` forks after `2.4 infer_repositories`; all three streams converge at `5.3 publish_context`.

### 5.1 `publication.publish_sbom` — Offline SPDX 2.3 Assembly & Schema Gate

[`publish_sbom`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1033) converts the source Syft JSON inside the pinned, network-isolated container `tool-syft:1.52.0` (`syft convert /inputs/syft.json --output spdx-json=/scratch/baseline.spdx.json`, `120s` timeout), verifying the container receipt, source identity, and exact bytes. Any integrity or tamper exception halts the job immediately.

Next, `sbom.py::build_spdx` deterministically merges corroborated native components and `unity.py::enrich_unity_spdx` appends Unity packages within configured bounds (`16 MiB` input, `100,000` elements, `32 MiB` output). The combined document is validated against the repository's **SHA-256-pinned official SPDX 2.3 JSON Schema** (`239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b`). Only schema-valid documents are published as `out/native_spdx/enriched.spdx.json`; if validation fails, no SPDX document is published, while `NATIVE_SBOM_PROVENANCE` and `NATIVE_SBOM_METRICS` remain on disk recording `FAILED` SBOM status alongside event `NATIVE_SBOM_RESULT`.

> **Task 5.1 Contract & Custody Box**
> - **Mode**: `offline-container` (`tool-syft:1.52.0`) + `deterministic-python` · **Deps**: `1.1`, `2.2`, `2.3`
> - **Outputs**: `NATIVE_SPDX`, `NATIVE_SBOM_PROVENANCE`, `NATIVE_SBOM_METRICS`, `baseline.spdx.json`
> - **Proves**: Published `enriched.spdx.json` conforms strictly to official SPDX 2.3 with full conversion receipts.

### 5.2 `publication.native_advisory_lookup` — Offline, Model-Free NVD CPE Lookup

[`native_advisory_lookup`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L677) evaluates every corroborated native release (`pkg:generic/<name>@<version>` and versioned purl-less native rows, up to `4,096` components) offline against the verified immutable `cve-bin-tool` NVD SQLite database (`data/feeds/cve-bin-tool/`). It checks NVD CPE version ranges across **every vendor** of each product name (`512` rows/component, `20,000` total matches), labeling each match `match_basis: cpe-range` and `confidence: canonical | alternate_vendor`.

Matches are written to `native-advisory-lookup.json` and indexed as `TOOL_OBSERVATION` (`finding`) plus `scan_summary` entities linked via `DERIVED_FROM` inside the `native-advisory-<fp>.sqlite` `observations` shard. If disabled via `tools.enable_native_advisory_lookup`, the task emits `TOOL_CONFIGURED_DISABLED` and returns `NOT_APPLICABLE`.

> **Task 5.2 Contract & Custody Box**
> - **Mode**: `offline-feed-lookup` (model-free) · **Deps**: `1.1`, `2.4`
> - **Outputs**: `NATIVE_ADVISORY_LOOKUP`, `NATIVE_ADVISORY_OBSERVATIONS` (`observations` shard)
> - **Refuses to claim**: CPE range matches are unverified leads; disabled tools, unverifiable DBs, and version-less native components are named gaps, never silence.

### 5.3 `publication.publish_context` — SCA Reachability & Immutable Inventory Indexing

[`publish_context`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L804) is the job's fan-in synchronization barrier across all 9 prior tasks. First, it runs `evaluate_sca_reachability` (`osv_version_matching = "index"`, `200,000` files, `512 KiB`/file, `32` call sites/advisory, `5,000` advisories, `500` OSV candidates/package), joining verified OSV decisions, scanner advisories, and native advisory leads to static Python-AST import/symbol/FFI source-use evidence in `sca-reachability.json` (emitting `SCA_REACHABILITY_COMPLETED`). Declared constraints and uncorroborated versions are never promoted to installed versions.

Second, it deduplicates every accumulated gap and builds the content-addressed, immutable `dependency-intelligence` SQLite `inventory` shard (`DEPENDENCY_CONTEXT`) linking `DEPENDENCY_PACKAGE`, native `TOOL_OBSERVATION`/`SOURCE_SPAN`/`EVIDENCE_ARTIFACT`, Scorecard `REVIEW_SIGNAL`, and SCA reachability `REVIEW_SIGNAL` entities. Finally, it writes and immediately re-verifies (`load_verified_manifest`) the combined index manifest binding both shards.

> **Task 5.3 Contract & Custody Box**
> - **Mode**: `deterministic-python` + `offline-feed-lookup` (OSV) · **Deps**: **All 9 prior tasks**
> - **Outputs**: `SCA_REACHABILITY`, `DEPENDENCY_CONTEXT` (`inventory` shard), verified index manifest
> - **Refuses to claim**: Static import/symbol/FFI reachability is review context, never a runtime exploitability proof.

---

## Phase 6 — Final Handoff & Cryptographic Seal (`acceptance`)

### 6.1 `acceptance.publish_handoff`

[`publish_handoff`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L981) writes `dependency-intelligence-handoff.json` (`appsec-review/dependency-intelligence-handoff/1`), cryptographically binding all upstream handoff SHAs, resolved dependencies, canonical repositories, Scorecards, raw and investigated native discovery, curation/metadata traces, Unity inventory, SBOM status/artifacts, native advisory lookup, SCA reachability, and telemetry.

The runtime then streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, writes the `<16 KB` `status.json` (`SUCCEEDED` or `COMPLETED_WITH_GAPS`), `fsync`s all outputs, seals `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flips `jobs/job_dependency_intelligence/default/current -> attempt_<NNNN>`. Consumers (`job_threat_model_generation`, `job_security_tagging`, `job_owasp_control_assessment`, `job_review_prioritization`, `job_openvex_export`, and MCP workers in `job_inference_security_review`) read exclusively through sealed `current/out/` pointers and must inspect `sbom.status` independently of overall job status.

---

## Audit Verification & Evidence Custody Summary

| Audit Question | Authoritative Artifact / Check |
| --- | --- |
| Did every upstream input match the target snapshot? | `upstream_handoffs` SHA map in `dependency-intelligence-handoff.json` + `source_fingerprint` check in `1.1` |
| Which native versions came from source bytes vs. unverified claims? | `native-discovery.json` (`start_byte`..`end_byte`, `sha256`) + `native-metadata-investigation` validation receipts |
| Is the published SBOM strictly valid SPDX 2.3? | `out/native_spdx/enriched.spdx.json` validated against pinned SHA-256 `239208b7...43490b89b` + `out/native_sbom_provenance/` |
| Were any gaps or disabled feeds hidden? | `gaps.jsonl` (`appsec-review/producer-gap/1`), `status.json`, `native-advisory-lookup.json` (`coverage_disposition`), `sca-reachability.json` |
| How are outputs queried safely by model workers? | `dependency_context` (`find`, `search`, `query_precomputed`) and `native_advisory_observations` (`query_observations`); all 12 artifact-only datasets expose sanitized metadata only |
| Where are the declared verification suites? | 16 unit files under `tests/unit/job_dependency_intelligence/` + 2 integration files (`test_native_sbom_job.py`, `test_dependency_job_acceptance.py`) |
