---
title: "dependency_intelligence — Operational Runbook & Triage Playbook"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# `job_dependency_intelligence` — Operational Runbook & Triage Playbook

> **Sample 02 (Operational Runbook & Triage Playbook)** — Action-oriented operator guide structured for live review walks, pre-flight admission checks, step-by-step verification, and fast gap/failure triage.

---

## At-a-Glance Health & Invariants

| Status Signal | Healthy Expectation | Warning / Degraded | Hard Stop (Fail-Closed) |
| --- | --- | --- | --- |
| **Job Status** (`status.json`) | `SUCCEEDED` | `COMPLETED_WITH_GAPS` (inspect `gaps.jsonl`) | `FAILED` (rerun whole job; never salvage `attempt_*`) |
| **SBOM Status** (`sbom.status`) | `SUCCEEDED` + `enriched.spdx.json` present | `COMPLETED_WITH_GAPS` (partial/native-only) | `FAILED` (no SPDX published; provenance retained) |
| **Security Findings** | Always `[]` (`0`) | Any non-empty list is a contract violation | — |
| **Downstream Impact** | Unblocks 6 consumers (Threat Model, Tagging, OWASP, Prioritization, OpenVEX, Inference Review) | Gaps propagate as named coverage loss | Downstream jobs must be invalidated on rerun |

> **Operator Non-Claims Reminder**: Never escalate an OpenSSF Scorecard score, a `maximal_exposure = PROD` default, an NVD CPE match (`cpe-range`), or a static SCA reachability classification as a confirmed vulnerability. Every output of this job is **review context or a lead** until verified downstream.

---

## Pre-Flight Admission Checklist

Before running or restarting `job_dependency_intelligence`, verify these 5 prerequisites:

- [ ] **Upstream `current/out/` sealed**: `job_target_catalog` (7 req), `job_language_build` (3 req), `job_artifact_indexing` (2 req), `job_evidence_collection` (2 req) all show accepted `current -> attempt_<NNNN>` symlinks with identical `source_fingerprint`.
- [ ] **Optional `job_cpp_compiled_analysis`**: Declared as Dagster predecessor; `inputs.load_accepted` pins its handoff SHA if present (does not read its 8 payload datasets).
- [ ] **Offline container image ready**: `tool-syft:1.52.0` is available locally and passes signature check if `[signing]` is `required`.
- [ ] **Offline feeds verified**: `data/feeds/cve-bin-tool/` (NVD SQLite snapshot + manifest/build record) and verified OSV snapshot exist if native advisory lookup & SCA reachability are expected without gaps.
- [ ] **Network & Model auth**: `claude-cli` (`claude-haiku-5-5`) available for Tasks `2.2`–`2.4`, and egress allowed to `https://api.securityscorecards.dev` for Task `4.1` (otherwise expect named inference/Scorecard gaps).

---

## Stage-by-Stage Execution Checklist (6 Steps · 11 Tasks)

### Stage 1: `inputs` — Upstream Intake (`workers = 1`)

#### `[DET]` Task `inputs.load_accepted` · [`job.py#L521`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L521)
- **Depends on**: *(Entry task)*
- **What it does**: Authenticates upstream handoffs, verifies `source_fingerprint` agreement with `job_language_build`, builds bounded native file/invocation/artifact sets (`max_source_files=200000`, `metadata_file_limit=100000`, `native_root_limit=50000`), keeps source Syft JSON reference, and writes `unity-inventory.json`.
- **Verify**:
  - [ ] `out/dependency_auxiliary_io/` contains native source inventory + `unity-inventory.json`.
  - [ ] `upstream_handoffs` pins SHA-256 for all 4 active upstream jobs (+ optional `job_cpp_compiled_analysis`).
- **When it degrades / fails**:
  - *Degrades*: Missing source Syft JSON or unmerged artifact Syft inventory (`artifact_inventory_not_merged`) → named gap.
  - *Fails closed*: `source_fingerprint` mismatch (`ValueError`) or missing required upstream artifact.

---

### Stage 2: `resolution` — Native Discovery, Curation, Investigation & Repo Inference (`workers = 2`)

#### `[DET]` Task `resolution.detect_dependencies` · [`job.py#L559`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L559)
- **Depends on**: `inputs.load_accepted`
- **What it does**: Non-executing static inspection of compile/link tokens (`command_token_limit=4096`), ELF `SONAME`/`DT_NEEDED`, vendored dirs, comment/continuation-aware C/C++ headers, `.pc`, CMake, and license docs (`native_candidate_limit=10000`, `native_source_bytes_limit=64 MiB`). Writes `native-discovery.json` and runs initial normalization (`dependency_limit=100000`).
- **Verify**:
  - [ ] `out/native_discovery/native-discovery.json` exists and is ≤ `32 MiB` (`sbom_output_bytes`).
  - [ ] Operation span `native-sbom.discovery` recorded.
- **When it degrades / fails**:
  - *Degrades*: Byte/candidate/evidence cap reached (`native_evidence_limit=50000`, `32/candidate`), competing version claims preserved without guessing.
  - *Fails closed*: `native-discovery.json` exceeds `32 MiB`.

#### `[LLM]` Task `resolution.curate_components` · [`job.py#L1025`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1025)
- **Depends on**: `inputs.load_accepted`, `resolution.detect_dependencies`
- **Guidance**: `claude-haiku-5-5` (`medium`, 32k/16k tok, `120s`, 1 retry) · role `native_sbom_investigator` · persona `native_dependency_analyst` · task `native_component_curation` · skill `native-sbom-investigation`.
- **What it does**: Batches candidates (`batch_candidates=10`, `max_payload_bytes=96 KiB`, `max_calls=256`) to group SDK/library families without merging separate vendored copies; validates every proposal against catalog `sha256` and exact-byte backing.
- **Verify**:
  - [ ] `out/native_component_curation/` and `out/native_inference_metrics/` published.
  - [ ] Output token counts stay well under `16000` (note: medium reasoning thinking tokens count in `output_tokens`).
- **When it degrades**: Disabled inference, rejected proposals, or call-budget exhaustion retain deterministic discovery and record named gaps.

#### `[LLM]` Task `resolution.investigate_components` · [`job.py#L1027`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1027)
- **Depends on**: `inputs.load_accepted`, `resolution.curate_components`
- **Guidance**: `claude-haiku-5-5` (`medium`) · role `native_sbom_investigator` · persona `native_dependency_analyst` · task `native_metadata_investigation` · skill `native-sbom-investigation`.
- **What it does**: Reads bounded root-scoped metadata (`files_per_root=128`, `bytes_per_file=256 KiB`, `source_bytes_limit=8 MiB`) to propose version/PURL/supplier/download/license/upstream metadata; deterministic literal + byte-offset citation checks gate promotion into effective `native_discovery`.
- **Verify**:
  - [ ] `out/native_metadata_investigation/` and `out/native_discovery_investigated/` written.
  - [ ] Prompt/response traces and usage receipts retained under `out/dependency_auxiliary_io/`.
- **When it degrades**: Uncorroborated claims are rejected (never reach SPDX `versionInfo`); unread files and conflicts become named gaps.

#### `[DET+LLM]` Task `resolution.infer_repositories` · [`job.py#L594`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L594)
- **Depends on**: `inputs.load_accepted`, `resolution.investigate_components`
- **Guidance**: `claude-haiku-5-5` (`medium`) · role `native_dependency_resolver` · persona `dependency_repository_investigator` · task `native_repository_resolution` · skill `native-dependency-resolution`.
- **What it does**: Re-normalizes all dependencies (`dependency_limit=100000`), assigns deterministic `maximal_exposure` (`DEV < DEBUG < QA < PREPROD < PROD`, default `PROD`), and resolves unresolved native repos against `["github.com", "gitlab.com"]` using memoized `ResolutionBudget(inference_failure_limit=8)` and `inference_candidate_bytes=32 KiB`. Accepted model repos are tagged **inexact**.
- **Verify**:
  - [ ] Resolved repos match allowlisted hosts (`github.com`, `gitlab.com`).
  - [ ] Check count of `unresolved_repository`, `unsupported_host`, and `model_failure_bound` gaps.
- **When it degrades**: After 8 distinct failures, `model_failure_bound` halts remaining repo inference calls without dropping dependencies.

---

### Stage 3: `repositories` — Deduplication (`workers = 1`)

#### `[DET]` Task `repositories.deduplicate` · [`job.py#L623`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L623)
- **Depends on**: `resolution.infer_repositories`
- **What it does**: Deduplicates resolved canonical repositories up to `repository_limit=100000` so shared repos trigger only one Scorecard fetch.
- **Verify**: `repository_count <= dependency_count` and `<= 100000`.
- **When it degrades**: Excess unique repos emit `repository_bound` gaps per affected dependency without dropping them from inventory.

---

### Stage 4: `scorecards` — OpenSSF Scorecard Fetch (`workers = 4`)

#### `[HTTPS]` Task `scorecards.fetch` · [`job.py#L631`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L631)
- **Depends on**: `repositories.deduplicate`
- **Boundary**: `https://api.securityscorecards.dev` only (`allowed_hosts`), no redirects, `max_requests=10000`, `max_response_bytes=1 MiB`, `timeout_seconds=30`, `retries=2`.
- **What it does**: Fetches Scorecard JSON once per canonical repo, persists `<repo_id>.json` (or `<repo_id>.error.json` on failure), and fans records out to grouped `dependency_id`s.
- **Verify**:
  - [ ] `out/scorecard_responses/` contains raw JSON and bounded error payloads.
  - [ ] Check `request_count`, `repository_count`, and `scorecard_rate_limit` / `scorecard_not_found` counts.
- **When it degrades**: Non-200/parse/timeout/rate-limit errors produce scoped `scorecard_*` gaps and preserve raw error bytes.

---

### Stage 5: `publication` — SBOM, Native Advisories & Retrieval Shards (`workers = 1`)

> **Parallel Branch Note**: `5.1 publish_sbom` starts right after `2.3 investigate_components`; `5.2 native_advisory_lookup` starts right after `2.4 infer_repositories`; `5.3 publish_context` waits for **all 9 prior tasks**.

#### `[CONTAINER]` Task `publication.publish_sbom` · [`job.py#L1033`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1033)
- **Depends on**: `inputs.load_accepted`, `resolution.curate_components`, `resolution.investigate_components`
- **Tool**: Offline pinned `tool-syft:1.52.0` (`--network none`, `timeout=120s`, `sbom_input_bytes=16 MiB`, `sbom_element_limit=100000`, `sbom_output_bytes=32 MiB`) + SHA-256-pinned `spdx-2.3.schema.json`.
- **What it does**: Runs `syft convert /inputs/syft.json --output spdx-json=/scratch/baseline.spdx.json`, merges native candidates (`sbom.py::build_spdx`) + Unity metadata (`unity.py::enrich_unity_spdx`), validates against SPDX 2.3 schema, and emits `NATIVE_SBOM_RESULT`.
- **Verify**:
  - [ ] `out/native_spdx/enriched.spdx.json` present and valid SPDX 2.3.
  - [ ] `out/native_sbom_provenance/` and `out/native_sbom_metrics/` published; converter receipt retained in `out/dependency_auxiliary_io/`.
- **When it degrades / fails**:
  - *Degrades*: Missing source Syft JSON → partial native/Unity SPDX (`COMPLETED_WITH_GAPS`).
  - *SBOM Fails*: Schema validation failure omits `enriched.spdx.json` but retains provenance & metrics with failed SBOM status.
  - *Fails closed*: Converter integrity/tamper error aborts the job.

#### `[FEED]` Task `publication.native_advisory_lookup` · [`job.py#L677`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L677)
- **Depends on**: `inputs.load_accepted`, `resolution.infer_repositories`
- **Feed**: Verified immutable `cve-bin-tool` NVD SQLite database (`data/feeds/cve-bin-tool/`), offline & model-free.
- **What it does**: Evaluates corroborated native releases (`component_limit=4096`, `rows_per_component=512`, `match_limit=20000`) across all CPE vendors, writing `native-advisory-lookup.json` and indexing `finding`/`scan_summary` entities into `native-advisory-<fp>.sqlite` (`observations` shard).
- **Verify**:
  - [ ] `out/native_advisory_lookup/native-advisory-lookup.json` shows `coverage_disposition` (`complete` / `partial` / `unavailable` / `CONFIGURED_DISABLED`).
  - [ ] `out/native_advisory_observations/native-advisory-*.sqlite` exists.
- **When it degrades**: Disabled tool returns `NOT_APPLICABLE` (`TOOL_CONFIGURED_DISABLED`); unverifiable snapshot or exceeded bounds return `COMPLETED_WITH_GAPS` with partial shard coverage.

#### `[DET+FEED]` Task `publication.publish_context` · [`job.py#L804`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L804)
- **Depends on**: **All 9 prior tasks** (fan-in barrier)
- **Feed**: Verified OSV snapshot (`osv_version_matching="index"`, `reachability_enabled=true`, `max_source_files=200000`, `max_bytes_per_file=512 KiB`, `max_call_sites_per_advisory=32`, `max_advisories=5000`, `max_osv_candidates_per_package=500`).
- **What it does**: Runs static Python-AST/FFI + OSV reachability (`sca-reachability.json`, event `SCA_REACHABILITY_COMPLETED`), deduplicates all gaps, builds immutable `dependency-intelligence` SQLite `inventory` shard (`<fp>.sqlite`), and writes/verifies `dependency-intelligence-<attempt>.json` manifest.
- **Verify**:
  - [ ] `out/sca_reachability/sca-reachability.json` and `out/dependency_context/<fp>.sqlite` exist.
  - [ ] Manifest in `out/dependency_auxiliary_io/dependency-intelligence-<attempt>.json` passed `load_verified_manifest`.
- **When it degrades / fails**:
  - *Degrades*: Missing OSV snapshot or file/advisory cap emits `sca_reachability_gap`.
  - *Fails closed*: Manifest or SQLite verification error aborts publication.

---

### Stage 6: `acceptance` — Handoff & Atomic Seal (`workers = 1`)

#### `[DET]` Task `acceptance.publish_handoff` · [`job.py#L981`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L981)
- **Depends on**: **All 10 prior tasks**
- **What it does**: Writes `dependency-intelligence-handoff.json` (`security_findings: []`), streams `gaps.jsonl`, writes `<16 KB` `status.json`, `fsync`s, seals `attempt_<NNNN>/` read-only (`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.
- **Verify**:
  - [ ] `jobs/job_dependency_intelligence/default/current` points to latest read-only `attempt_<NNNN>`.
  - [ ] Inspect both `status.json` **and** `handoff.sbom.status` independently.

---

## Symptom → Gap Code → Action Triage Matrix

| Observed Symptom | Gap Code / Error | Governing Task | Operator Root-Cause & Action |
| --- | --- | --- | --- |
| Job fails immediately in Step 1 | `ValueError: target differs...` | `1.1 load_accepted` | Upstream `job_language_build` ran against a different `source_fingerprint`. Re-align upstream accepted attempts before rerunning. |
| Large C++ monorepo truncates native discovery | `native_candidate_limit` / `native_source_bytes_limit` | `2.1 detect_dependencies` | Inspect `native-discovery.json` coverage block. Raise `native_candidate_limit` (`10000`) or `native_source_bytes_limit` (`64 MiB`) in run overlay if justified. |
| Curation/investigation LLM responses truncated | `max_output_tokens` hit | `2.2` / `2.3` | Remember Claude medium-reasoning thinking tokens count inside `max_output_tokens` (already raised to `16000` after run `2026-11-17-0003`); reduce `batch_candidates` (`10`) or raise `max_output_tokens`. |
| Repo inference stops early | `model_failure_bound` | `2.4 infer_repositories` | Hit `inference_failure_limit = 8`. Inspect `out/dependency_auxiliary_io/` inference traces for provider auth/timeout failures before raising limit. |
| Many packages missing Scorecard scores | `scorecard_rate_limit` / `scorecard_not_found` | `4.1 scorecards.fetch` | Check `<repo_id>.error.json` in `out/scorecard_responses/`. Rate limits are non-fatal; tune `scorecard.retries` / `timeout_seconds` or verify cache under `data/feeds/openssf-scorecard`. |
| `enriched.spdx.json` absent but handoff succeeded | `sbom.status = FAILED` | `5.1 publish_sbom` | Inspect `out/native_sbom_provenance/` and `out/native_sbom_metrics/` for SPDX 2.3 schema violation or `sbom_output_bytes` (`32 MiB`) / `sbom_element_limit` (`100000`) overflow. |
| Zero native CVE matches on C/C++ target | `unavailable` / `CONFIGURED_DISABLED` | `5.2 native_advisory_lookup` | Check `tools.enable_native_advisory_lookup` and verify `data/feeds/cve-bin-tool/` pointer, manifest, and file hashes. |
| Missing OSV/reachability classifications | `sca_reachability_gap` | `5.3 publish_context` | Check verified OSV snapshot availability, `reachability_enabled = true`, and `max_advisories = 5000` / `max_source_files = 200000` bounds. |

---

## Recovery & Verification Commands

- **Recovery rule**: Reruns are **job-atomic**. Preserve accepted upstream jobs (`job_target_catalog`, `job_language_build`, `job_artifact_indexing`, `job_evidence_collection`); rerun `job_dependency_intelligence` from scratch and invalidate downstream consumers.
- **Focused unit tests (run only when requested)**:
  ```bash
  pytest tests/unit/job_dependency_intelligence/ -n 8 --basetemp=test/tmp/dep-intel
  ```
- **Integration tests (manual / user-authorized only)**:
  ```bash
  pytest tests/integration/job_dependency_intelligence/test_native_sbom_job.py tests/integration/test_dependency_job_acceptance.py
  ```
