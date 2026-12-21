---
title: "dependency_intelligence — Compact Engineering Cheat Sheet"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_dependency_intelligence"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# `job_dependency_intelligence` — Compact Engineering Cheat Sheet

> **Sample 04 (Compact Engineering Quick-Reference)** — High-density, zero-fluff reference sheet for daily developers: ASCII execution topology, master 11-task matrix, collapsible per-step deep dives, and 1-page TOML / artifact / test lookup.

**TL;DR**: Reconciles declared + Syft + native C/C++/binary + Unity deps → SPDX 2.3 SBOM + OpenSSF Scorecard context + offline NVD CPE native leads + static OSV/Python-AST/FFI SCA reachability + immutable SQLite shards (`dependency-intelligence`, `native-advisory`). **`security_findings` is always `[]` (context & leads only).**

**Identity**: `job_dependency_intelligence` (`dependency_intelligence`) · Enabled: `true` · Dispatch: `review_graph` · Predecessors: `job_artifact_indexing`, `job_cpp_compiled_analysis` · TOML `workers=4` · Handoff: `appsec-review/dependency-intelligence-handoff/1` · Src: `src/appsec_review/jobs/job_dependency_intelligence/job.py`

---

## Execution Topology (Exact `UnitExecutor` DAG)

```text
[1.1 load_accepted]
  └─► [2.1 detect_dependencies]
        └─► [2.2 curate_components (LLM)]
              └─► [2.3 investigate_components (LLM + literal gate)]
                    ├──► [5.1 publish_sbom (tool-syft:1.52.0 + SPDX 2.3)] ────────┐
                    └──► [2.4 infer_repositories (DET + LLM, fail cap 8)]          │
                           ├──► [3.1 deduplicate] ─► [4.1 scorecards.fetch (HTTPS)]┼─► [5.3 publish_context] ─► [6.1 publish_handoff]
                           └──► [5.2 native_advisory_lookup (cve-bin-tool DB)] ────┘         (OSV + AST/FFI +        (handoff + seal
                                                                                              inventory SQLite)        chmod a-w + flip)
```

---

## Master 11-Task Matrix (Execution Order)

| # | Step.Task (`w`) | Mode | Deps | Tool / Feed / Guidance | Key Outputs | Key Bounds / Hard Stops |
| :-: | --- | :-: | --- | --- | --- | --- |
| **1.1** | `inputs.load_accepted` (`1`) · [`L521`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L521) | `DET` | — | Pure Python SHA-256 auth | `DEPENDENCY_AUXILIARY_IO` (`unity-inventory.json`) | `max_source_files=200k`, `metadata_file_limit=100k`, `native_root_limit=50k` · **FAIL**: fingerprint mismatch |
| **2.1** | `resolution.detect_dependencies` (`2`) · [`L559`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L559) | `DET` | `1.1` | Static lexical/ELF/CMake/`.pc` | `NATIVE_DISCOVERY` (`native-discovery.json`), span `native-sbom.discovery` | `native_candidate_limit=10k`, `64 MiB` src, `50k` evid (`32`/cand), `4096` tokens · **FAIL**: `>32 MiB` |
| **2.2** | `resolution.curate_components` (`2`) · [`L1025`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1025) | `LLM` | `1.1`, `2.1` | `claude-haiku-5-5` · `native_sbom_investigator` / `native_dependency_analyst` / `native_component_curation` / `native-sbom-investigation` | `NATIVE_COMPONENT_CURATION`, `NATIVE_INFERENCE_METRICS` | `batch=10`, `96 KiB`, `max_calls=256`, `group_limit=2048`, 32k/16k tok, `120s` |
| **2.3** | `resolution.investigate_components` (`2`) · [`L1027`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1027) | `LLM` | `1.1`, `2.2` | `claude-haiku-5-5` · task `native_metadata_investigation` (same role/persona/skill) + literal byte gate | `NATIVE_METADATA_INVESTIGATION`, updated `native_discovery` | `files_per_root=128`, `256 KiB`/file, `8 MiB` total · uncorroborated claims dropped |
| **2.4** | `resolution.infer_repositories` (`2`) · [`L594`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L594) | `DET+LLM` | `1.1`, `2.3` | `claude-haiku-5-5` · `native_dependency_resolver` / `dependency_repository_investigator` / `native_repository_resolution` / `native-dependency-resolution` | Normalized `dependencies` (`maximal_exposure` default `PROD`, inferred repos = inexact) | `dependency_limit=100k`, hosts `github.com`/`gitlab.com`, `inference_failure_limit=8`, `32 KiB`/cand |
| **3.1** | `repositories.deduplicate` (`1`) · [`L623`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L623) | `DET` | `2.4` | Pure Python | Canonical `repositories` groups | `repository_limit=100k` (`repository_bound` gap, deps kept) |
| **4.1** | `scorecards.fetch` (`4`) · [`L631`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L631) | `HTTPS` | `3.1` | `https://api.securityscorecards.dev` (allowlist, no redirects) | `SCORECARD_RESPONSES` (`<repo_id>.json` / `.error.json`) | `max_requests=10k`, `1 MiB`, `30s`, `2` retries, 7d cache config |
| **5.1** | `publication.publish_sbom` (`1`) · [`L1033`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L1033) | `CONT` | `1.1`, `2.2`, `2.3` | `tool-syft:1.52.0` (`--network none`) + SPDX 2.3 schema (`239208b7...43490b89b`) | `NATIVE_SPDX` (`enriched.spdx.json`), `NATIVE_SBOM_PROVENANCE`, `NATIVE_SBOM_METRICS`, `baseline.spdx.json`, event `NATIVE_SBOM_RESULT` | `16 MiB` in, `100k` elems, `32 MiB` out, `120s` · schema fail suppresses SPDX · **FAIL**: converter tamper |
| **5.2** | `publication.native_advisory_lookup` (`1`) · [`L677`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L677) | `FEED` | `1.1`, `2.4` | Offline `cve-bin-tool` NVD SQLite snapshot (model-free) | `NATIVE_ADVISORY_LOOKUP`, `NATIVE_ADVISORY_OBSERVATIONS` (`native-advisory-<fp>.sqlite`) | `components=4096`, `rows=512`, `matches=20k` · disabled → `NOT_APPLICABLE` |
| **5.3** | `publication.publish_context` (`1`) · [`L804`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L804) | `DET+FEED` | **All 9** | Verified OSV snapshot + Python-AST/FFI | `SCA_REACHABILITY` (`sca-reachability.json`), `DEPENDENCY_CONTEXT` (`<fp>.sqlite`), manifest, event `SCA_REACHABILITY_COMPLETED` | `osv="index"`, `200k` files, `512 KiB`/file, `32` sites/adv, `5000` advs, `500` OSV/pkg · **FAIL**: manifest error |
| **6.1** | `acceptance.publish_handoff` (`1`) · [`L981`](../../../../src/appsec_review/jobs/job_dependency_intelligence/job.py#L981) | `DET` | **All 10** | Runtime seal (`fsync`, `chmod a-w`, atomic flip) | `DEPENDENCY_HANDOFF`, `gaps.jsonl`, `<16 KB` `status.json` | `security_findings=[]`, inspect `sbom.status` independently |

---

## Collapsible Step Deep-Dives

<details>
<summary><strong>Step 1: inputs</strong> — 1 task (<code>inputs.load_accepted</code>) · 28 declared upstream inputs</summary>

- **Active upstream reads (20 datasets)**:
  - `job_target_catalog` (7 req): `target_artifact_inputs`, `catalog_documents`, `source_files`, `declaration_symbols`, `components`, `target_documents`, `build_units`.
  - `job_language_build` (3 req + 2 opt): `language_build_receipts`, `topology_refinement_inputs`, `build_actions`, opt `jvm_build_actions`, `build_workspaces`.
  - `job_artifact_indexing` (2 req + 2 opt): `artifact_index_summary`, `artifact_catalog`, opt `archive_members`, `artifact_relationships`.
  - `job_evidence_collection` (2 req + 2 opt): `static_tool_evidence`, `static_tool_observations`, opt `corroborated_sast_evidence`, `static_tool_io`.
- **Pin-only (8 datasets)**: `job_cpp_compiled_analysis` (`cpp_build_graph`, `cpp_plan_and_summary` req + 6 opt) — `load_accepted` optionally pins its handoff SHA without reading payloads.
- **Notes**: Preserves target vs. workspace domains; missing source Syft JSON or unmerged artifact Syft (`artifact_inventory_not_merged`) produces named gaps.

</details>

<details>
<summary><strong>Step 2: resolution</strong> — 4 sequential tasks (<code>detect → curate → investigate → infer_repositories</code>)</summary>

- **`2.1 detect_dependencies`**: Comment/continuation-aware lexical parser for headers; spliced macros remain unsupported; retains original SHA-256 + byte/line spans (never masked text); preserves competing version claims.
- **`2.2 curate_components`**: Groups SDK/library families without merging separate vendored copies; validates evidence by `sha256`/`upstream` (accepting discovery-filled exact-byte `backing` for workspace records with `backing: null`).
- **`2.3 investigate_components`**: Root-scoped metadata reads (`128` files/root, `256 KiB`/file, `8 MiB` cap); proposes `version`, `purl`, `supplier`, `download_location`, `license`, `upstream`; deterministic literal + byte-offset check gates promotion.
- **`2.4 infer_repositories`**: Re-normalizes all deps (`100k` cap); assigns `maximal_exposure` (`DEV < DEBUG < QA < PREPROD < PROD`, default `PROD`); runs memoized `ResolutionBudget(8)` LLM inference on unresolved native candidates only; accepted inferred repos marked **inexact**; emits `unsupported_host`, `unresolved_repository`, `model_failure_bound`.

</details>

<details>
<summary><strong>Steps 3 &amp; 4: repositories &amp; scorecards</strong> — <code>deduplicate → scorecards.fetch</code></summary>

- **`3.1 deduplicate`**: Canonicalizes public host/owner/name groups (`repository_limit=100k`); excess emits `repository_bound` without dropping deps.
- **`4.1 scorecards.fetch`**: Allowlist `api.securityscorecards.dev`, no redirects, raw `<repo_id>.json` and `<repo_id>.error.json` saved under `out/scorecard_responses/`; errors mapped to `scorecard_not_found`, `scorecard_rate_limit`, `scorecard_request_failure`, `scorecard_malformed_response`, `bounds`, `unsupported_host`. Context-only (`security_finding = false`).

</details>

<details>
<summary><strong>Steps 5 &amp; 6: publication &amp; acceptance</strong> — <code>publish_sbom</code> || <code>native_advisory_lookup</code> → <code>publish_context</code> → <code>publish_handoff</code></summary>

- **`5.1 publish_sbom`**: `syft convert /inputs/syft.json --output spdx-json=/scratch/baseline.spdx.json` inside offline `tool-syft:1.52.0` → `sbom.py::build_spdx` → `unity.py::enrich_unity_spdx` → SPDX 2.3 JSON Schema gate (`239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b`). Validation failure omits `enriched.spdx.json` while keeping provenance/metrics (`FAILED`).
- **`5.2 native_advisory_lookup`**: Offline model-free NVD CPE lookup (`pkg:generic/<name>@<version>` + versioned purl-less native rows) across all vendors; emits `finding` (`cpe-range`, `canonical | alternate_vendor`) + `scan_summary` into `native-advisory-<fp>.sqlite`.
- **`5.3 publish_context`**: OSV (`"index"`) + Python-AST/FFI static reachability (`sca-reachability.json`) + deduplicated gaps + `dependency-intelligence` inventory SQLite shard + `load_verified_manifest`.
- **`6.1 publish_handoff`**: Publishes `dependency-intelligence-handoff.json`, streams `gaps.jsonl`, writes `<16 KB` `status.json`, `fsync` + `chmod a-w` + atomic `current -> attempt_<NNNN>`.

</details>

---

## Published Datasets, Indexes & Downstream Consumers

| Dataset (14) | Schema / Shard | MCP Routes | Consumers |
| --- | --- | --- | --- |
| `dependency_context` | `retrieval-index/2` · **`inventory`** (`dependency-intelligence`) | `find`, `search`, `query_precomputed` | Threat Model, Tagging, OWASP, Prioritization, Inference Review |
| `native_advisory_observations` | `retrieval-index/2` · **`observations`** (`native-advisory`) | `query_observations`, `query_precomputed` | Tagging, OWASP, Inference Review |
| `native_spdx` | `SPDX-2.3` (`enriched.spdx.json`) | `coverage`, `query_dataset_inventory` | Threat Model, Tagging |
| `sca_reachability` | `appsec-review/sca-reachability/1` | `coverage`, `query_dataset_inventory` | Prioritization, OpenVEX |
| `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | `coverage`, `query_dataset_inventory` | Tagging, Prioritization, OpenVEX, Inference Review |
| `native_{discovery,component_curation,metadata_investigation,inference_metrics,sbom_provenance,sbom_metrics,advisory_lookup}`, `scorecard_responses`, `dependency_auxiliary_io` | Artifact-only JSON / auxiliary payloads (9 datasets) | `coverage`, `query_dataset_inventory` *(sanitized metadata only)* | Provenance, metrics, triage, audit |

---

## Quick Lookup: TOML Knobs & Test Commands

```toml
# appsec-review.toml -> [jobs.job_dependency_intelligence] (workers = 4)
# Intake & Caps:  max_source_files=200000  metadata_file_limit=100000  native_root_limit=50000  dependency_limit=100000  repository_limit=100000
# Native:         native_candidate_limit=10000  command_token_limit=4096  metadata_bytes_per_file=1MiB  native_source_bytes_limit=64MiB  native_evidence_limit=50000 (32/cand)
# Model (Haiku):  claude-cli / claude-haiku-5-5  reasoning="medium"  in=32000  out=16000  timeout=120s  retries=1  inference_failure_limit=8  candidate=32KiB
# Native Infer:   batch=10  payload=96KiB  max_calls=256  components=10000  groups=2048  files_per_root=128  bytes_per_file=256KiB  src=8MiB
# Scorecard:      api.securityscorecards.dev  max_requests=10000  resp=1MiB  timeout=30s  retries=2  cache_max_age=7d
# SBOM:           in=16MiB  elements=100000  out=32MiB  timeout=120s  hosts=["github.com","gitlab.com"]
# Native Adv:     component_limit=4096  rows_per_component=512  match_limit=20000
# Reachability:   osv_version_matching="index"  reachability_enabled=true  bytes/file=512KiB  call_sites=32  advisories=5000  osv_cands=500
```

- **Unit (16 files)**: `pytest tests/unit/job_dependency_intelligence/ -n 8 --basetemp=test/tmp/dep-intel` *(run only on explicit request)*
- **Integration (2 files)**: `pytest tests/integration/job_dependency_intelligence/test_native_sbom_job.py tests/integration/test_dependency_job_acceptance.py` *(manual only)*
