---
title: "job_evidence_collection — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_evidence_collection"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_evidence_collection — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_evidence_collection.md`](../../operations/job_evidence_collection.md) | **PDF Edition:** [`job_evidence_collection.pdf`](../pdf/job_evidence_collection.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_evidence_collection` (`evidence_collection`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `scanners and evidence collection` |
| **Execution Mode** | Container + Index + Deterministic |
| **Steps / Tasks** | 7 steps / 62 tasks (max workers: `8`) |
| **Accepted Inputs** | 10 artifacts (10 required, 0 optional) from 3 upstream producer(s) |
| **Published Datasets** | 4 datasets (1 indexed, 3 artifact-only) |
| **Downstream Consumers** | 23 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `observations` / `coverage`, `find`, `query_dataset_inventory`, `query_precomputed`, `search` |
| **Bound Tools** | Container: `tool-blint`, `tool-checkov`, `tool-cppcheck`, `tool-gitleaks`, `tool-gosec`, `tool-grype`, `tool-hadolint`, `tool-mobsfscan`, `tool-opengrep`, `tool-osv-scanner`, `tool-phpcs`, `tool-phpstan`, `tool-pmd`, `tool-psalm`, `tool-semgrep`, `tool-shellcheck`, `tool-spotbugs`, `tool-syft`, `tool-trivy`, `tool-zizmor` · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_target_analysis_plan` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Execute the accepted analysis plan's applicable static scanners and retain bounded, native-result
provenance for their observations. This job supplies source/configuration judgments, package
inventory, advisory matches and binary checks for later review. It does not adjudicate
vulnerabilities, install target dependencies, execute target tests or treat an unselected,
unsupported, disabled or failed scanner as evidence that the target is clean.

`settings.max_findings_per_scope` is the typed, run-frozen cap for cross-scanner SAST
corroboration (5000 by default). It accepts integers from 1 to 1000000; invalid values
are rejected instead of coerced or silently raised.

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
    UP1["job_target_analysis_plan<br/>2 artifacts (2 req / 0 opt)<br/>analysis_plan, analysis_plan_documents"]:::up
    UP2["job_review_intake<br/>1 artifacts (1 req / 0 opt)<br/>review_intake"]:::up
  end

  subgraph JOB["job_evidence_collection (7 steps · 62 tasks)"]
    ENGINE["job_evidence_collection<br/>Mode: Container + Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    TOOLS["Bound Tooling<br/>tool-blint, tool-checkov, tool-cppcheck, tool-gitleaks, tool-gosec, tool-grype +14"]:::iface
    ENGINE <--> TOOLS
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_cbmc_analysis<br/>1 artifact(s)"]:::down
    DN1["job_clang_static_analysis<br/>3 artifact(s)"]:::down
    DN2["job_codeql_analysis<br/>4 artifact(s)"]:::down
    DN3["job_cpg_analysis<br/>3 artifact(s)"]:::down
    DN4["job_cpp_compiled_analysis<br/>3 artifact(s)"]:::down
    DN5["job_cpp_symbol_index<br/>3 artifact(s)"]:::down
    DN6["job_dependency_intelligence<br/>4 artifact(s)"]:::down
    DN7["job_document_issue_analysis<br/>1 artifact(s)"]:::down
    DN8["job_dossier_publication<br/>1 artifact(s)"]:::down
    DN9["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN10["job_inference_security_review<br/>1 artifact(s)"]:::down
    DN11["job_lean_finding_verification<br/>1 artifact(s)"]:::down
    DN_MORE["+11 more downstream jobs"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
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

  STEP0["Step: binary_hardening<br/>3 tasks · CONTAINER, INDEX<br/>blint_scan, blint_normalize, blint_index"]:::CONTAINER
  STEP1["Step: configuration<br/>12 tasks · CONTAINER, INDEX<br/>checkov_scan, hadolint_scan, trivy_scan, zizmor_scan, +8 more"]:::CONTAINER
  STEP2["Step: secrets<br/>3 tasks · CONTAINER, INDEX<br/>gitleaks_scan, gitleaks_normalize, gitleaks_index"]:::CONTAINER
  STEP3["Step: software_inventory<br/>3 tasks · CONTAINER, INDEX<br/>syft_scan, syft_normalize, syft_index"]:::CONTAINER
  STEP4["Step: source_sast<br/>33 tasks · CONTAINER, DET, INDEX<br/>cppcheck_scan, gosec_scan, mobsfscan_scan, opengrep_scan, +29 more"]:::CONTAINER
  STEP5["Step: vulnerability_matching<br/>6 tasks · CONTAINER, DET, INDEX<br/>osv_scanner_scan, grype_scan, osv_scanner_normalize, grype_normalize, +2 more"]:::CONTAINER
  STEP6["Step: evidence_publication<br/>2 tasks · DET, SEAL<br/>assemble_manifest, publish_handoff"]:::DET
  STEP0 --> STEP6
  STEP1 --> STEP6
  STEP2 --> STEP6
  STEP3 --> STEP6
  STEP3 --> STEP5
  STEP4 --> STEP6
  STEP5 --> STEP6
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: evidence_publication"]:::step
  PS1["Step: source_sast"]:::step
  DS0["corroborated_sast_evidence<br/>appsec-review/corroborated-sast-evidence/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["static_tool_evidence<br/>appsec-review/static-tool-evidence/2<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["static_tool_io<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["static_tool_observations<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS0 --> DS3
  MCP2["MCP: find"]:::mcp
  DS3 --> MCP2
  MCP3["MCP: query_precomputed"]:::mcp
  DS3 --> MCP3
  MCP4["MCP: search"]:::mcp
  DS3 --> MCP4
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `binary_hardening` (3 tasks)

1. Select accepted catalog binary inputs for blint. This is not the post-build artifact-scanning
   lane and does not infer a binary from source-only availability.
2. Run blint, assemble its bounded report and retain supported native `findings.json` selectors.
   Missing report, assembly failure, byte limits and truncation prevent complete evidence. When the
   metadata report of one binary is over the size limit, only that binary loses its hardening
   properties: a gap names it and its size, and the results of the other binaries are kept.
3. Normalize reported checks and publish their scanner provenance, not a source-level or
   exploitability claim.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `binary_hardening.blint_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-blint` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W1 | `binary_hardening.blint_normalize` | **CONTAINER** | `1` / `application` | `binary_hardening.blint_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W2 | `binary_hardening.blint_index` | **INDEX** | `1` / `index` | `binary_hardening.blint_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |

### Step 2: `configuration` (12 tasks)

1. Route accepted Dockerfiles to Hadolint, supported configuration frameworks to Checkov,
   configuration inputs to Trivy and GitHub workflows to offline zizmor.
2. Stage only selected Trivy inputs and use embedded checks without update downloads. Retain
   embedded-rule and stderr limitations.
3. Parse native configuration diagnostics; accept valid Checkov `3.3.19` empty-summary outputs when
   supported inputs yield zero checks without parser/runtime errors, while preserving Checkov
   parsing errors and explicit unreported/unsupported-input decisions separately from successful checks.
4. Normalize/hash-bind locations and publish tool shards; no configuration content executes as
   workflow code.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `configuration.checkov_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-checkov` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `configuration.hadolint_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-hadolint` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `configuration.trivy_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-trivy` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `configuration.zizmor_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-zizmor` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W1 | `configuration.checkov_normalize` | **CONTAINER** | `1` / `application` | `configuration.checkov_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `configuration.hadolint_normalize` | **CONTAINER** | `1` / `application` | `configuration.hadolint_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `configuration.trivy_normalize` | **CONTAINER** | `1` / `application` | `configuration.trivy_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `configuration.zizmor_normalize` | **CONTAINER** | `1` / `application` | `configuration.zizmor_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W2 | `configuration.checkov_index` | **INDEX** | `1` / `index` | `configuration.checkov_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `configuration.hadolint_index` | **INDEX** | `1` / `index` | `configuration.hadolint_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `configuration.trivy_index` | **INDEX** | `1` / `index` | `configuration.trivy_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `configuration.zizmor_index` | **INDEX** | `1` / `index` | `configuration.zizmor_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |

### Step 3: `secrets` (3 tasks)

1. Select the accepted Gitleaks scope and require the supplied generic secret rules.
2. Run Gitleaks directory mode with redaction and JSON reporting; retain worktree-only coverage.
   Git history is not scanned by this adapter.
3. Normalize redacted secret observations with native selectors and catalog-bound locations.
   Missing rules, execution/report failures and envelope limits retain the reasons described above;
   never publish raw secret values as searchable context.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `secrets.gitleaks_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-gitleaks` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W1 | `secrets.gitleaks_normalize` | **CONTAINER** | `1` / `application` | `secrets.gitleaks_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W2 | `secrets.gitleaks_index` | **INDEX** | `1` / `index` | `secrets.gitleaks_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |

### Step 4: `software_inventory` (3 tasks)

1. Run Syft directory inventory over the selected target context. Directory coverage is distinct
   from built-artifact, archive or OCI inventory.
2. Retain the successful native Syft document and normalized package observations with inventory
   semantics. The raw scanner output is the explicit prerequisite of Grype's scan task.
3. Keep unavailable/malformed/over-bound inventory as a failed or partial producer result, not an
   empty authoritative package list.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `software_inventory.syft_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-syft` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W1 | `software_inventory.syft_normalize` | **CONTAINER** | `1` / `application` | `software_inventory.syft_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W2 | `software_inventory.syft_index` | **INDEX** | `1` / `index` | `software_inventory.syft_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |

### Step 5: `source_sast` (33 tasks)

1. Route accepted supported paths to each configured source adapter. Semgrep uses its security
   baseline plus review-signal, banned-function and SEI CERT rules; Opengrep omits the
   Semgrep-specific security baseline. Require supplied rule bundles and retain their identities.
2. Run gosec with offline-context limitations, MobSFScan on declared mobile source support,
   ShellCheck on shell inputs, and the PHP adapters under their own exit/report conventions.
   PHPCS uses the supplied standard rather than inferring a project standard; PHPStan does not
   install Composer dependencies, and Psalm may lack required configuration/stubs.
3. For Cppcheck, sanitize an accepted compile database down to cataloged units and harmless
   source-analysis arguments, or use its selected source mode. Missing/unreadable/empty usable
   compile metadata blocks that path; captured commands are not executed. The argv follows the
   typed scan profile
   `[jobs.job_evidence_collection.steps.source_sast.tasks.cppcheck_scan.settings]`
   ([T-5018](../../TODO.md), `src/appsec_review/config/cppcheck.py`): `enable` names the cppcheck
   check classes from the closed set `warning`, `style`, `performance`, `portability`,
   `information`, `unusedFunction`, `missingInclude`; `suppressions` lists message ids passed as
   `--suppress=<id>`; `extra_args` admits only `--check-level=`, `--std=`, `--platform=`,
   `--library=`, `--max-ctu-depth=`, `--max-configs=` and `--inconclusive`. An unknown class, a
   malformed id or any other flag is refused at load by key. The shipped profile enables `warning`
   only: `style`, `performance`, `portability` and `information` are readability checks
   (`unusedStructMember`, `variableScope`, `constVariablePointer`, ...) with no security signal.
   `--inline-suppr --xml --xml-version=2` and the report path are fixed after the profile, the
   resolved configuration under `runs/<run-id>/data/configuration/` freezes the profile, the
   checkpoint identity includes it, and the container-execution receipt (`execution.json`) records
   the effective `argv`. Widening is a recipe edit: runtime profiles and capacity overlays refuse
   the key. The review-side
   `[[jobs.job_inference_security_review.settings.lead_filters.stylistic]]` rule (T-167) is the
   second line of defence and still keeps a widened class out of the lead menus
   ([review scope](../../operations/inference-security-review.md#review-scope-source-dispositions-and-stylistic-observations)).
4. For PMD, use the security-focused rules and bounded supplied file list. For SpotBugs, require
   accepted catalog bytecode inputs rather than assuming Java source was compiled here.
5. Parse reports with native selectors; retain SEI CERT errors/unscanned inputs and exact skip
   decisions. Unsupported source languages remain coverage gaps at final assembly, not merely
   zero observations in the supported-language tools.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `source_sast.cppcheck_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-cppcheck` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.gosec_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-gosec` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.mobsfscan_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-mobsfscan` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.opengrep_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-opengrep` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.phpcs_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-phpcs` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.phpstan_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-phpstan` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.pmd_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-pmd` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.psalm_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-psalm` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.semgrep_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-semgrep` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.shellcheck_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-shellcheck` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W0 | `source_sast.spotbugs_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-spotbugs` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W1 | `source_sast.cppcheck_normalize` | **CONTAINER** | `1` / `application` | `source_sast.cppcheck_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.gosec_normalize` | **CONTAINER** | `1` / `application` | `source_sast.gosec_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.mobsfscan_normalize` | **DET** | `1` / `application` | `source_sast.mobsfscan_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.opengrep_normalize` | **DET** | `1` / `application` | `source_sast.opengrep_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.phpcs_normalize` | **DET** | `1` / `application` | `source_sast.phpcs_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.phpstan_normalize` | **DET** | `1` / `application` | `source_sast.phpstan_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.pmd_normalize` | **CONTAINER** | `1` / `application` | `source_sast.pmd_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.psalm_normalize` | **DET** | `1` / `application` | `source_sast.psalm_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.semgrep_normalize` | **CONTAINER** | `1` / `application` | `source_sast.semgrep_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.shellcheck_normalize` | **DET** | `1` / `application` | `source_sast.shellcheck_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W1 | `source_sast.spotbugs_normalize` | **CONTAINER** | `1` / `application` | `source_sast.spotbugs_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W2 | `source_sast.cppcheck_index` | **INDEX** | `1` / `index` | `source_sast.cppcheck_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.gosec_index` | **INDEX** | `1` / `index` | `source_sast.gosec_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.mobsfscan_index` | **INDEX** | `1` / `index` | `source_sast.mobsfscan_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.opengrep_index` | **INDEX** | `1` / `index` | `source_sast.opengrep_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.phpcs_index` | **INDEX** | `1` / `index` | `source_sast.phpcs_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.phpstan_index` | **INDEX** | `1` / `index` | `source_sast.phpstan_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.pmd_index` | **INDEX** | `1` / `index` | `source_sast.pmd_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.psalm_index` | **INDEX** | `1` / `index` | `source_sast.psalm_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.semgrep_index` | **INDEX** | `1` / `index` | `source_sast.semgrep_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.shellcheck_index` | **INDEX** | `1` / `index` | `source_sast.shellcheck_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W2 | `source_sast.spotbugs_index` | **INDEX** | `1` / `index` | `source_sast.spotbugs_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |

### Step 6: `vulnerability_matching` (6 tasks)

1. For OSV, verify the immutable snapshot and partition selected lockfiles by available ecosystem;
   missing ecosystem data remains a coverage reason. Group bounded invocations by project and
   ecosystem needs, mounting only required offline databases.
2. Retain successful siblings when one invocation fails; all failed invocations mean failure.
   Merge bounded outputs with their individual receipts. A documented no-packages result means
   scanned empty package input, not a vulnerability assessment of other files.
3. For Grype, honor configured disablement before reuse. Otherwise require a successful/partial
   Syft SBOM and verified compatible Grype database, then scan that SBOM rather than the target
   directory again.
4. Preserve reported advisory matches as scanner records with native selectors; do not turn
   package presence or an empty match list into an independently verified vulnerability verdict.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `vulnerability_matching.osv_scanner_scan` | **CONTAINER** | `1` / `scanner` | _none (entry)_ | `tool-osv-scanner` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W1 | `vulnerability_matching.grype_scan` | **CONTAINER** | `1` / `scanner` | `software_inventory.syft_scan` | `tool-grype` · [`job.py#L1860`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1860) |
| W1 | `vulnerability_matching.osv_scanner_normalize` | **CONTAINER** | `1` / `application` | `vulnerability_matching.osv_scanner_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W2 | `vulnerability_matching.grype_normalize` | **DET** | `1` / `application` | `vulnerability_matching.grype_scan` | In-process / undeclared (`T-147`) · [`job.py#L1882`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1882) |
| W2 | `vulnerability_matching.osv_scanner_index` | **INDEX** | `1` / `index` | `vulnerability_matching.osv_scanner_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |
| W3 | `vulnerability_matching.grype_index` | **INDEX** | `1` / `index` | `vulnerability_matching.grype_normalize` | In-process / undeclared (`T-147`) · [`job.py#L1884`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1884) |

### Step 7: `evidence_publication` (2 tasks)

1. Collect each tool SQLite shard and exact scan disposition, reuse status, record count, reasons
   and skipped-input accounting inside `jobs/job_evidence_collection/default/attempt_<NNNN>/out/`.
2. Independently compare catalog languages with declared source-analyzer support; publish bounded
   unsupported-path detail and full unsupported counts.
3. Write `handoff.json` and the combined index manifest (`out/static_tool_evidence/`) and
   `corroborated-sast-evidence.json` (`out/corroborated_sast_evidence/`), stream canonical
   `appsec-review/producer-gap/1`
   records to `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`) with
   tool dispositions, reasons and an empty security-findings list (item count is normalized records
   across tools, not confirmed findings), seal `attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W4 | `evidence_publication.assemble_manifest` | **DET** | `1` / `application` | `secrets.gitleaks_index`, `source_sast.semgrep_index`, `source_sast.opengrep_index`, `source_sast.gosec_index`, `source_sast.mobsfscan_index`, `source_sast.shellcheck_index`, `source_sast.phpcs_index`, `source_sast.phpstan_index`, `source_sast.psalm_index`, `source_sast.spotbugs_index`, `source_sast.cppcheck_index`, `source_sast.pmd_index`, `software_inventory.syft_index`, `vulnerability_matching.osv_scanner_index`, `vulnerability_matching.grype_index`, `configuration.hadolint_index`, `configuration.checkov_index`, `configuration.trivy_index`, `configuration.zizmor_index`, `binary_hardening.blint_index` | In-process / undeclared (`T-147`) · [`job.py#L1890`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1890) |
| W5 | `evidence_publication.publish_handoff` | **SEAL** | `1` / `application` | `evidence_publication.assemble_manifest` | In-process / undeclared (`T-147`) · [`job.py#L1892`](../../../src/appsec_review/jobs/job_evidence_collection/job.py#L1892) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `corroborated_sast_evidence` | `evidence_publication` | `appsec-review/corroborated-sast-evidence/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `static_tool_evidence` | `evidence_publication` | `appsec-review/static-tool-evidence/2` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `static_tool_io` | `source_sast` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `static_tool_observations` | `evidence_publication` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `find`, `query_precomputed`, `search` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `cppcheck_max_files_per_invocation` | `160` |
| `max_findings_per_scope` | `5000` |
| `osv_max_lockfiles_per_invocation` | `50` |
| `osv_memory` | `3g` |
| `tool_retries` | `1` |

### Epistemic Gaps & Fail Gates

Source reasons stream to `gaps.jsonl` as `appsec-review/producer-gap/1` (`producer_reported_gap`,
normally non-retryable) via [interchange](../../architecture/job-interchange.md), alongside control
outcomes for failed/blocked units. Default retryability is not advisory classification.

- Input absent/not applicable: absent catalog input or unselected planned scanner retains its
  reason. Declared unsupported-only inputs and documented tool-reported empty/unsupported inputs
  have skip decisions, not invented successful scans.
- Input/tooling prerequisites: unavailable supplied Semgrep/Opengrep/Gitleaks/SEI CERT/PMD rules,
  unreadable or unusable sanitized Cppcheck database, unavailable OSV/Grype snapshot or ecosystem,
  feed/tool incompatibility and absent successful Syft SBOM.
- Tooling failure: image resolution, timeout/OOM, wrong exit, missing or over-bound native report,
  report assembly and parser incompatibility; failed project invocations retain their own receipts.
- Coverage missing: disabled Grype or Swift, unsupported-language coverage, stdout/stderr/report
  truncation, absent native provenance, unresolved catalog location, normalized field/record/byte
  bounds, native parser diagnostics and unscanned accepted files.
- Adapter limits: worktree-only secrets, offline Go context, SEI CERT rule-pack limits
  ([T-008](../../TODO.md)), Cppcheck source rather than compiler semantics, PMD's security subset,
  PHP standard/dependency/config limits, directory-only Syft and embedded-only Trivy checks.

Changed accepted source hashes, evidence envelope schema/status or native-result references can
raise before publication. Execution-safety can stop a failed invocation before its fallback result.
Neither is an accepted gap document. The shard's simple complete/partial coverage mapping does not
replace its scan disposition, skip decisions or canonical outcomes. No reason is automatically on
a particular walk's user-approved expected list.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match consumed `job_target_catalog`, `job_target_analysis_plan`, and
   `job_third_party_data_sync` `current` attempt bindings, selected paths/hashes, supported-input
   decisions, mounted rule/feed identities and executed image receipts. Reconcile Grype's exact
   Syft input and OSV's project/ecosystem partition with consumed artifacts.
2. **B. Independent comparison:** Count native results per tool/invocation and compare accepted,
   skipped, diagnostic-only and bounded-away records. Resolve sampled native selectors and source
   spans independently; verify secret redaction, Syft package count, OSV project totals and the
   unsupported-language count from the catalog.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) outcomes, reconcile
   scanner dispositions and all native/envelope limits with receipts and raw reports, then compare
   causes and costs with the expected list. A partial sibling cannot disappear when another
   invocation succeeds.
4. **D. Baseline:** On authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with per-tool scope/image/feed identities, record counts and coverage. No scanner, model or live
   acceptance ran to write this page.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_evidence_collection/default/current` when its `<16 KB`
`status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256` (up to compatible `[operational.*]` tuning), `input_identity`, and upstream
`current` attempt bindings match ([jobs and runtime](../../architecture/jobs-and-runtime.md)).
Topological `--restart-from-job` unlinks `current` on `job_evidence_collection` and all transitive
descendants while keeping valid upstream `*/current` symlinks and historical `attempt_<NNNN>`
directories intact; any rerun executes all configured scanners and indexing inside a fresh
`jobs/job_evidence_collection/default/attempt_<NNNN>/` directory without salvaging per-tool or
per-unit checkpoints from prior attempts, seals `out/` read-only (`chmod a-w`), and atomically
flips `current -> attempt_<NNNN>`. Attempt-local scanner runs bind target/catalog/scope, image,
adapter/parser/normalizer/validator, mounted input/rule identities, OSV grouping/feed identities,
declared component releases and settings; SQLite index shards bind normalized evidence, snapshot
and mapping/normalizer identities and verify indexed file hashes without overwriting prior bytes.

See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[image pins](../../operations/image-pin-verification.md), [signing](../../operations/signing.md),
[python and retrieval](../../architecture/python-and-retrieval.md),
[job-local operational tuning](../../operations/job-tuning.md) and
[static-analysis](../../operations/static-analysis.md#tuning-and-whole-job-recovery-job_evidence_collection).
Generated task and language/applicability declarations remain incomplete under [T-147](../../TODO.md)
and [T-157](../../TODO.md); absence of those bindings is not proof of nonexecution.

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | `tests/integration/job_evidence_collection/test_evidence_collection_graph.py`<br>`tests/integration/test_signal_job_acceptance.py` |
| `live` | `tests/live/test_evidence_collection_multivuln.py` |
| `unit` | `tests/unit/job_evidence_collection/test_contract.py`<br>`tests/unit/job_evidence_collection/test_evidence.py`<br>`tests/unit/job_evidence_collection/test_adapters.py`<br>`tests/unit/job_evidence_collection/test_cppcheck_profile.py`<br>`tests/unit/job_evidence_collection/test_rulepacks_and_checkpoints.py`<br>`tests/unit/job_evidence_collection/test_job_graph.py`<br>`tests/unit/job_evidence_collection/test_taint_and_corroboration.py`<br>`tests/unit/job_evidence_collection/test_scanner_semantics.py`<br>`tests/unit/runtime/test_wave5_contracts.py`<br>`tests/unit/job_evidence_collection/test_checkov_empty_summary.py` |
