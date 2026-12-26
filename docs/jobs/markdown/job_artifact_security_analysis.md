---
title: "job_artifact_security_analysis — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_artifact_security_analysis"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# job_artifact_security_analysis — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `none` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_artifact_security_analysis.md`](../../operations/job_artifact_security_analysis.md) | **PDF Edition:** [`job_artifact_security_analysis.pdf`](../pdf/job_artifact_security_analysis.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_artifact_security_analysis` (`artifact_security_analysis`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `scanners and evidence collection` |
| **Execution Mode** | Container + Index + Deterministic |
| **Steps / Tasks** | 4 steps / 14 tasks (max workers: `8`) |
| **Accepted Inputs** | 10 artifacts (6 required, 4 optional) from 3 upstream producer(s) |
| **Published Datasets** | 4 datasets (1 indexed, 3 artifact-only) |
| **Downstream Consumers** | 13 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `observations` / `coverage`, `query_artifacts`, `query_dataset_inventory`, `query_precomputed` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_artifact_indexing` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

Inspect accepted produced and target-intake artifacts with bounded format readers and applicable
pinned scanners, retaining what each scan actually examined and reported. The job separates scan
summaries, package inventory and scanner finding records. None is an adjudicated security finding;
unknown delivery, unsupported formats, disabled scanners or empty results do not prove an artifact
is safe or deployed.

Missing scanner severity and subject identity remain null on retained finding records; they are
not replaced by high severity or a synthetic subject. `severity_missing_or_unrated` and
`subject_identity_missing` travel with the record and scan summary. Such metadata gaps keep the
scan explicitly partial; they do not discard a reported finding or turn it into a clean scan.

Native scanner documents must have the adapter's expected result containers and finding identifiers.
Malformed bytes, error-shaped JSON/XML and malformed records are named parse gaps, not completed
empty scans. Legitimate empty native reports remain valid. CVE-bin-tool findings use root-array
selectors (`/0`, `/1`, …) against the original retained bytes, never the normalized `records` wrapper.

The runner narrows catalog timeout and retained-stream limits to the configured job bounds without
widening catalog limits. Native file writes receive the parser byte limit through the executor's
existing file-size limit; report and diagnostic reads are bounded before materialization. Blint's
native report set is byte-bounded and shape-checked before assembly. Truncated parser inputs and
file-size-limit outcomes remain explicit coverage gaps. Input-mount placeholders under task
`target-inputs/` and `installer-records/` are protected `artifact_scanner_io`, not finding evidence.
Archive readers reject negative member sizes before reading or moving their cursor.

Imported Wasm resources participate in feature summaries without losing import provenance.
Universal Mach-O files are recognized by bounded architecture/slice validation rather than being
treated as JVM bytecode because of their shared magic. Builtin native/package tasks now emit
bounded, unrated header/text-pattern candidates, not vulnerability verdicts or invented severity.
See [builtin artifact risks and immutable scan reuse](../../operations/artifact-security-analysis.md#builtin-artifact-risk-candidates)
for inspection scope and explicit coverage limits. Results and diagnostic streams are immutable
per execution; checkpoints and indexes bind actual result content and coverage, so same-count
changed findings cannot reuse stale observations.
This includes invocation-unique native executor scratch and execution receipts, not only retained
diagnostic copies. Probe-limited JVM classes retain SpotBugs applicability with explicit partial
classification; oversized Wasm inputs publish an incomplete-input gap and no definitive negative
resource facts, even if the bounded prefix ends cleanly at a section boundary.

Local scanner stream capture now drains both pipes incrementally and retains only each configured
prefix plus one overflow byte, including under execution safety. Published bytes, hashes and
truncation flags preserve the exact retention contract. Native broker capture and file sinks retain
their separate bounds; native/live validation is not implied. See
[T-5251](../../TODO.md#t-5251-bound-shared-subprocess-stream-capture-before-materialization).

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
    UP0["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP1["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP2["job_target_catalog<br/>1 artifacts (1 req / 0 opt)<br/>target_artifact_inputs"]:::up
  end

  subgraph JOB["job_artifact_security_analysis (4 steps · 14 tasks)"]
    ENGINE["job_artifact_security_analysis<br/>Mode: Container + Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>1 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>1 artifact(s)"]:::down
    DN2["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN3["job_inference_security_review<br/>1 artifact(s)"]:::down
    DN4["job_lean_finding_verification<br/>1 artifact(s)"]:::down
    DN5["job_openvex_export<br/>1 artifact(s)"]:::down
    DN6["job_owasp_control_assessment<br/>1 artifact(s)"]:::down
    DN7["job_poc_generation<br/>1 artifact(s)"]:::down
    DN8["job_remediation_planning<br/>1 artifact(s)"]:::down
    DN9["job_review_data_indexing<br/>4 artifact(s)"]:::down
    DN10["job_review_package_assembly<br/>1 artifact(s)"]:::down
    DN11["job_review_prioritization<br/>3 artifact(s)"]:::down
    DN_MORE["+1 more downstream jobs"]:::down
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

  subgraph S_load["Step: load"]
    T0["accepted_artifacts<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_analyze["Step: analyze"]
    T1["blint<br/>[CONTAINER] W1 · 1w · application"]:::CONTAINER
    T2["cve_bin_tool<br/>[DET] W1 · 1w · application"]:::DET
    T3["grype<br/>[DET] W1 · 1w · application"]:::DET
    T4["inventory<br/>[DET] W1 · 1w · application"]:::DET
    T5["jvm<br/>[DET] W1 · 1w · application"]:::DET
    T6["native<br/>[DET] W1 · 1w · application"]:::DET
    T7["osv<br/>[CONTAINER] W1 · 1w · application"]:::CONTAINER
    T8["packages<br/>[DET] W1 · 1w · application"]:::DET
    T9["spotbugs<br/>[CONTAINER] W1 · 1w · application"]:::CONTAINER
    T10["syft<br/>[CONTAINER] W1 · 1w · application"]:::CONTAINER
    T11["wasm<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_index["Step: index"]
    T12["observations<br/>[INDEX] W2 · 1w · application"]:::INDEX
  end
  subgraph S_acceptance["Step: acceptance"]
    T13["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T12 --> T13
  T0 --> T1
  T0 --> T2
  T0 --> T3
  T0 --> T4
  T0 --> T5
  T0 --> T6
  T0 --> T7
  T0 --> T8
  T0 --> T9
  T0 --> T10
  T0 --> T11
  T4 --> T12
  T6 --> T12
  T5 --> T12
  T8 --> T12
  T11 --> T12
  T9 --> T12
  T1 --> T12
  T10 --> T12
  T3 --> T12
  T7 --> T12
  T2 --> T12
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
  PS1["Step: analyze"]:::step
  PS2["Step: index"]:::step
  DS0["artifact_scanner_io<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["artifact_security_acceptance<br/>appsec-review/artifact-security-analysis/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["artifact_security_observations<br/>appsec-review/retrieval-index/2<br/>(indexed)"]:::idx
  PS2 --> DS2
  MCP2["MCP: query_artifacts"]:::mcp
  DS2 --> MCP2
  MCP3["MCP: query_precomputed"]:::mcp
  DS2 --> MCP3
  DS3["artifact_security_results<br/>appsec-review/artifact-security-observation/1<br/>(artifact_only)"]:::art
  PS1 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `load` (1 task)

1. Resolve `job_language_build` and `job_artifact_indexing` outputs through `Job.consumes`
   (`ctx.inputs(...)`, `ctx.read_json_inputs(...)`, `ctx.sqlite_inputs(...)`, `ctx.dir_inputs(...)`)
   from `jobs/<upstream>/*/current/out/<artifact>/`. Require matching build and snapshot
   identities before reading artifact bytes.
2. Verify each receipt artifact and derive its canonical artifact identity. Reject platform
   content entering the customer-artifact contract. Deduplicate build artifacts by retained
   path/hash, not by filename alone.
3. Validate target-intake provenance against consumed `job_target_catalog` outputs, unknown
   scope/delivery policy and immutable artifact backing, reading bound upstream JSON artifacts
   with size and SHA-256 checks and normalizing structured `appsec-review/producer-gap/1` records
   alongside legacy strings (`gap_text`). Preserve producer and delivery reasons; no artifacts is a
   named gap. This is a declared [input-contract read](../../architecture/job-input-contracts.md),
   not a scan of arbitrary workspace files.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `load.accepted_artifacts` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L836`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L836) |

### Step 2: `analyze` (11 tasks)

1. For each capability, apply artifact delivery/scope policy and classify verified bytes.
   Partition declared scanner input support before launch. Unsupported inputs are `SKIPPED_NA`;
   policy exclusions remain scope dispositions. Configured-disabled Grype runs nothing and
   records unavailable vulnerability coverage.
2. For installer-record scanners, select a verified installer record once and relate covered
   installed-package anchors to it. Avoid repeated package scans where that record supplies
   coverage; preserve dev-package omissions, incomplete record scans and unreported Syft anchors.
3. Fingerprint each selected artifact/capability using accepted artifact/build/index identities,
   classification, delivery policy, scanner/tool releases and settings. Reuse only eligible
   within-attempt checkpoints with verified raw and native references.
4. Run inventory/native/JVM/package/Wasm built-ins as bounded byte readers. Archive inspection
   enforces member, expanded-byte, member-byte, ratio and path policy without executing members.
   The helper checks an explicitly supplied depth, but current callers use depth zero and do
   not recurse into nested archives; the depth setting does not establish nested coverage.
   Native/JVM header facts do not substitute for scanner rules; Wasm parsing does not supply a
   feature-policy verdict.
5. Otherwise invoke the pinned SpotBugs, blint, Syft, Grype, OSV or cve-bin-tool adapter. Resolve the executed
   tool identity before fingerprinting and reject identity disagreement afterward. Preserve
   timeout, exit, precondition and parser failures; OSV's documented unsupported-input result is
   a skip, not a clean vulnerability match.
   The default-enabled `tools.enable_cve_bin_tool` lane verifies the immutable derived database,
   exact tool release and source NVD snapshot under `data/third-party/`. It mounts the database
   read-only and uses `--offline --update never`, disables network data sources except the
   retained NVD rows, and disables version/validation checks. Exit 1 means CVEs matched, not
   execution failure. Version-string matches are advisory leads, never proof that a vulnerable
   path executes.
6. Bound stdout/stderr, diagnostic tails and exact parser input independently. Retain native output,
   execution receipt (`out/artifact_scanner_io/`) and supported native report references, writing
   per-scan observation documents under `out/artifact_security_results/`
   (`appsec-review/artifact-security-observation/1`). Missing provenance, malformed output,
   truncated parser/report data or absent blint per-binary output yields reasons; oversized parser
   input cannot remain usable observations. Execution-safety may stop before fallback publication.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `analyze.blint` | **CONTAINER** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.cve_bin_tool` | **DET** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.grype` | **DET** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.inventory` | **DET** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.jvm` | **DET** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.native` | **DET** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.osv` | **CONTAINER** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.packages` | **DET** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.spotbugs` | **CONTAINER** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.syft` | **CONTAINER** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |
| W1 | `analyze.wasm` | **DET** | `1` / `application` | `load.accepted_artifacts` | In-process / undeclared (`T-147`) · [`job.py#L854`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L854) |

### Step 3: `index` (1 task)

1. Split each scan into a summary and bounded native findings or built-in risk candidates.
   Package configuration matches and ELF header/segment indicators retain unknown severity,
   redacted evidence and explicit assessment gaps. They are investigation candidates, not
   adjudicated vulnerabilities; inventory alone is not a finding. Record truncation and
   incomplete scan outcomes.
2. Validate exact [native-result provenance](../../architecture/job-interchange.md).
   Index artifact and observation entities with `OBSERVED_AT` edges to artifacts, not invented
   source locations. Installer-record findings also reference verified matching package anchors.
3. Fingerprint and write the SQLite observations shard under `out/artifact_security_observations/`
   from immutable result artifacts, normalized summaries/findings and gaps, and parser/normalizer
   identities. Equal input fingerprints do not authorize reuse of different result content or
   changed coverage.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `index.observations` | **INDEX** | `1` / `application` | `analyze.inventory`, `analyze.native`, `analyze.jvm`, `analyze.packages`, `analyze.wasm`, `analyze.spotbugs`, `analyze.blint`, `analyze.syft`, `analyze.grype`, `analyze.osv`, `analyze.cve_bin_tool` | In-process / undeclared (`T-147`) · [`job.py#L978`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L978) |

### Step 4: `acceptance` (1 task)

1. Write `accepted-analysis.json` under `out/artifact_security_acceptance/`
   (`appsec-review/artifact-security-analysis/1`, consumed downstream via `Artifact` resolution in
   `load_accepted_artifact_security_analysis`) with upstream attempt identities, artifact count,
   scan-result count, finding-record count, capability dispositions, installer-record coverage,
   and reasons.
2. Stream canonical `appsec-review/producer-gap/1` records to `gaps.jsonl`, write `<16 KB`
   `status.json` (`appsec-review/instance-status/1`), seal
   `jobs/job_artifact_security_analysis/default/attempt_<NNNN>/` read-only (`chmod a-w`), and
   atomically flip `current -> attempt_<NNNN>`. Distinguish `observation_count` (scan results) from
   individual indexed finding records; any retained reason yields `COMPLETED_WITH_GAPS`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `index.observations` | In-process / undeclared (`T-147`) · [`job.py#L1076`](../../../src/appsec_review/jobs/job_artifact_security_analysis/job.py#L1076) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `artifact_scanner_io` | `analyze` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `artifact_security_acceptance` | `acceptance` | `appsec-review/artifact-security-analysis/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `artifact_security_observations` | `index` | `appsec-review/retrieval-index/2` | `indexed` | `observations` | `query_artifacts`, `query_precomputed` |
| `artifact_security_results` | `analyze` | `appsec-review/artifact-security-observation/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `archive_depth_limit` | `4` |
| `archive_expanded_bytes` | `536870912` |
| `archive_member_bytes` | `134217728` |
| `archive_member_limit` | `10000` |
| `archive_ratio_limit` | `1000` |
| `diagnostic_tail_bytes` | `32768` |
| `osv_memory` | `3g` |
| `parser_input_limit_bytes` | `67108864` |
| `scanner_identities` | `{6 keys}` |
| `stream_limit_bytes` | `8388608` |
| `timeout_seconds` | `1800` |

### Epistemic Gaps & Fail Gates

The handler streams canonical `appsec-review/producer-gap/1` records to `gaps.jsonl` via
`ctx.record_gap(...)`; [interchange](../../architecture/job-interchange.md) maps legacy reason strings
to `producer_reported_gap` (`retryable: false`). Non-retryable does not mean advisory.

- Input absent/failed: no target/produced artifacts, inherited build/index gaps, missing scanner
  executor or offline vulnerability-data prerequisites. Unknown delivery is a coverage limitation,
  not proof that the artifact is irrelevant.
- Present but unsupported: native symbol/import/loader/hardening facts requiring pinned tooling,
  JVM security rules beyond header inspection, Wasm policy requiring a validator, unsupported
  capability/format combinations and package vulnerability matching requiring scanner/data.
  Declared unsupported scanner inputs remain separate skip decisions.
- Coverage missing: disabled Grype or cve-bin-tool; archive member/count/byte/expansion/path/depth restrictions,
  malformed or truncated archive/header/Wasm input; diagnostic/parser/report/finding bounds;
  no exact parser input or verified execution receipt; missing blint analysis; Grype dev-only
  installer packages, incomplete installer-record scans and Syft anchors not reported.
- Tooling failure: unavailable image/tool, timeout, nonaccepted exit, parse/assembly failure or
  incompatible output. Received diagnostics remain bounded retained artifacts.
- Accepted provenance/hash mismatch, scope-policy violation, changed executed tool identity or
  unexpected native report reference raises `FrameworkIntegrityError`; it is not successful
  gap publication.

For a walk, verify each actual cause and its lost capability against the user-approved expected
list. Broader produced-artifact Grype optimization and acceptance obligations are tracked in
[T-010](../../TODO.md), not a blanket approval for package omissions.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Match consumed `job_language_build`, `job_artifact_indexing` and
   `job_target_catalog` `current` attempt bindings and artifact hashes, origins and canonical
   identities. Reconcile selected/skipped scope dispositions and installer-record anchor mappings.
2. **B. Independent comparison:** Count verified artifacts and scanner launches independently.
   Compare retained native SpotBugs/blint/Grype/OSV/cve-bin-tool results with summary and finding-record counts
   and selectors; compare Syft name/version pairs with verified package anchors. Independently
   check archive member counts and one artifact-to-observation edge; do not require a source span
   for artifact-native findings.
3. **C. Gaps:** Group streamed `gaps.jsonl` (`appsec-review/producer-gap/1`) records by code and
   retained reason; reconcile limits, disabled/unsupported scans, failed receipts, unknown delivery
   and installer omissions with raw evidence and the approved expected list.
4. **D. Baseline:** At authorized acceptance save `stepwise.py accept`, corpus namespace and baseline
   with artifact identities, scan/finding counts and capability coverage. No live scan or acceptance
   is claimed by this documentation.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_artifact_security_analysis/default/current` as a whole when its
`<16 KB` `status.json` (`appsec-review/instance-status/1`) is reusable and `source_fingerprint`,
`job_config_sha256`, `input_identity`, and upstream `current` attempt bindings match. Topological
`--restart-from-job` unlinks `current` on `job_artifact_security_analysis` and all transitive
descendants while keeping valid upstream `*/current` symlinks and historical `attempt_<NNNN>`
directories intact; a rerun executes every artifact and capability scan in a fresh
`jobs/job_artifact_security_analysis/default/attempt_<NNNN>/` directory, seals it read-only
(`chmod a-w`), and atomically flips `current -> attempt_<NNNN>`.

Shared whole-job admission, [image pins](../../operations/image-pin-verification.md), [signing](../../operations/signing.md),
[retrieval composition](../../architecture/python-and-retrieval.md),
[job-local operational tuning](../../operations/job-tuning.md) and [artifact-security-analysis](../../operations/artifact-security-analysis.md#tuning-and-whole-job-recovery-job_artifact_security_analysis) remain separate boundaries.
Language/applicability metadata incompleteness remains [T-157](../../TODO.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/acceptance/test_dependency_output_bounds.py::test_blint_reviews_production_dependency_binaries_but_not_build_only_ones` |
| `integration` | `tests/integration/job_artifact_security_analysis/test_artifact_security_graph.py`<br>`tests/integration/test_installer_record_scans.py`<br>`tests/integration/job_artifact_indexing/test_artifact_input_contracts.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_artifact_security_analysis/test_artifact_outcomes.py`<br>`tests/unit/job_artifact_security_analysis/test_contract.py`<br>`tests/unit/job_artifact_security_analysis/test_formats.py`<br>`tests/unit/job_artifact_security_analysis/test_findings.py`<br>`tests/unit/job_artifact_security_analysis/test_scanners.py`<br>`tests/unit/job_artifact_security_analysis/test_job_graph.py`<br>`tests/unit/job_artifact_security_analysis/test_lead_promotion.py` |
