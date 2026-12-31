---
title: "job_lean_formalization — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_formalization"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_lean_formalization — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 3 — Analyze | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_lean_formalization.md`](../../operations/job_lean_formalization.md) | **PDF Edition:** [`job_lean_formalization.pdf`](../pdf/job_lean_formalization.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_lean_formalization` (`lean_formalization`) |
| **Stage / Subsystem** | Stage 3 (Analyze) / `scanners and evidence collection` |
| **Execution Mode** | Deterministic |
| **Steps / Tasks** | 4 steps / 4 tasks (max workers: `2`) |
| **Accepted Inputs** | 5 artifacts (5 required, 0 optional) from 2 upstream producer(s) |
| **Published Datasets** | 4 datasets (0 indexed, 4 artifact-only) |
| **Downstream Consumers** | 3 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | None / `coverage`, `query_dataset_inventory` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | None (deterministic / non-LLM) |
| **Dagster Predecessors** | `job_target_catalog` |
| **Strict Gaps** | `false` |

### Purpose & Epistemic Boundary

`job_lean_formalization` verifies a target repository's baseline Lean 4 Lake formalization package
(`formalization/LEAN` by default) asynchronously off the critical indexing path after
[`job_target_catalog`](../../operations/job_target_catalog.md). When no `formalization/` package exists in the
pinned target snapshot, it completes immediately with `ProducerStatus.NOT_APPLICABLE` and publishes
schema-valid `not_applicable` summary and coverage documents with zero container launches. When a
formalization package is present, it verifies `check-sources.sh` SHA-256 source-excerpt digests in
pure Python (never executing target shell scripts), parses `coverage.md` and `components.md` into
structured per-file coverage and model-fidelity boundaries, replays `lake build`, `leanchecker`,
`#print axioms`, and negative-control checks inside offline `tool-lean` (`2 CPU`, `4 GiB` RAM,
`--network none`), and seals the compiled `.olean`/`.ilean` cache (`lean_build_cache`) for
downstream [`job_lean_finding_verification`](../../operations/job_lean_finding_verification.md). See the
[architecture](../../architecture/lean-formalization-verification.md) and
[operator runbook](../../operations/lean-formalization-verification.md).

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
    UP0["job_target_catalog<br/>4 artifacts (4 req / 0 opt)<br/>source_files, target_documents +2"]:::up
    UP1["job_review_intake<br/>1 artifacts (1 req / 0 opt)<br/>review_intake"]:::up
  end

  subgraph JOB["job_lean_formalization (4 steps · 4 tasks)"]
    ENGINE["job_lean_formalization<br/>Mode: Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_final_publication_gate<br/>1 artifact(s)"]:::down
    DN1["job_lean_finding_verification<br/>3 artifact(s)"]:::down
    DN2["job_lean_history<br/>2 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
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

  subgraph S_discover["Step: discover"]
    T0["formalization_package<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_verify["Step: verify"]
    T1["source_excerpts<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_build["Step: build"]
    T2["replay_and_audit<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_acceptance["Step: acceptance"]
    T3["publish_handoff<br/>[SEAL] W3 · 1w · application"]:::SEAL
  end
  T0 --> T3
  T1 --> T3
  T2 --> T3
  T0 --> T2
  T1 --> T2
  T0 --> T1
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
  PS1["Step: build"]:::step
  PS2["Step: verify"]:::step
  DS0["lean_build_cache<br/>application/octet-stream<br/>(protected)"]:::art
  PS1 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["lean_formalization_coverage<br/>appsec-review/lean-formalization-coverage/1<br/>(artifact_only)"]:::art
  PS2 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["lean_formalization_summary<br/>appsec-review/lean-formalization-summary/1<br/>(artifact_only)"]:::art
  PS0 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["lean_formalization_tool_io<br/>appsec-review/container-execution/1<br/>(protected)"]:::art
  PS1 --> DS3
  DS3 --> MCP0
  DS3 --> MCP1
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `discover` (1 task)

1. In `discover.formalization_package`, inspect the target checkout for a Lake package: a regular
   `lakefile.toml` or `lakefile.lean` in `<formalization_subdir>/<lake_subdir>/`, otherwise directly
   in `<formalization_subdir>/`. `lean-toolchain` is recorded when present and is not required. The
   declared upstream inputs order and bind the job; its steps do not read them. A symlinked or
   escaping `formalization` directory and an unreadable lakefile are gaps, not "not applicable".
   `enabled = false` gives `NOT_APPLICABLE`. Invalid settings fall back to the defaults with a gap.
2. Record package metadata (`formalization_present`, `formalization_root`, `lake_package_dir`,
   `toolchain`, `package_name`, and Lake target `roots`) in the attempt step state, short-circuiting
   downstream container work cleanly when no `formalization/` package exists.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `discover.formalization_package` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`fault_barrier.py#L1091`](../../../src/appsec_review/lean/fault_barrier.py#L1091) |

### Step 2: `verify` (1 task)

1. In `verify.source_excerpts`, parse `formalization/check-sources.sh` deterministically in Python
   (up to `max_source_excerpt_files = 512`), hash the referenced target line ranges/files directly
   with SHA-256, and record `matched`, `mismatched`, and `missing_files` counts without invoking
   `sh` or `bash` on target content.
2. Parse `formalization/coverage.md` and `formalization/components.md` into
   `out/lean_formalization_coverage/lean-formalization-coverage.json`
   (`appsec-review/lean-formalization-coverage/1`), classifying each file's `coverage_status`
   (`Partial`, `Excluded`, `Unsupported`), `model_fidelity` (`whole_value_model`, `projection`,
   `unmodeled`), `modeled_line_ranges`, `laws`, and `lean_modules` (or writing a `not_applicable`
   coverage document when `discover` found no package).

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `verify.source_excerpts` | **DET** | `1` / `application` | `discover.formalization_package` | In-process / undeclared (`T-147`) · [`fault_barrier.py#L1091`](../../../src/appsec_review/lean/fault_barrier.py#L1091) |

### Step 3: `build` (1 task)

1. In `build.replay_and_audit`, stage the formalization sources into an isolated attempt scratch
   workspace and execute `lake build` inside `tool-lean` (`LeanContainerRunner` with
   `--network none`, `--read-only`, `--cpus 2`, `LEAN_NUM_THREADS=2`, `--memory 4g`,
   `--memory-swap 4g`, `LAKE_NO_CACHE=true`). The copy is limited to 2,048 files, 8 MiB per file and
   64 MiB in total, and rejects symlinks. The axiom audit and the negative controls also run `lean`
   with `-DwarningAsError=true -M 3072 -T 200000`. Each command keeps its receipt, stdout and stderr
   under `out/lean_formalization_tool_io/` in `01_lake_build/`, `02_leanchecker/`,
   `03_axiom_audit/` and `04_negative_<nn>_<name>/`. A failed `lake build` ends the unit.
2. Replay built `.olean` modules through fresh `leanchecker` (`require_leanchecker = true`). Audit
   every exported `theorem` and `lemma` with `#print axioms`: any axiom other than `propext`,
   `Classical.choice` and `Quot.sound` fails the audit, and so does `native_decide` or `bv_decide` in
   the sources. Then check up to `max_negative_controls = 32` files in
   `<formalization_subdir>/counterexamples/*.lean`. Each one must compile and use no forbidden axiom
   or tactic.
3. When the build, `leanchecker`, the audit and all negative controls pass without a gap, copy the
   Lake package including `.lake/build` into `out/lean_build_cache/` so downstream obligation checks
   can reuse the compiled target modules offline.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `build.replay_and_audit` | **DET** | `1` / `application` | `discover.formalization_package`, `verify.source_excerpts` | In-process / undeclared (`T-147`) · [`fault_barrier.py#L1091`](../../../src/appsec_review/lean/fault_barrier.py#L1091) |

### Step 4: `acceptance` (1 task)

1. In `acceptance.publish_handoff`, reconcile `excerpt_checks`, `build_verified`,
   `leanchecker_verified`, `axiom_audit`, `negative_controls`, and `cache_published` into
   `out/lean_formalization_summary/lean-formalization-summary.json` and validate against
   `appsec-review/lean-formalization-summary/1`. `cache_published` is true only when the summary is
   `verified`, so an excerpt mismatch makes it false even when the cache files exist.
2. Under the 3-layer non-halting fault barrier (`wrap_non_halting_unit`, `wrap_non_halting_job`,
   `strict_gaps = False`), convert any missing image, excerpt mismatch, build/replay failure,
   timeout, OOM (`exit 137`), or unexpected Python fault into bounded `appsec-review/producer-gap/1`
   records in `gaps.jsonl` and payload `status = "degraded"` (`ProducerStatus.COMPLETED_WITH_GAPS`),
   never raising to halt the review graph.
3. Flush `gaps.jsonl`, write `<16 KB` `status.json` (`appsec-review/instance-status/1`), `fsync`,
   seal `attempt_<NNNN>` read-only (`chmod a-w`), and atomically flip
   `jobs/job_lean_formalization/default/current -> attempt_<NNNN>`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `acceptance.publish_handoff` | **SEAL** | `1` / `application` | `discover.formalization_package`, `verify.source_excerpts`, `build.replay_and_audit` | In-process / undeclared (`T-147`) · [`fault_barrier.py#L1091`](../../../src/appsec_review/lean/fault_barrier.py#L1091) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_review_intake` | `review_intake` | `appsec-review/review-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `lean_build_cache` | `build` | `application/octet-stream` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `lean_formalization_coverage` | `verify` | `appsec-review/lean-formalization-coverage/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `lean_formalization_summary` | `acceptance` | `appsec-review/lean-formalization-summary/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `lean_formalization_tool_io` | `build` | `appsec-review/container-execution/1` | `protected` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `command_timeout_seconds` | `300` |
| `enabled` | `true` |
| `formalization_subdir` | `formalization` |
| `lake_subdir` | `LEAN` |
| `lean_max_heartbeats` | `200000` |
| `lean_memory_mb` | `3072` |
| `lean_num_threads` | `2` |
| `max_negative_controls` | `32` |
| `max_source_excerpt_files` | `512` |
| `memory` | `4g` |
| `memory_swap` | `4g` |
| `require_leanchecker` | `true` |
| `tool_id` | `tool-lean` |
| `workers` | `2` |

### Model Usage & Guidance

`job_lean_formalization` calls **no language model**. Source-excerpt SHA-256 verification,
`coverage.md` / `components.md` parsing, `lake build` compilation, `leanchecker` environment
replay, `#print axioms` verification, and negative-control checks are 100% deterministic.

### Epistemic Gaps & Fail Gates

All operational and verification degradations stream structured `appsec-review/producer-gap/1`
records to `gaps.jsonl` and resolve the instance to `ProducerStatus.COMPLETED_WITH_GAPS` (never
`FAILED`), while targets without `formalization/` resolve to `ProducerStatus.NOT_APPLICABLE` with
zero gaps:

- **Missing or unsigned `tool-lean` image:** `LeanContainerRunner` catches `ImageUnavailableError`
  and `SignatureVerificationError`, records gap code `producer_reported_gap`
  (`category = "image_unavailable"`, text `lake build failed (image_unavailable): …`), sets `cache_published = false`, and publishes a valid `degraded` summary.
- **Excerpt SHA-256 drift or missing source files:** Recorded in `excerpt_checks.mismatched` and
  `excerpt_checks.missing_files` with per-file `excerpt_verified = false` in
  `lean_formalization_coverage`, preventing downstream safety theorems on drifted files from
  claiming `SOURCE_PROPERTY_PROVEN`. Each is also a gap, as are unreadable `check` lines and entries
  over `max_source_excerpt_files`.
- **Compilation, `leanchecker`, negative-control, or forbidden-axiom failures:** Nonzero `lake` or
  `leanchecker` exits, a negative control that does not compile or uses a forbidden axiom or tactic,
  and forbidden axioms (for example `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`) mark
  `status = "degraded"` and record explicit gaps.
- **Resource ceiling exhaustion:** The time limit is the tool's own 600 seconds in
  [`tool.toml`](../../../containers/tools/lean/tool.toml); this job does not pass
  `command_timeout_seconds` to the container. Container timeouts (`exit 124`) or 4 GiB memory-cap OOM kills
  (`exit 137`) stay isolated inside `docker run --rm` and record bounded gap diagnostics alongside
  their container execution receipts.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Verify consumed `job_target_catalog` `current` attempt bindings, frozen
   `LeanFormalizationSettings` bounds, pinned target snapshot SHA-256, and—when `formalization/` is
   present—the host's pinned `tool-lean` image digest in `host-pins.toml`. Confirm no target shell
   script (`check-sources.sh`) was executed.
2. **B. Independent comparison:** Independently recompute SHA-256 digests for a sample of
   `check-sources.sh` excerpts, compare parsed `Partial` / `Excluded` / `Unsupported` rows and
   `whole_value_model` vs `projection` classifications against `coverage.md`, and cross-check
   `lean-formalization-summary.json` `axiom_audit` and `leanchecker_verified` flags against raw
   receipts under `out/lean_formalization_tool_io/`.
3. **C. Gaps:** Reconcile `gaps.jsonl` (`appsec-review/producer-gap/1`) and `summary.gaps` against
   the walk's confirmed expected-gaps list (for example unprovisioned manual `tool-lean` vs genuine
   formalization drift). Confirm `NOT_APPLICABLE` occurs only when no `formalization/` package
   exists, and that degraded runs never claim `verified`.
4. **D. Baseline:** Record the exact repository commit, target commit, resolved configuration hash,
   `tool-lean` image ID, and sealed `current/out/` artifact digests before comparing subsequent
   runs.

### Resume & Invalidation

`ResumePlanner` reuses `jobs/job_lean_formalization/default/current` when `status.json`
(`SUCCEEDED`, `NOT_APPLICABLE`, or `COMPLETED_WITH_GAPS` as admitted by policy) matches
`source_fingerprint`, `job_config_sha256`, `input_identity`, and upstream `job_target_catalog`
`current` bindings. Running `--restart-from-job job_lean_formalization` unlinks `current` on
`job_lean_formalization`, `job_lean_finding_verification`, enabled
[`job_lean_history`](../../operations/job_lean_history.md), and their transitive downstream
consumers while preserving upstream catalog/build/review outputs and historical `attempt_<NNNN>`
directories; the rerun rebuilds the entire formalization cleanly in a fresh `attempt_<NNNN>/`
directory without partial module salvage. See [recovery and repair](../../operations/recovery-repair.md) and
[Lean operations](../../operations/lean-formalization-verification.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | _None declared_ |
| `integration` | _None declared_ |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_lean_formalization/test_lean_formalization.py`<br>`tests/unit/job_lean_formalization/test_fault_containment.py`<br>`tests/unit/lean/test_lean_container_contract.py` |
