---
title: "Standard Per-Job, Per-Step, and Per-Task Documentation Template"
kind: "process"
subsystem: "testing and operations"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---

# Standard Job / Step / Task Documentation Template

## Why a new standard template?

Existing job pages under `docs/operations/job_<id>.md` split job documentation into two disconnected halves:

| Dimension | Current `docs/operations/job_<id>.md` | New Standard Template |
| --- | --- | --- |
| **Ordering** | Steps & tasks sorted **alphabetically** (`acceptance` appears before `inputs`) | Strict **topological execution order** showing sequential chains, parallel branches, and fan-in barriers |
| **Task bindings** | Every row prints `Undeclared (T-147)` for bound tools | Explicit **execution mode**, container/feed pins, and exact `(role, persona, task_prompt, runtime_skill)` per task |
| **Granularity** | Flat job-level contract tables + unstructured prose under `## Process` | Uniform **3-layer hierarchy**: Job Contract → Per-Step Spec → Per-Task Spec |
| **Inputs & outputs** | Single unsorted 28-row input table; downstream consumers omitted | Grouped by upstream producer (required vs. optional, active vs. pin-only) + explicit **downstream consumers** |
| **Model & guidance** | Job-level JSON dump with duplicate entries and no task mapping | Bound directly to the specific tasks that invoke inference, alongside failure budgets & abstention rules |
| **Configuration** | Lives in separate hand-written docs (`dependency-intelligence.md`, `native-sbom.md`) | Mapped **per knob → governing step & task → breach/gap behavior** |
| **Epistemic boundary** | Buried in prose | Promoted to a first-class **"Proves vs. Refuses to Claim"** contract block at job and task level |
| **Failure & triage** | Scattered across prose | Standardized **Named Gap Taxonomy**, status semantics (`SUCCEEDED` / `COMPLETED_WITH_GAPS` / `NOT_APPLICABLE` / `FAILED`), and atomic job recovery notes |

---

## Canonical 4-Layer Information Architecture

Every job page (regardless of presentation style — Reference Spec, Runbook, Visual Dossier, Cheat Sheet, or Audit Guide) captures the same structured schema. Sections marked **`[AUTO]`** are deterministically derivable by `scripts/generate-docs.py` from `appsec-review.toml`, `job.py`, `artifacts.py`, `pipeline/guidance/registry.json`, `containers/catalog.toml`, and `tests/job-test-map.json` (once task-level tool/guidance declarations close T-147); sections marked **`[AUTHORED]`** are concise, source-anchored prose.

```text
Job Document
├── 1. Job Contract Header
│   ├── 1.1 Identity & Placement       [AUTO]  job_id, logical name, enabled, Dagster dispatch/predecessors, source root
│   ├── 1.2 Purpose & Epistemic Scope  [AUTHORED]  what this job proves vs. explicitly refuses to claim
│   ├── 1.3 Macro Context              [AUTO]  upstream producers (grouped) + downstream consumers
│   └── 1.4 Execution Topology & DAG   [AUTO]  ordered steps, parallel branches, fan-in barriers, worker pools
│
├── 2. Per-Step Specifications (1..S in execution order)
│   ├── Step Identity & Purpose        [AUTHORED]  step_id, objective, entry gate, exit gate
│   ├── Concurrency & Pool             [AUTO]      TOML step workers, unit pool, task count
│   ├── Step Artifact Summary          [AUTO]      datasets & telemetry emitted in this step
│   └── 2.N.M Per-Task Specifications (1..T in topological order)
│       ├── Task Identity              [AUTO]      step.task, handler file#Lline, depends_on[]
│       ├── Execution Mode             [AUTO]      deterministic-python | offline-container | bounded-llm | offline-feed | bounded-https
│       ├── Bound Tool / Feed / Model  [AUTO]      image pin OR feed snapshot OR (model, role, persona, task_prompt, skill)
│       ├── Inputs & Bounds            [AUTO]      upstream datasets, prior task outputs, governing TOML keys & defaults
│       ├── Deterministic Behavior     [AUTHORED]  concise algorithm, validation gates, promotion/abstention rules
│       ├── Outputs & Telemetry        [AUTO]      artifact names, filenames, schemas, index shards, MCP routes, spans/events
│       └── Gaps & Terminal Statuses   [AUTO+AUTH] gap kinds, fail-closed triggers, SUCCEEDED / COMPLETED_WITH_GAPS / NOT_APPLICABLE / FAILED
│
├── 3. Cross-Cutting Contracts
│   ├── 3.1 Accepted Input Matrix      [AUTO]      grouped by producer; required/reject vs. optional/gap; active vs. pin-only
│   ├── 3.2 Published Dataset Matrix   [AUTO]      14 datasets: step, filename, schema, stage, index shard, MCP route, visibility
│   └── 3.3 Configuration & Tuning Map [AUTO+AUTH] every TOML key, default, unit, governing task, and gap emitted when exceeded
│
└── 4. Operations, Triage & Verification
    ├── 4.1 Gap Taxonomy & Playbook    [AUTHORED]  expected/non-fatal gaps vs. fail-closed integrity errors, recovery boundary
    ├── 4.2 Evidence Custody & Seal    [AUTO+AUTH] attempt_<NNNN>/ layout, fsync, chmod a-w, atomic current flip
    └── 4.3 Test Selectors             [AUTO]      unit / integration / acceptance / live commands from job-test-map.json
```

---

## Reusable Markdown Skeleton

Use this skeleton when authoring or regenerating any `docs/operations/job_<id>.md`:

````markdown
---
title: "<logical_name>"
kind: "operations"
subsystem: "<subsystem>"
status: "current"
jobs: ["<job_id>"]
last reconciled: "<commit_sha>"
---

# `<job_id>` (`<logical_name>`)

> **One-line purpose**: <what the job reconciles or produces>

## 1. Job Contract & Context

| Field | Value |
| --- | --- |
| Job ID / Logical Name | `<job_id>` / `<logical_name>` |
| Enabled (dev recipe) | `true` / `false` |
| Dagster Dispatch & Predecessors | `<dispatch>` · predecessors: `<job_a>`, `<job_b>` |
| Job Workers / Step Topology | `workers = N` · `S` steps · `T` tasks |
| Handoff Schema | `<schema_id>` |
| Source Root | `src/appsec_review/jobs/<job_id>/` |

### Epistemic Boundary

- **What this job proves / produces**: ...
- **What this job explicitly refuses to claim**: ...

### Upstream Producers & Downstream Consumers

| Direction | Job | Datasets / Role | Policy / Notes |
| --- | --- | --- | --- |
| Upstream | `<producer_job>` | `<datasets>` | `required/reject` or `optional/gap` (active vs. pin-only) |
| Downstream | `<consumer_job>` | `<datasets>` | How the consumer uses the output |

### Execution Topology (Topological Order)

```mermaid
flowchart LR
  %% Exact task-level DAG with parallel branches and fan-in barriers
```

---

## 2. Step-by-Step & Task-by-Task Specification

### Step 1: `<step_id>` — `<Step Title>`

- **Goal**: <one sentence>
- **Concurrency**: TOML `workers = N` · Unit pool `<pool>`
- **Entry Gate**: <required inputs/prior steps>
- **Exit Gate / Artifacts**: <datasets & handoff guarantees>

#### Task 1.1: `<step_id>.<task_id>`

| Property | Contract |
| --- | --- |
| **Handler** | [`<func>`](../../src/appsec_review/jobs/<job_id>/<file>.py#L<line>) |
| **Depends On** | `<prior.task>` (or *None — job entry task*) |
| **Execution Mode** | `deterministic-python` / `offline-container` / `bounded-llm-inference` / `offline-feed-lookup` / `bounded-https-client` |
| **Bound Tool / Feed / Model** | Image pin, feed snapshot, or `model` + `(role, persona, task_prompt, runtime_skill)` |
| **Inputs Consumed** | Upstream datasets, prior task outputs, and feeds |
| **Governing Config Bounds** | `settings.<key> = <default>` |
| **Outputs & Telemetry** | `ARTIFACT_NAME` (`out/<dir>/<file>`, `<schema>`), span/event |
| **Terminal Statuses** | `SUCCEEDED`, `COMPLETED_WITH_GAPS`, (`NOT_APPLICABLE`), `FAILED` |

**Behavior & Decision Rules**
1. ...
2. ...

**Named Gaps & Failure Modes**
- `<gap_kind>`: <when emitted and why it does/doesn't abort the job>
- **Fail-closed trigger**: <integrity/schema/byte-bound condition that raises and stops>

---

## 3. Cross-Cutting Contracts

### 3.1 Accepted Input Declarations (Grouped by Producer)
### 3.2 Published Dataset & Retrieval Index Declarations
### 3.3 Configuration & Tuning Bounds (Mapped to Tasks)

---

## 4. Operations, Triage & Verification

### 4.1 Gap Taxonomy & Triage Playbook
### 4.2 Immutability, Custody & Atomic Job Recovery
### 4.3 Test Selectors
````

---

## Recommended Next Step for `scripts/generate-docs.py`

To keep this template permanently true to the code across all jobs without manual drift:

1. **Preserve topological order** in `scripts/documentation.py` by emitting steps/tasks in `TOPOLOGY` / `UnitExecutor` topological order instead of `sorted(...)`.
2. **Declare task-level bindings (T-147)** on `Unit` (e.g., `execution_mode`, `tool_ids`, `guidance_ref`, `produces`, `config_keys`) so `scripts/generate-docs.py` populates each task's metadata table automatically and removes duplicate job-level guidance entries.
3. **Render the intra-job task DAG** (11 compact nodes) instead of the 45-node flat schema fan-in diagram currently generated at the bottom of `job_<id>.md`.
4. **Add downstream consumer reverse-lookup** automatically from `runtime/registry.py` (`{j.job_id for j in jobs if j.consumes & job.produces}`).
