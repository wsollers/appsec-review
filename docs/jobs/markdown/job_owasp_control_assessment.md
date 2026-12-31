---
title: "job_owasp_control_assessment — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_owasp_control_assessment"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_owasp_control_assessment — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 4 — Index & Posture | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_owasp_control_assessment.md`](../../operations/job_owasp_control_assessment.md) | **PDF Edition:** [`job_owasp_control_assessment.pdf`](../pdf/job_owasp_control_assessment.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_owasp_control_assessment` (`owasp_control_assessment`) |
| **Stage / Subsystem** | Stage 4 (Index & Posture) / `review inference and guidance` |
| **Execution Mode** | LLM + Index + Deterministic |
| **Steps / Tasks** | 8 steps / 19 tasks (max workers: `8`) |
| **Accepted Inputs** | 43 artifacts (27 required, 16 optional) from 22 upstream producer(s) |
| **Published Datasets** | 4 datasets (1 indexed, 3 artifact-only) |
| **Downstream Consumers** | 3 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `applicability`, `component-classification`, `control-result`, `finding-package`, `standards`, `validation-work` / `coverage`, `query_dataset_inventory`, `query_owasp_workbench`, `query_precomputed` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: `claude-cli` · Models: `claude-haiku-5-5` · Specialized workers: 0 |
| **Dagster Predecessors** | `job_security_tagging` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Assess selected OWASP control/component proof obligations against bounded, accepted evidence and
publish exactly-once scoped results. Source-subject conclusions are not whole-component safety,
runtime/manual evidence or compliance certification. Qualification fixtures remain explicitly
synthetic and cannot produce lead-eligible customer findings; assessment uses independent review
and preserves dissent.

Accepted evidence can include `ALTERNATE_CPG_INDEX` (`alternate_cpg_index`,
`appsec-review/alternate-cpg/1`) from `job_code_graph_index`, explicitly declared as an optional
`Job.consumes` `Artifact` (T-5080). Its `analysis/alternate-cpg` SQLite shard is resolved read-only
from `jobs/job_code_graph_index/*/current/out/alternate_cpg_index/`. This permission does not
establish a satisfied control, complete graph coverage or a model citation; unavailable evidence
remains a named gap.

### Blue-team reference lookup

The assessment job does **not** produce or consume the [control/failure-mode crosswalk](../../architecture/owasp-control-workbench.md#control-to-failure-mode-reference).
An operator can look up a requirement or an issue's CWE without a scanner observation using
[`lookup_control_crosswalk`](../../operations/retrieval-mcp.md). Read all relevant modes: for V16.3.2, omitting
an audit event (CWE-778) differs from logging sensitive data in that event (CWE-532).
Follow only the cited CWE–CAPEC and CAPEC–ATT&CK edges. They identify scenarios to investigate;
whether one applies depends on the issue's prerequisite conditions and accepted target evidence.
A reference path is neither a job result nor a mitigation verdict. Review cells gain no tool
permission, and a missing mapping does not change the job's coverage or assessment status.

![ASVS audit logging: two project judgments lead to different CWEs; only supported upstream links continue to CAPEC and ATT&CK.](../../assets/control-crosswalk.svg)

Match the observed issue to the specific failure mode before following its CWE. An absent event
(CWE-778) does not inherit the CAPEC or ATT&CK references of a malformed event (CWE-117).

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
    UP0["job_target_catalog<br/>5 artifacts (5 req / 0 opt)<br/>source_files, declaration_symbols +3"]:::up
    UP1["job_ci_configuration_analysis<br/>2 artifacts (2 req / 0 opt)<br/>ci_observations, ci_findings"]:::up
    UP2["job_dependency_intelligence<br/>2 artifacts (2 req / 0 opt)<br/>native_advisory_observations, dependency_context"]:::up
    UP3["job_cpp_compiled_analysis<br/>6 artifacts (1 req / 5 opt)<br/>cpp_build_graph, clang_ast +4"]:::up
    UP4["job_artifact_indexing<br/>3 artifacts (1 req / 2 opt)<br/>artifact_catalog, archive_members +1"]:::up
    UP5["job_tree_sitter_ast<br/>3 artifacts (1 req / 2 opt)<br/>tree_sitter_ast, tree_sitter_coverage +1"]:::up
    UP6["job_clang_static_analysis<br/>2 artifacts (1 req / 1 opt)<br/>clang_static_observations, clang_static_scope_coverage"]:::up
    UP7["job_code_graph_index<br/>2 artifacts (1 req / 1 opt)<br/>code_graph_facts, alternate_cpg_index"]:::up
    UP8["job_cpg_analysis<br/>2 artifacts (1 req / 1 opt)<br/>cpg_graph_coverage, cpg_scope_coverage"]:::up
    UP9["job_cpp_symbol_index<br/>2 artifacts (1 req / 1 opt)<br/>clangd_symbols, clangd_coverage"]:::up
    UP10["job_language_build<br/>2 artifacts (1 req / 1 opt)<br/>build_actions, jvm_build_actions"]:::up
    UP11["job_svf_alias_analysis<br/>2 artifacts (1 req / 1 opt)<br/>svf_alias_sets, svf_alias_scope_coverage"]:::up
    UP_MORE["+10 more upstream jobs<br/>(10 additional artifacts)"]:::up
  end

  subgraph JOB["job_owasp_control_assessment (8 steps · 19 tasks)"]
    ENGINE["job_owasp_control_assessment<br/>Mode: LLM + Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>claude-haiku-5-5<br/>0 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>4 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_inference_security_review<br/>3 artifact(s)"]:::down
    DN1["job_review_data_indexing<br/>4 artifact(s)"]:::down
    DN2["job_threat_model_generation<br/>2 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  UP4 --> ENGINE
  UP5 --> ENGINE
  UP6 --> ENGINE
  UP7 --> ENGINE
  UP8 --> ENGINE
  UP9 --> ENGINE
  UP10 --> ENGINE
  UP11 --> ENGINE
  UP_MORE --> ENGINE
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

  subgraph S_characterization["Step: characterization"]
    T0["load_inputs<br/>[DET] W0 · 1w · application"]:::DET
    T1["classify_components<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_standards_selection["Step: standards_selection"]
    T2["ingest_catalogs<br/>[DET] W0 · 1w · application"]:::DET
    T3["select_profiles<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_applicability["Step: applicability"]
    T4["build_matrix<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_batching["Step: batching"]
    T5["partition_work<br/>[DET] W3 · 1w · application"]:::DET
    T6["build_packages<br/>[DET] W4 · 1w · application"]:::DET
  end
  subgraph S_validation["Step: validation"]
    T7["cell_01<br/>[DET] W5 · 1w · owasp_validator"]:::DET
    T8["cell_02<br/>[DET] W5 · 1w · owasp_validator"]:::DET
    T9["cell_03<br/>[DET] W5 · 1w · owasp_validator"]:::DET
    T10["cell_04<br/>[DET] W5 · 1w · owasp_validator"]:::DET
  end
  subgraph S_verification["Step: verification"]
    T11["cell_01<br/>[LLM] W6 · 1w · owasp_verification"]:::LLM
    T12["cell_02<br/>[LLM] W6 · 1w · owasp_verification"]:::LLM
    T13["cell_03<br/>[LLM] W6 · 1w · owasp_verification"]:::LLM
    T14["cell_04<br/>[LLM] W6 · 1w · owasp_verification"]:::LLM
    T15["independent_review<br/>[LLM] W7 · 1w · owasp_verification"]:::LLM
  end
  subgraph S_join["Step: join"]
    T16["deterministic_join<br/>[DET] W8 · 1w · owasp_verification"]:::DET
  end
  subgraph S_publication["Step: publication"]
    T17["publish_indexes<br/>[INDEX] W9 · 1w · application"]:::INDEX
    T18["publish_handoff<br/>[SEAL] W10 · 1w · application"]:::SEAL
  end
  T3 --> T4
  T1 --> T4
  T5 --> T6
  T3 --> T6
  T0 --> T6
  T1 --> T6
  T4 --> T6
  T4 --> T5
  T0 --> T1
  T4 --> T16
  T15 --> T16
  T3 --> T18
  T2 --> T18
  T4 --> T18
  T16 --> T18
  T17 --> T18
  T6 --> T18
  T15 --> T18
  T7 --> T18
  T8 --> T18
  T9 --> T18
  T10 --> T18
  T2 --> T17
  T3 --> T17
  T0 --> T17
  T1 --> T17
  T4 --> T17
  T5 --> T17
  T6 --> T17
  T16 --> T17
  T15 --> T17
  T2 --> T3
  T5 --> T7
  T6 --> T7
  T5 --> T8
  T6 --> T8
  T5 --> T9
  T6 --> T9
  T5 --> T10
  T6 --> T10
  T5 --> T11
  T6 --> T11
  T7 --> T11
  T5 --> T12
  T6 --> T12
  T8 --> T12
  T5 --> T13
  T6 --> T13
  T9 --> T13
  T5 --> T14
  T6 --> T14
  T10 --> T14
  T11 --> T15
  T12 --> T15
  T13 --> T15
  T14 --> T15
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: publication"]:::step
  PS1["Step: verification"]:::step
  DS0["owasp_control_gaps<br/>appsec-review/owasp-control-gap/1<br/>(artifact_only)"]:::art
  PS0 --> DS0
  MCP0["MCP: coverage"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: query_dataset_inventory"]:::mcp
  DS0 --> MCP1
  DS1["owasp_documents<br/>appsec-review/owasp-workbench-result/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  DS1 --> MCP0
  DS1 --> MCP1
  DS2["owasp_model_receipts<br/>appsec-review/owasp-model-receipt/1<br/>(protected)"]:::art
  PS1 --> DS2
  DS2 --> MCP0
  DS2 --> MCP1
  DS3["owasp_workbench<br/>appsec-review/owasp-index-shard/1<br/>(indexed)"]:::idx
  PS0 --> DS3
  MCP2["MCP: query_owasp_workbench"]:::mcp
  DS3 --> MCP2
  MCP3["MCP: query_precomputed"]:::mcp
  DS3 --> MCP3
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `characterization` (2 tasks)

1. In `characterization.load_inputs`, require explicit run-owned fixture inputs only in
   qualification mode. Assessment rejects qualification fixtures and resolves declared `Job.consumes`
   `Artifact`s (`SOURCE_FILES`, `COMPONENTS`, `TAG_ASSIGNMENTS`, optional `ALTERNATE_CPG_INDEX`,
   and upstream `appsec-review/retrieval-index/2` SQLite shards) via `ctx.inputs(...)`,
   `ctx.read_json_inputs(...)`, and read-only `ctx.sqlite_inputs(...)` (`mode=ro&immutable=1`) from
   `jobs/<upstream>/*/current/out/<artifact>/`. `SOURCE_SELECTION` confines reads to the declared
   source view without relying on legacy manifest/read-receipt envelopes.
2. Select accepted components, source subjects and evidence at AAA repository scale
   (`max_discovery_files = 100000`, `max_tag_records = 500000`, `max_components = 10000`,
   `max_batches = 10000`). Record discovery, ownership, language, byte, subject and excerpt
   omissions without converting missing evidence into N/A.
3. Bind each source file to components (`jobs/project_sources.py`, `EvidenceResolver.path_owners`):
   - The accepted `.vcxproj`, `.vcproj`, `.csproj`, `.vbproj` and `.fsproj` manifests are read once and checked
     against their accepted hash; a changed manifest fails the job. Their source lists, including wildcards and
     imported `.vcxitems`, match accepted paths exactly, or without case when only one file fits.
   - A listed file belongs to every project that lists it. The closest folder's component also keeps it unless
     that component's own project states all its sources (CMake, SDK-style and package manifests do not).
   - An unlisted file belongs to every component with the closest root.
   - A file with neither is unassessed and counted in one limitation. Unreadable manifests and entries that use
     build macros, exclusions or unavailable imported files are counted too.
   - A tag or index record marked `shared`, `ambiguous` or `unowned` takes the owners of its first-party source.
     It stays rejected when the source was excluded by disposition or is not in the accepted inventory.
   - Questions about log lines get the possible definitions of the log macros, or the ones the compiler recorded. A
     macro never removes a question.
4. Read each component's sources in this order: supported language, indexed subject, accepted review-priority
   rank, path. Files left unread at `max_discovery_bytes` (per component) are counted in one limitation. An index
   location that ends after its hash-verified source is omitted and counted; one that names other source bytes
   fails the job, because it means mixed or altered publications.
   - `max_evidence_per_component` is shared between the files that were read: one subject per file in that
     order, then a second per file, until the cap is used. Omitted subjects are counted exactly.
   - `instantiate` keeps at most `max_subjects_per_control` of the subjects its recognizer finds for a control,
     also one per file first, in the same file order.
   - A host with very large components can raise `max_discovery_bytes`, `max_discovery_files`,
     `max_evidence_per_component` and `max_tag_records` in its untracked `APPSEC_REVIEW_EXCLUSIONS_FILE`, also
     for a run that already started. Raise the first and third together: more bytes alone mostly add omissions.
     The same file can lower `max_batches` for a small trial, which is then spread over the control chapters and
     the components, or name the batches of a trial in `only_batches`, and set `control_groups.low_effort`, `.medium_effort`
     (`full`, `sample` or `off`) and `.sample_share`. It cannot reduce the high group. What is not asked stays recorded
     as not assessed.
5. In `characterization.classify_components`, derive roles from accepted metadata and eligible
   routing tags. Retain ambiguity when unresolved. The handler does not pass the helper's optional
   inference callback; component classification is deterministic here.
   - A first-party library with no target class, or only `target:library`, takes the classes of the programs that
     contain it (`owasp_workbench/linked_classes.py`). Containment is read from the accepted CMake, Make, Automake
     and Visual Studio build files and from recorded build links, through libraries that link libraries. Each
     inherited class cites the program and the build facts (basis `inherited`).
   - A test or tool program hands down only its own class. A library that no build fact puts into a program with a
     class stays `cannot_determine`, and the reason says so. Third-party components take no class this way.
     The tags of collation are not changed, so jobs that read those directly do not see an inherited class.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `characterization.load_inputs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1222`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1222) |
| W1 | `characterization.classify_components` | **DET** | `1` / `application` | `characterization.load_inputs` | In-process / undeclared (`T-147`) · [`job.py#L1229`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1229) |

### Step 2: `standards_selection` (2 tasks)

1. In `standards_selection.ingest_catalogs`, load pinned standards and retain source identity,
   version and fixture limitations. Assessment mode refuses abridged qualification catalogs.
2. In `standards_selection.select_profiles`, select ASVS/MASVS controls under the frozen profile
   policy and retain the selection fingerprint; taxonomy/reference catalogs are not target proof.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `standards_selection.ingest_catalogs` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L1210`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1210) |
| W1 | `standards_selection.select_profiles` | **DET** | `1` / `application` | `standards_selection.ingest_catalogs` | In-process / undeclared (`T-147`) · [`job.py#L1216`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1216) |

### Step 3: `applicability` (1 task)

1. In `applicability.build_matrix`, create selected control/component rows with explicit reasons
   and citations. Positive N/A needs evidence; uncertain routing alone is not N/A.
2. In assessment mode require a reviewed versioned proof procedure and usable source subjects.
   Missing procedures and unavailable environment-bound runtime/manual adapters become
   `unsupported_missing_evidence`; source-supported routing uncertainty can remain conditional.
   A row whose control has no subject in the component says "not assessed: no function to assess" and is not sent
   to a model. It never means that no issue was found.
3. Retain the applicability fingerprint and outcome partition.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `applicability.build_matrix` | **DET** | `1` / `application` | `standards_selection.select_profiles`, `characterization.classify_components` | In-process / undeclared (`T-147`) · [`job.py#L1242`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1242) |

### Step 4: `batching` (2 tasks)

1. In `batching.partition_work`, group dispatchable rows by compatible control/domain/evidence
   and deterministic role/persona assignment under batch/component bounds.
2. In `batching.build_packages`, assemble subject-bound obligations, original evidence and
   prohibited conclusions. Retain subject/evidence omissions and pin the selected guidance bundle.
   Batches of components with an inherited class come after all others, so those keep their place and cell.
   Subjects come only from first-party sources (the T-165 `source_dispositions` table the loader
   copies into this job's settings, `config/first_party.py`); excluded vendored, SDK, generated and
   test files are a counted gap on the component.
3. At the inference seam (`owasp_workbench/batching.py`, run 2026-11-17-0003), the worker's request
   carries each evidence record, component context block and proof procedure once per batch, and rows
   reference them by `evidence_ids` and `procedure`. A request whose estimate exceeds the profile's
   `max_input_tokens` is split in halves down to one row; a lone row that still does not fit is trimmed
   tier by tier (`graph_context`, non-classifying `routing_context`, component limitations, source the
   assessor looked up, uncited evidence with linked callers and called checks last, excerpts) with a row gap that names the estimate and the limit. Trimmed material stays
   reachable only through the existing bounded expansion by identity; a row that cannot fit after every
   tier is not dispatched and says so (`input_budget`, estimate, limit).

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `batching.partition_work` | **DET** | `1` / `application` | `applicability.build_matrix` | In-process / undeclared (`T-147`) · [`job.py#L1257`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1257) |
| W4 | `batching.build_packages` | **DET** | `1` / `application` | `batching.partition_work`, `standards_selection.select_profiles`, `characterization.load_inputs`, `characterization.classify_components`, `applicability.build_matrix` | In-process / undeclared (`T-147`) · [`job.py#L1265`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1265) |

### Step 5: `validation` (4 tasks)

1. Assign batches deterministically by position modulo four to `validation.cell_01`,
   `validation.cell_02`, `validation.cell_03` and `validation.cell_04`.
2. Commission only the bounded admitted batch prefix. Every unlaunched batch still returns
   accounted unresolved rows with the explicit batch-cap reason.
   Subjectless batches do not consume the ready-batch budget or launch assessors/reviewers.
   Their `not_dispatched` outcomes are coverage dispositions, not worker failures; invocation
   guidance fingerprints include only actual dispatches or reused role-specific calls.
3. In assessment mode run the control assessor over supported obligations with bounded in-process
   evidence retrieval. Validate citations, subject scope and closed proposals. Missing evidence,
   failed worker or assumed prerequisites cannot yield a satisfied control.
4. In qualification mode use the synthetic path, retaining qualification-only status; it is not
   an alternate way to obtain assessed target evidence.

The [assessment flow](../../operations/owasp-control-assessment.md#assessment-flow) is `staged` by default:
consider, elaborate, gather evidence, assess, conclude. Set `review_flow = "direct"` for
the previous retrieve/final protocol. The verifier uses the same configured flow from scratch.
In the direct flow the assessor gets `max_assessor_rounds` rounds per part (2 by default) and the reviewer
`max_turns`. The last round is announced and accepts only verdicts. An answer that still asks for source gets one
more turn that asks for the verdicts; if that fails too, the part ends as `round_limit`, its rows stay
`cannot_verify` with a named gap and the batch ends as `incomplete`. The staged flow says the same in its assess and
conclude stages, and treats a request for source in the conclusion the same way. An answer that calls source missing which the
request may read is held back once: the source is read (retrieval records carry `reason: named_as_missing`) and the
verdicts are asked for again, also after the last round. In the staged flow this happens between assess and conclude.
Both staged roles use `settings.max_text_chars` for questions, criteria and assessment bases.
Conclusions must cite assessed references in `supporting` for `satisfied` and `not_applicable` (the question does
not fit the code it names) and `contradictory` for `not_satisfied`, or narrow to `cannot_verify`. A malformed turn
retries the same stage; the published workbench's `telemetry[].attempts` counts individual
attempts, whereas producer gaps are not a one-to-one record of failed turns.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `validation.cell_01` | **DET** | `1` / `owasp_validator` | `batching.partition_work`, `batching.build_packages` | In-process / undeclared (`T-147`) · [`job.py#L1310`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1310) |
| W5 | `validation.cell_02` | **DET** | `1` / `owasp_validator` | `batching.partition_work`, `batching.build_packages` | In-process / undeclared (`T-147`) · [`job.py#L1310`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1310) |
| W5 | `validation.cell_03` | **DET** | `1` / `owasp_validator` | `batching.partition_work`, `batching.build_packages` | In-process / undeclared (`T-147`) · [`job.py#L1310`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1310) |
| W5 | `validation.cell_04` | **DET** | `1` / `owasp_validator` | `batching.partition_work`, `batching.build_packages` | In-process / undeclared (`T-147`) · [`job.py#L1310`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L1310) |

### Step 6: `verification` (5 tasks)

1. In `verification.cell_01` to `verification.cell_04`, and then in `verification.independent_review`,
   start a fresh reviewer context with original evidence and obligations and the source the worker looked up
   (at most a quarter of the reviewer's input limit), not the worker's answer or transcript. Each verification cell takes the batches of the validation cell with the same number,
   and only those that need an independent review. Every `satisfied` or `not_satisfied` answer is reviewed;
   of the obligations without a verdict, only the share `cannot_verify_review_share` (0 by default) is. The
   others stay `cannot_verify`, and `coverage.unreviewed_cannot_verify_obligations` counts them.
2. Resolve and validate both sets of proof obligations. A `satisfied` or `not_applicable` proposal requires agreeing
   independent assessment; otherwise downgrade it to `cannot_verify`. With `failure_verifier_profile`, an obligation
   the assessor calls `not_satisfied` is asked once more of that model, without any earlier answer, and is a
   verified failure only when it agrees. If neither it nor the reviewer agrees, the obligation is `cannot_verify` and
   the claim stays as a lead.
3. Preserve disagreements and adverse hypotheses separately. Observation state is provisional/
   awaiting verification, not an inference-review confirmed finding. Retain worker/reviewer
   attempt and reuse counts, citations and unresolved obligations.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `verification.cell_01` | **LLM** | `1` / `owasp_verification` | `batching.partition_work`, `batching.build_packages`, `validation.cell_01` | In-process / undeclared (`T-147`) · [`job.py#L2151`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2151) |
| W6 | `verification.cell_02` | **LLM** | `1` / `owasp_verification` | `batching.partition_work`, `batching.build_packages`, `validation.cell_02` | In-process / undeclared (`T-147`) · [`job.py#L2151`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2151) |
| W6 | `verification.cell_03` | **LLM** | `1` / `owasp_verification` | `batching.partition_work`, `batching.build_packages`, `validation.cell_03` | In-process / undeclared (`T-147`) · [`job.py#L2151`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2151) |
| W6 | `verification.cell_04` | **LLM** | `1` / `owasp_verification` | `batching.partition_work`, `batching.build_packages`, `validation.cell_04` | In-process / undeclared (`T-147`) · [`job.py#L2151`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2151) |
| W7 | `verification.independent_review` | **LLM** | `1` / `owasp_verification` | `verification.cell_01`, `verification.cell_02`, `verification.cell_03`, `verification.cell_04` | In-process / undeclared (`T-147`) · [`job.py#L2215`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2215) |

### Step 7: `join` (1 task)

1. In `join.deterministic_join`, require one terminal result per dispatchable applicability row,
   no duplicate/out-of-selection results, and none for nondispatchable rows.
2. Preserve applicability, execution, control status, verification, coverage, observations and
   limitations as separate fields. Do not equate completion with satisfaction.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W8 | `join.deterministic_join` | **DET** | `1` / `owasp_verification` | `applicability.build_matrix`, `verification.independent_review` | In-process / undeclared (`T-147`) · [`job.py#L2276`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2276) |

### Step 8: `publication` (2 tasks)

1. In `publication.publish_indexes`, bind standards, selection, classifications, applicability,
   batches, retrieval/configuration, guidance, model and parser identities.
2. Write immutable SQLite shards (`owasp_workbench.sqlite` and domain shards) into
   `jobs/job_owasp_control_assessment/default/attempt_<NNNN>/out/owasp_workbench/`, with
   `owasp-workbench-manifest.json` in `out/owasp_documents/` binding resolved upstream `Artifact`
   digests.
3. In `publication.publish_handoff`, write `out/owasp_documents/` with exact selected/joined
   accounting, catalog/selected/dispatched/assessed/reviewed/unresolved coverage counts and model
   telemetry, retain protected model receipts in `out/owasp_model_receipts/`, and write the
   control-gap projection to `out/owasp_control_gaps/owasp-control-gaps.json`. Stream scoped
   `appsec-review/producer-gap/1` records to `gaps.jsonl`, seal `attempt_<NNNN>` read-only
   (`chmod a-w`), write `<16 KB` `status.json` (`appsec-review/instance-status/1`), and atomically
   flip `jobs/job_owasp_control_assessment/default/current -> attempt_<NNNN>`. Typed
   `coverage_disposition` is partial for unresolved applicability/coverage, `cannot_verify`,
   declared gaps or failed cells, and configured `parser_versions` must match implemented rule
   versions before assessment starts.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W9 | `publication.publish_indexes` | **INDEX** | `1` / `application` | `standards_selection.ingest_catalogs`, `standards_selection.select_profiles`, `characterization.load_inputs`, `characterization.classify_components`, `applicability.build_matrix`, `batching.partition_work`, `batching.build_packages`, `join.deterministic_join`, `verification.independent_review` | In-process / undeclared (`T-147`) · [`job.py#L2288`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2288) |
| W10 | `publication.publish_handoff` | **SEAL** | `1` / `application` | `standards_selection.select_profiles`, `standards_selection.ingest_catalogs`, `applicability.build_matrix`, `join.deterministic_join`, `publication.publish_indexes`, `batching.build_packages`, `verification.independent_review`, `validation.cell_01`, `validation.cell_02`, `validation.cell_03`, `validation.cell_04` | In-process / undeclared (`T-147`) · [`job.py#L2361`](../../../src/appsec_review/jobs/job_owasp_control_assessment/job.py#L2361) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | `required` | `reject` |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_security_tagging` | `tag_assignments` | `appsec-review/tag-assignment/1` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `owasp_control_gaps` | `publication` | `appsec-review/owasp-control-gap/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `owasp_documents` | `publication` | `appsec-review/owasp-workbench-result/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |
| `owasp_model_receipts` | `verification` | `appsec-review/owasp-model-receipt/1` | `protected` | — | `coverage`, `query_dataset_inventory` |
| `owasp_workbench` | `publication` | `appsec-review/owasp-index-shard/1` | `indexed` | `standards`, `component-classification`, `applicability`, `validation-work`, `control-result`, `finding-package` | `query_owasp_workbench`, `query_precomputed` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `asvs_level` | `2` |
| `dynamic_authorized` | `false` |
| `enabled` | `true` |
| `high_reasoning_tokens_per_subject` | `1250` |
| `masvs_profile` | `L2` |
| `max_batch_size` | `12` |
| `max_batches` | `10000` |
| `max_citations` | `24` |
| `max_components` | `10000` |
| `max_components_per_batch` | `5` |
| `max_discovery_bytes` | `8388608` |
| `max_discovery_files` | `100000` |
| `max_evidence_per_component` | `60` |
| `max_hypotheses` | `8` |
| `max_list_items` | `40` |
| `max_obligations_per_batch` | `48` |
| `max_queries` | `12` |
| `max_requests_per_turn` | `24` |
| `max_source_lines` | `120` |
| `max_subjects_per_control` | `8` |
| `max_tag_records` | `500000` |
| `max_text_chars` | `8000` |
| `max_turns` | `4` |
| `min_requests_per_turn` | `1` |

### Model Usage & Guidance

Only [control_assessor](../../generated/guidance.md#roles-control_assessor) and
[independent_reviewer](../../generated/guidance.md#roles-independent_reviewer) are model-dispatched
here. The deterministic domain mapping selects from
[authentication_session](../../generated/guidance.md#personas-authentication_session),
[authorization_access_control](../../generated/guidance.md#personas-authorization_access_control),
[cryptography_data_protection](../../generated/guidance.md#personas-cryptography_data_protection),
[api_web](../../generated/guidance.md#personas-api_web), [mobile_platform](../../generated/guidance.md#personas-mobile_platform),
[build_supply_chain](../../generated/guidance.md#personas-build_supply_chain) and
[deployment_operations](../../generated/guidance.md#personas-deployment_operations), or no mapped
persona. These viewpoints focus the supplied obligation, not the evidence grant. Classification,
applicability, evidence validation and final joining remain deterministic. See
[worker contracts](../../architecture/worker-prompt-contracts.md#dispatch-inventory) and
[guidance provenance](../../architecture/guidance-procedures.md#selection-and-provenance).

### Epistemic Gaps & Fail Gates

This workbench retains domain strings in row results, evidence, limitations and the result artifact.
At the job boundary `_control_gaps` streams scoped `appsec-review/producer-gap/1` records into
`jobs/job_owasp_control_assessment/default/attempt_<NNNN>/gaps.jsonl` with `producer_reported_gap`
and default nonretryable metadata; nonretryable is not advisory. Inspect both `gaps.jsonl` /
`status.json` (`appsec-review/instance-status/1`) under [job interchange](../../architecture/job-interchange.md)
and the bound workbench result in `out/owasp_documents/` and `out/owasp_control_gaps/`.

A step that faults is retried once. A second fault of the same step fails the job (`Job.stop_on_fault`):
nothing is sealed as `current`, and no job that needs its results starts. Independent jobs, also paid ones, go on. A batch that failed
through the machine or our own code, not through a model answer, faults its step too. Fix the cause and restart
the same run ([recovery runbook](../../operations/recovery-repair.md#a-step-that-fails-twice)).

| Actual reason family | Scope and cost |
| --- | --- |
| Pinned abridged fixture; synthetic qualification input | Standards/input mode cannot establish customer target safety. Assessment rejects fixtures. |
| Unresolved component purpose/trust role or applicability | Component/control routing remains uncertain. |
| No reviewed versioned proof procedure; dynamic/runtime/manual evidence not authorized or no accepted environment-bound adapter | Control dimension unsupported, not satisfied or N/A by absence. |
| Discovery scan/file/byte caps; ambiguous/conflicting/unresolved ownership or location (a source belongs to every accepted Visual Studio project that lists it, otherwise to every component with the closest root, and is assessed under each); unsupported language; Python parse failure; subject/evidence bounds | Named component/file/subject population omitted, with known or explicitly unknown counts. |
| Source lines outside the subject, excerpt/character caps, structured metadata and routing-only evidence notices | The evidence establishes only its stated scope; tags/priority/graph context are not control proof. |
| Worker failed; `batch not launched: max_batches cap; row remains accounted and unresolved`, or `not in only_batches` in place of `max_batches cap` | Failed or unasked batch still needs terminal rows. |
| `worker: <status>`, `reviewer: <status>` | Missing evidence, transport, timeout, invalid answer or bounded protocol failure; inspect the retained model receipt. |
| `worker: round_limit, it still asked for source after N round(s) and gave no verdict` | The assessor asked for source in its last round and again when asked for the verdicts; the affected obligations stay `cannot_verify`. |
| `reviewer: N obligation(s) that the assessor could not verify were not selected for independent review` | `cannot_verify_review_share` left them out; they stay `cannot_verify`. |
| `verifiers disagree: ...` | The two verifiers of a failure answered differently, or the second could not decide. The failure is not verified; both reasons are on the obligation. |
| `failure claimed by one model: ...`, `failure claimed by one maker: ...` | Only the assessor failed the obligation, or only it and a reviewer model of the same maker; no model of another maker confirmed it. The first one also stands where the maker of the assessor's model is not known. It is open, and the claim is a lead in the state `assessor_only`. |
| `only one of two verifiers answered: ...` | The second verifier of a failure gave no valid answer, or a model that is not independent answered. The failure is not verified. |
| `N question(s) hold only with a build option or runtime setting as shipped; ...` | Both models found the code right only while a named switch keeps its shipped value (`depends_on_switch`). The row is no pass; check who can change the switch. |
| `source looked up for these questions did not fit in this review and is not in it: <path> lines a-b, for ...` | The reviewer judged these questions without that source. |
| `code for this question was only given as possibly what is meant: ...` | The code was found by its name or by a link in the text, and no call proves it. The question can't pass, also if the answer doesn't name the code. |
| `code for this question was not given in full: ...` | The code is cut, had no room or can't be read, or only its declaration was found. Read it in the source. |
| `the code depends on a switch, and the answer does not say so: ...` | Check the value of the switch and who can change it. |
| `a limitation of this answer reports a flaw of the asked kind in the asked function: ...` | The answer passes the function and speaks of a flaw of the same kind. It stays `cannot_verify`, also when the text plays the flaw down; read the quoted text. |
| `a limitation of this answer speaks of a flaw, and it is not clear that it means something else: ...` | The answer passes the function and mentions another kind of flaw without setting it apart from the question. It stays `cannot_verify` so that the flaw isn't lost. |
| `a limitation of this answer names a condition that is not shown to hold: ...`, `the rationale of this answer names ...` | The pass holds only under the quoted condition. Check the condition in the source. |
| `not assessed: the first pass found nothing here that the control applies to` | `first_pass_profile` names a cheaper model and it set the question aside; the obligation's `not_asked` has its reason. Nothing was assessed; this is not a clean result. |
| `not assessed: the settings do not ask controls of the ? group`, `not assessed: outside the ? share that is asked of the ? group` | `control_groups` leaves the question out; the obligation's `not_asked` names the group. Nothing was assessed; this is not a clean result. |
| `not assessed: no function to assess` | The component has no function this control's procedure can judge. Nothing was assessed; this is not a clean result. |
| `component target class is unresolved: collation assigned no target tag, and ...` | No program with a class is known to contain the component; the text names the programs that contain it without having a class. |
| `model did not return this obligation` or the unsupported obligation's own reason | Exact obligation remains unassessed. |
| Authentic evidence does not concern the named subject; incomplete/redacted/ambiguous evidence; complete function does not resolve external authorization policy/middleware/identity/guard prerequisites | Citation-check reasons are retained with their exception type. A genuine location does not establish a different subject or a missing control prerequisite. |
| Material prerequisites assumed/requested; satisfied proposal has unresolved proof requirements; adverse proposal lacks subject-bound contradiction evidence | Proposition is downgraded to `cannot_verify`. |
| Material obligations unresolved; admissible evidence conflict; elevated observation lacks independent verification | No safe/unsafe conclusion; dissent and provisional observations remain visible. |
| Source procedures establish only named subjects; runtime/manual ingestion and live-model efficacy are separate unpassed gates | Standing result limitations, not claims that those checks ran. |

Duplicate/missing join rows, bad accepted hashes, incompatible modes and schema violations fail
the job; they are not successful coverage. Check the real target and the walk's expected cause
list before accepting any coverage cost. [T-001](../../TODO.md) names the remaining language/control,
environment-bound runtime/manual and live-model efficacy acceptance work; catalog completeness
does not close it.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare pinned standards/profile selection, resolved `jobs/<upstream>/*/current/out/`
   `Artifact` digests, component citations and mode with the claim and result. Record all discovery/
   subject/batch bounds and confirm qualification inputs were not admitted to assessment.
2. **B. Independent comparison:** Independently count selected catalog controls and component/
   control row identities. Reconcile dispatchable, nondispatchable, capped and joined rows exactly
   once; compare subject spans and evidence hashes with accepted sources. Separately count
   worker attempts, independent-review attempts, satisfied/adverse/unresolved obligations and
   lead-eligible provisional observations.
3. **C. Gaps:** Group `gaps.jsonl` (`appsec-review/producer-gap/1`) records and reconcile the bound
   result's row/evidence/standing limitations without double counting. Record unknown omitted-subject
   counts honestly, distinguish routing N/A from unsupported evidence, and stop on unexpected causes.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   catalog/selection, row IDs, subject fingerprints, model receipts and coverage partitions under
   `jobs/job_owasp_control_assessment/default/current/out/`. Qualification and assessment baselines
   are not interchangeable.

### Resume & Invalidation

Each execution runs as an atomic whole-job attempt inside a fresh
`jobs/job_owasp_control_assessment/default/attempt_<NNNN>/` directory without salvaging partial
batches or unit checkpoints from prior attempts. Within-attempt receipts bind mode, per-component
semantic packages, guidance hash, model policy, result-rule and parser versions and typed
limits, revalidating every cited reference before sealing `attempt_<NNNN>` read-only (`chmod a-w`)
and atomically flipping `current -> attempt_<NNNN>`. The six values in the `parser_versions` table
must equal the versions the code has, or the job stops. Model answers recorded earlier can be used
again when that is switched on; see
[reusing paid answers](../../operations/recovery-repair.md#reusing-paid-answers-after-a-restart).

Running `--restart-from-job` on `job_owasp_control_assessment` or any upstream producer invokes
`prepare_topological_restart`, unlinking `current` on `job_owasp_control_assessment` and its
transitive descendants while preserving historical `attempt_<NNNN>` directories for forensics and
retaining valid upstream `*/current` outputs. See
[jobs and runtime](../../architecture/jobs-and-runtime.md), [recovery and repair](../../operations/recovery-repair.md),
[job-local operational tuning](../../operations/job-tuning.md) and [owasp-control-assessment](../../operations/owasp-control-assessment.md).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/acceptance/job_owasp_control_assessment/test_subject_selection.py` |
| `integration` | `tests/integration/job_owasp_control_assessment/test_subject_selection.py`<br>`tests/integration/job_owasp_control_assessment/test_dagster_owasp_workbench.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_owasp_control_assessment/test_audit_assessment.py`<br>`tests/unit/job_owasp_control_assessment/test_audit_publication.py`<br>`tests/unit/job_owasp_control_assessment/test_c_subjects.py`<br>`tests/unit/job_owasp_control_assessment/test_closure.py`<br>`tests/unit/job_owasp_control_assessment/test_control_roles.py`<br>`tests/unit/job_owasp_control_assessment/test_network_service_class.py`<br>`tests/unit/job_owasp_control_assessment/test_tag_discovery.py`<br>`tests/unit/job_owasp_control_assessment/test_parser_versions.py`<br>`tests/unit/job_owasp_control_assessment/test_request_batching.py`<br>`tests/unit/job_owasp_control_assessment/test_staged_review.py`<br>`tests/unit/job_owasp_control_assessment/test_contract.py`<br>`tests/unit/job_owasp_control_assessment/test_discovery_boundaries.py`<br>`tests/unit/job_owasp_control_assessment/test_package_projection.py`<br>`tests/unit/job_owasp_control_assessment/test_subject_acceptance.py`<br>`tests/unit/job_owasp_control_assessment/test_subject_selection.py`<br>`tests/unit/job_owasp_control_assessment/test_subject_settings.py`<br>`tests/unit/job_owasp_control_assessment/test_target_class.py`<br>`tests/unit/job_owasp_control_assessment/test_target_class_job.py`<br>`tests/test_owasp_assessment_job.py`<br>`tests/test_owasp_catalog_integrity.py`<br>`tests/test_owasp_downstream.py`<br>`tests/test_owasp_evidence_binding.py`<br>`tests/test_owasp_indexes.py`<br>`tests/test_owasp_proof_procedures.py`<br>`tests/test_owasp_telemetry.py`<br>`tests/test_owasp_workbench.py`<br>`tests/orchestration/dagster/test_owasp_workbench.py`<br>`tests/test_analyzer_attempt_scopes.py` |
