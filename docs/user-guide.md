---
title: "User guide"
kind: "operations"
subsystem: "overview"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# appsec-review User Guide

`appsec-review` is an evidence-backed, multi-language application-security review platform that
combines isolated container builds, static and compiled program analysis, Lean 4 formalization and
forked finding verification, bounded model checking, binary decompilation, supply-chain
reachability, automated threat modeling, OWASP ASVS control assessment, and adversarial multi-agent
AI inference into one deterministic, auditable pipeline.

Every published finding, negative disposition, proof-of-concept test fixture, remediation patch,
and coverage gap is bound to immutable run-owned artifacts under `runs/<run-id>/`. Missing,
skipped, or failed coverage is recorded as a named gap—never reported as a clean result.

- **Prefer a printable PDF?** Read the **[User Guide PDF (`docs/user-guide.pdf`)](user-guide.pdf)**
  (source: [`docs/user-guide.tex`](user-guide.tex); rebuild via
  [`scripts/build-user-guide.sh`](../scripts/build-user-guide.sh)) alongside the
  **[Developer Guide PDF (`docs/developer-guide.pdf`)](developer-guide.pdf)**.
- **New to the pipeline?** Start with [Section 1](#1-what-appsec-review-is-and-what-problem-it-solves)
  and the one-page [executive overview](overview.md).
- **Setting up a host for the first time?** Jump to [Section 5: Operator Day-1 Setup](#5-operator-day-1-setup-guide).
- **Launching, monitoring, or recovering a review?** Jump to [Section 6: Operator Day-2 Operations](#6-operator-day-2-operations-running-monitoring-and-recovering-reviews).
- **Triaging deliverables as an engineering team?** Jump to [Section 7: Reading Deliverables](#7-reading-deliverables-as-an-engineering-and-security-team).

---

## Contents

1. [What `appsec-review` Is and What Problem It Solves](#1-what-appsec-review-is-and-what-problem-it-solves)
2. [System Architecture and Pipeline Walkthrough](#2-system-architecture-and-pipeline-walkthrough)
3. [Complete Tooling, Container, and Language Reference](#3-complete-tooling-container-and-language-reference)
4. [Runtime Model Profiles and Selection Guide](#4-runtime-model-profiles-and-selection-guide)
5. [Operator Day-1 Setup Guide](#5-operator-day-1-setup-guide)
6. [Operator Day-2 Operations: Running, Monitoring, and Recovering Reviews](#6-operator-day-2-operations-running-monitoring-and-recovering-reviews)
7. [Reading Deliverables as an Engineering and Security Team](#7-reading-deliverables-as-an-engineering-and-security-team)

---

## 1. What `appsec-review` Is and What Problem It Solves

### Why Conventional Security Automation Fails

Engineering and security teams face two opposite failure modes when reviewing large codebases:

1. **Unfiltered scanner output produces high false-positive volume while missing design and logic
   defects.** Pattern scanners flag syntactic sinks without proving attacker control,
   cross-procedural reachability, or missing dominating guards. Static rules also do not detect
   broken authorization
   invariants, specification-versus-handler drift, stateful protocol confusion, and multi-step
   trust-boundary violations.
2. **Unconstrained LLM code chat hallucinates and fails silently.** Pointing a general-purpose
   coding agent at a repository invites ungrounded claims, prompt injection from untrusted target
   comments or docs, cherry-picked confirmation bias, inability to see compiler-expanded macros or
   build-selected translation units, and silent omissions whenever context budgets run out.

### How `appsec-review` Solves Both

`appsec-review` replaces scanner dumps and free-form chat with six enforced architectural
mechanisms:

| Guarantee | How It Works in Code | Reference |
| --- | --- | --- |
| **1. Build- and graph-grounded indexing** | Isolated container builds capture exact compiler invocations, link topologies, Clang ASTs, LLVM IR, DWARF/PDB debug symbols, Ghidra pseudo-C, CodeQL relational exports, and universal Tree-sitter AST/CFG + Alternate CPG slices into bounded SQLite/FTS5 shards (`RetrievalCore`). Model workers query typed indices in-process and never scan raw target checkouts unconstrained. | [Acquisition & build](architecture/target-acquisition-and-build.md), [Code intelligence](architecture/code-intelligence.md) |
| **2. Explicit R5 predicate proof & R6 blind verification** | Every candidate vulnerability must resolve six explicit predicates (`affected_construct`, `attacker_input_control`, `source_to_sink_reachability`, `missing_or_ineffective_guard`, `configuration_enables`, `security_impact`) to hash-verified source lines or run-owned tool artifacts. A fresh, session-isolated `independent_verifier`—checked byte-for-byte under R6 so its prompt contains zero Red/Blue/Club prose, votes, or actor IDs—independently queries the index before pure deterministic Python R5 rules (`adjudication-rules/1`) assign the claim state. | [Inference review](architecture/inference-security-review.md), [Review protocol](architecture/review-judge-and-poc.md) |
| **3. Adversarial Blue falsification** | Dedicated `blue_team_refuter` workers (`blue_control` searching for dominating guards/sanitizers and `blue_reachability` searching for dead-code or build-configuration breaks) actively attempt to falsify every proposed claim before confirmation. | [Review inference & guidance](architecture/review-inference-and-guidance.md) |
| **4. SAST-blind Independent Hunt Club** | `job_independent_review_club` dissects first-party modules with `sast_blind = true` (zero scanner alerts or lead hints). An `outside_in` caller-contract reader and a specialist `inside_out` state/invariant reader record cryptographically sealed observations (`appsec-review/independent-club-observation/1`) **before** any peer exchange, reconcile through a Team Lead, face an embedded Blue challenger (with no veto), and hand neutral predicate propositions to the blind verifier. | [Independent Review Club](architecture/independent-review-club.md) |
| **5. Named coverage gaps—never "clean" from silence** | Missing tool images, uncompiled modules, disabled scanners, expired deadlines, or rejected model routes emit structured `appsec-review/producer-gap/1` records to streaming `gaps.jsonl` and mark the instance `COMPLETED_WITH_GAPS`. Unmeasured posture axes remain `null` (**N/A**), never fabricated zero. | [Job interchange](architecture/job-interchange.md), [Runtime interchange](architecture/runtime-interchange.md) |
| **6. Write-once provenance, 3-retry response contracts & truth-audited deliverables** | Target repositories, retrieved docs, scanner output, and model responses are treated strictly as data—never instructions. Every structured LLM call across all model-calling jobs embeds an up-front `appsec-review/llm-response-contract/1` specification (`response_contract.py` + `enum_meanings.py` closed skeletons, per-enum meanings, and relational invariants) with a bounded 3-attempt validation-feedback repair loop ([LLM response remediation](architecture/llm-response-remediation.md)). Worker prompts assemble only registered runtime fragments hash-pinned under `runs/<run-id>/data/guidance/<bundle-sha256>/`, published job directories seal read-only (`chmod a-w`) via atomic `current -> attempt_<NNNN>` flips, and `reporting/suite/truth_audit.py` enforces zero placeholder/redaction-corruption drift and exact metrics parity across generated HTML reports. | [Worker prompt contracts](architecture/worker-prompt-contracts.md), [LLM response remediation](architecture/llm-response-remediation.md), [Signing](operations/signing.md) |

---

## 2. System Architecture and Pipeline Walkthrough

### Registered Job Inventory and Dispatch Boundaries

The central registry (`src/appsec_review/runtime/registry.py`) and typed configuration
([`appsec-review.toml`](../appsec-review.toml)) register **70 semantic jobs** across three dispatch
classes:

- **`review_graph` (68 jobs; 50 enabled by default, 18 opt-in):** Projected directly from
  each job's Python `Artifact` `PRODUCES`/`CONSUMES` declarations and `schedule_after` barriers
  into the composite `wave1_review` DAG (`src/appsec_review/orchestration/topology.py`), including
  asynchronous baseline `job_lean_formalization` and forked post-review
  `job_lean_finding_verification`, and `job_source_only_judgment`. Two legacy C/C++ graph producers—`job_cpg_analysis` (Joern CPG)
  and `job_svf_alias_analysis` (SVF pointer-alias sets)—ship with `enabled = false` because
  universal `job_tree_sitter_ast` CFGs and `job_code_graph_index` Alternate CPG synthesis cover the
  default graph; both remain available for opt-in seeded C/C++ runs. `job_cbmc_analysis` opts
  in via `--cbmc` or `APPSEC_REVIEW_CBMC=true`, and `job_esbmc_analysis`, the bounded checker for C and
  modern C++, via `--esbmc` or `APPSEC_REVIEW_ESBMC=true`. Ten opt-in jobs model the target's code in Lean and
  decide findings with it. They run Lean only on a fleet of servers, and
  [some things have to be ready](operations/job_lean_model_generation.md#before-you-switch-the-lean-jobs-on) before you
  switch them on:
  [Lean claim intake](operations/job_lean_claim_intake.md),
  [Lean model generation](operations/job_lean_model_generation.md),
  [Lean model comparison](operations/job_lean_correspondence.md),
  [Lean statement freezing](operations/job_lean_proposition_freeze.md),
  [Lean statement checking](operations/job_lean_statement_check.md),
  [Lean proofs of facts about objects](operations/job_lean_fact_proof.md),
  [Lean determination](operations/job_lean_determination.md),
  [saving Lean rounds](operations/job_lean_round_record.md),
  the [Lean coverage index](operations/job_lean_coverage_indexing.md) and the
  [Lean declaration history](operations/job_lean_history.md), which needs no fleet.
  `job_results_repository_push` sends the finished
  reports to a repository you configure ([guide](operations/job_results_repository_push.md)).
  [`job_library_reachability`](operations/job_library_reachability.md) finds the libraries inside a native
  product, looks up their known CVEs and traces who can reach the vulnerable functions. The same analysis also
  runs on a finished run with `scripts/library-reachability.sh`.
  [`job_memory_introspection`](operations/job_memory_introspection.md) maps the memory operations and allocators of C and
  C++ code. It makes no model calls, but compiles again what the compiled analysis did not keep.
  [`job_program_reachability`](operations/job_program_reachability.md) prepares, for each C++ database, what the check needs
  that decides which issues untrusted input can reach. The review stops before the paid part if that fails.
  [`job_input_route_index`](operations/job_input_route_index.md) makes from it an index of where outside input enters and what it
  gets to, which the reviewers look up.
  [`job_linked_binary_index`](operations/job_linked_binary_index.md) reads the linked binaries of a Windows build for it, and is off
  until the host has the image for it.
- **`internal_transaction` (1 job):** `job_build_iteration` executes bounded internal build-probe
  iterations on behalf of project build discovery rather than as a standalone top-level review node.
- **`maintenance` (1 job):** `job_third_party_data_sync` refreshes offline NVD, CISA KEV, OSV,
  EPSS, MITRE CWE/CAPEC/ATT&CK, Grype, and `cve-bin-tool` snapshots (nightly at `00:00 UTC` under
  Dagster or on demand via `appsec-review run job_third_party_data_sync --trigger manual`).

In Dagster (`src/appsec_review/orchestration/dagster/adapter.py`), the same contracts expose:

| Composite Dagster Job | Scope | When to Use |
| --- | --- | --- |
| `wave1_review` | All 50 enabled `review_graph` jobs through final gate, reports, dossiers, and OpenVEX | Standard end-to-end application security review |
| `wave1_collection` | Deterministic collection prefix ending at `job_review_data_indexing` (`collection_only`) | Build, static/formal/SCA analysis, threat modeling, OWASP workbench, and index assembly without running multi-agent inference review or post-review reporting |
| `project_build_review` | Gates + intake, catalog, build-env, planning, project/language builds, artifact & debug-symbol indexing, artifact security | Validating target build capture and binary artifact extraction before a full review |
| `ci_configuration_review` | Gates + intake, catalog, and `job_ci_configuration_analysis` | Fast standalone CI/CD workflow and pipeline posture review |
| `wave1_error_state` | Failure-sensor companion that finalizes run-level error telemetry when a graph aborts | Automatic operational telemetry |

### End-to-End Pipeline Flow

```mermaid
flowchart TB
  subgraph S1["Stage 1: Gates, Acquisition & Intake"]
    mc["job_model_connectivity"] --> ipv["job_image_pin_verification"]
    ipv --> acq["job_target_acquisition"]
    acq --> in["job_review_intake"]
  end

  subgraph S2["Stage 2: Catalog, Planning & Multi-Language Isolated Builds"]
    in --> cat["job_target_catalog"]
    cat --> hist["job_source_history_analysis"]
    cat --> benv["job_build_environment_analysis"]
    cat --> ci["job_ci_configuration_analysis"]
    benv --> plan["job_target_analysis_plan"]
    hist --> plan
    ci --> plan
    plan --> pb["job_project_build (+ job_build_iteration)"]
    pb --> lb["job_language_build"]
    lb --> san["job_sanitizer_build (ASan/UBSan)"]
    lb --> aidx["job_artifact_indexing"]
    aidx --> dbg["job_debug_symbol_indexing (DWARF/PDB)"]
    aidx --> cov["job_test_coverage / job_profile_data"]
  end

  subgraph S3["Stage 3: Static, Compiled, Formal, Binary & Supply-Chain Producers"]
    lb --> ts["job_tree_sitter_ast (AST + CFG)"]
    ts --> chg["job_change_context_analysis"]
    hist --> chg
    plan --> ev["job_evidence_collection (SAST, Secrets, IaC, SBOM, OSV)"]
    aidx --> asec["job_artifact_security_analysis (Blint, cve-bin-tool)"]
    cat --> bin["job_binary_evidence_indexing (Ghidra pseudo-C)"]
    cat --> leanf["job_lean_formalization (async SHA-256 excerpt check + coverage.md + offline tool-lean .olean cache)"]
    leanf -. "Summary and coverage only" .-> histlean["job_lean_history (opt-in)"]
    authored["External assumptions and prior digests"] --> histlean
    histlean --> historyout["lean-history.json (metadata only)"]
    lb --> cpp["job_cpp_compiled_analysis (Clang AST, LLVM IR, Infer)"]
    cpp --> csa["job_clang_static_analysis (CSA + clang-tidy)"]
    cpp --> sym["job_cpp_symbol_index (clangd)"]
    cpp --> pbs["job_post_build_security_assessment"]
    aidx --> cql["job_codeql_analysis (9 languages, graph export per database)"]
    sym --> cql
    ts --> cql
    cql --> cbmc["job_cbmc_analysis (opt-in; seeded bounded model checking, C and C++98)"]
    cql --> esbmc["job_esbmc_analysis (seeded bounded model checking, C and modern C++)"]
    ev --> dep["job_dependency_intelligence (SPDX 2.3, split #define Native SBOM, Reachability)"]
    cpp --> dep
  end

  subgraph S4["Stage 4: Unified Graph, OWASP Workbench, Threat Model & Retrieval Index"]
    cql --> prio["job_review_prioritization"]
    ev --> prio
    dep --> prio
    prio --> cgi["job_code_graph_index (Code Graph + Alternate CPG)"]
    cgi --> tag["job_security_tagging"]
    tag --> owasp["job_owasp_control_assessment (ASVS 5.0.0 + FM-* -> MITRE)"]
    owasp --> tm["job_threat_model_generation (DFD + STRIDE + OTM/TM7/SVG)"]
    tm --> tmr["job_threat_model_report (async STRIDE + DFD PDF/HTML)"]
    tm --> rdi["job_review_data_indexing (RetrievalCore + validation_snapshot)"]
    cbmc --> rdi
    esbmc --> rdi
    san --> rdi
    rdi --> pkg["job_review_package_assembly"]
    pkg --> doc["job_document_issue_analysis (spec/doc drift)"]
  end

  subgraph S5["Stage 5: Three-Cohort Adversarial Inference Review"]
    doc --> club["job_independent_review_club (Cohort 1: SAST-blind Turn-0/1 -> seal -> streaming Blue & reanalysis -> handoff)"]
    doc --> isr["job_inference_security_review (Cohort 2: Lane A SAST + Cohort 3: Lane B Hunt || club_verification -> streaming Blue/Blind R6 Verifier -> R5/R3 Adjudication + Novel Club Promotion + Attack Chains)"]
    club --> isr
  end

  subgraph S6["Stage 6: Forked Lean Verification, Non-Executing PoC, Validated Remediation, Gate & Deliverables"]
    isr --> leanv["job_lean_finding_verification (forked lean_obligation_writer + tool-lean witnesses & SOURCE_PROPERTY_PROVEN / MODEL_PROVEN)"]
    leanf --> leanv
    isr -. "Findings" .-> intake["job_lean_claim_intake (opt-in)"]
    supplied["Vulnerability lists and SARIF files"] --> intake
    intake --> claimset["lean-claim-set.json (claims, no verdicts)"]
    claimset --> statements["job_lean_proposition_freeze (opt-in; statements, no proof search)"]
    statements --> stmtcheck["job_lean_statement_check (opt-in; does each statement match its finding?)"]
    stmtcheck --> factproof["job_lean_fact_proof (opt-in; what the code keeps true about its objects)"]
    factproof --> determine["job_lean_determination (opt-in; refuted, confirmed or undecided, with reasons)"]
    determine --> roundrec["job_lean_round_record (opt-in; saves the round for a later run)"]
    determine --> leanindex["job_lean_coverage_indexing (opt-in; what Lean covers, for you and the report jobs only)"]
    isr --> srcj["job_source_only_judgment (one blind verdict per finding from its text and the source; recorded only)"]
    isr --> poc["job_poc_generation (9-lang AST/policy-checked unit test + compile_check=true replay + slim reproducer)"]
    leanv --> poc
    isr --> remp["job_remediation_planning (4x parallel WireCodec-canonicalized exact byte-offset patches)"]
    remp --> remv["job_remediation_validation (4x parallel blinded unified-diff semantic review + offline syntax replay)"]
    poc --> dos["job_dossier_publication (4x parallel protected developer dossiers up to 128 MiB)"]
    remv --> dos
    isr --> dos
    leanv --> dos
    dos --> gate["job_final_publication_gate (single deterministic certification barrier)"]
    poc --> gate
    remv --> gate
    isr --> gate
    leanv --> gate
    srcj --> gate
    gate --> frep["job_final_report_publication (4x PDFs: Report v4 + truth_audit Workbench/Suite HTML + Candidate A/B/C + SARIF 2.1.0)"]
    leanv --> frep
    gate --> dfr["job_detailed_finding_report (3a taint / 3b fanout / 3c CFG via alternate_cpg + exe_viewer)"]
    leanv --> dfr
    gate --> vex["job_openvex_export (1x single-load affected-only OpenVEX + companion)"]
    frep --> push["job_results_repository_push (off by default: pushes the reports to a configured repository)"]
    dfr --> push
    vex --> push
  end
```

### Immutable On-Disk Run Layout (`appsec-review/immutable-directory/1`)

Every direct CLI or Dagster run writes to one self-contained directory under `runs/<run_id>/` using
atomic instance publication ([`docs/architecture/job-interchange.md`](architecture/job-interchange.md)):

```text
runs/<run_id>/
  run.json                            # appsec-review/run-metadata/1: target commit (null without one), config & image digests
  data/
    configuration/                    # Frozen resolved TOML config, active profile, and any repair revisions
    guidance/<bundle-sha256>/         # Hash-pinned runtime worker prompts & skill bundles
    logs/                             # pipeline.jsonl, telemetry/report/, copilot-routing-rejections/
    verification/                     # Optional post-run smoke-scorecard & cell-outcomes outputs
  jobs/<job_id>/<instance>/
    attempt_0001/
      <step>/<task>/                  # Internal task scratch, compiler execution receipts, model cell logs
      out/<artifact_name>/            # Published immutable JSON, JSONL, SQLite DBs, or directory clumps
      gaps.jsonl                      # Streaming appsec-review/producer-gap/1 records (O(1) memory)
      status.json                     # <16 KB summary (appsec-review/instance-status/1)
    current -> attempt_0001           # Atomic symlink flipped ONLY after fsync + read-only chmod seal
```

- **Write-once sealing:** On clean completion, `JobRunner` flushes `gaps.jsonl`, `fsync`s published
  outputs, seals files read-only (`chmod a-w` on files, `0555` on directories), writes `status.json`,
  and atomically flips `current -> attempt_<NNNN>`.
- **Consumer safety:** Downstream jobs resolve inputs exclusively through `JobContext` helpers
  (`inputs`, `require_inputs`, `read_json_inputs`, `read_first_json`, `iter_jsonl_inputs`,
  `sqlite_inputs`, `dir_inputs`, `upstream_statuses`, `iter_upstream_gaps`), which read only
  `jobs/<job_id>/*/current/out/<artifact_name>/` and never inspect unsealed `attempt_*` directories.

### Architecture & Posture Producers (Stage 4)

Before inference workers launch, Stage 4 builds explicit architectural and control maps over the
target:

- **OWASP ASVS 5.0.0 Control Workbench (`job_owasp_control_assessment`):** Evaluates applicable
  controls across pinned catalogs (**345 OWASP ASVS 5.0.0** controls, **24 MASVS** controls, **292
  MASTG** tests, and two 10-item risk catalogs). Each batch runs a `control_assessor` worker and a
  fresh blinded `independent_reviewer` over original indexed evidence. Controls map deterministically
  through the pinned `asvs-5.0.0-r2` crosswalk: **ASVS Control (`V*`) -> Failure Mode (`FM-*`) ->
  MITRE CWE -> CAPEC -> ATT&CK**. Unsatisfied or partially satisfied controls feed downstream
  hypothesis hunting and Club Turn-1 context without ever counting as direct vulnerability proof on
  their own.
- **Automated DFD & STRIDE Threat Model (`job_threat_model_generation`, `job_threat_model_report`):**
  Synthesizes component trust boundaries, entry points, data stores, and cross-boundary flows into
  structured JSON (`generated_dfd`, `generated_threat_model`), Open Threat Model (`generated_otm`),
  Microsoft Threat Modeling Tool `.tm7` (`generated_tm7`), SARIF, deterministic compound Sugiyama
  SVG views (`layout_dfd`), and rendered STRIDE reports.

### Three-Cohort Adversarial Inference Review (Stage 5)

`appsec-review` runs three distinct discovery cohorts that converge on one shared blind
verification and deterministic adjudication contract:

```text
  [Cohort 1: job_independent_review_club (SAST-blind; teams=6 in copilot-prod-hybrid)]
    Turn 0 (select_and_frame_area on astra) claims board area; Turn 1 injects DFD boundaries +
    ASVS -> FM-* -> MITRE crosswalk + peelf_dissection/1 module_binary_dissection
    +-- club_outside_in_reviewer (caller contracts, specs, trust boundaries) --+
    |                                                                          +--> Cryptographic Seal
    +-- club_inside_out_reviewer (specialist persona, state/memory/guards)  ---+    (before peer chat)
                                                                                         |
        NeutralVerifierProposition <-- CWE Base/Variant refine & cross-team dedup <-- club_team_lead
        + advisory club_blue_challenger (no veto) + depth-1 follow-up                 reconciliation
                  |
                  v
  +-----------------------------------------------------------------------------------------------+
  |                              job_inference_security_review                                    |
  |                                                                                               |
  |  [Cohort 2: Lane A (lead_review)]              [Cohort 3: Lane B (hunt_review)]               |
  |  Corroborated SAST, CodeQL, CSA, Infer,        hunt_planner + 19 specialist personas hunting  |
  |  ESBMC/CBMC, SCA reachability, CI + med/low    threat boundaries, OWASP gaps, doc drift &     |
  |  exploration reserve -> red_team_analyst       SAST-silent code (M* peelf rows + binary skill)|
  |                  |                                              |                             |
  |                  +----------------------+-----------------------+                             |
  |                                         v                                                     |
  |                     Selective 1-Hop Cross-File Round-2 Follow-Up                              |
  |                     (selective_followup_enabled: open obligations -> 1-hop index expansion)   |
  |                                         |                                                     |
  |                                         v                                                     |
  |                     Adversarial Falsification (blue_team_refuter)                             |
  |                     - blue_control: dominating guards & sanitizers                            |
  |                     - blue_reachability: dead code & config breaks                            |
  |                                         |                                                     |
  |                                         v                                                     |
  |                     Parallel Blind Predicate Verification (independent_verifier)              |
  |                     - Fresh session; R6 byte-checked against forbidden_markers                |
  |                     - Independently tests 6 predicates against RetrievalCore                  |
  |                     - Conflict-gated adjudication_judge (when="conflict", r3_tiebreak)        |
  |                                         |                                                     |
  |                                         v                                                     |
  |                     Deterministic R5 Adjudication (adjudication-rules/1)                      |
  |                     + Downstream Promotion of Novel Confirmed Club Findings                   |
  |                     + Attack-Chain Composition (composer -> refuter -> weakest_link_verifier) |
  +-----------------------------------------------------------------------------------------------+
```

- **The Six Security Predicates:**
  1. `affected_construct` — exact vulnerable code construct or dependency binding exists
  2. `attacker_input_control` — untrusted input reaches or influences the construct
  3. `source_to_sink_reachability` — feasible call/dataflow path connects entry to sink
  4. `missing_or_ineffective_guard` — no dominating validation, bounds check, or authz guard blocks the state
  5. `configuration_enables` — build/deployment configuration activates the vulnerable path
  6. `security_impact` — concrete confidentiality, integrity, availability, or boundary violation results
- **Deterministic R5 Table & Opt-In R3 Conflict Tie-Breaking (`src/appsec_review/review/adjudication.py`):**
  Evaluates complete direct warranted evidence relations—never vote counts or ungrounded opinions—in
  strict precedence order: `r1_duplicate` -> `r2_out_of_scope` -> `r3_unresolved_contradiction` ->
  `r4_direct_contradiction` (`not_reachable` or `not_exploitable_in_observed_configuration`) ->
  `r5_confirmed` -> `r6_supported` -> `r7_insufficient_evidence`. When a profile enables dual-gated
  conflict tie-breaking (`roles.adjudication_judge.when = "conflict"` and
  `r3_tiebreak_enabled = true` under `r3-verifier-judge-tiebreak/1`), `adjudication_judge` is
  convened only on contested predicates where direct support and direct contradiction coexist, and a
  unanimous evidence-citing judge side resolves the tie without letting judge prose create missing
  predicates.
- **SAST-Blind Club Refinements & Downstream Promotion:** `job_independent_review_club` refines
  umbrella MITRE Pillar/Class CWEs (such as `CWE-119`, `CWE-20`, `CWE-664`, `CWE-691`, `CWE-707`,
  `CWE-74`) into specific Base/Variant CWEs (`refine_club_proposition_cwe`), merges what
  several teams state in the same words (`propositions_deduplicated`), and hands neutral predicates
  to the parallelized blind `independent_verifier` bridge (`independent-club-verifier-bridge/1`).
  Novel Club findings that pass blind verification without duplicating Lane A/B claims are
  synthesized into hash-bound downstream packages (`appsec-review/independent-club-promoted-downstream/1`
  and `appsec-review/independent-club-promoted-relations/1`) so they flow through PoC generation,
  remediation planning/validation, dossiers, and `job_final_publication_gate`.
- **Streaming Stage Pipeline, Multi-Area Hunt & Global 3-Retry Response Contracts:** Claims stream
  through `CooperatingStagePipeline` and lock-free `AtomicMaildirSpool` across `job_independent_review_club`,
  Lane A (`lead_review`), and multi-area Lane B (`hunt_review`) units while overlapping
  `club_verification`, dynamic OWASP worker batching, and per-thread warm `CopilotClient` SDK
  daemons (`worker_scope()`). Every structured call across all model-calling jobs carries an
  up-front `appsec-review/llm-response-contract/1` specification (`compile_request_response_contract`
  in `response_contract.py` + per-enum semantic definitions in `enum_meanings.py`) and enters a
  bounded 3-attempt in-place validation-feedback loop (`[turn_limits].response_remediation_attempts = 3`;
  [architecture](architecture/llm-response-remediation.md)).
- **Multi-Finding Attack-Chain Composition (`chains.py`):** Across confirmed/supported
  findings of the vetted severities that a call path, a data flow, a shared object or a leak links
  ([which findings are paired](operations/inference-security-review.md#which-findings-are-paired)), and
  `derived_continuity = ["same_native_executable"]` (or configured continuity
  producers), `chain_composer` (`attack_chain_analyst`) proposes multi-step chains up to `max_links`
  (`6`), `chain_refuter` (`blue_team_refuter`) challenges edge continuity across the five continuity
  dimensions, and model-distinct `chain_weakest_link_verifier` (`independent_verifier`) verifies the
  weakest link before deterministic `attack-chain-continuity/2` grading.

### Lean 4 Formalization, Forked Finding Verification, Non-Executing PoC & Exact-Patch Remediation (Stage 6)

- **Tracking changes to external assumptions:** Use the [submission example and flow](operations/job_lean_history.md)
  to bind declaration IDs to baseline laws, modules and explicit dependencies. Keep each reviewed
  digest as `previous_sha256` for the next submission. Read `lean-history.json` for `current`,
  `stale`, `missing` or `unknown` metadata. This opt-in comparison does not replay proofs.
- **Supplying findings for Lean to decide:** Use the
  [list format and settings](operations/job_lean_claim_intake.md) to give a run a vulnerability list
  or SARIF file. This opt-in job collects claims and follows earlier ones to changed code. It doesn't
  decide them.
- **Modeling a component for Lean:** [Model generation](operations/job_lean_model_generation.md) is opt-in.
  It turns the C and C++ functions named in a component contract into Lean models, and lists their
  assumptions, the functions it could not model, and what changed since an earlier round.
- **Stating what each finding claims:** [Statement freezing](operations/job_lean_proposition_freeze.md) is
  opt-in. It gives each claim one Lean statement that compiles, or a reason why it has none. It fixes
  the statement before anything searches for a proof or a counterexample.
- **Checking what each statement says:** The [statement check](operations/job_lean_statement_check.md) is
  opt-in. A separate model answers whether each statement matches its finding, and whether the source
  supports each assumption. `appsec-review lean check-statement` asks the same questions outside a run.
- **Proving what the code keeps true:** [Facts about objects](operations/job_lean_fact_proof.md) is opt-in.
  Some findings can only be decided if the code never breaks a rule about an object. This job proves those
  rules once. It can take many hours, and its proofs stay when the next job is repeated.
- **Deciding each finding:** [Lean determination](operations/job_lean_determination.md) is opt-in. It
  searches for a failing input and then for a proof, and gives each claim one result with its reason,
  time and model use. Use it for measurement only while some models still disagree with their code.
- **Reading the decisions:** Open `lean-decisions.html` beside the final report. It has
  [every finding with its decision](operations/job_final_report_publication.md#lean-decisions), what each
  decision rests on and why the others are undecided.
- **Continuing after the code changed:** The [round record](operations/job_lean_round_record.md) is opt-in. It
  saves every claim with its result and evidence, and writes the settings with which a later run continues
  from there. That run keeps only what still holds.
- **Seeing what Lean covers:** The [Lean coverage index](operations/job_lean_coverage_indexing.md) is opt-in.
  After a run, ask `query_lean_coverage` which functions have a model and why others have none, which
  assumptions and decisions a finding rests on, and what the shipped programs really contain. Jobs that
  review findings or write Lean statements and proofs cannot read it.
- **Second Opinion From the Source Code Alone (`job_source_only_judgment`):**
  After the review, one AI per finding reads the text of the finding and the target's source code and answers
  *real*, *not real* or *can't tell*, with a reason and the source lines it rests on. It isn't told what any
  tool, reviewer or proof concluded, nor where the finding came from. The report shows this verdict beside the
  review's own and marks where the two differ; the run metrics count both. The verdict changes, removes and
  ranks nothing. The job is on by default; switch it off with `enabled = false` under
  `[jobs.job_source_only_judgment.settings]` ([operations page](operations/job_source_only_judgment.md)).
- **Baseline Lean 4 Formalization & Forked Finding Verification (`job_lean_formalization`, `job_lean_finding_verification`):**
  When a target contains a `formalization/` Lake study, `job_lean_formalization` runs asynchronously
  off the indexing critical path, verifying `check-sources.sh` SHA-256 source-excerpt digests in
  Python (never executing target shell scripts), parsing `coverage.md` (`Partial`/`Excluded`/`Unsupported`
  and `whole_value_model` vs `projection` fidelity), replaying `lake build` + `leanchecker` +
  `#print axioms` inside offline `tool-lean` (`2 CPU`, `4 GiB` RAM, `-M 3072`, `-T 200000`,
  pre-compiled stdlib + Mathlib `.olean` cache), and sealing `lean_build_cache` (`NOT_APPLICABLE`
  with zero overhead when absent). Post-review `job_lean_finding_verification` forks candidate and
  adjudicated findings through `lean_obligation_writer` and `tool-lean` under a 3-layer non-halting
  `COMPLETED_WITH_GAPS` fault barrier, producing `COUNTEREXAMPLE_CHECKED` concrete witnesses
  (`lean_finding_witnesses`) and distinguishing `SOURCE_PROPERTY_PROVEN` (`EXCERPT_SHA256_VERIFIED`
  whole-value theorems, zero `sorryAx`, no `native_decide`/`bv_decide`) from `MODEL_PROVEN`
  (`SOURCE_CORRESPONDENCE_ASSUMED`) projections so abstract models never cause false refutations
  ([architecture](architecture/lean-formalization-verification.md),
  [operations](operations/lean-formalization-verification.md)).
- **Proof-of-Concept Generation (`job_poc_generation`):** For judge-qualified `confirmed`/`supported`
  candidates (including promoted novel Club findings), `PocBrief` surfaces `compiled_functions` from
  `peelf_dissection/1`, and `poc_writer` authors a self-contained unit-test function (`poc_<name>`)
  paired with a safe negative-control function using only in-memory fixtures across nine supported
  languages (`cpp`, `java`, `javascript`, `python`, `ruby`, `go`, `csharp`, `rust`, `php`).
  `static_compile_check.py` (`appsec-review/poc-compile-check/2`) enforces non-execution, prohibited
  primitives, and Python `ast` syntax parsing; on compiled C/C++ units, Clang AST policy checks
  reject `main`, `#` directives inside bodies, unbounded loops, file/network/shell APIs, and
  unlisted symbols (`policy_denied`), and default-enabled `build.compile_check = true` compiles
  plain and `-fsanitize=address,undefined` object files with `--network none` and verifies symbol
  resolution via `nm`, then hashes and discards the `.o` files. **No generated PoC is ever linked
  into an executable or executed.**
- **Remediation Planning & Validation (`job_remediation_planning`, `job_remediation_validation`):**
  For `confirmed` findings only (`max_candidates = "all"`, `max_packages = 100000`,
  `max_source_bytes = 262144`), `remediation_writer` receives line-numbered multi-language workspace
  sources and `compiled_binary_facts` (`peelf_dissection/1`), while Python-local `WireCodec`
  canonicalizes edits into inert JSON byte-offset patches (`appsec-review/remediation-exact-patch/1`,
  pinned to each file's `before_sha256`, never a shell script) plus invariants, compatibility risks,
  and a regression specification. `job_remediation_validation` applies the edits in disposable
  run-owned copies and evaluates seven dimensions: `patch_applicability`, `policy`, blinded
  `semantic_review` (`remediation_reviewer`, which inspects a `WireCodec`-rendered unified diff and
  compact `E*` evidence aliases without seeing the writer's rationale), `static_checks` (9-language
  lexical/UTF-8/Python-AST/guard/sink checks), offline `build` (`native_syntax` `-fsyntax-only`
  replay comparing baseline vs patched exit codes), `regression_compile` (not performed), and
  `runtime_regression` (`not_performed_by_policy`). Validated patches report `build_checked` or
  `static_checked`—never "fixed" or runtime-verified.

---

## 3. Complete Tooling, Container, and Language Reference

### Container Image Catalog Overview

[`containers/catalog.toml`](../containers/catalog.toml) declares **69 entries** (**52 enabled runtime
images** across `base` (`4`), `buildenv` (`11`), and `tool` (`37`, including manual `tool-lean` and `tool-esbmc`),
plus **17 non-enabled migration and deferral entries** across `replacement` (`8`), `redesign` (`4`),
`build-asset` (`1`, `audit-doc-convert` deferred), and `retired` (`4`)), built networkless
(`--network none`) after hash-pinned asset verification via `containers/build.py`:

| Catalog Kind | Enabled Count | Entries & Role |
| --- | --- | --- |
| `base` | 4 | `base-ubuntu`, `base-python`, `base-php`, `base-jre` — pinned shared OS and language runtime bases |
| `buildenv` | 11 | `buildenv-native-toolchain`, `audit-buildenv-cpp`, `audit-buildenv-msvc`, `audit-buildenv-rust-wasm`, `audit-buildenv-dotnet`, `audit-buildenv-go`, `audit-buildenv-java`, `audit-buildenv-php`, `audit-buildenv-python`, `audit-buildenv-typescript`, `audit-buildenv-android` — isolated hermetic build & compiler-capture environments |
| `tool` | 37 | Security scanners, compilers/AST extractors, `tool-lean` (Lean 4.37.1 + `lean4checker` + Mathlib `.olean` cache), `tool-esbmc` and `tool-cbmc` formal verifiers, decompilers, `tool-exe-viewer` (`peelf_viewer` v1.1.0) headless PE/ELF/Mach-O/.NET dissector, SBOM/SCA tools, FTS5 indexer, and LaTeX/TikZ PDF renderer (detailed below) |
| Out-of-catalog CodeQL | Local | Built via `containers/tools/codeql/build-source-image.sh` on Linux/WSL from hash-verified GitHub CodeQL CLI, extractors, coding-standard packs, and custom graph-export queries |

### Analyzer and Producer Capability Reference

| Tool Family | Catalog Image / Adapter | Owning Job(s) | Default State | Primary Evidence Produced |
| --- | --- | --- | --- | --- |
| **Git & Source History** | `tool-git` | `job_source_history_analysis`, `job_change_context_analysis` | Enabled | Churn, co-change, ownership hotspots, PR/review change context (`history_signals`, `change_context`) |
| **Secrets Detection** | `tool-gitleaks` | `job_evidence_collection` | Enabled | Credential and secret observations normalized into `static_tool_observations` |
| **Multi-Language SAST & SEI CERT** | `tool-semgrep`, `tool-opengrep` + `rules/sei-cert/` | `job_evidence_collection` | Enabled | Cross-language SAST + SEI CERT C/C++/Java findings and corroborated SAST flows (`corroborated_sast_evidence`) |
| **C/C++ Source Static Analysis** | `tool-cppcheck` | `job_evidence_collection` | Enabled | C/C++ defect, bounds, and undefined-behavior observations |
| **Compiled C/C++ AST, IR & Infer** | `tool-native-cpp`, `tool-infer` | `job_cpp_compiled_analysis` | Enabled | Captured build graph (`cpp_build_graph`), Clang AST (`clang_ast`), LLVM IR (`llvm_ir`), Facebook Infer interprocedural memory/null/resource observations (`infer_observations`) |
| **Clang Static Analyzer & Tidy** | `tool-clang-static-analysis` | `job_clang_static_analysis` | Enabled | Path-sensitive Clang Static Analyzer + `clang-tidy` bugprone/security/CERT diagnostics (`clang_static_observations`) |
| **C/C++ Symbol Index** | `tool-clangd-indexer` | `job_cpp_symbol_index` | Enabled | Build-accurate `clangd` definitions, references, call hierarchy, and macro/type relations (`clangd_symbols`) |
| **Lean 4 Formalization & Finding Verification** | `tool-lean` (`manual = true`: Lean 4.37.1, `lean4checker`, Mathlib `.olean` cache) | `job_lean_formalization`, `job_lean_finding_verification` | Enabled (`NOT_APPLICABLE` when no `formalization/`; 3-layer `COMPLETED_WITH_GAPS` barrier) | Pure-Python `check-sources.sh` SHA-256 excerpt verification, `coverage.md` scope/fidelity map (`lean_formalization_coverage`), sealed `.olean` `lean_build_cache`, `COUNTEREXAMPLE_CHECKED` witnesses (`lean_finding_witnesses`), and `SOURCE_PROPERTY_PROVEN` vs `MODEL_PROVEN` verdicts (`lean_finding_results`) |
| **Bounded Model Checking (C, modern C++)** | `tool-esbmc` (`manual = true`: ESBMC 8.9) | `job_esbmc_analysis` | Opt-in (`--esbmc`, `APPSEC_REVIEW_ESBMC=true`; a recorded gap when the image is not on the host) | Finding-seeded checks of single C and C++ functions: counterexample candidates, bounded passes with bounds, branches reached, stubs and known false-pass conditions (`esbmc_results`, `esbmc_coverage`) |
| **C/C++ Memory Introspection** | `tool-native-cpp`, `tool-tree-sitter` | `job_memory_introspection` | **Disabled** (opt-in: TOML `enabled = true`) | Memory operations with argument roles and wrapper chains (`memory_operations`, `memory_wrappers`), project allocators recognised by behaviour with their lifetime rules (`memory_allocators`), and where the evidence differs or is missing |
| **Bounded Model Checking (C, C++98)** | `tool-cbmc` | `job_cbmc_analysis` | **Disabled** (opt-in: `--cbmc`, `APPSEC_REVIEW_CBMC=true`, or TOML `enabled = true`) | Finding-seeded C/C++98 CBMC formal assertions, counterexample traces, and bounded unwind/pass context (`cbmc_results`) |
| **Sanitizer Build Readiness** | `buildenv-native-toolchain` / `audit-buildenv-cpp` | `job_sanitizer_build` | Enabled | Isolated `ASan`/`UBSan` native rebuild verification and ELF instrumentation inventory (`sanitizer_build_index`; never executes binaries) |
| **Debug Symbol Indexing** | Build image LLVM readers / `tool-native-cpp` | `job_debug_symbol_indexing` | Enabled | Build-bound DWARF and native PDB symbol/address/inlining tables (`normalized_symbols`) |
| **Headless Binary Dissection & Flow Graphs** | `tool-exe-viewer` (`peelf_viewer` v1.1.0) | `job_post_build_security_assessment`, `job_detailed_finding_report` | Enabled | Offline `--clr`, `--rtti`, `--trace-to` (`peelf_trace/1`), and `--dissect` (`peelf_dissection/1`) first-party `BINARY_FUNCTION` indexing (`build_security`), `PackageView` `M*` rows, `PocBrief` `compiled_functions`, remediation `compiled_binary_facts`, Club `module_binary_dissection`, `binary-evidence` skill routing, and `3b`/`3c` binary call-fanout/CFG diagrams |
| **Binary Decompilation & Hardening** | `tool-ghidra`, `tool-blint`, `tool-cve-bin-tool` | `job_binary_evidence_indexing`, `job_evidence_collection`, `job_artifact_security_analysis` | Enabled | Headless Ghidra pseudo-C & function tables (`binary_functions`), ELF/PE/Mach-O hardening checks (PIE, RELRO, NX, stack canaries), and offline binary version CVE matching |
| **Universal AST, CFG & Alternate CPG** | `tool-tree-sitter` + internal synthesis | `job_tree_sitter_ast`, `job_code_graph_index` | Enabled | Multi-language ASTs, intra-procedural `appsec-review/tree-sitter-cfg/1`, and cross-procedural `appsec-review/alternate-cpg/1` slices |
| **Legacy C/C++ Joern CPG & SVF Alias** | `tool-joern`, `tool-svf` | `job_cpg_analysis`, `job_svf_alias_analysis` | **Disabled** (`manual`) | Seeded `c2cpg` exports and LLVM-bitcode SVF pointer-alias sets; disabled by default in favor of universal Tree-sitter + CodeQL + Alternate CPG, available via explicit opt-in |
| **CodeQL Relational & Taint Analysis** | Local CodeQL source/runner images | `job_codeql_analysis`, `job_code_graph_index` | Enabled | SARIF security & CERT observations (`codeql_observations`) + custom QL call/dataflow/guard graph exports (`codeql_graph_export`). Analysis covers 9 languages, graph export 8 (all but GitHub Actions) |
| **JVM, Go, PHP, Mobile & Shell SAST** | `tool-pmd`, `tool-spotbugs`, `tool-gosec`, `tool-phpcs`, `tool-phpstan`, `tool-psalm`, `tool-mobsfscan`, `tool-shellcheck` | `job_evidence_collection` | Enabled | Ecosystem-specific static defect, taint, type-safety, mobile manifest, and shell-script observations |
| **CI/CD, Containers & IaC** | `tool-actionlint`, `tool-zizmor`, `tool-hadolint`, `tool-checkov`, `tool-trivy` + internal CI schema analyzers | `job_ci_configuration_analysis`, `job_evidence_collection`, `job_build_environment_analysis` | Enabled | GitHub Actions / Azure Pipelines / GitLab CI privilege & injection flaws (`ci_findings`), Dockerfile lint, Terraform/K8s/CloudFormation misconfigurations |
| **SBOM, Vendored Native & SCA** | `tool-syft`, `tool-osv-scanner`, `tool-grype` | `job_evidence_collection`, `job_dependency_intelligence` | Syft & OSV enabled; Grype opt-in (`disable_grype = true`) | SPDX 2.3 JSON SBOM, header/source-inferred vendored C/C++ SBOM (`native_spdx`), NVD/KEV/OSV/EPSS joins, `appsec-review/sca-reachability/1`, and OpenSSF Scorecard context |
| **Search & Report Rendering** | `tool-sqlite-fts`, `tool-report-latex` | `job_review_data_indexing`, `job_dossier_publication`, `job_final_report_publication`, `job_detailed_finding_report`, `job_threat_model_report` | Enabled | Offline FTS5 shard validation and deterministic networkless LaTeX/TikZ PDF compilation |

### Language and Ecosystem Support Matrix

| Language / Target Family | Isolated Build & Capture | Source SAST & Linters | CodeQL Pack | AST / CFG / Graph | Deep Compiled / Formal / Binary | PoC & Patch Validation |
| --- | --- | --- | --- | --- | --- | --- |
| **C / C++ (Linux)** | `job_project_build` + `job_language_build` + `job_sanitizer_build` (`compile_commands` capture + bounded derived images) | Semgrep, OpenGrep, SEI CERT, Cppcheck | `cpp` + CERT + graph export | Tree-sitter AST/CFG, `clangd`, Clang AST, LLVM IR, Alternate CPG (+ opt-in SVF/Joern) | Clang Static Analyzer, `clang-tidy`, Infer, opt-in CBMC (`--cbmc`), DWARF, Blint, `cve-bin-tool`, Native SBOM | Clang AST policy + optional `-fsyntax-only` / object replay; `native_syntax` patch check |
| **C / C++ (Windows MSVC)** | Opt-in separately commissioned Windows MSVC worker ([guide](operations/windows-msvc-build.md)), or a declared Windows build script in a Windows container that also captures a CodeQL database ([guide](operations/job_project_build.md#windows-build-script-declarations-and-imported-codeql-runs)) | Semgrep, OpenGrep, SEI CERT, Cppcheck | `cpp` (when captured; analysis of a Windows database can run in a [Windows container](operations/codeql-analysis.md#windows-analysis-container)) | Tree-sitter AST/CFG, Alternate CPG | Native PDB symbol indexing (`--compiler-target msvc`), PE Blint | Static/lexical checks (unless Linux Clang unit applies) |
| **Java / Kotlin (JVM)** | Gradle & Maven (`jvm_build_actions` + bytecode artifacts) | Semgrep, OpenGrep, SEI CERT, PMD, SpotBugs, MobSFScan | `java` + graph export | Tree-sitter AST/CFG, Alternate CPG | Archive/JAR indexing, SCA call reachability | Lexical policy + blinded semantic review |
| **Python** | Isolated `python` buildenv + wheel/venv capture | Semgrep, OpenGrep | `python` + graph export | Tree-sitter AST/CFG, Alternate CPG | Python `ast` syntax check + SCA reachability | Python AST parser check + blinded semantic review |
| **Go** | Isolated `go` buildenv + binary output capture | Semgrep, OpenGrep, Gosec | `go` + graph export | Tree-sitter AST/CFG, Alternate CPG | DWARF symbols, Blint, `cve-bin-tool`, SCA reachability | Lexical policy + blinded semantic review |
| **Rust** | Isolated `rust` buildenv + Cargo capture | Semgrep, OpenGrep | `rust` + graph export | Tree-sitter AST/CFG, Alternate CPG | DWARF symbols, Blint, `cve-bin-tool`, SCA reachability | Lexical policy + blinded semantic review |
| **JavaScript / TypeScript** | Isolated `node` / `typescript` buildenv | Semgrep, OpenGrep | `javascript` + graph export | Tree-sitter AST/CFG, Alternate CPG | Lockfile SBOM & SCA reachability | Lexical policy + blinded semantic review |
| **C# / .NET** | Isolated `dotnet` buildenv + assembly capture | Semgrep, OpenGrep | `csharp` + graph export | Tree-sitter AST/CFG, Alternate CPG | Portable PDB / assembly indexing, SCA reachability | Lexical policy + blinded semantic review |
| **PHP** | Isolated `php` buildenv | Semgrep, OpenGrep, PHPCS, PHPStan, Psalm | — (named gap) | Tree-sitter AST/CFG, Alternate CPG | Composer SBOM & SCA reachability | Lexical policy + blinded semantic review |
| **Ruby** | Catalog & source analysis | Semgrep, OpenGrep | `ruby` + graph export | Tree-sitter AST/CFG, Alternate CPG | Bundler SBOM & OSV matching | Lexical policy + blinded semantic review |
| **WebAssembly (`wasm`)** | `audit-buildenv-rust-wasm` ([guide](operations/wasm-build.md)) | Semgrep, OpenGrep (host languages) | Host language (`rust`/`cpp`) | Tree-sitter AST/CFG, Alternate CPG | WASM artifact indexing & import/export inspection | Host-language policy checks |
| **Unity Projects** | C#/native catalog + SPDX 2.3 + opt-in provisioned Unity executor ([guide](operations/unity-build.md)) | Semgrep, OpenGrep | `csharp` / `cpp` | Tree-sitter AST/CFG, Alternate CPG | Native plugin binary/symbol analysis | Lexical/native checks per component |
| **CI/CD, Docker, IaC & Shell** | Static environment & workflow parsers | Actionlint, Zizmor, Hadolint, Checkov, Trivy, ShellCheck | `actions` (GitHub Actions) | Workflow & privilege hierarchy graph | Pipeline secret/permission blast-radius findings | Manual/static review |
| **Prebuilt Third-Party Binaries** | Pre-run `appsec-review binary-decompile` ([guide](operations/binary-decompilation.md)) | — | — | Ghidra function & call tables | `tool-ghidra` pseudo-C, `tool-blint`, `tool-cve-bin-tool`, DWARF/PDB | Binary-evidence citation anchors (`binary-evidence` skill) |

### Bounded Worker & MCP Retrieval Surface (31 Tools)

Model cells (in-process via `CellCapability`) and external MCP clients (via `appsec-review-mcp`)
query the accepted run index through **31 bounded, injection-safe retrieval tools**
(`src/appsec_review/mcp/schema.py`):

- **Core Evidence & Source:** `search`, `find`, `read_excerpt` (SHA-256 verified windows), `trace`,
  `resolve_evidence`, `coverage`, `query_dataset_inventory`.
- **Syntax, CFG, CPG & CodeQL Graphs:** `query_syntax`, `query_cfg_function`,
  `query_guard_dominators`, `query_cpg_slice`, `query_call_paths`, `query_code_graph`,
  `list_codeql_databases`, `query_codeql_neighborhood`, `query_codeql`, `query_input_routes`, `query_precomputed`.
- **Scanners, Symbols, Binaries & Supply Chain:** `query_observations`, `query_debug_symbols`,
  `query_artifacts`, `query_build_security`, `query_ci_configuration`, `query_sca_reachability`,
  `query_sanitizer_readiness`.
- **Posture, Threat Boundaries & Engineering Context:** `query_threat_boundaries`,
  `query_owasp_workbench`, `query_owasp_gaps`, `query_doc_drift`, `query_change_context`,
  `query_hotspots`, `query_engineering_signals`.

---

## 4. Runtime Model Profiles and Selection Guide

`appsec-review` ships **18 closed-allowlist model profiles** (base `dev` in `appsec-review.toml`
plus 17 overlays under `profiles/*.toml`). Select a profile via `--profile <name>` (`-Profile <name>`
in PowerShell) or `APPSEC_REVIEW_PROFILE=<name>`. Profile bytes and hashes are frozen into
`runs/<run-id>/data/configuration/resolved.json` at run start.

In every profile, a small model gives each scanner lead a [first check](operations/lead-severity-triage.md)
before the reviewers see it (`models.first_check` of the inference review): Haiku 5.5 in most profiles, and
the profile's own model in the three single-model `copilot-dev-*` profiles.
`copilot-dev` uses `gemini-4-hydrogen` for it.

### All 18 Shipped Model Profiles

| Profile | Transport | Primary / Discovery Models | Verification & Adversarial Roles | Teams (`ISR` / `Club`) | Best Used For |
| --- | --- | --- | --- | --- | --- |
| `dev` *(default)* | `claude-cli` | `claude-haiku-5-5` | `claude-sonnet-5-5` (`planner`, `verifier`) — **distinct model** | `3` / `2` (`200` pkg cap) | Fast local development, smoke checks, and low-cost pipeline validation |
| `wsollers1-dev` | `claude-cli` | Inherits `dev` (`claude-haiku-5-5`) | Inherits `dev` (`claude-sonnet-5-5`) + `64k`/`8k` 8-turn OWASP budget | `3` / `2` (`200` pkg cap) | Host-tuned development runs on `WSOLLERS1` (`-dev` override eligible) |
| `prod` | `claude-cli` | `claude-fable-5-2` (`high`) | `claude-sonnet-5-5` (`blue`) + `claude-opus-5-5` (`verifier`) — **3-way distinct** | `7` / `2` (`"all"` pkgs) | Production audits on Claude CLI subscriptions (`ship_blocking` eligible) |
| `fast-triage` | `claude-cli` | `claude-fable-5-2` (`high`/`medium`, `128k`/`32k`) | `claude-sonnet-5-5` (`blue`/reviewer) + `claude-opus-5-5` (`verifier`) — **3-way distinct** | `4` / `off` (`40` pkgs, `45m`, `50M` tok) | Bounded 45-minute Claude CLI fast triage (`job_independent_review_club` disabled) |
| **`copilot-prod-neon`** | `copilot-sdk` | **`gemini-4-neon`** (`high` on discovery, `inside_out`, reconciliation, conflict-gated `adjudication_judge`, PoC; `medium` on hunt `planner`, OWASP `direct` assessor & remediation writer; `<=200K` in / `32768` out, `300-360s`, 3-tier timeout ladder with `gemini-4-hydrogen` `high` on Attempt 3); **`gpt-6.3-astra`** (`high`, `<=256K` in / `128K` out, `300-360s`) on target/build planning, post-build, SCA, `4`-worker triage, Club Turn-0 framing & `outside_in` | **`claude-opus-5.6`** and **`gemini-4-neon`** (`high`, `<=200K` in / `64000` out) as the **two independent verifiers** of every claim (both must confirm; Opus differs from every finder -> enables `ship_blocking`); **`gpt-6.3-astra`** on `blue_team_refuter`, batched `club_blue_challenger`, `6`-worker OWASP reviewer & remediation reviewer | `7` / `6` (`"all"` pkgs, `10B` in / `1B` out, `14` Club inflight = `8` Neon + `6` Astra) | **Recommended tri-family Copilot production profile:** pairs Neon discovery & PoC/patch synthesis, Astra adversarial falsification, and Sonnet 5.5 3rd-family `ship_blocking` verification |
| **`copilot-prod-neon-hydrogen`** | `copilot-sdk` | **`gemini-4-neon`** (`high` discovery/adversarial/judge/remediation reviewer/PoC; `medium` build repair, OWASP worker, Club `outside_in`, triage, hunt `planner`, remediation writer; `<=200K` in / `32768` out, `300-360s`, `max_attempts=3`) | **`gemini-4-hydrogen`** (`high`) on `independent_verifier` and the OWASP reviewer (**distinct model** vs Neon -> `ship_blocking` eligible), and as failover on Attempt-3 deliberation timeouts (`require_distinct_model_for_ship_blocking = true`) | `7` / `6` (`"all"` pkgs, `10B` in / `1B` out, `12` Club inflight) | **Astra-free Copilot production profile:** Neon for the work, Hydrogen for the check and for failover |
| **`copilot-prod-opus-5.6`** | `copilot-sdk` | `claude-opus-5.6` (`high`; `medium` on build repair, OWASP worker, triage, hunt `planner`, Club `fast` and remediation writer; `<=200K` in / `32768` out, `480s`) | `claude-opus-5.6`, the same model (`require_distinct_model_for_ship_blocking = false`); `gemini-4-hydrogen` on failover | `7` / `6` (`"all"` pkgs, `10B` in / `1B` out, `12` Club inflight) | Counterpart to `copilot-prod-neon-hydrogen` for comparing models |
| **`copilot-prod-neon-no-build`** | `copilot-sdk` | Identical tri-family `gemini-4-neon` + `gpt-6.3-astra` routing to `copilot-prod-neon` with `[build_capture] mode = "disabled"` | Identical two verifiers + `gpt-6.3-astra` `blue`/reviewer routing to `copilot-prod-neon` | `7` / `6` (`"all"` pkgs, `10B` in / `1B` out, source-only) | Controlled source-only (`--no-build`) A/B counterpart to `copilot-prod-neon` |
| **`copilot-prod-hybrid`** | `copilot-sdk` | Same tri-family `gemini-4-neon` + `gpt-6.3-astra` discovery/planning routing as `copilot-prod-neon` | One `independent_verifier` (`claude-sonnet-5.5`); same `gpt-6.3-astra` `blue`/reviewer routing as `copilot-prod-neon` | `7` / `6` (`"all"` pkgs, `10B` in / `1B` out, `14` Club inflight) | Tri-family Copilot production profile with one verifier |
| `copilot-fast-triage` | `copilot-sdk` | `gemini-4-carbon` (`high`/`medium`, `200K`/`32768`, `240s`) on discovery, OWASP worker, PoC & remediation writers; `gpt-6.3-astra` on planning, build, SCA & triage | `gpt-6.3-astra` on `blue_team_refuter`, `independent_verifier` (**distinct model** vs Carbon -> `ship_blocking` eligible) & blinded reviewers | `4` / `off` (`40` pkgs, `45m`, `50M` tok) | Bounded 45-minute Copilot SDK fast triage (`job_independent_review_club` disabled) |
| `copilot-prod` | `copilot-sdk` (+ inherited Claude CLI `planner`/`verifier`, [T-5270](TODO.md)) | `claude-sonnet-5.5` (`high`, `800k`/`256k`) | `claude-opus-5.5` (`strong` on `independent_verifier`, `adjudication_judge`, OWASP reviewer) — **distinct model** | `7` / `4` (`"all"` pkgs) | Mixed-provider production when distinct-model `ship_blocking` confirmation is required (note [T-5270](TODO.md) all-Copilot guard caveat) |
| `copilot-carbon-prod` | `copilot-sdk` | `gemini-4-carbon` (`high`, `800k`/`256k`) | `gemini-4-carbon` (`strong`) — uniform model | `7` / `4` (`"all"` pkgs) | Pure single-family Gemini 4 Carbon production runs through Copilot SDK |
| `copilot-prod-astra-6.2` | `copilot-sdk` | `gpt-6.2-astra` (`high`, `800k`/`256k`) | `gpt-6.2-astra` (`strong`) — uniform model | `7` / `4` (`"all"` pkgs) | Pure single-family GPT 6.2 Astra production runs through Copilot SDK |
| `copilot-prod-opus-5.5` | `copilot-sdk` | `claude-opus-5.5` (`high`, `800k`/`256k`) | `claude-opus-5.5` (`strong`) — uniform model | `7` / `4` (`"all"` pkgs) | Pure single-family Claude Opus 5.5 production runs through Copilot SDK |
| `copilot-dev` | `copilot-sdk` (+ inherited Claude CLI `planner`/`verifier`, [T-5270](TODO.md)) | `claude-haiku-5.5` (`800k`/`256k`; `200k`/`64k` `medium` on Club) | Inherited Claude CLI `planner`/`verifier` ([T-5270](TODO.md)) | `"auto"` / `"auto"` (`"all"` pkgs) | Legacy Copilot Haiku development overlay |
| `copilot-dev-astra-6.2` | `copilot-sdk` | `gpt-6.2-astra` (`high`, `800k`/`256k`; `400k`/`128k` Club) | `gpt-6.2-astra` — uniform comparison | `7` / `4` (`"all"` pkgs) | Controlled equal-capacity model benchmark (Astra 6.2) |
| `copilot-dev-gemini` | `copilot-sdk` | `gemini-4-carbon` (`high`, `800k`/`256k`; `400k`/`128k` Club) | `gemini-4-carbon` — uniform comparison | `7` / `4` (`"all"` pkgs) | Controlled equal-capacity model benchmark (Gemini 4 Carbon) |
| `copilot-dev-opus-5.5` | `copilot-sdk` | `claude-opus-5.5` (`high`, `800k`/`256k`) | `claude-opus-5.5` — uniform comparison | `7` / `4` (`"all"` pkgs) | Controlled equal-capacity model benchmark (Claude Opus 5.5) |

### Why `copilot-prod-neon` and `copilot-prod-hybrid` Specialize Roles Across Three Model Families

Empirical evaluation across live runs showed that frontier models differ in cyber-safety refusal
behavior, context-tier prompt caps, and affirmative versus skeptical reasoning:

1. **Affirmative vulnerability discovery & code synthesis (`gemini-4-neon`, standard `<=200K`
   input / `32,768` output, `300-360s`, `max_turns = 4`):** Assigned at `high` to `models.default`
   (Red analysts & hunters with consolidated `red_output` caps: `196,608` bytes, `16` proposals,
   `128` obligations), Club `club_inside_out_reviewer` and tool-free `club_team_lead` reconciliation
   (with `gemini-4-hydrogen` / `astra` rescue, `1200s` worker assignment ceiling across `teams = 6`
   and `max_concurrent_inflight_calls = 14` split `8` Neon / `6` Astra), conflict-gated
   `models.strong` (`adjudication_judge` with `when = "conflict"` and `r3_tiebreak_enabled = true`),
   and `poc_writer`, and at `medium` to `models.planner`, OWASP `direct`-flow `control_assessor`
   (`max_source_lines = 800`, `max_queries = 24`, `max_evidence_per_component = 400`,
   `max_subjects_per_control = 32`, parallel request parts, and `gpt-6.3-astra` batch timeout
   rescue), and `remediation_writer`. On a deliberation timeout, `execution.py` applies a 3-tier ladder
   (`Attempt 2` `medium` step-down -> `Attempt 3` failover to `gemini-4-hydrogen` at `high`); a refused
   request goes to the
   [refusal fallback models](operations/model-profiles.md#when-a-copilot-model-refuses), while `usage.py` tracks per-subcall `peak_input_tokens` and
   `peak_output_tokens` and `cells.py` enforces an empirical JSON `transcript_byte_ceiling`.
2. **True 3rd-family blind independent verification (`claude-sonnet-5.5`, `high`, `<=200K` input /
   `64,000` output, `360s`, `max_turns = 4`):** Assigned to `models.verifier`
   (`independent_verifier` and attack-chain `weakest_link_verifier`), ensuring `model_distinct == True`
   and `ship_blocking` eligibility across both Google `gemini-4-neon` (Lane A/B & Club `inside_out`)
   and OpenAI `gpt-6.3-astra` (Club `outside_in`) origin claims, with fail-closed R6 blindness
   receipts (`appsec-review/verifier-request-check/1`, `appsec-review/verifier-structure-capture/1`).
3. **Skeptical falsification, specification reading & fast triage (`gpt-6.3-astra`, standard
   `<=256K` input / `128K` output, `300-360s`):** Assigned to `job_target_analysis_plan`,
   `job_project_build`, `job_post_build_security_assessment`, `job_dependency_intelligence`,
   `4`-worker parallel `models.triage` (with `binary-hardening-rules/1` and structural
   YAML/HCL/Dockerfile/JSON manifest excerpts), Club Turn-0 `select_and_frame_area` (`A1..Am`
   pinned labels) and `club_outside_in_reviewer`, `models.blue` (`blue_team_refuter`), batched
   `club_blue_challenger`, `6`-worker parallel OWASP blinded `reviewer`, and `4`-worker
   `remediation_validation` `reviewer`. Automatic per-thread `worker_scope()` reuses warm
   `CopilotClient` processes across dispatches alongside microsecond `JobBudget` lock discipline and
   `<untrusted_target_data_...>` prompt-boundary sanitization (`appsec-review/untrusted-target-boundary/1`).
4. **Python-local `WireCodec` prompt compaction & reconstitution (`src/appsec_review/inference/wire_codec.py`):**
   Holds 64-hex SHA-256 digests, full typed citation envelopes, and routing metadata in Python memory
   for one LLM call, sending compact aliases over the wire (`R*`/`O*`/`E*`/`X*` in OWASP, `L*` in
   lead triage, `A*`/`CU*`/`B*`/`S*` in post-build security assessment, and `E*` + line-numbered
   sources / unified diffs in remediation) and reconstituting exact canonical structures before
   schema and integrity validation.

> **Distinct-model ship-blocking note:** Under `verification.require_distinct_model_for_ship_blocking = true`,
> `ship-block-policy/1` compares the Red discovery model against `independent_verifier`. `dev`,
> `prod` & `fast-triage` (`claude-opus-5-5` verifier vs `claude-fable-5-2` discovery), `copilot-prod`,
> `copilot-fast-triage` (`gpt-6.3-astra` verifier vs `gemini-4-carbon`), **`copilot-prod-neon`** (`claude-opus-5.6`
> as one of its two verifiers), `copilot-prod-hybrid` (`claude-sonnet-5.5` verifier vs `gemini-4-neon` & `gpt-6.3-astra`) and `copilot-prod-neon-hydrogen` (`gemini-4-hydrogen` vs `gemini-4-neon`) satisfy the distinct-model rule for **`ship_blocking`** on eligible
> confirmed findings. Uniform profiles (`copilot-carbon-prod`, `copilot-prod-astra-6.2`,
> `copilot-prod-opus-5.5`, `copilot-dev-*`) carry `ship_blocking_pending_distinct_verification`
> rather than claiming cross-model distinctness. `copilot-prod-opus-5.6` turns the rule off, so its
> `ship_blocking` label does not mean that a second model agreed. See [Runtime model profiles](operations/model-profiles.md).

---

## 5. Operator Day-1 Setup Guide

### Step 1: Host Prerequisites and Filesystem Custody

- **OS & Filesystem:** Run on **Linux x86-64** or **Windows with WSL 2 (Ubuntu)**. Keep the
  repository, `.venv`, `targets/`, `runs/`, and `data/` on native Linux `ext4` (for example
  `~/projects/appsec-review`), **never** on `/mnt/c` or `/mnt/f` NTFS mounts (which break POSIX
  path-custody checks and severely degrade build/CodeQL I/O).
- **WSL 2 Memory Sizing (`%UserProfile%\.wslconfig` on Windows):** CodeQL, C++ builds, and FTS
  indexing are memory-intensive. Configure at least `16GB`–`32GB` RAM (`memory=16GB`, `swap=8GB`)
  before running `wsl --shutdown`. You can also limit the memory that the stack's file cache uses
  ([WSL disk cache limit](../deploy/dagster/README.md#wsl-disk-cache-limit)).
- **Core Packages:** `git`, `python3.12`, `python3.12-venv`, Docker Engine with `docker buildx` and
  Docker Compose v2 (`docker compose version`).

```bash
git clone https://github.com/wsollers/appsec-review.git ~/projects/appsec-review
cd ~/projects/appsec-review
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[test,dagster,copilot]'
python -c "import appsec_review; print(appsec_review.__file__)"   # verify checkout-local .venv
```

### Step 2: Configure Model Provider Authentication

Choose one (or both) provider transports:

- **Option A — GitHub Copilot SDK (`copilot-prod-hybrid`, `copilot-carbon-prod`, `copilot-prod-*`, `copilot-dev-*`):**
  Uses a dedicated Copilot login directory (`~/.config/appsec-review/copilot` or
  `APPSEC_COPILOT_HOME`), completely isolated from your Git/`gh` credentials (`GH_TOKEN`,
  `GITHUB_TOKEN`, and `COPILOT_GITHUB_TOKEN` are stripped from worker environments):
  ```bash
  python -m copilot download-runtime
  env -u GH_TOKEN -u GITHUB_TOKEN -u COPILOT_GITHUB_TOKEN \
    COPILOT_HOME="$HOME/.config/appsec-review/copilot" copilot login --device-code
  APPSEC_REVIEW_PROFILE=copilot-prod-hybrid python -c \
    "from appsec_review.inference.copilot_sdk import verify; print(verify())"
  ```
- **Option B — Claude Code CLI (`dev`, `wsollers1-dev`, `prod`):**
  Install `claude` inside Linux/WSL, sign in, and verify `claude --version`.

### Step 3: Build, Smoke, Pin, and Sign Container Images

You can run the automated host-preparation workflow (`scripts/run-readiness.sh --dry-run` first to
inspect every step) or execute the steps explicitly:

```bash
# 1. Validate catalog locks, build all enabled base/buildenv/tool images offline, and smoke-test them
containers/build-all.sh --validate-only
containers/build-all.sh build --all --jobs 4 --continue-on-error
containers/build-all.sh smoke --all

# 2. Build the local CodeQL source/runner images (Linux/WSL only) and warm custom graph-export QL packs
containers/tools/codeql/build-source-image.sh
scripts/compile-codeql-queries.sh

# 3. Record local daemon image-ID pins in ignored host bindings
appsec-review update-image-pins --write

# 4. Generate/install operator Ed25519 signing key and sign pinned images (see docs/operations/signing.md)
appsec-review signing keygen
appsec-review signing install-trust-anchors
appsec-review signing sign-image --all-pinned
```

- **`exe-viewer` (`peelf_viewer` v1.1.0) source:** The `tool-exe-viewer` image installs the
  release archive published by [`https://github.com/wsollers/exe_viewer`](https://github.com/wsollers/exe_viewer)
  and pinned in [`containers/tools/exe-viewer/assets.lock.json`](../containers/tools/exe-viewer/assets.lock.json).
  `containers/build-all.sh build --all` (or `containers/build-all.sh build tool-exe-viewer`)
  downloads and hash-verifies it automatically before the offline image build.
- **Manual `tool-lean` provisioning (for targets with `formalization/`):** Build, smoke-test, and
  pin `tool-lean` explicitly with `python3 containers/build.py build tool-lean`,
  `python3 containers/build.py smoke tool-lean`, and
  `appsec-review update-image-pins --include-manual --write` (see
  [Lean operations](operations/lean-formalization-verification.md)).

### Step 4: Sync Offline Vulnerability & Threat Feeds

Populate `data/feeds/` (NVD, CISA KEV, OSV, EPSS, MITRE CWE/CAPEC/ATT&CK, Grype DB, and
`cve-bin-tool` DB) before your first offline scan:

```bash
export NVD_API_KEY="<optional-nvd-api-key>"
appsec-review run job_third_party_data_sync --trigger manual
```

### Step 5: Bootstrap and Start the Local Dagster Stack

The Dagster deployment image is **tooling only**; your checkout is bind-mounted read-only at
`/opt/app`, and `lifecycle.py` signs the mounted Python modules at launch
([`docs/architecture/deployment-image-and-source-mount.md`](architecture/deployment-image-and-source-mount.md)):

```bash
python deploy/dagster/bin/bootstrap.py
scripts/stack-start.sh --profile copilot-prod-hybrid
scripts/stack-status.sh
```

The Dagster UI is served locally at `http://127.0.0.1:3000`.

`scripts/host-limits.sh` shows how much CPU, memory and parallel work a review may use on this host and
helps you change it ([guide](operations/operator-scripts.md#host-limits)).

---

## 6. Operator Day-2 Operations: Running, Monitoring, and Recovering Reviews

### Preparing a Target Checkout or Multi-Repository System

- **Single local checkout:** Clone the target repository under `targets/<name>` (ignored by Git) and
  check out the exact commit SHA you intend to audit. Never pull, edit, or switch branches inside
  `targets/<name>` while a run is active. For blind benchmarks, never place answer keys or
  evaluator guides (`PLANTED.md`, `appsec-multi-vuln-guide`) inside `targets/` or the repository.
- **Multi-repository composed system:** Declare components (Git commits with submodules, Perforce
  changelists, or GitLab/Gerrit/Azure DevOps review revisions) under `[[target_acquisition.systems]]`
  in `appsec-review.toml`; `job_target_acquisition` acquires and hash-verifies them into
  `targets/<system>/<component>/` automatically.

### Launching a Review

**Via the guarded Dagster operator wrapper (recommended for full concurrent execution):**

```bash
# Standard full review using the role-specialized Copilot hybrid profile
scripts/review-start.sh --profile copilot-prod-hybrid --target appsec-multi-vuln

# Switch between profiles within the same provider family (Copilot <-> Copilot) per run without restarting:
scripts/review-start.sh --profile copilot-carbon-prod --target appsec-multi-vuln

# Optional: enable CBMC bounded model checking in the stack graph (--cbmc), or skip it per run (--no-cbmc):
scripts/stack-restart.sh --profile copilot-prod-hybrid --cbmc
scripts/review-start.sh --profile copilot-prod-hybrid --target appsec-multi-vuln --cbmc

# Optional: enable ESBMC bounded model checking, which also reads modern C++, in the same way:
scripts/stack-restart.sh --profile copilot-prod-hybrid --esbmc
scripts/review-start.sh --profile copilot-prod-hybrid --target appsec-multi-vuln --esbmc
```

*(Switching between Claude and Copilot provider families requires `scripts/stack-restart.sh --profile <new-profile>`.)*

**Via the direct CLI (parallel `GraphRunner` execution without Dagster or Postgres):**

```bash
# Zero-ceremony local review (parallel ready-DAG, optional Ghidra binary pre-staging):
appsec-review quick-review targets/appsec-multi-vuln --profile copilot-fast-triage --max-workers 4
appsec-review quick-review targets/my-cpp-app --profile copilot-prod-neon --decompile-binaries

# Full explicit CLI graph start (add --cbmc to opt into CBMC, or --no-build for source-only):
appsec-review --profile copilot-prod-neon start --target targets/appsec-multi-vuln
# Optional native PDB symbol lane (defaults to clang/DWARF):
appsec-review --profile copilot-prod-neon start --target targets/my-cpp-app --compiler-target msvc
# Multi-component system:
appsec-review --profile copilot-prod-neon start --system storefront
# Export GitHub PR comments, Issues, and Code Scanning SARIF after a completed run:
appsec-review export-github --run-id <RUN_ID> --repo owner/repo --pr 42 --diff-file pr.diff
```

**Keeping paid model answers.** With `--recording reuse` on `stack-start`, `stack-restart` or
`review-start`, a job that runs again takes the answers an earlier attempt already received instead of
paying for them again. `renew` asks again and stores the new answers. The mode must be on before the attempt
whose answers you want to keep
([guide](operations/recovery-repair.md#reusing-paid-answers-after-a-restart)).

### Monitoring an Active Run & Interactive Inspection

| Task | Command | Notes |
| --- | --- | --- |
| Quick Dagster run & step status | `scripts/review-status.sh` | Shows active/recent runs, elapsed time, and executing steps |
| Stream job transitions until exit | `scripts/review-watch.sh --run <DAGSTER_UUID>` | Prints one line per started job and exits `0`/`1` on completion |
| Tail structured run logs | `appsec-review logs --run-id <RUN_ID> --follow` | Supports `--job <job_id>`, `--step`, `--task`, `--level ERROR` |
| Live/completed HTML dashboard | `python scripts/live-run-report.py --run-id <RUN_ID>` | Serves a read-only web UI on `http://127.0.0.1:8765` (auto-refreshes every 300 s) showing wave/job progress, wall/token metrics, and top-N findings; `--export-html <outside-path>` saves a static snapshot |
| Operational & model metrics | `appsec-review metrics --run-id <RUN_ID>` | Token, turn, latency, and completion counters from run telemetry |
| Cell spend & failure breakdown | `python scripts/cell-outcomes.py --run runs/<RUN_ID>` | Per-role/per-package inference cell attempts, tool errors, and model wall time |
| Finding & Club CLI inspector | `python -m appsec_review.observability.findings independent-club --run runs/<RUN_ID>` | Subcommands: `snapshot`, `scorecard`, `crash-ingest`, `audit-sample`, `decision-audit`, `bounded-club`, `independent-club` |
| External MCP retrieval server | `appsec-review-mcp` | Exposes the 31 read-only retrieval tools over stdio to MCP clients ([guide](operations/retrieval-mcp.md)) |
| Stop an active review cleanly | `scripts/review-stop-id.sh <DAGSTER_OR_APP_RUN_ID>` | Requests `SAFE_TERMINATE` (`--now` for immediate cancel) |

### Deploying Code Changes and the Active-Run Source Freeze

While any Dagster run is `STARTED`, **keep the mounted checkout (`~/projects/appsec-review`)
frozen**: `sitecustomize` verifies signed module hashes (`python-modules.json`) on every new step
subprocess and fails closed if mounted `.py` files change mid-run. Develop fixes in a separate git
worktree (`git worktree add ../appsec-review-<fix> main`), then merge to `main` and reload at a
clean boundary when no run is active:

```bash
python deploy/dagster/bin/lifecycle.py reload
# or: scripts/stack-restart.sh --code-location-only
```

### Topological Recovery and Targeted Job Restart

**Job is the atomic recovery boundary** ([`docs/operations/recovery-repair.md`](operations/recovery-repair.md)).
Completed upstream jobs whose `current/status.json` (`appsec-review/instance-status/1`) is
`SUCCEEDED`, `COMPLETED_WITH_GAPS`, or `NOT_APPLICABLE` and whose `job_config_sha256` +
`source_fingerprint` match are preserved (`REUSE`). Failed or targeted jobs and their transitive
`Job.consumes` / `schedule_after` descendants unlink `current` and re-execute cleanly in a new
`attempt_<NNNN>/` directory (`RUN`) while retaining prior `attempt_*` directories for forensics.

1. **Always inspect the topological plan first (read-only):**
   ```bash
   appsec-review plan-repair --run-id <RUN_ID> --target targets/<name> --restart-from-job job_security_tagging
   ```
2. **Targeted Dagster parent-linked restart (preserves valid upstream jobs):**
   ```bash
   # Preview exact Dagster step selection without launching:
   scripts/review-start.sh --run-id <RUN_ID> --parent-run-id <FAILED_DAGSTER_UUID> \
     --restart-from-job job_security_tagging --dry-run

   # Execute targeted restart:
   scripts/review-start.sh --run-id <RUN_ID> --parent-run-id <FAILED_DAGSTER_UUID> \
     --restart-from-job job_security_tagging
   ```
   *(Never substitute plain `review-start.sh --run-id <RUN_ID>` without `--parent-run-id` and
   `--restart-from-job` when you intend a targeted restart from a specific job.)*
3. **Continue the same run after a fix.** This stops the run if it is still active, reloads the stack and
   starts again with the finished jobs kept
   ([guide](operations/operator-scripts.md#restarting-the-same-run-after-a-fix)):
   ```bash
   scripts/review-restart.sh --run-id <RUN_ID> --dry-run   # what is kept, what runs again
   scripts/review-restart.sh --run-id <RUN_ID> --update    # update the checkout first, then restart
   ```

---

## 7. Reading Deliverables as an Engineering and Security Team

All public reports and exports derive strictly from the single deterministic certification barrier,
`job_final_publication_gate` (`appsec-review/final-publication-gate/2`), never from uncertified intermediate
attempts.

If your team has accepted a rule or a finding, put it on the
[risk exceptions list](operations/risk-exceptions.md). `scripts/apply-risk-exceptions.sh --run <RUN_ID>` makes a
finished run's reports again without it, in `runs/reports/<RUN_ID>-exceptions/`. It starts no job and no model.

### How to Interpret Claim States and Ship-Block Statuses

| R5 Claim State | Meaning for Engineers | Action |
| --- | --- | --- |
| `confirmed` | All required security predicates are satisfied by complete direct evidence relations and verified by the R6-independent blind verifier without unresolved direct contradiction. | **Fix & triage first.** Inspect the finding's protected dossier, detailed flow slices (`3a`/`3b`/`3c`), PoC unit test, and exact-patch proposal. |
| `supported` | Strong direct evidence supports the vulnerability predicates, but independent predicate verification is incomplete or partially resolved. | **High-priority engineering review.** Treat as a substantiated lead requiring human verification of the remaining predicate. |
| `not_reachable` / `not_exploitable_in_observed_configuration` | Direct evidence contradicted `source_to_sink_reachability` or `configuration_enables` in the audited build/configuration. | **Recorded negative decision.** Keep on file if build flags, feature gates, or exposed entry points change later. |
| `contradicted` | Direct dominating guard or invariant evidence refuted the proposed vulnerability. | **Falsified candidate.** Preserved in the claim ledger so future runs/auditors can inspect why it was dismissed. |
| `insufficient_evidence` / `coverage_gap` | Evidence in the index was insufficient to prove or refute the claim, or a required tool/cell hit a bounded gap. | **Named coverage debt—not a clean bill of health.** Check `gaps.jsonl` and the report's Coverage & Limitations section. |

- **`ship_blocking` vs `ship_blocking_pending_distinct_verification`:** Assigned by
  `ship-block-policy/1` on `confirmed` high/critical reachable claims. When the run used a distinct
  verifier model (`dev`, `prod`, `fast-triage`, `copilot-prod`, `copilot-fast-triage`, or
  `copilot-prod-neon` / `copilot-prod-hybrid` where `claude-sonnet-5.5` verifies `gemini-4-neon` and
  `gpt-6.3-astra` discovery, or `copilot-prod-neon-hydrogen`), eligible findings receive `ship_blocking`; when the run used a uniform
  model profile (`copilot-carbon-prod`, `copilot-prod-astra-6.2`, `copilot-prod-opus-5.5`,
  `copilot-dev-*`), they receive `ship_blocking_pending_distinct_verification` so release managers
  know R5/R6 passed on a single verifier model family.

### Deliverable Map

| Deliverable | Producer Job / Tool | Formats & Location | Audience & Contents |
| --- | --- | --- | --- |
| **Interactive Workbench HTML, Truth-Audited Suite, Executive Report & Candidates A / B / C** | `job_final_report_publication` + `reporting/suite/truth_audit.py` ([guide](operations/final-report.md)) | `jobs/job_final_report_publication/default/current/out/final_report_publications/` (`final-report.{json,md,html,pdf}`, `executive-report-candidate-{a,b,c}.{md,html,tex,pdf}`; re-render via `scripts/render-report.sh`) | **Developers, security leadership & release owners:** Technical `appsec-review/final-report/4` report + CSP-locked interactive developer workbench (`final-report.html`) with 10-stage `appsec-review/effectiveness-funnel/1` header, rate-card cost estimates, SAST-blind Club statistics, Lean verification summaries, OWASP/domain posture radar (`appsec-review/security-radar-tracker/2` where unknown axes render as **N/A**, never `0`), attack chains, and explicit coverage gaps; `truth_audit.py` verifies zero placeholder, `NaN`/`undefined`, or redaction-corruption drift and exact metrics parity across executive, candidate, detailed-finding, threat-model, and suite HTML deliverables |
| **SARIF 2.1.0 & GitHub PR/Issue Export** | `job_final_report_publication` + `appsec-review export-github` | `.../out/final_report_sarif/findings.sarif` + `runs/<run-id>/exports/github/` (`appsec-review/github-export-bundle/1`) | **Code-scanning / PR / Issue workflows:** Gate-certified SARIF 2.1.0 plus diff-filtered inline PR review comments (`pr-review-comments.json`), GitHub Security Issues, and slim reproducers (`appsec-review/poc-slim-reproducer/1`) |
| **Detailed Finding Report (`3a` / `3b` / `3c` Code Flows)** | `job_detailed_finding_report` ([guide](operations/job_detailed_finding_report.md)) | `jobs/job_detailed_finding_report/default/current/out/detailed_finding_reports/` (`JSON`, `MD`, `HTML`, `LaTeX`, `PDF`) | **Tech leads & AppSec engineers:** Pairs every publishable confirmed defect with deterministic **`3a`** (source taint/invariant flow), **`3b`** (call-fanout slice from `alternate_cpg` or headless `tool-exe-viewer`), and **`3c`** (intra-procedural function CFG from `alternate_cpg` or `tool-exe-viewer`) diagrams plus forked Lean correspondence context |
| **Protected Developer Dossiers** | `job_dossier_publication` ([guide](operations/dossier-publication.md)) | `jobs/job_dossier_publication/default/current/out/dossier_publications/` (`appsec-review/dossier/1`, up to `128 MiB`, `JSON`/`MD`/`HTML`/`LaTeX`/`PDF`) | **Developers fixing bugs:** Per-confirmed-finding and per-PoC-outcome package containing hash-verified source excerpts, R5/R6 predicate audit basis, Lean counterexample witnesses / qualified proof verdicts, `FlowDiagram` visuals, non-executing PoC unit test + negative control, and inert byte-offset remediation patch + 7-dimension validation receipt |
| **Standalone OpenVEX Export** | `job_openvex_export` ([guide](operations/openvex-export.md)) | `jobs/job_openvex_export/default/current/out/openvex_documents/` | **Supply-chain & VEX consumers:** Deterministic model-free OpenVEX `affected` statements for gate-certified confirmed findings (`urn:appsec-review:source:<sha256>`) + protected limitations companion |
| **Threat Model & STRIDE Views** | `job_threat_model_generation`, `job_threat_model_report` ([guide](operations/threat-model-generation.md)) | `jobs/job_threat_model_generation/default/current/out/` & `jobs/job_threat_model_report/default/current/out/` | **Architects:** Compound Sugiyama DFD/STRIDE SVG views, OTM JSON, `.tm7`, and rendered STRIDE reports |
| **End-of-Run Telemetry & Efficacy Reports** | Run completion + `scripts/render-report.sh --kind telemetry` + `scripts/smoke-score.py` ([guide](operations/smoke-scorecard.md)) | `runs/<run-id>/data/telemetry/report/`, `runs/<run-id>/data/verification/` | **Platform operators & benchmark owners:** Job/model wall-time & token receipts, target-grouped Run-over-Run comparisons, keyed Smoke Scorecards, and offline human decision-quality grading (`--decision-quality` / [decision grades](operations/decision-grades.md)) |

---

## Further Reading

- **Developer Guide (PDF):** [`docs/developer-guide.pdf`](developer-guide.pdf) (source: [`docs/developer-guide.tex`](developer-guide.tex))
- **Executive 1-page overview:** [`docs/overview.md`](overview.md)
- **Full startup flags & TOML gates:** [`docs/operations/review-startup.md`](operations/review-startup.md)
- **Operator wrapper scripts:** [`docs/operations/operator-scripts.md`](operations/operator-scripts.md) and [`scripts/README.md`](../scripts/README.md)
- **Topological recovery & repair admission:** [`docs/operations/recovery-repair.md`](operations/recovery-repair.md)
- **Runtime model profiles:** [`docs/operations/model-profiles.md`](operations/model-profiles.md)
- **Independent Review Club:** [`docs/architecture/independent-review-club.md`](architecture/independent-review-club.md) and [`docs/operations/independent-review-club.md`](operations/independent-review-club.md)
- **Lean 4 formalization & forked finding verification:** [`docs/architecture/lean-formalization-verification.md`](architecture/lean-formalization-verification.md) and [`docs/operations/lean-formalization-verification.md`](operations/lean-formalization-verification.md)
- **LLM response contracts & 3-retry remediation:** [`docs/architecture/llm-response-remediation.md`](architecture/llm-response-remediation.md)
- **PoC & Remediation guides:** [`docs/operations/poc-generation.md`](operations/poc-generation.md) and [`docs/operations/remediation.md`](operations/remediation.md)
- **Architecture & Operations indexes:** [`docs/architecture/README.md`](architecture/README.md) and [`docs/operations/README.md`](operations/README.md)
