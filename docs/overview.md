---
title: "How an appsec-review run works"
kind: "architecture"
subsystem: "overview"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# How an appsec-review run works

`appsec-review` examines a pinned target—either a local checkout or a composed multi-repository
system—and produces an application-security report, developer dossiers, code-flow slices, and VEX
exports linked to admitted source or tool-artifact evidence. Jobs retain structured predicate
decisions, citations, named coverage gaps, and execution receipts. These make the result auditable;
they do not prove every claim is correct or every relevant behavior was checked.

For the complete operator and engineering manual—covering host setup, container provisioning,
all 71 semantic jobs, analyzer and language support matrices, the 18 runtime model profiles
(including `copilot-prod-neon`, `copilot-prod-neon-hydrogen`, `copilot-prod-neon-no-build`,
`copilot-prod-hybrid`, `fast-triage`, and `copilot-fast-triage`),
Day-2 monitoring/recovery, and deliverable triage—read the
[**User guide**](user-guide.md).

![How an appsec-review run works: a pinned target is acquired or re-verified, then six conceptual stages cover acquisition, build, analysis and formalization, indexing, AI review and forked Lean verification, and reporting, retaining evidence and receipts.](assets/review-pipeline.svg)

## The six stages

| Stage | What happens | What you get | Read more |
|---|---|---|---|
| 1 Acquire | A configured system's pinned components are acquired or existing components are re-verified. A supplied checkout can also be reviewed without acquisition. Intake records the bounded source snapshot; image readiness verifies declared identities. | Retained source/provenance identities and explicit acquisition limits. | [Target acquisition](operations/job_target_acquisition.md), [Image-pin verification](operations/job_image_pin_verification.md) |
| 2 Understand and build | The code is catalogued by language, component and build system. An analysis plan selects build/analysis work. Isolated build lanes capture compiler invocations, link graphs, sanitizer builds and debug symbols under declared container/host policies. | A code map, build/capture receipts, DWARF/PDB symbols and named unavailable or incomplete work; not an unconditional reproducibility guarantee. | [Target analysis planning](operations/job_target_analysis_plan.md), [Acquisition and build architecture](architecture/target-acquisition-and-build.md) |
| 3 Analyze and formalize | Declared producers analyze source, compiled C/C++ AST/IR, asynchronous Lean 4 `formalization/` packages (`job_lean_formalization`: Python SHA-256 excerpt check, `coverage.md` scope/fidelity map, offline `tool-lean` `lake build` + `leanchecker` + `#print axioms`), opt-in ESBMC and CBMC checks of functions with scanner findings, decompiled and `peelf_viewer`-dissected binaries (`peelf_dissection/1`), dependencies, history, CI configuration and produced artifacts. Applicable CodeQL and Tree-sitter branches add relational, AST and CFG facts. | Normalized observations, sealed `.olean` formalization cache & coverage map, binary function/guard facts, SBOM/reachability context and graph facts with source or artifact references where available. A scanner lead is not yet a finding. | [CodeQL analysis](operations/job_codeql_analysis.md), [Lean formalization](architecture/lean-formalization-verification.md), [Scanner architecture](architecture/scanners-and-evidence-collection.md), [Dependency intelligence](operations/job_dependency_intelligence.md) |
| 4 Index & posture | Supported outputs are linked into unified code-graph/Alternate-CPG slices, security tags, the OWASP ASVS 5.0.0 control workbench (`FM-*` -> MITRE crosswalk), automated DFD/STRIDE threat models and `RetrievalCore` SQLite/FTS5 shards. | Accepted searchable evidence, threat boundaries and control-gap records with producer and coverage identities, while keeping protected raw artifacts isolated. | [Review data indexing](operations/job_review_data_indexing.md), [OWASP workbench](architecture/owasp-control-workbench.md), [DFD & threat model](architecture/dfd-and-threat-model-generation.md) |
| 5 AI review & forked Lean check | Three discovery cohorts—the SAST-blind Independent Hunt Club (`job_independent_review_club`), SAST/tool-seeded Lane A (`lead_review`), and multi-area threat/control-gap Lane B (`hunt_review`)—stream through `CooperatingStagePipeline` and lock-free `AtomicMaildirSpool` (`max_reanalysis_bounces = 2` in `copilot-prod-hybrid`) under the global 3-retry [LLM response contract](architecture/llm-response-remediation.md), overlapping `club_verification` concurrently with `lead_review` + `hunt_review` before deterministic R5 adjudication (`adjudication-rules/1` + opt-in `r3-verifier-judge-tiebreak/1`), novel Club finding promotion, and multi-finding attack-chain composition. `job_source_only_judgment` then records one blind verdict per finding from its text and the source alone, which changes no finding. Candidate/adjudicated findings fork into `job_lean_finding_verification` (`tool-lean` 2 CPU / 4 GiB, 3-layer `COMPLETED_WITH_GAPS` fault barrier) to produce `COUNTEREXAMPLE_CHECKED` witnesses and `SOURCE_PROPERTY_PROVEN` vs `MODEL_PROVEN` verdicts. | Structured predicate decisions, kernel-checked Lean witnesses and qualified safety proofs, citations, falsified/unreachable dispositions, coverage limitations and model receipts. | [Independent Review Club](architecture/independent-review-club.md), [Inference security review](operations/job_inference_security_review.md), [Forked Lean check](operations/job_lean_finding_verification.md), [Review architecture](architecture/review-inference-and-guidance.md) |
| 6 Validate & report | Decoupled parallel `PoC || Remediation` lanes—multi-language AST/policy-checked PoC unit-test generation (`compile_check = true` native object/sanitizer replay, enriched with Lean counterexample witnesses) and `4x` parallel `WireCodec`-canonicalized exact byte-offset remediation planning/validation—feed `4x` parallel protected developer dossiers before one deterministic final publication gate, which feeds `4x` parallel executive report PDFs, workbench/suite HTML verified by `truth_audit.py` for zero placeholder/redaction drift and exact metrics parity, detailed `3a`/`3b`/`3c` finding reports, SARIF and `1x` single-load OpenVEX exports. | Certified executive reports, truth-audited HTML deliverables, developer dossiers, code-flow visuals, SARIF 2.1.0 and OpenVEX documents with explicit evidence and availability boundaries. | [Final report](operations/job_final_report_publication.md), [Dossier publication](operations/job_dossier_publication.md), [Reporting architecture](architecture/reporting-and-metrics.md) |

## End-to-end architecture dataflow

This is a conceptual evidence flow, not the complete scheduling graph or a grant to consume
every predecessor. Typed `Artifact` `PRODUCES`/`CONSUMES` contracts (`src/appsec_review/jobs/artifacts.py`)
govern consumption. The checked-in recipe registers **71 jobs**: **69 `review_graph` declarations**,
of which **51 are enabled** by default. Off by default are `job_cpg_analysis`, `job_svf_alias_analysis`,
`job_library_reachability`, `job_linked_binary_index`, `job_results_repository_push`, `job_memory_introspection`,
`job_cbmc_analysis` (`--cbmc` turns it on),
`job_esbmc_analysis` (`--esbmc` turns it on) and the ten jobs that decide findings with Lean models; standalone
maintenance sync (`job_third_party_data_sync`) and internal build iteration (`job_build_iteration`)
have separate dispatch boundaries.

```mermaid
flowchart TB
  subgraph S12["Stages 1-2: Acquire, Catalog & Build"]
    acq["job_target_acquisition / job_review_intake"] --> cat["job_target_catalog / job_target_analysis_plan"]
    cat --> bld["job_project_build / job_language_build / job_sanitizer_build"]
  end
  subgraph S3["Stage 3: Static, Graph, Formal, Binary & Supply-Chain Producers"]
    bld --> ts["job_tree_sitter_ast: AST + appsec-review/tree-sitter-cfg/1"]
    cat --> cql["job_codeql_analysis: SARIF + graph exports"]
    bld --> cql
    bld --> cpp["job_cpp_compiled_analysis / job_cpp_symbol_index / job_clang_static_analysis"]
    cpp --> pbs["job_post_build_security_assessment: hardening + peelf_dissection/1"]
    ts --> cgi["job_code_graph_index: appsec-review/alternate-cpg/1"]
    cql --> cgi
    cpp --> cgi
    cat --> leanf["job_lean_formalization: SHA-256 excerpt check + coverage.md + offline tool-lean .olean cache"]
    cpp --> cbmc["job_cbmc_analysis (opt-in): bounded original-source function-entry checks"]
    cql --> cbmc
    cpp --> esbmc["job_esbmc_analysis (opt-in): bounded function-entry checks, C and modern C++"]
    cql --> esbmc
    cat --> ev["job_evidence_collection: corroborated SAST + OSV index"]
    cat --> dep["job_dependency_intelligence: appsec-review/sca-reachability/1"]
    ev --> dep
    ev --> cbmc
    ev --> esbmc
    cat --> ctx["job_ci_configuration_analysis / job_source_history_analysis / job_artifact_security_analysis / job_binary_evidence_indexing"]
    retired["job_cpg_analysis / job_svf_alias_analysis: disabled by default; manual opt-in"]
    cpp -.-> memi["job_memory_introspection: memory operations and allocators of C/C++; disabled by default"]
    cat -.-> memi
  end
  subgraph S4["Stage 4: Unified Indexing, Prioritization, OWASP & Threat Model"]
    prio["job_review_prioritization: appsec-review/review-prioritization-signals/1"]
    ev --> prio
    cql --> libs["job_library_reachability: CVEs of bundled libraries, linkage and callers (off by default; manual opt-in)"]
    cql --> prog["job_program_reachability: whole-program store for the reachability check of issues"]
    prog --> inro["job_input_route_index: where outside input enters and what it gets to, for reviewers to look up"]
    dep --> prio
    ctx --> prio
    cgi --> tag["job_security_tagging"]
    tag --> owasp["job_owasp_control_assessment: ASVS 5.0.0 + FM-* -> MITRE"]
    owasp --> tm["job_threat_model_generation: DFD + STRIDE + OTM/TM7/SVG"]
    tm --> tmr["job_threat_model_report: async STRIDE + DFD PDF/HTML (off critical path)"]
    cgi --> idx["job_review_data_indexing: RetrievalCore shards + validation_snapshot"]
    ev --> idx
    cbmc --> idx
    esbmc --> idx
    dep --> idx
    prio --> idx
    owasp --> idx
    pbs --> idx
    tm --> idx
  end
  subgraph S5["Stage 5: Three-Cohort AI Review, Forked Lean Check & Static Validation"]
    idx --> pkg["job_review_package_assembly"]
    pkg --> doc["job_document_issue_analysis: spec/doc drift ledger"]
    doc --> club["job_independent_review_club: SAST-blind Turn-0/1 -> seal -> streaming Blue & reanalysis -> verifier handoffs"]
    doc --> inf["job_inference_security_review: streaming Lane A + Lane B || club_verification -> R5/R3 adjudication, novel promotion & chains"]
    club --> inf
    inf --> leanv["job_lean_finding_verification: forked lean_obligation_writer + tool-lean witnesses & SOURCE_PROPERTY_PROVEN / MODEL_PROVEN"]
    leanf --> leanv
    inf --> srcj["job_source_only_judgment: one blind verdict per finding from its text and the source; recorded only"]
    inf --> poc["job_poc_generation: 9-lang AST/policy checks + compile_check=true replay (parallel with remediation)"]
    leanv --> poc
    inf --> rem["job_remediation_planning / job_remediation_validation: 4x parallel WireCodec exact patches & syntax checks"]
  end
  subgraph S6["Stage 6: Gate, Executive Report, Dossiers & Exports"]
    inf --> dos["job_dossier_publication: appsec-review/dossier/1"]
    poc --> dos
    rem --> dos
    leanv --> dos
    dos --> gate["job_final_publication_gate"]
    inf --> gate
    poc --> gate
    rem --> gate
    club --> gate
    leanv --> gate
    srcj --> gate
    gate --> rep["job_final_report_publication: appsec-review/final-report/4 + Candidate A/B/C + truth_audit HTML + SARIF 2.1.0"]
    leanv --> rep
    gate --> vex["job_openvex_export: confirmed affected-only export + optional dependency companion"]
    gate --> dfr["job_detailed_finding_report: appsec-review/detailed-finding-report/1 + 3a/3b/3c slices (alternate_cpg + exe_viewer)"]
    leanv --> dfr
    rep --> push["job_results_repository_push: sends the reports to a configured repository (off by default)"]
    dfr --> push
    vex --> push
  end
```

The report renders deterministic Markdown and HTML, a configured executive PDF, and compact
visual `Candidate A`, `Candidate B`, and `Candidate C` executive reports from the certified gate
snapshot and gate-bound dossiers, while `job_detailed_finding_report` pairs each confirmed defect
with deterministic `3a` (source taint flow), `3b` (call-fanout slice), and `3c` (function CFG)
diagrams and run-completion efficacy archival records target-grouped Run-over-Run and Smoke
Effectiveness reports. The published instance's `pdf` outcome and renderer receipt distinguish
rendered, failed and disabled output; the initial JSON's pre-render `not_rendered` declaration is
not that outcome. Radar `/2` (`appsec-review/security-radar-tracker/2`) retains unknown
measurements as `null` with reasons (**N/A** in renderings), not measured zero. Protected dossier
PDFs remain separate. See [final report publication](operations/final-report.md#the-report).
Report-design mockups are proposals, not the output of this implementation or evidence of a
successful renderer run.

## What makes the result trustworthy

- **Explicit execution policy.** Tool identities, isolation, network and signing policy have
  distinct recorded boundaries. Acquisition and some build paths are not offline containers;
  see [images and deployment](architecture/images-and-deployment.md).
- **Evidence-linked decisions.** Source or tool-artifact citations support bounded predicates.
  Correct byte binding does not replace independent verification of the security claim.
- **Gaps remain limitations.** Inspect producer coverage (`status.json` and streaming `gaps.jsonl`)
  and reported gaps together, including
  [known accounting limits](architecture/runtime-interchange.md#named-gaps). Missing coverage is
  not a clean result.
- **Inputs are data.** Target text does not grant model-worker authority. Approved build adapters
  can execute build commands under their separate policy; this is not an absolute prohibition on
  executing target-owned build code.
- **Immutable published evidence.** Under `appsec-review/immutable-directory/1`, sealed attempt
  outputs (`jobs/<job_id>/<instance>/attempt_<NNNN>/out/`), `status.json`
  (`appsec-review/instance-status/1`), `gaps.jsonl` (`appsec-review/producer-gap/1`), atomic
  `current -> attempt_<NNNN>` symlinks, frozen configuration and hash-pinned guidance bundles are
  retained under `runs/<run-id>/`. Mutable scratch workspaces stay separate; later attempts never
  overwrite previously sealed evidence.

## What it does not claim

A completed run is a milestone, not proof that the code is secure or that coverage accounting is
complete. Scanner output is a lead until the review verifies it. Generated PoCs and remediation
regressions are not executed. The pipeline performs build/compile checks and can ingest existing
execution evidence; these do not establish runtime reproduction.

## Where to go next

- [**User guide**](user-guide.md) for the end-to-end operator and engineering guide.
- [Architecture index](architecture/README.md) for the design of each subsystem.
- [Review startup](operations/review-startup.md) to run a review.
- [Agent navigation](agent-reader.md) for agents working on this repository.
