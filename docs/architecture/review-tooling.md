---
title: "Review tools: purpose, expected output and model use"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_artifact_security_analysis", "job_cbmc_analysis", "job_ci_configuration_analysis", "job_clang_static_analysis", "job_codeql_analysis", "job_cpg_analysis", "job_cpp_compiled_analysis", "job_cpp_symbol_index", "job_dependency_intelligence", "job_esbmc_analysis", "job_evidence_collection", "job_review_data_indexing", "job_sanitizer_build", "job_source_history_analysis", "job_svf_alias_analysis", "job_test_coverage", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Review tools: purpose, expected output and model use

This page lists the SAST engines, scanners and analysis tools that a review runs, and for each one
answers three questions:

1. **Why** we run it.
2. **What we expect** from it as deterministic, run-owned evidence.
3. **What the model gets** from it during inference.

Every tool is a pinned, offline image registered in [`containers/catalog.toml`](../../containers/catalog.toml)
and launched by the named job. Tool output is evidence and prioritization context, never a verdict.
Scanner results become reported-severity *leads* through the versioned lead families in
[`src/appsec_review/review/lead_families.py`](../../src/appsec_review/review/lead_families.py);
graph, syntax and context producers reach the model through the bounded retrieval queries
(`query_code_graph`, `query_cpg_slice`, `query_build_security` and so on) named in
[Retrieval surfaces](retrieval-surfaces.md). A missing, skipped or failed tool is a named coverage
gap, never evidence that the target is clean.

## Source SAST

- **CodeQL** (`job_codeql_analysis`, project-derived CodeQL images)
  - *Why:* the primary semantic engine. It builds a compiler-resolved database per language and
    runs interprocedural dataflow and taint queries that pattern matchers cannot.
  - *What we expect:* SARIF results with source-to-sink `codeFlows`, plus seeded graph exports
    (calls, sources, sinks, flow summaries, paths, guards, ranges) around accepted findings, at the
    `codeql_semantic` resolution tier.
  - *What the model gets:* `codeql` family leads with exact flow steps, and `query_codeql_neighborhood`,
    `query_code_graph`, `query_call_paths` and `query_guard_dominators` answers it can cite as
    observed graph evidence when deciding reachability and whether a guard really dominates a sink.
- **Semgrep CE** (`job_evidence_collection`, `tool-semgrep`)
  - *Why:* fast, broad, multi-language pattern SAST that needs no build, and runs the per-run
    lock-verified rule sets, including the [SEI CERT rule pack](sei-cert-rule-pack.md).
  - *What we expect:* located rule matches with rule id, CWE/CERT mapping and severity across every
    supported language in the accepted source scope.
  - *What the model gets:* `source_sast` leads that seed review cells, with rule meaning and CERT
    mapping to frame the hypothesis it must confirm or refute against source lines.
- **OpenGrep** (`job_evidence_collection`, `tool-opengrep`)
  - *Why:* a second engine for the same portable SEI CERT pack, so rule behaviour does not depend
    on one engine's semantics.
  - *What we expect:* the CERT-rule matches OpenGrep produces. The same rule at the same line from
    both engines is correlated into one lead with two members.
  - *What the model gets:* `source_sast` leads without duplicates, with both engines' membership
    visible on a correlated lead.
- **Clang-Tidy and Clang Static Analyzer** (`job_clang_static_analysis`, `tool-clang-static-analysis`)
  - *Why:* compiler-accurate C/C++ checks over the accepted `compile_commands.json`, with
    path-sensitive symbolic execution for memory and API misuse.
  - *What we expect:* diagnostics for null dereference, use-after-free, leaks, uninitialized use,
    bounds and insecure API calls, tied to exact translation units.
  - *What the model gets:* `source_sast` leads with checker paths, and diagnostic context in seeded
    neighborhoods that shows the condition sequence leading to the reported defect.
- **Infer** (`job_cpp_compiled_analysis`, `tool-infer`)
  - *Why:* interprocedural, compositional C/C++ analysis of memory, lifetime, resource and
    concurrency bugs that local checkers miss.
  - *What we expect:* null-dereference, resource-leak, buffer-overrun and race reports with traces.
  - *What the model gets:* `source_sast` leads whose interprocedural traces point it at the callee
    or caller where the defect becomes reachable.
- **Cppcheck** (`job_evidence_collection`, `tool-cppcheck`)
  - *Why:* a build-tolerant C/C++ analyzer that still runs when a compile database is incomplete.
  - *What we expect:* warning-class diagnostics (bounds, uninitialized data, misuse), optionally
    informed by the sanitized compile database.
  - *What the model gets:* `source_sast` leads that keep C/C++ coverage alive for code the
    compiler-backed tools could not build.
- **gosec** (`job_evidence_collection`, `tool-gosec`)
  - *Why:* Go-specific security rules (injection, weak crypto, unsafe file and TLS handling).
  - *What we expect:* located Go findings with rule id and CWE.
  - *What the model gets:* `source_sast` leads for Go code with language-specific sink semantics.
- **SpotBugs with Find Security Bugs** (`job_evidence_collection`, `job_artifact_security_analysis`,
  `tool-spotbugs`)
  - *Why:* JVM bytecode analysis sees compiled Java/Kotlin behaviour, including generated code.
  - *What we expect:* security bug instances (injection, crypto, deserialization, path traversal)
    mapped back to classes and source lines where possible. The scanned archives include bundled libraries, so
    each finding's class and archive decide whether it is project code
    ([rule](indexing-and-query-reuse.md#whose-code-a-bytecode-finding-is-in)).
  - *What the model gets:* `source_sast` and `artifact_scanner` leads, each bug instance at its own
    severity, for JVM targets.
- **PMD** (`job_evidence_collection`, `tool-pmd`)
  - *Why:* Java source AST analysis with a pinned security-focused ruleset.
  - *What we expect:* located Java rule violations relevant to security.
  - *What the model gets:* `source_sast` leads for Java source; stylistic rule classes are filtered
    out of the lead list before the model sees them.
- **PHPStan, Psalm and PHP_CodeSniffer** (`job_evidence_collection`, `tool-phpstan`, `tool-psalm`,
  `tool-phpcs`)
  - *Why:* PHP type analysis (PHPStan), taint analysis (Psalm) and security sniffs (PHPCS) together
    cover PHP, which the other engines handle weakly.
  - *What we expect:* type errors, tainted-input flows and sniff violations with file and line.
  - *What the model gets:* `source_sast` leads for PHP, with Psalm taint flows as source-to-sink
    hints it must verify.
- **mobsfscan** (`job_evidence_collection`, `tool-mobsfscan`)
  - *Why:* mobile (Android/iOS) source rules for platform-specific misuse.
  - *What we expect:* findings such as insecure storage, WebView, crypto and manifest issues.
  - *What the model gets:* `source_sast` leads framed by mobile platform threats.
- **ShellCheck** (`job_evidence_collection`, `tool-shellcheck`)
  - *Why:* shell scripts in build, install and CI paths are frequent injection and quoting bugs.
  - *What we expect:* located shell diagnostics (unquoted expansion, word splitting, unsafe `eval`).
  - *What the model gets:* `source_sast` leads for scripts, which matter most when the script runs
    with untrusted input or elevated privilege.

## Secrets

- **Gitleaks** (`job_evidence_collection` and build capture, `tool-gitleaks`)
  - *Why:* hard-coded credentials in source and build output are direct, high-impact exposures.
  - *What we expect:* redacted secret matches with rule id and location; the secret value is never
    retained.
  - *What the model gets:* `secret` family leads (CWE-798, reported severity `unknown`) with
    location only, so it reasons about exposure and use without ever seeing the secret.

## Dependencies and supply chain

- **Syft** (`job_evidence_collection`, `job_dependency_intelligence`, `tool-syft`)
  - *Why:* an SBOM of the source tree and built artifacts is the inventory every advisory matcher
    needs.
  - *What we expect:* package identities, versions and locations; enriched into SPDX 2.3 by
    dependency intelligence.
  - *What the model gets:* inventory context, not leads: which third-party packages and versions are
    present when it weighs a dependency advisory or a call into library code.
- **Grype** (`job_evidence_collection`, `job_artifact_security_analysis`, `tool-grype`)
  - *Why:* matches the Syft SBOM against a pinned offline vulnerability database.
  - *What we expect:* advisory matches per package with CVE, fixed version and severity.
  - *What the model gets:* `dependency_advisory` leads with bounded advisory context and CVSS, plus
    `query_sca_reachability` to ask whether first-party code reaches the vulnerable function.
- **OSV-Scanner** (`job_evidence_collection`, `job_artifact_security_analysis`, `tool-osv-scanner`)
  - *Why:* lockfile-precise matching against an immutable local OSV snapshot, independent of Grype.
  - *What we expect:* OSV vulnerability matches per lockfile ecosystem.
  - *What the model gets:* `dependency_advisory` leads that corroborate or extend Grype's.
- **cve-bin-tool** (`job_artifact_security_analysis`, `tool-cve-bin-tool`)
  - *Why:* finds vulnerable components embedded in produced binaries, where no manifest exists.
  - *What we expect:* version-string matches of binaries against a verified local CVE database.
  - *What the model gets:* `artifact_scanner` leads for statically linked or vendored code that the
    SBOM tools cannot see.
- **OpenSSF Scorecard data** (`job_dependency_intelligence`)
  - *Why:* project-health signals help rank which dependencies deserve scrutiny.
  - *What we expect:* per-dependency Scorecard checks from synced third-party data.
  - *What the model gets:* dependency-risk context for prioritization; never a finding by itself.

## Binaries and build artifacts

- **blint** (`job_artifact_security_analysis`, `job_evidence_collection`, `tool-blint`)
  - *Why:* checks that built binaries carry expected hardening (PIE, RELRO, NX, stack protector,
    fortify, CFG).
  - *What we expect:* one check result per binary and property, at its own severity.
  - *What the model gets:* `artifact_scanner` leads (one per check result) and, with the
    deterministic post-build rules, `query_build_security` answers, so it can judge whether a memory
    bug is easier to exploit.
- **Native C/C++ toolchain: Clang AST, LLVM IR and ELF/symbols** (`job_cpp_compiled_analysis`,
  `tool-native-cpp`)
  - *Why:* reproduces configure and compilation offline to capture exactly what the compiler saw.
  - *What we expect:* compile databases, Clang ASTs, LLVM IR and symbol tables for accepted scopes;
    these feed Clang analysis, clangd, SVF, ESBMC, CBMC and CodeQL replay.
  - *What the model gets:* compiler-resolved functions, calls and control flow through
    `query_code_graph` and `query_cfg_function`, rather than guesses from text.
- **AddressSanitizer and UndefinedBehaviorSanitizer builds** (`job_sanitizer_build`)
  - *Why:* static tools miss some memory errors; an instrumented build is the basis for precise
    dynamic confirmation later.
  - *What we expect:* instrumented build outputs with a per-output record of whether the
    instrumentation took effect. The job does not run them.
  - *What the model gets:* `query_sanitizer_readiness`, which tells it whether a proof of concept can
    be validated under a sanitizer for a given finding.
- **Ghidra** (`appsec-review binary-decompile` pre-run command, `tool-ghidra`)
  - *Why:* some components arrive only as third-party binaries with no source.
  - *What we expect:* headless disassembly and decompilation into bounded structured exports
    (functions, calls, imports, strings, pseudo-C).
  - *What the model gets:* binary-derived context through `query_artifacts` and debug-symbol
    queries, explicitly labelled as not equivalent to original source.

## Infrastructure, containers and CI

- **Checkov** (`job_evidence_collection`, `job_ci_configuration_analysis`, `tool-checkov`)
  - *Why:* policy checks for IaC (Terraform, Kubernetes, CloudFormation, Dockerfiles, workflows).
  - *What we expect:* failed policy checks with resource and location.
  - *What the model gets:* `config_scanner` leads describing deployment misconfiguration that can
    widen a code-level weakness.
- **Trivy (config mode)** (`job_evidence_collection`, `tool-trivy`)
  - *Why:* a second IaC and Dockerfile misconfiguration engine with different rule coverage.
  - *What we expect:* misconfiguration findings with severity and location.
  - *What the model gets:* `config_scanner` leads that give a second rule set's view alongside
    Checkov.
- **Hadolint** (`job_evidence_collection`, `tool-hadolint`)
  - *Why:* Dockerfile best-practice and safety linting (root user, unpinned bases, unsafe `ADD`).
  - *What we expect:* located Dockerfile rule violations.
  - *What the model gets:* `config_scanner` leads about the container build and runtime posture.
- **zizmor** (`job_ci_configuration_analysis`, `tool-zizmor`)
  - *Why:* GitHub Actions security analysis: injection through expressions, excessive permissions,
    untrusted checkout, unpinned actions.
  - *What we expect:* workflow and action security findings.
  - *What the model gets:* `ci_rule` leads and `query_ci_configuration` answers about how the
    target is built and released.
- **actionlint** (`job_ci_configuration_analysis`, `tool-actionlint`)
  - *Why:* static syntax and semantic checks of GitHub Actions files, including embedded shell.
  - *What we expect:* workflow syntax, expression and type errors.
  - *What the model gets:* `ci_rule` leads and CI context that complements zizmor.

## Code structure and graph context

- **Tree-sitter** (`job_tree_sitter_ast`, `tool-tree-sitter`)
  - *Why:* language-wide syntax for every accepted file, independent of whether it builds.
  - *What we expect:* located AST nodes, definitions, calls, imports and identifiers per language
    partition.
  - *What the model gets:* `query_syntax` answers to locate functions and call sites quickly; these
    are written syntax, not resolved references.
- **clangd indexer** (`job_cpp_symbol_index`, `tool-clangd-indexer`)
  - *Why:* a semantic C/C++ symbol and reference index from the compile database, including
    clang-cl commands.
  - *What we expect:* resolved symbol definitions and references.
  - *What the model gets:* accurate go-to-definition and find-references inside graph queries, so it
    follows the right overload or declaration.
- **Joern** (`job_cpg_analysis`, `tool-joern`; opt-in, disabled by default)
  - *Why:* a code property graph combining AST, CFG and PDG for C/C++.
  - *What we expect:* retained CPG bytes and bounded per-function exports for seeded units.
  - *What the model gets:* `query_cpg_slice` backward and forward slices and CFG context for tracing
    `source -> transform -> sink`.
- **SVF** (`job_svf_alias_analysis`, `tool-svf`; opt-in, disabled by default)
  - *Why:* Andersen points-to and indirect-call resolution over LLVM bitcode, which call graphs
    built without alias analysis get wrong.
  - *What we expect:* points-to sets, indirect call targets and memory-object accessors that
    cross-check CodeQL's graph.
  - *What the model gets:* memory and caller context on C/C++ lead packages, showing who else can
    reach the same object or call through the same function pointer.
- **ESBMC** (`job_esbmc_analysis`, `tool-esbmc`)
  - *Why:* CBMC's compiler stops at C++98. ESBMC reads C and modern C++ through Clang and can exhibit
    a concrete violation in the function containing a scanner lead.
  - *What we expect:* one judgment per function with its bounds, the branches reached, every stub
    and a bounded counterexample preview. Files that ESBMC's library models can't parse are gaps.
  - *What the model gets:* a conditional witness, or a "not found within these bounds" that lists
    how it can be wrong; never proof, caller reachability or automatic confirmation.
- **CBMC** (`job_cbmc_analysis`, `tool-cbmc`; opt-in, disabled by default)
  - *Why:* bounded model checking can exhibit a concrete violation of a safety property in the
    function containing a scanner lead.
  - *What we expect:* per-property judgments with recorded entry assumptions and bounds, and
    bounded counterexample previews.
  - *What the model gets:* a conditional witness or a bounded "not found" for the leaded function;
    never unbounded proof, caller reachability or automatic confirmation.

## History, coverage and indexing

- **Git** (`job_source_history_analysis`, `tool-git`)
  - *Why:* code that changes often, was fixed and reverted, or has many authors is where new bugs
    cluster.
  - *What we expect:* the Security Instability Index and a bounded hotspot index over files and
    functions.
  - *What the model gets:* `query_hotspots` and ordering of review attention; a history signal never
    creates or raises a finding.
- **Test-coverage parsers** (`job_test_coverage`)
  - *Why:* untested security-relevant code deserves earlier attention.
  - *What we expect:* coverage signals from reports the accepted builds already emitted; no tests are
    run.
  - *What the model gets:* `query_engineering_signals` context to prioritize, never evidence that
    covered code is safe.
- **SQLite FTS5** (`job_review_data_indexing`, `tool-sqlite-fts`)
  - *Why:* bounded full-text indices let workers query evidence instead of scanning target trees.
  - *What we expect:* validated, immutable FTS shards built from sanitized JSONL.
  - *What the model gets:* the backing for `query_observations`, `query_dataset_inventory` and other
    text retrieval, with every result keeping its source identity.

## Related pages

- [Scanners and evidence collection](scanners-and-evidence-collection.md)
- [Code intelligence](code-intelligence.md)
- [Retrieval surfaces](retrieval-surfaces.md)
- [Static analysis operations](../operations/static-analysis.md)
