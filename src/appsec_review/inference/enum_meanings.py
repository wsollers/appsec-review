"""Canonical semantic definitions for enumerated fields across all LLM contracts and schemas.

Every structured LLM request and response-remediation prompt supplies both the closed allowed set
of each enumerated field and the concrete semantic meaning of every allowed enum value so models
never guess what an enum token represents.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import re
from typing import Any


FIELD_SCOPED_ENUM_MEANINGS: Mapping[str, Mapping[str, str]] = {
    "judge_side": {
        "A": "Side A in the blind-shuffled presentation is supported by the cited evidence on this claim or predicate.",
        "B": "Side B in the blind-shuffled presentation is supported by the cited evidence on this claim or predicate.",
        "both": "Both Side A and Side B establish valid, non-conflicting partial points supported by cited evidence.",
        "neither": "Neither Side A nor Side B substantiates its position with admissible, on-point evidence.",
        "unresolved": "Admitted evidence in the record is insufficient to decide between Side A and Side B.",
    },
    "side_map": {
        "red": "The proponent (Red discovery/hunting/analyst) position.",
        "blue": "The refuter/challenger (Blue control/refutation) position.",
    },
    "stride_letter": {
        "S": "Spoofing identity (STRIDE category S).",
        "T": "Tampering with data or code (STRIDE category T).",
        "R": "Repudiation of actions without auditability (STRIDE category R).",
        "I": "Information disclosure to unauthorized actors (STRIDE category I).",
        "D": "Denial of service or resource exhaustion (STRIDE category D).",
        "E": "Elevation of privilege across a trust boundary (STRIDE category E).",
        "?": "STRIDE category is unspecified or undetermined from available facts.",
    },
    "orientation": {
        "LR": "Left-to-right directed graph layout orientation.",
        "TD": "Top-down directed graph layout orientation.",
    },
    "diagram": {
        "3a": "Finding invariant / taint-flow overview diagram slot (3a).",
        "3b": "Call-fanout / structural neighborhood diagram slot (3b).",
        "3c": "Intra-procedural control-flow graph (CFG) diagram slot (3c).",
    },
    "tier": {
        "1": "Highest-priority hotspot/risk tier (Tier 1).",
        "2": "Secondary priority hotspot/risk tier (Tier 2).",
        "3": "Baseline/tertiary hotspot/risk tier (Tier 3).",
    },
    "action": {
        "retrieve": "Request bounded application-mediated evidence retrieval; include `requests` and omit `result`.",
        "final": "Submit the final structured work product for this cell/task; include `result` (or `results` in OWASP) and omit `requests`.",
        "need_evidence": "Request bounded additional repository descriptor files from `evidence_inventory` before proposing recipes.",
        "propose": "Submit the completed target analysis component proposals and build recipes.",
        "consider": "OWASP Stage 1: formulate bounded control-verification questions per row in scope.",
        "elaborate": "OWASP Stage 2: state observable verification criteria per row and optionally request bounded expansion reads.",
        "gather_evidence": "OWASP Stage 2b: application-mediated evidence gathering turn.",
        "assess": "OWASP Stage 3: record per-obligation outcome and cited evidence IDs before final conclusion.",
        "conclude": "OWASP Stage 4: emit final typed obligation assessments with complete citations.",
    },
    "owasp_outcome": {
        "satisfied": "Complete, unredacted, unambiguous direct source evidence proves the security control obligation holds.",
        "not_satisfied": "Complete, unredacted, unambiguous direct source evidence proves the required control is missing or violated.",
        "partially_satisfied": "Control holds on some execution paths or subjects in scope while others lack enforcement or verification.",
        "cannot_verify": "Available evidence is incomplete, clipped, redacted, ambiguous, or absent; decisive proof is unavailable.",
        "not_applicable": "The question does not fit the code it names: that code has none of the operation, data or interface asked about (`supporting` non-empty).",
    },
    "metadata_claim_field": {
        "version": "Exact upstream release version string attested in component metadata or headers.",
        "purl": "Package URL (`pkg:...`) identifying the upstream component package.",
        "supplier": "Organization or author supplying the upstream component.",
        "download_location": "Canonical upstream distribution or archive download URL.",
        "license_declared": "SPDX license expression or declared license identifier in component files.",
        "upstream": "Canonical upstream source repository URL.",
    },
    "obligation_kind": {
        "counterexample_witness": "Existential or concrete witness proving that an admitted input violates a specification predicate (corroborating the defect).",
        "safety_theorem": "Universal theorem proving that the specification invariant holds across all admitted inputs in the modeled domain (refuting the defect within the model).",
        "none": "No Lean declaration is emitted because disposition is unmodeled_scope or insufficient_specification.",
    },
}


CANONICAL_ENUM_MEANINGS: Mapping[str, str] = {
    # Null / boolean / special literals
    "null": "Explicit JSON null indicating no value applies or none was established.",
    "true": "Boolean true: condition holds or feature is enabled.",
    "false": "Boolean false: condition does not hold or feature is disabled.",
    "none": "None / disabled / no selection applies in this context.",
    "unknown": "Unknown: available deterministic and retrieved facts do not establish a value.",

    # Worker turn & multi-stage actions
    "retrieve": "Request bounded application-mediated evidence retrieval; supply `requests` and omit `result`.",
    "final": "Submit the final structured answer for this task; supply `result` and omit `requests`.",
    "need_evidence": "Request bounded descriptor files from `evidence_inventory` (`{path, sha256, reason}`) before proposing.",
    "propose": "Submit final component proposals and build recipes matching `target-analysis-proposal`.",
    "consider": "Frame one bounded verification question per control row in scope.",
    "elaborate": "Define observable criteria per control row and list bounded expansion `requests` (`[]` if none needed).",
    "assess": "Evaluate each supported obligation in scope with `outcome`, `basis`, and `evidence_ids`.",
    "conclude": "Emit final closed obligation decisions with typed supporting or contradictory references.",

    # ISR & Club proof-obligation predicates (6 core + chain continuity)
    "affected_construct": "Identifies the concrete code construct, sink, or state operation exhibiting the weakness.",
    "attacker_input_control": "Establishes whether and how an untrusted actor controls or influences the input reaching the construct.",
    "source_to_sink_reachability": "Establishes an executable call/dataflow path from an entry point or source to the affected construct.",
    "missing_or_ineffective_guard": "Establishes that no dominating validation, authorization, bounds, or sanitization guard prevents the flaw.",
    "configuration_enables": "Establishes that build flags, runtime configuration, or deployment topology expose the vulnerable path.",
    "security_impact": "Establishes concrete confidentiality, integrity, availability, or trust-boundary impact if triggered.",
    "chain_continuity": "Establishes that postconditions of an upstream chain step satisfy preconditions of the downstream step.",

    # Security predicates (security-predicates/1 — 20 closed values)
    "memory_corruption": "Out-of-bounds write, stack/heap buffer overflow, type confusion, or memory-safety write corruption.",
    "out_of_bounds_read": "Read past allocated buffer/object bounds exposing adjacent or uninitialized memory.",
    "use_after_free": "Dereference, reuse, or double-free of heap/lifetime-managed memory after deallocation or invalidation.",
    "integer_error": "Integer overflow, underflow, signedness/truncation wrap, or unchecked conversion corrupting sizes/indices.",
    "injection": "Improper neutralization of untrusted input interpreted as syntax/commands by a downstream parser or subsystem.",
    "command_injection": "OS shell or process execution where untrusted input alters command structure, binary path, or arguments.",
    "sql_injection": "Database query construction where untrusted input alters SQL/query syntax or predicate semantics.",
    "code_injection": "Dynamic evaluation, template execution, or script compilation of untrusted input as executable code.",
    "path_traversal": "Pathname resolution allowing `..`, symlinks, or absolute paths to escape an intended directory root.",
    "ssrf": "Server-side request forgery allowing untrusted input to direct outbound network requests to unintended targets.",
    "deserialization": "Untrusted object/data deserialization instantiating dangerous types, gadgets, or unvalidated state.",
    "authn_bypass": "Authentication bypass, forged/unverified credentials, session fixation, or broken identity verification.",
    "authz_bypass": "Missing, bypassable, or confused authorization/ownership/role check permitting unauthorized actions.",
    "info_disclosure": "Exposure of sensitive data, secrets, tokens, PII, or internal state to unauthorized actors.",
    "crypto_weakness": "Broken algorithm, hardcoded/weak key, nonce/IV reuse, missing MAC/AEAD, or side-channel-unsafe check.",
    "race_condition": "Time-of-check/time-of-use (TOCTOU), unlocked concurrent state mutation, or atomicity violation.",
    "resource_exhaustion": "Unbounded allocation, algorithmic complexity blowup, lock contention, or handle/descriptor leak.",
    "insecure_configuration": "Permissive defaults, disabled TLS/hardening, over-privileged container/IAM, or debug exposure.",
    "supply_chain_compromise": "Unpinned/unverified dependency, compromised build input, untrusted script download, or artifact tampering.",
    "other": "Concrete security consequence not covered by a more specific `security_predicate` token.",

    # Claim states & dispositions
    "proposed": "Initial unverified claim proposed by a discovery or hunting cell before refutation/verification.",
    "supported": "Claim has supporting direct evidence and no decisive refutation, but lacks full confirmation on every required predicate.",
    "confirmed": "Every required proof obligation is independently verified by admissible direct evidence with no refutation.",
    "contradicted": "Direct evidence decisively refutes the claimed weakness, reachability, or missing-guard premise.",
    "not_reachable": "Direct call-graph, CFG, or dead-code evidence proves no executable path reaches the construct.",
    "not_exploitable_in_observed_configuration": "Construct exists in source, but observed build/deployment configuration prevents exploitation.",
    "insufficient_evidence": "Inspected evidence neither confirms nor refutes the claim; unresolved predicates remain.",
    "duplicate": "Claim represents the exact same underlying defect and anchor as an already-recorded canonical claim.",
    "out_of_scope": "Target path, generated/test fixture, or third-party asset lies outside the admitted review scope.",
    "coverage_gap": "Required evidence, index shard, or build artifact was unavailable, preventing verification.",

    # Evidence stances & relation kinds
    "supports": "Cited evidence directly substantiates that the claim or proof obligation holds.",
    "contradicts": "Cited evidence directly refutes the claim or shows an effective dominating guard/control.",
    "qualifies": "Cited evidence narrows preconditions, attacker model, exposure boundary, or severity without full refutation.",
    "unresolved": "Cited or available evidence leaves the question open without establishing support or contradiction.",
    "duplicates": "Marks a claim as duplicating another claim's defect identity.",
    "possible_duplicate": "Nominates two claims as potentially overlapping defects without merging them.",
    "derives_from": "Marks a claim or finding as derived from an upstream lead, proposition, or parent claim.",
    "supersedes": "Marks a refined claim as replacing an earlier coarser formulation.",
    "component_of_chain": "Links a claim as one step inside a multi-step attack chain.",
    "requests_evidence": "Records a bounded follow-up request for missing evidence on a specific predicate.",

    # Judge verdicts & outcomes
    "red_correct": "Judge concluded the proponent (Red) position is substantiated over the refuter (Blue) challenge.",
    "blue_correct": "Judge concluded the refuter (Blue) challenge decisively refutes or qualifies the proponent claim.",
    "partly": "Judge concluded Red established core construct/reachability facts while Blue established material qualifications.",
    "neither": "Judge concluded neither Red nor Blue grounded its decisive assertions in admissible cited evidence.",
    "not_convened": "No adjudication judge was convened because independent verification settled the claim directly.",

    # Severity & scoring vocabularies
    "critical": "Critical severity: unauthenticated or low-barrier compromise of code execution, root trust, or bulk secrets.",
    "high": "High severity: serious exploitable security impact crossing a trust boundary without unusual preconditions.",
    "medium": "Medium severity: meaningful security weakness requiring preconditions, privileged access, or bounded impact.",
    "low": "Low severity: defense-in-depth weakness, constrained local exposure, or minimal standalone impact.",
    "info": "Informational observation with no direct standalone exploitability.",
    "informational": "Informational severity level with no direct standalone security exploitability.",
    "CRITICAL": "Critical severity rating.",
    "HIGH": "High severity rating.",
    "MEDIUM": "Medium severity rating.",
    "LOW": "Low severity rating.",
    "INFO": "Informational severity rating.",
    "UNKNOWN": "Severity or status could not be determined from available evidence.",
    "UNSPECIFIED": "Severity or classification was not specified by the upstream source.",

    # Lead triage basis
    "code_context": "Severity assessed from concrete source/call/guard context surrounding the scanner observation.",
    "cwe_consequence": "Severity grounded in the CWE weakness class consequence for the observed construct.",
    "rule_precision": "Severity grounded in scanner rule specificity and observed sink/input characteristics.",
    "scanner_rule_context": "Severity grounded in the scanner rule's check semantics and local observation facts.",
    "insufficient_context": "Supplied lead slice lacks enough context to assign a severity (`severity` must be `null` or floor-bounded).",

    # PoC generation statuses & decline reasons
    "compile_verified": "Generated PoC harness compiled cleanly against the accepted target build environment.",
    "compile_failed": "Generated PoC harness failed compilation; does not refute the underlying security finding.",
    "artifact_generated": "PoC source artifact was generated and static/syntax-checked without native compiler execution.",
    "policy_denied": "Generated PoC violated static safety policy (forbidden network/process/filesystem primitives).",
    "not_applicable": "Finding class or non-callable configuration artifact cannot be represented as a function-level PoC.",
    "unsafe_to_attempt": "Constructing a harness would require prohibited destructive/live-exploit primitives disallowed by policy.",
    "eligible": "Finding meets state, severity, and PoC-basis criteria for PoC generation.",
    "plan_generated": "PoC plan/brief was produced prior to harness compilation.",
    "verification_succeeded": "PoC verification checks succeeded.",
    "verification_failed": "PoC verification checks failed.",
    "execution_unavailable": "Required build/execution environment was unavailable to verify the PoC.",

    # Remediation planning & validation vocabularies
    "proposal_generated": "Exact, minimal source remediation patch and regression specification were produced (`patch` must be non-null).",
    "manual_design_required": "Fixing the defect safely requires broader architectural/API redesign outside bounded local patching (`patch` must be `null`).",
    "capped": "Item was omitted because a configured per-job processing cap was reached.",
    "analyst_supported": "Independent semantic reviewer verified the patch resolves the violated invariant without regressions.",
    "analyst_contradicted": "Independent semantic reviewer found the patch incomplete, bypassable, or behavior-breaking.",
    "analyst_unresolved": "Independent semantic reviewer could not conclusively verify patch completeness from available context.",
    "static_checked": "Remediation patch passed static AST/lexical and independent semantic review checks.",
    "build_verified": "Remediation patch passed independent semantic review and compiled cleanly in the isolated build container.",
    "rejected": "Proposal or patch was rejected by deterministic or semantic validation.",
    "inconclusive": "Validation checks were inconclusive due to missing build context or unresolved evidence.",
    "manual_validation_required": "Patch modifies files outside exact single-TU replay coverage; manual build/test verification is required.",

    # OWASP assessment & verification vocabularies
    "satisfied": "Obligation is proven satisfied by complete, unredacted, unambiguous direct source evidence (`supporting` non-empty).",
    "not_satisfied": "Obligation is proven violated/missing by complete, unredacted, unambiguous direct source evidence (`contradictory` non-empty).",
    "cannot_verify": "Evidence is incomplete, clipped, redacted, ambiguous, or missing; decisive judgment is withheld.",
    "cannot_determine": "Applicability of the control cannot be determined from available component metadata.",
    "independently_assessed": "Control gap was re-assessed by a blinded independent reviewer.",
    "no_failure_found": "One assessor says satisfied, the other that the question does not apply: neither saw a failure. Not a verified pass.",
    "depends_on_switch": "Both assessors find the code right only while a build option or runtime setting has its shipped value. Not a verified pass.",
    "dissent": "Blinded independent reviewer disagreed with the primary assessor's outcome.",

    # Independent Review Club vocabularies
    "outside_in": "Entry-to-sink reading direction: trace external inputs, routes, and trust boundaries inward to state/sinks.",
    "inside_out": "Sink/invariant-outward reading direction: inspect critical state, invariants, and sinks first, then trace callers.",
    "narrows": "Blue challenge narrows preconditions, reachability scope, or impact without refuting the core defect.",
    "agrees_narrowed": "Team lead agrees with Embedded Blue's narrowing qualification and incorporates the tighter scope.",
    "disagrees_proceed": "Team lead records reasoned disagreement with Embedded Blue using cited evidence and forwards proposition for blind verification.",
    "withdrawn_contradicted": "Team lead withdraws proposition because Embedded Blue's cited counterevidence decisively refutes it.",

    # Bounded comparison vocabularies
    "mismatch_supported": "Cited excerpts establish a concrete mismatch/violation answering the approved security question.",
    "consistent_with_control": "Cited excerpts show implementation behavior satisfies the expected security invariant.",

    # Lean 4 formalization & finding verification vocabularies
    "formulated": "Candidate claim maps cleanly onto modeled Lean 4 definitions; a self-contained theorem or counterexample witness declaration is supplied.",
    "unmodeled_scope": "Claimed defect concerns source or system behavior outside the formalization's modeled functions, excerpts, or abstraction domain.",
    "insufficient_specification": "Modeled Lean modules touch the file, but available definitions do not express the claimed invariant without inventing new axioms.",
    "counterexample_witness": "Existential or concrete witness proving that an admitted input violates a specification predicate (corroborating the defect).",
    "safety_theorem": "Universal theorem proving that the specification invariant holds across all admitted inputs in the modeled domain (refuting the defect within the model).",
    "corroborated_by_counterexample": "Lean kernel verified a concrete specification-negation counterexample witness with zero sorryAx, strongly corroborating the finding.",
    "refuted_by_proof": "Lean kernel and leanchecker verified a safety theorem over a SHA-256-verified whole-value model excerpt with zero sorryAx and no native_decide/bv_decide.",
    "model_proven_correspondence_assumed": "Lean kernel verified a safety theorem over an abstract projection or unverified excerpt where source-to-model correspondence remains an assumption.",
    "COUNTEREXAMPLE_CHECKED": "Kernel-checked existential or decidable counterexample witness against the formal specification.",
    "SOURCE_PROPERTY_PROVEN": "Kernel-checked safety theorem backed by verified SHA-256 source excerpt correspondence on a whole-value model.",
    "MODEL_PROVEN": "Kernel-checked safety theorem on an abstract model whose native source correspondence is assumed rather than excerpt-complete.",
    "NONE": "No kernel-verified Lean proof or counterexample witness was established.",
    "EXCERPT_SHA256_VERIFIED": "check-sources.sh SHA-256 excerpt digest matched the immutable target snapshot and covers the affected construct.",
    "SOURCE_CORRESPONDENCE_ASSUMED": "Formal model is a partial projection or omits native effects, so native source equivalence is an explicit assumption.",
    "EXCERPT_MISMATCH": "check-sources.sh digest differed from the target file; model proofs cannot refute source findings.",
    "UNMODELED": "Affected construct is outside Lean formalization coverage.",
    "whole_value_model": "Every branch of the function's ordinary value transformation is modeled at the specified Lean interface.",
    "projection": "Formal model deliberately projects selected observations while omitting branches, side effects, or fields outside study scope.",
    "unmodeled": "No behavioral Lean 4 model covers this source file or interface.",
    "Partial": "Selected observations or functions in this file have Lean 4 models or projections.",
    "Excluded": "File is explicitly excluded from the Lean formalization study.",
    "Unsupported": "File or interface has no behavioral Lean 4 model.",
    "verified": "Baseline Lean 4 formalization built cleanly, passed leanchecker replay, passed axiom audit, and verified source excerpt digests.",
    "degraded": "Execution completed with one or more recorded producer gaps after a non-halting tool, model, or correspondence fault.",
    "completed": "Execution completed across all eligible candidates.",
    "available": "Structured resource or coverage map was parsed and verified.",
    "unavailable": "Upstream resource or formalization summary was unavailable.",

    # Build recipe & build repair vocabularies
    "IMAGE_REPAIR": "Build failure is caused by a missing container package, environment variable, or dependency restore repairable in the build image.",
    "NOT_IMAGE_REPAIRABLE": "Build failure stems from source code errors, unsupported platform toolchains, or non-image causes.",
    "bridge": "Controlled container bridge networking permitted only during explicit dependency-restore steps.",
    "pip": "Python pip package manager.",
    "npm": "Node.js npm package manager.",
    "pnpm": "Node.js pnpm package manager.",
    "yarn": "Node.js Yarn package manager.",
    "cargo": "Rust Cargo package manager.",
    "go": "Go module toolchain (`go mod`).",
    "mvn": "Apache Maven Java build/dependency manager.",
    "gradle": "Gradle JVM/Android build/dependency manager.",
    "dotnet": ".NET NuGet CLI (`dotnet restore`).",
    "composer": "PHP Composer dependency manager.",
    "native": "C/C++ native compilation build image profile.",
    "rust": "Rust toolchain build image profile.",
    "java": "Java/JVM toolchain build image profile.",
    "android": "Android SDK/NDK build image profile.",
    "node": "Node.js/JavaScript/TypeScript build image profile.",
    "python": "Python runtime/build image profile.",
    "php": "PHP runtime/build image profile.",
    "wasm": "WebAssembly toolchain build image profile.",

    # Dependency intelligence & SBOM vocabularies
    "library": "Standalone third-party or first-party software library component.",
    "sdk-component": "Sub-component belonging to a multi-library SDK or framework distribution.",
    "prod": "Production runtime deployment exposure.",
    "preprod": "Pre-production / staging deployment exposure.",
    "qa": "Quality-assurance / test-only exposure.",
    "debug": "Debug-only build configuration exposure.",
    "dev": "Development-only build/tooling exposure (or `dev` runtime profile when naming a profile).",
    "symbol_reachable": "Target call graph proves first-party code reaches an affected symbol in the vulnerable dependency.",
    "package_imported": "Target imports or links the affected package, but symbol-level call reachability is unproven.",
    "transitive_only": "Dependency appears only transitively with no direct first-party import observed.",
    "unreachable_in_target": "Call-graph/link evidence shows the vulnerable symbol/module is not linked or called by the target.",

    # Ship-block policy statuses
    "ship_blocking": "Confirmed high/critical finding meeting ship-block policy with distinct-model verification requirements satisfied.",
    "ship_blocking_pending_distinct_verification": "Meets ship-block severity/state criteria, awaiting distinct-model verification.",
    "needs_verification": "Supported unconfirmed finding requiring verification before ship-block determination.",
    "decision_pending": "Finding requires human/policy review before final ship-block disposition.",
    "not_ship_blocking": "Finding does not trigger ship-block release criteria under the active policy.",

    # Interchange & execution statuses
    "SUCCEEDED": "Execution unit or job completed cleanly with zero coverage gaps.",
    "COMPLETED_WITH_GAPS": "Execution completed and published valid outputs while recording one or more explicit `producer-gap/1` coverage gaps.",
    "COMPLETED": "Execution completed.",
    "FAILED": "Execution failed and did not seal a complete output.",
    "BLOCKED": "Execution could not proceed because a required upstream prerequisite was unavailable or blocked.",
    "BLOCKED_BY_COMPILE": "Analysis unit was blocked because the upstream compilation unit failed to build.",
    "INVALID_COMPILE_DATABASE": "Compile database (`compile_commands.json`) was missing or invalid for compiled analysis.",
    "NOT_APPLICABLE": "Job or check does not apply to the target's languages, artifacts, or configuration.",
    "CONFIGURED_DISABLED": "Job or capability was explicitly disabled in the active configuration.",
    "PARTIAL": "Output covers a subset of target scopes with explicit gaps recorded for omitted scopes.",
    "TIMED_OUT": "Execution exceeded its configured wall-clock timeout.",
    "TIMEOUT": "Operation timed out at its configured deadline.",
    "OOM_KILLED": "Container or subprocess was terminated by the kernel out-of-memory killer.",
    "STOPPED": "Execution stopped early due to run cancellation or admission stop latch.",
    "UNFINISHED": "Multi-step replay or repair stopped before reaching a terminal success/failure state.",
    "AVAILABLE": "Resource, artifact, or environment declaration is present and readable.",
    "UNAVAILABLE": "Resource, artifact, or producer output was not available.",
    "ABSENT": "Optional target file or environment artifact does not exist in the repository.",
    "ACCEPTED": "Artifact or proposal passed schema and integrity validation and was admitted.",
    "REJECTED": "Artifact or proposal failed validation and was refused admission.",
    "RUNNING": "Task or model call is currently in progress.",
    "SKIPPED": "Task was skipped because inputs or conditions did not require execution.",
    "SKIPPED_NA": "Capability was skipped because the target contains no applicable files/constructs.",
    "SKIPPED_POLICY": "Capability was skipped by explicit configuration policy.",
    "COMPLETE": "All expected units/lanes completed with zero gaps.",
    "DEGRADED": "Published with one or more accounted gaps or degraded lanes; never a clean bill of health.",
    "EMPTY": "No applicable inputs or items existed to process.",
    "CANCELED": "Execution was canceled before completion.",
    "GAP": "Capability experienced a recorded coverage gap.",
    "PUBLISHABLE": "Report is publishable with zero recorded coverage-gap limitations.",
    "PUBLISHABLE_WITH_LIMITATIONS": "Report is publishable with explicit disclosed coverage limitations/gaps.",
    "BLOCK_RELEASE": "Release readiness posture: confirmed ship-blocking defects block release.",
    "REVIEW_REQUIRED_GAPS_PRESENT": "Release readiness posture: unresolved coverage gaps or pending verifications require review.",
    "READY_WITH_RESIDUAL_ACCEPTANCE": "Release readiness posture: no ship-blocking defects; residual risks/limitations documented.",
}


def _load_taxonomy_meanings() -> dict[str, str]:
    """Load security-tagging role/asset/behavior vocabulary descriptions when available."""
    out: dict[str, str] = {}
    try:
        from appsec_review.application_paths import application_root
        from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
        vocab = load_vocabulary(application_root("appsec-review.toml"))
        for ns_name, ns in vocab.namespaces.items():
            for term, desc in getattr(ns, "descriptions", {}).items():
                if isinstance(desc, str) and desc.strip():
                    out.setdefault(term, desc.strip())
            for term in ns.terms:
                out.setdefault(
                    term,
                    f"Controlled `{ns_name}` security-tagging facet term `{term}` from the repository taxonomy.",
                )
    except Exception:
        pass
    return out


_TAXONOMY_CACHE: dict[str, str] | None = None


def _humanize_identifier(token: str, *, field_path: str = "", schema_id: str = "") -> str:
    """Deterministic, domain-accurate semantic description for structured schema tokens."""
    if token.startswith("job_"):
        human = token.removeprefix("job_").replace("_", " ")
        return f"Registered pipeline job `{token}` ({human})."
    if token.startswith(("copilot-", "fast-triage", "wsollers1-")) or token == "prod":
        return f"Configured runtime profile `{token}` selecting model routing, budgets, and build policy."
    if re.fullmatch(r"CWE-\d+", token):
        return f"MITRE Common Weakness Enumeration identifier `{token}`."
    if token.startswith("asr:"):
        parts = token.split(":")
        kind = parts[1] if len(parts) > 1 else "entity"
        return f"Canonical run-scoped logical entity identity of kind `{kind}`."
    leaf = field_path.rsplit(".", 1)[-1].replace("[]", "").strip("$")
    words = token.replace("-", " ").replace("_", " ").strip()
    if leaf in {"language", "languages", "source_languages"}:
        return f"Programming or markup language `{token}`."
    if leaf in {"indexes", "index"}:
        return f"Admitted retrieval index shard `{token}`."
    if leaf in {"mode"}:
        return f"Operation query mode `{token}` selecting the returned projection or traversal."
    if leaf in {"sink_class"}:
        return f"Security-sensitive sink classification `{token}` ({words})."
    if leaf in {"source_class"}:
        return f"Untrusted or external input source classification `{token}` ({words})."
    if leaf in {"specialist"}:
        return f"Domain specialist review lane `{token}` ({words})."
    if leaf in {"requested_kind", "entity_kind", "kind", "node_kind"}:
        return f"Typed artifact, graph, or evidence record kind `{token}` ({words})."
    if leaf in {"edge_kind", "relations"}:
        return f"Directed program-graph or provenance relation `{token}` ({words})."
    if leaf in {"guard_polarity"}:
        return f"Control-flow guard check category `{token}` ({words})."
    if leaf in {"role", "roles"}:
        return f"Bounded worker or component role `{token}` ({words})."
    if leaf in {"strategy"}:
        return f"Structured security hunting strategy `{token}` ({words})."
    if leaf in {"signal"}:
        return f"Prioritization or source-history risk signal `{token}` ({words})."
    if leaf in {"query_set"}:
        return f"Precomputed retrieval query set `{token}` ({words})."
    if leaf in {"code", "reason_code", "warrant_reason_code", "drift_kind"}:
        return f"Closed diagnostic or gap reason code `{token}` indicating {words}."
    if leaf in {"status", "state", "outcome", "disposition", "control_status", "verification_status", "delivery_state"}:
        return f"Closed lifecycle or assessment state `{token}` ({words})."
    if schema_id:
        short_schema = schema_id.rsplit("/", 1)[-1].removesuffix(".schema.json")
        return f"Closed `{short_schema}` `{leaf or 'enum'}` value `{token}` representing {words}."
    return f"Closed enumerated value `{token}` representing {words}."


def describe_enum_value(
    value: Any,
    *,
    field_path: str = "",
    schema_id: str = "",
    schema_description: str = "",
    x_enum_descriptions: Mapping[str, str] | None = None,
) -> str:
    """Return a non-empty, human-clear semantic description for one enum value."""
    global _TAXONOMY_CACHE
    token = "null" if value is None else ("true" if value is True else "false" if value is False else str(value))

    if isinstance(x_enum_descriptions, Mapping):
        explicit = x_enum_descriptions.get(token)
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip()

    norm_path = field_path.lower()
    for scope_key, table in FIELD_SCOPED_ENUM_MEANINGS.items():
        if scope_key in norm_path and token in table:
            return table[token]
    if token in {"A", "B"} and ("judge" in norm_path or "judge" in schema_id.lower()):
        return FIELD_SCOPED_ENUM_MEANINGS["judge_side"][token]
    if token in {"S", "T", "R", "I", "D", "E", "?"} and ("stride" in norm_path or "threat" in schema_id.lower()):
        return FIELD_SCOPED_ENUM_MEANINGS["stride_letter"][token]
    if "owasp" in schema_id.lower() and token in FIELD_SCOPED_ENUM_MEANINGS["owasp_outcome"]:
        return FIELD_SCOPED_ENUM_MEANINGS["owasp_outcome"][token]

    if token in CANONICAL_ENUM_MEANINGS:
        return CANONICAL_ENUM_MEANINGS[token]

    if _TAXONOMY_CACHE is None:
        _TAXONOMY_CACHE = _load_taxonomy_meanings()
    if token in _TAXONOMY_CACHE:
        return _TAXONOMY_CACHE[token]

    return _humanize_identifier(token, field_path=field_path, schema_id=schema_id)


def describe_enum_values(
    values: Sequence[Any],
    *,
    field_path: str = "",
    schema_id: str = "",
    schema_description: str = "",
    x_enum_descriptions: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return an ordered mapping `{token_str: semantic_meaning}` for every value in `values`."""
    result: dict[str, str] = {}
    for val in values:
        key = "null" if val is None else ("true" if val is True else "false" if val is False else str(val))
        result[key] = describe_enum_value(
            val,
            field_path=field_path,
            schema_id=schema_id,
            schema_description=schema_description,
            x_enum_descriptions=x_enum_descriptions,
        )
    return result
