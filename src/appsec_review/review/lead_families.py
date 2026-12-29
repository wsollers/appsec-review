"""Versioned lead-family normalization over accepted shards (lane A intake).

Every accepted lead family has one versioned rule that maps an accepted record to a normalized
*reported* severity. Reported severity orders review work; it is never an adjudicated severity, and
an unmapped label stays ``unknown`` rather than low. A family whose accepted producer shard is
absent yields a coverage gap, never an empty (clean) lead list.

Families: source SAST and CodeQL reuse ``retrieval.observations`` normalization and the accepted
``scanner_correlation`` lead facts of ``indexing/sast.py``; artifact scanners; dependency
advisories (the advisory's own CVSS; else the pinned NVD CVSS, preferring v4.0, then v3.1, v3.0
and v2, with basis ``nvd-cvss-band``; else the advisory's severity label); CI rules; post-build
hardening checks; OWASP control failures; secret scanner findings (``secret``: unknown reported severity, rule
CWE-798, no scanner value or match ever kept) and Dockerfile/IaC misconfiguration (``config_scanner``).
:data:`OBSERVATION_PRODUCERS` is the explicit lead decision per observation producer; an observation whose
scanner is neither mapped nor listed as a deliberate non-lead is a named ``unmapped_observations`` gap. Dependency and artifact-scanner leads carry the bounded
``advisory_context`` of ``review.advisories`` (reference context only).

Review scope (T-165, T-167): after normalization, a lead located in a source file whose disposition is not
``first_party`` (``review.dispositions``), or whose observation matches a configured stylistic rule class
(``review.lead_filters``), leaves ``LeadCollection.leads`` and is kept in ``LeadCollection.excluded`` with its
reason. So does a ``generic-api-key`` hit that shows an ordinary code name and no literal value
(``generic_key_hits``). Exclusion is a scope decision recorded as ``not_admitted``; it is never a coverage gap, and
the observation stays in the index and in scanner coverage.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
import math
from pathlib import PurePosixPath
import re
from typing import TYPE_CHECKING, Any

from appsec_review.generic_key_hits import GENERIC_KEY_RULE, ORDINARY_CODE_REASON, KeyHit, key_hit, native_results
from appsec_review.indexing.products_base import AcceptedShards
from appsec_review.indexing.sast import (
    RULE_VERSION as CORRELATION_RULE, LeadAuditError, build_scanner_correlation,
)
from appsec_review.process_launch import PROCESS_LAUNCHES
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.retrieval.observations import (
    RECORD_KIND_FINDING, RECORD_KIND_SUMMARY, SEVERITY_ORDER, SEVERITY_RULE, classify, normalize_reported_severity,
    rule_of, scanner_of,
)
from appsec_review.retrieval.rule_tags import cert_rules, cert_severity_tag, property_cwes
from appsec_review.review import advisories as advisory_reference
from appsec_review.review.cert_weaknesses import cwes_for_cert
from appsec_review.review.dispositions import EXCLUDED_DISPOSITIONS, FIRST_PARTY
from appsec_review.review.identity import sha256_hex
from appsec_review.review.lead_filters import STYLISTIC, LeadFilters, StylisticRuleClass
from appsec_review.review.lead_rules import rule_tags
from appsec_review.review.models import IntegrityError
from appsec_review.review.repeated_patterns import (
    RepeatedPattern, accepted_source_lines, group_repeated_patterns, grouped_members,
)
from appsec_review.review.scope import AcceptedScope, ScopeGap, sorted_gaps
from appsec_review.review.secret_redaction import redact_message_for_request

if TYPE_CHECKING:
    from appsec_review.review.risk_exceptions import ExceptionPolicy

SECRET_CWE = "CWE-798"       # rule-level mapping of the ``secret`` family: use of hard-coded credentials
ARTIFACT_FINDING, ARTIFACT_SUMMARY = RECORD_KIND_FINDING, RECORD_KIND_SUMMARY

FAMILIES = ("source_sast", "codeql", "artifact_scanner", "dependency_advisory", "ci_rule",
            "post_build_hardening", "owasp_control", "secret", "config_scanner")
FAMILY_RULES = {family: f"appsec-review/lead-family/{family}/1" for family in FAMILIES}
# Families whose versioned rule consults the pinned NVD CVSS when the scanner reports none.
FAMILY_RULES.update({family: f"appsec-review/lead-family/{family}/2"
                     for family in ("artifact_scanner", "dependency_advisory")})
# source_sast/2: the family also takes shellcheck, psalm and Infer (job_cpp_compiled_analysis).
# source_sast/3: shellcheck and psalm follow from their true categories (``shell_lint``, ``source_sast``) instead of
# a scanner-id decision, so they also join the accepted ``scanner_correlation/2`` lead facts (suppression and
# duplicate state); severity unchanged.
# source_sast/4: a lead without a source path leaves review scope when indexing found that its class belongs to a
# library; one whose origin nothing decides stays in scope as ``undecided``.
FAMILY_RULES["source_sast"] = "appsec-review/lead-family/source_sast/4"
# artifact_scanner/3: one lead per artifact FINDING (a blint check result, a SpotBugs bug instance, an OSV
# vulnerability), at its own native severity; scan-run summaries and inventory rows are deliberate non-leads.
# (/2 admitted one lead per artifact scan, nested findings collapsed to ``unknown``.)
FAMILY_RULES["artifact_scanner"] = "appsec-review/lead-family/artifact_scanner/3"
# owasp_control/3: a lead that rests only on answers given for another component names that component's lead as the
# one it duplicates.
# owasp_control/4: one lead per failing function, at its own place; the row stays a lead only for failures without one.
FAMILY_RULES["owasp_control"] = "appsec-review/lead-family/owasp_control/4"
ADVISORY_FAMILIES = frozenset({"artifact_scanner", "dependency_advisory"})
MANIFEST_CONSOLIDATION_FAMILIES = frozenset({"config_scanner", "ci_rule"})
DEPENDENCY_MANIFEST_CONSOLIDATION_FAMILIES = frozenset({"dependency_advisory"})
_EXACT_MANIFEST_NAMES = frozenset({
    "cmakelists.txt", "makefile", "gnumakefile", "cargo.toml", "cargo.lock",
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
    "pnpm-lock.yaml", "bun.lock", "bun.lockb", "pyproject.toml", "poetry.lock",
    "pdm.lock", "uv.lock", "pipfile", "pipfile.lock", "setup.py", "setup.cfg",
    "go.mod", "go.sum", "go.work", "go.work.sum", "pom.xml", "gradle.lockfile",
    "gradle.properties", "gemfile", "gemfile.lock", "composer.json", "composer.lock",
    "packages.config", "packages.lock.json", "directory.packages.props",
    "directory.build.props", "vcpkg.json", "vcpkg-configuration.json",
    "conanfile.txt", "conanfile.py", "conan.lock", "workspace", "workspace.bazel",
    "module.bazel", "build", "build.bazel", "pubspec.yaml", "pubspec.lock",
    "mix.exs", "mix.lock", "rebar.config", "rebar.lock", "package.resolved",
    "podfile", "podfile.lock", "renv.lock", "environment.yml", "conda-lock.yml",
})
_MANIFEST_PREFIXES = (
    "dockerfile", "containerfile", "requirements", "constraints",
    "build.gradle", "settings.gradle", "gemfile", "pipfile", "cartfile",
)
_MANIFEST_SUFFIXES = frozenset({
    ".cmake", ".lock", ".toml", ".json", ".yaml", ".yml", ".xml", ".gradle",
    ".csproj", ".fsproj", ".vbproj", ".vcxproj", ".props", ".targets",
    ".gemspec", ".podspec", ".tf", ".tfvars", ".hcl", ".ini", ".cfg", ".conf",
})


def is_dependency_manifest_path(path: str | None) -> bool:
    """True when ``path`` names a dependency manifest, lockfile, IaC, or build configuration file."""
    if not path:
        return False
    norm = str(path).replace("\\", "/").strip("/")
    if not norm:
        return False
    p = PurePosixPath(norm)
    name = p.name.lower()
    suffix = p.suffix.lower()
    if name in _EXACT_MANIFEST_NAMES or name.startswith(_MANIFEST_PREFIXES):
        return True
    if suffix in _MANIFEST_SUFFIXES:
        return True
    return "lock" in name or "sbom" in name or "manifest" in name
# Producer whose accepted shard must exist for the family to have coverage.
FAMILY_PRODUCERS = {
    "source_sast": ("source_sast",), "codeql": ("codeql",), "artifact_scanner": ("artifact_scanner",),
    "dependency_advisory": ("dependency_scanner", "artifact_scanner"), "ci_rule": ("ci_configuration",),
    "post_build_hardening": ("post_build_hardening",), "owasp_control": ("control_evidence",),
    "secret": ("secret_scanner",), "config_scanner": ("config_scanner",),
}


@dataclass(frozen=True, slots=True)
class ProducerDecision:
    """The explicit lead decision for one observation producer: a family, or the reason it is not a lead."""

    job: str                      # the producing job
    scanner: str                  # scanner id (``tool-*``, ``infer``, ...), ``*`` for every scanner of the job
    family: str | None            # None: deliberately not a lead
    reason: str

    def __post_init__(self) -> None:
        if not self.reason or (self.family is not None and self.family not in FAMILIES):
            raise ValueError(f"a producer decision names a known family or none, and always a reason: {self}")


_EV, _CLANG, _CPP = "job_evidence_collection", "job_clang_static_analysis", "job_cpp_compiled_analysis"
_POST_BUILD = "job_post_build_security_assessment"
_CODEQL, _ARTIFACT, _CI ="job_codeql_analysis", "job_artifact_security_analysis", "job_ci_configuration_analysis"
# Every producer of ``tool_observation`` rows in the accepted observation index and what lane A does with its
# rows. A producer or scanner absent from this table is a named coverage gap at assembly, and
# ``tests/review/test_lead_coverage.py`` fails when a producer in the code is absent from it.
OBSERVATION_PRODUCERS: tuple[ProducerDecision, ...] = (
    # Not listed here, because the parser's true category already decides the family through CLASS_FAMILY:
    # tool-gitleaks (``secret_detection`` -> secret), tool-shellcheck (``shell_lint``) and tool-psalm
    # (``source_sast``) -> source_sast, tool-hadolint (``config_lint``) -> config_scanner.
    # ``tests/review/test_lead_coverage.py`` proves every adapter tool is decided by one or the other.
    *(ProducerDecision(_EV, tool, "source_sast", "source SAST") for tool in (
        "tool-semgrep", "tool-opengrep", "tool-gosec", "tool-mobsfscan", "tool-cppcheck", "tool-pmd",
        "tool-phpstan", "tool-phpcs", "tool-spotbugs")),
    ProducerDecision(_EV, "tool-osv-scanner", "dependency_advisory", "dependency advisory"),
    ProducerDecision(_EV, "tool-grype", "dependency_advisory", "dependency advisory"),
    *(ProducerDecision(_EV, tool, "config_scanner", "Dockerfile and IaC misconfiguration") for tool in (
        "tool-checkov", "tool-trivy")),
    ProducerDecision(_EV, "tool-zizmor", None,
                     "GitHub Actions findings are reviewed from job_ci_configuration_analysis, which runs zizmor on "
                     "the same workflow files (ci_rule); mapping both would duplicate every lead"),
    ProducerDecision(_EV, "tool-syft", None, "SBOM inventory: package rows are context for dependency review, "
                                             "not findings"),
    ProducerDecision(_EV, "tool-blint", None,
                     "binary hardening of catalog binaries has no source line; built-artifact hardening is reviewed "
                     "from job_artifact_security_analysis (artifact_scanner, one lead per check result) and "
                     "post_build_hardening. Each row already is one check result at its own severity; admitting "
                     "catalog binaries as leads is a separate scoping decision"),
    ProducerDecision(_CLANG, "*", "source_sast", "Clang Static Analyzer and clang-tidy findings"),
    ProducerDecision("job_threat_model_generation", "threat-model-stride", None,
                     "STRIDE threat-model candidate prompts are DFD routing context (zero direct predicates), "
                     "reviewed through Lane B unit/package context rather than Lane A SAST lead packages"),
    ProducerDecision(_CPP, "infer", "source_sast", "Infer findings (null dereference, leaks, buffer overrun)"),
    ProducerDecision(_CODEQL, "*", "codeql", "CodeQL results"),
    ProducerDecision(_ARTIFACT, "*", "artifact_scanner",
                     "per-finding artifact records (``record_kind: finding``: a blint check result, a SpotBugs bug "
                     "instance, an OSV or Grype match); scan-run summaries (``record_kind: scan_summary``, class "
                     "diagnostic or inventory) are non-leads by class and a record of neither kind is an "
                     "unmapped_observations gap"),
    ProducerDecision(_CI, "*", "ci_rule", "CI configuration rules"),
    # Producers of ``tool_observation`` rows outside the ``observations`` index.
    ProducerDecision(_POST_BUILD, "deterministic-build-security-rules", "post_build_hardening",
                     "build_security index; FAIL checks are leads, PASS and UNKNOWN are coverage"),
    ProducerDecision(_POST_BUILD, "*", None,
                     "any other post-build observation is model-proposed output, never scanner evidence"),
    ProducerDecision("job_code_graph_index", "*", None,
                     "graph index rows are derived code-graph context (clang-tidy diagnostics, CPG functions), "
                     "reviewed through the package neighborhood, not through lead packages"),
    ProducerDecision("job_cpg_analysis", "*", None,
                     "Joern publishes evidence-artifact and CPG function rows, no tool observations"),
    # job_dependency_intelligence: the ``native-advisory`` observations shard carries one ``finding`` per NVD CPE
    # range match of a corroborated native release (class dependency through its category, so the family is
    # decided before this table is consulted); its ``scan_summary`` rows are class diagnostic. The job's other
    # tool_observation rows live in the ``inventory`` index: native evidence spans (header literals, manifest
    # fields) that corroborate a component identity, not findings.
    ProducerDecision("job_dependency_intelligence", "native-advisory-lookup", "dependency_advisory",
                     "NVD CPE range match of a corroborated native release (lead with vendor confidence)"),
    ProducerDecision("job_dependency_intelligence", "*", None,
                     "native dependency evidence rows (header literals, manifest and build fields) are SBOM "
                     "provenance indexed in the inventory shard, not findings"),
    ProducerDecision("job_library_reachability", "library-reachability", "dependency_advisory",
                     "known CVE of a bundled library that is reachable, or present with unknown reachability; a match whose "
                     "vulnerable code is absent or fixed is a diagnostic row"),
)
# Observation class -> family for a scanner the table does not name (fail toward review, not toward silence);
# classes that are never findings.
CLASS_FAMILY = {"source_sast": "source_sast", "secret": "secret", "configuration": "config_scanner"}
NOT_A_LEAD_CLASSES: Mapping[str, str] = {
    "diagnostic": "tool diagnostics and artifact scan-run summaries describe a scanner run, not the target; they "
                  "surface as coverage gaps",
    "inventory": "software inventory rows (syft packages, artifact inventory scans) are context, not findings",
    "binary": "binary-hardening rows outside the artifact job: see the tool-blint decision",
}


def producer_decision(job: str | None, scanner: str) -> ProducerDecision | None:
    """The explicit decision for ``scanner`` of ``job``; versioned scanner ids match by their leading id."""
    names = {scanner, scanner.split(":", 1)[0]}
    decisions = [item for item in OBSERVATION_PRODUCERS if item.job == job]
    return next((item for item in decisions if item.scanner in names),
                next((item for item in decisions if item.scanner == "*"), None))
# Producers whose partial or stale coverage qualifies a family without deciding its availability.
FAMILY_CONTEXT_PRODUCERS = {
    "source_sast": ("scanner_correlation",), "codeql": ("scanner_correlation",),
    "dependency_advisory": ("dependency_advisories", "reference_intelligence"),
}
ARTIFACT_KINDS = frozenset({
    EntityKind.EXECUTABLE.value, EntityKind.LIBRARY.value, EntityKind.OBJECT_FILE.value,
    EntityKind.BUILD_ARTIFACT.value, EntityKind.PACKAGE.value, EntityKind.ARCHIVE_MEMBER.value,
    EntityKind.BYTECODE_MODULE.value, EntityKind.MANAGED_ASSEMBLY.value, EntityKind.WASM_MODULE.value,
    EntityKind.EVIDENCE_ARTIFACT.value,
})
_CWE = re.compile(r"(?i)\bcwe[-_/ ]?0*(\d{1,5})\b")
_MESSAGE_BOUND = 1024


SEVERITY_SOURCES = ("rule_table", "cwe_catalog", "model_triage")
ASSESSED_VALUES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True, slots=True)
class AssessedSeverity:
    """An audited severity assessed beside the scanner's reported one (``review.lead_triage``).

    It orders and admits the lead only; it never feeds scoring, ship-block decisions or claim states.
    """

    value: str
    source: str                     # rule_table | cwe_catalog | model_triage
    basis: str
    reason: str
    version: str                    # the rule-table version, or the triage prompt/guidance version
    triage_id: str

    def __post_init__(self) -> None:
        if self.value not in ASSESSED_VALUES or self.source not in SEVERITY_SOURCES:
            raise ValueError(f"invalid assessed severity: {self.value}/{self.source}")

    def record(self) -> dict[str, str]:
        return {"value": self.value, "source": self.source, "basis": self.basis, "reason": self.reason,
                "rule_or_prompt_version": self.version, "triage_id": self.triage_id}


@dataclass(frozen=True, slots=True)
class LeadTriage:
    """The triage outcome the severity-triage step hands to lead collection for one lead."""

    state: str                              # assessed | unresolved | not_needed
    assessed: AssessedSeverity | None = None
    gap: str | None = None                  # triage_failed:<code> / triage_skipped:<code> for an unresolved lead
    reason: str | None = None               # why the lead stays unknown (the model's reason for insufficient context)
    references: tuple[Mapping[str, Any], ...] = ()


# The outcome of the first check (review.lead_first_check) for one in-scope lead; every such lead has exactly one.
FIRST_CHECK_ADMITTED = "admitted_without_check"     # admission took the lead, no check was wanted, all are vetted
FIRST_CHECK_RATED = "admitted_rated"                # admission took the lead, and its rating does not speak against it
FIRST_CHECK_UNRATED = "admitted_unrated"            # admission took the lead, and it has no usable rating
FIRST_CHECK_RATED_BELOW = "rated_below_vetting"     # rated below what job.vetting reviews; not a verdict on its truth
FIRST_CHECK_NOT_SCORED = "not_scored"               # would get a package, but has no valid rating after all tries
FIRST_CHECK_NOT_REACHABLE = "not_reachable"         # goes on by its rating, but no untrusted input reaches it
FIRST_CHECK_NO_INPUT_PATH = "set_aside_by_model"    # the same, and a model answered part of that question
FIRST_CHECK_NO_ROUTE_FOUND = "no_route_found"       # goes on by its rating; no route to it was found, and none ruled out
FIRST_CHECK_MISSING_FACT = "missing_fact"           # goes on by its rating; every route to it lacks a named fact
FIRST_CHECK_FILE_NOT_BUILT = "file_not_built"       # goes on by its rating; no analysed build has its C or C++ file
FIRST_CHECK_FILE_NOT_PARSED = "file_not_parsed"     # goes on by its rating; tree-sitter has no usable output for its file
FIRST_CHECK_LOOKS_REAL = "looks_real"
FIRST_CHECK_HARMLESS = "true_but_harmless"          # the remark is right, without an effect on security or stability
FIRST_CHECK_HARMLESS_SET_ASIDE = "true_but_harmless_not_admitted"   # the same, and admit_true_but_harmless is off
FIRST_CHECK_REJECTED = "does_not_look_real"
FIRST_CHECK_REJECTED_ADMITTED = "does_not_look_real_admitted"       # the same, and admit_not_real is on
FIRST_CHECK_UNDECIDED = "undecided"                 # looked at twice, or no further source to look at
FIRST_CHECK_NO_SOURCE = "no_source"                 # undecided, and the lead points at no source text at all
FIRST_CHECK_SET_ASIDE = "undecided_not_admitted"    # undecided with its code shown whole, and admit_undecided is off
FIRST_CHECK_UNCHECKED = "unchecked"                 # no valid answer or no readable source; never a rejection
FIRST_CHECK_STATES = (FIRST_CHECK_ADMITTED, FIRST_CHECK_RATED, FIRST_CHECK_UNRATED, FIRST_CHECK_RATED_BELOW,
                      FIRST_CHECK_NOT_SCORED, FIRST_CHECK_NOT_REACHABLE, FIRST_CHECK_NO_INPUT_PATH, FIRST_CHECK_NO_ROUTE_FOUND,
                      FIRST_CHECK_MISSING_FACT, FIRST_CHECK_FILE_NOT_BUILT, FIRST_CHECK_FILE_NOT_PARSED, FIRST_CHECK_LOOKS_REAL,
                      FIRST_CHECK_HARMLESS, FIRST_CHECK_HARMLESS_SET_ASIDE, FIRST_CHECK_REJECTED, FIRST_CHECK_REJECTED_ADMITTED,
                      FIRST_CHECK_UNDECIDED, FIRST_CHECK_NO_SOURCE, FIRST_CHECK_SET_ASIDE, FIRST_CHECK_UNCHECKED)
# Why the first check lets a lead into lane A: the report holds, nobody could tell, or the settings want the rejected
# ones too.
FIRST_CHECK_REASONS = {FIRST_CHECK_LOOKS_REAL: "first_check_looks_real",
                       FIRST_CHECK_HARMLESS: "first_check_true_but_harmless",
                       FIRST_CHECK_REJECTED_ADMITTED: "first_check_does_not_look_real",
                       FIRST_CHECK_UNDECIDED: "first_check_undecided",
                       FIRST_CHECK_NO_SOURCE: "first_check_no_source",
                       FIRST_CHECK_UNCHECKED: "first_check_unchecked"}
# Residual coverage of a checked lead that gets no package (package manifest ``admission[]``).
FIRST_CHECK_RESIDUALS = {FIRST_CHECK_RATED_BELOW: "first_check_rated_below_vetting",
                         FIRST_CHECK_NOT_SCORED: "first_check_not_scored",
                         FIRST_CHECK_NOT_REACHABLE: "first_check_not_reachable",
                         FIRST_CHECK_NO_INPUT_PATH: "first_check_no_input_path",
                         FIRST_CHECK_NO_ROUTE_FOUND: "first_check_no_route_found",
                         FIRST_CHECK_MISSING_FACT: "first_check_missing_fact",
                         FIRST_CHECK_FILE_NOT_BUILT: "first_check_file_not_built",
                         FIRST_CHECK_FILE_NOT_PARSED: "first_check_file_not_parsed",
                         FIRST_CHECK_HARMLESS_SET_ASIDE: "first_check_true_but_harmless",
                         FIRST_CHECK_REJECTED: "first_check_does_not_look_real",
                         FIRST_CHECK_SET_ASIDE: "first_check_undecided"}
# Left out by the filter before vetting, by reachability or for a missing score. That is about one place, not about others
# like it.
STOPPED_AT_ONE_PLACE = frozenset({FIRST_CHECK_NOT_SCORED, FIRST_CHECK_NOT_REACHABLE, FIRST_CHECK_NO_INPUT_PATH,
                                  FIRST_CHECK_NO_ROUTE_FOUND, FIRST_CHECK_MISSING_FACT, FIRST_CHECK_FILE_NOT_BUILT,
                                  FIRST_CHECK_FILE_NOT_PARSED})
# Everything that this filter left out. No admission rule undoes that.
SET_ASIDE_BY_GATE = STOPPED_AT_ONE_PLACE | {FIRST_CHECK_RATED_BELOW}


@dataclass(frozen=True, slots=True)
class Lead:
    """One accepted, normalized lead. Identity is the accepted record's logical identity."""

    observation_id: str
    family: str
    scanner: str
    rule_id: str
    native_severity: str | None
    reported_severity: str
    severity_basis: str
    message: str | None
    rule_cwe: tuple[str, ...]
    path: str | None
    start_line: int | None
    location_exact: bool
    shard_name: str
    shard_id: str
    shard_sha256: str
    suppression_status: str = "unknown"
    duplicate_of: str | None = None
    flow_ids: tuple[str, ...] = ()
    related: tuple[tuple[str, str], ...] = ()     # (identity, role) from accepted relations
    component_hint: str | None = None
    # Bounded reference context from the accepted dependency_advisories facts (review.advisories).
    advisory: Mapping[str, Any] | None = field(default=None, compare=False, hash=False)
    # Lead severity triage (review.lead_triage): ``reported_severity`` is the scanner's own value and is never
    # rewritten. ``assessed_severity`` is a separate, audited assessment of the weakness's impact: deterministic
    # (rule table, pinned CWE catalog) for any lead, model-assessed only for a lead the scanner left ``unknown``.
    # ``triage_state`` is None when no triage ran for this collection (the lead then has no severity record).
    assessed_severity: "AssessedSeverity | None" = None
    triage_state: str | None = None
    triage_gap: str | None = None
    triage_reason: str | None = None
    severity_references: tuple[Mapping[str, Any], ...] = field(default=(), compare=False, hash=False)
    coverage_gaps: tuple[ScopeGap, ...] = ()
    control_assessment: Mapping[str, Any] | None = field(default=None, compare=False, hash=False)
    build_unit_hint: str | None = None
    package_hint: str | None = field(default=None, compare=False, hash=False)
    # The accepted observation carries the tool's own data-flow steps, whatever the correlation facts kept of them.
    reported_flow: bool = False
    first_check: str | None = None      # one of FIRST_CHECK_STATES; None when no first check ran
    # The members of ``rule_cwe`` the scanner did not state: the reference map gives them for its CERT rule.
    mapped_cwe: tuple[str, ...] = ()
    # What the rule stands for when the scanner states no weakness the review can use (review.lead_rules). Only the
    # choice of the specialist reads it.
    rule_tags: tuple[str, ...] = ()
    # high, medium or low as the CERT rule's author tagged the rule. It rates the rule, not this finding, so it is
    # never the reported severity and takes no part in admission or ranking.
    rule_author_severity_tag: str | None = None
    # What data indexing decided for a lead without a source path, and from which evidence (indexing.bytecode_origin).
    unlocated_disposition: str | None = None
    unlocated_detail: str | None = field(default=None, compare=False, hash=False)

    @property
    def effective_severity(self) -> str:
        """The severity that orders and admits the lead: reported if known, else assessed, else ``unknown``."""
        if self.reported_severity != "unknown":
            return self.reported_severity
        return self.assessed_severity.value if self.assessed_severity is not None else "unknown"

    @property
    def effective_from(self) -> str:
        if self.reported_severity != "unknown":
            return "reported"
        return "assessed" if self.assessed_severity is not None else "unknown"

    @property
    def assessed_value(self) -> str | None:
        """The assessed severity value, or ``None`` when no step assessed this lead."""
        return self.assessed_severity.value if self.assessed_severity is not None else None

    def severity_record(self) -> dict[str, Any] | None:
        """The two-sided severity record (original and assessed), or None when no triage ran."""
        if self.triage_state is None:
            return None
        return {
            "original": {"reported_severity": self.reported_severity, "native_severity": self.native_severity,
                         "severity_basis": self.severity_basis, "severity_rule": self.severity_rule,
                         "scanner": self.scanner, "rule_id": self.rule_id},
            "assessed": self.assessed_severity.record() if self.assessed_severity is not None else None,
            "references": [dict(item) for item in self.severity_references],
            "effective": {"value": self.effective_severity, "from": self.effective_from},
            "gap": ({"code": self.triage_gap, "reason": self.triage_reason}
                    if self.triage_gap else None),
        }

    @property
    def kev_listed(self) -> bool | None:
        return advisory_reference.kev_listed(self.advisory)

    @property
    def epss_percentile(self) -> float | None:
        return advisory_reference.epss_percentile(self.advisory)

    @property
    def severity_rule(self) -> str:
        return FAMILY_RULES[self.family]

    @property
    def shard_label(self) -> str:
        return f"{self.shard_name}/{self.shard_id}"


@dataclass(frozen=True, slots=True)
class ExcludedLead:
    """A normalized lead the review lanes do not reason over, and why; a scope decision, never a gap."""

    lead: Lead
    # A non-first-party disposition (vendored, sdk, generated, test), ``stylistic``, ``ordinary_code`` or
    # ``accepted_risk``.
    reason: str
    detail: str                 # the matching disposition glob, stylistic rule class or risk exception

    def __post_init__(self) -> None:
        if self.reason not in (*EXCLUSION_REASONS, *_REASONS_IF_FOUND):
            raise ValueError(f"unknown lead exclusion reason: {self.reason}")

    def record(self) -> dict[str, Any]:
        return {"lead_id": self.lead.observation_id, "reason": self.reason, "detail": self.detail[:500],
                "path": self.lead.path, "scanner": self.lead.scanner, "rule_id": self.lead.rule_id}


ACCEPTED_RISK = "accepted_risk"           # an active entry of the operator's risk exceptions list
ORDINARY_CODE = KeyHit.ORDINARY_CODE.value
EXCLUSION_REASONS = (*EXCLUDED_DISPOSITIONS, STYLISTIC)
_REASONS_IF_FOUND = (ORDINARY_CODE, ACCEPTED_RISK)      # counted only where one occurs


@dataclass(frozen=True, slots=True)
class LeadCollection:
    leads: tuple[Lead, ...]
    gaps: tuple[ScopeGap, ...]
    available: Mapping[str, bool]
    correlation_audit: Mapping[str, Any] | None
    correlation_shards: tuple[Mapping[str, Any], ...] = field(default_factory=tuple)
    non_lead_counts: Mapping[str, int] = field(default_factory=dict)
    # Leads outside the review scope (disposition or stylistic), in lead-identity order.
    excluded: tuple[ExcludedLead, ...] = ()
    # Large groups of ``leads`` that repeat one code pattern; every member is also in ``leads``.
    repeated_patterns: tuple[RepeatedPattern, ...] = ()
    # CERT rule -> leads that name it and have no CWE: neither the scanner nor the reference map gives one.
    cert_rules_without_cwe: Mapping[str, int] = field(default_factory=dict)

    def exclusion_counts(self) -> dict[str, int]:
        found = Counter(item.reason for item in self.excluded)
        return {reason: found[reason] for reason in (*EXCLUSION_REASONS, *_REASONS_IF_FOUND)
                if reason in EXCLUSION_REASONS or found[reason]}

    def counts(self) -> dict[str, dict[str, int]]:
        found: dict[str, Counter[str]] = {family: Counter() for family in FAMILIES}
        for lead in self.leads:
            found[lead.family][lead.reported_severity] += 1
        return {family: {severity: found[family][severity] for severity in SEVERITY_ORDER} for family in FAMILIES}


DANGEROUS_SINK_CWES: frozenset[str] = frozenset({"CWE-78", "CWE-120", "CWE-134", "CWE-787"})
DANGEROUS_SINK_RULE_VERSION = "dangerous-sink-review-signal/1"
_DANGEROUS_SINK_CWE_ORDER: tuple[str, ...] = ("CWE-134", "CWE-78", "CWE-787", "CWE-120")
_DANGEROUS_SINK_CWE_REASON: Mapping[str, str] = {
    "CWE-134": "Externally-controlled format string or format-sink review signal (CWE-134): memory read/write risk.",
    "CWE-78": "Command-processor or shell-execution sink review signal (CWE-78): arbitrary command execution risk.",
    "CWE-787": "Out-of-bounds write or narrow-allocation sink review signal (CWE-787): memory corruption risk.",
    "CWE-120": "Unbounded or unverified buffer/memory-copy sink review signal (CWE-120): memory corruption risk.",
}
_BANNED_CALL_RE = re.compile(r"\bCall to\s+(?:std::|::)?([A-Za-z_][A-Za-z0-9_]*)\b")
_FORMAT_SINK_CALLS: frozenset[str] = frozenset({
    "printf", "fprintf", "dprintf", "snprintf", "sprintf", "vprintf", "vfprintf", "vdprintf",
    "vsprintf", "vsnprintf", "swprintf", "vswprintf", "wsprintf", "wsprintfa", "wsprintfw",
    "wvsprintf", "wvsprintfa", "wvsprintfw", "wnsprintf", "wnsprintfa", "wnsprintfw",
    "wvnsprintf", "wvnsprintfa", "wvnsprintfw", "_snprintf", "_snwprintf", "_sntprintf",
    "_vsnprintf", "_vsnwprintf", "_vsntprintf", "_stprintf", "_vstprintf", "syslog", "vsyslog",
    "fscanf", "vscanf", "scanf", "sscanf", "wscanf", "swscanf", "_tscanf", "_stscanf",
    "snscanf", "snwscanf", "_sntscanf", "err", "errx", "warn", "warnx", "verr", "verrx",
    "vwarn", "vwarnx",
})
_COMMAND_SINK_CALLS: frozenset[str] = frozenset(name.lower() for name in PROCESS_LAUNCHES)
_MEMORY_COPY_SINK_CALLS: frozenset[str] = frozenset({
    "memcpy", "memmove", "bcopy", "wmemcpy", "wmemmove", "copymemory", "rtlcopymemory",
    "strcpy", "strcpya", "strcpyw", "wcscpy", "_tcscpy", "_mbscpy", "strcpua",
    "lstrcpy", "lstrcpya", "lstrcpyw", "_tccpy", "_mbccpy", "_ftcscpy",
    "strcat", "strcata", "strcatw", "wcscat", "_tcscat", "_mbscat",
    "strcatbuff", "strcatbuffa", "strcatbuffw", "strcatchainw",
    "lstrcat", "lstrcata", "lstrcatw", "_tccat", "_mbccat", "_ftcscat",
    "gets", "_getts", "_gettws",
})
_NON_SINK_REVIEW_CALLS: frozenset[str] = frozenset({
    "malloc", "calloc", "realloc", "reallocarray", "free", "aligned_alloc", "posix_memalign",
    "strdup", "strndup", "memset", "memcmp", "memchr", "bzero",
    "strcmp", "strncmp", "strcasecmp", "strncasecmp", "strcoll", "strchr", "strrchr",
    "strstr", "strcspn", "strspn", "atoi", "atol", "atoll", "atof", "getenv", "rand",
    "strlen", "wcslen", "_mbslen", "_mbstrlen", "lstrlen", "strtok", "wcstok", "_tcstok",
    "_mbstok", "alloca", "_alloca", "changewindowmessagefilter",
    "isbadwriteptr", "isbadhugewriteptr", "isbadreadptr", "isbadhugereadptr",
    "isbadcodeptr", "isbadstringptr",
})
_FORMAT_RULE_TOKENS: tuple[str, ...] = (
    "fio30-c",
    "non-constant-format",
    "nonliteral-format",
    "tainted-format",
    "uncontrolled-format",
    "format-security",
    "format-nonliteral",
    "suspicious-format-string",
    "format-string",
    "format_string",
    "formatstring",
)
_COMMAND_RULE_TOKENS: tuple[str, ...] = (
    "env33-c",
    "command-processor-call",
    "exec-shell-command-string",
    "csharp-process-shell",
    "command-line-injection",
    "command-injection",
)
_COPY_RULE_TOKENS: tuple[str, ...] = (
    "cpp-copy-length-not-bounded",
    "str31-c",
)
_WRITE_SIZE_RULE_TOKENS: tuple[str, ...] = (
    "cpp-allocation-size-from-narrow-product",
    "cpp-narrow-size-product",
    "unbounded-write",
)
_GENERIC_CERT_QUALITY_RE = re.compile(
    r"(?i)(?:^|[./_-])(?:cert-(?:dcl|err|msc|con|oop|mem5[0-9]|exp5[0-9]|str51)|"
    r"sei-cert\.[a-z0-9_]+\.(?:dcl|err|msc|con)[0-9]{2}-|"
    r"bugprone-easily-swappable|concurrency-mt-unsafe)"
)


def _matches_builtin_stylistic(scanner: str, native_severity: str | None, rule_id: str) -> bool:
    return any(item.matches(scanner, native_severity, rule_id) for item in BUILTIN_STYLISTIC_CLASSES)


def _extract_banned_call_name(rule_id: str, message: str | None) -> str | None:
    if message:
        match = _BANNED_CALL_RE.search(message)
        if match:
            return match.group(1).strip().lower()
    low_rule = rule_id.strip().lower()
    for prefix in ("cpp-banned-function-", "banned-function-"):
        if prefix in low_rule:
            tail = low_rule.split(prefix, 1)[1].strip("._-")
            if tail and tail not in {"high", "warning", "review"}:
                return tail
    return None


def infer_dangerous_sink_cwes(
    scanner: str,
    rule_id: str,
    message: str | None,
    existing_cwes: Sequence[str] = (),
    *,
    native_severity: str | None = None,
) -> tuple[str, ...]:
    """Return canonical sorted CWEs enriched with deterministic sink CWEs for format/command/copy review signals."""
    found: set[str] = {
        f"CWE-{int(c[4:])}"
        for c in existing_cwes
        if isinstance(c, str) and c.startswith("CWE-") and c[4:].isdigit()
    }
    if _matches_builtin_stylistic(scanner, native_severity, rule_id):
        return tuple(sorted(found, key=lambda item: int(item[4:])))

    low_rule = str(rule_id or "").strip().lower()
    if not low_rule:
        return tuple(sorted(found, key=lambda item: int(item[4:])))

    if "banned-function-" in low_rule:
        fn_name = _extract_banned_call_name(low_rule, message)
        if fn_name is not None:
            if fn_name in _FORMAT_SINK_CALLS:
                found.add("CWE-134")
            elif fn_name in _COMMAND_SINK_CALLS:
                found.add("CWE-78")
            elif fn_name in _MEMORY_COPY_SINK_CALLS or fn_name.startswith(("strcpy", "strcat", "strc", "wcsc")):
                found.add("CWE-120")
            elif fn_name in _NON_SINK_REVIEW_CALLS or fn_name.startswith(("path", "chartooem", "oemtochar")):
                return tuple(sorted(found, key=lambda item: int(item[4:])))
            elif low_rule.endswith("-high"):
                found.add("CWE-120")
        else:
            low_msg = (message or "").lower()
            if "format" in low_msg or low_rule.endswith("-review"):
                found.add("CWE-134" if "format" in low_msg else "CWE-120")
            elif low_rule.endswith("-high"):
                found.add("CWE-120")
        return tuple(sorted(found, key=lambda item: int(item[4:])))

    if any(tok in low_rule for tok in _FORMAT_RULE_TOKENS):
        found.add("CWE-134")
    if any(tok in low_rule for tok in _COMMAND_RULE_TOKENS):
        found.add("CWE-78")
    if any(tok in low_rule for tok in _COPY_RULE_TOKENS):
        found.add("CWE-120")
    if any(tok in low_rule for tok in _WRITE_SIZE_RULE_TOKENS):
        found.add("CWE-787")
    return tuple(sorted(found, key=lambda item: int(item[4:])))


def is_generic_informational_rule(
    scanner: str,
    rule_id: str,
    rule_cwe: Sequence[str] = (),
) -> bool:
    """True when ``rule_id`` is a generic non-sink CERT / code-quality rule without dangerous-sink CWEs."""
    if set(rule_cwe) & DANGEROUS_SINK_CWES:
        return False
    if _matches_builtin_stylistic(scanner, None, rule_id):
        return True
    return bool(_GENERIC_CERT_QUALITY_RE.search(str(rule_id or "")))


def is_dangerous_sink_lead(lead: Lead) -> bool:
    """True when ``lead`` represents a non-stylistic dangerous-sink or format-string review signal."""
    if lead.family not in {"source_sast", "codeql"}:
        return False
    if _matches_builtin_stylistic(lead.scanner, lead.native_severity, lead.rule_id):
        return False
    enriched = infer_dangerous_sink_cwes(
        lead.scanner,
        lead.rule_id,
        lead.message,
        lead.rule_cwe,
        native_severity=lead.native_severity,
    )
    return bool(set(enriched) & DANGEROUS_SINK_CWES)


def dangerous_sink_assessment(lead: Lead) -> AssessedSeverity | None:
    """Deterministic ``AssessedSeverity`` promoting 1st-party dangerous-sink / format-string signals for admission."""
    if lead.family not in {"source_sast", "codeql"}:
        return None
    if _matches_builtin_stylistic(lead.scanner, lead.native_severity, lead.rule_id):
        return None
    enriched = infer_dangerous_sink_cwes(
        lead.scanner,
        lead.rule_id,
        lead.message,
        lead.rule_cwe,
        native_severity=lead.native_severity,
    )
    sink_cwes = set(enriched) & DANGEROUS_SINK_CWES
    if not sink_cwes:
        return None
    primary_cwe = next(cwe for cwe in _DANGEROUS_SINK_CWE_ORDER if cwe in sink_cwes)
    version = f"{DANGEROUS_SINK_RULE_VERSION}#{primary_cwe}"
    reason = _DANGEROUS_SINK_CWE_REASON[primary_cwe]
    triage_id = f"triage-{sha256_hex({'lead_id': lead.observation_id, 'source': 'rule_table', 'entry': primary_cwe, 'value': 'high', 'version': version})}"
    return AssessedSeverity("high", "rule_table", "rule_semantics", reason, version, triage_id)


def lead_priority_key(lead: Lead) -> tuple[int, int, int, str]:
    """Deterministic priority key ranking dangerous-sink / format-string leads ahead of generic informational rules."""
    eff_rank = SEVERITY_ORDER.get(lead.effective_severity, SEVERITY_ORDER["unknown"])
    assessed_rank = (
        SEVERITY_ORDER.get(lead.assessed_value, eff_rank)
        if lead.assessed_value is not None
        else eff_rank
    )
    best_rank = min(eff_rank, assessed_rank)
    if is_dangerous_sink_lead(lead):
        signal_tier = 0
    elif is_generic_informational_rule(lead.scanner, lead.rule_id, lead.rule_cwe):
        signal_tier = 2
    else:
        signal_tier = 1
    return (best_rank, signal_tier, eff_rank, lead.observation_id)


def prioritize_leads(leads: Iterable[Lead]) -> tuple[Lead, ...]:
    """Order leads by actionable dangerous-sink / severity priority, then canonical identity."""
    return tuple(sorted(leads, key=lead_priority_key))


def with_triage(lead: Lead, outcome: LeadTriage | None) -> Lead:
    """``lead`` carrying its triage outcome; ``reported_severity`` is never touched.

    A lead with a known reported severity and no outcome had no deterministic basis (``not_needed``: the
    scanner's value stands alone); an unknown lead without an outcome is a missing result, a named gap.
    """
    sink_assessed = (
        dangerous_sink_assessment(lead)
        if lead.reported_severity not in {"critical", "high"}
        else None
    )
    if outcome is None:
        if sink_assessed is not None:
            return replace(lead, triage_state="assessed", assessed_severity=sink_assessed,
                           triage_gap=None, triage_reason=None)
        if lead.assessed_severity is not None:
            return replace(lead, triage_state=lead.triage_state or "assessed")
        if lead.reported_severity != "unknown":
            return replace(lead, triage_state="not_needed")
        return replace(lead, triage_state="unresolved", triage_gap="triage_failed:missing_result",
                       triage_reason="the triage step produced no result for this lead")
    if sink_assessed is not None and (
        outcome.assessed is None or outcome.assessed.value not in {"critical", "high"}
    ):
        return replace(
            lead,
            triage_state="assessed",
            assessed_severity=sink_assessed,
            triage_gap=None,
            triage_reason=None,
            severity_references=tuple(outcome.references),
        )
    return replace(lead, triage_state=outcome.state, assessed_severity=outcome.assessed, triage_gap=outcome.gap,
                   triage_reason=outcome.reason, severity_references=tuple(outcome.references))


def _band(number: float) -> str:
    return ("critical" if number >= 9.0 else "high" if number >= 7.0 else "medium" if number >= 4.0
            else "low" if number > 0.0 else "info")


def _score(value: Any) -> float | None:
    if isinstance(value, Mapping):
        for key in ("base_score", "baseScore", "score"):
            if key in value:
                return _score(value[key])
        return None
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) and 0.0 <= number <= 10.0 else None


def _label(value: Any) -> dict[str, str]:
    return normalize_reported_severity({"native_severity": value} if value not in (None, "") else {})


def _first(payload: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if payload.get(key) not in (None, ""):
            return payload[key]
    return None


def severity_for(family: str, payload: Mapping[str, Any],
                 advisory: Mapping[str, Any] | None = None) -> tuple[str, str | None, str]:
    """Return ``(reported, native, basis)`` under the family's versioned rule.

    ``advisory`` is the lead's ``advisory_context``; its preferred NVD CVSS sets the reported
    severity of a dependency or artifact-scanner lead only when the scanner reported no CVSS.
    """
    if family in {"source_sast", "codeql", "ci_rule", "config_scanner"}:
        value = normalize_reported_severity(payload)
        return value["value"], value["native"], value["basis"]
    if family == "secret":
        # Secret scanners report no severity: unknown (never low) unless a scanner ever names a mapped label.
        native = _first(payload, ("native_severity", "severity", "level"))
        if native is None or str(native).strip().upper() in {"UNKNOWN", "UNDEFINED"}:
            return "unknown", None, "no-native-severity"
        value = _label(native)
        return value["value"], str(native)[:128], value["basis"]
    if family in {"dependency_advisory", "artifact_scanner"}:
        nested = payload.get("observation") if isinstance(payload.get("observation"), Mapping) else {}
        for source in (payload, nested):
            score = _score(_first(source, ("cvss_score", "cvss_base_score", "cvss", "security_severity")))
            if score is not None:
                return _band(score), str(_first(source, ("cvss_score", "cvss_base_score", "cvss",
                                                         "security_severity"))), "advisory-cvss-band"
        nvd = advisory_reference.nvd_severity(advisory)
        if nvd is not None:
            return _band(nvd[0]), nvd[1][:128], "nvd-cvss-band"
        for source in (payload, nested):
            native = _first(source, ("advisory_severity", "native_severity", "severity", "level"))
            if native is not None:
                value = _label(native)
                return value["value"], str(native)[:128], value["basis"]
        return "unknown", None, "unmapped-native-severity"
    # post-build hardening checks and OWASP control failures carry no scanner severity by default
    native = _first(payload, ("severity", "risk"))
    if native is None:
        return "unknown", None, "no-native-severity"
    value = _label(native)
    return value["value"], str(native)[:128], value["basis"]


def _message(payload: Mapping[str, Any]) -> str | None:
    value = _first(payload, ("message", "rationale", "summary", "description"))
    return str(value)[:_MESSAGE_BOUND] if value is not None else None


def _cwes(payload: Mapping[str, Any]) -> tuple[str, ...]:
    """The CWEs the scanner states: in a CWE field, in ``rule_mapping`` or in the SARIF tags (CodeQL)."""
    found: set[str] = {f"CWE-{item[4:]}" for item in property_cwes(payload)}

    def visit(value: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(value, str):
            found.update(f"CWE-{int(match)}" for match in _CWE.findall(value))
        elif isinstance(value, Mapping):
            for key, child in value.items():
                if "cwe" in str(key).lower():
                    visit(child, depth + 1)
                    if isinstance(child, int) and not isinstance(child, bool):
                        found.add(f"CWE-{child}")
        elif isinstance(value, (list, tuple)):
            for child in value[:32]:
                visit(child, depth + 1)
    visit({key: value for key, value in payload.items() if "cwe" in str(key).lower()})
    mapping = payload.get("rule_mapping")
    if isinstance(mapping, Mapping):
        visit({key: value for key, value in mapping.items() if "cwe" in str(key).lower()})
    return tuple(sorted(found, key=lambda item: int(item[4:])))


def _job_of(shard: Mapping[str, Any]) -> str | None:
    return (shard.get("producer") or {}).get("job")


def observation_family(row: Mapping[str, Any], shard: Mapping[str, Any]) -> str | None:
    """Family of one accepted ``tool_observation`` row, or ``None`` when it is not a lead.

    ``None`` is either an explicit decision (:data:`OBSERVATION_PRODUCERS`, :data:`NOT_A_LEAD_CLASSES`; see
    :func:`non_lead_key`) or an unmapped scanner, which ``collect_leads`` reports as a named gap.
    """
    from appsec_review.review.scope import PRODUCERS
    payload = row["payload"]
    if scanner_of(payload) == "codeql" or PRODUCERS["codeql"](shard):
        return "codeql"
    if PRODUCERS["ci_configuration"](shard):
        return "ci_rule"
    observation_class = classify(payload)
    if PRODUCERS["artifact_scanner"](shard):
        # job_artifact_security_analysis: only a per-finding record is a lead; a scan-run summary (class
        # diagnostic or inventory) never is, and a record of neither kind is an unmapped_observations gap.
        if payload.get("record_kind") != ARTIFACT_FINDING:
            return None
        return "dependency_advisory" if observation_class == "dependency" else "artifact_scanner"
    if observation_class == "dependency":
        return "dependency_advisory"
    if observation_class in NOT_A_LEAD_CLASSES:
        return None
    decision = producer_decision(_job_of(shard), scanner_of(payload))
    if decision is not None:
        return decision.family
    return CLASS_FAMILY.get(observation_class)


def non_lead_key(row: Mapping[str, Any], shard: Mapping[str, Any]) -> str | None:
    """Accounting key of an observation that is deliberately not a lead; ``None`` when no decision covers it."""
    from appsec_review.review.scope import PRODUCERS
    payload = row["payload"]
    observation_class = classify(payload)
    if PRODUCERS["artifact_scanner"](shard) and payload.get("record_kind") != ARTIFACT_FINDING:
        # Only a typed scan-run summary is a decided non-lead; any other artifact record is unmapped.
        return (f"class:{observation_class}" if payload.get("record_kind") == ARTIFACT_SUMMARY
                and observation_class in NOT_A_LEAD_CLASSES else None)
    if observation_class in NOT_A_LEAD_CLASSES:
        return f"class:{observation_class}"
    scanner = scanner_of(payload)
    decision = producer_decision(_job_of(shard), scanner)
    return f"scanner:{scanner.split(':', 1)[0]}" if decision is not None and decision.family is None else None


def _relations(scope: AcceptedScope, shards: Iterable[Mapping[str, Any]]) -> dict[str, list[tuple[str, str]]]:
    found: dict[str, list[tuple[str, str]]] = {}
    for relation in scope.store.relations(shards, kinds=("OBSERVED_AT", "DERIVED_FROM")):
        kind = LogicalIdentity.parse(relation["target_id"]).kind.value
        role = "source" if kind == EntityKind.SOURCE_FILE.value else "artifact" if kind in ARTIFACT_KINDS else None
        if role is not None:
            found.setdefault(relation["source_id"], []).append((relation["target_id"], role))
    return found


def _location(row: Mapping[str, Any]) -> tuple[str | None, int | None, bool]:
    location = row["location"]
    if location is None:
        return None, None, False
    return str(location["path"]), int(location["start_line"]), not bool(location["ambiguous"])


def _correlation_leads(scope: AcceptedScope, gaps: list[ScopeGap]
                       ) -> tuple[dict[str, Mapping[str, Any]], Mapping[str, Any] | None, tuple[Mapping[str, Any], ...]]:
    """Lead states from the accepted scanner_correlation shard, else recomputed without suppressions."""
    coverage = scope.producer("scanner_correlation")
    states: dict[str, Mapping[str, Any]] = {}
    audit: Mapping[str, Any] | None = None
    if coverage.shards:
        for row in scope.store.entities(coverage.shards, kinds=("precomputed_fact",)):
            payload = row["payload"]
            result = payload.get("result") or {}
            if payload.get("fact_type") == "lead" and isinstance(result.get("observation_id"), str):
                if result["observation_id"] in states:
                    raise IntegrityError(f"accepted scanner_correlation repeats lead {result['observation_id']}")
                states[result["observation_id"]] = result
            elif payload.get("fact_type") == "audit":
                if result.get("status") != "passed":
                    raise IntegrityError("accepted scanner_correlation membership audit did not pass")
                audit = result
        if audit is None:
            raise IntegrityError("accepted scanner_correlation shard has no membership audit")
        return states, audit, coverage.shards
    gaps.append(ScopeGap("scanner_correlation", "run", "partial",
                         "accepted scanner_correlation is unavailable: duplicate state recomputed by "
                         f"{CORRELATION_RULE}; suppression state is unknown"))
    shards = AcceptedShards(scope.run_root, scope.shards, scope.target_snapshot)
    try:
        product = build_scanner_correlation(shards, None, [], {"menu_partition_size": 1_000_000})
    except LeadAuditError as exc:
        raise IntegrityError(str(exc)) from exc
    for item in product.facts:
        if item.fact_type == "lead":
            states[str(item.result["observation_id"])] = item.result
    return states, None, ()


def _compare_correlation_audit(audit: Mapping[str, Any], sast: Mapping[str, str]) -> None:
    """Per-severity counts must equal the accepted scanner_correlation membership audit."""
    counts = audit.get("counts") or {}
    recomputed = {"source_sast_observations": len(sast),
                  "high_critical": sum(1 for value in sast.values() if value in {"critical", "high"}),
                  "unknown_severity": sum(1 for value in sast.values() if value == "unknown")}
    for key, value in recomputed.items():
        if counts.get(key) != value:
            raise IntegrityError(f"accepted scanner_correlation audit {key}={counts.get(key)} contradicts the "
                                 f"accepted observations ({value})")


_MAX_OWASP_LEAD_GAPS = 12
_MAX_OWASP_GAP_CHARS = 480
_MAX_OWASP_COLLECTION_GAP_CHARS = 960
_OWASP_GAP_CLIP_SUFFIX = " ... [see workbench_reference]"


def _clip_owasp_gap_text(value: Any, max_chars: int = _MAX_OWASP_GAP_CHARS) -> str:
    text = str(value)
    if len(text) <= max_chars:
        return text
    keep = max(32, max_chars - len(_OWASP_GAP_CLIP_SUFFIX))
    return text[:keep].rstrip() + _OWASP_GAP_CLIP_SUFFIX


def _dedupe_owasp_gaps(items: Sequence[Any]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for raw in items:
        text = str(raw)
        if text not in seen:
            seen.add(text)
            ordered.append(text)
    return ordered


def _format_owasp_collection_gap(assessment_gaps: Sequence[Any]) -> str:
    if not assessment_gaps:
        return "OWASP control could not be verified"
    raw_texts = [str(item) for item in assessment_gaps]
    if all(len(item) <= _MAX_OWASP_GAP_CHARS for item in raw_texts):
        joined = "; ".join(raw_texts)
        if len(joined) <= _MAX_OWASP_COLLECTION_GAP_CHARS:
            return joined
    deduped = _dedupe_owasp_gaps(raw_texts)
    parts: list[str] = []
    used = 0
    budget = _MAX_OWASP_COLLECTION_GAP_CHARS - 48
    for item in deduped:
        clipped = _clip_owasp_gap_text(item, min(_MAX_OWASP_GAP_CHARS, budget))
        added = len(clipped) + (2 if parts else 0)
        if parts and used + added > budget:
            break
        parts.append(clipped)
        used += added
    omitted = len(deduped) - len(parts)
    summary = "; ".join(parts)
    if omitted > 0:
        return f"{summary} (+{omitted} more in workbench_reference)"
    return summary


def _bounded_owasp_lead_gaps(scope_key: str, assessment_gaps: Sequence[Any]) -> tuple[ScopeGap, ...]:
    raw_texts = [str(item) for item in assessment_gaps]
    if len(raw_texts) <= _MAX_OWASP_LEAD_GAPS and all(len(item) <= _MAX_OWASP_GAP_CHARS for item in raw_texts):
        return tuple(ScopeGap("owasp_control", scope_key, "partial", item) for item in raw_texts)
    deduped = _dedupe_owasp_gaps(raw_texts)
    kept = [
        ScopeGap("owasp_control", scope_key, "partial", _clip_owasp_gap_text(item, _MAX_OWASP_GAP_CHARS))
        for item in deduped[:_MAX_OWASP_LEAD_GAPS]
    ]
    omitted = len(deduped) - len(kept)
    if omitted > 0:
        kept.append(
            ScopeGap(
                "owasp_control",
                scope_key,
                "partial",
                f"{omitted} additional OWASP control gap/limitation note(s) recorded in workbench_reference",
            )
        )
    return tuple(kept)


def _shared_control_leads(leads: Iterable[Lead]) -> dict[str, str]:
    """Which control leads only repeat an answer given for another component, and the lead of the row that was asked.

    One answer about one function is recorded for every component that builds it. It is one finding, however many
    rows hold it. A row with a failure of its own, or one whose asked row is no lead, stands for itself.
    """
    from appsec_review.owasp_workbench.observations import dispute_of
    failed: dict[str, tuple[str, set[str], dict[str, tuple[str, str]]]] = {}
    for lead in leads:
        assessment = lead.control_assessment or {}
        failed[str((assessment.get("workbench_reference") or {}).get("row_id"))] = (
            lead.observation_id,
            {str(item["obligation"]["obligation_id"]) for item in assessment.get("obligations", ())
             if item.get("final_outcome") == "not_satisfied" or dispute_of(item)},
            {str(item["obligation_id"]): (str(item["asked_row_id"]), str(item["asked_obligation_id"]))
             for item in assessment.get("shared_answers", ())})
    found = {}
    for identity, questions, shared in failed.values():
        asked = {shared.get(question) for question in questions}
        if asked and all(key is not None and key[0] in failed and key[1] in failed[key[0]][1] for key in asked):
            found[identity] = failed[min(key[0] for key in asked)][0]
    return found


def collect_leads(scope: AcceptedScope, triage: Mapping[str, LeadTriage] | None = None, *,
                  filters: LeadFilters | None = None, first_check: Mapping[str, str] | None = None,
                  exceptions: ExceptionPolicy | None = None) -> LeadCollection:
    """Normalize every accepted lead of every family; absent families are gaps, not empty.

    ``triage`` (lead identity -> :class:`LeadTriage`, from ``review.lead_triage``) attaches the audited assessed
    severity of leads the scanner left ``unknown``. Without it every lead is exactly as the scanner reported it.
    ``first_check`` (lead identity -> state, from ``review.lead_first_check``) attaches the first check's outcome; an
    in-scope lead it does not name is ``unchecked``, never rejected; a repeated pattern's members are not checked.
    ``filters`` (``settings.lead_filters``) names the stylistic rule classes; leads outside the scope's
    first-party disposition or matching a class go to ``LeadCollection.excluded`` (see :func:`scope_leads`).
    ``exceptions`` moves leads the operator accepted as known risks there too (``review.risk_exceptions``).
    """
    gaps: list[ScopeGap] = []
    available: dict[str, bool] = {}
    for family in FAMILIES:
        coverages = [scope.producer(name) for name in FAMILY_PRODUCERS[family]]
        available[family] = any(
            bool(item.shards) or (item.producer == "control_evidence" and item.state != "missing")
            for item in coverages
        )
        if not available[family]:
            gaps.append(ScopeGap(family, "run", "missing",
                                 f"lead family {family} has no accepted producer shard "
                                 f"({', '.join(FAMILY_PRODUCERS[family])}); its leads are unknown, not absent"))
        else:
            coverages.extend(scope.producer(name) for name in FAMILY_CONTEXT_PRODUCERS.get(family, ()))
            for item in coverages:
                gaps.extend(ScopeGap(family, gap.scope, gap.state, gap.reason) for gap in item.gaps
                            if gap.state != "missing")

    leads: dict[str, Lead] = {}
    non_lead: Counter[str] = Counter()
    unmapped: Counter[tuple[str, str]] = Counter()

    def add(lead: Lead) -> None:
        if lead.observation_id in leads:
            raise IntegrityError(f"accepted lead identity appears twice: {lead.observation_id}")
        leads[lead.observation_id] = lead

    observation_shards = scope.select(lambda shard: shard["name"] == "observations")
    relations = _relations(scope, observation_shards)
    advisory_facts = advisory_reference.advisory_facts(scope)
    from appsec_review.graph.correlate import has_sarif_flows

    states, audit, correlation_shards = _correlation_leads(scope, gaps) if (
        available["source_sast"] or available["codeql"]) else ({}, None, ())
    sast_classified: dict[str, str] = {}
    locations: dict[str, Mapping[str, Any]] = {}
    cert_named: dict[str, tuple[str, ...]] = {}   # leads whose scanner names a CERT rule and no CWE
    ordinary_code: set[str] = set()
    native_report: dict[str, Any] = {}
    traced: set[str] = set()          # leads that carry evidence of their own and so never join a repeated pattern
    for shard in observation_shards:
        for row in scope.store.entities((shard,), kinds=("tool_observation",)):
            if classify(row["payload"]) == "source_sast":
                sast_classified[row["identity"]] = normalize_reported_severity(row["payload"])["value"]
            family = observation_family(row, shard)
            if family is None:
                key = non_lead_key(row, shard)
                if key is not None:
                    non_lead[key] += 1
                else:
                    unmapped[(f"{shard['name']}/{shard.get('shard_id', 'default')}", scanner_of(row["payload"]))] += 1
                continue
            payload = row["payload"]
            context = (advisory_reference.context_for(advisory_facts.get(row["identity"]))
                       if family in ADVISORY_FAMILIES else None)
            reported, native, basis = severity_for(family, payload, context)
            path, line, exact = _location(row)
            rule_id, message, rule_cwe = rule_of(payload), _message(payload), _cwes(payload)
            mapped_cwe: tuple[str, ...] = ()
            stands_for: tuple[str, ...] = ()
            reported_flow = has_sarif_flows(row)
            if family in {"source_sast", "codeql"}:
                named = cert_rules(payload, rule_id)
                stands_for = rule_tags(scanner_of(payload), rule_id, named)
                if not rule_cwe and named:
                    cert_named[row["identity"]] = named
                    rule_cwe = mapped_cwe = cwes_for_cert(named)
                rule_cwe = infer_dangerous_sink_cwes(
                    scanner_of(payload),
                    rule_id,
                    message,
                    rule_cwe,
                    native_severity=native,
                )
                if exact:
                    locations[row["identity"]] = row["location"]
                if reported_flow or payload.get("dataflow_trace"):
                    traced.add(row["identity"])
            if family == "secret":
                # The sanitized index blanks rule ids that name a key ("generic-api-key"); the entity name keeps it.
                if rule_id in {"unknown", "<redacted>"} and row.get("name"):
                    rule_id = str(row["name"])[:128]
                if rule_id == GENERIC_KEY_RULE and key_hit(
                        path, native_results(scope.run_root, payload, native_report)) is KeyHit.ORDINARY_CODE:
                    ordinary_code.add(row["identity"])
                rule_id, message = redact_message_for_request(rule_id, bound=128) or "unknown", redact_message_for_request(message)
                rule_cwe = tuple(sorted({*rule_cwe, SECRET_CWE}, key=lambda item: int(item[4:])))
            state = states.get(row["identity"], {}) if family in {"source_sast", "codeql"} else {}
            if row["identity"] in sast_classified and states:
                if not state:
                    raise IntegrityError(f"accepted source-SAST observation has no correlation lead fact: "
                                         f"{row['identity']}")
                if (state.get("severity_rule") == SEVERITY_RULE
                        and state.get("normalized_reported_severity") != reported):
                    raise IntegrityError(f"correlation severity contradicts {SEVERITY_RULE}: {row['identity']}")
            related = tuple(sorted(set(relations.get(row["identity"], ()))))
            add(Lead(
                observation_id=row["identity"], family=family, scanner=scanner_of(payload), rule_id=rule_id,
                native_severity=native, reported_severity=reported, severity_basis=basis,
                message=message, rule_cwe=rule_cwe, path=path, start_line=line,
                location_exact=exact, shard_name=str(shard["name"]), shard_id=str(shard.get("shard_id", "default")),
                shard_sha256=scope.shard_sha256(shard),
                suppression_status=str(state.get("suppression_status") or "unknown"),
                duplicate_of=state.get("duplicate_of") if isinstance(state.get("duplicate_of"), str) else None,
                flow_ids=tuple(sorted(str(item) for item in state.get("flow_ids") or ())),
                related=related, advisory=context, reported_flow=reported_flow, mapped_cwe=mapped_cwe,
                rule_tags=stands_for, rule_author_severity_tag=cert_severity_tag(payload),
                unlocated_disposition=str(state["source_disposition"]) if "origin" in state else None,
                unlocated_detail=str(state["origin"]["detail"]) if "origin" in state else None,
                coverage_gaps=tuple(ScopeGap(scanner_of(payload), row["identity"], "partial", gap)
                                    for gap in payload.get("gaps", ()) if isinstance(gap, str) and gap),
                package_hint=(
                    str(pkg_val)[:256]
                    if family in ADVISORY_FAMILIES
                    and (
                        pkg_val := _first(payload, ("package", "package_name"))
                        or _first(
                            payload.get("observation") if isinstance(payload.get("observation"), Mapping) else {},
                            ("package", "package_name"),
                        )
                    ) is not None
                    else None
                )))

        for row in scope.store.entities((shard,), kinds=("review_signal",)):
            if row["payload"].get("judgment") == "counterexample_candidate":
                traced.update(row["payload"].get("seed_observation_ids") or ())

    post_build_shards = scope.producer("post_build_hardening").shards
    post_build_relations = _relations(scope, post_build_shards)
    post_build_subjects = {
        entity["identity"]: (
            str(entity["kind"]),
            str(entity["name"] or entity["identity"]),
            entity["payload"] if isinstance(entity.get("payload"), Mapping) else {},
        )
        for entity in scope.store.entities(post_build_shards, kinds=tuple(sorted(ARTIFACT_KINDS)))
    }
    for shard in post_build_shards:
        for row in scope.store.entities((shard,), kinds=("tool_observation",)):
            payload = row["payload"]
            if payload.get("producer") != "deterministic-build-security-rules":
                continue
            status = str(payload.get("status") or "").upper()
            if status == "UNKNOWN":
                gaps.append(ScopeGap("post_build_hardening", f"{shard['name']}/{shard['shard_id']}:"
                                     f"{payload.get('check_id')}", "partial",
                                     "post-build hardening check outcome is UNKNOWN"))
            if status != "FAIL":
                continue
            reported, native, basis = severity_for("post_build_hardening", payload)
            path, line, exact = _location(row)
            related = tuple(sorted(set(post_build_relations.get(row["identity"], ()))))
            check_id = str(payload.get("check_id") or "unknown")
            check_key = check_id.split(".", 1)[1] if "." in check_id else check_id
            subjects: list[str] = []
            observed_flags: list[str] = []
            for target, role in related:
                if role != "artifact" or target not in post_build_subjects:
                    continue
                kind_label, name_label, subject_payload = post_build_subjects[target]
                fmt = str(subject_payload.get("format") or "").strip()
                subjects.append(f"{fmt + ' ' if fmt else ''}{kind_label} {name_label}")
                hardening = subject_payload.get("hardening")
                if isinstance(hardening, Mapping) and check_key in hardening:
                    flag_val = hardening[check_key]
                    rendered = str(flag_val).lower() if isinstance(flag_val, bool) else str(flag_val)
                    flag_clause = f"{check_key}={rendered}"
                    if flag_clause not in observed_flags:
                        observed_flags.append(flag_clause)
            subject_clause = f" on {', '.join(subjects)}" if subjects else ""
            details = [item for item in (
                *observed_flags,
                _message(payload),
                f"build_root={payload['build_root']}"
                if isinstance(payload.get("build_root"), str) and payload["build_root"] else None,
            ) if item]
            detail_clause = f" ({'; '.join(details)})" if details else ""
            hardening_message = f"post-build hardening check {check_id} FAILED{subject_clause}{detail_clause}"[:_MESSAGE_BOUND]
            add(Lead(row["identity"], "post_build_hardening", "deterministic-build-security-rules",
                     check_id, native, reported, basis, hardening_message,
                     _cwes(payload), path, line, exact, str(shard["name"]), str(shard.get("shard_id", "default")),
                     scope.shard_sha256(shard), related=related))

    from appsec_review.indexing.products import load_control_assessment
    control_cache: dict[str, Any] = {}
    control_rows = (
        scope.control_evidence_rows()
        if hasattr(scope, "control_evidence_rows")
        else tuple(
            (row, str(shard["name"]), str(shard.get("shard_id", "default")), scope.shard_sha256(shard))
            for shard in scope.producer("control_evidence").shards
            for row in scope.store.entities((shard,), kinds=("precomputed_fact",))
        )
    )
    for row, shard_name, shard_id, shard_sha in control_rows:
        result = row["payload"].get("result") or {}
        if result.get("assessment_mode") != "assessment":
            continue
        result = load_control_assessment(scope.run_root, scope.target_snapshot, result, cache=control_cache)
        status = result.get("control_status")
        assessment_gaps = [*result.get("gaps", ()), *result.get("limitations", ())]
        failure = result.get("failure") or {}
        if not failure and (status == "cannot_verify" or result.get("unresolved_evidence") or assessment_gaps):
            gaps.append(ScopeGap("owasp_control", f"{result.get('control_identity')}:{result.get('component_id')}",
                                 "partial", _format_owasp_collection_gap(assessment_gaps)))
        if result.get("failures") and not result.get("failures_beyond_fact_bound"):
            continue  # Each failing function is a finding of its own.
        disputed = status == "cannot_verify" and bool(result.get("dispute"))
        if ((status != "not_satisfied" and not disputed) or result.get("assessment_mode") != "assessment"
                or result.get("production_eligible") is not True):
            continue
        reported, native, basis = severity_for("owasp_control", result)
        subject = row["payload"].get("subject_identity")
        references = [item for item in result.get("evidence", ()) if item.get("resolved") is True]
        related = [(item["source_identity"], "source") for item in references
                   if item.get("locator", {}).get("kind") == "source"]
        if isinstance(subject, str):
            related.append((subject, "component"))
        duplicates = sorted(lead.duplicate_of or lead.observation_id for lead in leads.values()
            if lead.family != "owasp_control" and any(
                item["source_identity"] == lead.observation_id or
                (set(lead.rule_cwe) & set(_cwes(result)) and lead.path and lead.start_line
                 and item.get("locator", {}).get("kind") == "source"
                 and item["locator"]["path"] == lead.path
                 and item["locator"]["lines"][0] <= lead.start_line <= item["locator"]["lines"][1])
                for item in references))
        build_units = {item["build_unit_id"] for item in references if item.get("build_unit_id")}
        add(Lead(row["identity"], "owasp_control", "owasp-workbench", str(result.get("control_identity") or "unknown"),
                 native, reported, basis, _message(result), _cwes(result),
                 failure.get("path"), failure.get("start_line"), bool(failure.get("path")),
                 shard_name, shard_id, shard_sha,
                 duplicate_of=duplicates[0] if duplicates else None, related=tuple(sorted(set(related))),
                 component_hint=str(result["component_id"]) if result.get("component_id") else None,
                 control_assessment=dict(result),
                 build_unit_hint=next(iter(build_units)) if len(build_units) == 1 else None,
                 coverage_gaps=_bounded_owasp_lead_gaps(f"lead/{row['identity']}", assessment_gaps)))

    for identity, original in _shared_control_leads(
            lead for lead in leads.values() if lead.family == "owasp_control"
            and "failure" not in (lead.control_assessment or {})).items():
        # A scanner finding at the same place stays the first choice: it does not depend on this assessment.
        if leads[identity].duplicate_of is None:
            leads[identity] = replace(leads[identity],
                                      duplicate_of=leads[original].duplicate_of or original)

    for (shard_label, scanner), count in sorted(unmapped.items()):
        gaps.append(ScopeGap("unmapped_observations", f"{shard_label}:{scanner}", "partial",
                             f"{count} observation(s) of scanner {scanner} are neither mapped to a lead family nor "
                             "listed as deliberate non-leads (review.lead_families.OBSERVATION_PRODUCERS); they were "
                             "not reviewed"))
    if states:
        invented =sorted(set(states) - set(sast_classified))
        if invented:
            raise IntegrityError(f"scanner_correlation lists leads absent from accepted observations: {invented[:5]}")
    if audit is not None:
        _compare_correlation_audit(audit, sast_classified)
    ordered, excluded = scope_leads(scope, (leads[key] for key in sorted(leads)), filters or LeadFilters())
    if ordinary_code:
        excluded = tuple(sorted((*excluded, *(ExcludedLead(lead, ORDINARY_CODE, ORDINARY_CODE_REASON)
                                              for lead in ordered if lead.observation_id in ordinary_code)),
                                key=lambda item: item.lead.observation_id))
        ordered = tuple(lead for lead in ordered if lead.observation_id not in ordinary_code)
    if exceptions is not None:
        from appsec_review.review.risk_exceptions import partition_leads
        ordered, excluded = partition_leads(scope, ordered, excluded, exceptions)
    if triage is not None:
        ordered = tuple(with_triage(lead, triage.get(lead.observation_id)) for lead in ordered)
    traced.update(lead.duplicate_of for lead in ordered if lead.duplicate_of is not None)
    repeated = group_repeated_patterns(
        (lead for lead in ordered if lead.observation_id in locations and lead.observation_id not in traced
         and not lead.flow_ids and lead.duplicate_of is None and lead.suppression_status != "suppressed"),
        accepted_source_lines(scope, locations))
    if first_check is not None:
        grouped = grouped_members(repeated)
        ordered = tuple(lead if lead.observation_id in grouped else
                        replace(lead, first_check=first_check.get(lead.observation_id, FIRST_CHECK_UNCHECKED))
                        for lead in ordered)
    without_cwe = Counter(rule for lead in ordered if not lead.rule_cwe
                          for rule in cert_named.get(lead.observation_id, ()))
    return LeadCollection(ordered, sorted_gaps(gaps), available, audit, correlation_shards,
                          dict(sorted(non_lead.items())), excluded, repeated, dict(sorted(without_cwe.items())))


BUILTIN_STYLISTIC_CLASSES: tuple[StylisticRuleClass, ...] = (
    StylisticRuleClass(
        "tool-cppcheck",
        rule_ids=("unknownMacro", "internalAstError", "syntaxError", "internalError", "cppcheckError"),
        reason="cppcheck could not parse the file: a coverage limit of the scanner, not a finding about the code",
    ),
    StylisticRuleClass(
        "infer",
        rule_ids=(
            "PULSE_CONST_REFABLE",
            "PULSE_UNNECESSARY_COPY*",
            "PULSE_READONLY_SHARED_PTR_PARAM",
            "DEAD_STORE",
            "INEFFICIENT_KEYSET_ITERATOR",
        ),
        reason="Infer C++ value/copy/const-ref/dead-store maintainability lints carry no security signal",
    ),
    StylisticRuleClass(
        "tool-shellcheck",
        rule_ids=("2148", "SC2148", "2034", "SC2034"),
        reason="ShellCheck shebang/unused-variable style lints carry no security signal",
    ),
    StylisticRuleClass(
        "codeql",
        rule_ids=(
            "cpp/cert/provide-a-valid-ordering-predicate",
            "cpp/cert/function-reuses-reserved-name",
            "cpp/cert/handle-all-exceptions",
            "cpp/cert/signal-handler-must-be-a-plain-old-function",
            "cpp/cert/do-not-use-std-endl",
            "cpp/commented-out-code",
            "cpp/unused-local-variable",
            "cpp/unused-static-function",
        ),
        reason="CodeQL C++ language-lawyer/dead-code style rules carry no security signal",
    ),
    # Rules in rules/codeql-triage/excluded-rules.toml run only at level ALL, so they are not repeated here.
    StylisticRuleClass(
        "codeql",
        rule_ids=(
            "cpp/cert/one-definition-rule-not-obeyed",
            "cpp/cert/explicit-abrupt-termination-cert",
            "cpp/cert/predicate-function-objects-should-not-be-mutable",
            "cpp/cert/do-not-use-rand-for-generating-pseudorandom-numbers",
        ),
        reason="CERT C++ rules whose error level is a compliance level: programs that share one database each "
               "define main; abort and exit calls; mutable predicates; weak random numbers stay leads through "
               "the semgrep and opengrep rules",
    ),
    StylisticRuleClass(
        "*clang*",
        rule_ids=(
            "readability-*",
            "modernize-*",
            "performance-*",
            "llvm-*",
            "llvmlibc-*",
            "google-*",
            "hicpp-*",
            "zircon-*",
            "abseil-*",
            "fuchsia-*",
            "altera-*",
            "misc-const-correctness",
            "misc-include-cleaner",
            "misc-unused-*",
        ),
        reason="clang-tidy readability/modernize/style checks carry no security signal",
    ),
)


def scope_leads(scope: AcceptedScope, leads: Iterable[Lead], filters: LeadFilters
                ) -> tuple[tuple[Lead, ...], tuple[ExcludedLead, ...]]:
    """Split normalized leads into the review scope and the excluded rest (T-165, T-167).

    The disposition decides first: a lead located in a non-first-party file is excluded with that disposition,
    whatever its rule. A first-party lead whose observation matches a stylistic rule class is excluded as
    ``stylistic``. A lead without a source path has the disposition that data indexing found for its class and
    archive; ``undecided``, and no disposition at all, stay in scope. Both outcomes are kept in lead-identity
    order; nothing here is a coverage gap.
    """
    kept: list[Lead] = []
    excluded: list[ExcludedLead] = []
    for lead in leads:
        disposition = scope.disposition_for(lead.path)
        if disposition != FIRST_PARTY:
            matched = scope.dispositions.matched_pattern(lead.path) if lead.path is not None else None
            detail = (f"{lead.path} matches source_dispositions.{matched[0]} pattern {matched[1]}" if matched
                      else f"{lead.path} is catalogued as {disposition}")
            excluded.append(ExcludedLead(lead, disposition, detail))
            continue
        if lead.path is None and lead.unlocated_disposition in EXCLUDED_DISPOSITIONS:
            excluded.append(ExcludedLead(lead, lead.unlocated_disposition, lead.unlocated_detail or "no detail"))
            continue
        rule_class = filters.stylistic_class(lead.scanner, lead.native_severity, lead.rule_id)
        if rule_class is None:
            rule_class = next(
                (item for item in BUILTIN_STYLISTIC_CLASSES
                 if item.matches(lead.scanner, lead.native_severity, lead.rule_id)),
                None,
            )
        if rule_class is not None:
            excluded.append(ExcludedLead(lead, STYLISTIC, f"{lead.scanner} {lead.rule_id} (native severity "
                                         f"{lead.native_severity}) matches lead_filters.stylistic scanner "
                                         f"{rule_class.scanner}"))
            continue
        if lead.family in {"source_sast", "codeql"}:
            enriched_cwes = infer_dangerous_sink_cwes(
                lead.scanner,
                lead.rule_id,
                lead.message,
                lead.rule_cwe,
                native_severity=lead.native_severity,
            )
            if enriched_cwes != lead.rule_cwe:
                lead = replace(lead, rule_cwe=enriched_cwes)
            if lead.reported_severity not in {"critical", "high"} and lead.assessed_severity is None:
                sink_assessed = dangerous_sink_assessment(lead)
                if sink_assessed is not None:
                    lead = replace(lead, assessed_severity=sink_assessed, triage_state="assessed")
        kept.append(lead)
    return tuple(kept), tuple(excluded)



def lead_manifest_group_key(lead: Lead) -> tuple[str, str] | None:
    """Return ``(family, path)`` when ``lead`` consolidates with sibling findings on the same manifest/config file."""
    if lead.family in MANIFEST_CONSOLIDATION_FAMILIES and lead.path:
        return (lead.family, str(lead.path))
    if lead.family in DEPENDENCY_MANIFEST_CONSOLIDATION_FAMILIES and is_dependency_manifest_path(lead.path):
        return (lead.family, str(lead.path))
    return None
