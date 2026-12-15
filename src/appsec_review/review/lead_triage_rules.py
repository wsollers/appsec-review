"""Canonical deterministic severity rules for binary-hardening and build-security observations.

Binary hardening scanners (``post_build_hardening``, ``blint``, ``checksec``, ``hardening-check``,
``builtin-artifact-risk-inspector``) inspect compiled ELF, PE/COFF, and Mach-O images rather than UTF-8
source files, and often emit ``unknown`` native severity without a CWE mapping. Because UTF-8 source lines
do not exist for linked binaries, sending well-known hardening checks to ``lead_triager`` wastes model turns
and risks ``insufficient_context`` hedging when ``excerpt`` is ``None``.

This module classifies ONLY genuine canonical binary-hardening check rules from recognized binary/build
scanner namespaces. Configured operator rows in ``settings.triage.rules`` (``lead-severity-rules/1``) and
pinned MITRE CWE derivations (``cwe-impact-derivation/1``) always run first, so ``semantic_settings_sha256``
is unchanged and unknown custom rules still route to the model with structured non-text artifact context.
"""
from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from appsec_review.review.identity import sha256_hex
from appsec_review.review.lead_triage_settings import ASSESSABLE, MAX_REASON, RULE_BASES, scanner_key

BINARY_HARDENING_RULES_VERSION = "binary-hardening-rules/1"

CANONICAL_BINARY_SCANNERS: frozenset[str] = frozenset({
    "deterministic-build-security-rules",
    "build-security-rules",
    "post_build",
    "post-build",
    "post_build_hardening",
    "post-build-hardening",
    "blint",
    "builtin-artifact-risk-inspector",
    "checksec",
    "checksec.py",
    "hardening-check",
    "hardening_check",
    "elf-hardening",
    "pe-hardening",
    "macho-hardening",
    "binkim",
})

_BINARY_RULE_PREFIXES: tuple[str, ...] = (
    "elf.",
    "pe.",
    "macho.",
    "gnu.",
    "msvc.",
    "checksec.",
    "hardening.",
    "hardening_check.",
    "binary.",
    "elf/",
    "pe/",
    "macho/",
    "checksec/",
    "hardening/",
)


def _normalize_binary_rule_candidates(rule_id: str) -> tuple[str, ...]:
    raw = str(rule_id).strip().lower()
    if not raw:
        return ()
    underscored = raw.replace("-", "_")
    forms: list[str] = [raw]
    if underscored != raw:
        forms.append(underscored)
    for prefix in _BINARY_RULE_PREFIXES:
        for candidate in (raw, underscored):
            if candidate.startswith(prefix):
                stripped = candidate[len(prefix):]
                if stripped and stripped not in forms:
                    forms.append(stripped)
    return tuple(forms)


@dataclass(frozen=True, slots=True)
class BinaryHardeningRule:
    """One canonical binary-hardening check rule in ``binary-hardening-rules/1``."""

    key: str
    patterns: tuple[str, ...]
    severity: str
    basis: str
    reason: str

    def __post_init__(self) -> None:
        if not self.key or not self.patterns:
            raise ValueError("binary hardening rule requires a non-empty key and patterns")
        if self.severity not in ASSESSABLE:
            raise ValueError(f"binary hardening rule severity is invalid: {self.severity!r}")
        if self.basis not in RULE_BASES:
            raise ValueError(f"binary hardening rule basis is invalid: {self.basis!r}")
        if not isinstance(self.reason, str) or not self.reason.strip() or len(self.reason) > MAX_REASON:
            raise ValueError(f"binary hardening rule reason must be 1-{MAX_REASON} characters")

    def matches(self, candidates: tuple[str, ...]) -> bool:
        for pattern in self.patterns:
            is_glob = "*" in pattern or "?" in pattern
            for candidate in candidates:
                if is_glob:
                    if fnmatchcase(candidate, pattern):
                        return True
                elif candidate == pattern:
                    return True
        return False

    def record(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "patterns": list(self.patterns),
            "severity": self.severity,
            "basis": self.basis,
            "reason": self.reason,
        }


BINARY_HARDENING_RULES: tuple[BinaryHardeningRule, ...] = (
    BinaryHardeningRule(
        key="binary_hardening/nx_stack",
        patterns=(
            "nx",
            "no_nx",
            "nx_disabled",
            "nx_stack",
            "no_nx_stack",
            "exec_stack",
            "executable_stack",
            "gnu_stack_exec",
            "pt_gnu_stack",
            "allow_stack_execution",
            "nx_compat",
            "nxcompat",
            "no_nxcompat",
            "dep",
            "no_dep",
            "check_nx",
            "check_exec_stack",
            "check_dep",
            "command_binary.nx_compat_mismatch",
            "command_binary.nx_stack_mismatch",
        ),
        severity="high",
        basis="rule_semantics",
        reason="Executable stack or missing NX/DEP protection allows injected stack data to execute as machine code.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/rpath_runpath",
        patterns=(
            "rpath",
            "runpath",
            "insecure_rpath",
            "insecure_runpath",
            "dt_rpath",
            "dt_runpath",
            "writable_rpath",
            "writable_runpath",
            "relative_rpath",
            "relative_runpath",
            "dll_search_order",
            "check_rpath",
            "check_runpath",
        ),
        severity="medium",
        basis="rule_semantics",
        reason="Insecure RPATH or RUNPATH search order permits shared-library hijacking when a search path is writable.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/pie_aslr",
        patterns=(
            "pie",
            "no_pie",
            "pie_disabled",
            "aslr",
            "no_aslr",
            "dynamic_base",
            "dynamicbase",
            "no_dynamicbase",
            "high_entropy_va",
            "highentropyva",
            "no_highentropyva",
            "check_pie",
            "check_aslr",
            "check_dynamicbase",
            "check_highentropyva",
            "command_binary.pie_mismatch",
            "command_binary.dynamic_base_mismatch",
            "command_binary.high_entropy_va_mismatch",
        ),
        severity="medium",
        basis="rule_semantics",
        reason="Missing PIE or ASLR leaves code and data segments at predictable addresses, easing exploitation.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/relro",
        patterns=(
            "relro",
            "no_relro",
            "partial_relro",
            "full_relro",
            "gnu_relro",
            "check_relro",
            "command_binary.relro_mismatch",
        ),
        severity="medium",
        basis="rule_semantics",
        reason="Missing or partial RELRO leaves relocation and GOT metadata writable after program startup.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/bind_now",
        patterns=(
            "now",
            "bind_now",
            "no_bind_now",
            "immediate_binding",
            "no_immediate_binding",
            "lazy_binding",
            "dt_bind_now",
            "df_1_now",
            "check_bind_now",
            "check_now",
            "command_binary.now_mismatch",
        ),
        severity="medium",
        basis="rule_semantics",
        reason="Missing immediate symbol binding (BIND_NOW / Full RELRO) leaves GOT entries writable for lazy resolution.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/stack_canary",
        patterns=(
            "stack_canary",
            "canary",
            "no_canary",
            "no_stack_canary",
            "stack_protector",
            "no_stack_protector",
            "stack_guard",
            "gs",
            "no_gs",
            "buffer_security_check",
            "check_canary",
            "check_stack_canary",
            "check_stack_guard",
            "check_gs",
            "cross_tu.inconsistent.gnu_stack_protector",
            "cross_tu.inconsistent.msvc_gs",
        ),
        severity="medium",
        basis="rule_semantics",
        reason="Missing stack canary protection removes runtime detection of sequential stack buffer overwrites.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/linker_or_seh_guard",
        patterns=(
            "insecure_override",
            "safe_seh",
            "safeseh",
            "no_safeseh",
            "check_safeseh",
        ),
        severity="medium",
        basis="rule_semantics",
        reason="Disabled compiler/linker hardening flags or missing SafeSEH weaken binary memory-corruption defenses.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/fortify_source",
        patterns=(
            "fortify",
            "fortify_source",
            "no_fortify",
            "no_fortify_source",
            "unfortified",
            "check_fortify",
            "check_fortify_source",
            "cross_tu.inconsistent.gnu_fortify",
        ),
        severity="low",
        basis="rule_semantics",
        reason="Missing FORTIFY_SOURCE omits compile-time and runtime bounds-checking wrappers on standard C calls.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/control_flow",
        patterns=(
            "control_flow",
            "cfi",
            "no_cfi",
            "cet",
            "ibt",
            "shstk",
            "shadow_stack",
            "no_shadow_stack",
            "guard_cf",
            "guard_cf.requested",
            "cfg",
            "no_cfg",
            "cfguard",
            "pac",
            "bti",
            "check_cfi",
            "check_cet",
            "check_cfg",
            "check_guard_cf",
            "check_pac",
            "check_bti",
            "check_shadow_stack",
            "command_binary.guard_cf_mismatch",
            "cross_tu.inconsistent.gnu_control_flow",
        ),
        severity="low",
        basis="rule_semantics",
        reason="Missing control-flow integrity or shadow-stack enforcement omits indirect-branch defense-in-depth.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/compiler_sdl",
        patterns=(
            "sdl",
            "no_sdl",
            "check_sdl",
        ),
        severity="low",
        basis="rule_semantics",
        reason="Disabled compiler SDL checks omit additional compile-time and runtime buffer-safety diagnostics.",
    ),
    BinaryHardeningRule(
        key="binary_hardening/symbols_stripped",
        patterns=(
            "stripped",
            "not_stripped",
            "unstripped",
            "symbols",
            "debug_symbols",
            "symbols_unstripped",
            "visibility",
            "check_stripped",
            "check_symbols",
        ),
        severity="low",
        basis="rule_semantics",
        reason="Unstripped symbols or default visibility aid reverse engineering without introducing a direct flaw.",
    ),
)

BINARY_HARDENING_TABLE_SHA256 = sha256_hex({
    "version": BINARY_HARDENING_RULES_VERSION,
    "scanners": sorted(CANONICAL_BINARY_SCANNERS),
    "rules": [rule.record() for rule in BINARY_HARDENING_RULES],
})


def is_canonical_binary_scanner(scanner: str) -> bool:
    """Return True when ``scanner`` belongs to a canonical binary-hardening / build-security namespace."""
    return scanner_key(scanner) in CANONICAL_BINARY_SCANNERS


def match_binary_hardening_rule(scanner: str, rule_id: str) -> BinaryHardeningRule | None:
    """Match ``(scanner, rule_id)`` against ``binary-hardening-rules/1``, or ``None`` if unmapped."""
    if not is_canonical_binary_scanner(scanner):
        return None
    candidates = _normalize_binary_rule_candidates(rule_id)
    if not candidates:
        return None
    for rule in BINARY_HARDENING_RULES:
        if rule.matches(candidates):
            return rule
    return None


__all__ = [
    "BINARY_HARDENING_RULES",
    "BINARY_HARDENING_RULES_VERSION",
    "BINARY_HARDENING_TABLE_SHA256",
    "BinaryHardeningRule",
    "CANONICAL_BINARY_SCANNERS",
    "is_canonical_binary_scanner",
    "match_binary_hardening_rule",
]
