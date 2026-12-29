"""Closed vocabularies, typed settings, axiom parsers, and JSON schema validators for Lean 4 jobs."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
import json
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any

from jsonschema import Draft202012Validator

from appsec_review.config.limits import ALL, CountLimit, CountOrAuto, parse_count_limit, parse_count_or_auto
from appsec_review.config.timeouts import TimeoutSettings

LEAN_FORMALIZATION_JOB = "job_lean_formalization"
LEAN_FINDING_VERIFICATION_JOB = "job_lean_finding_verification"

LEAN_TOOL_ID = "tool-lean"
LEAN_TOOLCHAIN_DEFAULT = "leanprover/lean4:v4.37.1"
LEAN_IMAGE_TAG_DEFAULT = "appsec-review/tool-lean:4.37.1"

LEAN_FORMALIZATION_SUMMARY_SCHEMA = "appsec-review/lean-formalization-summary/1"
LEAN_FORMALIZATION_COVERAGE_SCHEMA = "appsec-review/lean-formalization-coverage/1"
LEAN_FORMALIZATION_JOB_SCHEMA = "appsec-review/lean-formalization-job/1"

LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA = "appsec-review/lean-finding-verification-summary/1"
LEAN_FINDING_RESULT_SCHEMA = "appsec-review/lean-finding-result/1"
LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA = "appsec-review/lean-counterexample-witness/1"
LEAN_OBLIGATION_PROPOSAL_SCHEMA = "appsec-review/lean-obligation-proposal/1"
LEAN_FINDING_VERIFICATION_JOB_SCHEMA = "appsec-review/lean-finding-verification-job/1"

DEFAULT_MEMORY_LIMIT = "4g"
DEFAULT_MEMORY_SWAP_LIMIT = "4g"
DEFAULT_LEAN_NUM_THREADS = 2
DEFAULT_LEAN_MEMORY_MB = 3072
DEFAULT_LEAN_HEARTBEATS = 200_000

FORBIDDEN_AXIOMS: frozenset[str] = frozenset({
    "sorryAx",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
})
ALLOWED_STANDARD_AXIOMS: frozenset[str] = frozenset({
    "propext",
    "Classical.choice",
    "Quot.sound",
})
FORBIDDEN_SAFETY_PROOF_TACTICS: tuple[str, ...] = (
    "native_decide",
    "bv_decide",
    "sorry",
    "admit",
    "axiom ",
)

_MEMORY_RE = re.compile(r"^[1-9][0-9]{0,5}[mg]$")
_REL_DIR_RE = re.compile(r"^(?!.*(^|/)\.\.?(/|$))[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
_AXIOMS_LINE_RE = re.compile(
    r"^'(?P<decl>[^']+)'\s+depends\s+on\s+axioms:\s*\[(?P<axioms>[^\]]*)\]\s*$"
)
_NO_AXIOMS_LINE_RE = re.compile(
    r"^'(?P<decl>[^']+)'\s+does\s+not\s+depend\s+on\s+any\s+axioms\s*$"
)


class LeanFormalizationStatus(StrEnum):
    VERIFIED = "verified"
    NOT_APPLICABLE = "not_applicable"
    DEGRADED = "degraded"


class LeanVerdict(StrEnum):
    CORROBORATED_BY_COUNTEREXAMPLE = "corroborated_by_counterexample"
    REFUTED_BY_PROOF = "refuted_by_proof"
    MODEL_PROVEN_CORRESPONDENCE_ASSUMED = "model_proven_correspondence_assumed"
    UNMODELED_SCOPE = "unmodeled_scope"
    INCONCLUSIVE = "inconclusive"


class LeanProofStrength(StrEnum):
    COUNTEREXAMPLE_CHECKED = "COUNTEREXAMPLE_CHECKED"
    SOURCE_PROPERTY_PROVEN = "SOURCE_PROPERTY_PROVEN"
    MODEL_PROVEN = "MODEL_PROVEN"
    NONE = "NONE"


class LeanCorrespondenceStatus(StrEnum):
    EXCERPT_SHA256_VERIFIED = "EXCERPT_SHA256_VERIFIED"
    SOURCE_CORRESPONDENCE_ASSUMED = "SOURCE_CORRESPONDENCE_ASSUMED"
    EXCERPT_MISMATCH = "EXCERPT_MISMATCH"
    UNMODELED = "UNMODELED"


class LeanObligationKind(StrEnum):
    COUNTEREXAMPLE_WITNESS = "counterexample_witness"
    SAFETY_THEOREM = "safety_theorem"
    NONE = "none"


class LeanFileCoverageStatus(StrEnum):
    MODELED = "Modeled"
    PARTIAL = "Partial"
    EXCLUDED = "Excluded"
    UNSUPPORTED = "Unsupported"


class LeanModelFidelity(StrEnum):
    WHOLE_VALUE_MODEL = "whole_value_model"
    PROJECTION = "projection"
    UNMODELED = "unmodeled"


def _pos_int(value: Any, name: str, *, minimum: int = 1, maximum: int = 100_000_000) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{name} must be a Boolean")
    return value


def _mem(value: Any, name: str) -> str:
    if not isinstance(value, str) or _MEMORY_RE.fullmatch(value) is None:
        raise ValueError(f"{name} must look like 512m or 4g")
    return value


@dataclass(frozen=True, slots=True)
class LeanFormalizationSettings:
    enabled: bool = True
    tool_id: str = LEAN_TOOL_ID
    formalization_subdir: str = "formalization"
    lake_subdir: str = "LEAN"
    workers: int = 2
    memory: str = DEFAULT_MEMORY_LIMIT
    memory_swap: str = DEFAULT_MEMORY_SWAP_LIMIT
    lean_num_threads: int = DEFAULT_LEAN_NUM_THREADS
    lean_memory_mb: int = DEFAULT_LEAN_MEMORY_MB
    lean_max_heartbeats: int = DEFAULT_LEAN_HEARTBEATS
    command_timeout_seconds: int = 300
    max_source_excerpt_files: int = 512
    max_negative_controls: int = 32
    require_leanchecker: bool = True

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> "LeanFormalizationSettings":
        data = dict(raw or {})
        allowed = {
            "enabled",
            "tool_id",
            "formalization_subdir",
            "lake_subdir",
            "workers",
            "memory",
            "memory_swap",
            "lean_num_threads",
            "lean_memory_mb",
            "lean_max_heartbeats",
            "command_timeout_seconds",
            "max_source_excerpt_files",
            "max_negative_controls",
            "require_leanchecker",
        }
        unknown = set(data) - allowed
        if unknown:
            raise ValueError(
                f"jobs.{LEAN_FORMALIZATION_JOB}.settings has unknown keys: {', '.join(sorted(unknown))}"
            )
        tool_id = str(data.get("tool_id", LEAN_TOOL_ID))
        if not tool_id.startswith("tool-"):
            raise ValueError("tool_id must name a tool-* catalog entry")
        form_sub = str(data.get("formalization_subdir", "formalization"))
        lake_sub = str(data.get("lake_subdir", "LEAN"))
        if not _REL_DIR_RE.fullmatch(form_sub) or not _REL_DIR_RE.fullmatch(lake_sub):
            raise ValueError("formalization_subdir and lake_subdir must be safe relative directories")
        return cls(
            enabled=_bool(data.get("enabled", True), "enabled"),
            tool_id=tool_id,
            formalization_subdir=form_sub,
            lake_subdir=lake_sub,
            workers=_pos_int(data.get("workers", 2), "workers", maximum=8),
            memory=_mem(data.get("memory", DEFAULT_MEMORY_LIMIT), "memory"),
            memory_swap=_mem(data.get("memory_swap", DEFAULT_MEMORY_SWAP_LIMIT), "memory_swap"),
            lean_num_threads=_pos_int(data.get("lean_num_threads", DEFAULT_LEAN_NUM_THREADS), "lean_num_threads", maximum=8),
            lean_memory_mb=_pos_int(data.get("lean_memory_mb", DEFAULT_LEAN_MEMORY_MB), "lean_memory_mb", minimum=256, maximum=16384),
            lean_max_heartbeats=_pos_int(data.get("lean_max_heartbeats", DEFAULT_LEAN_HEARTBEATS), "lean_max_heartbeats", minimum=1000, maximum=10_000_000),
            command_timeout_seconds=_pos_int(data.get("command_timeout_seconds", 300), "command_timeout_seconds", maximum=3600),
            max_source_excerpt_files=_pos_int(data.get("max_source_excerpt_files", 512), "max_source_excerpt_files", maximum=10000),
            max_negative_controls=_pos_int(data.get("max_negative_controls", 32), "max_negative_controls", maximum=512),
            require_leanchecker=_bool(data.get("require_leanchecker", True), "require_leanchecker"),
        )


@dataclass(frozen=True, slots=True)
class LeanModelProfile:
    provider: str = "claude-cli"
    model: str = "claude-sonnet-4-6"
    reasoning: str = "high"
    max_input_tokens: int = 128000
    max_output_tokens: int = 16384
    max_queries: int = 0
    max_turns: int = 2
    timeout_seconds: int = 240
    thinking_min_output_tokens: int = 2048

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None, *, field: str = "models.default") -> "LeanModelProfile":
        data = dict(raw or {})
        allowed = {
            "provider",
            "model",
            "reasoning",
            "max_input_tokens",
            "max_output_tokens",
            "max_queries",
            "max_turns",
            "timeout_seconds",
            "thinking_min_output_tokens",
        }
        unknown = set(data) - allowed
        if unknown:
            raise ValueError(f"{field} has unknown keys: {', '.join(sorted(unknown))}")
        provider = str(data.get("provider", "claude-cli")).strip()
        model = str(data.get("model", "claude-sonnet-4-6")).strip()
        reasoning = str(data.get("reasoning", "high")).strip()
        if not provider or not model or not reasoning:
            raise ValueError(f"{field} requires non-empty provider, model, and reasoning")
        return cls(
            provider=provider,
            model=model,
            reasoning=reasoning,
            max_input_tokens=_pos_int(data.get("max_input_tokens", 128000), f"{field}.max_input_tokens", maximum=2_000_000),
            max_output_tokens=_pos_int(data.get("max_output_tokens", 16384), f"{field}.max_output_tokens", maximum=512_000),
            max_queries=_pos_int(data.get("max_queries", 0), f"{field}.max_queries", minimum=0, maximum=64),
            max_turns=_pos_int(data.get("max_turns", 2), f"{field}.max_turns", maximum=16),
            timeout_seconds=_pos_int(data.get("timeout_seconds", 240), f"{field}.timeout_seconds", maximum=14_400),
            thinking_min_output_tokens=_pos_int(
                data.get("thinking_min_output_tokens", 2048),
                f"{field}.thinking_min_output_tokens",
                minimum=0,
                maximum=128000,
            ),
        )


@dataclass(frozen=True, slots=True)
class LeanRetrySettings:
    max_attempts: int = 3
    retry_on_timeout: bool = True
    retry_on_provider_error: bool = True
    retry_on_invalid_output: bool = True

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> "LeanRetrySettings":
        data = dict(raw or {})
        allowed = {"max_attempts", "retry_on_timeout", "retry_on_provider_error", "retry_on_invalid_output"}
        unknown = set(data) - allowed
        if unknown:
            raise ValueError(f"retry has unknown keys: {', '.join(sorted(unknown))}")
        return cls(
            max_attempts=_pos_int(data.get("max_attempts", 3), "retry.max_attempts", maximum=6),
            retry_on_timeout=_bool(data.get("retry_on_timeout", True), "retry.retry_on_timeout"),
            retry_on_provider_error=_bool(data.get("retry_on_provider_error", True), "retry.retry_on_provider_error"),
            retry_on_invalid_output=_bool(data.get("retry_on_invalid_output", True), "retry.retry_on_invalid_output"),
        )


@dataclass(frozen=True, slots=True)
class LeanFindingVerificationSettings:
    enabled: bool = True
    tool_id: str = LEAN_TOOL_ID
    workers: int = 2
    formulation_workers: CountOrAuto = 6
    max_candidates: CountLimit = ALL
    max_excerpt_lines: int = 240
    max_lean_module_bytes: int = 65536
    memory: str = DEFAULT_MEMORY_LIMIT
    memory_swap: str = DEFAULT_MEMORY_SWAP_LIMIT
    lean_num_threads: int = DEFAULT_LEAN_NUM_THREADS
    lean_memory_mb: int = DEFAULT_LEAN_MEMORY_MB
    lean_max_heartbeats: int = DEFAULT_LEAN_HEARTBEATS
    command_timeout_seconds: int = TimeoutSettings().quick_tool_seconds
    require_leanchecker: bool = True
    enable_model_formulation: bool = True
    models: Mapping[str, LeanModelProfile] = MappingProxyType({"default": LeanModelProfile()})
    retry: LeanRetrySettings = LeanRetrySettings()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> "LeanFindingVerificationSettings":
        data = dict(raw or {})
        allowed = {
            "enabled",
            "tool_id",
            "workers",
            "formulation_workers",
            "max_candidates",
            "max_excerpt_lines",
            "max_lean_module_bytes",
            "memory",
            "memory_swap",
            "lean_num_threads",
            "lean_memory_mb",
            "lean_max_heartbeats",
            "command_timeout_seconds",
            "require_leanchecker",
            "enable_model_formulation",
            "models",
            "retry",
        }
        unknown = set(data) - allowed
        if unknown:
            raise ValueError(
                f"jobs.{LEAN_FINDING_VERIFICATION_JOB}.settings has unknown keys: {', '.join(sorted(unknown))}"
            )
        tool_id = str(data.get("tool_id", LEAN_TOOL_ID))
        if not tool_id.startswith("tool-"):
            raise ValueError("tool_id must name a tool-* catalog entry")
        raw_models = data.get("models") or {"default": {}}
        if not isinstance(raw_models, Mapping) or "default" not in raw_models:
            raise ValueError("models must be a table defining at least 'default'")
        models = MappingProxyType({
            str(name): LeanModelProfile.from_mapping(profile, field=f"models.{name}")
            for name, profile in sorted(raw_models.items())
        })
        workers_val = _pos_int(data.get("workers", 2), "workers", maximum=8)
        formulation_workers_val = parse_count_or_auto(
            data.get("formulation_workers", max(workers_val, 6)), "formulation_workers", high=16)
        return cls(
            enabled=_bool(data.get("enabled", True), "enabled"),
            tool_id=tool_id,
            workers=workers_val,
            formulation_workers=formulation_workers_val,
            max_candidates=parse_count_limit(data.get("max_candidates", ALL), "max_candidates", high=10000),
            max_excerpt_lines=_pos_int(data.get("max_excerpt_lines", 240), "max_excerpt_lines", maximum=1000),
            max_lean_module_bytes=_pos_int(data.get("max_lean_module_bytes", 65536), "max_lean_module_bytes", maximum=1_048_576),
            memory=_mem(data.get("memory", DEFAULT_MEMORY_LIMIT), "memory"),
            memory_swap=_mem(data.get("memory_swap", DEFAULT_MEMORY_SWAP_LIMIT), "memory_swap"),
            lean_num_threads=_pos_int(data.get("lean_num_threads", DEFAULT_LEAN_NUM_THREADS), "lean_num_threads", maximum=8),
            lean_memory_mb=_pos_int(data.get("lean_memory_mb", DEFAULT_LEAN_MEMORY_MB), "lean_memory_mb", minimum=256, maximum=16384),
            lean_max_heartbeats=_pos_int(data.get("lean_max_heartbeats", DEFAULT_LEAN_HEARTBEATS), "lean_max_heartbeats", minimum=1000, maximum=10_000_000),
            command_timeout_seconds=_pos_int(data.get("command_timeout_seconds", TimeoutSettings().quick_tool_seconds),
                                             "command_timeout_seconds", maximum=7200),
            require_leanchecker=_bool(data.get("require_leanchecker", True), "require_leanchecker"),
            enable_model_formulation=_bool(data.get("enable_model_formulation", True), "enable_model_formulation"),
            models=models,
            retry=LeanRetrySettings.from_mapping(data.get("retry")),
        )


def parse_print_axioms(output: str) -> dict[str, tuple[str, ...]]:
    """Parse ``#print axioms <decl>`` stdout lines into ``{decl: (axiom1, ...)}``."""
    parsed: dict[str, tuple[str, ...]] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        no_ax = _NO_AXIOMS_LINE_RE.match(line)
        if no_ax is not None:
            parsed[no_ax.group("decl")] = ()
            continue
        with_ax = _AXIOMS_LINE_RE.match(line)
        if with_ax is not None:
            items = tuple(
                part.strip()
                for part in with_ax.group("axioms").split(",")
                if part.strip()
            )
            parsed[with_ax.group("decl")] = items
    return parsed


@lru_cache(maxsize=16)
def _compiled_validator(schema_path_str: str) -> Draft202012Validator:
    schema_doc = json.loads(Path(schema_path_str).read_text(encoding="utf-8"))
    return Draft202012Validator(schema_doc)


def validate_lean_document(
    schema_filename: str,
    document: Mapping[str, Any],
    repository_root: Path,
) -> list[str]:
    """Validate ``document`` against ``docs/schemas/lean/<schema_filename>`` and return error strings."""
    schema_path = (Path(repository_root).resolve() / "docs" / "schemas" / "lean" / schema_filename).resolve()
    validator = _compiled_validator(str(schema_path))
    errors = sorted(validator.iter_errors(dict(document)), key=lambda err: list(err.absolute_path))
    return [
        f"{'.'.join(str(p) for p in err.absolute_path) or '<root>'}: {err.message}"
        for err in errors[:16]
    ]
