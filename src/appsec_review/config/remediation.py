"""Closed central settings for the nonexecuting remediation producers."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from typing import Any, Mapping

from appsec_review.config.limits import ALL, CountLimit, limit_count, parse_count_limit
from appsec_review.storage import canonical_json


def exact(value: Any, keys: set[str], where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != keys:
        raise ValueError(f"{where} must contain exactly {sorted(keys)}")
    return value


def integer(value: Any, where: str, high: int, low: int = 1) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{where} must be an integer in [{low}, {high}]")
    return value


def boolean(value: Any, where: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{where} must be a boolean")
    return value


@dataclass(frozen=True, slots=True)
class RemediationModel:
    provider: str
    model: str
    reasoning: str
    max_input_tokens: int
    max_output_tokens: int
    max_turns: int
    max_queries: int
    timeout_seconds: int

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> RemediationModel:
        body = exact(value, set(cls.__dataclass_fields__), "remediation model")
        for key in ("provider", "model", "reasoning"):
            if not isinstance(body[key], str) or not body[key].strip() or len(body[key]) > 200:
                raise ValueError(f"remediation model.{key} must be a nonempty bounded string")
        return cls(*(body[key] for key in ("provider", "model", "reasoning")),
                   integer(body["max_input_tokens"], "max_input_tokens", 1_000_000),
                   integer(body["max_output_tokens"], "max_output_tokens", 1_000_000),
                   integer(body["max_turns"], "max_turns", 20),
                   integer(body["max_queries"], "max_queries", 100, low=0),
                   integer(body["timeout_seconds"], "timeout_seconds", 14_400))


_REMEDIATION_REQUIRED_BOUNDS = {
    "max_candidates", "max_packages", "max_source_bytes", "max_patch_files",
    "max_patch_bytes", "max_file_bytes", "max_edits", "max_workspace_files",
    "max_workspace_bytes",
}
_REMEDIATION_BOUND_LIMITS: dict[str, tuple[int, int, int]] = {
    "max_candidates": (256, 1, 100_000),
    "max_packages": (100_000, 1, 1_000_000),
    "max_source_files": (32, 1, 512),
    "max_source_bytes": (64_000, 1, 2**20),
    "max_patch_files": (4, 1, 32),
    "max_patch_bytes": (64_000, 1, 2**20),
    "max_file_bytes": (262_144, 1, 2**24),
    "max_edits": (32, 1, 256),
    "max_list_items": (32, 1, 256),
    "max_text_chars": (16_000, 64, 16_000),
    "max_workspace_files": (100_000, 1, 1_000_000),
    "max_workspace_bytes": (2**30, 1, 2**40),
    "min_requests_per_turn": (1, 1, 100),
    "max_requests_per_turn": (8, 1, 100),
    "max_window_lines": (240, 1, 2000),
    "max_id_items": (128, 1, 1000),
}


@dataclass(frozen=True, slots=True)
class RemediationBounds:
    max_candidates: CountLimit = 16
    max_packages: int = 10_000
    max_source_files: int = 32
    max_source_bytes: int = 262_144
    max_patch_files: int = 4
    max_patch_bytes: int = 64_000
    max_file_bytes: int = 262_144
    max_edits: int = 32
    max_list_items: int = 32
    max_text_chars: int = 16_000
    max_workspace_files: int = 100_000
    max_workspace_bytes: int = 2**30
    min_requests_per_turn: int = 1
    max_requests_per_turn: int = 8
    max_window_lines: int = 240
    max_id_items: int = 128

    def __post_init__(self) -> None:
        for key in ("min_requests_per_turn", "max_requests_per_turn", "max_window_lines",
                    "max_source_files", "max_text_chars", "max_list_items", "max_id_items"):
            _default, low, high = _REMEDIATION_BOUND_LIMITS[key]
            integer(getattr(self, key), key, high, low=low)
        if self.min_requests_per_turn > self.max_requests_per_turn:
            raise ValueError("min_requests_per_turn cannot exceed max_requests_per_turn")

    def admits(self, index: int) -> bool:
        return self.max_candidates == ALL or index < self.max_candidates

    def admitted(self, total: int) -> int:
        """How many of ``total`` confirmed findings are worked on."""
        return limit_count(self.max_candidates, total)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> RemediationBounds:
        allowed = set(_REMEDIATION_BOUND_LIMITS)
        if not isinstance(value, Mapping) or not (_REMEDIATION_REQUIRED_BOUNDS <= set(value) <= allowed):
            raise ValueError(f"remediation bounds must contain {sorted(_REMEDIATION_REQUIRED_BOUNDS)} "
                             f"and only {sorted(allowed)}")
        parsed: dict[str, Any] = {}
        for key, (default, low, high) in _REMEDIATION_BOUND_LIMITS.items():
            check = parse_count_limit if key == "max_candidates" else integer
            parsed[key] = check(value[key], key, high=high, low=low) if key in value else default
        if parsed["max_candidates"] != ALL and parsed["max_candidates"] > parsed["max_packages"]:
            raise ValueError("max_candidates cannot exceed max_packages")
        return cls(**parsed)


@dataclass(frozen=True, slots=True)
class RemediationPlanningSettings:
    enabled: bool
    bounds: RemediationBounds
    writer: RemediationModel

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> RemediationPlanningSettings:
        body = exact(value, {"enabled", "bounds", "writer"}, "remediation planning settings")
        return cls(boolean(body["enabled"], "enabled"), RemediationBounds.from_mapping(body["bounds"]),
                   RemediationModel.from_mapping(body["writer"]))

    def settings_sha256(self) -> str:
        return hashlib.sha256(canonical_json(asdict(self))).hexdigest()


_VALIDATION_REQUIRED_KEYS = {
    "enabled", "bounds", "reviewer", "adapters", "command_timeout_seconds", "output_bytes",
}
_VALIDATION_OPTIONAL_LIMITS: dict[str, tuple[int, int]] = {
    "min_requests_per_turn": (1, 100),
    "max_requests_per_turn": (1, 100),
    "max_window_lines": (1, 2000),
    "max_source_files": (1, 512),
}


@dataclass(frozen=True, slots=True)
class RemediationValidationSettings:
    enabled: bool
    bounds: RemediationBounds
    reviewer: RemediationModel
    adapters: tuple[str, ...]
    command_timeout_seconds: int
    output_bytes: int
    min_requests_per_turn: int = 1
    max_requests_per_turn: int = 8
    max_window_lines: int = 240
    max_source_files: int = 32
    execute_in_sandbox: bool = False
    sandbox_timeout_seconds: int = 30

    def __post_init__(self) -> None:
        for key, (low, high) in _VALIDATION_OPTIONAL_LIMITS.items():
            integer(getattr(self, key), key, high, low=low)
        if self.min_requests_per_turn > self.max_requests_per_turn:
            raise ValueError("min_requests_per_turn cannot exceed max_requests_per_turn")
        boolean(self.execute_in_sandbox, "execute_in_sandbox")
        integer(self.sandbox_timeout_seconds, "sandbox_timeout_seconds", 600, low=1)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> RemediationValidationSettings:
        allowed = (
            _VALIDATION_REQUIRED_KEYS
            | set(_VALIDATION_OPTIONAL_LIMITS)
            | {"execute_in_sandbox", "sandbox_timeout_seconds"}
        )
        if not isinstance(value, Mapping) or not (_VALIDATION_REQUIRED_KEYS <= set(value) <= allowed):
            raise ValueError(f"remediation validation settings must contain {sorted(_VALIDATION_REQUIRED_KEYS)} "
                             f"and only {sorted(allowed)}")
        adapters = value["adapters"]
        if not isinstance(adapters, list) or adapters not in ([], ["native_syntax"]):
            raise ValueError("remediation adapters must be [] or ['native_syntax']")
        bounds = RemediationBounds.from_mapping(value["bounds"])
        optional: dict[str, int] = {}
        for key, (low, high) in _VALIDATION_OPTIONAL_LIMITS.items():
            optional[key] = (integer(value[key], key, high, low=low)
                             if key in value else getattr(bounds, key))
        execute_in_sandbox = (
            boolean(value["execute_in_sandbox"], "execute_in_sandbox")
            if "execute_in_sandbox" in value
            else False
        )
        sandbox_timeout_seconds = (
            integer(value["sandbox_timeout_seconds"], "sandbox_timeout_seconds", 600, low=1)
            if "sandbox_timeout_seconds" in value
            else 30
        )
        return cls(boolean(value["enabled"], "enabled"), bounds,
                   RemediationModel.from_mapping(value["reviewer"]), tuple(adapters),
                   integer(value["command_timeout_seconds"], "command_timeout_seconds", 7200),
                   integer(value["output_bytes"], "output_bytes", 2**20),
                   **optional,
                   execute_in_sandbox=execute_in_sandbox,
                   sandbox_timeout_seconds=sandbox_timeout_seconds)

    def settings_sha256(self) -> str:
        payload = asdict(self)
        if not self.execute_in_sandbox:
            payload.pop("execute_in_sandbox", None)
            payload.pop("sandbox_timeout_seconds", None)
        return hashlib.sha256(canonical_json(payload)).hexdigest()
