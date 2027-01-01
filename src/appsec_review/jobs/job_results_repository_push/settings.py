"""Typed configuration for ``job_results_repository_push``."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import re
from typing import Any

ALLOWED_REPOSITORY_OWNER = "william-sollers_xbox"
ALLOWED_REPOSITORY_RE = re.compile(r"^william-sollers_xbox/[A-Za-z0-9._-]+$")

_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_PREFIX_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_REFUSAL_MSG = "results_repository_push refuses destinations outside william-sollers_xbox/"
MAX_GITHUB_SINGLE_FILE_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_SINGLE_FILE_BYTES = 95 * 1024 * 1024

_ALLOWED_KEYS = frozenset({
    "enabled",
    "repository",
    "branch",
    "destination_prefix",
    "token_env",
    "max_files",
    "max_total_bytes",
    "max_single_file_bytes",
    "timeout_seconds",
    "max_rate_limit_wait_seconds",
})


def validate_allowed_repository(repository: Any, *, enabled: bool) -> str:
    """Validate that a configured repository stays strictly within ``william-sollers_xbox/``."""
    if not isinstance(repository, str):
        raise ValueError(_REFUSAL_MSG)
    if not enabled and repository == "":
        return ""
    if (
        not repository
        or ALLOWED_REPOSITORY_RE.fullmatch(repository) is None
        or repository.endswith(".git")
        or ".." in repository
    ):
        raise ValueError(_REFUSAL_MSG)
    owner, repo_name = repository.split("/", 1)
    if owner != ALLOWED_REPOSITORY_OWNER or repo_name in {"", ".", ".."}:
        raise ValueError(_REFUSAL_MSG)
    return repository


def _validate_branch(branch: Any) -> str:
    if (
        not isinstance(branch, str)
        or _BRANCH_RE.fullmatch(branch) is None
        or ".." in branch
        or "//" in branch
        or branch.startswith(("/", "-", "."))
        or branch.endswith(("/", ".lock", "."))
    ):
        raise ValueError("jobs.job_results_repository_push.settings.branch must be a safe git ref name")
    for part in branch.split("/"):
        if not part or part in {".", ".."} or part.startswith(".") or part.endswith(".lock"):
            raise ValueError("jobs.job_results_repository_push.settings.branch must be a safe git ref name")
    return branch


def _validate_destination_prefix(prefix: Any) -> str:
    if (
        not isinstance(prefix, str)
        or not prefix
        or "\\" in prefix
        or ":" in prefix
        or ".." in prefix
        or "//" in prefix
        or prefix.startswith(("/", "-"))
        or prefix.endswith("/")
        or _PREFIX_RE.fullmatch(prefix) is None
    ):
        raise ValueError(
            "jobs.job_results_repository_push.settings.destination_prefix must be a safe relative POSIX prefix"
        )
    parts = prefix.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(
            "jobs.job_results_repository_push.settings.destination_prefix must be a safe relative POSIX prefix"
        )
    return prefix


@dataclass(frozen=True, slots=True)
class ResultsRepositoryPushSettings:
    enabled: bool = False
    repository: str = ""
    branch: str = "main"
    destination_prefix: str = "runs"
    token_env: str = "APPSEC_XBOX_PUSH_TOKEN"
    max_files: int = 10_000
    max_total_bytes: int = 536_870_912
    max_single_file_bytes: int = DEFAULT_MAX_SINGLE_FILE_BYTES
    timeout_seconds: int = 600
    max_rate_limit_wait_seconds: int = 14_400

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("jobs.job_results_repository_push.settings.enabled must be a boolean")
        validate_allowed_repository(self.repository, enabled=self.enabled)
        _validate_branch(self.branch)
        _validate_destination_prefix(self.destination_prefix)
        if (
            not isinstance(self.token_env, str)
            or not self.token_env
            or not self.token_env.isascii()
            or not self.token_env.isidentifier()
        ):
            raise ValueError("jobs.job_results_repository_push.settings.token_env must be a valid identifier")
        if type(self.max_files) is not int or not 1 <= self.max_files <= 100_000:
            raise ValueError("jobs.job_results_repository_push.settings.max_files must be an integer in [1, 100000]")
        if type(self.max_total_bytes) is not int or not 1 <= self.max_total_bytes <= 10_737_418_240:
            raise ValueError(
                "jobs.job_results_repository_push.settings.max_total_bytes must be an integer in [1, 10737418240]"
            )
        if (
            type(self.max_single_file_bytes) is not int
            or not 1 <= self.max_single_file_bytes <= MAX_GITHUB_SINGLE_FILE_BYTES
        ):
            raise ValueError(
                f"jobs.job_results_repository_push.settings.max_single_file_bytes must be an integer in "
                f"[1, {MAX_GITHUB_SINGLE_FILE_BYTES}]"
            )
        if type(self.timeout_seconds) is not int or not 10 <= self.timeout_seconds <= 7200:
            raise ValueError(
                "jobs.job_results_repository_push.settings.timeout_seconds must be an integer in [10, 7200]"
            )
        if type(self.max_rate_limit_wait_seconds) is not int or not 60 <= self.max_rate_limit_wait_seconds <= 86_400:
            raise ValueError(
                "jobs.job_results_repository_push.settings.max_rate_limit_wait_seconds must be an integer in [60, 86400]"
            )

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, Any]) -> "ResultsRepositoryPushSettings":
        if not isinstance(mapping, Mapping):
            raise ValueError("jobs.job_results_repository_push.settings must be a mapping")
        unknown = sorted(set(mapping) - _ALLOWED_KEYS)
        if unknown:
            raise ValueError(
                f"jobs.job_results_repository_push.settings has unknown keys: {', '.join(unknown)}"
            )
        return cls(**dict(mapping))
