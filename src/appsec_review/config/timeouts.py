"""The shared time limits, ``[timeouts]``.

A job setting that takes one of them names it (``timeout_seconds = "detailed_model"``); the loader
puts the seconds in its place. An integer there is an override for that one setting.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, fields
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from appsec_review.retrieval.core import RetrievalLimits


@dataclass(frozen=True, slots=True)
class TimeoutSettings:
    """What each limit covers and its default; docs/operations/job-tuning.md has the measurements."""

    # One model call of a short task: classify, challenge, write a patch or a test.
    quick_model_seconds: int = 900
    # One model call that investigates or decides: hunting, verification, planning.
    detailed_model_seconds: int = 1800
    # One query of the code index.
    lookup_seconds: int = 60
    # One command that normally ends within a minute: a compiler or kernel check.
    quick_tool_seconds: int = 300
    # One command that may take many minutes: rendering a report, an export.
    long_tool_seconds: int = 1800
    # One request to another host that is not a model call.
    network_seconds: int = 60
    # A stage ends when none of its work has finished for this long.
    stage_stall_seconds: int = 7200

    def view(self) -> dict[str, int]:
        return asdict(self)


_BOUNDS: dict[str, tuple[int, int]] = {
    "quick_model_seconds": (1, 14_400),
    "detailed_model_seconds": (1, 14_400),
    "lookup_seconds": (1, 3_600),
    "quick_tool_seconds": (1, 7_200),
    "long_tool_seconds": (1, 28_800),
    "network_seconds": (1, 3_600),
    "stage_stall_seconds": (60, 604_800),
}

TIMEOUT_CLASSES: tuple[str, ...] = tuple(field.name.removesuffix("_seconds") for field in fields(TimeoutSettings))

# Jobs whose settings may name a class. The other jobs still state their own seconds.
SHARED_TIMEOUT_JOBS = frozenset({
    "job_independent_review_club", "job_inference_security_review", "job_source_only_judgment",
    "job_lean_finding_verification", "job_poc_generation", "job_remediation_planning",
    "job_remediation_validation", "job_detailed_finding_report", "job_dossier_publication",
    "job_openvex_export", "job_final_publication_gate", "job_final_report_publication",
})


def parse_timeouts(raw: Any) -> TimeoutSettings:
    if raw is None:
        return TimeoutSettings()
    if not isinstance(raw, Mapping):
        raise ValueError("[timeouts] must be a TOML table")
    unknown = sorted(set(raw) - set(_BOUNDS))
    if unknown:
        raise ValueError(f"unknown [timeouts] field(s): {', '.join(unknown)}")
    values = {**TimeoutSettings().view(), **raw}
    for key, (low, high) in _BOUNDS.items():
        if type(values[key]) is not int or not low <= values[key] <= high:
            raise ValueError(f"timeouts.{key} must be an integer in {low}..{high}")
    settings = TimeoutSettings(**values)
    if settings.stage_stall_seconds <= max(settings.quick_model_seconds, settings.detailed_model_seconds):
        raise ValueError("timeouts.stage_stall_seconds must be longer than one model call "
                         "(quick_model_seconds and detailed_model_seconds)")
    return settings


def names_timeout_class(job_id: str, key: str, value: object) -> bool:
    return job_id in SHARED_TIMEOUT_JOBS and key.endswith("_seconds") and value in TIMEOUT_CLASSES


def apply_shared_timeouts(document: Mapping[str, Any], timeouts: TimeoutSettings) -> None:
    """Replace every class name in the settings of the shared-timeout jobs by its seconds, in place."""

    def resolve(job_id: str, table: dict[str, Any], path: str) -> None:
        for key, value in table.items():
            if isinstance(value, dict):
                resolve(job_id, value, f"{path}.{key}")
            elif isinstance(value, str) and key.endswith("_seconds"):
                if not names_timeout_class(job_id, key, value):
                    raise ValueError(f"{path}.{key} must be a number of seconds or one of: "
                                     + ", ".join(TIMEOUT_CLASSES))
                table[key] = getattr(timeouts, f"{value}_seconds")

    jobs = document.get("jobs")
    for job_id in sorted(SHARED_TIMEOUT_JOBS & set(jobs)) if isinstance(jobs, Mapping) else ():
        settings = jobs[job_id].get("settings") if isinstance(jobs[job_id], Mapping) else None
        if isinstance(settings, dict):
            resolve(job_id, settings, f"jobs.{job_id}.settings")


def retrieval_limits(job: object) -> RetrievalLimits:
    """Index lookup limits from the shared timeouts of a job context; the documented defaults without one."""
    from appsec_review.retrieval.core import RetrievalLimits

    timeouts = getattr(getattr(job, "config", None), "timeouts", None) or TimeoutSettings()
    return RetrievalLimits(timeout_ms=timeouts.lookup_seconds * 1000,
                           debug_lookup_seconds=timeouts.quick_tool_seconds)
