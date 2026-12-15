"""Bounded execution-profile ingestion and context-only hotness publication."""

from .job import (
    CONSUMES,
    PRODUCES,
    ProfileBounds,
    ProfileIntegrityError,
    build_job,
    detect_profile_format,
    discover_profile_candidates,
    ingest_profile_artifacts,
    load_accepted_profile_data,
    stage_readonly_artifact,
)
from .parsers import ProfileDocument, ProfileRow, parse_profile

__all__ = [
    "CONSUMES",
    "PRODUCES",
    "ProfileBounds",
    "ProfileDocument",
    "ProfileIntegrityError",
    "ProfileRow",
    "build_job",
    "detect_profile_format",
    "discover_profile_candidates",
    "ingest_profile_artifacts",
    "load_accepted_profile_data",
    "parse_profile",
    "stage_readonly_artifact",
]
