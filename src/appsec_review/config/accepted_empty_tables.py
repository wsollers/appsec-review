"""What the operator says about single databases in the settings of ``job_program_reachability``: ``accepted_empty_tables``, empty
tables that are right, and ``clean_full_builds``, databases of builds that compiled all their files."""

from __future__ import annotations

import re

SETTING = "jobs.job_program_reachability.settings.accepted_empty_tables"
CLEAN_BUILDS = "jobs.job_program_reachability.settings.clean_full_builds"


def accepted_empty_tables(value: object) -> tuple[str, ...]:
    """Each entry is "<database identity>:<table>", so it never covers another database or another table."""
    from appsec_review.reachability.tables import FOUND_IN_LARGE

    entry = re.compile(rf"[0-9a-f]{{64}}:(?:{'|'.join(FOUND_IN_LARGE)})")
    if not isinstance(value, (list, tuple)) or any(not isinstance(item, str) or not entry.fullmatch(item) for item in value):
        raise ValueError(f'{SETTING} must be a list of "<database identity, 64 hexadecimal digits>:<table>" with one of the tables '
                         f"{', '.join(FOUND_IN_LARGE)}")
    return tuple(sorted(set(value)))


def clean_full_builds(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or any(not isinstance(item, str) or not re.fullmatch("[0-9a-f]{64}", item) for item in value):
        raise ValueError(f"{CLEAN_BUILDS} must be a list of database identities of 64 hexadecimal digits")
    return tuple(sorted(set(value)))


ABOUT_DATABASES = {"accepted_empty_tables": accepted_empty_tables, "clean_full_builds": clean_full_builds}

__all__ = ["ABOUT_DATABASES", "CLEAN_BUILDS", "SETTING", "accepted_empty_tables", "clean_full_builds"]
