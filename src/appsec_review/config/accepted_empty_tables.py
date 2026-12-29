"""``accepted_empty_tables`` of ``job_program_reachability``: empty tables that the operator checked and found right."""

from __future__ import annotations

import re

SETTING = "jobs.job_program_reachability.settings.accepted_empty_tables"


def accepted_empty_tables(value: object) -> tuple[str, ...]:
    """Each entry is "<database identity>:<table>", so it never covers another database or another table."""
    from appsec_review.reachability.tables import FOUND_IN_LARGE

    entry = re.compile(rf"[0-9a-f]{{64}}:(?:{'|'.join(FOUND_IN_LARGE)})")
    if not isinstance(value, (list, tuple)) or any(not isinstance(item, str) or not entry.fullmatch(item) for item in value):
        raise ValueError(f'{SETTING} must be a list of "<database identity, 64 hexadecimal digits>:<table>" with one of the tables '
                         f"{', '.join(FOUND_IN_LARGE)}")
    return tuple(sorted(set(value)))


__all__ = ["SETTING", "accepted_empty_tables"]
