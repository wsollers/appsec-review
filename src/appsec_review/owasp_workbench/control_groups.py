"""Spend less on controls whose failure cannot be serious, and record every question that is not asked.

``control_groups`` in the settings names the groups by the worst result a failure could realistically have, and
how each is assessed. The groups come from the text of the controls, never from what a target's review found.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from appsec_review.config.owasp import ControlGroups, GroupEffort
from .standards import digest

WHY = "control_group"


def _in_sample(control: str, item: Mapping[str, Any], share: float) -> bool:
    """Drawn from the control and the function, so every component that holds the function agrees."""
    subject = item.get("subject") or {}
    locator = subject.get("locator") or {}
    drawn = digest(["control_group_sample", control, subject.get("name"),
                    *(locator.get(key) for key in ("path", "file_sha256", "lines"))])
    return int(drawn[:16], 16) < share * 2 ** 64


def leave_out(packages: Sequence[dict[str, Any]], groups: ControlGroups) -> dict[str, int]:
    """Mark the questions that the settings do not ask; return how many per control."""
    counts: dict[str, int] = {}
    for package in packages:
        control = str(package["control"]["id"])
        effort, group = groups.effort(control), groups.group(control)
        if effort not in {GroupEffort.OFF, GroupEffort.SAMPLE}:
            continue
        reason = (f"not assessed: the settings do not ask controls of the {group} group" if effort is GroupEffort.OFF
                  else f"not assessed: outside the {groups.sample_share:g} share that is asked of the {group} group")
        items = [
            {**item, "supported": False, "reason": reason,
             "not_asked": {"why": WHY, "group": group, "effort": effort.value}}
            if item.get("supported") and (
                effort is GroupEffort.OFF or not _in_sample(control, item, groups.sample_share)) else item
            for item in package["proof_obligations"]]
        marked = sum(new is not old for new, old in zip(items, package["proof_obligations"], strict=True))
        if marked:
            package["proof_obligations"] = items
            counts[control] = counts.get(control, 0) + marked
    return counts


def is_left_out(item: Mapping[str, Any]) -> bool:
    return (item.get("not_asked") or {}).get("why") == WHY


def for_cheaper_model(package: Mapping[str, Any], groups: ControlGroups) -> bool:
    return groups.effort(str(package["control"]["id"])) is GroupEffort.MODEL
