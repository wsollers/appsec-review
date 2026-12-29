"""Who a security tag's subject belongs to. Imports nothing, so every reader of tags can use it."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def subject_components(subject: Mapping[str, Any]) -> tuple[str, ...]:
    """The components a record counts for: its own, or all that project source lists share the file between."""
    component_id = subject.get("component_id")
    if component_id:
        return (str(component_id),)
    return tuple(subject.get("component_candidates", ())) if subject.get("component_ownership") == "shared" else ()
