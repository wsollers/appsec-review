"""Calls a lookup by the name of its tool.

Most lookups are methods of ``RetrievalCore``. ``core.py`` is part of the code identity of Lean jobs that finish before the
reviews (``jobs/lean_code.py``), and so is everything it imports. A lookup that only reviewers use is therefore listed here
instead, so that a change in it repeats none of them.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from appsec_review.retrieval.core import RetrievalCore
from appsec_review.retrieval.workers import LookupUnanswered

#: The function that takes a core first, and the seconds it may need if it has to read and check large files the first time.
FUNCTIONS = {"query_input_routes": ("appsec_review.retrieval.input_routes:query_input_routes", 60.0)}


def lookup(core: Any, name: str) -> Callable[..., dict[str, Any]]:
    """The lookup ``name`` of a core, or of a wrapper around one, which applies its own checks to it."""
    if name not in FUNCTIONS or not isinstance(core, RetrievalCore):
        return getattr(core, name)
    function, limit_s = FUNCTIONS[name]

    def call(**parameters: Any) -> dict[str, Any]:
        try:
            return core.run_read(function, limit_s=limit_s, **parameters)
        except LookupUnanswered as gap:
            return gap.response
    return call
