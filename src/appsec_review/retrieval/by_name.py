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

#: The lookups that are functions, and the seconds each may need if it has to read and check large files the first time.
LIMITS_S = {"query_input_routes": 60.0}


def _function(name: str) -> Callable[..., dict[str, Any]]:
    """The function of a lookup in ``LIMITS_S``; it takes a core first."""
    from appsec_review.retrieval.input_routes import query_input_routes

    return {"query_input_routes": query_input_routes}[name]


def lookup(core: Any, name: str) -> Callable[..., dict[str, Any]]:
    """The lookup ``name`` of a core, or of a wrapper around one, which applies its own checks to it."""
    if name not in LIMITS_S or not isinstance(core, RetrievalCore):
        return getattr(core, name)
    function, limit_s = _function(name), LIMITS_S[name]

    def call(**parameters: Any) -> dict[str, Any]:
        try:
            return core.run_read(function, limit_s=limit_s, **parameters)
        except LookupUnanswered as gap:
            return gap.response
    return call
