"""Let the accepted review scope answer component ownership as security tagging decided it.

The rule itself is shared with review-data indexing (``jobs/file_owners.py``), so a lead and the review
unit that reads it name the same component. Runs whose tagging attempt saved no source lists keep folder
ownership; the job says so in its own gap record (``missing_source_lists``).
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path

from appsec_review.jobs.file_owners import EXPOSURE_ORDER, FileOwners, load_file_owners, owner_documents
from appsec_review.review.scope import AcceptedScope, ScopeGap, sorted_gaps


def with_file_owners(scope: AcceptedScope, documents: Iterable[Path]) -> AcceptedScope:
    """Let ``scope`` answer component ownership from security tagging's saved documents, when they allow it."""
    owners = load_file_owners(owner_documents(documents), scope.components, scope.target_snapshot)
    if isinstance(owners, str):
        return replace(scope, gaps=sorted_gaps((*scope.gaps, ScopeGap(
            "security_tagging", "project_sources", "stale", f"{owners}; components follow folders only"))))
    return replace(scope, file_owners=owners) if owners is not None else scope


def missing_source_lists(scope: AcceptedScope) -> tuple[ScopeGap, ...]:
    """The gap of a scope whose components follow folders because tagging saved no source lists.

    It is not one of ``scope.gaps``: the missing ones among those are written into every hunt package, whose identity
    then changes, and the answers already paid for a run with an older tagging result could not be used again.
    """
    if scope.file_owners is not None or any(gap.producer == "security_tagging" for gap in scope.gaps):
        return ()
    return (ScopeGap("security_tagging", "project_sources", "missing",
                     "security tagging saved no project source lists; components follow folders only"),)


__all__ = ["EXPOSURE_ORDER", "FileOwners", "missing_source_lists", "with_file_owners"]
