"""Let the accepted review scope answer component ownership as security tagging decided it.

The rule itself is shared with review-data indexing (``jobs/file_owners.py``), so a lead and the review
unit that reads it name the same component. Without usable source lists the scope keeps folder ownership
and a gap says so.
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
    if isinstance(owners, FileOwners):
        return replace(scope, file_owners=owners)
    state, reason = ("stale", owners) if owners else ("missing", "security tagging saved no project source lists")
    return replace(scope, gaps=sorted_gaps((*scope.gaps, ScopeGap(
        "security_tagging", "project_sources", state, f"{reason}; components follow folders only"))))


__all__ = ["EXPOSURE_ORDER", "FileOwners", "with_file_owners"]
