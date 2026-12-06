"""Original shard permissions for the gate/dossier audit verifier, not worker retrieval."""
from __future__ import annotations

from collections.abc import Sequence

from appsec_review.jobs.accepted_review import AUDIT_SOURCE_ARTIFACTS, dedup_artifacts
from appsec_review.runtime.artifacts import Artifact

ORIGINAL_AUDIT_SOURCES: tuple[tuple[str, tuple[str, ...]], ...] = tuple(
    (art.job, (art.name,)) for art in AUDIT_SOURCE_ARTIFACTS
)


def original_audit_source_inputs(existing: Sequence[Artifact] = ()) -> tuple[Artifact, ...]:
    """Merge canonical audit source ``Artifact`` permissions without duplicates."""
    return dedup_artifacts(*existing, *AUDIT_SOURCE_ARTIFACTS)


__all__ = ["AUDIT_SOURCE_ARTIFACTS", "ORIGINAL_AUDIT_SOURCES", "original_audit_source_inputs"]
