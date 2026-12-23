"""What a finding says goes wrong, as an agent sees it that names the kinds of failure in it.

The digest of this text is what a recorded answer is for. It covers no statement and no author, so findings
with the same words share an answer.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from appsec_review.storage.atomic import canonical_json_sha256

from .claims import Claim
from .failures import HOW_TO_NAME, MEANINGS


@dataclass(frozen=True, slots=True)
class FindingWords:
    """What the finding says goes wrong."""

    title: str
    description: str

    @classmethod
    def of(cls, claim: Claim, derived_failure: str | None = None) -> FindingWords:
        """``derived_failure`` is what the author of the statement chose. It counts only for a finding without a text."""
        description = claim.statement if claim.statement is not None else derived_failure
        if description is None:
            raise ValueError("a finding without a text needs the failure that was chosen for it")
        return cls(claim.title, description)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding": {"title": self.title, "description": self.description},
            "how_to_name": HOW_TO_NAME,
            "choose_from": [{"failure_class": kind.value, "means": text} for kind, text in MEANINGS.items()],
        }

    @property
    def identity_sha256(self) -> str:
        """The text and what each kind means. With the agent, it says when an earlier answer still counts."""
        return canonical_json_sha256(self.to_dict())
