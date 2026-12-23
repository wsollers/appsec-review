"""Which kinds of failure a finding reports, read from its own words in a model call of its own.

The author of the statement names them too, and ``determination/failures.py`` compares the two. This call
sees the text and nothing else, so that it cannot follow the author, the finding's CWE or the statement.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.inference import Infer
from appsec_review.inference import infer as default_infer
from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.failures import HOW_TO_NAME, MEANINGS
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.vocabulary import FailureClass
from appsec_review.storage.atomic import canonical_json_sha256

from .asking import Checker, put
from .settings import StatementCheckSettings

WORKER_ID = "lean_failure_classes"
READER_NAME = "failure-reader"


def configured(settings: StatementCheckSettings, repository_root: Path) -> Checker:
    """The agent that names the failures. It has the checker's model, but guidance of its own."""
    return Checker.configured(settings, repository_root, worker_id=WORKER_ID, name=READER_NAME)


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


@dataclass(frozen=True, slots=True)
class NamedFailures:
    """The kinds that were named, or the ``problem`` because of which nobody knows. No kinds is an answer too."""

    words: FindingWords
    cost: Cost
    classes: frozenset[FailureClass] | None = None
    reason: str | None = None
    response: Mapping[str, Any] | None = None
    problem: str | None = None
    category: str | None = None


def name_failures(reader: Checker, words: FindingWords, *, subject_id: str, infer: Infer = default_infer,
                  run_root: Path | None = None) -> NamedFailures:
    def errors(proposal: Any) -> list[str]:
        found = list(validate_lean_document("failure-classes-answer.schema.json", proposal, reader.repository_root))
        return found or [f"failure_classes names {name!r}, which is not in choose_from"
                         for name in proposal["failure_classes"] if name not in set(FailureClass)]

    asked = put(reader, reader.request(words.to_dict()), errors, subject_id=subject_id,
                request_sha256=words.identity_sha256, infer=infer, run_root=run_root)
    if asked.proposal is None:
        return NamedFailures(words, asked.cost, problem=asked.problem, category=asked.category)
    return NamedFailures(words, asked.cost, frozenset(map(FailureClass, asked.proposal["failure_classes"])),
                         asked.proposal["reason"], asked.response)
