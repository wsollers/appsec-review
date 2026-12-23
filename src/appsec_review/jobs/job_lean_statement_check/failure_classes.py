"""Which kinds of failure a finding reports, read from its own words in a model call of its own.

The author of the statement names them too, and ``determination/failures.py`` compares the two. This call
sees the text and nothing else, so that it cannot follow the author, the finding's CWE or the statement.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from appsec_review.inference import Infer
from appsec_review.inference import infer as default_infer
from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.determination.statement_check import failure_check
from appsec_review.lean.determination.vocabulary import FailureClass

from .asking import Checker, FailureTask, Reply, put
from .settings import StatementCheckSettings

WORKER_ID = "lean_failure_classes"
READER_NAME = "failure-reader"


def configured(settings: StatementCheckSettings, repository_root: Path) -> Checker:
    """The agent that names the failures. It has the checker's model, but guidance of its own."""
    return Checker.configured(settings, repository_root, worker_id=WORKER_ID, name=READER_NAME)


def name_failures(reader: Checker, task: FailureTask, *, infer: Infer = default_infer,
                  run_root: Path | None = None) -> Reply:
    """The kinds are in the ``failure_classes`` of the check. A check without any is an answer too."""
    def errors(proposal: Any) -> list[str]:
        found = list(validate_lean_document("failure-classes-answer.schema.json", proposal, reader.repository_root))
        return found or [f"failure_classes names {name!r}, which is not in choose_from"
                         for name in proposal["failure_classes"] if name not in set(FailureClass)]

    asked = put(reader, reader.request(task.request.to_dict()), errors, subject_id=task.subject_id,
                request_sha256=task.subject_sha256, infer=infer, run_root=run_root)
    if asked.proposal is None:
        return Reply(task, asked.cost, problem=asked.problem, category=asked.category)
    check = failure_check(task.request, reader.agent, map(FailureClass, asked.proposal["failure_classes"]),
                          asked.reason, response_sha256=asked.response_sha256, cost=asked.cost)
    return Reply(task, asked.cost, check, asked.response)
