"""Answer one round of questions: keep the answers that still stand and ask the rest."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.inference import Infer, infer as default_infer
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.statement_check import (
    CheckSubject,
    CheckTask,
    StatementCheck,
    checking_agents,
    in_random_order,
    index_checks,
)
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .asking import Checker, Reply, ask

SameClaim = Callable[[DocumentRef, DocumentRef], bool]
CHECKS, REQUESTS, RESPONSES = ("lean_statement_check", "lean_statement_check_request",
                               "lean_statement_check_response")
Written = tuple[str, str, Mapping[str, Any]]
_BY_NAME = (CheckSubject.HARNESS, CheckSubject.REPORTED_INPUT)


@dataclass(frozen=True, slots=True)
class Kept:
    """A question that was not asked again, and the earlier answer that stands for it."""

    task: CheckTask
    check: StatementCheck


@dataclass(frozen=True, slots=True)
class Answers:
    kept: tuple[Kept, ...]
    replies: tuple[Reply, ...]


def request_file(task: CheckTask) -> Written:
    """The artifact, file name and content of what the checker is shown."""
    return REQUESTS, f"{task.request.identity_sha256}.json", task.request.to_dict()


def check_file(check: StatementCheck) -> Written:
    return CHECKS, f"{check.check_id.replace(':', '-')}.json", check.to_dict()


def reply_files(reply: Reply) -> Iterator[Written]:
    """The request always, so an unanswered question can be audited too."""
    yield request_file(reply.task)
    if reply.check is not None and reply.response is not None:
        yield RESPONSES, f"{reply.check.response_sha256}.json", reply.response
        yield check_file(reply.check)


def _same_document(earlier: DocumentRef, now: DocumentRef) -> bool:
    return earlier == now


def attempt_of(task: CheckTask, earlier: Iterable[StatementCheck], same_claim: SameClaim = _same_document) -> int:
    """Which try at this finding, harness or reported input this is. An assumption has no tries.

    ``earlier`` is oldest first. New content that was itself recorded as a first try means that the
    code or the finding had changed by then, so what came before no longer counts.
    """
    if task.claim is None:
        return 1
    tries: dict[str, int] = {}
    for row in earlier:
        if row.subject is not task.subject or row.claim is None or not same_claim(row.claim, task.claim):
            continue
        if row.subject in _BY_NAME and row.subject_id != task.subject_id:
            continue
        if row.attempt == 1 and row.subject_sha256 not in tries:
            tries.clear()
        tries[row.subject_sha256] = row.attempt
    return tries.get(task.subject_sha256, max(tries.values(), default=0) + 1)


def answer_all(checker: Checker, tasks: Iterable[CheckTask], earlier: Iterable[StatementCheck] = (), *, nonce: str,
               parallel: int, same_claim: SameClaim = _same_document, on_reply: Callable[[Reply], None],
               infer: Infer = default_infer, run_root: Path | None = None) -> Answers:
    """Ask what has no standing answer from this checker. ``earlier`` is oldest first.

    ``on_reply`` runs as each reply arrives, so an interrupted round keeps what it already paid for.
    """
    rows = tuple(earlier)
    standing = index_checks(rows, checking_agents(checker.agent))
    ordered = in_random_order(tasks, nonce)

    def one(task: CheckTask) -> Reply:
        reply = ask(checker, task, attempt=attempt_of(task, rows, same_claim), infer=infer, run_root=run_root)
        on_reply(reply)
        return reply

    with PublicationThreadPoolExecutor(max_workers=parallel) as pool:
        replies = tuple(pool.map(one, [task for task in ordered if task.subject_sha256 not in standing]))
    return Answers(tuple(Kept(task, standing[task.subject_sha256]) for task in ordered
                         if task.subject_sha256 in standing), replies)
