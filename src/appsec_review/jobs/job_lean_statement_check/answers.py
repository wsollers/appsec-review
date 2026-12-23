"""Answer one round of questions: keep the answers that still stand and ask the rest."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.inference import Infer, infer as default_infer
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.source_lists import rules_out_yes
from appsec_review.lean.determination.statement_check import (
    CheckAnswer,
    CheckSubject,
    CheckTask,
    StatementCheck,
    checking_agents,
    in_random_order,
    index_checks,
    index_failures,
)
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .asking import Checker, FailureTask, Reply, Task, ask
from .failure_classes import name_failures

SameClaim = Callable[[DocumentRef, DocumentRef], bool]
CHECKS, REQUESTS, RESPONSES = ("lean_statement_check", "lean_statement_check_request",
                               "lean_statement_check_response")
Written = tuple[str, str, Mapping[str, Any]]
_BY_NAME = (CheckSubject.HARNESS, CheckSubject.REPORTED_INPUT)


@dataclass(frozen=True, slots=True)
class Kept:
    """A question that was not asked again, and an earlier answer that stands for it.

    Several answers can stand about the words of one finding. Each of them is kept.
    """

    task: Task
    check: StatementCheck


@dataclass(frozen=True, slots=True)
class Answers:
    kept: tuple[Kept, ...]
    replies: tuple[Reply, ...]


def request_file(task: Task) -> Written:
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


def attempt_of(task: Task, earlier: Iterable[StatementCheck], same_claim: SameClaim = _same_document) -> int:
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


def _shows_more(task: Task, known: StatementCheck) -> bool:
    """Whether an earlier answer was left open while source was missing that this question does show."""
    return (isinstance(task, CheckTask) and known.answer is CheckAnswer.CANNOT_TELL and not known.complete
            and not rules_out_yes(task.request.lists))


def answer_all(checker: Checker, reader: Checker, tasks: Iterable[Task], earlier: Iterable[StatementCheck] = (), *,
               nonce: str, parallel: int, same_claim: SameClaim = _same_document,
               on_reply: Callable[[Reply], None], infer: Infer = default_infer,
               run_root: Path | None = None) -> Answers:
    """Ask what has no standing answer from the agent it is for. ``earlier`` is oldest first.

    ``reader`` names the failures in findings, and ``checker`` answers everything else. A question is asked
    again when it can now show source without which it could not be answered before.

    ``on_reply`` runs as each reply arrives, so an interrupted round keeps what it already paid for.
    """
    rows = tuple(earlier)
    agents = checking_agents(checker.agent, reader.agent)
    standing = {digest: (row,) for digest, row in index_checks(rows, agents).items()} | index_failures(rows, agents)
    ordered = in_random_order(tasks, nonce)
    kept = tuple(Kept(task, row) for task in ordered for row in standing.get(task.subject_sha256, ())
                 if not _shows_more(task, row))
    answered = {row.task.subject_sha256 for row in kept}

    def one(task: Task) -> Reply:
        reply = (name_failures(reader, task, infer=infer, run_root=run_root) if isinstance(task, FailureTask)
                 else ask(checker, task, attempt=attempt_of(task, rows, same_claim), infer=infer, run_root=run_root))
        on_reply(reply)
        return reply

    with PublicationThreadPoolExecutor(max_workers=parallel) as pool:
        replies = tuple(pool.map(one, [task for task in ordered if task.subject_sha256 not in answered]))
    return Answers(kept, replies)
