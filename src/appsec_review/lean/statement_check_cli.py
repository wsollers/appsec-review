"""``appsec-review lean check-statement``: ask the independent checker about given statements or harnesses.

It builds the same requests as ``job_lean_statement_check``, with the same guidance and settings, and
writes the same records. Nothing it is given can say what the answer should be.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
import json
from pathlib import Path
import secrets
import sys
from typing import Any, TypeVar

from appsec_review.application_paths import application_root
from appsec_review.storage.atomic import atomic_json

Row = TypeVar("Row")
SUMMARY = "summary.json"
SUMMARY_SCHEMA = "appsec-review/statement-check-summary/1"


def add_parser(commands: Any) -> None:
    group = commands.add_parser("lean", help="Lean determination tools that run outside a review")
    check = group.add_subparsers(dest="lean_command", required=True).add_parser(
        "check-statement",
        help="ask an independent model whether frozen statements or harnesses say what their findings claim",
        description="Ask about each statement or harness, each assumption it relies on, whether the limits "
                    "listed for its entry function are complete, and which kinds of failure a finding reports "
                    "if the statement's author had to name them. Each question gets a new model session. "
                    "Exits 0 when every question was answered, whatever the answers are, and 1 when one could "
                    "not be put or got no readable answer.")
    for name, text in (("--contract", "component contract"), ("--manifest", "model manifest"),
                       ("--inventory", "snapshot inventory the manifest was made from")):
        check.add_argument(name, type=Path, required=True, metavar="FILE", help=text)
    check.add_argument("--also", type=Path, nargs=2, action="append", default=[], metavar=("CONTRACT", "MANIFEST"),
                       help="another contract and its model manifest, made from the same inventory; needed when its "
                            "functions keep a fact that --contract states; repeatable")
    check.add_argument("--object-access", type=Path, metavar="FILE",
                       help="record of the compiled functions that can change the objects of the contracts' facts, "
                            "made from the same inventory; without it the source decides what a question about a "
                            "fact shows")
    check.add_argument("--thread-access", type=Path, metavar="FILE",
                       help="record of what other threads can write of the memory the modeled functions use, made from "
                            "the same inventory; without it the source decides what a question about threads shows")
    check.add_argument("--source", type=Path, required=True, metavar="DIR", help="target source at that snapshot")
    check.add_argument("--generated", type=Path, metavar="DIR",
                       help="the files the build generated, published next to the inventory, by their path in the "
                            "target; needed when the inventory lists such files")
    check.add_argument("--claims", type=Path, action="append", required=True, metavar="FILE",
                       help="claim set; repeatable")
    check.add_argument("--statement", type=Path, action="append", default=[], metavar="FILE",
                       help="frozen proposition; repeatable")
    check.add_argument("--harness", type=Path, action="append", default=[], metavar="FILE",
                       help="harness reading; repeatable")
    check.add_argument("--earlier", type=Path, action="append", default=[], metavar="PATH",
                       help="earlier check, or the output of an earlier run, oldest first; an answer by the same "
                            "checker about the same content is kept instead of asked again; repeatable")
    check.add_argument("--output", type=Path, required=True, metavar="DIR", help="new or empty directory")
    check.add_argument("--requests-only", action="store_true",
                       help="write the requests without asking a model")


def run(args: argparse.Namespace, load_config: Callable[[], Any]) -> int:
    try:
        report = check_statements(args, load_config)
    except (OSError, ValueError) as error:
        print(json.dumps({"error": str(error)}, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 1 if report["unanswered"] else 0


def _document(path: Path) -> Mapping[str, Any]:
    try:
        found = json.loads(path.read_bytes())
    except ValueError as error:
        raise ValueError(f"{path} is not JSON: {error}") from None
    if not isinstance(found, dict):
        raise ValueError(f"{path} is not a JSON object")
    return found


def _read(paths: Iterable[Path], build: Callable[[Mapping[str, Any]], Row]) -> tuple[Row, ...]:
    rows = []
    for path in paths:
        try:
            rows.append(build(_document(path)))
        except ValueError as error:
            raise ValueError(f"{path}: {error}") from None
    return tuple(rows)


def _earlier_files(paths: Iterable[Path], folder: str) -> Iterator[Path]:
    for path in paths:
        if not path.is_dir():
            yield path
            continue
        if not (path / folder).is_dir():
            raise ValueError(f"{path} has no {folder} directory")
        yield from sorted((path / folder).glob("*.json"))


def _new_directory(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if next(path.iterdir(), None) is not None:
        raise ValueError(f"{path} is not empty")
    return path.resolve(strict=True)


def check_statements(args: argparse.Namespace, load_config: Callable[[], Any], *,
                     infer: Callable[..., Any] | None = None) -> dict[str, Any]:
    from appsec_review.jobs.job_lean_statement_check import answers
    from appsec_review.jobs.job_lean_statement_check.asking import Checker, Reply
    from appsec_review.jobs.job_lean_statement_check.failure_classes import configured as failure_reader
    from appsec_review.jobs.job_lean_statement_check.questions import Component, Questions, questions_for
    from appsec_review.jobs.job_lean_statement_check.settings import JOB_ID
    from appsec_review.jobs.job_lean_statement_check.sources import Code, SourceFiles
    from appsec_review.jobs.lean_sources import checked_sources
    from appsec_review.lean.determination._fields import plain
    from appsec_review.lean.determination.claims import Claim, ClaimSet
    from appsec_review.lean.determination.component import ComponentContract
    from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
    from appsec_review.lean.determination.model import ModelManifest
    from appsec_review.lean.determination.object_access import ObjectAccess
    from appsec_review.lean.determination.proposition import FrozenProposition
    from appsec_review.lean.determination.statement_check import HarnessReading, StatementCheck, in_random_order
    from appsec_review.lean.determination.thread_access import ThreadAccess
    from appsec_review.lean.determination.vocabulary import CheckSubject

    if not args.statement and not args.harness:
        raise ValueError("give at least one --statement or --harness")
    settings = load_config().job(JOB_ID).typed_settings

    claims: dict[str, Claim] = {}
    for claim in (row for given in _read(args.claims, ClaimSet.from_mapping) for row in given.claims):
        if claims.setdefault(claim.claim_id, claim) != claim:
            raise ValueError(f"--claims gives two different versions of {claim.claim_id}")
    contracts = _read((args.contract, *(row[0] for row in args.also)), ComponentContract.from_mapping)
    manifests = _read((args.manifest, *(row[1] for row in args.also)), ModelManifest.from_mapping)
    (inventory,) = _read([args.inventory], SnapshotInventory.from_mapping)
    access = next(iter(_read([args.object_access] if args.object_access else [], ObjectAccess.from_mapping)), None)
    threads = next(iter(_read([args.thread_access] if args.thread_access else [], ThreadAccess.from_mapping)), None)
    generated = checked_sources(inventory, (
        (row.path, (args.generated / row.path).read_bytes()) for row in inventory.generated_sources
        if args.generated and (args.generated / row.path).is_file()))
    names, graph, files = [row.contract_id for row in contracts], CallGraph(inventory), SourceFiles(args.source, generated)
    if len(set(names)) != len(names):
        raise ValueError("--contract and --also give the same contract twice")
    statements: dict[str, list[FrozenProposition]] = {name: [] for name in names}
    for row in _read(args.statement, FrozenProposition.from_mapping):
        statements.get(row.contract.id, statements[names[0]]).append(row)
    readings = _read(args.harness, HarnessReading.from_mapping)
    parts = questions_for([
        Component(Code(contract, manifest, graph, files, settings.max_source_characters, access, threads),
                  tuple(statements[contract.contract_id]), readings if contract is contracts[0] else ())
        for contract, manifest in zip(contracts, manifests, strict=True)], claims).values()
    questions = Questions(tuple(task for part in parts for task in part.tasks),
                          tuple(row for part in parts for row in part.unasked))
    earlier = _read(_earlier_files(args.earlier, answers.CHECKS), StatementCheck.from_mapping)
    output = _new_directory(args.output)

    def write(files: Iterable[answers.Written]) -> None:
        for artifact, name, document in files:
            (output / artifact).mkdir(exist_ok=True)
            atomic_json(output / artifact / name, document)

    order = secrets.token_hex(16)
    unanswered = [{"subject": row.subject, "question": row.kind.value, "category": "not_asked", "reason": row.reason,
                   "claim": row.claim_id}
                  for row in questions.unasked]
    report: dict[str, Any] = {"schema": SUMMARY_SCHEMA, "order": order, "unanswered": unanswered}
    if args.requests_only:
        tasks = in_random_order(questions.tasks, order)
        write(map(answers.request_file, tasks))
        report["requests"] = [{"subject": row.subject.value, "id": row.subject_id, "claim": row.claim and row.claim.id,
                               "request_sha256": row.request.identity_sha256} for row in tasks]
        atomic_json(output / SUMMARY, report)
        return report

    root = application_root("pipeline/guidance/registry.json")
    checker, reader = Checker.configured(settings, root), failure_reader(settings, root)
    total, seen = len({row.subject_sha256 for row in questions.tasks}), Counter[str]()

    def on_reply(reply: Reply) -> None:
        write(answers.reply_files(reply))
        seen["replies"] += 1
        said = f"no answer ({reply.category})"
        if reply.check is not None:
            said = (", ".join(reply.check.failure_classes) or "no kind of failure"
                    if reply.check.subject is CheckSubject.FAILURE_CLASS else reply.check.answer.value)
        print(f"{seen['replies']} of {total}: {reply.task.subject.value} {reply.task.subject_id}: {said}",
              file=sys.stderr, flush=True)

    asked = {} if infer is None else {"infer": infer}
    try:
        result = answers.answer_all(checker, reader, questions.tasks, earlier, nonce=order,
                                    parallel=settings.parallel_questions, on_reply=on_reply, **asked)
    finally:
        if settings.model.provider == "copilot-sdk":
            from appsec_review.inference._copilot_worker import shutdown_copilot_worker_pool
            shutdown_copilot_worker_pool(suppress_errors=True)
    write(answers.check_file(row.check) for row in result.kept)
    unanswered.extend({"subject": row.task.subject_id, "question": row.task.subject.value,
                       "claim": row.task.claim and row.task.claim.id, "category": row.category,
                       "reason": row.problem, "request_sha256": row.task.request.identity_sha256} for row in result.replies if row.check is None)
    checks = [(row.check, True) for row in result.kept] + [
        (row.check, False) for row in result.replies if row.check is not None]
    report |= {
        "checker": plain(checker.agent), "reader": plain(reader.agent),
        "answers": [{"subject": check.subject.value, "id": check.subject_id,
                     "claim": check.claim and check.claim.id, "answer": check.answer.value,
                     "reason": check.reason, "attempt": check.attempt, "check_id": check.check_id, "kept": kept,
                     "request_sha256": check.request_sha256, "same_model_as_author": check.same_model,
                     **({"failure_classes": plain(check.failure_classes)}
                        if check.subject is CheckSubject.FAILURE_CLASS else {})}
                    for check, kept in sorted(checks, key=lambda row: (row[0].subject.value, row[0].subject_id))],
        "cost": {name: sum(getattr(row.cost, name) or 0 for row in result.replies)
                 for name in ("model_calls", "input_tokens", "output_tokens")},
    }
    atomic_json(output / SUMMARY, report)
    return report
