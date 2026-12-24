"""Asks the checking agent whether an outside function can really give an answer that the search chose.

A failing input can depend on what a function outside the model returned. A stand-in gave that answer in the
native run, so the run alone does not show that the real function ever gives it. The question is about the
function and its answer only. It names no finding, and every claim that meets the same answer shares it.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from appsec_review.inference import Infer
from appsec_review.jobs.job_lean_statement_check.asking import Checker, Reply, ask
from appsec_review.jobs.job_lean_statement_check.sources import SourceFiles
from appsec_review.lean.determination.identity import Agent, lines_sha256
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.result import ScriptedAnswer
from appsec_review.lean.determination.statement_check import Excerpt, outside_answer_task
from appsec_review.lean.determination.vocabulary import AuthorKind

#: Who chose the answers.
AUTHOR = Agent(AuthorKind.DETERMINISTIC, "counterexample-search")

Shown = tuple[tuple[Excerpt, ...], tuple[str, ...]]


class Documents(Protocol):
    def document(self, name: str, document: Mapping[str, Any]) -> str: ...


@dataclass(frozen=True, slots=True)
class AnswerChecker:
    """``longest`` is the number of source characters that one question may show."""

    checker: Checker
    target: Path | None
    longest: int
    infer: Infer
    run_root: Path
    store: Documents

    def __call__(self, answer: ScriptedAnswer, graph: CallGraph, folder: str) -> Reply:
        """Ask once and keep the question and the answer in ``folder``."""
        task = outside_answer_task(answer, AUTHOR, *self._source(answer.symbol, graph), graph=graph)
        self.store.document(f"{folder}/asked.json", task.request.to_dict())
        reply = ask(self.checker, task, infer=self.infer, run_root=self.run_root)
        if reply.response is not None:
            self.store.document(f"{folder}/answered.json", reply.response)
        return reply

    def _source(self, symbol: str, graph: CallGraph) -> Shown:
        """The function's own lines if the target has it. A library function is known by its name."""
        rows = [row for row in graph.inventory.functions if row.linkage_name == symbol and row.in_target]
        if not rows:
            return (), ()
        places = {(row.source_path, row.start_line, row.end_line or row.start_line, row.source_text_sha256) for row in rows}
        hidden = (), (f"The target defines {symbol}, but its source is not shown.",)
        path, first, last, digest = next(iter(places))
        if len(places) > 1 or self.target is None or path is None or first is None:
            return hidden
        files = SourceFiles(self.target)
        content, lines = files.tree.content(path), files.lines(path)
        if content is None or lines is None or last > len(lines) or digest != lines_sha256(content, first, last):
            return hidden
        text = "\n".join(lines[first - 1:last])
        return ((Excerpt(path, first, last, text),), ()) if text and len(text) <= self.longest else hidden
